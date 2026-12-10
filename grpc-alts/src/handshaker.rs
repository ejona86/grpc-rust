/*
 *
 * Copyright 2026 gRPC authors.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to
 * deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
 * sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
 * IN THE SOFTWARE.
 *
 */

//! Drives an ALTS handshake by relaying handshake messages between the peer
//! and the ALTS handshaker service.

use std::time::Duration;

use grpc::client::Channel;
use grpc::rt::GrpcRuntime;
use grpc_protobuf::client::CallBuilder as _;
use tokio::io::AsyncRead;
use tokio::io::AsyncReadExt as _;
use tokio::io::AsyncWrite;
use tokio::io::AsyncWriteExt as _;

use crate::context::AltsContext;
use crate::context::LOCAL_RPC_PROTOCOL_VERSIONS;
use crate::context::RpcProtocolVersions;
use crate::crypt::KEY_LEN;
use crate::proto::grpc_gcp;
use crate::proto::grpc_gcp::handshaker_service_client::HandshakerServiceClient;
use crate::record;

/// The application protocol negotiated by ALTS for gRPC.
pub(crate) const APPLICATION_PROTOCOL: &str = "grpc";
/// The only record protocol supported by this implementation.
pub(crate) const RECORD_PROTOCOL: &str = "ALTSRP_GCM_AES128_REKEY";
/// The maximum time a handshake, including the handshaker service RPC, may
/// take.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
/// The size of the buffer used to read handshake messages from the peer.
const READ_CHUNK_SIZE: usize = 1024;
/// The maximum amount of unconsumed handshake data from the peer to buffer.
const MAX_BUFFERED_HANDSHAKE_BYTES: usize = 1024 * 1024;

/// Parameters for the side of the handshake being performed.
#[derive(Debug, Clone)]
pub(crate) enum Side {
    Client {
        target_name: String,
        target_service_accounts: Vec<String>,
    },
    Server,
}

/// The outcome of a successful handshake.
pub(crate) struct HandshakeOutcome {
    pub(crate) key: [u8; KEY_LEN],
    pub(crate) context: AltsContext,
    /// The size of record protocol frames to send.
    pub(crate) frame_size: usize,
    /// Bytes received from the peer after the end of the handshake. These
    /// belong to the record protocol.
    pub(crate) leftover: Vec<u8>,
}

impl std::fmt::Debug for HandshakeOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the key.
        f.debug_struct("HandshakeOutcome")
            .field("context", &self.context)
            .field("frame_size", &self.frame_size)
            .field("leftover_len", &self.leftover.len())
            .finish_non_exhaustive()
    }
}

fn start_client_req(
    target_name: &str,
    target_service_accounts: &[String],
) -> grpc_gcp::HandshakerReq {
    let mut req = grpc_gcp::HandshakerReq::new();
    let mut start = req.client_start_mut();
    start.set_handshake_security_protocol(grpc_gcp::HandshakeProtocol::Alts);
    start.application_protocols_mut().push(APPLICATION_PROTOCOL);
    start.record_protocols_mut().push(RECORD_PROTOCOL);
    start.set_rpc_versions(LOCAL_RPC_PROTOCOL_VERSIONS.to_proto());
    if !target_name.is_empty() {
        start.set_target_name(target_name);
    }
    for service_account in target_service_accounts {
        let mut identity = grpc_gcp::Identity::new();
        identity.set_service_account(service_account.as_str());
        start.target_identities_mut().push(identity);
    }
    start.set_max_frame_size(record::MAX_FRAME_SIZE as u32);
    req
}

fn start_server_req(in_bytes: &[u8]) -> grpc_gcp::HandshakerReq {
    let mut req = grpc_gcp::HandshakerReq::new();
    let mut start = req.server_start_mut();
    start.application_protocols_mut().push(APPLICATION_PROTOCOL);
    let mut params = grpc_gcp::ServerHandshakeParameters::new();
    params.record_protocols_mut().push(RECORD_PROTOCOL);
    start
        .handshake_parameters_mut()
        .insert(i32::from(grpc_gcp::HandshakeProtocol::Alts), params);
    start.set_in_bytes(in_bytes);
    start.set_rpc_versions(LOCAL_RPC_PROTOCOL_VERSIONS.to_proto());
    start.set_max_frame_size(record::MAX_FRAME_SIZE as u32);
    req
}

fn next_req(in_bytes: &[u8]) -> grpc_gcp::HandshakerReq {
    let mut req = grpc_gcp::HandshakerReq::new();
    req.next_mut().set_in_bytes(in_bytes);
    req
}

/// Reads at least one byte from `io` and appends it to `buf`.
async fn read_some<S: AsyncRead + Unpin>(io: &mut S, buf: &mut Vec<u8>) -> Result<(), String> {
    if buf.len() >= MAX_BUFFERED_HANDSHAKE_BYTES {
        return Err("ALTS handshake message from peer too large".to_string());
    }
    let mut chunk = [0u8; READ_CHUNK_SIZE];
    let n = io
        .read(&mut chunk)
        .await
        .map_err(|e| format!("failed to read ALTS handshake from peer: {e}"))?;
    if n == 0 {
        return Err("connection closed by peer during ALTS handshake".to_string());
    }
    buf.extend_from_slice(&chunk[..n]);
    Ok(())
}

/// Validates the handshaker service's result and extracts the outcome.
fn process_result(
    result: grpc_gcp::HandshakerResultView<'_>,
    leftover: Vec<u8>,
) -> Result<HandshakeOutcome, String> {
    let key_data = result.key_data();
    if key_data.len() < KEY_LEN {
        return Err("ALTS handshaker service returned insufficient key data".to_string());
    }
    let key: [u8; KEY_LEN] = key_data[..KEY_LEN].try_into().unwrap();
    let record_protocol = result.record_protocol().to_string();
    if record_protocol != RECORD_PROTOCOL {
        return Err(format!(
            "ALTS handshaker service negotiated unsupported record protocol {record_protocol:?}"
        ));
    }
    let peer_versions = RpcProtocolVersions::from_proto(result.peer_rpc_versions());
    if LOCAL_RPC_PROTOCOL_VERSIONS
        .highest_common_version(&peer_versions)
        .is_none()
    {
        return Err(format!(
            "local RPC protocol versions {LOCAL_RPC_PROTOCOL_VERSIONS} are not compatible with \
             peer RPC protocol versions {peer_versions}"
        ));
    }
    Ok(HandshakeOutcome {
        key,
        context: AltsContext::from_result(result),
        frame_size: record::negotiated_frame_size(result.max_frame_size()),
        leftover,
    })
}

/// Performs an ALTS handshake with the peer on `io`, using the handshaker
/// service reachable via `handshaker`.
pub(crate) async fn handshake<S>(
    io: &mut S,
    handshaker: &Channel,
    side: &Side,
    runtime: &GrpcRuntime,
) -> Result<HandshakeOutcome, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let timeout = runtime.sleep(HANDSHAKE_TIMEOUT);
    tokio::select! {
        res = handshake_inner(io, handshaker, side, runtime) => res,
        _ = timeout => Err("ALTS handshake timed out".to_string()),
    }
}

async fn handshake_inner<S>(
    io: &mut S,
    handshaker: &Channel,
    side: &Side,
    runtime: &GrpcRuntime,
) -> Result<HandshakeOutcome, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Unconsumed bytes received from the peer.
    let mut buf = Vec::new();
    // The request to send and the number of bytes from `buf` it contains.
    // For the server, wait for the client's first bytes before opening a
    // handshaker stream so an early peer EOF doesn't open an unused stream.
    let (mut req, mut sent_len) = match side {
        Side::Client {
            target_name,
            target_service_accounts,
        } => (start_client_req(target_name, target_service_accounts), 0),
        Side::Server => {
            read_some(io, &mut buf).await?;
            (start_server_req(&buf), buf.len())
        }
    };

    let client = HandshakerServiceClient::new(handshaker.clone());
    let (mut tx, mut rx) = client.do_handshake().with_timeout(HANDSHAKE_TIMEOUT).await;

    let outcome = loop {
        let resp = match tx.send(&req).await {
            Ok(()) => rx.recv().await,
            Err(_) => None,
        };
        let Some(resp) = resp else {
            // The stream ended; report its status.
            drop(tx);
            let status = rx.status().await;
            return Err(format!(
                "ALTS handshaker service stream ended unexpectedly: {status:?}"
            ));
        };

        let status = resp.status();
        if status.code() != 0 {
            break Err(format!(
                "ALTS handshaker service error (code {}): {}",
                status.code(),
                status.details()
            ));
        }
        let consumed = resp.bytes_consumed() as usize;
        if consumed > sent_len {
            break Err("ALTS handshaker service consumed more bytes than were sent".to_string());
        }
        buf.drain(..consumed);

        let out_frames = resp.out_frames();
        if !out_frames.is_empty() {
            if let Err(e) = io.write_all(out_frames).await {
                break Err(format!("failed to write ALTS handshake to peer: {e}"));
            }
            if let Err(e) = io.flush().await {
                break Err(format!("failed to write ALTS handshake to peer: {e}"));
            }
        }

        if resp.has_result() {
            break process_result(resp.result(), std::mem::take(&mut buf));
        }

        if !out_frames.is_empty() || buf.is_empty() {
            // Wait for the peer's response (or more of its message).
            if let Err(e) = read_some(io, &mut buf).await {
                break Err(e);
            }
        } else if consumed == 0 {
            break Err("ALTS handshaker service did not consume any bytes".to_string());
        }
        req = next_req(&buf);
        sent_len = buf.len();
    };

    // Half-close the stream and let the service finish it in the background
    // rather than cancelling it.
    drop(tx);
    runtime.spawn(Box::pin(async move {
        let _ = rx.status().await;
    }));
    outcome
}
