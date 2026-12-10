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

//! Handshake and end-to-end tests using a fake ALTS handshaker service.

mod fake_handshaker;

use std::sync::Arc;
use std::sync::Mutex;

use grpc::__unstable::UnstableToken;
use grpc::__unstable::client::name_resolution::TCP_IP_NETWORK_TYPE;
use grpc::__unstable::credentials::client::ClientHandshakeInfo;
use grpc::__unstable::credentials::common::Authority;
use grpc::__unstable::rt::BoxEndpoint;
use grpc::__unstable::rt::EndpointIoStream;
use grpc::__unstable::rt::StreamEndpoint;
use grpc::client::Channel;
use grpc::credentials::ChannelCredentials;
use grpc::credentials::SecurityInfo;
use grpc::credentials::SecurityLevel;
use grpc::credentials::ServerCredentials;
use grpc::rt::GrpcRuntime;
use grpc::server::CallOptions as ServerCallOptions;
use grpc::server::Handle;
use grpc::server::RecvStream as ServerRecvStream;
use grpc::server::RequestHeaders;
use grpc::server::SendStream as ServerSendStream;
use grpc::server::Server;
use grpc::server::Trailers as ServerTrailers;
use grpc::server::interceptor::Intercept;
use tokio::io::AsyncReadExt as _;
use tokio::io::AsyncWriteExt as _;
use tokio::io::duplex;
use tokio::net::TcpListener;
use tokio::net::TcpStream;

use self::fake_handshaker::*;
use crate::AltsChannelCredentials;
use crate::AltsContext;
use crate::AltsServerCredentials;
use crate::client_authorization_check;
use crate::common::HandshakerAddress;
use crate::common::handshaker_channel;
use crate::common::is_on_gcp;
use crate::crypt::KEY_LEN;
use crate::handshaker;
use crate::handshaker::Side;
use crate::proto::grpc_gcp;
use crate::proto::grpc_gcp::handshaker_service_client::HandshakerServiceClient;
use crate::proto::grpc_gcp::handshaker_service_server::HandshakerServiceServer;
use crate::record::MAX_FRAME_SIZE;

fn runtime() -> GrpcRuntime {
    grpc_tokio::runtime()
}

fn tcp_endpoint(stream: TcpStream) -> BoxEndpoint {
    let local: Box<str> = stream.local_addr().unwrap().to_string().into();
    let peer: Box<str> = stream.peer_addr().unwrap().to_string().into();
    Box::new(StreamEndpoint::new(
        stream,
        local,
        peer,
        TCP_IP_NETWORK_TYPE,
    ))
}

/// Returns a connected pair of TCP endpoints: (client, server).
async fn tcp_pair() -> (BoxEndpoint, BoxEndpoint) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
    (
        tcp_endpoint(client.unwrap()),
        tcp_endpoint(server.unwrap().0),
    )
}

fn client_creds(handshaker: &TestServer) -> AltsChannelCredentials {
    AltsChannelCredentials::builder()
        .enable_untrusted_alts_for_testing()
        .handshaker_address_for_testing(handshaker.addr.to_string())
        .build()
}

fn server_creds(handshaker: &TestServer) -> AltsServerCredentials {
    AltsServerCredentials::builder()
        .enable_untrusted_alts_for_testing()
        .handshaker_address_for_testing(handshaker.addr.to_string())
        .build()
}

fn assert_alts_security(info: &SecurityInfo, local: &str, peer: &str) {
    assert_eq!(info.security_protocol(), "alts");
    assert_eq!(info.security_level(), SecurityLevel::PrivacyAndIntegrity);
    let ctx = AltsContext::from_security_info(info).expect("missing AltsContext");
    assert_eq!(ctx.local_service_account(), local);
    assert_eq!(ctx.peer_service_account(), peer);
    assert_eq!(ctx.application_protocol(), "grpc");
    assert_eq!(ctx.record_protocol(), "ALTSRP_GCM_AES128_REKEY");
    assert_eq!(ctx.security_level(), SecurityLevel::PrivacyAndIntegrity);
    assert_eq!(ctx.peer_rpc_versions().max().major(), 2);
    assert_eq!(
        ctx.peer_attributes().get("fake").map(String::as_str),
        Some("true")
    );
}

#[tokio::test]
async fn handshake_with_fragmented_messages() {
    let fake = start_fake_handshaker().await;
    let rt = runtime();
    let channel = handshaker_channel(&HandshakerAddress::Custom(fake.addr.to_string()), &rt);

    // A tiny buffer forces handshake messages to be split across reads.
    let (mut client_io, mut server_io) = duplex(3);
    let client_side = Side::Client {
        target_name: "example.com:443".to_string(),
        target_service_accounts: vec![SERVER_SERVICE_ACCOUNT.to_string()],
    };
    let (client, server) = tokio::join!(
        handshaker::handshake(&mut client_io, &channel, &client_side, &rt),
        handshaker::handshake(&mut server_io, &channel, &Side::Server, &rt),
    );
    let client = client.unwrap();
    let server = server.unwrap();

    assert_eq!(client.key, KEY_DATA[..KEY_LEN]);
    assert_eq!(server.key, KEY_DATA[..KEY_LEN]);
    assert_eq!(client.frame_size, MAX_FRAME_SIZE);
    assert_eq!(server.frame_size, MAX_FRAME_SIZE);
    assert!(client.leftover.is_empty());
    assert!(server.leftover.is_empty());
    assert_eq!(
        client.context.peer_service_account(),
        SERVER_SERVICE_ACCOUNT
    );
    assert_eq!(
        server.context.peer_service_account(),
        CLIENT_SERVICE_ACCOUNT
    );
}

#[tokio::test]
async fn handshake_preserves_leftover_bytes() {
    let fake = start_fake_handshaker().await;
    let rt = runtime();
    let channel = handshaker_channel(&HandshakerAddress::Custom(fake.addr.to_string()), &rt);

    // Act as the client manually, sending CLIENT_FINISHED together with
    // application data.
    let (mut client_io, mut server_io) = duplex(1024);
    let peer = async move {
        client_io.write_all(CLIENT_INIT).await.unwrap();
        let mut buf = vec![0; SERVER_INIT.len()];
        client_io.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, SERVER_INIT);
        client_io
            .write_all(&[CLIENT_FINISHED, b"leftover"].concat())
            .await
            .unwrap();
        client_io
    };
    let (_client_io, server) = tokio::join!(peer, async move {
        handshaker::handshake(&mut server_io, &channel, &Side::Server, &rt).await
    });
    assert_eq!(server.unwrap().leftover, b"leftover");
}

#[tokio::test]
async fn handshake_half_closes_stream_on_success_and_failure() {
    let (fake, mut stream_closed_cleanly) = start_fake_handshaker_with_observer().await;
    let rt = runtime();
    let channel = handshaker_channel(&HandshakerAddress::Custom(fake.addr.to_string()), &rt);

    // 1. Successful handshake half-closes both client and server streams.
    let (mut client_io, mut server_io) = duplex(1024);
    let client_side = Side::Client {
        target_name: "example.com:443".to_string(),
        target_service_accounts: vec![SERVER_SERVICE_ACCOUNT.to_string()],
    };
    let (client, server) = tokio::join!(
        handshaker::handshake(&mut client_io, &channel, &client_side, &rt),
        handshaker::handshake(&mut server_io, &channel, &Side::Server, &rt),
    );
    client.unwrap();
    server.unwrap();
    assert_eq!(stream_closed_cleanly.recv().await, Some(true));
    assert_eq!(stream_closed_cleanly.recv().await, Some(true));

    // 2. Handshaker-reported error half-closes the stream.
    let (mut client_io, _server_io) = duplex(1024);
    let mismatch_side = Side::Client {
        target_name: "example.com:443".to_string(),
        target_service_accounts: vec!["someone-else@fake.iam.gserviceaccount.com".to_string()],
    };
    assert!(
        handshaker::handshake(&mut client_io, &channel, &mismatch_side, &rt)
            .await
            .is_err()
    );
    assert_eq!(stream_closed_cleanly.recv().await, Some(true));

    // 3. Peer EOF mid-handshake half-closes the stream.
    let (mut client_io, server_io) = duplex(1024);
    drop(server_io);
    let open_side = Side::Client {
        target_name: String::new(),
        target_service_accounts: vec![],
    };
    assert!(
        handshaker::handshake(&mut client_io, &channel, &open_side, &rt)
            .await
            .is_err()
    );
    assert_eq!(stream_closed_cleanly.recv().await, Some(true));
}

#[tokio::test]
async fn handshake_fails_on_peer_eof() {
    let fake = start_fake_handshaker().await;
    let rt = runtime();
    let channel = handshaker_channel(&HandshakerAddress::Custom(fake.addr.to_string()), &rt);

    let (mut client_io, server_io) = duplex(1024);
    drop(server_io);
    let side = Side::Client {
        target_name: String::new(),
        target_service_accounts: vec![],
    };
    let err = handshaker::handshake(&mut client_io, &channel, &side, &rt)
        .await
        .unwrap_err();
    assert!(err.contains("ALTS handshake"), "{err}");
}

#[tokio::test]
async fn credentials_secure_connection() {
    let fake = start_fake_handshaker().await;
    let client_creds = client_creds(&fake);
    let server_creds = server_creds(&fake);
    let rt = runtime();
    let (client_ep, server_ep) = tcp_pair().await;

    let authority = Authority::new("example.com", Some(443));
    let info = ClientHandshakeInfo::default();
    let (client, server) = tokio::join!(
        client_creds.connect(&authority, client_ep, &info, &rt, UnstableToken),
        server_creds.accept(server_ep, rt.clone(), UnstableToken),
    );
    let client = client.unwrap();
    let server = server.unwrap();

    assert_alts_security(
        &client.security_info,
        CLIENT_SERVICE_ACCOUNT,
        SERVER_SERVICE_ACCOUNT,
    );
    assert_alts_security(
        &server.security,
        SERVER_SERVICE_ACCOUNT,
        CLIENT_SERVICE_ACCOUNT,
    );
    assert!(
        !client
            .authority_validator
            .validate_authority(&Authority::new("other.example.com", Some(443)))
    );
    assert_eq!(client.endpoint.get_network_type(), TCP_IP_NETWORK_TYPE);

    let mut client_io = EndpointIoStream::new(client.endpoint);
    let mut server_io = EndpointIoStream::new(server.endpoint);

    // Send enough data to require many frames in each direction.
    let request: Vec<u8> = (0..1_000_000u32).map(|i| (i % 253) as u8).collect();
    let response: Vec<u8> = request.iter().rev().copied().collect();
    let (request_copy, response_copy) = (request.clone(), response.clone());
    let client_task = tokio::spawn(async move {
        client_io.write_all(&request_copy).await.unwrap();
        client_io.flush().await.unwrap();
        let mut got = vec![0; response_copy.len()];
        client_io.read_exact(&mut got).await.unwrap();
        assert_eq!(got, response_copy);
    });
    let mut got = vec![0; request.len()];
    server_io.read_exact(&mut got).await.unwrap();
    assert_eq!(got, request);
    server_io.write_all(&response).await.unwrap();
    server_io.flush().await.unwrap();
    client_task.await.unwrap();
}

#[tokio::test]
async fn target_service_account_mismatch() {
    let fake = start_fake_handshaker().await;
    let client_creds = AltsChannelCredentials::builder()
        .enable_untrusted_alts_for_testing()
        .handshaker_address_for_testing(fake.addr.to_string())
        .add_target_service_account("someone-else@fake.iam.gserviceaccount.com")
        .build();
    let (client_ep, _server_ep) = tcp_pair().await;
    let err = client_creds
        .connect(
            &Authority::new("example.com", Some(443)),
            client_ep,
            &ClientHandshakeInfo::default(),
            &runtime(),
            UnstableToken,
        )
        .await
        .err()
        .unwrap();
    assert!(err.contains("target service accounts"), "{err}");
}

#[tokio::test]
async fn unreachable_handshaker_service() {
    // Bind and drop a listener to find a port nothing is listening on.
    let addr = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let client_creds = AltsChannelCredentials::builder()
        .enable_untrusted_alts_for_testing()
        .handshaker_address_for_testing(addr.to_string())
        .build();
    let (client_ep, _server_ep) = tcp_pair().await;
    let result = client_creds
        .connect(
            &Authority::new("example.com", Some(443)),
            client_ep,
            &ClientHandshakeInfo::default(),
            &runtime(),
            UnstableToken,
        )
        .await;
    assert!(result.is_err());
}

#[tokio::test]
async fn requires_gcp_unless_untrusted() {
    if is_on_gcp() {
        // The check passes on GCP; nothing to test.
        return;
    }
    let fake = start_fake_handshaker().await;
    let client_creds = AltsChannelCredentials::builder()
        .handshaker_address_for_testing(fake.addr.to_string())
        .build();
    let (client_ep, server_ep) = tcp_pair().await;
    let err = client_creds
        .connect(
            &Authority::new("example.com", Some(443)),
            client_ep,
            &ClientHandshakeInfo::default(),
            &runtime(),
            UnstableToken,
        )
        .await
        .err()
        .unwrap();
    assert!(err.contains("Google Cloud Platform"), "{err}");

    let server_creds = AltsServerCredentials::builder()
        .handshaker_address_for_testing(fake.addr.to_string())
        .build();
    let err = server_creds
        .accept(server_ep, runtime(), UnstableToken)
        .await
        .err()
        .unwrap();
    assert!(err.contains("Google Cloud Platform"), "{err}");
}

/// Records the peer service account seen by the server for each RPC.
#[derive(Clone, Default)]
struct RecordAltsPeer(Arc<Mutex<Vec<Option<String>>>>);

impl Intercept for RecordAltsPeer {
    async fn intercept(
        &self,
        headers: RequestHeaders,
        options: ServerCallOptions,
        tx: &mut impl ServerSendStream,
        rx: impl ServerRecvStream + 'static,
        next: &impl Handle,
    ) -> ServerTrailers {
        let peer = AltsContext::from_security_info(headers.connection_info().security_info())
            .map(|ctx| ctx.peer_service_account().to_string());
        self.0.lock().unwrap().push(peer);
        next.handle(headers, options, tx, rx).await
    }
}

/// Performs RPCs on a grpc [`Channel`] secured with [`AltsChannelCredentials`]
/// to a grpc [`Server`] secured with [`AltsServerCredentials`].
///
/// The fake handshaker service doubles as the application service, since it is
/// a convenient protobuf service that is available here.
#[tokio::test]
async fn grpc_rpcs_over_alts() {
    let fake = start_fake_handshaker().await;
    let peers = RecordAltsPeer::default();
    let server = Server::builder()
        .interceptor(peers.clone())
        .add_service(HandshakerServiceServer::new(
            FakeHandshakerService::default(),
        ))
        .build();
    let server = start_server(server, Arc::new(server_creds(&fake))).await;

    let channel = Channel::builder(
        format!("dns:///{}", server.addr),
        Arc::new(client_creds(&fake)),
        runtime(),
    )
    .build();
    let client = HandshakerServiceClient::new(channel);

    // A small request/response exchange.
    let (mut tx, mut rx) = client.do_handshake().await;
    let mut req = grpc_gcp::HandshakerReq::new();
    {
        let mut start = req.client_start_mut();
        start.set_handshake_security_protocol(grpc_gcp::HandshakeProtocol::Alts);
        start.application_protocols_mut().push("grpc");
        start.record_protocols_mut().push("ALTSRP_GCM_AES128_REKEY");
    }
    tx.send(&req).await.unwrap();
    let resp = rx.recv().await.expect("missing response");
    assert_eq!(resp.status().code(), 0);
    assert_eq!(resp.out_frames(), CLIENT_INIT);
    drop(tx);
    assert!(rx.status().await.is_ok());

    // A request large enough to span many ALTS frames.
    let (mut tx, mut rx) = client.do_handshake().await;
    let mut req = grpc_gcp::HandshakerReq::new();
    req.next_mut().set_in_bytes(&vec![7u8; 300_000][..]);
    tx.send(&req).await.unwrap();
    let resp = rx.recv().await.expect("missing response");
    assert_eq!(resp.status().code(), 3);
    assert!(
        resp.status().details().to_string().contains("300000 bytes"),
        "{}",
        resp.status().details()
    );
    drop(tx);
    assert!(rx.status().await.is_ok());

    // The server saw the client's ALTS identity on every RPC.
    assert_eq!(
        *peers.0.lock().unwrap(),
        vec![Some(CLIENT_SERVICE_ACCOUNT.to_string()); 2]
    );
}

#[derive(Clone)]
struct AltsAuthzInterceptor {
    allowed: Vec<String>,
}

impl Intercept for AltsAuthzInterceptor {
    async fn intercept(
        &self,
        headers: RequestHeaders,
        options: ServerCallOptions,
        tx: &mut impl ServerSendStream,
        rx: impl ServerRecvStream + 'static,
        next: &impl Handle,
    ) -> ServerTrailers {
        if let Err(err) =
            client_authorization_check(headers.connection_info().security_info(), &self.allowed)
        {
            return ServerTrailers::new(Err(err));
        }
        next.handle(headers, options, tx, rx).await
    }
}

#[tokio::test]
async fn server_client_authorization_check_over_alts() {
    let fake = start_fake_handshaker().await;

    // Allowed client succeeds.
    let allowed_server = Server::builder()
        .interceptor(AltsAuthzInterceptor {
            allowed: vec![CLIENT_SERVICE_ACCOUNT.to_string()],
        })
        .add_service(HandshakerServiceServer::new(
            FakeHandshakerService::default(),
        ))
        .build();
    let allowed_server = start_server(allowed_server, Arc::new(server_creds(&fake))).await;
    let channel = Channel::builder(
        format!("dns:///{}", allowed_server.addr),
        Arc::new(client_creds(&fake)),
        runtime(),
    )
    .build();
    let client = HandshakerServiceClient::new(channel);
    let (tx, rx) = client.do_handshake().await;
    drop(tx);
    assert!(rx.status().await.is_ok());

    // Unauthorized client receives PERMISSION_DENIED.
    let denied_server = Server::builder()
        .interceptor(AltsAuthzInterceptor {
            allowed: vec!["other@fake.iam.gserviceaccount.com".to_string()],
        })
        .add_service(HandshakerServiceServer::new(
            FakeHandshakerService::default(),
        ))
        .build();
    let denied_server = start_server(denied_server, Arc::new(server_creds(&fake))).await;
    let channel = Channel::builder(
        format!("dns:///{}", denied_server.addr),
        Arc::new(client_creds(&fake)),
        runtime(),
    )
    .build();
    let client = HandshakerServiceClient::new(channel);
    let (tx, rx) = client.do_handshake().await;
    drop(tx);
    let err = rx.status().await.unwrap_err();
    assert_eq!(err.code(), grpc_protobuf::StatusCodeError::PermissionDenied);
    assert!(err.message().contains(CLIENT_SERVICE_ACCOUNT), "{err:?}");
}
