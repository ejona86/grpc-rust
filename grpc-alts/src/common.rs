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

//! Shared infrastructure used by the client and server credentials: access to
//! the ALTS handshaker service, environment checks, and handshake concurrency
//! limits.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::OnceLock;

use grpc::__unstable::UnstableToken;
use grpc::__unstable::credentials::client::ClientHandshakeInfo;
use grpc::__unstable::credentials::client::HandshakeOutput;
use grpc::__unstable::credentials::client::ValidateAuthority;
use grpc::__unstable::credentials::common::Authority;
use grpc::__unstable::credentials::protocol_info_new;
use grpc::__unstable::rt::BoxEndpoint;
use grpc::__unstable::rt::EndpointIoStream;
use grpc::__unstable::rt::StreamEndpoint;
use grpc::async_trait;
use grpc::client::Channel;
use grpc::credentials::ChannelCredentials;
use grpc::credentials::ProtocolInfo;
use grpc::credentials::SecurityInfo;
use grpc::credentials::SecurityLevel;
use grpc::credentials::call::CallCredentials;
use grpc::rt::GrpcRuntime;
use tokio::sync::Semaphore;
use tokio::sync::SemaphorePermit;

use crate::ALTS_PROTO_INFO;
use crate::handshaker;
use crate::handshaker::Side;
use crate::record::AltsRecordStream;

/// The port of the ALTS handshaker service on the metadata server.
const ALTS_PORT: u16 = 8080;
/// The default handshaker service address.
const DEFAULT_HANDSHAKER_TARGET: &str = "metadata.google.internal.:8080";
const MAX_CONCURRENT_HANDSHAKES_ENV_VAR: &str = "GRPC_ALTS_MAX_CONCURRENT_HANDSHAKES";
const DEFAULT_MAX_CONCURRENT_HANDSHAKES: usize = 100;

/// Returns the handshaker service target given the value of the
/// `GCE_METADATA_HOST` environment variable. Any port in the environment
/// variable is replaced by the ALTS port.
fn handshaker_target(metadata_host: Option<&str>) -> String {
    match metadata_host {
        None | Some("") => DEFAULT_HANDSHAKER_TARGET.to_string(),
        Some(host) => {
            let host = match host.rfind(':') {
                // Keep bracketed IPv6 addresses without a port intact.
                Some(i) if !host[i..].contains(']') => &host[..i],
                _ => host,
            };
            format!("{host}:{ALTS_PORT}")
        }
    }
}

/// Converts a `host:port` address into a channel target URI.
fn channel_target(address: &str) -> String {
    if address.contains("://") || address.starts_with("unix:") || address.starts_with("dns:") {
        address.to_string()
    } else {
        format!("dns:///{address}")
    }
}

/// Where to find the ALTS handshaker service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HandshakerAddress {
    /// The default handshaker service on the metadata server.
    Default,
    /// A specific address; used for testing.
    Custom(String),
}

impl HandshakerAddress {
    fn target(&self) -> String {
        match self {
            HandshakerAddress::Default => channel_target(&handshaker_target(
                std::env::var("GCE_METADATA_HOST").ok().as_deref(),
            )),
            HandshakerAddress::Custom(address) => channel_target(address),
        }
    }
}

/// Returns a channel to the handshaker service. Channels are shared by all
/// credentials using the same handshaker service.
pub(crate) fn handshaker_channel(address: &HandshakerAddress, runtime: &GrpcRuntime) -> Channel {
    static CHANNELS: OnceLock<Mutex<HashMap<String, Channel>>> = OnceLock::new();
    let target = address.target();
    let mut channels = CHANNELS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    channels
        .entry(target.clone())
        .or_insert_with(|| {
            Channel::builder(
                target,
                Arc::new(HandshakerServiceCredentials),
                runtime.clone(),
            )
            .build()
        })
        .clone()
}

/// Plaintext credentials for the channel to the handshaker service, which is
/// local to the machine (or the metadata server) and does not use transport
/// security.
#[derive(Debug)]
struct HandshakerServiceCredentials;

#[derive(Debug)]
struct NoAuthorityValidation;

impl ValidateAuthority for NoAuthorityValidation {
    fn validate_authority(&self, _authority: &Authority) -> bool {
        true
    }
}

#[async_trait]
impl ChannelCredentials for HandshakerServiceCredentials {
    fn info(&self) -> &ProtocolInfo {
        static INFO: ProtocolInfo = protocol_info_new("insecure");
        &INFO
    }

    fn get_call_credentials(&self, _: UnstableToken) -> Option<&Arc<dyn CallCredentials>> {
        None
    }

    async fn connect(
        &self,
        _authority: &Authority,
        source: BoxEndpoint,
        _info: &ClientHandshakeInfo,
        _runtime: &GrpcRuntime,
        _token: UnstableToken,
    ) -> Result<HandshakeOutput, String> {
        Ok(HandshakeOutput {
            endpoint: source,
            security_info: SecurityInfo::new("insecure")
                .with_security_level_and_scheme(SecurityLevel::NoSecurity, "http"),
            authority_validator: Box::new(NoAuthorityValidation),
        })
    }
}

fn parse_max_concurrent_handshakes(value: Option<&str>) -> usize {
    match value.map(str::parse::<usize>) {
        Some(Ok(n)) if n > 0 => n,
        _ => DEFAULT_MAX_CONCURRENT_HANDSHAKES,
    }
}

fn max_concurrent_handshakes() -> usize {
    parse_max_concurrent_handshakes(
        std::env::var(MAX_CONCURRENT_HANDSHAKES_ENV_VAR)
            .ok()
            .as_deref(),
    )
}

fn handshake_semaphore(is_client: bool) -> &'static Semaphore {
    static CLIENT_SEMAPHORE: OnceLock<Semaphore> = OnceLock::new();
    static SERVER_SEMAPHORE: OnceLock<Semaphore> = OnceLock::new();
    let semaphore = if is_client {
        &CLIENT_SEMAPHORE
    } else {
        &SERVER_SEMAPHORE
    };
    semaphore.get_or_init(|| Semaphore::new(max_concurrent_handshakes()))
}

/// Limits the number of concurrent handshakes in the process to avoid
/// overloading the handshaker service.
async fn acquire_handshake_permit(is_client: bool) -> SemaphorePermit<'static> {
    handshake_semaphore(is_client)
        .acquire()
        .await
        .expect("semaphore is never closed")
}

/// Returns whether the product name read from the system indicates that this
/// is a Google Cloud Platform machine (Linux).
fn check_product_name(name: &str) -> bool {
    let name = name.lines().next().unwrap_or("").trim();
    name == "Google" || name == "Google Compute Engine"
}

/// Returns whether the BIOS information from `Get-WmiObject -Class Win32_BIOS`
/// indicates that this is a Google Cloud Platform machine (Windows).
fn check_bios_data(data: &str) -> bool {
    for line in data.lines() {
        if line.starts_with("Manufacturer") {
            let name = line.split_once(':').map_or("", |(_, v)| v).trim();
            return name == "Google";
        }
    }
    false
}

fn is_running_on_gcp() -> bool {
    if cfg!(target_os = "linux") {
        std::fs::read_to_string("/sys/class/dmi/id/product_name")
            .map(|name| check_product_name(&name))
            .unwrap_or(false)
    } else if cfg!(target_os = "windows") {
        std::process::Command::new("powershell.exe")
            .args(["Get-WmiObject", "-Class", "Win32_BIOS"])
            .output()
            .map(|out| check_bios_data(&String::from_utf8_lossy(&out.stdout)))
            .unwrap_or(false)
    } else {
        // Other platforms are not supported.
        false
    }
}

/// Returns whether this process is running on Google Cloud Platform.
pub(crate) fn is_on_gcp() -> bool {
    static ON_GCP: OnceLock<bool> = OnceLock::new();
    *ON_GCP.get_or_init(is_running_on_gcp)
}

/// Configuration shared by the client and server credentials.
#[derive(Debug, Clone)]
pub(crate) struct AltsConfig {
    pub(crate) handshaker_address: HandshakerAddress,
    pub(crate) enable_untrusted_alts: bool,
}

impl AltsConfig {
    pub(crate) fn new() -> Self {
        Self {
            handshaker_address: HandshakerAddress::Default,
            enable_untrusted_alts: false,
        }
    }

    /// Returns an error if ALTS may not be used in this environment.
    fn check_environment(&self) -> Result<(), String> {
        if self.enable_untrusted_alts || is_on_gcp() {
            Ok(())
        } else {
            Err("ALTS is only allowed to run on Google Cloud Platform".to_string())
        }
    }
}

/// The ALTS-protected endpoint returned by a successful handshake.
type AltsEndpoint = StreamEndpoint<AltsRecordStream<EndpointIoStream<BoxEndpoint>>>;

/// Performs the ALTS handshake on `source` and returns the protected endpoint
/// along with its security information.
pub(crate) async fn secure_endpoint(
    config: &AltsConfig,
    source: BoxEndpoint,
    side: Side,
    runtime: &GrpcRuntime,
) -> Result<(AltsEndpoint, SecurityInfo), String> {
    config.check_environment()?;
    let channel = handshaker_channel(&config.handshaker_address, runtime);
    let is_client = matches!(side, Side::Client { .. });

    let mut io = EndpointIoStream::new(source);
    let outcome = {
        let _permit = acquire_handshake_permit(is_client).await;
        handshaker::handshake(&mut io, &channel, &side, runtime).await?
    };

    let mut security_info = SecurityInfo::new(ALTS_PROTO_INFO.security_protocol())
        .with_security_level_and_scheme(outcome.context.security_level(), "https");
    *security_info.attributes_mut() = security_info.attributes().add(outcome.context);

    let local_addr: Box<str> = io.get_ref().get_local_address().into();
    let peer_addr: Box<str> = io.get_ref().get_peer_address().into();
    let network_type = io.get_ref().get_network_type();
    let stream = AltsRecordStream::new(
        io,
        &outcome.key,
        is_client,
        outcome.frame_size,
        &outcome.leftover,
    );
    Ok((
        StreamEndpoint::new(stream, local_addr, peer_addr, network_type),
        security_info,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshaker_target_from_env() {
        assert_eq!(handshaker_target(None), "metadata.google.internal.:8080");
        assert_eq!(
            handshaker_target(Some("")),
            "metadata.google.internal.:8080"
        );
        assert_eq!(handshaker_target(Some("example.com")), "example.com:8080");
        assert_eq!(
            handshaker_target(Some("example.com:80")),
            "example.com:8080"
        );
        assert_eq!(
            handshaker_target(Some("169.254.169.254:80")),
            "169.254.169.254:8080"
        );
        assert_eq!(handshaker_target(Some("[::1]:80")), "[::1]:8080");
        assert_eq!(handshaker_target(Some("[::1]")), "[::1]:8080");
    }

    #[test]
    fn channel_targets() {
        assert_eq!(
            channel_target("metadata.google.internal.:8080"),
            "dns:///metadata.google.internal.:8080"
        );
        assert_eq!(channel_target("127.0.0.1:1234"), "dns:///127.0.0.1:1234");
        assert_eq!(channel_target("dns:///foo:1"), "dns:///foo:1");
        assert_eq!(channel_target("unix:/tmp/sock"), "unix:/tmp/sock");
    }

    #[test]
    fn max_concurrent_handshakes() {
        assert_eq!(parse_max_concurrent_handshakes(None), 100);
        assert_eq!(parse_max_concurrent_handshakes(Some("10")), 10);
        assert_eq!(parse_max_concurrent_handshakes(Some("0")), 100);
        assert_eq!(parse_max_concurrent_handshakes(Some("-1")), 100);
        assert_eq!(parse_max_concurrent_handshakes(Some("abc")), 100);
        assert!(!std::ptr::eq(
            handshake_semaphore(true),
            handshake_semaphore(false)
        ));
    }

    #[test]
    fn product_name() {
        assert!(check_product_name("Google\n"));
        assert!(check_product_name("  Google Compute Engine  \n"));
        assert!(!check_product_name("Googly\n"));
        assert!(!check_product_name(""));
    }

    #[test]
    fn bios_data() {
        assert!(check_bios_data(
            "SMBIOSBIOSVersion : Google\nManufacturer      : Google\nName              : Google\n"
        ));
        assert!(!check_bios_data(
            "SMBIOSBIOSVersion : Google\nManufacturer      : Microsoft\n"
        ));
        assert!(!check_bios_data("SMBIOSBIOSVersion : Google\n"));
    }
}
