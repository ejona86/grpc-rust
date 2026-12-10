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

//! Client-side ALTS [`ChannelCredentials`].

use std::sync::Arc;

use grpc::__unstable::UnstableToken;
use grpc::__unstable::credentials::client::ClientHandshakeInfo;
use grpc::__unstable::credentials::client::HandshakeOutput;
use grpc::__unstable::credentials::client::ValidateAuthority;
use grpc::__unstable::credentials::common::Authority;
use grpc::__unstable::rt::BoxEndpoint;
use grpc::async_trait;
use grpc::credentials::ChannelCredentials;
use grpc::credentials::ProtocolInfo;
use grpc::credentials::call::CallCredentials;
use grpc::rt::GrpcRuntime;

use crate::ALTS_PROTO_INFO;
use crate::common::AltsConfig;
use crate::common::HandshakerAddress;
use crate::common::secure_endpoint;
use crate::handshaker::Side;

/// gRPC [`ChannelCredentials`] that secure connections using ALTS.
///
/// ALTS is only supported on Google Cloud Platform: connections fail if the
/// process is not running on GCP, unless
/// [`AltsChannelCredentialsBuilder::enable_untrusted_alts_for_testing`] is
/// used.
///
/// # Example
///
/// ```no_run
/// use std::sync::Arc;
/// use grpc::client::Channel;
/// use grpc_alts::AltsChannelCredentials;
///
/// # fn example(runtime: grpc::rt::GrpcRuntime) {
/// let creds = AltsChannelCredentials::builder()
///     .add_target_service_account("service@project.iam.gserviceaccount.com")
///     .build();
/// let channel = Channel::builder("dns:///example.com:443", Arc::new(creds), runtime).build();
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct AltsChannelCredentials {
    config: AltsConfig,
    target_service_accounts: Vec<String>,
}

impl AltsChannelCredentials {
    /// Creates ALTS channel credentials with the default configuration.
    pub fn new() -> Self {
        Self::builder().build()
    }

    /// Returns a builder for configuring ALTS channel credentials.
    pub fn builder() -> AltsChannelCredentialsBuilder {
        AltsChannelCredentialsBuilder {
            config: AltsConfig::new(),
            target_service_accounts: Vec::new(),
        }
    }
}

impl Default for AltsChannelCredentials {
    fn default() -> Self {
        Self::new()
    }
}

/// A builder for [`AltsChannelCredentials`].
#[derive(Debug, Clone)]
pub struct AltsChannelCredentialsBuilder {
    config: AltsConfig,
    target_service_accounts: Vec<String>,
}

impl AltsChannelCredentialsBuilder {
    /// Adds an expected target service account. If any target service
    /// accounts are added, one of them must match the peer's service account
    /// for the handshake to succeed.
    pub fn add_target_service_account(mut self, service_account: impl Into<String>) -> Self {
        self.target_service_accounts.push(service_account.into());
        self
    }

    /// Enables untrusted ALTS for testing. When enabled, the credentials do not
    /// check whether ALTS is running on Google Cloud Platform, so the
    /// trustworthiness of the ALTS handshaker service cannot be guaranteed.
    pub fn enable_untrusted_alts_for_testing(mut self) -> Self {
        self.config.enable_untrusted_alts = true;
        self
    }

    /// Sets the address (`host:port`, or a gRPC target URI) of the ALTS
    /// handshaker service, instead of using the one provided by the metadata
    /// server. For testing only.
    pub fn handshaker_address_for_testing(mut self, address: impl Into<String>) -> Self {
        self.config.handshaker_address = HandshakerAddress::Custom(address.into());
        self
    }

    /// Builds the credentials.
    pub fn build(self) -> AltsChannelCredentials {
        AltsChannelCredentials {
            config: self.config,
            target_service_accounts: self.target_service_accounts,
        }
    }
}

/// ALTS connections are not considered valid for any authority other than the
/// one they were established for.
#[derive(Debug)]
struct AltsAuthorityValidator;

impl ValidateAuthority for AltsAuthorityValidator {}

#[async_trait]
impl ChannelCredentials for AltsChannelCredentials {
    fn info(&self) -> &ProtocolInfo {
        &ALTS_PROTO_INFO
    }

    fn get_call_credentials(&self, _: UnstableToken) -> Option<&Arc<dyn CallCredentials>> {
        None
    }

    async fn connect(
        &self,
        authority: &Authority,
        source: BoxEndpoint,
        _info: &ClientHandshakeInfo,
        runtime: &GrpcRuntime,
        _token: UnstableToken,
    ) -> Result<HandshakeOutput, String> {
        let side = Side::Client {
            target_name: authority.host_port_string(),
            target_service_accounts: self.target_service_accounts.clone(),
        };
        let (endpoint, security_info) =
            secure_endpoint(&self.config, source, side, runtime).await?;
        Ok(HandshakeOutput {
            endpoint: Box::new(endpoint),
            security_info,
            authority_validator: Box::new(AltsAuthorityValidator),
        })
    }
}
