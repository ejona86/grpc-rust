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

//! Server-side ALTS [`ServerCredentials`].

use grpc::__unstable::UnstableToken;
use grpc::__unstable::credentials::server::HandshakeOutput;
use grpc::__unstable::rt::BoxEndpoint;
use grpc::credentials::ProtocolInfo;
use grpc::credentials::ServerCredentials;
use grpc::rt::GrpcRuntime;

use crate::ALTS_PROTO_INFO;
use crate::common::AltsConfig;
use crate::common::HandshakerAddress;
use crate::common::secure_endpoint;
use crate::handshaker::Side;

/// gRPC [`ServerCredentials`] that secure connections using ALTS.
///
/// ALTS is only supported on Google Cloud Platform: connections fail if the
/// process is not running on GCP, unless
/// [`AltsServerCredentialsBuilder::enable_untrusted_alts_for_testing`] is
/// used.
#[derive(Debug, Clone)]
pub struct AltsServerCredentials {
    config: AltsConfig,
}

impl AltsServerCredentials {
    /// Creates ALTS server credentials with the default configuration.
    pub fn new() -> Self {
        Self::builder().build()
    }

    /// Returns a builder for configuring ALTS server credentials.
    pub fn builder() -> AltsServerCredentialsBuilder {
        AltsServerCredentialsBuilder {
            config: AltsConfig::new(),
        }
    }
}

impl Default for AltsServerCredentials {
    fn default() -> Self {
        Self::new()
    }
}

/// A builder for [`AltsServerCredentials`].
#[derive(Debug, Clone)]
pub struct AltsServerCredentialsBuilder {
    config: AltsConfig,
}

impl AltsServerCredentialsBuilder {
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
    pub fn build(self) -> AltsServerCredentials {
        AltsServerCredentials {
            config: self.config,
        }
    }
}

#[grpc::async_trait]
impl ServerCredentials for AltsServerCredentials {
    fn info(&self) -> &ProtocolInfo {
        &ALTS_PROTO_INFO
    }

    async fn accept(
        &self,
        source: BoxEndpoint,
        runtime: GrpcRuntime,
        _token: UnstableToken,
    ) -> Result<HandshakeOutput, String> {
        let (endpoint, security) =
            secure_endpoint(&self.config, source, Side::Server, &runtime).await?;
        Ok(HandshakeOutput {
            endpoint: Box::new(endpoint),
            security,
        })
    }
}
