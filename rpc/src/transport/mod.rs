//! Wire-protocol adapters. Each adapter owns its encoding and decoding.
//!
//! The protocol must be selected from deployment configuration; never infer it
//! from the URL, response body, or a failed request.

use crate::{errors::RpcResult, types::{RpcRequest, RpcResponse}};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportProtocol {
    MessagePack,
    JsonRpc,
}

pub trait RpcTransport: Send + Sync {
    fn protocol(&self) -> TransportProtocol;

    /// Send one request to the configured Framework endpoint.
    ///
    /// Implementations must enforce the configured timeout, avoid logging
    /// credentials/tokens, and return decoded protocol-neutral responses.
    async fn send(&self, request: RpcRequest) -> RpcResult<RpcResponse>;
}
