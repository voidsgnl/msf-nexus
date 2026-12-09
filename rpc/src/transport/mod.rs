//! Wire-protocol adapters. Each adapter owns its encoding and decoding.
//!
//! The protocol must be selected from deployment configuration; never infer it
//! from the URL, response body, or a failed request.

pub mod msgpack;

use crate::{
    config::RpcProtocol,
    errors::RpcResult,
    types::{RpcRequest, RpcResponse},
};

#[allow(async_fn_in_trait)]
pub trait RpcTransport: Send + Sync {
    fn protocol(&self) -> RpcProtocol;

    /// Send one request to the configured Framework endpoint.
    ///
    /// Implementations must enforce the configured timeout, avoid logging
    /// credentials/tokens, and return decoded protocol-neutral responses.
    async fn send(&self, request: RpcRequest) -> RpcResult<RpcResponse>;
}
