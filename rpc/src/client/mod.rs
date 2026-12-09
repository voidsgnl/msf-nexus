//! Protocol-neutral RPC client facade.

use std::sync::Arc;

use crate::{
    errors::RpcResult,
    transport::RpcTransport,
    types::{RpcRequest, RpcResponse},
};

pub struct RpcClient<T: RpcTransport> {
    transport: Arc<T>,
}

impl<T: RpcTransport> RpcClient<T> {
    pub fn new(transport: Arc<T>) -> Self {
        Self { transport }
    }

    pub async fn call(&self, request: RpcRequest) -> RpcResult<RpcResponse> {
        self.transport.send(request).await
    }
}
