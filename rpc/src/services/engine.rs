//! Read-only Framework engine information service.

use secrecy::SecretString;
use serde_json::Value;

use crate::{
    client::RpcClient,
    errors::RpcResult,
    methods,
    transport::RpcTransport,
};

/// Retrieve version metadata from the real connected Framework instance.
pub async fn version<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
) -> RpcResult<Value> {
    methods::core::version(client, token).await
}
