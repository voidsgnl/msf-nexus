//! Read-only core information methods.

use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;

use crate::{
    client::RpcClient,
    errors::{RpcError, RpcResult},
    transport::RpcTransport,
    types::RpcRequest,
};

/// Read Framework and Ruby version information from the connected instance.
pub async fn version<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
) -> RpcResult<Value> {
    let request =
        RpcRequest::new("core.version", Vec::new()).with_token(token.expose_secret().to_owned());

    let response = client.call(request).await?;

    if response.value.get("error").and_then(Value::as_bool) == Some(true) {
        let message = response
            .value
            .get("error_message")
            .and_then(Value::as_str)
            .unwrap_or("Framework rejected the core.version request.");

        return Err(RpcError::Framework(message.to_owned()));
    }

    if !response.value.is_object() {
        return Err(RpcError::Decode(
            "core.version returned a non-object response.".into(),
        ));
    }

    Ok(response.value)
}
