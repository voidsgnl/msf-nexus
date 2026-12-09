//! Read-only Framework inventory methods.

use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;

use crate::{
    client::RpcClient,
    errors::{RpcError, RpcResult},
    transport::RpcTransport,
    types::RpcRequest,
};

fn inventory_call<'a, T: RpcTransport>(
    client: &'a RpcClient<T>,
    token: &'a SecretString,
    method: &'static str,
) -> impl std::future::Future<Output = RpcResult<Value>> + 'a {
    async move {
        let request =
            RpcRequest::new(method, Vec::new()).with_token(token.expose_secret().to_owned());
        let response = client.call(request).await?;

        if response.value.get("error").and_then(Value::as_bool) == Some(true) {
            let message = response
                .value
                .get("error_message")
                .and_then(Value::as_str)
                .unwrap_or("Framework rejected the inventory request.");
            return Err(RpcError::Framework(message.to_owned()));
        }
        if !response.value.is_object() {
            return Err(RpcError::Decode(
                format!("{method} returned a non-object response.").into(),
            ));
        }

        Ok(response.value)
    }
}

/// List active Framework sessions.
pub async fn sessions<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
) -> RpcResult<Value> {
    inventory_call(client, token, "session.list").await
}

/// List Framework jobs.
pub async fn jobs<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
) -> RpcResult<Value> {
    inventory_call(client, token, "job.list").await
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use crate::{
        config::RpcProtocol,
        errors::{RpcError, RpcResult},
        transport::RpcTransport,
        types::{RpcRequest, RpcResponse},
    };

    use super::*;

    struct InventoryTransport;

    impl RpcTransport for InventoryTransport {
        fn protocol(&self) -> RpcProtocol {
            RpcProtocol::MessagePack
        }

        async fn send(&self, request: RpcRequest) -> RpcResult<RpcResponse> {
            let value = match request.method.as_str() {
                "session.list" => json!({
                    "1": {"type": "meterpreter", "tunnel_local": "127.0.0.1:4444"}
                }),
                "job.list" => json!({
                    "1": "Payload Handler"
                }),
                "job.invalid" => json!({
                    "error": true,
                    "error_message": "invalid inventory request"
                }),
                _ => return Err(RpcError::Protocol("Unexpected inventory method.".into())),
            };
            Ok(RpcResponse { value })
        }
    }

    #[tokio::test]
    async fn lists_sessions_and_jobs_with_the_authenticated_token() {
        let client = RpcClient::new(Arc::new(InventoryTransport));
        let token = SecretString::new("framework-token".to_owned().into());

        let sessions = sessions(&client, &token).await.unwrap();
        assert_eq!(sessions["1"]["type"], "meterpreter");

        let jobs = jobs(&client, &token).await.unwrap();
        assert_eq!(jobs["1"], "Payload Handler");
    }
}
