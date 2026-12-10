//! Read-only Framework inventory methods.

use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;

use crate::{
    client::RpcClient,
    errors::{RpcError, RpcResult},
    transport::RpcTransport,
    types::{RpcParam, RpcRequest},
};

async fn inventory_call<'a, T: RpcTransport>(
    client: &'a RpcClient<T>,
    token: &'a SecretString,
    method: &'static str,
) -> RpcResult<Value> {
    let request = RpcRequest::new(method, Vec::new()).with_token(token.expose_secret().to_owned());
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
        return Err(RpcError::Decode(format!(
            "{method} returned a non-object response."
        )));
    }

    Ok(response.value)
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

pub async fn stop_session<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    session_id: u32,
) -> RpcResult<Value> {
    let request = RpcRequest::new(
        "session.stop",
        vec![RpcParam::from(serde_json::json!(session_id))],
    )
    .with_token(token.expose_secret().to_owned());
    let response = client.call(request).await?;
    if response.value.get("error").and_then(Value::as_bool) == Some(true) {
        let message = response
            .value
            .get("error_message")
            .and_then(Value::as_str)
            .unwrap_or("Framework rejected the session stop request.");
        return Err(RpcError::Framework(message.to_owned()));
    }
    if !response.value.is_object() {
        return Err(RpcError::Decode(
            "session.stop returned a non-object response.".to_owned(),
        ));
    }
    Ok(response.value)
}

pub async fn stop_job<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    job_id: &str,
) -> RpcResult<Value> {
    let request = RpcRequest::new("job.stop", vec![RpcParam::from(serde_json::json!(job_id))])
        .with_token(token.expose_secret().to_owned());
    let response = client.call(request).await?;
    if response.value.get("error").and_then(Value::as_bool) == Some(true) {
        return Err(RpcError::Framework(
            "Framework rejected the job stop request.".to_owned(),
        ));
    }
    if !response.value.is_object() {
        return Err(RpcError::Decode(
            "job.stop returned a non-object response.".to_owned(),
        ));
    }
    Ok(response.value)
}

/// Inspect one Framework background job using job.info.
pub async fn job_info<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    job_id: &str,
) -> RpcResult<Value> {
    let request = RpcRequest::new("job.info", vec![RpcParam::from(serde_json::json!(job_id))])
        .with_token(token.expose_secret().to_owned());
    let response = client.call(request).await?;
    if response.value.get("error").and_then(Value::as_bool) == Some(true) {
        return Err(RpcError::Framework(
            "Framework rejected the job.info request.".to_owned(),
        ));
    }
    if !response.value.is_object() {
        return Err(RpcError::Decode(
            "job.info returned a non-object response.".to_owned(),
        ));
    }
    Ok(response.value)
}

/// Read output from an interactive Framework session.
pub async fn interactive_read<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    session_id: u32,
) -> RpcResult<Value> {
    let request = RpcRequest::new(
        "session.interactive_read",
        vec![RpcParam::from(serde_json::json!(session_id))],
    )
    .with_token(token.expose_secret().to_owned());
    let response = client.call(request).await?;
    if response.value.get("error").and_then(Value::as_bool) == Some(true) {
        return Err(RpcError::Framework(
            response
                .value
                .get("error_message")
                .and_then(Value::as_str)
                .unwrap_or("Framework rejected the session read request.")
                .to_owned(),
        ));
    }
    if !response.value.is_object() {
        return Err(RpcError::Decode(
            "session.interactive_read returned a non-object response.".to_owned(),
        ));
    }
    Ok(response.value)
}

/// Write operator input to an interactive Framework session.
pub async fn interactive_write<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    session_id: u32,
    data: &str,
) -> RpcResult<Value> {
    let request = RpcRequest::new(
        "session.interactive_write",
        vec![
            RpcParam::from(serde_json::json!(session_id)),
            RpcParam::from(serde_json::json!(data)),
        ],
    )
    .with_token(token.expose_secret().to_owned());
    let response = client.call(request).await?;
    if response.value.get("error").and_then(Value::as_bool) == Some(true) {
        return Err(RpcError::Framework(
            response
                .value
                .get("error_message")
                .and_then(Value::as_str)
                .unwrap_or("Framework rejected the session input.")
                .to_owned(),
        ));
    }
    if !response.value.is_object() {
        return Err(RpcError::Decode(
            "session.interactive_write returned a non-object response.".to_owned(),
        ));
    }
    Ok(response.value)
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

    #[tokio::test]
    async fn stops_a_specific_session_with_typed_parameters() {
        struct StopTransport;
        impl RpcTransport for StopTransport {
            fn protocol(&self) -> RpcProtocol {
                RpcProtocol::MessagePack
            }
            async fn send(&self, request: RpcRequest) -> RpcResult<RpcResponse> {
                assert_eq!(request.method, "session.stop");
                assert_eq!(request.params[0].clone().into_value(), json!(7));
                Ok(RpcResponse {
                    value: json!({"result": "success"}),
                })
            }
        }
        let client = RpcClient::new(Arc::new(StopTransport));
        let token = SecretString::new("framework-token".to_owned().into());
        let result = stop_session(&client, &token, 7).await.unwrap();
        assert_eq!(result["result"], "success");
    }

    #[tokio::test]
    async fn stops_a_specific_job_with_typed_parameters() {
        struct StopJobTransport;
        impl RpcTransport for StopJobTransport {
            fn protocol(&self) -> RpcProtocol {
                RpcProtocol::MessagePack
            }
            async fn send(&self, request: RpcRequest) -> RpcResult<RpcResponse> {
                assert_eq!(request.method, "job.stop");
                assert_eq!(request.params[0].clone().into_value(), json!("42"));
                Ok(RpcResponse {
                    value: json!({"result": "success"}),
                })
            }
        }
        let client = RpcClient::new(Arc::new(StopJobTransport));
        let token = SecretString::new("framework-token".to_owned().into());
        let result = stop_job(&client, &token, "42").await.unwrap();
        assert_eq!(result["result"], "success");
    }
}

/// Read output from an interactive Framework session.
pub async fn interactive_read<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    session_id: u32,
) -> RpcResult<Value> {
    let request = RpcRequest::new(
        "session.interactive_read",
        vec![RpcParam::from(serde_json::json!(session_id))],
    )
    .with_token(token.expose_secret().to_owned());
    let response = client.call(request).await?;
    if response.value.get("error").and_then(Value::as_bool) == Some(true) {
        return Err(RpcError::Framework(
            response
                .value
                .get("error_message")
                .and_then(Value::as_str)
                .unwrap_or("Framework rejected the session read request.")
                .to_owned(),
        ));
    }
    if !response.value.is_object() {
        return Err(RpcError::Decode(
            "session.interactive_read returned a non-object response.".to_owned(),
        ));
    }
    Ok(response.value)
}

/// Write operator input to an interactive Framework session.
pub async fn interactive_write<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    session_id: u32,
    data: &str,
) -> RpcResult<Value> {
    let request = RpcRequest::new(
        "session.interactive_write",
        vec![
            RpcParam::from(serde_json::json!(session_id)),
            RpcParam::from(serde_json::json!(data)),
        ],
    )
    .with_token(token.expose_secret().to_owned());
    let response = client.call(request).await?;
    if response.value.get("error").and_then(Value::as_bool) == Some(true) {
        return Err(RpcError::Framework(
            response
                .value
                .get("error_message")
                .and_then(Value::as_str)
                .unwrap_or("Framework rejected the session input.")
                .to_owned(),
        ));
    }
    if !response.value.is_object() {
        return Err(RpcError::Decode(
            "session.interactive_write returned a non-object response.".to_owned(),
        ));
    }
    Ok(response.value)
}
