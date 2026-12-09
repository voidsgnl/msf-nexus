//! Typed allowlisted Framework module operations.

use secrecy::{ExposeSecret, SecretString};
use serde_json::{Map, Value};

use crate::{
    client::RpcClient,
    errors::{RpcError, RpcResult},
    transport::RpcTransport,
    types::{RpcParam, RpcRequest},
};

pub const ALLOWED_EXECUTE_MODULE: &str = "auxiliary/scanner/portscan/tcp";

pub async fn execute_allowlisted<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    rhosts: &str,
    rport: u16,
    threads: u32,
) -> RpcResult<Value> {
    let mut datastore = Map::new();
    datastore.insert("RHOSTS".to_owned(), Value::String(rhosts.to_owned()));
    datastore.insert("RPORT".to_owned(), Value::String(rport.to_string()));
    datastore.insert("THREADS".to_owned(), Value::String(threads.to_string()));

    let request = RpcRequest::new(
        "module.execute",
        vec![
            RpcParam::from(Value::String(ALLOWED_EXECUTE_MODULE.to_owned())),
            RpcParam::from(Value::Object(datastore)),
        ],
    )
    .with_token(token.expose_secret().to_owned());

    let response = client.call(request).await?;
    if response.value.get("error").and_then(Value::as_bool) == Some(true) {
        let message = response
            .value
            .get("error_message")
            .and_then(Value::as_str)
            .unwrap_or("Framework rejected the module operation.");
        return Err(RpcError::Framework(message.to_owned()));
    }
    if !response.value.is_object() {
        return Err(RpcError::Decode(
            "module.execute returned a non-object response.".into(),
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
        transport::RpcTransport,
        types::{RpcRequest, RpcResponse},
    };

    use super::*;

    struct ModuleTransport;

    impl RpcTransport for ModuleTransport {
        fn protocol(&self) -> RpcProtocol {
            RpcProtocol::MessagePack
        }

        async fn send(&self, request: RpcRequest) -> RpcResult<RpcResponse> {
            assert_eq!(request.method, "module.execute");
            assert_eq!(
                request.params[0].clone().into_value(),
                json!(ALLOWED_EXECUTE_MODULE)
            );
            Ok(RpcResponse {
                value: json!({"job_id": 42}),
            })
        }
    }

    #[tokio::test]
    async fn execute_portscan_is_allowlisted_and_normalizes_parameters() {
        let client = RpcClient::new(Arc::new(ModuleTransport));
        let token = SecretString::new("framework-token".to_owned().into());
        let result = execute_allowlisted(&client, &token, "10.20.0.10", 445, 4)
            .await
            .unwrap();
        assert_eq!(result["job_id"], 42);
    }
}
