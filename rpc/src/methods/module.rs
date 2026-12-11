//! Typed Metasploit Framework module discovery and execution RPC operations.

use secrecy::{ExposeSecret, SecretString};
use serde_json::{Map, Value};

use crate::{
    client::RpcClient,
    errors::{RpcError, RpcResult},
    transport::RpcTransport,
    types::{RpcParam, RpcRequest},
};

pub const ALLOWED_EXECUTE_MODULE: &str = "auxiliary/scanner/portscan/tcp";
pub const ALLOWED_EXECUTE_TYPE: &str = "auxiliary";
pub const ALLOWED_EXECUTE_NAME: &str = "scanner/portscan/tcp";
/// Fetch the Framework's module name catalog for the two non-payload categories
/// used by reconnaissance candidate matching.
pub async fn list<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    module_type: &str,
) -> RpcResult<Value> {
    let method = catalog_method(module_type)
        .ok_or_else(|| RpcError::Framework("Unsupported module catalog type.".to_owned()))?;
    let request = RpcRequest::new(method, Vec::new()).with_token(token.expose_secret().to_owned());
    let response = client.call(request).await?;
    if response.value.get("error").and_then(Value::as_bool) == Some(true) {
        let message = response
            .value
            .get("error_message")
            .and_then(Value::as_str)
            .unwrap_or("Framework returned an error without an error_message.");
        return Err(RpcError::Framework(format!("{method}: {message}")));
    }
    extract_modules(&response.value, method)
}

fn extract_modules(value: &Value, method: &str) -> RpcResult<Value> {
    let modules = value
        .get("modules")
        .and_then(Value::as_array)
        .cloned()
        .or_else(|| value.as_array().cloned())
        .ok_or_else(|| {
            RpcError::Decode(format!(
                "{method} returned an invalid module catalog; expected a modules array."
            ))
        })?;
    Ok(Value::Array(modules))
}

fn catalog_method(module_type: &str) -> Option<&'static str> {
    match module_type {
        "auxiliary" => Some("module.auxiliary"),
        "exploit" => Some("module.exploits"),
        "post" => Some("module.post"),
        "payload" => Some("module.payloads"),
        "encoder" => Some("module.encoders"),
        "nop" => Some("module.nops"),
        "evasion" => Some("module.evasion"),
        _ => None,
    }
}

async fn module_request<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    method: &str,
    params: Vec<RpcParam>,
) -> RpcResult<Value> {
    let request = RpcRequest::new(method, params).with_token(token.expose_secret().to_owned());
    let response = client.call(request).await?;
    if response.value.get("error").and_then(Value::as_bool) == Some(true) {
        let message = response
            .value
            .get("error_message")
            .and_then(Value::as_str)
            .unwrap_or("Framework returned an error without an error_message.");
        let error_class = response
            .value
            .get("error_class")
            .and_then(Value::as_str)
            .map(|class| format!(" ({class})"))
            .unwrap_or_default();
        return Err(RpcError::Framework(format!(
            "{method}{error_class}: {message}"
        )));
    }
    Ok(response.value)
}

pub async fn info<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    module_type: &str,
    name: &str,
) -> RpcResult<Value> {
    module_request(
        client,
        token,
        "module.info",
        vec![
            RpcParam::from(Value::String(module_type.to_owned())),
            RpcParam::from(Value::String(name.to_owned())),
        ],
    )
    .await
}

pub async fn options<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    module_type: &str,
    name: &str,
) -> RpcResult<Value> {
    module_request(
        client,
        token,
        "module.options",
        vec![
            RpcParam::from(Value::String(module_type.to_owned())),
            RpcParam::from(Value::String(name.to_owned())),
        ],
    )
    .await
}

pub async fn check<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    module_type: &str,
    name: &str,
    datastore: Map<String, Value>,
) -> RpcResult<Value> {
    module_request(
        client,
        token,
        "module.check",
        vec![
            RpcParam::from(Value::String(module_type.to_owned())),
            RpcParam::from(Value::String(name.to_owned())),
            RpcParam::from(Value::Object(datastore)),
        ],
    )
    .await
}

pub async fn execute<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    module_type: &str,
    name: &str,
    datastore: Map<String, Value>,
) -> RpcResult<Value> {
    module_request(
        client,
        token,
        "module.execute",
        vec![
            RpcParam::from(Value::String(module_type.to_owned())),
            RpcParam::from(Value::String(name.to_owned())),
            RpcParam::from(Value::Object(datastore)),
        ],
    )
    .await
}

/// Retrieve the native Framework payload compatibility list for an exploit module.
pub async fn compatible_payloads<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    module_name: &str,
) -> RpcResult<Value> {
    module_request(
        client,
        token,
        "module.compatible_payloads",
        vec![RpcParam::from(Value::String(module_name.to_owned()))],
    )
    .await
}

/// Retrieve payloads compatible with a specific exploit target index.
pub async fn target_compatible_payloads<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    module_name: &str,
    target: i64,
) -> RpcResult<Value> {
    module_request(
        client,
        token,
        "module.target_compatible_payloads",
        vec![
            RpcParam::from(Value::String(module_name.to_owned())),
            RpcParam::from(Value::Number(target.into())),
        ],
    )
    .await
}

/// Retrieve the asynchronous result for a Framework module run UUID.
pub async fn results<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    uuid: &str,
) -> RpcResult<Value> {
    module_request(
        client,
        token,
        "module.results",
        vec![RpcParam::from(Value::String(uuid.to_owned()))],
    )
    .await
}

/// Acknowledge a completed module run so Framework can release its result data.
pub async fn ack<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    uuid: &str,
) -> RpcResult<Value> {
    module_request(
        client,
        token,
        "module.ack",
        vec![RpcParam::from(Value::String(uuid.to_owned()))],
    )
    .await
}

pub async fn execute_allowlisted<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    rhosts: &str,
    rport: u16,
    threads: u32,
) -> RpcResult<Value> {
    execute_discovery_module(client, token, ALLOWED_EXECUTE_NAME, rhosts, rport, threads).await
}

/// Low-risk, read-only auxiliary scanner modules that may back workspace
/// operations. The set is intentionally limited to discovery/check modules so
/// dispatch stays aligned with the documented Safe Mode posture while still
/// covering more than TCP port scanning.
pub const DISCOVERY_MODULES: &[&str] = &[
    "scanner/portscan/tcp",
    "scanner/http/title",
    "scanner/http/http_options",
    "scanner/ssh/ssh_version",
    "scanner/ftp/ftp_version",
    "scanner/smb/smb_version",
    "scanner/misc/echov1_arg",
    "scanner/snmp/snmp_scanner",
];

/// Whether a module name belongs to the discovery operation allowlist.
pub fn is_discovery_module(module_name: &str) -> bool {
    DISCOVERY_MODULES.contains(&module_name)
}

/// Execute a named discovery module from the backend's explicit allowlist.
pub async fn execute_discovery_module<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    module_name: &str,
    rhosts: &str,
    rport: u16,
    threads: u32,
) -> RpcResult<Value> {
    if !is_discovery_module(module_name) {
        return Err(RpcError::Framework(
            "Unsupported discovery module.".to_owned(),
        ));
    }
    let mut datastore = Map::new();
    datastore.insert("RHOSTS".to_owned(), Value::String(rhosts.to_owned()));
    datastore.insert("PORTS".to_owned(), Value::String(rport.to_string()));
    datastore.insert("RPORT".to_owned(), Value::String(rport.to_string()));
    datastore.insert("THREADS".to_owned(), Value::String(threads.to_string()));

    let request = RpcRequest::new(
        "module.execute",
        vec![
            RpcParam::from(Value::String(ALLOWED_EXECUTE_TYPE.to_owned())),
            RpcParam::from(Value::String(module_name.to_owned())),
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

/// Generate a Framework payload artifact through the native
/// `module.generate_payload` RPC call. The payload name must be a Framework
/// payload module path (for example `windows/x64/meterpreter/reverse_tcp`) and
/// the datastore carries the required handler options such as LHOST/LPORT.
pub async fn generate_payload<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    payload_name: &str,
    datastore: Map<String, Value>,
) -> RpcResult<Value> {
    if payload_name.is_empty() || payload_name.len() > 512 {
        return Err(RpcError::Framework(
            "Payload name must be a non-empty Framework payload module path.".to_owned(),
        ));
    }
    module_request(
        client,
        token,
        "module.generate_payload",
        vec![
            RpcParam::from(Value::String(payload_name.to_owned())),
            RpcParam::from(Value::Object(datastore)),
        ],
    )
    .await
}

pub async fn execute_handler<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    payload: &str,
    lhost: &str,
    lport: u16,
) -> RpcResult<Value> {
    let mut datastore = Map::new();
    datastore.insert("Payload".to_owned(), Value::String(payload.to_owned()));
    datastore.insert("LHOST".to_owned(), Value::String(lhost.to_owned()));
    datastore.insert("LPORT".to_owned(), Value::String(lport.to_string()));

    let request = RpcRequest::new(
        "module.execute",
        vec![
            RpcParam::from(Value::String("exploit".to_owned())),
            RpcParam::from(Value::String("multi/handler".to_owned())),
            RpcParam::from(Value::Object(datastore)),
        ],
    )
    .with_token(token.expose_secret().to_owned());
    let response = client.call(request).await?;
    if response.value.get("error").and_then(Value::as_bool) == Some(true) {
        return Err(RpcError::Framework(
            "Framework rejected the handler operation.".to_owned(),
        ));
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
                json!(ALLOWED_EXECUTE_TYPE)
            );
            assert_eq!(
                request.params[1].clone().into_value(),
                json!(ALLOWED_EXECUTE_NAME)
            );
            let datastore = request.params[2].clone().into_value();
            assert_eq!(datastore["RHOSTS"], "10.20.0.10");
            assert_eq!(datastore["PORTS"], "445");
            assert_eq!(datastore["THREADS"], "4");
            Ok(RpcResponse {
                value: json!({"job_id": 42}),
            })
        }
    }

    #[test]
    fn catalog_response_extracts_framework_modules_array() {
        let response = json!({"modules": ["scanner/smb/smb_version", "scanner/http/title"]});
        let modules = extract_modules(&response, "module.auxiliary").unwrap();
        assert_eq!(modules.as_array().unwrap().len(), 2);
        assert_eq!(modules[0], "scanner/smb/smb_version");
    }

    #[test]
    fn catalog_response_rejects_missing_modules_array() {
        let error = extract_modules(&json!({"error": true}), "module.exploits")
            .expect_err("invalid catalog should be rejected");
        assert!(error.to_string().contains("module.exploits"));
    }

    #[tokio::test]
    async fn compatible_payload_queries_use_framework_rpc_parameters() {
        struct PayloadTransport;
        impl RpcTransport for PayloadTransport {
            fn protocol(&self) -> RpcProtocol {
                RpcProtocol::MessagePack
            }

            async fn send(&self, request: RpcRequest) -> RpcResult<RpcResponse> {
                match request.method.as_str() {
                    "module.compatible_payloads" => {
                        assert_eq!(
                            request.params[0].clone().into_value(),
                            json!("windows/smb/example")
                        );
                        Ok(RpcResponse {
                            value: json!({"payloads": ["windows/x64/meterpreter/reverse_tcp"]}),
                        })
                    }
                    "module.target_compatible_payloads" => {
                        assert_eq!(
                            request.params[0].clone().into_value(),
                            json!("windows/smb/example")
                        );
                        assert_eq!(request.params[1].clone().into_value(), json!(2));
                        Ok(RpcResponse {
                            value: json!({"payloads": ["windows/x64/shell/reverse_tcp"]}),
                        })
                    }
                    _ => Err(crate::errors::RpcError::Protocol(
                        "Unexpected compatible payload RPC method.".into(),
                    )),
                }
            }
        }

        let client = RpcClient::new(Arc::new(PayloadTransport));
        let token = SecretString::new("framework-token".to_owned().into());
        let compatible = compatible_payloads(&client, &token, "windows/smb/example")
            .await
            .unwrap();
        assert_eq!(
            compatible["payloads"][0],
            "windows/x64/meterpreter/reverse_tcp"
        );
        let targeted = target_compatible_payloads(&client, &token, "windows/smb/example", 2)
            .await
            .unwrap();
        assert_eq!(targeted["payloads"][0], "windows/x64/shell/reverse_tcp");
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

    #[tokio::test]
    async fn execute_handler_is_typed_and_bounded() {
        struct HandlerTransport;
        impl RpcTransport for HandlerTransport {
            fn protocol(&self) -> RpcProtocol {
                RpcProtocol::MessagePack
            }
            async fn send(&self, request: RpcRequest) -> RpcResult<RpcResponse> {
                assert_eq!(request.method, "module.execute");
                assert_eq!(request.params[0].clone().into_value(), json!("exploit"));
                assert_eq!(
                    request.params[1].clone().into_value(),
                    json!("multi/handler")
                );
                Ok(RpcResponse {
                    value: json!({"job_id": 84}),
                })
            }
        }
        let client = RpcClient::new(Arc::new(HandlerTransport));
        let token = SecretString::new("framework-token".to_owned().into());
        let result = execute_handler(
            &client,
            &token,
            "windows/meterpreter/reverse_https",
            "10.20.0.1",
            8443,
        )
        .await
        .unwrap();
        assert_eq!(result["job_id"], 84);
    }
}
