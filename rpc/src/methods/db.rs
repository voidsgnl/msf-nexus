//! Typed database and workspace methods for Metasploit Framework RPC.

use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;

use crate::{
    client::RpcClient,
    errors::{RpcError, RpcResult},
    transport::RpcTransport,
    types::{RpcParam, RpcRequest},
};

async fn db_call<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    method: &'static str,
    params: Vec<RpcParam>,
) -> RpcResult<Value> {
    let request = RpcRequest::new(method, params).with_token(token.expose_secret().to_owned());
    let response = client.call(request).await?;
    if response.value.get("error").and_then(Value::as_bool) == Some(true) {
        let message = response
            .value
            .get("error_message")
            .and_then(Value::as_str)
            .unwrap_or("Metasploit database RPC request failed.");
        return Err(RpcError::Framework(message.to_owned()));
    }
    if !response.value.is_object() {
        return Err(RpcError::Decode(format!(
            "{method} returned a non-object response."
        )));
    }
    Ok(response.value)
}

fn require_success(method: &str, value: Value) -> RpcResult<Value> {
    if value.get("result").and_then(Value::as_str) == Some("success") {
        Ok(value)
    } else {
        Err(RpcError::Framework(format!(
            "Metasploit rejected {method}."
        )))
    }
}

/// Return the Framework database connection status.
pub async fn status<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
) -> RpcResult<Value> {
    db_call(client, token, "db.status", Vec::new()).await
}

/// Return all Framework workspaces and their metadata.
pub async fn workspaces<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
) -> RpcResult<Value> {
    db_call(client, token, "db.workspaces", Vec::new()).await
}

/// Return the Framework's currently selected workspace.
pub async fn current_workspace<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
) -> RpcResult<Value> {
    db_call(client, token, "db.current_workspace", Vec::new()).await
}

/// Return hosts recorded in the active Framework database workspace.
pub async fn hosts<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
) -> RpcResult<Value> {
    // RPC_Db#rpc_hosts expects an options hash, even when no filters are used.
    db_call(
        client,
        token,
        "db.hosts",
        vec![RpcParam::from(serde_json::json!({}))],
    )
    .await
}

/// Return services recorded in the active Framework database workspace.
pub async fn services<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
) -> RpcResult<Value> {
    // RPC_Db#rpc_services expects an options hash, even when no filters are used.
    db_call(
        client,
        token,
        "db.services",
        vec![RpcParam::from(serde_json::json!({}))],
    )
    .await
}

/// Create a Framework workspace by name.
pub async fn add_workspace<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    name: &str,
) -> RpcResult<Value> {
    let result = db_call(
        client,
        token,
        "db.add_workspace",
        vec![RpcParam::from(Value::String(name.to_owned()))],
    )
    .await?;
    require_success("db.add_workspace", result)
}

/// Select a Framework workspace by name.
pub async fn set_workspace<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    name: &str,
) -> RpcResult<Value> {
    let result = db_call(
        client,
        token,
        "db.set_workspace",
        vec![RpcParam::from(Value::String(name.to_owned()))],
    )
    .await?;
    require_success("db.set_workspace", result)
}

/// Delete a Framework workspace by name.
pub async fn del_workspace<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    name: &str,
) -> RpcResult<Value> {
    let result = db_call(
        client,
        token,
        "db.del_workspace",
        vec![RpcParam::from(Value::String(name.to_owned()))],
    )
    .await?;
    require_success("db.del_workspace", result)
}

/// Return credential records stored in the active Framework database workspace.
pub async fn creds<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
) -> RpcResult<Value> {
    db_call(
        client,
        token,
        "db.creds",
        vec![RpcParam::from(serde_json::json!({}))],
    )
    .await
}

/// Return loot metadata stored in the active Framework database workspace.
pub async fn loots<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
) -> RpcResult<Value> {
    db_call(
        client,
        token,
        "db.loots",
        vec![RpcParam::from(serde_json::json!({}))],
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use secrecy::SecretString;
    use serde_json::json;

    use crate::{
        client::RpcClient,
        config::RpcProtocol,
        errors::{RpcError, RpcResult},
        transport::RpcTransport,
        types::{RpcRequest, RpcResponse},
    };

    use super::*;

    struct WorkspaceTransport {
        requests: Mutex<Vec<RpcRequest>>,
    }

    impl RpcTransport for WorkspaceTransport {
        fn protocol(&self) -> RpcProtocol {
            RpcProtocol::MessagePack
        }

        async fn send(&self, request: RpcRequest) -> RpcResult<RpcResponse> {
            let method = request.method.clone();
            self.requests.lock().unwrap().push(request);
            let value = match method.as_str() {
                "db.status" => json!({"driver": "postgresql", "db": "msf"}),
                "db.workspaces" => json!({"workspaces": [{"id": 1, "name": "default"}]}),
                "db.current_workspace" => json!({"workspace": "default", "workspace_id": 1}),
                "db.hosts" => json!({"hosts": []}),
                "db.services" => json!({"services": []}),
                "db.creds" => json!({"creds": [{"user": "tester", "host": "192.0.2.10"}]}),
                "db.loots" => json!({"loots": [{"name": "evidence.txt", "host": "192.0.2.10"}]}),
                "db.add_workspace" | "db.set_workspace" | "db.del_workspace" => {
                    json!({"result": "success"})
                }
                _ => return Err(RpcError::Protocol("Unexpected database RPC method.".into())),
            };
            Ok(RpcResponse { value })
        }
    }

    #[tokio::test]
    async fn workspace_methods_use_standard_framework_rpc_names_and_parameters() {
        let transport = Arc::new(WorkspaceTransport {
            requests: Mutex::new(Vec::new()),
        });
        let client = RpcClient::new(transport.clone());
        let token = SecretString::new("framework-token".to_owned().into());

        assert_eq!(
            status(&client, &token).await.unwrap()["driver"],
            "postgresql"
        );
        assert_eq!(
            workspaces(&client, &token).await.unwrap()["workspaces"][0]["name"],
            "default"
        );
        assert_eq!(
            current_workspace(&client, &token).await.unwrap()["workspace"],
            "default"
        );
        assert_eq!(
            hosts(&client, &token).await.unwrap()["hosts"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        assert_eq!(
            services(&client, &token).await.unwrap()["services"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        assert_eq!(
            creds(&client, &token).await.unwrap()["creds"][0]["user"],
            "tester"
        );
        assert_eq!(
            loots(&client, &token).await.unwrap()["loots"][0]["name"],
            "evidence.txt"
        );
        add_workspace(&client, &token, "assessment_one")
            .await
            .unwrap();
        set_workspace(&client, &token, "assessment_one")
            .await
            .unwrap();
        del_workspace(&client, &token, "assessment_one")
            .await
            .unwrap();

        let requests = transport.requests.lock().unwrap();
        assert_eq!(
            requests
                .iter()
                .map(|request| request.method.as_str())
                .collect::<Vec<_>>(),
            vec![
                "db.status",
                "db.workspaces",
                "db.current_workspace",
                "db.hosts",
                "db.services",
                "db.creds",
                "db.loots",
                "db.add_workspace",
                "db.set_workspace",
                "db.del_workspace",
            ]
        );
        for index in 3..=6 {
            assert_eq!(requests[index].params.len(), 1);
            assert_eq!(requests[index].params[0].clone().into_value(), json!({}));
        }
        assert_eq!(
            requests[7].params[0].clone().into_value(),
            json!("assessment_one")
        );
        assert_eq!(
            requests[8].params[0].clone().into_value(),
            json!("assessment_one")
        );
        assert_eq!(
            requests[9].params[0].clone().into_value(),
            json!("assessment_one")
        );
    }

    #[tokio::test]
    async fn failed_workspace_mutations_are_not_reported_as_success() {
        struct FailedTransport;
        impl RpcTransport for FailedTransport {
            fn protocol(&self) -> RpcProtocol {
                RpcProtocol::MessagePack
            }
            async fn send(&self, _request: RpcRequest) -> RpcResult<RpcResponse> {
                Ok(RpcResponse {
                    value: json!({"result": "failed"}),
                })
            }
        }
        let client = RpcClient::new(Arc::new(FailedTransport));
        let token = SecretString::new("framework-token".to_owned().into());
        assert!(matches!(
            add_workspace(&client, &token, "not_created").await,
            Err(RpcError::Framework(_))
        ));
    }
}
