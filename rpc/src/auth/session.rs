//! In-memory Framework RPC token lifecycle.
//!
//! Tokens are held behind an async lock, are never exposed through accessors,
//! and are cleared locally before a logout request is sent.

use std::sync::Arc;

use secrecy::SecretString;
use serde_json::{Map, Value};
use tokio::sync::{Mutex, RwLock};

use crate::{
    client::RpcClient,
    errors::{RpcError, RpcResult},
    methods,
    transport::RpcTransport,
};

pub struct FrameworkSession<T: RpcTransport> {
    client: Arc<RpcClient<T>>,
    token: RwLock<Option<SecretString>>,
    operation: Mutex<()>,
}

impl<T: RpcTransport> FrameworkSession<T> {
    pub fn new(client: Arc<RpcClient<T>>) -> Self {
        Self {
            client,
            token: RwLock::new(None),
            operation: Mutex::new(()),
        }
    }

    /// Initialize a session from a token provisioned by trusted server config.
    pub fn with_existing_token(client: Arc<RpcClient<T>>, token: SecretString) -> Self {
        Self {
            client,
            token: RwLock::new(Some(token)),
            operation: Mutex::new(()),
        }
    }

    pub async fn is_authenticated(&self) -> bool {
        self.token.read().await.is_some()
    }

    /// Authenticate to Framework and retain its token only in server memory.
    pub async fn login(
        &self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> RpcResult<()> {
        let _operation = self.operation.lock().await;
        let token = methods::auth::login(&self.client, username, password).await?;
        *self.token.write().await = Some(token);
        Ok(())
    }

    /// Clear the local token even if the remote logout request fails.
    pub async fn logout(&self) -> RpcResult<()> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .write()
            .await
            .take()
            .ok_or(RpcError::Authentication)?;

        methods::auth::logout(&self.client, &token).await
    }

    /// Retrieve version metadata using the retained Framework token.
    pub async fn version(&self) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;

        methods::core::version(&self.client, &token).await
    }

    /// Retrieve the read-only Framework session inventory.
    pub async fn sessions(&self) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;

        methods::inventory::sessions(&self.client, &token).await
    }

    /// Retrieve the read-only Framework job inventory.
    pub async fn jobs(&self) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;

        methods::inventory::jobs(&self.client, &token).await
    }

    /// Query Framework database connection status.
    pub async fn db_status(&self) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::db::status(&self.client, &token).await
    }

    /// List workspaces registered in the Framework database.
    pub async fn db_workspaces(&self) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::db::workspaces(&self.client, &token).await
    }

    /// Read the Framework's currently selected database workspace.
    pub async fn db_current_workspace(&self) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::db::current_workspace(&self.client, &token).await
    }

    /// Select the Framework workspace and enqueue a generated reconnaissance command
    /// while holding one RPC operation lock, preventing workspace-switch interleaving.
    pub async fn execute_recon_in_workspace(
        &self,
        workspace: &str,
        command: &str,
    ) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::db::set_workspace(&self.client, &token, workspace).await?;
        let created = methods::console::create(&self.client, &token).await?;
        let console_id = created
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| {
                created
                    .get("id")
                    .and_then(Value::as_i64)
                    .map(|id| id.to_string())
            })
            .ok_or_else(|| {
                RpcError::Decode("console.create returned no console identifier.".to_owned())
            })?;
        if let Err(error) =
            methods::console::write(&self.client, &token, &console_id, &format!("{command}\\n"))
                .await
        {
            let _ = methods::console::destroy(&self.client, &token, &console_id).await;
            return Err(error);
        }
        Ok(serde_json::json!({"console_id": console_id}))
    }

    /// Retrieve the Framework auxiliary and exploit module catalogs atomically.
    pub async fn module_catalog(&self) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        let mut catalogs = serde_json::Map::new();
        for module_type in [
            "auxiliary",
            "exploit",
            "post",
            "payload",
            "encoder",
            "nop",
            "evasion",
        ] {
            let catalog = methods::module::list(&self.client, &token, module_type).await?;
            catalogs.insert(module_type.to_owned(), catalog);
        }
        Ok(Value::Object(catalogs))
    }

    /// Retrieve the native module catalog for one Framework module type.
    pub async fn module_list(&self, module_type: &str) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::module::list(&self.client, &token, module_type).await
    }

    /// Retrieve metadata for a module installed in the connected Framework.
    pub async fn module_info(&self, module_type: &str, name: &str) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::module::info(&self.client, &token, module_type, name).await
    }

    /// Retrieve the live option schema for a Framework module.
    pub async fn module_options(&self, module_type: &str, name: &str) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::module::options(&self.client, &token, module_type, name).await
    }

    /// Run the Framework's native module check operation.
    pub async fn module_check(
        &self,
        module_type: &str,
        name: &str,
        datastore: Map<String, Value>,
    ) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::module::check(&self.client, &token, module_type, name, datastore).await
    }

    /// Execute a selected Framework module with its supplied datastore.
    pub async fn module_execute(
        &self,
        module_type: &str,
        name: &str,
        datastore: Map<String, Value>,
    ) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::module::execute(&self.client, &token, module_type, name, datastore).await
    }

    /// Retrieve payloads compatible with an exploit module.
    pub async fn module_compatible_payloads(&self, module_name: &str) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::module::compatible_payloads(&self.client, &token, module_name).await
    }

    /// Retrieve payloads compatible with one exploit target index.
    pub async fn module_target_compatible_payloads(
        &self,
        module_name: &str,
        target: i64,
    ) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::module::target_compatible_payloads(&self.client, &token, module_name, target).await
    }

    /// Retrieve the asynchronous result of a Framework module run.
    pub async fn module_results(&self, uuid: &str) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::module::results(&self.client, &token, uuid).await
    }

    /// Acknowledge a completed Framework module run and release its result buffer.
    pub async fn module_ack(&self, uuid: &str) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::module::ack(&self.client, &token, uuid).await
    }

    pub async fn console_create(&self) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::console::create(&self.client, &token).await
    }

    pub async fn console_read(&self, console_id: &str) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::console::read(&self.client, &token, console_id).await
    }

    pub async fn console_write(&self, console_id: &str, data: &str) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::console::write(&self.client, &token, console_id, data).await
    }

    pub async fn console_destroy(&self, console_id: &str) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::console::destroy(&self.client, &token, console_id).await
    }

    /// Read buffered output from a live interactive Framework session.
    pub async fn session_interactive_read(&self, session_id: u32) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::inventory::interactive_read(&self.client, &token, session_id).await
    }

    /// Send input to a live interactive Framework session.
    pub async fn session_interactive_write(&self, session_id: u32, data: &str) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::inventory::interactive_write(&self.client, &token, session_id, data).await
    }

    /// Read sessions, jobs, hosts and services under one workspace-selection lock.
    pub async fn workspace_inventory(&self) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        let sessions = methods::inventory::sessions(&self.client, &token)
            .await
            .map_err(|error| RpcError::Framework(format!("session.list: {error}")))?;
        let jobs = methods::inventory::jobs(&self.client, &token)
            .await
            .map_err(|error| RpcError::Framework(format!("job.list: {error}")))?;
        let hosts = methods::db::hosts(&self.client, &token)
            .await
            .map_err(|error| RpcError::Framework(format!("db.hosts: {error}")))?;
        let services = methods::db::services(&self.client, &token)
            .await
            .map_err(|error| RpcError::Framework(format!("db.services: {error}")))?;
        let sessions = sessions.get("sessions").cloned().ok_or_else(|| {
            RpcError::Decode("session.list returned no session inventory.".to_owned())
        })?;
        let jobs = jobs
            .get("jobs")
            .cloned()
            .ok_or_else(|| RpcError::Decode("job.list returned no job inventory.".to_owned()))?;
        let hosts = hosts
            .get("hosts")
            .cloned()
            .ok_or_else(|| RpcError::Decode("db.hosts returned no host inventory.".to_owned()))?;
        let services = services.get("services").cloned().ok_or_else(|| {
            RpcError::Decode("db.services returned no service inventory.".to_owned())
        })?;
        if !sessions.is_object() || !jobs.is_object() || !hosts.is_array() || !services.is_array() {
            return Err(RpcError::Decode(
                "Framework returned an invalid workspace inventory shape.".to_owned(),
            ));
        }
        Ok(serde_json::json!({
            "sessions": sessions,
            "jobs": jobs,
            "hosts": hosts,
            "services": services,
        }))
    }

    /// Select a Framework workspace and retrieve its host/service inventory atomically.
    pub async fn db_host_inventory_in_workspace(&self, workspace: &str) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::db::set_workspace(&self.client, &token, workspace).await?;
        let hosts = methods::db::hosts(&self.client, &token).await?;
        let services = methods::db::services(&self.client, &token).await?;
        let hosts = hosts
            .get("hosts")
            .cloned()
            .ok_or_else(|| RpcError::Decode("db.hosts returned no host inventory.".to_owned()))?;
        let services = services.get("services").cloned().ok_or_else(|| {
            RpcError::Decode("db.services returned no service inventory.".to_owned())
        })?;
        if !hosts.is_array() || !services.is_array() {
            return Err(RpcError::Decode(
                "Framework returned an invalid host/service inventory shape.".to_owned(),
            ));
        }
        Ok(serde_json::json!({"hosts": hosts, "services": services}))
    }

    /// Read host and service inventory under one workspace-selection lock.
    pub async fn db_host_inventory(&self) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        let hosts = methods::db::hosts(&self.client, &token).await?;
        let services = methods::db::services(&self.client, &token).await?;
        Ok(serde_json::json!({
            "hosts": hosts.get("hosts").cloned().unwrap_or_else(|| serde_json::json!([])),
            "services": services.get("services").cloned().unwrap_or_else(|| serde_json::json!([])),
        }))
    }

    /// Retrieve credentials from the currently selected Framework database workspace.
    pub async fn db_creds(&self) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::db::creds(&self.client, &token).await
    }

    /// Retrieve loot metadata from the currently selected Framework database workspace.
    pub async fn db_loots(&self) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::db::loots(&self.client, &token).await
    }

    /// Create a workspace in the Framework database.
    pub async fn db_add_workspace(&self, name: &str) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::db::add_workspace(&self.client, &token, name).await
    }

    /// Ensure a Framework workspace exists and select it without allowing
    /// another RPC request to interleave between the database operations.
    pub async fn ensure_workspace_selected(&self, name: &str) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        let status = methods::db::status(&self.client, &token).await?;
        if !status
            .get("db")
            .and_then(Value::as_str)
            .is_some_and(|database| !database.is_empty())
        {
            return Err(RpcError::Framework(
                "Metasploit Framework database is not connected.".to_owned(),
            ));
        }
        let inventory = methods::db::workspaces(&self.client, &token).await?;
        let exists = inventory
            .get("workspaces")
            .and_then(Value::as_array)
            .is_some_and(|items| {
                items
                    .iter()
                    .any(|item| item.get("name").and_then(Value::as_str) == Some(name))
            });
        if !exists {
            methods::db::add_workspace(&self.client, &token, name).await?;
        }
        methods::db::set_workspace(&self.client, &token, name).await
    }

    /// Select a workspace in the Framework database.
    pub async fn db_set_workspace(&self, name: &str) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::db::set_workspace(&self.client, &token, name).await
    }

    /// Delete a Framework workspace, moving the active context elsewhere first
    /// when necessary. The sequence is serialized against all other RPC calls.
    pub async fn delete_workspace_safely(&self, name: &str) -> RpcResult<Option<String>> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        if name == "default" {
            return Err(RpcError::Framework(
                "The Framework default workspace cannot be deleted.".to_owned(),
            ));
        }
        let current = methods::db::current_workspace(&self.client, &token)
            .await?
            .get("workspace")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let mut next_workspace = current.clone();
        if current.as_deref() == Some(name) {
            let available = methods::db::workspaces(&self.client, &token).await?;
            let items = available
                .get("workspaces")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    RpcError::Decode("db.workspaces returned no workspace list.".into())
                })?;
            let alternate = items
                .iter()
                .filter_map(|item| item.get("name").and_then(Value::as_str))
                .find(|candidate| *candidate == "default")
                .or_else(|| {
                    items
                        .iter()
                        .filter_map(|item| item.get("name").and_then(Value::as_str))
                        .find(|candidate| *candidate != name)
                })
                .ok_or_else(|| {
                    RpcError::Framework("No alternate Framework workspace is available.".to_owned())
                })?;
            methods::db::set_workspace(&self.client, &token, alternate).await?;
            next_workspace = Some(alternate.to_owned());
        }
        methods::db::del_workspace(&self.client, &token, name).await?;
        Ok(next_workspace)
    }

    /// Delete a workspace from the Framework database.
    pub async fn db_del_workspace(&self, name: &str) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::db::del_workspace(&self.client, &token, name).await
    }

    /// Select a Framework workspace and execute a scoped port scan as one
    /// serialized RPC operation so another request cannot change the workspace
    /// between selection and module execution.
    pub async fn execute_portscan_in_workspace(
        &self,
        workspace: &str,
        rhosts: &str,
        rport: u16,
        threads: u32,
    ) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::db::set_workspace(&self.client, &token, workspace).await?;
        methods::module::execute_allowlisted(&self.client, &token, rhosts, rport, threads).await
    }

    /// Select a Framework workspace and execute one backend-allowlisted discovery module.
    pub async fn execute_discovery_in_workspace(
        &self,
        workspace: &str,
        module_name: &str,
        rhosts: &str,
        rport: u16,
        threads: u32,
    ) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::db::set_workspace(&self.client, &token, workspace).await?;
        methods::module::execute_discovery_module(
            &self.client,
            &token,
            module_name,
            rhosts,
            rport,
            threads,
        )
        .await
    }

    /// Execute one allowlisted low-risk module operation.
    pub async fn execute_portscan(
        &self,
        rhosts: &str,
        rport: u16,
        threads: u32,
    ) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;

        methods::module::execute_allowlisted(&self.client, &token, rhosts, rport, threads).await
    }

    /// Inspect a single Framework background job without issuing console commands.
    pub async fn job_info(&self, job_id: &str) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::inventory::job_info(&self.client, &token, job_id).await
    }

    pub async fn stop_session(&self, session_id: u32) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::inventory::stop_session(&self.client, &token, session_id).await
    }

    pub async fn stop_job(&self, job_id: &str) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::inventory::stop_job(&self.client, &token, job_id).await
    }

    pub async fn start_handler(&self, payload: &str, lhost: &str, lport: u16) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::module::execute_handler(&self.client, &token, payload, lhost, lport).await
    }

    /// Generate a payload artifact with the Framework's native
    /// `module.generate_payload` RPC call using the supplied datastore.
    pub async fn generate_payload(
        &self,
        payload_name: &str,
        datastore: Map<String, Value>,
    ) -> RpcResult<Value> {
        let _operation = self.operation.lock().await;
        let token = self
            .token
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or(RpcError::Authentication)?;
        methods::module::generate_payload(&self.client, &token, payload_name, datastore).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::json;

    use crate::{
        config::RpcProtocol,
        errors::{RpcError, RpcResult},
        transport::RpcTransport,
        types::{RpcRequest, RpcResponse},
    };

    use super::*;

    struct FakeTransport {
        methods: Mutex<Vec<String>>,
    }

    impl FakeTransport {
        fn new() -> Self {
            Self {
                methods: Mutex::new(Vec::new()),
            }
        }
    }

    impl RpcTransport for FakeTransport {
        fn protocol(&self) -> RpcProtocol {
            RpcProtocol::MessagePack
        }

        async fn send(&self, request: RpcRequest) -> RpcResult<RpcResponse> {
            self.methods.lock().unwrap().push(request.method.clone());

            let value = match request.method.as_str() {
                "auth.login" => json!({
                    "result": "success",
                    "token": "fake-framework-token"
                }),
                "core.version" => json!({
                    "version": "6.4.0",
                    "ruby": "3.2.0"
                }),
                "auth.logout" => json!({ "result": "success" }),
                _ => return Err(RpcError::Protocol("Unexpected test RPC method.".into())),
            };

            Ok(RpcResponse { value })
        }
    }

    #[tokio::test]
    async fn login_version_and_logout_follow_token_lifecycle() {
        let transport = Arc::new(FakeTransport::new());
        let client = Arc::new(RpcClient::new(transport.clone()));
        let session = FrameworkSession::new(client);

        assert!(!session.is_authenticated().await);
        assert!(matches!(
            session.version().await,
            Err(RpcError::Authentication)
        ));

        session.login("operator", "test-password").await.unwrap();
        assert!(session.is_authenticated().await);

        let version = session.version().await.unwrap();
        assert_eq!(version["version"], "6.4.0");

        session.logout().await.unwrap();
        assert!(!session.is_authenticated().await);
        assert!(matches!(
            session.version().await,
            Err(RpcError::Authentication)
        ));

        assert_eq!(
            *transport.methods.lock().unwrap(),
            vec!["auth.login", "core.version", "auth.logout"]
        );
    }

    #[tokio::test]
    async fn logout_without_a_session_is_rejected() {
        let transport = Arc::new(FakeTransport::new());
        let client = Arc::new(RpcClient::new(transport));
        let session = FrameworkSession::new(client);

        assert!(matches!(
            session.logout().await,
            Err(RpcError::Authentication)
        ));
    }
}
