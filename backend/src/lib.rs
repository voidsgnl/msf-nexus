//! MSF Nexus application backend.
//!
//! The backend is the only application-facing boundary to the RPC crate.
//! Framework credentials and RPC tokens must remain server-side.

pub mod api;
pub mod auth;
pub mod config;
pub mod domain;
pub mod migrations;
pub mod state;

use std::{env, sync::Arc};

use msf_nexus_rpc::{
    RpcConfig, RpcError, RpcProtocol, client::RpcClient, transport::msgpack::MessagePackTransport,
};
use secrecy::SecretString;

use crate::domain::{FindingStore, NotificationStore, PreferenceStore};
use crate::state::{
    AppState, AuditStore, EngineRuntime, ListenerStore, LootStore, OperationStore, SafeModeStore,
    WorkspaceStore,
};

/// Build the application state from server-side environment configuration.
pub async fn state_from_env() -> Result<AppState, Box<dyn std::error::Error + Send + Sync>> {
    let database_path =
        env::var("NEXUS_DATABASE_PATH").unwrap_or_else(|_| ".nexus/nexus.db".to_owned());
    migrations::apply(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let workspaces = WorkspaceStore::open(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let operations = OperationStore::open(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let loot = LootStore::open(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let audit = AuditStore::open(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let listeners = ListenerStore::open(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let findings = FindingStore::open(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let notifications = NotificationStore::open(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let preferences = PreferenceStore::open(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let safe_mode = SafeModeStore::open(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;

    let rpc_url_is_set = env::var_os("MSF_RPC_URL").is_some();

    if !rpc_url_is_set {
        let operator_auth = auth::OperatorAuth::from_env()?;
        return Ok(AppState::new(EngineRuntime::not_configured())
            .with_operator_auth(operator_auth)
            .with_workspaces(Some(workspaces))
            .with_operations(Some(operations))
            .with_loot(Some(loot))
            .with_audit(Some(audit))
            .with_listeners(Some(listeners))
            .with_findings(Some(findings))
            .with_notifications(Some(notifications))
            .with_preferences(Some(preferences))
            .with_safe_mode(Some(safe_mode.clone())));
    }

    let config = RpcConfig::from_env()?;
    if config.protocol != RpcProtocol::MessagePack {
        let operator_auth = auth::OperatorAuth::from_env()?;
        return Ok(AppState::new(EngineRuntime::unsupported_protocol())
            .with_operator_auth(operator_auth)
            .with_workspaces(Some(workspaces))
            .with_operations(Some(operations))
            .with_loot(Some(loot))
            .with_audit(Some(audit))
            .with_listeners(Some(listeners))
            .with_findings(Some(findings))
            .with_notifications(Some(notifications))
            .with_preferences(Some(preferences))
            .with_safe_mode(Some(safe_mode)));
    }

    let transport = MessagePackTransport::new(config)?;
    let client = Arc::new(RpcClient::new(Arc::new(transport)));
    let token = env::var("MSF_RPC_TOKEN")
        .ok()
        .filter(|value| !value.is_empty())
        .map(|value| SecretString::new(value.into()));

    let username = env::var("MSF_RPC_USERNAME")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let password = env::var("MSF_RPC_PASSWORD")
        .ok()
        .filter(|value| !value.is_empty());

    let credentials = match (username, password) {
        (Some(username), Some(password)) => Some((
            username.trim().to_owned(),
            SecretString::new(password.into()),
        )),
        (None, None) if token.is_some() => None,
        (None, None) => {
            return Err(
                "Framework RPC credentials are missing. Set MSF_RPC_USERNAME and MSF_RPC_PASSWORD in the root .env file, or configure MSF_RPC_TOKEN."
                    .into(),
            );
        }
        _ => {
            return Err(
                "MSF_RPC_USERNAME and MSF_RPC_PASSWORD must both be set and non-empty in the root .env file."
                    .into(),
            );
        }
    };

    let operator_auth = auth::OperatorAuth::from_env()?;

    let engine = EngineRuntime::configured_with_credentials(client, token, credentials);
    if let Err(error) = engine.initialize().await {
        let message = match error {
            RpcError::Authentication => {
                "Framework RPC authentication failed. Check the supplied username and password."
            }
            RpcError::Timeout => {
                "Framework RPC timed out. Check the configured endpoint and network connection."
            }
            RpcError::Transport(_) => {
                "Framework RPC endpoint could not be reached. Check the configured URL and service."
            }
            _ => "Framework RPC authentication or core.version verification failed.",
        };
        return Err(std::io::Error::other(message).into());
    }

    Ok(AppState::new(engine)
        .with_operator_auth(operator_auth)
        .with_workspaces(Some(workspaces))
        .with_operations(Some(operations))
        .with_loot(Some(loot))
        .with_audit(Some(audit))
        .with_listeners(Some(listeners))
        .with_findings(Some(findings))
        .with_notifications(Some(notifications))
        .with_preferences(Some(preferences))
        .with_safe_mode(Some(safe_mode)))
}

pub fn router(state: AppState) -> axum::Router {
    api::router(state)
}
