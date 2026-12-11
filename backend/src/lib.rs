//! MSF Nexus application backend.
//!
//! The backend is the only application-facing boundary to the RPC crate.
//! Framework credentials and RPC tokens must remain server-side.

pub mod api;
pub mod auth;
pub mod config;
pub mod domain;
pub mod framework_service;
pub mod migrations;
pub mod state;

use std::{env, sync::Arc, time::Duration};

use msf_nexus_rpc::{
    RpcConfig, RpcError, RpcProtocol, client::RpcClient, transport::msgpack::MessagePackTransport,
};
use secrecy::SecretString;

use crate::domain::{FindingStore, NotificationStore, PreferenceStore};
use crate::state::{
    AppState, EngineConnectionStore, EngineRuntime, ListenerStore, LootStore, OperationStore,
    PivotStore, RpcConnectionProfile, SafeModeStore, WorkspaceStore,
};

/// Build the application state from server-side environment configuration.
pub async fn state_from_env() -> Result<AppState, Box<dyn std::error::Error + Send + Sync>> {
    let database_path =
        env::var("NEXUS_DATABASE_PATH").unwrap_or_else(|_| ".nexus/nexus.db".to_owned());
    migrations::apply(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let engine_connections = EngineConnectionStore::open(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let workspaces = WorkspaceStore::open(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let operations = OperationStore::open(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let loot = LootStore::open(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let listeners = ListenerStore::open(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let pivots = PivotStore::open(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let findings = FindingStore::open(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let notifications = NotificationStore::open(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let preferences = PreferenceStore::open(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let safe_mode = SafeModeStore::open(std::path::Path::new(&database_path))
        .map_err(|error| std::io::Error::other(error.to_string()))?;

    // Settings are the default source of truth for interactive Nexus installs.
    // Environment-driven startup remains available for explicit headless deployments.
    let rpc_startup_mode = env::var("NEXUS_RPC_STARTUP_MODE").unwrap_or_default();
    let managed_startup = rpc_startup_mode == "managed";
    let rpc_url_is_set = rpc_startup_mode == "environment" && env::var_os("MSF_RPC_URL").is_some();

    if !rpc_url_is_set && !managed_startup {
        let operator_auth = auth::OperatorAuth::from_env()?;
        return Ok(AppState::new(EngineRuntime::not_configured())
            .with_engine_connections(Some(engine_connections))
            .with_operator_auth(operator_auth)
            .with_workspaces(Some(workspaces))
            .with_operations(Some(operations))
            .with_loot(Some(loot))
            .with_listeners(Some(listeners))
            .with_pivots(Some(pivots))
            .with_findings(Some(findings))
            .with_notifications(Some(notifications))
            .with_preferences(Some(preferences))
            .with_safe_mode(Some(safe_mode.clone())));
    }

    let (managed_service, config) = if managed_startup {
        let port = env::var("MSF_RPC_PORT")
            .ok()
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or(55_553);
        let username = env::var("MSF_RPC_USERNAME")?;
        let password = env::var("MSF_RPC_PASSWORD")?;
        let manager = crate::framework_service::FrameworkServiceManager::new();
        manager
            .start(
                port,
                &username,
                &SecretString::new(password.clone().into()),
            )
            .await
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let config = RpcConfig::from_parts(
            "http",
            "127.0.0.1",
            port,
            "/api/",
            RpcProtocol::MessagePack,
            Duration::from_millis(15_000),
        )?;
        (Some(manager), config)
    } else {
        (None, RpcConfig::from_env()?)
    };

    if config.protocol != RpcProtocol::MessagePack {
        let operator_auth = auth::OperatorAuth::from_env()?;
        return Ok(AppState::new(EngineRuntime::unsupported_protocol())
            .with_engine_connections(Some(engine_connections))
            .with_operator_auth(operator_auth)
            .with_workspaces(Some(workspaces))
            .with_operations(Some(operations))
            .with_loot(Some(loot))
            .with_listeners(Some(listeners))
            .with_pivots(Some(pivots))
            .with_findings(Some(findings))
            .with_notifications(Some(notifications))
            .with_preferences(Some(preferences))
            .with_safe_mode(Some(safe_mode)));
    }

    let endpoint_host = config.endpoint.host_str().unwrap_or("127.0.0.1").to_owned();
    let endpoint_port = config.endpoint.port_or_known_default().unwrap_or(55553);
    let endpoint_transport = config.endpoint.scheme().to_owned();
    let endpoint_path = config.endpoint.path().to_owned();
    let timeout_ms = config.timeout.as_millis() as u64;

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

    let profile_username = username.as_deref().map(str::trim).unwrap_or("").to_owned();
    let auth_mode = if username.is_some() && password.is_some() {
        "credentials"
    } else if token.is_some() {
        "token"
    } else {
        "none"
    };

    let credentials = match (username, password) {
        (Some(username), Some(password)) => Some((
            username.trim().to_owned(),
            SecretString::new(password.into()),
        )),
        (None, None) if token.is_some() => None,
        (None, None) => None,
        _ => {
            return Err(
                "MSF_RPC_USERNAME and MSF_RPC_PASSWORD must both be set and non-empty in the root .env file."
                    .into(),
            );
        }
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let env_profile = RpcConnectionProfile {
        host: endpoint_host,
        port: endpoint_port,
        transport: endpoint_transport,
        service_path: endpoint_path,
        protocol: "msgpack".to_owned(),
        timeout_ms,
        username: profile_username,
        connection_mode: "websocket".to_owned(),
        auto_reconnect: true,
        retry_interval_sec: 5,
        auth_mode: auth_mode.to_owned(),
        source: "env".to_owned(),
        connected_at: None,
        updated_at: now,
    };

    let operator_auth = auth::OperatorAuth::from_env()?;

    let engine =
        EngineRuntime::configured_with_profile(client, token, credentials, Some(env_profile));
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
        // Nexus itself can still start. Operators can inspect the failure and
        // establish a verified runtime connection through Settings & RPC.
        tracing::warn!(error = %message, "Framework RPC is not connected at startup");
    }

    Ok(AppState::new(engine)
        .with_framework_service(managed_service.unwrap_or_default())
        .with_engine_connections(Some(engine_connections))
        .with_operator_auth(operator_auth)
        .with_workspaces(Some(workspaces))
        .with_operations(Some(operations))
        .with_loot(Some(loot))
        .with_listeners(Some(listeners))
        .with_pivots(Some(pivots))
        .with_findings(Some(findings))
        .with_notifications(Some(notifications))
        .with_preferences(Some(preferences))
        .with_safe_mode(Some(safe_mode)))
}

pub fn router(state: AppState) -> axum::Router {
    api::router(state)
}
