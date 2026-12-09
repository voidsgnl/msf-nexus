//! MSF Nexus application backend.
//!
//! The backend is the only application-facing boundary to the RPC crate.
//! Framework credentials and RPC tokens must remain server-side.

pub mod api;
pub mod auth;
pub mod config;
pub mod state;

use std::{env, sync::Arc};

use msf_nexus_rpc::{
    RpcConfig, RpcProtocol, client::RpcClient, transport::msgpack::MessagePackTransport,
};
use secrecy::SecretString;

use crate::state::{AppState, EngineRuntime};

/// Build the application state from server-side environment configuration.
pub async fn state_from_env() -> Result<AppState, Box<dyn std::error::Error + Send + Sync>> {
    let rpc_url_is_set = env::var_os("MSF_RPC_URL").is_some();

    if !rpc_url_is_set {
        let operator_auth = auth::OperatorAuth::from_env()?;
        return Ok(AppState::new(EngineRuntime::not_configured()).with_operator_auth(operator_auth));
    }

    let config = RpcConfig::from_env()?;
    if config.protocol != RpcProtocol::MessagePack {
        let operator_auth = auth::OperatorAuth::from_env()?;
        return Ok(
            AppState::new(EngineRuntime::unsupported_protocol()).with_operator_auth(operator_auth)
        );
    }

    let transport = MessagePackTransport::new(config)?;
    let client = Arc::new(RpcClient::new(Arc::new(transport)));
    let token = env::var("MSF_RPC_TOKEN")
        .ok()
        .filter(|value| !value.is_empty())
        .map(|value| SecretString::new(value.into()));

    let username = env::var("MSF_RPC_USERNAME").ok();
    let password = env::var("MSF_RPC_PASSWORD").ok();
    let credentials = match (username, password) {
        (Some(username), Some(password)) if !username.trim().is_empty() && !password.is_empty() => {
            Some((
                username.trim().to_owned(),
                SecretString::new(password.into()),
            ))
        }
        (None, None) => None,
        _ => {
            return Err(
                "MSF_RPC_USERNAME and MSF_RPC_PASSWORD must both be configured and non-empty"
                    .into(),
            );
        }
    };

    let operator_auth = auth::OperatorAuth::from_env()?;

    let engine = EngineRuntime::configured_with_credentials(client, token, credentials);
    engine.initialize().await.map_err(|_| {
        std::io::Error::other(
            "Framework RPC authentication or connection verification failed during startup",
        )
    })?;

    Ok(AppState::new(engine).with_operator_auth(operator_auth))
}

pub fn router(state: AppState) -> axum::Router {
    api::router(state)
}
