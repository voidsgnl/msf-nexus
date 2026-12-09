//! MSF Nexus application backend.
 //!
 //! The backend is the only application-facing boundary to the RPC crate.
 //! Framework credentials and RPC tokens must remain server-side.

pub mod api;
pub mod config;
pub mod state;

use std::{env, sync::Arc};

use msf_nexus_rpc::{
    RpcConfig, RpcProtocol,
    client::RpcClient,
    transport::msgpack::MessagePackTransport,
};
use secrecy::SecretString;

use crate::state::{AppState, EngineRuntime};

/// Build the application state from server-side environment configuration.
pub fn state_from_env() -> Result<AppState, Box<dyn std::error::Error + Send + Sync>> {
    let rpc_url_is_set = env::var_os("MSF_RPC_URL").is_some();

    if !rpc_url_is_set {
        return Ok(AppState::new(EngineRuntime::not_configured()));
    }

    let config = RpcConfig::from_env()?;
    if config.protocol != RpcProtocol::MessagePack {
        return Ok(AppState::new(EngineRuntime::unsupported_protocol()));
    }

    let transport = MessagePackTransport::new(config)?;
    let client = Arc::new(RpcClient::new(Arc::new(transport)));
    let token = env::var("MSF_RPC_TOKEN")
        .ok()
        .filter(|value| !value.is_empty())
        .map(|value| SecretString::new(value.into()));

    Ok(AppState::new(EngineRuntime::configured(client, token)))
}

pub fn router(state: AppState) -> axum::Router {
    api::router(state)
}
