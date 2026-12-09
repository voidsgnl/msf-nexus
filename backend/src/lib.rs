//! MSF Nexus application backend.
//!
//! The backend is the only application-facing boundary to the RPC crate.
//! Framework credentials and RPC tokens must remain server-side.

pub mod api;
pub mod auth;
pub mod config;
pub mod state;

use std::{
    env,
    io::{self, IsTerminal, Write},
    sync::Arc,
};

use msf_nexus_rpc::{
    RpcConfig, RpcError, RpcProtocol, client::RpcClient,
    transport::msgpack::MessagePackTransport,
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
        (None, None) if token.is_some() => None,
        (None, None) => Some(prompt_framework_credentials().await?),
        _ => {
            return Err(
                "MSF_RPC_USERNAME and MSF_RPC_PASSWORD must both be configured and non-empty"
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
            _ => {
                "Framework RPC authentication or core.version verification failed."
            }
        };
        return Err(std::io::Error::other(message).into());
    }

    Ok(AppState::new(engine).with_operator_auth(operator_auth))
}

async fn prompt_framework_credentials()
-> Result<(String, SecretString), Box<dyn std::error::Error + Send + Sync>> {
    if !io::stdin().is_terminal() {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "Framework RPC credentials are required. Run MSF Nexus in an interactive terminal or provide both MSF_RPC_USERNAME and MSF_RPC_PASSWORD for unattended startup.",
        )
        .into());
    }

    eprintln!("[RPC] Framework credentials are required to establish the engine session.");
    let credentials = tokio::task::spawn_blocking(|| {
        let mut username = String::new();
        print!("[RPC] Framework username: ");
        io::stdout().flush()?;
        io::stdin().read_line(&mut username)?;
        let username = username.trim().to_owned();
        if username.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Framework RPC username cannot be empty.",
            ));
        }

        let password = rpassword::prompt_password("[RPC] Framework password: ")?;
        if password.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Framework RPC password cannot be empty.",
            ));
        }

        Ok::<_, io::Error>((username, SecretString::new(password.into())))
    })
    .await??;

    Ok(credentials)
}

pub fn router(state: AppState) -> axum::Router {
    api::router(state)
}
