//! Shared application state and server-side Framework connection state.

use std::sync::Arc;

use msf_nexus_rpc::{client::RpcClient, transport::msgpack::MessagePackTransport};
use secrecy::SecretString;

#[derive(Clone)]
pub struct AppState {
    pub engine: EngineRuntime,
}

impl AppState {
    pub fn new(engine: EngineRuntime) -> Self {
        Self { engine }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineMode {
    NotConfigured,
    UnsupportedProtocol,
    Configured,
}

#[derive(Clone)]
pub struct EngineRuntime {
    pub mode: EngineMode,
    pub client: Option<Arc<RpcClient<MessagePackTransport>>>,
    pub token: Option<SecretString>,
}

impl EngineRuntime {
    pub fn not_configured() -> Self {
        Self {
            mode: EngineMode::NotConfigured,
            client: None,
            token: None,
        }
    }

    pub fn unsupported_protocol() -> Self {
        Self {
            mode: EngineMode::UnsupportedProtocol,
            client: None,
            token: None,
        }
    }

    pub fn configured(
        client: Arc<RpcClient<MessagePackTransport>>,
        token: Option<SecretString>,
    ) -> Self {
        Self {
            mode: EngineMode::Configured,
            client: Some(client),
            token,
        }
    }
}
