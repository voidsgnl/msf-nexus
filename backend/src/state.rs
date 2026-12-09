//! Shared application state and server-side Framework connection state.

use std::sync::Arc;

use msf_nexus_rpc::{
    auth::session::FrameworkSession, client::RpcClient, transport::msgpack::MessagePackTransport,
};
use secrecy::SecretString;

use crate::auth::OperatorAuth;

#[derive(Clone)]
pub struct AppState {
    pub engine: EngineRuntime,
    pub operator_auth: Option<OperatorAuth>,
}

impl AppState {
    pub fn new(engine: EngineRuntime) -> Self {
        Self {
            engine,
            operator_auth: None,
        }
    }

    pub fn with_operator_auth(mut self, operator_auth: Option<OperatorAuth>) -> Self {
        self.operator_auth = operator_auth;
        self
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
    pub session: Option<Arc<FrameworkSession<MessagePackTransport>>>,
}

impl EngineRuntime {
    pub fn not_configured() -> Self {
        Self {
            mode: EngineMode::NotConfigured,
            session: None,
        }
    }

    pub fn unsupported_protocol() -> Self {
        Self {
            mode: EngineMode::UnsupportedProtocol,
            session: None,
        }
    }

    pub fn configured(
        client: Arc<RpcClient<MessagePackTransport>>,
        token: Option<SecretString>,
    ) -> Self {
        let session =
            token.map(|token| Arc::new(FrameworkSession::with_existing_token(client, token)));

        Self {
            mode: EngineMode::Configured,
            session,
        }
    }
}
