//! Shared application state and server-side Framework connection state.

use std::sync::Arc;

use msf_nexus_rpc::{
    auth::session::FrameworkSession, client::RpcClient, errors::RpcError,
    transport::msgpack::MessagePackTransport,
};
use secrecy::{ExposeSecret, SecretString};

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
struct FrameworkCredentials {
    username: String,
    password: SecretString,
}

#[derive(Clone)]
pub struct EngineRuntime {
    pub mode: EngineMode,
    pub session: Option<Arc<FrameworkSession<MessagePackTransport>>>,
    credentials: Option<FrameworkCredentials>,
}

impl EngineRuntime {
    pub fn not_configured() -> Self {
        Self {
            mode: EngineMode::NotConfigured,
            session: None,
            credentials: None,
        }
    }

    pub fn unsupported_protocol() -> Self {
        Self {
            mode: EngineMode::UnsupportedProtocol,
            session: None,
            credentials: None,
        }
    }

    pub fn configured(
        client: Arc<RpcClient<MessagePackTransport>>,
        token: Option<SecretString>,
    ) -> Self {
        Self::configured_with_credentials(client, token, None)
    }

    pub fn configured_with_credentials(
        client: Arc<RpcClient<MessagePackTransport>>,
        token: Option<SecretString>,
        credentials: Option<(String, SecretString)>,
    ) -> Self {
        let session = Some(Arc::new(match token {
            Some(token) => FrameworkSession::with_existing_token(client, token),
            None => FrameworkSession::new(client),
        }));
        let credentials =
            credentials.map(|(username, password)| FrameworkCredentials { username, password });

        Self {
            mode: EngineMode::Configured,
            session,
            credentials,
        }
    }

    /// Authenticate during application startup and verify the Framework RPC
    /// connection with the read-only core.version method.
    pub async fn initialize(&self) -> Result<(), RpcError> {
        let session = self.session.as_ref().ok_or(RpcError::Authentication)?;

        if let Some(credentials) = self.credentials.as_ref() {
            session
                .login(
                    credentials.username.clone(),
                    credentials.password.expose_secret().to_owned(),
                )
                .await?;
        } else if !session.is_authenticated().await {
            return Err(RpcError::Authentication);
        }

        session.version().await.map(|_| ())
    }

    /// Obtain a fresh Framework RPC token using server-side credentials.
    /// This is safe to retry because auth.login does not execute a module or
    /// otherwise mutate Framework state.
    pub async fn reconnect(&self) -> Result<(), RpcError> {
        let credentials = self.credentials.as_ref().ok_or(RpcError::Authentication)?;
        let session = self.session.as_ref().ok_or(RpcError::Authentication)?;

        session
            .login(
                credentials.username.clone(),
                credentials.password.expose_secret().to_owned(),
            )
            .await
    }
}
