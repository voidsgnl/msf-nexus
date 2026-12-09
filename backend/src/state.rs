//! Shared application state and server-side Framework connection state.

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use msf_nexus_rpc::{
    auth::session::FrameworkSession, client::RpcClient, errors::RpcError,
    transport::msgpack::MessagePackTransport,
};
use rusqlite::{Connection, params};
use secrecy::{ExposeSecret, SecretString};

use crate::auth::OperatorAuth;

#[derive(Clone)]
pub struct AppState {
    pub engine: EngineRuntime,
    pub operator_auth: Option<OperatorAuth>,
    pub workspaces: Option<WorkspaceStore>,
}

impl AppState {
    pub fn new(engine: EngineRuntime) -> Self {
        Self {
            engine,
            operator_auth: None,
            workspaces: None,
        }
    }

    pub fn with_operator_auth(mut self, operator_auth: Option<OperatorAuth>) -> Self {
        self.operator_auth = operator_auth;
        self
    }

    pub fn with_workspaces(mut self, workspaces: Option<WorkspaceStore>) -> Self {
        self.workspaces = workspaces;
        self
    }
}

#[derive(Clone)]
pub struct WorkspaceStore {
    connection: Arc<Mutex<Connection>>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct WorkspaceRecord {
    pub id: String,
    pub slug: String,
    pub display_name: String,
    pub cidr: String,
    pub status: String,
    pub description: String,
}

impl WorkspaceStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        }
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS workspaces (
                id TEXT PRIMARY KEY,
                slug TEXT NOT NULL UNIQUE,
                display_name TEXT NOT NULL,
                cidr TEXT NOT NULL,
                status TEXT NOT NULL,
                description TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );",
        )?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    pub fn list(&self) -> rusqlite::Result<Vec<WorkspaceRecord>> {
        let connection = self.connection.lock().map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                "workspace database lock poisoned",
            )))
        })?;
        let mut statement = connection.prepare(
            "SELECT id, slug, display_name, cidr, status, description
             FROM workspaces
             ORDER BY created_at DESC",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(WorkspaceRecord {
                id: row.get(0)?,
                slug: row.get(1)?,
                display_name: row.get(2)?,
                cidr: row.get(3)?,
                status: row.get(4)?,
                description: row.get(5)?,
            })
        })?;
        rows.collect()
    }

    pub fn create(
        &self,
        slug: &str,
        cidr: &str,
        description: &str,
    ) -> rusqlite::Result<WorkspaceRecord> {
        let id = format!("ws-{}", uuid::Uuid::new_v4());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let connection = self.connection.lock().map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                "workspace database lock poisoned",
            )))
        })?;
        connection.execute(
            "INSERT INTO workspaces
             (id, slug, display_name, cidr, status, description, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'active', ?5, ?6, ?6)",
            params![id, slug, slug, cidr, description, now],
        )?;
        Ok(WorkspaceRecord {
            id,
            slug: slug.to_owned(),
            display_name: slug.to_owned(),
            cidr: cidr.to_owned(),
            status: "active".to_owned(),
            description: description.to_owned(),
        })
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

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn workspace_store_persists_and_lists_records() {
        let path = std::env::temp_dir().join(format!("msf-nexus-workspaces-{}.db", Uuid::new_v4()));
        let store = WorkspaceStore::open(&path).expect("workspace store should open");
        let created = store
            .create("assessment_one", "10.20.0.0/24", "Test scope")
            .expect("workspace should be created");

        let reopened = WorkspaceStore::open(&path).expect("workspace store should reopen");
        let workspaces = reopened.list().expect("workspaces should list");
        assert_eq!(workspaces.len(), 1);
        assert_eq!(workspaces[0].id, created.id);
        assert_eq!(workspaces[0].slug, "assessment_one");
        assert_eq!(workspaces[0].cidr, "10.20.0.0/24");

        let duplicate = reopened.create("assessment_one", "10.30.0.0/24", "Duplicate scope");
        assert!(duplicate.is_err());
        let _ = std::fs::remove_file(path);
    }
}
