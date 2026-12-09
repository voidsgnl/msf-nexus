//! Shared application state and server-side Framework connection state.

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use msf_nexus_rpc::{
    auth::session::FrameworkSession, client::RpcClient, errors::RpcError,
    transport::msgpack::MessagePackTransport,
};
use rusqlite::{Connection, OptionalExtension, params};
use secrecy::{ExposeSecret, SecretString};

use crate::auth::OperatorAuth;

#[derive(Clone)]
pub struct AppState {
    pub engine: EngineRuntime,
    pub operator_auth: Option<OperatorAuth>,
    pub workspaces: Option<WorkspaceStore>,
    pub operations: Option<OperationStore>,
}

impl AppState {
    pub fn new(engine: EngineRuntime) -> Self {
        Self {
            engine,
            operator_auth: None,
            workspaces: None,
            operations: None,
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

    pub fn with_operations(mut self, operations: Option<OperationStore>) -> Self {
        self.operations = operations;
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

    fn lock(&self) -> rusqlite::Result<std::sync::MutexGuard<'_, Connection>> {
        self.connection.lock().map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                "workspace database lock poisoned",
            )))
        })
    }

    pub fn list(&self) -> rusqlite::Result<Vec<WorkspaceRecord>> {
        let connection = self.lock()?;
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
        let connection = self.lock()?;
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

    pub fn get(&self, workspace_id: &str) -> rusqlite::Result<Option<WorkspaceRecord>> {
        let connection = self.lock()?;
        let result = connection.query_row(
            "SELECT id, slug, display_name, cidr, status, description
             FROM workspaces WHERE id = ?1",
            params![workspace_id],
            |row| {
                Ok(WorkspaceRecord {
                    id: row.get(0)?,
                    slug: row.get(1)?,
                    display_name: row.get(2)?,
                    cidr: row.get(3)?,
                    status: row.get(4)?,
                    description: row.get(5)?,
                })
            },
        );
        match result {
            Ok(workspace) => Ok(Some(workspace)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

#[derive(Clone)]
pub struct OperationStore {
    connection: Arc<Mutex<Connection>>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct OperationRecord {
    pub id: String,
    pub workspace_id: String,
    pub action: String,
    pub target: String,
    pub port: u16,
    pub threads: u32,
    pub status: String,
    pub safe_mode: bool,
    pub approved: bool,
    pub framework_job_id: Option<String>,
    pub result: Option<serde_json::Value>,
    pub error: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

impl OperationStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        }
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS operations (
                id TEXT PRIMARY KEY,
                workspace_id TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                port INTEGER NOT NULL,
                threads INTEGER NOT NULL,
                status TEXT NOT NULL,
                safe_mode INTEGER NOT NULL,
                approved INTEGER NOT NULL,
                framework_job_id TEXT,
                result TEXT,
                error TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS operation_events (
                id TEXT PRIMARY KEY,
                operation_id TEXT NOT NULL,
                from_status TEXT,
                to_status TEXT NOT NULL,
                detail TEXT,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_operations_workspace
                ON operations(workspace_id);
            CREATE INDEX IF NOT EXISTS idx_operations_status
                ON operations(status);",
        )?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn lock(&self) -> rusqlite::Result<std::sync::MutexGuard<'_, Connection>> {
        self.connection.lock().map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                "operation database lock poisoned",
            )))
        })
    }

    pub fn create(
        &self,
        workspace_id: &str,
        action: &str,
        target: &str,
        port: u16,
        threads: u32,
        safe_mode: bool,
    ) -> rusqlite::Result<OperationRecord> {
        let id = format!("op-{}", uuid::Uuid::new_v4());
        let now = Self::now();
        {
            let connection = self.lock()?;
            connection.execute(
                "INSERT INTO operations
                 (id, workspace_id, action, target, port, threads, status, safe_mode,
                  approved, framework_job_id, result, error, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'awaiting_approval', ?7, 0, NULL, NULL, NULL, ?8, ?8)",
                params![id, workspace_id, action, target, port, threads, safe_mode as i64, now],
            )?;
        }
        self.record_event(&id, None, "awaiting_approval", "operation created")?;
        self.get(&id)?.ok_or(rusqlite::Error::QueryReturnedNoRows)
    }

    pub fn get(&self, operation_id: &str) -> rusqlite::Result<Option<OperationRecord>> {
        let connection = self.lock()?;
        let result = connection.query_row(
            "SELECT id, workspace_id, action, target, port, threads, status, safe_mode,
                    approved, framework_job_id, result, error, created_at, updated_at
             FROM operations WHERE id = ?1",
            params![operation_id],
            |row| {
                let result_json: Option<String> = row.get(10)?;
                Ok(operation_record(row, result_json))
            },
        );
        match result {
            Ok(operation) => Ok(Some(operation)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn list(&self, workspace_id: &str) -> rusqlite::Result<Vec<OperationRecord>> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, workspace_id, action, target, port, threads, status, safe_mode,
                    approved, framework_job_id, result, error, created_at, updated_at
             FROM operations WHERE workspace_id = ?1 ORDER BY created_at DESC",
        )?;
        let rows = statement.query_map(params![workspace_id], |row| {
            let result_json: Option<String> = row.get(10)?;
            Ok(operation_record(row, result_json))
        })?;
        rows.collect()
    }

    pub fn approve(&self, operation_id: &str) -> rusqlite::Result<Option<OperationRecord>> {
        let current = {
            let connection = self.lock()?;
            connection
                .query_row(
                    "SELECT status FROM operations WHERE id = ?1",
                    params![operation_id],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
        };
        let Some(current) = current else {
            return Ok(None);
        };
        if current != "awaiting_approval" {
            return self.get(operation_id);
        }
        {
            let connection = self.lock()?;
            connection.execute(
                "UPDATE operations SET approved = 1, status = 'approved', updated_at = ?1
                 WHERE id = ?2",
                params![Self::now(), operation_id],
            )?;
        }
        self.record_event(
            operation_id,
            Some("awaiting_approval"),
            "approved",
            "operation approved",
        )?;
        self.get(operation_id)
    }

    pub fn transition(
        &self,
        operation_id: &str,
        to_status: &str,
        framework_job_id: Option<&str>,
        result: Option<&serde_json::Value>,
        error: Option<&str>,
        detail: &str,
    ) -> rusqlite::Result<Option<OperationRecord>> {
        let current = {
            let connection = self.lock()?;
            connection
                .query_row(
                    "SELECT status FROM operations WHERE id = ?1",
                    params![operation_id],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
        };
        let Some(current) = current else {
            return Ok(None);
        };
        if current == to_status {
            return self.get(operation_id);
        }
        {
            let connection = self.lock()?;
            connection.execute(
                "UPDATE operations
                 SET status = ?1, framework_job_id = COALESCE(?2, framework_job_id),
                     result = COALESCE(?3, result), error = COALESCE(?4, error),
                     updated_at = ?5
                 WHERE id = ?6",
                params![
                    to_status,
                    framework_job_id,
                    result.map(ToString::to_string),
                    error,
                    Self::now(),
                    operation_id
                ],
            )?;
        }
        self.record_event(operation_id, Some(&current), to_status, detail)?;
        self.get(operation_id)
    }

    fn record_event(
        &self,
        operation_id: &str,
        from_status: Option<&str>,
        to_status: &str,
        detail: &str,
    ) -> rusqlite::Result<()> {
        let connection = self.lock()?;
        connection.execute(
            "INSERT INTO operation_events
             (id, operation_id, from_status, to_status, detail, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                format!("evt-{}", uuid::Uuid::new_v4()),
                operation_id,
                from_status,
                to_status,
                detail,
                Self::now()
            ],
        )?;
        Ok(())
    }
}

fn operation_record(row: &rusqlite::Row<'_>, result_json: Option<String>) -> OperationRecord {
    OperationRecord {
        id: row.get(0).unwrap_or_default(),
        workspace_id: row.get(1).unwrap_or_default(),
        action: row.get(2).unwrap_or_default(),
        target: row.get(3).unwrap_or_default(),
        port: row.get::<_, i64>(4).unwrap_or_default() as u16,
        threads: row.get::<_, i64>(5).unwrap_or_default() as u32,
        status: row.get(6).unwrap_or_default(),
        safe_mode: row.get::<_, i64>(7).unwrap_or_default() != 0,
        approved: row.get::<_, i64>(8).unwrap_or_default() != 0,
        framework_job_id: row.get(9).unwrap_or_default(),
        result: result_json
            .and_then(|value| serde_json::from_str::<serde_json::Value>(&value).ok()),
        error: row.get(11).unwrap_or_default(),
        created_at: row.get::<_, i64>(12).unwrap_or_default() as u64,
        updated_at: row.get::<_, i64>(13).unwrap_or_default() as u64,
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
        store
            .create("assessment_one", "10.20.0.0/24", "Test scope")
            .expect("workspace should be created");
        let reopened = WorkspaceStore::open(&path).expect("workspace should reopen");
        let workspaces = reopened.list().expect("workspaces should list");
        assert_eq!(workspaces.len(), 1);
        assert_eq!(workspaces[0].slug, "assessment_one");
        assert_eq!(workspaces[0].cidr, "10.20.0.0/24");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn operation_store_tracks_approval_dispatch_and_reconciliation() {
        let path = std::env::temp_dir().join(format!("msf-nexus-operations-{}.db", Uuid::new_v4()));
        let store = OperationStore::open(&path).expect("operation store should open");
        let operation = store
            .create(
                "ws-test",
                "auxiliary/scanner/portscan/tcp",
                "10.20.0.10",
                445,
                4,
                true,
            )
            .expect("operation should be created");
        assert_eq!(operation.status, "awaiting_approval");
        assert!(!operation.approved);

        let approved = store
            .approve(&operation.id)
            .expect("approval lookup")
            .expect("operation should exist");
        assert_eq!(approved.status, "approved");
        assert!(approved.approved);

        let running = store
            .transition(
                &operation.id,
                "running",
                Some("42"),
                None,
                None,
                "Framework job received",
            )
            .expect("transition")
            .expect("operation should exist");
        assert_eq!(running.status, "running");
        assert_eq!(running.framework_job_id.as_deref(), Some("42"));

        let completed = store
            .transition(
                &operation.id,
                "completed",
                None,
                None,
                None,
                "job reconciled",
            )
            .expect("transition")
            .expect("operation should exist");
        assert_eq!(completed.status, "completed");
        let _ = std::fs::remove_file(path);
    }
}
