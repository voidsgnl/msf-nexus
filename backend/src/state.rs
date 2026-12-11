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
use crate::domain::{FindingStore, NotificationStore, PreferenceStore};

#[derive(Clone)]
pub struct AppState {
    pub engine: EngineRuntime,
    pub framework_service: crate::framework_service::FrameworkServiceManager,
    pub engine_connections: Option<EngineConnectionStore>,
    pub operator_auth: Option<OperatorAuth>,
    pub workspaces: Option<WorkspaceStore>,
    pub operations: Option<OperationStore>,
    pub loot: Option<LootStore>,
    pub listeners: Option<ListenerStore>,
    pub pivots: Option<PivotStore>,
    pub findings: Option<FindingStore>,
    pub notifications: Option<NotificationStore>,
    pub preferences: Option<PreferenceStore>,
    pub safe_mode: Option<SafeModeStore>,
    /// Serializes Safe Mode changes with operation admission and dispatch.
    pub safety_gate: Arc<tokio::sync::Mutex<()>>,
    /// Active reconnaissance tasks and their live console output channel.
    pub recon_tasks: Arc<tokio::sync::RwLock<Vec<serde_json::Value>>>,
    pub recon_queue_gate: Arc<tokio::sync::Mutex<()>>,
    pub recon_events: tokio::sync::broadcast::Sender<String>,
    /// Framework module metadata cache used by the read-only candidate matcher.
    pub recon_module_catalog: Arc<tokio::sync::RwLock<Option<serde_json::Value>>>,
}

impl AppState {
    pub fn new(engine: EngineRuntime) -> Self {
        let (recon_events, _) = tokio::sync::broadcast::channel(256);
        Self {
            engine,
            framework_service: crate::framework_service::FrameworkServiceManager::new(),
            engine_connections: None,
            operator_auth: None,
            workspaces: None,
            operations: None,
            loot: None,
            listeners: None,
            pivots: None,
            findings: None,
            notifications: None,
            preferences: None,
            safe_mode: None,
            safety_gate: Arc::new(tokio::sync::Mutex::new(())),
            recon_tasks: Arc::new(tokio::sync::RwLock::new(Vec::new())),
            recon_queue_gate: Arc::new(tokio::sync::Mutex::new(())),
            recon_events,
            recon_module_catalog: Arc::new(tokio::sync::RwLock::new(None)),
        }
    }

    pub fn with_framework_service(
        mut self,
        framework_service: crate::framework_service::FrameworkServiceManager,
    ) -> Self {
        self.framework_service = framework_service;
        self
    }

    pub fn with_engine_connections(
        mut self,
        engine_connections: Option<EngineConnectionStore>,
    ) -> Self {
        self.engine_connections = engine_connections;
        self
    }

    pub fn with_safe_mode(mut self, safe_mode: Option<SafeModeStore>) -> Self {
        self.safe_mode = safe_mode;
        self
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

    pub fn with_loot(mut self, loot: Option<LootStore>) -> Self {
        self.loot = loot;
        self
    }

    pub fn with_listeners(mut self, listeners: Option<ListenerStore>) -> Self {
        self.listeners = listeners;
        self
    }

    pub fn with_pivots(mut self, pivots: Option<PivotStore>) -> Self {
        self.pivots = pivots;
        self
    }

    pub fn with_findings(mut self, findings: Option<FindingStore>) -> Self {
        self.findings = findings;
        self
    }

    pub fn with_notifications(mut self, notifications: Option<NotificationStore>) -> Self {
        self.notifications = notifications;
        self
    }

    pub fn with_preferences(mut self, preferences: Option<PreferenceStore>) -> Self {
        self.preferences = preferences;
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
                status TEXT NOT NULL,
                description TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );",
        )?;
        // Remove the obsolete workspace CIDR column from existing installations.
        // This keeps the new workspace schema independent of old scope metadata.
        let has_legacy_cidr: bool = connection.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM pragma_table_info('workspaces') WHERE name = 'cidr'
            )",
            [],
            |row| row.get(0),
        )?;
        if has_legacy_cidr {
            connection.execute("ALTER TABLE workspaces DROP COLUMN cidr", [])?;
        }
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

    /// Verify that the Nexus SQLite database is reachable and can execute a query.
    pub fn health_check(&self) -> rusqlite::Result<()> {
        let connection = self.lock()?;
        connection.query_row("SELECT 1", [], |row| row.get::<_, i64>(0))?;
        Ok(())
    }

    pub fn list(&self) -> rusqlite::Result<Vec<WorkspaceRecord>> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, slug, display_name, status, description
             FROM workspaces
             ORDER BY created_at DESC",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(WorkspaceRecord {
                id: row.get(0)?,
                slug: row.get(1)?,
                display_name: row.get(2)?,
                status: row.get(3)?,
                description: row.get(4)?,
            })
        })?;
        rows.collect()
    }

    pub fn create(&self, slug: &str, description: &str) -> rusqlite::Result<WorkspaceRecord> {
        let id = format!("ws-{}", uuid::Uuid::new_v4());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let connection = self.lock()?;
        connection.execute(
            "INSERT INTO workspaces
             (id, slug, display_name, status, description, created_at, updated_at)
             VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?5)",
            params![id, slug, slug, description, now],
        )?;
        Ok(WorkspaceRecord {
            id,
            slug: slug.to_owned(),
            display_name: slug.to_owned(),
            status: "active".to_owned(),
            description: description.to_owned(),
        })
    }

    pub fn set_active(&self, workspace_id: &str) -> rusqlite::Result<Option<WorkspaceRecord>> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction()?;
        let exists: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM workspaces WHERE id = ?1)",
            params![workspace_id],
            |row| row.get(0),
        )?;
        if !exists {
            return Ok(None);
        }
        transaction.execute(
            "UPDATE workspaces SET status = CASE WHEN id = ?1 THEN 'active' ELSE 'standby' END,
             updated_at = ?2",
            params![
                workspace_id,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
            ],
        )?;
        transaction.commit()?;
        drop(connection);
        self.get(workspace_id)
    }

    /// Delete a workspace and its workspace-scoped Nexus records atomically.
    pub fn delete(&self, workspace_id: &str) -> rusqlite::Result<Option<WorkspaceRecord>> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction()?;
        let workspace = match transaction.query_row(
            "SELECT id, slug, display_name, status, description
             FROM workspaces WHERE id = ?1",
            params![workspace_id],
            |row| {
                Ok(WorkspaceRecord {
                    id: row.get(0)?,
                    slug: row.get(1)?,
                    display_name: row.get(2)?,
                    status: row.get(3)?,
                    description: row.get(4)?,
                })
            },
        ) {
            Ok(workspace) => workspace,
            Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
            Err(error) => return Err(error),
        };

        for table in [
            "loot_items",
            "audit_events",
            "listeners",
            "pivot_routes",
            "findings",
            "notifications",
        ] {
            let exists: bool = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
                params![table],
                |row| row.get(0),
            )?;
            if exists {
                transaction.execute(
                    &format!("DELETE FROM {table} WHERE workspace_id = ?1"),
                    params![workspace_id],
                )?;
            }
        }

        let operations_exist: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'operations')",
            [],
            |row| row.get(0),
        )?;
        if operations_exist {
            let events_exist: bool = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'operation_events')",
                [],
                |row| row.get(0),
            )?;
            if events_exist {
                transaction.execute(
                    "DELETE FROM operation_events
                     WHERE operation_id IN (SELECT id FROM operations WHERE workspace_id = ?1)",
                    params![workspace_id],
                )?;
            }
            transaction.execute(
                "DELETE FROM operations WHERE workspace_id = ?1",
                params![workspace_id],
            )?;
        }

        transaction.execute(
            "DELETE FROM workspaces WHERE id = ?1",
            params![workspace_id],
        )?;
        transaction.commit()?;
        Ok(Some(workspace))
    }

    pub fn get(&self, workspace_id: &str) -> rusqlite::Result<Option<WorkspaceRecord>> {
        let connection = self.lock()?;
        let result = connection.query_row(
            "SELECT id, slug, display_name, status, description
             FROM workspaces WHERE id = ?1",
            params![workspace_id],
            |row| {
                Ok(WorkspaceRecord {
                    id: row.get(0)?,
                    slug: row.get(1)?,
                    display_name: row.get(2)?,
                    status: row.get(3)?,
                    description: row.get(4)?,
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
pub struct LootStore {
    connection: Arc<Mutex<Connection>>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct LootRecord {
    pub id: String,
    pub workspace_id: String,
    pub filename: String,
    pub size_bytes: u64,
    pub source_host: Option<String>,
    pub storage_ref: String,
    pub created_at: u64,
}

impl LootStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        }
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS loot_items (
                    id TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    source_host TEXT,
                    storage_ref TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_loot_workspace
                    ON loot_items(workspace_id);",
        )?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    fn lock(&self) -> rusqlite::Result<std::sync::MutexGuard<'_, Connection>> {
        self.connection.lock().map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                "loot database lock poisoned",
            )))
        })
    }

    pub fn create(
        &self,
        workspace_id: &str,
        filename: &str,
        size_bytes: u64,
        source_host: Option<&str>,
        storage_ref: &str,
    ) -> rusqlite::Result<LootRecord> {
        let id = format!("loot-{}", uuid::Uuid::new_v4());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let connection = self.lock()?;
        connection.execute(
            "INSERT INTO loot_items
                 (id, workspace_id, filename, size_bytes, source_host, storage_ref, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id,
                workspace_id,
                filename,
                size_bytes as i64,
                source_host,
                storage_ref,
                now
            ],
        )?;
        Ok(LootRecord {
            id,
            workspace_id: workspace_id.to_owned(),
            filename: filename.to_owned(),
            size_bytes,
            source_host: source_host.map(str::to_owned),
            storage_ref: storage_ref.to_owned(),
            created_at: now,
        })
    }

    pub fn list(&self, workspace_id: &str) -> rusqlite::Result<Vec<LootRecord>> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, workspace_id, filename, size_bytes, source_host, storage_ref, created_at
                 FROM loot_items WHERE workspace_id = ?1 ORDER BY created_at DESC",
        )?;
        let rows = statement.query_map(params![workspace_id], |row| {
            Ok(LootRecord {
                id: row.get(0)?,
                workspace_id: row.get(1)?,
                filename: row.get(2)?,
                size_bytes: row.get::<_, i64>(3)? as u64,
                source_host: row.get(4)?,
                storage_ref: row.get(5)?,
                created_at: row.get::<_, i64>(6)? as u64,
            })
        })?;
        rows.collect()
    }

    pub fn get(&self, workspace_id: &str, loot_id: &str) -> rusqlite::Result<Option<LootRecord>> {
        let connection = self.lock()?;
        let result = connection.query_row(
            "SELECT id, workspace_id, filename, size_bytes, source_host, storage_ref, created_at
             FROM loot_items WHERE workspace_id = ?1 AND id = ?2",
            params![workspace_id, loot_id],
            |row| {
                Ok(LootRecord {
                    id: row.get(0)?,
                    workspace_id: row.get(1)?,
                    filename: row.get(2)?,
                    size_bytes: row.get::<_, i64>(3)? as u64,
                    source_host: row.get(4)?,
                    storage_ref: row.get(5)?,
                    created_at: row.get::<_, i64>(6)? as u64,
                })
            },
        );
        match result {
            Ok(record) => Ok(Some(record)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn set_storage_ref(
        &self,
        workspace_id: &str,
        loot_id: &str,
        storage_ref: &str,
    ) -> rusqlite::Result<()> {
        let connection = self.lock()?;
        connection.execute(
            "UPDATE loot_items SET storage_ref = ?1
             WHERE workspace_id = ?2 AND id = ?3",
            params![storage_ref, workspace_id, loot_id],
        )?;
        Ok(())
    }
}

#[derive(Clone)]
pub struct ListenerStore {
    connection: Arc<Mutex<Connection>>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct ListenerRecord {
    pub id: String,
    pub workspace_id: String,
    pub name: String,
    pub payload: String,
    pub lhost: String,
    pub lport: u16,
    pub protocol: String,
    pub status: String,
    pub framework_job_id: Option<String>,
    pub created_at: u64,
}

impl ListenerStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        }
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS listeners (
                id TEXT PRIMARY KEY,
                workspace_id TEXT NOT NULL,
                name TEXT NOT NULL,
                payload TEXT NOT NULL,
                lhost TEXT NOT NULL,
                lport INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                status TEXT NOT NULL,
                framework_job_id TEXT,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_listeners_workspace
                ON listeners(workspace_id);",
        )?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    fn lock(&self) -> rusqlite::Result<std::sync::MutexGuard<'_, Connection>> {
        self.connection.lock().map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                "listener database lock poisoned",
            )))
        })
    }

    pub fn create(
        &self,
        workspace_id: &str,
        name: &str,
        payload: &str,
        lhost: &str,
        lport: u16,
        protocol: &str,
    ) -> rusqlite::Result<ListenerRecord> {
        let id = format!("lst-{}", uuid::Uuid::new_v4());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let connection = self.lock()?;
        connection.execute(
            "INSERT INTO listeners
             (id, workspace_id, name, payload, lhost, lport, protocol, status,
              framework_job_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'configured', NULL, ?8)",
            params![id, workspace_id, name, payload, lhost, lport, protocol, now],
        )?;
        Ok(ListenerRecord {
            id,
            workspace_id: workspace_id.to_owned(),
            name: name.to_owned(),
            payload: payload.to_owned(),
            lhost: lhost.to_owned(),
            lport,
            protocol: protocol.to_owned(),
            status: "configured".to_owned(),
            framework_job_id: None,
            created_at: now,
        })
    }

    pub fn list(&self, workspace_id: &str) -> rusqlite::Result<Vec<ListenerRecord>> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, workspace_id, name, payload, lhost, lport, protocol, status,
                    framework_job_id, created_at
             FROM listeners WHERE workspace_id = ?1 ORDER BY created_at DESC",
        )?;
        let rows = statement.query_map(params![workspace_id], |row| {
            Ok(ListenerRecord {
                id: row.get(0)?,
                workspace_id: row.get(1)?,
                name: row.get(2)?,
                payload: row.get(3)?,
                lhost: row.get(4)?,
                lport: row.get::<_, i64>(5)? as u16,
                protocol: row.get(6)?,
                status: row.get(7)?,
                framework_job_id: row.get(8)?,
                created_at: row.get::<_, i64>(9)? as u64,
            })
        })?;
        rows.collect()
    }

    pub fn get(
        &self,
        workspace_id: &str,
        listener_id: &str,
    ) -> rusqlite::Result<Option<ListenerRecord>> {
        let connection = self.lock()?;
        let result = connection.query_row(
            "SELECT id, workspace_id, name, payload, lhost, lport, protocol, status,
                    framework_job_id, created_at
             FROM listeners WHERE workspace_id = ?1 AND id = ?2",
            params![workspace_id, listener_id],
            |row| {
                Ok(ListenerRecord {
                    id: row.get(0)?,
                    workspace_id: row.get(1)?,
                    name: row.get(2)?,
                    payload: row.get(3)?,
                    lhost: row.get(4)?,
                    lport: row.get::<_, i64>(5)? as u16,
                    protocol: row.get(6)?,
                    status: row.get(7)?,
                    framework_job_id: row.get(8)?,
                    created_at: row.get::<_, i64>(9)? as u64,
                })
            },
        );
        match result {
            Ok(record) => Ok(Some(record)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn set_status(
        &self,
        workspace_id: &str,
        listener_id: &str,
        status: &str,
        framework_job_id: Option<&str>,
    ) -> rusqlite::Result<Option<ListenerRecord>> {
        let connection = self.lock()?;
        connection.execute(
            "UPDATE listeners
             SET status = ?1, framework_job_id = COALESCE(?2, framework_job_id)
             WHERE workspace_id = ?3 AND id = ?4",
            params![status, framework_job_id, workspace_id, listener_id],
        )?;
        drop(connection);
        self.get(workspace_id, listener_id)
    }
}

/// Persistent, global safety policy. Safe Mode defaults to enabled on first run.
#[derive(Clone)]
pub struct SafeModeStore {
    connection: Arc<Mutex<Connection>>,
}

impl SafeModeStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        }
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS safety_settings (
                id TEXT PRIMARY KEY CHECK (id = 'global'),
                safe_mode INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO safety_settings (id, safe_mode, updated_at)
            VALUES ('global', 0, 0);",
        )?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    pub fn get(&self) -> rusqlite::Result<bool> {
        let connection = self.connection.lock().map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                "safety settings database lock poisoned",
            )))
        })?;
        connection.query_row(
            "SELECT safe_mode FROM safety_settings WHERE id = 'global'",
            [],
            |row| Ok(row.get::<_, i64>(0)? != 0),
        )
    }

    pub fn set(&self, enabled: bool) -> rusqlite::Result<()> {
        let connection = self.connection.lock().map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                "safety settings database lock poisoned",
            )))
        })?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        connection.execute(
            "UPDATE safety_settings SET safe_mode = ?1, updated_at = ?2 WHERE id = 'global'",
            params![enabled as i64, now],
        )?;
        Ok(())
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
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'approved', ?7, 1, NULL, NULL, NULL, ?8, ?8)",
                params![
                    id,
                    workspace_id,
                    action,
                    target,
                    port,
                    threads,
                    safe_mode as i64,
                    now
                ],
            )?;
        }
        self.record_event(&id, None, "approved", "operation created")?;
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

    pub fn list_active(&self) -> rusqlite::Result<Vec<OperationRecord>> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, workspace_id, action, target, port, threads, status, safe_mode,
                    approved, framework_job_id, result, error, created_at, updated_at
             FROM operations
             WHERE status IN ('dispatching', 'running', 'cancel_requested')
             ORDER BY updated_at ASC",
        )?;
        let rows = statement.query_map([], |row| {
            let result_json: Option<String> = row.get(10)?;
            Ok(operation_record(row, result_json))
        })?;
        rows.collect()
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

/// Non-secret metadata describing a Framework RPC connection profile.
/// Passwords and reusable RPC tokens are never persisted to SQLite or returned
/// to the browser.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcConnectionProfile {
    pub host: String,
    pub port: u16,
    pub transport: String,
    pub service_path: String,
    pub protocol: String,
    pub timeout_ms: u64,
    pub username: String,
    pub connection_mode: String,
    pub auto_reconnect: bool,
    pub retry_interval_sec: u32,
    pub auth_mode: String,
    pub source: String,
    pub connected_at: Option<u64>,
    pub updated_at: u64,
}

/// Persistent SQLite store for non-secret RPC endpoint metadata.
#[derive(Clone)]
pub struct EngineConnectionStore {
    connection: Arc<Mutex<Connection>>,
}

impl EngineConnectionStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        }
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS engine_connections (
                id TEXT PRIMARY KEY CHECK (id = 'active'),
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                transport TEXT NOT NULL,
                service_path TEXT NOT NULL,
                protocol TEXT NOT NULL,
                timeout_ms INTEGER NOT NULL,
                username TEXT NOT NULL,
                connection_mode TEXT NOT NULL,
                auto_reconnect INTEGER NOT NULL,
                retry_interval_sec INTEGER NOT NULL,
                auth_mode TEXT NOT NULL,
                source TEXT NOT NULL,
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
                "engine connection database lock poisoned",
            )))
        })
    }

    pub fn get(&self) -> rusqlite::Result<Option<RpcConnectionProfile>> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT host, port, transport, service_path, protocol, timeout_ms,
                        username, connection_mode, auto_reconnect, retry_interval_sec,
                        auth_mode, source, updated_at
                 FROM engine_connections
                 WHERE id = 'active'",
                [],
                |row| {
                    Ok(RpcConnectionProfile {
                        host: row.get(0)?,
                        port: row.get::<_, i64>(1)? as u16,
                        transport: row.get(2)?,
                        service_path: row.get(3)?,
                        protocol: row.get(4)?,
                        timeout_ms: row.get::<_, i64>(5)? as u64,
                        username: row.get(6)?,
                        connection_mode: row.get(7)?,
                        auto_reconnect: row.get::<_, i64>(8)? != 0,
                        retry_interval_sec: row.get::<_, i64>(9)? as u32,
                        auth_mode: row.get(10)?,
                        source: row.get(11)?,
                        connected_at: None,
                        updated_at: row.get::<_, i64>(12)? as u64,
                    })
                },
            )
            .optional()
    }

    pub fn save(&self, profile: &RpcConnectionProfile) -> rusqlite::Result<()> {
        let connection = self.lock()?;
        connection.execute(
            "INSERT INTO engine_connections
                (id, host, port, transport, service_path, protocol, timeout_ms,
                 username, connection_mode, auto_reconnect, retry_interval_sec,
                 auth_mode, source, updated_at)
             VALUES ('active', ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(id) DO UPDATE SET
                host = excluded.host,
                port = excluded.port,
                transport = excluded.transport,
                service_path = excluded.service_path,
                protocol = excluded.protocol,
                timeout_ms = excluded.timeout_ms,
                username = excluded.username,
                connection_mode = excluded.connection_mode,
                auto_reconnect = excluded.auto_reconnect,
                retry_interval_sec = excluded.retry_interval_sec,
                auth_mode = excluded.auth_mode,
                source = excluded.source,
                updated_at = excluded.updated_at",
            params![
                profile.host,
                profile.port as i64,
                profile.transport,
                profile.service_path,
                profile.protocol,
                profile.timeout_ms as i64,
                profile.username,
                profile.connection_mode,
                profile.auto_reconnect as i64,
                profile.retry_interval_sec as i64,
                profile.auth_mode,
                profile.source,
                profile.updated_at as i64,
            ],
        )?;
        Ok(())
    }
}

/// Workspace-scoped pivot route, SOCKS proxy, or port forwarding rule persisted in SQLite.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PivotRecord {
    pub id: String,
    pub workspace_id: String,
    pub kind: String,
    pub destination: String,
    pub netmask: Option<String>,
    pub gateway_session_id: String,
    pub gateway_label: String,
    pub gateway_ip: Option<String>,
    pub local_bind: String,
    pub local_port: Option<u16>,
    pub remote_host: Option<String>,
    pub remote_port: Option<u16>,
    pub status: String,
    pub layer: u32,
    pub auto_register: bool,
    pub enforce_hop_limit: bool,
    pub framework_job_id: Option<String>,
    pub last_verified_at: Option<u64>,
    pub last_latency_ms: Option<u64>,
    pub last_error: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Clone)]
pub struct PivotStore {
    connection: Arc<Mutex<Connection>>,
}

impl PivotStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        }
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS pivot_routes (
                id TEXT PRIMARY KEY,
                workspace_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                destination TEXT NOT NULL,
                netmask TEXT,
                gateway_session_id TEXT NOT NULL,
                gateway_label TEXT NOT NULL,
                gateway_ip TEXT,
                local_bind TEXT NOT NULL,
                local_port INTEGER,
                remote_host TEXT,
                remote_port INTEGER,
                status TEXT NOT NULL,
                layer INTEGER NOT NULL,
                auto_register INTEGER NOT NULL,
                enforce_hop_limit INTEGER NOT NULL,
                framework_job_id TEXT,
                last_verified_at INTEGER,
                last_latency_ms INTEGER,
                last_error TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_pivot_routes_workspace
                ON pivot_routes (workspace_id, created_at ASC);",
        )?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    fn lock(&self) -> rusqlite::Result<std::sync::MutexGuard<'_, Connection>> {
        self.connection.lock().map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                "pivot routes database lock poisoned",
            )))
        })
    }

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<PivotRecord> {
        Ok(PivotRecord {
            id: row.get(0)?,
            workspace_id: row.get(1)?,
            kind: row.get(2)?,
            destination: row.get(3)?,
            netmask: row.get(4)?,
            gateway_session_id: row.get(5)?,
            gateway_label: row.get(6)?,
            gateway_ip: row.get(7)?,
            local_bind: row.get(8)?,
            local_port: row.get::<_, Option<i64>>(9)?.map(|v| v as u16),
            remote_host: row.get(10)?,
            remote_port: row.get::<_, Option<i64>>(11)?.map(|v| v as u16),
            status: row.get(12)?,
            layer: row.get::<_, i64>(13)? as u32,
            auto_register: row.get::<_, i64>(14)? != 0,
            enforce_hop_limit: row.get::<_, i64>(15)? != 0,
            framework_job_id: row.get(16)?,
            last_verified_at: row.get::<_, Option<i64>>(17)?.map(|v| v as u64),
            last_latency_ms: row.get::<_, Option<i64>>(18)?.map(|v| v as u64),
            last_error: row.get(19)?,
            created_at: row.get::<_, i64>(20)? as u64,
            updated_at: row.get::<_, i64>(21)? as u64,
        })
    }

    pub fn list(&self, workspace_id: &str) -> rusqlite::Result<Vec<PivotRecord>> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, workspace_id, kind, destination, netmask, gateway_session_id,
                    gateway_label, gateway_ip, local_bind, local_port, remote_host,
                    remote_port, status, layer, auto_register, enforce_hop_limit,
                    framework_job_id, last_verified_at, last_latency_ms, last_error,
                    created_at, updated_at
             FROM pivot_routes
             WHERE workspace_id = ?1
             ORDER BY created_at ASC",
        )?;
        let rows = statement.query_map(params![workspace_id], Self::row_to_record)?;
        rows.collect()
    }

    pub fn get(&self, workspace_id: &str, pivot_id: &str) -> rusqlite::Result<Option<PivotRecord>> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT id, workspace_id, kind, destination, netmask, gateway_session_id,
                        gateway_label, gateway_ip, local_bind, local_port, remote_host,
                        remote_port, status, layer, auto_register, enforce_hop_limit,
                        framework_job_id, last_verified_at, last_latency_ms, last_error,
                        created_at, updated_at
                 FROM pivot_routes
                 WHERE workspace_id = ?1 AND id = ?2",
                params![workspace_id, pivot_id],
                Self::row_to_record,
            )
            .optional()
    }

    pub fn create(&self, mut record: PivotRecord) -> rusqlite::Result<PivotRecord> {
        let now = Self::now();
        if record.id.is_empty() {
            record.id = format!("piv-{}", uuid::Uuid::new_v4());
        }
        record.created_at = now;
        record.updated_at = now;
        let connection = self.lock()?;
        connection.execute(
            "INSERT INTO pivot_routes
                (id, workspace_id, kind, destination, netmask, gateway_session_id,
                 gateway_label, gateway_ip, local_bind, local_port, remote_host,
                 remote_port, status, layer, auto_register, enforce_hop_limit,
                 framework_job_id, last_verified_at, last_latency_ms, last_error,
                 created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                     ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
            params![
                record.id,
                record.workspace_id,
                record.kind,
                record.destination,
                record.netmask,
                record.gateway_session_id,
                record.gateway_label,
                record.gateway_ip,
                record.local_bind,
                record.local_port.map(i64::from),
                record.remote_host,
                record.remote_port.map(i64::from),
                record.status,
                i64::from(record.layer),
                record.auto_register as i64,
                record.enforce_hop_limit as i64,
                record.framework_job_id,
                record.last_verified_at.map(|v| v as i64),
                record.last_latency_ms.map(|v| v as i64),
                record.last_error,
                record.created_at as i64,
                record.updated_at as i64,
            ],
        )?;
        Ok(record)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_runtime(
        &self,
        workspace_id: &str,
        pivot_id: &str,
        status: &str,
        framework_job_id: Option<&str>,
        last_verified_at: Option<u64>,
        last_latency_ms: Option<u64>,
        last_error: Option<&str>,
    ) -> rusqlite::Result<Option<PivotRecord>> {
        let now = Self::now();
        {
            let connection = self.lock()?;
            let changed = connection.execute(
                "UPDATE pivot_routes
                 SET status = ?1,
                     framework_job_id = ?2,
                     last_verified_at = ?3,
                     last_latency_ms = ?4,
                     last_error = ?5,
                     updated_at = ?6
                 WHERE workspace_id = ?7 AND id = ?8",
                params![
                    status,
                    framework_job_id,
                    last_verified_at.map(|v| v as i64),
                    last_latency_ms.map(|v| v as i64),
                    last_error,
                    now as i64,
                    workspace_id,
                    pivot_id,
                ],
            )?;
            if changed == 0 {
                return Ok(None);
            }
        }
        self.get(workspace_id, pivot_id)
    }

    pub fn delete(
        &self,
        workspace_id: &str,
        pivot_id: &str,
    ) -> rusqlite::Result<Option<PivotRecord>> {
        let existing = self.get(workspace_id, pivot_id)?;
        let Some(record) = existing else {
            return Ok(None);
        };
        let connection = self.lock()?;
        connection.execute(
            "DELETE FROM pivot_routes WHERE workspace_id = ?1 AND id = ?2",
            params![workspace_id, pivot_id],
        )?;
        Ok(Some(record))
    }

    pub fn flush(&self, workspace_id: &str) -> rusqlite::Result<Vec<PivotRecord>> {
        let existing = self.list(workspace_id)?;
        let connection = self.lock()?;
        connection.execute(
            "DELETE FROM pivot_routes WHERE workspace_id = ?1",
            params![workspace_id],
        )?;
        Ok(existing)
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

struct EngineRuntimeInner {
    mode: EngineMode,
    session: Option<Arc<FrameworkSession<MessagePackTransport>>>,
    credentials: Option<FrameworkCredentials>,
    profile: Option<RpcConnectionProfile>,
}

/// Thread-safe, hot-swappable Framework RPC runtime handle.
#[derive(Clone)]
pub struct EngineRuntime {
    inner: Arc<std::sync::RwLock<EngineRuntimeInner>>,
}

impl EngineRuntime {
    fn from_inner(inner: EngineRuntimeInner) -> Self {
        Self {
            inner: Arc::new(std::sync::RwLock::new(inner)),
        }
    }

    pub fn not_configured() -> Self {
        Self::from_inner(EngineRuntimeInner {
            mode: EngineMode::NotConfigured,
            session: None,
            credentials: None,
            profile: None,
        })
    }

    pub fn unsupported_protocol() -> Self {
        Self::from_inner(EngineRuntimeInner {
            mode: EngineMode::UnsupportedProtocol,
            session: None,
            credentials: None,
            profile: None,
        })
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
        Self::configured_with_profile(client, token, credentials, None)
    }

    pub fn configured_with_profile(
        client: Arc<RpcClient<MessagePackTransport>>,
        token: Option<SecretString>,
        credentials: Option<(String, SecretString)>,
        profile: Option<RpcConnectionProfile>,
    ) -> Self {
        let session = Some(Arc::new(match token {
            Some(token) => FrameworkSession::with_existing_token(client, token),
            None => FrameworkSession::new(client),
        }));
        let credentials =
            credentials.map(|(username, password)| FrameworkCredentials { username, password });
        Self::from_inner(EngineRuntimeInner {
            mode: EngineMode::Configured,
            session,
            credentials,
            profile,
        })
    }

    pub fn mode(&self) -> EngineMode {
        self.inner
            .read()
            .map(|guard| guard.mode)
            .unwrap_or(EngineMode::NotConfigured)
    }

    pub fn session(&self) -> Option<Arc<FrameworkSession<MessagePackTransport>>> {
        self.inner
            .read()
            .ok()
            .and_then(|guard| guard.session.clone())
    }

    pub fn profile(&self) -> Option<RpcConnectionProfile> {
        self.inner
            .read()
            .ok()
            .and_then(|guard| guard.profile.clone())
    }

    pub fn has_credentials(&self) -> bool {
        self.inner
            .read()
            .map(|guard| guard.credentials.is_some())
            .unwrap_or(false)
    }

    /// Atomically replace the active Framework session and credentials,
    /// returning any prior session so the caller can log it out outside the lock.
    pub fn swap_connection(
        &self,
        session: Arc<FrameworkSession<MessagePackTransport>>,
        credentials: Option<(String, SecretString)>,
        profile: RpcConnectionProfile,
    ) -> Option<Arc<FrameworkSession<MessagePackTransport>>> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let previous = guard.session.replace(session);
        guard.mode = EngineMode::Configured;
        guard.credentials =
            credentials.map(|(username, password)| FrameworkCredentials { username, password });
        guard.profile = Some(profile);
        previous
    }

    /// Atomically disconnect the active Framework session and clear in-memory
    /// credentials while preserving non-secret profile metadata for easy reconnect.
    pub fn disconnect(&self) -> Option<Arc<FrameworkSession<MessagePackTransport>>> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let previous = guard.session.take();
        guard.credentials = None;
        guard.mode = EngineMode::NotConfigured;
        if let Some(profile) = guard.profile.as_mut() {
            profile.connected_at = None;
        }
        previous
    }

    pub async fn initialize(&self) -> Result<(), RpcError> {
        let (session, credentials) = {
            let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
            (guard.session.clone(), guard.credentials.clone())
        };
        let session = session.ok_or(RpcError::Authentication)?;
        if let Some(credentials) = credentials.as_ref() {
            if let Err(error) = session
                .login(
                    credentials.username.clone(),
                    credentials.password.expose_secret().to_owned(),
                )
                .await
            {
                tracing::error!(stage = "auth.login", error = %error, "Framework RPC initialization failed");
                return Err(error);
            }
        } else if !session.is_authenticated().await {
            tracing::error!(
                stage = "authentication",
                "Framework RPC initialization has no authenticated session"
            );
            return Err(RpcError::Authentication);
        }

        match session.version().await {
            Ok(_) => {
                if let Ok(mut guard) = self.inner.write()
                    && let Some(profile) = guard.profile.as_mut()
                {
                    profile.connected_at = Some(
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs(),
                    );
                }
                tracing::info!(
                    stage = "core.version",
                    "Framework RPC initialization succeeded"
                );
                Ok(())
            }
            Err(error) => {
                tracing::error!(stage = "core.version", error = %error, "Framework RPC initialization failed");
                Err(error)
            }
        }
    }

    pub async fn reconnect(&self) -> Result<(), RpcError> {
        let (session, credentials) = {
            let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
            (guard.session.clone(), guard.credentials.clone())
        };
        let credentials = credentials.ok_or(RpcError::Authentication)?;
        let session = session.ok_or(RpcError::Authentication)?;
        session
            .login(
                credentials.username.clone(),
                credentials.password.expose_secret().to_owned(),
            )
            .await?;
        if let Ok(mut guard) = self.inner.write()
            && let Some(profile) = guard.profile.as_mut()
        {
            profile.connected_at = Some(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            );
        }
        Ok(())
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
            .create("assessment_one", "Test workspace")
            .expect("workspace should be created");
        let reopened = WorkspaceStore::open(&path).expect("workspace should reopen");
        let workspaces = reopened.list().expect("workspaces should list");
        assert_eq!(workspaces.len(), 1);
        assert_eq!(workspaces[0].slug, "assessment_one");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn workspace_store_migrates_legacy_cidr_column() {
        let path =
            std::env::temp_dir().join(format!("msf-nexus-legacy-workspaces-{}.db", Uuid::new_v4()));
        let legacy = Connection::open(&path).expect("legacy database should open");
        legacy
            .execute_batch(
                "CREATE TABLE workspaces (
                id TEXT PRIMARY KEY,
                slug TEXT NOT NULL UNIQUE,
                display_name TEXT NOT NULL,
                cidr TEXT NOT NULL,
                status TEXT NOT NULL,
                description TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            INSERT INTO workspaces
                (id, slug, display_name, cidr, status, description, created_at, updated_at)
            VALUES
                ('ws-legacy', 'legacy', 'legacy', '10.0.0.0/8', 'active', 'Imported', 1, 1);",
            )
            .expect("legacy schema should be created");
        drop(legacy);

        let store = WorkspaceStore::open(&path).expect("legacy workspace database should migrate");
        let records = store.list().expect("migrated workspace should list");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].slug, "legacy");
        let connection = Connection::open(&path).expect("migrated database should reopen");
        let has_cidr: bool = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('workspaces') WHERE name = 'cidr')",
                [],
                |row| row.get(0),
            )
            .expect("workspace schema should be readable");
        assert!(!has_cidr, "legacy CIDR column should be removed");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn workspace_store_persists_a_single_active_selection() {
        let path =
            std::env::temp_dir().join(format!("msf-nexus-active-workspace-{}.db", Uuid::new_v4()));
        let store = WorkspaceStore::open(&path).expect("workspace store should open");
        let first = store
            .create("assessment_one", "First workspace")
            .expect("first workspace should be created");
        let second = store
            .create("assessment_two", "Second workspace")
            .expect("second workspace should be created");

        store
            .set_active(&second.id)
            .expect("active workspace should update")
            .expect("selected workspace should exist");

        let workspaces = store.list().expect("workspaces should list");
        assert_eq!(
            workspaces
                .iter()
                .find(|item| item.id == second.id)
                .unwrap()
                .status,
            "active"
        );
        assert_eq!(
            workspaces
                .iter()
                .find(|item| item.id == first.id)
                .unwrap()
                .status,
            "standby"
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn workspace_store_deletes_workspace_records() {
        let path =
            std::env::temp_dir().join(format!("msf-nexus-delete-workspace-{}.db", Uuid::new_v4()));
        let store = WorkspaceStore::open(&path).expect("workspace store should open");
        let workspace = store
            .create("assessment_delete", "Temporary workspace")
            .expect("workspace should be created");
        let deleted = store
            .delete(&workspace.id)
            .expect("workspace delete should succeed")
            .expect("workspace should exist");
        assert_eq!(deleted.slug, "assessment_delete");
        assert!(store.list().expect("workspaces should list").is_empty());
        assert!(
            store
                .delete(&workspace.id)
                .expect("repeated delete should be safe")
                .is_none()
        );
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
        assert_eq!(operation.status, "approved");
        assert!(operation.approved);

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

    #[test]
    fn loot_and_listener_records_are_workspace_scoped() {
        let path = std::env::temp_dir().join(format!("msf-nexus-assets-{}.db", Uuid::new_v4()));
        let loot = LootStore::open(&path).expect("loot store should open");
        let record = loot
            .create(
                "ws-one",
                "dump.txt",
                1024,
                Some("10.20.0.10"),
                "protected://loot/dump.txt",
            )
            .expect("loot record should persist");
        assert_eq!(loot.list("ws-one").expect("loot list").len(), 1);
        assert_eq!(loot.list("ws-two").expect("empty loot list").len(), 0);
        assert_eq!(record.workspace_id, "ws-one");

        let listeners = ListenerStore::open(&path).expect("listener store should open");
        let listener = listeners
            .create(
                "ws-one",
                "Test handler",
                "windows/meterpreter/reverse_https",
                "10.20.0.1",
                8443,
                "HTTPS",
            )
            .expect("listener record should persist");
        assert_eq!(listener.status, "configured");
        assert_eq!(listeners.list("ws-one").expect("listener list").len(), 1);
        assert_eq!(
            listeners.list("ws-two").expect("empty listener list").len(),
            0
        );
        let _ = std::fs::remove_file(path);
    }
}
