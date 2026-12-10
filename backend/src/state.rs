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
    pub operator_auth: Option<OperatorAuth>,
    pub workspaces: Option<WorkspaceStore>,
    pub operations: Option<OperationStore>,
    pub loot: Option<LootStore>,
    pub audit: Option<AuditStore>,
    pub listeners: Option<ListenerStore>,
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
            operator_auth: None,
            workspaces: None,
            operations: None,
            loot: None,
            audit: None,
            listeners: None,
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

    pub fn with_audit(mut self, audit: Option<AuditStore>) -> Self {
        self.audit = audit;
        self
    }

    pub fn with_listeners(mut self, listeners: Option<ListenerStore>) -> Self {
        self.listeners = listeners;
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

    /// Verify that the Nexus SQLite database is reachable and can execute a query.
    pub fn health_check(&self) -> rusqlite::Result<()> {
        let connection = self.lock()?;
        connection.query_row("SELECT 1", [], |row| row.get::<_, i64>(0))?;
        Ok(())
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
        ) {
            Ok(workspace) => workspace,
            Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
            Err(error) => return Err(error),
        };

        for table in [
            "loot_items",
            "audit_events",
            "listeners",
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
pub struct AuditStore {
    connection: Arc<Mutex<Connection>>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct AuditRecord {
    pub id: String,
    pub workspace_id: Option<String>,
    pub action: String,
    pub outcome: String,
    pub detail: Option<String>,
    pub created_at: u64,
}

impl AuditStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        }
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS audit_events (
                    id TEXT PRIMARY KEY,
                    workspace_id TEXT,
                    action TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    detail TEXT,
                    created_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_workspace
                    ON audit_events(workspace_id);",
        )?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    pub fn record(
        &self,
        workspace_id: Option<&str>,
        action: &str,
        outcome: &str,
        detail: Option<&str>,
    ) -> rusqlite::Result<()> {
        let connection = self.connection.lock().map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                "audit database lock poisoned",
            )))
        })?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        connection.execute(
            "INSERT INTO audit_events
                 (id, workspace_id, action, outcome, detail, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                format!("audit-{}", uuid::Uuid::new_v4()),
                workspace_id,
                action,
                outcome,
                detail,
                now
            ],
        )?;
        Ok(())
    }

    pub fn list(&self, workspace_id: &str) -> rusqlite::Result<Vec<AuditRecord>> {
        let connection = self.connection.lock().map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                "audit database lock poisoned",
            )))
        })?;
        let mut statement = connection.prepare(
            "SELECT id, workspace_id, action, outcome, detail, created_at
             FROM audit_events
             WHERE workspace_id = ?1
             ORDER BY created_at DESC
             LIMIT 500",
        )?;
        let rows = statement.query_map(params![workspace_id], |row| {
            Ok(AuditRecord {
                id: row.get(0)?,
                workspace_id: row.get(1)?,
                action: row.get(2)?,
                outcome: row.get(3)?,
                detail: row.get(4)?,
                created_at: row.get::<_, i64>(5)? as u64,
            })
        })?;
        rows.collect()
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
                safe_mode INTEGER NOT NULL DEFAULT 1,
                updated_at INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO safety_settings (id, safe_mode, updated_at)
            VALUES ('global', 1, 0);",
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
    fn workspace_store_persists_a_single_active_selection() {
        let path =
            std::env::temp_dir().join(format!("msf-nexus-active-workspace-{}.db", Uuid::new_v4()));
        let store = WorkspaceStore::open(&path).expect("workspace store should open");
        let first = store
            .create("assessment_one", "10.20.0.0/24", "First scope")
            .expect("first workspace should be created");
        let second = store
            .create("assessment_two", "10.30.0.0/24", "Second scope")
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
            .create("assessment_delete", "10.40.0.0/24", "Temporary scope")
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

    #[test]
    fn audit_events_are_workspace_scoped_and_listed() {
        let path = std::env::temp_dir().join(format!("msf-nexus-audit-{}.db", Uuid::new_v4()));
        let store = AuditStore::open(&path).expect("audit store should open");
        store
            .record(
                Some("ws-one"),
                "finding.status.update",
                "success",
                Some("finding-one"),
            )
            .expect("audit event should persist");
        store
            .record(Some("ws-two"), "workspace.create", "success", None)
            .expect("second audit event should persist");

        let ws_one = store.list("ws-one").expect("workspace audit list");
        assert_eq!(ws_one.len(), 1);
        assert_eq!(ws_one[0].action, "finding.status.update");
        assert_eq!(ws_one[0].workspace_id.as_deref(), Some("ws-one"));

        let ws_two = store.list("ws-two").expect("workspace audit list");
        assert_eq!(ws_two.len(), 1);
        let _ = std::fs::remove_file(path);
    }
}
