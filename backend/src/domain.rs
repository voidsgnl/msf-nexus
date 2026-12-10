use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use rusqlite::{Connection, params};

#[derive(Clone)]
pub struct FindingStore {
    connection: Arc<Mutex<Connection>>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct FindingRecord {
    pub id: String,
    pub workspace_id: String,
    pub cve: String,
    pub title: String,
    pub severity: String,
    pub host_ip: String,
    pub hostname: String,
    pub service: String,
    pub port: u16,
    pub cvss: String,
    pub module_path: String,
    pub status: String,
    pub summary: String,
}

impl FindingStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        }
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                workspace_id TEXT NOT NULL,
                cve TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                host_ip TEXT NOT NULL,
                hostname TEXT NOT NULL,
                service TEXT NOT NULL,
                port INTEGER NOT NULL,
                cvss TEXT NOT NULL,
                module_path TEXT NOT NULL,
                status TEXT NOT NULL,
                summary TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_findings_workspace ON findings(workspace_id);",
        )?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    fn lock(&self) -> rusqlite::Result<std::sync::MutexGuard<'_, Connection>> {
        self.connection.lock().map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                "finding database lock poisoned",
            )))
        })
    }

    pub fn list(&self, workspace_id: &str) -> rusqlite::Result<Vec<FindingRecord>> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, workspace_id, cve, title, severity, host_ip, hostname, service,
                    port, cvss, module_path, status, summary
             FROM findings WHERE workspace_id = ?1 ORDER BY cve",
        )?;
        let rows = statement.query_map(params![workspace_id], |row| {
            Ok(FindingRecord {
                id: row.get(0)?,
                workspace_id: row.get(1)?,
                cve: row.get(2)?,
                title: row.get(3)?,
                severity: row.get(4)?,
                host_ip: row.get(5)?,
                hostname: row.get(6)?,
                service: row.get(7)?,
                port: row.get::<_, i64>(8)? as u16,
                cvss: row.get(9)?,
                module_path: row.get(10)?,
                status: row.get(11)?,
                summary: row.get(12)?,
            })
        })?;
        rows.collect()
    }

    pub fn update_status(
        &self,
        workspace_id: &str,
        finding_id: &str,
        status: &str,
    ) -> rusqlite::Result<Option<FindingRecord>> {
        if !matches!(status, "Confirmed" | "Investigating" | "Mitigated") {
            return Ok(None);
        }
        let connection = self.lock()?;
        let updated = connection.execute(
            "UPDATE findings SET status = ?1, updated_at = ?2
             WHERE id = ?3 AND workspace_id = ?4",
            params![
                status,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
                finding_id,
                workspace_id
            ],
        )?;
        if updated == 0 {
            return Ok(None);
        }
        let mut statement = connection.prepare(
            "SELECT id, workspace_id, cve, title, severity, host_ip, hostname, service,
                    port, cvss, module_path, status, summary
             FROM findings WHERE id = ?1 AND workspace_id = ?2",
        )?;
        let result = statement.query_row(params![finding_id, workspace_id], |row| {
            Ok(FindingRecord {
                id: row.get(0)?,
                workspace_id: row.get(1)?,
                cve: row.get(2)?,
                title: row.get(3)?,
                severity: row.get(4)?,
                host_ip: row.get(5)?,
                hostname: row.get(6)?,
                service: row.get(7)?,
                port: row.get::<_, i64>(8)? as u16,
                cvss: row.get(9)?,
                module_path: row.get(10)?,
                status: row.get(11)?,
                summary: row.get(12)?,
            })
        });
        match result {
            Ok(record) => Ok(Some(record)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

#[derive(Clone)]
pub struct NotificationStore {
    connection: Arc<Mutex<Connection>>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct NotificationRecord {
    pub id: String,
    pub workspace_id: String,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub subtitle: String,
    pub read: bool,
}

impl NotificationStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        }
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS notifications (
                id TEXT PRIMARY KEY,
                workspace_id TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                subtitle TEXT NOT NULL,
                read INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_notifications_workspace
                ON notifications(workspace_id);",
        )?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    fn lock(&self) -> rusqlite::Result<std::sync::MutexGuard<'_, Connection>> {
        self.connection.lock().map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                "notification database lock poisoned",
            )))
        })
    }

    pub fn list(&self, workspace_id: &str) -> rusqlite::Result<Vec<NotificationRecord>> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, workspace_id, category, severity, title, subtitle, read
             FROM notifications WHERE workspace_id = ?1 ORDER BY created_at DESC",
        )?;
        let rows = statement.query_map(params![workspace_id], |row| {
            Ok(NotificationRecord {
                id: row.get(0)?,
                workspace_id: row.get(1)?,
                category: row.get(2)?,
                severity: row.get(3)?,
                title: row.get(4)?,
                subtitle: row.get(5)?,
                read: row.get::<_, i64>(6)? != 0,
            })
        })?;
        rows.collect()
    }

    pub fn mark_read(
        &self,
        workspace_id: &str,
        notification_id: Option<&str>,
    ) -> rusqlite::Result<()> {
        let connection = self.lock()?;
        if let Some(notification_id) = notification_id {
            connection.execute(
                "UPDATE notifications SET read = 1
                 WHERE id = ?1 AND workspace_id = ?2",
                params![notification_id, workspace_id],
            )?;
        } else {
            connection.execute(
                "UPDATE notifications SET read = 1 WHERE workspace_id = ?1",
                params![workspace_id],
            )?;
        }
        Ok(())
    }

    pub fn create(
        &self,
        workspace_id: &str,
        category: &str,
        severity: &str,
        title: &str,
        subtitle: &str,
    ) -> rusqlite::Result<()> {
        let connection = self.lock()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        connection.execute(
            "INSERT INTO notifications
             (id, workspace_id, category, severity, title, subtitle, read, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)",
            params![
                format!("alert-{}", uuid::Uuid::new_v4()),
                workspace_id,
                category,
                severity,
                title,
                subtitle,
                now
            ],
        )?;
        Ok(())
    }
}

#[derive(Clone)]
pub struct PreferenceStore {
    connection: Arc<Mutex<Connection>>,
}

impl PreferenceStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        }
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS operator_preferences (
                id TEXT PRIMARY KEY,
                alias TEXT NOT NULL,
                role TEXT NOT NULL,
                console_density TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );",
        )?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    pub fn get(&self) -> rusqlite::Result<Option<(String, String, String)>> {
        let connection = self.connection.lock().map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                "preference database lock poisoned",
            )))
        })?;
        let result = connection.query_row(
            "SELECT alias, role, console_density FROM operator_preferences WHERE id = 'operator'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        );
        match result {
            Ok(preferences) => Ok(Some(preferences)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn set(&self, alias: &str, role: &str, console_density: &str) -> rusqlite::Result<()> {
        let connection = self.connection.lock().map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                "preference database lock poisoned",
            )))
        })?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        connection.execute(
            "INSERT INTO operator_preferences
             (id, alias, role, console_density, updated_at)
             VALUES ('operator', ?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
             alias = excluded.alias,
             role = excluded.role,
             console_density = excluded.console_density,
             updated_at = excluded.updated_at",
            params![alias, role, console_density, now],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn preferences_persist_across_store_reopen() {
        let path =
            std::env::temp_dir().join(format!("msf-nexus-preferences-{}.db", Uuid::new_v4()));
        let store = PreferenceStore::open(&path).expect("preference store should open");
        store
            .set("Nexus Operator", "Lead Operator", "comfortable")
            .expect("preferences should persist");
        let reopened = PreferenceStore::open(&path).expect("preference store should reopen");
        assert_eq!(
            reopened.get().expect("preferences should load"),
            Some((
                "Nexus Operator".to_owned(),
                "Lead Operator".to_owned(),
                "comfortable".to_owned()
            ))
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn finding_status_is_workspace_scoped_and_validated() {
        let path = std::env::temp_dir().join(format!("msf-nexus-findings-{}.db", Uuid::new_v4()));
        let store = FindingStore::open(&path).expect("finding store should open");
        let connection = store.connection.lock().expect("connection lock");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        connection
            .execute(
                "INSERT INTO findings
                 (id, workspace_id, cve, title, severity, host_ip, hostname, service, port,
                  cvss, module_path, status, summary, created_at, updated_at)
                 VALUES ('finding-one', 'ws-one', 'CVE-1', 'Test finding', 'High',
                         '10.20.0.10', 'host', 'http', 80, '8.1',
                         'auxiliary/test', 'Confirmed', 'Test summary', ?1, ?1)",
                params![now],
            )
            .expect("test finding should insert");
        drop(connection);

        let updated = store
            .update_status("ws-one", "finding-one", "Mitigated")
            .expect("status update")
            .expect("finding should exist");
        assert_eq!(updated.status, "Mitigated");
        assert!(
            store
                .update_status("ws-two", "finding-one", "Investigating")
                .expect("cross-workspace lookup")
                .is_none()
        );
        assert!(
            store
                .update_status("ws-one", "finding-one", "Unknown")
                .expect("invalid status validation")
                .is_none()
        );
        let _ = std::fs::remove_file(path);
    }
}
