use std::path::Path;

use rusqlite::Connection;

pub fn apply(database_path: &Path) -> rusqlite::Result<()> {
    if let Some(parent) = database_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    }
    let connection = Connection::open(database_path)?;
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at INTEGER NOT NULL
        );",
    )?;
    let applied: i64 = connection.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |row| row.get(0),
    )?;
    if applied >= 1 {
        return Ok(());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    connection.execute(
        "INSERT INTO schema_migrations (version, name, applied_at)
         VALUES (1, 'baseline_persistence_schema', ?1)",
        rusqlite::params![now],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn migration_is_idempotent() {
        let path = std::env::temp_dir().join(format!("msf-nexus-migration-{}.db", Uuid::new_v4()));
        apply(&path).expect("first migration");
        apply(&path).expect("second migration");
        let connection = Connection::open(&path).expect("open migration database");
        let count: i64 = connection
            .query_row("SELECT COUNT(*) FROM schema_migrations", [], |row| {
                row.get(0)
            })
            .expect("migration count");
        assert_eq!(count, 1);
        let _ = std::fs::remove_file(path);
    }
}
