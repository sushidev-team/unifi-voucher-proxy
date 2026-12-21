//! Local, queryable storage for the same credential-free audit events as JSONL.

use std::fs::OpenOptions;
use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};
use serde_json::Value;

const APPLICATION_ID: i32 = 0x5556_5041; // "UVPA", dedicated proxy audit database.
const SCHEMA_VERSION: i32 = 1;
const INSERT: &str = "INSERT INTO audit_events
    (ts, token, action, controller, site, target, count, status, outcome, elapsed_ms)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)";
const SCHEMA: &str = "
    CREATE TABLE audit_events (
        id INTEGER PRIMARY KEY,
        ts TEXT NOT NULL,
        token TEXT NOT NULL,
        action TEXT NOT NULL,
        controller TEXT,
        site TEXT,
        target TEXT,
        count INTEGER,
        status INTEGER NOT NULL,
        outcome TEXT NOT NULL,
        elapsed_ms INTEGER
    ) STRICT;
    CREATE INDEX audit_events_ts ON audit_events(ts);
    CREATE INDEX audit_events_token_ts ON audit_events(token, ts);
    CREATE INDEX audit_events_controller_ts ON audit_events(controller, ts);
    CREATE INDEX audit_events_outcome_ts ON audit_events(outcome, ts);";

pub(crate) fn validate_path(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() || path == Path::new(":memory:") {
        bail!("audit.sqlite must name a persistent database file, not an empty path or :memory:");
    }
    Ok(())
}

pub(crate) fn open_private_connection(path: &Path) -> Result<Connection> {
    validate_path(path)?;
    // Create privately before SQLite opens it. Existing files retain their
    // permissions. NOFOLLOW also guards a symlink swap before SQLite opens.
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error).context("cannot create SQLite audit file"),
    }
    let metadata = path.symlink_metadata()?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        bail!("audit.sqlite must be a regular file, not a directory or symbolic link");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 {
            bail!("audit.sqlite must not be hard-linked");
        }
    }
    // macOS commonly reaches /private/var through a /var symlink. Resolve
    // only the parent; the database filename must still obey NOFOLLOW.
    let absolute = std::path::absolute(path)?;
    let parent = absolute
        .parent()
        .context("audit.sqlite needs a parent directory")?;
    let filename = absolute
        .file_name()
        .context("audit.sqlite needs a file name")?;
    let resolved = parent.canonicalize()?.join(filename);
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let connection = Connection::open_with_flags(resolved, flags)?;
    connection.busy_timeout(Duration::from_millis(100))?;
    connection.pragma_update(None, "trusted_schema", "OFF")?;
    Ok(connection)
}

#[derive(Debug)]
pub(crate) struct SqliteAudit {
    connection: Connection,
}

impl SqliteAudit {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let mut connection = open_private_connection(path)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let application: i32 = transaction.pragma_query_one(None, "application_id")?;
        let version: i32 = transaction.pragma_query_one(None, "user_version")?;
        if application == 0 && version == 0 {
            let count_objects = "SELECT COUNT(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'";
            let objects: i64 = transaction.query_row(count_objects, [], |r| r.get(0))?;
            if objects != 0 {
                bail!("audit.sqlite contains an unrelated database; choose a dedicated file");
            }
            transaction.execute_batch(SCHEMA)?;
            transaction.pragma_update(None, "application_id", APPLICATION_ID)?;
            transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        } else if application != APPLICATION_ID || version != SCHEMA_VERSION {
            bail!("audit.sqlite has an unsupported application id or schema version");
        }
        // Validate the insert contract even when reopening an existing file.
        transaction.prepare(INSERT)?;
        transaction.commit()?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        Ok(Self { connection })
    }

    pub(crate) fn prune(&self, days: u16) -> Result<()> {
        let cutoff = (time::OffsetDateTime::now_utc() - time::Duration::days(days.into()))
            .format(&time::format_description::well_known::Rfc3339)?;
        self.connection
            .execute("DELETE FROM audit_events WHERE ts < ?1", [cutoff])?;
        Ok(())
    }

    pub(crate) fn write(&self, record: &Value) -> Result<()> {
        self.connection.prepare_cached(INSERT)?.execute(params![
            record["ts"].as_str(),
            record["token"].as_str(),
            record["action"].as_str(),
            record["controller"].as_str(),
            record["site"].as_str(),
            record["target"].as_str(),
            record["count"].as_i64(),
            record["status"].as_i64(),
            record["outcome"].as_str(),
            record["elapsedMs"].as_i64(),
        ])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn event() -> Value {
        json!({"ts":"2026-11-11T12:00:00Z", "token":"reception-pc-1",
            "action":"vouchers:create", "controller":"school", "site":"site-a",
            "target":"voucher-id", "count":3, "status":200, "outcome":"ok", "elapsedMs":12})
    }

    #[test]
    fn configured_retention_removes_only_older_activity() {
        let dir = tempfile::tempdir().unwrap();
        let db = SqliteAudit::open(&dir.path().join("retention.sqlite3")).unwrap();
        for timestamp in ["2000-01-01T00:00:00Z", "2099-12-31T23:59:59Z"] {
            let mut row = event();
            row["ts"] = json!(timestamp);
            db.write(&row).unwrap();
        }
        db.prune(30).unwrap();
        let kept: String = db
            .connection
            .query_row("SELECT group_concat(ts) FROM audit_events", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(kept, "2099-12-31T23:59:59Z");
    }

    #[test]
    fn creates_a_private_versioned_database_and_preserves_rows_on_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.sqlite3");
        let database = SqliteAudit::open(&path).unwrap();
        database.write(&event()).unwrap();
        assert_eq!(
            database
                .connection
                .pragma_query_value(None, "journal_mode", |r| r.get::<_, String>(0))
                .unwrap(),
            "wal"
        );
        assert_eq!(
            database
                .connection
                .pragma_query_value(None, "synchronous", |r| r.get::<_, i32>(0))
                .unwrap(),
            2
        );
        assert_eq!(
            database
                .connection
                .pragma_query_value(None, "application_id", |r| r.get::<_, i32>(0))
                .unwrap(),
            APPLICATION_ID
        );
        assert_eq!(
            database
                .connection
                .pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))
                .unwrap(),
            1
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
        drop(database);
        let database = SqliteAudit::open(&path).unwrap();
        database.write(&event()).unwrap();
        let count: i64 = database
            .connection
            .query_row("SELECT count(*) FROM audit_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 2);
        let indexes: i64 = database
            .connection
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE type='index' AND tbl_name='audit_events'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(indexes, 4);
    }

    #[test]
    fn parameters_round_trip_without_sql_injection_and_anonymous_fields_are_null() {
        let dir = tempfile::tempdir().unwrap();
        let database = SqliteAudit::open(&dir.path().join("audit.db")).unwrap();
        let mut record = event();
        record["token"] = json!("staff'); DROP TABLE audit_events; --");
        database.write(&record).unwrap();
        database.write(&json!({"ts":"2026-11-11T12:00:01Z", "token":"-", "action":"/api/self", "status":401, "outcome":"missing_token"})).unwrap();
        let stored: (String, i64, i64, i64) = database
            .connection
            .query_row(
                "SELECT token, count, status, elapsed_ms FROM audit_events WHERE id=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            stored,
            (record["token"].as_str().unwrap().into(), 3, 200, 12)
        );
        let missing: i64 = database.connection.query_row("SELECT count(*) FROM audit_events WHERE id=2 AND controller IS NULL AND site IS NULL AND target IS NULL AND count IS NULL AND elapsed_ms IS NULL", [], |r| r.get(0)).unwrap();
        assert_eq!(missing, 1);
    }

    #[test]
    fn invalid_or_unrelated_databases_are_refused_without_replacing_them() {
        let dir = tempfile::tempdir().unwrap();
        let corrupt = dir.path().join("corrupt.db");
        std::fs::write(&corrupt, "not SQLite").unwrap();
        assert!(SqliteAudit::open(&corrupt).is_err());
        assert_eq!(std::fs::read_to_string(&corrupt).unwrap(), "not SQLite");

        let unrelated = dir.path().join("unrelated.db");
        let connection = Connection::open(&unrelated).unwrap();
        connection.execute_batch("CREATE TABLE business_data (value TEXT); INSERT INTO business_data VALUES ('keep me')").unwrap();
        assert!(SqliteAudit::open(&unrelated)
            .unwrap_err()
            .to_string()
            .contains("unrelated"));
        let value: String = connection
            .query_row("SELECT value FROM business_data", [], |r| r.get(0))
            .unwrap();
        assert_eq!(value, "keep me");

        for (name, app, version) in [
            ("foreign", 123, 0),
            ("future", APPLICATION_ID, 2),
            ("unowned", 0, 1),
        ] {
            let path = dir.path().join(format!("{name}.db"));
            let connection = Connection::open(&path).unwrap();
            connection
                .pragma_update(None, "application_id", app)
                .unwrap();
            connection
                .pragma_update(None, "user_version", version)
                .unwrap();
            assert!(SqliteAudit::open(&path)
                .unwrap_err()
                .to_string()
                .contains("unsupported"));
        }
        let altered = dir.path().join("altered.db");
        drop(SqliteAudit::open(&altered).unwrap());
        Connection::open(&altered)
            .unwrap()
            .execute_batch("ALTER TABLE audit_events RENAME COLUMN outcome TO changed")
            .unwrap();
        assert!(SqliteAudit::open(&altered).is_err());
    }

    #[test]
    fn invalid_paths_are_refused_and_write_failures_are_returned() {
        for path in [Path::new(""), Path::new(":memory:")] {
            assert!(SqliteAudit::open(path)
                .unwrap_err()
                .to_string()
                .contains("persistent"));
        }
        let dir = tempfile::tempdir().unwrap();
        assert!(SqliteAudit::open(dir.path()).is_err());
        assert!(SqliteAudit::open(&dir.path().join("missing/audit.db")).is_err());
        let database = SqliteAudit::open(&dir.path().join("audit.db")).unwrap();
        database
            .connection
            .pragma_update(None, "query_only", "ON")
            .unwrap();
        assert!(database.write(&event()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_and_hard_links_are_refused() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let database = dir.path().join("audit.db");
        drop(SqliteAudit::open(&database).unwrap());
        let link = dir.path().join("symbolic.db");
        symlink(&database, &link).unwrap();
        assert!(SqliteAudit::open(&link)
            .unwrap_err()
            .to_string()
            .contains("symbolic link"));
        std::fs::hard_link(&database, dir.path().join("hard.db")).unwrap();
        assert!(SqliteAudit::open(&database)
            .unwrap_err()
            .to_string()
            .contains("hard-linked"));
    }
}
