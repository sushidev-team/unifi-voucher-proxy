//! The audit trail, and where it goes.
//!
//! The point of an audit log here is answering "what did that app actually do
//! to my controller" months later, so it records the acting token, the
//! operation, and the outcome — and never the token value, the upstream API
//! key, or voucher codes.
//!
//! Every record reaches the log stream (the `audit` tracing target), always.
//! Beyond that, [`AuditSink`] can copy records to an append-only JSONL file
//! with rotation, retain them in a queryable SQLite database — container log rotation silently eats stdout months before
//! anyone asks the question above — and push the security-relevant subset to a
//! webhook, because a certificate mismatch is something an operator should be
//! told about, not something they should grep for.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result};
use governor::clock::DefaultClock;
use governor::state::{InMemoryState, NotKeyed};
use governor::{Quota, RateLimiter};
use serde_json::{json, Value};

use crate::audit_sqlite::SqliteAudit;
use crate::config::AuditConfig;

/// One line per request.
pub struct AuditRecord<'a> {
    pub token: &'a str,
    pub action: &'a str,
    /// Which controller the request was routed to.
    pub controller: Option<&'a str>,
    pub site: Option<&'a str>,
    pub target: Option<&'a str>,
    pub count: Option<u32>,
    pub status: u16,
    pub outcome: &'a str,
    pub elapsed: Duration,
}

/// Where audit records go. Built from `[audit]` config; with none of it set,
/// records still reach the log stream and nothing else.
#[derive(Debug)]
pub struct AuditSink {
    file: Option<Mutex<RotatingFile>>,
    sqlite: Option<Mutex<SqliteAudit>>,
    webhook: Option<Webhook>,
    retention: Option<u16>,
    denials: AtomicU64,
    faults: AtomicU64,
}

impl AuditSink {
    pub fn from_config(cfg: &AuditConfig) -> Result<Self> {
        let sqlite = cfg
            .sqlite
            .as_ref()
            .map(|path| {
                SqliteAudit::open(path)
                    .with_context(|| format!("cannot open audit.sqlite {}", path.display()))
                    .map(Mutex::new)
            })
            .transpose()?;
        // Catch aliases (including a JSONL symlink to the database) before the
        // file sink can append text to an otherwise valid SQLite file.
        if let (Some(file), Some(database)) = (&cfg.file, &cfg.sqlite) {
            if file
                .canonicalize()
                .ok()
                .is_some_and(|file| database.canonicalize().ok().as_ref() == Some(&file))
            {
                anyhow::bail!("audit.file and audit.sqlite must use different files");
            }
        }
        let file = match &cfg.file {
            Some(path) => Some(Mutex::new(
                RotatingFile::open(path.clone(), cfg.rotate_max_bytes, cfg.rotate_keep)
                    .with_context(|| format!("cannot open audit.file {}", path.display()))?,
            )),
            None => None,
        };
        let webhook = cfg.webhook.as_ref().map(Webhook::new).transpose()?;
        let sink = Self {
            file,
            sqlite,
            webhook,
            retention: cfg.retention_days,
            denials: AtomicU64::default(),
            faults: AtomicU64::default(),
        };
        sink.prune()?;
        Ok(sink)
    }

    pub fn prune(&self) -> Result<()> {
        if let (Some(db), Some(days)) = (&self.sqlite, self.retention) {
            anyhow::ensure!((1..=3650).contains(&days), "invalid history retention");
            db.lock().expect("audit SQLite poisoned").prune(days)?;
        }
        Ok(())
    }

    pub fn security_metrics(&self) -> String {
        let denied = self.denials.load(Ordering::Relaxed);
        let failures = self.faults.load(Ordering::Relaxed);
        let dropped = self
            .webhook
            .as_ref()
            .map_or(0, |w| w.dropped.load(Ordering::Relaxed));
        format!(
            "# TYPE uvp_security_denials_total counter
uvp_security_denials_total {denied}
# TYPE uvp_security_failures_total counter
uvp_security_failures_total {failures}
# TYPE uvp_webhook_dropped_total counter
uvp_webhook_dropped_total {dropped}
"
        )
    }

    fn observe(&self, status: u16) {
        if (400..500).contains(&status) {
            self.denials.fetch_add(1, Ordering::Relaxed);
        }
        if status >= 500 {
            self.faults.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn emit(&self, r: &AuditRecord) {
        self.observe(r.status);
        // Resolved before the macro rather than inside it. `tracing` only
        // evaluates field expressions when a subscriber is listening, which
        // makes them invisible to coverage and awkward to reason about; these
        // are trivial reads, so computing them unconditionally costs nothing
        // and keeps the record's shape obvious.
        let AuditRecord {
            token,
            action,
            status,
            outcome,
            ..
        } = *r;
        let controller = r.controller.unwrap_or("-");
        let site = r.site.unwrap_or("-");
        let target_id = r.target.unwrap_or("-");
        let count = r.count.unwrap_or(0);
        let elapsed_ms = r.elapsed.as_millis() as u64;

        let message = "request";
        tracing::info!(
            target: "audit",
            token,
            action,
            controller,
            site,
            target_id,
            count,
            status,
            outcome,
            elapsed_ms,
            message
        );

        if self.file.is_none() && self.sqlite.is_none() && self.webhook.is_none() {
            return;
        }
        self.dispatch(
            json!({
                "ts": timestamp(),
                "token": r.token,
                "action": r.action,
                "controller": r.controller,
                "site": r.site,
                "target": r.target,
                "count": r.count,
                "status": r.status,
                "outcome": r.outcome,
                "elapsedMs": elapsed_ms,
            }),
            r.outcome,
        );
    }

    /// Audit entry for a request that never got as far as identifying a caller.
    pub fn rejected(&self, action: &str, reason: &str, status: u16) {
        self.denied("-", action, reason, status);
    }

    pub(crate) fn denied(&self, token: &str, action: &str, reason: &str, status: u16) {
        self.observe(status);
        tracing::warn!(target: "audit", token, action, outcome=reason, status, "rejected");
        if self.file.is_none() && self.sqlite.is_none() && self.webhook.is_none() {
            return;
        }
        self.dispatch(
            json!({
                "ts": timestamp(),
                "token": token,
                "action": action,
                "status": status,
                "outcome": reason,
            }),
            reason,
        );
    }

    fn dispatch(&self, line: Value, outcome: &str) {
        if let Some(database) = &self.sqlite {
            let database = database.lock().expect("audit SQLite poisoned");
            if let Err(error) = database.write(&line) {
                tracing::error!("cannot write to audit SQLite: {error}");
            }
        }
        if let Some(file) = &self.file {
            let mut file = file.lock().expect("audit file poisoned");
            if let Err(e) = file.write_line(&line.to_string()) {
                // The stream copy above already has the record; losing the
                // file copy is reported, not fatal — a full disk must not
                // take voucher issuing down with it.
                tracing::error!("cannot write to the audit file: {e}");
            }
        }
        if let Some(hook) = &self.webhook {
            hook.send(line, outcome);
        }
    }
}

fn timestamp() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// An append-only file that rotates by size: `audit.jsonl` becomes
/// `audit.jsonl.1`, `.1` becomes `.2`, and everything past `keep` is dropped.
#[derive(Debug)]
struct RotatingFile {
    path: PathBuf,
    max_bytes: u64,
    keep: u32,
    file: File,
    written: u64,
}

impl RotatingFile {
    fn open(path: PathBuf, max_bytes: u64, keep: u32) -> std::io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let written = file.metadata()?.len();
        Ok(Self {
            path,
            max_bytes,
            keep,
            file,
            written,
        })
    }

    fn write_line(&mut self, line: &str) -> std::io::Result<()> {
        if self.written + line.len() as u64 + 1 > self.max_bytes {
            self.rotate()?;
        }
        self.file.write_all(line.as_bytes())?;
        self.file.write_all(b"\n")?;
        self.written += line.len() as u64 + 1;
        Ok(())
    }

    fn rotate(&mut self) -> std::io::Result<()> {
        let numbered = |n: u32| {
            let mut p = self.path.as_os_str().to_owned();
            p.push(format!(".{n}"));
            PathBuf::from(p)
        };
        // With keep = 0 there is nothing to keep: start the file over.
        if self.keep > 0 {
            let _ = std::fs::remove_file(numbered(self.keep));
            for n in (1..self.keep).rev() {
                let _ = std::fs::rename(numbered(n), numbered(n + 1));
            }
            std::fs::rename(&self.path, numbered(1))?;
        }
        self.file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)?;
        self.written = 0;
        Ok(())
    }
}

/// Pushes matching records to an HTTP endpoint, fire-and-forget.
#[derive(Debug)]
struct Webhook {
    url: String,
    events: HashSet<String>,
    client: reqwest::Client,
    /// Bounds outbound posts. A flood of failed logins is itself a
    /// security event; letting it become a flood of outbound requests would
    /// hand the flooder an amplifier.
    limiter: RateLimiter<NotKeyed, InMemoryState, DefaultClock>,
    dropped: AtomicU64,
}

impl Webhook {
    fn new(cfg: &crate::config::WebhookConfig) -> Result<Self> {
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(crate::tls::client_config(&Default::default())?)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .context("failed to build the audit webhook client")?;
        let per_minute = std::num::NonZeroU32::new(cfg.max_per_minute)
            .context("audit.webhook.max_per_minute must be at least 1")?;
        Ok(Self {
            url: cfg.url.clone(),
            events: cfg.events.iter().cloned().collect(),
            client,
            limiter: RateLimiter::direct(Quota::per_minute(per_minute)),
            dropped: AtomicU64::new(0),
        })
    }

    fn send(&self, record: Value, outcome: &str) {
        if !self.events.contains(outcome) {
            return;
        }
        if self.limiter.check().is_err() {
            let dropped = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            tracing::warn!(dropped, "audit webhook over its rate limit, record dropped");
            return;
        }
        // Fire-and-forget: the request path must not wait on a notification
        // endpoint. Outside a runtime (unit tests of other modules) there is
        // nowhere to spawn, so the record is counted as dropped instead.
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            tracing::warn!("no async runtime, audit webhook record dropped");
            return;
        };
        let client = self.client.clone();
        let url = self.url.clone();
        let payload = json!({ "service": "unifi-voucher-proxy", "record": record });
        handle.spawn(async move {
            match client.post(&url).json(&payload).send().await {
                Ok(res) if !res.status().is_success() => {
                    let status = res.status().as_u16();
                    tracing::warn!(status, "audit webhook answered non-2xx");
                }
                Ok(_) => {}
                Err(e) => tracing::warn!("audit webhook failed: {e}"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::WebhookConfig;

    #[test]
    fn retention_removes_old_records_on_reopen_and_preserves_new_history() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("events.sqlite");
        let mut cfg = AuditConfig {
            sqlite: Some(file.clone()),
            retention_days: Some(7),
            ..AuditConfig::default()
        };
        let sink = AuditSink::from_config(&cfg).unwrap();
        sink.emit(&record("ok", "old"));
        let db = rusqlite::Connection::open(file).unwrap();
        db.execute("UPDATE audit_events SET ts='2000-01-01T00:00:00Z'", [])
            .unwrap();
        sink.emit(&record("ok", "recent"));
        drop(sink);
        let _reopened = AuditSink::from_config(&cfg).unwrap();
        let tokens: String = db
            .query_row("SELECT group_concat(token) FROM audit_events", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(tokens, "recent");
        cfg.retention_days = Some(0);
        assert!(AuditSink::from_config(&cfg).is_err());
    }

    fn record<'a>(outcome: &'a str, token: &'a str) -> AuditRecord<'a> {
        AuditRecord {
            token,
            action: "vouchers:create",
            controller: Some("default"),
            site: Some("default"),
            target: Some("v1"),
            count: Some(3),
            status: 200,
            outcome,
            elapsed: Duration::from_millis(12),
        }
    }

    /// The audit path must never panic — it runs on every request, including
    /// the ones that are already going wrong.
    ///
    /// A subscriber has to be active for this to test anything: `tracing`
    /// macros do not evaluate their field expressions when nothing is
    /// listening, so without one the `unwrap_or` fallbacks below never run.
    #[test]
    fn emits_records_with_and_without_optional_fields() {
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_test_writer()
                .finish(),
        );
        // A callsite that was first reached with no subscriber installed caches
        // "nobody is interested" globally, and a thread-local default does not
        // invalidate that. Without this the macro below would still skip its
        // field expressions.
        tracing::callsite::rebuild_interest_cache();

        let sink = AuditSink::from_config(&AuditConfig::default()).unwrap();
        sink.emit(&record("ok", "phone"));
        sink.emit(&AuditRecord {
            token: "phone",
            action: "sites:list",
            controller: None,
            site: None,
            target: None,
            count: None,
            status: 403,
            outcome: "forbidden",
            elapsed: Duration::ZERO,
        });
        sink.rejected("/some/path", "unknown_token", 401);
    }

    #[test]
    fn the_file_sink_writes_one_json_object_per_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let sink = AuditSink::from_config(&AuditConfig {
            file: Some(path.clone()),
            ..AuditConfig::default()
        })
        .unwrap();

        sink.emit(&record("ok", "phone"));
        sink.rejected("/api/self", "unknown_token", 401);

        let content = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<Value> = content
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["token"], "phone");
        assert_eq!(lines[0]["action"], "vouchers:create");
        assert_eq!(lines[0]["controller"], "default");
        assert_eq!(lines[0]["count"], 3);
        assert!(lines[0]["ts"].as_str().unwrap().contains('T'));
        assert_eq!(lines[1]["token"], "-");
        assert_eq!(lines[1]["outcome"], "unknown_token");
    }

    #[test]
    fn the_file_rotates_by_size_and_keeps_the_configured_generations() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut file = RotatingFile::open(path.clone(), 256, 2).unwrap();

        let line = format!("{{\"filler\": \"{}\"}}", "x".repeat(100));
        for _ in 0..8 {
            file.write_line(&line).unwrap();
        }

        assert!(path.exists());
        assert!(path.with_extension("jsonl.1").exists());
        assert!(path.with_extension("jsonl.2").exists());
        assert!(
            !path.with_extension("jsonl.3").exists(),
            "generations past keep must be dropped"
        );
        // No file ever grows past the ceiling.
        for p in [&path, &path.with_extension("jsonl.1")] {
            assert!(std::fs::metadata(p).unwrap().len() <= 256, "{p:?}");
        }
    }

    #[test]
    fn keep_zero_truncates_instead_of_keeping_generations() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut file = RotatingFile::open(path.clone(), 64, 0).unwrap();
        for _ in 0..10 {
            file.write_line(&"y".repeat(40)).unwrap();
        }
        assert!(std::fs::metadata(&path).unwrap().len() <= 64);
        assert!(!path.with_extension("jsonl.1").exists());
    }

    #[test]
    fn an_existing_file_is_appended_to_not_truncated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        std::fs::write(&path, "{\"earlier\": true}\n").unwrap();
        let mut file = RotatingFile::open(path.clone(), 4096, 2).unwrap();
        file.write_line("{\"later\": true}").unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("earlier") && content.contains("later"));
    }

    #[test]
    fn an_unopenable_audit_file_is_a_build_error_not_a_silent_noop() {
        let err = AuditSink::from_config(&AuditConfig {
            file: Some(PathBuf::from("/nonexistent-dir-zz/audit.jsonl")),
            ..AuditConfig::default()
        })
        .unwrap_err();
        assert!(format!("{err:#}").contains("audit.file"), "{err:#}");
    }

    #[test]
    fn sqlite_can_run_alone_or_alongside_jsonl_and_reopens_without_losing_events() {
        let dir = tempfile::tempdir().unwrap();
        let database = dir.path().join("audit.sqlite3");
        let jsonl = dir.path().join("audit.jsonl");
        std::fs::write(&jsonl, "").unwrap();
        let cfg = AuditConfig {
            sqlite: Some(database.clone()),
            file: Some(jsonl.clone()),
            ..AuditConfig::default()
        };
        let sink = AuditSink::from_config(&cfg).unwrap();
        sink.emit(&record("ok", "phone"));
        sink.rejected("/api/self", "unknown_token", 401);
        drop(sink);
        let connection = rusqlite::Connection::open(&database).unwrap();
        let persisted: i64 = connection
            .query_row("SELECT count(*) FROM audit_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(persisted, 2);
        let optional: i64 = connection.query_row("SELECT count(*) FROM audit_events WHERE status=401 AND controller IS NULL AND elapsed_ms IS NULL", [], |r| r.get(0)).unwrap();
        assert_eq!(optional, 1);
        assert_eq!(std::fs::read_to_string(jsonl).unwrap().lines().count(), 2);
        let sink = AuditSink::from_config(&AuditConfig { file: None, ..cfg }).unwrap();
        sink.emit(&record("ok", "another-device"));
        let persisted: i64 = connection
            .query_row("SELECT count(*) FROM audit_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(persisted, 3);
    }

    #[test]
    fn invalid_sqlite_destinations_and_jsonl_aliases_fail_before_serving() {
        let dir = tempfile::tempdir().unwrap();
        let err = AuditSink::from_config(&AuditConfig {
            sqlite: Some(dir.path().join("missing/audit.db")),
            ..AuditConfig::default()
        })
        .unwrap_err();
        assert!(format!("{err:#}").contains("audit.sqlite"));
        let path = dir.path().join("audit.db");
        let err = AuditSink::from_config(&AuditConfig {
            file: Some(path.clone()),
            sqlite: Some(path),
            ..AuditConfig::default()
        })
        .unwrap_err();
        assert!(err.to_string().contains("different files"));
    }

    #[test]
    fn sqlite_write_failures_are_logged_and_do_not_suppress_the_file_copy() {
        let dir = tempfile::tempdir().unwrap();
        let trace = dir.path().join("trace.log");
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .without_time()
                .with_writer(File::create(&trace).unwrap())
                .finish(),
        );
        tracing::callsite::rebuild_interest_cache();
        let path = dir.path().join("audit.db");
        let file = dir.path().join("audit.jsonl");
        let sink = AuditSink::from_config(&AuditConfig {
            sqlite: Some(path.clone()),
            file: Some(file.clone()),
            ..AuditConfig::default()
        })
        .unwrap();
        let blocker = rusqlite::Connection::open(path).unwrap();
        blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
        sink.emit(&record("ok", "phone"));
        assert!(std::fs::read_to_string(&trace)
            .unwrap()
            .contains("cannot write to audit SQLite"));
        assert_eq!(std::fs::read_to_string(&file).unwrap().lines().count(), 1);
        blocker.execute_batch("ROLLBACK").unwrap();
        sink.emit(&record("ok", "phone"));
        let persisted: i64 = blocker
            .query_row("SELECT count(*) FROM audit_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(persisted, 1);
    }

    #[test]
    fn sqlite_serializes_concurrent_writers_while_an_analysis_reader_keeps_its_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.db");
        let sink = std::sync::Arc::new(
            AuditSink::from_config(&AuditConfig {
                sqlite: Some(path.clone()),
                ..AuditConfig::default()
            })
            .unwrap(),
        );
        let reader = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let before: i64 = reader
            .query_row("SELECT count(*) FROM audit_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(before, 0);
        let writers: Vec<_> = (0..4)
            .map(|_| {
                let sink = sink.clone();
                std::thread::spawn(move || {
                    for _ in 0..8 {
                        sink.rejected("/api/self", "missing_token", 401);
                    }
                })
            })
            .collect();
        for writer in writers {
            writer.join().unwrap();
        }
        let during: i64 = reader
            .query_row("SELECT count(*) FROM audit_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(during, 0);
        reader.execute_batch("COMMIT").unwrap();
        let after: i64 = reader
            .query_row("SELECT count(*) FROM audit_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(after, 32);
    }

    #[test]
    fn a_write_failure_is_survived() {
        let log_dir = tempfile::tempdir().unwrap();
        let log_path = log_dir.path().join("trace.log");
        let logs = File::create(&log_path).unwrap();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .without_time()
                .with_writer(logs)
                .finish(),
        );
        tracing::callsite::rebuild_interest_cache();
        let dir = tempfile::tempdir().unwrap();
        let sink = AuditSink::from_config(&AuditConfig {
            file: Some(dir.path().join("audit.jsonl")),
            rotate_max_bytes: 4096,
            ..AuditConfig::default()
        })
        .unwrap();
        // An already-open file survives unlinking on Unix. Issue enough
        // records to force rotation, so this actually reaches the I/O error.
        drop(dir);
        for _ in 0..32 {
            sink.emit(&record("ok", "phone"));
        }
        let logs = std::fs::read_to_string(&log_path).unwrap();
        assert!(logs.contains("cannot write to the audit file"), "{logs}");
    }

    fn hook(url: &str, events: &[&str], max_per_minute: u32) -> WebhookConfig {
        WebhookConfig {
            url: url.to_string(),
            events: events.iter().map(|s| s.to_string()).collect(),
            max_per_minute,
        }
    }

    #[tokio::test]
    async fn matching_events_reach_the_webhook_and_others_do_not() {
        let receiver = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(wiremock::ResponseTemplate::new(200))
            .mount(&receiver)
            .await;

        let sink = AuditSink::from_config(&AuditConfig {
            webhook: Some(hook(&receiver.uri(), &["unknown_token"], 60)),
            ..AuditConfig::default()
        })
        .unwrap();

        sink.rejected("/api/self", "unknown_token", 401);
        sink.emit(&record("ok", "phone")); // not in the event list

        // The post is fire-and-forget; give it a moment.
        for _ in 0..50 {
            if !receiver.received_requests().await.unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let received = receiver.received_requests().await.unwrap();
        assert_eq!(received.len(), 1, "only the matching event may be posted");
        let body: Value = serde_json::from_slice(&received[0].body).unwrap();
        assert_eq!(body["service"], "unifi-voucher-proxy");
        assert_eq!(body["record"]["outcome"], "unknown_token");
    }

    #[tokio::test]
    async fn a_non_successful_webhook_response_is_logged_without_losing_the_audit_record() {
        let log_dir = tempfile::tempdir().unwrap();
        let log_path = log_dir.path().join("trace.log");
        let logs = File::create(&log_path).unwrap();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .without_time()
                .with_writer(logs)
                .finish(),
        );
        tracing::callsite::rebuild_interest_cache();
        let receiver = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(wiremock::ResponseTemplate::new(503))
            .expect(1)
            .mount(&receiver)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let sink = AuditSink::from_config(&AuditConfig {
            file: Some(path.clone()),
            webhook: Some(hook(&receiver.uri(), &["unknown_token"], 60)),
            ..AuditConfig::default()
        })
        .unwrap();
        sink.rejected("/api/self", "unknown_token", 401);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if std::fs::read_to_string(&log_path)
                    .unwrap()
                    .contains("audit webhook answered non-2xx")
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the webhook failure must be logged promptly");
        let logs = std::fs::read_to_string(&log_path).unwrap();
        assert!(logs.contains("status=503"), "{logs}");
        let record: Value =
            serde_json::from_str(std::fs::read_to_string(path).unwrap().trim()).unwrap();
        assert_eq!(record["outcome"], "unknown_token");
    }

    #[tokio::test]
    async fn the_webhook_is_rate_limited_so_a_flood_cannot_amplify() {
        let receiver = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(wiremock::ResponseTemplate::new(200))
            .mount(&receiver)
            .await;

        let sink = AuditSink::from_config(&AuditConfig {
            webhook: Some(hook(&receiver.uri(), &["unknown_token"], 2)),
            ..AuditConfig::default()
        })
        .unwrap();

        for _ in 0..20 {
            sink.rejected("/api/self", "unknown_token", 401);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let received = receiver.received_requests().await.unwrap().len();
        assert!(received <= 2, "20 events, limit 2 — got {received} posts");
        assert!(
            sink.webhook
                .as_ref()
                .unwrap()
                .dropped
                .load(Ordering::Relaxed)
                >= 18,
            "the rest must be counted as dropped"
        );
    }

    #[test]
    fn outside_a_runtime_the_webhook_drops_instead_of_panicking() {
        let sink = AuditSink::from_config(&AuditConfig {
            webhook: Some(hook("http://127.0.0.1:9/", &["unknown_token"], 60)),
            ..AuditConfig::default()
        })
        .unwrap();
        sink.rejected("/api/self", "unknown_token", 401);
        assert!(sink
            .security_metrics()
            .contains("uvp_webhook_dropped_total 1\n"));
        assert_eq!(
            sink.webhook
                .as_ref()
                .unwrap()
                .dropped
                .load(Ordering::Relaxed),
            1
        );
    }

    #[tokio::test]
    async fn an_unreachable_webhook_endpoint_does_not_break_the_sink() {
        let sink = AuditSink::from_config(&AuditConfig {
            webhook: Some(hook("http://127.0.0.1:9/", &["unknown_token"], 60)),
            ..AuditConfig::default()
        })
        .unwrap();
        sink.rejected("/api/self", "unknown_token", 401);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    #[test]
    fn a_zero_webhook_budget_is_refused_at_build() {
        let err = AuditSink::from_config(&AuditConfig {
            webhook: Some(hook("http://127.0.0.1:9/", &["unknown_token"], 0)),
            ..AuditConfig::default()
        })
        .unwrap_err();
        assert!(format!("{err:#}").contains("max_per_minute"), "{err:#}");
    }
}
