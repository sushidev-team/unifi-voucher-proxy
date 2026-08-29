//! The audit trail, and where it goes.
//!
//! The point of an audit log here is answering "what did that app actually do
//! to my controller" months later, so it records the acting token, the
//! operation, and the outcome — and never the token value, the upstream API
//! key, or voucher codes.
//!
//! Every record reaches the log stream (the `audit` tracing target), always.
//! Beyond that, [`AuditSink`] can copy records to an append-only JSONL file
//! with rotation — container log rotation silently eats stdout months before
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
    webhook: Option<Webhook>,
}

impl AuditSink {
    pub fn from_config(cfg: &AuditConfig) -> Result<Self> {
        let file = match &cfg.file {
            Some(path) => Some(Mutex::new(
                RotatingFile::open(path.clone(), cfg.rotate_max_bytes, cfg.rotate_keep)
                    .with_context(|| format!("cannot open audit.file {}", path.display()))?,
            )),
            None => None,
        };
        let webhook = cfg.webhook.as_ref().map(Webhook::new).transpose()?;
        Ok(Self { file, webhook })
    }

    pub fn emit(&self, r: &AuditRecord) {
        // Resolved before the macro rather than inside it. `tracing` only
        // evaluates field expressions when a subscriber is listening, which
        // makes them invisible to coverage and awkward to reason about; these
        // are trivial reads, so computing them unconditionally costs nothing
        // and keeps the record's shape obvious.
        let controller = r.controller.unwrap_or("-");
        let site = r.site.unwrap_or("-");
        let target_id = r.target.unwrap_or("-");
        let count = r.count.unwrap_or(0);
        let elapsed_ms = r.elapsed.as_millis() as u64;

        tracing::info!(
            target: "audit",
            token = r.token,
            action = r.action,
            controller,
            site,
            target_id,
            count,
            status = r.status,
            outcome = r.outcome,
            elapsed_ms,
            "request"
        );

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
        tracing::warn!(
            target: "audit",
            token = "-",
            action = action,
            outcome = reason,
            status = status,
            "rejected"
        );
        self.dispatch(
            json!({
                "ts": timestamp(),
                "token": "-",
                "action": action,
                "status": status,
                "outcome": reason,
            }),
            reason,
        );
    }

    fn dispatch(&self, line: Value, outcome: &str) {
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
            .use_preconfigured_tls(crate::tls::client_config(&Default::default())?)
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
                    tracing::warn!(
                        status = res.status().as_u16(),
                        "audit webhook answered non-2xx"
                    );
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
    fn a_write_failure_is_survived() {
        // Rotation into a directory that has meanwhile vanished: the write
        // fails, the emit does not panic, and serving continues.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let sink = AuditSink::from_config(&AuditConfig {
            file: Some(path.clone()),
            rotate_max_bytes: 4096,
            ..AuditConfig::default()
        })
        .unwrap();
        drop(dir); // the directory is gone; rotation and reopening will fail
        for _ in 0..3 {
            sink.emit(&record("ok", "phone"));
        }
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
