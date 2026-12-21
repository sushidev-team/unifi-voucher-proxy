//! Only the native manager and the worker open this file. Lifecycle updates
//! and their history rows commit in the same transaction.
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use crate::security::Policy;
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use unifi_voucher_proxy::{
    Config,
    audit::AuditSink,
    auth,
    config::{AuditConfig, ControllerConfig, Limits, Scope, TlsConfig, TokenConfig},
    secret::Secret,
    tls,
};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS desktop (
    id INTEGER PRIMARY KEY CHECK(id=1), host TEXT NOT NULL DEFAULT '',
    pin TEXT NOT NULL DEFAULT '', port INTEGER NOT NULL DEFAULT 8080,
    revision INTEGER NOT NULL DEFAULT 0, applied INTEGER NOT NULL DEFAULT 0,
    stop INTEGER NOT NULL DEFAULT 0, started TEXT, error TEXT
) STRICT;
INSERT OR IGNORE INTO desktop(id) VALUES (1);
CREATE TABLE IF NOT EXISTS monitoring (
    id INTEGER PRIMARY KEY CHECK(id=1), port INTEGER
) STRICT;
INSERT OR IGNORE INTO monitoring(id) VALUES (1);
CREATE TABLE IF NOT EXISTS clients (
    name TEXT PRIMARY KEY COLLATE NOCASE, hash TEXT, sites TEXT NOT NULL,
    scopes TEXT NOT NULL, created TEXT NOT NULL, expires TEXT, revoked TEXT
) STRICT;
CREATE INDEX IF NOT EXISTS desktop_token_history ON audit_events(token,id);
";

pub struct Store {
    pub db: Connection,
    pub directory: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub host: String,
    pub port: u16,
    pub pin: String,
    #[serde(default, rename = "metricsPort")]
    pub metrics_port: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub name: String,
    pub sites: Vec<String>,
    pub scopes: Vec<Scope>,
    pub days: Option<u16>,
    #[serde(default)]
    pub policy: Policy,
}

pub fn now() -> Result<String> {
    Ok(OffsetDateTime::now_utc().format(&Rfc3339)?)
}

pub fn event(db: &Connection, token: &str, action: &str, outcome: &str) -> Result<()> {
    db.execute(
        "INSERT INTO audit_events(ts,token,action,status,outcome) VALUES (?1,?2,?3,?4,?5)",
        params![
            now()?,
            token,
            action,
            if outcome == "ok" { 200 } else { 500 },
            outcome
        ],
    )?;
    Ok(())
}

impl Settings {
    pub fn validate(&mut self) -> Result<()> {
        ensure!(
            self.port >= 1024,
            "Der lokale Port muss zwischen 1024 und 65535 liegen."
        );
        ensure!(
            self.metrics_port
                .is_none_or(|port| port >= 1024 && port != self.port),
            "Invalid metrics port"
        );
        let host = self.host.trim().trim_end_matches('/');
        let authority = host.strip_prefix("https://").unwrap_or(host);
        ensure!(
            !authority.is_empty()
                && !authority.contains(['/', '\\', '@', '?', '#'])
                && !authority.chars().any(char::is_whitespace),
            "Nur einen HTTPS-Host mit optionalem Port angeben."
        );
        let url = url::Url::parse(&format!("https://{authority}"))
            .context("Ungültiger Controller-Host.")?;
        ensure!(
            url.host().is_some() && url.port() != Some(0),
            "Ungültiger Controller-Host."
        );
        self.host = url.origin().ascii_serialization();
        if !self.pin.is_empty() {
            self.pin = tls::normalize_fingerprint(&self.pin)
                .context("Ungültiger SHA-256-Fingerabdruck.")?;
        }
        Ok(())
    }

    // Bind the stored secret to the verified destination and trust policy.
    // Editing a hostname or certificate in SQLite must never redirect a key.
    fn entry(&self) -> Result<keyring_core::Entry> {
        Self::credential(&format!("{}#{}", self.host, self.pin))
    }
    pub fn pickup_entry(name: &str) -> Result<keyring_core::Entry> {
        Self::credential(&format!("scheduled-device/{name}"))
    }
    pub(crate) fn credential(destination: &str) -> Result<keyring_core::Entry> {
        #[cfg(target_os = "macos")]
        let store: std::sync::Arc<keyring_core::CredentialStore> =
            apple_native_keyring_store::keychain::Store::new()?;
        #[cfg(windows)]
        let store: std::sync::Arc<keyring_core::CredentialStore> =
            windows_native_keyring_store::Store::new()?;
        #[cfg(target_os = "linux")]
        let store: std::sync::Arc<keyring_core::CredentialStore> =
            dbus_secret_service_keyring_store::Store::new()?;

        #[cfg(unix)]
        let entry = keyring_core::Entry::new_in_store(&store, crate::ID, destination)?;
        // A controller key belongs to this machine, including in a roaming profile.
        #[cfg(windows)]
        let entry = keyring_core::Entry::new_in_store_with_modifiers(
            &store,
            crate::ID,
            destination,
            &std::collections::HashMap::from([("persistence", "Local")]),
        )?;
        Ok(entry)
    }

    pub fn secret(&self) -> Result<Secret> {
        Ok(Secret::new(self.entry()?.get_password()?))
    }
}

impl Store {
    pub fn open(directory: &Path) -> Result<Self> {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.recursive(true).create(directory)?;
        ensure!(
            directory.symlink_metadata()?.is_dir(),
            "Ungültiges Datenverzeichnis."
        );
        let directory = directory.canonicalize()?;
        let path = directory.join("audit.sqlite3");
        // Reuse the proxy's private file creation and schema checks.
        AuditSink::from_config(&AuditConfig {
            sqlite: Some(path.clone()),
            ..Default::default()
        })?;
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(Duration::from_secs(2))?;
        db.pragma_update(None, "trusted_schema", "OFF")?;
        db.execute_batch(SCHEMA)?;
        db.execute_batch(crate::security::SCHEMA)?;
        db.execute_batch(crate::calendar::SCHEMA)?;
        Ok(Self { db, directory })
    }

    pub fn settings(&self) -> Result<Settings> {
        Ok(self.db.query_row(
            "SELECT host, port, pin, (SELECT port FROM monitoring) FROM desktop",
            [],
            |row| {
                Ok(Settings {
                    host: row.get(0)?,
                    port: row.get(1)?,
                    pin: row.get(2)?,
                    metrics_port: row.get(3)?,
                })
            },
        )?)
    }

    pub fn save(&mut self, mut settings: Settings, key: Secret) -> Result<()> {
        settings.validate()?;
        let _lock = self
            .try_lock()?
            .context("Den Dienst vor dem Speichern stoppen.")?;
        let old = self.settings()?;
        let changed = settings.host != old.host || settings.pin != old.pin;
        if !old.host.is_empty() && settings.host != old.host {
            ensure!(
                !self.has_active()?,
                "Vor einem Controllerwechsel alle aktiven Tokens widerrufen."
            );
        }
        if changed || !key.is_empty() {
            ensure!(
                !key.is_empty()
                    && key.expose().len() <= 1024
                    && key.expose().bytes().all(|b| b.is_ascii_graphic()),
                "Gültigen API-Schlüssel eingeben."
            );
            settings
                .entry()
                .and_then(|entry| Ok(entry.set_password(key.expose())?))
                .context("Der System-Schlüsselspeicher ist nicht verfügbar.")?;
        }
        let tx = self.db.transaction()?;
        tx.execute(
            "UPDATE desktop SET host=?1, port=?2, pin=?3, error=NULL",
            params![settings.host, settings.port, settings.pin],
        )?;
        tx.execute("UPDATE monitoring SET port=?1", [settings.metrics_port])?;
        event(&tx, "-", "settings:save", "ok")?;
        tx.commit()?;
        if changed && !old.host.is_empty() {
            // Access to the old destination is no longer needed.
            old.entry()
                .and_then(|entry| Ok(entry.delete_credential()?))
                .context(
                    "Gespeichert. Alten Schlüssel bitte im System-Schlüsselspeicher entfernen.",
                )?;
        }
        Ok(())
    }

    pub fn issue(&mut self, client: Client) -> Result<String> {
        client.policy.check(client.days)?;
        let name = client.name.trim();
        ensure!(
            !name.is_empty()
                && name != "-"
                && name.len() <= 64
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_. ".contains(&b)),
            "Name mit 1–64 Zeichen aus Buchstaben, Ziffern, Leerzeichen, Punkt, - oder _ angeben."
        );
        ensure!(
            !client.scopes.is_empty() && client.scopes.len() <= 4,
            "Mindestens ein Recht auswählen."
        );
        ensure!(
            !client.sites.is_empty()
                && client.sites.len() <= 100
                && client
                    .sites
                    .iter()
                    .all(|s| (s == "*" && client.sites.len() == 1)
                        || (!s.is_empty()
                            && s.len() <= 128
                            && s.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)))),
            "Gültige Standort-IDs angeben oder ausschließlich * verwenden."
        );
        let expires = if let Some(days) = client.days {
            ensure!(
                (1..=3650).contains(&days),
                "Laufzeit von 1 bis 3650 Tagen angeben."
            );
            Some((OffsetDateTime::now_utc() + time::Duration::days(days.into())).format(&Rfc3339)?)
        } else {
            None
        };
        let (token, hash) = auth::generate_token()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rows = tx.execute("INSERT OR IGNORE INTO clients(name,hash,sites,scopes,created,expires) VALUES (?1,?2,?3,?4,?5,?6)",
            params![name,hash,serde_json::to_string(&client.sites)?,serde_json::to_string(&client.scopes)?,now()?,expires])?;
        ensure!(
            rows == 1,
            "Dieser Name wurde bereits verwendet. Bitte einen anderen wählen."
        );
        tx.execute("UPDATE desktop SET revision=revision+1", [])?;
        tx.execute(
            "INSERT INTO grants(name,policy,renew) VALUES (?1,?2,?3)",
            params![
                name,
                serde_json::to_string(&client.policy)?,
                client.days.filter(|_| client.policy.renew)
            ],
        )?;
        event(&tx, name, "token:create", "ok")?;
        tx.commit()?;
        Ok(token)
    }

    pub fn revoke(&mut self, name: &str) -> Result<()> {
        let tx = self.db.transaction()?;
        let rows = tx.execute("UPDATE clients SET revoked=?1, hash=NULL WHERE name=?2 COLLATE BINARY AND revoked IS NULL",params![now()?,name])?;
        ensure!(rows == 1, "Token ist nicht mehr aktiv.");
        tx.execute("UPDATE desktop SET revision=revision+1", [])?;
        let pickup = tx.execute(
            "UPDATE grants SET pickup=0,renew=NULL WHERE name=?1 AND pickup=1",
            [name],
        )?;
        event(&tx, name, "token:revoke", "ok")?;
        tx.commit()?;
        if pickup > 0 {
            let _ = Settings::pickup_entry(name).and_then(|k| Ok(k.delete_credential()?));
        }
        Ok(())
    }

    pub fn has_active(&self) -> Result<bool> {
        Ok(self.db.query_row("SELECT EXISTS(SELECT 1 FROM clients WHERE revoked IS NULL AND (expires IS NULL OR expires>?1))",[now()?],|r|r.get(0))?)
    }

    pub fn config(&self, settings: &Settings, api_key: &Secret) -> Result<Config> {
        let mut tokens = Vec::new();
        let mut stmt = self
            .db
            .prepare("SELECT c.name,hash,sites,scopes,expires,g.policy FROM clients c LEFT JOIN grants g USING(name) WHERE revoked IS NULL")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let expires: Option<String> = row.get(4)?;
            let mut token = TokenConfig {
                name: row.get(0)?,
                hash: row.get(1)?,
                sites: serde_json::from_str(&row.get::<_, String>(2)?)?,
                scopes: serde_json::from_str(&row.get::<_, String>(3)?)?,
                expires_at: expires
                    .map(|v| OffsetDateTime::parse(&v, &Rfc3339))
                    .transpose()?,
                max_vouchers_per_request: None,
                max_validity_minutes: None,
                rate_limit_per_minute: None,
                max_vouchers_per_day: None,
                controller: None,
                client_profile: None,
                revoke_own_only: false,
            };
            if let Some(policy) = row.get::<_, Option<String>>(5)? {
                serde_json::from_str::<Policy>(&policy)?.apply(&mut token);
            }
            tokens.push(token);
        }
        let security = self.security()?;
        Ok(Config {
            server: security.listener(settings.port, settings.metrics_port)?,
            controller: Some(ControllerConfig {
                name: None,
                host: settings.host.clone(),
                api_key: api_key.clone(),
                api_key_env: None,
                tls: TlsConfig {
                    fingerprint_sha256: (!settings.pin.is_empty())
                        .then(|| vec![settings.pin.clone()]),
                    ..Default::default()
                },
            }),
            controllers: vec![],
            tokens,
            client_profiles: vec![],
            attribution: Default::default(),
            limits: Limits {
                quota_sqlite: Some(self.directory.join("daily.sqlite3")),
                ..Default::default()
            },
            journal: Default::default(),
            audit: AuditConfig {
                sqlite: Some(self.directory.join("audit.sqlite3")),
                retention_days: security.retention,
                webhook: std::env::var("UVP_SECURITY_WEBHOOK_URL")
                    .ok()
                    .map(|url| {
                        let target = url::Url::parse(&url)?;
                        ensure!(
                            target.scheme() == "https"
                                && target.password().is_none()
                                && target.username().is_empty(),
                            "HTTPS webhook required"
                        );
                        Ok::<_, anyhow::Error>(serde_json::from_value(
                            serde_json::json!({"url":url}),
                        )?)
                    })
                    .transpose()?,
                ..Default::default()
            },
        })
    }

    pub fn history(&self, token: Option<String>, before: Option<i64>) -> Result<Value> {
        // Keep the equality predicate indexable for an infrequently used token.
        let filter = if token.is_some() { "AND token=?2" } else { "" };
        let mut stmt = self.db.prepare_cached(&format!(
            "SELECT id,ts,token,action,site,count,status,outcome,elapsed_ms,controller,target
             FROM audit_events WHERE id<?1 {filter} ORDER BY id DESC LIMIT 51"
        ))?;
        let cursor = before.unwrap_or(i64::MAX);
        let mut rows = match token {
            Some(name) => stmt.query(params![cursor, name])?,
            None => stmt.query([cursor])?,
        };
        let mut events = Vec::new();
        while let Some(r) = rows.next()? {
            events.push(json!({"id":r.get::<_,i64>(0)?, "ts":r.get::<_,String>(1)?,
                "token":r.get::<_,String>(2)?, "action":r.get::<_,String>(3)?, "site":r.get::<_,Option<String>>(4)?,
                "count":r.get::<_,Option<i64>>(5)?, "status":r.get::<_,i64>(6)?, "outcome":r.get::<_,String>(7)?,
                "elapsed":r.get::<_,Option<i64>>(8)?, "controller":r.get::<_,Option<String>>(9)?,
                "target":r.get::<_,Option<String>>(10)?}));
        }
        let more = events.len() > 50;
        events.truncate(50);
        Ok(json!({"rows":events, "more":more}))
    }

    pub fn status(&self) -> Result<Value> {
        let running = self.try_lock()?.is_none();
        let current = now()?;
        let settings = self.settings()?;
        let mut tokens = Vec::new();
        let mut stmt = self.db.prepare("SELECT c.name,sites,scopes,created,expires,revoked,
            (SELECT ts FROM audit_events WHERE token=c.name COLLATE BINARY AND action NOT LIKE 'token:%' ORDER BY id DESC LIMIT 1)
            ,g.policy,g.pickup,g.renew FROM clients c LEFT JOIN grants g USING(name) ORDER BY created DESC")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let expires: Option<String> = r.get(4)?;
            let revoked: Option<String> = r.get(5)?;
            let state = if revoked.is_some() {
                "revoked"
            } else if expires.as_ref().is_some_and(|s| s <= &current) {
                "expired"
            } else {
                "active"
            };
            tokens.push(json!({"name":r.get::<_,String>(0)?, "sites":serde_json::from_str::<Value>(&r.get::<_,String>(1)?)?,
                "scopes":serde_json::from_str::<Value>(&r.get::<_,String>(2)?)?,
                "created":r.get::<_,String>(3)?, "expires":expires, "revoked":revoked, "state":state,
                "last":r.get::<_,Option<String>>(6)?,
                "policy":serde_json::from_str::<Policy>(&r.get::<_,Option<String>>(7)?.unwrap_or_else(||"{}".into()))?,
                "pickup":r.get::<_,Option<bool>>(8)?.unwrap_or_default(),"renewDays":r.get::<_,Option<u16>>(9)?}));
        }
        let (started, stopping, pending, error): (Option<String>, bool, bool, Option<String>) =
            self.db.query_row(
                "SELECT started,stop,revision!=applied,error FROM desktop",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
        let cutoff = (OffsetDateTime::now_utc() - time::Duration::days(1)).format(&Rfc3339)?;
        let opens: i64 = self.db.query_row(
            "SELECT count(*) FROM audit_events WHERE ts>=?1 AND action='service:open'",
            [&cutoff],
            |r| r.get(0),
        )?;
        let (requests,failures): (i64,i64) = self.db.query_row(
            "SELECT count(*),count(*) FILTER(WHERE status>=400) FROM audit_events WHERE ts>=?1
             AND action NOT LIKE 'token:%' AND action NOT LIKE 'service:%' AND action NOT LIKE 'settings:%' AND action NOT LIKE 'update:%'",
            [cutoff],|r|Ok((r.get(0)?, r.get(1)?)))?;
        Ok(
            json!({"security":self.security()?,"opens":opens,"metricsPort":settings.metrics_port,"host":settings.host,"pin":settings.pin,"port":settings.port,"tokens":tokens,
            "running":running && started.is_some(), "busy":running,"started":started,"error":error,
            "stopping":running && stopping, "pending":running && pending, "requests":requests, "failures":failures}),
        )
    }
}
