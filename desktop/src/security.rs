//! Server modes and device policy. No TLS key contents cross the IPC boundary.
use crate::store::{Settings, Store, event, now};
use anyhow::{Context, Result, ensure};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddr};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use unifi_voucher_proxy::{
    auth,
    config::{ServerConfig, ServerTlsConfig, TokenConfig},
    tls,
};

pub const SCHEMA:&str="
CREATE TABLE IF NOT EXISTS security(id INTEGER PRIMARY KEY CHECK(id=1), settings TEXT NOT NULL, probe INTEGER) STRICT;
INSERT OR IGNORE INTO security(id,settings) VALUES(1,'{}');
CREATE TABLE IF NOT EXISTS grants(name TEXT PRIMARY KEY COLLATE NOCASE, policy TEXT NOT NULL, renew INTEGER, pickup INTEGER NOT NULL DEFAULT 0) STRICT;
";

#[derive(Deserialize, Serialize, Default, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Local,
    Private,
    Enterprise,
}

#[derive(Deserialize, Serialize, Default)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Security {
    pub mode: Mode,
    pub address: String,
    pub certificate: String,
    pub key_file: String,
    pub client_ca: String,
    pub retention: Option<u16>,
}

impl Security {
    pub fn listener(&self, port: u16, metrics: Option<u16>) -> Result<ServerConfig> {
        ensure!(
            self.retention.is_none_or(|d| (1..=3650).contains(&d)),
            "badInput"
        );
        let (ip, tls) = if self.mode == Mode::Local {
            (Ipv4Addr::LOCALHOST, None)
        } else {
            let ip: Ipv4Addr = self.address.parse().context("privateAddress")?;
            ensure!(ip.is_private(), "privateAddress");
            let tls = ServerTlsConfig {
                cert_file: self.certificate.clone().into(),
                key_file: self.key_file.clone().into(),
                client_ca_file: (self.mode == Mode::Enterprise)
                    .then(|| self.client_ca.clone().into()),
            };
            for file in [&tls.cert_file, &tls.key_file]
                .into_iter()
                .chain(tls.client_ca_file.iter())
            {
                ensure!(file.is_absolute() && file.is_file(), "tlsFiles");
            }
            ensure!(tls.cert_file != tls.key_file, "tlsFiles");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                ensure!(
                    tls.key_file.metadata()?.permissions().mode() & 0o077 == 0,
                    "keyAccess"
                );
            }
            (ip, Some(tls))
        };
        Ok(ServerConfig {
            bind: SocketAddr::from((ip, port)),
            tls,
            metrics_bind: metrics.map(|p| ([127, 0, 0, 1], p).into()),
            ..Default::default()
        })
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default, rename_all = "camelCase")]
pub struct Policy {
    pub daily: Option<u32>,
    pub batch: Option<u32>,
    pub minutes: Option<u32>,
    pub rate: Option<u32>,
    pub own: bool,
    pub renew: bool,
}
impl Policy {
    pub fn check(&self, days: Option<u16>) -> Result<()> {
        for (value, max) in [
            (self.daily, 100000),
            (self.batch, 10),
            (self.minutes, 43200),
            (self.rate, 60),
        ] {
            ensure!(value.is_none_or(|n| (1..=max).contains(&n)), "badInput");
        }
        ensure!(
            !self.renew || days.is_some_and(|d| (7..=365).contains(&d)),
            "badInput"
        );
        Ok(())
    }
    pub fn apply(&self, t: &mut TokenConfig) {
        t.max_vouchers_per_request = self.batch;
        t.max_validity_minutes = self.minutes.map(u64::from);
        t.max_vouchers_per_day = self.daily;
        t.rate_limit_per_minute = self.rate;
        t.revoke_own_only = self.own;
    }
}

impl Store {
    pub fn security(&self) -> Result<Security> {
        let s: String = self
            .db
            .query_row("SELECT settings FROM security", [], |r| r.get(0))?;
        Ok(serde_json::from_str(&s)?)
    }
    pub fn secure(&mut self, security: Security) -> Result<()> {
        let _lock = self.try_lock()?.context("stopFirst")?;
        let settings = self.settings()?;
        let server = security.listener(settings.port, settings.metrics_port)?;
        if let Some(t) = server.tls {
            tls::listener_config(&t.cert_file, &t.key_file, t.client_ca_file.as_deref())
                .context("tlsFiles")?;
        }
        let tx = self.db.transaction()?;
        tx.execute(
            "UPDATE security SET settings=?1,probe=NULL",
            [serde_json::to_string(&security)?],
        )?;
        event(&tx, "-", "settings:security", "ok")?;
        tx.commit()?;
        Ok(())
    }
    pub fn probe_port(&self) -> Result<u16> {
        Ok(self.db.query_row(
            "SELECT coalesce(probe,port) FROM security CROSS JOIN desktop",
            [],
            |r| r.get(0),
        )?)
    }
    pub fn tune(&mut self, name: &str, policy: Policy, days: Option<u16>) -> Result<()> {
        policy.check(days)?;
        let tx = self.db.transaction()?;
        let current = now()?;
        let rows=tx.execute("INSERT INTO grants(name,policy,renew) SELECT name,?2,?3 FROM clients WHERE name=?1 COLLATE BINARY AND revoked IS NULL AND (expires IS NULL OR expires>?4)
         ON CONFLICT(name) DO UPDATE SET policy=excluded.policy,renew=excluded.renew",
            params![name,serde_json::to_string(&policy)?,days.filter(|_|policy.renew),current])?;
        ensure!(rows == 1, "expired");
        tx.execute("UPDATE desktop SET revision=revision+1", [])?;
        event(&tx, name, "token:limits", "ok")?;
        tx.commit()?;
        Ok(())
    }
    pub fn rotate(&mut self, name: &str, days: u16) -> Result<String> {
        ensure!((1..=365).contains(&days), "badInput");
        let (token, hash) = auth::generate_token()?;
        let end =
            (OffsetDateTime::now_utc() + time::Duration::days(days.into())).format(&Rfc3339)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rows=tx.execute("UPDATE clients SET hash=?1,expires=?2 WHERE name=?3 COLLATE BINARY AND revoked IS NULL AND (expires IS NULL OR expires>?4)",params![hash,end,name,now()?])?;
        ensure!(rows == 1, "expired");
        tx.execute("UPDATE grants SET pickup=0 WHERE name=?1", [name])?;
        tx.execute("UPDATE desktop SET revision=revision+1", [])?;
        event(&tx, name, "token:rotate", "ok")?;
        tx.commit()?;
        Ok(token)
    }
    // A scheduled replacement is placed only in the local OS vault. An old
    // token never gains additional lifetime. No automatic transfer to a device.
    pub fn rotate_due(&mut self) -> Result<()> {
        self.replace_due(|name, token| Ok(Settings::pickup_entry(name)?.set_password(token)?))
    }
    pub(crate) fn replace_due(
        &mut self,
        mut save: impl FnMut(&str, &str) -> Result<()>,
    ) -> Result<()> {
        let utc = OffsetDateTime::now_utc();
        let current = utc.format(&Rfc3339)?;
        let due = {
            let mut query=self.db.prepare("SELECT c.name,g.renew,c.expires FROM clients c JOIN grants g USING(name)
              WHERE c.revoked IS NULL AND c.expires<=?1 AND g.renew BETWEEN 7 AND 365 AND g.pickup=0 LIMIT 8")?;
            query
                .query_map([&current], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, u16>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        for (name, days, old) in due {
            let end = (utc + time::Duration::days(days.into())).format(&Rfc3339)?;
            let (token, hash) = auth::generate_token()?;
            // Check the deadline again so a concurrent revoke or policy change wins.
            let tx = self
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let changed=tx.execute("UPDATE clients SET hash=?1,expires=?2 WHERE name=?3 AND expires=?4 AND revoked IS NULL AND EXISTS (SELECT 1 FROM grants WHERE name=?3 AND renew=?5 AND pickup=0)",params![hash,end,name,old,days])?;
            if changed == 0 {
                continue;
            }
            save(&name, &token)?;
            tx.execute("UPDATE grants SET pickup=1 WHERE name=?1", [&name])?;
            tx.execute("UPDATE desktop SET revision=revision+1", [])?;
            event(&tx, &name, "token:rotate", "ok")?;
            tx.commit()?;
        }
        Ok(())
    }
    pub fn collect(&mut self, name: &str) -> Result<String> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let hash:String=tx.query_row("SELECT hash FROM clients c JOIN grants g USING(name) WHERE c.name=?1 COLLATE BINARY AND g.pickup=1 AND c.revoked IS NULL AND c.expires>?2",params![name,now()?],|r|r.get(0)).optional()?.context("expired")?;
        let key = Settings::pickup_entry(name)?;
        let token = key.get_password().context("keyring")?;
        ensure!(auth::verify_pair(&token, &hash)?, "keyring");
        tx.execute("UPDATE grants SET pickup=0 WHERE name=?1", [name])?;
        event(&tx, name, "token:pickup", "ok")?;
        key.delete_credential().context("keyring")?;
        tx.commit()?;
        Ok(token)
    }
}
