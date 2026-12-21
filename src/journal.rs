//! Opt-in, server-readable voucher observations. Separate from credential-free audit.
use crate::{
    config::Scope,
    error::ProxyError,
    state::{Caller, Live},
};
use anyhow::{bail, Result};
use axum::{
    extract::{Extension, Query},
    http::{header::CACHE_CONTROL, HeaderMap, StatusCode},
    Json,
};
use rusqlite::{
    params, params_from_iter, types::Value as SqlValue, Connection, OptionalExtension,
    TransactionBehavior,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{path::PathBuf, sync::MutexGuard};
use uuid::Uuid;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalConfig {
    #[serde(default)]
    pub sqlite: Option<PathBuf>,
    #[serde(default)]
    pub include_codes: bool,
    #[serde(default = "default_limit")]
    pub max_entries: usize,
}
fn default_limit() -> usize {
    100_000
}
impl JournalConfig {
    pub fn validate(&self) -> Result<()> {
        if !(1..=1_000_000).contains(&self.max_entries) {
            bail!("journal.max_entries must be between 1 and 1000000");
        }
        if let Some(path) = &self.sqlite {
            crate::audit_sqlite::validate_path(path)?;
        }
        Ok(())
    }
}
impl Default for JournalConfig {
    fn default() -> Self {
        Self {
            sqlite: None,
            include_codes: false,
            max_entries: default_limit(),
        }
    }
}

pub struct JournalStore {
    connection: Connection,
    max_entries: usize,
}
#[derive(Deserialize, Serialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub id: Uuid,
    pub site: String,
    pub action: String,
    pub at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    pub entries: Vec<Entry>,
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    #[serde(default)]
    pub after: i64,
}
#[derive(PartialEq, Debug)]
pub enum Write {
    Accepted,
    Conflict,
    Full,
}

impl JournalStore {
    pub fn open(path: &std::path::Path, max_entries: usize) -> Result<Self> {
        if !(1..=1_000_000).contains(&max_entries) {
            bail!("journal.max_entries must be between 1 and 1000000");
        }
        let mut connection = crate::audit_sqlite::open_private_connection(path)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let app: i32 = tx.pragma_query_one(None, "application_id")?;
        let version: i32 = tx.pragma_query_one(None, "user_version")?;
        if app == 0 && version == 0 {
            let count_objects = "SELECT COUNT(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'";
            let objects: i64 = tx.query_row(count_objects, [], |r| r.get(0))?;
            if objects != 0 {
                bail!("journal.sqlite must be a dedicated database");
            }
            tx.execute_batch("CREATE TABLE journal_profiles(profile_id TEXT PRIMARY KEY,uuid TEXT NOT NULL UNIQUE);CREATE TABLE voucher_journal(sequence INTEGER PRIMARY KEY AUTOINCREMENT,profile_id TEXT NOT NULL,controller TEXT NOT NULL,site TEXT NOT NULL,event_id TEXT NOT NULL,payload TEXT NOT NULL,UNIQUE(profile_id,controller,event_id));CREATE INDEX journal_scope ON voucher_journal(profile_id,controller,sequence);")?;
            tx.pragma_update(None, "application_id", 0x5556504a)?;
            tx.pragma_update(None, "user_version", 1)?;
        } else if app != 0x5556504a || version != 1 {
            bail!("journal.sqlite has an incompatible application id or version");
        }
        tx.prepare("INSERT INTO voucher_journal(profile_id,controller,site,event_id,payload) VALUES(?1,?2,?3,?4,?5)")?;
        tx.commit()?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        Ok(Self {
            connection,
            max_entries,
        })
    }
    pub fn profile_uuid(&self, profile: &str) -> Result<String> {
        self.connection.execute(
            "INSERT OR IGNORE INTO journal_profiles(profile_id,uuid) VALUES(?1,?2)",
            params![profile, Uuid::new_v4().to_string()],
        )?;
        Ok(self.connection.query_row(
            "SELECT uuid FROM journal_profiles WHERE profile_id=?1",
            [profile],
            |r| r.get(0),
        )?)
    }
    pub fn append(
        &mut self,
        profile: &str,
        controller: &str,
        entries: &[Entry],
        include_codes: bool,
    ) -> Result<Write> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM voucher_journal WHERE profile_id=?1",
            [profile],
            |r| r.get(0),
        )?;
        for entry in entries {
            let mut entry = entry.clone();
            if !include_codes {
                entry.code = None;
            }
            let payload = serde_json::to_string(&entry)?;
            let existing:Option<String>=tx.query_row("SELECT payload FROM voucher_journal WHERE profile_id=?1 AND controller=?2 AND event_id=?3",params![profile,controller,entry.id.to_string()],|r|r.get(0)).optional()?;
            if let Some(existing) = existing {
                let mut prior: Entry = serde_json::from_str(&existing)?;
                if !include_codes {
                    prior.code = None;
                }
                if prior != entry {
                    return Ok(Write::Conflict);
                }
                continue;
            }
            if count >= self.max_entries as i64 {
                return Ok(Write::Full);
            }
            tx.execute("INSERT INTO voucher_journal(profile_id,controller,site,event_id,payload) VALUES(?1,?2,?3,?4,?5)",params![profile,controller,entry.site,entry.id.to_string(),payload])?;
            count += 1;
        }
        tx.commit()?;
        Ok(Write::Accepted)
    }
    pub fn read(
        &self,
        profile: &str,
        controller: &str,
        sites: &[String],
        after: i64,
    ) -> Result<Value> {
        let mut query="SELECT sequence,payload FROM voucher_journal WHERE profile_id=?1 AND controller=?2 AND sequence>?3".to_string();
        let mut values = vec![
            SqlValue::Text(profile.into()),
            SqlValue::Text(controller.into()),
            SqlValue::Integer(after),
        ];
        if !sites.iter().any(|s| s == "*") {
            query.push_str(&format!(
                " AND site IN ({})",
                std::iter::repeat_n("?", sites.len())
                    .collect::<Vec<_>>()
                    .join(",")
            ));
            values.extend(sites.iter().cloned().map(SqlValue::Text));
        }
        query.push_str(" ORDER BY sequence LIMIT 100");
        let mut statement = self.connection.prepare(&query)?;
        let rows = statement.query_map(params_from_iter(values), journal_row)?;
        let mut cursor = after;
        let mut items = vec![];
        for row in rows {
            let (sequence, payload) = row?;
            let event: Value = serde_json::from_str(&payload)?;
            cursor = sequence;
            items.push(json!({"sequence":sequence,"event":event}));
        }
        Ok(
            json!({"profileUuid":self.profile_uuid(profile)?,"scope":scope_for(&self.profile_uuid(profile)?,controller),"encryption":"none","items":items,"cursor":cursor}),
        )
    }
}
/// Public binding, not an authorization secret. Changes on controller reassignment.
pub fn scope_for(uuid: &str, controller: &str) -> String {
    hex::encode(Sha256::digest(format!("{uuid}/{controller}").as_bytes()))
}
fn require_journal_scope(
    caller: &Caller,
    live: &Live,
    headers: &HeaderMap,
) -> Result<(), ProxyError> {
    let uuid = store(live)?.profile_uuid(profile(caller)?)?;
    let scope = scope_for(&uuid, live.controller_name_for(&caller.token));
    if headers
        .get("X-Journal-Scope")
        .and_then(|value| value.to_str().ok())
        != Some(scope.as_str())
    {
        return Err(ProxyError::Forbidden(
            "journal assignment changed; refresh proxy configuration".into(),
        ));
    }
    Ok(())
}

fn journal_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<(i64, String)> {
    let sequence = row.get(0)?;
    let payload = row.get(1)?;
    Ok((sequence, payload))
}

fn store(live: &Live) -> Result<MutexGuard<'_, JournalStore>, ProxyError> {
    live.journal
        .as_ref()
        .ok_or_else(|| ProxyError::Forbidden("shared voucher journal is disabled".into()))?
        .lock()
        .map_err(|_| ProxyError::Internal(anyhow::anyhow!("journal storage unavailable")))
}
fn profile(caller: &Caller) -> Result<&str, ProxyError> {
    caller.require_scope(Scope::VouchersRead)?;
    caller
        .client_profile
        .as_ref()
        .map(|p| p.id.as_str())
        .ok_or_else(|| {
            ProxyError::Forbidden("shared journal requires a managed client profile".into())
        })
}

pub fn enrich(caller: &Caller, live: &Live, value: &mut Value) -> Result<(), ProxyError> {
    if caller.client_profile.is_none() || live.journal.is_none() {
        return Ok(());
    }
    let id = &caller.client_profile.as_ref().unwrap().id;
    let uuid = store(live)?.profile_uuid(id)?;
    value["journal"] = json!({"enabled":true,"profileUuid":uuid,"scope":scope_for(&uuid,live.controller_name_for(&caller.token)),"encryption":"none","includeCodes":live.journal_include_codes,"refreshSeconds":3});
    value.as_object_mut().unwrap().remove("revision");
    value["revision"] = json!(hex::encode(Sha256::digest(value.to_string().as_bytes())));
    Ok(())
}

pub async fn read(
    Extension(caller): Extension<Caller>,
    Query(cursor): Query<Cursor>,
    headers: HeaderMap,
) -> Result<impl axum::response::IntoResponse, ProxyError> {
    let id = profile(&caller)?;
    if cursor.after < 0 {
        return Err(ProxyError::BadRequest("after must not be negative".into()));
    }
    let live = caller.live.as_ref();
    caller.charge(live, "journal:read")?;
    require_journal_scope(&caller, live, &headers)?;
    let result = store(live)?.read(
        id,
        live.controller_name_for(&caller.token),
        &caller.token.sites,
        cursor.after,
    )?;
    Ok(([(CACHE_CONTROL, "no-store")], Json(result)))
}
pub async fn append(
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Json(batch): Json<Batch>,
) -> Result<StatusCode, ProxyError> {
    let id = profile(&caller)?;
    let live = caller.live.as_ref();
    caller.charge(live, "journal:append")?;
    require_journal_scope(&caller, live, &headers)?;
    if batch.entries.is_empty() || batch.entries.len() > 100 {
        return Err(ProxyError::BadRequest(
            "send between 1 and 100 journal entries".into(),
        ));
    }
    for entry in &batch.entries {
        caller.require_site(&entry.site)?;
        if entry.site.is_empty()
            || entry.site.len() > 128
            || !entry
                .site
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || !matches!(entry.action.as_str(), "observed" | "created" | "revoked")
            || entry.at.len() > 64
            || time::OffsetDateTime::parse(
                &entry.at,
                &time::format_description::well_known::Rfc3339,
            )
            .is_err()
            || entry
                .code
                .as_ref()
                .is_some_and(|c| c.len() > 128 || c.chars().any(char::is_control))
        {
            return Err(ProxyError::BadRequest("invalid journal event".into()));
        }
    }
    let result = store(live)?.append(
        id,
        live.controller_name_for(&caller.token),
        &batch.entries,
        live.journal_include_codes,
    )?;
    match result {
        Write::Accepted => Ok(StatusCode::NO_CONTENT),
        Write::Conflict => Err(ProxyError::JournalConflict),
        Write::Full => Err(ProxyError::JournalFull),
    }
}
