//! One reviewed iCalendar snapshot. Only eligible recipients enter the outbox.
//! The worker claims a job before any side effect and never retries a potentially
//! delivered message, including after a crash. It uses the normal proxy router.
use crate::store::{Settings, Store};
use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::Request,
};
use ical::property::Property;
use lettre::{
    Address, Message, SmtpTransport, Transport, transport::smtp::authentication::Credentials,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use time::OffsetDateTime;
use tower::ServiceExt;
use unifi_voucher_proxy::secret::Secret;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS calendar_jobs (
 id TEXT PRIMARY KEY, due INTEGER NOT NULL, starts INTEGER NOT NULL,
 recipient TEXT, state TEXT NOT NULL, settings TEXT, vault TEXT
) STRICT;
CREATE INDEX IF NOT EXISTS calendar_due ON calendar_jobs(state,due);
";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Import {
    ics: String,
    rules: Rules,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Rules {
    location: String,
    domain: String,
    accepted: bool,
    lead: u16,
    minutes: u16,
    site: String,
    max: u16,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Mail {
    host: String,
    sender: String,
    username: String,
    wifi: String,
}
#[derive(Serialize, Deserialize)]
struct Delivery {
    mail: Mail,
    domain: String,
    site: String,
    minutes: u16,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    password: Secret,
    token: Secret,
}
#[derive(Serialize)]
struct Row {
    title: String,
    recipient: String,
    starts: i64,
    due: i64,
    reason: &'static str,
    id: String,
}
fn hash(data: impl AsRef<[u8]>) -> String {
    use std::fmt::Write;
    let mut result = String::with_capacity(64);
    for byte in Sha256::digest(data) {
        write!(result, "{byte:02x}").expect("String");
    }
    result
}
fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}
fn param<'a>(p: &'a Property, key: &str) -> Option<&'a str> {
    p.params
        .as_ref()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))?
        .1
        .first()
        .map(String::as_str)
}
fn prop<'a>(props: &'a [Property], key: &str) -> Option<&'a Property> {
    props.iter().find(|p| p.name.eq_ignore_ascii_case(key))
}
fn val(p: &Property) -> &str {
    p.value.as_deref().unwrap_or("").trim()
}
fn field<'a>(props: &'a [Property], key: &str) -> &'a str {
    prop(props, key).map(val).unwrap_or("")
}
fn timestamp(p: &Property) -> Option<i64> {
    let s = val(p);
    let zone = if s.ends_with('Z') && param(p, "TZID").is_none() {
        jiff::tz::TimeZone::UTC
    } else {
        jiff::tz::TimeZone::get(param(p, "TZID")?).ok()?
    };
    let date = jiff::civil::DateTime::strptime("%Y%m%dT%H%M%S", s.trim_end_matches('Z')).ok()?;
    Some(
        zone.to_ambiguous_timestamp(date)
            .unambiguous()
            .ok()?
            .as_second(),
    )
}
fn online(fields: &[Property]) -> bool {
    fields.iter().any(|p| {
        let key = p.name.to_ascii_uppercase();
        let lower = val(p).to_lowercase();
        key.contains("CONFERENCE")
            || key.contains("ONLINE")
            || key.contains("MEETINGURL")
            || key == "URL"
            || (matches!(
                key.as_str(),
                "SUMMARY" | "LOCATION" | "DESCRIPTION" | "X-ALT-DESC"
            ) && [
                "online",
                "virtual",
                "remote",
                "hybrid",
                "zoom",
                "teams",
                "meet.google",
                "google meet",
                "webex",
                "videokonferenz",
                "video call",
                "livestream",
                "auf distanz",
                "https://",
                "http://",
                "jitsi",
                "skype",
                "オンライン",
                "线上",
                "線上",
            ]
            .iter()
            .any(|word| lower.contains(word)))
    })
}

fn preview(db: &Connection, input: &Import, now: i64) -> Result<(Vec<Row>, String)> {
    let r = &input.rules;
    ensure!(
        input.ics.len() <= 1_048_576
            && (1..=1440).contains(&r.lead)
            && (1..=43200).contains(&r.minutes)
            && (1..=50).contains(&r.max)
            && !r.location.trim().is_empty()
            && r.location.len() <= 128
            && !r.site.is_empty()
            && r.site.len() <= 128
            && r.site
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
            && r.domain.contains('.')
            && format!("guest@{}", r.domain).parse::<Address>().is_ok(),
        "badInput"
    );
    let mut parser = ical::IcalParser::new(input.ics.as_bytes());
    let cal = parser.next().context("badInput")?.context("badInput")?;
    ensure!(
        parser.next().is_none() && !cal.events.is_empty() && cal.events.len() <= 250,
        "badInput"
    );
    let method = field(&cal.properties, "METHOD").to_ascii_uppercase();
    ensure!(
        matches!(method.as_str(), "" | "PUBLISH" | "REQUEST" | "CANCEL"),
        "badInput"
    );
    let mut seen = HashSet::new();
    let mut rows = Vec::new();
    let mut sent =
        db.prepare("SELECT EXISTS(SELECT 1 FROM calendar_jobs WHERE id=?1 AND state!='queued')")?;
    for ev in cal.events {
        let p = &ev.properties;
        let uid = field(p, "UID");
        // Multiple revisions of the same UID must be resolved at the source.
        ensure!(uid.is_empty() || seen.insert(uid.to_owned()), "badInput");
        let starts = prop(p, "DTSTART").and_then(timestamp).unwrap_or(0);
        let due = starts - i64::from(r.lead) * 60;
        let title = field(p, "SUMMARY").chars().take(100).collect::<String>();
        let location = field(p, "LOCATION").to_lowercase();
        let reason = if method == "CANCEL" || field(p, "STATUS").eq_ignore_ascii_case("CANCELLED") {
            "cancel"
        } else if uid.is_empty()
            || starts == 0
            || ["RRULE", "RDATE", "RECURRENCE-ID", "EXDATE"]
                .iter()
                .any(|k| prop(p, k).is_some())
        {
            "badInput"
        } else if starts <= now {
            "expired"
        } else if online(p) {
            "online"
        } else if !location.contains(&r.location.trim().to_lowercase()) {
            "location"
        } else {
            ""
        };
        let organizer = field(p, "ORGANIZER").to_lowercase();
        let mut guests = BTreeMap::new();
        if reason.is_empty() {
            for a in p.iter().filter(|a| a.name.eq_ignore_ascii_case("ATTENDEE")) {
                let raw = val(a).to_lowercase();
                let Some(mail) = raw.strip_prefix("mailto:") else {
                    continue;
                };
                let status = param(a, "PARTSTAT")
                    .unwrap_or("NEEDS-ACTION")
                    .to_ascii_uppercase();
                let eligible = raw != organizer
                    && mail.len() <= 254
                    && mail.is_ascii()
                    && mail
                        .parse::<Address>()
                        .is_ok_and(|a| a.domain().eq_ignore_ascii_case(&r.domain))
                    && matches!(status.as_str(), "ACCEPTED" | "TENTATIVE" | "NEEDS-ACTION")
                    && (!r.accepted || status == "ACCEPTED")
                    && param(a, "ROLE").is_none_or(|s| {
                        matches!(
                            s.to_ascii_uppercase().as_str(),
                            "REQ-PARTICIPANT" | "OPT-PARTICIPANT"
                        )
                    })
                    && param(a, "CUTYPE").is_none_or(|s| s.eq_ignore_ascii_case("INDIVIDUAL"));
                guests
                    .entry(mail.to_owned())
                    .and_modify(|ok: &mut bool| *ok &= eligible)
                    .or_insert(eligible);
            }
        }
        guests.retain(|_, ok| *ok);
        if guests.is_empty() || guests.len() > usize::from(r.max) {
            rows.push(Row {
                title,
                recipient: String::new(),
                starts,
                due,
                id: String::new(),
                reason: if !reason.is_empty() {
                    reason
                } else if guests.is_empty() {
                    "none"
                } else {
                    "maxGuests"
                },
            });
        } else {
            for recipient in guests.into_keys() {
                let id = hash(serde_json::to_vec(&(uid, &recipient))?);
                let used: bool = sent.query_row([&id], |row| row.get(0))?;
                rows.push(Row {
                    title: title.clone(),
                    recipient,
                    starts,
                    due,
                    id,
                    reason: if used { "duplicate" } else { "queued" },
                });
            }
        }
        ensure!(rows.len() <= 500, "badInput");
    }
    rows.sort_by_key(|r| r.starts);
    let digest = hash(serde_json::to_vec(&(input, &rows))?);
    Ok((rows, digest))
}

impl Mail {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.sender.parse::<Address>().is_ok()
                && !self.username.is_empty()
                && !self.wifi.trim().is_empty()
                && self.host.contains('.')
                && self.host.len() <= 253
                && self
                    .host
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-.".contains(&c))
                && [&self.sender, &self.username, &self.wifi]
                    .iter()
                    .all(|s| s.len() <= 254 && !s.chars().any(char::is_control)),
            "badInput"
        );
        Ok(())
    }
}
impl Store {
    pub fn preview_calendar(&self, input: &Import) -> Result<Value> {
        let (rows, digest) = preview(&self.db, input, now())?;
        Ok(json!({"rows":rows,"digest":digest}))
    }
    pub fn schedule(
        &mut self,
        input: Import,
        digest: String,
        mail: Mail,
        access: Access,
    ) -> Result<()> {
        mail.validate()?;
        ensure!(
            !access.password.is_empty()
                && access.password.expose().len() <= 512
                && !access.token.is_empty()
                && access.token.expose().len() <= 128,
            "badInput"
        );
        let settings = self.settings()?;
        ensure!(!settings.host.is_empty(), "badInput");
        let r = &input.rules;
        let delivery = serde_json::to_string(&Delivery {
            mail,
            domain: r.domain.clone(),
            minutes: r.minutes,
            site: r.site.clone(),
        })?;
        let vault = hash(serde_json::to_vec(&(
            &delivery,
            &settings.host,
            &settings.pin,
            &digest,
        ))?);
        let (rows, check) = preview(&self.db, &input, now())?;
        ensure!(
            check == digest
                && rows.iter().any(|row| row.reason == "queued")
                && !r.domain.to_ascii_lowercase().ends_with(".test"),
            "badInput"
        );
        // Bind each secret to this exact SMTP destination, controller and snapshot.
        let credentials =
            serde_json::to_string(&(access.password.expose(), access.token.expose()))?;
        Settings::credential(&format!("calendar/{vault}"))
            .and_then(|e| Ok(e.set_password(&credentials)?))
            .context("keyring")?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(preview(&tx, &input, now())?.1 == digest, "refresh");
        let old = current_vault(&tx)?;
        tx.execute("DELETE FROM calendar_jobs WHERE state='queued'", [])?;
        for row in rows.iter().filter(|r| r.reason == "queued") {
            tx.execute("INSERT INTO calendar_jobs(id,due,starts,recipient,state,settings,vault) VALUES(?1,?2,?3,?4,'queued',?5,?6)",
                params![row.id,row.due,row.starts,row.recipient,delivery,format!("{vault}/{digest}")])?;
        }
        tx.commit()?;
        clear_secret(old.filter(|v| v != &vault))?;
        Ok(())
    }
    pub fn clear_calendar(&mut self) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old = current_vault(&tx)?;
        tx.execute("DELETE FROM calendar_jobs WHERE state='queued'", [])?;
        tx.commit()?;
        clear_secret(old)
    }
    pub fn calendar_status(&self) -> Result<Value> {
        let mut query=self.db.prepare("SELECT starts,due,recipient,state FROM calendar_jobs WHERE state='queued' OR starts>=?1 ORDER BY due LIMIT 500")?;
        let rows=query.query_map([now()-86400],|r|Ok(json!({"starts":r.get::<_,i64>(0)?,"due":r.get::<_,i64>(1)?,"recipient":r.get::<_,Option<String>>(2)?,"reason":r.get::<_,String>(3)?})))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(json!(rows))
    }
}
fn current_vault(db: &Connection) -> Result<Option<String>> {
    let value: Option<String> = db
        .query_row(
            "SELECT vault FROM calendar_jobs WHERE state='queued' LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    Ok(value.and_then(|v| v.split_once('/').map(|(key, _)| key.to_string())))
}
fn clear_secret(vault: Option<String>) -> Result<()> {
    if let Some(key) = vault {
        Settings::credential(&format!("calendar/{key}"))
            .and_then(|e| Ok(e.delete_credential()?))
            .context("keyring")?;
    }
    Ok(())
}

struct Job {
    id: String,
    recipient: String,
    delivery: Delivery,
    vault: String,
    starts: i64,
}

fn claim(store: &mut Store, at: i64) -> Result<Option<Job>> {
    let tx = store
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let row = tx
        .query_row(
            "SELECT id,recipient,settings,vault,starts FROM calendar_jobs
        WHERE state='queued' AND due<=?1 ORDER BY due,id LIMIT 1",
            [at],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            },
        )
        .optional()?;
    let Some((id, recipient, payload, reference, starts)) = row else {
        return Ok(None);
    };
    let delivery: Delivery = serde_json::from_str(&payload)?;
    let (vault, digest) = reference.split_once('/').context("badInput")?;
    let controller: (String, String) = tx.query_row("SELECT host,pin FROM desktop", [], |row| {
        Ok((row.get(0)?, row.get(1)?))
    })?;
    let matches = hash(serde_json::to_vec(&(
        &payload,
        controller.0,
        controller.1,
        digest,
    ))?) == vault;
    let state = if at >= starts {
        "expired"
    } else if !matches {
        "error"
    } else {
        "sending"
    };
    // Keep only an irreversible deduplication marker and timestamps after claim.
    tx.execute(
        "UPDATE calendar_jobs SET state=?2,recipient=NULL,settings=NULL,vault=NULL WHERE id=?1",
        params![id, state],
    )?;
    tx.commit()?;
    Ok(Some(Job {
        id,
        recipient,
        delivery,
        vault: vault.to_string(),
        starts,
    }))
}
async fn issue(app: Router, job: &Job, access: &Access) -> Result<Message> {
    let d = &job.delivery;
    d.mail.validate()?;
    let address = job.recipient.parse::<Address>()?;
    ensure!(address.domain().eq_ignore_ascii_case(&d.domain), "badInput");
    let request = Request::post(format!(
        "/proxy/network/integration/v1/sites/{}/hotspot/vouchers",
        d.site
    ))
    .header("content-type", "application/json")
    .header("x-api-key", access.token.expose())
    .header("idempotency-key", &job.id)
    .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
        [127, 0, 0, 1],
        0,
    ))))
    .body(Body::from(
        json!({"count":1,"authorizedGuestLimit":1,"name":"Calendar","timeLimitMinutes":d.minutes})
            .to_string(),
    ))?;
    let response = app.oneshot(request).await?;
    ensure!(response.status().is_success(), "error");
    let data: Value = serde_json::from_slice(&to_bytes(response.into_body(), 65536).await?)?;
    let code = data["vouchers"][0]["code"].as_str().context("error")?;
    ensure!(
        (4..=64).contains(&code.len())
            && code.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'),
        "error"
    );
    Ok(Message::builder()
        .from(d.mail.sender.parse()?)
        .to(job.recipient.parse()?)
        .subject("Guest WiFi")
        .body(format!(
            "WiFi: {}\r\nCode: {}\r\n{} min\r\n",
            d.mail.wifi, code, d.minutes
        ))?)
}
fn smtp(mail: Mail, password: Secret, message: Message) -> Result<()> {
    let transport = SmtpTransport::relay(&mail.host)?
        .credentials(Credentials::new(
            mail.username,
            password.expose().to_owned(),
        ))
        .timeout(Some(std::time::Duration::from_secs(15)))
        .build();
    transport.send(&message)?;
    Ok(())
}
async fn deliver(
    app: Router,
    job: &Job,
    access: Access,
    send: impl FnOnce(Mail, Secret, Message) -> Result<()> + Send + 'static,
) -> Result<()> {
    ensure!(now() < job.starts, "expired");
    let message = issue(app, job, &access).await?;
    ensure!(now() < job.starts, "expired");
    let mail = job.delivery.mail.clone();
    tokio::task::spawn_blocking(move || send(mail, access.password, message)).await??;
    Ok(())
}

pub async fn work(mut store: Store, app: Router) -> Result<()> {
    // Only the process holding the exclusive service lock may run this loop.
    store.db.execute(
        "UPDATE calendar_jobs SET state='error' WHERE state='sending'",
        [],
    )?;
    loop {
        if store
            .db
            .query_row("SELECT stop OR revision!=applied FROM desktop", [], |r| {
                r.get::<_, bool>(0)
            })?
        {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            continue;
        }
        let Some(job) = claim(&mut store, now())? else {
            tokio::time::sleep(std::time::Duration::from_secs(15)).await;
            continue;
        };
        let sending: bool = store.db.query_row(
            "SELECT state='sending' FROM calendar_jobs WHERE id=?1",
            [&job.id],
            |r| r.get(0),
        )?;
        if sending {
            let key = format!("calendar/{}", job.vault);
            let result = async {
                let access = tokio::task::spawn_blocking(move || -> Result<Access> {
                    let raw = Secret::new(Settings::credential(&key)?.get_password()?);
                    let (password, token): (Secret, Secret) = serde_json::from_str(raw.expose())?;
                    Ok(Access { password, token })
                })
                .await??;
                deliver(app.clone(), &job, access, smtp).await
            }
            .await;
            let state = if result.is_ok() { "sent" } else { "error" };
            store.db.execute(
                "UPDATE calendar_jobs SET state=?2 WHERE id=?1",
                params![job.id, state],
            )?;
        }
        if current_vault(&store.db)?.as_ref() != Some(&job.vault) {
            let _ = tokio::task::spawn_blocking(move || clear_secret(Some(job.vault))).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, routing::post};

    fn sample(extra: &str) -> Import {
        let ics = format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:test-123\r\nSUMMARY:Welcome\r\nLOCATION:HQ Room 3\r\nDTSTART;TZID=Europe/Vienna:20300601T130000\r\nORGANIZER:mailto:manager@example.test\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:manager@example.test\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:Alex@EXAMPLE.TEST\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:alex@example.test\r\nATTENDEE;PARTSTAT=DECLINED:mailto:chris@example.test\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:eve@other.example.test\r\nATTENDEE;CUTYPE=RESOURCE;PARTSTAT=ACCEPTED:mailto:room@example.test\r\nATTENDEE:mailto:waiting@example.test\r\n{extra}END:VEVENT\r\nEND:VCALENDAR\r\n"
        );
        Import {
            ics,
            rules: Rules {
                location: "hq".into(),
                domain: "example.test".into(),
                site: "default".into(),
                minutes: 120,
                lead: 30,
                max: 10,
                accepted: true,
            },
        }
    }
    fn mail() -> Mail {
        Mail {
            sender: "wifi@example.test".into(),
            username: "user".into(),
            host: "smtp.example.test".into(),
            wifi: "Seehaus".into(),
        }
    }
    fn access() -> Access {
        Access {
            token: Secret::new("test-token"),
            password: Secret::new("example"),
        }
    }
    #[test]
    fn only_physical_accepted_and_unique() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let r = preview(&store.db, &sample(""), 0).unwrap().0;
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].reason, "queued");
        assert_eq!(r[0].recipient, "alex@example.test");
        assert_eq!(
            r[0].starts,
            jiff::Timestamp::strptime("%Y%m%dT%H%M%S%z", "20300601T110000+0000")
                .unwrap()
                .as_second()
        );
        assert_eq!(r[0].starts - r[0].due, 1800);
        for (extra, reason) in [
            ("STATUS:CANCELLED", "cancel"),
            ("RRULE:FREQ=DAILY", "badInput"),
            ("DESCRIPTION:Join Teams", "online"),
            ("CONFERENCE:video", "online"),
            ("X-MICROSOFT-ONLINEMEETING:1", "online"),
            ("URL:https://meet.google.com/abc", "online"),
            (
                "ATTENDEE;PARTSTAT=DECLINED:mailto:alex@example.test",
                "none",
            ),
        ] {
            let r = preview(&store.db, &sample(&format!("{extra}\r\n")), 0)
                .unwrap()
                .0;
            assert_eq!(r[0].reason, reason);
            assert!(r[0].recipient.is_empty());
        }
        let mut input = sample("");
        input.rules.accepted = false;
        assert_eq!(preview(&store.db, &input, 0).unwrap().0.len(), 2);
        input.rules.max = 1;
        assert_eq!(
            preview(&store.db, &input, 0).unwrap().0[0].reason,
            "maxGuests"
        );
        input.rules.location = "airport".into();
        assert_eq!(
            preview(&store.db, &input, 0).unwrap().0[0].reason,
            "location"
        );
        input.ics = input.ics.replace("20300601T130000", "20300331T023000");
        assert_eq!(
            preview(&store.db, &input, 0).unwrap().0[0].reason,
            "badInput"
        );
        input.ics = "not a calendar".into();
        assert!(preview(&store.db, &input, 0).is_err());
    }
    #[tokio::test]
    async fn review_claim_restart_issue_and_deliver_to_one_test_inbox() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        let input = sample("");
        let (rows, digest) = preview(&store.db, &input, 0).unwrap();
        let row = &rows[0];
        let payload = serde_json::to_string(&Delivery {
            mail: mail(),
            site: "default".into(),
            minutes: 120,
            domain: "example.test".into(),
        })
        .unwrap();
        let vault = hash(serde_json::to_vec(&(&payload, "", "", &digest)).unwrap());
        store
            .db
            .execute(
                "INSERT INTO calendar_jobs VALUES(?1,?2,?3,?4,'queued',?5,?6)",
                params![
                    row.id,
                    row.due,
                    row.starts,
                    row.recipient,
                    payload,
                    format!("{vault}/{digest}")
                ],
            )
            .unwrap();
        assert!(claim(&mut store, row.due - 1).unwrap().is_none());
        let job = claim(&mut store, row.due).unwrap().unwrap();
        drop(store);
        let mut store = Store::open(dir.path()).unwrap();
        assert!(claim(&mut store, row.due).unwrap().is_none());
        assert!(!store.calendar_status().unwrap().to_string().contains("@"));
        assert_eq!(
            preview(&store.db, &input, 0).unwrap().0[0].reason,
            "duplicate"
        );
        let app = Router::new().route(
            "/proxy/network/integration/v1/sites/default/hotspot/vouchers",
            post(
                |headers: axum::http::HeaderMap, Json(body): Json<Value>| async move {
                    assert_eq!(headers["x-api-key"], "test-token");
                    assert!(headers.contains_key("idempotency-key"));
                    assert_eq!(body["count"], 1);
                    assert_eq!(body["timeLimitMinutes"], 120);
                    assert!(!body.to_string().contains("@"));
                    Json(json!({"vouchers":[{"code":"1000000001"}]}))
                },
            ),
        );
        deliver(app, &job, access(), |_, _, msg| {
            assert_eq!(msg.envelope().to().len(), 1);
            let text = String::from_utf8(msg.formatted()).unwrap();
            assert!(
                text.contains("alex@example.test")
                    && text.contains("1000000001")
                    && text.contains("Seehaus")
            );
            assert!(!text.contains("test-token"));
            Ok(())
        })
        .await
        .unwrap();
        assert!(
            deliver(Router::new(), &job, access(), |_, _, _| panic!(
                "no mail on failure"
            ))
            .await
            .is_err()
        );
    }
}
