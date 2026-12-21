use axum_test::TestServer;
use serde_json::{json, Value};
use unifi_voucher_proxy::{auth, config::Config, routes, state::AppState};
use uuid::Uuid;

struct Fixture {
    server: TestServer,
    state: unifi_voucher_proxy::SharedState,
    config: std::path::PathBuf,
    source: String,
    scope: String,
    other_scope: String,
    alice: String,
    bob: String,
    other: String,
    _dir: tempfile::TempDir,
}
fn fixture(include_codes: bool, max: usize) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("journal.sqlite");
    let (alice, a) = auth::generate_token().unwrap();
    let (bob, b) = auth::generate_token().unwrap();
    let (other, c) = auth::generate_token().unwrap();
    let source = format!(
        r#"
[controller]
host="http://127.0.0.1:9"
api_key="PRIVATE_CONTROLLER_KEY"
[controller.tls]
allow_plaintext=true
[limits]
rate_limit_per_minute=0
rate_limit_per_ip_per_minute=0
[journal]
sqlite={database:?}
include_codes={include_codes}
max_entries={max}
[[client_profiles]]
id="team"
name="Team"
[[client_profiles]]
id="other"
name="Other"
[[tokens]]
name="a"
hash="{a}"
sites=["site-a"]
scopes=["vouchers:read"]
client_profile="team"
[[tokens]]
name="b"
hash="{b}"
sites=["site-b"]
scopes=["vouchers:read"]
client_profile="team"
[[tokens]]
name="other"
hash="{c}"
sites=["*"]
scopes=["vouchers:read"]
client_profile="other"
"#,
        database = db.to_string_lossy()
    );
    let config = dir.path().join("config.toml");
    std::fs::write(&config, &source).unwrap();
    let cfg = Config::validate_document(&source).unwrap();
    let state = AppState::with_path(&cfg, Some(config.clone())).unwrap();
    let scope;
    let other_scope;
    {
        let live = state.live();
        let db = live.journal.as_ref().unwrap().lock().unwrap();
        let controller = live.controller_name_for(&cfg.tokens[0]);
        scope =
            unifi_voucher_proxy::journal::scope_for(&db.profile_uuid("team").unwrap(), controller);
        other_scope =
            unifi_voucher_proxy::journal::scope_for(&db.profile_uuid("other").unwrap(), controller);
    }
    let server = TestServer::new(routes::router_with(state.clone(), &cfg.server));
    Fixture {
        server,
        state,
        config,
        source,
        scope,
        other_scope,
        alice,
        bob,
        other,
        _dir: dir,
    }
}
fn event(site: &str, code: &str) -> Value {
    json!({"id":Uuid::new_v4(),"site":site,"action":"observed","at":"2026-11-13T00:00:00Z","code":code})
}

#[tokio::test]
async fn shared_plaintext_journal_is_explicit_scoped_idempotent_and_persistent() {
    let f = fixture(true, 10);
    f.server
        .get("/proxy/journal")
        .await
        .assert_status_unauthorized();
    let config = f
        .server
        .get("/proxy/config")
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", &f.scope)
        .await;
    let body: Value = config.json();
    let uuid = body["journal"]["profileUuid"].as_str().unwrap();
    assert!(Uuid::parse_str(uuid).is_ok());
    assert_eq!(body["journal"]["encryption"], "none");
    assert_eq!(body["journal"]["includeCodes"], true);
    assert!(!body.to_string().contains("PRIVATE_CONTROLLER_KEY"));
    let e = event("site-a", "11111-22222");
    f.server
        .post("/proxy/journal")
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", &f.scope)
        .json(&json!({"entries":[e.clone()]}))
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);
    f.server
        .post("/proxy/journal")
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", &f.scope)
        .json(&json!({"entries":[e.clone()]}))
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);
    let mut changed = e.clone();
    changed["code"] = json!("different");
    f.server
        .post("/proxy/journal")
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", &f.scope)
        .json(&json!({"entries":[changed]}))
        .await
        .assert_status(axum::http::StatusCode::CONFLICT);
    let page: Value = f
        .server
        .get("/proxy/journal")
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", &f.scope)
        .await
        .json();
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    assert_eq!(page["items"][0]["event"]["code"], "11111-22222");
    assert_eq!(page["profileUuid"], uuid);
    for key in [&f.bob, &f.other] {
        let page: Value = f
            .server
            .get("/proxy/journal")
            .add_header("X-API-KEY", key)
            .add_header(
                "X-Journal-Scope",
                if key == &f.other {
                    &f.other_scope
                } else {
                    &f.scope
                },
            )
            .await
            .json();
        assert!(page["items"].as_array().unwrap().is_empty());
    }
    f.server
        .post("/proxy/journal")
        .add_header("X-API-KEY", &f.bob)
        .add_header("X-Journal-Scope", &f.scope)
        .json(&json!({"entries":[event("site-a","blocked")]}))
        .await
        .assert_status_forbidden();
    f.state.reload().unwrap();
    let reread: Value = f
        .server
        .get("/proxy/config")
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", &f.scope)
        .await
        .json();
    assert_eq!(reread["journal"]["profileUuid"], uuid);
    let page2: Value = f
        .server
        .get(&format!("/proxy/journal?after={}", page["cursor"]))
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", &f.scope)
        .await
        .json();
    assert!(page2["items"].as_array().unwrap().is_empty());
    assert_eq!(page2["cursor"], page["cursor"]);
    std::fs::write(
        &f.config,
        f.source
            .replace("scopes=[\"vouchers:read\"]", "scopes=[\"sites:read\"]"),
    )
    .unwrap();
    f.state.reload().unwrap();
    f.server
        .get("/proxy/journal")
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", &f.scope)
        .await
        .assert_status_forbidden();
}
#[tokio::test]
async fn code_retention_is_opt_in_and_invalid_batches_never_reach_storage() {
    let f = fixture(false, 2);
    f.server
        .post("/proxy/journal")
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", &f.scope)
        .json(&json!({"entries":[event("site-a","SECRET_CODE")]}))
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);
    let page: Value = f
        .server
        .get("/proxy/journal")
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", &f.scope)
        .await
        .json();
    assert!(page["items"][0]["event"].get("code").is_none());
    for input in [
        json!({"entries":[]}),
        json!({"entries":vec![event("site-a","x");101]}),
        json!({"entries":[{"id":"invalid"}]}),
        json!({"entries":[event("site-a","bad\ncode")]}),
        json!({"entries":[{"id":Uuid::new_v4(),"site":"site-a","action":"unknown","at":"bad"}]}),
    ] {
        let response = f
            .server
            .post("/proxy/journal")
            .add_header("X-API-KEY", &f.alice)
            .add_header("X-Journal-Scope", &f.scope)
            .json(&input)
            .await;
        assert!(response.status_code().is_client_error());
    }
    f.server
        .get("/proxy/journal?after=-1")
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", &f.scope)
        .await
        .assert_status_bad_request();
    f.server
        .post("/proxy/journal")
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", &f.scope)
        .json(&json!({"entries":[event("site-a","two")]}))
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);
    f.server
        .post("/proxy/journal")
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", &f.scope)
        .json(&json!({"entries":[event("site-a","full")]}))
        .await
        .assert_status(axum::http::StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(
        unifi_voucher_proxy::error::ProxyError::JournalFull.kind(),
        "journal_full"
    );
    assert_eq!(
        unifi_voucher_proxy::error::ProxyError::JournalConflict.kind(),
        "journal_conflict"
    );
}

#[tokio::test]
async fn unavailable_storage_returns_generic_errors_without_acknowledging_data() {
    let f = fixture(true, 10);
    let db = f._dir.path().join("journal.sqlite");
    let sql = rusqlite::Connection::open(db).unwrap();
    sql.execute_batch("DROP TABLE voucher_journal").unwrap();
    for response in [
        f.server
            .get("/proxy/journal")
            .add_header("X-API-KEY", &f.alice)
            .add_header("X-Journal-Scope", &f.scope)
            .await,
        f.server
            .post("/proxy/journal")
            .add_header("X-API-KEY", &f.alice)
            .add_header("X-Journal-Scope", &f.scope)
            .json(&json!({"entries":[event("site-a","SECRET-CODE")]}))
            .await,
    ] {
        response.assert_status_internal_server_error();
        assert!(!response.text().contains("SECRET-CODE"));
        assert!(!response.text().contains("voucher_journal"));
    }
    let live = f.state.live();
    std::thread::scope(|scope| {
        let lock = live.journal.as_ref().unwrap();
        assert!(scope
            .spawn(move || {
                let _guard = lock.lock().unwrap();
                panic!("fixture writer interrupted");
            })
            .join()
            .is_err());
    });
    f.server
        .get("/proxy/journal")
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", &f.scope)
        .await
        .assert_status_internal_server_error();
}
#[tokio::test]
async fn wildcard_sites_still_validate_events_and_disabled_or_unmanaged_access_is_refused() {
    let f = fixture(false, 10);
    for patch in [
        json!({"site":""}),
        json!({"site":"a.b"}),
        json!({"site":"s".repeat(129)}),
        json!({"at":"x".repeat(65)}),
        json!({"at":"bad"}),
        json!({"code":"x".repeat(129)}),
        json!({"action":"delete"}),
    ] {
        let mut e = event("site-a", "x");
        e.as_object_mut()
            .unwrap()
            .extend(patch.as_object().unwrap().clone());
        f.server
            .post("/proxy/journal")
            .add_header("X-API-KEY", &f.other)
            .add_header("X-Journal-Scope", &f.other_scope)
            .json(&json!({"entries":[e]}))
            .await
            .assert_status_bad_request();
    }
    let mut cfg = Config::validate_document(&f.source).unwrap();
    cfg.journal.sqlite = None;
    let state = AppState::new(&cfg).unwrap();
    let server = TestServer::new(routes::router_with(state, &cfg.server));
    server
        .get("/proxy/journal")
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", &f.scope)
        .await
        .assert_status_forbidden();
    cfg.tokens[0].client_profile = None;
    let state = AppState::new(&cfg).unwrap();
    let server = TestServer::new(routes::router_with(state, &cfg.server));
    server
        .get("/proxy/journal")
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", &f.scope)
        .await
        .assert_status_forbidden();
}

#[tokio::test]
async fn old_assignments_and_unbound_requests_never_read_or_write_a_new_controller_journal() {
    let f = fixture(true, 10);
    f.server
        .get("/proxy/journal")
        .add_header("X-API-KEY", &f.alice)
        .await
        .assert_status_forbidden();
    f.server
        .post("/proxy/journal")
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", "wrong")
        .json(&json!({"entries":[event("site-a","old")]}))
        .await
        .assert_status_forbidden();
    let changed = f
        .source
        .replace("[controller]", "[controller]\nname=\"new-controller\"");
    std::fs::write(&f.config, changed).unwrap();
    f.state.reload().unwrap();
    f.server
        .post("/proxy/journal")
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", &f.scope)
        .json(&json!({"entries":[event("site-a","old")]}))
        .await
        .assert_status_forbidden();
    f.server
        .get("/proxy/journal?after=100")
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", &f.scope)
        .await
        .assert_status_forbidden();
    let config: Value = f
        .server
        .get("/proxy/config")
        .add_header("X-API-KEY", &f.alice)
        .await
        .json();
    let scope = config["journal"]["scope"].as_str().unwrap();
    assert_ne!(scope, f.scope);
    f.server
        .post("/proxy/journal")
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", scope)
        .json(&json!({"entries":[event("site-a","new")]}))
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);
    let page: Value = f
        .server
        .get("/proxy/journal")
        .add_header("X-API-KEY", &f.alice)
        .add_header("X-Journal-Scope", scope)
        .await
        .json();
    assert_eq!(page["scope"], scope);
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
}
