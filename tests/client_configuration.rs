use axum_test::TestServer;
use serde_json::{json, Value};
use unifi_voucher_proxy::{auth, config::Config, routes, state::AppState};
use wiremock::{
    matchers::{header, method, path},
    Mock, MockServer, ResponseTemplate,
};

const API: &str = "/proxy/network/integration/v1";

struct Harness {
    server: TestServer,
    upstream: MockServer,
    state: unifi_voucher_proxy::state::SharedState,
    file: std::path::PathBuf,
    _dir: tempfile::TempDir,
    alice: String,
    bob: String,
}

async fn fixture() -> Harness {
    let upstream = MockServer::start().await;
    let (alice, hash_a) = auth::generate_token().unwrap();
    let (bob, hash_b) = auth::generate_token().unwrap();
    let source = format!(
        r#"
[controller]
host="{}"
api_key="DUMMY_UPSTREAM_KEY_NEVER_RETURN"
[controller.tls]
allow_plaintext=true
[limits]
rate_limit_per_minute=0
rate_limit_per_ip_per_minute=0
[[tokens]]
name="alice"
hash="{hash_a}"
sites=["site-a"]
scopes=["sites:read","vouchers:read","vouchers:create"]
client_profile="reception"
[[tokens]]
name="bob"
hash="{hash_b}"
sites=["site-b"]
scopes=["sites:read","vouchers:read","vouchers:create","vouchers:revoke"]
client_profile="office"
[[client_profiles]]
id="reception"
name="Front desk"
interface="reception"
default_site="site-a"
allow_custom_vouchers=false
[[client_profiles.voucher_presets]]
label="Meeting"
minutes=60
guests=1
count=1
[[client_profiles]]
id="office"
name="Office only"
interface="standard"
default_site="site-b"
allow_custom_vouchers=true
"#,
        upstream.uri()
    );
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.toml");
    std::fs::write(&file, &source).unwrap();
    let cfg = Config::validate_document(&source).unwrap();
    let state = AppState::with_path(&cfg, Some(file.clone())).unwrap();
    let server = TestServer::new(routes::router_with(state.clone(), &cfg.server));
    Harness {
        server,
        upstream,
        state,
        file,
        _dir: dir,
        alice,
        bob,
    }
}

#[tokio::test]
async fn each_token_only_receives_its_own_profile_and_effective_permissions() {
    let h = fixture().await;
    let res = h
        .server
        .get("/proxy/config")
        .add_header("x-api-key", &h.alice)
        .await;
    assert_eq!(res.status_code(), 200);
    assert_eq!(res.header("cache-control"), "no-store");
    let a: Value = res.json();
    assert_eq!(a["schemaVersion"], 1);
    assert_eq!(a["managed"], true);
    assert_eq!(a["profile"]["id"], "reception");
    assert_eq!(a["profile"]["interface"], "reception");
    let a_text = a.to_string();
    for secret in [
        "bob",
        "Office only",
        "site-b",
        "DUMMY_UPSTREAM_KEY_NEVER_RETURN",
        "argon2",
        &h.alice,
        &h.bob,
    ] {
        assert!(!a_text.contains(secret), "leaked {secret}");
    }
    assert!(!a["permissions"]["scopes"]
        .as_array()
        .unwrap()
        .contains(&json!("vouchers:revoke")));
    let b: Value = h
        .server
        .get("/proxy/config")
        .add_header("authorization", format!("Bearer {}", h.bob))
        .await
        .json();
    assert_eq!(b["profile"]["id"], "office");
    assert_ne!(a["revision"], b["revision"]);
    assert!(h.upstream.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn configuration_requires_authentication_and_cannot_be_written_with_a_client_token() {
    let h = fixture().await;
    assert_eq!(h.server.get("/proxy/config").await.status_code(), 401);
    assert_eq!(
        h.server
            .get("/proxy/config")
            .add_header("x-api-key", "wrong")
            .await
            .status_code(),
        401
    );
    assert_eq!(
        h.server
            .put("/proxy/config")
            .add_header("x-api-key", &h.alice)
            .json(&json!({"scopes":["vouchers:revoke"]}))
            .await
            .status_code(),
        403
    );
    assert_eq!(
        h.server
            .post("/proxy/config")
            .add_header("x-api-key", &h.bob)
            .json(&json!({}))
            .await
            .status_code(),
        403
    );
    assert!(h.upstream.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn rest_and_graphql_reject_custom_voucher_parameters_before_upstream() {
    let h = fixture().await;
    for (body, input) in [
        (
            json!({"name":"Guest","timeLimitMinutes":120}),
            "timeLimitMinutes: 120",
        ),
        (
            json!({"name":"Guest","timeLimitMinutes":60,"count":2}),
            "timeLimitMinutes: 60, count: 2",
        ),
        (
            json!({"name":"Guest","timeLimitMinutes":60,"authorizedGuestLimit":2}),
            "timeLimitMinutes: 60, authorizedGuestLimit: 2",
        ),
        (
            json!({"name":"Guest","timeLimitMinutes":60,"dataUsageLimitMBytes":100}),
            "timeLimitMinutes: 60, dataUsageLimitMBytes: 100",
        ),
        (
            json!({"name":"Guest","timeLimitMinutes":60,"rxRateLimitKbps":1000}),
            "timeLimitMinutes: 60, rxRateLimitKbps: 1000",
        ),
        (
            json!({"name":"Guest","timeLimitMinutes":60,"txRateLimitKbps":1000}),
            "timeLimitMinutes: 60, txRateLimitKbps: 1000",
        ),
    ] {
        assert_eq!(
            h.server
                .post(&format!("{API}/sites/site-a/hotspot/vouchers"))
                .add_header("x-api-key", &h.alice)
                .json(&body)
                .await
                .status_code(),
            403
        );
        let query = format!(
            "mutation {{ createVouchers(siteId: \"site-a\", input: {{name: \"Guest\", {input}}}) {{ id }} }}"
        );
        let gql: Value = h
            .server
            .post("/graphql")
            .add_header("x-api-key", &h.alice)
            .json(&json!({"query": query}))
            .await
            .json();
        assert_eq!(gql["errors"][0]["extensions"]["status"], 403, "{gql}");
    }
    assert!(h.upstream.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_configured_preset_can_be_issued_with_a_guest_name_on_both_transports() {
    let h = fixture().await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/sites/site-a/hotspot/vouchers")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"data":[{"id":"v1","code":"1234567890","name":"Guest"}]})),
        )
        .expect(2)
        .mount(&h.upstream)
        .await;
    let rest = h
        .server
        .post(&format!("{API}/sites/site-a/hotspot/vouchers"))
        .add_header("x-api-key", &h.alice)
        .json(&json!({"name":"Guest reference","timeLimitMinutes":60}))
        .await;
    assert_eq!(rest.status_code(), 200);
    let gql:Value=h.server.post("/graphql").add_header("x-api-key",&h.alice).json(&json!({"query":"mutation { createVouchers(siteId: \"site-a\", input: {name: \"Guest reference\", timeLimitMinutes: 60}) { id } }"})).await.json();
    assert!(gql.get("errors").is_none(), "{gql}");
}

#[tokio::test]
async fn reload_updates_configuration_and_revocation_and_invalid_edits_keep_working_config() {
    let h = fixture().await;
    let before: Value = h
        .server
        .get("/proxy/config")
        .add_header("x-api-key", &h.alice)
        .await
        .json();
    let original = std::fs::read_to_string(&h.file).unwrap();
    std::fs::write(&h.file, original.replace("Front desk", "Reception updated")).unwrap();
    h.state.reload().unwrap();
    let after: Value = h
        .server
        .get("/proxy/config")
        .add_header("x-api-key", &h.alice)
        .await
        .json();
    assert_eq!(after["profile"]["name"], "Reception updated");
    assert_ne!(before["revision"], after["revision"]);
    std::fs::write(
        &h.file,
        original.replace("client_profile=\"reception\"", "client_profile=\"missing\""),
    )
    .unwrap();
    assert!(h.state.reload().is_err());
    let unchanged: Value = h
        .server
        .get("/proxy/config")
        .add_header("x-api-key", &h.alice)
        .await
        .json();
    assert_eq!(unchanged, after);
    let mut doc: toml_edit::DocumentMut = original.parse().unwrap();
    doc["tokens"].as_array_of_tables_mut().unwrap().remove(0);
    std::fs::write(&h.file, doc.to_string()).unwrap();
    h.state.reload().unwrap();
    assert_eq!(
        h.server
            .get("/proxy/config")
            .add_header("x-api-key", &h.alice)
            .await
            .status_code(),
        401
    );
    assert_eq!(
        h.server
            .get("/proxy/config")
            .add_header("x-api-key", &h.bob)
            .await
            .status_code(),
        200
    );
}

#[tokio::test]
async fn managed_presentation_does_not_grant_revoke_or_cross_site_access() {
    let h = fixture().await;
    assert_eq!(
        h.server
            .delete(&format!("{API}/sites/site-a/hotspot/vouchers/v1"))
            .add_header("x-api-key", &h.alice)
            .await
            .status_code(),
        403
    );
    assert_eq!(
        h.server
            .post(&format!("{API}/sites/site-b/hotspot/vouchers"))
            .add_header("x-api-key", &h.alice)
            .json(&json!({"name":"Guest","timeLimitMinutes":60}))
            .await
            .status_code(),
        403
    );
    assert!(h.upstream.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn profile_validation_rejects_unknown_ids_sites_duplicates_and_unusable_presets() {
    let h = fixture().await;
    let original = std::fs::read_to_string(&h.file).unwrap();
    for invalid in [
        original.replace("client_profile=\"reception\"", "client_profile=\"missing\""),
        original.replace("default_site=\"site-a\"", "default_site=\"site-b\""),
        original.replace("id=\"office\"", "id=\"reception\""),
        original.replace("minutes=60", "minutes=0"),
        original.replace("minutes=60", "minutes=999999"),
        original.replace("name=\"bob\"", "name=\"alice\""),
    ] {
        assert!(Config::validate_document(&invalid).is_err());
    }
}

#[tokio::test]
async fn old_tokens_without_profile_remain_unmanaged_and_revision_is_stable() {
    let h = fixture().await;
    let original = std::fs::read_to_string(&h.file).unwrap();
    std::fs::write(
        &h.file,
        original.replace("client_profile=\"reception\"", " "),
    )
    .unwrap();
    h.state.reload().unwrap();
    let a: Value = h
        .server
        .get("/proxy/config")
        .add_header("x-api-key", &h.alice)
        .await
        .json();
    let b: Value = h
        .server
        .get("/proxy/config")
        .add_header("x-api-key", &h.alice)
        .await
        .json();
    assert_eq!(a["managed"], false);
    assert!(a["profile"].is_null());
    assert_eq!(a, b);
}

#[tokio::test]
async fn managed_profile_accepts_localized_client_languages() {
    let h = fixture().await;
    let original = std::fs::read_to_string(&h.file).unwrap();
    for language in ["nl", "pt-PT", "ja", "zh", "zh-TW"] {
        let doc = original.replace(
            "interface=\"reception\"",
            &format!("interface=\"reception\"\nlanguage=\"{language}\""),
        );
        let config = Config::validate_document(&doc).unwrap();
        assert_eq!(
            config.client_profiles[0].language.as_deref(),
            Some(language)
        );
    }
}

#[tokio::test]
async fn invalid_presentation_settings_are_refused_at_configuration_time() {
    let h = fixture().await;
    let original = std::fs::read_to_string(&h.file).unwrap();
    for invalid in [
        original.replace("id=\"reception\"", "id=\"not/an/id\""),
        original.replace("name=\"Front desk\"", "name=\" \""),
        original.replace("interface=\"reception\"", "interface=\"unknown\""),
        original.replace(
            "interface=\"reception\"",
            "interface=\"reception\"\nlanguage=\"zz\"",
        ),
        original.replace("default_site=\"site-a\"", "default_site=\"bad/site\""),
        original.replace(
            "[[client_profiles.voucher_presets]]\nlabel=\"Meeting\"\nminutes=60\nguests=1\ncount=1",
            "",
        ),
        original.replace(
            "[[client_profiles]]\nid=\"office\"",
            &format!(
                "{}\n[[client_profiles]]\nid=\"office\"",
                "[[client_profiles.voucher_presets]]\nlabel=\"Meeting\"\nminutes=60"
            ),
        ),
        original.replace(
            "[[client_profiles]]\nid=\"office\"",
            &format!(
                "{}\n[[client_profiles]]\nid=\"office\"",
                (0..6)
                    .map(|i| format!(
                        "[[client_profiles.voucher_presets]]\nlabel=\"Preset{i}\"\nminutes=60\n"
                    ))
                    .collect::<String>()
            ),
        ),
        original.replace(
            "api_key=\"DUMMY_UPSTREAM_KEY_NEVER_RETURN\"",
            "api_key_env=\"invalid-var!\"",
        ),
    ] {
        assert!(
            Config::validate_document(&invalid).is_err(),
            "invalid profile was accepted"
        );
    }
}

#[tokio::test]
async fn expired_tokens_cannot_read_configuration_and_shared_profiles_support_distinct_tokens() {
    let h = fixture().await;
    let original = std::fs::read_to_string(&h.file).unwrap();
    let shared = original
        .replace("client_profile=\"office\"", "client_profile=\"reception\"")
        .replace("sites=[\"site-b\"]", "sites=[\"site-a\"]");
    std::fs::write(&h.file, &shared).unwrap();
    h.state.reload().unwrap();
    let a: Value = h
        .server
        .get("/proxy/config")
        .add_header("x-api-key", &h.alice)
        .await
        .json();
    let b: Value = h
        .server
        .get("/proxy/config")
        .add_header("x-api-key", &h.bob)
        .await
        .json();
    assert_eq!(a["profile"], b["profile"]);
    assert_ne!(a["permissions"], b["permissions"]);
    std::fs::write(
        &h.file,
        shared.replace(
            "name=\"alice\"",
            "name=\"alice\"\nexpires_at=\"2000-01-01T00:00:00Z\"",
        ),
    )
    .unwrap();
    h.state.reload().unwrap();
    assert_eq!(
        h.server
            .get("/proxy/config")
            .add_header("x-api-key", &h.alice)
            .await
            .status_code(),
        401
    );
    assert_eq!(
        h.server
            .get("/proxy/config")
            .add_header("x-api-key", &h.bob)
            .await
            .status_code(),
        200
    );
}

#[tokio::test]
async fn omitted_profile_flags_and_preset_counts_have_explicit_safe_defaults() {
    let h = fixture().await;
    let original = std::fs::read_to_string(&h.file).unwrap();
    let doc = original
        .replace("allow_custom_vouchers=true\n", "")
        .replace("guests=1\ncount=1\n", "");
    let cfg = Config::validate_document(&doc).unwrap();
    assert!(cfg.client_profiles[1].allow_custom_vouchers);
    assert_eq!(cfg.client_profiles[0].voucher_presets[0].guests, 1);
    assert_eq!(cfg.client_profiles[0].voucher_presets[0].count, 1);
}

#[tokio::test]
async fn a_shared_profile_never_changes_a_tokens_controller_or_upstream_key() {
    let h = fixture().await;
    let other = MockServer::start().await;
    let mut doc: toml_edit::DocumentMut =
        std::fs::read_to_string(&h.file).unwrap().parse().unwrap();
    let mut first = doc.remove("controller").unwrap().into_table().unwrap();
    first["name"] = toml_edit::value("school-a");
    let mut second = toml_edit::Table::new();
    second["name"] = toml_edit::value("school-b");
    second["host"] = toml_edit::value(other.uri());
    second["api_key"] = toml_edit::value("DUMMY_SECOND_CONTROLLER_KEY");
    let mut tls = toml_edit::Table::new();
    tls["allow_plaintext"] = toml_edit::value(true);
    second["tls"] = toml_edit::Item::Table(tls);
    let mut controllers = toml_edit::ArrayOfTables::new();
    controllers.push(first);
    controllers.push(second);
    doc["controllers"] = toml_edit::Item::ArrayOfTables(controllers);
    let tokens = doc["tokens"].as_array_of_tables_mut().unwrap();
    tokens.get_mut(0).unwrap()["controller"] = toml_edit::value("school-a");
    let scopes = tokens.get(0).unwrap()["scopes"].clone();
    let sites = tokens.get(0).unwrap()["sites"].clone();
    let bob = tokens.get_mut(1).unwrap();
    bob["controller"] = toml_edit::value("school-b");
    bob["client_profile"] = toml_edit::value("reception");
    bob["scopes"] = scopes;
    bob["sites"] = sites;
    std::fs::write(&h.file, doc.to_string()).unwrap();
    h.state.reload().unwrap();

    let mut profiles = Vec::new();
    for (token, upstream, key, id) in [
        (
            &h.alice,
            &h.upstream,
            "DUMMY_UPSTREAM_KEY_NEVER_RETURN",
            "school-a-voucher",
        ),
        (
            &h.bob,
            &other,
            "DUMMY_SECOND_CONTROLLER_KEY",
            "school-b-voucher",
        ),
    ] {
        let profile: Value = h
            .server
            .get("/proxy/config")
            .add_header("x-api-key", token)
            .await
            .json();
        profiles.push(profile);
        Mock::given(method("POST"))
            .and(path(format!("{API}/sites/site-a/hotspot/vouchers")))
            .and(header("x-api-key", key))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"vouchers":[{"id":id,"code":"1234567890"}]})),
            )
            .expect(1)
            .mount(upstream)
            .await;
        let response = h
            .server
            .post(&format!("{API}/sites/site-a/hotspot/vouchers"))
            .add_header("x-api-key", token)
            .json(&json!({"name":"Guest", "timeLimitMinutes":60}))
            .await;
        assert_eq!(response.status_code(), 200);
        assert_eq!(response.json::<Value>()["vouchers"][0]["id"], id);
    }
    assert_eq!(profiles[0], profiles[1]);
    assert_eq!(h.upstream.received_requests().await.unwrap().len(), 1);
    assert_eq!(other.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn rotation_invalidates_a_cached_credential_on_rest_and_graphql_without_changing_its_profile()
{
    let h = fixture().await;
    let before: Value = h
        .server
        .get("/proxy/config")
        .add_header("x-api-key", &h.alice)
        .await
        .json();
    let (replacement, hash) = auth::generate_token().unwrap();
    let mut doc: toml_edit::DocumentMut =
        std::fs::read_to_string(&h.file).unwrap().parse().unwrap();
    doc["tokens"]
        .as_array_of_tables_mut()
        .unwrap()
        .get_mut(0)
        .unwrap()["hash"] = toml_edit::value(hash);
    std::fs::write(&h.file, doc.to_string()).unwrap();

    // Saving the file does not apply it to the running service.
    assert_eq!(
        h.server
            .get("/proxy/config")
            .add_header("x-api-key", &h.alice)
            .await
            .status_code(),
        200
    );
    assert_eq!(
        h.server
            .get("/proxy/config")
            .add_header("x-api-key", &replacement)
            .await
            .status_code(),
        401
    );
    h.state.reload().unwrap();
    for url in ["/proxy/config", "/proxy/info"] {
        assert_eq!(
            h.server
                .get(url)
                .add_header("x-api-key", &h.alice)
                .await
                .status_code(),
            401
        );
    }
    assert_eq!(
        h.server
            .post("/graphql")
            .add_header("x-api-key", &h.alice)
            .json(&json!({"query":"{ info { name } }"}))
            .await
            .status_code(),
        401
    );
    let after: Value = h
        .server
        .get("/proxy/config")
        .add_header("x-api-key", &replacement)
        .await
        .json();
    assert_eq!(after, before);
    let info: Value = h
        .server
        .post("/graphql")
        .add_header("x-api-key", &replacement)
        .json(&json!({"query":"{ info { name } }"}))
        .await
        .json();
    assert_eq!(info["data"]["info"]["name"], "alice");
    assert_eq!(
        h.server
            .get("/proxy/config")
            .add_header("x-api-key", &h.bob)
            .await
            .status_code(),
        200
    );
    assert!(h.upstream.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn revisions_ignore_other_profiles_and_secrets_but_track_effective_permissions_and_limits() {
    let h = fixture().await;
    let before: Value = h
        .server
        .get("/proxy/config")
        .add_header("x-api-key", &h.alice)
        .await
        .json();
    let mut doc: toml_edit::DocumentMut =
        std::fs::read_to_string(&h.file).unwrap().parse().unwrap();
    doc["controller"]["api_key"] = toml_edit::value("DUMMY_ROTATED_UPSTREAM_KEY");
    doc["client_profiles"]
        .as_array_of_tables_mut()
        .unwrap()
        .get_mut(1)
        .unwrap()["name"] = toml_edit::value("Office renamed");
    std::fs::write(&h.file, doc.to_string()).unwrap();
    h.state.reload().unwrap();
    let unrelated: Value = h
        .server
        .get("/proxy/config")
        .add_header("x-api-key", &h.alice)
        .await
        .json();
    assert_eq!(unrelated, before);

    let alice = doc["tokens"]
        .as_array_of_tables_mut()
        .unwrap()
        .get_mut(0)
        .unwrap();
    alice["max_vouchers_per_request"] = toml_edit::value(1);
    alice["max_validity_minutes"] = toml_edit::value(60);
    alice["scopes"].as_array_mut().unwrap().remove(2);
    std::fs::write(&h.file, doc.to_string()).unwrap();
    h.state.reload().unwrap();
    let after: Value = h
        .server
        .get("/proxy/config")
        .add_header("x-api-key", &h.alice)
        .await
        .json();
    assert_eq!(after["profile"], before["profile"]);
    assert_ne!(after["revision"], before["revision"]);
    assert_eq!(after["limits"]["maxVouchersPerRequest"], 1);
    assert_eq!(after["limits"]["maxValidityMinutes"], 60);
    assert_eq!(
        after["permissions"]["scopes"],
        json!(["sites:read", "vouchers:read"])
    );
    assert_eq!(
        h.server
            .post(&format!("{API}/sites/site-a/hotspot/vouchers"))
            .add_header("x-api-key", &h.alice)
            .json(&json!({"name":"Guest", "timeLimitMinutes":60}))
            .await
            .status_code(),
        403
    );
    assert!(h.upstream.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_live_preset_change_updates_the_contract_and_both_creation_transports() {
    let h = fixture().await;
    let before: Value = h
        .server
        .get("/proxy/config")
        .add_header("x-api-key", &h.alice)
        .await
        .json();
    let original = std::fs::read_to_string(&h.file).unwrap();
    std::fs::write(&h.file, original.replace("minutes=60", "minutes=120")).unwrap();
    h.state.reload().unwrap();
    let after: Value = h
        .server
        .get("/proxy/config")
        .add_header("x-api-key", &h.alice)
        .await
        .json();
    assert_ne!(after["revision"], before["revision"]);
    assert_eq!(after["profile"]["voucherPresets"][0]["minutes"], 120);
    Mock::given(method("POST"))
        .and(path(format!("{API}/sites/site-a/hotspot/vouchers")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"vouchers":[{"id":"v1","code":"1234567890"}]})),
        )
        .expect(2)
        .mount(&h.upstream)
        .await;
    for minutes in [60, 120] {
        let response = h
            .server
            .post(&format!("{API}/sites/site-a/hotspot/vouchers"))
            .add_header("x-api-key", &h.alice)
            .json(&json!({"name":"Guest", "timeLimitMinutes":minutes}))
            .await;
        assert_eq!(
            response.status_code(),
            if minutes == 120 { 200 } else { 403 }
        );
        let query = format!("mutation {{ createVouchers(siteId: \"site-a\", input: {{name: \"Guest\", timeLimitMinutes: {minutes}}}) {{ id }} }}");
        let response: Value = h
            .server
            .post("/graphql")
            .add_header("x-api-key", &h.alice)
            .json(&json!({"query":query}))
            .await
            .json();
        if minutes == 120 {
            assert!(response.get("errors").is_none(), "{response}");
        } else {
            assert_eq!(response["errors"][0]["extensions"]["status"], 403);
        }
    }
    assert_eq!(h.upstream.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn reloading_can_switch_sqlite_audit_files_and_an_unusable_path_keeps_the_live_sink() {
    let h = fixture().await;
    let first = h._dir.path().join("first.db");
    let second = h._dir.path().join("second.db");
    let original = std::fs::read_to_string(&h.file).unwrap();
    for database in [&first, &second] {
        std::fs::write(
            &h.file,
            format!("{original}\n[audit]\nsqlite = {database:?}\n"),
        )
        .unwrap();
        h.state.reload().unwrap();
        h.server.get("/api/self").await;
    }
    std::fs::write(
        &h.file,
        format!(
            "{original}\n[audit]\nsqlite = {:?}\n",
            h._dir.path().join("missing/audit.db")
        ),
    )
    .unwrap();
    assert!(h.state.reload().is_err());
    h.server.get("/api/self").await;
    for (database, expected) in [(&first, 1), (&second, 2)] {
        let connection = rusqlite::Connection::open(database).unwrap();
        let count: i64 = connection
            .query_row("SELECT count(*) FROM audit_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, expected);
    }
    assert_eq!(
        h.server
            .get("/proxy/config")
            .add_header("x-api-key", &h.alice)
            .await
            .status_code(),
        200
    );
}
