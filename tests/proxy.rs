//! End-to-end tests against a stubbed UniFi controller.
//!
//! These are the tests that matter for the project's premise: that a client
//! holding a proxy token cannot reach anything on the controller except the
//! voucher operations it was granted, and that the real API key never leaves
//! the proxy.

use axum_test::TestServer;
use serde_json::{json, Value};
use unifi_voucher_proxy::auth;
use unifi_voucher_proxy::config::{
    Config, ControllerConfig, Limits, Scope, ServerConfig, TlsConfig, TokenConfig,
};
use unifi_voucher_proxy::routes;
use unifi_voucher_proxy::secret::Secret;
use unifi_voucher_proxy::state::AppState;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const UPSTREAM_KEY: &str = "REAL-UNIFI-API-KEY-DO-NOT-LEAK";
const API: &str = "/proxy/network/integration/v1";

struct Harness {
    server: TestServer,
    token: String,
    upstream: MockServer,
    /// Kept so tests can read what the proxy recorded, not just what it replied.
    state: unifi_voucher_proxy::state::SharedState,
}

/// Builds a proxy wired to a stub controller. `tokens` describes the callers.
async fn harness(build: impl FnOnce(&mut TokenConfig)) -> Harness {
    harness_with(build, |_| {}).await
}

/// As [`harness`], with a second hook for config beyond the token entry.
async fn harness_with(
    build: impl FnOnce(&mut TokenConfig),
    build_cfg: impl FnOnce(&mut Config),
) -> Harness {
    let upstream = MockServer::start().await;
    let (token, hash) = auth::generate_token().unwrap();

    let mut token_cfg = TokenConfig {
        name: "test-client".into(),
        hash,
        sites: vec!["*".into()],
        scopes: vec![
            Scope::SitesRead,
            Scope::VouchersRead,
            Scope::VouchersCreate,
            Scope::VouchersRevoke,
        ],
        max_vouchers_per_request: None,
        max_validity_minutes: None,
        rate_limit_per_minute: Some(0),
        max_vouchers_per_day: None,
        controller: None,
        client_profile: None,
        revoke_own_only: false,
        expires_at: None,
    };
    build(&mut token_cfg);

    let mut cfg = Config {
        server: ServerConfig::default(),
        controller: Some(ControllerConfig {
            name: None,
            host: upstream.uri(),
            api_key: Secret::new(UPSTREAM_KEY),
            api_key_env: None,
            tls: TlsConfig::default(),
        }),
        controllers: Vec::new(),
        limits: Limits {
            max_vouchers_per_request: 10,
            max_validity_minutes: 1440,
            rate_limit_per_minute: 0,
            rate_limit_per_ip_per_minute: 0,
            max_vouchers_per_day: 0,
            quota_sqlite: None,
        },
        attribution: Default::default(),
        audit: Default::default(),
        journal: Default::default(),
        client_profiles: Vec::new(),
        tokens: vec![token_cfg],
    };
    build_cfg(&mut cfg);

    let state = AppState::new(&cfg).unwrap();
    let app = routes::router_with(state.clone(), &cfg.server);
    Harness {
        server: TestServer::new(app),
        token,
        upstream,
        state,
    }
}

async fn default_harness() -> Harness {
    harness(|_| {}).await
}

// --- the allowlist ---------------------------------------------------------

#[tokio::test]
async fn refuses_every_path_it_does_not_explicitly_serve() {
    let h = default_harness().await;

    // A representative slice of what a full-control key could otherwise reach.
    let blocked = [
        "/proxy/network/integration/v1/sites/default/devices",
        "/proxy/network/integration/v1/sites/default/clients",
        "/proxy/network/integration/v1/sites/default/firewall/rules",
        "/proxy/network/api/s/default/rest/wlanconf",
        "/api/self",
        "/api/auth/login",
        "/proxy/network/integration/v1",
        "/",
    ];

    for p in blocked {
        let res = h.server.get(p).add_header("x-api-key", &h.token).await;
        assert_eq!(
            res.status_code(),
            403,
            "{p} should have been refused, got {}",
            res.status_code()
        );
    }

    // Nothing reached the controller at all.
    assert!(
        h.upstream.received_requests().await.unwrap().is_empty(),
        "blocked paths must not produce upstream traffic"
    );
}

#[tokio::test]
async fn refuses_write_verbs_on_allowed_read_paths() {
    let h = default_harness().await;
    for res in [
        h.server
            .put(&format!("{API}/sites"))
            .add_header("x-api-key", &h.token)
            .await,
        h.server
            .delete(&format!("{API}/sites"))
            .add_header("x-api-key", &h.token)
            .await,
    ] {
        assert_eq!(res.status_code(), 403);
    }
}

// --- authentication --------------------------------------------------------

#[tokio::test]
async fn rejects_missing_and_wrong_tokens() {
    let h = default_harness().await;

    let anon = h.server.get(&format!("{API}/sites")).await;
    assert_eq!(anon.status_code(), 401);

    let wrong = h
        .server
        .get(&format!("{API}/sites"))
        .add_header("x-api-key", "uvp_definitely-not-valid")
        .await;
    assert_eq!(wrong.status_code(), 401);

    // Notably: presenting the controller's real key to the proxy is not a way in.
    let upstream_key = h
        .server
        .get(&format!("{API}/sites"))
        .add_header("x-api-key", UPSTREAM_KEY)
        .await;
    assert_eq!(upstream_key.status_code(), 401);

    assert!(h.upstream.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn healthz_needs_no_token_and_says_nothing_useful() {
    let h = default_harness().await;
    let res = h.server.get("/healthz").await;
    res.assert_status_ok();
    let body: Value = res.json();
    assert_eq!(body["status"], "ok");
    assert!(!body.to_string().contains(UPSTREAM_KEY));
}

#[tokio::test]
async fn desktop_diagnostics_are_isolated_and_metrics_count_upcoming_expiry() {
    let h = harness(|t| {
        t.expires_at = Some(time::OffsetDateTime::now_utc() + time::Duration::days(3));
    })
    .await;
    let probes = TestServer::new(routes::diagnostic_router(h.state.clone()));
    probes.get("/healthz").await.assert_status_ok();
    probes
        .get("/readyz")
        .await
        .assert_status_service_unavailable();
    for path in ["/proxy/info", "/metrics", "/graphql"] {
        probes.get(path).await.assert_status_not_found();
    }
    let metrics = TestServer::new(routes::metrics_router(h.state));
    let body = metrics.get("/metrics").await.text();
    assert!(body.lines().any(|line| line == "uvp_tokens_expiring_7d 1"));
}

// --- the key stays home ----------------------------------------------------

#[tokio::test]
async fn forwards_the_real_key_upstream_and_never_back_to_the_client() {
    let h = default_harness().await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/sites")))
        .and(header("x-api-key", UPSTREAM_KEY))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"id": "default", "name": "Default"}]
        })))
        .expect(1)
        .mount(&h.upstream)
        .await;

    let res = h
        .server
        .get(&format!("{API}/sites"))
        .add_header("x-api-key", &h.token)
        .await;
    res.assert_status_ok();

    let text = res.text();
    assert!(text.contains("default"));
    assert!(
        !text.contains(UPSTREAM_KEY),
        "the controller key must never appear in a client response"
    );
    assert!(
        !text.contains(&h.token),
        "the client token must not be echoed either"
    );
}

// --- scopes ----------------------------------------------------------------

#[tokio::test]
async fn a_read_only_token_cannot_create_or_revoke() {
    let h = harness(|t| t.scopes = vec![Scope::SitesRead, Scope::VouchersRead]).await;

    let create = h
        .server
        .post(&format!("{API}/sites/default/hotspot/vouchers"))
        .add_header("x-api-key", &h.token)
        .json(&json!({"name": "Guest", "count": 1, "timeLimitMinutes": 60}))
        .await;
    assert_eq!(create.status_code(), 403);
    assert!(create.text().contains("vouchers:create"));

    let revoke = h
        .server
        .delete(&format!("{API}/sites/default/hotspot/vouchers/abc123"))
        .add_header("x-api-key", &h.token)
        .await;
    assert_eq!(revoke.status_code(), 403);

    assert!(h.upstream.received_requests().await.unwrap().is_empty());
}

// --- site scoping ----------------------------------------------------------

#[tokio::test]
async fn a_site_scoped_token_cannot_touch_another_site() {
    let h = harness(|t| t.sites = vec!["guest-site".into()]).await;

    let res = h
        .server
        .get(&format!("{API}/sites/corporate/hotspot/vouchers"))
        .add_header("x-api-key", &h.token)
        .await;
    assert_eq!(res.status_code(), 403);
    assert!(h.upstream.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_site_scoped_token_is_not_told_the_other_sites_exist() {
    let h = harness(|t| t.sites = vec!["guest-site".into()]).await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/sites")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [
                {"id": "guest-site", "name": "Guest"},
                {"id": "corporate", "name": "HQ"}
            ]
        })))
        .mount(&h.upstream)
        .await;

    let res = h
        .server
        .get(&format!("{API}/sites"))
        .add_header("x-api-key", &h.token)
        .await;
    res.assert_status_ok();
    let body: Value = res.json();
    let sites = body["data"].as_array().unwrap();
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0]["id"], "guest-site");
    assert!(!res.text().contains("corporate"));
}

// --- request policy --------------------------------------------------------

#[tokio::test]
async fn enforces_the_voucher_ceiling_before_calling_the_controller() {
    let h = harness(|t| t.max_vouchers_per_request = Some(3)).await;

    let res = h
        .server
        .post(&format!("{API}/sites/default/hotspot/vouchers"))
        .add_header("x-api-key", &h.token)
        .json(&json!({"name": "Guest", "count": 100, "timeLimitMinutes": 60}))
        .await;
    assert_eq!(res.status_code(), 403);
    assert!(h.upstream.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn strips_nothing_and_forwards_a_canonical_body() {
    let h = default_harness().await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/sites/default/hotspot/vouchers")))
        .and(header("x-api-key", UPSTREAM_KEY))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "vouchers": [{"id": "v1", "code": "1234567"}]
        })))
        .expect(1)
        .mount(&h.upstream)
        .await;

    let res = h
        .server
        .post(&format!("{API}/sites/default/hotspot/vouchers"))
        .add_header("x-api-key", &h.token)
        .json(&json!({
            "name": "Guest", "count": 2, "timeLimitMinutes": 480, "authorizedGuestLimit": 1
        }))
        .await;
    res.assert_status_ok();

    let received = &h.upstream.received_requests().await.unwrap()[0];
    let sent: Value = serde_json::from_slice(&received.body).unwrap();
    assert_eq!(sent["count"], 2);
    assert_eq!(sent["timeLimitMinutes"], 480);
    assert_eq!(sent["name"], "Guest");
}

#[tokio::test]
async fn refuses_bodies_carrying_fields_it_does_not_know() {
    let h = default_harness().await;
    let res = h
        .server
        .post(&format!("{API}/sites/default/hotspot/vouchers"))
        .add_header("x-api-key", &h.token)
        .json(&json!({
            "name": "Guest", "count": 1, "timeLimitMinutes": 60,
            "note": "smuggled", "adminOverride": true
        }))
        .await;
    assert_eq!(res.status_code(), 400);
    assert!(h.upstream.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn refuses_ids_that_try_to_leave_the_voucher_namespace() {
    let h = default_harness().await;
    for id in ["..%2f..%2fapi%2fself", "abc%3Flimit%3D1", "a%20b"] {
        let res = h
            .server
            .delete(&format!("{API}/sites/default/hotspot/vouchers/{id}"))
            .add_header("x-api-key", &h.token)
            .await;
        assert_eq!(res.status_code(), 400, "id {id} should have been refused");
    }
    assert!(h.upstream.received_requests().await.unwrap().is_empty());
}

// --- rate limiting ---------------------------------------------------------

#[tokio::test]
async fn stops_a_token_that_exceeds_its_quota() {
    let h = harness(|t| t.rate_limit_per_minute = Some(2)).await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/sites")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": []})))
        .mount(&h.upstream)
        .await;

    for _ in 0..2 {
        let res = h
            .server
            .get(&format!("{API}/sites"))
            .add_header("x-api-key", &h.token)
            .await;
        res.assert_status_ok();
    }
    let blocked = h
        .server
        .get(&format!("{API}/sites"))
        .add_header("x-api-key", &h.token)
        .await;
    assert_eq!(blocked.status_code(), 429);

    // The refusal names its own end, so a client can pace itself rather than
    // hammer the port until the window rolls over.
    let retry_after: u64 = blocked
        .header("retry-after")
        .to_str()
        .unwrap()
        .parse()
        .expect("Retry-After must be whole seconds");
    assert!((1..=60).contains(&retry_after), "{retry_after}");
}

// --- upstream behaviour ----------------------------------------------------

#[tokio::test]
async fn passes_controller_errors_through_without_leaking_detail() {
    let h = default_harness().await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/sites/default/hotspot/vouchers")))
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_json(json!({"message": "Unauthorized", "key": UPSTREAM_KEY})),
        )
        .mount(&h.upstream)
        .await;

    let res = h
        .server
        .get(&format!("{API}/sites/default/hotspot/vouchers"))
        .add_header("x-api-key", &h.token)
        .await;
    assert_eq!(res.status_code(), 401);
    assert!(
        !res.text().contains(UPSTREAM_KEY),
        "an upstream body must not be relayed verbatim"
    );
}

#[tokio::test]
async fn info_tells_a_client_exactly_what_it_may_do() {
    let h = harness(|t| {
        t.sites = vec!["guest-site".into()];
        t.scopes = vec![Scope::VouchersRead, Scope::VouchersCreate];
        t.max_vouchers_per_request = Some(5);
    })
    .await;

    let res = h
        .server
        .get("/proxy/info")
        .add_header("x-api-key", &h.token)
        .await;
    res.assert_status_ok();
    let body: Value = res.json();
    assert_eq!(body["token"], "test-client");
    assert_eq!(body["sites"][0], "guest-site");
    assert_eq!(body["limits"]["maxVouchersPerRequest"], 5);
    let scopes = body["scopes"].as_array().unwrap();
    assert!(scopes.iter().any(|s| s == "vouchers:read"));
    assert!(!scopes.iter().any(|s| s == "vouchers:revoke"));
}

#[tokio::test]
async fn app_verification_and_voucher_reads_reject_controller_login_pages() {
    let h = default_harness().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<html>sign in here</html>"))
        .expect(2)
        .mount(&h.upstream)
        .await;

    for path in ["sites", "sites/default/hotspot/vouchers"] {
        let response = h
            .server
            .get(&format!("{API}/{path}"))
            .add_header("x-api-key", &h.token)
            .await;
        assert_eq!(response.status_code(), 502);
        assert!(!response.text().contains("sign in here"));
    }
}

#[tokio::test]
async fn scoped_site_lists_handle_bare_arrays_and_legacy_ids_like_the_app() {
    let h = harness(|t| t.sites = vec!["guest".into(), "17".into()]).await;
    let rows = json!([{"_id":"guest","desc":"Guest"},{"id":"main"},{"id":17},{"name":"missing"}]);
    for body in [
        rows.clone(),
        json!({"sites":rows}),
        json!({"sites":rows, "alerts":[]}),
        json!({"data":rows,"totalCount":4}),
    ] {
        let _fixture = Mock::given(method("GET"))
            .and(path(format!("{API}/sites")))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .expect(1)
            .mount_as_scoped(&h.upstream)
            .await;
        let res = h
            .server
            .get(&format!("{API}/sites"))
            .add_header("x-api-key", &h.token)
            .await;
        res.assert_status_ok();
        assert_eq!(
            res.json::<Value>(),
            json!({"data":[{"_id":"guest","desc":"Guest"},{"id":17}]})
        );
    }
}

#[tokio::test]
async fn a_site_response_in_an_unexpected_shape_is_passed_through_untouched() {
    // Site filtering must not silently swallow a response it cannot interpret:
    // returning an empty list would look like "you have no sites" and send the
    // operator hunting in the wrong place.
    let h = harness(|t| t.sites = vec!["guest-site".into()]).await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/sites")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"meta": {"rc": "ok"}})))
        .mount(&h.upstream)
        .await;

    let res = h
        .server
        .get(&format!("{API}/sites"))
        .add_header("x-api-key", &h.token)
        .await;
    res.assert_status_ok();
    assert_eq!(res.json::<Value>()["meta"]["rc"], "ok");
}

#[tokio::test]
async fn a_wildcard_token_sees_the_site_list_unfiltered() {
    let h = default_harness().await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/sites")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": [
            {"id": "a", "name": "A"}, {"id": "b", "name": "B"}
        ]})))
        .mount(&h.upstream)
        .await;

    let res = h
        .server
        .get(&format!("{API}/sites"))
        .add_header("x-api-key", &h.token)
        .await;
    assert_eq!(res.json::<Value>()["data"].as_array().unwrap().len(), 2);
}

// --- voucher paging --------------------------------------------------------

#[tokio::test]
async fn voucher_pages_follow_the_apps_offset_and_preserve_the_controller_envelope() {
    let h = default_harness().await;
    let route = format!("{API}/sites/default/hotspot/vouchers");
    let all: Vec<_> = (0..2001)
        .map(|id| json!({"id": format!("v{id}")}))
        .collect();
    let mut received = Vec::new();
    for (query, limit, offset) in [
        ("", 1000, 0),
        ("?limit=1000&offset=1000", 1000, 1000),
        ("?offset=2000", 1000, 2000),
        ("?offset=2001", 1000, 2001),
        ("?limit=2&offset=1&unused=ignored", 2, 1),
        ("?limit=1", 1, 0),
    ] {
        let rows = &all[offset..all.len().min(offset + limit)];
        let body = json!({
            "data": rows, "count": rows.len(),
            "offset": offset, "limit": limit, "totalCount": all.len(),
        });
        Mock::given(method("GET"))
            .and(path(&route))
            .and(wiremock::matchers::query_param("limit", limit.to_string()))
            .and(wiremock::matchers::query_param(
                "offset",
                offset.to_string(),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(&body))
            .expect(1)
            .mount(&h.upstream)
            .await;
        let res = h
            .server
            .get(&format!("{route}{query}"))
            .add_header("x-api-key", &h.token)
            .await;
        res.assert_status_ok();
        let page = res.json::<Value>();
        assert_eq!(page, body);
        if limit == 1000 {
            received.extend_from_slice(page["data"].as_array().unwrap());
        }
    }
    assert_eq!(received, all);
    for call in h.upstream.received_requests().await.unwrap() {
        assert_eq!(call.url.query_pairs().count(), 2);
    }
}

#[tokio::test]
async fn invalid_voucher_pages_are_reported_locally_after_site_checks() {
    let h = harness(|t| t.sites = vec!["default".into()]).await;
    for query in [
        "limit=0",
        "limit=1001",
        "offset=-1",
        "offset=text",
        "limit=1&limit=2",
        "offset=2147483648",
    ] {
        let res = h
            .server
            .get(&format!("{API}/sites/default/hotspot/vouchers?{query}"))
            .add_header("x-api-key", &h.token)
            .await;
        assert_eq!(res.status_code(), 400, "{query}");
        assert!(res.json::<Value>()["message"].is_string());
    }
    let res = h
        .server
        .get(&format!("{API}/sites/other/hotspot/vouchers?offset=bad"))
        .add_header("x-api-key", &h.token)
        .await;
    assert_eq!(res.status_code(), 403);
    assert!(h.upstream.received_requests().await.unwrap().is_empty());
}

// --- the pre-authentication budget -----------------------------------------

/// Builds the proxy behind a real socket, so `ConnectInfo` — and with it the
/// pre-authentication rate limit — is genuinely in play. The mocked transport
/// carries no peer address, which is exactly the wiring these tests exist to
/// prove.
async fn ip_limited_harness(per_ip: u32) -> TestServer {
    let upstream = MockServer::start().await;
    let (_token, hash) = auth::generate_token().unwrap();

    let cfg = Config {
        server: ServerConfig::default(),
        controller: Some(ControllerConfig {
            name: None,
            host: upstream.uri(),
            api_key: Secret::new(UPSTREAM_KEY),
            api_key_env: None,
            tls: TlsConfig::default(),
        }),
        controllers: Vec::new(),
        limits: Limits {
            max_vouchers_per_request: 10,
            max_validity_minutes: 1440,
            rate_limit_per_minute: 0,
            rate_limit_per_ip_per_minute: per_ip,
            max_vouchers_per_day: 0,
            quota_sqlite: None,
        },
        attribution: Default::default(),
        audit: Default::default(),
        journal: Default::default(),
        client_profiles: Vec::new(),
        tokens: vec![TokenConfig {
            name: "test-client".into(),
            hash,
            sites: vec!["*".into()],
            scopes: vec![Scope::SitesRead],
            max_vouchers_per_request: None,
            max_validity_minutes: None,
            rate_limit_per_minute: Some(0),
            max_vouchers_per_day: None,
            controller: None,
            client_profile: None,
            revoke_own_only: false,
            expires_at: None,
        }],
    };

    let state = AppState::new(&cfg).unwrap();
    let app = routes::router(state, cfg.server.max_body_bytes);
    TestServer::builder()
        .http_transport()
        .build(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
}

#[tokio::test]
async fn a_flood_of_wrong_tokens_is_cut_off_before_it_can_spend_argon2_time() {
    let server = ip_limited_harness(3).await;

    // Verifying a wrong token costs a full Argon2 hash against every configured
    // hash and is deliberately never cached, so this is the expensive path.
    for i in 0..3 {
        server
            .get("/proxy/info")
            .add_header("authorization", "Bearer uvp_wrong")
            .await
            .assert_status(axum::http::StatusCode::UNAUTHORIZED);
        assert!(i < 3);
    }

    // The fourth never reaches the verifier at all.
    server
        .get("/proxy/info")
        .add_header("authorization", "Bearer uvp_wrong")
        .await
        .assert_status(axum::http::StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn the_liveness_probe_survives_that_flood() {
    let server = ip_limited_harness(2).await;
    for _ in 0..5 {
        server
            .get("/proxy/info")
            .add_header("authorization", "Bearer uvp_wrong")
            .await;
    }
    // `/healthz` takes no `Caller`, so an orchestrator does not get taken down
    // with the proxy when someone floods it.
    server.get("/healthz").await.assert_status_ok();
}

#[tokio::test]
async fn a_budget_of_zero_means_the_limit_is_off() {
    let server = ip_limited_harness(0).await;
    for _ in 0..8 {
        server
            .get("/proxy/info")
            .add_header("authorization", "Bearer uvp_wrong")
            .await
            .assert_status(axum::http::StatusCode::UNAUTHORIZED);
    }
}

// --- tokens that lapse ------------------------------------------------------

#[tokio::test]
async fn a_token_that_has_lapsed_is_refused() {
    let h = harness(|t| {
        t.expires_at = Some(time::OffsetDateTime::now_utc() - time::Duration::hours(1));
    })
    .await;

    let res = h
        .server
        .get("/proxy/info")
        .add_header("authorization", format!("Bearer {}", h.token))
        .await;
    res.assert_status(axum::http::StatusCode::UNAUTHORIZED);
    // The deadline is told to the caller so a device can say why it stopped
    // working, but nothing else about the configuration leaks.
    let body: Value = res.json();
    assert!(
        body["message"].as_str().unwrap().contains("expired"),
        "{body}"
    );
    assert!(!res.text().contains(&h.token));
}

#[tokio::test]
async fn a_token_with_a_deadline_still_ahead_works_normally() {
    let h = harness(|t| {
        t.expires_at = Some(time::OffsetDateTime::now_utc() + time::Duration::days(30));
    })
    .await;

    h.server
        .get("/proxy/info")
        .add_header("authorization", format!("Bearer {}", h.token))
        .await
        .assert_status_ok();
}

// --- reload -----------------------------------------------------------------

/// Writes a config file that loads cleanly, with `count` tokens.
fn config_file(dir: &std::path::Path, count: usize) -> std::path::PathBuf {
    const HASH: &str =
        "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHR2YWx1ZQ$aGFzaHZhbHVlaGVyZWFiY2RlZmdoaWprbG1ub3A";
    let mut s = String::from(
        r#"
[controller]
host = "192.168.1.1"
api_key = "k"
"#,
    );
    for i in 0..count {
        s.push_str(&format!(
            "\n[[tokens]]\nname = \"t{i}\"\nhash = \"{HASH}\"\n"
        ));
    }
    let path = dir.join("config.toml");
    std::fs::write(&path, s).unwrap();
    path
}

#[test]
fn a_reload_picks_up_the_new_config() {
    let dir = tempfile::tempdir().unwrap();
    let path = config_file(dir.path(), 1);

    let cfg = unifi_voucher_proxy::config::Config::load(Some(&path)).unwrap();
    let state = AppState::with_path(&cfg, Some(path.clone())).unwrap();
    assert_eq!(state.live().token_count, 1);

    config_file(dir.path(), 3);
    assert_eq!(state.reload().unwrap(), 3);
    assert_eq!(state.live().token_count, 3);
}

#[test]
fn a_broken_config_is_rejected_and_the_running_one_keeps_serving() {
    let dir = tempfile::tempdir().unwrap();
    let path = config_file(dir.path(), 2);

    let cfg = unifi_voucher_proxy::config::Config::load(Some(&path)).unwrap();
    let state = AppState::with_path(&cfg, Some(path.clone())).unwrap();
    assert_eq!(state.live().token_count, 2);

    // A typo in a token entry must not be able to take a working proxy down.
    std::fs::write(&path, "this is not toml at all [[[").unwrap();
    let err = state.reload().unwrap_err();
    assert!(
        format!("{err:#}").contains("keeping the previous config"),
        "{err:#}"
    );
    assert_eq!(
        state.live().token_count,
        2,
        "the old configuration must still be serving"
    );
}

#[test]
fn there_is_nothing_to_reload_when_the_config_came_from_the_environment() {
    let dir = tempfile::tempdir().unwrap();
    let path = config_file(dir.path(), 1);
    let cfg = unifi_voucher_proxy::config::Config::load(Some(&path)).unwrap();

    // Built without a path, so a SIGHUP has no file to re-read.
    let state = AppState::new(&cfg).unwrap();
    let err = state.reload().unwrap_err();
    assert!(
        format!("{err:#}").contains("no config file to reload"),
        "{err:#}"
    );
}

// --- what the quota actually bounds -----------------------------------------

#[tokio::test]
async fn a_rejected_body_still_costs_the_caller_its_quota() {
    // One request per minute, so the first call is the only one that can pass.
    let h = harness(|t| t.rate_limit_per_minute = Some(1)).await;

    // Spend it on something the proxy refuses: an unknown property. This never
    // reaches the controller, but it did make the proxy parse and police
    // caller-supplied data, and that is work worth bounding.
    let res = h
        .server
        .post(&format!("{API}/sites/default/hotspot/vouchers"))
        .add_header("authorization", format!("Bearer {}", h.token))
        .json(&json!({"name": "Guest", "timeLimitMinutes": 60, "somethingElse": "nope"}))
        .await;
    res.assert_status(axum::http::StatusCode::BAD_REQUEST);

    // A well-formed request now finds the budget gone. Before the quota was
    // charged ahead of parsing, a client could send rejects all day for free.
    let res = h
        .server
        .post(&format!("{API}/sites/default/hotspot/vouchers"))
        .add_header("authorization", format!("Bearer {}", h.token))
        .json(&json!({"name": "Guest", "count": 1, "timeLimitMinutes": 60}))
        .await;
    res.assert_status(axum::http::StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_scope_refusal_is_free_because_the_caller_cannot_make_it_expensive() {
    let h = harness(|t| {
        t.rate_limit_per_minute = Some(1);
        t.scopes = vec![Scope::SitesRead];
    })
    .await;

    // No create scope: a constant-time lookup, refused without touching the
    // body. Charging for it would punish a client for a misconfiguration it
    // cannot see.
    for _ in 0..3 {
        h.server
            .post(&format!("{API}/sites/default/hotspot/vouchers"))
            .add_header("authorization", format!("Bearer {}", h.token))
            .json(&json!({"name": "Guest", "count": 1, "timeLimitMinutes": 60}))
            .await
            .assert_status(axum::http::StatusCode::FORBIDDEN);
    }

    // The budget is untouched, so a call it *is* allowed to make still works.
    h.server
        .get("/proxy/info")
        .add_header("authorization", format!("Bearer {}", h.token))
        .await
        .assert_status_ok();
}

// --- metrics cardinality ----------------------------------------------------

#[tokio::test]
async fn caller_chosen_path_segments_cannot_grow_the_metrics_map() {
    let h = default_harness().await;

    // Unauthenticated, and each request names a different site. Before the
    // label was switched to the matched route, every one of these added a
    // permanent entry to the metrics map — an unauthenticated memory leak.
    for i in 0..50 {
        h.server
            .get(&format!("{API}/sites/site-{i}/hotspot/vouchers"))
            .await
            .assert_status(axum::http::StatusCode::UNAUTHORIZED);
    }

    let rendered = h.state.metrics.render("test", 1);
    let lines = rendered
        .lines()
        .filter(|l| l.starts_with("uvp_requests_total{"))
        .count();
    assert_eq!(
        lines, 1,
        "50 distinct site ids must collapse onto one route label, got:\n{rendered}"
    );
    assert!(
        rendered.contains("action=\"/proxy/network/integration/v1/sites/{site}/hotspot/vouchers\""),
        "{rendered}"
    );
    // The concrete ids must not appear at all.
    assert!(!rendered.contains("site-7"), "{rendered}");
}

// --- the metrics listener ---------------------------------------------------

#[tokio::test]
async fn the_metrics_endpoint_reports_what_the_proxy_recorded() {
    let h = default_harness().await;
    let metrics = TestServer::new(routes::metrics_router(h.state.clone()));

    h.server
        .get("/proxy/info")
        .add_header("authorization", format!("Bearer {}", h.token))
        .await
        .assert_status_ok();

    let res = metrics.get("/metrics").await;
    res.assert_status_ok();
    let body = res.text();
    assert!(body.contains("uvp_build_info"), "{body}");
    assert!(body.contains("uvp_tokens_configured 1"), "{body}");
    assert_eq!(
        res.header("content-type"),
        "text/plain; version=0.0.4; charset=utf-8"
    );
}

#[tokio::test]
async fn the_metrics_listener_serves_nothing_but_metrics() {
    let h = default_harness().await;
    let metrics = TestServer::new(routes::metrics_router(h.state.clone()));

    // It is a second socket on purpose; it must not become a second way into
    // the proxy. Nothing from the main router is reachable here.
    for path in ["/healthz", "/proxy/info", "/graphql", API] {
        metrics
            .get(path)
            .await
            .assert_status(axum::http::StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn metrics_never_carry_a_token_value_only_its_name() {
    let h = default_harness().await;
    let metrics = TestServer::new(routes::metrics_router(h.state.clone()));

    h.server
        .get("/proxy/info")
        .add_header("authorization", format!("Bearer {}", h.token))
        .await;
    // A wrong token must not end up as a label either.
    h.server
        .get("/proxy/info")
        .add_header("authorization", "Bearer uvp_definitely_wrong")
        .await;

    let body = metrics.get("/metrics").await.text();
    assert!(
        body.contains("test-client"),
        "the name is the label: {body}"
    );
    assert!(!body.contains(&h.token), "the secret is not: {body}");
    assert!(!body.contains("uvp_definitely_wrong"), "{body}");
}

#[tokio::test]
async fn every_metric_the_module_exposes_is_actually_fed() {
    let h = default_harness().await;
    let metrics = TestServer::new(routes::metrics_router(h.state.clone()));

    Mock::given(method("POST"))
        .and(path(format!("{API}/sites/default/hotspot/vouchers")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": []})))
        .mount(&h.upstream)
        .await;

    h.server
        .post(&format!("{API}/sites/default/hotspot/vouchers"))
        .add_header("authorization", format!("Bearer {}", h.token))
        .json(&json!({"name": "Guest", "count": 3, "timeLimitMinutes": 60}))
        .await
        .assert_status_ok();

    let body = metrics.get("/metrics").await.text();

    // Three of these used to render as permanent zeroes because nothing called
    // their recorder — an endpoint reporting that would be worse than none.
    assert!(
        body.contains(
            r#"uvp_requests_total{token="test-client",action="vouchers:create",outcome="ok"} 1"#
        ),
        "{body}"
    );
    assert!(
        body.contains(r#"uvp_vouchers_created_total{token="test-client"} 3"#),
        "vouchers created must count the vouchers, not the requests: {body}"
    );
    assert!(body.contains("uvp_upstream_calls_total 1"), "{body}");
    assert!(!body.contains("uvp_upstream_calls_total 0"), "{body}");
}

#[tokio::test]
async fn a_refused_request_counts_as_refused_not_as_a_voucher() {
    let h = harness(|t| t.max_vouchers_per_request = Some(1)).await;
    let metrics = TestServer::new(routes::metrics_router(h.state.clone()));

    h.server
        .post(&format!("{API}/sites/default/hotspot/vouchers"))
        .add_header("authorization", format!("Bearer {}", h.token))
        .json(&json!({"name": "Guest", "count": 50, "timeLimitMinutes": 60}))
        .await
        .assert_status(axum::http::StatusCode::FORBIDDEN);

    let body = metrics.get("/metrics").await.text();
    assert!(body.contains(r#"outcome="forbidden"#), "{body}");
    // The ceiling stopped it before the controller, so nothing was issued.
    assert!(!body.contains("uvp_vouchers_created_total{"), "{body}");
}

#[tokio::test]
async fn a_policy_refusal_leaves_an_audit_record() {
    let h = harness(|t| t.scopes = vec![Scope::SitesRead]).await;
    let metrics = TestServer::new(routes::metrics_router(h.state.clone()));

    h.server
        .post(&format!("{API}/sites/default/hotspot/vouchers"))
        .add_header("authorization", format!("Bearer {}", h.token))
        .json(&json!({"name": "Guest", "count": 1, "timeLimitMinutes": 60}))
        .await
        .assert_status(axum::http::StatusCode::FORBIDDEN);

    // "What did that app actually do to my controller" has to include the
    // things it was stopped from doing.
    let body = metrics.get("/metrics").await.text();
    assert!(
        body.contains(r#"action="vouchers:create",outcome="forbidden""#),
        "{body}"
    );
}

// --- more than one controller ------------------------------------------------

/// Two consoles, two tokens, one proxy: each token's traffic must reach its own
/// controller and carry that controller's key — never the other one's.
#[tokio::test]
async fn a_token_talks_only_to_the_controller_it_names() {
    let hq = MockServer::start().await;
    let branch = MockServer::start().await;
    let (hq_token, hq_hash) = auth::generate_token().unwrap();
    let (branch_token, branch_hash) = auth::generate_token().unwrap();

    let base_token = |name: &str, hash: String, controller: &str| TokenConfig {
        name: name.into(),
        hash,
        sites: vec!["*".into()],
        scopes: vec![Scope::SitesRead],
        max_vouchers_per_request: None,
        max_validity_minutes: None,
        rate_limit_per_minute: Some(0),
        max_vouchers_per_day: None,
        controller: Some(controller.into()),
        client_profile: None,
        revoke_own_only: false,
        expires_at: None,
    };
    let controller = |name: &str, host: String, key: &str| ControllerConfig {
        name: Some(name.into()),
        host,
        api_key: Secret::new(key),
        api_key_env: None,
        tls: TlsConfig::default(),
    };

    let cfg = Config {
        server: ServerConfig::default(),
        controller: None,
        controllers: vec![
            controller("hq", hq.uri(), "hq-key"),
            controller("branch", branch.uri(), "branch-key"),
        ],
        limits: Limits {
            rate_limit_per_minute: 0,
            rate_limit_per_ip_per_minute: 0,
            ..Limits::default()
        },
        attribution: Default::default(),
        audit: Default::default(),
        journal: Default::default(),
        client_profiles: Vec::new(),
        tokens: vec![
            base_token("hq-ipad", hq_hash, "hq"),
            base_token("branch-ipad", branch_hash, "branch"),
        ],
    };
    let state = AppState::new(&cfg).unwrap();
    let server = TestServer::new(routes::router(state, cfg.server.max_body_bytes));

    Mock::given(method("GET"))
        .and(path(format!("{API}/sites")))
        .and(header("x-api-key", "hq-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"id": "hq-site", "name": "HQ"}]
        })))
        .mount(&hq)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/sites")))
        .and(header("x-api-key", "branch-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"id": "branch-site", "name": "Branch"}]
        })))
        .mount(&branch)
        .await;

    let res = server
        .get(&format!("{API}/sites"))
        .add_header("x-api-key", &branch_token)
        .await;
    res.assert_status_ok();
    assert_eq!(res.json::<Value>()["data"][0]["id"], "branch-site");
    assert!(
        hq.received_requests().await.unwrap().is_empty(),
        "the branch token must not generate traffic to the HQ console"
    );

    let res = server
        .get(&format!("{API}/sites"))
        .add_header("x-api-key", &hq_token)
        .await;
    res.assert_status_ok();
    assert_eq!(res.json::<Value>()["data"][0]["id"], "hq-site");

    // /proxy/info tells each client which console it is wired to.
    let res = server
        .get("/proxy/info")
        .add_header("x-api-key", &hq_token)
        .await;
    assert_eq!(res.json::<Value>()["controller"], "hq");
}

// --- the daily voucher budget ------------------------------------------------

#[tokio::test]
async fn the_daily_quota_stops_creation_where_the_rate_limit_would_not() {
    let h = harness(|t| t.max_vouchers_per_day = Some(3)).await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/sites/default/hotspot/vouchers")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"vouchers": [{"id": "v1"}]})))
        .mount(&h.upstream)
        .await;

    let create = |count: u32| {
        h.server
            .post(&format!("{API}/sites/default/hotspot/vouchers"))
            .add_header("x-api-key", &h.token)
            .json(&json!({"name": "Guest", "count": count, "timeLimitMinutes": 60}))
    };

    create(2).await.assert_status_ok();

    // 2 + 2 would cross 3: refused wholesale, and the refusal is a 429 that
    // says when the budget returns — at most the rest of the UTC day.
    let blocked = create(2).await;
    assert_eq!(blocked.status_code(), 429);
    assert!(
        blocked.text().contains("daily voucher quota"),
        "{}",
        blocked.text()
    );
    let retry_after: u64 = blocked
        .header("retry-after")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=86_400).contains(&retry_after), "{retry_after}");

    // The refused request consumed nothing: one voucher still fits.
    create(1).await.assert_status_ok();
    assert_eq!(create(1).await.status_code(), 429);

    // Exactly the granted vouchers reached the controller — 2, then 1.
    assert_eq!(h.upstream.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn a_create_the_controller_fails_does_not_eat_the_daily_budget() {
    let h = harness(|t| t.max_vouchers_per_day = Some(2)).await;
    // First call fails upstream, later ones succeed.
    Mock::given(method("POST"))
        .and(path(format!("{API}/sites/default/hotspot/vouchers")))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .mount(&h.upstream)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/sites/default/hotspot/vouchers")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"vouchers": [{"id": "v1"}]})))
        .mount(&h.upstream)
        .await;

    let create = || {
        h.server
            .post(&format!("{API}/sites/default/hotspot/vouchers"))
            .add_header("x-api-key", &h.token)
            .json(&json!({"name": "Guest", "count": 2, "timeLimitMinutes": 60}))
    };

    // The console answers 503: nothing was issued, so the charge is refunded…
    assert_eq!(create().await.status_code(), 503);
    // …and the full budget is still there for the retry.
    create().await.assert_status_ok();
}

#[tokio::test]
async fn info_reports_the_daily_budget_and_what_is_left_of_it() {
    let h = harness(|t| t.max_vouchers_per_day = Some(5)).await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/sites/default/hotspot/vouchers")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"vouchers": [{"id": "v1"}]})))
        .mount(&h.upstream)
        .await;

    h.server
        .post(&format!("{API}/sites/default/hotspot/vouchers"))
        .add_header("x-api-key", &h.token)
        .json(&json!({"name": "Guest", "count": 2, "timeLimitMinutes": 60}))
        .await
        .assert_status_ok();

    let info: Value = h
        .server
        .get("/proxy/info")
        .add_header("x-api-key", &h.token)
        .await
        .json();
    assert_eq!(info["limits"]["maxVouchersPerDay"], 5);
    assert_eq!(info["limits"]["vouchersRemainingToday"], 3);

    // A token without a ceiling reports null for both, so a UI can hide the meter.
    let unlimited = default_harness().await;
    let info: Value = unlimited
        .server
        .get("/proxy/info")
        .add_header("x-api-key", &unlimited.token)
        .await
        .json();
    assert!(info["limits"]["maxVouchersPerDay"].is_null());
    assert!(info["limits"]["vouchersRemainingToday"].is_null());
}

// --- attribution -------------------------------------------------------------

#[tokio::test]
async fn created_vouchers_carry_the_creating_tokens_stamp() {
    let h = harness_with(|_| {}, |cfg| cfg.attribution.stamp_token_name = true).await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/sites/default/hotspot/vouchers")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"vouchers": [{"id": "v1"}]})))
        .expect(1)
        .mount(&h.upstream)
        .await;

    h.server
        .post(&format!("{API}/sites/default/hotspot/vouchers"))
        .add_header("x-api-key", &h.token)
        .json(&json!({"name": "Guest WiFi", "count": 1, "timeLimitMinutes": 60}))
        .await
        .assert_status_ok();

    let sent: Value =
        serde_json::from_slice(&h.upstream.received_requests().await.unwrap()[0].body).unwrap();
    assert_eq!(
        sent["name"], "[test-client] Guest WiFi",
        "the console's own voucher list should answer \"who issued this\""
    );
}

#[tokio::test]
async fn a_revoke_own_only_token_can_delete_its_own_vouchers() {
    let h = harness_with(
        |t| t.revoke_own_only = true,
        |cfg| cfg.attribution.stamp_token_name = true,
    )
    .await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/sites/default/hotspot/vouchers/v1")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "v1", "code": "123", "name": "[test-client] Guest"
        })))
        .expect(1)
        .mount(&h.upstream)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("{API}/sites/default/hotspot/vouchers/v1")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&h.upstream)
        .await;

    h.server
        .delete(&format!("{API}/sites/default/hotspot/vouchers/v1"))
        .add_header("x-api-key", &h.token)
        .await
        .assert_status_ok();
}

#[tokio::test]
async fn a_revoke_own_only_token_cannot_delete_what_others_created() {
    let h = harness_with(
        |t| t.revoke_own_only = true,
        |cfg| cfg.attribution.stamp_token_name = true,
    )
    .await;

    // A voucher stamped by a different token, and one the console admin made
    // by hand (no stamp at all): both are off limits.
    for (id, body) in [
        ("v1", json!({"id": "v1", "name": "[lobby-display] Guest"})),
        ("v2", json!({"id": "v2", "name": "Admin voucher"})),
        ("v3", json!({"id": "v3"})),
        // A near-miss prefix: `test-client-2`'s stamp must not satisfy
        // `test-client`'s check just because it starts the same way.
        ("v4", json!({"id": "v4", "name": "[test-client-2] Guest"})),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("{API}/sites/default/hotspot/vouchers/{id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&h.upstream)
            .await;

        let res = h
            .server
            .delete(&format!("{API}/sites/default/hotspot/vouchers/{id}"))
            .add_header("x-api-key", &h.token)
            .await;
        assert_eq!(res.status_code(), 403, "{id} should have been refused");
        assert!(res.text().contains("only revoke vouchers it created"));
    }

    // Not a single DELETE went upstream.
    assert!(h
        .upstream
        .received_requests()
        .await
        .unwrap()
        .iter()
        .all(|r| r.method != wiremock::http::Method::DELETE));
}

#[tokio::test]
async fn revoke_own_only_passes_upstream_errors_through_unchanged() {
    let h = harness_with(
        |t| t.revoke_own_only = true,
        |cfg| cfg.attribution.stamp_token_name = true,
    )
    .await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/sites/default/hotspot/vouchers/gone")))
        .respond_with(
            ResponseTemplate::new(404).set_body_json(json!({"message": "Voucher not found"})),
        )
        .mount(&h.upstream)
        .await;

    let res = h
        .server
        .delete(&format!("{API}/sites/default/hotspot/vouchers/gone"))
        .add_header("x-api-key", &h.token)
        .await;
    assert_eq!(res.status_code(), 404);
}

#[tokio::test]
async fn without_the_flag_a_revoke_deletes_without_reading_first() {
    // The ownership read is an opt-in cost, not a new default round trip.
    let h = default_harness().await;
    Mock::given(method("DELETE"))
        .and(path(format!("{API}/sites/default/hotspot/vouchers/v1")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&h.upstream)
        .await;

    h.server
        .delete(&format!("{API}/sites/default/hotspot/vouchers/v1"))
        .add_header("x-api-key", &h.token)
        .await
        .assert_status_ok();
    assert_eq!(h.upstream.received_requests().await.unwrap().len(), 1);
}

// --- idempotent creation -----------------------------------------------------

#[tokio::test]
async fn a_retried_create_with_an_idempotency_key_is_not_executed_twice() {
    let h = harness(|t| t.max_vouchers_per_day = Some(2)).await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/sites/default/hotspot/vouchers")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "vouchers": [{"id": "v1", "code": "1234567890"}]
        })))
        .expect(1)
        .mount(&h.upstream)
        .await;

    let send = || {
        h.server
            .post(&format!("{API}/sites/default/hotspot/vouchers"))
            .add_header("x-api-key", &h.token)
            .add_header("idempotency-key", "checkout-7f3a")
            .json(&json!({"name": "Guest", "count": 2, "timeLimitMinutes": 60}))
    };

    let first = send().await;
    first.assert_status_ok();
    assert!(first.maybe_header("idempotent-replay").is_none());

    // The retry gets the same body back, marked as a replay, and the mock's
    // expect(1) proves the console saw exactly one POST.
    let second = send().await;
    second.assert_status_ok();
    assert_eq!(second.header("idempotent-replay"), "true");
    assert_eq!(first.json::<Value>(), second.json::<Value>());

    // The replay minted nothing, so the daily budget still shows the first
    // request only: 2 of 2 spent — the next fresh create is refused, but not
    // because the replay double-charged.
    let info: Value = h
        .server
        .get("/proxy/info")
        .add_header("x-api-key", &h.token)
        .await
        .json();
    assert_eq!(info["limits"]["vouchersRemainingToday"], 0);
}

#[tokio::test]
async fn the_same_key_with_a_different_body_is_a_422() {
    let h = default_harness().await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/sites/default/hotspot/vouchers")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"vouchers": [{"id": "v1"}]})))
        .expect(1)
        .mount(&h.upstream)
        .await;

    h.server
        .post(&format!("{API}/sites/default/hotspot/vouchers"))
        .add_header("x-api-key", &h.token)
        .add_header("idempotency-key", "key-1")
        .json(&json!({"name": "Guest", "count": 1, "timeLimitMinutes": 60}))
        .await
        .assert_status_ok();

    let res = h
        .server
        .post(&format!("{API}/sites/default/hotspot/vouchers"))
        .add_header("x-api-key", &h.token)
        .add_header("idempotency-key", "key-1")
        .json(&json!({"name": "Guest", "count": 5, "timeLimitMinutes": 60}))
        .await;
    assert_eq!(res.status_code(), 422);
    assert!(
        res.text().contains("different request body"),
        "{}",
        res.text()
    );
}

#[tokio::test]
async fn a_failed_create_is_not_stored_so_the_retry_really_retries() {
    let h = default_harness().await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/sites/default/hotspot/vouchers")))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .mount(&h.upstream)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/sites/default/hotspot/vouchers")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"vouchers": [{"id": "v1"}]})))
        .expect(1)
        .mount(&h.upstream)
        .await;

    let send = || {
        h.server
            .post(&format!("{API}/sites/default/hotspot/vouchers"))
            .add_header("x-api-key", &h.token)
            .add_header("idempotency-key", "retry-after-503")
            .json(&json!({"name": "Guest", "count": 1, "timeLimitMinutes": 60}))
    };
    assert_eq!(send().await.status_code(), 503);
    // The second attempt reaches the console instead of replaying the failure.
    let second = send().await;
    second.assert_status_ok();
    assert!(second.maybe_header("idempotent-replay").is_none());
}

#[tokio::test]
async fn malformed_idempotency_keys_are_refused_before_anything_happens() {
    let h = default_harness().await;
    for bad in ["with space", &"x".repeat(256)] {
        let res = h
            .server
            .post(&format!("{API}/sites/default/hotspot/vouchers"))
            .add_header("x-api-key", &h.token)
            .add_header("idempotency-key", bad)
            .json(&json!({"name": "Guest", "count": 1, "timeLimitMinutes": 60}))
            .await;
        assert_eq!(res.status_code(), 400, "{bad:.20} should have been refused");
    }
    assert!(h.upstream.received_requests().await.unwrap().is_empty());
}

// --- readiness ---------------------------------------------------------------

#[tokio::test]
async fn readyz_rechecks_after_a_configuration_change_and_rejects_an_html_login_page() {
    let mut config = None;
    let h = harness_with(|_| {}, |cfg| config = Some(cfg.clone())).await;
    let mut cfg = config.unwrap();
    Mock::given(method("GET"))
        .and(path(format!("{API}/sites")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": []})))
        .expect(2)
        .mount(&h.upstream)
        .await;
    let other = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/sites")))
        .respond_with(ResponseTemplate::new(200).set_body_string("<html>login</html>"))
        .expect(1)
        .mount(&other)
        .await;
    h.server.get("/readyz").await.assert_status_ok();
    cfg.controller.as_mut().unwrap().host = other.uri();
    h.state.replace(&cfg).unwrap();
    for _ in 0..2 {
        let status = h.server.get("/readyz").await;
        assert_eq!(status.status_code(), 503);
        assert_eq!(status.json::<Value>(), json!({"status":"not_ready"}));
    }
    h.server.get("/healthz").await.assert_status_ok();
    cfg.controller.as_mut().unwrap().host = h.upstream.uri();
    h.state.replace(&cfg).unwrap();
    h.server.get("/readyz").await.assert_status_ok();
}

#[tokio::test]
async fn readyz_reports_ready_without_leaking_and_503_when_the_console_is_gone() {
    let h = default_harness().await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/sites")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": []})))
        .mount(&h.upstream)
        .await;

    let res = h.server.get("/readyz").await;
    res.assert_status_ok();
    assert_eq!(res.json::<Value>()["status"], "ready");

    // A console that rejects the key is a proxy that cannot serve — but the
    // unauthenticated caller learns only the status, not the story.
    let broken = default_harness().await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/sites")))
        .respond_with(ResponseTemplate::new(401))
        .mount(&broken.upstream)
        .await;
    let res = broken.server.get("/readyz").await;
    assert_eq!(res.status_code(), 503);
    let text = res.text();
    assert_eq!(broken.server.get("/readyz").await.status_code(), 503);
    assert!(!text.contains("API key"), "{text}");
    assert!(!text.contains("rejected"), "{text}");
    assert!(!text.to_lowercase().contains("controller"), "{text}");
}

// --- CORS --------------------------------------------------------------------

#[tokio::test]
async fn without_cors_config_no_cors_headers_exist() {
    let h = default_harness().await;
    let res = h
        .server
        .get("/healthz")
        .add_header("origin", "https://vouchers.example")
        .await;
    res.assert_status_ok();
    assert!(res.maybe_header("access-control-allow-origin").is_none());
}

#[tokio::test]
async fn an_allowed_origin_gets_cors_headers_and_a_working_preflight() {
    let h = harness_with(
        |_| {},
        |cfg| cfg.server.cors_allowed_origins = vec!["https://vouchers.example".into()],
    )
    .await;

    // The preflight is answered before authentication — browsers send no
    // credentials with it — and allows the headers a client actually needs.
    let preflight = h
        .server
        .method(
            axum::http::Method::OPTIONS,
            &format!("{API}/sites/default/hotspot/vouchers"),
        )
        .add_header("origin", "https://vouchers.example")
        .add_header("access-control-request-method", "POST")
        .await;
    assert_eq!(preflight.status_code(), 204);
    assert_eq!(
        preflight.header("access-control-allow-origin"),
        "https://vouchers.example"
    );
    let allow_headers = preflight.header("access-control-allow-headers");
    let allow_headers = allow_headers.to_str().unwrap();
    for needed in [
        "x-api-key",
        "authorization",
        "idempotency-key",
        "x-journal-scope",
    ] {
        assert!(allow_headers.contains(needed), "{allow_headers}");
    }
    assert!(h.upstream.received_requests().await.unwrap().is_empty());

    // The actual response carries the origin echo and exposes the headers a
    // script needs to read.
    let res = h
        .server
        .get("/proxy/info")
        .add_header("x-api-key", &h.token)
        .add_header("origin", "https://vouchers.example")
        .await;
    res.assert_status_ok();
    assert_eq!(
        res.header("access-control-allow-origin"),
        "https://vouchers.example"
    );
    let exposed = res.header("access-control-expose-headers");
    assert!(exposed.to_str().unwrap().contains("retry-after"));
}

#[tokio::test]
async fn a_disallowed_origin_gets_no_allow_header_anywhere() {
    let h = harness_with(
        |_| {},
        |cfg| cfg.server.cors_allowed_origins = vec!["https://vouchers.example".into()],
    )
    .await;

    let preflight = h
        .server
        .method(
            axum::http::Method::OPTIONS,
            &format!("{API}/sites/default/hotspot/vouchers"),
        )
        .add_header("origin", "https://evil.example")
        .add_header("access-control-request-method", "POST")
        .await;
    // Absence of the header is how CORS says no; the status alone grants nothing.
    assert!(preflight
        .maybe_header("access-control-allow-origin")
        .is_none());

    let res = h
        .server
        .get("/healthz")
        .add_header("origin", "https://evil.example")
        .await;
    assert!(res.maybe_header("access-control-allow-origin").is_none());
}

#[tokio::test]
async fn the_wildcard_answers_any_origin_with_a_star() {
    let h = harness_with(
        |_| {},
        |cfg| cfg.server.cors_allowed_origins = vec!["*".into()],
    )
    .await;
    let res = h
        .server
        .get("/healthz")
        .add_header("origin", "https://anything.example")
        .await;
    assert_eq!(res.header("access-control-allow-origin"), "*");
}

// --- the OpenAPI document ----------------------------------------------------

#[tokio::test]
async fn the_openapi_document_is_served_to_authenticated_clients_only() {
    let h = default_harness().await;

    assert_eq!(h.server.get("/openapi.json").await.status_code(), 401);

    let res = h
        .server
        .get("/openapi.json")
        .add_header("x-api-key", &h.token)
        .await;
    res.assert_status_ok();
    let doc: Value = res.json();
    assert_eq!(doc["openapi"], "3.1.0");
    assert!(
        doc["paths"]["/proxy/network/integration/v1/sites/{siteId}/hotspot/vouchers"].is_object()
    );
    assert!(!res.text().contains(UPSTREAM_KEY));
}

// --- the audit file ----------------------------------------------------------

#[tokio::test]
async fn jsonl_and_sqlite_record_grants_refusals_and_anonymous_probes() {
    let dir = tempfile::tempdir().unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let database = dir.path().join("audit.sqlite3");
    let h = harness_with(
        |t| t.scopes = vec![Scope::SitesRead],
        |cfg| {
            cfg.audit.file = Some(audit_path.clone());
            cfg.audit.sqlite = Some(database.clone());
        },
    )
    .await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/sites")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": []})))
        .mount(&h.upstream)
        .await;

    // One allowed call, one scope refusal, one anonymous probe of a blocked path.
    h.server
        .get(&format!("{API}/sites"))
        .add_header("x-api-key", &h.token)
        .await
        .assert_status_ok();
    h.server
        .post(&format!("{API}/sites/default/hotspot/vouchers"))
        .add_header("x-api-key", &h.token)
        .json(&json!({"name": "G", "count": 1, "timeLimitMinutes": 60}))
        .await;
    h.server.get("/api/self").await;

    let content = std::fs::read_to_string(&audit_path).unwrap();
    let lines: Vec<Value> = content
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3, "{content}");
    assert_eq!(lines[0]["token"], "test-client");
    assert_eq!(lines[0]["action"], "sites:list");
    assert_eq!(lines[0]["outcome"], "ok");
    assert_eq!(lines[1]["outcome"], "forbidden");
    assert_eq!(lines[2]["token"], "-");
    assert_eq!(lines[2]["action"], "/api/self");
    // What must never be in it: the token value or the upstream key.
    assert!(!content.contains(&h.token));
    assert!(!content.contains(UPSTREAM_KEY));
    let connection = rusqlite::Connection::open(&database).unwrap();
    let mut statement = connection
        .prepare("SELECT token, action, outcome, status FROM audit_events ORDER BY id")
        .unwrap();
    let rows: Vec<(String, String, String, u16)> = statement
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(rows.len(), 3);
    for (row, line) in rows.iter().zip(&lines) {
        assert_eq!(row.0, line["token"].as_str().unwrap());
        assert_eq!(row.1, line["action"].as_str().unwrap());
        assert_eq!(row.2, line["outcome"].as_str().unwrap());
        assert_eq!(u64::from(row.3), line["status"].as_u64().unwrap());
    }
    let stored = format!("{rows:?}");
    assert!(!stored.contains(&h.token));
    assert!(!stored.contains(UPSTREAM_KEY));
}

#[tokio::test]
async fn sqlite_records_rest_mutations_and_graphql_documents_without_payloads_or_codes() {
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("audit.db");
    let h = harness_with(|_| {}, |cfg| cfg.audit.sqlite = Some(database.clone())).await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/sites/default/hotspot/vouchers")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"vouchers":[{"id":"v1","code":"SECRET-VOUCHER-CODE"}]})),
        )
        .expect(1)
        .mount(&h.upstream)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("{API}/sites/default/hotspot/vouchers/v1")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id":"v1"})))
        .expect(1)
        .mount(&h.upstream)
        .await;
    h.server
        .post(&format!("{API}/sites/default/hotspot/vouchers"))
        .add_header("x-api-key", &h.token)
        .json(&json!({"name":"PRIVATE-GUEST-NAME", "count":1, "timeLimitMinutes":60}))
        .await
        .assert_status_ok();
    h.server
        .delete(&format!("{API}/sites/default/hotspot/vouchers/v1"))
        .add_header("x-api-key", &h.token)
        .await
        .assert_status_ok();
    let rejected: Value = h.server.post("/graphql").add_header("x-api-key", &h.token)
        .json(&json!({"query":"mutation { createVouchers(siteId: \"default\", input: {name: \"PRIVATE-GUEST-NAME\", timeLimitMinutes: 9999999}) { id } }"})).await.json();
    assert!(rejected.get("errors").is_some());
    let connection = rusqlite::Connection::open(&database).unwrap();
    let rows: Vec<(String, String, Option<u32>, Option<String>)> = connection
        .prepare("SELECT action, outcome, count, target FROM audit_events ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].0, "vouchers:create");
    assert_eq!(rows[0].1, "ok");
    assert_eq!(rows[0].2, Some(1));
    assert_eq!(rows[1].0, "vouchers:revoke");
    assert_eq!(rows[1].3.as_deref(), Some("v1"));
    assert_eq!(rows[2].0, "graphql");
    assert_eq!(rows[2].1, "graphql_errors");
    assert_eq!(rows[2].2, None);
    let stored = format!("{rows:?}");
    for secret in [
        &h.token,
        UPSTREAM_KEY,
        "SECRET-VOUCHER-CODE",
        "PRIVATE-GUEST-NAME",
    ] {
        assert!(!stored.contains(secret));
    }
}

#[tokio::test]
async fn an_expired_token_with_an_unformattable_timestamp_is_still_refused() {
    let h = harness(|token| {
        token.expires_at = Some(
            (time::OffsetDateTime::now_utc() - time::Duration::days(1))
                .to_offset(time::UtcOffset::from_hms(0, 0, 1).unwrap()),
        );
    })
    .await;
    let response = h
        .server
        .get("/proxy/info")
        .add_header("x-api-key", &h.token)
        .await;
    assert_eq!(response.status_code(), 401);
    assert!(response.text().contains("an earlier date"));
    assert!(h.upstream.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn concurrent_retries_issue_once_and_cannot_replay_on_a_different_site() {
    let h = default_harness().await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/sites/one/hotspot/vouchers")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(100))
                .set_body_json(json!({"vouchers":[{"id":"only-once"}]})),
        )
        .expect(1)
        .mount(&h.upstream)
        .await;
    h.server
        .get("/proxy/info")
        .add_header("x-api-key", &h.token)
        .await
        .assert_status_ok();
    let send = |site: &str| {
        h.server
            .post(&format!("{API}/sites/{site}/hotspot/vouchers"))
            .add_header("x-api-key", &h.token)
            .add_header("idempotency-key", "same")
            .json(&json!({"name":"Test","count":1,"timeLimitMinutes":20}))
    };
    let (a, b) = tokio::join!(async { send("one").await }, async { send("one").await });
    a.assert_status_ok();
    b.assert_status_ok();
    assert_ne!(
        a.maybe_header("idempotent-replay"),
        b.maybe_header("idempotent-replay")
    );
    assert_eq!(a.json::<Value>(), b.json::<Value>());
    send("two")
        .await
        .assert_status(axum::http::StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn cached_clients_continue_during_a_burst_of_cold_verifications() {
    let _subscriber =
        tracing::subscriber::set_default(tracing_subscriber::fmt().with_test_writer().finish());
    tracing::callsite::rebuild_interest_cache();
    let h = default_harness().await;
    let warm = || async {
        h.server
            .get("/proxy/info")
            .add_header("x-api-key", &h.token)
            .await
    };
    warm().await.assert_status_ok();
    let cold = || async {
        h.server
            .get("/proxy/info")
            .add_header("x-api-key", "unknown")
            .await
    };
    let (a, b, c, d, limited, cached) =
        tokio::join!(biased; cold(),cold(),cold(),cold(),cold(),warm());
    for r in [a, b, c, d] {
        r.assert_status_unauthorized();
    }
    limited.assert_status(axum::http::StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.header("retry-after"), "1");
    cached.assert_status_ok();
}
