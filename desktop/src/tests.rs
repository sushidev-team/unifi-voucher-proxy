use super::*;
use std::time::Duration;
use unifi_voucher_proxy::{auth, config::Scope};

fn client(name: &str) -> Client {
    Client {
        name: name.into(),
        sites: vec!["north".into()],
        scopes: vec![Scope::SitesRead],
        days: Some(30),
        policy: Default::default(),
    }
}

#[test]
fn desktop_rejects_bad_endpoints_and_client_grants() {
    for host in [
        "http://example.org",
        "https://x@y",
        "example.org/path",
        "example.org?x",
        "",
        "a\\b",
    ] {
        let mut settings = Settings {
            host: host.into(),
            port: 8080,
            pin: String::new(),
            metrics_port: None,
        };
        assert!(settings.validate().is_err(), "{host}");
    }
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    for invalid in [
        client("-"),
        client("  "),
        client("a\nb"),
        Client {
            sites: vec!["*".into(), "north".into()],
            ..client("a")
        },
        Client {
            scopes: vec![],
            ..client("a")
        },
        Client {
            days: Some(0),
            ..client("a")
        },
    ] {
        assert!(store.issue(invalid).is_err());
    }
    assert!(store.start().is_err());
    assert!(!store.has_active().unwrap());
    assert!(store.stop().is_err());
}

#[test]
fn history_is_paged_and_redacted_and_tokens_never_share_an_identity() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    let token = store.issue(client("Frontdesk")).unwrap();
    let hash: String = store
        .db
        .query_row("SELECT hash FROM clients", [], |r| r.get(0))
        .unwrap();
    assert!(auth::verify_pair(&token, &hash).unwrap());
    for _ in 0..55 {
        event(&store.db, "Other", "GET /proxy/info", "ok").unwrap();
    }
    store.revoke("Frontdesk").unwrap();
    assert!(store.revoke("Frontdesk").is_err());
    assert!(store.issue(client("frontdesk")).is_err());
    drop(store);
    let store = Store::open(dir.path()).unwrap();
    let history = store.history(None, None).unwrap();
    assert_eq!(history["more"], true);
    let cursor = history["rows"][49]["id"].as_i64();
    let next = store.history(None, cursor).unwrap();
    assert_eq!(next["rows"].as_array().unwrap().len(), 7);
    let events = store.history(Some("Frontdesk".into()), None).unwrap();
    assert_eq!(events["rows"][0]["action"], "token:revoke");
    assert_eq!(events["rows"][1]["action"], "token:create");
    assert_eq!(events["rows"].as_array().unwrap().len(), 2);
    let status = store.status().unwrap();
    assert_eq!(status["tokens"][0]["state"], "revoked");
    for value in [status, events] {
        assert!(!value.to_string().contains(&token));
        assert!(!value.to_string().contains(&hash));
    }
}

#[tokio::test]
async fn worker_serves_independently_reloads_grants_and_stops() {
    let dir = tempfile::tempdir().unwrap();
    let mut manager = Store::open(dir.path()).unwrap();
    let mut worker = Store::open(dir.path()).unwrap();
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let metrics = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = proxy.local_addr().unwrap().port();
    let metrics_port = metrics.local_addr().unwrap().port();
    assert!(manager.settings().unwrap().metrics_port.is_none());
    manager
        .db
        .execute("UPDATE monitoring SET port=?1", [metrics_port])
        .unwrap();
    manager
        .db
        .execute(
            "UPDATE desktop SET host='https://controller.invalid',port=?1",
            [port],
        )
        .unwrap();
    let a = manager.issue(client("Alpha")).unwrap();
    drop((proxy, metrics));
    let run = worker.run(|_| Ok(Secret::new("mock-controller-key")));
    let control = async {
        let wait_until_ready = || async {
            for _ in 0..150 {
                let status = manager.status().unwrap();
                if status["running"] == true && status["pending"] == false {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            panic!("worker not ready");
        };
        wait_until_ready().await;
        assert!(manager.try_lock().unwrap().is_none());
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(
                unifi_voucher_proxy::tls::client_config(&Default::default()).unwrap(),
            )
            .no_proxy()
            .build()
            .unwrap();
        let info = |token: &str| {
            http.get(format!("http://127.0.0.1:{port}/proxy/info"))
                .header("x-api-key", token)
                .send()
        };
        assert_eq!(info(&a).await.unwrap().status(), 200);
        let report = http
            .get(format!("http://127.0.0.1:{metrics_port}/metrics"))
            .send()
            .await
            .unwrap();
        assert_eq!(report.status(), 200);
        let text = report.text().await.unwrap();
        assert!(text.contains("uvp_requests_total") && text.contains("uvp_tokens_configured 1"));
        assert!(!text.contains(&a) && !text.contains("mock-controller-key"));
        assert_ne!(
            http.get(format!("http://127.0.0.1:{metrics_port}/proxy/info"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        let b = manager.issue(client("Bravo")).unwrap();
        manager.revoke("Alpha").unwrap();
        for _ in 0..100 {
            if manager.status().unwrap()["pending"] == false {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        assert_eq!(info(&a).await.unwrap().status(), 401);
        assert_eq!(info(&b).await.unwrap().status(), 200);
        manager.stop().unwrap();
        b
    };
    let (result, b) = tokio::join!(run, control);
    result.unwrap();
    assert!(std::net::TcpListener::bind(("127.0.0.1", metrics_port)).is_ok());
    let status = manager.status().unwrap();
    assert_eq!(status["running"], false);
    assert_eq!(status["requests"], 3);
    assert_eq!(status["failures"], 1);
    let history = manager.history(None, None).unwrap().to_string();
    for secret in [&a[..], &b[..], "mock-controller-key"] {
        assert!(!history.contains(secret));
    }
    assert!(history.contains("service:start") && history.contains("service:stop"));
}

#[tokio::test]
async fn readiness_checks_local_worker_without_credentials() {
    use axum::{Router, http::HeaderMap, routing::get};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let route = Router::new().route(
        "/readyz",
        get(|headers: HeaderMap| async move {
            assert!(!headers.contains_key("authorization"));
            assert!(!headers.contains_key("x-api-key"));
            "ready"
        }),
    );
    let task = tokio::spawn(async move {
        axum::serve(listener, route).await.unwrap();
    });
    assert!(service::ready(port).await.unwrap());
    task.abort();
}

#[test]
fn launches_are_local_and_excluded_from_request_totals() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    assert_eq!(store.status().unwrap()["opens"], 0);
    event(&store.db, "-", "service:open", "ok").unwrap();
    event(&store.db, "-", "service:start", "ok").unwrap();
    let status = store.status().unwrap();
    assert_eq!(status["opens"], 1);
    assert_eq!(status["requests"], 0);
}

#[test]
fn renewal_is_opt_in_atomic_and_does_not_reactivate_a_revoked_device() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    let mut device = client("Desk");
    device.policy.renew = true;
    device.policy.daily = Some(5);
    let old = store.issue(device).unwrap();
    store
        .db
        .execute("UPDATE clients SET expires='2022-01-01T00:00:00Z'", [])
        .unwrap();
    assert!(
        store
            .replace_due(|_, _| anyhow::bail!("vault unavailable"))
            .is_err()
    );
    assert!(!store.has_active().unwrap());
    let mut replacement = String::new();
    store
        .replace_due(|name, token| {
            assert_eq!(name, "Desk");
            replacement = token.into();
            Ok(())
        })
        .unwrap();
    let hash: String = store
        .db
        .query_row("SELECT hash FROM clients", [], |row| row.get(0))
        .unwrap();
    assert!(auth::verify_pair(&replacement, &hash).unwrap());
    assert!(!auth::verify_pair(&old, &hash).unwrap());
    assert_eq!(store.status().unwrap()["tokens"][0]["pickup"], true);
    store.revoke("Desk").unwrap();
    store.replace_due(|_, _| panic!("revoked")).unwrap();
    assert!(!store.has_active().unwrap());
    assert!(store.rotate("Desk", 30).is_err());
}
