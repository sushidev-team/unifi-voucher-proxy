//! The client-facing listener's own TLS, exercised end-to-end.
//!
//! Without `server.tls` the proxy serves plain HTTP and the client tokens
//! travel the LAN unencrypted; with it the listener speaks HTTPS itself. These
//! tests build the server config from PEM files the way `serve` does, put a
//! real TLS listener in front of the real router, and connect with a pinning
//! client — the same trust model the proxy applies upstream.

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use sha2::{Digest, Sha256};
use unifi_voucher_proxy::config::{Config, ControllerConfig, Limits, TlsConfig, TokenConfig};
use unifi_voucher_proxy::secret::Secret;
use unifi_voucher_proxy::state::AppState;
use unifi_voucher_proxy::{auth, routes, tls};

/// Writes a fresh self-signed certificate and key as PEM files.
fn write_pem(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf, String) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
    let fingerprint = hex::encode(Sha256::digest(cert.cert.der().as_ref()));
    (cert_path, key_path, fingerprint)
}

#[test]
fn pem_files_build_a_server_config() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key, _) = write_pem(dir.path());
    assert!(tls::server_config(&cert, &key).is_ok());
}

#[test]
fn a_missing_or_broken_file_is_named_in_the_error() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key, _) = write_pem(dir.path());

    let err = tls::server_config(std::path::Path::new("/nonexistent/cert.pem"), &key)
        .unwrap_err()
        .to_string();
    assert!(err.contains("/nonexistent/cert.pem"), "{err}");

    let garbage = dir.path().join("garbage.pem");
    std::fs::write(&garbage, "this is not pem").unwrap();
    let err = tls::server_config(&garbage, &key).unwrap_err().to_string();
    assert!(err.contains("garbage.pem"), "{err}");
    let err = tls::server_config(&cert, &garbage).unwrap_err().to_string();
    assert!(err.contains("garbage.pem"), "{err}");

    // A key handed in as the certificate holds no certificates.
    let err = tls::server_config(&key, &key).unwrap_err().to_string();
    assert!(err.contains("key.pem"), "{err}");
}

/// The full path: real listener, real handshake, real router behind it.
#[tokio::test]
async fn the_listener_serves_https_a_pinning_client_can_verify() {
    let dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path, fingerprint) = write_pem(dir.path());

    let (token, hash) = auth::generate_token().unwrap();
    let cfg = Config {
        server: Default::default(),
        controller: Some(ControllerConfig {
            name: None,
            host: "https://192.0.2.1".into(), // never dialled in this test
            api_key: Secret::new("k"),
            api_key_env: None,
            tls: TlsConfig::default(),
        }),
        controllers: Vec::new(),
        limits: Limits {
            rate_limit_per_minute: 0,
            rate_limit_per_ip_per_minute: 0,
            ..Limits::default()
        },
        attribution: Default::default(),
        audit: Default::default(),
        tokens: vec![TokenConfig {
            name: "tls-client".into(),
            hash,
            sites: vec!["*".into()],
            scopes: vec![unifi_voucher_proxy::config::Scope::SitesRead],
            max_vouchers_per_request: None,
            max_validity_minutes: None,
            rate_limit_per_minute: Some(0),
            max_vouchers_per_day: None,
            controller: None,
            revoke_own_only: false,
            expires_at: None,
        }],
    };
    let state = AppState::new(&cfg).unwrap();
    let app = routes::router(state, 65536);

    let server_config = tls::server_config(&cert_path, &key_path).unwrap();
    let rustls_config = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(server_config));
    let handle = axum_server::Handle::new();
    let server = {
        let handle = handle.clone();
        tokio::spawn(async move {
            axum_server::bind_rustls("127.0.0.1:0".parse().unwrap(), rustls_config)
                .handle(handle)
                .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
                .await
                .unwrap();
        })
    };
    let addr = handle.listening().await.expect("listener failed to start");

    // A client pinned to the listener's certificate — the same trust shape the
    // proxy itself uses towards the console.
    let pinned = reqwest::Client::builder()
        .use_preconfigured_tls(
            tls::client_config(&TlsConfig {
                fingerprint_sha256: Some(vec![fingerprint]),
                ..TlsConfig::default()
            })
            .unwrap(),
        )
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let res = pinned
        .get(format!("https://127.0.0.1:{}/healthz", addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.json::<Value>().await.unwrap()["status"], "ok");

    // Authenticated traffic works over the same channel.
    let res = pinned
        .get(format!("https://127.0.0.1:{}/proxy/info", addr.port()))
        .header("x-api-key", &token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.json::<Value>().await.unwrap()["token"], "tls-client");

    // A client pinned to some other certificate refuses the handshake — the
    // listener cannot be quietly impersonated any more than the console can.
    let wrong = reqwest::Client::builder()
        .use_preconfigured_tls(
            tls::client_config(&TlsConfig {
                fingerprint_sha256: Some(vec!["ab".repeat(32)]),
                ..TlsConfig::default()
            })
            .unwrap(),
        )
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    assert!(wrong
        .get(format!("https://127.0.0.1:{}/healthz", addr.port()))
        .send()
        .await
        .is_err());

    handle.shutdown();
    let _ = server.await;
}
