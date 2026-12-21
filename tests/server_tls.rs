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
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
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
        journal: Default::default(),
        client_profiles: Vec::new(),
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
            client_profile: None,
            revoke_own_only: false,
            expires_at: None,
        }],
    };
    let state = AppState::new(&cfg).unwrap();
    let app = routes::router(state, 65536);

    let server_config = tls::server_config(&cert_path, &key_path).unwrap();
    let rustls_config = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(server_config));
    let handle = axum_server::Handle::<std::net::SocketAddr>::new();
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
        .tls_backend_preconfigured(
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
        .tls_backend_preconfigured(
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

#[tokio::test]
async fn enterprise_listener_requires_a_certificate_issued_by_the_configured_ca() {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    let dir = tempfile::tempdir().unwrap();
    let (cert, key, fingerprint) = write_pem(dir.path());
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let keypair = KeyPair::generate().unwrap();
    let authority = params.self_signed(&keypair).unwrap();
    let ca = dir.path().join("clients.pem");
    std::fs::write(&ca, authority.pem()).unwrap();
    let issuer = Issuer::new(params, keypair);
    let mut params = CertificateParams::new(vec!["desk.local".to_owned()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let device = KeyPair::generate().unwrap();
    let device_cert = params.signed_by(&device, &issuer).unwrap();
    let server = tls::listener_config(&cert, &key, Some(&ca)).unwrap();
    let config = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(server));
    let handle = axum_server::Handle::<std::net::SocketAddr>::new();
    let app = axum::Router::new().route("/", axum::routing::get(|| async { "ok" }));
    let task = tokio::spawn(
        axum_server::bind_rustls("127.0.0.1:0".parse().unwrap(), config)
            .handle(handle.clone())
            .serve(app.into_make_service()),
    );
    let addr = handle.listening().await.unwrap();
    let endpoint = format!("https://{addr}/");
    let client = |credentials: bool| {
        let mut cfg = tls::client_config(&TlsConfig {
            fingerprint_sha256: Some(vec![fingerprint.clone()]),
            ..Default::default()
        })
        .unwrap();
        if credentials {
            let private =
                rustls::pki_types::PrivatePkcs8KeyDer::from(device.serialize_der()).into();
            let certified = rustls::sign::CertifiedKey::from_der(
                vec![device_cert.der().clone()],
                private,
                cfg.crypto_provider(),
            )
            .unwrap();
            cfg.client_auth_cert_resolver =
                Arc::new(rustls::sign::SingleCertAndKey::from(certified));
        }
        reqwest::Client::builder()
            .no_proxy()
            .tls_backend_preconfigured(cfg)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    };
    assert!(client(false).get(&endpoint).send().await.is_err());
    assert_eq!(
        client(true).get(&endpoint).send().await.unwrap().status(),
        200
    );
    handle.shutdown();
    task.await.unwrap().unwrap();
}
