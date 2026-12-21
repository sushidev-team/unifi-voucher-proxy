//! The same executable runs headless with --service. No administration
//! listener or PID-based process termination is required.
use crate::store::{Settings, Store, event, now};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{File, TryLockError},
    net::SocketAddr,
    process::{Command, Stdio},
    time::Duration,
};
use tokio::{net::TcpListener, task::JoinSet, time};
use unifi_voucher_proxy::{AppState, routes, secret::Secret};

impl Store {
    pub fn try_lock(&self) -> Result<Option<File>> {
        let lock = File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.directory.join("service.lock"))?;
        match lock.try_lock() {
            Ok(()) => Ok(Some(lock)),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => Err(e.into()),
        }
    }

    pub fn start(&self) -> Result<()> {
        ensure!(self.try_lock()?.is_some(), "Dienst läuft bereits.");
        ensure!(
            !self.settings()?.host.is_empty(),
            "Zuerst den Controller einrichten."
        );
        let renew:bool=self.db.query_row("SELECT EXISTS(SELECT 1 FROM grants JOIN clients USING(name) WHERE revoked IS NULL AND expires IS NOT NULL AND renew BETWEEN 7 AND 365 AND pickup=0)",[],|r|r.get(0))?;
        ensure!(
            self.has_active()? || renew,
            "Zuerst ein aktives Token erstellen."
        );
        self.db
            .execute("UPDATE desktop SET started=NULL, error=NULL, stop=0", [])?;
        let mut command = Command::new(std::env::current_exe()?);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0000_0008 | 0x0000_0200); // detached process, new process group
        }
        let mut child = command
            .arg("--service")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("Start des Diensts fehlgeschlagen.")?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }

    pub fn stop(&self) -> Result<()> {
        ensure!(
            self.try_lock()?.is_none(),
            "Der Dienst ist bereits gestoppt."
        );
        self.db.execute("UPDATE desktop SET stop=1", [])?;
        Ok(())
    }

    pub async fn run(
        &mut self,
        read_secret: impl FnOnce(&Settings) -> Result<Secret>,
    ) -> Result<()> {
        let Some(_lock) = self.try_lock()? else {
            return Ok(());
        };
        self.db
            .execute("UPDATE desktop SET started=NULL,stop=0,error=NULL", [])?;
        let result = self.serve(read_secret).await;
        let tx = self.db.transaction()?;
        tx.execute("UPDATE security SET probe=NULL", [])?;
        let error = result.as_ref().err().map(|e| e.to_string());
        tx.execute("UPDATE desktop SET started=NULL,stop=0,error=?1", [&error])?;
        event(
            &tx,
            "-",
            "service:stop",
            if error.is_some() { "error" } else { "ok" },
        )?;
        tx.commit()?;
        result
    }

    fn control(&self) -> Result<(bool, i64)> {
        Ok(self
            .db
            .prepare_cached("SELECT stop, revision FROM desktop")?
            .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))?)
    }

    async fn serve(&mut self, read_secret: impl FnOnce(&Settings) -> Result<Secret>) -> Result<()> {
        let mut settings = self.settings()?;
        settings.validate()?;
        let key = read_secret(&settings)
            .context("API-Schlüssel im System-Schlüsselspeicher nicht verfügbar.")?;
        self.rotate_due()?;
        let (_, mut revision) = self.control()?;
        ensure!(self.has_active()?, "Kein aktives Token vorhanden.");
        let cfg = self.config(&settings, &key)?;
        let state = AppState::new(&cfg).context("Ungültige Dienstkonfiguration.")?;
        let listener = TcpListener::bind(cfg.server.bind)
            .await
            .context("Lokaler Port nicht verfügbar. Bitte einen anderen Port wählen.")?;
        let mut tasks = JoinSet::new();
        // Both listeners belong to this worker. A bind error must leave neither running.
        if let Some(addr) = cfg.server.metrics_bind {
            let metrics = TcpListener::bind(addr)
                .await
                .context("Metrics port unavailable")?;
            let router = routes::metrics_router(state.clone());
            tasks.spawn(async move { axum::serve(metrics, router).await });
        }
        let app = routes::router_with(state.clone(), &cfg.server);
        let calendar_router = app.clone();
        let (shutdown, signal) = tokio::sync::oneshot::channel::<()>();
        let probe = if let Some(files) = &cfg.server.tls {
            let tls = unifi_voucher_proxy::tls::listener_config(
                &files.cert_file,
                &files.key_file,
                files.client_ca_file.as_deref(),
            )
            .context("tlsFiles")?;
            let listener = listener.into_std()?;
            let server = axum_server::from_tcp_rustls(
                listener,
                axum_server::tls_rustls::RustlsConfig::from_config(std::sync::Arc::new(tls)),
            )?;
            let handle = axum_server::Handle::new();
            let server = server.handle(handle.clone());
            tasks.spawn(async move {
                let drain = tokio::spawn(async move {
                    let _ = signal.await;
                    handle.graceful_shutdown(Some(Duration::from_secs(8)));
                });
                let result = server
                    .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                    .await;
                drain.abort();
                result
            });
            let diagnostics = TcpListener::bind(("127.0.0.1", 0)).await?;
            let port = diagnostics.local_addr()?.port();
            let router = routes::diagnostic_router(state.clone());
            tasks.spawn(async move { axum::serve(diagnostics, router).await });
            port
        } else {
            let server = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = signal.await;
            });
            tasks.spawn(async move { server.await });
            settings.port
        };
        self.db.execute("UPDATE security SET probe=?1", [probe])?;
        self.db.execute(
            "UPDATE desktop SET started=?1,applied=?2",
            rusqlite::params![now()?, revision],
        )?;
        event(&self.db, "-", "service:start", "ok")?;

        let calendar_store = Store::open(&self.directory)?;
        let mut calendar = JoinSet::new();
        calendar.spawn(crate::calendar::work(calendar_store, calendar_router));

        // Fail closed on control DB or reload failure. A stale snapshot must
        // never keep accepting a revoked credential indefinitely.
        let mut maintenance = time::interval(Duration::from_secs(3600));
        let mut rotate = time::interval(Duration::from_secs(60));
        let mut tick = time::interval(Duration::from_millis(500));
        loop {
            tokio::select! {
                result = calendar.join_next() => return result.context("calendar")??.context("calendar"),
                result = tasks.join_next() => return result.context("Dienst beendet.")??.context("Der Dienst wurde beendet."),
                _=maintenance.tick()=>{ state.live().audit.prune()?; }
                _=rotate.tick()=>{ self.rotate_due().context("keyring")?; }
                _ = tick.tick() => {
                    let (stop,next) = self.control().context("Steuerdaten nicht verfügbar.")?;
                    if stop || (next != revision && !self.has_active()?) { break; }
                    if next != revision {
                        let cfg = self.config(&settings, &key)?;
                        state.replace(&cfg).context("Aktualisierung der Tokens fehlgeschlagen.")?;
                        self.db.execute("UPDATE desktop SET applied=?1",[next])?;
                        revision = next;
                    }
                }
            }
        }
        let _ = shutdown.send(());
        // The API drains existing requests. Drop the metrics server with the worker.
        let _ = time::timeout(Duration::from_secs(10), tasks.join_next()).await;
        tasks.shutdown().await;
        Ok(())
    }
}

/// The manager probes the running worker. No token, proxy setting, redirect
/// or user-supplied hostname participates in this local request.
pub async fn ready(port: u16) -> Result<bool> {
    let tls = unifi_voucher_proxy::tls::client_config(&Default::default())?;
    let response = reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(17))
        .build()?
        .get(format!("http://127.0.0.1:{port}/readyz"))
        .send()
        .await?;
    Ok(response.status() == reqwest::StatusCode::OK)
}

async fn self_test() -> Result<serde_json::Value> {
    use axum::{body::Body, http::Request};
    use serde_json::json;
    use tower::ServiceExt;
    // Private, in-memory router. This check never reads the real API key or sends
    // credentials to the local listener, even if a different process owns its port.
    let (token, hash) =
        tokio::task::spawn_blocking(unifi_voucher_proxy::auth::generate_token).await??;
    let config: unifi_voucher_proxy::config::Config = serde_json::from_value(json!({
        "controller":{"host":"https://controller.invalid","api_key":"test-only"},
        "tokens":[{"name":"self-test","hash":hash,"scopes":["sites:read"],"sites":["default"]}]
    }))?;
    let state = AppState::new(&config)?;
    let router = routes::router_with(state.clone(), &config.server);
    let mut results = json!({});
    for (name, path, key, expected) in [
        ("health", "/healthz", None, 200),
        ("anonymous", "/proxy/info", None, 401),
        ("authorized", "/proxy/info", Some(&token), 200),
        (
            "policy",
            "/proxy/network/integration/v1/sites/default/clients",
            Some(&token),
            403,
        ),
    ] {
        let mut req = Request::get(path);
        if let Some(key) = key {
            req = req.header("X-API-KEY", key);
        }
        let response = router.clone().oneshot(req.body(Body::empty())?).await?;
        results[name] = json!({"actual":response.status().as_u16(),"expected":expected});
    }
    Ok(results)
}

#[tauri::command]
pub async fn diagnose(
    state: tauri::State<'_, crate::Manager>,
) -> Result<serde_json::Value, String> {
    static RUNNING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = RUNNING.try_lock().map_err(|_| "busy")?;
    let live = {
        let store = state.lock().map_err(|_| "error")?;
        if store.try_lock().map_err(|_| "error")?.is_none() {
            let mut s = store.settings().map_err(|_| "error")?;
            s.port = store.probe_port().map_err(|_| "error")?;
            Some(s)
        } else {
            None
        }
    };
    let mut results = self_test().await.map_err(|_| "error")?;
    if let Some(settings) = live {
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(
                unifi_voucher_proxy::tls::client_config(&Default::default())
                    .map_err(|_| "error")?,
            )
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(17))
            .build()
            .map_err(|_| "error")?;
        let status = |port: u16, path: &'static str| {
            let req = client.get(format!("http://127.0.0.1:{port}/{path}"));
            async move {
                req.send()
                    .await
                    .map(|r| r.status().as_u16())
                    .unwrap_or_default()
            }
        };
        let (health, ready, metrics) = tokio::join!(
            status(settings.port, "healthz"),
            status(settings.port, "readyz"),
            async {
                if let Some(port) = settings.metrics_port {
                    Some(status(port, "metrics").await)
                } else {
                    None
                }
            }
        );
        for (name, code) in [
            ("/healthz", Some(health)),
            ("/readyz", Some(ready)),
            ("/metrics", metrics),
        ] {
            if let Some(actual) = code {
                results[name] = serde_json::json!({"actual":actual,"expected":200});
            }
        }
    }
    let passed = results
        .as_object()
        .unwrap()
        .values()
        .all(|v| v["actual"] == v["expected"]);
    let store = state.lock().map_err(|_| "error")?;
    event(
        &store.db,
        "-",
        "service:diagnose",
        if passed { "ok" } else { "error" },
    )
    .map_err(|_| "error")?;
    Ok(results)
}

#[tokio::test]
async fn isolated_diagnostics() {
    let result = self_test().await.unwrap();
    assert_eq!(result.as_object().unwrap().len(), 4);
    assert!(
        result
            .as_object()
            .unwrap()
            .values()
            .all(|v| v["actual"] == v["expected"]),
        "{result}"
    );
}
