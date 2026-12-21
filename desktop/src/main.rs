#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod calendar;
mod guide;
mod login;
mod security;
mod service;
mod store;
mod updates;

use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use store::{Client, Settings, Store, event};
use unifi_voucher_proxy::secret::Secret;

const ID: &str = "dev.sushidev.unifi-proxy-server";
type Manager = Arc<Mutex<Store>>;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
enum Request {
    Status,
    Preview {
        input: calendar::Import,
    },
    Schedule {
        input: calendar::Import,
        digest: String,
        mail: calendar::Mail,
        access: calendar::Access,
    },
    Calendar,
    ClearCalendar,
    History {
        token: Option<String>,
        before: Option<i64>,
    },
    Save {
        settings: Settings,
        key: Secret,
    },
    Issue {
        client: Client,
    },
    Secure {
        security: security::Security,
    },
    Tune {
        name: String,
        policy: security::Policy,
        days: Option<u16>,
    },
    Rotate {
        name: String,
        days: u16,
    },
    Collect {
        name: String,
    },
    Revoke {
        name: String,
    },
    Start,
    Stop,
    Login {
        enable: bool,
    },
}

fn dispatch(store: &mut Store, request: Request) -> Result<Value> {
    match request {
        Request::Status => {
            let mut status = store.status()?;
            status["login"] = json!(login::enabled()?);
            status["version"] = json!(env!("CARGO_PKG_VERSION"));
            return Ok(status);
        }
        Request::Preview { input } => return store.preview_calendar(&input).context("badInput"),
        Request::Schedule {
            input,
            digest,
            mail,
            access,
        } => store.schedule(input, digest, mail, access)?,
        Request::Calendar => return store.calendar_status(),
        Request::ClearCalendar => store.clear_calendar()?,
        Request::History { token, before } => return store.history(token, before),
        Request::Save { settings, key } => store.save(settings, key)?,
        Request::Issue { client } => return Ok(Value::String(store.issue(client)?)),
        Request::Secure { security } => store.secure(security)?,
        Request::Tune { name, policy, days } => store.tune(&name, policy, days)?,
        Request::Rotate { name, days } => return Ok(Value::String(store.rotate(&name, days)?)),
        Request::Collect { name } => return Ok(Value::String(store.collect(&name)?)),
        Request::Revoke { name } => store.revoke(&name)?,
        Request::Start => store.start()?,
        Request::Stop => store.stop()?,
        Request::Login { enable } => {
            login::set(enable).context("Autostart konnte nicht geändert werden.")?;
            event(
                &store.db,
                "-",
                if enable {
                    "settings:login-on"
                } else {
                    "settings:login-off"
                },
                "ok",
            )?;
        }
    }
    Ok(Value::Null)
}

#[tauri::command]
async fn manage(state: tauri::State<'_, Manager>, request: Request) -> Result<Value, String> {
    let manager = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut store = manager.lock().map_err(|_| "Verwaltung nicht verfügbar.")?;
        dispatch(&mut store, request).map_err(|error| error.to_string())
    })
    .await
    .map_err(|_| "Aktion fehlgeschlagen.")?
}

#[tauri::command]
async fn check_controller(state: tauri::State<'_, Manager>) -> Result<bool, String> {
    let manager = state.inner().clone();
    let port = {
        let store = manager.lock().map_err(|_| "Verwaltung nicht verfügbar.")?;
        store
            .probe_port()
            .map_err(|_| "Konfiguration nicht verfügbar.")?
    };
    let ready = service::ready(port).await.unwrap_or(false);
    let store = manager.lock().map_err(|_| "Verwaltung nicht verfügbar.")?;
    event(
        &store.db,
        "-",
        "service:check",
        if ready { "ok" } else { "not_ready" },
    )
    .map_err(|_| "Prüfung konnte nicht protokolliert werden.")?;
    Ok(ready)
}

fn main() -> Result<()> {
    let directory = dirs::data_local_dir()
        .context("Kein lokales Datenverzeichnis.")?
        .join(ID);
    let mut store = Store::open(&directory)?;
    if std::env::args_os().nth(1).is_some_and(|s| s == "--service") {
        return tokio::runtime::Runtime::new()?.block_on(store.run(Settings::secret));
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            // Window launches only. A worker or webview reload never counts as a launch.
            use tauri::Manager as _;
            let state = app.state::<Manager>();
            if let Ok(store) = state.lock() {
                let _ = event(&store.db, "-", "service:open", "ok");
            }
            Ok(())
        })
        .manage(Arc::new(Mutex::new(store)))
        .invoke_handler(tauri::generate_handler![
            manage,
            check_controller,
            service::diagnose,
            guide::discover_proxies,
            guide::suggest_port,
            updates::software_update
        ])
        .run(tauri::generate_context!())?;
    Ok(())
}

#[cfg(test)]
mod tests;
