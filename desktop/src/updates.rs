//! Commands accept only the version the operator saw. No caller-supplied URL,
//! installer path, public key or installer options cross the webview boundary.
use crate::{Manager, event};
use reqwest::{Client, StatusCode};
use semver::Version;
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;
use tauri_plugin_updater::UpdaterExt;

const CLOUD: &str = "https://cloud.getvouchers.app";
const CURRENT: &str = env!("CARGO_PKG_VERSION");
const KEY: Option<&str> = option_env!("UVP_UPDATE_PUBLIC_KEY");
const MAX_SIZE: usize = 256 * 1024 * 1024;
const TARGET: &str = if cfg!(target_os = "macos") {
    "darwin"
} else {
    std::env::consts::OS
};
const ARCH: &str = std::env::consts::ARCH;

fn endpoint() -> String {
    format!("{CLOUD}/v1/updates/unifi-proxy-server/{TARGET}/{ARCH}/{CURRENT}")
}
fn installable() -> bool {
    KEY.is_some_and(|s| !s.trim().is_empty())
        && (!cfg!(target_os = "linux") || std::env::var_os("APPIMAGE").is_some())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    version: String,
    notes: String,
    signature: String,
    url: String,
    size: usize,
}
impl Release {
    fn valid(&self) -> bool {
        let suffix = match TARGET {
            "darwin" => "app.tar.gz",
            "windows" => "exe",
            "linux" => "AppImage",
            _ => return false,
        };
        let Ok(v) = Version::parse(&self.version) else {
            return false;
        };
        v.pre.is_empty()
            && v.build.is_empty()
            && v > Version::parse(CURRENT).expect("Cargo version")
            && (1..=MAX_SIZE).contains(&self.size)
            && (1..=4096).contains(&self.signature.len())
            && self.notes.len() <= 4096
            && self.url
                == format!("{CLOUD}/v1/packages/unifi-proxy-server-{TARGET}-{ARCH}-{v}.{suffix}")
    }
}

async fn bounded(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>, &'static str> {
    if response.status() != StatusCode::OK
        || response.content_length().is_some_and(|n| n > limit as u64)
    {
        return Err("updateInvalid");
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "updateOffline")? {
        if chunk.len() > limit - bytes.len() {
            return Err("updateInvalid");
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
async fn load(client: &Client) -> Result<Option<Release>, &'static str> {
    let res = client
        .get(endpoint())
        .timeout(Duration::from_secs(12))
        .send()
        .await
        .map_err(|_| "updateOffline")?;
    match res.status() {
        StatusCode::NO_CONTENT => return Ok(None),
        StatusCode::NOT_FOUND | StatusCode::SERVICE_UNAVAILABLE => return Err("updateUnavailable"),
        StatusCode::OK => {}
        _ => return Err("updateOffline"),
    }
    let bytes = bounded(res, 32 * 1024).await?;
    let release: Release = serde_json::from_slice(&bytes).map_err(|_| "updateInvalid")?;
    if !release.valid() {
        return Err("updateInvalid");
    }
    Ok(Some(release))
}

async fn perform(
    app: &tauri::AppHandle,
    state: &Manager,
    expected: Option<String>,
) -> Result<Value, &'static str> {
    let client = Client::builder()
        .tls_backend_preconfigured(
            unifi_voucher_proxy::tls::client_config(&Default::default())
                .map_err(|_| "updateOffline")?,
        )
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(180))
        .build()
        .map_err(|_| "updateOffline")?;
    let Some(release) = load(&client).await? else {
        return if expected.is_some() {
            Err("updateChanged")
        } else {
            Ok(Value::Null)
        };
    };
    let Some(version) = expected else {
        return Ok(
            json!({"version":release.version,"notes":release.notes,"installable":installable()}),
        );
    };
    if version != release.version {
        return Err("updateChanged");
    }
    if !installable() {
        return Err("updateBlocked");
    }
    if state
        .lock()
        .map_err(|_| "error")?
        .try_lock()
        .map_err(|_| "error")?
        .is_none()
    {
        return Err("stopFirst");
    }
    let update = app
        .updater_builder()
        .pubkey(KEY.unwrap_or_default().trim())
        .endpoints(vec![endpoint().parse().map_err(|_| "updateInvalid")?])
        .map_err(|_| "updateInvalid")?
        .build()
        .map_err(|_| "updateInvalid")?
        .restore_update(json!({"url":release.url,"version":version,"signature":release.signature}))
        .map_err(|_| "updateInvalid")?
        .ok_or("updateChanged")?;
    let response = client
        .get(&release.url)
        .send()
        .await
        .map_err(|_| "updateOffline")?;
    let bytes = bounded(response, release.size).await?;
    if bytes.len() != release.size {
        return Err("updateInvalid");
    }
    let manager = state.clone();
    tauri::async_runtime::spawn_blocking(move || {
        update.verify(&bytes).map_err(|_| "updateInvalid")?;
        let store = manager.lock().map_err(|_| "error")?;
        let _lock = store.try_lock().map_err(|_| "error")?.ok_or("stopFirst")?;
        event(&store.db, "-", "update:install", "verified").map_err(|_| "error")?;
        drop(store);
        // Tauri verifies the artifact and the signed version again before installing.
        update.install(bytes).map_err(|_| "updateFailed")
    })
    .await
    .map_err(|_| "updateFailed")??;
    Ok(json!({"installed":version}))
}

#[tauri::command]
pub async fn software_update(
    app: tauri::AppHandle,
    state: tauri::State<'_, Manager>,
    expected: Option<String>,
) -> Result<Value, String> {
    static RUNNING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = RUNNING.try_lock().map_err(|_| "busy")?;
    let action = if expected.is_some() {
        "update:install"
    } else {
        "update:check"
    };
    let result = perform(&app, &state, expected).await;
    let store = state.lock().map_err(|_| "error")?;
    event(
        &store.db,
        "-",
        action,
        if result.is_ok() { "ok" } else { "error" },
    )
    .map_err(|_| "error")?;
    result.map_err(str::to_string)
}

#[test]
fn rejects_other_origins_platforms_oversize_and_downgrades() {
    let suffix = match TARGET {
        "darwin" => "app.tar.gz",
        "windows" => "exe",
        _ => "AppImage",
    };
    let mut release = Release {
        version: "9.0.0".into(),
        notes: String::new(),
        signature: "test".into(),
        size: 123,
        url: format!("{CLOUD}/v1/packages/unifi-proxy-server-{TARGET}-{ARCH}-9.0.0.{suffix}"),
    };
    assert!(release.valid());
    for bad in [
        "https://example.org/a",
        "http://cloud.getvouchers.app/file",
        "file:///tmp/app",
    ] {
        let mut url = bad.to_string();
        std::mem::swap(&mut url, &mut release.url);
        assert!(!release.valid());
        release.url = url;
    }
    release.size = MAX_SIZE + 1;
    assert!(!release.valid());
    release.size = 123;
    release.url = release.url.replace("9.0.0", CURRENT);
    release.version = CURRENT.into();
    assert!(!release.valid());
}
