//! Setup helpers never accept network targets, URLs or credentials from the webview.
use mdns_sd::{ServiceDaemon, ServiceEvent};
use std::{collections::BTreeSet, net::Ipv4Addr, time::Duration};
use tokio::{net::TcpListener, time::timeout};

const SERVICE: &str = "_uvp._tcp.local.";

// A discovery result is an untrusted hint. Only display plain local names, never
// follow a URL from a TXT record or treat a result as a controller.
fn endpoint(host: &str, port: u16, protocol: Option<&str>) -> Option<String> {
    let host = host.to_ascii_lowercase();
    let label = host.strip_suffix(".local.")?;
    if port == 0
        || protocol != Some("https")
        || label.is_empty()
        || label.len() > 63
        || label.starts_with('-')
        || label.ends_with('-')
        || !label
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
    {
        return None;
    }
    Some(format!("https://{label}.local:{port}"))
}

struct Browser(ServiceDaemon);
impl Drop for Browser {
    fn drop(&mut self) {
        let _ = self.0.stop_browse(SERVICE);
        let _ = self.0.shutdown();
    }
}

#[tauri::command]
pub async fn discover_proxies() -> Result<Vec<String>, &'static str> {
    static GUARD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = GUARD.try_lock().map_err(|_| "checking")?;
    let browser = Browser(ServiceDaemon::new().map_err(|_| "unavailable")?);
    let events = browser.0.browse(SERVICE).map_err(|_| "unavailable")?;
    let mut found = BTreeSet::new();
    let _ = timeout(Duration::from_secs(4), async {
        while let Ok(event) = events.recv_async().await {
            if let ServiceEvent::ServiceResolved(info) = event
                && let Some(url) = endpoint(
                    info.get_hostname(),
                    info.get_port(),
                    info.get_property_val_str("scheme"),
                )
            {
                found.insert(url);
                if found.len() >= 16 {
                    break;
                }
            }
        }
    })
    .await;
    Ok(found.into_iter().collect())
}

// Check only the local bind that the service will actually use. The worker
// still binds and validates the port independently at startup.
#[tauri::command]
pub async fn suggest_port(preferred: u16, reserved: Option<u16>) -> Result<u16, &'static str> {
    if preferred >= 1024
        && Some(preferred) != reserved
        && TcpListener::bind((Ipv4Addr::LOCALHOST, preferred))
            .await
            .is_ok()
    {
        return Ok(preferred);
    }
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|_| "badPort")?;
    let port = socket.local_addr().map_err(|_| "badPort")?.port();
    if Some(port) == reserved || port < 1024 {
        return Err("badPort");
    }
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_display_local_https_announcements() {
        assert_eq!(
            endpoint("Office-1.local.", 443, Some("https")).unwrap(),
            "https://office-1.local:443"
        );
        for bad in [
            "elsewhere.com.",
            "us@them.local.",
            "a.b.local.",
            "-foo.local.",
            ".local.",
            "a/x.local.",
        ] {
            assert!(endpoint(bad, 443, Some("https")).is_none());
        }
        assert!(endpoint("desk.local.", 443, None).is_none());
        assert!(endpoint("desk.local.", 80, Some("http")).is_none());
        assert!(endpoint("desk.local.", 0, Some("https")).is_none());
    }
    #[tokio::test]
    async fn suggest_free_local_port_without_stealing_existing_listener() {
        let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let occupied = server.local_addr().unwrap().port();
        let candidate = suggest_port(occupied, None).await.unwrap();
        assert_ne!(candidate, occupied);
        assert!(candidate >= 1024);
        assert_ne!(
            suggest_port(candidate, Some(candidate)).await.unwrap(),
            candidate
        );
    }
}
