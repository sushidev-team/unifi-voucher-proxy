use std::time::Duration;

use anyhow::{Context, Result};
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use serde_json::Value;

use crate::config::ControllerConfig;
use crate::error::{ProxyError, ProxyResult};
use crate::secret::Secret;
use crate::tls;

/// The client that holds the real UniFi API key.
///
/// There is deliberately no generic "forward this path" method. Every reachable
/// upstream call is a named function on this type, so the set of things the
/// proxy can possibly do to your controller is the list below — enforced by the
/// compiler, not by a runtime allowlist someone can misconfigure.
#[derive(Debug, Clone)]
pub struct Upstream {
    client: reqwest::Client,
    /// `https://host/proxy/network/integration/v1`
    base: String,
    api_key: Secret,
}

/// The Integration API pages voucher reads at 100 by default and caps at 1000.
pub const VOUCHER_PAGE_LIMIT: i32 = 1000;

/// REST and GraphQL each request one page. Only these two numbers are sent
/// to the controller, never a client-provided query string.
#[derive(Debug, Default, Deserialize)]
pub struct VoucherPage {
    pub limit: Option<i32>,
    pub offset: Option<i32>,
}

impl VoucherPage {
    pub fn bounds(self, default_limit: i32) -> ProxyResult<(i32, i32)> {
        let limit = self.limit.unwrap_or(default_limit);
        let offset = self.offset.unwrap_or(0);
        if !(1..=VOUCHER_PAGE_LIMIT).contains(&limit) || offset < 0 {
            return Err(ProxyError::BadRequest(format!(
                "limit must be between 1 and {VOUCHER_PAGE_LIMIT} and offset must be non-negative"
            )));
        }
        Ok((limit, offset))
    }
}

// The app verifies a connection using the status of GET /sites. A successful
// HTML login page would otherwise look like a working connection. Keep the
// object envelopes used by different firmware versions and bare JSON arrays.
fn list_response(body: Value) -> ProxyResult<Value> {
    if body.is_array() || body.is_object() {
        Ok(body)
    } else {
        Err(ProxyError::Upstream {
            status: StatusCode::BAD_GATEWAY,
            message: "expected a UniFi Network JSON response, check the controller address".into(),
        })
    }
}

impl Upstream {
    pub fn new(cfg: &ControllerConfig, timeout: Duration) -> Result<Self> {
        let tls = tls::client_config(&cfg.tls)?;
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .timeout(timeout)
            .connect_timeout(Duration::from_secs(10))
            // Redirects would let a compromised controller bounce the API key
            // to an arbitrary host.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("failed to build the upstream HTTP client")?;

        Ok(Self {
            client,
            base: format!("{}/proxy/network/integration/v1", normalize_host(&cfg.host)),
            api_key: cfg.api_key.clone(),
        })
    }

    pub async fn list_sites(&self) -> ProxyResult<Value> {
        self.send(Method::GET, "/sites".to_string(), None).await
    }

    pub(crate) async fn client_sites(&self) -> ProxyResult<Value> {
        list_response(self.list_sites().await?)
    }

    /// A captive portal or a console login page can also return HTTP 200.
    /// Diagnostics require a recognizable site list, including an empty one.
    pub async fn probe_sites(&self) -> ProxyResult<usize> {
        let body = self.list_sites().await?;
        let rows = body
            .get("data")
            .or_else(|| body.get("sites"))
            .unwrap_or(&body);
        let invalid = || ProxyError::Upstream {
            status: StatusCode::BAD_GATEWAY,
            message: "expected a UniFi Network site list, check the controller address".into(),
        };
        let rows = rows.as_array().ok_or_else(invalid)?;
        let count = rows
            .iter()
            .filter_map(crate::model::Site::id_from_json)
            .count();
        if count == 0 && !rows.is_empty() {
            return Err(invalid());
        }
        Ok(count)
    }

    pub async fn list_vouchers(&self, site: &str) -> ProxyResult<Value> {
        self.list_voucher_page(site, VoucherPage::default()).await
    }

    pub async fn list_voucher_page(&self, site: &str, page: VoucherPage) -> ProxyResult<Value> {
        let site = validate_id(site, "site id")?;
        let (limit, offset) = page.bounds(VOUCHER_PAGE_LIMIT)?;
        self.send(
            Method::GET,
            format!("/sites/{site}/hotspot/vouchers?limit={limit}&offset={offset}"),
            None,
        )
        .await
        .and_then(list_response)
    }

    /// Reads one voucher. Exists for the `revoke_own_only` check, which has to
    /// see a voucher's name before agreeing to delete it.
    pub async fn get_voucher(&self, site: &str, voucher: &str) -> ProxyResult<Value> {
        let site = validate_id(site, "site id")?;
        let voucher = validate_id(voucher, "voucher id")?;
        self.send(
            Method::GET,
            format!("/sites/{site}/hotspot/vouchers/{voucher}"),
            None,
        )
        .await
    }

    pub async fn create_vouchers(&self, site: &str, body: &Value) -> ProxyResult<Value> {
        let site = validate_id(site, "site id")?;
        self.send(
            Method::POST,
            format!("/sites/{site}/hotspot/vouchers"),
            Some(body),
        )
        .await
    }

    pub async fn delete_voucher(&self, site: &str, voucher: &str) -> ProxyResult<Value> {
        let site = validate_id(site, "site id")?;
        let voucher = validate_id(voucher, "voucher id")?;
        self.send(
            Method::DELETE,
            format!("/sites/{site}/hotspot/vouchers/{voucher}"),
            None,
        )
        .await
    }

    async fn send(&self, method: Method, path: String, body: Option<&Value>) -> ProxyResult<Value> {
        let url = format!("{}{}", self.base, path);
        let mut req = self
            .client
            .request(method, &url)
            .header("X-API-KEY", self.api_key.expose())
            .header("Accept", "application/json");
        if let Some(b) = body {
            req = req.json(b);
        }

        // The error can render the URL but never the header, so classifying
        // it is safe. Kept short — it reaches the client.
        let mut res = req.send().await.map_err(classify_reqwest_error)?;
        let status = res.status();

        // Enforce the limit on the actual bytes, including chunked responses.
        // Never convert a truncated response into a successful empty create.
        const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
        let mut body = Vec::new();
        while let Some(chunk) = res.chunk().await.map_err(classify_reqwest_error)? {
            if chunk.len() > MAX_RESPONSE_BYTES - body.len() {
                return Err(ProxyError::UpstreamUnreachable(
                    "response exceeds 8 MiB".into(),
                ));
            }
            body.extend_from_slice(&chunk);
        }
        let json = serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null);

        if status.is_success() {
            return Ok(json);
        }

        // Authentication and server errors can include credentials or internal
        // details. Neither client responses nor logs should repeat that body.
        let message = if status.is_server_error() {
            tracing::warn!(%status, "controller server error");
            format!(
                "the controller reported an error (HTTP {})",
                status.as_u16()
            )
        } else if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
            tracing::warn!(%status, "controller rejected the proxy's API key");
            "the controller rejected the proxy's API key".to_string()
        } else {
            json.get("message")
                .and_then(Value::as_str)
                .filter(|message| !message.contains(self.api_key.expose()))
                .map(clamp)
                .unwrap_or_else(|| format!("controller request failed (HTTP {})", status.as_u16()))
        };

        Err(ProxyError::Upstream {
            status: axum::http::StatusCode::from_u16(status.as_u16())
                .unwrap_or(axum::http::StatusCode::BAD_GATEWAY),
            message,
        })
    }
}

/// Turns a reqwest error into something safe and useful for a client.
///
/// A pinning failure is checked first and by walking the whole source chain:
/// rustls reports it several levels down, and reqwest classifies it as a
/// connect error, so the generic buckets would otherwise swallow the one
/// diagnostic that actually matters — either the console was re-provisioned or
/// something is impersonating it. It gets its own error kind
/// ([`ProxyError::PinMismatch`]) so metrics, audit records and webhooks can
/// alert on it by name.
fn classify_reqwest_error(e: reqwest::Error) -> ProxyError {
    let mut chain = vec![e.to_string()];
    let mut source: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(&e);
    while let Some(s) = source {
        chain.push(s.to_string());
        source = s.source();
    }
    let full = chain.join(": ");

    if full.contains("fingerprint mismatch") {
        return ProxyError::PinMismatch;
    }
    let short = if e.is_timeout() {
        "timed out"
    } else if full.contains("invalid peer certificate") || full.contains("UnknownIssuer") {
        "the controller's certificate is not trusted — pin its fingerprint with `fetch-fingerprint`"
    } else if e.is_connect() {
        "connection refused or host unreachable"
    } else {
        "request failed"
    };
    ProxyError::UpstreamUnreachable(short.to_string())
}

/// Bounds a message coming from the controller before it is echoed anywhere.
///
/// Upstream text is not ours and is not trusted to be short or well-behaved:
/// control characters are dropped so a log line cannot be forged, and the
/// length is capped so a large body cannot become a large response or a large
/// log entry.
fn clamp(raw: &str) -> String {
    const MAX: usize = 200;
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    match trimmed.char_indices().nth(MAX) {
        Some((cut, _)) => format!("{}…", &trimmed[..cut]),
        None => trimmed.to_string(),
    }
}

/// Turns a user-entered host into `https://host[:port]`.
fn normalize_host(host: &str) -> String {
    let h = host.trim().trim_end_matches('/');
    if h.starts_with("http://") || h.starts_with("https://") {
        h.to_string()
    } else {
        format!("https://{h}")
    }
}

/// Path segments come from the client, so they are whitelisted rather than
/// escaped: anything outside this alphabet cannot be a UniFi id and could
/// otherwise walk out of the voucher namespace with `..` or a query string.
fn validate_id<'a>(value: &'a str, what: &str) -> ProxyResult<&'a str> {
    if value.is_empty() || value.len() > 128 {
        return Err(ProxyError::BadRequest(format!(
            "{what} has an implausible length"
        )));
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(ProxyError::BadRequest(format!(
            "{what} contains characters that are not allowed"
        )));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_hosts() {
        assert_eq!(normalize_host("192.168.1.1"), "https://192.168.1.1");
        assert_eq!(normalize_host("https://10.0.0.1/"), "https://10.0.0.1");
        assert_eq!(
            normalize_host("  unifi.lan:8443 "),
            "https://unifi.lan:8443"
        );
        assert_eq!(normalize_host("http://10.0.0.1"), "http://10.0.0.1");
    }

    #[test]
    fn rejects_path_traversal_in_ids() {
        assert!(validate_id("../../../api/self", "site id").is_err());
        assert!(validate_id("abc/def", "site id").is_err());
        assert!(validate_id("abc?limit=1", "site id").is_err());
        assert!(validate_id("", "site id").is_err());
        assert!(validate_id(&"a".repeat(200), "site id").is_err());
        assert!(validate_id("default", "site id").is_ok());
        assert!(validate_id("66c2f1e9-4b3a-4f21-9d0e-1a2b3c4d5e6f", "site id").is_ok());
    }
}
