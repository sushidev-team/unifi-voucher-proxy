//! Browser cross-origin support, strictly opt-in.
//!
//! Most clients of this proxy are apps and displays, not web pages, so by
//! default no CORS headers exist and a browser page cannot call the proxy from
//! another origin. An operator who serves a voucher web app lists its origin
//! in `server.cors_allowed_origins`; only then does this middleware exist at
//! all.
//!
//! Preflights are answered *before* authentication on purpose: browsers do not
//! attach credentials to an `OPTIONS` preflight, so requiring a token there
//! would break every legitimate cross-origin client while stopping no one.
//! The preflight allows nothing by itself — the actual request still carries a
//! token through the full policy chain.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, HeaderValue, Method, Request, Response, StatusCode};
use axum::middleware::Next;
use axum::response::IntoResponse;

/// Which origins may call from a browser.
#[derive(Debug, Clone)]
pub struct CorsPolicy {
    /// `["*"]` was configured: answer every origin with a literal `*`.
    any: bool,
    origins: Vec<String>,
}

/// The request headers a browser client needs to be allowed to send.
const ALLOW_HEADERS: &str =
    "authorization, content-type, x-api-key, idempotency-key, x-journal-scope";
/// The response headers scripts may read beyond the CORS-safelisted set.
const EXPOSE_HEADERS: &str = "retry-after, idempotent-replay";
const ALLOW_METHODS: &str = "GET, POST, DELETE, OPTIONS";

impl CorsPolicy {
    /// `None` when the list is empty — no policy, no middleware, no headers.
    pub fn from_origins(origins: &[String]) -> Option<Arc<Self>> {
        if origins.is_empty() {
            return None;
        }
        Some(Arc::new(Self {
            any: origins.iter().any(|o| o == "*"),
            origins: origins.to_vec(),
        }))
    }

    /// The `Access-Control-Allow-Origin` value for this request's origin, or
    /// `None` when the origin is not allowed (no header is sent at all —
    /// absence is how CORS says no).
    fn allow(&self, origin: &HeaderValue) -> Option<HeaderValue> {
        if self.any {
            return Some(HeaderValue::from_static("*"));
        }
        let presented = origin.to_str().ok()?;
        self.origins
            .iter()
            .any(|allowed| allowed == presented)
            .then(|| origin.clone())
    }
}

/// The middleware. Layered onto the router only when a policy exists.
pub async fn middleware(
    axum::extract::State(policy): axum::extract::State<Arc<CorsPolicy>>,
    req: Request<Body>,
    next: Next,
) -> Response<Body> {
    let origin = req.headers().get(header::ORIGIN).cloned();
    let allowed = origin.as_ref().and_then(|o| policy.allow(o));

    // A preflight is answered here rather than routed: the router would 403 an
    // OPTIONS it has no handler for, and a preflight carries no token to
    // authenticate anyway.
    if req.method() == Method::OPTIONS
        && req
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD)
    {
        let mut res = StatusCode::NO_CONTENT.into_response();
        let headers = res.headers_mut();
        headers.insert(header::VARY, HeaderValue::from_static("origin"));
        if let Some(value) = allowed {
            headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static(ALLOW_METHODS),
            );
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static(ALLOW_HEADERS),
            );
            headers.insert(
                header::ACCESS_CONTROL_MAX_AGE,
                HeaderValue::from_static("600"),
            );
        }
        return res;
    }

    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(header::VARY, HeaderValue::from_static("origin"));
    if let Some(value) = allowed {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
        headers.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static(EXPOSE_HEADERS),
        );
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_origin_list_builds_no_policy_at_all() {
        assert!(CorsPolicy::from_origins(&[]).is_none());
    }

    #[test]
    fn specific_origins_are_echoed_and_others_get_nothing() {
        let policy = CorsPolicy::from_origins(&["https://vouchers.example".to_string()]).unwrap();
        let allowed = policy
            .allow(&HeaderValue::from_static("https://vouchers.example"))
            .unwrap();
        assert_eq!(allowed, "https://vouchers.example");
        assert!(policy
            .allow(&HeaderValue::from_static("https://evil.example"))
            .is_none());
        // A non-ASCII Origin header cannot match anything.
        assert!(policy
            .allow(&HeaderValue::from_bytes(b"https://\xff.example").unwrap())
            .is_none());
    }

    #[test]
    fn the_wildcard_answers_with_a_literal_star() {
        let policy = CorsPolicy::from_origins(&["*".to_string()]).unwrap();
        assert_eq!(
            policy
                .allow(&HeaderValue::from_static("https://anything.example"))
                .unwrap(),
            "*"
        );
    }
}
