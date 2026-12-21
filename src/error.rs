use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

/// Everything the proxy can refuse or fail with.
///
/// The wire shape is `{"message": "..."}` — the same envelope the UniFi
/// Integration API uses for errors, so drop-in clients surface proxy errors
/// through their existing error handling without changes.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("missing or invalid API key")]
    Unauthorized,

    /// The token was recognised but has lapsed. Told apart from
    /// [`Unauthorized`] on purpose: "your token expired" is actionable, while
    /// "invalid key" sends the operator looking for a typo.
    #[error("this token expired on {0}")]
    TokenExpired(String),

    #[error("{0}")]
    Forbidden(String),

    #[error("{0}")]
    BadRequest(String),

    /// Over the per-minute budget. Carries how long until the next unit frees
    /// up, which goes out as a `Retry-After` header so clients can pace
    /// themselves instead of guessing.
    #[error("rate limit exceeded — slow down")]
    RateLimited { retry_after: std::time::Duration },

    /// The daily voucher quota is spent. Also carries the wait — until the
    /// quota's UTC day rolls over.
    #[error("daily voucher quota exhausted — it resets at midnight UTC")]
    DailyQuotaExceeded { retry_after: std::time::Duration },

    /// An `Idempotency-Key` was reused with a different request body.
    /// Answering with the stored response would hand the client vouchers it
    /// did not ask for, so the reuse is refused instead.
    #[error("this Idempotency-Key was already used with a different request body")]
    IdempotencyMismatch,

    #[error("journal event id already exists with different contents")]
    JournalConflict,
    #[error("journal capacity reached; contact the proxy operator")]
    JournalFull,

    #[error("this proxy only forwards hotspot voucher operations")]
    NotAllowed,

    /// The controller answered, but not with success. Its status and message
    /// are passed through so clients keep seeing meaningful errors.
    #[error("{message}")]
    Upstream { status: StatusCode, message: String },

    #[error("cannot reach the UniFi controller: {0}")]
    UpstreamUnreachable(String),

    /// The controller presented a certificate that is not the pinned one. Its
    /// own error kind because it is the one upstream failure that is either an
    /// attack or a re-provisioned console — both worth alerting on, neither
    /// worth burying under "unreachable".
    #[error("cannot reach the UniFi controller: certificate fingerprint mismatch — the controller is not the one this proxy is pinned to")]
    PinMismatch,

    #[error("internal proxy error")]
    Internal(#[from] anyhow::Error),
}

impl ProxyError {
    pub fn status(&self) -> StatusCode {
        match self {
            ProxyError::Unauthorized => StatusCode::UNAUTHORIZED,
            ProxyError::TokenExpired(_) => StatusCode::UNAUTHORIZED,
            ProxyError::Forbidden(_) => StatusCode::FORBIDDEN,
            ProxyError::IdempotencyMismatch => StatusCode::UNPROCESSABLE_ENTITY,
            ProxyError::JournalConflict => StatusCode::CONFLICT,
            ProxyError::JournalFull => StatusCode::INSUFFICIENT_STORAGE,
            ProxyError::NotAllowed => StatusCode::FORBIDDEN,
            ProxyError::BadRequest(_) => StatusCode::BAD_REQUEST,
            ProxyError::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            ProxyError::DailyQuotaExceeded { .. } => StatusCode::TOO_MANY_REQUESTS,
            ProxyError::Upstream { status, .. } => *status,
            ProxyError::UpstreamUnreachable(_) => StatusCode::BAD_GATEWAY,
            ProxyError::PinMismatch => StatusCode::BAD_GATEWAY,
            ProxyError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Short machine-readable tag, used in audit records.
    pub fn kind(&self) -> &'static str {
        match self {
            ProxyError::Unauthorized => "unauthorized",
            ProxyError::TokenExpired(_) => "token_expired",
            ProxyError::Forbidden(_) => "forbidden",
            ProxyError::IdempotencyMismatch => "idempotency_mismatch",
            ProxyError::JournalConflict => "journal_conflict",
            ProxyError::JournalFull => "journal_full",
            ProxyError::NotAllowed => "not_allowed",
            ProxyError::BadRequest(_) => "bad_request",
            ProxyError::RateLimited { .. } => "rate_limited",
            ProxyError::DailyQuotaExceeded { .. } => "daily_quota_exceeded",
            ProxyError::Upstream { .. } => "upstream_error",
            ProxyError::UpstreamUnreachable(_) => "upstream_unreachable",
            ProxyError::PinMismatch => "pin_mismatch",
            ProxyError::Internal(_) => "internal",
        }
    }

    /// How long the caller should wait before trying again, where that is
    /// knowable. Rendered as the `Retry-After` header and the
    /// `retryAfterSeconds` GraphQL extension.
    pub fn retry_after(&self) -> Option<std::time::Duration> {
        match self {
            ProxyError::RateLimited { retry_after }
            | ProxyError::DailyQuotaExceeded { retry_after } => Some(*retry_after),
            _ => None,
        }
    }

    /// The wait as whole seconds, rounded up — a `Retry-After: 0` would invite
    /// an immediate retry of a request that was just refused.
    pub fn retry_after_seconds(&self) -> Option<u64> {
        self.retry_after()
            .map(|d| d.as_secs() + u64::from(d.subsec_nanos() > 0))
            .map(|s| s.max(1))
    }
}

impl IntoResponse for ProxyError {
    fn into_response(self) -> Response {
        // Internal errors are logged in full but reported opaquely: their text
        // can carry configuration detail that clients have no business seeing.
        if let ProxyError::Internal(err) = &self {
            tracing::error!(error = ?err, "internal error");
        }
        let status = self.status();
        let message = match &self {
            ProxyError::Internal(_) => "internal proxy error".to_string(),
            other => other.to_string(),
        };
        let mut response = (status, Json(json!({ "message": message }))).into_response();
        if let Some(secs) = self.retry_after_seconds() {
            response.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                axum::http::HeaderValue::from(secs),
            );
        }
        response
    }
}

pub type ProxyResult<T> = Result<T, ProxyError>;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    fn all_variants() -> Vec<ProxyError> {
        vec![
            ProxyError::Unauthorized,
            ProxyError::TokenExpired("2026-01-01T00:00:00Z".into()),
            ProxyError::Forbidden("nope".into()),
            ProxyError::IdempotencyMismatch,
            ProxyError::JournalConflict,
            ProxyError::JournalFull,
            ProxyError::NotAllowed,
            ProxyError::BadRequest("bad".into()),
            ProxyError::RateLimited {
                retry_after: std::time::Duration::from_secs(5),
            },
            ProxyError::DailyQuotaExceeded {
                retry_after: std::time::Duration::from_secs(3600),
            },
            ProxyError::Upstream {
                status: StatusCode::CONFLICT,
                message: "conflict".into(),
            },
            ProxyError::UpstreamUnreachable("timed out".into()),
            ProxyError::PinMismatch,
            ProxyError::Internal(anyhow::anyhow!("config path /etc/secrets")),
        ]
    }

    #[test]
    fn every_variant_maps_to_a_status_and_a_kind() {
        let expected = [
            (StatusCode::UNAUTHORIZED, "unauthorized"),
            (StatusCode::UNAUTHORIZED, "token_expired"),
            (StatusCode::FORBIDDEN, "forbidden"),
            (StatusCode::UNPROCESSABLE_ENTITY, "idempotency_mismatch"),
            (StatusCode::CONFLICT, "journal_conflict"),
            (StatusCode::INSUFFICIENT_STORAGE, "journal_full"),
            (StatusCode::FORBIDDEN, "not_allowed"),
            (StatusCode::BAD_REQUEST, "bad_request"),
            (StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
            (StatusCode::TOO_MANY_REQUESTS, "daily_quota_exceeded"),
            (StatusCode::CONFLICT, "upstream_error"),
            (StatusCode::BAD_GATEWAY, "upstream_unreachable"),
            (StatusCode::BAD_GATEWAY, "pin_mismatch"),
            (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        ];
        for (err, (status, kind)) in all_variants().into_iter().zip(expected) {
            assert_eq!(err.status(), status, "{err}");
            assert_eq!(err.kind(), kind, "{err}");
        }
    }

    #[tokio::test]
    async fn errors_render_in_the_envelope_unifi_clients_already_parse() {
        let res = ProxyError::Forbidden("token may not do that".into()).into_response();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["message"], "token may not do that");
    }

    #[tokio::test]
    async fn internal_errors_do_not_tell_the_client_what_went_wrong() {
        let res = ProxyError::Internal(anyhow::anyhow!("api_key=hunter2 at /etc/secrets"))
            .into_response();
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(text.contains("internal proxy error"));
        assert!(!text.contains("hunter2") && !text.contains("/etc/secrets"));
    }

    #[test]
    fn an_anyhow_error_converts_into_the_internal_variant() {
        let err: ProxyError = anyhow::anyhow!("boom").into();
        assert_eq!(err.kind(), "internal");
    }

    #[tokio::test]
    async fn a_throttled_response_says_when_to_come_back() {
        let res = ProxyError::RateLimited {
            retry_after: std::time::Duration::from_millis(2500),
        }
        .into_response();
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        // 2.5s rounds *up*: a Retry-After that undershoots teaches clients to
        // retry into another 429.
        assert_eq!(res.headers().get("retry-after").unwrap(), "3");

        // Errors without a knowable wait must not grow the header.
        let res = ProxyError::Unauthorized.into_response();
        assert!(res.headers().get("retry-after").is_none());
    }

    #[test]
    fn the_wait_never_rounds_down_to_an_instant_retry() {
        let err = ProxyError::RateLimited {
            retry_after: std::time::Duration::from_millis(1),
        };
        assert_eq!(err.retry_after_seconds(), Some(1));
        assert_eq!(err.retry_after(), Some(std::time::Duration::from_millis(1)));
        assert_eq!(ProxyError::NotAllowed.retry_after_seconds(), None);
    }
}
