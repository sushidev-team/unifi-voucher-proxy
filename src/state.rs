use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use axum::extract::{ConnectInfo, FromRequestParts, MatchedPath};
use axum::http::request::Parts;
use time::OffsetDateTime;

use crate::audit::AuditSink;
use crate::auth::{token_from_headers, Authenticator};
use crate::config::{AttributionConfig, Config, Limits, Scope, TokenConfig};
use crate::error::ProxyError;
use crate::graphql::{self, ProxySchema};
use crate::idempotency::IdempotencyCache;
use crate::metrics::Metrics;
use crate::policy::Ceilings;
use crate::quota::VoucherQuota;
use crate::ratelimit::RateLimits;
use crate::ready::Readiness;
use crate::upstream::Upstream;

/// Everything a SIGHUP can replace.
///
/// Grouped into one struct so a reload swaps a single pointer: a request either
/// sees the whole old configuration or the whole new one, never a token list
/// from one and limits from the other.
pub struct Live {
    pub auth: Authenticator,
    /// One upstream client per configured controller, by name.
    upstreams: HashMap<String, Upstream>,
    /// Where a token without an explicit `controller` field goes.
    default_controller: String,
    pub limits: Limits,
    pub rate: RateLimits,
    pub voucher_quota: VoucherQuota,
    pub attribution: AttributionConfig,
    /// Stored create responses for `Idempotency-Key` replays. Reset by a
    /// reload, which turns a replay into an ordinary create — the safe
    /// direction to degrade in.
    pub idempotency: IdempotencyCache,
    /// Where audit records go beyond the log stream. In `Live` so a reload
    /// can repoint the file or webhook without a restart.
    pub audit: AuditSink,
    pub token_count: usize,
}

impl Live {
    pub fn build(cfg: &Config) -> Result<Self> {
        let mut upstreams = HashMap::new();
        for c in cfg.controller_list() {
            upstreams.insert(
                c.effective_name().to_string(),
                Upstream::new(c, cfg.server.upstream_timeout)?,
            );
        }
        // `Config::load` refuses this shape; it can only be reached by
        // constructing a `Config` by hand.
        if upstreams.is_empty() {
            anyhow::bail!("no controller configured");
        }
        Ok(Self {
            auth: Authenticator::new(&cfg.tokens)?,
            upstreams,
            default_controller: cfg.default_controller_name().to_string(),
            limits: cfg.limits.clone(),
            rate: RateLimits::from_config(cfg),
            voucher_quota: VoucherQuota::from_config(cfg),
            attribution: cfg.attribution.clone(),
            idempotency: IdempotencyCache::default(),
            audit: AuditSink::from_config(&cfg.audit)?,
            token_count: cfg.tokens.len(),
        })
    }

    /// The upstream a token's requests go to.
    ///
    /// Load-time validation guarantees every token references a configured
    /// controller, so the error path here is a hand-built `Config` drifting
    /// from its `Live` — reported rather than panicked on, because this runs
    /// on every request.
    pub fn upstream_for(&self, token: &TokenConfig) -> Result<&Upstream, ProxyError> {
        let name = token
            .controller
            .as_deref()
            .unwrap_or(&self.default_controller);
        self.upstreams.get(name).ok_or_else(|| {
            ProxyError::Internal(anyhow::anyhow!(
                "token '{}' references controller '{name}', which is not configured",
                token.name
            ))
        })
    }

    /// Every configured upstream, by controller name.
    pub fn upstreams(&self) -> &HashMap<String, Upstream> {
        &self.upstreams
    }

    /// The controller name a token's requests are routed under.
    pub fn controller_name_for<'a>(&'a self, token: &'a TokenConfig) -> &'a str {
        token
            .controller
            .as_deref()
            .unwrap_or(&self.default_controller)
    }
}

pub struct AppState {
    /// Read on every request; swapped wholesale on reload. `ArcSwap` keeps the
    /// read path lock-free, which matters because it is on every request while
    /// writes happen only on SIGHUP.
    live: ArcSwap<Live>,
    pub schema: ProxySchema,
    pub metrics: Metrics,
    /// Cached upstream reachability, backing `/readyz`. Lives here rather
    /// than in [`Live`] so a reload does not throw the cache away.
    pub readiness: Readiness,
    /// Where to re-read on SIGHUP. `None` when the config came from the
    /// environment alone, in which case there is nothing to re-read.
    pub config_path: Option<PathBuf>,
}

pub type SharedState = Arc<AppState>;

impl AppState {
    pub fn new(cfg: &Config) -> Result<SharedState> {
        Self::with_path(cfg, None)
    }

    pub fn with_path(cfg: &Config, config_path: Option<PathBuf>) -> Result<SharedState> {
        Ok(Arc::new(Self {
            live: ArcSwap::from_pointee(Live::build(cfg)?),
            schema: graphql::schema(),
            metrics: Metrics::default(),
            readiness: Readiness::default(),
            config_path,
        }))
    }

    pub fn live(&self) -> arc_swap::Guard<Arc<Live>> {
        self.live.load()
    }

    /// Re-reads the config file and swaps in the result.
    ///
    /// A bad config leaves the running configuration untouched: a typo in a
    /// token entry must not be able to take a working proxy down, so the error
    /// is reported and the old `Live` keeps serving.
    pub fn reload(&self) -> Result<usize> {
        let path = self
            .config_path
            .as_deref()
            .context("no config file to reload — this proxy was configured from the environment")?;
        let cfg =
            Config::load(Some(path)).context("reload rejected, keeping the previous config")?;
        let live = Live::build(&cfg).context("reload rejected, keeping the previous config")?;
        let count = live.token_count;
        self.live.store(Arc::new(live));
        Ok(count)
    }
}

/// An authenticated client, resolved from the request's token.
///
/// Extracting this type is what enforces authentication; a handler that takes a
/// `Caller` cannot be reached anonymously.
#[derive(Clone)]
pub struct Caller {
    pub token: Arc<TokenConfig>,
    pub ceilings: Ceilings,
}

impl Caller {
    pub fn name(&self) -> &str {
        &self.token.name
    }

    pub fn require_scope(&self, scope: Scope) -> Result<(), ProxyError> {
        if self.token.has_scope(scope) {
            Ok(())
        } else {
            Err(ProxyError::Forbidden(format!(
                "token '{}' does not carry the {} scope",
                self.token.name,
                scope.as_str()
            )))
        }
    }

    /// Spends one unit of the caller's quota.
    ///
    /// Charged per *upstream call* rather than per HTTP request, because a
    /// single GraphQL document can ask for several.
    ///
    /// Spent once the caller is known to be allowed to attempt the operation,
    /// which is deliberately *before* anything parses client-supplied data: the
    /// quota bounds load on the console, but it also has to bound the work a
    /// caller can make the proxy itself do. Scope and site refusals stay free —
    /// they are constant-time lookups, and charging for them would punish a
    /// client for a misconfiguration it cannot see.
    pub fn charge(&self, live: &Live, action: &str) -> Result<(), ProxyError> {
        match live.rate.check(&self.token) {
            Ok(()) => Ok(()),
            Err(retry_after) => {
                live.audit.rejected(action, "rate_limited", 429);
                Err(ProxyError::RateLimited { retry_after })
            }
        }
    }

    /// Charges `count` vouchers against the caller's daily budget.
    ///
    /// Charged after policy has validated the request (so the count is real)
    /// and before the upstream call (so an over-quota request never reaches
    /// the console). The caller of this is responsible for refunding when the
    /// upstream create then fails.
    pub fn charge_vouchers(&self, live: &Live, count: u32, action: &str) -> Result<(), ProxyError> {
        match live
            .voucher_quota
            .try_charge(&self.token, count, OffsetDateTime::now_utc())
        {
            Ok(()) => Ok(()),
            Err(retry_after) => {
                live.audit.rejected(action, "daily_quota_exceeded", 429);
                Err(ProxyError::DailyQuotaExceeded { retry_after })
            }
        }
    }

    pub fn require_site(&self, site: &str) -> Result<(), ProxyError> {
        if self.token.allows_site(site) {
            Ok(())
        } else {
            Err(ProxyError::Forbidden(format!(
                "token '{}' is not allowed to use site '{}'",
                self.token.name, site
            )))
        }
    }

    /// For `revoke_own_only` tokens: the fetched voucher must carry this
    /// token's attribution stamp.
    ///
    /// A voucher with no name, or a name stamped by someone else — another
    /// token, or an admin working in the console directly — is refused. The
    /// stamp includes its delimiter, so `reception` can never pass for
    /// `reception-2`.
    pub fn require_voucher_ownership(
        &self,
        voucher_body: &serde_json::Value,
    ) -> Result<(), ProxyError> {
        let prefix = crate::policy::stamp_prefix(&self.token.name);
        let owned = crate::model::single_voucher(voucher_body)
            .and_then(|v| v.name)
            .is_some_and(|name| name.starts_with(&prefix));
        if owned {
            Ok(())
        } else {
            Err(ProxyError::Forbidden(format!(
                "token '{}' may only revoke vouchers it created itself",
                self.token.name
            )))
        }
    }
}

impl FromRequestParts<SharedState> for Caller {
    type Rejection = ProxyError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SharedState,
    ) -> Result<Self, Self::Rejection> {
        let live = state.live();

        // Charged before the token is even read. Verifying a wrong token runs
        // Argon2 against every configured hash and is deliberately never
        // cached, so without this an unauthenticated caller decides how much
        // CPU this machine spends.
        //
        // The peer address only reaches here when the server was started with
        // `into_make_service_with_connect_info`; absent it, there is no key to
        // count against and the limit is skipped rather than guessed at.
        if let Some(ConnectInfo(peer)) = parts.extensions.get::<ConnectInfo<std::net::SocketAddr>>()
        {
            if let Err(retry_after) = live.rate.check_ip(peer.ip()) {
                live.audit
                    .rejected(parts.uri.path(), "ip_rate_limited", 429);
                state
                    .metrics
                    .record_request("-", matched_route(parts), "ip_rate_limited");
                return Err(ProxyError::RateLimited { retry_after });
            }
        }

        let Some(presented) = token_from_headers(&parts.headers) else {
            live.audit.rejected(parts.uri.path(), "missing_token", 401);
            state
                .metrics
                .record_request("-", matched_route(parts), "missing_token");
            return Err(ProxyError::Unauthorized);
        };

        let Some(token) = live.auth.authenticate(presented) else {
            live.audit.rejected(parts.uri.path(), "unknown_token", 401);
            state
                .metrics
                .record_request("-", matched_route(parts), "unknown_token");
            return Err(ProxyError::Unauthorized);
        };

        // Checked per request, so a token stops working the moment it lapses
        // rather than at the next restart.
        if let Some(expiry) = token.expires_at {
            let now = OffsetDateTime::now_utc();
            if token.is_expired_at(now) {
                live.audit.rejected(parts.uri.path(), "token_expired", 401);
                state
                    .metrics
                    .record_request(&token.name, matched_route(parts), "token_expired");
                return Err(ProxyError::TokenExpired(
                    expiry
                        .format(&time::format_description::well_known::Rfc3339)
                        .unwrap_or_else(|_| "an earlier date".to_string()),
                ));
            }
        }

        let ceilings = Ceilings {
            max_vouchers: token.effective_max_vouchers(&live.limits),
            max_validity_minutes: token.effective_max_validity(&live.limits),
        };
        Ok(Caller { token, ceilings })
    }
}

/// The route pattern a request matched, e.g.
/// `/proxy/network/integration/v1/sites/{site}/hotspot/vouchers`.
///
/// Deliberately not `uri.path()`. The raw path carries caller-chosen site and
/// voucher ids, and three of the call sites below record *before* the caller is
/// authenticated — so using it as a metrics label lets anyone who can reach the
/// port grow the map by one entry per request, for as long as they care to. The
/// route table has a handful of entries; that is the cardinality this label is
/// supposed to have, and what [`Metrics`](crate::metrics::Metrics) documents.
///
/// The audit log keeps the real path: a log line is not a map, and knowing
/// which site id someone probed is the point of an audit trail.
fn matched_route(parts: &Parts) -> &str {
    parts
        .extensions
        .get::<MatchedPath>()
        .map_or("unmatched", MatchedPath::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ControllerConfig, ServerConfig, TlsConfig};
    use crate::secret::Secret;

    const HASH: &str =
        "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHR2YWx1ZQ$aGFzaHZhbHVlaGVyZWFiY2RlZmdoaWprbG1ub3A";

    fn token(controller: Option<&str>) -> TokenConfig {
        TokenConfig {
            name: "t".into(),
            hash: HASH.into(),
            sites: vec!["*".into()],
            scopes: vec![Scope::SitesRead],
            max_vouchers_per_request: None,
            max_validity_minutes: None,
            rate_limit_per_minute: None,
            max_vouchers_per_day: None,
            controller: controller.map(str::to_string),
            revoke_own_only: false,
            expires_at: None,
        }
    }

    fn config() -> Config {
        Config {
            server: ServerConfig::default(),
            controller: Some(ControllerConfig {
                name: None,
                host: "https://10.0.0.1".into(),
                api_key: Secret::new("k"),
                api_key_env: None,
                tls: TlsConfig::default(),
            }),
            controllers: Vec::new(),
            limits: Limits::default(),
            attribution: Default::default(),
            audit: Default::default(),
            tokens: vec![token(None)],
        }
    }

    #[test]
    fn tokens_resolve_to_the_default_controller_when_they_name_none() {
        let live = Live::build(&config()).unwrap();
        assert!(live.upstream_for(&token(None)).is_ok());
        assert_eq!(live.controller_name_for(&token(None)), "default");
        assert_eq!(live.upstreams().len(), 1);
    }

    /// `Config::load` refuses a token that names an unknown controller, so this
    /// can only happen to a hand-built `Config` — and even then it must be an
    /// error on the request, not a panic in the proxy.
    #[test]
    fn a_token_pointing_at_a_missing_controller_is_an_internal_error() {
        let live = Live::build(&config()).unwrap();
        let err = live.upstream_for(&token(Some("gone"))).unwrap_err();
        assert_eq!(err.kind(), "internal");
        assert_eq!(live.controller_name_for(&token(Some("gone"))), "gone");
    }

    #[test]
    fn a_config_without_controllers_cannot_build_a_live() {
        let mut cfg = config();
        cfg.controller = None;
        let err = match Live::build(&cfg) {
            Err(e) => e,
            Ok(_) => panic!("a Live without controllers must not build"),
        };
        assert!(err.to_string().contains("no controller configured"));
    }
}
