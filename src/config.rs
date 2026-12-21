use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use figment::providers::{Env, Format, Toml};
use figment::Figment;
use serde::{Deserialize, Deserializer, Serialize};
use time::OffsetDateTime;

use crate::secret::Secret;

/// The proxy's whole configuration. Loaded from a TOML file, then overlaid with
/// `UVP_*` environment variables so secrets can stay out of the file entirely
/// (`UVP_CONTROLLER__API_KEY=...` is the common deployment shape).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    /// The single-controller form. Most deployments have exactly one console,
    /// and this is the shape every existing config uses.
    #[serde(default)]
    pub controller: Option<ControllerConfig>,
    /// The multi-controller form: several consoles behind one proxy, each with
    /// its own name that tokens refer to. Mutually exclusive with
    /// `[controller]`.
    #[serde(default)]
    pub controllers: Vec<ControllerConfig>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub attribution: AttributionConfig,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub journal: crate::journal::JournalConfig,
    /// Callers allowed through. An empty list is refused at startup — a proxy
    /// that trusts everyone is worse than no proxy.
    #[serde(default)]
    pub tokens: Vec<TokenConfig>,
    /// Shared app configuration, assigned to tokens by id.
    #[serde(default)]
    pub client_profiles: Vec<crate::client_config::ClientProfile>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    /// TLS for the client-facing listener.
    ///
    /// Without it the proxy serves plain HTTP and the client tokens travel the
    /// LAN unencrypted — acceptable behind a TLS-terminating reverse proxy,
    /// questionable anywhere else. Point these at a PEM certificate chain and
    /// key to make the listener itself speak HTTPS.
    #[serde(default)]
    pub tls: Option<ServerTlsConfig>,
    /// Explicit exception only for a private transport behind a TLS terminator.
    #[serde(default)]
    pub behind_https_proxy: bool,
    /// Origins allowed to call this proxy from a browser, e.g.
    /// `["https://vouchers.example.com"]`. `["*"]` allows any origin.
    ///
    /// Empty (the default) means no CORS headers are sent at all and browser
    /// cross-origin calls fail — the right default for a security component,
    /// since most clients are apps, not web pages.
    #[serde(default)]
    pub cors_allowed_origins: Vec<String>,
    /// How long an upstream call may take before the proxy gives up.
    #[serde(default = "default_timeout", deserialize_with = "parse_timeout")]
    pub upstream_timeout: Duration,
    /// Largest request body accepted from a client, in bytes.
    #[serde(default = "default_body_limit")]
    pub max_body_bytes: usize,
    /// Where to serve Prometheus metrics, on a listener of their own.
    ///
    /// Unset means the endpoint does not exist at all, which is the default:
    /// the labels carry token names, and those are chosen to identify devices,
    /// so the exposition is an inventory of the premises. Giving it its own
    /// socket means the decision of who may read it is a bind address and a
    /// published port, not another credential — and it keeps the client token
    /// system to the four voucher scopes it has today.
    ///
    /// In a container, bind `0.0.0.0` here and publish it narrowly, e.g.
    /// `127.0.0.1:9090:9090`, so it never faces the network the clients are on.
    #[serde(default)]
    pub metrics_bind: Option<SocketAddr>,
    /// Serve the GraphiQL explorer at `GET /graphql`.
    ///
    /// Off by default. The page is inert client-side HTML and carries no
    /// credentials of its own, but a security component should not put an
    /// unrequested interactive console on the network.
    #[serde(default)]
    pub graphql_playground: bool,
}

/// TLS material for the client-facing listener.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerTlsConfig {
    /// PEM file with the server certificate, leaf first, chain after.
    pub cert_file: PathBuf,
    /// PEM file with the matching private key.
    pub key_file: PathBuf,
    /// When present, require a client certificate from this dedicated device CA.
    #[serde(default)]
    pub client_ca_file: Option<PathBuf>,
}

/// Ties created vouchers back to the token that created them.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttributionConfig {
    /// Prefix every created voucher's name with the creating token's name, so
    /// `Guest` from `reception-iphone` arrives at the controller as
    /// `[reception-iphone] Guest`. That makes the console's own voucher list
    /// answer "who issued this" without consulting the audit log, and is what
    /// the per-token `revoke_own_only` check reads.
    #[serde(default)]
    pub stamp_token_name: bool,
}

/// Where audit records go, beyond the log stream they always reach.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// Append every audit record to this file as one JSON object per line.
    ///
    /// The log stream still receives everything; this exists because container
    /// log rotation silently eats the audit trail, and "what did that app do
    /// months ago" is the question this proxy exists to answer.
    #[serde(default)]
    pub file: Option<PathBuf>,
    /// Persist audit events for SQL queries. Independent of the JSONL sink.
    #[serde(default)]
    pub sqlite: Option<PathBuf>,
    /// Optional cleanup for the SQLite event history only.
    #[serde(default)]
    pub retention_days: Option<u16>,
    /// Rotate the audit file once it exceeds this many bytes.
    #[serde(default = "default_rotate_max_bytes")]
    pub rotate_max_bytes: u64,
    /// How many rotated files to keep (`audit.jsonl.1` … `.N`).
    #[serde(default = "default_rotate_keep")]
    pub rotate_keep: u32,
    /// POST security-relevant audit records to an HTTP endpoint as they happen.
    #[serde(default)]
    pub webhook: Option<WebhookConfig>,
}

/// Push notification for the audit events an operator wants to hear about
/// rather than grep for.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    /// Where to POST. Each matching record becomes one JSON request body.
    pub url: String,
    /// Which outcomes to send. The default is the security-relevant set:
    /// failed authentication, throttling, quota exhaustion, certificate
    /// mismatches and unreachable controllers.
    #[serde(default = "default_webhook_events")]
    pub events: Vec<String>,
    /// Ceiling on webhook posts per minute. A flood of failed logins must not
    /// become a flood of outbound requests; beyond this, records are counted
    /// as dropped rather than sent.
    #[serde(default = "default_webhook_rate")]
    pub max_per_minute: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerConfig {
    /// Name tokens refer to this controller by. Required in `[[controllers]]`;
    /// in the single `[controller]` form it defaults to `default`.
    #[serde(default)]
    pub name: Option<String>,
    /// Controller root, e.g. `https://192.168.1.1`. Scheme optional.
    pub host: String,
    /// The full-control UniFi Integration API key. This is the value the whole
    /// project exists to keep off end-user devices.
    #[serde(default)]
    pub api_key: Secret,
    /// Name of an environment variable to read the key from instead.
    ///
    /// `UVP_CONTROLLER__API_KEY` covers the single-controller form, but the
    /// environment overlay cannot address entries of a list — so each
    /// `[[controllers]]` entry can name its own variable here.
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default)]
    pub tls: TlsConfig,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// SHA-256 fingerprint(s) of the controller's leaf certificate, hex encoded
    /// (colons and `sha256:` prefix are tolerated). When set, the presented
    /// certificate must match one of them — this is how you get a trustworthy
    /// channel to a box that ships a self-signed cert.
    ///
    /// Accepts a single string or a list. A list is for the cases where one
    /// console legitimately answers with more than one certificate — UniFi OS
    /// serves a different leaf depending on the name it is reached by, and a
    /// planned rotation means both the old and the new one are valid for a
    /// while. Every entry is still an exact pin; a list widens *which* certs
    /// are accepted, never *whether* they are checked.
    #[serde(default, deserialize_with = "one_or_many")]
    pub fingerprint_sha256: Option<Vec<String>>,
    /// Accept any certificate. Requires no fingerprint to be set and is loudly
    /// warned about on every startup; provided only so first-run setup can
    /// discover the fingerprint.
    #[serde(default)]
    pub insecure_skip_verify: bool,
    /// Suppress the per-start warning that `insecure_skip_verify` prints.
    ///
    /// The check stays off either way — this only silences the reminder, for an
    /// operator who has weighed the risk and does not want it in the log on
    /// every restart. It does nothing unless `insecure_skip_verify` is on.
    #[serde(default)]
    pub silence_insecure_warning: bool,
    /// Permit an `http://` controller URL, i.e. no TLS at all.
    ///
    /// A UniFi console always speaks HTTPS, so this exists for one shape only:
    /// a TLS-terminating sidecar on the loopback interface. Without it a
    /// plaintext host is refused at startup, because the whole point of the
    /// proxy is that the full-control API key never travels in the clear.
    #[serde(default)]
    pub allow_plaintext: bool,
}

/// Accepts either `fingerprint_sha256 = "abc…"` or `fingerprint_sha256 = ["abc…", "def…"]`.
///
/// The single-string form is what every existing config and the README use, so
/// it stays the documented shape; the list is an additive convenience.
fn one_or_many<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    // `#[serde(default)]` on the field already handles a missing key, so this
    // is only ever called for a value that is present: it has to describe the
    // two shapes one can take, not the absence.
    Ok(Some(match OneOrMany::deserialize(d)? {
        OneOrMany::One(s) => vec![s],
        OneOrMany::Many(v) => v,
    }))
}

impl ControllerConfig {
    /// Whether the configured host disables TLS outright. An absent scheme
    /// means https, so only an explicit `http://` counts.
    pub fn is_plaintext(&self) -> bool {
        self.host.trim().to_ascii_lowercase().starts_with("http://")
    }

    /// The name tokens and log lines refer to this controller by.
    pub fn effective_name(&self) -> &str {
        self.name.as_deref().unwrap_or("default")
    }
}

/// Ceilings applied to every request, before any per-token override.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default = "default_max_vouchers")]
    pub max_vouchers_per_request: u32,
    #[serde(default = "default_max_validity")]
    pub max_validity_minutes: u64,
    /// Requests per minute per token. `0` disables rate limiting.
    #[serde(default = "default_rate_limit")]
    pub rate_limit_per_minute: u32,
    /// Requests per minute per client IP, charged *before* authentication.
    ///
    /// Verifying a token costs a full Argon2 hash against every configured
    /// token, and a wrong token is never cached — so without this an
    /// unauthenticated caller can spend the machine's CPU at will. `0` disables
    /// it, which is right only when something in front already limits by
    /// source. Note the counter keys on the peer address: behind a reverse
    /// proxy every client shares one, so let that proxy do this instead.
    #[serde(default = "default_pre_auth_rate_limit")]
    pub rate_limit_per_ip_per_minute: u32,
    /// Vouchers a token may create per UTC day. `0` disables the quota.
    ///
    /// The per-minute rate limit bounds *load*; this bounds *damage*: a
    /// compromised device that stays under the rate limit can still mint
    /// vouchers all day, and this is the ceiling that stops it. Counted in
    /// memory, so a restart or config reload starts the day afresh.
    #[serde(default)]
    pub max_vouchers_per_day: u32,
    /// Stable SQLite ledger for daily ceilings. Never holds credentials.
    #[serde(default)]
    pub quota_sqlite: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenConfig {
    /// Label used in audit logs. Never secret; make it identify the device.
    pub name: String,
    /// Argon2id PHC string produced by `unifi-voucher-proxy hash-token`.
    pub hash: String,
    /// Site ids this token may touch. `["*"]` means every site.
    #[serde(default = "default_sites")]
    pub sites: Vec<String>,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<Scope>,
    pub max_vouchers_per_request: Option<u32>,
    pub max_validity_minutes: Option<u64>,
    pub rate_limit_per_minute: Option<u32>,
    pub max_vouchers_per_day: Option<u32>,

    /// Which controller this token talks to, by name.
    ///
    /// Optional with a single controller; required — and checked at load — as
    /// soon as `[[controllers]]` lists more than one, because defaulting would
    /// silently point a token at a console it was never meant for.
    #[serde(default)]
    pub controller: Option<String>,
    /// Id of the shared configuration this token receives.
    #[serde(default)]
    pub client_profile: Option<String>,

    /// Restrict this token to revoking only vouchers it created itself.
    ///
    /// Enforced through the attribution stamp, so it requires
    /// `attribution.stamp_token_name = true`: before a delete goes upstream the
    /// voucher is fetched and its name must carry this token's stamp.
    #[serde(default)]
    pub revoke_own_only: bool,

    /// When this token stops working, as an RFC-3339 timestamp
    /// (`2027-03-01T00:00:00Z`). Absent means it never expires.
    ///
    /// Expiry is checked per request rather than at startup, so a long-running
    /// proxy stops honouring a token the moment it lapses — no restart needed.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
}

/// What a token may do.
///
/// The wire names are spelled explicitly rather than derived: they appear in
/// user-written config files, in `check-config` output and in GraphQL
/// responses, so they are API surface and must not drift with a serde rename
/// convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum Scope {
    /// List sites. Needed by clients that let the user pick one.
    #[serde(rename = "sites:read")]
    SitesRead,
    /// List existing vouchers.
    #[serde(rename = "vouchers:read")]
    VouchersRead,
    /// Create new vouchers.
    #[serde(rename = "vouchers:create")]
    VouchersCreate,
    /// Delete (revoke) vouchers.
    #[serde(rename = "vouchers:revoke")]
    VouchersRevoke,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::SitesRead => "sites:read",
            Scope::VouchersRead => "vouchers:read",
            Scope::VouchersCreate => "vouchers:create",
            Scope::VouchersRevoke => "vouchers:revoke",
        }
    }
}

impl TokenConfig {
    pub fn allows_site(&self, site: &str) -> bool {
        self.sites.iter().any(|s| s == "*" || s == site)
    }

    pub fn has_scope(&self, scope: Scope) -> bool {
        self.scopes.contains(&scope)
    }

    /// Whether the token has lapsed as of [now].
    ///
    /// `now` is passed in rather than read from the clock so the behaviour can
    /// be tested at chosen instants instead of by sleeping.
    pub fn is_expired_at(&self, now: OffsetDateTime) -> bool {
        self.expires_at.is_some_and(|t| now >= t)
    }

    /// How long until it lapses; `None` when it never does, negative when it
    /// already has.
    pub fn expires_in(&self, now: OffsetDateTime) -> Option<time::Duration> {
        self.expires_at.map(|t| t - now)
    }

    /// Effective ceiling: a token may tighten a global limit but never raise it.
    pub fn effective_max_vouchers(&self, global: &Limits) -> u32 {
        self.max_vouchers_per_request
            .map_or(global.max_vouchers_per_request, |v| {
                v.min(global.max_vouchers_per_request)
            })
    }

    pub fn effective_max_validity(&self, global: &Limits) -> u64 {
        self.max_validity_minutes
            .map_or(global.max_validity_minutes, |v| {
                v.min(global.max_validity_minutes)
            })
    }

    pub fn effective_rate_limit(&self, global: &Limits) -> u32 {
        match (self.rate_limit_per_minute, global.rate_limit_per_minute) {
            (Some(t), 0) => t,
            (Some(t), g) => t.min(g),
            (None, g) => g,
        }
    }

    /// Effective daily voucher ceiling, `0` meaning unlimited. Same shape as
    /// the rate limit: a token may set its own when the global is off, and may
    /// tighten but never widen one that is on.
    pub fn effective_max_vouchers_per_day(&self, global: &Limits) -> u32 {
        match (self.max_vouchers_per_day, global.max_vouchers_per_day) {
            (Some(t), 0) => t,
            (Some(t), g) => t.min(g),
            (None, g) => g,
        }
    }
}

fn default_bind() -> SocketAddr {
    "127.0.0.1:8080"
        .parse()
        .expect("valid default bind address")
}
fn parse_timeout<'de, D: Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
    let duration = String::deserialize(d)?
        .parse::<jiff::SignedDuration>()
        .map_err(serde::de::Error::custom)?;
    duration.try_into().map_err(serde::de::Error::custom)
}

fn default_timeout() -> Duration {
    Duration::from_secs(15)
}
fn default_body_limit() -> usize {
    64 * 1024
}
fn default_max_vouchers() -> u32 {
    10
}
fn default_max_validity() -> u64 {
    60 * 24 * 30 // 30 days
}
/// Generous next to the per-token default of 60: this is a flood stop, not a
/// quota, and it must not bite a client that is behaving.
fn default_pre_auth_rate_limit() -> u32 {
    120
}

fn default_rate_limit() -> u32 {
    60
}
fn default_rotate_max_bytes() -> u64 {
    32 * 1024 * 1024
}
fn default_rotate_keep() -> u32 {
    3
}
/// The outcomes an operator wants pushed rather than grepped for: failed
/// authentication, throttling, quota exhaustion, and a controller that is
/// unreachable or — worst of all — presenting the wrong certificate.
fn default_webhook_events() -> Vec<String> {
    [
        "unknown_token",
        "token_expired",
        "ip_rate_limited",
        "rate_limited",
        "daily_quota_exceeded",
        "forbidden",
        "pin_mismatch",
        "upstream_unreachable",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}
fn default_webhook_rate() -> u32 {
    30
}
fn default_sites() -> Vec<String> {
    vec!["*".to_string()]
}
fn default_scopes() -> Vec<Scope> {
    vec![
        Scope::SitesRead,
        Scope::VouchersRead,
        Scope::VouchersCreate,
        Scope::VouchersRevoke,
    ]
}

/// Matches the serde field defaults — a hand-built `AuditConfig::default()`
/// must behave like an absent `[audit]` section, not like one full of zeroes.
impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            file: None,
            sqlite: None,
            retention_days: None,
            rotate_max_bytes: default_rotate_max_bytes(),
            rotate_keep: default_rotate_keep(),
            webhook: None,
        }
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            tls: None,
            behind_https_proxy: false,
            cors_allowed_origins: Vec::new(),
            upstream_timeout: default_timeout(),
            max_body_bytes: default_body_limit(),
            metrics_bind: None,
            graphql_playground: false,
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_vouchers_per_request: default_max_vouchers(),
            max_validity_minutes: default_max_validity(),
            rate_limit_per_minute: default_rate_limit(),
            rate_limit_per_ip_per_minute: default_pre_auth_rate_limit(),
            max_vouchers_per_day: 0,
            quota_sqlite: None,
        }
    }
}

impl Config {
    /// Loads TOML (if present) and overlays `UVP_*` env vars. `__` separates
    /// nesting levels, so `UVP_CONTROLLER__API_KEY` sets `controller.api_key`.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let mut figment = Figment::new();
        if let Some(p) = path {
            if !p.exists() {
                bail!("config file not found: {}", p.display());
            }
            figment = figment.merge(Toml::file(p));
        }
        // Moving from [controller] to [[controllers]] must not manufacture a
        // second, partial [controller] from the legacy key environment variable.
        // Named api_key_env references still resolve it below when used.
        let multi_form = figment.find_value("controllers").is_ok();
        let mut ignored = vec![
            "LOG",
            "LOG_FORMAT",
            "CONFIG",
            "HEALTHCHECK_URL",
            "HEALTHCHECK_INSECURE",
        ];
        if multi_form {
            ignored.push("CONTROLLER__API_KEY");
        }
        let mut config: Config = figment
            // UVP_LOG and UVP_LOG_FORMAT steer tracing, not this struct, and
            // `deny_unknown_fields` would otherwise refuse to start with them set.
            .merge(Env::prefixed("UVP_").ignore(&ignored).split("__"))
            .extract()
            .context("invalid configuration")?;
        if config.limits.quota_sqlite.is_none()
            && config
                .tokens
                .iter()
                .any(|t| t.effective_max_vouchers_per_day(&config.limits) > 0)
        {
            let base = path
                .context("daily limits require limits.quota_sqlite when no config file is used")?;
            config.limits.quota_sqlite = Some(base.with_extension("quota.sqlite3"));
        }
        config.resolve_key_env()?;
        config.validate()?;
        Ok(config)
    }

    /// Validate an editable document without requiring its deployment secrets.
    /// Runtime loading still resolves and validates the actual environment.
    pub fn validate_document(text: &str) -> Result<Self> {
        let mut cfg: Self = toml::from_str(text).map_err(|_| {
            anyhow::anyhow!("invalid configuration: check field names and value types")
        })?;
        for c in cfg.controller.iter_mut().chain(cfg.controllers.iter_mut()) {
            if let Some(var) = &c.api_key_env {
                if var.is_empty()
                    || !var.bytes().enumerate().all(|(i, b)| {
                        b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit())
                    })
                {
                    bail!("invalid API key environment variable name");
                }
                c.api_key = Secret::new("<provided by deployment environment>");
            }
        }
        cfg.validate()?;
        for token in &cfg.tokens {
            crate::auth::load_hash_check(&token.hash)?;
        }
        Ok(cfg)
    }

    /// Every configured controller, in a stable order: the single `[controller]`
    /// if present, then the `[[controllers]]` list. Validation guarantees a
    /// loaded config populates exactly one of the two.
    pub fn controller_list(&self) -> Vec<&ControllerConfig> {
        self.controller
            .iter()
            .chain(self.controllers.iter())
            .collect()
    }

    /// The controller a token without an explicit `controller` field talks to.
    pub fn default_controller_name(&self) -> &str {
        self.controller_list()
            .first()
            .map_or("default", |c| c.effective_name())
    }

    /// Fills `api_key` from `api_key_env` where configured. The environment
    /// overlay cannot address entries of the `[[controllers]]` list, so this is
    /// how a multi-controller setup keeps its keys out of the file.
    fn resolve_key_env(&mut self) -> Result<()> {
        for c in self
            .controller
            .iter_mut()
            .chain(self.controllers.iter_mut())
        {
            if let Some(var) = &c.api_key_env {
                let value = std::env::var(var).with_context(|| {
                    format!(
                        "controller '{}': api_key_env names {var}, but it is not set",
                        c.name.as_deref().unwrap_or("default")
                    )
                })?;
                c.api_key = Secret::new(value);
            }
        }
        Ok(())
    }

    fn validate(&self) -> Result<()> {
        match (&self.controller, self.controllers.is_empty()) {
            (Some(_), false) => {
                bail!("set either [controller] or [[controllers]], not both — move the single controller into the list and give it a name")
            }
            (None, true) => {
                bail!("no controller configured — add a [controller] section (or [[controllers]] entries)")
            }
            _ => {}
        }

        let controllers = self.controller_list();
        let multi = controllers.len() > 1;
        let mut names = std::collections::HashSet::new();
        for c in &controllers {
            let name = c.effective_name();
            if self.controller.is_none() && c.name.as_deref().is_none_or(|n| n.trim().is_empty()) {
                bail!("every [[controllers]] entry needs a name — it is how tokens refer to it");
            }
            if !names.insert(name.to_string()) {
                bail!("two controllers are both named '{name}' — names must be unique");
            }
            if c.api_key.is_empty() {
                bail!("controller '{name}': api_key is empty — set it in the config file, via UVP_CONTROLLER__API_KEY, or point api_key_env at a variable");
            }
            Self::validate_controller_tls(c)?;
        }

        if self.tokens.is_empty() {
            bail!("no tokens configured — the proxy would reject every request; add at least one [[tokens]] entry (generate one with `unifi-voucher-proxy hash-token`)");
        }
        for t in &self.tokens {
            if t.name == "-" || t.name.chars().any(char::is_control) {
                bail!("token names must be printable and different from the anonymous label '-'");
            }
            if t.name.trim().is_empty() {
                bail!("every token needs a non-empty name (it is what shows up in the audit log)");
            }
            if !t.hash.starts_with("$argon2") {
                bail!(
                    "token '{}' has a hash that is not an Argon2 PHC string — store the output of `unifi-voucher-proxy hash-token`, not the token itself",
                    t.name
                );
            }
            if t.scopes.is_empty() {
                bail!("token '{}' has no scopes and could do nothing", t.name);
            }
            match &t.controller {
                Some(named) if !names.contains(named.as_str()) => {
                    bail!(
                        "token '{}' names controller '{named}', which is not configured",
                        t.name
                    );
                }
                None if multi => {
                    bail!(
                        "token '{}' does not say which controller it talks to — with more than one configured, every token must name one",
                        t.name
                    );
                }
                _ => {}
            }
            if t.revoke_own_only && !self.attribution.stamp_token_name {
                bail!(
                    "token '{}' sets revoke_own_only, which reads the attribution stamp — set attribution.stamp_token_name = true as well",
                    t.name
                );
            }
            // The stamp is parsed back out of voucher names by prefix, so a
            // bracket inside a token name would make one token's stamp look
            // like part of another's.
            if self.attribution.stamp_token_name && t.name.contains(['[', ']']) {
                bail!(
                    "token '{}' contains brackets, which the attribution stamp uses as delimiters — rename it",
                    t.name
                );
            }
        }

        crate::client_config::validate_profiles(self)?;
        self.validate_server()?;
        self.validate_audit()?;
        self.journal.validate()?;
        Ok(())
    }

    fn validate_controller_tls(c: &ControllerConfig) -> Result<()> {
        let name = c.effective_name();
        let tls = &c.tls;
        if tls.insecure_skip_verify && tls.fingerprint_sha256.is_some() {
            bail!("controller '{name}': set either fingerprint_sha256 or insecure_skip_verify, not both");
        }
        // A plaintext controller URL puts the full-control API key on the wire
        // in the clear, which is precisely what this proxy exists to prevent.
        // Refused unless the operator says otherwise in so many words.
        if c.is_plaintext() && !tls.allow_plaintext {
            bail!(
                "controller '{name}' host is {} — the API key would travel unencrypted. Use https://, or set tls.allow_plaintext = true if a TLS-terminating sidecar on this host is doing the encryption",
                c.host.trim()
            );
        }
        // An empty pin is not a pin. `serve` catches this when it builds the
        // TLS config; catching it here means `check-config` agrees.
        if let Some(fps) = &tls.fingerprint_sha256 {
            if fps.is_empty() {
                bail!("controller '{name}': fingerprint_sha256 is an empty list — remove the key to fall back to WebPKI verification, or put a fingerprint in it");
            }
            for fp in fps {
                crate::tls::normalize_fingerprint(fp).with_context(|| {
                    format!("controller '{name}': fingerprint_sha256 is not usable")
                })?;
            }
        }
        Ok(())
    }

    fn validate_server(&self) -> Result<()> {
        if !self.server.bind.ip().is_loopback()
            && self.server.tls.is_none()
            && !self.server.behind_https_proxy
        {
            bail!("network listeners require server.tls or an isolated transport behind an HTTPS proxy (server.behind_https_proxy)");
        }
        if let Some(tls) = &self.server.tls {
            if tls.client_ca_file.as_ref().is_some_and(|p| !p.is_file()) {
                bail!("server.tls.client_ca_file is not a file");
            }
            for (what, path) in [("cert_file", &tls.cert_file), ("key_file", &tls.key_file)] {
                if !path.is_file() {
                    bail!(
                        "server.tls.{what} does not exist or is not a file: {}",
                        path.display()
                    );
                }
            }
        }
        let origins = &self.server.cors_allowed_origins;
        if origins.iter().any(|o| o == "*") && origins.len() > 1 {
            bail!("server.cors_allowed_origins mixes \"*\" with specific origins — use one or the other");
        }
        for o in origins {
            if o != "*" && !o.starts_with("https://") && !o.starts_with("http://") {
                bail!("server.cors_allowed_origins entry '{o}' is not an origin — it must start with http:// or https://");
            }
        }
        Ok(())
    }

    fn validate_audit(&self) -> Result<()> {
        if let Some(path) = &self.limits.quota_sqlite {
            crate::audit_sqlite::validate_path(path)?;
            if self.audit.file.as_ref() == Some(path) || self.audit.sqlite.as_ref() == Some(path) {
                bail!("limits.quota_sqlite requires a separate database");
            }
        }
        if self
            .audit
            .retention_days
            .is_some_and(|n| !(1..=3650).contains(&n) || self.audit.sqlite.is_none())
        {
            bail!("audit.retention_days requires audit.sqlite and 1 to 3650 days");
        }
        if let Some(path) = &self.audit.sqlite {
            crate::audit_sqlite::validate_path(path)?;
            if self.audit.file.as_ref() == Some(path) {
                bail!("audit.file and audit.sqlite must use different files");
            }
        }
        if self.audit.file.is_some() && self.audit.rotate_max_bytes < 4096 {
            bail!("audit.rotate_max_bytes is below 4096 — rotation that aggressive would spend its time renaming files");
        }
        if let Some(hook) = &self.audit.webhook {
            if !hook.url.starts_with("https://") && !hook.url.starts_with("http://") {
                bail!("audit.webhook.url must be an http(s) URL");
            }
            if hook.events.is_empty() {
                bail!("audit.webhook.events is empty — remove the key to get the default set, or list the outcomes to send");
            }
        }
        Ok(())
    }
}
