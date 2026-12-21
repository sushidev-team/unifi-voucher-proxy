use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tokio::signal;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;

use unifi_voucher_proxy::{auth, config::Config, routes, state::AppState, tls};

#[derive(Parser)]
#[command(
    name = "unifi-voucher-proxy",
    version,
    about = "A scoped, auditable proxy for the UniFi Network Integration API",
    long_about = "Holds your full-control UniFi API key so voucher apps never have to. \
                  Clients get their own tokens, limited to hotspot voucher operations \
                  on the sites you allow."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Guided local setup and maintenance, with review and backup before saving.
    Setup {
        #[arg(short, long, env = "UVP_CONFIG", default_value = "config.toml")]
        config: PathBuf,
    },
    /// Run the proxy (default).
    Serve {
        #[arg(short, long, env = "UVP_CONFIG", default_value = "config.toml")]
        config: PathBuf,
    },
    /// Mint a client token — or hash one you chose yourself — and print the
    /// config snippet for it.
    HashToken {
        /// Label for the token; shows up in every audit line.
        #[arg(short, long, default_value = "client")]
        name: String,

        /// Use this key instead of generating one. Beware: it lands in your
        /// shell history — prefer --stdin.
        #[arg(short, long, conflicts_with = "stdin")]
        token: Option<String>,

        /// Read the key from stdin, so it never appears in the process list or
        /// shell history: `printf %s "$KEY" | unifi-voucher-proxy hash-token --stdin`
        #[arg(long)]
        stdin: bool,

        /// Hash a key that failed the strength check anyway.
        #[arg(long)]
        allow_weak: bool,
    },
    /// Read the controller's TLS certificate fingerprint, for pinning.
    FetchFingerprint {
        /// Controller host, e.g. 192.168.1.1
        #[arg(short = 'H', long, env = "UVP_CONTROLLER__HOST")]
        host: String,
    },
    /// Probe a running instance's /healthz. Exits non-zero when unhealthy —
    /// this is what the container HEALTHCHECK runs, since the image has no shell.
    Healthcheck {
        #[arg(
            long,
            env = "UVP_HEALTHCHECK_URL",
            default_value = "http://127.0.0.1:8080/healthz"
        )]
        url: String,

        /// Skip certificate verification. For probing a listener that serves
        /// `server.tls` with a self-signed certificate over loopback — the
        /// container healthcheck's situation, where the hop never leaves the
        /// machine.
        #[arg(long, env = "UVP_HEALTHCHECK_INSECURE")]
        insecure: bool,
    },
    /// Validate a config file and print what it grants, without starting up.
    CheckConfig {
        #[arg(short, long, env = "UVP_CONFIG", default_value = "config.toml")]
        config: PathBuf,
    },
    /// Probe everything end-to-end: config, every controller's reachability,
    /// its certificate pin, and whether it accepts the API key. Exits non-zero
    /// when something is broken — the first command to run when "it doesn't
    /// work".
    Doctor {
        #[arg(short, long, env = "UVP_CONFIG", default_value = "config.toml")]
        config: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    match Cli::parse().command {
        Some(Command::Setup { config }) => unifi_voucher_proxy::setup::run(
            &config,
            &mut std::io::stdin().lock(),
            &mut std::io::stdout().lock(),
        ),
        Some(Command::HashToken {
            name,
            token,
            stdin,
            allow_weak,
        }) => hash_token(&name, token, stdin, allow_weak),
        Some(Command::FetchFingerprint { host }) => fetch_fingerprint(&host).await,
        Some(Command::Healthcheck { url, insecure }) => healthcheck(&url, insecure).await,
        Some(Command::CheckConfig { config }) => check_config(&config),
        Some(Command::Doctor { config }) => doctor(&config).await,
        Some(Command::Serve { config }) => serve(&config).await,
        None => serve(&PathBuf::from("config.toml")).await,
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_env("UVP_LOG")
        .unwrap_or_else(|_| EnvFilter::new("unifi_voucher_proxy=info,audit=info,warn"));
    let registry = tracing_subscriber::registry().with(filter);
    // Structured output is the right default for a container; a human running
    // it in a terminal gets the readable form.
    if std::env::var("UVP_LOG_FORMAT").as_deref() == Ok("json") {
        registry
            .with(tracing_subscriber::fmt::layer().json())
            .init();
    } else {
        registry.with(tracing_subscriber::fmt::layer()).init();
    }
}

async fn serve(path: &Path) -> Result<()> {
    let cfg = Config::load(Some(path))?;
    warn_about_weak_settings(&cfg);

    // Built with the path, not without: `reload` re-reads this file on SIGHUP,
    // and there is nothing to re-read if the state does not remember where it
    // came from.
    let state = AppState::with_path(&cfg, Some(path.to_path_buf()))?;
    let app = routes::router_with(state.clone(), &cfg.server);

    // With server.tls the listener speaks HTTPS itself; the material is loaded
    // before anything binds so a bad file is a startup error, not a surprise
    // on the first connection.
    let listener_tls = match &cfg.server.tls {
        Some(tls_cfg) => Some(axum_server::tls_rustls::RustlsConfig::from_config(
            std::sync::Arc::new(tls::listener_config(
                &tls_cfg.cert_file,
                &tls_cfg.key_file,
                tls_cfg.client_ca_file.as_deref(),
            )?),
        )),
        None => None,
    };

    // Metrics get a socket of their own so that who may read them is a bind
    // address rather than another credential. Absent config, they do not exist.
    if let Some(addr) = cfg.server.metrics_bind {
        let metrics_listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("cannot bind {addr} for metrics"))?;
        let metrics_app = routes::metrics_router(state.clone());
        tracing::info!(bind = %addr, "metrics listening");
        tokio::spawn(async move {
            if let Err(e) = axum::serve(metrics_listener, metrics_app)
                .with_graceful_shutdown(shutdown_signal())
                .await
            {
                tracing::error!("metrics listener stopped: {e}");
            }
        });
    }

    spawn_reload_on_sighup(state.clone());
    let maintenance = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            let live = maintenance.live().clone();
            let result = tokio::task::spawn_blocking(move || live.audit.prune()).await;
            if !matches!(result, Ok(Ok(()))) {
                tracing::error!("audit history cleanup failed");
            }
        }
    });

    let controllers = cfg
        .controller_list()
        .iter()
        .map(|c| format!("{} ({})", c.effective_name(), c.host))
        .collect::<Vec<_>>()
        .join(", ");
    tracing::info!(
        bind = %cfg.server.bind,
        https = listener_tls.is_some(),
        controllers = %controllers,
        tokens = cfg.tokens.len(),
        pinned = cfg
            .controller_list()
            .iter()
            .all(|c| c.tls.fingerprint_sha256.is_some()),
        "unifi-voucher-proxy {} listening",
        env!("CARGO_PKG_VERSION")
    );

    // `into_make_service_with_connect_info` is what puts the peer address in
    // the request extensions; without it the pre-auth rate limit has no key to
    // count against and silently does nothing.
    let make_service = app.into_make_service_with_connect_info::<std::net::SocketAddr>();
    match listener_tls {
        Some(tls_config) => {
            // axum-server drives the TLS listener and has its own shutdown
            // signalling; the same signals as the plain path feed it.
            let handle = axum_server::Handle::new();
            let watcher = handle.clone();
            tokio::spawn(async move {
                shutdown_signal().await;
                watcher.graceful_shutdown(Some(Duration::from_secs(10)));
            });
            axum_server::bind_rustls(cfg.server.bind, tls_config)
                .handle(handle)
                .serve(make_service)
                .await
                .context("server error")
        }
        None => {
            let listener = TcpListener::bind(cfg.server.bind)
                .await
                .with_context(|| format!("cannot bind {}", cfg.server.bind))?;
            axum::serve(listener, make_service)
                .with_graceful_shutdown(shutdown_signal())
                .await
                .context("server error")
        }
    }
}

/// Configuration that works but weakens the guarantees is called out on every
/// start, not silently accepted.
fn warn_about_weak_settings(cfg: &Config) {
    for c in cfg.controller_list() {
        if c.tls.insecure_skip_verify && !c.tls.silence_insecure_warning {
            tracing::warn!(
                controller = c.effective_name(),
                "tls.insecure_skip_verify is on — the connection to the controller is \
                 unauthenticated and an on-path attacker could capture the API key. Run \
                 `unifi-voucher-proxy fetch-fingerprint` and pin the certificate instead."
            );
        }
        if c.tls.allow_plaintext && c.is_plaintext() {
            tracing::warn!(
                controller = c.effective_name(),
                "host is plaintext http:// and allow_plaintext is on — the full-control \
                 API key travels unencrypted. This is only safe if a TLS-terminating sidecar on \
                 this host is doing the encryption."
            );
        }
    }
    if cfg.limits.rate_limit_per_ip_per_minute == 0 {
        tracing::warn!(
            "limits.rate_limit_per_ip_per_minute is 0 — nothing bounds how much Argon2 work an \
             unauthenticated caller can trigger. Leave this on unless something in front of the \
             proxy already limits by source address."
        );
    }
    for t in &cfg.tokens {
        if t.sites.iter().any(|s| s == "*") {
            tracing::warn!(
                token = %t.name,
                "token may use every site on the controller; consider listing site ids explicitly"
            );
        }
    }
}

fn hash_token(
    name: &str,
    custom: Option<String>,
    from_stdin: bool,
    allow_weak: bool,
) -> Result<()> {
    let supplied = match (custom, from_stdin) {
        (Some(t), _) => Some(t),
        (None, true) => {
            use std::io::Read;
            let mut buf = String::new();
            std::io::stdin()
                .read_to_string(&mut buf)
                .context("failed to read the key from stdin")?;
            // Only a trailing newline is stripped; a key may legitimately end
            // in a space, and silently trimming it would break authentication
            // in a way that is miserable to debug.
            Some(buf.trim_end_matches(['\n', '\r']).to_string())
        }
        (None, false) => None,
    };

    let (token, hash, generated) = match supplied {
        Some(t) => {
            match auth::assess_strength(&t) {
                Ok(bits) => tracing::info!("custom key accepted (~{bits:.0} bits of entropy)"),
                Err(why) if allow_weak => {
                    tracing::warn!(
                        "custom key is weak ({why}) — accepted because --allow-weak was given"
                    );
                }
                Err(why) => {
                    anyhow::bail!(
                        "refusing to hash this key: {why}.\n\
                         This key is the only thing between a client and your controller. \
                         Pass --allow-weak to override, or omit --token to have one generated."
                    );
                }
            }
            let hash = auth::hash_token(&t)?;
            (t, hash, false)
        }
        None => {
            let (token, hash) = auth::generate_token()?;
            (token, hash, true)
        }
    };

    println!("Add this to your config.toml:\n");
    println!("[[tokens]]");
    println!("name = \"{name}\"");
    println!("hash = \"{hash}\"");
    println!("sites = [\"*\"]              # replace with explicit site ids where you can");
    println!(
        "scopes = [\"sites:read\", \"vouchers:read\", \"vouchers:create\", \"vouchers:revoke\"]"
    );
    if generated {
        println!("\nGive this token to the client — it is shown once and is not recoverable:\n");
        println!("  {token}\n");
    } else {
        println!("\nOnly the hash is stored. Keep your key wherever you keep your other secrets;");
        println!("it cannot be recovered from the config.\n");
    }
    Ok(())
}

async fn fetch_fingerprint(host: &str) -> Result<()> {
    let base = if host.starts_with("http://") || host.starts_with("https://") {
        host.trim_end_matches('/').to_string()
    } else {
        format!("https://{}", host.trim_end_matches('/'))
    };
    let url = format!("{base}/proxy/network/integration/v1/sites");
    let fp = tls::probe_fingerprint(&url, Duration::from_secs(10)).await?;
    println!("Certificate fingerprint for {base}:\n");
    println!("  {fp}\n");
    println!("Put it in your config.toml:\n");
    println!("[controller.tls]");
    println!("fingerprint_sha256 = \"{fp}\"");
    Ok(())
}

async fn healthcheck(url: &str, insecure: bool) -> Result<()> {
    let tls_cfg = unifi_voucher_proxy::config::TlsConfig {
        insecure_skip_verify: insecure,
        ..Default::default()
    };
    let client = reqwest::Client::builder()
        .tls_backend_preconfigured(tls::client_config(&tls_cfg)?)
        .timeout(Duration::from_secs(5))
        .build()
        .context("failed to build the healthcheck client")?;
    let res = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("{url} is not answering"))?;
    if res.status().is_success() {
        Ok(())
    } else {
        anyhow::bail!("{url} answered HTTP {}", res.status().as_u16())
    }
}

fn tls_summary(c: &unifi_voucher_proxy::config::ControllerConfig) -> String {
    if c.is_plaintext() {
        return "NONE — plaintext http://, the API key travels unencrypted".to_string();
    }
    match (&c.tls.fingerprint_sha256, c.tls.insecure_skip_verify) {
        (Some(fps), _) => match fps.len() {
            1 => format!("pinned to {}", fps[0]),
            n => format!("pinned to any of {n}: {}", fps.join(", ")),
        },
        (None, true) if c.tls.silence_insecure_warning => {
            "INSECURE — certificate not verified (startup warning silenced)".to_string()
        }
        (None, true) => "INSECURE — certificate not verified".to_string(),
        (None, false) => "standard WebPKI verification".to_string(),
    }
}

fn check_config(path: &Path) -> Result<()> {
    let cfg = Config::load(Some(path))?;
    let multi = cfg.controller_list().len() > 1;
    println!("Config OK: {}\n", path.display());
    for c in cfg.controller_list() {
        println!("  controller     {} ({})", c.effective_name(), c.host);
        println!("    tls          {}", tls_summary(c));
    }
    println!("  bind           {}", cfg.server.bind);
    println!(
        "  listener tls   {}",
        match &cfg.server.tls {
            Some(tls) => format!("serving HTTPS with {}", tls.cert_file.display()),
            None => "NONE — plaintext HTTP, client tokens travel unencrypted".to_string(),
        }
    );
    println!(
        "  global limits  {} vouchers/request, {} min validity, {} req/min{}",
        cfg.limits.max_vouchers_per_request,
        cfg.limits.max_validity_minutes,
        cfg.limits.rate_limit_per_minute,
        match cfg.limits.max_vouchers_per_day {
            0 => String::new(),
            n => format!(", {n} vouchers/day"),
        }
    );
    println!(
        "  pre-auth       {}",
        match cfg.limits.rate_limit_per_ip_per_minute {
            0 => "UNLIMITED — an unauthenticated caller can spend Argon2 time freely".to_string(),
            n => format!("{n} req/min per client IP"),
        }
    );
    if cfg.attribution.stamp_token_name {
        println!("  attribution    voucher names carry the creating token's stamp");
    }
    if let Some(file) = &cfg.audit.file {
        println!("  audit file     {}", file.display());
    }
    if let Some(hook) = &cfg.audit.webhook {
        println!(
            "  audit webhook  {} ({} events)",
            hook.url,
            hook.events.len()
        );
    }
    println!("\n  client profiles ({}):", cfg.client_profiles.len());
    for p in &cfg.client_profiles {
        println!(
            "    {} ({}) {:?}, {} presets, custom={}",
            p.id,
            p.name,
            p.interface,
            p.voucher_presets.len(),
            p.allow_custom_vouchers
        );
    }
    println!("\n  tokens ({}):", cfg.tokens.len());
    for t in &cfg.tokens {
        auth::load_hash_check(&t.hash)?;
        if let Some(profile) = &t.client_profile {
            println!("    configuration profile={profile}");
        }
        let controller = if multi {
            format!(
                " controller={}",
                t.controller.as_deref().unwrap_or("default")
            )
        } else {
            String::new()
        };
        println!(
            "    {:<16} sites={:<24} scopes={} (max {} vouchers, {} min, {} req/min{}){}{}",
            t.name,
            t.sites.join(","),
            t.scopes
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(","),
            t.effective_max_vouchers(&cfg.limits),
            t.effective_max_validity(&cfg.limits),
            t.effective_rate_limit(&cfg.limits),
            match t.effective_max_vouchers_per_day(&cfg.limits) {
                0 => String::new(),
                n => format!(", {n}/day"),
            },
            controller,
            if t.revoke_own_only {
                " revoke-own-only"
            } else {
                ""
            },
        );
    }
    Ok(())
}

/// Probes the whole chain the way `serve` would use it, and says what it finds.
///
/// `check-config` answers "is this file coherent"; this answers "will it
/// actually work": every controller is dialled with the configured TLS policy
/// and key, so an unreachable host, a stale certificate pin and a revoked API
/// key each show up as themselves instead of as a mysterious 502 later.
async fn doctor(path: &Path) -> Result<()> {
    let cfg = Config::load(Some(path))?;
    println!("Config OK: {}\n", path.display());

    let mut failures = 0;
    for c in cfg.controller_list() {
        println!("  {} ({})", c.effective_name(), c.host);
        println!("    tls        {}", tls_summary(c));
        let upstream =
            unifi_voucher_proxy::upstream::Upstream::new(c, cfg.server.upstream_timeout)?;
        match upstream.list_sites().await {
            Ok(body) => {
                let sites = unifi_voucher_proxy::model::Site::list(&body);
                println!(
                    "    reachable  yes — key accepted, {} site(s) visible",
                    sites.len()
                );
            }
            Err(e) => {
                println!("    FAILED     {e}");
                failures += 1;
            }
        }
    }

    println!("\n  client profiles ({}):", cfg.client_profiles.len());
    for p in &cfg.client_profiles {
        println!(
            "    {} ({}) {:?}, {} presets, custom={}",
            p.id,
            p.name,
            p.interface,
            p.voucher_presets.len(),
            p.allow_custom_vouchers
        );
    }
    println!("\n  tokens ({}):", cfg.tokens.len());
    let now = time::OffsetDateTime::now_utc();
    for t in &cfg.tokens {
        auth::load_hash_check(&t.hash)?;
        let state = match t.expires_in(now) {
            Some(d) if d.is_negative() => "EXPIRED",
            Some(_) => "ok (expires)",
            None => "ok",
        };
        println!("    {:<16} {state}", t.name);
        if t.is_expired_at(now) {
            failures += 1;
        }
    }

    if failures > 0 {
        anyhow::bail!("{failures} problem(s) found");
    }
    println!("\nEverything answers.");
    Ok(())
}

/// Re-reads the config file on SIGHUP.
///
/// The conventional signal for "pick up the new configuration" on a long-lived
/// daemon, and the reason [`AppState::reload`] exists: a token can be added or
/// revoked without dropping the connections of the ones that still work. A
/// rejected config leaves the running one in place, so a typo costs a log line
/// rather than the service.
#[cfg(unix)]
fn spawn_reload_on_sighup(state: unifi_voucher_proxy::state::SharedState) {
    tokio::spawn(async move {
        let mut hup = match signal::unix::signal(signal::unix::SignalKind::hangup()) {
            Ok(h) => h,
            Err(e) => {
                tracing::error!("cannot listen for SIGHUP, config reload is unavailable: {e}");
                return;
            }
        };
        while hup.recv().await.is_some() {
            match state.reload() {
                Ok(tokens) => {
                    state.metrics.record_reload(true);
                    tracing::info!(tokens, "config reloaded on SIGHUP");
                }
                Err(e) => {
                    state.metrics.record_reload(false);
                    tracing::error!(
                        "config reload rejected, still serving the previous one: {e:#}"
                    );
                }
            }
        }
    });
}

#[cfg(not(unix))]
fn spawn_reload_on_sighup(_state: unifi_voucher_proxy::state::SharedState) {}

async fn shutdown_signal() {
    let ctrl_c = async {
        signal::ctrl_c().await.expect("failed to listen for ctrl-c");
    };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("failed to listen for SIGTERM")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutting down");
}
