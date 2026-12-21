//! Configuration loading and validation.
//!
//! The validation rules here are a security control in their own right: a
//! config that "mostly works" but silently grants more than intended is exactly
//! the failure this project exists to prevent, so every refusal is asserted.

use std::sync::{Mutex, MutexGuard, OnceLock};

use tempfile::TempDir;
use unifi_voucher_proxy::config::{Config, Limits, Scope};

/// `Config::load` reads process environment, which is global. Every test that
/// loads takes this lock so a stray `UVP_*` from one cannot leak into another.
fn env_lock() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

const VALID_HASH: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHR2YWx1ZQ$aGFzaHZhbHVlaGVyZWFiY2RlZmdoaWprbG1ub3A";

fn write(contents: &str) -> (TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, contents).unwrap();
    (dir, path)
}

fn minimal() -> String {
    format!(
        r#"
[controller]
host = "192.168.1.1"
api_key = "real-key"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    )
}

fn load(contents: &str) -> anyhow::Result<Config> {
    let _guard = env_lock();
    let (_dir, path) = write(contents);
    Config::load(Some(&path))
}

// --- the happy path --------------------------------------------------------

#[test]
fn network_listeners_and_history_require_explicit_safe_settings() {
    for (settings, message) in [
        ("[server]\nbind = '0.0.0.0:8080'", "network listeners require"),
        ("[server.tls]\ncert_file = 'test.crt'\nkey_file = 'test.key'\nclient_ca_file = 'missing-ca-dir/test.pem'", "server.tls.client_ca_file"),
        ("[limits]\nquota_sqlite = 'daily.db'\n[audit]\nsqlite = 'daily.db'", "separate database"),
        ("[audit]\nretention_days = 7", "requires audit.sqlite"),
        ("[audit]\nsqlite = 'audit.db'\nretention_days = 3651", "1 to 3650 days"),
    ] {
        let err = load(&format!("{settings}\n{}", minimal())).unwrap_err();
        assert!(format!("{err:#}").contains(message), "{err:#}");
    }
    load(&format!("[server]\nbind = '0.0.0.0:8080'\nbehind_https_proxy = true\n[audit]\nsqlite = 'audit.db'\nretention_days = 7\n{}", minimal())).unwrap();
}

#[test]
fn a_minimal_config_loads_with_sensible_defaults() {
    let cfg = load(&minimal()).unwrap();
    assert_eq!(cfg.controller.as_ref().unwrap().host, "192.168.1.1");
    assert_eq!(
        cfg.controller.as_ref().unwrap().api_key.expose(),
        "real-key"
    );
    assert_eq!(cfg.server.bind.to_string(), "127.0.0.1:8080");
    assert_eq!(cfg.server.max_body_bytes, 65536);
    assert!(!cfg.server.graphql_playground);
    assert_eq!(cfg.limits.max_vouchers_per_request, 10);
    assert_eq!(cfg.limits.rate_limit_per_minute, 60);

    // A token with no explicit grants gets every site and every scope, which is
    // why the server warns about `sites = ["*"]` on startup.
    let t = &cfg.tokens[0];
    assert_eq!(t.sites, vec!["*"]);
    assert_eq!(t.scopes.len(), 4);
    assert!(t.allows_site("anything"));
    assert!(t.has_scope(Scope::VouchersRevoke));
}

#[test]
fn a_full_config_round_trips() {
    let cfg = load(&format!(
        r#"
[server]
bind = "127.0.0.1:9000"
upstream_timeout = "30s"
max_body_bytes = 4096
graphql_playground = true

[controller]
host = "https://unifi.lan:8443"
api_key = "k"

[controller.tls]
fingerprint_sha256 = "{fp}"

[limits]
max_vouchers_per_request = 5
max_validity_minutes = 600
rate_limit_per_minute = 30

[[tokens]]
name = "display"
hash = "{VALID_HASH}"
sites = ["site-a", "site-b"]
scopes = ["vouchers:read"]
max_vouchers_per_request = 2
max_validity_minutes = 120
rate_limit_per_minute = 5
"#,
        fp = "a".repeat(64)
    ))
    .unwrap();

    assert_eq!(cfg.server.bind.to_string(), "127.0.0.1:9000");
    assert_eq!(cfg.server.upstream_timeout.as_secs(), 30);
    assert!(cfg.server.graphql_playground);
    // A bare string still deserialises into the one-element list.
    let pins = cfg
        .controller
        .as_ref()
        .unwrap()
        .tls
        .fingerprint_sha256
        .clone()
        .unwrap();
    assert_eq!(pins.len(), 1);
    assert_eq!(pins[0].len(), 64);

    let t = &cfg.tokens[0];
    assert!(t.allows_site("site-a"));
    assert!(!t.allows_site("site-c"));
    assert!(t.has_scope(Scope::VouchersRead));
    assert!(!t.has_scope(Scope::VouchersCreate));
}

#[test]
fn the_environment_supplies_the_key_so_the_file_need_not() {
    let _guard = env_lock();
    let (_dir, path) = write(&format!(
        r#"
[controller]
host = "192.168.1.1"
api_key = ""

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ));

    // Without the variable the same file is refused...
    assert!(Config::load(Some(&path)).is_err());

    std::env::set_var("UVP_CONTROLLER__API_KEY", "from-the-environment");
    std::env::set_var("UVP_SERVER__BIND", "127.0.0.1:7777");
    let cfg = Config::load(Some(&path)).unwrap();
    std::env::remove_var("UVP_CONTROLLER__API_KEY");
    std::env::remove_var("UVP_SERVER__BIND");

    assert_eq!(
        cfg.controller.as_ref().unwrap().api_key.expose(),
        "from-the-environment"
    );
    // ...and the environment also wins over what the file did say.
    assert_eq!(cfg.server.bind.to_string(), "127.0.0.1:7777");
}

#[test]
fn the_logging_variables_are_not_mistaken_for_config() {
    let _guard = env_lock();
    let (_dir, path) = write(&format!(
        r#"
[controller]
host = "192.168.1.1"
api_key = "k"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ));

    // These steer tracing, not Config. `deny_unknown_fields` used to refuse to
    // start with either set — which is what compose.yaml ships.
    std::env::set_var("UVP_LOG_FORMAT", "json");
    std::env::set_var("UVP_LOG", "debug");
    let loaded = Config::load(Some(&path));
    std::env::remove_var("UVP_LOG_FORMAT");
    std::env::remove_var("UVP_LOG");

    assert!(loaded.is_ok(), "{:?}", loaded.err());
}

// --- refusals --------------------------------------------------------------

#[test]
fn a_missing_file_is_named() {
    let _guard = env_lock();
    let err = Config::load(Some(std::path::Path::new("/nonexistent/config.toml"))).unwrap_err();
    assert!(err.to_string().contains("config file not found"));
}

#[test]
fn an_empty_api_key_is_refused() {
    let err = load(&minimal().replace(r#"api_key = "real-key""#, r#"api_key = """#)).unwrap_err();
    assert!(err.to_string().contains("api_key is empty"));
}

#[test]
fn a_config_without_tokens_is_refused() {
    let err = load(
        r#"
[controller]
host = "192.168.1.1"
api_key = "k"
"#,
    )
    .unwrap_err();
    // A proxy that trusts nobody is useless; one that is misread as trusting
    // everybody is dangerous. Either way it should not start.
    assert!(err.to_string().contains("no tokens configured"));
}

#[test]
fn a_nameless_token_is_refused() {
    let err = load(&minimal().replace(r#"name = "phone""#, r#"name = "  ""#)).unwrap_err();
    assert!(err.to_string().contains("non-empty name"));
}

#[test]
fn a_plaintext_token_in_the_hash_field_is_refused() {
    // The mistake this catches: pasting the token instead of its hash, which
    // would work fine and store a live credential in the config file.
    let err = load(&minimal().replace(VALID_HASH, "uvp_thisIsTheRawToken")).unwrap_err();
    assert!(err.to_string().contains("not an Argon2 PHC string"));
}

#[test]
fn a_token_without_scopes_is_refused() {
    let err = load(&format!("{}\nscopes = []\n", minimal())).unwrap_err();
    assert!(err.to_string().contains("no scopes"));
}

#[test]
fn pinning_and_skipping_verification_at_once_is_refused() {
    let err = load(&format!(
        "{}\n[controller.tls]\nfingerprint_sha256 = \"{}\"\ninsecure_skip_verify = true\n",
        minimal(),
        "a".repeat(64)
    ))
    .unwrap_err();
    assert!(err.to_string().contains("not both"));
}

#[test]
fn an_unrecognised_key_is_refused_rather_than_ignored() {
    // A typo in a security setting must not be silently dropped: someone who
    // writes `insecure_skip_verifiy = false` should hear about it.
    let err = load(&format!("{}\nunexpected_option = 1\n", minimal())).unwrap_err();
    assert!(err.to_string().contains("invalid configuration"));
}

// --- effective limits ------------------------------------------------------

#[test]
fn a_token_may_tighten_a_limit_but_never_raise_it() {
    let cfg = load(&format!(
        r#"
[controller]
host = "h"
api_key = "k"

[limits]
max_vouchers_per_request = 5
max_validity_minutes = 600
rate_limit_per_minute = 30

[[tokens]]
name = "tighter"
hash = "{VALID_HASH}"
max_vouchers_per_request = 2
max_validity_minutes = 60
rate_limit_per_minute = 10

[[tokens]]
name = "greedy"
hash = "{VALID_HASH}"
max_vouchers_per_request = 999
max_validity_minutes = 99999
rate_limit_per_minute = 9999
"#
    ))
    .unwrap();

    let tighter = &cfg.tokens[0];
    assert_eq!(tighter.effective_max_vouchers(&cfg.limits), 2);
    assert_eq!(tighter.effective_max_validity(&cfg.limits), 60);
    assert_eq!(tighter.effective_rate_limit(&cfg.limits), 10);

    let greedy = &cfg.tokens[1];
    assert_eq!(greedy.effective_max_vouchers(&cfg.limits), 5);
    assert_eq!(greedy.effective_max_validity(&cfg.limits), 600);
    assert_eq!(greedy.effective_rate_limit(&cfg.limits), 30);
}

#[test]
fn an_unlimited_global_rate_lets_a_token_set_its_own() {
    let cfg = load(&format!(
        r#"
[controller]
host = "h"
api_key = "k"

[limits]
rate_limit_per_minute = 0

[[tokens]]
name = "capped"
hash = "{VALID_HASH}"
rate_limit_per_minute = 7

[[tokens]]
name = "uncapped"
hash = "{VALID_HASH}"
"#
    ))
    .unwrap();

    assert_eq!(cfg.tokens[0].effective_rate_limit(&cfg.limits), 7);
    assert_eq!(cfg.tokens[1].effective_rate_limit(&cfg.limits), 0);
}

#[test]
fn scopes_have_stable_wire_names() {
    // These strings appear in config files and in GraphQL responses, so they
    // are API surface, not an implementation detail.
    assert_eq!(Scope::SitesRead.as_str(), "sites:read");
    assert_eq!(Scope::VouchersRead.as_str(), "vouchers:read");
    assert_eq!(Scope::VouchersCreate.as_str(), "vouchers:create");
    assert_eq!(Scope::VouchersRevoke.as_str(), "vouchers:revoke");
}

#[test]
fn default_limits_are_the_documented_ones() {
    let d = Limits::default();
    assert_eq!(d.max_vouchers_per_request, 10);
    assert_eq!(d.max_validity_minutes, 43200);
    assert_eq!(d.rate_limit_per_minute, 60);
}

#[test]
fn scope_names_in_config_match_the_names_everywhere_else() {
    // Regression guard: these were once derived by a serde rename convention
    // and came out as `vouchers-read`, so every documented config was
    // unloadable. The config spelling and `as_str()` must stay identical.
    for scope in [
        Scope::SitesRead,
        Scope::VouchersRead,
        Scope::VouchersCreate,
        Scope::VouchersRevoke,
    ] {
        let cfg = load(&format!(
            r#"
[controller]
host = "h"
api_key = "k"

[[tokens]]
name = "t"
hash = "{VALID_HASH}"
scopes = ["{}"]
"#,
            scope.as_str()
        ))
        .unwrap_or_else(|e| panic!("scope {:?} did not load from config: {e}", scope));
        assert_eq!(cfg.tokens[0].scopes, vec![scope]);
    }
}

#[test]
fn a_config_can_come_entirely_from_the_environment() {
    // The container deployment shape: no file mounted at all.
    let _guard = env_lock();
    std::env::set_var("UVP_CONTROLLER__HOST", "10.0.0.1");
    std::env::set_var("UVP_CONTROLLER__API_KEY", "k");
    let result = Config::load(None);
    std::env::remove_var("UVP_CONTROLLER__HOST");
    std::env::remove_var("UVP_CONTROLLER__API_KEY");

    // Tokens cannot be expressed as environment variables, so this must still
    // fail — loudly, and for the right reason.
    let err = result.unwrap_err();
    assert!(err.to_string().contains("no tokens configured"), "{err}");
}

// --- the key must not travel in the clear ----------------------------------

#[test]
fn a_plaintext_controller_url_is_refused() {
    let _guard = env_lock();
    let (_dir, path) = write(&format!(
        r#"
[controller]
host = "http://192.168.1.1"
api_key = "k"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ));
    let err = Config::load(Some(&path)).unwrap_err().to_string();
    assert!(err.contains("travel unencrypted"), "{err}");
}

#[test]
fn plaintext_is_allowed_only_when_asked_for_in_so_many_words() {
    let _guard = env_lock();
    let (_dir, path) = write(&format!(
        r#"
[controller]
host = "http://127.0.0.1:8443"
api_key = "k"

[controller.tls]
allow_plaintext = true

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ));
    let cfg = Config::load(Some(&path)).unwrap();
    assert!(cfg.controller.as_ref().unwrap().is_plaintext());
    assert!(cfg.controller.as_ref().unwrap().tls.allow_plaintext);
}

#[test]
fn an_absent_scheme_still_means_https() {
    let _guard = env_lock();
    let (_dir, path) = write(&format!(
        r#"
[controller]
host = "192.168.1.1"
api_key = "k"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ));
    let cfg = Config::load(Some(&path)).unwrap();
    assert!(!cfg.controller.as_ref().unwrap().is_plaintext());
}

#[test]
fn an_empty_pin_is_refused_at_load_so_check_config_agrees_with_serve() {
    let _guard = env_lock();
    let (_dir, path) = write(&format!(
        r#"
[controller]
host = "192.168.1.1"
api_key = "k"

[controller.tls]
fingerprint_sha256 = ""

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ));
    // Previously this loaded fine and `check-config` reported "pinned to",
    // while `serve` refused it when it built the TLS config.
    let err = Config::load(Some(&path)).unwrap_err();
    assert!(format!("{err:#}").contains("fingerprint"), "{err:#}");
}

#[test]
fn the_pre_auth_budget_defaults_to_on() {
    let _guard = env_lock();
    let (_dir, path) = write(&format!(
        r#"
[controller]
host = "192.168.1.1"
api_key = "k"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ));
    let cfg = Config::load(Some(&path)).unwrap();
    assert!(
        cfg.limits.rate_limit_per_ip_per_minute > 0,
        "an unauthenticated flood must be bounded unless the operator opts out"
    );
}

// --- token expiry ----------------------------------------------------------

/// A token that lapses is refused from the moment it lapses, not at the next
/// restart, so these are asserted at chosen instants rather than by sleeping.
#[test]
fn a_lapsed_token_reads_as_expired_and_a_future_one_does_not() {
    let _guard = env_lock();
    let (_dir, path) = write(&format!(
        r#"
[controller]
host = "192.168.1.1"
api_key = "k"

[[tokens]]
name = "seasonal"
hash = "{VALID_HASH}"
expires_at = "2026-01-01T00:00:00Z"

[[tokens]]
name = "long-lived"
hash = "{VALID_HASH}"
expires_at = "2099-01-01T00:00:00Z"

[[tokens]]
name = "permanent"
hash = "{VALID_HASH}"
"#
    ));
    let cfg = Config::load(Some(&path)).unwrap();
    let now = time::macros::datetime!(2026 - 06 - 01 12:00:00 UTC);

    let seasonal = &cfg.tokens[0];
    let long_lived = &cfg.tokens[1];
    let permanent = &cfg.tokens[2];

    assert!(seasonal.is_expired_at(now));
    assert!(!long_lived.is_expired_at(now));
    // No expiry configured means it never lapses.
    assert!(!permanent.is_expired_at(now));
    assert!(permanent.expires_in(now).is_none());

    // Already lapsed reads as negative, still valid as positive.
    assert!(seasonal.expires_in(now).unwrap().is_negative());
    assert!(long_lived.expires_in(now).unwrap().is_positive());
}

#[test]
fn expiry_is_inclusive_of_the_instant_itself() {
    let _guard = env_lock();
    let (_dir, path) = write(&format!(
        r#"
[controller]
host = "192.168.1.1"
api_key = "k"

[[tokens]]
name = "exact"
hash = "{VALID_HASH}"
expires_at = "2026-06-01T12:00:00Z"
"#
    ));
    let cfg = Config::load(Some(&path)).unwrap();
    let at = time::macros::datetime!(2026 - 06 - 01 12:00:00 UTC);
    // At the stroke of the deadline the token is already gone — a token that is
    // "valid until" a time must not still work at that time.
    assert!(cfg.tokens[0].is_expired_at(at));
    assert!(!cfg.tokens[0].is_expired_at(at - time::Duration::seconds(1)));
}

// --- more than one certificate may legitimately be the controller ----------

#[test]
fn a_single_fingerprint_and_a_list_of_them_both_load() {
    let _guard = env_lock();
    let a = "a".repeat(64);
    let b = "b".repeat(64);

    let (_d1, single) = write(&format!(
        r#"
[controller]
host = "192.168.1.1"
api_key = "k"

[controller.tls]
fingerprint_sha256 = "{a}"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ));
    let (_d2, many) = write(&format!(
        r#"
[controller]
host = "192.168.1.1"
api_key = "k"

[controller.tls]
fingerprint_sha256 = ["{a}", "{b}"]

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ));

    // The bare string is what every existing config uses and must keep working.
    assert_eq!(
        Config::load(Some(&single))
            .unwrap()
            .controller
            .unwrap()
            .tls
            .fingerprint_sha256
            .unwrap(),
        vec![a.clone()]
    );
    assert_eq!(
        Config::load(Some(&many))
            .unwrap()
            .controller
            .unwrap()
            .tls
            .fingerprint_sha256
            .unwrap(),
        vec![a, b]
    );
}

#[test]
fn every_entry_in_the_list_has_to_be_a_real_fingerprint() {
    let _guard = env_lock();
    let good = "a".repeat(64);
    let (_dir, path) = write(&format!(
        r#"
[controller]
host = "192.168.1.1"
api_key = "k"

[controller.tls]
fingerprint_sha256 = ["{good}", "obviously-not-a-fingerprint"]

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ));
    // One good entry must not launder a bad one — a list widens which certs
    // count, it does not relax what a fingerprint is.
    let err = Config::load(Some(&path)).unwrap_err();
    assert!(format!("{err:#}").contains("fingerprint"), "{err:#}");
}

#[test]
fn an_empty_list_is_refused_rather_than_read_as_no_pinning() {
    let _guard = env_lock();
    let (_dir, path) = write(&format!(
        r#"
[controller]
host = "192.168.1.1"
api_key = "k"

[controller.tls]
fingerprint_sha256 = []

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ));
    // Silently falling back to WebPKI would turn a typo into a downgrade.
    let err = Config::load(Some(&path)).unwrap_err();
    assert!(format!("{err:#}").contains("empty list"), "{err:#}");
}

#[test]
fn the_insecure_warning_can_be_silenced_without_changing_what_is_checked() {
    let _guard = env_lock();
    let (_dir, path) = write(&format!(
        r#"
[controller]
host = "192.168.1.1"
api_key = "k"

[controller.tls]
insecure_skip_verify = true
silence_insecure_warning = true

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ));
    let cfg = Config::load(Some(&path)).unwrap();
    assert!(
        cfg.controller
            .as_ref()
            .unwrap()
            .tls
            .silence_insecure_warning
    );
    // The point of the flag is that it touches the log and nothing else.
    assert!(cfg.controller.as_ref().unwrap().tls.insecure_skip_verify);
    assert!(cfg
        .controller
        .as_ref()
        .unwrap()
        .tls
        .fingerprint_sha256
        .is_none());
}

#[test]
fn silencing_the_warning_defaults_to_off() {
    let _guard = env_lock();
    let (_dir, path) = write(&format!(
        r#"
[controller]
host = "192.168.1.1"
api_key = "k"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ));
    assert!(
        !Config::load(Some(&path))
            .unwrap()
            .controller
            .unwrap()
            .tls
            .silence_insecure_warning
    );
}

// --- more than one controller ------------------------------------------------

#[test]
fn the_multi_controller_form_loads_and_names_route_tokens() {
    let cfg = load(&format!(
        r#"
[[controllers]]
name = "hq"
host = "10.0.0.1"
api_key = "key-hq"

[[controllers]]
name = "branch"
host = "10.0.0.2"
api_key = "key-branch"

[[tokens]]
name = "hq-ipad"
hash = "{VALID_HASH}"
controller = "hq"

[[tokens]]
name = "branch-ipad"
hash = "{VALID_HASH}"
controller = "branch"
"#
    ))
    .unwrap();

    let list = cfg.controller_list();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].effective_name(), "hq");
    assert_eq!(list[1].effective_name(), "branch");
    assert_eq!(cfg.default_controller_name(), "hq");
    assert_eq!(cfg.tokens[0].controller.as_deref(), Some("hq"));
}

#[test]
fn both_controller_forms_at_once_are_refused() {
    let err = load(&format!(
        r#"
[controller]
host = "10.0.0.1"
api_key = "k"

[[controllers]]
name = "hq"
host = "10.0.0.2"
api_key = "k"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ))
    .unwrap_err();
    assert!(err.to_string().contains("not both"), "{err}");
}

#[test]
fn a_config_without_any_controller_is_refused() {
    let err = load(&format!(
        r#"
[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ))
    .unwrap_err();
    assert!(
        err.to_string().contains("no controller configured"),
        "{err}"
    );
}

#[test]
fn a_nameless_controllers_entry_is_refused() {
    let err = load(&format!(
        r#"
[[controllers]]
host = "10.0.0.1"
api_key = "k"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ))
    .unwrap_err();
    assert!(err.to_string().contains("needs a name"), "{err}");
}

#[test]
fn duplicate_controller_names_are_refused() {
    let err = load(&format!(
        r#"
[[controllers]]
name = "hq"
host = "10.0.0.1"
api_key = "k"

[[controllers]]
name = "hq"
host = "10.0.0.2"
api_key = "k"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
controller = "hq"
"#
    ))
    .unwrap_err();
    assert!(err.to_string().contains("must be unique"), "{err}");
}

#[test]
fn a_token_naming_an_unknown_controller_is_refused() {
    let err = load(&format!(
        r#"
[controller]
host = "10.0.0.1"
api_key = "k"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
controller = "somewhere-else"
"#
    ))
    .unwrap_err();
    assert!(err.to_string().contains("not configured"), "{err}");
}

#[test]
fn with_several_controllers_every_token_must_pick_one() {
    // Defaulting silently would point a token at a console it was never meant
    // for, so the ambiguity is a load error rather than a guess.
    let err = load(&format!(
        r#"
[[controllers]]
name = "hq"
host = "10.0.0.1"
api_key = "k"

[[controllers]]
name = "branch"
host = "10.0.0.2"
api_key = "k"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ))
    .unwrap_err();
    assert!(err.to_string().contains("must name one"), "{err}");
}

#[test]
fn a_single_controller_token_may_name_it_explicitly() {
    let cfg = load(&format!(
        r#"
[controller]
name = "console"
host = "10.0.0.1"
api_key = "k"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
controller = "console"
"#
    ))
    .unwrap();
    assert_eq!(cfg.default_controller_name(), "console");
}

#[test]
fn api_key_env_reads_the_named_variable() {
    let _guard = env_lock();
    std::env::set_var("TEST_BRANCH_KEY_FOR_PROXY", "branch-secret");
    let (_dir, path) = write(&format!(
        r#"
[[controllers]]
name = "branch"
host = "10.0.0.2"
api_key_env = "TEST_BRANCH_KEY_FOR_PROXY"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
controller = "branch"
"#
    ));
    let cfg = Config::load(Some(&path));
    std::env::remove_var("TEST_BRANCH_KEY_FOR_PROXY");
    let cfg = cfg.unwrap();
    assert_eq!(cfg.controllers[0].api_key.expose(), "branch-secret");
}

#[test]
fn a_missing_api_key_env_variable_is_a_load_error() {
    let err = load(&format!(
        r#"
[[controllers]]
name = "branch"
host = "10.0.0.2"
api_key_env = "TEST_KEY_THAT_DOES_NOT_EXIST"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
controller = "branch"
"#
    ))
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("TEST_KEY_THAT_DOES_NOT_EXIST"),
        "{err:#}"
    );
}

// --- attribution, audit, server extras ---------------------------------------

#[test]
fn revoke_own_only_requires_the_attribution_stamp() {
    let err = load(&format!(
        r#"
[controller]
host = "10.0.0.1"
api_key = "k"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
revoke_own_only = true
"#
    ))
    .unwrap_err();
    assert!(err.to_string().contains("stamp_token_name"), "{err}");
}

#[test]
fn with_stamping_on_a_bracketed_token_name_is_refused() {
    // The stamp is parsed back out of voucher names by prefix; a bracket in a
    // token name would let one token's stamp read as part of another's.
    let err = load(&format!(
        r#"
[attribution]
stamp_token_name = true

[controller]
host = "10.0.0.1"
api_key = "k"

[[tokens]]
name = "phone[1]"
hash = "{VALID_HASH}"
"#
    ))
    .unwrap_err();
    assert!(err.to_string().contains("brackets"), "{err}");

    // The same name is fine while stamping is off.
    assert!(load(&format!(
        r#"
[controller]
host = "10.0.0.1"
api_key = "k"

[[tokens]]
name = "phone[1]"
hash = "{VALID_HASH}"
"#
    ))
    .is_ok());
}

#[test]
fn a_too_aggressive_audit_rotation_is_refused() {
    let err = load(&format!(
        r#"
[audit]
file = "/tmp/audit.jsonl"
rotate_max_bytes = 100

[controller]
host = "10.0.0.1"
api_key = "k"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ))
    .unwrap_err();
    assert!(err.to_string().contains("rotate_max_bytes"), "{err}");
}

#[test]
fn sqlite_audit_is_opt_in_and_validates_paths_without_creating_a_database() {
    assert!(load(&minimal()).unwrap().audit.sqlite.is_none());
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("audit.db");
    let config = load(&format!("[audit]\nsqlite = {:?}\n{}", database, minimal())).unwrap();
    assert_eq!(config.audit.sqlite, Some(database.clone()));
    assert!(!database.exists());
    for audit in [
        "sqlite = \"\"",
        "sqlite = \":memory:\"",
        "file = \"audit.db\"\nsqlite = \"audit.db\"",
    ] {
        assert!(load(&format!("[audit]\n{audit}\n{}", minimal())).is_err());
    }
}

#[test]
fn the_environment_can_select_a_sqlite_audit_file() {
    let _guard = env_lock();
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("audit.db");
    let (_config_dir, config) = write(&minimal());
    std::env::set_var("UVP_AUDIT__SQLITE", &database);
    let loaded = Config::load(Some(&config));
    std::env::remove_var("UVP_AUDIT__SQLITE");
    assert_eq!(loaded.unwrap().audit.sqlite, Some(database));
}

#[test]
fn a_webhook_needs_an_http_url_and_a_non_empty_event_list() {
    let err = load(&format!(
        r#"
[audit.webhook]
url = "ftp://files.example/audit"

[controller]
host = "10.0.0.1"
api_key = "k"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ))
    .unwrap_err();
    assert!(err.to_string().contains("http(s)"), "{err}");

    let err = load(&format!(
        r#"
[audit.webhook]
url = "https://hooks.example/uvp"
events = []

[controller]
host = "10.0.0.1"
api_key = "k"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ))
    .unwrap_err();
    assert!(err.to_string().contains("events"), "{err}");
}

#[test]
fn a_valid_webhook_config_loads_with_the_documented_default_events() {
    let cfg = load(&format!(
        r#"
[audit.webhook]
url = "https://hooks.example/uvp"

[controller]
host = "10.0.0.1"
api_key = "k"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ))
    .unwrap();
    let hook = cfg.audit.webhook.unwrap();
    assert_eq!(hook.max_per_minute, 30);
    assert!(hook.events.iter().any(|e| e == "pin_mismatch"));
    assert!(hook.events.iter().any(|e| e == "unknown_token"));
    assert_eq!(cfg.audit.rotate_max_bytes, 32 * 1024 * 1024);
    assert_eq!(cfg.audit.rotate_keep, 3);
}

#[test]
fn server_tls_files_must_exist_at_load_time() {
    // `serve` would fail when it builds the listener; failing at load means
    // check-config agrees with serve.
    let err = load(&format!(
        r#"
[server.tls]
cert_file = "/nonexistent/cert.pem"
key_file = "/nonexistent/key.pem"

[controller]
host = "10.0.0.1"
api_key = "k"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ))
    .unwrap_err();
    assert!(err.to_string().contains("cert_file"), "{err}");
}

#[test]
fn cors_origins_are_validated_as_origins() {
    let err = load(&format!(
        r#"
[server]
cors_allowed_origins = ["vouchers.example"]

[controller]
host = "10.0.0.1"
api_key = "k"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ))
    .unwrap_err();
    assert!(err.to_string().contains("http://"), "{err}");

    let err = load(&format!(
        r#"
[server]
cors_allowed_origins = ["*", "https://vouchers.example"]

[controller]
host = "10.0.0.1"
api_key = "k"

[[tokens]]
name = "phone"
hash = "{VALID_HASH}"
"#
    ))
    .unwrap_err();
    assert!(err.to_string().contains("mixes"), "{err}");
}

#[test]
fn the_daily_quota_tightens_like_the_rate_limit() {
    let cfg = load(&format!(
        r#"
[controller]
host = "10.0.0.1"
api_key = "k"

[limits]
max_vouchers_per_day = 100

[[tokens]]
name = "tight"
hash = "{VALID_HASH}"
max_vouchers_per_day = 10

[[tokens]]
name = "greedy"
hash = "{VALID_HASH}"
max_vouchers_per_day = 5000

[[tokens]]
name = "solo"
hash = "{VALID_HASH}"
"#
    ))
    .unwrap();
    assert_eq!(
        cfg.tokens[0].effective_max_vouchers_per_day(&cfg.limits),
        10
    );
    assert_eq!(
        cfg.tokens[1].effective_max_vouchers_per_day(&cfg.limits),
        100
    );
    assert_eq!(
        cfg.tokens[2].effective_max_vouchers_per_day(&cfg.limits),
        100
    );

    // With the global off, a token may still set its own.
    let cfg = load(&format!(
        r#"
[controller]
host = "10.0.0.1"
api_key = "k"

[[tokens]]
name = "self-capped"
hash = "{VALID_HASH}"
max_vouchers_per_day = 25
"#
    ))
    .unwrap();
    assert_eq!(
        cfg.tokens[0].effective_max_vouchers_per_day(&cfg.limits),
        25
    );
    assert_eq!(cfg.limits.max_vouchers_per_day, 0);
}

#[test]
fn a_wildcard_cors_origin_is_an_explicit_valid_configuration() {
    let cfg = load(&format!(
        "[server]\ncors_allowed_origins = [\"*\"]\n{}",
        minimal()
    ))
    .unwrap();
    assert_eq!(cfg.server.cors_allowed_origins, vec!["*"]);
}

#[test]
fn rejects_duplicate_or_ambiguous_audit_identities() {
    for name in ["phone", "-", "line\\nfeed"] {
        let config = format!(
            "{}\n[[tokens]]\nname = \"{name}\"\nhash = \"{VALID_HASH}\"\n",
            minimal()
        );
        assert!(load(&config)
            .unwrap_err()
            .to_string()
            .contains("token name"));
    }
}

#[test]
fn cli_environment_does_not_override_the_server_configuration() {
    let _guard = env_lock();
    let (_dir, path) = write(&minimal());
    std::env::set_var("UVP_CONFIG", &path);
    std::env::set_var("UVP_HEALTHCHECK_URL", "http://localhost:9000/healthz");
    let result = Config::load(Some(&path));
    std::env::remove_var("UVP_CONFIG");
    std::env::remove_var("UVP_HEALTHCHECK_URL");
    assert!(result.is_ok(), "{result:?}");
}
