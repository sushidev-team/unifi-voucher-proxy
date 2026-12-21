//! Local, guided maintenance of the same TOML file the server loads.
//! Client tokens gain no configuration-write endpoint or administration scope.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use toml_edit::{value, Array, ArrayOfTables, DocumentMut, Item, Table};

use crate::auth;
use crate::config::Config;

pub struct Editor {
    path: PathBuf,
    original: Option<String>,
    pub document: DocumentMut,
}

impl Editor {
    pub fn open(path: &Path) -> Result<Self> {
        let original = match fs::symlink_metadata(path) {
            Ok(meta) => {
                if !meta.is_file() || meta.file_type().is_symlink() {
                    bail!("setup needs a regular config file, not a symlink");
                }
                if meta.len() > 1024 * 1024 {
                    bail!("config file is too large for guided setup");
                }
                Some(fs::read_to_string(path).context("cannot read config")?)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let mut document: DocumentMut = original.as_deref().unwrap_or(
            "# Managed with unifi-voucher-proxy setup.\n[server]\n# Put an HTTPS reverse proxy in front of this loopback listener.\nbind = \"127.0.0.1:8080\"\n"
        ).parse().map_err(|_| anyhow::anyhow!("cannot edit invalid TOML; correct its syntax first"))?;
        // Preserve the conventional service environment when maintaining a
        // legacy file whose controller key was supplied solely by UVP_*.
        if let Some(controller) = document.get_mut("controller").and_then(Item::as_table_mut) {
            if !controller.contains_key("api_key_env")
                && controller
                    .get("api_key")
                    .and_then(Item::as_str)
                    .unwrap_or("")
                    .is_empty()
            {
                controller.remove("api_key");
                controller["api_key_env"] = value("UVP_CONTROLLER__API_KEY");
            }
        }
        Ok(Self {
            path: path.into(),
            original,
            document,
        })
    }

    /// Validate without reading deployment secrets or changing the live file.
    pub fn validate(&self) -> Result<Config> {
        Config::validate_document(&self.document.to_string())
    }

    /// Write beside the destination, then atomically replace it. Existing data
    /// gets a private, uniquely named backup. Cancel and validation failures do
    /// not write anything. Deployment and SIGHUP remain explicit operator steps.
    pub fn save(&self) -> Result<Option<PathBuf>> {
        self.validate()?;
        let current = Editor::open(&self.path)?.original;
        if current != self.original {
            bail!("config changed since setup opened it; reopen setup before saving");
        }
        let file_name = self
            .path
            .file_name()
            .context("config needs a file name")?
            .to_string_lossy();
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let suffix = format!("{:016x}", getrandom::u64()?);
        let temp = parent.join(format!(".{file_name}.setup-{suffix}"));
        let mut file = private_file(&temp)?;
        let result = (|| {
            file.write_all(self.document.to_string().as_bytes())?;
            file.sync_all()?;
            let backup = if let Some(original) = &self.original {
                let backup = parent.join(format!("{file_name}.backup-{suffix}"));
                let mut backup_file = private_file(&backup)?;
                backup_file.write_all(original.as_bytes())?;
                backup_file.sync_all()?;
                fs::rename(&temp, &self.path).context("cannot replace config")?;
                Some(backup)
            } else {
                // A first setup must never replace a file created in the meantime.
                fs::hard_link(&temp, &self.path)
                    .context("cannot create config; destination may already exist")?;
                None
            };
            Ok(backup)
        })();
        let _ = fs::remove_file(&temp);
        result
    }
}

fn private_file(path: &Path) -> Result<fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .context("cannot create private config file")
}

struct Prompts<'a> {
    input: &'a mut dyn BufRead,
    output: &'a mut dyn Write,
}

impl Prompts<'_> {
    fn ask(&mut self, label: &str, default: &str) -> Result<String> {
        if default.is_empty() {
            write!(self.output, "{label}: ")?;
        } else {
            write!(self.output, "{label} [{default}]: ")?;
        }
        self.output.flush()?;
        let mut line = String::new();
        if self.input.read_line(&mut line)? == 0 {
            bail!("input ended; setup cancelled without saving");
        }
        let line = line.trim();
        Ok(if line.is_empty() {
            default.to_owned()
        } else {
            line.to_owned()
        })
    }
}

fn strings(items: impl IntoIterator<Item = String>) -> Item {
    let mut array = Array::new();
    for item in items {
        array.push(item);
    }
    value(array)
}

fn text(table: &Table, key: &str) -> String {
    table
        .get(key)
        .and_then(Item::as_str)
        .unwrap_or("")
        .to_owned()
}

fn list(table: &Table, key: &str) -> String {
    table
        .get(key)
        .and_then(Item::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default()
}

fn split(input: &str) -> Vec<String> {
    input
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn upsert(doc: &mut DocumentMut, key: &str, id_key: &str, table: Table) {
    if !doc.contains_key(key) {
        doc[key] = Item::ArrayOfTables(ArrayOfTables::new());
    }
    let array = doc[key]
        .as_array_of_tables_mut()
        .expect("array shape checked by editor");
    for old in array.iter_mut() {
        if text(old, id_key) == text(&table, id_key) {
            *old = table;
            return;
        }
    }
    array.push(table);
}

fn existing(doc: &DocumentMut, key: &str, id_key: &str, id: &str) -> Table {
    doc.get(key)
        .and_then(Item::as_array_of_tables)
        .and_then(|a| a.iter().find(|t| text(t, id_key) == id))
        .cloned()
        .unwrap_or_default()
}

fn optional(table: &mut Table, key: &str, val: String) {
    if val.is_empty() || val == "-" {
        table.remove(key);
    } else {
        table[key] = value(val);
    }
}

fn number(p: &mut Prompts<'_>, label: &str, default: i64) -> Result<i64> {
    let n = p
        .ask(label, &default.to_string())?
        .parse::<i64>()
        .context("enter a whole number")?;
    if n < 1 {
        bail!("value must be positive");
    }
    Ok(n)
}

fn edit_controller(doc: &mut DocumentMut, p: &mut Prompts<'_>) -> Result<()> {
    let name = p.ask("Controller name (existing name edits it)", "default")?;
    let single = doc.get("controller").and_then(Item::as_table);
    let single_name = single.map(|t| {
        let n = text(t, "name");
        if n.is_empty() {
            "default".into()
        } else {
            n
        }
    });
    let editing_single = single_name.as_deref() == Some(&name);
    let mut table = if editing_single {
        single.unwrap().clone()
    } else {
        existing(doc, "controllers", "name", &name)
    };
    let host = p.ask("Controller HTTPS address", &text(&table, "host"))?;
    let url = reqwest::Url::parse(&if host.contains("://") {
        host.clone()
    } else {
        format!("https://{host}")
    })?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("use an HTTPS controller host without credentials, path, query or fragment");
    }
    let env_default = text(&table, "api_key_env");
    let keep_inline = table.contains_key("api_key") && env_default.is_empty();
    let env = p.ask(
        "API key environment variable (- keeps an existing inline key)",
        if keep_inline {
            "-"
        } else if env_default.is_empty() {
            "UNIFI_API_KEY"
        } else {
            &env_default
        },
    )?;
    if env == "-" && !keep_inline {
        bail!("an environment variable name is required");
    }
    let tls = table
        .get("tls")
        .and_then(Item::as_table)
        .cloned()
        .unwrap_or_default();
    let pins = tls
        .get("fingerprint_sha256")
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| list(&tls, "fingerprint_sha256"))
        })
        .unwrap_or_default();
    let fingerprint = p.ask(
        "Trusted SHA-256 fingerprints, comma-separated (- uses public CA validation)",
        if pins.is_empty() { "-" } else { &pins },
    )?;
    let mut new_tls = tls;
    new_tls.remove("insecure_skip_verify");
    new_tls.remove("allow_plaintext");
    if fingerprint == "-" {
        new_tls.remove("fingerprint_sha256");
    } else {
        let pins = split(&fingerprint);
        if pins.is_empty()
            || pins
                .iter()
                .any(|p| p.len() != 64 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            bail!("fingerprints must contain exactly 64 hexadecimal characters each");
        }
        new_tls["fingerprint_sha256"] = strings(pins);
    }
    table["name"] = value(&name);
    table["host"] = value(url.as_str().trim_end_matches('/'));
    if env != "-" {
        table.remove("api_key");
        table["api_key_env"] = value(env);
    }
    table["tls"] = Item::Table(new_tls);
    // Adding a second controller preserves the old one and binds its tokens
    // explicitly, so none silently move to the new controller.
    if doc.contains_key("controller") {
        let mut old = doc
            .remove("controller")
            .unwrap()
            .into_table()
            .map_err(|_| anyhow::anyhow!("controller must be a table"))?;
        let old_name = single_name.unwrap();
        old["name"] = value(&old_name);
        if let Some(tokens) = doc.get_mut("tokens").and_then(Item::as_array_of_tables_mut) {
            for token in tokens.iter_mut() {
                if !token.contains_key("controller") {
                    token["controller"] = value(&old_name);
                }
            }
        }
        upsert(doc, "controllers", "name", old);
    }
    upsert(doc, "controllers", "name", table);
    Ok(())
}

fn edit_profile(doc: &mut DocumentMut, p: &mut Prompts<'_>) -> Result<()> {
    let id = p.ask(
        "Configuration profile id (existing id edits it)",
        "reception",
    )?;
    let mut table = existing(doc, "client_profiles", "id", &id);
    let name = p.ask("Display name", &{
        let n = text(&table, "name");
        if n.is_empty() {
            id.clone()
        } else {
            n
        }
    })?;
    let interface = p.ask("Interface: reception or standard", &{
        let n = text(&table, "interface");
        if n.is_empty() {
            "reception".into()
        } else {
            n
        }
    })?;
    let site = p.ask("Default site id (- lets the client choose)", &{
        let n = text(&table, "default_site");
        if n.is_empty() {
            "-".into()
        } else {
            n
        }
    })?;
    let language = p.ask(
        "Language code (e.g. en, de, ja, zh, zh-TW) or - for device preference",
        &{
            let n = text(&table, "language");
            if n.is_empty() {
                "-".into()
            } else {
                n
            }
        },
    )?;
    let allow = p.ask(
        "Allow custom vouchers: yes or no",
        if table
            .get("allow_custom_vouchers")
            .and_then(Item::as_bool)
            .unwrap_or(false)
        {
            "yes"
        } else {
            "no"
        },
    )?;
    if !["yes", "no"].contains(&allow.as_str()) {
        bail!("answer yes or no");
    }
    let old_presets = table
        .get("voucher_presets")
        .and_then(Item::as_array_of_tables)
        .map(|a| {
            a.iter()
                .map(|t| {
                    format!(
                        "{}:{}:{}:{}",
                        text(t, "label"),
                        t["minutes"].as_integer().unwrap_or(1440),
                        t.get("guests").and_then(Item::as_integer).unwrap_or(1),
                        t.get("count").and_then(Item::as_integer).unwrap_or(1)
                    )
                })
                .collect::<Vec<_>>()
                .join(";")
        })
        .unwrap_or_else(|| "Day pass:1440:1:1".into());
    let presets = p.ask(
        "Presets as label:minutes:guests:count separated by ; (- clears)",
        &old_presets,
    )?;
    let mut array = ArrayOfTables::new();
    if presets != "-" {
        for entry in presets.split(';') {
            let parts: Vec<_> = entry.split(':').map(str::trim).collect();
            if parts.len() != 4 {
                bail!("each preset needs label:minutes:guests:count");
            }
            let mut preset = Table::new();
            preset["label"] = value(parts[0]);
            for (key, field) in ["minutes", "guests", "count"].iter().zip(&parts[1..]) {
                preset[key] = value(
                    field
                        .parse::<i64>()
                        .context("preset values must be whole numbers")?,
                );
            }
            array.push(preset);
        }
    }
    table["id"] = value(id);
    table["name"] = value(name);
    table["interface"] = value(interface);
    optional(&mut table, "default_site", site);
    optional(&mut table, "language", language);
    table["allow_custom_vouchers"] = value(allow == "yes");
    table["voucher_presets"] = Item::ArrayOfTables(array);
    // Validate profile syntax and values before changing the draft.
    let mut trial = doc.clone();
    upsert(&mut trial, "client_profiles", "id", table.clone());
    let cfg: Config = toml::from_str(&trial.to_string()).context("invalid profile")?;
    crate::client_config::validate_profiles(&cfg)?;
    upsert(doc, "client_profiles", "id", table);
    Ok(())
}

fn edit_token(
    doc: &mut DocumentMut,
    p: &mut Prompts<'_>,
    issued: &mut BTreeMap<String, String>,
) -> Result<()> {
    let name = p.ask("Token name (existing name edits it)", "")?;
    if name.is_empty() {
        bail!("token name is required");
    }
    let mut table = existing(doc, "tokens", "name", &name);
    let controllers: Vec<_> = doc
        .get("controllers")
        .and_then(Item::as_array_of_tables)
        .map(|a| a.iter().map(|t| text(t, "name")).collect())
        .unwrap_or_else(|| {
            let n = doc
                .get("controller")
                .and_then(Item::as_table)
                .map(|t| text(t, "name"))
                .unwrap_or_default();
            vec![if n.is_empty() { "default".into() } else { n }]
        });
    writeln!(p.output, "Controllers: {}", controllers.join(", "))?;
    let controller = p.ask("Controller", &{
        let c = text(&table, "controller");
        if c.is_empty() && controllers.len() == 1 {
            controllers[0].clone()
        } else {
            c
        }
    })?;
    if !controllers.contains(&controller) {
        bail!("choose a listed controller");
    }
    let profiles: Vec<_> = doc
        .get("client_profiles")
        .and_then(Item::as_array_of_tables)
        .map(|a| a.iter().map(|t| text(t, "id")).collect())
        .unwrap_or_default();
    writeln!(p.output, "Configuration profiles: {}", profiles.join(", "))?;
    let profile = p.ask("Configuration profile (- for unmanaged)", &{
        let n = text(&table, "client_profile");
        if !n.is_empty() {
            n
        } else if table.is_empty() && profiles.len() == 1 {
            profiles[0].clone()
        } else {
            "-".into()
        }
    })?;
    if profile != "-" && !profiles.contains(&profile) {
        bail!("choose a listed configuration profile");
    }
    let sites = p.ask(
        "Site ids, comma-separated (* explicitly allows every site)",
        &list(&table, "sites"),
    )?;
    if split(&sites).is_empty() {
        bail!("at least one explicit site id or * is required");
    }
    let role = p.ask(
        "Permissions: 1 issue/view, 2 view only, 3 issue/view/revoke, keep",
        if table.is_empty() { "1" } else { "keep" },
    )?;
    let scopes = match role.as_str() {
        "1" => Some(vec!["sites:read", "vouchers:read", "vouchers:create"]),
        "2" => Some(vec!["sites:read", "vouchers:read"]),
        "3" => Some(vec![
            "sites:read",
            "vouchers:read",
            "vouchers:create",
            "vouchers:revoke",
        ]),
        "keep" if !table.is_empty() => None,
        _ => bail!("choose 1, 2, 3 or keep for an existing token"),
    };
    let global = doc.get("limits").and_then(Item::as_table);
    let default_number = |key: &str, fallback: i64| {
        table
            .get(key)
            .and_then(Item::as_integer)
            .or_else(|| global.and_then(|g| g.get(key)).and_then(Item::as_integer))
            .unwrap_or(fallback)
    };
    let count = number(
        p,
        "Maximum vouchers per request",
        default_number("max_vouchers_per_request", 10),
    )?;
    let minutes = number(
        p,
        "Maximum validity in minutes",
        default_number("max_validity_minutes", 43200),
    )?;
    let expiry = p.ask("Expiry RFC3339 (- for no expiry)", &{
        let n = text(&table, "expires_at");
        if n.is_empty() {
            "-".into()
        } else {
            n
        }
    })?;
    let rotate = if table.contains_key("hash") {
        p.ask("Replace this token's credential: yes or no", "no")?
    } else {
        "yes".into()
    };
    if !["yes", "no"].contains(&rotate.as_str()) {
        bail!("answer yes or no");
    }
    let minted = if rotate == "yes" {
        Some(auth::generate_token()?)
    } else {
        None
    };
    if let Some((_, hash)) = &minted {
        table["hash"] = value(hash);
    }
    table["name"] = value(&name);
    table["controller"] = value(controller);
    table["sites"] = strings(split(&sites));
    optional(&mut table, "client_profile", profile);
    if let Some(scopes) = scopes {
        table["scopes"] = strings(scopes.into_iter().map(str::to_owned));
    }
    table["max_vouchers_per_request"] = value(count);
    table["max_validity_minutes"] = value(minutes);
    optional(&mut table, "expires_at", expiry);
    let mut trial = doc.clone();
    upsert(&mut trial, "tokens", "name", table.clone());
    Config::validate_document(&trial.to_string())?;
    upsert(doc, "tokens", "name", table);
    if let Some((token, _)) = minted {
        issued.insert(name, token);
    }
    Ok(())
}

fn edit_listener(doc: &mut DocumentMut, p: &mut Prompts<'_>) -> Result<()> {
    let mut table = doc
        .get("server")
        .and_then(Item::as_table)
        .cloned()
        .unwrap_or_default();
    let mode = p.ask(
        "Client connection: https or reverse_proxy",
        if table.contains_key("tls") {
            "https"
        } else {
            "reverse_proxy"
        },
    )?;
    if !["https", "reverse_proxy"].contains(&mode.as_str()) {
        bail!("choose https or reverse_proxy");
    }
    let old_bind = text(&table, "bind");
    let bind = p.ask(
        "Listener address",
        if !old_bind.is_empty() {
            &old_bind
        } else if mode == "https" {
            "0.0.0.0:8443"
        } else {
            "127.0.0.1:8080"
        },
    )?;
    let addr: std::net::SocketAddr = bind.parse().context("use an IP address and port")?;
    table.remove("behind_https_proxy");
    if mode == "https" {
        let mut tls = table
            .get("tls")
            .and_then(Item::as_table)
            .cloned()
            .unwrap_or_default();
        let cert = p.ask("Certificate chain PEM file", &text(&tls, "cert_file"))?;
        let key = p.ask("Private key PEM file", &text(&tls, "key_file"))?;
        if !Path::new(&cert).is_file() || !Path::new(&key).is_file() {
            bail!("certificate and private key files must exist before saving");
        }
        tls["cert_file"] = value(cert);
        tls["key_file"] = value(key);
        table["tls"] = Item::Table(tls);
    } else {
        writeln!(p.output,"The app must use the HTTPS address of your reverse proxy. This listener itself serves HTTP.")?;
        if !addr.ip().is_loopback()
            && p.ask(
                "An HTTPS reverse proxy protects this listener: yes or no",
                "no",
            )? != "yes"
        {
            bail!("use loopback or explicitly confirm your HTTPS reverse proxy");
        }
        table.remove("tls");
        if !addr.ip().is_loopback() {
            table["behind_https_proxy"] = value(true);
        }
    }
    table["bind"] = value(bind);
    doc["server"] = Item::Table(table);
    Ok(())
}

fn edit_limits(doc: &mut DocumentMut, p: &mut Prompts<'_>) -> Result<()> {
    let mut limits = doc
        .get("limits")
        .and_then(Item::as_table)
        .cloned()
        .unwrap_or_default();
    for (key, label, default) in [
        (
            "max_vouchers_per_request",
            "Global vouchers per request",
            10,
        ),
        (
            "max_validity_minutes",
            "Global maximum validity in minutes",
            43200,
        ),
        ("rate_limit_per_minute", "Requests per minute per token", 60),
        (
            "rate_limit_per_ip_per_minute",
            "Requests per minute per client IP",
            120,
        ),
    ] {
        let old = limits
            .get(key)
            .and_then(Item::as_integer)
            .unwrap_or(default);
        limits[key] = value(number(p, label, old)?);
    }
    let daily = p
        .ask(
            "Vouchers per token per UTC day (0 disables daily budget)",
            &limits
                .get("max_vouchers_per_day")
                .and_then(Item::as_integer)
                .unwrap_or(0)
                .to_string(),
        )?
        .parse::<u32>()
        .context("enter a nonnegative whole number")?;
    limits["max_vouchers_per_day"] = value(i64::from(daily));
    let mut audit = doc
        .get("audit")
        .and_then(Item::as_table)
        .cloned()
        .unwrap_or_default();
    let file = p.ask("Persistent audit JSONL file (- disables JSONL)", &{
        let n = text(&audit, "file");
        if n.is_empty() {
            "-".into()
        } else {
            n
        }
    })?;
    optional(&mut audit, "file", file);
    let database = p.ask("Audit SQLite database file (- disables SQLite)", &{
        let path = text(&audit, "sqlite");
        if path.is_empty() {
            "-".into()
        } else {
            path
        }
    })?;
    optional(&mut audit, "sqlite", database);
    doc["limits"] = Item::Table(limits);
    doc["audit"] = Item::Table(audit);
    Ok(())
}

fn edit_journal(doc: &mut DocumentMut, p: &mut Prompts<'_>) -> Result<()> {
    writeln!(p.output, "Shared journal is server-readable, not E2E encrypted. Use a dedicated private database and encrypted disks/backups. Ordinary audit remains code-free.")?;
    let mut table = doc
        .get("journal")
        .and_then(Item::as_table)
        .cloned()
        .unwrap_or_default();
    let old = text(&table, "sqlite");
    let database = p.ask(
        "Shared journal SQLite file (- disables journal)",
        if old.is_empty() { "-" } else { &old },
    )?;
    optional(&mut table, "sqlite", database);
    let retain = p.ask(
        "Retain voucher codes: yes or no",
        if table
            .get("include_codes")
            .and_then(Item::as_bool)
            .unwrap_or(false)
        {
            "yes"
        } else {
            "no"
        },
    )?;
    if !["yes", "no"].contains(&retain.as_str()) {
        bail!("answer yes or no");
    }
    table["include_codes"] = value(retain == "yes");
    let max = number(
        p,
        "Maximum entries per profile (1–1000000)",
        table
            .get("max_entries")
            .and_then(Item::as_integer)
            .unwrap_or(100000),
    )?;
    if !(1..=1000000).contains(&max) {
        bail!("maximum entries must be between 1 and 1000000");
    }
    table["max_entries"] = value(max);
    doc["journal"] = Item::Table(table);
    Ok(())
}

pub fn run(path: &Path, input: &mut dyn BufRead, output: &mut dyn Write) -> Result<()> {
    let mut editor = Editor::open(path)?;
    // Refuse unfamiliar root/table shapes instead of panicking or deleting data.
    for key in ["controllers", "client_profiles", "tokens"] {
        if editor
            .document
            .get(key)
            .is_some_and(|v| !v.is_array_of_tables())
        {
            bail!("{key} must use [[{key}]] tables for guided editing");
        }
    }
    let mut p = Prompts { input, output };
    let mut issued = BTreeMap::new();
    writeln!(
        p.output,
        "Proxy setup: 6 listener/TLS → 1 controller → 2 configuration profile → 3 client tokens → 7 limits/audit → optional 8 shared journal → 5 review/save."
    )?;
    writeln!(
        p.output,
        "API keys stay in environment variables. Generated tokens are shown only after saving."
    )?;
    loop {
        writeln!(p.output,"\n1 Controller  2 Configuration profile  3 Add/edit token  4 Revoke token  5 Review/save  6 Listener/TLS  7 Limits/audit  8 Shared journal  0 Cancel")?;
        let choice = p.ask("Choose", "")?;
        let mut draft = editor.document.clone();
        let result = match choice.as_str() {
            "1" => edit_controller(&mut draft, &mut p),
            "2" => edit_profile(&mut draft, &mut p),
            "3" => edit_token(&mut draft, &mut p, &mut issued),
            "6" => edit_listener(&mut draft, &mut p),
            "7" => edit_limits(&mut draft, &mut p),
            "8" => edit_journal(&mut draft, &mut p),
            "4" => {
                let name = p.ask("Token name to revoke", "")?;
                if let Some(tokens) = draft
                    .get_mut("tokens")
                    .and_then(Item::as_array_of_tables_mut)
                {
                    let index = tokens.iter().position(|t| text(t, "name") == name);
                    if let Some(index) = index {
                        tokens.remove(index);
                        issued.remove(&name);
                        Ok(())
                    } else {
                        Err(anyhow::anyhow!("token name not found"))
                    }
                } else {
                    Err(anyhow::anyhow!("no tokens configured"))
                }
            }
            "5" => {
                match editor.validate() {
                    Err(e) => {
                        writeln!(p.output, "Cannot save: {e:#}")?;
                        continue;
                    }
                    Ok(cfg) => {
                        writeln!(
                            p.output,
                            "\nReview: {} controller(s), {} configuration profile(s), {} token(s)",
                            cfg.controller_list().len(),
                            cfg.client_profiles.len(),
                            cfg.tokens.len()
                        )?;
                        writeln!(
                            p.output,
                            "Listener: {} ({})",
                            cfg.server.bind,
                            if cfg.server.tls.is_some() {
                                "HTTPS"
                            } else {
                                "HTTP; use an HTTPS reverse proxy"
                            }
                        )?;
                        writeln!(
                            p.output,
                            "Audit SQLite: {}",
                            cfg.audit
                                .sqlite
                                .as_ref()
                                .map(|path| path.display().to_string())
                                .unwrap_or_else(|| "disabled".into())
                        )?;
                        writeln!(p.output, "Shared journal: {} · code retention {} · max {} entries/profile · server-readable, not E2E encrypted", cfg.journal.sqlite.as_ref().map(|p|p.display().to_string()).unwrap_or_else(||"disabled".into()), cfg.journal.include_codes, cfg.journal.max_entries)?;
                        for profile in &cfg.client_profiles {
                            writeln!(
                                p.output,
                                "Profile {}: {} · {:?} · {} presets · custom vouchers {}",
                                profile.id,
                                profile.name,
                                profile.interface,
                                profile.voucher_presets.len(),
                                profile.allow_custom_vouchers
                            )?;
                        }
                        for t in &cfg.tokens {
                            writeln!(p.output,"Token {} → controller={} profile={} sites={} scopes={} max={}/{}min",t.name,t.controller.as_deref().unwrap_or(cfg.default_controller_name()),t.client_profile.as_deref().unwrap_or("unmanaged"),t.sites.join(","),t.scopes.iter().map(|s|s.as_str()).collect::<Vec<_>>().join(","),t.effective_max_vouchers(&cfg.limits),t.effective_max_validity(&cfg.limits))?;
                        }
                    }
                }
                if p.ask("Save configuration: yes or no", "no")? != "yes" {
                    continue;
                }
                let backup = editor.save()?;
                writeln!(p.output, "Saved {} (private file).", path.display())?;
                if let Some(backup) = backup {
                    writeln!(p.output, "Backup: {}", backup.display())?;
                }
                for (name, token) in issued {
                    writeln!(p.output, "Client token for {name} (shown once): {token}")?;
                }
                writeln!(p.output,"Next: provide the named API key environment variables, run check-config and doctor, then start or reload the proxy. Listener changes need a restart.")?;
                return Ok(());
            }
            "0" => {
                writeln!(p.output, "Cancelled; config unchanged.")?;
                return Ok(());
            }
            _ => Err(anyhow::anyhow!("choose a listed number")),
        };
        match result {
            Ok(()) => {
                editor.document = draft;
                writeln!(p.output, "Draft updated; choose 5 to review/save.")?;
            }
            Err(e) => {
                writeln!(p.output, "Not changed: {e:#}")?;
            }
        }
    }
}
