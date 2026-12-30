# unifi-voucher-proxy

For https://getvouchers.app

[UniFi Proxy Server for Windows, macOS and Linux](docs/desktop.md) provides
a guided Tauri setup in 28 languages, a per-user Rust service, native credential
storage, token management, searchable SQLite history, local diagnostics, optional
Prometheus metrics and manual checks for signed GetVouchers updates. Its listener is
loopback-only. CLI, Docker, and gateway deployments work independently.

**The API-key scope that UniFi does not give you.**

A UniFi Network Integration API key inherits every right of the admin that
created it, and Ubiquiti offers no way to restrict one to a subset of endpoints.
So "just give the voucher app an API key" means handing that app your whole
console — which is a perfectly reasonable thing to refuse.

This proxy is the missing scope. Run it on hardware you control. It holds the
real key; clients get their own tokens that can do exactly four things, on the
sites you name, within the quotas you set, with every call written to an audit
log.

```
  voucher app ──[ proxy token ]──▶  unifi-voucher-proxy  ──[ real API key ]──▶  UniFi console
                                    scopes · site allowlist
                                    quotas · request policy · audit log
```

- **Rust**, no runtime dependencies, a minimal `scratch` container — or a single
  static binary, small enough to run on the gateway itself.
- **REST** (drop-in compatible with the UniFi Integration API) **and GraphQL**,
  with an OpenAPI document and SDL served by the proxy itself.
- **Certificate pinning** upstream, so nobody on your LAN can impersonate the
  console and collect the key — and optional TLS on the proxy's own listener,
  so tokens don't cross the LAN in the clear either.
- **Argon2id-hashed client tokens** — a stolen config file is not a working
  credential — with expiry dates and daily voucher budgets.
- **Attribution**: created vouchers can carry the issuing token's name, and a
  token can be limited to revoking only what it issued.
- **Idempotent creation**: a retried request replays instead of double-minting.
- **One proxy, several consoles**, each token bound to its own.
- An **audit trail** that can go to a rotated file and push security events to
  a webhook — a certificate mismatch is told, not grepped for.
- Everything the proxy can do to your controller is a named method in one
  short file. Read it in five minutes.

---

## Quick start

```sh
# 1. Get the image (or build it yourself — see "Verify what you run")
docker pull ghcr.io/sushidev-team/unifi-voucher-proxy:latest

# 2. Learn your console's certificate fingerprint
docker run --rm ghcr.io/sushidev-team/unifi-voucher-proxy \
  fetch-fingerprint --host 192.168.1.1

# 3. Mint a token for your first client
docker run --rm ghcr.io/sushidev-team/unifi-voucher-proxy \
  hash-token --name reception-iphone
```

Write `config.toml` from the snippets those two commands printed
(see [`config.example.toml`](config.example.toml) for the full set of options):

```toml
[controller]
host = "192.168.1.1"
# api_key comes from the environment — see compose.yaml

[controller.tls]
fingerprint_sha256 = "3b7c…"     # from `fetch-fingerprint`

[limits]
max_vouchers_per_request = 10
max_validity_minutes = 43200
rate_limit_per_minute = 60

[[tokens]]
name = "reception-iphone"
hash = "$argon2id$v=19$…"         # from `hash-token`
sites = ["*"]
scopes = ["sites:read", "vouchers:read", "vouchers:create", "vouchers:revoke"]
```

Then:

```sh
echo "UNIFI_API_KEY=your-real-unifi-key" > .env
docker compose up -d
docker compose exec unifi-voucher-proxy /usr/local/bin/unifi-voucher-proxy check-config
```

`check-config` prints exactly what each token may do — worth reading once before
you point anything at it.

---

## Guided setup and maintenance

`setup` creates or edits the local TOML file through a terminal assistant:

```sh
unifi-voucher-proxy setup --config config.toml
```

Choose listener/TLS, controllers, shared client profiles and individual tokens,
then limits/audit and review/save. Reusing a controller name, profile id or token
name edits that entry. Rotate a token's credential or revoke one from the same
menu. Existing comments and unrelated settings are preserved. Saving validates
first, backs up an existing file and atomically replaces it; cancel or EOF makes
no changes. Generated client tokens are displayed only after saving. On Unix,
new config and backup files have mode 0600; give the service user read access
before restarting it.

API keys are referenced by environment variable names. Setup can validate an
offline draft without those secrets; `check-config`, `doctor` and the service
still require their real values. Saving never reloads, restarts or contacts a
controller. Run the checks with the service's environment, then explicitly
reload policy/token/profile changes with SIGHUP, or restart for listener and
other server settings. Reload resets short-term rate counters and idempotency records. Daily quotas persist.

See [the step-by-step setup guide](https://getvouchers.app/tutorials/set-up-proxy)
and [the configuration contract](docs/client-configuration.md).

## Shared client configuration

Several tokens can reference one `[[client_profiles]]` entry via
`client_profile = "reception"`. `GET /proxy/config`, authenticated with that
token, returns only its assigned profile, effective sites/scopes and creation
ceilings. The response includes `schemaVersion: 1`, a content-derived `revision`
and `Cache-Control: no-store`. An unassigned token returns `managed: false`.
No controller API keys, token hashes, other tokens or other profiles are exposed.
There is no client-facing configuration-write or administration endpoint.

Profiles carry the interface preference (`standard` or `reception`), default
site, optional app language and up to six voucher presets. Setting
`allow_custom_vouchers = false` enforces the preset parameters on the server for
both REST and GraphQL, including refusal of unconfigured optional bandwidth or
data limits. Guest names remain free text. UI preferences do not grant scopes;
token permissions and ceilings remain authoritative. App consumption of these
new presentation settings requires a compatible client; current app versions
continue to use their existing interface and local presets.

## Using it

Point your voucher app at the **proxy** instead of the console, with the
**proxy token** instead of the API key. The paths are identical to the UniFi
Integration API, so nothing else changes:

| | |
|---|---|
| Host | `http://proxy-host:8080` instead of `https://192.168.1.1` |
| Key | your `uvp_…` token instead of the UniFi API key |

### REST

```
GET    /proxy/network/integration/v1/sites
GET    /proxy/network/integration/v1/sites/{site}/hotspot/vouchers
POST   /proxy/network/integration/v1/sites/{site}/hotspot/vouchers
DELETE /proxy/network/integration/v1/sites/{site}/hotspot/vouchers/{id}

GET    /proxy/config    this token's shared client configuration
GET    /proxy/info      what this token may do
GET    /proxy/journal   read shared voucher history when enabled
POST   /proxy/journal   append shared voucher history when enabled
GET    /openapi.json    this surface as OpenAPI 3.1
GET    /healthz         liveness, no auth
GET    /readyz          readiness — is the console reachable — no auth, cached
```

Unknown paths return `403` without contacting the controller. If the controller
returns an HTML login page on a site or voucher list request, the proxy returns
`502`. Check the controller address and the Network application.

`GET …/vouchers` returns one page. The default is `limit=1000&offset=0`.
Use `?limit=1000&offset=1000` for the next page. The proxy accepts limits
from 1 to 1000 and non-negative offsets up to 2147483647. Repeating either
parameter or passing an invalid value returns `400`. Each page consumes one
read request. The proxy preserves the controller's pagination fields when
present, including `totalCount`. With no total, keep reading until a page
contains fewer rows than the requested limit.

`POST …/vouchers` takes an optional `Idempotency-Key` header. Repeating the
request with the same token, site, key and effective body returns the stored result (marked with
`Idempotent-Replay: true`) instead of minting again — which is what you want
when a reception iPad times out and retries. The same key with a *different*
body or site is refused with `422`. Concurrent REST and GraphQL retries
with the same token and key wait for the first attempt. Only successful
creations are cached. A restart, reload or failure after the controller
accepted a request can still leave the client uncertain about issuance. Browser-based clients work too once their
origin is listed in `server.cors_allowed_origins` (off by default).

### GraphQL

`vouchers` accepts the same optional `limit` and `offset` arguments as REST.
Omit both for the first 1000 entries.

`POST /graphql`, same `X-API-KEY` header. `GET /graphql/schema` returns the SDL;
set `graphql_playground = true` under `[server]` to also serve GraphiQL at
`GET /graphql`.

```graphql
query WhatMayIDo {
  info {
    name controller sites scopes
    maxVouchersPerRequest maxValidityMinutes
    maxVouchersPerDay vouchersRemainingToday
  }
}

query Existing {
  vouchers(siteId: "default", limit: 100, offset: 0) {
    id code name timeLimitMinutes authorizedGuestCount expired expiresAt
  }
}

mutation Issue {
  createVouchers(
    siteId: "default"
    idempotencyKey: "checkout-7f3a"   # optional; makes retries safe
    input: { name: "Guest", count: 5, timeLimitMinutes: 480, authorizedGuestLimit: 2 }
  ) { id code expiresAt }
}

mutation Revoke {
  revokeVoucher(siteId: "default", voucherId: "abc123") { id revoked }
}
```

Errors carry `extensions.code` (`forbidden`, `rate_limited`, `bad_request`, …)
and `extensions.status`, so clients can branch without parsing messages.

The GraphQL layer adds no reach: it runs through the same scopes, site
allowlist, quotas and request policy, charges quota per upstream call so one
document cannot fan out for free, bounds query depth and complexity, and does
not accept batched documents. `tests/graphql.rs` asserts each of those.

---

## Rate limiting and budgets

Three budgets, and they answer different questions.

`limits.rate_limit_per_minute` is per token and bounds **load** on the console.
A token may tighten it, never raise it.

`limits.max_vouchers_per_day` is per token per UTC day and bounds **damage**: a
compromised reception device that politely stays under its rate limit can
still mint vouchers from open to close, and this is the ceiling that stops it.
`0` (the default) disables it; a token may tighten it or, when the global is
off, set its own. With a configured daily limit, the server stores usage
in `limits.quota_sqlite`, by default `config.quota.sqlite3` alongside
`config.toml`. Use a separate persistent writable path for containers and
set the path explicitly when configuring exclusively via environment variables. `/proxy/info` reports `vouchersRemainingToday` so a UI can warn before
the wall.

Every `429` carries a `Retry-After` header (and GraphQL errors a
`retryAfterSeconds` extension) saying when the budget returns — for the daily
quota, that's midnight UTC — so clients can pace themselves instead of
hammering the port.

`limits.rate_limit_per_ip_per_minute` is per client IP and is charged *before*
authentication, defaulting to 120. Checking a token costs a full Argon2 hash
against every configured hash and a wrong token is deliberately never cached, so
without it anyone who can reach the port decides how much CPU the machine
spends. That means **a client can see a 429 before its token is even looked at**
— worth knowing when a device reports being throttled and its own quota looks
untouched.

It keys on the peer address and deliberately ignores `X-Forwarded-For`, which
anyone can set. Behind a reverse proxy every client shares one address, so let
that proxy own this limit and set `0` here.

Cold authentication runs in the blocking pool with at most four concurrent
Argon2 verifications per server. Additional cold requests receive HTTP 429
with a one-second retry delay. Cached successes stay available subject to
ordinary rate limits and expiry. Controller responses are capped at 8 MiB.

## Tokens

```sh
# generate one (256 bits, printed once)
unifi-voucher-proxy hash-token --name lobby-display

# or bring your own key, without putting it in your shell history
printf %s "$MY_KEY" | unifi-voucher-proxy hash-token --name lobby-display --stdin
```

Self-chosen keys are checked for strength (≥16 characters, ≥8 distinct, ≥80 bits
estimated entropy) and refused if weak — `--allow-weak` overrides. Only the
Argon2id hash goes in the config; the key itself is never stored.

**Scopes:** `sites:read`, `vouchers:read`, `vouchers:create`, `vouchers:revoke`.

A read-only lobby display, for instance:

```toml
[[tokens]]
name = "lobby-display"
hash = "$argon2id$…"
sites = ["66c2f1e9-4b3a-4f21-9d0e-1a2b3c4d5e6f"]
scopes = ["vouchers:read"]
rate_limit_per_minute = 10
```

A token restricted to one site cannot even see that the others exist —
`GET /sites` and the `sites` query both filter to its allowlist.

A token can also carry an expiry date — `expires_at = "2027-01-01T00:00:00Z"`
— checked on every request, so a seasonal token stops working the moment it
lapses, restart or not. Revoking one sooner is deleting its `[[tokens]]` block
and sending SIGHUP. Its name appears on every line it caused in the audit log.

## Attribution

```toml
[attribution]
stamp_token_name = true
```

With this on, every created voucher's name is prefixed with the issuing
token's: `Guest` from `reception-iphone` reaches the console as
`[reception-iphone] Guest`. The console's own voucher list then answers "who
issued this" without anyone opening the audit log.

The stamp is also enforceable. A token marked

```toml
[[tokens]]
# …
revoke_own_only = true
```

may only revoke vouchers carrying **its own** stamp: before the delete goes
upstream, the proxy reads the voucher and checks the prefix. Vouchers issued
by other tokens — or by an admin working in the console directly — stay out of
reach. The check costs one extra upstream read per revoke, a fixed factor of
two that a caller cannot widen.

## More than one console

An MSP shape: several controllers behind one proxy, each token bound to
exactly one of them.

```toml
[[controllers]]
name = "hq"
host = "192.168.1.1"
api_key_env = "UNIFI_API_KEY_HQ"

[[controllers]]
name = "branch"
host = "10.20.0.1"
api_key_env = "UNIFI_API_KEY_BRANCH"

[[tokens]]
name = "branch-reception"
hash = "$argon2id$…"
controller = "branch"
```

The paths stay UniFi-compatible — the token, not the URL, decides which
console a request reaches, so clients still need nothing but a host and a key.
With more than one controller configured, a token without a `controller` field
is refused at startup rather than pointed somewhere by guesswork. Each entry
names its own environment variable for the key (`api_key_env`), since
`UVP_CONTROLLER__API_KEY` can only address the single-controller form.
`/proxy/info` tells each client which console it is wired to.

---

## Metrics and reloading

Prometheus metrics are served on a listener of their own, and only if you ask
for one:

```toml
[server]
metrics_bind = "0.0.0.0:9090"
```

They live on a separate socket because the labels carry token names, which are
chosen to identify devices — the exposition is an inventory of the premises and
of who does what. Keeping it off the main port means who may read it is a
published port rather than another credential, and the client tokens stay
limited to the four voucher scopes. In a container, publish it narrowly:

```yaml
ports:
  - "8080:8080"
  - "127.0.0.1:9090:9090"
```

`SIGHUP` re-reads the config file: tokens can be added or revoked without
dropping the connections of the ones that still work. A config that fails to
load is rejected and the running one keeps serving, so a typo costs a log line
rather than the service.

```sh
docker compose kill -s HUP unifi-voucher-proxy
```

## The audit trail

Voucher operations, policy refusals, authentication failures and blocked-path
probes produce structured events on the `audit` log target. Optional JSONL,
SQLite and webhook sinks retain or forward the same sanitized event fields.
This makes it possible to review activity after container stdout has rotated.
Health/configuration/metadata reads do not each produce an audit event.

```toml
[audit]
file = "/var/log/unifi-voucher-proxy/audit.jsonl"   # one JSON object per line
rotate_max_bytes = 33554432                          # rotate at 32 MiB
rotate_keep = 3                                      # audit.jsonl.1 … .3
sqlite = "/var/log/unifi-voucher-proxy/audit.sqlite3" # independent of JSONL

[audit.webhook]
url = "https://alerts.example.com/hooks/uvp"
```

The webhook pushes the security-relevant subset as it happens — failed
authentication, throttling, exhausted quotas, unreachable controllers, and
certificate pin mismatches, which are the one event you want told about rather
than grepped for. Posts are rate-limited (`max_per_minute`, default 30), so a
flood of failed logins cannot become a flood of outbound requests; what the
limit drops is counted and logged. All sinks exclude raw client tokens,
controller keys, voucher codes, guest labels and request bodies.

### SQLite storage and analysis

Set `audit.sqlite` to a dedicated database file, or set
`UVP_AUDIT__SQLITE=/path/to/audit.sqlite3`. Guided setup exposes the same path in
**7 Limits/audit**, independently of the JSONL option; `-` disables SQLite.
Review/save, then reload with SIGHUP or restart. Existing databases retain
their rows, including across restarts. Switching the path writes future events
to the new file; earlier rows remain in the original file.

The parent directory must already exist and be writable by the service user.
New files have mode 0600 on Unix. Empty/in-memory paths, symlinks, Unix hard
links, unrelated databases and unsupported schema versions are refused. JSONL
and SQLite must use separate files. If opening a configured database fails,
startup/reload fails; an invalid reload keeps the previous working state.

Schema 1 uses the `audit_events` table:

| Column | Meaning |
|--------|---------|
| `id` | Event row id. |
| `ts` | UTC RFC3339 timestamp. |
| `token` | Configured token label, or `-` for an unidentified caller. |
| `action` | REST operation name, `graphql` document event, or rejected path. |
| `controller`, `site`, `target` | Routing context and target id when available. |
| `count` | Requested voucher count when available. |
| `status`, `outcome` | Reported operation result. |
| `elapsed_ms` | Operation latency, when available. |

Indexes support time, token/time, controller/time and outcome/time queries.
SQL inserts use bound parameters. The database has an application id and
schema version so an unrelated file is not silently reused. SQLite is bundled
in the binary. Building from source needs Rust 1.97+, a C/C++ toolchain,
CMake and Perl. The running proxy needs no installed SQLite library.

For an event summary by UTC day, staff/device token and operation, query from
the host or a separate analysis tool with access to the database directory:

```sh
sqlite3 -readonly -header -csv /var/log/unifi-voucher-proxy/audit.sqlite3 "
SELECT date(ts) AS day_utc, token, action, outcome,
       COUNT(*) AS audit_events, ROUND(AVG(elapsed_ms), 1) AS avg_ms
FROM audit_events
WHERE ts >= date('now', '-30 days')
GROUP BY day_utc, token, action, outcome
ORDER BY day_utc DESC, token, action;"
```

Report these as **audit events**: retries can produce another successful
operation event, and authentication/quota refusals can have more than one
related event. GraphQL currently records one event per document, with its kind
and size rather than query text, variables or per-resolver voucher counts.
GraphQL document errors use audit status 400 and outcome `graphql_errors` even
when the transport response is HTTP 200. These existing logging semantics apply
equally to the process logs, JSONL and SQLite.

Storage uses WAL with FULL synchronization and a 100 ms lock wait. Readers can
inspect a snapshot while the proxy writes. If a runtime insert fails (for
example, another writer holds a lock), the error is logged and other sinks
continue; voucher requests retain their normal behavior. Failed SQLite writes
are not queued for replay. Retention and archiving are operator-managed; rows
are not automatically deleted.

Mount a **local directory**, including the `-wal` and `-shm` files, as a writable
volume in the read-only container; the image runs as uid/gid 65532. It does not
include the `sqlite3` analysis CLI. Keep a live backup through SQLite's backup
API or the CLI's `.backup`, for example:

```sh
sqlite3 -readonly /var/log/unifi-voucher-proxy/audit.sqlite3 ".backup '/backups/audit.sqlite3'"
```

SQLite documents [WAL and local filesystem requirements](https://www.sqlite.org/wal.html)
and [consistent live backups](https://www.sqlite.org/backup.html).

## When it doesn't work

`GET /readyz` returns 200 when every configured console accepts its key and
returns a recognizable site list. An empty list is valid. An HTML login page
or an unreachable console causes a 503. The unauthenticated response omits
details. The proxy logs the reason once per failed check.

Concurrent requests share a check, with up to four consoles queried at once.
The result is cached for ten seconds. Reloading the configuration starts a
fresh cache, so the next check uses the new controller settings immediately.

For a human, `doctor` does the full walk and names what it finds:

```sh
unifi-voucher-proxy doctor --config config.toml
```

Config coherence, every controller dialled with its real TLS policy and key,
every token's hash and expiry — an unreachable host, a stale pin and a revoked
API key each show up as themselves instead of as a mysterious 502 later. Exits
non-zero when something is broken, so it slots into scripts.

## Certificate pinning

UniFi consoles ship a self-signed certificate, so ordinary verification always
fails and most tools respond by turning verification off entirely. That leaves
the API key exposed to anyone who can ARP-spoof the console's address — on a
guest network, that is a meaningful set of people.

Pin it instead:

```sh
unifi-voucher-proxy fetch-fingerprint --host 192.168.1.1
```

and put the result in `controller.tls.fingerprint_sha256`. The proxy will then
talk only to that exact certificate. If you re-provision the console, the
handshake fails loudly until you re-pin — which is the correct behaviour, since
that event and an attack look the same from here.

More than one certificate can be legitimate: UniFi OS serves a different leaf
depending on the name it is reached by, and a planned rotation means the old and
the new one are both valid for a while. The field takes a list for that:

```toml
fingerprint_sha256 = ["064d0b67…", "54071a43…"]
```

Every entry is still an exact pin — a list widens *which* certificates count,
never *whether* they are checked, and a malformed entry is refused at startup
rather than carried by the good ones. Only add a fingerprint you have verified
belongs to your console.

`insecure_skip_verify` exists for first-run discovery, warns on every start, and
should not survive setup. If you have weighed that and want the reminder out of
your log, `silence_insecure_warning = true` silences it — and nothing else:
`check-config` still reports `INSECURE`, so one command always tells the truth.

## TLS on the proxy's own listener

The default HTTP listener is restricted to loopback. For a network listener,
configure HTTPS. Only set `server.behind_https_proxy = true` on an isolated
backend reachable exclusively through a trusted TLS terminator. This flag
does not enable encryption. Add `client_ca_file` to the following section
to require trusted client certificates in addition to proxy tokens.

```toml
[server.tls]
cert_file = "/etc/unifi-voucher-proxy/cert.pem"
key_file = "/etc/unifi-voucher-proxy/key.pem"
```

Any PEM certificate and key work — from your internal CA, or self-signed via
the usual `openssl req -x509` one-liner. Self-signed is not a downgrade here:
clients can pin the listener's fingerprint exactly the way the proxy pins the
console's. `check-config` reports whether the listener serves HTTPS, and the
container healthcheck grows a flag for the self-signed loopback probe:
`healthcheck --insecure`.

---

## Verify what you run

The whole point is that you do not have to take our word for any of this.

```sh
git clone https://github.com/sushidev-team/unifi-voucher-proxy
cd unifi-voucher-proxy
cargo test            # includes the end-to-end refusal tests
docker build -t unifi-voucher-proxy .
```

To run without UniFi hardware, use `python3 testing/test_docker.py`. This builds
the production image and a separate TLS test controller. The [Docker test
guide](testing/README.md) covers existing local images and the test data.

CI checks both architectures locally on their native runners. A push to
`main` prepares a Release Please PR after CI. Merging that PR leaves publication
pending. Release Please updates the proxy entry in `desktop/Cargo.lock`
along with the main Cargo lockfile. The desktop app retains its own version.

For publication, `leganz` runs the **release** workflow on `main` with the full
reviewed release merge SHA in `confirm_sha`. The workflow repeats CI, checks
the current commit and limits publication and retries to the designated owner.
Versioned GHCR images and `latest` use `PROFILE=dist` with fat LTO. Reproduce
the release profile with the following command.

```sh
docker build --build-arg PROFILE=dist -t unifi-voucher-proxy .
```

- [`src/routes.rs`](src/routes.rs) — every path the proxy serves, in one function.
- [`src/upstream.rs`](src/upstream.rs) — every call it can make to your
  controller. Named methods only; there is no generic path forwarder, so
  "forward anything" is not a bug that can be introduced by misconfiguration.
- [`tests/proxy.rs`](tests/proxy.rs) — asserts that blocked requests produce
  **zero** upstream traffic, that the real key never appears in a client
  response, and that presenting the real key to the proxy does not authenticate.
- [`SECURITY.md`](SECURITY.md) — threat model, including what this does *not*
  protect against.

Published images carry build provenance attestation:

```sh
gh attestation verify oci://ghcr.io/sushidev-team/unifi-voucher-proxy:latest \
  --repo sushidev-team/unifi-voucher-proxy
```

---

## Tests and coverage

Run the complete suite, including managed client configuration, guided setup,
REST/GraphQL policy, controller isolation, credential rotation and reload tests:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
```

CI requires **100% function coverage and 100% line coverage for the proxy
library**, with zero uncovered functions or lines. This includes shared
profiles, setup and the generated GraphQL input contract. The existing
exclusions are `src/main.rs` (CLI/process wiring) and `src/bin/` (the fake
controller fixture); those binaries are exercised separately by CLI and local
stack checks. The percentage describes the library, not these excluded files,
and is not a branch-coverage claim.

Reproduce the gate and generate reports locally with `cargo-llvm-cov` and the
Rust `llvm-tools-preview` component installed:

```sh
mkdir -p coverage
cargo llvm-cov --all-features --locked \
  --ignore-filename-regex 'src/main\.rs|src/bin/' \
  --fail-under-functions 100 --fail-uncovered-functions 0 \
  --fail-under-lines 100 --fail-uncovered-lines 0 \
  --show-missing-lines --lcov --output-path coverage/lcov.info
cargo llvm-cov report \
  --ignore-filename-regex 'src/main\.rs|src/bin/' \
  --json --summary-only --output-path coverage/summary.json
cargo llvm-cov report \
  --ignore-filename-regex 'src/main\.rs|src/bin/' \
  --html --output-dir coverage
```

Open `coverage/html/index.html` for the annotated source report. The JSON
summary contains exact covered/total counts by file; LCOV supports editor and
coverage-tool integrations. CI uploads all three as the `proxy-coverage`
artifact. Reports are generated from the same completed test run.

---

## Run it without Docker

Every release also ships prebuilt static binaries — Linux (x86_64 and arm64,
musl, no libc expectations) and macOS — with SHA-256 checksums, on the
[releases page](https://github.com/sushidev-team/unifi-voucher-proxy/releases).
The Linux arm64 build is small and static enough to run on the UniFi gateway
itself, next to the console it fronts; the caveats and the systemd wiring are
in [`docs/deploy-udm.md`](docs/deploy-udm.md).

---

## Before you need this

Worth knowing: a UniFi API key inherits the role of the admin that created it.
If you make a **limited local admin** (Site Admin, or View Only for read-only
use) and generate the key under that account, the key is already narrowed — and
a dedicated site for guest WiFi narrows it further.

That is free and worth doing regardless. This proxy is for when you want the
scope to be *yours*: enforced by software you run and can read, rather than by
a role model you do not control.

---

## Configuration reference

See [`config.example.toml`](config.example.toml). Every value can also come from
the environment with a `UVP_` prefix and `__` between levels, which is how the
controller key should be supplied:

```sh
UVP_CONTROLLER__API_KEY=…
UVP_CONTROLLER__HOST=192.168.1.1
UVP_SERVER__BIND=127.0.0.1:8080
UVP_LOG=unifi_voucher_proxy=debug,audit=info
UVP_LOG_FORMAT=json
```

## Commands

| | |
|---|---|
| `serve` | run the proxy (default) |
| `hash-token` | mint or hash a client token |
| `fetch-fingerprint` | read the console's certificate fingerprint |
| `setup` | guided local configuration and maintenance, with review and backup |
| `check-config` | validate config and print what it grants |
| `doctor` | probe config, controllers, pins and keys end to end |
| `healthcheck` | probe a running instance (used by the container healthcheck) |

## License

MIT


## Optional shared voucher journal · current source

Guided setup menu **8 Shared journal** configures a dedicated SQLite file,
explicit voucher-code retention (off by default) and a per-profile entry limit.
The proxy assigns each managed profile a persistent public UUID. Compatible
apps can opt in separately per device and share the active proxy connection by
QR/invitation. Foreground clients check journal pages about every three seconds.

This journal is **server-readable, not E2E encrypted**. HTTPS protects transport;
protect the database/disks/backups. Existing process/JSONL/SQLite audit remains
credential/code-free. Read/append requires `vouchers:read`, a managed profile,
and the same controller/site grants. It cannot grant configuration-write rights.
See [journal protocol, SQL queries and retention](docs/journal.md),
[guided configuration](docs/client-configuration.md), and the
[website setup guide](https://getvouchers.app/tutorials/set-up-proxy#shared-journal).

## Local guest and voucher simulation

Run the test binary with two unused loopback ports.

```sh
cargo run --features testing --bin fake-controller -- --bind 127.0.0.1:31672 --portal-demo 18796
```

Open [the guest example](http://127.0.0.1:18796/) to exercise the redirect
and an authorization followed by revocation. The [setup simulator](http://127.0.0.1:18796/setup)
uses an illustrative interface and creates a test voucher through its own
pinned HTTPS endpoint. It never changes WiFi settings. With Chrome and the
desktop test dependencies installed, run `node desktop/tests/controller-tour.mjs`
from this directory to test and record the simulator. Keep these images out
of the product guide. Compare the [actual hotspot configuration](https://help.ui.com/hc/en-us/articles/115000166827-UniFi-Hotspots-and-Captive-Portals)
and [guest portal flow](https://help.ui.com/hc/en-us/articles/45781275306519-Authorize-Hotspot-Guests-from-an-External-Portal)
with the documentation for your controller version.
