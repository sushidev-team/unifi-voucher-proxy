# Managed client configuration, schema 1

This is the proxy side of central app setup. It uses the existing individual
client tokens, without adding accounts or a remote administration API.

## Guided workflow

Run `unifi-voucher-proxy setup --config config.toml` on the server:

1. **Listener/TLS (6):** choose HTTPS with existing PEM files, or an HTTP
   listener protected by your HTTPS reverse proxy. A new file defaults to
   loopback. A non-loopback reverse-proxy listener needs explicit confirmation.
2. **Controller (1):** name, HTTPS address, API key environment variable and
   approved certificate fingerprints, or public CA validation. Repeat for more
   controllers. Existing tokens keep their original controller when the
   single-controller form is converted to a list.
3. **Configuration profile (2):** stable id, display name, reception/standard
   interface, default site, language and presets. Preset input is
   `Meeting:60:1:1;Day pass:1440:1:1` (label:minutes:guests:count).
4. **Add/edit token (3):** unique name, controller, configuration profile,
   allowed site ids, permissions, per-request/validity ceilings and expiry.
   Use an existing name to edit; credential rotation is an explicit choice.
5. **Limits/audit (7):** global ceilings, request rates, daily voucher budget
   and optional JSONL and SQLite audit files. Enter `-` separately to disable
   either sink. Setup reviews the SQLite path without opening a database;
   server startup/reload creates or opens it. Existing advanced TOML settings remain.
6. **Shared journal (8), optional:** dedicated SQLite file, explicit code-retention
   choice (default off) and per-profile capacity. The operator can read this
   journal; it is not E2E encrypted. Ordinary audit remains code-free.
7. **Review/save (5):** verify effective permissions and confirm. An existing
   file gets a private backup; new tokens are shown once after saving.

Use the same command for maintenance. **Revoke token (4)** removes a token
from the draft; a running service stops accepting it after reload. **Cancel
(0)** or end of input does not write the draft or reveal newly minted tokens.
Editing inline-array configurations is deliberately refused; use the documented
`[[controllers]]`, `[[client_profiles]]` and `[[tokens]]` table forms.

The assistant edits the file, without starting/reloading the service or probing
controllers. Supply the referenced key variables in the deployment environment,
then run `check-config` and `doctor`. Setup validates the draft without needing
those environment secrets, while runtime loading still rejects missing or empty
keys. On Unix, new config/backup files are private (0600); make the active file
readable by the service user. A configuration edited elsewhere while setup is
open must be reopened before it can be saved.

SIGHUP applies profiles, tokens, controllers, limits, audit and journal settings. It swaps
the live configuration only after successful validation/build; invalid reloads
keep the previous configuration. Listener and other server-level changes need
a restart. Reload resets the existing in-memory daily budgets and idempotency
records; apply it between issuing sessions.

## Retrieval

`GET /proxy/config`, with `X-API-KEY` or `Authorization: Bearer`, needs a valid,
unexpired token and no extra scope. The response has `Cache-Control: no-store`.
Only that token's assigned profile and effective grants are returned:

```json
{
  "service": "unifi-voucher-proxy",
  "schemaVersion": 1,
  "revision": "<SHA-256 of the client-facing configuration>",
  "managed": true,
  "profile": {
    "id": "reception",
    "name": "School reception",
    "interface": "reception",
    "defaultSite": "site-a",
    "language": "en",
    "allowCustomVouchers": false,
    "voucherPresets": [{"label": "Day pass", "minutes": 1440, "guests": 1, "count": 1}]
  },
  "permissions": {
    "sites": ["site-a"],
    "scopes": ["sites:read", "vouchers:read", "vouchers:create"]
  },
  "limits": {"maxVouchersPerRequest": 10, "maxValidityMinutes": 43200}
}
```

The revision hashes this public contract, excluding the revision itself; it is
stable across repeated reads and changes when those values change. It is a
change identifier, not an authorization credential or signature. TLS and token
authentication protect transport and access. No other profile, controller key,
token hash or raw token is serialized.

Tokens without a profile remain backward compatible (`managed: false`,
`profile: null`). Each profile may be assigned to several tokens, including
tokens on different controllers with compatible site allowlists. Unknown profile
ids, duplicate profile ids/token names, inaccessible default sites and presets
exceeding an assigned issuing token's effective ceilings are configuration
errors. Unknown fields are rejected.

## Enforcement and client behavior

`interface`, `defaultSite` and `language` describe presentation/defaults for a
compatible app. The released app's existing token scopes and limits continue to
work; adoption of this new UI configuration is a separate client change. Print
layouts and device-specific preferences are not part of schema 1.

Use the client's stored language code. For example, `ja` selects Japanese,
`zh` Simplified Chinese and `zh-TW` Traditional Chinese for Taiwan. Omit
`language` when supporting clients that lack a requested translation.

`allowCustomVouchers: false` is a server rule. Creation must match a configured
preset's minutes, guest limit and count. Optional data/download/upload limits
are refused because these presets do not configure them. A guest name or
reference can differ from the preset label. This same check runs before any
upstream create or idempotency replay on both REST and GraphQL. Scopes, site
allowlists, quotas, expiry and ownership rules still apply independently.

Clients should fetch on connecting/reconnecting and periodically while a
managed session is active, validate schema/version, and replace the effective
configuration when its revision changes. Keep local preferences separate and
clear the active managed configuration when switching tokens or logging out.
An authentication failure must end the managed session; it must never unlock
locally editable administrator features. Tokens can read their configuration,
but cannot write profiles, grants or server configuration through this API.


## Optional shared journal

See [journal API and storage](journal.md). When enabled for a managed profile,
`/proxy/config` also includes `journal: {enabled:true, profileUuid:"UUID", scope:"SHA256_HEX_BINDING",
encryption:"none", includeCodes:false, refreshSeconds:3}`. The stable UUID is
created in the dedicated database and is public, not an access credential.
This capability is omitted when disabled or unmanaged. It participates in the
configuration revision. Older clients can ignore the new optional field.

The app has separate device-local consent for automatic proxy journal sync,
initially off. Journal pages are checked about every three seconds while active;
managed configuration retains its separate 30-second refresh. The journal need
not be open. Pending uploads are encrypted locally; the proxy receives readable
observations over HTTPS. Its connection QR includes the active scoped proxy
credential, not the real controller key or unrelated controllers. Receiving
devices still need permission to the same profile, controller and sites.
Cloud pairing/recovery/encryption is a separate protocol, not a proxy API.

Journal requests carry `X-Journal-Scope` from the configuration. A stale scope is refused before storage, including after token/controller reassignment. Clients reset cursors and retain old offline queues separately when this binding changes.
