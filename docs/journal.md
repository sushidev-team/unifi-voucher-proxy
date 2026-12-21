# Shared proxy journal (current source)

This optional store parallels the cloud app journal **without E2E encryption**.
The proxy operator can read configuration and journal contents. It never calls
our cloud service. It is client-submitted observations, not an authoritative or
tamper-proof record of all controller activity. Ordinary process, JSONL and
`[audit].sqlite` events continue to exclude credentials, voucher codes and labels.

## Guided configuration

Run `unifi-voucher-proxy setup --config config.toml`, choose **8 Shared journal**,
then review/save (5), check-config and reload. Setup edits only the draft/file;
it does not open storage or reload a running service. Use a dedicated directory
writable by the runtime user; mount it in Docker (including -wal/-shm files).

```toml
[journal]
sqlite = "/var/lib/unifi-voucher-proxy/journal.sqlite3"
include_codes = false
max_entries = 100000
```

Absent `sqlite` disables the service. `include_codes` defaults false; explicitly
select true only if retaining actual voucher codes is intended. Historical rows
are not scrubbed when changing this flag. `max_entries` is per managed profile,
shared across controllers; range 1–1000000. New databases are private (0600),
WAL/FULL synchronous, application id UVPJ, schema 1. Symlinks, hardlinks,
non-files, unrelated databases and unsupported schemas are refused. Disk and
backup encryption/access/retention remain the operator's responsibility.
Use a different file from the audit database. Back up SQLite using its online
backup API or a consistent snapshot; copying only the main file can miss WAL data.

## Connection, UUID and permissions

The existing `X-API-KEY` or Bearer proxy token authorizes every request. Tokens
must reference a managed `client_profile` and grant `vouchers:read`. A profile
UUID is created durably in SQLite, reused after restart/reload and advertised in
`GET /proxy/config` only while the journal is enabled:

```json
{"journal":{"enabled":true,"profileUuid":"00000000-0000-4000-8000-000000000001","scope":"SHA256_HEX_OF_UUID_SLASH_CONTROLLER_NAME","encryption":"none","includeCodes":false,"refreshSeconds":3}}
```

The UUID and scope binding are public, never passwords. Every journal request
must send `X-Journal-Scope` with the exact scope from `/proxy/config`. The server
checks it against the current profile/controller assignment before reading or
writing. A missing/stale scope returns 403; refresh configuration and reset the
read cursor. Keep offline queues separate by this scope so controller reassignment
cannot misattribute old entries. Scope is lowercase SHA-256 hex of the UTF-8
string `profileUuid/controllerName`; use the advertised value. Controller names
are logical journal identities: use a different name for a different controller
when its history must remain separate.

The UUID is public, never a password. This optional field participates in the
config revision. Read/write queries always constrain the managed profile,
assigned controller and token's site allowlist; wildcard sites remain confined
to that profile/controller. All journal calls use existing per-token rates; size
limits still apply. Use individual credentials per person/device and allow for
about 20 journal reads/minute/device plus settings/voucher requests. Sharing one
token shares both its identity and its quota. Setup/TOML remains the only way to
maintain central settings; no client-token administration API is added.

The app starts automatic journal sync OFF per device. It checks pages every
three seconds while active, even with the dialog closed; mobile suspension is
not background push. Manual refresh is available while sync is off. The
managed settings refresh independently at 30 seconds, on resume and manually.
Turning sync off stops new observations/uploads, without deleting server data.
Pending uploads remain encrypted in the app's local outbox (desktop SQLite);
only the protected key is in OS storage. Entries are decrypted in memory for
HTTPS transmission, because this proxy journal is intentionally server-readable.

**Share this proxy connection** exports only the active proxy connection and
its token in the existing profile QR/invitation format. It does not include
unrelated controllers. Import via the mobile profile scanner or pasted profile
invitation. This is different from a cloud Sharing code or UUID/password owner
recovery. A recipient receives that proxy token's existing rights. Use separate
tokens for separate attribution/revocation. A copied token must be revoked or
rotated server-side to stop future access; copied records cannot be recalled.

## HTTP protocol

`POST /proxy/journal`, JSON, 1–100 entries:

```json
{"entries":[{"id":"00000000-0000-4000-8000-000000000002","site":"site-a","action":"observed","at":"2026-11-13T00:00:00Z","code":"12345-67890"}]}
```

`id` is a client-generated event UUID; `site` is an allowed site ID, ASCII
letters/digits/-/_, length 1–128. `action` is observed, created or revoked;
`at` is an RFC3339 timestamp up to 64 bytes. Optional `code` is at most 128 bytes,
without control characters; it is discarded before persistence when
include_codes is false. Unknown fields are rejected. No controller keys,
proxy credentials, OS usernames or guest labels are accepted in event bodies.

The whole batch commits atomically. HTTP 204 accepts new entries and exact
retries. Reusing an event ID with different contents in the same profile and
controller returns 409. At capacity new entries return 507; exact retries still
succeed. No automatic trimming or silent overwrite occurs. Old code-bearing
entries are compared without code if the current policy excludes codes, so a
stricter policy does not break an otherwise identical pending retry.
401 means bad/missing token; 403 means missing profile/scope/site or disabled
journal; 400/422 means invalid query/body; 429 is an existing request-rate limit.
Generic storage failures return 500 without database paths/credentials.

`GET /proxy/journal?after=0` returns at most 100 ordered entries:

```json
{"profileUuid":"00000000-0000-4000-8000-000000000001","scope":"SHA256_HEX_OF_UUID_SLASH_CONTROLLER_NAME","encryption":"none","items":[{"sequence":1,"event":{"id":"00000000-0000-4000-8000-000000000002","site":"site-a","action":"observed","at":"2026-11-13T00:00:00Z"}}],"cursor":1}
```

Responses are `Cache-Control: no-store`. Fetch pages after the last committed
cursor until fewer than 100 items arrive; gaps are legitimate because scopes
filter rows. Cursor is nonnegative; an empty page preserves the supplied cursor.
There is no journal SSE/GraphQL endpoint. These routes do not call UniFi.

## SQL queries and retention

The dedicated database contains `journal_profiles(profile_id,uuid)` and
`voucher_journal(sequence,profile_id,controller,site,event_id,payload)`. Values
are bound SQL parameters. Example local analysis (operator access required):

```sql
SELECT sequence, profile_id, controller, site,
       json_extract(payload, '$.action') AS action,
       json_extract(payload, '$.at') AS observed_at,
       json_extract(payload, '$.code') AS voucher_code
FROM voucher_journal ORDER BY sequence DESC LIMIT 100;
```

Plan retention for voucher codes and timestamps. Full storage needs deliberate
operator maintenance; back up/review first, then remove expired rows in a
transaction according to your own policy. Keep `journal_profiles` and SQLite's
sequence state so UUIDs/cursors stay stable. Deletion frees logical capacity;
secure removal from files/backups is a separate operator task. Clients that
already displayed/copied records may retain them; reconnect/reload clears their
in-memory snapshot. Removing/recreating the database changes profile UUIDs and
requires client refresh. No retention/delete API is granted to client tokens.
