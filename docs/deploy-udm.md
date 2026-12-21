# Running on the UniFi gateway itself

The proxy is a single static binary, so the box that runs your console — a
UDM, UDM Pro/SE, UDR, or Cloud Gateway — can also run the proxy. That means
one less machine, and the hop between proxy and console never leaves the
device.

Worth stating first: this is a supported *shape*, not a supported *platform*.
UniFi OS is Ubiquiti's appliance firmware; they neither promise you shell
access forever nor that `/data` layouts stay put across major updates. The
proxy itself is a normal Linux binary and does not care — but you own the
plumbing, and a firmware update may make you redo it. If that trade is not
worth it to you, a Raspberry Pi or any always-on box next to the gateway runs
the same binary with none of the caveats.

## What you need

- SSH access to the gateway (enabled in the UniFi OS settings).
- UniFi OS 2.x or later — these are Debian-based with systemd and an arm64
  userland.
- The `aarch64-unknown-linux-musl` binary from the
  [releases page](https://github.com/sushidev-team/unifi-voucher-proxy/releases).
  Static musl means no libc expectations against the firmware's userland.

## Install

```sh
# On the gateway, as root. /data survives reboots and most firmware updates.
mkdir -p /data/unifi-voucher-proxy
cd /data/unifi-voucher-proxy

# Fetch and verify the release binary (from your workstation, scp it over,
# or curl it directly if the gateway has outbound access).
tar xzf unifi-voucher-proxy-*-aarch64-unknown-linux-musl.tar.gz --strip-components 1
./unifi-voucher-proxy --version
```

Then configure exactly as anywhere else — the controller host is simply
loopback now:

```sh
./unifi-voucher-proxy fetch-fingerprint --host 127.0.0.1
./unifi-voucher-proxy hash-token --name reception-iphone
```

```toml
# /data/unifi-voucher-proxy/config.toml
[server]
bind = "0.0.0.0:8080"

[controller]
host = "127.0.0.1"

[controller.tls]
fingerprint_sha256 = "…from fetch-fingerprint…"

[[tokens]]
name = "reception-iphone"
hash = "$argon2id$…"
```

Supply the API key from the environment as usual, and check the whole chain
before wiring anything up:

```sh
UVP_CONTROLLER__API_KEY=… ./unifi-voucher-proxy doctor --config config.toml
```

## Keep it running

UniFi OS has systemd, so a unit is the clean way:

```ini
# /etc/systemd/system/unifi-voucher-proxy.service
[Unit]
Description=unifi-voucher-proxy
After=network-online.target

[Service]
ExecStart=/data/unifi-voucher-proxy/unifi-voucher-proxy serve --config /data/unifi-voucher-proxy/config.toml
Environment=UVP_CONTROLLER__API_KEY=…
Restart=on-failure
User=nobody
# The binary needs nothing but a socket; take everything else away.
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

```sh
systemctl daemon-reload
systemctl enable --now unifi-voucher-proxy
```

Two caveats, both firmware-related:

- `/etc/systemd` may not survive a firmware update. Keep a copy of the unit
  in `/data/unifi-voucher-proxy/` and expect to re-link it after major
  updates. The community `unifios-utilities` on-boot script is the usual way
  to automate that, at your own risk.
- If you configure `audit.file` or `audit.sqlite`, point them into `/data` too
  (for example `/data/unifi-voucher-proxy/audit.sqlite3`). SQLite's parent
  directory must be writable for its WAL/SHM sidecars. Use local storage.

## Reaching it

The gateway's firewall is UniFi's own. Open the proxy port (8080, or whatever
you bind) towards the network your voucher clients live on — and *only* that
network. The guest network itself has no business reaching the proxy; the
vouchers it issues are for the captive portal, not for the guests to mint.
