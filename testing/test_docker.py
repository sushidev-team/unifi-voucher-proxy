#!/usr/bin/env python3
"""Exercise the actual runtime image against an isolated TLS controller."""
import argparse
from contextlib import ExitStack, closing
import http.client
import json
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
API = "/proxy/network/integration/v1/sites"
VOUCHERS = API + "/default/hotspot/vouchers"
CONFIG = "/etc/unifi-voucher-proxy/config.toml"
SANDBOX = ["--pull=never", "--read-only", "--cap-drop=ALL",
           "--security-opt=no-new-privileges"]


def docker(*args):
    return subprocess.check_output(["docker", *args], cwd=ROOT, text=True).strip()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def image(cleanup, local, target=None):
    if local:
        return docker("image", "inspect", "-f", "{{.Id}}", "--", local)
    tag = "uvp-test-" + secrets.token_hex(8) + ":local"
    flags = ["--target", target] if target else []
    docker("build", *flags, "-t", tag, ".")
    cleanup.callback(docker, "image", "rm", tag)
    return tag


def container(cleanup, *args):
    cid = docker("create", *SANDBOX, *args)
    cleanup.callback(docker, "rm", "-fv", cid)
    return cid


def wait_for(cid, probe):
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        require(docker("inspect", "-f", "{{.State.Running}}", cid) == "true",
                "Test container exited during startup")
        try:
            value = probe()
            if value:
                return value
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.25)
    raise TimeoutError("Test container did not become ready")


def port(cid, internal):
    host, number = docker("port", cid, f"{internal}/tcp").split(":")
    require(host == "127.0.0.1", "Expected a loopback-only port")
    return int(number)


def request(number, path, token=None, body=None, method="GET", expected=200):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-API-KEY"] = token
    with closing(http.client.HTTPConnection("127.0.0.1", number, timeout=8)) as conn:
        conn.request("POST" if body else method, path, json.dumps(body) if body else None, headers)
        with conn.getresponse() as res:
            require(res.status == expected, f"{path} returned {res.status}, expected {expected}")
            data = res.read()
            return data.decode() if path == "/metrics" else json.loads(data or b"null")


def exercise(proxy, fake, token):
    api = port(fake, 8080)
    wait_for(proxy, lambda: request(api, "/healthz"))
    require(request(api, "/readyz")["status"] == "ready", "TLS controller unavailable")
    docker("exec", proxy, "/usr/local/bin/unifi-voucher-proxy", "doctor", "--config", CONFIG)
    require(request(api, API, token)["data"][0]["id"] == "default", "Missing test site")

    ids = []
    for count in [100] * 10 + [3]:
        result = request(api, VOUCHERS, token, {"name": "Docker", "count": count, "timeLimitMinutes": 60})
        ids.extend(item["id"] for item in result["vouchers"])
    require(len(ids) == len(set(ids)) == 1003, "Expected 1003 distinct vouchers")
    for offset in (0, 1000, 1003):
        page = request(api, f"{VOUCHERS}?limit=1000&offset={offset}", token)
        require(page["totalCount"] == 1003 and page["offset"] == offset and
                [row["id"] for row in page["data"]] == ids[offset:offset+1000],
                f"Wrong voucher page at offset {offset}")
    result = request(api, "/graphql", token, {
        "query": '{ vouchers(siteId: "default", limit: 3, offset: 1000) { id } }'})
    require([v["id"] for v in result["data"]["vouchers"]] == ids[-3:], "GraphQL page mismatch")
    request(api, VOUCHERS + "/" + ids[-1], token, method="DELETE")
    require(request(api, VOUCHERS + "?offset=1000", token)["totalCount"] == 1002, "Revoke failed")
    metrics = request(port(fake, 9090), "/metrics")
    require('uvp_vouchers_created_total{token="docker-test"} 1003' in metrics, "Wrong metric")
    print("Proxy image passed TLS readiness, doctor, 1003 vouchers, REST, GraphQL, revoke and metrics")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", help="use a local proxy image instead of building")
    parser.add_argument("--controller-image", help="use a local fake-controller image")
    args = parser.parse_args()
    with ExitStack() as cleanup:
        proxy_image = image(cleanup, args.image)
        fake_image = image(cleanup, args.controller_image, "fake-controller")
        # The controller owns a private network namespace shared with this
        # proxy only. Its TLS port stays on their internal loopback.
        fake = container(cleanup, "-p", "127.0.0.1::8080", "-p", "127.0.0.1::9090", fake_image)
        docker("start", fake)
        fingerprint = wait_for(fake, lambda: re.search(
            r"fingerprint\s+([0-9a-f]{64})", docker("logs", fake))).group(1)

        issued = docker("run", "--rm", *SANDBOX, "--network=none", proxy_image,
                        "hash-token", "--name", "docker-test")
        token = re.search(r"uvp_[A-Za-z0-9_-]+", issued).group()
        hashed = re.search(r'\$argon2[^"]+', issued).group()
        config = Path(cleanup.enter_context(tempfile.TemporaryDirectory())) / "config.toml"
        config.write_text(f"""[server]
bind = "0.0.0.0:8080"
metrics_bind = "0.0.0.0:9090"
behind_https_proxy = true
[controller]
host = "https://127.0.0.1:8443"
api_key = "test-api-key"
[controller.tls]
fingerprint_sha256 = "{fingerprint}"
[limits]
max_vouchers_per_request = 100
rate_limit_per_minute = 0
rate_limit_per_ip_per_minute = 0
max_vouchers_per_day = 0
[[tokens]]
name = "docker-test"
hash = "{hashed}"
sites = ["default"]
scopes = ["sites:read", "vouchers:read", "vouchers:create", "vouchers:revoke"]
""")
        config.chmod(0o644)  # Non-root image, only a one-run hash in a private directory.
        proxy = container(cleanup, "--network", f"container:{fake}",
                          "--mount", f"type=bind,source={config},target={CONFIG},readonly",
                          proxy_image)
        docker("start", proxy)
        exercise(proxy, fake, token)


if __name__ == "__main__":
    main()
