"""Shared by the deploy scripts: deploy/site.env, running commands on the Homeview host, the Cloudflare API."""
from __future__ import annotations

import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SITE = os.environ.get("SITE_ENV") or os.path.join(HERE, "site.env")
REMOTE_ENV = "/etc/homeview/homeview.env"
DOCKER_ENV = os.path.join(ROOT, "docker", "homeview.env")


def load_site(path: str = SITE) -> dict:
    out = {}
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    out[k.strip()] = v.strip().strip('"').strip("'")
    except FileNotFoundError:
        sys.exit(f"{path} not found. Copy deploy/site.env.example to deploy/site.env and fill it in.")
    return out


CFG = load_site()


def need(key: str) -> str:
    v = CFG.get(key)
    if not v:
        sys.exit(f"{key} is not set in {SITE} (see deploy/site.env.example)")
    return v


def yes(key: str) -> bool:
    return CFG.get(key, "").lower() in ("1", "yes", "true", "on")


# ------------------------------------------------------------------------------------------ the Homeview host
def _local() -> bool:
    return need("SSH_HOST") == "local"


def have_ssh() -> None:
    if not _local() and not shutil.which("ssh"):
        sys.exit("ssh is not installed or not on PATH")


def run(cmd: str, stdin: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    """Run a shell command on the Homeview host as root. Bytes in and out: text mode on Windows would send CRLF."""
    key = ["-i", os.path.expanduser(CFG["SSH_KEY"])] if CFG.get("SSH_KEY") else []
    argv = ["sh", "-c", cmd] if _local() else ["ssh", *key, "-o", "BatchMode=yes", need("SSH_HOST"), cmd]
    r = subprocess.run(argv, input=(stdin or "").encode(), capture_output=True)
    res = subprocess.CompletedProcess(argv, r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace"))
    if check and r.returncode:
        sys.exit(f"failed on the Homeview host: {cmd[:120]}\n{res.stderr}")
    return res


def put(src: str, dest: str, mode: str = "644") -> None:
    """Install one text file on the host (LF line endings, owned by root)."""
    with open(src, encoding="utf-8") as f:
        text = f.read().replace("\r\n", "\n")
    run(f"install -D -m {mode} -o root -g root /dev/stdin {dest}", stdin=text)


def _docker() -> bool:
    return need("SSH_HOST") == "docker"


def restart() -> None:
    if _docker():
        r = subprocess.run(["docker", "compose", "up", "-d", "--force-recreate", "homeview"], cwd=ROOT)
        if r.returncode:
            sys.exit("settings saved, but `docker compose up -d` failed; run it yourself")
    else:
        run("systemctl restart homeview")


def check_env() -> None:
    """Stop before anything is created if there is nowhere to put the result."""
    if _docker() and not os.path.isfile(DOCKER_ENV):
        sys.exit(f"{DOCKER_ENV} not found: copy docker/homeview.env.example there first")
    if not _docker():
        run(f"test -s {REMOTE_ENV}")


def set_env(values: dict) -> None:
    """Replace these settings in homeview.env and restart Homeview. Values travel on stdin, never in argv."""
    if _docker():
        with open(DOCKER_ENV, encoding="utf-8") as f:
            cur = f.read()
    else:
        cur = run(f"cat {REMOTE_ENV}").stdout
    keep = [ln for ln in cur.splitlines() if not ln.startswith(tuple(f"{k}=" for k in values))]
    new = "\n".join(keep + [f"{k}={v}" for k, v in values.items()]) + "\n"
    if _docker():
        with open(DOCKER_ENV, "w", encoding="utf-8", newline="\n") as f:
            f.write(new)
        return restart()
    run(f"install -m 640 -o root -g homeview /dev/stdin {REMOTE_ENV} && systemctl restart homeview", stdin=new)


# ------------------------------------------------------------------------------------------ Cloudflare
def cf(method: str, path: str, body=None, raw: bytes | None = None, ctype: str = "application/json") -> dict:
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request("https://api.cloudflare.com/client/v4" + path, method=method, data=data,
                                 headers={"Authorization": f"Bearer {need('CF_API_TOKEN')}", "Content-Type": ctype})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            d = json.loads(e.read() or b"{}")
        except ValueError:
            d = {}
        return d | {"success": False, "http": e.code}


def cf_ok(d: dict, what: str):
    """The result, or stop with Cloudflare's own message."""
    if not d.get("success"):
        sys.exit(f"Cloudflare: {what} failed (HTTP {d.get('http')}): {d.get('errors')}")
    return d.get("result")


def account() -> str:
    return need("CF_ACCOUNT_ID")


def zone_for(host: str) -> dict:
    zones = cf_ok(cf("GET", "/zones?per_page=50"), "listing zones")
    z = max((z for z in zones if host == z["name"] or host.endswith("." + z["name"])), key=lambda z: len(z["name"]), default=None)
    if not z:
        sys.exit(f"no zone on this account covers {host}")
    return z


def tunnel() -> dict:
    """The tunnel named in site.env, or the only one there is."""
    ts = cf_ok(cf("GET", f"/accounts/{account()}/cfd_tunnel?is_deleted=false"), "listing tunnels")
    name = CFG.get("TUNNEL_NAME")
    hit = [t for t in ts if t["name"] == name] if name else ts
    if len(hit) != 1:
        sys.exit(f"set TUNNEL_NAME in {SITE} to one of: {', '.join(t['name'] for t in ts) or '(no tunnels found)'}")
    return hit[0]


def tunnel_config(t: dict) -> dict:
    cfg = (cf_ok(cf("GET", f"/accounts/{account()}/cfd_tunnel/{t['id']}/configurations"), "reading the tunnel") or {}).get("config")
    if not cfg or "ingress" not in cfg:
        sys.exit(f"tunnel {t['name']} isn't managed from the dashboard (or has no routes yet); add the route to its own config instead")
    return cfg


def backup(name: str, data) -> str:
    d = os.path.join(HERE, "backups")
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, f"{re.sub(r'[^A-Za-z0-9.-]', '_', name)}_{datetime.datetime.now():%Y%m%d-%H%M%S}.json")
    with open(p, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
    return p
