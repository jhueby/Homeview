"""Which app, and which version, sits behind each published name. Asked of the origin directly over the LAN.

Read-only and polite: per HTTP origin one GET / plus three well-known, unauthenticated status endpoints whose
reply shape is checked strictly (Grafana /api/health, Seerr/Overseerr /api/v1/status, FastAPI /openapi.json).
TCP origins (SSH, VNC) get their greeting banner read, nothing sent. Every 6 hours.
"""
from __future__ import annotations

import http.client
import json
import re
import socket
import ssl
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

CACHE: dict = {"at": 0, "data": {}}
MAX_BODY = 256 * 1024


def _fetch(u, host: str, path: str = "/"):
    conn = (http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=6, context=ssl._create_unverified_context())
            if u.scheme == "https" else http.client.HTTPConnection(u.hostname, u.port or 80, timeout=6))
    try:
        conn.request("GET", path, headers={"Host": host, "User-Agent": "homeview-fingerprint", "Accept": "*/*"})
        r = conn.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read(MAX_BODY).decode("utf-8", "replace")
    finally:
        conn.close()


def _json(u, host, path):
    try:
        st, hd, body = _fetch(u, host, path)
        return json.loads(body) if st == 200 and "json" in hd.get("content-type", "") else None
    except (OSError, ValueError, http.client.HTTPException):
        return None


def _server(hdr: str | None):
    """'nginx/1.22.1' -> ('nginx', '1.22.1'); 'homeview Python/3.11.2' -> ('Python', '3.11.2')."""
    if not hdr:
        return None, None
    m = re.search(r"([A-Za-z][\w.\-]*)/(\d+(?:\.\d+)+)", hdr)
    return (m.group(1), m.group(2)) if m else (hdr.split()[0], None)


def http_fp(origin: str, host: str) -> dict:
    u = urllib.parse.urlparse(origin)
    try:
        st, hd, body = _fetch(u, host)
    except (OSError, http.client.HTTPException) as e:
        return {"error": f"{e.__class__.__name__}: {e}"[:120]}
    t = re.search(r"<title>(.*?)</title>", body, re.S | re.I)
    title = re.sub(r"\s+", " ", t.group(1)).strip()[:80] if t else None
    srv, srv_ver = _server(hd.get("server"))
    out = {"status": st, "server": hd.get("server"), "powered_by": hd.get("x-powered-by"), "title": title,
           "app": None, "version": None, "how": None}
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body, re.I)
    if hd.get("server", "").startswith("pve-api-daemon") or (title or "").endswith("Proxmox Virtual Environment"):
        m = re.search(r"pvemanagerlib\.js\?ver=([\d.\-]+)", body)
        out.update(app="Proxmox VE", version=m and m.group(1), how="login page asset version")
    elif (h := _json(u, host, "/api/health")) and {"database", "version"} <= set(h):
        out.update(app="Grafana", version=h["version"], how="/api/health")
    elif (s := _json(u, host, "/api/v1/status")) and {"version", "commitTag"} <= set(s):
        out.update(app="Seerr", version=s["version"], how="/api/v1/status",
                   update={"available": bool(s.get("updateAvailable")), "behind": s.get("commitsBehind")})
    elif (o := _json(u, host, "/openapi.json")) and isinstance(o.get("info"), dict):
        out.update(app=o["info"].get("title") or "FastAPI app", version=o["info"].get("version"), how="/openapi.json")
    elif gen:
        out.update(app=gen.group(1), how="generator tag")
    elif title and " - " in title and st in (200, 401):
        out.update(app=title.split(" - ")[-1].strip(), how="page title")
    elif title:
        out.update(app=title, how="page title")
    if st in (301, 302, 303, 307, 308) and not out["app"]:
        loc = hd.get("location", "")
        try:  # an app's own login page usually names it: "Login - Sonarr"
            s2, _, b2 = _fetch(u, host, urllib.parse.urlparse(loc).path or "/") if "login" in loc.lower() else (None, None, "")
            t2 = re.search(r"<title>(.*?)</title>", b2 or "", re.S | re.I)
            if t2:
                out.update(app=t2.group(1).split(" - ")[-1].strip()[:60], how="login page title")
        except (OSError, http.client.HTTPException):
            pass
    if st in (301, 302, 303, 307, 308) and not out["app"]:
        out["redirect"] = hd.get("location")
    if srv and srv not in (out["app"] or ""):
        out["stack"] = f"{srv} {srv_ver}" if srv_ver else srv
    elif out.get("powered_by"):
        out["stack"] = out["powered_by"]
    return out


def tcp_fp(origin: str, connector_host: str | None) -> dict:
    u = urllib.parse.urlparse(origin)
    host = connector_host if u.hostname in ("localhost", "127.0.0.1") and connector_host else u.hostname
    try:
        s = socket.create_connection((host, u.port or {"ssh": 22, "rdp": 3389}.get(u.scheme, 0)), timeout=5)
    except OSError as e:
        return {"error": f"{e.__class__.__name__}: {e}"[:120]}
    try:
        s.settimeout(4)
        banner = s.recv(256).decode("latin-1").strip()
    except OSError:
        banner = ""
    finally:
        s.close()
    if m := re.match(r"SSH-[\d.]+-([A-Za-z]+)_([\w.]+)\s*(.*)", banner):
        return {"app": m.group(1), "version": m.group(2), "how": "SSH banner", "detail": m.group(3) or None, "banner": banner}
    if m := re.match(r"RFB (\d+)\.(\d+)", banner):
        return {"app": "VNC server", "version": f"RFB {int(m.group(1))}.{int(m.group(2))}", "how": "VNC greeting", "banner": banner}
    return {"app": None, "version": None, "how": "TCP banner", "banner": banner[:80] or None,
            "note": "Port open, but the service doesn't announce itself." if not banner else None}


def run(routes: list[dict], force: bool = False) -> dict:
    """routes: [{host, origin, connector?}] -> {host: fingerprint}. Cached for 6 hours."""
    if not force and CACHE["data"] and time.time() - CACHE["at"] < 6 * 3600:
        return CACHE["data"]

    def one(r):
        o = r["origin"]
        scheme = urllib.parse.urlparse(o).scheme
        fp = http_fp(o, r["host"]) if scheme in ("http", "https") else tcp_fp(o, r.get("connector"))
        fp["checked"] = time.time()
        return r["host"], fp

    with ThreadPoolExecutor(6) as ex:
        data = dict(ex.map(one, [r for r in routes if r.get("origin")]))
    CACHE["at"], CACHE["data"] = time.time(), data
    return data
