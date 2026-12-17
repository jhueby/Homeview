"""External attack surface: what someone on the internet can see and reach. Stdlib only.

Per public hostname (layout.json "surface"): its public DNS answer (Cloudflare DoH, not the LAN's own DNS),
then one plain HTTPS GET sent to that public address with the right SNI/Host, recording whether Cloudflare
Access asks for a login, the origin asks for one, or the site just answers, plus the TLS certificate.
For the home IP: Shodan InternetDB (what internet-wide scanners have seen open). Certificate-transparency
logs (crt.sh) flag hostnames that exist publicly but aren't in the inventory. The port scan of the home IP is done from
outside by the Cloudflare Worker in scanner/; this module only asks for it and reads the answer.
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import cfconfig
import config
import fingerprint
import updates

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"
CACHE: dict = {"cf_nets": [], "cf_at": 0, "shodan": None, "shodan_ip": None, "shodan_at": 0, "ct": None, "ct_at": 0}
PORT_NAMES = {21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 81: "HTTP", 110: "POP3", 135: "Windows RPC",
              139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB file sharing", 465: "SMTPS", 587: "mail submission",
              993: "IMAPS", 995: "POP3S", 1433: "SQL Server", 1723: "PPTP VPN", 1883: "MQTT", 2375: "Docker API",
              3000: "web app", 3306: "MySQL", 3389: "Remote Desktop", 4443: "HTTPS", 5000: "Synology DSM",
              5001: "Synology DSM (HTTPS)", 5003: "Synology", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
              6690: "Synology Drive", 7547: "TR-069 (ISP router management)", 8000: "web app", 8006: "Proxmox",
              8080: "web app", 8081: "web app", 8123: "Home Assistant", 8443: "HTTPS", 8888: "web app",
              9000: "web app", 9090: "Prometheus / Cockpit", 9100: "node exporter / printer", 10000: "Webmin",
              32400: "Plex", 51413: "BitTorrent"}


def _get(url: str, headers: dict | None = None, timeout: float = 15) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def public_ip() -> str | None:
    for line in _get("https://1.1.1.1/cdn-cgi/trace", timeout=10).decode().splitlines():
        if line.startswith("ip="):
            return line[3:].strip()
    return None


def doh(name: str) -> list[str]:
    """A + AAAA from Cloudflare's public resolver (the internet's view, not split-horizon LAN DNS)."""
    # by IP: Pi-hole blocklists commonly block the cloudflare-dns.com name to stop DoH bypass
    ips = []
    for rtype in ("A", "AAAA"):
        q = urllib.parse.urlencode({"name": name, "type": rtype})
        for server in ("1.1.1.1", "1.0.0.1"):
            try:
                d = json.loads(_get(f"https://{server}/dns-query?{q}", {"accept": "application/dns-json"}, 10))
                break
            except OSError:
                d = None
        if d is None:
            raise OSError("public DNS (1.1.1.1 / 1.0.0.1) unreachable")
        ips += [a["data"] for a in d.get("Answer", []) if a.get("type") in (1, 28)]
    return ips


def cf_nets():
    if not CACHE["cf_nets"] or time.time() - CACHE["cf_at"] > 86400:
        nets = []
        for u in ("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"):
            nets += [ipaddress.ip_network(x) for x in _get(u, timeout=10).decode().split() if x]
        CACHE["cf_nets"], CACHE["cf_at"] = nets, time.time()
    return CACHE["cf_nets"]


def ip_class(ip: str, home: str | None) -> str:
    a = ipaddress.ip_address(ip)
    if ip == home:
        return "home"
    if a.is_private or a.is_loopback or a.is_link_local:
        return "private"
    if any(a in n for n in cf_nets() if n.version == a.version):
        return "cloudflare"
    return "other"


SEC_HEADERS = ("content-security-policy", "x-frame-options", "x-content-type-options", "strict-transport-security",
               "referrer-policy", "x-powered-by")


def https_check(host: str, ip: str, path: str = "/", hop: bool = True) -> dict:
    """GET https://host/ sent to `ip`. Returns status, redirect, server header, browser security headers and
    certificate facts. A redirect to another path on the same host is followed once, so a login page is judged by
    the page itself rather than by the redirect in front of it."""
    out = _https_once(host, ip, path)
    loc = out.get("location") or ""
    u = urllib.parse.urlparse(loc)
    if hop and out.get("status") in (301, 302, 303, 307, 308) and u.path and (not u.netloc or u.netloc.lower() == host):
        page = _https_once(host, ip, u.path + (f"?{u.query}" if u.query else ""))
        if page.get("status") and not page.get("error"):
            out["page"] = {"path": u.path, "status": page["status"]}
            out["headers"] = page.get("headers", {})
    return out


def _https_once(host: str, ip: str, path: str) -> dict:
    out: dict = {}
    try:
        raw = socket.create_connection((ip, 443), timeout=8)
    except OSError as e:
        return {"error": f"no answer on {ip}:443 ({e.__class__.__name__})"}
    try:
        try:
            s = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
            out["tls_ok"] = True
            cert = s.getpeercert()
            out["cert_expires"] = ssl.cert_time_to_seconds(cert["notAfter"])
            issuer = dict(x[0] for x in cert.get("issuer", []))
            out["cert_issuer"] = issuer.get("organizationName") or issuer.get("commonName")
        except ssl.SSLCertVerificationError as e:
            out["tls_ok"] = False
            out["tls_error"] = e.verify_message or str(e)
            raw = socket.create_connection((ip, 443), timeout=8)
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            s = ctx.wrap_socket(raw, server_hostname=host)
        s.settimeout(10)
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {UA}\r\nAccept: text/html\r\nConnection: close\r\n\r\n".encode())
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 65536:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
        s.close()
        lines = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
        parts = lines[0].split() if lines else []
        out["status"] = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
        hdr = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdr[k.strip().lower()] = v.strip()
        out["location"] = hdr.get("location")
        out["server"] = hdr.get("server")
        out["headers"] = {k: hdr[k][:300] for k in SEC_HEADERS if k in hdr}
    except (OSError, ssl.SSLError, ValueError) as e:
        out.setdefault("error", f"{e.__class__.__name__}: {e}"[:140])
    return out


def exposure(h: dict, dns: list[dict], web: dict | None) -> str:
    classes = {d["class"] for d in dns}
    if h["kind"] == "thirdparty":
        return "third-party"
    if not dns:
        return "no-dns"
    if "home" in classes:
        return "home"
    if classes == {"private"}:
        return "private-dns"
    if not web or web.get("error") and web.get("status") is None:
        return "unreachable"
    st, loc = web.get("status"), (web.get("location") or "")
    if st in (301, 302, 303, 307, 308):
        if "cloudflareaccess.com" in loc:
            return "access"
        u = urllib.parse.urlparse(loc)
        if u.netloc and u.netloc.lower() != h["host"]:
            return "redirect"                        # just sends visitors to another public name
        if any(k in u.path.lower() for k in ("login", "signin", "sign-in", "auth", "sso")):
            return "app-login"                       # the app's own login page, no Cloudflare login in front
    if st == 401:
        return "origin-auth"
    if st == 403:
        return "blocked"
    if st and st >= 500:
        return "unreachable"
    return "public-ok" if h.get("public_ok") else "public"


def check_host(h: dict, home: str | None) -> dict:
    name = h["host"]
    res = {k: h[k] for k in ("host", "kind", "target", "origin", "public_ok") if k in h}
    try:
        res["dns"] = [{"ip": ip, "class": ip_class(ip, home)} for ip in doh(name)]
    except Exception as e:  # noqa: BLE001
        res["dns"], res["dns_error"] = [], str(e)[:120]
    web = None
    target_ip = next((d["ip"] for d in res["dns"] if d["class"] in ("cloudflare", "home", "other") and ":" not in d["ip"]), None)
    if target_ip and h["kind"] not in ("thirdparty", "dnsonly"):
        web = https_check(name, target_ip)
        if web.get("error") and next((d for d in res["dns"] if d["class"] == "home"), None):
            web["note"] = "Your home IP couldn't be reached from inside (no hairpin NAT), so this was not tested end-to-end."
    res["web"] = web
    res["exposure"] = exposure(h, res["dns"], web)
    return res


def shodan(ip: str) -> dict:
    if CACHE["shodan"] is not None and CACHE["shodan_ip"] == ip and time.time() - CACHE["shodan_at"] < 6 * 3600:
        return CACHE["shodan"]
    try:
        d = json.loads(_get(f"https://internetdb.shodan.io/{ip}", timeout=15))
        d["known"] = True
    except urllib.error.HTTPError as e:
        d = {"known": False, "ports": [], "vulns": [], "cpes": [], "hostnames": [], "tags": []} if e.code == 404 else {"error": str(e)}
    except Exception as e:  # noqa: BLE001
        d = {"error": str(e)[:120]}
    CACHE.update(shodan=d, shodan_ip=ip, shodan_at=time.time())
    return d


def ct_names(zones: list[str]) -> list[str] | None:
    if CACHE["ct"] is not None and time.time() - CACHE["ct_at"] < 12 * 3600:
        return CACHE["ct"]
    names = set()
    try:
        for z in zones:
            for row in json.loads(_get(f"https://crt.sh/?q=%25.{z}&output=json", timeout=40)):
                for n in str(row.get("name_value", "")).lower().split("\n"):
                    n = n.strip().lstrip("*.")
                    if n.endswith(z):
                        names.add(n)
    except Exception:  # noqa: BLE001 - crt.sh is often slow; try again next round
        return CACHE["ct"]
    CACHE["ct"], CACHE["ct_at"] = sorted(names), time.time()
    return CACHE["ct"]


HIST = os.environ.get("HIST_DIR", "/var/lib/homeview-history")
PORTSCANS = os.path.join(HIST, "portscans")
KEEP_PORTSCANS = 120          # 30 days at one scan per 6 h


def _save_portscan(d: dict) -> None:
    """Every good outside scan is kept as portscans/<UTC stamp>.json (history, diffs, survives restarts)."""
    try:
        os.makedirs(PORTSCANS, exist_ok=True)
        name = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + ".json"
        with open(os.path.join(PORTSCANS, name + ".tmp"), "w", encoding="utf-8") as fh:
            json.dump(d, fh, indent=1)
        os.replace(os.path.join(PORTSCANS, name + ".tmp"), os.path.join(PORTSCANS, name))
        for old in sorted(f for f in os.listdir(PORTSCANS) if f.endswith(".json"))[:-KEEP_PORTSCANS]:
            os.remove(os.path.join(PORTSCANS, old))
    except OSError:
        pass


def _last_portscan() -> tuple[dict, float] | None:
    try:
        f = max(f for f in os.listdir(PORTSCANS) if f.endswith(".json"))
        p = os.path.join(PORTSCANS, f)
        with open(p, encoding="utf-8") as fh:
            return json.load(fh), os.path.getmtime(p)
    except (OSError, ValueError):
        return None


def external_scan(force: bool = False, every_h: float = 6) -> dict | None:
    """Ask the homeview-scanner Worker (scanner/worker.js) to TCP-scan our own public IP from Cloudflare's network.
    Every `every_h` hours (or now, with force); after a failure, retry in 30 minutes and keep showing the last good result.
    After a restart the newest saved scan is picked up, so a restart neither loses it nor triggers a rescan."""
    url, key = os.environ.get("SCAN_URL"), os.environ.get("SCAN_KEY")
    if not url or not key:
        return None
    if "scan" not in CACHE and (last := _last_portscan()):
        CACHE["scan"], CACHE["scan_at"] = last
    if not force and CACHE.get("scan") and time.time() - CACHE.get("scan_at", 0) < every_h * 3600:
        return CACHE["scan"]
    try:
        # one small batch per request (the Worker's 6-connection limit); batch 0 says how many there are
        hdr = {"X-Scan-Key": key}
        get = lambda i: json.loads(_get(f"{url}?batch={i}", hdr, timeout=60))  # noqa: E731
        first = get(0)
        n = int(first.get("batches") or 1)
        with ThreadPoolExecutor(4) as ex:
            parts = [first] + list(ex.map(get, range(1, n)))
        if any(p.get("error") for p in parts):
            raise RuntimeError(next(p["error"] for p in parts if p.get("error")))
        d = {k: first.get(k) for k in ("ip", "family", "colo", "scanned_at", "ports")}
        d.update(batches=n, took_ms=max(p.get("took_ms") or 0 for p in parts),
                 colos=sorted({p.get("colo") for p in parts if p.get("colo")}),
                 results=sorted((r for p in parts for r in p["results"]), key=lambda r: r["port"]))
        CACHE["scan"], CACHE["scan_at"] = d, time.time()
        _save_portscan(d)
        return d
    except Exception as e:  # noqa: BLE001
        CACHE["scan_at"] = time.time() - every_h * 3600 + 1800
        last = CACHE.get("scan")
        return (last | {"last_error": str(e)[:140]}) if last and not last.get("error") else {"error": str(e)[:140]}


def answers_as(r: dict) -> str:
    """What an outsider sees on an open port, in words (from the Worker's banner grab)."""
    for k, label in (("https", "HTTPS"), ("http", "HTTP")):
        h = r.get(k)
        if h:
            bits = [f"{label} {h['status']}"] + [f"{n} {h[n]!r}" for n in ("server", "title") if h.get(n)]
            if h.get("plex"):
                bits.append("Plex")
            if h.get("location"):
                bits.append(f"redirects to {h['location']}")
            return ", ".join(bits)
    if r.get("banner"):
        return f"banner {r['banner'][:100]!r}"
    if r.get("tls"):
        return "a TLS service" + (" whose certificate isn't publicly trusted" if r.get("tls_error") else "")
    if r.get("tls_error"):
        return "something that didn't answer plain HTTP and refused a trusted TLS handshake (self-signed certificate?)"
    return "nothing identifiable"


def port_names(st: dict) -> dict:
    return {**PORT_NAMES, **{int(k): v for k, v in st["port_names"].items()}}


def findings(hosts: list[dict], sh: dict, unlisted: list[str], ip: str | None, scan: dict | None = None,
             expected_ports: tuple = (), cfg: dict | None = None) -> list[dict]:
    out = []
    st = config.settings(cfg or {})
    names = port_names(st)
    add = lambda sev, title, detail, host=None: out.append({"sev": sev, "title": title, "detail": detail, "host": host})  # noqa: E731
    now = time.time()
    for h in hosts:
        exp, web, t = h["exposure"], h.get("web") or {}, (h.get("target") or "").lower()
        sensitive = any(k in t for k in st["sensitive"])
        if exp == "public":
            add("high" if sensitive else "medium", f"{h['host']} answers without a login",
                f"No Cloudflare Access in front of {h.get('target')}. Fine if it's meant to be public; otherwise put it behind an Access app.", h["host"])
        if exp == "app-login":
            add("medium" if sensitive else "low", f"{h['host']} is protected only by the app's own login",
                f"The internet reaches {h.get('target')}'s login page directly; there's no Cloudflare Access in front, so its own "
                "password security is the only barrier.", h["host"])
        if exp == "redirect":
            add("info", f"{h['host']} redirects elsewhere", f"Sends visitors to {web.get('location')}.", h["host"])
        if exp == "home":
            seen = "Shodan has seen nothing open on it, and port 443 didn't answer from inside, so today it mostly reveals the address." \
                if not (sh.get("ports")) else "Shodan sees open ports on that IP (listed separately)."
            add("medium", f"{h['host']} points straight at your home IP",
                "Anyone can learn your home IP from this name, and whatever answers on that IP is reachable directly, "
                f"not through Cloudflare. {seen}", h["host"])
        if exp == "private-dns":
            add("low", f"{h['host']} publishes a private address",
                "A LAN address in public DNS leaks internal addressing. Harmless to reach, but worth removing if unused.", h["host"])
        if exp == "unreachable" and h["kind"] == "tunnel":
            add("low", f"{h['host']} isn't answering",
                "The DNS record still exists but nothing serves it. Remove stale records so they can't be reused.", h["host"])
        if exp in ("app-login", "public", "public-ok", "origin-auth") and web.get("status") and "headers" in web:
            hd = web["headers"]
            csp = hd.get("content-security-policy", "")
            missing = [n for n, ok in (("Content-Security-Policy", bool(csp)),
                                       ("clickjacking protection (X-Frame-Options / frame-ancestors)",
                                        "x-frame-options" in hd or "frame-ancestors" in csp),
                                       ("X-Content-Type-Options: nosniff", "nosniff" in hd.get("x-content-type-options", "")),
                                       ("Referrer-Policy", "referrer-policy" in hd)) if not ok]
            weak = [d for d in ("'unsafe-inline'", "'unsafe-eval'") if d in csp and "script-src" in csp]
            if missing or weak:
                login = exp in ("app-login", "origin-auth")
                sev = "medium" if (login and not csp) else "low"
                add(sev, f"{h['host']} is missing browser security headers",
                    ("Missing: " + "; ".join(missing) + ". " if missing else "")
                    + (f"Its CSP allows {' and '.join(weak)} scripts, which defeats most of its XSS protection. " if weak else "")
                    + ("Without a CSP, any cross-site-scripting bug in the app can run attacker script with the signed-in "
                       "user's session; without frame protection, the login page can be framed for clickjacking. " if not csp else "")
                    + "These can be added at Cloudflare (a response-header Transform Rule) without touching the app.", h["host"])
            if hd.get("x-powered-by"):
                add("info", f"{h['host']} names its framework",
                    f"It answers with X-Powered-By: {hd['x-powered-by']}. Harmless alone, but it tells attackers which exploits to try; "
                    "a Cloudflare Transform Rule can strip it.", h["host"])
        if web.get("tls_ok") is False:
            add("medium", f"{h['host']} has an invalid certificate", web.get("tls_error") or "verification failed", h["host"])
        if web.get("cert_expires"):
            days = (web["cert_expires"] - now) / 86400
            if days < st["cert_warn_days"]:
                add("high" if days < 7 else "medium", f"{h['host']} certificate expires in {max(0, int(days))} days",
                    f"Issued by {web.get('cert_issuer') or '?'}.", h["host"])
    if sh.get("known"):
        for p in sh.get("ports") or []:
            add("medium", f"Port {p} open on your home IP", "Seen by Shodan's internet-wide scans: this is reachable directly, bypassing Cloudflare.")
        if sh.get("vulns"):
            add("high", f"{len(sh['vulns'])} known vulnerabilities reported on your home IP",
                ", ".join(sorted(sh["vulns"])[:12]) + (" …" if len(sh["vulns"]) > 12 else ""))
    elif sh.get("known") is False:
        seen_open = sorted(r["port"] for r in (scan or {}).get("results") or [] if r["state"] == "open")
        add("info", "Shodan has no record of open ports on your home IP",
            f"Internet-wide scanners haven't catalogued anything on {ip}"
            + (f", but Shodan lags: our own outside scan finds {', '.join(map(str, seen_open))} open right now. "
               "Don't read 'no record' as 'nothing exposed'." if seen_open else "."))
    if scan and scan.get("results"):
        opened = [r for r in scan["results"] if r["state"] == "open"]
        for r in opened:
            p = r["port"]
            exp = p in expected_ports
            add("medium" if exp else "high", f"Port {p} ({names.get(p, 'unknown')}) is open to the internet",
                ("Marked as expected in layout.json. " if exp else "")
                + f"A TCP connection from Cloudflare's network ({scan.get('colo') or '?'}) to {scan.get('ip')}:{p} succeeded: "
                  "anything listening there is reachable directly, without Cloudflare in front. "
                  f"From outside it answers as {answers_as(r)}.")
        if not opened:
            filt = sum(1 for r in scan["results"] if r["state"] == "filtered")
            add("info", f"External scan: none of {len(scan['results'])} ports open",
                f"From Cloudflare's network ({scan.get('colo') or '?'}): {filt} silently dropped, "
                f"{len(scan['results']) - filt} refused. Nothing answered.")
        if ip and scan.get("ip") and scan["ip"] != ip:
            add("info", "The scan saw a different address", f"The scanner saw {scan['ip']} while your public IP is {ip}.")
    elif scan and scan.get("error"):
        add("low", "The external scan didn't run", scan["error"])
    for n in unlisted:
        add("info", f"{n} appears in certificate logs", "A certificate was issued for this name but it isn't in the inventory. Check it's still yours and still needed.")
    for h in hosts:
        if h["exposure"] == "third-party":
            add("info", f"{h['host']} is served by a third party", h.get("target") or "")
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    return sorted(out, key=lambda f: order[f["sev"]])


def version_findings(hosts: list[dict]) -> list[dict]:
    """Version facts the internet can learn, and apps with an update waiting."""
    out = []
    reach = ("public", "public-ok", "app-login", "origin-auth")
    for h in hosts:
        s = h.get("service") or {}
        if s.get("update", {}).get("available"):
            out.append({"sev": "medium" if h["exposure"] in reach else "low",
                        "title": f"{s.get('app') or h['host']} behind {h['host']} has an update waiting",
                        "detail": f"Running {s.get('version') or '?'}"
                                  + (f", latest {s['update']['latest']}" if s["update"].get("latest") else "")
                                  + (f" ({s['update']['behind']} commits behind)" if s["update"].get("behind") else "") + ".", "host": h["host"]})
        if h["exposure"] in reach and s.get("version") and s.get("how") in ("/api/health", "/api/v1/status", "/openapi.json", "login page asset version"):
            out.append({"sev": "info", "title": f"{h['host']} tells anyone its version",
                        "detail": f"{s.get('app')} {s['version']} is readable without logging in ({s['how']}), which helps attackers "
                                  "match it to known vulnerabilities. Keep it patched.", "host": h["host"]})
    return out


def apply_intel(result: dict, intel) -> None:
    """Re-grade Shodan's CVE list with CISA KEV + EPSS. Shodan infers these from software versions (unverified), so
    with intel in hand: actively exploited or likely-exploited ones stay high, the rest drop to medium."""
    sh = result.get("shodan") or {}
    vulns = sh.get("vulns") or []
    if not vulns or not intel.KEV["cves"]:
        return
    rows = sorted((intel.lookup(c) for c in vulns), key=lambda i: (not i["kev"], -(i["epss"] or 0)))
    sh["intel"] = rows
    kev = [i["cve"] for i in rows if i["kev"]]
    hot = [i["cve"] for i in rows if not i["kev"] and (i["epss"] or 0) >= intel.EPSS_HOT]
    rest = [i["cve"] for i in rows if i["cve"] not in kev and i["cve"] not in hot]
    fs = [f for f in result["findings"] if not f["title"].endswith("known vulnerabilities reported on your home IP")]
    lst = lambda cs: ", ".join(cs[:12]) + (" …" if len(cs) > 12 else "")  # noqa: E731
    note = " Shodan infers these from software versions it saw, so confirm before acting."
    if kev:
        fs.append({"sev": "high", "title": f"{len(kev)} actively exploited vulnerabilit{'y' if len(kev) == 1 else 'ies'} reported on your home IP",
                   "detail": f"On CISA's Known Exploited Vulnerabilities list: {lst(kev)}.{note}", "host": None})
    if hot:
        fs.append({"sev": "high", "title": f"{len(hot)} likely-exploited vulnerabilit{'y' if len(hot) == 1 else 'ies'} reported on your home IP",
                   "detail": f"EPSS gives each at least {intel.EPSS_HOT:.0%} odds of exploitation in the next 30 days: {lst(hot)}.{note}", "host": None})
    if rest:
        fs.append({"sev": "medium", "title": f"{len(rest)} other known vulnerabilit{'y' if len(rest) == 1 else 'ies'} reported on your home IP",
                   "detail": f"Not known to be exploited and under {intel.EPSS_HOT:.0%} EPSS: {lst(rest)}.{note}", "host": None})
    result["findings"] = fs
    resort(result)


FW_FILE = os.environ.get("FW_FILE", "/var/lib/homeview/firewall.json")


def load_firewall() -> dict | None:
    """The firewall's own view of what reaches the LAN (written by deploy/fw/homeview-fw.py every 15 min)."""
    try:
        with open(FW_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


VIEWERS_MAX_AGE = 2 * 3600
UNFAMILIAR_HIGH, UNFAMILIAR_MEDIUM, UNFAMILIAR_SOURCES = 300, 100, 50     # connections, connections, addresses per 24 h
UNFAMILIAR_BYTES = 50_000_000                                          # one stranger moving this much = it streamed


def viewer_nets(prom) -> set | None:
    """Networks (/24) people really played Plex from (seerr-watch reads them from Tautulli). None = unknown or stale,
    and then the plain connection-count rule applies, so losing Tautulli can't silence the alert."""
    try:
        up = prom("plex_viewer_nets_updated_timestamp_seconds")
        if not up or time.time() - float(up[0]["value"][1]) > VIEWERS_MAX_AGE:
            return None
        return {r["metric"]["net"] for r in prom("plex_viewer_net_last_play_timestamp_seconds")} or None
    except Exception:  # noqa: BLE001
        return None


def is_viewer(ip: str, nets: set | None) -> bool:
    return bool(nets) and ip.count(".") == 3 and ip.rsplit(".", 1)[0] + ".0/24" in nets


def unfamiliar_finding(ports: str, target: str, acts: list[dict], nets: set) -> dict | None:
    """Who is knocking apart from known viewers? Pure; returns a finding or None when it's only the usual crowd.
    by_source lists the 25 biggest sources, so strangers are counted as the total minus the known ones."""
    srcs = [s for a in acts for s in a.get("by_source") or []]
    known = [s for s in srcs if is_viewer(s["ip"], nets)]
    rest = [s for s in srcs if not is_viewer(s["ip"], nets)]
    conns = sum(a["sessions"] for a in acts) - sum(s["sessions"] for s in known)
    addrs = sum(a["sources"] for a in acts) - len(known)
    big = [s for s in rest if (s.get("bytes") or 0) >= UNFAMILIAR_BYTES]
    if conns < UNFAMILIAR_MEDIUM and addrs < UNFAMILIAR_SOURCES and not big:
        return None
    top = max(rest, key=lambda s: s["sessions"], default=None)
    return {"sev": "high" if conns >= UNFAMILIAR_HIGH else "medium", "host": None,
            "title": f"Unfamiliar addresses are hitting {ports} ({target})",
            "detail": f"{conns} connections in 24 h from {addrs} addresses nobody has played from in the last 90 days"
                      + (f"; the busiest made {top['sessions']} ({top.get('country') or '?'})" if top else "") + ". "
                      + (f"{len(big)} of them moved over {UNFAMILIAR_BYTES // 1_000_000} MB: a viewer somewhere new, or someone "
                         "using an account they shouldn't; check Tautulli. " if big else "That is what scanning looks like. ")
                      + f"Known viewers ({len(known)} addresses) are left out."}


def apply_firewall(result: dict, fw: dict | None, cfg: dict, nodes: list[dict], viewers: set | None = None) -> None:
    """Port forwards straight to the LAN (bypassing Cloudflare), how they're guarded, and who is knocking.
    Findings name targets by label (never LAN IPs: finding text isn't redacted for outside viewers)."""
    if not fw:
        return
    st = config.settings(cfg)
    names = {n.get("ip"): n.get("label") for n in nodes if n.get("ip")} | (cfg.get("fw_targets") or {})
    expected = cfg.get("expected_forwards") or {}
    rules = {r["name"]: r for r in fw.get("security_rules", [])}
    act, hist = fw.get("activity") or {}, fw.get("history") or {}
    out = []
    add = lambda sev, title, detail: out.append({"sev": sev, "title": title, "detail": detail, "host": None})  # noqa: E731
    age = time.time() - fw.get("collected_at", 0)
    if age > 3600:
        add("low", "Firewall data is stale", f"The firewall collector last reported {int(age // 3600)} h ago "
            "(homeview-fw.timer on the Homeview host). Port forwards below may be out of date.")

    groups: dict = {}
    for f in fw.get("inbound", []):
        if f.get("nat_enabled") and f.get("allow_rules"):
            groups.setdefault((f["target_ip"], tuple(f["allow_rules"])), []).append(f)
    open_tcp = set()
    summary = []
    order = ["info", "low", "medium", "high"]
    for (ip, allow), fs in groups.items():
        target = names.get(ip) or "a LAN host"
        ports = ", ".join(sorted({f["ports"] for f in fs}))
        for f in fs:
            if f["ports"].startswith("tcp/"):
                open_tcp.update(int(p) for p in f["ports"][4:].split(",") if p.isdigit())
        rs = [rules[a] for a in allow if a in rules]
        # open to everyone, or only narrowed to whole countries (region objects like "US") = still wide open
        wide = any((r["source"] in (["any"], []) or all(len(s) == 2 and s.isupper() for s in r["source"]))
                   and not r.get("negate_source") for r in rs)
        unguarded = [r["name"] for r in rs if not r.get("profiles")]
        srcs = "; ".join(f"'{r['name']}' from {', '.join(r['source']) or 'any'}" for r in rs)
        prof = "no threat-prevention profiles on " + ", ".join(f"'{u}'" for u in unguarded) if unguarded \
            else "threat-prevention profiles attached"
        a = [act[r] for r in allow if r in act]
        sessions, sources = sum(x["sessions"] for x in a), sum(x["sources"] for x in a)
        capped = any(x.get("capped") for x in a)
        ccs = {}
        for x in a:
            for c, n in x.get("countries", []):
                ccs[c] = ccs.get(c, 0) + n
        cc = ", ".join(f"{c} {n}" for c, n in sorted(ccs.items(), key=lambda kv: -kv[1])[:4])
        traffic = (f"Last 24 h: {sessions}{'+' if capped else ''} connections from {sources} addresses"
                   + (f" ({cc})" if cc else "") + ".") if a else ""
        sev = "high" if (wide and unguarded) else "medium" if (wide or unguarded) else "low"
        why = next((expected[r] for r in allow if r in expected), None)
        if why:
            sev = order[max(order.index(sev) - 1, 0)]
        add(sev, f"{ports} forwarded from your home IP to {target}",
            ("Expected: " + why + ". " if why else "")
            + f"This bypasses Cloudflare entirely. Let in by {srcs}; {prof}. {traffic}")
        summary.append({"ports": ports, "target": target, "rules": list(allow), "sessions": sessions, "capped": capped,
                        "sources": sources, "expected": bool(why)})
        # a crowd at the door: lots of distinct sources or connections = scanning / password guessing
        # (on Plex's forward the crowd is mostly family streaming, so there only strangers count)
        if viewers and ((cfg.get("apps") or {}).get("plex") or {}).get("fw_rule") in allow:
            u = unfamiliar_finding(ports, target, a, viewers)
            if u:
                out.append(u)
            continue
        days = sorted((hist.get(allow[0]) or {}).items())[:-1]
        base = sorted(n for _, n in days)[len(days) // 2] if days else None
        spike = base is not None and sessions > max(3 * base, 200)
        if sessions >= st["heavy_connections"] or sources >= st["heavy_sources"] or spike:
            add("high" if (sessions >= st["heavy_connections"] or spike) else "medium",
                f"Heavy inbound traffic on {ports} ({target})",
                f"{sessions}{'+' if capped else ''} connections from {sources} different addresses in 24 h"
                + (f", vs a typical {base}/day" if base is not None else "")
                + ". Many sources hitting a login page is the signature of password guessing; check that service's "
                  "auth log and limit who can reach it (source restriction, MFA, or close the forward).")
    result["firewall"] = {"collected_at": fw.get("collected_at"), "forwards": summary}

    # Cross-check the outside scan against the firewall's own forwards: either one alone can be wrong.
    scan = result.get("scan") or {}
    missed = sorted(p for p in open_tcp if any(r["port"] == p and r["state"] != "open" for r in scan.get("results") or []))
    if missed:
        fs = [f for f in result["findings"] if not f["title"].startswith("External scan: none of")]
        fs.append({"sev": "low", "title": "The outside scan and the firewall disagree",
                   "detail": f"The firewall forwards TCP {', '.join(map(str, missed))} to the LAN, but the latest scan from "
                             "Cloudflare didn't get through on them. Either the rule only admits some sources, the service "
                             "behind it is down, or the scan itself has a problem.", "host": None})
        result["findings"] = fs
    result["findings"] += out
    resort(result)


LOGINS_FILE = os.environ.get("LOGINS_FILE", "/var/lib/homeview-logins/logins.json")


def load_logins() -> dict | None:
    try:
        with open(LOGINS_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def apply_logins(result: dict, data: dict | None, cfg: dict | None = None) -> None:
    """Login attempts against internet-facing logins (deploy/logins/homeview-logins.py): password-guessing waves,
    successful logins from a country not seen before, and a silent feed. No IPs or real usernames in the text."""
    if not data:
        return
    st = config.settings(cfg or {})
    now = time.time()
    out, summary = [], []
    hours24 = {time.strftime("%Y-%m-%dT%H", time.localtime(now - i * 3600)) for i in range(24)}
    today = time.strftime("%Y-%m-%d", time.localtime(now))
    for name, src in (data.get("sources") or {}).items():
        hrs, days = src.get("hours") or {}, src.get("days") or {}
        fail24 = sum(v["fail"] for k, v in hrs.items() if k in hours24)
        ok24 = sum(v["ok"] for k, v in hrs.items() if k in hours24)
        prior = sorted(v["fail"] for k, v in days.items() if k < today)
        base = prior[len(prior) // 2] if len(prior) >= 3 else None
        recent = [days[k] for k in sorted(days)[-2:]]          # today + yesterday cover the 24 h window
        regions, users = {}, {}
        for d in recent:
            for k, n in d.get("regions", {}).items():
                regions[k] = regions.get(k, 0) + n
            for k, n in d.get("users", {}).items():
                users[k] = users.get(k, 0) + n
        real = {r.get("user") for r in src.get("recent_ok") or []}
        tried = [u for u, _ in sorted(users.items(), key=lambda kv: -kv[1]) if u not in real and u != "(other)"][:6]
        addrs = len({ip for d in recent for ip in d.get("ips", {}) if ip != "(other)"})
        cc = ", ".join(f"{k} {n}" for k, n in sorted(regions.items(), key=lambda kv: -kv[1])[:4])
        spike = base is not None and fail24 > max(3 * base, 100)
        if fail24:
            sev = "high" if (fail24 >= st["login_fail_high"] or spike) else "medium" if fail24 >= st["login_fail_medium"] else "low"
            out.append({"sev": sev, "title": f"{fail24} failed logins on the {name} in 24 h",
                        "detail": f"From about {addrs} addresses" + (f" ({cc})" if cc else "") + (f", vs a typical {base}/day" if base is not None else "")
                                  + f". Usernames tried most: {', '.join(tried) or 'n/a'}. Many usernames from many addresses is "
                                    "password spraying: make sure every account there has a strong password, and consider MFA "
                                    "or narrowing who can reach it.", "host": None})
        oks = src.get("recent_ok") or []
        seen = {r.get("region") for r in oks if now - r["t"] > 86400}
        for r in oks:
            if now - r["t"] <= 86400 and seen and r.get("region") not in (None, "", "?") and r["region"] not in seen:
                out.append({"sev": "medium", "title": f"Successful {name} login from a new country ({r.get('region') or '?'})",
                            "detail": f"{time.strftime('%b %d %H:%M', time.localtime(r['t']))}: none of the earlier successful logins came "
                                      "from there. If that wasn't you, change that account's password now.", "host": None})
                break
        summary.append({"name": name, "fail24": fail24, "ok24": ok24, "base": base, "addresses": addrs,
                        "regions": sorted(regions.items(), key=lambda kv: -kv[1])[:6], "tried": tried,
                        "days": [[k, v["fail"], v["ok"]] for k, v in sorted(days.items())[-14:]],
                        "recent_ok": [{"t": r["t"], "region": r.get("region"), "ip": r.get("ip")} for r in oks[:5]]})
    last = data.get("last_event")
    if last and now - last > 2 * 86400:
        out.append({"sev": "info", "title": f"No login events received for {int((now - last) / 86400)} days",
                    "detail": "The device that sends its login log to Homeview by syslog has gone quiet. Check that it's on, its "
                              "syslog profile, and homeview-logins.service on the Homeview host.", "host": None})
    result["login_levels"] = {"high": st["login_fail_high"], "medium": st["login_fail_medium"]}
    result["logins"] = {"updated": data.get("updated"), "last_event": last, "sources": summary}
    result["findings"] += out


def apply_vulnscan(result: dict, scan: dict | None, attempt: dict | None = None) -> None:
    """Turn the weekly Nuclei hits on internet-reachable things (public names, port-forwarded services) into findings.
    Severity is the context-adjusted one (KEV / EPSS / reachable). 'info' hits (tech detection) stay in the drawer.
    attempt = the newest run's record (last_attempt.json): a failed or cut-short scan becomes a finding too."""
    out = []
    if attempt and attempt.get("status") in ("failed", "partial"):
        cut = [f"{st['name']} ({st['status']})" for st in attempt.get("steps") or [] if st.get("status") != "ok"]
        out.append({"sev": "low", "title": "The last vulnerability scan " + ("failed" if attempt["status"] == "failed"
                                                                              else "didn't finish every step"),
                    "detail": f"Run {attempt.get('run')} (templates {attempt.get('templates')}): "
                              f"{', '.join(cut[:6]) or 'no steps ran'}. "
                              + ("The previous results are still shown. " if attempt["status"] == "failed" else
                                 "Findings from the steps that ran are shown. ")
                              + "Details: /var/lib/homeview-scan/runs/ on the Homeview host.", "host": None})
    if not scan:
        if attempt is None and os.path.exists("/etc/systemd/system/homeview-scan.timer"):
            out.append({"sev": "low", "title": "The vulnerability scan has never completed",
                        "detail": "homeview-scan.timer is installed but there are no results yet. Run "
                                  "`homeview-ctl vulnscan` on the Homeview host, or wait for Sunday's run.",
                        "host": None})
        result["findings"] += out
        return
    groups = [(h, items, "on " + h) for h, items in (scan.get("external") or {}).items()] + \
             [(None, items, "behind the port forward to " + label) for label, items in (scan.get("forwards") or {}).items()]
    to_sev = {"critical": "high", "high": "high", "medium": "medium", "low": "low"}
    for host, items, where in groups:
        real = [i for i in items if i["severity"] in to_sev]
        if not real:
            continue
        worst = to_sev[real[0]["severity"]]
        names = "; ".join(f"{i['name']} ({i['severity']}{', ' + ', '.join(i['cves'][:2]) if i['cves'] else ''})" for i in real[:4])
        out.append({"sev": worst, "title": f"Vulnerability scan: {len(real)} issue{'s' if len(real) != 1 else ''} {where}",
                    "detail": f"{names}{' …' if len(real) > 4 else ''}. Found by the weekly Nuclei scan; severity is adjusted for "
                              "internet reachability and known exploitation (CISA KEV, EPSS).", "host": host})
    try:
        age = time.time() - time.mktime(time.strptime(scan.get("last_run") or "", "%Y-%m-%dT%H:%M:%SZ")) + time.timezone
    except ValueError:
        age = None
    if age is not None and age > 9 * 86400:
        out.append({"sev": "low", "title": "The vulnerability scan hasn't run for over a week",
                    "detail": f"Last Nuclei run {scan.get('last_run')}. Check homeview-scan.timer on the Homeview host.", "host": None})
    result["findings"] += out


def resort(result: dict) -> None:
    """Re-sort findings by severity and recount them, after findings were added or re-graded."""
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    result["findings"].sort(key=lambda f: order[f["sev"]])
    result["severity"] = {s: sum(1 for x in result["findings"] if x["sev"] == s) for s in order}


def services(hosts: list[dict], cfg: dict, cf: dict, ha_updates: dict) -> None:
    """Attach to each published name: the app + version behind it, public port -> origin port, and Cloudflare's config."""
    live = {r["host"]: r for r in cf.get("routes") or [] if not r.get("path")}
    by_host = {h["host"]: h for h in cfg.get("hosts", [])}
    for h in hosts:
        if h["kind"] == "tunnel" and live.get(h["host"]):
            h["origin"] = live[h["host"]]["origin"]          # the tunnel's live config beats the inventory
    routes = [{"host": h["host"], "origin": h.get("origin"), "connector": by_host[h["host"]].get("connector")}
              for h in hosts if h["kind"] == "tunnel" and h.get("origin")]
    fps = fingerprint.run(routes)
    for h in hosts:
        fp = dict(fps.get(h["host"]) or {})
        ent = by_host[h["host"]].get("version_entity")
        st = ha_updates.get(ent) if ent else None
        if st and st["state"] != "unavailable" and not fp.get("version"):
            a = st["attributes"]
            fp.update(app=fp.get("app") if fp.get("app") not in (None, "NAS") else a.get("title"), version=a.get("installed_version"),
                      how="Home Assistant update entity")
            if a.get("latest_version"):
                fp["update"] = {"available": st["state"] == "on", "latest": a.get("latest_version")}
        if fp:
            u = urllib.parse.urlparse(h.get("origin") or "")
            fp["origin_port"] = f"{u.scheme} :{u.port or {'https': 443, 'http': 80, 'ssh': 22}.get(u.scheme, '?')}"
            fp["public_port"] = "443" if h["kind"] == "tunnel" else None
            h["service"] = fp
        c = cfconfig.for_host(cf, h["host"], cfg.get("zones", []))
        if c and (c["routes"] or c["access"] or h["kind"] in ("tunnel", "worker", "ddns", "dnsonly")):
            h["cloudflare"] = c


def run(layout: dict, ha_updates: dict | None = None, force_scan: bool = False) -> dict:
    cfg = layout.get("surface") or {}
    st = config.settings(cfg)
    ip = public_ip()
    with ThreadPoolExecutor(8) as ex:
        hosts = list(ex.map(lambda h: check_host(h, ip), cfg.get("hosts", [])))
    try:
        cf = cfconfig.fetch(cfg.get("zones", []))
    except Exception as e:  # noqa: BLE001
        cf = {"configured": True, "errors": [str(e)[:140]]}
    services(hosts, cfg, cf, ha_updates or {})
    updates.apply_upstream(hosts, st["upstream"])
    sh = {"error": "turned off in settings"} if not st["shodan"] else shodan(ip) if ip else {"error": "public IP unknown"}
    known = {h["host"] for h in cfg.get("hosts", [])}
    ct = ct_names(cfg.get("zones", [])) if st["certificate_logs"] else None
    unlisted = [n for n in (ct or []) if n not in known and n not in cfg.get("zones", [])]
    scan = external_scan(force_scan, st["portscan_hours"])
    f = findings(hosts, sh, unlisted, ip, scan, tuple(cfg.get("expected_ports", [])), cfg)
    f += [{"sev": s, "title": t, "detail": d, "host": hh} for s, t, d, hh in cfconfig.findings(cf, {h["host"] for h in hosts})]
    f += version_findings(hosts)
    f.sort(key=lambda x: {"high": 0, "medium": 1, "low": 2, "info": 3}[x["sev"]])
    counts: dict = {}
    for h in hosts:
        counts[h["exposure"]] = counts.get(h["exposure"], 0) + 1
    cf_summary = {"configured": cf.get("configured"), "errors": cf.get("errors") or [], "apps_unreadable": cf.get("apps_unreadable"),
                  "zones": cf.get("zones") or {}, "tunnels": sorted({r["tunnel"] for r in cf.get("routes") or []})}
    return {"checked": time.time(), "public_ip": ip, "shodan": sh, "scan": scan, "port_names": port_names(st), "every": {"check_minutes": st["check_minutes"], "portscan_hours": st["portscan_hours"]}, "cloudflare": cf_summary,
            "hosts": hosts, "findings": f,
            "ct_unlisted": unlisted, "ct_checked": CACHE["ct_at"] or None, "counts": counts,
            "severity": {s: sum(1 for x in f if x["sev"] == s) for s in ("high", "medium", "low", "info")}}
