"""A closer watch on two apps people often expose directly: Seerr (its own login only) and Plex (a port forwarded straight
to the server). Both are optional: each runs only if layout.json has it under surface.apps. Adds result["apps"] for
the Attack surface tab + findings.

Seerr:  accounts / sign-ins / security settings from seerr-watch (deploy/seerr, via Prometheus), version from its public
        /api/v1/status, vulnerabilities from GitHub security advisories (seerr-team/seerr and the Jellyseerr line it
        continues), and Cloudflare request analytics for the hostname (needs the read-only token's "Analytics Read").
Plex:   settings from /:/prefs on the LAN (readable WITHOUT a token while 'allowedNetworks' trusts the LAN, which is
        itself a finding; PLEX_TOKEN is used if set), version vs plex.tv's latest, CVEs from NVD for the installed
        version, and who reaches the forwarded port from the firewall collector's per-source detail.
Everything external is cached for a day; nothing here can change anything."""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

import surface

UA = "Mozilla/5.0 (X11; Linux x86_64) homeview/1.0"
CACHE: dict = {}
DAY = 86400


def _get(url: str, headers: dict | None = None, timeout: float = 20, data: bytes | None = None) -> bytes:
    req = urllib.request.Request(url, data=data, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def cached(key: str, ttl: float, fn):
    hit = CACHE.get(key)
    if hit and time.time() - hit[0] < ttl:
        return hit[1]
    try:
        val = fn()
    except Exception as e:  # noqa: BLE001 - keep the last good value, retry in an hour
        if hit:
            CACHE[key] = (time.time() - ttl + 3600, hit[1])
            return hit[1]
        return {"error": str(e)[:160]}
    CACHE[key] = (time.time(), val)
    return val


# ------------------------------------------------------------------------------------------------ versions
def vt(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4])


def in_range(ver: str, rng: str) -> bool:
    """GitHub advisory ranges: '< 2.7.0', '>= 2.0.0, < 2.5.2', '<= 1.2'."""
    v, any_part = vt(ver), False
    for part in (rng or "").split(","):
        m = re.match(r"\s*(<=|>=|<|>|=)?\s*v?(\d[\d.]*)", part)
        if not m:
            continue
        any_part = True
        b = vt(m.group(2))
        if not {"<": v < b, "<=": v <= b, ">": v > b, ">=": v >= b, "=": v == b, None: v == b}[m.group(1)]:
            return False
    return any_part


def ghsa(repos: list[str], version: str) -> dict:
    hits, total = [], 0
    for repo in repos:
        advs = cached(f"ghsa:{repo}", DAY, lambda r=repo: json.loads(_get(
            f"https://api.github.com/repos/{r}/security-advisories?per_page=100&state=published",
            {"Accept": "application/vnd.github+json"})))
        if isinstance(advs, dict):
            return {"error": f"{repo}: {advs.get('error') or advs.get('message')}"}
        total += len(advs)
        for a in advs:
            if any(h["id"] == a.get("ghsa_id") for h in hits):
                continue                                   # seerr-team/seerr and jellyseerr publish the same advisories
            for v in a.get("vulnerabilities") or []:
                # ranges are often only a lower bound ('>= 2.7.0') with the fix in patched_versions ('3.1.0')
                fixed = [p.strip() for p in (v.get("patched_versions") or "").split(",") if vt(p)]
                if fixed and all(vt(version) >= vt(p) for p in fixed[:1]):
                    continue
                if in_range(version, v.get("vulnerable_version_range") or ""):
                    hits.append({"id": a.get("ghsa_id"), "cve": a.get("cve_id"), "summary": a.get("summary"),
                                 "severity": a.get("severity"), "repo": repo, "range": v.get("vulnerable_version_range"),
                                 "patched": v.get("patched_versions"), "url": a.get("html_url")})
                    break
    return {"advisories": total, "affecting": hits}


def nvd(cpe: str, version: str) -> dict:
    d = cached(f"nvd:{cpe}", DAY, lambda: json.loads(_get(
        "https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode({"virtualMatchString": cpe}), timeout=40)))
    if "error" in d:
        return {"error": d["error"]}
    v, hits = vt(version), []
    for item in d.get("vulnerabilities") or []:
        cve = item["cve"]
        hit = False
        for conf in cve.get("configurations") or []:
            for node in conf.get("nodes") or []:
                for m in node.get("cpeMatch") or []:
                    if not m.get("vulnerable") or not m.get("criteria", "").startswith(cpe):
                        continue
                    exact = m["criteria"].split(":")[5]
                    lo_i, lo_e = m.get("versionStartIncluding"), m.get("versionStartExcluding")
                    hi_i, hi_e = m.get("versionEndIncluding"), m.get("versionEndExcluding")
                    if any(re.fullmatch(r"\d{4}-\d{2}-\d{2}", b or "") for b in (lo_i, lo_e, hi_i, hi_e)):
                        continue                   # bounded by a release DATE (e.g. 'before 2020-06-15'): not comparable, and old
                    if not any((lo_i, lo_e, hi_i, hi_e)):
                        ok = exact not in ("*", "-") and vt(exact) == v[:len(vt(exact))]
                    else:
                        ok = ((not lo_i or v >= vt(lo_i)) and (not lo_e or v > vt(lo_e))
                              and (not hi_i or v <= vt(hi_i)) and (not hi_e or v < vt(hi_e)))
                    hit = hit or ok
        if hit:
            mets = cve.get("metrics") or {}
            score = next((x["cvssData"]["baseScore"] for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
                          for x in mets.get(k) or []), None)
            desc = next((x["value"] for x in cve.get("descriptions") or [] if x.get("lang") == "en"), "")
            hits.append({"cve": cve["id"], "score": score, "summary": desc[:220]})
    return {"checked": len(d.get("vulnerabilities") or []), "affecting": sorted(hits, key=lambda h: -(h["score"] or 0))}


# ------------------------------------------------------------------------------------------------ Seerr
def _val(rows, default=None):
    return float(rows[0]["value"][1]) if rows else default


def seerr(prom, cfg: dict) -> tuple[dict, list]:
    host = cfg["host"]
    out: dict = {"host": host}
    f = []
    add = lambda sev, title, detail, **kw: f.append({"sev": sev, "title": title, "detail": detail, "host": host, **kw})  # noqa: E731
    st = cached("seerr:status", 3600, lambda: json.loads(_get(f"https://{host}/api/v1/status", timeout=15)))
    out["version"] = st.get("version")
    out["update_available"] = st.get("updateAvailable")
    if out["version"]:
        g = ghsa(cfg.get("ghsa", ["seerr-team/seerr", "fallenbagel/jellyseerr"]), out["version"])
        out["advisories"] = g
        for a in g.get("affecting", []):
            sev = {"critical": "high", "high": "high", "medium": "medium"}.get(a.get("severity"), "low")
            add(sev, f"Seerr {out['version']} is affected by {a.get('cve') or a['id']}",
                f"{a['summary']} (affected {a['range']}; fixed in {a.get('patched') or 'no release yet'}). Update Seerr.", push=sev == "high")
    if st.get("updateAvailable"):
        add("medium", "Seerr has an update waiting", "Seerr reports a newer release. Public login apps should be patched promptly.")
    try:
        q = lambda e: prom(e)  # noqa: E731
        last_run = _val(q("seerr_watch_last_run_timestamp_seconds"))
        created = q("seerr_user_created_timestamp_seconds")
        settings = {r["metric"]["setting"]: int(float(r["value"][1])) for r in q("seerr_setting_enabled")}
        users = {r["metric"]["type"]: int(float(r["value"][1])) for r in q("seerr_users")}
        signin_24 = {r["metric"]["user"]: int(round(float(r["value"][1]))) for r in q("increase(seerr_signins_total[24h])")
                     if round(float(r["value"][1]))}
        last_signin = sorted(((r["metric"]["user"], float(r["value"][1])) for r in q("seerr_last_signin_timestamp_seconds")),
                             key=lambda x: -x[1])[:8]
        activity = sorted(((r["metric"]["user"], float(r["value"][1])) for r in q("seerr_last_activity_timestamp_seconds")),
                          key=lambda x: -x[1])[:8]
        cookie_secure = _val(q("seerr_session_cookie_secure"))
        sessions = _val(q("seerr_sessions_active"))
    except Exception as e:  # noqa: BLE001
        out["error"] = f"Prometheus: {e}"[:160]
        return out, f
    if last_run is None:
        out["watch"] = "missing"
        add("low", "Seerr account monitoring isn't reporting", "No seerr_* metrics in Prometheus. Check seerr-watch.timer on the Seerr host.")
        return out, f
    now = time.time()
    if now - last_run > 1800:
        add("info", "Seerr account monitoring is stale", f"seerr-watch last ran {int((now - last_run) / 60)} min ago.")
    priv = sorted(r["metric"]["user"] for r in created if r["metric"].get("privileged") == "1")
    new = sorted(((r["metric"]["user"], float(r["value"][1]), r["metric"].get("privileged") == "1", r["metric"].get("type"))
                  for r in created if now - float(r["value"][1]) < 7 * DAY), key=lambda x: -x[1])
    out.update(users=users, privileged=priv, sessions=sessions, settings=settings, signins_24h=signin_24,
               last_signins=[{"user": u, "t": t} for u, t in last_signin], activity=[{"user": u, "t": t} for u, t in activity],
               new_accounts=[{"user": u, "t": t, "privileged": p, "type": ty} for u, t, p, ty in new], cookie_secure=cookie_secure)
    for u, t, p, ty in new:
        if p:
            add("high", f"New Seerr account with admin rights: {u}",
                f"Created {time.strftime('%b %d %H:%M', time.localtime(t))}. Admin/manage rights on a public app: if you didn't "
                "grant this, remove the account and change the admin password.", push=True)
        elif now - t < DAY:
            add("medium", f"New Seerr account: {u}",
                f"Created {time.strftime('%b %d %H:%M', time.localtime(t))} via {ty} login. "
                + ("'Enable New Plex Sign-In' is on, so anyone with access to your Plex server gets an account on first login."
                   if settings.get("new_plex_login") else ""), push=True)
    if settings.get("new_plex_login"):
        add("low", "Any Plex user of your server can create a Seerr account",
            "'Enable New Plex Sign-In' auto-creates an account (with request rights) for every Plex user who has access to your "
            "server. Fine for family and friends; turn it off in Settings > Users if you'd rather invite people yourself.")
    if settings.get("local_login") and not users.get("local"):
        add("low", "Seerr's email/password login is on but nobody uses it",
            "No local accounts exist, yet the public login page accepts email + password. Turning off 'Enable Local Sign-In' "
            "(Settings > Users) removes a password-guessing target; everyone signs in with Plex anyway.")
    if not settings.get("trust_proxy") or not cookie_secure:
        add("medium", "Seerr's session cookie isn't marked Secure, and Seerr can't see visitors' real IPs",
            "Seerr sits behind the Cloudflare tunnel with 'Enable Proxy Support' off, so it thinks every request is plain HTTP "
            "from the tunnel: its 30-day login cookie lacks the Secure flag (it can travel over an http:// request), "
            "and its logs and any rate limiting see one address for everyone. Fix: Settings > "
            "Network > Enable Proxy Support, then sign in again.")
    if not settings.get("csrf_protection"):
        add("low", "Seerr's CSRF protection is off",
            "The login cookie is SameSite=Lax, which already stops most cross-site form attacks, but Seerr's own CSRF tokens "
            "add a second layer for its state-changing API. Settings > Network > Enable CSRF Protection (needs HTTPS, "
            "which Cloudflare provides; turn on Proxy Support first).")
    return out, f


# ------------------------------------------------------------------------------------------------ Plex
SECURE = {"0": "Required", "1": "Preferred", "2": "Disabled"}


def plex(cfg: dict, fw: dict | None, viewers: set | None = None) -> tuple[dict, list]:
    base = cfg["url"].rstrip("/")
    out: dict = {}
    f = []
    add = lambda sev, title, detail, **kw: f.append({"sev": sev, "title": title, "detail": detail, "host": None, **kw})  # noqa: E731
    hdr = {"Accept": "application/json"}
    try:
        out["version"] = json.loads(_get(base + "/identity", hdr, 10))["MediaContainer"].get("version")
    except Exception as e:  # noqa: BLE001
        out["error"] = f"identity: {e}"[:140]
    prefs, anon = None, False
    try:
        prefs = json.loads(_get(base + "/:/prefs", hdr, 10))["MediaContainer"]["Setting"]
        anon = True
    except urllib.error.HTTPError as e:
        if e.code == 401 and os.environ.get("PLEX_TOKEN"):
            prefs = json.loads(_get(base + "/:/prefs", {**hdr, "X-Plex-Token": os.environ["PLEX_TOKEN"]}, 10))["MediaContainer"]["Setting"]
    except Exception as e:  # noqa: BLE001
        out["prefs_error"] = str(e)[:140]
    latest = cached("plex:latest", DAY, lambda: json.loads(_get("https://plex.tv/api/downloads/5.json"))["computer"]["Linux"]["version"])
    out["latest"] = latest if isinstance(latest, str) else None
    if out.get("version") and out["latest"] and vt(out["version"]) < vt(out["latest"]):
        add("medium", f"Plex {out['version'].split('-')[0]} is behind {out['latest'].split('-')[0]}",
            "Plex is reachable straight from the internet on 32400; install updates promptly (Settings > General).")
    if out.get("version"):
        n = nvd(cfg.get("cpe", "cpe:2.3:a:plex:media_server"), out["version"])
        out["cves"] = n
        for c in n.get("affecting", [])[:5]:
            sev = "high" if (c["score"] or 0) >= 7 else "medium"
            add(sev, f"Plex {out['version'].split('-')[0]} is affected by {c['cve']}", f"CVSS {c['score']}. {c['summary']}", push=sev == "high")
    if prefs is not None:
        p = {s["id"]: s.get("value") for s in prefs}
        out["settings"] = {"secure_connections": SECURE.get(str(p.get("secureConnections")), str(p.get("secureConnections"))),
                           "lan_without_login": p.get("allowedNetworks") or "", "relay": p.get("RelayEnabled"),
                           "dlna": p.get("DlnaEnabled"), "remote_port": p.get("ManualPortMappingPort"),
                           "treat_wan_as_local": p.get("TreatWanIpAsLocal"), "allow_media_deletion": p.get("allowMediaDeletion")}
        out["prefs_without_token"] = anon
        if str(p.get("secureConnections")) != "0":
            add("medium", f"Plex accepts unencrypted connections ({out['settings']['secure_connections']})",
                "Secure connections isn't 'Required', so 32400 also answers plain HTTP from the internet (the outside scan got "
                "an HTTP reply): sign-in tokens and streams can cross the internet unencrypted. Settings > Network > "
                "Secure connections: Required (very old or DLNA-only clients may stop connecting).")
        if p.get("allowedNetworks"):
            add("medium", "Every device on your LAN can use Plex without signing in",
                f"'List of networks allowed without auth' = {p['allowedNetworks']}. Homeview proved it: it reads all of Plex's "
                "settings and the library list with no token. Any compromised or guest device on that network gets owner-level "
                "API access. Clear that field (Settings > Network) unless something really needs it; Homeview will then need "
                "PLEX_TOKEN for this audit.")
        if p.get("DlnaEnabled") in (True, "1", 1):
            add("low", "Plex's DLNA server is on",
                "DLNA has no authentication: anything on the LAN can browse and play the library. Turn it off if nothing uses it.")
    rule = cfg.get("fw_rule")
    a = ((fw or {}).get("activity") or {}).get(rule)
    if a:
        srcs = a.get("by_source") or []
        known = lambda s: surface.is_viewer(s["ip"], viewers) if viewers else None  # noqa: E731 - None = can't tell
        out["internet"] = {"sessions": a["sessions"], "sources": a["sources"], "bytes": a.get("bytes"),
                           "countries": a.get("countries"), "clients": sum(1 for s in srcs if s["kind"] == "client"),
                           "probes": sum(1 for s in srcs if s["kind"] == "probe"),
                           "by_source": [{"ip": s["ip"], "country": s["country"], "sessions": s["sessions"], "bytes": s["bytes"],
                                          "apps": s["apps"], "kind": s["kind"], "known": known(s), "last": s.get("last")} for s in srcs[:12]]}
        home = cfg.get("home_country")              # as the firewall names it, e.g. "United States"; unset = don't check
        foreign = [s for s in srcs if home and s["kind"] == "client" and s.get("country") not in (home, None)]
        if foreign:
            add("medium", f"Plex streamed to {len(foreign)} address{'es' if len(foreign) > 1 else ''} outside {home} in 24 h",
                "Real data moved to " + ", ".join(sorted({s['country'] for s in foreign})) + ". If nobody you share with is "
                "abroad, check Plex's Settings > Devices / Tautulli for who that was.")
    return out, f


# ------------------------------------------------------------------------------------------------ Cloudflare
GQL = """query($zone:String!,$since:Time!,$until:Time!,$host:String!){viewer{zones(filter:{zoneTag:$zone}){
 status: httpRequestsAdaptiveGroups(limit:30, filter:{datetime_geq:$since, datetime_leq:$until, clientRequestHTTPHost:$host}, orderBy:[count_DESC]){count dimensions{edgeResponseStatus}}
 countries: httpRequestsAdaptiveGroups(limit:8, filter:{datetime_geq:$since, datetime_leq:$until, clientRequestHTTPHost:$host}, orderBy:[count_DESC]){count dimensions{clientCountryName}}
 auth: httpRequestsAdaptiveGroups(limit:30, filter:{datetime_geq:$since, datetime_leq:$until, clientRequestHTTPHost:$host, clientRequestHTTPMethodName:"POST", clientRequestPath_like:"/api/v1/auth/%"}, orderBy:[count_DESC]){count dimensions{edgeResponseStatus clientRequestPath clientCountryName}}
 fw: firewallEventsAdaptiveGroups(limit:10, filter:{datetime_geq:$since, datetime_leq:$until, clientRequestHTTPHost:$host}, orderBy:[count_DESC]){count dimensions{action source}}
}}}"""


def cf_analytics(host: str, zone: str) -> dict:
    tok = os.environ.get("CF_RO_TOKEN")
    if not tok:
        return {"error": "no CF_RO_TOKEN"}

    def fetch():
        hdr = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}
        zid = json.loads(_get(f"https://api.cloudflare.com/client/v4/zones?name={zone}", hdr))["result"][0]["id"]
        now = time.gmtime()
        until = time.strftime("%Y-%m-%dT%H:%M:%SZ", now)
        since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - DAY))
        body = json.dumps({"query": GQL, "variables": {"zone": zid, "since": since, "until": until, "host": host}}).encode()
        d = json.loads(_get("https://api.cloudflare.com/client/v4/graphql", hdr, 30, body))
        if d.get("errors"):
            msg = d["errors"][0].get("message", "")
            if "not authorized" in msg.lower() or "permission" in msg.lower() or "authz" in msg.lower():
                return {"error": "needs-permission", "detail": msg[:160]}
            return {"error": msg[:160]}
        z = d["data"]["viewer"]["zones"][0]
        st = {}
        for r in z["status"]:
            st[r["dimensions"]["edgeResponseStatus"]] = r["count"]
        auth_fail = sum(r["count"] for r in z["auth"] if 400 <= r["dimensions"]["edgeResponseStatus"] < 500)
        auth_ok = sum(r["count"] for r in z["auth"] if 200 <= r["dimensions"]["edgeResponseStatus"] < 300)
        fail_cc: dict = {}
        for r in z["auth"]:
            if 400 <= r["dimensions"]["edgeResponseStatus"] < 500:
                c = r["dimensions"]["clientCountryName"]
                fail_cc[c] = fail_cc.get(c, 0) + r["count"]
        return {"requests": sum(st.values()), "status": st,
                "countries": [(r["dimensions"]["clientCountryName"], r["count"]) for r in z["countries"]],
                "auth_fail": auth_fail, "auth_ok": auth_ok, "auth_fail_countries": sorted(fail_cc.items(), key=lambda kv: -kv[1])[:5],
                "firewall": [(r["dimensions"]["action"], r["dimensions"]["source"], r["count"]) for r in z["fw"]],
                "window": "24h", "at": time.time()}
    return cached(f"cfa:{host}", 900, fetch)


# ------------------------------------------------------------------------------------------------ entry point
def _guard(fn) -> tuple[dict, list]:
    try:
        return fn()
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)[:160]}, []


def _seerr_with_analytics(prom, cfg: dict) -> tuple[dict, list]:
    s, f = seerr(prom, cfg)
    s["cloudflare"] = cfa = cf_analytics(s["host"], cfg.get("zone") or ".".join(s["host"].split(".")[-2:]))
    n = cfa.get("auth_fail") or 0
    if n >= 20:
        cc = ", ".join(f"{c} {k}" for c, k in cfa["auth_fail_countries"])
        f.append({"sev": "high" if n >= 200 else "medium", "host": s["host"], "title": f"{n} failed Seerr logins in 24 h",
                  "detail": f"Seen by Cloudflare: login POSTs to /api/v1/auth/* answered 4xx ({cc}). Someone is guessing "
                            "passwords on a public login; consider a Cloudflare rate-limit rule on /api/v1/auth/ or putting "
                            "Cloudflare Access in front.", "push": n >= 200})
    return s, f


def apply(result: dict, prom, cfg: dict, fw: dict | None, viewers: set | None = None) -> None:
    acfg = cfg.get("apps") or {}
    if not acfg.get("seerr") and not acfg.get("plex"):
        return
    apps, fs = {}, []
    if acfg.get("seerr"):
        apps["seerr"], f = _guard(lambda: _seerr_with_analytics(prom, acfg["seerr"]))
        fs += f
    if acfg.get("plex"):
        apps["plex"], f = _guard(lambda: plex(acfg["plex"], fw, viewers))
        fs += f
    result["apps"] = apps
    result["findings"] += fs
