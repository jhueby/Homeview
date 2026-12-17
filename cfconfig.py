"""Cloudflare's live security config for the published names: tunnel routes, Access apps + policies, and each
zone's security settings (TLS, HTTPS, HSTS, security level, Bot Fight Mode, WAF custom / rate-limit rules).

Read-only: uses a dedicated read-only API token (CF_RO_TOKEN + CF_ACCOUNT_ID in /etc/homeview/homeview.env).
Without it this simply reports "not configured". Every 30 minutes, with the surface check.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

API = "https://api.cloudflare.com/client/v4"
FREE_MAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com",
             "me.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "mail.com"}
ZONE_KEYS = ("ssl", "min_tls_version", "tls_1_3", "always_use_https", "automatic_https_rewrites", "security_header",
             "security_level", "browser_check", "challenge_ttl", "opportunistic_encryption", "0rtt", "http3")
PHASES = {"http_request_firewall_custom": "WAF custom rules", "http_ratelimit": "Rate-limiting rules",
          "http_request_firewall_managed": "Managed WAF rules"}


def _get(path: str, token: str):
    req = urllib.request.Request(API + path, headers={"Authorization": f"Bearer {token}", "User-Agent": "homeview"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            d = json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        d = json.loads(e.read().decode() or "{}")
    return d.get("result") if d.get("success") else None


def _rule(r: dict, names: dict) -> str:
    """One Access include/require/exclude entry in words."""
    kind, v = next(iter(r.items()))
    v = v if isinstance(v, dict) else {}
    return {
        "email": lambda: f"email {v.get('email')}",
        "email_domain": lambda: f"any @{v.get('domain')} address",
        "email_list": lambda: f"email list {names.get(v.get('id'), v.get('id'))}",
        "everyone": lambda: "everyone",
        "ip": lambda: f"from IP {v.get('ip')}",
        "ip_list": lambda: f"IP list {names.get(v.get('id'), v.get('id'))}",
        "geo": lambda: f"country {v.get('country_code')}",
        "group": lambda: f"group {names.get(v.get('id'), v.get('id'))}",
        "login_method": lambda: f"login with {names.get(v.get('id'), v.get('id'))}",
        "service_token": lambda: f"service token {names.get(v.get('token_id'), v.get('token_id'))}",
        "any_valid_service_token": lambda: "any valid service token",
        "certificate": lambda: "a valid client certificate",
        "common_name": lambda: f"client certificate CN {v.get('common_name')}",
        "device_posture": lambda: f"device posture check {names.get(v.get('integration_uid'), '')}".strip(),
        "auth_method": lambda: f"MFA method {v.get('auth_method')}",
    }.get(kind, lambda: kind.replace("_", " "))()


def _policy(p: dict, names: dict) -> dict:
    inc = p.get("include") or []
    open_to = [r for r in inc if "everyone" in r
               or ("email_domain" in r and str(r["email_domain"].get("domain", "")).lower() in FREE_MAIL)]
    return {"name": p.get("name"), "decision": p.get("decision"), "reusable": bool(p.get("reusable")),
            "precedence": p.get("precedence"), "session_duration": p.get("session_duration"),
            "include": [_rule(r, names) for r in inc], "require": [_rule(r, names) for r in p.get("require") or []],
            "exclude": [_rule(r, names) for r in p.get("exclude") or []],
            "wide_open": p.get("decision") == "allow" and bool(open_to) and not p.get("require")}


def fetch(zones: list[str]) -> dict:
    token, acct = os.environ.get("CF_RO_TOKEN"), os.environ.get("CF_ACCOUNT_ID")
    if not token or not acct:
        return {"configured": False}
    out: dict = {"configured": True, "errors": []}
    names: dict = {}
    for path, key in ((f"/accounts/{acct}/access/identity_providers", "name"), (f"/accounts/{acct}/access/groups", "name"),
                      (f"/accounts/{acct}/access/service_tokens", "name")):
        for x in _get(path, token) or []:
            names[x.get("id")] = x.get(key)
            if x.get("type"):
                names[x["id"]] = f"{x.get('name')} ({x['type']})" if x.get("name") else x["type"]
    # tunnels -> per-hostname routes
    routes = []
    tunnels = _get(f"/accounts/{acct}/cfd_tunnel?is_deleted=false", token)
    if tunnels is None:
        out["errors"].append("tunnels: no read access")
    for t in tunnels or []:
        cfg = _get(f"/accounts/{acct}/cfd_tunnel/{t['id']}/configurations", token) or {}
        glob = (cfg.get("config") or {}).get("originRequest") or {}
        for r in (cfg.get("config") or {}).get("ingress") or []:
            if r.get("hostname"):
                routes.append({"host": r["hostname"], "path": r.get("path"), "origin": r.get("service"), "tunnel": t.get("name"),
                               "tunnel_status": t.get("status"), "options": {**glob, **(r.get("originRequest") or {})},
                               "connectors": len({c.get("client_id") for c in t.get("connections") or []})})
    out["routes"] = routes
    # Access applications
    apps = _get(f"/accounts/{acct}/access/apps?per_page=200", token)
    if apps is None or (not apps and routes):  # an empty list beside live tunnel routes means a missing permission
        out["errors"].append("Access apps: none readable (the token needs Access: Apps Read and Access: Policies Read)")
        out["apps_unreadable"] = True
    out["apps"] = [{"name": a.get("name"), "type": a.get("type"),
                    "domains": a.get("self_hosted_domains") or ([a["domain"]] if a.get("domain") else []),
                    "session_duration": a.get("session_duration"),
                    "idps": [names.get(i, i) for i in a.get("allowed_idps") or []],
                    "auto_redirect": a.get("auto_redirect_to_identity"), "http_only": a.get("http_only_cookie_attribute"),
                    "same_site": a.get("same_site_cookie_attribute"), "binding_cookie": a.get("enable_binding_cookie"),
                    "policies": [_policy(p, names) for p in sorted(a.get("policies") or [], key=lambda p: p.get("precedence") or 0)]}
                   for a in apps or [] if a.get("type") in ("self_hosted", "ssh", "vnc", "rdp", "infrastructure", "bookmark", None)]
    # zones
    zmap = {z["name"]: z["id"] for z in _get("/zones?per_page=50", token) or []}
    out["zones"] = {}
    for zn in zones:
        zid = zmap.get(zn)
        if not zid:
            out["errors"].append(f"{zn}: zone not readable")
            continue
        st = {x["id"]: x["value"] for x in _get(f"/zones/{zid}/settings", token) or []}
        z = {"settings": {k: st.get(k) for k in ZONE_KEYS if k in st}, "rules": {}}
        bot = _get(f"/zones/{zid}/bot_management", token)
        if bot is not None:
            z["bot_fight_mode"] = bool(bot.get("fight_mode"))
            z["ai_bots"] = bot.get("ai_bots_protection")
        for ph, label in PHASES.items():
            rs = _get(f"/zones/{zid}/rulesets/phases/{ph}/entrypoint", token)
            z["rules"][label] = [{"description": r.get("description") or r.get("ref") or "(unnamed)", "action": r.get("action"),
                                  "expression": (r.get("expression") or "")[:300], "enabled": r.get("enabled", True)}
                                 for r in (rs or {}).get("rules") or []]
        out["zones"][zn] = z
    return out


def zone_of(host: str, zones: list[str]) -> str | None:
    return next((z for z in sorted(zones, key=len, reverse=True) if host == z or host.endswith("." + z)), None)


def for_host(cf: dict, host: str, zones: list[str]) -> dict | None:
    """Everything Cloudflare applies to one hostname."""
    if not cf.get("configured"):
        return None
    zn = zone_of(host, zones)
    z = (cf.get("zones") or {}).get(zn) or {}
    apps = [a | {"paths": [d[len(host):] or "/" for d in a["domains"] if d == host or d.startswith(host + "/")]}
            for a in cf.get("apps") or [] if any(d == host or d.startswith(host + "/") for d in a["domains"])]
    rules = {label: [r for r in rs if host in r["expression"] or "http.host" not in r["expression"]]
             for label, rs in (z.get("rules") or {}).items()}
    return {"zone": zn, "routes": [r for r in cf.get("routes") or [] if r["host"] == host],
            "access": apps, "rules": rules}


def findings(cf: dict, inventory: set) -> list[tuple]:
    """(sev, title, detail, host) for config worth a look."""
    out = []
    if not cf.get("configured"):
        return out
    for a in cf.get("apps") or []:
        for p in a["policies"]:
            if p["wide_open"]:
                out.append(("high", f"{a['name']}: Access policy lets almost anyone in",
                            f"Policy \"{p['name']}\" allows {', '.join(p['include'])}. With one-time PIN login that means any such "
                            "address can sign in. Narrow it to specific emails or add a require rule.", a["domains"][0].split("/")[0]))
            elif p["decision"] == "bypass":
                out.append(("low", f"{a['name']}: {', '.join(a['domains'])} skips the login",
                            f"Bypass policy \"{p['name']}\" ({', '.join(p['include']) or 'no rules'}). Fine if this path is meant to "
                            "be public; everything on it is reachable without signing in.", a["domains"][0].split("/")[0]))
    for r in cf.get("routes") or []:
        if r["host"] not in inventory:
            out.append(("medium", f"Tunnel publishes {r['host']}, which isn't in the inventory",
                        f"Tunnel {r['tunnel']} routes it to an internal service, but Homeview doesn't check it. Add it to layout.json "
                        "or remove the route.", None))
        host_part = (r.get("origin") or "").split("://")[-1].split(":")[0].split("/")[0]
        if host_part in ("localhost", "127.0.0.1") and r.get("connectors", 0) > 1:
            out.append(("medium", f"{r['host']} points at localhost on a {r['connectors']}-connector tunnel",
                        f"{r['origin']} means \"this machine\" to whichever connector takes the request, so it can land on any of "
                        f"the {r['connectors']} hosts running tunnel {r['tunnel']} (or fail on one without that service). "
                        "Point it at the intended machine's LAN address instead.", r["host"]))
    for zn, z in (cf.get("zones") or {}).items():
        s = z.get("settings") or {}
        if s.get("min_tls_version") in ("1.0", "1.1"):
            out.append(("low", f"{zn} still accepts TLS {s['min_tls_version']}",
                        "Cloudflare's edge allows old TLS versions for every name in this zone. Set Minimum TLS Version to 1.2.", None))
        if s.get("always_use_https") == "off":
            out.append(("low", f"{zn} answers over plain HTTP",
                        "Always Use HTTPS is off, so http:// requests are served instead of redirected. Turn it on (SSL/TLS -> Edge Certificates).", None))
        hsts = (s.get("security_header") or {}).get("strict_transport_security") or {}
        if not hsts.get("enabled"):
            out.append(("info", f"{zn} doesn't send HSTS",
                        "Browsers aren't told to insist on HTTPS. Enable it once Always Use HTTPS is on and every name works over HTTPS.", None))
        if s.get("ssl") in ("off", "flexible"):
            out.append(("medium", f"{zn} SSL mode is {s['ssl']}",
                        "Traffic between Cloudflare and proxied origins isn't encrypted. Tunnel routes aren't affected.", None))
    return out
