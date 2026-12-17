#!/usr/bin/env python3
"""Homeview firewall collector (Palo Alto PAN-OS): what the internet can actually reach, read from the firewall itself.

Runs as root from homeview-fw.timer (every 15 min) so the API key can stay in a root-only file the web service can't
read (FW_ENV, default /etc/homeview/firewall.env). Writes /var/lib/homeview/firewall.json (0644, no secrets):

  inbound   every NAT rule from the WAN zone (public port -> LAN target) joined with the enabled security
            rule(s) that let it in: allowed sources, security profiles, hit counts
  activity  per inbound allow rule, the last 24 h of traffic: sessions, distinct sources, top sources/countries
  arp       hardware address per IP on the networks behind the firewall, for the new-device watch
  history   per-rule daily session counts kept across runs (up to 30 days), for spotting waves

Why: an outside port scan shows that a port is open, not who is hammering it. Read-only: only config 'get', op 'show'
and log queries, so give it an API key whose admin role allows nothing else.

Another firewall brand? Write the same JSON from your own script; surface.apply_firewall() only reads the file."""
import collections
import datetime as dt
import json
import os
import ssl
import sys
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

ENV_FILE = os.environ.get("FW_ENV", "/etc/homeview/firewall.env")
OUT = os.environ.get("OUT", "/var/lib/homeview/firewall.json")
NLOGS = 5000


def env():
    e = dict(os.environ)                  # in Docker the settings come from the environment, otherwise from ENV_FILE
    if not os.path.exists(ENV_FILE):
        return e
    for line in open(ENV_FILE, encoding="utf-8"):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            e[k.strip()] = v.strip().strip('"').strip("'")
    return e


ENV = env()
if not ENV.get("PANOS_API_KEY") or not ENV.get("PANOS_URL"):
    sys.exit(f"PANOS_URL and PANOS_API_KEY are not set (in {ENV_FILE} or the environment)")
KEY, URL = ENV["PANOS_API_KEY"], ENV["PANOS_URL"].rstrip("/")
WAN, LAN, VSYS = ENV.get("WAN_ZONE", "WAN"), ENV.get("LAN_ZONE", "LAN"), ENV.get("PANOS_VSYS", "vsys1")
V = f"/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='{VSYS}']"
CTX = ssl.create_default_context(cafile=ENV.get("PANOS_CA") or None)
if not ENV.get("PANOS_CA"):       # management certificates are usually self-signed; set PANOS_CA to verify it
    CTX.check_hostname = False
    CTX.verify_mode = ssl.CERT_NONE


def api(params, timeout=120):
    req = urllib.request.Request(URL + "/api/", data=urllib.parse.urlencode(params).encode(), headers={"X-PAN-KEY": KEY})
    root = ET.fromstring(urllib.request.urlopen(req, context=CTX, timeout=timeout).read())
    if root.get("status") == "error":
        raise RuntimeError((ET.tostring(root, encoding="unicode") or "")[:200])
    return root


def get(xpath):
    return api({"type": "config", "action": "get", "xpath": xpath})


def members(e, tag):
    return [m.text for m in e.findall(f"{tag}/member") if m.text]


def port_set(spec):
    """'tcp/80,8000-8010' -> {('tcp', 80, 80), ('tcp', 8000, 8010)}; 'any'/'application-default' -> None (= all)."""
    if not spec or spec in ("any", "application-default") or "/" not in spec:
        return None
    proto, ports = spec.split("/", 1)
    out = set()
    for p in ports.split(","):
        a, _, b = p.strip().partition("-")
        if a.isdigit():
            out.add((proto, int(a), int(b or a)))
    return out


def expand(spec):
    """Port spec -> set of (proto, port); None = any."""
    ps = port_set(spec)
    return None if ps is None else {(p, n) for p, a, b in ps for n in range(a, b + 1)}


def overlap(a, b, claimed=frozenset()):
    """Do two port specs share a port that an earlier NAT rule hasn't already claimed?"""
    pa, pb = expand(a), expand(b)
    if pa is None and pb is None:
        return True
    both = pa if pb is None else pb if pa is None else pa & pb
    return bool(both - claimed)


def logs(query):
    job = api({"type": "log", "log-type": "traffic", "nlogs": NLOGS, "query": query}).findtext(".//job")
    for _ in range(120):
        time.sleep(2)
        r = api({"type": "log", "action": "get", "job-id": job})
        if r.findtext(".//job/status") == "FIN":
            return r.findall(".//logs/entry")
    return []


def neighbours():
    """{ip: hardware address} on every network the firewall routes; lanwatch.py uses it where Homeview can't see them itself."""
    try:
        r = api({"type": "op", "cmd": "<show><arp><entry name='all'/></arp></show>"})
    except (OSError, RuntimeError, ET.ParseError) as e:      # an API role without this command only costs this feature
        print(f"homeview-fw: no ARP table: {e}")
        return {}
    return {e.findtext("ip"): e.findtext("mac").lower() for e in r.iter("entry")
            if e.findtext("ip") and (e.findtext("mac") or "").count(":") == 5}


def main():
    services = {}
    for e in get(V + "/service").iter("entry"):
        for proto in ("tcp", "udp"):
            p = e.findtext(f"protocol/{proto}/port")
            if p:
                services[e.get("name")] = f"{proto}/{p}"
    for e in get("/config/shared/service").iter("entry"):
        for proto in ("tcp", "udp"):
            p = e.findtext(f"protocol/{proto}/port")
            if p:
                services.setdefault(e.get("name"), f"{proto}/{p}")
    services.update({"service-http": "tcp/80,8080", "service-https": "tcp/443"})
    addrs = {e.get("name"): (e.findtext("ip-netmask") or e.findtext("fqdn") or e.findtext("ip-range"))
             for e in get(V + "/address").iter("entry")}

    hits = {}
    r = api({"type": "op", "cmd": f"<show><rule-hit-count><vsys><vsys-name><entry name='{VSYS}'><rule-base><entry name='security'>"
                                  "<rules><all/></rules></entry></rule-base></entry></vsys-name></vsys></rule-hit-count></show>"})
    for e in r.iter("entry"):
        if e.findtext("hit-count") is not None:
            last = int(e.findtext("last-hit-timestamp") or 0)
            hits[e.get("name")] = {"hits": int(e.findtext("hit-count")), "last_hit": last or None}

    sec = []
    for i, e in enumerate(get(V + "/rulebase/security/rules").iter("entry")):
        if e.find("action") is None:
            continue
        profiles = {p.tag: p.findtext("member") for p in e.findall("profile-setting/profiles/*")}
        group = members(e, "profile-setting/group")
        sec.append({"order": i, "name": e.get("name"), "from": members(e, "from"), "to": members(e, "to"),
                    "source": members(e, "source"), "negate_source": e.findtext("negate-source") == "yes",
                    "destination": members(e, "destination"), "application": members(e, "application"),
                    "service": members(e, "service"), "action": e.findtext("action"),
                    "disabled": (e.findtext("disabled") or "no") == "yes",
                    "profiles": profiles or ({"group": group[0]} if group else {}),
                    **hits.get(e.get("name"), {"hits": None, "last_hit": None})})

    inbound, claimed = [], set()      # NAT is first-match: ports an earlier enabled forward takes never reach later ones
    for e in get(V + "/rulebase/nat/rules").iter("entry"):
        if e.find("to") is None or WAN not in members(e, "from"):
            continue
        dnat = e.find("destination-translation")
        if dnat is None:
            continue
        svc = e.findtext("service") or "any"
        target = dnat.findtext("translated-address")
        nat_on = (e.findtext("disabled") or "no") != "yes"
        # A forward is let in by an enabled allow rule WAN -> LAN (post-NAT zone) whose service overlaps its ports.
        allows = [s for s in sec if not s["disabled"] and s["action"] == "allow" and WAN in s["from"]
                  and (LAN in s["to"] or "any" in s["to"])
                  and any(overlap(services.get(svc, svc), services.get(x, x), claimed) for x in s["service"])]
        if nat_on:
            claimed |= expand(services.get(svc, svc)) or set()
        inbound.append({"nat": e.get("name"), "nat_enabled": nat_on, "service": svc, "ports": services.get(svc, svc),
                        "target": target, "target_ip": addrs.get(target, target),
                        "target_port": dnat.findtext("translated-port"),
                        "allow_rules": [s["name"] for s in allows]})

    # Last-24 h traffic per enabled inbound allow rule (WAN -> LAN). NLOGS caps a busy rule, flagged as 'capped'.
    activity = {}
    for s in sec:
        if s["disabled"] or s["action"] != "allow" or WAN not in s["from"] or LAN not in s["to"]:
            continue
        rows = logs(f"( rule eq '{s['name']}' ) and ( receive_time in last-24-hrs )")
        src = collections.Counter(x.findtext("src") for x in rows)
        cc = collections.Counter(x.findtext("srcloc") for x in rows)
        apps = collections.Counter(x.findtext("app") for x in rows)
        # per source: where from, what it spoke, how much it moved. A real client (Plex app, VPN) moves data; a
        # scanner opens a session and leaves ("incomplete" / no bytes).
        per: dict = {}
        for x in rows:
            p = per.setdefault(x.findtext("src"), {"n": 0, "bytes": 0, "apps": collections.Counter(), "country": x.findtext("srcloc")})
            p["n"] += 1
            p["bytes"] += int(x.findtext("bytes") or 0)
            p["apps"][x.findtext("app") or "?"] += 1
            p["last"] = max(p.get("last") or "", x.findtext("time_generated") or "")
        detail = [{"ip": ip, "sessions": p["n"], "bytes": p["bytes"], "country": p["country"], "last": p.get("last"),
                   "apps": [a for a, _ in p["apps"].most_common(3)],
                   "kind": "client" if p["bytes"] > 200_000 and not set(p["apps"]) <= {"incomplete", "insufficient-data"} else "probe"}
                  for ip, p in sorted(per.items(), key=lambda kv: (-kv[1]["bytes"], -kv[1]["n"]))[:25]]
        activity[s["name"]] = {"sessions": len(rows), "capped": len(rows) >= NLOGS, "sources": len(src),
                               "top_sources": src.most_common(5), "countries": cc.most_common(6), "apps": apps.most_common(4),
                               "by_source": detail, "bytes": sum(p["bytes"] for p in per.values())}

    prev = {}
    try:
        prev = json.load(open(OUT, encoding="utf-8")).get("history", {})
    except (OSError, ValueError):
        pass
    today = dt.date.today().isoformat()
    history = {}
    for name, a in activity.items():
        h = dict(prev.get(name, {}))
        h[today] = max(a["sessions"], h.get(today, 0))     # rolling 24 h window: keep the day's peak
        history[name] = dict(sorted(h.items())[-30:])

    doc = {"collected_at": time.time(), "firewall": ENV.get("FW_NAME", "firewall"), "inbound": inbound, "security_rules": sec, "arp": neighbours(),
           "activity": activity, "history": history}
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    tmp = OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(doc, f)
    os.chmod(tmp, 0o644)
    os.replace(tmp, OUT)
    print(f"ok: {len(inbound)} WAN NAT rules, {len(activity)} inbound allow rules, "
          f"{sum(a['sessions'] for a in activity.values())} sessions/24h")


if __name__ == "__main__":
    try:
        main()
    except Exception as ex:  # noqa: BLE001 - leave the last good file in place; homeview flags it as stale
        print(f"error: {ex}", file=sys.stderr)
        sys.exit(1)
