"""Try Homeview without setting anything up: made-up house, lab and attack surface (layout.example.json), no network requests.

    python tools/demo.py            then open http://127.0.0.1:8095/

Only the data sources are faked. The page, the API, the findings and the checks on the layout are the real code, which also
makes this the place to preview a layout of your own: LAYOUT=layout.json python tools/demo.py"""
from __future__ import annotations

import json
import math
import os
import random
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
TMP = tempfile.mkdtemp(prefix="homeview-demo-")
for var in ("CF_RO_TOKEN", "CF_ACCOUNT_ID", "SCAN_URL", "SCAN_KEY", "ALERT_URL", "PLEX_TOKEN", "PROM_HOST_JOB"):
    os.environ.pop(var, None)                        # never touch anything real from a demo
os.environ.update(HA_TOKEN="demo", HA_URL="http://ha.invalid", PROM_URL="http://prom.invalid", HIST_DIR=TMP, SCAN_DIR=TMP,
                  FW_FILE=os.path.join(TMP, "fw.json"), LOGINS_FILE=os.path.join(TMP, "logins.json"),
                  ALERT_FILE=os.path.join(TMP, "alerted.json"), ALERT_LOG=os.path.join(TMP, "alerts.jsonl"))
os.environ.setdefault("LAYOUT", os.path.join(ROOT, "layout.example.json"))
os.environ.setdefault("BIND", "127.0.0.1")

import apps  # noqa: E402
import attackmap  # noqa: E402
import intel  # noqa: E402
import lanwatch  # noqa: E402
import server  # noqa: E402
import surface  # noqa: E402

NOW = time.time()
IP = "203.0.113.10"


def no_network(*_, **__):
    raise OSError("demo mode: no network")


# ------------------------------------------------------------------------------------------ Home Assistant
def ent(eid, state, name, area=None, **attrs):
    return {"entity_id": eid, "state": state, "attributes": {"friendly_name": name, **attrs}, "area": area,
            "last_changed": datetime.now(timezone.utc).isoformat()}


def climate_sensors(area, label, t, h):
    return [ent(f"sensor.{area}_temperature", str(t), f"{label} temperature", area, device_class="temperature", unit_of_measurement="°C"),
            ent(f"sensor.{area}_humidity", str(h), f"{label} humidity", area, device_class="humidity", unit_of_measurement="%")]


def entities() -> list[dict]:
    day = datetime.now(timezone.utc) + timedelta(hours=5)
    return [
        ent("weather.home", "partlycloudy", "Home", temperature=11, temperature_unit="°C", humidity=68, wind_speed=12),
        ent("sun.sun", "above_horizon", "Sun", elevation=float(os.environ.get("DEMO_SUN", 24)), azimuth=225, next_setting=day.isoformat(), next_rising=day.isoformat()),
        ent("person.alex", "home", "Alex"), ent("person.sam", "not_home", "Sam"),
        *climate_sensors("bedroom", "Bedroom", 18.4, 52), *climate_sensors("bathroom", "Bathroom", 22.1, 64),
        *climate_sensors("office", "Office", 23.6, 41), *climate_sensors("living_room", "Living room", 20.8, 45),
        ent("light.bedroom", "off", "Bedroom ceiling", "bedroom"), ent("light.desk", "on", "Desk lamp", "office", brightness=200),
        ent("light.sofa", "on", "Sofa lamp", "living_room", brightness=120), ent("light.ceiling", "off", "Ceiling", "living_room"),
        ent("switch.fireplace", "on", "Fireplace"),
        ent("light.counter", "on", "Counter", "kitchen", brightness=255),
        ent("media_player.tv", "playing", "TV", "living_room", media_title="A nature film", app_name="Plex", device_class="tv"),
        ent("binary_sensor.office_motion", "on", "Office motion", "office", device_class="motion"),
        ent("binary_sensor.garden_motion", "off", "Garden motion", "garden", device_class="motion"),
        ent("light.porch", "on", "Porch light", brightness=180), ent("light.garden", "off", "Garden flood", "garden"),
        ent("climate.thermostat", "heat", "Thermostat", current_temperature=21.0, current_humidity=44, temperature=21, hvac_action="heating"),
        ent("binary_sensor.switch_ping", "on", "Switch ping"),
        ent("update.home_assistant_core_update", "on", "Home Assistant Core Update", title="Home Assistant Core",
            installed_version="2026.11.1", latest_version="2026.12.0"),
        ent("update.nas_dsm", "on", "NAS DSM update", title="DSM", installed_version="7.2.1", latest_version="7.2.2"),
    ]


def ha_ws(_messages):
    es = entities()
    return [[{"area_id": a} for a in sorted({e["area"] for e in es if e["area"]})], [],
            [{"entity_id": e["entity_id"], "area_id": e["area"], "platform": "hassio" if "core" in e["entity_id"] else "demo"} for e in es]]


def ha_get(path, timeout=10):
    if path == "/api/states":
        return entities()
    end = datetime.now(timezone.utc)
    e = next((e for e in entities() if f"filter_entity_id={e['entity_id']}" in path), None)
    try:
        mid = float(e["state"])
    except (TypeError, ValueError):
        mid = 20.0
    lag = sum(map(ord, e["entity_id"])) % 40 if e else 0
    return [[{"state": f"{mid + 0.9 * (math.sin((i - lag) / 14) - math.sin((119 - lag) / 14)):.1f}", "last_changed": (end - timedelta(minutes=12 * (120 - i))).isoformat()}
             for i in range(120)]]


# ------------------------------------------------------------------------------------------ Prometheus
def prom_query(q: str) -> list[dict]:
    hosts = [(n["instance"], n["label"]) for n in server.LAYOUT["lab"]["nodes"] if n.get("instance")]
    row = lambda v, **m: {"metric": m, "value": [NOW, str(v)]}  # noqa: E731
    per_host = {"up": (1, 1), "cpu": (23, 61), "mem": (58, 81), "mem_total": (68e9, 34e9), "root": (37, 44), "rx": (4e6, 9e5), "tx": (2e6, 3e6),
                "temp": (52, 61), "uptime": (3.1e6, 9.4e5), "load": (1.4, 3.2), "cores": (16, 8), "disks": (4, 2)}
    for k, vals in per_host.items():
        if q == server.Q[f"host_{k}"]:
            return [row(vals[i % 2] + (2 * math.sin(time.time() / 60) if k == "cpu" else 0), instance=h[0]) for i, h in enumerate(hosts)]
    single = {"wan_rtt": 8.4, "wan_loss": 0, "plex_up": 1, "plex_sessions": 2, "plex_transcoding": 1, "plex_bandwidth": 14200,
              "plex_gpu": 31, "plex_gpu_temp": 55, "synology_up": 1, "synology_degraded": 0}
    for k, v in single.items():
        if q == server.Q[k]:
            return [row(v)]
    if q == server.Q["synology_volumes"]:
        return [row(0.71, volume="volume1")]
    if "pve_guest_" in q:
        names = [("101", "homeassistant", "qemu"), ("102", "plex", "lxc"), ("103", "dns", "lxc"), ("104", "apps", "qemu"), ("105", "test", "qemu")]
        out = []
        for i, (vmid, name, typ) in enumerate(names if hosts else []):
            up = name != "test"
            for m, v in (("up", int(up)), ("cpu_ratio", 0.08 * (i + 1)), ("cpus", 2), ("mem_bytes", 1.5e9), ("maxmem_bytes", 4e9), ("uptime_seconds", 8e5)):
                out.append(row(v, __name__=f"pve_guest_{m}", instance=hosts[i % len(hosts)][0], vmid=vmid, name=name, type=typ))
        return out
    if "apt_upgrades_pending" in q:
        return [row(n, instance=h[0], node=h[1], origin=o) for h in hosts[:1] for o, n in (("Debian-Security:12/stable-security", 3), ("Debian:12", 9))]
    table = {"max(pihole_status)": [row(1)], "max(pihole_ads_percentage_today)": [row(18.2)],
             'probe_success{job="apps"}': [row(1, service=s) for s in ("photos", "recipes", "documents")],
             "app_update_available": [row(1, service="photos")]}
    return table.get(q, [])


def prom_range(q, hours, points=240):
    end = time.time()
    return [{"metric": {}, "values": [[end - hours * 3600 * (1 - i / points), str(35 + 14 * math.sin(i / 17) + 5 * math.sin(i / 3))]
                                      for i in range(points + 1)]}]


# ------------------------------------------------------------------------------------------ attack surface
SEEN = {   # kind or name -> what the outside check would have found
    "tunnel": ("access", "cloudflare", {"status": 302, "location": "https://demo.cloudflareaccess.com/cdn-cgi/access/login"}),
    "worker": ("public-ok", "cloudflare", {"status": 200, "server": "cloudflare", "headers": {"content-security-policy": "default-src 'self'",
               "x-frame-options": "DENY", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer"}}),
    "ddns": ("home", "home", {"error": f"no answer on {IP}:443 (TimeoutError)"}),
    "requests.example.com": ("app-login", "cloudflare", {"status": 307, "location": "/login", "server": "cloudflare",
                                                         "headers": {"x-powered-by": "Next.js"}}),
}


def surface_run(layout, ha_updates=None, force_scan=False):
    cfg, st = layout["surface"], layout["surface"]["settings"]
    hosts = []
    for h in cfg["hosts"]:
        exp, cls, web = SEEN.get(h["host"]) or SEEN.get(h["kind"]) or ("third-party", "other", None)
        web = {**web, "tls_ok": True, "cert_expires": NOW + 58 * 86400, "cert_issuer": "Demo CA"} if web and "status" in web else web
        hosts.append({**{k: h[k] for k in ("host", "kind", "target", "origin", "public_ok") if k in h}, "web": web, "exposure": exp,
                      "dns": [{"ip": IP if cls == "home" else "198.51.100.7", "class": cls}]})
    ports = cfg.get("scan_ports") or [22, 80, 443, 3389, 8006, 8123, 8443, 32400]
    results = [{"port": p, "state": "open" if p in (32400, 8443) else "filtered", "ms": 40} for p in ports]
    for r in results:
        if r["state"] == "open":
            r["https"] = {"status": 401 if r["port"] == 32400 else 200, "title": None if r["port"] == 32400 else "Router login", "plex": r["port"] == 32400}
    scan = {"ip": IP, "family": "ipv4", "colo": "AMS", "colos": ["AMS"], "ports": len(ports), "batches": 2, "took_ms": 4100,
            "scanned_at": datetime.now(timezone.utc).isoformat(), "results": results}
    sh = {"known": True, "ports": [32400], "vulns": [], "cpes": [], "hostnames": [], "tags": []}
    unlisted = ["old-wiki." + cfg["zones"][0]] if cfg["zones"] else []
    f = surface.findings(hosts, sh, unlisted, IP, scan, tuple(cfg.get("expected_ports", [])), cfg)
    counts: dict = {}
    for h in hosts:
        counts[h["exposure"]] = counts.get(h["exposure"], 0) + 1
    return {"checked": time.time(), "public_ip": IP, "shodan": sh, "scan": scan, "port_names": surface.port_names(st),
            "every": {k: st[k] for k in ("check_minutes", "portscan_hours")}, "hosts": hosts, "findings": f, "counts": counts, "severity": {},
            "cloudflare": {"configured": False, "errors": [], "zones": {}, "tunnels": []}, "ct_unlisted": unlisted, "ct_checked": NOW}


def network() -> dict:
    """A made-up result of the scheduled LAN scan, through the real bookkeeping."""
    cfg = {**lanwatch.DEFAULTS, "networks": ["10.0.0.0/24"], "alert": True, "names": {"10.0.0.70": "Living room TV"}}
    state = {"nets": {}, "devices": {}, "last": None}
    old = {f"10.0.0.{i}": f"02:00:00:00:00:{i:02x}" for i in (1, 2, 3, 11, 12, 30, 40, 52, 70, 71, 72)}
    lanwatch.fold(state, old, cfg["networks"], cfg, NOW - 9 * 86400)
    lanwatch.fold(state, {**old, "10.0.0.83": "02:00:00:00:00:53"}, cfg["networks"], cfg, NOW - 7200)
    lanwatch.fold(state, {k: v for k, v in old.items() if k != "10.0.0.72"} | {"10.0.0.83": "02:00:00:00:00:53"}, cfg["networks"], cfg, NOW - 300)
    for ip, name, hint in (("10.0.0.71", "office-printer", "printer"), ("10.0.0.72", "", "iPhone or iPad"), ("10.0.0.83", "", "web page on port 80")):
        next(d for d in state["devices"].values() if d["ip"] == ip).update(name=name, hint=hint)
    return lanwatch.view(state, cfg, lanwatch.map_ips(server.LAYOUT["lab"]["nodes"]), NOW)


def write_files() -> None:
    rule, days = "Allow Plex", [time.strftime("%Y-%m-%d", time.localtime(NOW - i * 86400)) for i in range(7)]
    with open(os.environ["FW_FILE"], "w", encoding="utf-8") as fh:
        json.dump({"collected_at": NOW, "firewall": "firewall",
                   "security_rules": [{"name": rule, "source": ["any"], "profiles": {"virus": "default"}}],
                   "inbound": [{"nat_enabled": True, "allow_rules": [rule], "target_ip": "10.0.0.52", "ports": "tcp/32400"}],
                   "activity": {rule: {"sessions": 214, "sources": 31, "countries": [["United States", 160], ["Netherlands", 54]], "by_source": []}},
                   "history": {rule: {d: 190 for d in days}}}, fh)
    hours = {time.strftime("%Y-%m-%dT%H", time.localtime(NOW - i * 3600)): {"fail": 4, "ok": 0} for i in range(24)}
    with open(os.environ["LOGINS_FILE"], "w", encoding="utf-8") as fh:
        json.dump({"updated": NOW, "last_event": NOW, "sources": {"VPN": {"hours": hours, "recent_ok": [], "days": {
            d: {"fail": 70 + 9 * i, "ok": 1, "ips": {"198.51.100.20": 40, "198.51.100.99": 30}, "users": {"admin": 50, "test": 20},
                "regions": {"NL": 40, "US": 30}} for i, d in enumerate(days)}}}}, fh)


# ------------------------------------------------------------------------------------------ attack map
PLACES = [("Amsterdam", "The Netherlands", "NL", 52.37, 4.9, 9), ("Frankfurt", "Germany", "DE", 50.11, 8.68, 7),
          ("London", "United Kingdom", "GB", 51.51, -0.13, 6), ("Paris", "France", "FR", 48.86, 2.35, 4),
          ("Warsaw", "Poland", "PL", 52.23, 21.01, 2), ("Sofia", "Bulgaria", "BG", 42.7, 23.32, 3),
          ("Ashburn", "United States", "US", 39.04, -77.49, 9), ("San Jose", "United States", "US", 37.34, -121.89, 5),
          ("Toronto", "Canada", "CA", 43.65, -79.38, 3), ("Sao Paulo", "Brazil", "BR", -23.55, -46.63, 3),
          ("Singapore", "Singapore", "SG", 1.35, 103.82, 5), ("Hong Kong", "Hong Kong", "HK", 22.32, 114.17, 5),
          ("Tokyo", "Japan", "JP", 35.68, 139.69, 3), ("Seoul", "South Korea", "KR", 37.57, 126.98, 3),
          ("Beijing", "China", "CN", 39.9, 116.4, 6), ("Mumbai", "India", "IN", 19.08, 72.88, 3),
          ("Sydney", "Australia", "AU", -33.87, 151.21, 2), ("Johannesburg", "South Africa", "ZA", -26.2, 28.05, 1)]
PORTS = [(22, "tcp", 8), (23, "tcp", 6), (80, "tcp", 6), (443, "tcp", 7), (445, "tcp", 5), (3389, "tcp", 5), (8080, "tcp", 3),
         (5060, "udp", 2), (6379, "tcp", 2), (8443, "tcp", 2)]


def attack_event(rng: random.Random, t: float) -> dict:
    city, country, cc, lat, lon, _ = rng.choices(PLACES, [p[5] for p in PLACES])[0]
    allowed = rng.random() < 0.05
    port, proto, _ = (32400, "tcp", 0) if allowed else rng.choices(PORTS, [p[2] for p in PORTS])[0]
    return {"src": f"198.51.100.{rng.randrange(1, 255)}", "dport": port, "proto": proto, "app": "plex" if allowed else "",
            "rule": "Allow Plex" if allowed else rng.choice(["Block lists", "Block lists", "Default deny"]), "blocked": not allowed,
            "lat": lat + rng.choice((0, 0, 0.6, -0.8)), "lon": lon + rng.choice((0, 0, 1.1, -0.9)), "cc": cc, "country": country,
            "city": city, "t": int(t * 1000)}


def attack_loop() -> None:
    """A made-up hour of inbound connections, then a new one every few seconds."""
    rng = random.Random(7)
    attackmap.STATUS.update(home={"lat": 39.1, "lon": -94.58}, geo_built=int(NOW))
    t = time.time() - attackmap.WINDOW_S
    while t < time.time():
        attackmap.add(attack_event(rng, t))
        t += rng.expovariate(1 / 11)
    while True:
        attackmap.STATUS["updated"] = int(time.time() * 1000)
        attackmap.trim(time.time())
        time.sleep(rng.uniform(0.6, 4))
        attackmap.add(attack_event(rng, time.time()))


def main() -> None:
    server.ha_ws, server.ha_get, server.prom_query, server.prom_range = ha_ws, ha_get, prom_query, prom_range
    server.tcp_alive = lambda *_: True
    surface.run, surface._get, apps._get, intel._get = surface_run, no_network, no_network, no_network
    server.LAYOUT["surface"]["apps"] = {}              # the Seerr / Plex watch asks real services, so it stays out of the demo
    lanwatch.loop = lambda *_: None
    attackmap.ENABLED, attackmap.loop = True, attack_loop
    lanwatch.VIEW.update(network())
    write_files()
    server.main()


if __name__ == "__main__":
    main()
