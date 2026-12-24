"""Load layout.json, fill in defaults, and check it. Everything site-specific lives in that file and in the env file;
the code holds only defaults.

    python config.py [layout.json]      check a layout and say what each part turns on
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import lanwatch

HERE = Path(__file__).resolve().parent

# surface.settings: thresholds and switches, with their defaults
SETTINGS: dict = {
    "check_minutes": 30,            # how often the outside-in name checks run
    "portscan_hours": 6,            # how often the Worker scans the home IP
    "shodan": True,                 # look the home IP up in Shodan InternetDB
    "certificate_logs": True,       # look for unlisted names in crt.sh
    "cert_warn_days": 21,           # certificate expiry: medium below this, high below 7
    "sensitive": ["proxmox", "ssh", "vnc", "rdp", "terminal", "dsm", "grafana", "mcp", "admin", "homeview"],
    #                                 words in a host's "target" that make "no login" high instead of medium
    "port_names": {},               # extra {port: label} for the findings
    "heavy_connections": 1000,      # per forward and 24 h: high at or above this
    "heavy_sources": 50,            # distinct addresses per forward and 24 h: medium at or above this
    "login_fail_high": 500,         # failed logins per source and 24 h
    "login_fail_medium": 50,
    "epss_hot": 0.10,               # EPSS probability that raises a finding one level
    "upstream": {"Grafana": "grafana/grafana"},   # app name -> GitHub repo whose latest release is the current version
}

# lab.queries: the PromQL behind the built-in "wan", "plex" and "synology" sources and the host cards.
# $JOB becomes PROM_HOST_JOB. Host queries must return one series per "instance"; the others one series
# (synology_volumes: one per "volume"; zfs_*: one per "pool" with a "node" label equal to the host's label).
QUERIES: dict = {
    "host_up": 'up{job="$JOB"}',
    "host_cpu": '100 * (1 - avg by (instance)(rate(node_cpu_seconds_total{mode="idle",job="$JOB"}[2m])))',
    "host_mem": '100 * (1 - node_memory_MemAvailable_bytes{job="$JOB"} / node_memory_MemTotal_bytes{job="$JOB"})',
    "host_mem_total": 'node_memory_MemTotal_bytes{job="$JOB"}',
    "host_root": '100 * (1 - node_filesystem_avail_bytes{job="$JOB",mountpoint="/"} / node_filesystem_size_bytes{job="$JOB",mountpoint="/"})',
    "host_rx": 'sum by (instance)(rate(node_network_receive_bytes_total{job="$JOB",device=~"(en|eth|wl|nic).*"}[2m]))',
    "host_tx": 'sum by (instance)(rate(node_network_transmit_bytes_total{job="$JOB",device=~"(en|eth|wl|nic).*"}[2m]))',
    "host_temp": 'max by (instance)(node_hwmon_temp_celsius{job="$JOB"})',
    "host_uptime": 'time() - node_boot_time_seconds{job="$JOB"}',
    "host_load": 'node_load1{job="$JOB"}',
    "host_cores": 'count by (instance)(node_cpu_seconds_total{mode="idle",job="$JOB"})',
    "host_smart_bad": 'count by (instance)(smartmon_device_smart_healthy{job="$JOB"} == 0)',
    "host_disks": 'count by (instance)(smartmon_device_smart_healthy{job="$JOB"})',
    "wan_rtt": "1000 * avg(probe_duration_seconds{job=\"blackbox\"})",       # ms
    "wan_loss": "1 - avg(avg_over_time(probe_success{job=\"blackbox\"}[5m]))",  # 0..1
    "wan_down": "",                                                         # Mb/s, from a speed-test exporter
    "wan_up": "",
    "plex_up": "plex_up",
    "plex_sessions": "plex_sessions_total",
    "plex_transcoding": "plex_sessions_transcoding",
    "plex_bandwidth": "plex_bandwidth_kbps",
    "plex_gpu": "100 * nvidia_smi_utilization_gpu_ratio",
    "plex_gpu_temp": "nvidia_smi_temperature_gpu",
    "synology_up": "synology_up",
    "synology_degraded": "synology_raid_degraded",
    "synology_volumes": "synology_volume_used_ratio",
    "zfs_state": "zfs_pool_state",
    "zfs_used": "zfs_pool_capacity_ratio",
}

HOST_KINDS = {"tunnel", "worker", "ddns", "dnsonly", "thirdparty"}
NODE_KINDS = {"cloud", "firewall", "switch", "host", "nas", "gpu", "pc", "service", "ap", "vlan"}
SOURCES = {"prom_host", "wan", "plex", "synology", "homeassistant"}


def load(path: str | os.PathLike | None = None) -> dict:
    p = Path(path or os.environ.get("LAYOUT") or HERE / "layout.json")
    if not p.is_file():
        raise SystemExit(f"{p} not found. Copy layout.example.json to layout.json and edit it, or let "
                         "`python tools/discover.py` draft one from what you already run.")
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except ValueError as e:
        raise SystemExit(f"{p} is not valid JSON: {e}")
    house, lab, sf = (d.setdefault(k, {}) for k in ("house", "lab", "surface"))
    for k in ("rooms", "levels", "roofs"):
        house.setdefault(k, [])
    for k in ("nodes", "links"):
        lab.setdefault(k, [])
    for k in ("hosts", "zones"):
        sf.setdefault(k, [])
    job = os.environ.get("PROM_HOST_JOB", "node")
    lab["queries"] = {k: q.replace("$JOB", job) for k, q in {**QUERIES, **(lab.get("queries") or {})}.items()}
    sf["settings"] = settings(sf)
    return d


def settings(cfg: dict) -> dict:
    """surface.settings over the defaults ("upstream" is merged, not replaced)."""
    s = {**SETTINGS, **(cfg.get("settings") or {})}
    s["upstream"] = {**SETTINGS["upstream"], **((cfg.get("settings") or {}).get("upstream") or {})}
    return s


# what static/house3d.js knows how to draw
FURNITURE = ("bedroom", "spare", "bath", "kitchen", "dining", "living", "entry", "garage", "server", "office", "laundry", "room")
PROPS = ("fireplace", "tree", "star", "fan")


def check(d: dict) -> tuple[list[str], list[str]]:
    """(errors, warnings) for a loaded layout."""
    err, warn = [], []
    house, lab, sf = d["house"], d["lab"], d["surface"]
    levels = {l.get("id") for l in house["levels"]}
    seen = set()
    for r in house["rooms"]:
        rid = r.get("id")
        if not rid or rid in seen:
            err.append(f"house.rooms: missing or repeated id {rid!r}")
        seen.add(rid)
        if not {"x", "y", "w", "h"} <= set(r.get("shape") or {}):
            err.append(f"house.rooms {rid}: shape needs x, y, w, h")
        if r.get("level") and r["level"] not in levels:
            err.append(f"house.rooms {rid}: level {r['level']!r} isn't in house.levels")
        if r.get("type") not in (None, "door", "yard"):
            err.append(f"house.rooms {rid}: type must be door or yard")
        if r.get("furniture") not in (None, *FURNITURE):
            err.append(f"house.rooms {rid}: furniture must be one of {', '.join(FURNITURE)}")
        for p in r.get("props") or []:
            if p.get("prop") not in PROPS or not p.get("entity"):
                err.append(f"house.rooms {rid}: a prop needs an entity, and prop must be one of {', '.join(PROPS)}")
    if house.get("chimney") is not None and not (isinstance(house["chimney"], list) and len(house["chimney"]) == 4):
        err.append("house.chimney must be [x, y, w, h]")
    ids = set()
    for n in lab["nodes"]:
        nid = n.get("id")
        if not nid or nid in ids:
            err.append(f"lab.nodes: missing or repeated id {nid!r}")
        ids.add(nid)
        if "x" not in n or "y" not in n or not n.get("label"):
            err.append(f"lab.nodes {nid}: needs label, x and y")
        if n.get("kind") not in NODE_KINDS:
            err.append(f"lab.nodes {nid}: kind must be one of {', '.join(sorted(NODE_KINDS))}")
        if n.get("source") and n["source"] not in SOURCES:
            err.append(f"lab.nodes {nid}: source must be one of {', '.join(sorted(SOURCES))}")
        if n.get("source") == "prom_host" and not n.get("instance"):
            err.append(f"lab.nodes {nid}: source prom_host needs instance (as Prometheus names it, host:9100)")
        if n.get("probe") and not (isinstance(n["probe"], list) and len(n["probe"]) == 2):
            err.append(f"lab.nodes {nid}: probe must be [host, port]")
    for link in lab["links"]:
        if len(link) != 3 or not {link[0], link[1]} <= ids:
            err.append(f"lab.links {link}: must be [node id, node id, kind] with existing nodes")
    err += lanwatch.check(lab)
    unknown = set(lab["queries"]) - set(QUERIES)
    if unknown:
        err.append(f"lab.queries: unknown {', '.join(sorted(unknown))}")
    unknown = set(sf["settings"]) - set(SETTINGS)
    if unknown:
        err.append(f"surface.settings: unknown {', '.join(sorted(unknown))}")
    names = set()
    for h in sf["hosts"]:
        name = h.get("host")
        if not name or name in names:
            err.append(f"surface.hosts: missing or repeated host {name!r}")
        names.add(name)
        if h.get("kind") not in HOST_KINDS:
            err.append(f"surface.hosts {name}: kind must be one of {', '.join(sorted(HOST_KINDS))}")
        if (name or "").endswith(("example.com", "example.net", "example.org")):
            warn.append(f"surface.hosts {name}: still the example name")
    ports = sf.get("scan_ports") or []
    if any(not isinstance(p, int) or not 0 < p < 65536 for p in ports):
        err.append("surface.scan_ports: must be port numbers")
    if 25 in ports:
        warn.append("surface.scan_ports: Cloudflare Workers can't reach port 25; it will always look closed")
    for name, need in (("seerr", "host"), ("plex", "url")):
        a = (sf.get("apps") or {}).get(name)
        if a and not a.get(need):
            err.append(f"surface.apps.{name}: needs {need}")
    if not sf["hosts"]:
        warn.append("surface.hosts is empty: only the home IP is checked")
    return err, warn


def describe(d: dict) -> list[str]:
    env, sf = os.environ.get, d["surface"]
    on = lambda ok, text, how: f"  {'on ' if ok else 'off'}  {text}" + ("" if ok else f"   ({how})")  # noqa: E731
    return [
        on(True, f"Attack surface: {len(sf['hosts'])} name(s), {len(sf['zones'])} zone(s)", ""),
        on(env("SCAN_URL") and env("SCAN_KEY"), "Outside port scan", "deploy/deploy_scanner.py"),
        on(env("CF_RO_TOKEN") and env("CF_ACCOUNT_ID"), "Cloudflare config checks", "deploy/create_ro_token.py"),
        on(env("ALERT_URL"), "Phone / chat alerts", "ALERT_URL"),
        on(d["lab"]["nodes"], f"Lab tab: {len(d['lab']['nodes'])} node(s)", "lab.nodes is empty"),
        on(d["lab"].get("watch", {}).get("networks"), "New-device watch", "lab.watch.networks"),
        on(env("LOKI_URL"), "Attack map tab", "LOKI_URL"),
        on(env("HA_TOKEN"), f"House tab: {len(d['house']['rooms'])} room(s)", "HA_URL + HA_TOKEN"),
        on((sf.get("apps") or {}).get("seerr"), "Seerr watch", "surface.apps.seerr"),
        on((sf.get("apps") or {}).get("plex"), "Plex watch", "surface.apps.plex"),
    ]


def main() -> int:
    d = load(sys.argv[1] if len(sys.argv) > 1 else None)
    err, warn = check(d)
    print("\n".join(describe(d)))
    for w in warn:
        print("warning:", w)
    for e in err:
        print("error:  ", e)
    print("layout ok" if not err else f"{len(err)} error(s)")
    return 1 if err else 0


if __name__ == "__main__":
    sys.exit(main())
