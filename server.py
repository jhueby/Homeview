#!/usr/bin/env python3
"""Homeview: a read-only, interactive view of the house (Home Assistant) and the home lab (Prometheus).

Stdlib only. Polls Home Assistant and Prometheus in background threads, serves one JSON snapshot
plus allow-listed history / camera endpoints, and the static single-page app. Nothing here can
change anything: Home Assistant is only ever read (GET), and the browser cannot send PromQL.

Config (environment, e.g. /etc/homeview/homeview.env):
  HA_URL, HA_TOKEN       Home Assistant base URL and a long-lived token (optional: without it the House tab is hidden)
  PROM_URL               Prometheus base URL (default http://localhost:9090)
  PROM_HOST_JOB          Prometheus job name of the hypervisors' node_exporter (default "node")
  BIND, PORT             listen address (default 0.0.0.0:8095)
  LAYOUT                 path to layout.json (default: next to this file)
"""
from __future__ import annotations

import html
import ipaddress
import json
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import alerts
import apps
import attackmap
import config
import haws
import intel
import lanwatch
import updates

HERE = Path(__file__).resolve().parent
STATIC = HERE / "static"
HA_URL = os.environ.get("HA_URL", "http://homeassistant.local:8123").rstrip("/")
HA_TOKEN = os.environ.get("HA_TOKEN", "")
PROM_URL = os.environ.get("PROM_URL", "http://localhost:9090").rstrip("/")
# the kiosk page (/?kiosk) may be embedded by Home Assistant's own dashboards (a wall tablet, say), nothing else
FRAME_ANCESTORS = os.environ.get("FRAME_ANCESTORS") or "{0.scheme}://{0.netloc}".format(urllib.parse.urlparse(HA_URL))
LAYOUT = config.load()
Q = LAYOUT["lab"]["queries"]             # every PromQL expression: defaults in config.py, overrides in layout.json

intel.EPSS_HOT = float(LAYOUT["surface"]["settings"]["epss_hot"])
LOCK = threading.Lock()
STATE: dict = {"house": None, "lab": None, "surface": None, "updated": None, "errors": {}}
REGISTRY: dict = {"area_entities": {}, "update_platform": {}, "built": 0}
CAM_CACHE: dict = {}
HA_UPDATES: dict = {}   # update.* entities, for app versions on the attack-surface tab


# ------------------------------------------------------------------------------------------ fetch
def http_json(url: str, headers: dict | None = None, timeout: float = 10):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def ha_get(path: str, timeout: float = 10):
    return http_json(HA_URL + path, {"Authorization": f"Bearer {HA_TOKEN}"}, timeout)


def ha_ws(messages: list[dict]) -> list:
    return haws.call(HA_URL, HA_TOKEN, messages)


def prom_query(q: str):
    url = f"{PROM_URL}/api/v1/query?" + urllib.parse.urlencode({"query": q})
    return http_json(url, timeout=10)["data"]["result"]


def prom_range(q: str, hours: float, points: int = 240):
    end = time.time()
    start = end - hours * 3600
    step = max(15, int((end - start) / points))
    url = f"{PROM_URL}/api/v1/query_range?" + urllib.parse.urlencode(
        {"query": q, "start": start, "end": end, "step": step})
    return http_json(url, timeout=20)["data"]["result"]


def is_lan(host: str | None) -> bool:
    """A private (RFC 1918 / ULA) address literal."""
    try:
        return ipaddress.ip_address(host or "").is_private
    except ValueError:
        return False


def tcp_alive(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


# ------------------------------------------------------------------------------------------ house
HOUSE_DOMAINS = ("light", "climate", "sensor", "binary_sensor", "media_player", "cover", "lock", "fan")
HOUSE_BINARY = {"motion", "occupancy", "door", "window", "opening", "presence"}
HOUSE_SENSOR = {"temperature", "humidity"}
# A disk, a CPU or a smart plug measures itself, not the air: listed as equipment, never used as the room's temperature.
EQUIPMENT = re.compile(r"(?:^|[\W_])(?:disk|drive|volume|nvme|ssd|hdd|cpu|gpu|processor|chip|board|plug|socket|router|switch|printer|nozzle|"
                       r"battery|fridge|freezer|oven|boiler|water)|nas(?:[\W_\d]|$)", re.I)


def build_registry():
    """area -> the entities worth showing in it (from HA's area/device/entity registries)."""
    areas, devices, entities = ha_ws([{"type": "config/area_registry/list"},
                                      {"type": "config/device_registry/list"},
                                      {"type": "config/entity_registry/list"}])
    dev_area = {d["id"]: d.get("area_id") for d in devices}
    hide = set(LAYOUT["house"].get("hide_entities", []))
    hide_pre = tuple(LAYOUT["house"].get("hide_prefixes", []))
    out: dict[str, list[str]] = {a["area_id"]: [] for a in areas}
    for e in entities:
        if e.get("disabled_by") or e.get("hidden_by") or e["entity_id"] in hide or e["entity_id"].startswith(hide_pre):
            continue
        aid = e.get("area_id") or dev_area.get(e.get("device_id"))
        if aid and e["entity_id"].split(".")[0] in HOUSE_DOMAINS:
            out.setdefault(aid, []).append(e["entity_id"])
    REGISTRY["update_platform"] = {e["entity_id"]: e.get("platform") for e in entities
                                   if e["entity_id"].startswith("update.") and not e.get("disabled_by")}
    REGISTRY["area_entities"], REGISTRY["built"] = out, time.time()


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def describe(s: dict) -> dict | None:
    """One entity, trimmed to what the page draws."""
    eid, st, a = s["entity_id"], s["state"], s.get("attributes", {})
    dom = eid.split(".")[0]
    name = html.unescape(a.get("friendly_name") or eid)      # some integrations hand over escaped names (85&quot; TV)
    base = {"id": eid, "name": name, "state": st, "changed": s.get("last_changed")}
    if dom == "light":
        bri = a.get("brightness")
        return {**base, "kind": "light", "on": st == "on", "bri": round(bri / 2.55) if bri else (100 if st == "on" else 0),
                "rgb": a.get("rgb_color")}
    if dom == "sensor":
        dc = a.get("device_class")
        if dc not in HOUSE_SENSOR or "battery" in eid:
            return None
        return {**base, "kind": dc, "value": _num(st), "unit": a.get("unit_of_measurement"),
                **({"equipment": True} if EQUIPMENT.search(f"{eid} {name}") else {})}
    if dom == "binary_sensor":
        dc = a.get("device_class")
        if dc not in HOUSE_BINARY:
            return None
        return {**base, "kind": "binary", "dc": dc, "on": st == "on"}
    if dom == "climate":
        return {**base, "kind": "climate", "mode": st, "action": a.get("hvac_action"),
                "current": a.get("current_temperature"), "humidity": a.get("current_humidity"),
                "target": a.get("temperature"), "low": a.get("target_temp_low"), "high": a.get("target_temp_high"),
                "fan": a.get("fan_mode")}
    if dom == "media_player":
        return {**base, "kind": "media", "on": st not in ("off", "standby", "unavailable", "unknown"),
                "title": a.get("media_title"), "app": a.get("app_name") or a.get("source"),
                "dc": a.get("device_class")}
    return {**base, "kind": dom}


def describe_prop(p: dict, states: dict) -> dict | None:
    """Something drawn in a room that isn't one of the kinds above (layout.json room "props"): a fireplace, a tree, a fan."""
    s = states.get(p.get("entity"))
    if not s:
        return None
    v = _num(s["state"])
    on = v > float(p.get("above", 0)) if v is not None else s["state"] in ("on", "playing", "heat", "cleaning", "open")
    gone = s["state"] in ("unavailable", "unknown")
    return {"id": p["entity"], "name": p.get("name") or s.get("attributes", {}).get("friendly_name") or p["entity"], "kind": "prop",
            "prop": p.get("prop"), "on": on and not gone, "state": "no data" if gone else "on" if on else "off",
            "changed": s.get("last_changed")}


def build_house(states: dict) -> dict:
    cfg = LAYOUT["house"]
    rooms = []
    for room in cfg["rooms"]:
        ids = list(room.get("entities", []))
        for aid in room.get("areas", []):
            ids += REGISTRY["area_entities"].get(aid, [])
        items, seen = [], set(room.get("exclude", []))
        for eid in ids:
            if eid in seen or eid not in states or states[eid]["state"] in ("unavailable",):
                continue
            seen.add(eid)
            d = describe(states[eid])
            if d:
                items.append(d)
        items += [p for p in (describe_prop(p, states) for p in room.get("props", [])) if p]
        temps = [i["value"] for i in items if i["kind"] == "temperature" and i["value"] is not None and not i.get("equipment")]
        clim = next((i for i in items if i["kind"] == "climate"), None)
        if clim and clim.get("current") is not None:
            temps.insert(0, clim["current"])
        hums = [i["value"] for i in items if i["kind"] == "humidity" and i["value"] is not None and not i.get("equipment")]
        lights = [i for i in items if i["kind"] == "light"]
        rooms.append({
            **{k: room[k] for k in ("id", "label", "level", "shape", "type", "tv", "furniture") if k in room},
            "cameras": [c for c in room.get("cameras", []) if c in states],
            "temp": round(temps[0], 1) if temps else None,
            "humidity": round(hums[0]) if hums else (clim or {}).get("humidity"),
            "lights_on": sum(1 for l in lights if l["on"]),
            "lights": len(lights),
            "motion": any(i["kind"] == "binary" and i["on"] and i["dc"] in ("motion", "occupancy", "presence") for i in items),
            "media_on": any(i["kind"] == "media" and i["on"] for i in items),
            "items": items,
        })
    g = cfg.get("globals") or {}
    unit = next((i["unit"] for r in rooms for i in r["items"] if i["kind"] == "temperature" and i.get("unit")), None)

    def st(eid):
        return states.get(eid, {})

    weather = st(g.get("weather"))
    sun = st(g.get("sun"))
    persons = [{"id": p, "name": st(p).get("attributes", {}).get("friendly_name", p), "state": st(p).get("state")}
               for p in g.get("persons", []) if p in states]
    return {
        "rooms": rooms, "levels": cfg.get("levels") or [], "roofs": cfg.get("roofs") or [], "chimney": cfg.get("chimney"),
        "unit": unit or weather.get("attributes", {}).get("temperature_unit") or cfg.get("unit") or "°C",
        "weather": {"state": weather.get("state"), "temp": weather.get("attributes", {}).get("temperature"),
                    "unit": weather.get("attributes", {}).get("temperature_unit"),
                    "humidity": weather.get("attributes", {}).get("humidity"),
                    "wind": weather.get("attributes", {}).get("wind_speed")} if weather else None,
        "sun": {"state": sun.get("state"), "elevation": sun.get("attributes", {}).get("elevation"),
                "azimuth": sun.get("attributes", {}).get("azimuth"),
                "next_rising": sun.get("attributes", {}).get("next_rising"),
                "next_setting": sun.get("attributes", {}).get("next_setting")} if sun else None,
        "persons": persons,
        "lights_on_total": sum(r["lights_on"] for r in rooms),
    }


# ------------------------------------------------------------------------------------------ lab
def vec(q: str, key: str = "instance") -> dict:
    """PromQL instant vector -> {label value: float}."""
    try:
        return {r["metric"].get(key, ""): float(r["value"][1]) for r in prom_query(q)}
    except Exception:
        return {}


def one(q: str) -> float | None:
    """The first value a query returns; None when it's empty, unset or Prometheus is unreachable."""
    try:
        r = prom_query(q) if q else []
        return float(r[0]["value"][1]) if r else None
    except Exception:  # noqa: BLE001
        return None


def guests() -> dict:
    """{instance: [guest, ...]} from the hosts' pve_guests textfile (if installed)."""
    out: dict = {}
    try:
        res = prom_query('{__name__=~"pve_guest_(up|cpu_ratio|cpus|mem_bytes|maxmem_bytes|uptime_seconds)"}')
    except Exception:
        return out
    by: dict = {}
    for r in res:
        m = r["metric"]
        k = (m.get("instance"), m.get("vmid"))
        g = by.setdefault(k, {"vmid": m.get("vmid"), "name": m.get("name"), "type": m.get("type"), "instance": m.get("instance")})
        g[m["__name__"].replace("pve_guest_", "")] = float(r["value"][1])
    for (inst, _), g in by.items():
        out.setdefault(inst, []).append(g)
    for lst in out.values():
        lst.sort(key=lambda g: (-g.get("up", 0), int(g["vmid"] or 0)))
    return out


UPDATE_KIND = {"hassio": "Home Assistant", "hacs": "HACS", "reolink": "Device firmware",
               "synology_dsm": "DSM", "plex": "Plex Media Server"}


def node_by_source(source: str) -> str | None:
    return next((n["id"] for n in LAYOUT["lab"]["nodes"] if n.get("source") == source), None)


def patch_status(states: dict) -> dict:
    """{node id: {pending, security, reboot, items}}: what's out of date, per lab node.
    Proxmox hosts: apt (pending upgrades by origin; *-security origins = security fixes).
    Everything Home Assistant knows about (its own updates, HACS, devices, DSM, Plex): HA update entities. They land on
    the lab node whose "ha_updates" list holds a piece of the entity id, else on the homeassistant node."""
    out: dict = {}
    host_by_node = {n.get("label"): n["id"] for n in LAYOUT["lab"]["nodes"] if n.get("source") == "prom_host"}
    try:
        for r in prom_query("apt_upgrades_pending"):
            nid = host_by_node.get(r["metric"].get("node"))
            if not nid:
                continue
            n = int(float(r["value"][1]))
            origin = r["metric"].get("origin", "")
            sec = "security" in origin.lower()
            name = ("Security: " if sec else "") + (origin.split(":")[0] or "other")
            d = out.setdefault(nid, {"pending": 0, "security": 0, "reboot": False, "groups": {}, "items": []})
            d["pending"] += n
            d["security"] += n if sec else 0
            d["groups"][name] = d["groups"].get(name, 0) + n
        for r in prom_query("apt_reboot_required"):
            nid = host_by_node.get(r["metric"].get("node"))
            if nid and float(r["value"][1]) > 0:
                out.setdefault(nid, {"pending": 0, "security": 0, "reboot": False, "groups": {}, "items": []})["reboot"] = True
    except Exception:  # noqa: BLE001
        pass
    for d in out.values():
        d["items"] = [{"name": k, "count": v, "security": k.startswith("Security")} for k, v in
                      sorted(d.pop("groups").items(), key=lambda kv: (not kv[0].startswith("Security"), -kv[1]))]
    for eid, plat in REGISTRY.get("update_platform", {}).items():
        st = states.get(eid)
        if not st or st["state"] != "on":
            continue
        a = st.get("attributes", {})
        nid = next((n["id"] for n in LAYOUT["lab"]["nodes"] if any(x in eid for x in n.get("ha_updates", []))),
                   (node_by_source("plex") if plat == "plex" else None) or node_by_source("homeassistant"))
        if not nid:
            continue
        d = out.setdefault(nid, {"pending": 0, "security": 0, "reboot": False, "items": []})
        d["pending"] += 1
        d["items"].append({"name": (a.get("title") or a.get("friendly_name") or eid).removesuffix(" Update").removesuffix(" update"),
                           "from": a.get("installed_version"), "to": a.get("latest_version"),
                           "kind": UPDATE_KIND.get(plat, plat), "url": a.get("release_url")})
    for n in LAYOUT["lab"]["nodes"]:                     # node "prom.updates": a query returning 1 per app with one waiting
        p = n.get("prom") or {}
        for app, ok in (vec(p["updates"], p.get("label", "service")) if p.get("updates") else {}).items():
            if ok:
                d = out.setdefault(n["id"], {"pending": 0, "security": 0, "reboot": False, "items": []})
                d["pending"] += 1
                d["items"].append({"name": app.capitalize(), "kind": "app"})
    return out


SCAN_DIR = Path(os.environ.get("SCAN_DIR", "/var/lib/homeview-scan"))
SCAN_CACHE: dict = {"mtime": None, "data": None}
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}


def scan_targets() -> list[dict]:
    """What the weekly Nuclei scan may touch: our LAN web consoles + public names that answer without a login + the
    services behind the port forwards. Each target: {url, kind: lan|public|forward, tags} with tags from
    layout.json surface.scan_tags (host:port, then host), so the scan's tech step is fixed by config, not guessed."""
    sc = LAYOUT.get("surface") or {}
    tags = sc.get("scan_tags") or {}
    out: list[dict] = []

    def add(url: str, kind: str) -> None:
        u = urllib.parse.urlparse(url)
        hp = f"{u.hostname}:{u.port}" if u.port else u.hostname
        if url not in {t["url"] for t in out}:
            out.append({"url": url, "kind": kind, "tags": tags.get(hp) or tags.get(u.hostname) or []})

    # the services behind the firewall's port forwards first (so they're labelled "forward"), at their LAN address
    # (most firewalls don't hairpin)
    for f in sc.get("scan_forwards", []):
        add(f["url"], "forward")
    for n in LAYOUT["lab"]["nodes"]:
        for link in n.get("links") or []:
            u = urllib.parse.urlparse(link.get("url", ""))
            if u.scheme in ("http", "https") and is_lan(u.hostname):
                add(link["url"], "lan")
    for h in (STATE.get("surface") or {}).get("hosts", []):
        if h.get("exposure") in ("public", "public-ok", "app-login", "origin-auth", "redirect"):
            add(f"https://{h['host']}/", "public")
    return out


def scan_manifest(name: str) -> dict | None:
    """The scan runner's record of a run (deploy/nuclei/homeview_scan.py): versions, per-step timing/exit/findings.
    last_manifest.json = the run whose results are shown; last_attempt.json = the newest run, good or bad."""
    try:
        m = json.loads((SCAN_DIR / name).read_text())
    except (OSError, ValueError):
        return None
    return {k: m.get(k) for k in ("run", "started", "finished", "status", "findings", "nuclei", "targets")} | {
        "templates": (m.get("templates") or {}).get("version"),
        "steps": [{k: st.get(k) for k in ("name", "status", "seconds", "targets", "templates", "findings")}
                  for st in m.get("steps") or []]}


def load_scan() -> dict | None:
    """Parse /var/lib/homeview-scan/results.jsonl (re-read only when it changes) into per-node / per-public-name hits."""
    f = SCAN_DIR / "results.jsonl"
    try:
        mtime = f.stat().st_mtime
    except OSError:
        return None
    key = (mtime, intel.VERSION[0])
    if SCAN_CACHE["mtime"] == key:
        return SCAN_CACHE["data"]
    by_hostport, by_host = {}, {}
    for n in LAYOUT["lab"]["nodes"]:
        for link in n.get("links") or []:
            u = urllib.parse.urlparse(link.get("url", ""))
            if u.hostname:
                by_hostport[(u.hostname, u.port or (443 if u.scheme == "https" else 80))] = n["id"]
                by_host.setdefault(u.hostname, n["id"])
    public = {h["host"] for h in (LAYOUT.get("surface") or {}).get("hosts", [])}
    fwd = {}
    for sf in (LAYOUT.get("surface") or {}).get("scan_forwards", []):   # not `f`: that's the results file
        u = urllib.parse.urlparse(sf["url"])
        fwd[(u.hostname, u.port or (443 if u.scheme == "https" else 80))] = f"{sf['label']} (port {sf['port']})"
    by_node: dict = {}
    external: dict = {}
    forwards: dict = {}
    other: list = []
    for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            r = json.loads(line)
        except ValueError:
            continue
        info = r.get("info") or {}
        cls = info.get("classification") or {}
        ref = info.get("reference")
        at = str(r.get("matched-at") or r.get("host") or "")
        item = {"id": r.get("template-id"), "name": info.get("name") or r.get("template-id"),
                "rated": (info.get("severity") or "unknown").lower(), "at": at,
                "cves": cls.get("cve-id") or [], "cvss": cls.get("cvss-score"),
                "ref": (ref[0] if isinstance(ref, list) and ref else ref if isinstance(ref, str) else None),
                "description": (info.get("description") or "").strip()[:400]}
        u = urllib.parse.urlparse(at if "://" in at else "//" + at)
        host, port = u.hostname or "", u.port or (443 if u.scheme == "https" else 80)
        cves = cls.get("cve-id") or []
        item["cves"] = [cves] if isinstance(cves, str) else cves
        reachable = host in public or (host, port) in fwd       # a port forward = reachable from the internet
        item["severity"], item["why"], item["intel"] = intel.adjust(item["rated"], item["cves"], reachable)
        if (host, port) in fwd:
            forwards.setdefault(fwd[(host, port)], []).append(item)
        if host in public:
            external.setdefault(host, []).append(item)
        elif (host, port) in by_hostport or host in by_host:
            by_node.setdefault(by_hostport.get((host, port)) or by_host[host], []).append(item)
        elif (host, port) not in fwd:
            other.append(item)
    for lst in [*by_node.values(), *external.values(), *forwards.values(), other]:
        lst.sort(key=lambda i: SEV_RANK.get(i["severity"], 9))
    last = SCAN_DIR / "last_run"
    tf = SCAN_DIR / "targets.txt"
    data = {"last_run": last.read_text().strip() if last.exists() else None,
            "manifest": scan_manifest("last_manifest.json"),
            "targets": len(tf.read_text().splitlines()) if tf.exists() else None,
            "by_node": by_node, "external": external, "forwards": forwards, "other": other,
            "total": sum(map(len, by_node.values())) + sum(map(len, external.values())) + len(other),
            "cves": sorted({c for lst in [*by_node.values(), *external.values(), other] for i in lst for c in i["cves"]}),
            "intel": intel.status()}
    SCAN_CACHE["mtime"], SCAN_CACHE["data"] = key, data
    return data


HOST_KEYS = ("up", "cpu", "mem", "mem_total", "root", "rx", "tx", "temp", "uptime", "load", "cores", "smart_bad", "disks")


def zfs_pools() -> list[dict]:
    try:
        used = vec(Q["zfs_used"], "pool")
        return [{"pool": r["metric"].get("pool"), "state": r["metric"].get("state"), "node": r["metric"].get("node"),
                 "used": used.get(r["metric"].get("pool"))} for r in prom_query(Q["zfs_state"])]
    except Exception:  # noqa: BLE001
        return []


def custom_prom(p: dict) -> tuple[str | None, dict, list]:
    """A node's own PromQL from layout.json "prom": {up, services, label, show: [{label, query, unit}]}."""
    status, metrics = None, {}
    if p.get("up"):
        v = one(p["up"])
        status = "unknown" if v is None else "up" if v >= 1 else "down"
    if p.get("services") and (sv := vec(p["services"], p.get("label", "service"))):
        metrics["services"] = {k: int(v) for k, v in sv.items()}
        status = status if status in ("down", "unknown") else "up" if all(sv.values()) else "warn"
    show = [{"label": x["label"], "value": v, "unit": x.get("unit", "")} for x in p.get("show", [])
            if (v := one(x["query"])) is not None]
    return status, metrics, show


def build_lab(states: dict) -> dict:
    """Each node's status comes from, in order: its source, its own "prom" queries, its Home Assistant ping, its TCP probe."""
    cfg = LAYOUT["lab"]
    sources = {n.get("source") for n in cfg["nodes"]}
    hq = {k: vec(Q[f"host_{k}"]) for k in HOST_KEYS} if "prom_host" in sources else {}
    gl = guests() if "prom_host" in sources else {}
    zfs = zfs_pools() if "prom_host" in sources else []
    patches = patch_status(states)

    nodes = []
    for n in cfg["nodes"]:
        node = {k: v for k, v in n.items() if k not in ("probe", "ha", "prom", "ha_updates")}
        src, status = n.get("source"), None
        m = node["metrics"] = {}
        if src == "prom_host":
            inst = n["instance"]
            m.update({k: round(v[inst], 2) for k, v in hq.items() if inst in v})
            status = "unknown" if inst not in hq["up"] else "up" if hq["up"][inst] == 1 else "down"
            node["guests"] = gl.get(inst)
            node["zfs"] = [z for z in zfs if z.get("node") == n.get("label")]
        elif src == "wan":
            rtt, loss = one(Q["wan_rtt"]), one(Q["wan_loss"])
            m.update(rtt=None if rtt is None else round(rtt, 1), loss=None if loss is None else round(loss * 100, 1),
                     down=one(Q["wan_down"]), up=one(Q["wan_up"]))
            if rtt is not None or loss is not None:
                status = "down" if (loss or 0) >= 0.5 else "warn" if (loss or 0) > 0.02 else "up"
        elif src == "synology":
            up, degraded = one(Q["synology_up"]), one(Q["synology_degraded"])
            m.update(volumes={k: round(v * 100, 1) for k, v in vec(Q["synology_volumes"], "volume").items()}, degraded=degraded or 0)
            status = None if up is None else "down" if not up else "warn" if degraded else "up"
        elif src == "plex":
            m.update({k: one(Q[f"plex_{k}"]) for k in ("sessions", "transcoding", "bandwidth", "gpu", "gpu_temp")})
            up = one(Q["plex_up"])
            status = None if up is None else "up" if up == 1 else "down"
        if n.get("prom"):
            st, extra, show = custom_prom(n["prom"])
            m.update(extra)
            node["show"] = show
            status = status or st
        h = n.get("ha") or {}                            # Home Assistant ping / system sensors
        for k, eid in (h.get("metrics") or {}).items():
            v = _num(states.get(eid, {}).get("state"))
            if v is not None:
                m[k] = round(v, 1)
        ping = states.get(h.get("ping", ""), {}).get("state")
        if status is None and ping in ("on", "off"):
            status = "up" if ping == "on" else ("off" if n.get("optional") else "down")
        if status is None and n.get("probe"):
            alive = PROBES.get("{}:{}".format(*n["probe"]))
            if alive is not None:
                status = "up" if alive else ("off" if n.get("optional") else "down")
        node["status"] = status or "info"                # info = drawn for context, no live signal
        nodes.append(node)
    scan = load_scan()
    for node in nodes:
        if node["id"] in patches:
            node["updates"] = patches[node["id"]]
        if scan and scan["by_node"].get(node["id"]):
            node["vulns"] = scan["by_node"][node["id"]]
    attempt = scan_manifest("last_attempt.json")
    scan_info = {"installed": scan is not None or attempt is not None, "attempt": attempt}
    if scan:
        scan_info.update({k: scan[k] for k in ("last_run", "targets", "total", "external", "forwards", "other", "intel",
                                                "manifest")})
    return {"nodes": nodes, "links": cfg["links"], "scan": scan_info, "network": dict(lanwatch.VIEW) or None}


PROBES: dict = {}


def probe_loop():
    while True:
        targets = {tuple(n["probe"]) for n in LAYOUT["lab"]["nodes"] if n.get("probe")}
        for host, port in targets:
            PROBES[f"{host}:{port}"] = tcp_alive(host, port)
        time.sleep(30)


def surface_loop():
    """External attack surface: outside-in checks every settings.check_minutes (see surface.py)."""
    import surface
    time.sleep(10)
    trigger = os.path.join(surface.HIST, "run-now")     # `homeview-ctl portscan` drops this file
    force = False
    while True:
        try:
            result = surface.run(LAYOUT, HA_UPDATES, force_scan=force)
            scan = load_scan()
            intel.refresh(set((result.get("shodan") or {}).get("vulns") or []) | set(scan["cves"] if scan else []))
            surface.apply_intel(result, intel)
            app_updates = [(n["prom"]["updates"], n["prom"].get("label", "service")) for n in LAYOUT["lab"]["nodes"]
                           if (n.get("prom") or {}).get("updates")]
            result["updates"] = updates.collect(prom_query, dict(HA_UPDATES), result["hosts"], LAYOUT["surface"], app_updates)
            result["findings"] += updates.findings(result["updates"])
            viewers = surface.viewer_nets(prom_query)
            surface.apply_firewall(result, surface.load_firewall(), LAYOUT.get("surface") or {}, LAYOUT["lab"]["nodes"], viewers)
            surface.apply_vulnscan(result, scan, scan_manifest("last_attempt.json"))
            surface.apply_logins(result, surface.load_logins(), LAYOUT["surface"])
            apps.apply(result, prom_query, LAYOUT.get("surface") or {}, surface.load_firewall(), viewers)
            surface.resort(result)
            alerts.push_new(result["findings"])
            result["alerts"] = {"configured": bool(alerts.URL), **alerts.STATUS}
            with LOCK:
                STATE["surface"] = result
                STATE["errors"].pop("surface", None)
        except Exception as e:  # noqa: BLE001
            with LOCK:
                STATE["errors"]["surface"] = str(e)[:200]
        for _ in range(max(1, int(LAYOUT["surface"]["settings"]["check_minutes"] * 3))):    # or sooner, when asked
            if os.path.exists(trigger):
                break
            time.sleep(20)
        force = os.path.exists(trigger)
        if force:
            try:
                os.remove(trigger)
            except OSError:
                pass


# ------------------------------------------------------------------------------------------ loop
def poll_loop():
    last_lab = 0.0
    while True:
        errs = {}
        try:
            if HA_TOKEN and time.time() - REGISTRY["built"] > 600:
                build_registry()
        except Exception as e:  # noqa: BLE001
            errs["registry"] = str(e)
        states, house = {}, None
        try:
            if not HA_TOKEN:
                raise LookupError
            states = {s["entity_id"]: s for s in ha_get("/api/states")}
            HA_UPDATES.update({k: v for k, v in states.items() if k.startswith("update.")})
            house = build_house(states)
        except LookupError:                              # no Home Assistant configured
            pass
        except Exception as e:  # noqa: BLE001
            errs["house"], house = str(e), None
        lab = None
        if time.time() - last_lab >= 10:
            try:
                lab = build_lab(states)
                last_lab = time.time()
            except Exception as e:  # noqa: BLE001
                errs["lab"] = str(e)
        with LOCK:
            if house:
                STATE["house"] = house
            if lab:
                STATE["lab"] = lab
            STATE["updated"] = datetime.now(timezone.utc).isoformat()
            STATE["errors"] = {**{k: v for k, v in STATE["errors"].items() if k == "surface"}, **errs}
        time.sleep(5)


# ------------------------------------------------------------------------------------------ history
PROM_HISTORY = {   # chart key -> PromQL with {inst} (host) or {vmid} (guest) filled in server-side
    "cpu": '100 * (1 - avg(rate(node_cpu_seconds_total{{mode="idle",instance="{inst}"}}[5m])))',
    "mem": '100 * (1 - node_memory_MemAvailable_bytes{{instance="{inst}"}} / node_memory_MemTotal_bytes{{instance="{inst}"}})',
    "net_rx": 'sum(rate(node_network_receive_bytes_total{{instance="{inst}",device=~"(en|eth|wl|nic).*"}}[5m])) * 8',
    "net_tx": 'sum(rate(node_network_transmit_bytes_total{{instance="{inst}",device=~"(en|eth|wl|nic).*"}}[5m])) * 8',
    "temp": 'max(node_hwmon_temp_celsius{{instance="{inst}"}})',
    "guest_cpu": '100 * pve_guest_cpu_ratio{{instance="{inst}",vmid="{vmid}"}}',
    "guest_mem": '100 * pve_guest_mem_bytes{{instance="{inst}",vmid="{vmid}"}} / pve_guest_maxmem_bytes{{instance="{inst}",vmid="{vmid}"}}',
}
for _k, _tpl in {"wan_rtt": "{}", "wan_loss": "100 * ({})", "plex_sessions": "{}", "plex_bandwidth": "({}) / 1000",
                 "plex_gpu": "{}"}.items():
    if Q[_k]:                                            # single braces: these are used as they are, never .format()ted
        PROM_HISTORY[_k] = _tpl.replace("{}", Q[_k])


def prom_history(key: str, node_id: str, vmid: str | None, hours: float):
    if key not in PROM_HISTORY:
        raise KeyError(key)
    node = next((n for n in LAYOUT["lab"]["nodes"] if n["id"] == node_id), None)
    inst = (node or {}).get("instance", "")
    if "{inst}" in PROM_HISTORY[key] and not inst:
        raise KeyError(node_id)
    if vmid is not None and not vmid.isdigit():
        raise KeyError(vmid)
    q = PROM_HISTORY[key].format(inst=inst, vmid=vmid or "") if "{inst}" in PROM_HISTORY[key] else PROM_HISTORY[key]
    res = prom_range(q, hours)
    pts = [[float(t), float(v)] for t, v in res[0]["values"]] if res else []
    return {"key": key, "points": pts}


def ha_history(entity: str, hours: float):
    allowed = {i["id"] for r in (STATE.get("house") or {}).get("rooms", []) for i in r["items"]}
    if entity not in allowed:
        raise KeyError(entity)
    start = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    q = urllib.parse.urlencode({"filter_entity_id": entity, "minimal_response": "", "no_attributes": ""})
    data = ha_get(f"/api/history/period/{urllib.parse.quote(start)}?{q}", timeout=20)
    pts = []
    for s in (data[0] if data else []):
        v = _num(s.get("state"))
        t = s.get("last_changed")
        if t:
            ts = datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp()
            pts.append([ts, v if v is not None else (1.0 if s.get("state") == "on" else 0.0 if s.get("state") == "off" else None)])
    return {"key": entity, "points": [p for p in pts if p[1] is not None]}


def camera(entity: str) -> bytes:
    allowed = {c for r in LAYOUT["house"]["rooms"] for c in r.get("cameras", [])}
    if entity not in allowed:
        raise KeyError(entity)
    hit = CAM_CACHE.get(entity)
    if hit and time.time() - hit[0] < 8:
        return hit[1]
    req = urllib.request.Request(f"{HA_URL}/api/camera_proxy/{entity}", headers={"Authorization": f"Bearer {HA_TOKEN}"})
    with urllib.request.urlopen(req, timeout=15) as r:
        img = r.read()
    CAM_CACHE[entity] = (time.time(), img)
    return img


# ------------------------------------------------------------------------------------------ http
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
         ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".json": "application/json"}


def redact(obj, external: bool):
    """External viewers (through Cloudflare) don't need the LAN addresses."""
    if not external:
        return obj
    if isinstance(obj, dict):
        out = {k: redact(v, external) for k, v in obj.items() if k not in ("ip", "mac", "instance", "probe", "origin", "at", "facts")}
        portals = obj.get("links")
        if isinstance(portals, list) and portals and isinstance(portals[0], dict):
            # a device's management portals (not the map's [a, b, kind] connections, which share the key):
            # from outside only the ones published through Cloudflare work, so offer just those
            out["links"] = [{"label": p["label"], "url": p["public"]} for p in portals if p.get("public")]
        return out
    if isinstance(obj, list):
        return [redact(v, external) for v in obj]
    return obj


class Handler(BaseHTTPRequestHandler):
    server_version = "homeview"

    def log_message(self, fmt, *args):  # quiet: one line per error only
        if args and str(args[1])[:1] in "45":
            super().log_message(fmt, *args)

    def _external(self) -> bool:
        return bool(self.headers.get("Cf-Access-Authenticated-User-Email") or self.headers.get("Cf-Ray"))

    def _send(self, code: int, body: bytes, ctype: str, cache: str = "no-store", frame: str = "'none'"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                         f"script-src 'self'; connect-src 'self'; frame-ancestors {frame}")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, separators=(",", ":")).encode(), "application/json")

    def do_GET(self):  # noqa: N802
        u = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        one = lambda k, d=None: (qs.get(k) or [d])[0]  # noqa: E731
        hours = max(0.25, min(24 * 7, float(one("hours", "24") or 24)))
        try:
            if u.path == "/api/state":
                with LOCK:
                    snap = dict(STATE)
                snap["external"] = self._external()
                snap["features"] = {"house": bool(HA_TOKEN), "lab": bool(LAYOUT["lab"]["nodes"]), "attack": attackmap.ENABLED}
                snap["attack"] = attackmap.summary() if attackmap.ENABLED else None
                return self._json(redact(snap, snap["external"]))
            if u.path == "/api/attackmap":
                if not attackmap.ENABLED:
                    return self._send(404, b"the attack map is off (LOKI_URL is not set)\n", "text/plain")
                num = lambda k, hi: max(0, min(hi, int(one(k, "0")))) if (one(k, "0") or "").isdigit() else 0  # noqa: E731
                return self._json(attackmap.snapshot(num("since", 10**12), num("limit", 3000) or 300, num("epoch", 10**15)))
            if u.path == "/api/history/prom":
                return self._json(prom_history(one("key", ""), one("node", ""), one("vmid"), hours))
            if u.path == "/api/history/ha":
                return self._json(ha_history(one("entity", ""), hours))
            if u.path == "/api/camera":
                return self._send(200, camera(one("entity", "")), "image/jpeg", "private, max-age=5")
            if u.path == "/api/scan-targets":
                if self.client_address[0] != "127.0.0.1" or self._external():
                    return self._send(404, b"not found", "text/plain")
                if not STATE.get("surface"):        # the public names come from the first outside-in pass
                    return self._send(503, b"surface check not ready yet\n", "text/plain")
                if one("format", "") == "json":
                    return self._json(scan_targets())
                return self._send(200, ("\n".join(t["url"] for t in scan_targets()) + "\n").encode(), "text/plain")
            if u.path == "/healthz":
                return self._json({"ok": STATE["updated"] is not None})
            path = "index.html" if u.path in ("/", "") else u.path.lstrip("/")
            f = (STATIC / path).resolve()
            if STATIC.resolve() not in f.parents or not f.is_file():
                return self._send(404, b"not found", "text/plain")
            kiosk = path == "index.html" and "kiosk" in qs and not self._external()
            return self._send(200, f.read_bytes(), TYPES.get(f.suffix, "application/octet-stream"),
                              "no-cache", f"'self' {FRAME_ANCESTORS}" if kiosk else "'none'")
        except KeyError:
            return self._json({"error": "not allowed"}, 404)
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            return self._json({"error": f"upstream: {e}"}, 502)

    def do_POST(self):  # noqa: N802 - read-only app
        self._send(405, b"read-only", "text/plain")

    do_PUT = do_DELETE = do_PATCH = do_POST


def main():
    errors, warnings = config.check(LAYOUT)
    for w in warnings:
        print("layout warning:", w, flush=True)
    if errors:
        raise SystemExit("layout.json needs fixing:\n  " + "\n  ".join(errors))
    if not HA_TOKEN:
        print("HA_TOKEN is not set: running without the House tab", flush=True)
    threading.Thread(target=poll_loop, daemon=True).start()
    threading.Thread(target=probe_loop, daemon=True).start()
    threading.Thread(target=surface_loop, daemon=True).start()
    if attackmap.ENABLED:
        threading.Thread(target=attackmap.loop, daemon=True).start()
    threading.Thread(target=lanwatch.loop, args=(LAYOUT["lab"], alerts.notify), daemon=True).start()
    bind, port = os.environ.get("BIND", "0.0.0.0"), int(os.environ.get("PORT", "8095"))
    srv = ThreadingHTTPServer((bind, port), Handler)
    srv.daemon_threads = True
    print(f"homeview on http://{bind}:{port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
