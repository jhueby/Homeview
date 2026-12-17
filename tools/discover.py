"""Draft layout.json from what you already run. Every source is optional and only read:

    Home Assistant    areas and floors               -> House tab rooms
    Prometheus        machines it monitors           -> Lab tab boxes
    your LAN          --scan: consoles it recognises -> Lab tab boxes
    Cloudflare        tunnel routes and DNS records  -> Attack surface names

    python tools/discover.py                       write layout.json (stops if it exists)
    python tools/discover.py --scan                also look at the network this computer is on
    python tools/discover.py --scan 10.0.0.0/24 10.0.30.0/24
    python tools/discover.py --missing [--scan]    change nothing, print what an existing layout.json lacks

Settings come from the environment, deploy/site.env or docker/homeview.env: CF_API_TOKEN + CF_ACCOUNT_ID, HA_URL + HA_TOKEN,
PROM_URL (+ PROM_HOST_JOB). Rooms and boxes land in a plain grid: move them by editing x and y. Links between boxes are
yours to add, because nothing here can see the cabling."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import sys
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "deploy"), os.path.join(ROOT, "tools")]
import config  # noqa: E402
import haws  # noqa: E402
import lanscan  # noqa: E402


def env_files() -> dict:
    """Settings from the two env files, the environment on top."""
    out = {}
    for f in (os.path.join(ROOT, "docker", "homeview.env"), os.environ.get("SITE_ENV") or os.path.join(ROOT, "deploy", "site.env")):
        if os.path.isfile(f):
            with open(f, encoding="utf-8") as fh:
                for line in fh:
                    k, eq, v = line.strip().partition("=")
                    if eq and v and not k.startswith("#"):
                        out[k.strip()] = v.strip().strip("\"'")
    out.update({k: v for k, v in os.environ.items() if v})
    # that name only exists inside the container; this script runs outside it
    out["PROM_URL"] = out.get("PROM_URL", "").replace("host.docker.internal", "127.0.0.1").rstrip("/")
    return out


def slug(text: str, taken: set) -> str:
    base = re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_") or "item"
    s, n = base, 2
    while s in taken:
        s, n = f"{base}_{n}", n + 1
    taken.add(s)
    return s


# ------------------------------------------------------------------------------------------ Cloudflare -> surface
def classify(rec: dict, routes: dict, home_ip: str | None) -> dict | None:
    """One DNS record -> a surface.hosts entry, or None when it isn't something a browser could reach."""
    name, kind, content = rec["name"].lower(), rec["type"], rec.get("content", "")
    if kind not in ("A", "AAAA", "CNAME") or name.startswith(("_", "*.")) or "._domainkey." in name:
        return None
    if name in routes or content.endswith(".cfargotunnel.com"):
        return {"host": name, "kind": "tunnel", "target": "", **({"origin": routes[name]} if routes.get(name) else {})}
    if home_ip and content == home_ip:
        return {"host": name, "kind": "ddns", "target": "home IP"}
    if rec.get("proxied"):
        return {"host": name, "kind": "worker", "target": ""}
    return {"host": name, "kind": "thirdparty", "target": content}


def read_cloudflare() -> tuple[list[str], list[dict]]:
    from common import account, cf, cf_ok
    routes = {}
    for t in cf_ok(cf("GET", f"/accounts/{account()}/cfd_tunnel?is_deleted=false"), "listing tunnels"):
        cfg = (cf("GET", f"/accounts/{account()}/cfd_tunnel/{t['id']}/configurations").get("result") or {}).get("config") or {}
        for r in cfg.get("ingress") or []:
            if r.get("hostname"):
                routes[r["hostname"].lower()] = r.get("service", "")
    try:
        with urllib.request.urlopen("https://1.1.1.1/cdn-cgi/trace", timeout=10) as r:
            home = next((ln[3:] for ln in r.read().decode().splitlines() if ln.startswith("ip=")), None)
    except OSError:
        home = None
    ids = {z["name"]: z["id"] for z in cf_ok(cf("GET", "/zones?per_page=50"), "listing zones")}
    hosts: dict = {}
    for z in sorted(ids):
        page = 1
        while True:
            d = cf("GET", f"/zones/{ids[z]}/dns_records?per_page=100&page={page}")
            for rec in cf_ok(d, f"reading DNS for {z}"):
                h = classify(rec, routes, home)
                if h:
                    hosts.setdefault(h["host"], h)
            if page >= (d.get("result_info") or {}).get("total_pages", 1):
                break
            page += 1
    return sorted(ids), [hosts[k] for k in sorted(hosts)]


# ------------------------------------------------------------------------------------------ Home Assistant -> house
ROOM_DOMAINS = ("light", "climate", "media_player", "cover", "lock", "fan", "sensor", "binary_sensor")
YARD = re.compile(r"garden|yard|patio|terrace|balcony|porch|driveway|deck|outside|outdoor|pool", re.I)
HOUSE_X, HOUSE_W, GROUND, PER_ROW = 150, 660, 400, 6


def read_home_assistant(url: str, token: str) -> dict:
    areas, floors, devices, entities = haws.call(url, token, [{"type": f"config/{r}_registry/list"} for r in ("area", "floor", "device", "entity")])
    where = {d["id"]: d.get("area_id") for d in devices or []}
    live = [e for e in entities or [] if not e.get("disabled_by") and not e.get("hidden_by")]
    used = {e.get("area_id") or where.get(e.get("device_id")) for e in live if e["entity_id"].split(".")[0] in ROOM_DOMAINS}
    return {"areas": [{"id": a["area_id"], "name": a["name"], "floor": a.get("floor_id"), "used": a["area_id"] in used} for a in areas or []],
            "floors": [{"id": f["floor_id"], "name": f["name"], "level": f.get("level")} for f in floors or []],
            "ids": sorted(e["entity_id"] for e in live)}


def draft_house(ha: dict) -> dict:
    """One room per area that has something to show, stacked by floor; gardens and the like go beside the house."""
    areas = [a for a in ha["areas"] if a["used"]]
    yards = [a for a in areas if YARD.search(a["name"])][:3]
    indoor = [a for a in areas if not YARD.search(a["name"])]
    floors = sorted(ha["floors"], key=lambda f: (f["level"] if f["level"] is not None else 0, f["name"]), reverse=True)
    known = {f["id"] for f in floors}
    groups = [(f["id"], f["name"], f["level"], [a for a in indoor if a["floor"] == f["id"]]) for f in floors]
    loose = [a for a in indoor if a["floor"] not in known]
    if loose:                                                # no floors set in Home Assistant, or areas without one
        groups.append(("rooms", "No floor set" if floors else "Rooms", 0, loose))
        groups.sort(key=lambda g: g[2] or 0, reverse=True)
    rows = []                                                # (level id, below ground, areas): a wide floor takes two rows
    for lid, _, level, members in groups:
        per = -(-len(members) // -(-len(members) // PER_ROW)) if members else 1
        rows += [(lid, (level or 0) < 0, members[i:i + per]) for i in range(0, len(members), per)]
    up, down = [r for r in rows if not r[1]], [r for r in rows if r[1]]
    hu, hd = min(130, 310 // max(1, len(up))), min(130, 150 // max(1, len(down)))
    top = GROUND - hu * len(up)
    rooms, mid = [], {}
    for i, (lid, _, members) in enumerate(up + down):
        h = hu if i < len(up) else hd
        y = top + hu * min(i, len(up)) + hd * max(0, i - len(up))
        w = HOUSE_W // len(members)
        mid.setdefault(lid, y + h // 2)
        rooms += [{"id": a["id"], "label": a["name"], "level": lid, "areas": [a["id"]], "shape": {"x": HOUSE_X + j * w, "y": y, "w": w, "h": h}}
                  for j, a in enumerate(members)]
    for j, a in enumerate(yards):
        rooms.append({"id": a["id"], "label": a["name"], "level": "outside", "type": "yard", "areas": [a["id"]],
                      "shape": {"x": 850, "y": 290 - 115 * j, "w": 130, "h": 110}})
    levels = [{"id": lid, "label": name, "y": mid[lid]} for lid, name, _, _ in groups if lid in mid]
    first = lambda dom: next((e for e in ha["ids"] if e.startswith(dom + ".")), None)  # noqa: E731
    glob = {"weather": first("weather"), "sun": first("sun"), "persons": [e for e in ha["ids"] if e.startswith("person.")]}
    return {"levels": levels + ([{"id": "outside", "label": "Outside"}] if yards else []),
            "roofs": [f"{HOUSE_X - 20},{top} {HOUSE_X + HOUSE_W // 2},{max(10, top - 70)} {HOUSE_X + HOUSE_W + 20},{top}"] if up else [],
            "globals": {k: v for k, v in glob.items() if v}, "rooms": rooms}


# ------------------------------------------------------------------------------------------ Prometheus, LAN -> lab
SIZE = {"host": (240, 112), "service": (150, 56), "cloud": (160, 66)}      # as drawn by static/app.js
TIERS = [("cloud",), ("firewall",), ("switch", "ap", "vlan"), ("host",), ("nas", "gpu", "pc"), ("service",)]


def read_prometheus(url: str, job: str) -> dict:
    def q(expr: str) -> list[dict]:
        with urllib.request.urlopen(f"{url}/api/v1/query?" + urllib.parse.urlencode({"query": expr}), timeout=10) as r:
            return json.load(r)["data"]["result"]
    has = lambda name: bool(q(config.QUERIES[name]))  # noqa: E731
    uname = {r["metric"].get("instance"): r["metric"] for r in q("node_uname_info")}
    pretty = {r["metric"].get("instance"): r["metric"].get("pretty_name", "") for r in q("node_os_info")}
    hosts = [{"instance": i, "name": (uname.get(i) or {}).get("nodename") or i.rsplit(":", 1)[0],
              "sub": "Proxmox VE" if (uname.get(i) or {}).get("release", "").endswith("-pve") else pretty.get(i, "")}
             for i in sorted({r["metric"]["instance"] for r in q(config.QUERIES["host_up"].replace("$JOB", job)) if r["metric"].get("instance")})]
    return {"hosts": hosts, "jobs": sorted({m.get("job", "") for m in uname.values()} - {"", job}),
            "guests": {r["metric"].get("name", "").lower(): r["metric"].get("instance") for r in q("pve_guest_up")},
            "wan": has("wan_rtt"), "plex": has("plex_up"), "synology": has("synology_up")}


def _ip(host: str) -> str | None:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        return socket.gethostbyname(host)
    except OSError:
        return None


def draft_nodes(prom: dict | None, devices: list[dict], ha_url: str = "", zones: bool = False, resolve=_ip) -> tuple[list[dict], list[list]]:
    """(nodes without a position, links). A machine both Prometheus and the scan know becomes one box."""
    prom = prom or {"hosts": [], "guests": {}, "wan": False, "plex": False, "synology": False}
    taken: set = set()
    nodes, links, by_ip, by_instance = [], [], {}, {}

    def add(label: str, kind: str, sub: str = "", **more) -> dict:
        n = {"id": slug(label, taken), "label": label, "sub": sub, "kind": kind, **{k: v for k, v in more.items() if v}}
        nodes.append(n)
        if n.get("ip"):
            by_ip[n["ip"]] = n
        return n

    if prom["wan"] or zones or devices or prom["hosts"]:
        add("Internet", "cloud", source="wan" if prom["wan"] else None)
    if zones:
        add("Cloudflare", "cloud")
        links.append(["internet", "cloudflare", "wan"])
    for h in prom["hosts"]:
        by_instance[h["instance"]] = add(h["name"], "host", h["sub"], ip=resolve(h["instance"].rsplit(":", 1)[0]), source="prom_host",
                                         instance=h["instance"])
    single = {app: sum(any(s["app"] == app for s in d["web"]) for d in devices) == 1 for app in ("Plex", "Synology DSM")}
    for d in devices:
        seen = {s["app"]: s["url"] for s in sorted(d["web"], key=lambda s: s["url"].startswith("https")) if s["app"] and s.get("ok", True)}
        consoles = [{"label": app, "url": url} for app, url in seen.items()]       # one per app, https if it has both
        if d["ip"] in by_ip:
            by_ip[d["ip"]].update({"links": consoles} if consoles else {})
            continue
        if not d["kind"]:
            continue                                          # a phone, a TV, a printer: listed, not drawn
        apps = {c["label"] for c in consoles}
        src = ("homeassistant" if "Home Assistant" in apps else "plex" if "Plex" in apps and prom["plex"] and single["Plex"]
               else "synology" if "Synology DSM" in apps and prom["synology"] and single["Synology DSM"] else None)
        port = next((s["port"] for s in d["web"] if s["app"]), d["ports"][0] if d["ports"] else None)
        n = add(d["label"], d["kind"], d["sub"], ip=d["ip"], source=src, probe=[d["ip"], port] if port else None, links=consoles)
        inst = prom["guests"].get(d["name"].lower()) if d["name"] else None
        if inst in by_instance:
            links.append([by_instance[inst]["id"], n["id"], "guest"])
        if d["kind"] == "firewall" and not any(k[2] == "wan" and k[1] != "cloudflare" for k in links):
            links.append(["internet", n["id"], "wan"])
    have = {n.get("source") for n in nodes}
    u = urllib.parse.urlparse(ha_url)
    if u.hostname and "homeassistant" not in have:
        add("Home Assistant", "service", source="homeassistant", probe=[u.hostname, u.port or (443 if u.scheme == "https" else 80)],
            links=[{"label": "Open", "url": ha_url}])
    if prom["plex"] and not any(s["app"] == "Plex" for d in devices for s in d["web"]):
        add("Plex", "service", source="plex")
    if prom["synology"] and not any(s["app"] == "Synology DSM" for d in devices for s in d["web"]):
        add("NAS", "nas", "Synology", source="synology")
    return nodes, links


def place(nodes: list[dict]) -> tuple[list[dict], list[dict]]:
    """(placed, left over): centred rows on the 1400 x 760 canvas, one kind of box after another."""
    rows = []
    for tier in TIERS:
        row, width = [], 0
        for n in (n for n in nodes if n["kind"] in tier):
            w = SIZE.get(n["kind"], (150, 66))[0] + 20
            if width + w > 1380:
                rows.append(row)
                row, width = [], 0
            row.append(n)
            width += w
        rows += [row] if row else []
    height = lambda r: max(SIZE.get(n["kind"], (150, 66))[1] for n in r)  # noqa: E731
    over = []
    while rows and sum(map(height, rows)) + 14 * (len(rows) - 1) > 740:
        over = rows.pop() + over
    gap = min(50, (740 - sum(map(height, rows))) // max(1, len(rows) - 1))
    out, y = [], 10
    for r in rows:
        widths = [SIZE.get(n["kind"], (150, 66))[0] for n in r]
        x = 700 - (sum(widths) + 20 * (len(r) - 1)) // 2
        for n, w in zip(r, widths):
            head = {k: n[k] for k in ("id", "label", "sub", "kind")}
            out.append({**head, "x": x + w // 2, "y": y + height(r) // 2, **{k: v for k, v in n.items() if k not in head}})
            x += w + 20
        y += height(r) + gap
    return out, over


# ------------------------------------------------------------------------------------------ putting it together
def collect(env: dict, nets: list[str] | None) -> dict:
    """Ask every configured source. One that fails is reported and skipped, never fatal."""
    got: dict = {"cloudflare": None, "ha": None, "prom": None, "devices": [], "tried": 0}

    def ask(key: str, name: str, fn) -> None:
        got["tried"] += 1
        try:
            got[key] = fn()
        except (Exception, SystemExit) as e:  # noqa: BLE001 - common.py stops with SystemExit
            print(f"  {name}: {e.__class__.__name__ if not str(e) else e}", file=sys.stderr)

    if env.get("CF_API_TOKEN") and env.get("CF_ACCOUNT_ID"):
        ask("cloudflare", "Cloudflare", read_cloudflare)
    if env.get("HA_URL") and env.get("HA_TOKEN"):
        ask("ha", "Home Assistant", lambda: read_home_assistant(env["HA_URL"].rstrip("/"), env["HA_TOKEN"]))
    if env.get("PROM_URL"):
        ask("prom", "Prometheus", lambda: read_prometheus(env["PROM_URL"], env.get("PROM_HOST_JOB", "node")))
    if nets is not None:
        ranges = lanscan.networks(nets)                       # a wrong network stops everything, before any packet
        ask("devices", "LAN scan", lambda: lanscan.scan(ranges, lambda s: print("  LAN scan:", s)))
    return got


def new_in(d: dict, house: dict, nodes: list[dict], hosts: list[dict], devices: list[dict]) -> dict:
    """What a loaded layout.json lacks. Lab boxes are compared by address or Prometheus instance, rooms by area."""
    areas = {a for r in d["house"]["rooms"] for a in r.get("areas", [])} | {r["id"] for r in d["house"]["rooms"]}
    text = json.dumps(d["lab"]["nodes"])
    ips = set(re.findall(r"\d+(?:\.\d+){3}", text))
    inst, names = {n.get("instance") for n in d["lab"]["nodes"]}, {n["label"].lower() for n in d["lab"]["nodes"]}
    src = {n.get("source") for n in d["lab"]["nodes"]} | {"synology" for n in d["lab"]["nodes"] if n["kind"] == "nas"}
    on_map = lambda n: (n["ip"] in ips or n.get("instance") in inst - {None}) if n.get("ip") else (  # noqa: E731
        n["label"].lower() in names or n.get("source") in src - {None})
    known = {h["host"] for h in d["surface"]["hosts"]}
    return {"house.rooms": [r for r in house["rooms"] if r["areas"][0] not in areas],
            "lab.nodes": [n for n in nodes if n["id"] not in ("internet", "cloudflare") and not on_map(n)],
            "surface.hosts": [h for h in hosts if h["host"] not in known],
            "devices": [x for x in devices if not x["kind"] and x["ip"] not in ips]}


def list_devices(devices: list[dict], title: str) -> None:
    if devices:
        print(f"\n{title}")
        for x in devices:
            print(f"  {x['ip']:16}{x['name'][:24]:26}{x['hint'] or '?'}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--missing", action="store_true", help="compare with layout.json, change nothing")
    ap.add_argument("--scan", nargs="*", metavar="NETWORK", help="scan your LAN (default: the /24 this computer is on)")
    a = ap.parse_args()
    path = os.path.join(ROOT, "layout.json")
    if os.path.exists(path) and not a.missing:
        sys.exit("layout.json already exists; use --missing to see what it lacks")
    old = config.load(path) if a.missing else None
    env = env_files()
    got = collect(env, a.scan)
    if not got["tried"]:
        sys.exit("nothing to read: set CF_API_TOKEN + CF_ACCOUNT_ID, HA_URL + HA_TOKEN or PROM_URL in deploy/site.env, or add --scan")
    zones, hosts = got["cloudflare"] or ([], [])
    house = draft_house(got["ha"]) if got["ha"] else {"levels": [], "rooms": []}
    nodes, links = draft_nodes(got["prom"], got["devices"] or [], env.get("HA_URL", "") if got["ha"] else "", bool(zones))
    if got["prom"] and not got["prom"]["hosts"] and got["prom"]["jobs"]:
        print(f"Prometheus has node_exporter machines under the job name {' / '.join(got['prom']['jobs'])}: set PROM_HOST_JOB to it")
    if a.missing:
        new = new_in(old, house, nodes, hosts, got["devices"] or [])
        for section in ("house.rooms", "lab.nodes", "surface.hosts"):
            if new[section]:
                print(f"\n{section}" + ("" if section == "surface.hosts" else "   (give it a place: " + ("shape" if "rooms" in section else "x and y") + ")"))
                print("\n".join("  " + json.dumps({k: v for k, v in x.items() if k != "shape"}, ensure_ascii=False) for x in new[section]))
        list_devices(new["devices"], "on the network, not on the map, not recognised")
        if not any(new.values()):
            print("nothing missing")
        return
    if not (zones or hosts or house["rooms"] or nodes):
        sys.exit("found nothing to draft, so layout.json was not written")
    placed, over = place(nodes)
    ids = {n["id"] for n in placed}
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"house": house, "lab": {"nodes": placed, "links": [x for x in links if {x[0], x[1]} <= ids]},
                   "surface": {"zones": zones, "hosts": hosts}}, f, indent=1, ensure_ascii=False)
        f.write("\n")
    list_devices([x for x in got["devices"] or [] if not x["kind"]], "seen on the LAN, not recognised, so not on the map")
    list_devices([{"ip": n.get("ip", ""), "name": n["label"], "hint": n["sub"]} for n in over], "no space left on the map for")
    print(f"\nwrote layout.json: {len(house['rooms'])} room(s), {len(placed)} lab box(es), {len(hosts)} public name(s)")
    print("Next: move rooms and boxes (shape, x, y), add lab.links, fill in each public name's \"target\", and set \"public_ok\": true\n"
          "on names meant to be open. The weekly vulnerability scan, if you turn it on, covers every LAN address in a box's\n"
          "\"links\", so delete the ones it should leave alone. Then: python config.py")


if __name__ == "__main__":
    main()
