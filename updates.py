"""Updates waiting, ranked by what they mean for exposure. Read-only, from data already flowing:

  hosts   apt_upgrades_pending / node_reboot_required / node_os_info from node_exporter (via Prometheus), split into
          security, Proxmox, cloudflared and other updates; plus Proxmox VE releases past end of life
  apps    the newest upstream release of apps published on a public name (GitHub releases, 6-hour cache)
  ha      Home Assistant update.* entities that are on
  media   apps whose lab node has a "prom.updates" query in layout.json

A host matters more when it runs a Cloudflare tunnel connector (the program that faces the internet) or is the
origin of a public name: its updates are graded up to medium there, low elsewhere.
"""
from __future__ import annotations

import json
import time
import urllib.parse
import urllib.request

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"
PVE_EOL = {"12": ("Proxmox VE 8", "2026-08-31")}  # Debian base of a Proxmox host -> (release, end of life)
CACHE: dict = {"rel": {}, "rel_at": {}}


def _vt(v: str) -> tuple:
    return tuple(int(x) for x in "".join(c if c.isdigit() or c == "." else " " for c in v).split()[0].split(".") if x) if v else ()


def latest_release(app: str, upstream: dict) -> str | None:
    """upstream: app (as fingerprinted) -> GitHub repo whose latest release is current (surface.settings.upstream)."""
    repo = upstream.get(app)
    if not repo:
        return None
    if time.time() - CACHE["rel_at"].get(repo, 0) > 6 * 3600:
        CACHE["rel_at"][repo] = time.time()
        try:
            req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest",
                                         headers={"User-Agent": UA, "Accept": "application/vnd.github+json"})
            with urllib.request.urlopen(req, timeout=15) as r:
                CACHE["rel"][repo] = json.loads(r.read().decode())["tag_name"].lstrip("v")
        except (OSError, ValueError, KeyError):
            pass  # keep the last good answer
    return CACHE["rel"].get(repo)


def apply_upstream(hosts: list[dict], upstream: dict) -> None:
    """Give published apps that don't report their own update status one from upstream releases."""
    for h in hosts:
        s = h.get("service") or {}
        if s.get("version") and not s.get("update") and (latest := latest_release(s.get("app"), upstream)):
            s["update"] = {"available": _vt(latest) > _vt(s["version"]), "latest": latest, "source": "GitHub releases"}


def host_updates(prom_query) -> list[dict]:
    """One row per node_exporter host that reports apt counts."""
    rows: dict = {}

    def row(m):
        ip = m.get("instance", "").split(":")[0]
        return rows.setdefault(ip, {"ip": ip, "node": m.get("node") or ip, "security": 0, "proxmox": 0, "other": 0,
                                    "cloudflared": False, "reboot": False, "os": None, "eol": None, "cache_age_h": None})

    for r in prom_query("sum by (instance, node, origin) (apt_upgrades_pending)"):
        n, origin = int(float(r["value"][1])), r["metric"].get("origin", "")
        x = row(r["metric"])
        if "-security" in origin:
            x["security"] += n
        elif origin.startswith("Proxmox"):
            x["proxmox"] += n
        elif origin.startswith("cloudflared"):
            x["cloudflared"] = n > 0
        else:
            x["other"] += n
    for r in prom_query("node_reboot_required"):
        row(r["metric"])["reboot"] = r["value"][1] == "1"
    for r in prom_query("time() - apt_package_cache_timestamp_seconds"):
        row(r["metric"])["cache_age_h"] = round(float(r["value"][1]) / 3600, 1)
    pve = {r["metric"].get("instance", "").split(":")[0] for r in prom_query('node_uname_info{release=~".*-pve"}')}
    for r in prom_query("node_os_info"):
        ip = r["metric"].get("instance", "").split(":")[0]
        if ip not in rows:
            continue
        x, ver = rows[ip], r["metric"].get("version_id", "")
        x["os"] = r["metric"].get("pretty_name")
        if ip in pve and ver in PVE_EOL:
            name, eol = PVE_EOL[ver]
            if time.strftime("%Y-%m-%d") > eol:
                x["eol"] = {"release": name, "date": eol}
    return sorted(rows.values(), key=lambda x: x["node"])


def ha_updates(states: dict) -> list[dict]:
    out = []
    for eid, st in states.items():
        a = st.get("attributes") or {}
        if st.get("state") != "on" or (a.get("skipped_version") and a.get("skipped_version") == a.get("latest_version")):
            continue
        name = a.get("title") or a.get("friendly_name", eid).removesuffix(" update").removesuffix(" Update")
        out.append({"entity": eid, "name": name, "installed": a.get("installed_version"), "latest": a.get("latest_version"),
                    "core": eid in ("update.home_assistant_core_update", "update.home_assistant_operating_system_update")})
    return sorted(out, key=lambda x: (not x["core"], x["name"].lower()))


def app_updates(prom_query, queries: list[tuple]) -> list[str]:
    """queries: [(PromQL, label)] from the lab nodes' "prom.updates"; a value of 1 = that app has an update waiting."""
    return sorted(r["metric"].get(label, "?") for q, label in queries for r in prom_query(q) if float(r["value"][1]) == 1)


def collect(prom_query, ha_states: dict, hosts: list[dict], cfg: dict, app_queries: list[tuple] = ()) -> dict:
    """cfg: layout.json "surface" ("connectors": tunnel connector IPs; per-host "connector" for localhost origins)."""
    errors, hs, media = [], [], []
    try:
        hs = host_updates(prom_query)
    except Exception as e:  # noqa: BLE001
        errors.append(f"host updates: {e}"[:140])
    try:
        media = app_updates(prom_query, app_queries)
    except Exception as e:  # noqa: BLE001
        errors.append(f"app updates: {e}"[:140])
    served: dict = {}
    via = {c["host"]: c.get("connector") for c in cfg.get("hosts", [])}
    connectors = cfg.get("connectors", [])
    for h in hosts:
        ip = urllib.parse.urlparse(h.get("origin") or "").hostname
        if ip in ("localhost", "127.0.0.1"):
            ip = via.get(h["host"])
        if ip:
            served.setdefault(ip, []).append(h["host"])
    for x in hs:
        x["connector"] = x["ip"] in connectors
        x["serves"] = served.get(x["ip"], [])
    return {"hosts": hs, "ha": ha_updates(ha_states), "media": media, "errors": errors,
            "apps": [{"host": h["host"], "app": h["service"].get("app"), "version": h["service"].get("version"), **h["service"]["update"]}
                     for h in hosts if (h.get("service") or {}).get("update", {}).get("available")]}


def findings(up: dict) -> list[dict]:
    out = []
    for x in up["hosts"]:
        exposed = x["connector"] or x["serves"]
        role = " and ".join(filter(None, ["runs a Cloudflare tunnel connector" if x["connector"] else None,
                                         f"serves {', '.join(x['serves'])}" if x["serves"] else None]))
        if x["eol"]:
            out.append({"sev": "medium" if exposed else "low", "title": f"{x['node']} runs {x['eol']['release']}, past end of life",
                        "detail": f"Support ended {x['eol']['date']}: its kernel, QEMU and cluster stack no longer get fixes"
                                  + (f". It {role}" if role else "") + ". Upgrade it to the current Proxmox VE release.", "host": None})
        if x["security"]:
            out.append({"sev": "medium" if exposed else "low", "title": f"{x['node']} has {x['security']} security update{'s' if x['security'] != 1 else ''} waiting",
                        "detail": (f"It {role}. " if role else "") + f"Plus {x['proxmox']} Proxmox and {x['other']} other updates. "
                                  "Run apt full-upgrade (then reboot if a new kernel lands).", "host": None})
        if x["reboot"]:
            out.append({"sev": "low", "title": f"{x['node']} needs a reboot to finish updating",
                        "detail": "Updated packages (often the kernel) don't take effect until it restarts.", "host": None})
        if x["cache_age_h"] and x["cache_age_h"] > 72:
            out.append({"sev": "info", "title": f"{x['node']}'s update list is {x['cache_age_h'] / 24:.0f} days old",
                        "detail": "apt hasn't refreshed its package lists lately, so these counts may be missing newer updates.", "host": None})
    cfd = [x["node"] for x in up["hosts"] if x["cloudflared"] and x["connector"]]
    if cfd:
        out.append({"sev": "medium", "title": f"cloudflared update waiting on {len(cfd)} tunnel connector{'s' if len(cfd) != 1 else ''}",
                    "detail": f"On {', '.join(cfd)}. cloudflared is the program that carries your public names in from the internet. "
                              "Update every connector together, including any running in Docker, which don't report their version here.", "host": None})
    core = [u for u in up["ha"] if u["core"]]
    if core:
        out.append({"sev": "low", "title": "Home Assistant has " + " and ".join(f"{u['name']} {u['latest']}" for u in core) + " waiting",
                    "detail": "Core and OS updates carry security fixes. Install them from Settings → Updates.", "host": None})
    return out
