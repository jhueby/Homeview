"""Who is new on the network: a light LAN scan on a schedule, remembered between runs (layout.json lab.watch).

Each pass looks for addresses that answer (lanscan.find); only devices not seen before, or not for a week, are asked what they
are. A device is its hardware address. Where that can't be seen (another subnet, or a container on Docker's own network) it is
its IP address, unless the firewall collector supplies the hardware address (firewall.json "arp"). The first learn_hours after a network is added everything found counts as known. After that an unseen device is
"new": listed on the Lab tab for new_days, and pushed once if alert is on. It stops being new when you add it to the map, name
it in lab.watch.names, or run `homeview-ctl accept`.

State: devices.json in the history folder (0600: it holds hardware addresses)."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import time
from pathlib import Path

import lanscan

DEFAULTS: dict = {
    "networks": [],        # ["10.0.0.0/24"]; empty = off
    "minutes": 30,         # between passes
    "learn_hours": 24,     # after a network is added: everything found is known
    "new_days": 7,         # how long a new device stays listed; 0 = until accepted
    "alert": False,        # push new devices through ALERT_URL
    "names": {},           # {"aa:bb:cc:dd:ee:ff" or "10.0.0.7": "Kitchen TV"}
}
HIST = Path(os.environ.get("HIST_DIR", "/var/lib/homeview-history"))
FILE, RUN_NOW, ACCEPT = HIST / "devices.json", HIST / "lan-run-now", HIST / "lan-accept"
FIREWALL = Path(os.environ.get("FW_FILE", "/var/lib/homeview/firewall.json"))
RECHECK, FORGET = 7 * 86400, 90 * 86400
VIEW: dict = {}            # what the page gets; empty while lab.watch is off


def settings(lab: dict) -> dict:
    return {**DEFAULTS, **(lab.get("watch") or {})}


def check(lab: dict) -> list[str]:
    """Mistakes in lab.watch."""
    cfg, err = settings(lab), []
    if unknown := set(cfg) - set(DEFAULTS):
        err.append(f"lab.watch: unknown {', '.join(sorted(unknown))}")
    try:
        lanscan.parse_networks(cfg["networks"])
    except ValueError as e:
        err.append(f"lab.watch.networks: {e}")
    if not isinstance(cfg["minutes"], (int, float)) or cfg["minutes"] < 5:
        err.append("lab.watch.minutes: must be 5 or more")
    return err


def map_ips(nodes: list[dict]) -> set[str]:
    """Every address the map already mentions: ip, instance, probe, console links."""
    return set(re.findall(r"\d+(?:\.\d+){3}", json.dumps(nodes)))


def load() -> dict:
    try:
        s = json.loads(FILE.read_text(encoding="utf-8"))
        return {"nets": s["nets"], "devices": s["devices"], "last": s.get("last")}
    except (OSError, ValueError, KeyError, TypeError):
        return {"nets": {}, "devices": {}, "last": None}


def save(state: dict) -> None:
    tmp = FILE.with_suffix(".tmp")
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
        json.dump(state, f, indent=1)
    os.replace(tmp, FILE)


def fold(state: dict, found: dict[str, str | None], nets: list[str], cfg: dict, now: float) -> list[str]:
    """Merge one pass into the state. Returns the addresses worth asking what they are."""
    devs = state["devices"]
    state["nets"] = {n: state["nets"].get(n, now) for n in nets}          # each network has its own learning time
    learn = {ipaddress.ip_network(n): now < t + cfg["learn_hours"] * 3600 for n, t in state["nets"].items()}
    by_ip = {d["ip"]: k for k, d in sorted(devs.items(), key=lambda kv: kv[1]["last"])}
    ask = []
    for ip, mac in found.items():
        key = mac or by_ip.get(ip) or f"ip:{ip}"
        if mac and key not in devs and f"ip:{ip}" in devs:            # same device, now with its hardware address
            devs[key] = {**devs.pop(f"ip:{ip}"), "mac": mac}
        if key not in devs:
            known = any(on and ipaddress.ip_address(ip) in n for n, on in learn.items())
            devs[key] = {"ip": ip, "mac": mac, "name": "", "hint": "", "first": now, "last": now, "asked": 0, "ok": known, "told": known}
        d = devs[key]
        d.update(ip=ip, last=now)
        if now - d["asked"] > RECHECK:
            ask.append(ip)
    for k in [k for k, d in devs.items() if now - d["last"] > FORGET]:
        del devs[k]
    state["last"] = now
    return ask


def describe(state: dict, answers: list[dict], now: float) -> None:
    by_ip = {d["ip"]: d for d in state["devices"].values() if d["last"] == state["last"]}
    for a in answers:
        if d := by_ip.get(a["ip"]):
            d.update(name=a["name"] or d["name"], hint=a["hint"] or d["hint"], asked=now)


def accept(state: dict, wanted: list[str]) -> int:
    n = 0
    for k, d in state["devices"].items():
        if not d["ok"] and ("all" in wanted or {k, d["ip"], d["mac"]} & set(wanted)):
            d["ok"] = d["told"] = True
            n += 1
    return n


def _label(k: str, d: dict, names: dict) -> str:
    return names.get(k) or names.get(d["ip"]) or d["name"]


def unknown(state: dict, cfg: dict, mapped: set[str]) -> list[tuple[str, dict]]:
    """Devices nobody has vouched for. The map vouches for an address only until other hardware turns up on it."""
    names = {a.lower(): n for a, n in cfg["names"].items()}
    first: dict = {}
    for d in state["devices"].values():
        first[d["ip"]] = min(first.get(d["ip"], d["first"]), d["first"])
    return [(k, d) for k, d in state["devices"].items()
            if not d["ok"] and not names.get(k) and not (d["first"] == first[d["ip"]] and (d["ip"] in mapped or names.get(d["ip"])))]


def view(state: dict, cfg: dict, mapped: set[str], now: float) -> dict:
    names = {a.lower(): n for a, n in cfg["names"].items()}
    new = {k for k, d in unknown(state, cfg, mapped) if not cfg["new_days"] or now - d["first"] < cfg["new_days"] * 86400}
    rows = [{"ip": d["ip"], "mac": d["mac"], "name": _label(k, d, names), "hint": d["hint"], "first": d["first"], "last": d["last"],
             "online": d["last"] == state["last"], "new": k in new}
            for k, d in state["devices"].items() if d["ip"] not in mapped or k in new]
    rows.sort(key=lambda r: (not r["new"], not r["online"], ipaddress.ip_address(r["ip"])))
    learning = [t + cfg["learn_hours"] * 3600 for t in state["nets"].values() if now < t + cfg["learn_hours"] * 3600]
    return {"last": state["last"], "minutes": cfg["minutes"], "online": sum(d["last"] == state["last"] for d in state["devices"].values()),
            "total": len(state["devices"]), "learning_until": max(learning) if learning else None, "alert": bool(cfg["alert"]), "devices": rows}


def message(new: list[tuple[str, dict]]) -> tuple[str, str]:
    """One push however many arrived. The end of the address only: alerts.py masks whole ones."""
    def line(d: dict) -> str:
        what = " (" + d["hint"] + ")" if d["hint"] and d["hint"] != d["name"] else ""
        return f"{d['name'] or 'Unnamed device'}{what}, address ending .{d['ip'].rsplit('.', 1)[1]}"
    d = new[0][1]
    title = f"New on your network: {d['name'] or 'unnamed device'}" if len(new) == 1 else f"{len(new)} new devices on your network"
    more = f"\nand {len(new) - 6} more" if len(new) > 6 else ""
    return title, "\n".join(line(d) for _, d in new[:6]) + more


def tell(state: dict, cfg: dict, mapped: set[str], notify) -> None:
    """Push what hasn't been pushed. With alerts off it only marks them, so turning alerts on later doesn't replay old news."""
    new = [(k, d) for k, d in unknown(state, cfg, mapped) if not d["told"]]
    if new and (not cfg["alert"] or notify(*message(new), "hv-lan")):
        for _, d in new:
            d["told"] = True


def add_routed(found: dict[str, str | None], nets: list, now: float) -> None:
    """On networks Homeview isn't part of, take what the firewall has: hardware addresses, and devices with every port closed."""
    try:
        fw = json.loads(FIREWALL.read_text(encoding="utf-8"))
        arp = fw["arp"] if now - fw["collected_at"] < 3600 else {}
    except (OSError, ValueError, KeyError, TypeError):
        return
    for n in nets:
        if not any(mac and ipaddress.ip_address(ip) in n for ip, mac in found.items()):
            found.update({ip: mac for ip, mac in arp.items() if ipaddress.ip_address(ip) in n})


def once(cfg: dict, mapped: set[str], notify, state: dict) -> None:
    nets = lanscan.parse_networks(cfg["networks"])
    found = lanscan.find(nets, workers=32)
    now = time.time()
    add_routed(found, nets, now)
    ask = fold(state, found, [str(n) for n in nets], cfg, now)
    describe(state, lanscan.inspect(ask, found, workers=32), now)
    tell(state, cfg, mapped, notify)


def _taken(path: Path) -> str | None:
    """The content of a request file dropped by homeview-ctl, removing it; None if there is none."""
    try:
        text = path.read_text(encoding="utf-8")
        path.unlink()
        return text
    except OSError:
        return None


def loop(lab: dict, notify) -> None:
    """Runs in its own thread. Off unless lab.watch.networks is set."""
    cfg = settings(lab)
    if not cfg["networks"]:
        return
    mapped, state, error, due = map_ips(lab["nodes"]), load(), None, 0.0
    due = (state["last"] or 0) + cfg["minutes"] * 60                      # a restart doesn't trigger an extra pass
    VIEW.update(view(state, cfg, mapped, time.time()), error=None)
    while True:
        wanted = _taken(ACCEPT)
        run = _taken(RUN_NOW) is not None or time.time() >= due
        try:
            if wanted:
                accept(state, wanted.lower().split())
            if run:
                due = time.time() + cfg["minutes"] * 60
                once(cfg, mapped, notify, state)
            if wanted or run:
                save(state)
                error = None
        except Exception as e:  # noqa: BLE001 - shown on the page, tried again next time
            error = f"{e.__class__.__name__}: {e}"[:160]
        VIEW.update(view(state, cfg, mapped, time.time()), error=error)
        time.sleep(10)
