#!/usr/bin/env python3
"""homeview-logins: count login attempts against internet-facing logins, from syslog the devices push to us.

Any device that can send syslog works: describe its log lines in /etc/homeview/login-sources.json (LOGIN_SOURCES), a
list of {name, fail, ok} where fail and ok are regular expressions with named groups user, ip and region (all
optional). login-sources.example.json covers sshd, Synology DSM and vaultwarden. Built in: a Palo Alto GlobalProtect
portal/gateway in the custom format
  hvgp|$time_generated|$eventid|$stage|$status|$srcuser|$public_ip|$srcregion|$portal|$error|$auth_method
(panos-syslog.txt has the firewall side).

Listens on UDP 5514, accepts only ALLOW_FROM (default: private addresses), keeps daily aggregates for 35 days + the last
30 successful logins, and writes them to /var/lib/homeview-logins/logins.json every minute (atomically). Read by
Homeview (surface.apply_logins). Stdlib only; holds no secrets."""
import ipaddress
import json
import os
import re
import signal
import socket
import time

PORT = int(os.environ.get("PORT", "5514"))
OUT = os.environ.get("OUT", "/var/lib/homeview-logins/logins.json")
ALLOW = [ipaddress.ip_network(n) for n in os.environ.get("ALLOW_FROM", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16").split(",")]
KEEP_DAYS, CAP = 35, 300
GP_NAME = os.environ.get("GLOBALPROTECT_NAME", "GlobalProtect")


def load_patterns(path: str = os.environ.get("LOGIN_SOURCES", "/etc/homeview/login-sources.json")) -> list[tuple]:
    """[(name, ok?, compiled regex)]. A missing file means only the built-in format; a broken one is an error."""
    try:
        with open(path, encoding="utf-8") as f:
            return [(s["name"], k == "ok", re.compile(s[k])) for s in json.load(f) for k in ("fail", "ok") if s.get(k)]
    except FileNotFoundError:
        return []


def load() -> dict:
    try:
        with open(OUT, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {"sources": {}}


def bump(d: dict, k: str, n: int = 1) -> None:
    if k in d or len(d) < CAP:          # cap per-day key counts so a spray of random usernames can't grow the file
        d[k] = d.get(k, 0) + n
    else:
        d["(other)"] = d.get("(other)", 0) + n


def parse(line: str, patterns: list[tuple]) -> dict | None:
    """One syslog line -> {source, ok, user, ip, region, error, stage, method}, or None if it isn't a login attempt."""
    i = line.find("hvgp|")
    if i >= 0:
        f = (line[i:].split("|") + [""] * 12)[:12]
        _, ts, eventid, stage, status, user, ip, region, portal, error, method = f[:11]
        if not eventid.endswith("-auth") or status not in ("success", "failure"):
            return None                         # only real authentication attempts (not prelogin / config / keepalive)
        return {"source": GP_NAME, "ok": status == "success", "user": user, "ip": ip, "region": region, "error": error,
                "stage": eventid, "method": method}
    for name, ok, rx in patterns:
        if m := rx.search(line):
            g = m.groupdict()
            return {"source": name, "ok": ok, "user": g.get("user"), "ip": g.get("ip"), "region": g.get("region"),
                    "error": g.get("error"), "stage": None, "method": None}
    return None


def handle(state: dict, line: str, patterns: list[tuple] = ()) -> None:
    e = parse(line, patterns)
    if not e:
        return
    t = time.time()     # receive time: syslog is near-real-time, and the device's own timestamp is in ITS timezone, not ours
    src = state["sources"].setdefault(e["source"], {"days": {}, "hours": {}, "recent_ok": []})
    day = time.strftime("%Y-%m-%d", time.localtime(t))
    d = src["days"].setdefault(day, {"fail": 0, "ok": 0, "ips": {}, "users": {}, "regions": {}, "errors": {}})
    k = "ok" if e["ok"] else "fail"
    d[k] += 1
    bump(d["ips"], e["ip"] or "?")
    bump(d["users"], (e["user"] or "(blank)")[:64])
    if e["region"]:
        bump(d["regions"], e["region"])
    if not e["ok"]:
        bump(d["errors"], (e["error"] or "?")[:80])
    hour = time.strftime("%Y-%m-%dT%H", time.localtime(t))
    src["hours"].setdefault(hour, {"fail": 0, "ok": 0})[k] += 1
    if e["ok"]:
        src["recent_ok"] = ([{"t": t, "user": (e["user"] or "")[:64], "ip": e["ip"], "region": e["region"],
                              "stage": e["stage"], "method": e["method"]}] + src["recent_ok"])[:30]
    state["last_event"] = max(state.get("last_event") or 0, t)


def prune(state: dict) -> None:
    cut_day = time.strftime("%Y-%m-%d", time.localtime(time.time() - KEEP_DAYS * 86400))
    cut_hour = time.strftime("%Y-%m-%dT%H", time.localtime(time.time() - 72 * 3600))
    for src in state["sources"].values():
        src["days"] = {k: v for k, v in src["days"].items() if k >= cut_day}
        src["hours"] = {k: v for k, v in src["hours"].items() if k >= cut_hour}


def save(state: dict) -> None:
    prune(state)
    state["updated"] = time.time()
    tmp = OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, separators=(",", ":"))
    os.chmod(tmp, 0o644)
    os.replace(tmp, OUT)


def main() -> None:
    patterns = load_patterns()
    state = load()
    state.setdefault("sources", {})
    state["listening"] = f"udp/{PORT}"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    s.settimeout(5)
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    last_save = 0.0
    while not stop:
        try:
            data, addr = s.recvfrom(8192)
            if any(ipaddress.ip_address(addr[0]) in n for n in ALLOW):
                handle(state, data.decode("utf-8", "replace"), patterns)
        except socket.timeout:
            pass
        except Exception as e:  # noqa: BLE001 - never die on one bad packet
            state["last_error"] = str(e)[:200]
        if time.time() - last_save > 60:
            save(state)
            last_save = time.time()
    save(state)


if __name__ == "__main__":
    main()
