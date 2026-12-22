"""Attack map: outside traffic hitting the edge firewall, placed on a world map.

Reads the firewall's traffic log from Loki, keeps the last hour of inbound connections in memory, and looks each
source address up in DB-IP's City Lite database (geoip.py). Read-only: it only queries Loki. Served as
/api/attackmap for the Attack map tab. Off until LOKI_URL is set.

The log lines must carry key=value fields (docs/CONFIGURATION.md, "Attack map"):
    src=198.51.100.4 dport=445 proto=tcp action=drop rule="Block lists" from=WAN subtype=drop app=... dst=...
src is required. action other than "allow" counts as blocked. With ATTACKMAP_ZONE set, only lines whose from=
matches are used. subtype=start lines are skipped, so a session that logs both start and end counts once.
"""
from __future__ import annotations

import collections
import ipaddress
import json
import os
import re
import threading
import time
import urllib.parse
import urllib.request

import geoip

LOKI_URL = os.environ.get("LOKI_URL", "").rstrip("/")
ENABLED = bool(LOKI_URL)
QUERY = os.environ.get("ATTACKMAP_QUERY", '{job="firewall"}')       # LogQL that selects the inbound traffic lines
ZONE = os.environ.get("ATTACKMAP_ZONE", "")                         # e.g. WAN: only lines with from=WAN
GEO_DB = os.environ.get("GEO_DB", "/var/lib/homeview-geo/dbip-city-lite.mmdb")
WINDOW_S = 3600
POLL_S = 8
OVERLAP_S = 30          # each pass re-reads this much, so late log lines are not missed (duplicates are dropped)
PAGE = 2000
MAX_EVENTS = 12000
KV = re.compile(r'(\w+)=("[^"]*"|\S*)')

LOCK = threading.Lock()
EVENTS: collections.deque = collections.deque(maxlen=MAX_EVENTS)
EPOCH = int(time.time() * 1000)     # changes when the service restarts, so pages know the event ids started over
STATUS: dict = {"error": None, "geo_error": None, "geo_built": 0, "home": None, "unlocated": 0, "updated": 0,
                "seq": 0, "next_start": 0.0}
_GEO: dict = {"db": None, "mtime": 0.0, "checked": 0.0}
_SEEN: dict = {}                    # (timestamp, line hash) -> timestamp, for the overlap
_HOME_VOTES: collections.Counter = collections.Counter()


def _geo():
    """The location database, reloaded when the monthly refresh replaces the file."""
    now = time.time()
    if now - _GEO["checked"] < 300 and (_GEO["db"] or STATUS["geo_error"]):
        return _GEO["db"]
    _GEO["checked"] = now
    try:
        mtime = os.stat(GEO_DB).st_mtime
        if _GEO["db"] is None or mtime != _GEO["mtime"]:
            _GEO["db"], _GEO["mtime"] = geoip.GeoDB(GEO_DB), mtime
            STATUS["geo_built"] = _GEO["db"].built
        STATUS["geo_error"] = None
    except (OSError, ValueError, KeyError) as e:
        _GEO["db"] = None
        STATUS["geo_error"] = f"location database: {e}"[:160]
    return _GEO["db"]


def parse(line: str) -> dict | None:
    """One firewall traffic line -> the fields the map uses, or None if it is not an inbound connection."""
    kv = {k: v.strip('"') for k, v in KV.findall(line)}
    if (ZONE and kv.get("from") != ZONE) or kv.get("subtype") == "start":   # a start line would count a session twice
        return None
    src = kv.get("src", "")
    try:
        addr = ipaddress.IPv4Address(src)
    except ValueError:
        return None
    if not addr.is_global:
        return None
    try:
        dport = int(kv.get("dport") or 0)
    except ValueError:
        dport = 0
    return {"src": src, "dst": kv.get("dst", ""), "dport": dport, "proto": kv.get("proto", ""),
            "app": kv.get("app", ""), "rule": kv.get("rule", ""), "blocked": kv.get("action") != "allow"}


def _fetch(start_ns: int, end_ns: int) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    for _ in range(6):                                   # at most 6 pages per pass; the rest comes next pass
        q = urllib.parse.urlencode({"query": QUERY, "start": start_ns, "end": end_ns, "limit": PAGE,
                                    "direction": "forward"})
        with urllib.request.urlopen(f"{LOKI_URL}/loki/api/v1/query_range?{q}", timeout=20) as r:
            streams = json.loads(r.read().decode())["data"]["result"]
        rows = sorted((int(ts), line) for s in streams for ts, line in s["values"])
        out.extend(rows)
        if len(rows) < PAGE:
            break
        start_ns = rows[-1][0]                           # same timestamp again: the firewall stamps whole seconds
    return out


def add(e: dict) -> None:
    """Append one located event (also used by tools/demo.py)."""
    with LOCK:
        STATUS["seq"] += 1
        e["id"] = STATUS["seq"]
        EVENTS.append(e)


def trim(now: float) -> None:
    """Forget events older than the window."""
    cutoff_ms = int((now - WINDOW_S) * 1000)
    with LOCK:
        while EVENTS and EVENTS[0]["t"] < cutoff_ms:
            EVENTS.popleft()


def ingest(rows: list[tuple[int, str]], db=None) -> int:
    """Turn log lines into located events, skipping lines already seen. Returns how many were added."""
    db = db or _geo()
    added = 0
    for ts, line in rows:
        key = (ts, hash(line))
        if key in _SEEN:
            continue
        _SEEN[key] = ts
        e = parse(line)
        if not e:
            continue
        if e["dst"]:
            _HOME_VOTES[e["dst"]] += 1
        where = geoip.place(db.lookup(e["src"])) if db else None
        if not where:
            STATUS["unlocated"] += 1
            continue
        del e["dst"]
        e.update(where, t=ts // 1_000_000)
        add(e)
        added += 1
    if db and _HOME_VOTES:                                # home = where the firewall's own outside address resolves to
        try:
            dst = ipaddress.IPv4Address(_HOME_VOTES.most_common(1)[0][0])
            where = None if dst.is_private else geoip.place(db.lookup(str(dst)))
            if where:
                STATUS["home"] = {"lat": where["lat"], "lon": where["lon"]}
        except ValueError:
            pass
    return added


def poll_once(now: float | None = None) -> None:
    now = now or time.time()
    start = max(now - WINDOW_S, (STATUS["next_start"] or 0) - OVERLAP_S)
    try:
        ingest(_fetch(int(start * 1e9), int((now + 60) * 1e9)))      # +60 s: tolerate a firewall clock that runs ahead
        STATUS["next_start"] = now
        STATUS["error"] = None
    except Exception as e:  # noqa: BLE001 - keep what we have and try again next pass
        STATUS["error"] = f"log store: {e}"[:160]
    trim(now)
    if STATUS["next_start"]:                              # lines older than the next pass can re-read
        old = int((STATUS["next_start"] - OVERLAP_S - 60) * 1e9)
        for key in [k for k, ts in _SEEN.items() if ts < old]:
            del _SEEN[key]
    STATUS["updated"] = int(now * 1000)


def loop() -> None:
    while True:
        poll_once()
        time.sleep(POLL_S)


def summary() -> dict:
    """Totals for the header chip."""
    with LOCK:
        total = len(EVENTS)
        blocked = sum(e["blocked"] for e in EVENTS)
    return {"total": total, "blocked": blocked, "allowed": total - blocked, "ok": not STATUS["error"]}


def snapshot(since: int = 0, limit: int = 300, epoch: int = 0, now: float | None = None) -> dict:
    """What the tab draws: totals, top lists and places for the last hour, plus the events newer than id `since`."""
    now_ms = int((now or time.time()) * 1000)
    if epoch != EPOCH:
        since = 0
    with LOCK:
        events = list(EVENTS)
        seq = STATUS["seq"]
    countries: dict = {}
    ports: collections.Counter = collections.Counter()
    rules: dict = {}
    spots: dict = {}
    minutes = [[0, 0] for _ in range(WINDOW_S // 60)]        # [blocked, allowed], oldest minute first
    blocked = 0
    for e in events:
        b = e["blocked"]
        blocked += b
        c = countries.setdefault(e["cc"] or "??", {"cc": e["cc"], "name": e["country"] or "Unknown", "n": 0, "blocked": 0})
        c["n"] += 1
        c["blocked"] += b
        ports[(e["dport"], e["proto"])] += 1
        r = rules.setdefault(e["rule"] or "(no rule)", {"rule": e["rule"] or "(no rule)", "n": 0, "blocked": 0})
        r["n"] += 1
        r["blocked"] += b
        s = spots.setdefault((e["lat"], e["lon"]), {"lat": e["lat"], "lon": e["lon"], "n": 0, "blocked": 0,
                                                     "city": e["city"], "country": e["country"]})
        s["n"] += 1
        s["blocked"] += b
        age = (now_ms - e["t"]) // 60000
        if 0 <= age < len(minutes):
            minutes[len(minutes) - 1 - age][0 if b else 1] += 1
    top = lambda rows, n: sorted(rows, key=lambda x: -x["n"])[:n]  # noqa: E731
    return {
        "now": now_ms, "epoch": EPOCH, "seq": seq, "updated": STATUS["updated"], "window_min": WINDOW_S // 60,
        "error": STATUS["error"], "geo_error": STATUS["geo_error"], "geo_built": STATUS["geo_built"],
        "home": STATUS["home"], "total": len(events), "blocked": blocked, "allowed": len(events) - blocked,
        "unlocated": STATUS["unlocated"], "country_count": len(countries),
        "countries": top(countries.values(), 8),
        "ports": [{"port": p, "proto": proto, "n": n} for (p, proto), n in ports.most_common(8)],
        "rules": top(rules.values(), 6),
        "spots": top(spots.values(), 400),
        "minutes": minutes,
        "events": [e for e in events if e["id"] > since][-max(1, limit):],
    }
