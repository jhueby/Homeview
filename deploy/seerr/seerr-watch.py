#!/usr/bin/env python3
"""seerr-watch: Seerr accounts, sign-ins and security settings as Prometheus metrics.

Runs on the machine that holds Seerr's data, every 5 minutes (seerr-watch.timer). Reads Seerr's own database read-only plus
settings.json, and writes seerr.prom into node_exporter's textfile directory. Homeview turns these into findings.
Never exported: emails, passwords, tokens, full IPs, session ids. Users are labelled by display name.

It also publishes which /24 networks people have really played Plex from (Tautulli's history, read-only, last 90 days,
no user names), so Homeview can tell known viewers from strangers knocking on 32400.

Sign-ins: Seerr keeps one row per login session (30-day cookie). A session id we haven't seen before = a sign-in;
seen ids are remembered in seerr-state.json (STATE_DIR)."""
import ipaddress
import json
import os
import sqlite3
import time

SEERR_DIR = os.environ.get("SEERR_DIR", "/opt/seerr/config")                   # holds db/ and settings.json
DB = os.path.join(SEERR_DIR, "db", "db.sqlite3")
SETTINGS = os.path.join(SEERR_DIR, "settings.json")
TAUTULLI_DB = os.environ.get("TAUTULLI_DB", "/opt/tautulli/tautulli.db")        # optional
VIEWER_DAYS = 90
OUT_DIR = os.environ.get("OUT_DIR", "/var/lib/prometheus/node-exporter")          # node_exporter's textfile directory
STATE = os.path.join(os.environ.get("STATE_DIR", "/var/lib/seerr-watch"), "seerr-state.json")
TYPES = {1: "plex", 2: "local", 3: "jellyfin", 4: "emby"}
PRIV = 2 | 4 | 8            # ADMIN | MANAGE_SETTINGS | MANAGE_USERS


def esc(s: str) -> str:
    return str(s).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")[:64]


def ts(v) -> float:
    if v is None:
        return 0.0
    if isinstance(v, (int, float)):
        return v / 1000 if v > 1e11 else float(v)
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            return time.mktime(time.strptime(str(v)[:26], fmt)) - time.timezone    # sqlite datetime() is UTC
        except ValueError:
            pass
    return 0.0


def viewer_nets(now: float) -> dict[str, int]:
    """/24 network -> last time someone played something from it. Playing needs a Plex account you share with, so a
    network listed here belongs to a real viewer (a /24 because phones change address inside their carrier's range)."""
    db = sqlite3.connect(f"file:{TAUTULLI_DB}?mode=ro", uri=True, timeout=10)
    nets: dict[str, int] = {}
    for ip, last in db.execute("select ip_address, max(started) from session_history where started > ? group by ip_address",
                               (now - VIEWER_DAYS * 86400,)):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.version == 4 and a.is_global:
            n = str(ipaddress.ip_network(f"{ip}/24", strict=False))
            nets[n] = max(nets.get(n, 0), int(last or 0))
    return nets


def main() -> None:
    os.makedirs(OUT_DIR, exist_ok=True)
    db = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=10)
    users = db.execute("select id, username, plexUsername, jellyfinUsername, userType, permissions, createdAt from user").fetchall()
    name = {u[0]: (u[1] or u[2] or u[3] or f"user {u[0]}") for u in users}
    try:
        state = json.load(open(STATE))
    except (OSError, ValueError):
        state = {"seen": {}, "signins": {}, "last_signin": {}, "seeded": False}
    now = time.time()
    active, last_act, cookie = 0, {}, {}
    for sid, expired, raw, destroyed in db.execute("select id, expiredAt, json, destroyedAt from session"):
        try:
            j = json.loads(raw)
        except ValueError:
            continue
        uid = j.get("userId")
        c = j.get("cookie") or {}
        cookie = cookie or c
        if destroyed is None and ts(expired) > now:
            active += 1
        act = ts(expired) - (c.get("originalMaxAge") or 0) / 1000        # store.touch() keeps expiredAt = last use + maxAge
        if uid is not None:
            last_act[uid] = max(last_act.get(uid, 0), act)
        if sid not in state["seen"]:
            state["seen"][sid] = now
            if state["seeded"] and uid is not None:                          # first run only learns what's there
                k = str(uid)
                state["signins"][k] = state["signins"].get(k, 0) + 1
                state["last_signin"][k] = now
    state["seeded"] = True
    state["seen"] = {k: v for k, v in state["seen"].items() if now - v < 40 * 86400}
    s = json.load(open(SETTINGS))
    main_s, net = s.get("main", {}), s.get("network", {})

    L = []
    def m(metric, help_, rows, typ="gauge"):
        L.append(f"# HELP {metric} {help_}")
        L.append(f"# TYPE {metric} {typ}")
        L.extend(f"{metric}{lbl} {val}" for lbl, val in rows)

    m("seerr_users", "Seerr accounts by login type.",
      [(f'{{type="{t}"}}', sum(1 for u in users if TYPES.get(u[4]) == t)) for t in TYPES.values()])
    m("seerr_user_created_timestamp_seconds", "When each Seerr account was created; privileged = admin/manage rights.",
      [(f'{{user="{esc(name[u[0]])}",privileged="{1 if (u[5] or 0) & PRIV else 0}",type="{TYPES.get(u[4], "?")}"}}', int(ts(u[6])))
       for u in users])
    m("seerr_privileged_users", "Accounts with admin, manage-settings or manage-users rights.",
      [("", sum(1 for u in users if (u[5] or 0) & PRIV))])
    m("seerr_sessions_active", "Signed-in browser sessions that haven't expired.", [("", active)])
    m("seerr_signins_total", "Sign-ins (new login sessions) seen since seerr-watch started.",
      [(f'{{user="{esc(name.get(int(k), "user " + k))}"}}', n) for k, n in state["signins"].items() if k.isdigit()], "counter")
    m("seerr_last_signin_timestamp_seconds", "Last new sign-in per user seen by seerr-watch.",
      [(f'{{user="{esc(name.get(int(k), "user " + k))}"}}', int(v)) for k, v in state["last_signin"].items() if k.isdigit()])
    m("seerr_last_activity_timestamp_seconds", "Last time each user's session was used.",
      [(f'{{user="{esc(name.get(uid, f"user {uid}"))}"}}', int(v)) for uid, v in last_act.items()])
    flags = {"local_login": main_s.get("localLogin"), "media_server_login": main_s.get("mediaServerLogin"),
             "new_plex_login": main_s.get("newPlexLogin"), "csrf_protection": net.get("csrfProtection"),
             "trust_proxy": net.get("trustProxy")}
    m("seerr_setting_enabled", "Security-relevant Seerr settings (1 = on).",
      [(f'{{setting="{k}"}}', 1 if v else 0) for k, v in flags.items()])
    m("seerr_session_cookie_secure", "Session cookie carries the Secure flag (needs trust_proxy behind Cloudflare).",
      [("", 1 if cookie.get("secure") else 0)])
    try:                                        # Tautulli trouble must never cost us the Seerr metrics
        nets = viewer_nets(now)
        m("plex_viewer_net_last_play_timestamp_seconds", "Networks (/24) someone played Plex from in the last 90 days.",
          [(f'{{net="{n}"}}', t) for n, t in sorted(nets.items())])
        m("plex_viewer_nets_updated_timestamp_seconds", "Last time the viewer networks were read from Tautulli.", [("", int(now))])
    except (sqlite3.Error, OSError) as e:
        print(f"viewer networks skipped: {e}")
    m("seerr_watch_last_run_timestamp_seconds", "Last successful seerr-watch run.", [("", int(now))])

    tmp = os.path.join(OUT_DIR, ".seerr.prom.tmp")
    with open(tmp, "w") as f:
        f.write("\n".join(L) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, os.path.join(OUT_DIR, "seerr.prom"))
    with open(STATE + ".tmp", "w") as f:
        json.dump(state, f)
    os.chmod(STATE + ".tmp", 0o600)
    os.replace(STATE + ".tmp", STATE)


if __name__ == "__main__":
    main()
