"""Phone alerts for the Attack surface tab: each NEW high finding (or one flagged `push`) is pushed once to a
phone or chat. ALERT_URL says where and ALERT_FORMAT how:
    homeassistant   a Home Assistant webhook automation (deploy/homeassistant/lab_notice_push.yaml); the default
    ntfy            an ntfy topic URL (https://ntfy.sh/your-topic or your own server); ALERT_TOKEN if it needs one
    discord, slack  an incoming-webhook URL
    json            any other endpoint: {title, message, priority, tag, group, url}

A finding is identified by its title with the numbers blanked ("# failed logins on ... in # h"), so a count changing
doesn't re-alert. Findings that clear drop out of the remembered set, so they alert again if they come back.
The remembered set lives in /var/lib/homeview-alerts/alerted.json (StateDirectory of homeview.service); on the very
first run it is only seeded, so a deploy doesn't flood the phone with everything that's already known.

Reproducible / auditable:
* the decision is a pure function, plan(findings, prev) -> what to send and what to remember (tests/test_alerts.py);
* every decision that matters is appended to /var/lib/homeview-history/alerts.jsonl: sent / failed / seeded /
  summarised / cleared, with time, key, title and severity (no URLs, no IPs);
* CLI (on the Homeview host, with the env file loaded; `homeview-ctl` wraps these):
    python3 alerts.py --dry-run [state.json]   what would be pushed now (current /api/state, or a saved one), sends nothing
    python3 alerts.py --test                   push one test notification through the real webhook
    python3 alerts.py --log [N]                the last N entries of the alert log"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
import urllib.request

URL = os.environ.get("ALERT_URL")
FORMAT = os.environ.get("ALERT_FORMAT", "homeassistant").lower()
FILE = os.environ.get("ALERT_FILE", "/var/lib/homeview-alerts/alerted.json")
LOG = os.environ.get("ALERT_LOG", "/var/lib/homeview-history/alerts.jsonl")
LINK = os.environ.get("ALERT_LINK", "")         # where tapping the notification goes, e.g. https://home.example.com/
MAX_PUSH = 4
IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
STATUS: dict = {"last_sent": None, "last_error": None, "sent": 0}


def key(f: dict) -> str:
    return re.sub(r"\d+", "#", f["title"])


def alertable(findings: list[dict]) -> dict[str, dict]:
    return {key(f): f for f in findings if f["sev"] == "high" or f.get("push")}  # push = worth a ping (new Seerr account)


def plan(findings: list[dict], prev: set | None) -> dict:
    """Pure decision. prev = keys already alerted (None = first run ever).
    Returns {"send": [(key, finding)...], "summary": [keys folded into one 'N more' push], "keep": keys still
    remembered regardless of send results, "seed": keys remembered without a push (first run), "cleared": keys that
    are no longer present}."""
    highs = alertable(findings)
    if prev is None:
        return {"send": [], "summary": [], "keep": set(highs), "seed": sorted(highs), "cleared": []}
    new = [(k, f) for k, f in highs.items() if k not in prev]
    return {"send": new[:MAX_PUSH], "summary": [k for k, _ in new[MAX_PUSH:]], "keep": prev & set(highs),
            "seed": [], "cleared": sorted(prev - set(highs))}


def _link(tag: str) -> str:
    """Where a tap on the notification lands: the Lab tab for new devices, the Attack surface tab for the rest."""
    return LINK.rstrip("/") + ("/#lab" if tag == "hv-lan" else "/#surface") if LINK else ""


def payload(title: str, message: str, tag: str) -> tuple[bytes, dict]:
    """(body, headers) for ALERT_FORMAT. Addresses are masked whatever the destination: it may be someone else's server."""
    link = _link(tag)
    title, message = IPV4.sub("x.x.x.x", title)[:120], IPV4.sub("x.x.x.x", message)[:700]
    hdr = {"Content-Type": "application/json", "User-Agent": "homeview"}
    if FORMAT == "ntfy":
        hdr = {"Title": title.encode("ascii", "replace").decode(), "Priority": "high", "Tags": "shield", "User-Agent": "homeview"}
        if link:
            hdr["Click"] = link
        if os.environ.get("ALERT_TOKEN"):
            hdr["Authorization"] = f"Bearer {os.environ['ALERT_TOKEN']}"
        return message.encode(), hdr
    if FORMAT == "discord":                              # finding text can quote a stranger's banner: never let it ping anyone
        text = f"**{title}**\n{message}" + (f"\n{link}" if link else "")
        return json.dumps({"content": text, "allowed_mentions": {"parse": []}}).encode(), hdr
    if FORMAT == "slack":
        safe = [x.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;") for x in (title, message)]
        return json.dumps({"text": f"*{safe[0]}*\n{safe[1]}" + (f"\n<{link}>" if link else "")}).encode(), hdr
    return json.dumps({"title": title, "message": message, "priority": "high", "tag": tag, "group": "attack surface",
                       "url": link}).encode(), hdr


def _post(title: str, message: str, tag: str) -> None:
    body, hdr = payload(title, message, tag)
    req = urllib.request.Request(URL, data=body, method="POST", headers=hdr)
    with urllib.request.urlopen(req, timeout=15) as r:
        r.read()


def _log(result: str, k: str = "", f: dict | None = None, note: str = "") -> None:
    rec = {"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "result": result, "key": k}
    if f:
        rec.update(title=f["title"], sev=f["sev"])
    if note:
        rec["note"] = IPV4.sub("x.x.x.x", note)[:200]
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        with open(LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
    except OSError:
        pass


def _load_prev() -> set | None:
    try:
        with open(FILE, encoding="utf-8") as fh:
            return set(json.load(fh))
    except (OSError, ValueError):
        return None


def push_new(findings: list[dict]) -> None:
    if not URL:
        return
    p = plan(findings, _load_prev())
    keep = set(p["keep"])
    for k in p["seed"]:
        _log("seeded", k, alertable(findings)[k])
    for k in p["cleared"]:
        _log("cleared", k)
    for k, f in p["send"]:
        try:
            _post("Attack surface: " + f["title"], f["detail"], "hv-" + hashlib.sha1(k.encode()).hexdigest()[:10])
            keep.add(k)
            STATUS["sent"] += 1
            STATUS["last_sent"] = f["title"]
            _log("sent", k, f)
        except Exception as e:  # noqa: BLE001 - not remembered, so it's retried next pass
            STATUS["last_error"] = str(e)[:160]
            _log("failed", k, f, str(e))
    if p["summary"]:
        try:
            _post(f"Attack surface: {len(p['summary'])} more new high findings", "Open Homeview's Attack surface tab.", "hv-more")
            keep.update(p["summary"])
            for k in p["summary"]:
                _log("summarised", k, alertable(findings)[k])
        except Exception as e:  # noqa: BLE001
            STATUS["last_error"] = str(e)[:160]
            _log("failed", "(summary)", None, str(e))
    tmp = FILE + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(sorted(keep), fh)
        os.replace(tmp, FILE)
    except OSError as e:
        STATUS["last_error"] = f"can't save alert state: {e}"[:160]


def notify(title: str, message: str, tag: str) -> bool:
    """One push outside the findings (a new device on the network). The caller remembers what was sent."""
    if not URL:
        return False
    try:
        _post(title, message, tag)
    except Exception as e:  # noqa: BLE001 - the caller tries again next pass
        STATUS["last_error"] = str(e)[:160]
        _log("failed", tag, {"title": title, "sev": ""}, str(e))
        return False
    STATUS["sent"] += 1
    STATUS["last_sent"] = title
    _log("sent", tag, {"title": title, "sev": ""})
    return True


def _cli() -> int:
    args = sys.argv[1:]
    if "--test" in args:
        if not URL:
            print("ALERT_URL is not set (load /etc/homeview/homeview.env)")
            return 1
        _post("Homeview test alert", "If you can read this, Homeview's alerts work.", "hv-test")
        _log("test")
        print("test push sent")
        return 0
    if "--log" in args:
        n = int(args[args.index("--log") + 1]) if len(args) > args.index("--log") + 1 else 20
        try:
            lines = open(LOG, encoding="utf-8").read().splitlines()[-n:]
        except OSError:
            lines = []
        for line in lines:
            r = json.loads(line)
            print(f"{r['at']}  {r['result']:10} {r.get('sev', ''):6} {r.get('title') or r.get('key')}"
                  f"{'  (' + r['note'] + ')' if r.get('note') else ''}")
        return 0
    if "--dry-run" in args:
        src = args[args.index("--dry-run") + 1] if len(args) > args.index("--dry-run") + 1 else None
        if src:
            state = json.load(open(src, encoding="utf-8"))
        else:
            with urllib.request.urlopen(f"http://127.0.0.1:{os.environ.get('PORT', '8095')}/api/state", timeout=20) as r:
                state = json.loads(r.read())
        findings = (state.get("surface") or state).get("findings") or []
        p = plan(findings, _load_prev())
        print(f"{len(alertable(findings))} alertable finding(s); remembered set: {FILE}")
        for label, ks in (("would push", [k for k, _ in p["send"]]), ("would summarise", p["summary"]),
                          ("first run, would only seed", p["seed"]), ("cleared (would forget)", p["cleared"]),
                          ("already alerted", sorted(p["keep"]))):
            for k in ks:
                print(f"  {label:28} {k}")
        return 0
    print(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(_cli())
