"""Threat intel for vulnerability findings: CISA KEV (actively exploited CVEs) and FIRST EPSS (exploit likelihood).

Both are free, public, keyless feeds. Held in memory only (the service has no writable disk): KEV refreshed daily,
EPSS fetched per CVE that actually shows up in our findings and kept for a day. On a failed fetch the last good
data stays in use, and with no data at all findings keep their rated severity.

Context-aware severity (adjust): starting from the scanner's own rating,
  +1 level  if the finding is on something reachable from the internet
  +1 level  if the CVE is on CISA's Known Exploited Vulnerabilities list (and at least high)
  +1 level  if EPSS gives >= 10% odds of exploitation in the next 30 days
capped at critical. Info / unknown findings are not vulnerabilities and are left alone.
"""
from __future__ import annotations

import json
import threading
import time
import urllib.parse
import urllib.request

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
EPSS_HOT = 0.10
LEVELS = ["low", "medium", "high", "critical"]
DAY = 86400

LOCK = threading.Lock()
KEV: dict = {"cves": {}, "at": 0, "tried": 0, "version": None}
EPSS: dict = {}  # cve -> {"epss": float, "percentile": float, "at": ts}
VERSION = [0]  # bumped whenever new data lands, so cached views re-derive severities


def _get(url: str, timeout: float = 30):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def refresh(cves) -> None:
    """Fetch what's stale. Cheap to call often: KEV at most daily (hourly retry after a failure), EPSS per CVE daily."""
    now = time.time()
    changed = False
    if now - KEV["at"] > DAY and now - KEV["tried"] > 3600:
        KEV["tried"] = now
        try:
            d = _get(KEV_URL, 60)
            cves_kev = {v["cveID"]: {"added": v.get("dateAdded"), "ransomware": v.get("knownRansomwareCampaignUse") == "Known",
                                     "name": v.get("vulnerabilityName"), "action": v.get("requiredAction")}
                        for v in d.get("vulnerabilities", []) if v.get("cveID")}
            with LOCK:
                KEV.update(cves=cves_kev, at=now, version=d.get("catalogVersion"))
            changed = True
        except Exception:  # noqa: BLE001 - keep the last good catalogue
            pass
    stale = sorted({c.upper() for c in cves if c} - {c for c, v in EPSS.items() if now - v["at"] < DAY})
    for i in range(0, len(stale), 50):
        batch = stale[i:i + 50]
        try:
            d = _get(f"{EPSS_URL}?{urllib.parse.urlencode({'cve': ','.join(batch)})}", 30)
        except Exception:  # noqa: BLE001
            break
        got = {r["cve"]: {"epss": float(r["epss"]), "percentile": float(r["percentile"]), "at": now} for r in d.get("data", [])}
        with LOCK:
            for c in batch:  # CVEs EPSS doesn't score (too new / rejected) are remembered as None for a day too
                EPSS[c] = got.get(c) or {"epss": None, "percentile": None, "at": now}
        changed = True
    if changed:
        VERSION[0] += 1


def lookup(cve: str) -> dict:
    c = cve.upper()
    k, e = KEV["cves"].get(c), EPSS.get(c) or {}
    return {"cve": c, "kev": bool(k), "ransomware": bool(k and k["ransomware"]), "kev_added": k and k["added"],
            "epss": e.get("epss"), "percentile": e.get("percentile")}


def status() -> dict:
    return {"kev_version": KEV["version"], "kev_count": len(KEV["cves"]), "kev_at": KEV["at"] or None,
            "epss_scored": sum(1 for v in EPSS.values() if v["epss"] is not None)}


def adjust(rated: str, cves: list, internet: bool) -> tuple[str, list, list]:
    """Return (severity, reasons, per-CVE intel) for one finding."""
    intel = [lookup(c) for c in cves or []]
    if rated not in LEVELS:
        return rated, [], intel
    lvl, why = LEVELS.index(rated), []
    if internet:
        lvl += 1
        why.append("reachable from the internet")
    kev = [i for i in intel if i["kev"]]
    if kev:
        lvl = max(lvl + 1, LEVELS.index("high"))
        why.append("actively exploited (CISA KEV)" + (", used by ransomware" if any(i["ransomware"] for i in kev) else ""))
    hot = max((i["epss"] for i in intel if i["epss"] is not None), default=None)
    if hot is not None and hot >= EPSS_HOT:
        lvl += 1
        why.append(f"{hot:.0%} chance of exploitation in 30 days (EPSS)")
    return LEVELS[min(lvl, len(LEVELS) - 1)], why, intel
