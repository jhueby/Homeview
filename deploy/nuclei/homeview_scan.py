#!/usr/bin/env python3
"""Homeview weekly vulnerability scan (Nuclei) of its own targets, built to be reproducible:

* Same inputs, same scan. The Nuclei binary AND the template set are pinned (installed by deploy/install_nuclei.py,
  sha256-checked); nothing updates itself at scan time (-duc). Templates move only when the pin is bumped.
* Targets come from Homeview (/api/scan-targets?format=json, loopback only): the Lab tab's LAN consoles, public names
  that answer without a Cloudflare login, and the services behind the port forwards. Each target carries fixed tech
  tags from layout.json (surface.scan_tags), so CVE templates only run against the products that are really there.
* Steps with time budgets instead of one 14,000-template run (which takes far too long to finish politely):
    broad-lan       LAN consoles x exposures + misconfiguration + TLS            (rate 40/s)
    broad-internet  public names + forwards x the same + subdomain takeovers      (rate 10/s, they're behind Cloudflare)
    tech            each target x every http template tagged with its products   (rate 20/s)
  A step that runs out of time is killed; what it found so far is kept and the run is marked partial.
* Every run is recorded in runs/<UTC stamp>/: targets.json, plan.json (exact template list per step),
  results.jsonl, step logs and manifest.json (Nuclei + template versions, per-step timing/exit/findings).
  The newest usable run is copied to results.jsonl / last_run / last_manifest.json for Homeview; every attempt,
  good or bad, is also written to last_attempt.json so a failing scan shows up instead of going quiet.

Safe settings throughout: low+ severity, no DoS / intrusive / fuzzing / brute-force / default-login templates, no
out-of-band callbacks (-no-interactsh), rate-limited, and the systemd unit caps memory/CPU.

Tune it with `systemctl edit homeview-scan.service`: Environment=SCAN_SEVERITY=..., SCAN_EXCLUDE_TAGS=... (added to the
list above), SCAN_RATE_LAN / SCAN_RATE_INTERNET / SCAN_RATE_TECH. The schedule: `systemctl edit homeview-scan.timer`.

usage: homeview-scan                 full run (what the timer does)
       homeview-scan --dry-run       show targets, steps and template counts; sends nothing
       homeview-scan --only tech     run one step (still recorded as a run)
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

DIR = Path(os.environ.get("SCAN_DIR", "/var/lib/homeview-scan"))
TPL = Path(os.environ.get("TEMPLATES_DIR") or DIR / "templates" / "current")   # the pinned release
RUNS = DIR / "runs"
KEEP_RUNS = 12
HOMEVIEW_ENV = "/etc/homeview/homeview.env"
SEVERITY = os.environ.get("SCAN_SEVERITY", "low,medium,high,critical")
# always left out; SCAN_EXCLUDE_TAGS can only add to this
EXCLUDE = ",".join(filter(None, ["dos,intrusive,fuzz,fuzzing,default-login,brute-force,bruteforce", os.environ.get("SCAN_EXCLUDE_TAGS")]))
RATE = {k: int(os.environ.get(f"SCAN_RATE_{k}", d)) for k, d in (("LAN", 40), ("INTERNET", 10), ("TECH", 20))}   # req/s
BROAD = ["http/exposures", "http/misconfiguration", "ssl"]
# name, target kinds, template dirs (None = chosen by tags), rate limit (req/s), time budget (s)
STEPS = [
    ("broad-lan", {"lan"}, BROAD, RATE["LAN"], 3600),
    ("broad-internet", {"public", "forward"}, BROAD + ["http/takeovers"], RATE["INTERNET"], 3600),
    ("tech", {"lan", "public", "forward"}, None, RATE["TECH"], 2700),
]
TAG_DIRS = ["http", "ssl"]                     # where the tech step looks for templates tagged with a target's products
TAGS_LINE = re.compile(r"^\s*tags:\s*(.+)$", re.M)
SEV_LINE = re.compile(r"^\s*severity:\s*['\"]?(\w+)", re.M)


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def targets_url() -> str:
    """Homeview on loopback, on the PORT its env file sets (only that line is read)."""
    port = os.environ.get("PORT", "8095")
    try:
        for line in open(HOMEVIEW_ENV, encoding="utf-8"):
            if line.startswith("PORT="):
                port = line[5:].strip().strip("\"'") or port
    except OSError:
        pass
    return f"http://127.0.0.1:{port}/api/scan-targets?format=json"


def fetch_targets(wait: int = 15) -> list[dict]:
    """[{url, kind: lan|public|forward, tags: [...]}]. 503 until Homeview's first outside-in pass is done."""
    for i in range(wait):
        try:
            with urllib.request.urlopen(targets_url(), timeout=20) as r:
                return json.loads(r.read())
        except (urllib.error.URLError, OSError, ValueError) as e:
            if i == wait - 1:
                raise RuntimeError(f"Homeview not ready: {e}") from e
            time.sleep(60)
    return []


def template_tags(root: Path, dirs: list[str]) -> dict[str, set[str]]:
    """relative template path -> its tags, for templates that pass the severity and exclude-tag filters
    (read straight from the YAML 'tags:' / 'severity:' lines; no Nuclei needed)."""
    out = {}
    for d in dirs:
        for f in sorted((root / d).rglob("*.yaml")):
            head = f.read_text(encoding="utf-8", errors="replace")[:4000]
            m, sev = TAGS_LINE.search(head), SEV_LINE.search(head)
            if not m:
                continue
            tags = {t.strip().strip("'\"").lower() for t in m.group(1).split(",")}
            # same filters Nuclei applies at run time, so the plan never hands it a step with nothing left to run
            if (sev and sev.group(1).lower() not in SEVERITY.split(",")) or tags & set(EXCLUDE.split(",")):
                continue
            out[f.relative_to(root).as_posix()] = tags
    return out


def plan(targets: list[dict], root: Path, only: str | None = None) -> list[dict]:
    """The exact work: per step, which targets and which templates. Deterministic for the same targets + templates."""
    steps = []
    tagged = None
    for name, kinds, dirs, rate, budget in STEPS:
        if only and name != only:
            continue
        sel = [t for t in targets if t["kind"] in kinds]
        if dirs is not None:
            if sel:
                steps.append({"name": name, "targets": [t["url"] for t in sel], "templates": dirs, "rate": rate,
                              "budget": budget})
            continue
        # tech step: group targets by their tag set, one Nuclei call per group with the matching template files
        tagged = tagged or template_tags(root, TAG_DIRS)
        groups: dict[tuple, list[str]] = {}
        for t in sel:
            if t.get("tags"):
                groups.setdefault(tuple(sorted(set(t["tags"]))), []).append(t["url"])
        for tags, urls in sorted(groups.items()):
            files = sorted(p for p, tt in tagged.items() if tt & set(tags))
            if files:
                steps.append({"name": f"{name}:{'+'.join(tags)}", "targets": urls, "templates": files, "rate": rate,
                              "budget": max(300, budget // max(1, len(groups)))})
    return steps


def nuclei_version() -> str:
    r = subprocess.run(["nuclei", "-version"], capture_output=True, text=True)
    m = re.search(r"v\d+\.\d+\.\d+", r.stdout + r.stderr)
    return m.group(0) if m else "?"


def run_step(step: dict, rundir: Path, idx: int) -> dict:
    base = rundir / f"{idx:02d}-{re.sub(r'[^a-z0-9+-]+', '_', step['name'])}"
    (base.with_suffix(".targets")).write_text("\n".join(step["targets"]) + "\n")
    (base.with_suffix(".templates")).write_text("\n".join(step["templates"]) + "\n")
    out = base.with_suffix(".jsonl")
    cmd = ["nuclei", "-l", str(base.with_suffix(".targets")), "-t", str(base.with_suffix(".templates")),
           "-ud", str(TPL), "-duc", "-jsonl", "-o", str(out), "-nc", "-silent",
           "-severity", SEVERITY, "-exclude-tags", EXCLUDE, "-no-interactsh",
           "-rate-limit", str(step["rate"]), "-concurrency", "4", "-bulk-size", "4",
           "-timeout", "8", "-retries", "1", "-max-host-error", "15",
           "-stats", "-sj", "-si", "300"]
    rec = {"name": step["name"], "targets": len(step["targets"]), "templates": len(step["templates"]),
           "rate": step["rate"], "budget": step["budget"], "started": now()}
    t0 = time.time()
    with open(base.with_suffix(".log"), "w") as log:
        p = subprocess.Popen(cmd, cwd=str(TPL), stdout=log, stderr=subprocess.STDOUT)
        try:
            rec["exit"] = p.wait(timeout=step["budget"])
            rec["status"] = "ok" if rec["exit"] == 0 else "error"
        except subprocess.TimeoutExpired:
            p.terminate()
            try:
                p.wait(30)
            except subprocess.TimeoutExpired:
                p.kill()
            rec["exit"], rec["status"] = None, "timeout"
    rec["seconds"] = round(time.time() - t0)
    rec["finished"] = now()
    rec["findings"] = sum(1 for _ in open(out)) if out.exists() else 0
    return rec


def pin_info() -> dict:
    try:
        return json.loads((TPL / ".homeview-pin.json").read_text())
    except (OSError, ValueError):
        return {"version": None}


def main() -> int:
    dry = "--dry-run" in sys.argv
    only = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else None
    pin = pin_info()
    if not pin.get("version") or not TPL.is_dir():
        print("homeview-scan: no pinned templates (run deploy/install_nuclei.py)")
        return 1
    targets = fetch_targets(wait=1 if dry else 15)
    steps = plan(targets, TPL, only)
    if dry:
        print(f"templates {pin['version']}, nuclei {nuclei_version()}, {len(targets)} targets")
        for t in targets:
            print(f"  {t['kind']:8} {t['url']:45} {','.join(t.get('tags') or []) or '-'}")
        for s in steps:
            print(f"step {s['name']:40} {len(s['targets']):3} targets x {len(s['templates']):5} template sets/files, "
                  f"{s['rate']}/s, budget {s['budget'] // 60} min")
        return 0

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rundir = RUNS / stamp
    rundir.mkdir(parents=True)
    (rundir / "targets.json").write_text(json.dumps(targets, indent=1))
    (rundir / "plan.json").write_text(json.dumps(steps, indent=1))
    man = {"run": stamp, "started": now(), "nuclei": nuclei_version(), "templates": pin,
           "targets": len(targets), "only": only, "steps": []}
    for i, s in enumerate(steps, 1):
        man["steps"].append(run_step(s, rundir, i))
        (rundir / "manifest.json").write_text(json.dumps(man, indent=1))
    with open(rundir / "results.jsonl", "w") as res:
        for f in sorted(rundir.glob("*.jsonl")):
            if f.name != "results.jsonl":
                res.write(f.read_text())
    ok = [s for s in man["steps"] if s["status"] == "ok"]
    man["finished"] = now()
    man["findings"] = sum(s["findings"] for s in man["steps"])
    man["status"] = ("complete" if len(ok) == len(man["steps"]) and steps else
                     "partial" if any(s["status"] in ("ok", "timeout") for s in man["steps"]) else "failed")
    (rundir / "manifest.json").write_text(json.dumps(man, indent=1))
    shutil.copy(rundir / "manifest.json", DIR / "last_attempt.json")
    if man["status"] != "failed":
        shutil.copy(rundir / "results.jsonl", DIR / "results.new.jsonl")
        os.replace(DIR / "results.new.jsonl", DIR / "results.jsonl")
        shutil.copy(rundir / "manifest.json", DIR / "last_manifest.json")
        (DIR / "targets.txt").write_text("\n".join(t["url"] for t in targets) + "\n")
        (DIR / "last_run").write_text(man["finished"] + "\n")
    for old in sorted(p for p in RUNS.iterdir() if p.is_dir())[:-KEEP_RUNS]:
        shutil.rmtree(old, ignore_errors=True)
    print(f"homeview-scan: {man['status']}, {man['findings']} finding(s), {len(targets)} targets, templates "
          f"{pin['version']}; " + ", ".join(f"{s['name']} {s['status']} {s['seconds']}s" for s in man["steps"]))
    return 0 if man["status"] != "failed" else 1


if __name__ == "__main__":
    sys.exit(main())
