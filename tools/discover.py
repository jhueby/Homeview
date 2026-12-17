"""Draft layout.json from your Cloudflare account: every zone, tunnel route and web-facing DNS record becomes an entry in
surface.hosts. Read-only towards Cloudflare; writes one local file and never overwrites an existing one.

    python tools/discover.py                      write layout.json (or stop if it exists)
    python tools/discover.py --missing            compare with layout.json and print only the names it lacks

Uses CF_API_TOKEN and CF_ACCOUNT_ID from deploy/site.env (Zone Read, DNS Read and Cloudflare Tunnel Read are enough). The
drawing (house.rooms, lab.nodes) is yours to add: layout.example.json shows both, docs/CONFIGURATION.md explains them."""
from __future__ import annotations

import json
import os
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "deploy")]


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


def collect() -> tuple[list[str], list[dict]]:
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
    zones = sorted(z["name"] for z in cf_ok(cf("GET", "/zones?per_page=50"), "listing zones"))
    ids = {z["name"]: z["id"] for z in cf("GET", "/zones?per_page=50")["result"]}
    hosts: dict = {}
    for z in zones:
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
    return zones, [hosts[k] for k in sorted(hosts)]


def main() -> None:
    path = os.path.join(ROOT, "layout.json")
    missing = "--missing" in sys.argv
    if os.path.exists(path) and not missing:
        sys.exit("layout.json already exists; use --missing to see what it lacks")
    known = set()
    if missing:
        import config
        known = {h["host"] for h in config.load(path)["surface"]["hosts"]}
    zones, hosts = collect()
    new = [h for h in hosts if h["host"] not in known]
    if missing:
        print("\n".join(json.dumps(h) for h in new) or "nothing missing")
        return
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"house": {"levels": [], "rooms": []}, "lab": {"nodes": [], "links": []},
                   "surface": {"zones": zones, "hosts": hosts}}, f, indent=1)
        f.write("\n")
    print(f"wrote layout.json: {len(zones)} zone(s), {len(hosts)} name(s). Fill in each \"target\" (what it is), and add "
          "\"public_ok\": true to the ones meant to be open. Check it with: python config.py")


if __name__ == "__main__":
    main()
