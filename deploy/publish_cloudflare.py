"""Publish Homeview at https://PUBLIC_HOST through your Cloudflare Tunnel, behind a Cloudflare Access login.

    python deploy/publish_cloudflare.py            show the plan, change nothing
    python deploy/publish_cloudflare.py --apply    do it

Uses PUBLIC_HOST, SERVICE_URL, TUNNEL_NAME and ACCESS_POLICY or ACCESS_EMAILS from deploy/site.env. The Access app is created
FIRST, and nothing else happens if that fails, so the name is never reachable without a login. Homeview itself has no
login of its own. CF_API_TOKEN needs Access: Apps and Policies Edit, Cloudflare Tunnel Edit and DNS Edit."""
import sys

from common import CFG, account, backup, cf, cf_ok, need, tunnel, tunnel_config, zone_for


def policies() -> list[dict]:
    """A reusable policy by name, else an inline one for the listed addresses."""
    name, emails = CFG.get("ACCESS_POLICY"), [e.strip() for e in CFG.get("ACCESS_EMAILS", "").split(",") if e.strip()]
    if name:
        hit = next((p for p in cf_ok(cf("GET", f"/accounts/{account()}/access/policies?per_page=100"), "listing Access policies")
                    if p["name"] == name), None)
        if not hit:
            sys.exit(f"no reusable Access policy named {name!r}")
        return [{"id": hit["id"], "precedence": 1}]
    if emails:
        return [{"name": "Homeview", "decision": "allow", "precedence": 1, "include": [{"email": {"email": e}} for e in emails]}]
    sys.exit("set ACCESS_POLICY or ACCESS_EMAILS in deploy/site.env: Homeview must not be published without a login")


def main() -> None:
    host, service = need("PUBLIC_HOST"), need("SERVICE_URL")
    zone, tun, pol = zone_for(host), tunnel(), policies()
    cfg = tunnel_config(tun)
    dns = cf_ok(cf("GET", f"/zones/{zone['id']}/dns_records?name={host}"), "reading DNS")
    apps = cf_ok(cf("GET", f"/accounts/{account()}/access/apps?per_page=200"), "listing Access apps")
    app = next((a for a in apps if a.get("domain") == host), None)
    route = next((r for r in cfg["ingress"] if r.get("hostname") == host), None)
    target = f"{tun['id']}.cfargotunnel.com"
    print(f"Access app for {host}: {'exists' if app else 'will be created'}")
    print(f"route on tunnel {tun['name']}: {'exists -> ' + route['service'] if route else 'will be added -> ' + service}")
    print(f"DNS record: {[(r['type'], r['content']) for r in dns] if dns else 'will be created'}")
    if dns and not any(r["content"] == target for r in dns):
        sys.exit(f"{host} already has a DNS record pointing somewhere else; remove it first")
    if "--apply" not in sys.argv:
        print("\n(plan only; add --apply to do it)")
        return
    if not app:
        cf_ok(cf("POST", f"/accounts/{account()}/access/apps", {"name": "Homeview", "domain": host, "type": "self_hosted",
                 "session_duration": CFG.get("ACCESS_SESSION") or "24h", "policies": pol}), "creating the Access app")
        print("Access app created")
    if not route:
        print("tunnel config saved to", backup(f"tunnel-{tun['name']}", cfg))
        cfg["ingress"].insert(len(cfg["ingress"]) - 1, {"hostname": host, "service": service})     # before the catch-all
        cf_ok(cf("PUT", f"/accounts/{account()}/cfd_tunnel/{tun['id']}/configurations", {"config": cfg}), "adding the route")
        print("tunnel route added")
    if not dns:
        cf_ok(cf("POST", f"/zones/{zone['id']}/dns_records", {"type": "CNAME", "name": host, "content": target, "proxied": True,
                 "comment": "Homeview"}), "creating the DNS record")
        print("DNS record created")
    print(f"done: https://{host}/")


if __name__ == "__main__":
    main()
