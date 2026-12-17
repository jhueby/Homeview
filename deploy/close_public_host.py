"""Take one public hostname off the internet: remove its tunnel route and its DNS record.

    python deploy/close_public_host.py app.example.com            show what would go
    python deploy/close_public_host.py app.example.com --apply    remove it (saved to deploy/backups/ first)

Its Access app, if any, is left in place."""
import sys

from common import account, backup, cf, cf_ok, tunnel, tunnel_config, zone_for


def main() -> None:
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    if len(args) != 1:
        sys.exit(__doc__)
    host = args[0]
    zone, tun = zone_for(host), tunnel()
    cfg = tunnel_config(tun)
    dns = cf_ok(cf("GET", f"/zones/{zone['id']}/dns_records?name={host}"), "reading DNS")
    routes = [r for r in cfg["ingress"] if r.get("hostname") == host]
    print(f"{host}: {len(dns)} DNS record(s) {[(r['type'], r['content']) for r in dns]}, "
          f"{len(routes)} route(s) on tunnel {tun['name']} {[r.get('service') for r in routes]}")
    if "--apply" not in sys.argv:
        print("(nothing changed; add --apply to remove)")
        return
    if not dns and not routes:
        return
    print("saved to", backup(host, {"host": host, "zone": zone["name"], "dns": dns, "tunnel": tun["name"], "routes": routes}))
    if routes:
        cfg["ingress"] = [r for r in cfg["ingress"] if r.get("hostname") != host]
        cf_ok(cf("PUT", f"/accounts/{account()}/cfd_tunnel/{tun['id']}/configurations", {"config": cfg}), "removing the route")
        print("tunnel route removed")
    for rec in dns:
        cf_ok(cf("DELETE", f"/zones/{zone['id']}/dns_records/{rec['id']}"), "removing the DNS record")
        print("DNS record removed")


if __name__ == "__main__":
    main()
