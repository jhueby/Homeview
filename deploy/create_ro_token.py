"""Create Homeview's read-only Cloudflare API token and install it on the host.

    python deploy/create_ro_token.py             create and install
    python deploy/create_ro_token.py --update    refresh an existing token's permissions (after adding a zone, say)

The new token can READ Access apps and policies, identity providers, service tokens and tunnels, plus zone, zone settings,
WAF, bot and analytics data on the zones in layout.json. It can change nothing. Its value goes over stdin straight into
the host's env file and is never printed. CF_API_TOKEN needs "Account API Tokens: Edit" for this; if you'd rather
not grant that, make the token in the dashboard with the permissions below and put it in homeview.env yourself."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config  # noqa: E402
from common import CFG, ROOT, account, cf, cf_ok, check_env, restart, set_env  # noqa: E402

NAME = CFG.get("RO_TOKEN_NAME") or "homeview-readonly"
ACCOUNT_PERMS = ["Access: Apps Read", "Access: Policies Read", "Access: Apps and Policies Read",
                 "Access: Organizations, Identity Providers, and Groups Read",
                 "Access: Service Tokens Read", "Cloudflare Tunnel Read"]
ZONE_PERMS = ["Zone Read", "Zone Settings Read", "Zone WAF Read", "Bot Management Read", "Analytics Read"]


def main() -> None:
    update = "--update" in sys.argv
    zones = config.load(os.path.join(ROOT, "layout.json"))["surface"]["zones"]
    if not zones:
        sys.exit("surface.zones in layout.json is empty: list your domains there first")
    existing = [t for t in cf_ok(cf("GET", f"/accounts/{account()}/tokens?per_page=100"), "listing tokens") if t["name"] == NAME]
    if existing and not update:
        sys.exit(f"a token named {NAME} already exists; run with --update to refresh its permissions in place")
    if update and not existing:
        sys.exit(f"no token named {NAME} to update; run without --update to create it")
    groups = cf_ok(cf("GET", f"/accounts/{account()}/tokens/permission_groups"), "listing permissions")

    def pick(names, scope):
        out = []
        for n in names:
            hit = next((g for g in groups if g["name"] == n and any(scope in s for s in g.get("scopes", []))), None)
            if not hit:
                sys.exit(f"Cloudflare has no permission named {n!r}")
            out.append({"id": hit["id"]})
        return out

    ids = {z["name"]: z["id"] for z in cf_ok(cf("GET", "/zones?per_page=50"), "listing zones")}
    missing = [z for z in zones if z not in ids]
    if missing:
        sys.exit(f"not on this account (or not visible to CF_API_TOKEN): {', '.join(missing)}")
    body = {"name": NAME, "policies": [
        {"effect": "allow", "resources": {f"com.cloudflare.api.account.{account()}": "*"},
         "permission_groups": pick(ACCOUNT_PERMS, "account")},
        {"effect": "allow", "resources": {f"com.cloudflare.api.account.zone.{ids[z]}": "*" for z in zones},
         "permission_groups": pick(ZONE_PERMS, "zone")}]}
    if update:                                       # same value, new permissions: nothing to reinstall
        t = existing[0]
        cf_ok(cf("PUT", f"/accounts/{account()}/tokens/{t['id']}", body | {"status": t.get("status", "active")}), "updating the token")
        restart()
        print(f"updated {NAME}; Homeview restarted")
        return
    check_env()
    value = cf_ok(cf("POST", f"/accounts/{account()}/tokens", body), "creating the token")["value"]
    set_env({"CF_RO_TOKEN": value, "CF_ACCOUNT_ID": account()})
    print(f"created {NAME} and installed it on the host")


if __name__ == "__main__":
    main()
