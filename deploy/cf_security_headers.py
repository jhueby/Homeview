"""Add browser security headers at Cloudflare's edge (a Response Header Transform Rule) for public apps that don't send
their own. The app is untouched.

    python deploy/cf_security_headers.py app.example.com [more names]      show the rule, change nothing
    python deploy/cf_security_headers.py app.example.com --apply           add or update it
    python deploy/cf_security_headers.py app.example.com --remove          take it out again

All the names must be in one zone; the names given become the rule's whole list. The CSP is limited to directives that
can't break an app with inline scripts: no framing by other sites, no <base> hijack, no plugins, forms only to itself.
HSTS is left out on purpose: browsers cache it, so it has no one-click undo. Needs Transform Rules: Edit on the zone."""
import json
import sys

from common import backup, cf, cf_ok, zone_for

PREFIX = "homeview: security headers"
PHASE = "http_response_headers_transform"
SET = {
    "Content-Security-Policy": "frame-ancestors 'self'; base-uri 'self'; object-src 'none'; form-action 'self'",
    "X-Frame-Options": "SAMEORIGIN",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
}
REMOVE = ["X-Powered-By"]
KEEP = ("description", "expression", "action", "action_parameters", "enabled")


def main() -> None:
    hosts = [a.lower() for a in sys.argv[1:] if not a.startswith("-")]
    if not hosts or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789.-" for h in hosts for c in h):
        sys.exit(__doc__)
    zone = zone_for(hosts[0])
    if any(zone_for(h)["id"] != zone["id"] for h in hosts[1:]):
        sys.exit("those names are in different zones; run this once per zone")
    rule = {"description": f"{PREFIX} for {', '.join(hosts)}",
            "expression": "(" + " or ".join(f'http.host eq "{h}"' for h in hosts) + ")", "action": "rewrite",
            "action_parameters": {"headers": {**{k: {"operation": "set", "value": v} for k, v in SET.items()},
                                              **{k: {"operation": "remove"} for k in REMOVE}}}, "enabled": True}
    path = f"/zones/{zone['id']}/rulesets/phases/{PHASE}/entrypoint"
    cur = cf("GET", path)
    if not cur.get("success") and cur.get("http") != 404:
        cf_ok(cur, "reading the response-header rules")
    rules = (cur.get("result") or {}).get("rules") or []
    others = [{k: r[k] for k in KEEP if k in r} for r in rules if not r.get("description", "").startswith(PREFIX)]
    print(f"{zone['name']}: {len(rules)} response-header rule(s), {len(rules) - len(others)} of them ours")
    if "--remove" in sys.argv:
        new = others
    elif "--apply" in sys.argv:
        new = others + [rule]
    else:
        print(json.dumps(rule, indent=1) + "\n(nothing changed; --apply to add or update, --remove to take it out)")
        return
    print("saved to", backup(f"{zone['name']}_{PHASE}", rules))
    cf_ok(cf("PUT", path, {"rules": new}), "saving the rules")
    print(f"done ({len(new)} rule(s) now)")


if __name__ == "__main__":
    main()
