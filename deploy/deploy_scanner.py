"""Deploy scanner/worker.js to your Cloudflare account and give Homeview its URL and a fresh shared secret.

    python deploy/deploy_scanner.py

Run it again to rotate the secret or after changing surface.scan_ports in layout.json. The secret is generated here, goes
to Cloudflare and to the host's env file, and is never printed. CF_API_TOKEN needs Workers Scripts: Edit."""
import json
import os
import secrets
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config  # noqa: E402
from common import CFG, ROOT, account, cf, cf_ok, check_env, set_env  # noqa: E402

NAME = CFG.get("WORKER_NAME") or "homeview-scanner"


def main() -> None:
    ports = config.load(os.path.join(ROOT, "layout.json"))["surface"].get("scan_ports") or []
    sub = cf("GET", f"/accounts/{account()}/workers/subdomain").get("result") or {}
    if not sub.get("subdomain"):
        sys.exit("no workers.dev subdomain found: open Workers & Pages in the Cloudflare dashboard once to pick one, and check "
                 "that CF_API_TOKEN may read Workers")
    check_env()
    key = secrets.token_urlsafe(32)
    with open(os.path.join(ROOT, "scanner", "worker.js"), encoding="utf-8") as f:
        code = f.read()
    meta = {"main_module": "worker.js", "compatibility_date": "2025-09-01",
            "bindings": [{"type": "secret_text", "name": "SCAN_KEY", "text": key},
                         {"type": "plain_text", "name": "PORTS", "text": ",".join(str(p) for p in ports)}]}
    b = uuid.uuid4().hex
    body = (f"--{b}\r\nContent-Disposition: form-data; name=\"metadata\"\r\nContent-Type: application/json\r\n\r\n{json.dumps(meta)}\r\n"
            f"--{b}\r\nContent-Disposition: form-data; name=\"worker.js\"; filename=\"worker.js\"\r\n"
            f"Content-Type: application/javascript+module\r\n\r\n{code}\r\n--{b}--\r\n").encode()
    cf_ok(cf("PUT", f"/accounts/{account()}/workers/scripts/{NAME}", raw=body, ctype=f"multipart/form-data; boundary={b}"),
          "uploading the Worker")
    cf_ok(cf("POST", f"/accounts/{account()}/workers/scripts/{NAME}/subdomain", {"enabled": True, "previews_enabled": False}),
          "enabling its workers.dev address")
    url = f"https://{NAME}.{sub['subdomain']}.workers.dev/scan"
    set_env({"SCAN_URL": url, "SCAN_KEY": key})
    print(f"scanner live at {url} ({len(ports) or 'the default'} ports); Homeview has the new key and was restarted")


if __name__ == "__main__":
    main()
