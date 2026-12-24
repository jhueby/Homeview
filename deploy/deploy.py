"""Install or update Homeview on its host (SSH_HOST in deploy/site.env, or "local" to install on this machine).

    python deploy/deploy.py

Idempotent: re-run it after any change to the code or layout.json. Needs a systemd Linux with Python 3.10+, as root. The
first run writes /etc/homeview/homeview.env from deploy/homeview.env.example; later runs never touch it."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config  # noqa: E402
from common import CFG, HERE, REMOTE_ENV, ROOT, have_ssh, put, run, yes  # noqa: E402

CODE = ["server.py", "config.py", "surface.py", "alerts.py", "apps.py", "attackmap.py", "geoip.py", "intel.py", "updates.py",
        "cfconfig.py", "fingerprint.py", "haws.py", "lanscan.py", "lanwatch.py",
        "static/index.html", "static/surface.js", "static/attackmap.js", "static/world.json", "static/house3d.js", "static/app.js", "static/app.css",
        "static/icon.svg"]
HEALTH = """sleep 8; systemctl is-active homeview.service
python3 - <<'PY'
import urllib.request
port = "8095"
for line in open("/etc/homeview/homeview.env"):
    if line.startswith("PORT="):
        port = line[5:].strip() or port
print(urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5).read().decode())
PY"""


def unit(*parts: str) -> None:
    put(os.path.join(HERE, *parts), f"/etc/systemd/system/{parts[-1]}")


def read(*parts: str) -> str:
    with open(os.path.join(HERE, *parts), encoding="utf-8") as f:
        return f.read()


def main() -> None:
    if CFG.get("SSH_HOST") == "docker":
        sys.exit("SSH_HOST=docker: start it with `docker compose up -d` (docs/DOCKER.md)")
    have_ssh()
    layout = os.path.join(ROOT, "layout.json")
    errors, warnings = config.check(config.load(layout))          # never ship a layout the server would refuse
    for w in warnings:
        print("warning:", w)
    if errors:
        sys.exit("layout.json needs fixing:\n  " + "\n  ".join(errors))

    v = run("python3 -c 'import sys; print(sys.version_info >= (3, 10))'")
    if v.stdout.strip() != "True":
        sys.exit("the Homeview host needs Python 3.10 or newer (python3)")
    run("id homeview >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin homeview; "
        "install -d -m 755 /opt/homeview /opt/homeview/static && install -d -m 750 -o root -g homeview /etc/homeview")
    for f in CODE:
        put(os.path.join(ROOT, f), f"/opt/homeview/{f}")
    put(layout, "/opt/homeview/layout.json")
    unit("homeview.service")
    put(os.path.join(HERE, "tools", "homeview-ctl"), "/usr/local/bin/homeview-ctl", "755")

    first = run(f"test -s {REMOTE_ENV}", check=False).returncode != 0
    if first:
        run(f"install -m 640 -o root -g homeview /dev/stdin {REMOTE_ENV}", stdin=read("homeview.env.example"))

    if yes("PALO_ALTO_COLLECTOR"):
        put(os.path.join(HERE, "fw", "homeview-fw.py"), "/usr/local/bin/homeview-fw", "755")
        unit("fw", "homeview-fw.service")
        unit("fw", "homeview-fw.timer")
        if run("test -s /etc/homeview/firewall.env", check=False).returncode == 0:
            run("systemctl daemon-reload; systemctl enable --now homeview-fw.timer; systemctl start homeview-fw.service", check=False)
            print("firewall collector:", run("journalctl -u homeview-fw.service -n 1 --no-pager -o cat", check=False).stdout.strip())
        else:
            run("install -m 600 -o root -g root /dev/stdin /etc/homeview/firewall.env.example", stdin=read("fw", "firewall.env.example"))
            print("firewall collector: installed, not started. On the host, copy /etc/homeview/firewall.env.example to "
                  "firewall.env (mode 600), fill it in, and run deploy.py again.")
    if yes("LOGIN_LISTENER"):
        put(os.path.join(HERE, "logins", "homeview-logins.py"), "/usr/local/bin/homeview-logins", "755")
        unit("logins", "homeview-logins.service")
        sources = os.path.join(HERE, "logins", "login-sources.json")
        if os.path.exists(sources):
            run("install -m 640 -o root -g homeview /dev/stdin /etc/homeview/login-sources.json", stdin=read("logins", "login-sources.json"))
        run("systemctl daemon-reload; systemctl enable homeview-logins.service; systemctl restart homeview-logins.service")
        print("login listener:", run("sleep 1; systemctl is-active homeview-logins.service", check=False).stdout.strip())

    if yes("ATTACK_MAP"):                                # the location database (about 60 MB) and its monthly refresh
        put(os.path.join(HERE, "geo", "homeview-geo-update.py"), "/usr/local/bin/homeview-geo-update", "755")
        unit("geo", "homeview-geo-update.service")
        unit("geo", "homeview-geo-update.timer")
        run("systemctl daemon-reload; systemctl enable --now homeview-geo-update.timer; "
            "ls /var/lib/homeview-geo/*.mmdb >/dev/null 2>&1 || systemctl start homeview-geo-update.service", check=False)
        print("attack map:", run("ls /var/lib/homeview-geo/*.mmdb 2>/dev/null || echo 'no location database yet, see: "
                                 "journalctl -u homeview-geo-update'", check=False).stdout.strip(),
              "(the tab turns on with LOKI_URL in homeview.env)")

    run("systemctl daemon-reload; systemctl enable homeview.service; systemctl restart homeview.service")
    check = run(HEALTH, check=False)
    print("homeview:", check.stdout.strip().replace("\n", " ") or check.stderr.strip()[-300:])
    if check.returncode:
        print(run("journalctl -u homeview -n 15 --no-pager -o cat", check=False).stdout)
        sys.exit(1)
    if first:
        print(f"created {REMOTE_ENV}: set Home Assistant, Prometheus and alerts there, then `systemctl restart homeview`.")


if __name__ == "__main__":
    main()
