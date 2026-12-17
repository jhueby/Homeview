"""Install the weekly Nuclei vulnerability scan on the Homeview host, pinned for reproducible results:
the Nuclei release (sha256-checked against the release's checksums file) AND the nuclei-templates release (sha256
pinned below), the runner deploy/nuclei/homeview_scan.py
(-> /usr/local/bin/homeview-scan) + unit + timer. Templates are never auto-updated: bump TEMPLATES/TEMPLATES_SHA256
here (compute the sha256 of the new tag's tarball) and re-run. Old template releases are kept until the next bump.
Optional: --run starts a scan now (in the background); --dry-run prints the scan plan."""
import os
import sys

from common import put, run

VERSION = "3.11.1"
TEMPLATES = "10.5.2"
TEMPLATES_SHA256 = "016b7abbf931d4d1a851a5a568e44510dc61691dc8a5202e3b24e701515ec574"
HERE = os.path.dirname(os.path.abspath(__file__))
BASE = f"https://github.com/projectdiscovery/nuclei/releases/download/v{VERSION}"

install = f"""set -eu
case "$(uname -m)" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) echo "no Nuclei build for $(uname -m)"; exit 1;; esac
zip=nuclei_{VERSION}_linux_$arch.zip
cur=$(/usr/local/bin/nuclei -version 2>&1 | grep -o 'v[0-9.]*' | head -1 || true)
if [ "$cur" != "v{VERSION}" ]; then
  d=$(mktemp -d); cd "$d"
  curl -fsSL -m 300 -o $zip {BASE}/$zip
  curl -fsSL -m 60 -o sums.txt {BASE}/nuclei_{VERSION}_checksums.txt
  grep " $zip\\$" sums.txt | sha256sum -c -
  python3 -c "import zipfile; zipfile.ZipFile('$zip').extract('nuclei', '.')"
  install -m 755 -o root -g root nuclei /usr/local/bin/nuclei
  cd /; rm -rf "$d"
fi
/usr/local/bin/nuclei -version 2>&1 | tail -1
# pinned templates -> /var/lib/homeview-scan/templates/v<ver>, "current" symlink; the old auto-updated tree goes
T=/var/lib/homeview-scan/templates; V=$T/v{TEMPLATES}
install -d -o homeview -g homeview /var/lib/homeview-scan $T
if [ ! -f "$V/.homeview-pin.json" ]; then
  d=$(mktemp -d); cd "$d"
  curl -fsSL -m 300 -o t.tgz https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v{TEMPLATES}.tar.gz
  echo "{TEMPLATES_SHA256}  t.tgz" | sha256sum -c -
  mkdir x; tar xzf t.tgz -C x; rm -rf "$V"; mv x/nuclei-templates-{TEMPLATES} "$V"
  printf '{{"version":"v{TEMPLATES}","sha256":"{TEMPLATES_SHA256}","installed":"%s"}}
' "$(date -u +%FT%TZ)" > "$V/.homeview-pin.json"
  chown -R homeview:homeview "$V"; cd /; rm -rf "$d"
fi
ln -sfn "v{TEMPLATES}" "$T/current"; chown -h homeview:homeview "$T/current"
rm -rf /var/lib/homeview-scan/nuclei-templates
echo "templates: $(cat $T/current/.homeview-pin.json)"
"""
r = run("sh -s", stdin=install, check=False)
print(r.stdout.strip(), r.stderr.strip()[-400:])
if r.returncode:
    sys.exit("nuclei install failed")

n = os.path.join(HERE, "nuclei")
put(os.path.join(n, "homeview_scan.py"), "/usr/local/bin/homeview-scan", "755")
put(os.path.join(n, "homeview-scan.service"), "/etc/systemd/system/homeview-scan.service")
put(os.path.join(n, "homeview-scan.timer"), "/etc/systemd/system/homeview-scan.timer")
print(run("systemctl daemon-reload && systemctl enable --now homeview-scan.timer >/dev/null 2>&1; "
          "systemctl list-timers homeview-scan.timer --no-pager | sed -n 2p").stdout.strip())
if "--dry-run" in sys.argv:
    print(run("runuser -u homeview -- /usr/local/bin/homeview-scan --dry-run", check=False).stdout)
if "--run" in sys.argv:
    run("systemctl start --no-block homeview-scan.service")
    print("scan started in the background: journalctl -u homeview-scan -f")
