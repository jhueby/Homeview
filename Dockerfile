# Homeview has no dependencies beyond Python's standard library.
#   target "homeview"  the web app, and (with another command) the firewall collector and the login listener
#   target "scan"      the same plus the pinned Nuclei and templates, for the weekly vulnerability scan
FROM python:3.13-slim AS homeview
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin homeview \
 && install -d -o homeview -g homeview /var/lib/homeview /var/lib/homeview-alerts /var/lib/homeview-history \
      /var/lib/homeview-logins /var/lib/homeview-scan /var/lib/homeview-geo \
 && install -d /config
WORKDIR /opt/homeview
COPY *.py ./
COPY static ./static
COPY deploy/fw/homeview-fw.py /usr/local/bin/homeview-fw
COPY deploy/logins/homeview-logins.py /usr/local/bin/homeview-logins
COPY deploy/nuclei/homeview_scan.py /usr/local/bin/homeview-scan
COPY deploy/geo/homeview-geo-update.py /usr/local/bin/homeview-geo-update
COPY deploy/tools/homeview-ctl /usr/local/bin/homeview-ctl
COPY docker/every.sh /usr/local/bin/every
RUN chmod 755 /usr/local/bin/homeview-* /usr/local/bin/every
ENV LAYOUT=/config/layout.json BIND=0.0.0.0 PORT=8095 PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER homeview
EXPOSE 8095
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD ["python", "-c", "import os,urllib.request as u; u.urlopen('http://127.0.0.1:'+os.environ['PORT']+'/healthz', timeout=4)"]
CMD ["python", "/opt/homeview/server.py"]

# Both downloads are pinned: Nuclei against its release's checksum file, the templates against the sha256 here. Keep the
# three values the same as in deploy/install_nuclei.py (tests/test_package.py checks).
FROM homeview AS scan
ARG NUCLEI_VERSION=3.11.1
ARG TEMPLATES_VERSION=10.5.2
ARG TEMPLATES_SHA256=016b7abbf931d4d1a851a5a568e44510dc61691dc8a5202e3b24e701515ec574
USER root
RUN python - "$NUCLEI_VERSION" "$TEMPLATES_VERSION" "$TEMPLATES_SHA256" <<'EOF'
import hashlib, io, json, os, platform, shutil, sys, tarfile, urllib.request, zipfile
nuclei, templates, want = sys.argv[1:]
get = lambda url: urllib.request.urlopen(url, timeout=300).read()
arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
base = f"https://github.com/projectdiscovery/nuclei/releases/download/v{nuclei}"
name = f"nuclei_{nuclei}_linux_{arch}.zip"
blob = get(f"{base}/{name}")
sums = dict(reversed(line.split()) for line in get(f"{base}/nuclei_{nuclei}_checksums.txt").decode().splitlines() if line.strip())
assert hashlib.sha256(blob).hexdigest() == sums[name], "Nuclei checksum mismatch"
with open("/usr/local/bin/nuclei", "wb") as f:
    f.write(zipfile.ZipFile(io.BytesIO(blob)).read("nuclei"))
os.chmod("/usr/local/bin/nuclei", 0o755)
blob = get(f"https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v{templates}.tar.gz")
assert hashlib.sha256(blob).hexdigest() == want, "templates checksum mismatch"
tarfile.open(fileobj=io.BytesIO(blob)).extractall("/opt", filter="data")
shutil.move(f"/opt/nuclei-templates-{templates}", "/opt/nuclei-templates")
with open("/opt/nuclei-templates/.homeview-pin.json", "w") as f:
    json.dump({"version": f"v{templates}", "sha256": want}, f)
EOF
ENV TEMPLATES_DIR=/opt/nuclei-templates HOME=/tmp
USER homeview
HEALTHCHECK NONE
CMD ["every", "604800", "/var/lib/homeview-scan/.last", "homeview-scan"]
