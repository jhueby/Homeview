#!/usr/bin/env python3
"""Proxmox guests as Prometheus textfile metrics (read-only; runs from pve-guests-prom.timer).

Writes /var/lib/prometheus/node-exporter/pve_guests.prom, which the host's node exporter already
serves, so Prometheus picks it up with the rest of the host's metrics.
"""
import json
import os
import socket
import subprocess
import tempfile
import time

OUT = "/var/lib/prometheus/node-exporter/pve_guests.prom"
NODE = socket.gethostname()


def pvesh(path):
    r = subprocess.run(["pvesh", "get", path, "--output-format", "json"],
                       capture_output=True, text=True, timeout=30)
    return json.loads(r.stdout or "[]") if r.returncode == 0 else []


def esc(s):
    return str(s).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def main():
    lines = [
        "# HELP pve_guest_up 1 if the guest is running",
        "# TYPE pve_guest_up gauge",
        "# HELP pve_guest_cpu_ratio CPU use as a fraction of the guest's allocated cores",
        "# TYPE pve_guest_cpu_ratio gauge",
        "# HELP pve_guest_cpus Cores allocated to the guest",
        "# TYPE pve_guest_cpus gauge",
        "# HELP pve_guest_mem_bytes Memory in use",
        "# TYPE pve_guest_mem_bytes gauge",
        "# HELP pve_guest_maxmem_bytes Memory allocated",
        "# TYPE pve_guest_maxmem_bytes gauge",
        "# HELP pve_guest_uptime_seconds Seconds since the guest started",
        "# TYPE pve_guest_uptime_seconds gauge",
    ]
    for kind in ("lxc", "qemu"):
        for g in pvesh(f"/nodes/{NODE}/{kind}"):
            lab = f'vmid="{esc(g.get("vmid"))}",name="{esc(g.get("name") or "")}",type="{kind}"'
            lines += [
                f"pve_guest_up{{{lab}}} {1 if g.get('status') == 'running' else 0}",
                f"pve_guest_cpu_ratio{{{lab}}} {float(g.get('cpu') or 0):.4f}",
                f"pve_guest_cpus{{{lab}}} {g.get('cpus') or 0}",
                f"pve_guest_mem_bytes{{{lab}}} {int(g.get('mem') or 0)}",
                f"pve_guest_maxmem_bytes{{{lab}}} {int(g.get('maxmem') or 0)}",
                f"pve_guest_uptime_seconds{{{lab}}} {int(g.get('uptime') or 0)}",
            ]
    lines += ["# TYPE pve_guests_textfile_last_run_seconds gauge",
              f"pve_guests_textfile_last_run_seconds {int(time.time())}"]
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(OUT), prefix=".pve_guests.")
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, OUT)


if __name__ == "__main__":
    main()
