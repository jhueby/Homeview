"""What is on your LAN: addresses that answer, their names, and the web consoles Homeview recognises.

    python lanscan.py                       the /24 this computer is on
    python lanscan.py 10.0.0.0/24 10.0.30.0/24

Only private IPv4 networks, at most 1024 addresses each. It opens ordinary TCP connections to a short list of ports and
sends one "GET /" to web ports (two if the first one redirects). No logins, no exploits, nothing is changed. Printers stay
out of it: port 9100 is never touched, because many print whatever arrives there. tools/discover.py --scan turns the result
into Lab tab boxes; lanwatch.py runs the first half on a schedule to notice new devices."""
from __future__ import annotations

import http.client
import ipaddress
import os
import re
import socket
import subprocess
import sys
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

import fingerprint

WEB = {80: "http", 81: "http", 443: "https", 1880: "http", 2283: "http", 3000: "http", 3001: "http", 5000: "http", 5001: "https",
       5055: "http", 7878: "http", 8006: "https", 8080: "http", 8081: "http", 8096: "http", 8123: "http", 8443: "https",
       8581: "http", 8989: "http", 9000: "http", 9090: "http", 9443: "https", 10000: "https", 11434: "http", 32400: "http"}
OTHER = {22: "SSH", 53: "DNS", 445: "file sharing", 515: "printer", 631: "printer", 1883: "MQTT", 3389: "Windows remote desktop",
         5900: "screen sharing", 8009: "Chromecast or Google TV", 62078: "iPhone or iPad"}
ALIVE = (22, 53, 80, 443, 445, 8080, 8123, 62078)         # asked of every address; the full list only where something is
MAX_ADDRESSES = 1024
TIMEOUT = 0.8
NAS_NAME = re.compile(r"\bnas\d*\b|synology|diskstation|rackstation|truenas|unraid|qnap", re.I)
DULL = re.compile(r"^(\d{3}\b.*|.*not found|.*forbidden|unauthorized|log ?in|sign ?in|loading\W*|error)$", re.I)   # titles that say nothing

# page title, Server header, or header names + redirect + start of the page -> (app, kind of box on the map). First match wins.
APPS = [(re.compile(p, re.I), app, kind) for p, app, kind in (
    (r"proxmox virtual environment|^pve-api-daemon", "Proxmox VE", "host"),
    (r"vmware esxi", "ESXi", "host"),
    (r"xcp-ng|xen orchestra", "XCP-ng", "host"),
    (r"synology|diskstation|rackstation", "Synology DSM", "nas"),
    (r"truenas", "TrueNAS", "nas"), (r"unraid", "Unraid", "nas"), (r"\bqnap\b|\bqts\b", "QNAP", "nas"),
    (r"opnsense", "OPNsense", "firewall"), (r"pfsense", "pfSense", "firewall"),
    (r"palo alto networks|globalprotect|/php/login\.php", "Palo Alto", "firewall"), (r"fortigate|fortinet", "FortiGate", "firewall"),
    (r"openwrt|\bluci\b", "OpenWrt", "ap"), (r"routeros|mikrotik", "MikroTik", "ap"),
    (r"unifi", "UniFi", "ap"), (r"omada", "Omada", "ap"),
    (r"cisco-ios", "Cisco IOS", "switch"), (r"procurve|netgear .*switch|smart switch|managed switch", "Switch", "switch"),
    (r"ollama is running", "Ollama", "gpu"),
    (r"home assistant", "Home Assistant", "service"), (r"x-plex|plex media server", "Plex", "service"),
    (r"jellyfin", "Jellyfin", "service"), (r"pi-?hole", "Pi-hole", "service"), (r"adguard home", "AdGuard Home", "service"),
    (r"grafana", "Grafana", "service"), (r"prometheus time series", "Prometheus", "service"),
    (r"portainer", "Portainer", "service"), (r"nginx proxy manager", "Nginx Proxy Manager", "service"),
    (r"uptime kuma", "Uptime Kuma", "service"), (r"immich", "Immich", "service"), (r"node-red", "Node-RED", "service"),
    (r"overseerr|jellyseerr|\bseerr\b", "Seerr", "service"), (r"sonarr", "Sonarr", "service"), (r"radarr", "Radarr", "service"),
    (r"sabnzbd", "SABnzbd", "service"), (r"homebridge", "Homebridge", "service"), (r"nextcloud", "Nextcloud", "service"), (r"webmin", "Webmin", "service"),
    (r"vaultwarden|bitwarden", "Vaultwarden", "service"), (r"paperless", "Paperless", "service"),
)]
RANK = ["firewall", "host", "nas", "switch", "ap", "service", "gpu"]        # a box with several apps is drawn as the first


# ------------------------------------------------------------------------------------------ where am I
def own_ip() -> str | None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))                       # picks the outgoing interface; UDP connect sends nothing
            return s.getsockname()[0]
        except OSError:
            return None


def parse_networks(args: list[str]) -> list[ipaddress.IPv4Network]:
    """ValueError unless every one is private, IPv4 and small."""
    out = []
    for a in args:
        n = ipaddress.ip_network(a, strict=False)
        if n.version != 4 or not n.is_private:
            raise ValueError(f"{n} is not a private IPv4 network. This only scans your own LAN")
        if n.num_addresses > MAX_ADDRESSES:
            raise ValueError(f"{n} has {n.num_addresses} addresses; the most at once is {MAX_ADDRESSES} (a /22)")
        out.append(n)
    return out


def networks(args: list[str]) -> list[ipaddress.IPv4Network]:
    """The networks named on the command line (default: the /24 this computer is on), or stop."""
    if not args:
        me = own_ip()
        if not me:
            sys.exit("no network connection found; name a network, such as 10.0.0.0/24")
        args = [f"{me}/24"]
    try:
        return parse_networks(args)
    except ValueError as e:
        sys.exit(str(e))


def _cmd(*argv: str) -> str:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=20, errors="replace").stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def gateway() -> str | None:
    if os.path.exists("/proc/net/route"):
        with open("/proc/net/route", encoding="ascii") as f:
            for line in f.readlines()[1:]:
                p = line.split()
                if p[1] == "00000000" and p[2] != "00000000":
                    return str(ipaddress.ip_address(bytes.fromhex(p[2])[::-1]))
        return None
    if os.name == "nt":
        m = re.search(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+(?:\.\d+){3})", _cmd("route", "print", "-4", "0.0.0.0"), re.M)
    else:
        m = re.search(r"gateway:\s*(\d+(?:\.\d+){3})", _cmd("route", "-n", "get", "default"))
    return m.group(1) if m else None


def parse_neighbours(text: str) -> dict[str, str]:
    """`arp -a` (Windows, macOS) or /proc/net/arp -> {ip: mac}, without broadcast, multicast and unanswered entries."""
    out = {}
    for line in text.splitlines():
        ip = re.search(r"\b\d+(?:\.\d+){3}\b", line)
        mac = re.search(r"\b[0-9a-f]{1,2}(?:[:-][0-9a-f]{1,2}){5}\b", line, re.I)
        if ip and mac:
            b = [int(x, 16) for x in re.split("[:-]", mac.group(0))]
            if any(b) and not b[0] & 1:                       # all zero: nobody answered. Lowest bit set: a group address
                out[ip.group(0)] = ":".join(f"{x:02x}" for x in b)
    return out


def neighbours() -> dict[str, str]:
    if os.path.exists("/proc/net/arp"):
        with open("/proc/net/arp", encoding="ascii") as f:
            return parse_neighbours(f.read())
    return parse_neighbours(_cmd("arp", "-a"))


# ------------------------------------------------------------------------------------------ asking
def probe(ip: str, port: int) -> str | None:
    """open, refused (something is there, but not on this port) or None."""
    try:
        with socket.create_connection((ip, port), timeout=TIMEOUT):
            return "open"
    except ConnectionRefusedError:
        return "refused"
    except OSError:
        return None


def clean(s: str | None, n: int = 40) -> str:
    """Text from a device, safe to print and to keep: printable, one line, short."""
    return re.sub(r"\s+", " ", "".join(c if c.isprintable() else " " for c in s or "")).strip()[:n]


def identify(title: str, server: str, head: str) -> tuple[str | None, str | None]:
    for text in (title, server, head):
        for rx, app, kind in APPS:
            if text and rx.search(text):
                return app, kind
    return None, None


def web(ip: str, port: int) -> dict:
    u = urllib.parse.urlparse(f"{WEB[port]}://{ip}:{port}/")
    out = {"port": port, "url": u.geturl(), "app": None, "kind": None, "title": "", "ok": False}
    path = "/"
    for _ in range(2):
        try:
            st, hd, body = fingerprint._fetch(u, u.netloc, path)
        except (OSError, ValueError, http.client.HTTPException):
            break
        m = re.search(r"<title[^>]*>(.*?)</title>", body, re.S | re.I)
        out["title"], out["ok"] = clean(m and m.group(1)) or out["title"], st < 500
        # header names count too: Plex has no page title without a sign-in, but always sends X-Plex-* headers
        out["app"], out["kind"] = identify(out["title"], hd.get("server", ""),
                                           f"{' '.join(hd)} {hd.get('location', '')} {body[:3000]}")
        to = urllib.parse.urlparse(urllib.parse.urljoin(u.geturl(), hd.get("location", "")))
        if out["app"] or st not in (301, 302, 303, 307, 308) or to.netloc != u.netloc or to.scheme != u.scheme:
            break                                             # redirects are followed on the same address and port only
        path = to.path or "/"
    return out


def name_of(ip: str) -> str:
    try:
        n = socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""
    return "" if n == ip else clean(n.split(".")[0])


def summarise(d: dict, gw: str | None) -> dict:
    """Add kind, label and sub (what the map needs) to a device. kind None: nothing recognised, so it isn't drafted."""
    apps = [s for s in d["web"] if s["app"]]
    kinds = [k for k in RANK if any(s["kind"] == k for s in apps)]
    names = list(dict.fromkeys(s["app"] for s in apps))
    guess = "nas" if NAS_NAME.search(d["name"]) else None      # no console found, but the name says it
    if not d["name"]:                                        # consoles of hosts and NASes put their name first: "pve1 - Proxmox ..."
        d["name"] = next((s["title"].split(" - ")[0] for s in apps if s["kind"] in ("host", "nas") and " - " in s["title"]), "")
    d["kind"] = "firewall" if d["ip"] == gw else kinds[0] if kinds else guess
    d["label"] = names[0] if d["kind"] == "service" and len(names) == 1 else d["name"] or (names or ["Router"])[0]
    # no name and nothing else to say: the end of the address tells twins apart (outside viewers never get whole LAN addresses)
    d["sub"] = ", ".join(n for n in names if n != d["label"])[:40] or ("" if d["name"] else "." + d["ip"].rsplit(".", 1)[1])
    titles = [s["title"] for s in d["web"] if s["title"] and not DULL.match(s["title"])]
    hints = [t for p, t in OTHER.items() if p in d["ports"]]
    if not names + titles and d["web"]:
        hints.insert(0, "web page on port " + ", ".join(str(s["port"]) for s in d["web"]))
    if not d["web"] and 22 not in d["ports"] and d["mac"] and int(d["mac"][:2], 16) & 2:
        hints.append("random hardware address, so probably a phone or laptop")
    d["hint"] = ", ".join(dict.fromkeys(names or titles + hints))
    return d


def find(nets: list[ipaddress.IPv4Network], workers: int = 128) -> dict[str, str | None]:
    """{ip: hardware address, or None where it can't be seen} for everything that is there."""
    out: dict = {}
    with ThreadPoolExecutor(workers) as ex:
        for net in nets:
            ips = [str(i) for i in net.hosts()]
            heard, macs = {}, {}
            for at in range(0, len(ips), 64):                 # the neighbour table is small and forgets: read it as we go
                part = ips[at:at + 64]
                pairs = [(i, p) for i in part for p in ALIVE]
                for (i, _), r in zip(pairs, ex.map(lambda a: probe(*a), pairs)):
                    if r:
                        heard.setdefault(i, set()).add(r)
                macs.update({i: m for i, m in neighbours().items() if i in part})     # also devices with every port closed
            refused = {i for i, r in heard.items() if r == {"refused"} and i not in macs}
            if len(ips) >= 8 and len(refused) > len(ips) // 2:
                heard = {i: r for i, r in heard.items() if i not in refused}          # a router answering for empty addresses
            out.update({i: macs.get(i) for i in sorted({*heard, *macs}, key=ipaddress.ip_address)})
    return out


def inspect(ips: list[str], macs: dict[str, str | None], workers: int = 128) -> list[dict]:
    """Ask each address what it is."""
    gw = gateway()
    with ThreadPoolExecutor(workers) as ex:
        pairs = [(i, p) for i in ips for p in (*WEB, *OTHER)]
        open_ = [a for a, r in zip(pairs, ex.map(lambda a: probe(*a), pairs)) if r == "open"]
        pages = list(ex.map(lambda a: (a[0], web(*a)), [a for a in open_ if a[1] in WEB]))
        names = dict(zip(ips, ex.map(name_of, ips)))
    return [summarise({"ip": i, "mac": macs.get(i), "name": names[i], "ports": sorted(p for h, p in open_ if h == i),
                       "web": [w for h, w in pages if h == i]}, gw) for i in ips]


def scan(nets: list[ipaddress.IPv4Network], say=lambda s: None) -> list[dict]:
    say(f"looking for devices in {', '.join(map(str, nets))}")
    found = find(nets)
    say(f"{len(found)} found; checking what they run")
    return inspect(list(found), found)


def main() -> None:
    if any(a.startswith("-") for a in sys.argv[1:]):
        sys.exit(__doc__)
    devices = scan(networks(sys.argv[1:]), print)
    print(f"\n{'address':16}{'name':26}{'map box':10}what it looks like")
    for d in devices:
        print(f"{d['ip']:16}{d['name'][:24]:26}{d['kind'] or '-':10}{d['hint'] or 'no open port from the list'}")


if __name__ == "__main__":
    main()
