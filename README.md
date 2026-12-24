# Homeview

One read-only page for a house, a home lab, and everything either of them shows to the internet.

![Attack surface tab, demo data](docs/img/surface.png)

| Tab | What it shows | Needs |
|---|---|---|
| **Attack surface** | What an outsider can see and reach: your public names, open ports, port forwards, versions and known vulnerabilities, as a ranked list of findings | a Cloudflare account |
| **Attack map** | Outside connections reaching your firewall, animated on a world map: the last hour live, with top countries, ports and firewall rules | the firewall's traffic log in Loki |
| **Lab** | A live map of hosts, NAS, services and the links between them, with history charts | Prometheus |
| **House** | Your house as a 3D cutaway, lit by your actual lamps, sun and weather: temperature, lights, motion, cameras | Home Assistant |

Each tab works without the others; a tab with nothing behind it is hidden. Homeview is Python's standard library and plain
JavaScript: no packages, no build step, no database.

**Try it first.** Made-up data, no setup, no network requests:

```sh
python tools/demo.py      # then open http://127.0.0.1:8095/
```

| Lab | House |
|---|---|
| ![Lab tab, demo data](docs/img/lab.png) | ![House tab, demo data](docs/img/house.png) |

![Attack map tab, demo data](docs/img/attack.png)

## What the Attack surface tab checks

- **Every public name, the way a stranger would**: public DNS, then one HTTPS request. Is there a Cloudflare Access login in front, the
  app's own login, or nothing at all? Also certificates, browser security headers, and names that point straight at your home IP.
- **Your home IP from outside**: a small Cloudflare Worker scans TCP ports and records what answers. It can only scan whoever calls it.
- **Your Cloudflare config**: tunnel routes missing from your list, Access policies that let almost anyone in, weak zone settings.
- **Known vulnerabilities**: an optional weekly [Nuclei](https://github.com/projectdiscovery/nuclei) scan of your own targets. Severity goes up for
  things reachable from the internet, on CISA's exploited list (KEV), or likely to be exploited (EPSS).
- **Waiting updates**, ranked higher on machines that face the internet.
- **New devices on your LAN** (optional): a light scan on a schedule lists anything that wasn't there before on the Lab tab, and can push it to your phone.
- **Optional extras**: what a Palo Alto firewall lets in and who is knocking, failed logins from any device that sends syslog, and a closer
  watch on a public Seerr or Plex.

New high-severity findings and new devices can go to your phone through Home Assistant, ntfy, Discord, Slack or any webhook.

## Get started

1. **Describe your setup** in `layout.json`. Copy `layout.example.json`, or draft one from what you already run:

   ```sh
   cp deploy/site.env.example deploy/site.env     # Cloudflare, Home Assistant and Prometheus, as you have them
   python tools/discover.py --scan                # writes layout.json; leave out --scan to skip looking at your LAN
   python config.py                               # checks it, and lists what is on and off
   ```

   Rooms come from Home Assistant's areas and floors, lab boxes from Prometheus and the LAN scan, public names from Cloudflare. They land
   in a plain grid for you to rearrange. The links between boxes are yours to add.

2. **Run it**, either way:
   - **Docker**: `docker compose up -d`. See [docs/DOCKER.md](docs/DOCKER.md).
   - **systemd on a Linux host or LXC**: `python deploy/deploy.py`, over SSH or locally. See [docs/SETUP.md](docs/SETUP.md).

3. **Turn on what you want**: the outside port scan, Cloudflare config checks, alerts and the rest are each one step in those guides.

[docs/CONFIGURATION.md](docs/CONFIGURATION.md) covers every option: rooms, map nodes, PromQL, thresholds, ports, alerts.

## Before you expose it

- **Homeview has no login of its own.** Anyone who can reach the port sees the page, including camera stills if you configure any. Keep it on
  your LAN, or publish it behind Cloudflare Access. `deploy/publish_cloudflare.py` creates the Access login before the route, and stops if that fails.
- **It cannot change anything.** Home Assistant and Prometheus are only read, the browser can't send queries of its own, and any request other
  than GET is refused.
- **Outside viewers get less.** Requests that arrive through Cloudflare have LAN addresses removed. That relies on Cloudflare's request headers,
  so don't publish it through another proxy.
- **Scan only what you own.** The outside port scan is limited to your own IP, and the LAN scan to private networks. The Nuclei scan uses the targets in your `layout.json`, so keep
  other people's systems out of it.
- **Your details stay out of git.** `layout.json`, every `*.env` file and `deploy/backups/` are ignored. Keep it that way in a fork.

## Limits

- Publishing, tunnel and zone checks are Cloudflare only.
- The firewall collector reads Palo Alto PAN-OS. For another brand, write the same JSON file
  ([format](docs/CONFIGURATION.md#another-firewall)) and the rest works.
- The outside scan is TCP, over IPv4 or IPv6, whichever your Homeview host uses to reach the internet. Cloudflare Workers can't test UDP or port 25.
- The Attack map reads `key=value` log lines from Loki ([format](docs/CONFIGURATION.md#attack-map)) and shows only what the firewall logs.
  Places come from a free city-level database and are approximate.
- Host update counts need node_exporter's apt collector, so Debian, Ubuntu and Proxmox.

## Development

```sh
python -m unittest discover -s tests
```

`server.py` polls the sources and serves one snapshot at `/api/state`; `surface.py` and the modules it calls produce the findings; `attackmap.py` serves the
Attack map's last hour at `/api/attackmap`; `static/` draws them.

MIT licensed. Not affiliated with Cloudflare, Home Assistant, Plex, Palo Alto Networks, Grafana Labs, DB-IP or ProjectDiscovery.
The world outline is from [Natural Earth](https://www.naturalearthdata.com/) (public domain), via [world-atlas](https://github.com/topojson/world-atlas).
