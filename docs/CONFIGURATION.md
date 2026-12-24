# Configuration

Two places hold everything about your setup:

- **`layout.json`**: what exists and how it is drawn. `layout.example.json` uses most of the options below.
- **`homeview.env`**: addresses, tokens and alert settings. Comments in the example file explain each one.

`python config.py` checks `layout.json` and names any mistake. Homeview refuses to start on an invalid file. Every section is optional; `{}` is valid.
To preview the drawing of your own file with made-up readings: `LAYOUT=layout.json python tools/demo.py`.

## Drafting it

`python tools/discover.py` writes a first `layout.json` from the sources it has settings for (environment, `deploy/site.env` or `docker/homeview.env`). It only reads.

| Source | Settings | Drafts |
|---|---|---|
| Home Assistant | `HA_URL`, `HA_TOKEN` | a room per area that has devices, stacked by floor; gardens and patios beside the house; weather, sun and people. Cameras are left for you to add |
| Prometheus | `PROM_URL`, `PROM_HOST_JOB` | a box per monitored machine, plus internet, Plex and Synology if their metrics exist |
| LAN scan | `--scan`, or `--scan 10.0.0.0/24 10.0.30.0/24` | a box per device with a console it recognises, such as Proxmox, Synology, Grafana or Pi-hole |
| Cloudflare | `CF_API_TOKEN`, `CF_ACCOUNT_ID` | every public name, with its tunnel route |

With an existing `layout.json`, `python tools/discover.py --missing --scan` changes nothing and prints what the file lacks, including devices it couldn't identify. Run it now and
then to catch new ones.

The scan (`python lanscan.py` runs it alone) covers private IPv4 networks of up to 1024 addresses. It opens TCP connections to about 35 common ports and sends `GET /` to
web ports. It never touches port 9100, because many printers print whatever arrives there. Phones, TVs and other unrecognised devices are listed but not drawn. Devices with every
port closed only show up on the network you run it from. Run it on your workstation, not in the container, which sits on Docker's own network.

## `house`

You draw the house as seen from the front, on a canvas of 1000 x 560 units with the ground at y = 400. Homeview turns that into a 3D cutaway (10 units are about a foot),
furnishes each room and lights it with your actual lamps, their colour and brightness, the sun and the weather. Rooms below the ground line are drawn underground.

Browsers without WebGL2 get a flat drawing of the same layout, and so does a wall tablet that turns out to be too slow. Add `?flat` to the address to see it.
`?sky=40,sunny` previews another sun height and weather.

| Key | |
|---|---|
| `levels` | `[{id, label, y}]`, top to bottom. `y` places the label on the left edge. The id `outside` keeps a room out of the averages |
| `roofs` | SVG polygon points, such as `"180,130 480,50 780,130"` |
| `chimney` | `[x, y, w, h]`, optional |
| `globals` | `weather`, `sun` and `persons` entity ids |
| `hide_entities`, `hide_prefixes` | entities to leave out everywhere |
| `rooms` | see below |

A room:

| Key | |
|---|---|
| `id`, `label`, `level` | `level` is one of `levels` |
| `shape` | `{x, y, w, h}` |
| `areas` | Home Assistant area ids. Every light, climate, motion, door, temperature, humidity and media entity in them is added |
| `entities`, `exclude` | add or leave out single entities |
| `cameras` | camera entities to show stills from |
| `type` | `door` (drawn as a door with a porch light) or `yard`; leave out for a normal room |
| `tv` | `true` draws a TV that lights up with the room's media player |
| `furniture` | how to furnish the room: `bedroom`, `spare`, `bath`, `kitchen`, `dining`, `living`, `entry`, `garage`, `server`, `office`, `laundry` or `room`. Guessed from the room's name if you leave it out |
| `props` | things to draw that follow an entity: `[{"prop": "fireplace", "entity": "switch.fireplace", "name": "Fireplace"}]`. `prop` is `fireplace`, `tree`, `star` (on the tree) or `fan` (on the server rack). For a sensor, `"above": 10` means on when it reads more than 10, handy with a power-metering plug |

Temperature sensors that measure equipment (disks, CPUs, smart plugs and so on, going by their names) are listed under the room but never used as its temperature.

Temperatures use Home Assistant's own unit. `http://<host>:8095/?kiosk` is a House-only page for a wall tablet. Home Assistant may embed it; set `FRAME_ANCESTORS` in
`homeview.env` if its address differs from `HA_URL`.

## `lab`

The canvas is 1400 x 760. `nodes` are placed by their centre (`x`, `y`). `links` are `[from, to, kind]`, with kind `wan`, `edge`, `lan`, `tunnel`, `guest` or `vlan`.

| Node key | |
|---|---|
| `id`, `label`, `sub`, `x`, `y` | |
| `kind` | `cloud`, `firewall`, `switch`, `host`, `nas`, `gpu`, `pc`, `service`, `ap` or `vlan` (size and icon) |
| `ip`, `facts` | shown on the LAN only. `facts` is `[["Model", "X1"], ...]` |
| `links` | consoles: `[{label, url, public}]`. `public` is the address outside viewers get. LAN urls here are also vulnerability-scan targets |
| `source` | a built-in reading, below |
| `instance` | for `prom_host`: the node_exporter instance as Prometheus names it, such as `10.0.0.11:9100` |
| `prom` | your own PromQL, below |
| `ha` | `{ping: entity, metrics: {cpu: entity, mem: entity}}` from Home Assistant |
| `probe` | `[host, port]`: a TCP connect every 30 s |
| `optional` | `true` shows "off" instead of "down" when it doesn't answer |
| `ha_updates` | pieces of Home Assistant update entity ids that belong to this node |

Status comes from the first of these that has an answer: `source`, `prom`, `ha.ping`, `probe`.

| `source` | Reads |
|---|---|
| `prom_host` | node_exporter, optional SMART, ZFS, apt and Proxmox guest metrics |
| `wan` | latency, loss and speed |
| `synology` | volumes and RAID state |
| `plex` | streams, bandwidth, GPU |
| `homeassistant` | nothing extra; collects its update notices |

`prom` works on any node:

```json
"prom": {
  "up": "max(pihole_status)",
  "services": "probe_success{job=\"apps\"}", "label": "service",
  "updates": "app_update_available",
  "show": [{"label": "Blocked today", "query": "max(pihole_ads_percentage_today)", "unit": "%"}]
}
```

### Queries

Exporters name things differently, so any built-in query can be replaced in `lab.queries`. `$JOB` becomes `PROM_HOST_JOB`. Set one to `""` to turn it off.
Defaults are at the top of `config.py`.

| Query | Must return |
|---|---|
| `host_up`, `host_cpu`, `host_mem`, `host_mem_total`, `host_root`, `host_rx`, `host_tx`, `host_temp`, `host_uptime`, `host_load`, `host_cores`, `host_disks`, `host_smart_bad` | one series per `instance` |
| `wan_rtt`, `wan_loss`, `wan_down`, `wan_up` | milliseconds, 0 to 1, Mb/s, Mb/s |
| `plex_up`, `plex_sessions`, `plex_transcoding`, `plex_bandwidth`, `plex_gpu`, `plex_gpu_temp` | 1/0, counts, kb/s, %, °C |
| `synology_up`, `synology_degraded`, `synology_volumes` | 1/0, 1/0, used share (0 to 1) per `volume` |
| `zfs_state`, `zfs_used` | one series per `pool`, with a `node` label equal to the host's label; `zfs_state` also has a `state` label, `zfs_used` is 0 to 1 |

### `watch`: new devices

With `networks` set, Homeview looks at your LAN on a schedule. The Lab tab then lists devices that weren't there before, and can push each one to your phone once.

```json
"watch": {"networks": ["10.0.0.0/24"], "alert": true, "names": {"10.0.0.70": "Living room TV"}}
```

| Key | Default | |
|---|---|---|
| `networks` | [] (off) | private IPv4 networks, up to 1024 addresses each |
| `minutes` | 30 | time between passes |
| `learn_hours` | 24 | after a network is added, everything found counts as known |
| `new_days` | 7 | how long a new device stays listed; 0 keeps it until you accept it |
| `alert` | false | push new devices through [`ALERT_URL`](#alerts) |
| `names` | {} | hardware or IP address to a name. A named device is never new |

A device stops being new when it is on the map, named, or accepted with `homeview-ctl accept ADDRESS` (or `all`). `homeview-ctl devices` lists everyone, `homeview-ctl netscan`
scans now.

Each pass tries 8 common ports per address; only devices not seen before (or not asked for a week) get the full look described in [Drafting it](#drafting-it). Intrusion
detection on your network may report it as a port scan. Devices are told apart by hardware address, with two catches:

- **Phones** use a made-up hardware address per network, and some change it now and then. Such a phone then looks new.
- **Other subnets, and Docker's default network**, hide hardware addresses. Devices are then told apart by IP address, so a changed DHCP lease looks like a new device, and
  ones with every port closed aren't seen. The Palo Alto collector fixes this for networks behind that firewall, because it also reads the
  firewall's ARP table. [Docker: seeing hardware addresses](DOCKER.md#seeing-hardware-addresses).

## `surface`

| Key | |
|---|---|
| `zones` | your domains on Cloudflare |
| `hosts` | your public names, below |
| `connectors` | LAN addresses of machines running `cloudflared`; their updates rank higher |
| `scan_ports` | ports for the outside scan. Leave out for 49 common ones. Run `deploy/deploy_scanner.py` after changing it |
| `expected_ports` | ports meant to be open: medium instead of high |
| `expected_forwards` | `{"firewall rule name": "why it exists"}`: one level lower |
| `fw_targets` | `{"10.0.0.52": "Plex"}` names for forward targets that aren't lab nodes |
| `scan_tags` | `{"host" or "host:port": ["nuclei tag", ...]}`: which product checks run against a target |
| `scan_forwards` | `[{url, port, label}]`: the LAN address behind a port forward, so the vulnerability scan can reach it |
| `apps` | `seerr: {host, zone}` and `plex: {url, fw_rule, home_country}` for a closer watch. Leave out what you don't run |
| `settings` | below |

A host:

| Key | |
|---|---|
| `host` | the name |
| `kind` | `tunnel` (Cloudflare Tunnel), `worker` (anything else proxied by Cloudflare), `ddns` (points at your home IP), `dnsonly` (a record nothing should answer on), `thirdparty` |
| `target` | what it is, in words. Words in the `sensitive` setting make "no login" a high finding |
| `origin` | the LAN service behind it, used to recognise the app and its version. With the Cloudflare token, the live tunnel route is used instead |
| `connector` | for an origin on `localhost`: the address of the machine that means |
| `public_ok` | `true` if it is meant to be open to everyone |
| `version_entity` | a Home Assistant `update.*` entity to take the version from |

`python tools/discover.py --missing` lists Cloudflare names you haven't added yet ([more](#drafting-it)).

### `surface.settings`

| Setting | Default | |
|---|---|---|
| `check_minutes` | 30 | how often names are checked |
| `portscan_hours` | 6 | how often the outside scan runs |
| `shodan` | true | look your home IP up in Shodan's free InternetDB |
| `certificate_logs` | true | look for unlisted names in public certificate logs (crt.sh) |
| `cert_warn_days` | 21 | certificate expiry warning |
| `sensitive` | proxmox, ssh, vnc, ... | words that raise "no login" to high |
| `port_names` | {} | extra `{"port": "label"}` |
| `heavy_connections`, `heavy_sources` | 1000, 50 | connections and addresses per forward in 24 h before it counts as heavy |
| `login_fail_high`, `login_fail_medium` | 500, 50 | failed logins per device in 24 h |
| `epss_hot` | 0.10 | exploit probability that raises a finding one level |
| `upstream` | Grafana | `{"app name": "github/repo"}`: where to find an app's latest release |

## Alerts

Each new high finding is pushed once, and again only if it goes away and comes back. The first run stays silent. IPv4 addresses are masked. In `homeview.env`:

| `ALERT_FORMAT` | `ALERT_URL` |
|---|---|
| `homeassistant` | a webhook automation; import `deploy/homeassistant/lab_notice_push.yaml` |
| `ntfy` | a topic URL; `ALERT_TOKEN` if it needs one |
| `discord`, `slack` | an incoming-webhook URL |
| `json` | any endpoint; receives `{title, message, priority, tag, group, url}` |

`ALERT_LINK` is Homeview's own address. A notification opens the tab it is about: Lab for a new device, Attack surface for the rest.

## Attack map

Outside connections that reach your firewall, drawn as arcs on a world map: the last hour, live, with a replay. It needs two things.

**The firewall's traffic log in [Loki](https://grafana.com/oss/loki/).** Homeview asks Loki for new lines every 8 seconds and reads `key=value` fields from each:

| Field | Meaning |
|---|---|
| `src` | source address. Required; lines from private addresses are skipped |
| `dport`, `proto` | destination port and protocol |
| `action` | `allow` counts as let in, anything else as blocked |
| `rule`, `app` | shown in the side panel |
| `from` | source zone; only used with `ATTACKMAP_ZONE` |
| `subtype` | lines with `subtype=start` are skipped, so a session logged at its start and its end counts once |
| `dst` | used to place "Home" on the map; never sent to the page |

On a Palo Alto firewall that is a custom traffic log format on the syslog server profile, for example:

```
type=traffic subtype=$subtype src=$src dst=$dst dport=$dport proto=$proto app=$app action=$action rule="$rule" from=$from to=$to
```

Only what the firewall logs can appear: traffic handled by a rule with logging off is invisible.

In `homeview.env`:

| Variable | |
|---|---|
| `LOKI_URL` | Loki's address, such as `http://10.0.0.10:3100`. Without it there is no Attack map tab |
| `ATTACKMAP_QUERY` | LogQL that selects those lines. Default `{job="firewall"}`. Env files can drop double quotes, so write strings with backticks: ``{job=`firewall`, log_type=`traffic`}`` |
| `ATTACKMAP_ZONE` | keep only lines whose `from=` is this zone, such as `WAN` |
| `GEO_DB` | where the location database is. Default `/var/lib/homeview-geo/dbip-city-lite.mmdb` |

**A location database.** [DB-IP City Lite](https://db-ip.com/db/download/ip-to-city-lite) is free under CC BY 4.0; the tab's legend carries the credit that licence asks for.
`homeview-geo-update` downloads it (about 60 MB) and refreshes it monthly: `ATTACK_MAP=yes` in `site.env` with systemd, the `attackmap` profile
with Docker. Places are approximate, city level at best.

The page receives source addresses and places. Your own address is not part of it.

## Login sources

The login listener accepts syslog on UDP 5514 from private addresses (`ALLOW_FROM` changes that). Describe each device in `login-sources.json` as `{name, fail, ok}`,
where `fail` and `ok` are regular expressions with optional named groups `user`, `ip` and `region`. The example file covers sshd, Synology DSM and Vaultwarden; check the patterns
against your own log lines. Palo Alto GlobalProtect is built in; `deploy/logins/panos-syslog.txt` has the firewall side.

## Vulnerability scan

Override these in the unit (`systemctl edit homeview-scan.service`) or on the `scan` service in `compose.yaml`:

| Variable | Default |
|---|---|
| `SCAN_SEVERITY` | `low,medium,high,critical` |
| `SCAN_EXCLUDE_TAGS` | adds to the list that is always left out: DoS, intrusive, fuzzing, default logins, brute force |
| `SCAN_RATE_LAN`, `SCAN_RATE_INTERNET`, `SCAN_RATE_TECH` | 40, 10, 20 requests per second |

## Another firewall

Homeview reads `/var/lib/homeview/firewall.json` (`FW_FILE`). Write this from any source, at least hourly:

```json
{
  "collected_at": 1760000000,
  "firewall": "name",
  "security_rules": [{"name": "Allow Plex", "source": ["any"], "negate_source": false, "profiles": {"ips": "default"}}],
  "inbound": [{"nat_enabled": true, "allow_rules": ["Allow Plex"], "target_ip": "10.0.0.52", "ports": "tcp/32400"}],
  "arp": {"10.0.30.5": "3c:00:00:00:00:01"},
  "activity": {"Allow Plex": {"sessions": 214, "sources": 31, "countries": [["United States", 160]], "by_source": []}},
  "history": {"Allow Plex": {"2030-01-31": 190}}
}
```

`profiles` lists the threat-prevention profiles on the rule; empty means unguarded. `arp` is optional and feeds the [new-device watch](#watch-new-devices). `activity` covers the last 24 hours and `history` is connections per day. Both may be empty.
