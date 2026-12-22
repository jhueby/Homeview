# Running in Docker

Needs Docker Compose 2.24 or newer. Everything runs as an unprivileged user on a read-only filesystem.

```sh
cp layout.example.json layout.json                          # edit it, or draft one with tools/discover.py
cp docker/homeview.env.example docker/homeview.env          # edit it
docker compose up -d
```

Open `http://<docker host>:8095/`. After changing `layout.json` run `docker compose restart homeview`; after changing an env file, `docker compose up -d`.

In `docker/homeview.env`, `localhost` means the container. Use the address of your Prometheus and Home Assistant, or
`http://host.docker.internal:9090` for a Prometheus on the Docker host.

| Setting (shell or a `.env` file next to `compose.yaml`) | Default | |
|---|---|---|
| `HOMEVIEW_PORT` | `8095` | port on the host |
| `HOMEVIEW_BIND` | `0.0.0.0` | set to `127.0.0.1` to keep it to this machine. Homeview has no login |

## Cloudflare features

The helper scripts run on your workstation with Python 3.10+. Put `SSH_HOST=docker` and your Cloudflare token in `deploy/site.env`
([permissions](SETUP.md#cloudflare-token-permissions)). From this folder, they then write to `docker/homeview.env` and restart the container:

```sh
python deploy/create_ro_token.py      # Cloudflare config checks
python deploy/deploy_scanner.py       # outside port scan
```

## Optional parts

Each is a Compose profile. Combine them: `docker compose --profile scan --profile tunnel up -d`.

**`scan`: weekly vulnerability scan.** Builds an image with pinned, checksum-checked Nuclei and templates. The first scan starts right away, then one
every 7 days. See the plan without sending anything:

```sh
docker compose --profile scan run --rm scan homeview-scan --dry-run
```

**`tunnel`: publish through Cloudflare.** Create the Access application for your hostname **first**, so the page is never open without a login.
Then create a tunnel, put its token in `docker/tunnel.env` as `TUNNEL_TOKEN=...`, start the profile, and route the hostname to `http://homeview:8095`.

**`paloalto`: firewall collector.** Copy `deploy/fw/firewall.env.example` to `docker/firewall.env` and fill it in.

**`attackmap`: location database for the Attack map tab.** Downloads DB-IP City Lite (about 60 MB) right away and refreshes it monthly.
The tab itself turns on with `LOKI_URL` in `docker/homeview.env` ([how](CONFIGURATION.md#attack-map)).

**`logins`: failed-login counter.** Listens for syslog on UDP 5514. Copy `deploy/logins/login-sources.example.json` to
`deploy/logins/login-sources.json`, edit it, and uncomment its line in `compose.yaml`. Docker may show every sender as the bridge address, so limit who can
reach the port in your firewall.

## Seeing hardware addresses

The new-device watch ([`lab.watch`](CONFIGURATION.md#watch-new-devices)) works in the default setup, but can only tell devices apart by IP address. On a Linux Docker host you can
put Homeview on the host's network instead. Create `compose.override.yaml` (needs Compose 2.24+):

```yaml
services:
  homeview:
    network_mode: host
    ports: !reset []
```

`HOMEVIEW_BIND` and `HOMEVIEW_PORT` then no longer apply; the page is on port 8095 of every address the host has. The tunnel reaches it as `http://host.docker.internal:8095` if you
give the `tunnel` service the same `extra_hosts` line that `homeview` has in `compose.yaml`.

## Control tool

```sh
docker compose exec homeview homeview-ctl status
docker compose exec homeview homeview-ctl portscan
docker compose exec homeview homeview-ctl test-alert
```

Updating: `git pull`, then `docker compose up -d --build` with the profiles you use.
