# Setup with systemd

For a Linux host, VM or LXC with systemd and Python 3.10+. A small one is enough; the weekly vulnerability scan wants about 1 GB of free memory.
For containers, see [DOCKER.md](DOCKER.md).

The scripts run on your workstation (Windows, macOS or Linux) and reach the host over SSH as root. To install on the machine you are on, run them there as
root with `SSH_HOST=local`.

## 1. Install

```sh
cp deploy/site.env.example deploy/site.env       # set SSH_HOST
cp layout.example.json layout.json               # edit it, or draft one with tools/discover.py
python config.py                                 # check it
python deploy/deploy.py
```

Run `deploy.py` again after every change to the code or `layout.json`. Open `http://<host>:8095/`. The Attack surface tab fills in about a minute after a start.

Settings live on the host in `/etc/homeview/homeview.env`, which is created once and then left alone. Set Prometheus, Home Assistant and alerts there, then run
`systemctl restart homeview`.

## 2. Add what you want

| Part | How |
|---|---|
| Cloudflare config checks | `python deploy/create_ro_token.py` makes a read-only token and installs it |
| Outside port scan | `python deploy/deploy_scanner.py` deploys the Worker and a shared secret. Run it again to rotate the secret |
| Weekly vulnerability scan | `python deploy/install_nuclei.py --dry-run` installs it and prints the plan. `--run` starts a scan now |
| Alerts | [Configuration: alerts](CONFIGURATION.md#alerts). Test with `homeview-ctl test-alert` |
| Attack map | `LOKI_URL` in `homeview.env` and `ATTACK_MAP=yes` in `site.env`, then run `deploy.py` ([how](CONFIGURATION.md#attack-map)) |
| Palo Alto firewall | `PALO_ALTO_COLLECTOR=yes` in `site.env`, run `deploy.py`, then follow what it prints |
| Failed logins from syslog | `LOGIN_LISTENER=yes` in `site.env`; describe your devices in `deploy/logins/login-sources.json` ([how](CONFIGURATION.md#login-sources)) |
| VM and container lists | Copy `deploy/pve-guests-prom.py` to `/usr/local/bin/pve-guests-prom` on each Proxmox host, plus its `.service` and `.timer`. Needs node_exporter's textfile collector |
| Seerr accounts and sign-ins | Copy `deploy/seerr/seerr-watch.py` to `/usr/local/bin/seerr-watch` where Seerr's data lives, plus its units. Adjust the paths in the service file |

## 3. Publish it (optional)

Homeview has no login, so it must sit behind Cloudflare Access. With a dashboard-managed Cloudflare Tunnel that can reach the host, set `PUBLIC_HOST`,
`SERVICE_URL` and `ACCESS_EMAILS` (or `ACCESS_POLICY`) in `site.env`:

```sh
python deploy/publish_cloudflare.py              # shows the plan
python deploy/publish_cloudflare.py --apply
```

Two more helpers work the same way, showing the plan until you add `--apply`:

- `deploy/close_public_host.py app.example.com` takes a name off the internet and saves what it removed to `deploy/backups/`.
- `deploy/cf_security_headers.py app.example.com` adds missing browser security headers at Cloudflare's edge.

## Cloudflare token permissions

`CF_API_TOKEN` in `site.env` is only used from your workstation. Grant what the scripts you run need; names are as shown in the dashboard.

| Script | Permissions |
|---|---|
| `tools/discover.py` (public names) | Zone Read, DNS Read, Cloudflare Tunnel Read |
| `create_ro_token.py` | Account API Tokens Edit, Zone Read |
| `deploy_scanner.py` | Workers Scripts Edit |
| `publish_cloudflare.py` | Access: Apps and Policies Edit, Cloudflare Tunnel Edit, DNS Edit, Zone Read |
| `close_public_host.py` | Cloudflare Tunnel Edit, DNS Edit, Zone Read |
| `cf_security_headers.py` | Transform Rules Edit, Zone Read |

Use an account-owned token (Manage Account > Account API Tokens) for `create_ro_token.py`. If you'd rather not grant it, create a token by hand with the read
permissions listed at the top of that script, and put `CF_RO_TOKEN` and `CF_ACCOUNT_ID` in `homeview.env`.

## Day to day

On the host, as root:

```sh
homeview-ctl status                 # timers, newest scans, last alerts
homeview-ctl portscan               # outside check now
homeview-ctl portscan-diff          # what changed since the previous one
homeview-ctl vulnscan --dry-run     # targets and templates, sends nothing
homeview-ctl alerts --dry-run       # what would be pushed now
homeview-ctl devices                # who is on the network, new ones first
journalctl -u homeview -f
```

## Remove it

```sh
systemctl disable --now homeview homeview-fw.timer homeview-logins homeview-scan.timer
rm -rf /opt/homeview /etc/homeview /var/lib/homeview* /usr/local/bin/homeview-* /etc/systemd/system/homeview*
userdel homeview
```

In Cloudflare, delete the `homeview-scanner` Worker, the `homeview-readonly` token, and the Access app, route and DNS record if you published it.
