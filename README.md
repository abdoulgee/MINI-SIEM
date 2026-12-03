# mini-siem

A small, real Security Information and Event Management (SIEM) console for a Linux host, built with Python and Flask.

It reads real security events from the machine it runs on and from devices that forward logs to it, detects attacks with tunable rules, responds by blocking the source (in the app or at the firewall), and gives you a console to investigate and close alerts. There's no simulated traffic: every event on screen happened. (An optional [demo mode](#demo-mode) loads a sample dataset into a separate database, which is how the screenshots below were made.)

![Overview](screenshots/overview.png)

---

## What it watches

| Source | What it collects | Needs |
| --- | --- | --- |
| **System journal** | sshd logins and failures, sudo commands and failures, su, desktop (GDM) logins, user/group changes, firewalld drop logs | systemd; user in `wheel`, `adm` or `systemd-journal` (or root) |
| **Decoy sensors** | Every connection to ports nothing legitimate uses (default 2121, 2222, 2323, 5901, 8081, 9201), with the first bytes the client sent | nothing |
| **Socket monitor** | Listening ports and live connections from `/proc/net`; flags new services exposed to the network | Linux |
| **Syslog receiver** | Logs forwarded by routers, NAS boxes, firewalls and other servers (UDP and TCP, RFC 3164 / 5424) | port 5514 reachable |
| **Log files** | Tails nginx/Apache access logs and syslog-format files, survives rotation | read access to the file |
| **HTTP ingest API** | JSON or text events from your own scripts and tools, token-protected | — |
| **Console sign-ins** | Successful and failed sign-ins to mini-siem itself | — |

## Detection rules

All rules can be switched on and off, and their thresholds, windows and severities tuned in **Settings**.

| Rule | Fires when |
| --- | --- |
| Authentication brute force | ≥ 5 failed logins from one IP in 5 min (SSH or forwarded services) |
| Port scan | One IP touches ≥ 3 decoy ports (or is dropped by the firewall on ≥ 3 ports) in 2 min |
| Decoy port probed | Any connection to a decoy port |
| Login after failed attempts | A login **to the same service** succeeds from an IP that just failed ≥ 3 times (critical) |
| Local authentication failures | ≥ 3 failed sudo / su / desktop logins for one account in 5 min |
| Privilege escalation denied | A user not in sudoers tries sudo |
| Account change | A user or group is created, deleted or modified, a password is changed, or someone joins `wheel` |
| New exposed service | A new TCP listener appears on a non-loopback address |
| Web scanning | ≥ 20 HTTP 4xx responses for one IP in 2 min |
| Web attack pattern | Path traversal, SQL injection, XSS, secrets probing (`/.env`, `/.git/`), Log4Shell, command injection, known scanner tools |
| Console brute force | ≥ 5 failed sign-ins to this console from one IP in 5 min |

While an alert is open, new matching events are attached to it as evidence instead of raising duplicates.

## Response

- **Auto-block**: the rules ticked in Settings block the source IP automatically (default 1 hour).
- **App-level enforcement** (default, no root): blocked IPs can't sign in to the console and are cut off by the decoy sensors.
- **firewalld enforcement**: blocked IPs are rejected by the host firewall with a runtime rich rule. Needs root; rules are re-applied at start-up and removed when a block expires or is lifted.
- **Allowlist**: IPs and CIDR ranges that are never blocked (default: loopback). Add your own admin workstation.

## The console

- **Overview**: threat level, key figures, activity chart, open alerts, top source IPs, targeted ports, source health.
- **Alerts**: filter by status, severity and rule; acknowledge, resolve or reopen in bulk; detail drawer with evidence, notes and one-click block.
- **Events**: full-text search, filters, expandable raw records, CSV export, "new events" indicator.
- **IP investigation**: everything known about an address, including usernames tried, ports touched, alerts, reverse DNS, block/unblock.
- **Network**: exposed services and live connections, with process names.
- **Blocklist**: active blocks, manual blocking, allowlist editor.
- **Data sources**: health of each collector, configuration, copy-paste forwarding instructions, ingest token.
- **Settings**: rules, response, retention, password, desktop notifications, audit log of every admin action.

### Screenshots

All screenshots come from the [demo dataset](#demo-mode). Every address in it is from the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) or private LAN space.

| | |
|---|---|
| **Alerts**: triage queue, most severe first<br>![Alerts](screenshots/alerts.png) | **Alert detail**: evidence, notes and one-click block<br>![Alert detail](screenshots/alert-detail.png) |
| **Events**: search, filters and expandable records<br>![Events](screenshots/events.png) | **IP investigation**: everything known about one address<br>![IP investigation](screenshots/ip-investigation.png) |
| **Network**: exposed services and live connections<br>![Network](screenshots/network.png) | **Blocklist**: active blocks, manual blocking, allowlist<br>![Blocklist](screenshots/blocklist.png) |
| **Data sources**: collector health and forwarding setup<br>![Data sources](screenshots/sources.png) | **Settings**: rules, response and audit log<br>![Settings](screenshots/settings.png) |
| **Sign in**<br>![Sign in](screenshots/login.png) | |

---

## Install and run

```
git clone https://github.com/Rahul-Cyberr/mini-siem.git
cd mini-siem
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000 and sign in with `admin` / `admin123`, then change the password in **Settings**.

The database (`database/mini_siem.db`) is created on first start. On its first run the journal collector reads the last 24 hours, so you see real history immediately; after that it resumes from where it stopped.

### Run with firewall enforcement

```
sudo .venv/bin/python app.py
```

Then pick **firewalld** under Settings → Active response. Running as root also shows process names for every socket on the Network page. Start it the same way each time: a database created by root can't be written by a normal user.

### Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `SIEM_HOST` | `127.0.0.1` | Console listen address. Use `0.0.0.0` to reach it from other machines |
| `SIEM_PORT` | `5000` | Console port |
| `SIEM_DB` | `database/mini_siem.db` | Database path |
| `SIEM_USER` / `SIEM_PASSWORD` | `admin` / `admin123` on first run | Setting `SIEM_PASSWORD` always resets that user's password (account recovery) |
| `SIEM_LOG_LEVEL` | `INFO` | Server log verbosity |

Everything else (sources, ports, rules, response, retention) is set in the console and stored in the database.

### Forward logs from another machine

```
echo '*.* @@<this-host-ip>:5514' | sudo tee /etc/rsyslog.d/90-mini-siem.conf
sudo systemctl restart rsyslog
```

### Send events from scripts

```
curl -X POST http://127.0.0.1:5000/api/ingest \
  -H "Authorization: Bearer <token from Data sources>" \
  -H "Content-Type: application/json" \
  -d '{"message":"backup job failed","program":"backup","severity":"medium"}'
```

Lines from known programs (for example `{"program":"sshd","message":"Failed password for root from 203.0.113.5 port 4242 ssh2"}`) are parsed and feed the detection rules.

### See it work

From another machine on your network:

```
nmap -p 2121,2222,2323,5901,8081,9201 <this-host-ip>     # port scan + decoy alerts, source auto-blocked
ssh nosuchuser@<this-host-ip>                              # repeat 5 times: brute-force alert
```

### Demo mode

To look around without waiting for real attacks, build the sample dataset and start the app against it:

```
python -m siem.demo --db database/demo.db
SIEM_DEMO=1 SIEM_DB=database/demo.db python app.py
```

Sign in as `analyst` / `demo-password`. The dataset covers seven days of a small web server (`web-01`): normal web traffic, an admin's SSH and sudo use, router syslog and nightly backups, plus these incidents:

- an SSH brute force in two waves, auto-blocked;
- a port scan across the decoy ports;
- web attacks (path traversal, SQL injection, `.env` probing) followed by web scanning;
- a successful SSH login as `deploy` after failed attempts, followed by a new `sysupdate` account added to `wheel`;
- a new service on tcp/8000, decoy probes, a console brute force, and sudo typos.

Every event goes through the real detection engine, so the alerts and blocks are what mini-siem itself raised from that data. In demo mode no collectors run and nothing on the host is touched; the sidebar shows a "Demo data" badge. Run `python -m siem.demo` again at any time to rebuild it with fresh timestamps.

## Tests

```
python -m unittest discover -s tests -v
```

The tests cover the parsers (using real journal message formats), every detection rule, alert de-duplication, the allowlist and blocking. They use a throwaway database.

## Security notes

- The console listens on localhost by default. If you expose it, change the password first and put it behind TLS.
- Sign-in, CSRF tokens on every change, HTTP-only SameSite session cookies, hashed passwords, and an audit log.
- Decoy ports and the syslog listener bind to all interfaces by default. Fedora Workstation's firewall allows inbound 1025–65535, so they are reachable from your LAN, which is the point. Change the listen addresses on the Data sources page if you don't want that.

## Project layout

```
app.py                  Flask app, API and pages
siem/db.py              SQLite schema, settings, audit log
siem/parsers.py         journal / syslog / web log parsers
siem/detection.py       detection rules and alert de-duplication
siem/response.py        blocking, firewalld, allowlist, expiry and retention
siem/services.py        starts and supervises the collectors
siem/demo.py            demo dataset builder (python -m siem.demo)
siem/collectors/        journal, syslog, decoy sensors, socket monitor, file tailing
static/app.js           single-page console
tests/test_core.py      unit tests
screenshots/            README images, captured from demo mode
```
# MINI-SIEM
