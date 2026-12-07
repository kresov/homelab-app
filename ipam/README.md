# IPAM

IP address management for the homelab, built to fit it rather than to be NetBox: aggregates, VLANs, prefixes, IP ranges, addresses, devices, VMs and interfaces. Data comes from `Homelab/Infrastructure/assets.md`, which stays the source of truth. The app adds reservations on top of it, and discovery (sweep, Proxmox API, gw-3600 ARP) says what's actually live. Flask + Postgres, `https://homelab.home.vinscak.net/ipam/` (the Swarm VIP 10.0.100.40). Design and plan are in homelab-skills: `Documentation/Development/IPAM/`.

- **Docs objects are read-only here.** Change them in assets.md and the hourly sync (or "Sync docs now") picks it up. App reservations show under *Not in docs yet*, each with a paste-ready table row. Once the row is in assets.md, the next sync merges the reservation into it.
- **Big or suspicious deletions are held.** If the parser skipped part of the file (a broken VLAN heading, an unreadable row) or more than 10 doc objects would disappear, the import updates everything else but deletes nothing. *Sources* shows what was held, with a button to apply it once you've checked the file.
- **Reservations can expire.** Give one a *hold until* date (form, or `hold_until` in the API). If the address still isn't in use after that day, it moves to the queue's *Stale* tab with *Extend 30 days* and *Release*. Marking it active, or the doc row adopting it, clears the hold.
- **Discovery never edits anything.** It writes observations, and the *Queue* shows what doesn't match: conflicts, live-but-unclaimed, and claimed-but-stale (7 days).
- **Quick-find** in the top bar takes an IP, a name, part of a DNS name or a MAC. **Shared on purpose** on a conflict accepts a deliberate double claim (proxmox-03 and esxi-03 taking turns on 10.0.10.13); a MAC that matches neither claim is still a conflict.
- **API:** NetBox-like JSON under `/api/` (the schema is at `/api/schema`). Reads are open. Writes need `Authorization: Token <ipam_api_token>`. Reserve the next free address in a prefix with `POST /api/ipam/prefixes/<id>/available-ips/`, and look up an IP, name or MAC with `GET /api/lookup?q=`.

## Before the first deploy (Kreso)

Each discovery source is optional. Create its secret as the word `unset` and the app runs without it, showing "not configured" on *Sources*.

### 1. Secrets

On a docker-internal manager. Type tokens at the prompt so they stay out of shell history:

```
openssl rand -base64 32 | tr -d '\n' | docker secret create ipam_db_password -
openssl rand -base64 48 | tr -d '\n' | docker secret create ipam_secret_key -
openssl rand -hex 32    | tr -d '\n' | docker secret create ipam_api_token -     # give this to agents that reserve IPs
read -rs T; printf %s "$T" | docker secret create ipam_github_token -;  unset T
read -rs T; printf %s "$T" | docker secret create ipam_proxmox_token -; unset T
read -rs T; printf %s "$T" | docker secret create ipam_gaia_password -; unset T
# a source you're not setting up yet:   printf unset | docker secret create ipam_gaia_password -
```

Swarm secrets can't be edited. To replace one later, `docker stack rm ipam`, then `docker secret rm` and create it again, then redeploy. The data is on the NFS volume, so nothing is lost.

### 2. GitHub token (assets.md)

A fine-grained personal access token: repository access *Only select repositories → kresov/homelab-skills*, permission *Contents: Read-only*, nothing else. Set an expiry and note it in TODO.md.

### 3. Proxmox token (read-only)

On proxmox-01, as root:

```
pveum user add ipam@pve --comment "ipam app, read-only"
pveum role add IPAMAudit --privs VM.Audit,Sys.Audit,VM.GuestAgent.Audit     # PVE 8: VM.Monitor instead of VM.GuestAgent.Audit
pveum acl modify / --users ipam@pve --roles IPAMAudit
pveum user token add ipam@pve ipam --privsep 0      # prints the secret once: that's ipam_proxmox_token
```

Done 2026-12-06 on the PVE 9.1 cluster (users are cluster-wide); the secret is in Infisical as `/API_Keys/PROXMOX_IPAM_TOKEN`. The token ID is `ipam@pve!ipam` (set in `ipam.yml`). Guest IPs come from the QEMU guest agent and the LXC interfaces. A VM without the agent shows its MAC and VLAN only.

### 4. gw-3600 ARP user (read-only)

In clish on gw-3600, as admin. The role needs `expert_api_arp`, which is what the Gaia REST API checks for `show-arp`; plain `arp` covers only clish and the portal. To list feature names, press TAB after `readonly-features`. Done 2026-12-06; the password is in Infisical as `/Passwords/GAIA_IPAM_PASSWORD`:

```
add rba role ipamRO domain-type System readonly-features arp,expert_api_arp
add user ipam uid 2100 homedir /home/ipam  # any free UID; never 0 (that is superuser)
set user ipam password                      # this is ipam_gaia_password
add rba user ipam roles ipamRO
add rba user ipam access-mechanisms Gaia-API  # the REST API is its own mechanism; without it login returns 401
save config
```

The user needs no CLI or Web-UI access. Without `expert_api_arp` the login works but `show-arp` returns `generic_err_no_permissions`. `show-arp` is the right command on R81.20 (first run: 82 entries).

### 5. Firewall rules on gw-3600

Source for all three: the docker-internal nodes `10.0.100.41`, `10.0.100.42`, `10.0.100.43`. Containers leave through the node's address.

| # | Destination | Service | Why |
|---|---|---|---|
| 1 | gw-3600 (10.0.100.1) | HTTPS (tcp/443) | Gaia REST API for the ARP table |
| 2 | proxmox-01 (10.0.10.11) | tcp/8006 | Proxmox API. Skip if VLAN 100 → VLAN 10 is already allowed |
| 3 | VLAN 10, 15, 20, 30, 50, 90, 110, 200 networks | ICMP echo + tcp/22,53,80,443,445,3389,8006,8080,8443 | Nightly sweep (03:00). Optional: without it, ARP and Proxmox still cover those VLANs, and a sweep that's refused just finds nothing |

Also needed: outbound HTTPS to `api.github.com`, which the nodes already have for image pulls.

### 6. Volumes, image, deploy

```
mkdir -p /mnt/docker/volumes/prod/ipam/postgres-data /mnt/docker/volumes/prod/ipam/backups
chown 10001 /mnt/docker/volumes/prod/ipam/backups
cd /mnt/docker/configs && git pull
(cd /mnt/docker/src/homelab-app && git pull)
docker build -t 127.0.0.1:5000/ipam:latest /mnt/docker/src/homelab-app/ipam && docker push 127.0.0.1:5000/ipam:latest
docker stack deploy -c ipam/ipam.yml ipam
docker exec -it $(docker ps -q -f name=ipam_web) flask sync-docs     # first import, don't wait for the hour
docker exec -it $(docker ps -q -f name=ipam_web) flask seed          # the Swarm VIP on docker-01/02/03
```

Traefik (`proxy-int`) routes `/ipam` through homelab-docker `proxy-int/dynamic/homelab.yml`; after a pull that changes `proxy-int/dynamic/`, touch a file there on the node running `proxy_traefik` (NFS gives no change events). The `homelab.home.vinscak.net` name already resolves to the VIP. Later updates: `docker service update --image 127.0.0.1:5000/ipam:latest ipam_web ipam_worker`.

## CLI

Run inside the web container: `docker exec -it $(docker ps -q -f name=ipam_web) flask <command>`.

| Command | What it does |
|---|---|
| `flask worker` | background loop (the worker service runs this) |
| `flask sync-docs [--force] [--allow-deletes] [--file F]` | import assets.md from GitHub (or a local file) |
| `flask collect arp\|proxmox\|sweep-servers\|sweep-all` | run one discovery source now |
| `flask send-digest [--dry-run] [--force]` | send (or print) the daily digest now |
| `flask seed` | add what assets.md doesn't hold: the Swarm VIP claims |
| `flask seed-demo` | development only: fixture data and fake observations in a local SQLite |

Each prints one summary line and exits non-zero on a failed job.

## Schedule (worker)

docs-sync hourly · ARP every 5 min · Proxmox every 10 min · sweep VLAN 100 hourly · sweep all 03:00 · `pg_dump` to `/backups` 03:30 (14 kept) · digest mail 07:30, only when something new needs a look (conflicts, unknown live addresses, stale or expired reservations, held deletions).

## Development

```
cd ipam
python -m venv .venv && .venv/Scripts/pip install -r requirements-dev.txt     # .venv/bin on Linux
.venv/Scripts/python -m pytest -q
FLASK_APP=wsgi.py .venv/Scripts/flask db upgrade && FLASK_APP=wsgi.py .venv/Scripts/flask seed-demo
FLASK_APP=wsgi.py .venv/Scripts/flask run
```

After changing a model, run `flask db migrate -m "<what>"` and commit the new file in `migrations/versions/`.
