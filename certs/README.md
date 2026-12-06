# Certs

Certificate inventory for the homelab: reads step-ca's database, scans VLAN 100 for TLS endpoints, lets you import certificates, issues certificates from step-ca, and sends a daily expiry digest. Flask + Postgres, `https://homelab.home.vinscak.net/certs/`. Design: `Documentation/Development/Certs/2026-12-05-certs-app-design.md` (homelab-skills repo).

## Build and deploy

The stack is `certs/certs.yml` in homelab-docker (stack name `certs`, docker-internal cluster). Header comments in that file list the secrets and volumes to prepare. Deploying needs Kreso's go-ahead; step-ca Phase B must be done first or the app runs in scan and import mode only.

```
docker build -t 127.0.0.1:5000/certs:latest /mnt/docker/src/homelab-app/certs && docker push 127.0.0.1:5000/certs:latest
docker stack deploy -c /mnt/docker/configs/certs/certs.yml certs
docker service update --image 127.0.0.1:5000/certs:latest certs_web certs_worker   # later updates
```

Routing: homelab-docker `proxy-int/dynamic/certs.yml`. Tests: `cd certs && python -m pytest -q` (from the repo root).

## CLI

Run inside the web container: `docker exec -it $(docker ps -q -f name=certs_web) flask <command>`.

| Command | What it does |
|---|---|
| `flask worker` | background loop (the worker service runs this) |
| `flask sync-stepca` | read step-ca's database into the inventory |
| `flask scan [--target ID] [--host HOST:PORT] [--kind hosts\|sweep]` | scan now |
| `flask send-digest [--dry-run] [--force]` | send (or print) the expiry digest |
| `flask import-cert FILE [--password-file F]` | import PEM, DER or .p12 certificates |
| `flask seed-targets` | insert the default scan targets |

Each prints one summary line and exits non-zero on a failed job.

## Postgres tests

`tests/test_postgres.py` (marker `postgres`) covers what SQLite can't: `flask db upgrade` on an empty database, the worker's advisory lock, and the one-time Issue nonce under two concurrent consumers. They are skipped unless `CERTS_TEST_PG_URL` is set. The fixture drops and recreates the `public` schema, so point it only at a throwaway database whose name contains `test`. Run them in Phase E against a disposable Postgres 16:

```
docker run -d --rm --name certs-pg-test -e POSTGRES_USER=certs -e POSTGRES_PASSWORD=pw -e POSTGRES_DB=certs_test -p 55432:5432 postgres:16
cd certs
CERTS_TEST_PG_URL=postgresql+psycopg://certs:pw@127.0.0.1:55432/certs_test .venv/bin/python -m pytest -q -m postgres
docker stop certs-pg-test
```

The normal `pytest -q` run skips them (3 skipped).
