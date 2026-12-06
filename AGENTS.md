# homelab-app

Code for the homelab web apps that feel like one app at `https://homelab.home.vinscak.net`, switched through one left-hand sidebar, while each stays its own service with its own image, data, worker and deploy. `homelab-app` itself is only a shell.

Stack files, Traefik routing (`proxy-int/dynamic/*.yml`) and the deploy workflow live in `kresov/homelab-docker` (`certs/certs.yml`, `ipam/ipam.yml`, `stackctl/stackctl.yml`, `homelab/homelab.yml`). Design and plan: `Homelab/Documentation/Development/Homelab-App/` in `kresov/homelab-skills`.

## Contents

| Folder | What it is | Image |
|---|---|---|
| `shell/` | The shell: Flask app, `apps.yml` registry, `static/shell.js`, `shell.css`, fonts, overview page | `127.0.0.1:5000/homelab-shell` |
| `stackctl/` | Docker stack control UI, served under `/docker` (from homelab-docker `stackctl/app`, history kept) | `127.0.0.1:5000/stackctl` |
| `certs/` | Certificate dashboard on step-ca, served under `/certs` (from `certs/app`, history kept) | `127.0.0.1:5000/certs` |
| `ipam/` | IP address management, served under `/ipam` (from `ipam/app`, history kept) | `127.0.0.1:5000/ipam` |

The shell owns `/` and `/shell/...`. Prefixes are exactly `/docker`, `/certs`, `/ipam`. No login.

## The menu contract

Each app builds one dict with `menu_payload() -> dict`. It embeds the dict in every page as `<script type="application/json" id="shell-menu">...</script>` and serves it at `GET <prefix>/api/menu` (no auth, never 500: if the DB fails, drop the badges and summary values). Pages embed the menu with `"summary": []` (stackctl also without badges); only `GET <prefix>/api/menu` fills the summary, so pages don't pay for the overview queries.

```json
{"app": "certs",
 "items": [{"group": null, "label": "Overview", "url": "/certs/", "icon": "home", "active": true,
            "badge": null, "badge_class": ""}],
 "settings": {"label": "Settings", "url": "/certs/settings", "icon": "gear", "active": false},
 "summary": [{"label": "Expiring", "value": 3, "level": "warn"}]}
```

`url` is built with `url_for`, so it carries the prefix. `active` is true for the item whose endpoint is `request.endpoint`. For `/api/menu` itself, nothing is active. `level` is one of `ok | warn | due | muted`. `settings` may be `null` (stackctl).

## The page skeleton

```html
<head> ... <meta name="app-root" content="{{ request.script_root }}">
  <link rel="stylesheet" href="/shell/shell.css"><script src="/shell/shell.js"></script>  <!-- sync: sets theme before paint -->
  <link rel="stylesheet" href="{{ url_for('static', filename='style.css') }}"> ...</head>
<body data-shell-app="certs">
  <script type="application/json" id="shell-menu">{{ shell_menu|tojson }}</script>
  <div class="shell"><aside id="shell-side"></aside><div class="shell-scrim" data-shell-close></div>
    <div class="main"><header class="topbar"><button class="icon-btn" data-shell-toggle aria-label="Menu">&#9776;</button> ...app's own crumbs, quick-find, job status...</header>
      <main class="page">...</main></div></div></body>
```

The topbar stays the app's own. The shell provides only the `data-shell-toggle` behaviour. `/shell/*` is served with `Cache-Control: no-cache` and an ETag. One dark/light key for every app: `localStorage["homelab-mode"]`. Session cookies: `certs_session` (path `/certs`), `ipam_session` (path `/ipam`).

## Build

On a docker-internal node, from the checkout at `/mnt/docker/src/homelab-app`:

```bash
docker build -t 127.0.0.1:5000/<image>:latest /mnt/docker/src/homelab-app/<dir>
```

Building and deploying (`docker stack deploy`, `docker service update`) needs Kreso's go-ahead.

## Tests

Use a venv outside the repo and install the folder's `requirements-dev.txt`.

- `certs/`: `cd certs && python -m pytest -q`
- `ipam/`: `cd ipam && python -m pytest -q`
- `stackctl/`: `cd stackctl && python -m pytest -q` (tests are added in the build)
- `shell/`: `cd shell && python -m pytest -q`, and `node --test tests/shell.test.mjs`

## Rules

- Never commit a secret, `.venv/`, `__pycache__/` or `*.db`. Stage files by name.
- Commits go straight to `main`; `git pull` first (`pull.ff=only`). Never force-push.
