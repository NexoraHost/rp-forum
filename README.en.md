# RP Forum

**The forum for roleplay communities. Self-hosted and free.**

RP Forum combines a forum, player reports, criminal records, vehicle registration, applications, operation reports, server status and more in one application. Each installation belongs to exactly one community. Every module is free and can be switched on or off individually.

The user interface is currently in German.

[Deutsche Version](README.md)

---

## Features

**Forum**
- Categories with sub-sections, threads, replies and pinned main threads
- Roles with fine-grained permissions; optional account approval by the team
- Member profiles with avatar, bio and Discord name; optional Discord account linking
- Design editor: colours, fonts, banner, logo, favicon, home page blocks and custom CSS

**Modules** (each can be switched on or off)
- **Player reports** with images and videos, replies and status
- **Records / penalties** with a fine catalogue and PDF penalty notices
- **Vehicle registration** with approval, inspection dates and vehicle types
- **Operation reports** with images
- **Application portal**
- **Feature requests** with voting and comments
- **Documentation** (the community's own wiki pages)
- **Server status** with player count and history (FiveM/RedM, Minecraft, Rust, Source games, ARK, Valheim)
- **Polls**, **event calendar**, **auto-moderation** and **statistics**

**Operations**
- A single file as the database (SQLite); no other services needed
- Adjustable storage limit per community
- CSRF protection, rate limits, safe uploads (file type checks, access control)

## Requirements

- **Node.js 20.6** or newer
- Linux, macOS or Windows; recommended for production: a Linux server with a reverse proxy (nginx, Caddy or Traefik) for HTTPS
- Alternatively: **Docker** with Docker Compose

## Installation with Docker (recommended)

```bash
git clone https://github.com/nexorahost/rp-forum.git
cd rp-forum
cp .env.example .env
docker compose up -d --build
```

The forum now runs on `http://127.0.0.1:3000`. Put a reverse proxy with HTTPS in front of it (see below), then open your domain.

Data and uploads are stored in the Docker volumes `forum-data` and `forum-uploads`.

## Installation without Docker

```bash
git clone https://github.com/nexorahost/rp-forum.git
cd rp-forum
npm ci --omit=dev
cp .env.example .env
node --env-file=.env app.js
```

For permanent operation use a systemd service or [pm2](https://pm2.keymetrics.io/). Example systemd unit (`/etc/systemd/system/rp-forum.service`):

```ini
[Unit]
Description=RP Forum
After=network.target

[Service]
WorkingDirectory=/opt/rp-forum
ExecStart=/usr/bin/node --env-file=.env app.js
Restart=always
User=rpforum

[Install]
WantedBy=multi-user.target
```

## First-time setup

On first access the setup page opens at `/setup`. Enter your community's name and create the first admin account. The page is locked afterwards.

> **Important:** Complete the setup right after starting the forum. Until then, anyone who knows the address can create the admin account.

The administration is available at `/admin`. Switch modules on under **Einstellungen → Module** (Settings → Modules).

**Setup without a browser** (e.g. for automated installs), while the forum is running:

```bash
RP_ADMIN_PASSWORD='a-strong-password' node scripts/setup.js \
  --community "My City RP" --name Admin --email admin@example.com
```

## HTTPS with a reverse proxy

With `NODE_ENV=production` the forum sets secure cookies, so it must be reachable via HTTPS.

**Caddy** (obtains the certificate automatically):

```
forum.example.com {
    reverse_proxy 127.0.0.1:3000
}
```

**nginx** (certificate e.g. via certbot):

```nginx
server {
    listen 443 ssl http2;
    server_name forum.example.com;
    # ssl_certificate ... / ssl_certificate_key ...

    client_max_body_size 110m;  # allow video uploads in reports

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

## Configuration

All settings live in `.env` (template: [.env.example](.env.example)).

| Variable | Meaning | Default |
|---|---|---|
| `PORT` | Port the forum listens on | `3000` |
| `LISTEN_HOST` | Address the forum listens on | `127.0.0.1` |
| `NODE_ENV` | `production` for secure cookies (requires HTTPS) | – |
| `TRUST_PROXY` | `1` if a reverse proxy sits in front | on with `production` |
| `SESSION_SECRET` | Session key; empty = generated automatically | – |
| `STORAGE_LIMIT_MB` | Storage limit of the community in MB | `10240` |
| `DATA_DIR` | Folder for database and sessions | `./data` |
| `UPLOAD_DIR` | Folder for uploaded files | `./uploads` |
| `FORUM_PROJECT_SLUG` | Only with several communities in one database: which one is shown | first |
| `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`, `DISCORD_REDIRECT_URI` | Optional: Discord account linking | – |

## Backup

Back up these two folders regularly:

- `data/` with the database (`forum.db`), sessions and the session key
- `uploads/` with images and videos

With Docker these are the volumes `forum-data` and `forum-uploads`. For a consistent backup of the running database:

```bash
sqlite3 data/forum.db ".backup 'backup-forum.db'"
```

## Updating

```bash
git pull
npm ci --omit=dev        # without Docker
# or
docker compose up -d --build
```

The forum adds new database columns itself on start.

## Development and tests

```bash
npm install
npm test
```

`npm test` starts the forum with empty test data, runs the setup, enables all modules, opens every page and submits the forms. It reports server errors and database errors.

Note on `npm audit`: the remaining findings only concern the install-time tooling of `sqlite3` (node-gyp, tar), not the running forum.

## License

[GNU AGPL-3.0](LICENSE). You may use, modify and share RP Forum freely. If you run a modified version as a public service, you must publish its source code under the AGPL as well.

---

Developed by [NexoraHost](https://nexorahost.com). Questions, bugs and ideas are welcome as an [issue](https://github.com/nexorahost/rp-forum/issues).
