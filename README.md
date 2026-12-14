# RP Forum

**Das Forum für Roleplay-Communities, selbst gehostet und kostenlos.**

RP Forum vereint Forum, Spieler-Meldungen, Akten, Fahrzeug-Anmeldung, Bewerbungen, Einsatzberichte, Server-Status und mehr in einer Anwendung. Jede Installation gehört genau einer Community. Alle Module sind kostenlos und lassen sich einzeln ein- und ausschalten.

[English version](README.en.md)

---

## Funktionen

**Forum**
- Kategorien mit Unterbereichen, Threads, Antworten und angepinnte Haupt-Threads
- Rollen mit fein einstellbaren Rechten, Account-Bestätigung durch das Team
- Mitgliederprofile mit Avatar, Bio und Discord-Name; optional Discord-Konto verknüpfen
- Design-Editor: Farben, Schriften, Banner, Logo, Favicon, Startseiten-Blöcke und eigenes CSS

**Module** (jeweils ein- und ausschaltbar)
- **Spieler-Meldungen** mit Bildern und Videos, Antworten und Status
- **Akten / Strafen** mit Bußgeldkatalog und Strafbescheid als PDF
- **Fahrzeug-Anmeldung** mit Freigabe, HU-Terminen und Fahrzeugtypen
- **Einsatzberichte** mit Bildern
- **Bewerbungsportal**
- **Feature Requests** mit Abstimmung und Kommentaren
- **Dokumentation** (eigene Wiki-Seiten der Community)
- **Server-Status** mit Spielerzahl und Verlauf (FiveM/RedM, Minecraft, Rust, Source-Spiele, ARK, Valheim)
- **Umfragen**, **Event-Kalender**, **Auto-Moderation** und **Statistiken**

**Betrieb**
- Eine Datei als Datenbank (SQLite), keine weiteren Dienste nötig
- Speichergrenze pro Community einstellbar
- Schutz vor CSRF, Rate-Limits, sichere Uploads (Dateityp-Prüfung, Zugriffsrechte)

## Voraussetzungen

- **Node.js 20.6** oder neuer
- Linux, macOS oder Windows; für den Betrieb empfohlen: Linux-Server mit Reverse-Proxy (nginx, Caddy oder Traefik) für HTTPS
- Alternativ: **Docker** mit Docker Compose

## Installation mit Docker (empfohlen)

```bash
git clone https://github.com/nexorahost/rp-forum.git
cd rp-forum
cp .env.example .env
docker compose up -d --build
```

Das Forum läuft danach auf `http://127.0.0.1:3000`. Richte davor einen Reverse-Proxy mit HTTPS ein (siehe unten) und rufe dann deine Domain auf.

Daten und Uploads liegen in den Docker-Volumes `forum-data` und `forum-uploads`.

## Installation ohne Docker

```bash
git clone https://github.com/nexorahost/rp-forum.git
cd rp-forum
npm ci --omit=dev
cp .env.example .env
node --env-file=.env app.js
```

Für den Dauerbetrieb eignet sich ein systemd-Dienst oder [pm2](https://pm2.keymetrics.io/). Beispiel für systemd (`/etc/systemd/system/rp-forum.service`):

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

## Ersteinrichtung

Beim ersten Aufruf öffnet sich die Einrichtung unter `/setup`. Dort legst du den Namen deiner Community und das erste Admin-Konto an. Danach ist die Seite gesperrt.

> **Wichtig:** Führe die Einrichtung direkt nach dem Start durch. Bis dahin kann jede Person, die die Adresse kennt, das Admin-Konto anlegen.

Die Verwaltung findest du anschließend unter `/admin`. Module schaltest du unter **Einstellungen → Module** ein.

**Einrichtung ohne Browser** (z. B. für automatische Installationen), während das Forum läuft:

```bash
RP_ADMIN_PASSWORD='sicheres-passwort' node scripts/setup.js \
  --community "Meine Stadt RP" --name Admin --email admin@example.com
```

## HTTPS mit Reverse-Proxy

Mit `NODE_ENV=production` setzt das Forum sichere Cookies. Es muss dann über HTTPS erreichbar sein.

**Caddy** (holt das Zertifikat automatisch):

```
forum.example.com {
    reverse_proxy 127.0.0.1:3000
}
```

**nginx** (Zertifikat z. B. mit certbot):

```nginx
server {
    listen 443 ssl http2;
    server_name forum.example.com;
    # ssl_certificate ... / ssl_certificate_key ...

    client_max_body_size 110m;  # Uploads in Meldungen (Videos) erlauben

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

## Einstellungen

Alle Einstellungen stehen in `.env` (Vorlage: [.env.example](.env.example)).

| Variable | Bedeutung | Standard |
|---|---|---|
| `PORT` | Port des Forums | `3000` |
| `LISTEN_HOST` | Adresse, auf der das Forum lauscht | `127.0.0.1` |
| `NODE_ENV` | `production` für sichere Cookies (HTTPS nötig) | – |
| `TRUST_PROXY` | `1`, wenn ein Reverse-Proxy davor steht | bei `production` an |
| `SESSION_SECRET` | Schlüssel für Sitzungen; leer = wird automatisch erzeugt | – |
| `STORAGE_LIMIT_MB` | Speichergrenze der Community in MB | `10240` |
| `DATA_DIR` | Ordner für Datenbank und Sitzungen | `./data` |
| `UPLOAD_DIR` | Ordner für hochgeladene Dateien | `./uploads` |
| `FORUM_PROJECT_SLUG` | Nur bei mehreren Communities in einer Datenbank: welche angezeigt wird | erste |
| `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`, `DISCORD_REDIRECT_URI` | Optional: Discord-Konto verknüpfen | – |

## Backup

Sichere regelmäßig diese beiden Ordner:

- `data/` mit Datenbank (`forum.db`), Sitzungen und dem Sitzungsschlüssel
- `uploads/` mit Bildern und Videos

Bei Docker sind das die Volumes `forum-data` und `forum-uploads`. Für ein konsistentes Backup der Datenbank im laufenden Betrieb:

```bash
sqlite3 data/forum.db ".backup 'backup-forum.db'"
```

## Update

```bash
git pull
npm ci --omit=dev        # ohne Docker
# oder
docker compose up -d --build
```

Neue Datenbankspalten legt das Forum beim Start selbst an.

## Entwicklung und Test

```bash
npm install
npm test
```

`npm test` startet das Forum mit leeren Testdaten, führt die Einrichtung durch, schaltet alle Module ein, ruft alle Seiten auf und schickt die Formulare ab. Gemeldet werden Serverfehler und Datenbankfehler.

Hinweis zu `npm audit`: Die verbleibenden Meldungen betreffen nur das Installationswerkzeug von `sqlite3` (node-gyp, tar), nicht das laufende Forum.

## Lizenz

[GNU AGPL-3.0](LICENSE). Du darfst RP Forum frei nutzen, verändern und weitergeben. Wenn du eine veränderte Version öffentlich als Dienst betreibst, musst du deren Quellcode ebenfalls unter der AGPL bereitstellen.

---

Entwickelt von [NexoraHost](https://nexorahost.com). Fragen, Fehler und Ideen gerne als [Issue](https://github.com/nexorahost/rp-forum/issues).
