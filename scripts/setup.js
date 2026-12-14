#!/usr/bin/env node
/*
 * Einrichtung ohne Browser, z. B. für automatische Installationen.
 * Legt über die laufende Installation die Community und das erste Admin-Konto an
 * (dieselben Prüfungen wie die Seite /setup).
 *
 *   RP_ADMIN_PASSWORD='…' node scripts/setup.js \
 *     --community "Meine Stadt RP" --name Admin --email admin@example.com
 *
 * Optionen:
 *   --url <adresse>        Adresse des laufenden Forums (Standard: http://127.0.0.1:$PORT bzw. :3000)
 *   --community <name>     Name der Community (Pflicht)
 *   --description <text>   Kurzbeschreibung (optional)
 *   --name <name>          Name des Admin-Kontos (Standard: Admin)
 *   --email <adresse>      E-Mail des Admin-Kontos (Pflicht)
 *   --password <passwort>  Passwort (besser über RP_ADMIN_PASSWORD, dann taucht es nicht in der Prozessliste auf)
 *   --wait <sekunden>      So lange auf den Start des Forums warten (Standard: 60)
 *
 * Exit-Codes: 0 = eingerichtet oder war schon eingerichtet, 1 = Fehler.
 */
'use strict';

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const key = argv[i];
    if (!key.startsWith('--')) continue;
    out[key.slice(2)] = argv[i + 1];
    i += 1;
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));
const base = (args.url || `http://127.0.0.1:${process.env.PORT || 3000}`).replace(/\/$/, '');
const community = String(args.community || '').trim();
const email = String(args.email || '').trim();
const name = String(args.name || 'Admin').trim();
const password = String(process.env.RP_ADMIN_PASSWORD || args.password || '');
// Mit NODE_ENV=production setzt das Forum Sitzungs-Cookies nur über HTTPS. Lokal sagen wir ihm,
// dass die Anfrage über HTTPS kam (wie ein Reverse-Proxy es tut).
const PROXY_HEADERS = { 'x-forwarded-proto': 'https' };
const waitSeconds = Math.max(0, Number(args.wait || 60));

function fail(message) {
  console.error(`Einrichtung fehlgeschlagen: ${message}`);
  process.exit(1);
}

if (!community || !email || !password) {
  fail('--community, --email und ein Passwort (RP_ADMIN_PASSWORD oder --password) sind Pflicht.');
}

async function waitForForum() {
  const deadline = Date.now() + waitSeconds * 1000;
  for (;;) {
    try {
      return await fetch(`${base}/setup`, { redirect: 'manual', headers: PROXY_HEADERS });
    } catch (err) {
      if (Date.now() > deadline) fail(`Forum unter ${base} nicht erreichbar (${err.cause ? err.cause.code : err.message}).`);
      await new Promise(resolve => setTimeout(resolve, 1000));
    }
  }
}

async function main() {
  const page = await waitForForum();
  if (page.status >= 300 && page.status < 400) {
    console.log('Das Forum ist bereits eingerichtet. Nichts zu tun.');
    return;
  }
  if (page.status !== 200) fail(`Unerwartete Antwort von /setup (${page.status}).`);

  const html = await page.text();
  const tokenMatch = html.match(/name="_csrf" value="([^"]+)"/);
  if (!tokenMatch) fail('Sicherheits-Token auf /setup nicht gefunden.');
  const cookies = (typeof page.headers.getSetCookie === 'function' ? page.headers.getSetCookie() : [])
    .map(c => c.split(';')[0]).join('; ');

  const body = new URLSearchParams({
    _csrf: tokenMatch[1],
    community_name: community,
    community_description: String(args.description || ''),
    name,
    email,
    password,
    password_confirm: password
  });
  const res = await fetch(`${base}/setup`, {
    method: 'POST',
    redirect: 'manual',
    headers: { ...PROXY_HEADERS, cookie: cookies, 'content-type': 'application/x-www-form-urlencoded' },
    body
  });
  if (res.status >= 300 && res.status < 400) {
    console.log(`Eingerichtet: Community „${community}“, Admin ${email}. Verwaltung unter ${base}/admin`);
    return;
  }
  const text = await res.text();
  const alert = text.match(/class="alert [a-z]+">([^<]+)/);
  fail(alert ? alert[1].trim() : `Antwort ${res.status}`);
}

main().catch(err => fail(err.message || String(err)));
