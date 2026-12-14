#!/usr/bin/env node
/*
 * Rundum-Test ohne zusätzliche Pakete.
 *
 * Startet das Forum mit leeren, temporären Ordnern, führt die Einrichtung durch,
 * schaltet alle Module ein, ruft alle erreichbaren Seiten auf und schickt die
 * Formulare zum Anlegen von Inhalten ab. Gemeldet werden Serverfehler (5xx),
 * "Database error"-Antworten und Fehlermeldungen im Server-Log.
 *
 *   npm test
 */
'use strict';

const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const PORT = 3900 + Math.floor(Math.random() * 90);
const BASE = `http://127.0.0.1:${PORT}`;
const MAX_PAGES = Number(process.env.SMOKE_MAX_PAGES || 600);

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rp-forum-test-'));
const dataDir = path.join(tmp, 'data');
const uploadDir = path.join(tmp, 'uploads');
fs.mkdirSync(uploadDir, { recursive: true });

const problems = [];
let serverLog = '';

// ---------- Hilfsfunktionen ----------

const jar = new Map();
function cookieHeader() {
  return [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
}
function storeCookies(res) {
  const list = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
  for (const c of list) {
    const [pair] = c.split(';');
    const idx = pair.indexOf('=');
    jar.set(pair.slice(0, idx).trim(), pair.slice(idx + 1).trim());
  }
}

async function request(method, url, body, headers = {}) {
  const res = await fetch(new URL(url, BASE), {
    method,
    body,
    redirect: 'manual',
    headers: { cookie: cookieHeader(), ...headers }
  });
  storeCookies(res);
  const text = await res.text();
  return { status: res.status, location: res.headers.get('location'), text, type: res.headers.get('content-type') || '' };
}

async function get(url) {
  let res = await request('GET', url);
  let hops = 0;
  while (res.status >= 300 && res.status < 400 && res.location && hops < 5) {
    const next = new URL(res.location, BASE);
    if (next.origin !== BASE) break;
    res = await request('GET', next.pathname + next.search);
    hops += 1;
  }
  return res;
}

function check(label, res) {
  if (res.status >= 500 || /^Database error/.test(res.text)) {
    problems.push(`${label} -> ${res.status} ${res.text.slice(0, 120).replace(/\s+/g, ' ')}`);
    return false;
  }
  return true;
}

function decode(str) {
  return String(str || '')
    .replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#39;/g, "'")
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>');
}

function attr(tag, name) {
  const m = tag.match(new RegExp(`\\s${name}\\s*=\\s*("([^"]*)"|'([^']*)')`, 'i'));
  return m ? decode(m[2] !== undefined ? m[2] : m[3]) : null;
}

function parseForms(html) {
  const forms = [];
  const re = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let m;
  while ((m = re.exec(html))) {
    const tag = `<form${m[1]}>`;
    const inner = m[2];
    const fields = [];
    const inputRe = /<(input|textarea|select)\b([^>]*)>([\s\S]*?<\/\1>)?/gi;
    let f;
    while ((f = inputRe.exec(inner))) {
      const kind = f[1].toLowerCase();
      const t = `<${kind}${f[2]}>`;
      const name = attr(t, 'name');
      if (!name || attr(t, 'form')) continue; // Felder mit form="…" gehören zu einem anderen Formular
      const field = { kind, name, type: (attr(t, 'type') || (kind === 'input' ? 'text' : kind)).toLowerCase(), value: attr(t, 'value'), required: /\srequired\b/i.test(t), checked: /\schecked\b/i.test(t), min: attr(t, 'min'), pattern: attr(t, 'pattern') };
      if (kind === 'textarea') field.value = decode((f[3] || '').replace(/<\/textarea>$/i, ''));
      if (kind === 'select') {
        const opts = [...(f[3] || '').matchAll(/<option\b([^>]*)>([^<]*)/gi)].map(o => ({ value: attr(`<o${o[1]}>`, 'value') ?? o[2].trim(), selected: /\sselected\b/i.test(o[1]) }));
        const sel = opts.find(o => o.selected) || opts.find(o => o.value !== '') || opts[0];
        field.value = sel ? sel.value : '';
      }
      fields.push(field);
    }
    forms.push({ action: attr(tag, 'action') || '', method: (attr(tag, 'method') || 'get').toLowerCase(), enctype: (attr(tag, 'enctype') || '').toLowerCase(), fields });
  }
  return forms;
}

const PNG = Buffer.from('89504e470d0a1a0a0000000d4948445200000001000000010806000000' +
  '1f15c4890000000d49444154789c6360000002000154a24f5d0000000049454e44ae426082', 'hex');

let counter = 0;
function fillValue(field) {
  counter += 1;
  const n = field.name.toLowerCase();
  if (field.value && field.type !== 'password' && field.type !== 'file') return field.value;
  if (field.type === 'email' || n.includes('email')) return `nutzer${counter}@example.com`;
  if (field.type === 'password' || n.includes('password')) return 'Testpasswort123';
  if (field.type === 'number' || field.type === 'range') return field.min || '1';
  if (field.type === 'date') return '2026-01-15';
  if (field.type === 'datetime-local') return '2027-01-15T18:00';
  if (field.type === 'time') return '18:00';
  if (field.type === 'url' || n.includes('url') || n.includes('link')) return 'https://example.com';
  if (field.type === 'color') return '#336699';
  if (n.includes('birth') || n.includes('geburt')) return '15.01.1990';
  if (n.includes('plate') || n.includes('kennzeichen')) return `LS-${100 + counter}`;
  // Kein Gameserver eintragen: Der Test soll ohne Netzwerkzugriff laufen.
  if (n.startsWith('game_server')) return '';
  if (n.includes('slug')) return `test-${counter}`;
  return `Testinhalt ${counter}`;
}

async function submit(form, label) {
  const url = new URL(form.action || '/', BASE);
  const multipart = form.enctype.includes('multipart') || form.fields.some(f => f.type === 'file');
  const fd = multipart ? new FormData() : new URLSearchParams();
  for (const field of form.fields) {
    if (field.type === 'submit' || field.type === 'button' || field.type === 'reset') continue;
    if ((field.type === 'checkbox' || field.type === 'radio') && !field.checked && !field.required) continue;
    if (field.type === 'file') {
      if (multipart && /avatar|logo|image|bild|attachment|banner/i.test(field.name)) {
        fd.append(field.name, new Blob([PNG], { type: 'image/png' }), 'test.png');
      }
      continue;
    }
    if (field.type === 'checkbox' || field.type === 'radio') { fd.append(field.name, field.value || 'on'); continue; }
    fd.append(field.name, fillValue(field));
  }
  const res = await request('POST', url.pathname + url.search, fd);
  check(`POST ${url.pathname} (${label})`, res);
  if (process.env.SMOKE_VERBOSE) {
    let flash = '';
    if (res.status >= 300 && res.status < 400 && res.location) {
      const follow = await request('GET', new URL(res.location, BASE).pathname);
      const m = follow.text.match(/class="alert (\w+)"[^>]*>([^<]{0,90})/);
      flash = m ? `[${m[1]}] ${m[2].trim()}` : '';
    } else if (res.status >= 400) {
      flash = res.text.slice(0, 90).replace(/\s+/g, ' ');
    }
    console.log(`${res.status} POST ${url.pathname} ${flash}`);
  }
  return res;
}

// Formulare, die nichts löschen oder abmelden.
const UNSAFE_ACTION = /(delete|loeschen|löschen|remove|entfernen|logout|purge|reset|ban\b|kick|disconnect|cancel|archive|leave|unregister|abmelden|revoke|transfer)/i;

// ---------- Ablauf ----------

async function waitForServer() {
  for (let i = 0; i < 60; i += 1) {
    try {
      const res = await fetch(`${BASE}/setup`, { redirect: 'manual' });
      if (res.status) return;
    } catch (_) { /* startet noch */ }
    await new Promise(r => setTimeout(r, 250));
  }
  throw new Error('Server startet nicht. Log:\n' + serverLog);
}

async function main() {
  const child = spawn(process.execPath, ['app.js'], {
    cwd: ROOT,
    env: { ...process.env, PORT: String(PORT), LISTEN_HOST: '127.0.0.1', NODE_ENV: 'test', DATA_DIR: dataDir, UPLOAD_DIR: uploadDir, SESSION_SECRET: 'smoke-test-secret-smoke-test-secret' },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  child.stdout.on('data', d => { serverLog += d; });
  child.stderr.on('data', d => { serverLog += d; });

  try {
    await waitForServer();

    // 1. Einrichtung
    let page = await get('/');
    if (!page.text.includes('action="/setup"')) throw new Error('Einrichtungsseite erscheint nicht.');
    const setupForm = parseForms(page.text).find(f => f.action === '/setup');
    const setupData = new URLSearchParams();
    setupForm.fields.forEach(f => setupData.append(f.name, f.value || ''));
    setupData.set('community_name', 'Test Stadt RP');
    setupData.set('community_description', 'Automatischer Test');
    setupData.set('name', 'Admin');
    setupData.set('email', 'admin@example.com');
    setupData.set('password', 'Testpasswort123');
    setupData.set('password_confirm', 'Testpasswort123');
    let res = await request('POST', '/setup', setupData);
    if (res.status !== 302) throw new Error(`Einrichtung fehlgeschlagen (${res.status}).`);

    // 2. Alle Module einschalten
    page = await get('/admin');
    const adminBase = new URL(page.location || '/admin', BASE).pathname.replace(/\/$/, '');
    page = await get('/admin/project/test-stadt-rp/settings');
    check('Einstellungen', page);
    for (const form of parseForms(page.text).filter(f => /-feature$/.test(f.action))) {
      const enable = form.fields.find(f => f.name === 'enable');
      if (enable && enable.value === '1') await submit(form, 'Modul einschalten');
    }

    // 3. Seiten aufrufen und Formulare zum Anlegen abschicken (zwei Runden)
    const visited = new Set();
    const submitted = new Set();
    for (let round = 0; round < 2; round += 1) {
      const queue = ['/', '/admin/project/test-stadt-rp', '/admin/project/test-stadt-rp/settings', '/konto'];
      const seenThisRound = new Set();
      while (queue.length && seenThisRound.size < MAX_PAGES) {
        const url = queue.shift();
        if (seenThisRound.has(url)) continue;
        seenThisRound.add(url);
        visited.add(url);
        const r = await get(url);
        if (!check(`GET ${url}`, r) || !r.type.includes('text/html')) continue;

        for (const m of r.text.matchAll(/href="([^"#]+)"/g)) {
          const href = decode(m[1]);
          let u;
          try { u = new URL(href, BASE + url); } catch (_) { continue; }
          if (u.origin !== BASE) continue;
          if (/^\/(uploads|css|js|img|images|fonts)\//.test(u.pathname) || /\.(css|js|png|jpe?g|gif|svg|ico|webp|pdf|zip)$/i.test(u.pathname)) continue;
          if (/logout|\/export|download/i.test(u.pathname)) continue;
          const key = u.pathname + u.search;
          if (!seenThisRound.has(key)) queue.push(key);
        }

        for (const form of parseForms(r.text)) {
          if (form.method !== 'post') continue;
          const action = new URL(form.action || url, BASE + url).pathname;
          if (UNSAFE_ACTION.test(action) || /-feature$/.test(action) || action === '/setup' || action === '/login' || action === '/register') continue;
          const key = `${action}|${form.fields.map(f => f.name).sort().join(',')}`;
          if (submitted.has(key)) continue;
          submitted.add(key);
          await submit({ ...form, action }, `Formular auf ${url}`);
        }
      }
    }

    // 4. Registrierung eines zweiten Kontos
    jar.clear();
    page = await get('/register');
    const regForm = parseForms(page.text).find(f => /\/register$/.test(f.action));
    if (regForm) await submit(regForm, 'Registrierung'); else problems.push('Registrierungsformular fehlt');
    page = await get('/');
    check('Startseite als neues Mitglied', page);

    const logErrors = serverLog.split('\n').filter(l => /Error|TypeError|ReferenceError|SQLITE_|Unhandled/.test(l) && !/DeprecationWarning/.test(l));
    logErrors.slice(0, 40).forEach(l => problems.push(`Log: ${l.trim().slice(0, 200)}`));

    console.log(`Seiten aufgerufen: ${visited.size}, Formulare abgeschickt: ${submitted.size}`);
  } finally {
    child.kill('SIGTERM');
    await new Promise(r => setTimeout(r, 300));
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  if (problems.length) {
    console.error(`\n${problems.length} Problem(e):`);
    [...new Set(problems)].forEach(p => console.error(' - ' + p));
    process.exit(1);
  }
  console.log('Alles in Ordnung.');
}

main().catch(err => {
  console.error(err.message || err);
  process.exit(1);
});
