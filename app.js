const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const path = require('path');
const multer = require('multer');
const sanitizeHtml = require('sanitize-html');
const fs = require('fs');
const crypto = require('crypto');
const { spawn } = require('child_process');
const https = require('https');
const { queryGameServer, normalizeGameType, GAME_TYPE_LABELS, validatePublicOutboundHostSync } = require('./lib/game-server-query');
const { assertPublicOutboundHost } = require('./lib/outbound-host-guard');
const { getStatusDashboard, performServerStatusCheck, startServerMonitoringLoop, STATUS_LABELS } = require('./lib/server-monitor');
const { provisionProjectSetup } = require('./lib/project-provision');
const {
  ensureCommunityModulesSchema,
  registerCommunityModules,
  runAutoModCheck,
  communityDeleteStatements,
  pollsFeatureEnabled,
  eventsFeatureEnabled,
  automodFeatureEnabled,
  statsFeatureEnabled,
  getProjectPollsPath,
  getProjectEventsPath
} = require('./lib/community-modules');
const {
  ensureMemberProfileSchema,
  registerMemberProfileRoutes,
  attachAccountLocals
} = require('./lib/member-profiles');
const {
  buildStrafbescheidPdfBuffer,
  strafbescheidDownloadName,
  normalizeStrafbescheidTemplate,
  resolveStrafbescheidTemplate,
  DEFAULT_TEMPLATE: DEFAULT_STRAFBESCHEID_TEMPLATE,
  TEMPLATE_LIMITS: STRAFBESCHEID_TEMPLATE_LIMITS,
  TEMPLATE_PLACEHOLDERS: STRAFBESCHEID_TEMPLATE_PLACEHOLDERS,
  RP_DISCLAIMER_HEADLINE,
  RP_DISCLAIMER_BODY
} = require('./lib/strafbescheid-pdf');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');

const app = express();
const isProduction = process.env.NODE_ENV === 'production';
const BCRYPT_ROUNDS = 12;
if (isProduction || process.env.TRUST_PROXY === '1') {
  app.set('trust proxy', 1);
}

// Speicherorte; per Umgebungsvariable änderbar (z. B. für Docker-Volumes oder Tests).
const dataDir = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const uploadDir = path.resolve(process.env.UPLOAD_DIR || path.join(__dirname, 'uploads'));
if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });

const ALLOWED_IMAGE_TYPES = new Set(['image/jpeg', 'image/png', 'image/gif', 'image/webp']);
const ALLOWED_REPORT_TYPES = new Set(['image/jpeg', 'image/png', 'image/gif', 'image/webp', 'video/mp4', 'video/webm']);
const UPLOAD_MIME_BY_EXT = {
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.png': 'image/png',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.mp4': 'video/mp4',
  '.webm': 'video/webm'
};
const ALLOWED_UPLOAD_EXTENSIONS = new Set(Object.keys(UPLOAD_MIME_BY_EXT));

function hashUserPassword(password) {
  return bcrypt.hash(password, BCRYPT_ROUNDS);
}

function isSafeUploadFilename(filename) {
  if (!filename || typeof filename !== 'string') return false;
  const basename = path.basename(filename);
  if (basename !== filename) return false;
  if (filename.includes('..')) return false;
  if (/[\0\r\n/%]/.test(filename)) return false;
  const ext = path.extname(filename).toLowerCase();
  return ALLOWED_UPLOAD_EXTENSIONS.has(ext);
}

function resolveUploadFilePath(filename) {
  if (!isSafeUploadFilename(filename)) return null;
  const resolvedUploadDir = path.resolve(uploadDir);
  const filePath = path.resolve(uploadDir, filename);
  if (filePath !== resolvedUploadDir && !filePath.startsWith(resolvedUploadDir + path.sep)) {
    return null;
  }
  return filePath;
}

function detectUploadMimeType(filePath) {
  let fd;
  try {
    fd = fs.openSync(filePath, 'r');
    const buffer = Buffer.alloc(12);
    fs.readSync(fd, buffer, 0, 12, 0);
    if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) return 'image/jpeg';
    if (buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47) return 'image/png';
    if (buffer.slice(0, 3).toString('ascii') === 'GIF') return 'image/gif';
    if (buffer.slice(0, 4).toString('ascii') === 'RIFF' && buffer.slice(8, 12).toString('ascii') === 'WEBP') return 'image/webp';
    if (buffer.slice(4, 8).toString('ascii') === 'ftyp') return 'video/mp4';
    if (buffer[0] === 0x1a && buffer[1] === 0x45 && buffer[2] === 0xdf && buffer[3] === 0xa3) return 'video/webm';
    return null;
  } catch (err) {
    return null;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

function getMulterFilesFromRequest(req) {
  if (req.file) return [req.file];
  if (Array.isArray(req.files)) return req.files;
  if (req.files && typeof req.files === 'object') {
    return Object.values(req.files).flat();
  }
  return [];
}

function validateUploadedFilesMagic(files, allowedTypes) {
  for (const file of files) {
    const filePath = file.path || path.join(uploadDir, file.filename);
    const detected = detectUploadMimeType(filePath);
    if (!detected || !allowedTypes.has(detected)) {
      return false;
    }
  }
  return true;
}

function createUploadMagicValidator(allowedTypes) {
  return (req, res, next) => {
    const files = getMulterFilesFromRequest(req);
    if (!files.length) return next();
    if (validateUploadedFilesMagic(files, allowedTypes)) return next();
    deleteUploadedMulterFiles(files);
    if (req.session) {
      req.session.flash = { type: 'danger', text: 'Dateityp nicht erlaubt oder Datei beschädigt.' };
    }
    const redirectTarget = safeRedirectPath(req.get('Referer'), '/');
    return res.redirect(redirectTarget);
  };
}

const validateLogoUploadMagic = createUploadMagicValidator(ALLOWED_IMAGE_TYPES);
const validateEinsatzberichteUploadMagic = createUploadMagicValidator(ALLOWED_IMAGE_TYPES);
function createUpload(options = {}) {
  const allowedTypes = options.allowedTypes || ALLOWED_IMAGE_TYPES;
  const maxSize = options.maxSize || 5 * 1024 * 1024;
  return multer({
    storage: multer.diskStorage({
      destination: uploadDir,
      filename: (req, file, cb) => {
        const ext = path.extname(file.originalname || '').toLowerCase();
        if (!ALLOWED_UPLOAD_EXTENSIONS.has(ext)) {
          return cb(new Error('Dateityp nicht erlaubt.'));
        }
        cb(null, `${Date.now()}-${crypto.randomBytes(8).toString('hex')}${ext}`);
      }
    }),
    limits: { fileSize: maxSize, files: options.maxFiles || 1 },
    fileFilter: (req, file, cb) => {
      if (allowedTypes.has(file.mimetype)) return cb(null, true);
      cb(new Error('Dateityp nicht erlaubt.'));
    }
  });
}

const uploadLogo = createUpload({ maxSize: 5 * 1024 * 1024, maxFiles: 3 });
const uploadAvatar = createUpload({ maxSize: 2 * 1024 * 1024, maxFiles: 1 });
const PROJECT_BRANDING_UPLOAD_FIELDS = [
  { name: 'project_logo', maxCount: 1 },
  { name: 'project_banner', maxCount: 1 },
  { name: 'project_favicon', maxCount: 1 }
];
const REPORT_IMAGE_MAX_MB = 10;
const REPORT_MAX_ATTACHMENTS = 4;
const MAX_EINSATZBERICHT_ATTACHMENTS = 6;
const MAX_AKTE_ENTRY_ATTACHMENTS = 4;
const uploadEinsatzberichte = createUpload({
  allowedTypes: ALLOWED_IMAGE_TYPES,
  maxSize: 10 * 1024 * 1024,
  maxFiles: MAX_EINSATZBERICHT_ATTACHMENTS
});
const uploadAkteEntryImages = createUpload({
  allowedTypes: ALLOWED_IMAGE_TYPES,
  maxSize: 10 * 1024 * 1024,
  maxFiles: MAX_AKTE_ENTRY_ATTACHMENTS
});
const validateAkteUploadMagic = createUploadMagicValidator(ALLOWED_IMAGE_TYPES);
const upload = uploadLogo;

const dbPath = path.join(dataDir, 'forum.db');
const db = new sqlite3.Database(dbPath);
db.configure('busyTimeout', 5000);

function ensureVehicleFeatureSchema() {
  db.all("PRAGMA table_info('projects')", (err, columns) => {
    if (!err && Array.isArray(columns)) {
      if (!columns.some(col => col.name === 'vehicle_feature_enabled')) {
        db.run('ALTER TABLE projects ADD COLUMN vehicle_feature_enabled INTEGER DEFAULT 0', ignoreDuplicateColumn);
      }
      if (!columns.some(col => col.name === 'vehicle_registration_mode')) {
        db.run("ALTER TABLE projects ADD COLUMN vehicle_registration_mode TEXT DEFAULT 'all_registered'", ignoreDuplicateColumn);
      }
      if (!columns.some(col => col.name === 'vehicle_hu_date_mode')) {
        db.run("ALTER TABLE projects ADD COLUMN vehicle_hu_date_mode TEXT DEFAULT 'real'", ignoreDuplicateColumn);
      }
      if (!columns.some(col => col.name === 'vehicle_unregistered_policy')) {
        db.run("ALTER TABLE projects ADD COLUMN vehicle_unregistered_policy TEXT DEFAULT 'keep'", ignoreDuplicateColumn);
      }
      if (!columns.some(col => col.name === 'vehicle_player_edit_enabled')) {
        db.run('ALTER TABLE projects ADD COLUMN vehicle_player_edit_enabled INTEGER DEFAULT 1', ignoreDuplicateColumn);
      }
    }
  });

  db.all("PRAGMA table_info('categories')", (err, columns) => {
    if (!err && Array.isArray(columns)) {
      if (!columns.some(col => col.name === 'parent_id')) {
        db.run('ALTER TABLE categories ADD COLUMN parent_id INTEGER REFERENCES categories(id)', ignoreDuplicateColumn);
      }
      if (!columns.some(col => col.name === 'write_mode')) {
        db.run("ALTER TABLE categories ADD COLUMN write_mode TEXT DEFAULT 'all'", alterErr => {
          if (!alterErr) {
            db.run("UPDATE categories SET write_mode = 'admin_only' WHERE slug IN ('regeln', 'ankuendigungen')");
          }
        });
      }
    }
  });

  db.all("PRAGMA table_info('threads')", (err, columns) => {
    if (!err && Array.isArray(columns)) {
      if (!columns.some(col => col.name === 'write_mode')) {
        db.run("ALTER TABLE threads ADD COLUMN write_mode TEXT DEFAULT 'all'", ignoreDuplicateColumn);
      }
      if (!columns.some(col => col.name === 'is_pinned')) {
        db.run('ALTER TABLE threads ADD COLUMN is_pinned INTEGER DEFAULT 0', ignoreDuplicateColumn);
      }
    }
  });

  db.run(`CREATE TABLE IF NOT EXISTS project_members (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    confirmed_by INTEGER,
    confirmed_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(project_id) REFERENCES projects(id),
    FOREIGN KEY(user_id) REFERENCES users(id),
    FOREIGN KEY(confirmed_by) REFERENCES users(id),
    UNIQUE(project_id, user_id)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS vehicle_registrations (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    vehicle_type TEXT NOT NULL,
    vehicle_model TEXT,
    license_plate TEXT,
    notes TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    rejection_reason TEXT,
    approved_by INTEGER,
    reviewed_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(project_id) REFERENCES projects(id),
    FOREIGN KEY(user_id) REFERENCES users(id),
    FOREIGN KEY(approved_by) REFERENCES users(id)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS vehicle_type_presets (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(project_id) REFERENCES projects(id),
    UNIQUE(project_id, name)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS vehicle_registration_logs (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL,
    registration_id INTEGER NOT NULL,
    actor_id INTEGER,
    actor_source TEXT NOT NULL DEFAULT 'system',
    action TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    changes_json TEXT NOT NULL DEFAULT '[]',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(project_id) REFERENCES projects(id),
    FOREIGN KEY(registration_id) REFERENCES vehicle_registrations(id),
    FOREIGN KEY(actor_id) REFERENCES users(id)
  )`);

  db.all("PRAGMA table_info('vehicle_registrations')", (colErr, columns) => {
    if (colErr || !Array.isArray(columns)) return;
    db.serialize(() => {
      if (!columns.some(col => col.name === 'hu_due_date')) {
        db.run('ALTER TABLE vehicle_registrations ADD COLUMN hu_due_date TEXT', ignoreDuplicateColumn);
      }
      if (!columns.some(col => col.name === 'company_name')) {
        db.run('ALTER TABLE vehicle_registrations ADD COLUMN company_name TEXT', ignoreDuplicateColumn);
      }
      if (!columns.some(col => col.name === 'admin_notes')) {
        db.run('ALTER TABLE vehicle_registrations ADD COLUMN admin_notes TEXT', ignoreDuplicateColumn);
      }
    });
  });
}

function ensureServerStatusFeatureSchema() {
  db.all("PRAGMA table_info('projects')", (err, columns) => {
    if (!err && Array.isArray(columns)) {
      if (!columns.some(col => col.name === 'server_status_feature_enabled')) {
        db.run('ALTER TABLE projects ADD COLUMN server_status_feature_enabled INTEGER DEFAULT 0', ignoreDuplicateColumn);
      }
      if (!columns.some(col => col.name === 'game_server_type')) {
        db.run("ALTER TABLE projects ADD COLUMN game_server_type TEXT DEFAULT 'fivem'", ignoreDuplicateColumn);
      }
      if (!columns.some(col => col.name === 'game_server_host')) {
        db.run('ALTER TABLE projects ADD COLUMN game_server_host TEXT', ignoreDuplicateColumn);
      }
      if (!columns.some(col => col.name === 'game_server_port')) {
        db.run('ALTER TABLE projects ADD COLUMN game_server_port INTEGER', ignoreDuplicateColumn);
      }
      if (!columns.some(col => col.name === 'game_server_query_port')) {
        db.run('ALTER TABLE projects ADD COLUMN game_server_query_port INTEGER', ignoreDuplicateColumn);
      }
      if (!columns.some(col => col.name === 'game_server_display_name')) {
        db.run('ALTER TABLE projects ADD COLUMN game_server_display_name TEXT', ignoreDuplicateColumn);
      }
      if (!columns.some(col => col.name === 'server_status_last_check_at')) {
        db.run('ALTER TABLE projects ADD COLUMN server_status_last_check_at DATETIME', ignoreDuplicateColumn);
      }
      if (!columns.some(col => col.name === 'server_status_last_ping_ms')) {
        db.run('ALTER TABLE projects ADD COLUMN server_status_last_ping_ms INTEGER', ignoreDuplicateColumn);
      }
      if (!columns.some(col => col.name === 'server_status_last_status')) {
        db.run("ALTER TABLE projects ADD COLUMN server_status_last_status TEXT DEFAULT 'nodata'", ignoreDuplicateColumn);
      }
      if (!columns.some(col => col.name === 'server_status_last_players')) {
        db.run('ALTER TABLE projects ADD COLUMN server_status_last_players INTEGER DEFAULT 0', ignoreDuplicateColumn);
      }
      if (!columns.some(col => col.name === 'server_status_last_max_players')) {
        db.run('ALTER TABLE projects ADD COLUMN server_status_last_max_players INTEGER', ignoreDuplicateColumn);
      }
    }
  });

  db.run(`CREATE TABLE IF NOT EXISTS server_status_checks (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL,
    status TEXT NOT NULL,
    online INTEGER DEFAULT 0,
    ping_ms INTEGER,
    players INTEGER,
    max_players INTEGER,
    checked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(project_id) REFERENCES projects(id)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS server_status_daily (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL,
    day TEXT NOT NULL,
    operational_checks INTEGER DEFAULT 0,
    degraded_checks INTEGER DEFAULT 0,
    outage_checks INTEGER DEFAULT 0,
    total_checks INTEGER DEFAULT 0,
    avg_ping_ms INTEGER,
    UNIQUE(project_id, day),
    FOREIGN KEY(project_id) REFERENCES projects(id)
  )`);

}

function ensureOperationReportsFeatureSchema() {
  db.all("PRAGMA table_info('projects')", (err, columns) => {
    if (!err && Array.isArray(columns)) {
      if (!columns.some(col => col.name === 'operation_reports_feature_enabled')) {
        db.run('ALTER TABLE projects ADD COLUMN operation_reports_feature_enabled INTEGER DEFAULT 0', ignoreDuplicateColumn);
      }
    }
  });

  db.run(`CREATE TABLE IF NOT EXISTS operation_reports (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL,
    author_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    service_type TEXT NOT NULL DEFAULT 'polizei',
    location TEXT,
    incident_at TEXT,
    summary TEXT,
    body TEXT NOT NULL,
    attachments TEXT,
    status TEXT NOT NULL DEFAULT 'published',
    published_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(project_id) REFERENCES projects(id),
    FOREIGN KEY(author_id) REFERENCES users(id)
  )`);

  db.all("PRAGMA table_info('operation_reports')", (colErr, columns) => {
    if (!colErr && Array.isArray(columns) && !columns.some(col => col.name === 'attachments')) {
      db.run('ALTER TABLE operation_reports ADD COLUMN attachments TEXT', ignoreDuplicateColumn);
    }
  });
}

function migrateStaffPermissionsFromManageReports() {
  const extraPermissions = ['manage_vehicles', 'manage_members', 'manage_tickets', 'create_einsatzberichte', 'manage_einsatzberichte'];
  db.all("SELECT id, permissions FROM roles WHERE permissions LIKE '%manage_reports%'", (err, rows) => {
    if (err || !rows || !rows.length) return;
    rows.forEach(row => {
      const current = (row.permissions || '').split(',').map(p => p.trim()).filter(Boolean);
      let changed = false;
      extraPermissions.forEach(perm => {
        if (!current.includes(perm)) {
          current.push(perm);
          changed = true;
        }
      });
      if (!changed) return;
      db.run('UPDATE roles SET permissions = ? WHERE id = ?', [current.join(','), row.id]);
    });
  });
}

function ensureFeatureRequestsSchema() {
  db.all("PRAGMA table_info('projects')", (err, columns) => {
    if (!err && Array.isArray(columns) && !columns.some(col => col.name === 'feature_requests_feature_enabled')) {
      db.run('ALTER TABLE projects ADD COLUMN feature_requests_feature_enabled INTEGER DEFAULT 0', ignoreDuplicateColumn);
    }
  });

  db.run(`CREATE TABLE IF NOT EXISTS feature_requests (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'other',
    status TEXT NOT NULL DEFAULT 'open',
    admin_note TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(project_id) REFERENCES projects(id),
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS feature_request_votes (
    id INTEGER PRIMARY KEY,
    request_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(request_id) REFERENCES feature_requests(id) ON DELETE CASCADE,
    FOREIGN KEY(user_id) REFERENCES users(id),
    UNIQUE(request_id, user_id)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS feature_request_comments (
    id INTEGER PRIMARY KEY,
    request_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    content TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(request_id) REFERENCES feature_requests(id) ON DELETE CASCADE,
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);
}

function ensureDocsFeatureSchema() {
  db.all("PRAGMA table_info('projects')", (err, columns) => {
    if (!err && Array.isArray(columns) && !columns.some(col => col.name === 'docs_feature_enabled')) {
      db.run('ALTER TABLE projects ADD COLUMN docs_feature_enabled INTEGER DEFAULT 0', ignoreDuplicateColumn);
    }
  });

  db.run(`CREATE TABLE IF NOT EXISTS doc_pages (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL,
    parent_id INTEGER,
    slug TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    excerpt TEXT DEFAULT '',
    position INTEGER DEFAULT 0,
    published INTEGER DEFAULT 1,
    author_id INTEGER,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(project_id) REFERENCES projects(id),
    FOREIGN KEY(parent_id) REFERENCES doc_pages(id),
    FOREIGN KEY(author_id) REFERENCES users(id),
    UNIQUE(project_id, slug)
  )`);

  db.all("PRAGMA table_info('doc_pages')", (colErr, docColumns) => {
    if (!colErr && Array.isArray(docColumns) && !docColumns.some(col => col.name === 'excerpt')) {
      db.run('ALTER TABLE doc_pages ADD COLUMN excerpt TEXT DEFAULT ""', ignoreDuplicateColumn);
    }
  });
}

function ensureAktenFeatureSchema() {
  db.all("PRAGMA table_info('projects')", (err, columns) => {
    if (err || !Array.isArray(columns)) return;
    const names = new Set(columns.map(col => col.name));
    if (!names.has('akten_feature_enabled')) {
      db.run('ALTER TABLE projects ADD COLUMN akten_feature_enabled INTEGER DEFAULT 0', ignoreDuplicateColumn);
    }
    if (!names.has('akten_player_own_view_enabled')) {
      db.run('ALTER TABLE projects ADD COLUMN akten_player_own_view_enabled INTEGER DEFAULT 0', ignoreDuplicateColumn);
    }
    if (!names.has('require_member_confirmation')) {
      db.run('ALTER TABLE projects ADD COLUMN require_member_confirmation INTEGER DEFAULT 0', ignoreDuplicateColumn);
    }
    if (!names.has('ic_birthdate_enabled')) {
      db.run('ALTER TABLE projects ADD COLUMN ic_birthdate_enabled INTEGER DEFAULT 0', ignoreDuplicateColumn);
    }
    if (!names.has('birthdate_mode')) {
      db.run("ALTER TABLE projects ADD COLUMN birthdate_mode TEXT DEFAULT 'off'", () => {
        db.run(`UPDATE projects SET birthdate_mode = 'ic'
          WHERE COALESCE(ic_birthdate_enabled, 0) = 1
            AND (birthdate_mode IS NULL OR birthdate_mode = '' OR birthdate_mode = 'off')`);
      });
    }
  });

  db.serialize(() => {
    db.run(`CREATE TABLE IF NOT EXISTS citizen_akten (
      id INTEGER PRIMARY KEY,
      project_id INTEGER NOT NULL,
      user_id INTEGER NOT NULL,
      ic_name TEXT DEFAULT '',
      ic_birthdate TEXT DEFAULT '',
      status TEXT NOT NULL DEFAULT 'active',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(project_id) REFERENCES projects(id),
      FOREIGN KEY(user_id) REFERENCES users(id),
      UNIQUE(project_id, user_id)
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS akte_entries (
      id INTEGER PRIMARY KEY,
      project_id INTEGER NOT NULL,
      akte_id INTEGER NOT NULL,
      created_by INTEGER,
      entry_type TEXT NOT NULL DEFAULT 'note',
      title TEXT NOT NULL DEFAULT '',
      body TEXT NOT NULL DEFAULT '',
      meta TEXT DEFAULT '',
      is_active INTEGER NOT NULL DEFAULT 1,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(project_id) REFERENCES projects(id),
      FOREIGN KEY(akte_id) REFERENCES citizen_akten(id),
      FOREIGN KEY(created_by) REFERENCES users(id)
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS akte_penalty_catalog (
      id INTEGER PRIMARY KEY,
      project_id INTEGER NOT NULL,
      title TEXT NOT NULL DEFAULT '',
      meta TEXT NOT NULL DEFAULT '',
      body TEXT NOT NULL DEFAULT '',
      sort_order INTEGER NOT NULL DEFAULT 0,
      is_active INTEGER NOT NULL DEFAULT 1,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(project_id) REFERENCES projects(id)
    )`);

    db.run('CREATE INDEX IF NOT EXISTS idx_citizen_akten_project ON citizen_akten(project_id)');
    db.run('CREATE INDEX IF NOT EXISTS idx_akte_entries_akte ON akte_entries(akte_id)');
    db.run(`CREATE TABLE IF NOT EXISTS akte_strafbescheid_templates (
      id INTEGER PRIMARY KEY,
      project_id INTEGER NOT NULL UNIQUE,
      authority_name TEXT DEFAULT '',
      department TEXT DEFAULT '',
      document_title TEXT DEFAULT 'STRAFBESCHEID',
      letterhead TEXT DEFAULT '',
      intro_text TEXT DEFAULT '',
      closing_text TEXT DEFAULT '',
      issuer_label TEXT DEFAULT '',
      recipient_label TEXT DEFAULT '',
      stamp_label TEXT DEFAULT '',
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(project_id) REFERENCES projects(id)
    )`);

    db.run('CREATE INDEX IF NOT EXISTS idx_akte_penalty_catalog_project ON akte_penalty_catalog(project_id)');

    db.all("PRAGMA table_info('akte_entries')", (entryColErr, entryCols) => {
      if (entryColErr || !Array.isArray(entryCols)) return;
      const names = new Set(entryCols.map(col => col.name));
      const add = (name, ddl) => {
        if (!names.has(name)) db.run(`ALTER TABLE akte_entries ADD COLUMN ${ddl}`, ignoreDuplicateColumn);
      };
      add('attachments', 'attachments TEXT');
      add('pdf_sent_at', 'pdf_sent_at DATETIME');
      add('pdf_sent_by', 'pdf_sent_by INTEGER');
      add('pdf_read_at', 'pdf_read_at DATETIME');
      add('payment_status', "payment_status TEXT DEFAULT 'unpaid'");
      add('paid_at', 'paid_at DATETIME');
      add('paid_note', "paid_note TEXT DEFAULT ''");
      add('paid_by', 'paid_by INTEGER');
    });

    db.all("PRAGMA table_info('citizen_akten')", (akteColErr, akteCols) => {
      if (!akteColErr && Array.isArray(akteCols) && !akteCols.some(col => col.name === 'ic_birthdate')) {
        db.run('ALTER TABLE citizen_akten ADD COLUMN ic_birthdate TEXT DEFAULT ""', ignoreDuplicateColumn);
      }
    });

    db.all("PRAGMA table_info('project_members')", (memberColErr, memberCols) => {
      if (!memberColErr && Array.isArray(memberCols) && !memberCols.some(col => col.name === 'ic_birthdate')) {
        db.run('ALTER TABLE project_members ADD COLUMN ic_birthdate TEXT DEFAULT ""', ignoreDuplicateColumn);
      }
    });
  });
}

// Feature-Tabellen erst nach den Basistabellen anlegen (sonst schlägt eine frische Installation fehl)
// Spalten-Migrationen können parallel laufen; eine bereits vorhandene Spalte ist kein Fehler.
function ignoreDuplicateColumn(err) {
  if (err && !/duplicate column name/i.test(err.message || '')) console.error('Migration fehlgeschlagen', err);
}

// Spalten und Tabellen, die frühere Versionen ohne Migration ergänzt hatten.
// Ohne sie scheitert eine frische Installation (z. B. projects.status).
const LEGACY_PROJECT_COLUMNS = [
  "status TEXT DEFAULT 'active'",
  "logo_url TEXT",
  "thread_creation_mode TEXT DEFAULT 'all'",
  "theme_variant TEXT DEFAULT 'modern'",
  "color_variant TEXT DEFAULT 'default'",
  "font_variant TEXT DEFAULT 'sans'",
  "layout_variant TEXT DEFAULT 'classic'",
  "text_color TEXT",
  "background_variant TEXT DEFAULT 'none'",
  "accent_color TEXT",
  "background_opacity REAL DEFAULT 1.0",
  "background_scale INTEGER DEFAULT 100",
  "accent_overlay INTEGER DEFAULT 0",
  "accent_overlay_intensity INTEGER DEFAULT 12",
  "palette_variant TEXT",
  "background_pos_y TEXT DEFAULT '10%'",
  "background_pattern TEXT DEFAULT 'none'",
  "background_pos_x TEXT DEFAULT '50%'",
  "notify_reporter_on_report_reply INTEGER DEFAULT 1",
  "notify_owner_on_new_ticket INTEGER DEFAULT 1",
  "notify_reporter_on_ticket_response INTEGER DEFAULT 1",
  "notify_owner_on_new_report INTEGER DEFAULT 1",
  "report_video_max_size_mb INTEGER DEFAULT 100"
];

function ensureLegacySchema() {
  db.serialize(() => {
    db.run(`CREATE TABLE IF NOT EXISTS tickets (
      id INTEGER PRIMARY KEY,
      project_id INTEGER,
      user_id INTEGER,
      subject TEXT NOT NULL,
      message TEXT NOT NULL,
      status TEXT DEFAULT 'open',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(project_id) REFERENCES projects(id),
      FOREIGN KEY(user_id) REFERENCES users(id)
    )`);
    db.run(`CREATE TABLE IF NOT EXISTS password_resets (
      id INTEGER PRIMARY KEY,
      user_id INTEGER,
      token TEXT UNIQUE,
      expires_at DATETIME,
      used INTEGER DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(user_id) REFERENCES users(id)
    )`);
    db.all("PRAGMA table_info('projects')", (err, columns) => {
      if (err || !Array.isArray(columns)) return;
      const names = new Set(columns.map(col => col.name));
      db.serialize(() => {
        LEGACY_PROJECT_COLUMNS.forEach(ddl => {
          const name = ddl.split(' ')[0];
          if (!names.has(name)) db.run(`ALTER TABLE projects ADD COLUMN ${ddl}`, ignoreDuplicateColumn);
        });
      });
    });
  });
}

function runFeatureSchemas() {
  ensureLegacySchema();
  ensureVehicleFeatureSchema();
  ensureOperationReportsFeatureSchema();
  ensureServerStatusFeatureSchema();
  ensureFeatureRequestsSchema();
  ensureDocsFeatureSchema();
  ensureAktenFeatureSchema();
  ensurePlayerReportsFeatureSchema();
  ensureApplicationsFeatureSchema();
  ensureAuthRequireEmailSchema();
  ensureProjectDesignSchema();
  ensureCommunityModulesSchema(db);
  ensureMemberProfileSchema(db);
  ensureModerationSchema();
  migrateStaffPermissionsFromManageReports();
}

function ensureProjectDesignSchema() {
  db.all("PRAGMA table_info('projects')", (err, columns) => {
    if (err || !Array.isArray(columns)) return;
    const names = new Set(columns.map(col => col.name));
    const addColumn = (name, ddl) => {
      if (!names.has(name)) db.run(`ALTER TABLE projects ADD COLUMN ${ddl}`, ignoreDuplicateColumn);
    };
    addColumn('banner_url', 'banner_url TEXT');
    addColumn('favicon_url', 'favicon_url TEXT');
    addColumn('page_bg_color', 'page_bg_color TEXT');
    addColumn('card_bg_color', 'card_bg_color TEXT');
    addColumn('link_color', 'link_color TEXT');
    addColumn('header_variant', "header_variant TEXT DEFAULT 'logo-left'");
    addColumn('home_blocks', 'home_blocks TEXT');
    addColumn('nav_config', 'nav_config TEXT');
    addColumn('muted_color', 'muted_color TEXT');
    addColumn('border_color', 'border_color TEXT');
    addColumn('header_bg_color', 'header_bg_color TEXT');
    addColumn('accent_strong_color', 'accent_strong_color TEXT');
    addColumn('button_text_color', 'button_text_color TEXT');
    addColumn('font_size_variant', "font_size_variant TEXT DEFAULT 'md'");
    addColumn('radius_variant', "radius_variant TEXT DEFAULT 'theme'");
    addColumn('density_variant', "density_variant TEXT DEFAULT 'normal'");
    addColumn('button_style_variant', "button_style_variant TEXT DEFAULT 'gradient'");
    addColumn('shadow_style_variant', "shadow_style_variant TEXT DEFAULT 'soft'");
    addColumn('content_width_variant', "content_width_variant TEXT DEFAULT 'normal'");
    addColumn('card_style_variant', "card_style_variant TEXT DEFAULT 'theme'");
    addColumn('border_weight_variant', "border_weight_variant TEXT DEFAULT 'normal'");
    addColumn('logo_size_variant', "logo_size_variant TEXT DEFAULT 'md'");
    addColumn('heading_style_variant', "heading_style_variant TEXT DEFAULT 'normal'");
    addColumn('nav_style_variant', "nav_style_variant TEXT DEFAULT 'pills'");
    addColumn('hero_style_variant', "hero_style_variant TEXT DEFAULT 'classic'");
    addColumn('list_style_variant', "list_style_variant TEXT DEFAULT 'cards'");
    addColumn('accent_style_variant', "accent_style_variant TEXT DEFAULT 'none'");
    addColumn('texture_variant', "texture_variant TEXT DEFAULT 'none'");
    addColumn('motion_variant', "motion_variant TEXT DEFAULT 'subtle'");
    addColumn('contrast_variant', "contrast_variant TEXT DEFAULT 'normal'");
    addColumn('custom_css', 'custom_css TEXT');
  });
}

function ensureAuthRequireEmailSchema() {
  db.all("PRAGMA table_info('projects')", (err, columns) => {
    if (!err && Array.isArray(columns) && !columns.some(col => col.name === 'auth_require_email')) {
      db.run('ALTER TABLE projects ADD COLUMN auth_require_email INTEGER DEFAULT 1', ignoreDuplicateColumn);
    }
  });
}

function ensurePlayerReportsFeatureSchema() {
  db.all("PRAGMA table_info('projects')", (err, columns) => {
    if (!err && Array.isArray(columns) && !columns.some(col => col.name === 'player_reports_feature_enabled')) {
      db.run('ALTER TABLE projects ADD COLUMN player_reports_feature_enabled INTEGER DEFAULT 0', ignoreDuplicateColumn);
    }
  });
}

function ensureApplicationsFeatureSchema() {
  db.all("PRAGMA table_info('projects')", (err, columns) => {
    if (!err && Array.isArray(columns) && !columns.some(col => col.name === 'applications_feature_enabled')) {
      db.run('ALTER TABLE projects ADD COLUMN applications_feature_enabled INTEGER DEFAULT 0', ignoreDuplicateColumn);
    }
  });

  db.run(`CREATE TABLE IF NOT EXISTS applications (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    ic_name TEXT NOT NULL,
    discord TEXT NOT NULL,
    age TEXT,
    application_type TEXT NOT NULL DEFAULT 'civilian',
    desired_role TEXT,
    experience TEXT,
    motivation TEXT NOT NULL,
    character_concept TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    admin_note TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(project_id) REFERENCES projects(id),
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);

}

const PROJECT_PERMISSIONS = [
  { key: 'manage_project', label: 'Projekt-Einstellungen verwalten' },
  { key: 'manage_roles', label: 'Rollen und Rechte verwalten' },
  { key: 'manage_categories', label: 'Kategorien verwalten' },
  { key: 'manage_bans', label: 'Benutzer sperren und entsperren' },
  { key: 'manage_reports', label: 'Spieler-Meldungen verwalten' },
  { key: 'view_vehicles', label: 'Fahrzeug-Register einsehen' },
  { key: 'manage_vehicles', label: 'Fahrzeug-Anmeldungen verwalten' },
  { key: 'manage_vehicle_hu', label: 'Fahrzeug-HU verwalten (Händler)' },
  { key: 'manage_members', label: 'Projekt-Accounts verwalten' },
  { key: 'manage_tickets', label: 'Support-Tickets verwalten' },
  { key: 'create_einsatzberichte', label: 'Einsatzberichte erstellen' },
  { key: 'manage_einsatzberichte', label: 'Einsatzberichte verwalten' },
  { key: 'manage_feature_requests', label: 'Feature Requests verwalten' },
  { key: 'manage_applications', label: 'Bewerbungen verwalten' },
  { key: 'manage_docs', label: 'Dokumentation verwalten' },
  { key: 'manage_messages', label: 'Nachrichten im Forum löschen' },
  { key: 'manage_polls', label: 'Umfragen verwalten' },
  { key: 'manage_events', label: 'Event-Kalender verwalten' },
  { key: 'manage_automod', label: 'Auto-Mod verwalten' },
  { key: 'view_stats', label: 'Statistik-Dashboard einsehen' },
  { key: 'view_akten', label: 'Akten einsehen (Polizei)' },
  { key: 'manage_akten', label: 'Akten und Strafen verwalten (Polizei)' }
];

const AKTE_ENTRY_TYPES = ['note', 'penalty', 'license', 'vehicle_class', 'other'];
const AKTE_ENTRY_TYPE_LABELS = {
  note: 'Notiz',
  penalty: 'Strafe',
  license: 'Lizenz / Schein',
  vehicle_class: 'Fahrzeugklasse',
  other: 'Sonstiges'
};
const AKTE_STATUSES = ['active', 'archived'];
const AKTE_STATUS_LABELS = { active: 'Aktiv', archived: 'Archiviert' };
const AKTE_PAYMENT_STATUSES = ['unpaid', 'paid', 'waived'];
const AKTE_PAYMENT_STATUS_LABELS = {
  unpaid: 'Offen / nicht bezahlt',
  paid: 'Bezahlt',
  waived: 'Erlassen'
};

const FEATURE_REQUEST_CATEGORIES = ['game', 'website', 'other'];
const FEATURE_REQUEST_CATEGORY_LABELS = {
  game: 'Spiel / Server',
  website: 'Website / Forum',
  other: 'Sonstiges'
};
const FEATURE_REQUEST_STATUSES = ['open', 'planned', 'in_progress', 'done', 'declined'];
const FEATURE_REQUEST_STATUS_LABELS = {
  open: 'Offen',
  planned: 'Geplant',
  in_progress: 'In Arbeit',
  done: 'Umgesetzt',
  declined: 'Abgelehnt'
};

const APPLICATION_TYPES = ['civilian', 'police', 'ems', 'fire', 'faction', 'staff', 'other'];
const APPLICATION_TYPE_LABELS = {
  civilian: 'Zivilist / Einreise',
  police: 'Polizei',
  ems: 'Rettungsdienst',
  fire: 'Feuerwehr',
  faction: 'Fraktion / Gang',
  staff: 'Team / Highteam',
  other: 'Sonstiges'
};
const APPLICATION_STATUSES = ['pending', 'reviewing', 'accepted', 'rejected'];
const APPLICATION_STATUS_LABELS = {
  pending: 'Eingegangen',
  reviewing: 'In Prüfung',
  accepted: 'Angenommen',
  rejected: 'Abgelehnt'
};

const EINSATZ_SERVICE_TYPES = ['polizei', 'feuerwehr', 'rettungsdienst'];
const EINSATZ_SERVICE_LABELS = {
  polizei: 'Polizei',
  feuerwehr: 'Feuerwehr',
  rettungsdienst: 'Rettungsdienst'
};

function normalizeEinsatzServiceType(value) {
  return EINSATZ_SERVICE_TYPES.includes(value) ? value : 'polizei';
}

function isSystemAdmin(user) {
  return user && user.role === 'admin';
}

function deleteProjectById(projectId, callback) {
  const deleteStatements = [
    ['DELETE FROM report_messages WHERE report_id IN (SELECT id FROM reports WHERE project_id = ?)', projectId],
    ['DELETE FROM reports WHERE project_id = ?', projectId],
    ['DELETE FROM tickets WHERE project_id = ?', projectId],
    ['DELETE FROM bans WHERE project_id = ?', projectId],
    ['DELETE FROM moderation_log WHERE project_id = ?', projectId],
    ['DELETE FROM vehicle_registrations WHERE project_id = ?', projectId],
    ['DELETE FROM vehicle_registration_logs WHERE project_id = ?', projectId],
    ['DELETE FROM vehicle_type_presets WHERE project_id = ?', projectId],
    ...communityDeleteStatements(projectId),
    ['DELETE FROM operation_reports WHERE project_id = ?', projectId],
    ['DELETE FROM feature_request_comments WHERE request_id IN (SELECT id FROM feature_requests WHERE project_id = ?)', projectId],
    ['DELETE FROM feature_request_votes WHERE request_id IN (SELECT id FROM feature_requests WHERE project_id = ?)', projectId],
    ['DELETE FROM feature_requests WHERE project_id = ?', projectId],
    ['DELETE FROM applications WHERE project_id = ?', projectId],
    ['DELETE FROM akte_entries WHERE project_id = ?', projectId],
    ['DELETE FROM akte_penalty_catalog WHERE project_id = ?', projectId],
    ['DELETE FROM akte_strafbescheid_templates WHERE project_id = ?', projectId],
    ['DELETE FROM citizen_akten WHERE project_id = ?', projectId],
    ['DELETE FROM doc_pages WHERE project_id = ?', projectId],
    ['DELETE FROM server_status_checks WHERE project_id = ?', projectId],
    ['DELETE FROM server_status_daily WHERE project_id = ?', projectId],
    ['DELETE FROM project_members WHERE project_id = ?', projectId],
    ['DELETE FROM user_roles WHERE project_id = ?', projectId],
    ['DELETE FROM roles WHERE project_id = ?', projectId],
    ['DELETE FROM posts WHERE thread_id IN (SELECT id FROM threads WHERE category_id IN (SELECT id FROM categories WHERE project_id = ?))', projectId],
    ['DELETE FROM threads WHERE category_id IN (SELECT id FROM categories WHERE project_id = ?)', projectId],
    ['DELETE FROM categories WHERE project_id = ?', projectId],
    ['DELETE FROM projects WHERE id = ?', projectId]
  ];

  const runDelete = index => {
    if (index >= deleteStatements.length) return callback(null);
    const [sql, param] = deleteStatements[index];
    db.run(sql, [param], err => {
      if (err) return callback(err);
      runDelete(index + 1);
    });
  };

  runDelete(0);
}

function deleteUserById(userId, callback) {
  db.all('SELECT id FROM projects WHERE owner_id = ?', [userId], (projErr, projects) => {
    if (projErr) return callback(projErr);

    const ownedProjects = projects || [];
    const deleteOwnedProjects = index => {
      if (index >= ownedProjects.length) {
        const cleanupStatements = [
          ['DELETE FROM project_members WHERE user_id = ?', userId],
          ['DELETE FROM user_roles WHERE user_id = ?', userId],
          ['DELETE FROM bans WHERE user_id = ? OR banned_by = ?', userId, userId],
          ['DELETE FROM report_messages WHERE user_id = ?', userId],
          ['UPDATE reports SET reporter_id = NULL WHERE reporter_id = ?', userId],
          ['UPDATE reports SET reviewed_by = NULL WHERE reviewed_by = ?', userId],
          ['DELETE FROM posts WHERE user_id = ?', userId],
          ['DELETE FROM threads WHERE user_id = ?', userId],
          ['DELETE FROM tickets WHERE user_id = ?', userId],
          ['DELETE FROM vehicle_registrations WHERE user_id = ? OR approved_by = ?', userId, userId],
          ['DELETE FROM operation_reports WHERE author_id = ?', userId],
          ['DELETE FROM feature_request_comments WHERE user_id = ?', userId],
          ['DELETE FROM feature_request_votes WHERE user_id = ?', userId],
          ['DELETE FROM feature_requests WHERE user_id = ?', userId],
          ['DELETE FROM applications WHERE user_id = ?', userId],
          ['DELETE FROM akte_entries WHERE akte_id IN (SELECT id FROM citizen_akten WHERE user_id = ?)', userId],
          ['DELETE FROM citizen_akten WHERE user_id = ?', userId],
          ['UPDATE akte_entries SET created_by = NULL WHERE created_by = ?', userId],
          ['UPDATE doc_pages SET author_id = NULL WHERE author_id = ?', userId],
          ['DELETE FROM password_resets WHERE user_id = ?', userId],
          ['DELETE FROM moderation_log WHERE user_id = ? OR actor_id = ?', userId, userId],
          ['DELETE FROM users WHERE id = ?', userId]
        ];

        const runCleanup = idx => {
          if (idx >= cleanupStatements.length) return callback(null);
          const [sql, ...params] = cleanupStatements[idx];
          db.run(sql, params, err => {
            if (err) return callback(err);
            runCleanup(idx + 1);
          });
        };

        return runCleanup(0);
      }

      deleteProjectById(ownedProjects[index].id, err => {
        if (err) return callback(err);
        deleteOwnedProjects(index + 1);
      });
    };

    deleteOwnedProjects(0);
  });
}

function isSyntheticNoEmail(email) {
  return /@users\.local$/i.test(String(email || ''));
}

function formatMemberContactDisplay(email) {
  if (!email) return '—';
  if (isSyntheticNoEmail(email)) return 'Ohne E-Mail';
  return email;
}

function findUserByLoginIdentifier(identifier, callback) {
  const value = String(identifier || '').trim();
  if (!value) return callback(null, null);
  if (value.includes('@')) {
    return db.get('SELECT * FROM users WHERE email = ?', [value.toLowerCase()], callback);
  }
  db.get('SELECT * FROM users WHERE LOWER(name) = LOWER(?)', [value], callback);
}

function removeUserFromProjectAsOwner(project, actor, userId, callback) {
  const targetId = Number(userId);
  if (!targetId) return callback(new Error('invalid_user'));
  if (!actor || !actor.id) return callback(new Error('forbidden'));
  if (actor.id === targetId) return callback(new Error('self'));
  if (Number(project.owner_id) === targetId) return callback(new Error('owner_target'));

  db.get('SELECT id, name, email, role FROM users WHERE id = ?', [targetId], (err, user) => {
    if (err) return callback(err);
    if (!user) return callback(new Error('not_found'));
    if (user.role === 'admin') return callback(new Error('admin_target'));

    db.get(
      'SELECT 1 AS ok FROM project_members WHERE project_id = ? AND user_id = ? UNION SELECT 1 FROM user_roles WHERE project_id = ? AND user_id = ? LIMIT 1',
      [project.id, targetId, project.id, targetId],
      (memberErr, membership) => {
        if (memberErr) return callback(memberErr);
        if (!membership) return callback(new Error('not_member'));

        const cleanup = [
          ['DELETE FROM user_roles WHERE project_id = ? AND user_id = ?', project.id, targetId],
          ['DELETE FROM project_members WHERE project_id = ? AND user_id = ?', project.id, targetId],
          ['DELETE FROM vehicle_registrations WHERE project_id = ? AND user_id = ?', project.id, targetId],
          ['DELETE FROM akte_entries WHERE project_id = ? AND akte_id IN (SELECT id FROM citizen_akten WHERE project_id = ? AND user_id = ?)', project.id, project.id, targetId],
          ['DELETE FROM citizen_akten WHERE project_id = ? AND user_id = ?', project.id, targetId],
          ['DELETE FROM bans WHERE project_id = ? AND user_id = ?', project.id, targetId],
          ['DELETE FROM moderation_log WHERE project_id = ? AND user_id = ?', project.id, targetId]
        ];

        const run = idx => {
          if (idx >= cleanup.length) {
            db.get(
              `SELECT
                (SELECT COUNT(*) FROM project_members WHERE user_id = ?) AS member_count,
                (SELECT COUNT(*) FROM user_roles WHERE user_id = ?) AS role_count,
                (SELECT COUNT(*) FROM projects WHERE owner_id = ?) AS owned_count`,
              [targetId, targetId, targetId],
              (countErr, counts) => {
                if (countErr) return callback(countErr);
                const orphaned = !counts
                  || (Number(counts.member_count) === 0
                    && Number(counts.role_count) === 0
                    && Number(counts.owned_count) === 0);
                if (!orphaned) {
                  return callback(null, { deletedAccount: false, removedFromProject: true, user });
                }
                deleteUserById(targetId, delErr => {
                  if (delErr) return callback(delErr);
                  callback(null, { deletedAccount: true, removedFromProject: true, user });
                });
              }
            );
            return;
          }
          const [sql, ...params] = cleanup[idx];
          db.run(sql, params, runErr => {
            if (runErr) return callback(runErr);
            run(idx + 1);
          });
        };

        run(0);
      }
    );
  });
}

function userHasProjectPermission(userId, projectId, permission, callback) {
  if (!userId) return callback(null, false);
  db.get('SELECT owner_id FROM projects WHERE id = ?', projectId, (err, project) => {
    if (err || !project) return callback(err || new Error('Projekt nicht gefunden'));
    if (project.owner_id === userId) return callback(null, true);
    getUserProjectRoles(projectId, userId, (err2, roles) => {
      if (err2) return callback(err2);
      const has = roles.some(role => (role.permissions || '').split(',').map(p => p.trim()).includes(permission));
      callback(null, has);
    });
  });
}

function getProjectRoles(projectId, callback) {
  db.all('SELECT * FROM roles WHERE project_id = ? ORDER BY name', projectId, callback);
}

function getUserProjectRoles(projectId, userId, callback) {
  db.all(`SELECT r.* FROM roles r
    JOIN user_roles ur ON ur.role_id = r.id
    WHERE ur.project_id = ? AND ur.user_id = ?`, [projectId, userId], callback);
}

function getUserProjectPermissions(userId, projectId, callback) {
  if (!userId) return callback(null, {});
  db.get('SELECT owner_id FROM projects WHERE id = ?', [projectId], (err, project) => {
    if (err || !project) return callback(err || new Error('Projekt nicht gefunden'));
    if (project.owner_id === userId) {
      const all = {};
      PROJECT_PERMISSIONS.forEach(p => { all[p.key] = true; });
      all.isOwner = true;
      return callback(null, all);
    }
    getUserProjectRoles(projectId, userId, (err2, roles) => {
      if (err2) return callback(err2);
      const perms = { isOwner: false };
      roles.forEach(role => {
        (role.permissions || '').split(',').map(p => p.trim()).filter(Boolean).forEach(key => {
          perms[key] = true;
        });
      });
      callback(null, perms);
    });
  });
}

function buildCategoryTree(categories) {
  const byParent = {};
  (categories || []).forEach(cat => {
    const parentKey = cat.parent_id || 0;
    if (!byParent[parentKey]) byParent[parentKey] = [];
    byParent[parentKey].push(cat);
  });
  Object.keys(byParent).forEach(key => {
    byParent[key].sort((a, b) => (a.position || 0) - (b.position || 0) || String(a.created_at).localeCompare(String(b.created_at)));
  });
  return byParent;
}

function ensureCitizenAkte(projectId, userId, callback) {
  if (!callback) callback = () => {};
  if (!projectId || !userId) return callback(null, null);
  db.get(
    'SELECT akten_feature_enabled, ic_birthdate_enabled FROM projects WHERE id = ?',
    [projectId],
    (projErr, project) => {
    if (projErr) return callback(projErr);
    if (!project || Number(project.akten_feature_enabled) !== 1) return callback(null, null);
    db.get('SELECT * FROM citizen_akten WHERE project_id = ? AND user_id = ?', [projectId, userId], (err, existing) => {
      if (err) return callback(err);
      if (existing) return callback(null, existing);
      db.get(
        `SELECT ic_name FROM applications
         WHERE project_id = ? AND user_id = ? AND status = 'accepted'
         ORDER BY updated_at DESC, created_at DESC LIMIT 1`,
        [projectId, userId],
        (appErr, application) => {
          if (appErr) return callback(appErr);
          const icName = application && application.ic_name ? String(application.ic_name).trim() : '';
          db.get(
            'SELECT ic_birthdate FROM project_members WHERE project_id = ? AND user_id = ?',
            [projectId, userId],
            (memberErr, member) => {
              if (memberErr) return callback(memberErr);
              const birthdate = member && member.ic_birthdate ? String(member.ic_birthdate).trim() : '';
              db.run(
                `INSERT INTO citizen_akten (project_id, user_id, ic_name, ic_birthdate, status)
                 VALUES (?, ?, ?, ?, 'active')`,
                [projectId, userId, icName, birthdate],
                function (insertErr) {
                  if (insertErr) {
                    if (String(insertErr.message || '').includes('UNIQUE')) {
                      return db.get(
                        'SELECT * FROM citizen_akten WHERE project_id = ? AND user_id = ?',
                        [projectId, userId],
                        callback
                      );
                    }
                    return callback(insertErr);
                  }
                  callback(null, {
                    id: this.lastID,
                    project_id: projectId,
                    user_id: userId,
                    ic_name: icName,
                    ic_birthdate: birthdate,
                    status: 'active'
                  });
                }
              );
            }
          );
        }
      );
    });
  });
}

function syncCitizenAktenForProject(projectId, callback) {
  if (!callback) callback = () => {};
  db.all('SELECT user_id FROM project_members WHERE project_id = ?', [projectId], (err, members) => {
    if (err) return callback(err);
    const rows = members || [];
    let idx = 0;
    const next = () => {
      if (idx >= rows.length) return callback(null);
      const userId = rows[idx++].user_id;
      ensureCitizenAkte(projectId, userId, () => next());
    };
    next();
  });
}

function ensureProjectMember(projectId, userId, callback) {
  if (!userId) return callback(null, null);
  db.get('SELECT * FROM project_members WHERE project_id = ? AND user_id = ?', [projectId, userId], (err, member) => {
    if (err) return callback(err);
    if (member) {
      return ensureCitizenAkte(projectId, userId, () => callback(null, member));
    }
    db.get(
      'SELECT require_member_confirmation FROM projects WHERE id = ?',
      [projectId],
      (projErr, project) => {
        if (projErr) return callback(projErr);
        const requireConfirm = project && Number(project.require_member_confirmation) === 1;
        const status = requireConfirm ? 'pending' : 'confirmed';
        const confirmedBy = requireConfirm ? null : null;
        const insertSql = requireConfirm
          ? 'INSERT INTO project_members (project_id, user_id, status) VALUES (?, ?, ?)'
          : `INSERT INTO project_members (project_id, user_id, status, confirmed_at)
             VALUES (?, ?, ?, CURRENT_TIMESTAMP)`;
        const params = requireConfirm
          ? [projectId, userId, status]
          : [projectId, userId, status];
        db.run(insertSql, params, function (insertErr) {
          if (insertErr) return callback(insertErr);
          const created = {
            id: this.lastID,
            project_id: projectId,
            user_id: userId,
            status,
            confirmed_by: confirmedBy
          };
          ensureCitizenAkte(projectId, userId, () => callback(null, created));
        });
      }
    );
  });
}

function resolveAuthProjectContext(req, loginPath) {
  if (req.customDomainProject) return req.customDomainProject;
  if (req.visitorProject) return req.visitorProject;
  const path = loginPath || req.originalUrl || '';
  const forumMatch = path.match(/\/forum\/([^/]+)\/(?:login|register)/);
  if (forumMatch) return { slug: forumMatch[1], _lookupBySlug: true };
  return null;
}

function touchProjectMemberForAuth(req, userId, loginPath, callback) {
  const context = resolveAuthProjectContext(req, loginPath);
  if (!context || !userId) return callback();
  if (context._lookupBySlug) {
    return getActiveProjectBySlug(context.slug, (err, project) => {
      if (err || !project) return callback();
      ensureProjectMember(project.id, userId, callback);
    });
  }
  ensureProjectMember(context.id, userId, callback);
}

function userCanUseVehicleRegistration(project, userId, callback) {
  if (!userId) return callback(null, false);
  const mode = project.vehicle_registration_mode || 'all_registered';
  if (mode === 'all_registered') return callback(null, true);
  db.get('SELECT status FROM project_members WHERE project_id = ? AND user_id = ?', [project.id, userId], (err, member) => {
    if (err) return callback(err);
    callback(null, member && member.status === 'confirmed');
  });
}

function normalizeHuDueDate(value) {
  const raw = (value || '').trim();
  if (!raw) return '';
  if (/^\d{4}-\d{2}-\d{2}$/.test(raw)) return raw;
  const match = raw.match(/^(\d{1,2})\.(\d{1,2})\.(\d{4})$/);
  if (!match) return null;
  const day = match[1].padStart(2, '0');
  const month = match[2].padStart(2, '0');
  const year = match[3];
  const date = new Date(`${year}-${month}-${day}T12:00:00`);
  if (Number.isNaN(date.getTime()) || date.getUTCFullYear() !== Number(year) || date.getUTCMonth() + 1 !== Number(month) || date.getUTCDate() !== Number(day)) {
    return null;
  }
  return `${year}-${month}-${day}`;
}

function normalizeIcBirthdate(value) {
  return normalizeHuDueDate(value);
}

function formatIcBirthdateDisplay(value) {
  const iso = normalizeIcBirthdate(value);
  if (!iso) return '';
  const [year, month, day] = iso.split('-');
  return `${day}.${month}.${year}`;
}

const BIRTHDATE_MODES = ['off', 'ic', 'real'];
const BIRTHDATE_MODE_LABELS = {
  off: 'Aus',
  ic: 'IC-Geburtsdatum',
  real: 'Echtes Geburtsdatum'
};

function normalizeBirthdateMode(value) {
  const mode = String(value || '').trim().toLowerCase();
  return BIRTHDATE_MODES.includes(mode) ? mode : 'off';
}

function getBirthdateMode(project) {
  if (!project) return 'off';
  if (project.birthdate_mode) return normalizeBirthdateMode(project.birthdate_mode);
  // Fallback für ältere Daten ohne birthdate_mode
  return Number(project.ic_birthdate_enabled) === 1 ? 'ic' : 'off';
}

function birthdateRequired(project) {
  return getBirthdateMode(project) !== 'off';
}

function getBirthdateFieldLabel(project) {
  return getBirthdateMode(project) === 'real'
    ? 'Echtes Geburtsdatum'
    : 'IC-Geburtsdatum';
}

function getBirthdateHelpText(project) {
  return getBirthdateMode(project) === 'real'
    ? 'Dein echtes Geburtsdatum (Format TT.MM.JJJJ).'
    : 'Dein Ingame-/Charakter-Geburtsdatum (Format TT.MM.JJJJ).';
}

/** @deprecated use birthdateRequired */
function icBirthdateEnabled(project) {
  return birthdateRequired(project);
}

function saveMemberIcBirthdate(projectId, userId, birthdate, callback) {
  if (!callback) callback = () => {};
  const safeDate = birthdate || '';
  db.run(
    `UPDATE project_members SET ic_birthdate = ? WHERE project_id = ? AND user_id = ?`,
    [safeDate, projectId, userId],
    err => {
      if (err) return callback(err);
      db.run(
        `UPDATE citizen_akten SET ic_birthdate = ?, updated_at = CURRENT_TIMESTAMP
         WHERE project_id = ? AND user_id = ?`,
        [safeDate, projectId, userId],
        () => callback(null)
      );
    }
  );
}

function getProjectIcBirthdatePath(project, isCustomDomain) {
  return isCustomDomain ? '/ic-daten' : `/forum/${project.slug}/ic-daten`;
}

function pathAllowsMissingIcBirthdate(req, project) {
  const fullPath = String(req.originalUrl || '').split('?')[0];
  const path = String(req.path || '').split('?')[0];
  const slug = project && project.slug ? String(project.slug) : '';
  const candidates = [fullPath, path];
  const allowed = [
    '/login',
    '/register',
    '/logout',
    '/ic-daten',
    `/forum/${slug}/login`,
    `/forum/${slug}/register`,
    `/forum/${slug}/ic-daten`,
    `/forum/${slug}/logout`
  ];
  if (candidates.some(p => allowed.includes(p))) return true;
  if (candidates.some(p => p.startsWith('/admin/'))) return true;
  if (candidates.some(p => p.startsWith('/css/') || p.startsWith('/js/') || p.startsWith('/uploads/') || p.startsWith('/api/'))) return true;
  if (candidates.some(p => p === '/favicon.ico')) return true;
  return false;
}

function maybeRedirectMissingIcBirthdate(req, res, project, callback) {
  if (!callback) callback = () => {};
  if (!project || !req.session.user || !icBirthdateEnabled(project)) return callback();
  if (pathAllowsMissingIcBirthdate(req, project)) return callback();
  if (isSystemAdmin(req.session.user) || Number(project.owner_id) === Number(req.session.user.id)) return callback();
  db.get(
    'SELECT ic_birthdate FROM project_members WHERE project_id = ? AND user_id = ?',
    [project.id, req.session.user.id],
    (err, member) => {
      if (err) {
        console.error('ic birthdate check failed', err);
        return callback();
      }
      if (member && String(member.ic_birthdate || '').trim()) return callback();
      const isCustomDomain = !!(req.customDomainProject && req.customDomainProject.id === project.id);
      req.session.flash = {
        type: 'warning',
        text: 'Bitte trage dein ' + getBirthdateFieldLabel(project) + ' nach, bevor du das Forum weiter nutzt.'
      };
      return res.redirect(getProjectIcBirthdatePath(project, isCustomDomain));
    }
  );
}

function getVehicleHuDateMode(project) {
  return project && project.vehicle_hu_date_mode === 'ingame' ? 'ingame' : 'real';
}

function projectRequiresEmail(project) {
  // Standard: Anmeldung mit E-Mail (1 / unset). Nur explizit 0 = ohne E-Mail.
  return !(project && Number(project.auth_require_email) === 0);
}

function isValidUserEmail(value) {
  const email = String(value || '').trim().toLowerCase();
  return email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function normalizeNoEmailLocalPart(name) {
  const key = String(name || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  return key || 'user';
}

function buildNoEmailPlaceholder(project, username) {
  const slug = String((project && project.slug) || 'forum')
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, '')
    .slice(0, 40) || 'forum';
  return `noemail.${slug}.${normalizeNoEmailLocalPart(username)}@users.local`;
}

function getVehicleUnregisteredPolicy(project) {
  return project && project.vehicle_unregistered_policy === 'delete' ? 'delete' : 'keep';
}

function getVehicleUnregisteredPolicyLabel(policy) {
  return policy === 'delete' ? 'Aus Register löschen' : 'Im Register behalten';
}

function vehiclePlayerEditEnabled(project) {
  // Standard: Spieler dürfen bearbeiten (wie bisher). Nur explizit 0 schaltet ab.
  if (!project) return true;
  if (project.vehicle_player_edit_enabled === undefined || project.vehicle_player_edit_enabled === null) return true;
  return Number(project.vehicle_player_edit_enabled) === 1;
}

const VEHICLE_REGISTRATION_STATUS_LABELS = {
  pending: 'Anmeldung in Prüfung',
  approved: 'Angemeldet',
  rejected: 'Abgelehnt',
  unregister_pending: 'Abmeldung in Prüfung',
  unregistered: 'Abgemeldet'
};

function getVehicleRegistrationStatusLabel(status) {
  return VEHICLE_REGISTRATION_STATUS_LABELS[status] || status;
}

function getVehicleStatusBadgeClass(status) {
  switch (status) {
    case 'approved':
      return 'active';
    case 'unregistered':
      return 'disabled';
    case 'rejected':
      return 'danger';
    case 'pending':
      return 'warning';
    case 'unregister_pending':
      return 'info';
    default:
      return '';
  }
}

function parseVehicleStatusFilter(value) {
  const filter = String(value || '').trim().toLowerCase();
  const map = {
    '': '',
    all: '',
    angemeldet: 'approved',
    approved: 'approved',
    abgemeldet: 'unregistered',
    unregistered: 'unregistered',
    pruefung: 'review',
    review: 'review',
    pending: 'pending',
    unregister_pending: 'unregister_pending',
    rejected: 'rejected',
    abgelehnt: 'rejected'
  };
  return Object.prototype.hasOwnProperty.call(map, filter) ? map[filter] : '';
}

function buildVehicleStatusSqlClause(statusFilter, alias = 'vr') {
  const statusCol = alias ? `${alias}.status` : 'status';
  switch (statusFilter) {
    case 'approved':
      return ` AND ${statusCol} = 'approved'`;
    case 'unregistered':
      return ` AND ${statusCol} = 'unregistered'`;
    case 'pending':
      return ` AND ${statusCol} = 'pending'`;
    case 'unregister_pending':
      return ` AND ${statusCol} = 'unregister_pending'`;
    case 'rejected':
      return ` AND ${statusCol} = 'rejected'`;
    case 'review':
      return ` AND ${statusCol} IN ('pending', 'unregister_pending')`;
    default:
      return '';
  }
}

function buildAdminVehiclesQuery(projectSlug, options = {}) {
  const params = new URLSearchParams();
  if (options.company) params.set('company', options.company);
  if (options.companySort && options.companySort !== 'asc') params.set('company_sort', options.companySort);
  if (options.status !== undefined) {
    if (options.status === '' || options.status === 'all') params.set('status', 'all');
    else params.set('status', options.status);
  }
  if (options.q) params.set('q', options.q);
  const query = params.toString();
  return `/admin/project/${projectSlug}/vehicles${query ? `?${query}` : ''}`;
}

function getAdminVehiclesRedirect(req) {
  const fallback = `/admin/project/${req.project.slug}/vehicles`;
  const prefix = `/admin/project/${req.project.slug}/vehicles`;
  const candidates = [];
  if (req.body && req.body.returnTo) candidates.push(req.body.returnTo);
  const referrer = req.get('Referer') || req.get('Referrer');
  if (referrer) {
    try {
      const url = new URL(referrer);
      candidates.push(url.pathname + (url.search || ''));
    } catch (err) {
      // ignore invalid referrer
    }
  }
  for (const candidate of candidates) {
    const cleaned = safeRedirectPath(candidate, '');
    if (cleaned === prefix || cleaned.startsWith(`${prefix}?`)) {
      return cleaned;
    }
  }
  return fallback;
}

function buildVehiclePageQuery(vehiclePath, options = {}) {
  const params = new URLSearchParams();
  if (options.status !== undefined) {
    if (options.status === '' || options.status === 'all') params.set('status', 'all');
    else params.set('status', options.status);
  }
  const query = params.toString();
  return `${vehiclePath}${query ? `?${query}` : ''}`;
}

function normalizeVehicleCompanyName(value) {
  const cleaned = sanitize(String(value || '').trim());
  if (!cleaned) return '';
  if (cleaned.length > 120) return null;
  return cleaned;
}

function normalizeVehicleTypePresetName(value) {
  const cleaned = sanitize(String(value || '').trim());
  if (!cleaned) return '';
  if (cleaned.length > 80) return null;
  return cleaned;
}

function loadVehicleTypePresets(projectId, callback) {
  db.all(`SELECT id, name, sort_order, created_at
    FROM vehicle_type_presets
    WHERE project_id = ?
    ORDER BY sort_order ASC, name COLLATE NOCASE ASC`, [projectId], (err, rows) => {
    if (err) return callback(err);
    callback(null, rows || []);
  });
}

function getVehicleCompanyGroupLabel(companyName) {
  const trimmed = String(companyName || '').trim();
  return trimmed || 'Ohne Firma';
}

function groupVehicleRegistrationsByCompany(registrations) {
  const groups = new Map();
  (registrations || []).forEach(reg => {
    const label = getVehicleCompanyGroupLabel(reg.company_name);
    if (!groups.has(label)) groups.set(label, []);
    groups.get(label).push(reg);
  });
  return Array.from(groups.entries())
    .map(([companyName, items]) => ({ companyName, items }));
}

function parseVehicleCompanySort(value) {
  const sort = String(value || 'asc').trim().toLowerCase();
  if (sort === 'desc' || sort === 'count_desc' || sort === 'count_asc') return sort;
  return 'asc';
}

function sortVehicleCompanyGroups(groups, companySort) {
  const sorted = [...(groups || [])];
  switch (companySort) {
    case 'desc':
      sorted.sort((a, b) => b.companyName.localeCompare(a.companyName, 'de', { sensitivity: 'base' }));
      break;
    case 'count_desc':
      sorted.sort((a, b) => (
        b.items.length - a.items.length
        || a.companyName.localeCompare(b.companyName, 'de', { sensitivity: 'base' })
      ));
      break;
    case 'count_asc':
      sorted.sort((a, b) => (
        a.items.length - b.items.length
        || a.companyName.localeCompare(b.companyName, 'de', { sensitivity: 'base' })
      ));
      break;
    default:
      sorted.sort((a, b) => a.companyName.localeCompare(b.companyName, 'de', { sensitivity: 'base' }));
  }
  return sorted;
}

function buildAdminVehiclesSearchClause(searchQuery, alias = 'vr') {
  const q = String(searchQuery || '').trim();
  if (!q) return { clause: '', params: [] };
  const pattern = `%${q.replace(/[%_\\]/g, '\\$&')}%`;
  return {
    clause: ` AND (
      ${alias}.license_plate LIKE ? ESCAPE '\\'
      OR ${alias}.vehicle_type LIKE ? ESCAPE '\\'
      OR ${alias}.vehicle_model LIKE ? ESCAPE '\\'
      OR ${alias}.company_name LIKE ? ESCAPE '\\'
      OR u.name LIKE ? ESCAPE '\\'
      OR u.email LIKE ? ESCAPE '\\'
    )`,
    params: [pattern, pattern, pattern, pattern, pattern, pattern]
  };
}

const PROJECT_ADMIN_PERMISSION_KEYS = PROJECT_PERMISSIONS.map(permission => permission.key);

function userHasAnyProjectAdminPermission(permissions) {
  if (!permissions) return false;
  if (permissions.isOwner || permissions.isSystemAdmin) return true;
  return PROJECT_ADMIN_PERMISSION_KEYS.some(key => permissions[key]);
}

function getProjectAdminLandingPath(projectSlug, permissions, project) {
  const pa = permissions || {};
  if (pa.isOwner || pa.isSystemAdmin) return `/admin/project/${projectSlug}`;
  if (pa.manage_project) return `/admin/project/${projectSlug}/settings`;
  if (pa.manage_categories) return `/admin/project/${projectSlug}/categories`;
  if (pa.manage_roles) return `/admin/project/${projectSlug}/roles`;
  if (pa.manage_bans) return `/admin/project/${projectSlug}/bans`;
  if (pa.manage_reports && project && Number(project.player_reports_feature_enabled) === 1) {
    return `/admin/project/${projectSlug}/reports`;
  }
  if (project && Number(project.vehicle_feature_enabled) === 1 && (pa.view_vehicles || pa.manage_vehicles || pa.manage_vehicle_hu)) {
    return `/admin/project/${projectSlug}/vehicles`;
  }
  if (pa.manage_members || pa.manage_roles) {
    return `/admin/project/${projectSlug}/members`;
  }
  if (project && Number(project.operation_reports_feature_enabled) === 1 && (pa.manage_einsatzberichte || pa.create_einsatzberichte)) {
    return `/admin/project/${projectSlug}/einsatzberichte`;
  }
  if (project && Number(project.feature_requests_feature_enabled) === 1 && pa.manage_feature_requests) {
    return `/admin/project/${projectSlug}/feature-requests`;
  }
  if (project && Number(project.docs_feature_enabled) === 1 && pa.manage_docs) {
    return `/admin/project/${projectSlug}/docs`;
  }
  if (project && Number(project.akten_feature_enabled) === 1 && (pa.view_akten || pa.manage_akten)) {
    return `/admin/project/${projectSlug}/akten`;
  }
  if (project && Number(project.applications_feature_enabled) === 1 && pa.manage_applications) {
    return `/admin/project/${projectSlug}/bewerbungen`;
  }
  if (project && Number(project.polls_feature_enabled) === 1 && pa.manage_polls) {
    return `/admin/project/${projectSlug}/polls`;
  }
  if (project && Number(project.events_feature_enabled) === 1 && pa.manage_events) {
    return `/admin/project/${projectSlug}/events`;
  }
  if (project && Number(project.automod_feature_enabled) === 1 && pa.manage_automod) {
    return `/admin/project/${projectSlug}/automod`;
  }
  if (project && Number(project.stats_feature_enabled) === 1 && pa.view_stats) {
    return `/admin/project/${projectSlug}/stats`;
  }
  if (pa.manage_tickets) return `/admin/project/${projectSlug}/tickets`;
  return `/admin/project/${projectSlug}`;
}

function requireProjectAdminAccess(req, res, next) {
  const slug = req.params.slug;
  getProjectBySlug(slug, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    if (!req.session.user) {
      req.session.returnTo = req.originalUrl;
      req.session.flash = { type: 'warning', text: 'Bitte melde dich an, um diese Aktion auszuführen.' };
      return res.redirect('/login');
    }
    if (isSystemAdmin(req.session.user)) {
      req.project = project;
      return attachProjectAdminLocals(req, project, () => next());
    }
    getUserProjectPermissions(req.session.user.id, project.id, (permErr, permissions) => {
      if (permErr) return res.status(500).send('Fehler beim Berechtigungscheck');
      if (!userHasAnyProjectAdminPermission(permissions)) {
        return res.status(403).send('Kein Zugriff auf den Admin-Bereich dieses Projekts.');
      }
      req.project = project;
      req.projectAdmin = permissions;
      next();
    });
  });
}

function insertAdminMainThread(req, res, project, categoryId, title, content) {
  const safeTitle = sanitize(String(title || '').trim());
  const safeContent = sanitize(String(content || '').trim());
  if (!safeTitle || !safeContent) {
    req.session.flash = { type: 'danger', text: 'Titel und Inhalt sind erforderlich.' };
    return res.redirect(`/admin/project/${project.slug}/categories`);
  }
  const writeMode = parseThreadWriteMode(req.body, true);
  const isPinned = parseThreadPinned(req.body, true);
  const additionalBytes = estimateTextBytes(safeTitle) + estimateTextBytes(safeContent);
  rejectIfStorageFull(project.id, additionalBytes, req, res, `/admin/project/${project.slug}/categories`, () => {
    db.run(
      'INSERT INTO threads (category_id, title, content, user_id, write_mode, is_pinned) VALUES (?, ?, ?, ?, ?, ?)',
      [categoryId, safeTitle, safeContent, req.session.user.id, writeMode, isPinned],
      function (insertErr) {
        if (insertErr) {
          req.session.flash = { type: 'danger', text: 'Thread konnte nicht erstellt werden.' };
          return res.redirect(`/admin/project/${project.slug}/categories`);
        }
        req.session.flash = { type: 'success', text: 'Haupt-Thread wurde erstellt.' };
        res.redirect(`/thread/${this.lastID}`);
      }
    );
  });
}

function sanitizeIngameHuDate(value) {
  const cleaned = sanitize(String(value || '').trim());
  if (!cleaned) return '';
  if (cleaned.length > 80) return null;
  return cleaned;
}

function normalizeHuDueDateForProject(project, value) {
  const raw = String(value || '').trim();
  if (!raw) return '';
  if (getVehicleHuDateMode(project) === 'ingame') {
    const cleaned = sanitizeIngameHuDate(raw);
    return cleaned === null ? null : cleaned;
  }
  return normalizeHuDueDate(raw);
}

function formatHuDueDate(value, mode) {
  if (!value) return '';
  if (mode === 'ingame') return String(value);
  const match = String(value).match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (match) return `${match[3]}.${match[2]}.${match[1]}`;
  return String(value);
}

function normalizeAdminVehicleNote(raw) {
  const cleaned = String(raw || '').replace(/\r\n/g, '\n').trim();
  if (!cleaned) return null;
  if (cleaned.length > 500) return cleaned.slice(0, 500);
  return cleaned;
}

function attachProjectAdminLocals(req, project, callback) {
  if (!req.session.user) {
    req.projectAdmin = { isOwner: false, permissions: {} };
    return callback(null);
  }
  if (isSystemAdmin(req.session.user)) {
    const all = { isOwner: true, isSystemAdmin: true };
    PROJECT_PERMISSIONS.forEach(p => { all[p.key] = true; });
    req.projectAdmin = all;
    return callback(null);
  }
  getUserProjectPermissions(req.session.user.id, project.id, (err, permissions) => {
    if (err) return callback(err);
    req.projectAdmin = permissions;
    callback(null);
  });
}

function assignUserRole(projectId, userId, roleId, source, callback) {
  const normalizedRoleId = Number(roleId);
  if (!normalizedRoleId) return callback(new Error('Ungültige Rolle.'));
  db.get('SELECT id FROM roles WHERE id = ? AND project_id = ?', [normalizedRoleId, projectId], (err, role) => {
    if (err) return callback(err);
    if (!role) return callback(new Error('Rolle gehört nicht zu diesem Projekt.'));
    db.run(
      'INSERT OR IGNORE INTO user_roles (project_id, user_id, role_id, source) VALUES (?, ?, ?, ?)',
      [projectId, userId, normalizedRoleId, source],
      callback
    );
  });
}

function normalizeLineBreaks(text) {
  return String(text || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

function escapeHtmlText(text) {
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatPlainText(text, maxLength) {
  let normalized = normalizeLineBreaks(text);
  if (typeof maxLength === 'number' && maxLength > 0 && normalized.length > maxLength) {
    normalized = normalized.slice(0, maxLength) + '…';
  }
  return escapeHtmlText(normalized).replace(/\n/g, '<br>');
}

function decodeBasicHtmlEntities(text) {
  return String(text || '')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#0*39;/g, "'")
    .replace(/&amp;/g, '&');
}

// Plain-text fields that are escaped on output (formatPlainText). Do NOT run through
// sanitize-html: it silently strips tag-like snippets such as "<in Arbeit>".
function normalizePlainTextField(value, { maxLength = 2000 } = {}) {
  let text = decodeBasicHtmlEntities(normalizeLineBreaks(value)).trim();
  if (maxLength > 0 && text.length > maxLength) {
    text = text.slice(0, maxLength).trim();
  }
  return text;
}

function sanitize(text) {
  return sanitizeHtml(normalizeLineBreaks(text), {
    allowedTags: ['b', 'i', 'em', 'strong', 'a', 'br', 'p', 'ul', 'ol', 'li'],
    allowedAttributes: {
      a: ['href', 'rel', 'target']
    },
    allowedSchemes: ['http', 'https', 'mailto']
  });
}

const THEME_VARIANTS = [
  'modern', 'frost', 'sunset', 'forest', 'midnight',
  'glass', 'brutalist', 'soft', 'editorial', 'neon-grid', 'corporate', 'comic',
  'terminal', 'luxury', 'retro', 'paper', 'hud', 'noir'
];
const FONT_VARIANTS = [
  'sans', 'serif', 'mono', 'inter', 'outfit', 'space-grotesk', 'poppins', 'rubik', 'dm-sans',
  'merriweather', 'source-serif', 'jetbrains-mono',
  'bebas', 'playfair', 'raleway', 'archivo', 'syne'
];
const COLOR_VARIANTS = [
  'default', 'sunrise', 'ice', 'forest', 'neon',
  'crimson', 'amber', 'ocean', 'slate', 'rose', 'lime', 'indigo',
  'gold', 'mono', 'arctic', 'ember', 'teal', 'violet', 'sand', 'cyber',
  'blood', 'mint', 'copper', 'lavender', 'steel', 'honey', 'navy', 'poison'
];
const LAYOUT_VARIANTS = ['classic', 'magazine', 'compact', 'list', 'split'];
const BACKGROUND_VARIANTS = [
  'center-vignette', 'center-circle', 'standard', 'decorative-soft', 'decorative-ornate',
  'white', 'center-grid', 'center-stripes', 'pattern', 'aurora', 'spotlight', 'diagonal'
];
const HEADER_VARIANTS = ['logo-left', 'centered', 'banner', 'minimal', 'stacked'];
const FONT_SIZE_VARIANTS = ['sm', 'md', 'lg', 'xl'];
const RADIUS_VARIANTS = ['theme', 'sharp', 'soft', 'round', 'pill'];
const DENSITY_VARIANTS = ['compact', 'normal', 'comfortable'];
const BUTTON_STYLE_VARIANTS = ['gradient', 'solid', 'soft', 'outline', 'neon', 'brutal'];
const SHADOW_STYLE_VARIANTS = ['none', 'soft', 'medium', 'hard', 'glow'];
const CONTENT_WIDTH_VARIANTS = ['narrow', 'normal', 'wide', 'full'];
const CARD_STYLE_VARIANTS = ['theme', 'flat', 'elevated', 'outlined', 'glass'];
const BORDER_WEIGHT_VARIANTS = ['thin', 'normal', 'thick'];
const LOGO_SIZE_VARIANTS = ['sm', 'md', 'lg'];
const HEADING_STYLE_VARIANTS = ['normal', 'bold', 'display'];
const NAV_STYLE_VARIANTS = ['pills', 'underline', 'block', 'chips', 'minimal', 'tabs', 'segmented', 'filled'];
const HERO_STYLE_VARIANTS = ['classic', 'bold', 'split', 'minimal', 'cinematic', 'center', 'banner-bleed', 'panel'];
const LIST_STYLE_VARIANTS = ['cards', 'rows', 'feed', 'tiles', 'timeline', 'magazine', 'compact', 'board'];
const ACCENT_STYLE_VARIANTS = ['none', 'bar', 'top-line', 'glow-edge', 'stamp', 'corner', 'outline', 'ribbon'];
const TEXTURE_VARIANTS = ['none', 'grain', 'mesh', 'dots', 'scanlines', 'hex', 'carbon', 'paper', 'noise-heavy'];
const MOTION_VARIANTS = ['none', 'subtle', 'lively', 'float', 'press'];
const CONTRAST_VARIANTS = ['soft', 'normal', 'high', 'punchy', 'muted'];
const CUSTOM_CSS_MAX_LENGTH = 16000;
const HOME_BLOCK_IDS = ['hero', 'modules', 'status', 'discord', 'categories'];
const NAV_ITEM_KEYS = ['vehicles', 'einsatzberichte', 'server-status', 'feature-requests', 'docs', 'applications', 'polls', 'events', 'akte', 'bescheide', 'report'];

const PROJECT_THEMES = [
  { key: 'modern', label: 'Modern', description: 'Weiche Karten, großzügig' },
  { key: 'frost', label: 'Frost', description: 'Kühl, klar, mittlere Radien' },
  { key: 'sunset', label: 'Sunset', description: 'Sehr rund und weich' },
  { key: 'forest', label: 'Forest', description: 'Ruhig, etwas eckiger' },
  { key: 'midnight', label: 'Midnight', description: 'Kompakt und kantig' },
  { key: 'glass', label: 'Glass', description: 'Glas/Blur, transparente Flächen' },
  { key: 'brutalist', label: 'Brutalist', description: 'Hart, eckig, starke Kontraste' },
  { key: 'soft', label: 'Soft', description: 'Pastellige, luftige Surfaces' },
  { key: 'editorial', label: 'Editorial', description: 'Magazin-Look, ruhige Karten' },
  { key: 'neon-grid', label: 'Neon Grid', description: 'Tech mit leuchtenden Kanten' },
  { key: 'corporate', label: 'Corporate', description: 'Clean, flach, business' },
  { key: 'comic', label: 'Comic', description: 'Dicke Borders, poppig' },
  { key: 'terminal', label: 'Terminal', description: 'Hack/Console, mono, hart' },
  { key: 'luxury', label: 'Luxury', description: 'Edel, serif, viel Goldraum' },
  { key: 'retro', label: 'Retro', description: '80s Arcade, knallig' },
  { key: 'paper', label: 'Paper', description: 'Print/Zeitung, hell' },
  { key: 'hud', label: 'HUD', description: 'Taktisches Interface' },
  { key: 'noir', label: 'Noir', description: 'Filmisch, hoher Kontrast' }
];
const PROJECT_FONTS = [
  { key: 'sans', label: 'System Sans', description: 'Klare System-Sans', google: null },
  { key: 'serif', label: 'System Serif', description: 'Klassische Serifen', google: null },
  { key: 'mono', label: 'System Mono', description: 'Technische Mono', google: null },
  { key: 'inter', label: 'Inter', description: 'Modern & neutral', google: 'Inter:wght@400;500;600;700' },
  { key: 'outfit', label: 'Outfit', description: 'Soft geometric', google: 'Outfit:wght@400;500;600;700' },
  { key: 'space-grotesk', label: 'Space Grotesk', description: 'Tech / urban', google: 'Space+Grotesk:wght@400;500;600;700' },
  { key: 'poppins', label: 'Poppins', description: 'Friendly rounded', google: 'Poppins:wght@400;500;600;700' },
  { key: 'rubik', label: 'Rubik', description: 'Klar & rund', google: 'Rubik:wght@400;500;600;700' },
  { key: 'dm-sans', label: 'DM Sans', description: 'Clean editorial', google: 'DM+Sans:wght@400;500;600;700' },
  { key: 'merriweather', label: 'Merriweather', description: 'Serif für Stories', google: 'Merriweather:wght@400;700' },
  { key: 'source-serif', label: 'Source Serif', description: 'Klassisch lesbar', google: 'Source+Serif+4:opsz,wght@8..60,400;600;700' },
  { key: 'jetbrains-mono', label: 'JetBrains Mono', description: 'Code / taktisch', google: 'JetBrains+Mono:wght@400;500;600;700' },
  { key: 'bebas', label: 'Bebas Neue', description: 'Display / laut', google: 'Bebas+Neue' },
  { key: 'playfair', label: 'Playfair Display', description: 'Luxus-Serif', google: 'Playfair+Display:wght@400;600;700' },
  { key: 'raleway', label: 'Raleway', description: 'Elegant schmal', google: 'Raleway:wght@400;500;600;700' },
  { key: 'archivo', label: 'Archivo', description: 'Stark & modern', google: 'Archivo:wght@400;500;600;700' },
  { key: 'syne', label: 'Syne', description: 'Expressive Display', google: 'Syne:wght@400;600;700;800' }
];
const PROJECT_COLORS = [
  { key: 'default', label: 'Purple', swatch: '#a855f7' },
  { key: 'sunrise', label: 'Sunrise', swatch: '#fb7185' },
  { key: 'ice', label: 'Ice', swatch: '#38bdf8' },
  { key: 'forest', label: 'Forest', swatch: '#22c55e' },
  { key: 'neon', label: 'Neon', swatch: '#8b5cf6' },
  { key: 'crimson', label: 'Crimson', swatch: '#ef4444' },
  { key: 'amber', label: 'Amber', swatch: '#f59e0b' },
  { key: 'ocean', label: 'Ocean', swatch: '#0ea5e9' },
  { key: 'slate', label: 'Slate', swatch: '#64748b' },
  { key: 'rose', label: 'Rose', swatch: '#e11d48' },
  { key: 'lime', label: 'Lime', swatch: '#84cc16' },
  { key: 'indigo', label: 'Indigo', swatch: '#6366f1' },
  { key: 'gold', label: 'Gold', swatch: '#eab308' },
  { key: 'mono', label: 'Mono', swatch: '#e5e7eb' },
  { key: 'arctic', label: 'Arctic', swatch: '#67e8f9' },
  { key: 'ember', label: 'Ember', swatch: '#f97316' },
  { key: 'teal', label: 'Teal', swatch: '#14b8a6' },
  { key: 'violet', label: 'Violet', swatch: '#c026d3' },
  { key: 'sand', label: 'Sand', swatch: '#d6a36a' },
  { key: 'cyber', label: 'Cyber', swatch: '#22d3ee' },
  { key: 'blood', label: 'Blood', swatch: '#991b1b' },
  { key: 'mint', label: 'Mint', swatch: '#5eead4' },
  { key: 'copper', label: 'Copper', swatch: '#b45309' },
  { key: 'lavender', label: 'Lavender', swatch: '#c4b5fd' },
  { key: 'steel', label: 'Steel', swatch: '#64748b' },
  { key: 'honey', label: 'Honey', swatch: '#f59e0b' },
  { key: 'navy', label: 'Navy', swatch: '#1e3a8a' },
  { key: 'poison', label: 'Poison', swatch: '#a3e635' }
];
const FONT_SIZE_OPTIONS = [
  { key: 'sm', label: 'Klein', description: 'Kompakter Fließtext' },
  { key: 'md', label: 'Normal', description: 'Standardgröße' },
  { key: 'lg', label: 'Groß', description: 'Luftiger und lesbarer' },
  { key: 'xl', label: 'Sehr groß', description: 'Maximale Lesbarkeit' }
];
const RADIUS_OPTIONS = [
  { key: 'theme', label: 'Vom Theme', description: 'Radien wie in der Design-Variante' },
  { key: 'sharp', label: 'Eckig', description: 'Fast keine Rundungen' },
  { key: 'soft', label: 'Weich', description: 'Leichte Rundungen' },
  { key: 'round', label: 'Rund', description: 'Deutlich abgerundet' },
  { key: 'pill', label: 'Pill', description: 'Buttons und Chips stark gerundet' }
];
const DENSITY_OPTIONS = [
  { key: 'compact', label: 'Kompakt', description: 'Weniger Abstand, mehr Inhalt' },
  { key: 'normal', label: 'Normal', description: 'Ausgewogene Abstände' },
  { key: 'comfortable', label: 'Luftig', description: 'Mehr Whitespace' }
];
const BUTTON_STYLE_OPTIONS = [
  { key: 'gradient', label: 'Gradient', description: 'Farbverlauf wie bisher' },
  { key: 'solid', label: 'Solid', description: 'Einfarbige Buttons' },
  { key: 'soft', label: 'Soft', description: 'Sanfte, getönte Flächen' },
  { key: 'outline', label: 'Outline', description: 'Nur Rahmen, transparent' },
  { key: 'neon', label: 'Neon', description: 'Leuchtender Glow-Rand' },
  { key: 'brutal', label: 'Brutal', description: 'Harte Kanten, Offset-Schatten' }
];
const SHADOW_STYLE_OPTIONS = [
  { key: 'none', label: 'Keine', description: 'Flach ohne Schatten' },
  { key: 'soft', label: 'Weich', description: 'Dezente Tiefe' },
  { key: 'medium', label: 'Mittel', description: 'Klarer Schatten' },
  { key: 'hard', label: 'Hart', description: 'Starke, kantige Schatten' },
  { key: 'glow', label: 'Glow', description: 'Leuchtender Akzent-Schatten' }
];
const CONTENT_WIDTH_OPTIONS = [
  { key: 'narrow', label: 'Schmal', description: 'Fokussierter Lesebereich' },
  { key: 'normal', label: 'Normal', description: 'Standardbreite' },
  { key: 'wide', label: 'Breit', description: 'Mehr Horizontalraum' },
  { key: 'full', label: 'Vollbreit', description: 'Fast volle Viewport-Breite' }
];
const CARD_STYLE_OPTIONS = [
  { key: 'theme', label: 'Vom Theme', description: 'Karten wie in der Design-Variante' },
  { key: 'flat', label: 'Flat', description: 'Ohne Schatten, ruhig' },
  { key: 'elevated', label: 'Elevated', description: 'Deutlich angehoben' },
  { key: 'outlined', label: 'Outlined', description: 'Stärkerer Rahmen' },
  { key: 'glass', label: 'Glass', description: 'Halbtransparent mit Blur' }
];
const BORDER_WEIGHT_OPTIONS = [
  { key: 'thin', label: 'Dünn', description: 'Hairline-Rahmen' },
  { key: 'normal', label: 'Normal', description: 'Standard-Rahmen' },
  { key: 'thick', label: 'Dick', description: 'Auffällige Borders' }
];
const LOGO_SIZE_OPTIONS = [
  { key: 'sm', label: 'Klein', description: 'Kompaktes Logo' },
  { key: 'md', label: 'Normal', description: 'Standardgröße' },
  { key: 'lg', label: 'Groß', description: 'Logo als Blickfang' }
];
const HEADING_STYLE_OPTIONS = [
  { key: 'normal', label: 'Normal', description: 'Ausgewogene Überschriften' },
  { key: 'bold', label: 'Bold', description: 'Kräftigere Titel' },
  { key: 'display', label: 'Display', description: 'Große, expressive Headlines' }
];
const NAV_STYLE_OPTIONS = [
  { key: 'pills', label: 'Pills', description: 'Runde Chips mit Abstand' },
  { key: 'underline', label: 'Underline', description: 'Aktiver Tab mit Unterstrich' },
  { key: 'block', label: 'Block', description: 'Volle Rechteck-Buttons' },
  { key: 'chips', label: 'Chips', description: 'Kleine farbige Tags' },
  { key: 'minimal', label: 'Minimal', description: 'Nur Textlinks' },
  { key: 'tabs', label: 'Tabs', description: 'Zusammenhängende Tab-Leiste' },
  { key: 'segmented', label: 'Segmented', description: 'iOS-Style Segment Control' },
  { key: 'filled', label: 'Filled Bar', description: 'Durchgehende Nav-Fläche' }
];
const HERO_STYLE_OPTIONS = [
  { key: 'classic', label: 'Classic', description: 'Normale Hero-Karte' },
  { key: 'bold', label: 'Bold', description: 'Riesige Headline' },
  { key: 'split', label: 'Split', description: 'Text links, Panel rechts' },
  { key: 'minimal', label: 'Minimal', description: 'Fast ohne Karte' },
  { key: 'cinematic', label: 'Cinematic', description: 'Großer dramatischer Block' },
  { key: 'center', label: 'Centered', description: 'Alles mittig zentriert' },
  { key: 'banner-bleed', label: 'Bleed', description: 'Randlos, vollbreit' },
  { key: 'panel', label: 'Panel', description: 'Dicke Rahmen, HUD-Panel' }
];
const LIST_STYLE_OPTIONS = [
  { key: 'cards', label: 'Karten', description: 'Klassische Karten' },
  { key: 'rows', label: 'Zeilen', description: 'Flache Listenzeilen' },
  { key: 'feed', label: 'Feed', description: 'Große Feed-Karten' },
  { key: 'tiles', label: 'Tiles', description: 'Gleichmäßige Kacheln' },
  { key: 'timeline', label: 'Timeline', description: 'Vertikale Zeitlinie' },
  { key: 'magazine', label: 'Magazine', description: 'Erste Karte groß' },
  { key: 'compact', label: 'Compact', description: 'Sehr dichte Zeilen' },
  { key: 'board', label: 'Board', description: 'Kanban-ähnliche Spalten' }
];
const ACCENT_STYLE_OPTIONS = [
  { key: 'none', label: 'Kein Akzent', description: 'Keine Extra-Markierung' },
  { key: 'bar', label: 'Seitenbalken', description: 'Dicker Streifen links' },
  { key: 'top-line', label: 'Topline', description: 'Farbige Linie oben' },
  { key: 'glow-edge', label: 'Glow Edge', description: 'Leuchtender Rand' },
  { key: 'stamp', label: 'Stamp', description: 'Farbblob in der Ecke' },
  { key: 'corner', label: 'Corner Cut', description: 'Abgeschnittene Ecke' },
  { key: 'outline', label: 'Outline', description: 'Starker Akzent-Rahmen' },
  { key: 'ribbon', label: 'Ribbon', description: 'Band oben links' }
];
const TEXTURE_OPTIONS = [
  { key: 'none', label: 'Clean', description: 'Keine Textur' },
  { key: 'grain', label: 'Grain', description: 'Filmgrain über allem' },
  { key: 'mesh', label: 'Mesh', description: 'Raster / Grid' },
  { key: 'dots', label: 'Dots', description: 'Punktmuster' },
  { key: 'scanlines', label: 'Scanlines', description: 'CRT-Linien' },
  { key: 'hex', label: 'Hex', description: 'Wabenmuster' },
  { key: 'carbon', label: 'Carbon', description: 'Carbon-Fiber Look' },
  { key: 'paper', label: 'Paper', description: 'Papierstruktur' },
  { key: 'noise-heavy', label: 'Heavy Noise', description: 'Starkes Rauschen' }
];
const MOTION_OPTIONS = [
  { key: 'none', label: 'Statisch', description: 'Keine Animation' },
  { key: 'subtle', label: 'Dezent', description: 'Leichter Hover-Lift' },
  { key: 'lively', label: 'Lebendig', description: 'Starker Hover + Scale' },
  { key: 'float', label: 'Float', description: 'Karten schweben dauerhaft' },
  { key: 'press', label: 'Press', description: 'Klick-/Druck-Feeling' }
];
const CONTRAST_OPTIONS = [
  { key: 'soft', label: 'Soft', description: 'Weich, weniger Kontrast' },
  { key: 'normal', label: 'Normal', description: 'Ausgewogen' },
  { key: 'high', label: 'Hoch', description: 'Sehr klare Kanten' },
  { key: 'punchy', label: 'Punchy', description: 'Max. Pop & Sättigung' },
  { key: 'muted', label: 'Muted', description: 'Gedämpfte Surfaces' }
];
const DESIGN_COLOR_FIELDS = [
  { id: 'text_color', label: 'Text', cssVar: '--text', fallback: '#e2e8f0' },
  { id: 'muted_color', label: 'Sekundärtext', cssVar: '--muted', fallback: '#94a3b8' },
  { id: 'accent_color', label: 'Akzent', cssVar: '--accent', fallback: '#a855f7' },
  { id: 'accent_strong_color', label: 'Akzent stark / Hover', cssVar: '--accent-strong', fallback: '#ec4899' },
  { id: 'page_bg_color', label: 'Seitenhintergrund', cssVar: '--page-bg', fallback: '#0b1220' },
  { id: 'card_bg_color', label: 'Karten / Surfaces', cssVar: '--card-bg', fallback: '#111827' },
  { id: 'header_bg_color', label: 'Header', cssVar: '--header-bg', fallback: '#0f172a' },
  { id: 'border_color', label: 'Rahmen', cssVar: '--border', fallback: '#334155' },
  { id: 'link_color', label: 'Links', cssVar: '--link-color', fallback: '#a855f7' },
  { id: 'button_text_color', label: 'Button-Text', cssVar: '--button-text', fallback: '#ffffff' }
];
const HEADER_VARIANT_OPTIONS = [
  { key: 'logo-left', label: 'Logo links', description: 'Klassischer Header mit Logo und Titel links' },
  { key: 'centered', label: 'Zentriert', description: 'Logo und Titel mittig ausgerichtet' },
  { key: 'banner', label: 'Mit Banner', description: 'Header mit großem Banner-Bild' },
  { key: 'minimal', label: 'Minimal', description: 'Sehr reduziert, wenig Chrome' },
  { key: 'stacked', label: 'Gestapelt', description: 'Logo oben, Navigation darunter' }
];
const HOME_BLOCK_OPTIONS = [
  { id: 'hero', label: 'Hero / Projektkarte' },
  { id: 'modules', label: 'Modul-Buttons in der Hero-Karte' },
  { id: 'status', label: 'Server-Status' },
  { id: 'discord', label: 'Discord-Hinweis' },
  { id: 'categories', label: 'Kategorien' }
];
const NAV_ITEM_OPTIONS = [
  { key: 'vehicles', label: 'Fahrzeug-Anmeldung' },
  { key: 'einsatzberichte', label: 'Einsatzberichte' },
  { key: 'server-status', label: 'Server-Status' },
  { key: 'feature-requests', label: 'Feature Requests' },
  { key: 'docs', label: 'Dokumentation' },
  { key: 'applications', label: 'Bewerbung' },
  { key: 'polls', label: 'Umfragen' },
  { key: 'events', label: 'Events' },
  { key: 'akte', label: 'Meine Akte' },
  { key: 'bescheide', label: 'Bescheide' },
  { key: 'report', label: 'Spieler melden' }
];
const BACKGROUND_VARIANT_OPTIONS = [
  { key: 'none', label: 'Kein Hintergrund' },
  { key: 'standard', label: 'Standard' },
  { key: 'white', label: 'Hell / Weiß' },
  { key: 'center-vignette', label: 'Vignette' },
  { key: 'center-circle', label: 'Kreis-Splash' },
  { key: 'decorative-soft', label: 'Dekorativ sanft' },
  { key: 'decorative-ornate', label: 'Dekorativ ornament' },
  { key: 'center-grid', label: 'Gitter' },
  { key: 'center-stripes', label: 'Streifen' },
  { key: 'pattern', label: 'Pattern' },
  { key: 'aurora', label: 'Aurora' },
  { key: 'spotlight', label: 'Spotlight' },
  { key: 'diagonal', label: 'Diagonal' }
];
const LAYOUT_VARIANT_OPTIONS = [
  { key: 'classic', label: 'Klassisch', description: 'Vertrauter Forenaufbau' },
  { key: 'magazine', label: 'Magazine', description: 'Breiter Grid-Look' },
  { key: 'compact', label: 'Compact', description: 'Hohe Informationsdichte' },
  { key: 'list', label: 'Listen', description: 'Forum als klassische Thread-Liste' },
  { key: 'split', label: 'Split', description: 'Zwei-Spalten-Look' }
];
const DESIGN_PRESETS = [
  {
    key: 'police-dark',
    label: 'Police Dark',
    description: 'Dunkelblau, klar, behördlich',
    theme_variant: 'midnight',
    font_variant: 'sans',
    color_variant: 'ice',
    layout_variant: 'classic',
    background_variant: 'center-vignette',
    header_variant: 'logo-left',
    text_color: '#e2e8f0',
    accent_color: '#3b82f6',
    page_bg_color: '#070b14',
    card_bg_color: '#111827',
    link_color: '#60a5fa'
  },
  {
    key: 'ems-clean',
    label: 'EMS Clean',
    description: 'Hell, rot-akzentuiert, medizinisch',
    theme_variant: 'frost',
    font_variant: 'sans',
    color_variant: 'sunrise',
    layout_variant: 'classic',
    background_variant: 'white',
    header_variant: 'centered',
    text_color: '#1f2937',
    accent_color: '#dc2626',
    page_bg_color: '#f8fafc',
    card_bg_color: '#ffffff',
    link_color: '#b91c1c'
  },
  {
    key: 'city-rp',
    label: 'City RP',
    description: 'Modern, urban, kräftiger Akzent',
    theme_variant: 'modern',
    font_variant: 'sans',
    color_variant: 'neon',
    layout_variant: 'magazine',
    background_variant: 'decorative-soft',
    header_variant: 'banner',
    text_color: '#f1f5f9',
    accent_color: '#a855f7',
    page_bg_color: '#0b1220',
    card_bg_color: '#111827',
    link_color: '#c084fc'
  },
  {
    key: 'mafia-noir',
    label: 'Mafia Noir',
    description: 'Schwarzgold, dramatisch',
    theme_variant: 'midnight',
    font_variant: 'serif',
    color_variant: 'default',
    layout_variant: 'classic',
    background_variant: 'center-stripes',
    header_variant: 'centered',
    text_color: '#f5f5f4',
    accent_color: '#d4a017',
    page_bg_color: '#09090b',
    card_bg_color: '#18181b',
    link_color: '#eab308'
  },
  {
    key: 'nature',
    label: 'Nature / Forest',
    description: 'Grün, ruhig, organisch',
    theme_variant: 'forest',
    font_variant: 'sans',
    color_variant: 'forest',
    layout_variant: 'classic',
    background_variant: 'decorative-ornate',
    header_variant: 'logo-left',
    text_color: '#ecfdf5',
    accent_color: '#22c55e',
    page_bg_color: '#052e16',
    card_bg_color: '#14532d',
    link_color: '#4ade80'
  }
];

function pickAllowed(value, allowed, fallback) {
  return allowed.includes(value) ? value : fallback;
}

function sanitizeHexColor(value) {
  if (!value || typeof value !== 'string') return '';
  const trimmed = value.trim();
  return /^#[0-9A-Fa-f]{6}$/.test(trimmed) ? trimmed : '';
}

function darkenHexColor(hex, amount = 0.18) {
  const safe = sanitizeHexColor(hex);
  if (!safe) return '';
  const raw = safe.slice(1);
  const nums = [0, 2, 4].map(i => parseInt(raw.slice(i, i + 2), 16));
  const darkened = nums.map(n => Math.max(0, Math.min(255, Math.round(n * (1 - amount)))));
  return `#${darkened.map(n => n.toString(16).padStart(2, '0')).join('')}`;
}

function hexToRgba(hex, alpha = 1) {
  const safe = sanitizeHexColor(hex);
  if (!safe) return '';
  const raw = safe.slice(1);
  const nums = [0, 2, 4].map(i => parseInt(raw.slice(i, i + 2), 16));
  const a = Math.max(0, Math.min(1, Number(alpha)));
  return `rgba(${nums[0]}, ${nums[1]}, ${nums[2]}, ${a})`;
}

function sanitizeCustomCss(value) {
  if (!value || typeof value !== 'string') return '';
  let css = value.replace(/\u0000/g, '').slice(0, CUSTOM_CSS_MAX_LENGTH);
  // Block obvious vector-for-abuse patterns while keeping useful CSS free.
  css = css.replace(/@import\b[^;]*;?/gi, '');
  css = css.replace(/expression\s*\(/gi, '/* blocked */');
  css = css.replace(/javascript\s*:/gi, 'blocked:');
  css = css.replace(/-moz-binding\s*:/gi, 'blocked:');
  css = css.replace(/behavior\s*:/gi, 'blocked:');
  css = css.replace(/url\s*\(/gi, '/* blocked-url */(');
  css = css.replace(/image-set\s*\(/gi, '/* blocked */(');
  css = css.replace(/-webkit-image-set\s*\(/gi, '/* blocked */(');
  css = css.replace(/<\/?style\b[^>]*>/gi, '');
  css = css.replace(/<\/?script\b[^>]*>/gi, '');
  return css.trim();
}

function getProjectFontDefinition(fontKey) {
  return PROJECT_FONTS.find(font => font.key === fontKey) || PROJECT_FONTS[0];
}

function getProjectGoogleFontHref(project) {
  const font = getProjectFontDefinition(project && project.font_variant);
  if (!font || !font.google) return '';
  return `https://fonts.googleapis.com/css2?family=${font.google}&display=swap`;
}

function defaultHomeBlocks() {
  return HOME_BLOCK_IDS.map(id => ({ id, enabled: true }));
}

function parseHomeBlocks(raw) {
  let parsed = null;
  if (Array.isArray(raw)) parsed = raw;
  else if (typeof raw === 'string' && raw.trim()) {
    try { parsed = JSON.parse(raw); } catch (err) { parsed = null; }
  }
  const byId = new Map();
  if (Array.isArray(parsed)) {
    parsed.forEach(item => {
      const id = item && item.id;
      if (!HOME_BLOCK_IDS.includes(id) || byId.has(id)) return;
      byId.set(id, { id, enabled: item.enabled !== false && item.enabled !== 0 && item.enabled !== '0' });
    });
  }
  const ordered = [];
  byId.forEach(value => ordered.push(value));
  HOME_BLOCK_IDS.forEach(id => {
    if (!ordered.some(item => item.id === id)) ordered.push({ id, enabled: true });
  });
  return ordered;
}

function serializeHomeBlocks(blocks) {
  return JSON.stringify(parseHomeBlocks(blocks));
}

function parseHomeBlocksFromBody(body) {
  const orderRaw = String(body.home_block_order || '').split(',').map(v => v.trim()).filter(Boolean);
  const enabledSet = new Set(
    [].concat(body.home_block_enabled || []).map(v => String(v))
  );
  const orderedIds = [];
  orderRaw.forEach(id => {
    if (HOME_BLOCK_IDS.includes(id) && !orderedIds.includes(id)) orderedIds.push(id);
  });
  HOME_BLOCK_IDS.forEach(id => {
    if (!orderedIds.includes(id)) orderedIds.push(id);
  });
  return orderedIds.map(id => ({ id, enabled: enabledSet.has(id) }));
}

function defaultNavConfig() {
  return {
    order: NAV_ITEM_KEYS.slice(),
    labels: {}
  };
}

function parseNavConfig(raw) {
  let parsed = null;
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) parsed = raw;
  else if (typeof raw === 'string' && raw.trim()) {
    try { parsed = JSON.parse(raw); } catch (err) { parsed = null; }
  }
  const defaults = defaultNavConfig();
  const order = [];
  const sourceOrder = Array.isArray(parsed && parsed.order) ? parsed.order : defaults.order;
  sourceOrder.forEach(key => {
    if (NAV_ITEM_KEYS.includes(key) && !order.includes(key)) order.push(key);
  });
  NAV_ITEM_KEYS.forEach(key => {
    if (!order.includes(key)) order.push(key);
  });
  const labels = {};
  const sourceLabels = parsed && parsed.labels && typeof parsed.labels === 'object' ? parsed.labels : {};
  NAV_ITEM_KEYS.forEach(key => {
    const label = normalizePlainTextField(sourceLabels[key], { maxLength: 40 });
    if (label) labels[key] = label;
  });
  return { order, labels };
}

function serializeNavConfig(config) {
  return JSON.stringify(parseNavConfig(config));
}

function parseNavConfigFromBody(body) {
  const orderRaw = String(body.nav_order || '').split(',').map(v => v.trim()).filter(Boolean);
  const order = [];
  orderRaw.forEach(key => {
    if (NAV_ITEM_KEYS.includes(key) && !order.includes(key)) order.push(key);
  });
  NAV_ITEM_KEYS.forEach(key => {
    if (!order.includes(key)) order.push(key);
  });
  const labels = {};
  NAV_ITEM_KEYS.forEach(key => {
    const label = normalizePlainTextField(body[`nav_label_${key}`], { maxLength: 40 });
    if (label) labels[key] = label;
  });
  return { order, labels };
}

function getHeaderVariant(project) {
  return pickAllowed(project && project.header_variant, HEADER_VARIANTS, 'logo-left');
}

function isHomeBlockEnabled(project, blockId) {
  return parseHomeBlocks(project && project.home_blocks).some(block => block.id === blockId && block.enabled);
}

function buildProjectCssVars(project) {
  if (!project) return '';
  const parts = [];
  const text = sanitizeHexColor(project.text_color);
  const muted = sanitizeHexColor(project.muted_color);
  const accent = sanitizeHexColor(project.accent_color);
  const accentStrong = sanitizeHexColor(project.accent_strong_color);
  const pageBg = sanitizeHexColor(project.page_bg_color);
  const cardBg = sanitizeHexColor(project.card_bg_color);
  const headerBg = sanitizeHexColor(project.header_bg_color);
  const border = sanitizeHexColor(project.border_color);
  const link = sanitizeHexColor(project.link_color);
  const buttonText = sanitizeHexColor(project.button_text_color);

  if (text) parts.push(`--text: ${text}`);
  if (muted) parts.push(`--muted: ${muted}`);
  if (accent) {
    parts.push(`--accent: ${accent}`);
    const strong = accentStrong || darkenHexColor(accent) || accent;
    parts.push(`--accent-strong: ${strong}`);
    parts.push(`--button-bg: linear-gradient(135deg, ${accent}, ${strong})`);
    parts.push(`--button-hover: linear-gradient(135deg, ${strong}, ${accent})`);
  } else if (accentStrong) {
    parts.push(`--accent-strong: ${accentStrong}`);
  }
  if (pageBg) parts.push(`--page-bg: ${pageBg}`);
  if (cardBg) {
    parts.push(`--card-bg: ${cardBg}`);
    parts.push(`--surface: ${cardBg}`);
    parts.push(`--surface-strong: ${cardBg}`);
  }
  if (headerBg) {
    parts.push(`--header-bg: ${hexToRgba(headerBg, 0.96) || headerBg}`);
  }
  if (border) {
    parts.push(`--border: ${hexToRgba(border, 0.35) || border}`);
    parts.push(`--card-border: 1px solid ${hexToRgba(border, 0.35) || border}`);
  }
  if (link) parts.push(`--link-color: ${link}`);
  if (buttonText) parts.push(`--button-text: ${buttonText}`);
  return parts.join('; ');
}

function buildProjectBodyClass(project) {
  const theme = pickAllowed(project && project.theme_variant, THEME_VARIANTS, 'modern');
  const font = pickAllowed(project && project.font_variant, FONT_VARIANTS, 'sans');
  const color = pickAllowed(project && project.color_variant, COLOR_VARIANTS, 'default');
  const layout = pickAllowed(project && project.layout_variant, LAYOUT_VARIANTS, 'classic');
  const fontSize = pickAllowed(project && project.font_size_variant, FONT_SIZE_VARIANTS, 'md');
  const radius = pickAllowed(project && project.radius_variant, RADIUS_VARIANTS, 'theme');
  const density = pickAllowed(project && project.density_variant, DENSITY_VARIANTS, 'normal');
  const buttonStyle = pickAllowed(project && project.button_style_variant, BUTTON_STYLE_VARIANTS, 'gradient');
  const shadowStyle = pickAllowed(project && project.shadow_style_variant, SHADOW_STYLE_VARIANTS, 'soft');
  const contentWidth = pickAllowed(project && project.content_width_variant, CONTENT_WIDTH_VARIANTS, 'normal');
  const cardStyle = pickAllowed(project && project.card_style_variant, CARD_STYLE_VARIANTS, 'theme');
  const borderWeight = pickAllowed(project && project.border_weight_variant, BORDER_WEIGHT_VARIANTS, 'normal');
  const logoSize = pickAllowed(project && project.logo_size_variant, LOGO_SIZE_VARIANTS, 'md');
  const headingStyle = pickAllowed(project && project.heading_style_variant, HEADING_STYLE_VARIANTS, 'normal');
  const navStyle = pickAllowed(project && project.nav_style_variant, NAV_STYLE_VARIANTS, 'pills');
  const heroStyle = pickAllowed(project && project.hero_style_variant, HERO_STYLE_VARIANTS, 'classic');
  const listStyle = pickAllowed(project && project.list_style_variant, LIST_STYLE_VARIANTS, 'cards');
  const accentStyle = pickAllowed(project && project.accent_style_variant, ACCENT_STYLE_VARIANTS, 'none');
  const texture = pickAllowed(project && project.texture_variant, TEXTURE_VARIANTS, 'none');
  const motion = pickAllowed(project && project.motion_variant, MOTION_VARIANTS, 'subtle');
  const contrast = pickAllowed(project && project.contrast_variant, CONTRAST_VARIANTS, 'normal');
  const bg = project && project.background_variant && project.background_variant !== 'none'
    ? ` bg-${project.background_variant}`
    : '';
  const header = ` header-${getHeaderVariant(project)}`;
  const textureClass = texture !== 'none' ? ` texture-${texture}` : '';
  const accentClass = accentStyle !== 'none' ? ` accent-${accentStyle}` : '';
  return [
    `theme-${theme}`,
    `font-${font}`,
    `color-${color}`,
    `layout-${layout}`,
    `font-size-${fontSize}`,
    `radius-${radius}`,
    `density-${density}`,
    `btn-${buttonStyle}`,
    `shadow-${shadowStyle}`,
    `width-${contentWidth}`,
    `card-${cardStyle}`,
    `border-${borderWeight}`,
    `logo-${logoSize}`,
    `heading-${headingStyle}`,
    `nav-${navStyle}`,
    `hero-${heroStyle}`,
    `list-${listStyle}`,
    `motion-${motion}`,
    `contrast-${contrast}`
  ].join(' ') + bg + header + textureClass + accentClass;
}

function getDesignPreset(key) {
  return DESIGN_PRESETS.find(preset => preset.key === key) || null;
}

function buildDesignLocals(project) {
  return {
    themes: PROJECT_THEMES,
    fonts: PROJECT_FONTS,
    colors: PROJECT_COLORS,
    headerVariants: HEADER_VARIANT_OPTIONS,
    layoutVariants: LAYOUT_VARIANT_OPTIONS,
    backgroundVariants: BACKGROUND_VARIANT_OPTIONS,
    fontSizeOptions: FONT_SIZE_OPTIONS,
    radiusOptions: RADIUS_OPTIONS,
    densityOptions: DENSITY_OPTIONS,
    buttonStyleOptions: BUTTON_STYLE_OPTIONS,
    shadowStyleOptions: SHADOW_STYLE_OPTIONS,
    contentWidthOptions: CONTENT_WIDTH_OPTIONS,
    cardStyleOptions: CARD_STYLE_OPTIONS,
    borderWeightOptions: BORDER_WEIGHT_OPTIONS,
    logoSizeOptions: LOGO_SIZE_OPTIONS,
    headingStyleOptions: HEADING_STYLE_OPTIONS,
    navStyleOptions: NAV_STYLE_OPTIONS,
    heroStyleOptions: HERO_STYLE_OPTIONS,
    listStyleOptions: LIST_STYLE_OPTIONS,
    accentStyleOptions: ACCENT_STYLE_OPTIONS,
    textureOptions: TEXTURE_OPTIONS,
    motionOptions: MOTION_OPTIONS,
    contrastOptions: CONTRAST_OPTIONS,
    designColorFields: DESIGN_COLOR_FIELDS,
    homeBlocks: parseHomeBlocks(project.home_blocks),
    homeBlockOptions: HOME_BLOCK_OPTIONS,
    navConfig: parseNavConfig(project.nav_config),
    navItemOptions: NAV_ITEM_OPTIONS,
    designPresets: DESIGN_PRESETS,
    projectCssVars: buildProjectCssVars(project),
    projectBodyClass: buildProjectBodyClass(project),
    projectCustomCss: sanitizeCustomCss(project.custom_css || ''),
    projectGoogleFontHref: getProjectGoogleFontHref(project)
  };
}

function resolveDesignFieldsFromBody(body, project, options = {}) {
  const allowUploads = options.allowUploads !== false;
  const logoFile = allowUploads ? options.logoFile : null;
  const bannerFile = allowUploads ? options.bannerFile : null;
  const faviconFile = allowUploads ? options.faviconFile : null;
  const preset = getDesignPreset(body.design_preset);
  const source = preset
    ? {
        ...body,
        theme_variant: preset.theme_variant,
        font_variant: preset.font_variant,
        color_variant: preset.color_variant,
        layout_variant: preset.layout_variant,
        background_variant: preset.background_variant,
        header_variant: preset.header_variant,
        text_color: preset.text_color,
        accent_color: preset.accent_color,
        page_bg_color: preset.page_bg_color,
        card_bg_color: preset.card_bg_color,
        link_color: preset.link_color,
        muted_color: preset.muted_color || '',
        border_color: preset.border_color || '',
        header_bg_color: preset.header_bg_color || '',
        accent_strong_color: preset.accent_strong_color || '',
        button_text_color: preset.button_text_color || '',
        font_size_variant: preset.font_size_variant || 'md',
        radius_variant: preset.radius_variant || 'theme',
        density_variant: preset.density_variant || 'normal',
        button_style_variant: preset.button_style_variant || 'gradient',
        shadow_style_variant: preset.shadow_style_variant || 'soft',
        content_width_variant: preset.content_width_variant || 'normal',
        card_style_variant: preset.card_style_variant || 'theme',
        border_weight_variant: preset.border_weight_variant || 'normal',
        logo_size_variant: preset.logo_size_variant || 'md',
        heading_style_variant: preset.heading_style_variant || 'normal',
        nav_style_variant: preset.nav_style_variant || 'pills',
        hero_style_variant: preset.hero_style_variant || 'classic',
        list_style_variant: preset.list_style_variant || 'cards',
        accent_style_variant: preset.accent_style_variant || 'none',
        texture_variant: preset.texture_variant || 'none',
        motion_variant: preset.motion_variant || 'subtle',
        contrast_variant: preset.contrast_variant || 'normal'
      }
    : body;

  const safeTheme = pickAllowed(source.theme_variant, THEME_VARIANTS, project.theme_variant || 'modern');
  const safeFont = pickAllowed(source.font_variant, FONT_VARIANTS, project.font_variant || 'sans');
  const safeColor = pickAllowed(source.color_variant, COLOR_VARIANTS, project.color_variant || 'default');
  const safeLayout = pickAllowed(source.layout_variant, LAYOUT_VARIANTS, project.layout_variant || 'classic');
  const safeBackground = !source.background_variant || source.background_variant === 'none'
    ? 'none'
    : pickAllowed(source.background_variant, BACKGROUND_VARIANTS, project.background_variant || 'none');
  const safeHeaderVariant = pickAllowed(source.header_variant, HEADER_VARIANTS, project.header_variant || 'logo-left');
  const safeFontSize = pickAllowed(source.font_size_variant, FONT_SIZE_VARIANTS, project.font_size_variant || 'md');
  const safeRadius = pickAllowed(source.radius_variant, RADIUS_VARIANTS, project.radius_variant || 'theme');
  const safeDensity = pickAllowed(source.density_variant, DENSITY_VARIANTS, project.density_variant || 'normal');
  const safeButtonStyle = pickAllowed(source.button_style_variant, BUTTON_STYLE_VARIANTS, project.button_style_variant || 'gradient');
  const safeShadowStyle = pickAllowed(source.shadow_style_variant, SHADOW_STYLE_VARIANTS, project.shadow_style_variant || 'soft');
  const safeContentWidth = pickAllowed(source.content_width_variant, CONTENT_WIDTH_VARIANTS, project.content_width_variant || 'normal');
  const safeCardStyle = pickAllowed(source.card_style_variant, CARD_STYLE_VARIANTS, project.card_style_variant || 'theme');
  const safeBorderWeight = pickAllowed(source.border_weight_variant, BORDER_WEIGHT_VARIANTS, project.border_weight_variant || 'normal');
  const safeLogoSize = pickAllowed(source.logo_size_variant, LOGO_SIZE_VARIANTS, project.logo_size_variant || 'md');
  const safeHeadingStyle = pickAllowed(source.heading_style_variant, HEADING_STYLE_VARIANTS, project.heading_style_variant || 'normal');
  const safeNavStyle = pickAllowed(source.nav_style_variant, NAV_STYLE_VARIANTS, project.nav_style_variant || 'pills');
  const safeHeroStyle = pickAllowed(source.hero_style_variant, HERO_STYLE_VARIANTS, project.hero_style_variant || 'classic');
  const safeListStyle = pickAllowed(source.list_style_variant, LIST_STYLE_VARIANTS, project.list_style_variant || 'cards');
  const safeAccentStyle = pickAllowed(source.accent_style_variant, ACCENT_STYLE_VARIANTS, project.accent_style_variant || 'none');
  const safeTexture = pickAllowed(source.texture_variant, TEXTURE_VARIANTS, project.texture_variant || 'none');
  const safeMotion = pickAllowed(source.motion_variant, MOTION_VARIANTS, project.motion_variant || 'subtle');
  const safeContrast = pickAllowed(source.contrast_variant, CONTRAST_VARIANTS, project.contrast_variant || 'normal');

  return {
    logo_url: logoFile ? `/uploads/${logoFile.filename}` : project.logo_url,
    banner_url: bannerFile ? `/uploads/${bannerFile.filename}` : project.banner_url,
    favicon_url: faviconFile ? `/uploads/${faviconFile.filename}` : project.favicon_url,
    theme_variant: safeTheme,
    font_variant: safeFont,
    color_variant: safeColor,
    layout_variant: safeLayout,
    background_variant: safeBackground,
    text_color: sanitizeHexColor(source.text_color) || null,
    accent_color: sanitizeHexColor(source.accent_color) || null,
    page_bg_color: sanitizeHexColor(source.page_bg_color) || null,
    card_bg_color: sanitizeHexColor(source.card_bg_color) || null,
    link_color: sanitizeHexColor(source.link_color) || null,
    muted_color: sanitizeHexColor(source.muted_color) || null,
    border_color: sanitizeHexColor(source.border_color) || null,
    header_bg_color: sanitizeHexColor(source.header_bg_color) || null,
    accent_strong_color: sanitizeHexColor(source.accent_strong_color) || null,
    button_text_color: sanitizeHexColor(source.button_text_color) || null,
    header_variant: safeHeaderVariant,
    font_size_variant: safeFontSize,
    radius_variant: safeRadius,
    density_variant: safeDensity,
    button_style_variant: safeButtonStyle,
    shadow_style_variant: safeShadowStyle,
    content_width_variant: safeContentWidth,
    card_style_variant: safeCardStyle,
    border_weight_variant: safeBorderWeight,
    logo_size_variant: safeLogoSize,
    heading_style_variant: safeHeadingStyle,
    nav_style_variant: safeNavStyle,
    hero_style_variant: safeHeroStyle,
    list_style_variant: safeListStyle,
    accent_style_variant: safeAccentStyle,
    texture_variant: safeTexture,
    motion_variant: safeMotion,
    contrast_variant: safeContrast,
    custom_css: sanitizeCustomCss(source.custom_css),
    home_blocks: serializeHomeBlocks(parseHomeBlocksFromBody(source)),
    nav_config: serializeNavConfig(parseNavConfigFromBody(source)),
    appliedPreset: preset ? preset.key : null
  };
}

function saveProjectDesignFields(projectId, fields, callback) {
  db.run(
    `UPDATE projects SET
      logo_url = ?, banner_url = ?, favicon_url = ?,
      theme_variant = ?, font_variant = ?, color_variant = ?, layout_variant = ?,
      background_variant = ?, text_color = ?, accent_color = ?,
      page_bg_color = ?, card_bg_color = ?, link_color = ?,
      muted_color = ?, border_color = ?, header_bg_color = ?,
      accent_strong_color = ?, button_text_color = ?,
      header_variant = ?, font_size_variant = ?, radius_variant = ?, density_variant = ?,
      button_style_variant = ?, shadow_style_variant = ?, content_width_variant = ?,
      card_style_variant = ?, border_weight_variant = ?, logo_size_variant = ?,
      heading_style_variant = ?,
      nav_style_variant = ?, hero_style_variant = ?, list_style_variant = ?,
      accent_style_variant = ?, texture_variant = ?, motion_variant = ?,
      contrast_variant = ?,
      custom_css = ?, home_blocks = ?, nav_config = ?
    WHERE id = ?`,
    [
      fields.logo_url || null,
      fields.banner_url || null,
      fields.favicon_url || null,
      fields.theme_variant,
      fields.font_variant,
      fields.color_variant,
      fields.layout_variant,
      fields.background_variant,
      fields.text_color,
      fields.accent_color,
      fields.page_bg_color,
      fields.card_bg_color,
      fields.link_color,
      fields.muted_color,
      fields.border_color,
      fields.header_bg_color,
      fields.accent_strong_color,
      fields.button_text_color,
      fields.header_variant,
      fields.font_size_variant,
      fields.radius_variant,
      fields.density_variant,
      fields.button_style_variant,
      fields.shadow_style_variant,
      fields.content_width_variant,
      fields.card_style_variant,
      fields.border_weight_variant,
      fields.logo_size_variant,
      fields.heading_style_variant,
      fields.nav_style_variant,
      fields.hero_style_variant,
      fields.list_style_variant,
      fields.accent_style_variant,
      fields.texture_variant,
      fields.motion_variant,
      fields.contrast_variant,
      fields.custom_css || null,
      fields.home_blocks,
      fields.nav_config,
      projectId
    ],
    callback
  );
}

function getUploadedBrandingFile(req, fieldName) {
  if (!req.files || typeof req.files !== 'object' || Array.isArray(req.files)) return null;
  const list = req.files[fieldName];
  return Array.isArray(list) && list[0] ? list[0] : null;
}

function sanitizeDiscordLink(value) {
  if (!value || typeof value !== 'string') return '';
  const trimmed = value.trim();
  if (!trimmed) return '';
  try {
    const url = new URL(trimmed);
    if (!['http:', 'https:'].includes(url.protocol)) return '';
    return url.toString();
  } catch (err) {
    return '';
  }
}

function safeRedirectPath(value, fallback = '/') {
  if (!value || typeof value !== 'string') return fallback;
  const trimmed = value.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.includes('://') || trimmed.includes('\\')) {
    return fallback;
  }
  if (/%2[fF]|%5[cC]/.test(trimmed)) return fallback;
  try {
    const decoded = decodeURIComponent(trimmed);
    if (decoded.includes('://') || decoded.startsWith('//')) return fallback;
    if (/[\0\r\n]/.test(decoded)) return fallback;
    if (/%2[fF]|%5[cC]/.test(decoded)) return fallback;
  } catch (err) {
    return fallback;
  }
  if (/[\0\r\n]/.test(trimmed)) return fallback;
  return trimmed;
}

function timingSafeEqualStrings(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function getRequestCsrfToken(req) {
  if (req.body && req.body._csrf) return req.body._csrf;
  const headerToken = req.headers['x-csrf-token'];
  if (typeof headerToken === 'string') return headerToken;
  return '';
}

function getSessionSecret() {
  if (process.env.SESSION_SECRET) return process.env.SESSION_SECRET;
  const sessionSecretPath = path.join(dataDir, '.session-secret');
  if (fs.existsSync(sessionSecretPath)) {
    return fs.readFileSync(sessionSecretPath, 'utf8').trim();
  }
  const generated = crypto.randomBytes(48).toString('hex');
  fs.writeFileSync(sessionSecretPath, generated, { mode: 0o600 });
  console.warn('[security] SESSION_SECRET wurde generiert. Bitte SESSION_SECRET als Umgebungsvariable setzen.');
  return generated;
}

function ensureCsrfToken(req) {
  if (!req.session) return '';
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  }
  return req.session.csrfToken;
}

function csrfTokensMatch(req) {
  const token = getRequestCsrfToken(req);
  const sessionToken = req.session && req.session.csrfToken;
  if (!token || !sessionToken) return false;
  return timingSafeEqualStrings(token, sessionToken);
}

function validateMutatingRequest(req, res, next) {
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next();
  const contentType = req.headers['content-type'] || '';
  if (contentType.includes('multipart/form-data')) return next();

  if (csrfTokensMatch(req)) return next();

  return res.status(403).send('Ungültige Anfrage (Sicherheitsprüfung fehlgeschlagen).');
}

function validateCsrfAfterMultipart(req, res, next) {
  if (csrfTokensMatch(req)) return next();
  return res.status(403).send('Ungültige Anfrage (Sicherheitsprüfung fehlgeschlagen).');
}

function vehicleFeatureEnabled(project) {
  return project && Number(project.vehicle_feature_enabled) === 1;
}

// Selbsthosting: ein einziges „Paket“ ohne Kosten. Der Speicher pro Community lässt sich über
// STORAGE_LIMIT_MB begrenzen (Standard 10 GB).
const STORAGE_LIMIT_MB = Math.max(1, Number(process.env.STORAGE_LIMIT_MB) || 10240);
const PACKAGE_DEFINITIONS = {
  selfhosted: {
    key: 'selfhosted',
    label: 'Selbst gehostet',
    price: '0 €',
    storageLimitMB: STORAGE_LIMIT_MB,
    storageLabel: STORAGE_LIMIT_MB >= 1024 ? `${Math.round(STORAGE_LIMIT_MB / 1024)} GB` : `${STORAGE_LIMIT_MB} MB`,
    displayLine: 'Alle Module enthalten',
    description: 'Alle Module enthalten',
    note: ''
  }
};

function getPackageDefinition() {
  return { ...PACKAGE_DEFINITIONS.selfhosted };
}

function projectHasPaidPackage() {
  return true;
}

// Es gibt keine Abos; Aufrufer erhalten immer „kein Abo“.
function getProjectSubscription(projectId, callback) {
  callback(null, null);
}

function vehicleFeatureVisibleToVisitors(project, callback) {
  if (!vehicleFeatureEnabled(project)) return callback(null, false);
  callback(null, true);
}

function getProjectVehiclePath(project, isCustomDomain) {
  return isCustomDomain ? '/vehicles' : `/forum/${project.slug}/vehicles`;
}

function getProjectEinsatzberichtePath(project, isCustomDomain) {
  return isCustomDomain ? '/einsatzberichte' : `/forum/${project.slug}/einsatzberichte`;
}

function getProjectFeatureRequestsPath(project, isCustomDomain) {
  return isCustomDomain ? '/feature-requests' : `/forum/${project.slug}/feature-requests`;
}

function getProjectDocsPath(project, isCustomDomain) {
  return isCustomDomain ? '/docs' : `/forum/${project.slug}/docs`;
}

function getProjectApplicationsPath(project, isCustomDomain) {
  return isCustomDomain ? '/bewerbungen' : `/forum/${project.slug}/bewerbungen`;
}

function serverStatusFeatureEnabled(project) {
  return project && Number(project.server_status_feature_enabled) === 1;
}

function projectHasGameServerConfig(project) {
  const host = (project.game_server_host || '').trim();
  const port = Number(project.game_server_port);
  return !!host && Number.isFinite(port) && port > 0;
}

function serverStatusFeatureVisibleToVisitors(project, callback) {
  if (!serverStatusFeatureEnabled(project)) return callback(null, false);
  if (!projectHasGameServerConfig(project)) return callback(null, false);
  callback(null, true);
}

function getProjectServerStatusPath(project, isCustomDomain) {
  return isCustomDomain ? '/server-status' : `/forum/${project.slug}/server-status`;
}

function operationReportsFeatureEnabled(project) {
  return project && Number(project.operation_reports_feature_enabled) === 1;
}

function operationReportsFeatureAvailable(project, callback) {
  if (!operationReportsFeatureEnabled(project)) return callback(null, false);
  callback(null, true);
}

function operationReportsFeatureVisibleToVisitors(project, callback) {
  operationReportsFeatureAvailable(project, callback);
}

function featureRequestsFeatureEnabled(project) {
  return project && Number(project.feature_requests_feature_enabled) === 1;
}

function featureRequestsFeatureVisibleToVisitors(project, callback) {
  if (!featureRequestsFeatureEnabled(project)) return callback(null, false);
  callback(null, true);
}

function playerReportsFeatureEnabled(project) {
  return project && Number(project.player_reports_feature_enabled) === 1;
}

function applicationsFeatureEnabled(project) {
  return project && Number(project.applications_feature_enabled) === 1;
}

function applicationsFeatureVisibleToVisitors(project, callback) {
  if (!applicationsFeatureEnabled(project)) return callback(null, false);
  callback(null, true);
}

function normalizeApplicationType(value) {
  return APPLICATION_TYPES.includes(value) ? value : 'civilian';
}

function normalizeApplicationStatus(value) {
  return APPLICATION_STATUSES.includes(value) ? value : 'pending';
}

function docsFeatureEnabled(project) {
  return project && Number(project.docs_feature_enabled) === 1;
}

function docsFeatureVisibleToVisitors(project, callback) {
  if (!docsFeatureEnabled(project)) return callback(null, false);
  callback(null, true);
}

function aktenFeatureEnabled(project) {
  return project && Number(project.akten_feature_enabled) === 1;
}

function aktenPlayerOwnViewEnabled(project) {
  return aktenFeatureEnabled(project) && Number(project.akten_player_own_view_enabled) === 1;
}

function aktenOwnViewVisibleToVisitors(project, callback) {
  if (!aktenPlayerOwnViewEnabled(project)) return callback(null, false);
  callback(null, true);
}

function getProjectAktePath(project, isCustomDomain) {
  return isCustomDomain ? '/akte' : `/forum/${project.slug}/akte`;
}

function getProjectBescheidePath(project, isCustomDomain) {
  return isCustomDomain ? '/bescheide' : `/forum/${project.slug}/bescheide`;
}

function normalizeAktePaymentStatus(value) {
  return AKTE_PAYMENT_STATUSES.includes(value) ? value : 'unpaid';
}

function formatAktePaymentLabel(entry) {
  const status = normalizeAktePaymentStatus(entry && entry.payment_status);
  const label = AKTE_PAYMENT_STATUS_LABELS[status] || status;
  if (status === 'paid' && entry && entry.paid_at) return `${label} (${entry.paid_at})`;
  if (status === 'waived' && entry && entry.paid_at) return `${label} (${entry.paid_at})`;
  return label;
}

function strafbescheidStatusLabel(entry) {
  const payment = normalizeAktePaymentStatus(entry && entry.payment_status);
  if (payment === 'paid') return 'bezahlt';
  if (payment === 'waived') return 'erlassen';
  if (entry && Number(entry.is_active) === 0) return 'erledigt / inaktiv';
  return 'offen / unbezahlt';
}

function toSqliteDateTime(date) {
  const d = date instanceof Date && !Number.isNaN(date.getTime()) ? date : new Date();
  const pad = value => String(value).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function parsePaidAtInput(value) {
  const raw = String(value || '').trim();
  if (!raw) return new Date();
  const isoish = raw.replace('T', ' ');
  const parsed = new Date(isoish);
  if (!Number.isNaN(parsed.getTime())) return parsed;
  return new Date();
}

function countUnreadStrafbescheide(projectId, userId, callback) {
  if (!userId) return callback(null, 0);
  db.get(
    `SELECT COUNT(*) AS n
     FROM akte_entries e
     JOIN citizen_akten a ON a.id = e.akte_id
     WHERE e.project_id = ? AND a.user_id = ? AND e.pdf_sent_at IS NOT NULL AND e.pdf_read_at IS NULL`,
    [projectId, userId],
    (err, row) => callback(err, (row && row.n) || 0)
  );
}

function loadStrafbescheidAkteEntry(projectId, akteId, entryId, callback) {
  db.get(
    `SELECT a.*, u.name AS account_name, u.email AS account_email,
      COALESCE(NULLIF(a.ic_birthdate, ''), pm.ic_birthdate, '') AS ic_birthdate_display
     FROM citizen_akten a
     JOIN users u ON u.id = a.user_id
     LEFT JOIN project_members pm ON pm.project_id = a.project_id AND pm.user_id = a.user_id
     WHERE a.id = ? AND a.project_id = ?`,
    [akteId, projectId],
    (akteErr, akte) => {
      if (akteErr) return callback(akteErr);
      if (!akte) return callback(null, null, null);
      db.get(
        `SELECT e.*, author.name AS author_name, payer.name AS paid_by_name, sender.name AS pdf_sent_by_name
         FROM akte_entries e
         LEFT JOIN users author ON author.id = e.created_by
         LEFT JOIN users payer ON payer.id = e.paid_by
         LEFT JOIN users sender ON sender.id = e.pdf_sent_by
         WHERE e.id = ? AND e.akte_id = ? AND e.project_id = ?`,
        [entryId, akteId, projectId],
        (entryErr, entry) => callback(entryErr, akte, entry)
      );
    }
  );
}

function buildStrafbescheidViewPayload(project, akte, entry) {
  const issuedAt = entry && entry.created_at ? new Date(entry.created_at) : new Date();
  const aktenzeichen = buildStrafbescheidAktenzeichen(project, akte.id, entry.id, issuedAt);
  return {
    issuedAt,
    issuedAtLabel: issuedAt.toLocaleString('de-DE'),
    aktenzeichen,
    pdfDataBase: {
      projectName: project.name,
      aktenzeichen,
      issuedAtLabel: issuedAt.toLocaleString('de-DE'),
      entryTypeLabel: AKTE_ENTRY_TYPE_LABELS[entry.entry_type] || entry.entry_type,
      statusLabel: strafbescheidStatusLabel(entry),
      icName: akte.ic_name || akte.account_name,
      birthdate: (akte.ic_birthdate_display || akte.ic_birthdate)
        ? formatIcBirthdateDisplay(akte.ic_birthdate_display || akte.ic_birthdate)
        : '—',
      accountName: akte.account_name,
      title: entry.title,
      meta: entry.meta,
      body: entry.body,
      authorName: entry.author_name,
      attachmentCount: parseAttachmentsJson(entry.attachments).length,
      akteId: akte.id,
      entryId: entry.id
    }
  };
}

function normalizeAkteEntryType(value) {
  return AKTE_ENTRY_TYPES.includes(value) ? value : 'note';
}

function normalizeAkteStatus(value) {
  return AKTE_STATUSES.includes(value) ? value : 'active';
}

function estimateAkteEntryBytes(entry) {
  return estimateTextBytes(entry.title || '')
    + estimateTextBytes(entry.body || '')
    + estimateTextBytes(entry.meta || '')
    + estimateTextBytes(entry.entry_type || '')
    + estimateTextBytes(entry.ic_name || '')
    + estimateTextBytes(entry.attachments || '')
    + estimateTextBytes(entry.payment_status || '')
    + estimateTextBytes(entry.paid_note || '');
}

function mergeAkteEntryAttachments(existingJson, req) {
  const removeRaw = req.body.remove_attachments;
  const removeSet = new Set(
    (Array.isArray(removeRaw) ? removeRaw : (removeRaw ? [removeRaw] : [])).map(item => String(item))
  );
  const kept = parseAttachmentsJson(existingJson).filter(url => !removeSet.has(url));
  const added = (req.files || []).map(file => `/uploads/${file.filename}`);
  return kept.concat(added).slice(0, MAX_AKTE_ENTRY_ATTACHMENTS);
}

function withAkteEntryAttachmentLists(entries) {
  return (entries || []).map(entry => ({
    ...entry,
    attachmentList: parseAttachmentsJson(entry.attachments)
  }));
}

function estimateAktePenaltyCatalogBytes(item) {
  return estimateTextBytes(item.title || '')
    + estimateTextBytes(item.body || '')
    + estimateTextBytes(item.meta || '');
}

function loadAktePenaltyCatalog(projectId, options, callback) {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  const activeOnly = !!(options && options.activeOnly);
  const sql = `SELECT id, title, meta, body, sort_order, is_active, created_at, updated_at
    FROM akte_penalty_catalog
    WHERE project_id = ?${activeOnly ? ' AND is_active = 1' : ''}
    ORDER BY sort_order ASC, title COLLATE NOCASE ASC, id ASC`;
  db.all(sql, [projectId], (err, rows) => {
    if (err) return callback(err);
    callback(null, rows || []);
  });
}

function parseAktePenaltyCatalogFields(body) {
  const title = normalizePlainTextField(body && body.title, { maxLength: 200 }) || '';
  const meta = normalizePlainTextField(body && body.meta, { maxLength: 500 }) || '';
  const description = normalizePlainTextField(body && body.body, { maxLength: 5000 }) || '';
  const isActive = body && String(body.is_active) === '0' ? 0 : 1;
  return { title, meta, body: description, is_active: isActive };
}

function estimateStrafbescheidTemplateBytes(item) {
  const row = item || {};
  return ['authority_name', 'department', 'document_title', 'letterhead', 'intro_text',
    'closing_text', 'issuer_label', 'recipient_label', 'stamp_label']
    .reduce((sum, key) => sum + estimateTextBytes(row[key] || ''), 0);
}

function parseStrafbescheidTemplateFields(body) {
  const limits = STRAFBESCHEID_TEMPLATE_LIMITS;
  const field = (name) => normalizePlainTextField(body && body[name], { maxLength: limits[name] }) || '';
  return normalizeStrafbescheidTemplate({
    authority_name: field('authority_name'),
    department: field('department'),
    document_title: field('document_title'),
    letterhead: field('letterhead'),
    intro_text: field('intro_text'),
    closing_text: field('closing_text'),
    issuer_label: field('issuer_label'),
    recipient_label: field('recipient_label'),
    stamp_label: field('stamp_label')
  });
}

function loadStrafbescheidTemplate(projectId, callback) {
  db.get('SELECT * FROM akte_strafbescheid_templates WHERE project_id = ?', [projectId], (err, row) => {
    if (err) return callback(err);
    callback(null, normalizeStrafbescheidTemplate(row || DEFAULT_STRAFBESCHEID_TEMPLATE));
  });
}

function buildStrafbescheidAktenzeichen(project, akteId, entryId, issuedAt) {
  const pad = value => String(value).padStart(2, '0');
  const date = issuedAt instanceof Date && !Number.isNaN(issuedAt.getTime()) ? issuedAt : new Date();
  return [
    'SB',
    String((project && project.slug) || 'forum').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 12) || 'FORUM',
    String(akteId),
    String(entryId),
    `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}`
  ].join('-');
}

function sampleStrafbescheidPdfData(project, template) {
  const issuedAt = new Date();
  return {
    projectName: project.name,
    template,
    aktenzeichen: buildStrafbescheidAktenzeichen(project, 0, 0, issuedAt),
    issuedAtLabel: issuedAt.toLocaleString('de-DE'),
    entryTypeLabel: 'Strafe',
    statusLabel: 'offen / aktiv (Vorschau)',
    icName: 'Max Mustermann',
    birthdate: '01.01.1990',
    accountName: 'beispiel.account',
    title: 'Geschwindigkeitsüberschreitung innerorts',
    meta: '1.500 $ · 2 Punkte',
    body: 'Dies ist eine Vorschau der Polizei-PDF-Vorlage. Kein echter Vorgang.',
    authorName: 'Officer Beispiel',
    attachmentCount: 0,
    akteId: 'VORSCHAU',
    entryId: '0'
  };
}

function normalizeFeatureRequestCategory(value) {
  return FEATURE_REQUEST_CATEGORIES.includes(value) ? value : 'other';
}

function normalizeFeatureRequestStatus(value) {
  return FEATURE_REQUEST_STATUSES.includes(value) ? value : 'open';
}

function slugifyDocTitle(title) {
  const base = (title || '')
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80);
  return base || 'seite';
}

function sanitizeProjectSlugInput(raw) {
  return String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60);
}

function lookupCanonicalProjectSlug(slug, callback) {
  const normalized = sanitizeProjectSlugInput(slug);
  if (!normalized) return callback(null, null);
  db.get(
    'SELECT p.slug AS canonical_slug FROM project_slug_aliases a JOIN projects p ON p.id = a.project_id WHERE a.alias_slug = ?',
    [normalized],
    (err, row) => callback(err, row ? row.canonical_slug : null)
  );
}

function sanitizeDocContent(text) {
  return sanitizeHtml(text || '', {
    allowedTags: ['b', 'i', 'em', 'strong', 'a', 'br', 'p', 'ul', 'ol', 'li', 'h1', 'h2', 'h3', 'h4', 'blockquote', 'pre', 'code', 'hr'],
    allowedAttributes: {
      a: ['href', 'rel', 'target']
    },
    allowedSchemes: ['http', 'https', 'mailto'],
    transformTags: {
      a: sanitizeHtml.simpleTransform('a', { rel: 'noopener noreferrer' }, true)
    }
  });
}

function buildDocPageTree(pages) {
  const byParent = {};
  (pages || []).forEach(page => {
    const parentKey = page.parent_id || 0;
    if (!byParent[parentKey]) byParent[parentKey] = [];
    byParent[parentKey].push(page);
  });
  Object.keys(byParent).forEach(key => {
    byParent[key].sort((a, b) => (a.position || 0) - (b.position || 0) || a.title.localeCompare(b.title));
  });
  return byParent;
}

function stripDocPlainText(html) {
  return (html || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
}

function getDocExcerpt(page) {
  const manual = (page.excerpt || '').trim();
  if (manual) return manual;
  const text = stripDocPlainText(page.body);
  if (!text) return '';
  return text.length > 160 ? `${text.slice(0, 160)}…` : text;
}

function buildDocNavTreeNodes(pages) {
  const byParent = buildDocPageTree(pages);
  const buildNodes = parentId => (byParent[parentId] || []).map(page => ({
    page,
    children: buildNodes(page.id)
  }));
  return buildNodes(0);
}

function indexDocPagesById(pages) {
  const byId = {};
  (pages || []).forEach(page => { byId[page.id] = page; });
  return byId;
}

function enrichDocNavTree(nodes, activePageId) {
  return (nodes || []).map(node => {
    const children = enrichDocNavTree(node.children, activePageId);
    const childActive = children.some(child => child.isActiveBranch);
    const isActive = !!(activePageId && node.page.id === activePageId);
    const isActiveBranch = isActive || childActive;
    return {
      page: node.page,
      children,
      isActive,
      isOpen: isActiveBranch,
      isActiveBranch
    };
  });
}

function flattenDocNavOrder(nodes, list = []) {
  (nodes || []).forEach(node => {
    list.push(node.page);
    flattenDocNavOrder(node.children, list);
  });
  return list;
}

function buildDocBreadcrumbs(page, byId) {
  const crumbs = [];
  let current = page;
  while (current) {
    crumbs.unshift(current);
    current = current.parent_id ? byId[current.parent_id] : null;
  }
  return crumbs;
}

function getDocPrevNext(pages, currentPage) {
  const flat = flattenDocNavOrder(buildDocNavTreeNodes(pages));
  const idx = flat.findIndex(p => p.id === currentPage.id);
  return {
    prev: idx > 0 ? flat[idx - 1] : null,
    next: idx >= 0 && idx < flat.length - 1 ? flat[idx + 1] : null
  };
}

function buildDocCategories(navTree) {
  return (navTree || []).map(node => ({
    page: node.page,
    excerpt: getDocExcerpt(node.page),
    articles: (node.children || []).map(child => ({
      page: child.page,
      excerpt: getDocExcerpt(child.page),
      subArticles: (child.children || []).map(grand => ({
        page: grand.page,
        excerpt: getDocExcerpt(grand.page)
      }))
    }))
  }));
}

function prepareDocsPublicView(pages, currentPage) {
  const navTree = enrichDocNavTree(buildDocNavTreeNodes(pages), currentPage ? currentPage.id : null);
  const byId = indexDocPagesById(pages);
  const searchItems = (pages || []).map(page => ({
    title: page.title,
    slug: page.slug,
    excerpt: getDocExcerpt(page)
  }));
  const categories = buildDocCategories(buildDocNavTreeNodes(pages));
  const totalArticles = pages.length;

  if (!currentPage) {
    return { navTree, searchItems, categories, totalArticles, breadcrumbs: [], prevNext: { prev: null, next: null } };
  }

  return {
    navTree,
    searchItems,
    categories,
    totalArticles,
    breadcrumbs: buildDocBreadcrumbs(currentPage, byId),
    prevNext: getDocPrevNext(pages, currentPage)
  };
}

function buildAdminDocNavTree(pages) {
  return buildDocNavTreeNodes(pages || []);
}

function buildDocSortGroups(pages) {
  const byParent = buildDocPageTree(pages || []);
  const groups = [];

  function addGroup(parentId, label) {
    const key = parentId || 0;
    const items = byParent[key] || [];
    if (!items.length) return;
    groups.push({
      parentId: parentId || null,
      label,
      pages: items
    });
    items.forEach(page => addGroup(page.id, `Unterseiten: ${page.title}`));
  }

  addGroup(null, 'Hauptkategorien');
  return groups;
}

function getNextDocPagePosition(projectId, parentId, callback) {
  const parentClause = parentId ? 'parent_id = ?' : 'parent_id IS NULL';
  const params = parentId ? [projectId, parentId] : [projectId];
  db.get(
    `SELECT COALESCE(MAX(position), -1) AS max_pos FROM doc_pages WHERE project_id = ? AND ${parentClause}`,
    params,
    (err, row) => {
      if (err) return callback(err);
      callback(null, (row && row.max_pos != null ? row.max_pos + 1 : 0));
    }
  );
}

function userCanCreateEinsatzberichte(userId, projectId, callback) {
  if (!userId) return callback(null, false);
  userHasProjectPermission(userId, projectId, 'create_einsatzberichte', (err, canCreate) => {
    if (err) return callback(err);
    if (canCreate) return callback(null, true);
    userHasProjectPermission(userId, projectId, 'manage_einsatzberichte', (err2, canManage) => {
      callback(err2, !!canManage);
    });
  });
}

function userCanManageEinsatzberichte(userId, projectId, callback) {
  if (!userId) return callback(null, false);
  userHasProjectPermission(userId, projectId, 'manage_einsatzberichte', callback);
}

function sessionCanCreateEinsatzberichte(req, project, callback) {
  if (!req.session.user) return callback(null, false);
  if (isSystemAdmin(req.session.user)) return callback(null, true);
  userCanCreateEinsatzberichte(req.session.user.id, project.id, callback);
}

function sessionCanManageEinsatzberichte(req, project, callback) {
  if (!req.session.user) return callback(null, false);
  if (isSystemAdmin(req.session.user)) return callback(null, true);
  userCanManageEinsatzberichte(req.session.user.id, project.id, callback);
}

function sessionCanAuthorEinsatzberichte(req, project, callback) {
  if (!req.session.user) return callback(null, false);
  operationReportsFeatureAvailable(project, (availErr, available) => {
    if (availErr) return callback(availErr);
    if (!available) return callback(null, false);
    sessionCanCreateEinsatzberichte(req, project, callback);
  });
}

function userCanEditOperationReport(req, project, report, callback) {
  sessionCanManageEinsatzberichte(req, project, (err, canManage) => {
    if (err) return callback(err);
    if (canManage) return callback(null, true);
    if (!req.session.user || report.author_id !== req.session.user.id) return callback(null, false);
    sessionCanCreateEinsatzberichte(req, project, callback);
  });
}

function getProjectHomePath(project, isCustomDomain) {
  return isCustomDomain ? '/' : `/forum/${project.slug}`;
}

function populateVisitorFeatureNav(req, project, callback) {
  if (!project) return callback(null, null);
  const isCustomDomain = !!(req.customDomainProject && req.customDomainProject.id === project.id);
  vehicleFeatureVisibleToVisitors(project, (err, vehicleFeatureVisible) => {
    if (err) return callback(err);
    operationReportsFeatureVisibleToVisitors(project, (err2, einsatzberichteFeatureVisible) => {
      if (err2) return callback(err2);
      serverStatusFeatureVisibleToVisitors(project, (err3, serverStatusFeatureVisible) => {
        if (err3) return callback(err3);
        featureRequestsFeatureVisibleToVisitors(project, (err4, featureRequestsFeatureVisible) => {
          if (err4) return callback(err4);
          docsFeatureVisibleToVisitors(project, (err5, docsFeatureVisible) => {
            if (err5) return callback(err5);
            applicationsFeatureVisibleToVisitors(project, (err6, applicationsFeatureVisible) => {
              if (err6) return callback(err6);
              projectHasPaidPackageForAddons(project, (paidErr, hasPaid) => {
                if (paidErr) return callback(paidErr);
                const pollsFeatureVisible = !!(hasPaid && pollsFeatureEnabled(project));
                const eventsFeatureVisible = !!(hasPaid && eventsFeatureEnabled(project));
                aktenOwnViewVisibleToVisitors(project, (aktenErr, aktenOwnVisible) => {
                  if (aktenErr) return callback(aktenErr);
            sessionCanAuthorEinsatzberichte(req, project, (err7, canAuthorEinsatzberichte) => {
              if (err7) return callback(err7);
              const reportUrl = playerReportsFeatureEnabled(project)
                ? (isCustomDomain ? '/report' : `/forum/${project.slug}/report`)
                : null;
              const showOwnAkte = !!(req.session.user && aktenOwnVisible);
              const showBescheide = !!(req.session.user && aktenFeatureEnabled(project) && hasPaid);
              const showNav = vehicleFeatureVisible || einsatzberichteFeatureVisible || serverStatusFeatureVisible ||
                featureRequestsFeatureVisible || docsFeatureVisible || applicationsFeatureVisible ||
                pollsFeatureVisible || eventsFeatureVisible || showOwnAkte || showBescheide || !!req.session.user;
              if (!showNav) return callback(null, null);
              const finishNav = (unreadBescheide) => {
              const navConfig = parseNavConfig(project.nav_config);
              const defaultLabels = Object.fromEntries(NAV_ITEM_OPTIONS.map(item => [item.key, item.label]));
              const catalog = {
                vehicles: {
                  visible: !!vehicleFeatureVisible,
                  href: getProjectVehiclePath(project, isCustomDomain),
                  activeKey: 'vehicles',
                  badge: 'Aktiv'
                },
                einsatzberichte: {
                  visible: !!einsatzberichteFeatureVisible,
                  href: getProjectEinsatzberichtePath(project, isCustomDomain),
                  activeKey: 'einsatzberichte',
                  extra: canAuthorEinsatzberichte ? {
                    href: `${getProjectEinsatzberichtePath(project, isCustomDomain)}/neu`,
                    label: 'Bericht schreiben',
                    activeKey: 'einsatzbericht-neu',
                    gray: true
                  } : null
                },
                'server-status': {
                  visible: !!serverStatusFeatureVisible,
                  href: getProjectServerStatusPath(project, isCustomDomain),
                  activeKey: 'server-status'
                },
                'feature-requests': {
                  visible: !!featureRequestsFeatureVisible,
                  href: getProjectFeatureRequestsPath(project, isCustomDomain),
                  activeKey: 'feature-requests'
                },
                docs: {
                  visible: !!docsFeatureVisible,
                  href: getProjectDocsPath(project, isCustomDomain),
                  activeKey: 'docs'
                },
                applications: {
                  visible: !!applicationsFeatureVisible,
                  href: getProjectApplicationsPath(project, isCustomDomain),
                  activeKey: 'applications'
                },
                polls: {
                  visible: !!pollsFeatureVisible,
                  href: getProjectPollsPath(project, isCustomDomain),
                  activeKey: 'polls'
                },
                events: {
                  visible: !!eventsFeatureVisible,
                  href: getProjectEventsPath(project, isCustomDomain),
                  activeKey: 'events'
                },
                akte: {
                  visible: showOwnAkte,
                  href: getProjectAktePath(project, isCustomDomain),
                  activeKey: 'akte'
                },
                bescheide: {
                  visible: showBescheide,
                  href: getProjectBescheidePath(project, isCustomDomain),
                  activeKey: 'bescheide',
                  badge: unreadBescheide > 0 ? String(unreadBescheide) : null
                },
                report: {
                  visible: !!(req.session.user && reportUrl),
                  href: reportUrl,
                  activeKey: 'report',
                  gray: true
                }
              };
              const items = navConfig.order
                .map(key => {
                  const entry = catalog[key];
                  if (!entry || !entry.visible) return null;
                  return {
                    key,
                    label: navConfig.labels[key] || defaultLabels[key] || key,
                    href: entry.href,
                    activeKey: entry.activeKey,
                    badge: entry.badge || null,
                    gray: !!entry.gray,
                    extra: entry.extra || null
                  };
                })
                .filter(Boolean);
              callback(null, {
                show: true,
                items,
                vehicleFeatureVisible: !!vehicleFeatureVisible,
                einsatzberichteFeatureVisible: !!einsatzberichteFeatureVisible,
                serverStatusFeatureVisible: !!serverStatusFeatureVisible,
                featureRequestsFeatureVisible: !!featureRequestsFeatureVisible,
                docsFeatureVisible: !!docsFeatureVisible,
                applicationsFeatureVisible: !!applicationsFeatureVisible,
                pollsFeatureVisible: !!pollsFeatureVisible,
                eventsFeatureVisible: !!eventsFeatureVisible,
                akteFeatureVisible: showOwnAkte,
                bescheideFeatureVisible: showBescheide,
                canCreateEinsatzberichte: !!canAuthorEinsatzberichte,
                vehicleUrl: getProjectVehiclePath(project, isCustomDomain),
                einsatzberichteUrl: getProjectEinsatzberichtePath(project, isCustomDomain),
                serverStatusUrl: getProjectServerStatusPath(project, isCustomDomain),
                featureRequestsUrl: getProjectFeatureRequestsPath(project, isCustomDomain),
                docsUrl: getProjectDocsPath(project, isCustomDomain),
                applicationsUrl: getProjectApplicationsPath(project, isCustomDomain),
                pollsUrl: getProjectPollsPath(project, isCustomDomain),
                eventsUrl: getProjectEventsPath(project, isCustomDomain),
                akteUrl: getProjectAktePath(project, isCustomDomain),
                bescheideUrl: getProjectBescheidePath(project, isCustomDomain),
                reportUrl
              });
              };
              if (showBescheide) {
                return countUnreadStrafbescheide(project.id, req.session.user.id, (countErr, unread) => {
                  if (countErr) return callback(countErr);
                  finishNav(unread);
                });
              }
              finishNav(0);
            });
                });
              });
            });
          });
        });
      });
    });
  });
}

function attachVisitorFeatureNav(req, res, project, callback) {
  populateVisitorFeatureNav(req, project, (err, nav) => {
    if (err) console.error('visitor nav populate failed', err);
    if (!err && nav) res.locals.visitorNav = nav;
    if (callback) callback();
  });
}

function renderProjectOverview(req, res, project) {
  db.all(`SELECT c.*,
    (SELECT COUNT(*) FROM threads WHERE category_id = c.id) AS thread_count,
    (SELECT COUNT(*) FROM posts p JOIN threads t ON p.thread_id = t.id WHERE t.category_id = c.id) AS message_count
    FROM categories c
    WHERE c.project_id = ? ORDER BY COALESCE(c.parent_id, 0), c.position, c.created_at`, project.id, (err2, categories) => {
    if (err2) return res.status(500).send('Database error');
    vehicleFeatureVisibleToVisitors(project, (visErr, vehicleFeatureVisible) => {
      if (visErr) return res.status(500).send('Database error');
      operationReportsFeatureVisibleToVisitors(project, (opErr, einsatzberichteFeatureVisible) => {
        if (opErr) return res.status(500).send('Database error');
        serverStatusFeatureVisibleToVisitors(project, (ssErr, serverStatusFeatureVisible) => {
          if (ssErr) return res.status(500).send('Database error');
          featureRequestsFeatureVisibleToVisitors(project, (frErr, featureRequestsFeatureVisible) => {
            if (frErr) return res.status(500).send('Database error');
            docsFeatureVisibleToVisitors(project, (docErr, docsFeatureVisible) => {
              if (docErr) return res.status(500).send('Database error');
              const categoryTree = buildCategoryTree(categories || []);
              const isCustomDomain = !!req.customDomainProject;
              sessionCanAuthorEinsatzberichte(req, project, (permErr, canCreateEinsatzberichte) => {
                if (permErr) return res.status(500).send('Database error');
                const renderOverview = (statusDashboard = null) => {
                  res.render('project', {
                    project,
                    categories: categories || [],
                    categoryTree,
                    topLevel: categoryTree[0] || [],
                    homeBlocks: parseHomeBlocks(project.home_blocks),
                    headerVariant: getHeaderVariant(project),
                    vehicleFeatureVisible,
                    einsatzberichteFeatureVisible,
                    serverStatusFeatureVisible,
                    featureRequestsFeatureVisible,
                    docsFeatureVisible,
                    canCreateEinsatzberichte: !!canCreateEinsatzberichte,
                    customDomainProject: isCustomDomain,
                    vehicleUrl: getProjectVehiclePath(project, isCustomDomain),
                    einsatzberichteUrl: getProjectEinsatzberichtePath(project, isCustomDomain),
                    serverStatusUrl: getProjectServerStatusPath(project, isCustomDomain),
                    featureRequestsUrl: getProjectFeatureRequestsPath(project, isCustomDomain),
                    docsUrl: getProjectDocsPath(project, isCustomDomain),
                    statusDashboard,
                    statusLabels: STATUS_LABELS,
                    gameTypeLabels: GAME_TYPE_LABELS,
                    isPendingPreview: (project.status || 'active') === 'pending'
                  });
                };
                if (!serverStatusFeatureVisible) return renderOverview(null);
                getStatusDashboard(db, project, (dashErr, statusDashboard) => {
                  if (dashErr) console.error('status dashboard load failed', dashErr);
                  renderOverview(statusDashboard);
                });
              });
            });
          });
        });
      });
    });
  });
}

function getUploadFilePath(url) {
  if (!url || typeof url !== 'string') return null;
  const match = url.match(/^\/uploads\/(.+)$/);
  if (!match) return null;
  return path.join(uploadDir, path.basename(match[1]));
}

function parseAttachmentsJson(attachmentsJson) {
  if (!attachmentsJson) return [];
  try {
    const attachments = JSON.parse(attachmentsJson);
    if (!Array.isArray(attachments)) return [];
    return attachments.filter(item => typeof item === 'string' && item.startsWith('/uploads/'));
  } catch (err) {
    return [];
  }
}

function withOperationReportAttachmentMeta(reports) {
  return (reports || []).map(report => ({
    ...report,
    attachmentCount: parseAttachmentsJson(report.attachments).length
  }));
}

function attachmentIncludesFilename(attachmentsJson, filename) {
  return parseAttachmentsJson(attachmentsJson).some(item => path.basename(String(item)) === filename);
}

function mergeOperationReportAttachments(existingJson, req) {
  const removeRaw = req.body.remove_attachments;
  const removeSet = new Set(
    (Array.isArray(removeRaw) ? removeRaw : (removeRaw ? [removeRaw] : [])).map(item => String(item))
  );
  const kept = parseAttachmentsJson(existingJson).filter(url => !removeSet.has(url));
  const added = (req.files || []).map(file => `/uploads/${file.filename}`);
  return kept.concat(added).slice(0, MAX_EINSATZBERICHT_ATTACHMENTS);
}

function deleteUploadFiles(urls) {
  (urls || []).forEach(url => {
    const filePath = getUploadFilePath(url);
    if (filePath && fs.existsSync(filePath)) {
      try {
        fs.unlinkSync(filePath);
      } catch (err) {
        console.error('Failed to delete upload file:', filePath, err.message);
      }
    }
  });
}

function reportAttachmentIncludesFilename(attachmentsJson, filename) {
  return attachmentIncludesFilename(attachmentsJson, filename);
}

function sendUploadFileResponse(res, filePath, mimeType, visibility) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Accept-Ranges', 'bytes');
  res.setHeader('Cache-Control', visibility === 'public' ? 'public, max-age=86400' : 'private, max-age=3600');
  res.setHeader('Content-Disposition', 'inline');
  res.type(mimeType);
  res.sendFile(filePath);
}

function sendProtectedUploadFile(req, res, filename) {
  const filePath = resolveUploadFilePath(filename);
  if (!filePath) return res.status(404).send('Datei nicht gefunden.');
  if (!fs.existsSync(filePath)) return res.status(404).send('Datei nicht gefunden.');
  const ext = path.extname(filename).toLowerCase();
  const mimeType = UPLOAD_MIME_BY_EXT[ext];
  if (!mimeType) return res.status(403).send('Dateityp nicht erlaubt.');

  const fileUrl = `/uploads/${filename}`;
  db.get(
    'SELECT id FROM projects WHERE logo_url = ? OR banner_url = ? OR favicon_url = ? LIMIT 1',
    [fileUrl, fileUrl, fileUrl],
    (logoErr, logoProject) => {
    if (logoErr) return res.status(500).send('Fehler beim Dateizugriff.');
    if (logoProject) {
      return sendUploadFileResponse(res, filePath, mimeType, 'public');
    }

    db.get('SELECT id FROM project_members WHERE avatar_url = ? LIMIT 1', [fileUrl], (avErr, avatarRow) => {
      if (avErr) return res.status(500).send('Fehler beim Dateizugriff.');
      if (avatarRow) {
        return sendUploadFileResponse(res, filePath, mimeType, 'public');
      }

    db.all('SELECT id, project_id, author_id, status, attachments FROM operation_reports WHERE attachments LIKE ?', [`%${filename}%`], (opErr, opReports) => {
      if (opErr) return res.status(500).send('Fehler beim Dateizugriff.');
      const matchedOpReports = (opReports || []).filter(report => attachmentIncludesFilename(report.attachments, filename));
      if (matchedOpReports.length) {
        const isPublished = matchedOpReports.some(report => report.status === 'published');
        if (isPublished) {
          return sendUploadFileResponse(res, filePath, mimeType, 'public');
        }
        if (!req.session || !req.session.user) {
          return res.status(403).send('Anmeldung erforderlich.');
        }
        if (isSystemAdmin(req.session.user)) {
          return sendUploadFileResponse(res, filePath, mimeType, 'private');
        }
        let pending = matchedOpReports.length;
        let allowed = false;
        matchedOpReports.forEach(report => {
          if (report.author_id === req.session.user.id) allowed = true;
          userHasProjectPermission(req.session.user.id, report.project_id, 'manage_einsatzberichte', (permErr, canManage) => {
            if (permErr) return res.status(500).send('Fehler beim Dateizugriff.');
            if (canManage) allowed = true;
            pending -= 1;
            if (pending === 0) {
              if (!allowed) return res.status(403).send('Keine Berechtigung.');
              sendUploadFileResponse(res, filePath, mimeType, 'private');
            }
          });
        });
        return;
      }

      if (!req.session || !req.session.user) {
        return res.status(403).send('Anmeldung erforderlich.');
      }

      if (isSystemAdmin(req.session.user)) {
        return sendUploadFileResponse(res, filePath, mimeType, 'private');
      }

      db.all(
        `SELECT e.id, e.project_id, e.attachments, a.user_id AS akte_user_id
         FROM akte_entries e
         JOIN citizen_akten a ON a.id = e.akte_id
         WHERE e.attachments LIKE ?`,
        [`%${filename}%`],
        (akteErr, akteRows) => {
          if (akteErr) return res.status(500).send('Fehler beim Dateizugriff.');
          const matchedAkteEntries = (akteRows || []).filter(row => attachmentIncludesFilename(row.attachments, filename));
          if (matchedAkteEntries.length) {
            let pending = matchedAkteEntries.length;
            let allowed = false;
            matchedAkteEntries.forEach(row => {
              if (row.akte_user_id === req.session.user.id) allowed = true;
              userHasProjectPermission(req.session.user.id, row.project_id, 'view_akten', (viewErr, canView) => {
                if (viewErr) return res.status(500).send('Fehler beim Dateizugriff.');
                if (canView) allowed = true;
                userHasProjectPermission(req.session.user.id, row.project_id, 'manage_akten', (manageErr, canManage) => {
                  if (manageErr) return res.status(500).send('Fehler beim Dateizugriff.');
                  if (canManage) allowed = true;
                  pending -= 1;
                  if (pending === 0) {
                    if (!allowed) return res.status(403).send('Keine Berechtigung.');
                    sendUploadFileResponse(res, filePath, mimeType, 'private');
                  }
                });
              });
            });
            return;
          }

          db.all('SELECT id, project_id, reporter_id, attachments FROM reports WHERE attachments LIKE ?', [`%${filename}%`], (err, reports) => {
            if (err) return res.status(500).send('Fehler beim Dateizugriff.');
            const matchedReports = (reports || []).filter(report => reportAttachmentIncludesFilename(report.attachments, filename));
            if (!matchedReports.length) return res.status(404).send('Datei nicht gefunden.');

            let pending = matchedReports.length;
            let allowed = false;
            matchedReports.forEach(report => {
              if (report.reporter_id === req.session.user.id) {
                allowed = true;
              }
              if (isSystemAdmin(req.session.user)) {
                allowed = true;
              }
              userHasProjectPermission(req.session.user.id, report.project_id, 'manage_reports', (permErr, canManage) => {
                if (permErr) return res.status(500).send('Fehler beim Dateizugriff.');
                if (canManage) allowed = true;
                pending -= 1;
                if (pending === 0) {
                  if (!allowed) return res.status(403).send('Keine Berechtigung.');
                  sendUploadFileResponse(res, filePath, mimeType, 'private');
                }
              });
            });
          });
        }
      );
    });
    });
  });
}

const STORAGE_WARNING_PERCENT = 90;
const SERVER_MONITOR_INTERVAL_MS = 60000;

function bytesToMB(bytes) {
  return Math.round((bytes / 1024 / 1024) * 100) / 100;
}

function formatStorageBytes(bytes) {
  const value = Math.max(0, Number(bytes) || 0);
  if (value >= 1024 * 1024) return `${bytesToMB(value)} MB`;
  if (value >= 1024) return `${Math.round((value / 1024) * 10) / 10} KB`;
  return `${value} B`;
}

function collectProjectUploadFileBytes(projectId, logoUrl, callback) {
  const files = new Set();
  if (logoUrl) {
    const logoPath = getUploadFilePath(logoUrl);
    if (logoPath) files.add(logoPath);
  }
  db.all('SELECT attachments FROM reports WHERE project_id = ?', [projectId], (err, rows) => {
    if (err) return callback(err);
    (rows || []).forEach(row => {
      parseAttachmentsJson(row.attachments).forEach(att => {
        const uploadPath = getUploadFilePath(att);
        if (uploadPath) files.add(uploadPath);
      });
    });
    db.all('SELECT attachments FROM operation_reports WHERE project_id = ?', [projectId], (opErr, opRows) => {
      if (opErr) return callback(opErr);
      (opRows || []).forEach(row => {
        parseAttachmentsJson(row.attachments).forEach(att => {
          const uploadPath = getUploadFilePath(att);
          if (uploadPath) files.add(uploadPath);
        });
      });
      db.all('SELECT attachments FROM akte_entries WHERE project_id = ?', [projectId], (akteErr, akteRows) => {
        if (akteErr) return callback(akteErr);
        (akteRows || []).forEach(row => {
          parseAttachmentsJson(row.attachments).forEach(att => {
            const uploadPath = getUploadFilePath(att);
            if (uploadPath) files.add(uploadPath);
          });
        });
        db.all('SELECT avatar_url FROM project_members WHERE project_id = ? AND avatar_url IS NOT NULL AND avatar_url != ""', [projectId], (avErr, avatars) => {
          if (avErr) return callback(avErr);
          (avatars || []).forEach(row => {
            const uploadPath = getUploadFilePath(row.avatar_url);
            if (uploadPath) files.add(uploadPath);
          });
          const fileList = Array.from(files);
          if (!fileList.length) return callback(null, 0);
          Promise.all(fileList.map(filePath => fs.promises.stat(filePath).then(stat => stat.size).catch(() => 0)))
            .then(sizes => callback(null, sizes.reduce((sum, size) => sum + (size || 0), 0)))
            .catch(callback);
        });
      });
    });
  });
}

function getProjectStorageUsage(projectId, callback) {
  db.get('SELECT logo_url FROM projects WHERE id = ?', [projectId], (err, project) => {
    if (err || !project) return callback(err || new Error('Projekt nicht gefunden'));

    const limitMB = STORAGE_LIMIT_MB;
    const limitBytes = limitMB * 1024 * 1024;

    collectProjectUploadFileBytes(projectId, project.logo_url, (fileErr, fileBytes) => {
      if (fileErr) return callback(fileErr);

      db.get(`
        SELECT
          (SELECT COALESCE(SUM(LENGTH(COALESCE(t.title, '')) + LENGTH(COALESCE(t.content, ''))), 0)
            FROM threads t JOIN categories c ON c.id = t.category_id WHERE c.project_id = ?) AS thread_text,
          (SELECT COALESCE(SUM(LENGTH(COALESCE(p.content, ''))), 0)
            FROM posts p JOIN threads t ON t.id = p.thread_id
            JOIN categories c ON c.id = t.category_id WHERE c.project_id = ?) AS post_text,
          (SELECT COALESCE(SUM(
            LENGTH(COALESCE(player_name, '')) + LENGTH(COALESCE(reason, '')) + LENGTH(COALESCE(attachments, ''))
          ), 0) FROM reports WHERE project_id = ?) AS report_text,
          (SELECT COALESCE(SUM(LENGTH(COALESCE(rm.content, ''))), 0)
            FROM report_messages rm JOIN reports r ON r.id = rm.report_id WHERE r.project_id = ?) AS report_msg_text,
          (SELECT COALESCE(SUM(
            LENGTH(COALESCE(vehicle_type, '')) + LENGTH(COALESCE(vehicle_model, '')) +
            LENGTH(COALESCE(license_plate, '')) + LENGTH(COALESCE(notes, '')) +
            LENGTH(COALESCE(company_name, '')) +
            LENGTH(COALESCE(rejection_reason, '')) + LENGTH(COALESCE(hu_due_date, '')) +
            LENGTH(COALESCE(admin_notes, '')) + LENGTH(COALESCE(status, ''))
          ), 0) FROM vehicle_registrations WHERE project_id = ?) AS vehicle_text,
          (SELECT COUNT(*) FROM vehicle_registrations WHERE project_id = ?) AS vehicle_count,
          (SELECT COALESCE(SUM(
            LENGTH(COALESCE(summary, '')) + LENGTH(COALESCE(changes_json, '')) + LENGTH(COALESCE(action, '')) +
            LENGTH(COALESCE(actor_source, ''))
          ), 0) FROM vehicle_registration_logs WHERE project_id = ?) AS vehicle_log_text,
          (SELECT COALESCE(SUM(LENGTH(COALESCE(name, ''))), 0)
            FROM vehicle_type_presets WHERE project_id = ?) AS vehicle_type_text,
          (SELECT COALESCE(SUM(
            LENGTH(COALESCE(title, '')) + LENGTH(COALESCE(summary, '')) + LENGTH(COALESCE(body, '')) +
            LENGTH(COALESCE(location, '')) + LENGTH(COALESCE(incident_at, '')) + LENGTH(COALESCE(attachments, ''))
          ), 0) FROM operation_reports WHERE project_id = ?) AS operation_report_text,
          (SELECT COALESCE(SUM(
            LENGTH(COALESCE(title, '')) + LENGTH(COALESCE(description, '')) + LENGTH(COALESCE(slug, ''))
          ), 0) FROM categories WHERE project_id = ?) AS category_text,
          (SELECT COALESCE(SUM(
            LENGTH(COALESCE(subject, '')) + LENGTH(COALESCE(message, ''))
          ), 0) FROM tickets WHERE project_id = ?) AS ticket_text,
          (SELECT COALESCE(SUM(
            LENGTH(COALESCE(title, '')) + LENGTH(COALESCE(description, '')) + LENGTH(COALESCE(category, '')) +
            LENGTH(COALESCE(status, '')) + LENGTH(COALESCE(admin_note, ''))
          ), 0) FROM feature_requests WHERE project_id = ?) AS feature_request_text,
          (SELECT COALESCE(SUM(LENGTH(COALESCE(frc.content, ''))), 0)
            FROM feature_request_comments frc
            JOIN feature_requests fr ON fr.id = frc.request_id
            WHERE fr.project_id = ?) AS feature_request_comment_text,
          (SELECT COALESCE(SUM(
            LENGTH(COALESCE(ic_name, '')) + LENGTH(COALESCE(discord, '')) + LENGTH(COALESCE(age, '')) +
            LENGTH(COALESCE(desired_role, '')) + LENGTH(COALESCE(experience, '')) +
            LENGTH(COALESCE(motivation, '')) + LENGTH(COALESCE(character_concept, '')) +
            LENGTH(COALESCE(application_type, '')) + LENGTH(COALESCE(status, '')) + LENGTH(COALESCE(admin_note, ''))
          ), 0) FROM applications WHERE project_id = ?) AS application_text,
          (SELECT COALESCE(SUM(
            LENGTH(COALESCE(title, '')) + LENGTH(COALESCE(body, '')) + LENGTH(COALESCE(excerpt, '')) +
            LENGTH(COALESCE(slug, ''))
          ), 0) FROM doc_pages WHERE project_id = ?) AS docs_text,
          (SELECT COALESCE(SUM(
            LENGTH(COALESCE(title, '')) + LENGTH(COALESCE(description, '')) + LENGTH(COALESCE(status, '')) +
            LENGTH(COALESCE(show_results, '')) + LENGTH(COALESCE(closes_at, ''))
          ), 0) FROM polls WHERE project_id = ?) AS polls_text,
          (SELECT COALESCE(SUM(LENGTH(COALESCE(po.label, ''))), 0)
            FROM poll_options po JOIN polls p ON p.id = po.poll_id WHERE p.project_id = ?) AS poll_options_text,
          (SELECT COUNT(*) FROM poll_votes pv JOIN polls p ON p.id = pv.poll_id WHERE p.project_id = ?) AS poll_vote_count,
          (SELECT COALESCE(SUM(
            LENGTH(COALESCE(title, '')) + LENGTH(COALESCE(description, '')) + LENGTH(COALESCE(location, '')) +
            LENGTH(COALESCE(starts_at, '')) + LENGTH(COALESCE(ends_at, '')) + LENGTH(COALESCE(status, ''))
          ), 0) FROM community_events WHERE project_id = ?) AS events_text,
          (SELECT COALESCE(SUM(LENGTH(COALESCE(er.note, '')) + LENGTH(COALESCE(er.status, ''))), 0)
            FROM event_rsvps er JOIN community_events ce ON ce.id = er.event_id WHERE ce.project_id = ?) AS event_rsvp_text,
          (SELECT COALESCE(SUM(LENGTH(COALESCE(word, '')) + LENGTH(COALESCE(match_type, ''))), 0)
            FROM automod_words WHERE project_id = ?) AS automod_words_text,
          (SELECT COALESCE(SUM(
            LENGTH(COALESCE(context, '')) + LENGTH(COALESCE(matched_word, '')) + LENGTH(COALESCE(snippet, '')) +
            LENGTH(COALESCE(rule_type, ''))
          ), 0) FROM automod_hits WHERE project_id = ?) AS automod_hits_text,
          (SELECT COALESCE(SUM(LENGTH(COALESCE(ic_name, '')) + LENGTH(COALESCE(status, '')) + LENGTH(COALESCE(ic_birthdate, ''))), 0)
            FROM citizen_akten WHERE project_id = ?) AS akten_text,
          (SELECT COUNT(*) FROM citizen_akten WHERE project_id = ?) AS akten_count,
          (SELECT COALESCE(SUM(
            LENGTH(COALESCE(entry_type, '')) + LENGTH(COALESCE(title, '')) + LENGTH(COALESCE(body, '')) +
            LENGTH(COALESCE(meta, '')) + LENGTH(COALESCE(payment_status, '')) + LENGTH(COALESCE(paid_note, ''))
          ), 0) FROM akte_entries WHERE project_id = ?) AS akte_entries_text,
          (SELECT COALESCE(SUM(
            LENGTH(COALESCE(title, '')) + LENGTH(COALESCE(body, '')) + LENGTH(COALESCE(meta, ''))
          ), 0) FROM akte_penalty_catalog WHERE project_id = ?) AS akte_penalty_catalog_text,
          (SELECT COALESCE(SUM(
            LENGTH(COALESCE(authority_name, '')) + LENGTH(COALESCE(department, '')) +
            LENGTH(COALESCE(document_title, '')) + LENGTH(COALESCE(letterhead, '')) +
            LENGTH(COALESCE(intro_text, '')) + LENGTH(COALESCE(closing_text, '')) +
            LENGTH(COALESCE(issuer_label, '')) + LENGTH(COALESCE(recipient_label, '')) +
            LENGTH(COALESCE(stamp_label, ''))
          ), 0) FROM akte_strafbescheid_templates WHERE project_id = ?) AS akte_pdf_template_text,
          (SELECT COALESCE(SUM(LENGTH(COALESCE(reason, '')) + LENGTH(COALESCE(duration, ''))), 0)
            FROM bans WHERE project_id = ?) AS bans_text,
          (SELECT COALESCE(SUM(
            LENGTH(COALESCE(action, '')) + LENGTH(COALESCE(duration, '')) + LENGTH(COALESCE(reason, ''))
          ), 0) FROM moderation_log WHERE project_id = ?) AS moderation_log_text,
          (SELECT COALESCE(SUM(
            LENGTH(COALESCE(display_name, '')) + LENGTH(COALESCE(bio, '')) +
            LENGTH(COALESCE(discord_handle, '')) + LENGTH(COALESCE(avatar_url, ''))
          ), 0) FROM project_members WHERE project_id = ?) AS profiles_text
      `, [
        projectId, projectId, projectId, projectId, projectId, projectId, projectId, projectId,
        projectId, projectId, projectId, projectId, projectId, projectId, projectId, projectId,
        projectId, projectId, projectId, projectId, projectId, projectId,
        projectId, projectId, projectId, projectId, projectId, projectId, projectId, projectId
      ], (dbErr, row) => {
        if (dbErr) return callback(dbErr);

        const threadBytes = row.thread_text || 0;
        const postBytes = row.post_text || 0;
        const reportBytes = row.report_text || 0;
        const reportMsgBytes = row.report_msg_text || 0;
        const vehicleBytes = (row.vehicle_text || 0) + (row.vehicle_log_text || 0) + (row.vehicle_type_text || 0);
        const vehicleCount = row.vehicle_count || 0;
        const operationReportBytes = row.operation_report_text || 0;
        const categoryBytes = row.category_text || 0;
        const ticketBytes = row.ticket_text || 0;
        const featureRequestBytes = (row.feature_request_text || 0) + (row.feature_request_comment_text || 0);
        const applicationBytes = row.application_text || 0;
        const docsBytes = row.docs_text || 0;
        const pollsBytes = (row.polls_text || 0) + (row.poll_options_text || 0) + ((row.poll_vote_count || 0) * 8);
        const eventsBytes = (row.events_text || 0) + (row.event_rsvp_text || 0);
        const automodBytes = (row.automod_words_text || 0) + (row.automod_hits_text || 0);
        const aktenBytes = (row.akten_text || 0) + (row.akte_entries_text || 0)
          + (row.akte_penalty_catalog_text || 0) + (row.akte_pdf_template_text || 0);
        const aktenCount = row.akten_count || 0;
        const profilesBytes = row.profiles_text || 0;
        const moderationBytes = (row.bans_text || 0) + (row.moderation_log_text || 0);
        const communityBytes = pollsBytes + eventsBytes + automodBytes;
        const modulesBytes = featureRequestBytes + applicationBytes + docsBytes + communityBytes + aktenBytes
          + profilesBytes + moderationBytes;
        const forumTextBytes = threadBytes + postBytes + categoryBytes;
        const databaseBytes = forumTextBytes + reportBytes + reportMsgBytes + vehicleBytes
          + operationReportBytes + ticketBytes + modulesBytes;
        const totalBytes = fileBytes + databaseBytes;
        const overageBytes = Math.max(0, totalBytes - limitBytes);

        callback(null, {
          totalBytes,
          totalMB: bytesToMB(totalBytes),
          limitMB,
          limitBytes,
          fileBytes,
          databaseBytes,
          overageBytes,
          overageMB: bytesToMB(overageBytes),
          percentUsed: limitBytes ? Math.min(100, Math.round((totalBytes / limitBytes) * 100)) : 0,
          isOverLimit: totalBytes > limitBytes,
          isNearLimit: limitBytes > 0 && totalBytes >= limitBytes * (STORAGE_WARNING_PERCENT / 100),
          breakdown: {
            filesMB: bytesToMB(fileBytes),
            filesLabel: formatStorageBytes(fileBytes),
            databaseMB: bytesToMB(databaseBytes),
            forumMB: bytesToMB(forumTextBytes),
            forumLabel: formatStorageBytes(forumTextBytes),
            threadsMB: bytesToMB(threadBytes),
            postsMB: bytesToMB(postBytes),
            categoriesMB: bytesToMB(categoryBytes),
            reportsMB: bytesToMB(reportBytes + reportMsgBytes),
            reportsLabel: formatStorageBytes(reportBytes + reportMsgBytes),
            vehiclesMB: bytesToMB(vehicleBytes),
            vehiclesLabel: formatStorageBytes(vehicleBytes),
            vehiclesCount: vehicleCount,
            vehicleLogsMB: bytesToMB(row.vehicle_log_text || 0),
            vehicleLogsLabel: formatStorageBytes(row.vehicle_log_text || 0),
            einsatzberichteMB: bytesToMB(operationReportBytes),
            einsatzberichteLabel: formatStorageBytes(operationReportBytes),
            ticketsMB: bytesToMB(ticketBytes),
            ticketsLabel: formatStorageBytes(ticketBytes),
            featureRequestsMB: bytesToMB(featureRequestBytes),
            featureRequestsLabel: formatStorageBytes(featureRequestBytes),
            applicationsMB: bytesToMB(applicationBytes),
            applicationsLabel: formatStorageBytes(applicationBytes),
            docsMB: bytesToMB(docsBytes),
            docsLabel: formatStorageBytes(docsBytes),
            aktenMB: bytesToMB(aktenBytes),
            aktenLabel: formatStorageBytes(aktenBytes),
            aktenCount,
            pollsMB: bytesToMB(pollsBytes),
            pollsLabel: formatStorageBytes(pollsBytes),
            eventsMB: bytesToMB(eventsBytes),
            eventsLabel: formatStorageBytes(eventsBytes),
            automodMB: bytesToMB(automodBytes),
            automodLabel: formatStorageBytes(automodBytes),
            profilesMB: bytesToMB(profilesBytes),
            profilesLabel: formatStorageBytes(profilesBytes),
            moderationMB: bytesToMB(moderationBytes),
            moderationLabel: formatStorageBytes(moderationBytes),
            modulesMB: bytesToMB(modulesBytes),
            modulesLabel: formatStorageBytes(modulesBytes)
          }
        });
      });
    });
  });
}

function getProjectStorageUsageMB(projectId, callback) {
  getProjectStorageUsage(projectId, (err, usage) => {
    if (err) return callback(err);
    callback(null, usage.totalMB, usage);
  });
}

function checkProjectStorageCapacity(projectId, additionalBytes, callback) {
  getProjectStorageUsage(projectId, (err, usage) => {
    if (err) return callback(err);
    const extra = additionalBytes || 0;
    const projectedBytes = usage.totalBytes + extra;
    const allowed = projectedBytes <= usage.limitBytes;
    callback(null, {
      allowed,
      usage,
      projectedMB: bytesToMB(projectedBytes),
      message: allowed
        ? null
        : `Speicherlimit erreicht (${usage.totalMB} / ${usage.limitMB} MB). Neue Inhalte sind blockiert, bis Speicher frei wird oder der Betreiber das Limit (STORAGE_LIMIT_MB) erhöht.`
    });
  });
}

function estimateTextBytes(text) {
  return Buffer.byteLength(String(text || ''), 'utf8');
}

function getProjectReportVideoMaxSizeMB(project) {
  const value = Number(project && project.report_video_max_size_mb);
  return Number.isFinite(value) && value > 0 ? Math.min(value, 500) : 100;
}

function resolveReportUploadProject(req, callback) {
  if (req.customDomainProject) return callback(null, req.customDomainProject);
  const slug = req.params.projectSlug;
  if (!slug) return callback(null, null);
  getActiveProjectBySlug(slug, callback);
}

function deleteUploadedMulterFiles(files) {
  (files || []).forEach(file => {
    if (file && file.path && fs.existsSync(file.path)) {
      try {
        fs.unlinkSync(file.path);
      } catch (err) {
        console.error('Failed to delete uploaded file', file.path, err.message);
      }
    }
  });
}

function rejectInvalidReportAttachments(files, maxVideoSizeMB, req, res, redirectPath, next) {
  const maxVideoBytes = maxVideoSizeMB * 1024 * 1024;
  const maxImageBytes = REPORT_IMAGE_MAX_MB * 1024 * 1024;
  let videoTooLarge = false;
  let imageTooLarge = false;
  (files || []).forEach(file => {
    if (!file || !file.mimetype) return;
    if (file.mimetype.startsWith('video/') && file.size > maxVideoBytes) videoTooLarge = true;
    if (file.mimetype.startsWith('image/') && file.size > maxImageBytes) imageTooLarge = true;
  });
  if (!videoTooLarge && !imageTooLarge) return next();
  deleteUploadedMulterFiles(files);
  let text;
  if (videoTooLarge && imageTooLarge) {
    text = `Videos max. ${maxVideoSizeMB} MB, Bilder max. ${REPORT_IMAGE_MAX_MB} MB.`;
  } else if (videoTooLarge) {
    text = `Videos dürfen maximal ${maxVideoSizeMB} MB groß sein.`;
  } else {
    text = `Bilder dürfen maximal ${REPORT_IMAGE_MAX_MB} MB groß sein.`;
  }
  req.session.flash = { type: 'danger', text };
  res.redirect(redirectPath);
}

function reportUploadMiddleware(req, res, next) {
  resolveReportUploadProject(req, (err, project) => {
    if (err) return res.status(500).send('Database error');
    if (!project) return res.status(404).send('Projekt nicht gefunden');
    req.reportUploadProject = project;
    const maxVideoSizeMB = getProjectReportVideoMaxSizeMB(project);
    req.reportVideoMaxSizeMB = maxVideoSizeMB;
    const multerMaxBytes = Math.max(maxVideoSizeMB, REPORT_IMAGE_MAX_MB) * 1024 * 1024;
    const upload = createUpload({
      allowedTypes: ALLOWED_REPORT_TYPES,
      maxSize: multerMaxBytes,
      maxFiles: REPORT_MAX_ATTACHMENTS
    });
    upload.array('attachments', REPORT_MAX_ATTACHMENTS)(req, res, multerErr => {
      if (multerErr) {
        if (req.files && req.files.length) deleteUploadedMulterFiles(req.files);
        if (multerErr instanceof multer.MulterError && multerErr.code === 'LIMIT_FILE_SIZE') {
          req.session.flash = {
            type: 'danger',
            text: `Datei zu groß. Videos max. ${maxVideoSizeMB} MB, Bilder max. ${REPORT_IMAGE_MAX_MB} MB.`
          };
          const redirectPath = req.customDomainProject ? '/report' : `/forum/${project.slug}/report`;
          return res.redirect(redirectPath);
        }
        return next(multerErr);
      }
      const uploadedFiles = getMulterFilesFromRequest(req);
      if (uploadedFiles.length && !validateUploadedFilesMagic(uploadedFiles, ALLOWED_REPORT_TYPES)) {
        deleteUploadedMulterFiles(uploadedFiles);
        req.session.flash = { type: 'danger', text: 'Dateityp nicht erlaubt oder Datei beschädigt.' };
        const redirectPath = req.customDomainProject ? '/report' : `/forum/${project.slug}/report`;
        return res.redirect(redirectPath);
      }
      next();
    });
  });
}

function uploadFilesTotalBytes(files) {
  return (files || []).reduce((sum, file) => sum + (file.size || 0), 0);
}

function rejectIfStorageFull(projectId, additionalBytes, req, res, redirectTo, next) {
  checkProjectStorageCapacity(projectId, additionalBytes, (err, result) => {
    if (err) return res.status(500).send('Database error');
    if (!result.allowed) {
      req.session.flash = { type: 'danger', text: result.message };
      return res.redirect(redirectTo);
    }
    req.storageUsage = result.usage;
    next();
  });
}

function getPackageList() {
  return Object.keys(PACKAGE_DEFINITIONS).map(key => getPackageDefinition(key));
}

function runAddonPurgeStatements(statements, index, callback) {
  if (index >= statements.length) return callback(null);
  const [sql, param] = statements[index];
  db.run(sql, [param], err => {
    if (err) return callback(err);
    runAddonPurgeStatements(statements, index + 1, callback);
  });
}

// Optionale Module. Beim Selbsthosting sind alle enthalten und werden vom Admin ein- oder ausgeschaltet.
const ADDON_DEFINITIONS = {
  server_status: { label: 'Server-Monitoring', feature_field: 'server_status_feature_enabled' },
  feature_requests: { label: 'Feature Requests', feature_field: 'feature_requests_feature_enabled' },
  player_reports: { label: 'Spieler-Meldungen', feature_field: 'player_reports_feature_enabled' },
  docs: { label: 'Dokumentation', feature_field: 'docs_feature_enabled' },
  vehicles: { label: 'Fahrzeugverwaltung', feature_field: 'vehicle_feature_enabled' },
  akten: { label: 'Akten-/Strafen-System', feature_field: 'akten_feature_enabled' },
  einsatzberichte: { label: 'Einsatzberichte', feature_field: 'operation_reports_feature_enabled' },
  applications: { label: 'Bewerbungsportal', feature_field: 'applications_feature_enabled' }
};

function getAddonDefinition(key) {
  return ADDON_DEFINITIONS[key] || null;
}

// Beim Selbsthosting gibt es keine Bezahlpakete: alle Module stehen jeder Community zur Verfügung.
function projectHasPaidPackageForAddons(project, callback) {
  callback(null, true);
}

function purgeAddonData(projectId, addonKey, callback) {
  const addon = getAddonDefinition(addonKey);
  if (!addon) return callback(new Error('Unbekanntes Zusatzmodul.'));

  const statements = [];
  switch (addonKey) {
    case 'docs':
      statements.push(['DELETE FROM doc_pages WHERE project_id = ?', projectId]);
      break;
    case 'vehicles':
      statements.push(['DELETE FROM vehicle_registrations WHERE project_id = ?', projectId]);
      break;
    case 'akten':
      statements.push(['DELETE FROM akte_entries WHERE project_id = ?', projectId]);
      statements.push(['DELETE FROM akte_penalty_catalog WHERE project_id = ?', projectId]);
      statements.push(['DELETE FROM akte_strafbescheid_templates WHERE project_id = ?', projectId]);
      statements.push(['DELETE FROM citizen_akten WHERE project_id = ?', projectId]);
      break;
    case 'einsatzberichte':
      statements.push(['DELETE FROM operation_reports WHERE project_id = ?', projectId]);
      break;
    case 'feature_requests':
      statements.push(['DELETE FROM feature_request_comments WHERE request_id IN (SELECT id FROM feature_requests WHERE project_id = ?)', projectId]);
      statements.push(['DELETE FROM feature_request_votes WHERE request_id IN (SELECT id FROM feature_requests WHERE project_id = ?)', projectId]);
      statements.push(['DELETE FROM feature_requests WHERE project_id = ?', projectId]);
      break;
    case 'player_reports':
      statements.push(['DELETE FROM report_messages WHERE report_id IN (SELECT id FROM reports WHERE project_id = ?)', projectId]);
      statements.push(['DELETE FROM reports WHERE project_id = ?', projectId]);
      break;
    case 'applications':
      statements.push(['DELETE FROM applications WHERE project_id = ?', projectId]);
      break;
    case 'server_status':
      statements.push(['DELETE FROM server_status_checks WHERE project_id = ?', projectId]);
      statements.push(['DELETE FROM server_status_daily WHERE project_id = ?', projectId]);
      statements.push([
        `UPDATE projects SET server_status_last_check_at = NULL, server_status_last_ping_ms = NULL,
         server_status_last_status = 'nodata', server_status_last_players = 0, server_status_last_max_players = NULL
         WHERE id = ?`,
        projectId
      ]);
      break;
    default:
      return callback(new Error('Keine Löschregeln für dieses Modul.'));
  }

  runAddonPurgeStatements(statements, 0, callback);
}

function disableProjectAddon(project, addonKey, callback) {
  const addon = getAddonDefinition(addonKey);
  if (!addon || !addon.feature_field) return callback(new Error('Unbekanntes Zusatzmodul.'));

  const wasEnabled = Number(project[addon.feature_field]) === 1;
  const finishDisable = purged => {
    db.run(`UPDATE projects SET ${addon.feature_field} = 0 WHERE id = ?`, [project.id], updateErr => {
      if (updateErr) return callback(updateErr);
      callback(null, {
        enabled: false,
        addon_key: addonKey,
        purged,
        data_deleted: purged,
        message: purged
          ? `${addon.label} deaktiviert. Alle zugehörigen Daten wurden gelöscht.`
          : `${addon.label} war bereits deaktiviert.`
      });
    });
  };

  if (!wasEnabled) return finishDisable(false);

  purgeAddonData(project.id, addonKey, purgeErr => {
    if (purgeErr) return callback(purgeErr);
    finishDisable(true);
  });
}

function renderAdminPage(res, view, data, errorLabel) {
  const locals = { ...res.locals, ...data };
  res.render(view, locals, (renderErr, html) => {
    if (renderErr) {
      console.error(`${errorLabel || view} render failed:`, renderErr);
      return res.status(500).send('Seite konnte nicht geladen werden. Bitte lade die Seite neu oder kontaktiere den Support.');
    }
    res.send(html);
  });
}

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      frameAncestors: ["'none'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
      imgSrc: ["'self'", 'data:', 'https:'],
      mediaSrc: ["'self'"],
      connectSrc: ["'self'", 'https://discord.com'],
      objectSrc: ["'none'"]
    }
  },
  crossOriginEmbedderPolicy: false,
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  hsts: isProduction ? { maxAge: 31536000, includeSubDomains: true } : false,
  permittedCrossDomainPolicies: { permittedPolicies: 'none' },
  permissionsPolicy: {
    camera: [],
    microphone: [],
    geolocation: [],
    payment: ['self']
  }
}));
app.use(express.urlencoded({ extended: false, limit: '10mb' }));
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));

  const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: 'Zu viele Anfragen. Bitte versuche es später erneut.'
});
const contentLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 40,
  standardHeaders: true,
  legacyHeaders: false,
  message: 'Zu viele Inhalte in kurzer Zeit. Bitte warte einen Moment.'
});
const uploadLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: 'Zu viele Uploads. Bitte versuche es später erneut.'
});

app.use(session({
  store: new SQLiteStore({ db: 'sessions.db', dir: dataDir }),
  secret: getSessionSecret(),
  resave: false,
  saveUninitialized: false,
  name: 'rpforum.sid',
  cookie: {
    maxAge: 7 * 24 * 60 * 60 * 1000,
    httpOnly: true,
    secure: isProduction,
    sameSite: 'lax'
  }
}));

app.use((req, res, next) => {
  res.locals.csrfToken = ensureCsrfToken(req);
  next();
});

app.use(validateMutatingRequest);

// Erster Start: Solange es keine Community gibt, führt jede Seite zur Einrichtung.
app.use((req, res, next) => {
  if (req.path === '/setup') return next();
  db.get('SELECT id FROM projects LIMIT 1', [], (err, row) => {
    if (err) return next(err);
    if (!row) return res.redirect('/setup');
    next();
  });
});

function renderSetup(res, values, flash) {
  res.render('setup', { values: values || {}, flash: flash || null });
}

app.get('/setup', (req, res) => {
  db.get('SELECT id FROM projects LIMIT 1', [], (err, row) => {
    if (err) return res.status(500).send('Database error');
    if (row) return res.redirect('/');
    renderSetup(res);
  });
});

app.post('/setup', authLimiter, async (req, res) => {
  const values = {
    community_name: String(req.body.community_name || '').trim().slice(0, 80),
    community_description: String(req.body.community_description || '').trim().slice(0, 200),
    name: String(req.body.name || '').trim().slice(0, 60),
    email: String(req.body.email || '').trim().toLowerCase()
  };
  const password = String(req.body.password || '');
  const fail = text => renderSetup(res.status(400), values, { type: 'danger', text });
  if (!values.community_name || !values.name || !values.email) return fail('Bitte alle Pflichtfelder ausfüllen.');
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(values.email)) return fail('Bitte eine gültige E-Mail-Adresse angeben.');
  if (password.length < 10) return fail('Das Passwort muss mindestens 10 Zeichen lang sein.');
  if (password !== String(req.body.password_confirm || '')) return fail('Die Passwörter stimmen nicht überein.');

  let hash;
  try {
    hash = await hashUserPassword(password);
  } catch (hashErr) {
    return fail('Das Passwort konnte nicht gespeichert werden.');
  }

  db.get('SELECT id FROM projects LIMIT 1', [], (checkErr, existing) => {
    if (checkErr) return fail('Datenbankfehler.');
    if (existing) return res.redirect('/');
    const slug = (sanitizeProjectSlugInput(values.community_name) || 'community').slice(0, 40) || 'community';
    db.run(
      "INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, 'admin')",
      [sanitize(values.name), values.email, hash],
      function (userErr) {
        if (userErr) return fail('Das Admin-Konto konnte nicht angelegt werden.');
        const userId = this.lastID;
        db.run(
          "INSERT INTO projects (owner_id, slug, name, description, status) VALUES (?, ?, ?, ?, 'active')",
          [userId, slug, sanitize(values.community_name), sanitize(values.community_description)],
          function (projectErr) {
            if (projectErr) {
              return db.run('DELETE FROM users WHERE id = ?', [userId], () => fail('Die Community konnte nicht angelegt werden.'));
            }
            const projectId = this.lastID;
            provisionProjectSetup(db, projectId, 'selfhosted', { name: values.community_name, description: values.community_description }, provErr => {
              if (provErr) console.error('Einrichtung: Standardinhalte fehlgeschlagen', provErr);
              ensureProjectMember(projectId, userId, () => {
                const user = { id: userId, name: sanitize(values.name), email: values.email, role: 'admin', discord_id: null, discord_username: null };
                establishPlatformUserSession(req, user, sessErr => {
                  if (sessErr) return res.redirect('/login');
                  req.session.flash = { type: 'success', text: 'Deine Community ist eingerichtet. Willkommen!' };
                  res.redirect('/');
                });
              });
            });
          }
        );
      }
    );
  });
});

app.use((req, res, next) => {
  res.locals.flash = req.session.flash || null;
  res.locals.formatPlainText = formatPlainText;
  res.locals.formatStorageBytes = formatStorageBytes;
  res.locals.buildProjectBodyClass = buildProjectBodyClass;
  res.locals.buildProjectCssVars = buildProjectCssVars;
  res.locals.getProjectGoogleFontHref = getProjectGoogleFontHref;
  res.locals.sanitizeCustomCss = sanitizeCustomCss;
  res.locals.parseHomeBlocks = parseHomeBlocks;
  res.locals.getHeaderVariant = getHeaderVariant;
  res.locals.isHomeBlockEnabled = isHomeBlockEnabled;
  res.locals.packages = getPackageList();
  delete req.session.flash;

  if (!req.session.user) {
    res.locals.currentUser = null;
    res.locals.ownedProjects = [];
    return continueHostMiddleware();
  }

  db.get('SELECT id, name, email, role, status, discord_id, discord_username FROM users WHERE id = ?', [req.session.user.id], (err, user) => {
    if (err || !user) {
      return req.session.destroy(() => {
        res.redirect('/login');
      });
    }
    if (user.status === 'banned') {
      return req.session.destroy(() => {
        res.redirect('/login?banned=1');
      });
    }
    req.session.user = {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      discord_id: user.discord_id,
      discord_username: user.discord_username
    };
    res.locals.currentUser = req.session.user;
    continueHostMiddleware();
  });

  function continueHostMiddleware() {
  // Selbsthosting: jede Anfrage gehört zur einen Community dieser Installation.
  loadSiteProject((siteErr, project) => {
    if (siteErr) return next(siteErr);
    if (!project) {
      res.locals.ownedProjects = [];
      res.locals.adminProjects = [];
      return next();
    }
    req.customDomainProject = project;
    res.locals.customDomainProject = project;
    finishHostMiddleware();
  });

  function finishHostMiddleware() {
    const afterNav = navErr => {
      if (navErr) console.error('visitor nav error', navErr);
      const continueAfterMember = () => {
        const finishLocals = () => {
          if (req.session.user) {
            loadAdminProjectsForUser(req.session.user.id, (err2, rows) => {
              res.locals.ownedProjects = rows || [];
              res.locals.adminProjects = rows || [];
              attachCurrentProjectAdminLocals(req, res, req.customDomainProject, () => {
                if (req.customDomainProject) {
                  return maybeRedirectMissingIcBirthdate(req, res, req.customDomainProject, () => next());
                }
                next();
              });
            });
          } else {
            res.locals.ownedProjects = [];
            res.locals.adminProjects = [];
            res.locals.canAccessCurrentProjectAdmin = false;
            res.locals.currentProjectAdminUrl = null;
            next();
          }
        };
        finishLocals();
      };
      if (req.session.user && req.customDomainProject) {
        return ensureProjectMember(req.customDomainProject.id, req.session.user.id, memberErr => {
          if (memberErr) console.error('ensureProjectMember error', memberErr);
          continueAfterMember();
        });
      }
      continueAfterMember();
    };
    if (req.customDomainProject) {
      attachAccountLocals(req, res, req.customDomainProject);
      attachVisitorFeatureNav(req, res, req.customDomainProject, afterNav);
    } else {
      afterNav();
    }
  }
  }
});

app.get('/uploads/:filename', (req, res) => {
  const filename = path.basename(req.params.filename);
  sendProtectedUploadFile(req, res, filename);
});

function redirectLegacyProjectSlug(prefix, paramName) {
  return (req, res, next) => {
    const currentSlug = req.params[paramName];
    lookupCanonicalProjectSlug(currentSlug, (err, canonicalSlug) => {
      if (err) return next(err);
      if (!canonicalSlug || canonicalSlug === currentSlug) return next();
      const suffix = req.originalUrl.replace(new RegExp(`^${prefix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/${currentSlug.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`), '') || '';
      return res.redirect(301, `${prefix}/${encodeURIComponent(canonicalSlug)}${suffix}`);
    });
  };
}

app.use('/forum/:projectSlug', redirectLegacyProjectSlug('/forum', 'projectSlug'));
app.use('/admin/project/:slug', redirectLegacyProjectSlug('/admin/project', 'slug'));

app.use('/forum/:projectSlug', (req, res, next) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return next();
    req.visitorProject = project;
    attachAccountLocals(req, res, project);
    attachVisitorFeatureNav(req, res, project, navErr => {
      if (navErr) console.error('visitor nav error', navErr);
      if (!req.session.user) return next();
      ensureProjectMember(project.id, req.session.user.id, memberErr => {
        if (memberErr) console.error('ensureProjectMember error', memberErr);
        attachCurrentProjectAdminLocals(req, res, project, () => {
          maybeRedirectMissingIcBirthdate(req, res, project, () => next());
        });
      });
    });
  });
});

function createTables() {
  db.serialize(() => {
    db.run(`
      CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role TEXT DEFAULT 'member',
        discord_id TEXT,
        discord_username TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
      );
    `);

    db.run(`
      CREATE TABLE IF NOT EXISTS projects (
        id INTEGER PRIMARY KEY,
        owner_id INTEGER,
        slug TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        description TEXT,
        discord_link TEXT,
        custom_domain TEXT UNIQUE,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(owner_id) REFERENCES users(id)
      );
    `);

    db.run(`
      CREATE TABLE IF NOT EXISTS project_slug_aliases (
        alias_slug TEXT PRIMARY KEY,
        project_id INTEGER NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE
      );
    `);

    db.run(`
      CREATE TABLE IF NOT EXISTS categories (
        id INTEGER PRIMARY KEY,
        project_id INTEGER,
        position INTEGER DEFAULT 0,
        slug TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(project_id) REFERENCES projects(id),
        UNIQUE(project_id, slug)
      );
    `);

    db.run(`
      CREATE TABLE IF NOT EXISTS roles (
        id INTEGER PRIMARY KEY,
        project_id INTEGER,
        name TEXT NOT NULL,
        permissions TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(project_id) REFERENCES projects(id),
        UNIQUE(project_id, name)
      );
    `);

    db.run(`
      CREATE TABLE IF NOT EXISTS user_roles (
        id INTEGER PRIMARY KEY,
        project_id INTEGER,
        user_id INTEGER,
        role_id INTEGER,
        source TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(project_id) REFERENCES projects(id),
        FOREIGN KEY(user_id) REFERENCES users(id),
        FOREIGN KEY(role_id) REFERENCES roles(id),
        UNIQUE(project_id, user_id, role_id)
      );
    `);

    db.run(`
      CREATE TABLE IF NOT EXISTS threads (
        id INTEGER PRIMARY KEY,
        category_id INTEGER,
        title TEXT NOT NULL,
        content TEXT NOT NULL,
        user_id INTEGER,
        views INTEGER DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(category_id) REFERENCES categories(id),
        FOREIGN KEY(user_id) REFERENCES users(id)
      );
    `);

    db.run(`
      CREATE TABLE IF NOT EXISTS posts (
        id INTEGER PRIMARY KEY,
        thread_id INTEGER,
        user_id INTEGER,
        content TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(thread_id) REFERENCES threads(id),
        FOREIGN KEY(user_id) REFERENCES users(id)
      );
    `);

    db.run(`
      CREATE TABLE IF NOT EXISTS bans (
        id INTEGER PRIMARY KEY,
        project_id INTEGER,
        user_id INTEGER,
        reason TEXT,
        banned_by INTEGER,
        banned_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(project_id) REFERENCES projects(id),
        FOREIGN KEY(user_id) REFERENCES users(id),
        FOREIGN KEY(banned_by) REFERENCES users(id)
      );
    `);

    db.run(`
      CREATE TABLE IF NOT EXISTS reports (
        id INTEGER PRIMARY KEY,
        project_id INTEGER,
        reporter_id INTEGER,
        player_name TEXT NOT NULL,
        reason TEXT NOT NULL,
        attachments TEXT,
        status TEXT DEFAULT 'open',
        reviewed_by INTEGER,
        reviewed_at DATETIME,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(project_id) REFERENCES projects(id),
        FOREIGN KEY(reporter_id) REFERENCES users(id),
        FOREIGN KEY(reviewed_by) REFERENCES users(id)
      );
    `);

    db.run(`
      CREATE TABLE IF NOT EXISTS report_messages (
        id INTEGER PRIMARY KEY,
        report_id INTEGER,
        user_id INTEGER,
        content TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(report_id) REFERENCES reports(id),
        FOREIGN KEY(user_id) REFERENCES users(id)
      );
    `);
  });
}

function loadSiteProject(callback) {
  const slug = String(process.env.FORUM_PROJECT_SLUG || '').trim();
  if (slug) return getProjectBySlug(slug, callback);
  db.get('SELECT * FROM projects ORDER BY id ASC LIMIT 1', [], callback);
}

function getProjectBySlug(slug, callback) {
  const normalized = sanitizeProjectSlugInput(slug);
  db.get('SELECT * FROM projects WHERE slug = ?', [normalized], (err, project) => {
    if (err) return callback(err);
    if (project) return callback(null, project);
    db.get(
      'SELECT p.* FROM projects p JOIN project_slug_aliases a ON a.project_id = p.id WHERE a.alias_slug = ?',
      [normalized],
      callback
    );
  });
}

function getActiveProjectBySlug(slug, callback) {
  db.get('SELECT * FROM projects WHERE slug = ? AND status = ?', [slug, 'active'], callback);
}

function userCanPreviewPendingProject(user, project) {
  if (!user || !project) return false;
  if (isSystemAdmin(user)) return true;
  return project.owner_id === user.id;
}

function getAccessibleProjectBySlug(slug, req, callback) {
  const user = req && req.session ? req.session.user : null;
  getProjectBySlug(slug, (err, project) => {
    if (err || !project) return callback(err, null);
    const status = project.status || 'active';
    if (status === 'active') return callback(null, project);
    if (status === 'pending' && userCanPreviewPendingProject(user, project)) {
      return callback(null, project);
    }
    return callback(null, null);
  });
}

function getCategoryBySlug(projectId, slug, callback) {
  db.get('SELECT * FROM categories WHERE project_id = ? AND slug = ?', [projectId, slug], callback);
}

function establishPlatformUserSession(req, user, callback) {
  req.session.regenerate(regErr => {
    if (regErr) return callback(regErr);
    ensureCsrfToken(req);
    req.session.user = {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      discord_id: user.discord_id,
      discord_username: user.discord_username
    };
    callback(null);
  });
}

function userIsOwner(userId, projectId, callback) {
  db.get('SELECT 1 FROM projects WHERE id = ? AND owner_id = ?', [projectId, userId], (err, row) => callback(err, !!row));
}

function loadAdminProjectsForUser(userId, callback) {
  db.all(`SELECT DISTINCT p.id, p.name, p.slug, p.owner_id,
    p.vehicle_feature_enabled, p.player_reports_feature_enabled,
    p.operation_reports_feature_enabled, p.feature_requests_feature_enabled,
    p.docs_feature_enabled, p.applications_feature_enabled,
    p.akten_feature_enabled,
    CASE WHEN p.owner_id = ? THEN 1 ELSE 0 END AS is_owner
    FROM projects p
    LEFT JOIN user_roles ur ON ur.project_id = p.id AND ur.user_id = ?
    WHERE p.owner_id = ? OR ur.user_id IS NOT NULL
    ORDER BY is_owner DESC, p.name COLLATE NOCASE`, [userId, userId, userId], (err, rows) => {
    if (err) return callback(err);
    const projects = rows || [];
    if (!projects.length) return callback(null, []);
    const accessible = [];
    let pending = projects.length;
    projects.forEach(project => {
      if (project.is_owner) {
        accessible.push({
          ...project,
          is_owner: 1,
          admin_url: getProjectAdminLandingPath(project.slug, { isOwner: true }, project)
        });
        if (--pending === 0) callback(null, accessible);
        return;
      }
      getUserProjectPermissions(userId, project.id, (permErr, permissions) => {
        if (!permErr && userHasAnyProjectAdminPermission(permissions)) {
          accessible.push({
            ...project,
            is_owner: 0,
            admin_url: getProjectAdminLandingPath(project.slug, permissions, project)
          });
        }
        if (--pending === 0) callback(null, accessible);
      });
    });
  });
}

function attachCurrentProjectAdminLocals(req, res, project, callback) {
  if (!callback && typeof project === 'function') {
    callback = project;
    project = req.customDomainProject || req.visitorProject;
  }
  if (!req.session.user || !project) {
    res.locals.canAccessCurrentProjectAdmin = false;
    res.locals.currentProjectAdminUrl = null;
    res.locals.currentProjectAdminPermissions = null;
    return callback ? callback() : undefined;
  }
  getUserProjectPermissions(req.session.user.id, project.id, (err, permissions) => {
    const allowed = !err && userHasAnyProjectAdminPermission(permissions);
    res.locals.canAccessCurrentProjectAdmin = allowed;
    res.locals.currentProjectAdminUrl = allowed
      ? getProjectAdminLandingPath(project.slug, permissions, project)
      : null;
    res.locals.currentProjectAdminPermissions = allowed ? permissions : null;
    if (callback) callback();
  });
}

function checkProjectBan(projectId, userId, callback) {
  if (!userId) return callback(null, false);
  db.get(
    `SELECT * FROM bans
     WHERE project_id = ? AND user_id = ?
       AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)
     ORDER BY id DESC LIMIT 1`,
    [projectId, userId],
    (err, row) => callback(err, !!row, row)
  );
}

function formatBanFlash(ban) {
  if (!ban) return 'Du wurdest in diesem Projekt gesperrt.';
  const reason = ban.reason ? ` Grund: ${ban.reason}` : '';
  if (ban.expires_at) {
    return `Du bist in diesem Forum gesperrt bis ${ban.expires_at}.${reason}`;
  }
  return `Du bist in diesem Forum dauerhaft gesperrt.${reason}`;
}

const BAN_DURATION_LABELS = {
  '1h': '1 Stunde',
  '1d': '1 Tag',
  '7d': '7 Tage',
  permanent: 'Dauerhaft'
};
const MOD_ACTION_LABELS = {
  warning: 'Verwarnung',
  ban: 'Sperre',
  unban: 'Entsperrung'
};

function normalizeBanDuration(value) {
  if (value === '1h' || value === '1d' || value === '7d') return value;
  return 'permanent';
}

function banExpirySql(duration) {
  if (duration === '1h') return "datetime('now', '+1 hour')";
  if (duration === '1d') return "datetime('now', '+1 day')";
  if (duration === '7d') return "datetime('now', '+7 days')";
  return 'NULL';
}

function insertModerationLog(projectId, userId, actorId, action, duration, reason, expiresAt, callback) {
  db.run(
    `INSERT INTO moderation_log (project_id, user_id, actor_id, action, duration, reason, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [projectId, userId, actorId || null, action, duration || null, reason || '', expiresAt || null],
    callback || (() => {})
  );
}

function ensureModerationSchema() {
  db.all("PRAGMA table_info('bans')", (err, columns) => {
    if (err || !Array.isArray(columns)) return;
    const names = new Set(columns.map(col => col.name));
    if (!names.has('expires_at')) db.run('ALTER TABLE bans ADD COLUMN expires_at DATETIME', ignoreDuplicateColumn);
    if (!names.has('duration')) db.run("ALTER TABLE bans ADD COLUMN duration TEXT DEFAULT 'permanent'", ignoreDuplicateColumn);
  });
  db.run(`CREATE TABLE IF NOT EXISTS moderation_log (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    actor_id INTEGER,
    action TEXT NOT NULL,
    duration TEXT,
    reason TEXT DEFAULT '',
    expires_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(project_id) REFERENCES projects(id),
    FOREIGN KEY(user_id) REFERENCES users(id),
    FOREIGN KEY(actor_id) REFERENCES users(id)
  )`);
}

function runMigrations() {
  db.all("PRAGMA table_info(categories);", (err, rows) => {
    if (err || !rows) return;
    const columnNames = rows.map(col => col.name);
    if (!columnNames.includes('project_id')) {
      db.run('ALTER TABLE categories ADD COLUMN project_id INTEGER;', alterErr => {
        if (alterErr) return console.error('Failed to add project_id to categories', alterErr);
        db.run("UPDATE categories SET project_id = (SELECT id FROM projects WHERE slug = 'rp-forum') WHERE project_id IS NULL;", updateErr => {
          if (updateErr) console.error('Failed to migrate categories project_id', updateErr);
        });
      });
    }
    if (!columnNames.includes('position')) {
      db.run('ALTER TABLE categories ADD COLUMN position INTEGER DEFAULT 0;', alterErr => {
        if (alterErr) return console.error('Failed to add position to categories', alterErr);
        db.all('SELECT id, project_id FROM categories ORDER BY project_id, created_at', (err2, rows2) => {
          if (err2 || !rows2) return;
          let currentProjectId = null;
          let nextPosition = 1;
          const update = db.prepare('UPDATE categories SET position = ? WHERE id = ?');
          rows2.forEach(row => {
            if (row.project_id !== currentProjectId) {
              currentProjectId = row.project_id;
              nextPosition = 1;
            }
            update.run(nextPosition, row.id);
            nextPosition += 1;
          });
          update.finalize();
        });
      });
    }
    if (!columnNames.includes('created_at')) {
      db.run('ALTER TABLE categories ADD COLUMN created_at DATETIME;', alterErr => {
        if (alterErr) return console.error('Failed to add created_at to categories', alterErr);
        db.run("UPDATE categories SET created_at = CURRENT_TIMESTAMP WHERE created_at IS NULL;", updateErr => {
          if (updateErr) console.error('Failed to populate categories created_at', updateErr);
        });
      });
    }
    if (!columnNames.includes('parent_id')) {
      db.run('ALTER TABLE categories ADD COLUMN parent_id INTEGER;', alterErr => {
        if (alterErr) console.error('Failed to add parent_id to categories', alterErr);
      });
    }
  });

  db.get("SELECT sql FROM sqlite_master WHERE type='table' AND name='categories';", (err, row) => {
    if (err || !row || !row.sql) return;
    const createSql = row.sql.toLowerCase();
    if (createSql.includes('unique(project_id, slug)')) return;

    console.log('Migrating legacy categories table to UNIQUE(project_id, slug)...');
    db.serialize(() => {
      db.run('ALTER TABLE categories RENAME TO categories_old;', renameErr => {
        if (renameErr) return console.error('Failed to rename legacy categories table', renameErr);

        db.run(`
          CREATE TABLE categories (
            id INTEGER PRIMARY KEY,
            project_id INTEGER,
            position INTEGER DEFAULT 0,
            slug TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(project_id) REFERENCES projects(id),
            UNIQUE(project_id, slug)
          );
        `, createErr => {
          if (createErr) return console.error('Failed to create new categories table', createErr);

          db.run(`
            INSERT INTO categories (id, project_id, position, slug, title, description, created_at)
            SELECT id, project_id, position, slug, title, description, created_at FROM categories_old;
          `, insertErr => {
            if (insertErr) return console.error('Failed to migrate categories rows', insertErr);

            db.run('DROP TABLE categories_old;', dropErr => {
              if (dropErr) return console.error('Failed to remove legacy categories table', dropErr);
              console.log('Successfully migrated legacy categories table');
            });
          });
        });
      });
    });
  });

  db.all("PRAGMA table_info(projects);", (err, rows) => {
    if (err || !rows) return;
    const columnNames = rows.map(col => col.name);
    if (!columnNames.includes('custom_domain')) {
      db.run('ALTER TABLE projects ADD COLUMN custom_domain TEXT;', alterErr => {
        if (alterErr) return console.error('Failed to add custom_domain to projects', alterErr);
      });
    }
  });

  db.all("PRAGMA table_info(users);", (err, rows) => {
    if (err || !rows) return;
    const columnNames = rows.map(col => col.name);
    if (!columnNames.includes('discord_id')) {
      db.run('ALTER TABLE users ADD COLUMN discord_id TEXT;', alterErr => {
        if (alterErr) return console.error('Failed to add discord_id to users', alterErr);
      });
    }
    if (!columnNames.includes('discord_username')) {
      db.run('ALTER TABLE users ADD COLUMN discord_username TEXT;', alterErr => {
        if (alterErr) return console.error('Failed to add discord_username to users', alterErr);
      });
    }
    if (!columnNames.includes('status')) {
      db.run("ALTER TABLE users ADD COLUMN status TEXT DEFAULT 'active';", alterErr => {
        if (alterErr) return console.error('Failed to add status to users', alterErr);
      });
    }
  });

  db.all("PRAGMA table_info(reports);", (err, rows) => {
    if (!err && rows) {
      const columnNames = rows.map(col => col.name);
      if (!columnNames.includes('project_id')) {
        db.run('ALTER TABLE reports ADD COLUMN project_id INTEGER;', alterErr => {
          if (alterErr) return console.error('Failed to add project_id to reports', alterErr);
        });
      }
      if (!columnNames.includes('status')) {
        db.run("ALTER TABLE reports ADD COLUMN status TEXT DEFAULT 'open';", alterErr => {
          if (alterErr) return console.error('Failed to add status to reports', alterErr);
        });
      }
      if (!columnNames.includes('reviewed_by')) {
        db.run('ALTER TABLE reports ADD COLUMN reviewed_by INTEGER;', alterErr => {
          if (alterErr) return console.error('Failed to add reviewed_by to reports', alterErr);
        });
      }
      if (!columnNames.includes('reviewed_at')) {
        db.run('ALTER TABLE reports ADD COLUMN reviewed_at DATETIME;', alterErr => {
          if (alterErr) return console.error('Failed to add reviewed_at to reports', alterErr);
        });
      }
    }
  });

  db.run(`
    CREATE TABLE IF NOT EXISTS report_messages (
      id INTEGER PRIMARY KEY,
      report_id INTEGER,
      user_id INTEGER,
      content TEXT NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(report_id) REFERENCES reports(id),
      FOREIGN KEY(user_id) REFERENCES users(id)
    );
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS roles (
      id INTEGER PRIMARY KEY,
      project_id INTEGER,
      name TEXT NOT NULL,
      permissions TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(project_id) REFERENCES projects(id),
      UNIQUE(project_id, name)
    );
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS user_roles (
      id INTEGER PRIMARY KEY,
      project_id INTEGER,
      user_id INTEGER,
      role_id INTEGER,
      source TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(project_id) REFERENCES projects(id),
      FOREIGN KEY(user_id) REFERENCES users(id),
      FOREIGN KEY(role_id) REFERENCES roles(id),
      UNIQUE(project_id, user_id, role_id)
    );
  `);

  db.all("PRAGMA table_info(threads);", (err, rows) => {
    if (err || !rows) return;
    const columnNames = rows.map(col => col.name);
    if (!columnNames.includes('views')) {
      db.run('ALTER TABLE threads ADD COLUMN views INTEGER DEFAULT 0;', alterErr => {
        if (alterErr) return console.error('Failed to add views to threads', alterErr);
      });
    }
  });
}

db.serialize(() => {
  createTables();
  runFeatureSchemas();
});
runMigrations();
function getLoginRedirectUrl(req) {
  if (req.customDomainProject) return '/login';
  const forumMatch = req.originalUrl && req.originalUrl.match(/^\/forum\/([^/?#]+)/);
  if (forumMatch) return `/forum/${forumMatch[1]}/login`;
  return '/login';
}

function requireAuth(req, res, next) {
  if (req.session.user) return next();
  req.session.returnTo = safeRedirectPath(req.originalUrl, req.session.returnTo || '/forum');
  req.session.flash = { type: 'warning', text: 'Bitte melde dich an, um diese Aktion auszuführen.' };
  res.redirect(getLoginRedirectUrl(req));
}

function renderProjectAuthPage(req, res, project, mode) {
  const isCustomDomain = !!req.customDomainProject;
  const defaultReturn = isCustomDomain ? '/' : `/forum/${project.slug}`;
  let returnTo = safeRedirectPath(req.query.returnTo || req.session.returnTo, defaultReturn);
  if (mode === 'login' && req.query.admin === '1') {
    returnTo = `/admin/project/${project.slug}`;
  }
  const actionUrl = mode === 'login'
    ? (isCustomDomain ? '/login' : `/forum/${project.slug}/login`)
    : (isCustomDomain ? '/register' : `/forum/${project.slug}/register`);
  res.render('auth', {
    mode,
    project,
    isCustomDomain,
    actionUrl,
    returnTo,
    authRequireEmail: projectRequiresEmail(project),
    icBirthdateEnabled: birthdateRequired(project),
    birthdateMode: getBirthdateMode(project),
    birthdateFieldLabel: getBirthdateFieldLabel(project),
    birthdateHelpText: getBirthdateHelpText(project),
    adminLogin: mode === 'login' && req.query.admin === '1'
  });
}

function registerProjectForumMember(req, res, project, registerPath) {
  const requireEmail = projectRequiresEmail(project);
  const requireBirthdate = birthdateRequired(project);
  const name = String(req.body.name || '').trim();
  const email = String(req.body.email || '').trim();
  const password = String(req.body.password || '');
  const birthdateRaw = String(req.body.ic_birthdate || '').trim();
  const isCustomDomain = !!req.customDomainProject;
  const defaultReturn = isCustomDomain ? '/' : `/forum/${project.slug}`;
  const returnTo = safeRedirectPath(req.body.returnTo, defaultReturn);
  const failRedirect = registerPath;

  if (!name || !password) {
    req.session.flash = {
      type: 'danger',
      text: requireEmail ? 'Name, E-Mail und Passwort sind erforderlich.' : 'Benutzername und Passwort sind erforderlich.'
    };
    return res.redirect(failRedirect);
  }
  if (requireEmail && !email) {
    req.session.flash = { type: 'danger', text: 'Name, E-Mail und Passwort sind erforderlich.' };
    return res.redirect(failRedirect);
  }
  if (password.length < 8) {
    req.session.flash = { type: 'danger', text: 'Das Passwort muss mindestens 8 Zeichen lang sein.' };
    return res.redirect(failRedirect);
  }

  let safeBirthdate = '';
  if (requireBirthdate) {
    safeBirthdate = normalizeIcBirthdate(birthdateRaw);
    if (!safeBirthdate) {
      req.session.flash = { type: 'danger', text: `Bitte gib ein gültiges ${getBirthdateFieldLabel(project)} an (TT.MM.JJJJ).` };
      return res.redirect(failRedirect);
    }
  } else if (birthdateRaw) {
    safeBirthdate = normalizeIcBirthdate(birthdateRaw) || '';
  }

  const safeName = sanitize(name);
  if (!safeName || safeName.length < 2) {
    req.session.flash = { type: 'danger', text: 'Bitte gib einen gültigen Namen ein.' };
    return res.redirect(failRedirect);
  }

  let safeEmail;
  if (requireEmail) {
    if (!isValidUserEmail(email)) {
      req.session.flash = { type: 'danger', text: 'Bitte gib eine gültige E-Mail-Adresse ein.' };
      return res.redirect(failRedirect);
    }
    safeEmail = email.toLowerCase();
  } else {
    if (safeName.includes('@')) {
      req.session.flash = { type: 'danger', text: 'Der Benutzername darf kein @ enthalten.' };
      return res.redirect(failRedirect);
    }
    safeEmail = buildNoEmailPlaceholder(project, safeName);
  }

  const uniquenessSql = requireEmail
    ? 'SELECT id FROM users WHERE email = ? LIMIT 1'
    : 'SELECT id FROM users WHERE LOWER(name) = LOWER(?) OR email = ? LIMIT 1';
  const uniquenessParams = requireEmail ? [safeEmail] : [safeName, safeEmail];

  db.get(uniquenessSql, uniquenessParams, async (lookupErr, existing) => {
    if (lookupErr) {
      console.error('registerProjectForumMember lookup failed', lookupErr);
      req.session.flash = { type: 'danger', text: 'Registrierung fehlgeschlagen.' };
      return res.redirect(failRedirect);
    }
    if (existing) {
      req.session.flash = {
        type: 'danger',
        text: 'Registrierung fehlgeschlagen oder Account existiert bereits.'
      };
      return res.redirect(failRedirect);
    }

    try {
      const hash = await hashUserPassword(password);
      db.run(
        'INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)',
        [safeName, safeEmail, hash, 'member'],
        function (insertErr) {
          if (insertErr) {
            req.session.flash = { type: 'danger', text: 'Registrierung fehlgeschlagen. Bitte prüfe deine Angaben.' };
            return res.redirect(failRedirect);
          }
          const newUserId = this.lastID;
          const newUser = {
            id: newUserId,
            name: safeName,
            email: safeEmail,
            role: 'member',
            discord_id: null,
            discord_username: null
          };
          establishPlatformUserSession(req, newUser, sessErr => {
            if (sessErr) {
              req.session.flash = { type: 'danger', text: 'Registrierung fehlgeschlagen. Bitte erneut versuchen.' };
              return res.redirect(failRedirect);
            }
            ensureProjectMember(project.id, newUserId, memberErr => {
              if (memberErr) console.error('ensureProjectMember error', memberErr);
              const finishRegister = () => {
                req.session.flash = { type: 'success', text: 'Account erfolgreich erstellt. Du bist jetzt angemeldet.' };
                res.redirect(returnTo);
              };
              if (!safeBirthdate) return finishRegister();
              saveMemberIcBirthdate(project.id, newUserId, safeBirthdate, birthErr => {
                if (birthErr) console.error('saveMemberIcBirthdate error', birthErr);
                finishRegister();
              });
            });
          });
        }
      );
    } catch (hashErr) {
      console.error('Hash error', hashErr);
      req.session.flash = { type: 'danger', text: 'Registrierung fehlgeschlagen.' };
      res.redirect(failRedirect);
    }
  });
}

function isProjectForumAdmin(project, user, callback) {
  if (!user) return callback(null, false);
  if (project.owner_id === user.id) return callback(null, true);
  if (isSystemAdmin(user)) return callback(null, true);
  userHasProjectPermission(user.id, project.id, 'manage_categories', (err, allowed) => {
    if (err) return callback(err);
    callback(null, !!allowed);
  });
}

function canUserCreateThreads(project, user, callback) {
  if (!user) return callback(null, false);
  if (project.thread_creation_mode !== 'admin') return callback(null, true);
  isProjectForumAdmin(project, user, callback);
}

function canUserCreateThreadInCategory(project, category, user, callback) {
  if (!user) return callback(null, false);
  if (category && category.write_mode === 'admin_only') {
    return isProjectForumAdmin(project, user, callback);
  }
  canUserCreateThreads(project, user, callback);
}

function canUserReplyInThread(project, category, thread, user, callback) {
  if (!user) return callback(null, false);
  if ((thread && thread.write_mode === 'admin_only') || (category && category.write_mode === 'admin_only')) {
    return isProjectForumAdmin(project, user, callback);
  }
  callback(null, true);
}

function parseThreadWriteMode(body, isAdmin) {
  if (!isAdmin) return 'all';
  return body.write_mode === 'admin_only' || body.admin_only === '1' || body.admin_only === 'on' ? 'admin_only' : 'all';
}

function parseThreadPinned(body, isAdmin) {
  if (!isAdmin) return 0;
  return body.is_pinned === '1' || body.is_pinned === 'on' ? 1 : 0;
}

function parseCategoryWriteMode(body) {
  return body.write_mode === 'admin_only' ? 'admin_only' : 'all';
}

function getRequestProjectSlug(req) {
  return req.params.slug || req.params.projectSlug || '';
}

function userCanDeleteForumMessages(userId, projectId, callback) {
  if (!userId) return callback(null, false);
  userHasProjectPermission(userId, projectId, 'manage_messages', (err, canManageMessages) => {
    if (err) return callback(err);
    if (canManageMessages) return callback(null, true);
    userHasProjectPermission(userId, projectId, 'manage_categories', (err2, canManageCategories) => {
      if (err2) return callback(err2);
      callback(null, !!canManageCategories);
    });
  });
}

function requireProjectOwner(req, res, next) {
  const slug = getRequestProjectSlug(req);
  getProjectBySlug(slug, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    if (!req.session.user) {
      req.session.returnTo = req.originalUrl;
      req.session.flash = { type: 'danger', text: 'Zugriff nur für Projektinhaber.' };
      return res.redirect('/login');
    }
    if (isSystemAdmin(req.session.user)) {
      req.project = project;
      return attachProjectAdminLocals(req, project, permErr => {
        if (permErr) return res.status(500).send('Fehler beim Berechtigungscheck');
        next();
      });
    }
    userIsOwner(req.session.user.id, project.id, (innerErr, isOwner) => {
      if (innerErr || !isOwner) {
        return res.status(403).send('Kein Zugriff auf dieses Projekt.');
      }
      req.project = project;
      attachProjectAdminLocals(req, project, permErr => {
        if (permErr) return res.status(500).send('Fehler beim Berechtigungscheck');
        next();
      });
    });
  });
}

function requireProjectPermission(permission) {
  return requireProjectPermissionAny([permission]);
}

function requireProjectPermissionAny(permissions) {
  const list = Array.isArray(permissions) ? permissions : [permissions];
  return (req, res, next) => {
    const slug = getRequestProjectSlug(req);
    getProjectBySlug(slug, (err, project) => {
      if (err || !project) return res.status(404).send('Projekt nicht gefunden');
      if (!req.session.user) {
        req.session.returnTo = req.originalUrl;
        req.session.flash = { type: 'danger', text: 'Zugriff nur für angemeldete Benutzer.' };
        return res.redirect('/login');
      }
      if (isSystemAdmin(req.session.user)) {
        req.project = project;
        return attachProjectAdminLocals(req, project, () => next());
      }
      const checkNext = index => {
        if (index >= list.length) return res.status(403).send('Keine Berechtigung für diese Aktion.');
        userHasProjectPermission(req.session.user.id, project.id, list[index], (permErr, allowed) => {
          if (permErr) {
            console.error('Permission check failed', permErr);
            return res.status(500).send('Fehler beim Berechtigungscheck');
          }
          if (allowed) {
            req.project = project;
            return attachProjectAdminLocals(req, project, () => next());
          }
          checkNext(index + 1);
        });
      };
      checkNext(0);
    });
  };
}

app.get('/', (req, res) => {
  if (req.customDomainProject) {
    return renderProjectOverview(req, res, req.customDomainProject);
  }
  return res.redirect('/setup');
});

app.get('/forum', (req, res) => res.redirect('/'));

app.get('/category/:categorySlug', (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  const project = req.customDomainProject;
  getCategoryBySlug(project.id, req.params.categorySlug, (err, category) => {
    if (err || !category) return res.status(404).send('Kategorie nicht gefunden');
    db.all(`SELECT t.*, u.name AS author,
      (SELECT COUNT(*) FROM posts p WHERE p.thread_id = t.id) AS replies
      FROM threads t
      LEFT JOIN users u ON u.id = t.user_id
      WHERE t.category_id = ? ORDER BY t.is_pinned DESC, t.updated_at DESC`, category.id, (err2, threads) => {
      if (err2) return res.status(500).send('Database error');
      canUserCreateThreadInCategory(project, category, req.session.user, (permErr, canCreateThreads) => {
        if (permErr) return res.status(500).send('Database error');
        isProjectForumAdmin(project, req.session.user, (adminErr, isForumAdmin) => {
          if (adminErr) return res.status(500).send('Database error');
          res.render('category', { project, category, threads, canCreateThreads, isForumAdmin });
        });
      });
    });
  });
});

app.post('/category/:categorySlug/new-thread', requireAuth, contentLimiter, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  const project = req.customDomainProject;
  const { title, content } = req.body;
  checkProjectBan(project.id, req.session.user.id, (banErr, isBanned, banRow) => {
    if (banErr) return res.status(500).send('Database error');
    if (isBanned) {
      req.session.flash = { type: 'danger', text: formatBanFlash(banRow) };
      return res.redirect(`/${req.params.categorySlug}`);
    }
      getCategoryBySlug(project.id, req.params.categorySlug, (err2, category) => {
      if (err2 || !category) return res.status(404).send('Kategorie nicht gefunden');
      canUserCreateThreadInCategory(project, category, req.session.user, (permErr, allowed) => {
        if (permErr) return res.status(500).send('Database error');
        if (!allowed) {
          req.session.flash = { type: 'danger', text: category.write_mode === 'admin_only' ? 'In diesem Bereich dürfen nur Admins Threads erstellen.' : 'Du darfst in diesem Forum keine neuen Threads erstellen.' };
          return res.redirect(`/category/${category.slug}`);
        }
      if (!title || !content) {
        req.session.flash = { type: 'danger', text: 'Titel und Inhalt müssen ausgefüllt sein.' };
        return res.redirect(`/${category.slug}`);
      }
      const safeTitle = sanitize(title);
      const safeContent = sanitize(content);
      const additionalBytes = estimateTextBytes(safeTitle) + estimateTextBytes(safeContent);
      isProjectForumAdmin(project, req.session.user, (adminErr, isForumAdmin) => {
        if (adminErr) return res.status(500).send('Database error');
        const writeMode = parseThreadWriteMode(req.body, isForumAdmin);
        const isPinned = parseThreadPinned(req.body, isForumAdmin);
        rejectIfStorageFull(project.id, additionalBytes, req, res, `/${category.slug}`, () => {
          runAutoModCheck(db, project, {
            text: `${safeTitle}\n${safeContent}`,
            context: 'thread',
            userId: req.session.user.id,
            sanitizeFn: sanitize
          }, (modErr, modResult) => {
            if (modErr) return res.status(500).send('Database error');
            if (modResult && modResult.blocked) {
              req.session.flash = { type: 'danger', text: modResult.message || 'Thread durch Auto-Mod blockiert.' };
              return res.redirect(`/category/${category.slug}`);
            }
            db.run('INSERT INTO threads (category_id, title, content, user_id, write_mode, is_pinned) VALUES (?, ?, ?, ?, ?, ?)', [category.id, safeTitle, safeContent, req.session.user.id, writeMode, isPinned], function (err3) {
              if (err3) return res.status(500).send('Database error');
              res.redirect(`/thread/${this.lastID}`);
            });
          });
        });
      });
      });
    });
  });
});

app.get('/admin', (req, res) => {
  if (!req.session.user) {
    return res.redirect('/login?admin=1&returnTo=%2Fadmin');
  }
  const project = req.customDomainProject;
  if (!project) return res.redirect('/setup');
  if (project.owner_id === req.session.user.id || isSystemAdmin(req.session.user)) {
    return res.redirect(`/admin/project/${project.slug}`);
  }
  getUserProjectPermissions(req.session.user.id, project.id, (permErr, permissions) => {
    if (permErr) return res.status(500).send('Database error');
    return res.redirect(getProjectAdminLandingPath(project.slug, permissions, project));
  });
});

app.get('/admin/project/:slug', requireProjectAdminAccess, (req, res) => {
  const pa = req.projectAdmin || {};
  if (pa.isOwner || pa.isSystemAdmin) {
    return renderOwnerProjectAdminPage(req, res);
  }
  res.render('admin-project-dashboard', {
    project: req.project,
    projectAdmin: pa,
    activeTab: 'dashboard'
  });
});

// Gemeinsame Daten für Projektinfo und Einstellungen.
function loadProjectAdminOverview(req, callback) {
  db.get('SELECT COUNT(*) AS category_count FROM categories WHERE project_id = ?', req.project.id, (err, categoryCountRow) => {
    if (err) return callback(err);
    const protocol = req.headers['x-forwarded-proto'] || req.protocol || 'http';
    const host = req.headers.host || 'localhost';
    const visitorUrl = `${protocol}://${host}/`;
    getProjectStorageUsageMB(req.project.id, (usageErr, storageUsageMB, storageUsage) => {
      db.get('SELECT name, email FROM users WHERE id = ?', [req.project.owner_id], (ownerErr, ownerUser) => {
        if (ownerErr) return callback(ownerErr);
        callback(null, {
          project: req.project,
          categoryCount: categoryCountRow ? categoryCountRow.category_count : 0,
          packageInfo: getPackageDefinition(),
          storageUsageMB: usageErr ? 0 : storageUsageMB,
          storageUsage: usageErr ? null : (storageUsage || null),
          visitorUrl,
          defaultUrl: visitorUrl,
          customUrl: null,
          showFallbackUrl: false,
          ownerName: ownerUser ? (ownerUser.name || ownerUser.email) : 'Unbekannt',
          ownerEmail: ownerUser ? ownerUser.email : '',
          isSystemAdmin: isSystemAdmin(req.session.user),
          projectAdmin: req.projectAdmin || { isOwner: true }
        });
      });
    });
  });
}

function renderOwnerProjectAdminPage(req, res) {
  loadProjectAdminOverview(req, (err, locals) => {
    if (err) return res.status(500).send('Database error');
    res.render('admin-project', locals);
  });
}

app.get('/admin/project/:slug/settings', requireProjectPermission('manage_project'), (req, res) => {
  loadProjectAdminOverview(req, (err, locals) => {
    if (err) return res.status(500).send('Database error');
    renderAdminPage(res, 'admin-project-settings', {
      ...locals,
      gameTypeLabels: GAME_TYPE_LABELS
    }, 'admin-project-settings');
  });
});

app.get('/admin/project/:slug/design', requireProjectOwner, (req, res) => {
  renderAdminPage(res, 'admin-project-design', {
    project: req.project,
    projectAdmin: req.projectAdmin || { isOwner: true },
    ...buildDesignLocals(req.project)
  }, 'admin-project-design');
});

function handleProjectDesignSave(req, res) {
  const fields = resolveDesignFieldsFromBody(req.body, req.project, {
    logoFile: getUploadedBrandingFile(req, 'project_logo'),
    bannerFile: getUploadedBrandingFile(req, 'project_banner'),
    faviconFile: getUploadedBrandingFile(req, 'project_favicon')
  });
  saveProjectDesignFields(req.project.id, fields, err => {
    if (err) {
      console.error('Failed to save project design', err);
      req.session.flash = { type: 'danger', text: 'Design konnte nicht gespeichert werden.' };
    } else {
      const presetNote = fields.appliedPreset
        ? ` Vorlage „${getDesignPreset(fields.appliedPreset).label}“ übernommen.`
        : '';
      req.session.flash = {
        type: 'success',
        text: `Design gespeichert.${presetNote} Theme: ${fields.theme_variant}, Farbe: ${fields.color_variant}, Buttons: ${fields.button_style_variant}, Schatten: ${fields.shadow_style_variant}, Breite: ${fields.content_width_variant}.`
      };
    }
    res.redirect(`/admin/project/${req.project.slug}/design`);
  });
}

// URL-encoded save (theme/colors/typo) — reliable without file upload
app.post('/admin/project/:slug/design', requireProjectOwner, (req, res, next) => {
  const contentType = String(req.headers['content-type'] || '');
  if (contentType.includes('multipart/form-data')) {
    return uploadLogo.fields(PROJECT_BRANDING_UPLOAD_FIELDS)(req, res, err => {
      if (err) {
        console.error('Design upload failed', err);
        req.session.flash = { type: 'danger', text: 'Upload fehlgeschlagen.' };
        return res.redirect(`/admin/project/${req.project.slug}/design`);
      }
      validateCsrfAfterMultipart(req, res, () => {
        validateLogoUploadMagic(req, res, () => handleProjectDesignSave(req, res));
      });
    });
  }
  if (!csrfTokensMatch(req)) {
    return res.status(403).send('Ungültige Anfrage (Sicherheitsprüfung fehlgeschlagen).');
  }
  return handleProjectDesignSave(req, res);
});

app.post('/admin/project/:slug/design/branding', requireProjectOwner, uploadLimiter, uploadLogo.fields(PROJECT_BRANDING_UPLOAD_FIELDS), validateCsrfAfterMultipart, validateLogoUploadMagic, (req, res) => {
  const logoFile = getUploadedBrandingFile(req, 'project_logo');
  const bannerFile = getUploadedBrandingFile(req, 'project_banner');
  const faviconFile = getUploadedBrandingFile(req, 'project_favicon');
  if (!logoFile && !bannerFile && !faviconFile) {
    req.session.flash = { type: 'warning', text: 'Keine Bilddatei ausgewählt.' };
    return res.redirect(`/admin/project/${req.project.slug}/design`);
  }
  const logoUrl = logoFile ? `/uploads/${logoFile.filename}` : req.project.logo_url;
  const bannerUrl = bannerFile ? `/uploads/${bannerFile.filename}` : req.project.banner_url;
  const faviconUrl = faviconFile ? `/uploads/${faviconFile.filename}` : req.project.favicon_url;
  db.run(
    'UPDATE projects SET logo_url = ?, banner_url = ?, favicon_url = ? WHERE id = ?',
    [logoUrl || null, bannerUrl || null, faviconUrl || null, req.project.id],
    err => {
      req.session.flash = {
        type: err ? 'danger' : 'success',
        text: err ? 'Branding konnte nicht gespeichert werden.' : 'Logo/Banner/Favicon gespeichert.'
      };
      res.redirect(`/admin/project/${req.project.slug}/design`);
    }
  );
});

app.post('/admin/project/:slug/vehicle-feature', requireProjectOwner, (req, res) => {
  const enable = req.body.enable === '1';
  getProjectSubscription(req.project.id, (err, activeSubscription) => {
    if (err) return res.status(500).send('Database error');
  if (!enable) {
    return disableProjectAddon(req.project, 'vehicles', err2 => {
      req.session.flash = {
        type: err2 ? 'danger' : 'success',
        text: err2
          ? 'Das Fahrzeug-System konnte nicht deaktiviert werden.'
          : 'Fahrzeug-Anmeldung deaktiviert. Alle Fahrzeugdaten wurden gelöscht.'
      };
      res.redirect(`/admin/project/${req.project.slug}/settings`);
    });
  }
    db.run('UPDATE projects SET vehicle_feature_enabled = ? WHERE id = ?', [enable ? 1 : 0, req.project.id], err2 => {
      if (err2) {
        req.session.flash = { type: 'danger', text: 'Das Fahrzeug-System konnte nicht aktualisiert werden.' };
      } else {
        req.session.flash = { type: 'success', text: `Fahrzeug-Anmeldung ${enable ? 'aktiviert' : 'deaktiviert'}.` };
      }
      res.redirect(`/admin/project/${req.project.slug}/settings`);
    });
  });
});

app.post('/admin/project/:slug/vehicle-registration-mode', requireProjectOwner, (req, res) => {
  const mode = req.body.vehicle_registration_mode === 'confirmed_only' ? 'confirmed_only' : 'all_registered';
  db.run('UPDATE projects SET vehicle_registration_mode = ? WHERE id = ?', [mode, req.project.id], err => {
    if (err) {
      req.session.flash = { type: 'danger', text: 'Einstellung konnte nicht gespeichert werden.' };
    } else {
      req.session.flash = { type: 'success', text: mode === 'confirmed_only'
        ? 'Nur bestätigte Accounts dürfen Fahrzeuge anmelden.'
        : 'Alle registrierten Accounts dürfen Fahrzeuge anmelden.' };
    }
    res.redirect(`/admin/project/${req.project.slug}/settings`);
  });
});

app.post('/admin/project/:slug/vehicle-hu-date-mode', requireProjectOwner, (req, res) => {
  const mode = req.body.vehicle_hu_date_mode === 'ingame' ? 'ingame' : 'real';
  db.run('UPDATE projects SET vehicle_hu_date_mode = ? WHERE id = ?', [mode, req.project.id], err => {
    if (err) {
      req.session.flash = { type: 'danger', text: 'HU-Einstellung konnte nicht gespeichert werden.' };
    } else {
      req.session.flash = { type: 'success', text: mode === 'ingame'
        ? 'HU wird als Ingame-Datum frei eingetragen.'
        : 'HU wird als echtes Datum über den Kalender erfasst.' };
    }
    res.redirect(`/admin/project/${req.project.slug}/settings`);
  });
});

app.post('/admin/project/:slug/vehicle-unregistered-policy', requireProjectOwner, (req, res) => {
  const policy = req.body.vehicle_unregistered_policy === 'delete' ? 'delete' : 'keep';
  db.run('UPDATE projects SET vehicle_unregistered_policy = ? WHERE id = ?', [policy, req.project.id], err => {
    if (err) {
      req.session.flash = { type: 'danger', text: 'Abmeldungs-Einstellung konnte nicht gespeichert werden.' };
    } else {
      req.session.flash = { type: 'success', text: policy === 'delete'
        ? 'Abgemeldete Fahrzeuge werden künftig aus dem Register gelöscht.'
        : 'Abgemeldete Fahrzeuge bleiben im Register sichtbar (Standard).' };
    }
    res.redirect(`/admin/project/${req.project.slug}/settings`);
  });
});

// Optionale Module ein- oder ausschalten. Beim Selbsthosting ist jedes Modul kostenlos.
// Beim Ausschalten werden die Daten des Moduls gelöscht (wie bisher).
const TOGGLEABLE_MODULE_ROUTES = {
  'einsatzberichte-feature': 'einsatzberichte',
  'server-status-feature': 'server_status',
  'feature-requests-feature': 'feature_requests',
  'applications-feature': 'applications',
  'player-reports-feature': 'player_reports'
};

Object.entries(TOGGLEABLE_MODULE_ROUTES).forEach(([routePath, addonKey]) => {
  app.post(`/admin/project/:slug/${routePath}`, requireProjectOwner, (req, res) => {
    const addon = getAddonDefinition(addonKey);
    const back = `/admin/project/${req.project.slug}/settings`;
    if (req.body.enable === '1') {
      return db.run(`UPDATE projects SET ${addon.feature_field} = 1 WHERE id = ?`, [req.project.id], err => {
        req.session.flash = err
          ? { type: 'danger', text: `${addon.label} konnte nicht aktiviert werden.` }
          : { type: 'success', text: `${addon.label} aktiviert.` };
        res.redirect(back);
      });
    }
    disableProjectAddon(req.project, addonKey, err => {
      req.session.flash = err
        ? { type: 'danger', text: `${addon.label} konnte nicht deaktiviert werden.` }
        : { type: 'success', text: `${addon.label} deaktiviert. Die zugehörigen Daten wurden gelöscht.` };
      res.redirect(back);
    });
  });
});

app.post('/admin/project/:slug/docs-feature', requireProjectOwner, (req, res) => {
  const enable = req.body.enable === '1';
  getProjectSubscription(req.project.id, (err, activeSubscription) => {
    if (err) return res.status(500).send('Database error');
    db.run('UPDATE projects SET docs_feature_enabled = ? WHERE id = ?', [enable ? 1 : 0, req.project.id], err2 => {
      req.session.flash = { type: err2 ? 'danger' : 'success', text: err2 ? 'Dokumentation konnte nicht aktualisiert werden.' : `Dokumentation ${enable ? 'aktiviert' : 'deaktiviert'}.` };
      res.redirect(`/admin/project/${req.project.slug}/settings`);
    });
  });
});

app.post('/admin/project/:slug/akten-feature', requireProjectOwner, (req, res) => {
  const enable = req.body.enable === '1';
  getProjectSubscription(req.project.id, (err, activeSubscription) => {
    if (err) return res.status(500).send('Database error');
    if (!enable) {
      return disableProjectAddon(req.project, 'akten', err2 => {
        req.session.flash = {
          type: err2 ? 'danger' : 'success',
          text: err2
            ? 'Akten-System konnte nicht deaktiviert werden.'
            : 'Akten-System deaktiviert. Alle Akten und Einträge wurden gelöscht.'
        };
        res.redirect(`/admin/project/${req.project.slug}/settings`);
      });
    }
    db.run('UPDATE projects SET akten_feature_enabled = 1 WHERE id = ?', [req.project.id], err2 => {
      if (err2) {
        req.session.flash = { type: 'danger', text: 'Akten-System konnte nicht aktiviert werden.' };
        return res.redirect(`/admin/project/${req.project.slug}/settings`);
      }
      req.project.akten_feature_enabled = 1;
      syncCitizenAktenForProject(req.project.id, () => {
        req.session.flash = { type: 'success', text: 'Akten-System aktiviert. Für bestehende Accounts wurden Akten angelegt.' };
        res.redirect(`/admin/project/${req.project.slug}/settings`);
      });
    });
  });
});

app.post('/admin/project/:slug/akten-player-own-view', requireProjectOwner, (req, res) => {
  const enable = req.body.enable === '1' ? 1 : 0;
  if (!aktenFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Akten-System ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  db.run('UPDATE projects SET akten_player_own_view_enabled = ? WHERE id = ?', [enable, req.project.id], err => {
    req.session.flash = {
      type: err ? 'danger' : 'success',
      text: err
        ? 'Einstellung konnte nicht gespeichert werden.'
        : (enable ? 'Spieler dürfen ihre eigene Akte sehen.' : 'Spieler sehen ihre Akte nicht mehr.')
    };
    res.redirect(`/admin/project/${req.project.slug}/settings`);
  });
});

app.post('/admin/project/:slug/require-member-confirmation', requireProjectOwner, (req, res) => {
  const enable = req.body.enable === '1' ? 1 : 0;
  db.run('UPDATE projects SET require_member_confirmation = ? WHERE id = ?', [enable, req.project.id], err => {
    req.session.flash = {
      type: err ? 'danger' : 'success',
      text: err
        ? 'Einstellung konnte nicht gespeichert werden.'
        : (enable
          ? 'Neue Accounts müssen künftig von Admins bestätigt werden.'
          : 'Neue Accounts werden ohne Bestätigung freigeschaltet.')
    };
    res.redirect(`/admin/project/${req.project.slug}/settings`);
  });
});

app.post('/admin/project/:slug/ic-birthdate-enabled', requireProjectOwner, (req, res) => {
  const mode = normalizeBirthdateMode(req.body.mode || (req.body.enable === '1' ? 'ic' : 'off'));
  db.run(
    'UPDATE projects SET birthdate_mode = ?, ic_birthdate_enabled = ? WHERE id = ?',
    [mode, mode === 'off' ? 0 : 1, req.project.id],
    err => {
      const label = BIRTHDATE_MODE_LABELS[mode] || mode;
      req.session.flash = {
        type: err ? 'danger' : 'success',
        text: err
          ? 'Einstellung konnte nicht gespeichert werden.'
          : (mode === 'off'
            ? 'Geburtsdatum-Angabe ist ausgeschaltet.'
            : `${label} ist jetzt bei der Registrierung Pflicht. Bestehende Accounts müssen es nachtragen.`)
      };
      res.redirect(`/admin/project/${req.project.slug}/settings`);
    }
  );
});

app.get('/admin/project/:slug/akten', requireProjectPermissionAny(['view_akten', 'manage_akten']), (req, res) => {
  if (!aktenFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Akten-System ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  const q = String(req.query.q || '').trim();
  const statusFilter = normalizeAkteStatus(req.query.status || 'active');
  const params = [req.project.id];
  let where = 'a.project_id = ?';
  if (statusFilter === 'active' || statusFilter === 'archived') {
    where += ' AND a.status = ?';
    params.push(statusFilter);
  }
  if (q) {
    where += ' AND (a.ic_name LIKE ? OR u.name LIKE ? OR COALESCE(u.email, "") LIKE ? OR CAST(u.id AS TEXT) LIKE ?)';
    const like = `%${q}%`;
    params.push(like, like, like, like);
  }
  db.all(
    `SELECT a.*, u.name AS account_name, u.email AS account_email,
      pm.status AS member_status,
      COALESCE(NULLIF(a.ic_birthdate, ''), pm.ic_birthdate, '') AS ic_birthdate_display,
      (SELECT COUNT(*) FROM akte_entries e WHERE e.akte_id = a.id) AS entry_count,
      (SELECT COUNT(*) FROM akte_entries e WHERE e.akte_id = a.id AND e.is_active = 1) AS active_entry_count
     FROM citizen_akten a
     JOIN users u ON u.id = a.user_id
     LEFT JOIN project_members pm ON pm.project_id = a.project_id AND pm.user_id = a.user_id
     WHERE ${where}
     ORDER BY COALESCE(NULLIF(a.ic_name, ''), u.name) COLLATE NOCASE, a.updated_at DESC`,
    params,
    (err, akten) => {
      if (err) return res.status(500).send('Database error');
      res.render('admin-project-akten', {
        project: req.project,
        akten: akten || [],
        projectAdmin: req.projectAdmin || {},
        searchQuery: q,
        statusFilter,
        statusLabels: AKTE_STATUS_LABELS,
        formatIcBirthdateDisplay,
        canManageAkten: !!(req.projectAdmin && (req.projectAdmin.isOwner || req.projectAdmin.isSystemAdmin || req.projectAdmin.manage_akten))
      });
    }
  );
});

app.get('/admin/project/:slug/akten/katalog', requireProjectPermissionAny(['view_akten', 'manage_akten']), (req, res) => {
  if (!aktenFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Akten-System ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  const canManageAkten = !!(req.projectAdmin && (req.projectAdmin.isOwner || req.projectAdmin.isSystemAdmin || req.projectAdmin.manage_akten));
  loadAktePenaltyCatalog(req.project.id, (err, catalog) => {
    if (err) return res.status(500).send('Database error');
    res.render('admin-project-akte-katalog', {
      project: req.project,
      projectAdmin: req.projectAdmin || {},
      catalog: catalog || [],
      canManageAkten
    });
  });
});

app.post('/admin/project/:slug/akten/katalog', requireProjectPermission('manage_akten'), contentLimiter, (req, res) => {
  if (!aktenFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Akten-System ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  const redirectTo = `/admin/project/${req.project.slug}/akten/katalog`;
  const fields = parseAktePenaltyCatalogFields(req.body);
  if (!fields.title) {
    req.session.flash = { type: 'danger', text: 'Bitte einen Titel für den Katalogeintrag angeben.' };
    return res.redirect(redirectTo);
  }
  const additionalBytes = estimateAktePenaltyCatalogBytes(fields);
  rejectIfStorageFull(req.project.id, additionalBytes, req, res, redirectTo, () => {
    db.get(`SELECT COALESCE(MAX(sort_order), 0) AS max_sort
      FROM akte_penalty_catalog WHERE project_id = ?`, [req.project.id], (err, row) => {
      if (err) {
        req.session.flash = { type: 'danger', text: 'Katalogeintrag konnte nicht gespeichert werden.' };
        return res.redirect(redirectTo);
      }
      const sortOrder = Number(row && row.max_sort ? row.max_sort : 0) + 1;
      db.run(
        `INSERT INTO akte_penalty_catalog (project_id, title, meta, body, sort_order, is_active)
         VALUES (?, ?, ?, ?, ?, ?)`,
        [req.project.id, fields.title, fields.meta, fields.body, sortOrder, fields.is_active],
        insertErr => {
          req.session.flash = {
            type: insertErr ? 'danger' : 'success',
            text: insertErr
              ? 'Katalogeintrag konnte nicht gespeichert werden.'
              : `„${fields.title}“ zum Bußgeldkatalog hinzugefügt.`
          };
          res.redirect(redirectTo);
        }
      );
    });
  });
});

app.post('/admin/project/:slug/akten/katalog/:catalogId', requireProjectPermission('manage_akten'), contentLimiter, (req, res) => {
  if (!aktenFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Akten-System ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  const catalogId = Number(req.params.catalogId);
  const redirectTo = `/admin/project/${req.project.slug}/akten/katalog`;
  const fields = parseAktePenaltyCatalogFields(req.body);
  if (!catalogId) {
    req.session.flash = { type: 'danger', text: 'Katalogeintrag wurde nicht gefunden.' };
    return res.redirect(redirectTo);
  }
  if (!fields.title) {
    req.session.flash = { type: 'danger', text: 'Bitte einen Titel für den Katalogeintrag angeben.' };
    return res.redirect(redirectTo);
  }
  db.get('SELECT * FROM akte_penalty_catalog WHERE id = ? AND project_id = ?',
    [catalogId, req.project.id], (err, item) => {
      if (err || !item) {
        req.session.flash = { type: 'danger', text: 'Katalogeintrag wurde nicht gefunden.' };
        return res.redirect(redirectTo);
      }
      const additionalBytes = Math.max(0,
        estimateAktePenaltyCatalogBytes(fields) - estimateAktePenaltyCatalogBytes(item)
      );
      rejectIfStorageFull(req.project.id, additionalBytes, req, res, redirectTo, () => {
        db.run(
          `UPDATE akte_penalty_catalog
           SET title = ?, meta = ?, body = ?, is_active = ?, updated_at = CURRENT_TIMESTAMP
           WHERE id = ? AND project_id = ?`,
          [fields.title, fields.meta, fields.body, fields.is_active, catalogId, req.project.id],
          updateErr => {
            req.session.flash = {
              type: updateErr ? 'danger' : 'success',
              text: updateErr ? 'Katalogeintrag konnte nicht gespeichert werden.' : 'Katalogeintrag aktualisiert.'
            };
            res.redirect(redirectTo);
          }
        );
      });
    });
});

app.post('/admin/project/:slug/akten/katalog/:catalogId/delete', requireProjectPermission('manage_akten'), (req, res) => {
  if (!aktenFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Akten-System ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  const catalogId = Number(req.params.catalogId);
  const redirectTo = `/admin/project/${req.project.slug}/akten/katalog`;
  if (!catalogId) {
    req.session.flash = { type: 'danger', text: 'Katalogeintrag wurde nicht gefunden.' };
    return res.redirect(redirectTo);
  }
  db.get('SELECT id, title FROM akte_penalty_catalog WHERE id = ? AND project_id = ?',
    [catalogId, req.project.id], (err, item) => {
      if (err || !item) {
        req.session.flash = { type: 'danger', text: 'Katalogeintrag wurde nicht gefunden.' };
        return res.redirect(redirectTo);
      }
      db.run('DELETE FROM akte_penalty_catalog WHERE id = ? AND project_id = ?',
        [catalogId, req.project.id], deleteErr => {
          req.session.flash = {
            type: deleteErr ? 'danger' : 'success',
            text: deleteErr
              ? 'Katalogeintrag konnte nicht gelöscht werden.'
              : `„${item.title}“ aus dem Katalog entfernt. Bereits ausgestellte Strafen bleiben erhalten.`
          };
          res.redirect(redirectTo);
        });
    });
});

app.get('/admin/project/:slug/akten/pdf-vorlage', requireProjectPermissionAny(['view_akten', 'manage_akten']), (req, res) => {
  if (!aktenFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Akten-System ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  const canManageAkten = !!(req.projectAdmin && (req.projectAdmin.isOwner || req.projectAdmin.isSystemAdmin || req.projectAdmin.manage_akten));
  loadStrafbescheidTemplate(req.project.id, (err, template) => {
    if (err) return res.status(500).send('Database error');
    res.render('admin-project-akte-pdf-vorlage', {
      project: req.project,
      projectAdmin: req.projectAdmin || {},
      template,
      defaults: DEFAULT_STRAFBESCHEID_TEMPLATE,
      limits: STRAFBESCHEID_TEMPLATE_LIMITS,
      placeholders: STRAFBESCHEID_TEMPLATE_PLACEHOLDERS,
      rpDisclaimerHeadline: RP_DISCLAIMER_HEADLINE,
      rpDisclaimerBody: RP_DISCLAIMER_BODY,
      canManageAkten
    });
  });
});

app.post('/admin/project/:slug/akten/pdf-vorlage', requireProjectPermission('manage_akten'), contentLimiter, (req, res) => {
  if (!aktenFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Akten-System ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  const redirectTo = `/admin/project/${req.project.slug}/akten/pdf-vorlage`;
  if (req.body.reset === '1') {
    db.run('DELETE FROM akte_strafbescheid_templates WHERE project_id = ?', [req.project.id], err => {
      req.session.flash = {
        type: err ? 'danger' : 'success',
        text: err ? 'Vorlage konnte nicht zurückgesetzt werden.' : 'PDF-Vorlage auf den Standard zurückgesetzt. Der Roleplay-Hinweis bleibt immer stehen.'
      };
      res.redirect(redirectTo);
    });
    return;
  }
  const fields = parseStrafbescheidTemplateFields(req.body);
  db.get('SELECT * FROM akte_strafbescheid_templates WHERE project_id = ?', [req.project.id], (err, existing) => {
    if (err) {
      req.session.flash = { type: 'danger', text: 'Vorlage konnte nicht gespeichert werden.' };
      return res.redirect(redirectTo);
    }
    const additionalBytes = Math.max(0,
      estimateStrafbescheidTemplateBytes(fields) - estimateStrafbescheidTemplateBytes(existing || {})
    );
    rejectIfStorageFull(req.project.id, additionalBytes, req, res, redirectTo, () => {
      db.run(
        `INSERT INTO akte_strafbescheid_templates (
          project_id, authority_name, department, document_title, letterhead, intro_text,
          closing_text, issuer_label, recipient_label, stamp_label, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(project_id) DO UPDATE SET
          authority_name = excluded.authority_name,
          department = excluded.department,
          document_title = excluded.document_title,
          letterhead = excluded.letterhead,
          intro_text = excluded.intro_text,
          closing_text = excluded.closing_text,
          issuer_label = excluded.issuer_label,
          recipient_label = excluded.recipient_label,
          stamp_label = excluded.stamp_label,
          updated_at = CURRENT_TIMESTAMP`,
        [
          req.project.id,
          fields.authority_name,
          fields.department,
          fields.document_title,
          fields.letterhead,
          fields.intro_text,
          fields.closing_text,
          fields.issuer_label,
          fields.recipient_label,
          fields.stamp_label
        ],
        saveErr => {
          req.session.flash = {
            type: saveErr ? 'danger' : 'success',
            text: saveErr
              ? 'Vorlage konnte nicht gespeichert werden.'
              : 'PDF-Vorlage gespeichert. Der Roleplay-Hinweis am unteren Rand bleibt fest im Dokument und kann nicht entfernt werden.'
          };
          res.redirect(redirectTo);
        }
      );
    });
  });
});

app.get('/admin/project/:slug/akten/pdf-vorlage/vorschau.pdf', requireProjectPermissionAny(['view_akten', 'manage_akten']), async (req, res) => {
  if (!aktenFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Akten-System ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  loadStrafbescheidTemplate(req.project.id, async (err, template) => {
    if (err) return res.status(500).send('Database error');
    try {
      const pdfBuffer = await buildStrafbescheidPdfBuffer(sampleStrafbescheidPdfData(req.project, template));
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', 'inline; filename="Strafbescheid-Vorschau.pdf"');
      res.setHeader('Content-Length', pdfBuffer.length);
      res.send(pdfBuffer);
    } catch (pdfErr) {
      console.error('Strafbescheid preview PDF failed', pdfErr);
      req.session.flash = { type: 'danger', text: 'Vorschau-PDF konnte nicht erzeugt werden.' };
      res.redirect(`/admin/project/${req.project.slug}/akten/pdf-vorlage`);
    }
  });
});

app.get('/admin/project/:slug/akten/:id', requireProjectPermissionAny(['view_akten', 'manage_akten']), (req, res) => {
  if (!aktenFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Akten-System ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  const akteId = Number(req.params.id);
  db.get(
    `SELECT a.*, u.name AS account_name, u.email AS account_email, pm.status AS member_status,
      COALESCE(NULLIF(a.ic_birthdate, ''), pm.ic_birthdate, '') AS ic_birthdate_display
     FROM citizen_akten a
     JOIN users u ON u.id = a.user_id
     LEFT JOIN project_members pm ON pm.project_id = a.project_id AND pm.user_id = a.user_id
     WHERE a.id = ? AND a.project_id = ?`,
    [akteId, req.project.id],
    (err, akte) => {
      if (err || !akte) {
        req.session.flash = { type: 'danger', text: 'Akte nicht gefunden.' };
        return res.redirect(`/admin/project/${req.project.slug}/akten`);
      }
      db.all(
        `SELECT e.*, u.name AS author_name, payer.name AS paid_by_name, sender.name AS pdf_sent_by_name
         FROM akte_entries e
         LEFT JOIN users u ON u.id = e.created_by
         LEFT JOIN users payer ON payer.id = e.paid_by
         LEFT JOIN users sender ON sender.id = e.pdf_sent_by
         WHERE e.akte_id = ? AND e.project_id = ?
         ORDER BY e.created_at DESC, e.id DESC`,
        [akteId, req.project.id],
        (entriesErr, entries) => {
          if (entriesErr) return res.status(500).send('Database error');
          loadAktePenaltyCatalog(req.project.id, { activeOnly: true }, (catalogErr, catalog) => {
            if (catalogErr) return res.status(500).send('Database error');
            res.render('admin-project-akte-detail', {
              project: req.project,
              akte,
              entries: withAkteEntryAttachmentLists(entries || []),
              penaltyCatalog: catalog || [],
              maxAkteAttachments: MAX_AKTE_ENTRY_ATTACHMENTS,
              projectAdmin: req.projectAdmin || {},
              entryTypes: AKTE_ENTRY_TYPES,
              entryTypeLabels: AKTE_ENTRY_TYPE_LABELS,
              statusLabels: AKTE_STATUS_LABELS,
              paymentStatusLabels: AKTE_PAYMENT_STATUS_LABELS,
              formatAktePaymentLabel,
              formatIcBirthdateDisplay,
              canManageAkten: !!(req.projectAdmin && (req.projectAdmin.isOwner || req.projectAdmin.isSystemAdmin || req.projectAdmin.manage_akten))
            });
          });
        }
      );
    }
  );
});

app.post('/admin/project/:slug/akten/:id', requireProjectPermission('manage_akten'), contentLimiter, (req, res) => {
  if (!aktenFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Akten-System ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  const akteId = Number(req.params.id);
  const icName = normalizePlainTextField(req.body.ic_name, { maxLength: 120 }) || '';
  const status = normalizeAkteStatus(req.body.status);
  const birthdateRaw = String(req.body.ic_birthdate || '').trim();
  const safeBirthdate = birthdateRaw ? normalizeIcBirthdate(birthdateRaw) : '';
  const redirectTo = `/admin/project/${req.project.slug}/akten/${akteId}`;
  if (birthdateRaw && !safeBirthdate) {
    req.session.flash = { type: 'danger', text: 'Geburtsdatum ungültig. Format: TT.MM.JJJJ.' };
    return res.redirect(redirectTo);
  }
  db.get('SELECT * FROM citizen_akten WHERE id = ? AND project_id = ?', [akteId, req.project.id], (err, akte) => {
    if (err || !akte) {
      req.session.flash = { type: 'danger', text: 'Akte nicht gefunden.' };
      return res.redirect(`/admin/project/${req.project.slug}/akten`);
    }
    const additionalBytes = Math.max(0, estimateTextBytes(icName) - estimateTextBytes(akte.ic_name || ''))
      + Math.max(0, estimateTextBytes(safeBirthdate) - estimateTextBytes(akte.ic_birthdate || ''));
    rejectIfStorageFull(req.project.id, additionalBytes, req, res, redirectTo, () => {
      db.run(
        `UPDATE citizen_akten SET ic_name = ?, ic_birthdate = ?, status = ?, updated_at = CURRENT_TIMESTAMP
         WHERE id = ? AND project_id = ?`,
        [icName, safeBirthdate, status, akteId, req.project.id],
        updateErr => {
          if (updateErr) {
            req.session.flash = { type: 'danger', text: 'Akte konnte nicht gespeichert werden.' };
            return res.redirect(redirectTo);
          }
          saveMemberIcBirthdate(req.project.id, akte.user_id, safeBirthdate, () => {
            req.session.flash = { type: 'success', text: 'Akte aktualisiert.' };
            res.redirect(redirectTo);
          });
        }
      );
    });
  });
});

app.post(
  '/admin/project/:slug/akten/:id/entries',
  requireProjectPermission('manage_akten'),
  contentLimiter,
  uploadLimiter,
  uploadAkteEntryImages.array('attachments', MAX_AKTE_ENTRY_ATTACHMENTS),
  validateCsrfAfterMultipart,
  validateAkteUploadMagic,
  (req, res) => {
  if (!aktenFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Akten-System ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  const akteId = Number(req.params.id);
  const redirectTo = `/admin/project/${req.project.slug}/akten/${akteId}`;
  const entryType = normalizeAkteEntryType(req.body.entry_type);
  const title = normalizePlainTextField(req.body.title, { maxLength: 200 }) || '';
  const body = normalizePlainTextField(req.body.body, { maxLength: 5000 }) || '';
  const meta = normalizePlainTextField(req.body.meta, { maxLength: 500 }) || '';
  const attachments = mergeAkteEntryAttachments(null, req);
  if (!title && !body && !meta && !attachments.length) {
    req.session.flash = { type: 'danger', text: 'Bitte Titel, Text, Meta oder ein Bild ausfüllen.' };
    return res.redirect(redirectTo);
  }
  db.get('SELECT id FROM citizen_akten WHERE id = ? AND project_id = ?', [akteId, req.project.id], (err, akte) => {
    if (err || !akte) {
      req.session.flash = { type: 'danger', text: 'Akte nicht gefunden.' };
      return res.redirect(`/admin/project/${req.project.slug}/akten`);
    }
    const attachmentsJson = attachments.length ? JSON.stringify(attachments) : null;
    const additionalBytes = estimateAkteEntryBytes({ title, body, meta, entry_type: entryType, attachments: attachmentsJson || '' })
      + uploadFilesTotalBytes(req.files || []);
    rejectIfStorageFull(req.project.id, additionalBytes, req, res, redirectTo, () => {
      db.run(
        `INSERT INTO akte_entries
          (project_id, akte_id, created_by, entry_type, title, body, meta, attachments, is_active)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)`,
        [req.project.id, akteId, req.session.user.id, entryType, title, body, meta, attachmentsJson],
        insertErr => {
          if (insertErr) {
            deleteUploadFiles(attachments);
            req.session.flash = { type: 'danger', text: 'Eintrag konnte nicht gespeichert werden.' };
            return res.redirect(redirectTo);
          }
          db.run('UPDATE citizen_akten SET updated_at = CURRENT_TIMESTAMP WHERE id = ?', [akteId]);
          req.session.flash = { type: 'success', text: 'Eintrag zur Akte hinzugefügt.' };
          res.redirect(redirectTo);
        }
      );
    });
  });
});

app.post(
  '/admin/project/:slug/akten/:id/entries/:entryId',
  requireProjectPermission('manage_akten'),
  contentLimiter,
  uploadLimiter,
  uploadAkteEntryImages.array('attachments', MAX_AKTE_ENTRY_ATTACHMENTS),
  validateCsrfAfterMultipart,
  validateAkteUploadMagic,
  (req, res) => {
  if (!aktenFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Akten-System ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  const akteId = Number(req.params.id);
  const entryId = Number(req.params.entryId);
  const redirectTo = `/admin/project/${req.project.slug}/akten/${akteId}`;
  const entryType = normalizeAkteEntryType(req.body.entry_type);
  const title = normalizePlainTextField(req.body.title, { maxLength: 200 }) || '';
  const body = normalizePlainTextField(req.body.body, { maxLength: 5000 }) || '';
  const meta = normalizePlainTextField(req.body.meta, { maxLength: 500 }) || '';
  const isActive = req.body.is_active === '0' ? 0 : 1;
  db.get(
    'SELECT * FROM akte_entries WHERE id = ? AND akte_id = ? AND project_id = ?',
    [entryId, akteId, req.project.id],
    (err, entry) => {
      if (err || !entry) {
        req.session.flash = { type: 'danger', text: 'Eintrag nicht gefunden.' };
        return res.redirect(redirectTo);
      }
      const attachments = mergeAkteEntryAttachments(entry.attachments, req);
      if (attachments.length > MAX_AKTE_ENTRY_ATTACHMENTS) {
        req.session.flash = { type: 'danger', text: `Maximal ${MAX_AKTE_ENTRY_ATTACHMENTS} Bilder pro Eintrag.` };
        return res.redirect(redirectTo);
      }
      const attachmentsJson = attachments.length ? JSON.stringify(attachments) : null;
      const removedAttachments = parseAttachmentsJson(entry.attachments).filter(url => !attachments.includes(url));
      const additionalBytes = Math.max(0,
        estimateAkteEntryBytes({ title, body, meta, entry_type: entryType, attachments: attachmentsJson || '' })
        - estimateAkteEntryBytes(entry)
      ) + uploadFilesTotalBytes(req.files || []);
      rejectIfStorageFull(req.project.id, additionalBytes, req, res, redirectTo, () => {
        db.run(
          `UPDATE akte_entries SET entry_type = ?, title = ?, body = ?, meta = ?, attachments = ?, is_active = ?,
           updated_at = CURRENT_TIMESTAMP
           WHERE id = ? AND akte_id = ? AND project_id = ?`,
          [entryType, title, body, meta, attachmentsJson, isActive, entryId, akteId, req.project.id],
          updateErr => {
            if (updateErr) {
              deleteUploadFiles((req.files || []).map(file => `/uploads/${file.filename}`));
              req.session.flash = { type: 'danger', text: 'Eintrag konnte nicht gespeichert werden.' };
              return res.redirect(redirectTo);
            }
            deleteUploadFiles(removedAttachments);
            db.run('UPDATE citizen_akten SET updated_at = CURRENT_TIMESTAMP WHERE id = ?', [akteId]);
            req.session.flash = { type: 'success', text: 'Eintrag aktualisiert.' };
            res.redirect(redirectTo);
          }
        );
      });
    }
  );
});

app.post('/admin/project/:slug/akten/:id/entries/:entryId/delete', requireProjectPermission('manage_akten'), (req, res) => {
  if (!aktenFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Akten-System ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  const akteId = Number(req.params.id);
  const entryId = Number(req.params.entryId);
  const redirectTo = `/admin/project/${req.project.slug}/akten/${akteId}`;
  db.get(
    'SELECT attachments FROM akte_entries WHERE id = ? AND akte_id = ? AND project_id = ?',
    [entryId, akteId, req.project.id],
    (getErr, entry) => {
      if (getErr || !entry) {
        req.session.flash = { type: 'danger', text: 'Eintrag nicht gefunden.' };
        return res.redirect(redirectTo);
      }
      db.run(
        'DELETE FROM akte_entries WHERE id = ? AND akte_id = ? AND project_id = ?',
        [entryId, akteId, req.project.id],
        err => {
          if (!err) {
            deleteUploadFiles(parseAttachmentsJson(entry.attachments));
            db.run('UPDATE citizen_akten SET updated_at = CURRENT_TIMESTAMP WHERE id = ?', [akteId]);
          }
          req.session.flash = {
            type: err ? 'danger' : 'success',
            text: err ? 'Eintrag konnte nicht gelöscht werden.' : 'Eintrag gelöscht.'
          };
          res.redirect(redirectTo);
        }
      );
    }
  );
});

app.get('/admin/project/:slug/akten/:id/entries/:entryId/strafbescheid', requireProjectPermissionAny(['view_akten', 'manage_akten']), (req, res) => {
  if (!aktenFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Akten-System ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  const akteId = Number(req.params.id);
  const entryId = Number(req.params.entryId);
  const redirectTo = `/admin/project/${req.project.slug}/akten/${akteId}`;
  if (!akteId || !entryId) {
    req.session.flash = { type: 'danger', text: 'Eintrag nicht gefunden.' };
    return res.redirect(`/admin/project/${req.project.slug}/akten`);
  }
  db.get(
    `SELECT a.*, u.name AS account_name, u.email AS account_email,
      COALESCE(NULLIF(a.ic_birthdate, ''), pm.ic_birthdate, '') AS ic_birthdate_display
     FROM citizen_akten a
     JOIN users u ON u.id = a.user_id
     LEFT JOIN project_members pm ON pm.project_id = a.project_id AND pm.user_id = a.user_id
     WHERE a.id = ? AND a.project_id = ?`,
    [akteId, req.project.id],
    (akteErr, akte) => {
      if (akteErr || !akte) {
        req.session.flash = { type: 'danger', text: 'Akte nicht gefunden.' };
        return res.redirect(`/admin/project/${req.project.slug}/akten`);
      }
      db.get(
        `SELECT e.*, author.name AS author_name
         FROM akte_entries e
         LEFT JOIN users author ON author.id = e.created_by
         WHERE e.id = ? AND e.akte_id = ? AND e.project_id = ?`,
        [entryId, akteId, req.project.id],
        (entryErr, entry) => {
          if (entryErr || !entry) {
            req.session.flash = { type: 'danger', text: 'Eintrag nicht gefunden.' };
            return res.redirect(redirectTo);
          }
          const issuedAt = entry.created_at ? new Date(entry.created_at) : new Date();
          const aktenzeichen = buildStrafbescheidAktenzeichen(req.project, akteId, entryId, issuedAt);
          loadStrafbescheidTemplate(req.project.id, (tplErr, template) => {
            if (tplErr) return res.status(500).send('Database error');
            const pdfData = {
              projectName: req.project.name,
              aktenzeichen,
              issuedAtLabel: issuedAt.toLocaleString('de-DE'),
              icName: akte.ic_name || akte.account_name,
              accountName: akte.account_name,
              title: entry.title,
              meta: entry.meta,
              authorName: entry.author_name
            };
            res.render('admin-project-akte-strafbescheid', {
              project: req.project,
              akte,
              entry: {
                ...entry,
                attachmentList: parseAttachmentsJson(entry.attachments)
              },
              aktenzeichen,
              issuedAtLabel: issuedAt.toLocaleString('de-DE'),
              entryTypeLabels: AKTE_ENTRY_TYPE_LABELS,
              formatIcBirthdateDisplay,
              backUrl: redirectTo,
              pdfUrl: `/admin/project/${req.project.slug}/akten/${akteId}/entries/${entryId}/strafbescheid.pdf`,
              pdfTemplate: resolveStrafbescheidTemplate(template, pdfData),
              rpDisclaimerHeadline: RP_DISCLAIMER_HEADLINE,
              rpDisclaimerBody: RP_DISCLAIMER_BODY,
              paymentLabel: formatAktePaymentLabel(entry)
            });
          });
        }
      );
    }
  );
});

app.get('/admin/project/:slug/akten/:id/entries/:entryId/strafbescheid.pdf', requireProjectPermissionAny(['view_akten', 'manage_akten']), (req, res) => {
  if (!aktenFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Akten-System ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  const akteId = Number(req.params.id);
  const entryId = Number(req.params.entryId);
  const redirectTo = `/admin/project/${req.project.slug}/akten/${akteId}`;
  if (!akteId || !entryId) {
    req.session.flash = { type: 'danger', text: 'Eintrag nicht gefunden.' };
    return res.redirect(`/admin/project/${req.project.slug}/akten`);
  }
  db.get(
    `SELECT a.*, u.name AS account_name, u.email AS account_email,
      COALESCE(NULLIF(a.ic_birthdate, ''), pm.ic_birthdate, '') AS ic_birthdate_display
     FROM citizen_akten a
     JOIN users u ON u.id = a.user_id
     LEFT JOIN project_members pm ON pm.project_id = a.project_id AND pm.user_id = a.user_id
     WHERE a.id = ? AND a.project_id = ?`,
    [akteId, req.project.id],
    (akteErr, akte) => {
      if (akteErr || !akte) {
        req.session.flash = { type: 'danger', text: 'Akte nicht gefunden.' };
        return res.redirect(`/admin/project/${req.project.slug}/akten`);
      }
      db.get(
        `SELECT e.*, author.name AS author_name
         FROM akte_entries e
         LEFT JOIN users author ON author.id = e.created_by
         WHERE e.id = ? AND e.akte_id = ? AND e.project_id = ?`,
        [entryId, akteId, req.project.id],
        async (entryErr, entry) => {
          if (entryErr || !entry) {
            req.session.flash = { type: 'danger', text: 'Eintrag nicht gefunden.' };
            return res.redirect(redirectTo);
          }
          const issuedAt = entry.created_at ? new Date(entry.created_at) : new Date();
          const aktenzeichen = buildStrafbescheidAktenzeichen(req.project, akteId, entryId, issuedAt);
          loadStrafbescheidTemplate(req.project.id, async (tplErr, template) => {
            if (tplErr) return res.status(500).send('Database error');
            try {
              const pdfBuffer = await buildStrafbescheidPdfBuffer({
                projectName: req.project.name,
                template,
                aktenzeichen,
                issuedAtLabel: issuedAt.toLocaleString('de-DE'),
                entryTypeLabel: AKTE_ENTRY_TYPE_LABELS[entry.entry_type] || entry.entry_type,
                statusLabel: strafbescheidStatusLabel(entry),
                icName: akte.ic_name || akte.account_name,
                birthdate: (akte.ic_birthdate_display || akte.ic_birthdate)
                  ? formatIcBirthdateDisplay(akte.ic_birthdate_display || akte.ic_birthdate)
                  : '—',
                accountName: akte.account_name,
                title: entry.title,
                meta: entry.meta,
                body: entry.body,
                authorName: entry.author_name,
                attachmentCount: parseAttachmentsJson(entry.attachments).length,
                akteId,
                entryId
              });
              const filename = strafbescheidDownloadName(aktenzeichen);
              res.setHeader('Content-Type', 'application/pdf');
              res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
              res.setHeader('Content-Length', pdfBuffer.length);
              res.send(pdfBuffer);
            } catch (pdfErr) {
              console.error('Strafbescheid PDF failed', pdfErr);
              req.session.flash = { type: 'danger', text: 'PDF konnte nicht erzeugt werden.' };
              res.redirect(redirectTo);
            }
          });
        }
      );
    }
  );
});

app.post('/admin/project/:slug/akten/:id/entries/:entryId/send-pdf', requireProjectPermission('manage_akten'), (req, res) => {
  if (!aktenFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Akten-System ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  const akteId = Number(req.params.id);
  const entryId = Number(req.params.entryId);
  const redirectTo = `/admin/project/${req.project.slug}/akten/${akteId}`;
  loadStrafbescheidAkteEntry(req.project.id, akteId, entryId, (err, akte, entry) => {
    if (err) return res.status(500).send('Database error');
    if (!akte || !entry) {
      req.session.flash = { type: 'danger', text: 'Eintrag nicht gefunden.' };
      return res.redirect(redirectTo);
    }
    if (entry.entry_type !== 'penalty') {
      req.session.flash = { type: 'warning', text: 'Nur Strafen-Einträge können als PDF an den Spieler-Account gesendet werden.' };
      return res.redirect(redirectTo);
    }
    rejectIfStorageFull(req.project.id, 64, req, res, redirectTo, () => {
      db.run(
        `UPDATE akte_entries
         SET pdf_sent_at = CURRENT_TIMESTAMP, pdf_sent_by = ?, pdf_read_at = NULL, updated_at = CURRENT_TIMESTAMP
         WHERE id = ? AND akte_id = ? AND project_id = ?`,
        [req.session.user.id, entryId, akteId, req.project.id],
        updateErr => {
          req.session.flash = {
            type: updateErr ? 'danger' : 'success',
            text: updateErr
              ? 'Bescheid konnte nicht an den Account gesendet werden.'
              : `Strafbescheid wurde an den Forum-Account von ${akte.account_name || 'dem Spieler'} gesendet. Der Spieler sieht ihn unter „Bescheide“ — ohne E-Mail.`
          };
          res.redirect(redirectTo);
        }
      );
    });
  });
});

app.post('/admin/project/:slug/akten/:id/entries/:entryId/zahlung', requireProjectPermission('manage_akten'), contentLimiter, (req, res) => {
  if (!aktenFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Akten-System ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  const akteId = Number(req.params.id);
  const entryId = Number(req.params.entryId);
  const redirectTo = `/admin/project/${req.project.slug}/akten/${akteId}`;
  const paymentStatus = normalizeAktePaymentStatus(req.body.payment_status);
  const paidNote = normalizePlainTextField(req.body.paid_note, { maxLength: 400 }) || '';
  loadStrafbescheidAkteEntry(req.project.id, akteId, entryId, (err, akte, entry) => {
    if (err) return res.status(500).send('Database error');
    if (!akte || !entry) {
      req.session.flash = { type: 'danger', text: 'Eintrag nicht gefunden.' };
      return res.redirect(redirectTo);
    }
    if (entry.entry_type !== 'penalty') {
      req.session.flash = { type: 'warning', text: 'Zahlungsstatus gibt es nur bei Strafen.' };
      return res.redirect(redirectTo);
    }
    const paidAt = paymentStatus === 'unpaid' ? null : toSqliteDateTime(parsePaidAtInput(req.body.paid_at));
    const paidBy = paymentStatus === 'unpaid' ? null : req.session.user.id;
    const additionalBytes = Math.max(0, estimateTextBytes(paidNote) - estimateTextBytes(entry.paid_note || ''));
    rejectIfStorageFull(req.project.id, additionalBytes + 40, req, res, redirectTo, () => {
      db.run(
        `UPDATE akte_entries
         SET payment_status = ?, paid_at = ?, paid_note = ?, paid_by = ?, updated_at = CURRENT_TIMESTAMP
         WHERE id = ? AND akte_id = ? AND project_id = ?`,
        [paymentStatus, paidAt, paidNote, paidBy, entryId, akteId, req.project.id],
        updateErr => {
          req.session.flash = {
            type: updateErr ? 'danger' : 'success',
            text: updateErr
              ? 'Zahlungsstatus konnte nicht gespeichert werden.'
              : (paymentStatus === 'paid'
                ? `Zahlung eingetragen${paidAt ? ` (${paidAt})` : ''}.`
                : (paymentStatus === 'waived' ? 'Strafe als erlassen markiert.' : 'Zahlungsstatus auf offen gesetzt.'))
          };
          res.redirect(redirectTo);
        }
      );
    });
  });
});

app.get('/admin/project/:slug/feature-requests', requireProjectPermission('manage_feature_requests'), (req, res) => {
  if (!featureRequestsFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Feature Requests sind nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  db.all(`SELECT fr.*, u.name AS author_name, u.email AS author_email,
    (SELECT COUNT(*) FROM feature_request_votes v WHERE v.request_id = fr.id) AS vote_count,
    (SELECT COUNT(*) FROM feature_request_comments c WHERE c.request_id = fr.id) AS comment_count
    FROM feature_requests fr
    LEFT JOIN users u ON u.id = fr.user_id
    WHERE fr.project_id = ?
    ORDER BY vote_count DESC, fr.created_at DESC`, [req.project.id], (err, requests) => {
    if (err) return res.status(500).send('Database error');
    res.render('admin-project-feature-requests', {
      project: req.project,
      requests: requests || [],
      projectAdmin: req.projectAdmin || {},
      categoryLabels: FEATURE_REQUEST_CATEGORY_LABELS,
      statusLabels: FEATURE_REQUEST_STATUS_LABELS,
      statuses: FEATURE_REQUEST_STATUSES
    });
  });
});

app.post('/admin/project/:slug/feature-requests/:id/status', requireProjectPermission('manage_feature_requests'), (req, res) => {
  const requestId = Number(req.params.id);
  const status = normalizeFeatureRequestStatus(req.body.status);
  const adminNote = normalizePlainTextField(req.body.admin_note, { maxLength: 2000 });
  db.run(`UPDATE feature_requests SET status = ?, admin_note = ?, updated_at = CURRENT_TIMESTAMP
    WHERE id = ? AND project_id = ?`, [status, adminNote || null, requestId, req.project.id], err => {
    req.session.flash = { type: err ? 'danger' : 'success', text: err ? 'Status konnte nicht gespeichert werden.' : 'Feature Request aktualisiert.' };
    res.redirect(`/admin/project/${req.project.slug}/feature-requests`);
  });
});

app.post('/admin/project/:slug/feature-requests/:id/delete', requireProjectPermission('manage_feature_requests'), (req, res) => {
  const requestId = Number(req.params.id);
  db.run('DELETE FROM feature_requests WHERE id = ? AND project_id = ?', [requestId, req.project.id], err => {
    req.session.flash = { type: err ? 'danger' : 'success', text: err ? 'Löschen fehlgeschlagen.' : 'Feature Request gelöscht.' };
    res.redirect(`/admin/project/${req.project.slug}/feature-requests`);
  });
});

app.get('/admin/project/:slug/bewerbungen', requireProjectPermission('manage_applications'), (req, res) => {
  if (!applicationsFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Bewerbungsportal ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  db.all(`SELECT a.*, u.name AS account_name, u.email AS account_email
    FROM applications a
    LEFT JOIN users u ON u.id = a.user_id
    WHERE a.project_id = ?
    ORDER BY CASE a.status WHEN 'pending' THEN 0 WHEN 'reviewing' THEN 1 WHEN 'accepted' THEN 2 ELSE 3 END, a.created_at DESC`,
  [req.project.id], (err, applications) => {
    if (err) return res.status(500).send('Database error');
    res.render('admin-project-applications', {
      project: req.project,
      applications: applications || [],
      projectAdmin: req.projectAdmin || {},
      typeLabels: APPLICATION_TYPE_LABELS,
      statusLabels: APPLICATION_STATUS_LABELS,
      statuses: APPLICATION_STATUSES
    });
  });
});

app.post('/admin/project/:slug/bewerbungen/:id/status', requireProjectPermission('manage_applications'), (req, res) => {
  const applicationId = Number(req.params.id);
  const status = normalizeApplicationStatus(req.body.status);
  const adminNote = normalizePlainTextField(req.body.admin_note, { maxLength: 2000 });
  db.run(`UPDATE applications SET status = ?, admin_note = ?, updated_at = CURRENT_TIMESTAMP
    WHERE id = ? AND project_id = ?`, [status, adminNote || null, applicationId, req.project.id], err => {
    req.session.flash = { type: err ? 'danger' : 'success', text: err ? 'Status konnte nicht gespeichert werden.' : 'Bewerbung aktualisiert.' };
    res.redirect(`/admin/project/${req.project.slug}/bewerbungen`);
  });
});

app.post('/admin/project/:slug/bewerbungen/:id/delete', requireProjectPermission('manage_applications'), (req, res) => {
  const applicationId = Number(req.params.id);
  db.run('DELETE FROM applications WHERE id = ? AND project_id = ?', [applicationId, req.project.id], err => {
    req.session.flash = { type: err ? 'danger' : 'success', text: err ? 'Löschen fehlgeschlagen.' : 'Bewerbung gelöscht.' };
    res.redirect(`/admin/project/${req.project.slug}/bewerbungen`);
  });
});

app.get('/admin/project/:slug/docs', requireProjectPermission('manage_docs'), (req, res) => {
  if (!docsFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Dokumentation ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  db.all('SELECT * FROM doc_pages WHERE project_id = ? ORDER BY COALESCE(parent_id, 0), position, title', [req.project.id], (err, pages) => {
    if (err) return res.status(500).send('Database error');
    res.render('admin-project-docs', {
      project: req.project,
      pages: pages || [],
      docNavTree: buildAdminDocNavTree(pages || []),
      docSortGroups: buildDocSortGroups(pages || []),
      projectAdmin: req.projectAdmin || {}
    });
  });
});

app.get('/admin/project/:slug/docs/neu', requireProjectPermission('manage_docs'), (req, res) => {
  if (!docsFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Dokumentation ist nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  db.all('SELECT id, title, slug FROM doc_pages WHERE project_id = ? ORDER BY title', [req.project.id], (err, pages) => {
    if (err) return res.status(500).send('Database error');
    res.render('admin-doc-form', { project: req.project, page: null, parentPages: pages || [], projectAdmin: req.projectAdmin || {} });
  });
});

app.get('/admin/project/:slug/docs/:id/bearbeiten', requireProjectPermission('manage_docs'), (req, res) => {
  const pageId = Number(req.params.id);
  db.get('SELECT * FROM doc_pages WHERE id = ? AND project_id = ?', [pageId, req.project.id], (err, page) => {
    if (err || !page) return res.status(404).send('Seite nicht gefunden');
    db.all('SELECT id, title, slug FROM doc_pages WHERE project_id = ? AND id != ? ORDER BY title', [req.project.id, pageId], (err2, pages) => {
      if (err2) return res.status(500).send('Database error');
      res.render('admin-doc-form', { project: req.project, page, parentPages: pages || [], projectAdmin: req.projectAdmin || {} });
    });
  });
});

app.post('/admin/project/:slug/docs/speichern', requireProjectPermission('manage_docs'), contentLimiter, (req, res) => {
  const pageId = req.body.id ? Number(req.body.id) : null;
  const title = sanitize((req.body.title || '').trim());
  const slugInput = sanitize((req.body.slug || '').trim()).toLowerCase();
  const body = sanitizeDocContent(req.body.body || '');
  const excerpt = sanitize((req.body.excerpt || '').trim());
  const parentId = req.body.parent_id ? Number(req.body.parent_id) : null;
  const published = req.body.published === '1' ? 1 : 0;
  const slug = slugifyDocTitle(slugInput || title);

  if (!title) {
    req.session.flash = { type: 'danger', text: 'Titel ist erforderlich.' };
    return res.redirect(pageId ? `/admin/project/${req.project.slug}/docs/${pageId}/bearbeiten` : `/admin/project/${req.project.slug}/docs/neu`);
  }

  const savePage = (finalSlug, attempt = 0, positionForSave = 0) => {
    const uniqueSlug = attempt > 0 ? `${finalSlug}-${attempt}` : finalSlug;
    const additionalBytes = estimateTextBytes(title) + estimateTextBytes(body) + estimateTextBytes(excerpt) + estimateTextBytes(uniqueSlug);
    rejectIfStorageFull(req.project.id, additionalBytes, req, res, `/admin/project/${req.project.slug}/docs`, () => {
      if (pageId) {
        db.get('SELECT parent_id FROM doc_pages WHERE id = ? AND project_id = ?', [pageId, req.project.id], (loadErr, existing) => {
          if (loadErr) return res.status(500).send('Database error');
          const parentChanged = existing && Number(existing.parent_id || 0) !== Number(parentId || 0);
          const runUpdate = position => {
            const sql = parentChanged
              ? `UPDATE doc_pages SET parent_id = ?, slug = ?, title = ?, body = ?, excerpt = ?, position = ?, published = ?, updated_at = CURRENT_TIMESTAMP
                 WHERE id = ? AND project_id = ?`
              : `UPDATE doc_pages SET parent_id = ?, slug = ?, title = ?, body = ?, excerpt = ?, published = ?, updated_at = CURRENT_TIMESTAMP
                 WHERE id = ? AND project_id = ?`;
            const params = parentChanged
              ? [parentId || null, uniqueSlug, title, body, excerpt, position, published, pageId, req.project.id]
              : [parentId || null, uniqueSlug, title, body, excerpt, published, pageId, req.project.id];
            db.run(sql, params, err => {
              if (err && /UNIQUE/.test(String(err))) {
                if (attempt < 5) return savePage(finalSlug, attempt + 1, position);
                req.session.flash = { type: 'danger', text: 'Slug bereits vergeben.' };
                return res.redirect(`/admin/project/${req.project.slug}/docs/${pageId}/bearbeiten`);
              }
              req.session.flash = { type: err ? 'danger' : 'success', text: err ? 'Speichern fehlgeschlagen.' : 'Dokumentationsseite gespeichert.' };
              res.redirect(`/admin/project/${req.project.slug}/docs`);
            });
          };
          if (parentChanged) {
            return getNextDocPagePosition(req.project.id, parentId, (posErr, nextPos) => {
              if (posErr) return res.status(500).send('Database error');
              runUpdate(nextPos);
            });
          }
          runUpdate(null);
        });
        return;
      }
      getNextDocPagePosition(req.project.id, parentId, (posErr, nextPos) => {
        if (posErr) return res.status(500).send('Database error');
        db.run(`INSERT INTO doc_pages (project_id, parent_id, slug, title, body, excerpt, position, published, author_id)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [req.project.id, parentId || null, uniqueSlug, title, body, excerpt, nextPos, published, req.session.user.id],
        function (err) {
          if (err && /UNIQUE/.test(String(err))) {
            if (attempt < 5) return savePage(finalSlug, attempt + 1, nextPos);
            req.session.flash = { type: 'danger', text: 'Slug bereits vergeben.' };
            return res.redirect(`/admin/project/${req.project.slug}/docs/neu`);
          }
          req.session.flash = { type: err ? 'danger' : 'success', text: err ? 'Speichern fehlgeschlagen.' : 'Dokumentationsseite erstellt.' };
          res.redirect(`/admin/project/${req.project.slug}/docs`);
        });
      });
    });
  };

  savePage(slug);
});

app.post('/admin/project/:slug/docs/reorder', requireProjectPermission('manage_docs'), (req, res) => {
  if (!docsFeatureEnabled(req.project)) {
    return res.status(400).json({ success: false, error: 'Dokumentation ist nicht aktiviert.' });
  }
  const order = req.body.order;
  const parentId = req.body.parent_id === undefined || req.body.parent_id === null || req.body.parent_id === ''
    ? null
    : parseInt(req.body.parent_id, 10);
  if (typeof order !== 'string' || !order.trim()) return res.status(400).json({ success: false, error: 'Missing order' });
  const docIds = order.split(',').map(id => parseInt(id, 10)).filter(id => Number.isInteger(id) && id > 0);
  if (docIds.length === 0) return res.status(400).json({ success: false, error: 'Invalid order' });
  const parentClause = parentId ? 'parent_id = ?' : 'parent_id IS NULL';
  const parentParams = parentId ? [parentId] : [];
  db.all(`SELECT id FROM doc_pages WHERE project_id = ? AND ${parentClause}`, [req.project.id, ...parentParams], (err, rows) => {
    if (err) return res.status(500).json({ success: false, error: 'Database error' });
    const allowedIds = new Set((rows || []).map(r => r.id));
    if (!docIds.every(id => allowedIds.has(id))) {
      return res.status(400).json({ success: false, error: 'Invalid page in order' });
    }
    const update = db.prepare('UPDATE doc_pages SET position = ? WHERE id = ? AND project_id = ?');
    docIds.forEach((docId, index) => {
      update.run(index, docId, req.project.id);
    });
    update.finalize(updateErr => {
      if (updateErr) return res.status(500).json({ success: false, error: 'Database error' });
      res.json({ success: true, positions: docIds.map((id, index) => ({ id, position: index })) });
    });
  });
});

app.post('/admin/project/:slug/docs/:id/delete', requireProjectPermission('manage_docs'), (req, res) => {
  const pageId = Number(req.params.id);
  db.run('DELETE FROM doc_pages WHERE id = ? AND project_id = ?', [pageId, req.project.id], err => {
    req.session.flash = { type: err ? 'danger' : 'success', text: err ? 'Löschen fehlgeschlagen.' : 'Seite gelöscht.' };
    res.redirect(`/admin/project/${req.project.slug}/docs`);
  });
});

app.get('/admin/project/:slug/einsatzberichte', requireProjectPermissionAny(['manage_einsatzberichte', 'create_einsatzberichte']), (req, res) => {
  if (!operationReportsFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Einsatzberichte sind nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  operationReportsFeatureAvailable(req.project, (availErr, featureAvailable) => {
    if (availErr) return res.status(500).send('Database error');
    sessionCanAuthorEinsatzberichte(req, req.project, (authorErr, canCreate) => {
      if (authorErr) return res.status(500).send('Database error');
      const pa = req.projectAdmin || {};
      const canManage = !!(pa.isOwner || pa.manage_einsatzberichte);
      const publicEinsatzPath = req.project.custom_domain
        ? `https://${req.project.custom_domain}/einsatzberichte`
        : `/forum/${req.project.slug}/einsatzberichte`;
      db.all(`SELECT op.*, u.name AS author_name, u.email AS author_email
        FROM operation_reports op
        LEFT JOIN users u ON u.id = op.author_id
        WHERE op.project_id = ?
        ORDER BY COALESCE(op.published_at, op.created_at) DESC`, [req.project.id], (err, reports) => {
        if (err) return res.status(500).send('Database error');
        res.render('admin-project-einsatzberichte', {
          project: req.project,
          reports: withOperationReportAttachmentMeta(reports || []),
          projectAdmin: pa,
          serviceLabels: EINSATZ_SERVICE_LABELS,
          featureAvailable: !!featureAvailable,
          canCreate: !!canCreate,
          canManage,
          publicEinsatzPath
        });
      });
    });
  });
});

app.post('/admin/project/:slug/einsatzberichte/:id/publish', requireProjectPermission('manage_einsatzberichte'), (req, res) => {
  const reportId = Number(req.params.id);
  db.run(`UPDATE operation_reports SET status = 'published', published_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
    WHERE id = ? AND project_id = ?`, [reportId, req.project.id], err => {
    req.session.flash = { type: err ? 'danger' : 'success', text: err ? 'Veröffentlichen fehlgeschlagen.' : 'Einsatzbericht veröffentlicht.' };
    res.redirect(`/admin/project/${req.project.slug}/einsatzberichte`);
  });
});

app.post('/admin/project/:slug/einsatzberichte/:id/archive', requireProjectPermission('manage_einsatzberichte'), (req, res) => {
  const reportId = Number(req.params.id);
  db.run(`UPDATE operation_reports SET status = 'archived', updated_at = CURRENT_TIMESTAMP
    WHERE id = ? AND project_id = ?`, [reportId, req.project.id], err => {
    req.session.flash = { type: err ? 'danger' : 'success', text: err ? 'Archivieren fehlgeschlagen.' : 'Einsatzbericht archiviert.' };
    res.redirect(`/admin/project/${req.project.slug}/einsatzberichte`);
  });
});

app.post('/admin/project/:slug/einsatzberichte/:id/delete', requireProjectPermission('manage_einsatzberichte'), (req, res) => {
  const reportId = Number(req.params.id);
  db.get('SELECT attachments FROM operation_reports WHERE id = ? AND project_id = ?', [reportId, req.project.id], (getErr, report) => {
    if (getErr || !report) {
      req.session.flash = { type: 'danger', text: 'Einsatzbericht nicht gefunden.' };
      return res.redirect(`/admin/project/${req.project.slug}/einsatzberichte`);
    }
    deleteUploadFiles(parseAttachmentsJson(report.attachments));
    db.run('DELETE FROM operation_reports WHERE id = ? AND project_id = ?', [reportId, req.project.id], err => {
      req.session.flash = { type: err ? 'danger' : 'success', text: err ? 'Löschen fehlgeschlagen.' : 'Einsatzbericht gelöscht.' };
      res.redirect(`/admin/project/${req.project.slug}/einsatzberichte`);
    });
  });
});

app.get('/admin/project/:slug/members', requireProjectPermissionAny(['manage_members', 'manage_roles']), (req, res) => {
  const pa = req.projectAdmin || {};
  const isOwner = !!(pa.isOwner || pa.isSystemAdmin);
  const canManageMembers = !!(isOwner || pa.manage_members);
  const canManageRoles = !!(isOwner || pa.manage_roles);
  const vehicleEnabled = vehicleFeatureEnabled(req.project);

  db.all(`SELECT pm.*, u.name, u.email, c.name AS confirmed_by_name
    FROM project_members pm
    JOIN users u ON u.id = pm.user_id
    LEFT JOIN users c ON c.id = pm.confirmed_by
    WHERE pm.project_id = ?
    ORDER BY CASE pm.status WHEN 'pending' THEN 1 WHEN 'confirmed' THEN 2 ELSE 3 END, u.name COLLATE NOCASE`, [req.project.id], (err, members) => {
    if (err) return res.status(500).send('Database error');
    getProjectRoles(req.project.id, (roleErr, roles) => {
      if (roleErr) return res.status(500).send('Database error');
      db.all(`SELECT ur.user_id, ur.id AS assignment_id, r.id AS role_id, r.name AS role_name
        FROM user_roles ur
        JOIN roles r ON r.id = ur.role_id
        WHERE ur.project_id = ?
        ORDER BY r.name COLLATE NOCASE`, [req.project.id], (assignErr, assignments) => {
        if (assignErr) return res.status(500).send('Database error');
        const rolesByUser = {};
        (assignments || []).forEach(row => {
          if (!rolesByUser[row.user_id]) rolesByUser[row.user_id] = [];
          rolesByUser[row.user_id].push(row);
        });
        const enrichedMembers = (members || []).map(member => ({
          ...member,
          roles: rolesByUser[member.user_id] || [],
          contactDisplay: formatMemberContactDisplay(member.email),
          hasEmail: !isSyntheticNoEmail(member.email)
        }));
        res.render('admin-project-members', {
          project: req.project,
          members: enrichedMembers,
          roles: roles || [],
          projectAdmin: pa,
          isOwner,
          canManageMembers,
          canManageRoles,
          vehicleEnabled,
          formatMemberContactDisplay
        });
      });
    });
  });
});

app.post('/admin/project/:slug/members/:userId/confirm', requireProjectPermission('manage_members'), (req, res) => {
  if (!vehicleFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Fahrzeug-Anmeldungen sind nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/members`);
  }
  const userId = Number(req.params.userId);
  db.run(`UPDATE project_members SET status = 'confirmed', confirmed_by = ?, confirmed_at = CURRENT_TIMESTAMP
    WHERE project_id = ? AND user_id = ?`, [req.session.user.id, req.project.id, userId], err => {
    if (err) {
      req.session.flash = { type: 'danger', text: 'Account konnte nicht bestätigt werden.' };
    } else {
      req.session.flash = { type: 'success', text: 'Account wurde für Fahrzeug-Anmeldungen freigeschaltet.' };
    }
    res.redirect(`/admin/project/${req.project.slug}/members`);
  });
});

app.post('/admin/project/:slug/members/:userId/revoke', requireProjectPermission('manage_members'), (req, res) => {
  if (!vehicleFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Fahrzeug-Anmeldungen sind nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}/members`);
  }
  const userId = Number(req.params.userId);
  db.run(`UPDATE project_members SET status = 'pending', confirmed_by = NULL, confirmed_at = NULL
    WHERE project_id = ? AND user_id = ?`, [req.project.id, userId], err => {
    if (err) {
      req.session.flash = { type: 'danger', text: 'Bestätigung konnte nicht zurückgezogen werden.' };
    } else {
      req.session.flash = { type: 'success', text: 'Account-Bestätigung wurde zurückgezogen.' };
    }
    res.redirect(`/admin/project/${req.project.slug}/members`);
  });
});

app.post('/admin/project/:slug/members/:userId/assign-role', requireProjectPermission('manage_roles'), (req, res) => {
  const userId = Number(req.params.userId);
  const roleId = Number(req.body.role_id);
  const redirectUrl = `/admin/project/${req.project.slug}/members`;
  if (!userId || !roleId) {
    req.session.flash = { type: 'danger', text: 'Benutzer und Rolle sind erforderlich.' };
    return res.redirect(redirectUrl);
  }
  db.get('SELECT id, name FROM users WHERE id = ?', [userId], (err, user) => {
    if (err || !user) {
      req.session.flash = { type: 'danger', text: 'Benutzer nicht gefunden.' };
      return res.redirect(redirectUrl);
    }
    ensureProjectMember(req.project.id, userId, memberErr => {
      if (memberErr) console.error('ensureProjectMember for member role assign failed', memberErr);
      assignUserRole(req.project.id, userId, roleId, 'manual', assignErr => {
        if (assignErr) {
          req.session.flash = { type: 'danger', text: 'Rolle konnte nicht zugewiesen werden.' };
        } else {
          req.session.flash = { type: 'success', text: `Rolle an ${user.name} vergeben.` };
        }
        res.redirect(redirectUrl);
      });
    });
  });
});

app.post('/admin/project/:slug/members/:userId/delete', requireProjectOwner, (req, res) => {
  const userId = Number(req.params.userId);
  const redirectUrl = `/admin/project/${req.project.slug}/members`;
  removeUserFromProjectAsOwner(req.project, req.session.user, userId, (err, result) => {
    if (err) {
      const messages = {
        self: 'Du kannst deinen eigenen Account hier nicht löschen.',
        owner_target: 'Der Projektinhaber kann nicht gelöscht werden.',
        admin_target: 'System-Admins können nicht gelöscht werden.',
        not_found: 'Account nicht gefunden.',
        not_member: 'Dieser Account gehört nicht zu diesem Forum.',
        invalid_user: 'Ungültiger Account.',
        forbidden: 'Keine Berechtigung.'
      };
      req.session.flash = { type: 'danger', text: messages[err.message] || 'Account konnte nicht gelöscht werden.' };
      return res.redirect(redirectUrl);
    }
    const name = result.user ? result.user.name : 'Account';
    req.session.flash = {
      type: 'success',
      text: result.deletedAccount
        ? `${name} wurde aus dem Forum entfernt und der Account gelöscht.`
        : `${name} wurde aus diesem Forum entfernt (Account bleibt in anderen Foren bestehen).`
    };
    res.redirect(redirectUrl);
  });
});

app.get('/admin/project/:slug/vehicle-feature-test', requireProjectOwner, (req, res) => {
  res.render('admin-project-vehicle-test', { project: req.project });
});

app.get('/admin/project/:slug/vehicles', requireProjectPermissionAny(['view_vehicles', 'manage_vehicles', 'manage_vehicle_hu']), (req, res) => {
  if (!vehicleFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Fahrzeug-Anmeldungen sind nicht aktiviert.' };
    return res.redirect(`/admin/project/${req.project.slug}`);
  }
  const pa = req.projectAdmin || {};
  const canManageVehicles = !!(pa.isOwner || pa.isSystemAdmin || pa.manage_vehicles);
  const canManageVehicleHu = canManageVehicles || !!pa.manage_vehicle_hu;
  const canViewVehicles = !!(canManageVehicles || canManageVehicleHu || pa.view_vehicles);
  const huDateMode = getVehicleHuDateMode(req.project);
  const companyFilter = String(req.query.company || '').trim();
  const companySort = parseVehicleCompanySort(req.query.company_sort);
  const statusParamProvided = Object.prototype.hasOwnProperty.call(req.query, 'status');
  const statusFilter = statusParamProvided ? parseVehicleStatusFilter(req.query.status) : '';
  const searchQuery = String(req.query.q || '').trim();
  const vehicleUnregisteredPolicy = getVehicleUnregisteredPolicy(req.project);
  const currentAdminStatus = statusParamProvided ? (statusFilter || 'all') : 'all';
  const params = [req.project.id];
  let companyClause = '';
  if (companyFilter) {
    if (companyFilter === '__none__') {
      companyClause = " AND (vr.company_name IS NULL OR TRIM(vr.company_name) = '')";
    } else {
      companyClause = ' AND LOWER(TRIM(vr.company_name)) = LOWER(?)';
      params.push(companyFilter);
    }
  }
  const statusClause = buildVehicleStatusSqlClause(statusFilter, 'vr');
  const searchParts = buildAdminVehiclesSearchClause(searchQuery, 'vr');
  db.all(`SELECT vr.*, u.name AS requester_name, u.email AS requester_email, a.name AS reviewer_name
    FROM vehicle_registrations vr
    LEFT JOIN users u ON u.id = vr.user_id
    LEFT JOIN users a ON a.id = vr.approved_by
    WHERE vr.project_id = ?${companyClause}${statusClause}${searchParts.clause}
    ORDER BY COALESCE(NULLIF(TRIM(vr.company_name), ''), 'zzz'),
      CASE vr.status
        WHEN 'unregister_pending' THEN 1
        WHEN 'pending' THEN 2
        WHEN 'approved' THEN 3
        WHEN 'rejected' THEN 4
        ELSE 5
      END,
      vr.created_at DESC`, [...params, ...searchParts.params], (err, registrations) => {
    if (err) return res.status(500).send('Database error');
    db.all(`SELECT status, COUNT(*) AS count
      FROM vehicle_registrations
      WHERE project_id = ?
      GROUP BY status`, [req.project.id], (statusErr, statusRows) => {
      if (statusErr) return res.status(500).send('Database error');
      const statusSummary = {};
      (statusRows || []).forEach(row => {
        statusSummary[row.status] = row.count;
      });
    db.all(`SELECT
        CASE
          WHEN company_name IS NULL OR TRIM(company_name) = '' THEN '__none__'
          ELSE TRIM(company_name)
        END AS company_key,
        CASE
          WHEN company_name IS NULL OR TRIM(company_name) = '' THEN 'Ohne Firma'
          ELSE TRIM(company_name)
        END AS company_name,
        COUNT(*) AS vehicle_count
      FROM vehicle_registrations
      WHERE project_id = ?
      GROUP BY company_key
      ORDER BY company_name COLLATE NOCASE`, [req.project.id], (companyErr, companyRows) => {
      if (companyErr) return res.status(500).send('Database error');
      const companySummary = (companyRows || []).map(row => ({
        key: row.company_key,
        name: row.company_name,
        count: row.vehicle_count
      }));
      const companyGroups = sortVehicleCompanyGroups(
        groupVehicleRegistrationsByCompany(registrations || []),
        companySort
      );
      loadVehicleTypePresets(req.project.id, (presetErr, vehicleTypePresets) => {
        if (presetErr) return res.status(500).send('Database error');
        loadVehicleRegistrationLogsMap(req.project.id, (registrations || []).map(r => r.id), (logErr, vehicleLogsById) => {
          if (logErr) return res.status(500).send('Database error');
      res.render('admin-project-vehicles', {
        project: req.project,
        registrations: registrations || [],
        companyGroups,
        companySummary,
        companyFilter,
        companySort,
        statusFilter,
        statusParamProvided,
        currentAdminStatus,
        statusSummary,
        vehicleUnregisteredPolicy,
        vehicleTypePresets: vehicleTypePresets || [],
        vehicleLogsById: vehicleLogsById || {},
        searchQuery,
        buildAdminVehiclesQuery: (options = {}) => buildAdminVehiclesQuery(req.project.slug, {
          company: options.company !== undefined ? options.company : companyFilter,
          companySort: options.companySort !== undefined ? options.companySort : companySort,
          status: options.status !== undefined ? options.status : currentAdminStatus,
          q: options.q !== undefined ? options.q : searchQuery
        }),
        projectAdmin: pa,
        canManageVehicles,
        canManageVehicleHu,
        canViewVehicles,
        huDateMode,
        formatHuDueDate,
        getVehicleRegistrationStatusLabel,
        getVehicleStatusBadgeClass,
        getVehicleUnregisteredPolicyLabel
      });
        });
      });
    });
    });
  });
});

app.post('/admin/project/:slug/vehicles/types', requireProjectPermission('manage_vehicles'), (req, res) => {
  if (!vehicleFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Fahrzeug-Anmeldungen sind nicht aktiviert.' };
    return res.redirect(getAdminVehiclesRedirect(req));
  }
  const name = normalizeVehicleTypePresetName(req.body.name || '');
  if (!name) {
    req.session.flash = { type: 'danger', text: 'Bitte einen Fahrzeugtyp angeben (max. 80 Zeichen).' };
    return res.redirect(getAdminVehiclesRedirect(req));
  }
  const additionalBytes = estimateTextBytes(name);
  rejectIfStorageFull(req.project.id, additionalBytes, req, res, getAdminVehiclesRedirect(req), () => {
    db.get(`SELECT COALESCE(MAX(sort_order), 0) AS max_sort
      FROM vehicle_type_presets WHERE project_id = ?`, [req.project.id], (err, row) => {
      if (err) {
        req.session.flash = { type: 'danger', text: 'Fahrzeugtyp konnte nicht gespeichert werden.' };
        return res.redirect(getAdminVehiclesRedirect(req));
      }
      const sortOrder = Number(row && row.max_sort ? row.max_sort : 0) + 1;
      db.run(`INSERT INTO vehicle_type_presets (project_id, name, sort_order) VALUES (?, ?, ?)`,
        [req.project.id, name, sortOrder], err2 => {
          if (err2) {
            if (String(err2.message || '').includes('UNIQUE')) {
              req.session.flash = { type: 'warning', text: 'Dieser Fahrzeugtyp existiert bereits.' };
            } else {
              req.session.flash = { type: 'danger', text: 'Fahrzeugtyp konnte nicht gespeichert werden.' };
            }
          } else {
            req.session.flash = { type: 'success', text: `Fahrzeugtyp „${name}“ hinzugefügt.` };
          }
          res.redirect(getAdminVehiclesRedirect(req));
        });
    });
  });
});

app.post('/admin/project/:slug/vehicles/types/:typeId/delete', requireProjectPermission('manage_vehicles'), (req, res) => {
  if (!vehicleFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Fahrzeug-Anmeldungen sind nicht aktiviert.' };
    return res.redirect(getAdminVehiclesRedirect(req));
  }
  const typeId = Number(req.params.typeId);
  if (!typeId) {
    req.session.flash = { type: 'danger', text: 'Fahrzeugtyp wurde nicht gefunden.' };
    return res.redirect(getAdminVehiclesRedirect(req));
  }
  // Nur die Dropdown-Vorlage entfernen — gespeicherte Fahrzeuganmeldungen behalten ihren Typ.
  db.get('SELECT id, name FROM vehicle_type_presets WHERE id = ? AND project_id = ?',
    [typeId, req.project.id], (err, preset) => {
      if (err || !preset) {
        req.session.flash = { type: 'danger', text: 'Fahrzeugtyp wurde nicht gefunden.' };
        return res.redirect(getAdminVehiclesRedirect(req));
      }
      db.run('DELETE FROM vehicle_type_presets WHERE id = ? AND project_id = ?', [typeId, req.project.id], err2 => {
        if (err2) {
          req.session.flash = { type: 'danger', text: 'Fahrzeugtyp konnte nicht gelöscht werden.' };
        } else {
          req.session.flash = {
            type: 'success',
            text: `Vorlage „${preset.name}“ entfernt. Bestehende Fahrzeuge behalten ihren Typ.`
          };
        }
        res.redirect(getAdminVehiclesRedirect(req));
      });
    });
});

app.post('/admin/project/:slug/vehicles/:id/hu', requireProjectPermissionAny(['manage_vehicle_hu', 'manage_vehicles']), (req, res) => {
  if (!vehicleFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Fahrzeug-Anmeldungen sind nicht aktiviert.' };
    return res.redirect(getAdminVehiclesRedirect(req));
  }
  const registrationId = Number(req.params.id);
  const huDateMode = getVehicleHuDateMode(req.project);
  const normalizedHu = normalizeHuDueDateForProject(req.project, req.body.hu_due_date || '');
  if (normalizedHu === null) {
    req.session.flash = { type: 'danger', text: huDateMode === 'ingame'
      ? 'Ungültiger HU-Eintrag. Bitte max. 80 Zeichen verwenden.'
      : 'Ungültiges HU-Datum. Bitte TT.MM.JJJJ oder das Datumsfeld verwenden.' };
    return res.redirect(getAdminVehiclesRedirect(req));
  }
  db.get('SELECT id, status, hu_due_date FROM vehicle_registrations WHERE id = ? AND project_id = ?', [registrationId, req.project.id], (err, row) => {
    if (err || !row) {
      req.session.flash = { type: 'danger', text: 'Fahrzeuganmeldung wurde nicht gefunden.' };
      return res.redirect(getAdminVehiclesRedirect(req));
    }
    if (row.status !== 'approved') {
      req.session.flash = { type: 'warning', text: 'Die HU kann erst bei freigegebenen Fahrzeugen eingetragen werden.' };
      return res.redirect(getAdminVehiclesRedirect(req));
    }
    const huDueDate = normalizedHu || null;
    const changes = buildVehicleRegistrationChanges(row, { hu_due_date: huDueDate || '' }, ['hu_due_date']);
    const additionalBytes = Math.max(0, estimateTextBytes(huDueDate || '') - estimateTextBytes(row.hu_due_date || ''))
      + estimateVehicleLogBytes(huDueDate ? 'HU-Datum gespeichert' : 'HU-Datum entfernt', changes);
    rejectIfStorageFull(req.project.id, additionalBytes, req, res, getAdminVehiclesRedirect(req), () => {
      db.run('UPDATE vehicle_registrations SET hu_due_date = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND project_id = ?', [huDueDate, registrationId, req.project.id], err2 => {
        if (err2) {
          req.session.flash = { type: 'danger', text: 'HU-Datum konnte nicht gespeichert werden.' };
          return res.redirect(getAdminVehiclesRedirect(req));
        }
        logVehicleRegistrationChange({
          projectId: req.project.id,
          registrationId,
          actorId: req.session.user.id,
          actorSource: 'admin',
          action: 'hu',
          summary: huDueDate ? 'HU-Datum gespeichert' : 'HU-Datum entfernt',
          changes
        }, () => {
          req.session.flash = { type: 'success', text: huDueDate ? 'HU-Datum gespeichert.' : 'HU-Datum entfernt.' };
          res.redirect(getAdminVehiclesRedirect(req));
        });
      });
    });
  });
});

app.post('/admin/project/:slug/vehicles/:id/notes', requireProjectPermissionAny(['manage_vehicle_hu', 'manage_vehicles']), (req, res) => {
  if (!vehicleFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Fahrzeug-Anmeldungen sind nicht aktiviert.' };
    return res.redirect(getAdminVehiclesRedirect(req));
  }
  const registrationId = Number(req.params.id);
  const adminNotes = normalizeAdminVehicleNote(req.body.admin_notes || '');
  db.get('SELECT id, admin_notes FROM vehicle_registrations WHERE id = ? AND project_id = ?', [registrationId, req.project.id], (err, row) => {
    if (err || !row) {
      req.session.flash = { type: 'danger', text: 'Fahrzeuganmeldung wurde nicht gefunden.' };
      return res.redirect(getAdminVehiclesRedirect(req));
    }
    const changes = buildVehicleRegistrationChanges(row, { admin_notes: adminNotes || '' }, ['admin_notes']);
    const additionalBytes = Math.max(0, estimateTextBytes(adminNotes || '') - estimateTextBytes(row.admin_notes || ''))
      + estimateVehicleLogBytes(adminNotes ? 'Interne Bemerkung gespeichert' : 'Interne Bemerkung entfernt', changes);
    rejectIfStorageFull(req.project.id, additionalBytes, req, res, getAdminVehiclesRedirect(req), () => {
      db.run('UPDATE vehicle_registrations SET admin_notes = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND project_id = ?', [adminNotes, registrationId, req.project.id], err2 => {
        if (err2) {
          req.session.flash = { type: 'danger', text: 'Bemerkung konnte nicht gespeichert werden.' };
          return res.redirect(getAdminVehiclesRedirect(req));
        }
        logVehicleRegistrationChange({
          projectId: req.project.id,
          registrationId,
          actorId: req.session.user.id,
          actorSource: 'admin',
          action: 'notes',
          summary: adminNotes ? 'Interne Bemerkung gespeichert' : 'Interne Bemerkung entfernt',
          changes
        }, () => {
          req.session.flash = { type: 'success', text: adminNotes ? 'Bemerkung gespeichert.' : 'Bemerkung entfernt.' };
          res.redirect(getAdminVehiclesRedirect(req));
        });
      });
    });
  });
});

app.post('/admin/project/:slug/vehicles/:id/edit', requireProjectPermission('manage_vehicles'), (req, res) => {
  if (!vehicleFeatureEnabled(req.project)) {
    req.session.flash = { type: 'danger', text: 'Fahrzeug-Anmeldungen sind nicht aktiviert.' };
    return res.redirect(getAdminVehiclesRedirect(req));
  }
  const registrationId = Number(req.params.id);
  const fields = parseVehicleRegistrationFormFields(req.body);
  const validationError = vehicleRegistrationFieldsValidationError(fields);
  if (validationError) {
    req.session.flash = { type: 'danger', text: validationError };
    return res.redirect(getAdminVehiclesRedirect(req));
  }

  db.get(`SELECT id, status, vehicle_type, vehicle_model, license_plate, company_name, notes
    FROM vehicle_registrations WHERE id = ? AND project_id = ?`,
    [registrationId, req.project.id], (err, row) => {
      if (err || !row) {
        req.session.flash = { type: 'danger', text: 'Fahrzeuganmeldung wurde nicht gefunden.' };
        return res.redirect(getAdminVehiclesRedirect(req));
      }
      if (row.status === 'unregistered') {
        req.session.flash = { type: 'danger', text: 'Abgemeldete Fahrzeuge können nicht mehr bearbeitet werden.' };
        return res.redirect(getAdminVehiclesRedirect(req));
      }

      const after = {
        vehicle_type: fields.safeType,
        vehicle_model: fields.safeModel,
        license_plate: fields.safePlate,
        company_name: fields.safeCompany || '',
        notes: fields.safeNotes,
        status: row.status
      };
      const changes = buildVehicleRegistrationChanges(row, after, [
        'vehicle_type', 'vehicle_model', 'license_plate', 'company_name', 'notes'
      ]);
      if (!changes.length) {
        req.session.flash = { type: 'warning', text: 'Keine Änderungen erkannt.' };
        return res.redirect(getAdminVehiclesRedirect(req));
      }

      const additionalBytes = estimateVehicleRegistrationFieldBytes(fields, row)
        + estimateVehicleLogBytes('Prüfer hat Fahrzeugdaten geändert', changes);
      rejectIfStorageFull(req.project.id, additionalBytes, req, res, getAdminVehiclesRedirect(req), () => {
        // Prüfer-Änderungen behalten den aktuellen Status (z. B. bleibt „Angemeldet“ bestätigt).
        db.run(`UPDATE vehicle_registrations
          SET vehicle_type = ?, vehicle_model = ?, license_plate = ?, company_name = ?, notes = ?,
              updated_at = CURRENT_TIMESTAMP
          WHERE id = ? AND project_id = ?`,
          [fields.safeType, fields.safeModel, fields.safePlate, fields.safeCompany || null, fields.safeNotes, registrationId, req.project.id],
          err2 => {
            if (err2) {
              req.session.flash = { type: 'danger', text: 'Fahrzeuganmeldung konnte nicht aktualisiert werden.' };
              return res.redirect(getAdminVehiclesRedirect(req));
            }
            logVehicleRegistrationChange({
              projectId: req.project.id,
              registrationId,
              actorId: req.session.user.id,
              actorSource: 'admin',
              action: 'updated',
              summary: 'Prüfer hat Fahrzeugdaten geändert',
              changes
            }, () => {
              req.session.flash = {
                type: 'success',
                text: row.status === 'approved'
                  ? 'Fahrzeugdaten aktualisiert. Der Status bleibt angemeldet/bestätigt.'
                  : 'Fahrzeugdaten aktualisiert.'
              };
              res.redirect(getAdminVehiclesRedirect(req));
            });
          });
      });
    });
});

function handleVehicleRegistrationAction(req, res, status, successMessage, failureMessage, rejectionReason) {
  const registrationId = Number(req.params.id);
  const sql = status === 'rejected'
    ? 'UPDATE vehicle_registrations SET status = ?, approved_by = ?, rejection_reason = ?, reviewed_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND project_id = ?'
    : 'UPDATE vehicle_registrations SET status = ?, approved_by = ?, reviewed_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND project_id = ?';
  const params = [status, req.session.user.id];
  if (status === 'rejected') {
    params.push(rejectionReason || null);
  }

  db.get('SELECT id, status, rejection_reason FROM vehicle_registrations WHERE id = ? AND project_id = ?', [registrationId, req.project.id], (err, row) => {
    if (err || !row) {
      req.session.flash = { type: 'danger', text: 'Fahrzeuganmeldung wurde nicht gefunden.' };
      return res.redirect(getAdminVehiclesRedirect(req));
    }
    const changes = buildVehicleRegistrationChanges(row, {
      status,
      rejection_reason: status === 'rejected' ? (rejectionReason || '') : ''
    }, ['status', 'rejection_reason']);
    const logBytes = estimateVehicleLogBytes(successMessage, changes);
    rejectIfStorageFull(req.project.id, logBytes, req, res, getAdminVehiclesRedirect(req), () => {
      db.run(sql, [...params, registrationId, req.project.id], err2 => {
        if (err2) {
          req.session.flash = { type: 'danger', text: failureMessage };
          return res.redirect(getAdminVehiclesRedirect(req));
        }
        logVehicleRegistrationChange({
          projectId: req.project.id,
          registrationId,
          actorId: req.session.user.id,
          actorSource: 'admin',
          action: 'status',
          summary: successMessage,
          changes
        }, () => {
          req.session.flash = { type: 'success', text: successMessage };
          res.redirect(getAdminVehiclesRedirect(req));
        });
      });
    });
  });
}

function finalizeVehicleUnregister(req, res, registrationId, messages = {}) {
  const policy = getVehicleUnregisteredPolicy(req.project);
  const successKeep = messages.keep || 'Abmeldung bestätigt. Fahrzeug ist jetzt abgemeldet.';
  const successDelete = messages.delete || 'Abmeldung bestätigt. Fahrzeug wurde aus dem Register entfernt.';
  const failureMessage = messages.failure || 'Abmeldung konnte nicht abgeschlossen werden.';

  if (policy === 'delete') {
    db.serialize(() => {
      db.run('DELETE FROM vehicle_registration_logs WHERE registration_id = ? AND project_id = ?', [registrationId, req.project.id]);
      db.run('DELETE FROM vehicle_registrations WHERE id = ? AND project_id = ?', [registrationId, req.project.id], err => {
        if (err) {
          req.session.flash = { type: 'danger', text: failureMessage };
        } else {
          req.session.flash = { type: 'success', text: successDelete };
        }
        res.redirect(getAdminVehiclesRedirect(req));
      });
    });
    return;
  }

  const changes = [{
    field: 'status',
    label: 'Status',
    from: displayVehicleLogValue('status', 'approved'),
    to: displayVehicleLogValue('status', 'unregistered')
  }];
  const logBytes = estimateVehicleLogBytes(successKeep, changes);
  rejectIfStorageFull(req.project.id, logBytes, req, res, getAdminVehiclesRedirect(req), () => {
    const sql = 'UPDATE vehicle_registrations SET status = ?, approved_by = ?, reviewed_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND project_id = ?';
    db.run(sql, ['unregistered', req.session.user.id, registrationId, req.project.id], err => {
      if (err) {
        req.session.flash = { type: 'danger', text: failureMessage };
        return res.redirect(getAdminVehiclesRedirect(req));
      }
      logVehicleRegistrationChange({
        projectId: req.project.id,
        registrationId,
        actorId: req.session.user.id,
        actorSource: 'admin',
        action: 'unregistered',
        summary: successKeep,
        changes
      }, () => {
        req.session.flash = { type: 'success', text: successKeep };
        res.redirect(getAdminVehiclesRedirect(req));
      });
    });
  });
}

app.post('/admin/project/:slug/vehicles/:id/approve', requireProjectPermission('manage_vehicles'), (req, res) => {
  handleVehicleRegistrationAction(req, res, 'approved', 'Fahrzeuganmeldung angenommen.', 'Fahrzeuganmeldung konnte nicht angenommen werden.');
});

app.post('/admin/project/:slug/vehicles/:id/reject', requireProjectPermission('manage_vehicles'), (req, res) => {
  handleVehicleRegistrationAction(req, res, 'rejected', 'Fahrzeuganmeldung abgelehnt.', 'Fahrzeuganmeldung konnte nicht abgelehnt werden.', sanitize(req.body.rejection_reason || ''));
});

app.post('/admin/project/:slug/vehicles/:id/unregister', requireProjectPermission('manage_vehicles'), (req, res) => {
  const registrationId = Number(req.params.id);
  db.get('SELECT id, status FROM vehicle_registrations WHERE id = ? AND project_id = ?', [registrationId, req.project.id], (err, row) => {
    if (err || !row) {
      req.session.flash = { type: 'danger', text: 'Fahrzeuganmeldung wurde nicht gefunden.' };
      return res.redirect(getAdminVehiclesRedirect(req));
    }
    if (row.status !== 'approved') {
      req.session.flash = { type: 'danger', text: 'Nur angemeldete Fahrzeuge können abgemeldet werden.' };
      return res.redirect(getAdminVehiclesRedirect(req));
    }
    finalizeVehicleUnregister(req, res, registrationId, {
      keep: 'Fahrzeug wurde abgemeldet.',
      delete: 'Fahrzeug wurde aus dem Register entfernt.',
      failure: 'Fahrzeug konnte nicht abgemeldet werden.'
    });
  });
});

app.post('/admin/project/:slug/vehicles/:id/confirm-unregister', requireProjectPermission('manage_vehicles'), (req, res) => {
  const registrationId = Number(req.params.id);
  db.get('SELECT id, status FROM vehicle_registrations WHERE id = ? AND project_id = ?', [registrationId, req.project.id], (err, row) => {
    if (err || !row) {
      req.session.flash = { type: 'danger', text: 'Fahrzeuganmeldung wurde nicht gefunden.' };
      return res.redirect(getAdminVehiclesRedirect(req));
    }
    if (row.status !== 'unregister_pending') {
      req.session.flash = { type: 'danger', text: 'Diese Abmeldung wartet nicht auf Bestätigung.' };
      return res.redirect(getAdminVehiclesRedirect(req));
    }
    finalizeVehicleUnregister(req, res, registrationId);
  });
});

app.post('/admin/project/:slug/vehicles/:id/reject-unregister', requireProjectPermission('manage_vehicles'), (req, res) => {
  const registrationId = Number(req.params.id);
  db.get('SELECT id, status FROM vehicle_registrations WHERE id = ? AND project_id = ?', [registrationId, req.project.id], (err, row) => {
    if (err || !row) {
      req.session.flash = { type: 'danger', text: 'Fahrzeuganmeldung wurde nicht gefunden.' };
      return res.redirect(getAdminVehiclesRedirect(req));
    }
    if (row.status !== 'unregister_pending') {
      req.session.flash = { type: 'danger', text: 'Diese Abmeldung wartet nicht auf Bestätigung.' };
      return res.redirect(getAdminVehiclesRedirect(req));
    }
    handleVehicleRegistrationAction(req, res, 'approved', 'Abmeldungsantrag abgelehnt. Fahrzeug bleibt angemeldet.', 'Abmeldungsantrag konnte nicht abgelehnt werden.');
  });
});

app.post('/admin/project/:slug/vehicles/:id/delete', requireProjectPermission('manage_vehicles'), (req, res) => {
  const registrationId = Number(req.params.id);
  db.serialize(() => {
    db.run('DELETE FROM vehicle_registration_logs WHERE registration_id = ? AND project_id = ?', [registrationId, req.project.id]);
    db.run('DELETE FROM vehicle_registrations WHERE id = ? AND project_id = ?', [registrationId, req.project.id], err => {
      if (err) {
        req.session.flash = { type: 'danger', text: 'Fahrzeuganmeldung konnte nicht gelöscht werden.' };
      } else {
        req.session.flash = { type: 'success', text: 'Fahrzeuganmeldung gelöscht.' };
      }
      res.redirect(getAdminVehiclesRedirect(req));
    });
  });
});

app.get('/admin/project/:slug/roles', requireProjectPermission('manage_roles'), (req, res) => {
  getProjectRoles(req.project.id, (err, roles) => {
    if (err) return res.status(500).send('Database error');
    db.all(`SELECT ur.id AS assignment_id, ur.user_id, ur.role_id, ur.source, u.name AS user_name, u.email AS user_email, r.name AS role_name
      FROM user_roles ur
      JOIN users u ON u.id = ur.user_id
      JOIN roles r ON r.id = ur.role_id
      WHERE ur.project_id = ?
      ORDER BY u.name`, req.project.id, (err2, assignments) => {
      if (err2) return res.status(500).send('Database error');
      db.all(`SELECT u.id, u.name, u.email
        FROM project_members pm
        JOIN users u ON u.id = pm.user_id
        WHERE pm.project_id = ?
        ORDER BY u.name COLLATE NOCASE`, [req.project.id], (memberErr, members) => {
        if (memberErr) return res.status(500).send('Database error');
        const roleList = roles || [];
        const requestedRoleId = Number(req.query.role || 0);
        const selectedRole = roleList.find(role => Number(role.id) === requestedRoleId)
          || roleList[0]
          || null;
        res.render('admin-project-roles', {
          project: req.project,
          roles: roleList,
          selectedRole,
          assignments,
          members: members || [],
          permissions: PROJECT_PERMISSIONS,
          projectAdmin: req.projectAdmin || {},
          formatMemberContactDisplay,
          isSyntheticNoEmail
        });
      });
    });
  });
});

app.get('/admin/project/:slug/notifications', requireProjectOwner, (req, res) => {
  res.render('admin-project-notifications', { project: req.project });
});

app.post('/admin/project/:slug/notifications', requireProjectOwner, (req, res) => {
  const notifyOwnerOnNewReport = req.body.notify_owner_on_new_report ? 1 : 0;
  const notifyReporterOnReportReply = req.body.notify_reporter_on_report_reply ? 1 : 0;
  const notifyOwnerOnNewTicket = req.body.notify_owner_on_new_ticket ? 1 : 0;
  const notifyReporterOnTicketResponse = req.body.notify_reporter_on_ticket_response ? 1 : 0;

  db.run(
    'UPDATE projects SET notify_owner_on_new_report = ?, notify_reporter_on_report_reply = ?, notify_owner_on_new_ticket = ?, notify_reporter_on_ticket_response = ? WHERE id = ?',
    [notifyOwnerOnNewReport, notifyReporterOnReportReply, notifyOwnerOnNewTicket, notifyReporterOnTicketResponse, req.project.id],
    (err) => {
      if (err) {
        req.session.flash = { type: 'danger', text: 'Benachrichtigungen konnten nicht gespeichert werden.' };
      } else {
        req.session.flash = { type: 'success', text: 'Benachrichtigungseinstellungen gespeichert.' };
      }
      res.redirect(`/admin/project/${req.project.slug}/notifications`);
    }
  );
});

app.post('/admin/project/:slug/roles/new', requireProjectPermission('manage_roles'), (req, res) => {
  const { name, permissions } = req.body;
  const safeName = String(name || '').trim();
  if (!safeName) {
    req.session.flash = { type: 'danger', text: 'Rollenname ist erforderlich.' };
    return res.redirect(`/admin/project/${req.project.slug}/roles`);
  }
  const permissionList = Array.isArray(permissions) ? permissions.join(',') : (permissions || '');
  db.run('INSERT INTO roles (project_id, name, permissions) VALUES (?, ?, ?)', [req.project.id, safeName, permissionList], function insertRole(err) {
    if (err) {
      req.session.flash = { type: 'danger', text: 'Rolle konnte nicht erstellt werden. Name möglicherweise bereits vorhanden.' };
      return res.redirect(`/admin/project/${req.project.slug}/roles`);
    }
    req.session.flash = { type: 'success', text: `Rolle „${safeName}“ wurde erstellt. Du kannst jetzt die Rechte bearbeiten.` };
    res.redirect(`/admin/project/${req.project.slug}/roles?role=${this.lastID}`);
  });
});

app.post('/admin/project/:slug/roles/:id/update', requireProjectPermission('manage_roles'), (req, res) => {
  const { name, permissions } = req.body;
  const roleId = Number(req.params.id);
  const safeName = String(name || '').trim();
  const permissionList = Array.isArray(permissions) ? permissions.join(',') : (permissions || '');
  if (!roleId || !safeName) {
    req.session.flash = { type: 'danger', text: 'Rollenname ist erforderlich.' };
    return res.redirect(`/admin/project/${req.project.slug}/roles${roleId ? `?role=${roleId}` : ''}`);
  }
  db.run('UPDATE roles SET name = ?, permissions = ? WHERE id = ? AND project_id = ?', [safeName, permissionList, roleId, req.project.id], err => {
    if (err) {
      req.session.flash = { type: 'danger', text: 'Rolle konnte nicht aktualisiert werden.' };
    } else {
      req.session.flash = { type: 'success', text: 'Rolle wurde aktualisiert.' };
    }
    res.redirect(`/admin/project/${req.project.slug}/roles?role=${roleId}`);
  });
});

app.post('/admin/project/:slug/roles/:id/delete', requireProjectPermission('manage_roles'), (req, res) => {
  const roleId = Number(req.params.id);
  db.run('DELETE FROM user_roles WHERE role_id = ? AND project_id = ?', [roleId, req.project.id], err => {
    if (err) console.error(err);
    db.run('DELETE FROM roles WHERE id = ? AND project_id = ?', [roleId, req.project.id], err2 => {
      if (err2) {
        req.session.flash = { type: 'danger', text: 'Rolle konnte nicht gelöscht werden.' };
      } else {
        req.session.flash = { type: 'success', text: 'Rolle wurde gelöscht.' };
      }
      res.redirect(`/admin/project/${req.project.slug}/roles`);
    });
  });
});

app.post('/admin/project/:slug/roles/assign', requireProjectPermission('manage_roles'), (req, res) => {
  const { user_email, user_id, role_id } = req.body;
  const normalizedRoleId = Number(role_id);
  const redirectUrl = `/admin/project/${req.project.slug}/roles`;
  if (!normalizedRoleId) {
    req.session.flash = { type: 'danger', text: 'Bitte wähle eine Rolle.' };
    return res.redirect(redirectUrl);
  }

  const finishAssign = user => {
    if (!user) {
      req.session.flash = { type: 'danger', text: 'Benutzer nicht gefunden.' };
      return res.redirect(redirectUrl);
    }
    ensureProjectMember(req.project.id, user.id, memberErr => {
      if (memberErr) console.error('ensureProjectMember for role assign failed', memberErr);
      assignUserRole(req.project.id, user.id, normalizedRoleId, 'manual', err2 => {
        if (err2) {
          req.session.flash = { type: 'danger', text: 'Rolle konnte nicht zugewiesen werden.' };
        } else {
          req.session.flash = { type: 'success', text: `Rolle erfolgreich an ${user.name} vergeben.` };
        }
        res.redirect(redirectUrl);
      });
    });
  };

  const selectedUserId = Number(user_id);
  if (selectedUserId) {
    return db.get('SELECT * FROM users WHERE id = ?', [selectedUserId], (err, user) => {
      if (err) {
        req.session.flash = { type: 'danger', text: 'Benutzer nicht gefunden.' };
        return res.redirect(redirectUrl);
      }
      finishAssign(user);
    });
  }

  const identifier = String(user_email || '').trim();
  if (!identifier) {
    req.session.flash = { type: 'danger', text: 'Benutzername oder E-Mail und Rolle sind erforderlich.' };
    return res.redirect(redirectUrl);
  }
  findUserByLoginIdentifier(identifier, (err, user) => {
    if (err) {
      req.session.flash = { type: 'danger', text: 'Benutzer nicht gefunden.' };
      return res.redirect(redirectUrl);
    }
    finishAssign(user);
  });
});

app.post('/admin/project/:slug/roles/remove', requireProjectPermission('manage_roles'), (req, res) => {
  const { assignment_id } = req.body;
  const fallback = `/admin/project/${req.project.slug}/roles`;
  const redirectUrl = safeRedirectPath(req.body.returnTo, fallback);
  db.get('SELECT * FROM user_roles WHERE id = ? AND project_id = ?', [assignment_id, req.project.id], (err, assignment) => {
    if (err || !assignment) {
      req.session.flash = { type: 'danger', text: 'Zuweisung nicht gefunden.' };
      return res.redirect(redirectUrl);
    }
    db.run('DELETE FROM user_roles WHERE id = ?', assignment_id, err2 => {
      if (err2) {
        req.session.flash = { type: 'danger', text: 'Zuweisung konnte nicht entfernt werden.' };
      } else {
        req.session.flash = { type: 'success', text: 'Rolle wurde entfernt.' };
      }
      res.redirect(redirectUrl);
    });
  });
});

app.get('/discord/connect', requireAuth, (req, res) => {
  res.render('discord-connect', { user: req.session.user, oauthUrl: buildDiscordOAuthUrl(req) });
});

app.get('/admin/project/:slug/categories', requireProjectPermission('manage_categories'), (req, res) => {
  db.all('SELECT c.* FROM categories c WHERE c.project_id = ? ORDER BY COALESCE(c.parent_id, 0), c.position, c.created_at', req.project.id, (err, categories) => {
    if (err) return res.status(500).send('Database error');
    const categoryTree = buildCategoryTree(categories || []);
    const topLevel = categoryTree[0] || [];
    db.all(`SELECT t.id, t.title, t.is_pinned, t.write_mode, t.updated_at, t.category_id,
      c.title AS category_title, c.slug AS category_slug,
      (SELECT COUNT(*) FROM posts p WHERE p.thread_id = t.id) AS reply_count,
      u.name AS author_name
      FROM threads t
      JOIN categories c ON c.id = t.category_id
      LEFT JOIN users u ON u.id = t.user_id
      WHERE c.project_id = ?
      ORDER BY c.title COLLATE NOCASE, t.is_pinned DESC, t.updated_at DESC`, [req.project.id], (threadErr, threads) => {
      if (threadErr) return res.status(500).send('Database error');
      res.render('admin-project-categories', {
        project: req.project,
        categories: categories || [],
        categoryTree,
        topLevel,
        threads: threads || [],
        projectAdmin: req.projectAdmin || {}
      });
    });
  });
});

app.post('/admin/project/:slug/categories/reorder', requireProjectPermission('manage_categories'), (req, res) => {
  const order = req.body.order;
  const parentId = req.body.parent_id === undefined || req.body.parent_id === null || req.body.parent_id === ''
    ? null
    : parseInt(req.body.parent_id, 10);
  if (typeof order !== 'string' || !order.trim()) return res.status(400).send('Missing order');
  const categoryIds = order.split(',').map(id => parseInt(id, 10)).filter(id => Number.isInteger(id) && id > 0);
  if (categoryIds.length === 0) return res.status(400).send('Invalid order');
  const parentClause = parentId ? 'parent_id = ?' : 'parent_id IS NULL';
  const parentParams = parentId ? [parentId] : [];
  db.all(`SELECT id FROM categories WHERE project_id = ? AND ${parentClause}`, [req.project.id, ...parentParams], (err, rows) => {
    if (err) return res.status(500).send('Database error');
    const allowedIds = new Set((rows || []).map(r => r.id));
    if (!categoryIds.every(id => allowedIds.has(id))) return res.status(400).send('Invalid category in order');
    const update = db.prepare('UPDATE categories SET position = ? WHERE id = ? AND project_id = ?');
    categoryIds.forEach((categoryId, index) => {
      update.run(index + 1, categoryId, req.project.id);
    });
    update.finalize(updateErr => {
      if (updateErr) return res.status(500).send('Database error');
      res.json({ success: true });
    });
  });
});

app.get('/admin/project/:slug/bans', requireProjectPermission('manage_bans'), (req, res) => {
  db.all(`SELECT b.*, u.name AS user_name, u.email AS user_email, bby.name AS banned_by_name,
      (SELECT COUNT(*) FROM moderation_log ml WHERE ml.project_id = b.project_id AND ml.user_id = b.user_id AND ml.action = 'warning') AS warning_count
    FROM bans b
    LEFT JOIN users u ON u.id = b.user_id
    LEFT JOIN users bby ON bby.id = b.banned_by
    WHERE b.project_id = ?
      AND (b.expires_at IS NULL OR b.expires_at > CURRENT_TIMESTAMP)
    ORDER BY b.banned_at DESC`, req.project.id, (err, bans) => {
    if (err) return res.status(500).send('Database error');
    db.all(`SELECT ml.*, u.name AS user_name, u.email AS user_email, actor.name AS actor_name
      FROM moderation_log ml
      LEFT JOIN users u ON u.id = ml.user_id
      LEFT JOIN users actor ON actor.id = ml.actor_id
      WHERE ml.project_id = ?
      ORDER BY ml.created_at DESC
      LIMIT 80`, [req.project.id], (logErr, logRows) => {
      if (logErr) return res.status(500).send('Database error');
      const bansView = (bans || []).map(ban => ({
        ...ban,
        duration_label: BAN_DURATION_LABELS[ban.duration] || (ban.expires_at ? 'befristet' : 'Dauerhaft')
      }));
      const log = (logRows || []).map(item => ({
        ...item,
        action_label: MOD_ACTION_LABELS[item.action] || item.action,
        duration_label: item.duration ? (BAN_DURATION_LABELS[item.duration] || item.duration) : '—'
      }));
      res.render('admin-project-bans', {
        project: req.project,
        bans: bansView,
        log,
        projectAdmin: req.projectAdmin || {}
      });
    });
  });
});

app.get('/admin/project/:slug/reports', requireProjectPermission('manage_reports'), (req, res) => {
  db.all(`SELECT r.*, u.name AS reporter_name, ur.name AS reviewer_name
    FROM reports r
    LEFT JOIN users u ON u.id = r.reporter_id
    LEFT JOIN users ur ON ur.id = r.reviewed_by
    WHERE r.project_id = ?
    ORDER BY r.created_at DESC`, req.project.id, (err, reports) => {
    if (err) return res.status(500).send('Database error');
    reports = (reports || []).map(report => {
      return {
        ...report,
        attachments: report.attachments ? JSON.parse(report.attachments) : []
      };
    });
    res.render('admin-project-reports', { project: req.project, reports, projectAdmin: req.projectAdmin || {} });
  });
});

app.post('/admin/project/:slug/reports/:id/resolve', requireProjectPermission('manage_reports'), (req, res) => {
  db.run('UPDATE reports SET status = ?, reviewed_by = ?, reviewed_at = CURRENT_TIMESTAMP WHERE id = ? AND project_id = ?', ['closed', req.session.user.id, req.params.id, req.project.id], err => {
    if (err) {
      req.session.flash = { type: 'danger', text: 'Meldung konnte nicht bearbeitet werden.' };
    } else {
      req.session.flash = { type: 'success', text: 'Meldung als bearbeitet markiert.' };
    }
    res.redirect(`/admin/project/${req.project.slug}/reports`);
  });
});

app.post('/admin/project/:slug/reports/:id/reopen', requireProjectPermission('manage_reports'), (req, res) => {
  db.run('UPDATE reports SET status = ? WHERE id = ? AND project_id = ?', ['open', req.params.id, req.project.id], err => {
    if (err) {
      req.session.flash = { type: 'danger', text: 'Meldung konnte nicht wieder geöffnet werden.' };
    } else {
      req.session.flash = { type: 'success', text: 'Meldung wurde wieder geöffnet.' };
    }
    res.redirect(`/admin/project/${req.project.slug}/reports`);
  });
});

app.post('/admin/project/:slug/reports/:id/delete', requireProjectPermission('manage_reports'), (req, res) => {
  const reportId = Number(req.params.id);
  db.run('DELETE FROM report_messages WHERE report_id = ?', reportId, err => {
    if (err) {
      console.error('Failed to delete report messages', err);
    }
    db.run('DELETE FROM reports WHERE id = ? AND project_id = ?', [reportId, req.project.id], err2 => {
      if (err2) {
        req.session.flash = { type: 'danger', text: 'Meldung konnte nicht gelöscht werden.' };
      } else {
        req.session.flash = { type: 'success', text: 'Meldung wurde gelöscht.' };
      }
      res.redirect(`/admin/project/${req.project.slug}/reports`);
    });
  });
});

app.get('/admin/project/:slug/reports/:id', requireProjectPermission('manage_reports'), (req, res) => {
  const reportId = Number(req.params.id);
  db.get(`SELECT r.*, u.name AS reporter_name, p.name AS project_name, p.slug AS project_slug
    FROM reports r
    LEFT JOIN users u ON u.id = r.reporter_id
    LEFT JOIN projects p ON p.id = r.project_id
    WHERE r.id = ? AND r.project_id = ?`, [reportId, req.project.id], (err, report) => {
    if (err || !report) return res.status(404).send('Meldung nicht gefunden');
    db.all(`SELECT m.*, u.name AS author FROM report_messages m
      LEFT JOIN users u ON u.id = m.user_id
      WHERE m.report_id = ? ORDER BY m.created_at`, reportId, (err2, messages) => {
      if (err2) return res.status(500).send('Database error');
      res.render('admin-project-report-detail', { project: req.project, report, messages: messages || [] });
    });
  });
});

app.post('/admin/project/:slug/reports/:id/comment', requireProjectPermission('manage_reports'), (req, res) => {
  const reportId = Number(req.params.id);
  const { content } = req.body;
  if (!content) {
    req.session.flash = { type: 'danger', text: 'Antwort kann nicht leer sein.' };
    return res.redirect(`/admin/project/${req.project.slug}/reports/${reportId}`);
  }
  db.get('SELECT * FROM reports WHERE id = ? AND project_id = ?', [reportId, req.project.id], (err, report) => {
    if (err || !report) return res.status(404).send('Meldung nicht gefunden');
    db.run('INSERT INTO report_messages (report_id, user_id, content) VALUES (?, ?, ?)', [reportId, req.session.user.id, sanitize(content)], err2 => {
      if (err2) return res.status(500).send('Database error');
      req.session.flash = { type: 'success', text: 'Antwort wurde gespeichert.' };
      res.redirect(`/admin/project/${req.project.slug}/reports/${reportId}`);
    });
  });
});

app.post('/admin/project/:slug/reports/:reportId/messages/:messageId/delete', requireProjectPermission('manage_reports'), (req, res) => {
  const reportId = Number(req.params.reportId);
  const messageId = Number(req.params.messageId);
  db.get('SELECT id FROM reports WHERE id = ? AND project_id = ?', [reportId, req.project.id], (err, report) => {
    if (err || !report) return res.status(404).send('Meldung nicht gefunden');
    db.run('DELETE FROM report_messages WHERE id = ? AND report_id = ?', [messageId, reportId], err2 => {
      if (err2) {
        req.session.flash = { type: 'danger', text: 'Nachricht konnte nicht gelöscht werden.' };
      } else {
        req.session.flash = { type: 'success', text: 'Nachricht wurde gelöscht.' };
      }
      res.redirect(`/admin/project/${req.project.slug}/reports/${reportId}`);
    });
  });
});

app.post('/report/:reportId/messages/:messageId/delete', requireAuth, (req, res) => {
  const reportId = Number(req.params.reportId);
  const messageId = Number(req.params.messageId);
  db.get('SELECT * FROM reports WHERE id = ?', [reportId], (err, report) => {
    if (err || !report) return res.status(404).send('Meldung nicht gefunden');
    userHasProjectPermission(req.session.user.id, report.project_id, 'manage_reports', (permErr, canManageReports) => {
      if (permErr) return res.status(500).send('Fehler beim Berechtigungscheck');
      if (!canManageReports) return res.status(403).send('Keine Berechtigung, Nachrichten zu löschen.');
      db.run('DELETE FROM report_messages WHERE id = ? AND report_id = ?', [messageId, reportId], err2 => {
        if (err2) {
          req.session.flash = { type: 'danger', text: 'Nachricht konnte nicht gelöscht werden.' };
        } else {
          req.session.flash = { type: 'success', text: 'Nachricht wurde gelöscht.' };
        }
        res.redirect(`/report/${reportId}`);
      });
    });
  });
});

app.get('/admin/project/:slug/tickets', requireProjectPermission('manage_tickets'), (req, res) => {
  db.all('SELECT t.* FROM tickets t WHERE t.project_id = ? ORDER BY t.created_at DESC', req.project.id, (err, tickets) => {
    if (err) return res.status(500).send('Database error');
    const isOwner = req.project.owner_id === req.session.user.id;
    res.render('admin-project-tickets', { project: req.project, tickets: tickets || [], isOwner });
  });
});

app.post('/admin/project/:slug/tickets/new', requireProjectPermission('manage_tickets'), (req, res) => {
  const { subject, message } = req.body;
  if (!subject || !message) {
    req.session.flash = { type: 'danger', text: 'Betreff und Nachricht sind erforderlich.' };
    return res.redirect(`/admin/project/${req.project.slug}/tickets`);
  }
  db.run('INSERT INTO tickets (project_id, user_id, subject, message, status) VALUES (?, ?, ?, ?, ?)', [req.project.id, req.session.user.id, sanitize(subject.trim()), sanitize(message.trim()), 'open'], err => {
    if (err) {
      req.session.flash = { type: 'danger', text: 'Ticket konnte nicht erstellt werden.' };
      return res.redirect(`/admin/project/${req.project.slug}/tickets`);
    }
    req.session.flash = { type: 'success', text: 'Ticket wurde erstellt.' };
    res.redirect(`/admin/project/${req.project.slug}/tickets`);
  });
});

app.get('/admin/project/:slug/category/:id/edit', requireProjectPermission('manage_categories'), (req, res) => {
  db.get('SELECT * FROM categories WHERE id = ? AND project_id = ?', [req.params.id, req.project.id], (err, category) => {
    if (err || !category) return res.status(404).send('Kategorie nicht gefunden');
    db.all('SELECT id, title, slug FROM categories WHERE project_id = ? AND (parent_id IS NULL OR parent_id = 0) AND id != ? ORDER BY position, created_at', [req.project.id, category.id], (err2, parentOptions) => {
      if (err2) return res.status(500).send('Database error');
      res.render('admin-project-category-edit', {
        project: req.project,
        category,
        parentOptions: parentOptions || [],
        projectAdmin: req.projectAdmin || {}
      });
    });
  });
});

app.post('/admin/project/:slug/category/:id/update', requireProjectPermission('manage_categories'), (req, res) => {
  const { title, slug, description, write_mode } = req.body;
  if (!title || !slug) {
    req.session.flash = { type: 'danger', text: 'Kategorie-Titel und Slug sind erforderlich.' };
    return res.redirect(`/admin/project/${req.project.slug}/categories`);
  }
  const safeSlug = slug.trim().toLowerCase().replace(/[^a-z0-9-]/g, '-');
  const safeWriteMode = parseCategoryWriteMode(req.body);
  db.run('UPDATE categories SET title = ?, slug = ?, description = ?, write_mode = ? WHERE id = ? AND project_id = ?', [sanitize(title), safeSlug, sanitize(description), safeWriteMode, req.params.id, req.project.id], function (err) {
    if (err) {
      req.session.flash = { type: 'danger', text: 'Kategorie konnte nicht aktualisiert werden. Slug möglicherweise schon vergeben.' };
    } else {
      req.session.flash = { type: 'success', text: 'Kategorie wurde aktualisiert.' };
    }
    res.redirect(`/admin/project/${req.project.slug}/categories`);
  });
});

app.post('/admin/project/:slug/category/:id/delete', requireProjectPermission('manage_categories'), (req, res) => {
  const categoryId = Number(req.params.id);
  db.get('SELECT COUNT(*) AS child_count FROM categories WHERE parent_id = ? AND project_id = ?', [categoryId, req.project.id], (err, row) => {
    if (err) return res.status(500).send('Database error');
    if (row && row.child_count > 0) {
      req.session.flash = { type: 'danger', text: 'Lösche zuerst alle Unterbereiche in dieser Kategorie.' };
      return res.redirect(`/admin/project/${req.project.slug}/categories`);
    }
    db.run('DELETE FROM categories WHERE id = ? AND project_id = ?', [categoryId, req.project.id], err2 => {
      if (err2) {
        req.session.flash = { type: 'danger', text: 'Kategorie konnte nicht gelöscht werden.' };
      } else {
        req.session.flash = { type: 'success', text: 'Kategorie wurde gelöscht.' };
      }
      res.redirect(`/admin/project/${req.project.slug}/categories`);
    });
  });
});

app.post('/admin/project/:slug/category/:id/move', requireProjectPermission('manage_categories'), (req, res) => {
  const categoryId = Number(req.params.id);
  const rawParent = req.body.parent_id;
  const parentId = rawParent === '' || rawParent === undefined || rawParent === '0' || rawParent === 'null'
    ? null
    : parseInt(rawParent, 10);
  if (parentId === categoryId) {
    req.session.flash = { type: 'danger', text: 'Ein Bereich kann nicht sein eigener Unterbereich sein.' };
    return res.redirect(`/admin/project/${req.project.slug}/categories`);
  }
  const finalizeMove = () => {
    db.get('SELECT COALESCE(MAX(position), 0) AS max_position FROM categories WHERE project_id = ? AND ' + (parentId ? 'parent_id = ?' : 'parent_id IS NULL'), parentId ? [req.project.id, parentId] : [req.project.id], (posErr, row) => {
      if (posErr) return res.status(500).send('Database error');
      const nextPosition = (row && row.max_position ? row.max_position : 0) + 1;
      db.run('UPDATE categories SET parent_id = ?, position = ? WHERE id = ? AND project_id = ?', [parentId, nextPosition, categoryId, req.project.id], err => {
        if (err) {
          req.session.flash = { type: 'danger', text: 'Bereich konnte nicht verschoben werden.' };
        } else {
          req.session.flash = { type: 'success', text: 'Bereich wurde verschoben.' };
        }
        res.redirect(`/admin/project/${req.project.slug}/categories`);
      });
    });
  };
  if (!parentId) return finalizeMove();
  db.get('SELECT id FROM categories WHERE id = ? AND project_id = ? AND (parent_id IS NULL OR parent_id = 0)', [parentId, req.project.id], (err, parent) => {
    if (err || !parent) {
      req.session.flash = { type: 'danger', text: 'Zielbereich nicht gefunden. Unterbereiche können nur unter Hauptbereichen liegen.' };
      return res.redirect(`/admin/project/${req.project.slug}/categories`);
    }
    finalizeMove();
  });
});

app.post('/admin/project/:slug/category/new', requireProjectPermission('manage_categories'), (req, res) => {
  const { title, slug, description, parent_id: rawParentId, write_mode } = req.body;
  if (!title || !slug) {
    req.session.flash = { type: 'danger', text: 'Kategorie-Titel und Slug sind erforderlich.' };
    return res.redirect(`/admin/project/${req.project.slug}/categories`);
  }
  const safeSlug = slug.trim().toLowerCase().replace(/[^a-z0-9-]/g, '-');
  const parentId = rawParentId && rawParentId !== '0' ? parseInt(rawParentId, 10) : null;
  const positionQuery = parentId
    ? 'SELECT COALESCE(MAX(position), 0) AS max_position FROM categories WHERE project_id = ? AND parent_id = ?'
    : 'SELECT COALESCE(MAX(position), 0) AS max_position FROM categories WHERE project_id = ? AND (parent_id IS NULL OR parent_id = 0)';
  const positionParams = parentId ? [req.project.id, parentId] : [req.project.id];
  const insertCategory = () => {
    db.get(positionQuery, positionParams, (err, row) => {
      if (err) {
        req.session.flash = { type: 'danger', text: 'Kategorie konnte nicht erstellt werden.' };
        return res.redirect(`/admin/project/${req.project.slug}/categories`);
      }
      const nextPosition = (row && row.max_position ? row.max_position : 0) + 1;
      const safeWriteMode = parseCategoryWriteMode(req.body);
      db.run('INSERT INTO categories (project_id, parent_id, position, slug, title, description, write_mode) VALUES (?, ?, ?, ?, ?, ?, ?)', [req.project.id, parentId, nextPosition, safeSlug, sanitize(title), sanitize(description || ''), safeWriteMode], err2 => {
        if (err2) {
          req.session.flash = { type: 'danger', text: 'Kategorie konnte nicht erstellt werden. Slug möglicherweise schon vergeben.' };
        } else {
          req.session.flash = { type: 'success', text: parentId ? 'Unterbereich wurde erstellt.' : 'Bereich wurde erstellt.' };
        }
        res.redirect(`/admin/project/${req.project.slug}/categories`);
      });
    });
  };
  if (!parentId) return insertCategory();
  db.get('SELECT id FROM categories WHERE id = ? AND project_id = ? AND (parent_id IS NULL OR parent_id = 0)', [parentId, req.project.id], (err, parent) => {
    if (err || !parent) {
      req.session.flash = { type: 'danger', text: 'Übergeordneter Bereich nicht gefunden.' };
      return res.redirect(`/admin/project/${req.project.slug}/categories`);
    }
    insertCategory();
  });
});

app.post('/admin/project/:slug/category/:categoryId/thread', requireProjectPermission('manage_categories'), (req, res) => {
  const categoryId = Number(req.params.categoryId);
  const { title, content } = req.body;
  db.get('SELECT * FROM categories WHERE id = ? AND project_id = ?', [categoryId, req.project.id], (err, category) => {
    if (err || !category) {
      req.session.flash = { type: 'danger', text: 'Kategorie nicht gefunden.' };
      return res.redirect(`/admin/project/${req.project.slug}/categories`);
    }
    insertAdminMainThread(req, res, req.project, category.id, title, content);
  });
});

app.post('/admin/project/:slug/main-thread', requireProjectPermission('manage_categories'), (req, res) => {
  const placement = req.body.thread_placement === 'new_main' ? 'new_main' : 'existing';
  const { title, content } = req.body;

  if (placement === 'new_main') {
    const { category_title, category_slug, category_description } = req.body;
    if (!category_title || !category_slug) {
      req.session.flash = { type: 'danger', text: 'Für einen neuen Hauptbereich sind Titel und Slug erforderlich.' };
      return res.redirect(`/admin/project/${req.project.slug}/categories`);
    }
    const safeSlug = String(category_slug).trim().toLowerCase().replace(/[^a-z0-9-]/g, '-');
    const safeTitle = sanitize(String(category_title).trim());
    const safeDescription = sanitize(String(category_description || '').trim());
    const writeMode = parseCategoryWriteMode(req.body);
    db.get('SELECT COALESCE(MAX(position), 0) AS max_position FROM categories WHERE project_id = ? AND (parent_id IS NULL OR parent_id = 0)', [req.project.id], (posErr, row) => {
      if (posErr) {
        req.session.flash = { type: 'danger', text: 'Hauptbereich konnte nicht erstellt werden.' };
        return res.redirect(`/admin/project/${req.project.slug}/categories`);
      }
      const nextPosition = (row && row.max_position ? row.max_position : 0) + 1;
      db.run(
        'INSERT INTO categories (project_id, parent_id, position, slug, title, description, write_mode) VALUES (?, NULL, ?, ?, ?, ?, ?)',
        [req.project.id, nextPosition, safeSlug, safeTitle, safeDescription, writeMode],
        function (catErr) {
          if (catErr) {
            req.session.flash = { type: 'danger', text: 'Hauptbereich konnte nicht erstellt werden. Slug möglicherweise schon vergeben.' };
            return res.redirect(`/admin/project/${req.project.slug}/categories`);
          }
          insertAdminMainThread(req, res, req.project, this.lastID, title, content);
        }
      );
    });
    return;
  }

  const categoryId = Number(req.body.category_id);
  if (!categoryId) {
    req.session.flash = { type: 'danger', text: 'Bitte wähle einen Bereich aus.' };
    return res.redirect(`/admin/project/${req.project.slug}/categories`);
  }
  db.get('SELECT * FROM categories WHERE id = ? AND project_id = ?', [categoryId, req.project.id], (err, category) => {
    if (err || !category) {
      req.session.flash = { type: 'danger', text: 'Kategorie nicht gefunden.' };
      return res.redirect(`/admin/project/${req.project.slug}/categories`);
    }
    insertAdminMainThread(req, res, req.project, category.id, title, content);
  });
});

app.get('/admin/project/:slug/thread/:id/edit', requireProjectPermission('manage_categories'), (req, res) => {
  const threadId = Number(req.params.id);
  db.get(`SELECT t.*, c.title AS category_title, c.slug AS category_slug
    FROM threads t
    JOIN categories c ON c.id = t.category_id
    WHERE t.id = ? AND c.project_id = ?`, [threadId, req.project.id], (err, thread) => {
    if (err || !thread) return res.status(404).send('Thread nicht gefunden');
    res.render('admin-project-thread-edit', {
      project: req.project,
      thread,
      projectAdmin: req.projectAdmin || {}
    });
  });
});

app.post('/admin/project/:slug/thread/:id/update', requireProjectPermission('manage_categories'), (req, res) => {
  const threadId = Number(req.params.id);
  const { title, content } = req.body;
  if (!title || !content) {
    req.session.flash = { type: 'danger', text: 'Titel und Inhalt sind erforderlich.' };
    return res.redirect(`/admin/project/${req.project.slug}/thread/${threadId}/edit`);
  }
  const writeMode = parseThreadWriteMode(req.body, true);
  const isPinned = parseThreadPinned(req.body, true);
  db.run(
    `UPDATE threads SET title = ?, content = ?, write_mode = ?, is_pinned = ?, updated_at = CURRENT_TIMESTAMP
     WHERE id = ? AND category_id IN (SELECT id FROM categories WHERE project_id = ?)`,
    [sanitize(title.trim()), sanitize(content.trim()), writeMode, isPinned, threadId, req.project.id],
    err => {
      if (err) {
        req.session.flash = { type: 'danger', text: 'Thread konnte nicht gespeichert werden.' };
        return res.redirect(`/admin/project/${req.project.slug}/thread/${threadId}/edit`);
      }
      req.session.flash = { type: 'success', text: 'Thread wurde aktualisiert.' };
      res.redirect(`/thread/${threadId}`);
    }
  );
});

app.post('/admin/project/:slug/thread/:id/delete', requireProjectPermission('manage_categories'), (req, res) => {
  const threadId = Number(req.params.id);
  db.get(`SELECT t.id, t.title, c.slug AS category_slug
    FROM threads t
    JOIN categories c ON c.id = t.category_id
    WHERE t.id = ? AND c.project_id = ?`, [threadId, req.project.id], (err, thread) => {
    if (err || !thread) {
      req.session.flash = { type: 'danger', text: 'Thread nicht gefunden.' };
      return res.redirect(`/admin/project/${req.project.slug}/categories`);
    }
    db.run('DELETE FROM posts WHERE thread_id = ?', threadId, postErr => {
      if (postErr) {
        req.session.flash = { type: 'danger', text: 'Thread konnte nicht gelöscht werden.' };
        return res.redirect(`/admin/project/${req.project.slug}/categories`);
      }
      db.run('DELETE FROM threads WHERE id = ?', threadId, threadErr => {
        if (threadErr) {
          req.session.flash = { type: 'danger', text: 'Thread konnte nicht gelöscht werden.' };
        } else {
          req.session.flash = { type: 'success', text: `Thread „${thread.title}“ wurde gelöscht.` };
        }
        res.redirect(`/admin/project/${req.project.slug}/categories`);
      });
    });
  });
});

app.post('/admin/project/:slug', requireProjectPermission('manage_project'), uploadLogo.fields(PROJECT_BRANDING_UPLOAD_FIELDS), validateCsrfAfterMultipart, validateLogoUploadMagic, (req, res) => {
  const {
    name,
    description = '',
    discord_link = '',
    custom_domain = '',
    report_video_max_size_mb,
    thread_creation_mode,
    vehicle_registration_mode,
    vehicle_hu_date_mode,
    vehicle_unregistered_policy,
    vehicle_player_edit_enabled,
    auth_require_email,
    game_server_type,
    game_server_host,
    game_server_port,
    game_server_query_port,
    game_server_display_name
  } = req.body;
  const rawName = typeof name === 'string' ? name.trim() : (req.project.name || '');
  const safeName = sanitize(rawName);
  if (!safeName) {
    req.session.flash = { type: 'danger', text: 'Forum-Name ist erforderlich.' };
    return res.redirect(`/admin/project/${req.project.slug}/settings`);
  }
  const canEditAdvancedSettings = req.project.owner_id === req.session.user.id || isSystemAdmin(req.session.user);
  const safeDescription = sanitize(description);
  const safeDiscordLink = sanitizeDiscordLink(discord_link);
  // Eigene Domains gibt es beim Selbsthosting nicht: Die Installation läuft auf der Domain des Betreibers.
  const domain = req.project.custom_domain || null;
  // Design/Branding wird nur noch über /admin/project/:slug/design gespeichert.
  const logoUrl = req.project.logo_url;
  const bannerUrl = req.project.banner_url;
  const faviconUrl = req.project.favicon_url;
  const reportVideoMaxSizeMB = canEditAdvancedSettings
    ? getProjectReportVideoMaxSizeMB({ report_video_max_size_mb })
    : (req.project.report_video_max_size_mb || null);
  const safeThreadCreationMode = canEditAdvancedSettings
    ? (thread_creation_mode === 'admin' ? 'admin' : 'all')
    : (req.project.thread_creation_mode || 'all');
  const safeTheme = req.project.theme_variant || 'modern';
  const safeFont = req.project.font_variant || 'sans';
  const safeColor = req.project.color_variant || 'default';
  const safeLayout = req.project.layout_variant || 'classic';
  const safeBackground = req.project.background_variant || 'none';
  const safeTextColor = req.project.text_color;
  const safeAccentColor = req.project.accent_color;
  const safePageBgColor = req.project.page_bg_color;
  const safeCardBgColor = req.project.card_bg_color;
  const safeLinkColor = req.project.link_color;
  const safeHeaderVariant = req.project.header_variant || 'logo-left';
  const safeHomeBlocks = req.project.home_blocks || serializeHomeBlocks(defaultHomeBlocks());
  const safeNavConfig = req.project.nav_config || serializeNavConfig(defaultNavConfig());
  let safeVehicleRegistrationMode = req.project.vehicle_registration_mode || 'all_registered';
  let safeVehicleHuDateMode = req.project.vehicle_hu_date_mode || 'real';
  let safeVehicleUnregisteredPolicy = getVehicleUnregisteredPolicy(req.project);
  let safeVehiclePlayerEditEnabled = vehiclePlayerEditEnabled(req.project) ? 1 : 0;
  if (vehicleFeatureEnabled(req.project) && Object.prototype.hasOwnProperty.call(req.body, 'vehicle_player_edit_enabled')) {
    safeVehiclePlayerEditEnabled = String(vehicle_player_edit_enabled) === '1' ? 1 : 0;
  }
  if (canEditAdvancedSettings && vehicleFeatureEnabled(req.project)) {
    safeVehicleRegistrationMode = vehicle_registration_mode === 'confirmed_only' ? 'confirmed_only' : 'all_registered';
    safeVehicleHuDateMode = vehicle_hu_date_mode === 'ingame' ? 'ingame' : 'real';
    safeVehicleUnregisteredPolicy = vehicle_unregistered_policy === 'delete' ? 'delete' : 'keep';
  }
  const safeAuthRequireEmail = canEditAdvancedSettings
    ? (String(auth_require_email) === '0' ? 0 : 1)
    : (projectRequiresEmail(req.project) ? 1 : 0);
  const safeGameServerType = canEditAdvancedSettings ? normalizeGameType(game_server_type) : normalizeGameType(req.project.game_server_type);
  const safeGameServerHost = canEditAdvancedSettings
    ? sanitize(String(game_server_host || '').trim())
    : sanitize(String(req.project.game_server_host || '').trim());
  const parsedGameServerPort = Number.parseInt(String((canEditAdvancedSettings ? game_server_port : req.project.game_server_port) || '').trim(), 10);
  const safeGameServerPort = Number.isFinite(parsedGameServerPort) && parsedGameServerPort > 0 ? parsedGameServerPort : null;
  const parsedGameServerQueryPort = Number.parseInt(String((canEditAdvancedSettings ? game_server_query_port : req.project.game_server_query_port) || '').trim(), 10);
  const safeGameServerQueryPort = Number.isFinite(parsedGameServerQueryPort) && parsedGameServerQueryPort > 0 ? parsedGameServerQueryPort : null;
  const safeGameServerDisplayName = canEditAdvancedSettings
    ? sanitize(String(game_server_display_name || '').trim()).slice(0, 80) || null
    : sanitize(String(req.project.game_server_display_name || '').trim()).slice(0, 80) || null;

  if (safeGameServerHost) {
    const hostCheck = validatePublicOutboundHostSync(safeGameServerHost);
    if (!hostCheck.ok) {
      req.session.flash = { type: 'danger', text: `Gameserver-Host ungültig: ${hostCheck.error}` };
      return res.redirect(`/admin/project/${req.project.slug}/settings`);
    }
  }

  const persistSettings = () => {
  db.run(
    `UPDATE projects SET
      name = ?, description = ?, discord_link = ?, custom_domain = ?, logo_url = ?,
      banner_url = ?, favicon_url = ?,
      report_video_max_size_mb = ?, thread_creation_mode = ?,
      theme_variant = ?, font_variant = ?, color_variant = ?, layout_variant = ?,
      background_variant = ?, text_color = ?, accent_color = ?,
      page_bg_color = ?, card_bg_color = ?, link_color = ?,
      header_variant = ?, home_blocks = ?, nav_config = ?,
      vehicle_registration_mode = ?, vehicle_hu_date_mode = ?, vehicle_unregistered_policy = ?,
      vehicle_player_edit_enabled = ?,
      auth_require_email = ?,
      game_server_type = ?, game_server_host = ?, game_server_port = ?, game_server_query_port = ?, game_server_display_name = ?
    WHERE id = ?`,
    [
      safeName,
      safeDescription,
      safeDiscordLink,
      domain,
      logoUrl,
      bannerUrl || null,
      faviconUrl || null,
      reportVideoMaxSizeMB,
      safeThreadCreationMode,
      safeTheme,
      safeFont,
      safeColor,
      safeLayout,
      safeBackground,
      safeTextColor || null,
      safeAccentColor || null,
      safePageBgColor || null,
      safeCardBgColor || null,
      safeLinkColor || null,
      safeHeaderVariant,
      safeHomeBlocks,
      safeNavConfig,
      safeVehicleRegistrationMode,
      safeVehicleHuDateMode,
      safeVehicleUnregisteredPolicy,
      safeVehiclePlayerEditEnabled,
      safeAuthRequireEmail,
      safeGameServerType,
      safeGameServerHost || null,
      safeGameServerPort,
      safeGameServerQueryPort,
      safeGameServerDisplayName,
      req.project.id
    ],
    err => {
      if (err) {
        console.error('Failed to save project settings', err);
        req.session.flash = { type: 'danger', text: 'Fehler beim Speichern.' };
      } else {
        req.session.flash = { type: 'success', text: 'Einstellungen gespeichert. Der Forum-Name ist sofort auf der öffentlichen Seite sichtbar.' };
        if (serverStatusFeatureEnabled(req.project) && safeGameServerHost && safeGameServerPort) {
          performServerStatusCheck(db, {
            ...req.project,
            game_server_type: safeGameServerType,
            game_server_host: safeGameServerHost,
            game_server_port: safeGameServerPort,
            game_server_query_port: safeGameServerQueryPort,
            game_server_display_name: safeGameServerDisplayName
          }, checkErr => {
            if (checkErr) console.error('Immediate server status check failed', checkErr);
          });
        }
      }
      res.redirect(`/admin/project/${req.project.slug}/settings`);
    }
  );
  };

  if (safeGameServerHost) {
    return assertPublicOutboundHost(safeGameServerHost).then(() => persistSettings()).catch(hostErr => {
      req.session.flash = {
        type: 'danger',
        text: `Gameserver-Host ungültig: ${hostErr.message || 'Private oder lokale Hosts sind nicht erlaubt.'}`
      };
      res.redirect(`/admin/project/${req.project.slug}/settings`);
    });
  }
  persistSettings();
});

app.post('/admin/project/:slug/ban', requireProjectPermission('manage_bans'), (req, res) => {
  const { target, reason } = req.body;
  const actionType = req.body.action_type === 'warning' ? 'warning' : 'ban';
  const duration = normalizeBanDuration(req.body.duration);
  if (!target || !reason) {
    req.session.flash = { type: 'danger', text: 'Benutzername/E-Mail und Grund sind erforderlich.' };
    return res.redirect(`/admin/project/${req.project.slug}/bans`);
  }
  const safeReason = sanitize(reason);
  rejectIfStorageFull(req.project.id, estimateTextBytes(safeReason) + 80, req, res, `/admin/project/${req.project.slug}/bans`, () => {
  db.get('SELECT * FROM users WHERE email = ? OR name = ?', [target.trim().toLowerCase(), target.trim()], (err, user) => {
    if (err || !user) {
      req.session.flash = { type: 'danger', text: 'Benutzer nicht gefunden.' };
      return res.redirect(`/admin/project/${req.project.slug}/bans`);
    }
    if (user.id === req.session.user.id) {
      req.session.flash = { type: 'danger', text: 'Eigene Sperre/Verwarnung ist nicht möglich.' };
      return res.redirect(`/admin/project/${req.project.slug}/bans`);
    }
    if (actionType === 'warning') {
      insertModerationLog(req.project.id, user.id, req.session.user.id, 'warning', null, safeReason, null, insErr => {
        req.session.flash = {
          type: insErr ? 'danger' : 'success',
          text: insErr ? 'Verwarnung konnte nicht gespeichert werden.' : `${user.name} wurde verwarnt. Der Eintrag zählt zum Forum-Speicher.`
        };
        res.redirect(`/admin/project/${req.project.slug}/bans`);
      });
      return;
    }
    checkProjectBan(req.project.id, user.id, (banErr, alreadyBanned) => {
      if (banErr) return res.status(500).send('Database error');
      if (alreadyBanned) {
        req.session.flash = { type: 'warning', text: 'Dieser Benutzer ist bereits gesperrt.' };
        return res.redirect(`/admin/project/${req.project.slug}/bans`);
      }
      const expirySql = banExpirySql(duration);
      db.run(
        `INSERT INTO bans (project_id, user_id, reason, banned_by, duration, expires_at)
         VALUES (?, ?, ?, ?, ?, ${expirySql})`,
        [req.project.id, user.id, safeReason, req.session.user.id, duration],
        function (err2) {
          if (err2) {
            req.session.flash = { type: 'danger', text: 'Fehler beim Sperren.' };
            return res.redirect(`/admin/project/${req.project.slug}/bans`);
          }
          db.get('SELECT expires_at FROM bans WHERE id = ?', [this.lastID], (expErr, banRow) => {
            insertModerationLog(
              req.project.id,
              user.id,
              req.session.user.id,
              'ban',
              duration,
              safeReason,
              banRow && banRow.expires_at,
              () => {
                const label = BAN_DURATION_LABELS[duration] || duration;
                req.session.flash = { type: 'success', text: `${user.name} wurde gesperrt (${label}).` };
                res.redirect(`/admin/project/${req.project.slug}/bans`);
              }
            );
          });
        }
      );
    });
  });
  });
});

app.post('/admin/project/:slug/unban', requireProjectPermission('manage_bans'), (req, res) => {
  const { ban_id } = req.body;
  db.get('SELECT * FROM bans WHERE id = ? AND project_id = ?', [ban_id, req.project.id], (err, ban) => {
    if (err || !ban) {
      req.session.flash = { type: 'danger', text: 'Sperre nicht gefunden.' };
      return res.redirect(`/admin/project/${req.project.slug}/bans`);
    }
    db.run('DELETE FROM bans WHERE id = ? AND project_id = ?', [ban_id, req.project.id], delErr => {
      if (delErr) {
        req.session.flash = { type: 'danger', text: 'Fehler beim Entsperren.' };
        return res.redirect(`/admin/project/${req.project.slug}/bans`);
      }
      insertModerationLog(req.project.id, ban.user_id, req.session.user.id, 'unban', ban.duration, ban.reason || 'Entsperrt', null, () => {
        req.session.flash = { type: 'success', text: 'Benutzer wurde entsperrt. Der Verlauf bleibt im Forum-Speicher.' };
        res.redirect(`/admin/project/${req.project.slug}/bans`);
      });
    });
  });
});

function rejectUnlessPlayerReportsEnabled(project, req, res, redirectPath, next) {
  if (playerReportsFeatureEnabled(project)) return next();
  if (req.session) {
    req.session.flash = {
      type: 'danger',
      text: 'Spieler-Meldungen sind für dieses Forum nicht aktiviert.'
    };
  }
  return res.redirect(redirectPath || getProjectHomePath(project, !!(req.customDomainProject && req.customDomainProject.id === project.id)));
}

app.get('/report', requireAuth, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  const project = req.customDomainProject;
  rejectUnlessPlayerReportsEnabled(project, req, res, '/', () => {
  res.render('report', {
    project,
    reportVideoMaxSizeMB: getProjectReportVideoMaxSizeMB(project)
  });
  });
});

app.post('/report', requireAuth, uploadLimiter, reportUploadMiddleware, validateCsrfAfterMultipart, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  const project = req.customDomainProject;
  rejectUnlessPlayerReportsEnabled(project, req, res, '/', () => {
  const { player_name, reason } = req.body;
  if (!player_name || !reason) {
    deleteUploadedMulterFiles(req.files);
    req.session.flash = { type: 'danger', text: 'Spielername und Begründung sind erforderlich.' };
    return res.redirect('/report');
  }
  const safePlayer = sanitize(player_name);
  const safeReason = sanitize(reason);
  const maxVideoSizeMB = getProjectReportVideoMaxSizeMB(req.customDomainProject);
  rejectInvalidReportAttachments(req.files, maxVideoSizeMB, req, res, '/report', () => {
    const attachments = (req.files || []).map(file => `/uploads/${file.filename}`);
    const additionalBytes = uploadFilesTotalBytes(req.files) + estimateTextBytes(safePlayer) + estimateTextBytes(safeReason);
    rejectIfStorageFull(req.customDomainProject.id, additionalBytes, req, res, '/report', () => {
      runAutoModCheck(db, req.customDomainProject, {
        text: `${safePlayer}\n${safeReason}`,
        context: 'report',
        userId: req.session.user.id,
        sanitizeFn: sanitize
      }, (modErr, modResult) => {
        if (modErr) return res.status(500).send('Database error');
        if (modResult && modResult.blocked) {
          deleteUploadedMulterFiles(req.files);
          req.session.flash = { type: 'danger', text: modResult.message || 'Meldung durch Auto-Mod blockiert.' };
          return res.redirect('/report');
        }
      db.run('INSERT INTO reports (project_id, reporter_id, player_name, reason, attachments) VALUES (?, ?, ?, ?, ?)', [req.customDomainProject.id, req.session.user.id, safePlayer, safeReason, JSON.stringify(attachments)], function (err2) {
        if (err2) return res.status(500).send('Database error');
        const reportId = this.lastID;
        req.session.flash = { type: 'success', text: 'Meldung wurde gespeichert. Danke!' };
        res.redirect(`/report/${reportId}`);
      });
      });
    });
  });
  });
});

app.get('/report/:id', requireAuth, (req, res) => {
  const reportId = Number(req.params.id);
  db.get(`SELECT r.*, p.slug AS project_slug, p.name AS project_name, u.name AS reporter_name
    FROM reports r
    LEFT JOIN projects p ON p.id = r.project_id
    LEFT JOIN users u ON u.id = r.reporter_id
    WHERE r.id = ?`, reportId, (err, report) => {
    if (err || !report) return res.status(404).send('Meldung nicht gefunden');
    const isReporter = req.session.user.id === report.reporter_id;
    userHasProjectPermission(req.session.user.id, report.project_id, 'manage_reports', (permErr, canManageReports) => {
      if (permErr) return res.status(500).send('Fehler beim Berechtigungscheck');
      if (!isReporter && !canManageReports) return res.status(403).send('Keine Berechtigung, diesen Bericht anzusehen');
      db.all(`SELECT m.*, u.name AS author FROM report_messages m
        LEFT JOIN users u ON u.id = m.user_id
        WHERE m.report_id = ? ORDER BY m.created_at`, reportId, (err2, messages) => {
        if (err2) return res.status(500).send('Database error');
        db.get('SELECT * FROM projects WHERE id = ?', report.project_id, (projErr, project) => {
          if (projErr) return res.status(500).send('Database error');
          attachVisitorFeatureNav(req, res, project, navErr => {
            if (navErr) return res.status(500).send('Database error');
            const isCustomDomain = !!(req.customDomainProject && project && req.customDomainProject.id === project.id);
            res.render('report-detail', {
              report,
              messages: messages || [],
              canManageReports,
              isReporter,
              project: project || {},
              homePath: project ? getProjectHomePath(project, isCustomDomain) : '/forum',
              isCustomDomain
            });
          });
        });
      });
    });
  });
});

app.post('/report/:id/comment', requireAuth, contentLimiter, (req, res) => {
  const reportId = Number(req.params.id);
  const { content } = req.body;
  if (!content) {
    req.session.flash = { type: 'danger', text: 'Nachricht kann nicht leer sein.' };
    return res.redirect(`/report/${reportId}`);
  }
  db.get(`SELECT * FROM reports WHERE id = ?`, reportId, (err, report) => {
    if (err || !report) return res.status(404).send('Meldung nicht gefunden');
    const isReporter = req.session.user.id === report.reporter_id;
    userHasProjectPermission(req.session.user.id, report.project_id, 'manage_reports', (permErr, canManageReports) => {
      if (permErr) return res.status(500).send('Fehler beim Berechtigungscheck');
      if (!isReporter && !canManageReports) return res.status(403).send('Keine Berechtigung, diesen Bericht zu kommentieren');
      const safeComment = sanitize(content);
      db.get('SELECT * FROM projects WHERE id = ?', [report.project_id], (projErr, project) => {
        if (projErr || !project) return res.status(500).send('Database error');
        runAutoModCheck(db, project, {
          text: safeComment,
          context: 'comment',
          userId: req.session.user.id,
          sanitizeFn: sanitize
        }, (modErr, modResult) => {
          if (modErr) return res.status(500).send('Database error');
          if (modResult && modResult.blocked) {
            req.session.flash = { type: 'danger', text: modResult.message || 'Kommentar durch Auto-Mod blockiert.' };
            return res.redirect(`/report/${reportId}`);
          }
      db.run('INSERT INTO report_messages (report_id, user_id, content) VALUES (?, ?, ?)', [reportId, req.session.user.id, safeComment], err2 => {
        if (err2) return res.status(500).send('Database error');
        res.redirect(`/report/${reportId}`);
      });
        });
      });
    });
  });
});

app.get('/forum/:projectSlug/report', requireAuth, (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    const reportPath = `/forum/${req.params.projectSlug}/report`;
    rejectUnlessPlayerReportsEnabled(project, req, res, `/forum/${req.params.projectSlug}`, () => {
    attachVisitorFeatureNav(req, res, project, navErr => {
      if (navErr) return res.status(500).send('Database error');
      res.render('report', {
        project,
        reportVideoMaxSizeMB: getProjectReportVideoMaxSizeMB(project)
      });
    });
    });
  });
});

app.post('/forum/:projectSlug/report', requireAuth, uploadLimiter, reportUploadMiddleware, validateCsrfAfterMultipart, (req, res) => {
  const { player_name, reason } = req.body;
  const reportPath = `/forum/${req.params.projectSlug}/report`;
  const project = req.reportUploadProject;
  if (!project) return res.status(404).send('Projekt nicht gefunden');
  rejectUnlessPlayerReportsEnabled(project, req, res, `/forum/${req.params.projectSlug}`, () => {
  if (!player_name || !reason) {
    deleteUploadedMulterFiles(req.files);
    req.session.flash = { type: 'danger', text: 'Spielername und Begründung sind erforderlich.' };
    return res.redirect(reportPath);
  }
  const safePlayer = sanitize(player_name);
  const safeReason = sanitize(reason);
  const maxVideoSizeMB = getProjectReportVideoMaxSizeMB(project);
  rejectInvalidReportAttachments(req.files, maxVideoSizeMB, req, res, reportPath, () => {
    const attachments = (req.files || []).map(file => `/uploads/${file.filename}`);
    const additionalBytes = uploadFilesTotalBytes(req.files) + estimateTextBytes(safePlayer) + estimateTextBytes(safeReason);
    rejectIfStorageFull(project.id, additionalBytes, req, res, reportPath, () => {
      runAutoModCheck(db, project, {
        text: `${safePlayer}\n${safeReason}`,
        context: 'report',
        userId: req.session.user.id,
        sanitizeFn: sanitize
      }, (modErr, modResult) => {
        if (modErr) return res.status(500).send('Database error');
        if (modResult && modResult.blocked) {
          deleteUploadedMulterFiles(req.files);
          req.session.flash = { type: 'danger', text: modResult.message || 'Meldung durch Auto-Mod blockiert.' };
          return res.redirect(reportPath);
        }
      db.run('INSERT INTO reports (project_id, reporter_id, player_name, reason, attachments) VALUES (?, ?, ?, ?, ?)', [project.id, req.session.user.id, safePlayer, safeReason, JSON.stringify(attachments)], function (err2) {
        if (err2) return res.status(500).send('Database error');
        const reportId = this.lastID;
        req.session.flash = { type: 'success', text: 'Meldung wurde gespeichert. Danke!' };
        res.redirect(`/report/${reportId}`);
      });
      });
    });
  });
  });
});

app.get('/forum/:projectSlug', (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    renderProjectOverview(req, res, project);
  });
});

app.get('/forum/:projectSlug/vehicle-feature-test', (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    vehicleFeatureVisibleToVisitors(project, (visErr, visible) => {
      if (visErr) return res.status(500).send('Database error');
      if (!visible) return res.status(404).send('Fahrzeug-Anmeldungen sind für dieses Projekt nicht verfügbar.');
      res.render('project-vehicle-test', { project, vehiclePath: getProjectVehiclePath(project, false) });
    });
  });
});

function renderVehiclePage(req, res, project, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const vehiclePath = getProjectVehiclePath(project, isCustomDomain);
  const homePath = getProjectHomePath(project, isCustomDomain);
  const isLoggedIn = !!req.session.user;
  const statusParamProvided = Object.prototype.hasOwnProperty.call(req.query, 'status');
  const statusFilter = statusParamProvided ? parseVehicleStatusFilter(req.query.status) : '';
  const currentVehicleStatus = statusParamProvided ? (statusFilter || 'all') : 'all';
  const renderPage = (extra = {}) => {
    res.render('project-vehicles', {
      project,
      vehicleFeatureActive: true,
      isLoggedIn,
      isCustomDomain,
      vehiclePath,
      homePath,
      loginUrl: isCustomDomain ? `/login?returnTo=${encodeURIComponent(vehiclePath)}` : `/forum/${project.slug}/login?returnTo=${encodeURIComponent(vehiclePath)}`,
      registerUrl: isCustomDomain ? `/register?returnTo=${encodeURIComponent(vehiclePath)}` : `/forum/${project.slug}/register?returnTo=${encodeURIComponent(vehiclePath)}`,
      registerAction: `${vehiclePath}/register`,
      myRegistrations: [],
      canRegister: false,
      memberStatus: null,
      statusFilter,
      statusParamProvided,
      currentVehicleStatus,
      vehicleUnregisteredPolicy: getVehicleUnregisteredPolicy(project),
      playerCanEditVehicles: vehiclePlayerEditEnabled(project),
      vehicleTypePresets: [],
      buildVehiclePageQuery: (filterOptions = {}) => buildVehiclePageQuery(vehiclePath, {
        status: filterOptions.status !== undefined ? filterOptions.status : currentVehicleStatus
      }),
      getVehicleRegistrationStatusLabel,
      getVehicleStatusBadgeClass,
      ...extra
    });
  };

  loadVehicleTypePresets(project.id, (presetErr, vehicleTypePresets) => {
    if (presetErr) {
      console.error('renderVehiclePage loadVehicleTypePresets failed', presetErr.message);
      return res.status(500).send('Database error');
    }
    const presetExtras = { vehicleTypePresets: vehicleTypePresets || [] };

    if (!isLoggedIn) return renderPage(presetExtras);

    ensureProjectMember(project.id, req.session.user.id, (memberErr, member) => {
      if (memberErr) {
        console.error('renderVehiclePage ensureProjectMember failed', memberErr.message);
        return res.status(500).send('Database error');
      }
      userCanUseVehicleRegistration(project, req.session.user.id, (permErr, canRegister) => {
        if (permErr) {
          console.error('renderVehiclePage userCanUseVehicleRegistration failed', permErr.message);
          return res.status(500).send('Database error');
        }
        const statusClause = buildVehicleStatusSqlClause(statusFilter, '');
        db.all(`SELECT id, vehicle_type, vehicle_model, license_plate, company_name, notes, status, rejection_reason, hu_due_date, created_at, reviewed_at
          FROM vehicle_registrations
          WHERE project_id = ? AND user_id = ?${statusClause}
          ORDER BY COALESCE(NULLIF(TRIM(company_name), ''), 'zzz'), created_at DESC`, [project.id, req.session.user.id], (regErr, myRegistrations) => {
          if (regErr) {
            console.error('renderVehiclePage load registrations failed', regErr.message);
            return res.status(500).send('Database error');
          }
          db.all(`SELECT DISTINCT TRIM(company_name) AS company_name
            FROM vehicle_registrations
            WHERE project_id = ? AND user_id = ? AND company_name IS NOT NULL AND TRIM(company_name) != ''
            ORDER BY company_name COLLATE NOCASE`, [project.id, req.session.user.id], (companyErr, companyRows) => {
            if (companyErr) {
              console.error('renderVehiclePage load company suggestions failed', companyErr.message);
              return res.status(500).send('Database error');
            }
            loadVehicleRegistrationLogsMap(project.id, (myRegistrations || []).map(r => r.id), (logErr, vehicleLogsById) => {
              if (logErr) {
                console.error('renderVehiclePage load logs failed', logErr.message);
                return res.status(500).send('Database error');
              }
              renderPage({
                ...presetExtras,
                canRegister,
                myRegistrations: myRegistrations || [],
                myVehicleCompanyGroups: groupVehicleRegistrationsByCompany(myRegistrations || []),
                companySuggestions: (companyRows || []).map(row => row.company_name),
                memberStatus: member ? member.status : 'pending',
                huDateMode: getVehicleHuDateMode(project),
                formatHuDueDate,
                vehicleLogsById: vehicleLogsById || {}
              });
            });
          });
        });
      });
    });
  });
}

function parseVehicleRegistrationFormFields(body = {}) {
  const safeType = sanitize(String(body.vehicle_type || '').trim());
  const safeModel = sanitize(String(body.vehicle_model || '').trim());
  const safePlate = sanitize(String(body.license_plate || '').trim());
  const safeCompany = normalizeVehicleCompanyName(body.company_name || '');
  const safeNotes = sanitize(String(body.notes || '').trim());
  return { safeType, safeModel, safePlate, safeCompany, safeNotes };
}

function vehicleRegistrationFieldsValidationError(fields) {
  if (!fields.safeType || !fields.safeModel || !fields.safePlate) {
    return 'Bitte gib Fahrzeugtyp, Modell und Kennzeichen an.';
  }
  if (fields.safeCompany === null) {
    return 'Der Firmenname ist zu lang (max. 120 Zeichen).';
  }
  return null;
}

function estimateVehicleRegistrationFieldBytes(fields, previous = {}) {
  return Math.max(0, estimateTextBytes(fields.safeType) - estimateTextBytes(previous.vehicle_type || ''))
    + Math.max(0, estimateTextBytes(fields.safeModel) - estimateTextBytes(previous.vehicle_model || ''))
    + Math.max(0, estimateTextBytes(fields.safePlate) - estimateTextBytes(previous.license_plate || ''))
    + Math.max(0, estimateTextBytes(fields.safeCompany || '') - estimateTextBytes(previous.company_name || ''))
    + Math.max(0, estimateTextBytes(fields.safeNotes) - estimateTextBytes(previous.notes || ''));
}

const VEHICLE_LOG_FIELD_LABELS = {
  vehicle_type: 'Fahrzeugtyp',
  vehicle_model: 'Marke / Modell',
  license_plate: 'Kennzeichen',
  company_name: 'Firma',
  notes: 'Spieler-Info',
  status: 'Status',
  rejection_reason: 'Ablehnungsgrund',
  hu_due_date: 'HU',
  admin_notes: 'Interne Bemerkung'
};

function displayVehicleLogValue(field, value) {
  if (value == null || value === '') return '—';
  if (field === 'status') return getVehicleRegistrationStatusLabel(value) || String(value);
  return String(value);
}

function buildVehicleRegistrationChanges(before = {}, after = {}, fields = null) {
  const keys = fields || Object.keys(VEHICLE_LOG_FIELD_LABELS);
  const changes = [];
  keys.forEach(field => {
    const oldVal = before[field] == null ? '' : String(before[field]);
    const newVal = after[field] == null ? '' : String(after[field]);
    if (oldVal === newVal) return;
    changes.push({
      field,
      label: VEHICLE_LOG_FIELD_LABELS[field] || field,
      from: displayVehicleLogValue(field, oldVal),
      to: displayVehicleLogValue(field, newVal)
    });
  });
  return changes;
}

function estimateVehicleLogBytes(summary, changes) {
  return estimateTextBytes(summary || '')
    + estimateTextBytes(JSON.stringify(changes || []))
    + estimateTextBytes('updated')
    + 24;
}

function logVehicleRegistrationChange(options, callback = () => {}) {
  const {
    projectId,
    registrationId,
    actorId = null,
    actorSource = 'system',
    action = 'updated',
    summary = '',
    changes = []
  } = options || {};
  if (!projectId || !registrationId) return callback(null);
  const safeSummary = sanitize(String(summary || '').trim()).slice(0, 240);
  const changesJson = JSON.stringify(Array.isArray(changes) ? changes : []);
  db.run(`INSERT INTO vehicle_registration_logs
    (project_id, registration_id, actor_id, actor_source, action, summary, changes_json)
    VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [projectId, registrationId, actorId, actorSource, action, safeSummary, changesJson],
    err => callback(err || null));
}

function loadVehicleRegistrationLogsMap(projectId, registrationIds, callback) {
  const ids = (registrationIds || []).map(Number).filter(n => Number.isFinite(n) && n > 0);
  if (!ids.length) return callback(null, {});
  db.all(`SELECT l.*, u.name AS actor_name
    FROM vehicle_registration_logs l
    LEFT JOIN users u ON u.id = l.actor_id
    WHERE l.project_id = ? AND l.registration_id IN (${ids.map(() => '?').join(',')})
    ORDER BY l.created_at DESC, l.id DESC
    LIMIT 500`, [projectId, ...ids], (err, rows) => {
    if (err) return callback(err);
    const map = {};
    (rows || []).forEach(row => {
      let changes = [];
      try { changes = JSON.parse(row.changes_json || '[]'); } catch (e) { changes = []; }
      if (!map[row.registration_id]) map[row.registration_id] = [];
      map[row.registration_id].push({
        ...row,
        changes: Array.isArray(changes) ? changes : [],
        actor_label: row.actor_name
          || (row.actor_source === 'player' ? 'Spieler' : (row.actor_source === 'admin' ? 'Prüfer' : 'System'))
      });
    });
    callback(null, map);
  });
}

function handleVehicleRegistration(req, res, project, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const vehiclePath = getProjectVehiclePath(project, isCustomDomain);
  const homePath = getProjectHomePath(project, isCustomDomain);
  const fields = parseVehicleRegistrationFormFields(req.body);

  vehicleFeatureVisibleToVisitors(project, (visErr, visible) => {
    if (visErr) return res.status(500).send('Database error');
    if (!visible) {
      req.session.flash = { type: 'danger', text: 'Fahrzeug-Anmeldungen sind für dieses Projekt nicht verfügbar.' };
      return res.redirect(homePath);
    }
    ensureProjectMember(project.id, req.session.user.id, (memberErr) => {
      if (memberErr) return res.status(500).send('Database error');
      userCanUseVehicleRegistration(project, req.session.user.id, (permErr, allowed) => {
        if (permErr) return res.status(500).send('Database error');
        if (!allowed) {
          req.session.flash = { type: 'danger', text: 'Dein Account wurde noch nicht für Fahrzeug-Anmeldungen freigeschaltet. Bitte wende dich an einen Admin.' };
          return res.redirect(vehiclePath);
        }
        const validationError = vehicleRegistrationFieldsValidationError(fields);
        if (validationError) {
          req.session.flash = { type: 'danger', text: validationError };
          return res.redirect(vehiclePath);
        }
        const createChanges = buildVehicleRegistrationChanges({}, {
          vehicle_type: fields.safeType,
          vehicle_model: fields.safeModel,
          license_plate: fields.safePlate,
          company_name: fields.safeCompany || '',
          notes: fields.safeNotes,
          status: 'pending'
        });
        const logBytes = estimateVehicleLogBytes('Fahrzeug angemeldet', createChanges);
        const additionalBytes = estimateVehicleRegistrationFieldBytes(fields) + logBytes;
        rejectIfStorageFull(project.id, additionalBytes, req, res, vehiclePath, () => {
          db.run('INSERT INTO vehicle_registrations (project_id, user_id, vehicle_type, vehicle_model, license_plate, company_name, notes, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)', [project.id, req.session.user.id, fields.safeType, fields.safeModel, fields.safePlate, fields.safeCompany || null, fields.safeNotes, 'pending'], function (err2) {
            if (err2) {
              req.session.flash = { type: 'danger', text: 'Fahrzeug-Anmeldung konnte nicht gespeichert werden.' };
              return res.redirect(vehiclePath);
            }
            logVehicleRegistrationChange({
              projectId: project.id,
              registrationId: this.lastID,
              actorId: req.session.user.id,
              actorSource: 'player',
              action: 'created',
              summary: 'Fahrzeug-Anmeldung eingereicht',
              changes: createChanges
            }, () => {
              req.session.flash = { type: 'success', text: 'Fahrzeug-Anmeldung erfolgreich eingereicht. Ein Admin prüft diese in Kürze.' };
              res.redirect(vehiclePath);
            });
          });
        });
      });
    });
  });
}

function handleUserVehicleUpdate(req, res, project, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const vehiclePath = getProjectVehiclePath(project, isCustomDomain);
  const homePath = getProjectHomePath(project, isCustomDomain);
  const registrationId = Number(req.params.id);
  const fields = parseVehicleRegistrationFormFields(req.body);
  const editableStatuses = new Set(['pending', 'approved', 'rejected']);

  if (!req.session.user) {
    req.session.flash = { type: 'warning', text: 'Bitte melde dich an.' };
    return res.redirect(vehiclePath);
  }

  vehicleFeatureVisibleToVisitors(project, (visErr, visible) => {
    if (visErr) return res.status(500).send('Database error');
    if (!visible) {
      req.session.flash = { type: 'danger', text: 'Fahrzeug-Anmeldungen sind für dieses Projekt nicht verfügbar.' };
      return res.redirect(homePath);
    }
    if (!vehiclePlayerEditEnabled(project)) {
      req.session.flash = { type: 'danger', text: 'Das Bearbeiten eigener Fahrzeuge ist in diesem Forum deaktiviert.' };
      return res.redirect(vehiclePath);
    }

    userCanUseVehicleRegistration(project, req.session.user.id, (permErr, allowed) => {
      if (permErr) return res.status(500).send('Database error');
      if (!allowed) {
        req.session.flash = { type: 'danger', text: 'Dein Account wurde noch nicht für Fahrzeug-Anmeldungen freigeschaltet. Bitte wende dich an einen Admin.' };
        return res.redirect(vehiclePath);
      }

      const validationError = vehicleRegistrationFieldsValidationError(fields);
      if (validationError) {
        req.session.flash = { type: 'danger', text: validationError };
        return res.redirect(vehiclePath);
      }

      db.get(`SELECT id, user_id, status, vehicle_type, vehicle_model, license_plate, company_name, notes
        FROM vehicle_registrations WHERE id = ? AND project_id = ?`,
        [registrationId, project.id], (err, row) => {
          if (err || !row) {
            req.session.flash = { type: 'danger', text: 'Fahrzeug wurde nicht gefunden.' };
            return res.redirect(vehiclePath);
          }
          if (row.user_id !== req.session.user.id) {
            req.session.flash = { type: 'danger', text: 'Du kannst nur eigene Fahrzeuge bearbeiten.' };
            return res.redirect(vehiclePath);
          }
          if (!editableStatuses.has(row.status)) {
            req.session.flash = {
              type: 'danger',
              text: row.status === 'unregister_pending'
                ? 'Bitte ziehe zuerst den Abmeldungsantrag zurück, bevor du das Fahrzeug bearbeitest.'
                : 'Dieses Fahrzeug kann in seinem aktuellen Status nicht bearbeitet werden.'
            };
            return res.redirect(vehiclePath);
          }

          const after = {
            vehicle_type: fields.safeType,
            vehicle_model: fields.safeModel,
            license_plate: fields.safePlate,
            company_name: fields.safeCompany || '',
            notes: fields.safeNotes,
            status: 'pending'
          };
          const changes = buildVehicleRegistrationChanges(row, after);
          if (!changes.length) {
            req.session.flash = { type: 'warning', text: 'Keine Änderungen erkannt.' };
            return res.redirect(vehiclePath);
          }
          const additionalBytes = estimateVehicleRegistrationFieldBytes(fields, row)
            + estimateVehicleLogBytes('Spieler hat Fahrzeugdaten geändert', changes);
          rejectIfStorageFull(project.id, additionalBytes, req, res, vehiclePath, () => {
            // Spieler-Änderungen müssen erneut von einem Prüfer bestätigt werden.
            db.run(`UPDATE vehicle_registrations
              SET vehicle_type = ?, vehicle_model = ?, license_plate = ?, company_name = ?, notes = ?,
                  status = 'pending', approved_by = NULL, rejection_reason = NULL, reviewed_at = NULL,
                  updated_at = CURRENT_TIMESTAMP
              WHERE id = ? AND project_id = ?`,
              [fields.safeType, fields.safeModel, fields.safePlate, fields.safeCompany || null, fields.safeNotes, registrationId, project.id],
              err2 => {
                if (err2) {
                  req.session.flash = { type: 'danger', text: 'Fahrzeug konnte nicht aktualisiert werden.' };
                  return res.redirect(vehiclePath);
                }
                logVehicleRegistrationChange({
                  projectId: project.id,
                  registrationId,
                  actorId: req.session.user.id,
                  actorSource: 'player',
                  action: 'updated',
                  summary: row.status === 'approved'
                    ? 'Spieler hat Daten geändert — erneut in Prüfung'
                    : 'Spieler hat Anmeldedaten aktualisiert',
                  changes
                }, () => {
                  req.session.flash = {
                    type: 'success',
                    text: row.status === 'pending'
                      ? 'Fahrzeug-Anmeldung aktualisiert. Sie wartet weiter auf Prüfung.'
                      : 'Fahrzeug aktualisiert. Die Änderung muss erneut von einem Prüfer bestätigt werden.'
                  };
                  res.redirect(vehiclePath);
                });
              });
          });
        });
    });
  });
}

function renderEinsatzberichtePage(req, res, project, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const basePath = getProjectEinsatzberichtePath(project, isCustomDomain);
  const homePath = getProjectHomePath(project, isCustomDomain);
  db.all(`SELECT op.*, u.name AS author_name
    FROM operation_reports op
    LEFT JOIN users u ON u.id = op.author_id
    WHERE op.project_id = ? AND op.status = 'published'
    ORDER BY COALESCE(op.published_at, op.created_at) DESC`, [project.id], (err, reports) => {
    if (err) return res.status(500).send('Database error');
    sessionCanAuthorEinsatzberichte(req, project, (permErr, canCreate) => {
      if (permErr) return res.status(500).send('Database error');
      res.render('project-einsatzberichte', {
        project,
        reports: withOperationReportAttachmentMeta(reports || []),
        canCreate: !!canCreate,
        isCustomDomain,
        basePath,
        homePath,
        serviceLabels: EINSATZ_SERVICE_LABELS,
        loginUrl: isCustomDomain ? `/login?returnTo=${encodeURIComponent(basePath)}` : `/forum/${project.slug}/login?returnTo=${encodeURIComponent(basePath)}`
      });
    });
  });
}

function renderEinsatzberichtDetail(req, res, project, report, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const basePath = getProjectEinsatzberichtePath(project, isCustomDomain);
  const homePath = getProjectHomePath(project, isCustomDomain);
  userCanEditOperationReport(req, project, report, (err, canEdit) => {
    if (err) return res.status(500).send('Database error');
    db.get('SELECT name FROM users WHERE id = ?', [report.author_id], (authorErr, author) => {
      if (authorErr) return res.status(500).send('Database error');
      res.render('project-einsatzbericht-detail', {
        project,
        report,
        reportBodyHtml: sanitize(report.body || ''),
        reportAttachments: parseAttachmentsJson(report.attachments),
        authorName: author ? author.name : 'Unbekannt',
        canEdit: !!canEdit,
        isCustomDomain,
        basePath,
        homePath,
        serviceLabels: EINSATZ_SERVICE_LABELS
      });
    });
  });
}

function renderEinsatzberichtForm(req, res, project, report, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const basePath = getProjectEinsatzberichtePath(project, isCustomDomain);
  const homePath = getProjectHomePath(project, isCustomDomain);
  const isEdit = !!report;
  res.render('project-einsatzbericht-form', {
    project,
    report: report || {},
    reportAttachments: report ? parseAttachmentsJson(report.attachments) : [],
    maxAttachments: MAX_EINSATZBERICHT_ATTACHMENTS,
    isEdit,
    isCustomDomain,
    basePath,
    homePath,
    serviceTypes: EINSATZ_SERVICE_TYPES,
    serviceLabels: EINSATZ_SERVICE_LABELS
  });
}

function saveOperationReport(req, res, project, report, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const basePath = getProjectEinsatzberichtePath(project, isCustomDomain);
  const {
    title = '',
    service_type = 'polizei',
    location = '',
    incident_at = '',
    summary = '',
    body = '',
    publish_mode = 'published'
  } = req.body;

  const safeTitle = sanitize(title.trim());
  const safeLocation = sanitize(location.trim());
  const safeIncidentAt = sanitize(incident_at.trim());
  const safeSummary = sanitize(summary.trim());
  const safeBody = sanitize(body.trim());
  const safeService = normalizeEinsatzServiceType(service_type);
  const status = publish_mode === 'draft' ? 'draft' : 'published';

  if (!safeTitle || !safeBody) {
    req.session.flash = { type: 'danger', text: 'Titel und Berichtstext sind erforderlich.' };
    return res.redirect(report ? `${basePath}/${report.id}/bearbeiten` : `${basePath}/neu`);
  }

  const attachments = mergeOperationReportAttachments(report ? report.attachments : null, req);
  if (attachments.length > MAX_EINSATZBERICHT_ATTACHMENTS) {
    req.session.flash = { type: 'danger', text: `Maximal ${MAX_EINSATZBERICHT_ATTACHMENTS} Bilder pro Einsatzbericht.` };
    return res.redirect(report ? `${basePath}/${report.id}/bearbeiten` : `${basePath}/neu`);
  }

  if (report) {
    const removedAttachments = parseAttachmentsJson(report.attachments).filter(url => !attachments.includes(url));
    deleteUploadFiles(removedAttachments);
  }

  const attachmentsJson = attachments.length ? JSON.stringify(attachments) : null;
  const additionalBytes = estimateTextBytes(safeTitle) + estimateTextBytes(safeLocation) +
    estimateTextBytes(safeIncidentAt) + estimateTextBytes(safeSummary) + estimateTextBytes(safeBody) +
    estimateTextBytes(attachmentsJson || '') + uploadFilesTotalBytes(req.files || []);
  const redirectPath = report ? `${basePath}/${report.id}` : basePath;

  rejectIfStorageFull(project.id, additionalBytes, req, res, redirectPath, () => {
    if (report) {
      db.run(`UPDATE operation_reports SET title = ?, service_type = ?, location = ?, incident_at = ?, summary = ?, body = ?, attachments = ?, status = ?,
        published_at = CASE WHEN ? = 'published' THEN COALESCE(published_at, CURRENT_TIMESTAMP) ELSE published_at END,
        updated_at = CURRENT_TIMESTAMP
        WHERE id = ? AND project_id = ?`,
      [safeTitle, safeService, safeLocation, safeIncidentAt, safeSummary, safeBody, attachmentsJson, status, status, report.id, project.id],
      err => {
        if (err) {
          req.session.flash = { type: 'danger', text: 'Einsatzbericht konnte nicht gespeichert werden.' };
          return res.redirect(`${basePath}/${report.id}/bearbeiten`);
        }
        req.session.flash = { type: 'success', text: status === 'published' ? 'Einsatzbericht aktualisiert und veröffentlicht.' : 'Entwurf gespeichert.' };
        res.redirect(`${basePath}/${report.id}`);
      });
      return;
    }

    db.run(`INSERT INTO operation_reports
      (project_id, author_id, title, service_type, location, incident_at, summary, body, attachments, status, published_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CASE WHEN ? = 'published' THEN CURRENT_TIMESTAMP ELSE NULL END)`,
    [project.id, req.session.user.id, safeTitle, safeService, safeLocation, safeIncidentAt, safeSummary, safeBody, attachmentsJson, status, status],
    function (err) {
      if (err) {
        deleteUploadFiles(attachments);
        req.session.flash = { type: 'danger', text: 'Einsatzbericht konnte nicht erstellt werden.' };
        return res.redirect(`${basePath}/neu`);
      }
      req.session.flash = { type: 'success', text: status === 'published' ? 'Einsatzbericht veröffentlicht.' : 'Entwurf gespeichert.' };
      res.redirect(`${basePath}/${this.lastID}`);
    });
  });
}

function renderFeatureRequestsPage(req, res, project, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const basePath = getProjectFeatureRequestsPath(project, isCustomDomain);
  const homePath = getProjectHomePath(project, isCustomDomain);
  db.all(`SELECT fr.*, u.name AS author_name,
    (SELECT COUNT(*) FROM feature_request_votes v WHERE v.request_id = fr.id) AS vote_count,
    (SELECT COUNT(*) FROM feature_request_comments c WHERE c.request_id = fr.id) AS comment_count
    FROM feature_requests fr
    LEFT JOIN users u ON u.id = fr.user_id
    WHERE fr.project_id = ?
    ORDER BY vote_count DESC, fr.created_at DESC`, [project.id], (err, requests) => {
    if (err) return res.status(500).send('Database error');
    const userVotes = {};
    const loadVotes = callback => {
      if (!req.session.user) return callback();
      db.all('SELECT request_id FROM feature_request_votes WHERE user_id = ? AND request_id IN (SELECT id FROM feature_requests WHERE project_id = ?)',
        [req.session.user.id, project.id], (voteErr, rows) => {
          if (!voteErr && rows) rows.forEach(row => { userVotes[row.request_id] = true; });
          callback();
        });
    };
    loadVotes(() => {
      attachVisitorFeatureNav(req, res, project, navErr => {
        if (navErr) return res.status(500).send('Database error');
        res.render('project-feature-requests', {
          project,
          requests: requests || [],
          userVotes,
          isCustomDomain,
          basePath,
          homePath,
          categoryLabels: FEATURE_REQUEST_CATEGORY_LABELS,
          statusLabels: FEATURE_REQUEST_STATUS_LABELS,
          loginUrl: isCustomDomain ? `/login?returnTo=${encodeURIComponent(basePath)}` : `/forum/${project.slug}/login?returnTo=${encodeURIComponent(basePath)}`
        });
      });
    });
  });
}

function openFeatureRequestsPage(req, res, project, options = {}) {
  featureRequestsFeatureVisibleToVisitors(project, (visErr, visible) => {
    if (visErr) return res.status(500).send('Database error');
    if (!visible) return res.status(404).send('Feature Requests sind für dieses Projekt nicht verfügbar.');
    renderFeatureRequestsPage(req, res, project, options);
  });
}

function handleFeatureRequestSubmit(req, res, project, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const basePath = getProjectFeatureRequestsPath(project, isCustomDomain);
  const homePath = getProjectHomePath(project, isCustomDomain);
  const { title = '', description = '', category = 'other' } = req.body;
  const safeTitle = sanitize(title.trim());
  const safeDescription = sanitize(description.trim());
  const safeCategory = normalizeFeatureRequestCategory(category);

  featureRequestsFeatureVisibleToVisitors(project, (visErr, visible) => {
    if (visErr) return res.status(500).send('Database error');
    if (!visible) {
      req.session.flash = { type: 'danger', text: 'Feature Requests sind für dieses Projekt nicht verfügbar.' };
      return res.redirect(homePath);
    }
    if (!safeTitle || !safeDescription) {
      req.session.flash = { type: 'danger', text: 'Titel und Beschreibung sind erforderlich.' };
      return res.redirect(`${basePath}/neu`);
    }
    const additionalBytes = estimateTextBytes(safeTitle) + estimateTextBytes(safeDescription);
    rejectIfStorageFull(project.id, additionalBytes, req, res, `${basePath}/neu`, () => {
      runAutoModCheck(db, project, {
        text: `${safeTitle}\n${safeDescription}`,
        context: 'feature_request',
        userId: req.session.user.id,
        sanitizeFn: sanitize
      }, (modErr, modResult) => {
        if (modErr) return res.status(500).send('Database error');
        if (modResult && modResult.blocked) {
          req.session.flash = { type: 'danger', text: modResult.message || 'Feature Request durch Auto-Mod blockiert.' };
          return res.redirect(`${basePath}/neu`);
        }
      db.run(`INSERT INTO feature_requests (project_id, user_id, title, description, category, status)
        VALUES (?, ?, ?, ?, ?, 'open')`,
      [project.id, req.session.user.id, safeTitle, safeDescription, safeCategory],
      function(err) {
        if (err) {
          req.session.flash = { type: 'danger', text: 'Einreichung fehlgeschlagen.' };
          return res.redirect(basePath);
        }
        req.session.flash = { type: 'success', text: 'Feature Request eingereicht. Danke für deinen Vorschlag!' };
        res.redirect(`${basePath}/${this.lastID}`);
      });
      });
    });
  });
}

function handleFeatureRequestVote(req, res, project, requestId, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const basePath = getProjectFeatureRequestsPath(project, isCustomDomain);
  const detailPath = `${basePath}/${requestId}`;
  if (!req.session.user) {
    req.session.flash = { type: 'danger', text: 'Bitte melde dich an, um abzustimmen.' };
    return res.redirect(detailPath);
  }
  db.get('SELECT id FROM feature_requests WHERE id = ? AND project_id = ?', [requestId, project.id], (err, request) => {
    if (err || !request) return res.status(404).send('Feature Request nicht gefunden');
    db.get('SELECT id FROM feature_request_votes WHERE request_id = ? AND user_id = ?', [requestId, req.session.user.id], (voteErr, existing) => {
      if (voteErr) return res.status(500).send('Database error');
      if (existing) {
        db.run('DELETE FROM feature_request_votes WHERE id = ?', [existing.id], () => res.redirect(detailPath));
        return;
      }
      db.run('INSERT INTO feature_request_votes (request_id, user_id) VALUES (?, ?)', [requestId, req.session.user.id], insErr => {
        if (insErr) req.session.flash = { type: 'danger', text: 'Abstimmung fehlgeschlagen.' };
        res.redirect(detailPath);
      });
    });
  });
}

function renderFeatureRequestDetailPage(req, res, project, requestId, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const basePath = getProjectFeatureRequestsPath(project, isCustomDomain);
  const homePath = getProjectHomePath(project, isCustomDomain);
  db.get(`SELECT fr.*, u.name AS author_name,
    (SELECT COUNT(*) FROM feature_request_votes v WHERE v.request_id = fr.id) AS vote_count
    FROM feature_requests fr
    LEFT JOIN users u ON u.id = fr.user_id
    WHERE fr.id = ? AND fr.project_id = ?`, [requestId, project.id], (err, request) => {
    if (err) return res.status(500).send('Database error');
    if (!request) return res.status(404).send('Feature Request nicht gefunden');
    db.all(`SELECT c.*, u.name AS author_name
      FROM feature_request_comments c
      LEFT JOIN users u ON u.id = c.user_id
      WHERE c.request_id = ?
      ORDER BY c.created_at ASC`, [requestId], (commentErr, comments) => {
      if (commentErr) return res.status(500).send('Database error');
      const finishRender = (userVoted, canManage) => {
        attachVisitorFeatureNav(req, res, project, navErr => {
          if (navErr) return res.status(500).send('Database error');
          res.render('project-feature-request-detail', {
            project,
            request,
            comments: comments || [],
            userVoted: !!userVoted,
            canManage: !!canManage,
            isCustomDomain,
            basePath,
            homePath,
            categoryLabels: FEATURE_REQUEST_CATEGORY_LABELS,
            statusLabels: FEATURE_REQUEST_STATUS_LABELS,
            loginUrl: isCustomDomain ? `/login?returnTo=${encodeURIComponent(`${basePath}/${requestId}`)}` : `/forum/${project.slug}/login?returnTo=${encodeURIComponent(`${basePath}/${requestId}`)}`
          });
        });
      };
      if (!req.session.user) return finishRender(false, false);
      db.get('SELECT id FROM feature_request_votes WHERE request_id = ? AND user_id = ?', [requestId, req.session.user.id], (voteErr, voteRow) => {
        if (voteErr) return res.status(500).send('Database error');
        userHasProjectPermission(req.session.user.id, project.id, 'manage_feature_requests', (permErr, canManage) => {
          if (permErr) return res.status(500).send('Database error');
          finishRender(voteRow, canManage);
        });
      });
    });
  });
}

function openFeatureRequestDetailPage(req, res, project, requestId, options = {}) {
  featureRequestsFeatureVisibleToVisitors(project, (visErr, visible) => {
    if (visErr) return res.status(500).send('Database error');
    if (!visible) return res.status(404).send('Feature Requests sind für dieses Projekt nicht verfügbar.');
    renderFeatureRequestDetailPage(req, res, project, requestId, options);
  });
}

function handleFeatureRequestComment(req, res, project, requestId, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const basePath = getProjectFeatureRequestsPath(project, isCustomDomain);
  const detailPath = `${basePath}/${requestId}`;
  const { content = '' } = req.body;
  const safeContent = sanitize(String(content).trim());

  if (!req.session.user) {
    req.session.flash = { type: 'danger', text: 'Bitte melde dich an, um zu kommentieren.' };
    return res.redirect(detailPath);
  }
  if (!safeContent) {
    req.session.flash = { type: 'danger', text: 'Kommentar darf nicht leer sein.' };
    return res.redirect(detailPath);
  }

  featureRequestsFeatureVisibleToVisitors(project, (visErr, visible) => {
    if (visErr) return res.status(500).send('Database error');
    if (!visible) {
      req.session.flash = { type: 'danger', text: 'Feature Requests sind für dieses Projekt nicht verfügbar.' };
      return res.redirect(getProjectHomePath(project, isCustomDomain));
    }
    db.get('SELECT id FROM feature_requests WHERE id = ? AND project_id = ?', [requestId, project.id], (err, request) => {
      if (err) return res.status(500).send('Database error');
      if (!request) return res.status(404).send('Feature Request nicht gefunden');
      checkProjectBan(project.id, req.session.user.id, (banErr, isBanned, banRow) => {
        if (banErr) return res.status(500).send('Database error');
        if (isBanned) {
          req.session.flash = { type: 'danger', text: formatBanFlash(banRow) };
          return res.redirect(detailPath);
        }
        rejectIfStorageFull(project.id, estimateTextBytes(safeContent), req, res, detailPath, () => {
          runAutoModCheck(db, project, {
            text: safeContent,
            context: 'comment',
            userId: req.session.user.id,
            sanitizeFn: sanitize
          }, (modErr, modResult) => {
            if (modErr) return res.status(500).send('Database error');
            if (modResult && modResult.blocked) {
              req.session.flash = { type: 'danger', text: modResult.message || 'Kommentar durch Auto-Mod blockiert.' };
              return res.redirect(detailPath);
            }
          db.run('INSERT INTO feature_request_comments (request_id, user_id, content) VALUES (?, ?, ?)',
            [requestId, req.session.user.id, safeContent],
            insErr => {
              if (insErr) {
                req.session.flash = { type: 'danger', text: 'Kommentar konnte nicht gespeichert werden.' };
              } else {
                req.session.flash = { type: 'success', text: 'Kommentar hinzugefügt.' };
              }
              res.redirect(detailPath);
            });
          });
        });
      });
    });
  });
}

function handleFeatureRequestCommentDelete(req, res, project, requestId, commentId, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const basePath = getProjectFeatureRequestsPath(project, isCustomDomain);
  const detailPath = `${basePath}/${requestId}`;

  if (!req.session.user) return res.status(403).send('Nicht angemeldet');

  db.get(`SELECT c.* FROM feature_request_comments c
    JOIN feature_requests fr ON fr.id = c.request_id
    WHERE c.id = ? AND c.request_id = ? AND fr.project_id = ?`, [commentId, requestId, project.id], (err, comment) => {
    if (err) return res.status(500).send('Database error');
    if (!comment) return res.status(404).send('Kommentar nicht gefunden');
    const isAuthor = comment.user_id === req.session.user.id;
    userHasProjectPermission(req.session.user.id, project.id, 'manage_feature_requests', (permErr, canManage) => {
      if (permErr) return res.status(500).send('Database error');
      if (!isAuthor && !canManage) return res.status(403).send('Keine Berechtigung');
      db.run('DELETE FROM feature_request_comments WHERE id = ?', [commentId], delErr => {
        if (delErr) {
          req.session.flash = { type: 'danger', text: 'Kommentar konnte nicht gelöscht werden.' };
        } else {
          req.session.flash = { type: 'success', text: 'Kommentar gelöscht.' };
        }
        res.redirect(detailPath);
      });
    });
  });
}

function renderApplicationsPage(req, res, project, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const basePath = getProjectApplicationsPath(project, isCustomDomain);
  const homePath = getProjectHomePath(project, isCustomDomain);
  const loadOwnApplication = callback => {
    if (!req.session.user) return callback(null, null);
    db.get(`SELECT * FROM applications WHERE project_id = ? AND user_id = ? ORDER BY created_at DESC LIMIT 1`,
      [project.id, req.session.user.id], (err, row) => callback(err, row || null));
  };
  loadOwnApplication((err, ownApplication) => {
    if (err) return res.status(500).send('Database error');
    const hasOpenApplication = ownApplication && ['pending', 'reviewing'].includes(ownApplication.status);
    res.render('project-applications', {
      project,
      ownApplication,
      hasOpenApplication,
      isCustomDomain,
      basePath,
      homePath,
      typeLabels: APPLICATION_TYPE_LABELS,
      statusLabels: APPLICATION_STATUS_LABELS,
      loginUrl: isCustomDomain ? `/login?returnTo=${encodeURIComponent(basePath)}` : `/forum/${project.slug}/login?returnTo=${encodeURIComponent(basePath)}`
    });
  });
}

function openApplicationsPage(req, res, project, options = {}) {
  applicationsFeatureVisibleToVisitors(project, (visErr, visible) => {
    if (visErr) return res.status(500).send('Database error');
    if (!visible) return res.status(404).send('Bewerbungsportal ist für dieses Projekt nicht verfügbar.');
    renderApplicationsPage(req, res, project, options);
  });
}

function openOwnAktePage(req, res, project, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const basePath = getProjectAktePath(project, isCustomDomain);
  const homePath = getProjectHomePath(project, isCustomDomain);
  if (!req.session.user) {
    req.session.returnTo = safeRedirectPath(req.originalUrl, basePath);
    req.session.flash = { type: 'warning', text: 'Bitte melde dich an, um deine Akte zu sehen.' };
    return res.redirect(getLoginRedirectUrl(req));
  }
  aktenOwnViewVisibleToVisitors(project, (visErr, visible) => {
    if (visErr) return res.status(500).send('Database error');
    if (!visible) {
      req.session.flash = { type: 'warning', text: 'Die eigene Akte ist in diesem Forum nicht freigeschaltet.' };
      return res.redirect(homePath);
    }
    ensureProjectMember(project.id, req.session.user.id, () => {
      ensureCitizenAkte(project.id, req.session.user.id, (akteErr, akteRow) => {
        if (akteErr) return res.status(500).send('Database error');
        if (!akteRow) {
          req.session.flash = { type: 'danger', text: 'Akte konnte nicht geladen werden.' };
          return res.redirect(homePath);
        }
        db.get(
          `SELECT a.*, u.name AS account_name,
            COALESCE(NULLIF(a.ic_birthdate, ''), pm.ic_birthdate, '') AS ic_birthdate_display
           FROM citizen_akten a
           JOIN users u ON u.id = a.user_id
           LEFT JOIN project_members pm ON pm.project_id = a.project_id AND pm.user_id = a.user_id
           WHERE a.id = ? AND a.project_id = ? AND a.user_id = ?`,
          [akteRow.id, project.id, req.session.user.id],
          (loadErr, akte) => {
            if (loadErr || !akte) return res.status(500).send('Database error');
            db.all(
              `SELECT e.*, u.name AS author_name
               FROM akte_entries e
               LEFT JOIN users u ON u.id = e.created_by
               WHERE e.akte_id = ? AND e.project_id = ?
               ORDER BY e.created_at DESC, e.id DESC`,
              [akte.id, project.id],
              (entriesErr, entries) => {
                if (entriesErr) return res.status(500).send('Database error');
                attachVisitorFeatureNav(req, res, project, () => {
                  res.render('project-akte', {
                    project,
                    akte,
                    entries: withAkteEntryAttachmentLists(entries || []),
                    isCustomDomain,
                    basePath,
                    homePath,
                    entryTypeLabels: AKTE_ENTRY_TYPE_LABELS,
                    statusLabels: AKTE_STATUS_LABELS,
                    formatIcBirthdateDisplay,
                    formatAktePaymentLabel
                  });
                });
              }
            );
          }
        );
      });
    });
  });
}

function bescheideVisibleToPlayer(project, callback) {
  if (!aktenFeatureEnabled(project)) return callback(null, false);
  projectHasPaidPackageForAddons(project, (err, hasPaid) => {
    if (err) return callback(err);
    callback(null, !!hasPaid);
  });
}

function loadPlayerStrafbescheid(project, userId, entryId, callback) {
  db.get(
    `SELECT e.*, a.user_id AS akte_user_id, a.ic_name, a.id AS akte_id_ref, a.ic_birthdate,
      u.name AS account_name, author.name AS author_name, payer.name AS paid_by_name,
      COALESCE(NULLIF(a.ic_birthdate, ''), pm.ic_birthdate, '') AS ic_birthdate_display
     FROM akte_entries e
     JOIN citizen_akten a ON a.id = e.akte_id
     JOIN users u ON u.id = a.user_id
     LEFT JOIN users author ON author.id = e.created_by
     LEFT JOIN users payer ON payer.id = e.paid_by
     LEFT JOIN project_members pm ON pm.project_id = a.project_id AND pm.user_id = a.user_id
     WHERE e.id = ? AND e.project_id = ? AND a.user_id = ? AND e.pdf_sent_at IS NOT NULL`,
    [entryId, project.id, userId],
    callback
  );
}

function markStrafbescheidRead(entryId, callback) {
  db.run(
    `UPDATE akte_entries SET pdf_read_at = COALESCE(pdf_read_at, CURRENT_TIMESTAMP)
     WHERE id = ? AND pdf_sent_at IS NOT NULL`,
    [entryId],
    callback || (() => {})
  );
}

function openBescheidePage(req, res, project, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const basePath = getProjectBescheidePath(project, isCustomDomain);
  const homePath = getProjectHomePath(project, isCustomDomain);
  if (!req.session.user) {
    req.session.returnTo = safeRedirectPath(req.originalUrl, basePath);
    req.session.flash = { type: 'warning', text: 'Bitte melde dich an, um deine Bescheide zu sehen.' };
    return res.redirect(getLoginRedirectUrl(req));
  }
  bescheideVisibleToPlayer(project, (visErr, visible) => {
    if (visErr) return res.status(500).send('Database error');
    if (!visible) {
      req.session.flash = { type: 'warning', text: 'Bescheide sind in diesem Forum nicht verfügbar.' };
      return res.redirect(homePath);
    }
    db.all(
      `SELECT e.id, e.title, e.meta, e.body, e.created_at, e.pdf_sent_at, e.pdf_read_at,
        e.payment_status, e.paid_at, e.paid_note, e.is_active, a.ic_name
       FROM akte_entries e
       JOIN citizen_akten a ON a.id = e.akte_id
       WHERE e.project_id = ? AND a.user_id = ? AND e.pdf_sent_at IS NOT NULL
       ORDER BY e.pdf_sent_at DESC, e.id DESC`,
      [project.id, req.session.user.id],
      (err, rows) => {
        if (err) return res.status(500).send('Database error');
        attachVisitorFeatureNav(req, res, project, () => {
          res.render('project-bescheide', {
            project,
            items: rows || [],
            isCustomDomain,
            basePath,
            homePath,
            paymentStatusLabels: AKTE_PAYMENT_STATUS_LABELS,
            formatAktePaymentLabel
          });
        });
      }
    );
  });
}

function openBescheidDetailPage(req, res, project, entryId, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const basePath = getProjectBescheidePath(project, isCustomDomain);
  const homePath = getProjectHomePath(project, isCustomDomain);
  if (!req.session.user) {
    req.session.returnTo = safeRedirectPath(req.originalUrl, `${basePath}/${entryId}`);
    req.session.flash = { type: 'warning', text: 'Bitte melde dich an.' };
    return res.redirect(getLoginRedirectUrl(req));
  }
  bescheideVisibleToPlayer(project, (visErr, visible) => {
    if (visErr) return res.status(500).send('Database error');
    if (!visible) {
      req.session.flash = { type: 'warning', text: 'Bescheide sind in diesem Forum nicht verfügbar.' };
      return res.redirect(homePath);
    }
    loadPlayerStrafbescheid(project, req.session.user.id, entryId, (err, entry) => {
      if (err) return res.status(500).send('Database error');
      if (!entry) {
        req.session.flash = { type: 'danger', text: 'Bescheid nicht gefunden oder noch nicht an deinen Account gesendet.' };
        return res.redirect(basePath);
      }
      const akte = {
        id: entry.akte_id,
        ic_name: entry.ic_name,
        account_name: entry.account_name,
        ic_birthdate: entry.ic_birthdate,
        ic_birthdate_display: entry.ic_birthdate_display
      };
      loadStrafbescheidTemplate(project.id, (tplErr, template) => {
        if (tplErr) return res.status(500).send('Database error');
        const payload = buildStrafbescheidViewPayload(project, akte, entry);
        markStrafbescheidRead(entry.id);
        attachVisitorFeatureNav(req, res, project, () => {
          res.render('admin-project-akte-strafbescheid', {
            project,
            akte,
            entry: {
              ...entry,
              attachmentList: parseAttachmentsJson(entry.attachments)
            },
            aktenzeichen: payload.aktenzeichen,
            issuedAtLabel: payload.issuedAtLabel,
            entryTypeLabels: AKTE_ENTRY_TYPE_LABELS,
            formatIcBirthdateDisplay,
            backUrl: basePath,
            pdfUrl: `${basePath}/${entry.id}/pdf`,
            pdfTemplate: resolveStrafbescheidTemplate(template, payload.pdfDataBase),
            rpDisclaimerHeadline: RP_DISCLAIMER_HEADLINE,
            rpDisclaimerBody: RP_DISCLAIMER_BODY,
            isPlayerView: true,
            paymentLabel: formatAktePaymentLabel(entry)
          });
        });
      });
    });
  });
}

function sendPlayerStrafbescheidPdf(req, res, project, entryId, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const basePath = getProjectBescheidePath(project, isCustomDomain);
  const homePath = getProjectHomePath(project, isCustomDomain);
  if (!req.session.user) {
    req.session.returnTo = safeRedirectPath(req.originalUrl, `${basePath}/${entryId}/pdf`);
    return res.redirect(getLoginRedirectUrl(req));
  }
  bescheideVisibleToPlayer(project, (visErr, visible) => {
    if (visErr) return res.status(500).send('Database error');
    if (!visible) {
      req.session.flash = { type: 'warning', text: 'Bescheide sind in diesem Forum nicht verfügbar.' };
      return res.redirect(homePath);
    }
    loadPlayerStrafbescheid(project, req.session.user.id, entryId, (err, entry) => {
      if (err) return res.status(500).send('Database error');
      if (!entry) {
        req.session.flash = { type: 'danger', text: 'Bescheid nicht gefunden oder noch nicht an deinen Account gesendet.' };
        return res.redirect(basePath);
      }
      const akte = {
        id: entry.akte_id,
        ic_name: entry.ic_name,
        account_name: entry.account_name,
        ic_birthdate: entry.ic_birthdate,
        ic_birthdate_display: entry.ic_birthdate_display
      };
      loadStrafbescheidTemplate(project.id, async (tplErr, template) => {
        if (tplErr) return res.status(500).send('Database error');
        const payload = buildStrafbescheidViewPayload(project, akte, entry);
        try {
          const pdfBuffer = await buildStrafbescheidPdfBuffer({
            ...payload.pdfDataBase,
            template
          });
          markStrafbescheidRead(entry.id);
          const filename = strafbescheidDownloadName(payload.aktenzeichen);
          res.setHeader('Content-Type', 'application/pdf');
          res.setHeader('Content-Disposition', `inline; filename="${filename}"`);
          res.setHeader('Content-Length', pdfBuffer.length);
          res.send(pdfBuffer);
        } catch (pdfErr) {
          console.error('Player Strafbescheid PDF failed', pdfErr);
          req.session.flash = { type: 'danger', text: 'PDF konnte nicht geladen werden.' };
          res.redirect(basePath);
        }
      });
    });
  });
}

function openIcBirthdatePage(req, res, project, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const basePath = getProjectIcBirthdatePath(project, isCustomDomain);
  const homePath = getProjectHomePath(project, isCustomDomain);
  if (!req.session.user) {
    req.session.returnTo = safeRedirectPath(req.originalUrl, basePath);
    req.session.flash = { type: 'warning', text: 'Bitte melde dich an.' };
    return res.redirect(getLoginRedirectUrl(req));
  }
  if (!icBirthdateEnabled(project)) {
    req.session.flash = { type: 'info', text: 'Geburtsdatum-Angabe ist in diesem Forum nicht aktiviert.' };
    return res.redirect(homePath);
  }
  ensureProjectMember(project.id, req.session.user.id, () => {
    db.get(
      'SELECT ic_birthdate FROM project_members WHERE project_id = ? AND user_id = ?',
      [project.id, req.session.user.id],
      (err, member) => {
        if (err) return res.status(500).send('Database error');
        attachVisitorFeatureNav(req, res, project, () => {
          res.render('project-ic-birthdate', {
            project,
            isCustomDomain,
            basePath,
            homePath,
            currentBirthdate: member && member.ic_birthdate ? member.ic_birthdate : '',
            birthdateMode: getBirthdateMode(project),
            birthdateFieldLabel: getBirthdateFieldLabel(project),
            birthdateHelpText: getBirthdateHelpText(project),
            formatIcBirthdateDisplay
          });
        });
      }
    );
  });
}

function handleIcBirthdateSubmit(req, res, project, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const basePath = getProjectIcBirthdatePath(project, isCustomDomain);
  const homePath = getProjectHomePath(project, isCustomDomain);
  if (!req.session.user) {
    req.session.flash = { type: 'warning', text: 'Bitte melde dich an.' };
    return res.redirect(getLoginRedirectUrl(req));
  }
  if (!icBirthdateEnabled(project)) {
    req.session.flash = { type: 'info', text: 'Geburtsdatum-Angabe ist in diesem Forum nicht aktiviert.' };
    return res.redirect(homePath);
  }
  const safeBirthdate = normalizeIcBirthdate(String(req.body.ic_birthdate || '').trim());
  if (!safeBirthdate) {
    req.session.flash = { type: 'danger', text: `Bitte gib ein gültiges ${getBirthdateFieldLabel(project)} an (TT.MM.JJJJ).` };
    return res.redirect(basePath);
  }
  ensureProjectMember(project.id, req.session.user.id, memberErr => {
    if (memberErr) {
      req.session.flash = { type: 'danger', text: 'Speichern fehlgeschlagen.' };
      return res.redirect(basePath);
    }
    const additionalBytes = estimateTextBytes(safeBirthdate);
    rejectIfStorageFull(project.id, additionalBytes, req, res, basePath, () => {
      saveMemberIcBirthdate(project.id, req.session.user.id, safeBirthdate, saveErr => {
        if (saveErr) {
          req.session.flash = { type: 'danger', text: `${getBirthdateFieldLabel(project)} konnte nicht gespeichert werden.` };
          return res.redirect(basePath);
        }
        ensureCitizenAkte(project.id, req.session.user.id, () => {
          req.session.flash = { type: 'success', text: `${getBirthdateFieldLabel(project)} gespeichert.` };
          res.redirect(homePath);
        });
      });
    });
  });
}

function handleApplicationSubmit(req, res, project, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const basePath = getProjectApplicationsPath(project, isCustomDomain);
  const homePath = getProjectHomePath(project, isCustomDomain);
  const {
    ic_name = '',
    discord = '',
    age = '',
    application_type = 'civilian',
    desired_role = '',
    experience = '',
    motivation = '',
    character_concept = ''
  } = req.body;

  const safeIcName = sanitize(ic_name.trim());
  const safeDiscord = sanitize(discord.trim());
  const safeAge = sanitize(age.trim());
  const safeDesiredRole = sanitize(desired_role.trim());
  const safeExperience = sanitize(experience.trim());
  const safeMotivation = sanitize(motivation.trim());
  const safeCharacterConcept = sanitize(character_concept.trim());
  const safeType = normalizeApplicationType(application_type);

  applicationsFeatureVisibleToVisitors(project, (visErr, visible) => {
    if (visErr) return res.status(500).send('Database error');
    if (!visible) {
      req.session.flash = { type: 'danger', text: 'Bewerbungsportal ist für dieses Projekt nicht verfügbar.' };
      return res.redirect(homePath);
    }
    if (!safeIcName || !safeDiscord || !safeMotivation) {
      req.session.flash = { type: 'danger', text: 'IC-Name, Discord und Motivation sind erforderlich.' };
      return res.redirect(`${basePath}/neu`);
    }
    db.get(`SELECT id FROM applications WHERE project_id = ? AND user_id = ? AND status IN ('pending', 'reviewing')`,
      [project.id, req.session.user.id], (openErr, openRow) => {
        if (openErr) return res.status(500).send('Database error');
        if (openRow) {
          req.session.flash = { type: 'warning', text: 'Du hast bereits eine offene Bewerbung. Bitte warte auf die Bearbeitung.' };
          return res.redirect(basePath);
        }
        const additionalBytes = estimateTextBytes(safeIcName) + estimateTextBytes(safeDiscord) +
          estimateTextBytes(safeAge) + estimateTextBytes(safeDesiredRole) + estimateTextBytes(safeExperience) +
          estimateTextBytes(safeMotivation) + estimateTextBytes(safeCharacterConcept);
        rejectIfStorageFull(project.id, additionalBytes, req, res, `${basePath}/neu`, () => {
          runAutoModCheck(db, project, {
            text: `${safeIcName}\n${safeDiscord}\n${safeMotivation}\n${safeExperience}\n${safeCharacterConcept}`,
            context: 'application',
            userId: req.session.user.id,
            sanitizeFn: sanitize
          }, (modErr, modResult) => {
            if (modErr) return res.status(500).send('Database error');
            if (modResult && modResult.blocked) {
              req.session.flash = { type: 'danger', text: modResult.message || 'Bewerbung durch Auto-Mod blockiert.' };
              return res.redirect(`${basePath}/neu`);
            }
          db.run(`INSERT INTO applications (
            project_id, user_id, ic_name, discord, age, application_type, desired_role, experience, motivation, character_concept, status
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')`,
          [project.id, req.session.user.id, safeIcName, safeDiscord, safeAge, safeType, safeDesiredRole, safeExperience, safeMotivation, safeCharacterConcept],
          err => {
            req.session.flash = {
              type: err ? 'danger' : 'success',
              text: err ? 'Bewerbung konnte nicht gesendet werden.' : 'Bewerbung eingereicht. Das Team meldet sich bei dir.'
            };
            res.redirect(basePath);
          });
          });
        });
      });
  });
}

function renderDocsIndexPage(req, res, project, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const basePath = getProjectDocsPath(project, isCustomDomain);
  const homePath = getProjectHomePath(project, isCustomDomain);
  db.all('SELECT * FROM doc_pages WHERE project_id = ? AND published = 1 ORDER BY COALESCE(parent_id, 0), position, title', [project.id], (err, pages) => {
    if (err) return res.status(500).send('Database error');
    const docsView = prepareDocsPublicView(pages || [], null);
    res.render('project-docs', {
      project,
      pages: pages || [],
      isCustomDomain,
      basePath,
      homePath,
      docsView,
      pageTitle: 'Dokumentation',
      isDocsHome: true
    });
  });
}

function renderDocPage(req, res, project, page, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const basePath = getProjectDocsPath(project, isCustomDomain);
  const homePath = getProjectHomePath(project, isCustomDomain);
  db.all('SELECT * FROM doc_pages WHERE project_id = ? AND published = 1 ORDER BY COALESCE(parent_id, 0), position, title', [project.id], (err, allPages) => {
    if (err) return res.status(500).send('Database error');
    const docsView = prepareDocsPublicView(allPages || [], page);
    res.render('project-doc-page', {
      project,
      page,
      pageBodyHtml: sanitizeDocContent(page.body || ''),
      pageExcerpt: getDocExcerpt(page),
      pageUpdatedAt: page.updated_at ? new Date(page.updated_at).toLocaleDateString('de-DE') : null,
      isCustomDomain,
      basePath,
      homePath,
      docsView,
      pageTitle: page.title,
      isDocsHome: false
    });
  });
}

function openDocsPage(req, res, project, options = {}) {
  docsFeatureVisibleToVisitors(project, (visErr, visible) => {
    if (visErr) return res.status(500).send('Database error');
    if (!visible) return res.status(404).send('Dokumentation ist für dieses Projekt nicht verfügbar.');
    renderDocsIndexPage(req, res, project, options);
  });
}

function openEinsatzberichtePage(req, res, project, options = {}) {
  operationReportsFeatureVisibleToVisitors(project, (visErr, visible) => {
    if (visErr) return res.status(500).send('Database error');
    if (!visible) return res.status(404).send('Einsatzberichte sind für dieses Projekt nicht verfügbar.');
    renderEinsatzberichtePage(req, res, project, options);
  });
}

function ensureEinsatzberichteAuthoring(req, res, project, options, callback) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const homePath = getProjectHomePath(project, isCustomDomain);
  const basePath = getProjectEinsatzberichtePath(project, isCustomDomain);
  if (!operationReportsFeatureEnabled(project)) {
    req.session.flash = { type: 'danger', text: 'Einsatzberichte sind deaktiviert. Der Projektinhaber kann sie unter Einstellungen → Module einschalten.' };
    return res.redirect(homePath);
  }
  sessionCanCreateEinsatzberichte(req, project, (permErr, allowed) => {
    if (permErr) return res.status(500).send('Database error');
    if (!allowed) {
      return res.status(403).send('Keine Berechtigung, Einsatzberichte zu erstellen. Bitte im Admin unter Rollen die Berechtigung „Einsatzberichte erstellen“ vergeben und die Rolle dem Benutzer zuweisen.');
    }
    callback(null, basePath);
  });
}

function openVehiclePage(req, res, project, options = {}) {
  vehicleFeatureVisibleToVisitors(project, (visErr, visible) => {
    if (visErr) {
      console.error('openVehiclePage visibility check failed', visErr.message);
      return res.status(500).send('Database error');
    }
    if (!visible) return res.status(404).send('Fahrzeug-Anmeldungen sind für dieses Projekt nicht verfügbar.');
    renderVehiclePage(req, res, project, options);
  });
}

function handleUserVehicleUnregisterRequest(req, res, project, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const vehiclePath = getProjectVehiclePath(project, isCustomDomain);
  const registrationId = Number(req.params.id);

  if (!req.session.user) {
    req.session.flash = { type: 'warning', text: 'Bitte melde dich an.' };
    return res.redirect(vehiclePath);
  }

  vehicleFeatureVisibleToVisitors(project, (visErr, visible) => {
    if (visErr) return res.status(500).send('Database error');
    if (!visible) {
      req.session.flash = { type: 'danger', text: 'Fahrzeug-Anmeldungen sind für dieses Projekt nicht verfügbar.' };
      return res.redirect(getProjectHomePath(project, isCustomDomain));
    }

    db.get('SELECT id, user_id, status, license_plate FROM vehicle_registrations WHERE id = ? AND project_id = ?',
      [registrationId, project.id], (err, row) => {
        if (err || !row) {
          req.session.flash = { type: 'danger', text: 'Fahrzeug wurde nicht gefunden.' };
          return res.redirect(vehiclePath);
        }
        if (row.user_id !== req.session.user.id) {
          req.session.flash = { type: 'danger', text: 'Du kannst nur eigene Fahrzeuge abmelden.' };
          return res.redirect(vehiclePath);
        }
        if (row.status !== 'approved') {
          req.session.flash = { type: 'danger', text: 'Nur angemeldete Fahrzeuge können abgemeldet werden.' };
          return res.redirect(vehiclePath);
        }
        const changes = buildVehicleRegistrationChanges(row, { status: 'unregister_pending' }, ['status']);
        const logBytes = estimateVehicleLogBytes('Abmeldung beantragt', changes);
        rejectIfStorageFull(project.id, logBytes, req, res, vehiclePath, () => {
          db.run(`UPDATE vehicle_registrations
            SET status = 'unregister_pending', updated_at = CURRENT_TIMESTAMP
            WHERE id = ? AND project_id = ?`, [registrationId, project.id], err2 => {
            if (err2) {
              req.session.flash = { type: 'danger', text: 'Abmeldung konnte nicht beantragt werden.' };
              return res.redirect(vehiclePath);
            }
            logVehicleRegistrationChange({
              projectId: project.id,
              registrationId,
              actorId: req.session.user.id,
              actorSource: 'player',
              action: 'unregister_request',
              summary: 'Abmeldung beantragt',
              changes
            }, () => {
              req.session.flash = {
                type: 'success',
                text: `Abmeldung für ${row.license_plate || 'dein Fahrzeug'} beantragt. Ein Admin muss diese bestätigen.`
              };
              res.redirect(vehiclePath);
            });
          });
        });
      });
  });
}

function handleUserVehicleUnregisterCancel(req, res, project, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const vehiclePath = getProjectVehiclePath(project, isCustomDomain);
  const registrationId = Number(req.params.id);

  if (!req.session.user) {
    req.session.flash = { type: 'warning', text: 'Bitte melde dich an.' };
    return res.redirect(vehiclePath);
  }

  db.get('SELECT id, user_id, status FROM vehicle_registrations WHERE id = ? AND project_id = ?',
    [registrationId, project.id], (err, row) => {
      if (err || !row) {
        req.session.flash = { type: 'danger', text: 'Fahrzeug wurde nicht gefunden.' };
        return res.redirect(vehiclePath);
      }
      if (row.user_id !== req.session.user.id) {
        req.session.flash = { type: 'danger', text: 'Du kannst nur eigene Abmeldungen zurückziehen.' };
        return res.redirect(vehiclePath);
      }
      if (row.status !== 'unregister_pending') {
        req.session.flash = { type: 'danger', text: 'Für dieses Fahrzeug liegt keine offene Abmeldung vor.' };
        return res.redirect(vehiclePath);
      }
      const changes = buildVehicleRegistrationChanges(row, { status: 'approved' }, ['status']);
      const logBytes = estimateVehicleLogBytes('Abmeldungsantrag zurückgezogen', changes);
      rejectIfStorageFull(project.id, logBytes, req, res, vehiclePath, () => {
        db.run(`UPDATE vehicle_registrations
          SET status = 'approved', updated_at = CURRENT_TIMESTAMP
          WHERE id = ? AND project_id = ?`, [registrationId, project.id], err2 => {
          if (err2) {
            req.session.flash = { type: 'danger', text: 'Abmeldung konnte nicht zurückgezogen werden.' };
            return res.redirect(vehiclePath);
          }
          logVehicleRegistrationChange({
            projectId: project.id,
            registrationId,
            actorId: req.session.user.id,
            actorSource: 'player',
            action: 'unregister_cancel',
            summary: 'Abmeldungsantrag zurückgezogen',
            changes
          }, () => {
            req.session.flash = { type: 'success', text: 'Abmeldungsantrag zurückgezogen. Dein Fahrzeug bleibt angemeldet.' };
            res.redirect(vehiclePath);
          });
        });
      });
    });
}

function renderServerStatusPage(req, res, project, options = {}) {
  const isCustomDomain = options.isCustomDomain || !!req.customDomainProject;
  const serverStatusPath = getProjectServerStatusPath(project, isCustomDomain);
  const homePath = getProjectHomePath(project, isCustomDomain);

  getStatusDashboard(db, project, (dashErr, dashboard) => {
    if (dashErr) return res.status(500).send('Status konnte nicht geladen werden.');
    res.render('project-server-status', {
      project,
      isCustomDomain,
      serverStatusPath,
      homePath,
      dashboard,
      statusLabels: STATUS_LABELS,
      gameTypeLabels: GAME_TYPE_LABELS
    });
  });
}

function openServerStatusPage(req, res, project, options = {}) {
  serverStatusFeatureVisibleToVisitors(project, (visErr, visible) => {
    if (visErr) return res.status(500).send('Database error');
    if (!visible) return res.status(404).send('Server-Status ist für dieses Projekt nicht verfügbar.');
    renderServerStatusPage(req, res, project, options);
  });
}

app.get('/forum/:projectSlug/server-status', (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    openServerStatusPage(req, res, project);
  });
});

app.get('/server-status', (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  openServerStatusPage(req, res, req.customDomainProject, { isCustomDomain: true });
});

app.get('/forum/:projectSlug/vehicles', (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    openVehiclePage(req, res, project);
  });
});

app.post('/forum/:projectSlug/vehicles/register', requireAuth, contentLimiter, (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    handleVehicleRegistration(req, res, project);
  });
});

app.post('/forum/:projectSlug/vehicles/:id/edit', requireAuth, contentLimiter, (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    handleUserVehicleUpdate(req, res, project);
  });
});

app.post('/forum/:projectSlug/vehicles/:id/request-unregister', requireAuth, contentLimiter, (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    handleUserVehicleUnregisterRequest(req, res, project);
  });
});

app.post('/forum/:projectSlug/vehicles/:id/cancel-unregister', requireAuth, contentLimiter, (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    handleUserVehicleUnregisterCancel(req, res, project);
  });
});

app.get('/vehicles', (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  openVehiclePage(req, res, req.customDomainProject, { isCustomDomain: true });
});

app.post('/vehicles/register', requireAuth, contentLimiter, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  handleVehicleRegistration(req, res, req.customDomainProject, { isCustomDomain: true });
});

app.post('/vehicles/:id/edit', requireAuth, contentLimiter, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  handleUserVehicleUpdate(req, res, req.customDomainProject, { isCustomDomain: true });
});

app.post('/vehicles/:id/request-unregister', requireAuth, contentLimiter, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  handleUserVehicleUnregisterRequest(req, res, req.customDomainProject, { isCustomDomain: true });
});

app.post('/vehicles/:id/cancel-unregister', requireAuth, contentLimiter, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  handleUserVehicleUnregisterCancel(req, res, req.customDomainProject, { isCustomDomain: true });
});

app.get('/forum/:projectSlug/feature-requests', (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    openFeatureRequestsPage(req, res, project);
  });
});

app.get('/forum/:projectSlug/feature-requests/neu', requireAuth, (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    featureRequestsFeatureVisibleToVisitors(project, (visErr, visible) => {
      if (visErr || !visible) return res.status(404).send('Feature Requests sind nicht verfügbar.');
      res.render('project-feature-request-form', {
        project,
        isCustomDomain: false,
        basePath: getProjectFeatureRequestsPath(project, false),
        homePath: getProjectHomePath(project, false),
        categoryLabels: FEATURE_REQUEST_CATEGORY_LABELS,
        categories: FEATURE_REQUEST_CATEGORIES
      });
    });
  });
});

app.post('/forum/:projectSlug/feature-requests/neu', requireAuth, contentLimiter, (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    handleFeatureRequestSubmit(req, res, project);
  });
});

app.post('/forum/:projectSlug/feature-requests/:id/vote', requireAuth, (req, res) => {
  const requestId = Number(req.params.id);
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    handleFeatureRequestVote(req, res, project, requestId);
  });
});

app.get('/forum/:projectSlug/feature-requests/:id', (req, res) => {
  const requestId = Number(req.params.id);
  if (!requestId) return res.status(404).send('Feature Request nicht gefunden');
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    openFeatureRequestDetailPage(req, res, project, requestId);
  });
});

app.post('/forum/:projectSlug/feature-requests/:id/comment', requireAuth, contentLimiter, (req, res) => {
  const requestId = Number(req.params.id);
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    handleFeatureRequestComment(req, res, project, requestId);
  });
});

app.post('/forum/:projectSlug/feature-requests/:id/comments/:commentId/delete', requireAuth, (req, res) => {
  const requestId = Number(req.params.id);
  const commentId = Number(req.params.commentId);
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    handleFeatureRequestCommentDelete(req, res, project, requestId, commentId);
  });
});

app.get('/forum/:projectSlug/bewerbungen', (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    openApplicationsPage(req, res, project);
  });
});

app.get('/forum/:projectSlug/akte', requireAuth, (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    openOwnAktePage(req, res, project);
  });
});

app.get('/akte', requireAuth, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  openOwnAktePage(req, res, req.customDomainProject, { isCustomDomain: true });
});

app.get('/forum/:projectSlug/bescheide', requireAuth, (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    openBescheidePage(req, res, project);
  });
});

app.get('/forum/:projectSlug/bescheide/:entryId/pdf', requireAuth, (req, res) => {
  const entryId = Number(req.params.entryId);
  if (!entryId) return res.status(404).send('Bescheid nicht gefunden');
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    sendPlayerStrafbescheidPdf(req, res, project, entryId);
  });
});

app.get('/forum/:projectSlug/bescheide/:entryId', requireAuth, (req, res) => {
  const entryId = Number(req.params.entryId);
  if (!entryId) return res.status(404).send('Bescheid nicht gefunden');
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    openBescheidDetailPage(req, res, project, entryId);
  });
});

app.get('/bescheide', requireAuth, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  openBescheidePage(req, res, req.customDomainProject, { isCustomDomain: true });
});

app.get('/bescheide/:entryId/pdf', requireAuth, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  const entryId = Number(req.params.entryId);
  if (!entryId) return res.status(404).send('Bescheid nicht gefunden');
  sendPlayerStrafbescheidPdf(req, res, req.customDomainProject, entryId, { isCustomDomain: true });
});

app.get('/bescheide/:entryId', requireAuth, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  const entryId = Number(req.params.entryId);
  if (!entryId) return res.status(404).send('Bescheid nicht gefunden');
  openBescheidDetailPage(req, res, req.customDomainProject, entryId, { isCustomDomain: true });
});

app.get('/forum/:projectSlug/ic-daten', requireAuth, (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    openIcBirthdatePage(req, res, project);
  });
});

app.post('/forum/:projectSlug/ic-daten', requireAuth, contentLimiter, (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    handleIcBirthdateSubmit(req, res, project);
  });
});

app.get('/ic-daten', requireAuth, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  openIcBirthdatePage(req, res, req.customDomainProject, { isCustomDomain: true });
});

app.post('/ic-daten', requireAuth, contentLimiter, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  handleIcBirthdateSubmit(req, res, req.customDomainProject, { isCustomDomain: true });
});

app.get('/forum/:projectSlug/bewerbungen/neu', requireAuth, (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    applicationsFeatureVisibleToVisitors(project, (visErr, visible) => {
      if (visErr || !visible) return res.status(404).send('Bewerbungsportal ist nicht verfügbar.');
      db.get(`SELECT id FROM applications WHERE project_id = ? AND user_id = ? AND status IN ('pending', 'reviewing')`,
        [project.id, req.session.user.id], (openErr, openRow) => {
          if (openErr) return res.status(500).send('Database error');
          if (openRow) {
            req.session.flash = { type: 'warning', text: 'Du hast bereits eine offene Bewerbung.' };
            return res.redirect(getProjectApplicationsPath(project, false));
          }
          res.render('project-application-form', {
            project,
            isCustomDomain: false,
            basePath: getProjectApplicationsPath(project, false),
            homePath: getProjectHomePath(project, false),
            typeLabels: APPLICATION_TYPE_LABELS,
            types: APPLICATION_TYPES
          });
        });
    });
  });
});

app.post('/forum/:projectSlug/bewerbungen/neu', requireAuth, contentLimiter, (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    handleApplicationSubmit(req, res, project);
  });
});

app.get('/forum/:projectSlug/docs', (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    openDocsPage(req, res, project);
  });
});

app.get('/forum/:projectSlug/docs/:pageSlug', (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    docsFeatureVisibleToVisitors(project, (visErr, visible) => {
      if (visErr) return res.status(500).send('Database error');
      if (!visible) return res.status(404).send('Dokumentation ist nicht verfügbar.');
      db.get('SELECT * FROM doc_pages WHERE project_id = ? AND slug = ? AND published = 1', [project.id, req.params.pageSlug], (err2, page) => {
        if (err2 || !page) return res.status(404).send('Seite nicht gefunden');
        renderDocPage(req, res, project, page);
      });
    });
  });
});

app.get('/feature-requests', (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  openFeatureRequestsPage(req, res, req.customDomainProject, { isCustomDomain: true });
});

app.get('/feature-requests/neu', requireAuth, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  const project = req.customDomainProject;
  featureRequestsFeatureVisibleToVisitors(project, (visErr, visible) => {
    if (visErr || !visible) return res.status(404).send('Feature Requests sind nicht verfügbar.');
    res.render('project-feature-request-form', {
      project,
      isCustomDomain: true,
      basePath: getProjectFeatureRequestsPath(project, true),
      homePath: getProjectHomePath(project, true),
      categoryLabels: FEATURE_REQUEST_CATEGORY_LABELS,
      categories: FEATURE_REQUEST_CATEGORIES
    });
  });
});

app.post('/feature-requests/neu', requireAuth, contentLimiter, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  handleFeatureRequestSubmit(req, res, req.customDomainProject, { isCustomDomain: true });
});

app.post('/feature-requests/:id/vote', requireAuth, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  handleFeatureRequestVote(req, res, req.customDomainProject, Number(req.params.id), { isCustomDomain: true });
});

app.get('/feature-requests/:id', (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  const requestId = Number(req.params.id);
  if (!requestId) return res.status(404).send('Feature Request nicht gefunden');
  openFeatureRequestDetailPage(req, res, req.customDomainProject, requestId, { isCustomDomain: true });
});

app.post('/feature-requests/:id/comment', requireAuth, contentLimiter, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  handleFeatureRequestComment(req, res, req.customDomainProject, Number(req.params.id), { isCustomDomain: true });
});

app.post('/feature-requests/:id/comments/:commentId/delete', requireAuth, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  handleFeatureRequestCommentDelete(req, res, req.customDomainProject, Number(req.params.id), Number(req.params.commentId), { isCustomDomain: true });
});

app.get('/bewerbungen', (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  openApplicationsPage(req, res, req.customDomainProject, { isCustomDomain: true });
});

app.get('/bewerbungen/neu', requireAuth, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  const project = req.customDomainProject;
  applicationsFeatureVisibleToVisitors(project, (visErr, visible) => {
    if (visErr || !visible) return res.status(404).send('Bewerbungsportal ist nicht verfügbar.');
    db.get(`SELECT id FROM applications WHERE project_id = ? AND user_id = ? AND status IN ('pending', 'reviewing')`,
      [project.id, req.session.user.id], (openErr, openRow) => {
        if (openErr) return res.status(500).send('Database error');
        if (openRow) {
          req.session.flash = { type: 'warning', text: 'Du hast bereits eine offene Bewerbung.' };
          return res.redirect(getProjectApplicationsPath(project, true));
        }
        res.render('project-application-form', {
          project,
          isCustomDomain: true,
          basePath: getProjectApplicationsPath(project, true),
          homePath: getProjectHomePath(project, true),
          typeLabels: APPLICATION_TYPE_LABELS,
          types: APPLICATION_TYPES
        });
      });
  });
});

app.post('/bewerbungen/neu', requireAuth, contentLimiter, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  handleApplicationSubmit(req, res, req.customDomainProject, { isCustomDomain: true });
});

app.get('/docs', (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  openDocsPage(req, res, req.customDomainProject, { isCustomDomain: true });
});

app.get('/docs/:pageSlug', (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  const project = req.customDomainProject;
  docsFeatureVisibleToVisitors(project, (visErr, visible) => {
    if (visErr) return res.status(500).send('Database error');
    if (!visible) return res.status(404).send('Dokumentation ist nicht verfügbar.');
    db.get('SELECT * FROM doc_pages WHERE project_id = ? AND slug = ? AND published = 1', [project.id, req.params.pageSlug], (err2, page) => {
      if (err2 || !page) return res.status(404).send('Seite nicht gefunden');
      renderDocPage(req, res, project, page, { isCustomDomain: true });
    });
  });
});

app.get('/forum/:projectSlug/einsatzberichte', (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    openEinsatzberichtePage(req, res, project);
  });
});

app.get('/forum/:projectSlug/einsatzberichte/neu', requireAuth, (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    ensureEinsatzberichteAuthoring(req, res, project, {}, () => {
      renderEinsatzberichtForm(req, res, project, null);
    });
  });
});

app.post('/forum/:projectSlug/einsatzberichte/neu', requireAuth, contentLimiter, uploadLimiter, uploadEinsatzberichte.array('attachments', MAX_EINSATZBERICHT_ATTACHMENTS), validateCsrfAfterMultipart, validateEinsatzberichteUploadMagic, (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    ensureEinsatzberichteAuthoring(req, res, project, {}, () => {
      saveOperationReport(req, res, project, null);
    });
  });
});

app.get('/forum/:projectSlug/einsatzberichte/:id', (req, res) => {
  const reportId = Number(req.params.id);
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    operationReportsFeatureVisibleToVisitors(project, (visErr, visible) => {
      if (visErr) return res.status(500).send('Database error');
      if (!visible) return res.status(404).send('Einsatzberichte sind für dieses Projekt nicht verfügbar.');
      db.get('SELECT * FROM operation_reports WHERE id = ? AND project_id = ?', [reportId, project.id], (err2, report) => {
        if (err2 || !report) return res.status(404).send('Einsatzbericht nicht gefunden');
        if (report.status !== 'published') {
          return userCanEditOperationReport(req, project, report, (permErr, canView) => {
            if (permErr) return res.status(500).send('Database error');
            if (!canView) return res.status(404).send('Einsatzbericht nicht gefunden');
            renderEinsatzberichtDetail(req, res, project, report);
          });
        }
        renderEinsatzberichtDetail(req, res, project, report);
      });
    });
  });
});

app.get('/forum/:projectSlug/einsatzberichte/:id/bearbeiten', requireAuth, (req, res) => {
  const reportId = Number(req.params.id);
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    ensureEinsatzberichteAuthoring(req, res, project, {}, () => {
      db.get('SELECT * FROM operation_reports WHERE id = ? AND project_id = ?', [reportId, project.id], (err2, report) => {
        if (err2 || !report) return res.status(404).send('Einsatzbericht nicht gefunden');
        userCanEditOperationReport(req, project, report, (permErr, canEdit) => {
          if (permErr) return res.status(500).send('Database error');
          if (!canEdit) return res.status(403).send('Keine Berechtigung, diesen Bericht zu bearbeiten.');
          renderEinsatzberichtForm(req, res, project, report);
        });
      });
    });
  });
});

app.post('/forum/:projectSlug/einsatzberichte/:id/bearbeiten', requireAuth, contentLimiter, uploadLimiter, uploadEinsatzberichte.array('attachments', MAX_EINSATZBERICHT_ATTACHMENTS), validateCsrfAfterMultipart, validateEinsatzberichteUploadMagic, (req, res) => {
  const reportId = Number(req.params.id);
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    ensureEinsatzberichteAuthoring(req, res, project, {}, () => {
      db.get('SELECT * FROM operation_reports WHERE id = ? AND project_id = ?', [reportId, project.id], (err2, report) => {
        if (err2 || !report) return res.status(404).send('Einsatzbericht nicht gefunden');
        userCanEditOperationReport(req, project, report, (permErr, canEdit) => {
          if (permErr) return res.status(500).send('Database error');
          if (!canEdit) return res.status(403).send('Keine Berechtigung, diesen Bericht zu bearbeiten.');
          saveOperationReport(req, res, project, report);
        });
      });
    });
  });
});

app.post('/forum/:projectSlug/einsatzberichte/:id/loeschen', requireAuth, (req, res) => {
  const reportId = Number(req.params.id);
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    const basePath = getProjectEinsatzberichtePath(project, false);
    db.get('SELECT * FROM operation_reports WHERE id = ? AND project_id = ?', [reportId, project.id], (err2, report) => {
      if (err2 || !report) return res.status(404).send('Einsatzbericht nicht gefunden');
      userCanEditOperationReport(req, project, report, (permErr, canEdit) => {
        if (permErr) return res.status(500).send('Database error');
        if (!canEdit) return res.status(403).send('Keine Berechtigung, diesen Bericht zu löschen.');
        deleteUploadFiles(parseAttachmentsJson(report.attachments));
        db.run('DELETE FROM operation_reports WHERE id = ? AND project_id = ?', [reportId, project.id], delErr => {
          req.session.flash = { type: delErr ? 'danger' : 'success', text: delErr ? 'Löschen fehlgeschlagen.' : 'Einsatzbericht gelöscht.' };
          res.redirect(basePath);
        });
      });
    });
  });
});

app.get('/einsatzberichte', (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  openEinsatzberichtePage(req, res, req.customDomainProject, { isCustomDomain: true });
});

app.get('/einsatzberichte/neu', requireAuth, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  ensureEinsatzberichteAuthoring(req, res, req.customDomainProject, { isCustomDomain: true }, () => {
    renderEinsatzberichtForm(req, res, req.customDomainProject, null, { isCustomDomain: true });
  });
});

app.post('/einsatzberichte/neu', requireAuth, contentLimiter, uploadLimiter, uploadEinsatzberichte.array('attachments', MAX_EINSATZBERICHT_ATTACHMENTS), validateCsrfAfterMultipart, validateEinsatzberichteUploadMagic, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  ensureEinsatzberichteAuthoring(req, res, req.customDomainProject, { isCustomDomain: true }, () => {
    saveOperationReport(req, res, req.customDomainProject, null, { isCustomDomain: true });
  });
});

app.get('/einsatzberichte/:id', (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  const reportId = Number(req.params.id);
  const project = req.customDomainProject;
  operationReportsFeatureVisibleToVisitors(project, (visErr, visible) => {
    if (visErr) return res.status(500).send('Database error');
    if (!visible) return res.status(404).send('Einsatzberichte sind für dieses Projekt nicht verfügbar.');
    db.get('SELECT * FROM operation_reports WHERE id = ? AND project_id = ?', [reportId, project.id], (err2, report) => {
      if (err2 || !report) return res.status(404).send('Einsatzbericht nicht gefunden');
      if (report.status !== 'published') {
        return userCanEditOperationReport(req, project, report, (permErr, canView) => {
          if (permErr) return res.status(500).send('Database error');
          if (!canView) return res.status(404).send('Einsatzbericht nicht gefunden');
          renderEinsatzberichtDetail(req, res, project, report, { isCustomDomain: true });
        });
      }
      renderEinsatzberichtDetail(req, res, project, report, { isCustomDomain: true });
    });
  });
});

app.get('/einsatzberichte/:id/bearbeiten', requireAuth, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  const reportId = Number(req.params.id);
  const project = req.customDomainProject;
  ensureEinsatzberichteAuthoring(req, res, project, { isCustomDomain: true }, () => {
    db.get('SELECT * FROM operation_reports WHERE id = ? AND project_id = ?', [reportId, project.id], (err2, report) => {
      if (err2 || !report) return res.status(404).send('Einsatzbericht nicht gefunden');
      userCanEditOperationReport(req, project, report, (permErr, canEdit) => {
        if (permErr) return res.status(500).send('Database error');
        if (!canEdit) return res.status(403).send('Keine Berechtigung, diesen Bericht zu bearbeiten.');
        renderEinsatzberichtForm(req, res, project, report, { isCustomDomain: true });
      });
    });
  });
});

app.post('/einsatzberichte/:id/bearbeiten', requireAuth, contentLimiter, uploadLimiter, uploadEinsatzberichte.array('attachments', MAX_EINSATZBERICHT_ATTACHMENTS), validateCsrfAfterMultipart, validateEinsatzberichteUploadMagic, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  const reportId = Number(req.params.id);
  const project = req.customDomainProject;
  ensureEinsatzberichteAuthoring(req, res, project, { isCustomDomain: true }, () => {
    db.get('SELECT * FROM operation_reports WHERE id = ? AND project_id = ?', [reportId, project.id], (err2, report) => {
      if (err2 || !report) return res.status(404).send('Einsatzbericht nicht gefunden');
      userCanEditOperationReport(req, project, report, (permErr, canEdit) => {
        if (permErr) return res.status(500).send('Database error');
        if (!canEdit) return res.status(403).send('Keine Berechtigung, diesen Bericht zu bearbeiten.');
        saveOperationReport(req, res, project, report, { isCustomDomain: true });
      });
    });
  });
});

app.post('/einsatzberichte/:id/loeschen', requireAuth, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  const reportId = Number(req.params.id);
  const project = req.customDomainProject;
  const basePath = getProjectEinsatzberichtePath(project, true);
  db.get('SELECT * FROM operation_reports WHERE id = ? AND project_id = ?', [reportId, project.id], (err2, report) => {
    if (err2 || !report) return res.status(404).send('Einsatzbericht nicht gefunden');
    userCanEditOperationReport(req, project, report, (permErr, canEdit) => {
      if (permErr) return res.status(500).send('Database error');
      if (!canEdit) return res.status(403).send('Keine Berechtigung, diesen Bericht zu löschen.');
      deleteUploadFiles(parseAttachmentsJson(report.attachments));
      db.run('DELETE FROM operation_reports WHERE id = ? AND project_id = ?', [reportId, project.id], delErr => {
        req.session.flash = { type: delErr ? 'danger' : 'success', text: delErr ? 'Löschen fehlgeschlagen.' : 'Einsatzbericht gelöscht.' };
        res.redirect(basePath);
      });
    });
  });
});

app.get('/forum/:projectSlug/category/:categorySlug', (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    getCategoryBySlug(project.id, req.params.categorySlug, (err2, category) => {
      if (err2 || !category) return res.status(404).send('Kategorie nicht gefunden');
      db.all(`SELECT t.*, u.name AS author,
        (SELECT COUNT(*) FROM posts p WHERE p.thread_id = t.id) AS replies
        FROM threads t
        LEFT JOIN users u ON u.id = t.user_id
        WHERE t.category_id = ? ORDER BY t.is_pinned DESC, t.updated_at DESC`, category.id, (err3, threads) => {
        if (err3) return res.status(500).send('Database error');
        canUserCreateThreadInCategory(project, category, req.session.user, (permErr, canCreateThreads) => {
          if (permErr) return res.status(500).send('Database error');
          isProjectForumAdmin(project, req.session.user, (adminErr, isForumAdmin) => {
            if (adminErr) return res.status(500).send('Database error');
            res.render('category', { project, category, threads, canCreateThreads, isForumAdmin });
          });
        });
      });
    });
  });
});

app.post('/forum/:projectSlug/category/:categorySlug/new-thread', requireAuth, contentLimiter, (req, res) => {
  const { title, content } = req.body;
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    checkProjectBan(project.id, req.session.user.id, (banErr, isBanned, banRow) => {
      if (banErr) return res.status(500).send('Database error');
      if (isBanned) {
        req.session.flash = { type: 'danger', text: formatBanFlash(banRow) };
        return res.redirect(`/forum/${project.slug}`);
      }
      getCategoryBySlug(project.id, req.params.categorySlug, (err2, category) => {
        if (err2 || !category) return res.status(404).send('Kategorie nicht gefunden');
        canUserCreateThreadInCategory(project, category, req.session.user, (permErr, allowed) => {
          if (permErr) return res.status(500).send('Database error');
          if (!allowed) {
            req.session.flash = { type: 'danger', text: category.write_mode === 'admin_only' ? 'In diesem Bereich dürfen nur Admins Threads erstellen.' : 'Du darfst in diesem Forum keine neuen Threads erstellen.' };
            return res.redirect(`/forum/${project.slug}/category/${category.slug}`);
          }
          if (!title || !content) {
            req.session.flash = { type: 'danger', text: 'Titel und Inhalt müssen ausgefüllt sein.' };
            return res.redirect(`/forum/${project.slug}/category/${category.slug}`);
          }
          const safeTitle = sanitize(title);
          const safeContent = sanitize(content);
          const additionalBytes = estimateTextBytes(safeTitle) + estimateTextBytes(safeContent);
          isProjectForumAdmin(project, req.session.user, (adminErr, isForumAdmin) => {
            if (adminErr) return res.status(500).send('Database error');
            const writeMode = parseThreadWriteMode(req.body, isForumAdmin);
            const isPinned = parseThreadPinned(req.body, isForumAdmin);
            rejectIfStorageFull(project.id, additionalBytes, req, res, `/forum/${project.slug}/category/${category.slug}`, () => {
              runAutoModCheck(db, project, {
                text: `${safeTitle}\n${safeContent}`,
                context: 'thread',
                userId: req.session.user.id,
                sanitizeFn: sanitize
              }, (modErr, modResult) => {
                if (modErr) return res.status(500).send('Database error');
                if (modResult && modResult.blocked) {
                  req.session.flash = { type: 'danger', text: modResult.message || 'Thread durch Auto-Mod blockiert.' };
                  return res.redirect(`/forum/${project.slug}/category/${category.slug}`);
                }
                db.run('INSERT INTO threads (category_id, title, content, user_id, write_mode, is_pinned) VALUES (?, ?, ?, ?, ?, ?)', [category.id, safeTitle, safeContent, req.session.user.id, writeMode, isPinned], function (err3) {
                  if (err3) return res.status(500).send('Database error');
                  res.redirect(`/thread/${this.lastID}`);
                });
              });
            });
          });
        });
      });
    });
  });
});

app.get('/thread/:id', (req, res) => {
  const threadId = Number(req.params.id);
  db.get(`SELECT t.*, c.project_id, c.title AS category_title, c.slug AS category_slug, c.write_mode AS category_write_mode,
    p.slug AS project_slug, p.name AS project_name, p.owner_id AS project_owner_id,
    u.name AS author
    FROM threads t
    LEFT JOIN categories c ON c.id = t.category_id
    LEFT JOIN projects p ON p.id = c.project_id
    LEFT JOIN users u ON u.id = t.user_id
    WHERE t.id = ?`, threadId, (err, thread) => {
    if (err || !thread) return res.status(404).send('Thread nicht gefunden');

    if (!req.session.viewedThreads) req.session.viewedThreads = [];
    if (!req.session.viewedThreads.includes(threadId)) {
      req.session.viewedThreads.push(threadId);
      if (req.session.viewedThreads.length > 500) {
        req.session.viewedThreads = req.session.viewedThreads.slice(-500);
      }
      db.run('UPDATE threads SET views = views + 1 WHERE id = ?', threadId);
      thread.views = (thread.views || 0) + 1;
    }

    db.all(`SELECT p.*, u.name AS author FROM posts p
      LEFT JOIN users u ON u.id = p.user_id
      WHERE p.thread_id = ? ORDER BY p.created_at`, threadId, (err2, posts) => {
      if (err2) return res.status(500).send('Database error');

      const render = (canDeletePosts, canReply, isForumAdmin) => {
        db.get('SELECT * FROM projects WHERE id = ?', thread.project_id, (projErr, project) => {
          if (projErr) return res.status(500).send('Database error');
          attachVisitorFeatureNav(req, res, project, navErr => {
            if (navErr) return res.status(500).send('Database error');
            attachAccountLocals(req, res, project);
            attachCurrentProjectAdminLocals(req, res, project, () => {
              res.render('thread', {
                thread,
                posts,
                canDeletePosts,
                canReply,
                isForumAdmin,
                project: project || {}
              });
            });
          });
        });
      };

      if (!req.session.user) {
        render(false, false, false);
        return;
      }

      db.get('SELECT * FROM categories WHERE id = ?', thread.category_id, (catErr, category) => {
        if (catErr) return res.status(500).send('Database error');
        const project = { id: thread.project_id, owner_id: thread.project_owner_id };
        canUserReplyInThread(project, category || { write_mode: thread.category_write_mode }, thread, req.session.user, (replyErr, canReply) => {
          if (replyErr) return res.status(500).send('Database error');
          isProjectForumAdmin(project, req.session.user, (adminErr, isForumAdmin) => {
            if (adminErr) return res.status(500).send('Database error');
            userCanDeleteForumMessages(req.session.user.id, thread.project_id, (permErr, canDeletePosts) => {
              if (permErr) return res.status(500).send('Fehler beim Berechtigungscheck');
              render(!!canDeletePosts || !!isForumAdmin, !!canReply, !!isForumAdmin);
            });
          });
        });
      });
    });
  });
});

app.post('/thread/:id/reply', requireAuth, contentLimiter, (req, res) => {
  const { content } = req.body;
  db.get(`SELECT t.id, t.write_mode, c.project_id, c.write_mode AS category_write_mode, p.slug AS project_slug, p.owner_id AS project_owner_id
    FROM threads t
    LEFT JOIN categories c ON c.id = t.category_id
    LEFT JOIN projects p ON p.id = c.project_id
    WHERE t.id = ?`, req.params.id, (err, threadData) => {
    if (err || !threadData) return res.status(404).send('Thread nicht gefunden');
    checkProjectBan(threadData.project_id, req.session.user.id, (banErr, isBanned, banRow) => {
      if (banErr) return res.status(500).send('Database error');
      if (isBanned) {
        req.session.flash = { type: 'danger', text: formatBanFlash(banRow) };
        return res.redirect(`/thread/${req.params.id}`);
      }
      const project = { id: threadData.project_id, owner_id: threadData.project_owner_id };
      const category = { write_mode: threadData.category_write_mode };
      const thread = { write_mode: threadData.write_mode };
      canUserReplyInThread(project, category, thread, req.session.user, (permErr, allowed) => {
        if (permErr) return res.status(500).send('Database error');
        if (!allowed) {
          req.session.flash = { type: 'danger', text: 'In diesem Thread dürfen nur Admins antworten.' };
          return res.redirect(`/thread/${req.params.id}`);
        }
      if (!content) {
        req.session.flash = { type: 'danger', text: 'Antwort kann nicht leer sein.' };
        return res.redirect(`/thread/${req.params.id}`);
      }
      const safeContent = sanitize(content);
      const additionalBytes = estimateTextBytes(safeContent);
      rejectIfStorageFull(threadData.project_id, additionalBytes, req, res, `/thread/${req.params.id}`, () => {
        db.get('SELECT * FROM projects WHERE id = ?', [threadData.project_id], (projErr, fullProject) => {
          if (projErr || !fullProject) return res.status(500).send('Database error');
          runAutoModCheck(db, fullProject, {
            text: safeContent,
            context: 'post',
            userId: req.session.user.id,
            sanitizeFn: sanitize
          }, (modErr, modResult) => {
            if (modErr) return res.status(500).send('Database error');
            if (modResult && modResult.blocked) {
              req.session.flash = { type: 'danger', text: modResult.message || 'Beitrag durch Auto-Mod blockiert.' };
              return res.redirect(`/thread/${req.params.id}`);
            }
            db.run('INSERT INTO posts (thread_id, user_id, content) VALUES (?, ?, ?)', [req.params.id, req.session.user.id, safeContent], err2 => {
              if (err2) return res.status(500).send('Database error');
              db.run('UPDATE threads SET updated_at = CURRENT_TIMESTAMP WHERE id = ?', req.params.id);
              res.redirect(`/thread/${req.params.id}`);
            });
          });
        });
      });
      });
    });
  });
});

app.post('/forum/:projectSlug/posts/:postId/delete', requireProjectPermissionAny(['manage_messages', 'manage_categories']), (req, res) => {
  const { thread_id } = req.body;
  db.get(`SELECT p.id FROM posts p
    JOIN threads t ON t.id = p.thread_id
    JOIN categories c ON c.id = t.category_id
    WHERE p.id = ? AND c.project_id = ?`, [req.params.postId, req.project.id], (err, post) => {
    if (err || !post) {
      req.session.flash = { type: 'danger', text: 'Nachricht nicht gefunden oder keine Berechtigung.' };
      return res.redirect(thread_id ? `/thread/${thread_id}` : '/forum');
    }
    db.run('DELETE FROM posts WHERE id = ?', req.params.postId, err2 => {
      if (err2) {
        req.session.flash = { type: 'danger', text: 'Nachricht konnte nicht gelöscht werden.' };
        return res.redirect(thread_id ? `/thread/${thread_id}` : '/forum');
      }
      req.session.flash = { type: 'success', text: 'Nachricht wurde gelöscht.' };
      res.redirect(thread_id ? `/thread/${thread_id}` : '/forum');
    });
  });
});

app.post('/forum/:projectSlug/threads/:threadId/opening/delete', requireProjectPermissionAny(['manage_messages', 'manage_categories']), (req, res) => {
  const threadId = Number(req.params.threadId);
  db.get(`SELECT t.id FROM threads t
    JOIN categories c ON c.id = t.category_id
    WHERE t.id = ? AND c.project_id = ?`, [threadId, req.project.id], (err, thread) => {
    if (err || !thread) {
      req.session.flash = { type: 'danger', text: 'Thread nicht gefunden oder keine Berechtigung.' };
      return res.redirect('/forum');
    }
    db.run('UPDATE threads SET content = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', ['', threadId], err2 => {
      if (err2) {
        req.session.flash = { type: 'danger', text: 'Eröffnungsbeitrag konnte nicht gelöscht werden.' };
      } else {
        req.session.flash = { type: 'success', text: 'Eröffnungsbeitrag wurde gelöscht.' };
      }
      res.redirect(`/thread/${threadId}`);
    });
  });
});

app.post('/posts/:postId/delete', requireAuth, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  const { thread_id } = req.body;
  const projectId = req.customDomainProject.id;
  db.get(`SELECT p.id FROM posts p
    JOIN threads t ON t.id = p.thread_id
    JOIN categories c ON c.id = t.category_id
    WHERE p.id = ? AND c.project_id = ?`, [req.params.postId, projectId], (err, post) => {
    if (err || !post) {
      req.session.flash = { type: 'danger', text: 'Nachricht nicht gefunden oder keine Berechtigung.' };
      return res.redirect(thread_id ? `/thread/${thread_id}` : '/');
    }
    userCanDeleteForumMessages(req.session.user.id, projectId, (permErr, allowed) => {
      if (permErr) return res.status(500).send('Fehler beim Berechtigungscheck');
      if (!allowed) {
        req.session.flash = { type: 'danger', text: 'Keine Berechtigung zum Löschen dieser Nachricht.' };
        return res.redirect(thread_id ? `/thread/${thread_id}` : '/');
      }
      db.run('DELETE FROM posts WHERE id = ?', req.params.postId, err2 => {
        if (err2) {
          req.session.flash = { type: 'danger', text: 'Nachricht konnte nicht gelöscht werden.' };
          return res.redirect(thread_id ? `/thread/${thread_id}` : '/');
        }
        req.session.flash = { type: 'success', text: 'Nachricht wurde gelöscht.' };
        res.redirect(thread_id ? `/thread/${thread_id}` : '/');
      });
    });
  });
});

app.post('/threads/:threadId/opening/delete', requireAuth, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/forum');
  const threadId = Number(req.params.threadId);
  const projectId = req.customDomainProject.id;
  userCanDeleteForumMessages(req.session.user.id, projectId, (permErr, allowed) => {
    if (permErr) return res.status(500).send('Fehler beim Berechtigungscheck');
    if (!allowed) {
      req.session.flash = { type: 'danger', text: 'Keine Berechtigung zum Löschen dieses Beitrags.' };
      return res.redirect(`/thread/${threadId}`);
    }
    db.get(`SELECT t.id FROM threads t
      JOIN categories c ON c.id = t.category_id
      WHERE t.id = ? AND c.project_id = ?`, [threadId, projectId], (err, thread) => {
      if (err || !thread) {
        req.session.flash = { type: 'danger', text: 'Thread nicht gefunden oder keine Berechtigung.' };
        return res.redirect('/');
      }
      db.run('UPDATE threads SET content = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', ['', threadId], err2 => {
        if (err2) {
          req.session.flash = { type: 'danger', text: 'Eröffnungsbeitrag konnte nicht gelöscht werden.' };
        } else {
          req.session.flash = { type: 'success', text: 'Eröffnungsbeitrag wurde gelöscht.' };
        }
        res.redirect(`/thread/${threadId}`);
      });
    });
  });
});

app.get('/forum/:projectSlug/login', (req, res) => {
  getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    if (req.session.user) {
      const returnTo = safeRedirectPath(req.query.returnTo, `/forum/${project.slug}`);
      return res.redirect(returnTo);
    }
    renderProjectAuthPage(req, res, project, 'login');
  });
});

app.get('/forum/:projectSlug/register', (req, res) => {
  getActiveProjectBySlug(req.params.projectSlug, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    if (req.session.user) {
      const returnTo = safeRedirectPath(req.query.returnTo, `/forum/${project.slug}`);
      return res.redirect(returnTo);
    }
    renderProjectAuthPage(req, res, project, 'register');
  });
});

app.post('/forum/:projectSlug/login', authLimiter, (req, res) => {
  if (!req.body.returnTo) req.body.returnTo = `/forum/${req.params.projectSlug}`;
  processLogin(req, res, `/forum/${req.params.projectSlug}/login`);
});

app.post('/forum/:projectSlug/register', authLimiter, (req, res) => {
  getActiveProjectBySlug(req.params.projectSlug, (err, project) => {
    if (err || !project) return res.status(404).send('Projekt nicht gefunden');
    registerProjectForumMember(req, res, project, `/forum/${project.slug}/register`);
  });
});

app.get('/register', (req, res) => {
  if (!req.customDomainProject) return res.redirect('/setup');
  if (req.session.user) return res.redirect(safeRedirectPath(req.query.returnTo, '/'));
  return renderProjectAuthPage(req, res, req.customDomainProject, 'register');
});

app.get('/login', (req, res) => {
  if (req.customDomainProject) {
    if (req.session.user) return res.redirect(safeRedirectPath(req.query.returnTo, '/'));
    return renderProjectAuthPage(req, res, req.customDomainProject, 'login');
  }
  const defaultReturnTo = '/forum';
  const returnTo = safeRedirectPath(req.query.returnTo || req.session.returnTo, defaultReturnTo);
  if (req.query.returnTo) req.session.returnTo = returnTo;
  if (req.query.banned === '1') {
    res.locals.flash = { type: 'danger', text: 'Dein Account wurde gesperrt. Bitte kontaktiere den Support.' };
  }
  res.render('auth', { mode: 'login', actionUrl: '/login', returnTo, adminLogin: false });
});

app.post('/register', authLimiter, (req, res) => {
  if (!req.customDomainProject) return res.redirect('/setup');
  return registerProjectForumMember(req, res, req.customDomainProject, '/register');
});

function processLogin(req, res, loginPath) {
  const { email, password, returnTo } = req.body;
  const fallbackLogin = loginPath || getLoginRedirectUrl(req);
  const defaultAfterLogin = req.customDomainProject ? '/' : '/forum';
  const loginIdentifier = (email || '').trim();
  if (!loginIdentifier || !password) {
    req.session.flash = { type: 'danger', text: 'Bitte E-Mail/Benutzername und Passwort eingeben.' };
    return res.redirect(fallbackLogin);
  }
  const lookupSql = loginIdentifier.includes('@')
    ? 'SELECT * FROM users WHERE email = ?'
    : 'SELECT * FROM users WHERE LOWER(name) = LOWER(?)';
  const lookupParam = loginIdentifier.includes('@') ? loginIdentifier.toLowerCase() : loginIdentifier;
  db.get(lookupSql, [lookupParam], async (err, user) => {
    const target = safeRedirectPath(returnTo || req.session.returnTo, defaultAfterLogin);
    const failRedirect = safeRedirectPath(returnTo || req.session.returnTo, fallbackLogin);
    if (err || !user) {
      req.session.flash = { type: 'danger', text: 'Ungültige Anmeldedaten.' };
      return res.redirect(failRedirect);
    }
    const valid = await bcrypt.compare(password, user.password);
    if (!valid) {
      req.session.flash = { type: 'danger', text: 'Ungültige Anmeldedaten.' };
      return res.redirect(failRedirect);
    }
    if (user.status === 'banned') {
      req.session.flash = { type: 'danger', text: 'Dein Account wurde gesperrt. Bitte kontaktiere den Support.' };
      return res.redirect(fallbackLogin);
    }
    req.session.regenerate(regErr => {
      if (regErr) {
        req.session.flash = { type: 'danger', text: 'Login fehlgeschlagen. Bitte erneut versuchen.' };
        return res.redirect(fallbackLogin);
      }
      ensureCsrfToken(req);
      req.session.user = {
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role,
        discord_id: user.discord_id,
        discord_username: user.discord_username
      };
      delete req.session.returnTo;
      const finishLoginRedirect = redirectTarget => {
        touchProjectMemberForAuth(req, user.id, fallbackLogin, memberErr => {
          if (memberErr) console.error('ensureProjectMember error', memberErr);
          res.redirect(redirectTarget);
        });
      };
      const adminProjectMatch = target.match(/^\/admin\/project\/([^/?#]+)/);
      if (adminProjectMatch) {
        return getProjectBySlug(adminProjectMatch[1], (projErr, project) => {
          if (projErr || !project) {
            req.session.flash = { type: 'danger', text: 'Admin-Bereich nicht gefunden.' };
            return finishLoginRedirect(defaultAfterLogin);
          }
          getUserProjectPermissions(user.id, project.id, (permErr, permissions) => {
            if (permErr || !userHasAnyProjectAdminPermission(permissions)) {
              req.session.flash = { type: 'danger', text: 'Du hast keinen Admin-Zugriff auf dieses Projekt.' };
              return finishLoginRedirect(defaultAfterLogin);
            }
            finishLoginRedirect(getProjectAdminLandingPath(project.slug, permissions, project));
          });
        });
      }
      if (target === '/admin') {
        return loadAdminProjectsForUser(user.id, (listErr, projects) => {
          if (listErr || !projects || !projects.length) {
            req.session.flash = { type: 'danger', text: 'Du hast keinen Admin-Zugriff.' };
            return finishLoginRedirect(defaultAfterLogin);
          }
          if (projects.length === 1) {
            return finishLoginRedirect(projects[0].admin_url || `/admin/project/${projects[0].slug}`);
          }
          finishLoginRedirect('/admin');
        });
      }
      finishLoginRedirect(target);
    });
  });
}

app.post('/login', authLimiter, (req, res) => {
  processLogin(req, res, getLoginRedirectUrl(req));
});

app.post('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/forum'));
});

function buildDiscordOAuthUrl(req) {
  const clientId = process.env.DISCORD_CLIENT_ID;
  const redirectUri = process.env.DISCORD_REDIRECT_URI;
  if (!clientId || !redirectUri) return null;
  const state = crypto.randomBytes(24).toString('hex');
  if (req && req.session) {
    req.session.discordOAuthState = state;
  }
  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: 'identify',
    prompt: 'consent',
    state
  });
  return `https://discord.com/api/oauth2/authorize?${params.toString()}`;
}

app.get('/discord/oauth', requireAuth, (req, res) => {
  const oauthUrl = buildDiscordOAuthUrl(req);
  if (!oauthUrl) {
    req.session.flash = { type: 'danger', text: 'Discord OAuth ist noch nicht konfiguriert. Bitte setze DISCORD_CLIENT_ID und DISCORD_REDIRECT_URI.' };
    return res.redirect('/discord/connect');
  }
  res.redirect(oauthUrl);
});

app.get('/discord/callback', requireAuth, async (req, res) => {
  const code = req.query.code;
  const state = req.query.state;
  const expectedState = req.session.discordOAuthState;
  delete req.session.discordOAuthState;
  if (!state || !expectedState || !timingSafeEqualStrings(String(state), String(expectedState))) {
    req.session.flash = { type: 'danger', text: 'Discord-Verbindung abgebrochen (Sicherheitsprüfung fehlgeschlagen). Bitte erneut versuchen.' };
    return res.redirect('/discord/connect');
  }
  const clientId = process.env.DISCORD_CLIENT_ID;
  const clientSecret = process.env.DISCORD_CLIENT_SECRET;
  const redirectUri = process.env.DISCORD_REDIRECT_URI;
  if (!code || !clientId || !clientSecret || !redirectUri) {
    req.session.flash = { type: 'danger', text: 'Discord OAuth konnte nicht abgeschlossen werden. Bitte prüfe die Konfiguration.' };
    return res.redirect('/discord/connect');
  }

  try {
    const tokenRes = await fetch('https://discord.com/api/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: clientId,
        client_secret: clientSecret,
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        scope: 'identify'
      })
    });
    const tokenJson = await tokenRes.json();
    if (!tokenRes.ok || !tokenJson.access_token) {
      throw new Error(tokenJson.error_description || tokenJson.error || 'Token-Austausch fehlgeschlagen');
    }
    const userRes = await fetch('https://discord.com/api/users/@me', {
      headers: { Authorization: `Bearer ${tokenJson.access_token}` }
    });
    const userJson = await userRes.json();
    if (!userRes.ok || !userJson.id) {
      throw new Error('Discord-Benutzer konnte nicht geladen werden');
    }
    db.run('UPDATE users SET discord_id = ?, discord_username = ? WHERE id = ?', [userJson.id, `${userJson.username}#${userJson.discriminator}`, req.session.user.id], err => {
      if (err) {
        req.session.flash = { type: 'danger', text: 'Discord-Daten konnten nicht gespeichert werden.' };
        return res.redirect('/discord/connect');
      }
      req.session.user.discord_id = userJson.id;
      req.session.user.discord_username = `${userJson.username}#${userJson.discriminator}`;
      req.session.flash = { type: 'success', text: 'Discord erfolgreich verbunden.' };
      res.redirect('/discord/connect');
    });
  } catch (error) {
    console.error('Discord OAuth error:', error);
    req.session.flash = { type: 'danger', text: 'Discord OAuth fehlgeschlagen. Bitte versuche es erneut.' };
    res.redirect('/discord/connect');
  }
});

app.post('/discord/disconnect', requireAuth, (req, res) => {
  db.run('UPDATE users SET discord_id = NULL, discord_username = NULL WHERE id = ?', [req.session.user.id], err => {
    if (err) {
      req.session.flash = { type: 'danger', text: 'Discord-Verbindung konnte nicht getrennt werden.' };
      return res.redirect('/discord/connect');
    }
    req.session.user.discord_id = null;
    req.session.user.discord_username = null;
    req.session.flash = { type: 'success', text: 'Discord-Verbindung getrennt.' };
    res.redirect('/discord/connect');
  });
});

registerCommunityModules(app, {
  db,
  requireAuth,
  requireProjectOwner,
  requireProjectPermission,
  requireProjectPermissionAny,
  contentLimiter,
  sanitize,
  estimateTextBytes,
  rejectIfStorageFull,
  getAccessibleProjectBySlug,
  ensureProjectMember,
  checkProjectBan,
  formatBanFlash
});

registerMemberProfileRoutes(app, {
  db,
  requireAuth,
  contentLimiter,
  uploadLimiter,
  uploadAvatar,
  validateCsrfAfterMultipart,
  validateLogoUploadMagic,
  sanitize,
  estimateTextBytes,
  rejectIfStorageFull,
  getAccessibleProjectBySlug,
  ensureProjectMember,
  deleteUploadFiles,
  getUploadFilePath,
  isValidUserEmail,
  isSyntheticNoEmail,
  buildNoEmailPlaceholder,
  projectRequiresEmail,
  hashUserPassword,
  findUserByLoginIdentifier
});

app.use((err, req, res, next) => {
  if (err instanceof multer.MulterError) {
    req.session.flash = { type: 'danger', text: err.code === 'LIMIT_FILE_SIZE' ? 'Datei ist zu groß.' : 'Upload fehlgeschlagen.' };
    const fallback = safeRedirectPath(req.headers.referer ? (() => { try { return new URL(req.headers.referer).pathname; } catch (e) { return '/forum'; } })() : '/forum', '/forum');
    return res.redirect(fallback);
  }
  if (err && err.message === 'Dateityp nicht erlaubt.') {
    req.session.flash = { type: 'danger', text: err.message };
    const fallback = safeRedirectPath(req.headers.referer ? (() => { try { return new URL(req.headers.referer).pathname; } catch (e) { return '/forum'; } })() : '/forum', '/forum');
    return res.redirect(fallback);
  }
  if (err) {
    console.error('Unhandled application error:', err);
    if (!res.headersSent) {
      return res.status(500).send('Ein unerwarteter Fehler ist aufgetreten. Bitte versuche es erneut.');
    }
  }
  next(err);
});

app.use((req, res) => res.status(404).send('Seite nicht gefunden'));

const port = process.env.PORT || 3000;
const listenHost = process.env.LISTEN_HOST || '127.0.0.1';
app.listen(port, listenHost, () => {
  console.log(`Forum läuft auf http://${listenHost}:${port}`);
  startServerMonitoringLoop(db, SERVER_MONITOR_INTERVAL_MS, (message, err) => {
    console.error(message, err || '');
  }, startChecks => {
    startChecks();
  });
});
