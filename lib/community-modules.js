const ignoreDuplicateColumn = err => {
  if (err && !/duplicate column name/i.test(err.message || '')) console.error('Migration fehlgeschlagen', err);
};
/**
 * Community modules: Umfragen, Event-Kalender, Auto-Mod, Statistik-Dashboard.
 * Wired from app.js via ensureCommunityModulesSchema + registerCommunityModules.
 */

function ensureCommunityModulesSchema(db) {
  db.all("PRAGMA table_info('projects')", (err, columns) => {
    if (err || !Array.isArray(columns)) return;
    const names = new Set(columns.map(col => col.name));
    const add = (name, ddl) => {
      if (!names.has(name)) db.run(`ALTER TABLE projects ADD COLUMN ${ddl}`, ignoreDuplicateColumn);
    };
    add('polls_feature_enabled', 'polls_feature_enabled INTEGER DEFAULT 0');
    add('events_feature_enabled', 'events_feature_enabled INTEGER DEFAULT 0');
    add('automod_feature_enabled', 'automod_feature_enabled INTEGER DEFAULT 0');
    add('stats_feature_enabled', 'stats_feature_enabled INTEGER DEFAULT 0');
    add('automod_action', "automod_action TEXT DEFAULT 'block'");
    add('automod_check_threads', 'automod_check_threads INTEGER DEFAULT 1');
    add('automod_check_posts', 'automod_check_posts INTEGER DEFAULT 1');
    add('automod_check_reports', 'automod_check_reports INTEGER DEFAULT 1');
    add('automod_check_applications', 'automod_check_applications INTEGER DEFAULT 1');
    add('automod_check_feature_requests', 'automod_check_feature_requests INTEGER DEFAULT 1');
    add('automod_check_comments', 'automod_check_comments INTEGER DEFAULT 1');
    add('automod_block_links', 'automod_block_links INTEGER DEFAULT 0');
    add('automod_block_caps', 'automod_block_caps INTEGER DEFAULT 0');
    add('automod_caps_percent', 'automod_caps_percent INTEGER DEFAULT 70');
    add('automod_caps_min_chars', 'automod_caps_min_chars INTEGER DEFAULT 16');
    add('automod_spam_count', 'automod_spam_count INTEGER DEFAULT 0');
    add('automod_spam_seconds', 'automod_spam_seconds INTEGER DEFAULT 30');
  });

  db.all("PRAGMA table_info('automod_hits')", (hitColErr, hitCols) => {
    if (hitColErr || !Array.isArray(hitCols)) return;
    if (!hitCols.some(col => col.name === 'rule_type')) {
      db.run("ALTER TABLE automod_hits ADD COLUMN rule_type TEXT DEFAULT 'word'", ignoreDuplicateColumn);
    }
  });

  db.run(`CREATE TABLE IF NOT EXISTS polls (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL,
    author_id INTEGER,
    title TEXT NOT NULL,
    description TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    allow_multiple INTEGER NOT NULL DEFAULT 0,
    show_results TEXT NOT NULL DEFAULT 'after_vote',
    closes_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(project_id) REFERENCES projects(id),
    FOREIGN KEY(author_id) REFERENCES users(id)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS poll_options (
    id INTEGER PRIMARY KEY,
    poll_id INTEGER NOT NULL,
    label TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(poll_id) REFERENCES polls(id)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS poll_votes (
    id INTEGER PRIMARY KEY,
    poll_id INTEGER NOT NULL,
    option_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(poll_id) REFERENCES polls(id),
    FOREIGN KEY(option_id) REFERENCES poll_options(id),
    FOREIGN KEY(user_id) REFERENCES users(id),
    UNIQUE(poll_id, user_id, option_id)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS community_events (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL,
    author_id INTEGER,
    title TEXT NOT NULL,
    description TEXT DEFAULT '',
    location TEXT DEFAULT '',
    starts_at TEXT NOT NULL,
    ends_at TEXT,
    capacity INTEGER,
    status TEXT NOT NULL DEFAULT 'scheduled',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(project_id) REFERENCES projects(id),
    FOREIGN KEY(author_id) REFERENCES users(id)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS event_rsvps (
    id INTEGER PRIMARY KEY,
    event_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'going',
    note TEXT DEFAULT '',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(event_id, user_id),
    FOREIGN KEY(event_id) REFERENCES community_events(id),
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS automod_words (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL,
    word TEXT NOT NULL,
    match_type TEXT NOT NULL DEFAULT 'contains',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(project_id) REFERENCES projects(id),
    UNIQUE(project_id, word)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS automod_hits (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL,
    user_id INTEGER,
    context TEXT NOT NULL,
    matched_word TEXT NOT NULL,
    snippet TEXT DEFAULT '',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(project_id) REFERENCES projects(id),
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);
}

function pollsFeatureEnabled(project) {
  return project && Number(project.polls_feature_enabled) === 1;
}
function eventsFeatureEnabled(project) {
  return project && Number(project.events_feature_enabled) === 1;
}
function automodFeatureEnabled(project) {
  return project && Number(project.automod_feature_enabled) === 1;
}
function statsFeatureEnabled(project) {
  return project && Number(project.stats_feature_enabled) === 1;
}

function featureVisible(enabledFn, project, callback) {
  callback(null, !!enabledFn(project));
}

function getProjectPollsPath(project, isCustomDomain) {
  return isCustomDomain ? '/umfragen' : `/forum/${project.slug}/umfragen`;
}
function getProjectEventsPath(project, isCustomDomain) {
  return isCustomDomain ? '/events' : `/forum/${project.slug}/events`;
}

function normalizePollStatus(value) {
  return value === 'closed' ? 'closed' : 'open';
}
function normalizeEventStatus(value) {
  if (value === 'cancelled' || value === 'completed') return value;
  return 'scheduled';
}
function normalizeAutomodAction(value) {
  return value === 'flag' ? 'flag' : 'block';
}
function normalizeMatchType(value) {
  if (value === 'exact' || value === 'regex') return value;
  return 'contains';
}

function compileSafeRegex(pattern) {
  const raw = String(pattern || '').trim();
  if (raw.length < 2 || raw.length > 80) return null;
  if (/(\+\+|(\*\*)|(\{\s*\}))/.test(raw)) return null;
  if (/(\([^)]*[+*][^)]*\))[+*?]/.test(raw)) return null;
  try {
    return new RegExp(raw, 'iu');
  } catch (err) {
    return null;
  }
}

function textHasLink(plain) {
  return /https?:\/\/|www\.|discord\.gg\/|discord\.com\/invite/i.test(String(plain || ''));
}

function textIsMostlyCaps(plain, minChars, percent) {
  const text = String(plain || '');
  const letters = text.replace(/[^\p{L}]/gu, '');
  if (letters.length < (Number(minChars) || 16)) return false;
  const upper = letters.replace(/[^\p{Lu}]/gu, '').length;
  const ratio = (upper / letters.length) * 100;
  return ratio >= (Number(percent) || 70);
}

function contextEnabled(project, context) {
  if (context === 'thread') return Number(project.automod_check_threads) !== 0;
  if (context === 'post') return Number(project.automod_check_posts) !== 0;
  if (context === 'report') return Number(project.automod_check_reports) !== 0;
  if (context === 'application') return Number(project.automod_check_applications) !== 0;
  if (context === 'feature_request') return Number(project.automod_check_feature_requests) !== 0;
  if (context === 'comment') return Number(project.automod_check_comments) !== 0;
  return true;
}

function countRecentUserContent(db, projectId, userId, seconds, callback) {
  const windowSql = `-${Math.max(5, Number(seconds) || 30)} seconds`;
  db.get(
    `SELECT (
        (SELECT COUNT(*) FROM posts p
          JOIN threads t ON t.id = p.thread_id
          JOIN categories c ON c.id = t.category_id
          WHERE c.project_id = ? AND p.user_id = ? AND p.created_at >= datetime('now', ?))
      + (SELECT COUNT(*) FROM threads t
          JOIN categories c ON c.id = t.category_id
          WHERE c.project_id = ? AND t.user_id = ? AND t.created_at >= datetime('now', ?))
      + (SELECT COUNT(*) FROM feature_request_comments frc
          JOIN feature_requests fr ON fr.id = frc.request_id
          WHERE fr.project_id = ? AND frc.user_id = ? AND frc.created_at >= datetime('now', ?))
      + (SELECT COUNT(*) FROM feature_requests fr
          WHERE fr.project_id = ? AND fr.user_id = ? AND fr.created_at >= datetime('now', ?))
      + (SELECT COUNT(*) FROM applications a
          WHERE a.project_id = ? AND a.user_id = ? AND a.created_at >= datetime('now', ?))
      + (SELECT COUNT(*) FROM report_messages rm
          JOIN reports r ON r.id = rm.report_id
          WHERE r.project_id = ? AND rm.user_id = ? AND rm.created_at >= datetime('now', ?))
     ) AS n`,
    [
      projectId, userId, windowSql,
      projectId, userId, windowSql,
      projectId, userId, windowSql,
      projectId, userId, windowSql,
      projectId, userId, windowSql,
      projectId, userId, windowSql
    ],
    (err, row) => callback(err, (row && row.n) || 0)
  );
}

function stripHtmlToText(value) {
  return String(value || '')
    .replace(/<[^>]*>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function textMatchesWord(haystack, word, matchType) {
  const needle = String(word || '').trim();
  if (!needle) return false;
  const hay = String(haystack || '');
  if (matchType === 'regex') {
    const re = compileSafeRegex(needle);
    return !!(re && re.test(hay));
  }
  const hayLower = hay.toLowerCase();
  const needleLower = needle.toLowerCase();
  if (matchType === 'exact') {
    const re = new RegExp(`(?:^|[^\\p{L}\\p{N}_])${escapeRegExp(needleLower)}(?:[^\\p{L}\\p{N}_]|$)`, 'iu');
    return re.test(hayLower);
  }
  return hayLower.includes(needleLower);
}

/**
 * Check content against project automod word list.
 * callback(err, { ok, blocked, matchedWord, action })
 */
function recordAutomodHit(db, project, userId, context, ruleType, matchedWord, snippet, callback) {
  const action = normalizeAutomodAction(project.automod_action);
  db.run(
    `INSERT INTO automod_hits (project_id, user_id, context, matched_word, snippet, rule_type)
     VALUES (?, ?, ?, ?, ?, ?)`,
    [project.id, userId || null, context, matchedWord, snippet, ruleType || 'word'],
    () => {
      if (action === 'block') {
        return callback(null, {
          ok: false,
          blocked: true,
          matchedWord,
          ruleType,
          action,
          message: ruleType === 'spam'
            ? 'Zu viele Beiträge in kurzer Zeit — bitte warte einen Moment.'
            : ruleType === 'link'
              ? 'Links sind in diesem Forum durch den Auto-Mod nicht erlaubt.'
              : ruleType === 'caps'
                ? 'Bitte weniger GROSSBUCHSTABEN — der Auto-Mod hat den Text blockiert.'
                : `Dein Text wurde vom Auto-Mod blockiert (Treffer: „${matchedWord}“).`
        });
      }
      callback(null, {
        ok: true,
        blocked: false,
        flagged: true,
        matchedWord,
        ruleType,
        action
      });
    }
  );
}

function runAutoModCheck(db, project, options, callback) {
  const {
    text = '',
    context = 'post',
    userId = null,
    sanitizeFn
  } = options || {};

  if (!automodFeatureEnabled(project)) {
    return callback(null, { ok: true, blocked: false, matchedWord: null, action: null });
  }
  if (!contextEnabled(project, context)) {
    return callback(null, { ok: true, blocked: false });
  }

  const plain = stripHtmlToText(typeof sanitizeFn === 'function' ? sanitizeFn(text) : text);
  const snippet = plain.slice(0, 180);
  const spamLimit = Number(project.automod_spam_count) || 0;
  const spamSeconds = Number(project.automod_spam_seconds) || 30;

  const afterSpam = () => {
    if (!plain) return callback(null, { ok: true, blocked: false });
    if (Number(project.automod_block_links) === 1 && textHasLink(plain)) {
      return recordAutomodHit(db, project, userId, context, 'link', '[LINK]', snippet, callback);
    }
    if (Number(project.automod_block_caps) === 1
      && textIsMostlyCaps(plain, project.automod_caps_min_chars, project.automod_caps_percent)) {
      return recordAutomodHit(db, project, userId, context, 'caps', '[GROSSBUCHSTABEN]', snippet, callback);
    }
    db.all('SELECT id, word, match_type FROM automod_words WHERE project_id = ? ORDER BY id ASC',
      [project.id], (err, words) => {
        if (err) return callback(err);
        const list = words || [];
        let matched = null;
        for (const row of list) {
          if (textMatchesWord(plain, row.word, row.match_type || 'contains')) {
            matched = row;
            break;
          }
        }
        if (!matched) return callback(null, { ok: true, blocked: false, matchedWord: null });
        const ruleType = matched.match_type === 'regex' ? 'regex' : 'word';
        recordAutomodHit(db, project, userId, context, ruleType, matched.word, snippet, callback);
      });
  };

  if (spamLimit > 0 && userId) {
    return countRecentUserContent(db, project.id, userId, spamSeconds, (spamErr, count) => {
      if (spamErr) return callback(spamErr);
      if (count >= spamLimit) {
        return recordAutomodHit(db, project, userId, context, 'spam', `[SPAM ${count}/${spamLimit}]`, snippet || '(Rate-Limit)', callback);
      }
      afterSpam();
    });
  }
  afterSpam();
}

function parsePollOptionsFromBody(body, sanitizeFn) {
  const raw = body.poll_options != null ? body.poll_options : body.options;
  let lines = [];
  if (Array.isArray(raw)) {
    lines = raw;
  } else {
    lines = String(raw || '').split(/\r?\n/);
  }
  const seen = new Set();
  const options = [];
  lines.forEach(line => {
    const label = sanitizeFn(String(line || '').trim());
    if (!label || label.length > 120) return;
    const key = label.toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    options.push(label);
  });
  return options.slice(0, 20);
}

function loadPollWithOptions(db, projectId, pollId, callback) {
  db.get(`SELECT p.*, u.name AS author_name
    FROM polls p
    LEFT JOIN users u ON u.id = p.author_id
    WHERE p.id = ? AND p.project_id = ?`, [pollId, projectId], (err, poll) => {
    if (err) return callback(err);
    if (!poll) return callback(null, null);
    db.all('SELECT * FROM poll_options WHERE poll_id = ? ORDER BY sort_order ASC, id ASC', [pollId], (optErr, options) => {
      if (optErr) return callback(optErr);
      db.all(`SELECT option_id, COUNT(*) AS votes
        FROM poll_votes WHERE poll_id = ?
        GROUP BY option_id`, [pollId], (voteErr, voteRows) => {
        if (voteErr) return callback(voteErr);
        const voteMap = {};
        let totalVotes = 0;
        (voteRows || []).forEach(row => {
          voteMap[row.option_id] = row.votes;
          totalVotes += row.votes;
        });
        const enriched = (options || []).map(opt => ({
          ...opt,
          votes: voteMap[opt.id] || 0,
          percent: totalVotes ? Math.round(((voteMap[opt.id] || 0) / totalVotes) * 100) : 0
        }));
        callback(null, { ...poll, options: enriched, totalVotes });
      });
    });
  });
}

function userPollVotes(db, pollId, userId, callback) {
  if (!userId) return callback(null, []);
  db.all('SELECT option_id FROM poll_votes WHERE poll_id = ? AND user_id = ?', [pollId, userId], (err, rows) => {
    if (err) return callback(err);
    callback(null, (rows || []).map(r => r.option_id));
  });
}

function canShowPollResults(poll, hasVoted) {
  if (poll.show_results === 'always') return true;
  if (poll.show_results === 'never') return false;
  if (poll.status === 'closed') return true;
  return !!hasVoted;
}

function loadEventWithRsvpCount(db, projectId, eventId, callback) {
  db.get(`SELECT e.*, u.name AS author_name,
      (SELECT COUNT(*) FROM event_rsvps r WHERE r.event_id = e.id AND r.status = 'going') AS going_count
    FROM community_events e
    LEFT JOIN users u ON u.id = e.author_id
    WHERE e.id = ? AND e.project_id = ?`, [eventId, projectId], callback);
}

function formatEventDateLabel(value) {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  return d.toLocaleString('de-DE', {
    day: '2-digit', month: '2-digit', year: 'numeric',
    hour: '2-digit', minute: '2-digit'
  });
}

function buildStatsDashboard(db, projectId, callback) {
  const weeks = [];
  const now = new Date();
  for (let i = 7; i >= 0; i -= 1) {
    const end = new Date(now);
    end.setDate(end.getDate() - (i * 7));
    const start = new Date(end);
    start.setDate(start.getDate() - 6);
    const startKey = start.toISOString().slice(0, 10);
    const endKey = end.toISOString().slice(0, 10);
    weeks.push({
      label: `${start.toLocaleDateString('de-DE', { day: '2-digit', month: '2-digit' })}–${end.toLocaleDateString('de-DE', { day: '2-digit', month: '2-digit' })}`,
      startKey,
      endKey
    });
  }

  const countBetween = (sql, params, cb) => {
    db.get(sql, params, (err, row) => {
      if (err) return cb(err);
      cb(null, Number(row && row.count ? row.count : 0));
    });
  };

  const series = {
    members: [],
    applications: [],
    reports: [],
    vehicles: [],
    threads: [],
    posts: []
  };

  const totals = {};

  const loadWeek = (index, done) => {
    if (index >= weeks.length) return done(null);
    const week = weeks[index];
    const start = `${week.startKey} 00:00:00`;
    const end = `${week.endKey} 23:59:59`;
    const tasks = [
      ['members', `SELECT COUNT(*) AS count FROM project_members WHERE project_id = ? AND created_at >= ? AND created_at <= ?`, [projectId, start, end]],
      ['applications', `SELECT COUNT(*) AS count FROM applications WHERE project_id = ? AND created_at >= ? AND created_at <= ?`, [projectId, start, end]],
      ['reports', `SELECT COUNT(*) AS count FROM reports WHERE project_id = ? AND created_at >= ? AND created_at <= ?`, [projectId, start, end]],
      ['vehicles', `SELECT COUNT(*) AS count FROM vehicle_registrations WHERE project_id = ? AND created_at >= ? AND created_at <= ?`, [projectId, start, end]],
      ['threads', `SELECT COUNT(*) AS count FROM threads t
        JOIN categories c ON c.id = t.category_id
        WHERE c.project_id = ? AND t.created_at >= ? AND t.created_at <= ?`, [projectId, start, end]],
      ['posts', `SELECT COUNT(*) AS count FROM posts p
        JOIN threads t ON t.id = p.thread_id
        JOIN categories c ON c.id = t.category_id
        WHERE c.project_id = ? AND p.created_at >= ? AND p.created_at <= ?`, [projectId, start, end]]
    ];

    const runTask = (ti, next) => {
      if (ti >= tasks.length) return next();
      const [key, sql, params] = tasks[ti];
      countBetween(sql, params, (err, count) => {
        if (err) return done(err);
        series[key].push(count);
        runTask(ti + 1, next);
      });
    };

    runTask(0, () => loadWeek(index + 1, done));
  };

  const loadTotals = (done) => {
    const totalTasks = [
      ['members_total', `SELECT COUNT(*) AS count FROM project_members WHERE project_id = ?`, [projectId]],
      ['applications_total', `SELECT COUNT(*) AS count FROM applications WHERE project_id = ?`, [projectId]],
      ['reports_open', `SELECT COUNT(*) AS count FROM reports WHERE project_id = ? AND status = 'open'`, [projectId]],
      ['vehicles_pending', `SELECT COUNT(*) AS count FROM vehicle_registrations WHERE project_id = ? AND status IN ('pending','unregister_pending')`, [projectId]],
      ['polls_open', `SELECT COUNT(*) AS count FROM polls WHERE project_id = ? AND status = 'open'`, [projectId]],
      ['events_upcoming', `SELECT COUNT(*) AS count FROM community_events WHERE project_id = ? AND status = 'scheduled' AND starts_at >= datetime('now')`, [projectId]],
      ['automod_hits_week', `SELECT COUNT(*) AS count FROM automod_hits WHERE project_id = ? AND created_at >= datetime('now', '-7 days')`, [projectId]]
    ];
    const run = (i) => {
      if (i >= totalTasks.length) return done(null);
      const [key, sql, params] = totalTasks[i];
      countBetween(sql, params, (err, count) => {
        if (err) return done(err);
        totals[key] = count;
        run(i + 1);
      });
    };
    run(0);
  };

  loadWeek(0, err => {
    if (err) return callback(err);
    loadTotals(totErr => {
      if (totErr) return callback(totErr);
      const maxBar = Math.max(
        1,
        ...series.members, ...series.applications, ...series.reports,
        ...series.vehicles, ...series.threads, ...series.posts
      );
      callback(null, {
        weeks,
        series,
        totals,
        maxBar,
        charts: [
          { key: 'members', label: 'Neue Accounts', color: '#38bdf8' },
          { key: 'applications', label: 'Bewerbungen', color: '#a78bfa' },
          { key: 'reports', label: 'Spieler-Meldungen', color: '#f87171' },
          { key: 'vehicles', label: 'Fahrzeug-Anmeldungen', color: '#34d399' },
          { key: 'threads', label: 'Neue Threads', color: '#fbbf24' },
          { key: 'posts', label: 'Neue Beiträge', color: '#fb923c' }
        ]
      });
    });
  });
}

function communityDeleteStatements(projectId) {
  return [
    ['DELETE FROM poll_votes WHERE poll_id IN (SELECT id FROM polls WHERE project_id = ?)', projectId],
    ['DELETE FROM poll_options WHERE poll_id IN (SELECT id FROM polls WHERE project_id = ?)', projectId],
    ['DELETE FROM polls WHERE project_id = ?', projectId],
    ['DELETE FROM event_rsvps WHERE event_id IN (SELECT id FROM community_events WHERE project_id = ?)', projectId],
    ['DELETE FROM community_events WHERE project_id = ?', projectId],
    ['DELETE FROM automod_hits WHERE project_id = ?', projectId],
    ['DELETE FROM automod_words WHERE project_id = ?', projectId]
  ];
}

function registerCommunityModules(app, deps) {
  const {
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
  } = deps;

  const pollsVisible = (project, cb) => featureVisible(pollsFeatureEnabled, project, cb);
  const eventsVisible = (project, cb) => featureVisible(eventsFeatureEnabled, project, cb);

  function toggleFeature(field, label) {
    return (req, res) => {
      const enable = req.body.enable === '1';
      db.run(`UPDATE projects SET ${field} = ? WHERE id = ?`, [enable ? 1 : 0, req.project.id], err2 => {
        req.session.flash = {
          type: err2 ? 'danger' : 'success',
          text: err2 ? `${label} konnte nicht aktualisiert werden.` : `${label} ${enable ? 'aktiviert' : 'deaktiviert'}.`
        };
        res.redirect(`/admin/project/${req.project.slug}/settings`);
      });
    };
  }

  app.post('/admin/project/:slug/polls-feature', requireProjectOwner, toggleFeature('polls_feature_enabled', 'Umfragen'));
  app.post('/admin/project/:slug/events-feature', requireProjectOwner, toggleFeature('events_feature_enabled', 'Event-Kalender'));
  app.post('/admin/project/:slug/automod-feature', requireProjectOwner, toggleFeature('automod_feature_enabled', 'Auto-Mod'));
  app.post('/admin/project/:slug/stats-feature', requireProjectOwner, toggleFeature('stats_feature_enabled', 'Statistik-Dashboard'));

  // ---------- STATS ----------
  app.get('/admin/project/:slug/stats', requireProjectPermission('view_stats'), (req, res) => {
    if (!statsFeatureEnabled(req.project)) {
      req.session.flash = { type: 'danger', text: 'Statistik-Dashboard ist nicht aktiviert.' };
      return res.redirect(`/admin/project/${req.project.slug}`);
    }
    buildStatsDashboard(db, req.project.id, (err, stats) => {
      if (err) return res.status(500).send('Database error');
      res.render('admin-project-stats', {
        project: req.project,
        projectAdmin: req.projectAdmin || {},
        stats
      });
    });
  });

  // ---------- AUTOMOD ADMIN ----------
  app.get('/admin/project/:slug/automod', requireProjectPermission('manage_automod'), (req, res) => {
    if (!automodFeatureEnabled(req.project)) {
      req.session.flash = { type: 'danger', text: 'Auto-Mod ist nicht aktiviert.' };
      return res.redirect(`/admin/project/${req.project.slug}`);
    }
    db.all('SELECT * FROM automod_words WHERE project_id = ? ORDER BY word COLLATE NOCASE', [req.project.id], (err, words) => {
      if (err) return res.status(500).send('Database error');
      db.all(`SELECT h.*, u.name AS user_name
        FROM automod_hits h
        LEFT JOIN users u ON u.id = h.user_id
        WHERE h.project_id = ?
        ORDER BY h.created_at DESC
        LIMIT 40`, [req.project.id], (hitErr, hits) => {
        if (hitErr) return res.status(500).send('Database error');
        res.render('admin-project-automod', {
          project: req.project,
          projectAdmin: req.projectAdmin || {},
          words: words || [],
          hits: hits || [],
          automodAction: normalizeAutomodAction(req.project.automod_action)
        });
      });
    });
  });

  app.post('/admin/project/:slug/automod/settings', requireProjectPermission('manage_automod'), (req, res) => {
    if (!automodFeatureEnabled(req.project)) {
      req.session.flash = { type: 'danger', text: 'Auto-Mod ist nicht aktiviert.' };
      return res.redirect(`/admin/project/${req.project.slug}/settings`);
    }
    const action = normalizeAutomodAction(req.body.automod_action);
    const checkThreads = req.body.automod_check_threads ? 1 : 0;
    const checkPosts = req.body.automod_check_posts ? 1 : 0;
    const checkReports = req.body.automod_check_reports ? 1 : 0;
    const checkApplications = req.body.automod_check_applications ? 1 : 0;
    const checkFeatureRequests = req.body.automod_check_feature_requests ? 1 : 0;
    const checkComments = req.body.automod_check_comments ? 1 : 0;
    const blockLinks = req.body.automod_block_links ? 1 : 0;
    const blockCaps = req.body.automod_block_caps ? 1 : 0;
    const capsPercent = Math.min(100, Math.max(40, parseInt(req.body.automod_caps_percent, 10) || 70));
    const capsMin = Math.min(80, Math.max(8, parseInt(req.body.automod_caps_min_chars, 10) || 16));
    const spamCount = Math.min(50, Math.max(0, parseInt(req.body.automod_spam_count, 10) || 0));
    const spamSeconds = Math.min(600, Math.max(5, parseInt(req.body.automod_spam_seconds, 10) || 30));
    db.run(`UPDATE projects SET
      automod_action = ?, automod_check_threads = ?, automod_check_posts = ?, automod_check_reports = ?,
      automod_check_applications = ?, automod_check_feature_requests = ?, automod_check_comments = ?,
      automod_block_links = ?, automod_block_caps = ?, automod_caps_percent = ?, automod_caps_min_chars = ?,
      automod_spam_count = ?, automod_spam_seconds = ?
      WHERE id = ?`,
      [action, checkThreads, checkPosts, checkReports, checkApplications, checkFeatureRequests, checkComments,
        blockLinks, blockCaps, capsPercent, capsMin, spamCount, spamSeconds, req.project.id], err => {
      req.session.flash = {
        type: err ? 'danger' : 'success',
        text: err ? 'Einstellungen konnten nicht gespeichert werden.' : 'Auto-Mod-Einstellungen gespeichert.'
      };
      res.redirect(`/admin/project/${req.project.slug}/automod`);
    });
  });

  app.post('/admin/project/:slug/automod/words', requireProjectPermission('manage_automod'), contentLimiter, (req, res) => {
    if (!automodFeatureEnabled(req.project)) {
      req.session.flash = { type: 'danger', text: 'Auto-Mod ist nicht aktiviert.' };
      return res.redirect(`/admin/project/${req.project.slug}/automod`);
    }
    const word = sanitize(String(req.body.word || '').trim()).slice(0, 80);
    const matchType = normalizeMatchType(req.body.match_type);
    if (!word) {
      req.session.flash = { type: 'danger', text: 'Bitte ein Wort, eine Phrase oder ein Regex-Muster angeben.' };
      return res.redirect(`/admin/project/${req.project.slug}/automod`);
    }
    if (matchType === 'regex' && !compileSafeRegex(word)) {
      req.session.flash = { type: 'danger', text: 'Ungültiges oder unsicheres Regex-Muster. Bitte kürzer und ohne verschachtelte Wiederholungen.' };
      return res.redirect(`/admin/project/${req.project.slug}/automod`);
    }
    rejectIfStorageFull(req.project.id, estimateTextBytes(word) + 32, req, res, `/admin/project/${req.project.slug}/automod`, () => {
    db.run('INSERT INTO automod_words (project_id, word, match_type) VALUES (?, ?, ?)',
      [req.project.id, word, matchType], err => {
        if (err && String(err.message || '').includes('UNIQUE')) {
          req.session.flash = { type: 'warning', text: 'Dieses Wort ist bereits hinterlegt.' };
        } else {
          req.session.flash = {
            type: err ? 'danger' : 'success',
            text: err ? 'Wort konnte nicht gespeichert werden.' : `Filterwort „${word}“ hinzugefügt.`
          };
        }
        res.redirect(`/admin/project/${req.project.slug}/automod`);
      });
    });
  });

  app.post('/admin/project/:slug/automod/words/:id/delete', requireProjectPermission('manage_automod'), (req, res) => {
    const id = Number(req.params.id);
    db.run('DELETE FROM automod_words WHERE id = ? AND project_id = ?', [id, req.project.id], err => {
      req.session.flash = {
        type: err ? 'danger' : 'success',
        text: err ? 'Wort konnte nicht entfernt werden.' : 'Filterwort entfernt.'
      };
      res.redirect(`/admin/project/${req.project.slug}/automod`);
    });
  });

  app.post('/admin/project/:slug/automod/hits/clear', requireProjectPermission('manage_automod'), (req, res) => {
    db.run('DELETE FROM automod_hits WHERE project_id = ?', [req.project.id], err => {
      req.session.flash = {
        type: err ? 'danger' : 'success',
        text: err ? 'Log konnte nicht geleert werden.' : 'Auto-Mod-Log geleert.'
      };
      res.redirect(`/admin/project/${req.project.slug}/automod`);
    });
  });

  // ---------- POLLS ADMIN ----------
  app.get('/admin/project/:slug/polls', requireProjectPermission('manage_polls'), (req, res) => {
    if (!pollsFeatureEnabled(req.project)) {
      req.session.flash = { type: 'danger', text: 'Umfragen sind nicht aktiviert.' };
      return res.redirect(`/admin/project/${req.project.slug}`);
    }
    db.all(`SELECT p.*, u.name AS author_name,
        (SELECT COUNT(*) FROM poll_votes v WHERE v.poll_id = p.id) AS vote_count,
        (SELECT COUNT(*) FROM poll_options o WHERE o.poll_id = p.id) AS option_count
      FROM polls p
      LEFT JOIN users u ON u.id = p.author_id
      WHERE p.project_id = ?
      ORDER BY p.created_at DESC`, [req.project.id], (err, polls) => {
      if (err) return res.status(500).send('Database error');
      res.render('admin-project-polls', {
        project: req.project,
        projectAdmin: req.projectAdmin || {},
        polls: polls || [],
        publicPath: getProjectPollsPath(req.project, false)
      });
    });
  });

  app.post('/admin/project/:slug/polls', requireProjectPermission('manage_polls'), contentLimiter, (req, res) => {
    if (!pollsFeatureEnabled(req.project)) {
      req.session.flash = { type: 'danger', text: 'Umfragen sind nicht aktiviert.' };
      return res.redirect(`/admin/project/${req.project.slug}/polls`);
    }
    const title = sanitize(String(req.body.title || '').trim()).slice(0, 160);
    const description = sanitize(String(req.body.description || '').trim()).slice(0, 2000);
    const options = parsePollOptionsFromBody(req.body, sanitize);
    const allowMultiple = req.body.allow_multiple ? 1 : 0;
    const showResults = ['always', 'after_vote', 'never'].includes(req.body.show_results)
      ? req.body.show_results
      : 'after_vote';
    const closesAt = String(req.body.closes_at || '').trim() || null;
    if (!title || options.length < 2) {
      req.session.flash = { type: 'danger', text: 'Titel und mindestens zwei Antwortoptionen sind erforderlich.' };
      return res.redirect(`/admin/project/${req.project.slug}/polls`);
    }
    const bytes = estimateTextBytes(title) + estimateTextBytes(description) + options.reduce((n, o) => n + estimateTextBytes(o), 0);
    rejectIfStorageFull(req.project.id, bytes, req, res, `/admin/project/${req.project.slug}/polls`, () => {
      db.run(`INSERT INTO polls (project_id, author_id, title, description, allow_multiple, show_results, closes_at, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'open')`,
        [req.project.id, req.session.user.id, title, description, allowMultiple, showResults, closesAt],
        function (err) {
          if (err) {
            req.session.flash = { type: 'danger', text: 'Umfrage konnte nicht erstellt werden.' };
            return res.redirect(`/admin/project/${req.project.slug}/polls`);
          }
          const pollId = this.lastID;
          const insertOpt = (i) => {
            if (i >= options.length) {
              req.session.flash = { type: 'success', text: 'Umfrage veröffentlicht.' };
              return res.redirect(`/admin/project/${req.project.slug}/polls`);
            }
            db.run('INSERT INTO poll_options (poll_id, label, sort_order) VALUES (?, ?, ?)',
              [pollId, options[i], i + 1], err2 => {
                if (err2) {
                  req.session.flash = { type: 'danger', text: 'Umfrage-Optionen konnten nicht gespeichert werden.' };
                  return res.redirect(`/admin/project/${req.project.slug}/polls`);
                }
                insertOpt(i + 1);
              });
          };
          insertOpt(0);
        });
    });
  });

  app.post('/admin/project/:slug/polls/:id/status', requireProjectPermission('manage_polls'), (req, res) => {
    const id = Number(req.params.id);
    const status = normalizePollStatus(req.body.status);
    db.run(`UPDATE polls SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND project_id = ?`,
      [status, id, req.project.id], err => {
        req.session.flash = {
          type: err ? 'danger' : 'success',
          text: err ? 'Status konnte nicht geändert werden.' : (status === 'closed' ? 'Umfrage geschlossen.' : 'Umfrage wieder geöffnet.')
        };
        res.redirect(`/admin/project/${req.project.slug}/polls`);
      });
  });

  app.post('/admin/project/:slug/polls/:id/delete', requireProjectPermission('manage_polls'), (req, res) => {
    const id = Number(req.params.id);
    db.serialize(() => {
      db.run('DELETE FROM poll_votes WHERE poll_id = ?', [id]);
      db.run('DELETE FROM poll_options WHERE poll_id = ?', [id]);
      db.run('DELETE FROM polls WHERE id = ? AND project_id = ?', [id, req.project.id], err => {
        req.session.flash = {
          type: err ? 'danger' : 'success',
          text: err ? 'Umfrage konnte nicht gelöscht werden.' : 'Umfrage gelöscht.'
        };
        res.redirect(`/admin/project/${req.project.slug}/polls`);
      });
    });
  });

  // ---------- EVENTS ADMIN ----------
  app.get('/admin/project/:slug/events', requireProjectPermission('manage_events'), (req, res) => {
    if (!eventsFeatureEnabled(req.project)) {
      req.session.flash = { type: 'danger', text: 'Event-Kalender ist nicht aktiviert.' };
      return res.redirect(`/admin/project/${req.project.slug}`);
    }
    db.all(`SELECT e.*, u.name AS author_name,
        (SELECT COUNT(*) FROM event_rsvps r WHERE r.event_id = e.id AND r.status = 'going') AS going_count
      FROM community_events e
      LEFT JOIN users u ON u.id = e.author_id
      WHERE e.project_id = ?
      ORDER BY e.starts_at DESC`, [req.project.id], (err, events) => {
      if (err) return res.status(500).send('Database error');
      res.render('admin-project-events', {
        project: req.project,
        projectAdmin: req.projectAdmin || {},
        events: events || [],
        publicPath: getProjectEventsPath(req.project, false),
        formatEventDateLabel
      });
    });
  });

  app.post('/admin/project/:slug/events', requireProjectPermission('manage_events'), contentLimiter, (req, res) => {
    if (!eventsFeatureEnabled(req.project)) {
      req.session.flash = { type: 'danger', text: 'Event-Kalender ist nicht aktiviert.' };
      return res.redirect(`/admin/project/${req.project.slug}/events`);
    }
    const title = sanitize(String(req.body.title || '').trim()).slice(0, 160);
    const description = sanitize(String(req.body.description || '').trim()).slice(0, 4000);
    const location = sanitize(String(req.body.location || '').trim()).slice(0, 160);
    const startsAt = String(req.body.starts_at || '').trim();
    const endsAt = String(req.body.ends_at || '').trim() || null;
    const capacityRaw = Number(req.body.capacity);
    const capacity = Number.isFinite(capacityRaw) && capacityRaw > 0 ? Math.min(capacityRaw, 5000) : null;
    if (!title || !startsAt) {
      req.session.flash = { type: 'danger', text: 'Titel und Startzeit sind erforderlich.' };
      return res.redirect(`/admin/project/${req.project.slug}/events`);
    }
    const bytes = estimateTextBytes(title) + estimateTextBytes(description) + estimateTextBytes(location);
    rejectIfStorageFull(req.project.id, bytes, req, res, `/admin/project/${req.project.slug}/events`, () => {
      db.run(`INSERT INTO community_events
        (project_id, author_id, title, description, location, starts_at, ends_at, capacity, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'scheduled')`,
        [req.project.id, req.session.user.id, title, description, location, startsAt, endsAt, capacity],
        err => {
          req.session.flash = {
            type: err ? 'danger' : 'success',
            text: err ? 'Event konnte nicht erstellt werden.' : 'Event erstellt.'
          };
          res.redirect(`/admin/project/${req.project.slug}/events`);
        });
    });
  });

  app.post('/admin/project/:slug/events/:id/status', requireProjectPermission('manage_events'), (req, res) => {
    const id = Number(req.params.id);
    const status = normalizeEventStatus(req.body.status);
    db.run(`UPDATE community_events SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND project_id = ?`,
      [status, id, req.project.id], err => {
        req.session.flash = {
          type: err ? 'danger' : 'success',
          text: err ? 'Status konnte nicht geändert werden.' : 'Event-Status aktualisiert.'
        };
        res.redirect(`/admin/project/${req.project.slug}/events`);
      });
  });

  app.post('/admin/project/:slug/events/:id/delete', requireProjectPermission('manage_events'), (req, res) => {
    const id = Number(req.params.id);
    db.serialize(() => {
      db.run('DELETE FROM event_rsvps WHERE event_id = ?', [id]);
      db.run('DELETE FROM community_events WHERE id = ? AND project_id = ?', [id, req.project.id], err => {
        req.session.flash = {
          type: err ? 'danger' : 'success',
          text: err ? 'Event konnte nicht gelöscht werden.' : 'Event gelöscht.'
        };
        res.redirect(`/admin/project/${req.project.slug}/events`);
      });
    });
  });

  app.get('/admin/project/:slug/events/:id/rsvps', requireProjectPermission('manage_events'), (req, res) => {
    const id = Number(req.params.id);
    loadEventWithRsvpCount(db, req.project.id, id, (err, event) => {
      if (err || !event) {
        req.session.flash = { type: 'danger', text: 'Event nicht gefunden.' };
        return res.redirect(`/admin/project/${req.project.slug}/events`);
      }
      db.all(`SELECT r.*, u.name AS user_name, u.email AS user_email
        FROM event_rsvps r
        LEFT JOIN users u ON u.id = r.user_id
        WHERE r.event_id = ?
        ORDER BY r.created_at ASC`, [id], (rsvpErr, rsvps) => {
        if (rsvpErr) return res.status(500).send('Database error');
        res.render('admin-project-event-rsvps', {
          project: req.project,
          projectAdmin: req.projectAdmin || {},
          event,
          rsvps: rsvps || [],
          formatEventDateLabel
        });
      });
    });
  });

  // ---------- PUBLIC POLLS ----------
  function openPollsPage(req, res, project, options = {}) {
    const isCustomDomain = options.isCustomDomain || false;
    pollsVisible(project, (visErr, visible) => {
      if (visErr) return res.status(500).send('Database error');
      if (!visible) return res.status(404).send('Umfragen sind für dieses Projekt nicht verfügbar.');
      db.all(`SELECT p.*,
          (SELECT COUNT(*) FROM poll_votes v WHERE v.poll_id = p.id) AS vote_count,
          (SELECT COUNT(*) FROM poll_options o WHERE o.poll_id = p.id) AS option_count
        FROM polls p
        WHERE p.project_id = ?
        ORDER BY CASE p.status WHEN 'open' THEN 0 ELSE 1 END, p.created_at DESC`,
        [project.id], (err, polls) => {
          if (err) return res.status(500).send('Database error');
          res.render('project-polls', {
            project,
            polls: polls || [],
            isCustomDomain,
            pollsPath: getProjectPollsPath(project, isCustomDomain),
            homePath: isCustomDomain ? '/' : `/forum/${project.slug}`,
            canManage: !!(req.projectAdmin && (req.projectAdmin.isOwner || req.projectAdmin.manage_polls))
          });
        });
    });
  }

  function openPollDetail(req, res, project, pollId, options = {}) {
    const isCustomDomain = options.isCustomDomain || false;
    pollsVisible(project, (visErr, visible) => {
      if (visErr) return res.status(500).send('Database error');
      if (!visible) return res.status(404).send('Umfragen sind für dieses Projekt nicht verfügbar.');
      loadPollWithOptions(db, project.id, pollId, (err, poll) => {
        if (err) return res.status(500).send('Database error');
        if (!poll) return res.status(404).send('Umfrage nicht gefunden');
        const userId = req.session.user && req.session.user.id;
        userPollVotes(db, poll.id, userId, (voteErr, votedOptionIds) => {
          if (voteErr) return res.status(500).send('Database error');
          const hasVoted = votedOptionIds.length > 0;
          res.render('project-poll-detail', {
            project,
            poll,
            votedOptionIds,
            hasVoted,
            showResults: canShowPollResults(poll, hasVoted),
            isCustomDomain,
            pollsPath: getProjectPollsPath(project, isCustomDomain),
            homePath: isCustomDomain ? '/' : `/forum/${project.slug}`,
            isLoggedIn: !!userId
          });
        });
      });
    });
  }

  function handlePollVote(req, res, project, pollId, options = {}) {
    const isCustomDomain = options.isCustomDomain || false;
    const pollsPath = getProjectPollsPath(project, isCustomDomain);
    if (!req.session.user) {
      req.session.flash = { type: 'warning', text: 'Bitte melde dich an, um abzustimmen.' };
      return res.redirect(`${pollsPath}/${pollId}`);
    }
    pollsVisible(project, (visErr, visible) => {
      if (visErr) return res.status(500).send('Database error');
      if (!visible) return res.status(404).send('Umfragen nicht verfügbar.');
      checkProjectBan(project.id, req.session.user.id, (banErr, banned, banRow) => {
        if (banErr) return res.status(500).send('Database error');
        if (banned) {
          req.session.flash = { type: 'danger', text: typeof formatBanFlash === 'function' ? formatBanFlash(banRow) : 'Du bist in diesem Projekt gesperrt.' };
          return res.redirect(`${pollsPath}/${pollId}`);
        }
        loadPollWithOptions(db, project.id, pollId, (err, poll) => {
          if (err || !poll) {
            req.session.flash = { type: 'danger', text: 'Umfrage nicht gefunden.' };
            return res.redirect(pollsPath);
          }
          if (poll.status !== 'open') {
            req.session.flash = { type: 'warning', text: 'Diese Umfrage ist geschlossen.' };
            return res.redirect(`${pollsPath}/${pollId}`);
          }
          if (poll.closes_at && new Date(poll.closes_at).getTime() < Date.now()) {
            db.run(`UPDATE polls SET status = 'closed', updated_at = CURRENT_TIMESTAMP WHERE id = ?`, [poll.id]);
            req.session.flash = { type: 'warning', text: 'Die Abstimmungsfrist ist abgelaufen.' };
            return res.redirect(`${pollsPath}/${pollId}`);
          }
          let optionIds = req.body.option_id;
          if (!Array.isArray(optionIds)) optionIds = optionIds != null ? [optionIds] : [];
          optionIds = optionIds.map(Number).filter(n => Number.isFinite(n) && n > 0);
          if (!poll.allow_multiple) optionIds = optionIds.slice(0, 1);
          const validIds = new Set(poll.options.map(o => o.id));
          optionIds = optionIds.filter(id => validIds.has(id));
          if (!optionIds.length) {
            req.session.flash = { type: 'danger', text: 'Bitte wähle mindestens eine Option.' };
            return res.redirect(`${pollsPath}/${pollId}`);
          }
          ensureProjectMember(project.id, req.session.user.id, () => {
            db.run('DELETE FROM poll_votes WHERE poll_id = ? AND user_id = ?', [poll.id, req.session.user.id], delErr => {
              if (delErr) {
                req.session.flash = { type: 'danger', text: 'Stimme konnte nicht gespeichert werden.' };
                return res.redirect(`${pollsPath}/${pollId}`);
              }
              const insert = (i) => {
                if (i >= optionIds.length) {
                  req.session.flash = { type: 'success', text: 'Deine Stimme wurde gespeichert.' };
                  return res.redirect(`${pollsPath}/${pollId}`);
                }
                db.run('INSERT INTO poll_votes (poll_id, option_id, user_id) VALUES (?, ?, ?)',
                  [poll.id, optionIds[i], req.session.user.id], insertErr => {
                    if (insertErr) {
                      req.session.flash = { type: 'danger', text: 'Stimme konnte nicht gespeichert werden.' };
                      return res.redirect(`${pollsPath}/${pollId}`);
                    }
                    insert(i + 1);
                  });
              };
              insert(0);
            });
          });
        });
      });
    });
  }

  app.get('/forum/:projectSlug/umfragen', (req, res) => {
    getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
      if (err || !project) return res.status(404).send('Projekt nicht gefunden');
      openPollsPage(req, res, project);
    });
  });
  app.get('/forum/:projectSlug/umfragen/:id', (req, res) => {
    getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
      if (err || !project) return res.status(404).send('Projekt nicht gefunden');
      openPollDetail(req, res, project, Number(req.params.id));
    });
  });
  app.post('/forum/:projectSlug/umfragen/:id/vote', requireAuth, contentLimiter, (req, res) => {
    getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
      if (err || !project) return res.status(404).send('Projekt nicht gefunden');
      handlePollVote(req, res, project, Number(req.params.id));
    });
  });
  app.get('/umfragen', (req, res) => {
    if (!req.customDomainProject) return res.redirect('/forum');
    openPollsPage(req, res, req.customDomainProject, { isCustomDomain: true });
  });
  app.get('/umfragen/:id', (req, res) => {
    if (!req.customDomainProject) return res.redirect('/forum');
    openPollDetail(req, res, req.customDomainProject, Number(req.params.id), { isCustomDomain: true });
  });
  app.post('/umfragen/:id/vote', requireAuth, contentLimiter, (req, res) => {
    if (!req.customDomainProject) return res.redirect('/forum');
    handlePollVote(req, res, req.customDomainProject, Number(req.params.id), { isCustomDomain: true });
  });

  // ---------- PUBLIC EVENTS ----------
  function openEventsPage(req, res, project, options = {}) {
    const isCustomDomain = options.isCustomDomain || false;
    eventsVisible(project, (visErr, visible) => {
      if (visErr) return res.status(500).send('Database error');
      if (!visible) return res.status(404).send('Event-Kalender ist für dieses Projekt nicht verfügbar.');
      db.all(`SELECT e.*,
          (SELECT COUNT(*) FROM event_rsvps r WHERE r.event_id = e.id AND r.status = 'going') AS going_count
        FROM community_events e
        WHERE e.project_id = ? AND e.status != 'cancelled'
        ORDER BY CASE WHEN e.starts_at >= datetime('now') THEN 0 ELSE 1 END, e.starts_at ASC`,
        [project.id], (err, events) => {
          if (err) return res.status(500).send('Database error');
          const userId = req.session.user && req.session.user.id;
          const finish = (rsvpMap = {}) => {
            const enriched = (events || []).map(ev => ({
              ...ev,
              userGoing: !!rsvpMap[ev.id],
              isFull: ev.capacity != null && Number(ev.going_count) >= Number(ev.capacity),
              isPast: new Date(ev.starts_at).getTime() < Date.now()
            }));
            res.render('project-events', {
              project,
              events: enriched,
              isCustomDomain,
              eventsPath: getProjectEventsPath(project, isCustomDomain),
              homePath: isCustomDomain ? '/' : `/forum/${project.slug}`,
              formatEventDateLabel,
              isLoggedIn: !!userId
            });
          };
          if (!userId || !(events || []).length) return finish();
          db.all(`SELECT event_id FROM event_rsvps WHERE user_id = ? AND status = 'going'
            AND event_id IN (${events.map(() => '?').join(',')})`,
            [userId, ...events.map(e => e.id)], (rsvpErr, rows) => {
              if (rsvpErr) return res.status(500).send('Database error');
              const map = {};
              (rows || []).forEach(r => { map[r.event_id] = true; });
              finish(map);
            });
        });
    });
  }

  function openEventDetail(req, res, project, eventId, options = {}) {
    const isCustomDomain = options.isCustomDomain || false;
    eventsVisible(project, (visErr, visible) => {
      if (visErr) return res.status(500).send('Database error');
      if (!visible) return res.status(404).send('Event-Kalender nicht verfügbar.');
      loadEventWithRsvpCount(db, project.id, eventId, (err, event) => {
        if (err || !event || event.status === 'cancelled') return res.status(404).send('Event nicht gefunden');
        const userId = req.session.user && req.session.user.id;
        const render = (userGoing) => {
          res.render('project-event-detail', {
            project,
            event,
            userGoing: !!userGoing,
            isFull: event.capacity != null && Number(event.going_count) >= Number(event.capacity),
            isPast: new Date(event.starts_at).getTime() < Date.now(),
            isCustomDomain,
            eventsPath: getProjectEventsPath(project, isCustomDomain),
            homePath: isCustomDomain ? '/' : `/forum/${project.slug}`,
            formatEventDateLabel,
            isLoggedIn: !!userId
          });
        };
        if (!userId) return render(false);
        db.get('SELECT id FROM event_rsvps WHERE event_id = ? AND user_id = ? AND status = ?',
          [event.id, userId, 'going'], (rsvpErr, row) => {
            if (rsvpErr) return res.status(500).send('Database error');
            render(!!row);
          });
      });
    });
  }

  function handleEventRsvp(req, res, project, eventId, action, options = {}) {
    const isCustomDomain = options.isCustomDomain || false;
    const eventsPath = getProjectEventsPath(project, isCustomDomain);
    if (!req.session.user) {
      req.session.flash = { type: 'warning', text: 'Bitte melde dich an.' };
      return res.redirect(`${eventsPath}/${eventId}`);
    }
    eventsVisible(project, (visErr, visible) => {
      if (visErr) return res.status(500).send('Database error');
      if (!visible) return res.status(404).send('Events nicht verfügbar.');
      checkProjectBan(project.id, req.session.user.id, (banErr, banned, banRow) => {
        if (banErr) return res.status(500).send('Database error');
        if (banned) {
          req.session.flash = { type: 'danger', text: typeof formatBanFlash === 'function' ? formatBanFlash(banRow) : 'Du bist in diesem Projekt gesperrt.' };
          return res.redirect(`${eventsPath}/${eventId}`);
        }
        loadEventWithRsvpCount(db, project.id, eventId, (err, event) => {
          if (err || !event || event.status !== 'scheduled') {
            req.session.flash = { type: 'danger', text: 'Für dieses Event sind keine Anmeldungen möglich.' };
            return res.redirect(eventsPath);
          }
          if (new Date(event.starts_at).getTime() < Date.now()) {
            req.session.flash = { type: 'warning', text: 'Dieses Event hat bereits begonnen oder ist vorbei.' };
            return res.redirect(`${eventsPath}/${eventId}`);
          }
          ensureProjectMember(project.id, req.session.user.id, () => {
            if (action === 'leave') {
              db.run('DELETE FROM event_rsvps WHERE event_id = ? AND user_id = ?',
                [event.id, req.session.user.id], delErr => {
                  req.session.flash = {
                    type: delErr ? 'danger' : 'success',
                    text: delErr ? 'Abmeldung fehlgeschlagen.' : 'Anmeldung zurückgezogen.'
                  };
                  res.redirect(`${eventsPath}/${eventId}`);
                });
              return;
            }
            if (event.capacity != null && Number(event.going_count) >= Number(event.capacity)) {
              db.get('SELECT id FROM event_rsvps WHERE event_id = ? AND user_id = ?',
                [event.id, req.session.user.id], (exErr, existing) => {
                  if (exErr) return res.status(500).send('Database error');
                  if (!existing) {
                    req.session.flash = { type: 'warning', text: 'Dieses Event ist ausgebucht.' };
                    return res.redirect(`${eventsPath}/${eventId}`);
                  }
                  req.session.flash = { type: 'success', text: 'Du bist bereits angemeldet.' };
                  res.redirect(`${eventsPath}/${eventId}`);
                });
              return;
            }
            const note = sanitize(String(req.body.note || '').trim()).slice(0, 200);
            db.run(`INSERT INTO event_rsvps (event_id, user_id, status, note) VALUES (?, ?, 'going', ?)
              ON CONFLICT(event_id, user_id) DO UPDATE SET status = 'going', note = excluded.note`,
              [event.id, req.session.user.id, note], upsertErr => {
                req.session.flash = {
                  type: upsertErr ? 'danger' : 'success',
                  text: upsertErr ? 'Anmeldung fehlgeschlagen.' : 'Du bist für das Event angemeldet.'
                };
                res.redirect(`${eventsPath}/${eventId}`);
              });
          });
        });
      });
    });
  }

  app.get('/forum/:projectSlug/events', (req, res) => {
    getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
      if (err || !project) return res.status(404).send('Projekt nicht gefunden');
      openEventsPage(req, res, project);
    });
  });
  app.get('/forum/:projectSlug/events/:id', (req, res) => {
    getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
      if (err || !project) return res.status(404).send('Projekt nicht gefunden');
      openEventDetail(req, res, project, Number(req.params.id));
    });
  });
  app.post('/forum/:projectSlug/events/:id/join', requireAuth, contentLimiter, (req, res) => {
    getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
      if (err || !project) return res.status(404).send('Projekt nicht gefunden');
      handleEventRsvp(req, res, project, Number(req.params.id), 'join');
    });
  });
  app.post('/forum/:projectSlug/events/:id/leave', requireAuth, contentLimiter, (req, res) => {
    getAccessibleProjectBySlug(req.params.projectSlug, req, (err, project) => {
      if (err || !project) return res.status(404).send('Projekt nicht gefunden');
      handleEventRsvp(req, res, project, Number(req.params.id), 'leave');
    });
  });
  app.get('/events', (req, res) => {
    if (!req.customDomainProject) return res.redirect('/forum');
    openEventsPage(req, res, req.customDomainProject, { isCustomDomain: true });
  });
  app.get('/events/:id', (req, res) => {
    if (!req.customDomainProject) return res.redirect('/forum');
    openEventDetail(req, res, req.customDomainProject, Number(req.params.id), { isCustomDomain: true });
  });
  app.post('/events/:id/join', requireAuth, contentLimiter, (req, res) => {
    if (!req.customDomainProject) return res.redirect('/forum');
    handleEventRsvp(req, res, req.customDomainProject, Number(req.params.id), 'join', { isCustomDomain: true });
  });
  app.post('/events/:id/leave', requireAuth, contentLimiter, (req, res) => {
    if (!req.customDomainProject) return res.redirect('/forum');
    handleEventRsvp(req, res, req.customDomainProject, Number(req.params.id), 'leave', { isCustomDomain: true });
  });
}

module.exports = {
  ensureCommunityModulesSchema,
  registerCommunityModules,
  runAutoModCheck,
  communityDeleteStatements,
  pollsFeatureEnabled,
  eventsFeatureEnabled,
  automodFeatureEnabled,
  statsFeatureEnabled,
  getProjectPollsPath,
  getProjectEventsPath,
  formatEventDateLabel
};
