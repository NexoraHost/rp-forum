const { queryGameServer } = require('./game-server-query');

const HISTORY_DAYS = 90;
const DEGRADED_PING_MS = 800;

const STATUS_LABELS = {
  operational: 'Betriebsbereit',
  degraded: 'Eingeschränkt',
  outage: 'Ausfall',
  nodata: 'Keine Daten'
};

function getDayKey(date = new Date()) {
  return date.toISOString().slice(0, 10);
}

function classifyCheckStatus(result) {
  if (!result || !result.online) return 'outage';
  if (result.ping && result.ping >= DEGRADED_PING_MS) return 'degraded';
  return 'operational';
}

function deriveDayState(row) {
  if (!row || !row.total_checks) return 'nodata';
  const outageRate = row.outage_checks / row.total_checks;
  const degradedRate = row.degraded_checks / row.total_checks;
  if (outageRate >= 0.5) return 'outage';
  if (outageRate > 0 || degradedRate >= 0.3) return 'degraded';
  return 'operational';
}

function buildTimeline(dailyRows) {
  const byDay = {};
  (dailyRows || []).forEach(row => {
    byDay[row.day] = row;
  });

  const timeline = [];
  const end = new Date();
  const start = new Date();
  start.setDate(start.getDate() - (HISTORY_DAYS - 1));

  for (let cursor = new Date(start); cursor <= end; cursor.setDate(cursor.getDate() + 1)) {
    const day = getDayKey(cursor);
    timeline.push({ day, state: deriveDayState(byDay[day]) });
  }
  return timeline;
}

function calculateUptimePercent(dailyRows) {
  let weightedOperational = 0;
  let total = 0;
  (dailyRows || []).forEach(row => {
    if (!row.total_checks) return;
    weightedOperational += row.operational_checks + (row.degraded_checks * 0.5);
    total += row.total_checks;
  });
  if (!total) return null;
  return Math.round((weightedOperational / total) * 10000) / 100;
}

function updateDailyStats(db, projectId, status, pingMs, callback) {
  const day = getDayKey();
  db.get('SELECT * FROM server_status_daily WHERE project_id = ? AND day = ?', [projectId, day], (err, row) => {
    if (err) return callback(err);
    if (!row) {
      return db.run(
        `INSERT INTO server_status_daily (project_id, day, operational_checks, degraded_checks, outage_checks, total_checks, avg_ping_ms)
         VALUES (?, ?, ?, ?, ?, 1, ?)`,
        [
          projectId,
          day,
          status === 'operational' ? 1 : 0,
          status === 'degraded' ? 1 : 0,
          status === 'outage' ? 1 : 0,
          pingMs
        ],
        callback
      );
    }

    const operational = row.operational_checks + (status === 'operational' ? 1 : 0);
    const degraded = row.degraded_checks + (status === 'degraded' ? 1 : 0);
    const outage = row.outage_checks + (status === 'outage' ? 1 : 0);
    const total = row.total_checks + 1;
    const avgPing = Math.round(((row.avg_ping_ms || 0) * row.total_checks + pingMs) / total);
    db.run(
      `UPDATE server_status_daily
       SET operational_checks = ?, degraded_checks = ?, outage_checks = ?, total_checks = ?, avg_ping_ms = ?
       WHERE id = ?`,
      [operational, degraded, outage, total, avgPing, row.id],
      callback
    );
  });
}

function pruneOldDailyStats(db, projectId, callback) {
  const cutoff = new Date();
  cutoff.setDate(cutoff.getDate() - HISTORY_DAYS);
  db.run('DELETE FROM server_status_daily WHERE project_id = ? AND day < ?', [projectId, getDayKey(cutoff)], callback);
}

function performServerStatusCheck(db, project, callback) {
  const startedAt = Date.now();
  queryGameServer(project)
    .then(result => {
      const pingMs = result.ping || Math.max(1, Date.now() - startedAt);
      const status = classifyCheckStatus({ ...result, ping: pingMs });

      db.run(
        `INSERT INTO server_status_checks (project_id, status, online, ping_ms, players, max_players, checked_at)
         VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`,
        [project.id, status, result.online ? 1 : 0, pingMs, result.players || 0, result.maxPlayers || null],
        insertErr => {
          if (insertErr) return callback(insertErr);

          updateDailyStats(db, project.id, status, pingMs, dailyErr => {
            if (dailyErr) return callback(dailyErr);

            db.run(
              `UPDATE projects
               SET server_status_last_check_at = CURRENT_TIMESTAMP,
                   server_status_last_ping_ms = ?,
                   server_status_last_status = ?,
                   server_status_last_players = ?,
                   server_status_last_max_players = ?
               WHERE id = ?`,
              [pingMs, status, result.players || 0, result.maxPlayers || null, project.id],
              updateErr => {
                if (updateErr) return callback(updateErr);
                pruneOldDailyStats(db, project.id, () => {
                  callback(null, { status, pingMs, result });
                });
              }
            );
          });
        }
      );
    })
    .catch(callback);
}

function getStatusDashboard(db, project, callback) {
  const cutoff = new Date();
  cutoff.setDate(cutoff.getDate() - (HISTORY_DAYS - 1));
  const cutoffDay = getDayKey(cutoff);

  db.all(
    `SELECT day, operational_checks, degraded_checks, outage_checks, total_checks, avg_ping_ms
     FROM server_status_daily
     WHERE project_id = ? AND day >= ?
     ORDER BY day ASC`,
    [project.id, cutoffDay],
    (err, dailyRows) => {
      if (err) return callback(err);

      const timeline = buildTimeline(dailyRows || []);
      const uptimePercent = calculateUptimePercent(dailyRows || []);
      const currentStatus = project.server_status_last_status || 'nodata';
      const lastCheckAt = project.server_status_last_check_at || null;
      const lastPingMs = project.server_status_last_ping_ms || null;
      const players = project.server_status_last_players || 0;
      const maxPlayers = project.server_status_last_max_players || null;

      callback(null, {
        currentStatus,
        currentStatusLabel: STATUS_LABELS[currentStatus] || STATUS_LABELS.nodata,
        lastCheckAt,
        lastPingMs,
        players,
        maxPlayers,
        uptimePercent,
        timeline,
        historyDays: HISTORY_DAYS,
        serverName: project.game_server_display_name || project.name || 'Game Server',
        protocolLabel: (project.game_server_type || 'fivem').toUpperCase()
      });
    }
  );
}

function startServerMonitoringLoop(db, intervalMs, logError, beforeCycle) {
  const runCycle = () => {
    const startChecks = () => {
      db.all(
        `SELECT * FROM projects
         WHERE status = 'active'
           AND server_status_feature_enabled = 1
           AND game_server_host IS NOT NULL
           AND TRIM(game_server_host) != ''
           AND game_server_port IS NOT NULL
           AND game_server_port > 0`,
        [],
        (err, projects) => {
          if (err) {
            logError('Server monitoring query failed', err);
            return;
          }
          (projects || []).forEach(project => {
            performServerStatusCheck(db, project, checkErr => {
              if (checkErr) logError(`Server monitoring failed for project ${project.id}`, checkErr);
            });
          });
        }
      );
    };

    if (typeof beforeCycle === 'function') {
      return beforeCycle(startChecks);
    }
    startChecks();
  };

  setTimeout(runCycle, 5000);
  return setInterval(runCycle, intervalMs);
}

module.exports = {
  HISTORY_DAYS,
  STATUS_LABELS,
  performServerStatusCheck,
  getStatusDashboard,
  startServerMonitoringLoop,
  classifyCheckStatus
};
