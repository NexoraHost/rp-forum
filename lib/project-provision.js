const DEFAULT_PROJECT_CATEGORIES = [
  { slug: 'allgemein', title: 'Allgemein', description: 'Allgemeine Diskussionen', write_mode: 'all' },
  { slug: 'regeln', title: 'Regeln', description: 'Server- und Forumregeln', write_mode: 'admin_only' },
  { slug: 'support', title: 'Support', description: 'Hilfe und technische Anliegen', write_mode: 'all' },
  { slug: 'ankuendigungen', title: 'Ankündigungen', description: 'News und Updates', write_mode: 'admin_only' }
];

const DEFAULT_OWNER_ROLE_NAME = 'Inhaber';

const DEFAULT_OWNER_ROLE_PERMISSIONS = [
  'manage_project',
  'manage_roles',
  'manage_categories',
  'manage_bans',
  'manage_reports',
  'manage_vehicles',
  'manage_vehicle_hu',
  'manage_members',
  'manage_tickets',
  'create_einsatzberichte',
  'manage_einsatzberichte',
  'manage_feature_requests',
  'manage_docs',
  'manage_messages',
  'view_akten',
  'manage_akten'
].join(',');

function normalizeNumericForumName(name) {
  const trimmed = String(name || '').trim();
  if (/^forum\s+\d+$/i.test(trimmed)) return null;
  return trimmed || null;
}

function provisionProjectSetup(db, projectId, packageKey, options, callback) {
  if (!callback && typeof options === 'function') {
    callback = options;
    options = {};
  }
  const normalizedPackage = String(packageKey || 'free').toLowerCase();
  const hasPaidPackage = normalizedPackage !== 'free';
  const preferredName = normalizeNumericForumName(options.name);

  db.serialize(() => {
    db.run('BEGIN TRANSACTION');

    const finish = err => {
      if (err) {
        return db.run('ROLLBACK', () => callback(err));
      }
      db.run('COMMIT', callback);
    };

    const enableFeatures = () => {
      if (!hasPaidPackage) return finish();
      db.run(
        `UPDATE projects SET
          docs_feature_enabled = 1,
          vehicle_feature_enabled = 1,
          operation_reports_feature_enabled = 1
         WHERE id = ?`,
        [projectId],
        updateErr => {
          if (updateErr) return finish(updateErr);
          if (typeof options.enablePackageBundledFeatures !== 'function') return finish();
          options.enablePackageBundledFeatures(projectId, bundleErr => finish(bundleErr));
        }
      );
    };

    const ensureOwnerRole = () => {
      db.get('SELECT id FROM roles WHERE project_id = ? LIMIT 1', [projectId], (roleErr, role) => {
        if (roleErr) return finish(roleErr);
        if (role) return enableFeatures();
        db.run(
          'INSERT INTO roles (project_id, name, permissions) VALUES (?, ?, ?)',
          [projectId, DEFAULT_OWNER_ROLE_NAME, DEFAULT_OWNER_ROLE_PERMISSIONS],
          insertRoleErr => {
            if (insertRoleErr) return finish(insertRoleErr);
            enableFeatures();
          }
        );
      });
    };

    const insertCategories = () => {
      let index = 0;
      const runNext = catErr => {
        if (catErr) return finish(catErr);
        const category = DEFAULT_PROJECT_CATEGORIES[index++];
        if (!category) return ensureOwnerRole();
        db.run(
          'INSERT OR IGNORE INTO categories (project_id, position, slug, title, description, write_mode) VALUES (?, ?, ?, ?, ?, ?)',
          [projectId, index, category.slug, category.title, category.description, category.write_mode || 'all'],
          runNext
        );
      };
      db.run(
        `UPDATE categories
         SET slug = 'allgemein', title = 'Allgemein', description = 'Allgemeine Diskussionen'
         WHERE project_id = ? AND slug IN ('general', 'allgemein')`,
        [projectId],
        runNext
      );
    };

    const updateProjectMeta = () => {
      if (!preferredName && !options.description) return insertCategories();
      db.run(
        'UPDATE projects SET name = COALESCE(?, name), description = COALESCE(?, description) WHERE id = ?',
        [preferredName, options.description || null, projectId],
        metaErr => {
          if (metaErr) return finish(metaErr);
          insertCategories();
        }
      );
    };

    updateProjectMeta();
  });
}

module.exports = {
  DEFAULT_PROJECT_CATEGORIES,
  DEFAULT_OWNER_ROLE_PERMISSIONS,
  provisionProjectSetup
};
