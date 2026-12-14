'use strict';

const ignoreDuplicateColumn = err => {
  if (err && !/duplicate column name/i.test(err.message || '')) console.error('Migration fehlgeschlagen', err);
};

const bcrypt = require('bcrypt');

const BIO_MAX = 800;
const DISPLAY_NAME_MAX = 40;
const DISCORD_MAX = 80;
const AVATAR_MAX_BYTES = 2 * 1024 * 1024;

function ensureMemberProfileSchema(db) {
  db.all("PRAGMA table_info('project_members')", (err, columns) => {
    if (err || !Array.isArray(columns)) return;
    const names = new Set(columns.map(col => col.name));
    const add = (name, ddl) => {
      if (!names.has(name)) db.run(`ALTER TABLE project_members ADD COLUMN ${ddl}`, ignoreDuplicateColumn);
    };
    add('display_name', 'display_name TEXT DEFAULT ""');
    add('bio', 'bio TEXT DEFAULT ""');
    add('discord_handle', 'discord_handle TEXT DEFAULT ""');
    add('avatar_url', 'avatar_url TEXT');
    add('profile_updated_at', 'profile_updated_at DATETIME');
  });
}

function getProjectAccountPath(project, isCustomDomain) {
  return isCustomDomain ? '/konto' : `/forum/${project.slug}/konto`;
}

function getProjectMemberProfilePath(project, userId, isCustomDomain) {
  return isCustomDomain ? `/mitglied/${userId}` : `/forum/${project.slug}/mitglied/${userId}`;
}

function attachAccountLocals(req, res, project) {
  if (!project) return;
  const isCustomDomain = !!(req.customDomainProject && req.customDomainProject.id === project.id);
  res.locals.accountPath = getProjectAccountPath(project, isCustomDomain);
  res.locals.memberProfileBase = isCustomDomain ? '/mitglied' : `/forum/${project.slug}/mitglied`;
  if (req.session && req.session.user) {
    res.locals.ownProfilePath = getProjectMemberProfilePath(project, req.session.user.id, isCustomDomain);
  }
}

function memberDisplayName(member, user) {
  const fromProfile = String((member && member.display_name) || '').trim();
  if (fromProfile) return fromProfile;
  return String((user && user.name) || 'Mitglied').trim() || 'Mitglied';
}

function registerMemberProfileRoutes(app, deps) {
  const {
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
  } = deps;

  function resolveForumProject(req, res, callback) {
    if (req.customDomainProject) return callback(null, req.customDomainProject, true);
    const slug = req.params.projectSlug;
    if (!slug) return res.redirect('/forum');
    getAccessibleProjectBySlug(slug, req, (err, project) => {
      if (err) return res.status(500).send('Database error');
      if (!project) return res.status(404).send('Forum nicht gefunden');
      callback(null, project, false);
    });
  }

  function loadMemberProfile(projectId, userId, callback) {
    db.get(
      `SELECT pm.*, u.id AS account_id, u.name AS account_name, u.email AS account_email,
        u.discord_id, u.discord_username, u.created_at AS account_created_at, u.role AS account_role
       FROM users u
       LEFT JOIN project_members pm ON pm.project_id = ? AND pm.user_id = u.id
       WHERE u.id = ?`,
      [projectId, userId],
      callback
    );
  }

  function renderAccountPage(req, res, project, isCustomDomain) {
    const homePath = isCustomDomain ? '/' : `/forum/${project.slug}`;
    const accountPath = getProjectAccountPath(project, isCustomDomain);
    loadMemberProfile(project.id, req.session.user.id, (err, profile) => {
      if (err || !profile) return res.status(500).send('Database error');
      attachAccountLocals(req, res, project);
      res.render('project-account', {
        project,
        profile,
        isCustomDomain,
        homePath,
        accountPath,
        profilePath: getProjectMemberProfilePath(project, req.session.user.id, isCustomDomain),
        requireEmail: projectRequiresEmail(project),
        hasRealEmail: !isSyntheticNoEmail(profile.account_email),
        discordConnectUrl: '/discord/connect'
      });
    });
  }

  function handleAccountSave(req, res, project, isCustomDomain) {
    const accountPath = getProjectAccountPath(project, isCustomDomain);
    const userId = req.session.user.id;
    const displayName = sanitize(String(req.body.display_name || '').trim()).replace(/<[^>]*>/g, '').slice(0, DISPLAY_NAME_MAX);
    const bio = sanitize(String(req.body.bio || '').trim()).replace(/<[^>]*>/g, '').slice(0, BIO_MAX);
    const discordHandle = sanitize(String(req.body.discord_handle || '').trim()).replace(/<[^>]*>/g, '').slice(0, DISCORD_MAX);
    const loginName = sanitize(String(req.body.login_name || '').trim()).replace(/<[^>]*>/g, '').slice(0, DISPLAY_NAME_MAX);
    const newEmailRaw = String(req.body.email || '').trim().toLowerCase();
    const currentPassword = String(req.body.current_password || '');
    const newPassword = String(req.body.new_password || '');
    const removeAvatar = req.body.remove_avatar === '1';

    db.get('SELECT * FROM users WHERE id = ?', [userId], (userErr, user) => {
      if (userErr || !user) {
        if (req.file) deleteUploadFiles([`/uploads/${req.file.filename}`]);
        req.session.flash = { type: 'danger', text: 'Konto konnte nicht geladen werden.' };
        return res.redirect(accountPath);
      }

      const applyProfileAndRespond = (updatedUser) => {
        ensureProjectMember(project.id, userId, (memberErr, member) => {
          if (memberErr) {
            if (req.file) deleteUploadFiles([`/uploads/${req.file.filename}`]);
            req.session.flash = { type: 'danger', text: 'Profil konnte nicht gespeichert werden.' };
            return res.redirect(accountPath);
          }
          const oldAvatar = member && member.avatar_url;
          let nextAvatar = oldAvatar || null;
          if (removeAvatar) nextAvatar = null;
          if (req.file) nextAvatar = `/uploads/${req.file.filename}`;

          const extraBytes = estimateTextBytes(displayName) + estimateTextBytes(bio) + estimateTextBytes(discordHandle)
            + (req.file ? req.file.size : 0);
          rejectIfStorageFull(project.id, extraBytes, req, res, accountPath, () => {
            db.run(
              `UPDATE project_members
               SET display_name = ?, bio = ?, discord_handle = ?, avatar_url = ?, profile_updated_at = CURRENT_TIMESTAMP
               WHERE project_id = ? AND user_id = ?`,
              [displayName, bio, discordHandle, nextAvatar, project.id, userId],
              updateErr => {
                if (updateErr) {
                  if (req.file) deleteUploadFiles([`/uploads/${req.file.filename}`]);
                  req.session.flash = { type: 'danger', text: 'Profil konnte nicht gespeichert werden.' };
                  return res.redirect(accountPath);
                }
                if ((removeAvatar || req.file) && oldAvatar && oldAvatar !== nextAvatar) {
                  deleteUploadFiles([oldAvatar]);
                }
                if (updatedUser) {
                  req.session.user.name = updatedUser.name;
                  req.session.user.email = updatedUser.email;
                }
                req.session.flash = { type: 'success', text: 'Konto und Profil wurden gespeichert. Die Daten zählen zum Speicher dieses Forums.' };
                res.redirect(accountPath);
              }
            );
          });
        });
      };

      const finishAccountFields = () => {
        const nextName = loginName || user.name;
        if (!nextName || nextName.length < 2) {
          if (req.file) deleteUploadFiles([`/uploads/${req.file.filename}`]);
          req.session.flash = { type: 'danger', text: 'Bitte gib einen gültigen Anzeigenamen / Login-Namen ein.' };
          return res.redirect(accountPath);
        }

        const wantsEmailChange = newEmailRaw && !isSyntheticNoEmail(user.email) && newEmailRaw !== String(user.email || '').toLowerCase();
        const wantsNameChange = nextName !== user.name;
        const wantsPasswordChange = !!newPassword;
        const needsCurrentPassword = wantsEmailChange || wantsPasswordChange || (wantsNameChange && isSyntheticNoEmail(user.email));

        const continueWithPasswordCheck = () => {
          let nextEmail = user.email;
          if (wantsEmailChange) {
            if (!isValidUserEmail(newEmailRaw)) {
              if (req.file) deleteUploadFiles([`/uploads/${req.file.filename}`]);
              req.session.flash = { type: 'danger', text: 'Bitte eine gültige E-Mail-Adresse angeben.' };
              return res.redirect(accountPath);
            }
            nextEmail = newEmailRaw;
          } else if (wantsNameChange && isSyntheticNoEmail(user.email)) {
            nextEmail = buildNoEmailPlaceholder(project, nextName);
          }

          const uniquenessSql = wantsEmailChange || wantsNameChange
            ? 'SELECT id FROM users WHERE id != ? AND (LOWER(name) = LOWER(?) OR email = ?) LIMIT 1'
            : null;

          const afterUnique = () => {
            const persistUser = (passwordHash) => {
              const sql = passwordHash
                ? 'UPDATE users SET name = ?, email = ?, password = ? WHERE id = ?'
                : 'UPDATE users SET name = ?, email = ? WHERE id = ?';
              const params = passwordHash
                ? [nextName, nextEmail, passwordHash, userId]
                : [nextName, nextEmail, userId];
              db.run(sql, params, err => {
                if (err) {
                  if (req.file) deleteUploadFiles([`/uploads/${req.file.filename}`]);
                  req.session.flash = { type: 'danger', text: 'Login-Daten konnten nicht geändert werden (Name oder E-Mail evtl. vergeben).' };
                  return res.redirect(accountPath);
                }
                applyProfileAndRespond({ name: nextName, email: nextEmail });
              });
            };
            if (!wantsPasswordChange) return persistUser(null);
            if (newPassword.length < 8) {
              if (req.file) deleteUploadFiles([`/uploads/${req.file.filename}`]);
              req.session.flash = { type: 'danger', text: 'Das neue Passwort muss mindestens 8 Zeichen lang sein.' };
              return res.redirect(accountPath);
            }
            Promise.resolve(hashUserPassword(newPassword)).then(hash => persistUser(hash)).catch(() => {
              if (req.file) deleteUploadFiles([`/uploads/${req.file.filename}`]);
              req.session.flash = { type: 'danger', text: 'Passwort konnte nicht gespeichert werden.' };
              res.redirect(accountPath);
            });
          };

          if (!uniquenessSql) return afterUnique();
          db.get(uniquenessSql, [userId, nextName, nextEmail], (lookupErr, existing) => {
            if (lookupErr) {
              if (req.file) deleteUploadFiles([`/uploads/${req.file.filename}`]);
              return res.status(500).send('Database error');
            }
            if (existing) {
              if (req.file) deleteUploadFiles([`/uploads/${req.file.filename}`]);
              req.session.flash = { type: 'danger', text: 'Dieser Name oder diese E-Mail ist bereits vergeben.' };
              return res.redirect(accountPath);
            }
            afterUnique();
          });
        };

        if (!needsCurrentPassword) return continueWithPasswordCheck();
        if (!currentPassword) {
          if (req.file) deleteUploadFiles([`/uploads/${req.file.filename}`]);
          req.session.flash = { type: 'danger', text: 'Bitte das aktuelle Passwort bestätigen, um Login-Daten zu ändern.' };
          return res.redirect(accountPath);
        }
        bcrypt.compare(currentPassword, user.password, (cmpErr, ok) => {
          if (cmpErr || !ok) {
            if (req.file) deleteUploadFiles([`/uploads/${req.file.filename}`]);
            req.session.flash = { type: 'danger', text: 'Aktuelles Passwort ist falsch.' };
            return res.redirect(accountPath);
          }
          continueWithPasswordCheck();
        });
      };

      if (req.file && req.file.size > AVATAR_MAX_BYTES) {
        deleteUploadFiles([`/uploads/${req.file.filename}`]);
        req.session.flash = { type: 'danger', text: 'Avatar darf höchstens 2 MB groß sein.' };
        return res.redirect(accountPath);
      }
      finishAccountFields();
    });
  }

  function renderPublicProfile(req, res, project, isCustomDomain, userId) {
    const homePath = isCustomDomain ? '/' : `/forum/${project.slug}`;
    loadMemberProfile(project.id, userId, (err, profile) => {
      if (err) return res.status(500).send('Database error');
      if (!profile || !profile.account_id) return res.status(404).send('Profil nicht gefunden');
      db.get(
        `SELECT
          (SELECT COUNT(*) FROM threads t JOIN categories c ON c.id = t.category_id WHERE c.project_id = ? AND t.user_id = ?) AS thread_count,
          (SELECT COUNT(*) FROM posts p JOIN threads t ON t.id = p.thread_id JOIN categories c ON c.id = t.category_id WHERE c.project_id = ? AND p.user_id = ?) AS post_count`,
        [project.id, userId, project.id, userId],
        (countErr, counts) => {
          if (countErr) return res.status(500).send('Database error');
          db.all(
            `SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id
             WHERE ur.project_id = ? AND ur.user_id = ? ORDER BY r.name COLLATE NOCASE`,
            [project.id, userId],
            (roleErr, roles) => {
              if (roleErr) return res.status(500).send('Database error');
              attachAccountLocals(req, res, project);
              res.render('project-member-profile', {
                project,
                profile,
                displayName: memberDisplayName(profile, { name: profile.account_name }),
                isCustomDomain,
                homePath,
                accountPath: getProjectAccountPath(project, isCustomDomain),
                isOwnProfile: !!(req.session.user && req.session.user.id === userId),
                stats: {
                  threads: (counts && counts.thread_count) || 0,
                  posts: (counts && counts.post_count) || 0
                },
                roles: (roles || []).map(row => row.name)
              });
            }
          );
        }
      );
    });
  }

  app.get('/konto', requireAuth, (req, res) => {
    if (!req.customDomainProject) {
      return db.all(
        `SELECT p.id, p.slug, p.name FROM projects p
         JOIN project_members pm ON pm.project_id = p.id
         WHERE pm.user_id = ?
         UNION
         SELECT p.id, p.slug, p.name FROM projects p WHERE p.owner_id = ?
         ORDER BY name COLLATE NOCASE`,
        [req.session.user.id, req.session.user.id],
        (err, forums) => {
          if (err) return res.status(500).send('Database error');
          const list = forums || [];
          if (list.length === 1) return res.redirect(`/forum/${list[0].slug}/konto`);
          res.render('platform-account', {
            forums: list,
            user: req.session.user
          });
        }
      );
    }
    renderAccountPage(req, res, req.customDomainProject, true);
  });

  app.post('/konto', requireAuth, uploadLimiter, uploadAvatar.single('avatar'), validateCsrfAfterMultipart, validateLogoUploadMagic, (req, res) => {
    if (!req.customDomainProject) return res.redirect('/forum');
    handleAccountSave(req, res, req.customDomainProject, true);
  });

  app.get('/mitglied/:userId', (req, res) => {
    if (!req.customDomainProject) return res.redirect('/forum');
    const userId = Number(req.params.userId);
    if (!userId) return res.status(404).send('Profil nicht gefunden');
    renderPublicProfile(req, res, req.customDomainProject, true, userId);
  });

  app.get('/forum/:projectSlug/konto', requireAuth, (req, res) => {
    resolveForumProject(req, res, (err, project, isCustomDomain) => {
      if (err) return;
      renderAccountPage(req, res, project, isCustomDomain);
    });
  });

  app.post('/forum/:projectSlug/konto', requireAuth, uploadLimiter, uploadAvatar.single('avatar'), validateCsrfAfterMultipart, validateLogoUploadMagic, (req, res) => {
    resolveForumProject(req, res, (err, project, isCustomDomain) => {
      if (err) return;
      handleAccountSave(req, res, project, isCustomDomain);
    });
  });

  app.get('/forum/:projectSlug/mitglied/:userId', (req, res) => {
    const userId = Number(req.params.userId);
    if (!userId) return res.status(404).send('Profil nicht gefunden');
    resolveForumProject(req, res, (err, project, isCustomDomain) => {
      if (err) return;
      renderPublicProfile(req, res, project, isCustomDomain, userId);
    });
  });

  // contentLimiter kept in deps for consistent wiring with other modules
  void contentLimiter;
  void findUserByLoginIdentifier;
  void getUploadFilePath;
}

module.exports = {
  ensureMemberProfileSchema,
  registerMemberProfileRoutes,
  getProjectAccountPath,
  getProjectMemberProfilePath,
  attachAccountLocals,
  memberDisplayName,
  BIO_MAX,
  DISPLAY_NAME_MAX,
  AVATAR_MAX_BYTES
};
