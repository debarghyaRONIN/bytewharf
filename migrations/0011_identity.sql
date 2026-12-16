-- Roles: the three built-ins (their permissions live in code) and custom ones.
CREATE TABLE roles (
    id          INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    description TEXT    NOT NULL DEFAULT '',
    -- JSON array of permission keys; unused for built-in roles.
    permissions TEXT    NOT NULL DEFAULT '[]',
    builtin     INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL
);
INSERT INTO roles (id, name, description, builtin, created_at) VALUES
    (1, 'reader', 'Read everything in the project', 1, 0),
    (2, 'writer', 'Push code, work on pull requests, run and approve pipelines, push images', 1, 0),
    (3, 'admin', 'Everything in the project, including its settings and access', 1, 0);

-- Sign-in providers: OIDC, OAuth 2.0, SAML and LDAP.
CREATE TABLE sso_providers (
    id          INTEGER PRIMARY KEY,
    slug        TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    name        TEXT    NOT NULL,
    kind        TEXT    NOT NULL CHECK (kind IN ('oidc', 'oauth2', 'saml', 'ldap')),
    -- JSON settings, without secrets.
    config      TEXT    NOT NULL,
    -- The client secret or bind password, encrypted; empty when there is none.
    secret      BLOB,
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  INTEGER NOT NULL
);

CREATE TABLE groups (
    id          INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    description TEXT    NOT NULL DEFAULT '',
    -- Membership follows this provider's group claims at each sign-in.
    provider_id INTEGER REFERENCES sso_providers (id) ON DELETE SET NULL,
    created_at  INTEGER NOT NULL
);

CREATE TABLE group_members (
    group_id INTEGER NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    user_id  INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
);
CREATE INDEX group_members_user ON group_members (user_id);

CREATE TABLE resource_groups (
    id          INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    description TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL
);

CREATE TABLE resource_group_projects (
    resource_group_id INTEGER NOT NULL REFERENCES resource_groups (id) ON DELETE CASCADE,
    project_id        INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    PRIMARY KEY (resource_group_id, project_id)
);
CREATE INDEX resource_group_projects_project ON resource_group_projects (project_id);

-- A role given to one user or group at a scope. scope_id is 0 for the organization.
CREATE TABLE role_bindings (
    id         INTEGER PRIMARY KEY,
    scope      TEXT    NOT NULL CHECK (scope IN ('org', 'resource_group', 'project', 'repo')),
    scope_id   INTEGER NOT NULL,
    user_id    INTEGER REFERENCES users (id) ON DELETE CASCADE,
    group_id   INTEGER REFERENCES groups (id) ON DELETE CASCADE,
    role_id    INTEGER NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    CHECK ((user_id IS NULL) <> (group_id IS NULL))
);
CREATE UNIQUE INDEX role_bindings_one ON role_bindings
    (scope, scope_id, COALESCE(user_id, 0), COALESCE(group_id, 0));
CREATE INDEX role_bindings_user ON role_bindings (user_id);
CREATE INDEX role_bindings_group ON role_bindings (group_id);

-- Organization settings and project overrides, as JSON values.
CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE project_settings (
    project_id INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    key        TEXT    NOT NULL,
    value      TEXT    NOT NULL,
    PRIMARY KEY (project_id, key)
);

CREATE TRIGGER role_bindings_project_gone AFTER DELETE ON projects BEGIN
    DELETE FROM role_bindings WHERE scope = 'project' AND scope_id = OLD.id;
    DELETE FROM project_settings WHERE project_id = OLD.id;
END;
CREATE TRIGGER role_bindings_repo_gone AFTER DELETE ON repos BEGIN
    DELETE FROM role_bindings WHERE scope = 'repo' AND scope_id = OLD.id;
END;
CREATE TRIGGER role_bindings_resource_group_gone AFTER DELETE ON resource_groups BEGIN
    DELETE FROM role_bindings WHERE scope = 'resource_group' AND scope_id = OLD.id;
END;

INSERT INTO role_bindings (scope, scope_id, user_id, role_id, created_at)
    SELECT 'project', m.project_id, m.user_id,
           CASE m.role WHEN 'reader' THEN 1 WHEN 'writer' THEN 2 ELSE 3 END,
           p.created_at
      FROM memberships m JOIN projects p ON p.id = m.project_id;
DROP TABLE memberships;

-- Accounts: disabling, where an account comes from, and two-factor authentication.
ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN source TEXT NOT NULL DEFAULT 'local';
-- The TOTP secret, encrypted. Set while enrolling; in force once totp_enabled_at is set.
ALTER TABLE users ADD COLUMN totp_secret BLOB;
ALTER TABLE users ADD COLUMN totp_enabled_at INTEGER;
-- The last TOTP time step accepted, so a code cannot be used twice.
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;

CREATE TABLE recovery_codes (
    user_id   INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash TEXT    NOT NULL,
    used_at   INTEGER,
    PRIMARY KEY (user_id, code_hash)
);

-- A password (or provider) sign-in waiting for its second factor.
CREATE TABLE login_challenges (
    token_hash TEXT    PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE external_identities (
    provider_id INTEGER NOT NULL REFERENCES sso_providers (id) ON DELETE CASCADE,
    subject     TEXT    NOT NULL,
    user_id     INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at  INTEGER NOT NULL,
    last_login  INTEGER,
    PRIMARY KEY (provider_id, subject)
);
CREATE INDEX external_identities_user ON external_identities (user_id);

-- A sign-in sent to a provider and not yet back.
CREATE TABLE sso_states (
    state       TEXT    PRIMARY KEY,
    provider_id INTEGER NOT NULL REFERENCES sso_providers (id) ON DELETE CASCADE,
    nonce       TEXT    NOT NULL,
    verifier    TEXT    NOT NULL,
    next        TEXT    NOT NULL,
    expires_at  INTEGER NOT NULL
);

-- The audit trail. Each event's hash covers its fields and the previous event's hash, and the
-- triggers below refuse changes, so the chain shows any tampering with the database file.
CREATE TABLE audit_events (
    id         INTEGER PRIMARY KEY,
    at         INTEGER NOT NULL,
    actor_id   INTEGER,
    actor      TEXT    NOT NULL,
    action     TEXT    NOT NULL,
    target     TEXT    NOT NULL DEFAULT '',
    project_id INTEGER,
    ip         TEXT    NOT NULL DEFAULT '',
    status     INTEGER NOT NULL DEFAULT 0,
    details    TEXT    NOT NULL DEFAULT '{}',
    prev_hash  TEXT    NOT NULL,
    hash       TEXT    NOT NULL UNIQUE
);
CREATE INDEX audit_events_project ON audit_events (project_id, id);
CREATE INDEX audit_events_actor ON audit_events (actor_id, id);

CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events BEGIN
    SELECT RAISE(ABORT, 'audit events cannot be changed');
END;
CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events BEGIN
    SELECT RAISE(ABORT, 'audit events cannot be deleted');
END;
