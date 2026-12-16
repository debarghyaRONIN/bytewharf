-- Phase 16: Deployment targets (Kubernetes, Docker, SSH, Cloud, Multi-cluster), Helm release
-- lifecycle & environment values, and Kubernetes manifest management & validation.

CREATE TABLE deployment_targets (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id             INTEGER REFERENCES projects (id) ON DELETE CASCADE,
    slug                   TEXT    NOT NULL,
    name                   TEXT    NOT NULL,
    kind                   TEXT    NOT NULL CHECK (kind IN ('kubernetes', 'docker', 'ssh', 'cloud')),
    description            TEXT    NOT NULL DEFAULT '',
    config_json            TEXT    NOT NULL DEFAULT '{}',
    labels_json            TEXT    NOT NULL DEFAULT '[]',
    credentials_ciphertext BLOB    NOT NULL DEFAULT X'',
    has_credentials        INTEGER NOT NULL DEFAULT 0,
    status                 TEXT    NOT NULL DEFAULT 'unknown' CHECK (status IN ('unknown', 'healthy', 'unreachable')),
    status_message         TEXT    NOT NULL DEFAULT '',
    last_checked_at        INTEGER,
    created_at             INTEGER NOT NULL,
    updated_at             INTEGER NOT NULL
);

CREATE UNIQUE INDEX deployment_targets_org_slug ON deployment_targets (slug) WHERE project_id IS NULL;
CREATE UNIQUE INDEX deployment_targets_proj_slug ON deployment_targets (project_id, slug) WHERE project_id IS NOT NULL;

CREATE TABLE helm_releases (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id      INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    environment_id  INTEGER REFERENCES environments (id) ON DELETE SET NULL,
    target_id       INTEGER NOT NULL REFERENCES deployment_targets (id) ON DELETE CASCADE,
    name            TEXT    NOT NULL,
    namespace       TEXT    NOT NULL DEFAULT 'default',
    chart           TEXT    NOT NULL,
    version         TEXT    NOT NULL DEFAULT '',
    values_yaml     TEXT    NOT NULL DEFAULT '',
    env_values_json TEXT    NOT NULL DEFAULT '{}',
    revision        INTEGER NOT NULL DEFAULT 1,
    status          TEXT    NOT NULL CHECK (status IN ('installed', 'upgraded', 'rolled_back', 'uninstalled', 'failed')),
    notes           TEXT    NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    UNIQUE (project_id, target_id, namespace, name)
);

CREATE TABLE helm_release_revisions (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    release_id        INTEGER NOT NULL REFERENCES helm_releases (id) ON DELETE CASCADE,
    revision          INTEGER NOT NULL,
    chart             TEXT    NOT NULL,
    version           TEXT    NOT NULL DEFAULT '',
    values_yaml       TEXT    NOT NULL DEFAULT '',
    manifest_rendered TEXT    NOT NULL DEFAULT '',
    action            TEXT    NOT NULL CHECK (action IN ('install', 'upgrade', 'rollback', 'uninstall')),
    status            TEXT    NOT NULL,
    deployed_by       INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at        INTEGER NOT NULL,
    UNIQUE (release_id, revision)
);

CREATE TABLE kubernetes_manifests (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id             INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    environment_id         INTEGER REFERENCES environments (id) ON DELETE SET NULL,
    target_id              INTEGER REFERENCES deployment_targets (id) ON DELETE SET NULL,
    slug                   TEXT    NOT NULL,
    name                   TEXT    NOT NULL,
    namespace              TEXT    NOT NULL DEFAULT 'default',
    manifest_yaml          TEXT    NOT NULL,
    validation_ok          INTEGER NOT NULL DEFAULT 0,
    validation_errors_json TEXT    NOT NULL DEFAULT '[]',
    last_applied_at        INTEGER,
    last_applied_status    TEXT    NOT NULL DEFAULT '',
    created_at             INTEGER NOT NULL,
    updated_at             INTEGER NOT NULL,
    UNIQUE (project_id, slug)
);
