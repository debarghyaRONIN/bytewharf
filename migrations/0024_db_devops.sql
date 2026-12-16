-- Phase 24: Database DevOps — schema versioning, migration management & validation,
-- automated SQLite sandbox testing, release pipelines, approval workflows, rollback workflows,
-- live schema introspection & drift detection, change tracking, and deployment auditing.

CREATE TABLE db_environments (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id              INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    slug                    TEXT    NOT NULL,
    name                    TEXT    NOT NULL,
    dialect                 TEXT    NOT NULL DEFAULT 'sqlite'
        CHECK (dialect IN ('sqlite', 'postgres', 'mysql', 'sqlserver')),
    environment_id          INTEGER REFERENCES environments (id) ON DELETE SET NULL,
    connection_mode         TEXT    NOT NULL DEFAULT 'managed_sqlite'
        CHECK (connection_mode IN ('managed_sqlite', 'external_http')),
    connection_url          TEXT    NOT NULL DEFAULT '',
    credentials_ciphertext  BLOB    NOT NULL DEFAULT X'',
    has_credentials         INTEGER NOT NULL DEFAULT 0,
    requires_approval       INTEGER NOT NULL DEFAULT 0,
    auto_rollback           INTEGER NOT NULL DEFAULT 1,
    current_version         TEXT    NOT NULL DEFAULT '',
    schema_snapshot_json    TEXT    NOT NULL DEFAULT '{}',
    status                  TEXT    NOT NULL DEFAULT 'healthy'
        CHECK (status IN ('healthy', 'drifted', 'blocked', 'error')),
    created_at              INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL,
    UNIQUE (project_id, slug)
);

CREATE TABLE db_schema_versions (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id             INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    version                TEXT    NOT NULL,
    name                   TEXT    NOT NULL,
    description            TEXT    NOT NULL DEFAULT '',
    up_sql                 TEXT    NOT NULL,
    down_sql               TEXT    NOT NULL DEFAULT '',
    test_sql               TEXT    NOT NULL DEFAULT '',
    checksum_sha256        TEXT    NOT NULL,
    validation_status      TEXT    NOT NULL DEFAULT 'valid'
        CHECK (validation_status IN ('valid', 'warnings', 'blocked')),
    validation_issues_json TEXT    NOT NULL DEFAULT '[]',
    allow_destructive      INTEGER NOT NULL DEFAULT 0,
    author_id              INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at             INTEGER NOT NULL,
    UNIQUE (project_id, version)
);

CREATE TABLE db_pipelines (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id    INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name          TEXT    NOT NULL,
    description   TEXT    NOT NULL DEFAULT '',
    stages_json   TEXT    NOT NULL DEFAULT '[]',
    require_tests INTEGER NOT NULL DEFAULT 1,
    stop_on_drift INTEGER NOT NULL DEFAULT 1,
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL,
    UNIQUE (project_id, name)
);

CREATE TABLE db_deployments (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id             INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    db_env_id              INTEGER NOT NULL REFERENCES db_environments (id) ON DELETE CASCADE,
    schema_version_id      INTEGER NOT NULL REFERENCES db_schema_versions (id) ON DELETE CASCADE,
    pipeline_id            INTEGER REFERENCES db_pipelines (id) ON DELETE SET NULL,
    version                TEXT    NOT NULL,
    direction              TEXT    NOT NULL CHECK (direction IN ('up', 'down')),
    status                 TEXT    NOT NULL CHECK (status IN (
        'pending_approval', 'approved', 'rejected', 'succeeded', 'failed', 'rolled_back'
    )),
    validation_report_json TEXT    NOT NULL DEFAULT '{}',
    test_results_json      TEXT    NOT NULL DEFAULT '{}',
    rows_affected          INTEGER NOT NULL DEFAULT 0,
    duration_ms            INTEGER NOT NULL DEFAULT 0,
    error_message          TEXT    NOT NULL DEFAULT '',
    triggered_by           INTEGER REFERENCES users (id) ON DELETE SET NULL,
    approved_by            INTEGER REFERENCES users (id) ON DELETE SET NULL,
    started_at             INTEGER NOT NULL,
    finished_at            INTEGER NOT NULL
);

CREATE INDEX db_deployments_proj ON db_deployments (project_id, id DESC);

CREATE TABLE db_drift_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    db_env_id  INTEGER NOT NULL REFERENCES db_environments (id) ON DELETE CASCADE,
    drifted    INTEGER NOT NULL DEFAULT 0,
    diff_json  TEXT    NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL
);

CREATE TABLE db_audit_events (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id     INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    db_env_id      INTEGER REFERENCES db_environments (id) ON DELETE SET NULL,
    actor_id       INTEGER REFERENCES users (id) ON DELETE SET NULL,
    actor_username TEXT    NOT NULL DEFAULT 'system',
    action         TEXT    NOT NULL,
    target_version TEXT    NOT NULL DEFAULT '',
    details_json   TEXT    NOT NULL DEFAULT '{}',
    created_at     INTEGER NOT NULL
);

CREATE INDEX db_audit_proj ON db_audit_events (project_id, id DESC);
