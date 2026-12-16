-- Phase 14: Platform operations — backups, project quotas, retention policies.

CREATE TABLE platform_backups (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    filename       TEXT    NOT NULL UNIQUE,
    kind           TEXT    NOT NULL CHECK (kind IN ('full', 'repo')),
    repo_id        INTEGER REFERENCES repos (id) ON DELETE SET NULL,
    project_slug   TEXT    NOT NULL DEFAULT '',
    repo_slug      TEXT    NOT NULL DEFAULT '',
    size_bytes     INTEGER NOT NULL DEFAULT 0,
    sha256         TEXT    NOT NULL DEFAULT '',
    schema_version TEXT    NOT NULL DEFAULT '',
    created_by     INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at     INTEGER NOT NULL,
    notes          TEXT    NOT NULL DEFAULT ''
);

CREATE INDEX platform_backups_kind_created ON platform_backups (kind, created_at DESC);
CREATE INDEX platform_backups_repo ON platform_backups (repo_id, created_at DESC);

CREATE TABLE project_quotas (
    project_id          INTEGER PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,
    max_repos           INTEGER NOT NULL DEFAULT 0,
    max_storage_bytes   INTEGER NOT NULL DEFAULT 0,
    max_concurrent_runs INTEGER NOT NULL DEFAULT 0,
    max_workspaces      INTEGER NOT NULL DEFAULT 0,
    default_job_cpus    TEXT    NOT NULL DEFAULT '',
    default_job_memory  TEXT    NOT NULL DEFAULT '',
    updated_at          INTEGER NOT NULL
);

CREATE TABLE retention_policies (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id            INTEGER REFERENCES projects (id) ON DELETE CASCADE,
    pipeline_run_days     INTEGER NOT NULL DEFAULT 0,
    artifact_days         INTEGER NOT NULL DEFAULT 0,
    cache_days            INTEGER NOT NULL DEFAULT 0,
    webhook_delivery_days INTEGER NOT NULL DEFAULT 0,
    backup_keep_count     INTEGER NOT NULL DEFAULT 0,
    updated_at            INTEGER NOT NULL
);

CREATE UNIQUE INDEX retention_policies_org ON retention_policies ((1)) WHERE project_id IS NULL;
CREATE UNIQUE INDEX retention_policies_project ON retention_policies (project_id) WHERE project_id IS NOT NULL;
