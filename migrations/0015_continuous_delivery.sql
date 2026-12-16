-- Phase 15: Continuous delivery — environment groups, environments, environment secrets,
-- freeze windows, deployment templates, deployment pipelines, deployments, and approvals.

CREATE TABLE environment_groups (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    slug        TEXT    NOT NULL,
    name        TEXT    NOT NULL,
    description TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    UNIQUE (project_id, slug)
);

CREATE TABLE environments (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id            INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    group_id              INTEGER REFERENCES environment_groups (id) ON DELETE SET NULL,
    slug                  TEXT    NOT NULL,
    name                  TEXT    NOT NULL,
    tier                  TEXT    NOT NULL DEFAULT 'other' CHECK (tier IN ('development', 'staging', 'production', 'other')),
    url                   TEXT    NOT NULL DEFAULT '',
    description           TEXT    NOT NULL DEFAULT '',
    protection_rules_json TEXT    NOT NULL DEFAULT '{}',
    variables_json        TEXT    NOT NULL DEFAULT '{}',
    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL,
    UNIQUE (project_id, slug)
);

CREATE INDEX environments_project ON environments (project_id);

CREATE TABLE environment_secrets (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    environment_id INTEGER NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    name           TEXT    NOT NULL,
    nonce          BLOB    NOT NULL,
    ciphertext     BLOB    NOT NULL,
    updated_at     INTEGER NOT NULL,
    UNIQUE (environment_id, name)
);

CREATE TABLE deployment_freeze_windows (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id          INTEGER REFERENCES projects (id) ON DELETE CASCADE,
    name                TEXT    NOT NULL,
    description         TEXT    NOT NULL DEFAULT '',
    environment_pattern TEXT    NOT NULL DEFAULT '*',
    starts_at           INTEGER NOT NULL,
    ends_at             INTEGER NOT NULL,
    active              INTEGER NOT NULL DEFAULT 1,
    created_by          INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at          INTEGER NOT NULL
);

CREATE INDEX freeze_windows_project ON deployment_freeze_windows (project_id, active);

CREATE TABLE deployment_templates (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id    INTEGER REFERENCES projects (id) ON DELETE CASCADE,
    slug          TEXT    NOT NULL,
    name          TEXT    NOT NULL,
    description   TEXT    NOT NULL DEFAULT '',
    strategy      TEXT    NOT NULL DEFAULT 'basic' CHECK (strategy IN ('basic', 'rolling', 'multi_env')),
    steps_script  TEXT    NOT NULL DEFAULT '',
    variables_json TEXT   NOT NULL DEFAULT '{}',
    min_approvals INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL
);

CREATE UNIQUE INDEX deployment_templates_org_slug ON deployment_templates (slug) WHERE project_id IS NULL;
CREATE UNIQUE INDEX deployment_templates_proj_slug ON deployment_templates (project_id, slug) WHERE project_id IS NOT NULL;

CREATE TABLE deployment_pipelines (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    slug        TEXT    NOT NULL,
    name        TEXT    NOT NULL,
    repo_id     INTEGER REFERENCES repos (id) ON DELETE SET NULL,
    description TEXT    NOT NULL DEFAULT '',
    stages_json TEXT    NOT NULL DEFAULT '[]',
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL,
    UNIQUE (project_id, slug)
);

CREATE TABLE deployments (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id          INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    repo_id             INTEGER REFERENCES repos (id) ON DELETE SET NULL,
    environment_id      INTEGER NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    template_id         INTEGER REFERENCES deployment_templates (id) ON DELETE SET NULL,
    pipeline_id         INTEGER REFERENCES deployment_pipelines (id) ON DELETE SET NULL,
    stage_index         INTEGER NOT NULL DEFAULT 0,
    run_id              INTEGER REFERENCES pipeline_runs (id) ON DELETE SET NULL,
    job_id              INTEGER REFERENCES run_jobs (id) ON DELETE SET NULL,
    number              INTEGER NOT NULL,
    release_ref         TEXT    NOT NULL DEFAULT '',
    commit_sha          TEXT    NOT NULL DEFAULT '',
    strategy            TEXT    NOT NULL DEFAULT 'basic',
    status              TEXT    NOT NULL CHECK (status IN ('pending_approval', 'frozen', 'queued', 'in_progress', 'succeeded', 'failed', 'cancelled', 'rolled_back')),
    summary             TEXT    NOT NULL DEFAULT '',
    variables_json      TEXT    NOT NULL DEFAULT '{}',
    rolled_back_from_id INTEGER REFERENCES deployments (id) ON DELETE SET NULL,
    triggered_by        INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at          INTEGER NOT NULL,
    started_at          INTEGER,
    finished_at         INTEGER,
    UNIQUE (project_id, number)
);

CREATE INDEX deployments_project_created ON deployments (project_id, id DESC);
CREATE INDEX deployments_env_created ON deployments (environment_id, id DESC);
CREATE INDEX deployments_job ON deployments (job_id);

CREATE TABLE deployment_approvals (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id INTEGER NOT NULL REFERENCES deployments (id) ON DELETE CASCADE,
    user_id       INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    username      TEXT    NOT NULL,
    decision      TEXT    NOT NULL CHECK (decision IN ('approved', 'rejected')),
    comment       TEXT    NOT NULL DEFAULT '',
    created_at    INTEGER NOT NULL,
    UNIQUE (deployment_id, user_id)
);
