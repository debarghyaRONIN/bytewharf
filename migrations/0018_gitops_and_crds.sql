-- Phase 18: GitOps repository synchronization, drift detection, continuous reconciliation,
-- manifest remediation, Kubernetes CRD packaging/publishing/versioning/dependencies,
-- CRD lifecycle, schema validation, and Custom Resource deployment.

CREATE TABLE gitops_apps (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id         INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    repo_id            INTEGER NOT NULL REFERENCES repos (id) ON DELETE CASCADE,
    target_id          INTEGER NOT NULL REFERENCES deployment_targets (id) ON DELETE CASCADE,
    environment_id     INTEGER REFERENCES environments (id) ON DELETE SET NULL,
    slug               TEXT    NOT NULL,
    name               TEXT    NOT NULL,
    branch             TEXT    NOT NULL DEFAULT 'main',
    path               TEXT    NOT NULL DEFAULT 'manifests',
    namespace          TEXT    NOT NULL DEFAULT 'default',
    auto_sync          INTEGER NOT NULL DEFAULT 1,
    prune              INTEGER NOT NULL DEFAULT 0,
    self_heal          INTEGER NOT NULL DEFAULT 1,
    interval_seconds   INTEGER NOT NULL DEFAULT 60,
    sync_status        TEXT    NOT NULL DEFAULT 'unknown' CHECK (sync_status IN ('unknown', 'synced', 'out_of_sync', 'error')),
    health_status      TEXT    NOT NULL DEFAULT 'unknown' CHECK (health_status IN ('unknown', 'healthy', 'degraded')),
    last_commit_sha    TEXT    NOT NULL DEFAULT '',
    last_synced_at     INTEGER,
    last_checked_at    INTEGER,
    last_error         TEXT    NOT NULL DEFAULT '',
    drift_summary_json TEXT    NOT NULL DEFAULT '[]',
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    UNIQUE (project_id, slug)
);

CREATE TABLE gitops_sync_events (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    app_id                 INTEGER NOT NULL REFERENCES gitops_apps (id) ON DELETE CASCADE,
    commit_sha             TEXT    NOT NULL DEFAULT '',
    action                 TEXT    NOT NULL CHECK (action IN ('sync', 'drift_check', 'reconcile', 'remediate')),
    status                 TEXT    NOT NULL CHECK (status IN ('synced', 'out_of_sync', 'remediated', 'failed')),
    resource_count         INTEGER NOT NULL DEFAULT 0,
    drifted_resources_json TEXT    NOT NULL DEFAULT '[]',
    details                TEXT    NOT NULL DEFAULT '',
    created_at             INTEGER NOT NULL
);

CREATE INDEX gitops_sync_app ON gitops_sync_events (app_id, id DESC);

CREATE TABLE crd_packages (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id     INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    slug           TEXT    NOT NULL,
    name           TEXT    NOT NULL,
    group_name     TEXT    NOT NULL,
    kind           TEXT    NOT NULL,
    plural         TEXT    NOT NULL,
    scope          TEXT    NOT NULL DEFAULT 'Namespaced' CHECK (scope IN ('Namespaced', 'Cluster')),
    description    TEXT    NOT NULL DEFAULT '',
    latest_version TEXT    NOT NULL DEFAULT '',
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    UNIQUE (project_id, slug),
    UNIQUE (project_id, group_name, plural)
);

CREATE TABLE crd_versions (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    crd_id                 INTEGER NOT NULL REFERENCES crd_packages (id) ON DELETE CASCADE,
    version                TEXT    NOT NULL,
    crd_yaml               TEXT    NOT NULL,
    open_api_schema_json   TEXT    NOT NULL DEFAULT '{}',
    dependencies_json      TEXT    NOT NULL DEFAULT '[]',
    validation_ok          INTEGER NOT NULL DEFAULT 0,
    validation_errors_json TEXT    NOT NULL DEFAULT '[]',
    published              INTEGER NOT NULL DEFAULT 0,
    created_by             INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at             INTEGER NOT NULL,
    UNIQUE (crd_id, version)
);

CREATE TABLE crd_installations (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id   INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    crd_id       INTEGER NOT NULL REFERENCES crd_packages (id) ON DELETE CASCADE,
    target_id    INTEGER NOT NULL REFERENCES deployment_targets (id) ON DELETE CASCADE,
    version      TEXT    NOT NULL,
    status       TEXT    NOT NULL CHECK (status IN ('installed', 'upgraded', 'failed', 'uninstalled')),
    last_message TEXT    NOT NULL DEFAULT '',
    installed_at INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL,
    UNIQUE (crd_id, target_id)
);

CREATE TABLE custom_resources (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id             INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    crd_id                 INTEGER NOT NULL REFERENCES crd_packages (id) ON DELETE CASCADE,
    target_id              INTEGER NOT NULL REFERENCES deployment_targets (id) ON DELETE CASCADE,
    namespace              TEXT    NOT NULL DEFAULT 'default',
    name                   TEXT    NOT NULL,
    cr_yaml                TEXT    NOT NULL,
    validation_ok          INTEGER NOT NULL DEFAULT 0,
    validation_errors_json TEXT    NOT NULL DEFAULT '[]',
    status                 TEXT    NOT NULL DEFAULT 'valid' CHECK (status IN ('valid', 'applied', 'invalid', 'error')),
    last_applied_at        INTEGER,
    last_message           TEXT    NOT NULL DEFAULT '',
    created_at             INTEGER NOT NULL,
    updated_at             INTEGER NOT NULL,
    UNIQUE (project_id, target_id, crd_id, namespace, name)
);
