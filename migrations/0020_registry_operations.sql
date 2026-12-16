-- Phase 20: Registry operations — artifact retention/cleanup policies, upstream proxying &
-- caching, multi-region replication, promotion stages, custom metadata, and artifact audit trails.

ALTER TABLE package_versions ADD COLUMN stage TEXT NOT NULL DEFAULT 'development';
ALTER TABLE package_versions ADD COLUMN cached_from_proxy_id INTEGER;

CREATE TABLE artifact_retention_policies (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id         INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name               TEXT    NOT NULL,
    format             TEXT    NOT NULL DEFAULT 'all'
        CHECK (format IN ('all', 'oci', 'helm', 'npm', 'pypi', 'maven', 'nuget', 'go', 'generic')),
    name_pattern       TEXT    NOT NULL DEFAULT '*',
    keep_last          INTEGER NOT NULL DEFAULT 0,
    max_age_days       INTEGER NOT NULL DEFAULT 0,
    protect_regex      TEXT    NOT NULL DEFAULT '',
    enabled            INTEGER NOT NULL DEFAULT 1,
    last_run_at        INTEGER,
    last_deleted_count INTEGER NOT NULL DEFAULT 0,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    UNIQUE (project_id, name)
);

CREATE TABLE upstream_proxies (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id             INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name                   TEXT    NOT NULL,
    format                 TEXT    NOT NULL
        CHECK (format IN ('helm', 'npm', 'pypi', 'maven', 'nuget', 'go', 'generic')),
    upstream_url           TEXT    NOT NULL,
    priority               INTEGER NOT NULL DEFAULT 100,
    cache_ttl_seconds      INTEGER NOT NULL DEFAULT 3600,
    username               TEXT    NOT NULL DEFAULT '',
    credentials_ciphertext BLOB    NOT NULL DEFAULT X'',
    has_credentials        INTEGER NOT NULL DEFAULT 0,
    enabled                INTEGER NOT NULL DEFAULT 1,
    cache_hits             INTEGER NOT NULL DEFAULT 0,
    upstream_fetches       INTEGER NOT NULL DEFAULT 0,
    last_fetch_at          INTEGER,
    created_at             INTEGER NOT NULL,
    updated_at             INTEGER NOT NULL,
    UNIQUE (project_id, format, name)
);

CREATE TABLE artifact_replication_rules (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id            INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name                  TEXT    NOT NULL,
    region                TEXT    NOT NULL,
    format_filter         TEXT    NOT NULL DEFAULT 'all'
        CHECK (format_filter IN ('all', 'helm', 'npm', 'pypi', 'maven', 'nuget', 'go', 'generic')),
    name_pattern          TEXT    NOT NULL DEFAULT '*',
    target_url            TEXT    NOT NULL,
    target_project        TEXT    NOT NULL,
    container_registry_id INTEGER REFERENCES container_registries (id) ON DELETE SET NULL,
    username              TEXT    NOT NULL DEFAULT '',
    credentials_ciphertext BLOB   NOT NULL DEFAULT X'',
    has_credentials       INTEGER NOT NULL DEFAULT 0,
    enabled               INTEGER NOT NULL DEFAULT 1,
    last_synced_at        INTEGER,
    last_status           TEXT    NOT NULL DEFAULT 'idle',
    last_message          TEXT    NOT NULL DEFAULT '',
    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL,
    UNIQUE (project_id, name)
);

CREATE TABLE artifact_replication_runs (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id        INTEGER NOT NULL REFERENCES artifact_replication_rules (id) ON DELETE CASCADE,
    project_id     INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    region         TEXT    NOT NULL,
    format         TEXT    NOT NULL,
    artifact_name  TEXT    NOT NULL,
    version_or_tag TEXT    NOT NULL,
    status         TEXT    NOT NULL CHECK (status IN ('succeeded', 'failed', 'skipped')),
    detail         TEXT    NOT NULL DEFAULT '',
    created_at     INTEGER NOT NULL
);

CREATE TABLE artifact_promotions (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id        INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    artifact_kind     TEXT    NOT NULL CHECK (artifact_kind IN ('package', 'image')),
    package_id        INTEGER REFERENCES packages (id) ON DELETE SET NULL,
    artifact_name     TEXT    NOT NULL,
    version_or_tag    TEXT    NOT NULL,
    from_stage        TEXT    NOT NULL,
    to_stage          TEXT    NOT NULL,
    retagged_to       TEXT    NOT NULL DEFAULT '',
    target_project_id INTEGER REFERENCES projects (id) ON DELETE SET NULL,
    promoted_by       INTEGER REFERENCES users (id) ON DELETE SET NULL,
    notes             TEXT    NOT NULL DEFAULT '',
    created_at        INTEGER NOT NULL
);

CREATE TABLE artifact_metadata (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id       INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    artifact_kind    TEXT    NOT NULL CHECK (artifact_kind IN ('package', 'image')),
    artifact_name    TEXT    NOT NULL,
    version_or_tag   TEXT    NOT NULL,
    labels_json      TEXT    NOT NULL DEFAULT '{}',
    annotations_json TEXT    NOT NULL DEFAULT '{}',
    updated_by       INTEGER REFERENCES users (id) ON DELETE SET NULL,
    updated_at       INTEGER NOT NULL,
    UNIQUE (project_id, artifact_kind, artifact_name, version_or_tag)
);

CREATE TABLE artifact_audit_events (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id     INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    actor_id       INTEGER REFERENCES users (id) ON DELETE SET NULL,
    actor_username TEXT    NOT NULL DEFAULT 'system',
    action         TEXT    NOT NULL,
    format         TEXT    NOT NULL,
    artifact_name  TEXT    NOT NULL,
    version_or_tag TEXT    NOT NULL DEFAULT '',
    digest         TEXT    NOT NULL DEFAULT '',
    region         TEXT    NOT NULL DEFAULT '',
    details_json   TEXT    NOT NULL DEFAULT '{}',
    created_at     INTEGER NOT NULL
);

CREATE INDEX artifact_audit_proj_time ON artifact_audit_events (project_id, created_at DESC, id DESC);
CREATE INDEX artifact_repl_runs_proj ON artifact_replication_runs (project_id, created_at DESC, id DESC);
