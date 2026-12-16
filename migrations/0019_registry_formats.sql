-- Phase 19: Registry formats (Helm chart repo, npm, PyPI, Maven, NuGet, Go modules,
-- generic artifacts) and external container registry integrations.

CREATE TABLE packages (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id      INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    format          TEXT    NOT NULL CHECK (format IN ('npm', 'pypi', 'maven', 'nuget', 'go', 'generic', 'helm')),
    name            TEXT    NOT NULL,
    normalized_name TEXT    NOT NULL,
    description     TEXT    NOT NULL DEFAULT '',
    metadata_json   TEXT    NOT NULL DEFAULT '{}',
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    UNIQUE (project_id, format, normalized_name)
);

CREATE INDEX packages_project_format ON packages (project_id, format);

CREATE TABLE package_versions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    package_id    INTEGER NOT NULL REFERENCES packages (id) ON DELETE CASCADE,
    version       TEXT    NOT NULL,
    metadata_json TEXT    NOT NULL DEFAULT '{}',
    readme        TEXT    NOT NULL DEFAULT '',
    published_by  INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at    INTEGER NOT NULL,
    UNIQUE (package_id, version)
);

CREATE TABLE package_files (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    version_id INTEGER NOT NULL REFERENCES package_versions (id) ON DELETE CASCADE,
    filename   TEXT    NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256     TEXT    NOT NULL,
    sha1       TEXT    NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    UNIQUE (version_id, filename)
);

CREATE TABLE container_registries (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id             INTEGER REFERENCES projects (id) ON DELETE CASCADE,
    slug                   TEXT    NOT NULL,
    name                   TEXT    NOT NULL,
    provider               TEXT    NOT NULL CHECK (provider IN ('dockerhub', 'ghcr', 'ecr', 'acr', 'gar', 'custom')),
    url                    TEXT    NOT NULL,
    username               TEXT    NOT NULL DEFAULT '',
    credentials_ciphertext BLOB    NOT NULL DEFAULT X'',
    has_credentials        INTEGER NOT NULL DEFAULT 0,
    status                 TEXT    NOT NULL DEFAULT 'unknown' CHECK (status IN ('unknown', 'healthy', 'unreachable')),
    status_message         TEXT    NOT NULL DEFAULT '',
    last_checked_at        INTEGER,
    created_at             INTEGER NOT NULL,
    updated_at             INTEGER NOT NULL
);

CREATE UNIQUE INDEX container_registries_org_slug ON container_registries (slug) WHERE project_id IS NULL;
CREATE UNIQUE INDEX container_registries_proj_slug ON container_registries (project_id, slug) WHERE project_id IS NOT NULL;
