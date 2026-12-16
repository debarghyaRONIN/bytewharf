-- External secret connectors (HashiCorp Vault, AWS Secrets Manager, Azure Key Vault).
-- project_id IS NULL means an organization-wide connector; otherwise scoped to one project.
CREATE TABLE secret_connectors (
    id             INTEGER PRIMARY KEY,
    project_id     INTEGER REFERENCES projects (id) ON DELETE CASCADE,
    slug           TEXT    NOT NULL COLLATE NOCASE,
    name           TEXT    NOT NULL,
    kind           TEXT    NOT NULL CHECK (kind IN ('vault', 'aws_secrets_manager', 'azure_key_vault')),
    auth_mode      TEXT    NOT NULL,
    config         TEXT    NOT NULL DEFAULT '{}',
    secret         BLOB,
    enabled        INTEGER NOT NULL DEFAULT 1,
    last_tested_at INTEGER,
    last_status    TEXT,
    last_error     TEXT    NOT NULL DEFAULT '',
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
);
CREATE UNIQUE INDEX secret_connectors_slug ON secret_connectors (COALESCE(project_id, 0), slug);

-- Versioning, rotation schedule, external connector reference and access policy on project secrets.
ALTER TABLE secrets ADD COLUMN current_version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE secrets ADD COLUMN rotate_every_days INTEGER;
ALTER TABLE secrets ADD COLUMN rotated_at INTEGER;
ALTER TABLE secrets ADD COLUMN next_rotation_at INTEGER;
ALTER TABLE secrets ADD COLUMN connector_id INTEGER REFERENCES secret_connectors (id) ON DELETE SET NULL;
ALTER TABLE secrets ADD COLUMN external_ref TEXT NOT NULL DEFAULT '';
ALTER TABLE secrets ADD COLUMN policy TEXT NOT NULL DEFAULT '{}';

CREATE TABLE secret_versions (
    id         INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name       TEXT    NOT NULL,
    version    INTEGER NOT NULL,
    ciphertext BLOB    NOT NULL,
    note       TEXT    NOT NULL DEFAULT '',
    created_by TEXT    NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    UNIQUE (project_id, name, version)
);
CREATE INDEX secret_versions_lookup ON secret_versions (project_id, name, version);

INSERT INTO secret_versions (project_id, name, version, ciphertext, note, created_by, created_at)
    SELECT project_id, name, 1, ciphertext, 'Initial version', '', updated_at FROM secrets;
UPDATE secrets SET rotated_at = updated_at WHERE rotated_at IS NULL;
