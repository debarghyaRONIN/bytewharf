-- More branch rule settings.
ALTER TABLE branch_rules ADD COLUMN require_code_owner_review INTEGER NOT NULL DEFAULT 0;
ALTER TABLE branch_rules ADD COLUMN require_signed_commits INTEGER NOT NULL DEFAULT 0;
ALTER TABLE branch_rules ADD COLUMN require_merge_queue INTEGER NOT NULL DEFAULT 0;

-- OpenPGP public keys people sign commits with. (SSH keys sign too; see ssh_keys.)
CREATE TABLE gpg_keys (
    id          INTEGER PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- Primary key fingerprint, upper-case hex.
    fingerprint TEXT    NOT NULL UNIQUE,
    -- The e-mail addresses in the key's user IDs, comma-separated.
    emails      TEXT    NOT NULL,
    armored     TEXT    NOT NULL,
    created_at  INTEGER NOT NULL
);
CREATE INDEX gpg_keys_user ON gpg_keys (user_id);

-- Pull requests waiting to merge through a target branch's merge queue. The first entry for a
-- branch is tested: its changes merged onto the branch's tip, with the pipeline run on the
-- result, and the branch moves to that commit only if the run passes.
CREATE TABLE merge_queue (
    id            INTEGER PRIMARY KEY,
    repo_id       INTEGER NOT NULL REFERENCES repos (id) ON DELETE CASCADE,
    pr_id         INTEGER NOT NULL UNIQUE REFERENCES pull_requests (id) ON DELETE CASCADE,
    target_branch TEXT    NOT NULL,
    method        TEXT    NOT NULL,
    enqueued_by   INTEGER NOT NULL REFERENCES users (id),
    -- waiting, testing or failed
    status        TEXT    NOT NULL,
    base_sha      TEXT,
    head_sha      TEXT,
    merge_sha     TEXT,
    run_id        INTEGER REFERENCES pipeline_runs (id) ON DELETE SET NULL,
    error         TEXT,
    enqueued_at   INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL
);
CREATE INDEX merge_queue_branch ON merge_queue (repo_id, target_branch, id);

-- Outgoing webhooks: HTTP POSTs to another server when things happen in a project (repo_id
-- NULL) or one repository.
CREATE TABLE webhooks (
    id         INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    repo_id    INTEGER REFERENCES repos (id) ON DELETE CASCADE,
    url        TEXT    NOT NULL,
    -- Sealed HMAC secret, or NULL for unsigned deliveries.
    secret     BLOB,
    -- Comma-separated event names.
    events     TEXT    NOT NULL,
    active     INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX webhooks_project ON webhooks (project_id);

CREATE TABLE webhook_deliveries (
    id              INTEGER PRIMARY KEY,
    webhook_id      INTEGER NOT NULL REFERENCES webhooks (id) ON DELETE CASCADE,
    -- A UUID, sent as X-Bytewharf-Delivery.
    guid            TEXT    NOT NULL,
    event           TEXT    NOT NULL,
    payload         TEXT    NOT NULL,
    -- pending, delivered or failed
    status          TEXT    NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER,
    response_status INTEGER,
    response_body   TEXT,
    error           TEXT,
    duration_ms     INTEGER,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);
CREATE INDEX webhook_deliveries_hook ON webhook_deliveries (webhook_id, id);
CREATE INDEX webhook_deliveries_due ON webhook_deliveries (status, next_attempt_at);

-- Inbound triggers: a secret URL that starts a repository's pipeline when called.
CREATE TABLE pipeline_triggers (
    id           INTEGER PRIMARY KEY,
    repo_id      INTEGER NOT NULL REFERENCES repos (id) ON DELETE CASCADE,
    name         TEXT    NOT NULL,
    token_hash   TEXT    NOT NULL UNIQUE,
    branch       TEXT    NOT NULL,
    created_by   INTEGER NOT NULL REFERENCES users (id),
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER
);
CREATE INDEX pipeline_triggers_repo ON pipeline_triggers (repo_id);

-- The request body a trigger was called with, given to the run's steps.
ALTER TABLE pipeline_runs ADD COLUMN payload TEXT;
