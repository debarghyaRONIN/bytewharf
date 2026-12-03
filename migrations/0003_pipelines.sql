-- Machines that execute pipelines. Only a hash of each runner's token is stored.
CREATE TABLE runners (
    id           INTEGER PRIMARY KEY,
    name         TEXT    NOT NULL UNIQUE,
    token_hash   TEXT    NOT NULL UNIQUE,
    created_by   INTEGER NOT NULL REFERENCES users (id),
    created_at   INTEGER NOT NULL,
    last_seen_at INTEGER
);

CREATE TABLE pipeline_runs (
    id               INTEGER PRIMARY KEY,
    repo_id          INTEGER NOT NULL REFERENCES repos (id) ON DELETE CASCADE,
    number           INTEGER NOT NULL,
    commit_sha       TEXT    NOT NULL,
    branch           TEXT    NOT NULL,
    -- push, pull_request or manual
    event            TEXT    NOT NULL,
    pr_number        INTEGER,
    -- queued, running, success, failure, cancelled or error
    status           TEXT    NOT NULL,
    -- The parsed pipeline, as JSON, fixed when the run was created.
    config           TEXT    NOT NULL DEFAULT '{}',
    error            TEXT    NOT NULL DEFAULT '',
    triggered_by     INTEGER REFERENCES users (id),
    runner_id        INTEGER REFERENCES runners (id) ON DELETE SET NULL,
    -- Authorises the runner working on this run, and nothing else.
    job_token_hash   TEXT UNIQUE,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    created_at       INTEGER NOT NULL,
    started_at       INTEGER,
    finished_at      INTEGER,
    heartbeat_at     INTEGER,
    UNIQUE (repo_id, number)
);
CREATE INDEX pipeline_runs_status ON pipeline_runs (status, id);
CREATE INDEX pipeline_runs_commit ON pipeline_runs (repo_id, commit_sha);

CREATE TABLE run_steps (
    run_id      INTEGER NOT NULL REFERENCES pipeline_runs (id) ON DELETE CASCADE,
    idx         INTEGER NOT NULL,
    name        TEXT    NOT NULL,
    image       TEXT    NOT NULL,
    -- pending, running, success, failure, skipped or cancelled
    status      TEXT    NOT NULL DEFAULT 'pending',
    exit_code   INTEGER,
    started_at  INTEGER,
    finished_at INTEGER,
    PRIMARY KEY (run_id, idx)
);

-- Project secrets, encrypted with the server's key. Values are never returned by the API.
CREATE TABLE secrets (
    id         INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name       TEXT    NOT NULL,
    ciphertext BLOB    NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (project_id, name)
);
