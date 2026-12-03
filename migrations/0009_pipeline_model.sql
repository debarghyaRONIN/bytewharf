-- Phase 9: runs are made of jobs, which runners claim one at a time, so jobs run in parallel.

CREATE TABLE run_jobs (
    id                  INTEGER PRIMARY KEY,
    run_id              INTEGER NOT NULL REFERENCES pipeline_runs (id) ON DELETE CASCADE,
    -- Order in the pipeline file; generated jobs come after.
    idx                 INTEGER NOT NULL,
    name                TEXT    NOT NULL,
    -- The name in the file; a matrix's jobs share it. `needs` refers to it.
    grp                 TEXT    NOT NULL,
    -- steps, approval or trigger
    kind                TEXT    NOT NULL,
    -- The job, as JSON, fixed when it was added to the run.
    spec                TEXT    NOT NULL,
    -- pending (needs not finished), queued, running, waiting (for approval or another run),
    -- success, failure, cancelled, skipped or error
    status              TEXT    NOT NULL DEFAULT 'pending',
    error               TEXT    NOT NULL DEFAULT '',
    attempt             INTEGER NOT NULL DEFAULT 1,
    runner_id           INTEGER REFERENCES runners (id) ON DELETE SET NULL,
    job_token_hash      TEXT UNIQUE,
    registry_token_hash TEXT UNIQUE,
    heartbeat_at        INTEGER,
    -- The run a trigger job started.
    child_run_id        INTEGER REFERENCES pipeline_runs (id) ON DELETE SET NULL,
    created_at          INTEGER NOT NULL,
    queued_at           INTEGER,
    started_at          INTEGER,
    finished_at         INTEGER,
    UNIQUE (run_id, name)
);
CREATE INDEX run_jobs_status ON run_jobs (status, queued_at);
CREATE INDEX run_jobs_run ON run_jobs (run_id, idx);
CREATE INDEX run_jobs_child ON run_jobs (child_run_id);

ALTER TABLE run_steps ADD COLUMN job_id INTEGER REFERENCES run_jobs (id) ON DELETE CASCADE;
CREATE INDEX run_steps_job ON run_steps (job_id, idx);

-- A run started by another run's trigger job.
ALTER TABLE pipeline_runs ADD COLUMN parent_job_id INTEGER REFERENCES run_jobs (id) ON DELETE SET NULL;

CREATE TABLE job_approvals (
    job_id     INTEGER NOT NULL REFERENCES run_jobs (id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    approved   INTEGER NOT NULL,
    comment    TEXT    NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    PRIMARY KEY (job_id, user_id)
);

CREATE TABLE pipeline_schedules (
    id          INTEGER PRIMARY KEY,
    repo_id     INTEGER NOT NULL REFERENCES repos (id) ON DELETE CASCADE,
    name        TEXT    NOT NULL,
    cron        TEXT    NOT NULL,
    branch      TEXT    NOT NULL,
    active      INTEGER NOT NULL DEFAULT 1,
    next_run_at INTEGER,
    last_run_at INTEGER,
    last_run_id INTEGER REFERENCES pipeline_runs (id) ON DELETE SET NULL,
    last_error  TEXT,
    created_by  INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at  INTEGER NOT NULL,
    UNIQUE (repo_id, name)
);
CREATE INDEX pipeline_schedules_due ON pipeline_schedules (active, next_run_at);

-- Existing runs become one-job runs. Unfinished ones cannot continue under the new model.
INSERT INTO run_jobs (run_id, idx, name, grp, kind, spec, status, created_at, started_at, finished_at, runner_id)
SELECT id, 0, 'pipeline', 'pipeline', 'steps', '{}',
       CASE WHEN status IN ('queued', 'running') THEN 'error' ELSE status END,
       created_at, started_at, COALESCE(finished_at, created_at), runner_id
  FROM pipeline_runs;
UPDATE run_steps SET job_id = (SELECT j.id FROM run_jobs j WHERE j.run_id = run_steps.run_id);
UPDATE run_steps SET status = 'cancelled' WHERE status IN ('pending', 'running');
UPDATE pipeline_runs
   SET status = 'error', error = 'interrupted by an upgrade', finished_at = created_at,
       job_token_hash = NULL, registry_token_hash = NULL
 WHERE status IN ('queued', 'running');
