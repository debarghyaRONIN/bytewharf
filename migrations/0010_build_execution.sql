-- Phase 10: build execution. Runner labels and pausing, debug runs, artifacts and caches, test
-- results, and notifications.

ALTER TABLE runners ADD COLUMN labels TEXT NOT NULL DEFAULT '';
ALTER TABLE runners ADD COLUMN paused INTEGER NOT NULL DEFAULT 0;
ALTER TABLE runners ADD COLUMN version TEXT NOT NULL DEFAULT '';
ALTER TABLE runners ADD COLUMN capacity INTEGER NOT NULL DEFAULT 1;

ALTER TABLE run_jobs ADD COLUMN debug INTEGER NOT NULL DEFAULT 0;

-- Directories saved under a key, per repository.
CREATE TABLE pipeline_caches (
    id           INTEGER PRIMARY KEY,
    repo_id      INTEGER NOT NULL REFERENCES repos (id) ON DELETE CASCADE,
    key          TEXT    NOT NULL,
    -- The job uploading it; NULL once complete.
    job_id       INTEGER REFERENCES run_jobs (id) ON DELETE SET NULL,
    complete     INTEGER NOT NULL DEFAULT 0,
    size         INTEGER NOT NULL DEFAULT 0,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL,
    UNIQUE (repo_id, key)
);

-- Tar archives on disk under <data>/build-files/<id>: a job's artifacts, or a cache's paths.
CREATE TABLE build_files (
    id         INTEGER PRIMARY KEY,
    run_id     INTEGER REFERENCES pipeline_runs (id) ON DELETE CASCADE,
    job_id     INTEGER REFERENCES run_jobs (id) ON DELETE CASCADE,
    cache_id   INTEGER REFERENCES pipeline_caches (id) ON DELETE CASCADE,
    path       TEXT    NOT NULL,
    size       INTEGER NOT NULL,
    sha256     TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    CHECK ((job_id IS NULL) <> (cache_id IS NULL))
);
CREATE UNIQUE INDEX build_files_job_path ON build_files (job_id, path) WHERE job_id IS NOT NULL;
CREATE UNIQUE INDEX build_files_cache_path ON build_files (cache_id, path) WHERE cache_id IS NOT NULL;
CREATE INDEX build_files_run ON build_files (run_id);

CREATE TABLE test_results (
    id          INTEGER PRIMARY KEY,
    repo_id     INTEGER NOT NULL REFERENCES repos (id) ON DELETE CASCADE,
    run_id      INTEGER NOT NULL REFERENCES pipeline_runs (id) ON DELETE CASCADE,
    job_id      INTEGER NOT NULL REFERENCES run_jobs (id) ON DELETE CASCADE,
    attempt     INTEGER NOT NULL,
    suite       TEXT    NOT NULL,
    classname   TEXT    NOT NULL,
    name        TEXT    NOT NULL,
    -- passed, failed, error or skipped.
    status      TEXT    NOT NULL,
    duration_ms INTEGER NOT NULL,
    message     TEXT    NOT NULL,
    created_at  INTEGER NOT NULL
);
CREATE INDEX test_results_run ON test_results (run_id);
CREATE INDEX test_results_test ON test_results (repo_id, classname, name, id);

CREATE TABLE notifications (
    id         INTEGER PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind       TEXT    NOT NULL,
    title      TEXT    NOT NULL,
    body       TEXT    NOT NULL,
    link       TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    read_at    INTEGER
);
CREATE INDEX notifications_user ON notifications (user_id, id);
