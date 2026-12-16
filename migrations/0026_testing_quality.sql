-- Phase 26: Testing and quality (browser automation, E2E/UI/API suites, test environments,
-- coverage reporting, flakiness detection, and failure analysis & identification).

CREATE TABLE test_environments (
    id           INTEGER PRIMARY KEY,
    project_id   INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name         TEXT    NOT NULL,
    kind         TEXT    NOT NULL DEFAULT 'ephemeral_preview',
    base_url     TEXT    NOT NULL DEFAULT '',
    branch       TEXT    NOT NULL DEFAULT 'main',
    commit_sha   TEXT    NOT NULL DEFAULT '',
    status       TEXT    NOT NULL DEFAULT 'ready',
    env_vars_json TEXT   NOT NULL DEFAULT '{}',
    ttl_minutes  INTEGER NOT NULL DEFAULT 120,
    expires_at   INTEGER NOT NULL,
    created_by   INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at   INTEGER NOT NULL,
    torn_down_at INTEGER
);
CREATE UNIQUE INDEX test_environments_project_name ON test_environments (project_id, name);
CREATE INDEX test_environments_project ON test_environments (project_id, id DESC);

CREATE TABLE test_suites (
    id            INTEGER PRIMARY KEY,
    project_id    INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    repo_id       INTEGER REFERENCES repos (id) ON DELETE SET NULL,
    name          TEXT    NOT NULL,
    kind          TEXT    NOT NULL,
    description   TEXT    NOT NULL DEFAULT '',
    config_json   TEXT    NOT NULL DEFAULT '{}',
    schedule_cron TEXT    NOT NULL DEFAULT '',
    timeout_ms    INTEGER NOT NULL DEFAULT 15000,
    retries       INTEGER NOT NULL DEFAULT 0,
    enabled       INTEGER NOT NULL DEFAULT 1,
    created_by    INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL,
    UNIQUE (project_id, name)
);
CREATE INDEX test_suites_project ON test_suites (project_id, id DESC);

CREATE TABLE test_suite_runs (
    id            INTEGER PRIMARY KEY,
    project_id    INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    suite_id      INTEGER NOT NULL REFERENCES test_suites (id) ON DELETE CASCADE,
    test_env_id   INTEGER REFERENCES test_environments (id) ON DELETE SET NULL,
    trigger_kind  TEXT    NOT NULL DEFAULT 'manual',
    commit_sha    TEXT    NOT NULL DEFAULT '',
    branch        TEXT    NOT NULL DEFAULT 'main',
    browser       TEXT    NOT NULL DEFAULT 'chromium',
    viewport      TEXT    NOT NULL DEFAULT '1280x720',
    status        TEXT    NOT NULL,
    total_cases   INTEGER NOT NULL DEFAULT 0,
    passed_cases  INTEGER NOT NULL DEFAULT 0,
    failed_cases  INTEGER NOT NULL DEFAULT 0,
    skipped_cases INTEGER NOT NULL DEFAULT 0,
    duration_ms   INTEGER NOT NULL DEFAULT 0,
    summary_json  TEXT    NOT NULL DEFAULT '{}',
    trace_json    TEXT    NOT NULL DEFAULT '[]',
    triggered_by  INTEGER REFERENCES users (id) ON DELETE SET NULL,
    started_at    INTEGER NOT NULL,
    finished_at   INTEGER NOT NULL
);
CREATE INDEX test_suite_runs_suite ON test_suite_runs (suite_id, id DESC);
CREATE INDEX test_suite_runs_project ON test_suite_runs (project_id, id DESC);

CREATE TABLE test_case_executions (
    id                INTEGER PRIMARY KEY,
    project_id        INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    suite_run_id      INTEGER NOT NULL REFERENCES test_suite_runs (id) ON DELETE CASCADE,
    suite_id          INTEGER NOT NULL REFERENCES test_suites (id) ON DELETE CASCADE,
    case_name         TEXT    NOT NULL,
    kind              TEXT    NOT NULL,
    status            TEXT    NOT NULL,
    attempt           INTEGER NOT NULL DEFAULT 1,
    duration_ms       INTEGER NOT NULL DEFAULT 0,
    error_message     TEXT    NOT NULL DEFAULT '',
    failure_signature TEXT    NOT NULL DEFAULT '',
    failure_category  TEXT    NOT NULL DEFAULT '',
    details_json      TEXT    NOT NULL DEFAULT '{}',
    created_at        INTEGER NOT NULL
);
CREATE INDEX test_case_exec_run ON test_case_executions (suite_run_id, id);
CREATE INDEX test_case_exec_project_case ON test_case_executions (project_id, case_name, id DESC);

CREATE TABLE coverage_reports (
    id                INTEGER PRIMARY KEY,
    project_id        INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    repo_id           INTEGER REFERENCES repos (id) ON DELETE SET NULL,
    run_id            INTEGER REFERENCES pipeline_runs (id) ON DELETE SET NULL,
    branch            TEXT    NOT NULL DEFAULT 'main',
    commit_sha        TEXT    NOT NULL DEFAULT '',
    format            TEXT    NOT NULL DEFAULT 'lcov',
    lines_total       INTEGER NOT NULL DEFAULT 0,
    lines_covered     INTEGER NOT NULL DEFAULT 0,
    branches_total    INTEGER NOT NULL DEFAULT 0,
    branches_covered  INTEGER NOT NULL DEFAULT 0,
    functions_total   INTEGER NOT NULL DEFAULT 0,
    functions_covered INTEGER NOT NULL DEFAULT 0,
    line_pct          REAL    NOT NULL DEFAULT 0.0,
    branch_pct        REAL    NOT NULL DEFAULT 0.0,
    function_pct      REAL    NOT NULL DEFAULT 0.0,
    min_threshold_pct REAL    NOT NULL DEFAULT 0.0,
    gate_passed       INTEGER NOT NULL DEFAULT 1,
    delta_line_pct    REAL    NOT NULL DEFAULT 0.0,
    files_json        TEXT    NOT NULL DEFAULT '[]',
    created_by        INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at        INTEGER NOT NULL
);
CREATE INDEX coverage_reports_project ON coverage_reports (project_id, id DESC);

CREATE TABLE test_failure_clusters (
    id               INTEGER PRIMARY KEY,
    project_id       INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    signature        TEXT    NOT NULL,
    category         TEXT    NOT NULL DEFAULT 'assertion_mismatch',
    sample_message   TEXT    NOT NULL DEFAULT '',
    test_name        TEXT    NOT NULL DEFAULT '',
    suite_kind       TEXT    NOT NULL DEFAULT '',
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    first_commit_sha TEXT    NOT NULL DEFAULT '',
    last_commit_sha  TEXT    NOT NULL DEFAULT '',
    status           TEXT    NOT NULL DEFAULT 'open',
    remediation_hint TEXT    NOT NULL DEFAULT '',
    issue_ref        TEXT    NOT NULL DEFAULT '',
    first_seen_at    INTEGER NOT NULL,
    last_seen_at     INTEGER NOT NULL,
    UNIQUE (project_id, signature)
);
CREATE INDEX test_failure_clusters_project ON test_failure_clusters (project_id, last_seen_at DESC);

CREATE TABLE test_quarantines (
    id             INTEGER PRIMARY KEY,
    project_id     INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    test_key       TEXT    NOT NULL,
    suite_name     TEXT    NOT NULL DEFAULT '',
    reason         TEXT    NOT NULL DEFAULT '',
    flake_rate     REAL    NOT NULL DEFAULT 0.0,
    quarantined    INTEGER NOT NULL DEFAULT 1,
    quarantined_by INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    UNIQUE (project_id, test_key)
);
CREATE INDEX test_quarantines_project ON test_quarantines (project_id, quarantined);
