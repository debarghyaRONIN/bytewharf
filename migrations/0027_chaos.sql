-- Phase 27: Chaos engineering and resilience testing (Kubernetes/infra/network/CPU/memory/service
-- faults, steady-state hypothesis validation, blast-radius guardrails, scheduling, monitoring,
-- automated/manual rollback, GameDays, and resilience reporting).

CREATE TABLE chaos_blast_policies (
    id                                INTEGER PRIMARY KEY,
    project_id                        INTEGER NOT NULL UNIQUE REFERENCES projects (id) ON DELETE CASCADE,
    max_blast_radius_pct              INTEGER NOT NULL DEFAULT 25,
    max_affected_targets              INTEGER NOT NULL DEFAULT 3,
    block_production_without_approval INTEGER NOT NULL DEFAULT 1,
    require_steady_state_hypothesis   INTEGER NOT NULL DEFAULT 1,
    updated_by                        INTEGER REFERENCES users (id) ON DELETE SET NULL,
    updated_at                        INTEGER NOT NULL
);

CREATE TABLE chaos_experiments (
    id                   INTEGER PRIMARY KEY,
    project_id           INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name                 TEXT    NOT NULL,
    description          TEXT    NOT NULL DEFAULT '',
    target_kind          TEXT    NOT NULL,
    fault_type           TEXT    NOT NULL,
    environment_id       INTEGER REFERENCES environments (id) ON DELETE SET NULL,
    environment_name     TEXT    NOT NULL DEFAULT 'staging',
    target_selector_json TEXT    NOT NULL DEFAULT '{}',
    fault_params_json    TEXT    NOT NULL DEFAULT '{}',
    hypothesis_json      TEXT    NOT NULL DEFAULT '{}',
    blast_radius_pct     INTEGER NOT NULL DEFAULT 10,
    max_affected_targets INTEGER NOT NULL DEFAULT 1,
    abort_on_breach      INTEGER NOT NULL DEFAULT 1,
    schedule_cron        TEXT    NOT NULL DEFAULT '',
    next_run_at          INTEGER,
    enabled              INTEGER NOT NULL DEFAULT 1,
    created_by           INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at           INTEGER NOT NULL,
    updated_at           INTEGER NOT NULL,
    UNIQUE (project_id, name)
);
CREATE INDEX chaos_experiments_project ON chaos_experiments (project_id, id DESC);

CREATE TABLE chaos_gamedays (
    id                  INTEGER PRIMARY KEY,
    project_id          INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name                TEXT    NOT NULL,
    description         TEXT    NOT NULL DEFAULT '',
    experiment_ids_json TEXT    NOT NULL DEFAULT '[]',
    status              TEXT    NOT NULL DEFAULT 'ready',
    created_by          INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL,
    UNIQUE (project_id, name)
);

CREATE TABLE chaos_experiment_runs (
    id                     INTEGER PRIMARY KEY,
    project_id             INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    experiment_id          INTEGER NOT NULL REFERENCES chaos_experiments (id) ON DELETE CASCADE,
    gameday_id             INTEGER REFERENCES chaos_gamedays (id) ON DELETE SET NULL,
    trigger_kind           TEXT    NOT NULL DEFAULT 'manual',
    status                 TEXT    NOT NULL,
    pre_steady_state_ok    INTEGER NOT NULL DEFAULT 1,
    during_steady_state_ok INTEGER NOT NULL DEFAULT 1,
    post_steady_state_ok   INTEGER NOT NULL DEFAULT 1,
    rollback_triggered     INTEGER NOT NULL DEFAULT 0,
    rollback_reason        TEXT    NOT NULL DEFAULT '',
    affected_targets       INTEGER NOT NULL DEFAULT 0,
    resilience_score       REAL    NOT NULL DEFAULT 100.0,
    metrics_json           TEXT    NOT NULL DEFAULT '[]',
    events_json            TEXT    NOT NULL DEFAULT '[]',
    triggered_by           INTEGER REFERENCES users (id) ON DELETE SET NULL,
    started_at             INTEGER NOT NULL,
    finished_at            INTEGER
);
CREATE INDEX chaos_runs_experiment ON chaos_experiment_runs (experiment_id, id DESC);
CREATE INDEX chaos_runs_project ON chaos_experiment_runs (project_id, id DESC);
