-- Phase 17: Progressive delivery — rollout strategies (canary, blue-green, rolling),
-- progressive rollouts with automated verification checks, Kubernetes workload readiness,
-- continuous verification metrics, and automated rollback.

CREATE TABLE rollout_strategies (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id         INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    slug               TEXT    NOT NULL,
    name               TEXT    NOT NULL,
    kind               TEXT    NOT NULL CHECK (kind IN ('canary', 'blue_green', 'rolling')),
    description        TEXT    NOT NULL DEFAULT '',
    steps_json         TEXT    NOT NULL DEFAULT '[]',
    health_checks_json TEXT    NOT NULL DEFAULT '[]',
    metrics_rules_json TEXT    NOT NULL DEFAULT '[]',
    auto_rollback      INTEGER NOT NULL DEFAULT 1,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    UNIQUE (project_id, slug)
);

CREATE TABLE rollouts (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id         INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    deployment_id      INTEGER NOT NULL REFERENCES deployments (id) ON DELETE CASCADE,
    environment_id     INTEGER NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    target_id          INTEGER REFERENCES deployment_targets (id) ON DELETE SET NULL,
    strategy_id        INTEGER REFERENCES rollout_strategies (id) ON DELETE SET NULL,
    strategy_kind      TEXT    NOT NULL CHECK (strategy_kind IN ('canary', 'blue_green', 'rolling')),
    release_ref        TEXT    NOT NULL DEFAULT '',
    status             TEXT    NOT NULL CHECK (status IN ('running', 'paused', 'verifying', 'promoted', 'failed', 'rolled_back')),
    current_step       INTEGER NOT NULL DEFAULT 0,
    total_steps        INTEGER NOT NULL DEFAULT 1,
    current_weight     INTEGER NOT NULL DEFAULT 0,
    active_slot        TEXT    NOT NULL DEFAULT '',
    candidate_slot     TEXT    NOT NULL DEFAULT '',
    steps_json         TEXT    NOT NULL DEFAULT '[]',
    health_checks_json TEXT    NOT NULL DEFAULT '[]',
    metrics_rules_json TEXT    NOT NULL DEFAULT '[]',
    auto_rollback      INTEGER NOT NULL DEFAULT 1,
    summary            TEXT    NOT NULL DEFAULT '',
    started_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    finished_at        INTEGER
);

CREATE INDEX rollouts_project ON rollouts (project_id, id DESC);
CREATE INDEX rollouts_env ON rollouts (environment_id, id DESC);

CREATE TABLE deployment_verifications (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    rollout_id  INTEGER NOT NULL REFERENCES rollouts (id) ON DELETE CASCADE,
    step_index  INTEGER NOT NULL DEFAULT 0,
    check_name  TEXT    NOT NULL,
    check_kind  TEXT    NOT NULL CHECK (check_kind IN ('http_health', 'kubernetes_rollout', 'verification_metric')),
    status      TEXT    NOT NULL CHECK (status IN ('pass', 'fail')),
    value       REAL    NOT NULL DEFAULT 0,
    threshold   REAL    NOT NULL DEFAULT 0,
    unit        TEXT    NOT NULL DEFAULT '',
    latency_ms  INTEGER NOT NULL DEFAULT 0,
    details     TEXT    NOT NULL DEFAULT '',
    checked_at  INTEGER NOT NULL
);

CREATE INDEX verifications_rollout ON deployment_verifications (rollout_id, id DESC);
