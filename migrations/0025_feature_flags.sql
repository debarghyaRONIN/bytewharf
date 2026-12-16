-- Phase 25: Feature flags and experiments — flags, variations, segments, per-environment
-- targeting rules, progressive/percentage rollouts, scheduled changes, approvals, snapshot
-- rollback, SDK keys, analytics/impressions, A/B experiments with statistical comparisons,
-- and lifecycle/stale cleanup.

CREATE TABLE flag_segments (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    key         TEXT    NOT NULL,
    name        TEXT    NOT NULL,
    description TEXT    NOT NULL DEFAULT '',
    rules_json  TEXT    NOT NULL DEFAULT '[]',
    included_json TEXT  NOT NULL DEFAULT '[]',
    excluded_json TEXT  NOT NULL DEFAULT '[]',
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL,
    UNIQUE (project_id, key)
);

CREATE TABLE feature_flags (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id         INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    key                TEXT    NOT NULL,
    name               TEXT    NOT NULL,
    description        TEXT    NOT NULL DEFAULT '',
    kind               TEXT    NOT NULL DEFAULT 'boolean' CHECK (kind IN ('boolean', 'string', 'number', 'json')),
    variations_json    TEXT    NOT NULL DEFAULT '[{"name":"on","value":true},{"name":"off","value":false}]',
    default_variation  TEXT    NOT NULL DEFAULT 'off',
    lifecycle_status   TEXT    NOT NULL DEFAULT 'active' CHECK (lifecycle_status IN ('active', 'paused', 'archived', 'stale')),
    is_permanent       INTEGER NOT NULL DEFAULT 0,
    tags_json          TEXT    NOT NULL DEFAULT '[]',
    last_evaluated_at  INTEGER,
    evaluations_count  INTEGER NOT NULL DEFAULT 0,
    owner_id           INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    UNIQUE (project_id, key)
);

CREATE TABLE flag_environment_configs (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    flag_id            INTEGER NOT NULL REFERENCES feature_flags (id) ON DELETE CASCADE,
    environment        TEXT    NOT NULL,
    enabled            INTEGER NOT NULL DEFAULT 0,
    off_variation      TEXT    NOT NULL DEFAULT 'off',
    fallthrough_json   TEXT    NOT NULL DEFAULT '{"variation":"on"}',
    targets_json       TEXT    NOT NULL DEFAULT '[]',
    rules_json         TEXT    NOT NULL DEFAULT '[]',
    progressive_json   TEXT    NOT NULL DEFAULT '{}',
    version            INTEGER NOT NULL DEFAULT 1,
    updated_at         INTEGER NOT NULL,
    UNIQUE (flag_id, environment)
);

CREATE TABLE flag_config_snapshots (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    flag_id     INTEGER NOT NULL REFERENCES feature_flags (id) ON DELETE CASCADE,
    environment TEXT    NOT NULL,
    version     INTEGER NOT NULL,
    config_json TEXT    NOT NULL,
    created_by  INTEGER REFERENCES users (id) ON DELETE SET NULL,
    note        TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL
);

CREATE TABLE flag_change_requests (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id     INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    flag_id        INTEGER NOT NULL REFERENCES feature_flags (id) ON DELETE CASCADE,
    environment    TEXT    NOT NULL,
    title          TEXT    NOT NULL,
    scheduled_at   INTEGER,
    patch_json     TEXT    NOT NULL,
    status         TEXT    NOT NULL DEFAULT 'pending_approval'
        CHECK (status IN ('pending_approval', 'scheduled', 'applied', 'rejected')),
    requested_by   INTEGER REFERENCES users (id) ON DELETE SET NULL,
    reviewed_by    INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at     INTEGER NOT NULL,
    applied_at     INTEGER
);

CREATE TABLE flag_sdk_keys (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    environment TEXT    NOT NULL,
    name        TEXT    NOT NULL,
    key_prefix  TEXT    NOT NULL,
    key_hash    TEXT    NOT NULL UNIQUE,
    created_at  INTEGER NOT NULL
);

CREATE TABLE flag_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id   INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    flag_id      INTEGER NOT NULL REFERENCES feature_flags (id) ON DELETE CASCADE,
    environment  TEXT    NOT NULL,
    user_key     TEXT    NOT NULL,
    variation    TEXT    NOT NULL,
    event_kind   TEXT    NOT NULL CHECK (event_kind IN ('exposure', 'conversion')),
    metric_name  TEXT    NOT NULL DEFAULT '',
    metric_value REAL    NOT NULL DEFAULT 1.0,
    created_at   INTEGER NOT NULL
);

CREATE INDEX flag_events_flag_env ON flag_events (flag_id, environment, event_kind);

CREATE TABLE experiments (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id          INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    flag_id             INTEGER NOT NULL REFERENCES feature_flags (id) ON DELETE CASCADE,
    environment         TEXT    NOT NULL,
    key                 TEXT    NOT NULL,
    name                TEXT    NOT NULL,
    hypothesis          TEXT    NOT NULL DEFAULT '',
    primary_metric      TEXT    NOT NULL DEFAULT 'conversion',
    control_variation   TEXT    NOT NULL DEFAULT 'off',
    treatment_variation TEXT    NOT NULL DEFAULT 'on',
    traffic_percent     INTEGER NOT NULL DEFAULT 100,
    status              TEXT    NOT NULL DEFAULT 'running' CHECK (status IN ('draft', 'running', 'paused', 'completed')),
    winner_variation    TEXT    NOT NULL DEFAULT '',
    started_at          INTEGER,
    ended_at            INTEGER,
    created_at          INTEGER NOT NULL,
    UNIQUE (project_id, key)
);
