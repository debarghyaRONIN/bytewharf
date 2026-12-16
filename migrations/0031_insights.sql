-- Phase 31: Engineering insights & DORA metrics (deployment frequency, lead time for changes,
-- change failure rate, MTTR, build/pipeline/deployment analytics, team/repo productivity,
-- bottleneck identification, KPIs, custom reports & cross-platform signals).

CREATE TABLE insight_kpis (
    id           INTEGER PRIMARY KEY,
    project_id   INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name         TEXT    NOT NULL,
    metric_key   TEXT    NOT NULL, -- deploy_freq_per_day | lead_time_hours | change_failure_pct | mttr_hours | build_pass_pct
    target_value REAL    NOT NULL,
    comparator   TEXT    NOT NULL DEFAULT 'gte', -- gte | lte
    team         TEXT    NOT NULL DEFAULT 'all',
    created_at   INTEGER NOT NULL,
    UNIQUE (project_id, name)
);

CREATE TABLE insight_reports (
    id           INTEGER PRIMARY KEY,
    project_id   INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    title        TEXT    NOT NULL,
    window_days  INTEGER NOT NULL DEFAULT 30,
    summary_json TEXT    NOT NULL DEFAULT '{}',
    markdown     TEXT    NOT NULL DEFAULT '',
    created_by   INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at   INTEGER NOT NULL
);

CREATE TABLE insight_external_signals (
    id          INTEGER PRIMARY KEY,
    project_id  INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    source      TEXT    NOT NULL, -- github | gitlab | jira | pagerduty | bitbucket
    kind        TEXT    NOT NULL, -- deployment | pr_merged | build | incident
    team        TEXT    NOT NULL DEFAULT 'platform',
    status      TEXT    NOT NULL DEFAULT 'ok', -- ok | failed
    duration_ms INTEGER NOT NULL DEFAULT 0,
    occurred_at INTEGER NOT NULL
);
CREATE INDEX insight_signals_project ON insight_external_signals (project_id, occurred_at DESC);
