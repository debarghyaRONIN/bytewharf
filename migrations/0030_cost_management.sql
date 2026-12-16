-- Phase 30: Cloud & AI cost management (multi-cloud AWS/Azure/GCP & Kubernetes cost
-- monitoring, allocation/attribution, anomaly detection, budgets/alerts/forecasting, idle
-- detection & automated shutdown, chargeback/showback, and LLM/AI cost tracking).

CREATE TABLE cost_records (
    id           INTEGER PRIMARY KEY,
    project_id   INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    provider     TEXT    NOT NULL, -- aws | azure | gcp | kubernetes | ai
    service_name TEXT    NOT NULL, -- ec2 | eks | gke | aks | rds | s3 | namespace | gpu_cluster
    team         TEXT    NOT NULL DEFAULT 'platform',
    environment  TEXT    NOT NULL DEFAULT 'production',
    namespace    TEXT    NOT NULL DEFAULT '',
    cluster      TEXT    NOT NULL DEFAULT '',
    cost_center  TEXT    NOT NULL DEFAULT '',
    amount_usd   REAL    NOT NULL,
    usage_hours  REAL    NOT NULL DEFAULT 0.0,
    cpu_pct      REAL    NOT NULL DEFAULT 50.0,
    memory_pct   REAL    NOT NULL DEFAULT 50.0,
    resource_id  TEXT    NOT NULL DEFAULT '',
    labels_json  TEXT    NOT NULL DEFAULT '{}',
    period_date  TEXT    NOT NULL, -- YYYY-MM-DD
    created_at   INTEGER NOT NULL
);
CREATE INDEX cost_records_project_date ON cost_records (project_id, period_date DESC);

CREATE TABLE cost_budgets (
    id               INTEGER PRIMARY KEY,
    project_id       INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name             TEXT    NOT NULL,
    scope_kind       TEXT    NOT NULL DEFAULT 'project', -- project | provider | team | ai
    scope_value      TEXT    NOT NULL DEFAULT '',
    monthly_limit_usd REAL   NOT NULL,
    alert_at_pct     REAL    NOT NULL DEFAULT 80.0,
    current_spend_usd REAL   NOT NULL DEFAULT 0.0,
    forecast_usd     REAL    NOT NULL DEFAULT 0.0,
    status           TEXT    NOT NULL DEFAULT 'ok', -- ok | warning | exceeded
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    UNIQUE (project_id, name)
);

CREATE TABLE cost_budget_alerts (
    id          INTEGER PRIMARY KEY,
    project_id  INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    budget_id   INTEGER NOT NULL REFERENCES cost_budgets (id) ON DELETE CASCADE,
    severity    TEXT    NOT NULL DEFAULT 'warning',
    message     TEXT    NOT NULL,
    spend_usd   REAL    NOT NULL,
    limit_usd   REAL    NOT NULL,
    triggered_at INTEGER NOT NULL
);

CREATE TABLE cost_anomalies (
    id             INTEGER PRIMARY KEY,
    project_id     INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    provider       TEXT    NOT NULL,
    service_name   TEXT    NOT NULL,
    period_date    TEXT    NOT NULL,
    expected_usd   REAL    NOT NULL,
    actual_usd     REAL    NOT NULL,
    deviation_pct  REAL    NOT NULL,
    status         TEXT    NOT NULL DEFAULT 'open', -- open | acknowledged | resolved
    detected_at    INTEGER NOT NULL
);

CREATE TABLE cost_recommendations (
    id                INTEGER PRIMARY KEY,
    project_id        INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    resource_id       TEXT    NOT NULL,
    provider          TEXT    NOT NULL,
    kind              TEXT    NOT NULL, -- idle_shutdown | rightsizing | k8s_limit_trim | reserved_instance
    summary           TEXT    NOT NULL,
    estimated_save_usd REAL   NOT NULL DEFAULT 0.0,
    status            TEXT    NOT NULL DEFAULT 'open', -- open | applied | dismissed
    action_taken      TEXT    NOT NULL DEFAULT '',
    created_at        INTEGER NOT NULL,
    applied_at        INTEGER
);

CREATE TABLE ai_usage_costs (
    id                INTEGER PRIMARY KEY,
    project_id        INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    provider          TEXT    NOT NULL, -- openai | anthropic | gemini | self_hosted_gpu
    model             TEXT    NOT NULL,
    feature_name      TEXT    NOT NULL DEFAULT 'assistant',
    team              TEXT    NOT NULL DEFAULT 'platform',
    prompt_tokens     INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    gpu_hours         REAL    NOT NULL DEFAULT 0.0,
    cost_usd          REAL    NOT NULL DEFAULT 0.0,
    created_at        INTEGER NOT NULL
);
CREATE INDEX ai_usage_project ON ai_usage_costs (project_id, created_at DESC);
