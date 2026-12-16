-- Phase 28: Observability and reliability (centralized logs, APM/infra/deploy/pipeline metrics,
-- distributed tracing, continuous error tracking, SLO/SLI/SLA error budgets, alerts &
-- notifications, incident correlation, MTTR, root-cause analysis & monitoring integrations).

CREATE TABLE obs_integrations (
    id              INTEGER PRIMARY KEY,
    project_id      INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name            TEXT    NOT NULL,
    kind            TEXT    NOT NULL, -- prometheus | datadog | grafana | otlp | pagerduty | opsgenie | webhook
    category        TEXT    NOT NULL DEFAULT 'monitoring', -- monitoring | incident | notification
    endpoint_url    TEXT    NOT NULL DEFAULT '',
    status          TEXT    NOT NULL DEFAULT 'configured',
    status_message  TEXT    NOT NULL DEFAULT '',
    enabled         INTEGER NOT NULL DEFAULT 1,
    last_checked_at INTEGER,
    created_at      INTEGER NOT NULL,
    UNIQUE (project_id, name)
);

CREATE TABLE obs_logs (
    id              INTEGER PRIMARY KEY,
    project_id      INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    service         TEXT    NOT NULL,
    environment     TEXT    NOT NULL DEFAULT 'production',
    level           TEXT    NOT NULL DEFAULT 'info',
    message         TEXT    NOT NULL,
    trace_id        TEXT    NOT NULL DEFAULT '',
    span_id         TEXT    NOT NULL DEFAULT '',
    attributes_json TEXT    NOT NULL DEFAULT '{}',
    timestamp_ms    INTEGER NOT NULL
);
CREATE INDEX obs_logs_project_ts ON obs_logs (project_id, timestamp_ms DESC);
CREATE INDEX obs_logs_trace ON obs_logs (project_id, trace_id);

CREATE TABLE obs_metrics (
    id           INTEGER PRIMARY KEY,
    project_id   INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    kind         TEXT    NOT NULL DEFAULT 'apm', -- apm | infra | deployment | custom
    service      TEXT    NOT NULL,
    environment  TEXT    NOT NULL DEFAULT 'production',
    metric_name  TEXT    NOT NULL,
    value        REAL    NOT NULL,
    unit         TEXT    NOT NULL DEFAULT '',
    labels_json  TEXT    NOT NULL DEFAULT '{}',
    timestamp_ms INTEGER NOT NULL
);
CREATE INDEX obs_metrics_project ON obs_metrics (project_id, metric_name, timestamp_ms DESC);

CREATE TABLE obs_spans (
    id              INTEGER PRIMARY KEY,
    project_id      INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    trace_id        TEXT    NOT NULL,
    span_id         TEXT    NOT NULL,
    parent_span_id  TEXT    NOT NULL DEFAULT '',
    service         TEXT    NOT NULL,
    operation       TEXT    NOT NULL,
    status          TEXT    NOT NULL DEFAULT 'ok', -- ok | error
    duration_ms     INTEGER NOT NULL DEFAULT 0,
    attributes_json TEXT    NOT NULL DEFAULT '{}',
    started_at      INTEGER NOT NULL
);
CREATE INDEX obs_spans_trace ON obs_spans (project_id, trace_id, started_at ASC);

CREATE TABLE obs_error_issues (
    id                INTEGER PRIMARY KEY,
    project_id        INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    fingerprint       TEXT    NOT NULL,
    service           TEXT    NOT NULL,
    error_type        TEXT    NOT NULL,
    sample_message    TEXT    NOT NULL,
    stack_trace       TEXT    NOT NULL DEFAULT '',
    environment       TEXT    NOT NULL DEFAULT 'production',
    release_sha       TEXT    NOT NULL DEFAULT '',
    status            TEXT    NOT NULL DEFAULT 'open', -- open | resolved | ignored | regressed
    occurrences       INTEGER NOT NULL DEFAULT 1,
    regression_count  INTEGER NOT NULL DEFAULT 0,
    first_seen_at     INTEGER NOT NULL,
    last_seen_at      INTEGER NOT NULL,
    UNIQUE (project_id, fingerprint)
);

CREATE TABLE obs_slos (
    id                         INTEGER PRIMARY KEY,
    project_id                 INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name                       TEXT    NOT NULL,
    service                    TEXT    NOT NULL,
    sli_type                   TEXT    NOT NULL DEFAULT 'availability', -- availability | latency | error_rate
    target_pct                 REAL    NOT NULL DEFAULT 99.9,
    window_days                INTEGER NOT NULL DEFAULT 30,
    good_events                INTEGER NOT NULL DEFAULT 0,
    total_events               INTEGER NOT NULL DEFAULT 0,
    current_sli_pct            REAL    NOT NULL DEFAULT 100.0,
    error_budget_remaining_pct REAL    NOT NULL DEFAULT 100.0,
    burn_rate                  REAL    NOT NULL DEFAULT 0.0,
    sla_compliant              INTEGER NOT NULL DEFAULT 1,
    updated_at                 INTEGER NOT NULL,
    UNIQUE (project_id, name)
);

CREATE TABLE obs_alert_rules (
    id                 INTEGER PRIMARY KEY,
    project_id         INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name               TEXT    NOT NULL,
    service            TEXT    NOT NULL DEFAULT '',
    metric_name        TEXT    NOT NULL,
    comparator         TEXT    NOT NULL DEFAULT 'gt', -- gt | lt | gte | lte
    threshold          REAL    NOT NULL,
    severity           TEXT    NOT NULL DEFAULT 'high', -- critical | high | medium | low
    notify_channel     TEXT    NOT NULL DEFAULT 'default',
    auto_open_incident INTEGER NOT NULL DEFAULT 0,
    enabled            INTEGER NOT NULL DEFAULT 1,
    created_at         INTEGER NOT NULL,
    UNIQUE (project_id, name)
);

CREATE TABLE obs_alerts (
    id           INTEGER PRIMARY KEY,
    project_id   INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    rule_id      INTEGER NOT NULL REFERENCES obs_alert_rules (id) ON DELETE CASCADE,
    status       TEXT    NOT NULL DEFAULT 'firing', -- firing | resolved
    metric_value REAL    NOT NULL,
    message      TEXT    NOT NULL,
    notified     INTEGER NOT NULL DEFAULT 0,
    fired_at     INTEGER NOT NULL,
    resolved_at  INTEGER
);
CREATE INDEX obs_alerts_project ON obs_alerts (project_id, fired_at DESC);

CREATE TABLE obs_incidents (
    id                 INTEGER PRIMARY KEY,
    project_id         INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    title              TEXT    NOT NULL,
    service            TEXT    NOT NULL DEFAULT '',
    severity           TEXT    NOT NULL DEFAULT 'sev2', -- sev1 | sev2 | sev3 | sev4
    status             TEXT    NOT NULL DEFAULT 'triggered', -- triggered | acknowledged | investigating | resolved
    summary            TEXT    NOT NULL DEFAULT '',
    root_cause_json    TEXT    NOT NULL DEFAULT '{}',
    correlated_refs_json TEXT  NOT NULL DEFAULT '[]',
    triggered_at       INTEGER NOT NULL,
    acknowledged_at    INTEGER,
    resolved_at        INTEGER,
    mttr_ms            INTEGER
);
CREATE INDEX obs_incidents_project ON obs_incidents (project_id, triggered_at DESC);
