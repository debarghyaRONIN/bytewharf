-- Phase 34: Application & AI security (DAST, API security testing & posture management,
-- RASP runtime protection & threat detection, AI security posture, prompt injection detection & AI firewall).

CREATE TABLE dast_scans (
    id             INTEGER PRIMARY KEY,
    project_id     INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    target_url     TEXT    NOT NULL,
    profile        TEXT    NOT NULL DEFAULT 'standard', -- quick | standard | api_audit
    status         TEXT    NOT NULL DEFAULT 'completed',
    findings_count INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count     INTEGER NOT NULL DEFAULT 0,
    findings_json  TEXT    NOT NULL DEFAULT '[]',
    started_at     INTEGER NOT NULL,
    finished_at    INTEGER NOT NULL
);

CREATE TABLE api_security_endpoints (
    id              INTEGER PRIMARY KEY,
    project_id      INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    method          TEXT    NOT NULL,
    path_pattern    TEXT    NOT NULL,
    auth_required   INTEGER NOT NULL DEFAULT 1,
    rate_limited    INTEGER NOT NULL DEFAULT 1,
    schema_validated INTEGER NOT NULL DEFAULT 1,
    tls_enforced    INTEGER NOT NULL DEFAULT 1,
    pii_exposed     INTEGER NOT NULL DEFAULT 0,
    posture_score   REAL    NOT NULL DEFAULT 100.0,
    risk_level      TEXT    NOT NULL DEFAULT 'low',
    issues_json     TEXT    NOT NULL DEFAULT '[]',
    last_tested_at  INTEGER,
    created_at      INTEGER NOT NULL,
    UNIQUE (project_id, method, path_pattern)
);

CREATE TABLE ai_firewall_policies (
    id                    INTEGER PRIMARY KEY,
    project_id            INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name                  TEXT    NOT NULL,
    mode                  TEXT    NOT NULL DEFAULT 'block', -- block | monitor | redact
    block_prompt_injection INTEGER NOT NULL DEFAULT 1,
    block_pii_leak        INTEGER NOT NULL DEFAULT 1,
    block_secret_leak     INTEGER NOT NULL DEFAULT 1,
    blocked_topics_json   TEXT    NOT NULL DEFAULT '[]',
    enabled               INTEGER NOT NULL DEFAULT 1,
    updated_at            INTEGER NOT NULL,
    UNIQUE (project_id, name)
);

CREATE TABLE runtime_threats (
    id           INTEGER PRIMARY KEY,
    project_id   INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    sensor_kind  TEXT    NOT NULL, -- rasp | ai_firewall | api_guard | prompt_injection
    threat_type  TEXT    NOT NULL, -- sqli | xss | path_traversal | ssrf | prompt_injection | secret_leak | pii_leak | bola
    severity     TEXT    NOT NULL, -- critical | high | medium | low
    action       TEXT    NOT NULL, -- blocked | logged | redacted | allowed
    source_ip    TEXT    NOT NULL DEFAULT '',
    target       TEXT    NOT NULL DEFAULT '',
    excerpt      TEXT    NOT NULL DEFAULT '',
    rule_matched TEXT    NOT NULL DEFAULT '',
    detected_at  INTEGER NOT NULL
);
CREATE INDEX runtime_threats_project ON runtime_threats (project_id, detected_at DESC);
