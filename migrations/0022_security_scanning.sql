-- Phase 22: Security scanning & findings (STO orchestration, SAST, SCA, container, IaC,
-- Kubernetes, secret leak detection, license compliance, policy enforcement, prioritization,
-- remediation, dashboards, audit trails, compliance reporting, and scanner integrations).

CREATE TABLE security_scanner_integrations (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id             INTEGER REFERENCES projects (id) ON DELETE CASCADE,
    slug                   TEXT    NOT NULL,
    name                   TEXT    NOT NULL,
    tool                   TEXT    NOT NULL CHECK (tool IN (
        'builtin', 'semgrep', 'trivy', 'grype', 'gitleaks', 'checkov', 'kubescape', 'sarif-webhook'
    )),
    category               TEXT    NOT NULL DEFAULT 'all' CHECK (category IN (
        'all', 'sast', 'sca', 'container', 'iac', 'kubernetes', 'secret', 'license'
    )),
    endpoint_url           TEXT    NOT NULL DEFAULT '',
    username               TEXT    NOT NULL DEFAULT '',
    credentials_ciphertext BLOB    NOT NULL DEFAULT X'',
    has_credentials        INTEGER NOT NULL DEFAULT 0,
    enabled                INTEGER NOT NULL DEFAULT 1,
    status                 TEXT    NOT NULL DEFAULT 'unknown' CHECK (status IN ('unknown', 'healthy', 'unreachable')),
    status_message         TEXT    NOT NULL DEFAULT '',
    last_checked_at        INTEGER,
    created_at             INTEGER NOT NULL,
    updated_at             INTEGER NOT NULL
);

CREATE UNIQUE INDEX scanner_int_org_slug ON security_scanner_integrations (slug) WHERE project_id IS NULL;
CREATE UNIQUE INDEX scanner_int_proj_slug ON security_scanner_integrations (project_id, slug) WHERE project_id IS NOT NULL;

CREATE TABLE security_policies (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id           INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name                 TEXT    NOT NULL,
    enabled              INTEGER NOT NULL DEFAULT 1,
    max_critical         INTEGER NOT NULL DEFAULT 0,
    max_high             INTEGER NOT NULL DEFAULT 5,
    max_medium           INTEGER NOT NULL DEFAULT 25,
    block_secrets        INTEGER NOT NULL DEFAULT 1,
    denied_licenses_json TEXT    NOT NULL DEFAULT '[]',
    enforce_on_pr        INTEGER NOT NULL DEFAULT 1,
    enforce_on_cd        INTEGER NOT NULL DEFAULT 1,
    created_at           INTEGER NOT NULL,
    updated_at           INTEGER NOT NULL,
    UNIQUE (project_id, name)
);

CREATE TABLE security_scan_runs (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id         INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    repo_id            INTEGER REFERENCES repos (id) ON DELETE SET NULL,
    commit_sha         TEXT    NOT NULL DEFAULT '',
    branch             TEXT    NOT NULL DEFAULT '',
    image_ref          TEXT    NOT NULL DEFAULT '',
    scanners_json      TEXT    NOT NULL DEFAULT '[]',
    trigger_source     TEXT    NOT NULL DEFAULT 'manual'
        CHECK (trigger_source IN ('manual', 'ci', 'pull_request', 'webhook', 'sarif')),
    status             TEXT    NOT NULL DEFAULT 'passed'
        CHECK (status IN ('passed', 'blocked', 'failed')),
    total_findings     INTEGER NOT NULL DEFAULT 0,
    new_findings       INTEGER NOT NULL DEFAULT 0,
    deduplicated_count INTEGER NOT NULL DEFAULT 0,
    critical_count     INTEGER NOT NULL DEFAULT 0,
    high_count         INTEGER NOT NULL DEFAULT 0,
    medium_count       INTEGER NOT NULL DEFAULT 0,
    low_count          INTEGER NOT NULL DEFAULT 0,
    risk_score         REAL    NOT NULL DEFAULT 0.0,
    policy_passed      INTEGER NOT NULL DEFAULT 1,
    policy_summary_json TEXT   NOT NULL DEFAULT '[]',
    triggered_by       INTEGER REFERENCES users (id) ON DELETE SET NULL,
    started_at         INTEGER NOT NULL,
    finished_at        INTEGER NOT NULL
);

CREATE INDEX security_scan_runs_proj ON security_scan_runs (project_id, id DESC);

CREATE TABLE security_findings (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id          INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    repo_id             INTEGER REFERENCES repos (id) ON DELETE SET NULL,
    latest_run_id       INTEGER REFERENCES security_scan_runs (id) ON DELETE SET NULL,
    fingerprint         TEXT    NOT NULL,
    category            TEXT    NOT NULL CHECK (category IN (
        'sast', 'sca', 'container', 'iac', 'kubernetes', 'secret', 'license'
    )),
    scanner             TEXT    NOT NULL,
    rule_id             TEXT    NOT NULL,
    cwe_or_cve          TEXT    NOT NULL DEFAULT '',
    title               TEXT    NOT NULL,
    description         TEXT    NOT NULL DEFAULT '',
    severity            TEXT    NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    priority_score      REAL    NOT NULL DEFAULT 0.0,
    priority_tier       TEXT    NOT NULL DEFAULT 'P2' CHECK (priority_tier IN ('P0', 'P1', 'P2', 'P3')),
    file_path           TEXT    NOT NULL DEFAULT '',
    start_line          INTEGER NOT NULL DEFAULT 0,
    end_line            INTEGER NOT NULL DEFAULT 0,
    snippet             TEXT    NOT NULL DEFAULT '',
    component_name      TEXT    NOT NULL DEFAULT '',
    component_version   TEXT    NOT NULL DEFAULT '',
    license_id          TEXT    NOT NULL DEFAULT '',
    fixed_version       TEXT    NOT NULL DEFAULT '',
    remediation_summary TEXT    NOT NULL DEFAULT '',
    remediation_patch   TEXT    NOT NULL DEFAULT '',
    status              TEXT    NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'in_progress', 'resolved', 'suppressed', 'false_positive')),
    assignee_id         INTEGER REFERENCES users (id) ON DELETE SET NULL,
    resolution_note     TEXT    NOT NULL DEFAULT '',
    sla_due_at          INTEGER,
    first_seen_at       INTEGER NOT NULL,
    last_seen_at        INTEGER NOT NULL,
    resolved_at         INTEGER,
    UNIQUE (project_id, fingerprint)
);

CREATE INDEX security_findings_proj_sev ON security_findings (project_id, status, severity, priority_score DESC);

CREATE TABLE security_audit_events (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id     INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    actor_id       INTEGER REFERENCES users (id) ON DELETE SET NULL,
    actor_username TEXT    NOT NULL DEFAULT 'system',
    action         TEXT    NOT NULL,
    target_type    TEXT    NOT NULL,
    target_id      TEXT    NOT NULL DEFAULT '',
    details_json   TEXT    NOT NULL DEFAULT '{}',
    created_at     INTEGER NOT NULL
);

CREATE INDEX security_audit_proj ON security_audit_events (project_id, id DESC);

CREATE TABLE security_compliance_reports (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id      INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    framework       TEXT    NOT NULL CHECK (framework IN ('soc2', 'iso27001', 'owasp-top10', 'nist-800-53', 'pci-dss')),
    overall_status  TEXT    NOT NULL CHECK (overall_status IN ('compliant', 'partial', 'non_compliant')),
    pass_rate       REAL    NOT NULL DEFAULT 0.0,
    controls_passed INTEGER NOT NULL DEFAULT 0,
    controls_total  INTEGER NOT NULL DEFAULT 0,
    report_json     TEXT    NOT NULL,
    generated_by    INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at      INTEGER NOT NULL
);
