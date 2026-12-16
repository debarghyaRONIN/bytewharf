-- Phase 33: Platform integrations, event-driven service orchestration, health monitoring,
-- REST/OpenAPI, GraphQL, CLI client & Terraform provider support.

CREATE TABLE platform_integrations (
    id                INTEGER PRIMARY KEY,
    project_id        INTEGER REFERENCES projects (id) ON DELETE CASCADE,
    slug              TEXT    NOT NULL,
    name              TEXT    NOT NULL,
    provider          TEXT    NOT NULL, -- github | gitlab | bitbucket | jenkins | jira | slack | teams | aws | azure | gcp | custom
    category          TEXT    NOT NULL DEFAULT 'custom',
    base_url          TEXT    NOT NULL DEFAULT '',
    auth_kind         TEXT    NOT NULL DEFAULT 'bearer', -- bearer | basic | webhook | aws_sigv4
    secret_ciphertext BLOB    NOT NULL DEFAULT X'',
    config_json       TEXT    NOT NULL DEFAULT '{}',
    health_status     TEXT    NOT NULL DEFAULT 'configured', -- configured | healthy | unhealthy | unreachable
    health_message    TEXT    NOT NULL DEFAULT '',
    last_checked_at   INTEGER,
    enabled           INTEGER NOT NULL DEFAULT 1,
    created_by        INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    UNIQUE (project_id, slug)
);

CREATE TABLE integration_orchestrations (
    id                    INTEGER PRIMARY KEY,
    project_id            INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    integration_id        INTEGER NOT NULL REFERENCES platform_integrations (id) ON DELETE CASCADE,
    name                  TEXT    NOT NULL,
    event_trigger         TEXT    NOT NULL, -- release.created | pipeline.failed | deployment.succeeded | manual
    action_kind           TEXT    NOT NULL, -- notify_chat | create_issue | trigger_build | webhook | sync
    payload_template_json TEXT    NOT NULL DEFAULT '{}',
    enabled               INTEGER NOT NULL DEFAULT 1,
    last_run_at           INTEGER,
    last_status           TEXT    NOT NULL DEFAULT '',
    created_at            INTEGER NOT NULL
);

CREATE TABLE integration_deliveries (
    id               INTEGER PRIMARY KEY,
    project_id       INTEGER REFERENCES projects (id) ON DELETE CASCADE,
    integration_id   INTEGER NOT NULL REFERENCES platform_integrations (id) ON DELETE CASCADE,
    orchestration_id INTEGER REFERENCES integration_orchestrations (id) ON DELETE SET NULL,
    action_kind      TEXT    NOT NULL,
    target_url       TEXT    NOT NULL,
    status_code      INTEGER NOT NULL DEFAULT 0,
    success          INTEGER NOT NULL DEFAULT 0,
    response_excerpt TEXT    NOT NULL DEFAULT '',
    duration_ms      INTEGER NOT NULL DEFAULT 0,
    created_at       INTEGER NOT NULL
);
CREATE INDEX integration_deliveries_proj ON integration_deliveries (project_id, id DESC);
