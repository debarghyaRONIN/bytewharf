-- Phase 32: Release management (SemVer releases, multi-stage orchestration, approvals,
-- release & freeze calendars, automated release notes, artifact association, rollback,
-- ServiceNow/Jira change management, and change impact analysis).

CREATE TABLE releases (
    id                     INTEGER PRIMARY KEY,
    project_id             INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    repo_id                INTEGER REFERENCES repos (id) ON DELETE SET NULL,
    version                TEXT    NOT NULL,
    title                  TEXT    NOT NULL,
    target_branch          TEXT    NOT NULL DEFAULT 'main',
    commit_sha             TEXT    NOT NULL DEFAULT '',
    previous_version       TEXT    NOT NULL DEFAULT '',
    release_notes          TEXT    NOT NULL DEFAULT '',
    artifacts_json         TEXT    NOT NULL DEFAULT '[]',
    environments_json      TEXT    NOT NULL DEFAULT '["staging","production"]',
    current_stage          TEXT    NOT NULL DEFAULT '',
    status                 TEXT    NOT NULL DEFAULT 'draft',
    requires_approval      INTEGER NOT NULL DEFAULT 1,
    required_approvals     INTEGER NOT NULL DEFAULT 1,
    change_ticket_provider TEXT    NOT NULL DEFAULT '',
    change_ticket_ref      TEXT    NOT NULL DEFAULT '',
    impact_score           REAL    NOT NULL DEFAULT 0.0,
    impact_report_json     TEXT    NOT NULL DEFAULT '{}',
    scheduled_at           INTEGER,
    created_by             INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at             INTEGER NOT NULL,
    released_at            INTEGER,
    rolled_back_to_id      INTEGER REFERENCES releases (id) ON DELETE SET NULL,
    UNIQUE (project_id, version)
);
CREATE INDEX releases_project ON releases (project_id, id DESC);

CREATE TABLE release_approvals (
    id          INTEGER PRIMARY KEY,
    project_id  INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    release_id  INTEGER NOT NULL REFERENCES releases (id) ON DELETE CASCADE,
    approver_id INTEGER REFERENCES users (id) ON DELETE SET NULL,
    decision    TEXT    NOT NULL, -- approved | rejected
    comment     TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL
);

CREATE TABLE release_calendar_windows (
    id          INTEGER PRIMARY KEY,
    project_id  INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name        TEXT    NOT NULL,
    kind        TEXT    NOT NULL DEFAULT 'freeze', -- freeze | release_window
    environment TEXT    NOT NULL DEFAULT 'production',
    starts_at   INTEGER NOT NULL,
    ends_at     INTEGER NOT NULL,
    reason      TEXT    NOT NULL DEFAULT '',
    created_by  INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at  INTEGER NOT NULL
);

CREATE TABLE release_events (
    id         INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    release_id INTEGER NOT NULL REFERENCES releases (id) ON DELETE CASCADE,
    actor_id   INTEGER REFERENCES users (id) ON DELETE SET NULL,
    action     TEXT    NOT NULL,
    detail     TEXT    NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
