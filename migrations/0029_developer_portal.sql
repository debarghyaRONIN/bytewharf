-- Phase 29: Internal developer portal (software/service catalog, ownership, dependency
-- mapping, discovery, golden-path templates, self-service workflows, TechDocs, onboarding,
-- scorecards & standards enforcement, and developer experience analytics).

CREATE TABLE catalog_entities (
    id            INTEGER PRIMARY KEY,
    project_id    INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    slug          TEXT    NOT NULL,
    name          TEXT    NOT NULL,
    kind          TEXT    NOT NULL DEFAULT 'service', -- service | api | website | library | database | queue
    description   TEXT    NOT NULL DEFAULT '',
    owner_team    TEXT    NOT NULL DEFAULT '',
    owner_user_id INTEGER REFERENCES users (id) ON DELETE SET NULL,
    lifecycle     TEXT    NOT NULL DEFAULT 'production', -- experimental | production | deprecated
    tier          TEXT    NOT NULL DEFAULT 'tier-2', -- tier-1 | tier-2 | tier-3
    repo_id       INTEGER REFERENCES repos (id) ON DELETE SET NULL,
    endpoint_url  TEXT    NOT NULL DEFAULT '',
    docs_markdown TEXT    NOT NULL DEFAULT '',
    tags_json     TEXT    NOT NULL DEFAULT '[]',
    links_json    TEXT    NOT NULL DEFAULT '[]',
    metadata_json TEXT    NOT NULL DEFAULT '{}',
    health_status TEXT    NOT NULL DEFAULT 'healthy',
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL,
    UNIQUE (project_id, slug)
);
CREATE INDEX catalog_entities_project ON catalog_entities (project_id, kind, tier);

CREATE TABLE catalog_dependencies (
    id               INTEGER PRIMARY KEY,
    project_id       INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    source_entity_id INTEGER NOT NULL REFERENCES catalog_entities (id) ON DELETE CASCADE,
    target_entity_id INTEGER NOT NULL REFERENCES catalog_entities (id) ON DELETE CASCADE,
    relation         TEXT    NOT NULL DEFAULT 'depends_on', -- depends_on | consumes_api | reads_db | publishes_to
    notes            TEXT    NOT NULL DEFAULT '',
    created_at       INTEGER NOT NULL,
    UNIQUE (source_entity_id, target_entity_id, relation)
);

CREATE TABLE portal_templates (
    id             INTEGER PRIMARY KEY,
    project_id     INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    slug           TEXT    NOT NULL,
    name           TEXT    NOT NULL,
    category       TEXT    NOT NULL DEFAULT 'service', -- service | infrastructure | deployment
    description    TEXT    NOT NULL DEFAULT '',
    is_golden_path INTEGER NOT NULL DEFAULT 1,
    parameters_json TEXT   NOT NULL DEFAULT '[]',
    blueprint_json TEXT    NOT NULL DEFAULT '{}',
    created_by     INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at     INTEGER NOT NULL,
    UNIQUE (project_id, slug)
);

CREATE TABLE portal_workflow_runs (
    id           INTEGER PRIMARY KEY,
    project_id   INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    template_id  INTEGER NOT NULL REFERENCES portal_templates (id) ON DELETE CASCADE,
    entity_id    INTEGER REFERENCES catalog_entities (id) ON DELETE SET NULL,
    kind         TEXT    NOT NULL,
    params_json  TEXT    NOT NULL DEFAULT '{}',
    status       TEXT    NOT NULL DEFAULT 'completed',
    output_json  TEXT    NOT NULL DEFAULT '{}',
    duration_ms  INTEGER NOT NULL DEFAULT 0,
    triggered_by INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at   INTEGER NOT NULL,
    finished_at  INTEGER NOT NULL
);

CREATE TABLE portal_scorecard_rules (
    id         INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name       TEXT    NOT NULL,
    category   TEXT    NOT NULL DEFAULT 'reliability',
    check_kind TEXT    NOT NULL, -- has_owner | has_docs | has_endpoint | tier1_slo | security_clean | has_repo
    weight     INTEGER NOT NULL DEFAULT 20,
    required   INTEGER NOT NULL DEFAULT 1,
    enabled    INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    UNIQUE (project_id, name)
);

CREATE TABLE portal_scorecard_evals (
    id              INTEGER PRIMARY KEY,
    project_id      INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    entity_id       INTEGER NOT NULL REFERENCES catalog_entities (id) ON DELETE CASCADE,
    score_pct       REAL    NOT NULL,
    level           TEXT    NOT NULL, -- gold | silver | bronze | needs_work
    standards_passed INTEGER NOT NULL DEFAULT 1,
    results_json    TEXT    NOT NULL DEFAULT '[]',
    evaluated_at    INTEGER NOT NULL
);
CREATE INDEX portal_scorecard_entity ON portal_scorecard_evals (entity_id, evaluated_at DESC);

CREATE TABLE portal_onboarding_tasks (
    id           INTEGER PRIMARY KEY,
    project_id   INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    user_id      INTEGER REFERENCES users (id) ON DELETE SET NULL,
    title        TEXT    NOT NULL,
    category     TEXT    NOT NULL DEFAULT 'setup',
    description  TEXT    NOT NULL DEFAULT '',
    completed    INTEGER NOT NULL DEFAULT 0,
    completed_at INTEGER,
    created_at   INTEGER NOT NULL
);
