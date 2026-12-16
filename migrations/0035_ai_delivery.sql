-- Phase 35: AI & autonomous software delivery (built-in assistant, marketplace & custom
-- agents, orchestration, human-in-the-loop approvals, permission boundaries & policies,
-- immutable auditing, MCP integration, SDLC knowledge graph & cross-module retrieval).

CREATE TABLE ai_agent_policies (
    id                             INTEGER PRIMARY KEY,
    project_id                     INTEGER NOT NULL UNIQUE REFERENCES projects (id) ON DELETE CASCADE,
    allow_auto_deploy              INTEGER NOT NULL DEFAULT 0,
    allow_auto_rollback            INTEGER NOT NULL DEFAULT 1,
    allow_code_patches             INTEGER NOT NULL DEFAULT 1,
    require_human_approval_for_prod INTEGER NOT NULL DEFAULT 1,
    max_actions_per_run            INTEGER NOT NULL DEFAULT 5,
    allowed_scopes_json            TEXT    NOT NULL DEFAULT '["read","analyze","suggest","rollback"]',
    updated_by                     INTEGER REFERENCES users (id) ON DELETE SET NULL,
    updated_at                     INTEGER NOT NULL
);

CREATE TABLE ai_agents (
    id                  INTEGER PRIMARY KEY,
    project_id          INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    slug                TEXT    NOT NULL,
    name                TEXT    NOT NULL,
    role_kind           TEXT    NOT NULL, -- assistant | pipeline_gen | pipeline_opt | code_review | build_failure | root_cause | deploy_rec | auto_rollback | iac_remediation | security_remediation | k8s_remediation | coverage_agent | flag_cleanup | sre_agent | incident_investigator | test_gen | test_maint | cost_opt | service_discovery | ai_analytics | custom
    source              TEXT    NOT NULL DEFAULT 'builtin', -- builtin | marketplace | custom
    description         TEXT    NOT NULL DEFAULT '',
    allowed_scopes_json TEXT    NOT NULL DEFAULT '["read","analyze","suggest"]',
    requires_approval   INTEGER NOT NULL DEFAULT 1,
    endpoint_url        TEXT    NOT NULL DEFAULT '',
    enabled             INTEGER NOT NULL DEFAULT 1,
    created_by          INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at          INTEGER NOT NULL,
    UNIQUE (project_id, slug)
);

CREATE TABLE ai_agent_runs (
    id                    INTEGER PRIMARY KEY,
    project_id            INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    agent_id              INTEGER REFERENCES ai_agents (id) ON DELETE SET NULL,
    agent_slug            TEXT    NOT NULL,
    task_kind             TEXT    NOT NULL,
    prompt                TEXT    NOT NULL,
    target_env            TEXT    NOT NULL DEFAULT 'staging',
    context_json          TEXT    NOT NULL DEFAULT '{}',
    status                TEXT    NOT NULL, -- completed | pending_approval | approved | rejected | blocked_policy
    output_markdown       TEXT    NOT NULL DEFAULT '',
    proposed_actions_json TEXT    NOT NULL DEFAULT '[]',
    approved_by           INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_by            INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at            INTEGER NOT NULL,
    finished_at           INTEGER
);
CREATE INDEX ai_agent_runs_project ON ai_agent_runs (project_id, id DESC);

CREATE TABLE ai_agent_audit (
    id         INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    run_id     INTEGER REFERENCES ai_agent_runs (id) ON DELETE SET NULL,
    agent_slug TEXT    NOT NULL,
    actor_id   INTEGER REFERENCES users (id) ON DELETE SET NULL,
    action     TEXT    NOT NULL,
    decision   TEXT    NOT NULL,
    detail     TEXT    NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE TABLE sdlc_graph_nodes (
    id           INTEGER PRIMARY KEY,
    project_id   INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    node_key     TEXT    NOT NULL,
    kind         TEXT    NOT NULL, -- service | repo | pipeline | deployment | finding | incident | flag | cost
    label        TEXT    NOT NULL,
    metadata_json TEXT   NOT NULL DEFAULT '{}',
    updated_at   INTEGER NOT NULL,
    UNIQUE (project_id, node_key)
);

CREATE TABLE sdlc_graph_edges (
    id         INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    from_key   TEXT    NOT NULL,
    to_key     TEXT    NOT NULL,
    relation   TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE (project_id, from_key, to_key, relation)
);

CREATE TABLE ai_mcp_servers (
    id           INTEGER PRIMARY KEY,
    project_id   INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    slug         TEXT    NOT NULL,
    name         TEXT    NOT NULL,
    transport    TEXT    NOT NULL DEFAULT 'http', -- http | sse | stdio
    endpoint_url TEXT    NOT NULL DEFAULT '',
    tools_json   TEXT    NOT NULL DEFAULT '[]',
    status       TEXT    NOT NULL DEFAULT 'configured',
    created_at   INTEGER NOT NULL,
    UNIQUE (project_id, slug)
);
