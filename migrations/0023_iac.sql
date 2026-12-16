-- Phase 23: Infrastructure as code (Terraform, OpenTofu, Terragrunt, AWS CDK, Ansible),
-- private module registry & versioning, templates, workspaces, variables, state versioning,
-- plan/apply/destroy, cost estimation, policy enforcement, approvals, drift detection &
-- remediation, rollback, and multi-cloud resource tracking.

CREATE TABLE iac_modules (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id     INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    namespace      TEXT    NOT NULL,
    name           TEXT    NOT NULL,
    provider       TEXT    NOT NULL,
    engine         TEXT    NOT NULL DEFAULT 'terraform'
        CHECK (engine IN ('terraform', 'opentofu', 'terragrunt', 'cdk', 'ansible')),
    description    TEXT    NOT NULL DEFAULT '',
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    UNIQUE (project_id, namespace, name, provider)
);

CREATE TABLE iac_module_versions (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    module_id         INTEGER NOT NULL REFERENCES iac_modules (id) ON DELETE CASCADE,
    version           TEXT    NOT NULL,
    readme            TEXT    NOT NULL DEFAULT '',
    definition_hcl    TEXT    NOT NULL DEFAULT '',
    inputs_json       TEXT    NOT NULL DEFAULT '[]',
    outputs_json      TEXT    NOT NULL DEFAULT '[]',
    resources_json    TEXT    NOT NULL DEFAULT '[]',
    sha256            TEXT    NOT NULL DEFAULT '',
    published_by      INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at        INTEGER NOT NULL,
    UNIQUE (module_id, version)
);

CREATE TABLE iac_templates (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id             INTEGER REFERENCES projects (id) ON DELETE CASCADE,
    slug                   TEXT    NOT NULL,
    name                   TEXT    NOT NULL,
    description            TEXT    NOT NULL DEFAULT '',
    engine                 TEXT    NOT NULL DEFAULT 'terraform'
        CHECK (engine IN ('terraform', 'opentofu', 'terragrunt', 'cdk', 'ansible')),
    cloud_provider         TEXT    NOT NULL DEFAULT 'multi-cloud'
        CHECK (cloud_provider IN ('aws', 'gcp', 'azure', 'kubernetes', 'multi-cloud')),
    definition_hcl         TEXT    NOT NULL DEFAULT '',
    default_variables_json TEXT    NOT NULL DEFAULT '{}',
    created_at             INTEGER NOT NULL,
    updated_at             INTEGER NOT NULL
);

CREATE UNIQUE INDEX iac_tpl_org_slug ON iac_templates (slug) WHERE project_id IS NULL;
CREATE UNIQUE INDEX iac_tpl_proj_slug ON iac_templates (project_id, slug) WHERE project_id IS NOT NULL;

CREATE TABLE iac_workspaces (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id           INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    slug                 TEXT    NOT NULL,
    name                 TEXT    NOT NULL,
    description          TEXT    NOT NULL DEFAULT '',
    engine               TEXT    NOT NULL DEFAULT 'terraform'
        CHECK (engine IN ('terraform', 'opentofu', 'terragrunt', 'cdk', 'ansible')),
    cloud_providers_json TEXT    NOT NULL DEFAULT '["aws"]',
    repo_id              INTEGER REFERENCES repos (id) ON DELETE SET NULL,
    branch               TEXT    NOT NULL DEFAULT 'main',
    working_dir          TEXT    NOT NULL DEFAULT '.',
    inline_hcl           TEXT    NOT NULL DEFAULT '',
    template_id          INTEGER REFERENCES iac_templates (id) ON DELETE SET NULL,
    environment_id       INTEGER REFERENCES environments (id) ON DELETE SET NULL,
    auto_apply           INTEGER NOT NULL DEFAULT 0,
    requires_approval    INTEGER NOT NULL DEFAULT 1,
    status               TEXT    NOT NULL DEFAULT 'idle'
        CHECK (status IN ('idle', 'planned', 'awaiting_approval', 'applied', 'drifted', 'failed', 'locked')),
    lock_id              TEXT    NOT NULL DEFAULT '',
    locked_by            TEXT    NOT NULL DEFAULT '',
    locked_at            INTEGER,
    current_state_serial INTEGER NOT NULL DEFAULT 0,
    last_run_id          INTEGER,
    last_drift_check_at  INTEGER,
    created_at           INTEGER NOT NULL,
    updated_at           INTEGER NOT NULL,
    UNIQUE (project_id, slug)
);

CREATE TABLE iac_workspace_variables (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id       INTEGER NOT NULL REFERENCES iac_workspaces (id) ON DELETE CASCADE,
    key                TEXT    NOT NULL,
    value_plain        TEXT    NOT NULL DEFAULT '',
    value_ciphertext   BLOB    NOT NULL DEFAULT X'',
    is_secret          INTEGER NOT NULL DEFAULT 0,
    category           TEXT    NOT NULL DEFAULT 'terraform' CHECK (category IN ('terraform', 'env')),
    updated_at         INTEGER NOT NULL,
    UNIQUE (workspace_id, key, category)
);

CREATE TABLE iac_state_versions (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id    INTEGER NOT NULL REFERENCES iac_workspaces (id) ON DELETE CASCADE,
    serial          INTEGER NOT NULL,
    run_id          INTEGER,
    lineage         TEXT    NOT NULL,
    resources_count INTEGER NOT NULL DEFAULT 0,
    outputs_json    TEXT    NOT NULL DEFAULT '{}',
    state_json      TEXT    NOT NULL,
    sha256          TEXT    NOT NULL,
    created_by      INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at      INTEGER NOT NULL,
    UNIQUE (workspace_id, serial)
);

CREATE TABLE iac_runs (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id           INTEGER NOT NULL REFERENCES iac_workspaces (id) ON DELETE CASCADE,
    project_id             INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    operation              TEXT    NOT NULL
        CHECK (operation IN ('plan', 'apply', 'destroy', 'drift_check', 'remediate', 'rollback')),
    engine                 TEXT    NOT NULL,
    commit_sha             TEXT    NOT NULL DEFAULT '',
    status                 TEXT    NOT NULL
        CHECK (status IN ('planned', 'awaiting_approval', 'approved', 'rejected', 'applied', 'policy_blocked', 'failed', 'rolled_back')),
    add_count              INTEGER NOT NULL DEFAULT 0,
    change_count           INTEGER NOT NULL DEFAULT 0,
    destroy_count          INTEGER NOT NULL DEFAULT 0,
    monthly_cost_before    REAL    NOT NULL DEFAULT 0.0,
    monthly_cost_after     REAL    NOT NULL DEFAULT 0.0,
    monthly_cost_delta     REAL    NOT NULL DEFAULT 0.0,
    policy_passed          INTEGER NOT NULL DEFAULT 1,
    policy_violations_json TEXT    NOT NULL DEFAULT '[]',
    plan_summary_json      TEXT    NOT NULL DEFAULT '{}',
    log_text               TEXT    NOT NULL DEFAULT '',
    target_state_serial    INTEGER,
    triggered_by           INTEGER REFERENCES users (id) ON DELETE SET NULL,
    approved_by            INTEGER REFERENCES users (id) ON DELETE SET NULL,
    started_at             INTEGER NOT NULL,
    finished_at            INTEGER NOT NULL
);

CREATE INDEX iac_runs_ws ON iac_runs (workspace_id, id DESC);

CREATE TABLE iac_resources (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id           INTEGER NOT NULL REFERENCES iac_workspaces (id) ON DELETE CASCADE,
    address                TEXT    NOT NULL,
    resource_type          TEXT    NOT NULL,
    name                   TEXT    NOT NULL,
    provider_name          TEXT    NOT NULL,
    cloud_provider         TEXT    NOT NULL DEFAULT 'aws',
    region                 TEXT    NOT NULL DEFAULT 'us-east-1',
    attributes_json        TEXT    NOT NULL DEFAULT '{}',
    status                 TEXT    NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'drifted', 'destroyed')),
    estimated_monthly_cost REAL    NOT NULL DEFAULT 0.0,
    last_synced_at         INTEGER NOT NULL,
    UNIQUE (workspace_id, address)
);

CREATE TABLE iac_policies (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id            INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name                  TEXT    NOT NULL,
    enabled               INTEGER NOT NULL DEFAULT 1,
    max_monthly_cost_usd  REAL    NOT NULL DEFAULT 0.0,
    max_monthly_delta_usd REAL    NOT NULL DEFAULT 0.0,
    block_destroy         INTEGER NOT NULL DEFAULT 0,
    forbid_public_ingress INTEGER NOT NULL DEFAULT 1,
    require_encryption    INTEGER NOT NULL DEFAULT 0,
    allowed_clouds_json   TEXT    NOT NULL DEFAULT '[]',
    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL,
    UNIQUE (project_id, name)
);
