-- Workspace templates (organization-wide when project_id IS NULL, or scoped to one project).
CREATE TABLE workspace_templates (
    id           INTEGER PRIMARY KEY,
    project_id   INTEGER REFERENCES projects (id) ON DELETE CASCADE,
    slug         TEXT    NOT NULL COLLATE NOCASE,
    name         TEXT    NOT NULL,
    description  TEXT    NOT NULL DEFAULT '',
    image        TEXT    NOT NULL DEFAULT '',
    home_dir     TEXT    NOT NULL DEFAULT '',
    cpus         TEXT    NOT NULL DEFAULT '',
    memory       TEXT    NOT NULL DEFAULT '',
    env          TEXT    NOT NULL DEFAULT '{}',
    ports        TEXT    NOT NULL DEFAULT '[]',
    setup_script TEXT    NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
);
CREATE UNIQUE INDEX workspace_templates_slug ON workspace_templates (COALESCE(project_id, 0), slug);

-- Templates, environment variables, project secrets, forwarded ports, and snapshot lineage on workspaces.
ALTER TABLE workspaces ADD COLUMN template_id INTEGER REFERENCES workspace_templates (id) ON DELETE SET NULL;
ALTER TABLE workspaces ADD COLUMN template_name TEXT NOT NULL DEFAULT '';
ALTER TABLE workspaces ADD COLUMN image TEXT NOT NULL DEFAULT '';
ALTER TABLE workspaces ADD COLUMN home_dir TEXT NOT NULL DEFAULT '';
ALTER TABLE workspaces ADD COLUMN cpus TEXT NOT NULL DEFAULT '';
ALTER TABLE workspaces ADD COLUMN memory TEXT NOT NULL DEFAULT '';
ALTER TABLE workspaces ADD COLUMN env TEXT NOT NULL DEFAULT '{}';
ALTER TABLE workspaces ADD COLUMN secret_names TEXT NOT NULL DEFAULT '[]';
ALTER TABLE workspaces ADD COLUMN ports TEXT NOT NULL DEFAULT '[]';
ALTER TABLE workspaces ADD COLUMN port_bindings TEXT NOT NULL DEFAULT '{}';
ALTER TABLE workspaces ADD COLUMN setup_script TEXT NOT NULL DEFAULT '';
ALTER TABLE workspaces ADD COLUMN snapshot_id INTEGER;

-- Saved workspace container & home-volume snapshots.
CREATE TABLE workspace_snapshots (
    id           INTEGER PRIMARY KEY,
    workspace_id INTEGER REFERENCES workspaces (id) ON DELETE SET NULL,
    user_id      INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    repo_id      INTEGER NOT NULL REFERENCES repos (id) ON DELETE CASCADE,
    name         TEXT    NOT NULL,
    description  TEXT    NOT NULL DEFAULT '',
    image_tag    TEXT    NOT NULL DEFAULT '',
    size_bytes   INTEGER NOT NULL DEFAULT 0,
    created_at   INTEGER NOT NULL
);
CREATE INDEX workspace_snapshots_user ON workspace_snapshots (user_id);
