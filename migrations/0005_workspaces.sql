-- Browser workspaces: a code-server container per workspace, with a persistent home volume.
CREATE TABLE workspaces (
    id             INTEGER PRIMARY KEY,
    user_id        INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    repo_id        INTEGER NOT NULL REFERENCES repos (id) ON DELETE CASCADE,
    -- The workspace's host name label: it is served at <label>.<workspace domain>.
    label          TEXT    NOT NULL UNIQUE,
    branch         TEXT    NOT NULL,
    -- starting, running, stopping, stopped, failed
    status         TEXT    NOT NULL,
    error          TEXT,
    -- The loopback port Docker published code-server on, while running.
    host_port      INTEGER,
    -- Lets the workspace push and fetch its own repository as its owner, and nothing else.
    git_token_hash TEXT    NOT NULL UNIQUE,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
);
CREATE INDEX workspaces_user ON workspaces (user_id);

-- One-time tickets that carry a signed-in user from the main site to a workspace's own origin.
CREATE TABLE workspace_tickets (
    token_hash   TEXT    PRIMARY KEY,
    workspace_id INTEGER NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    expires_at   INTEGER NOT NULL
);

-- Browser sessions on a workspace's origin, each valid for that workspace only.
CREATE TABLE workspace_sessions (
    token_hash   TEXT    PRIMARY KEY,
    workspace_id INTEGER NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    expires_at   INTEGER NOT NULL
);
