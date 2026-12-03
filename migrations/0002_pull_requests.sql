CREATE TABLE pull_requests (
    id            INTEGER PRIMARY KEY,
    repo_id       INTEGER NOT NULL REFERENCES repos (id) ON DELETE CASCADE,
    number        INTEGER NOT NULL,
    title         TEXT    NOT NULL,
    body          TEXT    NOT NULL DEFAULT '',
    source_branch TEXT    NOT NULL,
    target_branch TEXT    NOT NULL,
    author_id     INTEGER NOT NULL REFERENCES users (id),
    state         TEXT    NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'closed', 'merged')),
    -- Set when merged: the merge result, and the target and source commits that were merged,
    -- so the pull request's changes can still be shown afterwards.
    merge_sha     TEXT,
    merged_base   TEXT,
    merged_head   TEXT,
    merged_by     INTEGER REFERENCES users (id),
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL,
    closed_at     INTEGER,
    UNIQUE (repo_id, number)
);
CREATE INDEX pull_requests_repo_state ON pull_requests (repo_id, state);

-- The conversation on a pull request: comments, reviews and state changes, in order.
CREATE TABLE pr_events (
    id         INTEGER PRIMARY KEY,
    pr_id      INTEGER NOT NULL REFERENCES pull_requests (id) ON DELETE CASCADE,
    author_id  INTEGER NOT NULL REFERENCES users (id),
    kind       TEXT    NOT NULL CHECK (kind IN ('comment', 'approve', 'request_changes', 'closed', 'reopened', 'merged')),
    body       TEXT    NOT NULL DEFAULT '',
    commit_sha TEXT,
    created_at INTEGER NOT NULL
);
CREATE INDEX pr_events_pr ON pr_events (pr_id, id);
