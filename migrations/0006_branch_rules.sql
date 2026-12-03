-- Branch protection. A rule applies to the branches its pattern matches ('*' matches any run of
-- characters, including '/'); when several match, the strictest setting of each wins.
CREATE TABLE branch_rules (
    id                      INTEGER PRIMARY KEY,
    repo_id                 INTEGER NOT NULL REFERENCES repos (id) ON DELETE CASCADE,
    pattern                 TEXT    NOT NULL,
    -- Existing branches change only by merging a pull request, never by a push.
    require_pull_request    INTEGER NOT NULL,
    required_approvals      INTEGER NOT NULL,
    -- Approvals count only if made on the pull request's current commit.
    dismiss_stale_approvals INTEGER NOT NULL,
    -- The latest pipeline run on the pull request's current commit must have succeeded.
    require_pipeline        INTEGER NOT NULL,
    block_force_push        INTEGER NOT NULL,
    block_deletion          INTEGER NOT NULL,
    -- Project admins may push past the rule, and merge past it when they ask to.
    admins_bypass           INTEGER NOT NULL,
    created_at              INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL,
    UNIQUE (repo_id, pattern)
);
