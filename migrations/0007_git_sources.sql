-- SSH public keys people sign in to Git with. A key belongs to one account.
CREATE TABLE ssh_keys (
    id           INTEGER PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name         TEXT    NOT NULL,
    -- "<algorithm> <base64>", without a comment.
    public_key   TEXT    NOT NULL,
    -- "SHA256:<base64>", as ssh-keygen -l prints it.
    fingerprint  TEXT    NOT NULL UNIQUE,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER
);
CREATE INDEX ssh_keys_user ON ssh_keys (user_id);

-- A repository created by importing from another server: 'importing' or 'failed' until done,
-- then NULL.
ALTER TABLE repos ADD COLUMN import_status TEXT;
ALTER TABLE repos ADD COLUMN import_error TEXT;

-- Other servers a repository syncs with. A 'pull' remote makes the repository a read-only
-- mirror of it (at most one per repository); 'push' remotes receive every change.
CREATE TABLE repo_remotes (
    id               INTEGER PRIMARY KEY,
    repo_id          INTEGER NOT NULL REFERENCES repos (id) ON DELETE CASCADE,
    direction        TEXT    NOT NULL CHECK (direction IN ('pull', 'push')),
    url              TEXT    NOT NULL,
    -- Sealed "username:password", or NULL for anonymous access.
    credentials      BLOB,
    interval_minutes INTEGER NOT NULL,
    synced_at        INTEGER,
    sync_error       TEXT,
    created_at       INTEGER NOT NULL
);
CREATE UNIQUE INDEX repo_remotes_one_pull ON repo_remotes (repo_id) WHERE direction = 'pull';
CREATE INDEX repo_remotes_repo ON repo_remotes (repo_id);

-- Git LFS objects a repository may serve. Contents live in <data>/lfs/objects, addressed by
-- their SHA-256, and are shared between repositories.
CREATE TABLE lfs_objects (
    repo_id    INTEGER NOT NULL REFERENCES repos (id) ON DELETE CASCADE,
    oid        TEXT    NOT NULL,
    size       INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (repo_id, oid)
);

-- Short-lived tokens an LFS client uses to move objects, issued per batch request or by
-- git-lfs-authenticate over SSH.
CREATE TABLE lfs_tokens (
    token_hash TEXT    PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    repo_id    INTEGER NOT NULL REFERENCES repos (id) ON DELETE CASCADE,
    can_write  INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
