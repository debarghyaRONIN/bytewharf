-- Platform completions: Git LFS file locking, non-Docker runner executors,
-- built-in runner autoscaling, and shared cross-runner Docker/OCI layer caching.

-- 1. Git LFS File Locking (spec: POST/GET /locks, POST /locks/verify, POST /locks/:id/unlock)
CREATE TABLE lfs_locks (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    repo_id        INTEGER NOT NULL REFERENCES repos (id) ON DELETE CASCADE,
    path           TEXT    NOT NULL,
    owner_id       INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    owner_username TEXT    NOT NULL,
    ref_name       TEXT    NOT NULL DEFAULT '',
    locked_at      INTEGER NOT NULL,
    UNIQUE (repo_id, path)
);

CREATE INDEX idx_lfs_locks_repo_id ON lfs_locks (repo_id, id);

-- 2. Runner Executor Mode (docker | shell | native | containerd | firecracker | podman | kubernetes)
ALTER TABLE runners ADD COLUMN executor TEXT NOT NULL DEFAULT 'docker';

-- 3. Built-in Runner Autoscaler Policies, Managed Ephemeral Instances, & Event Log
CREATE TABLE runner_autoscale_policies (
    id                        INTEGER PRIMARY KEY AUTOINCREMENT,
    name                      TEXT    NOT NULL UNIQUE,
    labels                    TEXT    NOT NULL DEFAULT '',
    executor                  TEXT    NOT NULL DEFAULT 'docker',
    min_runners               INTEGER NOT NULL DEFAULT 0,
    max_runners               INTEGER NOT NULL DEFAULT 10,
    target_jobs_per_runner    INTEGER NOT NULL DEFAULT 1,
    cooldown_seconds          INTEGER NOT NULL DEFAULT 60,
    scale_down_idle_seconds   INTEGER NOT NULL DEFAULT 300,
    image_or_template         TEXT    NOT NULL DEFAULT '',
    webhook_url               TEXT    NOT NULL DEFAULT '',
    enabled                   INTEGER NOT NULL DEFAULT 1,
    desired_runners           INTEGER NOT NULL DEFAULT 0,
    last_scaled_at            INTEGER,
    created_at                INTEGER NOT NULL
);

CREATE TABLE managed_runners (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_id   INTEGER NOT NULL REFERENCES runner_autoscale_policies (id) ON DELETE CASCADE,
    runner_id   INTEGER NOT NULL REFERENCES runners (id) ON DELETE CASCADE,
    name        TEXT    NOT NULL UNIQUE,
    executor    TEXT    NOT NULL DEFAULT 'docker',
    labels      TEXT    NOT NULL DEFAULT '',
    status      TEXT    NOT NULL DEFAULT 'provisioning',
    launched_at INTEGER NOT NULL,
    last_job_at INTEGER
);

CREATE TABLE runner_autoscale_events (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_id        INTEGER NOT NULL REFERENCES runner_autoscale_policies (id) ON DELETE CASCADE,
    action           TEXT    NOT NULL,
    reason           TEXT    NOT NULL,
    queue_depth      INTEGER NOT NULL DEFAULT 0,
    previous_desired INTEGER NOT NULL DEFAULT 0,
    new_desired      INTEGER NOT NULL DEFAULT 0,
    runner_name      TEXT    NOT NULL DEFAULT '',
    created_at       INTEGER NOT NULL
);

-- 4. Shared Cross-Runner Docker / OCI Layer Cache
CREATE TABLE docker_layer_caches (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id       INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    scope_key        TEXT    NOT NULL,
    layer_digest     TEXT    NOT NULL,
    media_type       TEXT    NOT NULL DEFAULT 'application/vnd.oci.image.layer.v1.tar+gzip',
    size_bytes       INTEGER NOT NULL DEFAULT 0,
    hit_count        INTEGER NOT NULL DEFAULT 0,
    source_runner_id INTEGER REFERENCES runners (id) ON DELETE SET NULL,
    created_at       INTEGER NOT NULL,
    last_hit_at      INTEGER NOT NULL,
    expires_at       INTEGER NOT NULL,
    UNIQUE (project_id, scope_key, layer_digest)
);

CREATE INDEX idx_docker_layer_caches_digest ON docker_layer_caches (project_id, layer_digest);
