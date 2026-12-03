-- Container images: <project>/<name> in the registry. Blob and manifest contents live on disk,
-- addressed by digest; these tables say which image may use which content.
CREATE TABLE images (
    id         INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name       TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (project_id, name)
);

-- Blobs (layers, configs) uploaded to or mounted into an image. A blob is only served through
-- an image it is linked to, so knowing a digest is not enough to read another project's data.
CREATE TABLE image_blobs (
    image_id INTEGER NOT NULL REFERENCES images (id) ON DELETE CASCADE,
    digest   TEXT    NOT NULL,
    size     INTEGER NOT NULL,
    PRIMARY KEY (image_id, digest)
);

CREATE TABLE manifests (
    image_id   INTEGER NOT NULL REFERENCES images (id) ON DELETE CASCADE,
    digest     TEXT    NOT NULL,
    media_type TEXT    NOT NULL,
    size       INTEGER NOT NULL,
    -- Bytes of the config and layers (for an index: of its manifests), for display.
    total_size INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (image_id, digest)
);

CREATE TABLE tags (
    image_id   INTEGER NOT NULL,
    name       TEXT    NOT NULL,
    digest     TEXT    NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (image_id, name),
    FOREIGN KEY (image_id, digest) REFERENCES manifests (image_id, digest) ON DELETE CASCADE
);

-- Blob uploads in progress; their data is in <data>/registry/uploads/<id>.
CREATE TABLE blob_uploads (
    id         TEXT    PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name       TEXT    NOT NULL,
    created_at INTEGER NOT NULL
);

-- Lets a running pipeline push images to its own project.
ALTER TABLE pipeline_runs ADD COLUMN registry_token_hash TEXT;
CREATE UNIQUE INDEX pipeline_runs_registry_token ON pipeline_runs (registry_token_hash);
