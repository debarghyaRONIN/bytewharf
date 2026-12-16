-- Phase 21: supply chain. Project signing keys, software bills of materials, a vulnerability
-- advisory database with findings, and signed attestations (provenance, SBOMs, scans).

-- Ed25519 keys that sign a project's attestations. The newest active key signs; retired keys
-- stay so that older attestations still verify.
CREATE TABLE signing_keys (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id     INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    -- The first 16 hex characters of the SHA-256 of the raw public key.
    key_id         TEXT    NOT NULL UNIQUE,
    -- Raw 32-byte public key, base64.
    public_key     TEXT    NOT NULL,
    -- The 32-byte seed, sealed with the server's secret key.
    private_sealed BLOB    NOT NULL,
    created_at     INTEGER NOT NULL,
    retired_at     INTEGER
);
CREATE INDEX signing_keys_project ON signing_keys (project_id);

-- A bill of materials for one subject: a repository commit, a package version, an image
-- digest or a pipeline artifact.
CREATE TABLE sboms (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id       INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    subject_kind     TEXT    NOT NULL CHECK (subject_kind IN ('repo', 'package', 'image', 'artifact')),
    subject_name     TEXT    NOT NULL,
    subject_version  TEXT    NOT NULL DEFAULT '',
    -- "sha256:<hex>" when the subject has one.
    subject_digest   TEXT    NOT NULL DEFAULT '',
    -- How the document was made: 'generated' from lockfiles, or 'uploaded'.
    source           TEXT    NOT NULL CHECK (source IN ('generated', 'uploaded')),
    -- The uploaded document's format; generated documents are CycloneDX.
    format           TEXT    NOT NULL CHECK (format IN ('cyclonedx', 'spdx')),
    repo_id          INTEGER REFERENCES repos (id) ON DELETE SET NULL,
    commit_sha       TEXT    NOT NULL DEFAULT '',
    document_json    TEXT    NOT NULL,
    component_count  INTEGER NOT NULL DEFAULT 0,
    created_by       INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at       INTEGER NOT NULL,
    scanned_at       INTEGER
);
CREATE INDEX sboms_project ON sboms (project_id, created_at);

CREATE TABLE sbom_components (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    sbom_id   INTEGER NOT NULL REFERENCES sboms (id) ON DELETE CASCADE,
    -- An advisory ecosystem name ('npm', 'PyPI', 'crates.io', 'Go', 'Maven', 'NuGet',
    -- 'RubyGems', 'Packagist'), or '' when unknown.
    ecosystem TEXT    NOT NULL DEFAULT '',
    name      TEXT    NOT NULL,
    version   TEXT    NOT NULL DEFAULT '',
    purl      TEXT    NOT NULL DEFAULT '',
    license   TEXT    NOT NULL DEFAULT '',
    -- The lockfile or document it came from.
    origin    TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX sbom_components_sbom ON sbom_components (sbom_id);
CREATE INDEX sbom_components_name ON sbom_components (ecosystem, name);

-- Security advisories, imported in OSV format by an administrator.
CREATE TABLE advisories (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    advisory_id  TEXT    NOT NULL UNIQUE,
    aliases      TEXT    NOT NULL DEFAULT '[]',
    summary      TEXT    NOT NULL DEFAULT '',
    details      TEXT    NOT NULL DEFAULT '',
    severity     TEXT    NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'unknown')),
    published_at INTEGER,
    modified_at  INTEGER,
    imported_at  INTEGER NOT NULL,
    withdrawn    INTEGER NOT NULL DEFAULT 0,
    references_json TEXT NOT NULL DEFAULT '[]'
);

-- Each package an advisory affects, with the affected versions.
CREATE TABLE advisory_packages (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    advisory_id   INTEGER NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    ecosystem     TEXT    NOT NULL,
    -- Normalized for matching (lowercase; PyPI with runs of -_. folded to -).
    name          TEXT    NOT NULL,
    -- [{"introduced": "1.0.0", "fixed": "1.2.3", "lastAffected": null}, ...]
    ranges_json   TEXT    NOT NULL DEFAULT '[]',
    -- Explicitly listed affected versions.
    versions_json TEXT    NOT NULL DEFAULT '[]',
    fixed_version TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX advisory_packages_name ON advisory_packages (ecosystem, name);

-- A component of an SBOM that an advisory affects.
CREATE TABLE vulnerability_findings (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id     INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    sbom_id        INTEGER NOT NULL REFERENCES sboms (id) ON DELETE CASCADE,
    advisory_id    INTEGER NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    component_name TEXT    NOT NULL,
    component_version TEXT NOT NULL,
    ecosystem      TEXT    NOT NULL,
    severity       TEXT    NOT NULL,
    fixed_version  TEXT    NOT NULL DEFAULT '',
    status         TEXT    NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'ignored')),
    ignore_reason  TEXT    NOT NULL DEFAULT '',
    ignored_by     INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at     INTEGER NOT NULL,
    UNIQUE (sbom_id, advisory_id, ecosystem, component_name, component_version)
);
CREATE INDEX vulnerability_findings_project ON vulnerability_findings (project_id, status);

-- Signed in-toto statements about a subject digest, as DSSE envelopes.
CREATE TABLE attestations (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id     INTEGER NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    subject_name   TEXT    NOT NULL,
    -- "sha256:<hex>".
    subject_digest TEXT    NOT NULL,
    predicate_type TEXT    NOT NULL,
    statement_json TEXT    NOT NULL,
    envelope_json  TEXT    NOT NULL,
    key_id         TEXT    NOT NULL,
    run_id         INTEGER REFERENCES pipeline_runs (id) ON DELETE SET NULL,
    sbom_id        INTEGER REFERENCES sboms (id) ON DELETE SET NULL,
    created_by     INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at     INTEGER NOT NULL
);
CREATE INDEX attestations_project ON attestations (project_id, created_at);
CREATE INDEX attestations_digest ON attestations (project_id, subject_digest);
