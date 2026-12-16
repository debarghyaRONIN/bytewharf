-- Phase 36: Enterprise scale & resilience (high availability leader election, horizontal
-- autoscaling, distributed execution routing, multi-region replication, disaster recovery drills,
-- and enterprise compliance reporting).

CREATE TABLE ha_cluster_nodes (
    id                INTEGER PRIMARY KEY,
    node_id           TEXT    NOT NULL UNIQUE,
    region            TEXT    NOT NULL DEFAULT 'us-east-1',
    zone              TEXT    NOT NULL DEFAULT 'a',
    role              TEXT    NOT NULL DEFAULT 'worker', -- leader | standby | worker
    endpoint_url      TEXT    NOT NULL DEFAULT '',
    status            TEXT    NOT NULL DEFAULT 'healthy',
    lease_expires_at  INTEGER NOT NULL,
    active_tasks      INTEGER NOT NULL DEFAULT 0,
    capacity          INTEGER NOT NULL DEFAULT 10,
    last_heartbeat_at INTEGER NOT NULL
);

CREATE TABLE scaling_policies (
    id                 INTEGER PRIMARY KEY,
    name               TEXT    NOT NULL UNIQUE,
    target_pool        TEXT    NOT NULL DEFAULT 'runners',
    min_replicas       INTEGER NOT NULL DEFAULT 1,
    max_replicas       INTEGER NOT NULL DEFAULT 10,
    current_replicas   INTEGER NOT NULL DEFAULT 1,
    desired_replicas   INTEGER NOT NULL DEFAULT 1,
    target_queue_ratio REAL    NOT NULL DEFAULT 2.0,
    last_scaled_at     INTEGER NOT NULL
);

CREATE TABLE cluster_regions (
    id                 INTEGER PRIMARY KEY,
    region_code        TEXT    NOT NULL UNIQUE,
    display_name       TEXT    NOT NULL,
    role               TEXT    NOT NULL DEFAULT 'read_replica', -- primary | read_replica | failover
    endpoint_url       TEXT    NOT NULL DEFAULT '',
    replication_lag_ms INTEGER NOT NULL DEFAULT 0,
    rpo_target_sec     INTEGER NOT NULL DEFAULT 60,
    rto_target_sec     INTEGER NOT NULL DEFAULT 300,
    status             TEXT    NOT NULL DEFAULT 'active',
    updated_at         INTEGER NOT NULL
);

CREATE TABLE dr_failover_drills (
    id              INTEGER PRIMARY KEY,
    from_region     TEXT    NOT NULL,
    to_region       TEXT    NOT NULL,
    backup_verified INTEGER NOT NULL DEFAULT 1,
    rpo_actual_sec  INTEGER NOT NULL DEFAULT 0,
    rto_actual_ms   INTEGER NOT NULL DEFAULT 0,
    status          TEXT    NOT NULL DEFAULT 'passed',
    notes           TEXT    NOT NULL DEFAULT '',
    triggered_by    INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at      INTEGER NOT NULL
);

CREATE TABLE enterprise_compliance_reports (
    id             INTEGER PRIMARY KEY,
    framework      TEXT    NOT NULL, -- soc2 | iso27001 | hipaa | fedramp
    overall_status TEXT    NOT NULL, -- compliant | partial | non_compliant
    score_pct      REAL    NOT NULL,
    controls_json  TEXT    NOT NULL DEFAULT '[]',
    generated_by   INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at     INTEGER NOT NULL
);
