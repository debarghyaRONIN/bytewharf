//! Persistence for the supply chain: signing keys, bills of materials and their components,
//! advisories, vulnerability findings and attestations.

use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;
use serde_json::Value;

use super::{Result, Store, StoreError, now_millis};
use crate::supply_chain::{Advisory, AffectedPackage, Component, VersionRange};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningKey {
    pub id: i64,
    #[serde(skip)]
    pub project_id: i64,
    pub key_id: String,
    pub public_key: String,
    #[serde(skip)]
    pub private_sealed: Vec<u8>,
    pub created_at: i64,
    pub retired_at: Option<i64>,
}

fn key_row(r: &Row) -> rusqlite::Result<SigningKey> {
    Ok(SigningKey {
        id: r.get(0)?,
        project_id: r.get(1)?,
        key_id: r.get(2)?,
        public_key: r.get(3)?,
        private_sealed: r.get(4)?,
        created_at: r.get(5)?,
        retired_at: r.get(6)?,
    })
}

const KEY_SELECT: &str = "SELECT id, project_id, key_id, public_key, private_sealed, created_at, retired_at FROM signing_keys";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Sbom {
    pub id: i64,
    #[serde(skip)]
    pub project_id: i64,
    pub subject_kind: String,
    pub subject_name: String,
    pub subject_version: String,
    pub subject_digest: String,
    pub source: String,
    pub format: String,
    pub repo_id: Option<i64>,
    pub commit_sha: String,
    pub component_count: i64,
    pub created_by: Option<String>,
    pub created_at: i64,
    pub scanned_at: Option<i64>,
    /// Open findings by severity.
    pub open_findings: FindingCounts,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct FindingCounts {
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub unknown: i64,
}

impl FindingCounts {
    fn add(&mut self, severity: &str, n: i64) {
        match severity {
            "critical" => self.critical += n,
            "high" => self.high += n,
            "medium" => self.medium += n,
            "low" => self.low += n,
            _ => self.unknown += n,
        }
    }

    pub fn total(&self) -> i64 {
        self.critical + self.high + self.medium + self.low + self.unknown
    }
}

pub struct NewSbom {
    pub project_id: i64,
    pub subject_kind: String,
    pub subject_name: String,
    pub subject_version: String,
    pub subject_digest: String,
    pub source: String,
    pub format: String,
    pub repo_id: Option<i64>,
    pub commit_sha: String,
    pub document: Value,
    pub components: Vec<Component>,
    pub created_by: Option<i64>,
}

const SBOM_SELECT: &str = "SELECT s.id, s.project_id, s.subject_kind, s.subject_name, s.subject_version,
        s.subject_digest, s.source, s.format, s.repo_id, s.commit_sha, s.component_count, u.username,
        s.created_at, s.scanned_at
    FROM sboms s LEFT JOIN users u ON u.id = s.created_by";

fn sbom_row(r: &Row) -> rusqlite::Result<Sbom> {
    Ok(Sbom {
        id: r.get(0)?,
        project_id: r.get(1)?,
        subject_kind: r.get(2)?,
        subject_name: r.get(3)?,
        subject_version: r.get(4)?,
        subject_digest: r.get(5)?,
        source: r.get(6)?,
        format: r.get(7)?,
        repo_id: r.get(8)?,
        commit_sha: r.get(9)?,
        component_count: r.get(10)?,
        created_by: r.get(11)?,
        created_at: r.get(12)?,
        scanned_at: r.get(13)?,
        open_findings: FindingCounts::default(),
    })
}

fn with_counts(conn: &rusqlite::Connection, mut list: Vec<Sbom>) -> rusqlite::Result<Vec<Sbom>> {
    let mut stmt = conn.prepare(
        "SELECT severity, COUNT(*) FROM vulnerability_findings
         WHERE sbom_id = ?1 AND status = 'open' GROUP BY severity",
    )?;
    for s in &mut list {
        let rows = stmt.query_map([s.id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (sev, n) = row?;
            s.open_findings.add(&sev, n);
        }
    }
    Ok(list)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SbomComponent {
    pub id: i64,
    pub sbom_id: i64,
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub purl: String,
    pub license: String,
    pub origin: String,
}

/// A component found across a project's bills of materials.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentUse {
    pub sbom_id: i64,
    pub subject_kind: String,
    pub subject_name: String,
    pub subject_version: String,
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub purl: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdvisoryView {
    pub id: i64,
    pub advisory_id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub details: String,
    pub severity: String,
    pub published_at: Option<i64>,
    pub modified_at: Option<i64>,
    pub imported_at: i64,
    pub withdrawn: bool,
    pub references: Vec<String>,
    pub packages: Vec<AffectedPackage>,
}

/// An advisory's entry for one package, as scanning needs it.
#[derive(Debug, Clone)]
pub struct AdvisoryMatch {
    pub advisory_row: i64,
    pub severity: String,
    pub withdrawn: bool,
    pub ranges: Vec<VersionRange>,
    pub versions: Vec<String>,
    pub fixed_version: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: i64,
    pub sbom_id: i64,
    pub subject_kind: String,
    pub subject_name: String,
    pub subject_version: String,
    pub advisory_id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub ecosystem: String,
    pub component_name: String,
    pub component_version: String,
    pub severity: String,
    pub fixed_version: String,
    pub status: String,
    pub ignore_reason: String,
    pub ignored_by: Option<String>,
    pub created_at: i64,
}

pub struct NewFinding {
    pub advisory_row: i64,
    pub ecosystem: String,
    pub component_name: String,
    pub component_version: String,
    pub severity: String,
    pub fixed_version: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Attestation {
    pub id: i64,
    #[serde(skip)]
    pub project_id: i64,
    pub subject_name: String,
    pub subject_digest: String,
    pub predicate_type: String,
    pub statement: Value,
    pub envelope: Value,
    pub key_id: String,
    pub run_id: Option<i64>,
    pub sbom_id: Option<i64>,
    pub created_by: Option<String>,
    pub created_at: i64,
}

pub struct NewAttestation {
    pub project_id: i64,
    pub subject_name: String,
    pub subject_digest: String,
    pub predicate_type: String,
    pub statement: Value,
    pub envelope: Value,
    pub key_id: String,
    pub run_id: Option<i64>,
    pub sbom_id: Option<i64>,
    pub created_by: Option<i64>,
}

const ATTESTATION_SELECT: &str = "SELECT a.id, a.project_id, a.subject_name, a.subject_digest,
        a.predicate_type, a.statement_json, a.envelope_json, a.key_id, a.run_id, a.sbom_id,
        u.username, a.created_at
    FROM attestations a LEFT JOIN users u ON u.id = a.created_by";

fn attestation_row(r: &Row) -> rusqlite::Result<Attestation> {
    let statement: String = r.get(5)?;
    let envelope: String = r.get(6)?;
    Ok(Attestation {
        id: r.get(0)?,
        project_id: r.get(1)?,
        subject_name: r.get(2)?,
        subject_digest: r.get(3)?,
        predicate_type: r.get(4)?,
        statement: serde_json::from_str(&statement).unwrap_or(Value::Null),
        envelope: serde_json::from_str(&envelope).unwrap_or(Value::Null),
        key_id: r.get(7)?,
        run_id: r.get(8)?,
        sbom_id: r.get(9)?,
        created_by: r.get(10)?,
        created_at: r.get(11)?,
    })
}

fn json_list(s: &str) -> Vec<String> {
    serde_json::from_str(s).unwrap_or_default()
}

impl Store {
    // ---------------------------------------------------------------------------------------------
    // Signing keys

    /// The key that signs a project's new attestations.
    pub async fn active_signing_key(&self, project_id: i64) -> Result<Option<SigningKey>> {
        self.call(move |conn| {
            Ok(conn
                .query_row(
                    &format!("{KEY_SELECT} WHERE project_id = ?1 AND retired_at IS NULL ORDER BY id DESC LIMIT 1"),
                    [project_id],
                    key_row,
                )
                .optional()?)
        })
        .await
    }

    pub async fn project_signing_keys(&self, project_id: i64) -> Result<Vec<SigningKey>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "{KEY_SELECT} WHERE project_id = ?1 ORDER BY id DESC"
            ))?;
            let rows = stmt.query_map([project_id], key_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Adds a project's new signing key and retires the others.
    pub async fn add_signing_key(
        &self,
        project_id: i64,
        key_id: String,
        public_key: String,
        private_sealed: Vec<u8>,
    ) -> Result<SigningKey> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            tx.execute(
                "UPDATE signing_keys SET retired_at = ?2 WHERE project_id = ?1 AND retired_at IS NULL",
                params![project_id, now],
            )?;
            tx.execute(
                "INSERT INTO signing_keys (project_id, key_id, public_key, private_sealed, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![project_id, key_id, public_key, private_sealed, now],
            )?;
            let id = tx.last_insert_rowid();
            let key = tx.query_row(&format!("{KEY_SELECT} WHERE id = ?1"), [id], key_row)?;
            tx.commit()?;
            Ok(key)
        })
        .await
    }

    // ---------------------------------------------------------------------------------------------
    // Bills of materials

    pub async fn add_sbom(&self, s: NewSbom) -> Result<Sbom> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            tx.execute(
                "INSERT INTO sboms (project_id, subject_kind, subject_name, subject_version, subject_digest,
                     source, format, repo_id, commit_sha, document_json, component_count, created_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    s.project_id,
                    s.subject_kind,
                    s.subject_name,
                    s.subject_version,
                    s.subject_digest,
                    s.source,
                    s.format,
                    s.repo_id,
                    s.commit_sha,
                    s.document.to_string(),
                    s.components.len() as i64,
                    s.created_by,
                    now
                ],
            )?;
            let id = tx.last_insert_rowid();
            {
                let mut ins = tx.prepare(
                    "INSERT INTO sbom_components (sbom_id, ecosystem, name, version, purl, license, origin)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )?;
                for c in &s.components {
                    ins.execute(params![id, c.ecosystem, c.name, c.version, c.purl, c.license, c.origin])?;
                }
            }
            let sbom = tx.query_row(&format!("{SBOM_SELECT} WHERE s.id = ?1"), [id], sbom_row)?;
            tx.commit()?;
            Ok(sbom)
        })
        .await
    }

    pub async fn sboms(&self, project_id: i64) -> Result<Vec<Sbom>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "{SBOM_SELECT} WHERE s.project_id = ?1 ORDER BY s.id DESC LIMIT 500"
            ))?;
            let list = stmt
                .query_map([project_id], sbom_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(with_counts(conn, list)?)
        })
        .await
    }

    /// A project's SBOM and its document.
    pub async fn sbom(&self, project_id: i64, id: i64) -> Result<(Sbom, Value)> {
        self.call(move |conn| {
            let found = conn
                .query_row(
                    &format!("{SBOM_SELECT} WHERE s.project_id = ?1 AND s.id = ?2"),
                    params![project_id, id],
                    sbom_row,
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;
            let doc: String =
                conn.query_row("SELECT document_json FROM sboms WHERE id = ?1", [id], |r| {
                    r.get(0)
                })?;
            let mut list = with_counts(conn, vec![found])?;
            Ok((
                list.remove(0),
                serde_json::from_str(&doc).unwrap_or(Value::Null),
            ))
        })
        .await
    }

    pub async fn delete_sbom(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM sboms WHERE project_id = ?1 AND id = ?2",
                params![project_id, id],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    pub async fn sbom_components(&self, sbom_id: i64) -> Result<Vec<SbomComponent>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, sbom_id, ecosystem, name, version, purl, license, origin
                 FROM sbom_components WHERE sbom_id = ?1 ORDER BY ecosystem, name, version",
            )?;
            let rows = stmt.query_map([sbom_id], |r| {
                Ok(SbomComponent {
                    id: r.get(0)?,
                    sbom_id: r.get(1)?,
                    ecosystem: r.get(2)?,
                    name: r.get(3)?,
                    version: r.get(4)?,
                    purl: r.get(5)?,
                    license: r.get(6)?,
                    origin: r.get(7)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Where a dependency is used across a project: components whose name or purl contains the
    /// query.
    pub async fn find_components(
        &self,
        project_id: i64,
        query: String,
    ) -> Result<Vec<ComponentUse>> {
        self.call(move |conn| {
            let like = format!(
                "%{}%",
                query.to_lowercase().replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
            );
            let mut stmt = conn.prepare(
                "SELECT s.id, s.subject_kind, s.subject_name, s.subject_version, c.ecosystem, c.name, c.version, c.purl
                 FROM sbom_components c JOIN sboms s ON s.id = c.sbom_id
                 WHERE s.project_id = ?1 AND (lower(c.name) LIKE ?2 ESCAPE '\\' OR lower(c.purl) LIKE ?2 ESCAPE '\\')
                 ORDER BY c.name, c.version, s.id DESC LIMIT 500",
            )?;
            let rows = stmt.query_map(params![project_id, like], |r| {
                Ok(ComponentUse {
                    sbom_id: r.get(0)?,
                    subject_kind: r.get(1)?,
                    subject_name: r.get(2)?,
                    subject_version: r.get(3)?,
                    ecosystem: r.get(4)?,
                    name: r.get(5)?,
                    version: r.get(6)?,
                    purl: r.get(7)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Every SBOM's id and project, for rescanning after new advisories.
    pub async fn all_sbom_ids(&self) -> Result<Vec<(i64, i64)>> {
        self.call(|conn| {
            let mut stmt = conn.prepare("SELECT id, project_id FROM sboms ORDER BY id")?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    // ---------------------------------------------------------------------------------------------
    // Advisories

    /// Adds or replaces advisories; returns how many were new.
    pub async fn upsert_advisories(&self, list: Vec<Advisory>) -> Result<usize> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            let mut added = 0;
            for a in &list {
                let existing: Option<i64> = tx
                    .query_row("SELECT id FROM advisories WHERE advisory_id = ?1", [&a.id], |r| r.get(0))
                    .optional()?;
                let aliases = serde_json::to_string(&a.aliases).unwrap_or_else(|_| "[]".into());
                let refs = serde_json::to_string(&a.references).unwrap_or_else(|_| "[]".into());
                let row = match existing {
                    Some(id) => {
                        tx.execute(
                            "UPDATE advisories SET aliases = ?2, summary = ?3, details = ?4, severity = ?5,
                                 published_at = ?6, modified_at = ?7, imported_at = ?8, withdrawn = ?9, references_json = ?10
                             WHERE id = ?1",
                            params![id, aliases, a.summary, a.details, a.severity, a.published, a.modified, now, a.withdrawn, refs],
                        )?;
                        tx.execute("DELETE FROM advisory_packages WHERE advisory_id = ?1", [id])?;
                        id
                    }
                    None => {
                        tx.execute(
                            "INSERT INTO advisories (advisory_id, aliases, summary, details, severity, published_at,
                                 modified_at, imported_at, withdrawn, references_json)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                            params![a.id, aliases, a.summary, a.details, a.severity, a.published, a.modified, now, a.withdrawn, refs],
                        )?;
                        added += 1;
                        tx.last_insert_rowid()
                    }
                };
                for p in &a.packages {
                    tx.execute(
                        "INSERT INTO advisory_packages (advisory_id, ecosystem, name, ranges_json, versions_json, fixed_version)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![
                            row,
                            p.ecosystem,
                            p.name,
                            serde_json::to_string(&p.ranges).unwrap_or_else(|_| "[]".into()),
                            serde_json::to_string(&p.versions).unwrap_or_else(|_| "[]".into()),
                            p.fixed_version
                        ],
                    )?;
                }
            }
            tx.commit()?;
            Ok(added)
        })
        .await
    }

    /// Advisories whose id, alias, summary or package matches the query, newest first.
    pub async fn advisories(&self, query: String, limit: i64) -> Result<(i64, Vec<AdvisoryView>)> {
        self.call(move |conn| {
            let total: i64 = conn.query_row("SELECT COUNT(*) FROM advisories", [], |r| r.get(0))?;
            let like = format!(
                "%{}%",
                query.to_lowercase().replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
            );
            let mut stmt = conn.prepare(
                "SELECT a.id, a.advisory_id, a.aliases, a.summary, a.details, a.severity, a.published_at,
                        a.modified_at, a.imported_at, a.withdrawn, a.references_json
                 FROM advisories a
                 WHERE ?1 = '%%' OR lower(a.advisory_id) LIKE ?1 ESCAPE '\\' OR lower(a.aliases) LIKE ?1 ESCAPE '\\'
                    OR lower(a.summary) LIKE ?1 ESCAPE '\\'
                    OR EXISTS (SELECT 1 FROM advisory_packages p WHERE p.advisory_id = a.id AND p.name LIKE ?1 ESCAPE '\\')
                 ORDER BY COALESCE(a.published_at, a.imported_at) DESC LIMIT ?2",
            )?;
            let mut list: Vec<AdvisoryView> = stmt
                .query_map(params![like, limit], |r| {
                    let aliases: String = r.get(2)?;
                    let refs: String = r.get(10)?;
                    Ok(AdvisoryView {
                        id: r.get(0)?,
                        advisory_id: r.get(1)?,
                        aliases: json_list(&aliases),
                        summary: r.get(3)?,
                        details: r.get(4)?,
                        severity: r.get(5)?,
                        published_at: r.get(6)?,
                        modified_at: r.get(7)?,
                        imported_at: r.get(8)?,
                        withdrawn: r.get(9)?,
                        references: json_list(&refs),
                        packages: Vec::new(),
                    })
                })?
                .collect::<rusqlite::Result<_>>()?;
            let mut pkgs = conn.prepare(
                "SELECT ecosystem, name, ranges_json, versions_json, fixed_version FROM advisory_packages WHERE advisory_id = ?1",
            )?;
            for a in &mut list {
                a.packages = pkgs
                    .query_map([a.id], |r| {
                        let ranges: String = r.get(2)?;
                        let versions: String = r.get(3)?;
                        Ok(AffectedPackage {
                            ecosystem: r.get(0)?,
                            name: r.get(1)?,
                            ranges: serde_json::from_str(&ranges).unwrap_or_default(),
                            versions: json_list(&versions),
                            fixed_version: r.get(4)?,
                        })
                    })?
                    .collect::<rusqlite::Result<_>>()?;
            }
            Ok((total, list))
        })
        .await
    }

    pub async fn delete_advisory(&self, id: i64) -> Result<()> {
        self.call(move |conn| {
            if conn.execute("DELETE FROM advisories WHERE id = ?1", [id])? == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    /// The advisory entries for packages, by (ecosystem, normalized name).
    pub async fn advisory_matches(
        &self,
        names: Vec<(String, String)>,
    ) -> Result<Vec<((String, String), AdvisoryMatch)>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT p.advisory_id, a.severity, a.withdrawn, p.ranges_json, p.versions_json, p.fixed_version
                 FROM advisory_packages p JOIN advisories a ON a.id = p.advisory_id
                 WHERE p.ecosystem = ?1 AND p.name = ?2",
            )?;
            let mut out = Vec::new();
            for key in names {
                let rows = stmt.query_map(params![key.0, key.1], |r| {
                    let ranges: String = r.get(3)?;
                    let versions: String = r.get(4)?;
                    Ok(AdvisoryMatch {
                        advisory_row: r.get(0)?,
                        severity: r.get(1)?,
                        withdrawn: r.get(2)?,
                        ranges: serde_json::from_str(&ranges).unwrap_or_default(),
                        versions: json_list(&versions),
                        fixed_version: r.get(5)?,
                    })
                })?;
                for m in rows {
                    out.push((key.clone(), m?));
                }
            }
            Ok(out)
        })
        .await
    }

    // ---------------------------------------------------------------------------------------------
    // Findings

    /// Sets an SBOM's findings to `found`, keeping the status of those still present.
    pub async fn replace_findings(
        &self,
        project_id: i64,
        sbom_id: i64,
        found: Vec<NewFinding>,
    ) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            tx.execute("CREATE TEMP TABLE IF NOT EXISTS keep_findings (id INTEGER PRIMARY KEY)", [])?;
            tx.execute("DELETE FROM keep_findings", [])?;
            for f in &found {
                tx.execute(
                    "INSERT INTO vulnerability_findings (project_id, sbom_id, advisory_id, component_name,
                         component_version, ecosystem, severity, fixed_version, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                     ON CONFLICT (sbom_id, advisory_id, ecosystem, component_name, component_version)
                     DO UPDATE SET severity = excluded.severity, fixed_version = excluded.fixed_version",
                    params![
                        project_id,
                        sbom_id,
                        f.advisory_row,
                        f.component_name,
                        f.component_version,
                        f.ecosystem,
                        f.severity,
                        f.fixed_version,
                        now
                    ],
                )?;
                let id: i64 = tx.query_row(
                    "SELECT id FROM vulnerability_findings WHERE sbom_id = ?1 AND advisory_id = ?2
                     AND ecosystem = ?3 AND component_name = ?4 AND component_version = ?5",
                    params![sbom_id, f.advisory_row, f.ecosystem, f.component_name, f.component_version],
                    |r| r.get(0),
                )?;
                tx.execute("INSERT OR IGNORE INTO keep_findings (id) VALUES (?1)", [id])?;
            }
            tx.execute(
                "DELETE FROM vulnerability_findings WHERE sbom_id = ?1 AND id NOT IN (SELECT id FROM keep_findings)",
                [sbom_id],
            )?;
            tx.execute("UPDATE sboms SET scanned_at = ?2 WHERE id = ?1", params![sbom_id, now])?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn findings(
        &self,
        project_id: i64,
        status: Option<String>,
        sbom_id: Option<i64>,
    ) -> Result<Vec<Finding>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT f.id, f.sbom_id, s.subject_kind, s.subject_name, s.subject_version, a.advisory_id,
                        a.aliases, a.summary, f.ecosystem, f.component_name, f.component_version, f.severity,
                        f.fixed_version, f.status, f.ignore_reason, u.username, f.created_at
                 FROM vulnerability_findings f
                 JOIN sboms s ON s.id = f.sbom_id
                 JOIN advisories a ON a.id = f.advisory_id
                 LEFT JOIN users u ON u.id = f.ignored_by
                 WHERE f.project_id = ?1 AND (?2 IS NULL OR f.status = ?2) AND (?3 IS NULL OR f.sbom_id = ?3)
                 ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
                          WHEN 'low' THEN 3 ELSE 4 END, f.component_name, f.id DESC
                 LIMIT 2000",
            )?;
            let rows = stmt.query_map(params![project_id, status, sbom_id], |r| {
                let aliases: String = r.get(6)?;
                Ok(Finding {
                    id: r.get(0)?,
                    sbom_id: r.get(1)?,
                    subject_kind: r.get(2)?,
                    subject_name: r.get(3)?,
                    subject_version: r.get(4)?,
                    advisory_id: r.get(5)?,
                    aliases: json_list(&aliases),
                    summary: r.get(7)?,
                    ecosystem: r.get(8)?,
                    component_name: r.get(9)?,
                    component_version: r.get(10)?,
                    severity: r.get(11)?,
                    fixed_version: r.get(12)?,
                    status: r.get(13)?,
                    ignore_reason: r.get(14)?,
                    ignored_by: r.get(15)?,
                    created_at: r.get(16)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn set_finding_status(
        &self,
        project_id: i64,
        id: i64,
        status: String,
        reason: String,
        user_id: i64,
    ) -> Result<()> {
        self.call(move |conn| {
            let ignored = status == "ignored";
            let n = conn.execute(
                "UPDATE vulnerability_findings SET status = ?3, ignore_reason = ?4, ignored_by = ?5
                 WHERE project_id = ?1 AND id = ?2",
                params![
                    project_id,
                    id,
                    status,
                    if ignored { reason } else { String::new() },
                    ignored.then_some(user_id)
                ],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    /// Open findings, by severity, in the SBOMs of a subject digest.
    pub async fn findings_for_digest(
        &self,
        project_id: i64,
        digest: String,
    ) -> Result<(i64, FindingCounts)> {
        self.call(move |conn| {
            let sboms: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sboms WHERE project_id = ?1 AND subject_digest = ?2",
                params![project_id, digest],
                |r| r.get(0),
            )?;
            let mut stmt = conn.prepare(
                "SELECT f.severity, COUNT(*) FROM vulnerability_findings f JOIN sboms s ON s.id = f.sbom_id
                 WHERE s.project_id = ?1 AND s.subject_digest = ?2 AND f.status = 'open' GROUP BY f.severity",
            )?;
            let mut counts = FindingCounts::default();
            for row in stmt.query_map(params![project_id, digest], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
                let (sev, n) = row?;
                counts.add(&sev, n);
            }
            Ok((sboms, counts))
        })
        .await
    }

    // ---------------------------------------------------------------------------------------------
    // Attestations

    pub async fn add_attestation(&self, a: NewAttestation) -> Result<Attestation> {
        self.call(move |conn| {
            conn.execute(
                "INSERT INTO attestations (project_id, subject_name, subject_digest, predicate_type, statement_json,
                     envelope_json, key_id, run_id, sbom_id, created_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    a.project_id,
                    a.subject_name,
                    a.subject_digest,
                    a.predicate_type,
                    a.statement.to_string(),
                    a.envelope.to_string(),
                    a.key_id,
                    a.run_id,
                    a.sbom_id,
                    a.created_by,
                    now_millis()
                ],
            )?;
            let id = conn.last_insert_rowid();
            Ok(conn.query_row(&format!("{ATTESTATION_SELECT} WHERE a.id = ?1"), [id], attestation_row)?)
        })
        .await
    }

    pub async fn attestations(
        &self,
        project_id: i64,
        digest: Option<String>,
        run_id: Option<i64>,
    ) -> Result<Vec<Attestation>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "{ATTESTATION_SELECT} WHERE a.project_id = ?1 AND (?2 IS NULL OR a.subject_digest = ?2)
                 AND (?3 IS NULL OR a.run_id = ?3) ORDER BY a.id DESC LIMIT 500"
            ))?;
            let rows = stmt.query_map(params![project_id, digest, run_id], attestation_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn attestation(&self, project_id: i64, id: i64) -> Result<Attestation> {
        self.call(move |conn| {
            conn.query_row(
                &format!("{ATTESTATION_SELECT} WHERE a.project_id = ?1 AND a.id = ?2"),
                params![project_id, id],
                attestation_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    /// Whether a run already has provenance for a digest, so it is not signed twice.
    pub async fn has_run_attestation(
        &self,
        run_id: i64,
        digest: String,
        predicate_type: String,
    ) -> Result<bool> {
        self.call(move |conn| {
            Ok(conn
                .query_row(
                    "SELECT 1 FROM attestations WHERE run_id = ?1 AND subject_digest = ?2 AND predicate_type = ?3",
                    params![run_id, digest, predicate_type],
                    |_| Ok(()),
                )
                .optional()?
                .is_some())
        })
        .await
    }
}
