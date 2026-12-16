//! Store operations for Phase 29: internal developer portal (service catalog, dependencies,
//! golden-path templates, self-service workflows, scorecards, onboarding, and DX analytics).

use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Result, Store, StoreError, now_millis};
use crate::portal::{EntityCheckFacts, ScorecardRuleInput, evaluate_scorecard};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogEntity {
    pub id: i64,
    pub project_id: i64,
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub description: String,
    pub owner_team: String,
    pub owner_user_id: Option<i64>,
    pub lifecycle: String,
    pub tier: String,
    pub repo_id: Option<i64>,
    pub endpoint_url: String,
    pub docs_markdown: String,
    pub tags: Value,
    pub links: Value,
    pub metadata: Value,
    pub health_status: String,
    pub created_at: i64,
    pub updated_at: i64,
}

pub struct NewCatalogEntity {
    pub project_id: i64,
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub description: String,
    pub owner_team: String,
    pub owner_user_id: Option<i64>,
    pub lifecycle: String,
    pub tier: String,
    pub repo_id: Option<i64>,
    pub endpoint_url: String,
    pub docs_markdown: String,
    pub tags: Value,
    pub links: Value,
    pub metadata: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogDependency {
    pub id: i64,
    pub project_id: i64,
    pub source_entity_id: i64,
    pub target_entity_id: i64,
    pub relation: String,
    pub notes: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortalTemplate {
    pub id: i64,
    pub project_id: i64,
    pub slug: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub is_golden_path: bool,
    pub parameters: Value,
    pub blueprint: Value,
    pub created_by: Option<i64>,
    pub created_at: i64,
}

pub struct NewPortalTemplate {
    pub project_id: i64,
    pub slug: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub is_golden_path: bool,
    pub parameters: Value,
    pub blueprint: Value,
    pub created_by: Option<i64>,
}

pub struct NewPortalWorkflowRun {
    pub project_id: i64,
    pub template_id: i64,
    pub entity_id: Option<i64>,
    pub kind: String,
    pub params: Value,
    pub output: Value,
    pub duration_ms: i64,
    pub triggered_by: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortalWorkflowRun {
    pub id: i64,
    pub project_id: i64,
    pub template_id: i64,
    pub entity_id: Option<i64>,
    pub kind: String,
    pub params: Value,
    pub status: String,
    pub output: Value,
    pub duration_ms: i64,
    pub triggered_by: Option<i64>,
    pub created_at: i64,
    pub finished_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScorecardRule {
    pub id: i64,
    pub project_id: i64,
    pub name: String,
    pub category: String,
    pub check_kind: String,
    pub weight: i64,
    pub required: bool,
    pub enabled: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScorecardEvalRecord {
    pub id: i64,
    pub project_id: i64,
    pub entity_id: i64,
    pub score_pct: f64,
    pub level: String,
    pub standards_passed: bool,
    pub results: Value,
    pub evaluated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OnboardingTask {
    pub id: i64,
    pub project_id: i64,
    pub user_id: Option<i64>,
    pub title: String,
    pub category: String,
    pub description: String,
    pub completed: bool,
    pub completed_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortalAnalytics {
    pub total_entities: i64,
    pub tier1_entities: i64,
    pub dependencies_count: i64,
    pub golden_path_templates: i64,
    pub self_service_runs: i64,
    pub avg_workflow_duration_ms: i64,
    pub avg_scorecard_pct: f64,
    pub standards_compliance_pct: f64,
    pub onboarding_completed: i64,
    pub onboarding_total: i64,
}

fn entity_row(r: &Row) -> rusqlite::Result<CatalogEntity> {
    let tags_s: String = r.get(13)?;
    let links_s: String = r.get(14)?;
    let meta_s: String = r.get(15)?;
    Ok(CatalogEntity {
        id: r.get(0)?,
        project_id: r.get(1)?,
        slug: r.get(2)?,
        name: r.get(3)?,
        kind: r.get(4)?,
        description: r.get(5)?,
        owner_team: r.get(6)?,
        owner_user_id: r.get(7)?,
        lifecycle: r.get(8)?,
        tier: r.get(9)?,
        repo_id: r.get(10)?,
        endpoint_url: r.get(11)?,
        docs_markdown: r.get(12)?,
        tags: serde_json::from_str(&tags_s).unwrap_or_else(|_| json!([])),
        links: serde_json::from_str(&links_s).unwrap_or_else(|_| json!([])),
        metadata: serde_json::from_str(&meta_s).unwrap_or_else(|_| json!({})),
        health_status: r.get(16)?,
        created_at: r.get(17)?,
        updated_at: r.get(18)?,
    })
}

fn tpl_row(r: &Row) -> rusqlite::Result<PortalTemplate> {
    let ps: String = r.get(7)?;
    let bs: String = r.get(8)?;
    Ok(PortalTemplate {
        id: r.get(0)?,
        project_id: r.get(1)?,
        slug: r.get(2)?,
        name: r.get(3)?,
        category: r.get(4)?,
        description: r.get(5)?,
        is_golden_path: r.get::<_, i64>(6)? != 0,
        parameters: serde_json::from_str(&ps).unwrap_or_else(|_| json!([])),
        blueprint: serde_json::from_str(&bs).unwrap_or_else(|_| json!({})),
        created_by: r.get(9)?,
        created_at: r.get(10)?,
    })
}

fn wf_row(r: &Row) -> rusqlite::Result<PortalWorkflowRun> {
    let ps: String = r.get(5)?;
    let os: String = r.get(7)?;
    Ok(PortalWorkflowRun {
        id: r.get(0)?,
        project_id: r.get(1)?,
        template_id: r.get(2)?,
        entity_id: r.get(3)?,
        kind: r.get(4)?,
        params: serde_json::from_str(&ps).unwrap_or_else(|_| json!({})),
        status: r.get(6)?,
        output: serde_json::from_str(&os).unwrap_or_else(|_| json!({})),
        duration_ms: r.get(8)?,
        triggered_by: r.get(9)?,
        created_at: r.get(10)?,
        finished_at: r.get(11)?,
    })
}

const ENT_COLS: &str = "id, project_id, slug, name, kind, description, owner_team, owner_user_id, lifecycle, tier, repo_id, endpoint_url, docs_markdown, tags_json, links_json, metadata_json, health_status, created_at, updated_at";

impl Store {
    pub async fn create_catalog_entity(&self, input: NewCatalogEntity) -> Result<CatalogEntity> {
        self.call(move |conn| {
            let now = now_millis();
            let ts = serde_json::to_string(&input.tags).unwrap_or_else(|_| "[]".into());
            let ls = serde_json::to_string(&input.links).unwrap_or_else(|_| "[]".into());
            let ms = serde_json::to_string(&input.metadata).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO catalog_entities (project_id, slug, name, kind, description, owner_team, owner_user_id, lifecycle, tier, repo_id, endpoint_url, docs_markdown, tags_json, links_json, metadata_json, health_status, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, 'healthy', ?16, ?16)",
                params![
                    input.project_id,
                    input.slug,
                    input.name,
                    input.kind,
                    input.description,
                    input.owner_team,
                    input.owner_user_id,
                    input.lifecycle,
                    input.tier,
                    input.repo_id,
                    input.endpoint_url,
                    input.docs_markdown,
                    ts,
                    ls,
                    ms,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                &format!("SELECT {ENT_COLS} FROM catalog_entities WHERE id = ?1"),
                [id],
                entity_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_catalog_entities(
        &self,
        project_id: i64,
        kind: Option<String>,
        tier: Option<String>,
        owner_team: Option<String>,
        search: Option<String>,
    ) -> Result<Vec<CatalogEntity>> {
        self.call(move |conn| {
            let like = search.map(|s| format!("%{s}%"));
            let mut stmt = conn.prepare(&format!(
                "SELECT {ENT_COLS} FROM catalog_entities
                 WHERE project_id = ?1
                   AND (?2 IS NULL OR kind = ?2)
                   AND (?3 IS NULL OR tier = ?3)
                   AND (?4 IS NULL OR owner_team = ?4)
                   AND (?5 IS NULL OR name LIKE ?5 OR slug LIKE ?5 OR tags_json LIKE ?5)
                 ORDER BY id DESC"
            ))?;
            let rows = stmt.query_map(
                params![project_id, kind, tier, owner_team, like],
                entity_row,
            )?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_catalog_entity(&self, project_id: i64, id: i64) -> Result<CatalogEntity> {
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "SELECT {ENT_COLS} FROM catalog_entities WHERE project_id = ?1 AND id = ?2"
                ),
                params![project_id, id],
                entity_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn update_catalog_entity_docs(
        &self,
        project_id: i64,
        id: i64,
        docs_markdown: String,
    ) -> Result<CatalogEntity> {
        self.call(move |conn| {
            let now = now_millis();
            let changed = conn.execute(
                "UPDATE catalog_entities SET docs_markdown = ?1, updated_at = ?2 WHERE project_id = ?3 AND id = ?4",
                params![docs_markdown, now, project_id, id],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound);
            }
            conn.query_row(
                &format!("SELECT {ENT_COLS} FROM catalog_entities WHERE id = ?1"),
                [id],
                entity_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn delete_catalog_entity(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let changed = conn.execute(
                "DELETE FROM catalog_entities WHERE project_id = ?1 AND id = ?2",
                params![project_id, id],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    pub async fn add_catalog_dependency(
        &self,
        project_id: i64,
        source_entity_id: i64,
        target_entity_id: i64,
        relation: String,
        notes: String,
    ) -> Result<CatalogDependency> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO catalog_dependencies (project_id, source_entity_id, target_entity_id, relation, notes, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    project_id,
                    source_entity_id,
                    target_entity_id,
                    relation,
                    notes,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, source_entity_id, target_entity_id, relation, notes, created_at
                 FROM catalog_dependencies WHERE id = ?1",
                [id],
                |r| {
                    Ok(CatalogDependency {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        source_entity_id: r.get(2)?,
                        target_entity_id: r.get(3)?,
                        relation: r.get(4)?,
                        notes: r.get(5)?,
                        created_at: r.get(6)?,
                    })
                },
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_catalog_dependencies(
        &self,
        project_id: i64,
    ) -> Result<Vec<CatalogDependency>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, source_entity_id, target_entity_id, relation, notes, created_at
                 FROM catalog_dependencies WHERE project_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([project_id], |r| {
                Ok(CatalogDependency {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    source_entity_id: r.get(2)?,
                    target_entity_id: r.get(3)?,
                    relation: r.get(4)?,
                    notes: r.get(5)?,
                    created_at: r.get(6)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn create_portal_template(&self, input: NewPortalTemplate) -> Result<PortalTemplate> {
        self.call(move |conn| {
            let now = now_millis();
            let ps = serde_json::to_string(&input.parameters).unwrap_or_else(|_| "[]".into());
            let bs = serde_json::to_string(&input.blueprint).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO portal_templates (project_id, slug, name, category, description, is_golden_path, parameters_json, blueprint_json, created_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    input.project_id,
                    input.slug,
                    input.name,
                    input.category,
                    input.description,
                    i64::from(input.is_golden_path),
                    ps,
                    bs,
                    input.created_by,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, slug, name, category, description, is_golden_path, parameters_json, blueprint_json, created_by, created_at
                 FROM portal_templates WHERE id = ?1",
                [id],
                tpl_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_portal_templates(&self, project_id: i64) -> Result<Vec<PortalTemplate>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, slug, name, category, description, is_golden_path, parameters_json, blueprint_json, created_by, created_at
                 FROM portal_templates WHERE project_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([project_id], tpl_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_portal_template(&self, project_id: i64, id: i64) -> Result<PortalTemplate> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, slug, name, category, description, is_golden_path, parameters_json, blueprint_json, created_by, created_at
                 FROM portal_templates WHERE project_id = ?1 AND id = ?2",
                params![project_id, id],
                tpl_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn record_portal_workflow(
        &self,
        input: NewPortalWorkflowRun,
    ) -> Result<PortalWorkflowRun> {
        self.call(move |conn| {
            let now = now_millis();
            let ps = serde_json::to_string(&input.params).unwrap_or_else(|_| "{}".into());
            let os = serde_json::to_string(&input.output).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO portal_workflow_runs (project_id, template_id, entity_id, kind, params_json, status, output_json, duration_ms, triggered_by, created_at, finished_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'completed', ?6, ?7, ?8, ?9, ?9)",
                params![
                    input.project_id,
                    input.template_id,
                    input.entity_id,
                    input.kind,
                    ps,
                    os,
                    input.duration_ms.max(1),
                    input.triggered_by,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, template_id, entity_id, kind, params_json, status, output_json, duration_ms, triggered_by, created_at, finished_at
                 FROM portal_workflow_runs WHERE id = ?1",
                [id],
                wf_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_portal_workflows(&self, project_id: i64) -> Result<Vec<PortalWorkflowRun>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, template_id, entity_id, kind, params_json, status, output_json, duration_ms, triggered_by, created_at, finished_at
                 FROM portal_workflow_runs WHERE project_id = ?1 ORDER BY id DESC LIMIT 100",
            )?;
            let rows = stmt.query_map([project_id], wf_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn create_scorecard_rule(
        &self,
        project_id: i64,
        name: String,
        category: String,
        check_kind: String,
        weight: i64,
        required: bool,
    ) -> Result<ScorecardRule> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO portal_scorecard_rules (project_id, name, category, check_kind, weight, required, enabled, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7)",
                params![
                    project_id,
                    name,
                    category,
                    check_kind,
                    weight.max(1),
                    i64::from(required),
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, name, category, check_kind, weight, required, enabled, created_at
                 FROM portal_scorecard_rules WHERE id = ?1",
                [id],
                |r| {
                    Ok(ScorecardRule {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        name: r.get(2)?,
                        category: r.get(3)?,
                        check_kind: r.get(4)?,
                        weight: r.get(5)?,
                        required: r.get::<_, i64>(6)? != 0,
                        enabled: r.get::<_, i64>(7)? != 0,
                        created_at: r.get(8)?,
                    })
                },
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_scorecard_rules(&self, project_id: i64) -> Result<Vec<ScorecardRule>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, name, category, check_kind, weight, required, enabled, created_at
                 FROM portal_scorecard_rules WHERE project_id = ?1 ORDER BY id ASC",
            )?;
            let rows = stmt.query_map([project_id], |r| {
                Ok(ScorecardRule {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    name: r.get(2)?,
                    category: r.get(3)?,
                    check_kind: r.get(4)?,
                    weight: r.get(5)?,
                    required: r.get::<_, i64>(6)? != 0,
                    enabled: r.get::<_, i64>(7)? != 0,
                    created_at: r.get(8)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn evaluate_entity_scorecard(
        &self,
        project_id: i64,
        entity_id: i64,
    ) -> Result<ScorecardEvalRecord> {
        self.call(move |conn| {
            let ent = conn
                .query_row(
                    &format!(
                        "SELECT {ENT_COLS} FROM catalog_entities WHERE project_id = ?1 AND id = ?2"
                    ),
                    params![project_id, entity_id],
                    entity_row,
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;

            let mut rules = Vec::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT name, category, check_kind, weight, required
                     FROM portal_scorecard_rules WHERE project_id = ?1 AND enabled = 1 ORDER BY id",
                )?;
                let rows = stmt.query_map([project_id], |r| {
                    Ok(ScorecardRuleInput {
                        name: r.get(0)?,
                        category: r.get(1)?,
                        check_kind: r.get(2)?,
                        weight: r.get(3)?,
                        required: r.get::<_, i64>(4)? != 0,
                    })
                })?;
                for row in rows.flatten() {
                    rules.push(row);
                }
            }
            if rules.is_empty() {
                rules = vec![
                    ScorecardRuleInput {
                        name: "Owner team assigned".into(),
                        category: "governance".into(),
                        check_kind: "has_owner".into(),
                        weight: 25,
                        required: true,
                    },
                    ScorecardRuleInput {
                        name: "Documentation present".into(),
                        category: "docs".into(),
                        check_kind: "has_docs".into(),
                        weight: 25,
                        required: true,
                    },
                    ScorecardRuleInput {
                        name: "SLO registered".into(),
                        category: "reliability".into(),
                        check_kind: "tier1_slo".into(),
                        weight: 25,
                        required: false,
                    },
                    ScorecardRuleInput {
                        name: "No critical/high security findings".into(),
                        category: "security".into(),
                        check_kind: "security_clean".into(),
                        weight: 25,
                        required: true,
                    },
                ];
            }

            let slo_count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM obs_slos WHERE project_id = ?1 AND (service = ?2 OR service = ?3)",
                    params![project_id, ent.slug, ent.name],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let vuln_count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM security_findings WHERE project_id = ?1 AND status = 'open' AND severity IN ('critical', 'high')",
                    [project_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);

            let eval = evaluate_scorecard(
                &EntityCheckFacts {
                    has_owner: !ent.owner_team.trim().is_empty() || ent.owner_user_id.is_some(),
                    has_docs: !ent.docs_markdown.trim().is_empty(),
                    has_endpoint: !ent.endpoint_url.trim().is_empty(),
                    has_repo: ent.repo_id.is_some(),
                    has_slo: slo_count > 0,
                    open_critical_or_high_vulns: vuln_count,
                },
                &rules,
            );
            let now = now_millis();
            let res_s = serde_json::to_string(&eval.results).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO portal_scorecard_evals (project_id, entity_id, score_pct, level, standards_passed, results_json, evaluated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    project_id,
                    entity_id,
                    eval.score_pct,
                    eval.level,
                    i64::from(eval.standards_passed),
                    res_s,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, entity_id, score_pct, level, standards_passed, results_json, evaluated_at
                 FROM portal_scorecard_evals WHERE id = ?1",
                [id],
                |r| {
                    let rs: String = r.get(6)?;
                    Ok(ScorecardEvalRecord {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        entity_id: r.get(2)?,
                        score_pct: r.get(3)?,
                        level: r.get(4)?,
                        standards_passed: r.get::<_, i64>(5)? != 0,
                        results: serde_json::from_str(&rs).unwrap_or_else(|_| json!([])),
                        evaluated_at: r.get(7)?,
                    })
                },
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn create_onboarding_task(
        &self,
        project_id: i64,
        user_id: Option<i64>,
        title: String,
        category: String,
        description: String,
    ) -> Result<OnboardingTask> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO portal_onboarding_tasks (project_id, user_id, title, category, description, completed, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
                params![project_id, user_id, title, category, description, now],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, user_id, title, category, description, completed, completed_at, created_at
                 FROM portal_onboarding_tasks WHERE id = ?1",
                [id],
                |r| {
                    Ok(OnboardingTask {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        user_id: r.get(2)?,
                        title: r.get(3)?,
                        category: r.get(4)?,
                        description: r.get(5)?,
                        completed: r.get::<_, i64>(6)? != 0,
                        completed_at: r.get(7)?,
                        created_at: r.get(8)?,
                    })
                },
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_onboarding_tasks(&self, project_id: i64) -> Result<Vec<OnboardingTask>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, user_id, title, category, description, completed, completed_at, created_at
                 FROM portal_onboarding_tasks WHERE project_id = ?1 ORDER BY id ASC",
            )?;
            let rows = stmt.query_map([project_id], |r| {
                Ok(OnboardingTask {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    user_id: r.get(2)?,
                    title: r.get(3)?,
                    category: r.get(4)?,
                    description: r.get(5)?,
                    completed: r.get::<_, i64>(6)? != 0,
                    completed_at: r.get(7)?,
                    created_at: r.get(8)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn complete_onboarding_task(
        &self,
        project_id: i64,
        id: i64,
        completed: bool,
    ) -> Result<OnboardingTask> {
        self.call(move |conn| {
            let now = if completed { Some(now_millis()) } else { None };
            let changed = conn.execute(
                "UPDATE portal_onboarding_tasks SET completed = ?1, completed_at = ?2 WHERE project_id = ?3 AND id = ?4",
                params![i64::from(completed), now, project_id, id],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound);
            }
            conn.query_row(
                "SELECT id, project_id, user_id, title, category, description, completed, completed_at, created_at
                 FROM portal_onboarding_tasks WHERE id = ?1",
                [id],
                |r| {
                    Ok(OnboardingTask {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        user_id: r.get(2)?,
                        title: r.get(3)?,
                        category: r.get(4)?,
                        description: r.get(5)?,
                        completed: r.get::<_, i64>(6)? != 0,
                        completed_at: r.get(7)?,
                        created_at: r.get(8)?,
                    })
                },
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn portal_analytics(&self, project_id: i64) -> Result<PortalAnalytics> {
        self.call(move |conn| {
            let total_entities: i64 = conn.query_row(
                "SELECT COUNT(*) FROM catalog_entities WHERE project_id = ?1",
                [project_id],
                |r| r.get(0),
            )?;
            let tier1_entities: i64 = conn.query_row(
                "SELECT COUNT(*) FROM catalog_entities WHERE project_id = ?1 AND tier = 'tier-1'",
                [project_id],
                |r| r.get(0),
            )?;
            let dependencies_count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM catalog_dependencies WHERE project_id = ?1",
                [project_id],
                |r| r.get(0),
            )?;
            let golden_path_templates: i64 = conn.query_row(
                "SELECT COUNT(*) FROM portal_templates WHERE project_id = ?1 AND is_golden_path = 1",
                [project_id],
                |r| r.get(0),
            )?;
            let self_service_runs: i64 = conn.query_row(
                "SELECT COUNT(*) FROM portal_workflow_runs WHERE project_id = ?1",
                [project_id],
                |r| r.get(0),
            )?;
            let avg_workflow_duration_ms: i64 = conn
                .query_row(
                    "SELECT CAST(COALESCE(AVG(duration_ms), 0) AS INTEGER) FROM portal_workflow_runs WHERE project_id = ?1",
                    [project_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let eval_stats: (f64, i64, i64) = conn
                .query_row(
                    "SELECT COALESCE(AVG(score_pct), 100.0), COUNT(*), COALESCE(SUM(standards_passed), 0)
                     FROM (
                       SELECT e1.score_pct, e1.standards_passed
                       FROM portal_scorecard_evals e1
                       WHERE e1.project_id = ?1
                         AND e1.id = (SELECT MAX(e2.id) FROM portal_scorecard_evals e2 WHERE e2.entity_id = e1.entity_id)
                     )",
                    [project_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap_or((100.0, 0, 0));
            let standards_compliance_pct = if eval_stats.1 > 0 {
                ((eval_stats.2 as f64 / eval_stats.1 as f64) * 10000.0).round() / 100.0
            } else {
                100.0
            };
            let onboarding_total: i64 = conn.query_row(
                "SELECT COUNT(*) FROM portal_onboarding_tasks WHERE project_id = ?1",
                [project_id],
                |r| r.get(0),
            )?;
            let onboarding_completed: i64 = conn.query_row(
                "SELECT COUNT(*) FROM portal_onboarding_tasks WHERE project_id = ?1 AND completed = 1",
                [project_id],
                |r| r.get(0),
            )?;
            Ok(PortalAnalytics {
                total_entities,
                tier1_entities,
                dependencies_count,
                golden_path_templates,
                self_service_runs,
                avg_workflow_duration_ms,
                avg_scorecard_pct: (eval_stats.0 * 100.0).round() / 100.0,
                standards_compliance_pct,
                onboarding_completed,
                onboarding_total,
            })
        })
        .await
    }
}
