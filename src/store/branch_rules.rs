//! Branch protection rules.

use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use super::{Result, Store, StoreError, conflict, now_millis};

/// The settings of a rule, as people edit them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BranchRuleSettings {
    pub pattern: String,
    pub require_pull_request: bool,
    pub required_approvals: u32,
    pub dismiss_stale_approvals: bool,
    pub require_pipeline: bool,
    pub block_force_push: bool,
    pub block_deletion: bool,
    pub admins_bypass: bool,
    /// Each changed file needs an approval from one of its code owners.
    #[serde(default)]
    pub require_code_owner_review: bool,
    /// Pushed commits must carry a verified signature.
    #[serde(default)]
    pub require_signed_commits: bool,
    /// Pull requests merge only through the merge queue.
    #[serde(default)]
    pub require_merge_queue: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BranchRule {
    pub id: i64,
    #[serde(flatten)]
    pub settings: BranchRuleSettings,
    pub created_at: i64,
    pub updated_at: i64,
}

const RULE_COLUMNS: &str = "id, pattern, require_pull_request, required_approvals,
    dismiss_stale_approvals, require_pipeline, block_force_push, block_deletion, admins_bypass,
    created_at, updated_at, require_code_owner_review, require_signed_commits, require_merge_queue";

fn rule_row(r: &Row) -> rusqlite::Result<BranchRule> {
    Ok(BranchRule {
        id: r.get(0)?,
        settings: BranchRuleSettings {
            pattern: r.get(1)?,
            require_pull_request: r.get(2)?,
            required_approvals: r.get(3)?,
            dismiss_stale_approvals: r.get(4)?,
            require_pipeline: r.get(5)?,
            block_force_push: r.get(6)?,
            block_deletion: r.get(7)?,
            admins_bypass: r.get(8)?,
            require_code_owner_review: r.get(11)?,
            require_signed_commits: r.get(12)?,
            require_merge_queue: r.get(13)?,
        },
        created_at: r.get(9)?,
        updated_at: r.get(10)?,
    })
}

impl Store {
    pub async fn branch_rules(&self, repo_id: i64) -> Result<Vec<BranchRule>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {RULE_COLUMNS} FROM branch_rules WHERE repo_id = ?1 ORDER BY pattern"
            ))?;
            let rows = stmt.query_map([repo_id], rule_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn create_branch_rule(
        &self,
        repo_id: i64,
        s: BranchRuleSettings,
    ) -> Result<BranchRule> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO branch_rules (repo_id, pattern, require_pull_request, required_approvals,
                    dismiss_stale_approvals, require_pipeline, block_force_push, block_deletion,
                    admins_bypass, created_at, updated_at, require_code_owner_review,
                    require_signed_commits, require_merge_queue)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, ?11, ?12, ?13)",
                params![
                    repo_id,
                    s.pattern,
                    s.require_pull_request,
                    s.required_approvals,
                    s.dismiss_stale_approvals,
                    s.require_pipeline,
                    s.block_force_push,
                    s.block_deletion,
                    s.admins_bypass,
                    now,
                    s.require_code_owner_review,
                    s.require_signed_commits,
                    s.require_merge_queue
                ],
            )
            .map_err(conflict)?;
            Ok(BranchRule {
                id: conn.last_insert_rowid(),
                settings: s,
                created_at: now,
                updated_at: now,
            })
        })
        .await
    }

    pub async fn update_branch_rule(
        &self,
        repo_id: i64,
        id: i64,
        s: BranchRuleSettings,
    ) -> Result<BranchRule> {
        self.call(move |conn| {
            let n = conn
                .execute(
                    "UPDATE branch_rules SET pattern = ?3, require_pull_request = ?4,
                        required_approvals = ?5, dismiss_stale_approvals = ?6, require_pipeline = ?7,
                        block_force_push = ?8, block_deletion = ?9, admins_bypass = ?10, updated_at = ?11,
                        require_code_owner_review = ?12, require_signed_commits = ?13,
                        require_merge_queue = ?14
                     WHERE repo_id = ?1 AND id = ?2",
                    params![
                        repo_id,
                        id,
                        s.pattern,
                        s.require_pull_request,
                        s.required_approvals,
                        s.dismiss_stale_approvals,
                        s.require_pipeline,
                        s.block_force_push,
                        s.block_deletion,
                        s.admins_bypass,
                        now_millis(),
                        s.require_code_owner_review,
                        s.require_signed_commits,
                        s.require_merge_queue
                    ],
                )
                .map_err(conflict)?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            conn.query_row(
                &format!("SELECT {RULE_COLUMNS} FROM branch_rules WHERE id = ?1"),
                [id],
                rule_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn delete_branch_rule(&self, repo_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            match conn.execute(
                "DELETE FROM branch_rules WHERE repo_id = ?1 AND id = ?2",
                params![repo_id, id],
            )? {
                0 => Err(StoreError::NotFound),
                _ => Ok(()),
            }
        })
        .await
    }
}
