//! OpenPGP keys, the signing-key registry, and merge queues.

use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;

use super::{Result, Store, StoreError, USER_COLUMNS, User, conflict, now_millis, user_row};

// ---------------------------------------------------------------------------------------------
// Signing keys

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GpgKey {
    pub id: i64,
    pub fingerprint: String,
    pub emails: Vec<String>,
    pub created_at: i64,
}

fn gpg_row(r: &Row) -> rusqlite::Result<GpgKey> {
    let emails: String = r.get(2)?;
    Ok(GpgKey {
        id: r.get(0)?,
        fingerprint: r.get(1)?,
        emails: emails
            .split(',')
            .filter(|e| !e.is_empty())
            .map(str::to_string)
            .collect(),
        created_at: r.get(3)?,
    })
}

/// Every key that may sign commits, with its owner's e-mail address.
pub struct SigningKeys {
    /// (owner e-mail, "algorithm base64")
    pub ssh: Vec<(String, String)>,
    /// (primary fingerprint, owner e-mail)
    pub gpg: Vec<(String, String)>,
}

impl Store {
    pub async fn add_gpg_key(
        &self,
        user_id: i64,
        fingerprint: String,
        emails: Vec<String>,
        armored: String,
    ) -> Result<GpgKey> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO gpg_keys (user_id, fingerprint, emails, armored, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![user_id, fingerprint, emails.join(","), armored, now],
            )
            .map_err(conflict)?;
            Ok(GpgKey {
                id: conn.last_insert_rowid(),
                fingerprint,
                emails,
                created_at: now,
            })
        })
        .await
    }

    pub async fn gpg_keys(&self, user_id: i64) -> Result<Vec<GpgKey>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, fingerprint, emails, created_at FROM gpg_keys WHERE user_id = ?1 ORDER BY id",
            )?;
            let rows = stmt.query_map([user_id], gpg_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Deletes a key, returning its fingerprint.
    pub async fn delete_gpg_key(&self, user_id: i64, id: i64) -> Result<String> {
        self.call(move |conn| {
            let fpr: String = conn
                .query_row(
                    "DELETE FROM gpg_keys WHERE id = ?1 AND user_id = ?2 RETURNING fingerprint",
                    params![id, user_id],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;
            Ok(fpr)
        })
        .await
    }

    pub async fn signing_keys(&self) -> Result<SigningKeys> {
        self.call(|conn| {
            let mut stmt = conn.prepare(
                "SELECT u.email, k.public_key FROM ssh_keys k JOIN users u ON u.id = k.user_id ORDER BY k.id",
            )?;
            let ssh = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let mut stmt = conn.prepare(
                "SELECT k.fingerprint, u.email FROM gpg_keys k JOIN users u ON u.id = k.user_id ORDER BY k.id",
            )?;
            let gpg = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            Ok(SigningKeys { ssh, gpg })
        })
        .await
    }

    /// Every stored OpenPGP key's armored text, to rebuild the keyring.
    pub async fn all_gpg_armored(&self) -> Result<Vec<String>> {
        self.call(|conn| {
            let mut stmt = conn.prepare("SELECT armored FROM gpg_keys ORDER BY id")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn user_by_id(&self, id: i64) -> Result<User> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {USER_COLUMNS} FROM users u WHERE u.id = ?1"),
                [id],
                user_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn user_by_email(&self, email: String) -> Result<User> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {USER_COLUMNS} FROM users u WHERE u.email = ?1"),
                [email],
                user_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    /// The owner of an OpenPGP key, by primary fingerprint.
    pub async fn gpg_key_owner(&self, fingerprint: String) -> Result<User> {
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "SELECT {USER_COLUMNS} FROM gpg_keys k JOIN users u ON u.id = k.user_id
                     WHERE k.fingerprint = ?1"
                ),
                [fingerprint.to_uppercase()],
                user_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }
}

// ---------------------------------------------------------------------------------------------
// Merge queue

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum QueueStatus {
    /// Waiting for its turn, or to be (re)built.
    Waiting,
    /// Merged onto the branch's tip, with the pipeline running on the result.
    Testing,
    /// Removed from the line: its merge or pipeline failed. Kept so people can see why.
    Failed,
}

impl QueueStatus {
    fn parse(s: &str) -> Self {
        match s {
            "testing" => Self::Testing,
            "failed" => Self::Failed,
            _ => Self::Waiting,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QueueEntry {
    pub id: i64,
    #[serde(skip)]
    pub repo_id: i64,
    #[serde(skip)]
    pub pr_id: i64,
    pub pr_number: i64,
    pub pr_title: String,
    pub target_branch: String,
    pub method: String,
    pub enqueued_by: String,
    #[serde(skip)]
    pub enqueued_by_id: i64,
    pub status: QueueStatus,
    pub base_sha: Option<String>,
    pub head_sha: Option<String>,
    pub merge_sha: Option<String>,
    #[serde(skip)]
    pub run_id: Option<i64>,
    /// The number of the run testing this entry.
    pub run_number: Option<i64>,
    pub error: Option<String>,
    pub enqueued_at: i64,
    pub updated_at: i64,
}

const QUEUE_SELECT: &str = "SELECT q.id, q.repo_id, q.pr_id, p.number, p.title, q.target_branch, q.method,
        u.username, q.enqueued_by, q.status, q.base_sha, q.head_sha, q.merge_sha, q.run_id, r.number,
        q.error, q.enqueued_at, q.updated_at
   FROM merge_queue q
   JOIN pull_requests p ON p.id = q.pr_id
   JOIN users u ON u.id = q.enqueued_by
   LEFT JOIN pipeline_runs r ON r.id = q.run_id";

fn queue_row(r: &Row) -> rusqlite::Result<QueueEntry> {
    Ok(QueueEntry {
        id: r.get(0)?,
        repo_id: r.get(1)?,
        pr_id: r.get(2)?,
        pr_number: r.get(3)?,
        pr_title: r.get(4)?,
        target_branch: r.get(5)?,
        method: r.get(6)?,
        enqueued_by: r.get(7)?,
        enqueued_by_id: r.get(8)?,
        status: QueueStatus::parse(&r.get::<_, String>(9)?),
        base_sha: r.get(10)?,
        head_sha: r.get(11)?,
        merge_sha: r.get(12)?,
        run_id: r.get(13)?,
        run_number: r.get(14)?,
        error: r.get(15)?,
        enqueued_at: r.get(16)?,
        updated_at: r.get(17)?,
    })
}

/// What a queue entry's test looks like once built.
pub struct QueueTest {
    pub base_sha: String,
    pub head_sha: String,
    pub merge_sha: String,
    pub run_id: Option<i64>,
}

impl Store {
    /// Adds a pull request to the end of its target branch's queue. A failed entry for it is
    /// replaced; one still in line is a conflict.
    pub async fn enqueue(
        &self,
        repo_id: i64,
        pr_id: i64,
        target_branch: String,
        method: String,
        user_id: i64,
    ) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "DELETE FROM merge_queue WHERE pr_id = ?1 AND status = 'failed'",
                [pr_id],
            )?;
            let now = now_millis();
            tx.execute(
                "INSERT INTO merge_queue (repo_id, pr_id, target_branch, method, enqueued_by, status,
                    enqueued_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'waiting', ?6, ?6)",
                params![repo_id, pr_id, target_branch, method, user_id, now],
            )
            .map_err(conflict)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// The queue entries of a repository: those in line first, oldest first, then failed ones.
    pub async fn queue(&self, repo_id: i64) -> Result<Vec<QueueEntry>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "{QUEUE_SELECT} WHERE q.repo_id = ?1 ORDER BY q.status = 'failed', q.id"
            ))?;
            let rows = stmt.query_map([repo_id], queue_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn queue_entry_for(&self, pr_id: i64) -> Result<Option<QueueEntry>> {
        self.call(move |conn| {
            Ok(conn
                .query_row(
                    &format!("{QUEUE_SELECT} WHERE q.pr_id = ?1"),
                    [pr_id],
                    queue_row,
                )
                .optional()?)
        })
        .await
    }

    /// Repositories with entries in line.
    pub async fn queued_repos(&self) -> Result<Vec<i64>> {
        self.call(|conn| {
            let mut stmt =
                conn.prepare("SELECT DISTINCT repo_id FROM merge_queue WHERE status != 'failed'")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Records that an entry is being tested. Fails with Conflict if the entry changed.
    pub async fn start_queue_test(&self, id: i64, test: QueueTest) -> Result<()> {
        self.call(move |conn| {
            match conn.execute(
                "UPDATE merge_queue SET status = 'testing', base_sha = ?2, head_sha = ?3, merge_sha = ?4,
                    run_id = ?5, error = NULL, updated_at = ?6
                 WHERE id = ?1 AND status = 'waiting'",
                params![id, test.base_sha, test.head_sha, test.merge_sha, test.run_id, now_millis()],
            )? {
                0 => Err(StoreError::Conflict),
                _ => Ok(()),
            }
        })
        .await
    }

    /// Puts an entry back in line to be rebuilt (the branch or pull request moved).
    pub async fn requeue(&self, id: i64) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "UPDATE merge_queue SET status = 'waiting', base_sha = NULL, head_sha = NULL,
                    merge_sha = NULL, run_id = NULL, updated_at = ?2
                 WHERE id = ?1 AND status != 'failed'",
                params![id, now_millis()],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn fail_queue_entry(&self, id: i64, error: String) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "UPDATE merge_queue SET status = 'failed', error = ?2, updated_at = ?3 WHERE id = ?1",
                params![id, error, now_millis()],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn remove_queue_entry(&self, id: i64) -> Result<()> {
        self.call(move |conn| {
            conn.execute("DELETE FROM merge_queue WHERE id = ?1", [id])?;
            Ok(())
        })
        .await
    }
}
