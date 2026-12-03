//! Pull requests and their conversation.

use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;

use super::{Result, Store, StoreError, now_millis};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PrState {
    Open,
    Closed,
    Merged,
}

impl PrState {
    fn parse(s: &str) -> Self {
        match s {
            "closed" => Self::Closed,
            "merged" => Self::Merged,
            _ => Self::Open,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::Merged => "merged",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PullRequest {
    #[serde(skip)]
    pub id: i64,
    #[serde(skip)]
    pub repo_id: i64,
    pub number: i64,
    pub title: String,
    pub body: String,
    pub source_branch: String,
    pub target_branch: String,
    pub author: String,
    #[serde(skip)]
    pub author_id: i64,
    pub state: PrState,
    pub merge_sha: Option<String>,
    #[serde(skip)]
    pub merged_base: Option<String>,
    #[serde(skip)]
    pub merged_head: Option<String>,
    pub merged_by: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub closed_at: Option<i64>,
}

const PR_SELECT: &str = "SELECT p.id, p.repo_id, p.number, p.title, p.body, p.source_branch, p.target_branch,
        a.username, p.author_id, p.state, p.merge_sha, m.username, p.created_at, p.updated_at, p.closed_at,
        p.merged_base, p.merged_head
   FROM pull_requests p
   JOIN users a ON a.id = p.author_id
   LEFT JOIN users m ON m.id = p.merged_by";

fn pr_row(r: &Row) -> rusqlite::Result<PullRequest> {
    Ok(PullRequest {
        id: r.get(0)?,
        repo_id: r.get(1)?,
        number: r.get(2)?,
        title: r.get(3)?,
        body: r.get(4)?,
        source_branch: r.get(5)?,
        target_branch: r.get(6)?,
        author: r.get(7)?,
        author_id: r.get(8)?,
        state: PrState::parse(&r.get::<_, String>(9)?),
        merge_sha: r.get(10)?,
        merged_by: r.get(11)?,
        created_at: r.get(12)?,
        updated_at: r.get(13)?,
        closed_at: r.get(14)?,
        merged_base: r.get(15)?,
        merged_head: r.get(16)?,
    })
}

/// One entry in a pull request's conversation.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PrEvent {
    pub id: i64,
    pub author: String,
    /// comment, approve, request_changes, closed, reopened or merged.
    pub kind: String,
    pub body: String,
    pub commit_sha: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    Comment,
    Approve,
    RequestChanges,
    Closed,
    Reopened,
    Merged,
}

impl EventKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Comment => "comment",
            Self::Approve => "approve",
            Self::RequestChanges => "request_changes",
            Self::Closed => "closed",
            Self::Reopened => "reopened",
            Self::Merged => "merged",
        }
    }
}

/// What a merge produced, recorded on the pull request.
#[derive(Debug, Clone)]
pub struct MergeRecord {
    pub merge_sha: String,
    pub base_sha: String,
    pub head_sha: String,
}

pub struct NewPullRequest {
    pub repo_id: i64,
    pub title: String,
    pub body: String,
    pub source_branch: String,
    pub target_branch: String,
    pub author_id: i64,
}

impl Store {
    /// Opens a pull request, numbered after the repository's highest number so far. Refuses a
    /// second open pull request for the same pair of branches.
    pub async fn create_pull_request(&self, new: NewPullRequest) -> Result<PullRequest> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let duplicate: bool = tx.query_row(
                "SELECT COUNT(*) > 0 FROM pull_requests
                  WHERE repo_id = ?1 AND source_branch = ?2 AND target_branch = ?3 AND state = 'open'",
                params![new.repo_id, new.source_branch, new.target_branch],
                |r| r.get(0),
            )?;
            if duplicate {
                return Err(StoreError::Conflict);
            }
            let number: i64 = tx.query_row(
                "SELECT COALESCE(MAX(number), 0) + 1 FROM pull_requests WHERE repo_id = ?1",
                [new.repo_id],
                |r| r.get(0),
            )?;
            let now = now_millis();
            tx.execute(
                "INSERT INTO pull_requests
                    (repo_id, number, title, body, source_branch, target_branch, author_id, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
                params![
                    new.repo_id,
                    number,
                    new.title,
                    new.body,
                    new.source_branch,
                    new.target_branch,
                    new.author_id,
                    now
                ],
            )?;
            let id = tx.last_insert_rowid();
            let pr = tx.query_row(&format!("{PR_SELECT} WHERE p.id = ?1"), [id], pr_row)?;
            tx.commit()?;
            Ok(pr)
        })
        .await
    }

    pub async fn pull_request_by_id(&self, id: i64) -> Result<PullRequest> {
        self.call(move |conn| {
            conn.query_row(&format!("{PR_SELECT} WHERE p.id = ?1"), [id], pr_row)
                .optional()?
                .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn pull_request(&self, repo_id: i64, number: i64) -> Result<PullRequest> {
        self.call(move |conn| {
            conn.query_row(
                &format!("{PR_SELECT} WHERE p.repo_id = ?1 AND p.number = ?2"),
                params![repo_id, number],
                pr_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    /// Lists a repository's pull requests, newest first; `state` of None lists all of them.
    pub async fn list_pull_requests(
        &self,
        repo_id: i64,
        state: Option<PrState>,
    ) -> Result<Vec<PullRequest>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "{PR_SELECT} WHERE p.repo_id = ?1 AND (?2 IS NULL OR p.state = ?2) ORDER BY p.number DESC LIMIT 500"
            ))?;
            let rows = stmt.query_map(params![repo_id, state.map(PrState::as_str)], pr_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn update_pull_request_text(
        &self,
        pr_id: i64,
        title: String,
        body: String,
    ) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "UPDATE pull_requests SET title = ?1, body = ?2, updated_at = ?3 WHERE id = ?4",
                params![title, body, now_millis(), pr_id],
            )?;
            Ok(())
        })
        .await
    }

    /// Moves a pull request to a new state and records who did it in the conversation. The
    /// change only applies if the pull request is still in `from`, so two people closing or
    /// merging at once cannot both succeed.
    pub async fn set_pull_request_state(
        &self,
        pr_id: i64,
        from: PrState,
        to: PrState,
        actor_id: i64,
        merge: Option<MergeRecord>,
    ) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            let closed_at = (to != PrState::Open).then_some(now);
            let merged_by = (to == PrState::Merged).then_some(actor_id);
            let merge_sha = merge.as_ref().map(|m| m.merge_sha.clone());
            let n = tx.execute(
                "UPDATE pull_requests
                    SET state = ?1, updated_at = ?2, closed_at = ?3, merged_by = ?4, merge_sha = ?5,
                        merged_base = ?6, merged_head = ?7
                  WHERE id = ?8 AND state = ?9",
                params![
                    to.as_str(),
                    now,
                    closed_at,
                    merged_by,
                    merge_sha,
                    merge.as_ref().map(|m| m.base_sha.clone()),
                    merge.as_ref().map(|m| m.head_sha.clone()),
                    pr_id,
                    from.as_str()
                ],
            )?;
            if n == 0 {
                return Err(StoreError::Conflict);
            }
            let kind = match to {
                PrState::Open => EventKind::Reopened,
                PrState::Closed => EventKind::Closed,
                PrState::Merged => EventKind::Merged,
            };
            tx.execute(
                "INSERT INTO pr_events (pr_id, author_id, kind, commit_sha, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![pr_id, actor_id, kind.as_str(), merge_sha, now],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn add_pr_event(
        &self,
        pr_id: i64,
        author_id: i64,
        kind: EventKind,
        body: String,
        commit_sha: Option<String>,
    ) -> Result<PrEvent> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO pr_events (pr_id, author_id, kind, body, commit_sha, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![pr_id, author_id, kind.as_str(), body, commit_sha, now],
            )?;
            let id = conn.last_insert_rowid();
            conn.execute("UPDATE pull_requests SET updated_at = ?1 WHERE id = ?2", params![now, pr_id])?;
            conn.query_row(
                "SELECT e.id, u.username, e.kind, e.body, e.commit_sha, e.created_at
                   FROM pr_events e JOIN users u ON u.id = e.author_id WHERE e.id = ?1",
                [id],
                event_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn pr_events(&self, pr_id: i64) -> Result<Vec<PrEvent>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT e.id, u.username, e.kind, e.body, e.commit_sha, e.created_at
                   FROM pr_events e JOIN users u ON u.id = e.author_id
                  WHERE e.pr_id = ?1 ORDER BY e.id",
            )?;
            let rows = stmt.query_map([pr_id], event_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }
}

fn event_row(r: &Row) -> rusqlite::Result<PrEvent> {
    Ok(PrEvent {
        id: r.get(0)?,
        author: r.get(1)?,
        kind: r.get(2)?,
        body: r.get(3)?,
        commit_sha: r.get(4)?,
        created_at: r.get(5)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn setup() -> (tempfile::TempDir, Store, i64, i64) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("t.db")).unwrap();
        let u = s
            .create_user("alice".into(), "a@example.com".into(), "h".into())
            .await
            .unwrap();
        let p = s
            .create_project("p".into(), "P".into(), "".into(), false, u.id)
            .await
            .unwrap();
        let r = s
            .create_repo(p.id, "r".into(), "".into(), "main".into())
            .await
            .unwrap();
        (dir, s, u.id, r.id)
    }

    fn new_pr(repo_id: i64, author_id: i64, source: &str) -> NewPullRequest {
        NewPullRequest {
            repo_id,
            title: format!("from {source}"),
            body: String::new(),
            source_branch: source.into(),
            target_branch: "main".into(),
            author_id,
        }
    }

    #[tokio::test]
    async fn numbering_and_duplicates() {
        let (_d, s, user, repo) = setup().await;
        let a = s
            .create_pull_request(new_pr(repo, user, "a"))
            .await
            .unwrap();
        let b = s
            .create_pull_request(new_pr(repo, user, "b"))
            .await
            .unwrap();
        assert_eq!((a.number, b.number), (1, 2));
        assert_eq!(a.author, "alice");
        assert!(matches!(
            s.create_pull_request(new_pr(repo, user, "a")).await,
            Err(StoreError::Conflict)
        ));

        // Once closed, a new one for the same branches may be opened.
        s.set_pull_request_state(a.id, PrState::Open, PrState::Closed, user, None)
            .await
            .unwrap();
        assert_eq!(
            s.create_pull_request(new_pr(repo, user, "a"))
                .await
                .unwrap()
                .number,
            3
        );
    }

    #[tokio::test]
    async fn state_changes_are_guarded_and_logged() {
        let (_d, s, user, repo) = setup().await;
        let pr = s
            .create_pull_request(new_pr(repo, user, "a"))
            .await
            .unwrap();
        let record = MergeRecord {
            merge_sha: "abc".into(),
            base_sha: "b".into(),
            head_sha: "h".into(),
        };
        s.set_pull_request_state(pr.id, PrState::Open, PrState::Merged, user, Some(record))
            .await
            .unwrap();
        // A second, racing merge or close finds the state already changed.
        assert!(matches!(
            s.set_pull_request_state(pr.id, PrState::Open, PrState::Closed, user, None)
                .await,
            Err(StoreError::Conflict)
        ));
        let got = s.pull_request(repo, pr.number).await.unwrap();
        assert_eq!(got.state, PrState::Merged);
        assert_eq!(got.merged_by.as_deref(), Some("alice"));
        assert_eq!(got.merge_sha.as_deref(), Some("abc"));
        assert_eq!(got.merged_head.as_deref(), Some("h"));

        s.add_pr_event(pr.id, user, EventKind::Comment, "nice".into(), None)
            .await
            .unwrap();
        let kinds: Vec<String> = s
            .pr_events(pr.id)
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.kind)
            .collect();
        assert_eq!(kinds, ["merged", "comment"]);

        assert_eq!(
            s.list_pull_requests(repo, Some(PrState::Open))
                .await
                .unwrap()
                .len(),
            0
        );
        assert_eq!(s.list_pull_requests(repo, None).await.unwrap().len(), 1);
    }
}
