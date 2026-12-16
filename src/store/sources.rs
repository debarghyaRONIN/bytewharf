//! SSH keys, repository remotes (mirrors), and Git LFS objects and tokens.

use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;

use super::{
    Result, Store, StoreError, USER_COLUMN_COUNT, USER_COLUMNS, User, conflict, now_millis,
    user_row,
};

// ---------------------------------------------------------------------------------------------
// SSH keys

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshKey {
    pub id: i64,
    pub name: String,
    pub public_key: String,
    pub fingerprint: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

fn key_row(r: &Row) -> rusqlite::Result<SshKey> {
    Ok(SshKey {
        id: r.get(0)?,
        name: r.get(1)?,
        public_key: r.get(2)?,
        fingerprint: r.get(3)?,
        created_at: r.get(4)?,
        last_used_at: r.get(5)?,
    })
}

const KEY_COLUMNS: &str = "id, name, public_key, fingerprint, created_at, last_used_at";

impl Store {
    pub async fn add_ssh_key(
        &self,
        user_id: i64,
        name: String,
        public_key: String,
        fingerprint: String,
    ) -> Result<SshKey> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO ssh_keys (user_id, name, public_key, fingerprint, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![user_id, name, public_key, fingerprint, now],
            )
            .map_err(conflict)?;
            Ok(SshKey {
                id: conn.last_insert_rowid(),
                name,
                public_key,
                fingerprint,
                created_at: now,
                last_used_at: None,
            })
        })
        .await
    }

    pub async fn ssh_keys(&self, user_id: i64) -> Result<Vec<SshKey>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {KEY_COLUMNS} FROM ssh_keys WHERE user_id = ?1 ORDER BY id"
            ))?;
            let rows = stmt.query_map([user_id], key_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn delete_ssh_key(&self, user_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            match conn.execute(
                "DELETE FROM ssh_keys WHERE id = ?1 AND user_id = ?2",
                params![id, user_id],
            )? {
                0 => Err(StoreError::NotFound),
                _ => Ok(()),
            }
        })
        .await
    }

    /// The account a key belongs to, noting that the key was used.
    pub async fn ssh_key_user(&self, fingerprint: String) -> Result<User> {
        self.call(move |conn| {
            let user = conn
                .query_row(
                    &format!(
                        "SELECT {USER_COLUMNS} FROM ssh_keys k JOIN users u ON u.id = k.user_id
                         WHERE k.fingerprint = ?1 AND u.disabled = 0"
                    ),
                    [&fingerprint],
                    user_row,
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;
            conn.execute(
                "UPDATE ssh_keys SET last_used_at = ?2 WHERE fingerprint = ?1",
                params![fingerprint, now_millis()],
            )?;
            Ok(user)
        })
        .await
    }
}

// ---------------------------------------------------------------------------------------------
// Remotes

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Pull,
    Push,
}

impl Direction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pull => "pull",
            Self::Push => "push",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Remote {
    pub id: i64,
    pub repo_id: i64,
    pub direction: Direction,
    pub url: String,
    #[serde(skip)]
    pub credentials: Option<Vec<u8>>,
    /// Whether credentials are stored; they are never shown.
    pub has_credentials: bool,
    pub interval_minutes: i64,
    pub synced_at: Option<i64>,
    pub sync_error: Option<String>,
    pub created_at: i64,
}

const REMOTE_COLUMNS: &str =
    "id, repo_id, direction, url, credentials, interval_minutes, synced_at, sync_error, created_at";

fn remote_row(r: &Row) -> rusqlite::Result<Remote> {
    let credentials: Option<Vec<u8>> = r.get(4)?;
    Ok(Remote {
        id: r.get(0)?,
        repo_id: r.get(1)?,
        direction: if r.get::<_, String>(2)? == "pull" {
            Direction::Pull
        } else {
            Direction::Push
        },
        url: r.get(3)?,
        has_credentials: credentials.is_some(),
        credentials,
        interval_minutes: r.get(5)?,
        synced_at: r.get(6)?,
        sync_error: r.get(7)?,
        created_at: r.get(8)?,
    })
}

impl Store {
    /// Adds a remote. `seal` encrypts the credentials once the remote's id is known, so they are
    /// bound to it. A second pull remote is a conflict.
    pub async fn add_remote(
        &self,
        repo_id: i64,
        direction: Direction,
        url: String,
        interval_minutes: i64,
        seal: impl FnOnce(i64) -> Option<Vec<u8>> + Send + 'static,
    ) -> Result<Remote> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            tx.execute(
                "INSERT INTO repo_remotes (repo_id, direction, url, interval_minutes, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![repo_id, direction.as_str(), url, interval_minutes, now],
            )
            .map_err(conflict)?;
            let id = tx.last_insert_rowid();
            let credentials = seal(id);
            tx.execute(
                "UPDATE repo_remotes SET credentials = ?2 WHERE id = ?1",
                params![id, credentials],
            )?;
            let remote = tx.query_row(
                &format!("SELECT {REMOTE_COLUMNS} FROM repo_remotes WHERE id = ?1"),
                [id],
                remote_row,
            )?;
            tx.commit()?;
            Ok(remote)
        })
        .await
    }

    pub async fn remotes(&self, repo_id: i64) -> Result<Vec<Remote>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {REMOTE_COLUMNS} FROM repo_remotes WHERE repo_id = ?1 ORDER BY direction, id"
            ))?;
            let rows = stmt.query_map([repo_id], remote_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn remote(&self, repo_id: i64, id: i64) -> Result<Remote> {
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "SELECT {REMOTE_COLUMNS} FROM repo_remotes WHERE repo_id = ?1 AND id = ?2"
                ),
                params![repo_id, id],
                remote_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    /// Remotes due for a sync: never synced, or last synced over their interval ago.
    pub async fn remotes_due(&self, now: i64) -> Result<Vec<Remote>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {REMOTE_COLUMNS} FROM repo_remotes r
                 WHERE NOT EXISTS (SELECT 1 FROM repos WHERE id = r.repo_id AND import_status IS NOT NULL)
                   AND (synced_at IS NULL OR synced_at + interval_minutes * 60000 <= ?1)"
            ))?;
            let rows = stmt.query_map([now], remote_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn record_sync(&self, id: i64, error: Option<String>) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "UPDATE repo_remotes SET synced_at = ?2, sync_error = ?3 WHERE id = ?1",
                params![id, now_millis(), error],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn delete_remote(&self, repo_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            match conn.execute(
                "DELETE FROM repo_remotes WHERE repo_id = ?1 AND id = ?2",
                params![repo_id, id],
            )? {
                0 => Err(StoreError::NotFound),
                _ => Ok(()),
            }
        })
        .await
    }
}

// ---------------------------------------------------------------------------------------------
// Git LFS

impl Store {
    /// The sizes of those of `oids` the repository has.
    pub async fn lfs_objects(&self, repo_id: i64, oids: Vec<String>) -> Result<Vec<(String, i64)>> {
        self.call(move |conn| {
            let mut stmt =
                conn.prepare("SELECT size FROM lfs_objects WHERE repo_id = ?1 AND oid = ?2")?;
            let mut out = Vec::new();
            for oid in oids {
                if let Some(size) = stmt
                    .query_row(params![repo_id, oid], |r| r.get::<_, i64>(0))
                    .optional()?
                {
                    out.push((oid, size));
                }
            }
            Ok(out)
        })
        .await
    }

    pub async fn link_lfs_object(&self, repo_id: i64, oid: String, size: i64) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "INSERT OR IGNORE INTO lfs_objects (repo_id, oid, size, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![repo_id, oid, size, now_millis()],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn create_lfs_token(
        &self,
        token_hash: String,
        user_id: i64,
        repo_id: i64,
        can_write: bool,
        expires_at: i64,
    ) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "DELETE FROM lfs_tokens WHERE expires_at < ?1",
                [now_millis()],
            )?;
            conn.execute(
                "INSERT INTO lfs_tokens (token_hash, user_id, repo_id, can_write, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![token_hash, user_id, repo_id, can_write, expires_at],
            )?;
            Ok(())
        })
        .await
    }

    /// The user, repository and write permission an unexpired LFS token grants.
    pub async fn lfs_token(&self, token_hash: String) -> Result<(User, i64, bool)> {
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "SELECT {USER_COLUMNS}, t.repo_id, t.can_write FROM lfs_tokens t
                     JOIN users u ON u.id = t.user_id
                     WHERE t.token_hash = ?1 AND t.expires_at > ?2 AND u.disabled = 0"
                ),
                params![token_hash, now_millis()],
                |r| {
                    Ok((
                        user_row(r)?,
                        r.get(USER_COLUMN_COUNT)?,
                        r.get(USER_COLUMN_COUNT + 1)?,
                    ))
                },
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }
}
