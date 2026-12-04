//! Comparing branches, diffs and merging, all done inside the bare repository.

use serde::Serialize;

use super::{Commit, GitError, GitManager, Result, valid_ref};

/// Largest patch returned for a single file.
const MAX_FILE_PATCH: usize = 256 * 1024;
/// Most files returned in one diff.
const MAX_FILES: usize = 300;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileDiff {
    pub path: String,
    /// The previous path, for renames.
    pub old_path: Option<String>,
    /// added, deleted, renamed or modified.
    pub status: &'static str,
    pub additions: u64,
    pub deletions: u64,
    pub binary: bool,
    /// Patch too large to show.
    pub too_large: bool,
    /// Unified diff hunks, starting at the first "@@" line.
    pub patch: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Comparison {
    pub base_sha: String,
    pub head_sha: String,
    pub merge_base: Option<String>,
    /// Commits on head that are not on base, newest first.
    pub commits: Vec<Commit>,
    /// How many commits base has that head does not.
    pub behind: u64,
    pub files: Vec<FileDiff>,
    /// More files changed than were returned.
    pub files_truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MergeCheck {
    /// Head is already contained in base: nothing to merge.
    pub up_to_date: bool,
    /// Base is contained in head, so a fast-forward is possible.
    pub can_fast_forward: bool,
    /// Merges without conflicts.
    pub clean: bool,
    pub conflicts: Vec<String>,
    #[serde(skip)]
    tree: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MergeMethod {
    Merge,
    Squash,
    Rebase,
    FastForward,
}

/// Who a merge commit is attributed to.
/// What to merge, and how.
pub struct MergeRequest<'a> {
    /// The branch to update.
    pub branch: &'a str,
    /// Where `branch` must still point.
    pub base_sha: &'a str,
    pub head_sha: &'a str,
    pub method: MergeMethod,
    pub message: &'a str,
    pub who: Signature<'a>,
}

pub struct Signature<'a> {
    pub name: &'a str,
    pub email: &'a str,
}

impl GitManager {
    /// The commit a branch points at.
    pub async fn branch_sha(&self, repo_id: i64, branch: &str) -> Result<String> {
        valid_ref(branch)?;
        let out = self
            .run_in(
                repo_id,
                &[
                    "rev-parse",
                    "--verify",
                    "--end-of-options",
                    &format!("refs/heads/{branch}^{{commit}}"),
                ],
            )
            .await?;
        Ok(String::from_utf8_lossy(&out).trim().to_string())
    }

    /// The best common ancestor of two commits, if they share history.
    pub async fn merge_base(&self, repo_id: i64, a: &str, b: &str) -> Result<Option<String>> {
        let out = self.output(repo_id, &["merge-base", a, b]).await?;
        Ok(match out.status {
            0 => Some(out.stdout.trim().to_string()),
            _ => None,
        })
    }

    /// Whether `ancestor` is reachable from `descendant`.
    pub async fn is_ancestor(
        &self,
        repo_id: i64,
        ancestor: &str,
        descendant: &str,
    ) -> Result<bool> {
        let out = self
            .output(
                repo_id,
                &["merge-base", "--is-ancestor", ancestor, descendant],
            )
            .await?;
        match out.status {
            0 => Ok(true),
            1 => Ok(false),
            _ => Err(GitError::Failed {
                cmd: "merge-base".into(),
                msg: out.stderr,
            }),
        }
    }

    /// Compares `head` against `base` the way a pull request shows it: the commits and changes
    /// on head since it branched from base.
    pub async fn compare(
        &self,
        repo_id: i64,
        base_sha: &str,
        head_sha: &str,
    ) -> Result<Comparison> {
        let merge_base = self.merge_base(repo_id, base_sha, head_sha).await?;
        // Without shared history, show everything on head.
        let from = merge_base.clone().unwrap_or_else(|| EMPTY_TREE.to_string());

        let range = match &merge_base {
            Some(mb) => format!("{mb}..{head_sha}"),
            None => head_sha.to_string(),
        };
        let commits = self.commits(repo_id, &range, "", 250).await?;
        let behind = self
            .run_in(
                repo_id,
                &["rev-list", "--count", &format!("{head_sha}..{base_sha}")],
            )
            .await?;
        let behind = String::from_utf8_lossy(&behind).trim().parse().unwrap_or(0);
        let (files, files_truncated) = self.diff(repo_id, &from, head_sha).await?;

        Ok(Comparison {
            base_sha: base_sha.into(),
            head_sha: head_sha.into(),
            merge_base,
            commits,
            behind,
            files,
            files_truncated,
        })
    }

    /// The file-by-file diff between two commits (or trees).
    pub async fn diff(&self, repo_id: i64, from: &str, to: &str) -> Result<(Vec<FileDiff>, bool)> {
        // Paths and line counts come from --numstat, which lists files in the same order as the
        // patch and does not quote unusual file names.
        let numstat = self
            .run_in(repo_id, &["diff", "--numstat", "-z", "-M", from, to, "--"])
            .await?;
        let numstat = String::from_utf8_lossy(&numstat).into_owned();
        let mut stats = Vec::new();
        let mut fields = numstat.split('\0');
        while let Some(head) = fields.next() {
            if head.is_empty() {
                continue;
            }
            let mut parts = head.splitn(3, '\t');
            let (add, del, path) = (
                parts.next().unwrap_or(""),
                parts.next().unwrap_or(""),
                parts.next().unwrap_or(""),
            );
            let binary = add == "-";
            let (old_path, path) = if path.is_empty() {
                // Renames: the two paths follow as separate fields.
                let old = fields.next().unwrap_or("").to_string();
                let new = fields.next().unwrap_or("").to_string();
                (Some(old), new)
            } else {
                (None, path.to_string())
            };
            stats.push((
                path,
                old_path,
                add.parse().unwrap_or(0),
                del.parse().unwrap_or(0),
                binary,
            ));
        }

        let patch = self
            .run_in(
                repo_id,
                &[
                    "diff",
                    "--no-color",
                    "--no-ext-diff",
                    "-M",
                    "--src-prefix=a/",
                    "--dst-prefix=b/",
                    from,
                    to,
                    "--",
                ],
            )
            .await?;
        let patch = String::from_utf8_lossy(&patch);
        let mut chunks = Vec::new();
        let mut current = String::new();
        for line in patch.split_inclusive('\n') {
            if line.starts_with("diff --git ") && !current.is_empty() {
                chunks.push(std::mem::take(&mut current));
            }
            current.push_str(line);
        }
        if !current.is_empty() {
            chunks.push(current);
        }

        let truncated = stats.len() > MAX_FILES;
        let files = stats
            .into_iter()
            .zip(chunks.into_iter().map(Some).chain(std::iter::repeat(None)))
            .take(MAX_FILES)
            .map(|((path, old_path, additions, deletions, binary), chunk)| {
                let chunk = chunk.unwrap_or_default();
                let status = if chunk.contains("\nnew file mode ") {
                    "added"
                } else if chunk.contains("\ndeleted file mode ") {
                    "deleted"
                } else if old_path.is_some() {
                    "renamed"
                } else {
                    "modified"
                };
                let hunks = chunk.find("\n@@").map(|i| &chunk[i + 1..]).unwrap_or("");
                let too_large = hunks.len() > MAX_FILE_PATCH;
                FileDiff {
                    path,
                    old_path,
                    status,
                    additions,
                    deletions,
                    binary,
                    too_large,
                    patch: if too_large || binary {
                        String::new()
                    } else {
                        hunks.to_string()
                    },
                }
            })
            .collect();
        Ok((files, truncated))
    }

    /// Works out whether `head` merges cleanly into `base`, without touching any branch.
    pub async fn merge_check(
        &self,
        repo_id: i64,
        base_sha: &str,
        head_sha: &str,
    ) -> Result<MergeCheck> {
        if self.is_ancestor(repo_id, head_sha, base_sha).await? {
            return Ok(MergeCheck {
                up_to_date: true,
                can_fast_forward: false,
                clean: true,
                conflicts: vec![],
                tree: None,
            });
        }
        let can_fast_forward = self.is_ancestor(repo_id, base_sha, head_sha).await?;
        let out = self
            .output(
                repo_id,
                &[
                    "merge-tree",
                    "--write-tree",
                    "--no-messages",
                    "--name-only",
                    "-z",
                    base_sha,
                    head_sha,
                ],
            )
            .await?;
        let mut fields = out.stdout.split('\0').filter(|f| !f.is_empty());
        let tree = fields.next().map(str::to_string);
        match out.status {
            0 => Ok(MergeCheck {
                up_to_date: false,
                can_fast_forward,
                clean: true,
                conflicts: vec![],
                tree,
            }),
            1 => {
                let mut conflicts: Vec<String> = fields.map(str::to_string).collect();
                conflicts.dedup();
                Ok(MergeCheck {
                    up_to_date: false,
                    can_fast_forward,
                    clean: false,
                    conflicts,
                    tree: None,
                })
            }
            _ => Err(GitError::Failed {
                cmd: "merge-tree".into(),
                msg: out.stderr,
            }),
        }
    }

    /// Merges `head_sha` into `branch`, which must still point at `base_sha`; if someone pushed
    /// to the branch in the meantime the merge fails rather than overwriting their work.
    /// Returns the branch's new commit.
    pub async fn merge(&self, repo_id: i64, req: MergeRequest<'_>) -> Result<String> {
        let (branch, base_sha) = (req.branch, req.base_sha);
        valid_ref(branch)?;
        let new_sha = self.merge_commit(repo_id, req).await?;
        self.move_branch(repo_id, branch, base_sha, &new_sha)
            .await?;
        Ok(new_sha)
    }

    /// The commit a merge would put on the branch, without moving it. For a fast-forward, the
    /// head commit itself.
    pub async fn merge_commit(&self, repo_id: i64, req: MergeRequest<'_>) -> Result<String> {
        let MergeRequest {
            base_sha,
            head_sha,
            method,
            message,
            who,
            ..
        } = req;
        let check = self.merge_check(repo_id, base_sha, head_sha).await?;
        if check.up_to_date {
            return Err(GitError::Failed {
                cmd: "merge".into(),
                msg: "nothing to merge".into(),
            });
        }
        if !check.clean {
            return Err(GitError::Failed {
                cmd: "merge".into(),
                msg: "the branches have conflicts".into(),
            });
        }

        let new_sha = match method {
            MergeMethod::FastForward => {
                if !check.can_fast_forward {
                    return Err(GitError::Failed {
                        cmd: "merge".into(),
                        msg: "the target branch has commits the source does not; fast-forward is not possible".into(),
                    });
                }
                head_sha.to_string()
            }
            MergeMethod::Rebase => self.rebase(repo_id, base_sha, head_sha, &who).await?,
            MergeMethod::Merge | MergeMethod::Squash => {
                let tree = check.tree.ok_or_else(|| GitError::Failed {
                    cmd: "merge-tree".into(),
                    msg: "no tree".into(),
                })?;
                let mut parents = vec![base_sha];
                if method == MergeMethod::Merge {
                    parents.push(head_sha);
                }
                let author = Author {
                    name: who.name,
                    email: who.email,
                    date: None,
                };
                self.commit_tree(repo_id, &tree, &parents, message, &author, &who)
                    .await?
            }
        };
        Ok(new_sha)
    }

    /// Compare-and-swap: moves `branch` from `old` to `new`, or fails with [`GitError::Moved`] if
    /// someone moved it meanwhile.
    pub async fn move_branch(
        &self,
        repo_id: i64,
        branch: &str,
        old: &str,
        new_sha: &str,
    ) -> Result<()> {
        valid_ref(branch)?;
        let target = format!("refs/heads/{branch}");
        let out = self
            .output(
                repo_id,
                &["update-ref", "-m", "bytewharf merge", &target, new_sha, old],
            )
            .await?;
        if out.status != 0 {
            return Err(GitError::Moved);
        }
        Ok(())
    }

    /// Points a ref Bytewharf keeps for itself (under `refs/bytewharf/`) at a commit, so it is
    /// kept and fetchable by runners.
    pub async fn set_internal_ref(&self, repo_id: i64, name: &str, sha: &str) -> Result<()> {
        valid_ref(name)?;
        self.run_in(
            repo_id,
            &["update-ref", &format!("refs/bytewharf/{name}"), sha],
        )
        .await
        .map(|_| ())
    }

    pub async fn delete_internal_ref(&self, repo_id: i64, name: &str) -> Result<()> {
        valid_ref(name)?;
        self.run_in(
            repo_id,
            &["update-ref", "-d", &format!("refs/bytewharf/{name}")],
        )
        .await
        .map(|_| ())
    }

    /// The paths a pull request changes: those differing between the merge base and `head`.
    pub async fn changed_paths(&self, repo_id: i64, base: &str, head: &str) -> Result<Vec<String>> {
        let from = self
            .merge_base(repo_id, base, head)
            .await?
            .unwrap_or_else(|| EMPTY_TREE.to_string());
        let out = self
            .run_in(
                repo_id,
                &["diff", "--name-only", "--no-renames", "-z", &from, head],
            )
            .await?;
        Ok(String::from_utf8_lossy(&out)
            .split('\0')
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect())
    }
}

/// Who wrote a commit, and when (Git's raw date format); `None` means now.
struct Author<'a> {
    name: &'a str,
    email: &'a str,
    date: Option<&'a str>,
}

impl GitManager {
    async fn commit_tree(
        &self,
        repo_id: i64,
        tree: &str,
        parents: &[&str],
        message: &str,
        author: &Author<'_>,
        committer: &Signature<'_>,
    ) -> Result<String> {
        let mut args = vec!["commit-tree", tree];
        for p in parents {
            args.extend(["-p", p]);
        }
        args.extend(["-m", message]);
        let mut cmd = self.command();
        cmd.args(&args)
            .current_dir(self.path(repo_id))
            .stdin(std::process::Stdio::null())
            .env("GIT_AUTHOR_NAME", author.name)
            .env("GIT_AUTHOR_EMAIL", author.email)
            .env("GIT_COMMITTER_NAME", committer.name)
            .env("GIT_COMMITTER_EMAIL", committer.email);
        if let Some(date) = author.date {
            cmd.env("GIT_AUTHOR_DATE", date);
        }
        let out = cmd.output().await?;
        if !out.status.success() {
            return Err(GitError::Failed {
                cmd: "commit-tree".into(),
                msg: String::from_utf8_lossy(&out.stderr).trim().into(),
            });
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    /// Replays the commits `head` has and `base` lacks on top of `base`, one by one, keeping
    /// their authors and messages; the merger becomes their committer. Fails rather than
    /// guessing when a commit does not apply cleanly or is itself a merge.
    async fn rebase(
        &self,
        repo_id: i64,
        base: &str,
        head: &str,
        who: &Signature<'_>,
    ) -> Result<String> {
        let refuse = |msg: String| GitError::Failed {
            cmd: "merge".into(),
            msg,
        };
        if self.is_ancestor(repo_id, base, head).await? {
            return Ok(head.to_string());
        }
        let fork = self
            .merge_base(repo_id, base, head)
            .await?
            .ok_or_else(|| refuse("the branches share no history".into()))?;
        let range = format!("{fork}..{head}");
        let list = self
            .run_in(repo_id, &["rev-list", "--reverse", "--parents", &range])
            .await?;
        let list = String::from_utf8_lossy(&list).into_owned();
        let mut onto = base.to_string();
        for line in list.lines() {
            let ids: Vec<&str> = line.split_whitespace().collect();
            let (sha, parents) = (ids[0], &ids[1..]);
            if parents.len() != 1 {
                return Err(refuse(
                    "the source branch contains merge commits; use a merge commit or squash".into(),
                ));
            }
            let merge_base = format!("--merge-base={}", parents[0]);
            let out = self
                .output(
                    repo_id,
                    &[
                        "merge-tree",
                        "--write-tree",
                        "--no-messages",
                        &merge_base,
                        &onto,
                        sha,
                    ],
                )
                .await?;
            match out.status {
                0 => {}
                1 => {
                    return Err(refuse(format!(
                        "commit {} does not apply cleanly on the target branch; use a merge commit or rebase the branch yourself",
                        &sha[..sha.len().min(10)]
                    )));
                }
                _ => {
                    return Err(GitError::Failed {
                        cmd: "merge-tree".into(),
                        msg: out.stderr,
                    });
                }
            }
            let tree = out.stdout.lines().next().unwrap_or("").to_string();
            let meta = self
                .run_in(
                    repo_id,
                    &[
                        "log",
                        "-1",
                        "--date=raw",
                        "--format=%an%x00%ae%x00%ad%x00%B",
                        sha,
                    ],
                )
                .await?;
            let meta = String::from_utf8_lossy(&meta).into_owned();
            let mut f = meta.splitn(4, '\0');
            let (name, email, date, message) = (
                f.next().unwrap_or(""),
                f.next().unwrap_or(""),
                f.next().unwrap_or(""),
                f.next().unwrap_or("").trim_end(),
            );
            let author = Author {
                name,
                email,
                date: Some(date),
            };
            onto = self
                .commit_tree(repo_id, &tree, &[&onto], message, &author, who)
                .await?;
        }
        Ok(onto)
    }
}

/// Git's well-known empty tree, used to diff a commit with no shared history.
const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

impl GitManager {
    /// The object id of the file at `path` in `git_ref`, or None if there is no such file.
    pub async fn blob_id(&self, repo_id: i64, git_ref: &str, path: &str) -> Result<Option<String>> {
        valid_ref(git_ref)?;
        let path = super::clean_path(path)?;
        let out = self
            .output(
                repo_id,
                &[
                    "rev-parse",
                    "--verify",
                    "--quiet",
                    &format!("{git_ref}:{path}"),
                ],
            )
            .await?;
        Ok((out.status == 0).then(|| out.stdout.trim().to_string()))
    }

    /// Makes a commit on top of `parent` (None for a first commit) that writes `content` to
    /// `path`, without moving any branch. Returns the new commit.
    pub async fn commit_file(
        &self,
        repo_id: i64,
        parent: Option<&str>,
        path: &str,
        content: &[u8],
        message: &str,
        who: &Signature<'_>,
    ) -> Result<String> {
        let path = super::clean_path(path)?;
        if path.is_empty() || path.starts_with(".git/") || path == ".git" {
            return Err(GitError::Invalid(path));
        }
        if let Some(p) = parent {
            valid_ref(p)?;
        }
        let repo_dir = self.path(repo_id);
        // Write the blob.
        let mut cmd = self.command();
        cmd.args(["hash-object", "-w", "--stdin"])
            .current_dir(&repo_dir)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = cmd.spawn()?;
        {
            use tokio::io::AsyncWriteExt;
            let mut stdin = child.stdin.take().expect("stdin is piped");
            stdin.write_all(content).await?;
        }
        let out = child.wait_with_output().await?;
        if !out.status.success() {
            return Err(GitError::Failed {
                cmd: "hash-object".into(),
                msg: String::from_utf8_lossy(&out.stderr).trim().into(),
            });
        }
        let blob = String::from_utf8_lossy(&out.stdout).trim().to_string();
        // Build the tree in a private index, so concurrent edits never share one.
        let mut name = [0u8; 8];
        rand::fill(&mut name);
        let index = std::env::temp_dir().join(format!("bytewharf-index-{}", hex::encode(name)));
        let run = |args: Vec<String>| {
            let mut cmd = self.command();
            cmd.args(&args)
                .current_dir(&repo_dir)
                .env("GIT_INDEX_FILE", &index)
                .stdin(std::process::Stdio::null());
            async move {
                let out = cmd.output().await?;
                if !out.status.success() {
                    return Err(GitError::Failed {
                        cmd: args[0].clone(),
                        msg: String::from_utf8_lossy(&out.stderr).trim().into(),
                    });
                }
                Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
            }
        };
        let tree = async {
            match parent {
                Some(p) => run(vec!["read-tree".into(), p.into()]).await?,
                None => run(vec!["read-tree".into(), "--empty".into()]).await?,
            };
            run(vec![
                "update-index".into(),
                "--add".into(),
                "--cacheinfo".into(),
                format!("100644,{blob},{path}"),
            ])
            .await?;
            run(vec!["write-tree".into()]).await
        }
        .await;
        let _ = tokio::fs::remove_file(&index).await;
        let tree = tree?;
        let parents: Vec<&str> = parent.into_iter().collect();
        let author = Author {
            name: who.name,
            email: who.email,
            date: None,
        };
        self.commit_tree(repo_id, &tree, &parents, message, &author, who)
            .await
    }
}
