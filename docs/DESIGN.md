# Bytewharf design

Bytewharf is a self-hosted DevOps platform: Git hosting, pull requests, CI pipelines, an artifact
registry and browser-based development environments, shipped as one Rust binary with a React UI.

It is an independent codebase. It is written from feature descriptions, not from any other
platform's source code, and it uses only permissively licensed third-party components, listed in
[Dependencies](#dependencies).

## Principles

1. **Secure by default.** Login is required, permissions are checked on every request, secrets are
   encrypted at rest, and nothing listens beyond `127.0.0.1` unless configured to.
2. **One binary, few moving parts.** SQLite by default, Postgres optional. No Redis, no message bus.
3. **Runners are separate processes.** CI work is pulled by runners over HTTP, so a runner can live on
   the same machine or on another one from day one.
4. **Plain tools underneath.** Git hosting shells out to the `git` binary; pipelines and dev
   environments run as Docker containers.

## Architecture

```
            browser (React UI)                 git clients            runners (bytewharf-runner)
                   |                                |                         |
                   v                                v                         v
+---------------------------------------------------------------------------------------------+
| bytewharf server (Rust)                                                                      |
|  HTTP router ── auth (sessions, tokens, permissions) ── audit log                            |
|  ├─ projects & repos ── git smart HTTP (git http-backend) ── repo browser (git CLI)          |
|  ├─ pull requests (diff, review, merge via git worktrees)                                     |
|  ├─ pipelines (YAML parse, queue, logs) ◄── runner API (claim job, stream logs, report)      |
|  ├─ registry (OCI distribution, embedded)                                                    |
|  └─ workspaces (code-server containers via Docker CLI, own origins)                        |
|  store: SQLite / Postgres                    data dir: repos/, registry/, logs/              |
+---------------------------------------------------------------------------------------------+
```

## Phases

| Phase | Scope | Done when |
| --- | --- | --- |
| 1. Foundation | Config, store and migrations, users, login, sessions, API tokens, projects, repos, Git push/clone over HTTP, file and commit browsing, React shell | You can sign up, create a repo, push to it and browse it in the UI |
| 2. Pull requests | Branch compare, diffs, comments, reviews, merge (merge, squash, rebase), branch protection | A PR can be opened, reviewed and merged in the UI |
| 3. CI | `.bytewharf/pipeline.yaml`, triggers on push and PR, separate runner binary, Docker steps, live logs, PR status checks, secrets | A PR runs its pipeline and shows a check |
| 4. Registry | OCI registry with token auth tied to Bytewharf users, image list and tags in the UI, pipeline push | CI pushes an image that `docker pull` can fetch |
| 5. Workspaces | Dev containers per repo, code-server in the browser, start/stop, persistent volumes, idle shutdown | A repo opens in a browser IDE |
| 6. Merge governance | Branch protection (required approvals, required passing pipeline, no force-push or deletion, pull-request-only branches), rebase merges | A protected branch refuses a direct push and merges only an approved, green pull request |
| 7. Git access and sources | SSH keys, Git over SSH, Git LFS, repository import, pull and push mirrors | A repository is cloned over SSH, imported from another server, and mirrored both ways |
| 8. Code review and events | Merge queue, commit signature verification, code owners, outgoing webhooks, inbound pipeline triggers, event-driven pipeline filters | A queued pull request is tested as merged and lands; a webhook receives signed events; a URL starts a pipeline |
| 9. Pipeline model | Jobs with needs, parallel and matrix jobs, conditions, retries, approvals, templates and includes, chained pipelines, generated jobs, cron schedules | A run fans out into parallel jobs, waits for an approval, starts another repository's pipeline and retries what failed |
| 10. Build execution | Runner labels, pausing and queue reports, ephemeral runners, per-job CPU and memory, artifacts passed between jobs, keyed caches, JUnit test reports with history and flakiness, parallel test shards, debug reruns, notifications, a pipeline editor | A build uploads an artifact and a cache, parallel test jobs get the artifact, failures show in the run's Tests tab and notify the pusher |
| 11. Identity and access | Custom roles, user groups, resource groups, org/project/repo role bindings, OIDC/OAuth2/SAML/LDAP SSO, TOTP two-factor authentication, organization & project settings, hash-chained audit trail | Teams sign in with SSO and 2FA, hold custom roles across scopes, and every change is recorded in a verifiable audit log |
| 12. Secrets and connectors | Versioned secrets with rollback, rotation schedules and generators, secret access policies, Vault (Token/AppRole), AWS Secrets Manager (SigV4), and Azure Key Vault (OAuth2) connectors with auth checks | Secrets have version history and access policies, and a pipeline fetches live values from Vault, AWS, or Azure |
| 13. Workspaces II | Org & project workspace templates, environment variables, project secret injection, HTTP & SSH port forwarding, SSH shell/exec access, snapshots & restore, container monitoring metrics | A workspace launches from a template with secrets, exposes forwarded ports and SSH, saves/restores snapshots, and reports live container metrics |

Phases 1-13 are done. Phases 14-36 grow Bytewharf into a full delivery suite; they are listed in
[ROADMAP.md](ROADMAP.md) with every capability each one covers. Phase 2 shipped merge commit, squash and fast-forward; rebase merges and
branch protection followed in phase 6. Phase 5 runs one admin-chosen image for every workspace;
`devcontainer.json` support is deferred.

## Pipelines (phase 3)

- **Runs** belong to a commit and are numbered per repository. The parsed pipeline is stored with
  the run, so editing the file later does not change it. An invalid file creates a run in `error`
  with the parser's message, so mistakes are visible.
- **Triggers:** a push to a branch the pipeline's `branches` filter covers; otherwise a push to the
  source branch of an open pull request; opening a pull request; or a writer starting one by hand.
  Automatic triggers skip a commit that already has a run on that branch (checked atomically), so a
  push and a pull request opening together run once.
- **Runner protocol** (`/api/v1/runner/*`, outside cookie auth): a runner token (`bwr_`) long-polls
  `claim` (up to 25 s, woken at once when a run is queued). A claim atomically moves the oldest
  queued run to `running` and issues a job token (`bwj_`) valid only for that run while it runs.
  With it the runner fetches the commit as a tar, starts/finishes steps, appends logs and sends
  heartbeats. Each reply says whether the run was cancelled. A run whose runner is silent for two
  minutes is failed. The server does not accept a run's `success` if any step did not succeed.
- **Logs** are files under `<data>/logs/<run id>/<step>.log`, capped at 10 MiB per step; the UI
  follows them by offset.
- **Secrets** are encrypted with XChaCha20-Poly1305 under a server key, with the project and name
  as associated data, so a ciphertext cannot be moved to another project. Values are only ever
  sent to the runner of a run whose step asks for them, through the Docker CLI's environment rather
  than its command line, and masked in uploaded logs.
- **Isolation:** each job gets a fresh Docker volume; steps run with `no-new-privileges`, never
  with the Docker socket, and are removed when they finish.

Since phase 9, runs are made of jobs; see the next section.

## Build execution (phase 10)

- **Runner fleet.** A runner sends its labels (`BYTEWHARF_RUNNER_LABELS`), version and slot
  count with every claim; a job with `runs_on: [labels]` goes only to a runner that has them
  all, the oldest fitting job first. Site admins can pause a runner (it gets no work) and see
  which jobs each one is running. `GET /admin/runners/queue` (or `GET /runner/queue` with any
  runner token, for autoscalers) groups queued jobs by the labels they need and counts the
  online runners that could take them. `BYTEWHARF_RUNNER_EPHEMERAL=1` runs one job and exits.
- **Resources.** `resources: {cpus, memory}` sets Docker's `--cpus` and `--memory` for the
  job's step containers, overriding the runner's defaults.
- **Archives.** Artifacts and caches are tar archives of one workspace path each, made by
  `docker cp` from a container holding the workspace volume (so no tool is needed in the
  image) and streamed to `<data>/build-files/<id>` with their SHA-256. Before the first step
  the runner unpacks what the job gets: the artifacts of the jobs it `needs`, and its cache.
  Parent directories are created first from a small tar of directory entries.
- **Artifacts** are kept `expire_in_days` (30 by default), on success or with `always: true`;
  a listed path that does not exist fails the job. A retried job's upload replaces its earlier
  one. People download them from the run's Artifacts tab.
- **Caches** are per repository and key. `${{ hashFiles('a', 'b') }}` in a key becomes a digest
  of those files' blob ids at the run's commit, resolved by the server. A job restores the exact
  key or else the newest cache whose key starts with one of `restore_keys`; after success it
  saves under its key unless that was restored exactly. The first job to begin a key saves it;
  an abandoned save is taken over after an hour. Caches unused for 14 days, and the least
  recently used beyond 10 GiB per repository, are evicted.
- **Test reports.** `reports: {junit: [paths]}` (files or directories) are uploaded after the
  steps whatever the result, read with a small tar reader and a streaming XML parser
  (`crate::junit`), and stored per test case with the job's attempt. The run's Tests tab shows
  the last attempt of each test, failures first; a test that failed and then passed on a retry
  is flaky. The repository's test history covers its last 30 reporting runs: failures, average
  time, and commits on which a test both passed and failed.
- **Parallel jobs.** `parallel: N` makes N copies named `test 1/N` … with `BYTEWHARF_NODE_INDEX`
  (from 0) and `BYTEWHARF_NODE_TOTAL`, for test splitting; it combines with a matrix.
- **Debugging.** A run started or retried with `debug: true` marks its jobs; their steps print
  the environment (secrets masked) and the workspace listing, then run with `set -x`.
- **Notifications** are stored per user: the person who triggered a run hears when it fails or
  passes again, and approvers hear when an approval job waits for them. The header shows them.
- **Pipeline editor.** `POST …/pipeline/validate` parses a file (reading includes from the
  default branch) for a live preview; `PUT …/files` commits one file through a private index
  (`hash-object`, `read-tree`, `update-index`, `write-tree`, `commit-tree`) and moves the branch
  with compare-and-swap, then runs the usual after-push work. Branches that need pull requests,
  signed commits or the merge queue refuse it; the editor can commit to a new branch instead.
- **Upkeep** runs every ten minutes: expired artifacts, cache eviction, and archive files that
  no row refers to.

## Pipeline model (phase 9)

- **Jobs.** The file is parsed into jobs (`pipeline::Job`), each with a group (its name in the
  file, shared by a matrix's jobs), `needs` (groups), an optional `if`, retries, a timeout and a
  kind: steps, approval or trigger. A file with top-level `steps:` is one job called `pipeline`.
  Jobs and their steps are stored when the run is created (`run_jobs`, `run_steps.job_id`); step
  numbers are run-wide, so log paths did not change.
- **Templates.** `include:` adds the jobs of other files; `uses:` fills a one-job template's
  `${{ inputs.NAME }}` from `with:` (declared inputs with defaults; null means required). Files
  come from the run's commit, or `repo:path[@ref]` reads another repository of the same project
  (its default branch when no ref is given). At most 20 files; templates do not nest. A matrix
  is a cross product of at most 32 combinations; `${{ matrix.KEY }}` is substituted in every
  string of the job (substitution walks the parsed YAML, so values cannot inject structure).
- **Scheduling** (`server::ci::advance`, serialised by one lock) runs whenever anything changes.
  A pending job whose needed groups have all finished is evaluated: its condition (default:
  every needed job succeeded and the run was not cancelled) decides skipped or go. Steps jobs are
  queued for runners; approval jobs wait; trigger jobs create the other repository's run
  (event `pipeline`, at most five runs deep) and either finish at once or wait for it. When every
  job has finished, the run takes the worst result (cancelled, failure, error) or succeeds, and a
  run started by a trigger job settles that job.
- **Conditions** are a small expression language (`pipeline::expr`): `==`, `!=`, `&&`, `||`, `!`,
  string literals, the run's `branch`, `event`, `commit`, `pull_request`, `repo` and `run`, and
  `success()`, `failure()` (a job it depends on, directly or not, failed), `always()`,
  `cancelled()`, `startsWith`, `endsWith`, `contains`, `matches` (glob). Without a status function
  a condition also requires the needs to have succeeded. Conditions are checked when the file is
  parsed, so typos fail the run up front.
- **Runners claim jobs**, not runs: the oldest queued job of a run that is not cancelled. Each job
  gets its own job and registry tokens. `BYTEWHARF_RUNNER_CONCURRENCY` runs several at once.
  Job-local step numbers in the runner API are mapped to run-wide ones.
- **Retries.** A failed or errored job (including one whose runner went silent) is queued again
  while its attempts are within `retries`; each step's log gets an "attempt N" line. A finished
  run can be retried by hand: jobs that did not succeed go back to pending and are evaluated
  again, so conditions see the new results.
- **Approvals** are recorded per user; any rejection fails the job, and the minimum number of
  approvals passes it. Approvers are the listed users, or any project writer.
- **Generated jobs.** A steps job with `generate: <path>` sends that file from its workspace to
  `/runner/job/generated` before finishing; its jobs join the run, needing the generator. Sending
  the same file again (a retried generator) is accepted once its jobs exist.
- **Schedules** are stored per repository with a five-field UTC cron expression (`crate::cron`,
  no external crate) and the next due time. The maintenance loop (every 10 s) starts due ones
  with event `schedule` and records the run or why it could not start.
- **Upgrade.** Migration 0009 turns each existing run into a one-job run; runs that were queued
  or running at upgrade time end as errors.
- **Not yet:** step-level conditions, and `include` inside included files.

## Data model (phase 1)

| Table | Key columns |
| --- | --- |
| `users` | id, username, email, password_hash, is_admin, created_at |
| `sessions` | id (random token hash), user_id, expires_at |
| `api_tokens` | id, user_id, name, token_hash, created_at, last_used_at |
| `projects` | id, slug, name, description, created_by, created_at |
| `memberships` | project_id, user_id, role (`reader`, `writer`, `admin`) |
| `repos` | id, project_id, slug, description, default_branch, created_at |

Secrets and tokens are stored only as hashes. Repos live on disk at `<data>/repos/<repo id>.git`,
named by id so renames never move files.

## Permissions

| Role | Read code | Push | Manage repo | Manage project |
| --- | --- | --- | --- | --- |
| reader | yes | | | |
| writer | yes | yes | | |
| admin | yes | yes | yes | yes |

Site admins can do everything. Every API handler states the permission it needs; there is no
fallback that grants access when authentication fails.

## Dependencies

All permissively licensed and unrelated to other DevOps platforms' codebases.

| Component | Use | License |
| --- | --- | --- |
| [tokio](https://tokio.rs), [axum](https://github.com/tokio-rs/axum), tower-http | async runtime, HTTP server | MIT |
| [rusqlite](https://github.com/rusqlite/rusqlite) (bundled SQLite) | database | MIT (SQLite: public domain) |
| [argon2](https://github.com/RustCrypto/password-hashes) | Argon2id password hashing | MIT OR Apache-2.0 |
| sha2, rand, base64, serde, rust-embed | token hashing, randomness, JSON, embedding the UI | MIT OR Apache-2.0 |
| `git` binary | repository storage and smart HTTP | GPL-2.0, run as a separate program, not linked |
| React, Vite, React Router, TanStack Query | UI | MIT |
| [Mantine](https://mantine.dev) | UI components | MIT |

Containers are run through the Docker CLI, as separate programs, not linked. hyper (MIT) proxies
workspace traffic. Workspaces run code-server (MIT) as a separate image, not part of the binary.

## Registry (phase 4)

- **API:** the OCI Distribution API under `/v2/`: blob uploads (single request, chunked with
  offsets, cross-repository mount), manifests and indexes by tag or digest, tag listing with
  pagination, deletes. Only SHA-256 digests are accepted; every blob and manifest is verified
  against its digest before it is stored.
- **Names:** `<project>/<image>`, where `<image>` may contain `/`. Project roles decide access.
- **Auth:** HTTP Basic with a password or access token; cookies are ignored on `/v2/`, so a web
  page cannot push from a signed-in browser. Callers without read access get the same answer as
  for a repository that does not exist.
- **Storage:** content-addressed files under `<data>/registry/blobs`, shared between images. The
  database links blobs and manifests to images, and a blob is only served through an image it is
  linked to, so knowing a digest does not reveal another project's layers. A manifest is refused
  until everything it references belongs to the image. Unreferenced blob files are collected hourly
  (skipping files younger than an hour, which may be mid-push).
- **Pipelines:** each claimed run gets a registry token (`bwi_`), valid only while the run is
  running and only for pushing to and pulling from its own project.

## Workspaces (phase 5)

- **Containers:** one per workspace, `bytewharf-ws-<instance>-<id>`, run with the Docker CLI on the
  server's machine, with `--init`, `no-new-privileges`, all capabilities dropped and optional
  memory/CPU limits. The home directory is a volume of the same name. `<data>/instance-id` labels
  this install's containers, so installs sharing a Docker host never touch each other's.
- **Start-up:** on first start the server writes a `git bundle` of the repository's branches and
  tags into the stopped container; the start-up script clones it on the chosen branch, points
  `origin` at the server, configures Git, then execs code-server on port 8080. That port is
  published on a random loopback port, which only the server connects to. A workspace counts as
  running once code-server answers HTTP.
- **Git:** each container gets a workspace Git token (`bwk_`), through the Docker CLI's environment
  rather than its command line, read by a credential helper. It authenticates as the owner, only
  on `/git/` and only for the workspace's repository; the owner's project role still applies. A
  new container gets a new token; deleting the workspace revokes it.
- **Origins:** each workspace is served at `<label>.<workspace domain>`, a separate browser origin,
  because code-server runs repository code and serves pages from the container. Requests whose
  Host names a workspace are routed to it before the main site's routes and authentication. The
  UI asks for a one-time ticket (`bwo_`, 60 s), and the workspace origin exchanges it for its own
  `HttpOnly` cookie (`__Host-` prefixed over HTTPS), valid 12 hours for that workspace only. Every
  request re-checks the session and that the owner can still read the project. Bytewharf's
  cookies and any `Authorization` header are stripped before proxying.
- **Proxy:** HTTP and WebSocket upgrades are forwarded with hyper over a fresh loopback
  connection; the original Host and Origin are kept, so code-server's own origin check applies.
- **Lifecycle:** `starting → running → stopping → stopped`, or `failed` with the container's last
  output. Transitions are conditional updates, so concurrent requests cannot double-start. Every
  minute, running workspaces whose container died are marked failed, and those with no open
  connection or request for the idle limit are stopped. On start-up, workspaces left mid-change
  are settled. Every ten minutes, containers and volumes without a workspace record are removed.

## Branch protection (phase 6)

- **Rules** belong to a repository and match branches by pattern (`*` matches any characters,
  including `/`, the same way the hook's shell `case` does). Settings combine across matching
  rules at their strictest; admins may bypass only if every matching rule allows it.
- **Pushes:** `git http-backend` runs with `core.hooksPath` set (through `GIT_CONFIG_*`
  environment variables) to `<data>/repos/.hooks`, so no repository is modified. The server writes
  the rules that apply to the pushing user into `BYTEWHARF_BRANCH_RULES`, and the pre-receive hook
  refuses updates to pull-request-only branches, deletions, and non-fast-forward updates, while the
  pushed objects are still quarantined. The whole push is refused if any ref breaks a rule. The
  server's own ref updates (merges) do not run hooks.
- **Merges** are checked in the merge handler against the target branch's rules: approvals (each
  reviewer's latest verdict; stale ones ignored if configured; outstanding change requests block),
  and the latest pipeline run on the head commit. A project admin may merge past unmet rules only
  by sending `bypassRules: true`, and only where the rules allow it.
- **Rebase merges** replay each commit of the source branch onto the target with
  `git merge-tree --write-tree --merge-base` (git 2.40+) and `commit-tree`, keeping author, date
  and message and making the merger the committer. No worktree is used; a conflict or a merge
  commit in the branch refuses the rebase.

## Git access and sources (phase 7)

- **SSH** is served in-process with [russh](https://github.com/Eugeny/russh) on
  `BYTEWHARF_SSH_ADDR`. The host key (Ed25519) is created on first start at
  `<data>/ssh_host_ed25519_key`. A connection signs in with a public key stored on an account
  (matched by SHA-256 fingerprint); the SSH username is ignored. Exec requests are parsed, not run by
  a shell: only `git-upload-pack`, `git-receive-pack` and `git-lfs-authenticate` with a
  `/<project>/<repo>.git` path. Authorization is shared with HTTP (`server::git::authorize`), and
  pushes run `git receive-pack` with the same hooks path and branch rules, then the same post-push
  work (pipelines, push mirrors). `GIT_PROTOCOL` from the client is passed through, so protocol v2
  works. Shell requests get a message and exit status 1.
- **Keys** are stored as `<algorithm> <base64>` without their comment; Ed25519, ECDSA, security-key
  types and RSA of 2048 bits or more are accepted. A key belongs to one account.
- **LFS**: the batch API lives at `/git/<project>/<repo>.git/info/lfs/objects/batch` and answers
  with `basic` transfer actions pointing back at the server. Each batch response (and
  `git-lfs-authenticate`) issues a one-hour `bwl_` token, bound to one repository and to download or
  upload, so transfers work however the client signed in. Objects are stored once by SHA-256 under
  `<data>/lfs/objects`; uploads are hashed while streamed to a temporary file and kept only when
  the hash matches. A repository serves only objects linked to it (`lfs_objects`), so knowing an
  object ID from elsewhere does not reveal it. Locks are not implemented yet (`locks/verify`
  answers with no locks so pushes proceed).
- **Imports and mirrors** run `git fetch` / `git push` with `+refs/heads/*` and `+refs/tags/*`
  refspecs and `--prune`. The server only connects over http(s), never follows redirects, and
  refuses hosts that resolve to loopback, private, link-local or other non-public addresses unless
  `BYTEWHARF_REMOTES_ALLOW_PRIVATE` is set. The check is repeated before every sync. Credentials
  are sealed with the server's secret key (bound to the remote's id) and given to git as an
  `http.extraHeader` through `GIT_CONFIG_*` variables, never on the command line or in the
  repository's config. A repository being imported, or one with a pull remote, refuses pushes
  and merges. Each remote syncs one run at a time; a change during a run queues one more.
- **Not yet:** importing LFS objects with a repository, SSH certificates, deploy keys, and garbage
  collection of unreferenced LFS objects.

## Code review and events (phase 8)

- **Signatures** are checked by git itself. The server keeps `<repos>/.signing/allowed_signers`
  (every account's SSH keys, as `<email> namespaces="git" <key>`), a GnuPG home with every
  registered OpenPGP key, and `gpg_emails` (`<primary fingerprint> <address>` per address on a
  key). They are rewritten atomically whenever keys change and at start-up. Every git command gets
  `gpg.ssh.allowedSignersFile` and `GNUPGHOME`, so `%G?`/`%GF`/`%GP`/`%GS` in the commit log
  reflect them. A commit is verified when the signature is good and made by a key whose owner's
  address is the committer address: for SSH, git's own principal match; for OpenPGP, the primary
  key fingerprint must be registered and list that address. An OpenPGP key is accepted only if it
  lists the account's address.
- **Signed-commit rules** run in the pre-receive hook (flag `s` in `BYTEWHARF_BRANCH_RULES`): for
  each commit the push adds (`rev-list <new> --not --all`) the hook applies the same test.
- **Code owners** come from `.bytewharf/CODEOWNERS`, `CODEOWNERS` or `docs/CODEOWNERS` on the
  *target* branch, so a pull request cannot name its own reviewers. Lines are `<pattern> @user…`;
  patterns follow gitignore rules (leading `/` anchors, trailing `/` means a directory, `*`, `**`,
  `?`) and the last matching line wins. Changed paths (from the merge base) are grouped by owner
  set; a group is satisfied by an approval from any of its owners, counted like other approvals
  (current head only when stale approvals are dismissed; the author's own review never counts).
- **Merge queue**: one entry per pull request, tested one at a time per target branch. The
  maintenance loop (every 10 seconds, and nudged on pushes and finished runs) builds the merge
  commit for the head entry on the branch's current tip, keeps it at
  `refs/bytewharf/queue/<id>` and starts a run with event `merge_queue` on that commit. On success
  it moves the branch with a compare-and-swap `update-ref`; if the branch moved meanwhile, the
  entry is rebuilt and tested again. A failed run, a conflict or a closed pull request takes the
  entry out of line as `failed` until it is queued again.
- **Webhooks** belong to a project, optionally narrowed to one repository, and subscribe to
  `push`, `pull_request` (opened, edited, closed, reopened, synchronize, merged),
  `pull_request_review`, `pull_request_comment` and `pipeline` (queued, completed). Each event is
  stored as one delivery per matching hook, then sent by a worker: JSON body, `X-Bytewharf-Event`,
  `X-Bytewharf-Delivery` (a UUID), and `X-Bytewharf-Signature-256: sha256=<HMAC-SHA256 of the
  body>` when the hook has a secret (sealed at rest). Non-2xx answers and errors are retried after
  1 minute, 5 minutes, 30 minutes and 2 hours, then marked failed. URLs get the same address
  checks as mirrors; the connection is pinned to the checked address and redirects are not
  followed. Finished deliveries older than 14 days are deleted.
- **Pipeline triggers** are `bwh_` tokens (stored hashed) bound to a repository and branch.
  `POST /hooks/<token>` starts a run with event `webhook`; the body (up to 64 KiB) reaches steps
  as `BYTEWHARF_TRIGGER_PAYLOAD`. The pipeline file's `triggers:` list (`push`, `pull_request`,
  `merge_queue`, `webhook`; all by default) says which events start it.
- **Not yet:** organisation-wide webhooks, batching several queue entries into one run, and
  X.509 signatures.

## Identity and access (phase 11)

- **RBAC and scopes:** Permissions (`crate::access::Perm`) cover project actions and organization
  administration (`org.*`). Roles are the three built-ins (`reader`, `writer`, `admin`) plus
  custom roles stored as permission sets. Role bindings (`role_bindings`) assign a role to a user
  or group at one of four scopes: `org`, `resource_group`, `project`, or `repo`. A user's
  effective permissions in a project or repository are the union of every matching binding.
- **Groups and resource groups:** Groups hold users (managed manually or synced from an SSO
  provider's group claims on sign-in). Resource groups bundle projects so a single binding reaches
  all of them. Safety checks prevent removing the last enabled site admin or the last manager of a
  project that has project-level managers.
- **SSO and directory auth:** OpenID Connect (PKCE + ID token/userinfo), OAuth 2.0, SAML 2.0
  (HTTP-POST AuthnRequest + XML Signature verification via `sso::xml`), and LDAP (`ldap3` bind +
  search + group lookup). Provider client secrets and bind passwords are encrypted with
  `SecretBox`. Account rules control auto-creation, allowed email domains, email linking, and
  group sync.
- **Two-factor authentication:** TOTP (`crate::totp`, SHA-1, 6 digits, 30 s step with ±1 skew and
  replay protection via `totp_last_step`) with encrypted secrets and 10 one-time recovery codes.
  Organizations and individual projects can require 2FA (`require_two_factor`), gating API/Git
  access until enrolled.
- **Settings and audit trail:** Organization settings (`settings` table, cached in `SettingsCache`)
  and project overrides (`project_settings`) control sign-up, password login policy, project
  creation, public projects, session lifetime, default branch, workspaces, and 2FA enforcement.
  Mutating API requests and sign-in events are recorded in `audit_events` with SQLite triggers
  forbidding `UPDATE`/`DELETE` and a SHA-256 hash chain verifiable via `/admin/audit/verify` and
  exportable as CSV or JSON Lines.

## Secrets and connectors (phase 12)

- **Versioning and rotation:** Local secrets keep an encrypted history in `secret_versions`
  (never exposing plaintext or ciphertext through the API). Updating or rotating appends a new
  version; `POST …/rollback` activates any earlier version. Rotation can use a provided value,
  a generated 32-byte URL-safe token, or an external connector sync, updating `rotated_at` and
  `next_rotation_at` according to `rotate_every_days`.
- **Access policies:** Each secret holds a `SecretPolicy` restricting which repository slugs
  (`repos`), branch patterns (`branches`), and pipeline trigger `events` may read it, plus an
  `allow_pull_requests` guard. `resolve_job_secrets` enforces the policy when a runner claims a
  job; denied claims fail the job immediately.
- **External connectors (`crate::connectors`):** Organization-wide (`/admin/connectors`) and
  project-scoped (`/projects/{project}/connectors`) connectors store encrypted authentication
  credentials (`SecretBox`) and support connection/authentication testing (`POST …/test`):
  - **HashiCorp Vault:** KV v1/v2 with Token or AppRole (`/v1/auth/approle/login`) and optional
    `X-Vault-Namespace`.
  - **AWS Secrets Manager:** Real AWS SigV4 (`AWS4-HMAC-SHA256`) signing or bearer token, custom
    endpoint support, and `GetSecretValue` / `ListSecrets`.
  - **Azure Key Vault:** OAuth 2.0 `client_credentials` or bearer token and Key Vault REST API.
  All connector requests resolve URLs via `resolve_url` (blocking loopback/private addresses
  unless `BYTEWHARF_REMOTES_ALLOW_PRIVATE` is set) and pin the HTTP client with redirects
  disabled.

## Workspaces II (phase 13)

- **Templates:** Organization-wide (`/admin/workspace-templates`) and project-scoped
  (`/projects/{project}/workspace-templates`) templates specify container image, home directory,
  CPU/memory limits, default environment variables, forwarded ports, and a first-start setup
  command.
- **Environment variables and secrets:** Workspaces accept custom `env`, `secretNames`, and
  `ports` at creation and via `PATCH /workspaces/{id}`. Bound project secrets (including external
  Vault/AWS/Azure secrets and `SecretPolicy` checks) are resolved at container start with event
  `workspace` and passed via the Docker CLI's environment, never its command line.
- **Port forwarding:** Declared TCP ports are published on `127.0.0.1::<port>` and proxied at
  `/_bytewharf/port/<port>/...` on the workspace origin (with WebSocket upgrade support) as well
  as over SSH `direct-tcpip`.
- **SSH workspace access:** Connecting over SSH as `ws-<label>` authenticates with the owner's
  registered SSH keys and attaches to the running container via `docker exec` for shell/exec
  commands or forwards ports via `direct-tcpip`.
- **Snapshots and monitoring:** `POST /workspaces/{id}/snapshots` commits the container image
  (`docker commit`) and exports the home volume (`docker cp`), and workspaces can be created
  from `snapshotId`. `GET /workspaces/{id}/metrics` reports live CPU, memory, network/block I/O,
  PIDs, and uptime via `docker stats`.

## Platform operations (phase 14)

- **Backups and restoration (`src/server/operations.rs`):** Portable pure-Rust ustar `.tar`
  archives with SHA-256 digests and `manifest.json`:
  - **Repository backups:** `/projects/{project}/repos/{repo}/backups` bundles all Git refs via
    `git bundle create --all` alongside repository LFS objects, allowing point-in-time repo
    restoration (`POST …/restore`) and archive download.
  - **Platform backups:** `/admin/backups` captures a consistent SQLite snapshot via `VACUUM INTO`
    plus `repos/`, `lfs/`, `registry/`, `build-files/`, and `workspace-snapshots/`. `POST …/verify`
    checks archive SHA-256, tar checksums, and `PRAGMA integrity_check`; `POST …/restore` validates
    and restores files and replaces the live database via SQLite's online Backup API.
- **Data retention (`retention_policies`):** Organization (`/admin/retention`) and per-project
  (`/projects/{project}/retention`) policies prune old finished runs, artifacts, unused caches,
  webhook deliveries, and excess backups automatically in `builds::upkeep` or via `POST
  /admin/retention/run`, leaving the hash-chained audit trail intact.
- **Quotas, concurrency, metering, and isolation (`project_quotas`):** Live usage metering
  (`/admin/usage`, `/projects/{project}/usage`) sums repositories, active runs, workspaces, Git,
  LFS, OCI registry, build files, and workspace snapshots. Quotas enforce repository, workspace,
  storage (`507 Insufficient Storage`), and atomic per-project concurrent run caps (`429 Too Many
  Requests` plus scheduler-level gating in `claim_job_with_limit`). Default CPU/memory limits
  (`default_job_cpus`, `default_job_memory`) apply to unannotated pipeline jobs and workspaces, and
  `BYTEWHARF_RUNNER_PIDS_LIMIT` adds container `--pids-limit` isolation.
- **System health, upgrades, and deployments:** `/healthz` and `/api/v1/health` expose probe
  status (`ok` / `maintenance` / `degraded`), `/admin/system` reports DB integrity, WAL checkpoint,
  migration versions, tool versions, runner/webhook stats, and upgrade checklists, `/admin/system/maintenance`
  toggles maintenance mode, and `deploy/` + `/admin/deployment` provide Docker Compose, Kubernetes,
  systemd, private-cloud air-gap templates, and remote runner manifests.

## Continuous delivery (phase 15)

- **Environments and groups (`src/server/cd.rs`, `src/store/cd.rs`):** Projects define
  `environment_groups` and `environments` (`development`, `staging`, `production`, `other`) with
  deployment URLs, protection rules (`minApprovals`, `requiredApprovers`, `allowedBranches`),
  non-secret key/value variables, and per-environment encrypted secrets (`environment_secrets`,
  sealed via `SecretBox` under `env-secret:<id>:<name>`).
- **Freeze windows and deployment templates:** Organization (`/admin/freeze-windows`) and project
  (`/projects/{project}/freeze-windows`) freeze windows block matching deployments with `423 Locked`
  (and gate CI jobs targeting those environments) during `[starts_at, ends_at]`. Reusable
  `deployment_templates` define default strategy, script, variables, and minimum approval gates.
- **Orchestration, approvals, history, and rollback:** `deployments` and `deployment_approvals`
  track deployment state (`pending_approval` -> `in_progress`/`queued` -> `succeeded`/`failed`/
  `cancelled`/`rolled_back`). Multi-environment `deployment_pipelines` promote releases across
  ordered stages (automatically when `autoPromote` is enabled, or manually via `POST …/promote`),
  and `POST …/rollback` restores any earlier succeeded deployment for that environment.
- **CI integration and notifications:** Pipeline jobs in `.bytewharf/pipeline.yaml` may specify
  `environment: <slug>` to enforce branch/freeze rules, automatically record tracked deployments,
  and inject `BYTEWHARF_ENVIRONMENT*`, environment variables, and decrypted environment secrets into
  claimed steps. Lifecycle changes emit `deployment` webhooks (`X-Bytewharf-Signature-256`) and
  in-app notifications to approvers and initiators.

## Deployment targets (phase 16)

- **Target adapters and credentials (`src/targets.rs`, `src/server/targets.rs`):** Organization
  (`/admin/targets`) and project (`/projects/{project}/targets`) targets support **Kubernetes**
  clusters, **Docker Engine** HTTP hosts, **SSH** hosts (real `russh::client` execution), and
  **Cloud** deployment endpoints. Credentials (tokens, SSH keys/passwords, cloud API keys) are
  encrypted with `SecretBox` under `deployment-target:<id>`, HTTP/SSH calls enforce private-network
  SSRF checks unless `BYTEWHARF_REMOTES_ALLOW_PRIVATE` is set, and `POST …/targets/deploy`
  orchestrates multi-cluster / multi-target rollouts.
- **Helm release lifecycle (`helm_releases`, `helm_release_revisions`):** Installs, upgrades, and
  rolls back Helm releases with immutable revision snapshots, deep-merges base `values.yaml` with
  environment-specific YAML overrides (`envValues`), renders release ConfigMaps, and optionally
  applies them to Kubernetes targets.
- **Kubernetes manifests and validation (`kubernetes_manifests`):** Pure-Rust multi-document YAML
  validator (`validate_kubernetes_manifest`) verifies `apiVersion`, `kind`, DNS-1123 metadata
  names, container definitions, and service ports before persisting or applying resources via the
  Kubernetes REST API across one or multiple clusters.

## Progressive delivery (phase 17)

- **Rollout strategies and state machine (`src/server/progressive.rs`, `src/store/progressive.rs`):**
  Supports reusable and ad-hoc **canary** (`10% -> 25% -> 50% -> 100%`), **blue-green**
  (`preview -> slot swap`), and **rolling** (`33% -> 66% -> 100%`) rollouts linked to tracked CD
  `deployments`. Blue-green rollouts automatically alternate `activeSlot` / `candidateSlot` (`blue`
  <-> `green`) per environment upon promotion.
- **Verification gates and metrics (`deployment_verifications`):** Before advancing any rollout
  step, `verify_rollout` runs configured **HTTP health probes**, **Kubernetes workload readiness
  checks** (querying `/apis/apps/v1/namespaces/{ns}/deployments/{workload}/status` against a
  registered Kubernetes target), and **HTTP JSON metric threshold rules** (`minThreshold` /
  `maxThreshold`), persisting each measured sample and latency.
- **Automated rollback:** When any verification health check, Kubernetes readiness probe, or
  metric threshold fails on a rollout with `autoRollback` enabled, the rollout immediately rolls
  back (`status = "rolled_back"`, traffic weight reset to `0%`, previous active slot preserved),
  marks the linked deployment `rolled_back`, and emits an `auto_rolled_back` deployment webhook.

## GitOps and Kubernetes resources (phase 18)

- **GitOps reconciliation (`src/gitops.rs`, `src/server/gitops.rs`):** `gitops_apps` bind a
  repository, branch, and path to a Kubernetes target with configurable `autoSync`, `selfHeal`, and
  reconciliation interval. `gitops_maintenance` and explicit `POST …/sync`, `POST …/drift`, and
  `POST …/remediate` endpoints read manifests directly from Git trees, diff live Kubernetes API
  objects (`spec`, `data`, `metadata.labels`) field-by-field (`diff_kubernetes_resource`), and
  automatically re-apply drifted manifests when self-healing is enabled.
- **CRD packaging, versioning, and dependencies (`crd_packages`, `crd_versions`, `crd_installations`):**
  Validates `CustomResourceDefinition` YAML (`apiextensions.k8s.io/v1`), extracts served
  `openAPIV3Schema` definitions, manages published versions and downloadable YAML packages, enforces
  semver dependency constraints across target cluster installations (`409 Conflict` when missing or
  outdated), and installs/upgrades CRDs directly via the Kubernetes API.
- **Custom Resource validation and deployment (`custom_resources`):** Validates Custom Resource YAML
  recursively against the installed CRD's `openAPIV3Schema` (`required` fields, types, nested objects,
  arrays) before deploying to the target cluster's custom resource collection path.

## Registry formats (phase 19)

- **Multi-format native protocol endpoints (`src/packages.rs`, `src/server/packages.rs`, `src/store/packages.rs`):**
  Mounted under `/pkg/{project}/{format}/...`, authenticating with session cookies, `Bearer`/`Basic`
  personal API tokens (`bwt_...`), or NuGet's `X-NuGet-ApiKey` header while enforcing project RBAC
  (`Perm::Read` vs `Perm::RegistryPush | Perm::CodeWrite`) and project storage quotas:
  - **Helm:** `GET index.yaml`, `GET charts/{file}`, and `POST api/charts`, plus `/helm/lint` and
    `/helm/package` endpoints that validate `Chart.yaml`, `values.yaml`, and Go templates, check
    semver dependency constraints against the project Helm repository (`409 Conflict` when missing),
    and build deterministic `.tgz` archives via pure-Rust RFC 1952 GZIP + ustar tar (`pack_tgz`).
  - **npm:**Scoped (`@org/pkg`) and unscoped packuments (`GET`/`PUT`) with base64 `_attachments`
    extraction, SHA-1 `shasum`, and `sha256-...` SRI integrity hashes.
  - **PyPI:** Multipart `twine` upload, PEP 503 name normalization (`normalize_pypi`), HTML
    `/simple/` indices with `#sha256=` anchors, and wheel/sdist download.
  - **Maven:** Hierarchical `group/artifact/version/file` storage with dynamic `maven-metadata.xml`
    generation and `.sha256`/`.sha1` sidecars.
  - **NuGet v3:** `/nuget/v3/index.json` service index, `.nupkg` push with pure-Rust ZIP `.nuspec`
    XML parsing, and `/nuget/v3-flatcontainer/` endpoints.
  - **Go modules (`GOPROXY`):** `@v/list`, `@v/{ver}.info`, `@v/{ver}.mod`, `@v/{ver}.zip`, and
    `@latest`.
  - **Generic artifacts:** Arbitrary versioned binary storage under `/generic/{name}/{ver}/{file}`.
- **External container registry integrations (`container_registries`):** Organization and project
  integrations for Docker Hub, GHCR, AWS ECR, Azure ACR, GCP Artifact Registry, and custom OCI v2
  registries, with credentials encrypted in `SecretBox` under `container-registry:<id>` and
  SSRF-safe health checks (`connectors::pinned_client` against `/v2/`).

## Registry operations (phase 20)

`src/server/registry_ops.rs`, `src/store/registry_ops.rs`, migration `0020`. Routes live under
`/api/v1/projects/{project}/registry/...`; reading needs `read`, changing needs `registry.push`.

- **Retention and cleanup policies:** per project, by format (`all`, `oci` or a package format), a
  name pattern (`*` wildcards), "keep the newest N", "delete after N days", and a protect regex.
  A run (`.../retention-policies/run`, `dryRun` to preview) deletes package versions and image
  tags; blobs no longer referenced are freed by the registry's hourly garbage collection. The
  `artifact_retention_maintenance` task applies every project's policies hourly.
- **Upstream proxies and caching:** generic and Maven downloads that miss locally are fetched from
  the project's upstreams for that format, in priority order, through `connectors::pinned_client`
  (resolved and pinned, private networks refused unless allowed, no redirects), capped at the
  upload size limit, and stored as package versions marked `cached_from_proxy_id`. A copy older
  than the proxy's TTL is refreshed on read; when the upstream is down the stale copy is served.
  Names that have any version published locally are never proxied (no dependency confusion).
  Credentials are sealed under `upstream-proxy:<id>`.
- **Replication:** rules push each package file of matching packages to
  `PUT <target>/pkg/<project>/replica?format&name&normalized&version&filename` on another
  Bytewharf server, authenticating with a token sealed under `artifact-replication:<id>`. Each
  transfer is recorded in `artifact_replication_runs`; the rule keeps a summary status.
- **Promotion:** package versions carry a `stage` (default `development`); promoting records
  from/to stages, can copy files into another project (push access needed there), and for images
  re-tags the same digest in place or in the other project.
- **Metadata:** JSON labels and annotations per artifact version.
- **Audit trail:** `artifact_audit_events` records caching, deletion, promotion, replication,
  received replicas, purges and metadata edits, filterable by format and action.

## Supply chain (phase 21)

`src/supply_chain.rs`, `src/server/supply_chain.rs`, `src/store/supply_chain.rs`, migration
`0021`. Covers software bills of materials, OSV vulnerability scanning, Ed25519 in-toto/DSSE
attestations, SLSA provenance, and verification policies:

- **Signing keys:** Per-project Ed25519 keys (`signing_keys`, private seed sealed with `SecretBox`
  under `signing-key:<key_id>`), generated on first signature and rotatable via
  `POST /projects/{project}/supply-chain/keys/rotate` while keeping retired keys for verification.
- **SBOMs:** Accepts CycloneDX / SPDX JSON uploads or generates CycloneDX from repository lockfiles
  (`Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `go.mod`, `poetry.lock`,
  `requirements.txt`, `pom.xml`, etc.), indexes components (`sbom_components`) for component search,
  and automatically signs SBOMs/provenance on pipeline build artifacts and container pushes.
- **OSV advisory database & vulnerability scanning:** Admins import OSV advisories (`/api/v1/advisories`),
  rescan SBOM components against affected version ranges, and track findings per project
  (`open`, `ignored`, `fixed`) with severity filtering.
- **SLSA provenance, attestations, & verification:** Signs DSSE in-toto envelopes (`IN_TOTO_PAYLOAD`)
  for pipeline runs and artifacts, and `POST /projects/{project}/supply-chain/verify` evaluates
  attestation signatures, provenance presence, and severity thresholds (`failOn`).

## Security scanning and findings (phase 22)

`src/scanners.rs`, `src/server/scanners.rs`, `src/store/scanners.rs`, migration `0022`. Implements
STO-style multi-scanner orchestration, policy gates, finding prioritization/remediation, dashboards,
compliance reporting, and external scanner integrations:

- **Built-in multi-scanner suite & SARIF 2.1 ingestion:**
  - **SAST (`scan_sast`):** Multi-language static checks for SQL injection (CWE-89), shell command
    injection (CWE-78), DOM XSS sinks (CWE-79), disabled TLS verification (CWE-295), weak crypto
    hashes (CWE-327), unsafe deserialization (CWE-502), and dynamic `eval()`.
  - **SCA & Dependency scanning:** Runs `supply_chain` lockfile extraction directly against OSV
    advisories (`advisory_matches`) with upgrade version suggestions.
  - **Container scanning:** Inspects `Dockerfile`/`Containerfile` security (root user, `:latest` tag,
    baked `ENV`/`ARG` secrets, unverified `curl | sh`, missing `HEALTHCHECK`) and image SBOM CVEs.
  - **IaC & Kubernetes scanning:** Checks Terraform, Docker Compose, CloudFormation, and Kubernetes
    YAML manifests for `0.0.0.0/0` ingress, unencrypted storage, IAM wildcards, `privileged: true`,
    `hostNetwork`/`hostPID`/`hostPath`, dangerous Linux capabilities, and missing resource limits.
  - **Secret leak detection (`scan_secrets`):** Detects AWS keys, GitHub/Stripe/Slack/Bytewharf
    tokens, PEM private keys, and hardcoded credentials with mandatory masking (`****`).
  - **License compliance:** Checks dependency SPDX licenses against policy deny-lists.
  - **SARIF v2.1.0 (`ingest_sarif`, `export_sarif`):** Normalizes external Semgrep/Trivy/Gitleaks
    results into `security_findings` and exports open project findings as SARIF.
- **STO Orchestration, Deduplication, Prioritization & Remediation:** Runs compute unique SHA-256
  fingerprints (`deduplicated_count`), score priority `0..100` (`P0`–`P3` SLA tiers), evaluate
  `security_policies` (`maxCritical`, `maxHigh`, `maxMedium`, `blockSecrets`, `deniedLicenses`),
  and support triage (`open`, `in_progress`, `resolved`, `suppressed`, `false_positive`) plus
  automated remediation step/patch generation (`POST …/findings/{id}/remediate`).
- **Dashboards, Audit Trails & Compliance (`security_compliance_reports`):** Aggregates severity,
  category, priority, top risky files, risk score, and MTTR; records `security_audit_events`; and
  evaluates **SOC 2**, **ISO 27001**, **OWASP Top 10**, **NIST 800-53**, and **PCI-DSS** with
  JSON and Markdown export.

## Infrastructure as code (phase 23)

`src/iac.rs`, `src/server/iac.rs`, `src/store/iac.rs`, migration `0023`. Manages declarative multi-cloud
infrastructure lifecycles across **Terraform**, **OpenTofu**, **Terragrunt**, **AWS CDK**, and
**Ansible**:

- **Private module registry, templates & versioning:** Publishes versioned HCL modules
  (`iac_modules`, `iac_module_versions`) with native Terraform registry discovery at
  `/iac-registry/{project}/modules/{ns}/{name}/{provider}/versions`, plus reusable org and project
  `iac_templates`.
- **Workspaces, variables & HTTP remote state:** `iac_workspaces` support Git repository sources or
  inline definitions, `SecretBox`-encrypted secret variables (`iac-var:<ws_id>:<key>`), explicit
  workspace locking, immutable Terraform v4 JSON state snapshots (`iac_state_versions`), and a
  native HTTP remote state backend at `/pkg/{project}/tfstate/{workspace}` (`GET`, `POST`, `LOCK`,
  `UNLOCK`).
- **Planning, cost estimation, policies, approvals & rollback:** Computes deterministic add/change/destroy
  diffs (`plan_changes`), estimates monthly multi-cloud run rates (`estimate_resource_monthly_cost`),
  enforces `iac_policies` (budget caps, delta limits, `blockDestroy`, `forbidPublicIngress`,
  `requireEncryption`, `allowedClouds`), gates applies behind approvals, and rolls back to prior
  state serials.
- **Drift detection, remediation & multi-cloud tracking:** `detect_drift` identifies modified,
  deleted-out-of-band, and unmanaged resources across AWS, GCP, Azure, Kubernetes, and Ansible, and
  `remediate` restores desired state.

## Database DevOps (phase 24)

`src/db_devops.rs`, `src/server/db_devops.rs`, `src/store/db_devops.rs`, migration `0024`. Implements
versioned database schema management, automated migration validation and testing, multi-stage
release pipelines, approvals, rollback, and schema drift detection:

- **Schema versioning & SQL validation (`validate_migration_sql`):** Tracks immutable `up_sql`,
  `down_sql`, `test_sql`, and SHA-256 checksums (`db_schema_versions`); blocks unqualified `DELETE`/
  `UPDATE` without `WHERE` and unacknowledged destructive `DROP`/`TRUNCATE` statements.
- **Sandbox testing (`run_sandbox_migration_test`):** Clones each managed database into an isolated
  temporary SQLite instance, runs `up_sql`, asserts every query in `test_sql`, and verifies
  `down_sql` rollback succeeds before promotion.
- **Release orchestration, approvals & rollback:** `db_pipelines` orchestrate sequential database
  environment deployments (`db_environments`), halting on drifted targets or environments with
  `requiresApproval`, executing transactions safely against `<data>/db-devops/<project_id>/env-<id>.db`,
  and supporting `POST …/db/environments/{id}/rollback`.
- **Schema introspection, drift detection & audit trail:** Introspects live `sqlite_master` tables,
  columns, and indexes, diffs against the last applied snapshot (`diff_schemas`), and records all
  lifecycle actions in `db_audit_events`.

## Feature flags and experiments (phase 25)

`src/feature_flags.rs`, `src/server/feature_flags.rs`, `src/store/feature_flags.rs`, migration
`0025`. Provides progressive feature delivery, user segmentation, SDK endpoints, analytics, and A/B
experimentation:

- **Flags, segments & environment targeting:** Boolean/string/number/JSON `feature_flags` with
  per-environment rules (`flag_environment_configs`), reusable attribute/include/exclude segments
  (`flag_segments`), individual user targets, and deterministic SHA-256 percentage bucketing
  (`consistent_bucket`).
- **Progressive rollouts, scheduling, approvals & snapshot rollback:** Stepped rollout increments
  (`POST …/advance`), scheduled/approval-gated `flag_change_requests`, immutable versioned
  `flag_config_snapshots` with 1-click rollback, and stale-flag archival/cleanup.
- **SDKs & analytics (`bwsdk_...`):** Environment-scoped SDK keys power `/sdk/flags/config`,
  `/sdk/flags/evaluate`, and `/sdk/flags/track`, recording exposure and conversion `flag_events`.
- **A/B experiments & comparisons (`experiments`):** Tracks control vs treatment conversions, computes
  relative uplift, two-proportion z-score, p-value, statistical significance, and 1-click winner
  rollout (`POST …/complete`).

## Testing and quality (phase 26)

`src/testing.rs`, `src/server/testing.rs`, `src/store/testing.rs`, migration `0026`. Extends
pipeline `test_results` with full test orchestration, coverage gating, flakiness management, and
root-cause failure analysis:

- **Ephemeral test environments (`test_environments`):** TTL-managed preview sandboxes with branch,
  commit, base URL, environment variables, automatic expiry, and teardown (`POST …/teardown`).
- **API, Browser, UI & E2E suites (`test_suites`, `test_suite_runs`, `test_case_executions`):**
  Structured test suites executing SSRF-checked HTTP API requests (status, headers, JSONPath,
  regex, latency SLA), DOM/title/selector/accessibility checks on live or inline HTML across
  browser/viewport configurations, multi-step E2E sequences, and automated retry execution.
- **Coverage reporting (`coverage_reports`):** Ingests LCOV, Cobertura XML, and JSON coverage
  reports, computes per-file and overall line/branch/function percentages, calculates PR/branch
  deltas, and enforces minimum threshold gates.
- **Flakiness detection & quarantine (`test_quarantines`):** Aggregates run-to-run pass/fail flip
  rates across both `test_case_executions` and CI `test_results`, enabling 1-click test
  quarantine and automatic skip during suite runs.
- **Failure identification & analysis (`test_failure_clusters`):** Normalizes failure messages into
  deterministic signatures, classifies root causes (`timeout`, `selector_missing`, `a11y_violation`,
  `http_5xx`, `auth_failure`, `assertion_mismatch`), attributes `first_commit_sha`, and tracks triage
  state.

## Chaos engineering (phase 27)

`src/chaos.rs`, `src/server/chaos.rs`, `src/store/chaos.rs`, migration `0027`. Enables controlled
resilience testing with strict safety guardrails:

- **Fault catalog (`chaos_experiments`):** Supports Kubernetes (`pod_kill`, `pod_network_delay`,
  `container_kill`, `node_drain`), infrastructure (`disk_fill`, `host_reboot`, `zone_outage`,
  `clock_skew`), network (`network_latency`, `packet_loss`, `dns_block`, `egress_blackhole`),
  compute (`cpu_stress`, `memory_stress`, `io_stress`), and service (`service_503`,
  `dependency_drop`, `rate_limit_throttle`) faults with concrete driver plans (`build_fault_plan`).
- **Blast-radius control (`chaos_blast_policies`):** Caps maximum target percentages and concurrent
  targets, mandates steady-state hypotheses, and blocks unapproved production experiments.
- **Steady-state probing, scheduling & rollback (`chaos_experiment_runs`):** Evaluates HTTP health
  and SLO thresholds before, during, and after fault injection, supports cron scheduling via
  `crate::cron::Schedule`, ingests live monitoring samples (`POST …/samples`), and triggers
  automatic or operator rollback (`POST …/rollback`) on breach.
- **GameDays & resilience scorecards (`chaos_gamedays`):** Chains experiments into multi-fault
  resilience drills and aggregates project resilience scores and letter grades (`A`–`F`).

## Observability and reliability (phase 28)

`src/observability.rs`, `src/server/observability.rs`, `src/store/observability.rs`, migration
`0028`. Unifies telemetry, SLO error-budget tracking, alerting, and incident root-cause analysis:

- **Logs, metrics & distributed traces (`obs_logs`, `obs_metrics`, `obs_spans`):** Ingests and
  searches structured service logs by level/service/trace ID, APM/infrastructure/deployment metrics,
  and OpenTelemetry-style spans (`GET …/traces/{traceId}`).
- **Continuous error tracking (`obs_error_issues`):** Normalizes exceptions into deterministic
  fingerprints, aggregates occurrence counts, and flags regressions automatically when a resolved
  fingerprint recurs.
- **SLO/SLI/SLA error budgets & alert rules (`obs_slos`, `obs_alert_rules`, `obs_alerts`):**
  Calculates SLI compliance, error budget remaining percentage, and burn rate (`evaluate_slo`),
  evaluates metric thresholds (`POST …/alerts/evaluate`), and auto-opens critical incidents.
- **Incident correlation, MTTR & integrations (`obs_incidents`, `obs_integrations`):** Correlates
  incidents with recent deployments, failed pipeline runs, regressed errors, error trace spans, and
  firing alerts (`correlate_incident_signals`), tracks MTTR on resolution, and supports health-checked
  Prometheus/Datadog/Grafana/PagerDuty/Opsgenie integrations.

## Developer portal (phase 29)

`src/portal.rs`, `src/server/portal.rs`, `src/store/portal.rs`, migration `0029`. Internal
developer portal unifies service ownership, self-service templates, and engineering standards:

- **Software & service catalog (`catalog_entities`, `catalog_dependencies`):** Registers services,
  APIs, websites, libraries, databases, and queues with owner teams, lifecycle/tier metadata,
  TechDocs Markdown, searchable discovery (`?q=&kind=&tier=&ownerTeam=`), and cycle-aware upstream/
  downstream dependency impact mapping (`analyze_dependency_graph`).
- **Golden Path & self-service workflows (`portal_templates`, `portal_workflow_runs`):**
  Parameterized service, infrastructure, and deployment blueprints render pipeline YAML and README
  scaffolding (`render_golden_path`) while auto-registering newly provisioned catalog entities.
- **Service scorecards, standards & DX analytics (`portal_scorecard_rules`,
  `portal_scorecard_evals`, `portal_onboarding_tasks`):** Evaluates ownership, docs, endpoints,
  linked repos, live SLO presence, and open critical/high security findings (`gold`/`silver`/
  `bronze`), tracks onboarding checklists, and computes platform engineering productivity metrics.

## Cost management (phase 30)

`src/cost.rs`, `src/server/cost.rs`, `src/store/cost.rs`, migration `0030`. Provides unified
multi-cloud, Kubernetes, and AI FinOps visibility and automated savings:

- **Multi-cloud, Kubernetes & team chargeback (`cost_records`):** Tracks AWS, Azure, GCP,
  Kubernetes namespace/cluster, and shared resource spend with CPU/memory utilization and automatic
  team chargeback/showback percentages (`GET …/cost/dashboard`).
- **AI infrastructure & LLM token costs (`ai_usage_costs`):** Records prompt/completion tokens,
  model names, GPU hours, and automated token cost estimation (`estimate_llm_cost_usd`).
- **Anomaly detection, budgets & forecasting (`cost_anomalies`, `cost_budgets`):** Compares new
  service spend against historical baselines to flag spikes (`detect_cost_anomaly`), evaluates
  monthly burn forecasts (`forecast_monthly_spend`), and fires threshold/exceeded budget alerts.
- **Utilization optimization & idle shutdown (`cost_recommendations`):** Detects idle or
  over-provisioned cloud/container resources (`recommend_for_utilization`) and records automated
  shutdown or right-sizing remediation actions (`POST …/apply`).

## Engineering insights (phase 31)

`src/insights.rs`, `src/server/insights.rs`, `src/store/insights.rs`, migration `0031`. Aggregates
live native delivery telemetry (`pipeline_runs`, `run_jobs`, `pull_requests`, `deployments`,
`obs_incidents`) alongside cross-platform signals:

- **DORA metrics & benchmarking (`compute_engineering_insights`):** Computes deployment frequency,
  lead time for changes, change failure rate, and MTTR over configurable lookback windows, grading
  each project as `Elite`, `High`, `Medium`, or `Low` (`classify_dora_tier`).
- **Build, deployment & productivity analytics:** Calculates CI pipeline p50/p95 durations, job
  failure trends, merged PR cycle times, and team activity breakdowns from both native tables and
  cross-platform `insight_external_signals`.
- **Bottlenecks, KPIs & custom reporting (`insight_kpis`, `insight_reports`):** Flags slow/failing
  CI stages, review delays, and high change-failure rates (`identify_bottlenecks`), tracks
  custom KPI targets, and generates exportable Markdown/JSON executive reports.

## Release management (phase 32)

`src/releases.rs`, `src/server/releases.rs`, `src/store/releases.rs`, migration `0032`. Provides
governed multi-stage release orchestration, calendars, and rollback:

- **SemVer releases, release notes & artifact linking (`releases`):** Validates SemVer tags
  (`validate_semver`), automatically compiles categorized Markdown release notes from commit subjects
  and linked artifacts (`generate_release_notes`), and binds ServiceNow/Jira change ticket
  references.
- **Change impact analysis (`analyze_change_impact`):** Scores release blast radius from affected
  Tier-1 catalog services, catalog dependencies, open incidents, open critical vulnerabilities, and
  changed-file volume.
- **Approvals, freeze calendars & promotion (`release_approvals`, `release_calendar_windows`):**
  Gates environment promotions behind CAB approvals and active calendar freeze windows while
  recording immutable audit events (`release_events`) and 1-click rollback (`POST …/rollback`).

## Integrations (phase 33)

`src/integrations.rs`, `src/server/integrations.rs`, `src/store/integrations.rs`, `src/bin/bw.rs`,
migration `0033`. Connects external developer tools alongside GraphQL, OpenAPI, CLI & Terraform
provider discovery:

- **Encrypted external connectors & health monitoring (`platform_integrations`):** Supports GitHub,
  GitLab, Bitbucket, Jenkins, Jira, Slack, Teams, AWS, Azure, GCP, and custom webhooks with AEAD-
  sealed credentials (`secrets.seal`), SSRF-safe health checks (`POST …/health`), and provider-native
  payload formatting (`format_provider_payload`).
- **Event orchestration & delivery tracking (`integration_orchestrations`, `integration_deliveries`):**
  Dispatches outbound webhooks/issues/build triggers cleanly with delivery audit logs.
- **REST/OpenAPI, GraphQL, `bw` CLI & Terraform provider:** Exposes `/api/v1/openapi.json`,
  `/api/v1/graphql` (`execute_graphql_query`), `/.well-known/terraform.json` + provider resource
  schema, and the `bw` command-line binary (`src/bin/bw.rs`).

## Application and AI security (phase 34)

`src/appsec.rs`, `src/server/appsec.rs`, `src/store/appsec.rs`, migration `0034`. Covers runtime
application, API, and LLM protection alongside active DAST:

- **Dynamic Application Security Testing (`dast_scans`):** Runs SSRF-checked HTTP security probes
  inspecting CSP/HSTS/XFO headers, permissive CORS wildcards, database error leaks, and reflected XSS
  markers (`analyze_dast_response`).
- **API security testing & posture management (`api_security_endpoints`):** Tracks endpoint auth,
  TLS, rate limiting, schema validation, and PII exposure scores (`evaluate_api_posture`).
- **RASP, AI firewall & runtime threat detection (`ai_firewall_policies`, `runtime_threats`):**
  Detects and blocks SQLi, XSS, and path traversal payloads (`inspect_runtime_request`), evaluates
  LLM prompt-injection jailbreaks, AWS/API secret leaks, and PII leakage (`inspect_ai_prompt`), and
  logs actionable threat telemetry.

## AI and autonomous delivery (phase 35)

`src/ai.rs`, `src/server/ai.rs`, `src/store/ai.rs`, migration `0035`. Embeds governed AI assistance,
autonomous SDLC agents, an SDLC knowledge graph, and Model Context Protocol (MCP) support:

- **Agent Marketplace, custom agents & SDLC synthesis (`ai_agents`, `ai_agent_runs`):** Ships
  built-in pipeline, code review, SRE, security/IaC/K8s remediation, QA/coverage, flag cleanup, and
  FinOps optimization agents grounded in live cross-module context (`synthesize_sdlc_agent`).
- **Execution policies, HITL approvals & auditing (`ai_agent_policies`, `ai_agent_audit`):**
  Enforces per-agent scopes, blocks unauthorized mutations, gates production or deployment actions
  behind human-in-the-loop approvals (`POST …/approve`), and writes immutable audit records.
- **SDLC knowledge graph & MCP (`sdlc_graph_nodes`, `sdlc_graph_edges`, `ai_mcp_servers`):**
  Synchronizes catalog entities, services, incidents, findings, flags, and cost signals across
  modules (`retrieve_sdlc_context`), registers external MCP servers, and serves `/api/v1/mcp` JSON-
  RPC (`initialize`, `tools/list`, `tools/call`).

## Scale and resilience (phase 36)

`src/scale.rs`, `src/server/scale.rs`, `src/store/scale.rs`, migration `0036`. Completes
enterprise high availability, multi-region disaster recovery, distributed scheduling, and compliance
verification:

- **High availability & distributed execution (`ha_cluster_nodes`):** Tracks control-plane/worker
  heartbeats with TTL leases, supports leader election (`POST …/nodes/elect`), and routes work to
  least-loaded healthy nodes with region affinity (`select_distributed_node`).
- **Horizontal scaling (`scaling_policies`):** Computes desired worker pool replicas from queued job
  demand (`compute_autoscaling_desired`).
- **Multi-region DR & enterprise compliance (`cluster_regions`, `dr_failover_drills`,
  `enterprise_compliance_reports`):** Manages primary/replica/failover regions, runs live DR failover
  promotions verifying backup readiness, RPO, and RTO, and evaluates SOC2/ISO27001/HIPAA/FedRAMP
  compliance controls (`evaluate_enterprise_compliance`).

## Platform completions (LFS locks, runner executors, built-in autoscaler, shared image cache)

`src/completions.rs`, `src/server/completions.rs`, `src/server/lfs.rs`, `src/runner.rs`,
`src/pipeline.rs`, `src/store/completions.rs`, migration `0037`. Tested end to end with real
`bytewharf-runner` processes in `tests/completions.rs`.

- **Git LFS file locking:** the Git LFS locks API (`GET/POST <repo>.git/info/lfs/locks`,
  `POST …/locks/verify`, `POST …/locks/{id}/unlock`) over HTTP and SSH, plus the same locks in
  the web API. Locking a locked path answers `409` with the existing lock; unlocking someone
  else's lock needs `force` and project-admin rights. Repositories have a *File locks* tab.
- **Executors:** a runner's `BYTEWHARF_RUNNER_EXECUTOR` is `docker` (default), `podman` (same
  steps through the Docker-compatible `podman` command line) or `shell` (alias `native`): steps
  run on the runner's host in a fresh directory per job, with `sh` (or a batch file on Windows
  without `sh`). Host steps get a clean environment (a few variables a shell needs plus the job's
  own variables and secrets; never the runner's token). Artifacts, caches and test reports work
  as for container jobs, archived with the system `tar`. Jobs pick an executor with
  `executor:`; jobs without one need a container runner, and runners only claim jobs they can run.
- **Built-in autoscaler:** policies (labels, executor, min/max runners, jobs per runner,
  cooldown) are evaluated against the queue every 10 s by the pipeline maintenance loop, or on
  demand from the admin Runners page. Scaling up
  registers a runner; a policy without a provisioning webhook then starts an ephemeral
  `bytewharf-runner` process on the server's machine (`BYTEWHARF_RUNNER_BINARY`, by default the
  one next to the server program; logs in `<data>/autoscaler/`). It takes one job and exits, and
  the next tick retires its registration. A policy with a webhook sends the runner token there
  for an outside provisioner to start the runner instead. Scaling down stops idle runners.
- **Shared image cache:** container runners keep `docker save` archives of step images on the
  server, per project (`PUT /api/v1/runner/job/layer-cache/{scope}/{digest}`, checked against
  the SHA-256 digest; `GET …/layer-cache/blobs/{digest}`). A runner that lacks an image loads it
  from there with `docker load` instead of pulling it; one that has an image the server lacks
  uploads it. Entries count hits, expire after 14 days, count towards the storage quota and can
  be deleted or pruned from the project (shown on its Usage page); a blob file is removed only
  when no project refers to it.

## Security model notes

- Responses carry `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin` and
  `X-Frame-Options: SAMEORIGIN`; registry, package and git responses are additionally sent with
  `Content-Security-Policy: sandbox`, and manifests are accepted only with OCI/Docker media types.
  Web app pages get a CSP that runs only the app's own scripts and connects only to this site.
- **Runner placement.** Runners have an `isolated` flag only site admins set. With the
  organization setting `requireIsolatedRunners`, a runner takes a job only if it is isolated —
  flagged *and* claiming with a `sandbox` (the gVisor runtime it runs steps under, reported by
  `BYTEWHARF_RUNNER_ISOLATED=1`) — or the job's project is in `trustedRunnerProjects` (ids, so a
  re-created project with the same slug is not trusted). The check is in the claim query's
  filter (`OrgSettings::runner_may_take`), and the autoscaler counts only the jobs a policy's
  runners could take. Built-in autoscaler policies (no webhook) cannot be isolated.
  `deploy/runner/setup-isolated-runner.sh` prepares a machine: gVisor, `icc: false`, public DNS,
  and an iptables chain on `docker0` that rejects private, link-local and metadata addresses
  (except the server's own host and port) and all traffic to the machine itself.
- Failed passwords are throttled per account (10 per 15 minutes) and per address (50), over the
  sign-in form and HTTP Basic auth alike; one-time codes are throttled per account (10). Counts
  live in memory (`src/server/ratelimit.rs`).
- Delegated organization managers can only create or widen roles, and join or re-point groups,
  within permissions they hold themselves.
- Sign-in providers never link by email to site admins or two-factor accounts; linking a local
  account by email removes its password, sessions, tokens and SSH keys. SSO flows are bound to
  the starting browser with a `bw_sso` cookie.
- Remote git operations pin the addresses that passed the private-network check
  (`http.curloptResolve`); the check also covers NAT64, 6to4, Teredo and IPv4-compatible IPv6.
- Deployment targets, repositories and environments named by GitOps apps, CRD installs and
  rollouts must belong to the project (or be organization targets). Release references are
  limited to version/tag characters before they reach any target, and SSH targets can pin a host
  key fingerprint (`hostKeyFingerprint`).
- Jobs that deploy to an environment needing approval wait (`waiting`) until the deployment is
  approved; rejection fails them. Direct rollouts and multi-target deploys into such
  environments need someone who could approve them.
- Pipeline caches are stored per branch: a job restores its own branch's cache, then the default
  branch's, never another branch's.
- Workspaces only receive project secrets when their owner holds `secrets.manage`.
- Changing a connector's settings needs its secret entered again; external secret paths may not
  contain `..` or escapes.
