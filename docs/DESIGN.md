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
| 7. Integrations | Issues linked to pull requests and commits, outgoing webhooks signed with HMAC, SSH Git access, Postgres store | An issue closes when its pull request merges, and a webhook receiver verifies the event |
| 8. Continuous delivery | Environments (e.g. staging, production) with their own secrets and protection, deployment pipelines, manual approval gates, one deployment at a time per environment, history and rollback | A merge to main deploys to staging, waits for approval, then deploys to production; a rollback redeploys the previous version |
| 9. Deployment strategies | Deploy targets (Kubernetes, Docker hosts), rolling, blue-green and canary rollouts, health verification from HTTP checks and metrics, automatic rollback | A canary that fails its health check rolls back without anyone acting |
| 10. Feature flags | Flags per project and environment, targeting rules and percentage rollouts, evaluation API with SDK keys, flag change audit log, stale-flag report | An app reads a flag through the evaluation API and a percentage rollout changes it for a stable share of users |
| 11. Supply-chain security | Secret and dependency scanning in pipelines, image vulnerability scanning and SBOMs in the registry, findings per repo with triage, policies that block merges or deployments | A pull request adding a leaked key or a critical vulnerability is blocked |
| 12. Insights | Delivery metrics (deployment frequency, lead time, change failure rate, time to restore), pipeline and runner usage, audit log UI | The project page shows its delivery metrics from real deployments |

Phases 1-6 are done; later phases extend Bytewharf from a developer platform toward a full
delivery suite, each building on the earlier ones. Phase 2 shipped merge commit, squash and fast-forward; rebase merges and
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
- **Isolation:** each run gets a fresh Docker volume; steps run with `no-new-privileges`, never
  with the Docker socket, and are removed when they finish.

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
