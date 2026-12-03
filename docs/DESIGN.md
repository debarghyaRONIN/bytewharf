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
|  └─ workspaces (dev containers + code-server, via Docker API)                                |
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

Phases 1-4 are done. Phase 2 shipped merge commit, squash and fast-forward; rebase merges and
branch protection are deferred.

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

Later phases add a Docker Engine API client (bollard, Apache-2.0), an OCI registry, the Dev
Containers CLI (MIT) and code-server (MIT).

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
