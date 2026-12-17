# Bytewharf

A self-hosted DevOps platform: Git hosting, pull requests, CI pipelines, an artifact registry and
browser-based development environments, shipped as one Rust binary with a React UI.

**Status:** phases 1-36 done, all 485 roadmap items (see the roadmap): accounts, projects, roles, Git over HTTP and SSH, Git LFS, repository
import and mirroring, code browsing, verified commit signatures, code owners, a merge queue,
webhooks and URL-triggered pipelines, pipelines of parallel jobs (needs, matrices, conditions,
retries, approvals, templates, chained and generated pipelines, schedules), artifacts, caches,
test reports with history, runner labels and a pipeline editor,
pull requests (diffs, comments, reviews, merge commit / squash / fast-forward, conflict detection),
CI pipelines (Docker steps run by a separate runner, live logs, PR checks, encrypted secrets),
a container registry (`docker push`/`pull`, multi-platform images, pushes from pipelines),
browser workspaces (VS Code via code-server, one container per workspace, idle shutdown), and
branch protection with rebase merges.
Needs git 2.40 or newer.
See [docs/DESIGN.md](docs/DESIGN.md) for the architecture and [docs/ROADMAP.md](docs/ROADMAP.md)
for what comes next.

## Run it

Needs Rust (stable), Node.js 20+ and `git`.

```sh
cd web && npm ci && npm run build && cd ..
cargo run --release
```

Open http://127.0.0.1:3200. The first account you create becomes the site admin.

| Variable | Default | Meaning |
| --- | --- | --- |
| `BYTEWHARF_ADDR` | `127.0.0.1:3200` | Listen address (loopback only by default) |
| `BYTEWHARF_BASE_URL` | `http://<addr>` | Public URL, used in clone URLs |
| `BYTEWHARF_DATA_DIR` | `data` | Database and repositories |
| `BYTEWHARF_OPEN_SIGNUP` | `false` | Let anyone create an account |
| `BYTEWHARF_SECRET_KEY` | `<data>/secret.key` | Base64 32-byte key that encrypts pipeline secrets; generated on first start if unset. Back it up separately from the database. |

## Branch protection

Each repository's **Branch rules** tab lists rules for branch-name patterns (`main`, `release/*`;
`*` matches any characters, including `/`). Project admins manage them. A rule can:

- require a pull request: pushes to an existing matching branch are refused, so it changes only
  by merging;
- require approvals (from writers other than the author; "changes requested" also blocks), counting
  only approvals of the latest commit if you choose;
- require the latest pipeline run on the pull request's commit to have passed;
- block force pushes and deletion;
- let project admins bypass it: their pushes pass, and they may merge past it by ticking a box.

When several rules match a branch, the strictest setting of each applies. Pushes are checked by a
pre-receive hook the server runs (kept in `<data>/repos/.hooks`), so the rules apply to every push
over HTTP, including from workspaces and pipelines.

Pull requests merge with a merge commit, a squash, a fast-forward, or a rebase, which replays each
commit on the target branch keeping its author and message. A rebase refuses branches that contain
merge commits or whose commits do not apply cleanly.

## Git over SSH, LFS, imports and mirrors

Add a public key under **Settings → SSH keys**, then clone with the SSH URL a repository page shows
(`ssh://git@<host>:2222/<project>/<repo>.git`). Git LFS works over HTTP and SSH with no set-up:
`git lfs track`, commit and push as usual. File locking works too: `git lfs lock <path>`, `git lfs locks`,
`git lfs unlock <path>` (project admins can `--force` someone else's lock).

To import a repository, tick **Import from another server** when creating one and give its http(s)
URL, plus a username and password or token for a private one. Tick **Keep it as a read-only
mirror** to keep fetching changes (every hour, or on demand from the **Mirrors** tab); pushes to a
mirror are refused until its pull remote is removed. Under **Mirrors**, project admins can also add
push mirrors: servers that receive every branch and tag after each change.

| Variable | Default | Meaning |
| --- | --- | --- |
| `BYTEWHARF_SSH_ADDR` | `127.0.0.1:2222` | Address for Git over SSH; `off` turns SSH off |
| `BYTEWHARF_SSH_PUBLIC` | base URL's host with the SSH port | `host:port` shown in SSH clone URLs |
| `BYTEWHARF_RUNNER_CONCURRENCY` | `1` | (runner) How many jobs a runner runs at once |
| `BYTEWHARF_RUNNER_LABELS` | (none) | (runner) Comma-separated labels jobs can ask for with `runs_on` |
| `BYTEWHARF_RUNNER_EPHEMERAL` | off | (runner) `1`: run one job and exit, for autoscaled runners |
| `BYTEWHARF_RUNNER_EXECUTOR` | `docker` | (runner) `docker`, `podman`, or `shell` to run steps on the runner's host; jobs choose with `executor:` |
| `BYTEWHARF_RUNNER_RUNTIME` | (Docker's default) | (runner) Container runtime for steps, e.g. `runsc` for gVisor |
| `BYTEWHARF_RUNNER_NETWORK` | (Docker's default bridge) | (runner) Docker network for step containers |
| `BYTEWHARF_RUNNER_ISOLATED` | off | (runner) `1`: isolated mode, see [isolated runners](#isolated-runners) |
| `BYTEWHARF_RUNNER_BINARY` | next to the server | `bytewharf-runner` program the built-in autoscaler starts |
| `BYTEWHARF_REMOTES_ALLOW_PRIVATE` | `false` | Let imports, mirrors and webhooks reach loopback and private-network servers |

## Code review and events

- **Signed commits**: commits signed with an SSH key (Settings → SSH keys) or an OpenPGP key
  (Settings → OpenPGP keys) by its owner show as *Verified*. A branch rule can refuse pushes that
  add commits without a verified signature.
- **Code owners**: put `<pattern> @user …` lines in `.bytewharf/CODEOWNERS` (or `CODEOWNERS`, or
  `docs/CODEOWNERS`). With the *Require code owner review* rule, each changed path needs an
  approval from one of its owners.
- **Merge queue**: with the *Merge through the merge queue* rule, the merge button queues the pull
  request instead. Each entry is tested as merged on the branch's latest commit (a run with event
  `merge_queue`) and lands only if it passes. The repository's **Automation** tab shows the
  queue.
- **Webhooks** (project **Webhooks** tab) post signed JSON for pushes, pull request activity and
  pipeline runs, with a delivery log and redelivery.
- **Pipeline triggers** (**Automation** tab) are secret URLs: `curl -X POST -d @payload.json
  <url>` starts the pipeline, which reads the body from `$BYTEWHARF_TRIGGER_PAYLOAD`.

## Pipelines

Add `.bytewharf/pipeline.yaml` to a repository:

```yaml
image: alpine:3                 # default image for steps
branches: [main, "release/*"]   # pushes to other branches run only for open pull requests
triggers: [push, pull_request]  # also merge_queue and webhook; all four by default
timeout_minutes: 30             # whole run (default 60)
steps:
  - name: test
    run: |
      echo "testing $BYTEWHARF_COMMIT"
  - name: deploy
    image: alpine:3
    run: ./deploy.sh
    env: { STAGE: prod }
    secrets: [DEPLOY_TOKEN]     # project secret, exposed to this step only, masked in logs
```

Steps run in order in a shared `/workspace` holding the commit's files; the first failure stops the run.
Runs start on push, when a pull request opens, from the Pipelines tab, on a schedule (Automation tab),
from a trigger URL, or from another repository's pipeline.

Larger pipelines are made of jobs, which run in parallel unless one `needs` another:

```yaml
image: alpine:3
include: ["shared:ci/common.yaml"]        # jobs from a file in another repository of the project
jobs:
  build:
    steps: [{name: build, run: make}]
  test:
    needs: [build]
    matrix: {os: [debian, alpine]}        # one job per value: "test (debian)", "test (alpine)"
    image: "${{ matrix.os }}:latest"
    retries: 2                            # try again on failure
    steps: [{name: test, run: make test}]
  lint:
    uses: .bytewharf/templates/lint.yaml  # a job template with inputs
    with: {path: src}
  approve:
    needs: [test, lint]
    if: branch == 'main'                  # also failure(), always(), startsWith(branch, 'release/') …
    approval: {approvers: [alice], message: Deploy to production?}
  deploy:
    needs: [approve]
    trigger: {repo: infra, branch: main}  # runs infra's pipeline (it must list `pipeline` in triggers)
```

A job with `generate: path.yaml` adds the jobs in that file (written by its steps) to the run.
Failed jobs can be retried from the run page (also with debug output), which also shows the jobs as
stages, their test results and artifacts. **Edit pipeline** on the Pipelines tab edits the file with a live
graph.

Jobs can also keep files, use caches, report tests and pick runners:

```yaml
jobs:
  build:
    runs_on: [linux, x64]                 # only runners with these labels
    resources: {cpus: "2", memory: 4g}
    cache: {key: "cargo-${{ hashFiles('Cargo.lock') }}", paths: [.cargo], restore_keys: [cargo-]}
    artifacts: {paths: [target/release/app], expire_in_days: 7}
    steps: [{name: build, run: cargo build --release}]
  test:
    needs: [build]                        # gets build's artifacts in its workspace
    parallel: 4                           # BYTEWHARF_NODE_INDEX / BYTEWHARF_NODE_TOTAL
    reports: {junit: [reports]}           # JUnit XML files or directories
    steps: [{name: test, run: ./run-tests --shard $BYTEWHARF_NODE_INDEX/$BYTEWHARF_NODE_TOTAL}]
```

Pipelines need a runner on a machine with Docker. A site admin registers one under Settings → Runners,
then starts it with the token:

```sh
BYTEWHARF_URL=http://127.0.0.1:3200 BYTEWHARF_RUNNER_TOKEN=bwr_… cargo run --release --bin bytewharf-runner
```

Steps run unprivileged (`no-new-privileges`, no Docker socket) in a fresh volume per run. Optional
`BYTEWHARF_RUNNER_MEMORY` and `BYTEWHARF_RUNNER_CPUS` limit each step container. A runner
receives secret values from the server, so a runner on another machine must reach it over HTTPS.

### Isolated runners

Ordinary containers are not a hard security boundary, and a `shell` runner runs steps on its host.
Before people you do not trust run pipelines, give their jobs runners of their own:

1. Under Settings → Runners, register a runner with **Isolated machine** ticked.
2. On a dedicated Debian or Ubuntu machine (a VM or cloud instance that holds nothing else), copy
   a `bytewharf-runner` built for it and run, as root,
   [`deploy/runner/setup-isolated-runner.sh`](deploy/runner/setup-isolated-runner.sh) with
   `BYTEWHARF_URL`, `BYTEWHARF_RUNNER_TOKEN` and `BYTEWHARF_RUNNER_BIN`. It installs Docker and
   [gVisor](https://gvisor.dev), so steps run on a user-space kernel rather than the machine's;
   firewalls jobs away from private networks, the cloud metadata service and the machine itself
   (they reach the internet and the Bytewharf server); stops containers of concurrent jobs talking
   to each other; limits each step's memory, CPUs and processes; and starts the runner as a
   service in isolated mode (`BYTEWHARF_RUNNER_ISOLATED=1`, `BYTEWHARF_RUNNER_RUNTIME=runsc`).
3. In the admin settings, turn on **Run untrusted pipelines only on isolated runners**
   (`requireIsolatedRunners`). Jobs then run only on runners an admin marked isolated *and* that
   report running in isolated mode; a machine set up wrong gets no untrusted work. Projects you
   list under **Trusted projects** (`trustedRunnerProjects`, by id) may also use your other
   runners, for example ones that deploy. Only site admins change these settings and the flag.

An isolated runner refuses to start without its sandboxing runtime, and never runs steps on its
host. Autoscaler policies can be isolated too, when their provisioning webhook starts isolated
machines; the built-in autoscaler starts runners on the server's machine, so its never are.

## Container registry

Every project has images at `<host>/<project>/<name>`. Readers pull, writers push; public projects
can be pulled without signing in. Sign in with your username and an access token:

```sh
docker login 127.0.0.1:3200
docker tag my-app 127.0.0.1:3200/my-project/my-app:1.0
docker push 127.0.0.1:3200/my-project/my-app:1.0
```

Docker only talks plain HTTP to registries on `localhost`/`127.0.0.0/8`; anywhere else, serve
Bytewharf over HTTPS (for example behind a reverse proxy) and set `BYTEWHARF_BASE_URL` to match.

A pipeline run can push to its own project: steps receive `BYTEWHARF_REGISTRY`,
`BYTEWHARF_REGISTRY_USER`, `BYTEWHARF_REGISTRY_PASSWORD` (valid only while the run lasts, masked in
logs) and `BYTEWHARF_IMAGE_PREFIX`. Steps cannot use Docker itself, so build and push with a
daemonless tool, e.g. `crane`, `buildah` or `kaniko`. The registry address comes from
`BYTEWHARF_BASE_URL`, so it must be reachable from inside step containers.

Unused blob files are deleted hourly; abandoned uploads after a day.

## Registry operations

Each project's **Registry operations** tab manages the life of its artifacts:

- **Retention:** policies that keep the newest N versions or tags, delete those older than N days,
  and always keep versions matching a pattern (e.g. `^v\d+\.\d+\.\d+$`). Preview a run first;
  policies also run every hour.
- **Upstream proxies:** for generic and Maven files, a download that misses is fetched from an
  upstream (e.g. Maven Central) and cached, refreshed after its TTL. Names published in the project
  are never fetched from upstreams.
- **Replication:** push package files to a project on another Bytewharf server (one per region),
  with an API token from there.
- **Promotion:** move versions between `development`, `staging` and `production`, optionally
  copying them into another project; images are re-tagged.
- **Labels** and an **audit trail** of every caching, deletion, promotion and replication.

## Workspaces

A workspace is VS Code in the browser ([code-server](https://github.com/coder/code-server)) with a
repository checked out on a branch. Choose **Workspace** on a repository page; manage them under
**Workspaces**. Each runs as a Docker container on the server's machine, so the server needs Docker.

- The home directory is a Docker volume: files, settings and extensions survive stop and start.
  Deleting a workspace deletes its volume, including unpushed work.
- Git inside the workspace fetches and pushes as you, but its token works only for that repository
  and only while the workspace exists.
- A workspace no browser has had open for `BYTEWHARF_WORKSPACE_IDLE_MINUTES` is stopped.
- Each workspace is served at its own origin, `<label>.<domain>`, never on Bytewharf's own origin.
  Opening one from the UI signs you in to it with a one-time link.

| Variable | Default | Meaning |
| --- | --- | --- |
| `BYTEWHARF_WORKSPACE_URL` | `http://*.localhost:<port>` on a loopback install, otherwise unset | Where workspaces are served; `*` becomes each workspace's label. `off` turns workspaces off |
| `BYTEWHARF_WORKSPACE_GIT_URL` | base URL, with a loopback host replaced by `host.docker.internal` | Bytewharf's URL as seen from inside a container |
| `BYTEWHARF_WORKSPACE_IMAGE` | `codercom/code-server:latest` | Image to run; needs `sh`, `git` and `code-server`. Pin a version in production |
| `BYTEWHARF_WORKSPACE_HOME` | `/home/coder` | Home directory, kept on the volume; must be writable by the image's user |
| `BYTEWHARF_WORKSPACE_IDLE_MINUTES` | `30` | Idle time before a workspace is stopped |
| `BYTEWHARF_WORKSPACE_MEMORY`, `BYTEWHARF_WORKSPACE_CPUS` | none | `--memory` / `--cpus` limits per workspace |
| `BYTEWHARF_DOCKER` | `docker` | Docker CLI |

Browsers resolve `*.localhost` to the local machine, so a loopback install needs no set-up. Served
elsewhere, point a wildcard DNS name (and a wildcard TLS certificate) at Bytewharf, e.g.
`BYTEWHARF_WORKSPACE_URL=https://*.ws.example.com`. Use a domain that is not a parent of the main
site's, so workspace pages cannot set cookies for it. On Linux, containers reach the host through
the Docker bridge, so `BYTEWHARF_ADDR` must listen there (or set `BYTEWHARF_WORKSPACE_GIT_URL` to
an address containers can reach) for Git push from a workspace.

Containers run with `no-new-privileges` and no capabilities, so there is no `sudo`: build an image
`FROM codercom/code-server` with the tools a project needs. Containers are not a hard security
boundary; anyone who can push to a repository can get code run in its workspaces.

For UI development, run the server and then `npm run dev` in `web/`.

## Test

```sh
cargo test
```

GitHub Actions runs the same checks on every push and pull request (`.github/workflows/ci.yml`):
the web build, `cargo fmt --check`, `cargo clippy -- -D warnings` and `cargo test`.

The SSH tests need `ssh` and `ssh-keygen`; the LFS test runs only when `git lfs` is installed,
and the OpenPGP part of the signature test only when `gpg` is.
The workspace test runs only when Docker is available. It builds a small stand-in image
(`bytewharf-test-workspace:1`, from `alpine:3`) the first time.
