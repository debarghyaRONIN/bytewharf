# Bytewharf

A self-hosted DevOps platform: Git hosting, pull requests, CI pipelines, an artifact registry and
browser-based development environments, shipped as one Rust binary with a React UI.

**Status:** phases 1-4 of 5 done: accounts, projects, roles, Git push/clone over HTTP, code browsing,
pull requests (diffs, comments, reviews, merge commit / squash / fast-forward, conflict detection),
CI pipelines (Docker steps run by a separate runner, live logs, PR checks, encrypted secrets), and
a container registry (`docker push`/`pull`, multi-platform images, pushes from pipelines).
Needs git 2.38 or newer.
See [docs/DESIGN.md](docs/DESIGN.md) for the architecture and roadmap.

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

## Pipelines

Add `.bytewharf/pipeline.yaml` to a repository:

```yaml
image: alpine:3                 # default image for steps
branches: [main, "release/*"]   # pushes to other branches run only for open pull requests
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
Runs start on push, when a pull request opens, or from the Pipelines tab.

Pipelines need a runner on a machine with Docker. A site admin registers one under Settings → Runners,
then starts it with the token:

```sh
BYTEWHARF_URL=http://127.0.0.1:3200 BYTEWHARF_RUNNER_TOKEN=bwr_… cargo run --release --bin bytewharf-runner
```

Steps run unprivileged (`no-new-privileges`, no Docker socket) in a fresh volume per run. Optional
`BYTEWHARF_RUNNER_MEMORY` and `BYTEWHARF_RUNNER_CPUS` limit each step container. Containers are
not a hard security boundary: run untrusted pipelines on a dedicated runner machine. A runner
receives secret values from the server, so a runner on another machine must reach it over HTTPS.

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

For UI development, run the server and then `npm run dev` in `web/`.

## Test

```sh
cargo test
```
