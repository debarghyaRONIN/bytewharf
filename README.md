# Bytewharf

A self-hosted DevOps platform: Git hosting, pull requests, CI pipelines, an artifact registry and
browser-based development environments, shipped as one Rust binary with a React UI.

**Status:** phases 1-2 of 5 done: accounts, projects, roles, Git push/clone over HTTP, code browsing,
and pull requests (diffs, comments, reviews, merge commit / squash / fast-forward, conflict detection).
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

For UI development, run the server and then `npm run dev` in `web/`.

## Test

```sh
cargo test
```
