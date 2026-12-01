# `daypack`

Standalone Rust Cloud Native Buildpacks (CNB) Platform (`CNB_PLATFORM_API=0.15`, `CNB_EXEC_ENV=development`) for fast local dev inner loops and cross-project shared `/layers`.

`daypack` runs unmodified upstream [`buildpacks/lifecycle`](https://github.com/buildpacks/lifecycle) binaries (`detector`, `builder`, `launcher`) inside rootless Podman containers while keeping `analyze` and `export` on the host—zero Podman socket or registry credentials ever enter the build container.

## Architecture

```text
Host (`daypack build`)
 ├─ Phase 1 (`analyze`):   writes /layers/analyzed.toml (+ /layers/sbom/launch/ & order.toml),
 │                         batches `podman image inspect` once in `--share-mode=image`,
 │                         and stages optional RO CNB_CACHE_DIR/shared-layers.toml
 ├─ Phases 2–4 (1 container: `/cnb/daypack creator-lite`, mounted RO):
 │    ├─ `detect`:         unmodified Go `/cnb/lifecycle/detector`
 │    ├─ `restore`:        in-process Rust restore (CNB 8-row cleanup + metadata/SBOM restore
 │    │                    + updates `/layers/analyzed.toml` with winning opaque handles)
 │    └─ `build`:          unmodified Go `/cnb/lifecycle/builder`
 └─ Phase 5 (`export`):    resolves restored handles strictly via host allowlist,
                           promotes `daypack_share = true` layers into `shared/`,
                           and writes `projects/<hash>/manifest.toml`

Host (`daypack shell` / `daypack exec`)
 └─ Runs unmodified `/cnb/lifecycle/launcher` with `/workspace`, isolated per-project `$HOME`,
    `/layers/config/metadata.toml` (RO), and active `launch = true` layers mounted RO.
```

## Quick Start

### 1. Build the thin Fedora 44 base image
```bash
podman build -t localhost/daypack-base:fedora44 -f Containerfile .
```

### 2. Build `daypack`
For local development on matching host/builder distros:
```bash
cargo build --release
```

For **cross-distro static builds** (runs inside Ubuntu, Debian, Alpine, Fedora, or distroless builders without glibc mismatches):
```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

*(Override the in-container binary path at runtime with `DAYPACK_CREATOR_BIN=/path/to/daypack` when testing cross-OS or custom binaries.)*

### 3. Build & launch a dev environment
```bash
# Build workspace with a local buildpack (default: --share-mode=bind)
daypack -w /path/to/repo build -b ./fixtures/toy-jq

# Open an interactive shell via /cnb/lifecycle/launcher
daypack -w /path/to/repo shell

# Run a one-shot command
daypack -w /path/to/repo exec -- jq --version

# Inspect resolved manifest, buildpacks, and launch layers (read-only)
daypack -w /path/to/repo inspect

# Remove per-project build state (preserves $HOME, /workspace, and shared/)
daypack -w /path/to/repo clean
```

## Commands & Options

| Command | Description |
| :--- | :--- |
| `daypack build` | Run `analyze` → single-container `creator-lite` (`detect → restore → build`) → `export`. Accepts `--builder`, `-b/--buildpack`, `-e/--env KEY=VALUE`, `--share-mode off\|bind\|image`, and `-q/--quiet`. |
| `daypack shell` | Launch an interactive `bash` shell via `/cnb/lifecycle/launcher`. |
| `daypack exec -- <cmd...>` | Execute a command inside the built dev environment via `/cnb/lifecycle/launcher`. |
| `daypack inspect` | Read-only summary of `manifest.toml`, participating buildpacks, and active launch layers. |
| `daypack clean [--include-home]` | Delete `projects/<hash>/` state without touching `/workspace` or `shared/`. |
| `daypack creator-lite` | In-container plumbing orchestrator (`detect → restore → build`) invoked automatically by `daypack build`. |

### Layer Sharing Modes (`--share-mode`)
Buildpacks opt reusable `launch = true, build = false, cache = false` layers into cross-project sharing by setting `daypack_share = true` in `<layer>.toml` `[metadata]`:
- `bind` *(default)*: Content-addressed immutable directories under `$DAYPACK_DATA_DIR/shared/` mounted RO via `--mount type=bind,ro=true`.
- `image`: Content-addressed 1-layer `FROM scratch` local OCI images (`localhost/cnb-layer/<sha256>`) mounted RO via `--mount type=image,rw=false`.
- `off`: Strictly project-local (`projects/<hash>/exported/`); never reads or writes `shared/`.

Configuration precedence follows standard CNB/`pack`: **CLI flags > `project.toml` (`[io.buildpacks]`) > default builder (`localhost/daypack-base:fedora44`)**.

State lives under `$DAYPACK_DATA_DIR` > `$XDG_DATA_HOME/daypack` > `~/.local/share/daypack` (zero files are ever created inside `/workspace`).

## Verification & Benchmarks

```bash
# Unit + contract tests (in-process via FakeRuntime, no Podman required)
cargo fmt --check \
  && cargo clippy --all-targets -- -D warnings \
  && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps \
  && cargo test

# Live rootless Podman end-to-end benchmark across off, bind, and image modes
./scripts/benchmark.sh
```
