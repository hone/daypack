# `daypack`

Standalone Rust Cloud Native Buildpacks (CNB) Platform (`CNB_PLATFORM_API=0.15`, `CNB_EXEC_ENV=development`) for fast local dev inner loops and cross-project shared `/layers`.

`daypack` runs unmodified upstream [`buildpacks/lifecycle`](https://github.com/buildpacks/lifecycle) binaries (`detector`, `builder`, `launcher`) inside rootless Podman containers while keeping `analyze` and `export` on the host—zero Podman socket or registry credentials ever enter the build container.

## Architecture

```text
Host (`daypack build`)
 ├─ Phase 1 (`analyze`):   loads disposable `projects/<hash>/cache-index.toml`,
 │                         writes /layers/analyzed.toml (+ /layers/sbom/launch/ & order.toml),
 │                         batches `podman image inspect` once in `--share-mode=image`,
 │                         and stages optional RO CNB_CACHE_DIR/shared-layers.toml
 ├─ Phases 2–4 (adaptive 1-container `/cnb/daypack creator-lite`, mounted RO):
 │    ├─ `detect`:         unmodified Go `/cnb/lifecycle/detector`
 │    ├─ `restore`:        in-process Rust restore (CNB 8-row cleanup + provide-bound exact match
 │    │                    + metadata/SBOM restore + updates `/layers/analyzed.toml`)
 │    ├─ (on cross-repo `cache = true` hit only): exits 75 → host CoW-clones `shared/.../content/`
 │    │                    into `projects/<hash>/layers/` (FICLONE / APFS clonefile / copy+warn)
 │    └─ `build`:          unmodified Go `/cnb/lifecycle/builder`
 └─ Phase 5 (`export`):    validates handles via host allowlist, skips re-hashing unchanged
                           `cache = true` layers via `lstat` (`cache-index.toml`), promotes
                           `daypack_share = true` layers (incl. `cache = true` / `launch = false`)
                           into `shared/`, and writes launch-only `projects/<hash>/manifest.toml`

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
For local development on Linux (matching host/builder distros):
```bash
cargo build --release
```

For **cross-distro static Linux builds** (runs inside Ubuntu, Debian, Alpine, Fedora, or distroless builders without glibc mismatches):
```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

For **macOS** (Apple Silicon or Intel):
- **Tagged GitHub Releases** default `--creator-image` to the version-matched multi-arch `ghcr.io/hone/daypack:<tag>` OCI image (pulled automatically on first miss), so `daypack build` runs single-container `creator-lite` out of the box. *(Maintainer note: after the first tagged release, set the `ghcr.io/hone/daypack` package visibility to **Public** in GitHub Packages so anonymous pulls succeed.)*
- **Local source builds (`cargo build --release`)** have no baked-in creator image so your local `creator.rs` changes always run—pass `--no-creator` (or `DAYPACK_NO_CREATOR=1`, which runs `detector` → host `restore` → `builder`), `--creator-image <ref>`, or `--creator-bin <linux-elf>`.
- On **Windows**, run the Linux `daypack` binary inside WSL2 (matching [CNB RFC 0133](https://github.com/buildpacks/rfcs/blob/main/text/0133-remove-windows-containers-support.md), `daypack` targets Linux containers only).

### 3. Build & launch a dev environment
```bash
# Build workspace with a local buildpack (default: --share-mode=bind)
daypack -w /path/to/repo build -b ./fixtures/toy-jq

# Local source dev on macOS (or offline / older runtimes without type=image)
daypack -w /path/to/repo build --no-creator -b ./fixtures/toy-jq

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
| `daypack build` | Run `analyze` → single-container `creator-lite` (or `--no-creator` phased `detect → host restore → build`) → `export`. Accepts `--builder`, `-b/--buildpack`, `-e/--env KEY=VALUE`, `--share-mode off\|bind\|image`, `--no-creator`, `--creator-image <ref>`, `--creator-bin <path>`, and `-q/--quiet`. |
| `daypack shell` | Launch an interactive `bash` shell via `/cnb/lifecycle/launcher`. |
| `daypack exec -- <cmd...>` | Execute a command inside the built dev environment via `/cnb/lifecycle/launcher`. |
| `daypack inspect` | Read-only summary of `manifest.toml`, participating buildpacks, and active launch layers. |
| `daypack clean [--include-home]` | Delete `projects/<hash>/` state without touching `/workspace` or `shared/`. |
| `daypack creator-lite` | In-container plumbing orchestrator (`detect → restore → build`) invoked automatically by `daypack build`. |

### Creator Modes
- **Default (`creator`):** Runs `detect → restore → build` in **1 container**. Linux self-mounts its own ELF binary RO at `/cnb/daypack`; macOS releases mount `ghcr.io/hone/daypack:<tag>` RO at `/cnb/daypack-bin` (`--creator-image` / `DAYPACK_CREATOR_IMAGE`). Override with `--creator-bin <linux-elf>` (`DAYPACK_CREATOR_BIN`) or `--creator-image <ref>`.
- **`--no-creator` (`DAYPACK_NO_CREATOR=1`):** Runs `/cnb/lifecycle/detector` and `/cnb/lifecycle/builder` in **2 separate containers** with `restore` on the host—requiring no Linux creator binary or OCI image. Explicit CLI flags always override exported `DAYPACK_*` creator env vars.

### Layer Sharing Modes (`--share-mode`)
Buildpacks opt reusable layers—either `launch = true, build = false, cache = false` **or any `cache = true` combination** (including `build = true, cache = true, launch = true` toolchains and `build = true, cache = true, launch = false` build-only CLIs)—into cross-project sharing by setting `daypack_share = true` in `<layer>.toml` `[metadata]`:
- **Exact matching (`daypack_provides`):** Cross-project `shared/` restoration matches strictly against `plan.toml` requirements where `req.name == daypack_provides` (defaulting to the `<layer>` directory name when `daypack_provides` is omitted, with zero cross-name fallback) and `[metadata]` (excluding `daypack_*` keys) is strictly equal to `req.metadata`.
- **CoW hydration & `lstat` warm fast-path:** Warm builds stay **1 container** and read **0 file bytes** on unchanged `cache = true` exports via host-only `projects/<hash>/cache-index.toml`; first-time cross-repo hydration uses native host CoW reflinks (`FICLONE` on Linux Btrfs/XFS, `clonefile(2)` on macOS APFS, recursive copy + warning on `ext4`) so `shared/` is never mounted into build containers.
- `bind` *(default)*: Content-addressed immutable directories under `$DAYPACK_DATA_DIR/shared/` mounted RO via `--mount type=bind,ro=true`.
- `image`: Content-addressed 1-layer `FROM scratch` local OCI images (`localhost/cnb-layer/<sha256>`) mounted RO via `--mount type=image,rw=false` for `launch = true` layers (retaining `shared/.../content/` for `cache = true` build-time hydration and skipping OCI image builds when `launch = false`).
- `off`: Strictly project-local (`projects/<hash>/exported/` and `projects/<hash>/layers/`); never reads or writes `shared/`.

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

# On macOS source builds, pass --no-creator (or DAYPACK_CREATOR_IMAGE / DAYPACK_CREATOR_BIN)
DAYPACK_BUILD_FLAGS="--no-creator" ./scripts/benchmark.sh
```
