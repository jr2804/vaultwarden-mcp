# Contributing

## Development Setup

1. **Fork** the repository
2. **Clone** your fork locally
3. **Install the managed toolchains** (Rust plus the native C compiler):

```bash
mise install
```

4. **Build** the Rust binary (requires Rust 1.88+):

```bash
mise exec -- cargo build --manifest-path native/Cargo.toml
```

5. **Run tests** — the test suite is Docker-free and needs no live Vaultwarden
   server:

```bash
mise exec -- cargo test --manifest-path native/Cargo.toml
uv sync --extra dev # install Python scripting env (pytest, ruff, zensical)
uv run pytest       # Python structural checks (tests/test_template_validation.py)
```

## Project Structure

```text
vaultwarden-mcp/
├── native/                     # Rust MCP server (production)
│   ├── src/
│   │   ├── main.rs             # CLI entrypoint (clap)
│   │   ├── mcp.rs              # ServerHandler implementation
│   │   ├── config.rs           # TOML config + env-var merge
│   │   └── lib.rs              # Vaultwarden client + crypto
│   ├── tests/                  # Rust tests (Tier 1: crypto, Tier 2: wiremock)
│   └── Cargo.toml
├── tests/                      # Python structural checks (pyproject/Cargo/CI shape)
├── docs/                       # Documentation (Zensical)
├── .config/mise/               # Mise tasks (build, lint, format, test, docs)
└── zensical.toml               # Docs config
```

## Making Changes

1. Create a feature branch from `main`
2. Make your changes
3. Verify the Rust code compiles: `cargo check` in `native/`
4. Run Rust tests: `cargo test` in `native/`
5. Submit a pull request

## Code Style

- **Rust**: Follow `cargo fmt` and `cargo clippy` conventions
- **Python**: Follow `ruff` formatting (line-length 88, target Python 3.13)

## Mise tasks

All build/lint/format/test tasks live in `.config/mise/conf.d/`. Run
`mise run --list` to see them; `mise run all` runs the full quality gate.

## Versioning

CalVer (`YYYY.MM.N`). Version is set in `native/Cargo.toml`:

```toml
[package]
version = "2026.8.1"
```

Git tags matching `2026.*` (e.g. `2026.8.1`) trigger automated binary releases via GitHub Actions.

## Release Process

Releases are fully automated:

1. **Push to `main`** → the `auto-release.yml` workflow bumps the CalVer patch
   version in `native/Cargo.toml` + `Cargo.lock`, commits it, creates the
   `YYYY.M.N` tag, and dispatches `release.yml` to build binaries + publish the
   GitHub release. Nothing to do manually. If a merged change already set
   that version in `native/Cargo.toml`, there is nothing to bump: the workflow
   skips the bump commit and tags `main` as it stands.
2. **Skip a release** → either marker works:
   - `[skip release]` (space) anywhere in the head commit message — a job-level
     guard skips the release jobs entirely: no bump, no tag, no release.
   - `[skip-release]` (hyphen) at the end of the commit's **subject line** —
     the legacy auto-release check. It examines only the first line of the head
     commit, so a bare mention of this marker in the commit body (docs,
     explanations) does NOT skip — the directive must be on the subject line.

The release notes come from the `## Unreleased` section of `CHANGELOG.md`:
write a bullet under `### Added` / `### Changed` / `### Fixed` there in the
same commit as the change, and the release workflow turns that section into
the GitHub release body (nothing else is injected).

Manual fallback (still supported):

1. Bump the version in `native/Cargo.toml` (and `native/Cargo.lock`)
2. Commit and push
3. Create and push a matching git tag:

```bash
git tag 2026.8.1
git push origin 2026.8.1
```

GitHub Actions will build binaries for all platforms and create a GitHub Release automatically.
