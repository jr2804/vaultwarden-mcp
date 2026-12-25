# AGENTS.md — HISTORY

Recorded decisions with git references. Read when relevant to current task.
Acts as simple long-term memory for the project.

## Format

| Date | Decision | Rationale | Git ref |
|------|----------|-----------|---------|
| YYYY-MM-DD | [description] | [why] | [commit hash/tag] |

## Guidance

- Record decisions that would be costly to rediscover.
- Note false turns and why they were rejected.
- Link to relevant commits.
- Keep entries brief — enough to reconstruct reasoning.

## Entries

| Date | Decision | Rationale | Git ref |
|------|----------|-----------|---------|
| 2026-11-25 | Use mise platform fragments; default Windows x64 to GNU | Conda provides GCC/binutils; release stays MSVC pending GNU validation. | db7b88d |
| 2026-11-25 | Add redacted `print-config` JSON formats | Preserve text output while enabling scripted config inspection. | 621e0dd |
| 2026-11-25 | Persist an owner-only session token/key cache | Reuse authentication while retaining password verification and auth invalidation. | 621e0dd |
| 2026-11-30 | Read/write per-cipher keys via raw sync | Upstream `Cipher` drops `cipher.key`; item keys fix null fields and invisible items. | cfd6747 |
| 2026-12-05 | Single-flight the Vaultwarden login across processes; retry 429 logins | Server limits `connect/token` per IP (burst 10/60 s) and `client_credentials` has no refresh token, so N parallel agent servers each spent a login token. `flock` + cache re-check → one login; back-off on 429. | c29cd83 |
| 2026-12-06 | Generate release notes from `CHANGELOG.md` `## Unreleased` | `release.yml` hardcoded a quick-start template into every release; now the workflow extracts the Unreleased section and injects nothing else. CHANGELOG backfilled per release (PR→first later release mapping via merge/release timestamps). | 865a80e |
| 2026-12-06 | Multi-account safety (attribution, fail-soft startup, no global call lock) + folder organization tools | An agent searching two accounts reported "entry not found": results carried no account, one broken account killed the whole server, and one global mutex was held across network I/O. Session list became a `RwLock` read by calls, writes serialize per account, failed accounts retry lazily, and `search`/`list_folder_content` project metadata only (`search` was serializing full entries, leaking passwords). | 3ba757b |
| 2026-12-07 | Build x86_64 Linux releases for baseline `x86-64` on pinned Ubuntu 24.04 | `ubuntu-latest` moved to 26.04, whose GCC 15 defaults to `x86-64-v3`; that leaked into ring's C CPU-detection code and the static binary died with SIGILL on pre-AVX CPUs at the first TLS handshake. Pin the runner and pass explicit baseline `target-cpu`/`-march` flags; do not raise the baseline without a deliberate compatibility decision. | 71f660c |
| 2026-12-07 | Align x86_64 Linux release to `ubuntu-latest` + `x86-64-v2` | User asked to stay on `ubuntu-latest` and target the host's actual ISA ceiling (Celeron J6413 = x86-64-v2). Keep the runner current but force `-C target-cpu=x86-64-v2` (Rust) and `-march=x86-64-v2 -mtune=generic` (C) so 26.04's v3 default cannot leak in; v2 still excludes AVX and runs on the host. | efd1a65 |
| 2026-12-07 | Speak the server's wire dialect on writes (PascalCase <= 1.30, camelCase >= 1.31) | `create_cipher` returned 422 on the user's Vaultwarden: <= 1.30 deserializes PascalCase (`Type`/`Name`/`Key`/`FolderId`) and rejects camelCase. Detect the dialect from the sync payload (`Ciphers`/`Profile` vs `ciphers`/`profile`), normalize incoming raw cipher JSON to camelCase, and convert every outgoing body to the server's casing. Reads were already dialect-agnostic via upstream serde aliases. | f09428d |
| 2026-12-10 | `[skip release]` job-level guard on both release workflows | Standing requirement (Jan): a head commit containing `[skip release]` must skip tag/release/publish entirely; canonical pattern from jr2804/pdf-remote-converter. Legacy subject-line `[skip-release]` check kept; the bump commit carries both markers (hyphen last) so it cannot loop under either mechanism. | 13e80c8 |
| 2026-12-10 | Advertise MCP protocol 2025-11-25 (not 2026-07-28); route tracing logs to stderr | Hermes reported two regressions vs 2026.12.3: (1) ANSI INFO logs went to stdout under `--transport stdio`, corrupting the JSON-RPC wire ("Failed to parse JSONRPC message from server"); (2) `get_info` echoed 2026-07-28, whose schema (`cacheScope`/`ttlMs` in `tools/list`) the server does not implement, so strict clients rejected `tools/list`. Fix: `.with_writer(stderr)` + ANSI off when stderr is not a TTY; advertise 2025-11-25 (highest fully implemented) and override `supported_protocol_versions` so rmcp negotiates unsupported offers down, never echoes. rmcp stays v3.1. Corrects the earlier aspirational 2026-07-28 pin (root AGENTS.md rule 2 still cites it — needs a maintenance-review update; No Patching forbids tool edits). | f24c362 |
