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
