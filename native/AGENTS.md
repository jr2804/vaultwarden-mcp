# AGENTS.md — native/

## Purpose

Rust MCP server — the production codebase. Exposes **read tools**
(`search`, `get_cipher`, `sync`, `list_accounts`), **write tools**
(`create_cipher`, `edit_cipher`, `soft_delete_cipher`, `delete_cipher`,
`restore_cipher`), and **folder tools** (`list_folders`, `get_folder_id`,
`create_folder`, `edit_folder`, `delete_folder`) over MCP v3.0 (2026-07-28)
via `rmcp`, with
`vaultwarden-cli` for read/crypto-key derivation and a local encrypt path
for writes.

## Ownership

- `native/src/main.rs` — CLI entrypoint (`clap`): `serve` + `print-config`
- `native/src/lib.rs` — `VaultwardenSession`, REST client, crypto, token renewal, write methods
- `native/src/session_cache.rs` — owner-only token/derived-key cache, password verifier, TTL and auth-error invalidation
- `native/src/mcp.rs` — `ServerHandler` impl, tool list, `AccountConfig`, write-tool param structs
- `native/src/config.rs` — TOML config loader + env-var merge via injected
  `EnvSource` (`ProcessEnv` in production, `MapEnv` in tests); resolves
  `secret://NAME` URIs via secretspec
- `native/src/secrets.rs` — secretspec 0.18 runtime integration (resolve manifest + look up `secret://` values)
- `native/src/crypto.rs` — production symmetric encrypt (`2.{iv}|{ct}|{mac}`, random IV);
  needed because `vaultwarden-cli`'s `CryptoKeys` exposes decrypt but not encrypt
- `native/src/api_write.rs` — thin HTTP client: raw `GET /api/sync` (captures
  per-cipher `key`, which the typed `vaultwarden-cli` `Cipher` model drops) plus
  POST/PUT/DELETE on `/api/ciphers` and `/api/folders`; exists because
  `vaultwarden-cli`'s `ApiClient` is read-only with private fields
- `native/Cargo.toml` — deps, features (`http` default), `[dev-dependencies]` for tests
- `native/tests/common/mod.rs` — shared test fixtures (key derivation + cipher encryption helpers)
- `native/tests/crypto_roundtrip.rs` — **Tier 1**: offline crypto round-trip (no server, no Docker)
- `native/tests/print_config.rs` — CLI output formats, env merge, and secret redaction
- `native/tests/integration_mock.rs` — **Tier 2**: wiremock end-to-end against mock
  `/identity/connect/token`, `/api/sync`, `/api/ciphers` write endpoints, and
  persistent session-cache lifecycle (no Docker)

## Local Contracts

- MCP spec pinned to **2026-07-28 (v3.0)** via `rmcp` v3.1 — no bump without a
  recorded decision in `.agents/HISTORY.md`.
- No plaintext secrets in code — credentials from `VAULTWARDEN_*` env vars;
  HMAC-verified on connect, wrong password aborts. The optional session cache
  persists only short-lived tokens, derived vault keys, and a password verifier;
  never persist passwords, client secrets, master keys, or vault contents.
- Session-cache contract: [docs/configuration.md](../docs/configuration.md#session-cache).
  Unix files are `0600` and directories `0700`; auth errors invalidate records.
- `http` feature is default-on; build stdio-only with `--no-default-features`.
- Config contract: [.agents/plans/01-config.md](../.agents/plans/01-config.md).
- secretspec contract: `secret://NAME` references resolve at startup via the
  secretspec 0.18 runtime (provider via `--secretspec-provider`, default `env`;
  profile via `--secretspec-profile`, default `default`). Built providers:
  `env`, `dotenv:<path>`, `keyring`, `bw`, `age`, `kdbx`. Plaintext passes through; an
  unresolvable reference fails the load with a clear error.
- Write-path contract: [.agents/plans/02-write-and-secretspec.md](../.agents/plans/02-write-and-secretspec.md) —
  Option A (keep `vaultwarden-cli` dep; local encrypt + own write HTTP client).
  `create_cipher` supports login + secure-note; `edit_cipher` works on **all**
  types (login, note, card, identity, ssh) by overlaying the raw encrypted
  cipher (type-specific data preserved verbatim). Edit is partial-overlay
  (`None` = unchanged, `Some(None)` = clear). Hard-delete is permanent;
  soft-delete + restore round-trip via `deletedDate`.
- Folder contract: folders are referenced **by name** in the MCP surface; id↔name
  mapping is internal. `create_cipher`/`edit_cipher` accept an optional `folder`;
  a name that doesn't exist is auto-created via `POST /api/folders` (write-locked).
  `edit_cipher` folder is three-state: omit = keep, `"name"` = move, `null` = move
  to No Folder. Folder list is cached in-session and spliced on writes.
  `delete_folder` relies on server behavior (entries move to No Folder); password
  entries must be deleted explicitly.
- Per-cipher-key contract: raw `/api/sync` JSON is parsed once to capture
  `cipher.key` (upstream `Cipher` has no `key` field). A cipher with a key is
  decrypted with the unwrapped 64-byte item key; a cipher without one uses the
  account key. `create_cipher` generates a fresh item key, wraps it as `key`, and
  encrypts fields with it; `edit_cipher` reuses the cipher's existing key and
  fails explicitly if it cannot be unwrapped. Decryption failures never fall
  back to the cipher id as the name: the entry keeps `decryption_error`, remains
  searchable by id, and `get_cipher` returns
  `decryption failed for cipher '<id>': …`. MCP write errors use the full anyhow
  chain (`{e:#}`) so the server response body is visible.
- `VaultwardenSession::decrypt_ciphers` / `cipher_to_entry` are `pub` so integration
  tests can exercise the decrypt path against fixtures without a live server.
- Tests are Docker-free and network-free: Tier 1 is pure crypto; Tier 2 uses
  in-process `wiremock`. No real Vaultwarden server binary or image is needed
  (upstream publishes none — see `.agents/` memory).

## Work Guidance

- Follow root [AGENTS.md](../AGENTS.md) + [.agents/POLICIES.md](../.agents/POLICIES.md).
- Rust toolchain via mise; tasks in `.config/mise/conf.d/*.toml`.

## Verification

```bash
cargo check --manifest-path native/Cargo.toml
cargo clippy --manifest-path native/Cargo.toml -- -D warnings
cargo test  --manifest-path native/Cargo.toml
```

## Child DOX Index

None.
