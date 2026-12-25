# AGENTS.md — native/

## Purpose

Rust MCP server — the production codebase. Exposes **read tools**
(`search`, `get_cipher`, `sync`, `list_accounts`), **write tools**
(`create_cipher`, `edit_cipher`, `move_cipher`, `soft_delete_cipher`,
`delete_cipher`, `restore_cipher`), and **folder tools** (`list_folders`,
`list_folder_content`, `get_folder_id`, `create_folder`, `edit_folder`,
`delete_folder`) over MCP (protocol 2025-11-25) via `rmcp` v3.1, with
`vaultwarden-cli` for read/crypto-key derivation and a local encrypt path
for writes.

## Ownership

- `native/src/main.rs` — CLI entrypoint (`clap`): `serve` + `print-config`
- `native/src/lib.rs` — `VaultwardenSession`, REST client, crypto, token renewal, write methods
- `native/src/session_cache.rs` — owner-only token/derived-key cache, password verifier, TTL and auth-error invalidation
- `native/src/session_lock.rs` — advisory `flock(2)` lock that single-flights the login across processes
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
- `native/systemd/vaultwarden-mcp.service` — user unit for the shared Streamable HTTP daemon
- `native/tests/common/mod.rs` — shared test fixtures (key derivation + cipher encryption helpers)
- `native/tests/crypto_roundtrip.rs` — **Tier 1**: offline crypto round-trip (no server, no Docker)
- `native/tests/print_config.rs` — CLI output formats, env merge, and secret redaction
- `native/tests/integration_mock.rs` — **Tier 2**: wiremock end-to-end against mock
  `/identity/connect/token`, `/api/sync`, `/api/ciphers` write endpoints, and
  persistent session-cache lifecycle (no Docker)
- `native/tests/session_singleflight.rs` — **Tier 2**: concurrent starts share one login,
  warm cache skips the login, rate-limited login is retried

## Local Contracts

- Advertised MCP protocol version is **2025-11-25** (the highest fully
  implemented) via `rmcp` v3.1; 2026-07-28 is not implemented and is negotiated
  down, never echoed. No change to the advertised version without a recorded
  decision in `.agents/HISTORY.md`.
- No plaintext secrets in code — credentials from `VAULTWARDEN_*` env vars;
  HMAC-verified on connect, wrong password aborts. The optional session cache
  persists only short-lived tokens, derived vault keys, and a password verifier;
  never persist passwords, client secrets, master keys, or vault contents.
- Session-cache contract: [docs/configuration.md](../docs/configuration.md#session-cache).
  Unix files are `0600` and directories `0700`; auth errors invalidate records.
  The cached token outlives the cache only up to the server's token lifetime
  (2 h by default) — the cache TTL is an upper bound, not the primary limit.
- Login single-flight contract: Vaultwarden rate-limits `POST
  /identity/connect/token` per client IP (burst 10 / 60 s by default) and
  `client_credentials` returns no refresh token, so every renewal is another
  login. All token acquisition (cold start and in-process renewal) therefore
  runs under the advisory `flock` in `session_lock.rs`, re-checks the shared
  cache after acquiring it, and retries a `429` with a jittered back-off.
  The lock is never acquired re-entrantly. Locking is Unix-only; Windows uses
  the shared-daemon mode instead.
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
- Wire-dialect contract: Vaultwarden <= 1.30 deserializes **PascalCase** request
  bodies (`Type`, `Name`, `Key`, `FolderId`); >= 1.31 uses camelCase. The dialect
  is detected from the sync payload (`pascal_case_api`), every outgoing body is
  converted via `localize_outgoing`, and incoming raw cipher JSON is normalized
  to camelCase before overlay. Sending the wrong dialect yields `422`.
- Folder contract: folders are referenced **by name** in the MCP surface; id↔name
  mapping is internal. `create_cipher`/`edit_cipher` accept an optional `folder`;
  a name that doesn't exist is auto-created via `POST /api/folders` (write-locked).
  `edit_cipher` folder is three-state: omit = keep, `"name"` = move, `null` = move
  to No Folder. Folder list is cached in-session and spliced on writes.
  `delete_folder` relies on server behavior (entries move to No Folder); password
  entries must be deleted explicitly. Folders are flat, so a folder filter is
  always the whole folder; `NO_FOLDER` (`"No Folder"`) is the sentinel for
  unfiled entries in `search`, `list_folder_content`, and `move_cipher`.
- Multi-account contract: fan-out results carry the source `account`; an unknown
  `account` or `folder` is an error listing the available ones; a cipher that
  lives in another account produces a hint naming it. Startup is fail-soft — a
  failed account is listed (`status: failed` + error) and retried on the next
  call naming it, and a fan-out response appends a warning block when an account
  was not searched. Only an all-failed startup aborts.
- Concurrency contract: the session list is a `RwLock` that tool calls only read
  (write guard only for account recovery); each session's `write_lock` serializes
  state-changing calls and reads never take it.
- `search` / `list_folder_content` are metadata-only: their projections drop
  password, notes, TOTP, custom fields, and SSH material (`password` stays
  present as `null` in search); only `get_cipher` returns secrets.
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
