# Architecture

## Overview

A pure-Rust MCP server for Vaultwarden (Bitwarden-compatible password manager) that
exposes vault operations as MCP tools. Uses `rmcp` (modelcontextprotocol/rust-sdk)
for MCP protocol 2025-11-25 (the highest version it fully implements) and
`vaultwarden-cli` for cryptographic operations.

## System Diagram

```text
┌──────────────────────────────────────────────┐
│  Rust binary (single exe, no runtime deps)   │
│                                               │
│  vaultwarden-cli        rmcp (MCP SDK v3)     │
│   (REST API read,       ServerHandler          │
│    PBKDF2 keys)         search, get_cipher,    │
│                       ──▶ sync, list_accounts  │
│   local crypto +         + create/edit/delete  │
│   write HTTP client     write tools            │
└──────────┬───────────────────┬─────────────────┘
           │ stdio             │ streamable_http
     MCP clients         HTTP clients
           │
           ▼
  secretspec (secret:// resolution at startup)
```

## Layer Responsibilities

### Rust Binary (`native/`) — Production

| Component | File | Responsibility |
|-----------|------|----------------|
| **CLI** | `main.rs` | Argument parsing (clap), transport selection, server bootstrap |
| **MCP Server** | `mcp.rs` | `ServerHandler` trait: `list_tools()`, `call_tool()`, `get_info()`, write-tool param structs |
| **Vault Client** | `lib.rs` | REST API client (login, sync, search), crypto (key derivation, per-cipher key unwrap, decrypt), cipher + folder write methods |
| **Field encryption** | `crypto.rs` | Production symmetric encrypt for vault writes (`2.{iv}\|{ct}\|{mac}`, random IV); wraps fresh per-cipher keys |
| **Write HTTP client** | `api_write.rs` | Raw `GET /api/sync` (captures per-cipher `key`) plus POST/PUT/DELETE on `/api/ciphers` and `/api/folders` (typed reads come from `vaultwarden-cli`) |
| **Config loader** | `config.rs` | TOML parse, env-var merge, `secret://` resolution |
| **secretspec resolver** | `secrets.rs` | secretspec 0.18 manifest load + `secret://` value lookup |

### Python (`tests/`) — Structural Validation Only

| Component | File | Responsibility |
|-----------|------|----------------|
| **Structural tests** | `test_template_validation.py` | pyproject.toml, Cargo.toml, CI shape (no maturin, CalVer) |

> Runtime behavior (crypto + session + MCP tool calls) is tested in Rust —
> see `native/tests/` (Tier 1: offline crypto round-trip; Tier 2: wiremock
> integration). Both tiers are Docker-free and network-free.

## Data Flow

1. **Startup** → Load `vaultwarden-mcp.toml`, resolve any `secret://` references via secretspec (fail fast if a required secret is missing), merge with env vars
2. **Connect** → One `VaultwardenSession` per account: load a valid
   owner-only token/key cache when available (refresh if needed) → sync → reuse
   the derived key, or perform client-credentials login → sync → PBKDF2 →
   decrypt symmetric key on a cold cache (wrong password aborts via the
   verifier/HMAC check) → unwrap each `cipher.key` with the account key →
   decrypt all cipher fields with the resulting item key (account key only
   when a cipher has no `key`)
3. **Client connects** → Rust binary via stdio (subprocess) or HTTP
4. **`initialize` handshake** → Server advertises tools:
   - **Read**: `search`, `get_cipher`, `sync`, `list_accounts`
   - **Write**: `create_cipher`, `edit_cipher`, `move_cipher`, `soft_delete_cipher`, `delete_cipher`, `restore_cipher`
   - **Folders**: `list_folders`, `list_folder_content`, `get_folder_id`, `create_folder`, `edit_folder`, `delete_folder`
5. **Read tool call** → decrypts in-memory from the cached sync; `get_cipher`
   and `search` never re-hit the server. A cipher whose key cannot be
   unwrapped keeps its id in `search` results with a `decryption_error`;
   `get_cipher` returns `decryption failed for cipher '<id>': …`
6. **Write tool call** → generate a fresh per-cipher key, encrypt each field
   with it, wrap it as `cipher.key` → POST/PUT/DELETE to `/api/ciphers` →
   splice the returned cipher into the in-memory cache (so the next `search`
   reflects it immediately)
7. **Folder auto-create** → `create_cipher`/`edit_cipher` resolve a `folder` name
   to its id; a name that doesn't exist is created via `POST /api/folders`
   (write-locked), and the folder is spliced into the in-session folder cache

### Credential verification (step 2 detail)

On a cold cache, each `VaultwardenSession`:

- Auth via `client_credentials` grant → access token
- Sync vault → profile email
- Derive master key via PBKDF2(password, email, kdf_iterations)
- Decrypt vault key → `CryptoKeys` (HMAC-verified — wrong password aborts here)
- Decrypt the vault's folders and ciphers; a cipher that cannot be decrypted is
  kept with a `decryption_error` instead of aborting the connection
- Persist only short-lived tokens, the derived symmetric key, and a password verifier in an owner-only cache

On a warm cache, the password verifier is checked first. The session refreshes an
expiring access token, syncs current vault contents, validates the account email
and encrypted-key fingerprint, and reuses `CryptoKeys` without repeating the
password KDF.

Vaultwarden rate-limits `POST /identity/connect/token` per client IP (a burst of
10 requests per 60 seconds by default). Because a `client_credentials` login
returns no refresh token, every renewal is another login — so concurrent server
processes would otherwise spend one rate-limit token each. Two mechanisms keep
that in check:

- **Login retry** — a `429 Too many login requests` response is retried with a
  jittered back-off (1 s, 2 s, 4 s, 8 s, 16 s) instead of failing the start.
- **Cross-process single-flight** — the login is guarded by an advisory
  `flock(2)` on `<cache-dir>/<account-hash>.lock`. A process that finds no
  usable cache takes the lock, re-checks the cache (another process may have
  written one in the meantime) and only then logs in; the others wait and reuse
  the result. The kernel releases the lock when the process exits, so a crashed
  server leaves no stale lock. The vault sync stays outside the lock — it is
  authenticated rather than rate-limited, and it is the heavy part.

Running one shared daemon over Streamable HTTP (`--transport http`) removes the
contention altogether: a single process holds one session, syncs once, and
answers every MCP client from memory.

## Concurrency and multi-account safety

- **No global call lock.** The session list sits behind a `tokio::sync::RwLock`
  that tool calls only read; the write guard is taken when a failed account
  recovers. A slow `sync` no longer blocks unrelated calls, so a client timeout
  on one tool cannot surface as a vague error on another.
- **Per-account write serialization.** Each `VaultwardenSession` owns a write
  mutex that the state-changing tools (`create_cipher`, `edit_cipher`,
  `move_cipher`, soft/hard delete, restore, folder create/edit/delete) hold for
  the whole call. Writes to one vault stay ordered; reads never take it.
- **Attribution.** Fan-out results carry the source `account`, and a cipher that
  lives in another account produces a "found in account '…'" hint instead of a
  bare "not found".
- **Fail-soft startup.** An account that cannot initialize is recorded with its
  error and retried lazily on the next call that names it; only an all-failed
  startup aborts. A fan-out response appends a warning block when an account
  was unavailable, so a partial result is never read as a missing entry.

## Security Model

- **No plaintext vault contents persisted** — cipher operations decrypt
  in-memory only; the optional session cache stores short-lived tokens and
  derived vault keys, never vault entries
- **Credential verification at connect time** — wrong password or credential
  mismatch caught immediately via the cache password verifier or HMAC check on
  the symmetric key
- **Per-account sessions** — isolated `VaultwardenSession` per identity, multi-account via session pool
- **Per-cipher keys** — ciphers that carry a `key` are decrypted with the
  unwrapped item key, not the account key; `create_cipher` always generates a
  fresh item key and `edit_cipher` reuses the cipher's existing key
- **Metadata-only in search** — `search` matches name, URI, username, and
  cipher id against the in-memory decrypted cache; a full entry (or an
  explicit decryption error) comes from `get_cipher` by ID
- **Secret resolution stays in memory** — `secret://` references resolve via
  secretspec at startup into memory; resolved values are never logged
  (`print-config` redacts them as `***`). The master password and client secret
  are never written to the session cache
- **Write path mirrors read crypto** — `crypto.rs::encrypt_string` uses the same
  AES-256-CBC + HMAC-SHA256 envelope the read path decrypts, with a fresh random
  IV per field; round-trip is verified against the upstream
  `CryptoKeys::decrypt_to_string` in tests
- **Server wire dialect** — Vaultwarden <= 1.30 deserializes PascalCase request
  bodies (`Type`, `Name`, `Key`, `FolderId`); >= 1.31 uses camelCase. The dialect
  is detected from the sync payload and every outgoing write body is converted
  to match, while incoming raw cipher JSON is normalized to camelCase. Reads
  accept both casings via the upstream serde aliases.

## Dependencies

| Crate | Purpose |
|-------|---------|
| `rmcp` v3.1 | MCP protocol implementation, negotiates 2025-11-25 (ServerHandler, stdio/HTTP transport) |
| `vaultwarden-cli` | Bitwarden REST API **read** client, PBKDF2 key derivation, symmetric key decrypt |
| `secretspec` 0.18 | `secret://` resolution (providers: env, dotenv, keyring, bw, age, kdbx) |
| `reqwest` | Raw `GET /api/sync` and write-path HTTP client (POST/PUT/DELETE on `/api/ciphers` and `/api/folders`) |
| `aes` / `cbc` / `hmac` / `sha2` / `base64` | Field encryption for vault writes |
| `clap` | CLI argument parsing |
| `tokio` | Async runtime |
| `serde` / `serde_json` | Serialization for MCP messages |
