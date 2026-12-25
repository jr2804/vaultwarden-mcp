# Changelog

All notable changes to this project will be documented in this file.

## Unreleased

### Changed

- Linux x86_64 release binaries now target `x86-64-v2` (SSE4.2/POPCNT, no AVX)
  and build on `ubuntu-latest`. The workflow forces `-C target-cpu=x86-64-v2`
  for Rust and `-march=x86-64-v2 -mtune=generic` for C, because Ubuntu 26.04's
  GCC 15 defaults to `x86-64-v3`.

### Fixed

- stdio transport: tracing logs now go to **stderr** instead of stdout, so they
  no longer corrupt the JSON-RPC stream (Hermes failed with "Failed to parse
  JSONRPC message from server"). ANSI colour is disabled when stderr is not a
  terminal. The default text `print-config` dump moves to stderr with the logs;
  the JSON formats still write to stdout.
- MCP `initialize` no longer echoes an unsupported `protocolVersion`. The server
  advertises **2025-11-25** (the highest version it fully implements) and
  negotiates a 2026-07-28 offer down to it, instead of echoing 2026-07-28 whose
  schema (`cacheScope`/`ttlMs` in `tools/list`) it does not implement.
- Writes (`create_cipher`, `edit_cipher`, `move_cipher`, folder create/rename,
  soft-delete/restore) now speak the server's wire dialect. Vaultwarden <= 1.30
  expects PascalCase request bodies (`Type`, `Name`, `Key`, `FolderId`) and
  rejected our camelCase bodies with `422 Unprocessable Entity`; the dialect is
  detected from the sync payload and applied to every outgoing body.

## 2026.12.2 (2026-12-07)

### Fixed

- Linux x86_64 release binaries are built for baseline `x86-64` again. The
  2026.11.5–2026.12.1 builds required x86-64-v3 (AVX2) and died with
  `Illegal instruction` on older CPUs during the first TLS handshake; the
  release workflow now pins Ubuntu 24.04 and passes explicit baseline
  `target-cpu`/`-march` flags.

## 2026.12.1 (2026-12-06)

### Added

- Folder organization: `list_folder_content` lists the entries inside a folder
  (or the unfiled ones), `search` takes an optional `folder` filter, and
  `move_cipher` moves an entry into a folder — or to "No Folder" — creating a
  missing folder on the fly.
- Multi-account attribution: every `search` hit and every `get_cipher` result
  carries the `account` it came from, and asking for a cipher that lives in
  another account fails with a hint naming that account instead of a bare
  "not found".
- `list_accounts` reports `status` (`ok` / `failed`) plus the error for a failed
  account; a failed account is retried automatically on the next tool call that
  names it.

### Changed

- Startup is fail-soft: an account that cannot log in no longer takes the whole
  server down — only an all-failed startup aborts. A fan-out result that could
  not search an unavailable account carries a `WARNING: incomplete results`
  block, so a partial result is never mistaken for a missing entry.
- An unknown `account` or `folder` is now an error listing the available ones
  instead of a silently empty result.
- Tool calls no longer serialize on one global lock: reads and cross-account
  calls run concurrently, while writes to one account stay ordered.
- `sync` also refreshes folders, so a folder created elsewhere becomes usable by
  `search` and `list_folder_content` without a restart.

### Fixed

- `search` results are metadata-only again: the password, notes, TOTP seed,
  custom fields, and SSH key material are no longer returned by `search` — only
  `get_cipher` returns them. `search` previously serialized the whole entry,
  contradicting its documented `password: null`.

## 2026.12.0 (2026-12-05)

### Added

- Concurrent servers share one login: the login is single-flighted through an
  advisory lock on the shared cache directory, so N agent profiles starting at
  once cost one `client_credentials` login instead of N. A login rejected by
  Vaultwarden's rate limiter (`429 Too many login requests`) is retried with a
  jittered back-off instead of failing the server start.
  `--session-lock-timeout` or `VAULTWARDEN_SESSION_LOCK_TIMEOUT` bounds the
  wait for the lock (default 30 seconds).
- A systemd user unit for the shared Streamable HTTP daemon ships in
  `native/systemd/vaultwarden-mcp.service`; `mise run install-service`
  installs and enables it. One daemon serving `http://127.0.0.1:8080/mcp`
  holds a single session and syncs the vault once for all clients.

### Changed

- Default `--session-cache-ttl` raised from 1800 to 86400 seconds: the
  binding constraint is the server's 2-hour access-token lifetime, not the
  local cache.

## 2026.11.5 (2026-11-30)

### Fixed

- Ciphers that carry their own key (`cipher.key`) now decrypt: `get_cipher`
  returns the real fields instead of an entry named after its id with every
  field null, and `search` finds them by name. An entry that still cannot be
  decrypted is kept with a `decryption_error` instead of being hidden.
- `get_cipher` and `search` now decrypt TOTP seeds, SSH key fields, and custom
  field names, which were previously returned as encrypted strings.
- `create_cipher` and `edit_cipher` encrypt with a per-cipher key. Tool errors
  now include the full error chain, so a rejected write shows the server's
  response text.

## 2026.11.3 (2026-11-25)

### Added

- `vaultwarden-mcp print-config --format json|json-pretty` prints the resolved
  accounts as JSON with secrets redacted. Text remains the default.
- Session cache: within the cache lifetime, a restart reuses the stored access
  and refresh tokens and derived keys instead of logging in again.
  `--session-cache-ttl` or `VAULTWARDEN_SESSION_CACHE_TTL` sets the lifetime
  (default 1800 seconds, `0` disables the cache) and `VAULTWARDEN_MCP_CACHE_DIR`
  overrides the cache directory. The password is not stored. See "Session
  cache" in `docs/configuration.md`.

### Changed

- Local builds use a mise-managed C toolchain (`conda:gcc`, `conda:binutils`).
  On Windows, `mise` builds target `x86_64-pc-windows-gnu`; released Windows
  binaries are still built with MSVC.

## 2026.11.2 (2026-11-24)

### Changed

- Startup messages (`--print-config` dump, HTTP `Listening on…` banner) now go
  through the `tracing` crate instead of `println!`, respecting `RUST_LOG`
  (default level: `info`). See the "Log level" section in
  `docs/configuration.md`.

## 2026.11.0 (2026-11-24)

### Fixed

- `edit_cipher` works on every cipher type (card, identity, SSH key), not only
  on logins.

## 2026.8.5 (2026-08-12)

### Fixed

- `list_accounts` advertises a valid JSON Schema input schema (it previously
  sent an empty one).

## 2026.8.4 (2026-08-10)

### Added

- `--secretspec-manifest` and `SECRETSPEC_MANIFEST` select the secretspec
  manifest file.

## 2026.8.3 (2026-08-10)

### Added

- The `age` and `kdbx` secretspec providers are compiled in.

## 2026.8.0 (2026-08-05)

### Added

- Pure Rust MCP server using `rmcp` (modelcontextprotocol/rust-sdk) v3.1.0
- MCP v3.0 (2026-07-28) protocol compliance
- 4 MCP tools: `search`, `get_cipher`, `sync`, `list_accounts`
- Multi-account support via environment variables
- Stdio and Streamable HTTP transports
- Credential verification with HMAC-checked key derivation
- Prebuilt binary releases for Linux (x86_64, aarch64), macOS (x86_64, aarch64), Windows (x86_64)
- Claude Desktop / AI IDE configuration support

### Changed

- **Breaking**: Complete rewrite from Python/PyO3 to pure Rust
- **Breaking**: Python MCP server removed (FastMCP retained as test client only)
- **Breaking**: `pyproject.toml` now serves only the Python test suite

### Security

- Vault password verified at connect time via HMAC check on symmetric key decryption
- No plaintext secrets persisted anywhere
