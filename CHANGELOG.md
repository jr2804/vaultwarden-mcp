# Changelog

All notable changes to this project will be documented in this file.

## Unreleased

### Changed

- Startup messages (`--print-config` dump, HTTP `Listening on…` banner) now go
  through the `tracing` crate instead of `println!`, respecting `RUST_LOG`
  (default level: `info`). See the "Log level" section in `docs/configuration.md`.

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
