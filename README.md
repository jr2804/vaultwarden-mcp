# vaultwarden-mcp

<!-- BANNER: 21:9 hero image, centered, width=100% -->

[![Release](https://github.com/jr2804/vaultwarden-mcp/actions/workflows/release.yml/badge.svg)](https://github.com/jr2804/vaultwarden-mcp/actions/workflows/release.yml)
[![GitHub release](https://img.shields.io/github/v/release/jr2804/vaultwarden-mcp)](https://github.com/jr2804/vaultwarden-mcp/releases/latest)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange)](native/Cargo.toml)
[![License: MIT](https://img.shields.io/github/license/jr2804/vaultwarden-mcp)](LICENSE)

vaultwarden-mcp connects MCP-compatible AI agents — Claude Desktop, Claude Code, Cursor, OpenCode, and others — to a
[Vaultwarden](https://github.com/dani-garcia/vaultwarden) vault: search, read, create, edit, and organize entries over the
Model Context Protocol. It is built for people who self-host Vaultwarden and want their agent to fetch credentials on
demand instead of pasting them into chat. Everything ships as one Rust binary — no Python, no Node.js, no runtime
dependencies — and the Linux release builds are fully static (musl), verified on every release.

- **16 MCP tools** — read (`search`, `get_cipher`, `sync`, `list_accounts`), write (`create_cipher`, `edit_cipher`,
  trash/restore/delete, `move_cipher`), and folder management. [Full list](#mcp-tools).
- **MCP 2025-11-25** — negotiates the highest protocol version it fully implements on the official
  [Rust SDK](https://github.com/modelcontextprotocol/rust-sdk) (`rmcp` v3.1), never echoing an unsupported offer.
- **Multi-account** — serve several vaults at once; every search hit names its source account, and a failed account is
  listed and retried instead of taking the server down.
- **Verified on connect** — master-key derivation is HMAC-checked against the server, so a wrong password aborts
  startup immediately.
- **Two transports** — stdio for desktop clients, Streamable HTTP (`/mcp`) for a shared loopback daemon.
- **Secrets stay in memory** — search results are metadata-only, and the session cache never persists passwords or
  vault contents.

**Contents:** [Example](#example) · [Quick start](#quick-start) · [Connect your MCP client](#connect-your-mcp-client) ·
[Install](#install) · [Configuration](#configuration) · [MCP tools](#mcp-tools) · [Security](#security) ·
[Documentation](#documentation) · [License and support](#license-and-support)

## Example

`print-config` resolves the effective configuration without contacting the server — secrets are always redacted:

```bash
VAULTWARDEN_SERVER=https://vault.example.com \
VAULTWARDEN_CLIENT_ID=your-client-id \
VAULTWARDEN_CLIENT_SECRET=your-client-secret \
VAULTWARDEN_PASSWORD=your-vault-password \
vaultwarden-mcp print-config --format json-pretty
```

```json
[
  {
    "label": "default",
    "server": "https://vault.example.com",
    "client_id": "your-client-id",
    "client_secret": "***",
    "password": "***",
    "allow_http": false
  }
]
```

## Quick start

1. **Download** the binary for your platform — see [Install](#install).
2. **Configure** — export `VAULTWARDEN_SERVER`, `VAULTWARDEN_CLIENT_ID`, `VAULTWARDEN_CLIENT_SECRET`, and
   `VAULTWARDEN_PASSWORD` (see [Configuration](#configuration)).
3. **Verify** — run `vaultwarden-mcp print-config` to confirm the effective config, as in the [example](#example).
4. **Connect** — register the server with your agent — see [Connect your MCP client](#connect-your-mcp-client).
5. **Use** — ask your agent for a credential. It calls `search` (metadata only), then `get_cipher` for the entry
   you pick.

## Connect your MCP client

Any client that speaks stdio MCP can run the binary directly. Typical JSON configuration:

```json
{
  "mcpServers": {
    "vaultwarden": {
      "command": "/path/to/vaultwarden-mcp",
      "args": ["serve", "--transport", "stdio"],
      "env": {
        "VAULTWARDEN_SERVER": "https://vault.example.com",
        "VAULTWARDEN_CLIENT_ID": "your-client-id",
        "VAULTWARDEN_CLIENT_SECRET": "your-client-secret",
        "VAULTWARDEN_PASSWORD": "your-vault-password"
      }
    }
  }
}
```

Or let [add-mcp](https://github.com/neon-solutions/add-mcp) write the configuration for you:

```bash
npx add-mcp /path/to/vaultwarden-mcp --args "serve --transport stdio" \
  --env VAULTWARDEN_SERVER=https://vault.example.com \
  --env VAULTWARDEN_CLIENT_ID="your-client-id" \
  --env VAULTWARDEN_CLIENT_SECRET="your-client-secret" \
  --env VAULTWARDEN_PASSWORD="your-vault-password"
```

`add-mcp` supports Claude Code, Codex, Cursor, OpenCode, VS Code, Gemini CLI, and
[other agents](https://github.com/neon-solutions/add-mcp#supported-agents).

To serve many clients from one process, run a shared daemon with
`vaultwarden-mcp serve --transport http --host 127.0.0.1 --port 8080` and point every client at
`http://127.0.0.1:8080/mcp` — see [Shared daemon](docs/configuration.md#shared-daemon-streamable-http).

## Install

Download the latest release binary from [GitHub Releases](https://github.com/jr2804/vaultwarden-mcp/releases):

```bash
# Linux (x86_64, static musl build)
curl -sL https://github.com/jr2804/vaultwarden-mcp/releases/latest/download/vaultwarden-mcp-linux-x86_64 \
  -o vaultwarden-mcp && chmod +x vaultwarden-mcp

# Linux (ARM64, static musl build)
curl -sL https://github.com/jr2804/vaultwarden-mcp/releases/latest/download/vaultwarden-mcp-linux-aarch64 \
  -o vaultwarden-mcp && chmod +x vaultwarden-mcp

# macOS (Apple Silicon)
curl -sL https://github.com/jr2804/vaultwarden-mcp/releases/latest/download/vaultwarden-mcp-macos-aarch64 \
  -o vaultwarden-mcp && chmod +x vaultwarden-mcp

# Windows (PowerShell)
$url = "https://github.com/jr2804/vaultwarden-mcp/releases/latest/download/vaultwarden-mcp-windows-x86_64.exe"
Invoke-WebRequest -Uri $url -OutFile vaultwarden-mcp.exe
```

Build from source instead: requires Rust 1.88+ — see [Build from Source](docs/build.md).

## Configuration

Single account — four required variables, plus two optional ones:

```bash
export VAULTWARDEN_SERVER="https://vault.example.com"
export VAULTWARDEN_CLIENT_ID="your-client-id"
export VAULTWARDEN_CLIENT_SECRET="your-client-secret"
export VAULTWARDEN_PASSWORD="your-vault-password"
export VAULTWARDEN_ACCOUNT_NAME="my-vault"   # optional, defaults to "default"
export VAULTWARDEN_ALLOW_HTTP="true"         # optional, only for http:// servers
```

Multiple accounts — list the labels, then prefix each variable with `VAULTWARDEN_ACCOUNT_<LABEL>_`:

```bash
export VAULTWARDEN_ACCOUNTS="personal,work"
export VAULTWARDEN_ACCOUNT_PERSONAL_SERVER="https://personal-vault.example.com"
export VAULTWARDEN_ACCOUNT_PERSONAL_CLIENT_ID="..."
# ...CLIENT_SECRET and PASSWORD follow the same pattern, as does the WORK account
```

Prefer a config file? `serve --config <path>` loads TOML (auto-discovered at `./vaultwarden-mcp.toml` or
`~/.config/vaultwarden-mcp/config.toml`), and any field can be a `secret://NAME` reference resolved at startup by
[secretspec](https://secretspec.dev). Env vars override the file per field. Full variable matrix, session-cache tuning,
and worked examples: [Configuration guide](docs/configuration.md) and the annotated
[vaultwarden-mcp.toml.example](vaultwarden-mcp.toml.example).

## MCP tools

Read tools fan out across all configured accounts; write tools take an explicit `account`. Parameter schemas are
advertised over MCP (`tools/list`).

| Tool | Description |
|------|-------------|
| `search` | Search entries by name, URI, username, or cipher id; optional `account` / `folder` filters. Metadata only |
| `get_cipher` | Full decrypted contents of one entry by `cipher_id` (requires `account`) |
| `sync` | Refresh the vault cache from the server; returns email and cipher count |
| `list_accounts` | Configured accounts and their status (`ok` / `failed`) |
| `create_cipher` | Create a login or secure note |
| `edit_cipher` | Partial edit of any cipher type (login, note, card, identity, ssh): omit = keep, `null` = clear |
| `soft_delete_cipher` | Move an entry to the trash (reversible) |
| `delete_cipher` | Permanently delete an entry — cannot be undone |
| `restore_cipher` | Restore a trashed entry |
| `move_cipher` | Move an entry into a folder (auto-created if missing) or to "No Folder" |
| `list_folders` | All folders with their decrypted names |
| `list_folder_content` | Entries inside one folder (or "No Folder"), metadata only |
| `get_folder_id` | Resolve a folder name to its id |
| `create_folder` | Create a folder |
| `edit_folder` | Rename a folder |
| `delete_folder` | Delete a folder; its entries move to "No Folder", never auto-deleted |

## Security

- **HMAC-verified key derivation** — the master password is checked against the server's symmetric key on connect;
  a wrong password aborts immediately instead of failing silently later.
- **Nothing secret on disk** — the session cache holds only short-lived tokens, derived vault keys, and a password
  verifier (owner-only `0600` files on Unix). Master passwords, client secrets, and vault contents are never persisted.
- **Metadata-only search** — `search` and folder listings drop passwords, notes, TOTP, and custom fields; only
  `get_cipher` returns full decrypted contents. Secrets are never logged, and `print-config` redacts them as `***`.
- **Loopback HTTP** — the HTTP transport has no authentication; keep it bound to `127.0.0.1`.

Security model in depth: [Architecture](docs/architecture.md).

## Documentation

- [Architecture](docs/architecture.md) — system design, data flow, security model
- [Configuration](docs/configuration.md) — env vars, TOML + secretspec, session cache, shared daemon
- [Build from Source](docs/build.md) — compiling the Rust binary
- [Contributing](docs/contributing.md) — development workflow, PR guidelines
- [Changelog](CHANGELOG.md) — release history

## License and support

- **License:** MIT — see [LICENSE](LICENSE).
- **Contributing:** development setup and PR guidelines in [Contributing](docs/contributing.md).
- **Support:** bugs and feature requests via [GitHub Issues](https://github.com/jr2804/vaultwarden-mcp/issues).
