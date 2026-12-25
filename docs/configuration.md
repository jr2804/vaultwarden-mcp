# Configuration

`vaultwarden-mcp` is configured two ways — choose one or combine them:

1. **Environment variables** — fastest for a single account, no files to manage.
2. **TOML config file** + **secretspec manifest** — multi-account, and the only
   way to keep secrets out of the process arguments and shell history.

This page covers both, with a worked two-account example at the end.

## Config file lookup

`vaultwarden-mcp --config <path>` sets the config file explicitly. Without it,
the loader checks, in order:

1. `--config <path>` CLI flag
2. `./vaultwarden-mcp.toml` (current directory)
3. `~/.config/vaultwarden-mcp/config.toml`

The first file found wins; later candidates are ignored.

## Environment variables (single account)

| Variable | Meaning |
|----------|---------|
| `VAULTWARDEN_SERVER` | Server URL (e.g. `https://vault.example.com`) |
| `VAULTWARDEN_CLIENT_ID` | OAuth client id |
| `VAULTWARDEN_CLIENT_SECRET` | OAuth client secret |
| `VAULTWARDEN_PASSWORD` | Vault master password |
| `VAULTWARDEN_ACCOUNT_NAME` | Optional label (default `default`) |
| `VAULTWARDEN_ALLOW_HTTP` | `1` / `true` to allow `http://` (dev only) |
| `VAULTWARDEN_SESSION_CACHE_TTL` | Session-cache lifetime in seconds (default `86400`; `0` disables persistence) |
| `VAULTWARDEN_SESSION_LOCK_TIMEOUT` | Seconds to wait for the cross-process session lock (default `30`) |
| `VAULTWARDEN_MCP_CACHE_DIR` | Exact directory for persistent session-cache files |

Env vars **override** the config file on a per-field basis, so you can keep
non-secret values in the TOML and inject only the secret ones via env.

## Environment variables (multi-account)

List account labels in `VAULTWARDEN_ACCOUNTS=jan,work`, then set per-account
vars for each:

```text
VAULTWARDEN_ACCOUNTS=jan,work
VAULTWARDEN_ACCOUNT_JAN_SERVER=https://vault.jan.example.com
VAULTWARDEN_ACCOUNT_JAN_CLIENT_ID=user.jan
VAULTWARDEN_ACCOUNT_JAN_CLIENT_SECRET=...
VAULTWARDEN_ACCOUNT_JAN_PASSWORD=...
VAULTWARDEN_ACCOUNT_WORK_SERVER=https://vault.work.example.com
...
```

## TOML config + secretspec (recommended for multi-account)

The config file holds non-secret values (servers, client ids, transport). Any
field can instead be a `secret://NAME` reference, resolved at startup by
[secretspec](https://secretspec.dev) — a declarative secret manager with
pluggable providers.

### Why `secret://` instead of plaintext in the TOML?

- The TOML file is safe to commit (it contains no secrets).
- Secrets come from a provider you control: environment variables, a `.env`
  file, the OS keyring, or the Bitwarden CLI itself.
- Secrets are resolved into memory at startup and never logged — `print-config`
  shows them as `***`.

### Built-in secretspec providers

| Provider | `--secretspec-provider` value | Source |
|----------|-------------------------------|--------|
| Environment | `env` (default) | `NAME`-keyed environment variables |
| Dotenv | `dotenv:/path/to/.env` | A `.env` file |
| OS keyring | `keyring` | macOS Keychain / Windows Credential Manager / Linux Secret Service |
| Bitwarden CLI | `bw` | A logged-in `bw` session (see [secretspec bw provider](https://secretspec.dev/providers/bw/)) |

> Other providers (aws, gcp, azure, vault, etc.) exist in secretspec but are
> not compiled into this build to keep the binary small.

### The two files

**`secretspec.toml`** — declares which secret names exist and is found by
walking up from the current directory (override with `SECRETSPEC_MANIFEST`):

```toml
[project]
name = "vaultwarden-mcp"
revision = "1.0"

[profiles.default]
# Declare each secret the config will reference. `required = true` makes
# startup fail with a clear error if it's missing.
VWMCP_HUMAN_CLIENT_SECRET = { description = "OAuth client secret — human account", required = true }
VWMCP_HUMAN_PASSWORD      = { description = "Master password — human account", required = true }
VWMCP_AGENT_CLIENT_SECRET = { description = "OAuth client secret — agent account", required = true }
VWMCP_AGENT_PASSWORD      = { description = "Master password — agent account", required = true }
```

**`vaultwarden-mcp.toml`** — references those names and holds the rest:

```toml
[server]
default_transport = "stdio"
allow_http = false

# Human account — a real person's personal vault.
[[accounts]]
label = "human"
server = "https://vault.example.com"
client_id = "user.human"
client_secret = "secret://VWMCP_HUMAN_CLIENT_SECRET"
password = "secret://VWMCP_HUMAN_PASSWORD"

# Agent account — a service/automation identity with its own vault.
[[accounts]]
label = "agent"
server = "https://vault.example.com"
client_id = "user.agent"
client_secret = "secret://VWMCP_AGENT_CLIENT_SECRET"
password = "secret://VWMCP_AGENT_PASSWORD"
```

### Running it

With the `env` provider (default), export one variable per declared secret:

```bash
export VWMCP_HUMAN_CLIENT_SECRET="..."
export VWMCP_HUMAN_PASSWORD="..."
export VWMCP_AGENT_CLIENT_SECRET="..."
export VWMCP_AGENT_PASSWORD="..."
vaultwarden-mcp serve --transport stdio
```

Or with a custom manifest location:

```bash
vaultwarden-mcp serve --secretspec-manifest /path/to/secretspec.toml
```

Or with a `.env` file:

```bash
vaultwarden-mcp serve --secretspec-provider dotenv:./secrets.env
```

### Verifying without starting the server

`print-config` resolves everything (including `secret://` refs) and emits the
effective config with secrets redacted as `***` — a quick way to confirm your
manifest and provider are wired correctly. The default text output is emitted
through `tracing` to stderr (see [Log level](#log-level) below); the default
`info` level means the dump appears out of the box.

```bash
vaultwarden-mcp print-config --config ./vaultwarden-mcp.toml
```

```text
2026-10-07T12:00:00.000000Z  INFO  vaultwarden_mcp: vaultwarden-mcp — effective config:
2026-10-07T12:00:00.000001Z  INFO  vaultwarden_mcp:   [human]
2026-10-07T12:00:00.000002Z  INFO  vaultwarden_mcp:     server:        https://vault.example.com
2026-10-07T12:00:00.000003Z  INFO  vaultwarden_mcp:     client_id:     user.human
2026-10-07T12:00:00.000004Z  INFO  vaultwarden_mcp:     client_secret: ***
2026-10-07T12:00:00.000005Z  INFO  vaultwarden_mcp:     password:      ***
2026-10-07T12:00:00.000006Z  INFO  vaultwarden_mcp:     allow_http:    false
2026-10-07T12:00:00.000007Z  INFO  vaultwarden_mcp:   [agent]
2026-10-07T12:00:00.000008Z  INFO  vaultwarden_mcp:     server:        https://vault.example.com
2026-10-07T12:00:00.000009Z  INFO  vaultwarden_mcp:     client_id:     user.agent
2026-10-07T12:00:00.000010Z  INFO  vaultwarden_mcp:     client_secret: ***
2026-10-07T12:00:00.000011Z  INFO  vaultwarden_mcp:     password:      ***
2026-10-07T12:00:00.000012Z  INFO  vaultwarden_mcp:     allow_http:    false
```

For scripts, use `--format json` for compact output or `--format json-pretty`
for indented output:

```bash
vaultwarden-mcp print-config --format json --config ./vaultwarden-mcp.toml
vaultwarden-mcp print-config --format json-pretty --config ./vaultwarden-mcp.toml
```

Both JSON formats write an array to stdout with exactly these fields per
account: `label`, `server`, `client_id`, `client_secret`, `password`, and
`allow_http`. The two secret fields are always `***`. JSON output is not routed
through `tracing`, so `RUST_LOG` does not suppress or decorate it.

```json
[
  {
    "label": "human",
    "server": "https://vault.example.com",
    "client_id": "user.human",
    "client_secret": "***",
    "password": "***",
    "allow_http": false
  }
]
```

To suppress the default text output (e.g. when running manually), raise the
log level:

```bash
RUST_LOG=warn vaultwarden-mcp print-config --config ./vaultwarden-mcp.toml
```

## Multiple accounts at runtime

With more than one account configured, read tools fan out across every account
and every result says which vault it came from:

- `search` hits carry `account` (plus `folder` / `folder_id`), so a follow-up
  `get_cipher` targets the right vault instead of guessing.
- `get_cipher` echoes `account`. Asking for a cipher that lives in a different
  account fails with `cipher '…' not found in account 'agent'; found in account
  'personal' — retry with that account`.
- An `account` label that does not exist is an error listing the available
  labels — never a silently empty result.
- `list_accounts` reports `"status": "ok" | "failed"` (with `"error"` for a
  failed one), so a broken account is visible instead of looking like missing
  entries.

Startup is **fail-soft**: an account that cannot log in does not take the
server down. It is logged, listed as `failed`, and retried on the next tool
call that names it; only when *every* account fails does startup abort. A
fan-out call that could not search a failed account appends a warning block
naming it, so an incomplete result is never mistaken for "the entry does not
exist".

## Session cache

By default, `serve` keeps each account's short-lived access/refresh tokens and
derived vault symmetric key in an owner-only local cache. A cold start performs
the normal OAuth login, vault sync, password KDF, and HMAC key verification. A
warm start validates the password verifier, refreshes the access token when
needed, syncs the vault, and reuses the derived key instead of repeating
`/identity/connect/token` and the expensive password KDF. Vault contents are
never cached on disk.

The cached access token is only usable for as long as the server keeps it valid
(2 hours by default), so the default cache lifetime is 24 hours — the token,
not the cache, is the binding constraint. A cache entry is reused until either
the TTL elapses or the token expires, whichever comes first.

Control it with `--session-cache-ttl SECONDS` or
`VAULTWARDEN_SESSION_CACHE_TTL`:

```bash
# Keep session material for one hour.
vaultwarden-mcp serve --session-cache-ttl 3600

# Disable cache reads and writes entirely.
vaultwarden-mcp serve --session-cache-ttl 0
```

The cache directory is selected in this order:

1. `VAULTWARDEN_MCP_CACHE_DIR` (used exactly as supplied)
2. `$XDG_CACHE_HOME/vaultwarden-mcp`
3. `$LOCALAPPDATA/vaultwarden-mcp` on Windows
4. `~/.cache/vaultwarden-mcp`

**Set `VAULTWARDEN_MCP_CACHE_DIR` explicitly when several processes share a
machine.** The cache is keyed by server URL, client id, and account label, so
processes with different `HOME`/`XDG_CACHE_HOME` values never see each other's
entries — and each of them logs in on its own.

On Unix, cache directories are owner-only (`0700`) and files are owner
read/write only (`0600`). On Windows, files inherit the current user's directory
ACLs. Each account gets a separate SHA-256-named JSON file keyed by normalized
server URL, client id, and account label. The master password, client secret,
master key, and vault contents are never written. The password is still required
at startup so a changed or incorrect password cannot silently reuse cached keys.

The TTL is absolute from the last successful token save, not sliding. Expired,
corrupt, mismatched, or insecurely permissioned records are ignored and replaced
after a successful cold login. A recognized authentication failure (`401` or
OAuth `invalid_grant`) removes the record; failed mutations are not replayed.

## Concurrent processes and rate limits

Vaultwarden limits `POST /identity/connect/token` **per client IP** — a burst of
10 requests per 60 seconds by default (`LOGIN_RATELIMIT_MAX_BURST` /
`LOGIN_RATELIMIT_SECONDS` on the server). A login that is rejected with
`429 Too many login requests` is retried with a jittered back-off (1 s, 2 s,
4 s, 8 s, 16 s) instead of failing the server start.

When several server processes start at once — one per agent profile, session,
or workspace — `vaultwarden-mcp` single-flights the login across them:

- A process that finds a usable cached session logs in **not at all**.
- Otherwise it takes an advisory lock on `<cache-dir>/<account-hash>.lock`,
  re-checks the cache (another process may have just written one), and only
  then logs in. The others wait for the lock and then reuse the result.

The lock is an advisory `flock(2)`: the kernel releases it when the process
exits, so a crashed server never leaves a stale lock behind. Waiting for it is
bounded by `--session-lock-timeout SECONDS`
(`VAULTWARDEN_SESSION_LOCK_TIMEOUT`, default `30`). Locking is not available on
Windows; the shared-daemon mode below covers that case.

Because the limiter is keyed by IP, put the Vaultwarden server behind a proxy
only when the proxy forwards `X-Forwarded-For` correctly — otherwise every
client shares the proxy's budget and the limit looks far tighter than it is.

## Shared daemon (Streamable HTTP)

One process can serve many MCP clients: `--transport http` exposes the MCP
endpoint over HTTP instead of stdio.

```bash
vaultwarden-mcp serve --transport http --host 127.0.0.1 --port 8080
```

Point every client at `http://127.0.0.1:8080/mcp`:

```json
{
  "mcpServers": {
    "vaultwarden": { "url": "http://127.0.0.1:8080/mcp" }
  }
}
```

This is the cheapest way to avoid the login rate limit entirely: the daemon
holds one session, syncs the vault once, and answers every client from memory.
The HTTP transport has **no authentication** — bind it to `127.0.0.1` and do not
expose the port.

A systemd user unit is shipped in `native/systemd/vaultwarden-mcp.service`:

```bash
mise run install-service
```

It reads secrets from `~/.config/vaultwarden-mcp/daemon.env` (keep it
`chmod 600`) and restarts the daemon on failure.

## Log level

All startup and runtime diagnostics — including the default text
`print-config` output and the HTTP `Listening on …` banner — go through the
[`tracing`](https://docs.rs/tracing) crate to **stderr** and respect the `RUST_LOG`
environment variable. When `RUST_LOG` is **unset**, the default is `info`, so
informational messages appear out of the box. Logs never touch stdout: under
`serve --transport stdio`, stdout is reserved for the JSON-RPC wire, and ANSI
colour is disabled automatically when stderr is not a terminal.

| `RUST_LOG` | Effect |
|------------|--------|
| *(unset)*  | `info` — startup banners, config dump, and listening address are shown |
| `warn`     | `warn` and above only — suppresses `info`-level startup output |
| `debug`    | `debug` and above — includes per-request diagnostics |
| `trace`    | Most verbose — everything |

Per-crate granularity is supported using `target=level` syntax:

```bash
# Only see trace-level messages from vaultwarden-mcp itself
RUST_LOG=vaultwarden_mcp=trace vaultwarden-mcp serve --transport stdio

# Quiet: only warnings and errors, from all crates
RUST_LOG=warn vaultwarden-mcp serve --transport http
```

If a required secret is missing, startup fails fast with the name of the
offending secret:

```text
Error: secretspec resolution is missing required secrets: VWMCP_AGENT_PASSWORD
```

## Field resolution order

For every field in every account, the effective value is chosen as:

1. **Env var** (`VAULTWARDEN_ACCOUNT_<LABEL>_<FIELD>` or `VAULTWARDEN_<FIELD>`) — wins if set
2. **`secret://` resolution** — if the merged value is a `secret://NAME` reference
3. **Config file plaintext** — the literal string in `vaultwarden-mcp.toml`

A `secret://` reference that cannot be resolved (missing manifest, missing
secret, or a `required` secret absent from the provider) fails startup with a
clear error rather than passing the raw `secret://...` string to the server.
