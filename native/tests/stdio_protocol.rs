//! End-to-end stdio regressions against the real binary (Tier 2, wiremock).
//!
//! 1. stdout is the JSON-RPC wire: every line must be a clean JSON-RPC
//!    message and tracing logs must land on stderr. Hermes failed with
//!    "Failed to parse JSONRPC message from server" when ANSI-coloured INFO
//!    lines went to stdout under `serve --transport stdio`.
//! 2. initialize must never echo an unsupported protocolVersion: offering
//!    2026-07-28 must negotiate down to 2025-11-25 (the highest version
//!    whose schema the server implements), and tools/list must then satisfy
//!    the negotiated version. Supported offers are echoed unchanged.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use common::{TEST_EMAIL, TEST_KDF_ITERATIONS, TEST_PASSWORD, derive_test_keys};

/// Generous ceiling: covers a cold binary start plus PBKDF2 key derivation.
const TIMEOUT: Duration = Duration::from_secs(60);

/// Mount the two endpoints the production login path hits, with keys derived
/// from the fixed test identity (same fixture shape as integration_mock.rs).
async fn mount_vault(mock: &MockServer) {
    let (_keys, protected_key) = derive_test_keys();
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "test-access-token",
            "expires_in": 3600,
            "token_type": "Bearer",
            "refresh_token": "test-refresh",
            "scope": "api",
            "Key": protected_key,
            "PrivateKey": "2.dummy",
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS,
        })))
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "Profile": {
                "Id": "user-1",
                "Email": TEST_EMAIL,
                "Name": "Test User",
                "Key": protected_key,
                "PrivateKey": "2.dummy",
                "Organizations": [],
            },
            "Folders": [],
            "Collections": [],
            "Ciphers": [],
        })))
        .mount(mock)
        .await;
}

/// Forward every line of a child pipe to a channel so reads can time out.
fn pipe_lines<R: std::io::Read + Send + 'static>(pipe: R) -> Receiver<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(pipe).lines() {
            match line {
                Ok(line) => {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    rx
}

struct StdioHarness {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: Receiver<String>,
    stderr: Receiver<String>,
}

/// Spawn `serve --transport stdio` against the mock vault. The empty config
/// file forces env-var account mode; the temp cwd defeats config discovery.
fn spawn_server(mock_uri: &str, dir: &Path) -> StdioHarness {
    std::fs::write(dir.join("config.toml"), "").unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_vaultwarden-mcp"));
    command
        .current_dir(dir)
        .args(["serve", "--transport", "stdio", "--config", "config.toml"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, _) in std::env::vars_os() {
        let key = key.to_string_lossy();
        if key.starts_with("VAULTWARDEN_") || key.starts_with("SECRETSPEC_") || key == "RUST_LOG" {
            command.env_remove(key.as_ref());
        }
    }
    command
        .env("RUST_LOG", "info")
        .env("VAULTWARDEN_SERVER", mock_uri)
        .env("VAULTWARDEN_CLIENT_ID", "user.stdio-test")
        .env("VAULTWARDEN_CLIENT_SECRET", "test-client-secret")
        .env("VAULTWARDEN_PASSWORD", TEST_PASSWORD)
        .env("VAULTWARDEN_ALLOW_HTTP", "true")
        .env("VAULTWARDEN_MCP_CACHE_DIR", dir.join("cache"));
    let mut child = command.spawn().expect("spawn vaultwarden-mcp");
    let stdout = pipe_lines(child.stdout.take().expect("piped stdout"));
    let stderr = pipe_lines(child.stderr.take().expect("piped stderr"));
    let stdin = child.stdin.take();
    StdioHarness {
        child,
        stdin,
        stdout,
        stderr,
    }
}

fn send(stdin: &mut ChildStdin, value: &Value) {
    let mut line = serde_json::to_string(value).unwrap();
    line.push('\n');
    stdin.write_all(line.as_bytes()).unwrap();
    stdin.flush().unwrap();
}

/// Read stdout lines until the response with `id` arrives. EVERY line must
/// parse as JSON-RPC — a stray log line fails here, which is the regression.
fn recv_response(rx: &Receiver<String>, id: u64) -> Value {
    loop {
        let line = rx
            .recv_timeout(TIMEOUT)
            .unwrap_or_else(|e| panic!("timed out waiting for response id={id}: {e}"));
        let value: Value = serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("stdout must be clean JSON-RPC, got {line:?}: {e}"));
        assert_eq!(value["jsonrpc"], "2.0", "non-JSON-RPC line: {line:?}");
        if value.get("id") == Some(&json!(id)) {
            assert!(
                value.get("error").is_none(),
                "request id={id} failed: {line}"
            );
            return value;
        }
    }
}

/// Run the initialize → notifications/initialized → tools/list handshake,
/// offering `offered` as the client's protocolVersion.
fn exchange(h: &mut StdioHarness, offered: &str) -> (Value, Value) {
    let stdin = h.stdin.as_mut().expect("piped stdin");
    send(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": offered,
                "capabilities": {},
                "clientInfo": { "name": "stdio-regression", "version": "0.0.0" }
            }
        }),
    );
    let init = recv_response(&h.stdout, 1);
    send(
        stdin,
        &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    );
    send(
        stdin,
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    );
    let tools = recv_response(&h.stdout, 2);
    (init, tools)
}

/// Close stdin (EOF shuts the stdio transport down), reap the child, and
/// drain both pipes. Returns any unread stdout lines plus all of stderr.
fn finish(mut h: StdioHarness) -> (Vec<String>, String) {
    drop(h.stdin.take());
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match h.child.try_wait().expect("try_wait") {
            Some(_) => break,
            None if Instant::now() > deadline => {
                let _ = h.child.kill();
                let _ = h.child.wait();
                break;
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    let mut extra_stdout = Vec::new();
    while let Ok(line) = h.stdout.recv_timeout(Duration::from_secs(5)) {
        extra_stdout.push(line);
    }
    let mut stderr = String::new();
    while let Ok(line) = h.stderr.recv_timeout(Duration::from_secs(5)) {
        stderr.push_str(&line);
        stderr.push('\n');
    }
    (extra_stdout, stderr)
}

/// Spawn the binary against a fresh mock vault, run the handshake offering
/// `offered`, and assert the negotiated version is `expected`. Also asserts
/// the stdout/stderr separation and that tools/list satisfies the schema.
async fn run_case(offered: &str, expected: &str) {
    let mock = MockServer::start().await;
    mount_vault(&mock).await;
    let dir = tempfile::tempdir().unwrap();
    let uri = mock.uri();
    let path = dir.path().to_path_buf();
    let offered = offered.to_string();
    let (init, tools, extra_stdout, stderr) = tokio::task::spawn_blocking(move || {
        let mut h = spawn_server(&uri, &path);
        let (init, tools) = exchange(&mut h, &offered);
        let (extra_stdout, stderr) = finish(h);
        (init, tools, extra_stdout, stderr)
    })
    .await
    .expect("stdio exchange task");

    assert_eq!(
        init["result"]["protocolVersion"], expected,
        "initialize must negotiate to {expected}, never echo an unsupported version"
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "vaultwarden-mcp");

    // tools/list must satisfy the negotiated schema: a plain tools array
    // (no 2026-07-28-only required fields like cacheScope/ttlMs).
    let listed = tools["result"]["tools"].as_array().expect("tools array");
    assert_eq!(listed.len(), 16, "all 16 tools must be listed");
    assert!(listed.iter().any(|t| t["name"] == "search"));

    // Nothing but JSON-RPC on stdout, including anything emitted at shutdown.
    for line in &extra_stdout {
        let value: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("log leaked to stdout: {line:?} ({e})"));
        assert_eq!(value["jsonrpc"], "2.0", "non-JSON-RPC line: {line:?}");
    }

    // The startup log went to stderr, plain (ANSI off when piped).
    assert!(
        stderr.contains("Starting vaultwarden-mcp with 1 account(s)"),
        "startup log missing from stderr: {stderr}"
    );
    assert!(
        !stderr.contains('\u{1b}'),
        "ANSI escapes in piped stderr: {stderr:?}"
    );
}

/// Regression (protocol negotiation): a client offering 2026-07-28 must be
/// negotiated down to 2025-11-25 — the server does not implement the
/// 2026-07-28 schema, and echoing it makes strict clients reject tools/list.
#[tokio::test]
async fn stdio_initialize_negotiates_down_from_2026_07_28() {
    run_case("2026-07-28", "2025-11-25").await;
}

/// A supported offer is echoed unchanged (highest implemented version).
#[tokio::test]
async fn stdio_initialize_echoes_2025_11_25() {
    run_case("2025-11-25", "2025-11-25").await;
}

/// Older supported versions are echoed too, not bumped to the fallback.
#[tokio::test]
async fn stdio_initialize_echoes_older_supported_version() {
    run_case("2025-06-18", "2025-06-18").await;
}
