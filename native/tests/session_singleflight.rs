//! Tier 2 — session single-flight and rate-limit resilience.
//!
//! Vaultwarden limits `/identity/connect/token` per client IP (a burst of 10
//! requests per 60 seconds by default). Agent runtimes that start one MCP
//! server per profile used to spend one login each, so a cold start of ten
//! servers exhausted the budget and every server failed with `429`.
//!
//! These tests pin the two behaviours that fix it:
//!   1. concurrent starts share a single login (cross-process single-flight),
//!   2. a rate-limited login is retried instead of failing the start.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use vaultwarden_mcp::VaultwardenSession;
use vaultwarden_mcp::session_cache::SessionCacheOptions;

use common::{TEST_EMAIL, TEST_KDF_ITERATIONS, TEST_PASSWORD, derive_test_keys};

/// Serves the token endpoint, counting requests and failing the first
/// `failures` of them with `429 Too many login requests`.
struct CountingToken {
    counter: Arc<AtomicUsize>,
    failures: Arc<AtomicUsize>,
    protected_key: String,
}

impl Respond for CountingToken {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        let seen = self.counter.fetch_add(1, Ordering::SeqCst);
        if seen < self.failures.load(Ordering::SeqCst) {
            return ResponseTemplate::new(429)
                .set_body_json(serde_json::json!({"message": "Too many login requests"}));
        }
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "test-access-token",
            "expires_in": 3600,
            "token_type": "Bearer",
            "scope": "api",
            "Key": self.protected_key,
            "PrivateKey": "2.dummy",
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS,
        }))
    }
}

async fn mount_token(
    mock: &MockServer,
    protected_key: &str,
    counter: Arc<AtomicUsize>,
    failures: usize,
) {
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(CountingToken {
            counter,
            failures: Arc::new(AtomicUsize::new(failures)),
            protected_key: protected_key.to_string(),
        })
        .mount(mock)
        .await;
}

async fn mount_sync(mock: &MockServer, protected_key: &str) {
    let body = serde_json::json!({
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
    });
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(mock)
        .await;
}

fn cache_options(directory: &std::path::Path) -> SessionCacheOptions {
    SessionCacheOptions::in_directory(directory.to_path_buf(), Duration::from_secs(3600))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_starts_perform_a_single_login() {
    let mock = MockServer::start().await;
    let (_keys, protected_key) = derive_test_keys();
    let counter = Arc::new(AtomicUsize::new(0));
    mount_token(&mock, &protected_key, counter.clone(), 0).await;
    mount_sync(&mock, &protected_key).await;

    let directory = tempfile::tempdir().expect("temp dir");
    let uri = mock.uri();

    // Four sessions start at the same time, exactly like four agent profiles
    // launching the server concurrently.
    let mut handles = Vec::new();
    for _ in 0..4 {
        let uri = uri.clone();
        let options = cache_options(directory.path());
        handles.push(tokio::spawn(async move {
            VaultwardenSession::new_with_cache(
                &uri,
                "test-client-id",
                "test-client-secret",
                TEST_PASSWORD,
                true,
                "default",
                options,
            )
            .await
        }));
    }

    for handle in handles {
        let session = handle.await.expect("task joined").expect("session started");
        assert_eq!(session.email(), TEST_EMAIL);
    }

    assert_eq!(
        counter.load(Ordering::SeqCst),
        1,
        "concurrent starts must share one login"
    );
}

#[tokio::test]
async fn a_warm_cache_skips_the_login_entirely() {
    let mock = MockServer::start().await;
    let (_keys, protected_key) = derive_test_keys();
    let counter = Arc::new(AtomicUsize::new(0));
    mount_token(&mock, &protected_key, counter.clone(), 0).await;
    mount_sync(&mock, &protected_key).await;

    let directory = tempfile::tempdir().expect("temp dir");
    let uri = mock.uri();

    let first = VaultwardenSession::new_with_cache(
        &uri,
        "test-client-id",
        "test-client-secret",
        TEST_PASSWORD,
        true,
        "default",
        cache_options(directory.path()),
    )
    .await
    .expect("first session");
    assert_eq!(first.email(), TEST_EMAIL);
    assert_eq!(counter.load(Ordering::SeqCst), 1);

    // A second process starts against the same cache directory.
    let second = VaultwardenSession::new_with_cache(
        &uri,
        "test-client-id",
        "test-client-secret",
        TEST_PASSWORD,
        true,
        "default",
        cache_options(directory.path()),
    )
    .await
    .expect("second session");
    assert_eq!(second.email(), TEST_EMAIL);
    assert_eq!(
        counter.load(Ordering::SeqCst),
        1,
        "a warm cache must not trigger another login"
    );
}

#[tokio::test]
async fn a_rate_limited_login_is_retried() {
    let mock = MockServer::start().await;
    let (_keys, protected_key) = derive_test_keys();
    let counter = Arc::new(AtomicUsize::new(0));
    mount_token(&mock, &protected_key, counter.clone(), 2).await;
    mount_sync(&mock, &protected_key).await;

    let directory = tempfile::tempdir().expect("temp dir");
    let session = VaultwardenSession::new_with_cache(
        &mock.uri(),
        "test-client-id",
        "test-client-secret",
        TEST_PASSWORD,
        true,
        "default",
        cache_options(directory.path()),
    )
    .await
    .expect("the session must survive a rate-limited login");

    assert_eq!(session.email(), TEST_EMAIL);
    assert_eq!(
        counter.load(Ordering::SeqCst),
        3,
        "the login must be retried until it succeeds"
    );
}
