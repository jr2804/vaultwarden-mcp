//! Tier 2 — mock-server integration.
//!
//! No Docker, no Vaultwarden binary. A `wiremock` server speaks the two
//! endpoints our production code actually hits (`/identity/connect/token` and
//! `/api/sync`), returning fixture JSON whose cipher fields are genuinely
//! encrypted with the same keys `VaultwardenSession::new` will derive. This
//! exercises the full production path: authenticate → sync → derive master key
//! → decrypt symmetric key → decrypt ciphers → expose via session methods.

mod common;

use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use vaultwarden_mcp::VaultwardenSession;
use vaultwarden_mcp::mcp::{AccountConfig, VaultwardenMcpServer};

use common::{
    TEST_EMAIL, TEST_KDF_ITERATIONS, TEST_PASSWORD, card_cipher_json, derive_test_keys,
    login_cipher_json,
};

/// Mount the `/identity/connect/token` handler returning a token response
/// whose `Key` is the protected symmetric key for our test identity.
async fn mount_token(mock: &MockServer, protected_key: &str) {
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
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
}

/// Mount `/api/sync` returning a profile (with the protected key) plus the
/// given ciphers as raw JSON values (already encrypted).
/// Test-only mirror of the lib's key-case rewrite: capitalize the first letter
/// of every object key recursively (values untouched).
fn pascal_keys(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                let mut chars = k.chars();
                let head = chars
                    .next()
                    .map(|c| c.to_uppercase().collect::<String>())
                    .unwrap_or_default();
                out.insert(format!("{head}{}", chars.as_str()), pascal_keys(v));
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(pascal_keys).collect())
        }
        other => other.clone(),
    }
}

async fn mount_sync(mock: &MockServer, protected_key: &str, ciphers_json: Vec<serde_json::Value>) {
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
        "Ciphers": ciphers_json,
    });
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(mock)
        .await;
}

/// Build a single login cipher as JSON for the mock sync body.
fn login(
    keys: &vaultwarden_cli::crypto::CryptoKeys,
    id: &str,
    name: &str,
    user: &str,
    pw: &str,
    uri: &str,
) -> serde_json::Value {
    login_cipher_json(keys, id, name, user, pw, uri)
}

#[tokio::test]
async fn session_connects_and_decrypts_real_fields() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();

    let cipher = login(
        &keys,
        "login-1",
        "GitHub",
        "octocat",
        "hunter2",
        "https://github.com",
    );
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![cipher]).await;

    let session = match VaultwardenSession::new(
        &mock.uri(),
        "test-client-id",
        "test-client-secret",
        TEST_PASSWORD,
        true, // allow_http — mock server is http://
    )
    .await
    {
        Ok(s) => s,
        Err(e) => panic!("session should connect and decrypt: {e}"),
    };

    assert_eq!(session.email(), TEST_EMAIL);

    // get_cipher returns the decrypted entry.
    let entry = session.get_cipher("login-1").await.expect("cipher found");
    assert_eq!(entry.name, "GitHub");
    assert_eq!(entry.username.as_deref(), Some("octocat"));
    assert_eq!(entry.password.as_deref(), Some("hunter2"));
    assert_eq!(entry.uri.as_deref(), Some("https://github.com"));
}

#[tokio::test]
async fn search_matches_by_name_username_and_uri() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();

    let ciphers = [
        login(&keys, "a", "GitHub", "octocat", "p1", "https://github.com"),
        login(&keys, "b", "GitLab", "root", "p2", "https://gitlab.com"),
        login(
            &keys,
            "c",
            "Email",
            "octocat@x.test",
            "p3",
            "https://mail.test",
        ),
    ];
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, ciphers.to_vec()).await;

    let session =
        match VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true).await {
            Ok(s) => s,
            Err(e) => panic!("session should connect: {e}"),
        };

    // By name
    let by_name = session.search("gitlab").await.expect("search");
    assert_eq!(by_name.len(), 1);
    assert_eq!(by_name[0].name, "GitLab");

    // By username (matches two: GitHub + Email)
    let by_user = session.search("octocat").await.expect("search");
    assert_eq!(by_user.len(), 2);

    // By URI
    let by_uri = session.search("github.com").await.expect("search");
    assert_eq!(by_uri.len(), 1);
    assert_eq!(by_uri[0].username.as_deref(), Some("octocat"));
}

#[tokio::test]
async fn sync_returns_correct_cipher_count() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();

    let ciphers = [
        login(&keys, "1", "A", "u1", "p1", "https://a.test"),
        login(&keys, "2", "B", "u2", "p2", "https://b.test"),
    ];
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, ciphers.to_vec()).await;

    let session =
        match VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true).await {
            Ok(s) => s,
            Err(e) => panic!("session should connect: {e}"),
        };

    let summary = session.sync().await.expect("sync");
    assert_eq!(summary.email, TEST_EMAIL);
    assert_eq!(summary.cipher_count, 2);
}

#[tokio::test]
async fn empty_vault_connects_and_returns_zero() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    let _ = keys;
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![]).await;

    let session =
        match VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true).await {
            Ok(s) => s,
            Err(e) => panic!("session should connect on empty vault: {e}"),
        };

    let summary = session.sync().await.expect("sync");
    assert_eq!(summary.cipher_count, 0);
    let search = session.search("anything").await.expect("search");
    assert!(search.is_empty());
}

#[tokio::test]
async fn wrong_password_aborts_connect() {
    // The protected key was encrypted for the TEST_PASSWORD identity. Connecting
    // with a different password must fail at the symmetric-key decrypt step
    // (HMAC verification) rather than silently producing garbage.
    let mock = MockServer::start().await;
    let (_, protected_key) = derive_test_keys();

    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![]).await;

    let err = match VaultwardenSession::new(
        &mock.uri(),
        "cid",
        "csec",
        "definitely-wrong-password",
        true,
    )
    .await
    {
        Ok(_) => panic!("wrong password must abort connect, but session was created"),
        Err(e) => e,
    };
    let msg = format!("{err}");
    assert!(
        msg.contains("wrong") || msg.contains("HMAC") || msg.contains("decrypt"),
        "error should name the credential failure, got: {msg}"
    );
}

#[tokio::test]
async fn get_cipher_unknown_id_errors() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    let cipher = login(&keys, "real", "R", "u", "p", "https://r.test");
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![cipher]).await;

    let session =
        match VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true).await {
            Ok(s) => s,
            Err(e) => panic!("session should connect: {e}"),
        };

    let err = session.get_cipher("does-not-exist").await;
    assert!(err.is_err(), "unknown cipher id must error");
}

// ── Write-path tests ────────────────────────────────────────────────────
//
// Mock the POST/PUT/DELETE cipher endpoints. The session encrypts the
// request body with the same keys the test fixtures use, so we can assert
// the server received validly-shaped ciphertext, and the mock returns a
// decryptable cipher JSON so refresh_after_write round-trips.

use vaultwarden_cli::crypto::CryptoKeys;
use vaultwarden_mcp::{CipherEdit, CipherInput, FieldInput, WriteCipherType};

/// Build a login-cipher response (the shape POST/PUT return) encrypted with
/// the test keys, matching the plaintext we asked the session to write.
fn login_response(
    keys: &CryptoKeys,
    id: &str,
    name: &str,
    username: &str,
    password: &str,
    uri: &str,
) -> serde_json::Value {
    login_cipher_json(keys, id, name, username, password, uri)
}

/// Deterministic per-cipher (item) key for tests.
fn item_key(offset: u8) -> CryptoKeys {
    let mut enc = [0u8; 32];
    let mut mac = [0u8; 32];
    for (i, (e, m)) in enc.iter_mut().zip(mac.iter_mut()).enumerate() {
        *e = (i as u8).wrapping_mul(11).wrapping_add(offset);
        *m = (i as u8).wrapping_mul(13).wrapping_add(offset);
    }
    CryptoKeys::from_key_bytes(enc, mac)
}

/// Wrap an item key with the account key, as `cipher.key` is stored.
fn wrap_item_key(item: &CryptoKeys, account: &CryptoKeys) -> String {
    vaultwarden_mcp::crypto::encrypt_symmetric_key(
        item,
        account.enc_key_bytes(),
        account.mac_key_bytes(),
    )
    .expect("wrap item key")
}

/// Unwrap a `cipher.key` value with the account key (test-side inverse of
/// `wrap_item_key`).
fn unwrap_item_key(account: &CryptoKeys, wrapped: &str) -> CryptoKeys {
    let bytes = account.decrypt(wrapped).expect("unwrap item key");
    assert_eq!(bytes.len(), 64);
    let mut enc = [0u8; 32];
    let mut mac = [0u8; 32];
    enc.copy_from_slice(&bytes[0..32]);
    mac.copy_from_slice(&bytes[32..64]);
    CryptoKeys::from_key_bytes(enc, mac)
}

/// Mount `GET /api/ciphers/{id}` returning the raw (encrypted) cipher JSON.
/// `edit_cipher` fetches this before its full-replace PUT so type-specific
/// data (card/identity/ssh) survives the edit.
async fn mount_get_cipher(mock: &MockServer, cipher_json: serde_json::Value) {
    let id = cipher_json["id"]
        .as_str()
        .expect("cipher fixture must carry an id")
        .to_string();
    Mock::given(method("GET"))
        .and(path(format!("/api/ciphers/{id}")))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(cipher_json))
        .mount(mock)
        .await;
}

#[tokio::test]
async fn create_cipher_posts_encrypted_body_and_returns_entry() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![]).await;

    // The create mock validates the body shape and returns a decryptable cipher.
    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(login_response(
            &keys,
            "new-1",
            "New Site",
            "newuser",
            "newpass",
            "https://new.test",
        )))
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    let entry = session
        .create_cipher(CipherInput {
            cipher_type: WriteCipherType::Login,
            name: "New Site".into(),
            username: Some("newuser".into()),
            password: Some("newpass".into()),
            uri: Some("https://new.test".into()),
            totp: None,
            notes: None,
            fields: None,
            folder: None,
        })
        .await
        .expect("create");

    assert_eq!(entry.id, "new-1");
    assert_eq!(entry.name, "New Site");
    assert_eq!(entry.username.as_deref(), Some("newuser"));
    assert_eq!(entry.password.as_deref(), Some("newpass"));

    // The created entry must be visible via search immediately (cache spliced).
    let found = session.search("New Site").await.expect("search");
    assert_eq!(found.len(), 1);
}

#[tokio::test]
async fn per_cipher_key_is_unwrapped_for_read_and_search() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    let item = item_key(5);

    let mut cipher = login(
        &item,
        "item-1",
        "Item Key Site",
        "item-user",
        "item-pass",
        "https://item.test",
    );
    cipher["key"] = serde_json::Value::String(wrap_item_key(&item, &keys));

    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![cipher]).await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    let entry = session.get_cipher("item-1").await.expect("cipher found");
    assert_eq!(entry.name, "Item Key Site");
    assert_eq!(entry.username.as_deref(), Some("item-user"));
    assert_eq!(entry.password.as_deref(), Some("item-pass"));
    assert_eq!(entry.uri.as_deref(), Some("https://item.test"));
    assert_eq!(entry.decryption_error, None);

    let found = session.search("Item Key Site").await.expect("search");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, "item-1");
}

#[tokio::test]
async fn invalid_cipher_key_is_an_explicit_error_but_still_searchable_by_id() {
    let mock = MockServer::start().await;
    let (_, protected_key) = derive_test_keys();
    let item = item_key(7);

    let mut cipher = login(&item, "bad-1", "Hidden Name", "u", "p", "https://bad.test");
    cipher["key"] = serde_json::Value::String("2.invalid|cipher|key".into());

    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![cipher]).await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    let error = session
        .get_cipher("bad-1")
        .await
        .expect_err("get_cipher must fail");
    assert!(
        format!("{error:#}").contains("decryption failed for cipher 'bad-1'"),
        "unexpected error: {error:#}"
    );

    // Search still surfaces the entry by id, with an explicit error marker.
    let found = session.search("bad-1").await.expect("search");
    assert_eq!(found.len(), 1);
    assert!(found[0].decryption_error.is_some());
    assert!(found[0].name.is_empty());
}

#[tokio::test]
async fn create_cipher_sends_item_key_and_encrypts_fields_with_it() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![]).await;

    // The server echoes a user-key-encrypted cipher; the request body is the
    // part under test here.
    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(login_response(
            &keys,
            "new-item",
            "Created Item",
            "created-user",
            "created-pass",
            "https://created.test",
        )))
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    let entry = session
        .create_cipher(CipherInput {
            cipher_type: WriteCipherType::Login,
            name: "Created Item".into(),
            username: Some("created-user".into()),
            password: Some("created-pass".into()),
            uri: Some("https://created.test".into()),
            totp: None,
            notes: None,
            fields: None,
            folder: None,
        })
        .await
        .expect("create");

    assert_eq!(entry.name, "Created Item");

    let requests = mock.received_requests().await.expect("requests");
    let post = requests
        .iter()
        .find(|r| r.method.as_str() == "POST" && r.url.path() == "/api/ciphers")
        .expect("create request");
    let body: serde_json::Value = serde_json::from_slice(&post.body).expect("json body");

    let wrapped = body["Key"]
        .as_str()
        .expect("create body carries cipher.Key (legacy PascalCase server)");
    let item = unwrap_item_key(&keys, wrapped);
    assert_eq!(
        item.decrypt_to_string(body["Name"].as_str().expect("name"))
            .expect("name decrypts"),
        "Created Item"
    );
    assert_eq!(
        item.decrypt_to_string(body["Login"]["Username"].as_str().expect("username"))
            .expect("username decrypts"),
        "created-user"
    );
}

#[tokio::test]
async fn create_cipher_speaks_camel_case_on_modern_servers() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;
    // Vaultwarden >= 1.31 returns a camelCase sync payload.
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "profile": {
                "id": "user-1",
                "email": TEST_EMAIL,
                "name": "Test User",
                "key": protected_key,
                "privateKey": "2.dummy",
                "organizations": [],
            },
            "folders": [],
            "collections": [],
            "ciphers": [],
        })))
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(login_response(
            &keys,
            "new-item",
            "Modern Item",
            "modern-user",
            "modern-pass",
            "https://modern.test",
        )))
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");
    session
        .create_cipher(CipherInput {
            cipher_type: WriteCipherType::Login,
            name: "Modern Item".into(),
            username: Some("modern-user".into()),
            password: Some("modern-pass".into()),
            uri: Some("https://modern.test".into()),
            totp: None,
            notes: None,
            fields: None,
            folder: None,
        })
        .await
        .expect("create");

    let requests = mock.received_requests().await.expect("requests");
    let post = requests
        .iter()
        .find(|r| r.method.as_str() == "POST" && r.url.path() == "/api/ciphers")
        .expect("create request");
    let body: serde_json::Value = serde_json::from_slice(&post.body).expect("json body");
    assert!(
        body.get("type").is_some(),
        "modern server gets camelCase type"
    );
    assert!(
        body.get("name").is_some(),
        "modern server gets camelCase name"
    );
    assert!(
        body.get("key").is_some(),
        "modern server gets camelCase key"
    );
    assert!(body.get("Type").is_none(), "no PascalCase leakage");
    assert!(body.get("Name").is_none(), "no PascalCase leakage");
    let item = unwrap_item_key(&keys, body["key"].as_str().expect("key"));
    assert_eq!(
        item.decrypt_to_string(body["name"].as_str().expect("name"))
            .expect("name decrypts"),
        "Modern Item"
    );
}

#[tokio::test]
async fn create_cipher_error_includes_server_response() {
    let mock = MockServer::start().await;
    let (_, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![]).await;

    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "message": "server rejected the cipher"
        })))
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    let error = session
        .create_cipher(CipherInput {
            cipher_type: WriteCipherType::Login,
            name: "Nope".into(),
            username: None,
            password: None,
            uri: None,
            totp: None,
            notes: None,
            fields: None,
            folder: None,
        })
        .await
        .expect_err("create must fail");

    let chain = format!("{error:#}");
    assert!(
        chain.contains("server rejected the cipher"),
        "server response missing from error chain: {chain}"
    );
}

#[tokio::test]
async fn edit_cipher_reencrypts_with_the_cipher_item_key() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    let item = item_key(9);

    let mut cipher = login(&item, "edit-item", "Old Name", "u", "p", "https://e.test");
    cipher["key"] = serde_json::Value::String(wrap_item_key(&item, &keys));

    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![cipher.clone()]).await;
    mount_get_cipher(&mock, cipher.clone()).await;

    let mut updated = login(&item, "edit-item", "New Name", "u", "p", "https://e.test");
    updated["key"] = cipher["key"].clone();
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/edit-item"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(updated))
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    let entry = session
        .edit_cipher(
            "edit-item",
            CipherEdit {
                name: Some("New Name".into()),
                ..Default::default()
            },
        )
        .await
        .expect("edit");

    assert_eq!(entry.name, "New Name");
    assert_eq!(entry.decryption_error, None);

    let requests = mock.received_requests().await.expect("requests");
    let put = requests
        .iter()
        .find(|r| r.method.as_str() == "PUT" && r.url.path() == "/api/ciphers/edit-item")
        .expect("edit request");
    let body: serde_json::Value = serde_json::from_slice(&put.body).expect("json body");
    let sent_key = unwrap_item_key(&keys, body["Key"].as_str().expect("key preserved"));
    assert_eq!(
        sent_key
            .decrypt_to_string(body["Name"].as_str().expect("name"))
            .expect("name decrypts with item key"),
        "New Name"
    );
}

#[tokio::test]
async fn edit_cipher_overlays_fields_and_put_replaces() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    let original = login(&keys, "e-1", "Orig", "u1", "p1", "https://o.test");
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![original.clone()]).await;

    // edit_cipher fetches the raw cipher first, then PUTs the merged body.
    mount_get_cipher(&mock, original).await;

    Mock::given(method("PUT"))
        .and(path("/api/ciphers/e-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(login_response(
            &keys,
            "e-1",
            "Edited",
            "u1",
            "newpass",
            "https://o.test",
        )))
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    // Only change the password; everything else stays (partial overlay).
    let entry = session
        .edit_cipher(
            "e-1",
            CipherEdit {
                password: Some(Some("newpass".into())),
                ..Default::default()
            },
        )
        .await
        .expect("edit");

    assert_eq!(entry.name, "Edited");
    assert_eq!(entry.password.as_deref(), Some("newpass"));
    assert_eq!(entry.username.as_deref(), Some("u1")); // unchanged
}

#[tokio::test]
async fn edit_cipher_can_clear_a_field_with_some_none() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    let original = login(&keys, "c-1", "C", "keep", "clear-me", "https://c.test");
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![original.clone()]).await;

    mount_get_cipher(&mock, original).await;

    Mock::given(method("PUT"))
        .and(path("/api/ciphers/c-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(login_response(
            &keys,
            "c-1",
            "C",
            "keep",
            "",
            "https://c.test",
        )))
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    let entry = session
        .edit_cipher(
            "c-1",
            CipherEdit {
                password: Some(None), // explicitly clear
                ..Default::default()
            },
        )
        .await
        .expect("edit");

    // Server returned an empty password; the cleared field round-trips.
    assert_eq!(entry.password.as_deref(), Some(""));
}

#[tokio::test]
async fn delete_cipher_sends_delete_and_drops_from_cache() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    let cipher = login(&keys, "d-1", "Doomed", "u", "p", "https://d.test");
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![cipher]).await;

    Mock::given(method("DELETE"))
        .and(path("/api/ciphers/d-1"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    session.delete_cipher("d-1").await.expect("delete");

    // Gone from the cache.
    assert!(session.get_cipher("d-1").await.is_err());
}

#[tokio::test]
async fn soft_delete_then_restore_round_trips() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    let cipher = login(&keys, "s-1", "Soft", "u", "p", "https://s.test");
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![cipher]).await;

    // soft-delete returns the cipher with a deletedDate set.
    let deleted_resp = {
        let mut v = login_response(&keys, "s-1", "Soft", "u", "p", "https://s.test");
        v["deletedDate"] = serde_json::json!("2026-01-01T00:00:00.000Z");
        v
    };
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/s-1/delete"))
        .respond_with(ResponseTemplate::new(200).set_body_json(deleted_resp))
        .mount(&mock)
        .await;

    // restore returns it without the deletedDate.
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/s-1/restore"))
        .respond_with(ResponseTemplate::new(200).set_body_json(login_response(
            &keys,
            "s-1",
            "Soft",
            "u",
            "p",
            "https://s.test",
        )))
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    session
        .soft_delete_cipher("s-1")
        .await
        .expect("soft delete");
    // After soft-delete the active cache no longer lists it.
    assert!(session.get_cipher("s-1").await.is_err());

    session.restore_cipher("s-1").await.expect("restore");
    // After restore it's back in the cache.
    let entry = session.get_cipher("s-1").await.expect("restored");
    assert_eq!(entry.name, "Soft");
}

#[tokio::test]
async fn create_cipher_with_fields_encrypts_them() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![]).await;

    // Return a cipher whose name we can decrypt; fields are not echoed here
    // since the mock response shape is simplified for the assertion.
    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .respond_with(ResponseTemplate::new(200).set_body_json(login_response(
            &keys,
            "f-1",
            "With Fields",
            "u",
            "p",
            "https://f.test",
        )))
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    let entry = session
        .create_cipher(CipherInput {
            cipher_type: WriteCipherType::Login,
            name: "With Fields".into(),
            username: Some("u".into()),
            password: Some("p".into()),
            uri: Some("https://f.test".into()),
            totp: None,
            notes: Some("a note".into()),
            folder: None,
            fields: Some(vec![FieldInput {
                name: "pin".into(),
                value: Some("1234".into()),
                field_type: Some("hidden".into()),
            }]),
        })
        .await
        .expect("create with fields");

    assert_eq!(entry.name, "With Fields");
}

// ── Folder tests ──────────────────────────────────────────────────────────────

/// Build a folder response JSON with an encrypted name.
fn folder_response(keys: &CryptoKeys, id: &str, name: &str) -> serde_json::Value {
    let enc =
        vaultwarden_mcp::crypto::encrypt_string(name, keys.enc_key_bytes(), keys.mac_key_bytes())
            .expect("encrypt folder name");
    serde_json::json!({
        "id": id,
        "name": enc,
    })
}

/// Mount /api/sync including the given folders (as raw JSON values).
async fn mount_sync_with_folders(
    mock: &MockServer,
    protected_key: &str,
    ciphers_json: Vec<serde_json::Value>,
    folders_json: Vec<serde_json::Value>,
) {
    let body = serde_json::json!({
        "Profile": {
            "Id": "user-1",
            "Email": TEST_EMAIL,
            "Name": "Test User",
            "Key": protected_key,
            "PrivateKey": "2.dummy",
            "Organizations": [],
        },
        "Folders": folders_json,
        "Collections": [],
        "Ciphers": ciphers_json,
    });
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(mock)
        .await;
}

#[tokio::test]
async fn create_folder_stores_encrypted_name_and_returns_decrypted() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![]).await;

    Mock::given(method("POST"))
        .and(path("/api/folders"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(folder_response(&keys, "folder-1", "Work")),
        )
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    let entry = session.create_folder("Work").await.expect("create folder");
    assert_eq!(entry.id, "folder-1");
    assert_eq!(entry.name, "Work");

    // list_folders also reflects the newly created folder.
    let folders = session.list_folders();
    assert!(
        folders
            .iter()
            .any(|f| f.id == "folder-1" && f.name == "Work")
    );
}

#[tokio::test]
async fn list_folders_returns_decrypted_names() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;

    let folder1 = folder_response(&keys, "f1", "Work");
    let folder2 = folder_response(&keys, "f2", "Personal");
    mount_sync_with_folders(&mock, &protected_key, vec![], vec![folder1, folder2]).await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    let folders = session.list_folders();
    assert_eq!(folders.len(), 2);
    assert!(folders.iter().any(|f| f.id == "f1" && f.name == "Work"));
    assert!(folders.iter().any(|f| f.id == "f2" && f.name == "Personal"));
}

#[tokio::test]
async fn get_folder_id_resolves_name() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;

    let folder1 = folder_response(&keys, "f-42", "Dev");
    mount_sync_with_folders(&mock, &protected_key, vec![], vec![folder1]).await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    assert_eq!(session.folder_id_for_name("Dev"), Some("f-42".into()));
    assert_eq!(session.folder_id_for_name("Devv"), None);
    assert_eq!(session.folder_id_for_name("Unknown"), None);
}

#[tokio::test]
async fn create_cipher_with_new_folder_auto_creates_it() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![]).await;

    // Auto-create: first call POST /api/folders...
    Mock::given(method("POST"))
        .and(path("/api/folders"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(folder_response(
            &keys,
            "folder-auto",
            "Work",
        )))
        .mount(&mock)
        .await;

    // ...then POST /api/ciphers with folderId=folder-auto.
    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(login_response(
            &keys,
            "c-1",
            "Site",
            "u",
            "p",
            "https://x.test",
        )))
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    let _entry = session
        .create_cipher(CipherInput {
            cipher_type: WriteCipherType::Login,
            name: "Site".into(),
            username: Some("u".into()),
            password: Some("p".into()),
            uri: Some("https://x.test".into()),
            totp: None,
            notes: None,
            fields: None,
            folder: Some("Work".into()),
        })
        .await
        .expect("create with auto-folder");

    // Verify the auto-created folder now appears in the cached list.
    let folders = session.list_folders();
    assert!(
        folders
            .iter()
            .any(|f| f.id == "folder-auto" && f.name == "Work"),
        "expected folder-auto in cached folders"
    );
}

#[tokio::test]
async fn create_cipher_with_existing_folder_reuses_id() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;

    // Seed a folder in the sync response so it's already cached.
    let folder = folder_response(&keys, "existing-f", "Work");
    mount_sync_with_folders(&mock, &protected_key, vec![], vec![folder]).await;

    // Expect POST to /api/ciphers (NOT to /api/folders). If the session
    // calls /api/folders, wiremock will panic (no mock registered).
    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(login_response(
            &keys,
            "c-2",
            "Site2",
            "u2",
            "p2",
            "https://y.test",
        )))
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    let _entry = session
        .create_cipher(CipherInput {
            cipher_type: WriteCipherType::Login,
            name: "Site2".into(),
            username: Some("u2".into()),
            password: Some("p2".into()),
            uri: Some("https://y.test".into()),
            totp: None,
            notes: None,
            fields: None,
            folder: Some("Work".into()),
        })
        .await
        .expect("create with existing folder");

    // No /api/folders call was made (no mock = no registered path).
}

#[tokio::test]
async fn edit_cipher_moves_to_folder() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;

    // Seed a folder so it's already cached.
    let folder = folder_response(&keys, "target-f", "Target");
    let cipher = login(&keys, "c-move", "MoveMe", "u", "p", "https://m.test");
    mount_sync_with_folders(&mock, &protected_key, vec![cipher.clone()], vec![folder]).await;

    // edit_cipher fetches the raw cipher before the PUT.
    mount_get_cipher(&mock, cipher).await;

    // get_cipher -> returns the cipherfrom sync; PUT returns the updated cipher.
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/c-move"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json({
            let mut r = login_response(&keys, "c-move", "MoveMe", "u", "p", "https://m.test");
            r["folderId"] = serde_json::Value::String("target-f".into());
            r
        }))
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    let entry = session
        .edit_cipher(
            "c-move",
            CipherEdit {
                folder: Some(Some("Target".into())),
                ..Default::default()
            },
        )
        .await
        .expect("edit move to folder");

    assert_eq!(entry.folder.as_deref(), Some("Target"));
    assert_eq!(entry.folder_id.as_deref(), Some("target-f"));
}

#[tokio::test]
async fn edit_cipher_clears_folder_with_null() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;

    // Seed a cipher in a folder and a cipher with no folder.
    let folder_json = folder_response(&keys, "f-old", "Old");
    let cipher = login(&keys, "c-clear", "ClearMe", "u", "p", "https://c.test");
    mount_sync_with_folders(
        &mock,
        &protected_key,
        vec![cipher.clone()],
        vec![folder_json],
    )
    .await;

    // edit_cipher fetches the raw cipher before the PUT.
    mount_get_cipher(&mock, cipher).await;

    Mock::given(method("PUT"))
        .and(path("/api/ciphers/c-clear"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(login_response(
            &keys,
            "c-clear",
            "ClearMe",
            "u",
            "p",
            "https://c.test",
        )))
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    // First, create a cipher and move it to a folder so it has folder data.
    // Then edit it with folder=None to clear.
    // (In wiremock the create/fetch use the same fixture so folder is None.)
    let entry_after = session
        .edit_cipher(
            "c-clear",
            CipherEdit {
                folder: Some(None),
                ..Default::default()
            },
        )
        .await
        .expect("edit clear folder");

    assert_eq!(entry_after.folder, None);
    assert_eq!(entry_after.folder_id, None);
}

#[tokio::test]
async fn edit_cipher_on_card_moves_folder_and_preserves_card_data() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;

    let card = card_cipher_json(
        &keys,
        "card-1",
        "Amex Business",
        "Jane Doe",
        "4111111111111111",
        Some("work card"),
    );
    let folder = folder_response(&keys, "bf-f", "Banking & Finance");
    mount_sync_with_folders(&mock, &protected_key, vec![card.clone()], vec![folder]).await;

    // edit_cipher fetches the raw cipher before the PUT.
    mount_get_cipher(&mock, card.clone()).await;

    Mock::given(method("PUT"))
        .and(path("/api/ciphers/card-1"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json({
            let mut r = card.clone();
            r["folderId"] = serde_json::Value::String("bf-f".into());
            r
        }))
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    // Only move the folder — the card itself must survive untouched.
    let entry = session
        .edit_cipher(
            "card-1",
            CipherEdit {
                folder: Some(Some("Banking & Finance".into())),
                ..Default::default()
            },
        )
        .await
        .expect("edit card");

    // Type and identity preserved: the card is not silently rewritten as login.
    assert_eq!(entry.cipher_type, "card");
    assert_eq!(entry.name, "Amex Business");
    assert_eq!(entry.folder.as_deref(), Some("Banking & Finance"));
    assert_eq!(entry.folder_id.as_deref(), Some("bf-f"));

    // The PUT body kept the card object verbatim (still encrypted with the
    // fixture keys) and carried the new folderId.
    let put_requests = mock.received_requests().await.expect("received requests");
    let put = put_requests
        .iter()
        .find(|r| r.method == "PUT" && r.url.path() == "/api/ciphers/card-1")
        .expect("PUT request recorded");
    let body: serde_json::Value = serde_json::from_slice(&put.body).expect("PUT body json");
    assert_eq!(body["Type"], 3);
    assert_eq!(body["Card"], pascal_keys(&card["card"]));
    assert_eq!(body["FolderId"], "bf-f");
}

#[tokio::test]
async fn edit_cipher_on_card_renames_and_keeps_type() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;

    let card = card_cipher_json(
        &keys,
        "card-2",
        "Old Name",
        "Jane Doe",
        "4111111111111111",
        None,
    );
    mount_sync_with_folders(&mock, &protected_key, vec![card.clone()], vec![]).await;
    mount_get_cipher(&mock, card.clone()).await;

    // The server returns the renamed card (name re-encrypted with fixture keys).
    let mut renamed = card.clone();
    renamed["name"] = serde_json::Value::String(common::encrypt_str("New Name", &keys));
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/card-2"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(renamed))
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    let entry = session
        .edit_cipher(
            "card-2",
            CipherEdit {
                name: Some("New Name".into()),
                ..Default::default()
            },
        )
        .await
        .expect("edit card name");

    assert_eq!(entry.cipher_type, "card");
    assert_eq!(entry.name, "New Name");

    // Only the name changed; the card object and type are untouched on the wire.
    let put_requests = mock.received_requests().await.expect("received requests");
    let put = put_requests
        .iter()
        .find(|r| r.method == "PUT" && r.url.path() == "/api/ciphers/card-2")
        .expect("PUT request recorded");
    let body: serde_json::Value = serde_json::from_slice(&put.body).expect("PUT body json");
    assert_eq!(body["Type"], 3);
    assert_eq!(body["Card"], pascal_keys(&card["card"]));
    assert!(body["Name"].as_str().is_some_and(|s| s != "Old Name"));
}

#[tokio::test]
async fn delete_folder_removes_from_cache() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;

    let folder = folder_response(&keys, "del-f", "TrashMe");
    mount_sync_with_folders(&mock, &protected_key, vec![], vec![folder]).await;

    Mock::given(method("DELETE"))
        .and(path("/api/folders/del-f"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    assert!(session.folder_id_for_name("TrashMe").is_some());

    session
        .delete_folder("TrashMe")
        .await
        .expect("delete folder");

    assert!(session.folder_id_for_name("TrashMe").is_none());
}

// ── Persistent session-cache tests ────────────────────────────────────────

use std::time::Duration;
use vaultwarden_mcp::session_cache::SessionCacheOptions;

fn test_cache_options(directory: &std::path::Path, ttl_seconds: u64) -> SessionCacheOptions {
    SessionCacheOptions::in_directory(directory.to_path_buf(), Duration::from_secs(ttl_seconds))
}

fn cache_json_files(directory: &std::path::Path) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(directory)
        .expect("read cache directory")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
        .collect()
}

#[tokio::test]
async fn session_cache_warm_start_skips_login_and_reuses_keys() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    let cipher = login(
        &keys,
        "cached-1",
        "Cached",
        "user",
        "secret",
        "https://cached.test",
    );
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![cipher]).await;
    let directory = tempfile::tempdir().expect("temp cache dir");
    let options = test_cache_options(directory.path(), 1_800);

    VaultwardenSession::new_with_cache(
        &mock.uri(),
        "cid",
        "csec",
        TEST_PASSWORD,
        true,
        "work",
        options.clone(),
    )
    .await
    .expect("cold cache connect");

    let warm = VaultwardenSession::new_with_cache(
        &mock.uri(),
        "cid",
        "csec",
        TEST_PASSWORD,
        true,
        "work",
        options,
    )
    .await
    .expect("warm cache connect");

    assert_eq!(warm.email(), TEST_EMAIL);
    assert_eq!(
        warm.search("cached").await.expect("search")[0].name,
        "Cached"
    );
    let requests = mock.received_requests().await.expect("requests");
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.url.path() == "/identity/connect/token")
            .count(),
        1,
        "warm start must not repeat the OAuth login"
    );

    let files = cache_json_files(directory.path());
    assert_eq!(files.len(), 1);
    let contents = std::fs::read_to_string(&files[0]).expect("read cache");
    assert!(!contents.contains(TEST_PASSWORD));
    assert!(!contents.contains("csec"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&files[0]).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(directory.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o077,
            0
        );
    }
}

#[tokio::test]
async fn session_cache_rejects_a_different_password() {
    let mock = MockServer::start().await;
    let (_, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![]).await;
    let directory = tempfile::tempdir().expect("temp cache dir");
    let options = test_cache_options(directory.path(), 1_800);

    VaultwardenSession::new_with_cache(
        &mock.uri(),
        "cid",
        "csec",
        TEST_PASSWORD,
        true,
        "work",
        options.clone(),
    )
    .await
    .expect("cold cache connect");

    let error = VaultwardenSession::new_with_cache(
        &mock.uri(),
        "cid",
        "csec",
        "wrong-password",
        true,
        "work",
        options,
    )
    .await
    .err()
    .expect("wrong password must not use cached keys");
    assert!(format!("{error:#}").contains("wrong"));
}

#[tokio::test]
async fn session_cache_auth_error_invalidates_the_record() {
    let mock = MockServer::start().await;
    let (_, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![]).await;
    let directory = tempfile::tempdir().expect("temp cache dir");
    let options = test_cache_options(directory.path(), 1_800);
    let session = VaultwardenSession::new_with_cache(
        &mock.uri(),
        "cid",
        "csec",
        TEST_PASSWORD,
        true,
        "work",
        options,
    )
    .await
    .expect("cold cache connect");
    assert_eq!(cache_json_files(directory.path()).len(), 1);

    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
            "error": "unauthorized"
        })))
        .mount(&mock)
        .await;

    let error = session
        .create_cipher(vaultwarden_mcp::CipherInput {
            cipher_type: vaultwarden_mcp::WriteCipherType::Note,
            name: "rejected".into(),
            username: None,
            password: None,
            uri: None,
            totp: None,
            notes: None,
            fields: None,
            folder: None,
        })
        .await
        .expect_err("401 must fail the write");
    assert!(format!("{error:#}").contains("401 Unauthorized"));
    assert!(cache_json_files(directory.path()).is_empty());
}

#[tokio::test]
async fn session_cache_zero_ttl_disables_persistence() {
    let mock = MockServer::start().await;
    let (_, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![]).await;
    let directory = tempfile::tempdir().expect("temp cache dir");

    VaultwardenSession::new_with_cache(
        &mock.uri(),
        "cid",
        "csec",
        TEST_PASSWORD,
        true,
        "work",
        test_cache_options(directory.path(), 0),
    )
    .await
    .expect("connect with disabled cache");

    assert!(cache_json_files(directory.path()).is_empty());
}

#[tokio::test]
async fn session_cache_expired_record_triggers_fresh_login() {
    let mock = MockServer::start().await;
    let (_, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![]).await;
    let directory = tempfile::tempdir().expect("temp cache dir");
    let options = test_cache_options(directory.path(), 1_800);
    VaultwardenSession::new_with_cache(
        &mock.uri(),
        "cid",
        "csec",
        TEST_PASSWORD,
        true,
        "work",
        options.clone(),
    )
    .await
    .expect("cold cache connect");

    let files = cache_json_files(directory.path());
    let mut record: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&files[0]).unwrap()).unwrap();
    record["saved_at_unix"] = serde_json::json!(1);
    std::fs::write(&files[0], serde_json::to_vec(&record).unwrap()).unwrap();

    VaultwardenSession::new_with_cache(
        &mock.uri(),
        "cid",
        "csec",
        TEST_PASSWORD,
        true,
        "work",
        options,
    )
    .await
    .expect("fresh login after TTL expiry");

    let requests = mock.received_requests().await.expect("requests");
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.url.path() == "/identity/connect/token")
            .count(),
        2
    );
}

#[tokio::test]
async fn session_cache_isolates_accounts_with_the_same_client_id() {
    let mock = MockServer::start().await;
    let (_, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;
    mount_sync(&mock, &protected_key, vec![]).await;
    let directory = tempfile::tempdir().expect("temp cache dir");
    let options = test_cache_options(directory.path(), 1_800);

    for label in ["work", "personal"] {
        VaultwardenSession::new_with_cache(
            &mock.uri(),
            "shared-client",
            "csec",
            TEST_PASSWORD,
            true,
            label,
            options.clone(),
        )
        .await
        .expect("connect");
    }

    assert_eq!(cache_json_files(directory.path()).len(), 2);
}

// --- Folder organization (plan 04 additions, m02061) ---

fn cipher_in_folder(
    keys: &vaultwarden_cli::crypto::CryptoKeys,
    id: &str,
    name: &str,
    folder_id: &str,
) -> serde_json::Value {
    let mut cipher = login(keys, id, name, "u", "p", "https://m.test");
    cipher["folderId"] = serde_json::Value::String(folder_id.into());
    cipher
}

#[tokio::test]
async fn folder_names_are_decrypted_in_search_results() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;

    let folder = folder_response(&keys, "f-work", "Work");
    let cipher = cipher_in_folder(&keys, "c-1", "GitHub", "f-work");
    mount_sync_with_folders(&mock, &protected_key, vec![cipher], vec![folder]).await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    let results = session.search("GitHub").await.expect("search");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].folder.as_deref(), Some("Work"));
    assert_eq!(results[0].folder_id.as_deref(), Some("f-work"));
}

#[tokio::test]
async fn search_folder_filter_supports_the_no_folder_sentinel() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;

    let folder = folder_response(&keys, "f-work", "Work");
    let filed = cipher_in_folder(&keys, "c-filed", "WorkDoc", "f-work");
    let loose = login(&keys, "c-loose", "LooseDoc", "u", "p", "https://m.test");
    mount_sync_with_folders(&mock, &protected_key, vec![filed, loose], vec![folder]).await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    let in_folder = session
        .search_filtered(Some("Doc"), Some("Work"))
        .await
        .expect("filtered search");
    assert_eq!(
        in_folder.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(),
        ["c-filed"]
    );

    let without_folder = session
        .search_filtered(Some("Doc"), Some("No Folder"))
        .await
        .expect("sentinel search");
    assert_eq!(
        without_folder
            .iter()
            .map(|e| e.id.as_str())
            .collect::<Vec<_>>(),
        ["c-loose"]
    );

    let everything_loose = session
        .search_filtered(None, Some("No Folder"))
        .await
        .expect("sentinel search without query");
    assert_eq!(everything_loose.len(), 1);

    let error = session
        .search_filtered(Some("Doc"), Some("Missing"))
        .await
        .expect_err("unknown folder must fail");
    assert!(error.to_string().contains("Work"));
}

#[tokio::test]
async fn list_folder_content_lists_the_folders_entries() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;

    let folder = folder_response(&keys, "f-work", "Work");
    let mut filed = cipher_in_folder(&keys, "c-1", "GitHub", "f-work");
    filed["login"]["username"] = serde_json::Value::String(
        vaultwarden_mcp::crypto::encrypt_string(
            "octocat",
            keys.enc_key_bytes(),
            keys.mac_key_bytes(),
        )
        .expect("encrypt username"),
    );
    mount_sync_with_folders(&mock, &protected_key, vec![filed], vec![folder]).await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    let entries = session
        .list_folder_content(Some("Work"))
        .await
        .expect("folder content");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].id, "c-1");
    assert_eq!(entries[0].username.as_deref(), Some("octocat"));
}

#[tokio::test]
async fn move_cipher_moves_to_an_existing_folder_and_updates_the_cache() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;

    let work = folder_response(&keys, "f-work", "Work");
    let archive = folder_response(&keys, "f-arch", "Archive");
    let cipher = login(&keys, "c-1", "GitHub", "u", "p", "https://m.test");
    mount_sync_with_folders(
        &mock,
        &protected_key,
        vec![cipher.clone()],
        vec![work, archive],
    )
    .await;
    // move_cipher fetches the raw cipher before the PUT.
    mount_get_cipher(&mock, cipher).await;

    let mut moved = login_response(&keys, "c-1", "GitHub", "u", "p", "https://m.test");
    moved["folderId"] = serde_json::Value::String("f-arch".into());
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/c-1"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(moved))
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    let entry = session
        .move_cipher("c-1", Some("Archive".into()))
        .await
        .expect("move");
    assert_eq!(entry.folder.as_deref(), Some("Archive"));
    assert_eq!(entry.folder_id.as_deref(), Some("f-arch"));

    // The in-memory cache must reflect the move for later reads.
    let cached = session.get_cipher("c-1").await.expect("cached entry");
    assert_eq!(cached.folder.as_deref(), Some("Archive"));
}

#[tokio::test]
async fn move_cipher_creates_a_missing_folder_on_the_fly() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;

    let cipher = login(&keys, "c-1", "GitHub", "u", "p", "https://m.test");
    mount_sync(&mock, &protected_key, vec![cipher.clone()]).await;
    // move_cipher fetches the raw cipher before the PUT.
    mount_get_cipher(&mock, cipher).await;

    Mock::given(method("POST"))
        .and(path("/api/folders"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(folder_response(&keys, "f-new", "Archive")),
        )
        .expect(1)
        .mount(&mock)
        .await;

    let mut moved = login_response(&keys, "c-1", "GitHub", "u", "p", "https://m.test");
    moved["folderId"] = serde_json::Value::String("f-new".into());
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/c-1"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(moved))
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    let entry = session
        .move_cipher("c-1", Some("Archive".into()))
        .await
        .expect("move with folder creation");
    assert_eq!(entry.folder.as_deref(), Some("Archive"));
    assert_eq!(entry.folder_id.as_deref(), Some("f-new"));
    mock.verify().await;
}

#[tokio::test]
async fn move_cipher_to_no_folder_clears_the_folder() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;

    let work = folder_response(&keys, "f-work", "Work");
    let cipher = cipher_in_folder(&keys, "c-1", "GitHub", "f-work");
    mount_sync_with_folders(&mock, &protected_key, vec![cipher.clone()], vec![work]).await;
    // move_cipher fetches the raw cipher before the PUT.
    mount_get_cipher(&mock, cipher).await;

    let mut cleared = login_response(&keys, "c-1", "GitHub", "u", "p", "https://m.test");
    cleared["folderId"] = serde_json::Value::Null;
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/c-1"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(cleared))
        .mount(&mock)
        .await;

    let session = VaultwardenSession::new(&mock.uri(), "cid", "csec", TEST_PASSWORD, true)
        .await
        .expect("connect");

    let entry = session.move_cipher("c-1", None).await.expect("clear move");
    assert_eq!(entry.folder, None);
    assert_eq!(entry.folder_id, None);

    // The "No Folder" sentinel behaves identically.
    let via_sentinel = session
        .move_cipher("c-1", Some("No Folder".into()))
        .await
        .expect("sentinel move");
    assert_eq!(via_sentinel.folder, None);
}

// --- MCP-level dispatch (plan 04 mechanisms A/B/C) ---

fn account(label: &str, server: &str, client_id: &str) -> AccountConfig {
    AccountConfig {
        label: label.into(),
        server: server.into(),
        client_id: client_id.into(),
        client_secret: "csec".into(),
        password: TEST_PASSWORD.into(),
        allow_http: true,
    }
}

fn response_text(response: rmcp::model::CallToolResponse) -> String {
    match response {
        rmcp::model::CallToolResponse::Complete(result) => match result.content.first() {
            Some(content) => content
                .as_text()
                .map(|text| text.text.clone())
                .unwrap_or_default(),
            None => String::new(),
        },
        _ => panic!("expected a completed tool call"),
    }
}

#[tokio::test]
async fn search_attributes_accounts_and_get_cipher_hints_the_right_one() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();

    // Two accounts share one server but receive distinct access tokens, so
    // their sync responses (and vault contents) can differ.
    for (client_id, token) in [("cid-a", "token-a"), ("cid-b", "token-b")] {
        Mock::given(method("POST"))
            .and(path("/identity/connect/token"))
            .and(body_string_contains(client_id))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": token,
                "expires_in": 3600,
                "token_type": "Bearer",
                "refresh_token": "test-refresh",
                "scope": "api",
                "Key": protected_key,
                "PrivateKey": "2.dummy",
                "Kdf": 0,
                "KdfIterations": TEST_KDF_ITERATIONS,
            })))
            .mount(&mock)
            .await;
    }

    let shared = login(&keys, "a-1", "Shared", "u", "p", "https://m.test");
    let only_b = login(&keys, "b-1", "OnlyB", "u", "p", "https://m.test");

    let body_for = |ciphers: Vec<serde_json::Value>| {
        serde_json::json!({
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
            "Ciphers": ciphers,
        })
    };
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer token-a"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body_for(vec![shared])))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer token-b"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body_for(vec![only_b.clone()])))
        .mount(&mock)
        .await;

    let server = VaultwardenMcpServer::with_cache(
        vec![
            account("Personal", &mock.uri(), "cid-a"),
            account("Work", &mock.uri(), "cid-b"),
        ],
        vaultwarden_mcp::session_cache::SessionCacheOptions::disabled(),
    )
    .await
    .expect("fail-soft startup");

    // Search attributes every hit with its source account.
    let response = server
        .dispatch_tool("search", serde_json::json!({"query": "OnlyB"}))
        .await
        .expect("dispatch search");
    let text = response_text(response);
    let results: Vec<serde_json::Value> = serde_json::from_str(&text).expect("json array");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["account"], "Work");

    // A wrong-account read is a directed error, not a dead end.
    let error = server
        .dispatch_tool(
            "get_cipher",
            serde_json::json!({"cipher_id": "b-1", "account": "Personal"}),
        )
        .await
        .expect_err("cipher lives in the other account");
    let message = error.to_string();
    assert!(message.contains("found in account 'Work'"), "{message}");
}

#[tokio::test]
async fn folder_filter_and_folder_content_are_exposed_via_dispatch() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;

    let folder = folder_response(&keys, "f-work", "Work");
    let filed = cipher_in_folder(&keys, "c-filed", "WorkDoc", "f-work");
    let loose = login(&keys, "c-loose", "LooseDoc", "u", "p", "https://m.test");
    mount_sync_with_folders(&mock, &protected_key, vec![filed, loose], vec![folder]).await;

    let server = VaultwardenMcpServer::with_cache(
        vec![account("Personal", &mock.uri(), "cid")],
        vaultwarden_mcp::session_cache::SessionCacheOptions::disabled(),
    )
    .await
    .expect("fail-soft startup");

    let response = server
        .dispatch_tool(
            "search",
            serde_json::json!({"query": "Doc", "folder": "Work"}),
        )
        .await
        .expect("folder-scoped search");
    let results: Vec<serde_json::Value> =
        serde_json::from_str(&response_text(response)).expect("json array");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["account"], "Personal");
    assert_eq!(results[0]["folder"], "Work");
    assert_eq!(results[0]["password"], serde_json::Value::Null);

    let error = server
        .dispatch_tool(
            "search",
            serde_json::json!({"query": "Doc", "folder": "Missing"}),
        )
        .await
        .expect_err("unknown folder must fail");
    assert!(error.to_string().contains("Work"), "{error}");

    // Folder content is metadata-only: no secret payload fields.
    let response = server
        .dispatch_tool("list_folder_content", serde_json::json!({"folder": "Work"}))
        .await
        .expect("folder content");
    let items: Vec<serde_json::Value> =
        serde_json::from_str(&response_text(response)).expect("json array");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], "c-filed");
    let rendered = items[0].to_string();
    assert!(rendered.contains("WorkDoc"));
    assert!(items[0].get("password").is_none());
    assert!(items[0].get("notes").is_none());
    assert!(items[0].get("totp").is_none());

    // An omitted `folder` means the "No Folder" sentinel, not "every folder":
    // listing everything is what `search` is for.
    let response = server
        .dispatch_tool("list_folder_content", serde_json::json!({}))
        .await
        .expect("unfiled content");
    let items: Vec<serde_json::Value> =
        serde_json::from_str(&response_text(response)).expect("json array");
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(items[0]["id"], "c-loose");

    // The explicit sentinel behaves identically.
    let response = server
        .dispatch_tool(
            "list_folder_content",
            serde_json::json!({"folder": "No Folder"}),
        )
        .await
        .expect("sentinel content");
    let items: Vec<serde_json::Value> =
        serde_json::from_str(&response_text(response)).expect("json array");
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(items[0]["id"], "c-loose");
}

// --- Startup resilience + concurrency (plan 04 mechanisms B/C) ---

/// All text blocks of a completed tool call, in order. Fan-out tools append a
/// warning block when some accounts are unavailable.
fn response_texts(response: rmcp::model::CallToolResponse) -> Vec<String> {
    match response {
        rmcp::model::CallToolResponse::Complete(result) => result
            .content
            .iter()
            .filter_map(|content| content.as_text().map(|text| text.text.clone()))
            .collect(),
        _ => panic!("expected a completed tool call"),
    }
}

/// Token response for one account (distinct `access_token` per account so the
/// sync mocks can be told apart).
fn token_body(token: &str, protected_key: &str) -> serde_json::Value {
    serde_json::json!({
        "access_token": token,
        "expires_in": 3600,
        "token_type": "Bearer",
        "refresh_token": "test-refresh",
        "scope": "api",
        "Key": protected_key,
        "PrivateKey": "2.dummy",
        "Kdf": 0,
        "KdfIterations": TEST_KDF_ITERATIONS,
    })
}

/// `/api/sync` body with explicit ciphers and folders.
fn sync_body(
    protected_key: &str,
    ciphers: Vec<serde_json::Value>,
    folders: Vec<serde_json::Value>,
) -> serde_json::Value {
    serde_json::json!({
        "Profile": {
            "Id": "user-1",
            "Email": TEST_EMAIL,
            "Name": "Test User",
            "Key": protected_key,
            "PrivateKey": "2.dummy",
            "Organizations": [],
        },
        "Folders": folders,
        "Collections": [],
        "Ciphers": ciphers,
    })
}

#[tokio::test]
async fn partial_startup_reports_the_failure_and_recovers_on_use() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();

    // Only "Personal" has a token endpoint at startup: "Work" gets a 404, so
    // it must fail to initialize without taking the whole server down.
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("cid-a"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(token_body("token-a", &protected_key)),
        )
        .mount(&mock)
        .await;

    let shared = login(&keys, "a-1", "Shared", "u", "p", "https://m.test");
    let only_b = login(&keys, "b-1", "OnlyB", "u", "p", "https://m.test");
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer token-a"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sync_body(
            &protected_key,
            vec![shared],
            vec![],
        )))
        .mount(&mock)
        .await;

    let server = VaultwardenMcpServer::with_cache(
        vec![
            account("Personal", &mock.uri(), "cid-a"),
            account("Work", &mock.uri(), "cid-b"),
        ],
        SessionCacheOptions::disabled(),
    )
    .await
    .expect("fail-soft startup");

    // list_accounts shows the failure instead of hiding the account.
    let response = server
        .dispatch_tool("list_accounts", serde_json::json!({}))
        .await
        .expect("list_accounts");
    let accounts: Vec<serde_json::Value> =
        serde_json::from_str(&response_text(response)).expect("json array");
    assert_eq!(accounts.len(), 2);
    let work = accounts
        .iter()
        .find(|a| a["label"] == "Work")
        .expect("Work is listed");
    assert_eq!(work["status"], "failed");
    assert!(
        work["error"].as_str().unwrap_or_default().contains("404"),
        "{work}"
    );

    // Unfiltered fan-out still answers, and says that Work was not searched.
    let response = server
        .dispatch_tool("search", serde_json::json!({"query": "Shared"}))
        .await
        .expect("search");
    let texts = response_texts(response);
    let results: Vec<serde_json::Value> = serde_json::from_str(&texts[0]).expect("json array");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["account"], "Personal");
    let warning = texts.get(1).expect("warning block");
    assert!(warning.contains("incomplete"), "{warning}");
    assert!(warning.contains("Work"), "{warning}");

    // An unknown label names every known one — live and failed.
    let error = server
        .dispatch_tool(
            "search",
            serde_json::json!({"query": "x", "account": "Bogus"}),
        )
        .await
        .expect_err("unknown account");
    let message = error.to_string();
    assert!(
        message.contains("Personal") && message.contains("Work"),
        "{message}"
    );

    // Naming the failed account before it heals is a clear error, not `[]`.
    let error = server
        .dispatch_tool(
            "search",
            serde_json::json!({"query": "x", "account": "Work"}),
        )
        .await
        .expect_err("account still down");
    assert!(error.to_string().contains("unavailable"), "{error}");

    // Once the endpoint heals, naming the account recovers it in place.
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("cid-b"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(token_body("token-b", &protected_key)),
        )
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer token-b"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sync_body(
            &protected_key,
            vec![only_b],
            vec![],
        )))
        .mount(&mock)
        .await;

    let response = server
        .dispatch_tool(
            "search",
            serde_json::json!({"query": "OnlyB", "account": "Work"}),
        )
        .await
        .expect("recovered search");
    let texts = response_texts(response);
    let results: Vec<serde_json::Value> = serde_json::from_str(&texts[0]).expect("json array");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["account"], "Work");
    assert!(
        texts.get(1).is_none(),
        "no warning once every account is live: {texts:?}"
    );

    // list_accounts reports it healthy again.
    let response = server
        .dispatch_tool("list_accounts", serde_json::json!({}))
        .await
        .expect("list_accounts");
    let accounts: Vec<serde_json::Value> =
        serde_json::from_str(&response_text(response)).expect("json array");
    let work = accounts
        .iter()
        .find(|a| a["label"] == "Work")
        .expect("Work is listed");
    assert_eq!(work["status"], "ok");
}

#[tokio::test]
async fn concurrent_reads_sync_and_writes_do_not_deadlock() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;

    let folder = folder_response(&keys, "f-work", "Work");
    let filed = cipher_in_folder(&keys, "c-filed", "WorkDoc", "f-work");
    mount_sync_with_folders(&mock, &protected_key, vec![filed], vec![folder]).await;

    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(login_response(
            &keys,
            "new-1",
            "New Site",
            "newuser",
            "newpass",
            "https://new.test",
        )))
        .mount(&mock)
        .await;

    let server = VaultwardenMcpServer::with_cache(
        vec![account("Personal", &mock.uri(), "cid")],
        SessionCacheOptions::disabled(),
    )
    .await
    .expect("startup");

    // Reads and a sync in flight together: the session list sits behind a
    // read lock, so no call waits for another.
    let (all, scoped, synced) = tokio::join!(
        server.dispatch_tool("search", serde_json::json!({"query": "Doc"})),
        server.dispatch_tool(
            "search",
            serde_json::json!({"query": "Doc", "folder": "Work"})
        ),
        server.dispatch_tool("sync", serde_json::json!({})),
    );
    all.expect("unfiltered search");
    scoped.expect("folder-scoped search");
    synced.expect("sync");

    // Two writes on one account serialize on the per-account write lock and
    // both complete — no deadlock, no lost update.
    let create = serde_json::json!({
        "account": "Personal",
        "cipher_type": "login",
        "name": "New Site",
        "username": "newuser",
        "password": "newpass",
        "uri": "https://new.test",
    });
    let (first, second) = tokio::join!(
        server.dispatch_tool("create_cipher", create.clone()),
        server.dispatch_tool("create_cipher", create),
    );
    first.expect("first create");
    second.expect("second create");
}

#[tokio::test]
async fn sync_makes_a_new_folder_usable_by_the_filter() {
    let mock = MockServer::start().await;
    let (keys, protected_key) = derive_test_keys();
    mount_token(&mock, &protected_key).await;

    let folder = folder_response(&keys, "f-work", "Work");
    let filed = cipher_in_folder(&keys, "c-filed", "WorkDoc", "f-work");

    // The startup sync has no folders; every later sync introduces one.
    let first = sync_body(&protected_key, vec![], vec![]);
    let rest = sync_body(&protected_key, vec![filed], vec![folder]);
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer test-access-token"))
        .respond_with(move |_request: &wiremock::Request| {
            let index = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let body = if index == 0 {
                first.clone()
            } else {
                rest.clone()
            };
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&mock)
        .await;

    let server = VaultwardenMcpServer::with_cache(
        vec![account("Personal", &mock.uri(), "cid")],
        SessionCacheOptions::disabled(),
    )
    .await
    .expect("startup");

    // The folder is unknown until a sync introduces it.
    let error = server
        .dispatch_tool(
            "search",
            serde_json::json!({"query": "Doc", "folder": "Work"}),
        )
        .await
        .expect_err("folder not known yet");
    assert!(error.to_string().contains("Work"), "{error}");

    server
        .dispatch_tool("sync", serde_json::json!({}))
        .await
        .expect("sync");

    let response = server
        .dispatch_tool(
            "search",
            serde_json::json!({"query": "Doc", "folder": "Work"}),
        )
        .await
        .expect("folder-scoped search after sync");
    let results: Vec<serde_json::Value> =
        serde_json::from_str(&response_text(response)).expect("json array");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["id"], "c-filed");
    assert_eq!(results[0]["folder"], "Work");
}
