//! Tier 1 — offline crypto round-trip.
//!
//! No network, no server, no Docker. Derives real `CryptoKeys` from fixed
//! inputs, encrypts a known login cipher, feeds it through the *production*
//! `VaultwardenSession::decrypt_ciphers` path, and asserts the decrypted
//! fields match the plaintext. Validates our wiring of the vaultwarden-cli
//! crypto end to end.

mod common;

use std::collections::HashMap;

use vaultwarden_cli::crypto::CryptoKeys;
use vaultwarden_cli::models::Cipher;
use vaultwarden_mcp::VaultwardenSession;

use common::{derive_test_keys, encrypt_bytes, encrypt_str, make_login_cipher};

#[test]
fn decrypt_returns_original_plaintext_fields() {
    let (keys, _protected) = derive_test_keys();

    let cipher = make_login_cipher(
        &keys,
        "cipher-1",
        "GitHub",
        "octocat",
        "p@ssw0rd!",
        "https://github.com",
    );

    let entries = VaultwardenSession::decrypt_ciphers(std::slice::from_ref(&cipher), &keys);

    assert_eq!(entries.len(), 1, "exactly one entry");
    let e = &entries[0];
    assert_eq!(e.id, "cipher-1");
    assert_eq!(e.cipher_type, "login");
    assert_eq!(e.name, "GitHub");
    assert_eq!(e.username.as_deref(), Some("octocat"));
    assert_eq!(e.password.as_deref(), Some("p@ssw0rd!"));
    assert_eq!(e.uri.as_deref(), Some("https://github.com"));
}

#[test]
fn per_cipher_key_decrypts_every_field() {
    // A cipher-specific key: every field is encrypted with `item`, and the
    // item key itself is wrapped with the account key as `cipher.key`.
    let (account, _) = derive_test_keys();
    let item = CryptoKeys::from_key_bytes([0x11; 32], [0x22; 32]);

    let cipher_json = serde_json::json!({
        "id": "cipher-item",
        "type": 1,
        "name": encrypt_str("Work VPN", &item),
        "notes": encrypt_str("rotate quarterly", &item),
        "fields": [
            {
                "name": encrypt_str("Environment", &item),
                "value": encrypt_str("prod", &item),
                "type": 0
            },
            {
                "name": encrypt_str("API key", &item),
                "value": encrypt_str("s3cr3t", &item),
                "type": 1
            },
        ],
        "login": {
            "username": encrypt_str("vpn-user", &item),
            "password": encrypt_str("vpn-pass", &item),
            "totp": encrypt_str("otpauth://totp/vpn", &item),
            "uris": [{ "uri": encrypt_str("https://vpn.test", &item), "match": 0 }],
        },
    });
    let cipher: Cipher = serde_json::from_value(cipher_json).expect("deserialize cipher");

    // Without the cipher key the account key cannot read any field.
    let blind = VaultwardenSession::decrypt_ciphers(std::slice::from_ref(&cipher), &account);
    assert!(blind[0].name.is_empty());
    assert!(blind[0].decryption_error.is_some());

    let mut item_bytes = Vec::new();
    item_bytes.extend_from_slice(item.enc_key_bytes());
    item_bytes.extend_from_slice(item.mac_key_bytes());
    let cipher_keys = HashMap::from([(
        "cipher-item".to_string(),
        encrypt_bytes(
            &item_bytes,
            account.enc_key_bytes(),
            account.mac_key_bytes(),
        ),
    )]);

    let entries = VaultwardenSession::decrypt_ciphers_with_keys(
        std::slice::from_ref(&cipher),
        &account,
        &cipher_keys,
    );

    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e.decryption_error, None);
    assert_eq!(e.name, "Work VPN");
    assert_eq!(e.notes.as_deref(), Some("rotate quarterly"));
    assert_eq!(e.username.as_deref(), Some("vpn-user"));
    assert_eq!(e.password.as_deref(), Some("vpn-pass"));
    assert_eq!(e.totp.as_deref(), Some("otpauth://totp/vpn"));
    assert_eq!(e.uri.as_deref(), Some("https://vpn.test"));
    let fields = e.fields.as_deref().expect("fields decrypted");
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[0].name, "Environment");
    assert_eq!(fields[0].value.as_deref(), Some("prod"));
    assert_eq!(fields[0].field_type, "text");
    assert_eq!(fields[1].name, "API key");
    assert_eq!(fields[1].value.as_deref(), Some("s3cr3t"));
    assert_eq!(fields[1].field_type, "hidden");
}

#[test]
fn multiple_ciphers_each_decrypt_independently() {
    let (keys, _) = derive_test_keys();

    let ciphers = [
        make_login_cipher(&keys, "a", "Site A", "user-a", "pass-a", "https://a.test"),
        make_login_cipher(&keys, "b", "Site B", "user-b", "pass-b", "https://b.test"),
        make_login_cipher(&keys, "c", "Site C", "user-c", "pass-c", "https://c.test"),
    ];

    let entries = VaultwardenSession::decrypt_ciphers(&ciphers, &keys);
    assert_eq!(entries.len(), 3);

    assert_eq!(entries[0].username.as_deref(), Some("user-a"));
    assert_eq!(entries[1].username.as_deref(), Some("user-b"));
    assert_eq!(entries[2].username.as_deref(), Some("user-c"));
}

#[test]
fn wrong_symmetric_key_fails_hmac() {
    // The profile.Key envelope is HMAC-verified. A key derived from a different
    // identity must fail to decrypt it — this is the exact guard
    // VaultwardenSession::new relies on to abort on a wrong password.
    let (_, protected) = derive_test_keys();

    let wrong_master = vaultwarden_cli::crypto::MasterKey::derive(
        "other-password",
        "other@example.com",
        vaultwarden_cli::crypto::KdfIterations::new(100_000).unwrap(),
    );
    let result = wrong_master
        .stretch()
        .unwrap()
        .decrypt_symmetric_key(&protected);
    assert!(
        result.is_err(),
        "wrong password must fail HMAC verification"
    );
}

#[test]
fn empty_cipher_list_yields_empty() {
    let (keys, _) = derive_test_keys();
    let entries = VaultwardenSession::decrypt_ciphers(&[], &keys);
    assert!(entries.is_empty());
}

#[test]
fn encrypt_decrypt_roundtrip_via_library_decrypt() {
    // Direct round-trip sanity: our encrypt_str (test helper) must be readable
    // by the library's public CryptoKeys::decrypt — proving envelope compatibility.
    let (keys, _): (CryptoKeys, _) = derive_test_keys();
    let ct = encrypt_str("round-trip-me", &keys);
    let pt = keys.decrypt(&ct).expect("library decrypt");
    assert_eq!(pt, b"round-trip-me");
}

#[test]
fn production_encrypt_roundtrips_through_library_decrypt() {
    // The real contract: vaultwarden_mcp::crypto::encrypt_string (production,
    // random IV) must be decryptable by the library's public CryptoKeys —
    // this is what the live server relies on for every written field.
    use vaultwarden_mcp::crypto::encrypt_string;

    let (keys, _): (CryptoKeys, _) = derive_test_keys();
    for plaintext in [
        "",
        "x",
        "p@ssw0rd!",
        "🔐 unicode密码",
        std::str::from_utf8(&[b'a'; 256]).unwrap(),
    ] {
        let ct = encrypt_string(plaintext, keys.enc_key_bytes(), keys.mac_key_bytes())
            .expect("production encrypt");
        let pt = keys
            .decrypt_to_string(&ct)
            .expect("library decrypt of production ciphertext");
        assert_eq!(
            pt, plaintext,
            "production round-trip failed for {plaintext:?}"
        );
    }
}
