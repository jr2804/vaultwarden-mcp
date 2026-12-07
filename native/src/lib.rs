//! Vaultwarden MCP — pure Rust backend for vault operations.
//!
//! Provides the vaultwarden API client wrapper and crypto types needed
//! by the MCP server, all using the vaultwarden-cli library.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use session_cache::{
    AuthState, SessionCache, SessionCacheOptions, encrypted_key_hash, is_auth_error, unix_timestamp,
};
use session_lock::SessionLock;
use vaultwarden_cli::models::{Cipher, CipherData, FieldType, Folder, SyncResponse, TokenResponse};
use vaultwarden_cli::{
    api::ApiClient,
    crypto::{CryptoKeys, KdfIterations, MasterKey},
};

pub mod api_write;
pub mod config;
pub mod crypto;
pub mod mcp;
pub mod secrets;
pub mod session_cache;
pub mod session_lock;

/// Back-off schedule for a rate-limited (HTTP 429) login attempt.
///
/// Vaultwarden answers `429 Too many login requests` once its per-IP login
/// budget is exhausted; the limiter refills a token every few seconds, so a
/// short jittered back-off is enough to get through.
const LOGIN_RETRY_DELAYS: [Duration; 5] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
];

/// Sentinel folder name matching entries that are in no folder. Bitwarden
/// folders are flat, so this is the only pseudo-folder.
pub const NO_FOLDER: &str = "No Folder";

/// Build an "unknown folder" error that names the folders the session knows
/// about, so an agent can self-correct instead of guessing.
fn folder_not_found_error(folders: &[FolderEntry], name: &str) -> anyhow::Error {
    let mut known: Vec<&str> = folders.iter().map(|f| f.name.as_str()).collect();
    known.push(NO_FOLDER);
    anyhow::anyhow!(
        "folder '{name}' not found (available: {})",
        known.join(", ")
    )
}

/// A connected vaultwarden session with decrypted cipher access.
pub struct VaultwardenSession {
    api: Arc<ApiClient>,
    http: reqwest::Client,
    auth: tokio::sync::RwLock<Option<AuthState>>,
    client_id: String,
    client_secret: String,
    cache: SessionCache,
    lock: SessionLock,
    email: String,
    encrypted_key_hash: [u8; 32],
    server_url: String,
    crypto_keys: CryptoKeys,
    ciphers: tokio::sync::RwLock<Vec<CipherEntry>>,
    folders: tokio::sync::RwLock<Vec<FolderEntry>>,
    /// Serializes state-changing calls per account (write tools hold it for
    /// the whole call); read tools never take it.
    write_lock: tokio::sync::Mutex<()>,
    /// Vaultwarden <= 1.30 expects PascalCase request bodies (`Type`, `Name`,
    /// `Key`, `FolderId`); >= 1.31 expects camelCase. Detected from the sync
    /// payload so writes speak the server's dialect.
    pascal_case_api: bool,
}

/// A session restored from the shared on-disk cache.
struct CachedSessionParts {
    auth: AuthState,
    crypto_keys: CryptoKeys,
    email: String,
    encrypted_key_hash: [u8; 32],
}

/// How a session was obtained: from the shared cache, or from a fresh login.
enum Acquired {
    Cached {
        auth: AuthState,
        crypto_keys: CryptoKeys,
        email: String,
        key_hash: [u8; 32],
    },
    Fresh {
        auth: AuthState,
        sync: Box<SyncResponse>,
        cipher_keys: HashMap<String, String>,
        crypto_keys: CryptoKeys,
        encrypted_key: String,
        pascal_case: bool,
    },
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct FolderEntry {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CipherEntry {
    pub id: String,
    #[serde(rename = "type")]
    pub cipher_type: String,
    pub name: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub uri: Option<String>,
    pub notes: Option<String>,
    pub totp: Option<String>,
    pub fields: Option<Vec<FieldEntry>>,
    pub ssh_public_key: Option<String>,
    pub ssh_private_key: Option<String>,
    pub ssh_fingerprint: Option<String>,
    pub folder: Option<String>,
    pub folder_id: Option<String>,
    /// Set when the cipher could not be decrypted (for example a per-cipher
    /// key failed to unwrap). `get_cipher` turns this into an explicit error;
    /// `search` still indexes the entry by id so it is not silently invisible.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decryption_error: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct FieldEntry {
    pub name: String,
    pub value: Option<String>,
    #[serde(rename = "type")]
    pub field_type: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SyncSummary {
    pub email: String,
    pub cipher_count: usize,
}

impl VaultwardenSession {
    /// Connect, authenticate, derive master key, decrypt symmetric key,
    /// and verify vault by decrypting a cipher. Aborts if password is wrong.
    pub async fn new(
        server: &str,
        client_id: &str,
        client_secret: &str,
        password: &str,
        allow_http: bool,
    ) -> Result<Self> {
        Self::new_with_cache(
            server,
            client_id,
            client_secret,
            password,
            allow_http,
            "default",
            SessionCacheOptions::disabled(),
        )
        .await
    }

    /// Connect using an optional persistent token/key cache.
    ///
    /// Token acquisition is single-flighted across processes: when several
    /// servers start at once (one per agent profile or session), only one
    /// performs the rate-limited login and the others wait for it and reuse
    /// the session cache it wrote.
    pub async fn new_with_cache(
        server: &str,
        client_id: &str,
        client_secret: &str,
        password: &str,
        allow_http: bool,
        label: &str,
        cache_options: SessionCacheOptions,
    ) -> Result<Self> {
        let api = Arc::new(
            ApiClient::new_with_flags(server, allow_http).context("failed to create API client")?,
        );
        let http = crate::api_write::build_write_client(server.starts_with("http://"))?;
        let server_url = server.to_string();
        let cache = SessionCache::new(cache_options.clone(), server, client_id, label, password);
        let lock = SessionLock::new(
            cache_options.directory(),
            &cache.account_hash(),
            cache_options.lock_timeout(),
        );

        let (auth, sync, cipher_keys, crypto_keys, encrypted_key, from_cache, pascal_case) =
            Self::acquire_session(
                &api,
                &http,
                &cache,
                &lock,
                server,
                client_id,
                client_secret,
                password,
                label,
            )
            .await?;

        let email = sync.profile.email.clone();
        let encrypted_key_hash = encrypted_key_hash(&encrypted_key);
        let folder_entries = Self::decrypt_folders(&sync.folders, &crypto_keys);
        let entries = Self::decrypt_ciphers_with_folders(
            &sync.ciphers,
            &crypto_keys,
            &folder_entries,
            &cipher_keys,
        );
        let folder_count = folder_entries.len();
        let decrypt_errors = entries
            .iter()
            .filter(|entry| entry.decryption_error.is_some())
            .count();
        if decrypt_errors > 0 {
            tracing::warn!(
                "{decrypt_errors} cipher(s) could not be decrypted for account '{label}'"
            );
        }
        if from_cache {
            tracing::info!(
                "vault restored from session cache: {}@{} ({} ciphers, {} folders decrypted)",
                email,
                server_url,
                entries.len(),
                folder_count
            );
        } else {
            tracing::info!(
                "vault verification OK: {}@{} ({} ciphers, {} folders decrypted)",
                email,
                server_url,
                entries.len(),
                folder_count
            );
        }

        Ok(Self {
            api,
            http,
            auth: tokio::sync::RwLock::new(Some(auth)),
            client_id: client_id.to_string(),
            client_secret: client_secret.to_string(),
            cache,
            lock,
            email,
            encrypted_key_hash,
            server_url,
            crypto_keys,
            ciphers: tokio::sync::RwLock::new(entries),
            folders: tokio::sync::RwLock::new(folder_entries),
            write_lock: tokio::sync::Mutex::new(()),
            pascal_case_api: pascal_case,
        })
    }

    /// Obtain an authenticated session, reusing the shared cache when it is
    /// still usable and single-flighting the login across processes.
    #[allow(clippy::too_many_arguments)]
    async fn acquire_session(
        api: &ApiClient,
        http: &reqwest::Client,
        cache: &SessionCache,
        lock: &SessionLock,
        server: &str,
        client_id: &str,
        client_secret: &str,
        password: &str,
        label: &str,
    ) -> Result<(
        AuthState,
        SyncResponse,
        HashMap<String, String>,
        CryptoKeys,
        String,
        bool,
        bool,
    )> {
        loop {
            match Self::obtain_auth(
                api,
                http,
                cache,
                lock,
                server,
                client_id,
                client_secret,
                password,
                label,
            )
            .await?
            {
                // A fresh login already synced the vault inside the lock.
                Acquired::Fresh {
                    auth,
                    sync,
                    cipher_keys,
                    crypto_keys,
                    encrypted_key,
                    pascal_case,
                } => {
                    return Ok((
                        auth,
                        *sync,
                        cipher_keys,
                        crypto_keys,
                        encrypted_key,
                        false,
                        pascal_case,
                    ));
                }
                // A cached session still has to sync — outside the lock, so
                // that waiting processes are not serialized behind it.
                Acquired::Cached {
                    auth,
                    crypto_keys,
                    email,
                    key_hash,
                } => {
                    let (sync, cipher_keys, pascal_case) =
                        match Self::fetch_sync(http, server, &auth.access_token).await {
                            Ok(result) => result,
                            Err(error) if is_auth_error(&error) => {
                                if let Err(error) = cache.invalidate() {
                                    tracing::warn!("failed to invalidate session cache: {error:#}");
                                }
                                continue;
                            }
                            Err(error) => {
                                return Err(error).context("failed to sync vault — cached session");
                            }
                        };
                    let Some(encrypted_key) = sync.profile.key.clone() else {
                        if let Err(error) = cache.invalidate() {
                            tracing::warn!("failed to invalidate session cache: {error:#}");
                        }
                        continue;
                    };
                    if sync.profile.email == email && encrypted_key_hash(&encrypted_key) == key_hash
                    {
                        return Ok((
                            auth,
                            sync,
                            cipher_keys,
                            crypto_keys,
                            encrypted_key,
                            true,
                            pascal_case,
                        ));
                    }
                    // The vault key changed under us: the cached derived keys
                    // are stale, so drop them and log in again.
                    tracing::debug!("vault key changed — discarding the cached session");
                    if let Err(error) = cache.invalidate() {
                        tracing::warn!("failed to invalidate session cache: {error:#}");
                    }
                }
            }
        }
    }

    /// Obtain a token and the derived vault keys, reusing the shared cache
    /// when possible and single-flighting the login across processes.
    ///
    /// The lock is held only around the login: the vault sync of a cached
    /// session happens later, outside the lock.
    #[allow(clippy::too_many_arguments)]
    async fn obtain_auth(
        api: &ApiClient,
        http: &reqwest::Client,
        cache: &SessionCache,
        lock: &SessionLock,
        server: &str,
        client_id: &str,
        client_secret: &str,
        password: &str,
        label: &str,
    ) -> Result<Acquired> {
        // Fast path: a usable cached session — no lock, no login.
        if let Some(cached) = Self::cached_session(cache)?
            && !cached.auth.needs_refresh(unix_timestamp()?)
        {
            return Ok(Acquired::Cached {
                auth: cached.auth,
                crypto_keys: cached.crypto_keys,
                email: cached.email,
                key_hash: cached.encrypted_key_hash,
            });
        }

        // Slow path: log in under the cross-process lock. Holding the lock
        // across the login keeps concurrent processes from exhausting the
        // server's per-IP login budget.
        let guard = lock.acquire().await?;
        // Another process may have refreshed the cache while we waited.
        if let Some(cached) = Self::cached_session(cache)? {
            if !cached.auth.needs_refresh(unix_timestamp()?) {
                drop(guard);
                return Ok(Acquired::Cached {
                    auth: cached.auth,
                    crypto_keys: cached.crypto_keys,
                    email: cached.email,
                    key_hash: cached.encrypted_key_hash,
                });
            }
            // The token expired. A refresh is not rate-limited by the
            // server, so renew it here — under the lock, so that only one
            // process refreshes the shared session.
            if let Some(refresh_token) = cached.auth.refresh_token.clone() {
                match api.refresh_token(&refresh_token).await {
                    Ok(token) => {
                        let auth = AuthState::from_token(&token, Some(refresh_token))?;
                        if let Err(error) = cache.save(
                            &auth,
                            &cached.email,
                            cached.encrypted_key_hash,
                            &cached.crypto_keys,
                        ) {
                            tracing::warn!(
                                "failed to persist session cache for account '{label}': {error:#}"
                            );
                        }
                        drop(guard);
                        return Ok(Acquired::Cached {
                            auth,
                            crypto_keys: cached.crypto_keys,
                            email: cached.email,
                            key_hash: cached.encrypted_key_hash,
                        });
                    }
                    Err(error) if is_auth_error(&error) => {
                        if let Err(error) = cache.invalidate() {
                            tracing::warn!("failed to invalidate session cache: {error:#}");
                        }
                    }
                    Err(error) => {
                        return Err(error).context("failed to refresh vaultwarden session");
                    }
                }
            }
        }

        let (auth, sync, cipher_keys, crypto_keys, encrypted_key, pascal_case) =
            Self::authenticate_and_sync(api, http, server, client_id, client_secret, password)
                .await?;
        // Persist before releasing the lock: the next process in line reads
        // this record instead of logging in again.
        if let Err(error) = cache.save(
            &auth,
            &sync.profile.email,
            encrypted_key_hash(&encrypted_key),
            &crypto_keys,
        ) {
            tracing::warn!("failed to persist session cache for account '{label}': {error:#}");
        }
        drop(guard);
        Ok(Acquired::Fresh {
            auth,
            sync: Box::new(sync),
            cipher_keys,
            crypto_keys,
            encrypted_key,
            pascal_case,
        })
    }

    /// Load the cached session, if there is a usable record.
    ///
    /// The caller decides what to do with an expired token: renew it when the
    /// server issued a refresh token, otherwise log in again —
    /// `client_credentials` logins carry no refresh token.
    fn cached_session(cache: &SessionCache) -> Result<Option<CachedSessionParts>> {
        let cached = match cache.load() {
            Ok(Some(cached)) => cached,
            Ok(None) => return Ok(None),
            Err(error) => {
                tracing::debug!("ignoring session cache: {error:#}");
                return Ok(None);
            }
        };
        Ok(Some(CachedSessionParts {
            auth: cached.auth,
            crypto_keys: cached.crypto_keys,
            email: cached.email,
            encrypted_key_hash: cached.encrypted_key_hash,
        }))
    }

    async fn authenticate_and_sync(
        api: &ApiClient,
        http: &reqwest::Client,
        server: &str,
        client_id: &str,
        client_secret: &str,
        password: &str,
    ) -> Result<(
        AuthState,
        SyncResponse,
        HashMap<String, String>,
        CryptoKeys,
        String,
        bool,
    )> {
        let token: TokenResponse = login_with_retry(api, client_id, client_secret)
            .await
            .context("failed to authenticate (client_credentials) with vaultwarden")?;
        let auth = AuthState::from_token(&token, None)?;
        let kdf_iterations = token.kdf_iterations.unwrap_or(600_000);

        let (sync, cipher_keys, pascal_case) = Self::fetch_sync(http, server, &auth.access_token)
            .await
            .context("failed to sync vault — credential verification step")?;
        let email = sync.profile.email.clone();
        let master_key = MasterKey::derive(
            password,
            &email,
            KdfIterations::new(kdf_iterations)
                .ok_or_else(|| anyhow::anyhow!("invalid KDF iterations: {}", kdf_iterations))?,
        );
        let encrypted_key = sync
            .profile
            .key
            .clone()
            .ok_or_else(|| anyhow::anyhow!("no encrypted key in profile"))?;
        let crypto_keys = master_key.decrypt_symmetric_key(&encrypted_key).context(
            "failed to decrypt symmetric key — vault password is wrong (HMAC verification)",
        )?;
        Ok((
            auth,
            sync,
            cipher_keys,
            crypto_keys,
            encrypted_key,
            pascal_case,
        ))
    }

    /// Fetch the raw sync payload, extract per-cipher `key` values, then
    /// deserialize the typed `SyncResponse`.
    ///
    /// The upstream `Cipher` model has no `key` member, so reading the raw
    /// response is the only way to keep per-cipher (item) keys.
    async fn fetch_sync(
        http: &reqwest::Client,
        server: &str,
        access_token: &str,
    ) -> Result<(SyncResponse, HashMap<String, String>, bool)> {
        let raw = crate::api_write::get_sync_raw(http, server, access_token).await?;
        parse_sync_response(raw)
    }

    /// Decrypt all folders from a sync response.
    ///
    /// Public so integration tests can exercise the decrypt path against
    /// fixture `Folder` values without a live server.
    pub fn decrypt_folders(folders: &[Folder], keys: &CryptoKeys) -> Vec<FolderEntry> {
        folders
            .iter()
            .map(|f| FolderEntry {
                id: f.id.to_string(),
                name: decrypt_str(keys, &f.name).unwrap_or_else(|| f.id.to_string()),
            })
            .collect()
    }

    /// Resolve a folder id to its decrypted name, or None if not found.
    pub fn folder_name_for_id(&self, folder_id: &str) -> Option<String> {
        self.folders
            .try_read()
            .ok()
            .and_then(|f| f.iter().find(|f| f.id == folder_id).map(|f| f.name.clone()))
    }

    /// Resolve a folder name to its id, or None if not found.
    pub fn folder_id_for_name(&self, name: &str) -> Option<String> {
        self.folders
            .try_read()
            .ok()
            .and_then(|f| f.iter().find(|f| f.name == name).map(|f| f.id.clone()))
    }

    /// Resolve a folder name to its id, creating the folder if it doesn't
    /// exist. Uses a write lock around the check-and-create so concurrent
    /// calls don't create duplicate folders for the same name.
    async fn ensure_folder_id(&self, name: &str) -> Result<String> {
        // Fast path: already cached.
        if let Some(id) = self.folder_id_for_name(name) {
            return Ok(id);
        }

        // Acquire write lock to serialize folder creation.
        let enc_name = self.encrypt_str(name)?;
        let client = self.write_client()?;
        let mut body = serde_json::json!({ "name": enc_name });
        self.localize_outgoing(&mut body);
        let created = self
            .authenticated(|access_token| async move {
                crate::api_write::create_folder(&client, &self.server_url, &access_token, &body)
                    .await
            })
            .await
            .context("failed to auto-create folder")?;

        let folder_id = created
            .get("id")
            .or_else(|| created.get("Id"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| anyhow::anyhow!("folder create response missing id"))?;
        let decrypted_name =
            decrypt_str(&self.crypto_keys, &enc_name).unwrap_or_else(|| name.to_string());

        // Update cache under write lock.
        let mut folders = self.folders.write().await;
        // Double-check: another writer may have created it while we were
        // encrypting/calling the API.
        if !folders.iter().any(|f| f.id == folder_id) {
            folders.push(FolderEntry {
                id: folder_id.clone(),
                name: decrypted_name,
            });
        }
        Ok(folder_id)
    }

    /// List all folders with their decrypted names.
    pub fn list_folders(&self) -> Vec<FolderEntry> {
        self.folders
            .try_read()
            .ok()
            .map(|f| f.clone())
            .unwrap_or_default()
    }

    /// Decrypt all ciphers from a sync response.
    ///
    /// Public so integration tests can exercise the decrypt path against
    /// fixture `Cipher` values without a live server.
    pub fn decrypt_ciphers(ciphers: &[Cipher], keys: &CryptoKeys) -> Vec<CipherEntry> {
        Self::decrypt_ciphers_with_folders(ciphers, keys, &[], &HashMap::new())
    }

    /// Decrypt ciphers with their per-cipher keys.
    ///
    /// `cipher_keys` maps cipher id → encrypted `cipher.key`. A cipher with a
    /// key is decrypted with the unwrapped item key; one without uses the
    /// account key. Public for integration tests.
    pub fn decrypt_ciphers_with_keys(
        ciphers: &[Cipher],
        keys: &CryptoKeys,
        cipher_keys: &HashMap<String, String>,
    ) -> Vec<CipherEntry> {
        Self::decrypt_ciphers_with_folders(ciphers, keys, &[], cipher_keys)
    }

    fn decrypt_ciphers_with_folders(
        ciphers: &[Cipher],
        keys: &CryptoKeys,
        folders: &[FolderEntry],
        cipher_keys: &HashMap<String, String>,
    ) -> Vec<CipherEntry> {
        let folder_map: HashMap<&str, &str> = folders
            .iter()
            .map(|f| (f.id.as_str(), f.name.as_str()))
            .collect();
        ciphers
            .iter()
            .filter(|c| c.deleted_date.is_none())
            .filter_map(|c| {
                c.cipher_data.as_ref().map(|d| {
                    Self::cipher_to_entry_with_folders(c, d, keys, &folder_map, cipher_keys)
                })
            })
            .collect()
    }

    /// Decrypt a single cipher into a [`CipherEntry`].
    ///
    /// Public for the same reason as [`decrypt_ciphers`](Self::decrypt_ciphers).
    /// Folder info is resolved from the folder map (limited to the folder_map lifetime).
    pub fn cipher_to_entry(cipher: &Cipher, data: &CipherData, keys: &CryptoKeys) -> CipherEntry {
        Self::cipher_to_entry_with_folders(cipher, data, keys, &HashMap::new(), &HashMap::new())
    }

    /// Decrypt a single cipher that may carry a per-cipher key.
    ///
    /// Public for integration tests and the write-path cache splice.
    pub fn cipher_to_entry_with_keys(
        cipher: &Cipher,
        data: &CipherData,
        keys: &CryptoKeys,
        cipher_key: Option<&str>,
    ) -> CipherEntry {
        let cipher_keys = cipher_key
            .map(|key| HashMap::from([(cipher.id.to_string(), key.to_string())]))
            .unwrap_or_default();
        Self::cipher_to_entry_with_folders(cipher, data, keys, &HashMap::new(), &cipher_keys)
    }

    fn cipher_to_entry_with_folders(
        cipher: &Cipher,
        data: &CipherData,
        user_keys: &CryptoKeys,
        folder_map: &HashMap<&str, &str>,
        cipher_keys: &HashMap<String, String>,
    ) -> CipherEntry {
        let cipher_type_str = cipher_type_name(data);
        let folder_id = cipher.folder_id.as_ref().map(|fid| fid.to_string());
        let folder = folder_id
            .as_deref()
            .and_then(|fid| folder_map.get(fid).copied())
            .map(String::from);

        // A cipher-specific key is wrapped with the account key. Unwrap it
        // once and use it for every field on this cipher.
        let item_keys = match cipher_keys.get(&cipher.id.to_string()) {
            Some(encrypted) => match unwrap_cipher_key(user_keys, encrypted) {
                Ok(keys) => Some(keys),
                Err(error) => {
                    return decryption_error_entry(
                        cipher,
                        cipher_type_str,
                        folder_id,
                        folder,
                        format!("failed to unwrap cipher key: {error:#}"),
                    );
                }
            },
            None => None,
        };
        let keys = item_keys.as_ref().unwrap_or(user_keys);

        // Record the first field decryption failure. The entry is still
        // returned so `search` can index it by id; `get_cipher` reports the
        // error explicitly instead of silently substituting the cipher id.
        let mut first_error: Option<String> = None;
        let mut decrypt_field = |encrypted: Option<&str>, field: &str| -> Option<String> {
            let encrypted = encrypted.filter(|s| !s.is_empty())?;
            match keys.decrypt_to_string(encrypted) {
                Ok(value) => Some(value),
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(format!("failed to decrypt {field}: {error}"));
                    }
                    None
                }
            }
        };

        let cipher_name = decrypt_field(cipher.name.as_deref(), "name").unwrap_or_default();
        let notes = decrypt_field(cipher.notes.as_deref(), "notes");

        let (username, password, uri, totp, ssh_pub, ssh_priv, ssh_fp) = match data {
            CipherData::Login(login) => {
                let uri = login
                    .uris
                    .as_ref()
                    .and_then(|u| u.first())
                    .and_then(|u| u.uri.as_deref())
                    .and_then(|enc| decrypt_field(Some(enc), "uri"))
                    .or_else(|| {
                        cipher
                            .data
                            .as_ref()
                            .and_then(|d| d.uri.as_deref())
                            .and_then(|enc| decrypt_field(Some(enc), "uri"))
                    });
                (
                    decrypt_field(login.username.as_deref(), "username"),
                    decrypt_field(login.password.as_deref(), "password"),
                    uri,
                    decrypt_field(login.totp.as_deref(), "totp"),
                    None,
                    None,
                    None,
                )
            }
            CipherData::SshKey(ssh) => (
                None,
                None,
                None,
                None,
                decrypt_field(ssh.public_key.as_deref(), "ssh public key"),
                decrypt_field(ssh.private_key.as_deref(), "ssh private key"),
                decrypt_field(ssh.fingerprint.as_deref(), "ssh fingerprint"),
            ),
            _ => (None, None, None, None, None, None, None),
        };

        let fields = cipher.get_fields().map(|fs| {
            fs.iter()
                .filter_map(|f| {
                    Some(FieldEntry {
                        name: decrypt_field(f.name.as_deref(), "field name")?,
                        value: decrypt_field(f.value.as_deref(), "field value"),
                        field_type: match f.r#type {
                            FieldType::Text => "text",
                            FieldType::Hidden => "hidden",
                            FieldType::Boolean => "boolean",
                            FieldType::Linked => "linked",
                        }
                        .to_string(),
                    })
                })
                .collect()
        });

        CipherEntry {
            id: cipher.id.to_string(),
            cipher_type: cipher_type_str.to_string(),
            name: cipher_name,
            username,
            password,
            uri,
            notes,
            totp,
            fields,
            ssh_public_key: ssh_pub,
            ssh_private_key: ssh_priv,
            ssh_fingerprint: ssh_fp,
            folder,
            folder_id,
            decryption_error: first_error,
        }
    }
}

/// Build the placeholder entry returned when a cipher key cannot be unwrapped.
fn decryption_error_entry(
    cipher: &Cipher,
    cipher_type: &str,
    folder_id: Option<String>,
    folder: Option<String>,
    error: String,
) -> CipherEntry {
    CipherEntry {
        id: cipher.id.to_string(),
        cipher_type: cipher_type.to_string(),
        name: String::new(),
        username: None,
        password: None,
        uri: None,
        notes: None,
        totp: None,
        fields: None,
        ssh_public_key: None,
        ssh_private_key: None,
        ssh_fingerprint: None,
        folder,
        folder_id,
        decryption_error: Some(error),
    }
}

fn cipher_type_name(data: &CipherData) -> &'static str {
    match data {
        CipherData::Login(_) => "login",
        CipherData::SecureNote(_) => "note",
        CipherData::Card(_) => "card",
        CipherData::Identity(_) => "identity",
        CipherData::SshKey(_) => "ssh",
    }
}

/// Decrypt a wrapped cipher key (`cipher.key`) with the account key and
/// return the 64-byte item key as `CryptoKeys`.
fn unwrap_cipher_key(keys: &CryptoKeys, encrypted: &str) -> Result<CryptoKeys> {
    let bytes = keys
        .decrypt(encrypted)
        .context("failed to decrypt cipher key")?;
    if bytes.len() != 64 {
        anyhow::bail!(
            "decrypted cipher key has {} bytes, expected 64",
            bytes.len()
        );
    }
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    enc_key.copy_from_slice(&bytes[0..32]);
    mac_key.copy_from_slice(&bytes[32..64]);
    Ok(CryptoKeys::from_key_bytes(enc_key, mac_key))
}

/// Extract per-cipher `key` values from a raw `/api/sync` payload before the
/// typed `SyncResponse` deserialization drops them.
fn parse_sync_response(
    value: serde_json::Value,
) -> Result<(SyncResponse, HashMap<String, String>, bool)> {
    // Vaultwarden <= 1.30 speaks PascalCase (`Ciphers`, `Profile`, `Type`,
    // `Name`, ...); >= 1.31 switched to camelCase. The sync payload's casing
    // tells us which dialect the server expects on writes.
    let pascal_case = value.get("Ciphers").is_some() || value.get("Profile").is_some();
    let cipher_keys = value
        .get("ciphers")
        .or_else(|| value.get("Ciphers"))
        .and_then(|v| v.as_array())
        .map(|ciphers| {
            ciphers
                .iter()
                .filter_map(|cipher| {
                    let id = cipher.get("id").or_else(|| cipher.get("Id"))?.as_str()?;
                    let key = cipher.get("key").or_else(|| cipher.get("Key"))?.as_str()?;
                    Some((id.to_string(), key.to_string()))
                })
                .collect()
        })
        .unwrap_or_default();
    let response = serde_json::from_value(value).context("failed to parse sync response")?;
    Ok((response, cipher_keys, pascal_case))
}

/// Recursively rewrite the first letter of every object key. Bitwarden's two
/// wire dialects differ only in that letter (`folderId` vs `FolderId`), so this
/// converts between them without touching values (the ciphertext).
fn rewrite_key_case(value: &mut serde_json::Value, upper: bool) {
    match value {
        serde_json::Value::Object(map) => {
            let entries: Vec<(String, serde_json::Value)> = std::mem::take(map)
                .into_iter()
                .map(|(k, mut v)| {
                    rewrite_key_case(&mut v, upper);
                    let mut chars = k.chars();
                    let first = match chars.next() {
                        Some(c) => {
                            if upper {
                                c.to_uppercase().collect::<String>()
                            } else {
                                c.to_lowercase().collect::<String>()
                            }
                        }
                        None => String::new(),
                    };
                    (format!("{first}{}", chars.as_str()), v)
                })
                .collect();
            for (k, v) in entries {
                map.insert(k, v);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                rewrite_key_case(item, upper);
            }
        }
        _ => {}
    }
}

/// Normalize a server response to camelCase so the rest of the code can read
/// `type`, `key`, `id`, ... regardless of the server's dialect.
fn camel_case_keys(value: &mut serde_json::Value) {
    rewrite_key_case(value, false);
}

/// Convert an outgoing camelCase body to the server's dialect.
fn pascal_case_keys(value: &mut serde_json::Value) {
    rewrite_key_case(value, true);
}

/// Decrypt an encrypted string using CryptoKeys
fn decrypt_str(keys: &CryptoKeys, encrypted: &str) -> Option<String> {
    keys.decrypt(encrypted)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
}

impl VaultwardenSession {
    async fn persist_auth(&self, auth: &AuthState) {
        if let Err(error) = self.cache.save(
            auth,
            &self.email,
            self.encrypted_key_hash,
            &self.crypto_keys,
        ) {
            tracing::warn!("failed to persist refreshed session cache: {error:#}");
        }
    }

    async fn ensure_access_token(&self) -> Result<String> {
        let now = unix_timestamp()?;
        {
            let auth = self.auth.read().await;
            if let Some(auth) = auth.as_ref()
                && !auth.needs_refresh(now)
            {
                return Ok(auth.access_token.clone());
            }
        }

        let mut auth = self.auth.write().await;
        if let Some(current) = auth.as_ref()
            && !current.needs_refresh(now)
        {
            return Ok(current.access_token.clone());
        }

        // Slow path: coordinate with the other processes using this account
        // so that only one of them performs the rate-limited login.
        let _guard = self.lock.acquire().await?;
        // Another process may have renewed the shared session meanwhile.
        if let Ok(Some(cached)) = self.cache.load() {
            let now = unix_timestamp()?;
            if !cached.auth.needs_refresh(now) {
                tracing::debug!("reusing the session renewed by another process");
                let access_token = cached.auth.access_token.clone();
                *auth = Some(cached.auth);
                return Ok(access_token);
            }
        }

        let current = auth.clone();
        let result = if let Some(refresh_token) = current
            .as_ref()
            .and_then(|current| current.refresh_token.as_deref())
        {
            self.api.refresh_token(refresh_token).await
        } else {
            login_with_retry(&self.api, &self.client_id, &self.client_secret).await
        };
        match result {
            Ok(token) => {
                let previous_refresh = current.and_then(|current| current.refresh_token);
                let updated = match AuthState::from_token(&token, previous_refresh) {
                    Ok(updated) => updated,
                    Err(error) => {
                        if let Err(error) = self.cache.invalidate() {
                            tracing::warn!("failed to invalidate session cache: {error:#}");
                        }
                        *auth = None;
                        return Err(error);
                    }
                };
                self.persist_auth(&updated).await;
                let access_token = updated.access_token.clone();
                *auth = Some(updated);
                Ok(access_token)
            }
            Err(error) if is_auth_error(&error) => {
                if let Err(error) = self.cache.invalidate() {
                    tracing::warn!("failed to invalidate session cache: {error:#}");
                }
                *auth = None;
                Err(error).context("vaultwarden session authentication expired")
            }
            Err(error) => Err(error).context("failed to renew vaultwarden session"),
        }
    }

    async fn authenticated<T, F, Fut>(&self, request: F) -> Result<T>
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let access_token = self.ensure_access_token().await?;
        match request(access_token).await {
            Ok(value) => Ok(value),
            Err(error) => {
                if is_auth_error(&error) {
                    if let Err(error) = self.cache.invalidate() {
                        tracing::warn!("failed to invalidate session cache: {error:#}");
                    }
                    *self.auth.write().await = None;
                }
                Err(error)
            }
        }
    }

    /// Search ciphers by name, URI, username, or cipher id
    /// (case-insensitive). Undecryptable entries are matched by id so a
    /// per-cipher key failure does not make the item invisible.
    pub async fn search(&self, query: &str) -> Result<Vec<CipherEntry>> {
        self.search_filtered(Some(query), None).await
    }

    /// Search with an optional folder filter. `folder` semantics:
    /// `None` = all folders, `Some(NO_FOLDER)` = entries in no folder,
    /// `Some(name)` = exact folder name (error if the folder is unknown).
    /// `query` may be `None` to list every entry in the filtered scope.
    pub async fn search_filtered(
        &self,
        query: Option<&str>,
        folder: Option<&str>,
    ) -> Result<Vec<CipherEntry>> {
        // Resolve the folder name to an id while holding the read guard, so a
        // concurrent sync cannot produce a spurious "not found".
        let folder_filter = match folder {
            None => None,
            Some(NO_FOLDER) => Some(None),
            Some(name) => {
                let folders = self.folders.read().await;
                let id = folders
                    .iter()
                    .find(|f| f.name == name)
                    .map(|f| f.id.clone())
                    .ok_or_else(|| folder_not_found_error(&folders, name))?;
                Some(Some(id))
            }
        };

        let lower = query.map(str::to_lowercase);
        let ciphers = self.ciphers.read().await;
        Ok(ciphers
            .iter()
            .filter(|c| {
                let query_match = lower.as_ref().is_none_or(|lower| {
                    c.id.to_lowercase().contains(lower)
                        || c.name.to_lowercase().contains(lower)
                        || c.uri
                            .as_deref()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(lower)
                        || c.username
                            .as_deref()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(lower)
                });
                let folder_match = match &folder_filter {
                    None => true,
                    Some(None) => c.folder_id.is_none(),
                    Some(Some(id)) => c.folder_id.as_deref() == Some(id.as_str()),
                };
                query_match && folder_match
            })
            .cloned()
            .collect())
    }

    /// Entries filed in `folder` (folder name or the `"No Folder"` sentinel),
    /// or every entry when `folder` is `None`.
    pub async fn list_folder_content(&self, folder: Option<&str>) -> Result<Vec<CipherEntry>> {
        self.search_filtered(None, folder).await
    }

    /// Whether a cipher id exists in the in-memory cache (no network I/O).
    pub async fn has_cipher(&self, id: &str) -> bool {
        self.ciphers.read().await.iter().any(|c| c.id == id)
    }

    /// Get a specific cipher by ID
    pub async fn get_cipher(&self, id: &str) -> Result<CipherEntry> {
        let ciphers = self.ciphers.read().await;
        let entry = ciphers
            .iter()
            .find(|c| c.id == id)
            .ok_or_else(|| anyhow::anyhow!("cipher '{}' not found", id))?;
        match &entry.decryption_error {
            Some(error) => Err(anyhow::anyhow!(
                "decryption failed for cipher '{id}': {error}"
            )),
            None => Ok(entry.clone()),
        }
    }

    /// Synchronize the vault and return a summary with decrypted ciphers.
    /// Both the cipher cache and the folder cache are replaced, so new,
    /// renamed, and deleted folders become visible without a restart.
    pub async fn sync(&self) -> Result<SyncSummary> {
        let http = self.http.clone();
        let (sync_resp, cipher_keys, _pascal_case) = self
            .authenticated(|access_token| async move {
                Self::fetch_sync(&http, &self.server_url, &access_token).await
            })
            .await
            .context("failed to sync vault")?;
        let folder_entries = Self::decrypt_folders(&sync_resp.folders, &self.crypto_keys);
        let entries = Self::decrypt_ciphers_with_folders(
            &sync_resp.ciphers,
            &self.crypto_keys,
            &folder_entries,
            &cipher_keys,
        );
        let cipher_count = entries.len();
        *self.folders.write().await = folder_entries;
        *self.ciphers.write().await = entries;
        Ok(SyncSummary {
            email: sync_resp.profile.email,
            cipher_count,
        })
    }

    pub fn server_url(&self) -> &str {
        &self.server_url
    }
    pub fn email(&self) -> &str {
        &self.email
    }
}

// ── Write path: cipher create / edit / delete ───────────────────────────
//
// The read `ApiClient` is private to its fields, so writes go through our own
// `api_write` client. Every string field is individually encrypted with the
// session symmetric key; the body shape matches the Bitwarden CipherRequest.

/// Cipher type accepted by `create_cipher`. v1 create supports login + secure
/// note; `edit_cipher` accepts **all** types (login, note, card, identity,
/// ssh) because it overlays the raw cipher instead of rebuilding it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum WriteCipherType {
    Login,
    Note,
}

impl WriteCipherType {
    /// Numeric value the Bitwarden API expects in the `type` field.
    fn as_u8(self) -> u8 {
        match self {
            Self::Login => 1,
            Self::Note => 2,
        }
    }
}

/// Map the read-path cipher-type string ("login", "note", "card", "identity",
/// "ssh") to the numeric value the Bitwarden API expects in the `type` field.
/// Unknown types fall back to login (1) for backward compatibility.
fn cipher_type_u8(cipher_type: &str) -> u8 {
    match cipher_type {
        "note" => 2,
        "card" => 3,
        "identity" => 4,
        "ssh" => 5,
        _ => 1, // "login" (and any unknown/legacy value)
    }
}

fn encrypt_str_with(keys: &CryptoKeys, s: &str) -> Result<String> {
    crate::crypto::encrypt_string(s, keys.enc_key_bytes(), keys.mac_key_bytes())
}

fn enc_opt_with(keys: &CryptoKeys, s: Option<&str>) -> Result<Option<String>> {
    s.map(|v| encrypt_str_with(keys, v)).transpose()
}

/// Encrypt a field list into the Bitwarden `fields` array shape.
fn encrypt_fields(fields: &[FieldInput], keys: &CryptoKeys) -> Result<Vec<serde_json::Value>> {
    fields
        .iter()
        .map(|f| {
            let ftype = match f.field_type.as_deref().unwrap_or("text") {
                "hidden" => 1,
                "boolean" => 2,
                "linked" => 3,
                _ => 0,
            };
            Ok(serde_json::json!({
                "name": encrypt_str_with(keys, &f.name)?,
                "value": enc_opt_with(keys, f.value.as_deref())?.unwrap_or_default(),
                "type": ftype,
                "linkedId": null,
            }))
        })
        .collect()
}

/// Plaintext field input for create. Every field except `name` and `cipher_type`
/// is optional and is omitted from the request body when `None`.
#[derive(Debug, Clone, serde::Deserialize, schemars::JsonSchema)]
pub struct CipherInput {
    /// Cipher type: "login" or "note" (create v1 scope).
    pub cipher_type: WriteCipherType,
    /// Display name (required).
    pub name: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub uri: Option<String>,
    #[serde(default)]
    pub totp: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub fields: Option<Vec<FieldInput>>,
    /// Folder name to place the entry in. None = "No Folder" (default).
    /// Auto-creates the folder if it doesn't exist.
    #[serde(default)]
    pub folder: Option<String>,
}

/// One custom field. `field_type` defaults to "text"; "hidden" marks it as a
/// secret in the Bitwarden UI.
#[derive(Debug, Clone, serde::Deserialize, schemars::JsonSchema)]
pub struct FieldInput {
    pub name: String,
    #[serde(default)]
    pub value: Option<String>,
    /// "text" (default), "hidden", "boolean", or "linked".
    #[serde(default)]
    pub field_type: Option<String>,
}

/// Edit input: every field is optional and `None` means "leave unchanged".
/// `cipher_type` cannot change via edit (Bitwarden disallows type mutation).
#[derive(Debug, Clone, Default, serde::Deserialize, schemars::JsonSchema)]
pub struct CipherEdit {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub username: Option<Option<String>>,
    #[serde(default)]
    pub password: Option<Option<String>>,
    #[serde(default)]
    pub uri: Option<Option<String>>,
    #[serde(default)]
    pub totp: Option<Option<String>>,
    #[serde(default)]
    pub notes: Option<Option<String>>,
    #[serde(default)]
    pub fields: Option<Vec<FieldInput>>,
    /// Folder name. None = keep current; Some(None) = clear/"No Folder";
    /// Some("name") = move to folder (auto-create if needed).
    #[serde(default)]
    pub folder: Option<Option<String>>,
}

impl VaultwardenSession {
    /// Encrypt one string field with the account key. Used for folder names
    /// and other user-key-protected values.
    fn encrypt_str(&self, s: &str) -> Result<String> {
        encrypt_str_with(&self.crypto_keys, s)
    }

    /// Build the encrypted JSON body for a create request.
    ///
    /// `keys` is the fresh per-cipher key for the new item; the caller wraps
    /// it with the account key and sends it as `cipher.key`.
    fn build_create_body(
        &self,
        input: &CipherInput,
        keys: &CryptoKeys,
    ) -> Result<serde_json::Value> {
        let mut body = serde_json::json!({
            "type": input.cipher_type.as_u8(),
            "name": encrypt_str_with(keys, &input.name)?,
        });

        if let Some(notes) = input.notes.as_deref() {
            body["notes"] = serde_json::Value::String(encrypt_str_with(keys, notes)?);
        }

        let mut login = serde_json::Map::new();
        if let Some(u) = input.username.as_deref() {
            login.insert(
                "username".into(),
                serde_json::Value::String(encrypt_str_with(keys, u)?),
            );
        }
        if let Some(p) = input.password.as_deref() {
            login.insert(
                "password".into(),
                serde_json::Value::String(encrypt_str_with(keys, p)?),
            );
        }
        if let Some(t) = input.totp.as_deref() {
            login.insert(
                "totp".into(),
                serde_json::Value::String(encrypt_str_with(keys, t)?),
            );
        }
        if let Some(uri) = input.uri.as_deref() {
            let enc_uri = encrypt_str_with(keys, uri)?;
            login.insert(
                "uris".into(),
                serde_json::json!([{ "uri": enc_uri, "match": null }]),
            );
        }

        if !login.is_empty() {
            body["login"] = serde_json::Value::Object(login);
        }

        if let Some(fields) = &input.fields {
            body["fields"] = serde_json::Value::Array(encrypt_fields(fields, keys)?);
        }

        Ok(body)
    }

    /// Write HTTP client. It is the same client used for raw `/api/sync`, so
    /// reads and writes share the read client's already-validated HTTP policy.
    fn write_client(&self) -> Result<reqwest::Client> {
        Ok(self.http.clone())
    }

    /// Speak the server's wire dialect on outgoing bodies. Vaultwarden <= 1.30
    /// deserializes PascalCase (`Type`, `Name`, `Key`, `FolderId`) and rejects
    /// camelCase with 422; >= 1.31 is the reverse. Values are never touched.
    fn localize_outgoing(&self, body: &mut serde_json::Value) {
        if self.pascal_case_api {
            pascal_case_keys(body);
        }
    }

    /// Refresh the in-memory cipher cache after a successful write so the next
    /// `search` / `get_cipher` reflects the change without a manual `sync`.
    /// The cipher JSON returned by the server is decrypted and spliced in.
    ///
    /// Soft-deleted ciphers (those carrying a `deletedDate`) are removed from
    /// the active cache rather than added, mirroring `decrypt_ciphers`' filter.
    async fn refresh_after_write(&self, cipher_json: serde_json::Value) -> Result<CipherEntry> {
        // Capture `key` before deserialization drops it (the upstream `Cipher`
        // model has no `key` member).
        let cipher_key = cipher_json
            .get("key")
            .or_else(|| cipher_json.get("Key"))
            .and_then(|v| v.as_str())
            .map(String::from);
        let cipher: Cipher = serde_json::from_value(cipher_json)
            .context("failed to parse cipher returned by server")?;
        let cipher_keys = cipher_key
            .map(|key| HashMap::from([(cipher.id.to_string(), key)]))
            .unwrap_or_default();

        // Build folder map from cached folders, keeping the guard alive long
        // enough for the folder_map references to remain valid.
        let (entry, folder_id_str) = {
            let folder_guard = self.folders.try_read();
            let folder_map: HashMap<&str, &str> = folder_guard
                .as_ref()
                .map(|f| {
                    f.iter()
                        .map(|fe| (fe.id.as_str(), fe.name.as_str()))
                        .collect()
                })
                .unwrap_or_default();

            let e = cipher
                .cipher_data
                .as_ref()
                .map(|d| {
                    Self::cipher_to_entry_with_folders(
                        &cipher,
                        d,
                        &self.crypto_keys,
                        &folder_map,
                        &cipher_keys,
                    )
                })
                .ok_or_else(|| {
                    anyhow::anyhow!("server returned cipher with no decryptable data")
                })?;

            let fid = cipher.folder_id.as_ref().map(|fid| fid.to_string());
            (e, fid)
        };

        let mut entry = entry;
        // Ensure the returned entry has folder_id even when the map lookup failed.
        if entry.folder_id.is_none() {
            entry.folder_id = folder_id_str;
        }

        let mut ciphers = self.ciphers.write().await;
        if cipher.deleted_date.is_some() {
            // Trashed: drop from the active cache (matches decrypt_ciphers).
            ciphers.retain(|c| c.id != entry.id);
        } else {
            match ciphers.iter().position(|c| c.id == entry.id) {
                Some(i) => ciphers[i] = entry.clone(),
                None => ciphers.push(entry.clone()),
            }
        }
        Ok(entry)
    }

    /// Create a new cipher. Returns the created entry.
    pub async fn create_cipher(&self, input: CipherInput) -> Result<CipherEntry> {
        let _write_guard = self.write_lock.lock().await;
        let client = self.write_client()?;
        // Bitwarden wraps a fresh per-cipher key with the account key and
        // encrypts the item fields with that item key.
        let item_keys = crate::crypto::generate_symmetric_key()?;
        let mut body = self.build_create_body(&input, &item_keys)?;
        body["key"] = serde_json::Value::String(crate::crypto::encrypt_symmetric_key(
            &item_keys,
            self.crypto_keys.enc_key_bytes(),
            self.crypto_keys.mac_key_bytes(),
        )?);
        // Inject folderId if a folder was requested.
        if let Some(ref folder_name) = input.folder {
            let fid = self.ensure_folder_id(folder_name).await?;
            body["folderId"] = serde_json::Value::String(fid);
        }
        self.localize_outgoing(&mut body);
        let created = self
            .authenticated(|access_token| async move {
                crate::api_write::create_cipher(&client, &self.server_url, &access_token, &body)
                    .await
            })
            .await
            .context("failed to create cipher")?;
        self.refresh_after_write(created).await
    }

    /// Edit an existing cipher. `None` on every field means "unchanged"; the
    /// `Option<Option<T>>` shape lets a caller explicitly clear a field by
    /// passing `Some(None)`.
    pub async fn edit_cipher(&self, cipher_id: &str, edit: CipherEdit) -> Result<CipherEntry> {
        let _write_guard = self.write_lock.lock().await;
        self.edit_cipher_inner(cipher_id, edit).await
    }

    /// Move a cipher into a folder (`Some(name)`, created if needed) or out
    /// of every folder (`None` = "No Folder"). Reuses the edit path.
    pub async fn move_cipher(
        &self,
        cipher_id: &str,
        folder: Option<String>,
    ) -> Result<CipherEntry> {
        let _write_guard = self.write_lock.lock().await;
        self.edit_cipher_inner(
            cipher_id,
            CipherEdit {
                folder: Some(folder),
                ..CipherEdit::default()
            },
        )
        .await
    }

    /// Edit implementation shared by `edit_cipher` and `move_cipher`.
    /// Callers must hold `write_lock`.
    ///
    /// PUT is a full replace, so we fetch the raw (encrypted) cipher JSON from
    /// the server and overlay only the edited fields. Type-specific data
    /// (card, identity, ssh, secure-note) passes through verbatim, which makes
    /// editing work for every cipher type — not just login/note.
    async fn edit_cipher_inner(&self, cipher_id: &str, edit: CipherEdit) -> Result<CipherEntry> {
        let client = self.write_client()?;
        let read_client = client.clone();

        // 1. Fetch the current cipher verbatim (fields still encrypted). This
        //    preserves the type discriminator and all type-specific data.
        let mut body = self
            .authenticated(|access_token| async move {
                crate::api_write::get_cipher_raw(
                    &read_client,
                    &self.server_url,
                    &access_token,
                    cipher_id,
                )
                .await
            })
            .await
            .with_context(|| format!("failed to fetch cipher '{cipher_id}' for edit"))?;

        // Normalize the server's dialect to camelCase so the overlay below can
        // read `type`/`key` and write `name`/`login`/... uniformly.
        camel_case_keys(&mut body);

        let cipher_type = body.get("type").and_then(|v| v.as_u64()).unwrap_or(1) as u8;

        // Re-encrypt edited fields with the cipher's own key when it has one;
        // otherwise use the account key. A corrupt/unwrappable key is an
        // explicit error rather than a silent wrong-key write.
        let item_keys = match body.get("key").and_then(|v| v.as_str()) {
            Some(encrypted) => Some(
                unwrap_cipher_key(&self.crypto_keys, encrypted)
                    .with_context(|| format!("failed to unwrap cipher key for '{cipher_id}'"))?,
            ),
            None => None,
        };
        let keys = item_keys.as_ref().unwrap_or(&self.crypto_keys);

        // 2. Overlay plaintext edits, re-encrypting only changed values.
        //    Name: Some(name) = set, None = keep.
        if let Some(name) = edit.name.as_deref() {
            body["name"] = serde_json::Value::String(encrypt_str_with(keys, name)?);
        }

        //    Notes: Some(Some) = set, Some(None) = clear, None = keep.
        match &edit.notes {
            Some(Some(notes)) => {
                body["notes"] = serde_json::Value::String(encrypt_str_with(keys, notes)?);
            }
            Some(None) => {
                body["notes"] = serde_json::Value::Null;
            }
            None => {}
        }

        //    Folder: Some(Some(name)) = move (auto-create), Some(None) = clear,
        //    None = keep. folderId is plaintext on the wire (not encrypted).
        //    The "No Folder" sentinel normalizes to "clear" so the name is
        //    never treated as a literal folder to create.
        match &edit.folder {
            Some(Some(name)) if name == NO_FOLDER => {
                body["folderId"] = serde_json::Value::Null;
            }
            Some(Some(name)) => {
                let fid = self.ensure_folder_id(name).await?;
                body["folderId"] = serde_json::Value::String(fid);
            }
            Some(None) => {
                body["folderId"] = serde_json::Value::Null;
            }
            None => {}
        }

        //    Login-only fields apply to login ciphers only; for other types
        //    there is no `login` object to edit, so they are ignored.
        if cipher_type == 1 {
            for (key, value) in [
                ("username", &edit.username),
                ("password", &edit.password),
                ("totp", &edit.totp),
            ] {
                match value {
                    Some(Some(v)) => {
                        body["login"][key] = serde_json::Value::String(encrypt_str_with(keys, v)?);
                    }
                    Some(None) => {
                        body["login"][key] = serde_json::Value::Null;
                    }
                    None => {}
                }
            }
            match &edit.uri {
                Some(Some(uri)) => {
                    let enc_uri = encrypt_str_with(keys, uri)?;
                    body["login"]["uris"] = serde_json::json!([{ "uri": enc_uri, "match": null }]);
                }
                Some(None) => {
                    body["login"]["uris"] = serde_json::Value::Null;
                }
                None => {}
            }
        }

        //    Custom fields: Some = replace the whole list, None = keep.
        if let Some(fields) = &edit.fields {
            body["fields"] = serde_json::Value::Array(encrypt_fields(fields, keys)?);
        }

        // 3. Full-replace PUT with the merged body, in the server's dialect.
        self.localize_outgoing(&mut body);
        let updated = self
            .authenticated(|access_token| async move {
                crate::api_write::edit_cipher(
                    &client,
                    &self.server_url,
                    &access_token,
                    cipher_id,
                    &body,
                )
                .await
            })
            .await
            .context("failed to edit cipher")?;
        self.refresh_after_write(updated).await
    }

    /// Soft-delete a cipher (reversible via [`Self::restore_cipher`]).
    pub async fn soft_delete_cipher(&self, cipher_id: &str) -> Result<CipherEntry> {
        let _write_guard = self.write_lock.lock().await;
        let client = self.write_client()?;
        // The /delete endpoint expects the current cipher body (type + name).
        let current = self.get_cipher(cipher_id).await?;
        let mut body = serde_json::json!({
        "type": cipher_type_u8(&current.cipher_type),
            "name": self.encrypt_str(&current.name)?,
        });
        self.localize_outgoing(&mut body);
        let updated = self
            .authenticated(|access_token| async move {
                crate::api_write::soft_delete_cipher(
                    &client,
                    &self.server_url,
                    &access_token,
                    cipher_id,
                    &body,
                )
                .await
            })
            .await
            .context("failed to soft-delete cipher")?;
        // refresh_after_write drops the cipher from the active cache because the
        // server returns it with a deletedDate.
        self.refresh_after_write(updated).await
    }

    /// Restore a soft-deleted cipher.
    pub async fn restore_cipher(&self, cipher_id: &str) -> Result<CipherEntry> {
        let _write_guard = self.write_lock.lock().await;
        let client = self.write_client()?;
        let current = self.get_cipher(cipher_id).await.ok();
        let mut body = match current {
            Some(c) => serde_json::json!({
            "type": cipher_type_u8(&c.cipher_type),
                "name": self.encrypt_str(&c.name)?,
            }),
            None => serde_json::json!({}),
        };
        self.localize_outgoing(&mut body);
        let updated = self
            .authenticated(|access_token| async move {
                crate::api_write::restore_cipher(
                    &client,
                    &self.server_url,
                    &access_token,
                    cipher_id,
                    &body,
                )
                .await
            })
            .await
            .context("failed to restore cipher")?;
        self.refresh_after_write(updated).await
    }

    /// Hard-delete a cipher (permanent). Returns `Ok(())`.
    pub async fn delete_cipher(&self, cipher_id: &str) -> Result<()> {
        let _write_guard = self.write_lock.lock().await;
        let client = self.write_client()?;
        self.authenticated(|access_token| async move {
            crate::api_write::delete_cipher(&client, &self.server_url, &access_token, cipher_id)
                .await
        })
        .await
        .context("failed to hard-delete cipher")?;
        let mut ciphers = self.ciphers.write().await;
        ciphers.retain(|c| c.id != cipher_id);
        Ok(())
    }

    /// Create a new folder. Returns the decrypted `FolderEntry`.
    pub async fn create_folder(&self, name: &str) -> Result<FolderEntry> {
        let _write_guard = self.write_lock.lock().await;
        let enc_name = self.encrypt_str(name)?;
        let client = self.write_client()?;
        let mut body = serde_json::json!({ "name": enc_name });
        self.localize_outgoing(&mut body);
        let created = self
            .authenticated(|access_token| async move {
                crate::api_write::create_folder(&client, &self.server_url, &access_token, &body)
                    .await
            })
            .await
            .context("failed to create folder")?;

        let folder_id = created
            .get("id")
            .or_else(|| created.get("Id"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("folder create response missing id"))?
            .to_string();
        let decrypted_name =
            decrypt_str(&self.crypto_keys, &enc_name).unwrap_or_else(|| name.to_string());
        let entry = FolderEntry {
            id: folder_id.clone(),
            name: decrypted_name,
        };
        let mut folders = self.folders.write().await;
        folders.push(entry.clone());
        Ok(entry)
    }

    /// Rename a folder. `name` is the current name (resolved to id). Returns
    /// the updated `FolderEntry`.
    pub async fn edit_folder(&self, name: &str, new_name: &str) -> Result<FolderEntry> {
        let _write_guard = self.write_lock.lock().await;
        let folder_id = self
            .folder_id_for_name(name)
            .ok_or_else(|| anyhow::anyhow!("folder not found: {}", name))?;
        let enc_name = self.encrypt_str(new_name)?;
        let client = self.write_client()?;
        let request_folder_id = folder_id.clone();
        let mut body = serde_json::json!({ "name": enc_name });
        self.localize_outgoing(&mut body);
        let _updated = self
            .authenticated(|access_token| async move {
                crate::api_write::rename_folder(
                    &client,
                    &self.server_url,
                    &access_token,
                    &request_folder_id,
                    &body,
                )
                .await
            })
            .await
            .context("failed to rename folder")?;

        let decrypted_name =
            decrypt_str(&self.crypto_keys, &enc_name).unwrap_or_else(|| new_name.to_string());
        let entry = FolderEntry {
            id: folder_id.clone(),
            name: decrypted_name.clone(),
        };
        let mut folders = self.folders.write().await;
        if let Some(f) = folders.iter_mut().find(|f| f.id == folder_id) {
            f.name = decrypted_name;
        }
        Ok(entry)
    }

    /// Delete a folder by name. The server moves its entries to "No Folder".
    /// Entries are never auto-deleted.
    pub async fn delete_folder(&self, name: &str) -> Result<()> {
        let _write_guard = self.write_lock.lock().await;
        let folder_id = self
            .folder_id_for_name(name)
            .ok_or_else(|| anyhow::anyhow!("folder not found: {}", name))?;
        let client = self.write_client()?;
        let request_folder_id = folder_id.clone();
        self.authenticated(|access_token| async move {
            crate::api_write::delete_folder(
                &client,
                &self.server_url,
                &access_token,
                &request_folder_id,
            )
            .await
        })
        .await
        .context("failed to delete folder")?;
        let mut folders = self.folders.write().await;
        folders.retain(|f| f.id != folder_id);
        Ok(())
    }
}

/// Log in to Vaultwarden, retrying when the server rate-limits the request.
///
/// The server limits `/identity/connect/token` per client IP (a burst of 10
/// requests per 60 seconds by default). Agent runtimes that start one MCP
/// server per profile can exhaust that budget, so a rate-limited login is
/// retried with a jittered back-off instead of failing the server start.
async fn login_with_retry(
    api: &ApiClient,
    client_id: &str,
    client_secret: &str,
) -> Result<TokenResponse> {
    let mut attempt = 0usize;
    loop {
        match api.login(client_id, client_secret).await {
            Ok(token) => {
                if attempt > 0 {
                    tracing::info!("vaultwarden login succeeded after {attempt} retr(ies)");
                }
                return Ok(token);
            }
            Err(error) => {
                let retryable = is_rate_limited(&error) || is_transient_transport_error(&error);
                if !retryable || attempt >= LOGIN_RETRY_DELAYS.len() {
                    return Err(error);
                }
                let delay = LOGIN_RETRY_DELAYS[attempt] + jitter();
                tracing::warn!(
                    "vaultwarden login attempt {} rejected ({}); retrying in {delay:?}",
                    attempt + 1,
                    error_chain_summary(&error),
                );
                tokio::time::sleep(delay).await;
                attempt += 1;
            }
        }
    }
}

/// Detect a rate-limited login response.
///
/// `vaultwarden-cli` formats a failed request as `{prefix} failed ({status}):
/// {body}`, and Vaultwarden answers `429 Too many login requests`.
fn is_rate_limited(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        let message = cause.to_string();
        message.contains("(429") || message.contains("Too many login requests")
    })
}

/// Detect a transient transport failure worth retrying.
fn is_transient_transport_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        let message = cause.to_string();
        message.contains("Failed to send login request")
            || message.contains("timed out")
            || message.contains("connection reset")
            || message.contains("connection closed")
            || message.contains("broken pipe")
    })
}

/// Random jitter added to every retry delay.
fn jitter() -> Duration {
    Duration::from_millis(rand::random_range(0..500u64))
}

/// First line of an error chain, for concise log messages.
fn error_chain_summary(error: &anyhow::Error) -> String {
    error
        .chain()
        .map(|cause| cause.to_string())
        .collect::<Vec<_>>()
        .join(": ")
}

#[cfg(test)]
mod key_case_tests {
    use super::{camel_case_keys, pascal_case_keys};
    use serde_json::json;

    #[test]
    fn pascal_and_camel_round_trip_nested_keys() {
        let original = json!({
            "type": 1,
            "name": "2.ciphertext|value",
            "folderId": null,
            "login": {
                "username": "2.u",
                "uris": [{ "uri": "2.x", "match": null }],
            },
            "fields": [{ "name": "2.f", "value": "2.v", "type": 0 }],
        });
        let mut pascal = original.clone();
        pascal_case_keys(&mut pascal);
        assert_eq!(pascal["Type"], 1);
        assert_eq!(pascal["FolderId"], json!(null));
        assert_eq!(pascal["Login"]["Username"], "2.u");
        assert_eq!(pascal["Login"]["Uris"][0]["Uri"], "2.x");
        assert_eq!(pascal["Login"]["Uris"][0]["Match"], json!(null));
        assert_eq!(pascal["Fields"][0]["Name"], "2.f");
        // Values (ciphertext) are never rewritten.
        assert_eq!(pascal["Name"], "2.ciphertext|value");
        let mut back = pascal;
        camel_case_keys(&mut back);
        assert_eq!(back, original);
    }

    #[test]
    fn camel_case_keys_normalizes_a_legacy_payload() {
        let mut legacy = json!({
            "Type": 3,
            "Key": "2.wrapped",
            "Card": { "Brand": "2.b" },
        });
        camel_case_keys(&mut legacy);
        assert_eq!(legacy["type"], 3);
        assert_eq!(legacy["key"], "2.wrapped");
        assert_eq!(legacy["card"]["brand"], "2.b");
    }
}
