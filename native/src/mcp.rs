//! Vaultwarden MCP server — ServerHandler implementation.
//!
//! Implements the MCP server protocol via `rmcp`, exposing vault search,
//! read, sync, and account listing as tools. The highest negotiated protocol
//! revision is 2025-11-25 (see [`SUPPORTED_PROTOCOL_VERSIONS`]); the
//! 2026-07-28 schema is not implemented.

use std::sync::Arc;

use anyhow::Result;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler, model::*, service::RequestContext};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::{
    CipherEdit, CipherEntry, CipherInput, NO_FOLDER, VaultwardenSession,
    session_cache::SessionCacheOptions,
};

/// Protocol revisions whose wire schema this server implements end to end.
///
/// 2026-07-28 is deliberately absent: it makes `cacheScope`/`ttlMs` required
/// on `tools/list` results and adds `discover`, neither of which this handler
/// implements. Advertising or echoing it makes strict clients (e.g. Hermes)
/// reject `tools/list`. Keep this list and `get_info`'s fallback in sync.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[ProtocolVersion] = &[
    ProtocolVersion::V_2024_11_05,
    ProtocolVersion::V_2025_03_26,
    ProtocolVersion::V_2025_06_18,
    ProtocolVersion::V_2025_11_25,
];

/// Account configuration for connecting to a Vaultwarden instance.
#[derive(Debug, Clone)]
pub struct AccountConfig {
    pub server: String,
    pub client_id: String,
    pub client_secret: String,
    pub password: String,
    pub label: String,
    pub allow_http: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SearchParams {
    query: String,
    account: Option<String>,
    /// Folder name to restrict the search to. `"No Folder"` matches entries
    /// in no folder; omit to search every folder.
    folder: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct GetCipherParams {
    cipher_id: String,
    account: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SyncParams {
    account: Option<String>,
}

/// Params for cipher-create / write tools. `account` selects the session.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct CreateCipherParams {
    #[serde(flatten)]
    pub input: CipherInput,
    pub account: String,
}

/// Params for edit. `input` is the partial overlay (None = unchanged).
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct EditCipherParams {
    pub cipher_id: String,
    pub account: String,
    #[serde(flatten)]
    pub input: CipherEdit,
}

/// Params for delete / soft-delete / restore.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct CipherIdParams {
    pub cipher_id: String,
    pub account: String,
}

// ── Folder tool params ────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ListFoldersParams {
    account: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct GetFolderIdParams {
    account: String,
    name: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct CreateFolderParams {
    account: String,
    name: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct EditFolderParams {
    account: String,
    name: String,
    new_name: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct DeleteFolderParams {
    account: String,
    name: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ListFolderContentParams {
    /// Restrict to one account; omit to list every account (results carry
    /// the source account label).
    account: Option<String>,
    /// Folder name to list. `null` / `"No Folder"` lists entries in no folder.
    folder: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct MoveCipherParams {
    account: String,
    cipher_id: String,
    /// Target folder name; `null` moves the entry to "No Folder". A missing
    /// folder is created automatically.
    folder: Option<String>,
}

/// Generate JSON schema for a type implementing JsonSchema as JsonObject.
fn schema_for<T: schemars::JsonSchema>() -> Arc<JsonObject> {
    let schema = serde_json::to_value(schemars::schema_for!(T)).unwrap_or_default();
    let map = match schema {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    Arc::new(map)
}

#[derive(Clone)]
pub struct VaultwardenMcpServer {
    /// Read-locked by every tool call (so calls run concurrently) and
    /// write-locked only when an account recovers (see `ensure_available`).
    sessions: Arc<tokio::sync::RwLock<Vec<(String, VaultwardenSession)>>>,
    /// Accounts that failed to initialize at startup; retried lazily on the
    /// next tool call that names them.
    failed_accounts: Arc<tokio::sync::Mutex<Vec<FailedAccount>>>,
    /// Cache options used when recovering a failed account.
    cache: SessionCacheOptions,
    tools: Vec<Tool>,
}

/// An account that could not be initialized (startup) or recovered.
struct FailedAccount {
    config: AccountConfig,
    error: String,
}

impl VaultwardenMcpServer {
    pub async fn new(configs: Vec<AccountConfig>) -> Result<Self, McpError> {
        Self::with_cache(configs, SessionCacheOptions::disabled()).await
    }

    pub async fn with_cache(
        configs: Vec<AccountConfig>,
        cache: SessionCacheOptions,
    ) -> Result<Self, McpError> {
        // Fail-soft startup: one broken account must not take down the whole
        // server. Failed accounts stay listed (and visible via list_accounts)
        // and are retried lazily on the next tool call that names them.
        let mut sessions = Vec::with_capacity(configs.len());
        let mut failed = Vec::new();
        for config in configs {
            match VaultwardenSession::new_with_cache(
                &config.server,
                &config.client_id,
                &config.client_secret,
                &config.password,
                config.allow_http,
                &config.label,
                cache.clone(),
            )
            .await
            {
                Ok(session) => sessions.push((config.label, session)),
                Err(e) => {
                    tracing::warn!(
                        "account '{}' failed to initialize and will be retried on use: {e:#}",
                        config.label
                    );
                    failed.push(FailedAccount {
                        config,
                        error: format!("{e:#}"),
                    });
                }
            }
        }
        if sessions.is_empty() && !failed.is_empty() {
            let summary = failed
                .iter()
                .map(|f| format!("{}: {}", f.config.label, f.error))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(McpError::invalid_request(
                format!("all accounts failed to initialize: {summary}"),
                None,
            ));
        }

        let tools = vec![
            Tool::new(
                "search",
                "Search vault entries by name, URI, username, or cipher id (case-insensitive). Every result includes the source 'account' and its 'folder'. Optional 'folder' restricts the search to one folder; pass \"No Folder\" for unfiled entries.",
                schema_for::<SearchParams>(),
            ),
            Tool::new(
                "get_cipher",
                "Get full decrypted contents of a specific vault entry by cipher ID.",
                schema_for::<GetCipherParams>(),
            ),
            Tool::new(
                "sync",
                "Synchronize vault with server and get summary (email, cipher count).",
                schema_for::<SyncParams>(),
            ),
            Tool::new(
                "list_accounts",
                "List all configured vaultwarden accounts.",
                Arc::new(Map::from_iter([
                    ("type".to_string(), Value::String("object".to_string())),
                    ("properties".to_string(), Value::Object(Map::new())),
                ])),
            ),
            Tool::new(
                "create_cipher",
                "Create a new vault entry (login or secure note). Returns the created entry.",
                schema_for::<CreateCipherParams>(),
            ),
            Tool::new(
                "edit_cipher",
                "Edit an existing vault entry. Works on all cipher types (login, note, card, identity, ssh). Every field is optional; omit a field to leave it unchanged, or pass null to clear it. cipher_type cannot change. Username/password/uri/totp only apply to login entries.",
                schema_for::<EditCipherParams>(),
            ),
            Tool::new(
                "soft_delete_cipher",
                "Move a vault entry to the trash (reversible via restore_cipher).",
                schema_for::<CipherIdParams>(),
            ),
            Tool::new(
                "delete_cipher",
                "Permanently delete a vault entry. This cannot be undone.",
                schema_for::<CipherIdParams>(),
            ),
            Tool::new(
                "restore_cipher",
                "Restore a soft-deleted (trashed) vault entry.",
                schema_for::<CipherIdParams>(),
            ),
            Tool::new(
                "move_cipher",
                "Move a vault entry into a folder, or to \"No Folder\" (folder: null). A missing folder is created automatically. Use this to re-organize entries.",
                schema_for::<MoveCipherParams>(),
            ),
            Tool::new(
                "list_folders",
                "List all folders with their decrypted names.",
                schema_for::<ListFoldersParams>(),
            ),
            Tool::new(
                "list_folder_content",
                "List the entries inside one folder (or \"No Folder\" via folder: null) as a summary (id, name, username, uri, folder) without full secrets.",
                schema_for::<ListFolderContentParams>(),
            ),
            Tool::new(
                "get_folder_id",
                "Resolve a folder name to its id. Errors if the folder doesn't exist.",
                schema_for::<GetFolderIdParams>(),
            ),
            Tool::new(
                "create_folder",
                "Create a new folder with the given name.",
                schema_for::<CreateFolderParams>(),
            ),
            Tool::new(
                "edit_folder",
                "Rename a folder. Takes the current name and a new name.",
                schema_for::<EditFolderParams>(),
            ),
            Tool::new(
                "delete_folder",
                "Delete a folder by name. The server moves its entries to 'No Folder'; entries are never auto-deleted.",
                schema_for::<DeleteFolderParams>(),
            ),
        ];

        Ok(Self {
            sessions: Arc::new(tokio::sync::RwLock::new(sessions)),
            failed_accounts: Arc::new(tokio::sync::Mutex::new(failed)),
            cache,
            tools,
        })
    }

    pub async fn sessions_count(&self) -> usize {
        self.sessions.read().await.len()
    }

    /// Make sure an explicitly named account is usable, lazily retrying an
    /// account that failed at startup. Errors list the available labels.
    ///
    /// Lock order is always sessions → failed_accounts, and no guard is held
    /// across the recovery login. `account_not_found_message` locks both, so
    /// the failed-accounts guard must be released before it is called —
    /// tokio's mutex is not reentrant.
    async fn ensure_available(&self, label: &str) -> Result<(), McpError> {
        if self.sessions.read().await.iter().any(|(l, _)| l == label) {
            return Ok(());
        }
        let mut failed = self.failed_accounts.lock().await;
        let Some(pos) = failed.iter().position(|f| f.config.label == label) else {
            drop(failed);
            return Err(McpError::invalid_params(
                self.account_not_found_message(label).await,
                None,
            ));
        };
        let failed_entry = failed.remove(pos);
        drop(failed);

        tracing::info!("attempting to recover account '{label}'");
        match VaultwardenSession::new_with_cache(
            &failed_entry.config.server,
            &failed_entry.config.client_id,
            &failed_entry.config.client_secret,
            &failed_entry.config.password,
            failed_entry.config.allow_http,
            &failed_entry.config.label,
            self.cache.clone(),
        )
        .await
        {
            Ok(session) => {
                tracing::info!("account '{label}' recovered");
                self.sessions
                    .write()
                    .await
                    .push((label.to_string(), session));
                Ok(())
            }
            Err(e) => {
                let error = format!("{e:#}");
                tracing::warn!("account '{label}' recovery failed: {error}");
                self.failed_accounts.lock().await.push(FailedAccount {
                    config: failed_entry.config,
                    error,
                });
                Err(McpError::internal_error(
                    format!("account '{label}' is unavailable: {e:#}"),
                    None,
                ))
            }
        }
    }

    /// Resolve an optional account filter from a fan-out tool: a named
    /// account must be usable — an account that failed at startup is retried
    /// here — and an unknown label fails with the list of available ones.
    /// Without a filter, nothing is validated (fan-out over live sessions).
    async fn ensure_account_filter(&self, account: &Option<String>) -> Result<(), McpError> {
        match account {
            Some(label) => self.ensure_available(label).await,
            None => Ok(()),
        }
    }

    /// Build a fan-out tool response: the JSON payload first, plus — when
    /// some accounts are unavailable — a warning block, so an agent never
    /// reads a silently partial result as "the entry does not exist".
    async fn fanout_response(&self, payload: String) -> Result<CallToolResponse, McpError> {
        let mut content = vec![ContentBlock::text(payload)];
        let failed = self.failed_accounts.lock().await;
        if !failed.is_empty() {
            let unavailable = failed
                .iter()
                .map(|f| format!("'{}' ({})", f.config.label, f.error))
                .collect::<Vec<_>>()
                .join("; ");
            content.push(ContentBlock::text(format!(
                "WARNING: incomplete results — these accounts were NOT searched because they are \
                 unavailable: {unavailable}. Call the tool again with 'account' set to one of them \
                 to retry its login, or check list_accounts."
            )));
        }
        drop(failed);
        Ok(CallToolResult::success(content).into())
    }

    /// Error message for an unknown account, naming every known label.
    async fn account_not_found_message(&self, label: &str) -> String {
        let known_sessions = self.sessions.read().await;
        let known_failed = self.failed_accounts.lock().await;
        let available = known_sessions
            .iter()
            .map(|(l, _)| l.as_str())
            .chain(known_failed.iter().map(|f| f.config.label.as_str()))
            .collect::<Vec<_>>();
        format!(
            "account '{label}' not found (available: {})",
            available.join(", ")
        )
    }
}

impl ServerHandler for VaultwardenMcpServer {
    fn get_info(&self) -> ServerInfo {
        ServerInfo::new(
            ServerCapabilities::builder().enable_tools().build(),
        )
        .with_server_info(Implementation::new("vaultwarden-mcp", env!("CARGO_PKG_VERSION")))
        // Highest protocol revision this server actually implements. Do NOT
        // advertise V_2026_07_28: that schema requires `cacheScope`/`ttlMs`
        // on every tools/list result (and `discover` support), which this
        // handler does not emit — clients that negotiate it reject our
        // responses. See SUPPORTED_PROTOCOL_VERSIONS below.
        .with_protocol_version(ProtocolVersion::V_2025_11_25)
        .with_instructions(
            "MCP server for Vaultwarden. Read tools: search, get_cipher, sync, list_accounts, list_folders, list_folder_content, get_folder_id. Write tools: create_cipher, edit_cipher, move_cipher, soft_delete_cipher, delete_cipher, restore_cipher, create_folder, edit_folder, delete_folder. Search results carry the source account; use move_cipher to re-organize entries between folders."
        )
    }

    /// Protocol versions whose wire schema this server implements end to end
    /// (initialize + tools/list + tools/call). Bounds initialize negotiation:
    /// a client offering anything newer (2026-07-28) gets our fallback
    /// version instead of an echo it cannot validate.
    fn supported_protocol_versions(&self) -> std::borrow::Cow<'static, [ProtocolVersion]> {
        std::borrow::Cow::Borrowed(SUPPORTED_PROTOCOL_VERSIONS)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult {
            tools: self.tools.clone(),
            next_cursor: None,
            meta: None,
            ..Default::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let args = request.arguments.unwrap_or_default();
        self.dispatch_tool(&request.name, serde_json::Value::Object(args))
            .await
    }
}

impl VaultwardenMcpServer {
    /// Testable seam for tool dispatch: `call_tool` delegates here, so the
    /// routing and safety logic can be exercised without a live rmcp session.
    pub async fn dispatch_tool(
        &self,
        name: &str,
        args_value: serde_json::Value,
    ) -> Result<CallToolResponse, McpError> {
        match name {
            "search" => {
                let params: SearchParams = serde_json::from_value(args_value)
                    .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
                self.ensure_account_filter(&params.account).await?;
                let guard = self.sessions.read().await;
                let mut results = Vec::new();
                for (label, session) in guard.iter() {
                    if let Some(ref a) = params.account
                        && a != label
                    {
                        continue;
                    }
                    let entries = session
                        .search_filtered(Some(&params.query), params.folder.as_deref())
                        .await
                        .map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
                    for entry in &entries {
                        results.push(search_entry_view(label, entry));
                    }
                }
                drop(guard);
                self.fanout_response(
                    serde_json::to_string_pretty(&results).unwrap_or_else(|_| "[]".into()),
                )
                .await
            }

            "get_cipher" => {
                let params: GetCipherParams = serde_json::from_value(args_value)
                    .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
                self.ensure_available(&params.account).await?;
                let guard = self.sessions.read().await;
                let session = find_session(&guard, &params.account)?;
                let entry = match session.get_cipher(&params.cipher_id).await {
                    Ok(entry) => entry,
                    Err(error) => {
                        // Recovery hint: if the cipher lives in another
                        // account, say so instead of leaving the agent to
                        // guess ("entry not found" confusion).
                        let mut message = format!("{error:#}");
                        for (label, other) in guard.iter() {
                            if label != &params.account && other.has_cipher(&params.cipher_id).await
                            {
                                message.push_str(&format!(
                                    "; found in account '{label}' — retry with that account"
                                ));
                                break;
                            }
                        }
                        return Err(McpError::invalid_params(message, None));
                    }
                };
                drop(guard);
                let mut value = serde_json::to_value(&entry)
                    .unwrap_or_else(|_| serde_json::json!({"id": entry.id}));
                value["account"] = Value::String(params.account.clone());
                Ok(CallToolResult::success(vec![ContentBlock::text(
                    serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".into()),
                )])
                .into())
            }

            "sync" => {
                let params: SyncParams = serde_json::from_value(args_value)
                    .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
                self.ensure_account_filter(&params.account).await?;
                let guard = self.sessions.read().await;
                let mut summaries = Vec::new();
                for (label, session) in guard.iter() {
                    if let Some(ref a) = params.account
                        && a != label
                    {
                        continue;
                    }
                    let summary = session
                        .sync()
                        .await
                        .map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
                    summaries.push(serde_json::json!({
                        "account": label,
                        "email": summary.email,
                        "cipher_count": summary.cipher_count,
                    }));
                }
                drop(guard);
                self.fanout_response(
                    serde_json::to_string_pretty(&summaries).unwrap_or_else(|_| "[]".into()),
                )
                .await
            }

            "list_accounts" => {
                let guard = self.sessions.read().await;
                let failed = self.failed_accounts.lock().await;
                let mut accounts: Vec<Value> = guard
                    .iter()
                    .map(|(label, session)| {
                        serde_json::json!({
                            "label": label,
                            "server": session.server_url(),
                            "email": session.email(),
                            "status": "ok",
                        })
                    })
                    .collect();
                for f in failed.iter() {
                    accounts.push(serde_json::json!({
                        "label": f.config.label,
                        "server": f.config.server,
                        "email": Value::Null,
                        "status": "failed",
                        "error": f.error,
                    }));
                }
                drop(failed);
                drop(guard);
                Ok(CallToolResult::success(vec![ContentBlock::text(
                    serde_json::to_string_pretty(&accounts).unwrap_or_else(|_| "[]".into()),
                )])
                .into())
            }

            "create_cipher" => {
                let params: CreateCipherParams = serde_json::from_value(args_value)
                    .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
                self.ensure_available(&params.account).await?;
                let guard = self.sessions.read().await;
                let session = find_session(&guard, &params.account)?;
                let entry = session
                    .create_cipher(params.input)
                    .await
                    .map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
                drop(guard);
                Ok(CallToolResult::success(vec![ContentBlock::text(
                    serde_json::to_string_pretty(&entry).unwrap_or_else(|_| "{}".into()),
                )])
                .into())
            }

            "edit_cipher" => {
                let params: EditCipherParams = serde_json::from_value(args_value)
                    .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
                self.ensure_available(&params.account).await?;
                let guard = self.sessions.read().await;
                let session = find_session(&guard, &params.account)?;
                let entry = session
                    .edit_cipher(&params.cipher_id, params.input)
                    .await
                    .map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
                drop(guard);
                Ok(CallToolResult::success(vec![ContentBlock::text(
                    serde_json::to_string_pretty(&entry).unwrap_or_else(|_| "{}".into()),
                )])
                .into())
            }

            "soft_delete_cipher" => {
                let params: CipherIdParams = serde_json::from_value(args_value)
                    .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
                self.ensure_available(&params.account).await?;
                let guard = self.sessions.read().await;
                let session = find_session(&guard, &params.account)?;
                let entry = session
                    .soft_delete_cipher(&params.cipher_id)
                    .await
                    .map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
                drop(guard);
                Ok(CallToolResult::success(vec![ContentBlock::text(
                    serde_json::to_string_pretty(&entry).unwrap_or_else(|_| "{}".into()),
                )])
                .into())
            }

            "delete_cipher" => {
                let params: CipherIdParams = serde_json::from_value(args_value)
                    .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
                self.ensure_available(&params.account).await?;
                let guard = self.sessions.read().await;
                let session = find_session(&guard, &params.account)?;
                session
                    .delete_cipher(&params.cipher_id)
                    .await
                    .map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
                drop(guard);
                let msg = serde_json::json!({"cipher_id": params.cipher_id, "deleted": true});
                Ok(CallToolResult::success(vec![ContentBlock::text(
                    serde_json::to_string_pretty(&msg).unwrap_or_else(|_| "{}".into()),
                )])
                .into())
            }

            "restore_cipher" => {
                let params: CipherIdParams = serde_json::from_value(args_value)
                    .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
                self.ensure_available(&params.account).await?;
                let guard = self.sessions.read().await;
                let session = find_session(&guard, &params.account)?;
                let entry = session
                    .restore_cipher(&params.cipher_id)
                    .await
                    .map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
                drop(guard);
                Ok(CallToolResult::success(vec![ContentBlock::text(
                    serde_json::to_string_pretty(&entry).unwrap_or_else(|_| "{}".into()),
                )])
                .into())
            }

            "list_folders" => {
                let params: ListFoldersParams = serde_json::from_value(args_value)
                    .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
                self.ensure_account_filter(&params.account).await?;
                let guard = self.sessions.read().await;
                let mut results = Vec::new();
                for (label, session) in guard.iter() {
                    if let Some(ref a) = params.account
                        && a != label
                    {
                        continue;
                    }
                    for folder in session.list_folders() {
                        results.push(serde_json::json!({
                            "account": label,
                            "id": folder.id,
                            "name": folder.name,
                        }));
                    }
                }
                drop(guard);
                self.fanout_response(
                    serde_json::to_string_pretty(&results).unwrap_or_else(|_| "[]".into()),
                )
                .await
            }

            "list_folder_content" => {
                let params: ListFolderContentParams = serde_json::from_value(args_value)
                    .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
                self.ensure_account_filter(&params.account).await?;
                let guard = self.sessions.read().await;
                let mut results = Vec::new();
                // `folder: null` means the "No Folder" sentinel here, not "every
                // folder" — listing everything is what `search` is for.
                let folder = Some(params.folder.as_deref().unwrap_or(NO_FOLDER));
                for (label, session) in guard.iter() {
                    if let Some(wanted) = &params.account
                        && wanted != label
                    {
                        continue;
                    }
                    // Folder resolution (incl. the "No Folder" sentinel and
                    // the unknown-folder error) lives in search_filtered.
                    let entries = session
                        .search_filtered(None, folder)
                        .await
                        .map_err(|e| McpError::invalid_params(format!("{e:#}"), None))?;
                    results.extend(
                        entries
                            .iter()
                            .map(|entry| folder_content_view(label, entry)),
                    );
                }
                drop(guard);
                self.fanout_response(
                    serde_json::to_string_pretty(&results).unwrap_or_else(|_| "[]".into()),
                )
                .await
            }

            "move_cipher" => {
                let params: MoveCipherParams = serde_json::from_value(args_value)
                    .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
                self.ensure_available(&params.account).await?;
                let guard = self.sessions.read().await;
                let session = find_session(&guard, &params.account)?;
                let entry = session
                    .move_cipher(&params.cipher_id, params.folder.clone())
                    .await
                    .map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
                drop(guard);
                let mut value = serde_json::to_value(&entry)
                    .unwrap_or_else(|_| serde_json::json!({"id": entry.id}));
                value["account"] = Value::String(params.account.clone());
                Ok(CallToolResult::success(vec![ContentBlock::text(
                    serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".into()),
                )])
                .into())
            }

            "get_folder_id" => {
                let params: GetFolderIdParams = serde_json::from_value(args_value)
                    .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
                self.ensure_available(&params.account).await?;
                let guard = self.sessions.read().await;
                let session = find_session(&guard, &params.account)?;
                let folder_id = session.folder_id_for_name(&params.name).ok_or_else(|| {
                    McpError::invalid_params(format!("folder '{}' not found", params.name), None)
                })?;
                drop(guard);
                Ok(CallToolResult::success(vec![ContentBlock::text(
                    serde_json::to_string_pretty(&serde_json::json!({
                        "folder_id": folder_id,
                        "name": params.name,
                    }))
                    .unwrap_or_else(|_| "{}".into()),
                )])
                .into())
            }

            "create_folder" => {
                let params: CreateFolderParams = serde_json::from_value(args_value)
                    .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
                self.ensure_available(&params.account).await?;
                let guard = self.sessions.read().await;
                let session = find_session(&guard, &params.account)?;
                let entry = session
                    .create_folder(&params.name)
                    .await
                    .map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
                drop(guard);
                Ok(CallToolResult::success(vec![ContentBlock::text(
                    serde_json::to_string_pretty(&entry).unwrap_or_else(|_| "{}".into()),
                )])
                .into())
            }

            "edit_folder" => {
                let params: EditFolderParams = serde_json::from_value(args_value)
                    .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
                self.ensure_available(&params.account).await?;
                let guard = self.sessions.read().await;
                let session = find_session(&guard, &params.account)?;
                let entry = session
                    .edit_folder(&params.name, &params.new_name)
                    .await
                    .map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
                drop(guard);
                Ok(CallToolResult::success(vec![ContentBlock::text(
                    serde_json::to_string_pretty(&entry).unwrap_or_else(|_| "{}".into()),
                )])
                .into())
            }

            "delete_folder" => {
                let params: DeleteFolderParams = serde_json::from_value(args_value)
                    .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
                self.ensure_available(&params.account).await?;
                let guard = self.sessions.read().await;
                let session = find_session(&guard, &params.account)?;
                session
                    .delete_folder(&params.name)
                    .await
                    .map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
                drop(guard);
                Ok(CallToolResult::success(vec![ContentBlock::text(
                    serde_json::to_string_pretty(&serde_json::json!({"deleted": true}))
                        .unwrap_or_else(|_| "{}".into()),
                )])
                .into())
            }

            name => {
                let msg = format!("unknown tool: {}", name);
                Err(McpError::invalid_params(msg, None))
            }
        }
    }
}

/// Look up a session by exact label, returning an MCP error if not found.
/// Write tools require a single explicit account (unlike read tools, which
/// can fan out across all accounts), because a write must target one vault.
fn find_session<'a>(
    sessions: &'a [(String, VaultwardenSession)],
    account: &str,
) -> Result<&'a VaultwardenSession, McpError> {
    sessions
        .iter()
        .find(|(label, _)| label == account)
        .map(|(_, s)| s)
        .ok_or_else(|| McpError::invalid_params(format!("account '{account}' not found"), None))
}

/// Projection for `search`: metadata only — the secret payload fields
/// (`password`, `notes`, `totp`, SSH material, custom fields) never leave the
/// vault through search. `password` is present as `null` to match the
/// documented tool contract.
fn search_entry_view(account: &str, entry: &CipherEntry) -> serde_json::Value {
    let mut view = serde_json::json!({
        "account": account,
        "id": entry.id,
        "type": entry.cipher_type,
        "name": entry.name,
        "username": entry.username,
        "uri": entry.uri,
        "password": Value::Null,
        "folder": entry.folder,
        "folder_id": entry.folder_id,
    });
    if let Some(error) = &entry.decryption_error {
        view["decryption_error"] = Value::String(error.clone());
    }
    view
}

/// Projection for `list_folder_content`: identity fields only — never the
/// secret payload fields (`password`, `notes`, `totp`, SSH material).
fn folder_content_view(account: &str, entry: &CipherEntry) -> serde_json::Value {
    serde_json::json!({
        "account": account,
        "id": entry.id,
        "type": entry.cipher_type,
        "name": entry.name,
        "username": entry.username,
        "uri": entry.uri,
        "folder": entry.folder,
        "folder_id": entry.folder_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `list_folder_content` is metadata-only: the projection must not leak
    /// secret payload fields.
    #[test]
    fn folder_content_view_drops_secret_fields() {
        let entry = CipherEntry {
            id: "c1".into(),
            cipher_type: "login".into(),
            name: "GitHub".into(),
            username: Some("octocat".into()),
            password: Some("hunter2".into()),
            uri: Some("https://github.com".into()),
            notes: Some("secret note".into()),
            totp: Some("JBSWY3DPEHPK3PXP".into()),
            fields: None,
            ssh_public_key: None,
            ssh_private_key: None,
            ssh_fingerprint: None,
            folder: Some("Work".into()),
            folder_id: Some("f1".into()),
            decryption_error: None,
        };
        let view = folder_content_view("Personal", &entry);
        let rendered = view.to_string();
        assert!(!rendered.contains("hunter2"));
        assert!(!rendered.contains("secret note"));
        assert!(!rendered.contains("JBSWY3DPEHPK3PXP"));
        assert!(view.get("password").is_none());
        assert!(view.get("notes").is_none());
        assert!(view.get("totp").is_none());
        assert_eq!(view["account"], "Personal");
        assert_eq!(view["id"], "c1");
        assert_eq!(view["type"], "login");
        assert_eq!(view["name"], "GitHub");
        assert_eq!(view["username"], "octocat");
        assert_eq!(view["folder"], "Work");
        assert_eq!(view["folder_id"], "f1");
    }

    /// `search` results are metadata-only: the projection replaces the
    /// password with `null` and drops notes/totp/SSH/custom fields, while
    /// attributing the source account.
    #[test]
    fn search_view_redacts_secrets_and_attributes_the_account() {
        let entry = CipherEntry {
            id: "c2".into(),
            cipher_type: "login".into(),
            name: "GitLab".into(),
            username: Some("gl".into()),
            password: Some("hunter2".into()),
            uri: Some("https://gitlab.com".into()),
            notes: Some("secret note".into()),
            totp: Some("JBSWY3DPEHPK3PXP".into()),
            fields: None,
            ssh_public_key: None,
            ssh_private_key: None,
            ssh_fingerprint: None,
            folder: None,
            folder_id: None,
            decryption_error: Some("failed to decrypt name".into()),
        };
        let view = search_entry_view("Work", &entry);
        let rendered = view.to_string();
        assert!(!rendered.contains("hunter2"));
        assert!(!rendered.contains("secret note"));
        assert!(!rendered.contains("JBSWY3DPEHPK3PXP"));
        assert_eq!(view["password"], Value::Null);
        assert!(view.get("notes").is_none());
        assert!(view.get("totp").is_none());
        assert_eq!(view["account"], "Work");
        assert_eq!(view["name"], "GitLab");
        assert_eq!(view["decryption_error"], "failed to decrypt name");
    }

    /// A server with no live session and one account that failed to
    /// initialize — enough to exercise the filter/attribution logic offline
    /// (a real session needs a server, which `integration_mock.rs` covers).
    fn server_with_failed_account(label: &str) -> VaultwardenMcpServer {
        VaultwardenMcpServer {
            sessions: Arc::new(tokio::sync::RwLock::new(Vec::new())),
            failed_accounts: Arc::new(tokio::sync::Mutex::new(vec![FailedAccount {
                config: AccountConfig {
                    label: label.into(),
                    server: "https://vault.example.com".into(),
                    client_id: "cid".into(),
                    client_secret: "csec".into(),
                    password: "pw".into(),
                    allow_http: false,
                },
                error: "login failed (503)".into(),
            }])),
            cache: SessionCacheOptions::disabled(),
            tools: Vec::new(),
        }
    }

    /// Unknown account filters fail with the list of available labels — failed
    /// accounts included — so an agent can self-correct instead of guessing.
    #[tokio::test]
    async fn account_filter_error_lists_available_labels() {
        let server = server_with_failed_account("Personal");
        let error = server
            .dispatch_tool(
                "search",
                serde_json::json!({"query": "x", "account": "Bogus"}),
            )
            .await
            .expect_err("bogus account filter must fail");
        let message = error.to_string();
        assert!(message.contains("Bogus"), "{message}");
        assert!(message.contains("Personal"), "{message}");
    }

    /// An unfiltered fan-out over a server with an unavailable account must
    /// say so, instead of returning a silently incomplete result set that an
    /// agent would read as "the entry does not exist".
    #[tokio::test]
    async fn unfiltered_fanout_warns_about_unavailable_accounts() {
        let server = server_with_failed_account("Personal");
        let response = server
            .dispatch_tool("search", serde_json::json!({"query": "x"}))
            .await
            .expect("fan-out search");
        let CallToolResponse::Complete(result) = response else {
            panic!("expected a completed tool call");
        };
        let texts = result
            .content
            .iter()
            .filter_map(|content| content.as_text().map(|text| text.text.clone()))
            .collect::<Vec<_>>();
        assert_eq!(texts.first().map(String::as_str), Some("[]"));
        let warning = texts.get(1).expect("warning block");
        assert!(warning.contains("incomplete"), "{warning}");
        assert!(warning.contains("Personal"), "{warning}");
    }

    /// Regression: the server must not advertise 2026-07-28 — its schema
    /// requires `cacheScope`/`ttlMs` on tools/list results, which this
    /// handler does not emit. The advertised fallback must be the highest
    /// version in the supported list.
    #[test]
    fn get_info_advertises_only_implemented_protocol_version() {
        let server = server_with_failed_account("Personal");
        let info = server.get_info();
        assert_eq!(info.protocol_version, ProtocolVersion::V_2025_11_25);
        assert_ne!(info.protocol_version, ProtocolVersion::V_2026_07_28);
        assert_eq!(
            info.protocol_version,
            *SUPPORTED_PROTOCOL_VERSIONS
                .last()
                .expect("non-empty supported list"),
            "get_info fallback must be the highest supported version"
        );
    }

    /// Regression: initialize negotiation is bounded by this list — a client
    /// offering 2026-07-28 must fall back, never be echoed an unsupported
    /// version. Every listed version's wire schema must be implemented.
    #[test]
    fn supported_versions_exclude_2026_07_28() {
        let server = server_with_failed_account("Personal");
        let supported = server.supported_protocol_versions();
        assert!(!supported.contains(&ProtocolVersion::V_2026_07_28));
        assert!(supported.contains(&ProtocolVersion::V_2025_11_25));
        assert_eq!(supported.as_ref(), SUPPORTED_PROTOCOL_VERSIONS);
    }
}
