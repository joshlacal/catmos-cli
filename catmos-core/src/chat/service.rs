use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use reqwest::StatusCode;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};
use tracing::{info, warn};

use crate::auth::{AuthMethod, TokenSession};
use crate::error::{CatmosError, Result};
use crate::mls::{KEY_PACKAGE_LOW_THRESHOLD, KEY_PACKAGE_TARGET, MLS_CIPHER_SUITE};
use crate::recovery::{QuarantineExitReason, QuarantineReason};
use crate::storage::aliases::AliasStore;
use crate::storage::config::Config;
use crate::storage::db::Database;
use crate::types::{BlobUsage, Conversation, Device, KeyPackageStatus};

#[derive(Debug, Clone)]
pub enum QuarantineEvent {
    Entered {
        convo_id: String,
        reason: QuarantineReason,
        suspected_dids: Vec<String>,
        since_ms: i64,
    },
    Cleared {
        convo_id: String,
        via: QuarantineExitReason,
    },
}

/// Return true if the response status and body indicate an ExpiredToken error.
pub(crate) fn is_expired_token_response(status: StatusCode, body: &[u8]) -> bool {
    if !matches!(status, StatusCode::UNAUTHORIZED | StatusCode::BAD_REQUEST) {
        return false;
    }
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) {
        if let Some(err) = val.get("error").and_then(|v| v.as_str()) {
            return err == "ExpiredToken";
        }
        return false;
    }
    if let Ok(text) = std::str::from_utf8(body) {
        return text.contains(r#""error":"ExpiredToken"#)
            || text.contains(r#""error": "ExpiredToken"#);
    }
    false
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProfileBasic {
    handle: Option<String>,
}

type ReadStateOverrideFn = dyn Fn(&str, u64) -> Result<crate::MailboxReadStateRecord> + Send + Sync;

#[derive(Clone)]
pub struct ChatService {
    pub(crate) http: reqwest::Client,
    pub(crate) allow_loopback: bool,
    pub(crate) max_response_bytes: usize,
    pub(crate) auth: AuthMethod,
    pub(crate) token_session: Option<TokenSession>,
    pub db: Arc<Database>,
    pub(crate) config: Config,
    pub(crate) aliases: Arc<RwLock<AliasStore>>,
    pub(crate) conversations: Arc<RwLock<Vec<Conversation>>>,
    pub(crate) handle_cache: Arc<RwLock<HashMap<String, String>>>,
    pub(crate) quarantine_events: tokio::sync::broadcast::Sender<QuarantineEvent>,
    pub(crate) platform_events:
        tokio::sync::broadcast::Sender<crate::unified_client::PlatformChangeEvent>,
    pub(crate) unified_client: Arc<RwLock<Option<Arc<crate::CliUnifiedMlsClient>>>>,
    pub(crate) last_advanced_read_seq: Arc<Mutex<HashMap<String, u64>>>,
    pub(crate) read_state_override: Arc<Mutex<Option<Arc<ReadStateOverrideFn>>>>,
    #[cfg(test)]
    pub(crate) resolve_list_conversations_calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl ChatService {
    pub fn try_new(
        auth: AuthMethod,
        token_session: Option<TokenSession>,
        db: Arc<Database>,
        config: Config,
        aliases: Arc<RwLock<AliasStore>>,
    ) -> Result<Self> {
        let http =
            crate::http_policy::build_http_client(crate::http_policy::HttpClientProfile::Xrpc)?;
        Ok(Self {
            http,
            allow_loopback: crate::http_policy::default_allow_loopback(),
            max_response_bytes: crate::http_policy::ResponseSizeProfile::Xrpc.max_bytes(),
            auth,
            token_session,
            db,
            config,
            aliases,
            conversations: Arc::new(RwLock::new(Vec::new())),
            handle_cache: Arc::new(RwLock::new(HashMap::new())),
            quarantine_events: tokio::sync::broadcast::channel(32).0,
            platform_events: tokio::sync::broadcast::channel(128).0,
            unified_client: Arc::new(RwLock::new(None)),
            last_advanced_read_seq: Arc::new(Mutex::new(HashMap::new())),
            read_state_override: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            resolve_list_conversations_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        })
    }

    pub fn new(
        auth: AuthMethod,
        token_session: Option<TokenSession>,
        db: Arc<Database>,
        config: Config,
        aliases: Arc<RwLock<AliasStore>>,
    ) -> Self {
        Self::try_new(auth, token_session, db, config, aliases)
            .expect("failed to construct hardened HTTP client")
    }

    pub fn with_allow_loopback(mut self, allow: bool) -> Self {
        self.allow_loopback = allow;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    pub(crate) fn allow_loopback(&self) -> bool {
        self.allow_loopback
            || matches!(&self.auth, AuthMethod::Cab { auth, .. } if auth.allow_loopback())
    }

    pub async fn conversations(&self) -> Vec<Conversation> {
        let guard = self.conversations.read().await;
        guard.clone()
    }

    pub fn subscribe_quarantine_events(&self) -> tokio::sync::broadcast::Receiver<QuarantineEvent> {
        self.quarantine_events.subscribe()
    }

    pub fn subscribe_platform_events(
        &self,
    ) -> tokio::sync::broadcast::Receiver<crate::unified_client::PlatformChangeEvent> {
        self.platform_events.subscribe()
    }

    pub async fn set_unified_client(&self, client: Arc<crate::CliUnifiedMlsClient>) {
        self.refresh_unified_bearer(&client).await;
        let mut rx = client.subscribe_change_events();
        let tx = self.platform_events.clone();
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        let _ = tx.send(ev);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
        *self.unified_client.write().await = Some(client);
    }

    pub async fn unified_client(&self) -> Option<Arc<crate::CliUnifiedMlsClient>> {
        self.unified_client.read().await.clone()
    }

    pub async fn require_unified_client(&self) -> Result<Arc<crate::CliUnifiedMlsClient>> {
        self.unified_client().await.ok_or_else(|| {
            CatmosError::Other(
                "MLS/Spaces client is disabled by default (ctl #2). Run `catmos partridge enable` first."
                    .to_string(),
            )
        })
    }

    pub(crate) async fn refresh_unified_bearer(&self, unified: &crate::CliUnifiedMlsClient) {
        if let Some(session) = &self.token_session {
            unified.set_bearer_token(session.current_bearer().await.ok());
        } else {
            unified.set_session_auth(&self.auth);
        }
    }

    async fn resolve_cached_conversation_id(&self, trimmed: &str) -> Option<String> {
        let guard = self.conversations.read().await;
        for convo in guard.iter() {
            if convo.conversation_id.eq_ignore_ascii_case(trimmed)
                || convo.group_id.eq_ignore_ascii_case(trimmed)
            {
                return Some(convo.conversation_id.clone());
            }
        }
        None
    }

    pub(crate) async fn resolve_unified_conversation_id(
        &self,
        unified: &Arc<crate::CliUnifiedMlsClient>,
        input: &str,
    ) -> Result<String> {
        let trimmed = input.trim().to_string();
        if let Some(canonical) = self.resolve_cached_conversation_id(&trimmed).await {
            return Ok(canonical);
        }
        #[cfg(test)]
        self.resolve_list_conversations_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let sdk = Arc::clone(unified.sdk());
        let rows = tokio::task::spawn_blocking(move || sdk.list_conversations(None, 200))
            .await
            .map_err(|e| CatmosError::Other(format!("join unified list_conversations: {e}")))?
            .map_err(|e| CatmosError::Other(e.to_string()))?;
        for row in &rows {
            let gid_hex = hex::encode(&row.group_id);
            if row.conversation_id.eq_ignore_ascii_case(&trimmed)
                || gid_hex.eq_ignore_ascii_case(&trimmed)
            {
                return Ok(row.conversation_id.clone());
            }
        }
        Ok(trimmed)
    }

    pub(crate) async fn hydrate_unified_conversations(
        &self,
        unified: &Arc<crate::CliUnifiedMlsClient>,
    ) -> Result<Vec<Conversation>> {
        let sdk = Arc::clone(unified.sdk());
        let snapshots = tokio::task::spawn_blocking(move || {
            let rows = sdk.list_conversations(None, 200)?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let members = sdk
                    .list_members(&row.conversation_id)
                    .unwrap_or_else(|_| vec![sdk.account_did().to_string()]);
                let meta = sdk.get_group_metadata(&row.conversation_id).ok().flatten();
                out.push((row, members, meta));
            }
            Ok::<_, catbird_mls::MLSError>(out)
        })
        .await
        .map_err(|e| CatmosError::Other(format!("join unified hydrate_conversations: {e}")))?
        .map_err(|e| CatmosError::Other(e.to_string()))?;

        let self_did = self.did().to_string();
        let aliases_guard = self.aliases.read().await;
        let mut convos = Vec::with_capacity(snapshots.len());
        for (row, member_dids, meta) in snapshots {
            let group_id_hex = hex::encode(&row.group_id);
            let ts = chrono::DateTime::from_timestamp_millis(row.updated_at_ms)
                .unwrap_or_else(chrono::Utc::now);
            let members: Vec<crate::types::Member> = member_dids
                .into_iter()
                .map(|did| crate::types::Member {
                    did: did.clone(),
                    user_did: did.clone(),
                    device_id: None,
                    device_name: None,
                    is_admin: did == self_did,
                    is_moderator: false,
                    joined_at: ts,
                })
                .collect();
            let title = meta
                .as_ref()
                .and_then(|m| m.title.clone())
                .or_else(|| row.title.clone());
            let description = meta.as_ref().and_then(|m| m.description.clone());
            let metadata_version = meta.as_ref().map(|m| m.metadata_version);
            let alias = aliases_guard.all().iter().find_map(|(k, v)| {
                if v == &group_id_hex || v == &row.conversation_id {
                    Some(k.clone())
                } else {
                    None
                }
            });
            let convo = Conversation {
                conversation_id: row.conversation_id,
                group_id: group_id_hex,
                name: title,
                description,
                creator: self_did.clone(),
                epoch: row.epoch.max(0) as u64,
                cipher_suite: MLS_CIPHER_SUITE.to_string(),
                members,
                created_at: ts,
                last_message_at: Some(ts),
                unread_count: row.unread_count.max(0) as u32,
                alias,
                metadata_version,
                metadata_blob_locator: None,
                avatar_blob_locator: None,
                avatar_bytes: None,
                avatar_content_type: None,
            };
            if let Err(e) = self.db.store_conversation(&convo).await {
                warn!(
                    "Failed to cache unified conversation {}: {e}",
                    convo.conversation_id
                );
            }
            convos.push(convo);
        }
        drop(aliases_guard);
        *self.conversations.write().await = convos.clone();
        Ok(convos)
    }

    /// Read locally hydrated conversations from `CatbirdMlsClient` SQLCipher (or fallback local DB)
    /// without issuing a network `getConversations` inventory request.
    pub async fn load_local_conversations(&self) -> Result<Vec<Conversation>> {
        if let Some(unified) = self.unified_client().await {
            return self.hydrate_unified_conversations(&unified).await;
        }
        let cached = self.db.list_conversations().await?;
        *self.conversations.write().await = cached.clone();
        Ok(cached)
    }

    pub(crate) async fn hydrate_unified_messages(
        &self,
        unified: &Arc<crate::CliUnifiedMlsClient>,
        convo_id: &str,
        limit: u32,
    ) -> Result<Vec<crate::types::Message>> {
        let canonical_id = self
            .resolve_unified_conversation_id(unified, convo_id)
            .await?;
        let sdk = Arc::clone(unified.sdk());
        let cid = canonical_id.clone();
        let mut rows = tokio::task::spawn_blocking(move || {
            let rows = sdk.list_messages(&cid, None, limit)?;
            let undecryptable_flags = sdk.db().read_tx(|tx| {
                let mut flags = Vec::with_capacity(rows.len());
                for row in &rows {
                    let key = format!(
                        "native.undecryptable:{}:{}",
                        row.conversation_id, row.message_id
                    );
                    flags.push(tx.get_labyrinth_state(&key)?.is_some());
                }
                Ok::<_, catbird_mls::MLSError>(flags)
            })?;
            Ok::<_, catbird_mls::MLSError>(
                rows.into_iter()
                    .zip(undecryptable_flags)
                    .collect::<Vec<_>>(),
            )
        })
        .await
        .map_err(|e| CatmosError::Other(format!("join unified list_messages: {e}")))?
        .map_err(|e| CatmosError::Other(e.to_string()))?;
        rows.reverse();

        let mut out = Vec::with_capacity(rows.len());
        for (row, is_local_decrypt_failure) in rows {
            let created_at = chrono::DateTime::from_timestamp_millis(row.created_at_ms)
                .unwrap_or_else(chrono::Utc::now);
            let content = if is_local_decrypt_failure {
                crate::types::MessageContent::LocalDecryptionFailure
            } else {
                super::messages::parse_message_content(&row.plaintext_json)
            };
            let msg = crate::types::Message {
                id: row.message_id,
                convo_id: convo_id.to_string(),
                sender_did: Some(row.sender_did),
                content,
                epoch: row.epoch.max(0) as u64,
                seq: row.seq.max(0) as u64,
                created_at,
            };
            out.push(msg);
        }
        Ok(out)
    }

    // ── Canonical recovery event hooks (delegated to unified CatbirdMlsClient; zero External Commit) ──

    pub(crate) async fn is_quarantined(&self, convo_id: &str) -> bool {
        self.db
            .get_recovery_flags(convo_id)
            .await
            .ok()
            .and_then(|flags| flags.quarantine)
            .is_some()
    }

    pub(crate) async fn exit_quarantine(&self, convo_id: &str, via: QuarantineExitReason) {
        let was_persisted = self
            .db
            .get_recovery_flags(convo_id)
            .await
            .ok()
            .and_then(|flags| flags.quarantine)
            .is_some();
        let _ = self.db.clear_quarantine(convo_id).await;
        if was_persisted {
            let _ = self.quarantine_events.send(QuarantineEvent::Cleared {
                convo_id: convo_id.to_string(),
                via,
            });
        }
    }

    pub async fn flag_needs_rejoin(&self, convo_id: &str) {
        if self.is_quarantined(convo_id).await {
            return;
        }
        let _ = self.db.mark_needs_rejoin(convo_id).await;
        let _ = self.sync_conversation(convo_id).await;
    }

    pub async fn handle_group_reset_event(
        &self,
        convo_id: &str,
        new_group_id: &str,
        reset_generation: u64,
    ) {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let gen_i64 = i64::try_from(reset_generation).unwrap_or(i64::MAX);
        let _ = self
            .db
            .mark_reset_pending(convo_id, new_group_id, gen_i64, now_ms)
            .await;
        self.exit_quarantine(convo_id, QuarantineExitReason::ServerReset)
            .await;
        let _ = self.db.clear_unrecoverable_local(convo_id).await;
        let _ = self.sync_conversation(convo_id).await;
    }

    pub async fn handle_reset_requested_event(
        &self,
        convo_id: &str,
        _crypto_session_id: &str,
        generation: i64,
        _trigger: &str,
        _request_event_id: &str,
        expected_new_mls_group_id: Option<&str>,
    ) {
        if let Ok(flags) = self.db.get_recovery_flags(convo_id).await {
            if let Some(existing) = flags.reset {
                if existing.reset_generation >= generation {
                    return;
                }
            }
        }
        let now_ms = chrono::Utc::now().timestamp_millis();
        let _ = self
            .db
            .mark_reset_pending(
                convo_id,
                expected_new_mls_group_id.unwrap_or(""),
                generation,
                now_ms,
            )
            .await;
        self.exit_quarantine(convo_id, QuarantineExitReason::ServerReset)
            .await;
        let _ = self.db.clear_unrecoverable_local(convo_id).await;
        let _ = self.sync_conversation(convo_id).await;
    }

    pub fn did(&self) -> &str {
        match &self.auth {
            AuthMethod::Cab { account, .. } => &account.did,
            AuthMethod::OAuth { did, .. } => did,
            AuthMethod::AppPassword { did, .. } => did,
        }
    }

    pub async fn handle_cache(&self) -> HashMap<String, String> {
        self.handle_cache.read().await.clone()
    }

    pub async fn resolve_convo(&self, input: &str) -> Result<String> {
        if let Some(target) = self.aliases.read().await.get(input) {
            return Ok(target.to_string());
        }
        let convos = self.conversations().await;
        if let Some(c) = convos.iter().find(|c| {
            c.group_id == input
                || c.conversation_id == input
                || c.group_id.starts_with(input)
                || c.conversation_id.starts_with(input)
                || c.name.as_deref() == Some(input)
        }) {
            return Ok(c.group_id.clone());
        }
        Ok(input.to_string())
    }

    pub async fn resolve_handle(&self, did: &str) -> Result<String> {
        let base_url = match &self.auth {
            AuthMethod::Cab { .. } => "https://public.api.bsky.app".to_string(),
            AuthMethod::OAuth { nest_url, .. } => nest_url.clone(),
            AuthMethod::AppPassword { pds_url, .. } => pds_url.clone(),
        };
        let resp = self
            .http
            .get(format!(
                "{}/xrpc/app.bsky.actor.getProfile",
                base_url.trim_end_matches('/')
            ))
            .query(&[("actor", did)])
            .send()
            .await
            .map_err(|e| CatmosError::Network(e.to_string()))?;
        if resp.status().is_success() {
            let profile: ProfileBasic = resp
                .json()
                .await
                .map_err(|e| CatmosError::Network(e.to_string()))?;
            Ok(profile
                .handle
                .unwrap_or_else(|| did.rsplit(':').next().unwrap_or(did).to_string()))
        } else {
            Ok(did.rsplit(':').next().unwrap_or(did).to_string())
        }
    }

    // ── XRPC transport ──────────────────────────────────────────────────

    pub async fn xrpc_procedure<Req: Serialize + ?Sized, Resp: DeserializeOwned>(
        &self,
        nsid: &str,
        input: &Req,
    ) -> Result<Resp> {
        self.xrpc_post_raw(nsid, &serde_json::to_vec(input)?).await
    }

    pub async fn xrpc_post_raw<Resp: DeserializeOwned>(
        &self,
        nsid: &str,
        body_json: &[u8],
    ) -> Result<Resp> {
        let bytes = self.xrpc_exchange(nsid, &[], Some(body_json)).await?;
        serde_json::from_slice(&bytes)
            .map_err(|e| CatmosError::Xrpc(format!("Failed to parse {nsid} response: {e}")))
    }

    pub async fn xrpc_query<R: DeserializeOwned>(
        &self,
        nsid: &str,
        params: &[(&str, &str)],
    ) -> Result<R> {
        let mut query = params.to_vec();
        let device_id;
        if crate::mls::is_delivery_service_method(nsid)
            && !params.iter().any(|(key, _)| *key == "actorDeviceId")
        {
            device_id = self.actor_device_id().await.ok();
            if let Some(id) = device_id.as_deref() {
                query.push(("actorDeviceId", id));
            }
        }
        let bytes = self.xrpc_exchange(nsid, &query, None).await?;
        serde_json::from_slice(&bytes)
            .map_err(|e| CatmosError::Xrpc(format!("Failed to parse {nsid} response: {e}")))
    }

    pub(super) async fn xrpc_exchange(
        &self,
        nsid: &str,
        params: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        use catbird_mls::client::{PlatformHttpHeader, PlatformHttpRequest};

        let method = if body.is_some() {
            reqwest::Method::POST
        } else {
            reqwest::Method::GET
        };
        if let AuthMethod::Cab { auth, account } = &self.auth {
            if !crate::mls::is_delivery_service_method(nsid) {
                let mut url = reqwest::Url::parse(&format!(
                    "{}/xrpc/{nsid}",
                    account.pds.trim_end_matches('/')
                ))
                .map_err(|e| CatmosError::Config(e.to_string()))?;
                if !params.is_empty() {
                    url.query_pairs_mut().extend_pairs(params.iter().copied());
                }
                let headers = body
                    .map(|_| PlatformHttpHeader {
                        name: "content-type".into(),
                        value: "application/json".into(),
                    })
                    .into_iter()
                    .collect();
                let response = auth
                    .pds_exchange(
                        &account.did,
                        &PlatformHttpRequest {
                            method: method.to_string(),
                            url: url.to_string(),
                            headers,
                            body: body.map(<[u8]>::to_vec),
                        },
                    )
                    .await
                    .map_err(|e| CatmosError::Network(e.to_string()))?;
                if !(200..300).contains(&response.status) {
                    return Err(CatmosError::Xrpc(format!(
                        "{nsid} returned HTTP {}",
                        response.status
                    )));
                }
                return Ok(response.body);
            }
        }

        let mut retried = false;
        loop {
            let token = self.get_service_token(nsid).await?;
            let (url, headers) = self.build_request(nsid, &token)?;
            let mut request = self.http.request(method.clone(), url).headers(headers);
            if !params.is_empty() {
                request = request.query(params);
            }
            if let Some(bytes) = body {
                request = request
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(bytes.to_vec());
            }
            let response = request
                .send()
                .await
                .map_err(|e| CatmosError::Network(e.to_string()))?;
            let status = response.status();
            if status.is_redirection() {
                return Err(CatmosError::Xrpc(format!(
                    "{nsid} returned unexpected redirect {status}"
                )));
            }
            let bytes = crate::http_policy::read_bounded_bytes_with_limit(
                response,
                self.max_response_bytes,
            )
            .await
            .map_err(|e| CatmosError::Network(e.to_string()))?;
            if status.is_success() {
                return Ok(bytes);
            }
            if !retried && self.should_retry_after_refresh(status, &bytes) {
                self.refresh_bearer().await?;
                retried = true;
                continue;
            }
            return Err(CatmosError::Xrpc(format!(
                "{nsid} returned {status}: {}",
                crate::http_policy::truncate_error_snippet(
                    &bytes,
                    crate::http_policy::MAX_XRPC_ERROR_SNIPPET_BYTES
                )
            )));
        }
    }

    pub(crate) fn should_retry_after_refresh(&self, status: StatusCode, body: &[u8]) -> bool {
        self.token_session.is_some() && is_expired_token_response(status, body)
    }

    pub async fn actor_device_id(&self) -> Result<String> {
        if let Some(unified) = self.unified_client().await {
            let dev_id = unified.device_id().trim();
            if !dev_id.is_empty() {
                return Ok(dev_id.to_string());
            }
        }
        if let Some(id) = self.db.get_session_value("mls_device_id").await? {
            if !id.trim().is_empty() {
                return Ok(id);
            }
        }
        if let Some(id) = self.db.get_session_value("device_uuid").await? {
            if !id.trim().is_empty() {
                return Ok(id);
            }
        }
        if let Some(id) = self.db.get_session_value("device_id").await? {
            if !id.trim().is_empty() {
                return Ok(id);
            }
        }
        Err(CatmosError::AuthFailed(
            "No registered MLS device ID found. Please register a device first.".into(),
        ))
    }

    pub(crate) async fn get_service_token(&self, nsid: &str) -> Result<String> {
        match (&self.auth, &self.token_session) {
            (AuthMethod::Cab { auth, account }, _) => {
                if !crate::mls::is_delivery_service_method(nsid) {
                    return Err(CatmosError::AuthFailed(
                        "PDS requests require the CAB signed transport".into(),
                    ));
                }
                let home_ds_did = std::env::var("CATMOS_MLS_DS_DID")
                    .unwrap_or_else(|_| "did:web:chat.catbird.blue".to_string());
                auth.service_token(&account.did, &format!("{home_ds_did}#atproto_mls"), nsid)
                    .await
                    .map_err(|e| CatmosError::AuthFailed(e.to_string()))
            }
            (AuthMethod::OAuth { session_cookie, .. }, _) => Ok(session_cookie.clone()),
            (AuthMethod::AppPassword { pds_url, .. }, Some(sess)) => {
                let access_token = sess.current_bearer().await?;
                if !crate::mls::is_delivery_service_method(nsid) {
                    return Ok(access_token);
                }

                let proxy = crate::mls::atproto_proxy_header_value();
                let audience = proxy.split('#').next().unwrap_or(&proxy);
                let allow_loopback = self.allow_loopback();
                let result = crate::mls::mint_delivery_service_token(
                    &self.http,
                    pds_url,
                    audience,
                    nsid,
                    &access_token,
                    allow_loopback,
                )
                .await;
                let result = match result {
                    Err(error)
                        if matches!(
                            error
                                .downcast_ref::<reqwest::Error>()
                                .and_then(reqwest::Error::status),
                            Some(StatusCode::UNAUTHORIZED | StatusCode::BAD_REQUEST)
                        ) =>
                    {
                        let refreshed = self.refresh_bearer().await?;
                        crate::mls::mint_delivery_service_token(
                            &self.http,
                            pds_url,
                            audience,
                            nsid,
                            &refreshed,
                            allow_loopback,
                        )
                        .await
                    }
                    result => result,
                };
                result.map_err(|e| {
                    CatmosError::AuthFailed(format!("getServiceAuth for {nsid} failed: {e}"))
                })
            }
            (AuthMethod::AppPassword { .. }, None) => Err(CatmosError::AuthFailed(
                "AppPassword auth without a TokenSession — restart catmos".into(),
            )),
        }
    }

    pub(crate) async fn refresh_bearer(&self) -> Result<String> {
        let sess = self
            .token_session
            .as_ref()
            .ok_or_else(|| CatmosError::AuthFailed("no TokenSession — cannot refresh".into()))?;
        info!("Refreshing app-password session tokens");
        sess.refresh(&self.db).await
    }

    // ── Conversation management ──────────────────────────────────────────

    pub async fn create_conversation(
        &self,
        name: &str,
        members: &[String],
        description: Option<&str>,
    ) -> Result<Conversation> {
        let creator_did = self.did().to_string();
        let mut seen = HashSet::new();
        let initial_members: Vec<String> = members
            .iter()
            .filter(|did| did.as_str() != creator_did)
            .filter(|did| seen.insert((*did).clone()))
            .cloned()
            .collect();

        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let convo_id = uuid::Uuid::new_v4().hyphenated().to_string();
        let home_ds_did = unified.home_ds_did();
        let title_opt = (!name.trim().is_empty()).then(|| name.trim().to_string());
        let desc_opt = description
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .map(str::to_string);
        let sdk = Arc::clone(unified.sdk());
        let cid = convo_id.clone();
        let members_clone = initial_members.clone();
        let created = tokio::task::spawn_blocking(move || {
            sdk.create_group(&cid, &home_ds_did, members_clone, title_opt, desc_opt)
        })
        .await
        .map_err(|e| CatmosError::Other(format!("join unified create_group: {e}")))?
        .map_err(|e| CatmosError::Other(e.to_string()))?;
        let canonical_convo_id = created.conversation_id;

        let convos = self.hydrate_unified_conversations(&unified).await?;
        convos
            .into_iter()
            .find(|c| c.conversation_id == canonical_convo_id)
            .ok_or_else(|| {
                CatmosError::Other(format!(
                    "unified conversation {canonical_convo_id} missing after create"
                ))
            })
    }

    pub async fn leave_conversation(&self, convo_id: &str) -> Result<()> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let canonical_cid = self
            .resolve_unified_conversation_id(&unified, convo_id)
            .await?;
        let sdk = Arc::clone(unified.sdk());
        tokio::task::spawn_blocking(move || -> std::result::Result<(), catbird_mls::MLSError> {
            if let Ok(reqs) = sdk.list_requests(None) {
                if let Some(pending) = reqs.into_iter().find(|r| {
                    (r.conversation_id == canonical_cid || r.request_id == canonical_cid)
                        && (r.consent == "incomingPending"
                            || r.consent == "outgoingPending"
                            || r.consent == "incoming_pending"
                            || r.consent == "outgoing_pending")
                }) {
                    return sdk.decline_direct_request(&pending.request_id);
                }
            }
            let _ = sdk.leave_conversation(&canonical_cid)?;
            Ok(())
        })
        .await
        .map_err(|e| CatmosError::Other(format!("join error: {e}")))?
        .map_err(CatmosError::Mls)?;
        let _ = self.hydrate_unified_conversations(&unified).await;
        Ok(())
    }

    pub async fn accept_conversation_unified(&self, convo_or_req_id: &str) -> Result<()> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let target = convo_or_req_id.trim().to_string();
        let sdk = Arc::clone(unified.sdk());
        tokio::task::spawn_blocking(move || -> std::result::Result<(), catbird_mls::MLSError> {
            let _ = sdk.sync();
            let resolved_req_id = sdk
                .list_requests(None)
                .ok()
                .and_then(|reqs| {
                    reqs.into_iter()
                        .find(|r| r.request_id == target || r.conversation_id == target)
                        .map(|r| r.request_id)
                })
                .unwrap_or(target);
            sdk.accept_direct_request(&resolved_req_id)
        })
        .await
        .map_err(|e| CatmosError::Other(format!("join unified accept_direct_request: {e}")))?
        .map_err(CatmosError::Mls)?;
        let _ = self.hydrate_unified_conversations(&unified).await;
        Ok(())
    }

    pub async fn decline_conversation_unified(&self, convo_or_req_id: &str) -> Result<()> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let target = convo_or_req_id.trim().to_string();
        let sdk = Arc::clone(unified.sdk());
        tokio::task::spawn_blocking(move || -> std::result::Result<(), catbird_mls::MLSError> {
            let resolved_req_id = sdk
                .list_requests(None)
                .ok()
                .and_then(|reqs| {
                    reqs.into_iter()
                        .find(|r| r.request_id == target || r.conversation_id == target)
                        .map(|r| r.request_id)
                })
                .unwrap_or(target);
            sdk.decline_direct_request(&resolved_req_id)
        })
        .await
        .map_err(|e| CatmosError::Other(format!("join unified decline_direct_request: {e}")))?
        .map_err(CatmosError::Mls)?;
        let _ = self.hydrate_unified_conversations(&unified).await;
        Ok(())
    }

    pub async fn fulfill_pending_leaves_unified(&self) -> Result<u32> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let u = Arc::clone(&unified);
        let count = tokio::task::spawn_blocking(move || {
            let _ = u.sdk().sync();
            u.fulfill_pending_group_leaves()
        })
        .await
        .map_err(|e| CatmosError::Other(format!("join unified fulfill_pending_group_leaves: {e}")))?
        .map_err(|e| CatmosError::Other(e.to_string()))?;
        let _ = self.hydrate_unified_conversations(&unified).await;
        Ok(count)
    }

    pub async fn sync_and_join_welcome_unified(&self, convo_hint: &str) -> Result<Conversation> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let sdk = Arc::clone(unified.sdk());
        tokio::task::spawn_blocking(move || sdk.sync())
            .await
            .map_err(|e| CatmosError::Other(format!("join unified sync: {e}")))?
            .map_err(CatmosError::Mls)?;
        let convos = self.hydrate_unified_conversations(&unified).await?;
        let trimmed = convo_hint.trim();
        convos
            .into_iter()
            .find(|c| {
                c.conversation_id.eq_ignore_ascii_case(trimmed)
                    || c.group_id.eq_ignore_ascii_case(trimmed)
                    || c.conversation_id.starts_with(trimmed)
                    || c.group_id.starts_with(trimmed)
                    || c.name.as_deref() == Some(trimmed)
            })
            .ok_or_else(|| {
                CatmosError::Other(format!(
                    "No Welcome or active conversation found matching `{trimmed}` after sync"
                ))
            })
    }

    pub async fn list_registered_devices(
        &self,
    ) -> Result<Vec<crate::unified_client::RegisteredDeviceInfo>> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let u = Arc::clone(&unified);
        tokio::task::spawn_blocking(move || u.list_devices())
            .await
            .map_err(|e| CatmosError::Other(format!("join unified list_devices: {e}")))?
            .map_err(|e| CatmosError::Other(e.to_string()))
    }

    pub async fn is_device_pending_approval(&self) -> Result<bool> {
        let unified = self.require_unified_client().await?;
        let u = Arc::clone(&unified);
        tokio::task::spawn_blocking(move || u.is_device_pending_approval())
            .await
            .map_err(|e| {
                CatmosError::Other(format!("join unified is_device_pending_approval: {e}"))
            })?
            .map_err(|e| CatmosError::Other(e.to_string()))
    }

    pub async fn propose_peer_repin(
        &self,
        peer_did: &str,
    ) -> Result<crate::unified_client::PeerRepinProposalInfo> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let target = peer_did.to_string();
        let u = Arc::clone(&unified);
        tokio::task::spawn_blocking(move || u.propose_peer_repin(&target))
            .await
            .map_err(|e| CatmosError::Other(format!("join unified propose_peer_repin: {e}")))?
            .map_err(|e| CatmosError::Other(e.to_string()))
    }

    pub async fn repin_peer(&self, peer_did: &str, confirmed_head: Vec<u8>) -> Result<()> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let target = peer_did.to_string();
        let u = Arc::clone(&unified);
        tokio::task::spawn_blocking(move || u.repin_peer(&target, confirmed_head))
            .await
            .map_err(|e| CatmosError::Other(format!("join unified repin_peer: {e}")))?
            .map_err(|e| CatmosError::Other(e.to_string()))
    }

    pub async fn list_devices(&self) -> Result<Vec<Device>> {
        let self_did = self.did().to_string();
        let infos = self.list_registered_devices().await?;
        Ok(infos
            .into_iter()
            .map(|d| {
                let base_name = d.device_name.unwrap_or_else(|| d.device_id.clone());
                let current_tag = if d.is_current_device {
                    " [current]"
                } else {
                    ""
                };
                let unrec_tag = if d.unrecognized {
                    " [UNRECOGNIZED]"
                } else {
                    ""
                };
                let device_name = format!("{base_name} [{}]{current_tag}{unrec_tag}", d.status);
                Device {
                    mls_did: format!("{self_did}#{}", d.device_id),
                    device_id: d.device_id,
                    device_name,
                    status: d.status,
                    is_current_device: d.is_current_device,
                    unrecognized: d.unrecognized,
                }
            })
            .collect())
    }

    pub async fn get_key_package_status(&self) -> Result<KeyPackageStatus> {
        let client = self.require_unified_client().await?;
        self.refresh_unified_bearer(&client).await;
        let available =
            tokio::task::spawn_blocking(move || client.sdk().available_key_package_count())
                .await
                .map_err(|error| CatmosError::Other(error.to_string()))??;
        Ok(KeyPackageStatus {
            available,
            target: KEY_PACKAGE_TARGET,
            needs_replenish: available < KEY_PACKAGE_LOW_THRESHOLD,
        })
    }

    pub async fn update_conversation(
        &self,
        convo_id: &str,
        name: Option<&str>,
        description: Option<&str>,
    ) -> Result<()> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let canonical_id = self
            .resolve_unified_conversation_id(&unified, convo_id)
            .await?;
        let title = name.unwrap_or("").to_string();
        let desc = description.unwrap_or("").to_string();
        let sdk = Arc::clone(unified.sdk());
        tokio::task::spawn_blocking(move || {
            sdk.update_group_metadata(&canonical_id, title, desc, None)
        })
        .await
        .map_err(|e| CatmosError::Other(format!("join unified update_group_metadata: {e}")))?
        .map_err(|e| CatmosError::Other(e.to_string()))?;
        let _ = self.hydrate_unified_conversations(&unified).await;
        Ok(())
    }

    pub async fn add_member(&self, convo_id: &str, member_did: &str) -> Result<()> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let canonical_id = self
            .resolve_unified_conversation_id(&unified, convo_id)
            .await?;
        let target = member_did.to_string();
        let sdk = Arc::clone(unified.sdk());
        tokio::task::spawn_blocking(move || sdk.add_group_members(&canonical_id, vec![target]))
            .await
            .map_err(|e| CatmosError::Other(format!("join unified add_group_members: {e}")))?
            .map_err(|e| CatmosError::Other(e.to_string()))?;
        let _ = self.hydrate_unified_conversations(&unified).await;
        Ok(())
    }

    pub async fn create_invite_link(
        &self,
        convo_id: &str,
        mode: crate::unified_client::InviteLinkModeDto,
        max_uses: Option<u32>,
        expires_at: Option<String>,
    ) -> Result<crate::unified_client::InviteLinkInfo> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let canonical_id = self
            .resolve_unified_conversation_id(&unified, convo_id)
            .await?;
        let input = crate::unified_client::CreateInviteLinkInput {
            conversation_id: canonical_id,
            mode,
            allowed_dids: None,
            max_uses,
            expires_at,
            replace_invite_link_id: None,
            preview_title: None,
            preview_description: None,
            inviter_handle: None,
        };
        let sdk = Arc::clone(unified.sdk());
        let info = tokio::task::spawn_blocking(move || sdk.create_invite_link(input))
            .await
            .map_err(|e| CatmosError::Other(format!("join unified create_invite_link: {e}")))?
            .map_err(|e| CatmosError::Other(e.to_string()))?;
        let _ = self.hydrate_unified_conversations(&unified).await;
        Ok(info)
    }

    pub async fn redeem_invite_link(
        &self,
        raw_url_or_fragment: &str,
    ) -> Result<crate::unified_client::RedeemInviteLinkResult> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let target = raw_url_or_fragment.trim().to_string();
        let sdk = Arc::clone(unified.sdk());
        let outcome = tokio::task::spawn_blocking(move || {
            let redeemed = sdk.redeem_invite_link(&target)?;
            let _ = sdk.sync();
            Ok::<_, catbird_mls::MLSError>(redeemed)
        })
        .await
        .map_err(|e| CatmosError::Other(format!("join unified redeem_invite_link: {e}")))?
        .map_err(|e| CatmosError::Other(e.to_string()))?;
        let _ = self.hydrate_unified_conversations(&unified).await;
        Ok(outcome)
    }

    pub async fn remove_member(&self, convo_id: &str, member_did: &str) -> Result<()> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let canonical_id = self
            .resolve_unified_conversation_id(&unified, convo_id)
            .await?;
        let target = member_did.to_string();
        let sdk = Arc::clone(unified.sdk());
        tokio::task::spawn_blocking(move || {
            sdk.remove_group_member(
                catbird_mls::groups::lifecycle::MemberRole::Admin,
                &canonical_id,
                &target,
            )
        })
        .await
        .map_err(|e| CatmosError::Other(format!("join unified remove_group_member: {e}")))?
        .map_err(|e| CatmosError::Other(e.to_string()))?;
        let _ = self.hydrate_unified_conversations(&unified).await;
        Ok(())
    }

    pub async fn promote_member(
        &self,
        convo_id: &str,
        member_did: &str,
        admin: bool,
        _moderator: bool,
    ) -> Result<()> {
        if admin {
            let req = serde_json::json!({
                "convoId": convo_id,
                "action": "promoteAdmin",
                "targetDid": member_did,
            });

            let _: serde_json::Value = self
                .xrpc_procedure("blue.catbird.chat.submitTransition", &req)
                .await?;
        }

        Ok(())
    }

    pub async fn send_reaction(
        &self,
        convo_id: &str,
        message_id: &str,
        emoji: &str,
        remove: bool,
    ) -> Result<()> {
        let action = if remove { "remove" } else { "add" };
        let payload = serde_json::json!({
            "version": 1,
            "messageType": "reaction",
            "reaction": {
                "messageId": message_id,
                "emoji": emoji,
                "action": action,
            }
        });
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let canonical_id = self
            .resolve_unified_conversation_id(&unified, convo_id)
            .await?;
        let payload_str = serde_json::to_string(&payload)?;
        let msg_id = uuid::Uuid::new_v4().hyphenated().to_string();
        let sdk = Arc::clone(unified.sdk());
        tokio::task::spawn_blocking(move || {
            sdk.send_message(&canonical_id, &msg_id, &payload_str)?;
            let _ = sdk.flush_labyrinth_queue();
            Ok::<_, catbird_mls::MLSError>(())
        })
        .await
        .map_err(|e| CatmosError::Other(format!("join unified send_reaction: {e}")))?
        .map_err(CatmosError::Mls)?;
        Ok(())
    }

    pub async fn get_epoch(&self, convo_id: &str) -> Result<u64> {
        if let Some(unified) = self.unified_client().await {
            let canonical_id = self
                .resolve_unified_conversation_id(&unified, convo_id)
                .await?;
            let sdk = Arc::clone(unified.sdk());
            let rows = tokio::task::spawn_blocking(move || sdk.list_conversations(None, 200))
                .await
                .map_err(|e| CatmosError::Other(format!("join unified list_conversations: {e}")))?
                .map_err(CatmosError::Mls)?;
            if let Some(row) = rows.into_iter().find(|r| {
                r.conversation_id == canonical_id
                    || hex::encode(&r.group_id).eq_ignore_ascii_case(convo_id)
            }) {
                return Ok(row.epoch.max(0) as u64);
            }
        }
        let convos = self.conversations().await;
        convos
            .into_iter()
            .find(|c| c.conversation_id == convo_id || c.group_id == convo_id)
            .map(|c| c.epoch)
            .ok_or_else(|| {
                CatmosError::Other(format!("Conversation not found locally: {convo_id}"))
            })
    }

    pub async fn get_tree_hash(&self, convo_id: &str) -> Result<Vec<u8>> {
        let client = self.require_unified_client().await?;
        self.refresh_unified_bearer(&client).await;
        let cid = self
            .resolve_unified_conversation_id(&client, convo_id)
            .await?;
        let hash = tokio::task::spawn_blocking(move || client.sdk().confirmed_tree_hash(&cid))
            .await
            .map_err(|error| CatmosError::Other(error.to_string()))??;
        Ok(hash)
    }

    pub async fn get_group_state(&self, convo_id: &str) -> Result<serde_json::Value> {
        let client = self.require_unified_client().await?;
        self.refresh_unified_bearer(&client).await;
        let cid = self
            .resolve_unified_conversation_id(&client, convo_id)
            .await?;
        let state =
            tokio::task::spawn_blocking(move || client.sdk().signed_conversation_state(&cid))
                .await
                .map_err(|error| CatmosError::Other(error.to_string()))??;
        Ok(state)
    }

    pub async fn upload_blob(&self, convo_id: &str, file_path: &str) -> Result<String> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let data = tokio::fs::read(file_path)
            .await
            .map_err(|e| CatmosError::Other(format!("Failed to read file {file_path}: {e}")))?;
        let canonical_id = self
            .resolve_unified_conversation_id(&unified, convo_id)
            .await?;
        let mime_type = infer_attachment_mime_type(file_path).to_string();
        let u = Arc::clone(&unified);
        let uploaded = tokio::task::spawn_blocking(move || {
            u.upload_conversation_attachment(&canonical_id, data, mime_type)
        })
        .await
        .map_err(|e| {
            CatmosError::Other(format!("join unified upload_conversation_attachment: {e}"))
        })?
        .map_err(|e| CatmosError::Other(e.to_string()))?;

        let descriptor = serde_json::json!({
            "locator": uploaded.locator,
            "spaceUri": uploaded.space_uri,
            "repoDid": uploaded.repo_did,
            "cid": uploaded.cid,
            "rkey": uploaded.rkey,
            "symmetricKey": BASE64.encode(&uploaded.symmetric_key),
            "iv": BASE64.encode(&uploaded.iv),
            "ciphertextSha256": hex::encode(&uploaded.ciphertext_sha256),
            "ciphertextSize": uploaded.ciphertext_size,
            "mimeType": uploaded.mime_type,
        });
        Ok(serde_json::to_string(&descriptor)?)
    }

    pub async fn download_blob(&self, locator_or_json: &str, output_path: &str) -> Result<()> {
        struct AttachmentDecryptParams {
            key: Vec<u8>,
            iv: Vec<u8>,
            expected_sha256_hex: String,
        }

        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;

        let trimmed = locator_or_json.trim();
        let (locator, decrypt_params) = if trimmed.starts_with('{') {
            let parsed: serde_json::Value = serde_json::from_str(trimmed).map_err(|e| {
                CatmosError::Other(format!("Invalid Space attachment JSON descriptor: {e}"))
            })?;
            let loc = parsed["locator"]
                .as_str()
                .ok_or_else(|| {
                    CatmosError::Other("Attachment JSON descriptor missing `locator`".to_string())
                })?
                .to_string();
            let key_opt = parsed["symmetricKey"]
                .as_str()
                .and_then(|s| BASE64.decode(s).ok());
            let iv_opt = parsed["iv"].as_str().and_then(|s| BASE64.decode(s).ok());
            let sha_opt = parsed["ciphertextSha256"].as_str().map(str::to_string);
            let dec = match (key_opt, iv_opt, sha_opt) {
                (Some(key), Some(iv), Some(expected_sha256_hex)) => Some(AttachmentDecryptParams {
                    key,
                    iv,
                    expected_sha256_hex,
                }),
                _ => None,
            };
            (loc, dec)
        } else {
            (trimmed.to_string(), None)
        };

        let mut parts = locator.splitn(3, '|');
        let (Some(space_uri), Some(repo_did), Some(cid)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return Err(CatmosError::Other(
                "Attachment locator must be a Space locator `{spaceURI}|{repoDID}|{cid}`; mls-ds getBlob is retired"
                    .to_string(),
            ));
        };
        let space_owned = space_uri.to_string();
        let repo_owned = repo_did.to_string();
        let cid_owned = cid.to_string();
        let u = Arc::clone(&unified);
        let raw_bytes = tokio::task::spawn_blocking(move || {
            u.download_space_blob(&space_owned, &repo_owned, &cid_owned)
        })
        .await
        .map_err(|e| CatmosError::Other(format!("join unified download_space_blob: {e}")))?
        .map_err(|e| CatmosError::Other(e.to_string()))?;

        let out_bytes = if let Some(params) = decrypt_params {
            catbird_mls::blob_crypto::decrypt_blob(
                &raw_bytes,
                &params.key,
                &params.iv,
                &params.expected_sha256_hex,
            )
            .map_err(|e| CatmosError::Other(format!("Attachment decryption failed: {e}")))?
        } else {
            raw_bytes
        };

        tokio::fs::write(output_path, &out_bytes)
            .await
            .map_err(|e| CatmosError::Other(format!("Failed to write {output_path}: {e}")))?;

        Ok(())
    }

    pub async fn get_blob_usage(&self) -> Result<BlobUsage> {
        let _ = BlobUsage {
            used_bytes: 0,
            quota_bytes: 0,
            blob_count: 0,
        };
        Err(CatmosError::Other(
            "mls-ds BlobStore (blue.catbird.chat.getBlobUsage) is retired; attachments live in ATProto Spaces"
                .to_string(),
        ))
    }

    pub async fn approve_device_unified(&self, device_id: &str) -> Result<()> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let target = device_id.to_string();
        let u = Arc::clone(&unified);
        tokio::task::spawn_blocking(move || u.approve_device(&target))
            .await
            .map_err(|e| CatmosError::Other(format!("join unified approve_device: {e}")))?
            .map_err(|e| CatmosError::Other(e.to_string()))
    }

    /// Return the highest positive sequence number (`seq > 0`) among viewed messages.
    pub fn max_viewed_message_seq(messages: &[crate::types::Message]) -> Option<u64> {
        messages.iter().map(|m| m.seq).filter(|&seq| seq > 0).max()
    }

    #[doc(hidden)]
    pub async fn set_read_state_override_for_testing(
        &self,
        hook: Option<Arc<ReadStateOverrideFn>>,
    ) {
        *self.read_state_override.lock().await = hook;
    }

    #[doc(hidden)]
    pub async fn last_advanced_read_seq_for_testing(&self, convo_id: &str) -> Option<u64> {
        self.last_advanced_read_seq
            .lock()
            .await
            .get(convo_id)
            .copied()
    }

    /// Advance `OwnerMailbox` `readState` monotonically (`MAX`) when viewing messages.
    pub async fn advance_read_state(
        &self,
        convo_id: &str,
        candidate_seq: u64,
    ) -> Result<Option<crate::MailboxReadStateRecord>> {
        if candidate_seq == 0 || convo_id.trim().is_empty() {
            return Ok(None);
        }

        let unified_opt = self.unified_client().await;
        let target_convo_id = if let Some(ref unified) = unified_opt {
            self.resolve_unified_conversation_id(unified, convo_id)
                .await
                .unwrap_or_else(|_| convo_id.trim().to_string())
        } else {
            convo_id.trim().to_string()
        };

        {
            let guard = self.last_advanced_read_seq.lock().await;
            if let Some(&existing) = guard.get(&target_convo_id) {
                if existing >= candidate_seq {
                    return Ok(Some(crate::MailboxReadStateRecord {
                        conversation_id: target_convo_id,
                        read_through_seq: existing,
                        updated_at: chrono::Utc::now().to_rfc3339(),
                    }));
                }
            }
        }

        if let Some(hook) = self.read_state_override.lock().await.clone() {
            let target_for_hook = target_convo_id.clone();
            let record = tokio::task::spawn_blocking(move || hook(&target_for_hook, candidate_seq))
                .await
                .map_err(|e| CatmosError::Other(format!("join read_state_override: {e}")))??;
            let effective = record.read_through_seq.max(candidate_seq);
            self.last_advanced_read_seq
                .lock()
                .await
                .insert(target_convo_id, effective);
            return Ok(Some(record));
        }

        let Some(unified) = unified_opt else {
            return Ok(None);
        };
        self.refresh_unified_bearer(&unified).await;
        let target_for_sdk = target_convo_id.clone();
        let u = Arc::clone(&unified);
        let record = tokio::task::spawn_blocking(move || {
            u.advance_read_state(&target_for_sdk, candidate_seq)
        })
        .await
        .map_err(|e| CatmosError::Other(format!("join unified advance_read_state: {e}")))?
        .map_err(|e| CatmosError::Other(e.to_string()))?;

        let effective = record.read_through_seq.max(candidate_seq);
        self.last_advanced_read_seq
            .lock()
            .await
            .insert(target_convo_id, effective);
        Ok(Some(record))
    }

    pub async fn revoke_device_unified(
        &self,
        device_id: &str,
    ) -> Result<crate::unified_client::DeviceRevocationReport> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let target = device_id.to_string();
        let u = Arc::clone(&unified);
        tokio::task::spawn_blocking(move || u.revoke_device_unified(&target))
            .await
            .map_err(|e| CatmosError::Other(format!("join unified revoke_device: {e}")))?
            .map_err(|e| CatmosError::Other(e.to_string()))
    }

    pub async fn remove_device(&self, device_id: &str) -> Result<(bool, i64, i64)> {
        let report = self.revoke_device_unified(device_id).await?;
        Ok((report.ds_revoked, 0, i64::from(report.groups_updated)))
    }

    pub async fn replenish_key_packages(&self) -> Result<u32> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let u = Arc::clone(&unified);
        tokio::task::spawn_blocking(move || u.replenish_key_packages(25))
            .await
            .map_err(|e| CatmosError::Other(format!("join unified replenish_key_packages: {e}")))?
            .map_err(|e| CatmosError::Other(e.to_string()))
    }

    pub(crate) fn build_request(&self, nsid: &str, bearer: &str) -> Result<(String, HeaderMap)> {
        let mut headers = HeaderMap::new();

        let url = match &self.auth {
            AuthMethod::Cab { .. } => {
                if !crate::mls::is_delivery_service_method(nsid) {
                    return Err(CatmosError::AuthFailed(
                        "PDS requests require the CAB signed transport".into(),
                    ));
                }
                let endpoint = std::env::var("CATMOS_MLS_DS_URL")
                    .unwrap_or_else(|_| self.config.server.mls_url.clone());
                format!("{}/xrpc/{nsid}", endpoint.trim_end_matches('/'))
            }
            AuthMethod::OAuth { nest_url, .. } => {
                format!("{}/xrpc/{nsid}", nest_url.trim_end_matches('/'))
            }
            AuthMethod::AppPassword { pds_url, .. } => {
                if crate::mls::is_delivery_service_method(nsid) {
                    let proxy_val = crate::mls::atproto_proxy_header_value();
                    if let Ok(hv) = HeaderValue::from_str(&proxy_val) {
                        headers.insert(
                            reqwest::header::HeaderName::from_static("atproto-proxy"),
                            hv,
                        );
                    }
                    let chat_base = std::env::var("ATPROTO_CHAT_HOST")
                        .unwrap_or_else(|_| self.config.server.mls_url.clone());
                    format!("{}/xrpc/{nsid}", chat_base.trim_end_matches('/'))
                } else {
                    format!("{}/xrpc/{nsid}", pds_url.trim_end_matches('/'))
                }
            }
        };

        let validated_url = crate::http_policy::validate_endpoint_url(&url, self.allow_loopback())?;

        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {bearer}"))
                .map_err(|e| CatmosError::AuthFailed(e.to_string()))?,
        );

        Ok((validated_url.into(), headers))
    }
}

fn infer_attachment_mime_type(file_path: &str) -> &'static str {
    let ext = std::path::Path::new(file_path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "ogg" | "opus" => "audio/ogg",
        "m4a" => "audio/mp4",
        "mp4" => "video/mp4",
        "pdf" => "application/pdf",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
pub(crate) fn build_create_convo_request(
    group_id_hex: &str,
    initial_members: &[String],
    welcome_bytes: Option<Vec<u8>>,
    key_package_hashes: Vec<(String, String)>,
) -> serde_json::Value {
    let mut req = serde_json::json!({
        "groupId": group_id_hex,
        "cipherSuite": MLS_CIPHER_SUITE,
        "currentEpoch": if welcome_bytes.is_some() { 1 } else { 0 },
    });
    if let Some(welcome) = welcome_bytes {
        req["welcomeMessage"] = serde_json::json!(BASE64.encode(&welcome));
    }
    if !initial_members.is_empty() {
        req["initialMembers"] = serde_json::json!(initial_members);
    }
    if !key_package_hashes.is_empty() {
        let hashes: Vec<serde_json::Value> = key_package_hashes
            .into_iter()
            .map(|(did, hash)| {
                serde_json::json!({
                    "did": did,
                    "hash": hash,
                })
            })
            .collect();
        req["keyPackageHashes"] = serde_json::json!(hashes);
    }
    req
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;

    const KNOWN_BYTES: &[u8] = &[0, 1, 2, 3, 4, 0xde, 0xad, 0xbe, 0xef];
    const SINGLE_ENCODED: &str = "AAECAwTerb7v";
    const DOUBLE_ENCODED: &str = "QUFFQ0F3VGVyYjd2";

    #[test]
    fn build_create_convo_request_uses_xwing_and_raw_welcome_bytes() {
        assert_eq!(B64.encode(KNOWN_BYTES), SINGLE_ENCODED);
        assert_eq!(B64.encode(SINGLE_ENCODED.as_bytes()), DOUBLE_ENCODED);

        let input = build_create_convo_request(
            "deadbeef",
            &["did:plc:alice".to_string()],
            Some(KNOWN_BYTES.to_vec()),
            vec![("did:plc:alice".to_string(), "hash-a".to_string())],
        );

        let json = serde_json::to_value(&input).expect("serialize CreateConvo");
        assert_eq!(json["cipherSuite"], MLS_CIPHER_SUITE);
        assert_eq!(json["currentEpoch"], 1);
        assert_eq!(json["initialMembers"][0], "did:plc:alice");
        assert_eq!(json["keyPackageHashes"][0]["did"], "did:plc:alice");
        assert_eq!(json["keyPackageHashes"][0]["hash"], "hash-a");

        let encoded = json["welcomeMessage"]
            .as_str()
            .expect("welcomeMessage base64 string");
        assert_eq!(encoded, SINGLE_ENCODED);
        assert_ne!(encoded, DOUBLE_ENCODED);
    }

    #[test]
    fn build_create_convo_request_seeds_empty_create_at_epoch_zero() {
        let input = build_create_convo_request("deadbeef", &[], None, vec![]);

        let json = serde_json::to_value(&input).expect("serialize CreateConvo");
        assert_eq!(json["cipherSuite"], MLS_CIPHER_SUITE);
        assert_eq!(json["currentEpoch"], 0);
        assert!(json.get("initialMembers").is_none());
        assert!(json.get("welcomeMessage").is_none());
        assert!(json.get("keyPackageHashes").is_none());
    }

    #[test]
    fn expired_token_response_detection() {
        assert!(is_expired_token_response(
            StatusCode::BAD_REQUEST,
            br#"{"error":"ExpiredToken","message":"Token has expired"}"#
        ));
        assert!(is_expired_token_response(
            StatusCode::UNAUTHORIZED,
            br#"{"error":"ExpiredToken"}"#
        ));
        assert!(!is_expired_token_response(
            StatusCode::BAD_REQUEST,
            br#"{"error":"InvalidRequest","message":"ExpiredToken flow not allowed here"}"#
        ));
        assert!(!is_expired_token_response(
            StatusCode::UNAUTHORIZED,
            br#"{"error":"AuthRequired"}"#
        ));
        assert!(!is_expired_token_response(
            StatusCode::NOT_FOUND,
            br#"{"error":"ExpiredToken"}"#
        ));
    }

    #[tokio::test]
    async fn app_password_requests_require_delivery_tokens_and_preserve_pds_access() {
        use axum::{extract::Query, http::HeaderMap, routing::get, Json, Router};
        let pds = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pds_url = format!("http://{}", pds.local_addr().unwrap());
        let router = Router::new()
            .route(
                "/xrpc/com.atproto.server.getServiceAuth",
                get(|Query(query): Query<HashMap<String, String>>| async move {
                    if query["lxm"] == "blue.catbird.chat.getOwnDevices" {
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({"token": "test-account-token"})),
                        )
                    } else {
                        (StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({})))
                    }
                }),
            )
            .route(
                "/xrpc/com.atproto.server.getSession",
                get(|headers: HeaderMap| async move {
                    assert_eq!(headers["authorization"], "Bearer test-account-token");
                    Json(serde_json::json!({"active": true}))
                }),
            );
        let server = tokio::spawn(async move { axum::serve(pds, router).await.unwrap() });

        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let handle = "alice.test";
        let session = TokenSession::restore(
            handle.into(),
            did.into(),
            "test-account-token".into(),
            "test-refresh-token".into(),
            pds_url.clone(),
        )
        .await
        .unwrap();
        let temp = tempfile::tempdir().unwrap();
        let db = Database::open(&temp.path().join("chat.db"), "test-db-key")
            .await
            .unwrap();
        let service = ChatService::new(
            AuthMethod::AppPassword {
                did: did.into(),
                handle: handle.into(),
                pds_url,
            },
            Some(session),
            Arc::new(db),
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        );

        let error = service
            .get_service_token("blue.catbird.partridge.getRecoveryShareCapabilities")
            .await
            .unwrap_err();
        assert!(matches!(error, CatmosError::AuthFailed(message) if message.contains("503")));
        let echoed = service
            .get_service_token("blue.catbird.chat.getOwnDevices")
            .await
            .unwrap_err();
        assert!(
            matches!(echoed, CatmosError::AuthFailed(message) if message.contains("separate service token"))
        );
        let info: serde_json::Value = service
            .xrpc_query("com.atproto.server.getSession", &[])
            .await
            .unwrap();
        assert_eq!(info["active"], true);
        server.abort();
        service.db.close().await;
    }

    #[tokio::test]
    async fn chat_service_unified_client_executes_create_send_and_sync() {
        std::env::set_var("CATMOS_TEST_KEYCHAIN_FALLBACK", "1");
        let tmp = tempfile::tempdir().expect("tempdir");
        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let db_path = tmp.path().join("catmos.db");
        let db = Arc::new(
            Database::open(&db_path, "test-sqlcipher-key-0123456789abcdef")
                .await
                .expect("open db"),
        );
        let auth = AuthMethod::OAuth {
            did: did.to_string(),
            nest_url: "https://swan.place".to_string(),
            session_cookie: "mock-session-bearer".to_string(),
        };
        let service = ChatService::new(
            auth,
            None,
            db,
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        );

        let unified = Arc::new(
            crate::CliUnifiedMlsClient::open_live_for_testing(
                tmp.path().join("unified"),
                did,
                true,
            )
            .expect("open live unified client"),
        );
        unified
            .enroll_with_fixture_grant()
            .expect("enroll unified client");
        service.set_unified_client(unified).await;

        let created = service
            .create_conversation("CLI Unified Room", &[], Some("X-Wing unified"))
            .await
            .expect("create unified conversation");
        assert_eq!(created.name.as_deref(), Some("CLI Unified Room"));
        assert!(uuid::Uuid::parse_str(&created.conversation_id).is_ok());

        let sent = service
            .send_message(&created.conversation_id, "hello from unified cli")
            .await
            .expect("send message via CatbirdMlsClient");
        assert!(uuid::Uuid::parse_str(&sent.id).is_ok());
        assert!(matches!(
            sent.content,
            crate::types::MessageContent::Text(ref t) if t == "hello from unified cli"
        ));

        service
            .full_sync()
            .await
            .expect("full_sync via unified client");
        let convos = service.conversations().await;
        assert_eq!(convos.len(), 1);
        assert_eq!(convos[0].conversation_id, created.conversation_id);

        let epoch = service
            .get_epoch(&created.conversation_id)
            .await
            .expect("get_epoch via unified client");
        assert_eq!(epoch, created.epoch);

        let messages = service
            .fetch_messages(&created.conversation_id, 50)
            .await
            .expect("fetch_messages via unified client");
        assert_eq!(messages.len(), 1);
        assert!(matches!(
            messages[0].content,
            crate::types::MessageContent::Text(ref t) if t == "hello from unified cli"
        ));
        service.db.close().await;
    }

    #[tokio::test]
    async fn send_is_confirmed_before_the_backup_flush_and_a_backup_failure_is_reported() {
        std::env::set_var("CATMOS_TEST_KEYCHAIN_FALLBACK", "1");
        let tmp = tempfile::tempdir().expect("tempdir");
        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let db = Arc::new(
            Database::open(
                &tmp.path().join("catmos.db"),
                "test-sqlcipher-key-0123456789abcdef",
            )
            .await
            .expect("open db"),
        );
        let service = ChatService::new(
            AuthMethod::OAuth {
                did: did.to_string(),
                nest_url: "https://swan.place".to_string(),
                session_cookie: "mock-session-bearer".to_string(),
            },
            None,
            db,
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        );
        let unified = Arc::new(
            crate::CliUnifiedMlsClient::open_for_testing(tmp.path().join("unified"), did, true)
                .expect("open unified client"),
        );
        unified.enroll_with_fixture_grant().expect("enroll");
        service.set_unified_client(Arc::clone(&unified)).await;
        let room = service
            .create_conversation("room", &[], None)
            .await
            .expect("create conversation")
            .conversation_id;
        let queued = |sdk: &catbird_mls::CatbirdMlsClient, cid: &str| {
            sdk.list_pending_labyrinth_queue(Some(cid), 10)
                .expect("backup queue")
                .len()
        };

        // Confirmed while the message still waits for backup; finished by the time we return.
        let (seen, accepted) = std::sync::mpsc::channel();
        let sdk = Arc::clone(unified.sdk());
        let cid = room.clone();
        let sent = service
            .send_message_confirming(&room, "first", move |_| {
                seen.send(queued(&sdk, &cid)).expect("report");
            })
            .await
            .expect("send");
        assert_eq!(accepted.try_recv().expect("confirmed once"), 1);
        assert_eq!(sent.backup_error, None);
        assert_eq!(queued(unified.sdk(), &room), 0);

        // Closing storage right after acceptance makes the backup that follows fail.
        let (seen, accepted) = std::sync::mpsc::channel();
        let sdk = Arc::clone(unified.sdk());
        let sent = service
            .send_message_confirming(&room, "second", move |message| {
                sdk.prepare_for_background().expect("close storage");
                seen.send(message.id.clone()).expect("report");
            })
            .await
            .expect("an accepted message stays sent when backup fails");
        assert_eq!(
            accepted.try_recv().expect("confirmed once"),
            sent.message.id
        );
        assert!(sent.backup_error.is_some());
        service.db.close().await;
    }

    #[tokio::test]
    async fn unified_fetch_preserves_verified_data_when_another_conversation_fails_sync() {
        std::env::set_var("CATMOS_TEST_KEYCHAIN_FALLBACK", "1");
        let tmp = tempfile::tempdir().expect("tempdir");
        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let db = Arc::new(
            Database::open(
                &tmp.path().join("catmos.db"),
                "test-sqlcipher-key-0123456789abcdef",
            )
            .await
            .expect("open db"),
        );
        let service = ChatService::new(
            AuthMethod::OAuth {
                did: did.to_string(),
                nest_url: "https://swan.place".to_string(),
                session_cookie: "mock-session-bearer".to_string(),
            },
            None,
            db,
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        );
        let unified = Arc::new(
            crate::CliUnifiedMlsClient::open_live_for_testing(
                tmp.path().join("unified"),
                did,
                true,
            )
            .expect("open unified client"),
        );
        unified.enroll_with_fixture_grant().expect("enroll");
        service.set_unified_client(Arc::clone(&unified)).await;

        let healthy = service
            .create_conversation("healthy", &[], None)
            .await
            .expect("create healthy conversation");
        service
            .send_message(&healthy.conversation_id, "verified healthy data")
            .await
            .expect("send healthy message");
        let failed = service
            .create_conversation("failed", &[], None)
            .await
            .expect("create failed conversation");
        unified.append_unverified_entry(&failed.conversation_id);

        let messages = service
            .fetch_messages(&healthy.conversation_id, 50)
            .await
            .expect("partial sync must still hydrate healthy verified data");
        assert!(messages.iter().any(|message| {
            matches!(
                &message.content,
                crate::types::MessageContent::Text(text) if text == "verified healthy data"
            )
        }));

        let error = unified
            .sdk()
            .sync()
            .expect_err("failed conversation remains visible");
        match error {
            catbird_mls::MLSError::SyncIncomplete { failures, .. } => {
                assert!(failures
                    .iter()
                    .any(|failure| failure.conversation_id == failed.conversation_id));
            }
            other => panic!("unexpected sync error: {other}"),
        }
        service.db.close().await;
    }

    #[tokio::test]
    async fn viewing_messages_advances_read_state_monotonically_without_regressing() {
        use crate::auth::AuthMethod;
        use crate::storage::aliases::AliasStore;
        use crate::storage::config::Config;
        use crate::storage::db::Database;
        use crate::types::{Message, MessageContent};

        std::env::set_var("CATMOS_TEST_KEYCHAIN_FALLBACK", "1");
        let tmp = tempfile::tempdir().expect("tempdir");
        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let db = Arc::new(
            Database::open(
                &tmp.path().join("read-state.db"),
                "test-sqlcipher-key-0123456789abcdef",
            )
            .await
            .expect("open db"),
        );
        let service = ChatService::new(
            AuthMethod::OAuth {
                did: did.to_string(),
                nest_url: "https://swan.place".to_string(),
                session_cookie: "mock-session-bearer".to_string(),
            },
            None,
            db,
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        );

        let observed = Arc::new(std::sync::Mutex::new(Vec::<(String, u64)>::new()));
        let observed_ref = Arc::clone(&observed);
        service
            .set_read_state_override_for_testing(Some(Arc::new(move |convo_id, seq| {
                observed_ref
                    .lock()
                    .unwrap()
                    .push((convo_id.to_string(), seq));
                Ok(crate::MailboxReadStateRecord {
                    conversation_id: convo_id.to_string(),
                    read_through_seq: seq,
                    updated_at: "2026-11-14T10:00:00Z".to_string(),
                })
            })))
            .await;

        let now = chrono::Utc::now();
        let unconfirmed = vec![Message {
            id: "m0".to_string(),
            convo_id: "convo-1".to_string(),
            sender_did: Some(did.to_string()),
            content: MessageContent::Text("unconfirmed".to_string()),
            epoch: 1,
            seq: 0,
            created_at: now,
        }];
        assert_eq!(ChatService::max_viewed_message_seq(&unconfirmed), None);
        assert!(service
            .advance_read_state("convo-1", 0)
            .await
            .unwrap()
            .is_none());

        let batch = vec![
            Message {
                id: "m1".to_string(),
                convo_id: "convo-1".to_string(),
                sender_did: Some(did.to_string()),
                content: MessageContent::Text("one".to_string()),
                epoch: 1,
                seq: 4,
                created_at: now,
            },
            Message {
                id: "m2".to_string(),
                convo_id: "convo-1".to_string(),
                sender_did: Some(did.to_string()),
                content: MessageContent::Text("two".to_string()),
                epoch: 1,
                seq: 9,
                created_at: now,
            },
        ];
        let max_seq = ChatService::max_viewed_message_seq(&batch).expect("max seq");
        assert_eq!(max_seq, 9);

        let r1 = service
            .advance_read_state("convo-1", max_seq)
            .await
            .unwrap()
            .expect("record");
        assert_eq!(r1.read_through_seq, 9);

        // Lower or equal candidate sequence must preserve MAX without issuing duplicate Space writes.
        let r2 = service
            .advance_read_state("convo-1", 5)
            .await
            .unwrap()
            .expect("cached max");
        assert_eq!(r2.read_through_seq, 9);
        assert_eq!(
            observed.lock().unwrap().as_slice(),
            &[("convo-1".to_string(), 9)]
        );
        service.db.close().await;
    }

    #[tokio::test]
    async fn chat_service_enforces_https_redirects_bounded_reads_and_truncated_xrpc_errors() {
        use axum::routing::get;
        use axum::Router;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tmp = tempfile::tempdir().unwrap();
        let db = Arc::new(
            Database::open(&tmp.path().join("policy.db"), "test-db-key")
                .await
                .unwrap(),
        );

        // 1. build_request rejects non-HTTPS remote and non-HTTP schemes.
        for bad_url in [
            "http://api.catbird.blue",
            "file:///etc/passwd",
            "javascript:alert(1)",
        ] {
            let oauth_svc = ChatService::new(
                AuthMethod::OAuth {
                    did: "did:plc:test".into(),
                    nest_url: bad_url.into(),
                    session_cookie: "secret-cookie".into(),
                },
                None,
                Arc::clone(&db),
                Config::default(),
                Arc::new(RwLock::new(AliasStore::default())),
            );
            assert!(
                matches!(
                    oauth_svc.build_request("com.atproto.server.getSession", "secret"),
                    Err(CatmosError::Config(_))
                ),
                "expected Config error for OAuth nest_url {bad_url}"
            );

            let ap_svc = ChatService::new(
                AuthMethod::AppPassword {
                    did: "did:plc:test".into(),
                    handle: "alice.test".into(),
                    pds_url: bad_url.into(),
                },
                None,
                Arc::clone(&db),
                Config::default(),
                Arc::new(RwLock::new(AliasStore::default())),
            );
            assert!(
                matches!(
                    ap_svc.build_request("com.atproto.server.getSession", "secret"),
                    Err(CatmosError::Config(_))
                ),
                "expected Config error for AppPassword pds_url {bad_url}"
            );
        }

        // Loopback is rejected when explicitly disabled.
        let strict_loopback_svc = ChatService::new(
            AuthMethod::OAuth {
                did: "did:plc:test".into(),
                nest_url: "http://127.0.0.1:8080".into(),
                session_cookie: "secret-cookie".into(),
            },
            None,
            Arc::clone(&db),
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        )
        .with_allow_loopback(false);
        assert!(matches!(
            strict_loopback_svc.build_request("com.atproto.server.getSession", "secret"),
            Err(CatmosError::Config(_))
        ));

        // 2. xrpc_exchange rejects redirects, enforces size caps, and truncates error snippets.
        let sink_hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&sink_hits);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route(
                "/xrpc/com.atproto.test.redirect",
                get(|| async { (StatusCode::FOUND, [("location", "/sink")]) }),
            )
            .route(
                "/sink",
                get(move || {
                    let counter = Arc::clone(&counter);
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        "redirected"
                    }
                }),
            )
            .route(
                "/xrpc/com.atproto.test.oversized",
                get(|| async { "x".repeat(256) }),
            )
            .route(
                "/xrpc/com.atproto.test.longError",
                get(|| async { (StatusCode::BAD_REQUEST, "E".repeat(4096)) }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let svc = ChatService::new(
            AuthMethod::OAuth {
                did: "did:plc:test".into(),
                nest_url: format!("http://{addr}"),
                session_cookie: "secret-cookie".into(),
            },
            None,
            Arc::clone(&db),
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        )
        .with_allow_loopback(true);

        // Redirect rejected and never followed.
        let redir_err = svc
            .xrpc_exchange("com.atproto.test.redirect", &[], None)
            .await
            .unwrap_err();
        assert!(redir_err.to_string().contains("redirect"), "{redir_err}");
        assert_eq!(sink_hits.load(Ordering::SeqCst), 0);

        // Oversized response rejected when exceeding cap.
        let capped_svc = svc.clone().with_max_response_bytes(128);
        let size_err = capped_svc
            .xrpc_exchange("com.atproto.test.oversized", &[], None)
            .await
            .unwrap_err();
        assert!(size_err.to_string().contains("size limit"), "{size_err}");

        // Long upstream error body is truncated in CatmosError::Xrpc.
        let long_err = svc
            .xrpc_exchange("com.atproto.test.longError", &[], None)
            .await
            .unwrap_err();
        let msg = long_err.to_string();
        assert!(msg.ends_with("..."), "expected truncated error: {msg}");
        assert!(
            msg.len() < crate::http_policy::MAX_XRPC_ERROR_SNIPPET_BYTES + 128,
            "error snippet was not bounded: len={}",
            msg.len()
        );

        server.abort();
        db.close().await;
    }

    #[tokio::test]
    async fn resolve_unified_conversation_id_uses_in_memory_cache_fast_path() {
        std::env::set_var("CATMOS_TEST_KEYCHAIN_FALLBACK", "1");
        let root = std::env::temp_dir().join(format!(
            "catmos-resolve-cache-fast-path-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("mkdir test root");

        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let db = Arc::new(
            Database::open(
                &root.join("resolve-cache.db"),
                "test-sqlcipher-key-0123456789abcdef",
            )
            .await
            .expect("open db"),
        );
        let service = ChatService::new(
            AuthMethod::OAuth {
                did: did.to_string(),
                nest_url: "http://127.0.0.1:9".to_string(),
                session_cookie: "mock".to_string(),
            },
            None,
            db,
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        );

        let (client, native) =
            crate::CliUnifiedMlsClient::open_local_fixture(&root.join("native"), did)
                .expect("open native fixture");
        native
            .write_tx(|tx| {
                tx.upsert_conversation(&catbird_mls::storage::ConversationRow {
                    conversation_id: "convo-uncached".to_string(),
                    group_id: vec![0xab, 0xcd],
                    epoch: 1,
                    generation: 0,
                    last_seq: 0,
                    sequencer_did: "did:web:localhost".into(),
                    title: None,
                    space_uri: None,
                    unread_count: 0,
                    updated_at_ms: 1,
                })
            })
            .expect("seed uncached convo");
        let unified = Arc::new(client);

        *service.conversations.write().await = vec![Conversation {
            conversation_id: "convo-cached-canonical".to_string(),
            group_id: "01020304".to_string(),
            name: Some("Cached".to_string()),
            description: None,
            creator: did.to_string(),
            epoch: 1,
            cipher_suite: MLS_CIPHER_SUITE.to_string(),
            members: Vec::new(),
            created_at: chrono::Utc::now(),
            last_message_at: None,
            unread_count: 0,
            alias: None,
            metadata_version: None,
            metadata_blob_locator: None,
            avatar_blob_locator: None,
            avatar_bytes: None,
            avatar_content_type: None,
        }];

        // Fast path by canonical conversation ID (including case-insensitive + whitespace).
        let by_id = service
            .resolve_unified_conversation_id(&unified, "  CONVO-CACHED-CANONICAL ")
            .await
            .expect("resolve cached id");
        assert_eq!(by_id, "convo-cached-canonical");
        assert_eq!(
            service
                .resolve_list_conversations_calls
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );

        // Fast path by cached group_id hex.
        let by_gid = service
            .resolve_unified_conversation_id(&unified, "01020304")
            .await
            .expect("resolve cached group_id");
        assert_eq!(by_gid, "convo-cached-canonical");
        assert_eq!(
            service
                .resolve_list_conversations_calls
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );

        // Uncached group_id falls back to sdk.list_conversations.
        let uncached = service
            .resolve_unified_conversation_id(&unified, "abcd")
            .await
            .expect("resolve uncached group_id");
        assert_eq!(uncached, "convo-uncached");
        assert_eq!(
            service
                .resolve_list_conversations_calls
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );

        service.db.close().await;
        let _ = std::fs::remove_dir_all(&root);
    }
}
