use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use reqwest::StatusCode;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};
use tracing::{debug, info, warn};

use crate::auth::{AuthMethod, TokenSession};
use crate::error::{CatmosError, Result};
use crate::mls::{KEY_PACKAGE_LOW_THRESHOLD, KEY_PACKAGE_TARGET, MLS_CIPHER_SUITE};
use crate::recovery::{
    GroupInfo404Tracker, QuarantineExitReason, QuarantineReason, RecoveryTracker,
};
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
    pub(crate) auth: AuthMethod,
    pub(crate) token_session: Option<TokenSession>,
    pub db: Arc<Database>,
    pub(crate) config: Config,
    pub(crate) aliases: Arc<RwLock<AliasStore>>,
    pub(crate) conversations: Arc<RwLock<Vec<Conversation>>>,
    pub(crate) handle_cache: Arc<RwLock<HashMap<String, String>>>,
    pub(crate) recovery_tracker: Arc<Mutex<RecoveryTracker>>,
    #[allow(dead_code)]
    pub(crate) groupinfo_404_tracker: Arc<Mutex<GroupInfo404Tracker>>,
    pub(crate) inventory_session: Arc<RwLock<Option<(String, String)>>>,
    pub(crate) quarantine_events: tokio::sync::broadcast::Sender<QuarantineEvent>,
    pub(crate) unified_client: Arc<RwLock<Option<Arc<crate::CliUnifiedMlsClient>>>>,
    pub(crate) last_advanced_read_seq: Arc<Mutex<HashMap<String, u64>>>,
    pub(crate) read_state_override: Arc<Mutex<Option<Arc<ReadStateOverrideFn>>>>,
}

impl ChatService {
    pub fn new(
        auth: AuthMethod,
        token_session: Option<TokenSession>,
        db: Arc<Database>,
        config: Config,
        aliases: Arc<RwLock<AliasStore>>,
    ) -> Self {
        Self {
            http: reqwest::Client::new(),
            auth,
            token_session,
            db,
            config,
            aliases,
            conversations: Arc::new(RwLock::new(Vec::new())),
            handle_cache: Arc::new(RwLock::new(HashMap::new())),
            recovery_tracker: Arc::new(Mutex::new(RecoveryTracker::new())),
            groupinfo_404_tracker: Arc::new(Mutex::new(GroupInfo404Tracker::new())),
            inventory_session: Arc::new(RwLock::new(None)),
            quarantine_events: tokio::sync::broadcast::channel(32).0,
            unified_client: Arc::new(RwLock::new(None)),
            last_advanced_read_seq: Arc::new(Mutex::new(HashMap::new())),
            read_state_override: Arc::new(Mutex::new(None)),
        }
    }

    pub async fn conversations(&self) -> Vec<Conversation> {
        let guard = self.conversations.read().await;
        guard.clone()
    }

    pub fn subscribe_quarantine_events(&self) -> tokio::sync::broadcast::Receiver<QuarantineEvent> {
        self.quarantine_events.subscribe()
    }

    pub async fn set_unified_client(&self, client: Arc<crate::CliUnifiedMlsClient>) {
        *self.unified_client.write().await = Some(client);
    }

    pub async fn unified_client(&self) -> Option<Arc<crate::CliUnifiedMlsClient>> {
        self.unified_client.read().await.clone()
    }

    pub async fn require_unified_client(&self) -> Result<Arc<crate::CliUnifiedMlsClient>> {
        self.unified_client().await.ok_or_else(|| {
            CatmosError::Other(
                "MLS/Spaces client is disabled by default (ctl #2). Run `catmos labyrinth enable` first."
                    .to_string(),
            )
        })
    }

    pub(crate) async fn refresh_unified_bearer(&self, unified: &crate::CliUnifiedMlsClient) {
        let bearer = if let Some(ref sess) = self.token_session {
            sess.current_bearer().await.ok()
        } else {
            match &self.auth {
                AuthMethod::OAuth { session_cookie, .. } => Some(session_cookie.clone()),
                AuthMethod::AppPassword { .. } => None,
            }
        };
        if bearer.is_some() {
            unified.set_bearer_token(bearer);
        }
    }

    pub(crate) async fn resolve_unified_conversation_id(
        &self,
        unified: &Arc<crate::CliUnifiedMlsClient>,
        input: &str,
    ) -> Result<String> {
        let trimmed = input.trim().to_string();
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
        let mut rows = tokio::task::spawn_blocking(move || sdk.list_messages(&cid, None, limit))
            .await
            .map_err(|e| CatmosError::Other(format!("join unified list_messages: {e}")))?
            .map_err(|e| CatmosError::Other(e.to_string()))?;
        rows.reverse();

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let created_at = chrono::DateTime::from_timestamp_millis(row.created_at_ms)
                .unwrap_or_else(chrono::Utc::now);
            let msg = crate::types::Message {
                id: row.message_id,
                convo_id: convo_id.to_string(),
                sender_did: Some(row.sender_did),
                content: super::messages::parse_message_content(&row.plaintext_json),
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
        if self.recovery_tracker.lock().await.is_quarantined(convo_id) {
            return true;
        }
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
        let was_quarantined = self
            .recovery_tracker
            .lock()
            .await
            .clear_quarantine(convo_id);
        let _ = self.db.clear_quarantine(convo_id).await;
        if was_quarantined || was_persisted {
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
        let bearer = self.get_service_token(nsid).await?;
        let (url, headers) = self.build_request(nsid, &bearer)?;
        debug!("XRPC POST {nsid} -> {url}");

        let resp = self
            .http
            .post(&url)
            .headers(headers)
            .json(input)
            .send()
            .await
            .map_err(|e| CatmosError::Network(e.to_string()))?;

        let status = resp.status();
        let body_bytes = resp
            .bytes()
            .await
            .map_err(|e| CatmosError::Network(e.to_string()))?;

        let body_bytes = if self.should_retry_after_refresh(status, &body_bytes) {
            self.refresh_bearer().await?;
            let fresh_bearer = self.get_service_token(nsid).await?;
            let (url, headers) = self.build_request(nsid, &fresh_bearer)?;
            debug!("XRPC POST {nsid} retry after refresh -> {url}");
            let retry_resp = self
                .http
                .post(&url)
                .headers(headers)
                .json(input)
                .send()
                .await
                .map_err(|e| CatmosError::Network(e.to_string()))?;
            let retry_status = retry_resp.status();
            let retry_bytes = retry_resp
                .bytes()
                .await
                .map_err(|e| CatmosError::Network(e.to_string()))?;
            if !retry_status.is_success() {
                let body_str = String::from_utf8_lossy(&retry_bytes);
                return Err(CatmosError::Xrpc(format!(
                    "{nsid} returned {retry_status}: {body_str}"
                )));
            }
            retry_bytes
        } else {
            if !status.is_success() {
                let body_str = String::from_utf8_lossy(&body_bytes);
                return Err(CatmosError::Xrpc(format!(
                    "{nsid} returned {status}: {body_str}"
                )));
            }
            body_bytes
        };

        serde_json::from_slice::<Resp>(&body_bytes)
            .map_err(|e| CatmosError::Xrpc(format!("Failed to parse {nsid} response: {e}")))
    }

    pub async fn xrpc_post_raw<Resp: DeserializeOwned>(
        &self,
        nsid: &str,
        body_json: &[u8],
    ) -> Result<Resp> {
        let bearer = self.get_service_token(nsid).await?;
        let (url, mut headers) = self.build_request(nsid, &bearer)?;
        headers.insert(
            reqwest::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        debug!("XRPC POST (raw) {nsid} -> {url}");

        let resp = self
            .http
            .post(&url)
            .headers(headers)
            .body(body_json.to_vec())
            .send()
            .await
            .map_err(|e| CatmosError::Network(e.to_string()))?;

        let status = resp.status();
        let body_bytes = resp
            .bytes()
            .await
            .map_err(|e| CatmosError::Network(e.to_string()))?;

        let body_bytes = if self.should_retry_after_refresh(status, &body_bytes) {
            self.refresh_bearer().await?;
            let fresh_bearer = self.get_service_token(nsid).await?;
            let (url, mut headers) = self.build_request(nsid, &fresh_bearer)?;
            headers.insert(
                reqwest::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            debug!("XRPC POST (raw) {nsid} retry after refresh -> {url}");
            let retry_resp = self
                .http
                .post(&url)
                .headers(headers)
                .body(body_json.to_vec())
                .send()
                .await
                .map_err(|e| CatmosError::Network(e.to_string()))?;
            let retry_status = retry_resp.status();
            let retry_bytes = retry_resp
                .bytes()
                .await
                .map_err(|e| CatmosError::Network(e.to_string()))?;
            if !retry_status.is_success() {
                let body_str = String::from_utf8_lossy(&retry_bytes);
                return Err(CatmosError::Xrpc(format!(
                    "{nsid} returned {retry_status}: {body_str}"
                )));
            }
            retry_bytes
        } else {
            if !status.is_success() {
                let body_str = String::from_utf8_lossy(&body_bytes);
                return Err(CatmosError::Xrpc(format!(
                    "{nsid} returned {status}: {body_str}"
                )));
            }
            body_bytes
        };

        serde_json::from_slice::<Resp>(&body_bytes)
            .map_err(|e| CatmosError::Xrpc(format!("Failed to parse {nsid} response: {e}")))
    }

    pub async fn xrpc_query<R: DeserializeOwned>(
        &self,
        nsid: &str,
        params: &[(&str, &str)],
    ) -> Result<R> {
        let mut query_params: Vec<(&str, &str)> = params.to_vec();
        let mut device_id_holder = String::new();
        if !params.iter().any(|(k, _)| *k == "actorDeviceId") {
            if let Ok(dev_id) = self.actor_device_id().await {
                device_id_holder = dev_id;
            }
        }
        if !device_id_holder.is_empty() {
            query_params.push(("actorDeviceId", &device_id_holder));
        }

        let bearer = self.get_service_token(nsid).await?;
        let (url, headers) = self.build_request(nsid, &bearer)?;
        debug!("XRPC GET {nsid} -> {url}");

        let resp = self
            .http
            .get(&url)
            .headers(headers)
            .query(&query_params)
            .send()
            .await
            .map_err(|e| CatmosError::Network(e.to_string()))?;

        let status = resp.status();
        let body_bytes = resp
            .bytes()
            .await
            .map_err(|e| CatmosError::Network(e.to_string()))?;

        let is_sensitive_device_endpoint = nsid.contains("getOwnDevices")
            || nsid.contains("enrollDevice")
            || nsid.contains("rebindDeviceAuthentication")
            || nsid.contains("revokeDevice");

        let body_bytes = if self.should_retry_after_refresh(status, &body_bytes) {
            self.refresh_bearer().await?;
            let fresh_bearer = self.get_service_token(nsid).await?;
            let (url, headers) = self.build_request(nsid, &fresh_bearer)?;
            debug!("XRPC GET {nsid} retry after refresh -> {url}");
            let retry_resp = self
                .http
                .get(&url)
                .headers(headers)
                .query(&query_params)
                .send()
                .await
                .map_err(|e| CatmosError::Network(e.to_string()))?;
            let retry_status = retry_resp.status();
            let retry_bytes = retry_resp
                .bytes()
                .await
                .map_err(|e| CatmosError::Network(e.to_string()))?;
            if !retry_status.is_success() {
                let body_str = String::from_utf8_lossy(&retry_bytes);
                return Err(CatmosError::Xrpc(format!(
                    "{nsid} returned {retry_status}: {body_str}"
                )));
            }
            retry_bytes
        } else {
            if !status.is_success() {
                let body_str = String::from_utf8_lossy(&body_bytes);
                return Err(CatmosError::Xrpc(format!(
                    "{nsid} returned {status}: {body_str}"
                )));
            }
            body_bytes
        };

        if !is_sensitive_device_endpoint {
            let sample_len = body_bytes.len().min(500);
            tracing::debug!(
                "XRPC {nsid} raw: {}",
                String::from_utf8_lossy(&body_bytes[..sample_len])
            );
        }
        serde_json::from_slice::<R>(&body_bytes).map_err(|e| {
            if is_sensitive_device_endpoint {
                CatmosError::Xrpc(format!("Failed to parse {nsid}: {e}"))
            } else {
                let sample_len = body_bytes.len().min(300);
                CatmosError::Xrpc(format!(
                    "Failed to parse {nsid}: {e}\nBody: {}",
                    String::from_utf8_lossy(&body_bytes[..sample_len])
                ))
            }
        })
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
            (AuthMethod::OAuth { session_cookie, .. }, _) => Ok(session_cookie.clone()),
            (AuthMethod::AppPassword { pds_url, .. }, Some(sess)) => {
                let access_token = sess.current_bearer().await?;
                if !crate::mls::is_delivery_service_method(nsid) {
                    return Ok(access_token);
                }

                let proxy = crate::mls::atproto_proxy_header_value();
                let audience = proxy.split('#').next().unwrap_or(&proxy);
                let result = crate::mls::mint_delivery_service_token(
                    &self.http,
                    pds_url,
                    audience,
                    nsid,
                    &access_token,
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
                            &self.http, pds_url, audience, nsid, &refreshed,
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

    pub(crate) async fn current_bearer(&self) -> Result<String> {
        match (&self.auth, &self.token_session) {
            (AuthMethod::OAuth { session_cookie, .. }, _) => Ok(session_cookie.clone()),
            (_, Some(sess)) => sess.current_bearer().await,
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

    pub async fn list_devices(&self) -> Result<Vec<Device>> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let self_did = self.did().to_string();
        let u = Arc::clone(&unified);
        let infos = tokio::task::spawn_blocking(move || u.list_devices())
            .await
            .map_err(|e| CatmosError::Other(format!("join unified list_devices: {e}")))?
            .map_err(|e| CatmosError::Other(e.to_string()))?;
        Ok(infos
            .into_iter()
            .map(|d| {
                let base_name = d.device_name.unwrap_or_else(|| d.device_id.clone());
                let current_tag = if d.is_current_device {
                    " [current]"
                } else {
                    ""
                };
                let device_name = format!("{base_name} [{}]{current_tag}", d.status);
                Device {
                    mls_did: format!("{self_did}#{}", d.device_id),
                    device_id: d.device_id,
                    device_name,
                }
            })
            .collect())
    }

    pub async fn get_key_package_status(&self) -> Result<KeyPackageStatus> {
        let actor_device_id = self.actor_device_id().await?;
        let resp: serde_json::Value = self
            .xrpc_query(
                "blue.catbird.chat.getOwnDevices",
                &[("actorDeviceId", &actor_device_id)],
            )
            .await?;

        if let Some(items) = resp.get("items").and_then(|v| v.as_array()) {
            for item in items {
                let dev = item.get("device").unwrap_or(item);
                let dev_id = dev.get("deviceId").and_then(|v| v.as_str()).unwrap_or("");
                if dev_id == actor_device_id || items.len() == 1 {
                    let avail = dev
                        .get("availablePackageCount")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    return Ok(KeyPackageStatus {
                        available: avail as u64,
                        target: KEY_PACKAGE_TARGET,
                        needs_replenish: (avail as u64) < KEY_PACKAGE_LOW_THRESHOLD,
                    });
                }
            }
        }

        if let Some(stats) = resp.get("stats") {
            let avail = stats
                .get("totalAvailable")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            return Ok(KeyPackageStatus {
                available: avail as u64,
                target: KEY_PACKAGE_TARGET,
                needs_replenish: (avail as u64) < KEY_PACKAGE_LOW_THRESHOLD,
            });
        }

        Ok(KeyPackageStatus {
            available: 0,
            target: KEY_PACKAGE_TARGET,
            needs_replenish: true,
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
        let state = self.get_group_state(convo_id).await?;
        let coords = state
            .get("state")
            .and_then(|s| s.get("coordinates"))
            .or_else(|| state.get("coordinates"))
            .ok_or_else(|| {
                CatmosError::Other(format!(
                    "Missing coordinates in conversation state for {convo_id}"
                ))
            })?;
        let th_val = coords.get("treeHash").ok_or_else(|| {
            CatmosError::Other(format!(
                "Missing treeHash in conversation state for {convo_id}"
            ))
        })?;
        if let Some(b64) = th_val
            .as_str()
            .or_else(|| th_val.get("$bytes").and_then(|v| v.as_str()))
        {
            return BASE64
                .decode(b64)
                .map_err(|e| CatmosError::Other(format!("Invalid treeHash base64: {e}")));
        }
        Err(CatmosError::Other(format!(
            "Unsupported treeHash representation for {convo_id}"
        )))
    }

    pub async fn get_group_state(&self, convo_id: &str) -> Result<serde_json::Value> {
        let actor_device_id = self.actor_device_id().await?;
        let resp: serde_json::Value = self
            .xrpc_query(
                "blue.catbird.chat.getConversationState",
                &[
                    ("actorDeviceId", &actor_device_id),
                    ("convoId", convo_id),
                    ("conversationId", convo_id),
                ],
            )
            .await?;
        Ok(resp)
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
            let record = hook(&target_convo_id, candidate_seq)?;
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
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {bearer}"))
                .map_err(|e| CatmosError::AuthFailed(e.to_string()))?,
        );

        let url = match &self.auth {
            AuthMethod::OAuth { nest_url, .. } => format!("{nest_url}/xrpc/{nsid}"),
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

        Ok((url, headers))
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
            .get_service_token("blue.catbird.labyrinth.getRecoveryShareCapabilities")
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
}
