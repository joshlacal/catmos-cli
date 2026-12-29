//! `MlsBridgePort` abstraction and live 5-persona `catmos-core` implementation.
//!
//! `LiveMlsBridgePort` opens all five `swan.place` bird personas (`wren`, `corvid`,
//! `pipit`, `kestrel`, `ctl`) inside a single Rust process using isolated
//! [`catmos_core::storage::config::ProfileContext`] instances and CAB OAuth sessions.
//!
//! Sole-ingress invariant: ONLY `ctl.swan.place` forwards `InboundMlsEvent::Message`
//! and `InboundMlsEvent::MemberJoined` into the bridge ingress pipeline; the other four
//! personas are write/telemetry-only.

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::{mpsc, RwLock};

use catbird_mls::client::ChannelArchiveFlushReport;
use catbird_mls::metadata::{
    verify_two_way_workspace_binding, ChannelHistoryPolicy, ChannelPostPolicy,
    WorkspaceBindingStatus, WorkspaceSpaceRecordObservation, WORKSPACE_CHANNELS_SPACE_TYPE,
};
use catbird_mls::workspaces::{
    channels_space_uri, ChannelAuthOutageState, CreateChannelInput, EnableChannelsInput,
    JoinChannelInput, JoinChannelOd1cInput, WorkspaceClient, DEFAULT_CHANNELS_SKEY,
};
use catmos_core::auth::cab::CabAuth;
use catmos_core::auth::AuthMethod;
use catmos_core::chat::{ChatService, WsEvent};
use catmos_core::groups::GroupHostConfig;
use catmos_core::mls::{get_or_create_db_key_for, KEY_PACKAGE_TARGET, MLS_CIPHER_SUITE};
use catmos_core::storage::aliases::AliasStore;
use catmos_core::storage::config::{Config, ProfileContext};
use catmos_core::storage::db::Database;
use catmos_core::types::MessageContent;
use catmos_core::unified_client::{CliUnifiedMlsClient, PlatformChangeEvent};

use crate::bridge::config::{
    BridgeConfig, BridgeWorkspaceCategorySpec, BridgeWorkspaceMemberSpec, PersonaKind,
};
use crate::bridge::diag::{DiagEngine, MlsFault};

const RECONNECT_STORM_WINDOW_SECS: u64 = 120;
const RECONNECT_STORM_THRESHOLD: usize = 5;
const MAX_PLATFORM_ALERTS: usize = 20;
const MAX_FLUSH_ERRORS: usize = 10;

/// Metadata returned after sending an encrypted MLS message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentMlsMessage {
    /// Actual delivered `message_id` returned by `catbird-mls` (may differ from the
    /// requested outbox UUIDv4 if `catbird-mls` rotated it on `IdempotencyConflict`).
    pub message_id: String,
    pub epoch: u64,
    pub seq: u64,
    pub partridge_flushed_at: Option<i64>,
}

/// Key-package inventory snapshot for a persona.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyPackageTelemetry {
    pub available: u64,
    pub target: u64,
    pub needs_replenish: bool,
}

/// Partridge Spaces backup status snapshot for a persona.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartridgeTelemetry {
    pub enabled: bool,
    pub archive_established: bool,
    pub epoch_seq: u64,
    pub enrolled_devices: usize,
    pub witness_status: String,
    pub has_recovery_code: bool,
    pub last_flush_at: Option<i64>,
    pub recent_flush_errors: Vec<String>,
    #[serde(default)]
    pub v2_channel_batches_flushed: u64,
}

/// Per-persona health telemetry snapshot persisted into `bridge_state.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonaHealthSnapshot {
    pub persona: PersonaKind,
    pub handle: String,
    pub did: String,
    pub ws_state: String,
    pub active_convos: usize,
    pub key_packages: KeyPackageTelemetry,
    pub platform_alerts: Vec<String>,
    pub last_sync_at: Option<i64>,
    pub partridge: PartridgeTelemetry,
}

/// Sanitized message metadata exposed by `mls_inspect_convo` (never carries secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentMessageMeta {
    pub seq: u64,
    pub epoch: u64,
    pub sender_did: Option<String>,
    pub created_at: String,
}

/// Per-conversation diagnostic snapshot persisted into `bridge_state.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConvoInspectSnapshot {
    pub convo_id: String,
    pub group_id: String,
    pub topic: String,
    pub epoch: u64,
    pub cipher_suite: String,
    pub members: Vec<String>,
    pub last_seq: u64,
    pub recent_sync_errors: Vec<String>,
    pub recent_messages: Vec<RecentMessageMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_space_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_rkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_status: Option<String>,
    #[serde(default)]
    pub od1c_enabled: bool,
    #[serde(default)]
    pub auth_outage_active: bool,
}

/// Space-backed Atmosphere Group workspace channel metadata returned by [`MlsBridgePort`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundWorkspaceChannel {
    pub convo_id: String,
    pub workspace_did: String,
    pub channel_space_uri: String,
    pub channel_rkey: String,
    pub category_rkey: Option<String>,
    pub category_name: Option<String>,
    pub name: String,
    pub conversation_kind: String,
    pub binding_status: String,
    pub muted: bool,
    pub members: Vec<String>,
    #[serde(default)]
    pub od1c_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_indexer_did: Option<String>,
}

/// Request to create a Space-backed `#channel` in `channels/default` under a workspace category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceChannelCreateRequest {
    pub workspace_did: String,
    pub host_origin: Option<String>,
    pub host_did: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub category_rkey: Option<String>,
    pub category_name: String,
    pub order: i64,
    pub muted: bool,
    pub member_dids: Vec<String>,
    pub od1c_enabled: bool,
    pub archive_indexer_did: Option<String>,
    pub archive_indexer_endpoint: Option<String>,
}

/// Resolved or created workspace sidebar category (`name` -> Space `rkey` + `order`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrappedWorkspaceCategory {
    pub name: String,
    pub rkey: String,
    pub order: i64,
}

/// Result of bootstrapping or attaching `catmos bridge` to an Atmosphere Group workspace (`W1-8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrappedWorkspaceInfo {
    pub workspace_did: String,
    pub host_origin: String,
    pub host_did: String,
    pub categories: Vec<BootstrappedWorkspaceCategory>,
    pub existing_channels: Vec<BoundWorkspaceChannel>,
    pub member_roles: Vec<BridgeWorkspaceMemberSpec>,
    #[serde(default)]
    pub od1c_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_indexer_did: Option<String>,
}

/// Decrypted inbound MLS text message received via `ctl.swan.place`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundMlsMessage {
    pub convo_id: String,
    pub message_id: String,
    pub sender_did: Option<String>,
    pub plaintext: String,
    pub epoch: u64,
    pub seq: u64,
}

/// Events emitted by [`MlsBridgePort::subscribe_ctl_ingress`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundMlsEvent {
    Message(InboundMlsMessage),
    MemberJoined {
        convo_id: String,
        member_did: String,
    },
    Fault(MlsFault),
}

/// Transport-independent MLS port used by `egress`, `ingress`, and `bridge/mod.rs`.
#[async_trait]
pub trait MlsBridgePort: Send + Sync {
    fn persona_did(&self, p: PersonaKind) -> String;
    fn all_persona_dids(&self) -> HashSet<String>;

    /// Create an MLS group via `ctl.swan.place` and immediately auto-accept / join Welcomes
    /// on the remaining local personas.
    async fn create_group(
        &self,
        name: &str,
        member_dids: &[String],
        desc: Option<&str>,
    ) -> Result<String>;

    /// Bootstrap or attach to an Atmosphere Group workspace (`workspace_did`), ensuring
    /// `Core` / `Streams` / `Topics` categories exist and capturing steward/bot member roles.
    async fn bootstrap_workspace(
        &self,
        workspace_did: &str,
        bootstrap_if_missing: bool,
        host_origin: Option<&str>,
        host_did: Option<&str>,
        categories: &[BridgeWorkspaceCategorySpec],
        member_roles: &[BridgeWorkspaceMemberSpec],
    ) -> Result<BootstrappedWorkspaceInfo>;

    /// Create a Space-backed MLS channel (`conversationKind = "channel"`) in `channels/default`
    /// with two-way `workspaceBinding` and a `blue.catbird.chat.channel` Space record.
    async fn create_workspace_channel(
        &self,
        req: &WorkspaceChannelCreateRequest,
    ) -> Result<BoundWorkspaceChannel>;

    /// Send an encrypted message from `persona` using caller-supplied canonical UUIDv4 `msg_id`.
    async fn send_message(
        &self,
        persona: PersonaKind,
        convo_id: &str,
        msg_id: &str,
        text: &str,
    ) -> Result<SentMlsMessage>;

    /// Send an MLS emoji reaction on `message_id`.
    async fn react(
        &self,
        persona: PersonaKind,
        convo_id: &str,
        message_id: &str,
        emoji: &str,
    ) -> Result<()>;

    /// Collect live health & Partridge snapshots across all hosted personas.
    async fn collect_health(&self) -> Vec<PersonaHealthSnapshot>;

    /// Collect conversation snapshots from `ctl.swan.place`'s unified client.
    async fn collect_convo_snapshots(&self) -> Vec<ConvoInspectSnapshot>;

    /// Subscribe to the sole `ctl.swan.place` ingress stream (plus fault notifications from all 5 personas).
    fn subscribe_ctl_ingress(&self) -> mpsc::Receiver<InboundMlsEvent>;

    /// Configure workspace `OD-1C` enforcement and optional standalone Archive Indexer defaults
    /// across all hosted personas (`Task W4-2` / `W3-3`).
    async fn configure_workspace_mode(
        &self,
        _od1c_enabled: bool,
        _archive_indexer_did: Option<&str>,
        _archive_indexer_endpoint: Option<&str>,
    ) -> Result<()> {
        Ok(())
    }

    /// Flush pending Partridge v2 channel archive batches to per-era owner shards and the
    /// standalone Archive Indexer (plus sharded `channelKeyring` to `OwnerMailbox`).
    async fn flush_channel_archive_v2(
        &self,
        _persona: PersonaKind,
        _convo_id: &str,
    ) -> Result<Option<ChannelArchiveFlushReport>> {
        Ok(None)
    }

    /// Collect any currently active Policy B stale-allow channel auth outages.
    async fn collect_channel_auth_outages(&self) -> Vec<ChannelAuthOutageState> {
        Vec::new()
    }
}

// ── Live 5-persona implementation ───────────────────────────────────────────

struct LivePersonaTelemetry {
    ws_state: String,
    reconnect_times: VecDeque<Instant>,
    last_flush_at: Option<i64>,
    last_sync_at: Option<i64>,
    platform_alerts: VecDeque<String>,
    recent_flush_errors: VecDeque<String>,
    recent_sync_errors: HashMap<String, VecDeque<String>>,
    v2_channel_batches_flushed: u64,
}

impl Default for LivePersonaTelemetry {
    fn default() -> Self {
        Self {
            ws_state: "disconnected".to_string(),
            reconnect_times: VecDeque::new(),
            last_flush_at: None,
            last_sync_at: None,
            platform_alerts: VecDeque::new(),
            recent_flush_errors: VecDeque::new(),
            recent_sync_errors: HashMap::new(),
            v2_channel_batches_flushed: 0,
        }
    }
}

struct LivePersonaSession {
    kind: PersonaKind,
    handle: String,
    did: String,
    service: Arc<ChatService>,
    telemetry: Arc<Mutex<LivePersonaTelemetry>>,
}

/// Resolve an explicit `workspace_host` / `workspace_host_did` config override via
/// [`GroupHostConfig::parse`], deriving `did:web:<host>` when `workspace_host` is supplied
/// without an explicit `workspace_host_did`.
pub fn resolve_workspace_host_override(
    host_origin_override: Option<&str>,
    host_did_override: Option<&str>,
) -> Result<Option<(String, String)>> {
    let explicit_origin = host_origin_override
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let explicit_did = host_did_override.map(str::trim).filter(|s| !s.is_empty());
    let Some(raw_origin) = explicit_origin else {
        return Ok(None);
    };
    let parsed = GroupHostConfig::parse(raw_origin, explicit_did)
        .map_err(|e| anyhow!("invalid workspace_host `{raw_origin}`: {e}"))?;
    Ok(Some((
        parsed.origin.as_str().trim_end_matches('/').to_string(),
        parsed.service_did,
    )))
}

fn resolve_bridge_workspace_host(
    ws_client: &WorkspaceClient,
    ws_did: &str,
    host_origin_override: Option<&str>,
    host_did_override: Option<&str>,
) -> Result<(String, String)> {
    if let Some(pair) = resolve_workspace_host_override(host_origin_override, host_did_override)? {
        return Ok(pair);
    }
    let resolved = ws_client
        .host_transport()
        .resolve_group_host(ws_did)
        .map_err(|e| anyhow!("resolve workspace host for {ws_did}: {e}"))?;
    let host_did = host_did_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or(resolved.host_did);
    Ok((resolved.host_origin, host_did))
}

/// Live single-process 5-persona MLS + Partridge host built on `catmos-core::ProfileContext`.
pub struct LiveMlsBridgePort {
    sessions: HashMap<PersonaKind, Arc<LivePersonaSession>>,
    workspace_od1c: Mutex<bool>,
    archive_indexer_did: Mutex<Option<String>>,
    archive_indexer_endpoint: Mutex<Option<String>>,
}

impl LiveMlsBridgePort {
    /// Open all configured bird personas in isolated [`ProfileContext`] environments.
    pub async fn open(cfg: &BridgeConfig) -> Result<Self> {
        let mut sessions = HashMap::new();
        for pcfg in &cfg.personas {
            let ctx = ProfileContext::new(Some(&pcfg.profile))
                .with_context(|| format!("create ProfileContext for {}", pcfg.profile))?;
            Config::prepare_native_profile_for(&ctx)
                .with_context(|| format!("prepare native profile {}", pcfg.profile))?;
            let core_cfg = Config::load_for(&ctx)
                .with_context(|| format!("load catmos config for profile {}", pcfg.profile))?;
            let did = pcfg
                .did
                .clone()
                .or_else(|| core_cfg.default_account.clone())
                .ok_or_else(|| {
                    anyhow!(
                        "persona {} (profile `{}`) has no configured DID; run `catmos --profile {} login {}` first",
                        pcfg.kind,
                        pcfg.profile,
                        pcfg.profile,
                        pcfg.handle
                    )
                })?;

            let account_dir = ctx
                .account_data_dir(&did)
                .with_context(|| format!("resolve account dir for {} ({did})", pcfg.profile))?;
            let db_path = account_dir.join("catmos.db");
            let db_key = get_or_create_db_key_for(&ctx, &did)
                .with_context(|| format!("load SQLCipher key for {} ({did})", pcfg.profile))?;
            let db = Database::open(&db_path, &db_key)
                .await
                .with_context(|| format!("open catmos.db for {} ({did})", pcfg.profile))?;

            // Partridge strictly requires CAB OAuth (`spaces_gate.rs`); open isolated CabAuth via `open_for`.
            if db.get_session_value("auth_method").await?.as_deref() != Some("cab") {
                bail!(
                    "persona {} (profile `{}`) requires CAB OAuth for Partridge; run `catmos --profile {} login {}`",
                    pcfg.kind,
                    pcfg.profile,
                    pcfg.profile,
                    pcfg.handle
                );
            }
            let cab_auth = CabAuth::open_for(&ctx)
                .with_context(|| format!("open CabAuth for profile {}", pcfg.profile))?;
            let account = cab_auth.restore_for_did(&did).await.with_context(|| {
                format!("restore CAB OAuth session for {} ({did})", pcfg.profile)
            })?;
            let pds_endpoint = account.pds.clone();
            let handle = if !account.handle.trim().is_empty() {
                account.handle.clone()
            } else {
                pcfg.handle.clone()
            };
            let auth = AuthMethod::Cab {
                auth: Arc::new(cab_auth),
                account,
            };

            let aliases = Arc::new(RwLock::new(
                AliasStore::load_for(&ctx)
                    .with_context(|| format!("load AliasStore for profile {}", pcfg.profile))?,
            ));
            let home_ds_did = std::env::var("CATMOS_MLS_DS_DID")
                .unwrap_or_else(|_| "did:web:chat.catbird.blue".to_string());
            let home_ds_endpoint = std::env::var("CATMOS_MLS_DS_URL")
                .unwrap_or_else(|_| core_cfg.server.mls_url.clone());
            let storage_root = ctx
                .native_storage_root()
                .with_context(|| format!("resolve native_storage_root for {}", pcfg.profile))?;

            let unified = Arc::new(
                CliUnifiedMlsClient::open_desktop_for(
                    ctx.clone(),
                    storage_root,
                    &did,
                    home_ds_did,
                    home_ds_endpoint,
                    pds_endpoint,
                )
                .with_context(|| format!("open unified MLS client for {}", pcfg.profile))?,
            );
            let _ = unified.set_od1c_enforcement_enabled(cfg.workspace_od1c);

            let service = Arc::new(ChatService::new(
                auth,
                None,
                Arc::new(db),
                core_cfg,
                aliases,
            ));
            service.set_unified_client(unified).await;

            // Initial conversation hydration so local snapshots and members are warm.
            let telemetry = Arc::new(Mutex::new(LivePersonaTelemetry::default()));
            match service.fetch_conversations().await {
                Ok(_) => {
                    if let Ok(mut t) = telemetry.lock() {
                        t.last_sync_at = Some(chrono::Utc::now().timestamp());
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        persona = pcfg.kind.as_str(),
                        error = %e,
                        "initial fetch_conversations failed; bridge will retry on sync"
                    );
                }
            }

            sessions.insert(
                pcfg.kind,
                Arc::new(LivePersonaSession {
                    kind: pcfg.kind,
                    handle,
                    did,
                    service,
                    telemetry,
                }),
            );
        }

        if !sessions.contains_key(&PersonaKind::Ctl) {
            bail!("bridge config must include the `ctl` persona");
        }

        Ok(Self {
            sessions,
            workspace_od1c: Mutex::new(cfg.workspace_od1c),
            archive_indexer_did: Mutex::new(cfg.archive_indexer_did.clone()),
            archive_indexer_endpoint: Mutex::new(cfg.archive_indexer_endpoint.clone()),
        })
    }

    fn session(&self, kind: PersonaKind) -> Result<&Arc<LivePersonaSession>> {
        self.sessions
            .get(&kind)
            .or_else(|| self.sessions.get(&PersonaKind::Ctl))
            .ok_or_else(|| anyhow!("missing session for persona {kind}"))
    }
}

#[async_trait]
impl MlsBridgePort for LiveMlsBridgePort {
    fn persona_did(&self, p: PersonaKind) -> String {
        self.sessions
            .get(&p)
            .or_else(|| self.sessions.get(&PersonaKind::Ctl))
            .map(|s| s.did.clone())
            .unwrap_or_default()
    }

    fn all_persona_dids(&self) -> HashSet<String> {
        self.sessions.values().map(|s| s.did.clone()).collect()
    }

    async fn create_group(
        &self,
        name: &str,
        member_dids: &[String],
        desc: Option<&str>,
    ) -> Result<String> {
        let ctl_sess = self.session(PersonaKind::Ctl)?;
        let convo = ctl_sess
            .service
            .create_conversation(name, member_dids, desc)
            .await
            .with_context(|| format!("ctl.swan.place create_conversation `{name}`"))?;
        let convo_id = convo.conversation_id.clone();

        // Auto-accept and join Welcomes immediately on the other 4 local personas so
        // local archiving & multi-persona sends work before Josh accepts on iPhone.
        for (&kind, sess) in &self.sessions {
            if kind == PersonaKind::Ctl {
                continue;
            }
            if let Err(e) = sess.service.accept_conversation_unified(&convo_id).await {
                tracing::debug!(
                    persona = kind.as_str(),
                    convo_id = %convo_id,
                    error = %e,
                    "accept_conversation_unified returned non-fatal status; attempting welcome sync"
                );
            }
            if let Err(e) = sess.service.sync_and_join_welcome_unified(&convo_id).await {
                tracing::warn!(
                    persona = kind.as_str(),
                    convo_id = %convo_id,
                    error = %e,
                    "local persona failed to auto-join welcome for new group"
                );
            }
        }

        Ok(convo_id)
    }

    async fn bootstrap_workspace(
        &self,
        workspace_did: &str,
        bootstrap_if_missing: bool,
        host_origin_override: Option<&str>,
        host_did_override: Option<&str>,
        desired_categories: &[BridgeWorkspaceCategorySpec],
        member_roles: &[BridgeWorkspaceMemberSpec],
    ) -> Result<BootstrappedWorkspaceInfo> {
        let ctl_sess = self.session(PersonaKind::Ctl)?;
        let unified = ctl_sess
            .service
            .unified_client()
            .await
            .ok_or_else(|| anyhow!("ctl.swan.place unified client not attached"))?;

        let ws_did = workspace_did.to_string();
        let host_origin_opt = host_origin_override.map(ToString::to_string);
        let host_did_opt = host_did_override.map(ToString::to_string);
        let desired_cats = desired_categories.to_vec();

        // Hydrate known MLS conversation memberships from `ctl.swan.place` so fresh-DB
        // workspace attach knows `owner_joined` accurately and never emits spurious recaps.
        let mut known_convos = ctl_sess.service.conversations().await;
        if known_convos.is_empty() {
            if let Ok(fetched) = ctl_sess.service.fetch_conversations().await {
                known_convos = fetched;
            }
        }
        let members_by_convo: HashMap<String, Vec<String>> = known_convos
            .into_iter()
            .map(|c| {
                (
                    c.conversation_id,
                    c.members.into_iter().map(|m| m.user_did).collect(),
                )
            })
            .collect();

        let u = Arc::clone(&unified);
        let od1c_enabled = *self.workspace_od1c.lock().unwrap();
        let cfg_indexer_did = self.archive_indexer_did.lock().unwrap().clone();
        let cfg_indexer_endpoint = self.archive_indexer_endpoint.lock().unwrap().clone();
        let (host_origin, host_did, resolved_indexer_did, categories, existing_channels) =
            tokio::task::spawn_blocking(move || -> Result<_> {
                let ws_client = u.workspace_client();
                let (host_origin, host_did) = resolve_bridge_workspace_host(
                    &ws_client,
                    &ws_did,
                    host_origin_opt.as_deref(),
                    host_did_opt.as_deref(),
                )?;
                let _ = u
                    .sdk()
                    .cache_workspace_host_hint(&ws_did, &host_origin, &host_did);

                // Query the resolved `(host_origin, host_did)` directly instead of
                // `list_workspaces()` (which queries PDS `authParticipate` + `plc.directory`
                // and would ignore local/BYO `workspace_host` overrides or swallow errors).
                let ht = ws_client.host_transport();
                let existing_cfg = ht
                    .read_workspace_config(&host_origin, &host_did, &ws_did)
                    .map_err(|e| {
                        anyhow!(
                            "read workspace config for {ws_did} on {host_origin}: {e}"
                        )
                    })?;

                let (mut resolved_categories, discovered_channels, discovered_indexer_did) = match existing_cfg {
                    Some(cfg) => {
                        let effective_indexer_did = cfg_indexer_did
                            .clone()
                            .or_else(|| cfg.archive_indexer_did.clone());
                        let cats: Vec<BootstrappedWorkspaceCategory> = ht
                            .read_categories(&host_origin, &host_did, &ws_did)
                            .map_err(|e| {
                                anyhow!(
                                    "read workspace categories for {ws_did} on {host_origin}: {e}"
                                )
                            })?
                            .into_iter()
                            .map(|(rkey, c)| BootstrappedWorkspaceCategory {
                                name: c.name,
                                rkey,
                                order: c.order,
                            })
                            .collect();

                        let mut space_uris = std::collections::BTreeSet::new();
                        space_uris.insert(cfg.default_channel_space.clone());
                        if let Ok(group_resp) = ht.get_group(&host_origin, &host_did, &ws_did) {
                            for sp in group_resp.spaces.unwrap_or_default() {
                                if sp.space_type.as_str() == WORKSPACE_CHANNELS_SPACE_TYPE {
                                    space_uris.insert(sp.uri.as_str().to_owned());
                                }
                            }
                        }

                        let local_seq_by_convo: HashMap<String, String> = u
                            .sdk()
                            .list_conversations(None, 2_000)
                            .unwrap_or_default()
                            .into_iter()
                            .map(|c| {
                                let seq_did = if c.sequencer_did.is_empty() {
                                    u.home_ds_did()
                                } else {
                                    c.sequencer_did
                                };
                                (c.conversation_id, seq_did)
                            })
                            .collect();

                        let mut channels = Vec::new();
                        for space_uri in space_uris {
                            let recs = ht
                                .read_channels_in_space(
                                    &host_origin,
                                    &host_did,
                                    &ws_did,
                                    &space_uri,
                                )
                                .map_err(|e| {
                                    anyhow!(
                                        "read channels in {space_uri} on {host_origin}: {e}"
                                    )
                                })?;
                            for (rkey, rec) in recs {
                                if rec.archived.unwrap_or(false) {
                                    continue;
                                }
                                let local_binding = u.workspace_binding_info(&rec.conversation_id);
                                let status = match local_binding {
                                    Some(ref binding) => {
                                        let local_seq = local_seq_by_convo
                                            .get(&rec.conversation_id)
                                            .cloned()
                                            .unwrap_or_else(|| u.home_ds_did());
                                        verify_two_way_workspace_binding(
                                            &rec.conversation_id,
                                            &local_seq,
                                            Some(binding),
                                            Some("admin"),
                                            WorkspaceSpaceRecordObservation::Found {
                                                group_did: &ws_did,
                                                channel_space_uri: &space_uri,
                                                channel_rkey: &rkey,
                                                record_conversation_id: &rec.conversation_id,
                                                record_sequencer_did: &rec.sequencer_did,
                                            },
                                        )
                                    }
                                    None => WorkspaceBindingStatus::UnverifiedWorkspaceBinding {
                                        reason: "channel not yet joined locally; two-way binding pending join".into(),
                                    },
                                };
                                channels.push((
                                    rec.conversation_id,
                                    space_uri.clone(),
                                    rkey,
                                    rec.category_rkey,
                                    rec.name,
                                    format_binding_status(&status),
                                ));
                            }
                        }
                        (cats, channels, effective_indexer_did)
                    }
                    None if bootstrap_if_missing => {
                        let ws_summary = ws_client
                            .enable_channels_for_group(EnableChannelsInput {
                                group_did: ws_did.clone(),
                                host_origin: host_origin.clone(),
                                host_did: host_did.clone(),
                                default_sequencer_did: u.home_ds_did(),
                                archive_indexer_did: cfg_indexer_did.clone(),
                                default_history_visibility: Some(ChannelHistoryPolicy::Shared),
                            })
                            .map_err(|e| {
                                anyhow!("enable_channels_for_group for {ws_did}: {e}")
                            })?;
                        let effective_indexer_did = cfg_indexer_did
                            .clone()
                            .or_else(|| ws_summary.config.archive_indexer_did.clone());
                        let cats = ws_summary
                            .categories
                            .into_iter()
                            .map(|c| BootstrappedWorkspaceCategory {
                                name: c.name,
                                rkey: c.rkey,
                                order: c.order,
                            })
                            .collect();
                        let chans = ws_summary
                            .channels
                            .into_iter()
                            .filter(|ch| !ch.archived)
                            .map(|ch| {
                                (
                                    ch.conversation_id,
                                    ch.space_uri,
                                    ch.rkey,
                                    ch.category_rkey,
                                    ch.name,
                                    format_binding_status(&ch.binding_status),
                                )
                            })
                            .collect();
                        (cats, chans, effective_indexer_did)
                    }
                    None => bail!(
                        "workspace {ws_did} does not have `blue.catbird.chat.workspace/self` initialized (set `workspace_bootstrap = true` or run `catmos group workspace enable-channels`)"
                    ),
                };

                if bootstrap_if_missing {
                    for spec in &desired_cats {
                        let already = resolved_categories
                            .iter()
                            .any(|c| c.name.eq_ignore_ascii_case(&spec.name));
                        if !already {
                            let created = ws_client
                                .create_category(
                                    &ws_did,
                                    &host_origin,
                                    &host_did,
                                    spec.name.clone(),
                                    spec.order,
                                    spec.collapsed_by_default,
                                )
                                .map_err(|e| {
                                    anyhow!(
                                        "create workspace category `{}` in {ws_did}: {e}",
                                        spec.name
                                    )
                                })?;
                            resolved_categories.push(BootstrappedWorkspaceCategory {
                                name: created.name,
                                rkey: created.rkey,
                                order: created.order,
                            });
                        }
                    }
                }

                let cat_name_by_rkey: HashMap<&str, &str> = resolved_categories
                    .iter()
                    .map(|c| (c.rkey.as_str(), c.name.as_str()))
                    .collect();
                let existing_channels: Vec<BoundWorkspaceChannel> = discovered_channels
                    .into_iter()
                    .map(
                        |(convo_id, space_uri, rkey, category_rkey, name, binding_status)| {
                            let category_name = category_rkey
                                .as_deref()
                                .and_then(|rk| cat_name_by_rkey.get(rk).copied())
                                .map(ToString::to_string);
                            let muted = name.eq_ignore_ascii_case("coord-raw");
                            let members = members_by_convo
                                .get(&convo_id)
                                .cloned()
                                .unwrap_or_default();
                            BoundWorkspaceChannel {
                                convo_id,
                                workspace_did: ws_did.clone(),
                                channel_space_uri: space_uri,
                                channel_rkey: rkey,
                                category_rkey,
                                category_name,
                                name,
                                conversation_kind: "channel".to_string(),
                                binding_status,
                                muted,
                                members,
                                od1c_enabled,
                                archive_indexer_did: discovered_indexer_did.clone(),
                            }
                        },
                    )
                    .collect();

                Ok((
                    host_origin,
                    host_did,
                    discovered_indexer_did,
                    resolved_categories,
                    existing_channels,
                ))
            })
            .await
            .context("join bootstrap_workspace task")??;

        // Cache host hint, OD-1C mode, and Archive Indexer config across all 5 hosted personas.
        for sess in self.sessions.values() {
            if let Some(u) = sess.service.unified_client().await {
                let ws = workspace_did.to_string();
                let ho = host_origin.clone();
                let hd = host_did.clone();
                let idx_did = resolved_indexer_did.clone();
                let idx_ep = cfg_indexer_endpoint.clone();
                let ch_ids: Vec<String> = existing_channels
                    .iter()
                    .map(|c| c.convo_id.clone())
                    .collect();
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = u.sdk().cache_workspace_host_hint(&ws, &ho, &hd);
                    let _ = u.set_od1c_enforcement_enabled(od1c_enabled);
                    for cid in ch_ids {
                        let _ = u.set_channel_od1c_enabled(&cid, od1c_enabled);
                        if idx_did.is_some() || idx_ep.is_some() {
                            let _ = u.set_channel_archive_indexer_config(
                                &cid,
                                idx_did.clone(),
                                idx_ep.clone(),
                            );
                        }
                    }
                })
                .await;
            }
        }

        Ok(BootstrappedWorkspaceInfo {
            workspace_did: workspace_did.to_string(),
            host_origin,
            host_did,
            categories,
            existing_channels,
            member_roles: member_roles.to_vec(),
            od1c_enabled,
            archive_indexer_did: resolved_indexer_did,
        })
    }

    async fn create_workspace_channel(
        &self,
        req: &WorkspaceChannelCreateRequest,
    ) -> Result<BoundWorkspaceChannel> {
        let ctl_sess = self.session(PersonaKind::Ctl)?;
        let unified = ctl_sess
            .service
            .unified_client()
            .await
            .ok_or_else(|| anyhow!("ctl.swan.place unified client not attached"))?;

        let req_cloned = req.clone();
        let u = Arc::clone(&unified);
        let od1c_mode = req.od1c_enabled || *self.workspace_od1c.lock().unwrap();
        let eff_idx_did = req
            .archive_indexer_did
            .clone()
            .or_else(|| self.archive_indexer_did.lock().unwrap().clone());
        let eff_idx_ep = req
            .archive_indexer_endpoint
            .clone()
            .or_else(|| self.archive_indexer_endpoint.lock().unwrap().clone());
        let (dto, host_origin, host_did) = tokio::task::spawn_blocking(move || -> Result<_> {
            let _ = u.set_od1c_enforcement_enabled(od1c_mode);
            let ws_client = u.workspace_client();
            let (host_origin, host_did) = resolve_bridge_workspace_host(
                &ws_client,
                &req_cloned.workspace_did,
                req_cloned.host_origin.as_deref(),
                req_cloned.host_did.as_deref(),
            )?;
            let _ = u.sdk().cache_workspace_host_hint(
                &req_cloned.workspace_did,
                &host_origin,
                &host_did,
            );
            let default_space_uri =
                channels_space_uri(&req_cloned.workspace_did, DEFAULT_CHANNELS_SKEY);
            let mut dto = ws_client
                .create_channel(CreateChannelInput {
                    group_did: req_cloned.workspace_did.clone(),
                    host_origin: host_origin.clone(),
                    host_did: host_did.clone(),
                    channel_space_uri: Some(default_space_uri),
                    category_rkey: req_cloned.category_rkey.clone(),
                    name: req_cloned.name.trim_start_matches('#').to_string(),
                    topic: req_cloned.description.clone(),
                    order: req_cloned.order,
                    history_policy: ChannelHistoryPolicy::Shared,
                    rolling_days: None,
                    post_policy: ChannelPostPolicy::AllMembers,
                    unlisted: false,
                    allowed_roles: Vec::new(),
                    approval_required: Some(false),
                    sequencer_did: u.home_ds_did(),
                })
                .map_err(|e| {
                    anyhow!(
                        "create workspace channel `{}` in {}: {e}",
                        req_cloned.name,
                        req_cloned.workspace_did
                    )
                })?;
            let _ = u.set_channel_od1c_enabled(&dto.conversation_id, od1c_mode);
            if od1c_mode && dto.invite_secret.is_some() {
                if let Ok(stripped) = ws_client.strip_channel_invite_secret(
                    &req_cloned.workspace_did,
                    &host_origin,
                    &host_did,
                    &dto.space_uri,
                    &dto.rkey,
                ) {
                    dto = stripped;
                }
            }
            Ok((dto, host_origin, host_did))
        })
        .await
        .context("join create_workspace_channel task")??;

        // Propagate OD-1C & Archive Indexer configuration across all 5 personas and auto-join
        // the 4 non-`ctl` personas via EITHER OD-1C linkless delegation OR legacy OD-1A invite link.
        let use_od1c_join =
            od1c_mode || dto.invite_secret.is_none() || dto.invite_link_id.is_none();
        for (&kind, sess) in &self.sessions {
            if let Some(u_peer) = sess.service.unified_client().await {
                let cid_cfg = dto.conversation_id.clone();
                let idx_did_cfg = eff_idx_did.clone();
                let idx_ep_cfg = eff_idx_ep.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = u_peer.set_channel_od1c_enabled(&cid_cfg, od1c_mode);
                    if idx_did_cfg.is_some() || idx_ep_cfg.is_some() {
                        let _ = u_peer.set_channel_archive_indexer_config(
                            &cid_cfg,
                            idx_did_cfg,
                            idx_ep_cfg,
                        );
                    }
                })
                .await;
            }
            if kind == PersonaKind::Ctl {
                continue;
            }
            if let Some(u_peer) = sess.service.unified_client().await {
                if use_od1c_join {
                    let input = JoinChannelOd1cInput {
                        group_did: req.workspace_did.clone(),
                        host_origin: host_origin.clone(),
                        host_did: host_did.clone(),
                        channel_space_uri: dto.space_uri.clone(),
                        channel_rkey: dto.rkey.clone(),
                        conversation_id: dto.conversation_id.clone(),
                        sequencer_did: dto.sequencer_did.clone(),
                        approval_required: false,
                    };
                    let res = tokio::task::spawn_blocking(move || {
                        u_peer.workspace_client().join_channel_od1c(input)
                    })
                    .await;
                    if let Err(e) = res {
                        tracing::warn!(
                            persona = kind.as_str(),
                            convo_id = %dto.conversation_id,
                            error = %e,
                            "local persona join_channel_od1c task failed"
                        );
                    }
                } else if let (Some(invite_link_id), Some(invite_secret)) =
                    (dto.invite_link_id.clone(), dto.invite_secret.clone())
                {
                    let input = JoinChannelInput {
                        group_did: req.workspace_did.clone(),
                        host_origin: host_origin.clone(),
                        host_did: host_did.clone(),
                        channel_space_uri: dto.space_uri.clone(),
                        channel_rkey: dto.rkey.clone(),
                        conversation_id: dto.conversation_id.clone(),
                        sequencer_did: dto.sequencer_did.clone(),
                        invite_link_id,
                        invite_secret,
                    };
                    let res = tokio::task::spawn_blocking(move || {
                        u_peer.workspace_client().join_channel(input)
                    })
                    .await;
                    if let Err(e) = res {
                        tracing::warn!(
                            persona = kind.as_str(),
                            convo_id = %dto.conversation_id,
                            error = %e,
                            "local persona join_channel task failed"
                        );
                    }
                }
            }
        }
        let _ = ctl_sess
            .service
            .sync_and_join_welcome_unified(&dto.conversation_id)
            .await;
        for (&kind, sess) in &self.sessions {
            if kind == PersonaKind::Ctl {
                continue;
            }
            let _ = sess
                .service
                .sync_and_join_welcome_unified(&dto.conversation_id)
                .await;
        }

        Ok(BoundWorkspaceChannel {
            convo_id: dto.conversation_id,
            workspace_did: req.workspace_did.clone(),
            channel_space_uri: dto.space_uri,
            channel_rkey: dto.rkey,
            category_rkey: dto.category_rkey,
            category_name: Some(req.category_name.clone()),
            name: dto.name,
            conversation_kind: "channel".to_string(),
            binding_status: format_binding_status(&dto.binding_status),
            muted: req.muted,
            members: req.member_dids.clone(),
            od1c_enabled: od1c_mode,
            archive_indexer_did: eff_idx_did,
        })
    }

    async fn send_message(
        &self,
        persona: PersonaKind,
        convo_id: &str,
        msg_id: &str,
        text: &str,
    ) -> Result<SentMlsMessage> {
        let sess = self.session(persona)?;
        match sess
            .service
            .send_message_with_id(convo_id, msg_id, text)
            .await
        {
            Ok(msg) => {
                let now = chrono::Utc::now().timestamp();
                if let Ok(mut tel) = sess.telemetry.lock() {
                    tel.last_flush_at = Some(now);
                }
                Ok(SentMlsMessage {
                    message_id: msg.id,
                    epoch: msg.epoch,
                    seq: msg.seq,
                    partridge_flushed_at: Some(now),
                })
            }
            Err(e) => {
                let err_str = e.to_string();
                if err_str.to_ascii_lowercase().contains("partridge")
                    || err_str.to_ascii_lowercase().contains("labyrinth")
                {
                    if let Ok(mut tel) = sess.telemetry.lock() {
                        push_bounded(
                            &mut tel.recent_flush_errors,
                            err_str.clone(),
                            MAX_FLUSH_ERRORS,
                        );
                    }
                }
                Err(anyhow!("{err_str}"))
            }
        }
    }

    async fn react(
        &self,
        persona: PersonaKind,
        convo_id: &str,
        message_id: &str,
        emoji: &str,
    ) -> Result<()> {
        let sess = self.session(persona)?;
        sess.service
            .send_reaction(convo_id, message_id, emoji, false)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn collect_health(&self) -> Vec<PersonaHealthSnapshot> {
        let mut out = Vec::with_capacity(PersonaKind::ALL.len());
        for kind in PersonaKind::ALL {
            let Some(sess) = self.sessions.get(&kind) else {
                continue;
            };
            let active_convos = sess.service.conversations().await.len();
            let key_packages = match sess.service.get_key_package_status().await {
                Ok(kp) => KeyPackageTelemetry {
                    available: kp.available,
                    target: kp.target,
                    needs_replenish: kp.needs_replenish,
                },
                Err(_) => KeyPackageTelemetry {
                    available: 0,
                    target: KEY_PACKAGE_TARGET,
                    needs_replenish: true,
                },
            };
            let enrolled_devices = sess
                .service
                .list_registered_devices()
                .await
                .map(|d| d.len())
                .unwrap_or(0);

            let (enabled, archive_established, epoch_seq, has_recovery_code, witness_status) =
                if let Some(unified) = sess.service.unified_client().await {
                    let u = Arc::clone(&unified);
                    match tokio::task::spawn_blocking(move || u.status()).await {
                        Ok(Ok(st)) => {
                            let witness = if st.recovery_needs_attention {
                                "needs_attention".to_string()
                            } else if st.archive_established {
                                "ok".to_string()
                            } else {
                                "pending".to_string()
                            };
                            (
                                st.backup_enabled,
                                st.archive_established,
                                st.epoch_seq,
                                st.has_recovery_code,
                                witness,
                            )
                        }
                        _ => (false, false, 0, false, "unavailable".to_string()),
                    }
                } else {
                    (false, false, 0, false, "disabled".to_string())
                };

            let (
                ws_state,
                platform_alerts,
                last_sync_at,
                last_flush_at,
                recent_flush_errors,
                v2_channel_batches_flushed,
            ) = match sess.telemetry.lock() {
                Ok(t) => (
                    t.ws_state.clone(),
                    t.platform_alerts.iter().cloned().collect(),
                    t.last_sync_at,
                    t.last_flush_at,
                    t.recent_flush_errors.iter().cloned().collect(),
                    t.v2_channel_batches_flushed,
                ),
                Err(_) => ("unknown".to_string(), Vec::new(), None, None, Vec::new(), 0),
            };

            out.push(PersonaHealthSnapshot {
                persona: sess.kind,
                handle: sess.handle.clone(),
                did: sess.did.clone(),
                ws_state,
                active_convos,
                key_packages,
                platform_alerts,
                last_sync_at,
                partridge: PartridgeTelemetry {
                    enabled,
                    archive_established,
                    epoch_seq,
                    enrolled_devices,
                    witness_status,
                    has_recovery_code,
                    last_flush_at,
                    recent_flush_errors,
                    v2_channel_batches_flushed,
                },
            });
        }
        out
    }

    async fn collect_convo_snapshots(&self) -> Vec<ConvoInspectSnapshot> {
        let Some(ctl_sess) = self.sessions.get(&PersonaKind::Ctl) else {
            return Vec::new();
        };
        let convos = match ctl_sess.service.fetch_conversations().await {
            Ok(c) => {
                if let Ok(mut t) = ctl_sess.telemetry.lock() {
                    t.last_sync_at = Some(chrono::Utc::now().timestamp());
                }
                c
            }
            Err(e) => {
                tracing::warn!(error = %e, "collect_convo_snapshots fetch_conversations fallback");
                ctl_sess.service.conversations().await
            }
        };

        let sync_errors_map = ctl_sess
            .telemetry
            .lock()
            .map(|t| t.recent_sync_errors.clone())
            .unwrap_or_default();

        let unified_ctl = ctl_sess.service.unified_client().await;
        let mut snapshots = Vec::with_capacity(convos.len());
        for convo in convos {
            let messages = ctl_sess
                .service
                .load_local_messages(&convo.conversation_id, 50)
                .await
                .unwrap_or_default();
            let last_seq = messages.iter().map(|m| m.seq).max().unwrap_or(0);
            let recent_messages: Vec<RecentMessageMeta> = messages
                .into_iter()
                .rev()
                .take(25)
                .map(|m| RecentMessageMeta {
                    seq: m.seq,
                    epoch: m.epoch,
                    sender_did: m.sender_did,
                    created_at: m.created_at.to_rfc3339(),
                })
                .collect();
            let members: Vec<String> = convo.members.into_iter().map(|m| m.user_did).collect();
            let topic = convo
                .name
                .clone()
                .or(convo.alias.clone())
                .unwrap_or_else(|| convo.conversation_id.clone());
            let recent_sync_errors = sync_errors_map
                .get(&convo.conversation_id)
                .map(|q| q.iter().cloned().collect())
                .unwrap_or_default();

            let (
                conversation_kind,
                workspace_did,
                channel_space_uri,
                channel_rkey,
                binding_status,
                od1c_enabled,
                auth_outage_active,
            ) = if let Some(ref u) = unified_ctl {
                let u_clone = Arc::clone(u);
                let cid = convo.conversation_id.clone();
                match tokio::task::spawn_blocking(move || {
                    let binding = u_clone.workspace_binding_info(&cid);
                    let od1c = u_clone.is_channel_od1c_enabled(&cid).unwrap_or(false)
                        || u_clone.is_od1c_enforcement_enabled().unwrap_or(false);
                    let outage_active = u_clone
                        .get_channel_auth_outage_state(&cid)
                        .map(|o| o.active)
                        .unwrap_or(false);
                    (binding, od1c, outage_active)
                })
                .await
                .ok()
                {
                    Some((Some(binding), od1c, outage_active)) => (
                        Some("channel".to_string()),
                        Some(binding.group_did),
                        Some(binding.channel_space_uri),
                        Some(binding.channel_rkey),
                        // Local `GroupMetadataV1.workspace_binding` alone is NOT two-way Space
                        // verification; leave `None` so persisted Space-verified `room.binding_status`
                        // (including `unverified`, `channel_unlinked`, `host_unreachable`) surfaces truthfully.
                        None,
                        od1c,
                        outage_active,
                    ),
                    Some((None, _, _)) => (
                        Some("group".to_string()),
                        None,
                        None,
                        None,
                        None,
                        false,
                        false,
                    ),
                    None => (None, None, None, None, None, false, false),
                }
            } else {
                (None, None, None, None, None, false, false)
            };

            snapshots.push(ConvoInspectSnapshot {
                convo_id: convo.conversation_id,
                group_id: convo.group_id,
                topic,
                epoch: convo.epoch,
                cipher_suite: if convo.cipher_suite.is_empty() {
                    MLS_CIPHER_SUITE.to_string()
                } else {
                    convo.cipher_suite
                },
                members,
                last_seq,
                recent_sync_errors,
                recent_messages,
                conversation_kind,
                workspace_did,
                channel_space_uri,
                channel_rkey,
                binding_status,
                od1c_enabled,
                auth_outage_active,
            });
        }
        snapshots
    }

    fn subscribe_ctl_ingress(&self) -> mpsc::Receiver<InboundMlsEvent> {
        let (tx, rx) = mpsc::channel(512);

        // 1. PlatformChangeEvent watchers on ALL 5 personas (telemetry + fault reporting only).
        for sess in self.sessions.values() {
            let sess = Arc::clone(sess);
            let tx_plat = tx.clone();
            tokio::spawn(async move {
                let mut plat_rx = sess.service.subscribe_platform_events();
                loop {
                    let ev = tokio::select! {
                        r = plat_rx.recv() => r,
                        _ = tx_plat.closed() => break,
                    };
                    match ev {
                        Ok(change) => {
                            handle_platform_change(&sess, change, &tx_plat).await;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
        }

        // 2. Sole MLS message & membership ingress on `ctl.swan.place` ONLY.
        if let Some(ctl_sess) = self.sessions.get(&PersonaKind::Ctl).cloned() {
            let tx_ctl = tx.clone();
            tokio::spawn(async move {
                run_ctl_ws_ingress(ctl_sess, tx_ctl).await;
            });
        }

        // 3. Lightweight WS liveness & reconnect-storm monitors on the 4 non-ctl personas
        //    (NEVER forward WsEvent::Message or MemberJoined — sole ingress is ctl.swan.place!).
        for (&kind, sess) in &self.sessions {
            if kind == PersonaKind::Ctl {
                continue;
            }
            let sess = Arc::clone(sess);
            let tx_fault = tx.clone();
            tokio::spawn(async move {
                run_non_ctl_ws_monitor(sess, tx_fault).await;
            });
        }

        rx
    }

    async fn configure_workspace_mode(
        &self,
        od1c_enabled: bool,
        archive_indexer_did: Option<&str>,
        archive_indexer_endpoint: Option<&str>,
    ) -> Result<()> {
        *self.workspace_od1c.lock().unwrap() = od1c_enabled;
        *self.archive_indexer_did.lock().unwrap() = archive_indexer_did.map(ToString::to_string);
        *self.archive_indexer_endpoint.lock().unwrap() =
            archive_indexer_endpoint.map(ToString::to_string);
        for sess in self.sessions.values() {
            if let Some(u) = sess.service.unified_client().await {
                let _ = tokio::task::spawn_blocking(move || {
                    u.set_od1c_enforcement_enabled(od1c_enabled)
                })
                .await;
            }
        }
        Ok(())
    }

    async fn flush_channel_archive_v2(
        &self,
        persona: PersonaKind,
        convo_id: &str,
    ) -> Result<Option<ChannelArchiveFlushReport>> {
        let sess = self.session(persona)?;
        let Some(u) = sess.service.unified_client().await else {
            return Ok(None);
        };
        let cid = convo_id.to_string();
        let report = tokio::task::spawn_blocking(move || -> Result<ChannelArchiveFlushReport> {
            let rep = u.flush_channel_archive_v2(&cid)?;
            let _ = u.flush_channel_keyring_to_mailbox(&cid, false);
            Ok(rep)
        })
        .await
        .context("join flush_channel_archive_v2")??;
        let pushed = u64::from(report.batches_pushed_to_indexer + report.batches_written_to_shard);
        if pushed > 0 {
            if let Ok(mut tel) = sess.telemetry.lock() {
                tel.v2_channel_batches_flushed =
                    tel.v2_channel_batches_flushed.saturating_add(pushed);
                tel.last_flush_at = Some(chrono::Utc::now().timestamp());
            }
        }
        Ok(Some(report))
    }

    async fn collect_channel_auth_outages(&self) -> Vec<ChannelAuthOutageState> {
        let Some(ctl_sess) = self.sessions.get(&PersonaKind::Ctl) else {
            return Vec::new();
        };
        let Some(u) = ctl_sess.service.unified_client().await else {
            return Vec::new();
        };
        tokio::task::spawn_blocking(move || {
            u.list_active_channel_auth_outages().unwrap_or_default()
        })
        .await
        .unwrap_or_default()
    }
}

async fn handle_platform_change(
    sess: &LivePersonaSession,
    change: PlatformChangeEvent,
    tx: &mpsc::Sender<InboundMlsEvent>,
) {
    let alert_text = match &change {
        PlatformChangeEvent::UnrecognizedOwnDeviceDetected { .. } => {
            Some(format!("UnrecognizedOwnDeviceDetected: {change:?}"))
        }
        PlatformChangeEvent::SpacesEligibilityChanged { eligible: false } => {
            Some("SpacesEligibilityChanged: eligible=false".to_string())
        }
        PlatformChangeEvent::LabyrinthStatusChanged { epoch_seq } => {
            if let Ok(mut t) = sess.telemetry.lock() {
                t.last_sync_at = Some(chrono::Utc::now().timestamp());
            }
            tracing::debug!(
                persona = sess.kind.as_str(),
                epoch_seq,
                "Partridge mailbox epoch status changed"
            );
            None
        }
        _ => None,
    };

    if let Some(detail) = alert_text {
        if let Ok(mut t) = sess.telemetry.lock() {
            push_bounded(&mut t.platform_alerts, detail.clone(), MAX_PLATFORM_ALERTS);
        }
        let fault = MlsFault {
            persona: sess.kind,
            error_class: DiagEngine::classify_error(&detail),
            convo: "account".to_string(),
            epoch: None,
            seq: None,
            detail,
            log_path: None,
        };
        let _ = tx.send(InboundMlsEvent::Fault(fault)).await;
    }
}

async fn run_ctl_ws_ingress(sess: Arc<LivePersonaSession>, tx: mpsc::Sender<InboundMlsEvent>) {
    // Seed known members & already-present message IDs so startup sync never replays history.
    let mut known_members: HashMap<String, HashSet<String>> = HashMap::new();
    let mut seen_msg_ids: HashSet<String> = HashSet::new();
    for convo in sess.service.conversations().await {
        let mset: HashSet<String> = convo.members.iter().map(|m| m.user_did.clone()).collect();
        known_members.insert(convo.conversation_id.clone(), mset);
        if let Ok(msgs) = sess
            .service
            .load_local_messages(&convo.conversation_id, 50)
            .await
        {
            for m in msgs {
                seen_msg_ids.insert(m.id);
            }
        }
    }

    let mut ws_rx = match sess.service.subscribe().await {
        Ok(rx) => {
            if let Ok(mut t) = sess.telemetry.lock() {
                t.ws_state = "connected".to_string();
            }
            rx
        }
        Err(e) => {
            let _ = tx
                .send(InboundMlsEvent::Fault(MlsFault {
                    persona: PersonaKind::Ctl,
                    error_class: "WsSubscribeFailed".to_string(),
                    convo: "global".to_string(),
                    epoch: None,
                    seq: None,
                    detail: e.to_string(),
                    log_path: None,
                }))
                .await;
            return;
        }
    };

    loop {
        let ev = tokio::select! {
            item = ws_rx.recv() => match item {
                Some(e) => e,
                None => break,
            },
            _ = tx.closed() => break,
        };

        match ev {
            WsEvent::Message {
                convo_id,
                plaintext,
                sender_did,
                message_id,
                epoch,
                seq,
            } => {
                mark_ws_connected(&sess.telemetry);
                if seen_msg_ids.insert(message_id.clone()) {
                    if let Some(text) = extract_text_plaintext(&plaintext) {
                        if tx
                            .send(InboundMlsEvent::Message(InboundMlsMessage {
                                convo_id,
                                message_id,
                                sender_did,
                                plaintext: text,
                                epoch,
                                seq,
                            }))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            WsEvent::MemberJoined {
                convo_id,
                member_did,
            } => {
                mark_ws_connected(&sess.telemetry);
                known_members
                    .entry(convo_id.clone())
                    .or_default()
                    .insert(member_did.clone());
                if tx
                    .send(InboundMlsEvent::MemberJoined {
                        convo_id,
                        member_did,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
            WsEvent::EpochAdvanced { convo_id, .. } => {
                // Clean-chat `MessageAvailableEvent` / `ConversationChangedEvent` wakes arrive
                // as `WsEvent::EpochAdvanced`; sync via unified client to decrypt new messages
                // and detect newly joined members.
                mark_ws_connected(&sess.telemetry);
                match sess.service.fetch_conversations().await {
                    Ok(convos) => {
                        if let Ok(mut t) = sess.telemetry.lock() {
                            t.last_sync_at = Some(chrono::Utc::now().timestamp());
                        }
                        for convo in convos {
                            let prev = known_members
                                .entry(convo.conversation_id.clone())
                                .or_default();
                            for m in &convo.members {
                                if prev.insert(m.user_did.clone())
                                    && tx
                                        .send(InboundMlsEvent::MemberJoined {
                                            convo_id: convo.conversation_id.clone(),
                                            member_did: m.user_did.clone(),
                                        })
                                        .await
                                        .is_err()
                                {
                                    return;
                                }
                            }
                            if !convo_id.is_empty() && convo.conversation_id != convo_id {
                                continue;
                            }
                            if let Ok(msgs) = sess
                                .service
                                .load_local_messages(&convo.conversation_id, 50)
                                .await
                            {
                                for m in msgs {
                                    if !seen_msg_ids.insert(m.id.clone()) {
                                        continue;
                                    }
                                    if let MessageContent::Text(text) = m.content {
                                        if tx
                                            .send(InboundMlsEvent::Message(InboundMlsMessage {
                                                convo_id: convo.conversation_id.clone(),
                                                message_id: m.id,
                                                sender_did: m.sender_did,
                                                plaintext: text,
                                                epoch: m.epoch,
                                                seq: m.seq,
                                            }))
                                            .await
                                            .is_err()
                                        {
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let detail = e.to_string();
                        if let Ok(mut t) = sess.telemetry.lock() {
                            let q = t
                                .recent_sync_errors
                                .entry(if convo_id.is_empty() {
                                    "global".to_string()
                                } else {
                                    convo_id.clone()
                                })
                                .or_default();
                            push_bounded(q, detail.clone(), 10);
                        }
                        let _ = tx
                            .send(InboundMlsEvent::Fault(MlsFault {
                                persona: PersonaKind::Ctl,
                                error_class: DiagEngine::classify_error(&detail),
                                convo: if convo_id.is_empty() {
                                    "global".to_string()
                                } else {
                                    convo_id
                                },
                                epoch: None,
                                seq: None,
                                detail,
                                log_path: None,
                            }))
                            .await;
                    }
                }
            }
            WsEvent::Reconnecting => {
                if record_reconnect_and_check_storm(&sess.telemetry) {
                    let _ = tx
                        .send(InboundMlsEvent::Fault(MlsFault {
                            persona: PersonaKind::Ctl,
                            error_class: "WsReconnectStorm".to_string(),
                            convo: "global".to_string(),
                            epoch: None,
                            seq: None,
                            detail: format!(
                                "WebSocket dropped >{RECONNECT_STORM_THRESHOLD} times within {RECONNECT_STORM_WINDOW_SECS}s"
                            ),
                            log_path: None,
                        }))
                        .await;
                }
            }
            WsEvent::Error(err) => {
                let _ = tx
                    .send(InboundMlsEvent::Fault(MlsFault {
                        persona: PersonaKind::Ctl,
                        error_class: DiagEngine::classify_error(&err),
                        convo: "global".to_string(),
                        epoch: None,
                        seq: None,
                        detail: err,
                        log_path: None,
                    }))
                    .await;
            }
            WsEvent::Typing { .. }
            | WsEvent::MemberLeft { .. }
            | WsEvent::Reaction { .. }
            | WsEvent::TreeChanged { .. }
            | WsEvent::GroupReset { .. }
            | WsEvent::ResetRequested { .. } => {
                mark_ws_connected(&sess.telemetry);
            }
        }
    }
}

async fn run_non_ctl_ws_monitor(sess: Arc<LivePersonaSession>, tx: mpsc::Sender<InboundMlsEvent>) {
    let mut ws_rx = match sess.service.subscribe().await {
        Ok(rx) => {
            mark_ws_connected(&sess.telemetry);
            rx
        }
        Err(_) => return,
    };

    loop {
        let ev = tokio::select! {
            item = ws_rx.recv() => match item {
                Some(e) => e,
                None => break,
            },
            _ = tx.closed() => break,
        };
        match ev {
            WsEvent::Reconnecting => {
                if record_reconnect_and_check_storm(&sess.telemetry) {
                    let _ = tx
                        .send(InboundMlsEvent::Fault(MlsFault {
                            persona: sess.kind,
                            error_class: "WsReconnectStorm".to_string(),
                            convo: "global".to_string(),
                            epoch: None,
                            seq: None,
                            detail: format!(
                                "WebSocket dropped >{RECONNECT_STORM_THRESHOLD} times within {RECONNECT_STORM_WINDOW_SECS}s"
                            ),
                            log_path: None,
                        }))
                        .await;
                }
            }
            WsEvent::Error(err) => {
                let _ = tx
                    .send(InboundMlsEvent::Fault(MlsFault {
                        persona: sess.kind,
                        error_class: DiagEngine::classify_error(&err),
                        convo: "global".to_string(),
                        epoch: None,
                        seq: None,
                        detail: err,
                        log_path: None,
                    }))
                    .await;
            }
            _ => mark_ws_connected(&sess.telemetry),
        }
    }
}

fn mark_ws_connected(tel: &Mutex<LivePersonaTelemetry>) {
    if let Ok(mut guard) = tel.lock() {
        guard.ws_state = "connected".to_string();
    }
}

fn record_reconnect_and_check_storm(tel: &Mutex<LivePersonaTelemetry>) -> bool {
    let Ok(mut guard) = tel.lock() else {
        return false;
    };
    guard.ws_state = "reconnecting".to_string();
    let now = Instant::now();
    guard.reconnect_times.push_back(now);
    while let Some(&front) = guard.reconnect_times.front() {
        if now.duration_since(front).as_secs() > RECONNECT_STORM_WINDOW_SECS {
            guard.reconnect_times.pop_front();
        } else {
            break;
        }
    }
    guard.reconnect_times.len() > RECONNECT_STORM_THRESHOLD
}

fn push_bounded(queue: &mut VecDeque<String>, value: String, max: usize) {
    queue.push_back(value);
    while queue.len() > max {
        queue.pop_front();
    }
}

fn format_binding_status(status: &catbird_mls::metadata::WorkspaceBindingStatus) -> String {
    match status {
        catbird_mls::metadata::WorkspaceBindingStatus::Verified => "verified".to_string(),
        catbird_mls::metadata::WorkspaceBindingStatus::HostUnreachable { .. } => {
            "host_unreachable".to_string()
        }
        catbird_mls::metadata::WorkspaceBindingStatus::ChannelUnlinked => {
            "channel_unlinked".to_string()
        }
        catbird_mls::metadata::WorkspaceBindingStatus::UnverifiedWorkspaceBinding { .. } => {
            "unverified".to_string()
        }
    }
}

/// Extract plain text from either a raw text payload or a Catbird JSON message envelope,
/// ignoring reactions and system frames.
pub fn extract_text_plaintext(raw: &str) -> Option<String> {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(msg_type) = v
            .get("messageType")
            .or_else(|| v.get("type"))
            .and_then(|t| t.as_str())
        {
            return match msg_type {
                "text" => v
                    .get("text")
                    .and_then(|t| t.as_str())
                    .map(ToString::to_string),
                _ => None,
            };
        }
        if let Some(text) = v.get("text").and_then(|t| t.as_str()) {
            return Some(text.to_string());
        }
    }
    Some(raw.to_string())
}

// ── Reusable in-memory mock MLS port for unit & integration tests ───────────

/// Recorded outbound message sent through [`MockMlsBridgePort`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockSentRecord {
    pub persona: PersonaKind,
    pub convo_id: String,
    pub requested_msg_id: String,
    pub delivered_msg_id: String,
    pub text: String,
    pub epoch: u64,
    pub seq: u64,
}

/// Recorded emoji reaction sent through [`MockMlsBridgePort`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockReactionRecord {
    pub persona: PersonaKind,
    pub convo_id: String,
    pub message_id: String,
    pub emoji: String,
}

/// Recorded group creation call made on [`MockMlsBridgePort`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockCreatedGroup {
    pub convo_id: String,
    pub name: String,
    pub member_dids: Vec<String>,
    pub desc: Option<String>,
}

/// Recorded Space-backed workspace channel creation call made on [`MockMlsBridgePort`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockCreatedWorkspaceChannel {
    pub convo_id: String,
    pub workspace_did: String,
    pub channel_space_uri: String,
    pub channel_rkey: String,
    pub category_rkey: Option<String>,
    pub category_name: String,
    pub name: String,
    pub description: Option<String>,
    pub conversation_kind: String,
    pub binding_status: String,
    pub muted: bool,
    pub member_dids: Vec<String>,
    pub od1c_enabled: bool,
    pub archive_indexer_did: Option<String>,
}

struct MockInner {
    persona_dids: HashMap<PersonaKind, String>,
    created_groups: Vec<MockCreatedGroup>,
    created_channels: Vec<MockCreatedWorkspaceChannel>,
    bootstrapped_workspaces: Vec<BootstrappedWorkspaceInfo>,
    seeded_workspace_channels: HashMap<String, Vec<BoundWorkspaceChannel>>,
    workspace_binding_by_convo: HashMap<String, BoundWorkspaceChannel>,
    sent: Vec<MockSentRecord>,
    reactions: Vec<MockReactionRecord>,
    /// Optional queue of scripted send behaviors: `Err(msg)` fails once, `Ok(Some(id))` rotates `message_id`.
    scripted_sends: VecDeque<std::result::Result<Option<String>, String>>,
    seq_by_convo: HashMap<String, u64>,
    epoch_by_convo: HashMap<String, u64>,
    members_by_convo: HashMap<String, Vec<String>>,
    topic_by_convo: HashMap<String, String>,
    workspace_od1c: bool,
    archive_indexer_did: Option<String>,
    archive_indexer_endpoint: Option<String>,
    v2_flushes: Vec<(PersonaKind, String)>,
    auth_outages: Vec<ChannelAuthOutageState>,
    ingress_tx: Option<mpsc::Sender<InboundMlsEvent>>,
    ingress_rx: Option<mpsc::Receiver<InboundMlsEvent>>,
}

/// Deterministic, zero-network mock [`MlsBridgePort`] for unit & E2E tests.
pub struct MockMlsBridgePort {
    inner: Mutex<MockInner>,
}

impl MockMlsBridgePort {
    pub fn new() -> Self {
        let mut persona_dids = HashMap::new();
        for kind in PersonaKind::ALL {
            persona_dids.insert(kind, format!("did:plc:persona-{}", kind.as_str()));
        }
        let (tx, rx) = mpsc::channel(256);
        Self {
            inner: Mutex::new(MockInner {
                persona_dids,
                created_groups: Vec::new(),
                created_channels: Vec::new(),
                bootstrapped_workspaces: Vec::new(),
                seeded_workspace_channels: HashMap::new(),
                workspace_binding_by_convo: HashMap::new(),
                sent: Vec::new(),
                reactions: Vec::new(),
                scripted_sends: VecDeque::new(),
                seq_by_convo: HashMap::new(),
                epoch_by_convo: HashMap::new(),
                members_by_convo: HashMap::new(),
                topic_by_convo: HashMap::new(),
                workspace_od1c: false,
                archive_indexer_did: None,
                archive_indexer_endpoint: None,
                v2_flushes: Vec::new(),
                auth_outages: Vec::new(),
                ingress_tx: Some(tx),
                ingress_rx: Some(rx),
            }),
        }
    }

    pub fn seed_convo(&self, convo_id: &str, topic: &str, members: Vec<String>) {
        let mut g = self.inner.lock().unwrap();
        g.topic_by_convo
            .insert(convo_id.to_string(), topic.to_string());
        g.members_by_convo.insert(convo_id.to_string(), members);
        g.epoch_by_convo.entry(convo_id.to_string()).or_insert(1);
    }

    /// Seed a pre-existing Space-backed workspace channel for attach/reconcile tests.
    pub fn seed_workspace_channel(&self, channel: BoundWorkspaceChannel) {
        let mut g = self.inner.lock().unwrap();
        let display = format!("#{}", channel.name.trim_start_matches('#'));
        g.topic_by_convo.insert(channel.convo_id.clone(), display);
        if !channel.members.is_empty() || !g.members_by_convo.contains_key(&channel.convo_id) {
            g.members_by_convo
                .insert(channel.convo_id.clone(), channel.members.clone());
        }
        g.epoch_by_convo
            .entry(channel.convo_id.clone())
            .or_insert(1);
        g.workspace_binding_by_convo
            .insert(channel.convo_id.clone(), channel.clone());
        g.seeded_workspace_channels
            .entry(channel.workspace_did.clone())
            .or_default()
            .push(channel);
    }

    /// Seed a live MLS snapshot whose local `GroupMetadataV1.workspace_binding` is populated
    /// while `binding_status` is `None` (matching `LiveMlsBridgePort::collect_convo_snapshots`).
    pub fn seed_convo_local_workspace_metadata_without_status(
        &self,
        convo_id: &str,
        topic: &str,
        workspace_did: &str,
        channel_space_uri: &str,
        channel_rkey: &str,
        members: Vec<String>,
    ) {
        let mut g = self.inner.lock().unwrap();
        g.topic_by_convo
            .insert(convo_id.to_string(), topic.to_string());
        g.members_by_convo.insert(convo_id.to_string(), members);
        g.epoch_by_convo.entry(convo_id.to_string()).or_insert(1);
        g.workspace_binding_by_convo.insert(
            convo_id.to_string(),
            BoundWorkspaceChannel {
                convo_id: convo_id.to_string(),
                workspace_did: workspace_did.to_string(),
                channel_space_uri: channel_space_uri.to_string(),
                channel_rkey: channel_rkey.to_string(),
                category_rkey: None,
                category_name: None,
                name: topic.trim_start_matches('#').to_string(),
                conversation_kind: "channel".to_string(),
                binding_status: String::new(),
                muted: false,
                members: Vec::new(),
                od1c_enabled: false,
                archive_indexer_did: None,
            },
        );
    }

    pub fn v2_channel_flushes(&self) -> Vec<(PersonaKind, String)> {
        self.inner.lock().unwrap().v2_flushes.clone()
    }

    pub fn set_channel_auth_outages(&self, outages: Vec<ChannelAuthOutageState>) {
        self.inner.lock().unwrap().auth_outages = outages;
    }

    pub fn is_workspace_od1c_enabled(&self) -> bool {
        self.inner.lock().unwrap().workspace_od1c
    }

    pub fn configured_archive_indexer_did(&self) -> Option<String> {
        self.inner.lock().unwrap().archive_indexer_did.clone()
    }

    pub fn bootstrapped_workspaces(&self) -> Vec<BootstrappedWorkspaceInfo> {
        self.inner.lock().unwrap().bootstrapped_workspaces.clone()
    }

    pub fn created_channels(&self) -> Vec<MockCreatedWorkspaceChannel> {
        self.inner.lock().unwrap().created_channels.clone()
    }

    /// Script the next `send_message` call to return a rotated UUIDv4 `message_id`.
    pub fn script_next_send_rotated_id(&self, rotated_id: String) {
        self.inner
            .lock()
            .unwrap()
            .scripted_sends
            .push_back(Ok(Some(rotated_id)));
    }

    /// Script the next `send_message` call to fail with `err`.
    pub fn script_next_send_error(&self, err: impl Into<String>) {
        self.inner
            .lock()
            .unwrap()
            .scripted_sends
            .push_back(Err(err.into()));
    }

    /// Push a simulated inbound MLS event onto the `ctl.swan.place` ingress stream.
    pub async fn emit_inbound(&self, ev: InboundMlsEvent) -> Result<()> {
        let tx = self
            .inner
            .lock()
            .unwrap()
            .ingress_tx
            .clone()
            .ok_or_else(|| anyhow!("mock ingress sender closed"))?;
        tx.send(ev)
            .await
            .map_err(|_| anyhow!("mock ingress receiver dropped"))
    }

    pub fn sent_messages(&self) -> Vec<MockSentRecord> {
        self.inner.lock().unwrap().sent.clone()
    }

    pub fn sent_in_convo(&self, convo_id: &str) -> Vec<MockSentRecord> {
        self.inner
            .lock()
            .unwrap()
            .sent
            .iter()
            .filter(|r| r.convo_id == convo_id)
            .cloned()
            .collect()
    }

    pub fn reactions(&self) -> Vec<MockReactionRecord> {
        self.inner.lock().unwrap().reactions.clone()
    }

    pub fn created_groups(&self) -> Vec<MockCreatedGroup> {
        self.inner.lock().unwrap().created_groups.clone()
    }
}

impl Default for MockMlsBridgePort {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl MlsBridgePort for MockMlsBridgePort {
    fn persona_did(&self, p: PersonaKind) -> String {
        self.inner
            .lock()
            .unwrap()
            .persona_dids
            .get(&p)
            .cloned()
            .unwrap_or_default()
    }

    fn all_persona_dids(&self) -> HashSet<String> {
        self.inner
            .lock()
            .unwrap()
            .persona_dids
            .values()
            .cloned()
            .collect()
    }

    async fn create_group(
        &self,
        name: &str,
        member_dids: &[String],
        desc: Option<&str>,
    ) -> Result<String> {
        let mut g = self.inner.lock().unwrap();
        let convo_id = format!("mock-convo-{}", g.created_groups.len() + 1);
        g.created_groups.push(MockCreatedGroup {
            convo_id: convo_id.clone(),
            name: name.to_string(),
            member_dids: member_dids.to_vec(),
            desc: desc.map(ToString::to_string),
        });
        g.topic_by_convo.insert(convo_id.clone(), name.to_string());
        g.members_by_convo
            .insert(convo_id.clone(), member_dids.to_vec());
        g.epoch_by_convo.insert(convo_id.clone(), 1);
        Ok(convo_id)
    }

    async fn bootstrap_workspace(
        &self,
        workspace_did: &str,
        _bootstrap_if_missing: bool,
        host_origin: Option<&str>,
        host_did: Option<&str>,
        categories: &[BridgeWorkspaceCategorySpec],
        member_roles: &[BridgeWorkspaceMemberSpec],
    ) -> Result<BootstrappedWorkspaceInfo> {
        let mut g = self.inner.lock().unwrap();
        let resolved_categories: Vec<BootstrappedWorkspaceCategory> = categories
            .iter()
            .map(|c| BootstrappedWorkspaceCategory {
                name: c.name.clone(),
                rkey: format!("cat-{}", c.name.to_ascii_lowercase()),
                order: c.order,
            })
            .collect();
        let existing_channels = g
            .seeded_workspace_channels
            .get(workspace_did)
            .cloned()
            .unwrap_or_default();
        let info = BootstrappedWorkspaceInfo {
            workspace_did: workspace_did.to_string(),
            host_origin: host_origin
                .unwrap_or("https://groups.swan.place")
                .to_string(),
            host_did: host_did.unwrap_or("did:web:groups.swan.place").to_string(),
            categories: resolved_categories,
            existing_channels,
            member_roles: member_roles.to_vec(),
            od1c_enabled: g.workspace_od1c,
            archive_indexer_did: g.archive_indexer_did.clone(),
        };
        g.bootstrapped_workspaces.push(info.clone());
        Ok(info)
    }

    async fn create_workspace_channel(
        &self,
        req: &WorkspaceChannelCreateRequest,
    ) -> Result<BoundWorkspaceChannel> {
        let mut g = self.inner.lock().unwrap();
        let idx = g.created_channels.len() + 1;
        let convo_id = format!("mock-ws-ch-{idx}");
        let bare = req.name.trim_start_matches('#').to_string();
        let channel_rkey = format!("3lch{idx:04}");
        let channel_space_uri = channels_space_uri(&req.workspace_did, DEFAULT_CHANNELS_SKEY);
        let eff_od1c = req.od1c_enabled || g.workspace_od1c;
        let eff_indexer_did = req
            .archive_indexer_did
            .clone()
            .or_else(|| g.archive_indexer_did.clone());
        let bound = BoundWorkspaceChannel {
            convo_id: convo_id.clone(),
            workspace_did: req.workspace_did.clone(),
            channel_space_uri: channel_space_uri.clone(),
            channel_rkey: channel_rkey.clone(),
            category_rkey: req.category_rkey.clone(),
            category_name: Some(req.category_name.clone()),
            name: bare.clone(),
            conversation_kind: "channel".to_string(),
            binding_status: "verified".to_string(),
            muted: req.muted,
            members: req.member_dids.clone(),
            od1c_enabled: eff_od1c,
            archive_indexer_did: eff_indexer_did.clone(),
        };
        g.created_channels.push(MockCreatedWorkspaceChannel {
            convo_id: convo_id.clone(),
            workspace_did: req.workspace_did.clone(),
            channel_space_uri,
            channel_rkey,
            category_rkey: req.category_rkey.clone(),
            category_name: req.category_name.clone(),
            name: bare.clone(),
            description: req.description.clone(),
            conversation_kind: "channel".to_string(),
            binding_status: "verified".to_string(),
            muted: req.muted,
            member_dids: req.member_dids.clone(),
            od1c_enabled: eff_od1c,
            archive_indexer_did: eff_indexer_did,
        });
        g.topic_by_convo
            .insert(convo_id.clone(), format!("#{bare}"));
        g.members_by_convo
            .insert(convo_id.clone(), req.member_dids.clone());
        g.epoch_by_convo.insert(convo_id.clone(), 1);
        g.workspace_binding_by_convo
            .insert(convo_id.clone(), bound.clone());
        Ok(bound)
    }

    async fn send_message(
        &self,
        persona: PersonaKind,
        convo_id: &str,
        msg_id: &str,
        text: &str,
    ) -> Result<SentMlsMessage> {
        // Enforce the exact same UUIDv4 invariant as `catmos-core::chat::validate_uuid_v4_msg_id`!
        let canonical =
            catmos_core::chat::validate_uuid_v4_msg_id(msg_id).map_err(|e| anyhow!("{e}"))?;

        let mut g = self.inner.lock().unwrap();
        let delivered_id = match g.scripted_sends.pop_front() {
            Some(Err(err)) => bail!("{err}"),
            Some(Ok(Some(rotated))) => rotated,
            Some(Ok(None)) | None => canonical.clone(),
        };

        let seq_entry = g.seq_by_convo.entry(convo_id.to_string()).or_insert(0);
        *seq_entry += 1;
        let seq = *seq_entry;
        let epoch = *g.epoch_by_convo.entry(convo_id.to_string()).or_insert(1);
        let now = chrono::Utc::now().timestamp();

        g.sent.push(MockSentRecord {
            persona,
            convo_id: convo_id.to_string(),
            requested_msg_id: canonical,
            delivered_msg_id: delivered_id.clone(),
            text: text.to_string(),
            epoch,
            seq,
        });

        Ok(SentMlsMessage {
            message_id: delivered_id,
            epoch,
            seq,
            partridge_flushed_at: Some(now),
        })
    }

    async fn react(
        &self,
        persona: PersonaKind,
        convo_id: &str,
        message_id: &str,
        emoji: &str,
    ) -> Result<()> {
        self.inner
            .lock()
            .unwrap()
            .reactions
            .push(MockReactionRecord {
                persona,
                convo_id: convo_id.to_string(),
                message_id: message_id.to_string(),
                emoji: emoji.to_string(),
            });
        Ok(())
    }

    async fn collect_health(&self) -> Vec<PersonaHealthSnapshot> {
        let g = self.inner.lock().unwrap();
        let active_convos = g.topic_by_convo.len();
        let now = chrono::Utc::now().timestamp();
        PersonaKind::ALL
            .into_iter()
            .map(|kind| PersonaHealthSnapshot {
                persona: kind,
                handle: kind.default_handle().to_string(),
                did: g.persona_dids.get(&kind).cloned().unwrap_or_default(),
                ws_state: "connected".to_string(),
                active_convos,
                key_packages: KeyPackageTelemetry {
                    available: 25,
                    target: KEY_PACKAGE_TARGET,
                    needs_replenish: false,
                },
                platform_alerts: Vec::new(),
                last_sync_at: Some(now),
                partridge: PartridgeTelemetry {
                    enabled: true,
                    archive_established: true,
                    epoch_seq: 1,
                    enrolled_devices: 1,
                    witness_status: "ok".to_string(),
                    has_recovery_code: true,
                    last_flush_at: Some(now),
                    recent_flush_errors: Vec::new(),
                    v2_channel_batches_flushed: g
                        .v2_flushes
                        .iter()
                        .filter(|(p, _)| *p == kind)
                        .count() as u64,
                },
            })
            .collect()
    }

    async fn collect_convo_snapshots(&self) -> Vec<ConvoInspectSnapshot> {
        let g = self.inner.lock().unwrap();
        let mut out = Vec::new();
        for (convo_id, topic) in &g.topic_by_convo {
            let epoch = g.epoch_by_convo.get(convo_id).copied().unwrap_or(1);
            let last_seq = g.seq_by_convo.get(convo_id).copied().unwrap_or(0);
            let members = g
                .members_by_convo
                .get(convo_id)
                .cloned()
                .unwrap_or_default();
            let recent_messages: Vec<RecentMessageMeta> = g
                .sent
                .iter()
                .filter(|r| &r.convo_id == convo_id)
                .rev()
                .take(25)
                .map(|r| RecentMessageMeta {
                    seq: r.seq,
                    epoch: r.epoch,
                    sender_did: g.persona_dids.get(&r.persona).cloned(),
                    created_at: chrono::Utc::now().to_rfc3339(),
                })
                .collect();
            let ws_binding = g.workspace_binding_by_convo.get(convo_id);
            out.push(ConvoInspectSnapshot {
                convo_id: convo_id.clone(),
                group_id: format!("gid-{convo_id}"),
                topic: topic.clone(),
                epoch,
                cipher_suite: MLS_CIPHER_SUITE.to_string(),
                members,
                last_seq,
                recent_sync_errors: Vec::new(),
                recent_messages,
                conversation_kind: ws_binding
                    .map(|b| b.conversation_kind.clone())
                    .or_else(|| Some("group".to_string())),
                workspace_did: ws_binding.map(|b| b.workspace_did.clone()),
                channel_space_uri: ws_binding.map(|b| b.channel_space_uri.clone()),
                channel_rkey: ws_binding.map(|b| b.channel_rkey.clone()),
                binding_status: ws_binding
                    .map(|b| b.binding_status.clone())
                    .filter(|s| !s.is_empty()),
                od1c_enabled: ws_binding.is_some_and(|b| b.od1c_enabled),
                auth_outage_active: ws_binding.is_some_and(|b| {
                    g.auth_outages.iter().any(|o| {
                        o.active
                            && o.channel_space_uri.as_deref() == Some(b.channel_space_uri.as_str())
                    })
                }),
            });
        }
        out
    }

    fn subscribe_ctl_ingress(&self) -> mpsc::Receiver<InboundMlsEvent> {
        let mut g = self.inner.lock().unwrap();
        g.ingress_rx.take().unwrap_or_else(|| {
            let (tx, rx) = mpsc::channel(256);
            g.ingress_tx = Some(tx);
            rx
        })
    }

    async fn configure_workspace_mode(
        &self,
        od1c_enabled: bool,
        archive_indexer_did: Option<&str>,
        archive_indexer_endpoint: Option<&str>,
    ) -> Result<()> {
        let mut g = self.inner.lock().unwrap();
        g.workspace_od1c = od1c_enabled;
        g.archive_indexer_did = archive_indexer_did.map(ToString::to_string);
        g.archive_indexer_endpoint = archive_indexer_endpoint.map(ToString::to_string);
        Ok(())
    }

    async fn flush_channel_archive_v2(
        &self,
        persona: PersonaKind,
        convo_id: &str,
    ) -> Result<Option<ChannelArchiveFlushReport>> {
        let mut g = self.inner.lock().unwrap();
        g.v2_flushes.push((persona, convo_id.to_string()));
        let pushed = if g.archive_indexer_did.is_some() {
            1
        } else {
            0
        };
        Ok(Some(ChannelArchiveFlushReport {
            conversation_id: convo_id.to_string(),
            generation: 1,
            era_id: 0,
            batches_written_to_shard: 1,
            batches_pushed_to_indexer: pushed,
            items_archived: 1,
            witness_items_archived: 0,
            era_link_published: false,
            capability_registered: false,
            keyring_entries_flushed: 0,
            mek_records_written: 0,
        }))
    }

    async fn collect_channel_auth_outages(&self) -> Vec<ChannelAuthOutageState> {
        self.inner
            .lock()
            .unwrap()
            .auth_outages
            .iter()
            .filter(|o| o.active)
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_workspace_host_override_derives_did_web_and_respects_explicit_host_did() {
        assert_eq!(resolve_workspace_host_override(None, None).unwrap(), None);
        assert_eq!(
            resolve_workspace_host_override(None, Some("did:web:ignored.without.host")).unwrap(),
            None
        );

        // `workspace_host` set with `workspace_host_did` omitted -> derives `did:web:<host>`.
        let (origin, did) =
            resolve_workspace_host_override(Some("https://groups.swan.place/"), None)
                .unwrap()
                .expect("override");
        assert_eq!(origin, "https://groups.swan.place");
        assert_eq!(did, "did:web:groups.swan.place");

        // Local BYO `group-host` on loopback HTTP derives percent-encoded port DID cleanly.
        let (local_origin, local_did) =
            resolve_workspace_host_override(Some("http://127.0.0.1:4100/"), None)
                .unwrap()
                .expect("loopback override");
        assert_eq!(local_origin, "http://127.0.0.1:4100");
        assert_eq!(local_did, "did:web:127.0.0.1%3A4100");

        // Explicit `workspace_host_did` overrides derived DID.
        let (custom_origin, custom_did) = resolve_workspace_host_override(
            Some("https://groups.swan.place"),
            Some("did:web:custom.groups.example"),
        )
        .unwrap()
        .expect("explicit did");
        assert_eq!(custom_origin, "https://groups.swan.place");
        assert_eq!(custom_did, "did:web:custom.groups.example");

        // Plaintext remote HTTP host fails closed.
        assert!(resolve_workspace_host_override(Some("http://groups.swan.place"), None).is_err());
    }
}
