//! `catmos bridge` runtime supervisor, 15s telemetry snapshots, and read-only
//! `bridge.sock` (`0o600`) IPC server for `catmos mcp`.

pub mod config;
pub mod ctl_client;
pub mod diag;
pub mod egress;
pub mod ingress;
pub mod mls_port;
pub mod redact;
pub mod state;

use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::watch;

use crate::bridge::config::{default_config_path, BridgeConfig, PersonaKind};
use crate::bridge::ctl_client::CtlBridgeClient;
use crate::bridge::diag::DiagEngine;
use crate::bridge::egress::EgressEngine;
use crate::bridge::ingress::IngressEngine;
use crate::bridge::mls_port::{
    ConvoInspectSnapshot, InboundMlsEvent, LiveMlsBridgePort, MlsBridgePort, PersonaHealthSnapshot,
};
use crate::bridge::state::{BridgeState, RoomWorkspaceBinding};
use crate::mcp::{BridgeIpcRequest, BridgeIpcResponse};

const TICK_INTERVAL: Duration = Duration::from_secs(1);
const TELEMETRY_INTERVAL: Duration = Duration::from_secs(15);

/// Running `catmos bridge` supervisor coordinating `ctl <-> MLS`, `[mls-dogfood]`
/// self-diagnosis, 15s WAL snapshots, and the read-only `bridge.sock` IPC listener.
#[derive(Clone)]
pub struct BridgeRuntime {
    config: Arc<BridgeConfig>,
    state: Arc<BridgeState>,
    ctl: CtlBridgeClient,
    port: Arc<dyn MlsBridgePort>,
    diag: DiagEngine,
    egress: EgressEngine,
    ingress: IngressEngine,
}

impl BridgeRuntime {
    pub fn new(
        config: BridgeConfig,
        state: Arc<BridgeState>,
        port: Arc<dyn MlsBridgePort>,
    ) -> Self {
        let config = Arc::new(config);
        let ctl = CtlBridgeClient::new(config.ctl_socket.clone());
        let diag = DiagEngine::new(state.clone(), ctl.clone());
        let egress = EgressEngine::new(
            config.clone(),
            state.clone(),
            ctl.clone(),
            port.clone(),
            diag.clone(),
        );
        let ingress = IngressEngine::new(config.clone(), state.clone(), ctl.clone(), port.clone());
        Self {
            config,
            state,
            ctl,
            port,
            diag,
            egress,
            ingress,
        }
    }

    pub fn config(&self) -> &Arc<BridgeConfig> {
        &self.config
    }

    pub fn state(&self) -> &Arc<BridgeState> {
        &self.state
    }

    pub fn ctl(&self) -> &CtlBridgeClient {
        &self.ctl
    }

    pub fn diag(&self) -> &DiagEngine {
        &self.diag
    }

    pub fn egress(&self) -> &EgressEngine {
        &self.egress
    }

    pub fn ingress(&self) -> &IngressEngine {
        &self.ingress
    }

    /// Seed `ctl_cursor` on first boot (preventing historical backlog flood), reconcile
    /// pre-existing MLS rooms, and write an initial telemetry snapshot to `bridge_state.db`.
    pub async fn bootstrap(&self) -> Result<()> {
        if self.state.ctl_cursor()?.is_none() {
            let head = match self
                .ctl
                .board_view_topic(None, &[], None, Some(1), false)
                .await
            {
                Ok(view) => view.head.max(view.max_msg_id),
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "could not query ctl head on first boot; seeding ctl_cursor = 0"
                    );
                    0
                }
            };
            self.state.set_ctl_cursor(head)?;
            tracing::info!(ctl_cursor = head, "seeded initial ctl_cursor");
        }

        // Snapshot current MLS memberships upfront so workspace attach cross-checks real
        // local MLS members even if Space channel records omit member lists.
        let initial_convos = self.port.collect_convo_snapshots().await;
        let initial_members_by_convo: std::collections::HashMap<&str, &[String]> = initial_convos
            .iter()
            .map(|s| (s.convo_id.as_str(), s.members.as_slice()))
            .collect();

        // When `workspace_did` is configured, bootstrap/attach Atmosphere Group workspace
        // Categories (`Core`, `Streams`, `Topics`), bind pre-existing channels, and (when
        // `workspace_bootstrap == true`) create canonical `#coord`, `#questions`, `#coord-raw`
        // Space-backed channels if absent. When `workspace_did` is None, preserve 100% flat mode.
        if let Some(ws_did) = self.config.workspace_did.clone() {
            self.port
                .configure_workspace_mode(
                    self.config.workspace_od1c,
                    self.config.archive_indexer_did.as_deref(),
                    self.config.archive_indexer_endpoint.as_deref(),
                )
                .await?;
            let mut persona_dids = std::collections::HashMap::new();
            for kind in PersonaKind::ALL {
                let did = self.port.persona_did(kind);
                if !did.is_empty() {
                    persona_dids.insert(kind, did);
                }
            }
            let desired_categories = BridgeConfig::default_workspace_categories();
            let member_roles = self.config.workspace_member_specs(&persona_dids);
            let ws_info = self
                .port
                .bootstrap_workspace(
                    &ws_did,
                    self.config.workspace_bootstrap,
                    self.config.workspace_host.as_deref(),
                    self.config.workspace_host_did.as_deref(),
                    &desired_categories,
                    &member_roles,
                )
                .await
                .with_context(|| format!("bootstrap bridge workspace {ws_did}"))?;

            for cat in &ws_info.categories {
                self.state
                    .upsert_workspace_category(&ws_did, &cat.name, &cat.rkey, cat.order)?;
            }

            for ch in &ws_info.existing_channels {
                if let Some((topic, lane)) = map_display_topic_to_room(&ch.name) {
                    if BridgeConfig::is_topic_excluded(&topic, "", "") {
                        continue;
                    }
                    if self.state.room_by_convo_id(&ch.convo_id)?.is_some()
                        || self.state.room_by_topic_lane(&topic, lane)?.is_some()
                    {
                        continue;
                    }
                    let owner_joined = ch.members.iter().any(|d| d == &self.config.owner_did)
                        || initial_members_by_convo
                            .get(ch.convo_id.as_str())
                            .is_some_and(|ms| ms.iter().any(|d| d == &self.config.owner_did));
                    self.state
                        .upsert_room(&topic, lane, &ch.convo_id, owner_joined)?;
                    if owner_joined {
                        let _ = self.state.mark_owner_recapped(&ch.convo_id);
                    }
                    self.state.set_room_workspace_binding(
                        &ch.convo_id,
                        &RoomWorkspaceBinding {
                            workspace_did: ch.workspace_did.clone(),
                            channel_space_uri: ch.channel_space_uri.clone(),
                            channel_rkey: ch.channel_rkey.clone(),
                            category_rkey: ch.category_rkey.clone(),
                            category_name: ch.category_name.clone(),
                            conversation_kind: ch.conversation_kind.clone(),
                            binding_status: ch.binding_status.clone(),
                            muted: ch.muted,
                        },
                    )?;
                }
            }

            if self.config.workspace_bootstrap {
                for spec in BridgeConfig::canonical_workspace_channels() {
                    if self
                        .state
                        .room_by_topic_lane(spec.topic, spec.lane)?
                        .is_none()
                    {
                        self.egress.ensure_room(spec.topic, spec.lane, None).await?;
                    }
                }
            }
        }

        // Register any existing conversations known to `ctl.swan.place` so rooms and
        // `owner_joined` state stay aligned across restarts without overwriting existing
        // `(topic, lane)` mappings or registering hard-excluded topics.
        let convos = self.port.collect_convo_snapshots().await;
        for snap in &convos {
            if let Some((topic, lane)) = map_display_topic_to_room(&snap.topic) {
                if BridgeConfig::is_topic_excluded(&topic, "", "") {
                    continue;
                }
                if self.state.room_by_convo_id(&snap.convo_id)?.is_some()
                    || self.state.room_by_topic_lane(&topic, lane)?.is_some()
                {
                    continue;
                }
                let owner_joined = snap.members.iter().any(|d| d == &self.config.owner_did);
                self.state
                    .upsert_room(&topic, lane, &snap.convo_id, owner_joined)?;
                if owner_joined {
                    let _ = self.state.mark_owner_recapped(&snap.convo_id);
                }
                if let (Some(ws_did), Some(space_uri), Some(rkey)) = (
                    snap.workspace_did.as_ref(),
                    snap.channel_space_uri.as_ref(),
                    snap.channel_rkey.as_ref(),
                ) {
                    let (cat_name, _, muted) = BridgeConfig::category_for_room(&topic, lane);
                    let cat_rkey = self.state.workspace_category_rkey(ws_did, cat_name)?;
                    let _ = self.state.set_room_workspace_binding(
                        &snap.convo_id,
                        &RoomWorkspaceBinding {
                            workspace_did: ws_did.clone(),
                            channel_space_uri: space_uri.clone(),
                            channel_rkey: rkey.clone(),
                            category_rkey: cat_rkey,
                            category_name: Some(cat_name.to_string()),
                            conversation_kind: snap
                                .conversation_kind
                                .clone()
                                .unwrap_or_else(|| "channel".to_string()),
                            binding_status: snap
                                .binding_status
                                .clone()
                                .unwrap_or_else(|| "unverified".to_string()),
                            muted,
                        },
                    );
                }
            }
        }

        let _ = self.refresh_telemetry_snapshots().await;
        Ok(())
    }

    /// Persist fresh health and conversation snapshots into `bridge_state.db`, and
    /// reconcile any rooms where `owner_did` is now present in `members` after sync.
    pub async fn refresh_telemetry_snapshots(&self) -> Result<()> {
        let health = self
            .build_health_payload(None, "online", "live_snapshot")
            .await;
        self.state.write_health_snapshot(&health)?;

        let convos = self.port.collect_convo_snapshots().await;
        for snap in convos {
            // Sync-based fallback for MemberJoined (Spec §4.2): if `@josh.uno` is active
            // in members after sync while `owner_joined == false`, trigger one-time recap.
            if snap.members.iter().any(|d| d == &self.config.owner_did) {
                if let Ok(Some(room)) = self.state.room_by_convo_id(&snap.convo_id) {
                    if !room.owner_joined && !room.owner_recapped {
                        let _ = self.egress.handle_owner_joined(&snap.convo_id).await;
                    }
                }
            }
            let payload = self.build_convo_payload(&snap, 25);
            self.state
                .write_convo_snapshot(&snap.convo_id, &snap.topic, &payload)?;
        }
        Ok(())
    }

    /// Run the full bridge supervisor loop until `shutdown_rx` signals `true`.
    pub async fn run(&self, mut shutdown_rx: watch::Receiver<bool>) -> Result<()> {
        self.bootstrap().await?;

        let ipc_handle = self.spawn_ipc_server(shutdown_rx.clone())?;
        let mut ctl_rx = self.ctl.watch_rich()?;
        let mut mls_rx = self.port.subscribe_ctl_ingress();

        let mut tick_1s = tokio::time::interval(TICK_INTERVAL);
        tick_1s.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut tick_15s = tokio::time::interval(TELEMETRY_INTERVAL);
        tick_15s.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        tracing::info!(
            ctl_socket = %self.config.ctl_socket.display(),
            ipc_socket = %self.config.ipc_socket.display(),
            state_db = %self.config.state_db.display(),
            "catmos bridge supervisor started"
        );

        loop {
            tokio::select! {
                biased;

                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }

                mls_opt = mls_rx.recv() => {
                    match mls_opt {
                        Some(InboundMlsEvent::Message(msg)) => {
                            if let Err(e) = self.ingress.handle_mls_message(msg).await {
                                tracing::warn!(error = %e, "MLS ingress handling failed");
                            }
                        }
                        Some(InboundMlsEvent::MemberJoined { convo_id, member_did }) => {
                            if member_did == self.config.owner_did {
                                match self.egress.handle_owner_joined(&convo_id).await {
                                    Ok(true) => {
                                        let _ = self.egress.flush_due_outbox().await;
                                        let _ = self.refresh_telemetry_snapshots().await;
                                    }
                                    Ok(false) => {}
                                    Err(e) => {
                                        tracing::warn!(
                                            convo_id = %convo_id,
                                            error = %e,
                                            "handle_owner_joined recap failed"
                                        );
                                    }
                                }
                            }
                        }
                        Some(InboundMlsEvent::Fault(fault)) => {
                            let _ = self.diag.report_fault(fault).await;
                            let _ = self.refresh_telemetry_snapshots().await;
                        }
                        None => {
                            tracing::warn!("MLS ingress channel closed; exiting supervisor loop");
                            break;
                        }
                    }
                }

                ctl_opt = ctl_rx.recv() => {
                    match ctl_opt {
                        Some(ctl_ev) => {
                            if let Err(e) = self.egress.handle_ctl_event(ctl_ev).await {
                                tracing::warn!(error = %e, "ctl egress handling failed");
                            }
                            let _ = self.egress.flush_due_outbox().await;
                        }
                        None => {
                            tracing::warn!("ctl watch_rich channel closed; exiting supervisor loop");
                            break;
                        }
                    }
                }

                _ = tick_1s.tick() => {
                    if let Err(e) = self.egress.flush_due_summaries() {
                        tracing::warn!(error = %e, "summary flush failed");
                    }
                    if let Err(e) = self.egress.flush_due_outbox().await {
                        tracing::warn!(error = %e, "outbox flush failed");
                    }
                }

                _ = tick_15s.tick() => {
                    if let Err(e) = self.refresh_telemetry_snapshots().await {
                        tracing::warn!(error = %e, "telemetry snapshot refresh failed");
                    }
                }
            }
        }

        ipc_handle.abort();
        let _ = std::fs::remove_file(&self.config.ipc_socket);
        tracing::info!("catmos bridge supervisor stopped cleanly");
        Ok(())
    }

    fn spawn_ipc_server(
        &self,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<tokio::task::JoinHandle<()>> {
        let sock_path = self.config.ipc_socket.clone();
        if let Some(parent) = sock_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create ipc socket dir {}", parent.display()))?;
            }
        }
        if sock_path.exists() {
            let _ = std::fs::remove_file(&sock_path);
        }
        let listener = UnixListener::bind(&sock_path)
            .with_context(|| format!("bind read-only bridge.sock at {}", sock_path.display()))?;
        restrict_socket_permissions(&sock_path);

        let runtime = self.clone();
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            continue;
                        };
                        let rt = runtime.clone();
                        tokio::spawn(async move {
                            let _ = handle_ipc_connection(stream, rt).await;
                        });
                    }
                }
            }
            let _ = std::fs::remove_file(&sock_path);
        });
        Ok(handle)
    }

    async fn handle_ipc_request(&self, req: BridgeIpcRequest) -> BridgeIpcResponse {
        let persona_filter = req.persona.as_deref();
        match req.op.as_str() {
            "health" => {
                let data = self
                    .build_health_payload(persona_filter, "online", "live_ipc")
                    .await;
                BridgeIpcResponse::ok(data)
            }
            "partridge" => {
                let data = self.build_partridge_payload(persona_filter).await;
                BridgeIpcResponse::ok(data)
            }
            "inspect_convo" => {
                let Some(query) = req.convo.as_deref().map(str::trim).filter(|s| !s.is_empty())
                else {
                    return BridgeIpcResponse::err("missing required field: convo");
                };
                let limit = req.recent_limit.unwrap_or(20).clamp(1, 100);
                let data = self.build_inspect_convo_payload(query, limit).await;
                BridgeIpcResponse::ok(data)
            }
            other => BridgeIpcResponse::err(format!(
                "unsupported read-only bridge IPC op `{other}` (allowed: health, partridge, inspect_convo)"
            )),
        }
    }

    async fn build_health_payload(
        &self,
        persona_filter: Option<&str>,
        status: &str,
        source: &str,
    ) -> Value {
        let health_list = self.port.collect_health().await;
        let personas: Vec<Value> = health_list
            .iter()
            .filter(|h| persona_filter.is_none_or(|p| h.persona.as_str().eq_ignore_ascii_case(p)))
            .map(persona_health_to_json)
            .collect();
        let outbox_pending = self.state.outbox_pending_count().unwrap_or(0);
        let recent_errors: Vec<_> = self
            .state
            .recent_errors(20)
            .unwrap_or_default()
            .into_iter()
            .filter(|e| persona_filter.is_none_or(|p| e.persona.eq_ignore_ascii_case(p)))
            .take(5)
            .collect();

        let active_auth_outages = self.port.collect_channel_auth_outages().await;

        json!({
            "bridge_status": status,
            "source": source,
            "workspace_mode": self.config.is_workspace_mode(),
            "workspace_did": self.config.workspace_did,
            "workspace_od1c": self.config.workspace_od1c,
            "archive_indexer_did": self.config.archive_indexer_did,
            "active_auth_outages": active_auth_outages,
            "outbox_pending": outbox_pending,
            "personas": personas,
            "recent_errors": recent_errors,
            "updated_at": chrono::Utc::now().timestamp()
        })
    }

    async fn build_partridge_payload(&self, persona_filter: Option<&str>) -> Value {
        let health_list = self.port.collect_health().await;
        let personas: Vec<Value> = health_list
            .iter()
            .filter(|h| persona_filter.is_none_or(|p| h.persona.as_str().eq_ignore_ascii_case(p)))
            .map(|h| {
                json!({
                    "persona": h.persona.as_str(),
                    "handle": h.handle,
                    "did": h.did,
                    "partridge": partridge_to_json(h),
                })
            })
            .collect();
        let recent_partridge_errors: Vec<_> = self
            .state
            .recent_errors(50)
            .unwrap_or_default()
            .into_iter()
            .filter(|e| {
                let matches_p = persona_filter.is_none_or(|p| e.persona.eq_ignore_ascii_case(p));
                let cls = e.error_class.to_ascii_lowercase();
                let det = e.detail.to_ascii_lowercase();
                matches_p
                    && ["partridge", "labyrinth", "witness", "mailbox", "flush"]
                        .iter()
                        .any(|k| cls.contains(k) || det.contains(k))
            })
            .take(10)
            .collect();

        json!({
            "bridge_status": "online",
            "source": "live_ipc",
            "personas": personas,
            "recent_partridge_errors": recent_partridge_errors,
            "updated_at": chrono::Utc::now().timestamp()
        })
    }

    async fn build_inspect_convo_payload(&self, query: &str, recent_limit: usize) -> Value {
        let convos = self.port.collect_convo_snapshots().await;
        let resolved_id = self.resolve_query_to_convo_id(query, &convos);

        if let Some(cid) = resolved_id {
            if let Some(snap) = convos.iter().find(|c| c.convo_id == cid) {
                let mut val = self.build_convo_payload(snap, recent_limit);
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("bridge_status".to_string(), json!("online"));
                    obj.insert("source".to_string(), json!("live_ipc"));
                    obj.insert("found".to_string(), json!(true));
                }
                return val;
            }
        }

        // Fall back to cached snapshot in `bridge_state.db` if not yet returned by live port.
        if let Ok(Some(mut snap)) = self.state.read_convo_snapshot(query) {
            if let Some(obj) = snap.as_object_mut() {
                obj.insert("bridge_status".to_string(), json!("online"));
                obj.insert("source".to_string(), json!("live_ipc_cached"));
                obj.insert("found".to_string(), json!(true));
            }
            return snap;
        }

        json!({
            "bridge_status": "online",
            "source": "live_ipc",
            "found": false,
            "query": query,
            "error": "conversation not found"
        })
    }

    fn resolve_query_to_convo_id(
        &self,
        query: &str,
        convos: &[ConvoInspectSnapshot],
    ) -> Option<String> {
        let q = query.trim();
        let bare = q.trim_start_matches('#');
        let hashed = format!("#{bare}");

        if let Some(c) = convos.iter().find(|c| {
            c.convo_id == q
                || c.group_id == q
                || c.topic.eq_ignore_ascii_case(q)
                || c.topic.eq_ignore_ascii_case(bare)
                || c.topic.eq_ignore_ascii_case(&hashed)
        }) {
            return Some(c.convo_id.clone());
        }

        let (room_topic, room_lane) = if bare.eq_ignore_ascii_case("coord-raw") {
            ("coord", "raw")
        } else if bare.eq_ignore_ascii_case("questions") {
            ("questions", "questions")
        } else {
            (bare, "summary")
        };

        self.state
            .room_by_topic_lane(room_topic, room_lane)
            .ok()
            .flatten()
            .map(|r| r.convo_id)
    }

    fn build_convo_payload(&self, snap: &ConvoInspectSnapshot, recent_limit: usize) -> Value {
        let room = self.state.room_by_convo_id(&snap.convo_id).ok().flatten();
        let owner_joined = room
            .as_ref()
            .map(|r| r.owner_joined)
            .unwrap_or_else(|| snap.members.iter().any(|d| d == &self.config.owner_did));
        let owner_recapped = room.as_ref().map(|r| r.owner_recapped).unwrap_or(false);
        let last_bridged_ctl_msg_id = room.as_ref().and_then(|r| r.last_bridged_ctl_msg_id);
        let last_bridged_persona = room.as_ref().and_then(|r| r.last_bridged_persona.clone());
        let recent_messages: Vec<_> = snap
            .recent_messages
            .iter()
            .take(recent_limit)
            .cloned()
            .collect();

        let workspace_did = snap
            .workspace_did
            .clone()
            .or_else(|| room.as_ref().and_then(|r| r.workspace_did.clone()));
        let channel_space_uri = snap
            .channel_space_uri
            .clone()
            .or_else(|| room.as_ref().and_then(|r| r.channel_space_uri.clone()));
        let channel_rkey = snap
            .channel_rkey
            .clone()
            .or_else(|| room.as_ref().and_then(|r| r.channel_rkey.clone()));
        let binding_status = snap
            .binding_status
            .clone()
            .or_else(|| room.as_ref().and_then(|r| r.binding_status.clone()));
        let conversation_kind = snap
            .conversation_kind
            .clone()
            .or_else(|| room.as_ref().map(|r| r.conversation_kind.clone()))
            .unwrap_or_else(|| {
                if workspace_did.is_some() {
                    "channel".to_string()
                } else {
                    "group".to_string()
                }
            });
        let category_name = room.as_ref().and_then(|r| r.category_name.clone());
        let muted = room.as_ref().map(|r| r.muted).unwrap_or(false);

        json!({
            "convo_id": snap.convo_id,
            "group_id": snap.group_id,
            "topic": snap.topic,
            "conversation_kind": conversation_kind,
            "workspace_did": workspace_did,
            "channel_space_uri": channel_space_uri,
            "channel_rkey": channel_rkey,
            "binding_status": binding_status,
            "category_name": category_name,
            "muted": muted,
            "od1c_enabled": snap.od1c_enabled || (workspace_did.is_some() && self.config.workspace_od1c),
            "auth_outage_active": snap.auth_outage_active,
            "epoch": snap.epoch,
            "cipher_suite": snap.cipher_suite,
            "members": snap.members,
            "owner_joined": owner_joined,
            "owner_recapped": owner_recapped,
            "last_seq": snap.last_seq,
            "last_bridged_ctl_msg_id": last_bridged_ctl_msg_id,
            "last_bridged_persona": last_bridged_persona,
            "recent_errors": snap.recent_sync_errors,
            "recent_sync_errors": snap.recent_sync_errors,
            "recent_messages": recent_messages
        })
    }
}

/// CLI entrypoint for `catmos bridge [--config PATH] [--ctl-socket PATH]`.
pub async fn run_bridge_cli(
    config_path: Option<PathBuf>,
    ctl_socket_override: Option<PathBuf>,
) -> Result<()> {
    let cfg_path = config_path.unwrap_or_else(default_config_path);
    let mut cfg = BridgeConfig::load(&cfg_path)?;
    if let Some(sock) = ctl_socket_override {
        cfg.ctl_socket = sock;
    }

    let state = Arc::new(BridgeState::open(&cfg.state_db)?);
    let port = Arc::new(LiveMlsBridgePort::open(&cfg).await?);
    let runtime = BridgeRuntime::new(cfg, state, port);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    runtime.run(shutdown_rx).await
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn handle_ipc_connection(
    stream: tokio::net::UnixStream,
    runtime: BridgeRuntime,
) -> Result<()> {
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let mut line = String::new();
    if reader.read_line(&mut line).await? == 0 {
        return Ok(());
    }
    let resp = match serde_json::from_str::<BridgeIpcRequest>(line.trim()) {
        Ok(req) => runtime.handle_ipc_request(req).await,
        Err(e) => BridgeIpcResponse::err(format!("invalid bridge IPC request JSON: {e}")),
    };
    let mut out = serde_json::to_string(&resp)?;
    out.push('\n');
    w.write_all(out.as_bytes()).await?;
    w.flush().await?;
    Ok(())
}

fn persona_health_to_json(h: &PersonaHealthSnapshot) -> Value {
    json!({
        "persona": h.persona.as_str(),
        "handle": h.handle,
        "did": h.did,
        "ws_state": h.ws_state,
        "ws_connected": h.ws_state == "connected",
        "active_convos": h.active_convos,
        "key_packages": {
            "available": h.key_packages.available,
            "target": h.key_packages.target,
            "needs_replenish": h.key_packages.needs_replenish,
        },
        "platform_alerts": h.platform_alerts,
        "last_sync_at": h.last_sync_at,
        "partridge": partridge_to_json(h),
    })
}

fn partridge_to_json(h: &PersonaHealthSnapshot) -> Value {
    json!({
        "enabled": h.partridge.enabled,
        "archive_established": h.partridge.archive_established,
        "epoch_seq": h.partridge.epoch_seq,
        "mailbox_epoch": h.partridge.epoch_seq,
        "enrolled_devices": h.partridge.enrolled_devices,
        "witness_status": h.partridge.witness_status,
        "has_recovery_code": h.partridge.has_recovery_code,
        "recovery_code_bound": h.partridge.has_recovery_code,
        "last_flush_at": h.partridge.last_flush_at,
        "recent_flush_errors": h.partridge.recent_flush_errors,
        "v2_channel_batches_flushed": h.partridge.v2_channel_batches_flushed,
    })
}

fn map_display_topic_to_room(raw: &str) -> Option<(String, &'static str)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bare = trimmed.trim_start_matches('#').to_ascii_lowercase();
    if bare.is_empty() {
        return None;
    }
    if bare == "coord-raw" {
        Some(("coord".to_string(), "raw"))
    } else if bare == "questions" {
        Some(("questions".to_string(), "questions"))
    } else {
        Some((bare, "summary"))
    }
}

fn restrict_socket_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::mls_port::MockMlsBridgePort;

    #[tokio::test]
    async fn bootstrap_preserves_existing_topic_lane_and_skips_excluded_topics() {
        let dir = tempfile::tempdir().unwrap();
        let owner_did = "did:plc:joshowner111111111111111";
        let cfg = BridgeConfig {
            owner_did: owner_did.to_string(),
            ctl_socket: dir.path().join("missing-ctl.sock"),
            state_db: dir.path().join("bridge_state.db"),
            ipc_socket: dir.path().join("bridge.sock"),
            ..Default::default()
        };

        let state = Arc::new(BridgeState::open(&cfg.state_db).unwrap());
        state
            .upsert_room("coord", "summary", "convo-coord-canonical", true)
            .unwrap();
        state.mark_owner_recapped("convo-coord-canonical").unwrap();

        let port = Arc::new(MockMlsBridgePort::new());
        // Stray duplicate `#coord` plus excluded `#mls-debug`/`#answers` and valid `#catbird-ios`.
        port.seed_convo("convo-coord-duplicate", "#coord", vec![owner_did.into()]);
        port.seed_convo("convo-mls-debug", "#mls-debug", vec![owner_did.into()]);
        port.seed_convo("convo-answers", "#answers", vec![owner_did.into()]);
        port.seed_convo("convo-catbird-ios", "#catbird-ios", vec![owner_did.into()]);

        let runtime = BridgeRuntime::new(cfg, state.clone(), port);
        runtime.bootstrap().await.unwrap();

        // Canonical `#coord` mapping MUST remain intact (stray duplicate must NOT overwrite it).
        let coord = state
            .room_by_topic_lane("coord", "summary")
            .unwrap()
            .unwrap();
        assert_eq!(coord.convo_id, "convo-coord-canonical");
        assert!(state
            .room_by_convo_id("convo-coord-duplicate")
            .unwrap()
            .is_none());

        // Excluded topics MUST NOT be registered as rooms.
        assert!(state.room_by_convo_id("convo-mls-debug").unwrap().is_none());
        assert!(state.room_by_convo_id("convo-answers").unwrap().is_none());

        // Valid unmapped dynamic topic IS registered cleanly with owner_joined + owner_recapped.
        let ios = state
            .room_by_topic_lane("catbird-ios", "summary")
            .unwrap()
            .unwrap();
        assert_eq!(ios.convo_id, "convo-catbird-ios");
        assert!(ios.owner_joined && ios.owner_recapped);
    }

    #[tokio::test]
    async fn bootstrap_workspace_attach_hydrates_owner_joined_and_emits_zero_spurious_recap() {
        use crate::bridge::mls_port::BoundWorkspaceChannel;

        let dir = tempfile::tempdir().unwrap();
        let owner_did = "did:plc:joshowner111111111111111";
        let ws_did = "did:plc:wsattach1111111111111111";
        let cfg = BridgeConfig {
            owner_did: owner_did.to_string(),
            workspace_did: Some(ws_did.to_string()),
            workspace_bootstrap: false,
            workspace_host: Some("https://groups.swan.place".to_string()),
            ctl_socket: dir.path().join("missing-ctl.sock"),
            state_db: dir.path().join("bridge_state.db"),
            ipc_socket: dir.path().join("bridge.sock"),
            ..Default::default()
        };

        let state = Arc::new(BridgeState::open(&cfg.state_db).unwrap());
        let port = Arc::new(MockMlsBridgePort::new());
        // Seed live MLS conversation membership containing `owner_did` BEFORE seeding a
        // workspace channel record whose Space DTO carries `members: Vec::new()`.
        port.seed_convo(
            "convo-existing-coord",
            "#coord",
            vec![owner_did.into(), port.persona_did(PersonaKind::Ctl)],
        );
        port.seed_workspace_channel(BoundWorkspaceChannel {
            convo_id: "convo-existing-coord".to_string(),
            workspace_did: ws_did.to_string(),
            channel_space_uri: format!("at:space/{ws_did}/blue.catbird.chat.channels/default"),
            channel_rkey: "3lchcoord01".to_string(),
            category_rkey: Some("cat-core".to_string()),
            category_name: Some("Core".to_string()),
            name: "coord".to_string(),
            conversation_kind: "channel".to_string(),
            binding_status: "verified".to_string(),
            muted: false,
            members: Vec::new(),
            od1c_enabled: false,
            archive_indexer_did: None,
        });

        let runtime = BridgeRuntime::new(cfg, state.clone(), port.clone());
        runtime.bootstrap().await.unwrap();

        let room = state
            .room_by_convo_id("convo-existing-coord")
            .unwrap()
            .expect("attached coord room");
        assert!(
            room.owner_joined,
            "fresh-DB workspace attach must cross-check live MLS members for owner_joined"
        );
        assert!(
            room.owner_recapped,
            "already-joined room on fresh-DB attach must mark owner_recapped immediately"
        );
        assert_eq!(
            state.outbox_pending_count().unwrap(),
            0,
            "must never enqueue a spurious catch-up recap on attach"
        );
        assert!(port.sent_messages().is_empty());
    }

    #[tokio::test]
    async fn inspect_convo_preserves_non_verified_binding_status_without_false_verified() {
        let dir = tempfile::tempdir().unwrap();
        let owner_did = "did:plc:joshowner111111111111111";
        let ws_did = "did:plc:wsbindingcheck1111111111";
        let space_uri = format!("at:space/{ws_did}/blue.catbird.chat.channels/default");
        let cfg = BridgeConfig {
            owner_did: owner_did.to_string(),
            workspace_did: Some(ws_did.to_string()),
            workspace_bootstrap: false,
            ctl_socket: dir.path().join("missing-ctl.sock"),
            state_db: dir.path().join("bridge_state.db"),
            ipc_socket: dir.path().join("bridge.sock"),
            ..Default::default()
        };

        let state = Arc::new(BridgeState::open(&cfg.state_db).unwrap());
        let port = Arc::new(MockMlsBridgePort::new());

        for (topic, convo_id, rkey, expected_status) in [
            (
                "unlinked-room",
                "convo-unlinked",
                "3lch01",
                "channel_unlinked",
            ),
            (
                "unreachable-room",
                "convo-unreach",
                "3lch02",
                "host_unreachable",
            ),
            ("unverified-room", "convo-unver", "3lch03", "unverified"),
        ] {
            state.upsert_room(topic, "summary", convo_id, true).unwrap();
            state
                .set_room_workspace_binding(
                    convo_id,
                    &RoomWorkspaceBinding {
                        workspace_did: ws_did.to_string(),
                        channel_space_uri: space_uri.clone(),
                        channel_rkey: rkey.to_string(),
                        category_rkey: Some("cat-topics".to_string()),
                        category_name: Some("Topics".to_string()),
                        conversation_kind: "channel".to_string(),
                        binding_status: expected_status.to_string(),
                        muted: false,
                    },
                )
                .unwrap();
            // Simulate `LiveMlsBridgePort::collect_convo_snapshots` returning local
            // `GroupMetadataV1.workspace_binding` with `binding_status: None`.
            port.seed_convo_local_workspace_metadata_without_status(
                convo_id,
                &format!("#{topic}"),
                ws_did,
                &space_uri,
                rkey,
                vec![owner_did.to_string()],
            );
        }

        // Also test an unmapped snapshot carrying local metadata with `binding_status: None`:
        // bootstrap must persist `"unverified"`, never fabricate `"verified"`.
        port.seed_convo_local_workspace_metadata_without_status(
            "convo-local-only",
            "#local-only",
            ws_did,
            &space_uri,
            "3lch04",
            vec![owner_did.to_string()],
        );

        let runtime = BridgeRuntime::new(cfg, state.clone(), port);
        runtime.bootstrap().await.unwrap();

        for (query, expected_status) in [
            ("#unlinked-room", "channel_unlinked"),
            ("#unreachable-room", "host_unreachable"),
            ("#unverified-room", "unverified"),
            ("#local-only", "unverified"),
        ] {
            let payload = runtime.build_inspect_convo_payload(query, 10).await;
            assert_eq!(payload["found"], true, "expected found for {query}");
            assert_eq!(
                payload["binding_status"], expected_status,
                "binding_status for {query} must surface truthfully without false 'verified'"
            );
        }
    }
}
