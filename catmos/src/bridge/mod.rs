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
use crate::bridge::state::BridgeState;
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
        if let Some(shared) = &self.config.shared_room {
            if self
                .state
                .list_rooms()?
                .iter()
                .any(|r| r.topic != shared.topic || r.lane != "summary")
            {
                anyhow::bail!("shared-room state contains an out-of-scope room");
            }
            if self.state.has_pending_outside_shared_topic(&shared.topic)? {
                anyhow::bail!("shared-room state contains out-of-scope pending delivery");
            }
        }
        if self.state.ctl_cursor()?.is_none() {
            let head = match self
                .ctl
                .board_view_topic(None, &[], None, Some(1), false)
                .await
            {
                Ok(view) => view.head.max(view.max_msg_id),
                Err(e) if self.config.shared_room.is_some() => {
                    return Err(e.context("cannot establish a fresh shared-room cursor"));
                }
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

        // The isolated room may only use a room created and bound by this
        // dedicated bridge state, never adopt a same-name conversation.
        if let Some(shared) = &self.config.shared_room {
            let health = self.port.collect_health().await;
            if health.len() != PersonaKind::ALL.len()
                || health.iter().any(|h| {
                    !h.partridge.enabled
                        || !h.partridge.archive_established
                        || !h.partridge.has_recovery_code
                        || h.partridge.witness_status != "ok"
                        || h.partridge.enrolled_devices == 0
                        || h.key_packages.available == 0
                })
            {
                anyhow::bail!("shared room requires healthy, recoverable Partridge backups and key packages for all five personas before creation");
            }
            if self
                .state
                .room_by_topic_lane(&shared.topic, "summary")?
                .is_none()
            {
                self.port.ensure_shared_room_absent(&shared.topic).await?;
                self.state.mark_shared_creation_started(&shared.topic)?;
            }
            self.egress
                .ensure_room(&shared.topic, "summary", None)
                .await?;
            let _ = self.refresh_telemetry_snapshots().await;
            return Ok(());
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
            if self.config.shared_room.is_some()
                && self.state.room_by_convo_id(&snap.convo_id)?.is_none()
            {
                continue;
            }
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

        json!({
            "bridge_status": status,
            "source": source,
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
        let mut convos = self.port.collect_convo_snapshots().await;
        if self.config.shared_room.is_some() {
            convos.retain(|snap| {
                self.state
                    .room_by_convo_id(&snap.convo_id)
                    .ok()
                    .flatten()
                    .is_some_and(|room| {
                        self.config.allows_topic(&room.topic) && room.lane == "summary"
                    })
            });
        }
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
            if self.config.shared_room.is_some()
                && !snap
                    .get("convo_id")
                    .and_then(Value::as_str)
                    .and_then(|id| self.state.room_by_convo_id(id).ok().flatten())
                    .is_some_and(|room| {
                        self.config.allows_topic(&room.topic) && room.lane == "summary"
                    })
            {
                return json!({"bridge_status":"online","source":"live_ipc","found":false,"error":"conversation not found"});
            }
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

        json!({
            "convo_id": snap.convo_id,
            "group_id": snap.group_id,
            "topic": snap.topic,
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
    async fn shared_bootstrap_seeds_fresh_room_without_adopting_or_replaying_private_history() {
        use crate::bridge::config::SharedRoomConfig;
        let dir = tempfile::tempdir().unwrap();
        let cfg = BridgeConfig {
            owner_did: "did:plc:owner".into(),
            ctl_socket: dir.path().join("not-used.sock"),
            state_db: dir.path().join("shared.db"),
            ipc_socket: dir.path().join("shared.sock"),
            shared_room: Some(SharedRoomConfig {
                topic: "shared-example".into(),
                collaborator_did: "did:plc:guest".into(),
                collaborator_label: "external-collaborator".into(),
                notify_agent: "project-feedback-watcher".into(),
            }),
            ..Default::default()
        };
        let state = Arc::new(BridgeState::open(&cfg.state_db).unwrap());
        state.set_ctl_cursor(123).unwrap();
        let port = Arc::new(MockMlsBridgePort::new());
        port.seed_convo(
            "same-name-stray",
            "#shared-example",
            vec!["did:plc:unknown".into()],
        );
        port.seed_convo("private", "#coord", vec!["did:plc:owner".into()]);
        let runtime = BridgeRuntime::new(cfg.clone(), state.clone(), port.clone());
        assert!(runtime.bootstrap().await.is_err());
        assert!(port.created_groups().is_empty());
        let port = Arc::new(MockMlsBridgePort::new());
        port.seed_convo("private", "#coord", vec!["did:plc:owner".into()]);
        let runtime = BridgeRuntime::new(cfg.clone(), state.clone(), port.clone());
        port.set_strict_inventory_unavailable(true);
        assert!(runtime.bootstrap().await.is_err());
        assert!(port.created_groups().is_empty());
        port.set_strict_inventory_unavailable(false);
        // A pending row with a future retry must block even though it is
        // not due. The separate pilot DB must never be silently repurposed.
        let stale = state
            .enqueue_outbox(22, "summary", "coord", "ctl", "private")
            .unwrap();
        state.mark_outbox_retry(stale.id, "wait", 3600).unwrap();
        assert!(runtime.bootstrap().await.is_err());
        assert!(port.created_groups().is_empty());
        let safe_state = Arc::new(BridgeState::open(&dir.path().join("safe.db")).unwrap());
        safe_state.set_ctl_cursor(123).unwrap();
        let runtime = BridgeRuntime::new(cfg.clone(), safe_state.clone(), port.clone());
        let state = safe_state;
        runtime.bootstrap().await.unwrap();
        let room = state
            .room_by_topic_lane("shared-example", "summary")
            .unwrap()
            .unwrap();
        assert_ne!(room.convo_id, "same-name-stray");
        assert_eq!(port.created_groups().len(), 1);
        assert!(!port.created_groups()[0]
            .member_dids
            .contains(&"did:plc:guest".to_string()));
        assert!(state.room_by_convo_id("private").unwrap().is_none());
        assert!(runtime
            .egress
            .ensure_room("questions", "questions", None)
            .await
            .is_err());
        assert!(!runtime
            .egress
            .handle_owner_joined(&room.convo_id)
            .await
            .unwrap());
        assert_eq!(state.outbox_pending_count().unwrap(), 0);
        runtime.bootstrap().await.unwrap();
        assert_eq!(port.created_groups().len(), 1);
        let private = runtime.build_inspect_convo_payload("private", 10).await;
        assert_eq!(private["found"], false);
        let ambiguous = Arc::new(BridgeState::open(&dir.path().join("ambiguous.db")).unwrap());
        ambiguous.set_ctl_cursor(123).unwrap();
        ambiguous
            .mark_shared_creation_started("shared-example")
            .unwrap();
        let empty = Arc::new(MockMlsBridgePort::new());
        let runtime = BridgeRuntime::new(cfg, ambiguous, empty.clone());
        assert!(runtime.bootstrap().await.is_err());
        assert!(empty.created_groups().is_empty());
    }
}
