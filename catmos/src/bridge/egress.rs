//! `ctl -> MLS` egress engine for `catmos bridge`.
//!
//! Responsibilities:
//! - `#coord-raw`: immediate redacted raw neuralese with `[harness · short-name]` seat prefix.
//! - `#coord`: waits up to `summary_wait_secs` (default 6s) for Apple `FoundationModels`
//!   `BoardEvent::Translation`, falls back cleanly to raw (for `@josh`) or 1-line preview,
//!   and coalesces routine bursts exceeding `burst_limit_per_min` without ever coalescing `@josh`.
//! - `#questions`: watches `ctl` `question #N` events and posts formatted `q#N` cards.
//! - Mac/Web human parity: mirrors `sender_kind == "human"` posts NOT originated from iPhone
//!   as `[josh · mac]` via `ctl.swan.place`, while never echoing iPhone-originated posts.
//! - Dynamic `#<topic>` rooms: auto-creates via `ctl.swan.place`, announces once in `#coord`,
//!   and emits ONE <=10-message plain-English catch-up recap when `MemberJoined { owner_did }` fires.
//! - Hard exclusions: `events` (except `question #N` detector), `remote-exec`, `answers`,
//!   `mls-debug`, `[mls-dogfood]`, and `catmos-bridge` NEVER enqueue generic rows or create rooms.
//! - Crash-safe UUIDv4 outbox retry (2s -> 60s exponential backoff), recording any rotated
//!   `actual_mls_msg_id` in `bridge_dedup` and feeding send failures into [`DiagEngine`].

use anyhow::Result;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::bridge::config::{format_seat_prefix, BridgeConfig, PersonaKind};
use crate::bridge::ctl_client::{CtlAgent, CtlBoardEvent, CtlBridgeClient, CtlClaim, CtlMessage};
use crate::bridge::diag::{DiagEngine, MlsFault};
use crate::bridge::mls_port::{MlsBridgePort, WorkspaceChannelCreateRequest};
use crate::bridge::redact::redact_secrets;
use crate::bridge::state::{BridgeState, RoomWorkspaceBinding};

const METADATA_CACHE_TTL: Duration = Duration::from_secs(5);
const BURST_WINDOW: Duration = Duration::from_secs(60);
const BURST_DIGEST_FLUSH_DELAY: Duration = Duration::from_secs(5);
const BURST_DIGEST_BATCH_SIZE: usize = 4;
const EARLY_TRANSLATIONS_MAX: usize = 256;
const RECAP_MAX_MESSAGES: i64 = 10;
const FALLBACK_PREVIEW_CHARS: usize = 180;

struct PendingSummary {
    ctl_msg_id: i64,
    topic: String,
    persona: PersonaKind,
    prefix: String,
    redacted_raw: String,
    mentions_josh: bool,
    deadline: Instant,
}

struct BurstItem {
    ctl_msg_id: i64,
    prefix: String,
    summary_line: String,
    enqueued_at: Instant,
}

struct MetadataCache {
    fetched_at: Option<Instant>,
    agents: HashMap<String, Option<String>>,
    claims_by_agent: HashMap<String, Vec<String>>,
}

struct EgressInner {
    pending_summaries: HashMap<i64, PendingSummary>,
    early_translations: HashMap<i64, String>,
    coord_sent_times: VecDeque<Instant>,
    burst_buffer: Vec<BurstItem>,
    metadata: MetadataCache,
}

impl Default for EgressInner {
    fn default() -> Self {
        Self {
            pending_summaries: HashMap::new(),
            early_translations: HashMap::new(),
            coord_sent_times: VecDeque::new(),
            burst_buffer: Vec::new(),
            metadata: MetadataCache {
                fetched_at: None,
                agents: HashMap::new(),
                claims_by_agent: HashMap::new(),
            },
        }
    }
}

/// Drives `ctl -> MLS` bridging, summary waits, burst coalescing, dynamic rooms, recaps, and outbox delivery.
#[derive(Clone)]
pub struct EgressEngine {
    config: Arc<BridgeConfig>,
    state: Arc<BridgeState>,
    ctl: CtlBridgeClient,
    port: Arc<dyn MlsBridgePort>,
    diag: DiagEngine,
    inner: Arc<Mutex<EgressInner>>,
}

impl EgressEngine {
    pub fn new(
        config: Arc<BridgeConfig>,
        state: Arc<BridgeState>,
        ctl: CtlBridgeClient,
        port: Arc<dyn MlsBridgePort>,
        diag: DiagEngine,
    ) -> Self {
        Self {
            config,
            state,
            ctl,
            port,
            diag,
            inner: Arc::new(Mutex::new(EgressInner::default())),
        }
    }

    /// Process one `CtlBoardEvent` received from `WatchRich` (or startup catch-up).
    pub async fn handle_ctl_event(&self, ev: CtlBoardEvent) -> Result<()> {
        match ev {
            CtlBoardEvent::Message(msg) => self.handle_ctl_message(msg).await,
            CtlBoardEvent::Translation {
                msg_id, plain_text, ..
            } => self.handle_translation(msg_id, plain_text),
            CtlBoardEvent::Delivery(_)
            | CtlBoardEvent::TranslationRequest { .. }
            | CtlBoardEvent::Poke { .. }
            | CtlBoardEvent::WakeTargetsChanged
            | CtlBoardEvent::Unknown => Ok(()),
        }
    }

    async fn handle_ctl_message(&self, msg: CtlMessage) -> Result<()> {
        // Advance persisted cursor monotonically.
        if let Ok(cur) = self.state.ctl_cursor() {
            if cur.is_none_or(|c| msg.id > c) {
                let _ = self.state.set_ctl_cursor(msg.id);
            }
        }

        // Special-case `ctl`'s `question #<id> from <asker>: <question>` event on topic `events`
        // so new `ctl ask` items land immediately in `#questions` without ever creating `#events`.
        if msg.topic == "events" && msg.agent == "ctl" {
            if let Some((qid, asker, fallback_q)) = parse_question_event(&msg.body) {
                self.enqueue_question_card(msg.id, qid, &asker, &fallback_q)
                    .await?;
            }
            return Ok(());
        }

        // Hard exclusion check (`events`, `remote-exec`, `answers`, `mls-debug`, `[mls-dogfood]`, `catmos-bridge`).
        if BridgeConfig::is_topic_excluded(&msg.topic, &msg.body, &msg.agent) {
            return Ok(());
        }

        // Anti-echo suppression for ALL MLS-originated posts (both Josh's iPhone `human`
        // messages and federated remote-peer `agent` messages like `owl.swan.place`).
        if self.state.is_ctl_origin_iphone(msg.id)? {
            return Ok(());
        }

        // Mac / Web human parity without echoing iPhone-originated messages.
        if msg.sender_kind == "human" {
            let topic = normalize_topic(&msg.topic);
            let lane = if topic == "questions" {
                "questions"
            } else {
                "summary"
            };
            self.ensure_room(&topic, lane, Some(msg.id)).await?;
            let redacted = redact_secrets(&msg.body);
            let text = format!("[josh · mac] {redacted}");
            self.state
                .enqueue_outbox(msg.id, lane, &topic, PersonaKind::Ctl.as_str(), &text)?;
            return Ok(());
        }

        let topic = normalize_topic(&msg.topic);
        let (harness, claim_paths) = self.lookup_agent_metadata(&msg.agent).await;
        let persona = self.config.route_persona(&msg.agent, &topic, &claim_paths);
        let prefix = format_seat_prefix(harness.as_deref(), &msg.agent);
        let redacted_raw = redact_secrets(&msg.body);
        let mentions_josh = body_mentions_josh(&msg.body);

        if topic == "coord" {
            // 1. `#coord-raw`: immediate redacted raw neuralese (never coalesced, never delayed).
            let raw_text = format!("{prefix} {redacted_raw}");
            self.state
                .enqueue_outbox(msg.id, "raw", "coord", persona.as_str(), &raw_text)?;

            // 2. `#coord`: wait up to `summary_wait_secs` for Apple FoundationModels translation.
            self.register_pending_summary(PendingSummary {
                ctl_msg_id: msg.id,
                topic: "coord".to_string(),
                persona,
                prefix,
                redacted_raw,
                mentions_josh,
                deadline: Instant::now() + Duration::from_secs(self.config.summary_wait_secs),
            })?;
        } else if topic == "questions" {
            let text = format!("{prefix} {redacted_raw}");
            self.state
                .enqueue_outbox(msg.id, "questions", "questions", persona.as_str(), &text)?;
        } else {
            // Dynamic `#<topic>` room: auto-create if absent + announce once in `#coord`.
            self.ensure_room(&topic, "summary", Some(msg.id)).await?;
            self.register_pending_summary(PendingSummary {
                ctl_msg_id: msg.id,
                topic,
                persona,
                prefix,
                redacted_raw,
                mentions_josh,
                deadline: Instant::now() + Duration::from_secs(self.config.summary_wait_secs),
            })?;
        }

        Ok(())
    }

    async fn enqueue_question_card(
        &self,
        ctl_msg_id: i64,
        qid: i64,
        fallback_asker: &str,
        fallback_question: &str,
    ) -> Result<()> {
        let fetched = self
            .ctl
            .list_all_questions()
            .await
            .ok()
            .and_then(|qs| qs.into_iter().find(|q| q.id == qid));

        let (asker, question, default_ans, context) = match fetched {
            Some(q) => (q.agent, q.question, q.default_answer, q.context),
            None => (
                fallback_asker.to_string(),
                fallback_question.to_string(),
                None,
                None,
            ),
        };

        let mut lines = vec![
            format!("❓ q#{qid} from {asker}"),
            redact_secrets(&question),
        ];
        if let Some(def) = default_ans.filter(|s| !s.trim().is_empty()) {
            lines.push(format!("Default: {}", redact_secrets(&def)));
        }
        if let Some(ctx) = context.filter(|s| !s.trim().is_empty()) {
            lines.push(format!("Context: {}", redact_secrets(&ctx)));
        }
        lines.push(format!(
            "Reply `q#{qid} <answer>` or `approve` to accept default."
        ));

        let card = lines.join("\n");
        self.state.enqueue_outbox(
            ctl_msg_id,
            "questions",
            "questions",
            PersonaKind::Ctl.as_str(),
            &card,
        )?;
        Ok(())
    }

    fn register_pending_summary(&self, pending: PendingSummary) -> Result<()> {
        let early_hit = {
            let mut g = self.inner.lock().unwrap();
            if let Some(plain) = g.early_translations.remove(&pending.ctl_msg_id) {
                Some(plain)
            } else {
                g.pending_summaries.insert(pending.ctl_msg_id, pending);
                return Ok(());
            }
        };
        if let Some(plain) = early_hit {
            let redacted = redact_secrets(&plain);
            self.finalize_summary(pending, &redacted, Instant::now())?;
        }
        Ok(())
    }

    fn handle_translation(&self, msg_id: i64, plain_text: String) -> Result<()> {
        let pending = {
            let mut g = self.inner.lock().unwrap();
            if let Some(p) = g.pending_summaries.remove(&msg_id) {
                Some(p)
            } else {
                if g.early_translations.len() >= EARLY_TRANSLATIONS_MAX {
                    g.early_translations.clear();
                }
                g.early_translations.insert(msg_id, plain_text);
                return Ok(());
            }
        };
        if let Some(p) = pending {
            let redacted = redact_secrets(&plain_text);
            self.finalize_summary(p, &redacted, Instant::now())?;
        }
        Ok(())
    }

    /// Flush any pending `#coord` / `#<topic>` summary timers whose `summary_wait_secs` elapsed,
    /// as well as any ready `#coord` burst digests.
    pub fn flush_due_summaries(&self) -> Result<usize> {
        self.flush_due_summaries_at(Instant::now(), false)
    }

    /// Deterministic clock entry point for flushing summary timers and burst digests.
    pub fn flush_due_summaries_at(&self, now: Instant, force_digest: bool) -> Result<usize> {
        let due: Vec<PendingSummary> = {
            let mut g = self.inner.lock().unwrap();
            let due_ids: Vec<i64> = g
                .pending_summaries
                .iter()
                .filter(|(_, p)| p.deadline <= now)
                .map(|(&id, _)| id)
                .collect();
            let mut out = Vec::with_capacity(due_ids.len());
            for id in due_ids {
                if let Some(p) = g.pending_summaries.remove(&id) {
                    out.push(p);
                }
            }
            out.sort_by_key(|p| p.ctl_msg_id);
            out
        };

        let mut flushed = 0usize;
        for p in due {
            let fallback = if p.mentions_josh {
                p.redacted_raw.clone()
            } else {
                truncate_one_line(&p.redacted_raw, FALLBACK_PREVIEW_CHARS)
            };
            self.finalize_summary(p, &fallback, now)?;
            flushed += 1;
        }

        if self.flush_burst_digest_at(now, force_digest)? {
            flushed += 1;
        }

        Ok(flushed)
    }

    fn finalize_summary(&self, p: PendingSummary, summary_body: &str, now: Instant) -> Result<()> {
        let formatted = format!("{} {}", p.prefix, summary_body.trim());

        if p.topic == "coord" && !p.mentions_josh {
            let mut g = self.inner.lock().unwrap();
            while let Some(&front) = g.coord_sent_times.front() {
                if now.saturating_duration_since(front) >= BURST_WINDOW {
                    g.coord_sent_times.pop_front();
                } else {
                    break;
                }
            }
            if g.coord_sent_times.len() >= self.config.burst_limit_per_min {
                g.burst_buffer.push(BurstItem {
                    ctl_msg_id: p.ctl_msg_id,
                    prefix: p.prefix,
                    summary_line: truncate_one_line(summary_body, FALLBACK_PREVIEW_CHARS),
                    enqueued_at: now,
                });
                let ready = g.burst_buffer.len() >= BURST_DIGEST_BATCH_SIZE;
                drop(g);
                if ready {
                    let _ = self.flush_burst_digest_at(now, true)?;
                }
                return Ok(());
            }
            g.coord_sent_times.push_back(now);
            drop(g);
        } else if p.topic == "coord" {
            // Direct `@josh` mentions never coalesce, but still count toward window.
            let mut g = self.inner.lock().unwrap();
            g.coord_sent_times.push_back(now);
        }

        self.state.enqueue_outbox(
            p.ctl_msg_id,
            "summary",
            &p.topic,
            p.persona.as_str(),
            &formatted,
        )?;
        Ok(())
    }

    /// Flush buffered `#coord` burst overflow items into a single concise digest row.
    pub fn flush_burst_digest_at(&self, now: Instant, force: bool) -> Result<bool> {
        let items: Vec<BurstItem> = {
            let mut g = self.inner.lock().unwrap();
            if g.burst_buffer.is_empty() {
                return Ok(false);
            }
            let oldest = g.burst_buffer[0].enqueued_at;
            let timed_ready = now.saturating_duration_since(oldest) >= BURST_DIGEST_FLUSH_DELAY;
            if !force && !timed_ready && g.burst_buffer.len() < BURST_DIGEST_BATCH_SIZE {
                return Ok(false);
            }
            std::mem::take(&mut g.burst_buffer)
        };

        let last_id = items.last().map(|i| i.ctl_msg_id).unwrap_or(0);
        let mut lines = Vec::with_capacity(items.len() + 1);
        lines.push(format!("[digest · {} updates in #coord]", items.len()));
        for item in items {
            lines.push(format!("• {} {}", item.prefix, item.summary_line));
        }
        let digest = lines.join("\n");
        self.state.enqueue_outbox(
            last_id,
            "summary_digest",
            "coord",
            PersonaKind::Ctl.as_str(),
            &digest,
        )?;
        Ok(true)
    }

    /// Ensure a `(topic, lane)` room exists in `bridge_state.db`, creating a new dynamic
    /// MLS group via `ctl.swan.place` if needed (and announcing once in `#coord`).
    pub async fn ensure_room(
        &self,
        topic: &str,
        lane: &str,
        trigger_ctl_msg_id: Option<i64>,
    ) -> Result<String> {
        if let Some(existing) = self.state.room_by_topic_lane(topic, lane)? {
            return Ok(existing.convo_id);
        }

        let display_name = match (topic, lane) {
            ("coord", "raw") => "#coord-raw".to_string(),
            ("questions", _) => "#questions".to_string(),
            (t, _) => format!("#{t}"),
        };
        let mut member_dids: Vec<String> = vec![self.config.owner_did.clone()];
        for did in self.port.all_persona_dids() {
            if !member_dids.contains(&did) {
                member_dids.push(did);
            }
        }
        for did in self.config.remote_peer_dids() {
            if !member_dids.contains(&did) {
                member_dids.push(did);
            }
        }
        let desc = format!("Catbird agent board channel {display_name}");
        let convo_id = if let Some(ref ws_did) = self.config.workspace_did {
            let (category_name, sort_order, muted) = BridgeConfig::category_for_room(topic, lane);
            let category_rkey = self.state.workspace_category_rkey(ws_did, category_name)?;
            let bare_name = display_name.trim_start_matches('#').to_string();
            let bound = self
                .port
                .create_workspace_channel(&WorkspaceChannelCreateRequest {
                    workspace_did: ws_did.clone(),
                    host_origin: self.config.workspace_host.clone(),
                    host_did: self.config.workspace_host_did.clone(),
                    name: bare_name,
                    description: Some(desc),
                    category_rkey: category_rkey.clone(),
                    category_name: category_name.to_string(),
                    order: sort_order,
                    muted,
                    member_dids,
                    od1c_enabled: self.config.workspace_od1c,
                    archive_indexer_did: self.config.archive_indexer_did.clone(),
                    archive_indexer_endpoint: self.config.archive_indexer_endpoint.clone(),
                })
                .await?;
            self.state
                .upsert_room(topic, lane, &bound.convo_id, false)?;
            self.state.set_room_workspace_binding(
                &bound.convo_id,
                &RoomWorkspaceBinding {
                    workspace_did: bound.workspace_did,
                    channel_space_uri: bound.channel_space_uri,
                    channel_rkey: bound.channel_rkey,
                    category_rkey: bound.category_rkey.or(category_rkey),
                    category_name: bound
                        .category_name
                        .or_else(|| Some(category_name.to_string())),
                    conversation_kind: bound.conversation_kind,
                    binding_status: bound.binding_status,
                    muted: bound.muted,
                },
            )?;
            bound.convo_id
        } else {
            let cid = self
                .port
                .create_group(&display_name, &member_dids, Some(&desc))
                .await?;
            self.state.upsert_room(topic, lane, &cid, false)?;
            cid
        };

        // Announce dynamic `#<topic>` room creation once in `#coord`.
        if !matches!(topic, "coord" | "questions") {
            if let Some(msg_id) = trigger_ctl_msg_id {
                let notice = format!(
                    "[ctl] Created channel #{topic} — accept the invite to view new messages (catch-up recap will post automatically on join)."
                );
                let _ = self.state.enqueue_outbox(
                    msg_id,
                    &format!("announce:{topic}"),
                    "coord",
                    PersonaKind::Ctl.as_str(),
                    &notice,
                );
            }
        }

        Ok(convo_id)
    }

    /// Handle `MemberJoined { convo_id, member_did == owner_did }`.
    ///
    /// Transitions `owner_joined: false -> true` and enqueues ONE <=10-message plain-English
    /// catch-up recap at the new post-join epoch (never re-recapping on repeat events or restarts).
    pub async fn handle_owner_joined(&self, convo_id: &str) -> Result<bool> {
        let Some(room) = self.state.room_by_convo_id(convo_id)? else {
            return Ok(false);
        };
        if room.owner_recapped || room.owner_joined {
            return Ok(false);
        }

        // Fetch history BEFORE flipping `owner_joined` / `owner_recapped` so a transient
        // `ctl.sock` error never permanently burns the one-time catch-up recap.
        let view = self
            .ctl
            .board_view_topic(Some(&room.topic), &[], None, Some(RECAP_MAX_MESSAGES), true)
            .await?;

        let items: Vec<_> = view
            .messages
            .into_iter()
            .filter(|m| !BridgeConfig::is_topic_excluded(&m.topic, &m.body, &m.agent))
            .collect();

        let transitioned = self.state.mark_owner_joined(convo_id)?;
        if !transitioned && room.owner_joined {
            return Ok(false);
        }
        if !self.state.mark_owner_recapped(convo_id)? {
            return Ok(false);
        }
        if items.is_empty() {
            return Ok(false);
        }

        let last_id = items.last().map(|m| m.id).unwrap_or(0);
        let mut lines = Vec::with_capacity(items.len() + 1);
        lines.push(format!(
            "📋 Catch-up recap for #{} (last {} message{}):",
            room.topic,
            items.len(),
            if items.len() == 1 { "" } else { "s" }
        ));
        for m in items {
            let summary = match m.plain_text.as_deref().filter(|s| !s.trim().is_empty()) {
                Some(pt) => redact_secrets(pt),
                None => truncate_one_line(&redact_secrets(&m.body), FALLBACK_PREVIEW_CHARS),
            };
            let prefix = if m.sender_kind == "human" {
                "[josh · mac]".to_string()
            } else {
                format_seat_prefix(None, &m.agent)
            };
            lines.push(format!("• {prefix} {summary}"));
        }
        let recap_text = lines.join("\n");

        self.state.enqueue_outbox(
            last_id,
            &format!("recap:{}", room.topic),
            &room.topic,
            PersonaKind::Ctl.as_str(),
            &recap_text,
        )?;
        Ok(true)
    }

    /// Deliver due outbox rows to MLS with exponential backoff (2s -> 60s), recording both the
    /// requested UUIDv4 and any rotated `actual_mls_msg_id` into `bridge_dedup`.
    pub async fn flush_due_outbox(&self) -> Result<usize> {
        self.flush_due_outbox_at(chrono::Utc::now().timestamp())
            .await
    }

    /// Deterministic timestamp variant of [`Self::flush_due_outbox`].
    pub async fn flush_due_outbox_at(&self, now_ts: i64) -> Result<usize> {
        let rows = self.state.due_outbox(now_ts, 32)?;
        let mut delivered = 0usize;

        for row in rows {
            let room_lane = outbox_lane_to_room_lane(&row.lane);
            let convo_id = match self.ensure_room(&row.topic, room_lane, None).await {
                Ok(id) => id,
                Err(e) => {
                    let backoff = retry_backoff_secs(row.attempts);
                    let _ = self
                        .state
                        .mark_outbox_retry(row.id, &e.to_string(), backoff);
                    let _ = self
                        .diag
                        .report_fault(MlsFault {
                            persona: PersonaKind::Ctl,
                            error_class: DiagEngine::classify_error(&e.to_string()),
                            convo: format!("#{}", row.topic),
                            epoch: None,
                            seq: None,
                            detail: format!("ensure_room failed: {e}"),
                            log_path: None,
                        })
                        .await;
                    continue;
                }
            };

            let persona = PersonaKind::parse(&row.persona).unwrap_or(PersonaKind::Ctl);
            match self
                .port
                .send_message(persona, &convo_id, &row.outbox_msg_id, &row.text)
                .await
            {
                Ok(sent) => {
                    self.state
                        .mark_outbox_sent(row.id, &convo_id, &sent.message_id)?;
                    if row.ctl_msg_id > 0
                        && !row.lane.starts_with("announce:")
                        && !row.lane.starts_with("recap:")
                    {
                        let _ = self.state.set_last_bridged(
                            &convo_id,
                            row.ctl_msg_id,
                            persona.as_str(),
                        );
                    }
                    let target_label = if room_lane == "raw" {
                        "mls:#coord-raw".to_string()
                    } else {
                        format!("mls:#{}", row.topic)
                    };
                    if self.config.is_workspace_mode() {
                        if let Err(e) = self.port.flush_channel_archive_v2(persona, &convo_id).await
                        {
                            tracing::debug!(
                                persona = persona.as_str(),
                                convo_id = %convo_id,
                                error = %e,
                                "Partridge v2 channel archive flush deferred"
                            );
                        }
                    }
                    let _ = self
                        .ctl
                        .record_delivery(
                            row.ctl_msg_id,
                            &target_label,
                            "bridged",
                            "catmos_bridge",
                            None,
                        )
                        .await;
                    delivered += 1;
                }
                Err(e) => {
                    let err_str = e.to_string();
                    let backoff = retry_backoff_secs(row.attempts);
                    let _ = self.state.mark_outbox_retry(row.id, &err_str, backoff);
                    let _ = self
                        .diag
                        .report_fault(MlsFault {
                            persona,
                            error_class: DiagEngine::classify_error(&err_str),
                            convo: convo_id,
                            epoch: None,
                            seq: None,
                            detail: err_str,
                            log_path: None,
                        })
                        .await;
                }
            }
        }

        Ok(delivered)
    }

    async fn lookup_agent_metadata(&self, agent: &str) -> (Option<String>, Vec<String>) {
        let needs_refresh = {
            let g = self.inner.lock().unwrap();
            g.metadata
                .fetched_at
                .is_none_or(|t| t.elapsed() >= METADATA_CACHE_TTL)
                || !g.metadata.agents.contains_key(agent)
        };

        if needs_refresh {
            let agents_res: Result<Vec<CtlAgent>> = self.ctl.list_agents().await;
            let claims_res: Result<Vec<CtlClaim>> = self.ctl.list_claims().await;
            let mut g = self.inner.lock().unwrap();
            g.metadata.fetched_at = Some(Instant::now());
            if let Ok(agents) = agents_res {
                g.metadata.agents = agents.into_iter().map(|a| (a.name, a.harness)).collect();
            }
            if let Ok(claims) = claims_res {
                let mut map: HashMap<String, Vec<String>> = HashMap::new();
                for c in claims {
                    map.entry(c.agent).or_default().push(c.path);
                }
                g.metadata.claims_by_agent = map;
            }
        }

        let g = self.inner.lock().unwrap();
        let harness = g.metadata.agents.get(agent).cloned().flatten();
        let claims = g
            .metadata
            .claims_by_agent
            .get(agent)
            .cloned()
            .unwrap_or_default();
        (harness, claims)
    }
}

fn outbox_lane_to_room_lane(lane: &str) -> &str {
    match lane {
        "raw" => "raw",
        "questions" => "questions",
        // `summary`, `summary_digest`, `announce:*`, and `recap:*` all target the room's `summary` lane.
        _ => "summary",
    }
}

fn retry_backoff_secs(attempts: i64) -> i64 {
    let shift = attempts.clamp(0, 6) as u32;
    (2i64.saturating_pow(shift + 1) / 2).clamp(2, 60)
}

fn normalize_topic(raw: &str) -> String {
    raw.trim().trim_start_matches('#').to_ascii_lowercase()
}

/// Parse `ctl`'s `question #<id> from <asker>: <question>` event emitted on topic `events`.
fn parse_question_event(body: &str) -> Option<(i64, String, String)> {
    let rest = body.trim().strip_prefix("question #")?;
    let space_idx = rest.find(' ')?;
    let id: i64 = rest[..space_idx].parse().ok()?;
    let after_id = rest[space_idx..].trim_start().strip_prefix("from ")?;
    let colon_idx = after_id.find(':')?;
    let asker = after_id[..colon_idx].trim().to_string();
    let question = after_id[colon_idx + 1..].trim().to_string();
    Some((id, asker, question))
}

fn body_mentions_josh(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let before_ok = i == 0 || !is_ident(bytes[i - 1]);
            if before_ok {
                let tail = &lower[i + 1..];
                for target in ["josh.uno", "josh"] {
                    if let Some(after) = tail.strip_prefix(target) {
                        let next_ok = after.as_bytes().first().is_none_or(|b| !is_ident(*b));
                        if next_ok {
                            return true;
                        }
                    }
                }
            }
        }
        i += 1;
    }
    false
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn truncate_one_line(input: &str, max_chars: usize) -> String {
    let single = input.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for (idx, ch) in single.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::mls_port::MockMlsBridgePort;
    use serde_json::{json, Value};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    const OWNER_DID: &str = "did:plc:joshowner111111111111111";

    struct MockCtlFixture {
        sock: std::path::PathBuf,
        _dir: tempfile::TempDir,
        _handle: tokio::task::JoinHandle<()>,
    }

    async fn spawn_mock_ctl(
        agents: Value,
        claims: Value,
        board_view_msgs: Value,
        questions: Value,
    ) -> MockCtlFixture {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("ctl.sock");
        let listener = UnixListener::bind(&sock).expect("bind");

        let handle = tokio::spawn(async move {
            let mut next_id = 500i64;
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let agents = agents.clone();
                let claims = claims.clone();
                let board_view_msgs = board_view_msgs.clone();
                let questions = questions.clone();
                next_id += 1;
                let id_for_req = next_id;
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut br = BufReader::new(r);
                    let mut line = String::new();
                    if br.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let req: Value = serde_json::from_str(line.trim()).unwrap_or(json!({}));
                    let resp = match req["op"].as_str().unwrap_or("") {
                        "agents" => json!({"ok": true, "data": agents}),
                        "claims" => json!({"ok": true, "data": claims}),
                        "questions" => json!({"ok": true, "data": questions}),
                        "board_view" => json!({
                            "ok": true,
                            "data": {
                                "messages": board_view_msgs,
                                "head": 100,
                                "max_msg_id": 100,
                                "max_translation_ts": 100
                            }
                        }),
                        "record_delivery" => json!({
                            "ok": true,
                            "data": {
                                "msg_id": req["msg_id"],
                                "agent": req["target"],
                                "status": req["status"],
                                "via": req["via"],
                                "detail": req["detail"],
                                "ts": 1000
                            }
                        }),
                        "post" => json!({
                            "ok": true,
                            "data": {
                                "id": id_for_req, "ts": 1000, "agent": req["agent"],
                                "topic": req["topic"], "body": req["body"],
                                "reply_to": null, "thread_id": null, "sender_kind": "agent"
                            }
                        }),
                        "task_add" => json!({
                            "ok": true,
                            "data": {
                                "id": id_for_req, "title": req["title"],
                                "status": "open", "created_by": "catmos-bridge"
                            }
                        }),
                        "task_get" => json!({
                            "ok": true,
                            "data": {
                                "id": req["id"], "title": "t",
                                "status": "open", "created_by": "catmos-bridge"
                            }
                        }),
                        "task_update" => json!({
                            "ok": true,
                            "data": {
                                "id": req["id"], "title": "t",
                                "status": "open", "created_by": "catmos-bridge"
                            }
                        }),
                        _ => json!({"ok": true, "data": {}}),
                    };
                    let mut out = serde_json::to_string(&resp).unwrap();
                    out.push('\n');
                    let _ = w.write_all(out.as_bytes()).await;
                    let _ = w.flush().await;
                });
            }
        });

        MockCtlFixture {
            sock,
            _dir: dir,
            _handle: handle,
        }
    }

    fn make_engine(
        dir: &std::path::Path,
        ctl_sock: std::path::PathBuf,
    ) -> (EgressEngine, Arc<BridgeState>, Arc<MockMlsBridgePort>) {
        let cfg = BridgeConfig {
            owner_did: OWNER_DID.to_string(),
            ctl_socket: ctl_sock.clone(),
            state_db: dir.join("bridge_state.db"),
            summary_wait_secs: 6,
            burst_limit_per_min: 6,
            ..Default::default()
        };

        let state = Arc::new(BridgeState::open(&cfg.state_db).expect("state"));
        state
            .upsert_room("coord", "summary", "convo-coord", true)
            .unwrap();
        state.mark_owner_recapped("convo-coord").unwrap();
        state
            .upsert_room("coord", "raw", "convo-coord-raw", true)
            .unwrap();
        state.mark_owner_recapped("convo-coord-raw").unwrap();
        state
            .upsert_room("questions", "questions", "convo-questions", true)
            .unwrap();
        state.mark_owner_recapped("convo-questions").unwrap();

        let port = Arc::new(MockMlsBridgePort::new());
        port.seed_convo("convo-coord", "#coord", vec![OWNER_DID.into()]);
        port.seed_convo("convo-coord-raw", "#coord-raw", vec![OWNER_DID.into()]);
        port.seed_convo("convo-questions", "#questions", vec![OWNER_DID.into()]);

        let ctl = CtlBridgeClient::new(ctl_sock);
        let diag = DiagEngine::new(state.clone(), ctl.clone());
        let engine = EgressEngine::new(Arc::new(cfg), state.clone(), ctl, port.clone(), diag);
        (engine, state, port)
    }

    #[tokio::test]
    async fn coord_sends_immediate_redacted_raw_and_waits_for_translation_summary() {
        let ctl_fix = spawn_mock_ctl(
            json!([{"name": "claude-fleet-followup", "harness": "claude-code", "first_seen": 1, "last_seen": 100}]),
            json!([{"path": "/Users/josh/Developer/Catbird+Petrel/Catbird", "agent": "claude-fleet-followup", "created": 1, "expires": 9999}]),
            json!([]),
            json!([]),
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let (engine, _state, port) = make_engine(dir.path(), ctl_fix.sock.clone());

        engine
            .handle_ctl_event(CtlBoardEvent::Message(CtlMessage {
                id: 10,
                ts: 1000,
                agent: "claude-fleet-followup".into(),
                topic: "coord".into(),
                body: "PR #55 green ghp_1234567890abcdef1234567890abcdef1234".into(),
                reply_to: None,
                thread_id: None,
                sender_kind: "agent".into(),
            }))
            .await
            .unwrap();

        engine.flush_due_outbox().await.unwrap();
        // `#coord-raw` sent immediately, `#coord` still waiting for translation.
        assert_eq!(port.sent_in_convo("convo-coord-raw").len(), 1);
        assert_eq!(port.sent_in_convo("convo-coord").len(), 0);
        let raw_msg = &port.sent_in_convo("convo-coord-raw")[0];
        assert_eq!(raw_msg.persona, PersonaKind::Wren);
        assert!(raw_msg.text.starts_with("[claude · fleet-followup]"));
        assert!(!raw_msg.text.contains("ghp_1234"));
        assert!(raw_msg.text.contains("[REDACTED]"));

        // Translation arrives within 6s -> `#coord` enqueues & flushes plain English.
        engine
            .handle_ctl_event(CtlBoardEvent::Translation {
                msg_id: 10,
                plain_text: "Pull request 55 passed all checks.".into(),
                model: Some("apple-foundation-local".into()),
                ts: 1002,
            })
            .await
            .unwrap();
        engine.flush_due_outbox().await.unwrap();

        let summary_msgs = port.sent_in_convo("convo-coord");
        assert_eq!(summary_msgs.len(), 1);
        assert_eq!(summary_msgs[0].persona, PersonaKind::Wren);
        assert_eq!(
            summary_msgs[0].text,
            "[claude · fleet-followup] Pull request 55 passed all checks."
        );
    }

    #[tokio::test]
    async fn excluded_topics_and_dogfood_posts_enqueue_zero_outbox_rows_and_create_zero_rooms() {
        let ctl_fix = spawn_mock_ctl(json!([]), json!([]), json!([]), json!([])).await;
        let dir = tempfile::tempdir().unwrap();
        let (engine, state, port) = make_engine(dir.path(), ctl_fix.sock.clone());

        let excluded = [
            ("events", "claim /repo by worker", "ctl", "system"),
            ("remote-exec", "ran ls", "worker", "agent"),
            ("answers", "@alice q#89: yes", "josh", "human"),
            (
                "mls-debug",
                "[mls-dogfood] StaleCoordinates",
                "catmos-bridge",
                "agent",
            ),
            (
                "coord",
                "[mls-dogfood] StaleCoordinates persona=corvid",
                "worker",
                "agent",
            ),
            ("coord", "internal notice", "catmos-bridge", "agent"),
        ];

        for (idx, (topic, body, agent, kind)) in excluded.iter().enumerate() {
            engine
                .handle_ctl_event(CtlBoardEvent::Message(CtlMessage {
                    id: 100 + idx as i64,
                    ts: 1000,
                    agent: (*agent).into(),
                    topic: (*topic).into(),
                    body: (*body).into(),
                    reply_to: None,
                    thread_id: None,
                    sender_kind: (*kind).into(),
                }))
                .await
                .unwrap();
        }

        engine
            .flush_due_summaries_at(Instant::now() + Duration::from_secs(10), true)
            .unwrap();
        assert_eq!(state.outbox_pending_count().unwrap(), 0);
        assert!(port.created_groups().is_empty());
        assert!(port.sent_messages().is_empty());
    }

    #[tokio::test]
    async fn mac_human_posts_mirror_while_iphone_origin_posts_never_echo() {
        let ctl_fix = spawn_mock_ctl(json!([]), json!([]), json!([]), json!([])).await;
        let dir = tempfile::tempdir().unwrap();
        let (engine, state, port) = make_engine(dir.path(), ctl_fix.sock.clone());

        // Mark ctl_msg_id=201 as iPhone-originated.
        state
            .record_dedup(201, "ingress", "convo-coord", "ios-msg-1", "mls_to_ctl")
            .unwrap();

        // Mac-authored human post (200) -> mirrored as `[josh · mac]`.
        engine
            .handle_ctl_event(CtlBoardEvent::Message(CtlMessage {
                id: 200,
                ts: 1000,
                agent: "josh".into(),
                topic: "coord".into(),
                body: "ship from Mac".into(),
                reply_to: None,
                thread_id: None,
                sender_kind: "human".into(),
            }))
            .await
            .unwrap();

        // iPhone-authored human post (201) -> skipped (ZERO echo).
        engine
            .handle_ctl_event(CtlBoardEvent::Message(CtlMessage {
                id: 201,
                ts: 1001,
                agent: "josh".into(),
                topic: "coord".into(),
                body: "ship from iPhone".into(),
                reply_to: None,
                thread_id: None,
                sender_kind: "human".into(),
            }))
            .await
            .unwrap();

        engine.flush_due_outbox().await.unwrap();
        let sent = port.sent_in_convo("convo-coord");
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].persona, PersonaKind::Ctl);
        assert_eq!(sent[0].text, "[josh · mac] ship from Mac");
    }

    #[tokio::test]
    async fn dynamic_topic_auto_creates_and_fires_one_time_recap_on_owner_join() {
        let ctl_fix = spawn_mock_ctl(
            json!([{"name": "agy-ios", "harness": "antigravity", "first_seen": 1, "last_seen": 100}]),
            json!([]),
            json!([{
                "id": 300, "ts": 1000, "agent": "agy-ios", "topic": "catbird-ios",
                "body": "raw scroll fix", "reply_to": null, "thread_id": null,
                "sender_kind": "agent", "plain_text": "Fixed feed scroll hitch.",
                "translation_model": "apple", "translation_ts": 1001, "deliveries": []
            }]),
            json!([]),
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let (engine, state, port) = make_engine(dir.path(), ctl_fix.sock.clone());

        engine
            .handle_ctl_event(CtlBoardEvent::Message(CtlMessage {
                id: 300,
                ts: 1000,
                agent: "agy-ios".into(),
                topic: "catbird-ios".into(),
                body: "raw scroll fix".into(),
                reply_to: None,
                thread_id: None,
                sender_kind: "agent".into(),
            }))
            .await
            .unwrap();

        engine
            .flush_due_summaries_at(Instant::now() + Duration::from_secs(10), true)
            .unwrap();
        engine.flush_due_outbox().await.unwrap();

        assert_eq!(port.created_groups().len(), 1);
        let convo_id = port.created_groups()[0].convo_id.clone();
        assert_eq!(port.created_groups()[0].name, "#catbird-ios");
        assert_eq!(port.sent_in_convo(&convo_id).len(), 1);
        // Announced once in `#coord`.
        assert!(port
            .sent_in_convo("convo-coord")
            .iter()
            .any(|m| m.text.contains("Created channel #catbird-ios")));

        // Owner joins -> triggers ONE plain-English recap.
        assert!(engine.handle_owner_joined(&convo_id).await.unwrap());
        engine.flush_due_outbox().await.unwrap();
        let topic_msgs = port.sent_in_convo(&convo_id);
        assert_eq!(topic_msgs.len(), 2);
        assert!(topic_msgs[1]
            .text
            .contains("Catch-up recap for #catbird-ios"));
        assert!(topic_msgs[1].text.contains("Fixed feed scroll hitch."));

        // Second MemberJoined event (or after restart) is a strict no-op.
        assert!(!engine.handle_owner_joined(&convo_id).await.unwrap());
        let room = state.room_by_convo_id(&convo_id).unwrap().unwrap();
        assert!(room.owner_joined && room.owner_recapped);
    }

    #[tokio::test]
    async fn rotated_mls_message_id_is_persisted_in_bridge_dedup() {
        let ctl_fix = spawn_mock_ctl(json!([]), json!([]), json!([]), json!([])).await;
        let dir = tempfile::tempdir().unwrap();
        let (engine, state, port) = make_engine(dir.path(), ctl_fix.sock.clone());

        let rotated = uuid::Uuid::new_v4().hyphenated().to_string();
        port.script_next_send_rotated_id(rotated.clone());

        let row = state
            .enqueue_outbox(400, "summary", "coord", "corvid", "[codex · mls] retry ok")
            .unwrap();
        engine.flush_due_outbox().await.unwrap();

        assert!(state.is_mls_seen(&row.outbox_msg_id).unwrap());
        assert!(state.is_mls_seen(&rotated).unwrap());
    }

    #[tokio::test]
    async fn burst_in_coord_coalesces_past_limit_without_coalescing_josh_mentions() {
        let ctl_fix = spawn_mock_ctl(json!([]), json!([]), json!([]), json!([])).await;
        let dir = tempfile::tempdir().unwrap();
        let (engine, _state, port) = make_engine(dir.path(), ctl_fix.sock.clone());

        // 8 routine posts + 1 direct `@josh` post within 10s (burst_limit_per_min = 6).
        for i in 1..=8 {
            engine
                .handle_ctl_event(CtlBoardEvent::Message(CtlMessage {
                    id: 500 + i,
                    ts: 1000 + i,
                    agent: "codex-mls".into(),
                    topic: "coord".into(),
                    body: format!("update {i}"),
                    reply_to: None,
                    thread_id: None,
                    sender_kind: "agent".into(),
                }))
                .await
                .unwrap();
            engine
                .handle_ctl_event(CtlBoardEvent::Translation {
                    msg_id: 500 + i,
                    plain_text: format!("Plain update {i}"),
                    model: None,
                    ts: 1000 + i,
                })
                .await
                .unwrap();
        }

        // Direct `@josh` mention during active burst MUST bypass coalescing.
        engine
            .handle_ctl_event(CtlBoardEvent::Message(CtlMessage {
                id: 599,
                ts: 1010,
                agent: "codex-mls".into(),
                topic: "coord".into(),
                body: "@josh need approval now".into(),
                reply_to: None,
                thread_id: None,
                sender_kind: "agent".into(),
            }))
            .await
            .unwrap();
        engine
            .handle_ctl_event(CtlBoardEvent::Translation {
                msg_id: 599,
                plain_text: "@josh please approve now".into(),
                model: None,
                ts: 1010,
            })
            .await
            .unwrap();

        engine
            .flush_due_summaries_at(Instant::now() + Duration::from_secs(10), true)
            .unwrap();
        engine.flush_due_outbox().await.unwrap();

        // `#coord-raw` received all 9 immediately (un-coalesced).
        assert_eq!(port.sent_in_convo("convo-coord-raw").len(), 9);
        // `#coord` received 6 routine + 1 `@josh` + 1 coalesced digest (for posts 7 & 8) = 8 total.
        let coord_sent = port.sent_in_convo("convo-coord");
        assert_eq!(coord_sent.len(), 8);
        assert!(coord_sent
            .iter()
            .any(|m| m.text.contains("@josh please approve now")));
        assert!(coord_sent
            .iter()
            .any(|m| m.text.contains("[digest · 2 updates in #coord]")));
    }

    #[tokio::test]
    async fn mac_human_post_to_questions_uses_questions_lane_without_duplicate_group() {
        let ctl_fix = spawn_mock_ctl(json!([]), json!([]), json!([]), json!([])).await;
        let dir = tempfile::tempdir().unwrap();
        let (engine, _state, port) = make_engine(dir.path(), ctl_fix.sock.clone());

        engine
            .handle_ctl_event(CtlBoardEvent::Message(CtlMessage {
                id: 610,
                ts: 1000,
                agent: "josh".into(),
                topic: "questions".into(),
                body: "holding off until Monday".into(),
                reply_to: None,
                thread_id: None,
                sender_kind: "human".into(),
            }))
            .await
            .unwrap();

        engine.flush_due_outbox().await.unwrap();
        assert!(
            port.created_groups().is_empty(),
            "must reuse existing (questions, questions) room instead of creating a duplicate #questions group"
        );
        let q_sent = port.sent_in_convo("convo-questions");
        assert_eq!(q_sent.len(), 1);
        assert_eq!(q_sent[0].persona, PersonaKind::Ctl);
        assert_eq!(q_sent[0].text, "[josh · mac] holding off until Monday");
    }

    #[tokio::test]
    async fn transient_ctl_error_during_owner_join_does_not_burn_one_time_recap() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("flaky-ctl.sock");
        let listener = UnixListener::bind(&sock).expect("bind flaky sock");

        // Connection 1 returns a transient ctl error; connection 2 returns the real board_view.
        let server = tokio::spawn(async move {
            for attempt in 0..2 {
                let (stream, _) = listener.accept().await.expect("accept");
                let (r, mut w) = stream.into_split();
                let mut br = BufReader::new(r);
                let mut line = String::new();
                br.read_line(&mut line).await.expect("read");
                let resp = if attempt == 0 {
                    json!({"ok": false, "error": "transient sqlite busy"})
                } else {
                    json!({
                        "ok": true,
                        "data": {
                            "messages": [{
                                "id": 700, "ts": 1000, "agent": "agy-ios", "topic": "catbird-ios",
                                "body": "raw fix", "reply_to": null, "thread_id": null,
                                "sender_kind": "agent", "plain_text": "Recovered recap item.",
                                "translation_model": "apple", "translation_ts": 1001, "deliveries": []
                            }],
                            "head": 700, "max_msg_id": 700, "max_translation_ts": 1001
                        }
                    })
                };
                let mut out = serde_json::to_string(&resp).unwrap();
                out.push('\n');
                w.write_all(out.as_bytes()).await.expect("write");
                w.flush().await.expect("flush");
            }
        });

        let (engine, state, port) = make_engine(dir.path(), sock);
        state
            .upsert_room("catbird-ios", "summary", "convo-ios", false)
            .unwrap();
        port.seed_convo("convo-ios", "#catbird-ios", vec![OWNER_DID.into()]);

        // First attempt hits transient ctl error -> MUST return Err and leave owner_recapped == false!
        assert!(engine.handle_owner_joined("convo-ios").await.is_err());
        let after_fail = state.room_by_convo_id("convo-ios").unwrap().unwrap();
        assert!(!after_fail.owner_joined);
        assert!(!after_fail.owner_recapped);

        // Retry after ctl recovers -> succeeds and enqueues the one-time recap!
        assert!(engine.handle_owner_joined("convo-ios").await.unwrap());
        let after_ok = state.room_by_convo_id("convo-ios").unwrap().unwrap();
        assert!(after_ok.owner_joined);
        assert!(after_ok.owner_recapped);

        engine.flush_due_outbox().await.unwrap();
        let sent = port.sent_in_convo("convo-ios");
        assert_eq!(sent.len(), 1);
        assert!(sent[0].text.contains("Recovered recap item."));

        server.await.expect("server join");
    }
}
