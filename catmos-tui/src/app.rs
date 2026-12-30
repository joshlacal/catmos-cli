use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, Notify};
use tracing::warn;

use catmos_core::chat::service::ChatService;
use catmos_core::types::{Conversation, Message};
use catmos_core::unified_client::{
    PeerRepinProposalInfo, PlatformChangeEvent, RegisteredDeviceInfo,
};

use crate::event::AppEvent;
use crate::mentions::{apply_mention_replacement, MentionState};

/// Interval for throttled background SQLCipher checks while idle (detects external CLI erasures).
pub(crate) const DEFAULT_LOCAL_REFRESH_INTERVAL: Duration = Duration::from_secs(3);

struct MessageLoadJob {
    service: Arc<ChatService>,
    convo_id: String,
    generation: u64,
    advance_read_state: bool,
    event_tx: mpsc::UnboundedSender<AppEvent>,
}

#[cfg(test)]
pub(crate) type MessageLoadHook = Arc<
    dyn Fn(&str) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync,
>;

#[derive(Default)]
struct MessageLoader {
    pending: Arc<Mutex<Option<MessageLoadJob>>>,
    notify: Arc<Notify>,
    task: Option<tokio::task::AbortHandle>,
    #[cfg(test)]
    before_load_hook: Arc<Mutex<Option<MessageLoadHook>>>,
}

impl MessageLoader {
    fn schedule(&mut self, job: MessageLoadJob) {
        {
            let mut guard = self.pending.lock().unwrap();
            let merged_advance = match guard.as_ref() {
                Some(prev) if prev.convo_id == job.convo_id => {
                    prev.advance_read_state || job.advance_read_state
                }
                _ => job.advance_read_state,
            };
            *guard = Some(MessageLoadJob {
                advance_read_state: merged_advance,
                ..job
            });
        }
        if self.task.is_none() {
            let pending = Arc::clone(&self.pending);
            let notify = Arc::clone(&self.notify);
            #[cfg(test)]
            let before_load_hook = Arc::clone(&self.before_load_hook);
            let handle = tokio::spawn(run_message_loader(
                pending,
                notify,
                #[cfg(test)]
                before_load_hook,
            ));
            self.task = Some(handle.abort_handle());
        }
        self.notify.notify_one();
    }
}

impl Drop for MessageLoader {
    fn drop(&mut self) {
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

async fn run_message_loader(
    pending: Arc<Mutex<Option<MessageLoadJob>>>,
    notify: Arc<Notify>,
    #[cfg(test)] before_load_hook: Arc<Mutex<Option<MessageLoadHook>>>,
) {
    loop {
        let job = { pending.lock().unwrap().take() };
        let Some(job) = job else {
            notify.notified().await;
            continue;
        };
        #[cfg(test)]
        {
            let hook = before_load_hook.lock().unwrap().clone();
            if let Some(hook) = hook {
                hook(&job.convo_id).await;
            }
        }
        let result = job
            .service
            .load_local_messages(&job.convo_id, 50)
            .await
            .map_err(|e| e.to_string());
        let _ = job.event_tx.send(AppEvent::MessagesLoaded {
            convo_id: job.convo_id,
            generation: job.generation,
            advance_read_state: job.advance_read_state,
            result,
        });
    }
}

struct PendingReadState {
    service: Arc<ChatService>,
    seq: u64,
}

#[derive(Default)]
struct ReadStateWorker {
    pending: Arc<Mutex<HashMap<String, PendingReadState>>>,
    notify: Arc<Notify>,
    task: Option<tokio::task::AbortHandle>,
}

impl ReadStateWorker {
    fn enqueue(&mut self, service: Arc<ChatService>, convo_id: String, seq: u64) {
        if seq == 0 || convo_id.trim().is_empty() {
            return;
        }
        {
            let mut guard = self.pending.lock().unwrap();
            guard
                .entry(convo_id)
                .and_modify(|entry| {
                    entry.seq = entry.seq.max(seq);
                    entry.service = Arc::clone(&service);
                })
                .or_insert(PendingReadState { service, seq });
        }
        if self.task.is_none() {
            let pending = Arc::clone(&self.pending);
            let notify = Arc::clone(&self.notify);
            let handle = tokio::spawn(run_read_state_worker(pending, notify));
            self.task = Some(handle.abort_handle());
        }
        self.notify.notify_one();
    }
}

impl Drop for ReadStateWorker {
    fn drop(&mut self) {
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

async fn run_read_state_worker(
    pending: Arc<Mutex<HashMap<String, PendingReadState>>>,
    notify: Arc<Notify>,
) {
    let mut last_sent: HashMap<String, u64> = HashMap::new();
    loop {
        let next_item = {
            let mut map = pending.lock().unwrap();
            if let Some(key) = map.keys().next().cloned() {
                map.remove(&key).map(|entry| (key, entry))
            } else {
                None
            }
        };
        let Some((convo_id, entry)) = next_item else {
            notify.notified().await;
            continue;
        };
        if last_sent.get(&convo_id).copied().unwrap_or(0) >= entry.seq {
            continue;
        }
        match entry.service.advance_read_state(&convo_id, entry.seq).await {
            Ok(Some(record)) => {
                let effective = record.read_through_seq.max(entry.seq);
                last_sent
                    .entry(convo_id)
                    .and_modify(|prev| *prev = (*prev).max(effective))
                    .or_insert(effective);
            }
            Ok(None) => {}
            Err(e) => {
                warn!(
                    "Failed to advance readState for {} to {}: {e}",
                    convo_id, entry.seq
                );
            }
        }
    }
}

/// Severity of the persistent top-level security alert banner (`P0 S4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityBannerSeverity {
    Critical,
    Warning,
}

/// Persistent, non-dismissible top-level security alert summary rendered above the chat viewport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityBannerSummary {
    pub severity: SecurityBannerSeverity,
    pub headline: String,
    pub action_hint: String,
    pub first_approvable_device_id: Option<String>,
    pub first_revocable_device_id: Option<String>,
}

/// Severity of an inline conversation security notice (`P0 S4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InlineNoticeSeverity {
    Info,
    Warning,
    Critical,
}

/// Non-blocking inline security notice rendered inside a conversation timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineSecurityNotice {
    pub timestamp: String,
    pub severity: InlineNoticeSeverity,
    pub text: String,
    pub action_hint: Option<String>,
    pub repin_peer_did: Option<String>,
}

/// Which screen the TUI is showing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Chat,
    CommandPalette,
    NewConvo,
}

// A group reset can keep the conversation ID while changing the group.
// None represents text typed before any conversation was available.
type DraftTarget = Option<(String, String)>;

/// Central application state for the TUI.
pub struct App {
    /// The chat service for XRPC calls, encryption, etc.
    pub service: Arc<ChatService>,

    /// Current screen/mode.
    pub screen: Screen,

    /// Cached conversation list.
    pub conversations: Vec<Conversation>,

    /// Index of the active conversation in `conversations`.
    pub active_convo: usize,

    /// Messages for the active conversation.
    pub messages: Vec<Message>,

    /// Current text in the input bar.
    pub input: String,

    /// Unsent drafts remain in memory only, scoped to this service session.
    drafts: HashMap<DraftTarget, (String, usize)>,

    /// Cursor position within `input` (byte offset).
    pub cursor_pos: usize,

    /// Whether the sidebar is visible.
    pub sidebar_visible: bool,

    /// Whether the member panel is visible.
    pub member_panel_visible: bool,

    /// Scroll offset from the bottom of the message list (0 = latest).
    pub scroll_offset: usize,

    /// When true the main loop should exit.
    pub should_quit: bool,

    /// Cache of DID → handle for display.
    pub handle_cache: HashMap<String, String>,

    /// Optional local cache of DID → display name for mention matching/display.
    pub display_name_cache: HashMap<String, String>,

    /// Local `@handle` mention type-ahead state for the input bar.
    pub mentions: MentionState,

    /// Human-readable operation state shown in the status bar.
    pub status: String,

    /// Unified registered account devices (`mls-ds` + PDS CARv1 + firehose witness).
    pub registered_devices: Vec<RegisteredDeviceInfo>,

    /// True while this local device is `pending_approval`.
    pub local_device_pending_approval: bool,

    /// Live `UnrecognizedOwnDeviceDetected` alerts (`(device_id, status)`).
    pub unrecognized_device_alerts: Vec<(String, String)>,

    /// Live `UnexpectedOwnLeafAdded` alerts (`(conversation_id, device_id)`).
    pub unexpected_own_leaves: Vec<(String, String)>,

    /// Non-blocking inline notices per conversation (peer new device, peer key change, unexpected leaf).
    pub inline_security_notices: HashMap<String, Vec<InlineSecurityNotice>>,

    /// Peer DIDs whose `#atproto` key changed or failed witness verification (`PeerIdentityKeyChanged`).
    pub peer_key_changed_dids: Vec<String>,

    /// Non-blocking peer re-pin proposal currently being inspected in the TUI.
    pub pending_repin_proposal: Option<PeerRepinProposalInfo>,

    /// Monotonic generation for in-flight asynchronous local message loads.
    pub(crate) message_load_generation: u64,

    /// Conversation ID of the currently running or queued local message load at
    /// `message_load_generation`, used to coalesce idle ticks during slow loads.
    pub(crate) in_flight_message_load: Option<String>,

    /// Conversation ID with a pending explicit read-state advancement (preserved if
    /// an idle refresh supersedes an in-flight explicit load for the same convo).
    pub(crate) pending_read_state_convo: Option<String>,

    /// Timestamp of the last scheduled local SQLCipher message check.
    pub(crate) last_local_check: Instant,

    /// Minimum interval between throttled idle SQLCipher checks.
    pub(crate) local_refresh_interval: Duration,

    /// Background worker executing `load_local_messages` off the UI loop.
    message_loader: MessageLoader,

    /// Background worker coalescing and monotonically advancing read state.
    read_state_worker: ReadStateWorker,
}

impl App {
    pub fn new(
        service: Arc<ChatService>,
        sidebar_visible: bool,
        member_panel_visible: bool,
    ) -> Self {
        Self {
            service,
            screen: Screen::Chat,
            conversations: Vec::new(),
            active_convo: 0,
            messages: Vec::new(),
            input: String::new(),
            drafts: HashMap::new(),
            cursor_pos: 0,
            sidebar_visible,
            member_panel_visible,
            scroll_offset: 0,
            should_quit: false,
            handle_cache: HashMap::new(),
            display_name_cache: HashMap::new(),
            mentions: MentionState::default(),
            status: "ready".to_string(),
            registered_devices: Vec::new(),
            local_device_pending_approval: false,
            unrecognized_device_alerts: Vec::new(),
            unexpected_own_leaves: Vec::new(),
            inline_security_notices: HashMap::new(),
            peer_key_changed_dids: Vec::new(),
            pending_repin_proposal: None,
            message_load_generation: 0,
            in_flight_message_load: None,
            pending_read_state_convo: None,
            last_local_check: Instant::now(),
            local_refresh_interval: DEFAULT_LOCAL_REFRESH_INTERVAL,
            message_loader: MessageLoader::default(),
            read_state_worker: ReadStateWorker::default(),
        }
    }

    /// Refresh device inventory and reconcile live `UnrecognizedOwnDeviceDetected` alerts.
    pub fn update_device_inventory(
        &mut self,
        devices: Vec<RegisteredDeviceInfo>,
        local_pending: bool,
    ) {
        self.local_device_pending_approval = local_pending
            || devices
                .iter()
                .any(|d| d.is_current_device && d.status == "pending_approval");
        self.unrecognized_device_alerts.retain(|(dev_id, _)| {
            devices.iter().any(|d| {
                &d.device_id == dev_id
                    && (d.unrecognized
                        || matches!(
                            d.status.as_str(),
                            "pds_only" | "witness_only" | "pending_approval"
                        ))
            })
        });
        self.registered_devices = devices;
    }

    /// Process a `PlatformChangeEvent` from `CatbirdMlsClient` (`P0 S4`).
    pub fn apply_platform_change_event(&mut self, event: PlatformChangeEvent) {
        let now = chrono::Utc::now().format("%H:%M").to_string();
        match event {
            PlatformChangeEvent::UnrecognizedOwnDeviceDetected { device_id, status } => {
                if let Some(existing) = self
                    .unrecognized_device_alerts
                    .iter_mut()
                    .find(|(id, _)| id == &device_id)
                {
                    existing.1 = status;
                } else {
                    self.unrecognized_device_alerts.push((device_id, status));
                }
            }
            PlatformChangeEvent::UnexpectedOwnLeafAdded {
                conversation_id,
                device_id,
            } => {
                if !self
                    .unexpected_own_leaves
                    .iter()
                    .any(|(c, d)| c == &conversation_id && d == &device_id)
                {
                    self.unexpected_own_leaves
                        .push((conversation_id.clone(), device_id.clone()));
                }
                let short_dev = short_id(&device_id);
                let notice = InlineSecurityNotice {
                    timestamp: now,
                    severity: InlineNoticeSeverity::Critical,
                    text: format!(
                        "SECURITY ALERT: Unexpected own device leaf ({short_dev}) added to this group"
                    ),
                    action_hint: Some(format!("Revoke: `catmos device remove {device_id}`")),
                    repin_peer_did: None,
                };
                self.push_inline_notice(&conversation_id, notice);
            }
            PlatformChangeEvent::PeerDeviceAdded {
                conversation_id,
                peer_did,
                device_id,
            } => {
                let peer = self.display_name(&peer_did);
                let short_dev = short_id(&device_id);
                let notice = InlineSecurityNotice {
                    timestamp: now,
                    severity: InlineNoticeSeverity::Info,
                    text: format!("{peer} added a new device ({short_dev}) — non-blocking"),
                    action_hint: Some(format!(
                        "Verify or run `catmos partridge peer-repin {peer_did}`"
                    )),
                    repin_peer_did: Some(peer_did),
                };
                self.push_inline_notice(&conversation_id, notice);
            }
            PlatformChangeEvent::PeerIdentityKeyChanged { peer_did } => {
                if !self.peer_key_changed_dids.iter().any(|d| d == &peer_did) {
                    self.peer_key_changed_dids.push(peer_did.clone());
                }
                let peer = self.display_name(&peer_did);
                let target_convos: Vec<String> = self
                    .conversations
                    .iter()
                    .filter(|c| c.members.iter().any(|m| m.user_did == peer_did))
                    .map(|c| c.conversation_id.clone())
                    .collect();
                let notice = InlineSecurityNotice {
                    timestamp: now,
                    severity: InlineNoticeSeverity::Warning,
                    text: format!(
                        "{peer}'s safety key changed (or witness anomaly detected) — non-blocking"
                    ),
                    action_hint: Some(format!(
                        "Press Ctrl+R or run `catmos partridge peer-repin {peer_did}`"
                    )),
                    repin_peer_did: Some(peer_did),
                };
                for cid in target_convos {
                    self.push_inline_notice(&cid, notice.clone());
                }
            }
            _ => {}
        }
    }

    fn push_inline_notice(&mut self, conversation_id: &str, notice: InlineSecurityNotice) {
        let list = self
            .inline_security_notices
            .entry(conversation_id.to_string())
            .or_default();
        if !list.iter().any(|existing| existing.text == notice.text) {
            list.push(notice);
        }
    }

    /// Compute the persistent, non-dismissible top-level security alert banner (`P0 S4`).
    /// Returns `None` only when local device is active and all sibling devices are recognized.
    pub fn security_banner(&self) -> Option<SecurityBannerSummary> {
        self.security_banner_for_width(u16::MAX)
    }

    pub(crate) fn security_banner_for_width(&self, width: u16) -> Option<SecurityBannerSummary> {
        // 1. Unexpected own leaf merged into a group.
        if let Some((convo_id, dev_id)) = self.unexpected_own_leaves.first() {
            return Some(SecurityBannerSummary {
                severity: SecurityBannerSeverity::Critical,
                headline: format!(
                    "SECURITY ALERT: Unexpected own MLS leaf {} added in convo {}",
                    short_id(dev_id),
                    short_id(convo_id)
                ),
                action_hint: format!(
                    "Non-dismissible until revoked · Press Ctrl+X or run `catmos device remove {dev_id}`"
                ),
                first_approvable_device_id: None,
                first_revocable_device_id: Some(dev_id.clone()),
            });
        }

        // 2. Unrecognized, `pds_only`, or `witness_only` sibling devices (inventory or live events).
        let unrec_device = self
            .registered_devices
            .iter()
            .find(|d| d.unrecognized || matches!(d.status.as_str(), "pds_only" | "witness_only"))
            .map(|d| (d.device_id.clone(), d.status.clone()))
            .or_else(|| {
                self.unrecognized_device_alerts
                    .iter()
                    .find(|(_, status)| status != "pending_approval")
                    .cloned()
            });
        if let Some((dev_id, status)) = unrec_device {
            let detail = match status.as_str() {
                "pds_only" => "PDS-only ghost device",
                "witness_only" => "witness split-view ghost device",
                _ => "unrecognized sibling device",
            };
            return Some(SecurityBannerSummary {
                severity: SecurityBannerSeverity::Critical,
                headline: format!(
                    "SECURITY ALERT: {} {} ({status}) detected on your account!",
                    detail,
                    short_id(&dev_id)
                ),
                action_hint: format!(
                    "Non-dismissible until resolved · Press Ctrl+X or run `catmos device remove {dev_id}`"
                ),
                first_approvable_device_id: None,
                first_revocable_device_id: Some(dev_id),
            });
        }

        // 3. Sibling device awaiting approval (`pending_approval`).
        let pending_sibling = self
            .registered_devices
            .iter()
            .find(|d| !d.is_current_device && d.status == "pending_approval")
            .map(|d| d.device_id.clone())
            .or_else(|| {
                self.unrecognized_device_alerts
                    .iter()
                    .find(|(_, status)| status == "pending_approval")
                    .map(|(id, _)| id.clone())
            });
        if let Some(dev_id) = pending_sibling {
            return Some(SecurityBannerSummary {
                severity: SecurityBannerSeverity::Critical,
                headline: format!(
                    "SECURITY ALERT: New sibling device {} is pending approval",
                    short_id(&dev_id)
                ),
                action_hint: format!(
                    "Ctrl+A approve (`catmos device approve {dev_id}`) · Ctrl+X revoke (`catmos device remove {dev_id}`)"
                ),
                first_approvable_device_id: Some(dev_id.clone()),
                first_revocable_device_id: Some(dev_id),
            });
        }

        // 4. Local device itself is `pending_approval`.
        let local_dev_id = self
            .registered_devices
            .iter()
            .find(|d| d.is_current_device)
            .map(|d| d.device_id.as_str());
        if self.local_device_pending_approval
            || self
                .registered_devices
                .iter()
                .any(|d| d.is_current_device && d.status == "pending_approval")
        {
            // Never present a truncated device ID as an approval command.
            let command = local_dev_id.map(|id| format!("catmos device approve {id}"));
            let fits =
                |value: &str| ratatui::text::Span::raw(value).width() + 3 <= usize::from(width);
            let hint = match command {
                Some(command) if fits(&command) => {
                    let long = format!("{command} · Or pair via catmos partridge otc-start");
                    if fits(&long) {
                        long
                    } else {
                        command
                    }
                }
                _ => "Run catmos device list on an active device".into(),
            };
            return Some(SecurityBannerSummary {
                severity: SecurityBannerSeverity::Critical,
                headline: "PENDING APPROVAL · Use another active device".to_string(),
                action_hint: hint,
                first_approvable_device_id: None,
                first_revocable_device_id: None,
            });
        }

        // 5. Delivery service unavailable (`ds_unavailable`, PDS-verified fallback).
        if self
            .registered_devices
            .iter()
            .any(|d| d.status == "ds_unavailable")
        {
            return Some(SecurityBannerSummary {
                severity: SecurityBannerSeverity::Warning,
                headline:
                    "WARNING: Home delivery service unavailable (device inventory verified from PDS only)"
                        .to_string(),
                action_hint:
                    "Verify devices with `catmos device list` once the delivery service is reachable"
                        .to_string(),
                first_approvable_device_id: None,
                first_revocable_device_id: None,
            });
        }

        None
    }

    pub fn has_security_banner(&self) -> bool {
        self.security_banner().is_some()
    }

    /// Return all inline security notices applicable to the currently active conversation.
    pub fn active_inline_security_notices(&self) -> Vec<InlineSecurityNotice> {
        let mut out = Vec::new();
        if let Some(convo) = self.active_conversation() {
            if let Some(list) = self.inline_security_notices.get(&convo.conversation_id) {
                out.extend(list.iter().cloned());
            }
            for peer_did in &self.peer_key_changed_dids {
                let peer_in_convo = convo.members.is_empty()
                    || convo.members.iter().any(|m| &m.user_did == peer_did);
                if peer_in_convo
                    && !out
                        .iter()
                        .any(|n| n.repin_peer_did.as_deref() == Some(peer_did.as_str()))
                {
                    let peer = self.display_name(peer_did);
                    out.push(InlineSecurityNotice {
                        timestamp: chrono::Utc::now().format("%H:%M").to_string(),
                        severity: InlineNoticeSeverity::Warning,
                        text: format!(
                            "{peer}'s safety key changed (or witness anomaly detected) — non-blocking"
                        ),
                        action_hint: Some(format!(
                            "Press Ctrl+R or run `catmos partridge peer-repin {peer_did}`"
                        )),
                        repin_peer_did: Some(peer_did.clone()),
                    });
                }
            }
        }
        if let Some(ref proposal) = self.pending_repin_proposal {
            out.push(InlineSecurityNotice {
                timestamp: chrono::Utc::now().format("%H:%M").to_string(),
                severity: InlineNoticeSeverity::Warning,
                text: format!(
                    "Re-pin proposal for {}: epoch {} safety number {}",
                    self.display_name(&proposal.did),
                    proposal.offered_seq,
                    proposal.safety_number,
                ),
                action_hint: Some(format!(
                    "Run `catmos partridge peer-repin {}` to confirm",
                    proposal.did
                )),
                repin_peer_did: Some(proposal.did.clone()),
            });
        }
        out
    }

    /// First peer DID needing re-pin review in the active conversation, if any.
    pub fn active_repin_candidate_did(&self) -> Option<String> {
        self.active_inline_security_notices()
            .into_iter()
            .find_map(|n| n.repin_peer_did)
    }

    /// The currently active conversation, if any.
    pub fn active_conversation(&self) -> Option<&Conversation> {
        self.conversations.get(self.active_convo)
    }

    fn draft_target(&self) -> DraftTarget {
        self.active_conversation()
            .map(|c| (c.conversation_id.clone(), c.group_id.clone()))
    }

    fn update_selection(&mut self, previous: DraftTarget) {
        let current = self.draft_target();
        if previous != current {
            self.scroll_offset = 0;
            self.messages.clear();
            self.mentions.reset();
            self.message_load_generation = self.message_load_generation.wrapping_add(1);
            self.in_flight_message_load = None;
            self.pending_read_state_convo = None;
            if !self.input.is_empty() {
                self.drafts
                    .insert(previous, (std::mem::take(&mut self.input), self.cursor_pos));
            }
            (self.input, self.cursor_pos) = self.drafts.remove(&current).unwrap_or_default();
        }
        self.refresh_mentions();
    }

    /// Schedule an asynchronous local message load for the active conversation.
    ///
    /// Never awaits SQLCipher on the UI thread. Stale responses from earlier
    /// selections or older generations are discarded in `dispatch_app_event`.
    /// Idle refreshes (`advance_read_state == false`) coalesce when a load for
    /// the same conversation is already in flight so slow loads are not
    /// repeatedly invalidated by idle ticks.
    pub(crate) fn request_message_load(
        &mut self,
        event_tx: &mpsc::UnboundedSender<AppEvent>,
        advance_read_state: bool,
    ) {
        let Some(convo_id) = self
            .active_conversation()
            .map(|convo| convo.conversation_id.clone())
        else {
            self.message_load_generation = self.message_load_generation.wrapping_add(1);
            self.in_flight_message_load = None;
            self.pending_read_state_convo = None;
            self.last_local_check = Instant::now();
            self.messages.clear();
            return;
        };

        if !advance_read_state && self.in_flight_message_load.as_deref() == Some(convo_id.as_str())
        {
            self.last_local_check = Instant::now();
            return;
        }

        self.message_load_generation = self.message_load_generation.wrapping_add(1);
        self.last_local_check = Instant::now();
        self.in_flight_message_load = Some(convo_id.clone());
        if advance_read_state {
            self.pending_read_state_convo = Some(convo_id.clone());
        }
        self.message_loader.schedule(MessageLoadJob {
            service: Arc::clone(&self.service),
            convo_id,
            generation: self.message_load_generation,
            advance_read_state,
            event_tx: event_tx.clone(),
        });
    }

    #[cfg(test)]
    pub(crate) fn set_message_load_hook_for_testing(&mut self, hook: Option<MessageLoadHook>) {
        *self.message_loader.before_load_hook.lock().unwrap() = hook;
    }

    /// Enqueue a monotonic read-state update on the dedicated background worker.
    pub(crate) fn enqueue_read_state(&mut self, convo_id: String, seq: u64) {
        self.read_state_worker
            .enqueue(Arc::clone(&self.service), convo_id, seq);
    }

    /// Refreshes may reorder rooms, remove one, or replace its group generation.
    pub(crate) fn replace_conversations(&mut self, conversations: Vec<Conversation>) {
        let previous = self.draft_target();
        self.active_convo = previous
            .as_ref()
            .and_then(|(id, _)| conversations.iter().position(|c| &c.conversation_id == id))
            .unwrap_or_else(|| self.active_convo.min(conversations.len().saturating_sub(1)));
        self.conversations = conversations;
        self.update_selection(previous);
    }

    pub(crate) fn can_restore_unassigned(&self) -> bool {
        self.active_conversation().is_some()
            && self.input.is_empty()
            && self.drafts.contains_key(&None)
    }

    /// Text composed before there was a chat needs an explicit recipient choice.
    pub(crate) fn restore_unassigned(&mut self) {
        if self.can_restore_unassigned() {
            if let Some((text, cursor)) = self.drafts.remove(&None) {
                self.input = text;
                self.cursor_pos = cursor;
                self.refresh_mentions();
            }
        }
    }

    pub fn select_conversation(&mut self, index: usize) {
        if index < self.conversations.len() {
            let previous = self.draft_target();
            self.active_convo = index;
            self.update_selection(previous);
        }
    }

    /// Move to the next conversation.
    pub fn next_conversation(&mut self) {
        if !self.conversations.is_empty() {
            let next = (self.active_convo + 1) % self.conversations.len();
            self.select_conversation(next);
        }
    }

    /// Move to the previous conversation.
    pub fn prev_conversation(&mut self) {
        if !self.conversations.is_empty() {
            let prev = if self.active_convo == 0 {
                self.conversations.len() - 1
            } else {
                self.active_convo - 1
            };
            self.select_conversation(prev);
        }
    }

    /// Insert a character at the cursor position.
    pub fn insert_char(&mut self, c: char) {
        self.input.insert(self.cursor_pos, c);
        self.cursor_pos += c.len_utf8();
        self.refresh_mentions();
    }

    /// Delete the character before the cursor.
    pub fn delete_char_before(&mut self) {
        if self.cursor_pos > 0 {
            // Find the previous char boundary
            let prev = self.input[..self.cursor_pos]
                .char_indices()
                .next_back()
                .map(|(i, _)| i)
                .unwrap_or(0);
            self.input.remove(prev);
            self.cursor_pos = prev;
            self.refresh_mentions();
        }
    }

    /// Delete the character at the cursor.
    pub fn delete_char_at(&mut self) {
        if self.cursor_pos < self.input.len() {
            self.input.remove(self.cursor_pos);
            self.refresh_mentions();
        }
    }

    /// Move cursor left by one character.
    pub fn cursor_left(&mut self) {
        if self.cursor_pos > 0 {
            self.cursor_pos = self.input[..self.cursor_pos]
                .char_indices()
                .next_back()
                .map(|(i, _)| i)
                .unwrap_or(0);
            self.refresh_mentions();
        }
    }

    /// Move cursor right by one character.
    pub fn cursor_right(&mut self) {
        if self.cursor_pos < self.input.len() {
            self.cursor_pos = self.input[self.cursor_pos..]
                .char_indices()
                .nth(1)
                .map(|(i, _)| self.cursor_pos + i)
                .unwrap_or(self.input.len());
            self.refresh_mentions();
        }
    }

    /// Move cursor to the start of the input bar.
    pub fn cursor_home(&mut self) {
        self.cursor_pos = 0;
        self.refresh_mentions();
    }

    /// Move cursor to the end of the input bar.
    pub fn cursor_end(&mut self) {
        self.cursor_pos = self.input.len();
        self.refresh_mentions();
    }

    /// Clear the input buffer, cursor position, and mention state.
    pub fn clear_input(&mut self) {
        self.input.clear();
        self.cursor_pos = 0;
        self.mentions.reset();
    }

    /// Returns true if the local `@handle` mention popup is currently open.
    pub fn is_mention_popup_open(&self) -> bool {
        self.mentions.is_open()
    }

    /// Recompute local `@handle` mention suggestions from the active
    /// conversation's member roster (100% local, zero network calls).
    pub fn refresh_mentions(&mut self) {
        let members = self
            .conversations
            .get(self.active_convo)
            .map(|c| c.members.as_slice())
            .unwrap_or(&[]);
        let own_did = self.service.did();
        self.mentions.update(
            &self.input,
            self.cursor_pos,
            members,
            own_did,
            &self.handle_cache,
            &self.display_name_cache,
        );
    }

    /// Move the mention selection up (wrapping around).
    pub fn mention_select_prev(&mut self) {
        self.mentions.select_prev();
    }

    /// Move the mention selection down (wrapping around).
    pub fn mention_select_next(&mut self) {
        self.mentions.select_next();
    }

    /// Dismiss the mention popup for the active `@` trigger without clearing input.
    pub fn dismiss_mentions(&mut self) {
        self.mentions.dismiss();
    }

    /// Accept the highlighted mention suggestion, replacing the active `@query`
    /// with `@<handle> `, advancing the cursor, preserving trailing text, and
    /// closing the popup.
    pub fn accept_mention(&mut self) -> bool {
        let Some(handle) = self.mentions.selected_candidate().map(|c| c.handle.clone()) else {
            return false;
        };
        let replaced = apply_mention_replacement(&mut self.input, &mut self.cursor_pos, &handle);
        self.mentions.reset();
        replaced
    }

    /// Get display name for a DID: handle if cached, otherwise short DID.
    pub fn display_name(&self, did: &str) -> String {
        let bare_did = did.split('#').next().unwrap_or(did);
        if let Some(handle) = self.handle_cache.get(bare_did) {
            handle.clone()
        } else {
            bare_did.rsplit(':').next().unwrap_or(bare_did).to_string()
        }
    }

    /// Take the current input, clearing it and resetting cursor.
    pub fn take_input(&mut self) -> String {
        self.cursor_pos = 0;
        self.mentions.reset();
        std::mem::take(&mut self.input)
    }

    /// Replace the transient operation state shown to the user.
    pub fn set_status(&mut self, status: impl Into<String>) {
        self.status = status.into();
    }
}

pub fn short_prefix(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

fn short_id(id: &str) -> &str {
    short_prefix(id, 12)
}
