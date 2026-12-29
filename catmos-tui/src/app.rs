use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use catbird_mls::client::{
    ChannelEraStateDto, ChannelHistoryVisibilityDto, ChannelNotificationMode,
    ChannelScrollbackSource, ChannelVerificationProgress,
};
use catbird_mls::metadata::{ChannelPostPolicy, WorkspaceBindingStatus};
use catbird_mls::workspaces::{ChannelAuthOutageState, WorkspaceSummary, DEFAULT_CHANNELS_SKEY};
use catmos_core::chat::service::ChatService;
use catmos_core::types::{Conversation, Message};
use catmos_core::unified_client::{
    PeerRepinProposalInfo, PlatformChangeEvent, RegisteredDeviceInfo,
};

use crate::mentions::{apply_mention_replacement, MentionState};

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

/// Active left-rail navigation scope in `catmos-tui` (`W1-8`, Spec §4.1).
///
/// DMs and private MLS groups remain accessible under `DirectMessages` alongside
/// any chat-enabled Atmosphere Group workspaces (`Workspace(idx)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActiveWorkspaceScope {
    #[default]
    DirectMessages,
    Workspace(usize),
}

/// Sidebar category state inside a workspace pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceCategoryItem {
    pub rkey: String,
    pub name: String,
    pub order: i64,
    pub collapsed: bool,
}

/// Sidebar `#channel` row state inside a workspace pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceChannelItem {
    pub rkey: String,
    pub space_uri: String,
    pub conversation_id: String,
    pub category_rkey: Option<String>,
    pub name: String,
    pub topic: Option<String>,
    pub order: i64,
    pub post_policy: ChannelPostPolicy,
    pub unlisted: bool,
    pub archived: bool,
    pub muted: bool,
    pub notification_mode: Option<ChannelNotificationMode>,
    pub history_visibility: ChannelHistoryVisibilityDto,
    pub binding_status: WorkspaceBindingStatus,
    pub joined: bool,
}

/// Chat-enabled Atmosphere Group workspace state rendered in the Workspace Rail and Channel Sidebar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspacePaneState {
    pub group_did: String,
    pub handle: String,
    pub display_name: String,
    pub host_origin: String,
    pub member_count: u64,
    pub categories: Vec<WorkspaceCategoryItem>,
    pub channels: Vec<WorkspaceChannelItem>,
    pub host_unreachable: bool,
}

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

    /// Discovered chat-enabled Atmosphere Group workspaces (`W1-8`).
    pub workspaces: Vec<WorkspacePaneState>,

    /// Selected Workspace Rail scope (`DirectMessages` vs `Workspace(idx)`).
    pub active_scope: ActiveWorkspaceScope,

    /// Explicit rail visibility toggle (rail also auto-shows whenever `workspaces` is non-empty).
    pub workspace_rail_visible: bool,

    /// Per-channel push notification modes (`all | mentions | muted`, `W2-4`, Spec §6.5).
    pub channel_notification_modes: HashMap<String, ChannelNotificationMode>,

    /// Per-channel non-blocking `D-1` background verification progress (`W2-4`, Spec §6.4 #4).
    pub channel_verification_progress: HashMap<String, ChannelVerificationProgress>,

    /// Per-channel DIDs with one or more 60-day dormant device leaves (`W2-4`, Spec §6.4 #2).
    pub channel_dormant_dids: HashMap<String, HashSet<String>>,

    /// Per-channel Wave 3 Partridge v2 era state (`W3-3`).
    pub channel_era_states: HashMap<String, ChannelEraStateDto>,

    /// Per-channel Wave 3 Partridge v2 `historyVisibility` (`W3-3`).
    pub channel_history_visibility: HashMap<String, ChannelHistoryVisibilityDto>,

    /// Per-channel Wave 3 scrollback source (`ArchiveIndexer` | `IndexerWithShardFallback` | `PerEraOwnerShards`).
    pub channel_scrollback_sources: HashMap<String, ChannelScrollbackSource>,

    /// Per-channel Wave 4 Policy B stale-allow outage banner state (`W4-2`, Review Focus #4).
    pub channel_auth_outages: HashMap<String, ChannelAuthOutageState>,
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
            workspaces: Vec::new(),
            active_scope: ActiveWorkspaceScope::DirectMessages,
            workspace_rail_visible: false,
            channel_notification_modes: HashMap::new(),
            channel_verification_progress: HashMap::new(),
            channel_dormant_dids: HashMap::new(),
            channel_era_states: HashMap::new(),
            channel_history_visibility: HashMap::new(),
            channel_scrollback_sources: HashMap::new(),
            channel_auth_outages: HashMap::new(),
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
            let target = local_dev_id.unwrap_or("<device-id>");
            return Some(SecurityBannerSummary {
                severity: SecurityBannerSeverity::Critical,
                headline: "SECURITY ALERT: This device is PENDING APPROVAL (limited chat access)"
                    .to_string(),
                action_hint: format!(
                    "Approve from an active sibling (`catmos device approve {target}`) or pair via `catmos partridge otc-start`"
                ),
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

    /// Replace discovered Atmosphere Group workspaces while preserving category collapse states
    /// and the user's current rail scope (`W1-8`).
    pub fn set_workspaces(&mut self, summaries: Vec<WorkspaceSummary>) {
        let prev_collapsed: HashMap<(String, String), bool> = self
            .workspaces
            .iter()
            .flat_map(|ws| {
                ws.categories
                    .iter()
                    .map(|c| ((ws.group_did.clone(), c.rkey.clone()), c.collapsed))
            })
            .collect();
        let prev_ws_did = match self.active_scope {
            ActiveWorkspaceScope::Workspace(idx) => {
                self.workspaces.get(idx).map(|ws| ws.group_did.clone())
            }
            ActiveWorkspaceScope::DirectMessages => None,
        };
        let joined_ids: HashSet<&str> = self
            .conversations
            .iter()
            .map(|c| c.conversation_id.as_str())
            .collect();

        let mut next = Vec::with_capacity(summaries.len());
        for ws in summaries {
            let mut categories: Vec<WorkspaceCategoryItem> = ws
                .categories
                .into_iter()
                .map(|c| {
                    let collapsed = prev_collapsed
                        .get(&(ws.group_did.clone(), c.rkey.clone()))
                        .copied()
                        .unwrap_or(c.collapsed_by_default);
                    WorkspaceCategoryItem {
                        rkey: c.rkey,
                        name: c.name,
                        order: c.order,
                        collapsed,
                    }
                })
                .collect();
            categories.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.name.cmp(&b.name)));

            let mut channels: Vec<WorkspaceChannelItem> = ws
                .channels
                .into_iter()
                .map(|ch| {
                    let unlisted = !ch.space_uri.ends_with(&format!("/{DEFAULT_CHANNELS_SKEY}"));
                    let cached_mode = self
                        .channel_notification_modes
                        .get(&ch.conversation_id)
                        .copied();
                    let default_muted = ch.name.eq_ignore_ascii_case("coord-raw");
                    let notification_mode =
                        cached_mode.or(default_muted.then_some(ChannelNotificationMode::Muted));
                    let muted = notification_mode == Some(ChannelNotificationMode::Muted)
                        || (notification_mode.is_none() && default_muted);
                    let joined = joined_ids.contains(ch.conversation_id.as_str());
                    let history_visibility = self
                        .channel_history_visibility
                        .get(&ch.conversation_id)
                        .copied()
                        .unwrap_or_else(|| {
                            ChannelHistoryVisibilityDto::from_history_policy(
                                ch.history_policy,
                                ch.rolling_days,
                            )
                        });
                    WorkspaceChannelItem {
                        rkey: ch.rkey,
                        space_uri: ch.space_uri,
                        conversation_id: ch.conversation_id,
                        category_rkey: ch.category_rkey,
                        name: ch.name,
                        topic: ch.topic,
                        order: ch.order,
                        post_policy: ch.post_policy,
                        unlisted,
                        archived: ch.archived,
                        muted,
                        notification_mode,
                        history_visibility,
                        binding_status: ch.binding_status,
                        joined,
                    }
                })
                .collect();
            channels.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.name.cmp(&b.name)));

            next.push(WorkspacePaneState {
                group_did: ws.group_did,
                handle: ws.handle,
                display_name: ws.display_name,
                host_origin: ws.host_origin,
                member_count: ws.member_count,
                categories,
                channels,
                host_unreachable: false,
            });
        }

        self.workspaces = next;
        if let Some(prev_did) = prev_ws_did {
            if let Some(new_idx) = self.workspaces.iter().position(|w| w.group_did == prev_did) {
                self.active_scope = ActiveWorkspaceScope::Workspace(new_idx);
            } else {
                self.active_scope = ActiveWorkspaceScope::DirectMessages;
            }
        }
    }

    /// Re-sync `joined` markers on workspace channels after `self.conversations` refreshes.
    pub fn sync_workspace_joined_flags(&mut self) {
        let joined_ids: HashSet<&str> = self
            .conversations
            .iter()
            .map(|c| c.conversation_id.as_str())
            .collect();
        for ws in &mut self.workspaces {
            for ch in &mut ws.channels {
                ch.joined = joined_ids.contains(ch.conversation_id.as_str());
            }
        }
    }

    /// Returns `true` when the Workspace Rail should be rendered beside the sidebar.
    pub fn should_show_workspace_rail(&self) -> bool {
        !self.workspaces.is_empty() || self.workspace_rail_visible
    }

    /// Returns `true` if `convo_id` belongs to any discovered workspace channel.
    pub fn is_workspace_channel_convo(&self, convo_id: &str) -> bool {
        self.workspaces
            .iter()
            .any(|ws| ws.channels.iter().any(|ch| ch.conversation_id == convo_id))
    }

    /// Returns the currently selected workspace, if `active_scope` is `Workspace(idx)`.
    pub fn active_workspace(&self) -> Option<&WorkspacePaneState> {
        match self.active_scope {
            ActiveWorkspaceScope::Workspace(idx) => self.workspaces.get(idx),
            ActiveWorkspaceScope::DirectMessages => None,
        }
    }

    /// Returns workspace & channel metadata for the active conversation, if it is a channel.
    pub fn active_channel_context(&self) -> Option<(&WorkspacePaneState, &WorkspaceChannelItem)> {
        let active_id = self.active_conversation()?.conversation_id.as_str();
        for ws in &self.workspaces {
            if let Some(ch) = ws.channels.iter().find(|c| c.conversation_id == active_id) {
                return Some((ws, ch));
            }
        }
        None
    }

    /// Update per-channel push notification mode and keep workspace sidebar mute state synced.
    pub fn set_channel_notification_mode(
        &mut self,
        convo_id: String,
        mode: ChannelNotificationMode,
    ) {
        for ws in &mut self.workspaces {
            for ch in &mut ws.channels {
                if ch.conversation_id == convo_id {
                    ch.notification_mode = Some(mode);
                    ch.muted = mode == ChannelNotificationMode::Muted;
                }
            }
        }
        self.channel_notification_modes.insert(convo_id, mode);
    }

    /// Resolve effective per-channel push mode (`all | mentions | muted`), defaulting to
    /// `mentions` when member count exceeds 50 (`Spec §6.5`).
    pub fn effective_channel_notification_mode(&self, convo_id: &str) -> ChannelNotificationMode {
        if let Some(&mode) = self.channel_notification_modes.get(convo_id) {
            return mode;
        }
        let mut member_hint: u64 = self
            .conversations
            .iter()
            .find(|c| c.conversation_id == convo_id)
            .map(|c| c.members.len() as u64)
            .unwrap_or(0);
        for ws in &self.workspaces {
            if let Some(ch) = ws.channels.iter().find(|c| c.conversation_id == convo_id) {
                if let Some(mode) = ch.notification_mode {
                    return mode;
                }
                if ch.muted {
                    return ChannelNotificationMode::Muted;
                }
                member_hint = member_hint.max(ws.member_count);
            }
        }
        let count = u32::try_from(member_hint).unwrap_or(u32::MAX);
        ChannelNotificationMode::default_for_channel_member_count(count)
    }

    /// Update non-blocking background `D-1` verification progress for a channel.
    pub fn set_channel_verification_progress(
        &mut self,
        convo_id: String,
        progress: ChannelVerificationProgress,
    ) {
        self.channel_verification_progress
            .insert(convo_id, progress);
    }

    /// Return `D-1` verification progress for the active conversation, if tracked.
    pub fn active_channel_verification_progress(&self) -> Option<&ChannelVerificationProgress> {
        let cid = self.active_conversation()?.conversation_id.as_str();
        self.channel_verification_progress.get(cid)
    }

    /// Record DIDs with 60-day dormant leaves for the active member panel.
    pub fn set_channel_dormant_dids(&mut self, convo_id: String, dids: HashSet<String>) {
        if dids.is_empty() {
            self.channel_dormant_dids.remove(&convo_id);
        } else {
            self.channel_dormant_dids.insert(convo_id, dids);
        }
    }

    /// Returns `true` when `user_did` has a 60-day dormant leaf in the active conversation.
    pub fn is_member_dormant_in_active_convo(&self, user_did: &str) -> bool {
        let Some(cid) = self
            .active_conversation()
            .map(|c| c.conversation_id.as_str())
        else {
            return false;
        };
        let bare = user_did.split('#').next().unwrap_or(user_did);
        self.channel_dormant_dids
            .get(cid)
            .is_some_and(|set| set.contains(user_did) || set.contains(bare))
    }

    /// Update Wave 3 Partridge v2 era state for a channel.
    pub fn set_channel_era_state(&mut self, convo_id: String, era: ChannelEraStateDto) {
        let vis = era.history_visibility;
        self.set_channel_history_visibility(convo_id.clone(), vis);
        self.channel_era_states.insert(convo_id, era);
    }

    /// Update Wave 3 Partridge v2 `historyVisibility` for a channel.
    pub fn set_channel_history_visibility(
        &mut self,
        convo_id: String,
        visibility: ChannelHistoryVisibilityDto,
    ) {
        for ws in &mut self.workspaces {
            for ch in &mut ws.channels {
                if ch.conversation_id == convo_id {
                    ch.history_visibility = visibility;
                }
            }
        }
        self.channel_history_visibility.insert(convo_id, visibility);
    }

    /// Record the Wave 3 scrollback source that served the last page for a channel.
    pub fn set_channel_scrollback_source(
        &mut self,
        convo_id: String,
        source: ChannelScrollbackSource,
    ) {
        self.channel_scrollback_sources.insert(convo_id, source);
    }

    /// Update Wave 4 Policy B stale-allow outage banner state for a channel.
    pub fn set_channel_auth_outage(&mut self, convo_id: String, outage: ChannelAuthOutageState) {
        if outage.active || outage.retry_after_seconds.is_some() {
            self.channel_auth_outages.insert(convo_id, outage);
        } else {
            self.channel_auth_outages.remove(&convo_id);
        }
    }

    /// Return Partridge v2 era state for the active channel, if tracked.
    pub fn active_channel_era_state(&self) -> Option<&ChannelEraStateDto> {
        let cid = self.active_conversation()?.conversation_id.as_str();
        self.channel_era_states.get(cid)
    }

    /// Return effective Wave 3 `historyVisibility` for the active channel, if any.
    pub fn active_channel_history_visibility(&self) -> Option<ChannelHistoryVisibilityDto> {
        let cid = self.active_conversation()?.conversation_id.as_str();
        if let Some(&vis) = self.channel_history_visibility.get(cid) {
            return Some(vis);
        }
        self.active_channel_context()
            .map(|(_, ch)| ch.history_visibility)
    }

    /// Return the last Wave 3 scrollback source for the active channel, if loaded.
    pub fn active_channel_scrollback_source(&self) -> Option<ChannelScrollbackSource> {
        let cid = self.active_conversation()?.conversation_id.as_str();
        self.channel_scrollback_sources.get(cid).copied()
    }

    /// Return the active Policy B stale-allow outage state for the active conversation ONLY when
    /// `outage.active == true` (Review Focus #4: `429 Retry-After` never activates stale-allow).
    pub fn active_channel_auth_outage(&self) -> Option<&ChannelAuthOutageState> {
        let cid = self.active_conversation()?.conversation_id.as_str();
        self.channel_auth_outages.get(cid).filter(|o| o.active)
    }

    /// Returns `true` when the non-blocking Policy B stale-allow outage bar should render.
    pub fn has_channel_auth_outage_banner(&self) -> bool {
        self.active_channel_auth_outage().is_some()
    }

    /// Indices into `self.conversations` that belong to DMs & private groups (excluding
    /// conversations bound to any workspace `#channel`).
    pub fn visible_dm_convo_indices(&self) -> Vec<usize> {
        if self.workspaces.is_empty() {
            return (0..self.conversations.len()).collect();
        }
        self.conversations
            .iter()
            .enumerate()
            .filter(|(_, c)| !self.is_workspace_channel_convo(&c.conversation_id))
            .map(|(i, _)| i)
            .collect()
    }

    /// Indices into `self.conversations` for joined, non-collapsed `#channels` inside workspace `ws_idx`,
    /// ordered by category `order` then channel `order`.
    pub fn visible_workspace_channel_convo_indices(&self, ws_idx: usize) -> Vec<usize> {
        let Some(ws) = self.workspaces.get(ws_idx) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut emitted: HashSet<&str> = HashSet::new();

        for cat in &ws.categories {
            if cat.collapsed {
                continue;
            }
            for ch in &ws.channels {
                if ch.category_rkey.as_deref() == Some(cat.rkey.as_str()) {
                    if let Some(idx) = self
                        .conversations
                        .iter()
                        .position(|c| c.conversation_id == ch.conversation_id)
                    {
                        if emitted.insert(ch.conversation_id.as_str()) {
                            out.push(idx);
                        }
                    }
                }
            }
        }

        // Uncategorized channels (or channels whose category_rkey wasn't listed).
        let known_cats: HashSet<&str> = ws.categories.iter().map(|c| c.rkey.as_str()).collect();
        for ch in &ws.channels {
            let uncategorized = ch
                .category_rkey
                .as_deref()
                .is_none_or(|rk| !known_cats.contains(rk));
            if uncategorized {
                if let Some(idx) = self
                    .conversations
                    .iter()
                    .position(|c| c.conversation_id == ch.conversation_id)
                {
                    if emitted.insert(ch.conversation_id.as_str()) {
                        out.push(idx);
                    }
                }
            }
        }
        out
    }

    /// Aggregate unread count across DMs & private groups (shown on `[0] DMs` rail entry).
    pub fn dm_unread_count(&self) -> u32 {
        self.visible_dm_convo_indices()
            .into_iter()
            .filter_map(|i| self.conversations.get(i))
            .map(|c| c.unread_count)
            .sum()
    }

    /// Aggregate unread count across joined channels in workspace `ws_idx`.
    pub fn workspace_unread_count(&self, ws_idx: usize) -> u32 {
        let Some(ws) = self.workspaces.get(ws_idx) else {
            return 0;
        };
        let ch_ids: HashSet<&str> = ws
            .channels
            .iter()
            .map(|c| c.conversation_id.as_str())
            .collect();
        self.conversations
            .iter()
            .filter(|c| ch_ids.contains(c.conversation_id.as_str()))
            .map(|c| c.unread_count)
            .sum()
    }

    /// Switch the Workspace Rail back to DMs & Private Groups (`Alt+0`).
    pub fn select_dm_scope(&mut self) {
        self.active_scope = ActiveWorkspaceScope::DirectMessages;
        let dm_indices = self.visible_dm_convo_indices();
        if !dm_indices.is_empty() && !dm_indices.contains(&self.active_convo) {
            self.select_conversation(dm_indices[0]);
        }
    }

    /// Switch the Workspace Rail to workspace `idx` (`Alt+1`..`Alt+9`), focusing its first joined channel.
    pub fn select_workspace(&mut self, idx: usize) {
        if idx >= self.workspaces.len() {
            return;
        }
        self.active_scope = ActiveWorkspaceScope::Workspace(idx);
        let ch_indices = self.visible_workspace_channel_convo_indices(idx);
        if !ch_indices.is_empty() && !ch_indices.contains(&self.active_convo) {
            self.select_conversation(ch_indices[0]);
        }
    }

    /// Cycle forward through `[DirectMessages, Workspace(0), Workspace(1), ...]`.
    pub fn next_workspace(&mut self) {
        if self.workspaces.is_empty() {
            self.active_scope = ActiveWorkspaceScope::DirectMessages;
            return;
        }
        match self.active_scope {
            ActiveWorkspaceScope::DirectMessages => self.select_workspace(0),
            ActiveWorkspaceScope::Workspace(idx) => {
                if idx + 1 < self.workspaces.len() {
                    self.select_workspace(idx + 1);
                } else {
                    self.select_dm_scope();
                }
            }
        }
    }

    /// Cycle backward through `[DirectMessages, Workspace(0), Workspace(1), ...]`.
    pub fn prev_workspace(&mut self) {
        if self.workspaces.is_empty() {
            self.active_scope = ActiveWorkspaceScope::DirectMessages;
            return;
        }
        match self.active_scope {
            ActiveWorkspaceScope::DirectMessages => {
                self.select_workspace(self.workspaces.len() - 1);
            }
            ActiveWorkspaceScope::Workspace(0) => self.select_dm_scope(),
            ActiveWorkspaceScope::Workspace(idx) => self.select_workspace(idx - 1),
        }
    }

    /// Toggle collapse on a category inside the active workspace.
    pub fn toggle_category_collapse(&mut self, category_rkey: &str) -> bool {
        let ActiveWorkspaceScope::Workspace(ws_idx) = self.active_scope else {
            return false;
        };
        let Some(ws) = self.workspaces.get_mut(ws_idx) else {
            return false;
        };
        if let Some(cat) = ws.categories.iter_mut().find(|c| c.rkey == category_rkey) {
            cat.collapsed = !cat.collapsed;
            return true;
        }
        false
    }

    /// Select a specific `#channel` by `conversation_id` and focus its owning workspace.
    pub fn select_workspace_channel(&mut self, convo_id: &str) -> bool {
        let Some(convo_idx) = self
            .conversations
            .iter()
            .position(|c| c.conversation_id == convo_id)
        else {
            return false;
        };
        if let Some(ws_idx) = self
            .workspaces
            .iter()
            .position(|ws| ws.channels.iter().any(|ch| ch.conversation_id == convo_id))
        {
            self.active_scope = ActiveWorkspaceScope::Workspace(ws_idx);
        }
        self.select_conversation(convo_idx);
        true
    }

    /// Select a conversation by index and reset scroll/input state.
    pub fn select_conversation(&mut self, index: usize) {
        if index < self.conversations.len() {
            self.active_convo = index;
            self.scroll_offset = 0;
            self.messages.clear();
            self.mentions.dismissed_trigger_start = None;
            self.refresh_mentions();
        }
    }

    /// Move to the next visible conversation or `#channel` in the active rail scope.
    pub fn next_conversation(&mut self) {
        let visible = match self.active_scope {
            ActiveWorkspaceScope::DirectMessages => self.visible_dm_convo_indices(),
            ActiveWorkspaceScope::Workspace(ws_idx) => {
                self.visible_workspace_channel_convo_indices(ws_idx)
            }
        };
        if !visible.is_empty() {
            let next_pos = visible
                .iter()
                .position(|&i| i == self.active_convo)
                .map(|p| (p + 1) % visible.len())
                .unwrap_or(0);
            self.select_conversation(visible[next_pos]);
        } else if !self.conversations.is_empty() {
            let next = (self.active_convo + 1) % self.conversations.len();
            self.select_conversation(next);
        }
    }

    /// Move to the previous visible conversation or `#channel` in the active rail scope.
    pub fn prev_conversation(&mut self) {
        let visible = match self.active_scope {
            ActiveWorkspaceScope::DirectMessages => self.visible_dm_convo_indices(),
            ActiveWorkspaceScope::Workspace(ws_idx) => {
                self.visible_workspace_channel_convo_indices(ws_idx)
            }
        };
        if !visible.is_empty() {
            let prev_pos = visible
                .iter()
                .position(|&i| i == self.active_convo)
                .map(|p| if p == 0 { visible.len() - 1 } else { p - 1 })
                .unwrap_or(0);
            self.select_conversation(visible[prev_pos]);
        } else if !self.conversations.is_empty() {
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

fn short_id(id: &str) -> &str {
    &id[..12.min(id.len())]
}
