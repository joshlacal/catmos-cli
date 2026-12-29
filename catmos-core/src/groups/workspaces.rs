//! Space-backed Atmosphere Group Workspaces & MLS `#channels` service for `catmos-cli`.
//!
//! All workspace metadata (`blue.catbird.chat.workspaceConfig`, `blue.catbird.chat.category`)
//! and channel directory entries (`blue.catbird.chat.channel` inside `blue.catbird.chat.channels/*`)
//! are read from and written to the group's real ATProto Spaces via `catbird_mls::WorkspaceClient`
//! (`org.atgrp.internal.createGroup` + short-lived DPoP `org.atgrp.internal.getGroupAuth`).
//!
//! Local SQLite `group_room_links` is kept strictly as an offline cache — never as the source of
//! truth when `group-host` is reachable.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use catbird_mls::client::{
    ChannelArchiveFlushReport, ChannelArchiveIndexerConfig, ChannelD1QuarantineRecord,
    ChannelEraStateDto, ChannelHistoryVisibilityDto, ChannelNotificationMode,
    ChannelScrollbackPage, ChannelVerificationProgress, PaginatedRosterPage,
    PartridgeV2GoldenVectorReport, RedeemInviteLinkResult,
};
use catbird_mls::metadata::{
    verify_two_way_workspace_binding, ChannelHistoryPolicy, ChannelPostPolicy, WorkspaceBinding,
    WorkspaceBindingStatus, WorkspaceSpaceRecordObservation, WORKSPACE_CHANNELS_SPACE_TYPE,
};
use catbird_mls::workspaces::{
    channels_space_uri, strip_static_invite_secret_from_channel_record, CategoryRecordDto,
    ChannelAuthOutageState, ChannelReconciliationOutcome, ChannelRecord, ChannelRecordDto,
    CreateChannelInput, CreateWorkspaceInput, EnableChannelsInput, JoinChannelInput,
    JoinChannelOd1cInput, JoinedGroupWithoutChannels, LocalChannelBindingInfo,
    SetWorkspaceBindingResult, WorkspaceClient, WorkspaceSummary,
    CHANNEL_AUTH_OUTAGE_BANNER_DEFAULT_MESSAGE, CHANNEL_COLLECTION, DEFAULT_CHANNELS_SKEY,
    SPACES_UNSUPPORTED_BY_PDS_MESSAGE,
};
use catbird_mls::{verify_partridge_v2_golden_vectors_json, MLSError};
use serde::{Deserialize, Serialize};

use crate::error::{CatmosError, Result};
use crate::groups::{validate_did, GroupHostConfig};
use crate::storage::db::{Database, GroupRoomLink, WorkspaceChannelCacheEntry};

/// Default Atmosphere Groups host origin for new Catbird workspaces (`Spec §4.2`, `§5.1`).
pub const DEFAULT_WORKSPACE_HOST_URL: &str = "https://groups.catbird.blue";

/// Result of listing channels for an Atmosphere Group workspace.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListedWorkspaceChannels {
    pub group_did: String,
    pub host_origin: String,
    /// `"spaces"` when fetched live from `blue.catbird.chat.channels/*` Spaces,
    /// or `"offline_cache"` when served from local SQLite `group_room_links`.
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_unreachable_reason: Option<String>,
    pub categories: Vec<CategoryRecordDto>,
    pub channels: Vec<ChannelRecordDto>,
}

/// Result of joining a Space-backed workspace `#channel`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinedWorkspaceChannel {
    pub group_did: String,
    pub channel_space_uri: String,
    pub channel_rkey: String,
    pub channel_name: String,
    pub conversation_id: String,
    pub sequencer_did: String,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

/// Output of `catmos group channel roster` (`Task W2-4`, `Spec §6.4 #1–#2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelRosterOutput {
    #[serde(flatten)]
    pub page: PaginatedRosterPage,
    /// `true` iff a pinned `rosterVersion` returned `409 SnapshotChanged` and pagination restarted
    /// automatically from page 1.
    pub snapshot_restarted: bool,
    /// Number of 60-day dormant leaves present in this response.
    pub dormant_leaf_count: usize,
    /// Whether leaves were filtered to 60-day dormant leaves only.
    pub dormant_only: bool,
}

/// Output of `catmos group channel push-level` (`Task W2-4`, `Spec §6.5`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelPushLevelOutput {
    pub conversation_id: String,
    pub level: ChannelNotificationMode,
    /// `"updated"` (POST setConversationPushLevel), `"remote"` (GET getConversationPushLevel),
    /// or `"local"` (local SQLCipher cache / >50-member default).
    pub source: String,
}

/// Output of `catmos group channel verify-status` (`Task W2-4`, `Spec §6.4 #4`, `O12`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelVerifyStatusOutput {
    #[serde(flatten)]
    pub progress: ChannelVerificationProgress,
    pub advanced_backlog: bool,
    pub quarantined_entries: Vec<ChannelD1QuarantineRecord>,
}

/// Output of `catmos group channel scrollback` (`Task W3-3`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelScrollbackOutput {
    #[serde(flatten)]
    pub page: ChannelScrollbackPage,
    pub auth_outage: ChannelAuthOutageState,
}

/// Output of `catmos group channel history-visibility` (`Task W3-3`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelHistoryVisibilityOutput {
    pub conversation_id: String,
    pub history_visibility: ChannelHistoryVisibilityDto,
    pub era_state: ChannelEraStateDto,
    pub updated_space_record: bool,
    pub invite_secret_stripped: bool,
}

/// Output of `catmos group channel era-status` (`Task W3-3`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelEraStatusOutput {
    pub era_state: ChannelEraStateDto,
    pub indexer_config: ChannelArchiveIndexerConfig,
    pub auth_outage: ChannelAuthOutageState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flush_report: Option<ChannelArchiveFlushReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyring_flushed: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyring_restored: Option<u32>,
}

/// Output of `catmos group channel set-binding` (`Task W4-2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelSetBindingOutput {
    #[serde(flatten)]
    pub result: SetWorkspaceBindingResult,
    pub od1c_enabled: bool,
    pub invite_secret_stripped: bool,
}

/// Map `catbird_mls::MLSError` into a user-friendly `CatmosError`, surfacing clear
/// `SpacesUnsupportedByPds`, `PublicReadSpaceForbidden`, and OD-1C auth messages.
pub fn map_mls_error(err: MLSError) -> CatmosError {
    match err {
        MLSError::SpacesUnsupportedByPds {
            pds_endpoint,
            reason,
        } => {
            let detail = if reason.trim().is_empty() {
                SPACES_UNSUPPORTED_BY_PDS_MESSAGE.to_owned()
            } else {
                reason
            };
            if pds_endpoint.trim().is_empty() {
                CatmosError::Other(format!("SpacesUnsupportedByPds: {detail}"))
            } else {
                CatmosError::Other(format!(
                    "SpacesUnsupportedByPds ({pds_endpoint}): {detail}"
                ))
            }
        }
        MLSError::PublicReadSpaceForbidden {
            channel_space_uri,
            reason,
        } => CatmosError::Other(format!(
            "PublicReadSpaceForbidden ({channel_space_uri}): {reason} — Workspace channels must reside in private, non-publicRead ATProto Spaces."
        )),
        MLSError::ChannelAccessDenied {
            channel_space_uri,
            reason,
        } => CatmosError::Other(format!(
            "ChannelAccessDenied ({channel_space_uri}): {reason}"
        )),
        MLSError::DelegationTokenRejected {
            channel_space_uri,
            reason,
        } => CatmosError::Other(format!(
            "DelegationTokenRejected ({channel_space_uri}): {reason}"
        )),
        MLSError::ChannelAuthRateLimited {
            channel_space_uri,
            retry_after_seconds,
            reason,
        } => CatmosError::Other(format!(
            "ChannelAuthRateLimited ({channel_space_uri}, retry after {retry_after_seconds}s): {reason}"
        )),
        other => CatmosError::Other(other.to_string()),
    }
}

/// Format a non-blocking Policy B stale-allow outage banner for CLI/TUI output.
///
/// Review Focus #4 invariant: returns `None` whenever `outage.active == false`
/// (including HTTP `429 RateLimitExceeded` with `retry_after_seconds`).
pub fn format_channel_outage_notice(
    outage: &ChannelAuthOutageState,
    now_ms: i64,
) -> Option<String> {
    if !outage.active {
        return None;
    }
    let detail = outage
        .message
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(CHANNEL_AUTH_OUTAGE_BANNER_DEFAULT_MESSAGE);
    if let Some(expires_at) = outage.stale_grace_expires_at {
        let remaining_ms = expires_at.saturating_sub(now_ms);
        if remaining_ms > 0 {
            let mins = (remaining_ms + 59_999) / 60_000;
            return Some(format!(
                "Workspace host unreachable (Policy B stale-allow grace ~{mins}m remaining): {detail}"
            ));
        }
        return Some(format!(
            "Workspace host unreachable (stale-allow grace expired): {detail}"
        ));
    }
    Some(format!(
        "Workspace host unreachable (Policy B stale-allow): {detail}"
    ))
}

/// High-level Space-backed Workspace & Channel service built directly over
/// [`catbird_mls::WorkspaceClient`], keeping SQLite `group_room_links` strictly as offline cache.
pub struct WorkspaceChannelService {
    client: WorkspaceClient,
    mls_client: Option<Arc<catbird_mls::CatbirdMlsClient>>,
    default_sequencer_did: Option<String>,
}

impl WorkspaceChannelService {
    /// Construct a full-stack service bound to an enrolled [`catbird_mls::CatbirdMlsClient`].
    pub fn from_mls_client(mls_client: Arc<catbird_mls::CatbirdMlsClient>) -> Self {
        let client = WorkspaceClient::with_mls_client(Arc::clone(&mls_client));
        Self {
            client,
            mls_client: Some(mls_client),
            default_sequencer_did: None,
        }
    }

    /// Construct a standalone Space-only service (useful for read/write Space ops and unit tests
    /// that do not require an attached MLS group store).
    pub fn standalone(client: WorkspaceClient) -> Self {
        Self {
            client,
            mls_client: None,
            default_sequencer_did: None,
        }
    }

    /// Override the fallback home delivery-service DID used when local conversation metadata omits
    /// an explicit `sequencer_did`.
    pub fn with_default_sequencer_did(mut self, did: impl Into<String>) -> Self {
        let raw = did.into();
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            self.default_sequencer_did = Some(trimmed.to_owned());
        }
        self
    }

    fn default_sequencer_did(&self) -> String {
        if let Some(ref did) = self.default_sequencer_did {
            return did.clone();
        }
        std::env::var("CATMOS_MLS_DS_DID")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "did:web:chat.catbird.blue".to_owned())
    }

    pub fn workspace_client(&self) -> &WorkspaceClient {
        &self.client
    }

    /// Resolve `(host_origin, host_did)` for an existing `group_did`:
    /// 1. Explicit `--host` / `--host-did` flags take precedence.
    /// 2. Otherwise dynamically resolves `group_did`'s DID document `#atproto_pds` (`Spec §4.2`).
    /// 3. Falls back to `CATMOS_GROUP_HOST_URL` / [`DEFAULT_WORKSPACE_HOST_URL`].
    pub fn resolve_group_host(
        &self,
        group_did: &str,
        explicit_host: Option<&str>,
        explicit_host_did: Option<&str>,
    ) -> Result<(String, String)> {
        validate_did(group_did)?;
        if let Some(raw_host) = explicit_host.map(str::trim).filter(|s| !s.is_empty()) {
            let cfg = GroupHostConfig::parse(raw_host, explicit_host_did)?;
            return Ok((
                cfg.origin.as_str().trim_end_matches('/').to_owned(),
                cfg.service_did,
            ));
        }
        if let Ok(resolved) = self.client.host_transport().resolve_group_host(group_did) {
            let did = explicit_host_did
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .unwrap_or(resolved.host_did);
            return Ok((resolved.host_origin, did));
        }
        let fallback_url = std::env::var("CATMOS_GROUP_HOST_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_WORKSPACE_HOST_URL.to_owned());
        let cfg = GroupHostConfig::parse(&fallback_url, explicit_host_did)?;
        Ok((
            cfg.origin.as_str().trim_end_matches('/').to_owned(),
            cfg.service_did,
        ))
    }

    /// Resolve `(host_origin, host_did)` for creating a new workspace (`workspace init`).
    pub fn resolve_init_host(
        explicit_host: Option<&str>,
        explicit_host_did: Option<&str>,
    ) -> Result<(String, String)> {
        let env_url = std::env::var("CATMOS_GROUP_HOST_URL")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let env_did = std::env::var("CATMOS_GROUP_HOST_DID")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let raw_url = explicit_host
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(env_url.as_deref())
            .unwrap_or(DEFAULT_WORKSPACE_HOST_URL);
        let raw_did = explicit_host_did
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(env_did.as_deref());
        let cfg = GroupHostConfig::parse(raw_url, raw_did)?;
        Ok((
            cfg.origin.as_str().trim_end_matches('/').to_owned(),
            cfg.service_did,
        ))
    }

    /// List chat-enabled Atmosphere Group workspaces discovered via `org.atgrp.authParticipate`.
    pub async fn list_workspaces(&self, db: Option<&Database>) -> Result<Vec<WorkspaceSummary>> {
        let workspaces = self
            .client
            .list_workspaces()
            .map_err(|e| CatmosError::Other(e.to_string()))?;
        if let Some(database) = db {
            for ws in &workspaces {
                let _ = database
                    .sync_workspace_channel_cache(
                        &ws.group_did,
                        &ws.host_origin,
                        &ws.categories,
                        &ws.channels,
                    )
                    .await;
            }
        }
        Ok(workspaces)
    }

    /// List joined Atmosphere Groups that do NOT yet have `blue.catbird.chat.workspace/self`.
    pub fn list_joined_groups_without_channels(&self) -> Result<Vec<JoinedGroupWithoutChannels>> {
        self.client
            .list_joined_groups_without_channels()
            .map_err(|e| CatmosError::Other(e.to_string()))
    }

    /// 1-tap Workspace creation (`org.atgrp.internal.createGroup` + `getGroupAuth` +
    /// `blue.catbird.chat.{workspace,channels}` + `#general` MLS channel), updating `group_room_links`
    /// as offline cache.
    pub async fn init_workspace(
        &self,
        input: CreateWorkspaceInput,
        db: Option<&Database>,
    ) -> Result<WorkspaceSummary> {
        let summary = self
            .client
            .create_workspace(input)
            .map_err(|e| CatmosError::Other(e.to_string()))?;
        if let Some(ref sdk) = self.mls_client {
            let _ = sdk.cache_workspace_host_hint(
                &summary.group_did,
                &summary.host_origin,
                &summary.host_did,
            );
        }
        if let Some(database) = db {
            database
                .sync_workspace_channel_cache(
                    &summary.group_did,
                    &summary.host_origin,
                    &summary.categories,
                    &summary.channels,
                )
                .await?;
        }
        Ok(summary)
    }

    /// Enable Catbird MLS channels on an existing joined Atmosphere Group (admin-only).
    pub async fn enable_channels(
        &self,
        input: EnableChannelsInput,
        db: Option<&Database>,
    ) -> Result<WorkspaceSummary> {
        let summary = self
            .client
            .enable_channels_for_group(input)
            .map_err(|e| CatmosError::Other(e.to_string()))?;
        if let Some(ref sdk) = self.mls_client {
            let _ = sdk.cache_workspace_host_hint(
                &summary.group_did,
                &summary.host_origin,
                &summary.host_did,
            );
        }
        if let Some(database) = db {
            database
                .sync_workspace_channel_cache(
                    &summary.group_did,
                    &summary.host_origin,
                    &summary.categories,
                    &summary.channels,
                )
                .await?;
        }
        Ok(summary)
    }

    /// List real `blue.catbird.chat.category` records from `blue.catbird.chat.workspace/self`.
    pub fn list_categories(
        &self,
        group_did: &str,
        host_origin: &str,
        host_did: &str,
    ) -> Result<Vec<CategoryRecordDto>> {
        validate_did(group_did)?;
        let recs = self
            .client
            .host_transport()
            .read_categories(host_origin, host_did, group_did)
            .map_err(|e| CatmosError::Other(e.to_string()))?;
        Ok(recs
            .into_iter()
            .map(|(rkey, c)| CategoryRecordDto {
                rkey,
                name: c.name,
                order: c.order,
                collapsed_by_default: c.collapsed_by_default.unwrap_or(false),
                created_at: c.created_at,
            })
            .collect())
    }

    /// Create a new `blue.catbird.chat.category` record in `blue.catbird.chat.workspace/self`.
    pub fn create_category(
        &self,
        group_did: &str,
        host_origin: &str,
        host_did: &str,
        name: String,
        order: i64,
        collapsed_by_default: bool,
    ) -> Result<CategoryRecordDto> {
        validate_did(group_did)?;
        self.client
            .create_category(
                group_did,
                host_origin,
                host_did,
                name,
                order,
                collapsed_by_default,
            )
            .map_err(|e| CatmosError::Other(e.to_string()))
    }

    /// List channels for `group_did` directly from real `blue.catbird.chat.channels/*` Spaces,
    /// refreshing SQLite `group_room_links` strictly as an offline cache. Falls back to the
    /// offline SQLite cache if `offline_only == true` or if `group-host` is unreachable.
    pub async fn list_channels(
        &self,
        group_did: &str,
        host_origin: &str,
        host_did: &str,
        db: Option<&Database>,
        offline_only: bool,
    ) -> Result<ListedWorkspaceChannels> {
        validate_did(group_did)?;

        if offline_only {
            let cached = match db {
                Some(database) => database.list_group_rooms(Some(group_did)).await?,
                None => Vec::new(),
            };
            return Ok(cached_links_to_listed(group_did, host_origin, cached, None));
        }

        match self.read_live_workspace_channels(group_did, host_origin, host_did) {
            Ok((categories, channels)) => {
                if let Some(database) = db {
                    let _ = database
                        .sync_workspace_channel_cache(
                            group_did,
                            host_origin,
                            &categories,
                            &channels,
                        )
                        .await;
                }
                Ok(ListedWorkspaceChannels {
                    group_did: group_did.to_owned(),
                    host_origin: host_origin.to_owned(),
                    source: "spaces".to_owned(),
                    host_unreachable_reason: None,
                    categories,
                    channels,
                })
            }
            Err(live_err) => {
                if let Some(database) = db {
                    let cached = database.list_group_rooms(Some(group_did)).await?;
                    if !cached.is_empty() {
                        return Ok(cached_links_to_listed(
                            group_did,
                            host_origin,
                            cached,
                            Some(live_err.to_string()),
                        ));
                    }
                }
                Err(live_err)
            }
        }
    }

    /// Create a real Space-backed encrypted `#channel` (`conversationKind = "channel"`, two-way
    /// `workspaceBinding`, unbounded invite link, and `blue.catbird.chat.channel` Space record),
    /// updating `group_room_links` as offline cache.
    pub async fn create_channel(
        &self,
        input: CreateChannelInput,
        db: Option<&Database>,
    ) -> Result<ChannelRecordDto> {
        let group_did = input.group_did.clone();
        let host_origin = input.host_origin.clone();
        let dto = self
            .client
            .create_channel(input)
            .map_err(|e| CatmosError::Other(e.to_string()))?;
        if let Some(database) = db {
            let _ = database
                .sync_workspace_channel_cache(
                    &group_did,
                    &host_origin,
                    &[],
                    std::slice::from_ref(&dto),
                )
                .await;
        }
        Ok(dto)
    }

    /// Join a Space-backed `#channel` by name (`#general` / `general`), `rkey`, or `conversation_id`.
    ///
    /// Automatically supports BOTH legacy OD-1A (`inviteLinkId`+`inviteSecret`) AND Wave 4 OD-1C
    /// linkless delegation joins (`join_channel_od1c`) whenever static `inviteSecret` has been
    /// stripped or OD-1C enforcement is enabled.
    #[allow(clippy::too_many_arguments)]
    pub async fn join_channel(
        &self,
        group_did: &str,
        host_origin: &str,
        host_did: &str,
        channel_ref: &str,
        explicit_space: Option<&str>,
        explicit_rkey: Option<&str>,
        explicit_convo_id: Option<&str>,
        explicit_sequencer: Option<&str>,
        explicit_invite_link_id: Option<&str>,
        explicit_invite_secret: Option<&str>,
        db: Option<&Database>,
    ) -> Result<JoinedWorkspaceChannel> {
        self.join_channel_with_options(
            group_did,
            host_origin,
            host_did,
            channel_ref,
            explicit_space,
            explicit_rkey,
            explicit_convo_id,
            explicit_sequencer,
            explicit_invite_link_id,
            explicit_invite_secret,
            false,
            false,
            db,
        )
        .await
    }

    /// Join a Space-backed `#channel` supporting Wave 4 OD-1C linkless delegation joins and
    /// `approvalRequired` knocks (without requiring any static `inviteSecret`), as well as legacy
    /// OD-1A invite-link redemption.
    #[allow(clippy::too_many_arguments)]
    pub async fn join_channel_with_options(
        &self,
        group_did: &str,
        host_origin: &str,
        host_did: &str,
        channel_ref: &str,
        explicit_space: Option<&str>,
        explicit_rkey: Option<&str>,
        explicit_convo_id: Option<&str>,
        explicit_sequencer: Option<&str>,
        explicit_invite_link_id: Option<&str>,
        explicit_invite_secret: Option<&str>,
        force_od1c: bool,
        approval_required: bool,
        db: Option<&Database>,
    ) -> Result<JoinedWorkspaceChannel> {
        validate_did(group_did)?;

        let (
            space_uri,
            rkey,
            name,
            convo_id,
            sequencer_did,
            invite_link_id,
            invite_secret,
            record_approval_required,
        ) = if let (Some(sp), Some(rk), Some(cid), Some(seq)) = (
            explicit_space,
            explicit_rkey,
            explicit_convo_id,
            explicit_sequencer,
        ) {
            (
                sp.to_owned(),
                rk.to_owned(),
                channel_ref.trim().trim_start_matches('#').to_owned(),
                cid.to_owned(),
                seq.to_owned(),
                explicit_invite_link_id.map(str::to_owned),
                explicit_invite_secret.map(str::to_owned),
                approval_required,
            )
        } else {
            let (_, channels) =
                self.read_live_workspace_channels(group_did, host_origin, host_did)?;
            let found =
                find_channel_by_ref(&channels, channel_ref, explicit_space).ok_or_else(|| {
                    CatmosError::Other(format!(
                        "channel `{channel_ref}` not found in workspace `{group_did}` Spaces"
                    ))
                })?;
            let lid = explicit_invite_link_id
                .map(str::to_owned)
                .or_else(|| found.invite_link_id.clone());
            let sec = explicit_invite_secret
                .map(str::to_owned)
                .or_else(|| found.invite_secret.clone());
            let rec_approval = approval_required
                || found
                    .invite_mode
                    .as_deref()
                    .is_some_and(|m| m.eq_ignore_ascii_case("approvalRequired"));
            (
                found.space_uri.clone(),
                found.rkey.clone(),
                found.name.clone(),
                found.conversation_id.clone(),
                explicit_sequencer
                    .map(str::to_owned)
                    .unwrap_or_else(|| found.sequencer_did.clone()),
                lid,
                sec,
                rec_approval,
            )
        };

        let sdk_od1c = self.mls_client.as_ref().is_some_and(|sdk| {
            sdk.is_od1c_enforcement_enabled().unwrap_or(false)
                || sdk.is_channel_od1c_enabled(&convo_id).unwrap_or(false)
        });
        let use_od1c = force_od1c
            || approval_required
            || sdk_od1c
            || invite_secret.is_none()
            || invite_link_id.is_none();

        let result: RedeemInviteLinkResult = if use_od1c {
            self.client
                .join_channel_od1c(JoinChannelOd1cInput {
                    group_did: group_did.to_owned(),
                    host_origin: host_origin.to_owned(),
                    host_did: host_did.to_owned(),
                    channel_space_uri: space_uri.clone(),
                    channel_rkey: rkey.clone(),
                    conversation_id: convo_id.clone(),
                    sequencer_did: sequencer_did.clone(),
                    approval_required: record_approval_required,
                })
                .map_err(map_mls_error)?
        } else {
            self.client
                .join_channel(JoinChannelInput {
                    group_did: group_did.to_owned(),
                    host_origin: host_origin.to_owned(),
                    host_did: host_did.to_owned(),
                    channel_space_uri: space_uri.clone(),
                    channel_rkey: rkey.clone(),
                    conversation_id: convo_id.clone(),
                    sequencer_did: sequencer_did.clone(),
                    invite_link_id: invite_link_id.unwrap_or_default(),
                    invite_secret: invite_secret.unwrap_or_default(),
                })
                .map_err(map_mls_error)?
        };

        if let Some(database) = db {
            let _ = database
                .cache_workspace_channel(&WorkspaceChannelCacheEntry {
                    group_did: group_did.to_owned(),
                    conversation_id: convo_id.clone(),
                    host_url: Some(host_origin.to_owned()),
                    label: Some(format!("#{name}")),
                    channel_space_uri: Some(space_uri.clone()),
                    channel_rkey: Some(rkey.clone()),
                    category_rkey: None,
                    category_name: None,
                    post_policy: None,
                    archived: false,
                    binding_status: Some("verified".to_owned()),
                })
                .await;
        }

        let outcome_str = format!("{:?}", result.outcome);
        Ok(JoinedWorkspaceChannel {
            group_did: group_did.to_owned(),
            channel_space_uri: space_uri,
            channel_rkey: rkey,
            channel_name: name,
            conversation_id: convo_id,
            sequencer_did,
            outcome: outcome_str,
            request_id: result.recovery_request_id,
        })
    }

    /// Archive (or unarchive) a `blue.catbird.chat.channel` record in its group Space via
    /// short-lived DPoP `org.atgrp.internal.getGroupAuth`, updating SQLite offline cache.
    #[allow(clippy::too_many_arguments)]
    pub async fn archive_channel(
        &self,
        group_did: &str,
        host_origin: &str,
        host_did: &str,
        channel_ref: &str,
        space_override: Option<&str>,
        archived: bool,
        db: Option<&Database>,
    ) -> Result<ChannelRecordDto> {
        validate_did(group_did)?;
        let (space_uri, rkey, mut record) = self.find_raw_channel_record(
            group_did,
            host_origin,
            host_did,
            channel_ref,
            space_override,
        )?;
        record.archived = Some(archived);

        let grant = self
            .client
            .host_transport()
            .get_group_auth(host_origin, host_did, group_did, &space_uri)
            .map_err(|e| CatmosError::Other(e.to_string()))?;
        let val = serde_json::to_value(&record)?;
        let _ = self
            .client
            .host_transport()
            .put_space_record_as_group(&grant, &space_uri, CHANNEL_COLLECTION, &rkey, &val)
            .map_err(|e| CatmosError::Other(e.to_string()))?;

        let local_bindings = self.collect_local_bindings();
        let binding_status =
            verify_channel_binding_status(group_did, &space_uri, &rkey, &record, &local_bindings);
        let dto = ChannelRecordDto::from_record(rkey, space_uri, record, binding_status);
        if let Some(database) = db {
            let _ = database
                .sync_workspace_channel_cache(
                    group_did,
                    host_origin,
                    &[],
                    std::slice::from_ref(&dto),
                )
                .await;
        }
        Ok(dto)
    }

    /// Reconcile workspace channel membership and rotate invite links (`Spec §5.5`).
    ///
    /// - If `ejected_did` is provided, executes cross-channel ejection reconciliation across every
    ///   channel Space the ejected member could read (`WorkspaceClient::reconcile_workspace_ejection`).
    /// - If `channel_ref` is provided, reconciles that single channel (`reconcile_workspace_channel`).
    /// - Otherwise reconciles every workspace channel found in the group's channel Spaces.
    #[allow(clippy::too_many_arguments)]
    pub async fn reconcile_channels(
        &self,
        group_did: &str,
        host_origin: &str,
        host_did: &str,
        channel_ref: Option<&str>,
        ejected_did: Option<&str>,
        db: Option<&Database>,
    ) -> Result<Vec<ChannelReconciliationOutcome>> {
        validate_did(group_did)?;
        let outcomes = if let Some(target_did) =
            ejected_did.map(str::trim).filter(|s| !s.is_empty())
        {
            validate_did(target_did)?;
            self.client
                .reconcile_workspace_ejection(group_did, host_origin, host_did, target_did, None)
                .map_err(|e| CatmosError::Other(e.to_string()))?
        } else {
            let (_, channels) =
                self.read_live_workspace_channels(group_did, host_origin, host_did)?;
            let targets: Vec<&ChannelRecordDto> =
                if let Some(cref) = channel_ref.map(str::trim).filter(|s| !s.is_empty()) {
                    let ch = find_channel_by_ref(&channels, cref, None).ok_or_else(|| {
                        CatmosError::Other(format!(
                            "channel `{cref}` not found in workspace `{group_did}`"
                        ))
                    })?;
                    vec![ch]
                } else {
                    channels.iter().collect()
                };

            let mut results = Vec::with_capacity(targets.len());
            for ch in targets {
                let outcome = self
                    .client
                    .reconcile_workspace_channel(
                        group_did,
                        host_origin,
                        host_did,
                        &ch.space_uri,
                        &ch.rkey,
                        &ch.conversation_id,
                    )
                    .map_err(|e| CatmosError::Other(e.to_string()))?;
                results.push(outcome);
            }
            results
        };

        // Refresh offline cache after reconciliation.
        if let Some(database) = db {
            if let Ok((categories, channels)) =
                self.read_live_workspace_channels(group_did, host_origin, host_did)
            {
                let _ = database
                    .sync_workspace_channel_cache(group_did, host_origin, &categories, &channels)
                    .await;
            }
        }

        Ok(outcomes)
    }

    // -----------------------------------------------------------------------
    // Wave 2 Scalable MLS Channels (`Task W2-4`): Paginated Roster, Push Level,
    // and Scheduled D-1 Verification Status
    // -----------------------------------------------------------------------

    /// Resolve a channel reference (`#name`, `rkey`, or MLS `conversation_id`) within a workspace
    /// (or accept a direct `conversation_id` when `group_did` is omitted).
    pub async fn resolve_channel_conversation_id(
        &self,
        group_did: Option<&str>,
        host_origin: Option<&str>,
        host_did: Option<&str>,
        channel_or_convo: &str,
        space_override: Option<&str>,
        db: Option<&Database>,
    ) -> Result<String> {
        let trimmed = channel_or_convo.trim();
        if trimmed.is_empty() {
            return Err(CatmosError::Config(
                "channel reference or conversation ID must not be empty".into(),
            ));
        }
        let Some(gdid) = group_did.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(trimmed.to_owned());
        };
        validate_did(gdid)?;
        let (origin, hdid) = self.resolve_group_host(gdid, host_origin, host_did)?;
        let listed = self.list_channels(gdid, &origin, &hdid, db, false).await?;
        if let Some(found) = find_channel_by_ref(&listed.channels, trimmed, space_override) {
            return Ok(found.conversation_id.clone());
        }
        if uuid::Uuid::parse_str(trimmed).is_ok() {
            return Ok(trimmed.to_owned());
        }
        Err(CatmosError::Other(format!(
            "channel `{trimmed}` not found in workspace `{gdid}`"
        )))
    }

    /// Fetch a paginated channel roster page (or full verified roster when `fetch_all == true`),
    /// automatically restarting from page 1 on HTTP `409 SnapshotChanged` (`Spec §6.4 #1`).
    pub fn fetch_channel_roster(
        &self,
        conversation_id: &str,
        cursor: Option<&str>,
        limit: Option<u32>,
        roster_version: Option<i64>,
        fetch_all: bool,
        dormant_only: bool,
    ) -> Result<ChannelRosterOutput> {
        let sdk = self.mls_client.as_ref().ok_or_else(|| {
            CatmosError::Other("MLS client required to fetch channel roster".into())
        })?;
        let (mut page, snapshot_restarted) = if fetch_all {
            let full = sdk
                .fetch_complete_conversation_roster(conversation_id)
                .map_err(|e| CatmosError::Other(e.to_string()))?;
            (full, false)
        } else {
            match sdk.get_conversation_roster_page(conversation_id, cursor, limit, roster_version) {
                Ok(p) => (p, false),
                Err(catbird_mls::MLSError::InvalidState(ref code)) if code == "SnapshotChanged" => {
                    let restarted = sdk
                        .get_conversation_roster_page(conversation_id, None, limit, None)
                        .map_err(|e| CatmosError::Other(e.to_string()))?;
                    (restarted, true)
                }
                Err(e) => return Err(CatmosError::Other(e.to_string())),
            }
        };

        let dormant_leaf_count = page
            .leaves
            .iter()
            .filter(|l| l.is_dormant || l.device_status.eq_ignore_ascii_case("dormant"))
            .count();
        if dormant_only {
            page.leaves
                .retain(|l| l.is_dormant || l.device_status.eq_ignore_ascii_case("dormant"));
            let dormant_dids: BTreeSet<String> =
                page.leaves.iter().map(|l| l.user_did.clone()).collect();
            page.participants
                .retain(|p| dormant_dids.contains(&p.user_did));
        }

        Ok(ChannelRosterOutput {
            page,
            snapshot_restarted,
            dormant_leaf_count,
            dormant_only,
        })
    }

    /// Get or update this device's per-channel push notification mode (`all | mentions | muted`,
    /// defaulting to `mentions` when `> 50` members; calls `set/getConversationPushLevel`).
    pub fn channel_push_level(
        &self,
        conversation_id: &str,
        set_mode: Option<ChannelNotificationMode>,
        local_only: bool,
    ) -> Result<ChannelPushLevelOutput> {
        let sdk = self.mls_client.as_ref().ok_or_else(|| {
            CatmosError::Other("MLS client required to inspect or set channel push level".into())
        })?;
        if let Some(mode) = set_mode {
            let confirmed = sdk
                .set_channel_notification_mode(conversation_id, mode)
                .map_err(|e| CatmosError::Other(e.to_string()))?;
            return Ok(ChannelPushLevelOutput {
                conversation_id: conversation_id.to_owned(),
                level: confirmed,
                source: "updated".to_owned(),
            });
        }
        if !local_only {
            if let Ok(remote) = sdk.fetch_channel_notification_mode(conversation_id) {
                return Ok(ChannelPushLevelOutput {
                    conversation_id: conversation_id.to_owned(),
                    level: remote,
                    source: "remote".to_owned(),
                });
            }
        }
        let local = sdk
            .get_channel_notification_mode(conversation_id)
            .map_err(|e| CatmosError::Other(e.to_string()))?;
        Ok(ChannelPushLevelOutput {
            conversation_id: conversation_id.to_owned(),
            level: local,
            source: "local".to_owned(),
        })
    }

    /// Inspect (and optionally advance) non-blocking background `D-1` device-key verification
    /// progress and `O12` quarantined entries for a channel (`Spec §6.4 #4`).
    pub fn channel_verify_status(
        &self,
        conversation_id: &str,
        advance_backlog: bool,
        max_dids: Option<u32>,
    ) -> Result<ChannelVerifyStatusOutput> {
        let sdk = self.mls_client.as_ref().ok_or_else(|| {
            CatmosError::Other("MLS client required to inspect D-1 verification status".into())
        })?;
        let progress = if advance_backlog {
            sdk.advance_channel_d1_verification_backlog(conversation_id, max_dids)
                .map_err(|e| CatmosError::Other(e.to_string()))?
        } else {
            sdk.get_channel_verification_progress(conversation_id)
                .map_err(|e| CatmosError::Other(e.to_string()))?
        };
        let quarantined_entries = sdk
            .list_channel_d1_quarantined_entries(conversation_id)
            .map_err(|e| CatmosError::Other(e.to_string()))?;
        Ok(ChannelVerifyStatusOutput {
            progress,
            advanced_backlog: advance_backlog,
            quarantined_entries,
        })
    }

    // -----------------------------------------------------------------------
    // Wave 3 Partridge v2 Scrollback, History Visibility & Era Management
    // -----------------------------------------------------------------------

    /// Fetch 1 page of verified Partridge v2 channel scrollback (`ArchiveIndexer` 1-request path
    /// with transparent `PerEraOwnerShards` fallback on gaps, tamper rejection, or 503 outage).
    #[allow(clippy::too_many_arguments)]
    pub fn channel_scrollback(
        &self,
        conversation_id: &str,
        before_seq: Option<u64>,
        after_seq: Option<u64>,
        era_id: Option<u64>,
        limit: Option<u32>,
        indexer_did: Option<String>,
        indexer_endpoint: Option<String>,
    ) -> Result<ChannelScrollbackOutput> {
        let sdk = self.mls_client.as_ref().ok_or_else(|| {
            CatmosError::Other("MLS client required to fetch channel scrollback".into())
        })?;
        if indexer_did.is_some() || indexer_endpoint.is_some() {
            sdk.set_channel_archive_indexer_config(conversation_id, indexer_did, indexer_endpoint)
                .map_err(map_mls_error)?;
        }
        let page = sdk
            .fetch_channel_scrollback_page(conversation_id, before_seq, after_seq, era_id, limit)
            .map_err(map_mls_error)?;
        let auth_outage = sdk
            .get_channel_auth_outage_state(conversation_id)
            .unwrap_or_default();
        Ok(ChannelScrollbackOutput { page, auth_outage })
    }

    /// Inspect or update a channel's Partridge v2 `historyVisibility`
    /// (`shared` | `rollingDays` | `fromJoin`). When workspace coordinates are provided alongside
    /// a `set_visibility`, updates the `blue.catbird.chat.channel` Space record via `getGroupAuth`
    /// and strips any legacy static `inviteSecret` if OD-1C enforcement is active.
    pub fn channel_history_visibility(
        &self,
        conversation_id: &str,
        set_visibility: Option<ChannelHistoryVisibilityDto>,
        space_update: Option<(&str, &str, &str, &str, &str)>,
    ) -> Result<ChannelHistoryVisibilityOutput> {
        let sdk = self.mls_client.as_ref().ok_or_else(|| {
            CatmosError::Other(
                "MLS client required to inspect or set channel history visibility".into(),
            )
        })?;
        let mut updated_space_record = false;
        let mut invite_secret_stripped = false;

        let era_state = if let Some(vis) = set_visibility {
            if let Some((group_did, host_origin, host_did, channel_space_uri, channel_rkey)) =
                space_update
            {
                let ht = self.client.host_transport();
                let recs = ht
                    .read_channels_in_space(host_origin, host_did, group_did, channel_space_uri)
                    .map_err(map_mls_error)?;
                if let Some((_, mut rec)) = recs.into_iter().find(|(rk, _)| rk == channel_rkey) {
                    rec.history_visibility = vis.to_workspace_record();
                    let od1c_on = sdk.is_od1c_enforcement_enabled().unwrap_or(false)
                        || sdk
                            .is_channel_od1c_enabled(conversation_id)
                            .unwrap_or(false);
                    invite_secret_stripped =
                        strip_static_invite_secret_from_channel_record(&mut rec, od1c_on);
                    let grant = ht
                        .get_group_auth(host_origin, host_did, group_did, channel_space_uri)
                        .map_err(map_mls_error)?;
                    let val = serde_json::to_value(&rec)?;
                    ht.put_space_record_as_group(
                        &grant,
                        channel_space_uri,
                        CHANNEL_COLLECTION,
                        channel_rkey,
                        &val,
                    )
                    .map_err(map_mls_error)?;
                    updated_space_record = true;
                }
            }
            sdk.set_channel_history_visibility(conversation_id, vis)
                .map_err(map_mls_error)?
        } else {
            sdk.get_channel_era_state(conversation_id)
                .map_err(map_mls_error)?
        };

        Ok(ChannelHistoryVisibilityOutput {
            conversation_id: conversation_id.to_owned(),
            history_visibility: era_state.history_visibility,
            era_state,
            updated_space_record,
            invite_secret_stripped,
        })
    }

    /// Inspect Partridge v2 era state, Archive Indexer config, and Policy B stale-allow outage
    /// state, optionally flushing pending v2 batches or flushing/restoring `channelKeyring`.
    pub fn channel_era_status(
        &self,
        conversation_id: &str,
        flush_archive: bool,
        flush_keyring: bool,
        restore_keyring: bool,
    ) -> Result<ChannelEraStatusOutput> {
        let sdk = self.mls_client.as_ref().ok_or_else(|| {
            CatmosError::Other("MLS client required to inspect channel era status".into())
        })?;
        let flush_report = if flush_archive {
            Some(
                sdk.flush_channel_archive_v2(conversation_id)
                    .map_err(map_mls_error)?,
            )
        } else {
            None
        };
        let keyring_flushed = if flush_keyring {
            Some(
                sdk.flush_channel_keyring_to_mailbox(conversation_id, true)
                    .map_err(map_mls_error)?,
            )
        } else {
            None
        };
        let keyring_restored = if restore_keyring {
            Some(
                sdk.restore_channel_keyring_from_mailbox(conversation_id)
                    .map_err(map_mls_error)?,
            )
        } else {
            None
        };
        let era_state = sdk
            .get_channel_era_state(conversation_id)
            .map_err(map_mls_error)?;
        let indexer_config = sdk
            .get_channel_archive_indexer_config(conversation_id)
            .unwrap_or_default();
        let auth_outage = sdk
            .get_channel_auth_outage_state(conversation_id)
            .unwrap_or_default();
        Ok(ChannelEraStatusOutput {
            era_state,
            indexer_config,
            auth_outage,
            flush_report,
            keyring_flushed,
            keyring_restored,
        })
    }

    /// Trigger an explicit signed `eraRoll: true` commit for `conversation_id`.
    pub fn channel_era_roll(&self, conversation_id: &str) -> Result<ChannelEraStateDto> {
        let sdk = self.mls_client.as_ref().ok_or_else(|| {
            CatmosError::Other("MLS client required to trigger channel era-roll".into())
        })?;
        sdk.request_channel_era_roll(conversation_id)
            .map_err(map_mls_error)
    }

    /// Cross-language verification against `labyrinth/vectors/partridge_v2_channel_eras.json`.
    pub fn verify_partridge_v2_golden_vectors(
        vectors_json: &str,
    ) -> Result<PartridgeV2GoldenVectorReport> {
        verify_partridge_v2_golden_vectors_json(vectors_json).map_err(map_mls_error)
    }

    // -----------------------------------------------------------------------
    // Wave 4 OD-1C Server-Side Delegation-Token Enforcement & Outage Signaling
    // -----------------------------------------------------------------------

    /// Admin-signed `setWorkspaceBinding` transition registering `(groupDid, channelSpaceUri)` on
    /// `mls-ds` (fails closed on `PublicReadSpaceForbidden`). Optionally strips static
    /// `inviteSecret` from the channel Space record.
    pub fn set_channel_workspace_binding(
        &self,
        conversation_id: &str,
        binding: WorkspaceBinding,
        strip_secret_host: Option<(&str, &str)>,
    ) -> Result<ChannelSetBindingOutput> {
        let sdk = self.mls_client.as_ref().ok_or_else(|| {
            CatmosError::Other("MLS client required to register workspace binding".into())
        })?;
        let result = sdk
            .set_workspace_binding(conversation_id, binding.clone())
            .map_err(map_mls_error)?;
        let _ = sdk.set_channel_od1c_enabled(conversation_id, true);

        let mut invite_secret_stripped = false;
        if let Some((host_origin, host_did)) = strip_secret_host {
            let stripped = self
                .client
                .strip_channel_invite_secret(
                    &binding.group_did,
                    host_origin,
                    host_did,
                    &binding.channel_space_uri,
                    &binding.channel_rkey,
                )
                .map_err(map_mls_error)?;
            invite_secret_stripped = stripped.invite_secret.is_none();
        }

        Ok(ChannelSetBindingOutput {
            result,
            od1c_enabled: true,
            invite_secret_stripped,
        })
    }

    /// Strip any legacy static `inviteSecret` from a channel's `blue.catbird.chat.channel` Space
    /// record and migrate `joinAccess` to `#delegationAccess`.
    pub fn strip_channel_invite_secret(
        &self,
        group_did: &str,
        host_origin: &str,
        host_did: &str,
        channel_ref: &str,
        space_override: Option<&str>,
    ) -> Result<ChannelRecordDto> {
        validate_did(group_did)?;
        let (space_uri, rkey, _) = self.find_raw_channel_record(
            group_did,
            host_origin,
            host_did,
            channel_ref,
            space_override,
        )?;
        self.client
            .strip_channel_invite_secret(group_did, host_origin, host_did, &space_uri, &rkey)
            .map_err(map_mls_error)
    }

    /// Enable or disable global or per-channel `OD-1C` delegation-token enforcement.
    pub fn set_od1c_enforcement(
        &self,
        conversation_id: Option<&str>,
        enabled: bool,
    ) -> Result<bool> {
        let sdk = self.mls_client.as_ref().ok_or_else(|| {
            CatmosError::Other("MLS client required to toggle OD-1C enforcement".into())
        })?;
        match conversation_id {
            Some(cid) => {
                sdk.set_channel_od1c_enabled(cid, enabled)
                    .map_err(map_mls_error)?;
                sdk.is_channel_od1c_enabled(cid).map_err(map_mls_error)
            }
            None => {
                sdk.set_od1c_enforcement_enabled(enabled)
                    .map_err(map_mls_error)?;
                sdk.is_od1c_enforcement_enabled().map_err(map_mls_error)
            }
        }
    }

    /// Inspect whether global or per-channel `OD-1C` delegation-token enforcement is enabled.
    pub fn is_od1c_enforcement_enabled(&self, conversation_id: Option<&str>) -> Result<bool> {
        let sdk = self.mls_client.as_ref().ok_or_else(|| {
            CatmosError::Other("MLS client required to inspect OD-1C enforcement".into())
        })?;
        match conversation_id {
            Some(cid) => sdk.is_channel_od1c_enabled(cid).map_err(map_mls_error),
            None => sdk.is_od1c_enforcement_enabled().map_err(map_mls_error),
        }
    }

    /// Read Policy B stale-allow outage banner state for `conversation_id`.
    pub fn channel_auth_outage_state(
        &self,
        conversation_id: &str,
    ) -> Result<ChannelAuthOutageState> {
        let sdk = self.mls_client.as_ref().ok_or_else(|| {
            CatmosError::Other("MLS client required to read channel auth outage state".into())
        })?;
        sdk.get_channel_auth_outage_state(conversation_id)
            .map_err(map_mls_error)
    }

    /// Resolve a workspace channel's full `(space_uri, rkey, conversation_id, history_policy, post_policy)`
    /// for CLI subcommands like `set-binding` and `history-visibility`.
    pub async fn resolve_channel_record_coords(
        &self,
        group_did: &str,
        host_origin: &str,
        host_did: &str,
        channel_ref: &str,
        space_override: Option<&str>,
        db: Option<&Database>,
    ) -> Result<ChannelRecordDto> {
        validate_did(group_did)?;
        let listed = self
            .list_channels(group_did, host_origin, host_did, db, false)
            .await?;
        find_channel_by_ref(&listed.channels, channel_ref, space_override)
            .cloned()
            .ok_or_else(|| {
                CatmosError::Other(format!(
                    "channel `{channel_ref}` not found in workspace `{group_did}` Spaces"
                ))
            })
    }

    fn read_live_workspace_channels(
        &self,
        group_did: &str,
        host_origin: &str,
        host_did: &str,
    ) -> Result<(Vec<CategoryRecordDto>, Vec<ChannelRecordDto>)> {
        let ht = self.client.host_transport();
        let config = ht
            .read_workspace_config(host_origin, host_did, group_did)
            .map_err(|e| CatmosError::Other(e.to_string()))?;

        let categories: Vec<CategoryRecordDto> = ht
            .read_categories(host_origin, host_did, group_did)
            .unwrap_or_default()
            .into_iter()
            .map(|(rkey, c)| CategoryRecordDto {
                rkey,
                name: c.name,
                order: c.order,
                collapsed_by_default: c.collapsed_by_default.unwrap_or(false),
                created_at: c.created_at,
            })
            .collect();

        let mut space_uris: BTreeSet<String> = BTreeSet::new();
        if let Some(ref cfg) = config {
            space_uris.insert(cfg.default_channel_space.clone());
        } else {
            space_uris.insert(channels_space_uri(group_did, DEFAULT_CHANNELS_SKEY));
        }
        if let Ok(group_resp) = ht.get_group(host_origin, host_did, group_did) {
            for sp in group_resp.spaces.unwrap_or_default() {
                if sp.space_type.as_str() == WORKSPACE_CHANNELS_SPACE_TYPE {
                    space_uris.insert(sp.uri.as_str().to_owned());
                }
            }
        }

        let local_bindings = self.collect_local_bindings();
        let mut channels = Vec::new();
        for space_uri in space_uris {
            let recs = ht
                .read_channels_in_space(host_origin, host_did, group_did, &space_uri)
                .map_err(|e| CatmosError::Other(e.to_string()))?;
            for (rkey, rec) in recs {
                let status = verify_channel_binding_status(
                    group_did,
                    &space_uri,
                    &rkey,
                    &rec,
                    &local_bindings,
                );
                channels.push(ChannelRecordDto::from_record(
                    rkey,
                    space_uri.clone(),
                    rec,
                    status,
                ));
            }
        }
        channels.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.name.cmp(&b.name)));
        Ok((categories, channels))
    }

    fn find_raw_channel_record(
        &self,
        group_did: &str,
        host_origin: &str,
        host_did: &str,
        channel_ref: &str,
        space_override: Option<&str>,
    ) -> Result<(String, String, ChannelRecord)> {
        let ht = self.client.host_transport();
        let mut space_uris: BTreeSet<String> = BTreeSet::new();
        if let Some(explicit) = space_override.map(str::trim).filter(|s| !s.is_empty()) {
            space_uris.insert(explicit.to_owned());
        } else {
            if let Ok(Some(cfg)) = ht.read_workspace_config(host_origin, host_did, group_did) {
                space_uris.insert(cfg.default_channel_space);
            } else {
                space_uris.insert(channels_space_uri(group_did, DEFAULT_CHANNELS_SKEY));
            }
            if let Ok(group_resp) = ht.get_group(host_origin, host_did, group_did) {
                for sp in group_resp.spaces.unwrap_or_default() {
                    if sp.space_type.as_str() == WORKSPACE_CHANNELS_SPACE_TYPE {
                        space_uris.insert(sp.uri.as_str().to_owned());
                    }
                }
            }
        }

        let needle = channel_ref.trim();
        let bare = needle.trim_start_matches('#');
        for space_uri in space_uris {
            let Ok(recs) = ht.read_channels_in_space(host_origin, host_did, group_did, &space_uri)
            else {
                continue;
            };
            for (rkey, rec) in recs {
                if rkey == needle
                    || rec.conversation_id == needle
                    || rec.name.eq_ignore_ascii_case(bare)
                    || rec.name.eq_ignore_ascii_case(needle)
                {
                    return Ok((space_uri, rkey, rec));
                }
            }
        }

        Err(CatmosError::Other(format!(
            "channel `{channel_ref}` not found in workspace `{group_did}` Spaces"
        )))
    }

    fn collect_local_bindings(&self) -> BTreeMap<String, LocalChannelBindingInfo> {
        let Some(ref sdk) = self.mls_client else {
            return BTreeMap::new();
        };
        let Ok(convos) = sdk.list_conversations(None, 2_000) else {
            return BTreeMap::new();
        };
        let mut out = BTreeMap::new();
        for convo in convos {
            let binding = sdk
                .get_group_metadata(&convo.conversation_id)
                .ok()
                .flatten()
                .and_then(|row| {
                    serde_json::from_str::<catbird_mls::metadata::GroupMetadataV1>(
                        &row.metadata_json,
                    )
                    .ok()
                    .and_then(|m| m.workspace_binding)
                });
            if binding.is_some() {
                let seq_did = if convo.sequencer_did.is_empty() {
                    self.default_sequencer_did()
                } else {
                    convo.sequencer_did
                };
                out.insert(
                    convo.conversation_id,
                    LocalChannelBindingInfo {
                        workspace_binding: binding,
                        role_at_origin: Some("admin".to_owned()),
                        sequencer_did: seq_did,
                    },
                );
            }
        }
        out
    }
}

fn verify_channel_binding_status(
    group_did: &str,
    space_uri: &str,
    rkey: &str,
    rec: &ChannelRecord,
    local_bindings: &BTreeMap<String, LocalChannelBindingInfo>,
) -> WorkspaceBindingStatus {
    match local_bindings.get(&rec.conversation_id) {
        Some(local) => verify_two_way_workspace_binding(
            &rec.conversation_id,
            &local.sequencer_did,
            local.workspace_binding.as_ref(),
            local.role_at_origin.as_deref(),
            WorkspaceSpaceRecordObservation::Found {
                group_did,
                channel_space_uri: space_uri,
                channel_rkey: rkey,
                record_conversation_id: &rec.conversation_id,
                record_sequencer_did: &rec.sequencer_did,
            },
        ),
        None => WorkspaceBindingStatus::UnverifiedWorkspaceBinding {
            reason: "channel not yet joined locally; two-way binding will be verified upon join"
                .into(),
        },
    }
}

fn find_channel_by_ref<'a>(
    channels: &'a [ChannelRecordDto],
    channel_ref: &str,
    space_override: Option<&str>,
) -> Option<&'a ChannelRecordDto> {
    let needle = channel_ref.trim();
    let bare = needle.trim_start_matches('#');
    channels.iter().find(|ch| {
        let space_ok = space_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none_or(|sp| ch.space_uri == sp);
        space_ok
            && (ch.rkey == needle
                || ch.conversation_id == needle
                || ch.name.eq_ignore_ascii_case(bare)
                || ch.name.eq_ignore_ascii_case(needle))
    })
}

fn cached_links_to_listed(
    group_did: &str,
    host_origin: &str,
    links: Vec<GroupRoomLink>,
    host_unreachable_reason: Option<String>,
) -> ListedWorkspaceChannels {
    let mut categories_map: BTreeMap<String, CategoryRecordDto> = BTreeMap::new();
    let mut channels = Vec::with_capacity(links.len());

    for (idx, link) in links.into_iter().enumerate() {
        if let (Some(rk), Some(cname)) = (&link.category_rkey, &link.category_name) {
            categories_map
                .entry(rk.clone())
                .or_insert_with(|| CategoryRecordDto {
                    rkey: rk.clone(),
                    name: cname.clone(),
                    order: (idx as i64 + 1) * 100,
                    collapsed_by_default: false,
                    created_at: link.linked_at.clone(),
                });
        }
        let name = link
            .label
            .as_deref()
            .unwrap_or(&link.conversation_id)
            .trim_start_matches('#')
            .to_owned();
        let post_policy = link
            .post_policy
            .as_deref()
            .and_then(|s| ChannelPostPolicy::from_wire_str(s).ok())
            .unwrap_or(ChannelPostPolicy::AllMembers);
        let binding_status = match link.binding_status.as_deref() {
            Some("verified") => WorkspaceBindingStatus::Verified,
            Some("channel_unlinked") => WorkspaceBindingStatus::ChannelUnlinked,
            Some("host_unreachable") => WorkspaceBindingStatus::HostUnreachable {
                reason: host_unreachable_reason
                    .clone()
                    .unwrap_or_else(|| "offline cache".into()),
            },
            _ => WorkspaceBindingStatus::HostUnreachable {
                reason: host_unreachable_reason
                    .clone()
                    .unwrap_or_else(|| "offline cache".into()),
            },
        };
        channels.push(ChannelRecordDto {
            rkey: link
                .channel_rkey
                .unwrap_or_else(|| link.conversation_id.clone()),
            space_uri: link
                .channel_space_uri
                .unwrap_or_else(|| channels_space_uri(group_did, DEFAULT_CHANNELS_SKEY)),
            channel_mode: "mls".to_owned(),
            conversation_id: link.conversation_id,
            sequencer_did: String::new(),
            category_rkey: link.category_rkey,
            name,
            topic: None,
            order: (idx as i64 + 1) * 100,
            history_policy: ChannelHistoryPolicy::Shared,
            rolling_days: None,
            post_policy,
            invite_link_id: None,
            invite_secret: None,
            invite_mode: None,
            archived: link.archived,
            created_at: link.linked_at,
            binding_status,
        });
    }

    ListedWorkspaceChannels {
        group_did: group_did.to_owned(),
        host_origin: host_origin.to_owned(),
        source: "offline_cache".to_owned(),
        host_unreachable_reason,
        categories: categories_map.into_values().collect(),
        channels,
    }
}

/// Parse CLI `--history` string (`shared` or `from-join` / `fromJoin`).
pub fn parse_history_policy(raw: &str) -> Result<ChannelHistoryPolicy> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "shared" => Ok(ChannelHistoryPolicy::Shared),
        "from-join" | "from_join" | "fromjoin" => Ok(ChannelHistoryPolicy::FromJoin),
        other => Err(CatmosError::Config(format!(
            "invalid history policy '{other}' (expected 'shared' or 'from-join')"
        ))),
    }
}

/// Parse CLI `--post-policy` string (`all-members`, `moderators-and-admins`, `admins-only`).
pub fn parse_post_policy(raw: &str) -> Result<ChannelPostPolicy> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "all-members" | "all_members" | "allmembers" | "all" => Ok(ChannelPostPolicy::AllMembers),
        "moderators-and-admins" | "moderators_and_admins" | "moderatorsandadmins" | "mods" => {
            Ok(ChannelPostPolicy::ModeratorsAndAdmins)
        }
        "admins-only" | "admins_only" | "adminsonly" | "admins" => {
            Ok(ChannelPostPolicy::AdminsOnly)
        }
        other => Err(CatmosError::Config(format!(
            "invalid post policy '{other}' (expected 'all-members', 'moderators-and-admins', or 'admins-only')"
        ))),
    }
}

/// Parse CLI push notification mode (`all`, `mentions`, or `muted`).
pub fn parse_notification_mode(raw: &str) -> Result<ChannelNotificationMode> {
    ChannelNotificationMode::from_wire_str(&raw.trim().to_ascii_lowercase()).map_err(|_| {
        CatmosError::Config(format!(
            "invalid notification mode '{raw}' (expected 'all', 'mentions', or 'muted')"
        ))
    })
}

/// Parse CLI Partridge v2 `historyVisibility` (`shared`, `rolling-days <N>`, or `from-join`).
pub fn parse_history_visibility(
    raw: &str,
    rolling_days: Option<u32>,
) -> Result<ChannelHistoryVisibilityDto> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "shared" => match rolling_days {
            Some(days) if days > 0 => Ok(ChannelHistoryVisibilityDto::RollingDays {
                rolling_days: days,
            }),
            Some(0) => Err(CatmosError::Config(
                "rolling-days must be a positive integer >= 1".into(),
            )),
            None => Ok(ChannelHistoryVisibilityDto::Shared),
            _ => unreachable!(),
        },
        "rolling-days" | "rolling_days" | "rollingdays" | "rolling" => {
            let days = rolling_days.ok_or_else(|| {
                CatmosError::Config(
                    "rolling-days requires a positive day count <N> (e.g. `rolling-days 30`)".into(),
                )
            })?;
            if days == 0 {
                return Err(CatmosError::Config(
                    "rolling-days must be a positive integer >= 1".into(),
                ));
            }
            Ok(ChannelHistoryVisibilityDto::RollingDays { rolling_days: days })
        }
        "from-join" | "from_join" | "fromjoin" => Ok(ChannelHistoryVisibilityDto::FromJoin),
        other => Err(CatmosError::Config(format!(
            "invalid history visibility '{other}' (expected 'shared', 'rolling-days <N>', or 'from-join')"
        ))),
    }
}

/// Render a short CLI/TUI label for a [`ChannelHistoryVisibilityDto`].
pub fn format_history_visibility_short(vis: ChannelHistoryVisibilityDto) -> String {
    match vis {
        ChannelHistoryVisibilityDto::Shared => "shared".to_owned(),
        ChannelHistoryVisibilityDto::RollingDays { rolling_days } => {
            format!("rolling:{rolling_days}d")
        }
        ChannelHistoryVisibilityDto::FromJoin => "from-join".to_owned(),
    }
}

/// Normalize a workspace handle label or full handle under `host_origin`.
pub fn resolve_workspace_handle(handle_or_label: &str, host_origin: &str) -> Result<String> {
    let url = url::Url::parse(host_origin)
        .map_err(|e| CatmosError::Config(format!("invalid host origin '{host_origin}': {e}")))?;
    let handle = crate::groups::resolve_provision_handle(handle_or_label, &url)?;
    Ok(handle.as_str().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use catbird_mls::client::{
        PlatformHttpHeader, PlatformHttpRequest, PlatformHttpResponse, PlatformTransport,
    };
    use catbird_mls::workspaces::{
        workspace_space_uri, ChannelHistoryVisibilityRecord, ChannelJoinAccessRecord,
        WORKSPACE_CONFIG_COLLECTION,
    };
    use catbird_mls::MLSError;
    use serde_json::{json, Value};
    use std::collections::HashMap;
    use std::sync::Mutex;

    const TEST_GROUP_DID: &str = "did:plc:wsgroup11111111111111111";
    const TEST_MEMBER_DID: &str = "did:plc:wsmember1111111111111111";
    const TEST_HOST_ORIGIN: &str = "https://groups.catbird.blue";
    const TEST_HOST_DID: &str = "did:web:groups.catbird.blue";
    const TEST_PDS: &str = "https://swan.place";

    #[derive(Default)]
    struct MockSpaceHostState {
        offline: bool,
        space_records: BTreeMap<String, BTreeMap<(String, String), Value>>,
    }

    struct MockSpaceTransport {
        state: Arc<Mutex<MockSpaceHostState>>,
    }

    impl MockSpaceTransport {
        fn ok_json(val: Value) -> PlatformHttpResponse {
            PlatformHttpResponse {
                status: 200,
                headers: vec![PlatformHttpHeader {
                    name: "content-type".into(),
                    value: "application/json".into(),
                }],
                body: serde_json::to_vec(&val).unwrap(),
            }
        }
    }

    fn parse_query(url: &str) -> HashMap<String, String> {
        let mut map = HashMap::new();
        let Some((_, q)) = url.split_once('?') else {
            return map;
        };
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let dec = url::form_urlencoded::parse(format!("{k}={v}").as_bytes())
                    .next()
                    .map(|(dk, dv)| (dk.into_owned(), dv.into_owned()));
                if let Some((dk, dv)) = dec {
                    map.insert(dk, dv);
                }
            }
        }
        map
    }

    impl PlatformTransport for MockSpaceTransport {
        fn execute_http(
            &self,
            req: PlatformHttpRequest,
        ) -> std::result::Result<PlatformHttpResponse, MLSError> {
            let path = req.url.split('?').next().unwrap_or(&req.url);
            let query = parse_query(&req.url);

            if path.ends_with("/xrpc/com.atproto.server.getServiceAuth") {
                let hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"JWT"}"#);
                let pay = URL_SAFE_NO_PAD.encode(
                    serde_json::to_vec(&json!({
                        "iss": TEST_MEMBER_DID,
                        "aud": query.get("aud").cloned().unwrap_or_default(),
                        "lxm": query.get("lxm").cloned().unwrap_or_default(),
                    }))
                    .unwrap(),
                );
                let sig = URL_SAFE_NO_PAD.encode(b"sig");
                return Ok(Self::ok_json(
                    json!({ "token": format!("{hdr}.{pay}.{sig}") }),
                ));
            }

            let mut st = self.state.lock().unwrap();
            if st.offline {
                return Err(MLSError::Transport {
                    message: "simulated group-host unreachable".into(),
                    retryable: true,
                    status: Some(503),
                });
            }

            if path.ends_with("/xrpc/org.atgrp.internal.getGroup") {
                return Ok(Self::ok_json(json!({
                    "group": {
                        "did": TEST_GROUP_DID,
                        "handle": "agents.groups.catbird.blue",
                        "displayName": "Catbird Agents",
                        "memberCount": 6
                    },
                    "spaces": [
                        {
                            "uri": workspace_space_uri(TEST_GROUP_DID),
                            "spaceType": "blue.catbird.chat.workspace",
                            "skey": "self"
                        },
                        {
                            "uri": channels_space_uri(TEST_GROUP_DID, DEFAULT_CHANNELS_SKEY),
                            "spaceType": WORKSPACE_CHANNELS_SPACE_TYPE,
                            "skey": DEFAULT_CHANNELS_SKEY
                        }
                    ]
                })));
            }

            if path.ends_with("/xrpc/org.atgrp.internal.listSpaceRecords") {
                let space = query.get("space").cloned().unwrap_or_default();
                let col_filter = query.get("collection").cloned();
                let mut records = Vec::new();
                if let Some(entries) = st.space_records.get(&space) {
                    for ((col, rkey), val) in entries {
                        if col_filter.as_deref().is_none_or(|f| f == col) {
                            records.push(json!({
                                "uri": format!("at://{TEST_GROUP_DID}/{col}/{rkey}"),
                                "cid": "bafyreigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
                                "repo": TEST_GROUP_DID,
                                "value": val,
                                "createdAt": "2026-12-28T00:00:00.000Z",
                            }));
                        }
                    }
                }
                return Ok(Self::ok_json(json!({ "records": records })));
            }

            if path.ends_with("/xrpc/org.atgrp.internal.getGroupAuth") {
                return Ok(Self::ok_json(json!({
                    "did": TEST_GROUP_DID,
                    "accessJwt": "mock.group.access.jwt",
                    "pds": TEST_HOST_ORIGIN,
                    "scope": "space:blue.catbird.chat.channels",
                    "expiresAt": "2026-12-29T00:00:00.000Z",
                    "collections": []
                })));
            }

            if path.ends_with("/xrpc/com.atproto.space.putRecord") {
                let body: Value =
                    serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}")).unwrap();
                let space = body["space"].as_str().unwrap().to_owned();
                let col = body["collection"].as_str().unwrap().to_owned();
                let rkey = body["rkey"].as_str().unwrap().to_owned();
                let record = body["record"].clone();
                st.space_records
                    .entry(space)
                    .or_default()
                    .insert((col, rkey), record);
                return Ok(Self::ok_json(json!({ "uri": "at://ok" })));
            }

            Err(MLSError::InvalidState(format!("unexpected path {path}")))
        }

        fn connect_realtime_stream(
            &self,
            _home_ds_endpoint: String,
            _cursor_seq: Option<i64>,
        ) -> std::result::Result<(), MLSError> {
            Ok(())
        }

        fn disconnect_realtime_stream(&self) -> std::result::Result<(), MLSError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn space_backed_categories_channel_list_archive_and_offline_cache_fallback() {
        let state = Arc::new(Mutex::new(MockSpaceHostState::default()));
        {
            let mut st = state.lock().unwrap();
            let ws_uri = workspace_space_uri(TEST_GROUP_DID);
            let ch_uri = channels_space_uri(TEST_GROUP_DID, DEFAULT_CHANNELS_SKEY);

            st.space_records.entry(ws_uri.clone()).or_default().insert(
                (WORKSPACE_CONFIG_COLLECTION.to_owned(), "self".to_owned()),
                json!({
                    "$type": WORKSPACE_CONFIG_COLLECTION,
                    "defaultSequencerDid": "did:web:chat.catbird.blue",
                    "defaultChannelSpace": ch_uri,
                    "defaultChannelId": "11111111-1111-4111-8111-111111111111",
                    "defaultHistoryVisibility": "shared",
                    "createdAt": "2026-12-28T00:00:00.000Z"
                }),
            );
            st.space_records.entry(ch_uri.clone()).or_default().insert(
                (CHANNEL_COLLECTION.to_owned(), "3lbfgeneral01".to_owned()),
                serde_json::to_value(ChannelRecord {
                    record_type: CHANNEL_COLLECTION.to_owned(),
                    channel_mode: "mls".to_owned(),
                    conversation_id: "11111111-1111-4111-8111-111111111111".to_owned(),
                    sequencer_did: "did:web:chat.catbird.blue".to_owned(),
                    category_rkey: None,
                    name: "general".to_owned(),
                    topic: Some("General workspace chat".to_owned()),
                    order: 100,
                    history_visibility: ChannelHistoryVisibilityRecord::Shared {
                        rolling_days: None,
                    },
                    post_policy: ChannelPostPolicy::AllMembers,
                    join_access: Some(ChannelJoinAccessRecord::InviteLinkAccess {
                        invite_link_id: "link-general-1".to_owned(),
                        invite_secret: Some("c2VjcmV0".to_owned()),
                        mode: Some("open".to_owned()),
                    }),
                    archived: Some(false),
                    created_at: "2026-12-28T00:00:00.000Z".to_owned(),
                })
                .unwrap(),
            );
        }

        let transport: Arc<dyn PlatformTransport> = Arc::new(MockSpaceTransport {
            state: Arc::clone(&state),
        });
        let ws_client = WorkspaceClient::new(transport, TEST_MEMBER_DID, TEST_PDS);
        let svc = WorkspaceChannelService::standalone(ws_client);

        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_unencrypted(&dir.path().join("ws_cache.db"))
            .await
            .unwrap();

        // 1. Create categories via real `blue.catbird.chat.category` Space writes and read back.
        let core_cat = svc
            .create_category(
                TEST_GROUP_DID,
                TEST_HOST_ORIGIN,
                TEST_HOST_DID,
                "Core".into(),
                100,
                false,
            )
            .unwrap();
        let cats = svc
            .list_categories(TEST_GROUP_DID, TEST_HOST_ORIGIN, TEST_HOST_DID)
            .unwrap();
        assert_eq!(cats.len(), 1);
        assert_eq!(cats[0].rkey, core_cat.rkey);
        assert_eq!(cats[0].name, "Core");

        // 2. List channels live from Spaces -> populates SQLite `group_room_links` offline cache.
        let listed = svc
            .list_channels(
                TEST_GROUP_DID,
                TEST_HOST_ORIGIN,
                TEST_HOST_DID,
                Some(&db),
                false,
            )
            .await
            .unwrap();
        assert_eq!(listed.source, "spaces");
        assert_eq!(listed.channels.len(), 1);
        assert_eq!(listed.channels[0].name, "general");
        assert!(!listed.channels[0].archived);

        let cached_links = db.list_group_rooms(Some(TEST_GROUP_DID)).await.unwrap();
        assert_eq!(cached_links.len(), 1);
        assert_eq!(
            cached_links[0].channel_rkey.as_deref(),
            Some("3lbfgeneral01")
        );
        assert!(!cached_links[0].archived);

        // 3. Archive channel -> updates real Space record via getGroupAuth + refreshes SQLite cache!
        let archived = svc
            .archive_channel(
                TEST_GROUP_DID,
                TEST_HOST_ORIGIN,
                TEST_HOST_DID,
                "#general",
                None,
                true,
                Some(&db),
            )
            .await
            .unwrap();
        assert!(archived.archived);
        assert!(
            matches!(
                archived.binding_status,
                WorkspaceBindingStatus::UnverifiedWorkspaceBinding { .. }
            ),
            "unjoined standalone channel archive must not report fabricated Verified status: {:?}",
            archived.binding_status
        );
        let cached_after_archive = db.list_group_rooms(Some(TEST_GROUP_DID)).await.unwrap();
        assert!(cached_after_archive[0].archived);

        // 4. Simulate host unreachable -> `list_channels` falls back cleanly to SQLite offline cache!
        state.lock().unwrap().offline = true;
        let offline_listed = svc
            .list_channels(
                TEST_GROUP_DID,
                TEST_HOST_ORIGIN,
                TEST_HOST_DID,
                Some(&db),
                false,
            )
            .await
            .unwrap();
        assert_eq!(offline_listed.source, "offline_cache");
        assert!(offline_listed.host_unreachable_reason.is_some());
        assert_eq!(offline_listed.channels.len(), 1);
        assert_eq!(offline_listed.channels[0].name, "general");
        assert!(offline_listed.channels[0].archived);
    }

    #[test]
    fn wave2_channel_roster_pagination_snapshot_restart_push_level_and_verify_status() {
        use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
        use catbird_mls::client::channel_scaling::compute_canonical_roster_hash;
        use catbird_mls::client::{
            CatbirdMlsClient, CatbirdMlsClientConfig, ChannelRosterParticipant, PlatformKeyStore,
            REQUIRED_LABYRINTH_OAUTH_SCOPES,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Default)]
        struct MemKeyStore {
            keys: Mutex<HashMap<String, Vec<u8>>>,
        }
        impl PlatformKeyStore for MemKeyStore {
            fn load_or_create_db_key(
                &self,
                _hash: String,
            ) -> std::result::Result<Vec<u8>, MLSError> {
                Ok(vec![0x42; 32])
            }
            fn load_signature_keypair(
                &self,
                key_id: String,
            ) -> std::result::Result<Option<Vec<u8>>, MLSError> {
                Ok(self.keys.lock().unwrap().get(&key_id).cloned())
            }
            fn store_signature_keypair(
                &self,
                key_id: String,
                bytes: Vec<u8>,
            ) -> std::result::Result<(), MLSError> {
                self.keys.lock().unwrap().insert(key_id, bytes);
                Ok(())
            }
            fn delete_account_keys(&self, _hash: String) -> std::result::Result<(), MLSError> {
                Ok(())
            }
            fn load_cached_chat_dpop_token(
                &self,
                _hash: String,
            ) -> std::result::Result<Option<String>, MLSError> {
                Ok(None)
            }
            fn store_cached_chat_dpop_token(
                &self,
                _hash: String,
                _token: String,
                _expires_at_ms: i64,
            ) -> std::result::Result<(), MLSError> {
                Ok(())
            }
        }

        let cid = "22222222-2222-4222-8222-222222222222";
        const ALICE: &str = "did:plc:alicewtwocliaaaaaaaaaaaa";
        const BOB: &str = "did:plc:bobwtwocliaaaaaaaaaaaaaa";
        const CAROL: &str = "did:plc:carolwtwocliaaaaaaaaaaaa";
        let alice = ALICE;
        let bob = BOB;
        let carol = CAROL;

        let all_participants = vec![
            ChannelRosterParticipant {
                user_did: alice.to_owned(),
                role: "admin".to_owned(),
                status: "active".to_owned(),
                leaf_count: 1,
                invitation_transition_id: None,
                invited_by_did: None,
                invited_by_device_id: None,
            },
            ChannelRosterParticipant {
                user_did: bob.to_owned(),
                role: "moderator".to_owned(),
                status: "active".to_owned(),
                leaf_count: 2,
                invitation_transition_id: None,
                invited_by_did: None,
                invited_by_device_id: None,
            },
            ChannelRosterParticipant {
                user_did: carol.to_owned(),
                role: "member".to_owned(),
                status: "active".to_owned(),
                leaf_count: 1,
                invitation_transition_id: None,
                invited_by_did: None,
                invited_by_device_id: None,
            },
        ];
        let hash_b64 = BASE64_STANDARD
            .encode(compute_canonical_roster_hash(&all_participants).expect("roster hash"));

        struct Wave2MockTransport {
            hash_b64: String,
            roster_calls: AtomicUsize,
            push_level: Mutex<String>,
            set_calls: Mutex<Vec<Value>>,
        }
        impl PlatformTransport for Wave2MockTransport {
            fn execute_http(
                &self,
                req: PlatformHttpRequest,
            ) -> std::result::Result<PlatformHttpResponse, MLSError> {
                let url = req.url.as_str();
                if url.contains("com.atproto.server.getServiceAuth") {
                    return Ok(MockSpaceTransport::ok_json(
                        json!({ "token": "mock.service.jwt" }),
                    ));
                }
                if url.contains("com.atproto.space.getSpace")
                    || url.contains("com.atproto.space.createSpace")
                {
                    return Ok(MockSpaceTransport::ok_json(json!({
                        "uri": format!("at:space/{ALICE}/blue.catbird.partridge.mailbox/self")
                    })));
                }
                if url.contains("com.atproto.repo.createRecord")
                    || url.contains("com.atproto.repo.putRecord")
                {
                    return Ok(MockSpaceTransport::ok_json(json!({
                        "uri": format!("at://{ALICE}/blue.catbird.chat.device/self"),
                        "cid": "bafydev1"
                    })));
                }
                if url.contains("com.atproto.repo.listRecords") {
                    return Ok(MockSpaceTransport::ok_json(json!({ "records": [] })));
                }
                if url.contains("blue.catbird.chat.enrollDevice") {
                    let body: Value =
                        serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}")).unwrap();
                    let b = &body["signedRequest"]["body"];
                    let dev = b["deviceId"].as_str().unwrap_or_default().to_owned();
                    let pk_raw =
                        catbird_mls::client::chat_wire::json_bytes(&b["signaturePublicKey"])
                            .unwrap_or_default();
                    let key_id = catbird_mls::canonical_transport::derive_key_id(&pk_raw);
                    let pk = if b["signaturePublicKey"].is_string() {
                        json!({ "$bytes": b["signaturePublicKey"] })
                    } else {
                        b["signaturePublicKey"].clone()
                    };
                    return Ok(MockSpaceTransport::ok_json(json!({
                        "authGeneration": 1,
                        "device": {
                            "deviceId": dev,
                            "keyId": key_id,
                            "signaturePublicKey": pk,
                            "authGeneration": 1,
                            "status": "active",
                            "createdAt": "2026-12-28T00:00:00.000Z",
                            "updatedAt": "2026-12-28T00:00:00.000Z",
                            "availablePackageCount": 2,
                            "reservedPackageCount": 0
                        }
                    })));
                }
                if url.contains("blue.catbird.chat.publishDirectRequestKeys")
                    || url.contains("blue.catbird.chat.replenishKeyPackages")
                {
                    return Ok(MockSpaceTransport::ok_json(json!({ "accepted": true })));
                }
                if url.contains("blue.catbird.chat.getConversationRoster") {
                    let idx = self.roster_calls.fetch_add(1, Ordering::SeqCst);
                    if idx == 1 && url.contains("rosterVersion=5") {
                        return Ok(PlatformHttpResponse {
                            status: 409,
                            headers: vec![PlatformHttpHeader {
                                name: "content-type".into(),
                                value: "application/json".into(),
                            }],
                            body: serde_json::to_vec(&json!({
                                "error": "SnapshotChanged",
                                "message": "roster snapshot advanced"
                            }))
                            .unwrap(),
                        });
                    }
                    let version = if idx == 0 { 5 } else { 6 };
                    if url.contains("cursor=p2") {
                        return Ok(MockSpaceTransport::ok_json(json!({
                            "conversationId": "22222222-2222-4222-8222-222222222222",
                            "rosterVersion": version,
                            "rosterHash": { "$bytes": self.hash_b64 },
                            "memberCount": 60,
                            "leafCount": 4,
                            "participants": [
                                { "userDid": CAROL, "role": "member", "status": "active", "leafCount": 1 }
                            ],
                            "leaves": [
                                { "userDid": CAROL, "deviceId": "dev-c1", "leafOrigin": "member", "keyId": "kid-c1", "deviceStatus": "active" }
                            ]
                        })));
                    }
                    return Ok(MockSpaceTransport::ok_json(json!({
                        "conversationId": "22222222-2222-4222-8222-222222222222",
                        "rosterVersion": version,
                        "rosterHash": { "$bytes": self.hash_b64 },
                        "memberCount": 60,
                        "leafCount": 4,
                        "cursor": "p2",
                        "participants": [
                            { "userDid": ALICE, "role": "admin", "status": "active", "leafCount": 1 },
                            { "userDid": BOB, "role": "moderator", "status": "active", "leafCount": 2 }
                        ],
                        "leaves": [
                            { "userDid": ALICE, "deviceId": "dev-a1", "leafOrigin": "member", "keyId": "kid-a1", "deviceStatus": "active" },
                            { "userDid": BOB, "deviceId": "dev-b-old", "leafOrigin": "member", "keyId": "kid-b2", "deviceStatus": "dormant" }
                        ]
                    })));
                }
                if url.contains("blue.catbird.chat.setConversationPushLevel") {
                    let body: Value =
                        serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}")).unwrap();
                    let level = body["level"].as_str().unwrap_or("all").to_owned();
                    *self.push_level.lock().unwrap() = level.clone();
                    self.set_calls.lock().unwrap().push(body);
                    return Ok(MockSpaceTransport::ok_json(json!({
                        "conversationId": "22222222-2222-4222-8222-222222222222",
                        "deviceId": "dev-self",
                        "level": level,
                        "updatedAt": "2026-12-28T23:00:00Z"
                    })));
                }
                if url.contains("blue.catbird.chat.getConversationPushLevel") {
                    let level = self.push_level.lock().unwrap().clone();
                    return Ok(MockSpaceTransport::ok_json(json!({
                        "conversationId": "22222222-2222-4222-8222-222222222222",
                        "deviceId": "dev-self",
                        "level": level,
                        "isExplicit": true,
                        "updatedAt": "2026-12-28T23:00:00Z"
                    })));
                }
                Err(MLSError::InvalidState(format!("unexpected path {url}")))
            }
            fn connect_realtime_stream(
                &self,
                _home_ds_endpoint: String,
                _cursor_seq: Option<i64>,
            ) -> std::result::Result<(), MLSError> {
                Ok(())
            }
            fn disconnect_realtime_stream(&self) -> std::result::Result<(), MLSError> {
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let mock_tx = Arc::new(Wave2MockTransport {
            hash_b64,
            roster_calls: AtomicUsize::new(0),
            push_level: Mutex::new("mentions".to_owned()),
            set_calls: Mutex::new(Vec::new()),
        });
        let client = Arc::new(
            CatbirdMlsClient::open(
                CatbirdMlsClientConfig {
                    account_did: ALICE.to_owned(),
                    device_id: "33333333-3333-4333-8333-333333333333".to_owned(),
                    storage_root: dir.path().to_string_lossy().into_owned(),
                    home_ds_did: "did:web:chat.catbird.blue".to_owned(),
                    home_ds_endpoint: "https://chat.catbird.blue".to_owned(),
                    pds_endpoint: TEST_PDS.to_owned(),
                },
                Arc::new(MemKeyStore::default()),
                catbird_mls::client::traits::in_memory_public_reads(
                    Arc::clone(&mock_tx) as Arc<dyn PlatformTransport>
                ),
                None,
            )
            .expect("open mls client"),
        );
        let scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        client.enroll_device(&scopes).expect("enroll device");
        let svc = WorkspaceChannelService::from_mls_client(Arc::clone(&client));

        // 1. Page 1 returns rosterVersion=5 + cursor=p2 + 1 dormant leaf; memberCount=60 cached.
        let p1 = svc
            .fetch_channel_roster(cid, None, Some(2), None, false, false)
            .expect("roster page 1");
        assert!(!p1.snapshot_restarted);
        assert_eq!(p1.page.roster_version, 5);
        assert_eq!(p1.page.next_cursor.as_deref(), Some("p2"));
        assert_eq!(p1.dormant_leaf_count, 1);

        // 2. Page 2 with pinned rosterVersion=5 hits 409 SnapshotChanged -> auto-restarts at v6!
        let restarted = svc
            .fetch_channel_roster(cid, Some("p2"), Some(2), Some(5), false, false)
            .expect("auto-restarted page");
        assert!(restarted.snapshot_restarted);
        assert_eq!(restarted.page.roster_version, 6);

        // 3. Full `--all` + `--dormant-only` walk verifies O8 rosterHash and filters to dormant leaf.
        let dormant_only = svc
            .fetch_channel_roster(cid, None, Some(100), None, true, true)
            .expect("full dormant roster");
        assert_eq!(dormant_only.dormant_leaf_count, 1);
        assert_eq!(dormant_only.page.leaves.len(), 1);
        assert_eq!(dormant_only.page.leaves[0].user_did, bob);
        assert_eq!(dormant_only.page.participants.len(), 1);
        assert_eq!(dormant_only.page.participants[0].user_did, bob);

        // 4. Local push level defaults to `mentions` for >50 members; setting updates server.
        let local_default = svc
            .channel_push_level(cid, None, true)
            .expect("local default push level");
        assert_eq!(local_default.level, ChannelNotificationMode::Mentions);
        assert_eq!(local_default.source, "local");

        let updated = svc
            .channel_push_level(cid, Some(ChannelNotificationMode::Muted), false)
            .expect("set muted");
        assert_eq!(updated.level, ChannelNotificationMode::Muted);
        assert_eq!(updated.source, "updated");
        assert_eq!(mock_tx.set_calls.lock().unwrap().len(), 1);

        let remote = svc
            .channel_push_level(cid, None, false)
            .expect("get remote push level");
        assert_eq!(remote.level, ChannelNotificationMode::Muted);
        assert_eq!(remote.source, "remote");

        // 5. verify-status returns ChannelVerificationProgress + quarantined entries cleanly.
        let verify = svc
            .channel_verify_status(cid, false, None)
            .expect("verify status");
        assert_eq!(verify.progress.conversation_id, cid);
        assert!(!verify.advanced_backlog);
        assert!(verify.quarantined_entries.is_empty());

        // 6. parse_notification_mode validates all|mentions|muted strictly.
        assert_eq!(
            parse_notification_mode("all").unwrap(),
            ChannelNotificationMode::All
        );
        assert_eq!(
            parse_notification_mode("mentions").unwrap(),
            ChannelNotificationMode::Mentions
        );
        assert_eq!(
            parse_notification_mode("muted").unwrap(),
            ChannelNotificationMode::Muted
        );
        assert!(parse_notification_mode("loud").is_err());
    }

    #[test]
    fn wave3_partridge_v2_golden_vectors_and_tamper_rejection() {
        let vectors_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../labyrinth/vectors/partridge_v2_channel_eras.json");
        let vectors_json = std::fs::read_to_string(&vectors_path).unwrap_or_else(|e| {
            panic!(
                "failed to read Partridge v2 golden vectors at {}: {e}",
                vectors_path.display()
            )
        });

        let report = WorkspaceChannelService::verify_partridge_v2_golden_vectors(&vectors_json)
            .expect("Partridge v2 golden vectors must pass");
        assert_eq!(report.schema_version, 1);
        assert!(report.checks_passed >= 15);
        assert!(!report.era0_space_uri.is_empty());
        assert_eq!(report.selected_witnesses.len(), 2);

        // Tampering 1 byte in eraLink.ciphertextHex must fail closed.
        let mut parsed: Value = serde_json::from_str(&vectors_json).unwrap();
        let mut tampered = parsed["eraLink"]["ciphertextHex"]
            .as_str()
            .unwrap()
            .as_bytes()
            .to_vec();
        tampered[0] = if tampered[0] == b'0' { b'1' } else { b'0' };
        parsed["eraLink"]["ciphertextHex"] = Value::String(String::from_utf8(tampered).unwrap());
        let tampered_json = serde_json::to_string(&parsed).unwrap();
        assert!(
            WorkspaceChannelService::verify_partridge_v2_golden_vectors(&tampered_json).is_err(),
            "tampered Partridge v2 golden vector must fail closed"
        );
    }

    #[tokio::test]
    async fn wave3_and_wave4_scrollback_visibility_binding_od1c_and_outage() {
        use catbird_mls::client::{
            CatbirdMlsClient, CatbirdMlsClientConfig, ChannelScrollbackSource, PlatformKeyStore,
            REQUIRED_LABYRINTH_OAUTH_SCOPES,
        };
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        #[derive(Default)]
        struct MemKeyStore {
            keys: Mutex<HashMap<String, Vec<u8>>>,
        }
        impl PlatformKeyStore for MemKeyStore {
            fn load_or_create_db_key(
                &self,
                _hash: String,
            ) -> std::result::Result<Vec<u8>, MLSError> {
                Ok(vec![0x77; 32])
            }
            fn load_signature_keypair(
                &self,
                key_id: String,
            ) -> std::result::Result<Option<Vec<u8>>, MLSError> {
                Ok(self.keys.lock().unwrap().get(&key_id).cloned())
            }
            fn store_signature_keypair(
                &self,
                key_id: String,
                bytes: Vec<u8>,
            ) -> std::result::Result<(), MLSError> {
                self.keys.lock().unwrap().insert(key_id, bytes);
                Ok(())
            }
            fn delete_account_keys(&self, _hash: String) -> std::result::Result<(), MLSError> {
                Ok(())
            }
            fn load_cached_chat_dpop_token(
                &self,
                _hash: String,
            ) -> std::result::Result<Option<String>, MLSError> {
                Ok(None)
            }
            fn store_cached_chat_dpop_token(
                &self,
                _hash: String,
                _token: String,
                _expires_at_ms: i64,
            ) -> std::result::Result<(), MLSError> {
                Ok(())
            }
        }

        const ALICE: &str = "did:plc:alicew34cliaaaaaaaaaaaaa";
        const GRP: &str = "did:plc:grpw34cliaaaaaaaaaaaaaaa";
        const DS_DID: &str = "did:web:chat.catbird.blue";
        const DS_URL: &str = "https://chat.catbird.blue";
        let cid = "44444444-4444-4444-8444-444444444444";
        let space_uri = channels_space_uri(GRP, DEFAULT_CHANNELS_SKEY);

        fn encode_base58btc_multibase(bytes: &[u8]) -> String {
            const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
            let mut digits: Vec<u8> = vec![0];
            for &byte in bytes {
                let mut carry = byte as u32;
                for d in &mut digits {
                    let val = (*d as u32) * 256 + carry;
                    *d = (val % 58) as u8;
                    carry = val / 58;
                }
                while carry > 0 {
                    digits.push((carry % 58) as u8);
                    carry /= 58;
                }
            }
            let leading_zeros = bytes.iter().take_while(|&&b| b == 0).count();
            let mut out = String::with_capacity(1 + leading_zeros + digits.len());
            out.push('z');
            for _ in 0..leading_zeros {
                out.push('1');
            }
            for &d in digits.iter().rev() {
                out.push(ALPHABET[d as usize] as char);
            }
            out
        }

        struct Wave34Transport {
            receipt_key: p256::ecdsa::SigningKey,
            receipt_kid: String,
            device_keys: Mutex<HashMap<(String, String), Vec<u8>>>,
            next_seq: AtomicUsize,
            indexer_503: AtomicBool,
            indexer_calls: AtomicUsize,
            public_read_space: AtomicBool,
            legacy_pds_404: AtomicBool,
            repo_records: Mutex<BTreeMap<(String, String, String), Value>>,
            space_records: Mutex<BTreeMap<(String, String, String), Value>>,
            last_join_body: Mutex<Value>,
        }
        impl Wave34Transport {
            fn sign_control_receipt(
                &self,
                cid: &str,
                seq: i64,
                signed_req: &Value,
                coords: &Value,
            ) -> Value {
                use base64::engine::general_purpose::STANDARD;
                use catbird_mls::chat_v2::transcript::SignedMutationKind;
                use catbird_mls::client::chat_wire;
                use labyrinth_protocol::receipt::{
                    sign_sequencer_receipt, SequencerReceiptPayload,
                };

                let now_ms = chrono::Utc::now().timestamp_millis();
                let received_at = chrono::DateTime::from_timestamp_millis(now_ms)
                    .unwrap()
                    .format("%Y-%m-%dT%H:%M:%S%.3fZ")
                    .to_string();
                let body = &signed_req["body"];
                let actor_did = body["actorDid"].as_str().unwrap();
                let actor_dev = body["actorDeviceId"].as_str().unwrap();
                let kind =
                    SignedMutationKind::from_type_id(body["$type"].as_str().unwrap()).unwrap();
                let keys = self.device_keys.lock().unwrap();
                let pk = keys
                    .get(&(actor_did.to_owned(), actor_dev.to_owned()))
                    .expect("enrolled actor key");
                let (_, request_digest) =
                    chat_wire::verify_signed_mutation_body_and_digest(signed_req, kind, pk)
                        .expect("valid control mutation");
                let entry_id = body["transitionId"]
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| uuid::Uuid::new_v4().hyphenated().to_string());
                let group_id = chat_wire::json_bytes(&coords["groupId"]).unwrap();
                let epoch = coords["epoch"].as_u64().unwrap_or(0);
                let generation = coords["generation"].as_u64().unwrap_or(0);
                let payload = SequencerReceiptPayload {
                    sequencer_did: DS_DID.to_owned(),
                    conversation_id: cid.to_owned(),
                    group_id,
                    epoch,
                    sender_device_did_url: format!("{actor_did}#{actor_dev}"),
                    entry_id: entry_id.clone(),
                    archive_commitment: request_digest,
                    seq: seq as u64,
                    issued_at_ms: now_ms,
                };
                let signed =
                    sign_sequencer_receipt(&self.receipt_key, &self.receipt_kid, &payload).unwrap();
                json!({
                    "entryId": entry_id,
                    "receivedAt": received_at,
                    "receipt": {
                        "$type": "blue.catbird.chat.defs#sequencerReceipt",
                        "sequencerDid": signed.payload.sequencer_did,
                        "kid": signed.key_id,
                        "conversationId": signed.payload.conversation_id,
                        "groupId": coords["groupId"],
                        "generation": generation,
                        "epoch": signed.payload.epoch,
                        "seq": signed.payload.seq,
                        "entryId": signed.payload.entry_id,
                        "messageId": entry_id,
                        "archiveCommitment": { "$bytes": STANDARD.encode(signed.payload.archive_commitment) },
                        "issuedAtMs": signed.payload.issued_at_ms,
                        "senderDid": actor_did,
                        "senderDeviceId": actor_dev,
                        "signature": { "$bytes": STANDARD.encode(signed.signature) },
                    }
                })
            }
        }
        impl PlatformTransport for Wave34Transport {
            fn execute_http(
                &self,
                req: PlatformHttpRequest,
            ) -> std::result::Result<PlatformHttpResponse, MLSError> {
                use base64::engine::general_purpose::STANDARD;
                use catbird_mls::chat_v2::transcript::SignedMutationKind;
                use catbird_mls::client::chat_wire;
                let url = req.url.as_str();
                if let Some(target) = url.strip_prefix("https://plc.directory/") {
                    return Ok(MockSpaceTransport::ok_json(
                        crate::unified_client::mock_did_doc_with_atproto_key(target, TEST_PDS),
                    ));
                }
                if url.contains("/.well-known/did.json") {
                    let compressed = self
                        .receipt_key
                        .verifying_key()
                        .to_encoded_point(true)
                        .as_bytes()
                        .to_vec();
                    let mut prefixed = Vec::with_capacity(2 + compressed.len());
                    prefixed.extend_from_slice(&[0x80, 0x24]);
                    prefixed.extend_from_slice(&compressed);
                    let pub_mb = encode_base58btc_multibase(&prefixed);
                    return Ok(MockSpaceTransport::ok_json(json!({
                        "id": DS_DID,
                        "verificationMethod": [{
                            "id": self.receipt_kid,
                            "type": "Multikey",
                            "controller": DS_DID,
                            "publicKeyMultibase": pub_mb,
                        }],
                        "service": [{
                            "id": "#atproto_mls",
                            "type": "AtprotoMlsDeliveryService",
                            "serviceEndpoint": DS_URL,
                        }]
                    })));
                }
                if url.contains("com.atproto.server.getServiceAuth") {
                    return Ok(MockSpaceTransport::ok_json(
                        json!({ "token": "mock.service.jwt" }),
                    ));
                }
                if url.contains("com.atproto.space.getDelegationToken") {
                    if self.legacy_pds_404.load(Ordering::SeqCst) {
                        return Ok(PlatformHttpResponse {
                            status: 404,
                            headers: vec![],
                            body: br#"{"error":"MethodNotFound","message":"not supported"}"#
                                .to_vec(),
                        });
                    }
                    let hdr = URL_SAFE_NO_PAD.encode(
                        r##"{"alg":"ES256","typ":"atproto-space-delegation+jwt","kid":"#atproto"}"##,
                    );
                    let pay = URL_SAFE_NO_PAD.encode(
                        serde_json::to_vec(&json!({
                            "iss": ALICE,
                            "sub": channels_space_uri(GRP, DEFAULT_CHANNELS_SKEY),
                            "aud": format!("{GRP}#atproto_pds"),
                            "exp": 4_102_444_800i64,
                            "jti": "jti-cli-1"
                        }))
                        .unwrap(),
                    );
                    return Ok(MockSpaceTransport::ok_json(
                        json!({ "token": format!("{hdr}.{pay}.sig") }),
                    ));
                }
                if url.contains("blue.catbird.chat.enrollDevice") {
                    let body: Value =
                        serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}")).unwrap();
                    let b = &body["signedRequest"]["body"];
                    let dev = b["deviceId"].as_str().unwrap_or_default().to_owned();
                    let pk_raw =
                        chat_wire::json_bytes(&b["signaturePublicKey"]).unwrap_or_default();
                    let key_id = catbird_mls::canonical_transport::derive_key_id(&pk_raw);
                    self.device_keys
                        .lock()
                        .unwrap()
                        .insert((ALICE.to_owned(), dev.clone()), pk_raw);
                    let pk = if b["signaturePublicKey"].is_string() {
                        json!({ "$bytes": b["signaturePublicKey"] })
                    } else {
                        b["signaturePublicKey"].clone()
                    };
                    return Ok(MockSpaceTransport::ok_json(json!({
                        "authGeneration": 1,
                        "device": {
                            "deviceId": dev,
                            "keyId": key_id,
                            "signaturePublicKey": pk,
                            "authGeneration": 1,
                            "status": "active",
                            "createdAt": "2026-12-28T00:00:00.000Z",
                            "updatedAt": "2026-12-28T00:00:00.000Z",
                            "availablePackageCount": 2,
                            "reservedPackageCount": 0
                        }
                    })));
                }
                if url.contains("blue.catbird.chat.createConversation") {
                    let body: Value =
                        serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}")).unwrap();
                    let signed_req = &body["signedRequest"];
                    let convo_id = signed_req["body"]["conversationId"]
                        .as_str()
                        .unwrap()
                        .to_owned();
                    let seq = (self.next_seq.fetch_add(1, Ordering::SeqCst) + 1) as i64;
                    let next_coords = &signed_req["body"]["next"];
                    let rc = self.sign_control_receipt(&convo_id, seq, signed_req, next_coords);
                    return Ok(MockSpaceTransport::ok_json(json!({
                        "outcome": "created",
                        "conversationId": convo_id,
                        "coordinates": next_coords,
                        "entry": {
                            "$type": "blue.catbird.chat.defs#creationEntry",
                            "entryId": rc["entryId"],
                            "conversationId": convo_id,
                            "seq": seq,
                            "signedRequest": signed_req,
                            "sequencerReceipt": rc["receipt"],
                            "receivedAt": rc["receivedAt"],
                        }
                    })));
                }
                if url.contains("blue.catbird.chat.publishDirectRequestKeys")
                    || url.contains("blue.catbird.chat.replenishKeyPackages")
                {
                    return Ok(MockSpaceTransport::ok_json(json!({ "accepted": true })));
                }
                if url.contains("com.atproto.space.getSpace")
                    || url.contains("com.atproto.space.createSpace")
                {
                    return Ok(MockSpaceTransport::ok_json(json!({
                        "uri": format!("at:space/{ALICE}/blue.catbird.partridge.mailbox/self")
                    })));
                }
                if url.contains("com.atproto.sync.getRecord") {
                    let query = parse_query(url);
                    let did = query.get("did").cloned().unwrap_or_default();
                    let col = query.get("collection").cloned().unwrap_or_default();
                    let rk = query.get("rkey").cloned().unwrap_or_default();
                    if let Some(val) = self
                        .repo_records
                        .lock()
                        .unwrap()
                        .get(&(did.clone(), col.clone(), rk.clone()))
                        .cloned()
                    {
                        let (_, dagcbor) =
                            crate::unified_client::mock_record_cid_and_dagcbor(&val)?;
                        let signing_key = atproto_spaces::tokens::SpaceSigningKey::from_p256_secret(
                            &crate::unified_client::mock_did_p256_secret(&did),
                            "#atproto",
                        );
                        let (_, car_bytes) =
                            catbird_mls::labyrinth::repo_proof::build_repo_proof_car_v1(
                                &did,
                                "3lb2zzzzzzzzz",
                                &[(format!("{col}/{rk}"), dagcbor)],
                                &signing_key,
                            )
                            .map_err(|e| MLSError::Internal(format!("build CARv1 proof: {e}")))?;
                        return Ok(PlatformHttpResponse {
                            status: 200,
                            headers: vec![PlatformHttpHeader {
                                name: "content-type".to_owned(),
                                value: "application/vnd.ipld.car".to_owned(),
                            }],
                            body: car_bytes,
                        });
                    }
                    return Ok(PlatformHttpResponse {
                        status: 404,
                        headers: vec![],
                        body: br#"{"error":"RecordNotFound"}"#.to_vec(),
                    });
                }
                if url.contains("com.atproto.repo.createRecord")
                    || url.contains("com.atproto.repo.putRecord")
                {
                    let body: Value =
                        serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}")).unwrap();
                    let repo = body["repo"].as_str().unwrap_or(ALICE).to_owned();
                    let col = body["collection"].as_str().unwrap_or_default().to_owned();
                    let rk = body["rkey"].as_str().unwrap_or("self").to_owned();
                    let uri = format!("at://{repo}/{col}/{rk}");
                    let (cid_str, _) =
                        crate::unified_client::mock_record_cid_and_dagcbor(&body["record"])?;
                    self.repo_records
                        .lock()
                        .unwrap()
                        .insert((repo, col, rk), body["record"].clone());
                    return Ok(MockSpaceTransport::ok_json(json!({
                        "uri": uri,
                        "cid": cid_str
                    })));
                }
                if url.contains("com.atproto.repo.listRecords") {
                    let query = parse_query(url);
                    let repo = query.get("repo").cloned().unwrap_or_default();
                    let col = query.get("collection").cloned().unwrap_or_default();
                    let records: Vec<Value> = self
                        .repo_records
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|((r, c, _), _)| r == &repo && c == &col)
                        .map(|((r, c, k), v)| {
                            let (cid_str, _) =
                                crate::unified_client::mock_record_cid_and_dagcbor(v)
                                    .unwrap_or_else(|_| ("bafydev1".to_owned(), Vec::new()));
                            json!({
                                "uri": format!("at://{r}/{c}/{k}"),
                                "cid": cid_str,
                                "value": v,
                            })
                        })
                        .collect();
                    return Ok(MockSpaceTransport::ok_json(json!({ "records": records })));
                }
                if url.contains("com.atproto.space.listRecords") {
                    return Ok(MockSpaceTransport::ok_json(json!({ "records": [] })));
                }
                if url.contains("com.atproto.space.applyWrites") {
                    return Ok(MockSpaceTransport::ok_json(json!({ "results": [] })));
                }
                if url.contains("blue.catbird.chat.getChannelArchiveToken") {
                    return Ok(MockSpaceTransport::ok_json(json!({
                        "token": "mock.archive.jwt",
                        "sequencerDid": DS_DID,
                        "kid": "k1",
                        "audience": "did:web:archive.catbird.blue",
                        "expiresAt": "2099-01-01T00:05:00Z"
                    })));
                }
                if url.contains("blue.catbird.partridge.getChannelArchivePage") {
                    self.indexer_calls.fetch_add(1, Ordering::SeqCst);
                    if self.indexer_503.load(Ordering::SeqCst) {
                        return Ok(PlatformHttpResponse {
                            status: 503,
                            headers: vec![],
                            body: br#"{"error":"ServiceUnavailable","message":"indexer down"}"#
                                .to_vec(),
                        });
                    }
                    return Ok(MockSpaceTransport::ok_json(json!({
                        "conversationId": "44444444-4444-4444-8444-444444444444",
                        "generation": 0,
                        "entries": [],
                        "hasMore": false
                    })));
                }
                if url.contains("org.atgrp.internal.getGroupAuth") {
                    return Ok(MockSpaceTransport::ok_json(json!({
                        "did": GRP,
                        "accessJwt": "mock.group.jwt",
                        "pds": TEST_HOST_ORIGIN,
                        "scope": "space:blue.catbird.chat.channels",
                        "expiresAt": "2099-01-01T00:00:00.000Z",
                        "collections": []
                    })));
                }
                if url.contains("org.atgrp.internal.listSpaceRecords") {
                    let query = parse_query(url);
                    let space = query.get("space").cloned().unwrap_or_default();
                    let col_filter = query.get("collection").cloned();
                    let records: Vec<Value> = self
                        .space_records
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|((s, c, _), _)| {
                            s == &space && col_filter.as_deref().is_none_or(|f| f == c)
                        })
                        .map(|((_, c, r), v)| {
                            let (cid_str, _) =
                                crate::unified_client::mock_record_cid_and_dagcbor(v)
                                    .expect("valid dag-cbor cid");
                            json!({
                                "uri": format!("at://{GRP}/{c}/{r}"),
                                "cid": cid_str,
                                "repo": GRP,
                                "value": v,
                                "createdAt": "2026-12-28T00:00:00.000Z"
                            })
                        })
                        .collect();
                    return Ok(MockSpaceTransport::ok_json(json!({ "records": records })));
                }
                if url.contains("com.atproto.space.putRecord") {
                    let body: Value =
                        serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}")).unwrap();
                    let sp = body["space"].as_str().unwrap().to_owned();
                    let col = body["collection"].as_str().unwrap().to_owned();
                    let rk = body["rkey"].as_str().unwrap().to_owned();
                    self.space_records
                        .lock()
                        .unwrap()
                        .insert((sp, col, rk), body["record"].clone());
                    return Ok(MockSpaceTransport::ok_json(json!({ "uri": "at://ok" })));
                }
                if url.contains("blue.catbird.chat.submitTransition") {
                    if self.public_read_space.load(Ordering::SeqCst) {
                        return Ok(PlatformHttpResponse {
                            status: 400,
                            headers: vec![],
                            body: br#"{"error":"PublicReadSpaceForbidden","message":"publicRead space forbidden"}"#.to_vec(),
                        });
                    }
                    let body: Value =
                        serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}")).unwrap();
                    let signed_req = &body["signedRequest"];
                    let convo_id = signed_req["body"]["prior"]["conversationId"]
                        .as_str()
                        .unwrap()
                        .to_owned();
                    let next_coords = &signed_req["body"]["next"];
                    let seq = (self.next_seq.fetch_add(1, Ordering::SeqCst) + 1) as i64;
                    let rc = self.sign_control_receipt(&convo_id, seq, signed_req, next_coords);
                    return Ok(MockSpaceTransport::ok_json(json!({
                        "coordinates": next_coords,
                        "entry": {
                            "$type": "blue.catbird.chat.defs#setWorkspaceBindingEntry",
                            "entryId": rc["entryId"],
                            "conversationId": convo_id,
                            "seq": seq,
                            "signedRequest": signed_req,
                            "sequencerReceipt": rc["receipt"],
                            "receivedAt": rc["receivedAt"],
                        }
                    })));
                }
                if url.contains("blue.catbird.chat.requestChannelJoin")
                    || url.contains("blue.catbird.chat.redeemInviteLink")
                {
                    let body: Value =
                        serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}")).unwrap();
                    *self.last_join_body.lock().unwrap() = body.clone();
                    let signed_req = &body["signedRequest"];
                    let req_did = signed_req["body"]["actorDid"].as_str().unwrap();
                    let req_dev = signed_req["body"]["actorDeviceId"].as_str().unwrap();
                    let keys = self.device_keys.lock().unwrap();
                    let pk = keys
                        .get(&(req_did.to_owned(), req_dev.to_owned()))
                        .expect("requester key");
                    let (_, digest) = chat_wire::verify_signed_mutation_body_and_digest(
                        signed_req,
                        SignedMutationKind::InviteLinkRedemption,
                        pk,
                    )
                    .expect("valid redemption signature");
                    return Ok(MockSpaceTransport::ok_json(json!({
                        "outcome": "joinRequested",
                        "conversationId": "44444444-4444-4444-8444-444444444444",
                        "joinRequest": {
                            "joinRequestId": "77777777-7777-4777-8777-777777777777",
                            "conversationId": "44444444-4444-4444-8444-444444444444",
                            "requesterDid": req_did,
                            "requesterDeviceId": req_dev,
                            "recoveryRequestId": signed_req["body"]["recoveryRequestId"],
                            "keyPackageRef": { "$bytes": signed_req["body"]["keyPackageRef"] },
                            "redemptionDigest": { "$bytes": STANDARD.encode(digest) },
                            "signedRedemption": signed_req,
                            "status": "pending",
                            "requestedAt": "2026-12-28T00:00:00.000Z",
                            "expiresAt": "2027-01-04T00:00:00.000Z",
                        }
                    })));
                }
                Err(MLSError::InvalidState(format!("unexpected path {url}")))
            }
            fn connect_realtime_stream(
                &self,
                _home_ds_endpoint: String,
                _cursor_seq: Option<i64>,
            ) -> std::result::Result<(), MLSError> {
                Ok(())
            }
            fn disconnect_realtime_stream(&self) -> std::result::Result<(), MLSError> {
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let mut initial_records = BTreeMap::new();
        initial_records.insert(
            (
                space_uri.clone(),
                CHANNEL_COLLECTION.to_owned(),
                "3lchgeneral01".to_owned(),
            ),
            serde_json::to_value(ChannelRecord {
                record_type: CHANNEL_COLLECTION.to_owned(),
                channel_mode: "mls".to_owned(),
                conversation_id: cid.to_owned(),
                sequencer_did: DS_DID.to_owned(),
                category_rkey: None,
                name: "general".to_owned(),
                topic: None,
                order: 100,
                history_visibility: ChannelHistoryVisibilityRecord::Shared { rolling_days: None },
                post_policy: ChannelPostPolicy::AllMembers,
                join_access: Some(ChannelJoinAccessRecord::InviteLinkAccess {
                    invite_link_id: "link-1".to_owned(),
                    invite_secret: Some("c3RhdGljLXNlY3JldA==".to_owned()),
                    mode: Some("open".to_owned()),
                }),
                archived: Some(false),
                created_at: "2026-12-28T00:00:00.000Z".to_owned(),
            })
            .unwrap(),
        );
        let mock_tx = Arc::new(Wave34Transport {
            receipt_key: p256::ecdsa::SigningKey::from_bytes(&[0x45u8; 32].into())
                .expect("test p256 key"),
            receipt_kid: format!("{DS_DID}#mls-receipt-1"),
            device_keys: Mutex::new(HashMap::new()),
            next_seq: AtomicUsize::new(0),
            indexer_503: AtomicBool::new(false),
            indexer_calls: AtomicUsize::new(0),
            public_read_space: AtomicBool::new(false),
            legacy_pds_404: AtomicBool::new(false),
            repo_records: Mutex::new(BTreeMap::new()),
            space_records: Mutex::new(initial_records),
            last_join_body: Mutex::new(Value::Null),
        });
        let client = Arc::new(
            CatbirdMlsClient::open(
                CatbirdMlsClientConfig {
                    account_did: ALICE.to_owned(),
                    device_id: "55555555-5555-4555-8555-555555555555".to_owned(),
                    storage_root: dir.path().to_string_lossy().into_owned(),
                    home_ds_did: DS_DID.to_owned(),
                    home_ds_endpoint: DS_URL.to_owned(),
                    pds_endpoint: TEST_PDS.to_owned(),
                },
                Arc::new(MemKeyStore::default()),
                catbird_mls::client::traits::in_memory_public_reads(
                    Arc::clone(&mock_tx) as Arc<dyn PlatformTransport>
                ),
                None,
            )
            .expect("open mls client"),
        );
        let scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        client.enroll_device(&scopes).expect("enroll");
        client
            .create_group(cid, DS_DID, vec![], Some("general".to_owned()), None)
            .expect("seed channel conversation");
        let svc = WorkspaceChannelService::from_mls_client(Arc::clone(&client));

        // 1. Wave 3: 1-request Archive Indexer scrollback + transparent 503 shard fallback
        let page1 = svc
            .channel_scrollback(
                cid,
                None,
                None,
                None,
                Some(25),
                Some("did:web:archive.catbird.blue".to_owned()),
                Some("https://archive.catbird.blue".to_owned()),
            )
            .expect("scrollback indexer");
        assert_eq!(page1.page.source, ChannelScrollbackSource::ArchiveIndexer);
        assert_eq!(mock_tx.indexer_calls.load(Ordering::SeqCst), 1);

        mock_tx.indexer_503.store(true, Ordering::SeqCst);
        let page2 = svc
            .channel_scrollback(cid, None, None, None, Some(25), None, None)
            .expect("scrollback shard fallback");
        assert_eq!(
            page2.page.source,
            ChannelScrollbackSource::PerEraOwnerShards
        );
        assert!(page2.page.fallback_reason.is_some());

        // 2. Wave 3: history-visibility update writes Space record & strips static inviteSecret under OD-1C
        assert!(svc.set_od1c_enforcement(None, true).unwrap());
        let vis_out = svc
            .channel_history_visibility(
                cid,
                Some(parse_history_visibility("rolling-days", Some(30)).unwrap()),
                Some((
                    GRP,
                    TEST_HOST_ORIGIN,
                    TEST_HOST_DID,
                    &space_uri,
                    "3lchgeneral01",
                )),
            )
            .expect("set rollingDays visibility");
        assert_eq!(
            vis_out.history_visibility,
            ChannelHistoryVisibilityDto::RollingDays { rolling_days: 30 }
        );
        assert!(vis_out.updated_space_record);
        assert!(vis_out.invite_secret_stripped);

        // 3. Wave 3: era-status + archive v2 flush writes ZERO mek records
        let era_out = svc
            .channel_era_status(cid, true, false, false)
            .expect("era status + flush");
        assert_eq!(
            era_out.era_state.history_visibility,
            ChannelHistoryVisibilityDto::RollingDays { rolling_days: 30 }
        );
        assert_eq!(
            era_out.flush_report.as_ref().unwrap().mek_records_written,
            0
        );

        // 4. Wave 4: setWorkspaceBinding rejects PublicReadSpaceForbidden, succeeds otherwise
        let binding = WorkspaceBinding {
            group_did: GRP.to_owned(),
            channel_space_uri: space_uri.clone(),
            channel_rkey: "3lchgeneral01".to_owned(),
            channel_mode: "mls".to_owned(),
            history_policy: ChannelHistoryPolicy::Shared,
            post_policy: ChannelPostPolicy::AllMembers,
            predecessor_conversation_id: None,
        };
        mock_tx.public_read_space.store(true, Ordering::SeqCst);
        let pub_err = svc
            .set_channel_workspace_binding(cid, binding.clone(), None)
            .expect_err("publicRead Space must fail closed");
        assert!(pub_err.to_string().contains("PublicReadSpaceForbidden"));
        mock_tx.public_read_space.store(false, Ordering::SeqCst);

        let bound = svc
            .set_channel_workspace_binding(cid, binding, Some((TEST_HOST_ORIGIN, TEST_HOST_DID)))
            .expect("setWorkspaceBinding");
        assert_eq!(bound.result.seq, 2);
        assert!(bound.od1c_enabled);
        assert!(bound.invite_secret_stripped);

        // 5. Wave 4: OD-1C linkless approvalRequired knock sends NO inviteSecret
        let joined = svc
            .join_channel_with_options(
                GRP,
                TEST_HOST_ORIGIN,
                TEST_HOST_DID,
                "#general",
                Some(&space_uri),
                Some("3lchgeneral01"),
                Some(cid),
                Some("did:web:chat.catbird.blue"),
                None,
                None,
                true,
                true,
                None,
            )
            .await
            .expect("OD-1C approvalRequired knock");
        assert_eq!(joined.conversation_id, cid);
        let join_body = mock_tx.last_join_body.lock().unwrap().clone();
        assert!(join_body.get("inviteSecret").is_none());
        assert!(join_body.get("delegationToken").is_some());
        assert_eq!(
            join_body.get("approvalRequired").and_then(Value::as_bool),
            Some(true)
        );

        // 6. Wave 4: Legacy PDS 404/MethodNotFound surfaces clear SpacesUnsupportedByPds error!
        mock_tx.legacy_pds_404.store(true, Ordering::SeqCst);
        let pds_err = svc
            .join_channel_with_options(
                GRP,
                TEST_HOST_ORIGIN,
                TEST_HOST_DID,
                "#general",
                Some(&space_uri),
                Some("3lchgeneral01"),
                Some(cid),
                Some("did:web:chat.catbird.blue"),
                None,
                None,
                true,
                false,
                None,
            )
            .await
            .expect_err("legacy PDS 404 must fail with SpacesUnsupportedByPds");
        assert!(
            pds_err.to_string().contains("SpacesUnsupportedByPds"),
            "got: {pds_err}"
        );
        mock_tx.legacy_pds_404.store(false, Ordering::SeqCst);

        // 7. Wave 4 Policy B outage formatting: NEVER displays on 429 (`active == false`), displays on active grace.
        let rate_limited = ChannelAuthOutageState {
            active: false,
            group_did: Some(GRP.to_owned()),
            channel_space_uri: Some(space_uri.clone()),
            stale_grace_expires_at: None,
            retry_after_seconds: Some(30),
            message: Some("rate limited".to_owned()),
        };
        assert!(format_channel_outage_notice(&rate_limited, 1_000_000).is_none());

        let active_outage = ChannelAuthOutageState {
            active: true,
            group_did: Some(GRP.to_owned()),
            channel_space_uri: Some(space_uri),
            stale_grace_expires_at: Some(1_000_000 + 300_000),
            retry_after_seconds: None,
            message: None,
        };
        let notice = format_channel_outage_notice(&active_outage, 1_000_000).unwrap();
        assert!(notice.contains("5m"));
        assert!(notice.contains("Policy B"));

        // 8. parse_history_visibility validation
        assert_eq!(
            parse_history_visibility("shared", None).unwrap(),
            ChannelHistoryVisibilityDto::Shared
        );
        assert_eq!(
            parse_history_visibility("rolling-days", Some(14)).unwrap(),
            ChannelHistoryVisibilityDto::RollingDays { rolling_days: 14 }
        );
        assert_eq!(
            parse_history_visibility("from-join", None).unwrap(),
            ChannelHistoryVisibilityDto::FromJoin
        );
        assert!(parse_history_visibility("rolling-days", None).is_err());
        assert!(parse_history_visibility("rolling-days", Some(0)).is_err());
    }
}
