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

use catbird_mls::client::RedeemInviteLinkResult;
use catbird_mls::metadata::{
    verify_two_way_workspace_binding, ChannelHistoryPolicy, ChannelPostPolicy,
    WorkspaceBindingStatus, WorkspaceSpaceRecordObservation, WORKSPACE_CHANNELS_SPACE_TYPE,
};
use catbird_mls::workspaces::{
    channels_space_uri, CategoryRecordDto, ChannelReconciliationOutcome, ChannelRecord,
    ChannelRecordDto, CreateChannelInput, CreateWorkspaceInput, EnableChannelsInput,
    JoinChannelInput, JoinedGroupWithoutChannels, LocalChannelBindingInfo, WorkspaceClient,
    WorkspaceSummary, CHANNEL_COLLECTION, DEFAULT_CHANNELS_SKEY,
};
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

    /// Join a Space-backed `#channel` by name (`#general` / `general`), `rkey`, or `conversation_id`,
    /// reading `{inviteLinkId, inviteSecret}` from its `blue.catbird.chat.channel` Space record
    /// and enforcing two-way binding verification via [`WorkspaceClient::join_channel`].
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
        validate_did(group_did)?;

        let (space_uri, rkey, name, convo_id, sequencer_did, invite_link_id, invite_secret) =
            if let (Some(sp), Some(rk), Some(cid), Some(seq), Some(lid), Some(sec)) = (
                explicit_space,
                explicit_rkey,
                explicit_convo_id,
                explicit_sequencer,
                explicit_invite_link_id,
                explicit_invite_secret,
            ) {
                (
                    sp.to_owned(),
                    rk.to_owned(),
                    channel_ref.trim().trim_start_matches('#').to_owned(),
                    cid.to_owned(),
                    seq.to_owned(),
                    lid.to_owned(),
                    sec.to_owned(),
                )
            } else {
                let (_, channels) =
                    self.read_live_workspace_channels(group_did, host_origin, host_did)?;
                let found = find_channel_by_ref(&channels, channel_ref, explicit_space)
                    .ok_or_else(|| {
                        CatmosError::Other(format!(
                            "channel `{channel_ref}` not found in workspace `{group_did}` Spaces"
                        ))
                    })?;
                let lid = explicit_invite_link_id
                    .map(str::to_owned)
                    .or_else(|| found.invite_link_id.clone())
                    .ok_or_else(|| {
                        CatmosError::Other(format!(
                            "channel `#{}` has no inviteLinkId in its Space record",
                            found.name
                        ))
                    })?;
                let sec = explicit_invite_secret
                    .map(str::to_owned)
                    .or_else(|| found.invite_secret.clone())
                    .ok_or_else(|| {
                        CatmosError::Other(format!(
                            "channel `#{}` has no inviteSecret in its Space record (pass --invite-secret if OD-1C stripped it)",
                            found.name
                        ))
                    })?;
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
                )
            };

        let result: RedeemInviteLinkResult = self
            .client
            .join_channel(JoinChannelInput {
                group_did: group_did.to_owned(),
                host_origin: host_origin.to_owned(),
                host_did: host_did.to_owned(),
                channel_space_uri: space_uri.clone(),
                channel_rkey: rkey.clone(),
                conversation_id: convo_id.clone(),
                sequencer_did: sequencer_did.clone(),
                invite_link_id,
                invite_secret,
            })
            .map_err(|e| CatmosError::Other(e.to_string()))?;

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
}
