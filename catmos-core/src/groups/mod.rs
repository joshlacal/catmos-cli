//! Atmosphere Groups (`org.atgrp.*`) community front-door integration for `catmos-cli`.
//!
//! ## Strict E2EE Boundary
//! Atmosphere Groups provide plaintext/role-governed community discovery, roster
//! governance, and group identity on a `group-host` (`org.atgrp.*`). Catmos MLS rooms
//! (`catbird-mls` + Labyrinth) remain strictly server-blind and end-to-end encrypted.
//! Linking an Atmosphere Group to an MLS conversation stores ONLY an opaque conversation
//! reference in local metadata (`group_room_links`); it **never** imports plaintext
//! `org.atgrp.members` into MLS membership or mutates MLS epochs.

pub mod workspaces;

pub use workspaces::{
    format_channel_outage_notice, format_history_visibility_short, map_mls_error,
    parse_history_policy, parse_history_visibility, parse_notification_mode, parse_post_policy,
    resolve_workspace_handle, ChannelEraStatusOutput, ChannelHistoryVisibilityOutput,
    ChannelPushLevelOutput, ChannelRosterOutput, ChannelScrollbackOutput, ChannelSetBindingOutput,
    ChannelVerifyStatusOutput, JoinedWorkspaceChannel, ListedWorkspaceChannels,
    WorkspaceChannelService, DEFAULT_WORKSPACE_HOST_URL,
};

use std::sync::Arc;

use petrel::oauth::{OAuthClient, OAuthIdentityResolver};
use petrel_core::{AtIdentifier, AtUri, Did, Handle};
use petrel_groups::generated::org::atgrp::internal::defs::{
    GroupViewBasic, GroupViewDetailed, JoinPolicy as WireJoinPolicy, MemberView, RoleView,
    SpaceView,
};
use petrel_groups::{
    GroupCallAuth, GroupHostClient, GroupHostConfig as PetrelGroupHostConfig, GroupHostError,
    ProvisionGroupRequest,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::auth::cab::CabAuth;
use crate::error::{CatmosError, Result};
use crate::storage::db::{Database, GroupRoomLink};

/// Default Atmosphere Groups host origin (overridable via `--host` or `CATMOS_GROUP_HOST_URL`).
pub const DEFAULT_GROUP_HOST_URL: &str = "https://groups.tidder.online";

/// Default OAuth scope requested when provisioning a group from `catmos-cli`.
pub const DEFAULT_GROUP_PROVISION_SCOPE: &str = "atproto";

/// Validated Atmosphere Groups host configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupHostConfig {
    pub origin: Url,
    pub service_did: String,
    pub allow_loopback: bool,
}

impl GroupHostConfig {
    /// Parse and normalize a group-host URL, deriving its default `did:web:<host>` service DID
    /// unless an explicit `service_did` is supplied.
    pub fn parse(raw_url: &str, service_did: Option<&str>) -> Result<Self> {
        let trimmed = raw_url.trim().trim_end_matches('/');
        let url = Url::parse(trimmed)
            .map_err(|e| CatmosError::Config(format!("invalid group-host URL '{trimmed}': {e}")))?;

        let host = url.host_str().filter(|h| !h.is_empty()).ok_or_else(|| {
            CatmosError::Config(format!("group-host URL missing host: {trimmed}"))
        })?;

        let is_loopback = matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]");
        match url.scheme() {
            "https" => {}
            "http" if is_loopback => {}
            other => {
                return Err(CatmosError::Config(format!(
                    "group-host URL must use https (got '{other}' for host '{host}')"
                )));
            }
        }

        if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
            return Err(CatmosError::Config(
                "group-host URL must not contain credentials or a fragment".into(),
            ));
        }

        let resolved_did = if let Some(explicit) = service_did {
            validate_did(explicit)?;
            explicit.trim().to_owned()
        } else {
            let encoded_host = match url.port() {
                Some(port) => format!("{host}%3A{port}"),
                None => host.to_owned(),
            };
            format!("did:web:{encoded_host}")
        };

        Ok(Self {
            origin: url,
            service_did: resolved_did,
            allow_loopback: is_loopback,
        })
    }

    /// Resolve host configuration from an explicit flag, `CATMOS_GROUP_HOST_URL`, or default.
    pub fn from_env_or_arg(explicit_url: Option<&str>, explicit_did: Option<&str>) -> Result<Self> {
        let env_url = std::env::var("CATMOS_GROUP_HOST_URL")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let env_did = std::env::var("CATMOS_GROUP_HOST_DID")
            .ok()
            .filter(|v| !v.trim().is_empty());

        let url = explicit_url
            .or(env_url.as_deref())
            .unwrap_or(DEFAULT_GROUP_HOST_URL);
        let did = explicit_did.or(env_did.as_deref());
        Self::parse(url, did)
    }

    /// Service proxy DID with the `#atgrp` fragment advertised by `group-host`.
    pub fn atgrp_proxy_did(&self) -> String {
        format!("{}#atgrp", self.service_did)
    }

    /// Convert to `petrel_groups::GroupHostConfig`.
    pub fn to_petrel_config(&self) -> Result<PetrelGroupHostConfig> {
        let did = Did::parse(&self.service_did)
            .map_err(|e| CatmosError::Config(format!("invalid group-host DID: {e}")))?;
        let mut cfg =
            PetrelGroupHostConfig::new(self.origin.clone(), did).map_err(map_group_host_error)?;
        if self.allow_loopback {
            cfg = cfg.with_loopback_development(true);
        }
        Ok(cfg)
    }
}

/// Join policy for newly provisioned Atmosphere Groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GroupJoinPolicy {
    Open,
    Approval,
    Invite,
}

impl GroupJoinPolicy {
    pub fn as_wire_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Approval => "approval",
            Self::Invite => "invite",
        }
    }

    pub fn to_wire(self) -> WireJoinPolicy {
        match self {
            Self::Open => WireJoinPolicy::Open,
            Self::Approval => WireJoinPolicy::Approval,
            Self::Invite => WireJoinPolicy::Invite,
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "open" => Ok(Self::Open),
            "approval" => Ok(Self::Approval),
            "invite" => Ok(Self::Invite),
            other => Err(CatmosError::Config(format!(
                "invalid join policy '{other}' (expected open, approval, or invite)"
            ))),
        }
    }
}

/// Validates a canonical DID string (`did:<method>:<id>`).
pub fn validate_did(raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split(':');
    match (parts.next(), parts.next(), parts.next()) {
        (Some("did"), Some(method), Some(id))
            if !method.is_empty()
                && method
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && !id.is_empty()
                && !trimmed.chars().any(char::is_whitespace) =>
        {
            Ok(())
        }
        _ => Err(CatmosError::Config(format!("invalid DID: '{raw}'"))),
    }
}

/// Validates a group handle label before calling `org.atgrp.internal.provisionGroup`.
/// Matches `group-host` rules (`1..=63` ASCII alphanumeric/hyphen chars, no leading/trailing `-`).
pub fn validate_group_handle_label(label: &str) -> Result<()> {
    let trimmed = label.trim();
    if trimmed.is_empty() || trimmed.len() > 63 {
        return Err(CatmosError::Config(
            "group handle label must be 1..=63 characters".into(),
        ));
    }
    if trimmed.starts_with('-') || trimmed.ends_with('-') {
        return Err(CatmosError::Config(
            "group handle label cannot start or end with '-'".into(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(CatmosError::Config(
            "group handle label may contain only ASCII letters, digits, and '-'".into(),
        ));
    }
    Ok(())
}

/// Normalize a user-supplied handle label or full handle under the host's handle domain.
pub fn resolve_provision_handle(handle_or_label: &str, host_origin: &Url) -> Result<Handle> {
    let trimmed = handle_or_label.trim().trim_start_matches('@');
    let full = if trimmed.contains('.') {
        trimmed.to_owned()
    } else {
        validate_group_handle_label(trimmed)?;
        let domain = host_origin
            .host_str()
            .ok_or_else(|| CatmosError::Config("group-host URL has no host domain".into()))?;
        format!("{trimmed}.{domain}")
    };
    Handle::parse(&full)
        .map_err(|e| CatmosError::Config(format!("invalid group handle '{full}': {e}")))
}

/// Structured result of `catmos group inspect`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupInspection {
    pub host_origin: String,
    pub group_did: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_url: Option<String>,
    pub group: GroupViewDetailed,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<RoleView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spaces: Vec<SpaceView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<MemberView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub linked_mls_rooms: Vec<GroupRoomLink>,
}

/// Structured result of `catmos group list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActorGroupsListing {
    pub host_origin: String,
    pub actor_did: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub groups: Vec<GroupViewBasic>,
}

/// Structured result of `catmos group create`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupCreatedSummary {
    pub host_origin: String,
    pub did: String,
    pub handle: String,
    pub meta_space: String,
    pub members_space: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approving_member_did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_url: Option<String>,
}

/// Structured result of `catmos group join`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupJoinSummary {
    pub host_origin: String,
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission_issuer: Option<String>,
}

/// High-level Atmosphere Groups front-door service built on `petrel_groups::GroupHostClient`.
pub struct CatmosGroupService {
    config: GroupHostConfig,
    client: GroupHostClient,
    identity: Arc<dyn OAuthIdentityResolver>,
}

impl CatmosGroupService {
    /// Build a group service backed by an authenticated `CabAuth` session.
    pub fn from_cab(cab: &CabAuth, config: GroupHostConfig) -> Result<Self> {
        let mut petrel_cfg = config.to_petrel_config()?;
        if cab.allow_loopback() || config.allow_loopback {
            petrel_cfg = petrel_cfg.with_loopback_development(true);
        }
        let identity = cab.identity_resolver();
        let client = GroupHostClient::new(
            petrel_cfg,
            Arc::clone(cab.oauth_client()),
            Arc::clone(&identity),
        )
        .map_err(map_group_host_error)?;
        Ok(Self {
            config,
            client,
            identity,
        })
    }

    /// Build a group service directly from a Petrel `OAuthClient` and identity resolver.
    pub fn new(
        oauth_client: Arc<OAuthClient>,
        identity: Arc<dyn OAuthIdentityResolver>,
        config: GroupHostConfig,
    ) -> Result<Self> {
        let petrel_cfg = config.to_petrel_config()?;
        let client = GroupHostClient::new(petrel_cfg, oauth_client, Arc::clone(&identity))
            .map_err(map_group_host_error)?;
        Ok(Self {
            config,
            client,
            identity,
        })
    }

    pub fn client(&self) -> &GroupHostClient {
        &self.client
    }

    pub fn host_origin(&self) -> &str {
        self.client.host_origin()
    }

    /// Resolve either a `did:...` string or a group handle to its canonical `Did`.
    pub async fn resolve_group_did(&self, group_ref: &str) -> Result<Did> {
        let trimmed = group_ref.trim().trim_start_matches('@');
        if trimmed.starts_with("did:") {
            return Did::parse(trimmed)
                .map_err(|e| CatmosError::Config(format!("invalid group DID '{trimmed}': {e}")));
        }
        let handle = Handle::parse(trimmed).map_err(|e| {
            CatmosError::Config(format!("invalid group identifier '{trimmed}': {e}"))
        })?;
        let resolved = self
            .identity
            .resolve_identity(&AtIdentifier::Handle(handle.clone()), false)
            .await
            .map_err(|e| {
                CatmosError::Network(format!("failed to resolve handle '{handle}': {e}"))
            })?;
        Ok(resolved.did)
    }

    /// List Atmosphere Groups for `actor_did` using `#atgrp` service auth.
    pub async fn list_actor_groups(
        &self,
        actor_did: &Did,
        limit: Option<i64>,
        cursor: Option<&str>,
    ) -> Result<ActorGroupsListing> {
        let auth = GroupCallAuth::DirectServiceAuth {
            member_did: actor_did.clone(),
        };
        let resp = self
            .client
            .get_actor_groups(&auth, &AtIdentifier::Did(actor_did.clone()), limit, cursor)
            .await
            .map_err(map_group_host_error)?;
        Ok(ActorGroupsListing {
            host_origin: self.client.host_origin().to_owned(),
            actor_did: actor_did.as_str().to_owned(),
            cursor: resp.cursor,
            groups: resp.groups,
        })
    }

    /// Inspect an Atmosphere Group (metadata, roles, spaces, optional member list) and attach
    /// any local front-door MLS room links from `db` without touching MLS membership.
    pub async fn inspect_group(
        &self,
        caller_did: Option<&Did>,
        group_ref: &str,
        db: Option<&Database>,
    ) -> Result<GroupInspection> {
        let group_did = self.resolve_group_did(group_ref).await?;
        let auth = match caller_did {
            Some(did) => GroupCallAuth::DirectServiceAuth {
                member_did: did.clone(),
            },
            None => GroupCallAuth::Unauthenticated,
        };

        let detail = self
            .client
            .get_group(&auth, &group_did)
            .await
            .map_err(map_group_host_error)?;

        let members = if caller_did.is_some() {
            match self
                .client
                .list_members(&auth, &group_did, None, Some(100), None)
                .await
            {
                Ok(resp) => resp.members,
                Err(_) => Vec::new(),
            }
        } else {
            Vec::new()
        };

        let console_url = self
            .client
            .console_group_url(&detail.group.handle)
            .ok()
            .map(|u| u.to_string());

        let linked_mls_rooms = match db {
            Some(database) => {
                GroupRoomDirectory::new(database)
                    .list_rooms(Some(group_did.as_str()))
                    .await?
            }
            None => Vec::new(),
        };

        Ok(GroupInspection {
            host_origin: self.client.host_origin().to_owned(),
            group_did: group_did.as_str().to_owned(),
            console_url,
            group: detail.group,
            roles: detail.roles.unwrap_or_default(),
            spaces: detail.spaces.unwrap_or_default(),
            members,
            linked_mls_rooms,
        })
    }

    /// Provision a new Atmosphere Group via dual-auth `provisionGroup`, verifying the group's
    /// `#atproto_pds` DID document before adopting its OAuth session.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_group(
        &self,
        founder_did: &Did,
        handle_or_label: &str,
        display_name: &str,
        description: Option<String>,
        join_policy: GroupJoinPolicy,
        private: bool,
        scope: Option<String>,
    ) -> Result<GroupCreatedSummary> {
        let handle = resolve_provision_handle(handle_or_label, &self.config.origin)?;
        let mut req = ProvisionGroupRequest::new(
            handle,
            display_name,
            scope.unwrap_or_else(|| DEFAULT_GROUP_PROVISION_SCOPE.to_owned()),
        );
        req.description = description;
        req.join_policy = Some(join_policy.to_wire());
        req.meta_public_read = Some(!private);
        req.select_as_current = false;

        let provisioned = self
            .client
            .provision_group(founder_did, req)
            .await
            .map_err(map_group_host_error)?;

        let console_url = self
            .client
            .console_group_url(&provisioned.handle)
            .ok()
            .map(|u| u.to_string());

        Ok(GroupCreatedSummary {
            host_origin: self.client.host_origin().to_owned(),
            did: provisioned.did.as_str().to_owned(),
            handle: provisioned.handle.as_str().to_owned(),
            meta_space: provisioned.meta.to_string(),
            members_space: provisioned.members.to_string(),
            approving_member_did: provisioned.session.member().map(str::to_owned),
            console_url,
        })
    }

    /// Join an Atmosphere Group via `org.atgrp.requestJoin` (optionally with an `at://` invite URI)
    /// or redeem a founder admission token via `org.atgrp.internal.redeemAdmission`.
    pub async fn join_group(
        &self,
        member_did: &Did,
        group_ref: &str,
        code: Option<&str>,
        note: Option<String>,
    ) -> Result<GroupJoinSummary> {
        let auth = GroupCallAuth::DirectServiceAuth {
            member_did: member_did.clone(),
        };

        if let Some(raw_code) = code.map(str::trim).filter(|c| !c.is_empty()) {
            if raw_code.starts_with("at://") {
                let group_did = self.resolve_group_did(group_ref).await?;
                let invite = AtUri::parse(raw_code).map_err(|e| {
                    CatmosError::Config(format!("invalid invite AT-URI '{raw_code}': {e}"))
                })?;
                let output = self
                    .client
                    .request_join(&auth, &group_did, Some(invite), note)
                    .await
                    .map_err(map_group_host_error)?;
                return Ok(GroupJoinSummary {
                    host_origin: self.client.host_origin().to_owned(),
                    mode: "requestJoin".into(),
                    group_did: Some(group_did.as_str().to_owned()),
                    status: Some(format!("{:?}", output.status)),
                    admission_issuer: None,
                });
            }

            let redeemed = self
                .client
                .redeem_admission(&auth, raw_code)
                .await
                .map_err(map_group_host_error)?;
            return Ok(GroupJoinSummary {
                host_origin: self.client.host_origin().to_owned(),
                mode: "redeemAdmission".into(),
                group_did: None,
                status: Some("admitted".into()),
                admission_issuer: Some(redeemed.issuer.as_str().to_owned()),
            });
        }

        let group_did = self.resolve_group_did(group_ref).await?;
        let output = self
            .client
            .request_join(&auth, &group_did, None, note)
            .await
            .map_err(map_group_host_error)?;
        Ok(GroupJoinSummary {
            host_origin: self.client.host_origin().to_owned(),
            mode: "requestJoin".into(),
            group_did: Some(group_did.as_str().to_owned()),
            status: Some(format!("{:?}", output.status)),
            admission_issuer: None,
        })
    }
}

fn map_group_host_error(err: GroupHostError) -> CatmosError {
    match err {
        GroupHostError::InvalidConfig(msg) | GroupHostError::InvalidRequest(msg) => {
            CatmosError::Config(msg)
        }
        GroupHostError::NotAllowed(msg) => CatmosError::AuthFailed(
            msg.unwrap_or_else(|| "group creation requires founder admission or invite".into()),
        ),
        GroupHostError::UntrustedApp(msg) => CatmosError::AuthFailed(
            msg.unwrap_or_else(|| "client is not trusted to provision groups on this host".into()),
        ),
        GroupHostError::InvalidScope(msg) => CatmosError::AuthFailed(
            msg.unwrap_or_else(|| "group host rejected requested OAuth scope".into()),
        ),
        other => CatmosError::Network(other.to_string()),
    }
}

/// Front-door directory storing local Atmosphere Group ↔ Catmos MLS room references.
///
/// E2EE invariant: operations on `GroupRoomDirectory` only touch the `group_room_links`
/// table. They NEVER read or modify `members` or MLS epoch state.
pub struct GroupRoomDirectory<'a> {
    db: &'a Database,
}

impl<'a> GroupRoomDirectory<'a> {
    pub fn new(db: &'a Database) -> Self {
        Self { db }
    }

    pub async fn link_room(
        &self,
        group_did: &str,
        conversation_id: &str,
        host_url: Option<&str>,
        label: Option<&str>,
    ) -> Result<GroupRoomLink> {
        validate_did(group_did)?;
        let convo_id = conversation_id.trim();
        if convo_id.is_empty() {
            return Err(CatmosError::Config(
                "conversation ID cannot be empty".into(),
            ));
        }
        let normalized_host = match host_url {
            Some(raw) if !raw.trim().is_empty() => {
                Some(GroupHostConfig::parse(raw, None)?.origin.to_string())
            }
            _ => None,
        };
        let normalized_label = label.map(str::trim).filter(|s| !s.is_empty());

        self.db
            .link_group_room(
                group_did.trim(),
                convo_id,
                normalized_host.as_deref(),
                normalized_label,
            )
            .await?;

        let links = self.db.list_group_rooms(Some(group_did.trim())).await?;
        links
            .into_iter()
            .find(|link| link.conversation_id == convo_id)
            .ok_or_else(|| {
                CatmosError::Storage("failed to read back linked group room record".into())
            })
    }

    pub async fn unlink_room(&self, group_did: &str, conversation_id: &str) -> Result<bool> {
        validate_did(group_did)?;
        self.db
            .unlink_group_room(group_did.trim(), conversation_id.trim())
            .await
    }

    pub async fn list_rooms(&self, group_did: Option<&str>) -> Result<Vec<GroupRoomLink>> {
        if let Some(did) = group_did {
            validate_did(did)?;
            self.db.list_group_rooms(Some(did.trim())).await
        } else {
            self.db.list_group_rooms(None).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Conversation;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use bytes::Bytes;
    use chrono::Utc;
    use http::{header, Request, Response, StatusCode};
    use petrel::crypto::{base64url, DpopSigner, SoftwareDpopSigner};
    use petrel::net::{HttpTransport, SendOptions, TransportError};
    use petrel::oauth::{
        AdoptedOAuthSession, ClientAuth, OAuthConfig, OAuthIdentity, OAuthIdentityError,
        OAuthIdentityResolver,
    };
    use petrel::rt::BoxFuture;
    use petrel::storage::{MemorySecretStore, SessionStore};
    use serde_json::{json, Value};

    const TEST_GROUP_DID: &str = "did:plc:teamgroupabc234567abcdef";
    const TEST_GROUP_HANDLE: &str = "eng.groups.example";
    const TEST_MEMBER_DID: &str = "did:plc:memberabcdef234567abcdef";
    const TEST_HOST_ORIGIN: &str = "https://groups.example";
    const TEST_MEMBER_PDS: &str = "https://pds.example";

    struct MockGroupNetwork {
        group_did: Did,
        group_handle: Handle,
        member_did: Did,
        service_key: SoftwareDpopSigner,
    }

    impl MockGroupNetwork {
        fn json_response(status: StatusCode, body: Value) -> Response<Bytes> {
            Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Bytes::from(serde_json::to_vec(&body).unwrap()))
                .unwrap()
        }
    }

    impl HttpTransport for MockGroupNetwork {
        async fn send(
            &self,
            request: Request<Bytes>,
            _options: &SendOptions,
        ) -> std::result::Result<Response<Bytes>, TransportError> {
            let uri = request.uri().to_string();
            let url = Url::parse(&uri).unwrap();
            let path = url.path();
            match path {
                "/.well-known/oauth-authorization-server" => {
                    let origin = url.origin().ascii_serialization();
                    Ok(Self::json_response(
                        StatusCode::OK,
                        json!({
                            "issuer": origin,
                            "authorization_endpoint": format!("{origin}/oauth/authorize"),
                            "token_endpoint": format!("{origin}/oauth/token"),
                            "revocation_endpoint": format!("{origin}/oauth/revoke"),
                            "pushed_authorization_request_endpoint": format!("{origin}/oauth/par"),
                            "authorization_response_iss_parameter_supported": true,
                            "require_pushed_authorization_requests": true,
                            "dpop_signing_alg_values_supported": ["ES256"],
                            "response_types_supported": ["code"],
                            "grant_types_supported": ["authorization_code", "refresh_token"],
                            "code_challenge_methods_supported": ["S256"],
                            "token_endpoint_auth_methods_supported": ["none"],
                            "scopes_supported": ["atproto"],
                            "client_id_metadata_document_supported": true
                        }),
                    ))
                }
                "/.well-known/oauth-protected-resource" => {
                    let origin = url.origin().ascii_serialization();
                    Ok(Self::json_response(
                        StatusCode::OK,
                        json!({
                            "resource": origin,
                            "authorization_servers": [origin],
                        }),
                    ))
                }
                "/xrpc/com.atproto.server.getServiceAuth" => {
                    let pairs: std::collections::HashMap<_, _> =
                        url.query_pairs().into_owned().collect();
                    let aud = pairs
                        .get("aud")
                        .cloned()
                        .unwrap_or_else(|| panic!("missing aud in {uri}"));
                    let lxm = pairs.get("lxm").cloned();
                    let now = Utc::now().timestamp();
                    let mut claims = json!({
                        "iss": TEST_MEMBER_DID,
                        "aud": aud,
                        "iat": now,
                        "exp": now + 60,
                        "jti": "test-jti-1"
                    });
                    if let Some(lxm_val) = lxm {
                        claims["lxm"] = Value::String(lxm_val);
                    }
                    let hdr = base64url(br#"{"alg":"ES256","typ":"JWT"}"#);
                    let payload = base64url(&serde_json::to_vec(&claims).unwrap());
                    let signing_input = format!("{hdr}.{payload}");
                    let sig = self
                        .service_key
                        .sign(signing_input.as_bytes())
                        .await
                        .unwrap();
                    let compact = format!("{signing_input}.{}", base64url(&sig));
                    Ok(Self::json_response(
                        StatusCode::OK,
                        json!({ "token": compact }),
                    ))
                }
                "/xrpc/org.atgrp.internal.getActorGroups" => {
                    let auth = request
                        .headers()
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let token = auth.strip_prefix("Bearer ").unwrap();
                    let payload_b64 = token.split('.').nth(1).unwrap();
                    let claims: Value =
                        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload_b64).unwrap())
                            .unwrap();
                    assert_eq!(claims["aud"], "did:web:groups.example#atgrp");
                    assert_eq!(claims["lxm"], "org.atgrp.internal.getActorGroups");
                    Ok(Self::json_response(
                        StatusCode::OK,
                        json!({
                            "groups": [{
                                "did": TEST_GROUP_DID,
                                "handle": TEST_GROUP_HANDLE,
                                "displayName": "Engineering",
                                "memberCount": 3
                            }]
                        }),
                    ))
                }
                "/xrpc/org.atgrp.internal.getGroup" => Ok(Self::json_response(
                    StatusCode::OK,
                    json!({
                        "group": {
                            "did": TEST_GROUP_DID,
                            "handle": TEST_GROUP_HANDLE,
                            "displayName": "Engineering",
                            "description": "Core engineering community",
                            "memberCount": 3,
                            "joinPolicy": "approval"
                        },
                        "roles": [],
                        "spaces": []
                    }),
                )),
                "/xrpc/org.atgrp.internal.listMembers" => Ok(Self::json_response(
                    StatusCode::OK,
                    json!({
                        "members": [{
                            "actor": { "did": TEST_MEMBER_DID, "handle": "alice.test" },
                            "roles": [{ "role": "admin" }],
                            "confirmed": true
                        }]
                    }),
                )),
                "/xrpc/org.atgrp.requestJoin" => {
                    let body: Value = serde_json::from_slice(request.body()).unwrap();
                    assert_eq!(body["group"], TEST_GROUP_DID);
                    Ok(Self::json_response(
                        StatusCode::OK,
                        json!({ "status": "pending" }),
                    ))
                }
                "/xrpc/org.atgrp.internal.redeemAdmission" => {
                    let body: Value = serde_json::from_slice(request.body()).unwrap();
                    assert_eq!(body["token"], "admit-jwt-123");
                    Ok(Self::json_response(
                        StatusCode::OK,
                        json!({ "issuer": "did:web:catmos.catbird.blue" }),
                    ))
                }
                "/xrpc/org.atgrp.internal.provisionGroup" => {
                    let auth = request
                        .headers()
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let token = auth.strip_prefix("Bearer ").unwrap();
                    let payload_b64 = token.split('.').nth(1).unwrap();
                    let claims: Value =
                        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload_b64).unwrap())
                            .unwrap();
                    assert_eq!(claims["aud"], "did:web:groups.example#atgrp");
                    assert_eq!(claims["lxm"], "org.atgrp.internal.provisionGroup");
                    assert!(request.headers().contains_key("dpop"));
                    let body: Value = serde_json::from_slice(request.body()).unwrap();
                    assert_eq!(body["handle"], TEST_GROUP_HANDLE);
                    assert_eq!(body["displayName"], "Engineering");
                    assert_eq!(body["joinPolicy"], "invite");
                    assert_eq!(body["metaPublicRead"], false);
                    Ok(Self::json_response(
                        StatusCode::OK,
                        json!({
                            "did": TEST_GROUP_DID,
                            "meta": format!("at:space/{TEST_GROUP_DID}/org.atgrp.meta/self"),
                            "members": format!("at:space/{TEST_GROUP_DID}/org.atgrp.members/self"),
                            "session": {
                                "access_token": "group-access-token",
                                "refresh_token": "group-refresh-token",
                                "token_type": "DPoP",
                                "expires_in": 3600,
                                "scope": "atproto",
                                "sub": TEST_GROUP_DID,
                                "member": TEST_MEMBER_DID
                            }
                        }),
                    ))
                }
                other => panic!("unexpected test HTTP path: {other}"),
            }
        }
    }

    impl OAuthIdentityResolver for MockGroupNetwork {
        fn resolve_identity<'a>(
            &'a self,
            identifier: &'a AtIdentifier,
            _force_refresh: bool,
        ) -> BoxFuture<'a, std::result::Result<OAuthIdentity, OAuthIdentityError>> {
            Box::pin(async move {
                match identifier {
                    AtIdentifier::Did(did) if did == &self.group_did => Ok(OAuthIdentity {
                        did: self.group_did.clone(),
                        handle: Some(self.group_handle.clone()),
                        pds: Url::parse(TEST_HOST_ORIGIN).unwrap(),
                    }),
                    AtIdentifier::Handle(h) if h == &self.group_handle => Ok(OAuthIdentity {
                        did: self.group_did.clone(),
                        handle: Some(self.group_handle.clone()),
                        pds: Url::parse(TEST_HOST_ORIGIN).unwrap(),
                    }),
                    AtIdentifier::Did(did) if did == &self.member_did => Ok(OAuthIdentity {
                        did: self.member_did.clone(),
                        handle: Some(Handle::parse("alice.test").unwrap()),
                        pds: Url::parse(TEST_MEMBER_PDS).unwrap(),
                    }),
                    _ => Err(OAuthIdentityError),
                }
            })
        }
    }

    #[test]
    fn host_config_derives_did_web_and_rejects_plaintext_remote_http() {
        let cfg = GroupHostConfig::parse("https://groups.tidder.online/", None).unwrap();
        assert_eq!(cfg.service_did, "did:web:groups.tidder.online");
        assert_eq!(cfg.atgrp_proxy_did(), "did:web:groups.tidder.online#atgrp");
        assert!(!cfg.allow_loopback);

        let local = GroupHostConfig::parse("http://127.0.0.1:2600", None).unwrap();
        assert_eq!(local.service_did, "did:web:127.0.0.1%3A2600");
        assert!(local.allow_loopback);

        let err = GroupHostConfig::parse("http://groups.example.com", None).unwrap_err();
        assert!(err.to_string().contains("https"));
    }

    #[test]
    fn handle_label_and_did_validation() {
        assert!(validate_group_handle_label("a").is_ok());
        assert!(validate_group_handle_label("engineering-team").is_ok());
        assert!(validate_group_handle_label("").is_err());
        assert!(validate_group_handle_label("-bad").is_err());
        assert!(validate_group_handle_label("bad-").is_err());
        assert!(validate_group_handle_label("bad.dot").is_err());

        let origin = Url::parse("https://groups.tidder.online").unwrap();
        assert_eq!(
            resolve_provision_handle("eng", &origin).unwrap().as_str(),
            "eng.groups.tidder.online"
        );
        assert_eq!(
            resolve_provision_handle("@custom.groups.tidder.online", &origin)
                .unwrap()
                .as_str(),
            "custom.groups.tidder.online"
        );

        assert!(validate_did("did:plc:abc123").is_ok());
        assert!(validate_did("did:web:groups.tidder.online").is_ok());
        assert!(validate_did("not-a-did").is_err());
    }

    /// Strict E2EE boundary test: linking an Atmosphere Group front-door to a Catmos MLS
    /// conversation MUST persist only the metadata pointer and NEVER alter MLS conversation
    /// epochs or `members` rows.
    #[tokio::test]
    async fn link_room_does_not_mutate_mls_conversation_or_membership() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_unencrypted(&dir.path().join("groups.db"))
            .await
            .unwrap();

        let convo = Conversation {
            conversation_id: "convo-e2ee-1".into(),
            group_id: "mls-group-hex-1".into(),
            name: Some("Encrypted Ops".into()),
            description: None,
            creator: "did:plc:alice".into(),
            epoch: 7,
            cipher_suite: "MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519".into(),
            created_at: Utc::now(),
            last_message_at: None,
            unread_count: 0,
            alias: None,
            members: vec![],
            metadata_version: None,
            metadata_blob_locator: None,
            avatar_blob_locator: None,
            avatar_bytes: None,
            avatar_content_type: None,
        };
        db.store_conversation(&convo).await.unwrap();

        let directory = GroupRoomDirectory::new(&db);
        let linked = directory
            .link_room(
                "did:plc:atgrpgroup0001",
                "convo-e2ee-1",
                Some("https://groups.tidder.online"),
                Some("General E2EE"),
            )
            .await
            .unwrap();

        assert_eq!(linked.group_did, "did:plc:atgrpgroup0001");
        assert_eq!(linked.conversation_id, "convo-e2ee-1");
        assert_eq!(linked.label.as_deref(), Some("General E2EE"));

        let listed = directory
            .list_rooms(Some("did:plc:atgrpgroup0001"))
            .await
            .unwrap();
        assert_eq!(listed.len(), 1);

        // Verify MLS conversation epoch and membership remain untouched.
        let convos = db.list_conversations().await.unwrap();
        let stored = convos
            .iter()
            .find(|c| c.conversation_id == "convo-e2ee-1")
            .unwrap();
        assert_eq!(stored.epoch, 7);
        assert!(stored.members.is_empty());

        let removed = directory
            .unlink_room("did:plc:atgrpgroup0001", "convo-e2ee-1")
            .await
            .unwrap();
        assert!(removed);
        assert!(directory
            .list_rooms(Some("did:plc:atgrpgroup0001"))
            .await
            .unwrap()
            .is_empty());
    }

    /// Mock-HTTP test exercising `CatmosGroupService` → `petrel_groups::GroupHostClient`
    /// end-to-end across `list_actor_groups`, `inspect_group`, `join_group`, and local
    /// MLS room front-door links.
    #[tokio::test]
    async fn mock_http_list_inspect_join_and_linked_rooms_round_trip() {
        let group_did = Did::parse(TEST_GROUP_DID).unwrap();
        let group_handle = Handle::parse(TEST_GROUP_HANDLE).unwrap();
        let member_did = Did::parse(TEST_MEMBER_DID).unwrap();

        let network = Arc::new(MockGroupNetwork {
            group_did: group_did.clone(),
            group_handle: group_handle.clone(),
            member_did: member_did.clone(),
            service_key: SoftwareDpopSigner::generate().unwrap(),
        });
        let cfg = GroupHostConfig::parse(TEST_HOST_ORIGIN, None).unwrap();

        let store = SessionStore::new(Arc::new(MemorySecretStore::new()), "catmos-test").unwrap();
        let oauth_cfg = OAuthConfig::new(
            "https://catmos.catbird.blue/oauth/client-metadata.json",
            Url::parse("https://catmos.catbird.blue/auth/desktop-callback").unwrap(),
            "atproto",
            ClientAuth::Public,
        )
        .unwrap();
        let oauth_client =
            Arc::new(OAuthClient::new(network.clone(), network.clone(), store, oauth_cfg).unwrap());

        let key = oauth_client.create_ephemeral_dpop_key().await.unwrap();
        let token_json = serde_json::to_vec(&json!({
            "access_token": "member-access-token",
            "refresh_token": "member-refresh-token",
            "token_type": "DPoP",
            "expires_in": 3600,
            "sub": member_did.as_str(),
            "scope": "atproto",
            "dpop_jkt": key.jkt(),
        }))
        .unwrap();
        oauth_client
            .adopt_oauth_session(
                key,
                AdoptedOAuthSession {
                    token_response_json: Bytes::from(token_json),
                    expected_did: member_did.clone(),
                    expected_pds: Url::parse(TEST_MEMBER_PDS).unwrap(),
                    handle: Some(Handle::parse("alice.test").unwrap()),
                    select_as_current: true,
                },
            )
            .await
            .unwrap();

        let service = CatmosGroupService::new(
            oauth_client,
            Arc::clone(&network) as Arc<dyn OAuthIdentityResolver>,
            cfg,
        )
        .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_unencrypted(&dir.path().join("frontdoor.db"))
            .await
            .unwrap();
        GroupRoomDirectory::new(&db)
            .link_room(
                group_did.as_str(),
                "convo-mls-secret-room",
                Some(TEST_HOST_ORIGIN),
                Some("Encrypted Core"),
            )
            .await
            .unwrap();

        // 1. list_actor_groups
        let listed = service
            .list_actor_groups(&member_did, Some(20), None)
            .await
            .unwrap();
        assert_eq!(listed.groups.len(), 1);
        assert_eq!(listed.groups[0].did, group_did);

        // 2. inspect_group by handle (resolves handle -> DID, fetches group+members+linked MLS rooms)
        let inspected = service
            .inspect_group(Some(&member_did), TEST_GROUP_HANDLE, Some(&db))
            .await
            .unwrap();
        assert_eq!(inspected.group_did, group_did.as_str());
        assert_eq!(inspected.members.len(), 1);
        assert_eq!(inspected.linked_mls_rooms.len(), 1);
        assert_eq!(
            inspected.linked_mls_rooms[0].conversation_id,
            "convo-mls-secret-room"
        );
        assert_eq!(
            inspected.console_url.as_deref(),
            Some("https://groups.example/g/eng.groups.example")
        );

        // 3. join_group via requestJoin
        let join_req = service
            .join_group(&member_did, TEST_GROUP_HANDLE, None, Some("hello".into()))
            .await
            .unwrap();
        assert_eq!(join_req.mode, "requestJoin");

        // 4. join_group via redeemAdmission
        let admitted = service
            .join_group(&member_did, TEST_GROUP_HANDLE, Some("admit-jwt-123"), None)
            .await
            .unwrap();
        assert_eq!(admitted.mode, "redeemAdmission");
        assert_eq!(
            admitted.admission_issuer.as_deref(),
            Some("did:web:catmos.catbird.blue")
        );

        // 5. create_group via provisionGroup (dual auth + DID-doc #atproto_pds check + member claim)
        let created = service
            .create_group(
                &member_did,
                "eng",
                "Engineering",
                Some("Private engineering community".into()),
                GroupJoinPolicy::Invite,
                true,
                None,
            )
            .await
            .unwrap();
        assert_eq!(created.did, TEST_GROUP_DID);
        assert_eq!(created.handle, TEST_GROUP_HANDLE);
        assert_eq!(
            created.approving_member_did.as_deref(),
            Some(TEST_MEMBER_DID)
        );
    }
}
