//! Additive `catmos group` CLI subcommands for Atmosphere Groups (`org.atgrp.*`)
//! and Space-backed Workspaces & MLS `#channels` (`blue.catbird.chat.{workspace,channels,channel}`).
//!
//! - `workspace {list,init,enable-channels,categories}` and `channel {list,create,join,archive,reconcile}`
//!   operate on real ATProto Space records via `catbird_mls::WorkspaceClient` (`createGroup` + `getGroupAuth`),
//!   keeping local SQLite `group_room_links` strictly as an offline cache.
//! - Legacy `link-room` / `unlink-room` / `rooms` commands continue managing local pointers only.

use std::sync::Arc;

use catbird_mls::metadata::ChannelHistoryPolicy;
use catbird_mls::workspaces::{CreateChannelInput, CreateWorkspaceInput, EnableChannelsInput};
use clap::Subcommand;
use petrel_core::Did;

use catmos_core::auth::{restore_saved_auth, AuthMethod};
use catmos_core::groups::{
    parse_history_policy, parse_notification_mode, parse_post_policy, CatmosGroupService,
    GroupHostConfig, GroupJoinPolicy, GroupRoomDirectory, WorkspaceChannelService,
    DEFAULT_WORKSPACE_HOST_URL,
};
use catmos_core::storage::config::Config;
use catmos_core::storage::db::Database;
use catmos_core::CliUnifiedMlsClient;

#[derive(Subcommand, Debug)]
pub enum GroupCommands {
    /// List Atmosphere Groups the active account belongs to on a group host
    List {
        /// Maximum number of groups to return per page (1-100)
        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(i64).range(1..=100))]
        limit: i64,
        /// Pagination cursor returned by a previous `catmos group list` call
        #[arg(long)]
        cursor: Option<String>,
        /// Group host URL (defaults to CATMOS_GROUP_HOST_URL or https://groups.tidder.online)
        #[arg(long)]
        host: Option<String>,
        /// Explicit group host service DID (defaults to did:web:<host>)
        #[arg(long)]
        host_did: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Inspect an Atmosphere Group's metadata, join policy, member roles, and linked MLS rooms
    Inspect {
        /// Group DID or handle
        group: String,
        /// Group host URL (defaults to CATMOS_GROUP_HOST_URL or https://groups.tidder.online)
        #[arg(long)]
        host: Option<String>,
        /// Explicit group host service DID
        #[arg(long)]
        host_did: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Provision a new Atmosphere Group on a group host
    Create {
        /// Handle label (or full handle) under the group host's handle domain
        #[arg(long)]
        handle: String,
        /// Human-readable group display name
        #[arg(long)]
        name: String,
        /// Optional description
        #[arg(long)]
        description: Option<String>,
        /// Join policy (`open`, `approval`, or `invite`)
        #[arg(long, default_value = "approval")]
        join_policy: String,
        /// Keep group metadata private (suppresses public org.atgrp.declaration)
        #[arg(long)]
        private: bool,
        /// OAuth scope requested for the provisioned group session (defaults to `atproto`)
        #[arg(long)]
        scope: Option<String>,
        /// Group host URL (defaults to CATMOS_GROUP_HOST_URL or https://groups.tidder.online)
        #[arg(long)]
        host: Option<String>,
        /// Explicit group host service DID
        #[arg(long)]
        host_did: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Request to join an Atmosphere Group or redeem a founder admission token / invite AT-URI
    Join {
        /// Group DID or handle
        group: String,
        /// Optional `at://` invite URI or founder admission token
        #[arg(long)]
        code: Option<String>,
        /// Optional note sent with a join request
        #[arg(long)]
        note: Option<String>,
        /// Group host URL (defaults to CATMOS_GROUP_HOST_URL or https://groups.tidder.online)
        #[arg(long)]
        host: Option<String>,
        /// Explicit group host service DID
        #[arg(long)]
        host_did: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Manage Space-backed Atmosphere Group Workspaces (`blue.catbird.chat.workspace`)
    #[command(subcommand)]
    Workspace(WorkspaceCommands),
    /// Manage Space-backed encrypted MLS `#channels` (`blue.catbird.chat.channel`)
    #[command(subcommand)]
    Channel(ChannelCommands),
    /// Link a local front-door pointer from an Atmosphere Group DID to an encrypted MLS room.
    /// Does NOT synchronize plaintext org.atgrp.members into MLS membership.
    LinkRoom {
        /// Atmosphere Group DID (`did:plc:...` or `did:web:...`)
        group_did: String,
        /// Existing Catmos MLS conversation ID
        convo: String,
        /// Optional group host URL for display
        #[arg(long)]
        host: Option<String>,
        /// Optional human-readable label for the linked room
        #[arg(long)]
        label: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Remove a local front-door pointer between an Atmosphere Group DID and an MLS room
    UnlinkRoom {
        /// Atmosphere Group DID
        group_did: String,
        /// Catmos MLS conversation ID
        convo: String,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// List linked MLS rooms (local SQLite offline cache / pointers) for an Atmosphere Group
    Rooms {
        /// Optional Atmosphere Group DID filter
        group_did: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum WorkspaceCommands {
    /// Discover chat-enabled Atmosphere Group Workspaces for the active account
    List {
        /// Also include joined Atmosphere Groups that do not yet have channels enabled
        #[arg(long)]
        include_uninitialized: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Create a new Atmosphere Group Workspace (`createGroup` + `getGroupAuth` + `#general` channel)
    Init {
        /// Full group handle (e.g. `agents.groups.catbird.blue`) or label under the host domain
        #[arg(long)]
        handle: String,
        /// Workspace display name
        #[arg(long)]
        name: String,
        /// Optional description
        #[arg(long)]
        description: Option<String>,
        /// Join policy (`open`, `approval`, or `invite`)
        #[arg(long, default_value = "approval")]
        join_policy: String,
        /// Keep group metadata private (`metaPublicRead = false`)
        #[arg(long)]
        private: bool,
        /// Additional steward DID(s) granted `admin` role at group creation
        #[arg(long = "steward")]
        stewards: Vec<String>,
        /// Optional Option 5A founder admission JWT (from `blue.catbird.chat.requestWorkspaceAdmission`)
        #[arg(long)]
        admission_token: Option<String>,
        /// Default MLS delivery sequencer DID (defaults to CATMOS_MLS_DS_DID or did:web:chat.catbird.blue)
        #[arg(long)]
        sequencer: Option<String>,
        /// Optional Partridge v2 Archive Indexer DID
        #[arg(long)]
        archive_indexer: Option<String>,
        /// Default channel history visibility (`shared` or `from-join`)
        #[arg(long, default_value = "shared")]
        history: String,
        /// Group host URL (defaults to CATMOS_GROUP_HOST_URL or https://groups.catbird.blue)
        #[arg(long)]
        host: Option<String>,
        /// Explicit group host service DID
        #[arg(long)]
        host_did: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Enable Catbird MLS Channels (`workspace/self` + `channels/default` + `#general`) on an existing joined group
    EnableChannels {
        /// Atmosphere Group DID (`did:plc:...` or `did:web:...`) or handle
        group: String,
        /// Default MLS delivery sequencer DID (defaults to CATMOS_MLS_DS_DID or did:web:chat.catbird.blue)
        #[arg(long)]
        sequencer: Option<String>,
        /// Optional Partridge v2 Archive Indexer DID
        #[arg(long)]
        archive_indexer: Option<String>,
        /// Default channel history visibility (`shared` or `from-join`)
        #[arg(long, default_value = "shared")]
        history: String,
        /// Group host URL (dynamically resolved from DID document when omitted)
        #[arg(long)]
        host: Option<String>,
        /// Explicit group host service DID
        #[arg(long)]
        host_did: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// List or create `blue.catbird.chat.category` sidebar categories in `workspace/self`
    #[command(subcommand)]
    Categories(CategoryCommands),
}

#[derive(Subcommand, Debug)]
pub enum CategoryCommands {
    /// List categories in `blue.catbird.chat.workspace/self`
    List {
        /// Atmosphere Group DID (`did:plc:...` or `did:web:...`) or handle
        group: String,
        /// Group host URL (dynamically resolved from DID document when omitted)
        #[arg(long)]
        host: Option<String>,
        /// Explicit group host service DID
        #[arg(long)]
        host_did: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Create a new `blue.catbird.chat.category` record in `blue.catbird.chat.workspace/self`
    Create {
        /// Atmosphere Group DID (`did:plc:...` or `did:web:...`) or handle
        group: String,
        /// Category display name (e.g. `Core`, `Streams`, `Topics`)
        #[arg(long)]
        name: String,
        /// Sort order integer (e.g. 100, 200, 300)
        #[arg(long, default_value_t = 100)]
        order: i64,
        /// Collapse category by default in clients
        #[arg(long)]
        collapsed: bool,
        /// Group host URL (dynamically resolved from DID document when omitted)
        #[arg(long)]
        host: Option<String>,
        /// Explicit group host service DID
        #[arg(long)]
        host_did: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum ChannelCommands {
    /// List Space-backed `#channels` for a workspace (falling back to local SQLite cache if offline)
    List {
        /// Atmosphere Group DID (`did:plc:...` or `did:web:...`) or handle
        group: String,
        /// Group host URL (dynamically resolved from DID document when omitted)
        #[arg(long)]
        host: Option<String>,
        /// Explicit group host service DID
        #[arg(long)]
        host_did: Option<String>,
        /// Read strictly from local SQLite `group_room_links` offline cache without network calls
        #[arg(long)]
        offline: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Create a new Space-backed encrypted `#channel` (`conversationKind = "channel"` + `blue.catbird.chat.channel`)
    Create {
        /// Atmosphere Group DID (`did:plc:...` or `did:web:...`) or handle
        group: String,
        /// Channel name (e.g. `engineering` or `#engineering`)
        #[arg(long)]
        name: String,
        /// Optional channel topic / description
        #[arg(long)]
        topic: Option<String>,
        /// Optional `blue.catbird.chat.category` record key (`rkey`)
        #[arg(long)]
        category: Option<String>,
        /// Channel sort order within its category
        #[arg(long, default_value_t = 100)]
        order: i64,
        /// History visibility (`shared` or `from-join`)
        #[arg(long, default_value = "shared")]
        history: String,
        /// Optional rolling days window for `shared` history
        #[arg(long)]
        rolling_days: Option<u32>,
        /// Post policy (`all-members`, `moderators-and-admins`, or `admins-only`)
        #[arg(long, default_value = "all-members")]
        post_policy: String,
        /// Place channel in a fresh unlisted role-gated `channels/<tid>` Space
        #[arg(long)]
        unlisted: bool,
        /// Role(s) allowed to read an unlisted/role-gated channel Space (e.g. `moderator`)
        #[arg(long = "allowed-role")]
        allowed_roles: Vec<String>,
        /// Override invite link admission mode (`true` = approvalRequired, `false` = open)
        #[arg(long)]
        approval_required: Option<bool>,
        /// Explicit channel Space URI override (`at:space/<groupDid>/blue.catbird.chat.channels/<skey>`)
        #[arg(long)]
        space: Option<String>,
        /// MLS delivery sequencer DID (defaults to CATMOS_MLS_DS_DID or did:web:chat.catbird.blue)
        #[arg(long)]
        sequencer: Option<String>,
        /// Group host URL (dynamically resolved from DID document when omitted)
        #[arg(long)]
        host: Option<String>,
        /// Explicit group host service DID
        #[arg(long)]
        host_did: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Join a Space-backed `#channel` via its `blue.catbird.chat.channel` Space record (verifying two-way binding)
    Join {
        /// Atmosphere Group DID (`did:plc:...` or `did:web:...`) or handle
        group: String,
        /// Channel `#name`, record key (`rkey`), or MLS `conversation_id`
        channel: String,
        /// Optional explicit channel Space URI
        #[arg(long)]
        space: Option<String>,
        /// Optional explicit channel record key
        #[arg(long)]
        rkey: Option<String>,
        /// Optional explicit MLS conversation ID
        #[arg(long)]
        convo_id: Option<String>,
        /// Optional explicit MLS sequencer DID
        #[arg(long)]
        sequencer: Option<String>,
        /// Optional explicit invite link ID override
        #[arg(long)]
        invite_link_id: Option<String>,
        /// Optional explicit base64 invite secret override
        #[arg(long)]
        invite_secret: Option<String>,
        /// Group host URL (dynamically resolved from DID document when omitted)
        #[arg(long)]
        host: Option<String>,
        /// Explicit group host service DID
        #[arg(long)]
        host_did: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Archive (or `--unarchive`) a `#channel` in its `blue.catbird.chat.channel` Space record via `getGroupAuth`
    Archive {
        /// Atmosphere Group DID (`did:plc:...` or `did:web:...`) or handle
        group: String,
        /// Channel `#name`, record key (`rkey`), or MLS `conversation_id`
        channel: String,
        /// Optional explicit channel Space URI
        #[arg(long)]
        space: Option<String>,
        /// Restore an archived channel (`archived = false`)
        #[arg(long)]
        unarchive: bool,
        /// Group host URL (dynamically resolved from DID document when omitted)
        #[arg(long)]
        host: Option<String>,
        /// Explicit group host service DID
        #[arg(long)]
        host_did: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Reconcile workspace MLS channel membership & rotate invite links against `org.atgrp.members` (§5.5)
    Reconcile {
        /// Atmosphere Group DID (`did:plc:...` or `did:web:...`) or handle
        group: String,
        /// Optional single channel `#name`, `rkey`, or `conversation_id` (defaults to all channels)
        #[arg(long)]
        channel: Option<String>,
        /// Optional ejected member DID for cross-channel §5.5 Check (b) removal + link rotation
        #[arg(long)]
        ejected_did: Option<String>,
        /// Group host URL (dynamically resolved from DID document when omitted)
        #[arg(long)]
        host: Option<String>,
        /// Explicit group host service DID
        #[arg(long)]
        host_did: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Fetch a paginated channel member & device-leaf roster (`blue.catbird.chat.getConversationRoster`)
    Roster {
        /// Channel conversation ID (UUID), or workspace group DID/handle when `channel` is also given
        target: String,
        /// Optional channel `#name`, `rkey`, or conversation ID when `target` is a workspace group
        channel: Option<String>,
        /// Pagination cursor from a previous `roster` page
        #[arg(long)]
        cursor: Option<String>,
        /// Page size (1..=100)
        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u32).range(1..=100))]
        limit: u32,
        /// Pin snapshot `rosterVersion` across pages (restarts from page 1 on 409 SnapshotChanged)
        #[arg(long)]
        roster_version: Option<i64>,
        /// Fetch all pages to completion and verify canonical `O8` `rosterHash`
        #[arg(long)]
        all: bool,
        /// Show only 60-day dormant device leaves
        #[arg(long)]
        dormant_only: bool,
        /// Optional explicit channel Space URI
        #[arg(long)]
        space: Option<String>,
        /// Group host URL (dynamically resolved from DID document when omitted)
        #[arg(long)]
        host: Option<String>,
        /// Explicit group host service DID
        #[arg(long)]
        host_did: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Get or set this device's per-channel push notification level (`all`, `mentions`, or `muted`)
    PushLevel {
        /// Notification level (`all|mentions|muted`) with `--convo`/`--group`, OR conversation ID / workspace group
        first: String,
        /// Optional level (`all|mentions|muted`) when `first` is a convo ID, or `#channel` when `first` is a group
        second: Option<String>,
        /// Optional level (`all|mentions|muted`) when `first` is a group and `second` is a `#channel`
        third: Option<String>,
        /// Channel conversation ID (UUID) when passing `<all|mentions|muted>` as the positional argument
        #[arg(long)]
        convo: Option<String>,
        /// Workspace group DID/handle (paired with `--channel`)
        #[arg(long)]
        group: Option<String>,
        /// Channel `#name`, `rkey`, or conversation ID (paired with `--group`)
        #[arg(long)]
        channel: Option<String>,
        /// Read local cached/default push level only without calling `getConversationPushLevel`
        #[arg(long)]
        local: bool,
        /// Optional explicit channel Space URI
        #[arg(long)]
        space: Option<String>,
        /// Group host URL (dynamically resolved from DID document when omitted)
        #[arg(long)]
        host: Option<String>,
        /// Explicit group host service DID
        #[arg(long)]
        host_did: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Inspect (or advance) non-blocking background `D-1` device-key verification progress for a channel
    VerifyStatus {
        /// Channel conversation ID (UUID), or workspace group DID/handle when `channel` is also given
        target: String,
        /// Optional channel `#name`, `rkey`, or conversation ID when `target` is a workspace group
        channel: Option<String>,
        /// Advance the bounded 5-way background `D-1` verification backlog before reporting status
        #[arg(long)]
        advance: bool,
        /// Maximum number of peer DIDs to verify when `--advance` is set (default 5)
        #[arg(long)]
        max_dids: Option<u32>,
        /// Optional explicit channel Space URI
        #[arg(long)]
        space: Option<String>,
        /// Group host URL (dynamically resolved from DID document when omitted)
        #[arg(long)]
        host: Option<String>,
        /// Explicit group host service DID
        #[arg(long)]
        host_did: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
}

pub async fn handle_group_command(cmd: GroupCommands) -> anyhow::Result<()> {
    match cmd {
        GroupCommands::Workspace(ws_cmd) => handle_workspace_command(ws_cmd).await,
        GroupCommands::Channel(ch_cmd) => handle_channel_command(ch_cmd).await,
        GroupCommands::LinkRoom {
            group_did,
            convo,
            host,
            label,
            json,
        } => {
            let (_did, db) = open_active_account_db().await?;
            let directory = GroupRoomDirectory::new(&db);
            let link = directory
                .link_room(&group_did, &convo, host.as_deref(), label.as_deref())
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&link)?);
            } else {
                println!(
                    "Linked Atmosphere Group {} -> MLS room {} (local offline cache/pointer)",
                    link.group_did, link.conversation_id
                );
            }
            Ok(())
        }
        GroupCommands::UnlinkRoom {
            group_did,
            convo,
            json,
        } => {
            let (_did, db) = open_active_account_db().await?;
            let directory = GroupRoomDirectory::new(&db);
            let removed = directory.unlink_room(&group_did, &convo).await?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "groupDid": group_did,
                        "conversationId": convo,
                        "removed": removed,
                    }))?
                );
            } else if removed {
                println!("Unlinked MLS room {convo} from Atmosphere Group {group_did}");
            } else {
                println!("No link found for Atmosphere Group {group_did} and MLS room {convo}");
            }
            Ok(())
        }
        GroupCommands::Rooms { group_did, json } => {
            let (_did, db) = open_active_account_db().await?;
            let directory = GroupRoomDirectory::new(&db);
            let links = directory.list_rooms(group_did.as_deref()).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&links)?);
            } else if links.is_empty() {
                println!("No linked MLS rooms.");
            } else {
                for link in links {
                    let label = link
                        .label
                        .as_deref()
                        .map(|l| format!(" [{l}]"))
                        .unwrap_or_default();
                    let host = link
                        .host_url
                        .as_deref()
                        .map(|h| format!(" ({h})"))
                        .unwrap_or_default();
                    let archived = if link.archived { " [archived]" } else { "" };
                    println!(
                        "  {} -> {}{label}{host}{archived}",
                        link.group_did, link.conversation_id
                    );
                }
            }
            Ok(())
        }
        GroupCommands::List {
            limit,
            cursor,
            host,
            host_did,
            json,
        } => {
            let cfg = GroupHostConfig::from_env_or_arg(host.as_deref(), host_did.as_deref())?;
            let (did, _db, service) = open_group_service(cfg).await?;
            let listing = service
                .list_actor_groups(&did, Some(limit), cursor.as_deref())
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&listing)?);
            } else if listing.groups.is_empty() {
                println!("No Atmosphere Groups found on {}.", listing.host_origin);
            } else {
                for g in &listing.groups {
                    let title = g.display_name.as_deref().unwrap_or(g.handle.as_str());
                    let count = g.member_count.unwrap_or(0);
                    println!(
                        "  {} (@{}, members={}, did={})",
                        title,
                        g.handle.as_str(),
                        count,
                        g.did.as_str()
                    );
                }
                if let Some(ref next) = listing.cursor {
                    println!("Next cursor: {next}");
                }
            }
            Ok(())
        }
        GroupCommands::Inspect {
            group,
            host,
            host_did,
            json,
        } => {
            let cfg = GroupHostConfig::from_env_or_arg(host.as_deref(), host_did.as_deref())?;
            let (did, db, service) = open_group_service(cfg).await?;
            let info = service.inspect_group(Some(&did), &group, Some(&db)).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                println!(
                    "Group:       {}",
                    info.group
                        .display_name
                        .as_deref()
                        .unwrap_or(info.group.handle.as_str())
                );
                println!("Handle:      @{}", info.group.handle.as_str());
                println!("DID:         {}", info.group_did);
                if let Some(ref desc) = info.group.description {
                    println!("Description: {desc}");
                }
                if let Some(ref url) = info.console_url {
                    println!("Console:     {url}");
                }
                println!("Roles:       {}", info.roles.len());
                println!("Members:     {}", info.members.len());
                if !info.linked_mls_rooms.is_empty() {
                    println!("Cached/linked MLS channels:");
                    for link in &info.linked_mls_rooms {
                        let label = link
                            .label
                            .as_deref()
                            .map(|l| format!(" [{l}]"))
                            .unwrap_or_default();
                        println!("  {}{label}", link.conversation_id);
                    }
                }
            }
            Ok(())
        }
        GroupCommands::Create {
            handle,
            name,
            description,
            join_policy,
            private,
            scope,
            host,
            host_did,
            json,
        } => {
            let policy = GroupJoinPolicy::parse(&join_policy)?;
            let cfg = GroupHostConfig::from_env_or_arg(host.as_deref(), host_did.as_deref())?;
            let (did, _db, service) = open_group_service(cfg).await?;
            let created = service
                .create_group(&did, &handle, &name, description, policy, private, scope)
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&created)?);
            } else {
                println!(
                    "Provisioned Atmosphere Group @{} ({})",
                    created.handle, created.did
                );
                println!("  Meta space:    {}", created.meta_space);
                println!("  Members space: {}", created.members_space);
                if let Some(ref url) = created.console_url {
                    println!("  Console:       {url}");
                }
            }
            Ok(())
        }
        GroupCommands::Join {
            group,
            code,
            note,
            host,
            host_did,
            json,
        } => {
            let cfg = GroupHostConfig::from_env_or_arg(host.as_deref(), host_did.as_deref())?;
            let (did, _db, service) = open_group_service(cfg).await?;
            let joined = service
                .join_group(&did, &group, code.as_deref(), note)
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&joined)?);
            } else {
                println!(
                    "Atmosphere Group {} succeeded (status={})",
                    joined.mode,
                    joined.status.as_deref().unwrap_or("ok")
                );
            }
            Ok(())
        }
    }
}

async fn handle_workspace_command(cmd: WorkspaceCommands) -> anyhow::Result<()> {
    match cmd {
        WorkspaceCommands::List {
            include_uninitialized,
            json,
        } => {
            let (db, _unified, ws_svc) = open_workspace_service().await?;
            let workspaces = ws_svc.list_workspaces(Some(&db)).await?;
            let uninitialized = if include_uninitialized {
                ws_svc.list_joined_groups_without_channels()?
            } else {
                Vec::new()
            };
            if json {
                if include_uninitialized {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "workspaces": workspaces,
                            "groupsWithoutChannels": uninitialized,
                        }))?
                    );
                } else {
                    println!("{}", serde_json::to_string_pretty(&workspaces)?);
                }
            } else if workspaces.is_empty() && uninitialized.is_empty() {
                println!("No chat-enabled Atmosphere Group Workspaces found.");
            } else {
                for ws in &workspaces {
                    println!(
                        "  {} (@{}, did={}, channels={}, categories={}, host={})",
                        ws.display_name,
                        ws.handle,
                        ws.group_did,
                        ws.channels.len(),
                        ws.categories.len(),
                        ws.host_origin
                    );
                }
                if !uninitialized.is_empty() {
                    println!("Joined Atmosphere Groups without channels:");
                    for g in &uninitialized {
                        let action = if g.viewer_is_admin {
                            "run `catmos group workspace enable-channels`"
                        } else {
                            "ask an admin to enable channels"
                        };
                        println!(
                            "  {} (@{}, did={}) — {action}",
                            g.display_name, g.handle, g.group_did
                        );
                    }
                }
            }
            Ok(())
        }
        WorkspaceCommands::Init {
            handle,
            name,
            description,
            join_policy,
            private,
            stewards,
            admission_token,
            sequencer,
            archive_indexer,
            history,
            host,
            host_did,
            json,
        } => {
            let policy = GroupJoinPolicy::parse(&join_policy)?;
            let history_policy = parse_history_policy(&history)?;
            let (host_origin, host_did) =
                WorkspaceChannelService::resolve_init_host(host.as_deref(), host_did.as_deref())?;
            let resolved_handle =
                catmos_core::groups::resolve_workspace_handle(&handle, &host_origin)?;
            let (db, unified, ws_svc) = open_workspace_service().await?;
            let default_sequencer_did = sequencer.unwrap_or_else(|| unified.home_ds_did());

            let summary = ws_svc
                .init_workspace(
                    CreateWorkspaceInput {
                        host_origin,
                        host_did,
                        handle: resolved_handle,
                        display_name: name,
                        description,
                        join_policy: Some(policy.as_wire_str().to_owned()),
                        meta_public_read: Some(!private),
                        stewards,
                        admission_token,
                        default_sequencer_did,
                        archive_indexer_did: archive_indexer,
                        default_history_visibility: Some(history_policy),
                    },
                    Some(&db),
                )
                .await?;

            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "Initialized Atmosphere Group Workspace {} (@{}, {})",
                    summary.display_name, summary.handle, summary.group_did
                );
                println!("  Host:            {}", summary.host_origin);
                println!(
                    "  Default Space:   {}",
                    summary.config.default_channel_space
                );
                if let Some(ch) = summary.channels.first() {
                    println!(
                        "  Default Channel: #{} (convo={}, rkey={})",
                        ch.name, ch.conversation_id, ch.rkey
                    );
                }
            }
            Ok(())
        }
        WorkspaceCommands::EnableChannels {
            group,
            sequencer,
            archive_indexer,
            history,
            host,
            host_did,
            json,
        } => {
            let history_policy: ChannelHistoryPolicy = parse_history_policy(&history)?;
            let (db, unified, ws_svc) = open_workspace_service().await?;
            let group_did =
                resolve_group_did_arg(&group, host.as_deref(), host_did.as_deref()).await?;
            let (host_origin, host_did) =
                ws_svc.resolve_group_host(&group_did, host.as_deref(), host_did.as_deref())?;
            let default_sequencer_did = sequencer.unwrap_or_else(|| unified.home_ds_did());

            let summary = ws_svc
                .enable_channels(
                    EnableChannelsInput {
                        group_did,
                        host_origin,
                        host_did,
                        default_sequencer_did,
                        archive_indexer_did: archive_indexer,
                        default_history_visibility: Some(history_policy),
                    },
                    Some(&db),
                )
                .await?;

            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "Enabled Catbird MLS Channels on @{} ({})",
                    summary.handle, summary.group_did
                );
                println!(
                    "  Default Space:   {}",
                    summary.config.default_channel_space
                );
                if let Some(ch) = summary.channels.first() {
                    println!(
                        "  Default Channel: #{} (convo={}, rkey={})",
                        ch.name, ch.conversation_id, ch.rkey
                    );
                }
            }
            Ok(())
        }
        WorkspaceCommands::Categories(cat_cmd) => match cat_cmd {
            CategoryCommands::List {
                group,
                host,
                host_did,
                json,
            } => {
                let (_db, _unified, ws_svc) = open_workspace_service().await?;
                let group_did =
                    resolve_group_did_arg(&group, host.as_deref(), host_did.as_deref()).await?;
                let (host_origin, host_did) =
                    ws_svc.resolve_group_host(&group_did, host.as_deref(), host_did.as_deref())?;
                let cats = ws_svc.list_categories(&group_did, &host_origin, &host_did)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&cats)?);
                } else if cats.is_empty() {
                    println!("No categories found in workspace {group_did}.");
                } else {
                    for c in cats {
                        let collapsed = if c.collapsed_by_default {
                            " [collapsed]"
                        } else {
                            ""
                        };
                        println!("  [{}] {} (rkey={}){collapsed}", c.order, c.name, c.rkey);
                    }
                }
                Ok(())
            }
            CategoryCommands::Create {
                group,
                name,
                order,
                collapsed,
                host,
                host_did,
                json,
            } => {
                let (_db, _unified, ws_svc) = open_workspace_service().await?;
                let group_did =
                    resolve_group_did_arg(&group, host.as_deref(), host_did.as_deref()).await?;
                let (host_origin, host_did) =
                    ws_svc.resolve_group_host(&group_did, host.as_deref(), host_did.as_deref())?;
                let created = ws_svc.create_category(
                    &group_did,
                    &host_origin,
                    &host_did,
                    name,
                    order,
                    collapsed,
                )?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&created)?);
                } else {
                    println!(
                        "Created category '{}' (order={}, rkey={}) in {}",
                        created.name, created.order, created.rkey, group_did
                    );
                }
                Ok(())
            }
        },
    }
}

async fn handle_channel_command(cmd: ChannelCommands) -> anyhow::Result<()> {
    match cmd {
        ChannelCommands::List {
            group,
            host,
            host_did,
            offline,
            json,
        } => {
            if offline {
                let (_did, db) = open_active_account_db().await?;
                let group_did = group.trim().to_owned();
                let links = GroupRoomDirectory::new(&db)
                    .list_rooms(Some(&group_did))
                    .await?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "groupDid": group_did,
                            "source": "offline_cache",
                            "channels": links,
                        }))?
                    );
                } else if links.is_empty() {
                    println!("No offline cached channels for {group_did}.");
                } else {
                    println!("Cached workspace channels for {group_did} (offline cache):");
                    for l in links {
                        let name = l.label.as_deref().unwrap_or(&l.conversation_id);
                        let arch = if l.archived { " [archived]" } else { "" };
                        println!("  {name} (convo={}){arch}", l.conversation_id);
                    }
                }
                return Ok(());
            }

            let (db, _unified, ws_svc) = open_workspace_service().await?;
            let group_did =
                resolve_group_did_arg(&group, host.as_deref(), host_did.as_deref()).await?;
            let (host_origin, host_did) =
                ws_svc.resolve_group_host(&group_did, host.as_deref(), host_did.as_deref())?;
            let listed = ws_svc
                .list_channels(&group_did, &host_origin, &host_did, Some(&db), false)
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&listed)?);
            } else if listed.channels.is_empty() {
                println!("No channels found for workspace {group_did}.");
            } else {
                if listed.source == "offline_cache" {
                    println!(
                        "Workspace {group_did} channels (offline cache — host unreachable: {}):",
                        listed
                            .host_unreachable_reason
                            .as_deref()
                            .unwrap_or("unknown")
                    );
                }
                for ch in &listed.channels {
                    let arch = if ch.archived { " [archived]" } else { "" };
                    let policy = format!(" [{}]", ch.post_policy.as_wire_str());
                    println!(
                        "  #{} (convo={}, rkey={}, space={}){policy}{arch}",
                        ch.name, ch.conversation_id, ch.rkey, ch.space_uri
                    );
                }
            }
            Ok(())
        }
        ChannelCommands::Create {
            group,
            name,
            topic,
            category,
            order,
            history,
            rolling_days,
            post_policy,
            unlisted,
            allowed_roles,
            approval_required,
            space,
            sequencer,
            host,
            host_did,
            json,
        } => {
            let history_policy = parse_history_policy(&history)?;
            let post_policy = parse_post_policy(&post_policy)?;
            let (db, unified, ws_svc) = open_workspace_service().await?;
            let group_did =
                resolve_group_did_arg(&group, host.as_deref(), host_did.as_deref()).await?;
            let (host_origin, host_did) =
                ws_svc.resolve_group_host(&group_did, host.as_deref(), host_did.as_deref())?;
            let sequencer_did = sequencer.unwrap_or_else(|| unified.home_ds_did());
            let clean_name = name.trim().trim_start_matches('#').to_owned();

            let created = ws_svc
                .create_channel(
                    CreateChannelInput {
                        group_did,
                        host_origin,
                        host_did,
                        channel_space_uri: space,
                        category_rkey: category,
                        name: clean_name,
                        topic,
                        order,
                        history_policy,
                        rolling_days,
                        post_policy,
                        unlisted,
                        allowed_roles,
                        approval_required,
                        sequencer_did,
                    },
                    Some(&db),
                )
                .await?;

            if json {
                println!("{}", serde_json::to_string_pretty(&created)?);
            } else {
                println!(
                    "Created channel #{} (convo={}, rkey={}, space={})",
                    created.name, created.conversation_id, created.rkey, created.space_uri
                );
            }
            Ok(())
        }
        ChannelCommands::Join {
            group,
            channel,
            space,
            rkey,
            convo_id,
            sequencer,
            invite_link_id,
            invite_secret,
            host,
            host_did,
            json,
        } => {
            let (db, _unified, ws_svc) = open_workspace_service().await?;
            let group_did =
                resolve_group_did_arg(&group, host.as_deref(), host_did.as_deref()).await?;
            let (host_origin, host_did) =
                ws_svc.resolve_group_host(&group_did, host.as_deref(), host_did.as_deref())?;
            let joined = ws_svc
                .join_channel(
                    &group_did,
                    &host_origin,
                    &host_did,
                    &channel,
                    space.as_deref(),
                    rkey.as_deref(),
                    convo_id.as_deref(),
                    sequencer.as_deref(),
                    invite_link_id.as_deref(),
                    invite_secret.as_deref(),
                    Some(&db),
                )
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&joined)?);
            } else {
                println!(
                    "Channel #{} join outcome={} (convo={}, space={}, rkey={})",
                    joined.channel_name,
                    joined.outcome,
                    joined.conversation_id,
                    joined.channel_space_uri,
                    joined.channel_rkey
                );
            }
            Ok(())
        }
        ChannelCommands::Archive {
            group,
            channel,
            space,
            unarchive,
            host,
            host_did,
            json,
        } => {
            let (db, _unified, ws_svc) = open_workspace_service().await?;
            let group_did =
                resolve_group_did_arg(&group, host.as_deref(), host_did.as_deref()).await?;
            let (host_origin, host_did) =
                ws_svc.resolve_group_host(&group_did, host.as_deref(), host_did.as_deref())?;
            let updated = ws_svc
                .archive_channel(
                    &group_did,
                    &host_origin,
                    &host_did,
                    &channel,
                    space.as_deref(),
                    !unarchive,
                    Some(&db),
                )
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&updated)?);
            } else {
                let verb = if updated.archived {
                    "Archived"
                } else {
                    "Unarchived"
                };
                println!(
                    "{verb} channel #{} (convo={}, rkey={}, space={})",
                    updated.name, updated.conversation_id, updated.rkey, updated.space_uri
                );
            }
            Ok(())
        }
        ChannelCommands::Reconcile {
            group,
            channel,
            ejected_did,
            host,
            host_did,
            json,
        } => {
            let (db, _unified, ws_svc) = open_workspace_service().await?;
            let group_did =
                resolve_group_did_arg(&group, host.as_deref(), host_did.as_deref()).await?;
            let (host_origin, host_did) =
                ws_svc.resolve_group_host(&group_did, host.as_deref(), host_did.as_deref())?;
            let outcomes = ws_svc
                .reconcile_channels(
                    &group_did,
                    &host_origin,
                    &host_did,
                    channel.as_deref(),
                    ejected_did.as_deref(),
                    Some(&db),
                )
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&outcomes)?);
            } else if outcomes.is_empty() {
                println!("Workspace {group_did} channels are in sync (0 actions required).");
            } else {
                for out in outcomes {
                    println!(
                        "  Reconciled {} (rkey={}): removed={}, role_updates={}, rotated_link={:?}, space_updated={}",
                        out.conversation_id,
                        out.channel_rkey,
                        out.removed_dids.len(),
                        out.updated_roles.len(),
                        out.rotated_invite_link_id,
                        out.updated_channel_space_record
                    );
                }
            }
            Ok(())
        }
        ChannelCommands::Roster {
            target,
            channel,
            cursor,
            limit,
            roster_version,
            all,
            dormant_only,
            space,
            host,
            host_did,
            json,
        } => {
            let (db, _unified, ws_svc) = open_workspace_service().await?;
            let convo_id = resolve_channel_target_arg(
                &ws_svc,
                &db,
                &target,
                channel.as_deref(),
                space.as_deref(),
                host.as_deref(),
                host_did.as_deref(),
            )
            .await?;
            let out = ws_svc.fetch_channel_roster(
                &convo_id,
                cursor.as_deref(),
                Some(limit),
                roster_version,
                all,
                dormant_only,
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "Channel roster {} (version={}, members={}, leaves={}, dormant={}{})",
                    out.page.conversation_id,
                    out.page.roster_version,
                    out.page.member_count,
                    out.page.leaf_count,
                    out.dormant_leaf_count,
                    if out.snapshot_restarted {
                        ", restarted on 409 SnapshotChanged"
                    } else {
                        ""
                    }
                );
                let mut dormant_by_did: std::collections::HashMap<&str, usize> =
                    std::collections::HashMap::new();
                for leaf in &out.page.leaves {
                    if leaf.is_dormant || leaf.device_status.eq_ignore_ascii_case("dormant") {
                        *dormant_by_did.entry(leaf.user_did.as_str()).or_insert(0) += 1;
                    }
                }
                for p in &out.page.participants {
                    let dormant_tag = match dormant_by_did.get(p.user_did.as_str()).copied() {
                        Some(n) if n > 0 => format!(" [dormant:{n}]"),
                        _ => String::new(),
                    };
                    println!(
                        "  {} [{}] status={} leaves={}{dormant_tag}",
                        p.user_did, p.role, p.status, p.leaf_count
                    );
                }
                if let Some(ref next) = out.page.next_cursor {
                    println!(
                        "Next page: --cursor {next} --roster-version {}",
                        out.page.roster_version
                    );
                }
            }
            Ok(())
        }
        ChannelCommands::PushLevel {
            first,
            second,
            third,
            convo,
            group,
            channel,
            local,
            space,
            host,
            host_did,
            json,
        } => {
            let (group_arg, channel_or_convo, mode) = resolve_push_level_args(
                &first,
                second.as_deref(),
                third.as_deref(),
                convo.as_deref(),
                group.as_deref(),
                channel.as_deref(),
            )?;
            let (db, _unified, ws_svc) = open_workspace_service().await?;
            let convo_id = match group_arg {
                Some(g) => {
                    resolve_channel_target_arg(
                        &ws_svc,
                        &db,
                        &g,
                        Some(&channel_or_convo),
                        space.as_deref(),
                        host.as_deref(),
                        host_did.as_deref(),
                    )
                    .await?
                }
                None => channel_or_convo,
            };
            let out = ws_svc.channel_push_level(&convo_id, mode, local)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "Channel {} push level: {} (source={})",
                    out.conversation_id,
                    out.level.as_wire_str(),
                    out.source
                );
            }
            Ok(())
        }
        ChannelCommands::VerifyStatus {
            target,
            channel,
            advance,
            max_dids,
            space,
            host,
            host_did,
            json,
        } => {
            let (db, _unified, ws_svc) = open_workspace_service().await?;
            let convo_id = resolve_channel_target_arg(
                &ws_svc,
                &db,
                &target,
                channel.as_deref(),
                space.as_deref(),
                host.as_deref(),
                host_did.as_deref(),
            )
            .await?;
            let out = ws_svc.channel_verify_status(&convo_id, advance, max_dids)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                let p = &out.progress;
                let state = if p.failed_leaves > 0 || !out.quarantined_entries.is_empty() {
                    "ALERT"
                } else if p.fully_verified && p.pending_leaves == 0 {
                    "VERIFIED"
                } else {
                    "VERIFYING"
                };
                println!(
                    "Channel {} D-1 verification: {state} (verified={}/{}, pending={}, failed={}, quarantined={})",
                    p.conversation_id,
                    p.verified_leaves,
                    p.total_leaves,
                    p.pending_leaves,
                    p.failed_leaves,
                    out.quarantined_entries
                        .len()
                        .max(p.quarantined_leaf_identities.len()),
                );
                for leaf_id in &p.quarantined_leaf_identities {
                    println!("  quarantined leaf: {leaf_id}");
                }
                for q in &out.quarantined_entries {
                    println!(
                        "  quarantined seq={} sender={}#{}: {}",
                        q.seq, q.claimed_sender_did, q.claimed_device_id, q.reason
                    );
                }
            }
            Ok(())
        }
    }
}

async fn resolve_channel_target_arg(
    ws_svc: &WorkspaceChannelService,
    db: &Database,
    target: &str,
    channel: Option<&str>,
    space: Option<&str>,
    host: Option<&str>,
    host_did: Option<&str>,
) -> anyhow::Result<String> {
    if let Some(ch_ref) = channel {
        let group_did = resolve_group_did_arg(target, host, host_did).await?;
        let cid = ws_svc
            .resolve_channel_conversation_id(
                Some(&group_did),
                host,
                host_did,
                ch_ref,
                space,
                Some(db),
            )
            .await?;
        return Ok(cid);
    }
    Ok(target.trim().to_owned())
}

fn resolve_push_level_args(
    first: &str,
    second: Option<&str>,
    third: Option<&str>,
    convo_flag: Option<&str>,
    group_flag: Option<&str>,
    channel_flag: Option<&str>,
) -> anyhow::Result<(
    Option<String>,
    String,
    Option<catbird_mls::ChannelNotificationMode>,
)> {
    // Pattern 1: `push-level <all|mentions|muted> --convo <uuid>` or `--group <g> --channel <ch>`
    if let Ok(mode) = parse_notification_mode(first) {
        if let Some(cid) = convo_flag.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok((None, cid.to_owned(), Some(mode)));
        }
        if let (Some(g), Some(ch)) = (
            group_flag.map(str::trim).filter(|s| !s.is_empty()),
            channel_flag.map(str::trim).filter(|s| !s.is_empty()),
        ) {
            return Ok((Some(g.to_owned()), ch.to_owned(), Some(mode)));
        }
        if let Some(s) = second.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(t) = third.map(str::trim).filter(|s| !s.is_empty()) {
                return Ok((Some(s.to_owned()), t.to_owned(), Some(mode)));
            }
            return Ok((None, s.to_owned(), Some(mode)));
        }
        anyhow::bail!(
            "specify --convo <conversation_id> or --group <group> --channel <#channel> with push-level `{first}`"
        );
    }

    // Pattern 2: `push-level <group> <channel> [<all|mentions|muted>]`
    if let Some(t) = third.map(str::trim).filter(|s| !s.is_empty()) {
        let mode = parse_notification_mode(t)?;
        let ch = second
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("missing channel argument"))?;
        return Ok((Some(first.trim().to_owned()), ch.to_owned(), Some(mode)));
    }

    // Pattern 3: `push-level <convo> <all|mentions|muted>` OR `push-level <group> <channel>` (GET)
    if let Some(s) = second.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(mode) = parse_notification_mode(s) {
            return Ok((None, first.trim().to_owned(), Some(mode)));
        }
        return Ok((Some(first.trim().to_owned()), s.to_owned(), None));
    }

    // Pattern 4: `push-level <convo>` (GET)
    Ok((None, first.trim().to_owned(), None))
}

async fn resolve_group_did_arg(
    group: &str,
    host: Option<&str>,
    host_did: Option<&str>,
) -> anyhow::Result<String> {
    let trimmed = group.trim().trim_start_matches('@');
    if trimmed.starts_with("did:") {
        catmos_core::groups::validate_did(trimmed)?;
        return Ok(trimmed.to_owned());
    }
    let host_url = host
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_WORKSPACE_HOST_URL);
    let cfg = GroupHostConfig::parse(host_url, host_did)?;
    let (_did, _db, svc) = open_group_service(cfg).await?;
    let resolved = svc.resolve_group_did(trimmed).await?;
    Ok(resolved.as_str().to_owned())
}

async fn open_active_account_db() -> anyhow::Result<(String, Database)> {
    let config = Config::load()?;
    let did = config
        .default_account
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("No account configured. Run `catmos login` first."))?
        .to_string();
    let account_dir = Config::account_data_dir(&did)?;
    let db_path = account_dir.join("catmos.db");
    let db_key = catmos_core::mls::context::get_or_create_db_key(&did)?;
    let db = Database::open(&db_path, &db_key).await?;
    Ok((did, db))
}

async fn open_workspace_service(
) -> anyhow::Result<(Database, CliUnifiedMlsClient, WorkspaceChannelService)> {
    let config = Config::load()?;
    let (did, db) = open_active_account_db().await?;
    let restored = restore_saved_auth(&db, &did)
        .await?
        .ok_or_else(|| anyhow::anyhow!("No saved session found. Run `catmos login` first."))?;
    if matches!(restored.auth, AuthMethod::AppPassword { .. }) {
        anyhow::bail!(
            "Workspace Channels require an OAuth/CAB session. Run `catmos login` in this profile."
        );
    }
    let data_dir = Config::native_storage_root()?;
    let home_ds_did = std::env::var("CATMOS_MLS_DS_DID")
        .unwrap_or_else(|_| "did:web:chat.catbird.blue".to_string());
    let home_ds_endpoint =
        std::env::var("CATMOS_MLS_DS_URL").unwrap_or_else(|_| config.server.mls_url.clone());
    let unified = CliUnifiedMlsClient::open_desktop(
        data_dir,
        &did,
        home_ds_did,
        home_ds_endpoint,
        restored.auth.pds_endpoint().to_owned(),
    )?;
    unified.set_session_auth(&restored.auth);
    let svc = WorkspaceChannelService::from_mls_client(Arc::clone(unified.sdk()))
        .with_default_sequencer_did(unified.home_ds_did());
    Ok((db, unified, svc))
}

async fn open_group_service(
    config: GroupHostConfig,
) -> anyhow::Result<(Did, Database, CatmosGroupService)> {
    let (did_str, db) = open_active_account_db().await?;
    let restored = restore_saved_auth(&db, &did_str)
        .await?
        .ok_or_else(|| anyhow::anyhow!("No saved session found. Run `catmos login` first."))?;
    let did = Did::parse(&did_str)?;
    match restored.auth {
        AuthMethod::Cab { auth, .. } => {
            let service = CatmosGroupService::from_cab(&auth, config)?;
            Ok((did, db, service))
        }
        _ => anyhow::bail!(
            "Atmosphere Groups requires a Petrel OAuth/CAB session. Run `catmos login` to sign in."
        ),
    }
}
