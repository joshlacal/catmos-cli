//! Additive `catmos group` CLI subcommands for Atmosphere Groups (`org.atgrp.*`).
//!
//! Strict E2EE boundary: Atmosphere Groups are plaintext/role-governed community front-doors.
//! `link-room` / `unlink-room` / `rooms` manage local metadata pointers only and NEVER
//! synchronize plaintext `org.atgrp.members` into server-blind Catmos MLS rooms.

use clap::Subcommand;
use petrel_core::Did;

use catmos_core::auth::{restore_saved_auth, AuthMethod};
use catmos_core::groups::{
    CatmosGroupService, GroupHostConfig, GroupJoinPolicy, GroupRoomDirectory,
};
use catmos_core::storage::config::Config;
use catmos_core::storage::db::Database;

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
    /// List linked MLS rooms for an Atmosphere Group (or all groups)
    Rooms {
        /// Optional Atmosphere Group DID filter
        group_did: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
}

pub async fn handle_group_command(cmd: GroupCommands) -> anyhow::Result<()> {
    match cmd {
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
                    "Linked Atmosphere Group {} -> MLS room {} (metadata pointer only; MLS membership remains server-blind and invite-verified)",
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
                    println!(
                        "  {} -> {}{label}{host}",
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
                    println!("Linked MLS rooms (local metadata pointers only):");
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
