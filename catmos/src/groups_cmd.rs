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
use catmos_core::sanitize::sanitize_single_line;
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
                    sanitize_single_line(&link.group_did),
                    sanitize_single_line(&link.conversation_id)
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
                println!(
                    "Unlinked MLS room {} from Atmosphere Group {}",
                    sanitize_single_line(&convo),
                    sanitize_single_line(&group_did)
                );
            } else {
                println!(
                    "No link found for Atmosphere Group {} and MLS room {}",
                    sanitize_single_line(&group_did),
                    sanitize_single_line(&convo)
                );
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
                        .map(|l| format!(" [{}]", sanitize_single_line(l)))
                        .unwrap_or_default();
                    let host = link
                        .host_url
                        .as_deref()
                        .map(|h| format!(" ({})", sanitize_single_line(h)))
                        .unwrap_or_default();
                    println!(
                        "  {} -> {}{label}{host}",
                        sanitize_single_line(&link.group_did),
                        sanitize_single_line(&link.conversation_id)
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
            } else {
                for line in format_group_list_lines(&listing) {
                    println!("{line}");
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
                for line in format_group_inspect_lines(&info) {
                    println!("{line}");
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
                for line in format_group_create_lines(&created) {
                    println!("{line}");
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
                println!("{}", format_group_join_line(&joined));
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

fn format_group_list_lines(listing: &catmos_core::groups::ActorGroupsListing) -> Vec<String> {
    if listing.groups.is_empty() {
        return vec![format!(
            "No Atmosphere Groups found on {}.",
            sanitize_single_line(&listing.host_origin)
        )];
    }
    let mut out = Vec::new();
    for g in &listing.groups {
        let title = sanitize_single_line(g.display_name.as_deref().unwrap_or(g.handle.as_str()));
        let count = g.member_count.unwrap_or(0);
        out.push(format!(
            "  {} (@{}, members={}, did={})",
            title,
            sanitize_single_line(g.handle.as_str()),
            count,
            sanitize_single_line(g.did.as_str())
        ));
    }
    if let Some(ref next) = listing.cursor {
        out.push(format!("Next cursor: {}", sanitize_single_line(next)));
    }
    out
}

fn format_group_inspect_lines(info: &catmos_core::groups::GroupInspection) -> Vec<String> {
    let title = sanitize_single_line(
        info.group
            .display_name
            .as_deref()
            .unwrap_or(info.group.handle.as_str()),
    );
    let mut out = vec![
        format!("Group:       {title}"),
        format!(
            "Handle:      @{}",
            sanitize_single_line(info.group.handle.as_str())
        ),
        format!("DID:         {}", sanitize_single_line(&info.group_did)),
    ];
    if let Some(ref desc) = info.group.description {
        out.push(format!("Description: {}", sanitize_single_line(desc)));
    }
    if let Some(ref url) = info.console_url {
        out.push(format!("Console:     {}", sanitize_single_line(url)));
    }
    out.push(format!("Roles:       {}", info.roles.len()));
    out.push(format!("Members:     {}", info.members.len()));
    if !info.linked_mls_rooms.is_empty() {
        out.push("Linked MLS rooms (local metadata pointers only):".to_string());
        for link in &info.linked_mls_rooms {
            let label = link
                .label
                .as_deref()
                .map(|l| format!(" [{}]", sanitize_single_line(l)))
                .unwrap_or_default();
            out.push(format!(
                "  {}{label}",
                sanitize_single_line(&link.conversation_id)
            ));
        }
    }
    out
}

fn format_group_create_lines(created: &catmos_core::groups::GroupCreatedSummary) -> Vec<String> {
    let mut out = vec![
        format!(
            "Provisioned Atmosphere Group @{} ({})",
            sanitize_single_line(&created.handle),
            sanitize_single_line(&created.did)
        ),
        format!(
            "  Meta space:    {}",
            sanitize_single_line(&created.meta_space)
        ),
        format!(
            "  Members space: {}",
            sanitize_single_line(&created.members_space)
        ),
    ];
    if let Some(ref url) = created.console_url {
        out.push(format!("  Console:       {}", sanitize_single_line(url)));
    }
    out
}

fn format_group_join_line(joined: &catmos_core::groups::GroupJoinSummary) -> String {
    format!(
        "Atmosphere Group {} succeeded (status={})",
        sanitize_single_line(&joined.mode),
        sanitize_single_line(joined.status.as_deref().unwrap_or("ok"))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use catmos_core::groups::{
        ActorGroupsListing, GroupCreatedSummary, GroupInspection, GroupJoinSummary,
    };

    #[test]
    fn group_formatters_strip_escapes_and_bidi_while_json_stays_canonical() {
        let listing: ActorGroupsListing = serde_json::from_value(serde_json::json!({
            "hostOrigin": "https://groups.test",
            "actorDid": "did:plc:actor001",
            "cursor": "cur\x1b[31m123\u{202E}",
            "groups": [{
                "did": "did:plc:grp001",
                "handle": "team.groups.test",
                "displayName": "\x1b[31mTeam\x1b[0m \x1b]52;c;cHduZWQ=\x07Alpha\u{202E}",
                "memberCount": 7
            }]
        }))
        .unwrap();

        let rendered = format_group_list_lines(&listing).join("\n");
        assert!(rendered.contains("Team Alpha (@team.groups.test, members=7, did=did:plc:grp001)"));
        assert!(rendered.contains("Next cursor: cur123"));
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\u{202E}'));

        // JSON serialization retains canonical raw values.
        let json_out = serde_json::to_string(&listing).unwrap();
        assert!(json_out.contains("\\u001b[31mTeam"));

        let inspection: GroupInspection = serde_json::from_value(serde_json::json!({
            "hostOrigin": "https://groups.test",
            "groupDid": "did:plc:grp001",
            "consoleUrl": "https://groups.test/\x1b]8;;evil\x07console\x1b]8;;\x07",
            "group": {
                "did": "did:plc:grp001",
                "handle": "team.groups.test",
                "displayName": "\x1b[32mTeam\x1b[0m",
                "description": "Line1\r\n\u{009B}2JLine2\u{202E}"
            },
            "roles": [],
            "spaces": [],
            "members": [],
            "linkedMlsRooms": []
        }))
        .unwrap();
        let inspect_rendered = format_group_inspect_lines(&inspection).join("\n");
        assert!(inspect_rendered.contains("Group:       Team"));
        assert!(inspect_rendered.contains("Description: Line1 Line2"));
        assert!(inspect_rendered.contains("Console:     https://groups.test/console"));
        assert!(!inspect_rendered.contains('\x1b'));
        assert!(!inspect_rendered.contains('\u{009B}'));

        let created = GroupCreatedSummary {
            host_origin: "https://groups.test".to_string(),
            did: "did:plc:grp002".to_string(),
            handle: "g.test\x1b[31m".to_string(),
            meta_space: "space://meta\u{202E}".to_string(),
            members_space: "space://members\x1b[0m".to_string(),
            approving_member_did: None,
            console_url: Some("https://groups.test/c\x1b]0;title\x07".to_string()),
        };
        let created_rendered = format_group_create_lines(&created).join("\n");
        assert!(created_rendered.contains("@g.test (did:plc:grp002)"));
        assert!(created_rendered.contains("Meta space:    space://meta"));
        assert!(created_rendered.contains("Members space: space://members"));
        assert!(created_rendered.contains("Console:       https://groups.test/c"));
        assert!(!created_rendered.contains('\x1b'));
        assert!(!created_rendered.contains('\u{202E}'));

        let joined = GroupJoinSummary {
            host_origin: "https://groups.test".to_string(),
            mode: "open\x1b[31m".to_string(),
            group_did: None,
            status: Some("accepted\u{202E}\x07".to_string()),
            admission_issuer: None,
        };
        assert_eq!(
            format_group_join_line(&joined),
            "Atmosphere Group open succeeded (status=accepted)"
        );
    }
}
