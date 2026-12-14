#![forbid(unsafe_code)]

use std::sync::Arc;

use clap::Parser;
use tokio::sync::RwLock;
use tracing::info;

use catmos_core::auth::app_password::AppPasswordAuth;
use catmos_core::auth::cab::CabAuth;
use catmos_core::auth::oauth::OAuthAuth;
use catmos_core::auth::{restore_saved_auth, AuthMethod};
use catmos_core::chat::ChatService;
use catmos_core::mls::MLS_CIPHER_SUITE;
use catmos_core::storage::aliases::AliasStore;
use catmos_core::storage::config::Config;
use catmos_core::storage::db::Database;
use catmos_core::types::MessageContent;

#[derive(Parser)]
#[command(name = "catmos", about = "MLS group chat in your terminal")]
struct Cli {
    /// Isolate account files and keyring entries in a separate local device profile
    #[arg(long, global = true)]
    profile: Option<String>,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(clap::Subcommand)]
enum Commands {
    /// Launch interactive chat TUI
    Chat,
    /// Send a message
    Send {
        /// Conversation name, alias, or ID
        convo: String,
        /// Message text
        message: String,
    },
    /// List conversations
    Convos,
    /// List members of a conversation
    Members {
        convo: String,
    },
    /// Print recent messages
    Messages {
        convo: String,
    },
    /// Sign in through the Catmos OAuth client assertion backend
    Login {
        handle: Option<String>,
        #[arg(long)]
        app_password: bool,
        /// Sign in through the legacy Nest OAuth gateway
        #[arg(long, conflicts_with = "app_password")]
        nest: bool,
    },
    Logout,
    Accounts,
    Switch {
        handle: String,
    },
    #[command(subcommand)]
    Convo(ConvoCommands),
    React {
        convo: String,
        message_id: String,
        emoji: String,
    },
    Unreact {
        convo: String,
        message_id: String,
        emoji: String,
    },
    #[command(subcommand)]
    KeyPackage(KeyPackageCommands),
    #[command(subcommand)]
    Device(DeviceCommands),
    /// Reset the MLS group for a conversation (admin only)
    ResetGroup {
        /// Conversation name, alias, or ID
        convo: String,
        /// Optional reason for the reset
        #[arg(long)]
        reason: Option<String>,
    },
    #[command(subcommand)]
    Debug(DebugCommands),
    #[command(subcommand)]
    Blob(BlobCommands),
    #[command(subcommand)]
    Alias(AliasCommands),
    /// Manage Bluesky blocks (syncs with MLS group membership).
    #[command(subcommand)]
    Block(BlockCommands),
    /// Manage Labyrinth 1.1 Spaces history backup, 40-char recovery codes, and PQ OTC pairing.
    #[command(subcommand)]
    Labyrinth(LabyrinthCommands),
}

#[derive(clap::Subcommand)]
enum LabyrinthCommands {
    /// Opt into MLS + Labyrinth 1.1 over ATProto Spaces and enroll this device
    Enable,
    /// Show Labyrinth 1.1 backup status, active epoch, and enrolled devices
    Status,
    /// Generate and bind a 40-character GF(32) recovery code
    RecoverySetup,
    /// Restore mailbox epoch using a 40-character GF(32) recovery code
    RecoveryRestore {
        /// Read the 40-character recovery code from standard input instead of /dev/tty
        #[arg(long)]
        stdin: bool,
    },
    /// Generate a 6-digit hybrid PQ (CPace + ML-KEM-768) One-Time Code
    OtcInitiate,
    /// Complete 6-digit hybrid PQ (CPace + ML-KEM-768) One-Time Code pairing
    OtcComplete { code: String },
    /// Initiate a live 2-device hybrid PQ OTC pairing session
    OtcStart { code: String },
    /// Respond to a live 2-device hybrid PQ OTC pairing session
    OtcRespond {
        session_id: String,
        #[arg(long)]
        code: Option<String>,
    },
    /// Verify and reindex Labyrinth history for a conversation
    Reindex { convo: String },
    /// Read or advance MAX-CRDT read state
    ReadState {
        convo: Option<String>,
        #[arg(long)]
        advance_to: Option<u64>,
    },
    /// Revoke a peer Labyrinth device and rotate the mailbox epoch
    RevokeDevice { device_id: String },
}

#[derive(clap::Subcommand)]
enum BlockCommands {
    /// Block a user. Leaves any shared MLS conversations (prompts first).
    Add {
        /// DID of the user to block.
        did: String,
        /// Skip the confirmation prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Unblock a user. Does NOT rejoin groups (MLS requires a fresh invite).
    Remove {
        /// DID of the user to unblock.
        did: String,
    },
    /// List all users this account has blocked.
    List,
}

#[derive(clap::Subcommand)]
enum ConvoCommands {
    Create {
        name: String,
        #[arg(long, value_delimiter = ',')]
        members: Option<Vec<String>>,
        #[arg(long)]
        description: Option<String>,
    },
    Join {
        convo_id: String,
    },
    Accept {
        convo: String,
        #[arg(long)]
        inviter_did: Option<String>,
        #[arg(long)]
        inviter_device_id: Option<String>,
        #[arg(long)]
        invitation_transition_id: Option<String>,
        #[arg(long)]
        group_id: Option<String>,
        #[arg(long)]
        confirmation_tag: Option<String>,
        #[arg(long)]
        group_context_hash: Option<String>,
    },
    Decline {
        convo: String,
    },
    Fulfill {
        convo: Option<String>,
    },
    JoinWelcome {
        convo: String,
    },
    /// Sync and process any pending Welcome for a conversation.
    RequestRecovery {
        convo: String,
    },
    Leave {
        convo: String,
    },
    Info {
        convo: String,
    },
    Update {
        convo: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        description: Option<String>,
    },
    AddMember {
        convo: String,
        did: String,
    },
    RemoveMember {
        convo: String,
        did: String,
    },
    Promote {
        convo: String,
        did: String,
        #[arg(long)]
        admin: bool,
        #[arg(long)]
        moderator: bool,
    },
    /// Create a cryptographic group invite link (`https://catbird.blue/join#...`).
    CreateInvite {
        convo: String,
        /// Admission mode (`open` or `approval-required`).
        #[arg(long, default_value = "open")]
        mode: String,
        /// Optional maximum redemption count.
        #[arg(long)]
        max_uses: Option<u32>,
        /// Optional ISO-8601 UTC expiration timestamp (`YYYY-MM-DDTHH:MM:SS.sssZ`).
        #[arg(long)]
        expires_at: Option<String>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Redeem a cryptographic group invite link (`https://catbird.blue/join#...` or `#...` fragment).
    RedeemInvite {
        url: String,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(clap::Subcommand)]
enum KeyPackageCommands {
    Status,
    Replenish,
}

#[derive(clap::Subcommand)]
enum DeviceCommands {
    List,
    Register {
        #[arg(long)]
        name: Option<String>,
    },
    Approve {
        device_id: String,
    },
    Remove {
        device_id: String,
    },
    Retire,
}

#[derive(clap::Subcommand)]
enum DebugCommands {
    Epoch { convo: String },
    GroupState { convo: String },
    TreeHash { convo: String },
}

#[derive(clap::Subcommand)]
enum BlobCommands {
    Upload { convo: String, file: String },
    Download { blob_id: String, output: String },
    Usage,
}

#[derive(clap::Subcommand)]
enum AliasCommands {
    Set { alias: String, convo_id: String },
    List,
    Remove { alias: String },
}
// ── Service initialization ──────────────────────────────────────────────────

/// Load config, open the per-account database, restore auth, and build a ChatService.
async fn init_service() -> anyhow::Result<Arc<ChatService>> {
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

    let restored = restore_saved_auth(&db, &did)
        .await?
        .ok_or_else(|| anyhow::anyhow!("No saved session found. Run `catmos login` first."))?;
    info!("Restored validated session for {did}");
    let auth = restored.auth;
    let token_session = restored.token_session;
    let restored_handle = match &auth {
        AuthMethod::AppPassword { handle, .. } => Some(handle.as_str()),
        AuthMethod::Cab { account, .. } => Some(account.handle.as_str()),
        AuthMethod::OAuth { .. } => None,
    };
    if let Some(handle) = restored_handle {
        let _ = Config::save_account_metadata(&did, Some(handle));
    }

    let aliases = Arc::new(RwLock::new(AliasStore::load()?));

    let resolved_pds = auth.pds_endpoint().to_owned();
    let home_ds_did = std::env::var("CATMOS_MLS_DS_DID")
        .unwrap_or_else(|_| "did:web:chat.catbird.blue".to_string());
    let home_ds_endpoint =
        std::env::var("CATMOS_MLS_DS_URL").unwrap_or_else(|_| config.server.mls_url.clone());
    let data_dir = Config::native_storage_root()?;

    let db = Arc::new(db);
    let service = Arc::new(ChatService::new(
        auth,
        token_session,
        db.clone(),
        config,
        aliases,
    ));

    if !catmos_core::CliUnifiedMlsClient::is_opted_in(&data_dir, &did) {
        info!("Chat/Spaces disabled by default (ctl #2); skipping unsolicited MLS sync");
        return Ok(service);
    }

    let unified = Arc::new(catmos_core::CliUnifiedMlsClient::open_desktop(
        data_dir,
        &did,
        home_ds_did,
        home_ds_endpoint,
        resolved_pds,
    )?);
    service.set_unified_client(unified).await;

    // Sync unified conversations from mls-ds and reconcile block list
    match service.fetch_conversations().await {
        Ok(_convos) => match service.list_own_blocks().await {
            Ok(blocks) if !blocks.is_empty() => {
                let blocked: std::collections::HashSet<String> = blocks.into_iter().collect();
                let convos_to_leave: Vec<String> = service
                    .conversations()
                    .await
                    .into_iter()
                    .filter(|c| c.members.iter().any(|m| blocked.contains(&m.user_did)))
                    .map(|c| c.conversation_id)
                    .collect();

                let mut left = 0usize;
                for id in &convos_to_leave {
                    if let Err(e) = service.leave_conversation(id).await {
                        tracing::warn!("reconcile leave {id}: {e}");
                    } else {
                        left += 1;
                    }
                }
                if left > 0 {
                    println!("Reconciled: left {left} group(s) containing blocked users.");
                }
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!("Failed to fetch own block list: {e}");
            }
        },
        Err(e) => {
            tracing::warn!("Failed to fetch conversations: {e}");
        }
    }

    Ok(service)
}

/// Open the encrypted account database before constructing a chat service.
async fn open_account_db(did: &str) -> anyhow::Result<Database> {
    let account_dir = Config::account_data_dir(did)?;
    let db_path = account_dir.join("catmos.db");
    let db_key = catmos_core::mls::context::get_or_create_db_key(did)?;
    let db = Database::open(&db_path, &db_key).await?;
    Ok(db)
}

/// Open the native client with the OAuth session belonging to this account.
async fn open_unified_for_did(
    config: &Config,
    did: &str,
) -> anyhow::Result<catmos_core::CliUnifiedMlsClient> {
    Ok(open_unified_with_grant(config, did).await?.0)
}

async fn open_unified_with_grant(
    config: &Config,
    did: &str,
) -> anyhow::Result<(catmos_core::CliUnifiedMlsClient, Vec<String>)> {
    let data_dir = Config::native_storage_root()?;
    let db = open_account_db(did).await?;
    let restored = restore_saved_auth(&db, did)
        .await?
        .ok_or_else(|| anyhow::anyhow!("No saved session. Run `catmos login` first."))?;
    if matches!(restored.auth, AuthMethod::AppPassword { .. }) {
        anyhow::bail!("Labyrinth requires OAuth. Run `catmos login` in this profile.");
    }
    let home_ds_did = std::env::var("CATMOS_MLS_DS_DID")
        .unwrap_or_else(|_| "did:web:chat.catbird.blue".to_string());
    let home_ds_endpoint =
        std::env::var("CATMOS_MLS_DS_URL").unwrap_or_else(|_| config.server.mls_url.clone());
    let client = catmos_core::CliUnifiedMlsClient::open_desktop(
        data_dir,
        did,
        home_ds_did,
        home_ds_endpoint,
        restored.auth.pds_endpoint().to_owned(),
    )?;
    client.set_session_auth(&restored.auth);
    Ok((client, restored.granted_scopes))
}

/// Retire a previous direct OAuth session before switching this account to another method.
async fn retire_previous_cab(db: &Database, did: &str) -> anyhow::Result<()> {
    if db.get_session_value("auth_method").await?.as_deref() == Some("cab") {
        CabAuth::open_profile()?.logout(did).await?;
    }
    Ok(())
}

// ── Command dispatch ────────────────────────────────────────────────────────

async fn handle_command(cmd: Commands) -> anyhow::Result<()> {
    match cmd {
        // ── Auth ─────────────────────────────────────────────────────────
        Commands::Login {
            handle,
            app_password,
            nest,
        } => {
            let handle = match handle {
                Some(h) => h,
                None => {
                    eprint!("Handle: ");
                    let mut h = String::new();
                    std::io::stdin().read_line(&mut h)?;
                    h.trim().to_string()
                }
            };

            let (did, saved_handle) = if app_password {
                eprint!("App password: ");
                let password = rpassword::read_password().or_else(|_| {
                    let mut line = String::new();
                    std::io::stdin().read_line(&mut line)?;
                    Ok::<String, std::io::Error>(line.trim().to_string())
                })?;

                let session = AppPasswordAuth::login(&handle, &password).await?;

                let db = open_account_db(&session.did).await?;
                retire_previous_cab(&db, &session.did).await?;
                session.save(&db).await?;
                (session.did, session.handle)
            } else if nest {
                let config = Config::load()?;
                let nest_url = &config.server.nest_url;

                println!("Starting OAuth flow for {handle}...");
                let session = OAuthAuth::login(&handle, nest_url).await?;

                let db = open_account_db(&session.did).await?;
                retire_previous_cab(&db, &session.did).await?;
                session.save(&db).await?;
                (session.did, session.handle)
            } else {
                let auth = CabAuth::open_profile()?;
                let account = auth.login(&handle).await?;
                let db = open_account_db(&account.did).await?;
                db.save_cab_account(&account.did, &account.handle).await?;
                (account.did, account.handle)
            };

            Config::save_account_metadata(&did, Some(&saved_handle))?;
            let mut config = Config::load()?;
            config.default_account = Some(did.clone());
            config.save()?;
            println!("Logged in as {saved_handle} ({did})");
        }

        Commands::Logout => {
            let mut config = Config::load()?;
            if let Some(acct) = config.default_account.clone() {
                if let Ok(data_dir) = Config::native_storage_root() {
                    if catmos_core::CliUnifiedMlsClient::is_opted_in(&data_dir, &acct) {
                        if let Ok(client) = open_unified_for_did(&config, &acct).await {
                            if let Err(e) = client.logout_and_retire() {
                                tracing::warn!(
                                    "logout_and_retire for {acct} encountered error: {e}"
                                );
                            }
                        }
                    }
                }
                let db = open_account_db(&acct).await?;
                retire_previous_cab(&db, &acct).await?;
                db.clear_auth_session().await?;
                if let Ok(config_dir) = Config::config_dir() {
                    let _ = catmos_core::storage::keys::delete_content_root_key(&config_dir, &acct);
                }
                println!("Logged out of {acct}");
            }
            config.default_account = None;
            config.save()?;
        }

        Commands::Accounts => {
            let config = Config::load()?;
            let data_dir = Config::data_dir()?;
            let saved =
                Config::list_saved_accounts_at(&data_dir, config.default_account.as_deref())?;
            if saved.is_empty() {
                println!("No accounts found.");
            } else {
                for acct in &saved {
                    let active_marker = if config
                        .default_account
                        .as_deref()
                        .is_some_and(|d| d.eq_ignore_ascii_case(&acct.did))
                    {
                        " [active]"
                    } else {
                        ""
                    };
                    match acct.handle.as_deref() {
                        Some(handle) => {
                            println!("  {} (@{}){active_marker}", acct.did, handle);
                        }
                        None => {
                            println!("  {}{active_marker}", acct.did);
                        }
                    }
                }
            }
        }

        Commands::Switch { handle } => {
            let mut config = Config::load()?;
            let data_dir = Config::data_dir()?;
            let saved =
                Config::list_saved_accounts_at(&data_dir, config.default_account.as_deref())?;
            let resolvers = vec![
                config.server.nest_url.clone(),
                "https://public.api.bsky.app".to_string(),
            ];
            let canonical_did = Config::resolve_switch_target(&handle, &saved, &resolvers).await?;
            config.default_account = Some(canonical_did.clone());
            config.save()?;
            println!("Switched to {canonical_did}");
        }

        // ── Data commands ────────────────────────────────────────────────
        Commands::Convos => {
            let svc = init_service().await?;
            let convos = svc.fetch_conversations().await?;

            if convos.is_empty() {
                println!("No conversations.");
                return Ok(());
            }

            for c in &convos {
                let name = c.name.as_deref().unwrap_or("<unnamed>");
                println!(
                    "  {name}  members={} epoch={} id={}",
                    c.members.len(),
                    c.epoch,
                    &c.group_id[..12.min(c.group_id.len())]
                );
            }
        }

        Commands::Messages { convo } => {
            let svc = init_service().await?;
            svc.fetch_conversations().await?;
            let convo_id = svc.resolve_convo(&convo).await?;
            let messages = svc.fetch_messages(&convo_id, 50).await?;
            if let Some(max_seq) =
                catmos_core::chat::service::ChatService::max_viewed_message_seq(&messages)
            {
                if let Err(e) = svc.advance_read_state(&convo_id, max_seq).await {
                    tracing::warn!(
                        "Failed to advance OwnerMailbox readState for {convo_id} to {max_seq}: {e}"
                    );
                }
            }
            let handle_cache = svc.handle_cache().await;
            let my_did = svc.did().to_string();

            if messages.is_empty() {
                println!("No messages.");
                return Ok(());
            }

            let mut shown_join = false;
            for m in &messages {
                // Skip decryption failures
                if let MessageContent::System(t) = &m.content {
                    if t.contains("Decryption failed") {
                        shown_join = true;
                        continue;
                    }
                }
                if matches!(&m.content, MessageContent::Unknown) {
                    continue;
                }

                if shown_join {
                    shown_join = false;
                    println!("  ── You joined this conversation ──");
                }

                let sender_did = m.sender_did.as_deref().unwrap_or("unknown");
                let bare_sender = sender_did.split('#').next().unwrap_or(sender_did);
                let sender = if bare_sender == my_did {
                    "you".to_string()
                } else if let Some(handle) = handle_cache.get(bare_sender) {
                    handle.clone()
                } else {
                    bare_sender
                        .rsplit(':')
                        .next()
                        .unwrap_or(bare_sender)
                        .to_string()
                };
                let ts = m.created_at.format("%H:%M");
                let body = match &m.content {
                    MessageContent::Text(t) => t.clone(),
                    MessageContent::Reaction { emoji, .. } => format!("[reaction: {emoji}]"),
                    MessageContent::System(t) => t.clone(),
                    MessageContent::Unknown => continue,
                };
                println!("[{ts}] {sender}: {body}");
            }
            if shown_join {
                println!("  ── You joined this conversation ──");
            }
        }

        Commands::Send { convo, message } => {
            let svc = init_service().await?;
            svc.fetch_conversations().await?;
            let convo_id = svc.resolve_convo(&convo).await?;
            let msg = svc.send_message(&convo_id, &message).await?;
            println!("Sent (epoch={}, seq={})", msg.epoch, msg.seq);
        }

        Commands::Members { convo } => {
            let svc = init_service().await?;
            svc.fetch_conversations().await?;
            let convo_id = svc.resolve_convo(&convo).await?;

            let convos = svc.conversations().await;
            let convo_data = convos
                .iter()
                .find(|c| c.group_id == convo_id || c.conversation_id == convo_id)
                .ok_or_else(|| anyhow::anyhow!("Conversation not found after fetch"))?;

            if convo_data.members.is_empty() {
                println!("No members (metadata may be sparse).");
                return Ok(());
            }

            let handle_cache = svc.handle_cache().await;
            for m in &convo_data.members {
                let role = if m.is_admin {
                    " [admin]"
                } else if m.is_moderator {
                    " [mod]"
                } else {
                    ""
                };
                let device = m
                    .device_name
                    .as_deref()
                    .unwrap_or_else(|| m.device_id.as_deref().unwrap_or("?"));
                let display = handle_cache
                    .get(&m.user_did)
                    .map(|h| h.as_str())
                    .unwrap_or(&m.user_did);
                println!("  {display} ({device}){role}");
            }
        }

        // ── Convo management ─────────────────────────────────────────────
        Commands::Convo(sub) => match sub {
            ConvoCommands::Create {
                name,
                members,
                description,
            } => {
                let svc = init_service().await?;
                let member_list = members.unwrap_or_default();
                let convo = svc
                    .create_conversation(&name, &member_list, description.as_deref())
                    .await?;
                println!("Created conversation: {}", convo.conversation_id);
            }

            ConvoCommands::Leave { convo } => {
                let svc = init_service().await?;
                svc.fetch_conversations().await?;
                let convo_id = svc.resolve_convo(&convo).await?;
                svc.leave_conversation(&convo_id).await?;
                println!("Left conversation {convo}");
            }

            ConvoCommands::Info { convo } => {
                let svc = init_service().await?;
                svc.fetch_conversations().await?;
                let convo_id = svc.resolve_convo(&convo).await?;

                let convos = svc.conversations().await;
                let c = convos
                    .iter()
                    .find(|c| c.group_id == convo_id || c.conversation_id == convo_id)
                    .ok_or_else(|| anyhow::anyhow!("Conversation not found"))?;

                println!("Name:         {}", c.name.as_deref().unwrap_or("<unnamed>"));
                println!("Convo ID:     {}", c.conversation_id);
                println!("Group ID:     {}", c.group_id);
                println!("Creator:      {}", c.creator);
                println!("Epoch:        {}", c.epoch);
                println!("Cipher suite: {}", c.cipher_suite);
                println!("Members:      {}", c.members.len());
                println!("Created:      {}", c.created_at);
                if let Some(ref desc) = c.description {
                    println!("Description:  {desc}");
                }
                if let Some(last) = c.last_message_at {
                    println!("Last message: {last}");
                }
                println!("Unread:       {}", c.unread_count);
            }

            ConvoCommands::Join { convo_id } => {
                let svc = init_service().await?;
                let joined = svc.sync_and_join_welcome_unified(&convo_id).await?;
                println!(
                    "Joined conversation via Welcome: {} (epoch={})",
                    joined.conversation_id, joined.epoch
                );
            }

            ConvoCommands::Accept { convo, .. } => {
                let svc = init_service().await?;
                svc.accept_conversation_unified(&convo).await?;
                println!("Accepted conversation {convo}");
            }

            ConvoCommands::Decline { convo } => {
                let svc = init_service().await?;
                svc.decline_conversation_unified(&convo).await?;
                println!("Declined conversation {convo}");
            }

            ConvoCommands::Fulfill { convo: _ } => {
                let svc = init_service().await?;
                let fulfilled = svc.fulfill_pending_leaves_unified().await?;
                println!("Fulfilled {fulfilled} pending leave request(s)");
            }

            ConvoCommands::JoinWelcome { convo } => {
                let svc = init_service().await?;
                let joined = svc.sync_and_join_welcome_unified(&convo).await?;
                println!(
                    "Joined conversation via Welcome: {} (epoch={})",
                    joined.conversation_id, joined.epoch
                );
            }

            ConvoCommands::RequestRecovery { convo } => {
                let svc = init_service().await?;
                let joined = svc.sync_and_join_welcome_unified(&convo).await?;
                println!(
                    "Synced conversation {} (epoch={})",
                    joined.conversation_id, joined.epoch
                );
            }

            ConvoCommands::Update {
                convo,
                name,
                description,
            } => {
                let svc = init_service().await?;
                svc.fetch_conversations().await?;
                let convo_id = svc.resolve_convo(&convo).await?;
                svc.update_conversation(&convo_id, name.as_deref(), description.as_deref())
                    .await?;
                println!("Updated conversation {convo}");
            }

            ConvoCommands::AddMember { convo, did } => {
                let svc = init_service().await?;
                svc.fetch_conversations().await?;
                let convo_id = svc.resolve_convo(&convo).await?;
                svc.add_member(&convo_id, &did).await?;
                println!("Invited {did} to {convo}");
            }

            ConvoCommands::RemoveMember { convo, did } => {
                let svc = init_service().await?;
                svc.fetch_conversations().await?;
                let convo_id = svc.resolve_convo(&convo).await?;
                svc.remove_member(&convo_id, &did).await?;
                println!("Removed {did} from {convo}");
            }

            ConvoCommands::Promote {
                convo,
                did,
                admin,
                moderator,
            } => {
                let svc = init_service().await?;
                svc.fetch_conversations().await?;
                let convo_id = svc.resolve_convo(&convo).await?;
                svc.promote_member(&convo_id, &did, admin, moderator)
                    .await?;
                let role = if admin {
                    "admin"
                } else if moderator {
                    "moderator"
                } else {
                    "member"
                };
                println!("Promoted {did} to {role} in {convo}");
            }

            ConvoCommands::CreateInvite {
                convo,
                mode,
                max_uses,
                expires_at,
                json,
            } => {
                let parsed_mode = match mode.trim() {
                    "open" => catmos_core::unified_client::InviteLinkModeDto::Open,
                    "approval-required" | "approvalRequired" => {
                        catmos_core::unified_client::InviteLinkModeDto::ApprovalRequired
                    }
                    other => anyhow::bail!(
                        "Unsupported invite mode `{other}` (expected `open` or `approval-required`)"
                    ),
                };
                let svc = init_service().await?;
                svc.fetch_conversations().await?;
                let convo_id = svc.resolve_convo(&convo).await?;
                let info = svc
                    .create_invite_link(&convo_id, parsed_mode, max_uses, expires_at)
                    .await?;
                if json {
                    println!("{}", serde_json::to_string(&info)?);
                } else if let Some(ref url) = info.invite_url {
                    println!("{url}");
                } else {
                    println!(
                        "Created invite link {} for conversation {}",
                        info.invite_link_id, info.conversation_id
                    );
                }
            }

            ConvoCommands::RedeemInvite { url, json } => {
                let svc = init_service().await?;
                let result = svc.redeem_invite_link(&url).await?;
                if json {
                    println!("{}", serde_json::to_string(&result)?);
                } else {
                    println!(
                        "Redeemed invite link {} for conversation {} (outcome={:?})",
                        result.invite_link_id, result.conversation_id, result.outcome
                    );
                }
            }
        },

        // ── Devices ──────────────────────────────────────────────────────
        Commands::Device(sub) => match sub {
            DeviceCommands::List => {
                let svc = init_service().await?;
                let devices = svc.list_devices().await?;
                if devices.is_empty() {
                    println!("No devices registered.");
                } else {
                    for d in &devices {
                        println!(
                            "  {} (did={}, id={})",
                            d.device_name, d.mls_did, d.device_id
                        );
                    }
                }
            }
            DeviceCommands::Register { name } => {
                let config = Config::load()?;
                let did = config
                    .default_account
                    .as_deref()
                    .ok_or_else(|| {
                        anyhow::anyhow!("No account configured. Run `catmos login` first.")
                    })?
                    .to_string();
                let (client, grants) = open_unified_with_grant(&config, &did).await?;
                if name.is_some() {
                    client.set_local_device_name(name.as_deref())?;
                }
                let (receipt, _status) = client.enable_and_enroll(&grants)?;
                let pending = client.is_device_pending_approval()?;
                println!(
                    "Registered device: id={} (pending_approval={pending})",
                    receipt.device_id
                );
            }
            DeviceCommands::Approve { device_id } => {
                let svc = init_service().await?;
                svc.approve_device_unified(&device_id).await?;
                println!("Approved device {device_id}");
            }
            DeviceCommands::Remove { device_id } => {
                let svc = init_service().await?;
                let report = svc.revoke_device_unified(&device_id).await?;
                println!(
                    "Revoked device {} (mailbox_epoch={:?}, groups_updated={})",
                    report.target_device_id, report.new_epoch_seq, report.groups_updated
                );
                if let Some(ref rekeyed) = report.rekeyed_recovery_code {
                    println!("Re-keyed 40-char recovery code:\n{rekeyed}");
                }
            }
            DeviceCommands::Retire => {
                let config = Config::load()?;
                let did = config
                    .default_account
                    .as_deref()
                    .ok_or_else(|| {
                        anyhow::anyhow!("No account configured. Run `catmos login` first.")
                    })?
                    .to_string();
                let client = open_unified_for_did(&config, &did).await?;
                client.retire_current_device()?;
                println!("Retired current device ({})", client.device_id());
            }
        },

        Commands::KeyPackage(sub) => match sub {
            KeyPackageCommands::Status => {
                let svc = init_service().await?;
                let status = svc.get_key_package_status().await?;
                println!(
                    "Key packages: {}/{} (replenish={})",
                    status.available, status.target, status.needs_replenish
                );
            }
            KeyPackageCommands::Replenish => {
                let svc = init_service().await?;
                let uploaded = svc.replenish_key_packages().await?;
                println!("Key packages replenished ({uploaded} uploaded)");
            }
        },

        // ── Aliases ──────────────────────────────────────────────────────
        Commands::Alias(sub) => match sub {
            AliasCommands::Set { alias, convo_id } => {
                let mut store = AliasStore::load()?;
                store.set(alias.clone(), convo_id.clone())?;
                println!("Alias '{alias}' -> {convo_id}");
            }
            AliasCommands::List => {
                let store = AliasStore::load()?;
                let all = store.all();
                if all.is_empty() {
                    println!("No aliases set.");
                } else {
                    for (alias, id) in all {
                        println!("  {alias} -> {id}");
                    }
                }
            }
            AliasCommands::Remove { alias } => {
                let mut store = AliasStore::load()?;
                match store.remove(&alias)? {
                    Some(id) => println!("Removed alias '{alias}' (was -> {id})"),
                    None => println!("Alias '{alias}' not found"),
                }
            }
        },

        // ── Reactions ─────────────────────────────────────────────────────
        Commands::React {
            convo,
            message_id,
            emoji,
        } => {
            let svc = init_service().await?;
            svc.fetch_conversations().await?;
            let convo_id = svc.resolve_convo(&convo).await?;
            svc.send_reaction(&convo_id, &message_id, &emoji, false)
                .await?;
            println!("Reacted {emoji} to {message_id}");
        }

        Commands::Unreact {
            convo,
            message_id,
            emoji,
        } => {
            let svc = init_service().await?;
            svc.fetch_conversations().await?;
            let convo_id = svc.resolve_convo(&convo).await?;
            svc.send_reaction(&convo_id, &message_id, &emoji, true)
                .await?;
            println!("Removed reaction {emoji} from {message_id}");
        }

        // ── Reset group ──────────────────────────────────────────────────
        Commands::ResetGroup { convo, reason } => {
            let svc = init_service().await?;
            svc.fetch_conversations().await?;
            let convo_id = svc.resolve_convo(&convo).await?;

            // Generate a new random group ID
            let new_group_id = hex::encode(rand::random::<[u8; 16]>());

            let req = serde_json::json!({
                "convoId": convo_id,
                "newGroupId": new_group_id,
                "cipherSuite": MLS_CIPHER_SUITE,
                "reason": reason,
            });

            let resp: serde_json::Value = svc
                .xrpc_procedure("blue.catbird.chat.requestReset", &req)
                .await?;

            println!(
                "Group reset: {} -> {} (generation {})",
                &convo_id[..12.min(convo_id.len())],
                &new_group_id[..12.min(new_group_id.len())],
                resp["resetGeneration"]
            );
        }

        // ── Debug ────────────────────────────────────────────────────────
        Commands::Debug(sub) => match sub {
            DebugCommands::Epoch { convo } => {
                let svc = init_service().await?;
                svc.fetch_conversations().await?;
                let convo_id = svc.resolve_convo(&convo).await?;
                match svc.get_epoch(&convo_id).await {
                    Ok(epoch) => println!("Local MLS epoch: {epoch}"),
                    Err(e) => println!("Failed to read local epoch: {e}"),
                }
            }
            DebugCommands::GroupState { convo } => {
                let svc = init_service().await?;
                svc.fetch_conversations().await?;
                let convo_id = svc.resolve_convo(&convo).await?;
                let state = svc.get_group_state(&convo_id).await?;
                println!("{}", serde_json::to_string_pretty(&state)?);
            }
            DebugCommands::TreeHash { convo } => {
                let svc = init_service().await?;
                svc.fetch_conversations().await?;
                let convo_id = svc.resolve_convo(&convo).await?;
                let hash = svc.get_tree_hash(&convo_id).await?;
                println!("Tree hash: {}", hex::encode(&hash));
            }
        },

        // ── Blob ─────────────────────────────────────────────────────────
        Commands::Blob(sub) => match sub {
            BlobCommands::Upload { convo, file } => {
                let svc = init_service().await?;
                svc.fetch_conversations().await?;
                let convo_id = svc.resolve_convo(&convo).await?;
                let blob_id = svc.upload_blob(&convo_id, &file).await?;
                println!("{blob_id}");
            }
            BlobCommands::Download { blob_id, output } => {
                let svc = init_service().await?;
                svc.download_blob(&blob_id, &output).await?;
                println!("Downloaded blob {blob_id} -> {output}");
            }
            BlobCommands::Usage => {
                let svc = init_service().await?;
                let usage = svc.get_blob_usage().await?;
                let used_mb = usage.used_bytes as f64 / (1024.0 * 1024.0);
                let quota_mb = usage.quota_bytes as f64 / (1024.0 * 1024.0);
                println!(
                    "Blobs: {} ({:.1} / {:.1} MB used)",
                    usage.blob_count, used_mb, quota_mb
                );
            }
        },

        // ── Blocks ───────────────────────────────────────────────────────
        Commands::Block(sub) => match sub {
            BlockCommands::Add { did, yes } => {
                let svc = init_service().await?;
                // Ensure conversation list is populated so we can compute
                // affected groups. init_service attempts this too, but the
                // fetch may have been skipped on MLS registration failure.
                if let Err(e) = svc.fetch_conversations().await {
                    tracing::warn!("fetch_conversations failed before block: {e}");
                }

                let affected: Vec<String> = svc
                    .conversations()
                    .await
                    .into_iter()
                    .filter(|c| c.members.iter().any(|m| m.user_did == did))
                    .map(|c| c.group_id)
                    .collect();

                if !yes {
                    println!(
                        "Blocking {} will leave {} conversation(s). Continue? [y/N]",
                        did,
                        affected.len()
                    );
                    let mut input = String::new();
                    std::io::stdin().read_line(&mut input)?;
                    if !input.trim().eq_ignore_ascii_case("y") {
                        println!("Cancelled.");
                        return Ok(());
                    }
                }

                let uri = svc.create_block(&did).await?;
                tracing::info!("Created block record: {uri}");

                let mut left = 0usize;
                for id in &affected {
                    match svc.leave_conversation(id).await {
                        Ok(()) => left += 1,
                        Err(e) => eprintln!("leave {id} failed: {e}"),
                    }
                }
                println!(
                    "Blocked {did} and left {left}/{} conversations.",
                    affected.len()
                );
            }
            BlockCommands::Remove { did } => {
                let svc = init_service().await?;
                let deleted = svc.remove_block(&did).await?;
                if deleted == 0 {
                    println!("No existing block record found for {did}.");
                } else {
                    println!(
                        "Unblocked {did} ({deleted} record(s) removed). \
                         Previously-left conversations are NOT rejoined — \
                         MLS requires a fresh invite."
                    );
                }
            }
            BlockCommands::List => {
                let svc = init_service().await?;
                let blocks = svc.list_own_blocks().await?;
                if blocks.is_empty() {
                    println!("(no blocks)");
                } else {
                    for did in blocks {
                        println!("{did}");
                    }
                }
            }
        },

        Commands::Labyrinth(subcmd) => {
            let config = Config::load()?;
            let did = config
                .default_account
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("No account configured. Run `catmos login` first."))?
                .to_string();
            let data_dir = Config::native_storage_root()?;

            match subcmd {
                LabyrinthCommands::Enable => {
                    let (client, grants) = open_unified_with_grant(&config, &did).await?;
                    let (receipt, _) = client.enable_and_enroll(&grants)?;
                    match client.prepare_approved_archive()? {
                        Some(status) => println!(
                            "Labyrinth backup is ready for {} (device={}, mailbox={}, epoch={})",
                            receipt.account_did, receipt.device_id, status.mailbox_space_uri, status.epoch_seq
                        ),
                        None => println!("Device enrolled. Unlock the existing backup with `catmos labyrinth recovery-restore`."),
                    }
                }
                LabyrinthCommands::Status => {
                    if !catmos_core::CliUnifiedMlsClient::is_opted_in(&data_dir, &did) {
                        println!("Labyrinth status: disabled (Chat/Spaces off by default; run `catmos labyrinth enable`).");
                    } else {
                        let client = open_unified_for_did(&config, &did).await?;
                        let mut status = serde_json::to_value(client.status()?)?;
                        status["device_pending_approval"] =
                            client.is_device_pending_approval()?.into();
                        println!("{}", serde_json::to_string_pretty(&status)?);
                    }
                }
                LabyrinthCommands::RecoverySetup => {
                    let client = open_unified_for_did(&config, &did).await?;
                    let code = client.setup_recovery_code()?;
                    println!("40-character GF(32) Labyrinth recovery code:\n{code}");
                }
                LabyrinthCommands::RecoveryRestore { stdin } => {
                    let code = if stdin {
                        use std::io::BufRead as _;
                        let mut line = String::new();
                        std::io::stdin().lock().read_line(&mut line)?;
                        line.trim().to_string()
                    } else {
                        rpassword::prompt_password("Labyrinth recovery code: ")?
                    };
                    let client = open_unified_for_did(&config, &did).await?;
                    let status = client.restore_recovery_code(&code)?;
                    println!("Restored Labyrinth mailbox to epoch {}", status.epoch_seq);
                    if client.is_device_pending_approval()? {
                        println!("Device {} is still pending chat approval. Rerun `catmos labyrinth enable` to check enrollment.", client.device_id());
                    }
                }
                LabyrinthCommands::OtcInitiate => {
                    let client = open_unified_for_did(&config, &did).await?;
                    let offer = client.initiate_otc()?;
                    println!("6-digit hybrid PQ OTC code: {}", offer.formatted_code);
                }
                LabyrinthCommands::OtcComplete { code } => {
                    let client = open_unified_for_did(&config, &did).await?;
                    let done = client.complete_otc(&code)?;
                    println!(
                        "Completed hybrid PQ CPace + ML-KEM-768 pairing (ek={}B, ct={}B, epoch={})",
                        done.initiator_mlkem768_ek_len,
                        done.responder_mlkem768_ct_len,
                        done.new_epoch_seq
                    );
                }
                LabyrinthCommands::OtcStart { code } => {
                    let client = open_unified_for_did(&config, &did).await?;
                    let session = client.start_otc(&code)?;
                    println!(
                        "Started live 2-device OTC session: session_id={} expires_at_ms={}",
                        session.session_id_hex, session.expires_at_ms
                    );
                }
                LabyrinthCommands::OtcRespond { session_id, code } => {
                    let client = open_unified_for_did(&config, &did).await?;
                    client.respond_otc(&session_id, code.as_deref())?;
                    println!("Responded to live 2-device OTC session {session_id}");
                }
                LabyrinthCommands::Reindex { convo } => {
                    let client = open_unified_for_did(&config, &did).await?;
                    let indexed = client.verify_and_reindex_history(&convo)?;
                    println!("Verified and reindexed {indexed} history message(s) for {convo}");
                }
                LabyrinthCommands::ReadState { convo, advance_to } => {
                    let client = open_unified_for_did(&config, &did).await?;
                    match (convo, advance_to) {
                        (Some(cid), Some(seq)) => {
                            let rec = client.advance_read_state(&cid, seq)?;
                            println!("{}", serde_json::to_string_pretty(&rec)?);
                        }
                        (Some(cid), None) => {
                            let rec = client.get_read_state(&cid)?;
                            println!("{}", serde_json::to_string_pretty(&rec)?);
                        }
                        (None, Some(_)) => {
                            anyhow::bail!("`--advance-to` requires a conversation ID");
                        }
                        (None, None) => {
                            let list = client.list_read_states()?;
                            println!("{}", serde_json::to_string_pretty(&list)?);
                        }
                    }
                }
                LabyrinthCommands::RevokeDevice { device_id } => {
                    let client = open_unified_for_did(&config, &did).await?;
                    let report = client.revoke_device_unified(&device_id)?;
                    println!(
                        "Revoked {device_id} (groups_updated={})",
                        report.groups_updated
                    );
                    if let Some(epoch) = report.new_epoch_seq {
                        println!("Rotated the Labyrinth mailbox to epoch {epoch}.");
                    }
                    if let Some(ref rekeyed) = report.rekeyed_recovery_code {
                        println!("Re-keyed 40-char recovery code:\n{rekeyed}");
                    }
                }
            }
        }

        Commands::Chat => {
            unreachable!("handled in main");
        }
    }

    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let env_profile = std::env::var("CATMOS_PROFILE").ok();
    Config::initialize_profile(cli.profile.as_deref().or(env_profile.as_deref()))?;
    Config::prepare_native_profile()?;
    let is_tui = matches!(cli.command, None | Some(Commands::Chat));

    // Default filter: suppress noisy openmls internals
    let default_filter = "warn,catmos=info,catmos_core=info,catmos_core::chat=debug,catmos_tui=info,openmls=off,openmls_rust_crypto=off,openmls_memory_storage=off";
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_filter));

    if is_tui {
        // TUI mode: log to file to avoid polluting the terminal
        let log_dir = catmos_core::storage::config::Config::data_dir()
            .unwrap_or_else(|_| std::path::PathBuf::from("/tmp"));
        let log_file = std::fs::File::create(log_dir.join("catmos.log")).unwrap_or_else(|_| {
            std::fs::File::create("/tmp/catmos.log").expect("cannot create log file")
        });
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::sync::Mutex::new(log_file))
            .with_ansi(false)
            .init();
    } else {
        // CLI mode: log to stderr
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .init();
    }

    // Bridge `log` crate (used by openmls) into tracing so the filter above works
    tracing_log::LogTracer::init().ok();

    Database::run_to_completion(async {
        match cli.command {
            None | Some(Commands::Chat) => catmos_tui::run().await,
            Some(cmd) => handle_command(cmd).await,
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_convo_create_invite_and_redeem_invite() {
        let create = Cli::try_parse_from([
            "catmos",
            "--profile",
            "alice",
            "convo",
            "create-invite",
            "11111111-1111-4111-8111-111111111111",
            "--mode",
            "approval-required",
            "--max-uses",
            "5",
            "--json",
        ])
        .expect("parse convo create-invite");
        assert_eq!(create.profile.as_deref(), Some("alice"));
        match create.command {
            Some(Commands::Convo(ConvoCommands::CreateInvite {
                convo,
                mode,
                max_uses,
                expires_at,
                json,
            })) => {
                assert_eq!(convo, "11111111-1111-4111-8111-111111111111");
                assert_eq!(mode, "approval-required");
                assert_eq!(max_uses, Some(5));
                assert!(expires_at.is_none());
                assert!(json);
            }
            _ => panic!("expected ConvoCommands::CreateInvite"),
        }

        let redeem = Cli::try_parse_from([
            "catmos",
            "convo",
            "redeem-invite",
            "https://catbird.blue/join#v1.testfragment",
            "--json",
        ])
        .expect("parse convo redeem-invite");
        match redeem.command {
            Some(Commands::Convo(ConvoCommands::RedeemInvite { url, json })) => {
                assert_eq!(url, "https://catbird.blue/join#v1.testfragment");
                assert!(json);
            }
            _ => panic!("expected ConvoCommands::RedeemInvite"),
        }

        let restore = Cli::try_parse_from([
            "catmos",
            "--profile",
            "restore-c2",
            "labyrinth",
            "recovery-restore",
            "--stdin",
        ])
        .expect("parse labyrinth recovery-restore --stdin");
        match restore.command {
            Some(Commands::Labyrinth(LabyrinthCommands::RecoveryRestore { stdin })) => {
                assert!(stdin);
            }
            _ => panic!("expected LabyrinthCommands::RecoveryRestore"),
        }
    }
}
