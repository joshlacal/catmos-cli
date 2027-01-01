#![forbid(unsafe_code)]

mod groups_cmd;

use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use tokio::sync::RwLock;
use tracing::info;

use catmos_core::auth::app_password::AppPasswordAuth;
use catmos_core::auth::cab::CabAuth;
use catmos_core::auth::oauth::OAuthAuth;
use catmos_core::auth::{restore_saved_auth, AuthMethod};
use catmos_core::chat::ChatService;
use catmos_core::mls::MLS_CIPHER_SUITE;
use catmos_core::qr::{format_otc_pairing_uri, parse_otc_pairing_uri, render_terminal_qr};
use catmos_core::qr_login::{
    apply_partridge_app_handoff, approve_and_build_partridge_app_handoff, build_handoff_bundle,
    default_device_label, generate_binding_nonce, sanitize_device_label, QrLinkResponderSession,
    QrLoginOfferState,
};
use catmos_core::sanitize::{sanitize_multiline, sanitize_single_line};
use catmos_core::storage::aliases::AliasStore;
use catmos_core::storage::config::Config;
use catmos_core::storage::db::Database;
use catmos_core::types::MessageContent;
use catmos_core::unified_client::{CliPlatformTransport, OtcPairingPollOutcome};

#[derive(Parser)]
#[command(name = "catmos", version, about = "MLS group chat in your terminal")]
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
    Members { convo: String },
    /// Print recent messages
    Messages { convo: String },
    /// Sign in through the Catmos OAuth client assertion backend or P2 QR login
    Login {
        handle: Option<String>,
        #[arg(long)]
        app_password: bool,
        /// Sign in through the legacy Nest OAuth gateway
        #[arg(long, conflicts_with = "app_password")]
        nest: bool,
        /// Sign in by scanning a compact terminal QR code from an existing signed-in device
        #[arg(long, conflicts_with_all = ["app_password", "nest"])]
        qr: bool,
        /// Stateless rendezvous relay URL (defaults to CATMOS_RENDEZVOUS_RELAY_URL or mls_url)
        #[arg(long, requires = "qr")]
        relay: Option<String>,
        /// Human-readable device label shown on the approving device (<= 128 UTF-8 bytes)
        #[arg(long, requires = "qr")]
        device_label: Option<String>,
        /// Maximum seconds to wait for QR scan and confirmation
        #[arg(long, default_value_t = 180)]
        timeout_secs: u64,
    },
    /// Sign out of the active account and clear its local auth session
    Logout,
    /// List locally saved accounts and indicate the active profile account
    Accounts,
    /// Switch the active default account by handle or DID
    Switch { handle: String },
    /// Create, join, inspect, and manage encrypted MLS conversations
    #[command(subcommand)]
    Convo(ConvoCommands),
    /// Add an emoji reaction to a message
    React {
        convo: String,
        message_id: String,
        emoji: String,
    },
    /// Remove an emoji reaction from a message
    Unreact {
        convo: String,
        message_id: String,
        emoji: String,
    },
    /// Inspect or replenish published MLS key packages
    #[command(subcommand)]
    KeyPackage(KeyPackageCommands),
    /// List, register, approve, revoke, or retire account MLS devices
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
    /// Inspect local MLS epoch, group state, or ratchet tree hash
    #[command(subcommand)]
    Debug(DebugCommands),
    /// Upload, download, or check quota usage for encrypted attachment blobs
    #[command(subcommand)]
    Blob(BlobCommands),
    /// Manage local friendly aliases for conversation IDs
    #[command(subcommand)]
    Alias(AliasCommands),
    /// Manage Bluesky blocks (syncs with MLS group membership).
    #[command(subcommand)]
    Block(BlockCommands),
    /// Manage Partridge Spaces history backup, 40-char recovery codes, PQ OTC pairing, and QR linking.
    #[command(subcommand)]
    Partridge(PartridgeCommands),
    /// Manage Atmosphere Groups (`org.atgrp.*`) community front-doors and local MLS room links.
    #[command(subcommand)]
    Group(groups_cmd::GroupCommands),
}

#[derive(clap::Subcommand)]
enum PartridgeCommands {
    /// Opt into MLS + Partridge over ATProto Spaces and enroll this device
    Enable,
    /// Show Partridge backup status, active epoch, and enrolled devices
    Status,
    /// Generate and bind a 40-character GF(32) recovery code
    RecoverySetup,
    /// Restore mailbox epoch using a 40-character GF(32) recovery code
    RecoveryRestore {
        /// Read the 40-character recovery code from standard input instead of /dev/tty
        #[arg(long)]
        stdin: bool,
    },
    /// Generate a 6-digit hybrid PQ (CPace + ML-KEM-768) One-Time Code on an existing device
    OtcInitiate,
    /// Start a live 2-device hybrid PQ OTC pairing session (auto-generates a 6-digit code by default)
    OtcStart {
        /// Read an explicit 6-digit code from standard input instead of generating one
        #[arg(long)]
        stdin: bool,
    },
    /// List unanswered, unexpired pending OTC pairing sessions in OwnerMailbox
    OtcList,
    /// Poll OwnerMailbox for a responder reply to the active live OTC session
    OtcPoll {
        /// Read the 6-digit OTC pairing code from standard input instead of /dev/tty
        #[arg(long)]
        stdin: bool,
        /// Keep polling every 2 seconds until approved, expired, or timed out
        #[arg(long)]
        wait: bool,
        /// Maximum seconds to wait when `--wait` is set
        #[arg(long, default_value_t = 300)]
        timeout_secs: u64,
    },
    /// Complete 6-digit hybrid PQ (CPace + ML-KEM-768) One-Time Code pairing
    OtcComplete {
        /// Read the 6-digit OTC pairing code from standard input instead of /dev/tty
        #[arg(long)]
        stdin: bool,
    },
    /// Respond to a live 2-device hybrid PQ OTC pairing session
    OtcRespond {
        session_id: String,
        /// Read the 6-digit OTC pairing code from standard input instead of /dev/tty
        #[arg(long)]
        stdin: bool,
    },
    /// Cancel any local pending OTC initiator state or responder offer
    OtcCancel,
    /// Inspect and explicitly confirm re-pinning a peer's mailbox epoch chain after a reset or key change
    PeerRepin {
        /// Peer account DID (`did:plc:...` or `did:web:...`)
        peer_did: String,
        /// Skip the interactive safety-number confirmation prompt
        #[arg(long)]
        yes: bool,
    },
    /// Configure or clear the read-only firehose witness endpoint (`GET /witness/v1/actor?did=...`)
    SetWitness {
        /// HTTPS witness base URL (omit or pass `--clear` to disable witness cross-checks)
        endpoint: Option<String>,
        /// Clear any configured witness endpoint
        #[arg(long)]
        clear: bool,
    },
    /// Cross-check own or peer PDS device records against the configured firehose witness
    CheckWitness {
        /// Optional peer DID to check (defaults to the active account DID)
        did: Option<String>,
    },
    /// Link a new device by pasting a P2 QR rendezvous JSON payload or a `catbird-pair://v1` 6-digit URI
    Link {
        /// Read the pairing payload (and check code for QR linking) from standard input instead of /dev/tty
        #[arg(long)]
        stdin: bool,
        /// Skip the interactive device approval prompt
        #[arg(long)]
        yes: bool,
        /// Optional target pending device UUIDv4 for signing a `#siblingLeafApproval` certificate
        #[arg(long)]
        target_device_id: Option<String>,
    },
    /// Verify and reindex Partridge history for a conversation
    Reindex { convo: String },
    /// Read or advance MAX-CRDT read state
    ReadState {
        convo: Option<String>,
        #[arg(long)]
        advance_to: Option<u64>,
    },
    /// Revoke a peer Partridge device and rotate the mailbox epoch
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
    /// Create a new encrypted MLS group conversation
    Create {
        name: String,
        #[arg(long, value_delimiter = ',')]
        members: Option<Vec<String>>,
        #[arg(long)]
        description: Option<String>,
    },
    /// Join a conversation via a server-delivered MLS Welcome
    Join { convo_id: String },
    /// Accept a pending conversation invitation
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
    /// Decline a pending conversation invitation
    Decline { convo: String },
    /// Process pending member leave requests across conversations
    Fulfill { convo: Option<String> },
    /// Sync and join using an available MLS Welcome message
    JoinWelcome { convo: String },
    /// Sync and process any pending Welcome for a conversation.
    RequestRecovery { convo: String },
    /// Leave a conversation
    Leave { convo: String },
    /// Show detailed conversation metadata, epoch, and unread count
    Info { convo: String },
    /// Update encrypted group name or description
    Update {
        convo: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        description: Option<String>,
    },
    /// Invite an account DID to an existing conversation
    AddMember { convo: String, did: String },
    /// Remove an account DID from a conversation
    RemoveMember { convo: String, did: String },
    /// Update a member's admin or moderator role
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
    /// Show available vs target published key-package count
    Status,
    /// Upload fresh signed MLS key packages to reach target inventory
    Replenish,
}

#[derive(clap::Subcommand)]
enum DeviceCommands {
    /// List registered devices and flag pending or unrecognized siblings
    List,
    /// Register and enroll this local device for encrypted chat
    Register {
        #[arg(long)]
        name: Option<String>,
    },
    /// Approve a sibling device awaiting admission
    Approve { device_id: String },
    /// Revoke a device and rotate Partridge mailbox keys
    Remove { device_id: String },
    /// Retire the current local device cleanly
    Retire,
}

#[derive(clap::Subcommand)]
enum DebugCommands {
    /// Print the local MLS epoch for a conversation
    Epoch { convo: String },
    /// Dump the local MLS group state as formatted JSON
    GroupState { convo: String },
    /// Print the hex-encoded MLS ratchet tree hash
    TreeHash { convo: String },
}

#[derive(clap::Subcommand)]
enum BlobCommands {
    /// Encrypt and upload a local file attachment to a conversation
    Upload { convo: String, file: String },
    /// Download and decrypt an attachment blob to a local path
    Download { blob_id: String, output: String },
    /// Show current encrypted attachment blob count and storage quota usage
    Usage,
}

#[derive(clap::Subcommand)]
enum AliasCommands {
    /// Bind a local shorthand alias to a conversation ID
    Set { alias: String, convo_id: String },
    /// List all configured local conversation aliases
    List,
    /// Remove a local conversation alias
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
        anyhow::bail!("Partridge requires OAuth. Run `catmos login` in this profile.");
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
            qr,
            relay,
            device_label,
            timeout_secs,
        } => {
            let handle = handle.as_deref().map(normalize_login_handle).transpose()?;
            if qr {
                let config = Config::load()?;
                let relay_url = relay
                    .or_else(|| {
                        std::env::var("CATMOS_RENDEZVOUS_RELAY_URL")
                            .ok()
                            .filter(|s| !s.trim().is_empty())
                    })
                    .unwrap_or_else(|| config.server.mls_url.clone());
                let label = device_label
                    .map(|l| sanitize_device_label(&l))
                    .unwrap_or_else(default_device_label);

                let auth = CabAuth::open_profile()?;
                let binding_nonce = generate_binding_nonce()?;
                let transport = CliPlatformTransport::new();
                let mut offer = QrLoginOfferState::start(
                    &transport,
                    &relay_url,
                    &binding_nonce,
                    Some(auth.client_id()),
                    Some(&label),
                )?;

                println!("Scan this QR code from an existing signed-in Catbird / Catmos device:\n");
                println!("{}\n", offer.terminal_qr);
                println!(
                    "Or paste this payload into `catmos partridge link` on an existing device:\n  {}\n",
                    offer.qr_json
                );
                println!(
                    "No camera / 6-digit fallback: run `catmos login <handle>`, then `catmos partridge otc-start`."
                );
                println!(
                    "Waiting for existing device scan (expires in {}s)...",
                    offer.channel.expires_in
                );

                let wait_timeout = Duration::from_secs(timeout_secs.max(10));
                let (check_code, stage2_etag) = match offer
                    .wait_for_kem_accept(&transport, Duration::from_secs(1), wait_timeout)
                    .await
                {
                    Ok(pair) => pair,
                    Err(err) => {
                        offer.abort(&transport);
                        return Err(err);
                    }
                };

                println!("\nExisting device scanned the QR code!");
                println!("  2-digit check code: {check_code}");
                println!(
                    "Confirm this exact 2-digit code on your existing device to approve device linking..."
                );

                let bundle = offer
                    .wait_for_handoff(
                        &transport,
                        &stage2_etag,
                        Duration::from_secs(1),
                        wait_timeout,
                    )
                    .await?;

                let login_target = handle.as_deref().unwrap_or(&bundle.did);
                println!(
                    "QR handoff received for {}. Continuing with standard ATProto OAuth sign-in for {}...",
                    sanitize_single_line(&bundle.did),
                    sanitize_single_line(login_target)
                );
                let account = auth.login(login_target).await?;

                let db = open_account_db(&account.did).await?;
                db.save_cab_account(&account.did, &account.handle).await?;
                Config::save_account_metadata(&account.did, Some(&account.handle))?;
                let mut config = Config::load()?;
                config.default_account = Some(account.did.clone());
                config.save()?;
                println!(
                    "Logged in as {} ({})",
                    sanitize_single_line(&account.handle),
                    sanitize_single_line(&account.did)
                );

                if let Some(ref app_handoff) = bundle.app_handoff {
                    if !account.did.eq_ignore_ascii_case(&bundle.did) {
                        eprintln!(
                            "Warning: signed-in DID ({}) differs from QR handoff DID ({}); skipping Partridge handoff.",
                            sanitize_single_line(&account.did),
                            sanitize_single_line(&bundle.did)
                        );
                    } else {
                        match open_unified_with_grant(&config, &account.did).await {
                            Ok((client, grants)) => {
                                let applied = apply_partridge_app_handoff(&client, app_handoff)?;
                                if applied.admission_proof_stored {
                                    println!(
                                        "Stored sibling leaf admission proof for existing MLS groups."
                                    );
                                }
                                if let Ok((receipt, _)) = client.enable_and_enroll(&grants) {
                                    println!(
                                        "Enrolled device {} (pending_approval={})",
                                        sanitize_single_line(&receipt.device_id),
                                        client.is_device_pending_approval().unwrap_or(false)
                                    );
                                }
                            }
                            Err(err) => {
                                eprintln!(
                                    "Note: could not apply Partridge app handoff automatically ({err}). Run `catmos partridge enable`."
                                );
                            }
                        }
                    }
                }
                return Ok(());
            }

            let handle = match handle {
                Some(h) => h,
                None => {
                    eprint!("Handle: ");
                    let mut h = String::new();
                    std::io::stdin().read_line(&mut h)?;
                    normalize_login_handle(&h)?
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
            println!(
                "Logged in as {} ({})",
                sanitize_single_line(&saved_handle),
                sanitize_single_line(&did)
            );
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
            } else {
                println!("No active account is currently signed in.");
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
                            println!(
                                "  {} (@{}){active_marker}",
                                sanitize_single_line(&acct.did),
                                sanitize_single_line(handle)
                            );
                        }
                        None => {
                            println!("  {}{active_marker}", sanitize_single_line(&acct.did));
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
            println!("Switched to {}", sanitize_single_line(&canonical_did));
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
                println!("{}", format_convo_list_line(c));
            }
        }

        Commands::Messages { convo } => {
            let svc = init_service().await?;
            svc.fetch_conversations().await?;
            let convo_id = svc.resolve_convo(&convo).await?;
            let messages = svc.fetch_messages(&convo_id, 50).await?;
            let handle_cache = svc.handle_cache().await;
            let viewed = write_message_history(
                &mut std::io::stdout().lock(),
                &messages,
                svc.did(),
                &handle_cache,
            )?;
            if let Some(max_seq) = viewed {
                if let Err(e) = svc.advance_read_state(&convo_id, max_seq).await {
                    tracing::warn!(
                        "Failed to advance OwnerMailbox readState for {convo_id} to {max_seq}: {e}"
                    );
                }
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
                println!("{}", format_member_list_line(m, &handle_cache));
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

                for line in format_convo_info_lines(c) {
                    println!("{line}");
                }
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
                    println!("{}", sanitize_single_line(url));
                } else {
                    println!(
                        "Created invite link {} for conversation {}",
                        sanitize_single_line(&info.invite_link_id),
                        sanitize_single_line(&info.conversation_id)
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
                        sanitize_single_line(&result.invite_link_id),
                        sanitize_single_line(&result.conversation_id),
                        result.outcome
                    );
                }
            }
        },

        // ── Devices ──────────────────────────────────────────────────────
        Commands::Device(sub) => match sub {
            DeviceCommands::List => {
                let svc = init_service().await?;
                let self_did = svc.did().to_string();
                let devices = svc.list_registered_devices().await?;
                let local_pending = svc.is_device_pending_approval().await.unwrap_or(false);
                if devices.is_empty() {
                    println!("No devices registered.");
                } else {
                    for line in format_device_list_lines(&self_did, &devices, local_pending) {
                        println!("{line}");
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
                catmos_tui::app::short_prefix(&convo_id, 12),
                catmos_tui::app::short_prefix(&new_group_id, 12),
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
                        println!("{}", sanitize_single_line(&did));
                    }
                }
            }
        },

        Commands::Partridge(subcmd) => {
            let config = Config::load()?;
            let did = config
                .default_account
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("No account configured. Run `catmos login` first."))?
                .to_string();
            let data_dir = Config::native_storage_root()?;

            match subcmd {
                PartridgeCommands::Enable => {
                    let (client, grants) = open_unified_with_grant(&config, &did).await?;
                    let (receipt, _) = client.enable_and_enroll(&grants)?;
                    match client.prepare_approved_archive()? {
                        Some(status) => println!(
                            "Partridge backup is ready for {} (device={}, mailbox={}, epoch={})",
                            receipt.account_did,
                            receipt.device_id,
                            status.mailbox_space_uri,
                            status.epoch_seq
                        ),
                        None => println!(
                            "Device enrolled. Unlock the existing backup with `catmos partridge recovery-restore` or `catmos partridge otc-start`."
                        ),
                    }
                }
                PartridgeCommands::Status => {
                    if !catmos_core::CliUnifiedMlsClient::is_opted_in(&data_dir, &did) {
                        println!(
                            "Partridge status: disabled (Chat/Spaces off by default; run `catmos partridge enable`)."
                        );
                    } else {
                        let client = open_unified_for_did(&config, &did).await?;
                        let mut status = serde_json::to_value(client.status()?)?;
                        status["device_pending_approval"] =
                            client.is_device_pending_approval()?.into();
                        println!("{}", serde_json::to_string_pretty(&status)?);
                    }
                }
                PartridgeCommands::RecoverySetup => {
                    let client = open_unified_for_did(&config, &did).await?;
                    let code = client.setup_recovery_code()?;
                    println!("40-character GF(32) Partridge recovery code:\n{code}");
                }
                PartridgeCommands::RecoveryRestore { stdin } => {
                    let code = if stdin {
                        use std::io::BufRead as _;
                        let mut line = String::new();
                        std::io::stdin().lock().read_line(&mut line)?;
                        line.trim().to_string()
                    } else {
                        rpassword::prompt_password("Partridge recovery code: ")?
                    };
                    let client = open_unified_for_did(&config, &did).await?;
                    let status = client.restore_recovery_code(&code)?;
                    println!("Restored Partridge mailbox to epoch {}", status.epoch_seq);
                    if client.is_device_pending_approval()? {
                        println!(
                            "Device {} is still pending chat approval. Rerun `catmos partridge enable` to check enrollment.",
                            client.device_id()
                        );
                    }
                }
                PartridgeCommands::OtcInitiate => {
                    let client = open_unified_for_did(&config, &did).await?;
                    let offer = client.initiate_otc()?;
                    println!("6-digit hybrid PQ OTC code: {}", offer.formatted_code);
                }
                PartridgeCommands::OtcStart { stdin } => {
                    let client = open_unified_for_did(&config, &did).await?;
                    if stdin {
                        let explicit_code = read_secret_input("6-digit OTC pairing code: ", true)?;
                        anyhow::ensure!(
                            !explicit_code.is_empty(),
                            "6-digit OTC pairing code cannot be empty"
                        );
                        let session = client.start_otc(&explicit_code)?;
                        let uri = format_otc_pairing_uri(&session.session_id_hex, &explicit_code);
                        println!(
                            "Started live 2-device OTC session: session_id={} expires_at_ms={}",
                            session.session_id_hex, session.expires_at_ms
                        );
                        println!("Pairing URI: {uri}");
                        println!(
                            "State persisted in SQLCipher. Run `catmos partridge otc-poll` or `catmos partridge otc-complete` once approved (enter the 6-digit code when prompted, or pass `--stdin`)."
                        );
                    } else {
                        let pairing = client.start_otc_with_generated_code()?;
                        let uri = format_otc_pairing_uri(
                            &pairing.session_id_hex,
                            &pairing.six_digit_code,
                        );
                        println!("Started live 2-device hybrid PQ OTC session:");
                        println!("  6-digit code: {}", pairing.formatted_code);
                        println!("  Session ID:   {}", pairing.session_id_hex);
                        println!("  Pairing URI:  {uri}");
                        println!("  Expires at:   {} ms", pairing.expires_at_ms);
                        if let Ok(qr_art) = render_terminal_qr(&uri) {
                            println!("\n{qr_art}\n");
                        }
                        println!(
                            "Approve from an existing device with `catmos partridge link` or `catmos partridge otc-respond {}` (enter the pairing URI or 6-digit code when prompted, or pass `--stdin`).",
                            pairing.session_id_hex
                        );
                        println!(
                            "Then finish here with `catmos partridge otc-poll --wait` or `catmos partridge otc-complete` (enter the 6-digit code when prompted, or pass `--stdin`)."
                        );
                    }
                }
                PartridgeCommands::OtcList => {
                    let client = open_unified_for_did(&config, &did).await?;
                    let sessions = client.list_pending_otc_sessions()?;
                    if sessions.is_empty() {
                        println!("No pending remote OTC pairing sessions.");
                    } else {
                        for s in &sessions {
                            println!(
                                "  session_id={} created_at_ms={} expires_at_ms={} pubkey={}...",
                                s.session_id_hex,
                                s.created_at_ms,
                                s.expires_at_ms,
                                hex::encode(
                                    &s.initiator_device_key_pubkey
                                        [..8.min(s.initiator_device_key_pubkey.len())]
                                )
                            );
                        }
                    }
                }
                PartridgeCommands::OtcPoll {
                    stdin,
                    wait,
                    timeout_secs,
                } => {
                    let code = read_secret_input("6-digit OTC pairing code: ", stdin)?;
                    anyhow::ensure!(!code.is_empty(), "6-digit OTC pairing code cannot be empty");
                    let client = open_unified_for_did(&config, &did).await?;
                    let deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs);
                    loop {
                        match client.poll_otc(&code)? {
                            OtcPairingPollOutcome::WaitingForApproval => {
                                if !wait || std::time::Instant::now() >= deadline {
                                    println!("OTC pairing status: waiting for approval.");
                                    break;
                                }
                                tokio::time::sleep(Duration::from_secs(2)).await;
                            }
                            OtcPairingPollOutcome::Expired => {
                                println!("OTC pairing session expired.");
                                break;
                            }
                            OtcPairingPollOutcome::Completed { completion } => {
                                println!(
                                    "Completed hybrid PQ CPace + ML-KEM-768 pairing (ek={}B, ct={}B, epoch={})",
                                    completion.initiator_mlkem768_ek_len,
                                    completion.responder_mlkem768_ct_len,
                                    completion.new_epoch_seq
                                );
                                break;
                            }
                        }
                    }
                }
                PartridgeCommands::OtcComplete { stdin } => {
                    let code = read_secret_input("6-digit OTC pairing code: ", stdin)?;
                    anyhow::ensure!(!code.is_empty(), "6-digit OTC pairing code cannot be empty");
                    let client = open_unified_for_did(&config, &did).await?;
                    let done = client.complete_otc(&code)?;
                    println!(
                        "Completed hybrid PQ CPace + ML-KEM-768 pairing (ek={}B, ct={}B, epoch={})",
                        done.initiator_mlkem768_ek_len,
                        done.responder_mlkem768_ct_len,
                        done.new_epoch_seq
                    );
                }
                PartridgeCommands::OtcRespond { session_id, stdin } => {
                    let raw_code = read_secret_input(
                        "6-digit OTC pairing code (leave blank to use active otc-initiate offer): ",
                        stdin,
                    )?;
                    let code = (!raw_code.is_empty()).then_some(raw_code);
                    let client = open_unified_for_did(&config, &did).await?;
                    client.respond_otc(&session_id, code.as_deref())?;
                    println!("Responded to live 2-device OTC session {session_id}");
                }
                PartridgeCommands::OtcCancel => {
                    let client = open_unified_for_did(&config, &did).await?;
                    client.cancel_otc()?;
                    println!("Cancelled local pending OTC pairing state.");
                }
                PartridgeCommands::PeerRepin { peer_did, yes } => {
                    let client = open_unified_for_did(&config, &did).await?;
                    let proposal = client.propose_peer_repin(&peer_did)?;
                    let clean_did = sanitize_single_line(&proposal.did);
                    let clean_head = sanitize_single_line(&proposal.offered_head_hex);
                    let clean_sn = sanitize_single_line(&proposal.safety_number);
                    println!("Peer mailbox re-pin proposal for {clean_did}:");
                    println!("  Previous epoch:    {:?}", proposal.previous_seq);
                    if let Some(ref old_sn) = proposal.old_safety_number {
                        println!("  Old safety number: {}", sanitize_single_line(old_sn));
                    }
                    println!("  Offered epoch:     {}", proposal.offered_seq);
                    println!("  Offered head:      {clean_head}");
                    println!("  New safety number: {clean_sn}");
                    if proposal.hold_remaining_ms > 0 {
                        println!(
                            "  72-hour hold remaining: {} ms (re-pin may be rejected until hold expires)",
                            proposal.hold_remaining_ms
                        );
                    }
                    if !yes {
                        eprint!(
                            "Confirm re-pinning {clean_did} to safety number `{clean_sn}`? [y/N]: ",
                        );
                        let mut answer = String::new();
                        std::io::stdin().read_line(&mut answer)?;
                        let trimmed = answer.trim();
                        if !trimmed.eq_ignore_ascii_case("y")
                            && !trimmed.eq_ignore_ascii_case("yes")
                            && trimmed != proposal.safety_number
                        {
                            println!("Cancelled peer re-pin.");
                            return Ok(());
                        }
                    }
                    let confirmed_head = hex::decode(&proposal.offered_head_hex)?;
                    client.repin_peer(&peer_did, confirmed_head)?;
                    println!(
                        "Re-pinned peer {clean_did} to epoch {} (safety number {clean_sn}).",
                        proposal.offered_seq
                    );
                }
                PartridgeCommands::SetWitness { endpoint, clear } => {
                    let client = open_unified_for_did(&config, &did).await?;
                    if clear || endpoint.as_deref().is_none_or(|s| s.trim().is_empty()) {
                        client.set_witness_endpoint(None)?;
                        println!("Cleared firehose witness endpoint.");
                    } else {
                        let url = endpoint.unwrap();
                        client.set_witness_endpoint(Some(url.clone()))?;
                        println!("Configured firehose witness endpoint: {url}");
                    }
                }
                PartridgeCommands::CheckWitness { did: target_did } => {
                    let client = open_unified_for_did(&config, &did).await?;
                    let report = match target_did {
                        Some(ref peer) => client.cross_check_witness_for_did(
                            peer,
                            &std::collections::BTreeMap::new(),
                        )?,
                        None => client.check_own_witness()?,
                    };
                    println!("{}", serde_json::to_string_pretty(&report)?);
                    if !report.witness_available {
                        println!(
                            "Witness unavailable or not configured. Set one with `catmos partridge set-witness https://...`."
                        );
                    } else if report.anomalies_detected {
                        println!(
                            "SECURITY WARNING: Firehose witness detected split-view or device-key anomalies!"
                        );
                    }
                }
                PartridgeCommands::Link {
                    stdin,
                    yes,
                    target_device_id,
                } => {
                    use std::io::BufRead as _;

                    let mut stdin_handle = stdin.then(|| std::io::stdin().lock());
                    let raw_payload = if let Some(ref mut reader) = stdin_handle {
                        let mut line = String::new();
                        reader.read_line(&mut line)?;
                        line.trim().to_string()
                    } else {
                        rpassword::prompt_password(
                            "Paste QR JSON payload or `catbird-pair://v1?...` URI: ",
                        )?
                        .trim()
                        .to_string()
                    };
                    anyhow::ensure!(!raw_payload.is_empty(), "Pairing payload cannot be empty");
                    if let Some((session_id, six_digit_code)) = parse_otc_pairing_uri(&raw_payload)?
                    {
                        let client = open_unified_for_did(&config, &did).await?;
                        client.respond_otc(&session_id, Some(&six_digit_code))?;
                        println!(
                            "Approved 6-digit OTC pairing session {session_id} via catbird-pair URI."
                        );
                        return Ok(());
                    }

                    let client = open_unified_for_did(&config, &did).await?;
                    let transport = CliPlatformTransport::new();
                    let session =
                        QrLinkResponderSession::accept_qr_payload(&transport, &raw_payload)?;
                    // Only resolve an explicit `--target-device-id` sibling before prompting.
                    // Never implicitly auto-select `pending[0]` (S2/S4 ghost-device defense).
                    let explicit_target = if let Some(ref target_id) = target_device_id {
                        let devices = match client.list_devices() {
                            Ok(list) => list,
                            Err(err) => {
                                session.abort(&transport);
                                return Err(err);
                            }
                        };
                        match devices.into_iter().find(|d| &d.device_id == target_id) {
                            Some(dev) => Some(dev),
                            None => {
                                session.abort(&transport);
                                anyhow::bail!("Target device {target_id} not found in device list");
                            }
                        }
                    } else {
                        None
                    };

                    for line in format_qr_link_prompt_lines(
                        session.device_label().as_deref(),
                        session.client_id().as_deref(),
                        session.jkt_new(),
                        explicit_target.as_ref(),
                    ) {
                        println!("{line}");
                    }

                    if !yes {
                        eprint!(
                            "Approve linking this device to {}? [y/N]: ",
                            sanitize_single_line(&did)
                        );
                        let mut answer = String::new();
                        if let Some(ref mut reader) = stdin_handle {
                            reader.read_line(&mut answer)?;
                        } else {
                            std::io::stdin().read_line(&mut answer)?;
                        }
                        if !answer.trim().eq_ignore_ascii_case("y")
                            && !answer.trim().eq_ignore_ascii_case("yes")
                        {
                            session.abort(&transport);
                            println!("Cancelled device linking and destroyed relay channel.");
                            return Ok(());
                        }
                    }

                    let entered_code = if let Some(ref mut reader) = stdin_handle {
                        let mut line = String::new();
                        reader.read_line(&mut line)?;
                        line.trim().to_string()
                    } else {
                        rpassword::prompt_password(
                            "Enter the 2-digit check code shown on the new device: ",
                        )?
                        .trim()
                        .to_string()
                    };

                    // Verify 2-digit check code in constant time BEFORE signing any Partridge
                    // sibling approval or sending handoff secrets (P2 draft §4.4).
                    if !session.verify_check_code(&entered_code) {
                        session.abort(&transport);
                        anyhow::bail!(
                            "2-digit check code mismatch — aborted linking and destroyed relay channel without approving any device."
                        );
                    }

                    // Approve target device on DS and build PartridgeAppHandoff ONLY when
                    // `--target-device-id` was explicitly specified and confirmed above
                    // (never auto-approve an unconfirmed pending device).
                    let app_handoff = if let Some(ref target) = explicit_target {
                        match approve_and_build_partridge_app_handoff(
                            &client,
                            &target.device_id,
                            &target.signature_public_key,
                            target.auth_generation,
                            None,
                        ) {
                            Ok(handoff) => Some(handoff),
                            Err(err) => {
                                session.abort(&transport);
                                return Err(err);
                            }
                        }
                    } else {
                        None
                    };

                    let bundle = build_handoff_bundle(&did, app_handoff);
                    session.confirm_and_send_handoff(&transport, &entered_code, &bundle)?;
                    if explicit_target.is_some() {
                        println!("Approved target device and sent encrypted handoff bundle to the new device.");
                    } else {
                        println!("Sent encrypted handoff bundle to the new device.");
                    }
                }
                PartridgeCommands::Reindex { convo } => {
                    let client = open_unified_for_did(&config, &did).await?;
                    let indexed = client.verify_and_reindex_history(&convo)?;
                    println!("Verified and reindexed {indexed} history message(s) for {convo}");
                }
                PartridgeCommands::ReadState { convo, advance_to } => {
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
                PartridgeCommands::RevokeDevice { device_id } => {
                    let client = open_unified_for_did(&config, &did).await?;
                    let report = client.revoke_device_unified(&device_id)?;
                    println!(
                        "Revoked {device_id} (groups_updated={})",
                        report.groups_updated
                    );
                    if let Some(epoch) = report.new_epoch_seq {
                        println!("Rotated the Partridge mailbox to epoch {epoch}.");
                    }
                    if let Some(ref rekeyed) = report.rekeyed_recovery_code {
                        println!("Re-keyed 40-char recovery code:\n{rekeyed}");
                    }
                }
            }
        }

        Commands::Group(sub) => {
            groups_cmd::handle_group_command(sub).await?;
        }

        Commands::Chat => {
            unreachable!("handled in main");
        }
    }

    Ok(())
}

fn format_convo_list_line(c: &catmos_core::types::Conversation) -> String {
    let name = c
        .name
        .as_deref()
        .map(sanitize_single_line)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "<unnamed>".to_string());
    let group_id = sanitize_single_line(catmos_tui::app::short_prefix(&c.group_id, 12));
    format!(
        "  {name}  members={} epoch={} id={group_id}",
        c.members.len(),
        c.epoch,
    )
}

/// Make the history visible before awaiting the mailbox. If output fails, leave it unread.
fn write_message_history(
    output: &mut impl std::io::Write,
    messages: &[catmos_core::types::Message],
    my_did: &str,
    handles: &std::collections::HashMap<String, String>,
) -> std::io::Result<Option<u64>> {
    if messages.is_empty() {
        writeln!(output, "No messages.")?;
    } else {
        for line in format_message_history_lines(messages, my_did, handles) {
            writeln!(output, "{line}")?;
        }
    }
    output.flush()?;
    Ok(catmos_core::chat::service::ChatService::max_viewed_message_seq(messages))
}

fn format_message_history_lines(
    messages: &[catmos_core::types::Message],
    my_did: &str,
    handle_cache: &std::collections::HashMap<String, String>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut shown_join = false;
    for m in messages {
        // Only locally-originated decryption failures can trigger the join divider.
        if matches!(&m.content, MessageContent::LocalDecryptionFailure) {
            shown_join = true;
            continue;
        }
        if matches!(&m.content, MessageContent::Unknown) {
            continue;
        }

        if shown_join {
            shown_join = false;
            out.push("  ── You joined this conversation ──".to_string());
        }

        let sender_did = m.sender_did.as_deref().unwrap_or("unknown");
        let bare_sender = sender_did.split('#').next().unwrap_or(sender_did);
        let raw_sender = if bare_sender == my_did {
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
        let sender = sanitize_single_line(&raw_sender);
        let ts = m.created_at.format("%H:%M");
        let body = match &m.content {
            MessageContent::Text(t) => sanitize_multiline(t),
            MessageContent::Reaction { emoji, .. } => {
                format!("[reaction: {}]", sanitize_single_line(emoji))
            }
            MessageContent::System(t) => sanitize_single_line(t),
            MessageContent::LocalDecryptionFailure | MessageContent::Unknown => continue,
        };
        out.push(format!("[{ts}] {sender}: {body}"));
    }
    if shown_join {
        out.push("  ── You joined this conversation ──".to_string());
    }
    out
}

fn format_member_list_line(
    m: &catmos_core::types::Member,
    handle_cache: &std::collections::HashMap<String, String>,
) -> String {
    let role = if m.is_admin {
        " [admin]"
    } else if m.is_moderator {
        " [mod]"
    } else {
        ""
    };
    let raw_device = m
        .device_name
        .as_deref()
        .unwrap_or_else(|| m.device_id.as_deref().unwrap_or("?"));
    let raw_display = handle_cache
        .get(&m.user_did)
        .map(|h| h.as_str())
        .unwrap_or(&m.user_did);
    let display = sanitize_single_line(raw_display);
    let device = sanitize_single_line(raw_device);
    format!("  {display} ({device}){role}")
}

fn format_convo_info_lines(c: &catmos_core::types::Conversation) -> Vec<String> {
    let name = c
        .name
        .as_deref()
        .map(sanitize_single_line)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "<unnamed>".to_string());
    let mut out = vec![
        format!("Name:         {name}"),
        format!("Convo ID:     {}", sanitize_single_line(&c.conversation_id)),
        format!("Group ID:     {}", sanitize_single_line(&c.group_id)),
        format!("Creator:      {}", sanitize_single_line(&c.creator)),
        format!("Epoch:        {}", c.epoch),
        format!("Cipher suite: {}", sanitize_single_line(&c.cipher_suite)),
        format!("Members:      {}", c.members.len()),
        format!("Created:      {}", c.created_at),
    ];
    if let Some(ref desc) = c.description {
        out.push(format!("Description:  {}", sanitize_single_line(desc)));
    }
    if let Some(last) = c.last_message_at {
        out.push(format!("Last message: {last}"));
    }
    out.push(format!("Unread:       {}", c.unread_count));
    out
}

fn format_device_list_lines(
    self_did: &str,
    devices: &[catmos_core::unified_client::RegisteredDeviceInfo],
    local_pending: bool,
) -> Vec<String> {
    let clean_self_did = sanitize_single_line(self_did);
    let mut out = Vec::new();
    let mut alert_lines: Vec<String> = Vec::new();
    if local_pending {
        alert_lines.push(
            "This device is PENDING APPROVAL — approve from an active sibling (`catmos device approve <id>`) or pair with `catmos partridge otc-start`."
                .to_string(),
        );
    }
    for d in devices {
        let clean_id = sanitize_single_line(&d.device_id);
        let clean_status = sanitize_single_line(&d.status);
        let name = d
            .device_name
            .as_deref()
            .map(sanitize_single_line)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| clean_id.clone());
        let mut tags = vec![format!("[{clean_status}]")];
        if d.is_current_device {
            tags.push("[current]".to_string());
        }
        if d.unrecognized {
            tags.push("[UNRECOGNIZED]".to_string());
        }
        if d.status == "pds_only" {
            tags.push("[PDS_ONLY - ghost device]".to_string());
        } else if d.status == "witness_only" {
            tags.push("[WITNESS_ONLY - split-view anomaly]".to_string());
        } else if d.status == "ds_unavailable" {
            tags.push("[DS_UNAVAILABLE - PDS verified]".to_string());
        } else if d.status == "pending_approval" {
            tags.push("[PENDING_APPROVAL]".to_string());
        }
        out.push(format!(
            "  {} {} (did={}#{}, id={})",
            name,
            tags.join(" "),
            clean_self_did,
            clean_id,
            clean_id
        ));
        if !d.is_current_device && d.status == "pending_approval" {
            alert_lines.push(format!(
                "Pending sibling device {clean_id} — approve (`catmos device approve {clean_id}`) or revoke (`catmos device remove {clean_id}`)."
            ));
        } else if d.unrecognized || matches!(d.status.as_str(), "pds_only" | "witness_only") {
            alert_lines.push(format!(
                "UNRECOGNIZED device {clean_id} (status={clean_status}) — revoke immediately: `catmos device remove {clean_id}`"
            ));
        } else if d.status == "ds_unavailable" {
            alert_lines.push(
                "Home delivery service unavailable; device inventory verified from PDS CARv1 records."
                    .to_string(),
            );
        }
    }
    if !alert_lines.is_empty() {
        out.push("\nSECURITY ALERTS:".to_string());
        for alert in alert_lines {
            out.push(format!("  ! {alert}"));
        }
    }
    out
}

fn format_qr_link_prompt_lines(
    device_label: Option<&str>,
    client_id: Option<&str>,
    jkt_new: &str,
    explicit_target: Option<&catmos_core::unified_client::RegisteredDeviceInfo>,
) -> Vec<String> {
    let clean_label = device_label
        .map(sanitize_single_line)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "<unspecified>".to_string());
    let mut out = vec![
        "New device requesting link:".to_string(),
        format!("  Device label: {clean_label}"),
    ];
    if let Some(cid) = client_id
        .map(sanitize_single_line)
        .filter(|s| !s.trim().is_empty())
    {
        out.push(format!("  Client ID:    {cid}"));
    }
    out.push(format!("  Session bind: {}", sanitize_single_line(jkt_new)));
    if let Some(target) = explicit_target {
        let target_name = target
            .device_name
            .as_deref()
            .map(sanitize_single_line)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "<unnamed>".to_string());
        out.push(format!(
            "  Target device: {} ({}, status={})",
            sanitize_single_line(&target.device_id),
            target_name,
            sanitize_single_line(&target.status)
        ));
    }
    out
}

/// Validate and normalize a user-supplied AT Protocol handle or DID on `catmos login`.
fn normalize_login_handle(raw: &str) -> anyhow::Result<String> {
    let raw = raw.trim();
    let trimmed = raw.strip_prefix('@').unwrap_or(raw);
    if trimmed.is_empty() {
        anyhow::bail!(
            "Handle cannot be empty. Pass `catmos login <handle>` or `catmos login --qr`."
        );
    }
    if trimmed.contains('@') || trimmed.chars().any(char::is_whitespace) {
        anyhow::bail!("Enter a handle such as @alice.example.com or an account DID.");
    }
    Ok(trimmed.to_string())
}

/// Read a secret line from standard input when `--stdin` is set, or interactively
/// from `/dev/tty` without echo via `rpassword::prompt_password`.
fn read_secret_input(prompt: &str, from_stdin: bool) -> anyhow::Result<String> {
    if from_stdin {
        use std::io::BufRead as _;
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        Ok(line.trim().to_string())
    } else {
        Ok(rpassword::prompt_password(prompt)?.trim().to_string())
    }
}

/// Default `tracing` filter directive when `RUST_LOG` is unset.
///
/// TUI mode logs `catmos_core::chat` at `info` to avoid writing chat debug details
/// to disk by default unless the user explicitly sets `RUST_LOG`.
fn default_log_filter(is_tui: bool) -> &'static str {
    if is_tui {
        "warn,catmos=info,catmos_core=info,catmos_core::chat=info,catmos_tui=info,openmls=off,openmls_rust_crypto=off,openmls_memory_storage=off"
    } else {
        "warn,catmos=info,catmos_core=info,catmos_core::chat=debug,catmos_tui=info,openmls=off,openmls_rust_crypto=off,openmls_memory_storage=off"
    }
}

/// Open `catmos.log` inside a `0o700` user data directory with `0o600` and `O_NOFOLLOW`.
fn open_tui_log_file(data_dir: &std::path::Path) -> std::io::Result<std::fs::File> {
    catmos_core::storage::private_fs::ensure_private_dir(data_dir)?;
    catmos_core::storage::private_fs::open_private_file_for_write(
        &data_dir.join("catmos.log"),
        true,
    )
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let env_profile = std::env::var("CATMOS_PROFILE").ok();
    Config::initialize_profile(cli.profile.as_deref().or(env_profile.as_deref()))?;
    Config::prepare_native_profile()?;
    let is_tui = matches!(cli.command, None | Some(Commands::Chat));

    // Default filter: suppress noisy openmls internals
    let default_filter = default_log_filter(is_tui);
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_filter));

    if is_tui {
        // TUI mode: log to a private 0o600 file inside the 0o700 user data directory,
        // falling back to a no-op sink rather than `/tmp/catmos.log`.
        let log_file = catmos_core::storage::config::Config::data_dir()
            .ok()
            .and_then(|dir| open_tui_log_file(&dir).ok());
        match log_file {
            Some(file) => {
                tracing_subscriber::fmt()
                    .with_env_filter(filter)
                    .with_writer(std::sync::Mutex::new(file))
                    .with_ansi(false)
                    .init();
            }
            None => {
                tracing_subscriber::fmt()
                    .with_env_filter(filter)
                    .with_writer(std::io::sink)
                    .with_ansi(false)
                    .init();
            }
        }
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
            "partridge",
            "recovery-restore",
            "--stdin",
        ])
        .expect("parse partridge recovery-restore --stdin");
        match restore.command {
            Some(Commands::Partridge(PartridgeCommands::RecoveryRestore { stdin })) => {
                assert!(stdin);
            }
            _ => panic!("expected PartridgeCommands::RecoveryRestore"),
        }

        let qr_login = Cli::try_parse_from([
            "catmos",
            "login",
            "--qr",
            "--relay",
            "https://chat.catbird.blue",
            "--device-label",
            "MacBook Pro",
        ])
        .expect("parse login --qr");
        match qr_login.command {
            Some(Commands::Login {
                qr,
                relay,
                device_label,
                ..
            }) => {
                assert!(qr);
                assert_eq!(relay.as_deref(), Some("https://chat.catbird.blue"));
                assert_eq!(device_label.as_deref(), Some("MacBook Pro"));
            }
            _ => panic!("expected Commands::Login --qr"),
        }

        let otc_auto = Cli::try_parse_from(["catmos", "partridge", "otc-start"])
            .expect("parse partridge otc-start generated");
        assert!(matches!(
            otc_auto.command,
            Some(Commands::Partridge(PartridgeCommands::OtcStart {
                stdin: false
            }))
        ));

        let otc_stdin = Cli::try_parse_from(["catmos", "partridge", "otc-start", "--stdin"])
            .expect("parse partridge otc-start --stdin");
        assert!(matches!(
            otc_stdin.command,
            Some(Commands::Partridge(PartridgeCommands::OtcStart {
                stdin: true
            }))
        ));

        for args in [
            vec!["catmos", "partridge", "otc-list"],
            vec!["catmos", "partridge", "otc-poll", "--wait"],
            vec!["catmos", "partridge", "otc-poll", "--stdin", "--wait"],
            vec!["catmos", "partridge", "otc-complete"],
            vec!["catmos", "partridge", "otc-complete", "--stdin"],
            vec!["catmos", "partridge", "otc-respond", "0123456789abcdef"],
            vec![
                "catmos",
                "partridge",
                "otc-respond",
                "0123456789abcdef",
                "--stdin",
            ],
            vec!["catmos", "partridge", "otc-cancel"],
            vec!["catmos", "partridge", "peer-repin", "did:plc:bob"],
            vec![
                "catmos",
                "partridge",
                "set-witness",
                "https://witness.catbird.blue",
            ],
            vec!["catmos", "partridge", "check-witness"],
            vec!["catmos", "partridge", "link"],
            vec!["catmos", "partridge", "link", "--stdin", "--yes"],
        ] {
            Cli::try_parse_from(args).expect("parse partridge subcommand");
        }
    }

    #[test]
    fn partridge_pairing_commands_reject_cli_secrets() {
        for rejected in [
            vec!["catmos", "partridge", "otc-start", "--code", "123456"],
            vec!["catmos", "partridge", "otc-start", "123456"],
            vec!["catmos", "partridge", "otc-poll", "123456"],
            vec!["catmos", "partridge", "otc-poll", "--code", "123456"],
            vec!["catmos", "partridge", "otc-complete", "123456"],
            vec!["catmos", "partridge", "otc-complete", "--code", "123456"],
            vec![
                "catmos",
                "partridge",
                "otc-respond",
                "0123456789abcdef",
                "--code",
                "123456",
            ],
            vec![
                "catmos",
                "partridge",
                "link",
                "catbird-pair://v1?s=0123456789abcdef0123456789abcdef&c=123456",
            ],
            vec!["catmos", "partridge", "link", "--check-code", "42"],
        ] {
            assert!(
                Cli::try_parse_from(&rejected).is_err(),
                "expected CLI parser to reject secret args: {rejected:?}"
            );
        }
    }

    #[test]
    fn tui_log_filter_defaults_chat_to_info() {
        let tui_filter = default_log_filter(true);
        assert!(tui_filter.contains("catmos_core::chat=info"));
        assert!(!tui_filter.contains("catmos_core::chat=debug"));
    }

    #[cfg(unix)]
    #[test]
    fn tui_log_file_uses_private_permissions_rejects_symlink_and_never_uses_tmp() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let base = std::env::temp_dir().join(format!("catmos-tui-log-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let data_dir = base.join("data");

        let file = open_tui_log_file(&data_dir).expect("open private tui log file");
        drop(file);

        let log_path = data_dir.join("catmos.log");
        assert_eq!(
            std::fs::symlink_metadata(&data_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::symlink_metadata(&log_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Pre-planted symlink at catmos.log must be rejected without touching the target.
        let outside = base.join("outside.log");
        std::fs::write(&outside, b"do-not-clobber").unwrap();
        std::fs::remove_file(&log_path).unwrap();
        symlink(&outside, &log_path).unwrap();

        assert!(open_tui_log_file(&data_dir).is_err());
        assert_eq!(std::fs::read(&outside).unwrap(), b"do-not-clobber");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cli_parses_atmosphere_group_subcommands() {
        for args in [
            vec![
                "catmos",
                "group",
                "list",
                "--limit",
                "25",
                "--cursor",
                "page-2",
                "--host",
                "https://groups.tidder.online",
                "--json",
            ],
            vec![
                "catmos",
                "group",
                "inspect",
                "did:plc:teamgroup001",
                "--json",
            ],
            vec![
                "catmos",
                "group",
                "create",
                "--handle",
                "eng",
                "--name",
                "Engineering",
                "--join-policy",
                "invite",
                "--private",
                "--json",
            ],
            vec![
                "catmos",
                "group",
                "join",
                "eng.groups.tidder.online",
                "--code",
                "INVITE-123",
            ],
            vec![
                "catmos",
                "group",
                "link-room",
                "did:plc:teamgroup001",
                "convo-123",
                "--label",
                "General",
                "--json",
            ],
            vec![
                "catmos",
                "group",
                "unlink-room",
                "did:plc:teamgroup001",
                "convo-123",
            ],
            vec!["catmos", "group", "rooms", "did:plc:teamgroup001", "--json"],
            vec!["catmos", "group", "rooms"],
        ] {
            let parsed = Cli::try_parse_from(args).expect("parse group subcommand");
            assert!(matches!(parsed.command, Some(Commands::Group(_))));
        }
    }

    #[test]
    fn normalize_login_handle_strips_at_prefix_and_rejects_empty_input() {
        assert_eq!(
            normalize_login_handle("  @alice.bsky.social \n").unwrap(),
            "alice.bsky.social"
        );
        assert_eq!(
            normalize_login_handle("did:plc:z72i7hdynmk6r22z27h6tvur").unwrap(),
            "did:plc:z72i7hdynmk6r22z27h6tvur"
        );
        assert!(normalize_login_handle("").is_err());
        assert!(normalize_login_handle("   ").is_err());
        assert!(normalize_login_handle("@").is_err());
        assert!(normalize_login_handle("@@alice.example.com").is_err());
        assert!(normalize_login_handle("@ alice.example.com").is_err());
    }

    #[test]
    fn offline_version_and_conversation_guide_commands_are_available() {
        let version = Cli::try_parse_from(["catmos", "--version"]).err().unwrap();
        assert_eq!(version.kind(), clap::error::ErrorKind::DisplayVersion);
        assert!(version.to_string().contains(env!("CARGO_PKG_VERSION")));
        for action in ["create", "redeem-invite", "accept", "join-welcome"] {
            let help = Cli::try_parse_from(["catmos", "convo", action, "--help"])
                .err()
                .unwrap();
            assert_eq!(help.kind(), clap::error::ErrorKind::DisplayHelp);
            assert!(help.to_string().contains(&format!("catmos convo {action}")));
        }
    }

    #[test]
    fn cli_help_documents_subcommands() {
        use clap::CommandFactory;
        let mut cmd = Cli::command();
        let top_help = cmd.render_long_help().to_string();
        for expected in [
            "Sign out of the active account",
            "List locally saved accounts",
            "Create, join, inspect, and manage encrypted MLS conversations",
            "List, register, approve, revoke, or retire account MLS devices",
        ] {
            assert!(
                top_help.contains(expected),
                "missing `{expected}` in top-level --help"
            );
        }
    }

    #[test]
    fn cli_formatters_strip_terminal_escapes_and_bidi_controls() {
        let now: catmos_core::types::Conversation = serde_json::from_value(serde_json::json!({
            "conversation_id": "convo\x1b[31m1",
            "group_id": "group\u{202E}1234567890",
            "name": "\x1b[31mRed\x1b[0m \x1b]52;c;cHduZWQ=\x07Room\u{202E}",
            "description": "Desc\r\x1b]8;;https://evil.test\x07Link\x1b]8;;\x07\u{009B}2J",
            "creator": "did:plc:creator\x1b[1m",
            "epoch": 3,
            "cipher_suite": "MLS_128",
            "members": [{
                "did": "did:plc:alice",
                "user_did": "did:plc:alice",
                "device_id": "dev-1",
                "device_name": "\x1b[32mPhone\x1b[0m\u{202E}",
                "is_admin": true,
                "is_moderator": false,
                "joined_at": "2026-12-14T00:00:00Z"
            }],
            "created_at": "2026-12-14T00:00:00Z",
            "last_message_at": null,
            "unread_count": 0,
            "alias": null,
            "metadata_version": null,
            "metadata_blob_locator": null,
            "avatar_blob_locator": null,
            "avatar_content_type": null
        }))
        .unwrap();

        let convo_line = format_convo_list_line(&now);
        assert!(convo_line.contains("Red Room"));
        assert!(!convo_line.contains('\x1b'));
        assert!(!convo_line.contains('\u{202E}'));

        let mut handles = std::collections::HashMap::new();
        handles.insert(
            "did:plc:alice".to_string(),
            "\x1b[33malice.test\x1b[0m\u{202E}".to_string(),
        );
        let member_line = format_member_list_line(&now.members[0], &handles);
        assert_eq!(member_line, "  alice.test (Phone) [admin]");

        let info_lines = format_convo_info_lines(&now).join("\n");
        assert!(info_lines.contains("Name:         Red Room"));
        assert!(info_lines.contains("Description:  DescLink"));
        assert!(!info_lines.contains('\x1b'));
        assert!(!info_lines.contains('\r'));
        assert!(!info_lines.contains('\u{009B}'));

        let devices: Vec<catmos_core::unified_client::RegisteredDeviceInfo> =
            vec![serde_json::from_value(serde_json::json!({
                "device_id": "dev\x1b[31m99",
                "device_name": "\x1b]52;c;cHduZWQ=\x07Laptop\u{202E}",
                "signature_public_key": vec![0x11u8; 32],
                "key_id": "kid-test",
                "auth_generation": 1,
                "status": "pending_approval",
                "created_at": "2026-12-14T00:00:00Z",
                "last_active_at": null,
                "dormant_at": null,
                "labyrinth_device_key_hex": null,
                "is_current_device": false,
                "unrecognized": false
            }))
            .unwrap()];
        let dev_lines = format_device_list_lines("did:plc:self", &devices, false).join("\n");
        assert!(dev_lines.contains("Laptop [pending_approval]"));
        assert!(dev_lines.contains("dev99"));
        assert!(!dev_lines.contains('\x1b'));
        assert!(!dev_lines.contains('\u{202E}'));

        let qr_lines = format_qr_link_prompt_lines(
            Some("\x1b[31mNewMac\x1b[0m\u{202E}"),
            Some("https://evil.test/\x1b]8;;x\x07app\x1b]8;;\x07"),
            "jkt\x1b[2J123",
            Some(&devices[0]),
        )
        .join("\n");
        assert!(qr_lines.contains("  Device label: NewMac"));
        assert!(qr_lines.contains("  Client ID:    https://evil.test/app"));
        assert!(qr_lines.contains("  Session bind: jkt123"));
        assert!(qr_lines.contains("  Target device: dev99 (Laptop, status=pending_approval)"));
        assert!(!qr_lines.contains('\x1b'));
        assert!(!qr_lines.contains('\u{202E}'));
    }

    #[test]
    fn cli_messages_flushes_before_returning_a_read_position() {
        struct ClosedPipe;
        impl std::io::Write for ClosedPipe {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        let mut msg: catmos_core::types::Message = serde_json::from_value(serde_json::json!({
            "id": "m1", "convo_id": "c1", "sender_did": "did:plc:alice",
            "content": "Unknown", "epoch": 1, "seq": 9, "created_at": "2026-12-14T00:00:00Z"
        }))
        .unwrap();
        msg.content = MessageContent::Text("hello".to_string());
        let messages = [msg];
        let handles = std::collections::HashMap::new();
        let mut output = std::io::BufWriter::new(Vec::new());
        let viewed = write_message_history(&mut output, &messages, "did:plc:me", &handles).unwrap();
        assert_eq!(viewed, Some(9));
        assert!(std::str::from_utf8(output.get_ref())
            .unwrap()
            .contains("hello"));
        let failure = write_message_history(&mut ClosedPipe, &messages, "did:plc:me", &handles);
        assert_eq!(failure.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
        assert_eq!(
            write_message_history(&mut output, &[], "did:plc:me", &handles).unwrap(),
            None
        );
    }

    #[test]
    fn cli_messages_only_shows_join_marker_for_local_decryption_failure() {
        let handles = std::collections::HashMap::new();
        let make_msg = |id: &str, sender: &str, content: MessageContent, seq: u64| {
            let mut msg: catmos_core::types::Message = serde_json::from_value(serde_json::json!({
                "id": id,
                "convo_id": "c1",
                "sender_did": sender,
                "content": "Unknown",
                "epoch": 1,
                "seq": seq,
                "created_at": "2026-12-14T00:00:00Z"
            }))
            .unwrap();
            msg.content = content;
            msg
        };

        // A System message containing "Decryption failed" must NOT trigger the join divider.
        let spoofed = vec![
            make_msg(
                "m1",
                "did:plc:mallory",
                MessageContent::System("Decryption failed".to_string()),
                1,
            ),
            make_msg(
                "m2",
                "did:plc:alice",
                MessageContent::Text("\x1b[31mHello\x1b[0m\nLine2\rSpoof".to_string()),
                2,
            ),
        ];
        let lines = format_message_history_lines(&spoofed, "did:plc:me", &handles);
        assert!(
            !lines
                .iter()
                .any(|l| l.contains("You joined this conversation")),
            "spoofed System message must not emit join divider: {lines:?}"
        );
        assert!(lines.iter().any(|l| l.contains("Hello\nLine2Spoof")));
        assert!(lines
            .iter()
            .all(|l| !l.contains('\x1b') && !l.contains('\r')));

        // Genuine LocalDecryptionFailure emits the join divider once before the first readable message.
        let genuine = vec![
            make_msg(
                "g1",
                "did:plc:alice",
                MessageContent::LocalDecryptionFailure,
                1,
            ),
            make_msg(
                "g2",
                "did:plc:alice",
                MessageContent::LocalDecryptionFailure,
                2,
            ),
            make_msg(
                "g3",
                "did:plc:alice",
                MessageContent::Text("Welcome!".to_string()),
                3,
            ),
        ];
        let genuine_lines = format_message_history_lines(&genuine, "did:plc:me", &handles);
        assert_eq!(
            genuine_lines
                .iter()
                .filter(|l| l.contains("You joined this conversation"))
                .count(),
            1
        );
        assert!(genuine_lines[0].contains("You joined this conversation"));
        assert!(genuine_lines[1].contains("Welcome!"));
    }
}
