pub mod app;
pub mod event;
pub mod keybinds;
pub mod widgets;

use std::io;
use std::sync::Arc;

use crossterm::event::KeyEventKind;
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};

use catmos_core::auth::restore_saved_auth;
use catmos_core::chat::service::ChatService;
use catmos_core::mls::context::MlsManager;
use catmos_core::storage::aliases::AliasStore;
use catmos_core::storage::config::Config;
use catmos_core::storage::db::Database;

use app::{App, Screen};
use event::{AppEvent, EventLoop};
use keybinds::{map_key, Action};

/// Run the interactive TUI.
pub async fn run() -> anyhow::Result<()> {
    // ── 1. Load config ─────────────────────────────────────────────────
    let config = Config::load()?;

    let did = config
        .default_account
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("No account configured. Run `catmos login` first."))?
        .to_string();

    // ── 2. Open DB and load auth ───────────────────────────────────────
    let account_dir = Config::account_data_dir(&did)?;
    let db_path = account_dir.join("catmos.db");
    let db_key = catmos_core::mls::context::get_or_create_db_key(&did)?;
    let db = Arc::new(Database::open(&db_path, &db_key).await?);

    let restored = restore_saved_auth(&db, &did)
        .await?
        .ok_or_else(|| anyhow::anyhow!("No saved session found. Run `catmos login` first."))?;
    info!("Restored validated session for {did}");
    let auth = restored.auth;
    let token_session = restored.token_session;

    // ── 3. Initialize MLS ──────────────────────────────────────────────
    let mls_dir = Config::data_dir()?.join("mls");
    let mls = Arc::new(MlsManager::new(&mls_dir, &did)?);

    // Install the per-DID content-root key for the field-level encryption
    // layer. Same key file as the main binary (`{config_dir}/mls-content-
    // root/{sha256(did)}.key`), so opening the TUI and the CLI back-to-back
    // sees the same HMAC chain seed and decrypts each other's writes.
    let content_root_key =
        catmos_core::storage::keys::load_or_create_content_root_key(&Config::config_dir()?, &did)?;
    mls.context()
        .set_content_root_key(content_root_key.clone())?;
    db.set_content_root_key(content_root_key);

    // ── 4. Create ChatService ──────────────────────────────────────────
    let resolved_pds = match &auth {
        catmos_core::auth::AuthMethod::AppPassword { pds_url, .. } => pds_url.clone(),
        catmos_core::auth::AuthMethod::OAuth { nest_url, .. } => nest_url.clone(),
    };
    let home_ds_did = std::env::var("CATMOS_MLS_DS_DID")
        .unwrap_or_else(|_| "did:web:chat.catbird.blue".to_string());
    let home_ds_endpoint =
        std::env::var("CATMOS_MLS_DS_URL").unwrap_or_else(|_| config.server.mls_url.clone());
    let data_dir = Config::data_dir()?;

    let aliases = Arc::new(RwLock::new(AliasStore::load()?));
    let service = Arc::new(ChatService::new(
        auth,
        token_session,
        mls.clone(),
        db.clone(),
        config.clone(),
        aliases,
    ));

    // ── 4a. Unified CatbirdMlsClient setup (ctl #2: off by default until opted in)
    let mls_opted_in = catmos_core::CliUnifiedMlsClient::is_opted_in(&data_dir, &did);
    if mls_opted_in {
        match catmos_core::CliUnifiedMlsClient::open_desktop(
            data_dir,
            &did,
            home_ds_did,
            home_ds_endpoint,
            resolved_pds,
        ) {
            Ok(unified) => {
                service.set_unified_client(Arc::new(unified)).await;
                info!("Attached unified CatbirdMlsClient for {did}");
            }
            Err(e) => error!("Failed to open unified CatbirdMlsClient: {e}"),
        }
    } else {
        info!("Chat/Spaces disabled by default (ctl #2); skipping unsolicited MLS registration");
    }

    // ── 5. Initial sync ────────────────────────────────────────────────
    let mut app = App::new(
        Arc::clone(&service),
        config.ui.sidebar_visible,
        config.ui.member_panel_visible,
    );

    if mls_opted_in {
        info!("Fetching conversations...");
        match service.fetch_conversations().await {
            Ok(convos) => {
                app.conversations = convos;
                app.set_status(format!("ready · {} conversations", app.conversations.len()));
                app.handle_cache = service.handle_cache().await;

                if let Some(convo) = app.active_conversation() {
                    let convo_id = convo.conversation_id.clone();
                    if let Ok(cached) = service.load_local_messages(&convo_id, 50).await {
                        if !cached.is_empty() {
                            app.messages = cached;
                        }
                    }
                }

                // Pre-fetch messages for ALL conversations in background (populates SQLCipher cache).
                let convo_ids: Vec<String> = app
                    .conversations
                    .iter()
                    .map(|c| c.conversation_id.clone())
                    .collect();
                for cid in convo_ids {
                    let svc = Arc::clone(&service);
                    tokio::spawn(async move {
                        if let Err(e) = svc.fetch_messages(&cid, 50).await {
                            debug!("Pre-fetch failed for {}: {e}", &cid[..12.min(cid.len())]);
                        }
                    });
                }
            }
            Err(e) => {
                error!("Failed to fetch conversations: {e}");
                app.set_status(format!("list unavailable: {e}"));
            }
        }
    } else {
        app.set_status(
            "Chat/Spaces disabled — run `catmos labyrinth enable` to enroll".to_string(),
        );
    }

    // ── 6. Set up terminal ─────────────────────────────────────────────
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    // ── 7. Event loop ──────────────────────────────────────────────────
    let (mut events, event_tx) = EventLoop::new(250);

    // ── 7a. Start WebSocket subscription ──────────────────────────────
    // Call subscribe() on the current task, then hand only the receiver
    // to the spawned task.
    match service.subscribe().await {
        Ok(mut ws_rx) => {
            let ws_tx = event_tx.clone();
            tokio::spawn(async move {
                info!("WebSocket subscription active");
                while let Some(ws_event) = ws_rx.recv().await {
                    match ws_event {
                        catmos_core::chat::WsEvent::Message {
                            convo_id,
                            plaintext,
                            sender_did,
                            message_id,
                            epoch,
                            seq,
                        } => {
                            let content = parse_ws_plaintext(&plaintext);
                            let msg = catmos_core::types::Message {
                                id: message_id,
                                convo_id,
                                sender_did,
                                content,
                                epoch,
                                seq,
                                created_at: chrono::Utc::now(),
                            };
                            if ws_tx.send(AppEvent::ChatMessage(msg)).is_err() {
                                break;
                            }
                        }
                        catmos_core::chat::WsEvent::EpochAdvanced {
                            convo_id,
                            new_epoch,
                        } => {
                            info!(
                                "WS epoch advanced: convo={} epoch={new_epoch}",
                                &convo_id[..12.min(convo_id.len())]
                            );
                            if ws_tx
                                .send(AppEvent::EpochAdvanced {
                                    convo_id,
                                    new_epoch,
                                })
                                .is_err()
                            {
                                break;
                            }
                        }
                        catmos_core::chat::WsEvent::Error(e) => {
                            error!("WebSocket error: {e}");
                            let _ = ws_tx.send(AppEvent::Error(e));
                        }
                        catmos_core::chat::WsEvent::Reconnecting => {
                            info!("WebSocket reconnecting...");
                        }
                        catmos_core::chat::WsEvent::TreeChanged {
                            convo_id,
                            confirmation_tag: _,
                            epoch,
                        } => {
                            // Forward to TUI for silent repair.
                            // The convert_event already compared tags and logged.
                            info!(
                                "WS treeChanged: convo={} epoch={epoch}",
                                &convo_id[..12.min(convo_id.len())]
                            );
                            let _ = ws_tx.send(AppEvent::TreeDiverged { convo_id });
                        }
                        catmos_core::chat::WsEvent::GroupReset {
                            convo_id,
                            new_group_id,
                            reset_generation,
                            ..
                        } => {
                            info!(
                                "WS group reset: convo={} new_group={} gen={reset_generation}",
                                &convo_id[..12.min(convo_id.len())],
                                &new_group_id[..12.min(new_group_id.len())]
                            );
                            if ws_tx
                                .send(AppEvent::GroupReset {
                                    convo_id,
                                    new_group_id,
                                    reset_generation,
                                })
                                .is_err()
                            {
                                break;
                            }
                        }
                        catmos_core::chat::WsEvent::ResetRequested {
                            convo_id,
                            crypto_session_id,
                            generation,
                            trigger,
                            request_event_id,
                            expected_new_mls_group_id,
                        } => {
                            info!(
                                phase_2_5_path = "request_only",
                                "WS reset requested: convo={} crypto_session={} gen={generation} trigger={trigger}",
                                &convo_id[..12.min(convo_id.len())],
                                &crypto_session_id[..12.min(crypto_session_id.len())]
                            );
                            if ws_tx
                                .send(AppEvent::ResetRequested {
                                    convo_id,
                                    crypto_session_id,
                                    generation,
                                    trigger,
                                    request_event_id,
                                    expected_new_mls_group_id,
                                })
                                .is_err()
                            {
                                break;
                            }
                        }
                        _ => {
                            // Typing, MemberJoined, MemberLeft,
                            // Reaction — future enhancements
                        }
                    }
                }
            });
        }
        Err(e) => {
            error!("Failed to start WebSocket subscription: {e}");
            // Non-fatal: TUI still works without live updates
        }
    }

    // ── 7b. Background sync loop — 5s interval (spec section 6.1) ────────
    // Includes a circuit breaker: after SYNC_CIRCUIT_BREAKER_THRESHOLD
    // consecutive failures, applies exponential cooldown before retrying.
    let _sync_handle = {
        let svc = Arc::clone(&service);
        let tx = event_tx.clone();
        tokio::spawn(async move {
            const SYNC_CIRCUIT_BREAKER_THRESHOLD: u32 = 5;
            let mut consecutive_failures: u32 = 0;
            let mut circuit_open_until: Option<std::time::Instant> = None;

            loop {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;

                // Circuit breaker: skip sync while in cooldown
                if let Some(until) = circuit_open_until {
                    if std::time::Instant::now() < until {
                        continue;
                    }
                    // Cooldown elapsed — reset and try once
                    info!("Sync circuit breaker: cooldown elapsed, retrying");
                    circuit_open_until = None;
                    consecutive_failures = 0;
                }

                match svc.fetch_conversations().await {
                    Ok(convos) => {
                        consecutive_failures = 0;
                        circuit_open_until = None;
                        let _ = tx.send(AppEvent::ConvoListUpdated(convos));
                    }
                    Err(e) => {
                        consecutive_failures += 1;
                        debug!(
                            "Background sync error (consecutive: {consecutive_failures}): {e:?}"
                        );

                        if consecutive_failures >= SYNC_CIRCUIT_BREAKER_THRESHOLD {
                            // Exponential cooldown: min(30 * 2^(failures-1), 300) seconds
                            let exponent = consecutive_failures.saturating_sub(1);
                            let cooldown_secs = std::cmp::min(
                                30u64.saturating_mul(2u64.saturating_pow(exponent)),
                                300,
                            );
                            warn!(
                                "Sync circuit breaker: {consecutive_failures} consecutive failures, \
                                 cooling down for {cooldown_secs}s"
                            );
                            circuit_open_until = Some(
                                std::time::Instant::now()
                                    + std::time::Duration::from_secs(cooldown_secs),
                            );
                        }
                    }
                }
            }
        })
    };

    let result = main_loop(&mut terminal, &mut app, &mut events, event_tx).await;

    // ── 8. Restore terminal ────────────────────────────────────────────
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    result
}

/// The main draw-handle loop.
async fn main_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
    events: &mut EventLoop,
    event_tx: tokio::sync::mpsc::UnboundedSender<AppEvent>,
) -> anyhow::Result<()> {
    loop {
        // Draw
        terminal.draw(|frame| {
            widgets::render(frame, app);
        })?;

        // Handle events
        if let Some(event) = events.next().await {
            dispatch_app_event(app, event, &event_tx).await;
        }

        if app.should_quit {
            return Ok(());
        }
    }
}

pub(crate) async fn dispatch_app_event(
    app: &mut App,
    event: AppEvent,
    event_tx: &tokio::sync::mpsc::UnboundedSender<AppEvent>,
) {
    match event {
        AppEvent::Key(key) => {
            // Only handle key press events (not release/repeat)
            if key.kind != KeyEventKind::Press {
                return;
            }

            match app.screen {
                Screen::Chat => handle_chat_key(app, key, event_tx).await,
                Screen::CommandPalette => {
                    // Command palette is a future enhancement
                    if map_key(key) == Action::Cancel {
                        app.screen = Screen::Chat;
                    }
                }
                Screen::NewConvo => {
                    // New convo screen is a future enhancement
                    if map_key(key) == Action::Cancel {
                        app.screen = Screen::Chat;
                    }
                }
            }
        }
        AppEvent::Tick => {
            // Nothing to do on tick for now (future: refresh, animate)
        }
        AppEvent::ChatMessage(msg) => {
            // Persist to SQLCipher so it survives conversation switches
            if let Err(e) = app.service.db.store_message(&msg).await {
                error!("Failed to store WS message {}: {e}", msg.id);
            }
            // Append to in-memory list if it belongs to the active conversation
            let active_id = app.active_conversation().map(|c| c.conversation_id.clone());
            if active_id.as_deref() == Some(msg.convo_id.as_str()) {
                let seq = msg.seq;
                let cid = msg.convo_id.clone();
                app.messages.push(msg);
                if seq > 0 {
                    if let Err(e) = app.service.advance_read_state(&cid, seq).await {
                        warn!("Failed to advance readState for {cid} to {seq}: {e}");
                    }
                }
            }
        }
        AppEvent::EpochAdvanced {
            convo_id,
            new_epoch,
        } => {
            info!(
                "Epoch advanced for {} to {new_epoch}",
                &convo_id[..12.min(convo_id.len())]
            );
            let matches_active = convo_id.is_empty()
                || app
                    .active_conversation()
                    .is_some_and(|c| c.conversation_id == convo_id || c.group_id == convo_id);
            if matches_active {
                reload_messages(app).await;
            }
            let svc = Arc::clone(&app.service);
            let tx = event_tx.clone();
            tokio::spawn(async move {
                if let Ok(convos) = svc.fetch_conversations().await {
                    let _ = tx.send(AppEvent::ConvoListUpdated(convos));
                }
            });
        }
        AppEvent::ConvoListUpdated(convos) => {
            let prev_selected_id = app.active_conversation().map(|c| c.conversation_id.clone());
            app.set_status(format!("list refreshed · {} conversations", convos.len()));
            app.conversations = convos;
            if let Some(selected_id) = prev_selected_id {
                if let Some(idx) = app
                    .conversations
                    .iter()
                    .position(|c| c.conversation_id == selected_id)
                {
                    app.active_convo = idx;
                } else if !app.conversations.is_empty() {
                    app.active_convo = app.active_convo.min(app.conversations.len() - 1);
                } else {
                    app.active_convo = 0;
                    app.messages.clear();
                }
            }
            if app.active_conversation().is_some() {
                reload_messages(app).await;
            }
        }
        AppEvent::GroupReset {
            convo_id,
            new_group_id,
            reset_generation,
        } => {
            let label = &convo_id[..12.min(convo_id.len())];
            info!(
                "Group reset for {} to {} (gen {}) — persisting RESET_PENDING",
                label,
                &new_group_id[..12.min(new_group_id.len())],
                reset_generation
            );
            let svc = Arc::clone(&app.service);
            let cid = convo_id.clone();
            let new_gid = new_group_id.clone();
            tokio::spawn(async move {
                svc.handle_group_reset_event(&cid, &new_gid, reset_generation)
                    .await;
            });
            app.set_status("recovery pending · waiting for canonical reset flow");
        }
        AppEvent::ResetRequested {
            convo_id,
            crypto_session_id,
            generation,
            trigger,
            request_event_id,
            expected_new_mls_group_id,
        } => {
            let label = &convo_id[..12.min(convo_id.len())];
            info!(
                phase_2_5_path = "request_only",
                "Reset requested for {} (gen {}, trigger {}) — persisting RESET_PENDING",
                label,
                generation,
                trigger
            );
            let svc = Arc::clone(&app.service);
            let cid = convo_id.clone();
            let csid = crypto_session_id.clone();
            let trig = trigger.clone();
            let req_id = request_event_id.clone();
            let exp = expected_new_mls_group_id.clone();
            tokio::spawn(async move {
                svc.handle_reset_requested_event(
                    &cid,
                    &csid,
                    generation,
                    &trig,
                    &req_id,
                    exp.as_deref(),
                )
                .await;
            });
            app.set_status("recovery requested · waiting for server transition");
        }
        AppEvent::TreeDiverged { convo_id } => {
            let label = &convo_id[..12.min(convo_id.len())];
            warn!("Tree diverged for {label} — flagging NEEDS_REJOIN (deferred recovery)");
            let svc = Arc::clone(&app.service);
            let cid = convo_id.clone();
            tokio::spawn(async move {
                svc.flag_needs_rejoin(&cid).await;
            });
        }
        AppEvent::MessageSent(msg) => {
            app.set_status(format!("sent · seq {}", msg.seq));
            let active_id = app.active_conversation().map(|c| c.conversation_id.clone());
            if active_id.as_deref() == Some(msg.convo_id.as_str()) {
                let seq = msg.seq;
                let cid = msg.convo_id.clone();
                app.messages.push(msg);
                app.scroll_offset = 0;
                if seq > 0 {
                    if let Err(e) = app.service.advance_read_state(&cid, seq).await {
                        warn!("Failed to advance readState for {cid} to {seq}: {e}");
                    }
                }
            }
        }
        AppEvent::SendFailed(e) => {
            error!("Send failed: {e}");
            app.set_status(format!("send paused: {e}"));
        }
        AppEvent::SyncCompleted => {
            // No-op: background sync now sends ConvoListUpdated directly
        }
        AppEvent::Error(e) => {
            error!("Event error: {e}");
            app.set_status(e);
        }
    }
}

/// Handle a key event in the Chat screen.
async fn handle_chat_key(
    app: &mut App,
    key: crossterm::event::KeyEvent,
    event_tx: &tokio::sync::mpsc::UnboundedSender<AppEvent>,
) {
    let action = map_key(key);

    match action {
        Action::Quit => app.should_quit = true,
        Action::ToggleSidebar => app.sidebar_visible = !app.sidebar_visible,
        Action::ToggleMembers => app.member_panel_visible = !app.member_panel_visible,
        Action::NewConvo => app.screen = Screen::NewConvo,
        Action::JoinConvo => {
            // Future: open join dialog
        }
        Action::CommandPalette => app.screen = Screen::CommandPalette,
        Action::NextConvo => {
            app.next_conversation();
            reload_messages(app).await;
        }
        Action::PrevConvo => {
            app.prev_conversation();
            reload_messages(app).await;
        }
        Action::SendMessage => {
            let text = app.take_input();
            if !text.is_empty() {
                if let Some(convo) = app.active_conversation() {
                    let convo_id = convo.conversation_id.clone();
                    app.set_status("sending · encrypting message");
                    let svc = Arc::clone(&app.service);
                    let tx = event_tx.clone();
                    tokio::spawn(async move {
                        match svc.send_message(&convo_id, &text).await {
                            Ok(msg) => {
                                let _ = tx.send(AppEvent::MessageSent(msg));
                            }
                            Err(e) => {
                                let _ = tx.send(AppEvent::SendFailed(format!("{e}")));
                            }
                        }
                    });
                }
            }
        }
        Action::ScrollUp => {
            let max = app.messages.len().saturating_sub(1);
            app.scroll_offset = (app.scroll_offset + 5).min(max);
        }
        Action::ScrollDown => {
            app.scroll_offset = app.scroll_offset.saturating_sub(5);
        }
        Action::Cancel => {
            // Clear input or reset scroll
            if !app.input.is_empty() {
                app.input.clear();
                app.cursor_pos = 0;
            } else {
                app.scroll_offset = 0;
            }
        }
        Action::TypeChar(c) => app.insert_char(c),
        Action::Backspace => app.delete_char_before(),
        Action::Delete => app.delete_char_at(),
        Action::CursorLeft => app.cursor_left(),
        Action::CursorRight => app.cursor_right(),
        Action::CursorHome => app.cursor_pos = 0,
        Action::CursorEnd => app.cursor_pos = app.input.len(),
        Action::None => {}
    }
}

/// Reload messages for the currently active conversation.
///
/// Loads from local SQLCipher (instant). Server data was pre-fetched at startup
/// and stays current via WebSocket events.
async fn reload_messages(app: &mut App) {
    if let Some(convo) = app.active_conversation() {
        let convo_id = convo.conversation_id.clone();
        match app.service.load_local_messages(&convo_id, 50).await {
            Ok(msgs) => {
                let max_seq =
                    catmos_core::chat::service::ChatService::max_viewed_message_seq(&msgs);
                app.set_status(format!("read · {} messages", msgs.len()));
                app.messages = msgs;
                if let Some(seq) = max_seq {
                    if let Err(e) = app.service.advance_read_state(&convo_id, seq).await {
                        warn!("Failed to advance readState for {convo_id} to {seq}: {e}");
                    }
                }
            }
            Err(e) => {
                error!("Failed to load messages from local DB: {e}");
                app.set_status(format!("read unavailable: {e}"));
            }
        }
    }
}

/// Parse a WebSocket plaintext JSON payload into a `MessageContent`.
fn parse_ws_plaintext(plaintext: &str) -> catmos_core::types::MessageContent {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(plaintext) {
        // iOS uses "messageType", legacy uses "type"
        let msg_type = v
            .get("messageType")
            .or_else(|| v.get("type"))
            .and_then(|t| t.as_str());
        match msg_type {
            Some("text") => {
                let text = v
                    .get("text")
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .to_string();
                catmos_core::types::MessageContent::Text(text)
            }
            Some("reaction") => {
                let target = v
                    .get("targetMessageId")
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .to_string();
                let emoji = v
                    .get("emoji")
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .to_string();
                let action = match v.get("action").and_then(|a| a.as_str()) {
                    Some("remove") => catmos_core::types::ReactionAction::Remove,
                    _ => catmos_core::types::ReactionAction::Add,
                };
                catmos_core::types::MessageContent::Reaction {
                    target_message_id: target,
                    emoji,
                    action,
                }
            }
            Some("system") => {
                let text = v
                    .get("text")
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .to_string();
                catmos_core::types::MessageContent::System(text)
            }
            _ => catmos_core::types::MessageContent::Unknown,
        }
    } else {
        catmos_core::types::MessageContent::Text(plaintext.to_string())
    }
}

#[cfg(test)]
mod tui_event_tests {
    use super::*;
    use catmos_core::auth::AuthMethod;
    use catmos_core::chat::service::ChatService;
    use catmos_core::mls::MlsManager;
    use catmos_core::storage::aliases::AliasStore;
    use catmos_core::storage::config::Config;
    use catmos_core::storage::db::Database;
    use catmos_core::types::{Conversation, Message, MessageContent};
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::sync::RwLock;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn sample_convo(id: &str) -> Conversation {
        Conversation {
            conversation_id: id.to_string(),
            group_id: format!("grp-{id}"),
            name: Some(format!("Convo {id}")),
            description: None,
            creator: "did:plc:z72i7hdynmk6r22z27h6tvur".to_string(),
            epoch: 1,
            cipher_suite: "MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519".to_string(),
            members: Vec::new(),
            created_at: chrono::Utc::now(),
            last_message_at: None,
            unread_count: 0,
            alias: None,
            metadata_version: None,
            metadata_blob_locator: None,
            avatar_blob_locator: None,
            avatar_bytes: None,
            avatar_content_type: None,
        }
    }

    #[tokio::test]
    async fn convo_list_updated_and_epoch_advanced_reload_active_messages_and_advance_read_state() {
        std::env::set_var("CATMOS_TEST_KEYCHAIN_FALLBACK", "1");
        let suffix = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("catmos-tui-test-{}-{suffix}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("mkdir test root");

        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let db = Arc::new(
            Database::open(
                &root.join("tui-test.db"),
                "test-sqlcipher-key-0123456789abcdef",
            )
            .await
            .expect("open db"),
        );
        let service = Arc::new(ChatService::new(
            AuthMethod::OAuth {
                did: did.to_string(),
                nest_url: "http://127.0.0.1:9".to_string(),
                session_cookie: "mock-session".to_string(),
            },
            None,
            Arc::new(MlsManager::new(&root.join("mls"), did).expect("open mls")),
            Arc::clone(&db),
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        ));

        let advances = Arc::new(std::sync::Mutex::new(Vec::<(String, u64)>::new()));
        let advances_ref = Arc::clone(&advances);
        service
            .set_read_state_override_for_testing(Some(Arc::new(move |cid, seq| {
                advances_ref.lock().unwrap().push((cid.to_string(), seq));
                Ok(catmos_core::MailboxReadStateRecord {
                    conversation_id: cid.to_string(),
                    read_through_seq: seq,
                    updated_at: "2026-11-14T10:00:00Z".to_string(),
                })
            })))
            .await;

        let c1 = sample_convo("convo-alpha");
        let c2 = sample_convo("convo-beta");
        db.store_conversation(&c1).await.expect("store c1");
        db.store_conversation(&c2).await.expect("store c2");

        let mut app = App::new(Arc::clone(&service), true, false);
        app.conversations = vec![c1.clone(), c2.clone()];
        app.select_conversation(1); // Select convo-beta
        assert_eq!(
            app.active_conversation()
                .map(|c| c.conversation_id.as_str()),
            Some("convo-beta")
        );

        // Seed an incoming message at seq=12 in SQLCipher for convo-beta.
        let m12 = Message {
            id: "msg-12".to_string(),
            convo_id: "convo-beta".to_string(),
            sender_did: Some("did:plc:bob456".to_string()),
            content: MessageContent::Text("hello from ConvoListUpdated".to_string()),
            epoch: 2,
            seq: 12,
            created_at: chrono::Utc::now(),
        };
        db.store_message(&m12).await.expect("store m12");

        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();

        // ConvoListUpdated reorders convo-beta to index 0; App must preserve selection,
        // reload convo-beta messages, and advance OwnerMailbox readState to seq=12.
        dispatch_app_event(
            &mut app,
            AppEvent::ConvoListUpdated(vec![c2.clone(), c1.clone()]),
            &tx,
        )
        .await;
        assert_eq!(app.active_convo, 0);
        assert_eq!(app.messages.len(), 1);
        assert_eq!(app.messages[0].id, "msg-12");
        assert_eq!(
            advances.lock().unwrap().as_slice(),
            &[("convo-beta".to_string(), 12)]
        );

        // Seed a newer message at seq=19 and fire EpochAdvanced for convo-beta:
        // active thread must immediately reload and advance readState to 19.
        let m19 = Message {
            id: "msg-19".to_string(),
            convo_id: "convo-beta".to_string(),
            sender_did: Some("did:plc:bob456".to_string()),
            content: MessageContent::Text("hello from EpochAdvanced".to_string()),
            epoch: 3,
            seq: 19,
            created_at: chrono::Utc::now(),
        };
        db.store_message(&m19).await.expect("store m19");

        dispatch_app_event(
            &mut app,
            AppEvent::EpochAdvanced {
                convo_id: "convo-beta".to_string(),
                new_epoch: 19,
            },
            &tx,
        )
        .await;
        assert_eq!(app.messages.len(), 2);
        assert!(app.messages.iter().any(|m| m.id == "msg-19"));
        assert_eq!(
            advances.lock().unwrap().as_slice(),
            &[
                ("convo-beta".to_string(), 12),
                ("convo-beta".to_string(), 19),
            ]
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
