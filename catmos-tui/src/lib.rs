#![forbid(unsafe_code)]

pub mod app;
pub mod event;
pub mod keybinds;
pub mod mentions;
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
use catmos_core::storage::aliases::AliasStore;
use catmos_core::storage::config::Config;
use catmos_core::storage::db::Database;

use app::{short_prefix, App, Screen};
use event::{AppEvent, EventLoop};
use keybinds::{map_key, map_key_with_mentions, Action};

/// Periodic fallback `getConversations` sync interval (seconds).
///
/// `mls-ds` enforces an 8-snapshots-per-15-minutes rate limit on `getConversations`,
/// while `subscribeEvents` delivers sub-second real-time messages and membership changes.
/// Polling every 120s (~7.5/15m) stays safely within quota while still healing any
/// missed state if the WebSocket stream is temporarily degraded.
pub(crate) const FALLBACK_SYNC_INTERVAL_SECS: u64 = 120;

/// Uptime threshold (seconds) after which the TUI WebSocket supervisor resets
/// its exponential retry counter.
pub(crate) const WS_SUPERVISOR_STABLE_SECS: u64 = 60;

/// Compute bounded exponential reconnect backoff (`2s, 4s, 8s, 16s, 30s, ...`)
/// for the TUI WebSocket subscription supervisor.
pub(crate) fn compute_ws_supervisor_backoff_secs(attempt: u32) -> u64 {
    let clamped = attempt.clamp(1, 5);
    std::cmp::min(2u64.saturating_pow(clamped), 30)
}

fn forward_ws_event(
    ws_event: catmos_core::chat::WsEvent,
    ws_tx: &tokio::sync::mpsc::UnboundedSender<AppEvent>,
) -> bool {
    match ws_event {
        catmos_core::chat::WsEvent::Message { convo_id, .. } => {
            ws_tx.send(AppEvent::ChatMessage { convo_id }).is_ok()
        }
        catmos_core::chat::WsEvent::EpochAdvanced {
            convo_id,
            new_epoch,
        } => {
            info!(
                "WS epoch advanced: convo={} epoch={new_epoch}",
                short_prefix(&convo_id, 12)
            );
            ws_tx
                .send(AppEvent::EpochAdvanced {
                    convo_id,
                    new_epoch,
                })
                .is_ok()
        }
        catmos_core::chat::WsEvent::Error(e) => {
            error!("WebSocket error: {e}");
            let _ = ws_tx.send(AppEvent::Error(e));
            !ws_tx.is_closed()
        }
        catmos_core::chat::WsEvent::Reconnecting => {
            info!("WebSocket reconnecting...");
            !ws_tx.is_closed()
        }
        catmos_core::chat::WsEvent::TreeChanged {
            convo_id,
            confirmation_tag: _,
            epoch,
        } => {
            info!(
                "WS treeChanged: convo={} epoch={epoch}",
                short_prefix(&convo_id, 12)
            );
            let _ = ws_tx.send(AppEvent::TreeDiverged { convo_id });
            !ws_tx.is_closed()
        }
        catmos_core::chat::WsEvent::GroupReset {
            convo_id,
            new_group_id,
            reset_generation,
            ..
        } => {
            info!(
                "WS group reset: convo={} new_group={} gen={reset_generation}",
                short_prefix(&convo_id, 12),
                short_prefix(&new_group_id, 12)
            );
            ws_tx
                .send(AppEvent::GroupReset {
                    convo_id,
                    new_group_id,
                    reset_generation,
                })
                .is_ok()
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
                short_prefix(&convo_id, 12),
                short_prefix(&crypto_session_id, 12)
            );
            ws_tx
                .send(AppEvent::ResetRequested {
                    convo_id,
                    crypto_session_id,
                    generation,
                    trigger,
                    request_event_id,
                    expected_new_mls_group_id,
                })
                .is_ok()
        }
        _ => !ws_tx.is_closed(),
    }
}

/// Supervise the WebSocket subscription stream for the lifetime of the TUI,
/// retrying with bounded exponential backoff if `subscribe` initially fails
/// or if the underlying subscription channel closes unexpectedly.
pub(crate) async fn supervise_websocket_stream<S, SF>(
    subscribe: S,
    ws_tx: tokio::sync::mpsc::UnboundedSender<AppEvent>,
) where
    S: FnMut() -> SF,
    SF: std::future::Future<
        Output = catmos_core::error::Result<
            tokio::sync::mpsc::UnboundedReceiver<catmos_core::chat::WsEvent>,
        >,
    >,
{
    supervise_websocket_stream_with_backoff(subscribe, ws_tx, |attempt| {
        std::time::Duration::from_secs(compute_ws_supervisor_backoff_secs(attempt))
    })
    .await;
}

pub(crate) async fn supervise_websocket_stream_with_backoff<S, SF, B>(
    mut subscribe: S,
    ws_tx: tokio::sync::mpsc::UnboundedSender<AppEvent>,
    mut backoff_for_attempt: B,
) where
    S: FnMut() -> SF,
    SF: std::future::Future<
        Output = catmos_core::error::Result<
            tokio::sync::mpsc::UnboundedReceiver<catmos_core::chat::WsEvent>,
        >,
    >,
    B: FnMut(u32) -> std::time::Duration,
{
    let mut attempt: u32 = 0;
    loop {
        if ws_tx.is_closed() {
            return;
        }
        match subscribe().await {
            Ok(mut ws_rx) => {
                info!("WebSocket subscription active");
                let started_at = tokio::time::Instant::now();
                loop {
                    tokio::select! {
                        () = ws_tx.closed() => return,
                        maybe_event = ws_rx.recv() => {
                            match maybe_event {
                                Some(ws_event) => {
                                    if !forward_ws_event(ws_event, &ws_tx) {
                                        return;
                                    }
                                }
                                None => {
                                    warn!("WebSocket subscription channel ended; restarting supervisor");
                                    break;
                                }
                            }
                        }
                    }
                }
                if started_at.elapsed() >= std::time::Duration::from_secs(WS_SUPERVISOR_STABLE_SECS)
                {
                    attempt = 0;
                }
            }
            Err(e) => {
                if ws_tx.is_closed() {
                    return;
                }
                warn!("Failed to start WebSocket subscription: {e}");
            }
        }

        attempt = attempt.saturating_add(1);
        let backoff = backoff_for_attempt(attempt);
        info!(
            "TUI WebSocket supervisor retrying in {:?} (attempt {attempt})",
            backoff
        );
        tokio::select! {
            () = ws_tx.closed() => return,
            () = tokio::time::sleep(backoff) => {}
        }
    }
}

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

    // ── 4. Create ChatService ──────────────────────────────────────────
    let resolved_pds = auth.pds_endpoint().to_owned();
    let home_ds_did = std::env::var("CATMOS_MLS_DS_DID")
        .unwrap_or_else(|_| "did:web:chat.catbird.blue".to_string());
    let home_ds_endpoint =
        std::env::var("CATMOS_MLS_DS_URL").unwrap_or_else(|_| config.server.mls_url.clone());
    let data_dir = Config::native_storage_root()?;

    let aliases = Arc::new(RwLock::new(AliasStore::load()?));
    let service = Arc::new(ChatService::new(
        auth,
        token_session,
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
                app.replace_conversations(convos);
                app.set_status(format!("ready · {} conversations", app.conversations.len()));
                app.handle_cache = service.handle_cache().await;
            }
            Err(e) => {
                error!("Failed to fetch conversations: {e}");
                app.set_status(format!("list unavailable: {e}"));
            }
        }
        // P0 S4: hydrate initial device inventory & local pending_approval state so
        // persistent top-level security banners appear immediately at startup.
        let local_pending = service.is_device_pending_approval().await.unwrap_or(false);
        match service.list_registered_devices().await {
            Ok(devices) => app.update_device_inventory(devices, local_pending),
            Err(e) => {
                warn!("Initial list_registered_devices failed: {e}");
                app.local_device_pending_approval = local_pending;
            }
        }
    } else {
        app.set_status(
            "Chat/Spaces disabled — run `catmos partridge enable` to enroll".to_string(),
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

    // ── 7a0. Forward CatbirdMlsClient PlatformChangeEvent alerts (P0 S4) ─
    {
        let mut platform_rx = service.subscribe_platform_events();
        let tx = event_tx.clone();
        tokio::spawn(async move {
            loop {
                match platform_rx.recv().await {
                    Ok(ev) => {
                        if tx.send(AppEvent::PlatformChange(ev)).is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    // ── 7a. Start supervised WebSocket subscription ────────────────────
    // Retries with bounded exponential backoff if initial subscribe() fails
    // (e.g. unified client temporarily unavailable) or if the receiver closes.
    if mls_opted_in {
        let ws_service = Arc::clone(&service);
        let ws_tx = event_tx.clone();
        tokio::spawn(async move {
            supervise_websocket_stream(
                move || {
                    let svc = Arc::clone(&ws_service);
                    async move { svc.subscribe().await }
                },
                ws_tx,
            )
            .await;
        });
    } else {
        info!("Live updates are off (Chat/Spaces not opted in)");
    }

    // ── 7b. Background fallback sync loop — 120s interval ────────────────
    // Real-time WebSocket frames hydrate local SQLCipher immediately; this loop
    // stays safely under mls-ds's 8/15m getConversations quota while healing
    // any missed state with a circuit breaker on consecutive failures.
    let _sync_handle = {
        let svc = Arc::clone(&service);
        let tx = event_tx.clone();
        tokio::spawn(async move {
            const SYNC_CIRCUIT_BREAKER_THRESHOLD: u32 = 5;
            let mut consecutive_failures: u32 = 0;
            let mut circuit_open_until: Option<std::time::Instant> = None;

            loop {
                tokio::time::sleep(std::time::Duration::from_secs(FALLBACK_SYNC_INTERVAL_SECS))
                    .await;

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
                        if let Ok(devices) = svc.list_registered_devices().await {
                            let local_pending =
                                svc.is_device_pending_approval().await.unwrap_or(false);
                            let _ = tx.send(AppEvent::DevicesUpdated {
                                devices,
                                local_pending,
                            });
                        }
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

    if app.active_conversation().is_some() {
        app.request_message_load(&event_tx, false);
    }

    let result = main_loop(&mut terminal, &mut app, &mut events, event_tx).await;

    // ── 8. Restore terminal ────────────────────────────────────────────
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    result
}

/// The main draw-handle loop.
async fn main_loop<B: ratatui::backend::Backend>(
    terminal: &mut Terminal<B>,
    app: &mut App,
    events: &mut EventLoop,
    event_tx: tokio::sync::mpsc::UnboundedSender<AppEvent>,
) -> anyhow::Result<()>
where
    B::Error: Send + Sync + 'static,
{
    let mut dirty = true;
    loop {
        if dirty {
            terminal.draw(|frame| {
                widgets::render(frame, app);
            })?;
            dirty = false;
        }

        // Handle events
        match events.next().await {
            Some(event) => {
                if dispatch_app_event(app, event, &event_tx) {
                    dirty = true;
                }
            }
            None => return Ok(()),
        }

        if app.should_quit {
            return Ok(());
        }
    }
}

/// Dispatch a single `AppEvent` synchronously against in-memory `App` state.
///
/// Returns `true` if visible UI state changed and requires a redraw.
/// Never awaits SQLCipher queries or HTTP requests.
pub(crate) fn dispatch_app_event(
    app: &mut App,
    event: AppEvent,
    event_tx: &tokio::sync::mpsc::UnboundedSender<AppEvent>,
) -> bool {
    match event {
        AppEvent::Key(key) => {
            // Only handle key press events (not release/repeat)
            if key.kind != KeyEventKind::Press {
                return false;
            }

            match app.screen {
                Screen::Chat => handle_chat_key(app, key, event_tx),
                Screen::CommandPalette => match map_key(key) {
                    Action::Quit => {
                        app.should_quit = true;
                        true
                    }
                    Action::Cancel | Action::SendMessage | Action::CommandPalette => {
                        app.screen = Screen::Chat;
                        true
                    }
                    _ => false,
                },
                Screen::NewConvo => match map_key(key) {
                    Action::Quit => {
                        app.should_quit = true;
                        true
                    }
                    Action::Cancel | Action::SendMessage | Action::NewConvo | Action::JoinConvo => {
                        app.screen = Screen::Chat;
                        true
                    }
                    _ => false,
                },
            }
        }
        AppEvent::Tick => {
            // An independent CLI process can apply an erasure while network sync
            // is suspended. Run a throttled background SQLCipher check without
            // forcing a redraw on idle ticks.
            if app.active_conversation().is_some()
                && app.last_local_check.elapsed() >= app.local_refresh_interval
            {
                app.request_message_load(event_tx, false);
            }
            false
        }
        AppEvent::Resize => true,
        AppEvent::MessagesLoaded {
            convo_id,
            generation,
            advance_read_state,
            result,
        } => {
            let is_current = generation == app.message_load_generation
                && app
                    .active_conversation()
                    .is_some_and(|c| c.conversation_id == convo_id);
            if !is_current {
                debug!(
                    "Discarding stale MessagesLoaded for {} (gen {}, current {})",
                    short_prefix(&convo_id, 12),
                    generation,
                    app.message_load_generation
                );
                return false;
            }
            app.in_flight_message_load = None;
            app.last_local_check = std::time::Instant::now();
            let should_advance = advance_read_state
                || app.pending_read_state_convo.as_deref() == Some(convo_id.as_str());
            app.pending_read_state_convo = None;
            match result {
                Ok(msgs) => {
                    let changed = app.messages != msgs;
                    if should_advance {
                        let max_seq =
                            catmos_core::chat::service::ChatService::max_viewed_message_seq(&msgs);
                        let status = format!("read · {} messages", msgs.len());
                        let status_changed = app.status != status;
                        app.set_status(status);
                        app.messages = msgs;
                        if let Some(seq) = max_seq {
                            app.enqueue_read_state(convo_id, seq);
                        }
                        changed || status_changed
                    } else if changed {
                        app.messages = msgs;
                        true
                    } else {
                        false
                    }
                }
                Err(e) => {
                    if should_advance {
                        app.messages.clear();
                        error!("Failed to load messages from local DB: {e}");
                        app.set_status(format!("read unavailable: {e}"));
                        true
                    } else if !app.messages.is_empty() {
                        app.messages.clear();
                        true
                    } else {
                        false
                    }
                }
            }
        }
        AppEvent::ChatMessage { convo_id } => {
            let is_active = app
                .active_conversation()
                .is_some_and(|c| c.conversation_id == convo_id || c.group_id == convo_id);
            if is_active {
                app.request_message_load(event_tx, true);
            } else {
                let svc = Arc::clone(&app.service);
                let tx = event_tx.clone();
                tokio::spawn(async move {
                    if let Ok(convos) = svc.load_local_conversations().await {
                        let _ = tx.send(AppEvent::ConvoListUpdated(convos));
                    }
                });
            }
            false
        }
        AppEvent::EpochAdvanced {
            convo_id,
            new_epoch,
        } => {
            info!(
                "Epoch advanced for {} to {new_epoch}",
                short_prefix(&convo_id, 12)
            );
            let matches_active = convo_id.is_empty()
                || app
                    .active_conversation()
                    .is_some_and(|c| c.conversation_id == convo_id || c.group_id == convo_id);
            if matches_active {
                app.request_message_load(event_tx, true);
            }
            let svc = Arc::clone(&app.service);
            let tx = event_tx.clone();
            tokio::spawn(async move {
                if let Ok(convos) = svc.load_local_conversations().await {
                    let _ = tx.send(AppEvent::ConvoListUpdated(convos));
                }
            });
            false
        }
        AppEvent::ConvoListUpdated(convos) => {
            app.set_status(format!("list refreshed · {} conversations", convos.len()));
            app.replace_conversations(convos);
            if app.active_conversation().is_some() {
                app.request_message_load(event_tx, true);
            }
            true
        }
        AppEvent::GroupReset {
            convo_id,
            new_group_id,
            reset_generation,
        } => {
            let label = short_prefix(&convo_id, 12);
            info!(
                "Group reset for {} to {} (gen {}) — persisting RESET_PENDING",
                label,
                short_prefix(&new_group_id, 12),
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
            true
        }
        AppEvent::ResetRequested {
            convo_id,
            crypto_session_id,
            generation,
            trigger,
            request_event_id,
            expected_new_mls_group_id,
        } => {
            let label = short_prefix(&convo_id, 12);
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
            true
        }
        AppEvent::TreeDiverged { convo_id } => {
            let label = short_prefix(&convo_id, 12);
            warn!("Tree diverged for {label} — flagging NEEDS_REJOIN (deferred recovery)");
            let svc = Arc::clone(&app.service);
            let cid = convo_id.clone();
            tokio::spawn(async move {
                svc.flag_needs_rejoin(&cid).await;
            });
            false
        }
        AppEvent::MessageSent { convo_id, seq } => {
            if app
                .active_conversation()
                .is_some_and(|c| c.conversation_id == convo_id || c.group_id == convo_id)
            {
                app.scroll_offset = 0;
                app.request_message_load(event_tx, true);
            }
            app.set_status(format!("sent · seq {seq}"));
            true
        }
        AppEvent::SendFailed(e) => {
            error!("Send failed: {e}");
            app.set_status(format!("send paused: {e}"));
            true
        }
        AppEvent::SyncCompleted => {
            // No-op: background sync now sends ConvoListUpdated directly
            false
        }
        AppEvent::PlatformChange(platform_event) => {
            let needs_device_refresh = matches!(
                platform_event,
                catmos_core::unified_client::PlatformChangeEvent::UnrecognizedOwnDeviceDetected { .. }
                    | catmos_core::unified_client::PlatformChangeEvent::UnexpectedOwnLeafAdded { .. }
            );
            app.apply_platform_change_event(platform_event);
            if needs_device_refresh {
                let svc = Arc::clone(&app.service);
                let tx = event_tx.clone();
                tokio::spawn(async move {
                    if let Ok(devices) = svc.list_registered_devices().await {
                        let local_pending = svc.is_device_pending_approval().await.unwrap_or(false);
                        let _ = tx.send(AppEvent::DevicesUpdated {
                            devices,
                            local_pending,
                        });
                    }
                });
            }
            true
        }
        AppEvent::DevicesUpdated {
            devices,
            local_pending,
        } => {
            app.update_device_inventory(devices, local_pending);
            true
        }
        AppEvent::PeerRepinProposed(proposal) => {
            app.set_status(format!(
                "peer re-pin proposed for {} (safety: {})",
                app.display_name(&proposal.did),
                proposal.safety_number
            ));
            app.pending_repin_proposal = Some(proposal);
            true
        }
        AppEvent::Error(e) => {
            error!("Event error: {e}");
            app.set_status(e);
            true
        }
    }
}

/// Handle a key event in the Chat screen. Returns `true` if UI state became dirty.
fn handle_chat_key(
    app: &mut App,
    key: crossterm::event::KeyEvent,
    event_tx: &tokio::sync::mpsc::UnboundedSender<AppEvent>,
) -> bool {
    let action = map_key_with_mentions(key, app.is_mention_popup_open());

    match action {
        Action::Quit => app.should_quit = true,
        Action::RestoreUnassignedDraft => app.restore_unassigned(),
        Action::ToggleSidebar => app.sidebar_visible = !app.sidebar_visible,
        Action::ToggleMembers => app.member_panel_visible = !app.member_panel_visible,
        Action::NewConvo | Action::JoinConvo => app.screen = Screen::NewConvo,
        Action::CommandPalette => app.screen = Screen::CommandPalette,
        Action::ApprovePendingDevice => {
            if let Some(target_id) = app
                .security_banner()
                .and_then(|b| b.first_approvable_device_id)
            {
                app.set_status(format!("approving sibling device {target_id}..."));
                let svc = Arc::clone(&app.service);
                let tx = event_tx.clone();
                tokio::spawn(async move {
                    match svc.approve_device_unified(&target_id).await {
                        Ok(()) => {
                            if let Ok(devices) = svc.list_registered_devices().await {
                                let local_pending =
                                    svc.is_device_pending_approval().await.unwrap_or(false);
                                let _ = tx.send(AppEvent::DevicesUpdated {
                                    devices,
                                    local_pending,
                                });
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(AppEvent::Error(format!("approve failed: {e}")));
                        }
                    }
                });
            }
        }
        Action::RevokeAlertDevice => {
            if let Some(target_id) = app
                .security_banner()
                .and_then(|b| b.first_revocable_device_id)
            {
                app.set_status(format!("revoking unrecognized device {target_id}..."));
                let svc = Arc::clone(&app.service);
                let tx = event_tx.clone();
                tokio::spawn(async move {
                    match svc.revoke_device_unified(&target_id).await {
                        Ok(_) => {
                            if let Ok(devices) = svc.list_registered_devices().await {
                                let local_pending =
                                    svc.is_device_pending_approval().await.unwrap_or(false);
                                let _ = tx.send(AppEvent::DevicesUpdated {
                                    devices,
                                    local_pending,
                                });
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(AppEvent::Error(format!("revoke failed: {e}")));
                        }
                    }
                });
            }
        }
        Action::InspectPeerRepin => {
            if let Some(peer_did) = app.active_repin_candidate_did() {
                app.set_status(format!("fetching re-pin proposal for {peer_did}..."));
                let svc = Arc::clone(&app.service);
                let tx = event_tx.clone();
                tokio::spawn(async move {
                    match svc.propose_peer_repin(&peer_did).await {
                        Ok(proposal) => {
                            let _ = tx.send(AppEvent::PeerRepinProposed(proposal));
                        }
                        Err(e) => {
                            let _ = tx.send(AppEvent::Error(format!("peer re-pin failed: {e}")));
                        }
                    }
                });
            }
        }
        Action::NextConvo => {
            app.next_conversation();
            app.request_message_load(event_tx, true);
        }
        Action::PrevConvo => {
            app.prev_conversation();
            app.request_message_load(event_tx, true);
        }
        Action::SendMessage => {
            if app.input.trim().is_empty() {
                if !app.input.is_empty() {
                    app.clear_input();
                    return true;
                }
                return false;
            }
            let Some(convo) = app.active_conversation() else {
                app.set_status("no active conversation — press ^N for create/join commands");
                return true;
            };
            let convo_id = convo.conversation_id.clone();
            let text = app.take_input();
            app.set_status("sending · encrypting message");
            let svc = Arc::clone(&app.service);
            let tx = event_tx.clone();
            tokio::spawn(async move {
                let accepted = tx.clone();
                let sent = svc.send_message_confirming(&convo_id, &text, move |msg| {
                    let _ = accepted.send(AppEvent::MessageSent {
                        convo_id: msg.convo_id.clone(),
                        seq: msg.seq,
                    });
                });
                match sent.await {
                    Ok(sent) => {
                        if let Some(error) = sent.backup_error {
                            let _ = tx.send(AppEvent::Error(format!(
                                "sent · encrypted backup not finished: {error}"
                            )));
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(AppEvent::SendFailed(format!("{e}")));
                    }
                }
            });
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
                app.clear_input();
            } else {
                app.scroll_offset = 0;
            }
        }
        Action::TypeChar(c) => app.insert_char(c),
        Action::Backspace => app.delete_char_before(),
        Action::Delete => app.delete_char_at(),
        Action::CursorLeft => app.cursor_left(),
        Action::CursorRight => app.cursor_right(),
        Action::CursorHome => app.cursor_home(),
        Action::CursorEnd => app.cursor_end(),
        Action::MentionPrev => app.mention_select_prev(),
        Action::MentionNext => app.mention_select_next(),
        Action::MentionAccept => {
            app.accept_mention();
        }
        Action::MentionDismiss => app.dismiss_mentions(),
        Action::None => return false,
    }
    true
}

#[cfg(test)]
mod tui_event_tests {
    use super::*;
    use catmos_core::auth::AuthMethod;
    use catmos_core::chat::service::ChatService;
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
            cipher_suite: "MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519".to_string(),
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

    fn screen_text(app: &App) -> String {
        let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(140, 38)).unwrap();
        terminal.draw(|frame| widgets::render(frame, app)).unwrap();
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }

    async fn drain_next_messages_loaded(
        app: &mut App,
        tx: &tokio::sync::mpsc::UnboundedSender<AppEvent>,
        rx: &mut tokio::sync::mpsc::UnboundedReceiver<AppEvent>,
    ) -> bool {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let event = tokio::time::timeout(remaining, rx.recv())
                .await
                .expect("timed out waiting for MessagesLoaded")
                .expect("event channel closed");
            let is_current_loaded = matches!(
                &event,
                AppEvent::MessagesLoaded { generation, .. }
                    if *generation == app.message_load_generation
            );
            let dirty = dispatch_app_event(app, event, tx);
            if is_current_loaded {
                return dirty;
            }
        }
    }

    async fn drain_epoch_advanced_completions(
        app: &mut App,
        tx: &tokio::sync::mpsc::UnboundedSender<AppEvent>,
        rx: &mut tokio::sync::mpsc::UnboundedReceiver<AppEvent>,
    ) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut saw_convo_list = false;
        let mut loaded_after_convo_list = false;
        while !(saw_convo_list && loaded_after_convo_list) {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let event = tokio::time::timeout(remaining, rx.recv())
                .await
                .expect("timed out waiting for EpochAdvanced completions")
                .expect("event channel closed");
            match &event {
                AppEvent::ConvoListUpdated(_) => {
                    saw_convo_list = true;
                    loaded_after_convo_list = false;
                }
                AppEvent::MessagesLoaded { generation, .. }
                    if *generation == app.message_load_generation =>
                {
                    loaded_after_convo_list = true;
                }
                _ => {}
            }
            dispatch_app_event(app, event, tx);
            if saw_convo_list && app.in_flight_message_load.is_none() {
                loaded_after_convo_list = true;
            }
        }
    }

    async fn wait_for_advances(
        advances: &Arc<std::sync::Mutex<Vec<(String, u64)>>>,
        expected: &[(String, u64)],
    ) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if advances.lock().unwrap().as_slice() == expected {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for advances {:?}, got {:?}",
                expected,
                advances.lock().unwrap().as_slice()
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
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

        let (client, native) =
            catmos_core::CliUnifiedMlsClient::open_local_fixture(&root.join("native"), did)
                .expect("open native fixture");
        service.set_unified_client(Arc::new(client)).await;
        native
            .write_tx(|tx| {
                tx.upsert_conversation(&catbird_mls::storage::ConversationRow {
                    conversation_id: c2.conversation_id.clone(),
                    group_id: vec![2],
                    epoch: 2,
                    generation: 0,
                    last_seq: 0,
                    sequencer_did: "did:web:localhost".into(),
                    title: None,
                    space_uri: None,
                    unread_count: 0,
                    updated_at_ms: 1,
                })
            })
            .unwrap();
        let insert = |msg: &Message| {
            let MessageContent::Text(text) = &msg.content else {
                panic!("expected text")
            };
            native
                .write_tx(|tx| {
                    tx.insert_message(&catbird_mls::storage::MessageRow {
                        message_id: msg.id.clone(),
                        conversation_id: msg.convo_id.clone(),
                        group_id: vec![2],
                        epoch: msg.epoch as i64,
                        seq: msg.seq as i64,
                        sender_did: msg.sender_did.clone().unwrap(),
                        sender_device_id: "fixture-device".into(),
                        plaintext_json: serde_json::json!({"text":text,"messageType":"text"})
                            .to_string(),
                        created_at_ms: msg.created_at.timestamp_millis(),
                        is_own: false,
                    })
                })
                .unwrap();
        };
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
        insert(&m12);
        db.store_message(&m12)
            .await
            .expect("pre-upgrade secondary copy");

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();

        // ConvoListUpdated reorders convo-beta to index 0; App must preserve selection,
        // asynchronously reload convo-beta messages, and advance OwnerMailbox readState to seq=12.
        dispatch_app_event(
            &mut app,
            AppEvent::ConvoListUpdated(vec![c2.clone(), c1.clone()]),
            &tx,
        );
        assert_eq!(app.active_convo, 0);
        drain_next_messages_loaded(&mut app, &tx, &mut rx).await;
        assert_eq!(app.messages.len(), 1);
        assert_eq!(app.messages[0].id, "msg-12");
        wait_for_advances(&advances, &[("convo-beta".to_string(), 12)]).await;

        // Seed a newer message at seq=19 and fire EpochAdvanced for convo-beta:
        // active thread must reload asynchronously and advance readState to 19.
        let m19 = Message {
            id: "msg-19".to_string(),
            convo_id: "convo-beta".to_string(),
            sender_did: Some("did:plc:other".to_string()),
            content: MessageContent::Text("hello from EpochAdvanced".to_string()),
            epoch: 3,
            seq: 19,
            created_at: chrono::Utc::now(),
        };
        insert(&m19);

        dispatch_app_event(
            &mut app,
            AppEvent::EpochAdvanced {
                convo_id: "convo-beta".to_string(),
                new_epoch: 19,
            },
            &tx,
        );
        drain_epoch_advanced_completions(&mut app, &tx, &mut rx).await;
        assert_eq!(app.messages.len(), 2);
        assert!(app.messages.iter().any(|m| m.id == "msg-19"));
        wait_for_advances(
            &advances,
            &[
                ("convo-beta".to_string(), 12),
                ("convo-beta".to_string(), 19),
            ],
        )
        .await;

        assert!(screen_text(&app).contains("hello from ConvoListUpdated"));
        assert!(screen_text(&app).contains("hello from EpochAdvanced"));

        // Simulate the native storage commit after verified account erasure by an external CLI.
        assert_eq!(
            native
                .write_tx(
                    |tx| tx.purge_messages_from_sender(Some(&c2.conversation_id), "did:plc:bob456")
                )
                .unwrap(),
            1
        );
        let gen_before_tick = app.message_load_generation;
        // Idle Tick before local_refresh_interval must not trigger a reload, advance generation, or mark dirty.
        assert!(!dispatch_app_event(&mut app, AppEvent::Tick, &tx));
        assert_eq!(app.message_load_generation, gen_before_tick);
        assert!(app.in_flight_message_load.is_none());
        assert!(rx.try_recv().is_err());

        // Once the throttled interval elapses, idle Tick schedules a background refresh.
        app.last_local_check = std::time::Instant::now() - app.local_refresh_interval;
        assert!(!dispatch_app_event(&mut app, AppEvent::Tick, &tx));
        assert!(drain_next_messages_loaded(&mut app, &tx, &mut rx).await);
        assert_eq!(
            app.messages.iter().map(|row| &row.id).collect::<Vec<_>>(),
            vec![&m19.id]
        );
        assert!(!screen_text(&app).contains("hello from ConvoListUpdated"));
        assert!(screen_text(&app).contains("hello from EpochAdvanced"));
        let mut later = m12.clone();
        later.seq = 24;
        later.id = "msg-24".into();
        later.content = MessageContent::Text("after cutoff".into());
        insert(&later);
        for hint in [
            AppEvent::ChatMessage {
                convo_id: c2.conversation_id.clone(),
            },
            AppEvent::MessageSent {
                convo_id: c2.conversation_id.clone(),
                seq: 12,
            },
        ] {
            dispatch_app_event(&mut app, hint, &tx);
            drain_next_messages_loaded(&mut app, &tx, &mut rx).await;
            assert_eq!(
                app.messages.iter().map(|row| &row.id).collect::<Vec<_>>(),
                vec![&m19.id, &later.id]
            );
        }
        wait_for_advances(
            &advances,
            &[
                ("convo-beta".to_string(), 12),
                ("convo-beta".to_string(), 19),
                ("convo-beta".to_string(), 24),
            ],
        )
        .await;
        assert!(!screen_text(&app).contains("hello from ConvoListUpdated"));
        assert!(screen_text(&app).contains("after cutoff"));
        let unavailable = Arc::new(ChatService::new(
            AuthMethod::OAuth {
                did: did.to_owned(),
                nest_url: "http://127.0.0.1:9".into(),
                session_cookie: "fixture".into(),
            },
            None,
            db.clone(),
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        ));
        assert!(unavailable
            .load_local_messages(&c2.conversation_id, 50)
            .await
            .is_err());
        assert!(unavailable
            .fetch_messages(&c2.conversation_id, 50)
            .await
            .is_err());
        app.service = unavailable;
        app.request_message_load(&tx, true);
        drain_next_messages_loaded(&mut app, &tx, &mut rx).await;
        assert!(app.messages.is_empty());
        assert!(app.status.starts_with("read unavailable:"));
        assert!(!screen_text(&app).contains("after cutoff"));
        db.close().await;
        let _ = std::fs::remove_dir_all(&root);
    }

    fn make_registered_device(
        device_id: &str,
        status: &str,
        is_current_device: bool,
        unrecognized: bool,
    ) -> catmos_core::unified_client::RegisteredDeviceInfo {
        // Deserialize via serde_json so this fixture builds cleanly against both the pinned
        // sibling catbird-mls commit and newer #[serde(default)] RegisteredDeviceInfo fields.
        serde_json::from_value(serde_json::json!({
            "device_id": device_id,
            "device_name": format!("Device {device_id}"),
            "signature_public_key": vec![0x11u8; 32],
            "key_id": "kid-test",
            "auth_generation": 1,
            "status": status,
            "created_at": "2026-12-14T00:00:00Z",
            "last_active_at": null,
            "dormant_at": null,
            "labyrinth_device_key_hex": null,
            "is_current_device": is_current_device,
            "unrecognized": unrecognized,
        }))
        .expect("valid RegisteredDeviceInfo test fixture")
    }

    #[tokio::test]
    async fn persistent_security_alert_banner_is_non_dismissible_for_s4_device_states() {
        let suffix = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "catmos-tui-s4-banner-{}-{suffix}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let db = Arc::new(
            Database::open(
                &root.join("tui-s4.db"),
                "test-sqlcipher-key-0123456789abcdef",
            )
            .await
            .unwrap(),
        );
        let service = Arc::new(ChatService::new(
            AuthMethod::OAuth {
                did: did.to_string(),
                nest_url: "http://127.0.0.1:9".to_string(),
                session_cookie: "mock".to_string(),
            },
            None,
            Arc::clone(&db),
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        ));
        let mut app = App::new(service, true, false);
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();

        // Clean active inventory: no banner rendered.
        dispatch_app_event(
            &mut app,
            AppEvent::DevicesUpdated {
                devices: vec![make_registered_device("dev-self", "active", true, false)],
                local_pending: false,
            },
            &tx,
        );
        assert!(!app.has_security_banner());

        // 1. Local device pending_approval -> persistent banner.
        dispatch_app_event(
            &mut app,
            AppEvent::DevicesUpdated {
                devices: vec![make_registered_device(
                    "dev-self",
                    "pending_approval",
                    true,
                    false,
                )],
                local_pending: true,
            },
            &tx,
        );
        assert!(app.has_security_banner());
        let rendered = screen_text(&app);
        assert!(rendered.contains("PENDING APPROVAL"));
        assert!(rendered.contains("catmos device approve dev-self"));

        for screen in [Screen::CommandPalette, Screen::NewConvo] {
            app.screen = screen;
            let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(48, 14)).unwrap();
            terminal.draw(|frame| widgets::render(frame, &app)).unwrap();
            let text: String = terminal
                .backend()
                .buffer()
                .content
                .iter()
                .map(|c| c.symbol())
                .collect();
            assert!(text.contains("PENDING APPROVAL"));
            assert!(text.contains("catmos device approve dev-self"));
            assert!(text.contains("Esc or Enter to close"));
        }
        let compact = app.security_banner_for_width(29).unwrap();
        assert!(!compact.action_hint.contains("device approve"));
        assert!(compact.action_hint.contains("device list"));
        app.screen = Screen::Chat;
        // Pressing Esc (Action::Cancel) MUST NOT dismiss the persistent security banner.
        dispatch_app_event(
            &mut app,
            AppEvent::Key(crossterm::event::KeyEvent::new(
                crossterm::event::KeyCode::Esc,
                crossterm::event::KeyModifiers::NONE,
            )),
            &tx,
        );
        assert!(
            app.has_security_banner(),
            "security alert banner must be non-dismissible"
        );

        // 2. Unrecognized `pds_only` ghost sibling -> high-urgency revoke banner.
        dispatch_app_event(
            &mut app,
            AppEvent::DevicesUpdated {
                devices: vec![
                    make_registered_device("dev-self", "active", true, false),
                    make_registered_device("dev-ghost-pds", "pds_only", false, true),
                ],
                local_pending: false,
            },
            &tx,
        );
        let rendered_ghost = screen_text(&app);
        assert!(rendered_ghost.contains("PDS-only ghost device"));
        assert!(rendered_ghost.contains("catmos device remove dev-ghost-pds"));

        // 3. `ds_unavailable` warning banner when DS is down.
        dispatch_app_event(
            &mut app,
            AppEvent::DevicesUpdated {
                devices: vec![make_registered_device(
                    "dev-self",
                    "ds_unavailable",
                    true,
                    false,
                )],
                local_pending: false,
            },
            &tx,
        );
        let rendered_ds_down = screen_text(&app);
        assert!(rendered_ds_down.contains("Home delivery service unavailable"));

        // 4. Banner clears once the account inventory is clean again.
        dispatch_app_event(
            &mut app,
            AppEvent::DevicesUpdated {
                devices: vec![make_registered_device("dev-self", "active", true, false)],
                local_pending: false,
            },
            &tx,
        );
        assert!(!app.has_security_banner());

        db.close().await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn platform_change_events_render_inline_peer_leaf_key_change_and_own_leaf_alerts() {
        let suffix = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "catmos-tui-s4-events-{}-{suffix}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let peer_did = "did:plc:alicepeer1111111111111111";
        let db = Arc::new(
            Database::open(
                &root.join("tui-s4-ev.db"),
                "test-sqlcipher-key-0123456789abcdef",
            )
            .await
            .unwrap(),
        );
        let service = Arc::new(ChatService::new(
            AuthMethod::OAuth {
                did: did.to_string(),
                nest_url: "http://127.0.0.1:9".to_string(),
                session_cookie: "mock".to_string(),
            },
            None,
            Arc::clone(&db),
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        ));
        let mut app = App::new(service, true, false);
        app.handle_cache
            .insert(peer_did.to_string(), "alice.bsky.social".to_string());
        let mut convo = sample_convo("convo-s4");
        convo.members.push(catmos_core::types::Member {
            did: peer_did.to_string(),
            user_did: peer_did.to_string(),
            device_id: Some("peer-dev-1".to_string()),
            device_name: Some("Alice Phone".to_string()),
            is_admin: false,
            is_moderator: false,
            joined_at: chrono::Utc::now(),
        });
        app.conversations = vec![convo];
        app.select_conversation(0);

        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        use catmos_core::unified_client::PlatformChangeEvent;

        // 1. PeerDeviceAdded renders non-blocking inline notice inside the conversation.
        dispatch_app_event(
            &mut app,
            AppEvent::PlatformChange(PlatformChangeEvent::PeerDeviceAdded {
                conversation_id: "convo-s4".to_string(),
                peer_did: peer_did.to_string(),
                device_id: "peer-dev-new-99".to_string(),
            }),
            &tx,
        );
        let screen1 = screen_text(&app);
        assert!(screen1.contains("alice.bsky.social added a new device"));
        assert!(screen1.contains("peer-dev-new"));

        // 2. PeerIdentityKeyChanged renders inline safety-key change notice + repin prompt.
        dispatch_app_event(
            &mut app,
            AppEvent::PlatformChange(PlatformChangeEvent::PeerIdentityKeyChanged {
                peer_did: peer_did.to_string(),
            }),
            &tx,
        );
        let screen2 = screen_text(&app);
        assert!(screen2.contains("safety key changed"));
        assert!(screen2.contains("catmos partridge peer-repin"));

        // 3. UnrecognizedOwnDeviceDetected raises persistent top-level banner.
        dispatch_app_event(
            &mut app,
            AppEvent::PlatformChange(PlatformChangeEvent::UnrecognizedOwnDeviceDetected {
                device_id: "rogue-dev-witness".to_string(),
                status: "witness_only".to_string(),
            }),
            &tx,
        );
        assert!(app.has_security_banner());
        let screen3 = screen_text(&app);
        assert!(screen3.contains("witness split-view ghost device"));
        assert!(screen3.contains("rogue-dev-wi"));

        // 4. UnexpectedOwnLeafAdded surfaces BOTH top-level alert banner AND inline thread notice.
        dispatch_app_event(
            &mut app,
            AppEvent::PlatformChange(PlatformChangeEvent::UnexpectedOwnLeafAdded {
                conversation_id: "convo-s4".to_string(),
                device_id: "rogue-leaf-42".to_string(),
            }),
            &tx,
        );
        let screen4 = screen_text(&app);
        assert!(screen4.contains("Unexpected own MLS leaf"));
        assert!(screen4.contains("Unexpected own device leaf (rogue-leaf-4)"));

        db.close().await;
        let _ = std::fs::remove_dir_all(&root);
    }

    fn key_event(
        code: crossterm::event::KeyCode,
        modifiers: crossterm::event::KeyModifiers,
    ) -> AppEvent {
        AppEvent::Key(crossterm::event::KeyEvent::new(code, modifiers))
    }

    fn type_str(app: &mut App, text: &str, tx: &tokio::sync::mpsc::UnboundedSender<AppEvent>) {
        for ch in text.chars() {
            dispatch_app_event(
                app,
                key_event(
                    crossterm::event::KeyCode::Char(ch),
                    crossterm::event::KeyModifiers::NONE,
                ),
                tx,
            );
        }
    }

    fn member_with_did(user_did: &str) -> catmos_core::types::Member {
        catmos_core::types::Member {
            did: user_did.to_string(),
            user_did: user_did.to_string(),
            device_id: Some("dev-1".to_string()),
            device_name: None,
            is_admin: false,
            is_moderator: false,
            joined_at: chrono::Utc::now(),
        }
    }

    #[tokio::test]
    async fn mention_keybind_dispatch_and_popup_rendering_end_to_end() {
        use crossterm::event::{KeyCode, KeyModifiers};

        let suffix = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "catmos-tui-mentions-{}-{suffix}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let own_did = "did:plc:self00000000000000000000";
        let alice_did = "did:plc:alice1111111111111111111";
        let bob_did = "did:plc:bob222222222222222222222";
        let carol_did = "did:plc:carol3333333333333333333";
        let dave_did = "did:plc:dave44444444444444444444";
        let erin_did = "did:plc:erin55555555555555555555";
        let frank_did = "did:plc:frank6666666666666666666";
        let outsider_did = "did:plc:outsider9999999999999999";

        let db = Arc::new(
            Database::open(
                &root.join("tui-mentions.db"),
                "test-sqlcipher-key-0123456789abcdef",
            )
            .await
            .unwrap(),
        );
        // Point nest_url at an unreachable port: any accidental network call would fail/hang.
        let service = Arc::new(ChatService::new(
            AuthMethod::OAuth {
                did: own_did.to_string(),
                nest_url: "http://127.0.0.1:9".to_string(),
                session_cookie: "mock".to_string(),
            },
            None,
            Arc::clone(&db),
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        ));
        let mut app = App::new(service, true, false);
        app.set_status("idle");

        for (did, handle) in [
            (own_did, "self.bsky.social"),
            (alice_did, "alice.bsky.social"),
            (bob_did, "bob.bsky.social"),
            (carol_did, "carol.bsky.social"),
            (dave_did, "dave.bsky.social"),
            (erin_did, "erin.bsky.social"),
            (frank_did, "frank.bsky.social"),
            (outsider_did, "outsider.bsky.social"),
        ] {
            app.handle_cache.insert(did.to_string(), handle.to_string());
        }
        app.display_name_cache
            .insert(bob_did.to_string(), "Bobby Tables".to_string());

        let mut convo1 = sample_convo("convo-1");
        convo1.members = vec![
            member_with_did(own_did),
            member_with_did(alice_did),
            member_with_did(bob_did),
            member_with_did(carol_did),
            member_with_did(dave_did),
            member_with_did(erin_did),
            member_with_did(frank_did),
        ];
        let mut convo2 = sample_convo("convo-2");
        convo2.members = vec![member_with_did(own_did), member_with_did(outsider_did)];
        app.conversations = vec![convo1, convo2];
        app.select_conversation(0);

        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();

        // 1. Mid-email input MUST NOT open the popup.
        type_str(&mut app, "email a@b.com ", &tx);
        assert!(!app.is_mention_popup_open());

        // 2. Bare `@` opens popup with all 6 other local members (excluding self & convo2 outsider).
        type_str(&mut app, "@", &tx);
        assert!(app.is_mention_popup_open());
        assert_eq!(app.mentions.suggestions.len(), 6);
        assert!(app
            .mentions
            .suggestions
            .iter()
            .all(|c| c.did != own_did && c.did != outsider_did));

        // Popup renders flush directly above input, capped at 5 visible rows (shows 1/6 counter, hides 6th until scrolled).
        let middle_area = ratatui::layout::Rect::new(0, 1, 140, 34);
        let input_area = ratatui::layout::Rect::new(0, 35, 140, 3);
        let rect = widgets::mentions::popup_rect(&app, middle_area, input_area)
            .expect("popup rect while open");
        assert_eq!(rect.y + rect.height, input_area.y);
        assert_eq!(
            rect.height as usize,
            widgets::mentions::MAX_VISIBLE_SUGGESTIONS + 2
        );
        let rendered_open = screen_text(&app);
        assert!(rendered_open.contains("Mentions (1/6)"));
        assert!(rendered_open.contains("@alice.bsky.social"));
        assert!(rendered_open.contains("@erin.bsky.social"));
        assert!(!rendered_open.contains("@frank.bsky.social"));

        // 3. Down / Up / Ctrl+N / Ctrl+P cycle selection while popup is open; Ctrl+N does NOT open NewConvo.
        dispatch_app_event(&mut app, key_event(KeyCode::Down, KeyModifiers::NONE), &tx);
        assert_eq!(app.mentions.selected, 1); // bob
        dispatch_app_event(
            &mut app,
            key_event(KeyCode::Char('n'), KeyModifiers::CONTROL),
            &tx,
        );
        assert_eq!(app.screen, Screen::Chat);
        assert_eq!(app.mentions.selected, 2); // carol
        dispatch_app_event(
            &mut app,
            key_event(KeyCode::Char('p'), KeyModifiers::CONTROL),
            &tx,
        );
        assert_eq!(app.mentions.selected, 1); // bob
        dispatch_app_event(&mut app, key_event(KeyCode::Up, KeyModifiers::NONE), &tx);
        assert_eq!(app.mentions.selected, 0); // alice
                                              // Wrap around up -> last item (frank, index 5) scrolls popup window to show frank!
        dispatch_app_event(&mut app, key_event(KeyCode::Up, KeyModifiers::NONE), &tx);
        assert_eq!(app.mentions.selected, 5);
        let rendered_scrolled = screen_text(&app);
        assert!(rendered_scrolled.contains("Mentions (6/6)"));
        assert!(rendered_scrolled.contains("@frank.bsky.social"));

        // 4. Enter while open MUST accept mention and NOT send message.
        dispatch_app_event(&mut app, key_event(KeyCode::Enter, KeyModifiers::NONE), &tx);
        assert!(!app.is_mention_popup_open());
        assert_eq!(app.input, "email a@b.com @frank.bsky.social ");
        assert_eq!(app.cursor_pos, app.input.len());
        assert_eq!(
            app.status, "idle",
            "Enter must not send while popup is open"
        );

        // 5. Tab while open accepts mention and preserves trailing text, without switching conversations.
        app.clear_input();
        type_str(&mut app, "hi @bo, check this", &tx);
        // Move cursor back to right after "@bo" (before ", check this")
        let target_pos = app.input.find(',').unwrap();
        while app.cursor_pos > target_pos {
            dispatch_app_event(&mut app, key_event(KeyCode::Left, KeyModifiers::NONE), &tx);
        }
        assert!(app.is_mention_popup_open());
        assert_eq!(
            app.mentions.selected_candidate().map(|c| c.handle.as_str()),
            Some("bob.bsky.social")
        );
        dispatch_app_event(&mut app, key_event(KeyCode::Tab, KeyModifiers::NONE), &tx);
        assert!(!app.is_mention_popup_open());
        assert_eq!(
            app.active_convo, 0,
            "Tab must accept mention instead of switching convo"
        );
        assert_eq!(app.input, "hi @bob.bsky.social , check this");
        assert_eq!(&app.input[..app.cursor_pos], "hi @bob.bsky.social ");
        assert_eq!(&app.input[app.cursor_pos..], ", check this");

        // 6. Esc while open dismisses popup WITHOUT clearing input; second Esc (closed) clears input.
        app.clear_input();
        type_str(&mut app, "ping @al", &tx);
        assert!(app.is_mention_popup_open());
        dispatch_app_event(&mut app, key_event(KeyCode::Esc, KeyModifiers::NONE), &tx);
        assert!(!app.is_mention_popup_open());
        assert_eq!(app.input, "ping @al");
        // Continuing to type inside the same dismissed `@` token stays dismissed.
        type_str(&mut app, "i", &tx);
        assert!(!app.is_mention_popup_open());
        assert_eq!(app.input, "ping @ali");
        // Pressing Esc again while popup is closed performs normal Action::Cancel (clears input).
        dispatch_app_event(&mut app, key_event(KeyCode::Esc, KeyModifiers::NONE), &tx);
        assert!(app.input.is_empty());

        // 7. Closed popup keybinds: Tab switches convo; Enter sends message.
        dispatch_app_event(&mut app, key_event(KeyCode::Tab, KeyModifiers::NONE), &tx);
        assert_eq!(app.active_convo, 1);
        // In convo-2, bare `@` only shows convo-2's local member (outsider), never convo-1's.
        type_str(&mut app, "@", &tx);
        assert_eq!(app.mentions.suggestions.len(), 1);
        assert_eq!(app.mentions.suggestions[0].handle, "outsider.bsky.social");
        dispatch_app_event(&mut app, key_event(KeyCode::Esc, KeyModifiers::NONE), &tx);
        assert!(!app.is_mention_popup_open());
        // Enter while closed sends the message and clears input.
        dispatch_app_event(&mut app, key_event(KeyCode::Enter, KeyModifiers::NONE), &tx);
        assert!(app.input.is_empty());
        assert_eq!(app.status, "sending · encrypting message");

        db.close().await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn modals_draft_preservation_horizontal_scroll_and_status_severity_ux() {
        use crossterm::event::{KeyCode, KeyModifiers};

        let suffix = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "catmos-tui-ux-polish-{}-{suffix}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let db = Arc::new(
            Database::open(
                &root.join("tui-ux.db"),
                "test-sqlcipher-key-0123456789abcdef",
            )
            .await
            .unwrap(),
        );
        let service = Arc::new(ChatService::new(
            AuthMethod::OAuth {
                did: "did:plc:self00000000000000000000".to_string(),
                nest_url: "http://127.0.0.1:9".to_string(),
                session_cookie: "mock".to_string(),
            },
            None,
            Arc::clone(&db),
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        ));
        let mut app = App::new(service, true, true);
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();

        // 1. Empty state without active conversation preserves typed draft on Enter and reports error status.
        assert!(screen_text(&app).contains("No conversations"));
        assert!(screen_text(&app).contains("No conversation selected"));
        type_str(&mut app, "important unsent draft", &tx);
        dispatch_app_event(&mut app, key_event(KeyCode::Enter, KeyModifiers::NONE), &tx);
        assert_eq!(app.input, "important unsent draft");
        assert!(app.status.starts_with("no active conversation"));
        assert_eq!(
            widgets::status_bar::status_color(&app.status),
            ratatui::style::Color::LightRed
        );

        // 2. Ctrl+K opens Keyboard Shortcuts modal; Enter/Ctrl+K closes; Ctrl+N opens Group modal; Ctrl+Q quits from modal.
        let mut preview_convo = sample_convo("convo-team");
        preview_convo.name = Some("Catbird Core".to_string());
        preview_convo.unread_count = 3;
        let mut second_convo = sample_convo("convo-ops");
        second_convo.name = Some("MLS Ops".to_string());
        second_convo.unread_count = 5;
        app.replace_conversations(vec![preview_convo.clone(), second_convo.clone()]);
        assert!(
            app.input.is_empty(),
            "a newly discovered room must not inherit unaddressed text"
        );
        assert!(app.can_restore_unassigned());
        dispatch_app_event(
            &mut app,
            key_event(KeyCode::Char('d'), KeyModifiers::CONTROL),
            &tx,
        );
        assert_eq!(app.input, "important unsent draft");
        assert!(!app.can_restore_unassigned());

        // A tab switch, a refresh that reorders the list, a missing room and
        // a replacement group must never move a private draft to another room.
        app.cursor_left();
        let pos = app.cursor_pos;
        app.next_conversation();
        assert!(app.input.is_empty());
        type_str(&mut app, "other room", &tx);
        app.replace_conversations(vec![second_convo.clone(), preview_convo.clone()]);
        assert_eq!(app.input, "other room");
        app.next_conversation();
        assert_eq!(app.input, "important unsent draft");
        assert_eq!(app.cursor_pos, pos);
        app.replace_conversations(vec![second_convo.clone()]);
        assert_eq!(app.input, "other room");
        let mut reset = preview_convo.clone();
        reset.group_id = "new-generation".into();
        app.replace_conversations(vec![reset]);
        assert!(app.input.is_empty());
        app.replace_conversations(vec![preview_convo, second_convo]);
        assert_eq!(app.input, "important unsent draft");
        app.set_status("ready · 2 conversations");

        dispatch_app_event(
            &mut app,
            key_event(KeyCode::Char('k'), KeyModifiers::CONTROL),
            &tx,
        );
        assert_eq!(app.screen, Screen::CommandPalette);
        assert!(screen_text(&app).contains("Keyboard Shortcuts (Ctrl+K)"));
        if let Ok(html_path) = std::env::var("CATMOS_TUI_SCREENSHOT_HTML") {
            let mut snap = Terminal::new(ratatui::backend::TestBackend::new(112, 26)).unwrap();
            snap.draw(|frame| widgets::render(frame, &app)).unwrap();
            write_buffer_html(snap.backend().buffer(), std::path::Path::new(&html_path));
        }
        dispatch_app_event(&mut app, key_event(KeyCode::Enter, KeyModifiers::NONE), &tx);
        assert_eq!(app.screen, Screen::Chat);

        dispatch_app_event(
            &mut app,
            key_event(KeyCode::Char('n'), KeyModifiers::CONTROL),
            &tx,
        );
        assert_eq!(app.screen, Screen::NewConvo);
        assert!(screen_text(&app).contains("Create / Join Group (Ctrl+N)"));
        dispatch_app_event(
            &mut app,
            key_event(KeyCode::Char('q'), KeyModifiers::CONTROL),
            &tx,
        );
        assert!(
            app.should_quit,
            "Ctrl+Q must quit cleanly even from modal screen"
        );
        app.should_quit = false;
        app.screen = Screen::Chat;

        // 3. Narrow terminal horizontal scrolling keeps cursor inside input box and renders unread badge.
        let mut convo = sample_convo("convo-narrow");
        convo.name = Some("班会".repeat(20));
        convo.unread_count = 7;
        app.conversations = vec![convo];
        app.select_conversation(0);
        app.clear_input();
        type_str(
            &mut app,
            "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-TAIL",
            &tx,
        );
        let mut narrow = Terminal::new(ratatui::backend::TestBackend::new(48, 18)).unwrap();
        narrow.draw(|frame| widgets::render(frame, &app)).unwrap();
        let narrow_buf: String = narrow
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(narrow_buf.contains("(7)"), "sidebar must show unread count");
        assert!(
            narrow_buf.contains("-TAIL"),
            "long input must horizontally scroll to keep tail visible"
        );
        // Rightmost cell of status bar must carry DarkGray background despite multi-byte '·' separators.
        let right_cell = &narrow.backend().buffer()[(47, 0)];
        assert_eq!(right_cell.bg, ratatui::style::Color::DarkGray);

        db.close().await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn rapid_convo_switches_drop_stale_message_loads() {
        use crossterm::event::{KeyCode, KeyModifiers};
        std::env::set_var("CATMOS_TEST_KEYCHAIN_FALLBACK", "1");
        let suffix = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "catmos-tui-stale-loads-{}-{suffix}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("mkdir test root");

        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let db = Arc::new(
            Database::open(
                &root.join("tui-stale.db"),
                "test-sqlcipher-key-0123456789abcdef",
            )
            .await
            .expect("open db"),
        );
        let service = Arc::new(ChatService::new(
            AuthMethod::OAuth {
                did: did.to_string(),
                nest_url: "http://127.0.0.1:9".to_string(),
                session_cookie: "mock".to_string(),
            },
            None,
            Arc::clone(&db),
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        ));
        let (client, native) =
            catmos_core::CliUnifiedMlsClient::open_local_fixture(&root.join("native"), did)
                .expect("open native fixture");
        service.set_unified_client(Arc::new(client)).await;

        for (idx, cid) in ["convo-a", "convo-b", "convo-c"].iter().enumerate() {
            let gid = vec![(idx + 1) as u8];
            native
                .write_tx(|tx| {
                    tx.upsert_conversation(&catbird_mls::storage::ConversationRow {
                        conversation_id: (*cid).to_string(),
                        group_id: gid.clone(),
                        epoch: 1,
                        generation: 0,
                        last_seq: 0,
                        sequencer_did: "did:web:localhost".into(),
                        title: None,
                        space_uri: None,
                        unread_count: 0,
                        updated_at_ms: 1,
                    })?;
                    tx.insert_message(&catbird_mls::storage::MessageRow {
                        message_id: format!("msg-{cid}"),
                        conversation_id: (*cid).to_string(),
                        group_id: gid,
                        epoch: 1,
                        seq: (idx + 1) as i64,
                        sender_did: did.to_string(),
                        sender_device_id: "fixture-device".into(),
                        plaintext_json: serde_json::json!({"text": format!("body-{cid}"), "messageType": "text"}).to_string(),
                        created_at_ms: chrono::Utc::now().timestamp_millis(),
                        is_own: true,
                    })
                })
                .expect("seed convo");
        }

        let mut app = App::new(Arc::clone(&service), true, false);
        app.conversations = vec![
            sample_convo("convo-a"),
            sample_convo("convo-b"),
            sample_convo("convo-c"),
        ];
        app.select_conversation(0);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();

        // Rapid NextConvo -> NextConvo -> PrevConvo lands on convo-b immediately.
        dispatch_app_event(&mut app, key_event(KeyCode::Tab, KeyModifiers::NONE), &tx);
        let gen_b_first = app.message_load_generation;
        dispatch_app_event(&mut app, key_event(KeyCode::Tab, KeyModifiers::NONE), &tx);
        let gen_c = app.message_load_generation;
        dispatch_app_event(
            &mut app,
            key_event(KeyCode::BackTab, KeyModifiers::SHIFT),
            &tx,
        );
        assert_eq!(
            app.active_conversation()
                .map(|c| c.conversation_id.as_str()),
            Some("convo-b")
        );

        // Stale MessagesLoaded from convo-c (older generation) must be discarded.
        let stale_from_c = dispatch_app_event(
            &mut app,
            AppEvent::MessagesLoaded {
                convo_id: "convo-c".to_string(),
                generation: gen_c,
                advance_read_state: true,
                result: Ok(vec![Message {
                    id: "stale-c".to_string(),
                    convo_id: "convo-c".to_string(),
                    sender_did: Some(did.to_string()),
                    content: MessageContent::Text("stale from c".to_string()),
                    epoch: 1,
                    seq: 3,
                    created_at: chrono::Utc::now(),
                }]),
            },
            &tx,
        );
        assert!(!stale_from_c);
        assert!(app.messages.is_empty());

        // Stale MessagesLoaded from an older generation of the SAME convo-b must also be discarded.
        let stale_old_gen_b = dispatch_app_event(
            &mut app,
            AppEvent::MessagesLoaded {
                convo_id: "convo-b".to_string(),
                generation: gen_b_first,
                advance_read_state: true,
                result: Ok(vec![Message {
                    id: "stale-b".to_string(),
                    convo_id: "convo-b".to_string(),
                    sender_did: Some(did.to_string()),
                    content: MessageContent::Text("stale from old gen b".to_string()),
                    epoch: 1,
                    seq: 1,
                    created_at: chrono::Utc::now(),
                }]),
            },
            &tx,
        );
        assert!(!stale_old_gen_b);
        assert!(app.messages.is_empty());

        // Drain the real background loader until the newest convo-b generation applies.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while app.messages.is_empty() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for convo-b messages"
            );
            drain_next_messages_loaded(&mut app, &tx, &mut rx).await;
        }
        assert_eq!(app.messages.len(), 1);
        assert_eq!(app.messages[0].id, "msg-convo-b");

        db.close().await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn slow_advance_read_state_does_not_delay_keys_or_redraws() {
        use crossterm::event::{KeyCode, KeyModifiers};
        std::env::set_var("CATMOS_TEST_KEYCHAIN_FALLBACK", "1");
        let suffix = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "catmos-tui-slow-read-state-{}-{suffix}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("mkdir test root");

        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let db = Arc::new(
            Database::open(
                &root.join("tui-slow-rs.db"),
                "test-sqlcipher-key-0123456789abcdef",
            )
            .await
            .expect("open db"),
        );
        let service = Arc::new(ChatService::new(
            AuthMethod::OAuth {
                did: did.to_string(),
                nest_url: "http://127.0.0.1:9".to_string(),
                session_cookie: "mock".to_string(),
            },
            None,
            Arc::clone(&db),
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        ));

        let advances = Arc::new(std::sync::Mutex::new(Vec::<(String, u64)>::new()));
        let advances_ref = Arc::clone(&advances);
        service
            .set_read_state_override_for_testing(Some(Arc::new(move |cid, seq| {
                std::thread::sleep(std::time::Duration::from_millis(200));
                advances_ref.lock().unwrap().push((cid.to_string(), seq));
                Ok(catmos_core::MailboxReadStateRecord {
                    conversation_id: cid.to_string(),
                    read_through_seq: seq,
                    updated_at: "2026-11-14T10:00:00Z".to_string(),
                })
            })))
            .await;

        let mut app = App::new(Arc::clone(&service), true, false);
        app.conversations = vec![sample_convo("convo-slow")];
        app.select_conversation(0);
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();

        let started = std::time::Instant::now();
        // Apply a loaded message batch that triggers advance_read_state(seq=10).
        let gen = app.message_load_generation;
        dispatch_app_event(
            &mut app,
            AppEvent::MessagesLoaded {
                convo_id: "convo-slow".to_string(),
                generation: gen,
                advance_read_state: true,
                result: Ok(vec![Message {
                    id: "m10".to_string(),
                    convo_id: "convo-slow".to_string(),
                    sender_did: Some(did.to_string()),
                    content: MessageContent::Text("hello".to_string()),
                    epoch: 1,
                    seq: 10,
                    created_at: chrono::Utc::now(),
                }]),
            },
            &tx,
        );

        // Enqueue coalesced higher/lower sequences while the worker is busy.
        app.enqueue_read_state("convo-slow".to_string(), 14);
        app.enqueue_read_state("convo-slow".to_string(), 25);
        app.enqueue_read_state("convo-slow".to_string(), 18);

        // Immediately type and redraw — must not wait on the 200ms read-state sleep.
        type_str(&mut app, "fast typing", &tx);
        dispatch_app_event(
            &mut app,
            key_event(KeyCode::PageUp, KeyModifiers::NONE),
            &tx,
        );
        let rendered = screen_text(&app);
        let ui_elapsed = started.elapsed();

        assert!(
            ui_elapsed < std::time::Duration::from_millis(120),
            "slow advance_read_state blocked key handling/redraw for {ui_elapsed:?}"
        );
        assert_eq!(app.input, "fast typing");
        assert!(rendered.contains("fast typing"));

        // Background worker completes monotonically and coalesced 14/25/18 into 25.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let recorded = advances.lock().unwrap().clone();
            if recorded.last().map(|(_, seq)| *seq) == Some(25) {
                // Must be strictly increasing and never regress to 18.
                assert!(recorded.windows(2).all(|w| w[0].1 < w[1].1));
                assert!(!recorded.iter().any(|(_, seq)| *seq == 18));
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for coalesced read-state advance to 25, got {recorded:?}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }

        db.close().await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn idle_ticks_do_not_redraw_or_reload_before_interval() {
        std::env::set_var("CATMOS_TEST_KEYCHAIN_FALLBACK", "1");
        let suffix = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "catmos-tui-idle-ticks-{}-{suffix}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("mkdir test root");

        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let db = Arc::new(
            Database::open(
                &root.join("tui-idle.db"),
                "test-sqlcipher-key-0123456789abcdef",
            )
            .await
            .expect("open db"),
        );
        let service = Arc::new(ChatService::new(
            AuthMethod::OAuth {
                did: did.to_string(),
                nest_url: "http://127.0.0.1:9".to_string(),
                session_cookie: "mock".to_string(),
            },
            None,
            Arc::clone(&db),
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        ));
        let (client, native) =
            catmos_core::CliUnifiedMlsClient::open_local_fixture(&root.join("native"), did)
                .expect("open native fixture");
        service.set_unified_client(Arc::new(client)).await;
        native
            .write_tx(|tx| {
                tx.upsert_conversation(&catbird_mls::storage::ConversationRow {
                    conversation_id: "convo-idle".to_string(),
                    group_id: vec![9],
                    epoch: 1,
                    generation: 0,
                    last_seq: 0,
                    sequencer_did: "did:web:localhost".into(),
                    title: None,
                    space_uri: None,
                    unread_count: 0,
                    updated_at_ms: 1,
                })?;
                tx.insert_message(&catbird_mls::storage::MessageRow {
                    message_id: "msg-idle-1".to_string(),
                    conversation_id: "convo-idle".to_string(),
                    group_id: vec![9],
                    epoch: 1,
                    seq: 1,
                    sender_did: did.to_string(),
                    sender_device_id: "fixture-device".into(),
                    plaintext_json: serde_json::json!({"text": "steady", "messageType": "text"})
                        .to_string(),
                    created_at_ms: chrono::Utc::now().timestamp_millis(),
                    is_own: true,
                })
            })
            .expect("seed idle convo");

        let mut app = App::new(Arc::clone(&service), true, false);
        app.conversations = vec![sample_convo("convo-idle")];
        app.select_conversation(0);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();

        // Initial load populates messages.
        app.request_message_load(&tx, false);
        assert!(drain_next_messages_loaded(&mut app, &tx, &mut rx).await);
        assert_eq!(app.messages.len(), 1);

        // Multiple ticks before local_refresh_interval: no dirty flag, no loader scheduled.
        for _ in 0..5 {
            assert!(!dispatch_app_event(&mut app, AppEvent::Tick, &tx));
        }
        assert!(rx.try_recv().is_err());

        // After interval elapses, idle refresh runs in background; unchanged snapshot does NOT mark dirty.
        app.last_local_check = std::time::Instant::now() - app.local_refresh_interval;
        assert!(!dispatch_app_event(&mut app, AppEvent::Tick, &tx));
        let dirty_on_unchanged = drain_next_messages_loaded(&mut app, &tx, &mut rx).await;
        assert!(
            !dirty_on_unchanged,
            "unchanged idle refresh must not force a redundant redraw"
        );

        // Resize event marks dirty without scheduling a DB reload.
        assert!(dispatch_app_event(&mut app, AppEvent::Resize, &tx));
        assert!(rx.try_recv().is_err());

        db.close().await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn delayed_load_coalesces_idle_ticks_and_discards_after_convo_switch() {
        use crossterm::event::{KeyCode, KeyModifiers};
        use std::sync::atomic::AtomicUsize;

        std::env::set_var("CATMOS_TEST_KEYCHAIN_FALLBACK", "1");
        let suffix = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "catmos-tui-delayed-load-{}-{suffix}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("mkdir test root");

        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let db = Arc::new(
            Database::open(
                &root.join("tui-delayed.db"),
                "test-sqlcipher-key-0123456789abcdef",
            )
            .await
            .expect("open db"),
        );
        let service = Arc::new(ChatService::new(
            AuthMethod::OAuth {
                did: did.to_string(),
                nest_url: "http://127.0.0.1:9".to_string(),
                session_cookie: "mock".to_string(),
            },
            None,
            Arc::clone(&db),
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        ));
        let (client, native) =
            catmos_core::CliUnifiedMlsClient::open_local_fixture(&root.join("native"), did)
                .expect("open native fixture");
        service.set_unified_client(Arc::new(client)).await;

        for (idx, cid) in ["convo-slow-a", "convo-slow-b"].iter().enumerate() {
            let gid = vec![(idx + 11) as u8];
            native
                .write_tx(|tx| {
                    tx.upsert_conversation(&catbird_mls::storage::ConversationRow {
                        conversation_id: (*cid).to_string(),
                        group_id: gid.clone(),
                        epoch: 1,
                        generation: 0,
                        last_seq: 0,
                        sequencer_did: "did:web:localhost".into(),
                        title: None,
                        space_uri: None,
                        unread_count: 0,
                        updated_at_ms: 1,
                    })?;
                    tx.insert_message(&catbird_mls::storage::MessageRow {
                        message_id: format!("msg-{cid}"),
                        conversation_id: (*cid).to_string(),
                        group_id: gid,
                        epoch: 1,
                        seq: (idx + 1) as i64,
                        sender_did: did.to_string(),
                        sender_device_id: "fixture-device".into(),
                        plaintext_json: serde_json::json!({
                            "text": format!("body-{cid}"),
                            "messageType": "text"
                        })
                        .to_string(),
                        created_at_ms: chrono::Utc::now().timestamp_millis(),
                        is_own: true,
                    })
                })
                .expect("seed delayed convo");
        }

        let mut app = App::new(Arc::clone(&service), true, false);
        app.conversations = vec![sample_convo("convo-slow-a"), sample_convo("convo-slow-b")];
        app.select_conversation(0);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();

        // Case 1: Slow load exceeds local_refresh_interval on the same conversation.
        // Repeated idle ticks must coalesce without bumping generation or discarding the result.
        let load_calls = Arc::new(AtomicUsize::new(0));
        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let gate_a = Arc::new(tokio::sync::Notify::new());
        let load_calls_hook = Arc::clone(&load_calls);
        let gate_a_hook = Arc::clone(&gate_a);
        app.set_message_load_hook_for_testing(Some(Arc::new(move |convo_id: &str| {
            let cid = convo_id.to_string();
            let started_tx = started_tx.clone();
            let gate = Arc::clone(&gate_a_hook);
            load_calls_hook.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                let _ = started_tx.send(cid.clone());
                if cid == "convo-slow-a" {
                    gate.notified().await;
                }
            })
        })));

        app.request_message_load(&tx, true);
        let started_cid =
            tokio::time::timeout(std::time::Duration::from_secs(5), started_rx.recv())
                .await
                .expect("timed out waiting for slow load to start")
                .expect("started channel closed");
        assert_eq!(started_cid, "convo-slow-a");

        let gen_during_slow_load = app.message_load_generation;
        for _ in 0..3 {
            app.last_local_check = std::time::Instant::now() - app.local_refresh_interval;
            assert!(!dispatch_app_event(&mut app, AppEvent::Tick, &tx));
            assert_eq!(
                app.message_load_generation, gen_during_slow_load,
                "idle tick must coalesce and keep generation while same-convo load is in flight"
            );
        }
        assert!(rx.try_recv().is_err());

        // Release the slow load; it must be accepted (not discarded as stale) and clear in-flight state.
        gate_a.notify_one();
        let dirty = drain_next_messages_loaded(&mut app, &tx, &mut rx).await;
        assert!(
            dirty,
            "slow load for active convo must apply when completed"
        );
        assert_eq!(app.messages.len(), 1);
        assert_eq!(app.messages[0].id, "msg-convo-slow-a");
        assert!(app.in_flight_message_load.is_none());
        assert_eq!(
            load_calls.load(Ordering::SeqCst),
            1,
            "coalesced idle ticks must not schedule duplicate loads"
        );
        assert!(rx.try_recv().is_err());

        // Case 2: Slow load is in flight on convo-slow-a, idle tick coalesces, then user switches
        // to convo-slow-b. The delayed convo-slow-a result must be discarded as stale, and
        // convo-slow-b's load must apply.
        app.last_local_check = std::time::Instant::now() - app.local_refresh_interval;
        assert!(!dispatch_app_event(&mut app, AppEvent::Tick, &tx));
        let started_cid =
            tokio::time::timeout(std::time::Duration::from_secs(5), started_rx.recv())
                .await
                .expect("timed out waiting for second slow load to start")
                .expect("started channel closed");
        assert_eq!(started_cid, "convo-slow-a");

        let gen_before_switch = app.message_load_generation;
        app.last_local_check = std::time::Instant::now() - app.local_refresh_interval;
        assert!(!dispatch_app_event(&mut app, AppEvent::Tick, &tx));
        assert_eq!(app.message_load_generation, gen_before_switch);

        // Actual conversation switch to convo-slow-b must advance generation and queue convo-slow-b.
        assert!(dispatch_app_event(
            &mut app,
            key_event(KeyCode::Tab, KeyModifiers::NONE),
            &tx,
        ));
        assert_eq!(
            app.active_conversation()
                .map(|c| c.conversation_id.as_str()),
            Some("convo-slow-b")
        );
        assert_ne!(app.message_load_generation, gen_before_switch);
        assert!(app.messages.is_empty());

        // Release convo-slow-a's delayed load: it arrives first and must be discarded as stale.
        gate_a.notify_one();
        let first_event = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .expect("timed out waiting for delayed convo-slow-a event")
            .expect("event channel closed");
        match &first_event {
            AppEvent::MessagesLoaded {
                convo_id,
                generation,
                ..
            } => {
                assert_eq!(convo_id, "convo-slow-a");
                assert_eq!(*generation, gen_before_switch);
            }
            other => panic!("expected stale MessagesLoaded for convo-slow-a, got {other:?}"),
        }
        assert!(
            !dispatch_app_event(&mut app, first_event, &tx),
            "delayed load from previous conversation must be discarded after switch"
        );
        assert!(app.messages.is_empty());

        // Next, convo-slow-b's load runs and applies cleanly.
        let started_b = tokio::time::timeout(std::time::Duration::from_secs(5), started_rx.recv())
            .await
            .expect("timed out waiting for convo-slow-b load to start")
            .expect("started channel closed");
        assert_eq!(started_b, "convo-slow-b");
        assert!(drain_next_messages_loaded(&mut app, &tx, &mut rx).await);
        assert_eq!(app.messages.len(), 1);
        assert_eq!(app.messages[0].id, "msg-convo-slow-b");
        assert!(app.in_flight_message_load.is_none());

        db.close().await;
        let _ = std::fs::remove_dir_all(&root);
    }

    fn write_buffer_html(buf: &ratatui::buffer::Buffer, out: &std::path::Path) {
        use ratatui::style::{Color, Modifier};
        fn css_color(c: Color, default_hex: &str) -> &str {
            match c {
                Color::Black => "#14161b",
                Color::Red | Color::LightRed => "#ff6b6b",
                Color::Green | Color::LightGreen => "#51cf66",
                Color::Yellow | Color::LightYellow => "#ffd43b",
                Color::Blue | Color::LightBlue => "#5192ff",
                Color::Magenta | Color::LightMagenta => "#cc5de8",
                Color::Cyan | Color::LightCyan => "#4dabf7",
                Color::Gray => "#adb5bd",
                Color::DarkGray => "#2b2f38",
                Color::White => "#f8f9fa",
                _ => default_hex,
            }
        }
        let mut html = String::from(
            "<!doctype html><html><head><meta charset=\"utf-8\"><style>\
             body{margin:0;padding:24px;background:#0d0f14;display:inline-block;}\
             pre{margin:0;padding:14px 16px;border-radius:12px;background:#14161b;\
             border:1px solid #2b2f38;box-shadow:0 16px 40px rgba(0,0,0,.55);\
             font:14px/1.32 ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;color:#f8f9fa;}\
             </style></head><body><pre>",
        );
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                let cell = &buf[(x, y)];
                let fg = if cell.fg == Color::DarkGray {
                    "#747b88"
                } else {
                    css_color(cell.fg, "#f8f9fa")
                };
                let bg = css_color(cell.bg, "transparent");
                let weight = if cell.modifier.contains(Modifier::BOLD) {
                    ";font-weight:700"
                } else {
                    ""
                };
                let sym = cell
                    .symbol()
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;");
                html.push_str(&format!(
                    "<span style=\"color:{fg};background:{bg}{weight}\">{sym}</span>"
                ));
            }
            if y + 1 < buf.area.height {
                html.push('\n');
            }
        }
        html.push_str("</pre></body></html>");
        std::fs::write(out, html).expect("write synthetic terminal preview");
    }

    #[tokio::test]
    async fn tui_widgets_sanitize_control_sequences_and_gate_join_marker_on_local_failure() {
        let root = std::env::temp_dir().join(format!(
            "catmos-tui-sanitize-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let db = Arc::new(
            Database::open(&root.join("catmos.db"), "test-encryption-key")
                .await
                .unwrap(),
        );
        let service = Arc::new(ChatService::new(
            AuthMethod::OAuth {
                did: "did:plc:self001".into(),
                nest_url: "http://127.0.0.1:9".into(),
                session_cookie: "fixture".into(),
            },
            None,
            db.clone(),
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        ));
        let mut app = App::new(service, true, true);
        app.handle_cache.insert(
            "did:plc:mallory".to_string(),
            "\x1b[31mmallory.test\x1b[0m\u{202E}".to_string(),
        );
        app.set_status("\x1b]52;c;cHduZWQ=\x07Connected\u{202E}");
        app.registered_devices = vec![make_registered_device(
            "dev\x1b[31m99\u{202E}",
            "pending_approval",
            false,
            false,
        )];
        let now = chrono::Utc::now();
        app.conversations = vec![Conversation {
            conversation_id: "c1".to_string(),
            group_id: "g1".to_string(),
            name: Some("\x1b[31mEvil\x1b[0m Room\u{202E}".to_string()),
            description: Some(
                "\x1b]8;;https://evil.test\x07Desc\x1b]8;;\x07\u{009B}2J".to_string(),
            ),
            creator: "did:plc:self001".to_string(),
            epoch: 1,
            cipher_suite: "MLS_128".to_string(),
            members: vec![catmos_core::types::Member {
                did: "did:plc:mallory".to_string(),
                user_did: "did:plc:mallory".to_string(),
                device_id: None,
                device_name: None,
                is_admin: false,
                is_moderator: false,
                joined_at: now,
            }],
            created_at: now,
            last_message_at: Some(now),
            unread_count: 0,
            alias: None,
            metadata_version: None,
            metadata_blob_locator: None,
            avatar_blob_locator: None,
            avatar_bytes: None,
            avatar_content_type: None,
        }];
        app.inline_security_notices.insert(
            "c1".to_string(),
            vec![crate::app::InlineSecurityNotice {
                timestamp: "12:00".to_string(),
                severity: crate::app::InlineNoticeSeverity::Warning,
                text: "\x1b[31mNotice\x1b[0m\u{202E}".to_string(),
                action_hint: Some("\x1b]52;c;xx\x07Check device".to_string()),
                repin_peer_did: None,
            }],
        );
        // Spoofed System("Decryption failed") must NOT show the join marker.
        app.messages = vec![
            Message {
                id: "m1".to_string(),
                convo_id: "c1".to_string(),
                sender_did: Some("did:plc:mallory".to_string()),
                content: MessageContent::System("Decryption failed".to_string()),
                epoch: 1,
                seq: 1,
                created_at: now,
            },
            Message {
                id: "m2".to_string(),
                convo_id: "c1".to_string(),
                sender_did: Some("did:plc:mallory".to_string()),
                content: MessageContent::Text(
                    "\x1b[31mHello\x1b[0m 🚀\x1b]52;c;cHduZWQ=\x07\rWorld\u{202E}".to_string(),
                ),
                epoch: 1,
                seq: 2,
                created_at: now,
            },
            Message {
                id: "m3".to_string(),
                convo_id: "c1".to_string(),
                sender_did: Some("did:plc:mallory".to_string()),
                content: MessageContent::Reaction {
                    target_message_id: "m2".to_string(),
                    emoji: "\x1b[31m👍\x1b[0m\u{202E}".to_string(),
                    action: catmos_core::types::ReactionAction::Add,
                },
                epoch: 1,
                seq: 3,
                created_at: now,
            },
        ];

        let rendered = screen_text(&app);
        assert!(rendered.contains("Evil Room"));
        assert!(rendered.contains("mallory.test"));
        // Ratatui TestBackend stores 2-column emojis as the glyph cell followed by a space continuation cell.
        assert!(rendered.contains("Hello 🚀 World"));
        assert!(rendered.contains("[reaction: 👍 ]"));
        assert!(rendered.contains("Notice"));
        assert!(rendered.contains("Check device"));
        assert!(rendered.contains("Connected"));
        assert!(
            !rendered.contains("You joined this conversation"),
            "spoofed System message must not trigger join divider"
        );
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\u{202E}'));
        assert!(!rendered.contains('\u{009B}'));

        // Genuine LocalDecryptionFailure DOES render the join marker once before the first readable message.
        app.messages = vec![
            Message {
                id: "g1".to_string(),
                convo_id: "c1".to_string(),
                sender_did: Some("did:plc:mallory".to_string()),
                content: MessageContent::LocalDecryptionFailure,
                epoch: 0,
                seq: 1,
                created_at: now,
            },
            Message {
                id: "g2".to_string(),
                convo_id: "c1".to_string(),
                sender_did: Some("did:plc:mallory".to_string()),
                content: MessageContent::LocalDecryptionFailure,
                epoch: 0,
                seq: 2,
                created_at: now,
            },
            Message {
                id: "g3".to_string(),
                convo_id: "c1".to_string(),
                sender_did: Some("did:plc:mallory".to_string()),
                content: MessageContent::Text("Readable after join".to_string()),
                epoch: 1,
                seq: 3,
                created_at: now,
            },
        ];
        let rendered_genuine = screen_text(&app);
        assert_eq!(
            rendered_genuine
                .matches("You joined this conversation")
                .count(),
            1
        );
        assert!(rendered_genuine.contains("Readable after join"));

        db.close().await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn sidebar_renders_printable_avatar_placeholder_on_kitty_terminal() {
        struct EnvGuard {
            key: &'static str,
            prev: Option<std::ffi::OsString>,
        }
        impl EnvGuard {
            fn set(key: &'static str, val: &str) -> Self {
                let prev = std::env::var_os(key);
                std::env::set_var(key, val);
                Self { key, prev }
            }
        }
        impl Drop for EnvGuard {
            fn drop(&mut self) {
                match &self.prev {
                    Some(v) => std::env::set_var(self.key, v),
                    None => std::env::remove_var(self.key),
                }
            }
        }

        std::env::set_var("CATMOS_TEST_KEYCHAIN_FALLBACK", "1");
        let _term_guard = EnvGuard::set("TERM", "xterm-kitty");
        let _kitty_guard = EnvGuard::set("KITTY_WINDOW_ID", "1");

        let suffix = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "catmos-tui-avatar-test-{}-{suffix}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("mkdir test root");

        let db = Arc::new(
            Database::open(
                &root.join("tui-avatar-test.db"),
                "test-sqlcipher-key-0123456789abcdef",
            )
            .await
            .expect("open db"),
        );
        let service = Arc::new(ChatService::new(
            AuthMethod::OAuth {
                did: "did:plc:z72i7hdynmk6r22z27h6tvur".to_string(),
                nest_url: "http://127.0.0.1:9".to_string(),
                session_cookie: "mock-session".to_string(),
            },
            None,
            Arc::clone(&db),
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        ));

        let mut convo = sample_convo("avatar-room");
        convo.description = None;
        // Synthetic PNG header bytes -> base64 "iVBORw0KGgo=".
        convo.avatar_bytes = Some(vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
        convo.avatar_content_type = Some("image/png".to_string());

        #[cfg(feature = "terminal-images")]
        {
            assert_eq!(
                widgets::avatar::detect_protocol(),
                widgets::avatar::AvatarProtocol::Kitty
            );
            let raw_inline = widgets::avatar::render_inline(
                convo.avatar_bytes.as_deref(),
                convo.avatar_content_type.as_deref(),
            )
            .expect("render_inline should emit Kitty command in Kitty environment");
            assert!(
                raw_inline.starts_with("\x1b_Ga=T,f=100,m=0;"),
                "expected Kitty graphics command from render_inline, got: {raw_inline:?}"
            );
            assert!(
                raw_inline.contains("iVBORw0KGgo="),
                "expected base64 payload in render_inline output"
            );
        }

        let mut app = App::new(service, true, false);
        app.conversations = vec![convo];

        let rendered = screen_text(&app);
        assert!(
            rendered.contains("[avatar image/png]"),
            "sidebar should render legible printable placeholder, got:\n{rendered}"
        );
        assert!(
            !rendered.contains("\x1b_G")
                && !rendered.contains("_Ga=T")
                && !rendered.contains("a=T,f=100")
                && !rendered.contains("iVBORw0KGgo="),
            "sidebar must not leak Kitty graphics commands or base64 bytes, got:\n{rendered}"
        );

        // Empty avatar bytes should not render a stale placeholder.
        app.conversations[0].avatar_bytes = Some(Vec::new());
        let rendered_empty = screen_text(&app);
        assert!(
            !rendered_empty.contains("[avatar"),
            "empty avatar bytes should not render placeholder"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ws_supervisor_backoff_is_exponential_and_capped_at_30s() {
        assert_eq!(compute_ws_supervisor_backoff_secs(0), 2);
        assert_eq!(compute_ws_supervisor_backoff_secs(1), 2);
        assert_eq!(compute_ws_supervisor_backoff_secs(2), 4);
        assert_eq!(compute_ws_supervisor_backoff_secs(3), 8);
        assert_eq!(compute_ws_supervisor_backoff_secs(4), 16);
        assert_eq!(compute_ws_supervisor_backoff_secs(5), 30);
        assert_eq!(compute_ws_supervisor_backoff_secs(99), 30);
        // 15 minutes / 120s = 7.5 polls, staying safely below mls-ds's 8/15m getConversations quota.
        const { assert!(FALLBACK_SYNC_INTERVAL_SECS >= 120) };
    }

    #[tokio::test]
    async fn ws_supervisor_retries_initial_failures_and_stream_closures_with_exponential_backoff() {
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let attempts_ref = Arc::clone(&attempts);
        let recorded_backoffs = Arc::new(std::sync::Mutex::new(Vec::<(u32, u64)>::new()));
        let recorded_backoffs_ref = Arc::clone(&recorded_backoffs);
        let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();

        let supervisor = tokio::spawn(async move {
            supervise_websocket_stream_with_backoff(
                move || {
                    let call = attempts_ref.fetch_add(1, Ordering::SeqCst);
                    async move {
                        match call {
                            // First two attempts fail (exponential backoff: 2s, then 4s).
                            0 | 1 => Err(catmos_core::error::CatmosError::WebSocket(
                                "temporary startup failure".into(),
                            )),
                            // Third attempt succeeds, emits one message, then drops channel (backoff: 8s).
                            2 => {
                                let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
                                let _ = tx.send(catmos_core::chat::WsEvent::Message {
                                    convo_id: "convo-1".into(),
                                    plaintext: String::new(),
                                    sender_did: None,
                                    message_id: String::new(),
                                    epoch: 1,
                                    seq: 7,
                                });
                                drop(tx);
                                Ok(rx)
                            }
                            // Fourth attempt succeeds and stays open until UI drops `event_rx`.
                            _ => {
                                let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
                                let _ = tx.send(catmos_core::chat::WsEvent::Message {
                                    convo_id: "convo-2".into(),
                                    plaintext: String::new(),
                                    sender_did: None,
                                    message_id: String::new(),
                                    epoch: 1,
                                    seq: 8,
                                });
                                tokio::spawn(async move {
                                    tx.closed().await;
                                });
                                Ok(rx)
                            }
                        }
                    }
                },
                event_tx,
                move |attempt| {
                    let prod_secs = compute_ws_supervisor_backoff_secs(attempt);
                    recorded_backoffs_ref
                        .lock()
                        .unwrap()
                        .push((attempt, prod_secs));
                    std::time::Duration::from_millis(prod_secs * 5)
                },
            )
            .await;
        });

        let first = tokio::time::timeout(std::time::Duration::from_secs(5), event_rx.recv())
            .await
            .expect("timed out waiting for first recovered message")
            .expect("first forwarded event");
        assert!(matches!(first, AppEvent::ChatMessage { convo_id } if convo_id == "convo-1"));

        let second = tokio::time::timeout(std::time::Duration::from_secs(5), event_rx.recv())
            .await
            .expect("timed out waiting for second recovered message")
            .expect("second forwarded event");
        assert!(matches!(second, AppEvent::ChatMessage { convo_id } if convo_id == "convo-2"));

        assert_eq!(attempts.load(Ordering::SeqCst), 4);
        assert_eq!(
            recorded_backoffs.lock().unwrap().as_slice(),
            &[(1, 2), (2, 4), (3, 8)]
        );

        // Dropping UI receiver cleanly terminates the supervisor task.
        drop(event_rx);
        tokio::time::timeout(std::time::Duration::from_secs(2), supervisor)
            .await
            .expect("supervisor task should terminate on channel close")
            .expect("supervisor exits cleanly");
    }
}
