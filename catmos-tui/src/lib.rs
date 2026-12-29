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

use app::{App, Screen};
use event::{AppEvent, EventLoop};
use keybinds::{map_key, map_key_with_mentions, Action};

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
                app.conversations = convos;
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

    // ── 7a0b. Initial Atmosphere Group workspace discovery (ctl #2: ONLY when opted in) ─
    if mls_opted_in {
        let svc = Arc::clone(&service);
        let tx = event_tx.clone();
        tokio::spawn(async move {
            if let Some(unified) = svc.unified_client().await {
                let u = Arc::clone(&unified);
                match tokio::task::spawn_blocking(move || u.workspace_client().list_workspaces())
                    .await
                {
                    Ok(Ok(workspaces)) => {
                        let _ = tx.send(AppEvent::WorkspacesUpdated(workspaces));
                    }
                    Ok(Err(e)) => {
                        debug!("Initial workspace discovery skipped/unavailable: {e}");
                    }
                    Err(e) => {
                        warn!("Initial workspace discovery join error: {e}");
                    }
                }
            }
        });
    }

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
                        catmos_core::chat::WsEvent::Message { convo_id, .. } => {
                            if ws_tx.send(AppEvent::ChatMessage { convo_id }).is_err() {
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
        // subscribe() fails only when there is no chat client. Connection
        // failures are retried inside the subscription task.
        Err(e) => {
            if mls_opted_in {
                error!("Failed to start WebSocket subscription: {e}");
            } else {
                info!("Live updates are off: {e}");
            }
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
        // An independent CLI process can apply an erasure while network sync
        // is suspended. Render a current local snapshot even on an idle tick.
        refresh_visible_messages(app).await;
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
        AppEvent::Tick => {}
        AppEvent::ChatMessage { convo_id } => {
            if app
                .active_conversation()
                .is_some_and(|c| c.conversation_id == convo_id || c.group_id == convo_id)
            {
                reload_messages(app).await;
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
            app.sync_workspace_joined_flags();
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
            app.refresh_mentions();
        }
        AppEvent::WorkspacesUpdated(workspaces) => {
            let ws_count = workspaces.len();
            let channel_ids: Vec<String> = workspaces
                .iter()
                .flat_map(|ws| ws.channels.iter().map(|ch| ch.conversation_id.clone()))
                .collect();
            app.set_workspaces(workspaces);
            if ws_count > 0 {
                app.set_status(format!(
                    "ready · {} conversations · {} workspace{}",
                    app.conversations.len(),
                    ws_count,
                    if ws_count == 1 { "" } else { "s" }
                ));
            }
            if !channel_ids.is_empty() {
                spawn_channels_scaling_refresh(Arc::clone(&app.service), channel_ids, event_tx);
            }
        }
        AppEvent::ChannelScalingUpdated {
            convo_id,
            notification_mode,
            verification_progress,
        } => {
            if let Some(mode) = notification_mode {
                app.set_channel_notification_mode(convo_id.clone(), mode);
            }
            if let Some(progress) = verification_progress {
                app.set_channel_verification_progress(convo_id, progress);
            }
        }
        AppEvent::ChannelArchiveAndAuthUpdated {
            convo_id,
            era_state,
            history_visibility,
            scrollback_source,
            auth_outage,
        } => {
            if let Some(era) = era_state {
                app.set_channel_era_state(convo_id.clone(), era);
            } else if let Some(vis) = history_visibility {
                app.set_channel_history_visibility(convo_id.clone(), vis);
            }
            if let Some(src) = scrollback_source {
                app.set_channel_scrollback_source(convo_id.clone(), src);
            }
            if let Some(outage) = auth_outage {
                app.set_channel_auth_outage(convo_id, outage);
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
        AppEvent::MessageSent { convo_id, seq } => {
            if app
                .active_conversation()
                .is_some_and(|c| c.conversation_id == convo_id || c.group_id == convo_id)
            {
                app.scroll_offset = 0;
                reload_messages(app).await;
                if app.is_workspace_channel_convo(&convo_id) {
                    spawn_active_channel_scaling_refresh(app, event_tx);
                }
            }
            app.set_status(format!("sent · seq {seq}"));
        }
        AppEvent::SendFailed(e) => {
            error!("Send failed: {e}");
            app.set_status(format!("send paused: {e}"));
        }
        AppEvent::SyncCompleted => {
            // No-op: background sync now sends ConvoListUpdated directly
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
        }
        AppEvent::DevicesUpdated {
            devices,
            local_pending,
        } => {
            app.update_device_inventory(devices, local_pending);
        }
        AppEvent::PeerRepinProposed(proposal) => {
            app.set_status(format!(
                "peer re-pin proposed for {} (safety: {})",
                app.display_name(&proposal.did),
                proposal.safety_number
            ));
            app.pending_repin_proposal = Some(proposal);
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
    let action = map_key_with_mentions(key, app.is_mention_popup_open());

    match action {
        Action::Quit => app.should_quit = true,
        Action::ToggleSidebar => app.sidebar_visible = !app.sidebar_visible,
        Action::ToggleMembers => app.member_panel_visible = !app.member_panel_visible,
        Action::NewConvo => app.screen = Screen::NewConvo,
        Action::JoinConvo => {
            // Future: open join dialog
        }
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
        Action::NextConvo | Action::NextChannel => {
            app.next_conversation();
            reload_messages(app).await;
            spawn_active_channel_scaling_refresh(app, event_tx);
        }
        Action::PrevConvo | Action::PrevChannel => {
            app.prev_conversation();
            reload_messages(app).await;
            spawn_active_channel_scaling_refresh(app, event_tx);
        }
        Action::NextWorkspace => {
            app.next_workspace();
            reload_messages(app).await;
            spawn_active_channel_scaling_refresh(app, event_tx);
        }
        Action::PrevWorkspace => {
            app.prev_workspace();
            reload_messages(app).await;
            spawn_active_channel_scaling_refresh(app, event_tx);
        }
        Action::SelectDmScope => {
            app.select_dm_scope();
            reload_messages(app).await;
        }
        Action::SelectWorkspaceIndex(idx) => {
            app.select_workspace(idx);
            reload_messages(app).await;
            spawn_active_channel_scaling_refresh(app, event_tx);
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
                                let _ = tx.send(AppEvent::MessageSent {
                                    convo_id: msg.convo_id,
                                    seq: msg.seq,
                                });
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
            let next_offset = (app.scroll_offset + 5).min(max);
            let reached_top = next_offset == max && app.scroll_offset == max;
            app.scroll_offset = next_offset;
            if reached_top {
                if let Some((_, ch)) = app.active_channel_context() {
                    let cid = ch.conversation_id.clone();
                    let oldest_seq = app.messages.iter().map(|m| m.seq).min();
                    spawn_channel_scrollback_page_load(
                        Arc::clone(&app.service),
                        cid,
                        oldest_seq,
                        event_tx,
                    );
                }
            }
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
        Action::None => {}
    }
}

/// Refresh from disk even when network sync is suspended. Keep network read
/// receipts and status messages tied to explicit user or conversation events.
fn spawn_channels_scaling_refresh(
    service: Arc<ChatService>,
    channel_ids: Vec<String>,
    event_tx: &tokio::sync::mpsc::UnboundedSender<AppEvent>,
) {
    let tx = event_tx.clone();
    tokio::spawn(async move {
        let Some(unified) = service.unified_client().await else {
            return;
        };
        let u = Arc::clone(&unified);
        let updates = tokio::task::spawn_blocking(move || {
            let mut out = Vec::with_capacity(channel_ids.len());
            for cid in channel_ids {
                let mode = u.get_channel_notification_mode(&cid).ok();
                let progress = u.get_channel_verification_progress(&cid).ok();
                let era = u.get_channel_era_state(&cid).ok();
                let vis = u.get_channel_history_visibility(&cid).ok();
                let outage = u.get_channel_auth_outage_state(&cid).ok();
                if mode.is_some()
                    || progress.is_some()
                    || era.is_some()
                    || vis.is_some()
                    || outage.is_some()
                {
                    out.push((cid, mode, progress, era, vis, outage));
                }
            }
            out
        })
        .await;
        if let Ok(rows) = updates {
            for (
                convo_id,
                notification_mode,
                verification_progress,
                era_state,
                history_visibility,
                auth_outage,
            ) in rows
            {
                if notification_mode.is_some() || verification_progress.is_some() {
                    let _ = tx.send(AppEvent::ChannelScalingUpdated {
                        convo_id: convo_id.clone(),
                        notification_mode,
                        verification_progress,
                    });
                }
                if era_state.is_some() || history_visibility.is_some() || auth_outage.is_some() {
                    let _ = tx.send(AppEvent::ChannelArchiveAndAuthUpdated {
                        convo_id,
                        era_state,
                        history_visibility,
                        scrollback_source: None,
                        auth_outage,
                    });
                }
            }
        }
    });
}

fn spawn_channel_scrollback_page_load(
    service: Arc<ChatService>,
    convo_id: String,
    before_seq: Option<u64>,
    event_tx: &tokio::sync::mpsc::UnboundedSender<AppEvent>,
) {
    let tx = event_tx.clone();
    tokio::spawn(async move {
        let Some(unified) = service.unified_client().await else {
            return;
        };
        let u = Arc::clone(&unified);
        let cid = convo_id.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            u.fetch_channel_scrollback_page(&cid, before_seq, None, None, Some(50))
        })
        .await;
        if let Ok(Ok(page)) = outcome {
            let _ = tx.send(AppEvent::ChannelArchiveAndAuthUpdated {
                convo_id: convo_id.clone(),
                era_state: None,
                history_visibility: None,
                scrollback_source: Some(page.source),
                auth_outage: None,
            });
            if !page.messages.is_empty() {
                let _ = tx.send(AppEvent::ChatMessage { convo_id });
            }
        }
    });
}

fn spawn_active_channel_scaling_refresh(
    app: &App,
    event_tx: &tokio::sync::mpsc::UnboundedSender<AppEvent>,
) {
    let Some((_, ch)) = app.active_channel_context() else {
        return;
    };
    let cid = ch.conversation_id.clone();
    let service = Arc::clone(&app.service);
    let tx = event_tx.clone();
    tokio::spawn(async move {
        let Some(unified) = service.unified_client().await else {
            return;
        };
        let u = Arc::clone(&unified);
        let cid_for_task = cid.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            let mode = u
                .fetch_channel_notification_mode(&cid_for_task)
                .or_else(|_| u.get_channel_notification_mode(&cid_for_task))
                .ok();
            let progress = match u.get_channel_verification_progress(&cid_for_task) {
                Ok(p) if p.pending_leaves > 0 => u
                    .advance_channel_d1_verification_backlog(&cid_for_task, None)
                    .ok()
                    .or(Some(p)),
                Ok(p) => Some(p),
                Err(_) => None,
            };
            let era = u.get_channel_era_state(&cid_for_task).ok();
            let vis = u.get_channel_history_visibility(&cid_for_task).ok();
            let outage = u.get_channel_auth_outage_state(&cid_for_task).ok();
            (mode, progress, era, vis, outage)
        })
        .await;
        if let Ok((
            notification_mode,
            verification_progress,
            era_state,
            history_visibility,
            auth_outage,
        )) = outcome
        {
            if notification_mode.is_some() || verification_progress.is_some() {
                let _ = tx.send(AppEvent::ChannelScalingUpdated {
                    convo_id: cid.clone(),
                    notification_mode,
                    verification_progress,
                });
            }
            if era_state.is_some() || history_visibility.is_some() || auth_outage.is_some() {
                let _ = tx.send(AppEvent::ChannelArchiveAndAuthUpdated {
                    convo_id: cid,
                    era_state,
                    history_visibility,
                    scrollback_source: None,
                    auth_outage,
                });
            }
        }
    });
}

async fn refresh_visible_messages(app: &mut App) {
    if let Some(convo) = app.active_conversation() {
        let cid = convo.conversation_id.clone();
        app.messages = app
            .service
            .load_local_messages(&cid, 50)
            .await
            .unwrap_or_default();
    } else {
        app.messages.clear();
    }
}

/// Reload messages for the currently active conversation.
///
/// Replace the entire projection from the native timeline, including deletions.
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
                app.messages.clear();
                error!("Failed to load messages from local DB: {e}");
                app.set_status(format!("read unavailable: {e}"));
            }
        }
    }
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

        assert!(screen_text(&app).contains("hello from ConvoListUpdated"));
        assert!(screen_text(&app).contains("hello from EpochAdvanced"));

        // Simulate the native storage commit after verified account erasure.
        assert_eq!(
            native
                .write_tx(
                    |tx| tx.purge_messages_from_sender(Some(&c2.conversation_id), "did:plc:bob456")
                )
                .unwrap(),
            1
        );
        refresh_visible_messages(&mut app).await;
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
            dispatch_app_event(&mut app, hint, &tx).await;
            assert_eq!(
                app.messages.iter().map(|row| &row.id).collect::<Vec<_>>(),
                vec![&m19.id, &later.id]
            );
        }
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
        reload_messages(&mut app).await;
        assert!(app.messages.is_empty());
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
        catmos_core::unified_client::RegisteredDeviceInfo {
            device_id: device_id.to_string(),
            device_name: Some(format!("Device {device_id}")),
            signature_public_key: vec![0x11; 32],
            key_id: "kid-test".to_string(),
            auth_generation: 1,
            status: status.to_string(),
            created_at: "2026-12-14T00:00:00Z".to_string(),
            last_active_at: None,
            dormant_at: None,
            labyrinth_device_key_hex: None,
            is_current_device,
            unrecognized,
            predates_this_device: false,
            admitted_this_device: false,
        }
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
        )
        .await;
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
        )
        .await;
        assert!(app.has_security_banner());
        let rendered = screen_text(&app);
        assert!(rendered.contains("PENDING APPROVAL"));
        assert!(rendered.contains("catmos device approve dev-self"));

        // Pressing Esc (Action::Cancel) MUST NOT dismiss the persistent security banner.
        dispatch_app_event(
            &mut app,
            AppEvent::Key(crossterm::event::KeyEvent::new(
                crossterm::event::KeyCode::Esc,
                crossterm::event::KeyModifiers::NONE,
            )),
            &tx,
        )
        .await;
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
        )
        .await;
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
        )
        .await;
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
        )
        .await;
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
        )
        .await;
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
        )
        .await;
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
        )
        .await;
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
        )
        .await;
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

    async fn type_str(
        app: &mut App,
        text: &str,
        tx: &tokio::sync::mpsc::UnboundedSender<AppEvent>,
    ) {
        for ch in text.chars() {
            dispatch_app_event(
                app,
                key_event(
                    crossterm::event::KeyCode::Char(ch),
                    crossterm::event::KeyModifiers::NONE,
                ),
                tx,
            )
            .await;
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
        type_str(&mut app, "email a@b.com ", &tx).await;
        assert!(!app.is_mention_popup_open());

        // 2. Bare `@` opens popup with all 6 other local members (excluding self & convo2 outsider).
        type_str(&mut app, "@", &tx).await;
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
        dispatch_app_event(&mut app, key_event(KeyCode::Down, KeyModifiers::NONE), &tx).await;
        assert_eq!(app.mentions.selected, 1); // bob
        dispatch_app_event(
            &mut app,
            key_event(KeyCode::Char('n'), KeyModifiers::CONTROL),
            &tx,
        )
        .await;
        assert_eq!(app.screen, Screen::Chat);
        assert_eq!(app.mentions.selected, 2); // carol
        dispatch_app_event(
            &mut app,
            key_event(KeyCode::Char('p'), KeyModifiers::CONTROL),
            &tx,
        )
        .await;
        assert_eq!(app.mentions.selected, 1); // bob
        dispatch_app_event(&mut app, key_event(KeyCode::Up, KeyModifiers::NONE), &tx).await;
        assert_eq!(app.mentions.selected, 0); // alice
                                              // Wrap around up -> last item (frank, index 5) scrolls popup window to show frank!
        dispatch_app_event(&mut app, key_event(KeyCode::Up, KeyModifiers::NONE), &tx).await;
        assert_eq!(app.mentions.selected, 5);
        let rendered_scrolled = screen_text(&app);
        assert!(rendered_scrolled.contains("Mentions (6/6)"));
        assert!(rendered_scrolled.contains("@frank.bsky.social"));

        // 4. Enter while open MUST accept mention and NOT send message.
        dispatch_app_event(&mut app, key_event(KeyCode::Enter, KeyModifiers::NONE), &tx).await;
        assert!(!app.is_mention_popup_open());
        assert_eq!(app.input, "email a@b.com @frank.bsky.social ");
        assert_eq!(app.cursor_pos, app.input.len());
        assert_eq!(
            app.status, "idle",
            "Enter must not send while popup is open"
        );

        // 5. Tab while open accepts mention and preserves trailing text, without switching conversations.
        app.clear_input();
        type_str(&mut app, "hi @bo, check this", &tx).await;
        // Move cursor back to right after "@bo" (before ", check this")
        let target_pos = app.input.find(',').unwrap();
        while app.cursor_pos > target_pos {
            dispatch_app_event(&mut app, key_event(KeyCode::Left, KeyModifiers::NONE), &tx).await;
        }
        assert!(app.is_mention_popup_open());
        assert_eq!(
            app.mentions.selected_candidate().map(|c| c.handle.as_str()),
            Some("bob.bsky.social")
        );
        dispatch_app_event(&mut app, key_event(KeyCode::Tab, KeyModifiers::NONE), &tx).await;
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
        type_str(&mut app, "ping @al", &tx).await;
        assert!(app.is_mention_popup_open());
        dispatch_app_event(&mut app, key_event(KeyCode::Esc, KeyModifiers::NONE), &tx).await;
        assert!(!app.is_mention_popup_open());
        assert_eq!(app.input, "ping @al");
        // Continuing to type inside the same dismissed `@` token stays dismissed.
        type_str(&mut app, "i", &tx).await;
        assert!(!app.is_mention_popup_open());
        assert_eq!(app.input, "ping @ali");
        // Pressing Esc again while popup is closed performs normal Action::Cancel (clears input).
        dispatch_app_event(&mut app, key_event(KeyCode::Esc, KeyModifiers::NONE), &tx).await;
        assert!(app.input.is_empty());

        // 7. Closed popup keybinds: Tab switches convo; Enter sends message.
        dispatch_app_event(&mut app, key_event(KeyCode::Tab, KeyModifiers::NONE), &tx).await;
        assert_eq!(app.active_convo, 1);
        // In convo-2, bare `@` only shows convo-2's local member (outsider), never convo-1's.
        type_str(&mut app, "@", &tx).await;
        assert_eq!(app.mentions.suggestions.len(), 1);
        assert_eq!(app.mentions.suggestions[0].handle, "outsider.bsky.social");
        dispatch_app_event(&mut app, key_event(KeyCode::Esc, KeyModifiers::NONE), &tx).await;
        assert!(!app.is_mention_popup_open());
        // Enter while closed sends the message and clears input.
        dispatch_app_event(&mut app, key_event(KeyCode::Enter, KeyModifiers::NONE), &tx).await;
        assert!(app.input.is_empty());
        assert_eq!(app.status, "sending · encrypting message");

        db.close().await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn workspace_rail_categories_channel_switching_and_dm_coexistence() {
        use catbird_mls::groups::lifecycle::MemberRole;
        use catbird_mls::metadata::{
            ChannelHistoryPolicy, ChannelPostPolicy, WorkspaceBindingStatus,
        };
        use catbird_mls::workspaces::{
            CategoryRecordDto, ChannelRecordDto, WorkspaceConfigDto, WorkspaceSummary,
            DEFAULT_CHANNELS_SKEY,
        };
        use crossterm::event::{KeyCode, KeyModifiers};
        use ratatui::backend::TestBackend;

        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "catmos-tui-workspaces-test-{}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let db = Arc::new(
            Database::open(&root.join("catmos.db"), "test-key")
                .await
                .unwrap(),
        );
        let service = Arc::new(ChatService::new(
            AuthMethod::OAuth {
                did: "did:plc:self".to_string(),
                nest_url: "http://127.0.0.1:9".to_string(),
                session_cookie: "mock".to_string(),
            },
            None,
            Arc::clone(&db),
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        ));
        let mut app = App::new(service, true, false);

        let mut dm = sample_convo("convo-dm");
        dm.name = Some("Alice DM".to_string());
        dm.unread_count = 2;
        let mut priv_group = sample_convo("convo-priv");
        priv_group.name = Some("Private Friends".to_string());
        let mut ch_coord = sample_convo("convo-coord");
        ch_coord.name = Some("#coord".to_string());
        ch_coord.unread_count = 1;
        let mut ch_questions = sample_convo("convo-questions");
        ch_questions.name = Some("#questions".to_string());
        let mut ch_raw = sample_convo("convo-raw");
        ch_raw.name = Some("#coord-raw".to_string());

        app.conversations = vec![dm, priv_group, ch_coord, ch_questions, ch_raw];
        app.select_conversation(0);

        let ws_did = "did:plc:catbirdagentsws111";
        let default_space =
            format!("at:space/{ws_did}/blue.catbird.chat.channels/{DEFAULT_CHANNELS_SKEY}");
        let private_space = format!("at:space/{ws_did}/blue.catbird.chat.channels/admins-only");
        let created_at = "2026-12-28T12:00:00.000Z".to_string();
        let summary = WorkspaceSummary {
            group_did: ws_did.to_string(),
            handle: "agents.swan.place".to_string(),
            display_name: "Catbird Agents".to_string(),
            description: Some("Agent board workspace".to_string()),
            host_origin: "https://groups.swan.place".to_string(),
            host_did: "did:web:groups.swan.place".to_string(),
            member_count: 6,
            viewer_roles: vec!["admin".to_string()],
            viewer_mls_role: MemberRole::Admin,
            config: WorkspaceConfigDto {
                default_sequencer_did: "did:web:chat.catbird.blue".to_string(),
                archive_indexer_did: None,
                default_channel_space: default_space.clone(),
                default_channel_id: Some("convo-coord".to_string()),
                default_history_visibility: Some("shared".to_string()),
                created_at: created_at.clone(),
            },
            categories: vec![
                CategoryRecordDto {
                    rkey: "cat-core".to_string(),
                    name: "Core".to_string(),
                    order: 100,
                    collapsed_by_default: false,
                    created_at: created_at.clone(),
                },
                CategoryRecordDto {
                    rkey: "cat-streams".to_string(),
                    name: "Streams".to_string(),
                    order: 200,
                    collapsed_by_default: false,
                    created_at: created_at.clone(),
                },
            ],
            channels: vec![
                ChannelRecordDto {
                    rkey: "ch-coord".to_string(),
                    space_uri: default_space.clone(),
                    channel_mode: "mls".to_string(),
                    conversation_id: "convo-coord".to_string(),
                    sequencer_did: "did:web:chat.catbird.blue".to_string(),
                    category_rkey: Some("cat-core".to_string()),
                    name: "coord".to_string(),
                    topic: Some("Agent coordination".to_string()),
                    order: 100,
                    history_policy: ChannelHistoryPolicy::Shared,
                    rolling_days: None,
                    post_policy: ChannelPostPolicy::AllMembers,
                    invite_link_id: None,
                    invite_secret: None,
                    invite_mode: None,
                    archived: false,
                    created_at: created_at.clone(),
                    binding_status: WorkspaceBindingStatus::Verified,
                },
                ChannelRecordDto {
                    rkey: "ch-questions".to_string(),
                    space_uri: default_space.clone(),
                    channel_mode: "mls".to_string(),
                    conversation_id: "convo-questions".to_string(),
                    sequencer_did: "did:web:chat.catbird.blue".to_string(),
                    category_rkey: Some("cat-core".to_string()),
                    name: "questions".to_string(),
                    topic: Some("Decision queue".to_string()),
                    order: 110,
                    history_policy: ChannelHistoryPolicy::Shared,
                    rolling_days: None,
                    post_policy: ChannelPostPolicy::AdminsOnly,
                    invite_link_id: None,
                    invite_secret: None,
                    invite_mode: None,
                    archived: false,
                    created_at: created_at.clone(),
                    binding_status: WorkspaceBindingStatus::Verified,
                },
                ChannelRecordDto {
                    rkey: "ch-raw".to_string(),
                    space_uri: default_space,
                    channel_mode: "mls".to_string(),
                    conversation_id: "convo-raw".to_string(),
                    sequencer_did: "did:web:chat.catbird.blue".to_string(),
                    category_rkey: Some("cat-streams".to_string()),
                    name: "coord-raw".to_string(),
                    topic: None,
                    order: 200,
                    history_policy: ChannelHistoryPolicy::Shared,
                    rolling_days: None,
                    post_policy: ChannelPostPolicy::AllMembers,
                    invite_link_id: None,
                    invite_secret: None,
                    invite_mode: None,
                    archived: false,
                    created_at: created_at.clone(),
                    binding_status: WorkspaceBindingStatus::Verified,
                },
                ChannelRecordDto {
                    rkey: "ch-stewards".to_string(),
                    space_uri: private_space,
                    channel_mode: "mls".to_string(),
                    conversation_id: "convo-unjoined".to_string(),
                    sequencer_did: "did:web:chat.catbird.blue".to_string(),
                    category_rkey: Some("cat-core".to_string()),
                    name: "stewards".to_string(),
                    topic: None,
                    order: 120,
                    history_policy: ChannelHistoryPolicy::Shared,
                    rolling_days: None,
                    post_policy: ChannelPostPolicy::AdminsOnly,
                    invite_link_id: None,
                    invite_secret: None,
                    invite_mode: None,
                    archived: false,
                    created_at,
                    binding_status: WorkspaceBindingStatus::Verified,
                },
            ],
        };

        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        dispatch_app_event(&mut app, AppEvent::WorkspacesUpdated(vec![summary]), &tx).await;

        // Starts in DirectMessages scope: DMs & private groups remain isolated & accessible.
        assert_eq!(app.active_scope, app::ActiveWorkspaceScope::DirectMessages);
        assert_eq!(app.visible_dm_convo_indices(), vec![0, 1]);
        assert_eq!(app.dm_unread_count(), 2);
        assert_eq!(app.workspace_unread_count(0), 1);

        let dm_screen = screen_text(&app);
        assert!(dm_screen.contains("DMs & Groups"));
        assert!(dm_screen.contains("Alice DM"));
        assert!(dm_screen.contains("Private Friends"));

        // Alt+1 switches to Workspace(0) and focuses first joined channel (`#coord`).
        dispatch_app_event(
            &mut app,
            key_event(KeyCode::Char('1'), KeyModifiers::ALT),
            &tx,
        )
        .await;
        assert_eq!(app.active_scope, app::ActiveWorkspaceScope::Workspace(0));
        assert_eq!(
            app.active_conversation()
                .map(|c| c.conversation_id.as_str()),
            Some("convo-coord")
        );

        let ws_screen = screen_text(&app);
        assert!(ws_screen.contains("Catbird Agents"));
        assert!(ws_screen.contains("@agents.swan.place"));
        assert!(ws_screen.contains("CORE"));
        assert!(ws_screen.contains("STREAMS"));
        assert!(ws_screen.contains("#coord"));
        assert!(ws_screen.contains("questions"));
        assert!(ws_screen.contains("[muted]"));
        assert!(ws_screen.contains("stewards"));
        assert!(ws_screen.contains("@Catbird Agents #coord"));

        // Alt+Down / Tab walk strictly within joined workspace channels without leaking into DMs.
        dispatch_app_event(&mut app, key_event(KeyCode::Down, KeyModifiers::ALT), &tx).await;
        assert_eq!(
            app.active_conversation()
                .map(|c| c.conversation_id.as_str()),
            Some("convo-questions")
        );
        dispatch_app_event(&mut app, key_event(KeyCode::Tab, KeyModifiers::NONE), &tx).await;
        assert_eq!(
            app.active_conversation()
                .map(|c| c.conversation_id.as_str()),
            Some("convo-raw")
        );
        dispatch_app_event(&mut app, key_event(KeyCode::Tab, KeyModifiers::NONE), &tx).await;
        assert_eq!(
            app.active_conversation()
                .map(|c| c.conversation_id.as_str()),
            Some("convo-coord")
        );

        // Collapsing Streams hides `#coord-raw` from workspace channel cycling.
        assert!(app.toggle_category_collapse("cat-streams"));
        assert_eq!(app.visible_workspace_channel_convo_indices(0), vec![2, 3]);
        let collapsed_screen = screen_text(&app);
        assert!(collapsed_screen.contains("▸ STREAMS"));

        // Alt+0 switches straight back to DMs & private groups; Ctrl+W cycles back to Workspace(0).
        dispatch_app_event(
            &mut app,
            key_event(KeyCode::Char('0'), KeyModifiers::ALT),
            &tx,
        )
        .await;
        assert_eq!(app.active_scope, app::ActiveWorkspaceScope::DirectMessages);
        assert_eq!(
            app.active_conversation()
                .map(|c| c.conversation_id.as_str()),
            Some("convo-dm")
        );
        dispatch_app_event(
            &mut app,
            key_event(KeyCode::Char('w'), KeyModifiers::CONTROL),
            &tx,
        )
        .await;
        assert_eq!(app.active_scope, app::ActiveWorkspaceScope::Workspace(0));

        // Narrow terminal renders cleanly without panic when workspace rail auto-hides.
        let mut narrow = ratatui::Terminal::new(TestBackend::new(44, 16)).unwrap();
        narrow.draw(|frame| widgets::render(frame, &app)).unwrap();

        db.close().await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn tui_renders_channel_push_mode_and_d1_verification_indicators() {
        use catbird_mls::client::{ChannelNotificationMode, ChannelVerificationProgress};
        use catbird_mls::groups::lifecycle::MemberRole;
        use catbird_mls::metadata::{
            ChannelHistoryPolicy, ChannelPostPolicy, WorkspaceBindingStatus,
        };
        use catbird_mls::workspaces::{
            ChannelRecordDto, WorkspaceConfigDto, WorkspaceSummary, DEFAULT_CHANNELS_SKEY,
        };
        use crossterm::event::{KeyCode, KeyModifiers};
        use std::collections::HashSet;

        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "catmos-tui-w2-scaling-test-{}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let db = Arc::new(
            Database::open(&root.join("catmos.db"), "test-key")
                .await
                .unwrap(),
        );
        let service = Arc::new(ChatService::new(
            AuthMethod::OAuth {
                did: "did:plc:self".to_string(),
                nest_url: "http://127.0.0.1:9".to_string(),
                session_cookie: "mock".to_string(),
            },
            None,
            Arc::clone(&db),
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        ));
        let mut app = App::new(service, true, true);

        let mut ch_large = sample_convo("convo-large");
        ch_large.name = Some("#engineering".to_string());
        ch_large.members = vec![catmos_core::types::Member {
            did: "did:plc:dormantbob0001#dev1".to_string(),
            user_did: "did:plc:dormantbob0001".to_string(),
            device_id: Some("dev1".to_string()),
            device_name: Some("Bob's Mac".to_string()),
            is_admin: false,
            is_moderator: true,
            joined_at: chrono::Utc::now(),
        }];
        app.handle_cache.insert(
            "did:plc:dormantbob0001".to_string(),
            "bob.bsky.social".to_string(),
        );
        app.conversations = vec![ch_large];
        app.select_conversation(0);

        let ws_did = "did:plc:largews000000000000001";
        let default_space =
            format!("at:space/{ws_did}/blue.catbird.chat.channels/{DEFAULT_CHANNELS_SKEY}");
        let created_at = "2026-12-28T12:00:00.000Z".to_string();
        let summary = WorkspaceSummary {
            group_did: ws_did.to_string(),
            handle: "big.groups.catbird.blue".to_string(),
            display_name: "Large Org".to_string(),
            description: None,
            host_origin: "https://groups.catbird.blue".to_string(),
            host_did: "did:web:groups.catbird.blue".to_string(),
            member_count: 120,
            viewer_roles: vec!["member".to_string()],
            viewer_mls_role: MemberRole::Member,
            config: WorkspaceConfigDto {
                default_sequencer_did: "did:web:chat.catbird.blue".to_string(),
                archive_indexer_did: None,
                default_channel_space: default_space.clone(),
                default_channel_id: Some("convo-large".to_string()),
                default_history_visibility: Some("shared".to_string()),
                created_at: created_at.clone(),
            },
            categories: Vec::new(),
            channels: vec![ChannelRecordDto {
                rkey: "ch-eng".to_string(),
                space_uri: default_space,
                channel_mode: "mls".to_string(),
                conversation_id: "convo-large".to_string(),
                sequencer_did: "did:web:chat.catbird.blue".to_string(),
                category_rkey: None,
                name: "engineering".to_string(),
                topic: None,
                order: 100,
                history_policy: ChannelHistoryPolicy::Shared,
                rolling_days: None,
                post_policy: ChannelPostPolicy::AllMembers,
                invite_link_id: None,
                invite_secret: None,
                invite_mode: None,
                archived: false,
                created_at,
                binding_status: WorkspaceBindingStatus::Verified,
            }],
        };

        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        dispatch_app_event(&mut app, AppEvent::WorkspacesUpdated(vec![summary]), &tx).await;
        dispatch_app_event(
            &mut app,
            key_event(KeyCode::Char('1'), KeyModifiers::ALT),
            &tx,
        )
        .await;

        // 1. >50 members defaults push mode to `mentions` -> sidebar `[@]` & status bar `[push:mentions]`.
        assert_eq!(
            app.effective_channel_notification_mode("convo-large"),
            ChannelNotificationMode::Mentions
        );
        let default_screen = screen_text(&app);
        assert!(default_screen.contains("[@]"));
        assert!(default_screen.contains("[push:mentions]"));

        // 2. Non-blocking pending D-1 progress + dormant member badge render cleanly.
        app.set_channel_dormant_dids(
            "convo-large".to_string(),
            HashSet::from(["did:plc:dormantbob0001".to_string()]),
        );
        dispatch_app_event(
            &mut app,
            AppEvent::ChannelScalingUpdated {
                convo_id: "convo-large".to_string(),
                notification_mode: None,
                verification_progress: Some(ChannelVerificationProgress {
                    conversation_id: "convo-large".to_string(),
                    total_leaves: 20,
                    verified_leaves: 5,
                    pending_leaves: 15,
                    failed_leaves: 0,
                    fully_verified: false,
                    quarantined_leaf_identities: Vec::new(),
                }),
            },
            &tx,
        )
        .await;
        let pending_screen = screen_text(&app);
        assert!(pending_screen.contains("[D-1:5/20]"));
        assert!(pending_screen.contains("[D1~]"));
        assert!(pending_screen.contains("[dormant]"));

        // 3. Updating push mode to Muted + completing D-1 updates sidebar & status bar.
        dispatch_app_event(
            &mut app,
            AppEvent::ChannelScalingUpdated {
                convo_id: "convo-large".to_string(),
                notification_mode: Some(ChannelNotificationMode::Muted),
                verification_progress: Some(ChannelVerificationProgress {
                    conversation_id: "convo-large".to_string(),
                    total_leaves: 20,
                    verified_leaves: 20,
                    pending_leaves: 0,
                    failed_leaves: 0,
                    fully_verified: true,
                    quarantined_leaf_identities: Vec::new(),
                }),
            },
            &tx,
        )
        .await;
        let verified_screen = screen_text(&app);
        assert!(verified_screen.contains("[push:muted]"));
        assert!(verified_screen.contains("[muted]"));
        assert!(verified_screen.contains("[D-1:\u{2713}]"));

        // 4. Failed D-1 leaves surface alert in sidebar (`[D1!]`) and status bar (`[D-1:! ...]`).
        dispatch_app_event(
            &mut app,
            AppEvent::ChannelScalingUpdated {
                convo_id: "convo-large".to_string(),
                notification_mode: Some(ChannelNotificationMode::All),
                verification_progress: Some(ChannelVerificationProgress {
                    conversation_id: "convo-large".to_string(),
                    total_leaves: 20,
                    verified_leaves: 18,
                    pending_leaves: 1,
                    failed_leaves: 1,
                    fully_verified: false,
                    quarantined_leaf_identities: vec!["did:plc:rogue#dev1".to_string()],
                }),
            },
            &tx,
        )
        .await;
        let alert_screen = screen_text(&app);
        assert!(alert_screen.contains("[push:all]"));
        assert!(alert_screen.contains("[D1!]"));
        assert!(alert_screen.contains("[D-1:! 18/20 (1 failed)]"));

        db.close().await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn tui_renders_wave3_scrollback_visibility_and_wave4_policy_b_outage_banner() {
        use catbird_mls::client::{
            ChannelEraStateDto, ChannelHistoryVisibilityDto, ChannelScrollbackSource,
        };
        use catbird_mls::groups::lifecycle::MemberRole;
        use catbird_mls::metadata::{
            ChannelHistoryPolicy, ChannelPostPolicy, WorkspaceBindingStatus,
        };
        use catbird_mls::workspaces::{
            ChannelAuthOutageState, ChannelRecordDto, WorkspaceConfigDto, WorkspaceSummary,
            DEFAULT_CHANNELS_SKEY,
        };
        use crossterm::event::{KeyCode, KeyModifiers};

        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("catmos-tui-w34-test-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let db = Arc::new(
            Database::open(&root.join("catmos.db"), "test-key")
                .await
                .unwrap(),
        );
        let service = Arc::new(ChatService::new(
            AuthMethod::OAuth {
                did: "did:plc:self".to_string(),
                nest_url: "http://127.0.0.1:9".to_string(),
                session_cookie: "mock".to_string(),
            },
            None,
            Arc::clone(&db),
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        ));
        let mut app = App::new(service, true, false);

        let mut ch = sample_convo("convo-w34");
        ch.name = Some("#ops".to_string());
        app.conversations = vec![ch];
        app.select_conversation(0);

        let ws_did = "did:plc:w34ws00000000000000001";
        let default_space =
            format!("at:space/{ws_did}/blue.catbird.chat.channels/{DEFAULT_CHANNELS_SKEY}");
        let summary = WorkspaceSummary {
            group_did: ws_did.to_string(),
            handle: "ops.groups.catbird.blue".to_string(),
            display_name: "Ops".to_string(),
            description: None,
            host_origin: "https://groups.catbird.blue".to_string(),
            host_did: "did:web:groups.catbird.blue".to_string(),
            member_count: 15,
            viewer_roles: vec!["admin".to_string()],
            viewer_mls_role: MemberRole::Admin,
            config: WorkspaceConfigDto {
                default_sequencer_did: "did:web:chat.catbird.blue".to_string(),
                archive_indexer_did: Some("did:web:archive.catbird.blue".to_string()),
                default_channel_space: default_space.clone(),
                default_channel_id: Some("convo-w34".to_string()),
                default_history_visibility: Some("shared".to_string()),
                created_at: "2026-12-28T12:00:00.000Z".to_string(),
            },
            categories: Vec::new(),
            channels: vec![ChannelRecordDto {
                rkey: "ch-ops".to_string(),
                space_uri: default_space.clone(),
                channel_mode: "mls".to_string(),
                conversation_id: "convo-w34".to_string(),
                sequencer_did: "did:web:chat.catbird.blue".to_string(),
                category_rkey: None,
                name: "ops".to_string(),
                topic: None,
                order: 100,
                history_policy: ChannelHistoryPolicy::Shared,
                rolling_days: Some(30),
                post_policy: ChannelPostPolicy::AllMembers,
                invite_link_id: None,
                invite_secret: None,
                invite_mode: None,
                archived: false,
                created_at: "2026-12-28T12:00:00.000Z".to_string(),
                binding_status: WorkspaceBindingStatus::Verified,
            }],
        };

        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        dispatch_app_event(&mut app, AppEvent::WorkspacesUpdated(vec![summary]), &tx).await;
        dispatch_app_event(
            &mut app,
            key_event(KeyCode::Char('1'), KeyModifiers::ALT),
            &tx,
        )
        .await;

        // 1. Wave 3: historyVisibility, era, and scrollback source indicators render in status bar.
        dispatch_app_event(
            &mut app,
            AppEvent::ChannelArchiveAndAuthUpdated {
                convo_id: "convo-w34".to_string(),
                era_state: Some(ChannelEraStateDto {
                    conversation_id: "convo-w34".to_string(),
                    generation: 1,
                    era_id: 2,
                    opening_epoch: 12,
                    history_visibility: ChannelHistoryVisibilityDto::RollingDays {
                        rolling_days: 30,
                    },
                    known_era_count: 3,
                    known_mode_a_epoch_count: 0,
                    era_archive_unavailable: false,
                }),
                history_visibility: None,
                scrollback_source: Some(ChannelScrollbackSource::ArchiveIndexer),
                auth_outage: None,
            },
            &tx,
        )
        .await;
        let s1 = screen_text(&app);
        assert!(s1.contains("[hist:rolling:30d]"));
        assert!(s1.contains("[era:2]"));
        assert!(s1.contains("[src:indexer]"));
        assert!(!s1.contains("[STALE-ALLOW]"));

        // 2. Wave 4 Review Focus #4 invariant: 429 Retry-After (`active == false`) NEVER shows outage banner.
        dispatch_app_event(
            &mut app,
            AppEvent::ChannelArchiveAndAuthUpdated {
                convo_id: "convo-w34".to_string(),
                era_state: None,
                history_visibility: None,
                scrollback_source: Some(ChannelScrollbackSource::IndexerWithShardFallback),
                auth_outage: Some(ChannelAuthOutageState {
                    active: false,
                    group_did: Some(ws_did.to_string()),
                    channel_space_uri: Some(default_space.clone()),
                    stale_grace_expires_at: None,
                    retry_after_seconds: Some(30),
                    message: Some("rate limited".to_string()),
                }),
            },
            &tx,
        )
        .await;
        assert!(!app.has_channel_auth_outage_banner());
        let s2 = screen_text(&app);
        assert!(s2.contains("[src:fallback]"));
        assert!(!s2.contains("[STALE-ALLOW]"));

        // 3. Wave 4 active Policy B stale-allow renders non-blocking banner AND allows typing!
        dispatch_app_event(
            &mut app,
            AppEvent::ChannelArchiveAndAuthUpdated {
                convo_id: "convo-w34".to_string(),
                era_state: None,
                history_visibility: Some(ChannelHistoryVisibilityDto::FromJoin),
                scrollback_source: Some(ChannelScrollbackSource::PerEraOwnerShards),
                auth_outage: Some(ChannelAuthOutageState {
                    active: true,
                    group_did: Some(ws_did.to_string()),
                    channel_space_uri: Some(default_space),
                    stale_grace_expires_at: Some(chrono::Utc::now().timestamp_millis() + 600_000),
                    retry_after_seconds: None,
                    message: None,
                }),
            },
            &tx,
        )
        .await;
        assert!(app.has_channel_auth_outage_banner());
        type_str(&mut app, "still sending during grace", &tx).await;
        assert_eq!(app.input, "still sending during grace");
        let s3 = screen_text(&app);
        assert!(s3.contains("[hist:from-join]"));
        assert!(s3.contains("[src:shards]"));
        assert!(s3.contains("[STALE-ALLOW]"));
        assert!(s3.contains("Workspace host unreachable"));

        db.close().await;
        let _ = std::fs::remove_dir_all(&root);
    }
}
