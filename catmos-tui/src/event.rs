use crossterm::event::{self, Event, KeyEvent};
use tokio::sync::mpsc;
use tracing::error;

use catmos_core::types::{Conversation, Message};
use catmos_core::unified_client::{
    PeerRepinProposalInfo, PlatformChangeEvent, RegisteredDeviceInfo,
};

/// Events the TUI main loop can receive.
#[derive(Debug)]
pub enum AppEvent {
    /// A keyboard event from crossterm.
    Key(KeyEvent),
    /// Periodic tick for UI refresh.
    Tick,
    /// Terminal was resized and needs a redraw.
    Resize,
    /// Local messages loaded asynchronously from SQLCipher for a conversation.
    MessagesLoaded {
        convo_id: String,
        generation: u64,
        advance_read_state: bool,
        result: Result<Vec<Message>, String>,
    },
    /// An incoming chat message (from WebSocket).
    ChatMessage { convo_id: String },
    /// The MLS epoch advanced for a conversation — re-fetch messages.
    EpochAdvanced { convo_id: String, new_epoch: u64 },
    /// The conversation list was updated.
    ConvoListUpdated(Vec<Conversation>),
    /// The MLS tree diverged for a conversation — needs silent repair.
    TreeDiverged { convo_id: String },
    /// The MLS group was reset by an admin — rejoin with new group ID.
    GroupReset {
        convo_id: String,
        new_group_id: String,
        reset_generation: u64,
    },
    /// Phase 2.5 indirect-trigger reset request — server has not minted a new
    /// group ID; this client may participate in the first-responder bootstrap
    /// race via the deferred-recovery loop after `RESET_PENDING` is persisted.
    /// `expected_new_mls_group_id` is `None` for indirect triggers (quorum,
    /// sweep, inline 409/404) and `Some(_)` for admin/bootstrap direct flows.
    ResetRequested {
        convo_id: String,
        crypto_session_id: String,
        generation: i64,
        trigger: String,
        request_event_id: String,
        expected_new_mls_group_id: Option<String>,
    },
    /// Background sync completed — refresh conversation list.
    SyncCompleted,
    /// A message we sent was confirmed by the server.
    MessageSent { convo_id: String, seq: u64 },
    /// A message send failed.
    SendFailed(String),
    /// Unified `CatbirdMlsClient` reactive state/security change (`P0 S4`).
    PlatformChange(PlatformChangeEvent),
    /// Refreshed account device inventory (`P0 S4` banner state).
    DevicesUpdated {
        devices: Vec<RegisteredDeviceInfo>,
        local_pending: bool,
    },
    /// Non-blocking peer mailbox re-pin proposal fetched for review.
    PeerRepinProposed(PeerRepinProposalInfo),
    /// An error to display in the status bar.
    Error(String),
}

/// Manages the event channel: polls crossterm for key events and ticks,
/// and exposes an `UnboundedSender` for injecting external events (WS messages, etc.).
pub struct EventLoop {
    rx: mpsc::UnboundedReceiver<AppEvent>,
}

impl EventLoop {
    /// Spawn the event loop.
    ///
    /// `tick_rate` — how often to emit `Tick` events (in milliseconds).
    ///
    /// Returns `(EventLoop, UnboundedSender)`. The sender can be cloned and given
    /// to WebSocket tasks or other async producers.
    pub fn new(tick_rate_ms: u64) -> (Self, mpsc::UnboundedSender<AppEvent>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let event_tx = tx.clone();

        let tick_rate = std::time::Duration::from_millis(tick_rate_ms);

        tokio::spawn(async move {
            loop {
                // Poll crossterm with a timeout equal to tick_rate
                let has_event = tokio::task::spawn_blocking({
                    let tick = tick_rate;
                    move || event::poll(tick).unwrap_or(false)
                })
                .await
                .unwrap_or(false);

                if has_event {
                    // Read the event (non-blocking since poll said one is ready)
                    let read_result = tokio::task::spawn_blocking(event::read).await;

                    match read_result {
                        Ok(Ok(Event::Key(key))) => {
                            if event_tx.send(AppEvent::Key(key)).is_err() {
                                return; // receiver dropped
                            }
                        }
                        Ok(Ok(Event::Resize(_, _))) => {
                            if event_tx.send(AppEvent::Resize).is_err() {
                                return; // receiver dropped
                            }
                        }
                        Ok(Err(e)) => {
                            error!("crossterm read error: {e}");
                        }
                        Err(e) => {
                            error!("crossterm blocking task panicked: {e}");
                        }
                        _ => {} // mouse, resize, etc. — ignore for now
                    }
                } else {
                    // Timeout elapsed — send a tick
                    if event_tx.send(AppEvent::Tick).is_err() {
                        return;
                    }
                }
            }
        });

        (Self { rx }, tx)
    }

    /// Wait for the next event.
    pub async fn next(&mut self) -> Option<AppEvent> {
        self.rx.recv().await
    }
}
