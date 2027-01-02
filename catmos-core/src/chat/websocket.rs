use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use petrel_catbird::generated::blue::catbird::chat::defs::{
    ProtocolEventPayload, SubscriptionMessage,
};
use petrel_core::{FromValue, SubscriptionFrame, Value};
use serde::Deserialize;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_tungstenite::tungstenite;
use tracing::{error, info, warn};

/// Raw GroupResetEvent fields for manual DAG-CBOR deserialization.
/// The generated `SubscriptionMessage` does not yet include this variant,
/// so we parse it from the decoded payload when its short-name header is present.
#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct RawGroupResetEvent {
    convo_id: String,
    new_group_id: String,
    reset_generation: u64,
    reset_by: String,
    cipher_suite: String,
    reason: Option<String>,
}

/// Raw ResetRequestedEvent fields for manual DAG-CBOR deserialization.
///
/// Phase 2.5 indirect-trigger SSE event (`docs/plans/phase-2-5-indirect-funneling.md`
/// §3): an indirect trigger (quorum vote, system sweep, inline 409/404) has
/// requested a crypto session reset. The server has NOT minted a new MLS
/// group id; subscribed clients are invited to elect a first responder.
///
/// The generated `SubscriptionMessage` does not yet include this variant
/// as a top-level message. We decode its legacy short-name form like the
/// `RawGroupResetEvent` pattern above.
#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct RawResetRequestedEvent {
    convo_id: String,
    crypto_session_id: String,
    /// `i64` to match the lexicon `integer` width and the orchestrator-side
    /// `record_reset_requested(reset_generation: i32, ..)` signature in
    /// `catbird-mls/src/orchestrator/recovery.rs:1387` (we narrow at the call
    /// site after a range check).
    generation: i64,
    /// Lexicon `knownValues`: `quorum_vote | system_sweep | inline_commit_409
    /// | inline_groupinfo_404`. Logged for observability (Stage 1
    /// `phase_2_5_path = "request_only"`); not parsed into an enum here per
    /// the orchestrator-side comment at recovery.rs:1373.
    trigger: String,
    /// Server-side opaque id of the `crypto_session_reset_requested`
    /// delivery_event. Deterministic dedup key (plan §3 idempotency scheme).
    request_event_id: String,
    /// Usually `None` for indirect triggers (locked decision §1: server never
    /// mints `mls_group_id` outside the chokepoint). Admin/bootstrap direct
    /// flows may set it.
    expected_new_mls_group_id: Option<String>,
    #[allow(dead_code)]
    reason: Option<String>,
    #[allow(dead_code)]
    requested_at: Option<String>,
}

use super::service::ChatService;
use crate::error::{CatmosError, Result};

/// Events emitted by the WebSocket subscription.
#[derive(Debug, Clone)]
pub enum WsEvent {
    /// A new message was received (convo_id, plaintext, sender_did).
    Message {
        convo_id: String,
        plaintext: String,
        sender_did: Option<String>,
        message_id: String,
        epoch: u64,
        seq: u64,
    },
    /// Typing indicator (convo_id, sender_did, is_typing).
    Typing {
        convo_id: String,
        sender_did: String,
        is_typing: bool,
    },
    /// A member joined a conversation.
    MemberJoined {
        convo_id: String,
        member_did: String,
    },
    /// A member left a conversation.
    MemberLeft {
        convo_id: String,
        member_did: String,
    },
    /// The MLS epoch advanced for a conversation.
    EpochAdvanced { convo_id: String, new_epoch: u64 },
    /// A reaction was received.
    Reaction {
        convo_id: String,
        message_id: String,
        emoji: String,
        sender_did: String,
    },
    /// The MLS tree changed for a conversation (server canonical tree updated).
    TreeChanged {
        convo_id: String,
        confirmation_tag: String,
        epoch: u64,
    },
    /// The MLS group was reset by an admin — clients must rejoin with a new group ID.
    GroupReset {
        convo_id: String,
        new_group_id: String,
        reset_generation: u64,
        reset_by: String,
        cipher_suite: String,
        reason: Option<String>,
    },
    /// Phase 2.5 indirect-trigger reset request
    /// (`docs/plans/phase-2-5-indirect-funneling.md` §3, §5 Stage 2).
    ///
    /// The server has not minted a new group id; subscribed clients race to
    /// produce one via `bootstrapResetGroup` / `commitGroupChange`. Our local
    /// handler `ChatService::handle_reset_requested_event` mints a candidate
    /// id and persists `RESET_PENDING`; the existing deferred-recovery loop
    /// drives the first-responder bootstrap.
    ResetRequested {
        convo_id: String,
        crypto_session_id: String,
        generation: i64,
        trigger: String,
        request_event_id: String,
        expected_new_mls_group_id: Option<String>,
    },
    /// An error occurred on the WebSocket.
    Error(String),
    /// The WebSocket is reconnecting.
    Reconnecting,
}

/// Time allowed for the WebSocket handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// The server pings every 30s, so this long without any frame means the
/// connection is gone.
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// Time allowed to flush a WebSocket `Pong` frame before treating the socket as dead.
const PONG_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// A connection that lasted this long resets the reconnect backoff.
const STABLE_CONNECTION: Duration = Duration::from_secs(60);

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Disposition of a single incoming WebSocket frame.
#[derive(Debug)]
enum FrameDisposition {
    Emit(WsEvent),
    Ignore,
    Reconnect,
}

enum ParsedWireFrame {
    Message(SubscriptionMessage),
    Legacy(WsEvent),
    InfoOrUnknownOp,
    Error,
    Unrecognized,
}

/// Return true if a `CatbirdMlsClient::apply_realtime_event_frame` error indicates
/// the subscription stream/cursor/ticket itself is invalid and requires closing the
/// WebSocket to reconnect with a freshly minted ticket.
///
/// Conversation-scoped failures (`MLSError::SyncIncomplete`) and transient per-entry
/// errors must keep the WebSocket open so a single broken conversation never triggers
/// an infinite reconnect loop.
fn should_reconnect_after_realtime_error(err: &catbird_mls::MLSError) -> bool {
    match err {
        catbird_mls::MLSError::ContextClosed => true,
        catbird_mls::MLSError::InvalidState(msg) => {
            msg.starts_with("SubscriptionStreamError:")
                || matches!(
                    msg.as_str(),
                    "CursorExpired"
                        | "InvalidCursor"
                        | "InvalidTicket"
                        | "InventoryIncomplete"
                        | "InventorySessionExpired"
                        | "InventorySessionMismatch"
                        | "ProtocolUpgradeRequired"
                        | "DeviceBindingMismatch"
                )
        }
        _ => false,
    }
}

impl ChatService {
    /// Subscribe to real-time events via WebSocket.
    ///
    /// Returns an unbounded receiver that emits `WsEvent`s, without waiting for
    /// a connection. A background task connects and reconnects with exponential
    /// backoff (max 30s), retrying a failed first attempt like any later one,
    /// until the receiver is dropped. Fails only if chat is not enabled.
    pub async fn subscribe(&self) -> Result<mpsc::UnboundedReceiver<WsEvent>> {
        self.require_unified_client().await?;
        let mint_service = self.clone();
        let frame_service = self.clone();
        Ok(subscribe_with_handler(
            move || {
                let service = mint_service.clone();
                async move { service.mint_subscription_url().await }
            },
            move |data| {
                let service = frame_service.clone();
                async move { service.process_subscription_frame(data).await }
            },
        ))
    }

    /// Get a WebSocket URL carrying a fresh ticket from the shared chat SDK.
    ///
    /// Tickets are single use, so call this for every connection. Never log the
    /// returned URL.
    async fn mint_subscription_url(&self) -> Result<String> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let sdk = Arc::clone(unified.sdk());
        let bundle = tokio::task::spawn_blocking(move || sdk.prepare_subscription_ticket())
            .await
            .map_err(|e| CatmosError::Other(format!("join prepare_subscription_ticket: {e}")))??;
        let bundle: serde_json::Value = serde_json::from_str(&bundle)
            .map_err(|e| CatmosError::WebSocket(format!("invalid subscription ticket: {e}")))?;
        bundle["wsUrl"]
            .as_str()
            .filter(|url| !url.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| CatmosError::WebSocket("subscription ticket has no wsUrl".into()))
    }

    /// Apply a raw WebSocket frame through `CatbirdMlsClient::apply_realtime_event_frame`
    /// so inline messages/commits decrypt into SQLCipher, stream cursors advance, and
    /// `op == -1` stream errors clear stale cached inventory sessions before reconnecting.
    async fn process_subscription_frame(&self, data: Vec<u8>) -> FrameDisposition {
        if data.is_empty() {
            return FrameDisposition::Ignore;
        }
        match parse_wire_frame(&data) {
            ParsedWireFrame::Error => {
                if let Some(unified) = self.unified_client().await {
                    let sdk = Arc::clone(unified.sdk());
                    let _ =
                        tokio::task::spawn_blocking(move || sdk.apply_realtime_event_frame(&data))
                            .await;
                }
                FrameDisposition::Reconnect
            }
            ParsedWireFrame::InfoOrUnknownOp => {
                if let Some(unified) = self.unified_client().await {
                    let sdk = Arc::clone(unified.sdk());
                    let _ =
                        tokio::task::spawn_blocking(move || sdk.apply_realtime_event_frame(&data))
                            .await;
                }
                FrameDisposition::Ignore
            }
            ParsedWireFrame::Legacy(ws_event) => FrameDisposition::Emit(ws_event),
            ParsedWireFrame::Message(SubscriptionMessage::TypingEvent(evt)) => {
                FrameDisposition::Emit(WsEvent::Typing {
                    convo_id: evt.conversation_id.to_string(),
                    sender_did: evt.actor_did.to_string(),
                    is_typing: evt.is_typing,
                })
            }
            ParsedWireFrame::Message(SubscriptionMessage::EventEnvelope(env)) => {
                let is_quiet_cursor_only = matches!(
                    env.payload,
                    ProtocolEventPayload::WatermarkEvent(_)
                        | ProtocolEventPayload::WelcomeDispositionEvent(_)
                );
                if let Some(unified) = self.unified_client().await {
                    self.refresh_unified_bearer(&unified).await;
                    let sdk = Arc::clone(unified.sdk());
                    let raw = data;
                    match tokio::task::spawn_blocking(move || sdk.apply_realtime_event_frame(&raw))
                        .await
                    {
                        Ok(Ok(_applied)) => {}
                        Ok(Err(err)) => {
                            if should_reconnect_after_realtime_error(&err) {
                                warn!(
                                    "Realtime subscription stream error ({err}); reconnecting with fresh ticket"
                                );
                                return FrameDisposition::Reconnect;
                            }
                            warn!(
                                "Realtime event frame apply warning (keeping WebSocket open): {err}"
                            );
                        }
                        Err(join_err) => {
                            error!("join apply_realtime_event_frame: {join_err}");
                            return FrameDisposition::Reconnect;
                        }
                    }
                    if !is_quiet_cursor_only {
                        let _ = self.hydrate_unified_conversations(&unified).await;
                    }
                }
                match convert_event(SubscriptionMessage::EventEnvelope(env)) {
                    Some(event) => FrameDisposition::Emit(event),
                    None => FrameDisposition::Ignore,
                }
            }
            ParsedWireFrame::Unrecognized => {
                if data.iter().copied().find(|b| !b.is_ascii_whitespace()) == Some(b'{') {
                    if let Some(unified) = self.unified_client().await {
                        self.refresh_unified_bearer(&unified).await;
                        let sdk = Arc::clone(unified.sdk());
                        match tokio::task::spawn_blocking(move || {
                            sdk.apply_realtime_event_frame(&data)
                        })
                        .await
                        {
                            Ok(Ok(applied)) => {
                                if applied > 0 {
                                    let _ = self.hydrate_unified_conversations(&unified).await;
                                    return FrameDisposition::Emit(WsEvent::EpochAdvanced {
                                        convo_id: String::new(),
                                        new_epoch: 0,
                                    });
                                }
                                return FrameDisposition::Ignore;
                            }
                            Ok(Err(err)) if should_reconnect_after_realtime_error(&err) => {
                                warn!("Realtime JSON stream error ({err}); reconnecting");
                                return FrameDisposition::Reconnect;
                            }
                            Ok(Err(err)) => {
                                warn!("Realtime JSON frame warning: {err}");
                                return FrameDisposition::Ignore;
                            }
                            Err(join_err) => {
                                error!("join apply_realtime_event_frame: {join_err}");
                                return FrameDisposition::Reconnect;
                            }
                        }
                    }
                }
                FrameDisposition::Ignore
            }
        }
    }
}

/// Run the subscription in a background task with pure wire-level decoding,
/// calling `mint` for a new URL before every connection.
#[cfg(test)]
fn subscribe_with<M, F>(mint: M) -> mpsc::UnboundedReceiver<WsEvent>
where
    M: Fn() -> F + Send + 'static,
    F: Future<Output = Result<String>> + Send + 'static,
{
    subscribe_with_handler(mint, |data| async move {
        match decode_event(&data) {
            Ok(Some(event)) => FrameDisposition::Emit(event),
            Ok(None) => FrameDisposition::Ignore,
            Err(()) => FrameDisposition::Reconnect,
        }
    })
}

/// Run the subscription in a background task, calling `mint` for a new URL
/// before every connection and `handle_frame` for each incoming payload frame.
fn subscribe_with_handler<M, MF, H, HF>(
    mint: M,
    handle_frame: H,
) -> mpsc::UnboundedReceiver<WsEvent>
where
    M: Fn() -> MF + Send + 'static,
    MF: Future<Output = Result<String>> + Send + 'static,
    H: Fn(Vec<u8>) -> HF + Send + Sync + 'static,
    HF: Future<Output = FrameDisposition> + Send + 'static,
{
    let (tx, rx) = mpsc::unbounded_channel();
    let handle_frame = Arc::new(handle_frame);

    tokio::spawn(async move {
        let events = tx.clone();
        // `move` so the loop owns `mint`, which then needs only to be `Send`.
        let reconnect_loop = async move {
            let mut attempt: u32 = 0;
            loop {
                match connect(mint()).await {
                    Ok(stream) => {
                        info!("WebSocket connected");
                        let connected_at = Instant::now();
                        read_events(stream, &events, handle_frame.as_ref()).await;
                        if connected_at.elapsed() >= STABLE_CONNECTION {
                            attempt = 0;
                        }
                    }
                    Err(e) => warn!("WebSocket connection attempt failed: {e}"),
                }

                // ── Reconnect with exponential backoff ──────────────────
                attempt = attempt.saturating_add(1);
                let backoff_secs = std::cmp::min(2u64.saturating_pow(attempt), 30);
                let _ = events.send(WsEvent::Reconnecting);
                info!("WebSocket reconnecting in {backoff_secs}s (attempt {attempt})");
                tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
            }
        };
        tokio::select! {
            () = tx.closed() => {}
            () = reconnect_loop => {}
        }
    });

    rx
}

/// Mint a URL and open the WebSocket. Errors never include the URL, which
/// carries the ticket.
async fn connect(mint: impl Future<Output = Result<String>>) -> Result<WsStream> {
    let url = mint.await?;
    let (stream, _) = tokio::time::timeout(CONNECT_TIMEOUT, tokio_tungstenite::connect_async(url))
        .await
        .map_err(|_| CatmosError::WebSocket("Connection timed out".into()))?
        .map_err(|e| match e {
            // URL errors can quote the whole URL.
            tungstenite::Error::Url(_) => {
                CatmosError::WebSocket("Connection failed: unusable URL".into())
            }
            e => CatmosError::WebSocket(format!("Connection failed: {e}")),
        })?;
    Ok(stream)
}

/// Forward events from one connection until it ends.
async fn read_events<H, HF>(stream: WsStream, tx: &mpsc::UnboundedSender<WsEvent>, handle_frame: &H)
where
    H: Fn(Vec<u8>) -> HF + Send + Sync,
    HF: Future<Output = FrameDisposition> + Send,
{
    let (mut write, mut read) = stream.split();

    loop {
        let msg_result = match tokio::time::timeout(IDLE_TIMEOUT, read.next()).await {
            Ok(Some(msg_result)) => msg_result,
            Ok(None) => {
                info!("WebSocket stream ended");
                return;
            }
            Err(_) => {
                warn!(
                    "No frame from the server in {}s; reconnecting",
                    IDLE_TIMEOUT.as_secs()
                );
                return;
            }
        };
        match msg_result {
            Ok(tungstenite::Message::Binary(data)) => match handle_frame(data.to_vec()).await {
                FrameDisposition::Emit(event) => {
                    if tx.send(event).is_err() {
                        return;
                    }
                }
                FrameDisposition::Ignore => {}
                FrameDisposition::Reconnect => {
                    warn!("Subscription error frame; reconnecting");
                    let _ = write.close().await;
                    return;
                }
            },
            Ok(tungstenite::Message::Text(text)) => {
                match handle_frame(text.as_bytes().to_vec()).await {
                    FrameDisposition::Emit(event) => {
                        if tx.send(event).is_err() {
                            return;
                        }
                    }
                    FrameDisposition::Ignore => {}
                    FrameDisposition::Reconnect => {
                        warn!("Subscription text error frame; reconnecting");
                        let _ = write.close().await;
                        return;
                    }
                }
            }
            Ok(tungstenite::Message::Ping(data)) => {
                match tokio::time::timeout(
                    PONG_WRITE_TIMEOUT,
                    write.send(tungstenite::Message::Pong(data)),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        warn!("Failed to send pong: {e}; reconnecting");
                        return;
                    }
                    Err(_) => {
                        warn!(
                            "Timed out sending pong after {}s; reconnecting",
                            PONG_WRITE_TIMEOUT.as_secs()
                        );
                        return;
                    }
                }
            }
            Ok(tungstenite::Message::Close(_)) => {
                info!("WebSocket closed by server");
                return;
            }
            Err(e) => {
                error!("WebSocket error: {e}");
                return;
            }
            _ => {}
        }
    }
}

/// Convert a decoded subscription message when the terminal client handles it.
fn convert_event(event: SubscriptionMessage) -> Option<WsEvent> {
    match event {
        SubscriptionMessage::EventEnvelope(env) => match env.payload {
            ProtocolEventPayload::MessageAvailableEvent(msg_evt) => Some(WsEvent::Message {
                convo_id: msg_evt.conversation_id.to_string(),
                plaintext: String::new(),
                sender_did: None,
                message_id: String::new(),
                epoch: 0,
                seq: msg_evt.seq.max(0) as u64,
            }),
            ProtocolEventPayload::ConversationChangedEvent(evt) => Some(WsEvent::EpochAdvanced {
                convo_id: evt.conversation_id.to_string(),
                new_epoch: 0,
            }),
            ProtocolEventPayload::ResetRequestedEvent(evt) => Some(WsEvent::ResetRequested {
                convo_id: evt.conversation_id.to_string(),
                crypto_session_id: String::new(),
                generation: 0,
                trigger: "reset_requested".to_string(),
                request_event_id: evt.reset_request_id.to_string(),
                expected_new_mls_group_id: None,
            }),
            ProtocolEventPayload::JoinRequestEvent(evt) => Some(WsEvent::EpochAdvanced {
                convo_id: evt.conversation_id.to_string(),
                new_epoch: 0,
            }),
            ProtocolEventPayload::WatermarkEvent(_)
            | ProtocolEventPayload::WelcomeDispositionEvent(_) => None,
            ProtocolEventPayload::ConversationClosedEvent(_)
            | ProtocolEventPayload::WelcomeAvailableEvent(_)
            | ProtocolEventPayload::LeafRecoveryEvent(_)
            | ProtocolEventPayload::LeaveRequestEvent(_)
            | ProtocolEventPayload::AccessEndedEvent(_) => Some(WsEvent::EpochAdvanced {
                convo_id: String::new(),
                new_epoch: 0,
            }),
        },
        SubscriptionMessage::TypingEvent(evt) => Some(WsEvent::Typing {
            convo_id: evt.conversation_id.to_string(),
            sender_did: evt.actor_did.to_string(),
            is_typing: evt.is_typing,
        }),
    }
}

fn parse_wire_frame(data: &[u8]) -> ParsedWireFrame {
    let (message_type, payload) = match petrel_core::decode_frame(data) {
        Ok(SubscriptionFrame::Message {
            message_type,
            payload,
            ..
        }) => (message_type, payload),
        Ok(SubscriptionFrame::Error { .. }) => return ParsedWireFrame::Error,
        Ok(SubscriptionFrame::UnknownOperation { .. }) => return ParsedWireFrame::InfoOrUnknownOp,
        Err(_) => {
            // Earlier servers also sent a CBOR header followed by a JSON body.
            // Retain that format without relaxing the operation or frame limit.
            if data.len() > petrel_core::MAXIMUM_FRAME_BYTES {
                return ParsedWireFrame::Unrecognized;
            }
            let Ok((Value::Object(header), body)) = petrel_core::dagcbor::decode_prefix_with(
                data,
                petrel_core::dagcbor::Limits::STANDARD,
            ) else {
                return ParsedWireFrame::Unrecognized;
            };
            if header.get("op") != Some(&Value::Integer(1)) {
                return ParsedWireFrame::Unrecognized;
            }
            let Some(t) = header.get("t").and_then(Value::as_str) else {
                return ParsedWireFrame::Unrecognized;
            };
            let Ok(Value::Object(mut payload)) = Value::from_json_data_model(body) else {
                return ParsedWireFrame::Unrecognized;
            };
            payload.insert("$type".into(), Value::String(t.to_owned()));
            (t.to_owned(), Value::Object(payload))
        }
    };
    match message_type.as_str() {
        "blue.catbird.chat.defs#info" | "blue.catbird.chat.subscribeEvents#info" | "#info" => {
            ParsedWireFrame::InfoOrUnknownOp
        }
        "#groupResetEvent" | "#resetRequestedEvent" => {
            match decode_legacy_event(&message_type, &payload) {
                Some(ws_event) => ParsedWireFrame::Legacy(ws_event),
                None => ParsedWireFrame::Unrecognized,
            }
        }
        _ => match SubscriptionMessage::from_value(payload) {
            Ok(msg) => ParsedWireFrame::Message(msg),
            Err(_) => ParsedWireFrame::Unrecognized,
        },
    }
}

/// Attempt to decode a raw framed binary message for event types not yet in the
/// generated `SubscriptionMessage` enum. Returns `Some(WsEvent)` on success.
#[cfg(test)]
fn decode_event(data: &[u8]) -> std::result::Result<Option<WsEvent>, ()> {
    match parse_wire_frame(data) {
        ParsedWireFrame::Error => Err(()),
        ParsedWireFrame::InfoOrUnknownOp | ParsedWireFrame::Unrecognized => Ok(None),
        ParsedWireFrame::Legacy(ev) => Ok(Some(ev)),
        ParsedWireFrame::Message(msg) => Ok(convert_event(msg)),
    }
}

fn decode_legacy_event(message_type: &str, payload: &Value) -> Option<WsEvent> {
    let body = serde_json::to_value(payload).ok()?;
    match message_type {
        "#groupResetEvent" => {
            let raw: RawGroupResetEvent = serde_json::from_value(body).ok()?;
            info!(
                "WS GroupResetEvent: convo={} new_group={} gen={} by={}",
                raw.convo_id, raw.new_group_id, raw.reset_generation, raw.reset_by
            );
            Some(WsEvent::GroupReset {
                convo_id: raw.convo_id,
                new_group_id: raw.new_group_id,
                reset_generation: raw.reset_generation,
                reset_by: raw.reset_by,
                cipher_suite: raw.cipher_suite,
                reason: raw.reason,
            })
        }
        "#resetRequestedEvent" => {
            let raw: RawResetRequestedEvent = serde_json::from_value(body).ok()?;
            info!(
                phase_2_5_path = "request_only",
                "WS ResetRequestedEvent: convo={} crypto_session={} gen={} trigger={} request_event_id={} expected_new_group={}",
                raw.convo_id,
                raw.crypto_session_id,
                raw.generation,
                raw.trigger,
                raw.request_event_id,
                raw.expected_new_mls_group_id
                    .as_deref()
                    .unwrap_or("<none>")
            );
            Some(WsEvent::ResetRequested {
                convo_id: raw.convo_id,
                crypto_session_id: raw.crypto_session_id,
                generation: raw.generation,
                trigger: raw.trigger,
                request_event_id: raw.request_event_id,
                expected_new_mls_group_id: raw.expected_new_mls_group_id,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    //! Wire fixtures independently encode the header and payload like the server.
    use super::*;
    use serde::Serialize;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use std::time::Duration;

    fn try_decode_unknown_event(data: &[u8]) -> Option<WsEvent> {
        decode_event(data).ok().flatten()
    }

    #[derive(Serialize)]
    struct TestEventHeader<'a> {
        op: i64,
        t: &'a str,
    }

    /// Encode a frame with the given header type and body.
    fn frame<B: Serialize>(t: &str, body: &B) -> Vec<u8> {
        let mut buf = Vec::new();
        serde_ipld_dagcbor::ser::to_vec(&TestEventHeader { op: 1, t })
            .unwrap()
            .into_iter()
            .for_each(|b| buf.push(b));
        serde_ipld_dagcbor::ser::to_vec(body)
            .unwrap()
            .into_iter()
            .for_each(|b| buf.push(b));
        buf
    }

    #[test]
    fn canonical_typing_header_supplies_the_body_discriminator() {
        let event = frame(
            "blue.catbird.chat.defs#typingEvent",
            &serde_json::json!({
                "typingId":"typing", "conversationId": "room", "actorDid": "did:plc:z72i7hdynmk6r22z27h6tvur", "actorDeviceId":"device", "isTyping": true, "expiresAt":"2026-11-27T15:00:00Z",
            }),
        );
        assert!(
            matches!(decode_event(&event), Ok(Some(WsEvent::Typing { convo_id, is_typing: true, .. })) if convo_id == "room")
        );
    }

    #[test]
    fn join_request_event_envelope_decodes_cleanly_without_wedging() {
        let convo_id = "11111111-1111-4111-8111-111111111111";
        let event = frame(
            "blue.catbird.chat.defs#eventEnvelope",
            &serde_json::json!({
                "previousCursor": "cur-join-req-0",
                "cursor": "cur-join-req-1",
                "createdAt": "2026-12-02T12:00:00.000Z",
                "payload": {
                    "$type": "blue.catbird.chat.defs#joinRequestEvent",
                    "kind": "requested",
                    "conversationId": convo_id,
                    "sequencerDid": "did:web:chat.catbird.blue",
                    "inviteLinkId": "22222222-2222-4222-8222-222222222222",
                    "joinRequestId": "33333333-3333-4333-8333-333333333333",
                    "requesterDid": "did:plc:z72i7hdynmk6r22z27h6tvur"
                }
            }),
        );
        assert!(matches!(
            decode_event(&event),
            Ok(Some(WsEvent::EpochAdvanced { convo_id: id, new_epoch: 0 })) if id == convo_id
        ));
        assert!(catbird_mls::client::REQUIRED_LABYRINTH_OAUTH_SCOPES
            .iter()
            .any(|scope| scope.contains("collection=blue.catbird.partridge.inviteLinkSecret")));
    }

    /// Accept `count` sockets, send one typing event on socket `n` for
    /// `room-n`, then close it.
    async fn serve_typing_events(listener: tokio::net::TcpListener, count: usize) {
        for n in 1..=count {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let bytes = frame(
                "blue.catbird.chat.defs#typingEvent",
                &serde_json::json!({
                    "typingId": "typing", "conversationId": format!("room-{n}"),
                    "actorDid":"did:plc:z72i7hdynmk6r22z27h6tvur", "actorDeviceId":"device",
                    "isTyping":true, "expiresAt":"2026-11-27T15:00:00Z"
                }),
            );
            socket
                .send(tungstenite::Message::Binary(bytes.into()))
                .await
                .unwrap();
            socket.close(None).await.unwrap();
        }
    }

    fn is_typing_in(event: Option<WsEvent>, room: &str) -> bool {
        matches!(event, Some(WsEvent::Typing { convo_id, .. }) if convo_id == room)
    }

    #[tokio::test]
    async fn reconnect_mints_another_ticket_and_decodes_the_next_socket() {
        let ws = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("ws://{}", ws.local_addr().unwrap());
        let sockets = tokio::spawn(serve_typing_events(ws, 2));
        let mints = Arc::new(AtomicUsize::new(0));
        let minted = mints.clone();
        let mut events = subscribe_with(move || {
            minted.fetch_add(1, Ordering::SeqCst);
            let endpoint = endpoint.clone();
            async move { Ok(endpoint) }
        });
        tokio::time::timeout(Duration::from_secs(12), async {
            assert!(is_typing_in(events.recv().await, "room-1"));
            assert!(matches!(events.recv().await, Some(WsEvent::Reconnecting)));
            assert!(is_typing_in(events.recv().await, "room-2"));
        })
        .await
        .unwrap();
        assert_eq!(mints.load(Ordering::SeqCst), 2);
        drop(events);
        sockets.await.unwrap();
    }

    #[tokio::test]
    async fn first_ticket_failure_is_retried() {
        let ws = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("ws://{}", ws.local_addr().unwrap());
        let sockets = tokio::spawn(serve_typing_events(ws, 1));
        let mints = Arc::new(AtomicUsize::new(0));
        let minted = mints.clone();
        let mut events = subscribe_with(move || {
            let earlier = minted.fetch_add(1, Ordering::SeqCst);
            let endpoint = endpoint.clone();
            async move {
                if earlier == 0 {
                    return Err(CatmosError::WebSocket("no ticket yet".into()));
                }
                Ok(endpoint)
            }
        });
        tokio::time::timeout(Duration::from_secs(12), async {
            assert!(matches!(events.recv().await, Some(WsEvent::Reconnecting)));
            assert!(is_typing_in(events.recv().await, "room-1"));
        })
        .await
        .unwrap();
        assert_eq!(mints.load(Ordering::SeqCst), 2);
        drop(events);
        sockets.await.unwrap();
    }

    #[tokio::test]
    async fn subscription_ticket_uses_a_real_inventory_session() {
        use crate::auth::AuthMethod;
        use crate::storage::{aliases::AliasStore, config::Config, db::Database};

        std::env::set_var("CATMOS_TEST_KEYCHAIN_FALLBACK", "1");
        let tmp = tempfile::tempdir().unwrap();
        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let db = Database::open(
            &tmp.path().join("catmos.db"),
            "test-sqlcipher-key-0123456789abcdef",
        )
        .await
        .unwrap();
        let service = ChatService::new(
            AuthMethod::OAuth {
                did: did.to_string(),
                nest_url: "https://swan.place".to_string(),
                session_cookie: "mock-session-bearer".to_string(),
            },
            None,
            Arc::new(db),
            Config::default(),
            Arc::new(tokio::sync::RwLock::new(AliasStore::default())),
        );
        assert!(
            service.subscribe().await.is_err(),
            "without chat enabled, subscribe must fail at once"
        );

        let unified = Arc::new(
            crate::CliUnifiedMlsClient::open_live_for_testing(
                tmp.path().join("unified"),
                did,
                true,
            )
            .unwrap(),
        );
        unified.enroll_with_fixture_grant().unwrap();
        service.set_unified_client(unified).await;

        let ws_url = url::Url::parse(&service.mint_subscription_url().await.unwrap()).unwrap();
        assert_eq!(ws_url.scheme(), "wss");
        let cursor = ws_url
            .query_pairs()
            .find(|(name, _)| name == "cursor")
            .map(|(_, value)| value.into_owned());
        assert_eq!(
            cursor,
            Some(crate::unified_client::mock_snapshot_event_cursor())
        );
        service.db.close().await;
    }

    /// Lexicon-shaped payload (camelCase keys), matching what the server
    /// emits. We use serde_json::Value at the test boundary to avoid
    /// re-deriving Serialize on the private RawResetRequestedEvent.
    fn reset_requested_body(
        convo_id: &str,
        crypto_session_id: &str,
        generation: i64,
        trigger: &str,
        request_event_id: &str,
        expected_new_mls_group_id: Option<&str>,
        cursor: &str,
    ) -> serde_json::Value {
        let mut obj = serde_json::json!({
            "convoId": convo_id,
            "cryptoSessionId": crypto_session_id,
            "cursor": cursor,
            "generation": generation,
            "trigger": trigger,
            "requestEventId": request_event_id,
        });
        if let Some(g) = expected_new_mls_group_id {
            obj.as_object_mut().unwrap().insert(
                "expectedNewMlsGroupId".into(),
                serde_json::Value::String(g.into()),
            );
        }
        obj
    }

    #[test]
    fn try_decode_unknown_event_returns_none_for_unknown_type() {
        let body = serde_json::json!({"foo": "bar"});
        let bytes = frame("#someUnknownEventType", &body);
        assert!(try_decode_unknown_event(&bytes).is_none());
    }

    /// Validates that an indirect-trigger payload (no `expectedNewMlsGroupId`)
    /// decodes into `WsEvent::ResetRequested` with `expected_new_mls_group_id
    /// = None`. This is the dominant Phase 2.5 case (plan §1 locked decision).
    #[test]
    fn try_decode_reset_requested_indirect_trigger() {
        let body = reset_requested_body(
            "convo-abc",
            "crypto-session-123",
            17,
            "quorum_vote",
            "req-quorum:convo-abc:vote-42",
            None,
            "cursor-99",
        );
        let bytes = frame("#resetRequestedEvent", &body);
        let event = try_decode_unknown_event(&bytes)
            .expect("framed #resetRequestedEvent must decode to Some(WsEvent::ResetRequested)");
        match event {
            WsEvent::ResetRequested {
                convo_id,
                crypto_session_id,
                generation,
                trigger,
                request_event_id,
                expected_new_mls_group_id,
            } => {
                assert_eq!(convo_id, "convo-abc");
                assert_eq!(crypto_session_id, "crypto-session-123");
                assert_eq!(generation, 17);
                assert_eq!(trigger, "quorum_vote");
                assert_eq!(request_event_id, "req-quorum:convo-abc:vote-42");
                assert!(
                    expected_new_mls_group_id.is_none(),
                    "indirect triggers MUST omit expectedNewMlsGroupId (plan §1 locked decision)"
                );
            }
            other => panic!("expected WsEvent::ResetRequested, got {other:?}"),
        }
    }

    /// Validates that a direct-trigger payload (admin path with
    /// `expectedNewMlsGroupId` populated) decodes correctly. Stage 1
    /// dual-emission: the same lexicon variant is used for both indirect
    /// (None) and direct (Some) flows.
    #[test]
    fn try_decode_reset_requested_with_expected_group_id() {
        let body = reset_requested_body(
            "convo-xyz",
            "crypto-session-456",
            42,
            "system_sweep",
            "req-sweep:convo-xyz:tick-789",
            Some("aabbccddeeff00112233445566778899"),
            "cursor-100",
        );
        let bytes = frame("#resetRequestedEvent", &body);
        let event = try_decode_unknown_event(&bytes)
            .expect("framed #resetRequestedEvent must decode to Some(WsEvent::ResetRequested)");
        match event {
            WsEvent::ResetRequested {
                trigger,
                expected_new_mls_group_id,
                ..
            } => {
                assert_eq!(trigger, "system_sweep");
                assert_eq!(
                    expected_new_mls_group_id.as_deref(),
                    Some("aabbccddeeff00112233445566778899")
                );
            }
            other => panic!("expected WsEvent::ResetRequested, got {other:?}"),
        }
    }

    /// All four lexicon `knownValues` for `trigger` must round-trip — the
    /// handler is string-typed by design (orchestrator-side comment at
    /// `catbird-mls/src/orchestrator/recovery.rs:1373`).
    #[test]
    fn try_decode_reset_requested_accepts_all_known_triggers() {
        for trig in [
            "quorum_vote",
            "system_sweep",
            "inline_commit_409",
            "inline_groupinfo_404",
        ] {
            let body = reset_requested_body(
                "convo-1",
                "session-1",
                1,
                trig,
                "req-id-1",
                None,
                "cursor-1",
            );
            let bytes = frame("#resetRequestedEvent", &body);
            let event = try_decode_unknown_event(&bytes)
                .unwrap_or_else(|| panic!("trigger {trig:?} must decode"));
            match event {
                WsEvent::ResetRequested { trigger, .. } => {
                    assert_eq!(trigger, trig);
                }
                other => panic!("expected ResetRequested for {trig:?}, got {other:?}"),
            }
        }
    }

    /// Idempotency at the wire level: replaying the same framed bytes (e.g.
    /// SSE reconnect with cursor replay) decodes to the same payload. The
    /// per-(convo, generation) idempotency check that prevents duplicate
    /// `mark_reset_pending` writes lives in
    /// `ChatService::handle_reset_requested_event` and is exercised by the
    /// DB-layer test.
    #[test]
    fn try_decode_reset_requested_is_pure() {
        let body = reset_requested_body(
            "convo-pure",
            "session-pure",
            7,
            "quorum_vote",
            "req-pure",
            None,
            "cursor-pure",
        );
        let bytes = frame("#resetRequestedEvent", &body);
        let first = try_decode_unknown_event(&bytes).expect("first decode");
        let second = try_decode_unknown_event(&bytes).expect("second decode");
        match (first, second) {
            (
                WsEvent::ResetRequested {
                    convo_id: a,
                    generation: ga,
                    request_event_id: ra,
                    ..
                },
                WsEvent::ResetRequested {
                    convo_id: b,
                    generation: gb,
                    request_event_id: rb,
                    ..
                },
            ) => {
                assert_eq!(a, b);
                assert_eq!(ga, gb);
                assert_eq!(ra, rb);
            }
            other => panic!("decode must be pure, got {other:?}"),
        }
    }

    #[test]
    fn watermark_event_advances_quietly_without_emitting_epoch_advanced() {
        let event = frame(
            "blue.catbird.chat.defs#eventEnvelope",
            &serde_json::json!({
                "previousCursor": "cur-wm-0",
                "cursor": "cur-wm-1",
                "createdAt": "2026-12-02T12:00:00.000Z",
                "payload": {
                    "$type": "blue.catbird.chat.defs#watermarkEvent",
                    "emittedAt": "2026-12-02T12:00:00.000Z"
                }
            }),
        );
        assert!(
            matches!(decode_event(&event), Ok(None)),
            "idle watermarkEvent must not emit a bogus EpochAdvanced reload"
        );
    }

    #[test]
    fn message_available_event_emits_ws_message_with_convo_and_seq() {
        let convo_id = "11111111-1111-4111-8111-111111111111";
        let event = frame(
            "blue.catbird.chat.defs#eventEnvelope",
            &serde_json::json!({
                "previousCursor": "cur-msg-0",
                "cursor": "cur-msg-1",
                "createdAt": "2026-12-02T12:00:00.000Z",
                "payload": {
                    "$type": "blue.catbird.chat.defs#messageAvailableEvent",
                    "conversationId": convo_id,
                    "sequencerDid": "did:web:chat.catbird.blue",
                    "seq": 42
                }
            }),
        );
        match decode_event(&event) {
            Ok(Some(WsEvent::Message {
                convo_id: decoded_cid,
                seq,
                ..
            })) => {
                assert_eq!(decoded_cid, convo_id);
                assert_eq!(seq, 42);
            }
            other => panic!("expected Ok(Some(WsEvent::Message)), got {other:?}"),
        }
    }

    #[test]
    fn should_reconnect_after_realtime_error_keeps_socket_open_for_conversation_sync_incomplete() {
        assert!(!should_reconnect_after_realtime_error(
            &catbird_mls::MLSError::SyncIncomplete {
                applied: 0,
                failures: Vec::new(),
            }
        ));
        assert!(should_reconnect_after_realtime_error(
            &catbird_mls::MLSError::InvalidState(
                "SubscriptionStreamError:CursorExpired:cursor fell behind retention".to_string()
            )
        ));
        assert!(should_reconnect_after_realtime_error(
            &catbird_mls::MLSError::ContextClosed
        ));
    }

    #[tokio::test]
    async fn process_subscription_frame_confirms_sdk_stream_and_reconnects_on_stream_error() {
        use crate::auth::AuthMethod;
        use crate::storage::{aliases::AliasStore, config::Config, db::Database};

        std::env::set_var("CATMOS_TEST_KEYCHAIN_FALLBACK", "1");
        let tmp = tempfile::tempdir().unwrap();
        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let db = Database::open(
            &tmp.path().join("catmos-live-ws.db"),
            "test-sqlcipher-key-0123456789abcdef",
        )
        .await
        .unwrap();
        let service = ChatService::new(
            AuthMethod::OAuth {
                did: did.to_string(),
                nest_url: "https://swan.place".to_string(),
                session_cookie: "mock-session-bearer".to_string(),
            },
            None,
            Arc::new(db),
            Config::default(),
            Arc::new(tokio::sync::RwLock::new(AliasStore::default())),
        );
        let unified = Arc::new(
            crate::CliUnifiedMlsClient::open_live_for_testing(
                tmp.path().join("unified-live-ws"),
                did,
                true,
            )
            .unwrap(),
        );
        unified.enroll_with_fixture_grant().unwrap();
        service.set_unified_client(Arc::clone(&unified)).await;

        // Initial two ticket mints consume the 2-mint unconfirmed cached session budget.
        let _ = service.mint_subscription_url().await.unwrap();
        let _ = service.mint_subscription_url().await.unwrap();

        // Applying a valid WatermarkEvent through `process_subscription_frame` confirms stream
        // activity inside `CatbirdMlsClient` without emitting a bogus UI reload event.
        let watermark = frame(
            "blue.catbird.chat.defs#eventEnvelope",
            &serde_json::json!({
                "previousCursor": "cur-0",
                "cursor": "cur-1",
                "createdAt": "2026-12-02T12:00:00.000Z",
                "payload": {
                    "$type": "blue.catbird.chat.defs#watermarkEvent",
                    "emittedAt": "2026-12-02T12:00:00.000Z"
                }
            }),
        );
        assert!(matches!(
            service.process_subscription_frame(watermark).await,
            FrameDisposition::Ignore
        ));

        // An `op == -1` CursorExpired error frame clears the cached inventory session via
        // `CatbirdMlsClient::apply_realtime_event_frame` and signals `FrameDisposition::Reconnect`.
        let mut err_frame = serde_ipld_dagcbor::ser::to_vec(&serde_json::json!({ "op": -1 }))
            .expect("encode error header");
        err_frame.extend(
            serde_ipld_dagcbor::ser::to_vec(&serde_json::json!({
                "error": "CursorExpired",
                "message": "cursor expired"
            }))
            .expect("encode error body"),
        );
        assert!(matches!(
            service.process_subscription_frame(err_frame).await,
            FrameDisposition::Reconnect
        ));

        // Next mint succeeds by running a fresh sync session.
        let refreshed_url = url::Url::parse(&service.mint_subscription_url().await.unwrap())
            .expect("parse refreshed ws url");
        assert_eq!(refreshed_url.scheme(), "wss");
        service.db.close().await;
    }
}
