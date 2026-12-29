//! Async Unix-socket client for the local `ctl` coordination daemon (`~/.ctl/ctl.sock`).
//!
//! Speaks `ctl`'s newline-delimited JSON protocol (`ctl/src/proto.rs`) over pure
//! `tokio::net::UnixStream` with zero unsafe code, supporting one-shot RPCs and an
//! auto-reconnecting `WatchRich` board event stream (0.5s → 5s exponential backoff).

use anyhow::{anyhow, bail, Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::mpsc;

pub const BRIDGE_AGENT_NAME: &str = "catmos-bridge";
pub const BRIDGE_HARNESS_NAME: &str = "catmos-bridge";
pub const HUMAN_AGENT_NAME: &str = "josh";
pub const HUMAN_HARNESS_NAME: &str = "catbird-ios";

const WATCH_INITIAL_BACKOFF: Duration = Duration::from_millis(500);
const WATCH_MAX_BACKOFF: Duration = Duration::from_secs(5);
const WATCH_CHANNEL_CAPACITY: usize = 512;

fn default_sender_kind() -> String {
    "agent".to_string()
}

/// Wire representation of a `ctl` board message (`ctl/src/db.rs::Message`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtlMessage {
    pub id: i64,
    pub ts: i64,
    pub agent: String,
    pub topic: String,
    pub body: String,
    #[serde(default)]
    pub reply_to: Option<i64>,
    #[serde(default)]
    pub thread_id: Option<i64>,
    #[serde(default = "default_sender_kind")]
    pub sender_kind: String,
}

/// Wire representation of a `ctl` delivery receipt (`ctl/src/db.rs::Delivery`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtlDelivery {
    pub msg_id: i64,
    pub agent: String,
    pub status: String,
    pub via: String,
    #[serde(default)]
    pub detail: Option<String>,
    pub ts: i64,
}

/// Tagged board event emitted by `Op::WatchRich` (`ctl/src/proto.rs::BoardEvent`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum CtlBoardEvent {
    Message(CtlMessage),
    Translation {
        msg_id: i64,
        plain_text: String,
        #[serde(default)]
        model: Option<String>,
        ts: i64,
    },
    Delivery(CtlDelivery),
    TranslationRequest {
        msg_id: i64,
    },
    Poke {
        agent: String,
        #[serde(default)]
        msg_id: Option<i64>,
        #[serde(default)]
        note: Option<String>,
    },
    WakeTargetsChanged,
    /// Ignore future event tags added by newer `ctl` daemons without breaking the stream.
    #[serde(other)]
    Unknown,
}

/// Wire representation of a `ctl` question (`Op::Questions`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtlQuestion {
    pub id: i64,
    pub ts: i64,
    pub agent: String,
    pub question: String,
    #[serde(default, rename = "default")]
    pub default_answer: Option<String>,
    #[serde(default)]
    pub context: Option<String>,
    #[serde(default)]
    pub answer: Option<String>,
    #[serde(default)]
    pub answered_ts: Option<i64>,
    #[serde(default)]
    pub answered_by: Option<String>,
}

/// Wire representation of a `ctl` agent row (`Op::Agents`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtlAgent {
    pub name: String,
    #[serde(default)]
    pub harness: Option<String>,
    pub first_seen: i64,
    pub last_seen: i64,
}

/// Wire representation of a `ctl` path claim (`Op::Claims`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtlClaim {
    pub path: String,
    pub agent: String,
    #[serde(default)]
    pub task: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    pub created: i64,
    pub expires: i64,
}

/// Wire representation of a `ctl` task (`Op::TaskAdd`, `Op::TaskGet`, `Op::TaskUpdate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtlTask {
    pub id: i64,
    pub title: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub created_by: String,
    #[serde(default)]
    pub notes: Option<String>,
}

/// Wire representation of an enriched message in `Op::BoardView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtlBoardViewMessage {
    pub id: i64,
    pub ts: i64,
    pub agent: String,
    pub topic: String,
    pub body: String,
    #[serde(default)]
    pub reply_to: Option<i64>,
    #[serde(default)]
    pub thread_id: Option<i64>,
    #[serde(default = "default_sender_kind")]
    pub sender_kind: String,
    #[serde(default)]
    pub plain_text: Option<String>,
    #[serde(default)]
    pub translation_model: Option<String>,
    #[serde(default)]
    pub translation_ts: Option<i64>,
    #[serde(default)]
    pub deliveries: Vec<CtlDelivery>,
}

/// Wire representation of `Op::BoardView` response data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtlBoardView {
    #[serde(default)]
    pub messages: Vec<CtlBoardViewMessage>,
    #[serde(default)]
    pub head: i64,
    #[serde(default)]
    pub max_msg_id: i64,
    #[serde(default)]
    pub max_translation_ts: i64,
}

/// Wire representation of `Op::Events` response data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtlEventsPage {
    #[serde(default)]
    pub events: Vec<CtlMessage>,
    #[serde(default)]
    pub next_cursor: i64,
    #[serde(default)]
    pub head: i64,
    #[serde(default)]
    pub more: bool,
}

#[derive(Debug, Serialize)]
struct CtlRequest<'a> {
    agent: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    harness: Option<&'a str>,
    #[serde(flatten)]
    op: CtlOp,
}

/// Exact `ctl/src/proto.rs::Op` subset used by `catmos bridge`.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum CtlOp {
    Ping,
    WatchRich {
        #[serde(skip_serializing_if = "Option::is_none")]
        topic: Option<String>,
    },
    Post {
        topic: String,
        body: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        reply_to: Option<i64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sender_kind: Option<String>,
    },
    Answer {
        id: i64,
        answer: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        sender_kind: Option<String>,
    },
    Questions {
        all: bool,
    },
    Agents,
    Claims,
    TaskAdd {
        title: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        body: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        check: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        repo: Option<String>,
    },
    TaskGet {
        id: i64,
    },
    TaskUpdate {
        id: i64,
        #[serde(skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        body: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        priority: Option<i64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    BoardView {
        #[serde(skip_serializing_if = "Option::is_none")]
        topic: Option<String>,
        #[serde(default)]
        exclude_topics: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        since: Option<i64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        limit: Option<i64>,
        include_translations: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        since_ts: Option<i64>,
    },
    Events {
        since: i64,
        topics: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        limit: Option<i64>,
    },
    RecordDelivery {
        msg_id: i64,
        target: String,
        status: String,
        via: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
struct CtlResponse {
    ok: bool,
    #[serde(default)]
    data: Option<Value>,
    #[serde(default)]
    error: Option<String>,
}

/// Async client for the local `ctl` Unix socket daemon.
#[derive(Debug, Clone)]
pub struct CtlBridgeClient {
    socket_path: PathBuf,
}

impl CtlBridgeClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Execute a single JSON-object op against `ctl.sock`, attaching `agent` (and optional
    /// bridge harness when acting as `catmos-bridge`).
    pub async fn call(&self, agent: &str, op: Value) -> Result<Value> {
        let mut obj = match op {
            Value::Object(map) => map,
            other => bail!("ctl op must be a JSON object, got {other}"),
        };
        obj.insert("agent".to_string(), Value::String(agent.to_string()));
        if !obj.contains_key("harness") && agent == BRIDGE_AGENT_NAME {
            obj.insert(
                "harness".to_string(),
                Value::String(BRIDGE_HARNESS_NAME.to_string()),
            );
        }
        self.send_json_line(&Value::Object(obj)).await
    }

    async fn call_op<T: DeserializeOwned>(
        &self,
        agent: &str,
        harness: Option<&str>,
        op: CtlOp,
    ) -> Result<T> {
        let req = CtlRequest { agent, harness, op };
        let val = self.send_json_line(&req).await?;
        serde_json::from_value(val).context("decode ctl response data")
    }

    async fn send_json_line<S: Serialize>(&self, req: &S) -> Result<Value> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| format!("connect ctl socket {}", self.socket_path.display()))?;
        let mut payload = serde_json::to_string(req).context("serialize ctl request")?;
        payload.push('\n');
        stream
            .write_all(payload.as_bytes())
            .await
            .context("write ctl request")?;
        stream.flush().await.context("flush ctl request")?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .await
            .context("read ctl response line")?;
        if n == 0 {
            bail!("ctl daemon closed connection without response");
        }
        let resp: CtlResponse =
            serde_json::from_str(line.trim()).context("parse ctl response JSON")?;
        if resp.ok {
            Ok(resp.data.unwrap_or(Value::Null))
        } else {
            Err(anyhow!(
                "{}",
                resp.error
                    .unwrap_or_else(|| "unknown ctl error".to_string())
            ))
        }
    }

    /// Start an auto-reconnecting `WatchRich` stream (0.5s → 5s exponential backoff).
    ///
    /// Dropping the returned receiver cleanly terminates the background watch task.
    pub fn watch_rich(&self) -> Result<mpsc::Receiver<CtlBoardEvent>> {
        Ok(self.watch_rich_with_backoff(None, WATCH_INITIAL_BACKOFF, WATCH_MAX_BACKOFF))
    }

    /// Variant of [`Self::watch_rich`] with configurable topic filter and reconnect backoff
    /// (useful for deterministic unit tests).
    pub fn watch_rich_with_backoff(
        &self,
        topic: Option<String>,
        initial_backoff: Duration,
        max_backoff: Duration,
    ) -> mpsc::Receiver<CtlBoardEvent> {
        let (tx, rx) = mpsc::channel(WATCH_CHANNEL_CAPACITY);
        let socket_path = self.socket_path.clone();
        tokio::spawn(async move {
            let mut backoff = initial_backoff;
            loop {
                if tx.is_closed() {
                    break;
                }
                match run_watch_rich_session(
                    &socket_path,
                    topic.clone(),
                    &tx,
                    &mut backoff,
                    initial_backoff,
                )
                .await
                {
                    WatchSessionOutcome::ReceiverClosed => break,
                    WatchSessionOutcome::Disconnected(reason) => {
                        tracing::warn!(
                            socket = %socket_path.display(),
                            backoff_ms = backoff.as_millis() as u64,
                            reason = %reason,
                            "ctl watch_rich disconnected; scheduling reconnect"
                        );
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    _ = tx.closed() => break,
                }
                backoff = (backoff * 2).min(max_backoff);
            }
        });
        rx
    }

    pub async fn ping(&self) -> Result<Value> {
        self.call_op(BRIDGE_AGENT_NAME, Some(BRIDGE_HARNESS_NAME), CtlOp::Ping)
            .await
    }

    /// Post an authenticated human message (`agent = "josh"`, `sender_kind = "human"`).
    pub async fn post_human(
        &self,
        topic: &str,
        body: &str,
        reply_to: Option<i64>,
    ) -> Result<CtlMessage> {
        self.call_op(
            HUMAN_AGENT_NAME,
            Some(HUMAN_HARNESS_NAME),
            CtlOp::Post {
                topic: topic.to_string(),
                body: body.to_string(),
                reply_to,
                sender_kind: Some("human".to_string()),
            },
        )
        .await
    }

    /// Post a federated remote-peer agent message (`sender_kind = "agent"`, NEVER `"human"`).
    pub async fn post_agent(
        &self,
        agent: &str,
        topic: &str,
        body: &str,
        reply_to: Option<i64>,
    ) -> Result<i64> {
        let msg: CtlMessage = self
            .call_op(
                agent,
                Some("mls-remote-peer"),
                CtlOp::Post {
                    topic: topic.to_string(),
                    body: body.to_string(),
                    reply_to,
                    sender_kind: Some("agent".to_string()),
                },
            )
            .await?;
        Ok(msg.id)
    }

    /// Answer an open `ctl` question as authenticated human (`agent = "josh"`, `sender_kind = "human"`).
    pub async fn answer_human(&self, id: i64, answer: &str) -> Result<Value> {
        self.call_op(
            HUMAN_AGENT_NAME,
            Some(HUMAN_HARNESS_NAME),
            CtlOp::Answer {
                id,
                answer: answer.to_string(),
                sender_kind: Some("human".to_string()),
            },
        )
        .await
    }

    pub async fn list_open_questions(&self) -> Result<Vec<CtlQuestion>> {
        self.call_op(
            BRIDGE_AGENT_NAME,
            Some(BRIDGE_HARNESS_NAME),
            CtlOp::Questions { all: false },
        )
        .await
    }

    pub async fn list_all_questions(&self) -> Result<Vec<CtlQuestion>> {
        self.call_op(
            BRIDGE_AGENT_NAME,
            Some(BRIDGE_HARNESS_NAME),
            CtlOp::Questions { all: true },
        )
        .await
    }

    pub async fn list_agents(&self) -> Result<Vec<CtlAgent>> {
        self.call_op(BRIDGE_AGENT_NAME, Some(BRIDGE_HARNESS_NAME), CtlOp::Agents)
            .await
    }

    pub async fn list_claims(&self) -> Result<Vec<CtlClaim>> {
        self.call_op(BRIDGE_AGENT_NAME, Some(BRIDGE_HARNESS_NAME), CtlOp::Claims)
            .await
    }

    pub async fn board_view_topic(
        &self,
        topic: Option<&str>,
        exclude_topics: &[String],
        since: Option<i64>,
        limit: Option<i64>,
        include_translations: bool,
    ) -> Result<CtlBoardView> {
        self.call_op(
            BRIDGE_AGENT_NAME,
            Some(BRIDGE_HARNESS_NAME),
            CtlOp::BoardView {
                topic: topic.map(ToString::to_string),
                exclude_topics: exclude_topics.to_vec(),
                since,
                limit,
                include_translations,
                since_ts: None,
            },
        )
        .await
    }

    pub async fn events_since(
        &self,
        since: i64,
        topics: &[String],
        limit: Option<i64>,
    ) -> Result<CtlEventsPage> {
        self.call_op(
            BRIDGE_AGENT_NAME,
            Some(BRIDGE_HARNESS_NAME),
            CtlOp::Events {
                since,
                topics: topics.to_vec(),
                limit,
            },
        )
        .await
    }

    pub async fn task_add(
        &self,
        title: &str,
        body: Option<&str>,
        check: Option<&str>,
        repo: Option<&str>,
    ) -> Result<CtlTask> {
        self.call_op(
            BRIDGE_AGENT_NAME,
            Some(BRIDGE_HARNESS_NAME),
            CtlOp::TaskAdd {
                title: title.to_string(),
                body: body.map(ToString::to_string),
                check: check.map(ToString::to_string),
                repo: repo.map(ToString::to_string),
            },
        )
        .await
    }

    pub async fn task_get(&self, id: i64) -> Result<CtlTask> {
        self.call_op(
            BRIDGE_AGENT_NAME,
            Some(BRIDGE_HARNESS_NAME),
            CtlOp::TaskGet { id },
        )
        .await
    }

    pub async fn task_update_note(&self, id: i64, note: &str) -> Result<CtlTask> {
        self.call_op(
            BRIDGE_AGENT_NAME,
            Some(BRIDGE_HARNESS_NAME),
            CtlOp::TaskUpdate {
                id,
                title: None,
                body: None,
                priority: None,
                note: Some(note.to_string()),
            },
        )
        .await
    }

    /// Emit a local `[mls-dogfood]` diagnostic post onto topic `mls-debug` (never bridged back to MLS).
    pub async fn post_mls_dogfood(&self, body: &str) -> Result<CtlMessage> {
        self.call_op(
            BRIDGE_AGENT_NAME,
            Some(BRIDGE_HARNESS_NAME),
            CtlOp::Post {
                topic: "mls-debug".to_string(),
                body: body.to_string(),
                reply_to: None,
                sender_kind: Some("agent".to_string()),
            },
        )
        .await
    }

    pub async fn record_delivery(
        &self,
        msg_id: i64,
        target: &str,
        status: &str,
        via: &str,
        detail: Option<&str>,
    ) -> Result<CtlDelivery> {
        self.call_op(
            BRIDGE_AGENT_NAME,
            Some(BRIDGE_HARNESS_NAME),
            CtlOp::RecordDelivery {
                msg_id,
                target: target.to_string(),
                status: status.to_string(),
                via: via.to_string(),
                detail: detail.map(ToString::to_string),
            },
        )
        .await
    }
}

enum WatchSessionOutcome {
    ReceiverClosed,
    Disconnected(String),
}

async fn run_watch_rich_session(
    socket_path: &Path,
    topic: Option<String>,
    tx: &mpsc::Sender<CtlBoardEvent>,
    backoff: &mut Duration,
    initial_backoff: Duration,
) -> WatchSessionOutcome {
    let mut stream = match UnixStream::connect(socket_path).await {
        Ok(s) => s,
        Err(e) => return WatchSessionOutcome::Disconnected(format!("connect failed: {e}")),
    };

    let req = CtlRequest {
        agent: BRIDGE_AGENT_NAME,
        harness: Some(BRIDGE_HARNESS_NAME),
        op: CtlOp::WatchRich { topic },
    };
    let mut payload = match serde_json::to_string(&req) {
        Ok(s) => s,
        Err(e) => return WatchSessionOutcome::Disconnected(format!("serialize error: {e}")),
    };
    payload.push('\n');
    if let Err(e) = stream.write_all(payload.as_bytes()).await {
        return WatchSessionOutcome::Disconnected(format!("write watch_rich failed: {e}"));
    }
    if let Err(e) = stream.flush().await {
        return WatchSessionOutcome::Disconnected(format!("flush watch_rich failed: {e}"));
    }

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    match reader.read_line(&mut line).await {
        Ok(0) => return WatchSessionOutcome::Disconnected("EOF awaiting watch_rich ack".into()),
        Err(e) => return WatchSessionOutcome::Disconnected(format!("read ack failed: {e}")),
        Ok(_) => {}
    }
    let ack: CtlResponse = match serde_json::from_str(line.trim()) {
        Ok(a) => a,
        Err(e) => return WatchSessionOutcome::Disconnected(format!("bad ack JSON: {e}")),
    };
    if !ack.ok {
        return WatchSessionOutcome::Disconnected(format!(
            "watch_rich rejected: {}",
            ack.error.unwrap_or_else(|| "unknown error".into())
        ));
    }

    // Connected and acknowledged: reset reconnect backoff.
    *backoff = initial_backoff;
    tracing::debug!(socket = %socket_path.display(), "ctl watch_rich stream active");

    loop {
        line.clear();
        let read_res = tokio::select! {
            r = reader.read_line(&mut line) => r,
            _ = tx.closed() => return WatchSessionOutcome::ReceiverClosed,
        };
        match read_res {
            Ok(0) => return WatchSessionOutcome::Disconnected("stream EOF".into()),
            Err(e) => return WatchSessionOutcome::Disconnected(format!("read error: {e}")),
            Ok(_) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match serde_json::from_str::<CtlBoardEvent>(trimmed) {
                    Ok(ev) => {
                        if tx.send(ev).await.is_err() {
                            return WatchSessionOutcome::ReceiverClosed;
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            raw = %trimmed,
                            "ignoring unparseable ctl watch_rich line"
                        );
                    }
                }
            }
        }
    }
}

/// Convenience helper for raw `CtlBridgeClient::call` payloads.
pub fn op_json(op: &str, fields: Value) -> Value {
    let mut map = match fields {
        Value::Object(m) => m,
        _ => serde_json::Map::new(),
    };
    map.insert("op".to_string(), json!(op));
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::net::UnixListener;

    #[tokio::test]
    async fn watch_rich_parses_events_and_reconnects_after_drop() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("ctl.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock ctl sock");
        let connections = Arc::new(AtomicUsize::new(0));
        let connections_srv = connections.clone();

        let server = tokio::spawn(async move {
            // Connection 1: send ack, a Message, and a Translation, then drop socket.
            let (stream1, _) = listener.accept().await.expect("accept conn 1");
            connections_srv.fetch_add(1, Ordering::SeqCst);
            let (r1, mut w1) = stream1.into_split();
            let mut br1 = BufReader::new(r1);
            let mut req_line = String::new();
            br1.read_line(&mut req_line).await.expect("read req 1");
            let req_val: Value = serde_json::from_str(req_line.trim()).expect("parse req 1");
            assert_eq!(req_val["op"], "watch_rich");
            assert_eq!(req_val["agent"], BRIDGE_AGENT_NAME);

            let ack = r#"{"ok":true,"data":{"watching":null,"rich":true}}"#;
            let msg1 = r#"{"event":"message","id":10,"ts":1700000001,"agent":"claude-ios","topic":"coord","body":"PR #1 ready","reply_to":null,"thread_id":null,"sender_kind":"agent"}"#;
            let trans1 = r#"{"event":"translation","msg_id":10,"plain_text":"Pull request 1 is ready.","model":"apple-foundation-local","ts":1700000002}"#;
            w1.write_all(format!("{ack}\n{msg1}\n{trans1}\n").as_bytes())
                .await
                .expect("write conn 1");
            w1.flush().await.expect("flush conn 1");
            drop(w1);
            drop(br1);

            // Connection 2: auto-reconnected client receives Delivery + future unknown event + Message.
            let (stream2, _) = listener.accept().await.expect("accept conn 2");
            connections_srv.fetch_add(1, Ordering::SeqCst);
            let (r2, mut w2) = stream2.into_split();
            let mut br2 = BufReader::new(r2);
            let mut req_line2 = String::new();
            br2.read_line(&mut req_line2).await.expect("read req 2");
            let req_val2: Value = serde_json::from_str(req_line2.trim()).expect("parse req 2");
            assert_eq!(req_val2["op"], "watch_rich");

            let deliv = r#"{"event":"delivery","msg_id":10,"agent":"claude-ios","status":"woke","via":"mcp_events","detail":null,"ts":1700000003}"#;
            let future = r#"{"event":"some_future_event","extra":42}"#;
            let msg2 = r#"{"event":"message","id":11,"ts":1700000004,"agent":"josh","topic":"coord","body":"ship it","reply_to":10,"thread_id":10,"sender_kind":"human"}"#;
            w2.write_all(format!("{ack}\n{deliv}\n{future}\n{msg2}\n").as_bytes())
                .await
                .expect("write conn 2");
            w2.flush().await.expect("flush conn 2");
            // Keep conn 2 open briefly so client drains everything before closing.
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let client = CtlBridgeClient::new(sock_path);
        let mut rx = client.watch_rich_with_backoff(
            None,
            Duration::from_millis(20),
            Duration::from_millis(80),
        );

        let ev1 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("ev1 timeout")
            .expect("ev1");
        assert!(matches!(
            ev1,
            CtlBoardEvent::Message(CtlMessage {
                id: 10,
                ref agent,
                ref topic,
                ..
            }) if agent == "claude-ios" && topic == "coord"
        ));

        let ev2 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("ev2 timeout")
            .expect("ev2");
        assert!(matches!(
            ev2,
            CtlBoardEvent::Translation {
                msg_id: 10,
                ref plain_text,
                ..
            } if plain_text == "Pull request 1 is ready."
        ));

        let ev3 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("ev3 timeout")
            .expect("ev3");
        assert!(matches!(
            ev3,
            CtlBoardEvent::Delivery(CtlDelivery {
                msg_id: 10,
                ref status,
                ..
            }) if status == "woke"
        ));

        let ev4 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("ev4 timeout")
            .expect("ev4");
        assert_eq!(ev4, CtlBoardEvent::Unknown);

        let ev5 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("ev5 timeout")
            .expect("ev5");
        assert!(matches!(
            ev5,
            CtlBoardEvent::Message(CtlMessage {
                id: 11,
                reply_to: Some(10),
                ref sender_kind,
                ..
            }) if sender_kind == "human"
        ));

        drop(rx);
        server.await.expect("server join");
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn rpc_helpers_match_exact_ctl_wire_protocol() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("ctl.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock ctl sock");

        let server = tokio::spawn(async move {
            for _ in 0..9 {
                let (stream, _) = listener.accept().await.expect("accept");
                let (r, mut w) = stream.into_split();
                let mut br = BufReader::new(r);
                let mut line = String::new();
                br.read_line(&mut line).await.expect("read req");
                let req: Value = serde_json::from_str(line.trim()).expect("parse req");
                let op = req["op"].as_str().expect("op field");
                let resp = match op {
                    "post" if req["topic"] == "coord" => {
                        assert_eq!(req["agent"], "josh");
                        assert_eq!(req["sender_kind"], "human");
                        assert_eq!(req["reply_to"], 42);
                        json!({
                            "ok": true,
                            "data": {
                                "id": 99, "ts": 1000, "agent": "josh", "topic": "coord",
                                "body": req["body"], "reply_to": 42, "thread_id": 42,
                                "sender_kind": "human"
                            }
                        })
                    }
                    "answer" => {
                        assert_eq!(req["agent"], "josh");
                        assert_eq!(req["sender_kind"], "human");
                        assert_eq!(req["id"], 7);
                        json!({
                            "ok": true,
                            "data": {"id": 7, "agent": "corvid-a", "question": "ship?", "answer": req["answer"]}
                        })
                    }
                    "questions" => json!({
                        "ok": true,
                        "data": [{
                            "id": 7, "ts": 900, "agent": "corvid-a", "question": "ship?",
                            "default": "yes", "context": null, "answer": null,
                            "answered_ts": null, "answered_by": null
                        }]
                    }),
                    "agents" => json!({
                        "ok": true,
                        "data": [{"name": "claude-ios", "harness": "claude-code", "first_seen": 1, "last_seen": 200}]
                    }),
                    "claims" => json!({
                        "ok": true,
                        "data": [{"path": "/repo/Catbird", "agent": "claude-ios", "task": "#1", "note": null, "created": 1, "expires": 9999}]
                    }),
                    "task_add" => {
                        assert_eq!(req["agent"], BRIDGE_AGENT_NAME);
                        json!({
                            "ok": true,
                            "data": {"id": 55, "title": req["title"], "body": req["body"], "status": "open", "created_by": BRIDGE_AGENT_NAME}
                        })
                    }
                    "task_update" => {
                        assert_eq!(req["id"], 55);
                        assert_eq!(req["note"], "second occurrence");
                        json!({
                            "ok": true,
                            "data": {"id": 55, "title": "t", "status": "open", "created_by": BRIDGE_AGENT_NAME, "notes": "[1 catmos-bridge] second occurrence"}
                        })
                    }
                    "board_view" => {
                        assert_eq!(req["include_translations"], true);
                        json!({
                            "ok": true,
                            "data": {
                                "messages": [{
                                    "id": 10, "ts": 50, "agent": "claude-ios", "topic": "catbird-ios",
                                    "body": "raw", "reply_to": null, "thread_id": null,
                                    "sender_kind": "agent", "plain_text": "Plain summary",
                                    "translation_model": "apple", "translation_ts": 51, "deliveries": []
                                }],
                                "head": 10, "max_msg_id": 10, "max_translation_ts": 51
                            }
                        })
                    }
                    "record_delivery" => {
                        assert_eq!(req["msg_id"], 99);
                        assert_eq!(req["target"], "claude-ios");
                        assert_eq!(req["via"], "catmos_bridge");
                        json!({
                            "ok": true,
                            "data": {"msg_id": 99, "agent": "claude-ios", "status": "bridged", "via": "catmos_bridge", "detail": null, "ts": 1001}
                        })
                    }
                    other => panic!("unexpected op {other}: {req}"),
                };
                let mut out = serde_json::to_string(&resp).unwrap();
                out.push('\n');
                w.write_all(out.as_bytes()).await.expect("write resp");
                w.flush().await.expect("flush resp");
            }
        });

        let client = CtlBridgeClient::new(sock_path);

        let posted = client
            .post_human("coord", "go ahead ship it", Some(42))
            .await
            .expect("post_human");
        assert_eq!(posted.id, 99);
        assert_eq!(posted.sender_kind, "human");
        assert_eq!(posted.reply_to, Some(42));

        let ans = client.answer_human(7, "yes").await.expect("answer_human");
        assert_eq!(ans["id"], 7);

        let qs = client.list_open_questions().await.expect("questions");
        assert_eq!(qs.len(), 1);
        assert_eq!(qs[0].default_answer.as_deref(), Some("yes"));

        let agents = client.list_agents().await.expect("agents");
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].harness.as_deref(), Some("claude-code"));

        let claims = client.list_claims().await.expect("claims");
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].path, "/repo/Catbird");

        let task = client
            .task_add(
                "[mls-dogfood] StaleCoordinates",
                Some("details"),
                None,
                Some("catbird-mls"),
            )
            .await
            .expect("task_add");
        assert_eq!(task.id, 55);

        let updated = client
            .task_update_note(55, "second occurrence")
            .await
            .expect("task_update_note");
        assert!(updated
            .notes
            .as_deref()
            .unwrap_or("")
            .contains("second occurrence"));

        let view = client
            .board_view_topic(Some("catbird-ios"), &[], None, Some(10), true)
            .await
            .expect("board_view");
        assert_eq!(view.head, 10);
        assert_eq!(
            view.messages[0].plain_text.as_deref(),
            Some("Plain summary")
        );

        let deliv = client
            .record_delivery(99, "claude-ios", "bridged", "catmos_bridge", None)
            .await
            .expect("record_delivery");
        assert_eq!(deliv.status, "bridged");

        server.await.expect("server join");
    }
}
