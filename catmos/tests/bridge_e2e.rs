#![forbid(unsafe_code)]

//! End-to-end integration suite for `catmos bridge` + real isolated `ctl` daemon + live `catmos mcp`.
//!
//! NEVER touches live `~/.ctl` — every test runs its own isolated `ctl daemon` inside a
//! fresh `tempfile::tempdir()` (`CTL_HOME`).

use catmos::bridge::config::{BridgeConfig, PersonaKind, RemotePeerConfig};
use catmos::bridge::ctl_client::{op_json, CtlBridgeClient};
use catmos::bridge::diag::MlsFault;
use catmos::bridge::mls_port::{
    InboundMlsEvent, InboundMlsMessage, MlsBridgePort, MockMlsBridgePort,
};
use catmos::bridge::state::BridgeState;
use catmos::bridge::BridgeRuntime;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command as TokioCommand;
use tokio::sync::watch;

const OWNER_DID: &str = "did:plc:joshunoe2e11111111111111";
const STRANGER_DID: &str = "did:plc:strangere2e9999999999999";
const OWL_DID: &str = "did:plc:5vtpgjdbz33ucgqoqmrlxsnf";

fn find_ctl_bin() -> PathBuf {
    if let Ok(explicit) = std::env::var("CTL_BIN") {
        let p = PathBuf::from(explicit);
        if p.exists() {
            return p;
        }
    }
    let candidates = [
        PathBuf::from("/Users/joshlacalamito/Developer/ctl/target/release/ctl"),
        PathBuf::from("/Users/joshlacalamito/Developer/ctl/target/debug/ctl"),
        dirs::home_dir().unwrap_or_default().join(".cargo/bin/ctl"),
    ];
    for c in candidates {
        if c.exists() {
            return c;
        }
    }
    panic!("could not locate `ctl` binary for isolated bridge_e2e tests");
}

struct IsolatedCtlDaemon {
    _dir: tempfile::TempDir,
    sock_path: PathBuf,
    child: Child,
}

impl IsolatedCtlDaemon {
    async fn start() -> Self {
        let dir = tempfile::tempdir().expect("tempdir for CTL_HOME");
        let sock_path = dir.path().join("ctl.sock");
        let ctl_bin = find_ctl_bin();

        let child = Command::new(&ctl_bin)
            .arg("daemon")
            .env("CTL_HOME", dir.path())
            .env_remove("CTL_DIRECT")
            .env("CTL_AGENT", "bridge-e2e-harness")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn isolated ctl daemon ({}): {e}", ctl_bin.display()));

        let client = CtlBridgeClient::new(sock_path.clone());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        loop {
            if sock_path.exists() && client.ping().await.is_ok() {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "isolated ctl daemon did not come up at {}",
                    sock_path.display()
                );
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }

        Self {
            _dir: dir,
            sock_path,
            child,
        }
    }

    fn client(&self) -> CtlBridgeClient {
        CtlBridgeClient::new(self.sock_path.clone())
    }
}

impl Drop for IsolatedCtlDaemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct RunningBridge {
    _dir: tempfile::TempDir,
    state_db: PathBuf,
    ipc_sock: PathBuf,
    state: Arc<BridgeState>,
    port: Arc<MockMlsBridgePort>,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl RunningBridge {
    async fn start(ctl_sock: PathBuf) -> Self {
        Self::start_with_remote_peers(ctl_sock, Vec::new()).await
    }

    async fn start_with_remote_peers(
        ctl_sock: PathBuf,
        remote_peers: Vec<RemotePeerConfig>,
    ) -> Self {
        let dir = tempfile::tempdir().expect("tempdir for bridge");
        let state_db = dir.path().join("bridge_state.db");
        let ipc_sock = dir.path().join("bridge.sock");

        let cfg = BridgeConfig {
            owner_did: OWNER_DID.to_string(),
            ctl_socket: ctl_sock,
            state_db: state_db.clone(),
            ipc_socket: ipc_sock.clone(),
            summary_wait_secs: 2,
            burst_limit_per_min: 6,
            remote_peers,
            ..Default::default()
        };

        let state = Arc::new(BridgeState::open(&state_db).expect("open bridge_state.db"));
        state
            .upsert_room("coord", "summary", "convo-coord", true)
            .unwrap();
        state.mark_owner_recapped("convo-coord").unwrap();
        state
            .upsert_room("coord", "raw", "convo-coord-raw", true)
            .unwrap();
        state.mark_owner_recapped("convo-coord-raw").unwrap();
        state
            .upsert_room("questions", "questions", "convo-questions", true)
            .unwrap();
        state.mark_owner_recapped("convo-questions").unwrap();

        let port = Arc::new(MockMlsBridgePort::new());
        let mut members: Vec<String> = port.all_persona_dids().into_iter().collect();
        members.push(OWNER_DID.to_string());
        port.seed_convo("convo-coord", "#coord", members.clone());
        port.seed_convo("convo-coord-raw", "#coord-raw", members.clone());
        port.seed_convo("convo-questions", "#questions", members);

        let runtime = BridgeRuntime::new(cfg, state.clone(), port.clone());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move { runtime.run(shutdown_rx).await });

        // Wait until bridge.sock is listening and WatchRich is attached.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !ipc_sock.exists() {
            if tokio::time::Instant::now() >= deadline {
                panic!("bridge.sock did not appear at {}", ipc_sock.display());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        // Small settle window for WatchRich subscription handshake.
        tokio::time::sleep(Duration::from_millis(80)).await;

        Self {
            _dir: dir,
            state_db,
            ipc_sock,
            state,
            port,
            shutdown_tx,
            task,
        }
    }

    async fn start_workspace(
        ctl_sock: PathBuf,
        workspace_did: &str,
        workspace_bootstrap: bool,
    ) -> Self {
        Self::start_workspace_with_options(
            ctl_sock,
            workspace_did,
            workspace_bootstrap,
            false,
            None,
        )
        .await
    }

    async fn start_workspace_with_options(
        ctl_sock: PathBuf,
        workspace_did: &str,
        workspace_bootstrap: bool,
        workspace_od1c: bool,
        archive_indexer_did: Option<String>,
    ) -> Self {
        let dir = tempfile::tempdir().expect("tempdir for workspace bridge");
        let state_db = dir.path().join("bridge_state.db");
        let ipc_sock = dir.path().join("bridge.sock");

        let cfg = BridgeConfig {
            owner_did: OWNER_DID.to_string(),
            workspace_did: Some(workspace_did.to_string()),
            workspace_bootstrap,
            workspace_host: Some("https://groups.swan.place".to_string()),
            workspace_host_did: Some("did:web:groups.swan.place".to_string()),
            workspace_od1c,
            archive_indexer_did,
            ctl_socket: ctl_sock,
            state_db: state_db.clone(),
            ipc_socket: ipc_sock.clone(),
            summary_wait_secs: 2,
            burst_limit_per_min: 6,
            ..Default::default()
        };

        let state = Arc::new(BridgeState::open(&state_db).expect("open bridge_state.db"));
        let port = Arc::new(MockMlsBridgePort::new());
        let runtime = BridgeRuntime::new(cfg, state.clone(), port.clone());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move { runtime.run(shutdown_rx).await });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !ipc_sock.exists() {
            if tokio::time::Instant::now() >= deadline {
                panic!("bridge.sock did not appear at {}", ipc_sock.display());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;

        Self {
            _dir: dir,
            state_db,
            ipc_sock,
            state,
            port,
            shutdown_tx,
            task,
        }
    }

    async fn stop(self) -> tempfile::TempDir {
        let _ = self.shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), self.task).await;
        self._dir
    }
}

async fn wait_until<F>(timeout: Duration, mut pred: F)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if pred() {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("condition did not become true within {:?}", timeout);
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

#[tokio::test]
async fn e2e_zero_echo_rotated_id_secret_redaction_and_mac_parity() {
    let ctl = IsolatedCtlDaemon::start().await;
    let bridge = RunningBridge::start(ctl.sock_path.clone()).await;
    let cli = ctl.client();

    // Register Apple-claiming agent so routing selects Wren.
    cli.call(
        "claude-fleet-followup",
        op_json(
            "claim",
            json!({"path": "/Users/josh/Developer/Catbird+Petrel/Catbird", "ttl_secs": 3600}),
        ),
    )
    .await
    .unwrap();

    // Script a rotated UUIDv4 for the first MLS send (`#coord-raw`), simulating `catbird-mls`
    // rotating `active_msg_uuid` on `IdempotencyConflict` retry (Review Focus #2).
    let rotated_id = uuid::Uuid::new_v4().hyphenated().to_string();
    bridge.port.script_next_send_rotated_id(rotated_id.clone());

    let posted = cli
        .call(
            "claude-fleet-followup",
            op_json(
                "post",
                json!({
                    "topic": "coord",
                    "body": "PR #55 green ghp_1234567890abcdef1234567890abcdef1234"
                }),
            ),
        )
        .await
        .unwrap();
    let msg_id = posted["id"].as_i64().unwrap();

    // Wait for immediate `#coord-raw` delivery.
    wait_until(Duration::from_secs(4), || {
        !bridge.port.sent_in_convo("convo-coord-raw").is_empty()
    })
    .await;
    let raw = &bridge.port.sent_in_convo("convo-coord-raw")[0];
    assert_eq!(raw.persona, PersonaKind::Wren);
    assert!(raw.text.starts_with("[claude · fleet-followup]"));
    assert!(!raw.text.contains("ghp_1234"));
    assert!(raw.text.contains("[REDACTED]"));
    assert_eq!(raw.delivered_msg_id, rotated_id);
    assert!(bridge.state.is_mls_seen(&raw.requested_msg_id).unwrap());
    assert!(bridge.state.is_mls_seen(&rotated_id).unwrap());

    // Push Apple FoundationModels translation -> `#coord` receives plain English.
    cli.call(
        "ctl-translate",
        op_json(
            "translation_put",
            json!({
                "msg_id": msg_id,
                "plain_text": "Pull request 55 passed all checks.",
                "model": "apple-foundation-local"
            }),
        ),
    )
    .await
    .unwrap();
    wait_until(Duration::from_secs(4), || {
        !bridge.port.sent_in_convo("convo-coord").is_empty()
    })
    .await;
    assert_eq!(
        bridge.port.sent_in_convo("convo-coord")[0].text,
        "[claude · fleet-followup] Pull request 55 passed all checks."
    );

    // Simulate echo back on `ctl.swan.place` ingress:
    // (a) Persona DID echo, AND (b) rotated `delivered_msg_id` replayed even under OWNER_DID!
    let before_count = cli
        .board_view_topic(Some("coord"), &[], None, Some(50), false)
        .await
        .unwrap()
        .messages
        .len();
    bridge
        .port
        .emit_inbound(InboundMlsEvent::Message(InboundMlsMessage {
            convo_id: "convo-coord".into(),
            message_id: uuid::Uuid::new_v4().hyphenated().to_string(),
            sender_did: Some(bridge.port.persona_did(PersonaKind::Wren)),
            plaintext: "[claude · fleet-followup] Pull request 55 passed all checks.".into(),
            epoch: 1,
            seq: 1,
        }))
        .await
        .unwrap();
    bridge
        .port
        .emit_inbound(InboundMlsEvent::Message(InboundMlsMessage {
            convo_id: "convo-coord-raw".into(),
            message_id: rotated_id.clone(),
            sender_did: Some(OWNER_DID.into()),
            plaintext: "replayed rotated id".into(),
            epoch: 1,
            seq: 1,
        }))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let after_echo_count = cli
        .board_view_topic(Some("coord"), &[], None, Some(50), false)
        .await
        .unwrap()
        .messages
        .len();
    assert_eq!(
        before_count, after_echo_count,
        "echoes must never re-enter ctl"
    );

    // Mac human post -> mirrored to `#coord` as `[josh · mac]`.
    cli.call(
        "josh",
        op_json(
            "post",
            json!({
                "topic": "coord",
                "body": "approved from Mac CtlBar",
                "sender_kind": "human"
            }),
        ),
    )
    .await
    .unwrap();
    wait_until(Duration::from_secs(4), || {
        bridge
            .port
            .sent_in_convo("convo-coord")
            .iter()
            .any(|m| m.text == "[josh · mac] approved from Mac CtlBar")
    })
    .await;

    // iPhone human post -> injected into ctl, NEVER echoed back to `#coord`.
    let coord_count_before_ios = bridge.port.sent_in_convo("convo-coord").len();
    bridge
        .port
        .emit_inbound(InboundMlsEvent::Message(InboundMlsMessage {
            convo_id: "convo-coord".into(),
            message_id: uuid::Uuid::new_v4().hyphenated().to_string(),
            sender_did: Some(OWNER_DID.into()),
            plaintext: "hello from iPhone".into(),
            epoch: 1,
            seq: 5,
        }))
        .await
        .unwrap();
    wait_until(Duration::from_secs(4), || {
        bridge
            .state
            .is_ctl_origin_iphone(msg_id + 2)
            .unwrap_or(false)
            || bridge.port.sent_in_convo("convo-coord").len() > coord_count_before_ios
    })
    .await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        bridge.port.sent_in_convo("convo-coord").len(),
        coord_count_before_ios,
        "iPhone post must never echo back to MLS"
    );

    bridge.stop().await;
}

#[tokio::test]
async fn e2e_owner_auth_and_questions_single_multi_open_and_no_answers_loop() {
    let ctl = IsolatedCtlDaemon::start().await;
    let bridge = RunningBridge::start(ctl.sock_path.clone()).await;
    let cli = ctl.client();

    // Agent files q#1 via real `ctl ask`.
    let ask1 = cli
        .call(
            "corvid-mls",
            op_json(
                "ask",
                json!({
                    "question": "Keep existing cipher suite?",
                    "default": "keep default"
                }),
            ),
        )
        .await
        .unwrap();
    let q1_id = ask1["id"].as_i64().unwrap();

    // Card appears in `#questions`; ZERO `#events` room created.
    wait_until(Duration::from_secs(4), || {
        bridge
            .port
            .sent_in_convo("convo-questions")
            .iter()
            .any(|m| m.text.contains(&format!("q#{q1_id}")))
    })
    .await;
    assert!(
        bridge.port.created_groups().is_empty(),
        "ask event on `events` must never auto-create `#events`"
    );

    // Non-owner DID spoof in `#questions` and `#coord` MUST be rejected (Review Focus #4).
    bridge
        .port
        .emit_inbound(InboundMlsEvent::Message(InboundMlsMessage {
            convo_id: "convo-questions".into(),
            message_id: "stranger-q1".into(),
            sender_did: Some(STRANGER_DID.into()),
            plaintext: "approve".into(),
            epoch: 1,
            seq: 2,
        }))
        .await
        .unwrap();
    bridge
        .port
        .emit_inbound(InboundMlsEvent::Message(InboundMlsMessage {
            convo_id: "convo-coord".into(),
            message_id: "stranger-coord".into(),
            sender_did: Some(STRANGER_DID.into()),
            plaintext: "@all run prod deploy".into(),
            epoch: 1,
            seq: 3,
        }))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(cli.list_open_questions().await.unwrap().len(), 1);
    let coord_msgs = cli
        .board_view_topic(Some("coord"), &[], None, Some(20), false)
        .await
        .unwrap()
        .messages;
    assert!(
        coord_msgs.iter().all(|m| !m.body.contains("prod deploy")),
        "stranger DID must never post to ctl"
    );

    // Owner approves single open q#1 -> answers with default + reacts ✅ + ZERO `#answers` room!
    let ios_q1_id = "ios-approve-q1".to_string();
    bridge
        .port
        .emit_inbound(InboundMlsEvent::Message(InboundMlsMessage {
            convo_id: "convo-questions".into(),
            message_id: ios_q1_id.clone(),
            sender_did: Some(OWNER_DID.into()),
            plaintext: "approve".into(),
            epoch: 1,
            seq: 4,
        }))
        .await
        .unwrap();
    wait_until(Duration::from_secs(4), || {
        !bridge.port.reactions().is_empty()
    })
    .await;
    assert_eq!(bridge.port.reactions()[0].emoji, "✅");
    assert_eq!(bridge.port.reactions()[0].message_id, ios_q1_id);
    assert!(cli.list_open_questions().await.unwrap().is_empty());
    let all_qs = cli.list_all_questions().await.unwrap();
    assert_eq!(all_qs[0].answer.as_deref(), Some("keep default"));
    assert_eq!(all_qs[0].answered_by.as_deref(), Some("josh"));

    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        bridge.port.created_groups().is_empty(),
        "ctl `answers` topic message must NEVER auto-create `#answers`"
    );

    // Open TWO questions (q#2, q#3): bare "approve" MUST ask for clarification instead of guessing!
    let q2 = cli
        .call(
            "wren-ios",
            op_json(
                "ask",
                json!({"question": "Cut TestFlight?", "default": "yes"}),
            ),
        )
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    let q3 = cli
        .call(
            "corvid-mls",
            op_json(
                "ask",
                json!({"question": "Deploy mls-ds?", "default": "no"}),
            ),
        )
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();

    wait_until(Duration::from_secs(4), || {
        bridge
            .port
            .sent_in_convo("convo-questions")
            .iter()
            .any(|m| m.text.contains(&format!("q#{q3}")))
    })
    .await;

    bridge
        .port
        .emit_inbound(InboundMlsEvent::Message(InboundMlsMessage {
            convo_id: "convo-questions".into(),
            message_id: "ios-ambiguous".into(),
            sender_did: Some(OWNER_DID.into()),
            plaintext: "approve".into(),
            epoch: 1,
            seq: 5,
        }))
        .await
        .unwrap();
    wait_until(Duration::from_secs(4), || {
        bridge
            .port
            .sent_in_convo("convo-questions")
            .iter()
            .any(|m| m.text.contains("Multiple questions are open"))
    })
    .await;
    let prompt = bridge
        .port
        .sent_in_convo("convo-questions")
        .into_iter()
        .find(|m| m.text.contains("Multiple questions are open"))
        .unwrap();
    assert!(prompt.text.contains(&format!("q#{q2}")));
    assert!(prompt.text.contains(&format!("q#{q3}")));
    assert_eq!(cli.list_open_questions().await.unwrap().len(), 2);

    // Explicit `q#3 ship now` answers ONLY q#3 and reacts ✅.
    bridge
        .port
        .emit_inbound(InboundMlsEvent::Message(InboundMlsMessage {
            convo_id: "convo-questions".into(),
            message_id: "ios-explicit-q3".into(),
            sender_did: Some(OWNER_DID.into()),
            plaintext: format!("q#{q3} ship now"),
            epoch: 1,
            seq: 6,
        }))
        .await
        .unwrap();
    wait_until(Duration::from_secs(4), || {
        bridge.port.reactions().len() >= 2
    })
    .await;
    let remaining_open = cli.list_open_questions().await.unwrap();
    assert_eq!(remaining_open.len(), 1);
    assert_eq!(remaining_open[0].id, q2);

    bridge.stop().await;
}

#[tokio::test]
async fn e2e_casual_reply_auto_threads_and_bird_seat_routing() {
    let ctl = IsolatedCtlDaemon::start().await;
    let bridge = RunningBridge::start(ctl.sock_path.clone()).await;
    let cli = ctl.client();

    // Two Apple (Wren) agents + one Rust (Corvid) agent; sleep 1.1s so unix-second `last_seen` orders deterministically.
    cli.call(
        "claude-ios-older",
        op_json(
            "claim",
            json!({"path": "/Users/josh/Developer/Catbird+Petrel/Catbird", "ttl_secs": 3600}),
        ),
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    cli.call(
        "claude-ios-latest",
        op_json(
            "claim",
            json!({"path": "/Users/josh/Developer/Catbird+Petrel/CatbirdMLSCore", "ttl_secs": 3600}),
        ),
    )
    .await
    .unwrap();
    cli.call(
        "codex-mls",
        op_json(
            "claim",
            json!({"path": "/Users/josh/Developer/Catbird+Petrel/catbird-mls", "ttl_secs": 3600}),
        ),
    )
    .await
    .unwrap();

    // `claude-ios-latest` posts an update on `coord`; once bridged, `last_bridged_ctl_msg_id` points to it.
    let agent_post = cli
        .call(
            "claude-ios-latest",
            op_json(
                "post",
                json!({"topic": "coord", "body": "Ready to tag build 537"}),
            ),
        )
        .await
        .unwrap();
    let root_id = agent_post["id"].as_i64().unwrap();
    cli.call(
        "ctl-translate",
        op_json(
            "translation_put",
            json!({"msg_id": root_id, "plain_text": "Ready to tag build 537."}),
        ),
    )
    .await
    .unwrap();

    wait_until(Duration::from_secs(4), || {
        bridge
            .state
            .room_by_convo_id("convo-coord")
            .ok()
            .flatten()
            .and_then(|r| r.last_bridged_ctl_msg_id)
            == Some(root_id)
    })
    .await;

    // 1. Unaddressed casual iPhone reply -> auto-threads `reply_to = root_id` and lands in `claude-ios-latest`'s inbox!
    bridge
        .port
        .emit_inbound(InboundMlsEvent::Message(InboundMlsMessage {
            convo_id: "convo-coord".into(),
            message_id: "ios-casual-reply".into(),
            sender_did: Some(OWNER_DID.into()),
            plaintext: "go ahead ship it".into(),
            epoch: 1,
            seq: 10,
        }))
        .await
        .unwrap();

    // Poll `ctl` until the human reply is present.
    let mut found_casual = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        let msgs = cli
            .board_view_topic(Some("coord"), &[], None, Some(20), false)
            .await
            .unwrap()
            .messages;
        if let Some(m) = msgs.into_iter().find(|m| m.body == "go ahead ship it") {
            found_casual = Some(m);
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let casual = found_casual.expect("casual reply should arrive in ctl");
    assert_eq!(casual.agent, "josh");
    assert_eq!(casual.sender_kind, "human");
    assert_eq!(casual.reply_to, Some(root_id));
    assert_eq!(casual.thread_id, Some(root_id));

    // Confirm real `ctl` inbox routes the thread-sticky reply directly to `claude-ios-latest`!
    let inbox = cli
        .call("claude-ios-latest", op_json("inbox", json!({"peek": true})))
        .await
        .unwrap();
    let inbox_arr = inbox.as_array().unwrap();
    assert!(
        inbox_arr
            .iter()
            .any(|m| m["id"].as_i64() == Some(casual.id)),
        "auto-threaded reply must wake original author in ctl inbox: {inbox}"
    );

    // 2. `@wren check CI` -> targets ONLY the single most recently active Wren-seat agent (`claude-ios-latest`).
    bridge
        .port
        .emit_inbound(InboundMlsEvent::Message(InboundMlsMessage {
            convo_id: "convo-coord".into(),
            message_id: "ios-wren-single".into(),
            sender_did: Some(OWNER_DID.into()),
            plaintext: "@wren check CI".into(),
            epoch: 1,
            seq: 11,
        }))
        .await
        .unwrap();
    // 3. `@wren-all pause` -> fans out to BOTH Wren-seat agents, excluding `codex-mls`.
    bridge
        .port
        .emit_inbound(InboundMlsEvent::Message(InboundMlsMessage {
            convo_id: "convo-coord".into(),
            message_id: "ios-wren-fanout".into(),
            sender_did: Some(OWNER_DID.into()),
            plaintext: "@wren-all pause".into(),
            epoch: 1,
            seq: 12,
        }))
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    let mut single_body = None;
    let mut fanout_body = None;
    while tokio::time::Instant::now() < deadline {
        let msgs = cli
            .board_view_topic(Some("coord"), &[], None, Some(30), false)
            .await
            .unwrap()
            .messages;
        for m in msgs {
            if m.body.contains("(via @wren)") {
                single_body = Some(m.body);
            } else if m.body.contains("(via @wren-all)") {
                fanout_body = Some(m.body);
            }
        }
        if single_body.is_some() && fanout_body.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert_eq!(
        single_body.as_deref(),
        Some("@claude-ios-latest check CI (via @wren)")
    );
    let fanout = fanout_body.expect("wren-all post");
    assert!(fanout.contains("@claude-ios-latest"));
    assert!(fanout.contains("@claude-ios-older"));
    assert!(!fanout.contains("codex-mls"));

    bridge.stop().await;
}

#[tokio::test]
async fn e2e_dynamic_topic_and_one_time_owner_join_recap() {
    let ctl = IsolatedCtlDaemon::start().await;
    let bridge = RunningBridge::start(ctl.sock_path.clone()).await;
    let cli = ctl.client();

    let posted = cli
        .call(
            "agy-ios",
            op_json(
                "post",
                json!({"topic": "catbird-ios", "body": "fix scroll hitch in TimelineView"}),
            ),
        )
        .await
        .unwrap();
    let msg_id = posted["id"].as_i64().unwrap();
    cli.call(
        "ctl-translate",
        op_json(
            "translation_put",
            json!({"msg_id": msg_id, "plain_text": "Fixed the scroll hitch in the timeline."}),
        ),
    )
    .await
    .unwrap();

    // Dynamic `#catbird-ios` room auto-created + announced in `#coord` + initial summary sent.
    wait_until(Duration::from_secs(4), || {
        bridge.port.created_groups().len() == 1
    })
    .await;
    let new_convo = bridge.port.created_groups()[0].convo_id.clone();
    assert_eq!(bridge.port.created_groups()[0].name, "#catbird-ios");
    wait_until(Duration::from_secs(4), || {
        !bridge.port.sent_in_convo(&new_convo).is_empty()
    })
    .await;
    assert!(bridge
        .port
        .sent_in_convo("convo-coord")
        .iter()
        .any(|m| m.text.contains("Created channel #catbird-ios")));

    // Owner joins on iPhone -> ONE <=10-message plain-English catch-up recap fires!
    bridge
        .port
        .emit_inbound(InboundMlsEvent::MemberJoined {
            convo_id: new_convo.clone(),
            member_did: OWNER_DID.to_string(),
        })
        .await
        .unwrap();
    wait_until(Duration::from_secs(4), || {
        bridge
            .port
            .sent_in_convo(&new_convo)
            .iter()
            .any(|m| m.text.contains("Catch-up recap for #catbird-ios"))
    })
    .await;
    let recap = bridge
        .port
        .sent_in_convo(&new_convo)
        .into_iter()
        .find(|m| m.text.contains("Catch-up recap"))
        .unwrap();
    assert!(recap
        .text
        .contains("Fixed the scroll hitch in the timeline."));

    // Duplicate MemberJoined event MUST NOT send a second recap.
    let count_after_recap = bridge.port.sent_in_convo(&new_convo).len();
    bridge
        .port
        .emit_inbound(InboundMlsEvent::MemberJoined {
            convo_id: new_convo.clone(),
            member_did: OWNER_DID.to_string(),
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        bridge.port.sent_in_convo(&new_convo).len(),
        count_after_recap
    );
    let room = bridge.state.room_by_convo_id(&new_convo).unwrap().unwrap();
    assert!(room.owner_joined && room.owner_recapped);

    bridge.stop().await;
}

#[tokio::test]
async fn e2e_mls_dogfood_dedup_tasks_and_zero_error_loop() {
    let ctl = IsolatedCtlDaemon::start().await;
    let bridge = RunningBridge::start(ctl.sock_path.clone()).await;
    let cli = ctl.client();

    let fault = MlsFault {
        persona: PersonaKind::Corvid,
        error_class: "StaleCoordinates".into(),
        convo: "convo-coord".into(),
        epoch: Some(12),
        seq: Some(88),
        detail: "HTTP 400 StaleCoordinates".into(),
        log_path: Some("/tmp/catmos-bridge.log".into()),
    };

    // Emit the same fault twice.
    bridge
        .port
        .emit_inbound(InboundMlsEvent::Fault(fault.clone()))
        .await
        .unwrap();
    bridge
        .port
        .emit_inbound(InboundMlsEvent::Fault(fault))
        .await
        .unwrap();

    // Wait for both `mls-debug` posts to arrive in real `ctl`.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    let mut debug_msgs = Vec::new();
    while tokio::time::Instant::now() < deadline {
        debug_msgs = cli
            .board_view_topic(Some("mls-debug"), &[], None, Some(20), false)
            .await
            .unwrap()
            .messages;
        if debug_msgs.len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert_eq!(debug_msgs.len(), 2);
    assert!(debug_msgs[0]
        .body
        .starts_with("[mls-dogfood] StaleCoordinates persona=corvid"));

    // Real `ctl` MUST contain EXACTLY ONE deduplicated task with the second occurrence in `notes`.
    let mut tasks = json!([]);
    let note_deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < note_deadline {
        tasks = cli
            .call("bridge-e2e-harness", op_json("task_list", json!({})))
            .await
            .unwrap();
        let has_note = tasks
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|t| t["notes"].as_str())
            .is_some_and(|n| n.contains("StaleCoordinates"));
        if has_note {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let tasks_arr = tasks.as_array().unwrap();
    assert_eq!(
        tasks_arr.len(),
        1,
        "repeated identical fault must not create a second ctl task: {tasks}"
    );
    assert!(tasks_arr[0]["notes"]
        .as_str()
        .unwrap_or("")
        .contains("StaleCoordinates"));

    // ZERO `#mls-debug` room created and ZERO `[mls-dogfood]` posts echoed to MLS!
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(bridge.port.created_groups().is_empty());
    assert!(bridge
        .port
        .sent_messages()
        .iter()
        .all(|m| !m.text.contains("[mls-dogfood]")));

    bridge.stop().await;
}

async fn send_mcp_rpc(
    stdin: &mut tokio::process::ChildStdin,
    lines: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    payload: &Value,
) -> Value {
    let mut s = serde_json::to_string(payload).unwrap();
    s.push('\n');
    stdin.write_all(s.as_bytes()).await.unwrap();
    stdin.flush().await.unwrap();
    let line = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
        .await
        .expect("mcp response timeout")
        .expect("mcp read io")
        .expect("mcp unexpected EOF");
    serde_json::from_str(&line).expect("mcp valid JSON")
}

#[tokio::test]
async fn e2e_live_catmos_mcp_ipc_socket_permissions_and_offline_fallback() {
    let ctl = IsolatedCtlDaemon::start().await;
    let bridge = RunningBridge::start(ctl.sock_path.clone()).await;

    // Verify `bridge.sock` has strict `0o600` Unix permissions.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&bridge.ipc_sock)
            .expect("stat bridge.sock")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "bridge.sock must be 0o600");
    }

    let state_db = bridge.state_db.clone();
    let ipc_sock = bridge.ipc_sock.clone();

    // Spawn live `catmos mcp` pointed at the running bridge's `bridge.sock` + `bridge_state.db`.
    let bin = env!("CARGO_BIN_EXE_catmos");
    let mut child = TokioCommand::new(bin)
        .args([
            "mcp",
            "--state-db",
            state_db.to_str().unwrap(),
            "--ipc-socket",
            ipc_sock.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn catmos mcp");
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();

    // 1. MCP 2026-07-28 `server/discover` with string id.
    let disc = send_mcp_rpc(
        &mut stdin,
        &mut lines,
        &json!({"jsonrpc": "2.0", "id": "disc-e2e", "method": "server/discover", "params": {}}),
    )
    .await;
    assert_eq!(disc["id"], "disc-e2e");
    assert_eq!(disc["result"]["resultType"], "complete");

    // 2. `tools/list`: exact 3 read-only tools.
    let list = send_mcp_rpc(
        &mut stdin,
        &mut lines,
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
    )
    .await;
    let tool_names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tool_names,
        vec!["mls_health", "partridge_status", "mls_inspect_convo"]
    );

    // 3. Write tool refusal.
    let refused = send_mcp_rpc(
        &mut stdin,
        &mut lines,
        &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "mls_post", "arguments": {"text": "nope"}}}),
    )
    .await;
    assert_eq!(refused["error"]["code"], -32602);

    // 4. Live IPC `mls_health`, `partridge_status`, and `mls_inspect_convo("#coord")`.
    let health = send_mcp_rpc(
        &mut stdin,
        &mut lines,
        &json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "mls_health", "arguments": {}}}),
    )
    .await;
    let health_sc = &health["result"]["structuredContent"];
    assert_eq!(health_sc["bridge_status"], "online");
    assert_eq!(health_sc["source"], "live_ipc");
    assert_eq!(health_sc["personas"].as_array().unwrap().len(), 5);

    let partridge = send_mcp_rpc(
        &mut stdin,
        &mut lines,
        &json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "partridge_status", "arguments": {"persona": "ctl"}}}),
    )
    .await;
    let partridge_sc = &partridge["result"]["structuredContent"];
    assert_eq!(partridge_sc["bridge_status"], "online");
    assert_eq!(partridge_sc["personas"].as_array().unwrap().len(), 1);
    assert_eq!(partridge_sc["personas"][0]["partridge"]["enabled"], true);

    let inspect = send_mcp_rpc(
        &mut stdin,
        &mut lines,
        &json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "mls_inspect_convo", "arguments": {"convo": "#coord"}}}),
    )
    .await;
    let inspect_sc = &inspect["result"]["structuredContent"];
    assert_eq!(inspect_sc["bridge_status"], "online");
    assert_eq!(inspect_sc["found"], true);
    assert_eq!(inspect_sc["convo_id"], "convo-coord");
    assert_eq!(inspect_sc["owner_joined"], true);

    // 5. Stop bridge (removes `bridge.sock`, preserving `state_db` on disk) -> `catmos mcp` falls back cleanly to SQLite WAL (`bridge_offline`).
    let _keep_dir = bridge.stop().await;
    wait_until(Duration::from_secs(3), || !Path::new(&ipc_sock).exists()).await;

    let offline = send_mcp_rpc(
        &mut stdin,
        &mut lines,
        &json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "mls_health", "arguments": {}}}),
    )
    .await;
    let offline_sc = &offline["result"]["structuredContent"];
    assert_eq!(offline_sc["bridge_status"], "bridge_offline");
    assert_eq!(offline_sc["source"], "sqlite_snapshot");
    assert_eq!(offline_sc["snapshot_available"], true);

    drop(stdin);
    let _ = child.wait().await;
}

#[tokio::test]
async fn e2e_remote_peer_owl_federation_zero_echo_no_questions_and_dynamic_invite() {
    let ctl = IsolatedCtlDaemon::start().await;
    let bridge = RunningBridge::start_with_remote_peers(
        ctl.sock_path.clone(),
        vec![RemotePeerConfig {
            name: "owl".into(),
            handle: "owl.swan.place".into(),
            did: OWL_DID.into(),
        }],
    )
    .await;
    let cli = ctl.client();

    // Seed an open question so we can prove owl CANNOT answer `#questions`.
    let ask = cli
        .call(
            "corvid-mls",
            op_json(
                "ask",
                json!({"question": "Cut production release?", "default": "hold"}),
            ),
        )
        .await
        .unwrap();
    let q_id = ask["id"].as_i64().unwrap();
    wait_until(Duration::from_secs(4), || {
        bridge
            .port
            .sent_in_convo("convo-questions")
            .iter()
            .any(|m| m.text.contains(&format!("q#{q_id}")))
    })
    .await;

    let coord_before = bridge.port.sent_in_convo("convo-coord").len();
    let raw_before = bridge.port.sent_in_convo("convo-coord-raw").len();

    // 1. `owl.swan.place` posts in `#coord` -> injected into isolated `ctl` as `agent="owl"`, `sender_kind="agent"`.
    bridge
        .port
        .emit_inbound(InboundMlsEvent::Message(InboundMlsMessage {
            convo_id: "convo-coord".into(),
            message_id: uuid::Uuid::new_v4().hyphenated().to_string(),
            sender_did: Some(OWL_DID.into()),
            plaintext: "swan-netcup canary passed".into(),
            epoch: 2,
            seq: 1,
        }))
        .await
        .unwrap();

    let mut found_owl = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        let msgs = cli
            .board_view_topic(Some("coord"), &[], None, Some(20), false)
            .await
            .unwrap()
            .messages;
        if let Some(m) = msgs
            .into_iter()
            .find(|m| m.body == "swan-netcup canary passed")
        {
            found_owl = Some(m);
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let owl_msg = found_owl.expect("owl post should arrive in isolated ctl");
    assert_eq!(owl_msg.agent, "owl");
    assert_eq!(owl_msg.sender_kind, "agent");

    // Wait beyond summary_wait_secs (2s) to prove ZERO outbound MLS echo into `#coord` or `#coord-raw`!
    tokio::time::sleep(Duration::from_millis(2300)).await;
    assert_eq!(
        bridge.port.sent_in_convo("convo-coord").len(),
        coord_before,
        "owl post must NEVER echo back into #coord"
    );
    assert_eq!(
        bridge.port.sent_in_convo("convo-coord-raw").len(),
        raw_before,
        "owl post must NEVER echo back into #coord-raw"
    );

    // 2. `owl.swan.place` posting "approve" in `#questions` MUST NOT answer any question.
    bridge
        .port
        .emit_inbound(InboundMlsEvent::Message(InboundMlsMessage {
            convo_id: "convo-questions".into(),
            message_id: uuid::Uuid::new_v4().hyphenated().to_string(),
            sender_did: Some(OWL_DID.into()),
            plaintext: "approve".into(),
            epoch: 2,
            seq: 2,
        }))
        .await
        .unwrap();

    // 3. Unknown stranger DID in `#coord` is still rejected.
    bridge
        .port
        .emit_inbound(InboundMlsEvent::Message(InboundMlsMessage {
            convo_id: "convo-coord".into(),
            message_id: uuid::Uuid::new_v4().hyphenated().to_string(),
            sender_did: Some(STRANGER_DID.into()),
            plaintext: "unauthorized spoof".into(),
            epoch: 2,
            seq: 3,
        }))
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        cli.list_open_questions().await.unwrap().len(),
        1,
        "owl must not answer open #questions"
    );
    let coord_msgs = cli
        .board_view_topic(Some("coord"), &[], None, Some(20), false)
        .await
        .unwrap()
        .messages;
    assert!(coord_msgs
        .iter()
        .all(|m| !m.body.contains("unauthorized spoof")));

    // 4. Dynamic `#<topic>` room creation automatically invites `owl`'s DID alongside owner & local personas.
    cli.call(
        "corvid-mls",
        op_json(
            "post",
            json!({"topic": "netcup-ops", "body": "disk check ok"}),
        ),
    )
    .await
    .unwrap();
    wait_until(Duration::from_secs(4), || {
        bridge.port.created_groups().len() == 1
    })
    .await;
    let group = &bridge.port.created_groups()[0];
    assert_eq!(group.name, "#netcup-ops");
    assert!(
        group.member_dids.iter().any(|d| d == OWL_DID),
        "dynamic #netcup-ops room must auto-invite owl.swan.place DID: {:?}",
        group.member_dids
    );

    bridge.stop().await;
}

/// Pinned Review Focus #5 E2E test (`W1-8`, Spec §4.3):
/// Proves BOTH:
/// 1. 100% flat-group fallback when `workspace_did` is `None` (zero workspace bootstrap, zero echo,
///    `mls_inspect_convo` reports `null` workspace fields and `conversation_kind = "group"`).
/// 2. Full Atmosphere Group workspace mode when `workspace_did` is `Some(...)`:
///    - Categories `Core` (100: `#coord`, `#questions`), `Streams` (200: `#coord-raw` muted),
///      and `Topics` (300: dynamic `#<topic>` channels in `channels/default` with `conversationKind = "channel"`
///      and two-way `workspaceBinding`).
///    - `@josh.uno` + `ctl.swan.place` as `admin` stewards; `wren`/`corvid`/`pipit`/`kestrel` as `member` (`bot: true`).
///    - Excluded topics (`events`, `remote-exec`, `answers`, `mls-debug`, `[mls-dogfood]`),
///      secret redaction, UUIDv4 outbox + rotated ID dedup, sole `ctl.swan.place` ingress with `owner_did` verification,
///      and ZERO echo loops.
///    - Read-only `catmos mcp` `mls_inspect_convo` surfaces `workspace_did`, `channel_space_uri`, `channel_rkey`,
///      and `binding_status` both online (live IPC) and offline (SQLite WAL), with ZERO write tools.
#[tokio::test]
async fn test_bridge_workspace_mode_zero_echo_and_flat_fallback() {
    // ── Part A: Flat Fallback (`workspace_did = None`) ──────────────────
    {
        let ctl = IsolatedCtlDaemon::start().await;
        let bridge = RunningBridge::start(ctl.sock_path.clone()).await;
        let cli = ctl.client();

        assert!(
            bridge.port.bootstrapped_workspaces().is_empty(),
            "flat mode must never bootstrap a workspace"
        );
        assert!(
            bridge.port.created_channels().is_empty(),
            "flat mode must never create workspace channels"
        );

        // Dynamic topic in flat mode uses `create_group` (NOT `create_workspace_channel`).
        let flat_post = cli
            .call(
                "corvid-mls",
                op_json(
                    "post",
                    json!({"topic": "flat-topic", "body": "flat group message"}),
                ),
            )
            .await
            .unwrap();
        let flat_msg_id = flat_post["id"].as_i64().unwrap();
        cli.call(
            "ctl-translate",
            op_json(
                "translation_put",
                json!({"msg_id": flat_msg_id, "plain_text": "Flat group message."}),
            ),
        )
        .await
        .unwrap();

        wait_until(Duration::from_secs(4), || {
            bridge.port.created_groups().len() == 1
        })
        .await;
        assert!(bridge.port.created_channels().is_empty());
        let flat_convo_id = bridge.port.created_groups()[0].convo_id.clone();
        wait_until(Duration::from_secs(4), || {
            !bridge.port.sent_in_convo(&flat_convo_id).is_empty()
        })
        .await;

        // iPhone reply in flat mode -> enters ctl and NEVER echoes back to MLS.
        let coord_before = bridge.port.sent_in_convo("convo-coord").len();
        bridge
            .port
            .emit_inbound(InboundMlsEvent::Message(InboundMlsMessage {
                convo_id: "convo-coord".into(),
                message_id: uuid::Uuid::new_v4().hyphenated().to_string(),
                sender_did: Some(OWNER_DID.into()),
                plaintext: "flat mode zero echo check".into(),
                epoch: 1,
                seq: 1,
            }))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(bridge.port.sent_in_convo("convo-coord").len(), coord_before);

        // `catmos mcp` in flat mode returns null workspace fields and refuses write tools.
        let bin = env!("CARGO_BIN_EXE_catmos");
        let mut child = TokioCommand::new(bin)
            .args([
                "mcp",
                "--state-db",
                bridge.state_db.to_str().unwrap(),
                "--ipc-socket",
                bridge.ipc_sock.to_str().unwrap(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn catmos mcp (flat)");
        let mut stdin = child.stdin.take().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();

        let inspect_flat = send_mcp_rpc(
            &mut stdin,
            &mut lines,
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "mls_inspect_convo", "arguments": {"convo": "#coord"}}}),
        )
        .await;
        let flat_sc = &inspect_flat["result"]["structuredContent"];
        assert_eq!(flat_sc["bridge_status"], "online");
        assert_eq!(flat_sc["conversation_kind"], "group");
        assert!(flat_sc["workspace_did"].is_null());
        assert!(flat_sc["channel_space_uri"].is_null());
        assert!(flat_sc["channel_rkey"].is_null());
        assert!(flat_sc["binding_status"].is_null());

        drop(stdin);
        let _ = child.wait().await;
        bridge.stop().await;
    }

    // ── Part B: Atmosphere Group Workspace Mode ─────────────────────────
    const WORKSPACE_DID: &str = "did:plc:catbirdagentsws111";
    let expected_space_uri = format!("at:space/{WORKSPACE_DID}/blue.catbird.chat.channels/default");

    let ctl = IsolatedCtlDaemon::start().await;
    let bridge = RunningBridge::start_workspace(ctl.sock_path.clone(), WORKSPACE_DID, true).await;
    let cli = ctl.client();

    // 1. Verify workspace bootstrap: Categories Core(100), Streams(200), Topics(300),
    //    admin stewards (@josh.uno + ctl.swan.place), member bots (wren/corvid/pipit/kestrel),
    //    and canonical channels `#coord`, `#questions`, `#coord-raw` (muted).
    let bootstrapped = bridge.port.bootstrapped_workspaces();
    assert_eq!(bootstrapped.len(), 1);
    let ws = &bootstrapped[0];
    assert_eq!(ws.workspace_did, WORKSPACE_DID);
    let cat_triples: Vec<(&str, i64)> = ws
        .categories
        .iter()
        .map(|c| (c.name.as_str(), c.order))
        .collect();
    assert_eq!(
        cat_triples,
        vec![("Core", 100), ("Streams", 200), ("Topics", 300)]
    );

    let owner_role = ws
        .member_roles
        .iter()
        .find(|m| m.did == OWNER_DID)
        .expect("owner role");
    assert_eq!(owner_role.role, "admin");
    assert!(!owner_role.bot);

    let ctl_role = ws
        .member_roles
        .iter()
        .find(|m| m.did == bridge.port.persona_did(PersonaKind::Ctl))
        .expect("ctl role");
    assert_eq!(ctl_role.role, "admin");
    assert!(ctl_role.bot);

    for bird in [
        PersonaKind::Wren,
        PersonaKind::Corvid,
        PersonaKind::Pipit,
        PersonaKind::Kestrel,
    ] {
        let role = ws
            .member_roles
            .iter()
            .find(|m| m.did == bridge.port.persona_did(bird))
            .expect("bird role");
        assert_eq!(role.role, "member");
        assert!(role.bot);
    }

    assert!(
        bridge.port.created_groups().is_empty(),
        "workspace mode must create Space-backed channels, not flat groups"
    );
    let initial_channels = bridge.port.created_channels();
    assert_eq!(initial_channels.len(), 3);
    let ch_coord = initial_channels
        .iter()
        .find(|c| c.name == "coord")
        .expect("#coord channel")
        .clone();
    let ch_questions = initial_channels
        .iter()
        .find(|c| c.name == "questions")
        .expect("#questions channel")
        .clone();
    let ch_raw = initial_channels
        .iter()
        .find(|c| c.name == "coord-raw")
        .expect("#coord-raw channel")
        .clone();

    assert_eq!(ch_coord.category_name, "Core");
    assert_eq!(ch_coord.channel_space_uri, expected_space_uri);
    assert_eq!(ch_coord.conversation_kind, "channel");
    assert_eq!(ch_coord.binding_status, "verified");
    assert!(!ch_coord.muted);

    assert_eq!(ch_questions.category_name, "Core");
    assert_eq!(ch_questions.channel_space_uri, expected_space_uri);
    assert!(!ch_questions.muted);

    assert_eq!(ch_raw.category_name, "Streams");
    assert_eq!(ch_raw.channel_space_uri, expected_space_uri);
    assert!(ch_raw.muted, "#coord-raw must be muted by default");

    // 2. Redaction + UUIDv4 outbox + rotated ID dedup + zero echo in workspace channels.
    cli.call(
        "claude-fleet-followup",
        op_json(
            "claim",
            json!({"path": "/Users/josh/Developer/Catbird+Petrel/Catbird", "ttl_secs": 3600}),
        ),
    )
    .await
    .unwrap();
    let rotated_id = uuid::Uuid::new_v4().hyphenated().to_string();
    bridge.port.script_next_send_rotated_id(rotated_id.clone());

    let coord_post = cli
        .call(
            "claude-fleet-followup",
            op_json(
                "post",
                json!({
                    "topic": "coord",
                    "body": "workspace green ghp_1234567890abcdef1234567890abcdef1234"
                }),
            ),
        )
        .await
        .unwrap();
    let coord_msg_id = coord_post["id"].as_i64().unwrap();
    wait_until(Duration::from_secs(4), || {
        !bridge.port.sent_in_convo(&ch_raw.convo_id).is_empty()
    })
    .await;
    let raw_sent = &bridge.port.sent_in_convo(&ch_raw.convo_id)[0];
    assert_eq!(raw_sent.persona, PersonaKind::Wren);
    assert!(!raw_sent.text.contains("ghp_1234"));
    assert!(raw_sent.text.contains("[REDACTED]"));
    assert_eq!(raw_sent.delivered_msg_id, rotated_id);
    assert!(bridge.state.is_mls_seen(&rotated_id).unwrap());

    cli.call(
        "ctl-translate",
        op_json(
            "translation_put",
            json!({"msg_id": coord_msg_id, "plain_text": "Workspace build passed."}),
        ),
    )
    .await
    .unwrap();
    wait_until(Duration::from_secs(4), || {
        !bridge.port.sent_in_convo(&ch_coord.convo_id).is_empty()
    })
    .await;

    // Echo tests: persona DID echo + rotated ID replay -> ZERO re-entry into ctl!
    let before_echo = cli
        .board_view_topic(Some("coord"), &[], None, Some(50), false)
        .await
        .unwrap()
        .messages
        .len();
    bridge
        .port
        .emit_inbound(InboundMlsEvent::Message(InboundMlsMessage {
            convo_id: ch_coord.convo_id.clone(),
            message_id: uuid::Uuid::new_v4().hyphenated().to_string(),
            sender_did: Some(bridge.port.persona_did(PersonaKind::Wren)),
            plaintext: "[claude · fleet-followup] Workspace build passed.".into(),
            epoch: 1,
            seq: 1,
        }))
        .await
        .unwrap();
    bridge
        .port
        .emit_inbound(InboundMlsEvent::Message(InboundMlsMessage {
            convo_id: ch_raw.convo_id.clone(),
            message_id: rotated_id.clone(),
            sender_did: Some(OWNER_DID.into()),
            plaintext: "replayed rotated uuid".into(),
            epoch: 1,
            seq: 1,
        }))
        .await
        .unwrap();
    // Stranger DID spoof -> rejected!
    bridge
        .port
        .emit_inbound(InboundMlsEvent::Message(InboundMlsMessage {
            convo_id: ch_coord.convo_id.clone(),
            message_id: uuid::Uuid::new_v4().hyphenated().to_string(),
            sender_did: Some(STRANGER_DID.into()),
            plaintext: "@all spoofed command".into(),
            epoch: 1,
            seq: 2,
        }))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    let after_echo = cli
        .board_view_topic(Some("coord"), &[], None, Some(50), false)
        .await
        .unwrap()
        .messages
        .len();
    assert_eq!(before_echo, after_echo);

    // Owner human ingress from iPhone in workspace `#coord` -> lands in ctl as human & ZERO echo back!
    let coord_mls_before_ios = bridge.port.sent_in_convo(&ch_coord.convo_id).len();
    let raw_mls_before_ios = bridge.port.sent_in_convo(&ch_raw.convo_id).len();
    bridge
        .port
        .emit_inbound(InboundMlsEvent::Message(InboundMlsMessage {
            convo_id: ch_coord.convo_id.clone(),
            message_id: uuid::Uuid::new_v4().hyphenated().to_string(),
            sender_did: Some(OWNER_DID.into()),
            plaintext: "workspace reply from iPhone".into(),
            epoch: 1,
            seq: 3,
        }))
        .await
        .unwrap();
    let mut found_human = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        let msgs = cli
            .board_view_topic(Some("coord"), &[], None, Some(50), false)
            .await
            .unwrap()
            .messages;
        if let Some(m) = msgs
            .into_iter()
            .find(|m| m.body == "workspace reply from iPhone")
        {
            found_human = Some(m);
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let human_msg = found_human.expect("owner reply should reach ctl");
    assert_eq!(human_msg.agent, "josh");
    assert_eq!(human_msg.sender_kind, "human");
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        bridge.port.sent_in_convo(&ch_coord.convo_id).len(),
        coord_mls_before_ios,
        "workspace iPhone post must never echo back to #coord"
    );
    assert_eq!(
        bridge.port.sent_in_convo(&ch_raw.convo_id).len(),
        raw_mls_before_ios,
        "workspace iPhone post must never echo back to #coord-raw"
    );

    // 3. Excluded topics (`events`, `remote-exec`, `answers`, `mls-debug`, `[mls-dogfood]`)
    //    must NEVER create workspace channels or echo `[mls-dogfood]`!
    let ask = cli
        .call(
            "corvid-mls",
            op_json(
                "ask",
                json!({"question": "Enable workspace channels?", "default": "yes"}),
            ),
        )
        .await
        .unwrap();
    let q_id = ask["id"].as_i64().unwrap();
    wait_until(Duration::from_secs(4), || {
        bridge
            .port
            .sent_in_convo(&ch_questions.convo_id)
            .iter()
            .any(|m| m.text.contains(&format!("q#{q_id}")))
    })
    .await;
    bridge
        .port
        .emit_inbound(InboundMlsEvent::Message(InboundMlsMessage {
            convo_id: ch_questions.convo_id.clone(),
            message_id: uuid::Uuid::new_v4().hyphenated().to_string(),
            sender_did: Some(OWNER_DID.into()),
            plaintext: "approve".into(),
            epoch: 1,
            seq: 4,
        }))
        .await
        .unwrap();
    wait_until(Duration::from_secs(4), || {
        !bridge.port.reactions().is_empty()
    })
    .await;

    for (topic, body) in [
        ("remote-exec", "cmd run"),
        ("mls-debug", "epoch mismatch"),
        ("coord", "[mls-dogfood] suppressed diagnostic"),
    ] {
        cli.call(
            "corvid-mls",
            op_json("post", json!({"topic": topic, "body": body})),
        )
        .await
        .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        bridge.port.created_channels().len(),
        3,
        "excluded topics must never create workspace channels"
    );
    assert!(bridge
        .port
        .sent_messages()
        .iter()
        .all(|m| !m.text.contains("[mls-dogfood]")));

    // 4. Dynamic `#<topic>` creates a Space-backed channel in `Topics` (order 300) + `channels/default`.
    let dyn_post = cli
        .call(
            "agy-ios",
            op_json(
                "post",
                json!({"topic": "catbird-ios", "body": "wired workspace rail"}),
            ),
        )
        .await
        .unwrap();
    let dyn_msg_id = dyn_post["id"].as_i64().unwrap();
    cli.call(
        "ctl-translate",
        op_json(
            "translation_put",
            json!({"msg_id": dyn_msg_id, "plain_text": "Wired the workspace rail."}),
        ),
    )
    .await
    .unwrap();

    wait_until(Duration::from_secs(4), || {
        bridge.port.created_channels().len() == 4
    })
    .await;
    assert!(bridge.port.created_groups().is_empty());
    let ch_dyn = bridge.port.created_channels()[3].clone();
    assert_eq!(ch_dyn.name, "catbird-ios");
    assert_eq!(ch_dyn.category_name, "Topics");
    assert_eq!(ch_dyn.category_rkey.as_deref(), Some("cat-topics"));
    assert_eq!(ch_dyn.channel_space_uri, expected_space_uri);
    assert_eq!(ch_dyn.conversation_kind, "channel");
    assert_eq!(ch_dyn.binding_status, "verified");
    assert!(!ch_dyn.muted);

    // Owner joins `#catbird-ios` -> triggers one-time catch-up recap + refreshes telemetry snapshots.
    bridge
        .port
        .emit_inbound(InboundMlsEvent::MemberJoined {
            convo_id: ch_dyn.convo_id.clone(),
            member_did: OWNER_DID.to_string(),
        })
        .await
        .unwrap();
    wait_until(Duration::from_secs(4), || {
        bridge
            .port
            .sent_in_convo(&ch_dyn.convo_id)
            .iter()
            .any(|m| m.text.contains("Catch-up recap for #catbird-ios"))
    })
    .await;
    wait_until(Duration::from_secs(4), || {
        bridge
            .state
            .read_convo_snapshot("#catbird-ios")
            .ok()
            .flatten()
            .is_some()
    })
    .await;

    // 5. Read-only `catmos mcp` surfaces `workspace_did`, `channel_space_uri`, `channel_rkey`,
    //    and `binding_status` both online (live IPC) and offline (SQLite WAL), with ZERO write tools.
    let state_db = bridge.state_db.clone();
    let ipc_sock = bridge.ipc_sock.clone();
    let bin = env!("CARGO_BIN_EXE_catmos");
    let mut child = TokioCommand::new(bin)
        .args([
            "mcp",
            "--state-db",
            state_db.to_str().unwrap(),
            "--ipc-socket",
            ipc_sock.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn catmos mcp (workspace)");
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();

    let tools_resp = send_mcp_rpc(
        &mut stdin,
        &mut lines,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
    )
    .await;
    let tool_names: Vec<&str> = tools_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tool_names,
        vec!["mls_health", "partridge_status", "mls_inspect_convo"]
    );

    let refused = send_mcp_rpc(
        &mut stdin,
        &mut lines,
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "mls_create_channel", "arguments": {"name": "forged"}}}),
    )
    .await;
    assert_eq!(refused["error"]["code"], -32602);

    let live_inspect_dyn = send_mcp_rpc(
        &mut stdin,
        &mut lines,
        &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "mls_inspect_convo", "arguments": {"convo": "#catbird-ios"}}}),
    )
    .await;
    let dyn_sc = &live_inspect_dyn["result"]["structuredContent"];
    assert_eq!(dyn_sc["bridge_status"], "online");
    assert_eq!(dyn_sc["found"], true);
    assert_eq!(dyn_sc["conversation_kind"], "channel");
    assert_eq!(dyn_sc["workspace_did"], WORKSPACE_DID);
    assert_eq!(dyn_sc["channel_space_uri"], expected_space_uri);
    assert_eq!(dyn_sc["channel_rkey"], ch_dyn.channel_rkey);
    assert_eq!(dyn_sc["binding_status"], "verified");
    assert_eq!(dyn_sc["category_name"], "Topics");
    assert_eq!(dyn_sc["muted"], false);

    let live_inspect_raw = send_mcp_rpc(
        &mut stdin,
        &mut lines,
        &json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "mls_inspect_convo", "arguments": {"convo": "#coord-raw"}}}),
    )
    .await;
    let raw_sc = &live_inspect_raw["result"]["structuredContent"];
    assert_eq!(raw_sc["workspace_did"], WORKSPACE_DID);
    assert_eq!(raw_sc["channel_space_uri"], expected_space_uri);
    assert_eq!(raw_sc["channel_rkey"], ch_raw.channel_rkey);
    assert_eq!(raw_sc["binding_status"], "verified");
    assert_eq!(raw_sc["category_name"], "Streams");
    assert_eq!(raw_sc["muted"], true);

    // Stop bridge -> verify offline SQLite WAL fallback still returns workspace binding fields.
    let _keep_dir = bridge.stop().await;
    wait_until(Duration::from_secs(3), || !Path::new(&ipc_sock).exists()).await;

    let offline_inspect_dyn = send_mcp_rpc(
        &mut stdin,
        &mut lines,
        &json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "mls_inspect_convo", "arguments": {"convo": "#catbird-ios"}}}),
    )
    .await;
    let off_sc = &offline_inspect_dyn["result"]["structuredContent"];
    assert_eq!(off_sc["bridge_status"], "bridge_offline");
    assert_eq!(off_sc["source"], "sqlite_snapshot");
    assert_eq!(off_sc["workspace_did"], WORKSPACE_DID);
    assert_eq!(off_sc["channel_space_uri"], expected_space_uri);
    assert_eq!(off_sc["channel_rkey"], ch_dyn.channel_rkey);
    assert_eq!(off_sc["binding_status"], "verified");

    drop(stdin);
    let _ = child.wait().await;
}

#[tokio::test]
async fn e2e_workspace_mode_od1c_and_archive_indexer_batch_flush() {
    const WORKSPACE_DID: &str = "did:plc:catbirdagentsod1c1";
    const INDEXER_DID: &str = "did:web:archive.catbird.blue";

    let ctl = IsolatedCtlDaemon::start().await;
    let bridge = RunningBridge::start_workspace_with_options(
        ctl.sock_path.clone(),
        WORKSPACE_DID,
        true,
        true,
        Some(INDEXER_DID.to_string()),
    )
    .await;
    let cli = ctl.client();

    // 1. Verify OD-1C & Archive Indexer configuration propagated during workspace bootstrap.
    assert!(bridge.port.is_workspace_od1c_enabled());
    assert_eq!(
        bridge.port.configured_archive_indexer_did().as_deref(),
        Some(INDEXER_DID)
    );
    let bootstrapped = bridge.port.bootstrapped_workspaces();
    assert_eq!(bootstrapped.len(), 1);
    assert!(bootstrapped[0].od1c_enabled);
    assert_eq!(
        bootstrapped[0].archive_indexer_did.as_deref(),
        Some(INDEXER_DID)
    );

    let initial_channels = bridge.port.created_channels();
    assert_eq!(initial_channels.len(), 3);
    assert!(initial_channels.iter().all(|c| c.od1c_enabled));
    assert!(initial_channels
        .iter()
        .all(|c| c.archive_indexer_did.as_deref() == Some(INDEXER_DID)));
    let ch_raw = initial_channels
        .iter()
        .find(|c| c.name == "coord-raw")
        .expect("#coord-raw")
        .clone();
    let ch_coord = initial_channels
        .iter()
        .find(|c| c.name == "coord")
        .expect("#coord")
        .clone();

    // 2. Post via ctl -> delivers into OD-1C workspace channels & triggers Partridge v2 batch flush.
    let post = cli
        .call(
            "corvid-mls",
            op_json(
                "post",
                json!({
                    "topic": "coord",
                    "body": "od1c + archive indexer batch flush smoke test"
                }),
            ),
        )
        .await
        .unwrap();
    let msg_id = post["id"].as_i64().unwrap();
    wait_until(Duration::from_secs(4), || {
        !bridge.port.sent_in_convo(&ch_raw.convo_id).is_empty()
            && bridge
                .port
                .v2_channel_flushes()
                .iter()
                .any(|(_, cid)| cid == &ch_raw.convo_id)
    })
    .await;

    cli.call(
        "ctl-translate",
        op_json(
            "translation_put",
            json!({"msg_id": msg_id, "plain_text": "OD-1C and Archive Indexer flush passed."}),
        ),
    )
    .await
    .unwrap();
    wait_until(Duration::from_secs(4), || {
        !bridge.port.sent_in_convo(&ch_coord.convo_id).is_empty()
            && bridge
                .port
                .v2_channel_flushes()
                .iter()
                .any(|(_, cid)| cid == &ch_coord.convo_id)
    })
    .await;

    // 3. Simulate a Policy B stale-allow outage and verify read-only `catmos mcp` reports
    //    workspace_od1c, archive_indexer_did, v2_channel_batches_flushed, and auth_outage_active.
    bridge
        .port
        .set_channel_auth_outages(vec![catbird_mls::ChannelAuthOutageState {
            active: true,
            group_did: Some(WORKSPACE_DID.to_string()),
            channel_space_uri: Some(ch_coord.channel_space_uri.clone()),
            stale_grace_expires_at: Some(chrono::Utc::now().timestamp_millis() + 600_000),
            retry_after_seconds: None,
            message: None,
        }]);

    let state_db = bridge.state_db.clone();
    let ipc_sock = bridge.ipc_sock.clone();
    let bin = env!("CARGO_BIN_EXE_catmos");
    let mut child = TokioCommand::new(bin)
        .args([
            "mcp",
            "--state-db",
            state_db.to_str().unwrap(),
            "--ipc-socket",
            ipc_sock.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn catmos mcp (od1c)");
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();

    let health = send_mcp_rpc(
        &mut stdin,
        &mut lines,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "mls_health", "arguments": {}}}),
    )
    .await;
    let hsc = &health["result"]["structuredContent"];
    assert_eq!(hsc["workspace_mode"], true);
    assert_eq!(hsc["workspace_od1c"], true);
    assert_eq!(hsc["archive_indexer_did"], INDEXER_DID);
    assert_eq!(hsc["active_auth_outages"].as_array().map(Vec::len), Some(1));

    let partridge = send_mcp_rpc(
        &mut stdin,
        &mut lines,
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "partridge_status", "arguments": {"persona": "corvid"}}}),
    )
    .await;
    let psc = &partridge["result"]["structuredContent"];
    let corvid_batches = psc["personas"][0]["partridge"]["v2_channel_batches_flushed"]
        .as_u64()
        .unwrap_or(0);
    assert!(
        corvid_batches >= 1,
        "expected >=1 v2 channel archive batch flushed by corvid, got {psc}"
    );

    let inspect = send_mcp_rpc(
        &mut stdin,
        &mut lines,
        &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "mls_inspect_convo", "arguments": {"convo": "#coord"}}}),
    )
    .await;
    let isc = &inspect["result"]["structuredContent"];
    assert_eq!(isc["od1c_enabled"], true);
    assert_eq!(isc["auth_outage_active"], true);

    drop(stdin);
    let _ = child.wait().await;
    bridge.stop().await;
}
