#![forbid(unsafe_code)]

use catmos::bridge::state::BridgeState;
use catmos::mcp::{BridgeIpcRequest, BridgeIpcResponse};
use serde_json::{json, Value};
use std::path::Path;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

async fn run_mcp_session(state_db: &Path, ipc_socket: &Path, requests: &[Value]) -> Vec<Value> {
    let bin = env!("CARGO_BIN_EXE_catmos");
    let mut child = Command::new(bin)
        .arg("mcp")
        .arg("--state-db")
        .arg(state_db)
        .arg("--ipc-socket")
        .arg(ipc_socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn catmos mcp");

    let mut stdin = child.stdin.take().expect("stdin");
    for req in requests {
        let line = format!("{}\n", serde_json::to_string(req).unwrap());
        stdin.write_all(line.as_bytes()).await.unwrap();
    }
    stdin.flush().await.unwrap();
    drop(stdin);

    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout).lines();
    let mut responses = Vec::new();
    while let Some(line) = reader.next_line().await.unwrap() {
        if !line.trim().is_empty() {
            responses.push(serde_json::from_str::<Value>(&line).expect("valid JSON-RPC line"));
        }
    }

    let status = child.wait().await.expect("wait child");
    assert!(status.success(), "catmos mcp exited with {status}");
    responses
}

#[tokio::test]
async fn mcp_discover_tools_list_refuses_writes_and_serves_offline_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("bridge_state.db");
    let missing_sock = dir.path().join("missing-bridge.sock");

    // Seed bridge_state.db with health, convo, room, and error snapshots.
    let state = BridgeState::open(&db_path).unwrap();
    state
        .upsert_room("coord", "summary", "convo-coord-1", true)
        .unwrap();
    state
        .write_health_snapshot(&json!({
            "personas": [
                {
                    "persona": "ctl",
                    "handle": "ctl.swan.place",
                    "did": "did:plc:ctl001",
                    "ws_connected": true,
                    "active_convos": 3,
                    "key_packages": { "available": 40, "target": 100, "needs_replenish": false },
                    "partridge": {
                        "enabled": true,
                        "mailbox_epoch": 2,
                        "enrolled_devices": 1,
                        "witness_status": "ok",
                        "recovery_code_bound": true,
                        "last_flush_at": 1798375200
                    }
                },
                {
                    "persona": "corvid",
                    "handle": "corvid.swan.place",
                    "did": "did:plc:corvid001",
                    "ws_connected": true,
                    "active_convos": 3,
                    "partridge": {
                        "enabled": true,
                        "mailbox_epoch": 1,
                        "enrolled_devices": 1
                    }
                }
            ]
        }))
        .unwrap();
    state
        .write_convo_snapshot(
            "convo-coord-1",
            "#coord",
            &json!({
                "convo_id": "convo-coord-1",
                "topic": "#coord",
                "group_id": "grp-abc123",
                "epoch": 9,
                "cipher_suite": "MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519",
                "members": ["did:plc:ctl001", "did:plc:joshuno"],
                "owner_joined": true,
                "last_seq": 42,
                "private_key": "MUST_BE_STRIPPED",
                "passphrase": "MUST_BE_STRIPPED",
                "recent_messages": [
                    { "seq": 42, "epoch": 9, "sender_did": "did:plc:joshuno", "created_at": "2026-12-27T15:00:00Z" },
                    { "seq": 41, "epoch": 9, "sender_did": "did:plc:ctl001", "created_at": "2026-12-27T14:59:00Z" }
                ]
            }),
        )
        .unwrap();
    state
        .append_recent_error("corvid", "StaleCoordinates", "#coord", "epoch advanced")
        .unwrap();
    state
        .append_recent_error("ctl", "PartridgeFlushError", "#coord", "witness lag")
        .unwrap();

    let requests = vec![
        json!({
            "jsonrpc": "2.0",
            "id": "disc-1",
            "method": "server/discover",
            "params": {}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": "refuse-write",
            "method": "tools/call",
            "params": {
                "name": "mls_post",
                "arguments": { "convo": "#coord", "text": "forged write" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "mls_health",
                "arguments": {}
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "partridge_status",
                "arguments": { "persona": "ctl" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "mls_inspect_convo",
                "arguments": { "convo": "#coord", "recent_limit": 1 }
            }
        }),
    ];

    let responses = run_mcp_session(&db_path, &missing_sock, &requests).await;
    assert_eq!(responses.len(), requests.len());

    // 1. server/discover (MCP 2026-07-28 + string id).
    let disc = &responses[0];
    assert_eq!(disc["id"], "disc-1");
    let disc_res = &disc["result"];
    assert_eq!(disc_res["resultType"], "complete");
    assert_eq!(disc_res["ttlMs"], 0);
    assert_eq!(disc_res["cacheScope"], "private");
    let versions: Vec<&str> = disc_res["supportedVersions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(versions.contains(&"2026-07-28"));
    assert!(versions.contains(&"2025-11-25"));
    assert_eq!(
        disc_res["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "catmos"
    );

    // 2. tools/list: exact 3 read-only tools, zero write tools.
    let list_res = &responses[1]["result"];
    assert_eq!(list_res["resultType"], "complete");
    let tool_names: Vec<&str> = list_res["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tool_names,
        vec!["mls_health", "partridge_status", "mls_inspect_convo"]
    );

    // 3. tools/call on "mls_post" refused with JSON-RPC error.
    let refuse = &responses[2];
    assert_eq!(refuse["id"], "refuse-write");
    assert!(refuse.get("error").is_some(), "expected error: {refuse}");
    assert_eq!(refuse["error"]["code"], -32602);

    // 4. mls_health offline fallback returns bridge_offline + cached snapshot + recent errors.
    let health_payload = &responses[3]["result"]["structuredContent"];
    assert_eq!(health_payload["bridge_status"], "bridge_offline");
    assert_eq!(health_payload["snapshot_available"], true);
    assert_eq!(health_payload["personas"].as_array().unwrap().len(), 2);
    assert_eq!(health_payload["recent_errors"].as_array().unwrap().len(), 2);

    // 5. partridge_status filters to persona=ctl and includes Partridge flush error.
    let partridge_payload = &responses[4]["result"]["structuredContent"];
    assert_eq!(partridge_payload["bridge_status"], "bridge_offline");
    let p_personas = partridge_payload["personas"].as_array().unwrap();
    assert_eq!(p_personas.len(), 1);
    assert_eq!(p_personas[0]["persona"], "ctl");
    assert_eq!(p_personas[0]["partridge"]["mailbox_epoch"], 2);
    assert_eq!(
        partridge_payload["recent_partridge_errors"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 6. mls_inspect_convo returns seeded metadata, honors recent_limit, and strips secrets.
    let convo_payload = &responses[5]["result"]["structuredContent"];
    assert_eq!(convo_payload["bridge_status"], "bridge_offline");
    assert_eq!(convo_payload["convo_id"], "convo-coord-1");
    assert_eq!(convo_payload["epoch"], 9);
    assert_eq!(convo_payload["owner_joined"], true);
    assert_eq!(convo_payload["last_seq"], 42);
    assert_eq!(
        convo_payload["members"],
        json!(["did:plc:ctl001", "did:plc:joshuno"])
    );
    assert_eq!(
        convo_payload["recent_messages"].as_array().unwrap().len(),
        1
    );
    assert!(convo_payload.get("private_key").is_none());
    assert!(convo_payload.get("passphrase").is_none());
}

#[tokio::test]
async fn mcp_legacy_initialize_and_missing_db_returns_clean_offline_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let missing_db = dir.path().join("does-not-exist.db");
    let missing_sock = dir.path().join("does-not-exist.sock");

    let requests = vec![
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25", "capabilities": {} }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "mls_health", "arguments": {} }
        }),
    ];

    let responses = run_mcp_session(&missing_db, &missing_sock, &requests).await;
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "catmos");

    let health = &responses[1]["result"]["structuredContent"];
    assert_eq!(health["bridge_status"], "bridge_offline");
    assert_eq!(health["snapshot_available"], false);
    // Must never create the DB file in read-only mode.
    assert!(!missing_db.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn mcp_queries_live_bridge_ipc_socket_when_available() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("unused.db");
    let sock_path = dir.path().join("bridge.sock");

    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        let mut line = String::new();
        let mut reader = BufReader::new(read_half);
        reader.read_line(&mut line).await.unwrap();
        let req: BridgeIpcRequest = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(req.op, "health");
        assert_eq!(req.persona.as_deref(), Some("wren"));

        let resp = BridgeIpcResponse::ok(json!({
            "bridge_status": "online",
            "personas": [{ "persona": "wren", "ws_connected": true }],
            "outbox_pending": 0
        }));
        let out = format!("{}\n", serde_json::to_string(&resp).unwrap());
        write_half.write_all(out.as_bytes()).await.unwrap();
        write_half.flush().await.unwrap();
    });

    let requests = vec![json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "mls_health",
            "arguments": { "persona": "wren" }
        }
    })];

    let responses = run_mcp_session(&db_path, &sock_path, &requests).await;
    server_task.await.unwrap();

    assert_eq!(responses.len(), 1);
    let payload = &responses[0]["result"]["structuredContent"];
    assert_eq!(payload["bridge_status"], "online");
    assert_eq!(payload["personas"][0]["persona"], "wren");
}

#[tokio::test]
async fn mcp_inspect_convo_surfaces_workspace_binding_fields_offline_and_flat_nulls() {
    use catmos::bridge::state::RoomWorkspaceBinding;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("bridge_state.db");
    let missing_sock = dir.path().join("missing-bridge.sock");

    let state = BridgeState::open(&db_path).unwrap();
    // 1. Workspace-bound channel whose snapshot JSON omits workspace fields -> hydrated from `bridge_rooms`.
    state
        .upsert_room("coord", "summary", "convo-ws-coord", true)
        .unwrap();
    state
        .set_room_workspace_binding(
            "convo-ws-coord",
            &RoomWorkspaceBinding {
                workspace_did: "did:plc:wsagent001".into(),
                channel_space_uri: "at:space/did:plc:wsagent001/blue.catbird.chat.channels/default"
                    .into(),
                channel_rkey: "3lch0001".into(),
                category_rkey: Some("cat-core".into()),
                category_name: Some("Core".into()),
                conversation_kind: "channel".into(),
                binding_status: "verified".into(),
                muted: false,
            },
        )
        .unwrap();
    state
        .write_convo_snapshot(
            "convo-ws-coord",
            "#coord",
            &json!({
                "convo_id": "convo-ws-coord",
                "topic": "#coord",
                "group_id": "grp-ws-1",
                "epoch": 4,
                "members": ["did:plc:ctl001", "did:plc:joshuno"],
                "last_seq": 12
            }),
        )
        .unwrap();

    // 2. Flat group conversation -> workspace fields explicitly `null`.
    state
        .upsert_room("flat", "summary", "convo-flat-1", true)
        .unwrap();
    state
        .write_convo_snapshot(
            "convo-flat-1",
            "#flat",
            &json!({
                "convo_id": "convo-flat-1",
                "topic": "#flat",
                "group_id": "grp-flat-1",
                "epoch": 2,
                "members": ["did:plc:ctl001"],
                "last_seq": 3
            }),
        )
        .unwrap();

    let requests = vec![
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "mls_inspect_convo",
                "arguments": { "convo": "#coord" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "mls_inspect_convo",
                "arguments": { "convo": "#flat" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "mls_workspace_bootstrap",
                "arguments": {}
            }
        }),
    ];

    let responses = run_mcp_session(&db_path, &missing_sock, &requests).await;
    assert_eq!(responses.len(), 4);

    // Strictly read-only: zero write tools added.
    let tool_names: Vec<&str> = responses[0]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tool_names,
        vec!["mls_health", "partridge_status", "mls_inspect_convo"]
    );

    // Workspace channel hydrated cleanly from `bridge_rooms`.
    let ws_sc = &responses[1]["result"]["structuredContent"];
    assert_eq!(ws_sc["bridge_status"], "bridge_offline");
    assert_eq!(ws_sc["conversation_kind"], "channel");
    assert_eq!(ws_sc["workspace_did"], "did:plc:wsagent001");
    assert_eq!(
        ws_sc["channel_space_uri"],
        "at:space/did:plc:wsagent001/blue.catbird.chat.channels/default"
    );
    assert_eq!(ws_sc["channel_rkey"], "3lch0001");
    assert_eq!(ws_sc["binding_status"], "verified");
    assert_eq!(ws_sc["category_name"], "Core");
    assert_eq!(ws_sc["muted"], false);

    // Flat group returns `null` for all 4 workspace fields.
    let flat_sc = &responses[2]["result"]["structuredContent"];
    assert_eq!(flat_sc["conversation_kind"], "group");
    assert!(flat_sc["workspace_did"].is_null());
    assert!(flat_sc["channel_space_uri"].is_null());
    assert!(flat_sc["channel_rkey"].is_null());
    assert!(flat_sc["binding_status"].is_null());

    // Any write-like tool name is rejected.
    assert_eq!(responses[3]["error"]["code"], -32602);
}
