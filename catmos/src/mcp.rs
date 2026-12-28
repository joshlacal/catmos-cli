//! Strictly read-only diagnostic MCP stdio server (`catmos mcp`).
//!
//! Speaks MCP `2026-07-28` (`server/discover`) and `2025-11-25`..`2024-11-05` (`initialize`)
//! over newline-delimited JSON-RPC 2.0 on stdin/stdout.
//!
//! Security & zero-contention invariants:
//! - Exposes **ONLY** `mls_health`, `partridge_status`, and `mls_inspect_convo` (ZERO write tools).
//! - NEVER imports or touches `catmos_core`, macOS Keychain, OAuth stores, or MLS SQLCipher DBs.
//! - Queries the running `catmos bridge` over its read-only Unix IPC socket (`bridge.sock`)
//!   and falls back cleanly to `BridgeState::open_readonly` (`bridge_status = "bridge_offline"`).

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::bridge::config::{default_ipc_socket_path, default_state_db_path, PersonaKind};
use crate::bridge::state::{BridgeState, RecentErrorRecord};

/// Protocol versions advertised by `catmos mcp` (newest first).
pub const SUPPORTED_MCP_VERSIONS: &[&str] = &[
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];

/// Exact set of allowed read-only tool names.
pub const READONLY_TOOL_NAMES: &[&str] = &["mls_health", "partridge_status", "mls_inspect_convo"];

const IPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const IPC_READ_TIMEOUT: Duration = Duration::from_secs(3);

/// Read-only IPC request sent from `catmos mcp` to `catmos bridge` over `bridge.sock`.
///
/// Framed as a single newline-terminated JSON object (`\n`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeIpcRequest {
    /// Operation name: `"health"`, `"partridge"`, or `"inspect_convo"`.
    pub op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub convo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persona: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recent_limit: Option<usize>,
}

/// Read-only IPC response returned by `catmos bridge` over `bridge.sock`.
///
/// Framed as a single newline-terminated JSON object (`\n`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BridgeIpcResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl BridgeIpcResponse {
    pub fn ok(data: Value) -> Self {
        Self {
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(msg.into()),
        }
    }
}

/// Entrypoint for `catmos mcp [--state-db PATH] [--ipc-socket PATH]`.
pub async fn run_mcp(state_db: Option<PathBuf>, ipc_socket: Option<PathBuf>) -> Result<()> {
    let state_db = state_db.unwrap_or_else(default_state_db_path);
    let ipc_socket = ipc_socket.unwrap_or_else(default_ipc_socket_path);
    let mut server = McpServer::new(state_db, ipc_socket);

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut stdout = tokio::io::stdout();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Array(batch)) => {
                for msg in batch {
                    if let Some(resp) = server.handle_message(msg).await {
                        write_json_line(&mut stdout, &resp).await?;
                    }
                }
            }
            Ok(msg) => {
                if let Some(resp) = server.handle_message(msg).await {
                    write_json_line(&mut stdout, &resp).await?;
                }
            }
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32700,
                        "message": format!("parse error: {e}")
                    }
                });
                write_json_line(&mut stdout, &err_resp).await?;
            }
        }
    }

    Ok(())
}

async fn write_json_line(stdout: &mut tokio::io::Stdout, value: &Value) -> Result<()> {
    let mut line = serde_json::to_string(value)?;
    line.push('\n');
    stdout.write_all(line.as_bytes()).await?;
    stdout.flush().await?;
    Ok(())
}

struct McpServer {
    state_db: PathBuf,
    ipc_socket: PathBuf,
    modern: bool,
}

impl McpServer {
    fn new(state_db: PathBuf, ipc_socket: PathBuf) -> Self {
        Self {
            state_db,
            ipc_socket,
            modern: false,
        }
    }

    async fn handle_message(&mut self, msg: Value) -> Option<Value> {
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications have no `id` and expect no reply.
        let id = msg.get("id").cloned()?;

        // Honor MCP 2026-07-28 per-request protocol version metadata.
        if params
            .get("_meta")
            .and_then(|m| m.get("io.modelcontextprotocol/protocolVersion"))
            .and_then(Value::as_str)
            == Some("2026-07-28")
        {
            self.modern = true;
        }

        let outcome: std::result::Result<Value, (i64, String)> = match method {
            "server/discover" => {
                self.modern = true;
                Ok(json!({
                    "resultType": "complete",
                    "supportedVersions": SUPPORTED_MCP_VERSIONS,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "instructions": server_instructions(),
                    "ttlMs": 0,
                    "cacheScope": "private",
                    "_meta": {
                        "io.modelcontextprotocol/serverInfo": {
                            "name": "catmos",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }
                }))
            }
            "initialize" => {
                let asked = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or(SUPPORTED_MCP_VERSIONS[0]);
                let version = if SUPPORTED_MCP_VERSIONS.contains(&asked) {
                    asked
                } else {
                    SUPPORTED_MCP_VERSIONS[0]
                };
                let is_mod = version == "2026-07-28";
                if is_mod {
                    self.modern = true;
                }
                let mut res = json!({
                    "protocolVersion": version,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "catmos",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": server_instructions()
                });
                if is_mod {
                    res["resultType"] = json!("complete");
                    res["_meta"] = json!({
                        "io.modelcontextprotocol/serverInfo": {
                            "name": "catmos",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    });
                }
                Ok(res)
            }
            "ping" => Ok(finish_result(json!({}), self.modern, false)),
            "tools/list" => Ok(finish_result(
                json!({ "tools": readonly_tools_schema() }),
                self.modern,
                true,
            )),
            "resources/list" => Ok(finish_result(json!({ "resources": [] }), self.modern, true)),
            "resources/templates/list" => Ok(finish_result(
                json!({ "resourceTemplates": [] }),
                self.modern,
                true,
            )),
            "prompts/list" => Ok(finish_result(json!({ "prompts": [] }), self.modern, true)),
            "tools/call" => self.handle_tool_call(&params).await,
            _ => Err((-32601, format!("method not found: {method}"))),
        };

        let resp = match outcome {
            Ok(result) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result
            }),
            Err((code, message)) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": code,
                    "message": message
                }
            }),
        };
        Some(resp)
    }

    async fn handle_tool_call(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        if !READONLY_TOOL_NAMES.contains(&name) {
            return Err((
                -32602,
                format!(
                    "tool {name:?} is disallowed: catmos mcp is strictly read-only and only exposes {:?}",
                    READONLY_TOOL_NAMES
                ),
            ));
        }

        let persona = match args.get("persona").and_then(Value::as_str) {
            Some(raw) if !raw.trim().is_empty() => match PersonaKind::parse(raw) {
                Some(kind) => Some(kind.as_str().to_string()),
                None => {
                    return Err((
                        -32602,
                        format!(
                            "invalid persona {raw:?}; expected one of wren, corvid, pipit, kestrel, ctl"
                        ),
                    ));
                }
            },
            _ => None,
        };

        let payload = match name {
            "mls_health" => self.eval_mls_health(persona.as_deref()).await,
            "partridge_status" => self.eval_partridge_status(persona.as_deref()).await,
            "mls_inspect_convo" => {
                let convo = args
                    .get("convo")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| (-32602, "missing required argument: convo".to_string()))?;
                let recent_limit = args
                    .get("recent_limit")
                    .and_then(Value::as_u64)
                    .map(|n| (n as usize).clamp(1, 100));
                self.eval_inspect_convo(convo, persona.as_deref(), recent_limit)
                    .await
            }
            _ => unreachable!("checked against READONLY_TOOL_NAMES above"),
        };

        match payload {
            Ok(mut data) => {
                sanitize_diagnostic_value(&mut data);
                let text = serde_json::to_string_pretty(&data).unwrap_or_else(|_| data.to_string());
                Ok(finish_result(
                    json!({
                        "content": [{ "type": "text", "text": text }],
                        "structuredContent": data
                    }),
                    self.modern,
                    false,
                ))
            }
            Err(err_msg) => Ok(finish_result(
                json!({
                    "content": [{ "type": "text", "text": format!("error: {err_msg}") }],
                    "isError": true
                }),
                self.modern,
                false,
            )),
        }
    }

    async fn eval_mls_health(&self, persona: Option<&str>) -> std::result::Result<Value, String> {
        let req = BridgeIpcRequest {
            op: "health".to_string(),
            convo: None,
            persona: persona.map(str::to_string),
            recent_limit: None,
        };
        if let Some(ipc_result) = query_bridge_ipc(&self.ipc_socket, &req).await {
            return match ipc_result {
                Ok(mut val) => {
                    ensure_bridge_status(&mut val, "online");
                    Ok(val)
                }
                Err(e) => Err(e),
            };
        }

        // Offline fallback: read strictly from bridge_state.db in read-only mode.
        Ok(read_offline_health(&self.state_db, persona))
    }

    async fn eval_partridge_status(
        &self,
        persona: Option<&str>,
    ) -> std::result::Result<Value, String> {
        let req = BridgeIpcRequest {
            op: "partridge".to_string(),
            convo: None,
            persona: persona.map(str::to_string),
            recent_limit: None,
        };
        if let Some(ipc_result) = query_bridge_ipc(&self.ipc_socket, &req).await {
            return match ipc_result {
                Ok(mut val) => {
                    ensure_bridge_status(&mut val, "online");
                    Ok(val)
                }
                Err(e) => Err(e),
            };
        }

        Ok(read_offline_partridge(&self.state_db, persona))
    }

    async fn eval_inspect_convo(
        &self,
        convo: &str,
        persona: Option<&str>,
        recent_limit: Option<usize>,
    ) -> std::result::Result<Value, String> {
        let req = BridgeIpcRequest {
            op: "inspect_convo".to_string(),
            convo: Some(convo.to_string()),
            persona: persona.map(str::to_string),
            recent_limit,
        };
        if let Some(ipc_result) = query_bridge_ipc(&self.ipc_socket, &req).await {
            return match ipc_result {
                Ok(mut val) => {
                    ensure_bridge_status(&mut val, "online");
                    truncate_recent_messages(&mut val, recent_limit.unwrap_or(20));
                    Ok(val)
                }
                Err(e) => Err(e),
            };
        }

        Ok(read_offline_convo(
            &self.state_db,
            convo,
            recent_limit.unwrap_or(20),
        ))
    }
}

fn server_instructions() -> &'static str {
    "Read-only diagnostic MCP server for catmos bridge (MLS 0x0010 + Partridge). \
     Exposes ONLY mls_health, partridge_status, and mls_inspect_convo. \
     All writes go exclusively through ctl_* tools; this server never writes to MLS or accesses Keychain/OAuth."
}

fn readonly_tools_schema() -> Value {
    let persona_prop = json!({
        "type": "string",
        "enum": ["wren", "corvid", "pipit", "kestrel", "ctl"],
        "description": "Optional persona filter"
    });
    let ro_annotations = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    });

    json!([
        {
            "name": "mls_health",
            "description": "Read-only bridge health: liveness, per-persona WebSocket state, active conversations, key-package counts, PlatformChangeEvent alerts, outbox backlog depth, and last 5 [mls-dogfood] errors.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "persona": persona_prop
                },
                "additionalProperties": false
            },
            "annotations": ro_annotations
        },
        {
            "name": "partridge_status",
            "description": "Read-only Partridge Spaces backup telemetry: per-persona enabled flag, mailbox epoch, enrolled device count, witness status, recovery-code bound flag, last flush timestamp, and recent flush errors.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "persona": {
                        "type": "string",
                        "enum": ["wren", "corvid", "pipit", "kestrel", "ctl"],
                        "description": "Optional persona filter"
                    }
                },
                "additionalProperties": false
            },
            "annotations": ro_annotations
        },
        {
            "name": "mls_inspect_convo",
            "description": "Read-only MLS conversation inspection by channel name (#coord, #questions, #coord-raw, #<topic>) or raw convo_id: returns group_id, epoch, cipher_suite, member DIDs, owner_joined, last_seq, workspace_did, channel_space_uri, channel_rkey, binding_status, sync errors, and recent message metadata.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "convo": {
                        "type": "string",
                        "description": "Channel name (#coord, #questions, #coord-raw, #<topic>) or raw convo_id"
                    },
                    "persona": {
                        "type": "string",
                        "enum": ["wren", "corvid", "pipit", "kestrel", "ctl"],
                        "description": "Optional persona perspective"
                    },
                    "recent_limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 100,
                        "description": "Maximum number of recent message metadata entries to return (default 20)"
                    }
                },
                "required": ["convo"],
                "additionalProperties": false
            },
            "annotations": ro_annotations
        }
    ])
}

fn finish_result(mut v: Value, modern: bool, cacheable: bool) -> Value {
    if modern {
        if let Some(obj) = v.as_object_mut() {
            obj.entry("resultType".to_string())
                .or_insert_with(|| json!("complete"));
            if cacheable {
                obj.entry("ttlMs".to_string()).or_insert_with(|| json!(0));
                obj.entry("cacheScope".to_string())
                    .or_insert_with(|| json!("private"));
            }
        }
    }
    v
}

/// Attempt a live read-only IPC query against `bridge.sock`.
///
/// Returns `None` when the socket is missing, offline, or times out (signaling offline fallback).
/// Returns `Some(Ok(data))` or `Some(Err(error_message))` when the bridge answered.
#[cfg(unix)]
async fn query_bridge_ipc(
    socket_path: &Path,
    req: &BridgeIpcRequest,
) -> Option<std::result::Result<Value, String>> {
    if !socket_path.exists() {
        return None;
    }

    let mut stream = match tokio::time::timeout(
        IPC_CONNECT_TIMEOUT,
        tokio::net::UnixStream::connect(socket_path),
    )
    .await
    {
        Ok(Ok(s)) => s,
        _ => return None,
    };

    let mut encoded = serde_json::to_string(req).ok()?;
    encoded.push('\n');
    if tokio::time::timeout(IPC_READ_TIMEOUT, stream.write_all(encoded.as_bytes()))
        .await
        .ok()?
        .is_err()
    {
        return None;
    }
    let _ = stream.flush().await;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    match tokio::time::timeout(IPC_READ_TIMEOUT, reader.read_line(&mut line)).await {
        Ok(Ok(n)) if n > 0 => {}
        _ => return None,
    }

    let resp: BridgeIpcResponse = serde_json::from_str(line.trim()).ok()?;
    if resp.ok {
        Some(Ok(resp.data.unwrap_or_else(|| json!({}))))
    } else {
        Some(Err(resp
            .error
            .unwrap_or_else(|| "bridge ipc error".to_string())))
    }
}

#[cfg(not(unix))]
async fn query_bridge_ipc(
    _socket_path: &Path,
    _req: &BridgeIpcRequest,
) -> Option<std::result::Result<Value, String>> {
    None
}

fn read_offline_health(state_db: &Path, persona_filter: Option<&str>) -> Value {
    let Ok(state) = BridgeState::open_readonly(state_db) else {
        return json!({
            "bridge_status": "bridge_offline",
            "source": "none",
            "snapshot_available": false,
            "snapshot_updated_at": Value::Null,
            "outbox_pending": 0,
            "personas": [],
            "recent_errors": [],
            "snapshot": Value::Null
        });
    };

    let outbox_pending = state.outbox_pending_count().unwrap_or(0);
    let recent_errors = filter_errors(
        state.recent_errors(20).unwrap_or_default(),
        persona_filter,
        5,
    );
    let (snapshot, updated_at) = match state.read_health_snapshot().ok().flatten() {
        Some((mut snap, ts)) => {
            filter_snapshot_personas(&mut snap, persona_filter);
            (Some(snap), Some(ts))
        }
        None => (None, None),
    };

    let personas = snapshot
        .as_ref()
        .and_then(|s| s.get("personas"))
        .cloned()
        .unwrap_or_else(|| json!([]));

    json!({
        "bridge_status": "bridge_offline",
        "source": "sqlite_snapshot",
        "snapshot_available": snapshot.is_some(),
        "snapshot_updated_at": updated_at,
        "outbox_pending": outbox_pending,
        "personas": personas,
        "recent_errors": recent_errors,
        "snapshot": snapshot.unwrap_or(Value::Null)
    })
}

fn read_offline_partridge(state_db: &Path, persona_filter: Option<&str>) -> Value {
    let Ok(state) = BridgeState::open_readonly(state_db) else {
        return json!({
            "bridge_status": "bridge_offline",
            "source": "none",
            "snapshot_available": false,
            "snapshot_updated_at": Value::Null,
            "personas": [],
            "recent_partridge_errors": [],
            "snapshot": Value::Null
        });
    };

    let partridge_errors: Vec<RecentErrorRecord> = state
        .recent_errors(50)
        .unwrap_or_default()
        .into_iter()
        .filter(|e| {
            let matches_persona = persona_filter.is_none_or(|p| e.persona.eq_ignore_ascii_case(p));
            matches_persona && is_partridge_error(e)
        })
        .take(10)
        .collect();

    let (snapshot, updated_at) = match state.read_health_snapshot().ok().flatten() {
        Some((mut snap, ts)) => {
            filter_snapshot_personas(&mut snap, persona_filter);
            (Some(snap), Some(ts))
        }
        None => (None, None),
    };

    let mut partridge_personas = Vec::new();
    if let Some(arr) = snapshot
        .as_ref()
        .and_then(|s| s.get("personas"))
        .and_then(Value::as_array)
    {
        for p in arr {
            let entry = json!({
                "persona": p.get("persona").cloned().unwrap_or(Value::Null),
                "handle": p.get("handle").cloned().unwrap_or(Value::Null),
                "did": p.get("did").cloned().unwrap_or(Value::Null),
                "partridge": p.get("partridge").cloned().unwrap_or(Value::Null),
            });
            partridge_personas.push(entry);
        }
    }

    json!({
        "bridge_status": "bridge_offline",
        "source": "sqlite_snapshot",
        "snapshot_available": snapshot.is_some(),
        "snapshot_updated_at": updated_at,
        "personas": partridge_personas,
        "recent_partridge_errors": partridge_errors,
        "snapshot": snapshot.unwrap_or(Value::Null)
    })
}

fn read_offline_convo(state_db: &Path, query: &str, recent_limit: usize) -> Value {
    let Ok(state) = BridgeState::open_readonly(state_db) else {
        return json!({
            "bridge_status": "bridge_offline",
            "source": "none",
            "found": false,
            "query": query,
            "error": "bridge_state.db not found"
        });
    };

    match state.read_convo_snapshot(query) {
        Ok(Some(mut snap)) => {
            ensure_bridge_status(&mut snap, "bridge_offline");
            if let Some(obj) = snap.as_object_mut() {
                obj.entry("source".to_string())
                    .or_insert_with(|| json!("sqlite_snapshot"));
                obj.entry("found".to_string())
                    .or_insert_with(|| json!(true));

                // Fill room tracking & Atmosphere Group workspace binding metadata if absent in the snapshot.
                if let Some(cid) = obj
                    .get("convo_id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                {
                    if let Ok(Some(room)) = state.room_by_convo_id(&cid) {
                        obj.entry("owner_joined".to_string())
                            .or_insert_with(|| json!(room.owner_joined));
                        obj.entry("owner_recapped".to_string())
                            .or_insert_with(|| json!(room.owner_recapped));
                        obj.entry("last_bridged_ctl_msg_id".to_string())
                            .or_insert_with(|| json!(room.last_bridged_ctl_msg_id));
                        obj.entry("last_bridged_persona".to_string())
                            .or_insert_with(|| json!(room.last_bridged_persona));
                        obj.entry("conversation_kind".to_string())
                            .or_insert_with(|| json!(room.conversation_kind));
                        obj.entry("workspace_did".to_string())
                            .or_insert_with(|| json!(room.workspace_did));
                        obj.entry("channel_space_uri".to_string())
                            .or_insert_with(|| json!(room.channel_space_uri));
                        obj.entry("channel_rkey".to_string())
                            .or_insert_with(|| json!(room.channel_rkey));
                        obj.entry("binding_status".to_string())
                            .or_insert_with(|| json!(room.binding_status));
                        obj.entry("category_name".to_string())
                            .or_insert_with(|| json!(room.category_name));
                        obj.entry("muted".to_string())
                            .or_insert_with(|| json!(room.muted));
                    }
                }
                // Always surface the four workspace binding fields (null in flat mode).
                for key in [
                    "workspace_did",
                    "channel_space_uri",
                    "channel_rkey",
                    "binding_status",
                ] {
                    obj.entry(key.to_string()).or_insert(Value::Null);
                }
            }
            truncate_recent_messages(&mut snap, recent_limit);
            snap
        }
        Ok(None) => json!({
            "bridge_status": "bridge_offline",
            "source": "sqlite_snapshot",
            "found": false,
            "query": query,
            "error": "conversation not found in cached bridge snapshots"
        }),
        Err(e) => json!({
            "bridge_status": "bridge_offline",
            "source": "sqlite_snapshot",
            "found": false,
            "query": query,
            "error": format!("failed reading convo snapshot: {e}")
        }),
    }
}

fn ensure_bridge_status(val: &mut Value, status: &str) {
    if let Some(obj) = val.as_object_mut() {
        obj.entry("bridge_status".to_string())
            .or_insert_with(|| json!(status));
    }
}

fn filter_errors(
    errors: Vec<RecentErrorRecord>,
    persona_filter: Option<&str>,
    limit: usize,
) -> Vec<RecentErrorRecord> {
    errors
        .into_iter()
        .filter(|e| persona_filter.is_none_or(|p| e.persona.eq_ignore_ascii_case(p)))
        .take(limit)
        .collect()
}

fn filter_snapshot_personas(snapshot: &mut Value, persona_filter: Option<&str>) {
    let Some(target) = persona_filter else {
        return;
    };
    if let Some(arr) = snapshot.get_mut("personas").and_then(Value::as_array_mut) {
        arr.retain(|entry| {
            entry
                .get("persona")
                .and_then(Value::as_str)
                .is_some_and(|p| p.eq_ignore_ascii_case(target))
        });
    }
}

fn is_partridge_error(err: &RecentErrorRecord) -> bool {
    let cls = err.error_class.to_ascii_lowercase();
    let det = err.detail.to_ascii_lowercase();
    for needle in ["partridge", "labyrinth", "witness", "mailbox", "flush"] {
        if cls.contains(needle) || det.contains(needle) {
            return true;
        }
    }
    false
}

fn truncate_recent_messages(val: &mut Value, limit: usize) {
    if let Some(arr) = val.get_mut("recent_messages").and_then(Value::as_array_mut) {
        if arr.len() > limit {
            arr.truncate(limit);
        }
    }
}

/// Defensively strip any sensitive credential/key fields from diagnostic JSON payloads.
fn sanitize_diagnostic_value(val: &mut Value) {
    match val {
        Value::Object(map) => {
            map.retain(|k, _| !is_sensitive_field_name(k));
            for v in map.values_mut() {
                sanitize_diagnostic_value(v);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                sanitize_diagnostic_value(item);
            }
        }
        _ => {}
    }
}

fn is_sensitive_field_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "private_key"
            | "privatekey"
            | "secret"
            | "secret_key"
            | "passphrase"
            | "password"
            | "recovery_code"
            | "recoverycode"
            | "db_key"
            | "dbkey"
            | "access_token"
            | "refresh_token"
            | "dpop_key"
            | "signing_key"
            | "encryption_key"
            | "credentials"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_nested_sensitive_fields_and_preserves_metadata() {
        let mut v = json!({
            "convo_id": "c-1",
            "epoch": 3,
            "private_key": "SUPERSECRET",
            "nested": {
                "passphrase": "bad",
                "recovery_code": "AAAA-BBBB",
                "sender_did": "did:plc:abc"
            }
        });
        sanitize_diagnostic_value(&mut v);
        assert_eq!(v["convo_id"], "c-1");
        assert_eq!(v["epoch"], 3);
        assert!(v.get("private_key").is_none());
        assert!(v["nested"].get("passphrase").is_none());
        assert!(v["nested"].get("recovery_code").is_none());
        assert_eq!(v["nested"]["sender_did"], "did:plc:abc");
    }

    #[test]
    fn readonly_tools_schema_lists_exact_three_tools() {
        let tools = readonly_tools_schema();
        let names: Vec<&str> = tools
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, READONLY_TOOL_NAMES);
    }
}
