//! `[mls-dogfood]` self-diagnosis engine for `catmos bridge`.
//!
//! Whenever any hosted persona encounters an MLS or Partridge fault, this module:
//! 1. Persists a compact entry in `bridge_state.db` (`bridge_recent_errors`) for `catmos mcp`.
//! 2. Posts a structured `[mls-dogfood]` alert to local `ctl` topic `mls-debug` (which is
//!    hard-excluded from MLS egress so error loops are impossible).
//! 3. Maintains a deduplicated `ctl task` keyed by `(error_class, convo_id)` — opening one
//!    task on first occurrence and appending timestamped notes via `TaskUpdate` on repeats.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::bridge::config::PersonaKind;
use crate::bridge::ctl_client::CtlBridgeClient;
use crate::bridge::redact::redact_secrets;
use crate::bridge::state::BridgeState;

/// Structured protocol or infrastructure fault emitted by MLS / Partridge operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlsFault {
    pub persona: PersonaKind,
    pub error_class: String,
    pub convo: String,
    #[serde(default)]
    pub epoch: Option<u64>,
    #[serde(default)]
    pub seq: Option<u64>,
    pub detail: String,
    #[serde(default)]
    pub log_path: Option<String>,
}

/// Result of reporting a fault through [`DiagEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagReportOutcome {
    pub alert_msg_id: Option<i64>,
    pub task_id: Option<i64>,
    pub created_new_task: bool,
}

/// Self-diagnosis dispatcher writing `[mls-dogfood]` alerts and deduplicated `ctl` tasks.
#[derive(Clone)]
pub struct DiagEngine {
    state: Arc<BridgeState>,
    ctl: CtlBridgeClient,
}

impl DiagEngine {
    pub fn new(state: Arc<BridgeState>, ctl: CtlBridgeClient) -> Self {
        Self { state, ctl }
    }

    /// Classify a raw MLS/Partridge error string into a stable deduplication class name.
    pub fn classify_error(raw: &str) -> String {
        let lower = raw.to_ascii_lowercase();
        if lower.contains("stalecoordinates") || lower.contains("stale coordinates") {
            "StaleCoordinates".to_string()
        } else if lower.contains("syncincomplete") || lower.contains("sync incomplete") {
            "SyncIncomplete".to_string()
        } else if lower.contains("idempotencyconflict") || lower.contains("idempotency conflict") {
            "IdempotencyConflict".to_string()
        } else if lower.contains("welcome") {
            "WelcomeError".to_string()
        } else if lower.contains("decrypt") || lower.contains("secretreuse") {
            "DecryptError".to_string()
        } else if lower.contains("keypackage") || lower.contains("key package") {
            "KeyPackageError".to_string()
        } else if lower.contains("witness") {
            "PartridgeWitnessError".to_string()
        } else if lower.contains("partridge") || lower.contains("labyrinth") {
            "PartridgeFlushError".to_string()
        } else if lower.contains("unrecognized") && lower.contains("device") {
            "UnrecognizedOwnDevice".to_string()
        } else if lower.contains("reconnect") {
            "WsReconnectStorm".to_string()
        } else if lower.contains("websocket") || lower.contains("ws ") {
            "WsError".to_string()
        } else if lower.contains("mlserror") || lower.contains("mls") {
            "MLSError".to_string()
        } else {
            "BridgeSendError".to_string()
        }
    }

    /// Format the compact local `ctl` alert line (`topic = mls-debug`).
    pub fn format_alert(fault: &MlsFault) -> String {
        let short_err = compact_single_line(&redact_secrets(&fault.detail), 220);
        let epoch_s = fault
            .epoch
            .map(|e| e.to_string())
            .unwrap_or_else(|| "?".to_string());
        let seq_s = fault
            .seq
            .map(|s| s.to_string())
            .unwrap_or_else(|| "?".to_string());
        let log_s = fault.log_path.as_deref().unwrap_or("none");
        format!(
            "[mls-dogfood] {} persona={} convo={} epoch={} seq={} err={} log={} @corvid",
            fault.error_class,
            fault.persona.as_str(),
            fault.convo,
            epoch_s,
            seq_s,
            short_err,
            log_s
        )
    }

    /// Record a fault in `bridge_state.db`, post a `[mls-dogfood]` alert to `ctl` topic
    /// `mls-debug`, and open or append to a deduplicated `ctl task` for `(error_class, convo)`.
    pub async fn report_fault(&self, fault: MlsFault) -> Result<DiagReportOutcome> {
        let sanitized_detail = compact_single_line(&redact_secrets(&fault.detail), 400);

        // 1. Always persist recent error locally for `catmos mcp` (`mls_health` / `partridge_status`).
        let _ = self.state.append_recent_error(
            fault.persona.as_str(),
            &fault.error_class,
            &fault.convo,
            &sanitized_detail,
        );

        // 2. Post compact `[mls-dogfood]` alert to local `ctl` topic `mls-debug`.
        let alert_body = Self::format_alert(&fault);
        let alert_msg_id = match self.ctl.post_mls_dogfood(&alert_body).await {
            Ok(msg) => Some(msg.id),
            Err(e) => {
                tracing::warn!(error = %e, "failed to post [mls-dogfood] alert to ctl");
                None
            }
        };

        // 3. Deduplicated `ctl task` keyed by `(error_class, convo)`.
        let note = format!(
            "persona={} epoch={} seq={} err={}",
            fault.persona.as_str(),
            fault
                .epoch
                .map(|e| e.to_string())
                .unwrap_or_else(|| "?".to_string()),
            fault
                .seq
                .map(|s| s.to_string())
                .unwrap_or_else(|| "?".to_string()),
            sanitized_detail
        );

        let existing_task_id = self
            .state
            .open_error_task(&fault.error_class, &fault.convo)?;

        let (task_id, created_new_task) = match existing_task_id {
            Some(tid) => {
                // Verify task is still active when `task_get` is supported; if closed/done,
                // reopen by creating a fresh task.
                let is_closed = match self.ctl.task_get(tid).await {
                    Ok(t) => matches!(t.status.as_str(), "done" | "cancelled"),
                    Err(_) => false,
                };
                if is_closed {
                    let _ = self
                        .state
                        .clear_error_task(&fault.error_class, &fault.convo);
                    self.create_error_task(&fault, &note).await
                } else {
                    match self.ctl.task_update_note(tid, &note).await {
                        Ok(_) => (Some(tid), false),
                        Err(e) if e.to_string().contains("no task") => {
                            let _ = self
                                .state
                                .clear_error_task(&fault.error_class, &fault.convo);
                            self.create_error_task(&fault, &note).await
                        }
                        Err(e) => {
                            tracing::warn!(
                                task_id = tid,
                                error = %e,
                                "failed to append note to existing [mls-dogfood] task"
                            );
                            (Some(tid), false)
                        }
                    }
                }
            }
            None => self.create_error_task(&fault, &note).await,
        };

        Ok(DiagReportOutcome {
            alert_msg_id,
            task_id,
            created_new_task,
        })
    }

    async fn create_error_task(&self, fault: &MlsFault, note: &str) -> (Option<i64>, bool) {
        let title = format!("[mls-dogfood] {} in {}", fault.error_class, fault.convo);
        let body = format!(
            "Auto-filed by catmos bridge self-diagnosis.\n\
             error_class: {}\n\
             convo: {}\n\
             first_occurrence: {}",
            fault.error_class, fault.convo, note
        );
        match self
            .ctl
            .task_add(&title, Some(&body), None, Some("catbird-mls"))
            .await
        {
            Ok(task) => {
                let _ = self
                    .state
                    .set_error_task(&fault.error_class, &fault.convo, task.id);
                (Some(task.id), true)
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to create [mls-dogfood] ctl task");
                (None, false)
            }
        }
    }
}

fn compact_single_line(input: &str, max_chars: usize) -> String {
    let collapsed = input.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for (idx, ch) in collapsed.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::sync::Mutex;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    #[tokio::test]
    async fn report_fault_posts_mls_debug_and_deduplicates_ctl_tasks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = Arc::new(BridgeState::open(&dir.path().join("bridge_state.db")).expect("db"));
        let sock = dir.path().join("ctl.sock");
        let listener = UnixListener::bind(&sock).expect("bind");

        let recorded_posts: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let task_adds: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let task_notes: Arc<Mutex<Vec<(i64, String)>>> = Arc::new(Mutex::new(Vec::new()));

        let posts_srv = recorded_posts.clone();
        let adds_srv = task_adds.clone();
        let notes_srv = task_notes.clone();

        let server = tokio::spawn(async move {
            let mut next_msg_id = 1i64;
            let mut next_task_id = 100i64;
            for _ in 0..5 {
                let (stream, _) = listener.accept().await.expect("accept");
                let (r, mut w) = stream.into_split();
                let mut br = BufReader::new(r);
                let mut line = String::new();
                br.read_line(&mut line).await.expect("read");
                let req: Value = serde_json::from_str(line.trim()).expect("json");
                let resp = match req["op"].as_str().unwrap_or("") {
                    "post" => {
                        let topic = req["topic"].as_str().unwrap().to_string();
                        let body = req["body"].as_str().unwrap().to_string();
                        posts_srv
                            .lock()
                            .unwrap()
                            .push((topic.clone(), body.clone()));
                        let id = next_msg_id;
                        next_msg_id += 1;
                        json!({
                            "ok": true,
                            "data": {
                                "id": id, "ts": 1000, "agent": "catmos-bridge",
                                "topic": topic, "body": body,
                                "reply_to": null, "thread_id": null, "sender_kind": "agent"
                            }
                        })
                    }
                    "task_add" => {
                        let title = req["title"].as_str().unwrap().to_string();
                        adds_srv.lock().unwrap().push(title.clone());
                        let id = next_task_id;
                        next_task_id += 1;
                        json!({
                            "ok": true,
                            "data": {
                                "id": id, "title": title, "body": req["body"],
                                "status": "open", "created_by": "catmos-bridge"
                            }
                        })
                    }
                    "task_get" => {
                        let id = req["id"].as_i64().unwrap();
                        json!({
                            "ok": true,
                            "data": {
                                "id": id, "title": "existing", "status": "open",
                                "created_by": "catmos-bridge"
                            }
                        })
                    }
                    "task_update" => {
                        let id = req["id"].as_i64().unwrap();
                        let note = req["note"].as_str().unwrap().to_string();
                        notes_srv.lock().unwrap().push((id, note));
                        json!({
                            "ok": true,
                            "data": {
                                "id": id, "title": "existing", "status": "open",
                                "created_by": "catmos-bridge"
                            }
                        })
                    }
                    other => panic!("unexpected op {other}"),
                };
                let mut out = serde_json::to_string(&resp).unwrap();
                out.push('\n');
                w.write_all(out.as_bytes()).await.expect("write");
                w.flush().await.expect("flush");
            }
        });

        let diag = DiagEngine::new(state.clone(), CtlBridgeClient::new(sock));
        let fault = MlsFault {
            persona: PersonaKind::Corvid,
            error_class: "StaleCoordinates".into(),
            convo: "convo-1".into(),
            epoch: Some(7),
            seq: Some(42),
            detail: "HTTP 400 StaleCoordinates Bearer eyJhbGciOi.payload.sig".into(),
            log_path: Some("/tmp/bridge.log".into()),
        };

        let r1 = diag.report_fault(fault.clone()).await.expect("first fault");
        assert!(r1.created_new_task);
        assert_eq!(r1.task_id, Some(100));

        let r2 = diag.report_fault(fault).await.expect("second fault");
        assert!(!r2.created_new_task);
        assert_eq!(r2.task_id, Some(100));

        server.await.expect("server join");

        // Exactly 1 task created, 1 note appended on repeat.
        assert_eq!(task_adds.lock().unwrap().len(), 1);
        assert_eq!(task_notes.lock().unwrap().len(), 1);
        assert_eq!(task_notes.lock().unwrap()[0].0, 100);

        // Both posts went strictly to `mls-debug` with `[mls-dogfood]` and redacted secret.
        let posts = recorded_posts.lock().unwrap();
        assert_eq!(posts.len(), 2);
        for (topic, body) in posts.iter() {
            assert_eq!(topic, "mls-debug");
            assert!(body.starts_with("[mls-dogfood] StaleCoordinates"));
            assert!(!body.contains("eyJhbGciOi"));
            assert!(body.contains("[REDACTED]"));
        }

        // Recent errors persisted for `catmos mcp`.
        let recent = state.recent_errors(10).expect("recent_errors");
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].error_class, "StaleCoordinates");
        assert!(!recent[0].detail.contains("eyJhbGciOi"));
    }
}
