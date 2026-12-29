//! `MLS -> ctl` sole-ingress engine (hosted exclusively on `ctl.swan.place`).
//!
//! Security & routing invariants:
//! - Persona DIDs and previously seen `bridge_dedup` `mls_msg_id`s are strictly suppressed.
//! - ONLY `sender_did == Some(config.owner_did)` (`@josh.uno`'s exact `did:plc:...`) may
//!   inject `agent = "josh"`, `sender_kind = "human"` or answer `ctl` questions.
//! - `#questions`: supports `q#N <answer>`, `q#N approve`, and bare `approve`/`default`/`lgtm`
//!   when exactly one question is open; posts a clarification listing open `q#N` IDs instead of
//!   guessing when multiple questions are open; reacts `✅` on successful answers.
//! - `#coord` / `#coord-raw` / `#<topic>`:
//!   - `@<bird>` rewrites to the single most recently active agent routed to that seat.
//!   - `@<bird>-all` fans out to all active agents routed to that seat.
//!   - Explicit `@agent`, `@prefix*`, `@all` pass through verbatim.
//!   - Unaddressed casual replies auto-thread with `reply_to = room.last_bridged_ctl_msg_id`.

use anyhow::Result;
use std::collections::HashMap;
use std::sync::Arc;
use uuid::Uuid;

use crate::bridge::config::{BridgeConfig, PersonaKind};
use crate::bridge::ctl_client::{CtlAgent, CtlBridgeClient, CtlQuestion};
use crate::bridge::mls_port::{InboundMlsMessage, MlsBridgePort};
use crate::bridge::state::BridgeState;

const ACTIVE_AGENT_WINDOW_SECS: i64 = 7_200;

/// Outcome of processing a single inbound MLS message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngressAction {
    IgnoredPersona,
    IgnoredDedup,
    IgnoredEmpty,
    IgnoredUnknownRoom,
    IgnoredRemotePeerQuestion,
    RejectedNonOwner,
    AnsweredQuestion(i64),
    AskedClarification,
    PostedRemotePeerToCtl {
        peer: String,
        ctl_msg_id: i64,
    },
    PostedToCtl {
        ctl_msg_id: i64,
        reply_to: Option<i64>,
    },
}

/// Processes inbound MLS messages received exclusively from `ctl.swan.place`.
#[derive(Clone)]
pub struct IngressEngine {
    config: Arc<BridgeConfig>,
    state: Arc<BridgeState>,
    ctl: CtlBridgeClient,
    port: Arc<dyn MlsBridgePort>,
}

impl IngressEngine {
    pub fn new(
        config: Arc<BridgeConfig>,
        state: Arc<BridgeState>,
        ctl: CtlBridgeClient,
        port: Arc<dyn MlsBridgePort>,
    ) -> Self {
        Self {
            config,
            state,
            ctl,
            port,
        }
    }

    /// Process one decrypted inbound MLS message from `ctl.swan.place`.
    pub async fn handle_mls_message(&self, ev: InboundMlsMessage) -> Result<IngressAction> {
        // 1. Persona DID suppression (anti-echo layer 2).
        let persona_dids = self.port.all_persona_dids();
        if let Some(ref did) = ev.sender_did {
            if persona_dids.contains(did) {
                return Ok(IngressAction::IgnoredPersona);
            }
        }

        // 2. Persistent `bridge_dedup` suppression (anti-echo layer 3).
        if self.state.is_mls_seen(&ev.message_id)? {
            return Ok(IngressAction::IgnoredDedup);
        }

        // The isolated shared room is a feedback channel, not the control plane.
        // Authenticated collaborator messages can only reach its bound topic.
        if let Some(shared) = &self.config.shared_room {
            let Some(room) = self.state.room_by_convo_id(&ev.convo_id)? else {
                return Ok(IngressAction::IgnoredUnknownRoom);
            };
            if room.topic != shared.topic || room.lane != "summary" {
                return Ok(IngressAction::IgnoredUnknownRoom);
            }
            let Some(sender) = ev.sender_did.as_deref() else {
                return Ok(IngressAction::RejectedNonOwner);
            };
            let text = ev.plaintext.trim();
            if text.is_empty() {
                return Ok(IngressAction::IgnoredEmpty);
            }
            // Escape arbitrary @mentions. Only the configured project watcher is
            // notified; untrusted chat text never grants permission or triggers
            // owner-only question handling.
            let text = text.replace('@', "＠");
            let routed = format!("@{} [Shared-room feedback] {}", shared.notify_agent, text);
            let reply_to = room.last_bridged_ctl_msg_id;
            if sender == self.config.owner_did {
                let posted = self.ctl.post_human(&room.topic, &routed, reply_to).await?;
                self.state.record_dedup(
                    posted.id,
                    "shared_owner",
                    &ev.convo_id,
                    &ev.message_id,
                    "mls_to_ctl",
                )?;
                return Ok(IngressAction::PostedToCtl {
                    ctl_msg_id: posted.id,
                    reply_to,
                });
            }
            let label = if sender == shared.collaborator_did {
                shared.collaborator_label.as_str()
            } else {
                return Ok(IngressAction::RejectedNonOwner);
            };
            let routed = format!("[External participant; feedback only] {routed}");
            let ctl_msg_id = self
                .ctl
                .post_agent(label, &room.topic, &routed, reply_to)
                .await?;
            self.state.record_dedup(
                ctl_msg_id,
                "shared_external",
                &ev.convo_id,
                &ev.message_id,
                "mls_to_ctl",
            )?;
            return Ok(IngressAction::PostedRemotePeerToCtl {
                peer: label.to_string(),
                ctl_msg_id,
            });
        }

        // 3. Trusted remote server-side peer agents (e.g. `owl.swan.place`):
        //    strictly `sender_kind = "agent"`, NEVER `"human"` and NEVER answering `#questions`.
        if let Some(peer) = ev
            .sender_did
            .as_deref()
            .and_then(|did| self.config.remote_peer_by_did(did))
        {
            let trimmed = ev.plaintext.trim();
            if trimmed.is_empty() {
                return Ok(IngressAction::IgnoredEmpty);
            }
            let Some(room) = self.state.room_by_convo_id(&ev.convo_id)? else {
                tracing::debug!(
                    convo_id = %ev.convo_id,
                    peer = %peer.name,
                    "ignoring remote peer MLS message in unmapped convo"
                );
                return Ok(IngressAction::IgnoredUnknownRoom);
            };
            if room.topic == "questions" || room.lane == "questions" {
                let _ = self.state.record_dedup(
                    0,
                    "remote_peer_q",
                    &ev.convo_id,
                    &ev.message_id,
                    "mls_to_ctl",
                );
                return Ok(IngressAction::IgnoredRemotePeerQuestion);
            }
            let ctl_msg_id = self
                .ctl
                .post_agent(&peer.name, &room.topic, trimmed, None)
                .await?;
            self.state.record_dedup(
                ctl_msg_id,
                "remote_peer",
                &ev.convo_id,
                &ev.message_id,
                "mls_to_ctl",
            )?;
            return Ok(IngressAction::PostedRemotePeerToCtl {
                peer: peer.name.clone(),
                ctl_msg_id,
            });
        }

        // 4. Strict cryptographic human auth: ONLY `config.owner_did` may act as human.
        if ev.sender_did.as_deref() != Some(self.config.owner_did.as_str()) {
            tracing::warn!(
                convo_id = %ev.convo_id,
                sender_did = ?ev.sender_did,
                "rejecting MLS ingress from non-owner DID (no human authority granted)"
            );
            return Ok(IngressAction::RejectedNonOwner);
        }

        let trimmed = ev.plaintext.trim();
        if trimmed.is_empty() {
            return Ok(IngressAction::IgnoredEmpty);
        }

        let Some(room) = self.state.room_by_convo_id(&ev.convo_id)? else {
            tracing::debug!(convo_id = %ev.convo_id, "ignoring MLS message in unmapped convo");
            return Ok(IngressAction::IgnoredUnknownRoom);
        };

        if room.topic == "questions" || room.lane == "questions" {
            return self.handle_questions_reply(&ev, trimmed).await;
        }

        self.handle_board_reply(&ev, &room.topic, room.last_bridged_ctl_msg_id, trimmed)
            .await
    }

    async fn handle_questions_reply(
        &self,
        ev: &InboundMlsMessage,
        text: &str,
    ) -> Result<IngressAction> {
        let open = self.ctl.list_open_questions().await?;

        // Case A: Explicit `q#N <rest>` or `#N <rest>`.
        if let Some((qid, rest)) = parse_explicit_question_reply(text) {
            let answer_text = if is_approve_keyword(rest) {
                match open
                    .iter()
                    .find(|q| q.id == qid)
                    .and_then(|q| q.default_answer.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(def) => def.to_string(),
                    None => {
                        self.send_ctl_notice(
                            &ev.convo_id,
                            &format!(
                                "q#{qid} has no default answer (or is not open) — reply `q#{qid} <answer>`."
                            ),
                        )
                        .await?;
                        self.state.record_dedup(
                            0,
                            "questions",
                            &ev.convo_id,
                            &ev.message_id,
                            "mls_to_ctl",
                        )?;
                        return Ok(IngressAction::AskedClarification);
                    }
                }
            } else {
                rest.to_string()
            };

            self.ctl.answer_human(qid, &answer_text).await?;
            self.state
                .record_dedup(0, "questions", &ev.convo_id, &ev.message_id, "mls_to_ctl")?;
            let _ = self
                .port
                .react(PersonaKind::Ctl, &ev.convo_id, &ev.message_id, "✅")
                .await;
            return Ok(IngressAction::AnsweredQuestion(qid));
        }

        // Case B: Unqualified `approve` / `default` / `lgtm` or free-text reply.
        if open.is_empty() {
            self.send_ctl_notice(&ev.convo_id, "No open questions right now.")
                .await?;
            self.state
                .record_dedup(0, "questions", &ev.convo_id, &ev.message_id, "mls_to_ctl")?;
            return Ok(IngressAction::AskedClarification);
        }

        if open.len() > 1 {
            // Multiple open questions without explicit `q#N` -> NEVER guess on a decision!
            let prompt = format_multi_open_clarification(&open);
            self.send_ctl_notice(&ev.convo_id, &prompt).await?;
            self.state
                .record_dedup(0, "questions", &ev.convo_id, &ev.message_id, "mls_to_ctl")?;
            return Ok(IngressAction::AskedClarification);
        }

        // Exactly one open question.
        let q = &open[0];
        let answer_text = if is_approve_keyword(text) {
            match q
                .default_answer
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(def) => def.to_string(),
                None => {
                    self.send_ctl_notice(
                        &ev.convo_id,
                        &format!(
                            "q#{} has no default answer — please reply with an explicit answer.",
                            q.id
                        ),
                    )
                    .await?;
                    self.state.record_dedup(
                        0,
                        "questions",
                        &ev.convo_id,
                        &ev.message_id,
                        "mls_to_ctl",
                    )?;
                    return Ok(IngressAction::AskedClarification);
                }
            }
        } else {
            text.to_string()
        };

        self.ctl.answer_human(q.id, &answer_text).await?;
        self.state
            .record_dedup(0, "questions", &ev.convo_id, &ev.message_id, "mls_to_ctl")?;
        let _ = self
            .port
            .react(PersonaKind::Ctl, &ev.convo_id, &ev.message_id, "✅")
            .await;
        Ok(IngressAction::AnsweredQuestion(q.id))
    }

    async fn handle_board_reply(
        &self,
        ev: &InboundMlsMessage,
        topic: &str,
        last_bridged_ctl_msg_id: Option<i64>,
        text: &str,
    ) -> Result<IngressAction> {
        let rewritten = self.rewrite_bird_mentions(text, topic).await;
        let reply_to = if has_explicit_mention(&rewritten) {
            None
        } else {
            last_bridged_ctl_msg_id
        };

        let posted = self.ctl.post_human(topic, &rewritten, reply_to).await?;
        self.state.record_dedup(
            posted.id,
            "ingress",
            &ev.convo_id,
            &ev.message_id,
            "mls_to_ctl",
        )?;

        Ok(IngressAction::PostedToCtl {
            ctl_msg_id: posted.id,
            reply_to,
        })
    }

    async fn send_ctl_notice(&self, convo_id: &str, text: &str) -> Result<()> {
        let msg_id = Uuid::new_v4().hyphenated().to_string();
        let sent = self
            .port
            .send_message(PersonaKind::Ctl, convo_id, &msg_id, text)
            .await?;
        let _ = self
            .state
            .record_dedup(0, "notice", convo_id, &msg_id, "ctl_to_mls");
        if sent.message_id != msg_id {
            let _ = self
                .state
                .record_dedup(0, "notice", convo_id, &sent.message_id, "ctl_to_mls");
        }
        Ok(())
    }

    async fn rewrite_bird_mentions(&self, text: &str, topic: &str) -> String {
        let tokens = find_bird_mentions(text);
        if tokens.is_empty() {
            return text.to_string();
        }

        let agents = self.ctl.list_agents().await.unwrap_or_default();
        let claims = self.ctl.list_claims().await.unwrap_or_default();
        let mut claims_by_agent: HashMap<String, Vec<String>> = HashMap::new();
        for c in claims {
            claims_by_agent.entry(c.agent).or_default().push(c.path);
        }

        let now = chrono::Utc::now().timestamp();
        let mut out = String::with_capacity(text.len() + 32);
        let mut via_tags: Vec<String> = Vec::new();
        let mut cursor = 0usize;

        for tok in tokens {
            out.push_str(&text[cursor..tok.start]);
            let targets = self.resolve_seat_agents(tok.bird, topic, &agents, &claims_by_agent, now);
            if targets.is_empty() {
                out.push_str(&text[tok.start..tok.end]);
            } else if tok.fan_out {
                let mention_list = targets
                    .iter()
                    .map(|name| format!("@{name}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                out.push_str(&mention_list);
                let tag = format!("via @{}-all", tok.bird.as_str());
                if !via_tags.contains(&tag) {
                    via_tags.push(tag);
                }
            } else {
                out.push('@');
                out.push_str(&targets[0]);
                let tag = format!("via @{}", tok.bird.as_str());
                if !via_tags.contains(&tag) {
                    via_tags.push(tag);
                }
            }
            cursor = tok.end;
        }
        out.push_str(&text[cursor..]);

        if !via_tags.is_empty() {
            out.push_str(&format!(" ({})", via_tags.join(", ")));
        }
        out
    }

    fn resolve_seat_agents(
        &self,
        seat: PersonaKind,
        topic: &str,
        agents: &[CtlAgent],
        claims_by_agent: &HashMap<String, Vec<String>>,
        now: i64,
    ) -> Vec<String> {
        let mut candidates: Vec<&CtlAgent> = agents
            .iter()
            .filter(|a| {
                !matches!(a.name.as_str(), "ctl" | "josh" | "catmos-bridge")
                    && !a.name.starts_with("catmos-bridge-")
            })
            .filter(|a| {
                let claim_paths = claims_by_agent
                    .get(&a.name)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                // Route using agent + claims (neutral topic "coord") so a seat query like
                // `@wren` in `#release` still resolves strictly to Wren-seat agents.
                let _ = topic;
                self.config.route_persona(&a.name, "coord", claim_paths) == seat
            })
            .collect();

        // Sort most recently active first (tie-break deterministically by name).
        candidates.sort_by(|a, b| {
            b.last_seen
                .cmp(&a.last_seen)
                .then_with(|| a.name.cmp(&b.name))
        });

        let active_cutoff = now - ACTIVE_AGENT_WINDOW_SECS;
        let recent: Vec<String> = candidates
            .iter()
            .filter(|a| a.last_seen >= active_cutoff)
            .map(|a| a.name.clone())
            .collect();
        if !recent.is_empty() {
            recent
        } else {
            candidates.into_iter().map(|a| a.name.clone()).collect()
        }
    }
}

struct BirdMentionSpan {
    start: usize,
    end: usize,
    bird: PersonaKind,
    fan_out: bool,
}

fn find_bird_mentions(text: &str) -> Vec<BirdMentionSpan> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'@' {
            i += 1;
            continue;
        }
        if i > 0 && is_ident(bytes[i - 1]) {
            i += 1;
            continue;
        }
        let start = i + 1;
        let mut end = start;
        while end < bytes.len() && is_ident(bytes[end]) {
            end += 1;
        }
        let raw = text[start..end].trim_end_matches('.');
        let trimmed_end = start + raw.len();
        let lower = raw.to_ascii_lowercase();
        if let Some(base) = lower.strip_suffix("-all") {
            if let Some(bird) = PersonaKind::parse(base).filter(|p| p.is_bird_seat()) {
                out.push(BirdMentionSpan {
                    start: i,
                    end: trimmed_end,
                    bird,
                    fan_out: true,
                });
            }
        } else if let Some(bird) = PersonaKind::parse(&lower).filter(|p| p.is_bird_seat()) {
            out.push(BirdMentionSpan {
                start: i,
                end: trimmed_end,
                bird,
                fan_out: false,
            });
        }
        i = end.max(i + 1);
    }
    out
}

fn has_explicit_mention(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let before_ok = i == 0 || !is_ident(bytes[i - 1]);
            if before_ok && i + 1 < bytes.len() && is_ident(bytes[i + 1]) {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn parse_explicit_question_reply(text: &str) -> Option<(i64, &str)> {
    let trimmed = text.trim();
    let after_prefix = trimmed
        .strip_prefix("q#")
        .or_else(|| trimmed.strip_prefix("Q#"))
        .or_else(|| trimmed.strip_prefix('#'))?;
    let digit_end = after_prefix
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if digit_end == 0 {
        return None;
    }
    let qid: i64 = after_prefix[..digit_end].parse().ok()?;
    let rest = after_prefix[digit_end..]
        .trim_start_matches([':', '-', ' ', '\t'])
        .trim();
    if rest.is_empty() {
        return None;
    }
    Some((qid, rest))
}

fn is_approve_keyword(text: &str) -> bool {
    let cleaned = text
        .trim()
        .trim_end_matches(['.', '!', '?', ' '])
        .to_ascii_lowercase();
    matches!(cleaned.as_str(), "approve" | "default" | "lgtm")
}

fn format_multi_open_clarification(open: &[CtlQuestion]) -> String {
    let mut lines = vec![
        "Multiple questions are open — please specify which one (e.g. `q#2 approve` or `q#3 <answer>`):"
            .to_string(),
    ];
    for q in open {
        let def = q
            .default_answer
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|d| format!(" [default: {d}]"))
            .unwrap_or_default();
        lines.push(format!(
            "• q#{} (from {}): {}{}",
            q.id, q.agent, q.question, def
        ));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::mls_port::MockMlsBridgePort;
    use serde_json::{json, Value};
    use std::sync::Mutex;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    const OWNER_DID: &str = "did:plc:joshowner111111111111111";

    #[derive(Clone, Default)]
    struct MockCtlState {
        posts: Arc<Mutex<Vec<Value>>>,
        answers: Arc<Mutex<Vec<Value>>>,
        questions: Arc<Mutex<Vec<Value>>>,
        agents: Arc<Mutex<Vec<Value>>>,
        claims: Arc<Mutex<Vec<Value>>>,
    }

    async fn spawn_mock_ctl(state: MockCtlState) -> (std::path::PathBuf, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("ctl.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        tokio::spawn(async move {
            let mut next_msg_id = 700i64;
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = state.clone();
                next_msg_id += 1;
                let assigned_id = next_msg_id;
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut br = BufReader::new(r);
                    let mut line = String::new();
                    if br.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let req: Value = serde_json::from_str(line.trim()).unwrap_or(json!({}));
                    let resp = match req["op"].as_str().unwrap_or("") {
                        "post" => {
                            st.posts.lock().unwrap().push(req.clone());
                            json!({
                                "ok": true,
                                "data": {
                                    "id": assigned_id, "ts": 1000,
                                    "agent": req["agent"], "topic": req["topic"],
                                    "body": req["body"], "reply_to": req["reply_to"],
                                    "thread_id": req["reply_to"],
                                    "sender_kind": req["sender_kind"].as_str().unwrap_or("agent")
                                }
                            })
                        }
                        "answer" => {
                            st.answers.lock().unwrap().push(req.clone());
                            json!({
                                "ok": true,
                                "data": {
                                    "id": req["id"], "agent": "asker",
                                    "question": "q", "answer": req["answer"]
                                }
                            })
                        }
                        "questions" => {
                            let qs = st.questions.lock().unwrap().clone();
                            json!({"ok": true, "data": qs})
                        }
                        "agents" => {
                            let ags = st.agents.lock().unwrap().clone();
                            json!({"ok": true, "data": ags})
                        }
                        "claims" => {
                            let cls = st.claims.lock().unwrap().clone();
                            json!({"ok": true, "data": cls})
                        }
                        _ => json!({"ok": true, "data": {}}),
                    };
                    let mut out = serde_json::to_string(&resp).unwrap();
                    out.push('\n');
                    let _ = w.write_all(out.as_bytes()).await;
                    let _ = w.flush().await;
                });
            }
        });

        (sock, dir)
    }

    fn make_ingress(
        dir: &std::path::Path,
        ctl_sock: std::path::PathBuf,
    ) -> (IngressEngine, Arc<BridgeState>, Arc<MockMlsBridgePort>) {
        let cfg = BridgeConfig {
            owner_did: OWNER_DID.to_string(),
            ctl_socket: ctl_sock.clone(),
            state_db: dir.join("bridge_state.db"),
            ..Default::default()
        };

        let state = Arc::new(BridgeState::open(&cfg.state_db).unwrap());
        state
            .upsert_room("coord", "summary", "convo-coord", true)
            .unwrap();
        state.set_last_bridged("convo-coord", 50, "wren").unwrap();
        state
            .upsert_room("questions", "questions", "convo-questions", true)
            .unwrap();

        let port = Arc::new(MockMlsBridgePort::new());
        let ctl = CtlBridgeClient::new(ctl_sock);
        let engine = IngressEngine::new(Arc::new(cfg), state.clone(), ctl, port.clone());
        (engine, state, port)
    }

    #[tokio::test]
    async fn rejects_stranger_did_and_suppresses_persona_and_dedup() {
        let ctl_st = MockCtlState::default();
        *ctl_st.questions.lock().unwrap() = vec![json!({
            "id": 1, "ts": 10, "agent": "corvid-a", "question": "deploy?",
            "default": "wait", "context": null, "answer": null,
            "answered_ts": null, "answered_by": null
        })];
        let (sock, _ctl_dir) = spawn_mock_ctl(ctl_st.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let (engine, state, port) = make_ingress(dir.path(), sock);

        // Stranger DID in `#coord` and `#questions` MUST be rejected.
        let r1 = engine
            .handle_mls_message(InboundMlsMessage {
                convo_id: "convo-coord".into(),
                message_id: "stranger-1".into(),
                sender_did: Some("did:plc:stranger999999999999999".into()),
                plaintext: "@all run deploy".into(),
                epoch: 1,
                seq: 1,
            })
            .await
            .unwrap();
        assert_eq!(r1, IngressAction::RejectedNonOwner);

        let r2 = engine
            .handle_mls_message(InboundMlsMessage {
                convo_id: "convo-questions".into(),
                message_id: "stranger-2".into(),
                sender_did: Some("did:plc:stranger999999999999999".into()),
                plaintext: "approve".into(),
                epoch: 1,
                seq: 2,
            })
            .await
            .unwrap();
        assert_eq!(r2, IngressAction::RejectedNonOwner);
        assert!(ctl_st.posts.lock().unwrap().is_empty());
        assert!(ctl_st.answers.lock().unwrap().is_empty());

        // Persona DID suppressed.
        let r3 = engine
            .handle_mls_message(InboundMlsMessage {
                convo_id: "convo-coord".into(),
                message_id: "persona-1".into(),
                sender_did: Some(port.persona_did(PersonaKind::Wren)),
                plaintext: "[claude · ios] echo".into(),
                epoch: 1,
                seq: 3,
            })
            .await
            .unwrap();
        assert_eq!(r3, IngressAction::IgnoredPersona);

        // Seen `mls_msg_id` suppressed.
        state
            .record_dedup(90, "summary", "convo-coord", "seen-msg", "ctl_to_mls")
            .unwrap();
        let r4 = engine
            .handle_mls_message(InboundMlsMessage {
                convo_id: "convo-coord".into(),
                message_id: "seen-msg".into(),
                sender_did: Some(OWNER_DID.into()),
                plaintext: "duplicate replay".into(),
                epoch: 1,
                seq: 4,
            })
            .await
            .unwrap();
        assert_eq!(r4, IngressAction::IgnoredDedup);
    }

    #[tokio::test]
    async fn questions_single_open_approve_and_multi_open_clarification() {
        let ctl_st = MockCtlState::default();
        *ctl_st.questions.lock().unwrap() = vec![json!({
            "id": 1, "ts": 10, "agent": "corvid-a", "question": "keep default?",
            "default": "keep default", "context": null, "answer": null,
            "answered_ts": null, "answered_by": null
        })];
        let (sock, _ctl_dir) = spawn_mock_ctl(ctl_st.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let (engine, _state, port) = make_ingress(dir.path(), sock);

        // Single open question + "approve" -> answers q#1 with default and reacts ✅.
        let r1 = engine
            .handle_mls_message(InboundMlsMessage {
                convo_id: "convo-questions".into(),
                message_id: "ios-q-1".into(),
                sender_did: Some(OWNER_DID.into()),
                plaintext: "approve".into(),
                epoch: 1,
                seq: 1,
            })
            .await
            .unwrap();
        assert_eq!(r1, IngressAction::AnsweredQuestion(1));
        assert_eq!(ctl_st.answers.lock().unwrap().len(), 1);
        assert_eq!(ctl_st.answers.lock().unwrap()[0]["answer"], "keep default");
        assert_eq!(ctl_st.answers.lock().unwrap()[0]["sender_kind"], "human");
        assert_eq!(port.reactions().len(), 1);
        assert_eq!(port.reactions()[0].emoji, "✅");

        // Two open questions + bare "approve" -> NEVER guesses; posts clarification listing q#2 & q#3.
        *ctl_st.questions.lock().unwrap() = vec![
            json!({"id": 2, "ts": 20, "agent": "wren-a", "question": "ship iOS?", "default": "yes"}),
            json!({"id": 3, "ts": 21, "agent": "corvid-a", "question": "deploy ds?", "default": "no"}),
        ];
        let r2 = engine
            .handle_mls_message(InboundMlsMessage {
                convo_id: "convo-questions".into(),
                message_id: "ios-q-2".into(),
                sender_did: Some(OWNER_DID.into()),
                plaintext: "approve".into(),
                epoch: 1,
                seq: 2,
            })
            .await
            .unwrap();
        assert_eq!(r2, IngressAction::AskedClarification);
        assert_eq!(ctl_st.answers.lock().unwrap().len(), 1); // unchanged!
        let notices = port.sent_in_convo("convo-questions");
        assert_eq!(notices.len(), 1);
        assert!(notices[0].text.contains("q#2"));
        assert!(notices[0].text.contains("q#3"));

        // Explicit `q#3 ship now` -> answers q#3 and reacts ✅.
        let r3 = engine
            .handle_mls_message(InboundMlsMessage {
                convo_id: "convo-questions".into(),
                message_id: "ios-q-3".into(),
                sender_did: Some(OWNER_DID.into()),
                plaintext: "q#3 ship now".into(),
                epoch: 1,
                seq: 3,
            })
            .await
            .unwrap();
        assert_eq!(r3, IngressAction::AnsweredQuestion(3));
        assert_eq!(ctl_st.answers.lock().unwrap().len(), 2);
        assert_eq!(ctl_st.answers.lock().unwrap()[1]["id"], 3);
        assert_eq!(ctl_st.answers.lock().unwrap()[1]["answer"], "ship now");
        assert_eq!(port.reactions().len(), 2);
    }

    #[tokio::test]
    async fn casual_reply_auto_threads_and_bird_mentions_route_single_or_fanout() {
        let ctl_st = MockCtlState::default();
        let now = chrono::Utc::now().timestamp();
        *ctl_st.agents.lock().unwrap() = vec![
            json!({"name": "claude-ios-older", "harness": "claude-code", "first_seen": now - 500, "last_seen": now - 100}),
            json!({"name": "claude-ios-latest", "harness": "claude-code", "first_seen": now - 500, "last_seen": now - 5}),
            json!({"name": "codex-mls", "harness": "codex", "first_seen": now - 500, "last_seen": now - 1}),
        ];
        *ctl_st.claims.lock().unwrap() = vec![
            json!({"path": "/repo/Catbird", "agent": "claude-ios-older", "created": 1, "expires": now + 3600}),
            json!({"path": "/repo/CatbirdMLSCore", "agent": "claude-ios-latest", "created": 1, "expires": now + 3600}),
        ];
        let (sock, _ctl_dir) = spawn_mock_ctl(ctl_st.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let (engine, _state, _port) = make_ingress(dir.path(), sock);

        // 1. Unaddressed casual reply -> auto-threads with `reply_to = Some(50)`.
        let r1 = engine
            .handle_mls_message(InboundMlsMessage {
                convo_id: "convo-coord".into(),
                message_id: "ios-casual-1".into(),
                sender_did: Some(OWNER_DID.into()),
                plaintext: "go ahead ship it".into(),
                epoch: 1,
                seq: 10,
            })
            .await
            .unwrap();
        assert!(matches!(
            r1,
            IngressAction::PostedToCtl {
                reply_to: Some(50),
                ..
            }
        ));
        assert_eq!(ctl_st.posts.lock().unwrap()[0]["reply_to"], 50);
        assert_eq!(ctl_st.posts.lock().unwrap()[0]["agent"], "josh");
        assert_eq!(ctl_st.posts.lock().unwrap()[0]["sender_kind"], "human");

        // 2. `@wren check CI` -> single most recently active wren-seat agent (`@claude-ios-latest`).
        engine
            .handle_mls_message(InboundMlsMessage {
                convo_id: "convo-coord".into(),
                message_id: "ios-wren-1".into(),
                sender_did: Some(OWNER_DID.into()),
                plaintext: "@wren check CI".into(),
                epoch: 1,
                seq: 11,
            })
            .await
            .unwrap();
        assert_eq!(
            ctl_st.posts.lock().unwrap()[1]["body"],
            "@claude-ios-latest check CI (via @wren)"
        );
        assert!(ctl_st.posts.lock().unwrap()[1]["reply_to"].is_null());

        // 3. `@wren-all pause` -> fans out to ALL active wren-seat agents.
        engine
            .handle_mls_message(InboundMlsMessage {
                convo_id: "convo-coord".into(),
                message_id: "ios-wren-2".into(),
                sender_did: Some(OWNER_DID.into()),
                plaintext: "@wren-all pause".into(),
                epoch: 1,
                seq: 12,
            })
            .await
            .unwrap();
        assert_eq!(
            ctl_st.posts.lock().unwrap()[2]["body"],
            "@claude-ios-latest @claude-ios-older pause (via @wren-all)"
        );
    }

    #[tokio::test]
    async fn remote_peer_owl_posts_as_agent_only_and_cannot_answer_questions() {
        use crate::bridge::config::RemotePeerConfig;

        let owl_did = "did:plc:5vtpgjdbz33ucgqoqmrlxsnf";
        let ctl_st = MockCtlState::default();
        *ctl_st.questions.lock().unwrap() = vec![json!({
            "id": 9, "ts": 10, "agent": "corvid-a", "question": "deploy prod?",
            "default": "wait", "context": null, "answer": null,
            "answered_ts": null, "answered_by": null
        })];
        let (sock, _ctl_dir) = spawn_mock_ctl(ctl_st.clone()).await;
        let dir = tempfile::tempdir().unwrap();

        let cfg = BridgeConfig {
            owner_did: OWNER_DID.to_string(),
            ctl_socket: sock.clone(),
            state_db: dir.path().join("bridge_state.db"),
            remote_peers: vec![RemotePeerConfig {
                name: "owl".into(),
                handle: "owl.swan.place".into(),
                did: owl_did.into(),
            }],
            ..Default::default()
        };
        let state = Arc::new(BridgeState::open(&cfg.state_db).unwrap());
        state
            .upsert_room("coord", "summary", "convo-coord", true)
            .unwrap();
        state
            .upsert_room("questions", "questions", "convo-questions", true)
            .unwrap();
        let port = Arc::new(MockMlsBridgePort::new());
        let engine = IngressEngine::new(
            Arc::new(cfg),
            state.clone(),
            CtlBridgeClient::new(sock),
            port,
        );

        // 1. `owl.swan.place` in `#coord` -> posts strictly as `agent = "owl"`, `sender_kind = "agent"` + records dedup!
        let r1 = engine
            .handle_mls_message(InboundMlsMessage {
                convo_id: "convo-coord".into(),
                message_id: "owl-msg-1".into(),
                sender_did: Some(owl_did.into()),
                plaintext: "nightly health scan clean".into(),
                epoch: 2,
                seq: 1,
            })
            .await
            .unwrap();
        let posted_id = match r1 {
            IngressAction::PostedRemotePeerToCtl { peer, ctl_msg_id } => {
                assert_eq!(peer, "owl");
                ctl_msg_id
            }
            other => panic!("expected PostedRemotePeerToCtl, got {other:?}"),
        };
        assert_eq!(ctl_st.posts.lock().unwrap().len(), 1);
        assert_eq!(ctl_st.posts.lock().unwrap()[0]["agent"], "owl");
        assert_eq!(ctl_st.posts.lock().unwrap()[0]["sender_kind"], "agent");
        assert!(state.is_mls_seen("owl-msg-1").unwrap());
        assert!(state.is_ctl_origin_iphone(posted_id).unwrap());

        // 2. `owl.swan.place` posting "approve" in `#questions` -> ignored (MUST NOT answer!).
        let r2 = engine
            .handle_mls_message(InboundMlsMessage {
                convo_id: "convo-questions".into(),
                message_id: "owl-q-1".into(),
                sender_did: Some(owl_did.into()),
                plaintext: "approve".into(),
                epoch: 2,
                seq: 2,
            })
            .await
            .unwrap();
        assert_eq!(r2, IngressAction::IgnoredRemotePeerQuestion);
        assert!(ctl_st.answers.lock().unwrap().is_empty());

        // 3. Unknown stranger DID STILL rejected.
        let r3 = engine
            .handle_mls_message(InboundMlsMessage {
                convo_id: "convo-coord".into(),
                message_id: "stranger-after-owl".into(),
                sender_did: Some("did:plc:stranger000000000000000".into()),
                plaintext: "spoof".into(),
                epoch: 2,
                seq: 3,
            })
            .await
            .unwrap();
        assert_eq!(r3, IngressAction::RejectedNonOwner);
    }
    #[tokio::test]
    async fn shared_collaborator_is_room_bound_unprivileged_and_cannot_fan_out() {
        use crate::bridge::config::SharedRoomConfig;
        let guest = "did:plc:roundwood-guest";
        let ctl_st = MockCtlState::default();
        let (sock, _ctl_dir) = spawn_mock_ctl(ctl_st.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = BridgeConfig {
            owner_did: OWNER_DID.into(),
            ctl_socket: sock.clone(),
            state_db: dir.path().join("pilot.db"),
            shared_room: Some(SharedRoomConfig {
                topic: "shared-example".into(),
                collaborator_did: guest.into(),
                collaborator_label: "external-collaborator".into(),
                notify_agent: "project-feedback-watcher".into(),
            }),
            ..Default::default()
        };
        let state = Arc::new(BridgeState::open(&cfg.state_db).unwrap());
        for (topic, lane, convo) in [
            ("shared-example", "summary", "pilot"),
            ("coord", "summary", "private"),
            ("questions", "questions", "questions"),
        ] {
            state.upsert_room(topic, lane, convo, true).unwrap();
        }
        let engine = IngressEngine::new(
            Arc::new(cfg),
            state.clone(),
            CtlBridgeClient::new(sock),
            Arc::new(MockMlsBridgePort::new()),
        );
        let msg = |convo: &str, id: &str, did: &str| InboundMlsMessage {
            convo_id: convo.into(),
            message_id: id.into(),
            sender_did: Some(did.into()),
            plaintext: "q#9 approve @all @unrelated-agent check boat".into(),
            epoch: 1,
            seq: 1,
        };
        assert_eq!(
            engine
                .handle_mls_message(msg("questions", "g1", guest))
                .await
                .unwrap(),
            IngressAction::IgnoredUnknownRoom
        );
        assert_eq!(
            engine
                .handle_mls_message(msg("private", "g2", guest))
                .await
                .unwrap(),
            IngressAction::IgnoredUnknownRoom
        );
        assert_eq!(
            engine
                .handle_mls_message(msg("pilot", "g3", "did:plc:unknown"))
                .await
                .unwrap(),
            IngressAction::RejectedNonOwner
        );
        let outcome = engine
            .handle_mls_message(msg("pilot", "g4", guest))
            .await
            .unwrap();
        assert!(matches!(
            outcome,
            IngressAction::PostedRemotePeerToCtl { .. }
        ));
        assert_eq!(
            engine
                .handle_mls_message(msg("pilot", "g4", guest))
                .await
                .unwrap(),
            IngressAction::IgnoredDedup
        );
        let posts = ctl_st.posts.lock().unwrap();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0]["agent"], "external-collaborator");
        assert_eq!(posts[0]["sender_kind"], "agent");
        assert_eq!(posts[0]["topic"], "shared-example");
        let body = posts[0]["body"].as_str().unwrap();
        assert!(body.contains("@project-feedback-watcher"));
        assert!(!body.contains("@all") && !body.contains("@unrelated-agent"));
        assert!(ctl_st.answers.lock().unwrap().is_empty());
    }
}
