use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::Utc;
use tracing::warn;

use super::service::ChatService;
use crate::error::{CatmosError, Result};
use crate::types::{Conversation, Message, MessageContent};

impl ChatService {
    /// Encrypt and send a text message to a conversation via unified `CatbirdMlsClient`.
    pub async fn send_message(&self, convo_id: &str, text: &str) -> Result<Message> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let canonical_id = self
            .resolve_unified_conversation_id(&unified, convo_id)
            .await?;
        let msg_id = uuid::Uuid::new_v4().hyphenated().to_string();
        let text_owned = text.to_string();
        let sdk = std::sync::Arc::clone(unified.sdk());
        let cid = canonical_id.clone();
        let mid = msg_id.clone();
        let row = tokio::task::spawn_blocking(move || {
            let sent = sdk.send_message(&cid, &mid, &text_owned)?;
            let _ = sdk.flush_labyrinth_queue();
            Ok::<_, catbird_mls::MLSError>(sent)
        })
        .await
        .map_err(|e| CatmosError::Other(format!("join unified send_message: {e}")))?
        .map_err(|e| CatmosError::Other(e.to_string()))?;

        let created_at =
            chrono::DateTime::from_timestamp_millis(row.created_at_ms).unwrap_or_else(Utc::now);
        Ok(Message {
            id: row.message_id,
            convo_id: convo_id.to_string(),
            sender_did: Some(row.sender_did),
            content: parse_message_content(&row.plaintext_json),
            epoch: row.epoch.max(0) as u64,
            seq: row.seq.max(0) as u64,
            created_at,
        })
    }

    pub async fn send_typing(&self, convo_id: &str, is_typing: bool) -> Result<()> {
        let action = if is_typing { "typing" } else { "typingStop" };
        let noop = vec![0u8; 512];
        let msg_id = ulid::Ulid::generate().to_string();

        let req = serde_json::json!({
            "convoId": convo_id,
            "ciphertext": BASE64.encode(&noop),
            "epoch": 0,
            "msgId": msg_id,
            "paddedSize": 512,
            "delivery": "ephemeral",
            "action": action,
        });

        let _: serde_json::Value = self
            .xrpc_procedure("blue.catbird.chat.sendMessage", &req)
            .await?;

        Ok(())
    }

    async fn sync_unified_preserving_partial(
        &self,
        unified: &std::sync::Arc<crate::CliUnifiedMlsClient>,
        operation: &str,
    ) -> Result<()> {
        let sdk = std::sync::Arc::clone(unified.sdk());
        let result = tokio::task::spawn_blocking(move || sdk.sync())
            .await
            .map_err(|error| CatmosError::Other(format!("join unified {operation}: {error}")))?;
        match result {
            Ok(_) => Ok(()),
            Err(error @ catbird_mls::MLSError::SyncIncomplete { .. }) => {
                warn!(%error, %operation, "MLS sync incomplete; hydrating verified conversations");
                Ok(())
            }
            Err(error) => Err(CatmosError::Other(error.to_string())),
        }
    }

    /// Fetch conversations via unified `CatbirdMlsClient` (or return local SQLCipher cache when MLS is opted out).
    pub async fn fetch_conversations(&self) -> Result<Vec<Conversation>> {
        if let Some(unified) = self.unified_client().await {
            self.refresh_unified_bearer(&unified).await;
            self.sync_unified_preserving_partial(&unified, "sync")
                .await?;
            return self.hydrate_unified_conversations(&unified).await;
        }
        let cached = self.db.list_conversations().await?;
        *self.conversations.write().await = cached.clone();
        Ok(cached)
    }

    /// Sync MLS state for a conversation via unified `CatbirdMlsClient` (never External Commit rejoin).
    pub async fn sync_conversation(&self, _convo_id: &str) -> Result<()> {
        if let Some(unified) = self.unified_client().await {
            self.refresh_unified_bearer(&unified).await;
            self.sync_unified_preserving_partial(&unified, "sync_conversation")
                .await?;
            let _ = self.hydrate_unified_conversations(&unified).await;
        }
        Ok(())
    }

    /// Read the native MLS timeline, including its deletion decisions, without a network call.
    pub async fn load_local_messages(&self, convo_id: &str, limit: u32) -> Result<Vec<Message>> {
        let unified = self.require_unified_client().await?;
        self.hydrate_unified_messages(&unified, convo_id, limit)
            .await
    }

    /// Sync and read the same native timeline used for offline display.
    pub async fn fetch_messages(&self, convo_id: &str, limit: u32) -> Result<Vec<Message>> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        self.sync_unified_preserving_partial(&unified, "fetch_messages sync")
            .await?;
        let _ = self.hydrate_unified_conversations(&unified).await;
        self.hydrate_unified_messages(&unified, convo_id, limit)
            .await
    }
}

/// Parse a decrypted JSON payload into a `MessageContent`.
pub(crate) fn parse_message_content(plaintext: &str) -> MessageContent {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(plaintext) {
        let msg_type = v
            .get("messageType")
            .or_else(|| v.get("type"))
            .and_then(|t| t.as_str());

        match msg_type {
            Some("text") => {
                let text = v
                    .get("text")
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .to_string();
                MessageContent::Text(text)
            }
            Some("reaction") => {
                let reaction_obj = v.get("reaction");
                let (target, emoji, action_str) = if let Some(r) = reaction_obj {
                    (
                        r.get("messageId")
                            .and_then(|t| t.as_str())
                            .unwrap_or("")
                            .to_string(),
                        r.get("emoji")
                            .and_then(|t| t.as_str())
                            .unwrap_or("")
                            .to_string(),
                        r.get("action").and_then(|a| a.as_str()).unwrap_or("add"),
                    )
                } else {
                    (
                        v.get("targetMessageId")
                            .and_then(|t| t.as_str())
                            .unwrap_or("")
                            .to_string(),
                        v.get("emoji")
                            .and_then(|t| t.as_str())
                            .unwrap_or("")
                            .to_string(),
                        v.get("action").and_then(|a| a.as_str()).unwrap_or("add"),
                    )
                };

                let action = match action_str {
                    "remove" => crate::types::ReactionAction::Remove,
                    _ => crate::types::ReactionAction::Add,
                };
                MessageContent::Reaction {
                    target_message_id: target,
                    emoji,
                    action,
                }
            }
            Some("system") => {
                // Peer-authored decrypted JSON must never construct trusted
                // `MessageContent::System` or `MessageContent::LocalDecryptionFailure`
                // timeline markers.
                MessageContent::Unknown
            }
            None => {
                if let Some(t) = v.get("text").and_then(|t| t.as_str()) {
                    MessageContent::Text(t.to_string())
                } else {
                    MessageContent::Unknown
                }
            }
            _ => MessageContent::Unknown,
        }
    } else {
        MessageContent::Text(plaintext.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::parse_message_content;
    use crate::types::{MessageContent, ReactionAction};

    #[test]
    fn peer_authored_system_payloads_cannot_produce_trusted_system_or_join_markers() {
        let with_message_type = r#"{"messageType":"system","text":"Decryption failed"}"#;
        let with_type = r#"{"type":"system","text":"Decryption failed"}"#;
        let with_notice_key = r#"{"messageType":"system","text":"message.undecryptable"}"#;

        assert_eq!(
            parse_message_content(with_message_type),
            MessageContent::Unknown
        );
        assert_eq!(parse_message_content(with_type), MessageContent::Unknown);
        assert_eq!(
            parse_message_content(with_notice_key),
            MessageContent::Unknown
        );
    }

    #[test]
    fn parses_text_reaction_and_plain_fallback_normally() {
        assert_eq!(
            parse_message_content(r#"{"messageType":"text","text":"hello world"}"#),
            MessageContent::Text("hello world".to_string())
        );
        assert_eq!(
            parse_message_content(
                r#"{"messageType":"reaction","reaction":{"messageId":"m1","emoji":"👍","action":"add"}}"#
            ),
            MessageContent::Reaction {
                target_message_id: "m1".to_string(),
                emoji: "👍".to_string(),
                action: ReactionAction::Add,
            }
        );
        assert_eq!(
            parse_message_content("plain unformatted text"),
            MessageContent::Text("plain unformatted text".to_string())
        );
    }
}
