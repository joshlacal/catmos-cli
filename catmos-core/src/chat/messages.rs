use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::Utc;
use tracing::warn;

use super::service::ChatService;
use crate::error::{CatmosError, Result};
use crate::types::{Conversation, Message, MessageContent};

/// Validate that `raw` is a canonical lowercase hyphenated RFC 4122 UUIDv4.
///
/// `catbird-mls`, `mls-ds`, and iOS NSE all reject non-UUIDv4 or noncanonical IDs.
pub fn validate_uuid_v4_msg_id(raw: &str) -> Result<String> {
    if raw.len() != 36 || !raw.is_ascii() {
        return Err(CatmosError::Other(format!(
            "Invalid message_id `{raw}`: expected canonical lowercase hyphenated UUIDv4"
        )));
    }
    let parsed = uuid::Uuid::parse_str(raw).map_err(|err| {
        CatmosError::Other(format!(
            "Invalid message_id `{raw}`: expected canonical lowercase hyphenated UUIDv4 ({err})"
        ))
    })?;
    let canonical = parsed.hyphenated().to_string();
    if parsed.get_version() != Some(uuid::Version::Random)
        || parsed.get_variant() != uuid::Variant::RFC4122
        || canonical != raw
    {
        return Err(CatmosError::Other(format!(
            "Invalid message_id `{raw}`: expected canonical lowercase hyphenated RFC4122 UUIDv4"
        )));
    }
    Ok(canonical)
}

impl ChatService {
    /// Encrypt and send a text message using a caller-supplied canonical UUIDv4 `msg_id`.
    ///
    /// Rejects non-UUIDv4 or noncanonical IDs before touching MLS state or the network.
    pub async fn send_message_with_id(
        &self,
        convo_id: &str,
        msg_id: &str,
        text: &str,
    ) -> Result<Message> {
        self.send_message_with_id_and_archive_report(convo_id, msg_id, text)
            .await
            .map(|(msg, _)| msg)
    }

    /// Return the archive flush result separately from successful MLS delivery.
    /// A failed or disabled archive flush never converts a delivered message into
    /// a retry. Callers can report the backup state without inventing a receipt.
    pub async fn send_message_with_id_and_archive_report(
        &self,
        convo_id: &str,
        msg_id: &str,
        text: &str,
    ) -> Result<(
        Message,
        std::result::Result<catbird_mls::client::LabyrinthFlushReport, catbird_mls::MLSError>,
    )> {
        let canonical_msg_id = validate_uuid_v4_msg_id(msg_id)?;
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let canonical_id = self
            .resolve_unified_conversation_id(&unified, convo_id)
            .await?;
        let text_owned = text.to_string();
        let sdk = std::sync::Arc::clone(unified.sdk());
        let cid = canonical_id.clone();
        let mid = canonical_msg_id.clone();
        let (row, archive_report) = tokio::task::spawn_blocking(move || {
            let sent = sdk.send_message(&cid, &mid, &text_owned)?;
            let archive_report = sdk.flush_labyrinth_queue_report();
            Ok::<_, catbird_mls::MLSError>((sent, archive_report))
        })
        .await
        .map_err(|e| CatmosError::Other(format!("join unified send_message: {e}")))?
        .map_err(|e| CatmosError::Other(e.to_string()))?;

        let created_at =
            chrono::DateTime::from_timestamp_millis(row.created_at_ms).unwrap_or_else(Utc::now);
        Ok((
            Message {
                id: row.message_id,
                convo_id: convo_id.to_string(),
                sender_did: Some(row.sender_did),
                content: parse_message_content(&row.plaintext_json),
                epoch: row.epoch.max(0) as u64,
                seq: row.seq.max(0) as u64,
                created_at,
            },
            archive_report,
        ))
    }

    /// Encrypt and send a text message to a conversation via unified `CatbirdMlsClient`.
    pub async fn send_message(&self, convo_id: &str, text: &str) -> Result<Message> {
        let msg_id = uuid::Uuid::new_v4().hyphenated().to_string();
        self.send_message_with_id(convo_id, &msg_id, text).await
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

    /// Strict inventory for a new shared-room creation decision. No partial
    /// sync, local-cache fallback or silently truncated inventory is acceptable.
    pub async fn fetch_conversations_strict(&self) -> Result<Vec<Conversation>> {
        let unified = self.require_unified_client().await?;
        self.refresh_unified_bearer(&unified).await;
        let sdk = std::sync::Arc::clone(unified.sdk());
        tokio::task::spawn_blocking(move || sdk.sync())
            .await
            .map_err(|e| CatmosError::Other(format!("join strict inventory sync: {e}")))?
            .map_err(|e| CatmosError::Other(e.to_string()))?;
        let rows = self.hydrate_unified_conversations(&unified).await?;
        if rows.len() >= 200 {
            return Err(CatmosError::Other(
                "strict inventory exceeds single-page bound".into(),
            ));
        }
        Ok(rows)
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
                let text = v
                    .get("text")
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .to_string();
                MessageContent::System(text)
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
    use std::sync::Arc;
    use tokio::sync::RwLock;

    use super::*;
    use crate::auth::AuthMethod;
    use crate::storage::{aliases::AliasStore, config::Config, db::Database};

    #[test]
    fn validate_uuid_v4_msg_id_rejects_uuid_v5_and_garbage() {
        let v4 = uuid::Uuid::new_v4().hyphenated().to_string();
        assert_eq!(validate_uuid_v4_msg_id(&v4).unwrap(), v4);

        // UUIDv5 (version nibble = 5) must fail before hitting catbird-mls/mls-ds.
        assert!(validate_uuid_v4_msg_id("6ba7b810-9dad-51d1-80b4-00c04fd430c8").is_err());
        // UUIDv1 and UUIDv7 must also fail.
        assert!(validate_uuid_v4_msg_id("6ba7b810-9dad-11d1-80b4-00c04fd430c8").is_err());
        assert!(validate_uuid_v4_msg_id("018f6b56-2a3d-7c90-8123-456789abcdef").is_err());
        // Uppercase, non-hyphenated, whitespace-padded, non-RFC4122 variant, and garbage must fail.
        assert!(validate_uuid_v4_msg_id(&v4.to_uppercase()).is_err());
        assert!(validate_uuid_v4_msg_id(&v4.replace('-', "")).is_err());
        assert!(validate_uuid_v4_msg_id(&format!(" {v4}")).is_err());
        assert!(validate_uuid_v4_msg_id("550e8400-e29b-41d4-0716-446655440000").is_err());
        assert!(validate_uuid_v4_msg_id("not-a-uuid").is_err());
        assert!(validate_uuid_v4_msg_id("").is_err());
    }

    #[tokio::test]
    async fn send_message_with_id_rejects_non_uuid_v4_before_touching_mls() {
        let tmp = tempfile::tempdir().unwrap();
        let db = Database::open(&tmp.path().join("chat.db"), "test-db-key")
            .await
            .unwrap();
        let service = ChatService::new(
            AuthMethod::AppPassword {
                did: "did:plc:alice".into(),
                handle: "alice.test".into(),
                pds_url: "https://pds.test".into(),
            },
            None,
            Arc::new(db),
            Config::default(),
            Arc::new(RwLock::new(AliasStore::default())),
        );

        let err_v5 = service
            .send_message_with_id("convo-1", "6ba7b810-9dad-51d1-80b4-00c04fd430c8", "hello")
            .await
            .expect_err("UUIDv5 must be rejected before unified client check");
        assert!(
            err_v5.to_string().contains("UUIDv4"),
            "expected UUIDv4 validation error, got: {err_v5}"
        );

        let err_garbage = service
            .send_message_with_id("convo-1", "not-a-uuid", "hello")
            .await
            .expect_err("garbage msg_id must be rejected before unified client check");
        assert!(
            err_garbage.to_string().contains("UUIDv4"),
            "expected UUIDv4 validation error, got: {err_garbage}"
        );

        service.db.close().await;
    }
}
