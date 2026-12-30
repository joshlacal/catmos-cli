//! Legacy projection encoding and decoding for migration and conformance fixtures.
use super::*;
use crate::types::{Message, MessageContent};

/// Version tag stamped into `payload_key_version` on every encrypted row.
/// Field-level encryption layer v1: AES-256-GCM payload + HMAC-SHA256 entry
/// chain, both keyed off the per-DID content root key (see
/// `crate::storage::keys`).
const PAYLOAD_KEY_VERSION_V1: i64 = 1;

/// JSON-shaped canonical plaintext that gets sealed by the field-level
/// encryption layer before persistence. Storing the rich payload (rather
/// than only the bare `content_json` column) means encrypted rows retain
/// enough fidelity to rebuild the in-memory `MessageContent` enum after a
/// round-trip, while the `content_type`/`content_json NOT NULL` schema
/// constraints are satisfied by writing placeholder values to those legacy
/// columns when the encrypted payload is the source of truth.
#[derive(serde::Serialize, serde::Deserialize)]
struct CanonicalMessageBody {
    content_type: String,
    content_json: String,
}

impl Database {
    pub fn set_content_root_key(&self, key: Vec<u8>) {
        if let Ok(mut guard) = self.content_root_key.write() {
            *guard = Some(key);
        }
    }

    fn content_root_key_snapshot(&self) -> Option<Vec<u8>> {
        self.content_root_key
            .read()
            .ok()
            .and_then(|g| g.as_ref().cloned())
    }

    /// Test-only accessor for the underlying `SqlitePool`. Integration
    /// tests in `tests/` need to issue raw `PRAGMA` / `SELECT` queries to
    /// inspect the schema and the encrypted/legacy column populations.
    /// Not part of the public API — `#[doc(hidden)]` keeps it out of
    /// rustdoc but still reachable from the integration test crate.
    #[doc(hidden)]
    pub fn pool_for_test(&self) -> &SqlitePool {
        &self.pool
    }

    // ── Messages ─────────────────────────────────────────────────────────

    pub async fn store_message(&self, msg: &Message) -> Result<()> {
        let (content_type, content_json) = serialize_content(&msg.content);

        // Attempt field-level encryption. Falls back to legacy plaintext
        // when the content-root key is not yet installed (initial sync may
        // run before login completes). Encryption + HMAC failures also fall
        // back with a warning rather than panic — the row still lands so
        // the orchestrator can keep going, and a later session with the
        // key bound will surface the plaintext columns.
        let sealed = self
            .try_encrypt_message_body(msg, &content_type, &content_json)
            .await;

        match sealed {
            Some((encrypted, entry_hmac)) => {
                sqlx::query(
                    "INSERT OR REPLACE INTO messages
                     (id, convo_id, sender_did, content_type, content_json, epoch, seq, created_at,
                      payload_encrypted, entry_hmac, payload_key_version)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                )
                .bind(&msg.id)
                .bind(&msg.convo_id)
                .bind(&msg.sender_did)
                // Placeholder values for the NOT NULL legacy columns when
                // the encrypted payload is the source of truth. The read
                // path checks `payload_encrypted IS NOT NULL` first and
                // ignores these on sealed rows.
                .bind("sealed")
                .bind("")
                .bind(msg.epoch as i64)
                .bind(msg.seq as i64)
                .bind(msg.created_at.to_rfc3339())
                .bind(encrypted)
                .bind(entry_hmac)
                .bind(PAYLOAD_KEY_VERSION_V1)
                .execute(&self.pool)
                .await?;
            }
            None => {
                sqlx::query(
                    "INSERT OR REPLACE INTO messages
                     (id, convo_id, sender_did, content_type, content_json, epoch, seq, created_at,
                      payload_encrypted, entry_hmac, payload_key_version)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL, NULL)",
                )
                .bind(&msg.id)
                .bind(&msg.convo_id)
                .bind(&msg.sender_did)
                .bind(&content_type)
                .bind(&content_json)
                .bind(msg.epoch as i64)
                .bind(msg.seq as i64)
                .bind(msg.created_at.to_rfc3339())
                .execute(&self.pool)
                .await?;
            }
        }
        Ok(())
    }

    /// Look up the most recent (highest seq) `entry_hmac` for a
    /// conversation so the next encrypted row can extend the HMAC chain.
    /// Returns `None` for the first row in a conversation (chain seed = 32
    /// zero bytes is supplied by `compute_entry_hmac` when `prev_hmac =
    /// None`) or when prior rows are legacy plaintext (no chain to extend).
    async fn last_entry_hmac(&self, convo_id: &str) -> Option<Vec<u8>> {
        sqlx::query_scalar::<_, Option<Vec<u8>>>(
            "SELECT entry_hmac FROM messages
             WHERE convo_id = ?1 AND entry_hmac IS NOT NULL
             ORDER BY seq DESC LIMIT 1",
        )
        .bind(convo_id)
        .fetch_optional(&self.pool)
        .await
        .ok()
        .flatten()
        .flatten()
    }

    /// Seal a message body via `catbird_mls::field_encryption`. Returns
    /// `None` when the content-root key is not installed, so the caller can
    /// fall back to legacy plaintext columns and keep the orchestrator
    /// running through the bootstrap window. Errors from the encryption /
    /// HMAC primitives are also surfaced as `None` (with a `warn!` log)
    /// rather than panicking — landing the row is more important than the
    /// field-level layer for a transient cryptographic edge case, and a
    /// later session can replay the row.
    async fn try_encrypt_message_body(
        &self,
        msg: &Message,
        content_type: &str,
        content_json: &str,
    ) -> Option<(Vec<u8>, Vec<u8>)> {
        let root = self.content_root_key_snapshot()?;
        let body = CanonicalMessageBody {
            content_type: content_type.to_string(),
            content_json: content_json.to_string(),
        };
        let plaintext = match serde_json::to_vec(&body) {
            Ok(v) => v,
            Err(err) => {
                tracing::warn!(
                    message_id = %msg.id,
                    error = %err,
                    "try_encrypt_message_body: canonical body serialization failed; falling back to plaintext"
                );
                return None;
            }
        };
        let encrypted = match catbird_mls::field_encryption::encrypt_payload(
            &root,
            &msg.convo_id,
            &plaintext,
        ) {
            Ok(bytes) => bytes,
            Err(err) => {
                tracing::warn!(
                    message_id = %msg.id,
                    error = %err,
                    "try_encrypt_message_body: encrypt_payload failed; falling back to plaintext"
                );
                return None;
            }
        };
        let prev_hmac = self.last_entry_hmac(&msg.convo_id).await;
        let hmac = match catbird_mls::field_encryption::compute_entry_hmac(
            &root,
            &msg.convo_id,
            prev_hmac.as_deref(),
            &msg.id,
            &encrypted,
        ) {
            Ok(tag) => tag,
            Err(err) => {
                tracing::warn!(
                    message_id = %msg.id,
                    error = %err,
                    "try_encrypt_message_body: compute_entry_hmac failed; falling back to plaintext"
                );
                return None;
            }
        };
        Some((encrypted, hmac.to_vec()))
    }

    pub async fn get_messages(
        &self,
        convo_id: &str,
        limit: u32,
        before_seq: Option<u64>,
    ) -> Result<Vec<Message>> {
        let rows = if let Some(seq) = before_seq {
            sqlx::query(
                "SELECT id, convo_id, sender_did, content_type, content_json, epoch, seq, created_at,
                        payload_encrypted
                 FROM messages WHERE convo_id = ?1 AND seq < ?2
                   AND COALESCE(is_tombstone, 0) = 0
                 ORDER BY seq DESC LIMIT ?3",
            )
            .bind(convo_id)
            .bind(seq as i64)
            .bind(limit as i32)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query(
                "SELECT id, convo_id, sender_did, content_type, content_json, epoch, seq, created_at,
                        payload_encrypted
                 FROM messages WHERE convo_id = ?1
                   AND COALESCE(is_tombstone, 0) = 0
                 ORDER BY seq DESC LIMIT ?2",
            )
            .bind(convo_id)
            .bind(limit as i32)
            .fetch_all(&self.pool)
            .await?
        };

        let root = self.content_root_key_snapshot();
        let mut messages: Vec<Message> = rows
            .iter()
            .map(|r| map_message_row(r, root.as_deref()))
            .collect();
        messages.reverse(); // return in chronological order
        Ok(messages)
    }
}

// ── Helpers ──────────────────────────────────────────────────────────────

fn serialize_content(content: &MessageContent) -> (String, String) {
    match content {
        MessageContent::Text(text) => ("text".into(), text.clone()),
        MessageContent::Reaction {
            target_message_id,
            emoji,
            action,
        } => (
            "reaction".into(),
            serde_json::json!({
                "target_message_id": target_message_id,
                "emoji": emoji,
                "action": action,
            })
            .to_string(),
        ),
        MessageContent::System(text) => ("system".into(), text.clone()),
        MessageContent::LocalDecryptionFailure => {
            ("local_decryption_failure".into(), String::new())
        }
        MessageContent::Unknown => ("unknown".into(), String::new()),
    }
}

fn deserialize_content(content_type: &str, content_json: &str) -> MessageContent {
    match content_type {
        "text" => MessageContent::Text(content_json.to_string()),
        "reaction" => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(content_json) {
                MessageContent::Reaction {
                    target_message_id: v["target_message_id"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                    emoji: v["emoji"].as_str().unwrap_or_default().to_string(),
                    action: serde_json::from_value(v["action"].clone())
                        .unwrap_or(crate::types::ReactionAction::Add),
                }
            } else {
                MessageContent::Unknown
            }
        }
        "system" => MessageContent::System(content_json.to_string()),
        "local_decryption_failure" => MessageContent::LocalDecryptionFailure,
        _ => MessageContent::Unknown,
    }
}

fn map_message_row(row: &sqlx::sqlite::SqliteRow, root_key: Option<&[u8]>) -> Message {
    let id: String = row.get("id");
    let convo_id: String = row.get("convo_id");
    let legacy_content_type: String = row.get("content_type");
    let legacy_content_json: String = row.get("content_json");
    let created_str: String = row.get("created_at");
    let payload_encrypted: Option<Vec<u8>> = row.get("payload_encrypted");

    // Prefer the encrypted column when present and the content-root key is
    // installed; fall back to the legacy plaintext columns for rows written
    // during a bootstrap-race window or before the field-encryption
    // migration ran. A sealed row read without a key bound surfaces as
    // `MessageContent::Unknown` (placeholder `content_type = "sealed"` is
    // not parseable as plaintext) — preferable to a panic.
    let (content_type, content_json) = match (payload_encrypted.as_deref(), root_key) {
        (Some(wire), Some(root)) if !wire.is_empty() => {
            match catbird_mls::field_encryption::decrypt_payload(root, &convo_id, wire) {
                Ok(plaintext) => match serde_json::from_slice::<CanonicalMessageBody>(&plaintext) {
                    Ok(body) => (body.content_type, body.content_json),
                    Err(err) => {
                        tracing::warn!(
                            message_id = %id,
                            error = %err,
                            "map_message_row: canonical body deserialize failed; row will surface as Unknown"
                        );
                        (legacy_content_type, legacy_content_json)
                    }
                },
                Err(err) => {
                    tracing::warn!(
                        message_id = %id,
                        error = %err,
                        "map_message_row: decrypt_payload failed; falling back to legacy columns"
                    );
                    (legacy_content_type, legacy_content_json)
                }
            }
        }
        (Some(_), None) => {
            tracing::error!(
                message_id = %id,
                "map_message_row: sealed row read with no content-root key bound; \
                 payload will surface as Unknown until the key is installed"
            );
            (legacy_content_type, legacy_content_json)
        }
        _ => (legacy_content_type, legacy_content_json),
    };

    Message {
        id,
        convo_id,
        sender_did: row.get("sender_did"),
        content: deserialize_content(&content_type, &content_json),
        epoch: row.get::<i64, _>("epoch") as u64,
        seq: row.get::<i64, _>("seq") as u64,
        created_at: DateTime::parse_from_rfc3339(&created_str)
            .unwrap_or_default()
            .with_timezone(&Utc),
    }
}
