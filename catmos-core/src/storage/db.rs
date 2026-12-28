use chrono::{DateTime, Utc};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions};
use sqlx::Row;
use std::str::FromStr;
#[cfg(any(test, feature = "fixture-storage"))]
use std::sync::RwLock;
use std::{cell::RefCell, future::Future, path::Path};

use crate::error::{CatmosError, Result};
use crate::recovery::{
    PersistedRecoveryFlags, QuarantinePayload, QuarantineReason, ResetPendingPayload,
};
use crate::types::{Conversation, Member};

#[cfg(any(test, feature = "fixture-storage"))]
mod legacy_message_fixture;

/// Map a persisted quarantine reason tag back into the enum. Unknown tags
/// fall back to `RepeatedFramingFailures` — the most generic reason — so a
/// future server-side or upstream-enum addition can't break rehydration.
fn quarantine_reason_from_tag(tag: &str) -> QuarantineReason {
    match tag {
        "peer_bad_commit" => QuarantineReason::PeerBadCommit,
        "multi_peer_bad_commits" => QuarantineReason::MultiPeerBadCommits,
        "repeated_framing_failures" => QuarantineReason::RepeatedFramingFailures,
        _ => QuarantineReason::RepeatedFramingFailures,
    }
}

/// Local front-door metadata pointer associating an Atmosphere Group DID with an
/// encrypted Catmos MLS conversation ID.
///
/// E2EE boundary: this record is strictly a UI/CLI pointer. MLS room membership stays
/// server-blind and cryptographic (`catbird-mls` Welcome / external-commit + invite
/// verification) and is NEVER synchronized from plaintext `org.atgrp.members`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GroupRoomLink {
    pub group_did: String,
    pub conversation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub linked_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_space_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_rkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category_rkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_policy: Option<String>,
    #[serde(default)]
    pub archived: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_status: Option<String>,
}

/// Offline cache entry written into `group_room_links` from authoritative
/// `blue.catbird.chat.channel` Space records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceChannelCacheEntry {
    pub group_did: String,
    pub conversation_id: String,
    pub host_url: Option<String>,
    pub label: Option<String>,
    pub channel_space_uri: Option<String>,
    pub channel_rkey: Option<String>,
    pub category_rkey: Option<String>,
    pub category_name: Option<String>,
    pub post_policy: Option<String>,
    pub archived: bool,
    pub binding_status: Option<String>,
}

/// SQLCipher-encrypted database for per-account storage.
pub struct Database {
    pool: SqlitePool,
    #[cfg(any(test, feature = "fixture-storage"))]
    content_root_key: RwLock<Option<Vec<u8>>>,
}

tokio::task_local! {
    static COMMAND_POOLS: RefCell<Vec<SqlitePool>>;
}

impl Database {
    /// Keep pools opened by the command alive until its result is known, then wait for
    /// SQLx's SQLite workers to release their SQLCipher handles before process teardown.
    pub async fn run_to_completion<T>(command: impl Future<Output = T>) -> T {
        COMMAND_POOLS
            .scope(RefCell::new(Vec::new()), async {
                let result = command.await;
                let pools = COMMAND_POOLS.with(RefCell::take);
                for pool in pools {
                    pool.close().await;
                }
                result
            })
            .await
    }

    /// Standalone callers can explicitly finish an account database before dropping their runtime.
    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// Open (or create) a SQLCipher database at `path` with the given encryption key.
    pub async fn open(path: &Path, encryption_key: &str) -> Result<Self> {
        let url = format!("sqlite:{}", path.display());
        let options = SqliteConnectOptions::from_str(&url)
            .map_err(|e| CatmosError::Storage(format!("Invalid DB path: {e}")))?
            .create_if_missing(true)
            .pragma("key", format!("'{}'", encryption_key.replace('\'', "''")))
            .pragma("cipher_page_size", "4096".to_string())
            .pragma("journal_mode", "WAL".to_string());

        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await?;

        // Verify the key works by reading from the DB
        if sqlx::query("SELECT count(*) FROM sqlite_master")
            .fetch_one(&pool)
            .await
            .is_err()
        {
            pool.close().await;
            return Err(CatmosError::Storage(
                "Database key incorrect or database corrupted".into(),
            ));
        }

        let db = Self {
            pool,
            #[cfg(any(test, feature = "fixture-storage"))]
            content_root_key: RwLock::new(None),
        };
        if let Err(error) = db.migrate().await {
            db.close().await;
            return Err(error);
        }
        let _ = COMMAND_POOLS.try_with(|pools| pools.borrow_mut().push(db.pool.clone()));
        Ok(db)
    }

    /// Open an unencrypted database (for development/testing).
    pub async fn open_unencrypted(path: &Path) -> Result<Self> {
        let url = format!("sqlite:{}", path.display());
        let options = SqliteConnectOptions::from_str(&url)
            .map_err(|e| CatmosError::Storage(format!("Invalid DB path: {e}")))?
            .create_if_missing(true)
            .pragma("journal_mode", "WAL".to_string());

        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await?;

        let db = Self {
            pool,
            #[cfg(any(test, feature = "fixture-storage"))]
            content_root_key: RwLock::new(None),
        };
        db.migrate().await?;
        Ok(db)
    }

    async fn migrate(&self) -> Result<()> {
        let statements = [
            (
                "conversations",
                "CREATE TABLE IF NOT EXISTS conversations (
                conversation_id TEXT PRIMARY KEY,
                group_id      TEXT NOT NULL,
                name          TEXT,
                description   TEXT,
                creator       TEXT NOT NULL,
                epoch         INTEGER NOT NULL DEFAULT 0,
                cipher_suite  TEXT NOT NULL DEFAULT 'MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519',
                created_at    TEXT NOT NULL,
                last_message_at TEXT,
                unread_count  INTEGER NOT NULL DEFAULT 0,
                alias         TEXT
            )",
            ),
            (
                "members",
                "CREATE TABLE IF NOT EXISTS members (
                did           TEXT NOT NULL,
                group_id      TEXT NOT NULL,
                user_did      TEXT NOT NULL,
                device_id     TEXT,
                device_name   TEXT,
                is_admin      INTEGER NOT NULL DEFAULT 0,
                is_moderator  INTEGER NOT NULL DEFAULT 0,
                joined_at     TEXT NOT NULL,
                PRIMARY KEY (did, group_id),
                FOREIGN KEY (group_id) REFERENCES conversations(conversation_id)
            )",
            ),
            (
                "messages",
                "CREATE TABLE IF NOT EXISTS messages (
                id            TEXT PRIMARY KEY,
                convo_id      TEXT NOT NULL,
                sender_did    TEXT,
                content_type  TEXT NOT NULL DEFAULT 'text',
                content_json  TEXT NOT NULL,
                epoch         INTEGER NOT NULL DEFAULT 0,
                seq           INTEGER NOT NULL DEFAULT 0,
                created_at    TEXT NOT NULL,
                FOREIGN KEY (convo_id) REFERENCES conversations(conversation_id)
            )",
            ),
            (
                "idx_messages",
                "CREATE INDEX IF NOT EXISTS idx_messages_convo_seq ON messages(convo_id, seq)",
            ),
            (
                "session",
                "CREATE TABLE IF NOT EXISTS session (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )",
            ),
            (
                "group_room_links",
                "CREATE TABLE IF NOT EXISTS group_room_links (
                group_did       TEXT NOT NULL,
                conversation_id TEXT NOT NULL,
                host_url        TEXT,
                label           TEXT,
                linked_at       TEXT NOT NULL,
                PRIMARY KEY (group_did, conversation_id)
            )",
            ),
        ];

        for (name, sql) in &statements {
            sqlx::query(*sql)
                .execute(&self.pool)
                .await
                .map_err(|e| CatmosError::Storage(format!("Migration '{name}' failed: {e}")))?;
        }

        // ── Additive migrations: recovery state machine columns (spec §8) ──
        //
        // SQLite has no `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`, so we
        // probe `pragma_table_info` for the column name and only add it if
        // missing. Any other error is fatal (a real schema problem). This
        // keeps `migrate()` idempotent across restarts.
        //
        // The metadata columns (metadata_version, metadata_blob_locator,
        // avatar_*) hold encrypted-blob bookkeeping. After the MLS metadata
        // cutover the server stops returning plaintext titles/descriptions
        // entirely; these columns are populated via `bootstrap_group_metadata`
        // (catmos-core/src/chat/metadata.rs) after a Welcome / external-commit
        // join / metadata-update commit merge.
        let recovery_columns: &[(&str, &str)] = &[
            ("needs_rejoin", "INTEGER NOT NULL DEFAULT 0"),
            ("reset_new_group_id", "TEXT NULL"),
            ("reset_generation", "INTEGER NULL"),
            ("reset_notified_at_ms", "INTEGER NULL"),
            ("recovery_attempt_count", "INTEGER NOT NULL DEFAULT 0"),
            ("last_rejoin_attempt_ms", "INTEGER NULL"),
            ("unrecoverable_local", "INTEGER NOT NULL DEFAULT 0"),
            ("metadata_version", "INTEGER NULL"),
            ("metadata_blob_locator", "TEXT NULL"),
            ("avatar_blob_locator", "TEXT NULL"),
            ("avatar_bytes", "BLOB NULL"),
            ("avatar_content_type", "TEXT NULL"),
            // ── Layer 3 quarantine (catbird-mls f363fd1) ──
            // `quarantine_reason_tag` matches `QuarantineReason::tag()` so
            // we never serialize the enum directly — keeps schema robust
            // across enum extensions in catbird-mls.
            ("quarantine_reason_tag", "TEXT NULL"),
            ("quarantine_since_ms", "INTEGER NULL"),
            // JSON array of suspected DID strings.
            ("quarantine_suspected_dids", "TEXT NULL"),
        ];
        for (col, decl) in recovery_columns {
            let existing: Option<(String,)> = sqlx::query_as(
                "SELECT name FROM pragma_table_info('conversations') WHERE name = ?1",
            )
            .bind(col)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| CatmosError::Storage(format!("Probe column '{col}' failed: {e}")))?;
            if existing.is_some() {
                continue;
            }
            let stmt = format!("ALTER TABLE conversations ADD COLUMN {col} {decl}");
            // Both identifiers and declarations come only from the fixed
            // migration array above; no request/user values enter this SQL.
            sqlx::query(sqlx::AssertSqlSafe(stmt))
                .execute(&self.pool)
                .await
                .map_err(|e| CatmosError::Storage(format!("Add column '{col}' failed: {e}")))?;
        }

        // ── Field-level encryption columns on `messages` ──────────────────
        //
        // Adds the columns that hold the AES-GCM ciphertext, the HMAC entry
        // tag, and the key-version stamp for the field-level encryption
        // layer (`catbird_mls::field_encryption`). `content_type` /
        // `content_json` stay `NOT NULL` because making them nullable
        // requires a full SQLite table rebuild; encrypted rows write
        // placeholder values into those legacy columns and put the real
        // payload in `payload_encrypted`.
        //
        // The tombstone columns are added now for schema parity with
        // iOS/Android. catmos-cli does not currently expose user-initiated
        // message delete, but landing the columns up-front means a later
        // delete path can soft-delete without another schema migration
        // breaking the HMAC chain. Read paths filter
        // `COALESCE(is_tombstone, 0) = 0` so existing rows surface
        // unaffected.
        let message_columns: &[(&str, &str)] = &[
            ("payload_encrypted", "BLOB"),
            ("entry_hmac", "BLOB"),
            ("payload_key_version", "INTEGER"),
            ("is_tombstone", "INTEGER NOT NULL DEFAULT 0"),
            ("deleted_at", "INTEGER"),
        ];
        for (col, decl) in message_columns {
            let existing: Option<(String,)> =
                sqlx::query_as("SELECT name FROM pragma_table_info('messages') WHERE name = ?1")
                    .bind(col)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(|e| {
                        CatmosError::Storage(format!("Probe messages column '{col}' failed: {e}"))
                    })?;
            if existing.is_some() {
                continue;
            }
            let stmt = format!("ALTER TABLE messages ADD COLUMN {col} {decl}");
            // Both identifiers and declarations come only from the fixed
            // migration array above; no request/user values enter this SQL.
            sqlx::query(sqlx::AssertSqlSafe(stmt))
                .execute(&self.pool)
                .await
                .map_err(|e| {
                    CatmosError::Storage(format!("Add messages column '{col}' failed: {e}"))
                })?;
        }

        // ── Additive Space-backed offline cache columns on `group_room_links` ──
        let group_link_columns: &[(&str, &str)] = &[
            ("channel_space_uri", "TEXT NULL"),
            ("channel_rkey", "TEXT NULL"),
            ("category_rkey", "TEXT NULL"),
            ("category_name", "TEXT NULL"),
            ("post_policy", "TEXT NULL"),
            ("archived", "INTEGER NOT NULL DEFAULT 0"),
            ("binding_status", "TEXT NULL"),
        ];
        for (col, decl) in group_link_columns {
            let existing: Option<(String,)> = sqlx::query_as(
                "SELECT name FROM pragma_table_info('group_room_links') WHERE name = ?1",
            )
            .bind(col)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| {
                CatmosError::Storage(format!("Probe group_room_links column '{col}' failed: {e}"))
            })?;
            if existing.is_some() {
                continue;
            }
            let stmt = format!("ALTER TABLE group_room_links ADD COLUMN {col} {decl}");
            sqlx::query(sqlx::AssertSqlSafe(stmt))
                .execute(&self.pool)
                .await
                .map_err(|e| {
                    CatmosError::Storage(format!("Add group_room_links column '{col}' failed: {e}"))
                })?;
        }

        // ── MLSMessageFieldMigrationV1: drop pre-cutover plaintext rows ──
        //
        // First-run drop of any pre-field-encryption message rows. Matches
        // the `MLSPlaintextHeaderMigration` precedent on iOS / Android /
        // catmos desktop: existing transcripts cannot satisfy the
        // encrypted-row invariants (no HMAC chain seed, no per-conversation
        // content key derivation history), so we drop them once and record
        // the migration in a `migration_status` table so it never re-runs.
        // The DROP is bounded — fresh installs have no messages yet, so
        // this is a no-op on first boot.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS migration_status (
                name TEXT PRIMARY KEY,
                applied_at INTEGER NOT NULL
            )",
        )
        .execute(&self.pool)
        .await
        .map_err(|e| CatmosError::Storage(format!("Create migration_status failed: {e}")))?;

        // Every row of this table is a secondary MLS display copy. Its old
        // encrypted rows also lack the native author's verified erasure cutoff.
        // The native timeline lives in a separate database. Preserve all other
        // CLI state and make an upgrade safe to retry across simultaneous opens.
        let mut tx = self.pool.begin().await?;
        for migration in ["MLSMessageFieldMigrationV1", "MLSNativeTimelineOnlyV2"] {
            let inserted = sqlx::query(
                "INSERT OR IGNORE INTO migration_status (name, applied_at) VALUES (?1, strftime('%s','now'))",
            )
            .bind(migration)
            .execute(&mut *tx)
            .await?;
            if inserted.rows_affected() != 0 {
                sqlx::query("DELETE FROM messages")
                    .execute(&mut *tx)
                    .await?;
            }
        }
        tx.commit().await?;

        Ok(())
    }

    // ── Session key-value store ──────────────────────────────────────────

    pub async fn store_session_value(&self, key: &str, value: &str) -> Result<()> {
        self.store_session_values(&[(key, value)]).await
    }

    pub(crate) async fn store_session_values(&self, values: &[(&str, &str)]) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        for &(key, value) in values {
            sqlx::query("INSERT OR REPLACE INTO session (key, value) VALUES (?1, ?2)")
                .bind(key)
                .bind(value)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Load the token pair and its principal in one SQLite snapshot.
    pub(crate) async fn app_password_values(
        &self,
    ) -> Result<std::collections::HashMap<String, String>> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT key, value FROM session WHERE key IN ('auth_method', 'handle', 'did', 'access_jwt', 'refresh_jwt', 'pds_url')"
        ).fetch_all(&self.pool).await?;
        Ok(rows.into_iter().collect())
    }

    pub async fn get_session_value(&self, key: &str) -> Result<Option<String>> {
        let row = sqlx::query("SELECT value FROM session WHERE key = ?1")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;

        Ok(row.map(|r| r.get("value")))
    }

    pub async fn delete_session_value(&self, key: &str) -> Result<()> {
        sqlx::query("DELETE FROM session WHERE key = ?1")
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Save the selector for the encrypted Petrel session and retire obsolete login data atomically.
    pub async fn save_cab_account(&self, did: &str, handle: &str) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(Self::CLEAR_AUTH_SQL).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO session (key, value) VALUES ('auth_method', 'cab'), ('did', ?1), ('handle', ?2)")
            .bind(did)
            .bind(handle)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    const CLEAR_AUTH_SQL: &'static str = "DELETE FROM session WHERE key IN
        ('auth_method', 'session_cookie', 'did', 'handle', 'nest_url', 'access_jwt', 'refresh_jwt', 'pds_url')";

    pub async fn clear_auth_session(&self) -> Result<()> {
        sqlx::query(Self::CLEAR_AUTH_SQL)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // ── Atmosphere Group → MLS room front-door metadata links ────────────
    //
    // Strictly local front-door pointers connecting an Atmosphere Group DID
    // to an encrypted Catmos MLS conversation ID. Never alters MLS group
    // membership, epochs, or `members` rows.

    pub async fn link_group_room(
        &self,
        group_did: &str,
        conversation_id: &str,
        host_url: Option<&str>,
        label: Option<&str>,
    ) -> Result<()> {
        let linked_at = Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO group_room_links (group_did, conversation_id, host_url, label, linked_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(group_did, conversation_id) DO UPDATE SET
               host_url = COALESCE(excluded.host_url, group_room_links.host_url),
               label = COALESCE(excluded.label, group_room_links.label),
               linked_at = excluded.linked_at",
        )
        .bind(group_did)
        .bind(conversation_id)
        .bind(host_url)
        .bind(label)
        .bind(linked_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn unlink_group_room(&self, group_did: &str, conversation_id: &str) -> Result<bool> {
        let result = sqlx::query(
            "DELETE FROM group_room_links WHERE group_did = ?1 AND conversation_id = ?2",
        )
        .bind(group_did)
        .bind(conversation_id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn cache_workspace_channel(&self, entry: &WorkspaceChannelCacheEntry) -> Result<()> {
        let linked_at = Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO group_room_links (
                 group_did, conversation_id, host_url, label, linked_at,
                 channel_space_uri, channel_rkey, category_rkey, category_name,
                 post_policy, archived, binding_status
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(group_did, conversation_id) DO UPDATE SET
               host_url = COALESCE(excluded.host_url, group_room_links.host_url),
               label = COALESCE(excluded.label, group_room_links.label),
               linked_at = excluded.linked_at,
               channel_space_uri = COALESCE(excluded.channel_space_uri, group_room_links.channel_space_uri),
               channel_rkey = COALESCE(excluded.channel_rkey, group_room_links.channel_rkey),
               category_rkey = excluded.category_rkey,
               category_name = excluded.category_name,
               post_policy = COALESCE(excluded.post_policy, group_room_links.post_policy),
               archived = excluded.archived,
               binding_status = COALESCE(excluded.binding_status, group_room_links.binding_status)",
        )
        .bind(&entry.group_did)
        .bind(&entry.conversation_id)
        .bind(&entry.host_url)
        .bind(&entry.label)
        .bind(linked_at)
        .bind(&entry.channel_space_uri)
        .bind(&entry.channel_rkey)
        .bind(&entry.category_rkey)
        .bind(&entry.category_name)
        .bind(&entry.post_policy)
        .bind(i64::from(entry.archived))
        .bind(&entry.binding_status)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn sync_workspace_channel_cache(
        &self,
        group_did: &str,
        host_url: &str,
        categories: &[catbird_mls::CategoryRecordDto],
        channels: &[catbird_mls::ChannelRecordDto],
    ) -> Result<()> {
        let cat_names: std::collections::HashMap<&str, &str> = categories
            .iter()
            .map(|c| (c.rkey.as_str(), c.name.as_str()))
            .collect();
        for ch in channels {
            let status_tag = match &ch.binding_status {
                catbird_mls::WorkspaceBindingStatus::Verified => "verified",
                catbird_mls::WorkspaceBindingStatus::HostUnreachable { .. } => "host_unreachable",
                catbird_mls::WorkspaceBindingStatus::ChannelUnlinked => "channel_unlinked",
                catbird_mls::WorkspaceBindingStatus::UnverifiedWorkspaceBinding { .. } => {
                    "unverified"
                }
            };
            let entry = WorkspaceChannelCacheEntry {
                group_did: group_did.to_owned(),
                conversation_id: ch.conversation_id.clone(),
                host_url: Some(host_url.to_owned()),
                label: Some(format!("#{}", ch.name.trim_start_matches('#'))),
                channel_space_uri: Some(ch.space_uri.clone()),
                channel_rkey: Some(ch.rkey.clone()),
                category_rkey: ch.category_rkey.clone(),
                category_name: ch
                    .category_rkey
                    .as_deref()
                    .and_then(|rk| cat_names.get(rk).copied())
                    .map(str::to_owned),
                post_policy: Some(ch.post_policy.as_wire_str().to_owned()),
                archived: ch.archived,
                binding_status: Some(status_tag.to_owned()),
            };
            self.cache_workspace_channel(&entry).await?;
        }
        Ok(())
    }

    pub async fn list_group_rooms(&self, group_did: Option<&str>) -> Result<Vec<GroupRoomLink>> {
        let rows = if let Some(did) = group_did {
            sqlx::query(
                "SELECT group_did, conversation_id, host_url, label, linked_at,
                        channel_space_uri, channel_rkey, category_rkey, category_name,
                        post_policy, archived, binding_status
                 FROM group_room_links
                 WHERE group_did = ?1
                 ORDER BY linked_at DESC, conversation_id ASC",
            )
            .bind(did)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query(
                "SELECT group_did, conversation_id, host_url, label, linked_at,
                        channel_space_uri, channel_rkey, category_rkey, category_name,
                        post_policy, archived, binding_status
                 FROM group_room_links
                 ORDER BY group_did ASC, linked_at DESC, conversation_id ASC",
            )
            .fetch_all(&self.pool)
            .await?
        };

        Ok(rows
            .into_iter()
            .map(|r| GroupRoomLink {
                group_did: r.get("group_did"),
                conversation_id: r.get("conversation_id"),
                host_url: r.get("host_url"),
                label: r.get("label"),
                linked_at: r.get("linked_at"),
                channel_space_uri: r.get("channel_space_uri"),
                channel_rkey: r.get("channel_rkey"),
                category_rkey: r.get("category_rkey"),
                category_name: r.get("category_name"),
                post_policy: r.get("post_policy"),
                archived: r.get::<i64, _>("archived") != 0,
                binding_status: r.get("binding_status"),
            })
            .collect())
    }

    // ── Conversations ────────────────────────────────────────────────────

    pub async fn store_conversation(&self, convo: &Conversation) -> Result<()> {
        // Hydration-order safety (post-MLS-metadata-cutover):
        // After the cutover the server returns no plaintext title/description,
        // so `convo_resp_to_conversation` produces `name = None` /
        // `description = None` from `getConvos` responses. A naive
        // `INSERT OR REPLACE` would clobber any locally-decrypted metadata
        // each time we refresh. We use `INSERT ... ON CONFLICT ... DO UPDATE`
        // with `COALESCE(excluded.col, conversations.col)` for every field
        // populated by the encrypted-bootstrap path (name, description,
        // metadata_version, metadata_blob_locator, avatar_*) so that
        // server-driven refreshes never overwrite local-only state with NULL.
        //
        // Server-authoritative columns (group_id, creator, epoch, members
        // table, etc.) still take the new value unconditionally — those move
        // forward on every refresh and must reflect the server's view.
        sqlx::query(
            "INSERT INTO conversations
             (conversation_id, group_id, name, description, creator, epoch,
              cipher_suite, created_at, last_message_at, unread_count, alias,
              metadata_version, metadata_blob_locator,
              avatar_blob_locator, avatar_bytes, avatar_content_type)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                     ?12, ?13, ?14, ?15, ?16)
             ON CONFLICT(conversation_id) DO UPDATE SET
                 group_id        = excluded.group_id,
                 name            = COALESCE(excluded.name,            conversations.name),
                 description     = COALESCE(excluded.description,     conversations.description),
                 creator         = excluded.creator,
                 epoch           = excluded.epoch,
                 cipher_suite    = excluded.cipher_suite,
                 created_at      = excluded.created_at,
                 last_message_at = excluded.last_message_at,
                 unread_count    = excluded.unread_count,
                 alias           = COALESCE(excluded.alias,           conversations.alias),
                 metadata_version       = COALESCE(excluded.metadata_version,       conversations.metadata_version),
                 metadata_blob_locator  = COALESCE(excluded.metadata_blob_locator,  conversations.metadata_blob_locator),
                 avatar_blob_locator    = COALESCE(excluded.avatar_blob_locator,    conversations.avatar_blob_locator),
                 avatar_bytes           = COALESCE(excluded.avatar_bytes,           conversations.avatar_bytes),
                 avatar_content_type    = COALESCE(excluded.avatar_content_type,    conversations.avatar_content_type)",
        )
        .bind(&convo.conversation_id)
        .bind(&convo.group_id)
        .bind(&convo.name)
        .bind(&convo.description)
        .bind(&convo.creator)
        .bind(convo.epoch as i64)
        .bind(&convo.cipher_suite)
        .bind(convo.created_at.to_rfc3339())
        .bind(convo.last_message_at.map(|t| t.to_rfc3339()))
        .bind(convo.unread_count as i32)
        .bind(&convo.alias)
        .bind(convo.metadata_version)
        .bind(&convo.metadata_blob_locator)
        .bind(&convo.avatar_blob_locator)
        .bind(convo.avatar_bytes.as_deref())
        .bind(&convo.avatar_content_type)
        .execute(&self.pool)
        .await?;

        // Upsert members
        for member in &convo.members {
            sqlx::query(
                "INSERT OR REPLACE INTO members
                 (did, group_id, user_did, device_id, device_name, is_admin, is_moderator, joined_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )
            .bind(&member.did)
            .bind(&convo.conversation_id)
            .bind(&member.user_did)
            .bind(&member.device_id)
            .bind(&member.device_name)
            .bind(member.is_admin as i32)
            .bind(member.is_moderator as i32)
            .bind(member.joined_at.to_rfc3339())
            .execute(&self.pool)
            .await?;
        }

        Ok(())
    }

    pub async fn list_conversations(&self) -> Result<Vec<Conversation>> {
        let rows = sqlx::query(
            "SELECT conversation_id, group_id, name, description, creator, epoch, cipher_suite,
                    created_at, last_message_at, unread_count, alias,
                    metadata_version, metadata_blob_locator,
                    avatar_blob_locator, avatar_bytes, avatar_content_type
             FROM conversations ORDER BY last_message_at DESC NULLS LAST",
        )
        .fetch_all(&self.pool)
        .await?;

        let convos = rows
            .iter()
            .map(|row| {
                let created_str: String = row.get("created_at");
                let last_msg_str: Option<String> = row.get("last_message_at");
                Conversation {
                    conversation_id: row.get("conversation_id"),
                    group_id: row.get("group_id"),
                    name: row.get("name"),
                    description: row.get("description"),
                    creator: row.get("creator"),
                    epoch: row.get::<i64, _>("epoch") as u64,
                    cipher_suite: row.get("cipher_suite"),
                    members: vec![], // loaded separately
                    created_at: DateTime::parse_from_rfc3339(&created_str)
                        .unwrap_or_default()
                        .with_timezone(&Utc),
                    last_message_at: last_msg_str.and_then(|s| {
                        DateTime::parse_from_rfc3339(&s)
                            .ok()
                            .map(|dt| dt.with_timezone(&Utc))
                    }),
                    unread_count: row.get::<i32, _>("unread_count") as u32,
                    alias: row.get("alias"),
                    metadata_version: row.get("metadata_version"),
                    metadata_blob_locator: row.get("metadata_blob_locator"),
                    avatar_blob_locator: row.get("avatar_blob_locator"),
                    avatar_bytes: row.get("avatar_bytes"),
                    avatar_content_type: row.get("avatar_content_type"),
                }
            })
            .collect();

        Ok(convos)
    }

    /// Persist decrypted group metadata for a conversation. Called from
    /// `bootstrap_group_metadata` after a successful Welcome / external-commit
    /// join / metadata-update commit merge. NULLs the avatar columns when the
    /// caller supplies `avatar_bytes = None` so an avatar removal is reflected.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_decrypted_metadata(
        &self,
        convo_id: &str,
        title: Option<&str>,
        description: Option<&str>,
        metadata_version: Option<i64>,
        metadata_blob_locator: Option<&str>,
        avatar_blob_locator: Option<&str>,
        avatar_bytes: Option<&[u8]>,
        avatar_content_type: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE conversations SET
                 name                  = ?1,
                 description           = ?2,
                 metadata_version      = ?3,
                 metadata_blob_locator = ?4,
                 avatar_blob_locator   = ?5,
                 avatar_bytes          = ?6,
                 avatar_content_type   = ?7
             WHERE conversation_id = ?8",
        )
        .bind(title)
        .bind(description)
        .bind(metadata_version)
        .bind(metadata_blob_locator)
        .bind(avatar_blob_locator)
        .bind(avatar_bytes)
        .bind(avatar_content_type)
        .bind(convo_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // ── Members ──────────────────────────────────────────────────────────

    // ── Recovery state machine (spec §8) ─────────────────────────────────

    /// Load the persisted recovery flags for `convo_id`. Returns default
    /// (HEALTHY, no payload) when the row is missing.
    pub async fn get_recovery_flags(&self, convo_id: &str) -> Result<PersistedRecoveryFlags> {
        let row = sqlx::query(
            "SELECT needs_rejoin, reset_new_group_id, reset_generation,
                    reset_notified_at_ms, recovery_attempt_count,
                    last_rejoin_attempt_ms, unrecoverable_local,
                    quarantine_reason_tag, quarantine_since_ms,
                    quarantine_suspected_dids
             FROM conversations WHERE conversation_id = ?1",
        )
        .bind(convo_id)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(PersistedRecoveryFlags::default());
        };

        let needs_rejoin: i64 = row.get("needs_rejoin");
        let unrecoverable_local: i64 = row.get("unrecoverable_local");
        let reset_new_group_id: Option<String> = row.get("reset_new_group_id");
        let reset_generation: Option<i64> = row.get("reset_generation");
        let reset_notified_at_ms: Option<i64> = row.get("reset_notified_at_ms");
        let recovery_attempt_count: i64 = row.get("recovery_attempt_count");
        let last_rejoin_attempt_ms: Option<i64> = row.get("last_rejoin_attempt_ms");
        let q_tag: Option<String> = row.get("quarantine_reason_tag");
        let q_since: Option<i64> = row.get("quarantine_since_ms");
        let q_dids_json: Option<String> = row.get("quarantine_suspected_dids");

        let reset = match (reset_new_group_id, reset_generation, reset_notified_at_ms) {
            (Some(gid), Some(gen), Some(ts)) => Some(ResetPendingPayload {
                new_group_id: gid,
                reset_generation: gen,
                notified_at_ms: ts,
            }),
            _ => None,
        };

        let quarantine = match (q_tag, q_since) {
            (Some(tag), Some(since_ms)) => {
                let reason = quarantine_reason_from_tag(&tag);
                let suspected_dids = q_dids_json
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
                    .unwrap_or_default();
                Some(QuarantinePayload {
                    reason,
                    since_ms,
                    suspected_dids,
                })
            }
            _ => None,
        };

        Ok(PersistedRecoveryFlags {
            needs_rejoin: needs_rejoin != 0,
            unrecoverable_local: unrecoverable_local != 0,
            reset,
            recovery_attempt_count: recovery_attempt_count.max(0) as u32,
            last_rejoin_attempt_ms,
            quarantine,
        })
    }

    /// Persist a quarantine payload (Layer 3, mirrors
    /// `MLSStorageBackend::mark_quarantined` from catbird-mls f363fd1).
    pub async fn mark_quarantined(
        &self,
        convo_id: &str,
        reason: QuarantineReason,
        since_ms: i64,
        suspected_dids: &[String],
    ) -> Result<()> {
        let dids_json = serde_json::to_string(suspected_dids).unwrap_or_else(|_| "[]".to_string());
        sqlx::query(
            "UPDATE conversations
             SET quarantine_reason_tag = ?1,
                 quarantine_since_ms = ?2,
                 quarantine_suspected_dids = ?3
             WHERE conversation_id = ?4",
        )
        .bind(reason.tag())
        .bind(since_ms)
        .bind(dids_json)
        .bind(convo_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Clear the persisted quarantine state. Mirrors
    /// `MLSStorageBackend::clear_quarantine`.
    pub async fn clear_quarantine(&self, convo_id: &str) -> Result<()> {
        sqlx::query(
            "UPDATE conversations
             SET quarantine_reason_tag = NULL,
                 quarantine_since_ms = NULL,
                 quarantine_suspected_dids = NULL
             WHERE conversation_id = ?1",
        )
        .bind(convo_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Mark a conversation as needing a deferred External Commit rejoin
    /// (§8.2). Idempotent.
    pub async fn mark_needs_rejoin(&self, convo_id: &str) -> Result<()> {
        sqlx::query("UPDATE conversations SET needs_rejoin = 1 WHERE conversation_id = ?1")
            .bind(convo_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Clear the `NEEDS_REJOIN` flag (called on successful rejoin).
    pub async fn clear_needs_rejoin(&self, convo_id: &str) -> Result<()> {
        sqlx::query(
            "UPDATE conversations
             SET needs_rejoin = 0,
                 recovery_attempt_count = 0,
                 last_rejoin_attempt_ms = NULL
             WHERE conversation_id = ?1",
        )
        .bind(convo_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Persist an attempt counter bump and timestamp after a failed rejoin.
    pub async fn record_rejoin_attempt(
        &self,
        convo_id: &str,
        attempt_count: u32,
        attempt_ms: i64,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE conversations
             SET recovery_attempt_count = ?1,
                 last_rejoin_attempt_ms = ?2
             WHERE conversation_id = ?3",
        )
        .bind(attempt_count as i64)
        .bind(attempt_ms)
        .bind(convo_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Mark a conversation as locally unrecoverable (max attempts hit, §8.2).
    pub async fn mark_unrecoverable_local(&self, convo_id: &str) -> Result<()> {
        sqlx::query(
            "UPDATE conversations
             SET unrecoverable_local = 1, needs_rejoin = 0
             WHERE conversation_id = ?1",
        )
        .bind(convo_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Clear the `UNRECOVERABLE_LOCAL` flag (e.g. after server reset
    /// `GroupResetEvent` rescues us).
    pub async fn clear_unrecoverable_local(&self, convo_id: &str) -> Result<()> {
        sqlx::query("UPDATE conversations SET unrecoverable_local = 0 WHERE conversation_id = ?1")
            .bind(convo_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Persist a `RESET_PENDING` payload received via `GroupResetEvent`
    /// (§8.2 / §8.6). The triple is required.
    ///
    /// The same statement also clears any persisted quarantine. A server
    /// reset is a documented quarantine exit (ruling 2a, 2026-08-15), so the
    /// payload and the quarantine clear are one commit — not a commit
    /// followed by a separate clear. The callers still invoke
    /// `exit_quarantine` afterwards for the in-memory tracker and the
    /// `QuarantineEvent::Cleared` notification, but that call is now a
    /// backstop rather than the only thing standing between a crash and a row
    /// that is simultaneously reset-pending and quarantined. Such a row
    /// rehydrates quarantined forever, because a replayed reset event resolves
    /// to the same generation and never re-clears it.
    pub async fn mark_reset_pending(
        &self,
        convo_id: &str,
        new_group_id: &str,
        reset_generation: i64,
        notified_at_ms: i64,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE conversations
             SET reset_new_group_id = ?1,
                 reset_generation = ?2,
                 reset_notified_at_ms = ?3,
                 quarantine_reason_tag = NULL,
                 quarantine_since_ms = NULL,
                 quarantine_suspected_dids = NULL
             WHERE conversation_id = ?4",
        )
        .bind(new_group_id)
        .bind(reset_generation)
        .bind(notified_at_ms)
        .bind(convo_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Atomically replace the target of an already committed ResetPending
    /// tuple with a server-verified winner. A mismatch is a clean CAS miss.
    pub async fn adopt_reset_pending_target(
        &self,
        convo_id: &str,
        expected_generation: i64,
        expected_old_target: &str,
        authoritative_new_target: &str,
    ) -> Result<bool> {
        if authoritative_new_target.is_empty() {
            return Ok(false);
        }
        let result = sqlx::query(
            "UPDATE conversations
             SET reset_new_group_id = ?1,
                 needs_rejoin = 1
             WHERE conversation_id = ?2
               AND ?1 <> ''
               AND reset_new_group_id = ?3
               AND reset_new_group_id <> ''
               AND reset_generation = ?4
               AND reset_notified_at_ms IS NOT NULL",
        )
        .bind(authoritative_new_target)
        .bind(convo_id)
        .bind(expected_old_target)
        .bind(expected_generation)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    /// Reread durable ResetPending authority after a clean CAS miss or a
    /// commit-ambiguous storage error.
    pub async fn reset_pending_matches(
        &self,
        convo_id: &str,
        expected_generation: i64,
        expected_target: &str,
    ) -> Result<bool> {
        if expected_target.is_empty() {
            return Ok(false);
        }
        let row = sqlx::query_scalar::<_, i64>(
            "SELECT 1 FROM conversations
             WHERE conversation_id = ?1
               AND reset_new_group_id = ?2
               AND reset_new_group_id <> ''
               AND reset_generation = ?3
               AND reset_notified_at_ms IS NOT NULL
             LIMIT 1",
        )
        .bind(convo_id)
        .bind(expected_target)
        .bind(expected_generation)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.is_some())
    }

    /// Project a completed reset only when the durable generation and target
    /// exactly match the MLS/server-verified group.
    pub async fn complete_reset_pending(
        &self,
        convo_id: &str,
        expected_generation: i64,
        expected_new_target: &str,
        landed_epoch: u64,
    ) -> Result<bool> {
        let landed_epoch = i64::try_from(landed_epoch)
            .map_err(|_| CatmosError::Storage("landed reset epoch exceeds SQLite range".into()))?;
        let result = sqlx::query(
            "UPDATE conversations
             SET group_id = ?1,
                 epoch = ?4,
                 reset_new_group_id = NULL,
                 reset_generation = NULL,
                 reset_notified_at_ms = NULL,
                 needs_rejoin = 0
             WHERE conversation_id = ?2
               AND reset_new_group_id = ?1
               AND reset_new_group_id <> ''
               AND reset_generation = ?3
               AND reset_notified_at_ms IS NOT NULL",
        )
        .bind(expected_new_target)
        .bind(convo_id)
        .bind(expected_generation)
        .bind(landed_epoch)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn get_members(&self, group_id: &str) -> Result<Vec<Member>> {
        let rows = sqlx::query(
            "SELECT did, user_did, device_id, device_name, is_admin, is_moderator, joined_at
             FROM members WHERE group_id = ?1 OR group_id IN (SELECT conversation_id FROM conversations WHERE group_id = ?1)",
        )
        .bind(group_id)
        .fetch_all(&self.pool)
        .await?;

        let members = rows
            .iter()
            .map(|row| {
                let joined_str: String = row.get("joined_at");
                Member {
                    did: row.get("did"),
                    user_did: row.get("user_did"),
                    device_id: row.get("device_id"),
                    device_name: row.get("device_name"),
                    is_admin: row.get::<i32, _>("is_admin") != 0,
                    is_moderator: row.get::<i32, _>("is_moderator") != 0,
                    joined_at: DateTime::parse_from_rfc3339(&joined_str)
                        .unwrap_or_default()
                        .with_timezone(&Utc),
                }
            })
            .collect();

        Ok(members)
    }
}

#[cfg(test)]
mod auth_session_tests {
    use super::*;

    #[tokio::test]
    async fn cab_login_replaces_only_authentication_rows() {
        let root = tempfile::tempdir().unwrap();
        let db = Database::open(&root.path().join("account.db"), "fixture-key")
            .await
            .unwrap();
        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        db.store_session_values(&[
            ("auth_method", "oauth"),
            ("session_cookie", "old-session"),
            ("refresh_jwt", "old-refresh"),
            ("unrelated", "retained"),
        ])
        .await
        .unwrap();

        db.save_cab_account(did, "alice.test").await.unwrap();
        for (key, expected) in [
            ("auth_method", Some("cab")),
            ("did", Some(did)),
            ("handle", Some("alice.test")),
            ("session_cookie", None),
            ("refresh_jwt", None),
            ("unrelated", Some("retained")),
        ] {
            assert_eq!(
                db.get_session_value(key).await.unwrap().as_deref(),
                expected
            );
        }
        db.clear_auth_session().await.unwrap();
        assert!(db.get_session_value("did").await.unwrap().is_none());
        assert_eq!(
            db.get_session_value("unrelated").await.unwrap().as_deref(),
            Some("retained")
        );
        db.close().await;
    }
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod reset_pending_tests {
    use super::*;
    use crate::types::Conversation;

    fn fixture_convo(convo_id: &str, group_id: &str) -> Conversation {
        Conversation {
            conversation_id: convo_id.to_string(),
            group_id: group_id.to_string(),
            name: None,
            description: None,
            creator: String::new(),
            epoch: 0,
            cipher_suite: String::new(),
            members: vec![],
            created_at: Utc::now(),
            last_message_at: None,
            unread_count: 0,
            alias: None,
            metadata_version: None,
            metadata_blob_locator: None,
            avatar_blob_locator: None,
            avatar_bytes: None,
            avatar_content_type: None,
        }
    }

    async fn read_group_id(db: &Database, convo_id: &str) -> String {
        db.list_conversations()
            .await
            .unwrap()
            .into_iter()
            .find(|c| c.conversation_id == convo_id)
            .expect("conversation must exist")
            .group_id
    }

    #[tokio::test]
    async fn complete_reset_pending_requires_exact_generation_and_target() {
        let path =
            std::env::temp_dir().join(format!("catmos-core-test-{}.db", uuid::Uuid::new_v4()));
        let db = Database::open_unencrypted(&path).await.unwrap();

        let convo_id = "convo-1";
        let old_group_id = "old-group-hex";
        let new_group_id = "new-group-hex";

        db.store_conversation(&fixture_convo(convo_id, old_group_id))
            .await
            .unwrap();
        db.mark_reset_pending(convo_id, new_group_id, 1, 0)
            .await
            .unwrap();

        let pre = read_group_id(&db, convo_id).await;
        assert_eq!(pre, old_group_id);

        assert!(!db
            .complete_reset_pending(convo_id, 0, new_group_id, 1)
            .await
            .unwrap());
        assert!(!db
            .complete_reset_pending(convo_id, 1, "attacker-group", 1)
            .await
            .unwrap());
        assert_eq!(read_group_id(&db, convo_id).await, old_group_id);

        assert!(db
            .complete_reset_pending(convo_id, 1, new_group_id, 1)
            .await
            .unwrap());

        let post = read_group_id(&db, convo_id).await;
        assert_eq!(
            post, new_group_id,
            "exact completion must project the verified reset target"
        );
        assert!(db
            .get_recovery_flags(convo_id)
            .await
            .unwrap()
            .reset
            .is_none());
    }

    #[tokio::test]
    async fn completion_atomically_projects_landed_epoch_and_preserves_mismatch() {
        let path =
            std::env::temp_dir().join(format!("catmos-core-test-{}.db", uuid::Uuid::new_v4()));
        let db = Database::open_unencrypted(&path).await.unwrap();
        let convo_id = "convo-landed-epoch";
        db.store_conversation(&fixture_convo(convo_id, "old-group"))
            .await
            .unwrap();
        sqlx::query("UPDATE conversations SET epoch = 741 WHERE conversation_id = ?1")
            .bind(convo_id)
            .execute(db.pool_for_test())
            .await
            .unwrap();
        db.mark_needs_rejoin(convo_id).await.unwrap();
        db.mark_reset_pending(convo_id, "new-group", 23, 1_717_000_000_023)
            .await
            .unwrap();

        let snapshot = || async {
            sqlx::query_as::<_, (String, i64, Option<String>, Option<i64>, Option<i64>, i64)>(
                "SELECT group_id, epoch, reset_new_group_id, reset_generation,
                        reset_notified_at_ms, needs_rejoin
                 FROM conversations WHERE conversation_id = ?1",
            )
            .bind(convo_id)
            .fetch_one(db.pool_for_test())
            .await
            .unwrap()
        };
        let pending = snapshot().await;
        assert!(!db
            .complete_reset_pending(convo_id, 22, "new-group", 3)
            .await
            .unwrap());
        assert_eq!(snapshot().await, pending, "mismatch preserves every field");

        assert!(db
            .complete_reset_pending(convo_id, 23, "new-group", 3)
            .await
            .unwrap());
        assert_eq!(
            snapshot().await,
            ("new-group".into(), 3, None, None, None, 0)
        );
    }

    #[tokio::test]
    async fn adopt_reset_pending_target_is_exact_and_preserves_authority() {
        let path =
            std::env::temp_dir().join(format!("catmos-core-test-{}.db", uuid::Uuid::new_v4()));
        let db = Database::open_unencrypted(&path).await.unwrap();
        let convo_id = "convo-competing-reset-winners";
        db.store_conversation(&fixture_convo(convo_id, "old-group"))
            .await
            .unwrap();
        db.mark_needs_rejoin(convo_id).await.unwrap();
        db.mark_reset_pending(convo_id, "losing-group", 23, 1_717_000_000_023)
            .await
            .unwrap();

        assert!(!db
            .adopt_reset_pending_target(convo_id, 23, "losing-group", "")
            .await
            .unwrap());

        assert!(!db
            .adopt_reset_pending_target(convo_id, 22, "losing-group", "winner-a")
            .await
            .unwrap());
        assert!(!db
            .adopt_reset_pending_target(convo_id, 23, "other-loser", "winner-a")
            .await
            .unwrap());
        assert!(db
            .adopt_reset_pending_target(convo_id, 23, "losing-group", "winner-a")
            .await
            .unwrap());
        assert!(db
            .reset_pending_matches(convo_id, 23, "winner-a")
            .await
            .expect("durable reread confirms winner after a response-loss equivalent"));
        assert!(db
            .adopt_reset_pending_target(convo_id, 23, "winner-a", "winner-a")
            .await
            .unwrap());
        assert!(!db
            .adopt_reset_pending_target(convo_id, 23, "losing-group", "winner-b")
            .await
            .unwrap());

        let flags = db.get_recovery_flags(convo_id).await.unwrap();
        let pending = flags.reset.expect("reset authority remains pending");
        assert_eq!(pending.new_group_id, "winner-a");
        assert_eq!(pending.reset_generation, 23);
        assert_eq!(pending.notified_at_ms, 1_717_000_000_023);
        assert!(flags.needs_rejoin);
        assert_eq!(read_group_id(&db, convo_id).await, "old-group");
    }

    /// Phase 2.5 Stage 1 dual-emission safety: the server emits BOTH
    /// `groupResetEvent` AND `resetRequestedEvent` for the same trigger
    /// during the migration window (plan §5 Stage 1). Both event handlers
    /// in `ChatService` write through `mark_reset_pending`, so the DB
    /// layer must remain consistent regardless of arrival order.
    ///
    /// This test validates that two `mark_reset_pending` calls at the same
    /// generation with the SAME group id (the realistic dual-emission case
    /// — an admin-initiated reset where `expectedNewMlsGroupId` matches the
    /// legacy `newGroupId`) leave the row in the same final state.
    /// Idempotency at the handler level (skip the second write entirely on
    /// matching generation) is enforced in
    /// `ChatService::handle_reset_requested_event`; this test exercises the
    /// underlying DB invariant that makes that policy safe.
    #[tokio::test]
    async fn mark_reset_pending_is_idempotent_at_same_generation() {
        let path =
            std::env::temp_dir().join(format!("catmos-core-test-{}.db", uuid::Uuid::new_v4()));
        let db = Database::open_unencrypted(&path).await.unwrap();

        let convo_id = "convo-dual-emit";
        let new_group_id = "post-reset-group-hex";
        db.store_conversation(&fixture_convo(convo_id, "pre-reset-group"))
            .await
            .unwrap();

        // First write — simulates the legacy `groupResetEvent` arriving.
        db.mark_reset_pending(convo_id, new_group_id, 5, 1_000_000)
            .await
            .unwrap();
        let after_first = db.get_recovery_flags(convo_id).await.unwrap();
        let payload_first = after_first
            .reset
            .as_ref()
            .expect("reset payload must be set after first write");
        assert_eq!(payload_first.new_group_id, new_group_id);
        assert_eq!(payload_first.reset_generation, 5);

        // Second write at the same generation with the same group id —
        // simulates the Phase 2.5 `resetRequestedEvent` arriving second
        // for the same admin reset. The DB row must not regress.
        db.mark_reset_pending(convo_id, new_group_id, 5, 2_000_000)
            .await
            .unwrap();
        let after_second = db.get_recovery_flags(convo_id).await.unwrap();
        let payload_second = after_second
            .reset
            .as_ref()
            .expect("reset payload must remain set");
        assert_eq!(
            payload_second.new_group_id, new_group_id,
            "same-generation re-write at the DB layer must keep the group id"
        );
        assert_eq!(
            payload_second.reset_generation, 5,
            "generation must not regress on a same-generation re-write"
        );
    }

    /// Ruling 2a (2026-08-15): a server reset is a documented quarantine
    /// exit, and the exit must be committed by the same statement that
    /// publishes the reset authority. The callers in `recovery_ops` do call
    /// `exit_quarantine` right after this, but a crash (or a failed clear)
    /// between the two writes would mint a row that is simultaneously
    /// reset-pending and quarantined — and that row rehydrates quarantined
    /// forever, because the replayed reset event lands on the same generation
    /// and never reaches the clear again. Mirrors the same requirement on
    /// `MLSStorageBackend::mark_reset_pending` in
    /// `catbird-mls/src/orchestrator/storage.rs`.
    #[tokio::test]
    async fn mark_reset_pending_clears_quarantine_in_the_same_commit() {
        let path =
            std::env::temp_dir().join(format!("catmos-core-test-{}.db", uuid::Uuid::new_v4()));
        let db = Database::open_unencrypted(&path).await.unwrap();

        let convo_id = "convo-reset-clears-quarantine";
        db.store_conversation(&fixture_convo(convo_id, "pre-reset-group"))
            .await
            .unwrap();

        db.mark_quarantined(
            convo_id,
            QuarantineReason::PeerBadCommit,
            1_000,
            &["did:plc:suspect".to_string()],
        )
        .await
        .unwrap();
        assert!(
            db.get_recovery_flags(convo_id)
                .await
                .unwrap()
                .quarantine
                .is_some(),
            "precondition: the conversation must start quarantined"
        );

        // The reset write alone — no `exit_quarantine` backstop — must leave
        // the row unquarantined.
        db.mark_reset_pending(convo_id, "post-reset-group-hex", 7, 2_000)
            .await
            .unwrap();

        let flags = db.get_recovery_flags(convo_id).await.unwrap();
        assert!(
            flags.quarantine.is_none(),
            "ruling 2a: the reset commit must clear persisted quarantine on its own"
        );
        let payload = flags
            .reset
            .as_ref()
            .expect("reset authority must still be published");
        assert_eq!(payload.new_group_id, "post-reset-group-hex");
        assert_eq!(payload.reset_generation, 7);
    }

    /// Phase 2.5: a higher generation supersedes a lower one (mirrors the
    /// orchestrator-side rule in
    /// `catbird-mls/src/orchestrator/recovery.rs:1413-1424`). A stale
    /// pending row from generation N must be overwritten by an authoritative
    /// new request at generation N+1 — otherwise the deferred-recovery loop
    /// would chase the wrong group id.
    #[tokio::test]
    async fn mark_reset_pending_higher_generation_supersedes() {
        let path =
            std::env::temp_dir().join(format!("catmos-core-test-{}.db", uuid::Uuid::new_v4()));
        let db = Database::open_unencrypted(&path).await.unwrap();

        let convo_id = "convo-supersede";
        db.store_conversation(&fixture_convo(convo_id, "pre-reset"))
            .await
            .unwrap();

        db.mark_reset_pending(convo_id, "stale-group", 3, 1_000_000)
            .await
            .unwrap();

        db.mark_reset_pending(convo_id, "fresh-group", 4, 2_000_000)
            .await
            .unwrap();
        let payload = db
            .get_recovery_flags(convo_id)
            .await
            .unwrap()
            .reset
            .expect("payload must be set after supersede");
        assert_eq!(payload.new_group_id, "fresh-group");
        assert_eq!(payload.reset_generation, 4);
        assert_eq!(payload.notified_at_ms, 2_000_000);
    }

    /// Regression guard for the §8.6 External Commit exhaustion path
    /// (`ChatService::transition_unrecoverable_local`). The platform layer
    /// fires `reportRecoveryFailure` only after `mark_unrecoverable_local`
    /// flips the row, so the persisted invariants matter:
    /// - `unrecoverable_local` becomes `true`
    /// - `needs_rejoin` is cleared (otherwise the deferred-recovery loop
    ///   would keep retrying a convo we just declared dead)
    #[tokio::test]
    async fn mark_unrecoverable_local_sets_flag_and_clears_needs_rejoin() {
        let path =
            std::env::temp_dir().join(format!("catmos-core-test-{}.db", uuid::Uuid::new_v4()));
        let db = Database::open_unencrypted(&path).await.unwrap();

        let convo_id = "convo-exhausted";
        db.store_conversation(&fixture_convo(convo_id, "group-hex"))
            .await
            .unwrap();
        db.mark_needs_rejoin(convo_id).await.unwrap();

        let pre = db.get_recovery_flags(convo_id).await.unwrap();
        assert!(
            pre.needs_rejoin,
            "needs_rejoin must be set before exhaustion"
        );
        assert!(!pre.unrecoverable_local);

        db.mark_unrecoverable_local(convo_id).await.unwrap();

        let post = db.get_recovery_flags(convo_id).await.unwrap();
        assert!(
            post.unrecoverable_local,
            "mark_unrecoverable_local must set unrecoverable_local=true"
        );
        assert!(
            !post.needs_rejoin,
            "mark_unrecoverable_local must clear needs_rejoin so deferred recovery stops"
        );
    }

    /// Hydration-order safety for the MLS metadata cutover: after the
    /// server stops returning plaintext titles, every refresh
    /// (`fetch_conversations` → `convo_resp_to_conversation`) hands the
    /// DB layer a `Conversation` with `name: None` / `description: None`.
    /// The COALESCE upsert on `store_conversation` MUST preserve the
    /// locally-decrypted fields written by `update_decrypted_metadata`.
    /// Without this guarantee group titles vanish on every refresh —
    /// silent regression that would only show up when a user logs in,
    /// opens the TUI, and sees blanks where their group titles used to be.
    #[tokio::test]
    async fn store_conversation_preserves_decrypted_metadata_across_refresh() {
        let path =
            std::env::temp_dir().join(format!("catmos-core-test-{}.db", uuid::Uuid::new_v4()));
        let db = Database::open_unencrypted(&path).await.unwrap();

        let convo_id = "convo-coalesce";
        let group_id = "group-coalesce";

        // 1. Initial insert from a server refresh — name/description are
        //    None because the API no longer carries plaintext metadata.
        db.store_conversation(&fixture_convo(convo_id, group_id))
            .await
            .unwrap();

        // 2. Encrypted-bootstrap pipeline writes the decrypted metadata.
        db.update_decrypted_metadata(
            convo_id,
            Some("Saved Title"),
            Some("Saved Description"),
            Some(7),
            Some("locator-uuid-7"),
            Some("avatar-uuid-7"),
            Some(&[1u8, 2, 3]),
            Some("image/png"),
        )
        .await
        .unwrap();

        let after_bootstrap = db.list_conversations().await.unwrap();
        let row = after_bootstrap
            .iter()
            .find(|c| c.conversation_id == convo_id)
            .expect("convo present after bootstrap");
        assert_eq!(row.name.as_deref(), Some("Saved Title"));
        assert_eq!(row.description.as_deref(), Some("Saved Description"));
        assert_eq!(row.metadata_version, Some(7));
        assert_eq!(row.metadata_blob_locator.as_deref(), Some("locator-uuid-7"));
        assert_eq!(row.avatar_blob_locator.as_deref(), Some("avatar-uuid-7"));
        assert_eq!(row.avatar_bytes.as_deref(), Some(&[1u8, 2, 3][..]));
        assert_eq!(row.avatar_content_type.as_deref(), Some("image/png"));

        // 3. The exact thing fetch_conversations does on the next refresh:
        //    overwrite the row with a server-derived `Conversation` whose
        //    name/description/metadata_* are all None.
        db.store_conversation(&fixture_convo(convo_id, group_id))
            .await
            .unwrap();

        let after_refresh = db.list_conversations().await.unwrap();
        let row = after_refresh
            .iter()
            .find(|c| c.conversation_id == convo_id)
            .expect("convo present after refresh");
        assert_eq!(
            row.name.as_deref(),
            Some("Saved Title"),
            "name must survive a NULL refresh via COALESCE"
        );
        assert_eq!(
            row.description.as_deref(),
            Some("Saved Description"),
            "description must survive a NULL refresh via COALESCE"
        );
        assert_eq!(
            row.metadata_version,
            Some(7),
            "metadata_version must survive a NULL refresh via COALESCE"
        );
        assert_eq!(
            row.metadata_blob_locator.as_deref(),
            Some("locator-uuid-7"),
            "metadata_blob_locator must survive a NULL refresh via COALESCE"
        );
        assert_eq!(
            row.avatar_blob_locator.as_deref(),
            Some("avatar-uuid-7"),
            "avatar_blob_locator must survive a NULL refresh via COALESCE"
        );
        assert_eq!(
            row.avatar_bytes.as_deref(),
            Some(&[1u8, 2, 3][..]),
            "avatar_bytes must survive a NULL refresh via COALESCE"
        );
        assert_eq!(
            row.avatar_content_type.as_deref(),
            Some("image/png"),
            "avatar_content_type must survive a NULL refresh via COALESCE"
        );
    }

    /// Sanity check the inverse: when `update_decrypted_metadata` is
    /// called with explicit `None` for the avatar columns, the row should
    /// reflect the deletion. This is the "user removed the avatar" path —
    /// COALESCE only protects against NULLs from the *refresh* path, not
    /// against an authoritative bootstrap that says "the avatar is gone".
    #[tokio::test]
    async fn update_decrypted_metadata_can_clear_avatar() {
        let path =
            std::env::temp_dir().join(format!("catmos-core-test-{}.db", uuid::Uuid::new_v4()));
        let db = Database::open_unencrypted(&path).await.unwrap();

        let convo_id = "convo-avatar-clear";
        db.store_conversation(&fixture_convo(convo_id, "g"))
            .await
            .unwrap();
        db.update_decrypted_metadata(
            convo_id,
            Some("T"),
            None,
            Some(1),
            Some("loc"),
            Some("avatar-loc"),
            Some(&[9u8]),
            Some("image/png"),
        )
        .await
        .unwrap();

        // Now publish v=2 with no avatar.
        db.update_decrypted_metadata(
            convo_id,
            Some("T"),
            None,
            Some(2),
            Some("loc-2"),
            None,
            None,
            None,
        )
        .await
        .unwrap();

        let row = db
            .list_conversations()
            .await
            .unwrap()
            .into_iter()
            .find(|c| c.conversation_id == convo_id)
            .unwrap();
        assert_eq!(row.metadata_version, Some(2));
        assert_eq!(row.avatar_blob_locator, None);
        assert_eq!(row.avatar_bytes, None);
        assert_eq!(row.avatar_content_type, None);
    }

    /// Layer 3 quarantine persistence: mark → drop the `Database` instance
    /// → reopen against the same path → `get_recovery_flags` must return
    /// the persisted reason / timestamp / suspected DIDs. This is the
    /// fundamental invariant the task requires (quarantine survives a CLI
    /// restart). Mirrors the iOS `MLSConversationModel.isQuarantined` GRDB
    /// migration test.
    #[tokio::test]
    async fn quarantine_persists_across_database_reopen() {
        let path =
            std::env::temp_dir().join(format!("catmos-core-test-{}.db", uuid::Uuid::new_v4()));

        let convo_id = "convo-quarantined";
        let suspected = vec![
            "did:plc:peer-one".to_string(),
            "did:plc:peer-two".to_string(),
        ];

        // ── 1. Mark and drop ───────────────────────────────────────────
        {
            let db = Database::open_unencrypted(&path).await.unwrap();
            db.store_conversation(&fixture_convo(convo_id, "group-q"))
                .await
                .unwrap();
            db.mark_quarantined(
                convo_id,
                QuarantineReason::MultiPeerBadCommits,
                1_700_000_000_000,
                &suspected,
            )
            .await
            .unwrap();
        } // db dropped here — pool flushed.

        // ── 2. Reopen and verify rehydration ───────────────────────────
        {
            let db = Database::open_unencrypted(&path).await.unwrap();
            let flags = db.get_recovery_flags(convo_id).await.unwrap();
            let q = flags
                .quarantine
                .as_ref()
                .expect("quarantine must rehydrate after reopen");
            assert_eq!(q.reason, QuarantineReason::MultiPeerBadCommits);
            assert_eq!(q.since_ms, 1_700_000_000_000);
            assert_eq!(q.suspected_dids, suspected);

            // ── 3. Clear and verify it sticks across another reopen ────
            db.clear_quarantine(convo_id).await.unwrap();
        }
        {
            let db = Database::open_unencrypted(&path).await.unwrap();
            let flags = db.get_recovery_flags(convo_id).await.unwrap();
            assert!(
                flags.quarantine.is_none(),
                "clear_quarantine must remove the persisted payload"
            );
        }
    }
}

#[cfg(test)]
mod shutdown_tests {
    use super::*;

    #[tokio::test]
    async fn error_return_closes_all_encrypted_account_pools() {
        let dir = tempfile::tempdir().unwrap();
        let result: std::result::Result<(), _> = Database::run_to_completion(async {
            let first = Database::open(&dir.path().join("a.db"), "first-key")
                .await
                .unwrap();
            let second = Database::open(&dir.path().join("b.db"), "second-key")
                .await
                .unwrap();
            Err([first.pool.clone(), second.pool.clone()])
        })
        .await;
        for pool in result.unwrap_err() {
            assert!(pool.is_closed());
            assert_eq!(pool.size(), 0);
        }
    }
}
