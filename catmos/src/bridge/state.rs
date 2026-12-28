//! Persistent SQLite WAL store (`bridge_state.db`) for `catmos bridge` and
//! read-only diagnostic `catmos mcp`.
//!
//! Tracks `ctl` cursor, room mappings, crash-safe UUIDv4 outbox rows, anti-echo
//! `bridge_dedup`, deduplicated `[mls-dogfood]` error tasks, health/convo telemetry
//! snapshots, and recent error history.

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::sync::Mutex;
use uuid::Uuid;

const BUSY_TIMEOUT_MS: i64 = 5_000;
const MAX_RECENT_ERRORS: i64 = 200;

fn default_conversation_kind() -> String {
    "group".to_string()
}

/// Space-backed workspace binding metadata persisted for a bridge room (`W1-8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomWorkspaceBinding {
    pub workspace_did: String,
    pub channel_space_uri: String,
    pub channel_rkey: String,
    pub category_rkey: Option<String>,
    pub category_name: Option<String>,
    pub conversation_kind: String,
    pub binding_status: String,
    pub muted: bool,
}

/// Mapped MLS room record persisted per `(topic, lane)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomRecord {
    pub topic: String,
    pub lane: String,
    pub convo_id: String,
    pub owner_joined: bool,
    pub owner_recapped: bool,
    pub last_bridged_ctl_msg_id: Option<i64>,
    pub last_bridged_persona: Option<String>,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_space_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_rkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category_rkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category_name: Option<String>,
    #[serde(default = "default_conversation_kind")]
    pub conversation_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_status: Option<String>,
    #[serde(default)]
    pub muted: bool,
}

/// Outbound `ctl -> MLS` outbox row with protocol-compliant random UUIDv4 `outbox_msg_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxRow {
    pub id: i64,
    pub ctl_msg_id: i64,
    pub lane: String,
    pub topic: String,
    pub persona: String,
    pub text: String,
    pub outbox_msg_id: String,
    pub status: String,
    pub attempts: i64,
    pub next_attempt_at: i64,
    pub last_error: Option<String>,
    pub created_at: i64,
}

/// Recent `[mls-dogfood]` diagnostic error entry stored for `mls_health` / `partridge_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentErrorRecord {
    pub id: i64,
    pub persona: String,
    pub error_class: String,
    pub convo: String,
    pub detail: String,
    pub created_at: i64,
}

/// Thread-safe SQLite WAL handle for `bridge_state.db`.
pub struct BridgeState {
    conn: Mutex<Connection>,
}

impl BridgeState {
    /// Open (or create) `bridge_state.db` in read-write WAL mode with `0o600` Unix permissions.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create state dir {}", parent.display()))?;
            }
        }
        let conn = Connection::open(path)
            .with_context(|| format!("open bridge state db {}", path.display()))?;
        conn.execute_batch(&format!(
            "PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = {BUSY_TIMEOUT_MS};
             PRAGMA foreign_keys = ON;
             PRAGMA synchronous = NORMAL;"
        ))
        .context("configure bridge state WAL pragmas")?;

        init_schema(&conn)?;
        restrict_file_permissions(path);

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Open an existing `bridge_state.db` strictly read-only (used by `catmos mcp`).
    ///
    /// Never creates the database file, never runs migrations, and sets `PRAGMA query_only = ON`.
    pub fn open_readonly(path: &Path) -> Result<Self> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)
            .with_context(|| format!("open bridge state db readonly {}", path.display()))?;
        conn.execute_batch(&format!(
            "PRAGMA busy_timeout = {BUSY_TIMEOUT_MS};
             PRAGMA query_only = ON;"
        ))
        .context("configure readonly bridge state pragmas")?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    // ── Meta / ctl cursor ───────────────────────────────────────────────

    pub fn ctl_cursor(&self) -> Result<Option<i64>> {
        let conn = self.lock_conn();
        let raw: Option<String> = conn
            .query_row(
                "SELECT value FROM bridge_meta WHERE key = 'ctl_cursor'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(Some(
                s.parse::<i64>()
                    .with_context(|| format!("invalid ctl_cursor {s:?}"))?,
            )),
            None => Ok(None),
        }
    }

    pub fn set_ctl_cursor(&self, id: i64) -> Result<()> {
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO bridge_meta (key, value) VALUES ('ctl_cursor', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![id.to_string()],
        )?;
        Ok(())
    }

    // ── Room records ────────────────────────────────────────────────────

    pub fn upsert_room(
        &self,
        topic: &str,
        lane: &str,
        convo_id: &str,
        owner_joined: bool,
    ) -> Result<RoomRecord> {
        let now = unix_now();
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO bridge_rooms (
                topic, lane, convo_id, owner_joined, owner_recapped, created_at
             ) VALUES (?1, ?2, ?3, ?4, 0, ?5)
             ON CONFLICT(topic, lane) DO UPDATE SET
                convo_id = excluded.convo_id,
                owner_joined = CASE
                    WHEN bridge_rooms.owner_joined = 1 OR excluded.owner_joined = 1 THEN 1
                    ELSE 0
                END",
            params![topic, lane, convo_id, i64::from(owner_joined), now],
        )?;
        query_room_by_topic_lane(&conn, topic, lane)?
            .ok_or_else(|| anyhow::anyhow!("room missing immediately after upsert"))
    }

    pub fn room_by_topic_lane(&self, topic: &str, lane: &str) -> Result<Option<RoomRecord>> {
        let conn = self.lock_conn();
        query_room_by_topic_lane(&conn, topic, lane)
    }

    pub fn room_by_convo_id(&self, convo_id: &str) -> Result<Option<RoomRecord>> {
        let conn = self.lock_conn();
        query_room_by_convo_id(&conn, convo_id)
    }

    pub fn list_rooms(&self) -> Result<Vec<RoomRecord>> {
        let conn = self.lock_conn();
        if bridge_rooms_has_workspace_columns(&conn) {
            let mut stmt = conn.prepare(
                "SELECT topic, lane, convo_id, owner_joined, owner_recapped,
                        last_bridged_ctl_msg_id, last_bridged_persona, created_at,
                        workspace_did, channel_space_uri, channel_rkey, category_rkey,
                        category_name, conversation_kind, binding_status, muted
                 FROM bridge_rooms
                 ORDER BY topic ASC, lane ASC",
            )?;
            let rows = stmt
                .query_map([], row_to_room_full)?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        } else {
            let mut stmt = conn.prepare(
                "SELECT topic, lane, convo_id, owner_joined, owner_recapped,
                        last_bridged_ctl_msg_id, last_bridged_persona, created_at
                 FROM bridge_rooms
                 ORDER BY topic ASC, lane ASC",
            )?;
            let rows = stmt
                .query_map([], row_to_room_legacy)?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        }
    }

    /// Persist Space-backed workspace binding metadata onto an existing room record.
    pub fn set_room_workspace_binding(
        &self,
        convo_id: &str,
        binding: &RoomWorkspaceBinding,
    ) -> Result<()> {
        let conn = self.lock_conn();
        conn.execute(
            "UPDATE bridge_rooms
             SET workspace_did = ?1,
                 channel_space_uri = ?2,
                 channel_rkey = ?3,
                 category_rkey = ?4,
                 category_name = ?5,
                 conversation_kind = ?6,
                 binding_status = ?7,
                 muted = ?8
             WHERE convo_id = ?9",
            params![
                binding.workspace_did,
                binding.channel_space_uri,
                binding.channel_rkey,
                binding.category_rkey,
                binding.category_name,
                binding.conversation_kind,
                binding.binding_status,
                i64::from(binding.muted),
                convo_id,
            ],
        )?;
        Ok(())
    }

    // ── Workspace categories cache ──────────────────────────────────────

    pub fn upsert_workspace_category(
        &self,
        workspace_did: &str,
        name: &str,
        rkey: &str,
        sort_order: i64,
    ) -> Result<()> {
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO bridge_workspace_categories (workspace_did, name, rkey, sort_order)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(workspace_did, name) DO UPDATE SET
                rkey = excluded.rkey,
                sort_order = excluded.sort_order",
            params![workspace_did, name, rkey, sort_order],
        )?;
        Ok(())
    }

    pub fn workspace_category_rkey(
        &self,
        workspace_did: &str,
        name: &str,
    ) -> Result<Option<String>> {
        let conn = self.lock_conn();
        if !table_exists(&conn, "bridge_workspace_categories") {
            return Ok(None);
        }
        let rkey: Option<String> = conn
            .query_row(
                "SELECT rkey FROM bridge_workspace_categories
                 WHERE workspace_did = ?1 AND lower(name) = lower(?2)
                 LIMIT 1",
                params![workspace_did, name],
                |row| row.get(0),
            )
            .optional()?;
        Ok(rkey)
    }

    pub fn list_workspace_categories(
        &self,
        workspace_did: &str,
    ) -> Result<Vec<(String, String, i64)>> {
        let conn = self.lock_conn();
        if !table_exists(&conn, "bridge_workspace_categories") {
            return Ok(Vec::new());
        }
        let mut stmt = conn.prepare(
            "SELECT name, rkey, sort_order
             FROM bridge_workspace_categories
             WHERE workspace_did = ?1
             ORDER BY sort_order ASC, name ASC",
        )?;
        let rows = stmt
            .query_map(params![workspace_did], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Marks `owner_joined = true` for `convo_id`.
    /// Returns `true` iff `owner_joined` transitioned from `false` to `true`.
    pub fn mark_owner_joined(&self, convo_id: &str) -> Result<bool> {
        let conn = self.lock_conn();
        let changed = conn.execute(
            "UPDATE bridge_rooms SET owner_joined = 1 WHERE convo_id = ?1 AND owner_joined = 0",
            params![convo_id],
        )?;
        Ok(changed > 0)
    }

    /// Marks `owner_recapped = true` for `convo_id`.
    /// Returns `true` iff `owner_recapped` transitioned from `false` to `true`.
    pub fn mark_owner_recapped(&self, convo_id: &str) -> Result<bool> {
        let conn = self.lock_conn();
        let changed = conn.execute(
            "UPDATE bridge_rooms SET owner_recapped = 1 WHERE convo_id = ?1 AND owner_recapped = 0",
            params![convo_id],
        )?;
        Ok(changed > 0)
    }

    pub fn set_last_bridged(&self, convo_id: &str, ctl_msg_id: i64, persona: &str) -> Result<()> {
        let conn = self.lock_conn();
        conn.execute(
            "UPDATE bridge_rooms
             SET last_bridged_ctl_msg_id = ?1, last_bridged_persona = ?2
             WHERE convo_id = ?3",
            params![ctl_msg_id, persona, convo_id],
        )?;
        Ok(())
    }

    // ── Outbox (UUIDv4 idempotent enqueue & retry) ──────────────────────

    /// Enqueue `(ctl_msg_id, lane)` idempotently via `INSERT OR IGNORE`.
    ///
    /// On first insert, mints a fresh random UUIDv4 `outbox_msg_id`.
    /// On repeat `(ctl_msg_id, lane)`, returns the existing row with its original UUIDv4.
    pub fn enqueue_outbox(
        &self,
        ctl_msg_id: i64,
        lane: &str,
        topic: &str,
        persona: &str,
        text: &str,
    ) -> Result<OutboxRow> {
        let now = unix_now();
        let candidate_id = Uuid::new_v4().hyphenated().to_string();
        let conn = self.lock_conn();
        conn.execute(
            "INSERT OR IGNORE INTO bridge_outbox (
                ctl_msg_id, lane, topic, persona, text, outbox_msg_id,
                status, attempts, next_attempt_at, last_error, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', 0, ?7, NULL, ?7)",
            params![ctl_msg_id, lane, topic, persona, text, candidate_id, now],
        )?;
        let row = conn.query_row(
            "SELECT id, ctl_msg_id, lane, topic, persona, text, outbox_msg_id,
                    status, attempts, next_attempt_at, last_error, created_at
             FROM bridge_outbox
             WHERE ctl_msg_id = ?1 AND lane = ?2",
            params![ctl_msg_id, lane],
            row_to_outbox,
        )?;
        Ok(row)
    }

    /// Return pending outbox rows whose `next_attempt_at <= now_ts`, oldest first.
    pub fn due_outbox(&self, now_ts: i64, limit: usize) -> Result<Vec<OutboxRow>> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, ctl_msg_id, lane, topic, persona, text, outbox_msg_id,
                    status, attempts, next_attempt_at, last_error, created_at
             FROM bridge_outbox
             WHERE status = 'pending' AND next_attempt_at <= ?1
             ORDER BY id ASC
             LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![now_ts, limit as i64], row_to_outbox)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Count pending outbox entries awaiting delivery.
    pub fn outbox_pending_count(&self) -> Result<usize> {
        let conn = self.lock_conn();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM bridge_outbox WHERE status = 'pending'",
            [],
            |row| row.get(0),
        )?;
        Ok(count.max(0) as usize)
    }

    /// Mark an outbox row sent and persist BOTH its original `outbox_msg_id` and any
    /// rotated `actual_mls_msg_id` into `bridge_dedup` atomically.
    pub fn mark_outbox_sent(&self, id: i64, convo_id: &str, actual_mls_msg_id: &str) -> Result<()> {
        let now = unix_now();
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;

        let (ctl_msg_id, lane, outbox_msg_id): (i64, String, String) = tx.query_row(
            "SELECT ctl_msg_id, lane, outbox_msg_id FROM bridge_outbox WHERE id = ?1",
            params![id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;

        tx.execute(
            "UPDATE bridge_outbox SET status = 'sent', last_error = NULL WHERE id = ?1",
            params![id],
        )?;

        tx.execute(
            "INSERT OR IGNORE INTO bridge_dedup (
                mls_msg_id, ctl_msg_id, lane, convo_id, direction, created_at
             ) VALUES (?1, ?2, ?3, ?4, 'ctl_to_mls', ?5)",
            params![outbox_msg_id, ctl_msg_id, lane, convo_id, now],
        )?;

        let trimmed_actual = actual_mls_msg_id.trim();
        if !trimmed_actual.is_empty() && trimmed_actual != outbox_msg_id {
            tx.execute(
                "INSERT OR IGNORE INTO bridge_dedup (
                    mls_msg_id, ctl_msg_id, lane, convo_id, direction, created_at
                 ) VALUES (?1, ?2, ?3, ?4, 'ctl_to_mls', ?5)",
                params![trimmed_actual, ctl_msg_id, lane, convo_id, now],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    /// Record a transient send failure and schedule the next retry after `backoff_secs`.
    pub fn mark_outbox_retry(&self, id: i64, err: &str, backoff_secs: i64) -> Result<()> {
        let next_ts = unix_now().saturating_add(backoff_secs.max(1));
        let conn = self.lock_conn();
        conn.execute(
            "UPDATE bridge_outbox
             SET attempts = attempts + 1,
                 last_error = ?1,
                 next_attempt_at = ?2,
                 status = 'pending'
             WHERE id = ?3",
            params![err, next_ts, id],
        )?;
        Ok(())
    }

    // ── Anti-echo dedup ─────────────────────────────────────────────────

    pub fn record_dedup(
        &self,
        ctl_msg_id: i64,
        lane: &str,
        convo_id: &str,
        mls_msg_id: &str,
        direction: &str,
    ) -> Result<()> {
        let now = unix_now();
        let conn = self.lock_conn();
        conn.execute(
            "INSERT OR IGNORE INTO bridge_dedup (
                mls_msg_id, ctl_msg_id, lane, convo_id, direction, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![mls_msg_id, ctl_msg_id, lane, convo_id, direction, now],
        )?;
        Ok(())
    }

    pub fn is_mls_seen(&self, mls_msg_id: &str) -> Result<bool> {
        let conn = self.lock_conn();
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM bridge_dedup WHERE mls_msg_id = ?1 LIMIT 1",
                params![mls_msg_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn is_ctl_origin_iphone(&self, ctl_msg_id: i64) -> Result<bool> {
        let conn = self.lock_conn();
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM bridge_dedup
                 WHERE ctl_msg_id = ?1 AND direction = 'mls_to_ctl'
                 LIMIT 1",
                params![ctl_msg_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    // ── Deduplicated `[mls-dogfood]` error tasks ────────────────────────

    pub fn open_error_task(&self, error_class: &str, convo_id: &str) -> Result<Option<i64>> {
        let conn = self.lock_conn();
        let task_id: Option<i64> = conn
            .query_row(
                "SELECT task_id FROM bridge_error_tasks
                 WHERE error_class = ?1 AND convo_id = ?2",
                params![error_class, convo_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(task_id)
    }

    pub fn set_error_task(&self, error_class: &str, convo_id: &str, task_id: i64) -> Result<()> {
        let now = unix_now();
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO bridge_error_tasks (error_class, convo_id, task_id, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(error_class, convo_id) DO UPDATE SET
                task_id = excluded.task_id,
                updated_at = excluded.updated_at",
            params![error_class, convo_id, task_id, now],
        )?;
        Ok(())
    }

    pub fn clear_error_task(&self, error_class: &str, convo_id: &str) -> Result<()> {
        let conn = self.lock_conn();
        conn.execute(
            "DELETE FROM bridge_error_tasks WHERE error_class = ?1 AND convo_id = ?2",
            params![error_class, convo_id],
        )?;
        Ok(())
    }

    // ── Health & conversation telemetry snapshots (read by `catmos mcp`) ─

    pub fn write_health_snapshot(&self, json: &Value) -> Result<()> {
        let now = unix_now();
        let payload = serde_json::to_string(json)?;
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO bridge_health_snapshots (id, payload_json, updated_at)
             VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET
                payload_json = excluded.payload_json,
                updated_at = excluded.updated_at",
            params![payload, now],
        )?;
        Ok(())
    }

    pub fn read_health_snapshot(&self) -> Result<Option<(Value, i64)>> {
        let conn = self.lock_conn();
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT payload_json, updated_at FROM bridge_health_snapshots WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match row {
            Some((raw, updated_at)) => {
                let parsed: Value = serde_json::from_str(&raw)?;
                Ok(Some((parsed, updated_at)))
            }
            None => Ok(None),
        }
    }

    pub fn write_convo_snapshot(&self, convo_id: &str, topic: &str, json: &Value) -> Result<()> {
        let now = unix_now();
        let payload = serde_json::to_string(json)?;
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO bridge_convo_snapshots (convo_id, topic, payload_json, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(convo_id) DO UPDATE SET
                topic = excluded.topic,
                payload_json = excluded.payload_json,
                updated_at = excluded.updated_at",
            params![convo_id, topic, payload, now],
        )?;
        Ok(())
    }

    /// Look up a cached conversation snapshot by raw `convo_id`, `#topic`, `topic`,
    /// or `bridge_rooms` channel alias (`#coord`, `#coord-raw`, `#questions`, `#<topic>`).
    pub fn read_convo_snapshot(&self, query: &str) -> Result<Option<Value>> {
        let q = query.trim();
        if q.is_empty() {
            return Ok(None);
        }
        let bare = q.trim_start_matches('#');
        let hashed = format!("#{bare}");

        let conn = self.lock_conn();

        // 1. Direct match by convo_id or snapshot topic (with or without leading `#`).
        if let Some(raw) = conn
            .query_row(
                "SELECT payload_json FROM bridge_convo_snapshots
                 WHERE convo_id = ?1
                    OR lower(topic) = lower(?1)
                    OR lower(topic) = lower(?2)
                    OR lower(topic) = lower(?3)
                 ORDER BY updated_at DESC
                 LIMIT 1",
                params![q, bare, hashed],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            return Ok(Some(serde_json::from_str(&raw)?));
        }

        // 2. Resolve via `bridge_rooms` channel mapping (`#coord-raw` -> `(coord, raw)` etc.).
        let (room_topic, room_lane) = if bare.eq_ignore_ascii_case("coord-raw") {
            ("coord", "raw")
        } else if bare.eq_ignore_ascii_case("questions") {
            ("questions", "questions")
        } else {
            (bare, "summary")
        };

        let resolved_convo: Option<String> = conn
            .query_row(
                "SELECT convo_id FROM bridge_rooms
                 WHERE lower(ltrim(topic, '#')) = lower(?1) AND lower(lane) = lower(?2)
                 LIMIT 1",
                params![room_topic, room_lane],
                |row| row.get(0),
            )
            .optional()?;

        if let Some(cid) = resolved_convo {
            if let Some(raw) = conn
                .query_row(
                    "SELECT payload_json FROM bridge_convo_snapshots WHERE convo_id = ?1",
                    params![cid],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
            {
                return Ok(Some(serde_json::from_str(&raw)?));
            }
        }

        Ok(None)
    }

    // ── Recent errors ───────────────────────────────────────────────────

    pub fn append_recent_error(
        &self,
        persona: &str,
        error_class: &str,
        convo: &str,
        detail: &str,
    ) -> Result<i64> {
        let now = unix_now();
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO bridge_recent_errors (persona, error_class, convo, detail, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![persona, error_class, convo, detail, now],
        )?;
        let row_id = conn.last_insert_rowid();
        // Keep bounded history.
        conn.execute(
            "DELETE FROM bridge_recent_errors
             WHERE id NOT IN (
                 SELECT id FROM bridge_recent_errors ORDER BY id DESC LIMIT ?1
             )",
            params![MAX_RECENT_ERRORS],
        )?;
        Ok(row_id)
    }

    pub fn recent_errors(&self, limit: usize) -> Result<Vec<RecentErrorRecord>> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, persona, error_class, convo, detail, created_at
             FROM bridge_recent_errors
             ORDER BY id DESC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit as i64], |row| {
                Ok(RecentErrorRecord {
                    id: row.get(0)?,
                    persona: row.get(1)?,
                    error_class: row.get(2)?,
                    convo: row.get(3)?,
                    detail: row.get(4)?,
                    created_at: row.get(5)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS bridge_meta (
             key TEXT PRIMARY KEY,
             value TEXT NOT NULL
         );

         CREATE TABLE IF NOT EXISTS bridge_rooms (
             topic TEXT NOT NULL,
             lane TEXT NOT NULL,
             convo_id TEXT NOT NULL UNIQUE,
             owner_joined INTEGER NOT NULL DEFAULT 0,
             owner_recapped INTEGER NOT NULL DEFAULT 0,
             last_bridged_ctl_msg_id INTEGER,
             last_bridged_persona TEXT,
             created_at INTEGER NOT NULL,
             workspace_did TEXT,
             channel_space_uri TEXT,
             channel_rkey TEXT,
             category_rkey TEXT,
             category_name TEXT,
             conversation_kind TEXT NOT NULL DEFAULT 'group',
             binding_status TEXT,
             muted INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (topic, lane)
         );
         CREATE INDEX IF NOT EXISTS idx_bridge_rooms_convo ON bridge_rooms(convo_id);

         CREATE TABLE IF NOT EXISTS bridge_workspace_categories (
             workspace_did TEXT NOT NULL,
             name TEXT NOT NULL,
             rkey TEXT NOT NULL,
             sort_order INTEGER NOT NULL,
             PRIMARY KEY (workspace_did, name)
         );

         CREATE TABLE IF NOT EXISTS bridge_outbox (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             ctl_msg_id INTEGER NOT NULL,
             lane TEXT NOT NULL,
             topic TEXT NOT NULL,
             persona TEXT NOT NULL,
             text TEXT NOT NULL,
             outbox_msg_id TEXT NOT NULL,
             status TEXT NOT NULL DEFAULT 'pending',
             attempts INTEGER NOT NULL DEFAULT 0,
             next_attempt_at INTEGER NOT NULL,
             last_error TEXT,
             created_at INTEGER NOT NULL,
             UNIQUE(ctl_msg_id, lane)
         );
         CREATE INDEX IF NOT EXISTS idx_bridge_outbox_due
             ON bridge_outbox(status, next_attempt_at);

         CREATE TABLE IF NOT EXISTS bridge_dedup (
             mls_msg_id TEXT PRIMARY KEY,
             ctl_msg_id INTEGER NOT NULL,
             lane TEXT NOT NULL,
             convo_id TEXT NOT NULL,
             direction TEXT NOT NULL,
             created_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_bridge_dedup_ctl_dir
             ON bridge_dedup(ctl_msg_id, direction);

         CREATE TABLE IF NOT EXISTS bridge_error_tasks (
             error_class TEXT NOT NULL,
             convo_id TEXT NOT NULL,
             task_id INTEGER NOT NULL,
             updated_at INTEGER NOT NULL,
             PRIMARY KEY (error_class, convo_id)
         );

         CREATE TABLE IF NOT EXISTS bridge_health_snapshots (
             id INTEGER PRIMARY KEY CHECK (id = 1),
             payload_json TEXT NOT NULL,
             updated_at INTEGER NOT NULL
         );

         CREATE TABLE IF NOT EXISTS bridge_convo_snapshots (
             convo_id TEXT PRIMARY KEY,
             topic TEXT NOT NULL,
             payload_json TEXT NOT NULL,
             updated_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_bridge_convo_topic
             ON bridge_convo_snapshots(topic);

         CREATE TABLE IF NOT EXISTS bridge_recent_errors (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             persona TEXT NOT NULL,
             error_class TEXT NOT NULL,
             convo TEXT NOT NULL,
             detail TEXT NOT NULL,
             created_at INTEGER NOT NULL
         );",
    )
    .context("initialize bridge_state.db schema")?;

    // Additive migration for pre-W1-8 `bridge_rooms` tables without workspace columns.
    let existing_cols = table_columns(conn, "bridge_rooms");
    for (col_name, ddl) in [
        (
            "workspace_did",
            "ALTER TABLE bridge_rooms ADD COLUMN workspace_did TEXT",
        ),
        (
            "channel_space_uri",
            "ALTER TABLE bridge_rooms ADD COLUMN channel_space_uri TEXT",
        ),
        (
            "channel_rkey",
            "ALTER TABLE bridge_rooms ADD COLUMN channel_rkey TEXT",
        ),
        (
            "category_rkey",
            "ALTER TABLE bridge_rooms ADD COLUMN category_rkey TEXT",
        ),
        (
            "category_name",
            "ALTER TABLE bridge_rooms ADD COLUMN category_name TEXT",
        ),
        (
            "conversation_kind",
            "ALTER TABLE bridge_rooms ADD COLUMN conversation_kind TEXT NOT NULL DEFAULT 'group'",
        ),
        (
            "binding_status",
            "ALTER TABLE bridge_rooms ADD COLUMN binding_status TEXT",
        ),
        (
            "muted",
            "ALTER TABLE bridge_rooms ADD COLUMN muted INTEGER NOT NULL DEFAULT 0",
        ),
    ] {
        if !existing_cols.iter().any(|c| c == col_name) {
            conn.execute(ddl, [])
                .with_context(|| format!("migrate bridge_rooms add column {col_name}"))?;
        }
    }

    Ok(())
}

fn table_exists(conn: &Connection, table_name: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1",
        params![table_name],
        |row| row.get::<_, i64>(0),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

fn table_columns(conn: &Connection, table_name: &str) -> Vec<String> {
    let sql = format!("PRAGMA table_info({table_name})");
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return Vec::new();
    };
    let Ok(iter) = stmt.query_map([], |row| row.get::<_, String>(1)) else {
        return Vec::new();
    };
    iter.filter_map(std::result::Result::ok).collect()
}

fn bridge_rooms_has_workspace_columns(conn: &Connection) -> bool {
    table_columns(conn, "bridge_rooms")
        .iter()
        .any(|c| c == "workspace_did")
}

fn query_room_by_topic_lane(
    conn: &Connection,
    topic: &str,
    lane: &str,
) -> Result<Option<RoomRecord>> {
    if bridge_rooms_has_workspace_columns(conn) {
        let row = conn
            .query_row(
                "SELECT topic, lane, convo_id, owner_joined, owner_recapped,
                        last_bridged_ctl_msg_id, last_bridged_persona, created_at,
                        workspace_did, channel_space_uri, channel_rkey, category_rkey,
                        category_name, conversation_kind, binding_status, muted
                 FROM bridge_rooms
                 WHERE topic = ?1 AND lane = ?2",
                params![topic, lane],
                row_to_room_full,
            )
            .optional()?;
        Ok(row)
    } else {
        let row = conn
            .query_row(
                "SELECT topic, lane, convo_id, owner_joined, owner_recapped,
                        last_bridged_ctl_msg_id, last_bridged_persona, created_at
                 FROM bridge_rooms
                 WHERE topic = ?1 AND lane = ?2",
                params![topic, lane],
                row_to_room_legacy,
            )
            .optional()?;
        Ok(row)
    }
}

fn query_room_by_convo_id(conn: &Connection, convo_id: &str) -> Result<Option<RoomRecord>> {
    if bridge_rooms_has_workspace_columns(conn) {
        let row = conn
            .query_row(
                "SELECT topic, lane, convo_id, owner_joined, owner_recapped,
                        last_bridged_ctl_msg_id, last_bridged_persona, created_at,
                        workspace_did, channel_space_uri, channel_rkey, category_rkey,
                        category_name, conversation_kind, binding_status, muted
                 FROM bridge_rooms
                 WHERE convo_id = ?1",
                params![convo_id],
                row_to_room_full,
            )
            .optional()?;
        Ok(row)
    } else {
        let row = conn
            .query_row(
                "SELECT topic, lane, convo_id, owner_joined, owner_recapped,
                        last_bridged_ctl_msg_id, last_bridged_persona, created_at
                 FROM bridge_rooms
                 WHERE convo_id = ?1",
                params![convo_id],
                row_to_room_legacy,
            )
            .optional()?;
        Ok(row)
    }
}

fn row_to_room_legacy(row: &rusqlite::Row<'_>) -> rusqlite::Result<RoomRecord> {
    Ok(RoomRecord {
        topic: row.get(0)?,
        lane: row.get(1)?,
        convo_id: row.get(2)?,
        owner_joined: row.get::<_, i64>(3)? != 0,
        owner_recapped: row.get::<_, i64>(4)? != 0,
        last_bridged_ctl_msg_id: row.get(5)?,
        last_bridged_persona: row.get(6)?,
        created_at: row.get(7)?,
        workspace_did: None,
        channel_space_uri: None,
        channel_rkey: None,
        category_rkey: None,
        category_name: None,
        conversation_kind: default_conversation_kind(),
        binding_status: None,
        muted: false,
    })
}

fn row_to_room_full(row: &rusqlite::Row<'_>) -> rusqlite::Result<RoomRecord> {
    Ok(RoomRecord {
        topic: row.get(0)?,
        lane: row.get(1)?,
        convo_id: row.get(2)?,
        owner_joined: row.get::<_, i64>(3)? != 0,
        owner_recapped: row.get::<_, i64>(4)? != 0,
        last_bridged_ctl_msg_id: row.get(5)?,
        last_bridged_persona: row.get(6)?,
        created_at: row.get(7)?,
        workspace_did: row.get(8)?,
        channel_space_uri: row.get(9)?,
        channel_rkey: row.get(10)?,
        category_rkey: row.get(11)?,
        category_name: row.get(12)?,
        conversation_kind: row
            .get::<_, Option<String>>(13)?
            .unwrap_or_else(default_conversation_kind),
        binding_status: row.get(14)?,
        muted: row.get::<_, Option<i64>>(15)?.unwrap_or(0) != 0,
    })
}

fn row_to_outbox(row: &rusqlite::Row<'_>) -> rusqlite::Result<OutboxRow> {
    Ok(OutboxRow {
        id: row.get(0)?,
        ctl_msg_id: row.get(1)?,
        lane: row.get(2)?,
        topic: row.get(3)?,
        persona: row.get(4)?,
        text: row.get(5)?,
        outbox_msg_id: row.get(6)?,
        status: row.get(7)?,
        attempts: row.get(8)?,
        next_attempt_at: row.get(9)?,
        last_error: row.get(10)?,
        created_at: row.get(11)?,
    })
}

fn unix_now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn restrict_file_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn outbox_enqueue_is_uuidv4_and_idempotent_and_records_rotated_id() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bridge_state.db");
        let state = BridgeState::open(&db_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let first = state
            .enqueue_outbox(100, "summary", "coord", "wren", "[claude · ios] fixed")
            .unwrap();
        let parsed = Uuid::parse_str(&first.outbox_msg_id).unwrap();
        assert_eq!(parsed.get_version_num(), 4);

        let second = state
            .enqueue_outbox(100, "summary", "coord", "wren", "different text ignored")
            .unwrap();
        assert_eq!(first.id, second.id);
        assert_eq!(first.outbox_msg_id, second.outbox_msg_id);
        assert_eq!(state.outbox_pending_count().unwrap(), 1);

        let rotated = Uuid::new_v4().hyphenated().to_string();
        assert_ne!(rotated, first.outbox_msg_id);
        state
            .mark_outbox_sent(first.id, "convo-coord", &rotated)
            .unwrap();

        assert_eq!(state.outbox_pending_count().unwrap(), 0);
        assert!(state.is_mls_seen(&first.outbox_msg_id).unwrap());
        assert!(state.is_mls_seen(&rotated).unwrap());
        assert!(!state.is_ctl_origin_iphone(100).unwrap());
    }

    #[test]
    fn dedup_distinguishes_iphone_origin_from_mac_origin() {
        let dir = tempfile::tempdir().unwrap();
        let state = BridgeState::open(&dir.path().join("bridge_state.db")).unwrap();

        state
            .record_dedup(200, "ingress", "convo-1", "ios-msg-1", "mls_to_ctl")
            .unwrap();
        assert!(state.is_mls_seen("ios-msg-1").unwrap());
        assert!(state.is_ctl_origin_iphone(200).unwrap());
        assert!(!state.is_ctl_origin_iphone(201).unwrap());
    }

    #[test]
    fn rooms_cursor_error_tasks_and_recent_errors_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let state = BridgeState::open(&dir.path().join("bridge_state.db")).unwrap();

        assert_eq!(state.ctl_cursor().unwrap(), None);
        state.set_ctl_cursor(4242).unwrap();
        assert_eq!(state.ctl_cursor().unwrap(), Some(4242));

        let room = state
            .upsert_room("catbird-ios", "summary", "convo-ios", false)
            .unwrap();
        assert!(!room.owner_joined);
        assert!(!room.owner_recapped);

        assert!(state.mark_owner_joined("convo-ios").unwrap());
        assert!(!state.mark_owner_joined("convo-ios").unwrap());
        assert!(state.mark_owner_recapped("convo-ios").unwrap());
        assert!(!state.mark_owner_recapped("convo-ios").unwrap());

        state.set_last_bridged("convo-ios", 55, "wren").unwrap();
        let reloaded = state.room_by_convo_id("convo-ios").unwrap().unwrap();
        assert!(reloaded.owner_joined);
        assert!(reloaded.owner_recapped);
        assert_eq!(reloaded.last_bridged_ctl_msg_id, Some(55));
        assert_eq!(reloaded.last_bridged_persona.as_deref(), Some("wren"));

        assert_eq!(
            state
                .open_error_task("StaleCoordinates", "convo-ios")
                .unwrap(),
            None
        );
        state
            .set_error_task("StaleCoordinates", "convo-ios", 77)
            .unwrap();
        assert_eq!(
            state
                .open_error_task("StaleCoordinates", "convo-ios")
                .unwrap(),
            Some(77)
        );

        state
            .append_recent_error("corvid", "StaleCoordinates", "#coord", "epoch mismatch")
            .unwrap();
        let errs = state.recent_errors(5).unwrap();
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].persona, "corvid");
        assert_eq!(errs[0].error_class, "StaleCoordinates");
    }

    #[test]
    fn open_readonly_reads_wal_snapshots_while_writer_is_open() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bridge_state.db");
        let writer = BridgeState::open(&db_path).unwrap();

        writer
            .write_health_snapshot(&json!({
                "personas": [{"persona": "ctl", "ws_connected": true}]
            }))
            .unwrap();
        writer
            .upsert_room("coord", "summary", "convo-coord", true)
            .unwrap();
        writer
            .write_convo_snapshot(
                "convo-coord",
                "#coord",
                &json!({
                    "convo_id": "convo-coord",
                    "epoch": 7,
                    "owner_joined": true,
                    "last_seq": 19
                }),
            )
            .unwrap();

        let reader = BridgeState::open_readonly(&db_path).unwrap();
        let (health, ts) = reader.read_health_snapshot().unwrap().unwrap();
        assert!(ts > 0);
        assert_eq!(health["personas"][0]["persona"], "ctl");

        let by_hash = reader.read_convo_snapshot("#coord").unwrap().unwrap();
        let by_bare = reader.read_convo_snapshot("coord").unwrap().unwrap();
        let by_id = reader.read_convo_snapshot("convo-coord").unwrap().unwrap();
        assert_eq!(by_hash["epoch"], 7);
        assert_eq!(by_bare["last_seq"], 19);
        assert_eq!(by_id["owner_joined"], true);

        // Readonly handle must reject writes.
        assert!(reader.set_ctl_cursor(999).is_err());
    }

    #[test]
    fn workspace_binding_and_categories_roundtrip_and_readonly_legacy_compat() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bridge_state.db");

        // Simulate a legacy pre-W1-8 `bridge_rooms` schema without workspace columns.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE bridge_rooms (
                     topic TEXT NOT NULL,
                     lane TEXT NOT NULL,
                     convo_id TEXT NOT NULL UNIQUE,
                     owner_joined INTEGER NOT NULL DEFAULT 0,
                     owner_recapped INTEGER NOT NULL DEFAULT 0,
                     last_bridged_ctl_msg_id INTEGER,
                     last_bridged_persona TEXT,
                     created_at INTEGER NOT NULL,
                     PRIMARY KEY (topic, lane)
                 );
                 INSERT INTO bridge_rooms (topic, lane, convo_id, owner_joined, owner_recapped, created_at)
                 VALUES ('coord', 'summary', 'legacy-convo', 1, 1, 100);",
            )
            .unwrap();
        }
        // `open_readonly` MUST read legacy DB cleanly without running DDL!
        {
            let ro = BridgeState::open_readonly(&db_path).unwrap();
            let room = ro.room_by_convo_id("legacy-convo").unwrap().unwrap();
            assert_eq!(room.conversation_kind, "group");
            assert_eq!(room.workspace_did, None);
            assert!(ro
                .list_workspace_categories("did:plc:ws")
                .unwrap()
                .is_empty());
        }

        // Now open RW -> additive migration adds workspace columns & categories table.
        let rw = BridgeState::open(&db_path).unwrap();
        rw.upsert_workspace_category("did:plc:ws1", "Core", "cat-core", 100)
            .unwrap();
        rw.upsert_workspace_category("did:plc:ws1", "Streams", "cat-streams", 200)
            .unwrap();
        rw.upsert_workspace_category("did:plc:ws1", "Topics", "cat-topics", 300)
            .unwrap();
        assert_eq!(
            rw.workspace_category_rkey("did:plc:ws1", "core")
                .unwrap()
                .as_deref(),
            Some("cat-core")
        );
        assert_eq!(
            rw.list_workspace_categories("did:plc:ws1").unwrap().len(),
            3
        );

        rw.set_room_workspace_binding(
            "legacy-convo",
            &RoomWorkspaceBinding {
                workspace_did: "did:plc:ws1".into(),
                channel_space_uri: "at:space/did:plc:ws1/blue.catbird.chat.channels/default".into(),
                channel_rkey: "3lch1".into(),
                category_rkey: Some("cat-core".into()),
                category_name: Some("Core".into()),
                conversation_kind: "channel".into(),
                binding_status: "verified".into(),
                muted: false,
            },
        )
        .unwrap();

        let ro2 = BridgeState::open_readonly(&db_path).unwrap();
        let upgraded = ro2.room_by_convo_id("legacy-convo").unwrap().unwrap();
        assert_eq!(upgraded.workspace_did.as_deref(), Some("did:plc:ws1"));
        assert_eq!(
            upgraded.channel_space_uri.as_deref(),
            Some("at:space/did:plc:ws1/blue.catbird.chat.channels/default")
        );
        assert_eq!(upgraded.channel_rkey.as_deref(), Some("3lch1"));
        assert_eq!(upgraded.conversation_kind, "channel");
        assert_eq!(upgraded.binding_status.as_deref(), Some("verified"));
        assert!(!upgraded.muted);
    }
}
