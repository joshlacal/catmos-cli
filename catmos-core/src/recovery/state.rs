//! `RecoveryState` — the spec §8.1 conversation recovery state machine.
//!
//! Persisted states are derived from boolean+payload columns on `conversations`
//! (see `catmos-core/src/storage/db.rs`); transient states (`Recovering`,
//! `GroupMissing`) live in-memory only.

use serde::{Deserialize, Serialize};

/// Why a conversation entered quarantine (Layer 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineReason {
    /// One peer produced 3 or more peer-bad failures (Signal C).
    PeerBadCommit,
    /// 2 or more distinct peers produced peer-bad failures within 60s.
    MultiPeerBadCommits,
    /// 3 or more distinct message IDs failed framing within 120s (Signal D).
    RepeatedFramingFailures,
}

impl QuarantineReason {
    pub fn tag(&self) -> &'static str {
        match self {
            QuarantineReason::PeerBadCommit => "peer_bad_commit",
            QuarantineReason::MultiPeerBadCommits => "multi_peer_bad_commits",
            QuarantineReason::RepeatedFramingFailures => "repeated_framing_failures",
        }
    }
}

/// Why a conversation exited quarantine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineExitReason {
    /// A healthy peer's commit merged successfully.
    PeerCommitSucceeded,
    /// Server pushed a groupResetEvent; transitioned to ResetPending.
    ServerReset,
    /// User explicitly tapped Reset conversation in the UI.
    UserConfirmedReset,
}

impl QuarantineExitReason {
    pub fn tag(&self) -> &'static str {
        match self {
            QuarantineExitReason::PeerCommitSucceeded => "peer_commit_succeeded",
            QuarantineExitReason::ServerReset => "server_reset",
            QuarantineExitReason::UserConfirmedReset => "user_confirmed_reset",
        }
    }
}

/// Persisted recovery flags loaded from the `conversations` row.
#[derive(Debug, Clone, Default)]
pub struct PersistedRecoveryFlags {
    pub needs_rejoin: bool,
    pub unrecoverable_local: bool,
    /// Set when the server has notified us via `GroupResetEvent` and we have
    /// not yet adopted the new group.
    pub reset: Option<ResetPendingPayload>,
    pub recovery_attempt_count: u32,
    pub last_rejoin_attempt_ms: Option<i64>,
    /// Set when the conversation has been quarantined. Survives restart.
    pub quarantine: Option<QuarantinePayload>,
}

/// Persisted quarantine payload — DB-backed so the TUI shows the banner on launch.
#[derive(Debug, Clone)]
pub struct QuarantinePayload {
    pub reason: QuarantineReason,
    pub since_ms: i64,
    pub suspected_dids: Vec<String>,
}

/// Server-initiated group-reset payload that survives restart (spec §8.2, §8.6).
#[derive(Debug, Clone)]
pub struct ResetPendingPayload {
    pub new_group_id: String,
    pub reset_generation: i64,
    pub notified_at_ms: i64,
}

/// Spec §8.1 conversation states + Layer 3 quarantine.
#[derive(Debug, Clone)]
pub enum RecoveryState {
    Healthy,
    GroupMissing,
    Recovering,
    NeedsRejoin,
    UnrecoverableLocal,
    ResetPending(ResetPendingPayload),
    Quarantined(QuarantinePayload),
}

impl RecoveryState {
    pub fn from_flags(flags: &PersistedRecoveryFlags) -> Self {
        if let Some(ref payload) = flags.reset {
            return RecoveryState::ResetPending(payload.clone());
        }
        if let Some(ref q) = flags.quarantine {
            return RecoveryState::Quarantined(q.clone());
        }
        if flags.unrecoverable_local {
            return RecoveryState::UnrecoverableLocal;
        }
        if flags.needs_rejoin {
            return RecoveryState::NeedsRejoin;
        }
        RecoveryState::Healthy
    }

    pub fn is_persisted(&self) -> bool {
        matches!(
            self,
            RecoveryState::NeedsRejoin
                | RecoveryState::UnrecoverableLocal
                | RecoveryState::ResetPending(_)
                | RecoveryState::Quarantined(_)
        )
    }

    pub fn is_quarantined(&self) -> bool {
        matches!(self, RecoveryState::Quarantined(_))
    }
}
