//! Recovery state machine for catmos-cli (spec §8).
//!
//! This is the platform-layer representation of conversation recovery and
//! quarantine flags persisted in `Database`, while all live protocol sync and
//! recovery run through unified `CatbirdMlsClient`.
//!
//! The shape mirrors:
//! - iOS: `MLSRecoveryManager` + `MLSConversationModel.persistedRecoveryState`
//! - Rust orchestrator: `RecoveryTracker`, `GroupInfo404Tracker`
//!
//! Constants come from [`constants`]; values match
//! `catbird-mls/src/orchestrator/constants.rs` exactly.

pub mod constants;
pub mod state;
pub mod tracker;

pub use state::{
    PersistedRecoveryFlags, QuarantineExitReason, QuarantinePayload, QuarantineReason,
    RecoveryState, ResetPendingPayload,
};
pub use tracker::{GroupInfo404Tracker, QuarantineDecision, RecoveryTracker};
