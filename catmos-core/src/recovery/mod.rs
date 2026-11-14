//! Recovery state machine for catmos-cli (spec §8).
//!
//! This is the platform-layer implementation of the 7-state conversation
//! recovery machine described in `docs/MLS_CLIENT_PROTOCOL.md §8`. The legacy
//! fallback layer uses `MLSContext` directly while primary flows run through
//! `CatbirdMlsClient`.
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
