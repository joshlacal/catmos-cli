//! Persisted recovery and quarantine flag types for catmos-cli (spec §8).
//!
//! This is the platform-layer representation of conversation recovery and
//! quarantine flags persisted in `Database`, while all live protocol sync and
//! recovery run through unified `CatbirdMlsClient`.

pub mod state;

pub use state::{
    PersistedRecoveryFlags, QuarantineExitReason, QuarantinePayload, QuarantineReason,
    ResetPendingPayload,
};
