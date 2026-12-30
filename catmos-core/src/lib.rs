#![forbid(unsafe_code)]

pub mod auth;
pub mod chat;
pub mod error;
pub mod groups;
pub(crate) mod http_policy;
pub mod mls;
mod native_keyring;
pub mod qr;
pub mod qr_login;
pub mod recovery;
pub mod sanitize;
pub mod storage;
pub mod types;
pub mod unified_client;
pub use catbird_mls::MailboxReadStateRecord;
pub use unified_client::CliUnifiedMlsClient;
