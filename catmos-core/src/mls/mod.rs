//! Keyring-backed SQLCipher key helper and MLS constants for `catmos-cli`.
//!
//! All live MLS group state, epoch progression, recovery, and Partridge sync
//! execute inside `catbird_mls::client::CatbirdMlsClient` (`crate::unified_client`).

#[cfg(any(test, feature = "fixture-storage"))]
use sha2::{Digest, Sha256};
use tracing::info;

use crate::error::{CatmosError, Result};

pub const MLS_CIPHER_SUITE: &str = "MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519";
pub const DEFAULT_ATPROTO_PROXY_DID: &str = "did:web:chat.catbird.blue#atproto_mls";
pub const KEY_PACKAGE_TARGET: u64 = 25;
pub const KEY_PACKAGE_LOW_THRESHOLD: u64 = 10;

pub(crate) fn is_delivery_service_method(nsid: &str) -> bool {
    nsid.starts_with("blue.catbird.chat.") || nsid.starts_with("blue.catbird.partridge.")
}

pub(crate) async fn mint_delivery_service_token(
    http: &reqwest::Client,
    pds_url: &str,
    audience: &str,
    method: &str,
    access_token: &str,
) -> anyhow::Result<String> {
    #[derive(serde::Deserialize)]
    struct ServiceAuth {
        token: String,
    }

    let url = format!(
        "{}/xrpc/com.atproto.server.getServiceAuth",
        pds_url.trim_end_matches('/')
    );
    let response = http
        .get(url)
        .query(&[("aud", audience), ("lxm", method)])
        .bearer_auth(access_token)
        .send()
        .await?
        .error_for_status()?;
    let issued = response.json::<ServiceAuth>().await?.token;
    let token = issued.trim();
    anyhow::ensure!(
        !token.is_empty() && token != access_token.trim(),
        "issuer did not return a separate service token"
    );
    Ok(token.to_string())
}

pub fn atproto_proxy_header_value() -> String {
    std::env::var("ATPROTO_PROXY_HEADER")
        .or_else(|_| std::env::var("ATPROTO_PROXY_DID"))
        .unwrap_or_else(|_| DEFAULT_ATPROTO_PROXY_DID.to_string())
}

/// Get or create a 64-character hex encryption key for the local `catmos.db` SQLCipher store.
///
/// Fails closed when the OS keyring is unavailable. In test and `fixture-storage`
/// builds only, `CATMOS_TEST_KEYCHAIN_FALLBACK` selects a deterministic test key.
pub fn get_or_create_db_key(did: &str) -> Result<String> {
    #[cfg(any(test, feature = "fixture-storage"))]
    if std::env::var_os("CATMOS_TEST_KEYCHAIN_FALLBACK").is_some() {
        tracing::warn!("CATMOS_TEST_KEYCHAIN_FALLBACK active, using deterministic test DB key");
        return Ok(derive_key_from_did(did));
    }
    let service = "catmos-mls-db";
    let entry = crate::native_keyring::entry(service, did).map_err(|err| {
        CatmosError::Storage(format!(
            "System keychain entry failed for MLS DB key: {err}"
        ))
    })?;

    match entry.get_password() {
        Ok(existing) => {
            info!("Loaded MLS DB key from system keychain");
            Ok(existing)
        }
        Err(keyring::Error::NoEntry) => {
            let key = generate_random_hex_key();
            entry.set_password(&key).map_err(|err| {
                CatmosError::Storage(format!("Failed to store MLS DB key in keychain: {err}"))
            })?;
            info!("Generated and stored new MLS DB key in system keychain");
            Ok(key)
        }
        Err(err) => Err(CatmosError::Storage(format!(
            "System keychain unavailable for MLS DB key: {err}"
        ))),
    }
}

fn generate_random_hex_key() -> String {
    use rand::RngExt;
    let mut rng = rand::rng();
    let bytes: Vec<u8> = (0..32).map(|_| rng.random()).collect();
    hex::encode(bytes)
}

#[cfg(any(test, feature = "fixture-storage"))]
fn derive_key_from_did(did: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(did.as_bytes());
    hex::encode(hasher.finalize())
}

pub mod context {
    pub use super::get_or_create_db_key;
}
