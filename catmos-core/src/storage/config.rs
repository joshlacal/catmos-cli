use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static PROFILE: OnceLock<Option<String>> = OnceLock::new();

use super::private_fs;
use crate::error::{CatmosError, Result};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedAccountInfo {
    pub did: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    pub dir_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedAccountMeta {
    did: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handle: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub server: ServerConfig,
    pub ui: UiConfig,
    /// DID of the currently active account (e.g. "did:plc:abc123").
    #[serde(default)]
    pub default_account: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub nest_url: String,
    pub mls_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiConfig {
    pub sidebar_visible: bool,
    pub member_panel_visible: bool,
    pub timestamp_format: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server: ServerConfig {
                nest_url: "https://api.catbird.blue".into(),
                mls_url: "https://chat.catbird.blue".into(),
            },
            ui: UiConfig {
                sidebar_visible: true,
                member_panel_visible: false,
                timestamp_format: "%H:%M".into(),
            },
            default_account: None,
        }
    }
}

impl Config {
    /// Select a separate local device before opening any configuration or keys.
    /// Omitting the profile preserves existing storage and keychain names.
    pub fn initialize_profile(profile: Option<&str>) -> Result<()> {
        let profile = profile
            .map(validate_profile)
            .transpose()?
            .map(str::to_owned);
        if let Some(existing) = PROFILE.get() {
            return if existing == &profile {
                Ok(())
            } else {
                Err(CatmosError::Config(
                    "Cannot change profile after initialization".into(),
                ))
            };
        }
        PROFILE
            .set(profile)
            .map_err(|_| CatmosError::Config("Profile was initialized concurrently".into()))
    }

    fn profile() -> Option<&'static str> {
        PROFILE.get_or_init(|| None).as_deref()
    }

    /// Preserve default keychain services; profiles always use independent entries.
    pub fn keychain_service(base: &str) -> String {
        profile_keychain_service(base, Self::profile())
    }

    pub fn config_dir() -> Result<PathBuf> {
        let base = dirs::config_dir()
            .ok_or_else(|| CatmosError::Config("Cannot determine config directory".into()))?
            .join("catmos-cli");
        let dir = profile_directory(base, Self::profile());
        private_fs::ensure_private_dir(&dir)?;
        Ok(dir)
    }

    pub fn data_dir() -> Result<PathBuf> {
        let base = dirs::data_dir()
            .ok_or_else(|| CatmosError::Config("Cannot determine data directory".into()))?
            .join("catmos-cli");
        let dir = profile_directory(base, Self::profile());
        private_fs::ensure_private_dir(&dir)?;
        Ok(dir)
    }

    /// Refuse legacy profiles before commands can modify configuration, sessions or keys.
    pub fn prepare_native_profile() -> Result<()> {
        let root = native_storage_root_at(&Self::data_dir()?)?;
        std::fs::create_dir_all(root)?;
        Ok(())
    }

    /// Keep the SDK's artifact cleanup inside its own data directory.
    pub fn native_storage_root() -> Result<PathBuf> {
        native_storage_root_at(&Self::data_dir()?)
    }

    /// Compute the 16-hex-char directory key used under `{data_dir}/accounts/`.
    pub fn account_dir_hash(did: &str) -> String {
        let normalized = catbird_mls::client::normalize_account_did(did)
            .unwrap_or_else(|_| did.trim().to_string());
        let mut hasher = Sha256::new();
        hasher.update(normalized.as_bytes());
        let hash = hex::encode(hasher.finalize());
        hash[..16].to_string()
    }

    /// Per-account data directory, using SHA-256 hash prefix of DID for the directory name.
    pub fn account_data_dir(did: &str) -> Result<PathBuf> {
        Self::account_data_dir_at(&Self::data_dir()?, did)
    }

    /// Per-account data directory rooted at an explicit `data_dir`.
    pub fn account_data_dir_at(data_dir: &Path, did: &str) -> Result<PathBuf> {
        let hash_prefix = Self::account_dir_hash(did);
        let dir = data_dir.join("accounts").join(hash_prefix);
        private_fs::ensure_private_dir(&dir)?;
        Ok(dir)
    }

    /// Persist `{did, handle}` metadata inside `{data_dir}/accounts/{16-hex}/account.json` (`0o600` on Unix)
    /// so `catmos accounts` and `catmos switch <handle>` can resolve saved accounts without opening SQLCipher.
    pub fn save_account_metadata(did: &str, handle: Option<&str>) -> Result<()> {
        let data_dir = Self::data_dir()?;
        Self::save_account_metadata_at(&data_dir, did, handle)
    }

    pub fn canonicalize_did_input(raw: &str) -> Result<String> {
        let bare = raw.trim().split('#').next().unwrap_or("").trim();
        let mut parts = bare.splitn(3, ':');
        let (Some(scheme), Some(method), Some(rest)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(CatmosError::Config(format!("Invalid DID `{raw}`")));
        };
        let pre = format!(
            "{}:{}:{}",
            scheme.to_ascii_lowercase(),
            method.to_ascii_lowercase(),
            rest
        );
        catbird_mls::client::normalize_account_did(&pre)
            .map_err(|e| CatmosError::Config(format!("Invalid DID `{raw}`: {e}")))
    }

    pub fn save_account_metadata_at(
        data_dir: &Path,
        did: &str,
        handle: Option<&str>,
    ) -> Result<()> {
        let canonical_did = Self::canonicalize_did_input(did)?;
        let dir = Self::account_data_dir_at(data_dir, &canonical_did)?;
        let clean_handle = handle
            .map(|h| h.trim().trim_start_matches('@').trim().to_string())
            .filter(|h| !h.is_empty());
        let meta = PersistedAccountMeta {
            did: canonical_did,
            handle: clean_handle,
        };
        let path = dir.join("account.json");
        let json = serde_json::to_vec_pretty(&meta)
            .map_err(|e| CatmosError::Config(format!("Serialize account metadata: {e}")))?;
        private_fs::write_private_file_atomic(&path, &json)?;
        Ok(())
    }

    /// Enumerate saved accounts under `{data_dir}/accounts/*`.
    pub fn list_saved_accounts_at(
        data_dir: &Path,
        default_account: Option<&str>,
    ) -> Result<Vec<SavedAccountInfo>> {
        let accounts_dir = data_dir.join("accounts");
        if !accounts_dir.exists() {
            return Ok(Vec::new());
        }
        let normalized_default = default_account.and_then(|d| {
            catbird_mls::client::normalize_account_did(d)
                .ok()
                .or_else(|| Some(d.trim().to_string()).filter(|s| !s.is_empty()))
        });
        let default_hash = normalized_default.as_deref().map(Self::account_dir_hash);

        let mut out = Vec::new();
        for entry in std::fs::read_dir(&accounts_dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let dir_hash = entry.file_name().to_string_lossy().to_string();
            let meta_path = entry.path().join("account.json");
            if let Ok(raw) = std::fs::read(&meta_path) {
                if let Ok(parsed) = serde_json::from_slice::<PersistedAccountMeta>(&raw) {
                    out.push(SavedAccountInfo {
                        did: parsed.did,
                        handle: parsed.handle,
                        dir_hash,
                    });
                    continue;
                }
            }
            if let (Some(ref def_did), Some(ref def_hash)) = (&normalized_default, &default_hash) {
                if &dir_hash == def_hash {
                    out.push(SavedAccountInfo {
                        did: def_did.clone(),
                        handle: None,
                        dir_hash,
                    });
                    continue;
                }
            }
            out.push(SavedAccountInfo {
                did: format!("account:{dir_hash}"),
                handle: None,
                dir_hash,
            });
        }
        out.sort_by(|a, b| a.did.cmp(&b.did));
        Ok(out)
    }

    /// Resolve a `catmos switch <HANDLE_OR_DID>` argument to a canonical ATProto `did:...`.
    /// Checks DID syntax first, then saved local accounts by handle, then ATProto HTTP
    /// `com.atproto.identity.resolveHandle` across `resolver_base_urls`.
    pub async fn resolve_switch_target(
        input: &str,
        saved_accounts: &[SavedAccountInfo],
        resolver_base_urls: &[String],
    ) -> Result<String> {
        Self::resolve_switch_target_with_policy(
            input,
            saved_accounts,
            resolver_base_urls,
            crate::http_policy::default_allow_loopback(),
        )
        .await
    }

    pub(crate) async fn resolve_switch_target_with_policy(
        input: &str,
        saved_accounts: &[SavedAccountInfo],
        resolver_base_urls: &[String],
        allow_loopback: bool,
    ) -> Result<String> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(CatmosError::Config(
                "Account handle or DID cannot be empty".into(),
            ));
        }

        if trimmed.len() >= 4 && trimmed[..4].eq_ignore_ascii_case("did:") {
            return Self::canonicalize_did_input(trimmed);
        }

        let clean_handle = trimmed.trim_start_matches('@').trim();
        if clean_handle.is_empty() {
            return Err(CatmosError::Config(format!("Invalid handle `{trimmed}`")));
        }

        if let Some(found) = saved_accounts.iter().find(|acc| {
            acc.handle
                .as_deref()
                .is_some_and(|h| h.eq_ignore_ascii_case(clean_handle))
                && acc.did.starts_with("did:")
        }) {
            return catbird_mls::client::normalize_account_did(&found.did)
                .map_err(|e| CatmosError::Config(format!("Invalid saved DID: {e}")));
        }

        let http = crate::http_policy::build_http_client(
            crate::http_policy::HttpClientProfile::AuthControl,
        )?;

        let mut last_err: Option<String> = None;
        for base in resolver_base_urls {
            let trimmed_base = base.trim().trim_end_matches('/');
            if trimmed_base.is_empty() {
                continue;
            }
            let validated_base =
                match crate::http_policy::validate_endpoint_url(trimmed_base, allow_loopback) {
                    Ok(url) => url,
                    Err(err) => {
                        last_err = Some(format!("{trimmed_base}: {err}"));
                        continue;
                    }
                };
            let url = format!(
                "{}/xrpc/com.atproto.identity.resolveHandle",
                validated_base.as_str().trim_end_matches('/')
            );
            match http
                .get(&url)
                .query(&[("handle", clean_handle)])
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    match crate::http_policy::read_bounded_json::<serde_json::Value>(
                        resp,
                        crate::http_policy::ResponseSizeProfile::AuthControl,
                    )
                    .await
                    {
                        Ok(json) => {
                            if let Some(did) = json.get("did").and_then(|v| v.as_str()) {
                                return catbird_mls::client::normalize_account_did(did).map_err(
                                    |e| {
                                        CatmosError::Config(format!(
                                            "Resolver returned invalid DID `{did}`: {e}"
                                        ))
                                    },
                                );
                            }
                            last_err = Some(format!(
                                "{trimmed_base} returned malformed resolveHandle JSON"
                            ));
                        }
                        Err(crate::http_policy::BoundedReadError::TooLarge { limit }) => {
                            last_err = Some(format!(
                                "{trimmed_base} resolveHandle response exceeded {limit}-byte limit"
                            ));
                        }
                        Err(_) => {
                            last_err = Some(format!(
                                "{trimmed_base} returned malformed resolveHandle JSON"
                            ));
                        }
                    }
                }
                Ok(resp) => {
                    last_err = Some(format!(
                        "{trimmed_base} returned HTTP {}",
                        resp.status().as_u16()
                    ));
                }
                Err(err) => {
                    last_err = Some(format!("{trimmed_base}: {err}"));
                }
            }
        }

        Err(CatmosError::Config(format!(
            "Could not resolve handle `{clean_handle}` to a DID ({})",
            last_err.unwrap_or_else(|| "no resolver configured".into())
        )))
    }

    /// Load config from disk, falling back to defaults.
    pub fn load() -> Result<Self> {
        let path = Self::config_dir()?.join("config.toml");
        if path.exists() {
            let contents = std::fs::read_to_string(&path)?;
            toml::from_str(&contents).map_err(|e| CatmosError::Config(e.to_string()))
        } else {
            let config = Self::default();
            config.save()?;
            Ok(config)
        }
    }

    /// Persist config to disk.
    pub fn save(&self) -> Result<()> {
        let path = Self::config_dir()?.join("config.toml");
        let contents =
            toml::to_string_pretty(self).map_err(|e| CatmosError::Config(e.to_string()))?;
        std::fs::write(&path, contents)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{extract::Query, routing::get, Json, Router};
    use std::collections::HashMap;

    #[tokio::test]
    async fn saved_accounts_and_switch_target_resolve_handles_and_dids_cleanly() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let alice_did = "did:plc:alice1234567890abcdef";
        let bob_did = "did:plc:bob9876543210fedcba";

        Config::save_account_metadata_at(tmp.path(), alice_did, Some("@alice.bsky.social"))
            .expect("save alice metadata");
        let saved = Config::list_saved_accounts_at(tmp.path(), Some(alice_did))
            .expect("list saved accounts");
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].did, alice_did);
        assert_eq!(saved[0].handle.as_deref(), Some("alice.bsky.social"));

        // 1. Saved handle resolves offline without network calls (with or without leading '@').
        let resolved_saved = Config::resolve_switch_target("@Alice.Bsky.Social", &saved, &[])
            .await
            .expect("resolve saved handle");
        assert_eq!(resolved_saved, alice_did);

        // 2. DID input normalizes directly without network calls.
        let resolved_did = Config::resolve_switch_target("DID:WEB:Example.COM#dev-1", &saved, &[])
            .await
            .expect("resolve did:web");
        assert_eq!(resolved_did, "did:web:example.com");

        // 3. Unsaved handle resolves via com.atproto.identity.resolveHandle HTTP endpoint.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("local addr");
        let app = Router::new().route(
            "/xrpc/com.atproto.identity.resolveHandle",
            get(
                move |Query(params): Query<HashMap<String, String>>| async move {
                    if params.get("handle").map(String::as_str) == Some("bob.example") {
                        Json(serde_json::json!({ "did": bob_did }))
                    } else {
                        Json(serde_json::json!({}))
                    }
                },
            ),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let resolved_http =
            Config::resolve_switch_target("@bob.example", &saved, &[format!("http://{addr}")])
                .await
                .expect("resolve via HTTP");
        assert_eq!(resolved_http, bob_did);
    }

    #[cfg(unix)]
    #[test]
    fn save_account_metadata_at_sets_private_modes_and_rejects_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let tmp = tempfile::tempdir().expect("tempdir");
        let did = "did:plc:alice1234567890abcdef";
        Config::save_account_metadata_at(tmp.path(), did, Some("alice.example"))
            .expect("save account metadata");

        let dir = tmp
            .path()
            .join("accounts")
            .join(Config::account_dir_hash(did));
        let path = dir.join("account.json");
        assert_eq!(
            std::fs::symlink_metadata(&dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::symlink_metadata(&path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Replace account.json with a symlink and confirm save rejects it without touching target.
        let outside = tmp.path().join("outside.json");
        std::fs::write(&outside, b"keep-me").unwrap();
        std::fs::remove_file(&path).unwrap();
        symlink(&outside, &path).unwrap();

        assert!(Config::save_account_metadata_at(tmp.path(), did, Some("alice.example")).is_err());
        assert_eq!(std::fs::read(&outside).unwrap(), b"keep-me");
    }
}

fn native_storage_root_at(data_dir: &Path) -> Result<PathBuf> {
    let native = data_dir.join("native-chat");
    let reject = || {
        CatmosError::Config(
        "This profile contains existing CLI account or MLS storage. Open it with the legacy CLI. For native chat, choose a fresh --profile name and sign in as a separate device.".into()
    )
    };
    for old in ["mls", "mls-opt-in", "catbird-mls", "credentials"] {
        if data_dir.join(old).try_exists()? {
            return Err(reject());
        }
    }
    let accounts = data_dir.join("accounts");
    if accounts.try_exists()? {
        for entry in std::fs::read_dir(accounts)? {
            let account = entry?.path();
            if !account.is_dir() {
                continue;
            }
            // Legacy login can save a session before MLS is initialized. Native
            // releases wrote account.json after login, even before opting in.
            if account.join("orchestrator.db").try_exists()?
                || (account.join("catmos.db").try_exists()?
                    && !native.try_exists()?
                    && !account.join("account.json").try_exists()?)
            {
                return Err(reject());
            }
        }
    }
    Ok(native)
}
fn validate_profile(profile: &str) -> Result<&str> {
    if profile.is_empty()
        || profile.len() > 64
        || !profile
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(CatmosError::Config(
            "Profile must contain 1-64 ASCII letters, numbers, hyphens, or underscores".into(),
        ));
    }
    Ok(profile)
}

fn profile_directory(base: PathBuf, profile: Option<&str>) -> PathBuf {
    match profile {
        Some(profile) => base.join("profiles").join(profile),
        None => base,
    }
}

fn profile_keychain_service(base: &str, profile: Option<&str>) -> String {
    match profile {
        Some(profile) => format!("{base}.profile.{profile}"),
        None => base.to_owned(),
    }
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    #[test]
    fn native_root_preserves_legacy_files_and_isolates_a_fresh_profile() {
        let tmp = tempfile::tempdir().unwrap();
        let original = tmp.path().join("mls");
        std::fs::create_dir(&original).unwrap();
        let existing = original.join("mls-v1.sqlite");
        std::fs::write(&existing, b"legacy state").unwrap();
        assert!(native_storage_root_at(tmp.path()).is_err());
        let fresh = profile_directory(tmp.path().to_path_buf(), Some("replacement"));
        assert_eq!(
            native_storage_root_at(&fresh).unwrap(),
            fresh.join("native-chat")
        );
        assert_eq!(std::fs::read(existing).unwrap(), b"legacy state");
    }

    #[test]
    fn login_only_legacy_account_is_protected_and_known_native_account_reopens() {
        let root = tempfile::tempdir().unwrap();
        let account = root.path().join("accounts").join("0123456789abcdef");
        std::fs::create_dir_all(&account).unwrap();
        std::fs::write(account.join("catmos.db"), b"saved account").unwrap();
        assert!(native_storage_root_at(root.path()).is_err());
        assert!(!root.path().join("native-chat").exists());

        std::fs::write(account.join("account.json"), b"{}").unwrap();
        let native = native_storage_root_at(root.path()).unwrap();
        std::fs::create_dir(native).unwrap();
        std::fs::write(account.join("orchestrator.db"), b"legacy history").unwrap();
        assert!(native_storage_root_at(root.path()).is_err());
    }

    #[test]
    fn profile_names_cannot_escape_their_storage_directory() {
        for name in ["", ".", "..", "../device", "a/b", "a\\b", "a b", "é"] {
            assert!(validate_profile(name).is_err(), "accepted {name:?}");
        }
        assert!(validate_profile(&"a".repeat(65)).is_err());
        assert!(validate_profile("mlsv2-alice_phone-2").is_ok());
    }

    #[test]
    fn default_storage_and_credentials_keep_compatibility() {
        let base = PathBuf::from("/tmp/catmos-cli");
        assert_eq!(profile_directory(base.clone(), None), base);
        assert_eq!(
            profile_keychain_service("blue.catbird.catmos", None),
            "blue.catbird.catmos"
        );
    }

    #[test]
    fn same_account_on_two_profiles_has_independent_files_and_keychain_services() {
        let base = PathBuf::from("/tmp/catmos-cli");
        let first = profile_directory(base.clone(), Some("device-a"));
        let second = profile_directory(base, Some("device-b"));
        assert_ne!(first, second);
        assert_eq!(first, PathBuf::from("/tmp/catmos-cli/profiles/device-a"));
        for service in ["blue.catbird.catmos", "catmos-mls-db", "catmos-mls-didhash"] {
            assert_ne!(profile_keychain_service(service, Some("device-a")), service);
            assert_ne!(
                profile_keychain_service(service, Some("device-a")),
                profile_keychain_service(service, Some("device-b"))
            );
        }
    }

    #[tokio::test]
    async fn resolve_switch_target_enforces_https_redirects_and_bounded_json() {
        use axum::http::StatusCode;
        use axum::routing::get;
        use axum::{Json, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::net::TcpListener;

        let sink_hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&sink_hits);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route(
                "/xrpc/com.atproto.identity.resolveHandle",
                get(
                    |axum::extract::Query(q): axum::extract::Query<
                        std::collections::HashMap<String, String>,
                    >| async move {
                        match q.get("handle").map(String::as_str) {
                            Some("redirect.test") => (
                                StatusCode::FOUND,
                                [("location", "/sink")],
                                Json(serde_json::json!({"did": "did:plc:redirect"})),
                            ),
                            Some("oversized.test") => (
                                StatusCode::OK,
                                [("location", "")],
                                Json(serde_json::json!({
                                    "did": "did:plc:z72i7hdynmk6r22z27h6tvur",
                                    "pad": "x".repeat(20 * 1024),
                                })),
                            ),
                            _ => (
                                StatusCode::OK,
                                [("location", "")],
                                Json(
                                    serde_json::json!({"did": "did:plc:z72i7hdynmk6r22z27h6tvur"}),
                                ),
                            ),
                        }
                    },
                ),
            )
            .route(
                "/sink",
                get(move || {
                    let counter = Arc::clone(&counter);
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        Json(serde_json::json!({"did": "did:plc:stolen"}))
                    }
                }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let base = format!("http://{addr}");

        // Rejects non-HTTPS remote resolver.
        let remote_err = Config::resolve_switch_target_with_policy(
            "alice.test",
            &[],
            &["http://resolver.example".to_string()],
            true,
        )
        .await
        .unwrap_err();
        assert!(remote_err.to_string().contains("https://"), "{remote_err}");

        // Rejects loopback when allow_loopback=false.
        assert!(Config::resolve_switch_target_with_policy(
            "alice.test",
            &[],
            std::slice::from_ref(&base),
            false,
        )
        .await
        .is_err());

        // Rejects redirect without hitting sink.
        let redir_err = Config::resolve_switch_target_with_policy(
            "redirect.test",
            &[],
            std::slice::from_ref(&base),
            true,
        )
        .await
        .unwrap_err();
        assert!(redir_err.to_string().contains("HTTP 302"), "{redir_err}");
        assert_eq!(sink_hits.load(Ordering::SeqCst), 0);

        // Rejects oversized JSON (> 16 KiB).
        let size_err = Config::resolve_switch_target_with_policy(
            "oversized.test",
            &[],
            std::slice::from_ref(&base),
            true,
        )
        .await
        .unwrap_err();
        assert!(size_err.to_string().contains("limit"), "{size_err}");

        // Succeeds on valid loopback resolver.
        let did = Config::resolve_switch_target_with_policy(
            "alice.test",
            &[],
            std::slice::from_ref(&base),
            true,
        )
        .await
        .unwrap();
        assert_eq!(did, "did:plc:z72i7hdynmk6r22z27h6tvur");

        server.abort();
    }
}
