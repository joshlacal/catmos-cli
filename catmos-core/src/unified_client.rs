//! Unified `CatbirdMlsClient` + Partridge Spaces adapter for `catmos-cli` (`Spec §6.3`, `G2`, `D4`, `I8`, `I15`, `I16`, `ctl #2`).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
pub use catbird_mls::client::qr_rendezvous;
pub use catbird_mls::client::witness::WitnessCrossCheckReport;
use catbird_mls::client::{
    account_db_path, account_did_hash_hex, normalize_account_did, CatbirdMlsClient,
    CatbirdMlsClientConfig, EnrollmentReceipt, LabyrinthBackupStatus, LabyrinthRevocationOutcome,
    OtcPairingCompletion, OtcPairingOffer, PlatformChangeObserver, PlatformHttpHeader,
    PlatformHttpRequest, PlatformHttpResponse, PlatformKeyStore, PlatformTransport,
};
pub use catbird_mls::client::{
    CreateInviteLinkInput, DeviceRevocationReport, InviteLinkInfo, InviteLinkModeDto,
    LeaveConversationOutcome, MailboxReadStateRecord, OtcInitiatedPairing, OtcInitiatedSession,
    OtcPairingPollOutcome, PeerRepinProposalInfo, PendingOtcSessionInfo, PlatformChangeEvent,
    RedeemInviteLinkOutcomeDto, RedeemInviteLinkResult, RegisteredDeviceInfo,
    UploadedConversationAttachment,
};
use catbird_mls::MLSError;
use rand::Rng as _;

const CLI_KEYRING_SERVICE: &str = "blue.catbird.catmos-cli.clean-slate";

enum CliKeyStoreBackend {
    OsKeyring,
    #[cfg(any(test, feature = "fixture-storage"))]
    InMemory(Mutex<HashMap<String, Vec<u8>>>),
    #[cfg(test)]
    SimulatedUnavailable(String),
}

pub struct CliPlatformKeyStore {
    backend: CliKeyStoreBackend,
    dpop: Mutex<HashMap<String, (String, i64)>>,
}

impl CliPlatformKeyStore {
    /// Production OS-keyring-backed store. Fails closed (`Err(MLSError::Internal)`)
    /// whenever the platform keyring is locked or unavailable — never falls back
    /// to an in-memory map (`B9`).
    pub fn new_os_keyring() -> Self {
        Self {
            backend: CliKeyStoreBackend::OsKeyring,
            dpop: Mutex::new(HashMap::new()),
        }
    }

    #[cfg(any(test, feature = "fixture-storage"))]
    pub fn new_in_memory() -> Self {
        Self {
            backend: CliKeyStoreBackend::InMemory(Mutex::new(HashMap::new())),
            dpop: Mutex::new(HashMap::new()),
        }
    }

    #[cfg(test)]
    pub fn new_simulated_unavailable(reason: impl Into<String>) -> Self {
        Self {
            backend: CliKeyStoreBackend::SimulatedUnavailable(reason.into()),
            dpop: Mutex::new(HashMap::new()),
        }
    }

    fn read_secret(&self, label: &str) -> Result<Option<Vec<u8>>, MLSError> {
        match &self.backend {
            CliKeyStoreBackend::OsKeyring => {
                let entry =
                    crate::native_keyring::entry(CLI_KEYRING_SERVICE, label).map_err(|e| {
                        MLSError::Internal(format!(
                            "OS keyring unavailable for `{label}` (fail-closed): {e}"
                        ))
                    })?;
                match entry.get_password() {
                    Ok(b64) => {
                        let bytes = BASE64_STANDARD.decode(b64.trim()).map_err(|e| {
                            MLSError::Internal(format!("decode keyring `{label}`: {e}"))
                        })?;
                        Ok(Some(bytes))
                    }
                    Err(keyring::Error::NoEntry) => Ok(None),
                    Err(e) => Err(MLSError::Internal(format!(
                        "OS keyring read failed for `{label}` (fail-closed): {e}"
                    ))),
                }
            }
            #[cfg(any(test, feature = "fixture-storage"))]
            CliKeyStoreBackend::InMemory(memory) => {
                let guard = memory
                    .lock()
                    .map_err(|_| MLSError::Internal("keystore mutex poisoned".to_string()))?;
                Ok(guard.get(label).cloned())
            }
            #[cfg(test)]
            CliKeyStoreBackend::SimulatedUnavailable(reason) => Err(MLSError::Internal(format!(
                "OS keyring read failed for `{label}` (fail-closed): {reason}"
            ))),
        }
    }

    fn write_secret(&self, label: &str, bytes: &[u8]) -> Result<(), MLSError> {
        match &self.backend {
            CliKeyStoreBackend::OsKeyring => {
                let entry =
                    crate::native_keyring::entry(CLI_KEYRING_SERVICE, label).map_err(|e| {
                        MLSError::Internal(format!(
                            "OS keyring unavailable for `{label}` (fail-closed): {e}"
                        ))
                    })?;
                let encoded = BASE64_STANDARD.encode(bytes);
                entry.set_password(&encoded).map_err(|e| {
                    MLSError::Internal(format!(
                        "OS keyring write failed for `{label}` (fail-closed): {e}"
                    ))
                })
            }
            #[cfg(any(test, feature = "fixture-storage"))]
            CliKeyStoreBackend::InMemory(memory) => {
                let mut guard = memory
                    .lock()
                    .map_err(|_| MLSError::Internal("keystore mutex poisoned".to_string()))?;
                guard.insert(label.to_string(), bytes.to_vec());
                Ok(())
            }
            #[cfg(test)]
            CliKeyStoreBackend::SimulatedUnavailable(reason) => Err(MLSError::Internal(format!(
                "OS keyring write failed for `{label}` (fail-closed): {reason}"
            ))),
        }
    }

    fn delete_secret(&self, label: &str) -> Result<(), MLSError> {
        match &self.backend {
            CliKeyStoreBackend::OsKeyring => {
                let entry =
                    crate::native_keyring::entry(CLI_KEYRING_SERVICE, label).map_err(|e| {
                        MLSError::Internal(format!(
                            "OS keyring unavailable for `{label}` (fail-closed): {e}"
                        ))
                    })?;
                match entry.delete_credential() {
                    Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                    Err(e) => Err(MLSError::Internal(format!(
                        "OS keyring delete failed for `{label}` (fail-closed): {e}"
                    ))),
                }
            }
            #[cfg(any(test, feature = "fixture-storage"))]
            CliKeyStoreBackend::InMemory(memory) => {
                let mut guard = memory
                    .lock()
                    .map_err(|_| MLSError::Internal("keystore mutex poisoned".to_string()))?;
                guard.remove(label);
                Ok(())
            }
            #[cfg(test)]
            CliKeyStoreBackend::SimulatedUnavailable(reason) => Err(MLSError::Internal(format!(
                "OS keyring delete failed for `{label}` (fail-closed): {reason}"
            ))),
        }
    }
}

impl PlatformKeyStore for CliPlatformKeyStore {
    fn load_or_create_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
        let label = format!("db-key:{account_did_hash}");
        if let Some(existing) = self.read_secret(&label)? {
            if existing.len() == 32 {
                return Ok(existing);
            }
        }
        let mut fresh = vec![0u8; 32];
        rand::rng().fill_bytes(&mut fresh);
        self.write_secret(&label, &fresh)?;
        Ok(fresh)
    }

    fn load_signature_keypair(&self, key_id: String) -> Result<Option<Vec<u8>>, MLSError> {
        self.read_secret(&format!("sig:{key_id}"))
    }

    fn store_signature_keypair(
        &self,
        key_id: String,
        keypair_bytes: Vec<u8>,
    ) -> Result<(), MLSError> {
        self.write_secret(&format!("sig:{key_id}"), &keypair_bytes)
    }

    fn delete_account_keys(&self, account_did_hash: String) -> Result<(), MLSError> {
        self.delete_secret(&format!("db-key:{account_did_hash}"))?;
        self.delete_secret(&format!("sig:mls-signer:{account_did_hash}"))?;
        if let Ok(mut guard) = self.dpop.lock() {
            guard.remove(&account_did_hash);
        }
        Ok(())
    }

    fn load_cached_chat_dpop_token(
        &self,
        account_did_hash: String,
    ) -> Result<Option<String>, MLSError> {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let guard = self
            .dpop
            .lock()
            .map_err(|_| MLSError::Internal("dpop mutex poisoned".to_string()))?;
        Ok(guard.get(&account_did_hash).and_then(|(tok, exp)| {
            if *exp > now_ms {
                Some(tok.clone())
            } else {
                None
            }
        }))
    }

    fn store_cached_chat_dpop_token(
        &self,
        account_did_hash: String,
        token: String,
        expires_at_ms: i64,
    ) -> Result<(), MLSError> {
        let mut guard = self
            .dpop
            .lock()
            .map_err(|_| MLSError::Internal("dpop mutex poisoned".to_string()))?;
        guard.insert(account_did_hash, (token, expires_at_ms));
        Ok(())
    }
}

#[cfg(test)]
type SpaceRecordKey = (String, String, String);

fn origin_key(url_str: &str) -> Option<(String, String, Option<u16>)> {
    let parsed = reqwest::Url::parse(url_str).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    Some((
        parsed.scheme().to_ascii_lowercase(),
        host,
        parsed.port_or_known_default(),
    ))
}

fn extract_xrpc_nsid(url_str: &str) -> Option<String> {
    let path_part = url_str.split('?').next().unwrap_or(url_str);
    let (_, nsid) = path_part.rsplit_once("/xrpc/")?;
    let trimmed = nsid.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(test)]
fn mock_inventory_session_id() -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x11_u8; 32])
}

#[cfg(test)]
pub(crate) fn mock_snapshot_event_cursor() -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x22_u8; 32])
}

#[cfg(test)]
struct MockDsState {
    spaces: std::collections::BTreeMap<SpaceRecordKey, serde_json::Value>,
    space_blobs: std::collections::BTreeMap<(String, String), Vec<u8>>,
    pds_records: std::collections::BTreeMap<(String, String, String), serde_json::Value>,
    conversations: std::collections::BTreeMap<String, serde_json::Value>,
    device_keys: std::collections::BTreeMap<(String, String), Vec<u8>>,
    enrolled_devices: std::collections::BTreeMap<(String, String), serde_json::Value>,
    entries: std::collections::BTreeMap<String, Vec<serde_json::Value>>,
    send_counters: std::collections::BTreeMap<(String, String, String, u64, u64), u64>,
    omit_next_control_receipt: bool,
    enrollment_requires_approval: bool,
    fail_approve_device: bool,
    approve_device_calls: Vec<String>,
    reject_diagnostic_reads: bool,
    receipt_sk: p256::ecdsa::SigningKey,
}

#[cfg(test)]
impl MockDsState {
    fn new() -> Self {
        let receipt_sk = p256::ecdsa::SigningKey::from_bytes((&[0x42u8; 32]).into())
            .expect("deterministic mock P-256 receipt signing key");
        Self {
            spaces: std::collections::BTreeMap::new(),
            space_blobs: std::collections::BTreeMap::new(),
            pds_records: std::collections::BTreeMap::new(),
            device_keys: std::collections::BTreeMap::new(),
            enrolled_devices: std::collections::BTreeMap::new(),
            entries: std::collections::BTreeMap::new(),
            send_counters: std::collections::BTreeMap::new(),
            omit_next_control_receipt: false,
            enrollment_requires_approval: false,
            fail_approve_device: false,
            approve_device_calls: Vec::new(),
            reject_diagnostic_reads: false,
            conversations: std::collections::BTreeMap::new(),
            receipt_sk,
        }
    }
}

#[derive(Clone)]
enum PlatformAuth {
    Bearer(String),
    Cab {
        auth: Arc<crate::auth::cab::CabAuth>,
        did: String,
    },
}

pub struct CliPlatformTransport {
    http: reqwest::Client,
    auth: RwLock<Option<PlatformAuth>>,
    pds_endpoint: RwLock<String>,
    home_ds_endpoint: RwLock<String>,
    home_ds_did: RwLock<String>,
    allow_loopback: RwLock<bool>,
    max_response_bytes: usize,
    #[cfg(test)]
    offline_spaces_probe_override: Option<bool>,
    #[cfg(test)]
    mock_space_store: Option<Mutex<MockDsState>>,
    #[cfg(test)]
    offline_archive_for_test: bool,
}

#[cfg(test)]
fn decode_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=')?;
        if k == key {
            return Some(percent_decode_str(v));
        }
    }
    None
}

#[cfg(test)]
fn percent_decode_str(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
fn decode_mock_json_bytes(val: &serde_json::Value) -> Option<Vec<u8>> {
    if let Some(s) = val.get("$bytes").and_then(|v| v.as_str()) {
        return BASE64_STANDARD.decode(s).ok();
    }
    if let Some(s) = val.as_str() {
        return BASE64_STANDARD.decode(s).ok();
    }
    None
}

#[cfg(test)]
fn mock_control_sequencer_receipt(
    state: &MockDsState,
    ds_did: &str,
    entry: &serde_json::Value,
    coordinate: &serde_json::Value,
) -> serde_json::Value {
    let signed_request = &entry["signedRequest"];
    let body = &signed_request["body"];
    let actor_did = body["actorDid"].as_str().expect("control actor DID");
    let actor_device_id = body["actorDeviceId"]
        .as_str()
        .expect("control actor device");
    let kind = catbird_mls::client::chat_wire::signed_entry_kind(entry)
        .expect("known control mutation kind");
    let public_key = state
        .device_keys
        .get(&(actor_did.to_string(), actor_device_id.to_string()))
        .expect("enrolled control actor key");
    let (_, request_digest) =
        catbird_mls::client::chat_wire::verify_signed_mutation_body_and_digest(
            signed_request,
            kind,
            public_key,
        )
        .expect("valid control mutation");
    let conversation_id = entry["conversationId"]
        .as_str()
        .expect("control conversation");
    let entry_id = entry["entryId"].as_str().expect("control entry ID");
    let seq = entry["seq"].as_u64().expect("control seq");
    let generation = coordinate["generation"]
        .as_u64()
        .expect("control generation");
    let group_id = catbird_mls::client::chat_wire::json_bytes(&coordinate["groupId"])
        .expect("control group ID");
    let epoch = coordinate["epoch"].as_u64().expect("control epoch");
    let issued_at_ms = chrono::DateTime::parse_from_rfc3339(
        entry["receivedAt"].as_str().expect("control receivedAt"),
    )
    .expect("control timestamp")
    .timestamp_millis();
    let payload = labyrinth_protocol::receipt::SequencerReceiptPayload {
        sequencer_did: ds_did.to_string(),
        conversation_id: conversation_id.to_string(),
        group_id,
        epoch,
        sender_device_did_url: format!("{actor_did}#{actor_device_id}"),
        entry_id: entry_id.to_string(),
        archive_commitment: request_digest,
        seq,
        issued_at_ms,
    };
    let signed = labyrinth_protocol::receipt::sign_sequencer_receipt(
        &state.receipt_sk,
        &format!("{ds_did}#mls-receipt-1"),
        &payload,
    )
    .expect("sign control receipt");
    serde_json::json!({
        "kid": signed.key_id,
        "sequencerDid": signed.payload.sequencer_did,
        "conversationId": signed.payload.conversation_id,
        "generation": generation,
        "groupId": { "$bytes": BASE64_STANDARD.encode(&signed.payload.group_id) },
        "epoch": signed.payload.epoch,
        "seq": signed.payload.seq,
        "entryId": signed.payload.entry_id,
        "senderDid": actor_did,
        "senderDeviceId": actor_device_id,
        "archiveCommitment": { "$bytes": BASE64_STANDARD.encode(signed.payload.archive_commitment) },
        "issuedAtMs": signed.payload.issued_at_ms,
        "signature": { "$bytes": BASE64_STANDARD.encode(signed.signature) },
    })
}
impl CliPlatformTransport {
    pub fn try_new() -> crate::error::Result<Self> {
        let http = crate::http_policy::build_http_client(
            crate::http_policy::HttpClientProfile::UnifiedTransport,
        )?;
        Ok(Self {
            http,
            auth: RwLock::new(None),
            pds_endpoint: RwLock::new("https://swan.place".to_string()),
            home_ds_endpoint: RwLock::new("https://chat.catbird.blue".to_string()),
            home_ds_did: RwLock::new("did:web:chat.catbird.blue".to_string()),
            allow_loopback: RwLock::new(crate::http_policy::default_allow_loopback()),
            max_response_bytes: crate::http_policy::ResponseSizeProfile::UnifiedTransport
                .max_bytes(),
            #[cfg(test)]
            offline_spaces_probe_override: None,
            #[cfg(test)]
            mock_space_store: None,
            #[cfg(test)]
            offline_archive_for_test: false,
        })
    }

    pub fn new() -> Self {
        Self::try_new().expect("failed to construct hardened HTTP client")
    }

    pub fn set_allow_loopback(&self, allow: bool) {
        if let Ok(mut g) = self.allow_loopback.write() {
            *g = allow;
        }
    }

    #[cfg(test)]
    pub(crate) fn set_max_response_bytes(&mut self, max_bytes: usize) {
        self.max_response_bytes = max_bytes;
    }

    #[cfg(test)]
    pub(crate) fn new_mock(supports_spaces: bool, offline_archive_for_test: bool) -> Self {
        let mut transport = Self::new();
        transport.offline_spaces_probe_override = Some(supports_spaces);
        transport.mock_space_store = Some(Mutex::new(MockDsState::new()));
        transport.offline_archive_for_test = offline_archive_for_test;
        transport
    }

    #[cfg(test)]
    pub(crate) fn set_mock_enrollment_requires_approval(&self, required: bool) {
        self.mock_space_store
            .as_ref()
            .expect("mock state")
            .lock()
            .expect("mock state lock")
            .enrollment_requires_approval = required;
    }

    #[cfg(test)]
    pub(crate) fn set_mock_fail_approve_device(&self, fail: bool) {
        self.mock_space_store
            .as_ref()
            .expect("mock state")
            .lock()
            .expect("mock state lock")
            .fail_approve_device = fail;
    }

    #[cfg(test)]
    pub(crate) fn mock_approve_device_calls(&self) -> Vec<String> {
        self.mock_space_store
            .as_ref()
            .expect("mock state")
            .lock()
            .expect("mock state lock")
            .approve_device_calls
            .clone()
    }

    #[cfg(test)]
    fn append_unverified_entry(&self, conversation_id: &str) {
        let mut state = self
            .mock_space_store
            .as_ref()
            .expect("mock state")
            .lock()
            .expect("mock state lock");
        let seq = state
            .entries
            .get(conversation_id)
            .map(Vec::len)
            .unwrap_or(0) as u64
            + 1;
        state
            .entries
            .entry(conversation_id.to_string())
            .or_default()
            .push(serde_json::json!({
                "$type": "blue.catbird.chat.defs#applicationEntry",
                "entryId": uuid::Uuid::new_v4().to_string(),
                "conversationId": conversation_id,
                "seq": seq,
                "signedRequest": {},
                "receivedAt": "2026-11-11T00:00:00.000Z"
            }));
    }

    pub fn configure_endpoints(
        &self,
        pds_endpoint: &str,
        home_ds_endpoint: &str,
        home_ds_did: &str,
    ) {
        if let Ok(mut g) = self.pds_endpoint.write() {
            *g = pds_endpoint.trim_end_matches('/').to_string();
        }
        if let Ok(mut g) = self.home_ds_endpoint.write() {
            *g = home_ds_endpoint.trim_end_matches('/').to_string();
        }
        if let Ok(mut g) = self.home_ds_did.write() {
            *g = home_ds_did
                .split('#')
                .next()
                .unwrap_or(home_ds_did)
                .to_string();
        }
    }

    pub(crate) fn set_cab_auth(&self, auth: Arc<crate::auth::cab::CabAuth>, did: String) {
        if let Ok(mut guard) = self.auth.write() {
            *guard = Some(PlatformAuth::Cab { auth, did });
        }
    }

    pub fn set_bearer_token(&self, token: Option<String>) {
        if let Ok(mut guard) = self.auth.write() {
            *guard = token.map(PlatformAuth::Bearer);
        }
    }

    #[cfg(test)]
    fn omit_next_control_receipt(&self) {
        if let Some(store) = &self.mock_space_store {
            store
                .lock()
                .expect("mock DS lock")
                .omit_next_control_receipt = true;
        }
    }
    #[cfg(test)]
    fn execute_mock_http(
        &self,
        supports_spaces: bool,
        store_mutex: &Mutex<MockDsState>,
        request: PlatformHttpRequest,
    ) -> Result<PlatformHttpResponse, MLSError> {
        let (path, query) = request
            .url
            .split_once('?')
            .map_or((request.url.as_str(), ""), |(p, q)| (p, q));

        if path.ends_with("/.well-known/did.json") {
            let ds_did = self
                .home_ds_did
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "did:web:chat.catbird.blue".to_string());
            let state = store_mutex
                .lock()
                .map_err(|_| MLSError::Internal("mock ds mutex poisoned".to_string()))?;
            let pt = state.receipt_sk.verifying_key().to_encoded_point(false);
            let x = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(pt.x().expect("P-256 uncompressed point has x"));
            let y = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(pt.y().expect("P-256 uncompressed point has y"));
            let doc = serde_json::json!({
                "id": ds_did,
                "verificationMethod": [{
                    "id": format!("{ds_did}#mls-receipt-1"),
                    "type": "JsonWebKey2020",
                    "controller": ds_did,
                    "publicKeyJwk": {
                        "kty": "EC",
                        "crv": "P-256",
                        "x": x,
                        "y": y,
                    },
                }],
            });
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&doc).unwrap_or_default(),
            });
        }

        if path.ends_with("/xrpc/com.atproto.identity.resolveDid") {
            let raw_did =
                decode_query_param(query, "did").unwrap_or_else(|| "did:plc:mock".to_string());
            let ds_did = self
                .home_ds_did
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "did:web:chat.catbird.blue".to_string());
            if raw_did == ds_did {
                let state = store_mutex
                    .lock()
                    .map_err(|_| MLSError::Internal("mock ds mutex poisoned".to_string()))?;
                let pt = state.receipt_sk.verifying_key().to_encoded_point(false);
                let x = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(pt.x().expect("P-256 uncompressed point has x"));
                let y = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(pt.y().expect("P-256 uncompressed point has y"));
                let body = serde_json::json!({
                    "didDoc": {
                        "id": ds_did,
                        "verificationMethod": [{
                            "id": format!("{ds_did}#mls-receipt-1"),
                            "type": "JsonWebKey2020",
                            "controller": ds_did,
                            "publicKeyJwk": {
                                "kty": "EC",
                                "crv": "P-256",
                                "x": x,
                                "y": y,
                            },
                        }],
                    }
                });
                return Ok(PlatformHttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: serde_json::to_vec(&body).unwrap_or_default(),
                });
            }
            let pds = self
                .pds_endpoint
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "https://swan.place".to_string());
            let body = serde_json::json!({
                "didDoc": mock_did_doc_with_atproto_key(&raw_did, &pds)
            });
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&body).unwrap_or_default(),
            });
        }

        if path.contains("plc.directory/") {
            let did = percent_decode_str(path.rsplit('/').next().unwrap_or("did:plc:mock"));
            let pds = self
                .pds_endpoint
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "https://swan.place".to_string());
            let doc = mock_did_doc_with_atproto_key(&did, &pds);
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&doc).unwrap_or_default(),
            });
        }

        if path.ends_with("/xrpc/com.atproto.space.getSpace") {
            return Ok(PlatformHttpResponse {
                status: if supports_spaces { 401 } else { 501 },
                headers: Vec::new(),
                body: if supports_spaces {
                    b"{\"error\":\"AuthMissing\"}".to_vec()
                } else {
                    b"{\"error\":\"XRPCNotSupported\"}".to_vec()
                },
            });
        }

        if !supports_spaces && path.contains("/xrpc/com.atproto.space.") {
            return Ok(PlatformHttpResponse {
                status: 501,
                headers: Vec::new(),
                body: b"{\"error\":\"XRPCNotSupported\"}".to_vec(),
            });
        }

        let mut state = store_mutex
            .lock()
            .map_err(|_| MLSError::Internal("mock space store mutex poisoned".to_string()))?;

        if state.reject_diagnostic_reads
            && (path.ends_with("/blue.catbird.chat.getOwnDevices")
                || path.ends_with("/blue.catbird.chat.getConversationState"))
        {
            return Ok(PlatformHttpResponse {
                status: 401,
                headers: vec![],
                body: br#"{"error":"NotAuthorized"}"#.to_vec(),
            });
        }

        if path.ends_with("/xrpc/com.atproto.sync.getRecord") {
            let did = decode_query_param(query, "did").unwrap_or_default();
            let col = decode_query_param(query, "collection").unwrap_or_default();
            let rkey = decode_query_param(query, "rkey").unwrap_or_default();
            if state
                .pds_records
                .contains_key(&(did.clone(), col.clone(), rkey.clone()))
            {
                let mut repo_records: Vec<(String, Vec<u8>)> = Vec::new();
                for ((_, c, rk), val) in state.pds_records.iter().filter(|((r, _, _), _)| r == &did)
                {
                    let (_, dagcbor) = mock_record_cid_and_dagcbor(val)?;
                    repo_records.push((format!("{c}/{rk}"), dagcbor));
                }
                let signing_key = atproto_spaces::tokens::SpaceSigningKey::from_p256_secret(
                    &mock_did_p256_secret(&did),
                    "#atproto",
                );
                let (_, car_bytes) = catbird_mls::labyrinth::repo_proof::build_repo_proof_car_v1(
                    &did,
                    "3lb2zzzzzzzzz",
                    &repo_records,
                    &signing_key,
                )
                .map_err(|e| MLSError::Internal(format!("build mock CARv1 proof: {e}")))?;
                return Ok(PlatformHttpResponse {
                    status: 200,
                    headers: vec![PlatformHttpHeader {
                        name: "content-type".to_string(),
                        value: "application/vnd.ipld.car".to_string(),
                    }],
                    body: car_bytes,
                });
            }
            return Ok(PlatformHttpResponse {
                status: 404,
                headers: Vec::new(),
                body: b"{\"error\":\"RecordNotFound\"}".to_vec(),
            });
        }

        if path.ends_with("/xrpc/com.atproto.repo.createRecord") {
            let parsed: serde_json::Value =
                serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}")).map_err(|e| {
                    MLSError::Internal(format!("parse mock repo.createRecord: {e}"))
                })?;
            let repo = parsed
                .get("repo")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let col = parsed
                .get("collection")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let rkey = parsed
                .get("rkey")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
            if state
                .pds_records
                .contains_key(&(repo.clone(), col.clone(), rkey.clone()))
            {
                return Ok(PlatformHttpResponse {
                    status: 400,
                    headers: Vec::new(),
                    body: b"{\"error\":\"InvalidRequest\",\"message\":\"record already exists\"}"
                        .to_vec(),
                });
            }
            let rec = parsed
                .get("record")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            let (cid, _) = mock_record_cid_and_dagcbor(&rec)?;
            state
                .pds_records
                .insert((repo.clone(), col.clone(), rkey.clone()), rec);
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "uri": format!("at://{repo}/{col}/{rkey}"),
                    "cid": cid,
                }))
                .unwrap_or_default(),
            });
        }

        if path.ends_with("/xrpc/com.atproto.repo.putRecord") {
            let parsed: serde_json::Value =
                serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}"))
                    .map_err(|e| MLSError::Internal(format!("parse mock repo.putRecord: {e}")))?;
            let repo = parsed
                .get("repo")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let col = parsed
                .get("collection")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let rkey = parsed
                .get("rkey")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let rec = parsed
                .get("record")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            let (cid, _) = mock_record_cid_and_dagcbor(&rec)?;
            state
                .pds_records
                .insert((repo.clone(), col.clone(), rkey.clone()), rec);
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "uri": format!("at://{repo}/{col}/{rkey}"),
                    "cid": cid,
                }))
                .unwrap_or_default(),
            });
        }

        if path.ends_with("/xrpc/com.atproto.repo.getRecord") {
            let repo = decode_query_param(query, "repo").unwrap_or_default();
            let col = decode_query_param(query, "collection").unwrap_or_default();
            let rkey = decode_query_param(query, "rkey").unwrap_or_default();
            if let Some(val) = state
                .pds_records
                .get(&(repo.clone(), col.clone(), rkey.clone()))
            {
                let (cid, _) = mock_record_cid_and_dagcbor(val)?;
                return Ok(PlatformHttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: serde_json::to_vec(&serde_json::json!({
                        "uri": format!("at://{repo}/{col}/{rkey}"),
                        "cid": cid,
                        "value": val,
                    }))
                    .unwrap_or_default(),
                });
            }
            return Ok(PlatformHttpResponse {
                status: 404,
                headers: Vec::new(),
                body: b"{\"error\":\"RecordNotFound\"}".to_vec(),
            });
        }

        if path.ends_with("/xrpc/com.atproto.repo.listRecords") {
            let repo = decode_query_param(query, "repo").unwrap_or_default();
            let col = decode_query_param(query, "collection").unwrap_or_default();
            let mut records = Vec::new();
            for ((r, c, rk), val) in state
                .pds_records
                .iter()
                .filter(|((r, c, _), _)| r == &repo && c == &col)
            {
                let (cid, _) = mock_record_cid_and_dagcbor(val)?;
                records.push(serde_json::json!({
                    "uri": format!("at://{r}/{c}/{rk}"),
                    "cid": cid,
                    "value": val,
                }));
            }
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&serde_json::json!({ "records": records }))
                    .unwrap_or_default(),
            });
        }

        if path.ends_with("/xrpc/com.atproto.repo.deleteRecord") {
            let parsed: serde_json::Value =
                serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}"))
                    .unwrap_or_else(|_| serde_json::json!({}));
            let repo = parsed["repo"].as_str().unwrap_or_default().to_string();
            let col = parsed["collection"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let rkey = parsed["rkey"].as_str().unwrap_or_default().to_string();
            state.pds_records.remove(&(repo, col, rkey));
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: b"{}".to_vec(),
            });
        }

        if path.ends_with("/xrpc/com.atproto.space.putBlob")
            || path.ends_with("/xrpc/com.atproto.space.uploadBlob")
        {
            let space = decode_query_param(query, "space").unwrap_or_default();
            let raw = request.body.clone().unwrap_or_default();
            use sha2::{Digest, Sha256};
            let digest_hex = hex::encode(Sha256::digest(&raw));
            let cid = format!("bafkreimock{}", &digest_hex[..48]);
            state.space_blobs.insert((space, cid.clone()), raw.clone());
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "cid": cid,
                    "blob": {
                        "$type": "blob",
                        "ref": { "$link": cid },
                        "mimeType": "application/octet-stream",
                        "size": raw.len(),
                    }
                }))
                .unwrap_or_default(),
            });
        }

        if path.ends_with("/xrpc/com.atproto.space.getBlob") {
            let space = decode_query_param(query, "space").unwrap_or_default();
            let cid = decode_query_param(query, "cid").unwrap_or_default();
            if let Some(bytes) = state.space_blobs.get(&(space, cid)) {
                return Ok(PlatformHttpResponse {
                    status: 200,
                    headers: vec![PlatformHttpHeader {
                        name: "content-type".to_string(),
                        value: "application/octet-stream".to_string(),
                    }],
                    body: bytes.clone(),
                });
            }
            return Ok(PlatformHttpResponse {
                status: 404,
                headers: Vec::new(),
                body: b"{\"error\":\"BlobNotFound\"}".to_vec(),
            });
        }

        if path.ends_with("/xrpc/com.atproto.space.applyWrites") {
            let parsed: serde_json::Value =
                serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}"))
                    .map_err(|e| MLSError::Internal(format!("parse mock applyWrites: {e}")))?;
            let space = parsed
                .get("space")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if let Some(writes) = parsed.get("writes").and_then(|v| v.as_array()) {
                for w in writes {
                    let op = w.get("$type").and_then(|v| v.as_str()).unwrap_or_default();
                    let col = w
                        .get("collection")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string();
                    let rkey = w
                        .get("rkey")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string();
                    if op.ends_with("#delete") {
                        state.spaces.remove(&(space.clone(), col, rkey));
                    } else if let Some(val) = w.get("value") {
                        state.spaces.insert((space.clone(), col, rkey), val.clone());
                    }
                }
            }
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: b"{\"results\":[]}".to_vec(),
            });
        }

        if path.ends_with("/xrpc/com.atproto.space.putRecord")
            || path.ends_with("/xrpc/com.atproto.space.createRecord")
        {
            let parsed: serde_json::Value =
                serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}"))
                    .map_err(|e| MLSError::Internal(format!("parse mock putRecord: {e}")))?;
            let space = parsed
                .get("space")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let col = parsed
                .get("collection")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let rkey = parsed
                .get("rkey")
                .and_then(|v| v.as_str())
                .unwrap_or("self")
                .to_string();
            if let Some(val) = parsed.get("record") {
                state
                    .spaces
                    .insert((space.clone(), col.clone(), rkey.clone()), val.clone());
            }
            let body = serde_json::to_vec(&serde_json::json!({
                "uri": format!("{space}/{col}/{rkey}"),
            }))
            .unwrap_or_else(|_| b"{}".to_vec());
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body,
            });
        }

        if path.ends_with("/xrpc/com.atproto.space.listRecords") {
            let space = decode_query_param(query, "space").unwrap_or_default();
            let col = decode_query_param(query, "collection").unwrap_or_default();
            let records: Vec<serde_json::Value> = state
                .spaces
                .iter()
                .filter(|((s, c, _), _)| s == &space && c == &col)
                .map(|((s, c, r), val)| {
                    serde_json::json!({
                        "uri": format!("{s}/{c}/{r}"),
                        "value": val,
                    })
                })
                .collect();
            let body = serde_json::to_vec(&serde_json::json!({ "records": records }))
                .map_err(|e| MLSError::Internal(format!("serialize mock listRecords: {e}")))?;
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body,
            });
        }

        if path.ends_with("/xrpc/com.atproto.space.getRecord") {
            let space = decode_query_param(query, "space").unwrap_or_default();
            let col = decode_query_param(query, "collection").unwrap_or_default();
            let rkey = decode_query_param(query, "rkey").unwrap_or_default();
            if let Some(val) = state
                .spaces
                .get(&(space.clone(), col.clone(), rkey.clone()))
            {
                let body = serde_json::to_vec(&serde_json::json!({
                    "uri": format!("{space}/{col}/{rkey}"),
                    "value": val,
                }))
                .map_err(|e| MLSError::Internal(format!("serialize mock getRecord: {e}")))?;
                return Ok(PlatformHttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body,
                });
            }
            return Ok(PlatformHttpResponse {
                status: 404,
                headers: Vec::new(),
                body: b"{\"error\":\"RecordNotFound\"}".to_vec(),
            });
        }

        if path.ends_with("/xrpc/blue.catbird.chat.enrollDevice") {
            let parsed: serde_json::Value =
                serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}"))
                    .map_err(|e| MLSError::Internal(format!("parse mock enrollDevice: {e}")))?;
            let body = &parsed["signedRequest"]["body"];
            let did = body["actorDid"].as_str().unwrap_or_default().to_string();
            let device_id = body["deviceId"].as_str().unwrap_or_default().to_string();
            let signature_public_key =
                catbird_mls::client::chat_wire::json_bytes(&body["signaturePublicKey"])
                    .map_err(|e| MLSError::Internal(format!("mock enrollment key: {e}")))?;
            state
                .device_keys
                .insert((did.clone(), device_id.clone()), signature_public_key);
            let device = serde_json::json!({
                "deviceId": device_id,
                "deviceName": body["deviceName"],
                "keyId": body["keyId"],
                "signaturePublicKey": body["signaturePublicKey"],
                "authGeneration": 1,
                "status": if state.enrollment_requires_approval { "pending_approval" } else { "active" },
                "createdAt": body["signedAt"],
                "updatedAt": body["signedAt"],
                "availablePackageCount": body["keyPackages"].as_array().map(Vec::len).unwrap_or(0),
                "reservedPackageCount": 0,
            });
            state
                .enrolled_devices
                .insert((did, device_id), device.clone());
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&serde_json::json!({ "device": device }))
                    .unwrap_or_default(),
            });
        }

        if path.ends_with("/xrpc/blue.catbird.chat.getOwnDevices") {
            let actor_dev = decode_query_param(query, "actorDeviceId").unwrap_or_default();
            let actor_did = state
                .enrolled_devices
                .keys()
                .find(|(_, d)| d == &actor_dev)
                .map(|(did, _)| did.clone())
                .unwrap_or_default();
            let items: Vec<serde_json::Value> = state
                .enrolled_devices
                .iter()
                .filter(|((did, _), _)| actor_did.is_empty() || did == &actor_did)
                .map(|((_, dev_id), dev)| {
                    let mut entry = dev.clone();
                    entry["isCurrentDevice"] = serde_json::json!(dev_id == &actor_dev);
                    serde_json::json!({ "device": entry })
                })
                .collect();
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&serde_json::json!({ "items": items }))
                    .unwrap_or_default(),
            });
        }

        if path.ends_with("/xrpc/blue.catbird.chat.approveDevice") {
            let parsed: serde_json::Value =
                serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}"))
                    .unwrap_or_else(|_| serde_json::json!({}));
            let body = &parsed["signedRequest"]["body"];
            let did = body["actorDid"].as_str().unwrap_or_default().to_string();
            let target = body["targetDeviceId"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            state.approve_device_calls.push(target.clone());
            if state.fail_approve_device {
                return Ok(PlatformHttpResponse {
                    status: 409,
                    headers: Vec::new(),
                    body: b"{\"error\":\"TargetKeyMismatch\"}".to_vec(),
                });
            }
            let device = if let Some(dev) = state.enrolled_devices.get_mut(&(did, target.clone())) {
                dev["status"] = serde_json::json!("active");
                dev["verificationTier"] = serde_json::json!("verified");
                dev.clone()
            } else {
                serde_json::json!({
                    "deviceId": target,
                    "keyId": body["targetKeyId"],
                    "signaturePublicKey": body["targetSignaturePublicKey"],
                    "authGeneration": body["targetAuthGeneration"],
                    "status": "active",
                    "verificationTier": "verified",
                })
            };
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "device": device,
                    "status": "active",
                }))
                .unwrap_or_default(),
            });
        }

        if path.ends_with("/xrpc/blue.catbird.chat.revokeDevice") {
            let parsed: serde_json::Value =
                serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}"))
                    .unwrap_or_else(|_| serde_json::json!({}));
            let body = &parsed["signedRequest"]["body"];
            let did = body["actorDid"].as_str().unwrap_or_default().to_string();
            let target = body["targetDeviceId"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            if let Some(dev) = state.enrolled_devices.get_mut(&(did, target)) {
                dev["status"] = serde_json::json!("revoked");
            }
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: b"{\"deleted\":true,\"keyPackagesDeleted\":0,\"conversationsLeft\":0}"
                    .to_vec(),
            });
        }

        if path.ends_with("/xrpc/blue.catbird.chat.publishDirectRequestKeys")
            || path.ends_with("/xrpc/blue.catbird.chat.replenishKeyPackages")
        {
            let parsed: serde_json::Value =
                serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}"))
                    .unwrap_or_else(|_| serde_json::json!({}));
            let body = &parsed["signedRequest"]["body"];
            let accepted_count = body["keys"]
                .as_array()
                .or_else(|| body["keyPackages"].as_array())
                .map(Vec::len)
                .unwrap_or(0);
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&serde_json::json!({ "acceptedCount": accepted_count }))
                    .unwrap_or_default(),
            });
        }

        if path.ends_with("/xrpc/blue.catbird.chat.createConversation") {
            let parsed: serde_json::Value =
                serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}")).map_err(|e| {
                    MLSError::Internal(format!("parse mock createConversation: {e}"))
                })?;
            let signed_request = parsed["signedRequest"].clone();
            let body = &signed_request["body"];
            let coordinates = body["next"].clone();
            let conversation_id = body["conversationId"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let mut entry = serde_json::json!({
                "$type": "blue.catbird.chat.defs#creationEntry",
                "entryId": body["transitionId"],
                "conversationId": conversation_id,
                "seq": 1,
                "signedRequest": signed_request,
                "receivedAt": body["signedAt"],
            });
            let ds_did = self
                .home_ds_did
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "did:web:chat.catbird.blue".to_string());
            let omit_receipt = std::mem::take(&mut state.omit_next_control_receipt);
            if !omit_receipt {
                entry["sequencerReceipt"] =
                    mock_control_sequencer_receipt(&state, &ds_did, &entry, &coordinates);
            }
            let mut participants = body["manifest"]["participants"].clone();
            let creator_did = body["manifest"]["actorLeaf"]["userDid"].as_str();
            if let Some(items) = participants.as_array_mut() {
                for participant in items {
                    participant["leafCount"] = serde_json::json!(usize::from(
                        participant["userDid"].as_str() == creator_did
                    ));
                }
            }
            state.conversations.insert(
                conversation_id.clone(),
                serde_json::json!({
                    "conversationKind": "group",
                    "sequencerDid": ds_did,
                    "coordinates": coordinates,
                    "participants": participants,
                    "leaves": [body["manifest"]["actorLeaf"]],
                    "metadataSnapshot": body["metadataSnapshot"],
                    "snapshotSeq": 1,
                }),
            );
            state
                .entries
                .entry(conversation_id)
                .or_default()
                .push(entry.clone());
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&serde_json::json!({ "result": {
                    "$type": "blue.catbird.chat.defs#conversationCreatedResult",
                    "coordinates": coordinates,
                    "entry": entry,
                }}))
                .unwrap_or_default(),
            });
        }

        if path.ends_with("/xrpc/blue.catbird.chat.sendMessage") {
            let parsed: serde_json::Value =
                serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}"))
                    .map_err(|e| MLSError::Internal(format!("parse mock sendMessage: {e}")))?;
            let signed_request = parsed["signedRequest"].clone();
            let body = &signed_request["body"];
            let prior = &body["prior"];
            let conversation_id = prior["conversationId"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let message_id = body["messageId"].as_str().unwrap_or_default();
            if let Some(entry) = state.entries.get(&conversation_id).and_then(|entries| {
                entries.iter().find(|entry| {
                    entry["signedRequest"]["body"]["messageId"].as_str() == Some(message_id)
                })
            }) {
                return Ok(PlatformHttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: serde_json::to_vec(&serde_json::json!({
                        "entry": entry,
                        "sequencerReceipt": entry["sequencerReceipt"],
                    }))
                    .unwrap_or_default(),
                });
            }
            let generation = prior["generation"].as_u64().unwrap_or(0);
            let epoch = prior["epoch"].as_u64().unwrap_or(0);
            let group_id = decode_mock_json_bytes(&prior["groupId"])
                .ok_or_else(|| MLSError::Internal("mock send groupId".into()))?;
            let sender_did = body["actorDid"].as_str().unwrap_or_default().to_string();
            let sender_device_id = body["actorDeviceId"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let send_counter = body["sendCounter"]
                .as_u64()
                .ok_or_else(|| MLSError::Internal("mock sendCounter".into()))?;
            let counter_key = (
                conversation_id.clone(),
                sender_did.clone(),
                sender_device_id.clone(),
                generation,
                epoch,
            );
            let expected_counter = state.send_counters.get(&counter_key).copied().unwrap_or(0) + 1;
            if send_counter != expected_counter {
                return Ok(PlatformHttpResponse {
                    status: 400,
                    headers: Vec::new(),
                    body: br#"{"error":"StaleSend","message":"sendCounter is not contiguous"}"#
                        .to_vec(),
                });
            }
            let commitment: [u8; 32] = decode_mock_json_bytes(&body["aad"]["archiveCommitment"])
                .ok_or_else(|| MLSError::Internal("mock archiveCommitment".into()))?
                .try_into()
                .map_err(|_| MLSError::Internal("mock archiveCommitment len".into()))?;
            let seq = state
                .entries
                .get(&conversation_id)
                .map(Vec::len)
                .unwrap_or(0) as u64
                + 1;
            let entry_id = uuid::Uuid::new_v4().to_string();
            let ds_did = self
                .home_ds_did
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "did:web:chat.catbird.blue".to_string());
            let issued_at_ms =
                chrono::DateTime::parse_from_rfc3339(body["signedAt"].as_str().unwrap_or_default())
                    .map_err(|e| MLSError::Internal(format!("mock signedAt: {e}")))?
                    .timestamp_millis();
            let payload = labyrinth_protocol::receipt::SequencerReceiptPayload {
                sequencer_did: ds_did.clone(),
                conversation_id: conversation_id.clone(),
                group_id: group_id.clone(),
                epoch,
                sender_device_did_url: format!("{sender_did}#{sender_device_id}"),
                entry_id: entry_id.clone(),
                archive_commitment: commitment,
                seq,
                issued_at_ms,
            };
            let signed = labyrinth_protocol::receipt::sign_sequencer_receipt(
                &state.receipt_sk,
                &format!("{ds_did}#mls-receipt-1"),
                &payload,
            )
            .map_err(|e| MLSError::Internal(format!("mock sign receipt: {e}")))?;
            let receipt = serde_json::json!({
                "kid": signed.key_id,
                "sequencerDid": signed.payload.sequencer_did,
                "conversationId": signed.payload.conversation_id,
                "generation": generation,
                "groupId": { "$bytes": BASE64_STANDARD.encode(&signed.payload.group_id) },
                "epoch": signed.payload.epoch,
                "seq": signed.payload.seq,
                "entryId": signed.payload.entry_id,
                "senderDid": sender_did,
                "senderDeviceId": sender_device_id,
                "archiveCommitment": { "$bytes": BASE64_STANDARD.encode(signed.payload.archive_commitment) },
                "issuedAtMs": signed.payload.issued_at_ms,
                "signature": { "$bytes": BASE64_STANDARD.encode(signed.signature) },
            });
            let entry = serde_json::json!({
                "$type": "blue.catbird.chat.defs#applicationEntry",
                "entryId": entry_id,
                "conversationId": conversation_id,
                "seq": seq,
                "signedRequest": signed_request,
                "sequencerReceipt": receipt,
                "receivedAt": body["signedAt"],
            });
            state.send_counters.insert(counter_key, send_counter);
            state
                .entries
                .entry(conversation_id.clone())
                .or_default()
                .push(entry.clone());
            if let Some(conversation) = state.conversations.get_mut(&conversation_id) {
                conversation["snapshotSeq"] = serde_json::json!(seq);
            }
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "entry": entry,
                    "sequencerReceipt": receipt,
                }))
                .unwrap_or_default(),
            });
        }

        if path.ends_with("/xrpc/blue.catbird.chat.getConversations") {
            let conversations: Vec<serde_json::Value> =
                state.conversations.values().cloned().collect();
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "conversations": conversations,
                    "inventorySessionId": mock_inventory_session_id(),
                    "snapshotEventCursor": mock_snapshot_event_cursor(),
                    "snapshotExpiresAt": "2099-01-01T00:00:00Z",
                }))
                .unwrap_or_default(),
            });
        }

        if path.ends_with("/xrpc/blue.catbird.chat.getLeafRecoveryInbox") {
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: b"{\"requests\":[]}".to_vec(),
            });
        }

        if path.ends_with("/xrpc/blue.catbird.chat.getSubscriptionTicket") {
            let body: serde_json::Value =
                serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}")).map_err(|e| {
                    MLSError::InvalidState(format!("mock subscription ticket body: {e}"))
                })?;
            // The delivery service requires both values to be 32 bytes of unpadded base64url.
            let is_token = |key: &str| {
                body[key].as_str().is_some_and(|value| {
                    value.len() == 43
                        && base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .decode(value)
                            .is_ok_and(|bytes| bytes.len() == 32)
                })
            };
            if !is_token("inventorySessionId") || !is_token("eventCursor") {
                return Ok(PlatformHttpResponse {
                    status: 400,
                    headers: Vec::new(),
                    body: br#"{"error":"InvalidRequest","message":"invalid request"}"#.to_vec(),
                });
            }
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "ticket": "mock-ticket",
                    "endpoint": "wss://chat.catbird.test/xrpc/blue.catbird.chat.subscribeEvents",
                    "expiresAt": "2099-01-01T00:00:00Z",
                }))
                .unwrap_or_default(),
            });
        }

        if path.ends_with("/xrpc/blue.catbird.chat.getPendingWelcomes") {
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: b"{\"welcomes\":[]}".to_vec(),
            });
        }

        if path.ends_with("/xrpc/blue.catbird.chat.getConversationState") {
            let conversation_id = decode_query_param(query, "conversationId").unwrap_or_default();
            let Some(conversation) = state.conversations.get(&conversation_id).cloned() else {
                return Ok(PlatformHttpResponse {
                    status: 400,
                    headers: Vec::new(),
                    body: br#"{"error":"ConversationNotFound","message":"conversation not found"}"#
                        .to_vec(),
                });
            };
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "state": conversation,
                    "pendingLeafRecoveryRequests": [],
                    "pendingResetRequests": [],
                    "pendingLeaveRequests": [],
                    "accountDeletions": [],
                }))
                .unwrap_or_default(),
            });
        }

        if path.ends_with("/xrpc/blue.catbird.chat.getInbox") {
            let convos: Vec<serde_json::Value> = state
                .conversations
                .iter()
                .map(|(conversation_id, conversation)| {
                    serde_json::json!({
                        "conversationId": conversation_id,
                        "coordinates": conversation["coordinates"],
                        "metadataSnapshot": conversation["metadataSnapshot"],
                        "latestSeq": conversation["snapshotSeq"],
                    })
                })
                .collect();
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "welcomes": [],
                    "requests": [],
                    "conversations": convos,
                }))
                .unwrap_or_default(),
            });
        }

        if path.ends_with("/xrpc/blue.catbird.chat.getEntries") {
            let conversation_id = decode_query_param(query, "conversationId").unwrap_or_default();
            let after_seq = decode_query_param(query, "afterSeq")
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            let entries: Vec<serde_json::Value> = state
                .entries
                .get(&conversation_id)
                .into_iter()
                .flatten()
                .filter(|entry| entry["seq"].as_u64().unwrap_or(0) > after_seq)
                .cloned()
                .collect();
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(
                    &serde_json::json!({ "entries": entries, "hasMore": false }),
                )
                .unwrap_or_default(),
            });
        }

        if path.ends_with("/xrpc/blue.catbird.chat.acknowledgeEntries") {
            let parsed: serde_json::Value =
                serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}"))
                    .unwrap_or_else(|_| serde_json::json!({}));
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "acknowledgedUpToSeq": parsed["upToSeq"],
                }))
                .unwrap_or_default(),
            });
        }

        if path.ends_with("/xrpc/blue.catbird.chat.submitTransition") {
            let parsed: serde_json::Value =
                serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}"))
                    .map_err(|e| MLSError::Internal(format!("parse mock transition: {e}")))?;
            let signed_request = parsed["signedRequest"].clone();
            let body = &signed_request["body"];
            let coordinates = body
                .get("next")
                .or_else(|| body.get("prior"))
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            let conversation_id = coordinates["conversationId"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let entry_kind = body["$type"]
                .as_str()
                .and_then(catbird_mls::chat_v2::transcript::SignedMutationKind::from_type_id)
                .and_then(catbird_mls::client::chat_wire::entry_kind_of)
                .ok_or_else(|| MLSError::Internal("mock unknown control kind".into()))?;
            let seq = state
                .entries
                .get(&conversation_id)
                .map(Vec::len)
                .unwrap_or(0) as u64
                + 1;
            let mut entry = serde_json::json!({
                "$type": entry_kind,
                "entryId": body["transitionId"],
                "conversationId": conversation_id,
                "seq": seq,
                "signedRequest": signed_request,
                "receivedAt": body["signedAt"],
            });
            let ds_did = self
                .home_ds_did
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "did:web:chat.catbird.blue".to_string());
            entry["sequencerReceipt"] =
                mock_control_sequencer_receipt(&state, &ds_did, &entry, &coordinates);
            state
                .entries
                .entry(conversation_id.clone())
                .or_default()
                .push(entry.clone());
            if let Some(conversation) = state.conversations.get_mut(&conversation_id) {
                conversation["coordinates"] = coordinates.clone();
                conversation["snapshotSeq"] = serde_json::json!(seq);
            }
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "coordinates": coordinates,
                    "entry": entry,
                    "welcomes": [],
                }))
                .unwrap_or_default(),
            });
        }

        Ok(PlatformHttpResponse {
            status: 404,
            headers: Vec::new(),
            body: b"{\"error\":\"NotFound\"}".to_vec(),
        })
    }
}

impl Default for CliPlatformTransport {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
fn mock_did_p256_secret(did: &str) -> atproto_spaces::kem::P256SecretKey {
    use sha2::{Digest as _, Sha256};
    for attempt in 0u32..128 {
        let mut hash = Sha256::new();
        hash.update(b"catmos-cli-mock-did-atproto-key\0");
        hash.update(did.as_bytes());
        hash.update(attempt.to_be_bytes());
        if let Ok(secret) = atproto_spaces::kem::P256SecretKey::from_slice(&hash.finalize()) {
            return secret;
        }
    }
    panic!("mock DID P-256 key derivation exhausted");
}

#[cfg(test)]
fn mock_did_doc_with_atproto_key(did: &str, pds: &str) -> serde_json::Value {
    let multibase =
        atproto_spaces::kem::encode_p256_did_key(&mock_did_p256_secret(did).public_key())
            .strip_prefix("did:key:")
            .expect("did:key prefix")
            .to_string();
    serde_json::json!({
        "id": did,
        "verificationMethod": [{
            "id": format!("{did}#atproto"),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": multibase,
        }],
        "service": [{
            "id": format!("{did}#atproto_pds"),
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": pds,
        }],
    })
}

#[cfg(test)]
fn mock_record_cid_and_dagcbor(val: &serde_json::Value) -> Result<(String, Vec<u8>), MLSError> {
    let (cid, dagcbor) =
        catbird_mls::labyrinth::repo_proof::encode_atproto_json_record_dagcbor(val)
            .map_err(|e| MLSError::Internal(format!("encode mock DAG-CBOR record: {e}")))?;
    Ok((cid.to_string(), dagcbor))
}

impl PlatformTransport for CliPlatformTransport {
    fn execute_http(&self, request: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        #[cfg(test)]
        if let (Some(supports), Some(ref store_mutex)) =
            (self.offline_spaces_probe_override, &self.mock_space_store)
        {
            return self.execute_mock_http(supports, store_mutex, request);
        }

        let http = self.http.clone();
        let auth = self
            .auth
            .read()
            .map_err(|_| MLSError::Internal("account transport lock poisoned".into()))?
            .clone();
        let pds_endpoint = self
            .pds_endpoint
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "https://swan.place".to_string());
        let home_ds_endpoint = self
            .home_ds_endpoint
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "https://chat.catbird.blue".to_string());
        let home_ds_did = self
            .home_ds_did
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "did:web:chat.catbird.blue".to_string());
        let allow_loopback = self.allow_loopback.read().map(|g| *g).unwrap_or(false)
            || matches!(
                &auth,
                Some(PlatformAuth::Cab { auth, .. }) if auth.allow_loopback()
            );
        let max_response_bytes = self.max_response_bytes;

        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| MLSError::Internal(format!("build runtime: {e}")))?;
            rt.block_on(async move {
                let validated_url =
                    crate::http_policy::validate_endpoint_url(&request.url, allow_loopback)
                        .map_err(|e| MLSError::invalid_input(e.to_string()))?;
                let method = reqwest::Method::from_bytes(request.method.as_bytes())
                    .map_err(|e| MLSError::invalid_input(format!("invalid HTTP method: {e}")))?;
                let mut builder = http.request(method, validated_url.as_str());
                let mut has_auth = false;
                for h in &request.headers {
                    if h.name.eq_ignore_ascii_case("authorization") {
                        has_auth = true;
                    }
                    builder = builder.header(&h.name, &h.value);
                }
                if !has_auth {
                    let req_origin = origin_key(validated_url.as_str());
                    let at_delivery =
                        req_origin.is_some() && req_origin == origin_key(&home_ds_endpoint);
                    let at_pds = req_origin.is_some() && req_origin == origin_key(&pds_endpoint);
                    let method = extract_xrpc_nsid(validated_url.as_str());
                    let delivery_method = method
                        .as_deref()
                        .filter(|nsid| at_delivery && crate::mls::is_delivery_service_method(nsid));
                    match (auth, delivery_method) {
                        (Some(PlatformAuth::Cab { auth, did }), Some(nsid)) => {
                            let audience = format!("{home_ds_did}#atproto_mls");
                            let jwt =
                                auth.service_token(&did, &audience, nsid)
                                    .await
                                    .map_err(|e| {
                                        MLSError::Internal(format!(
                                            "getServiceAuth for {nsid} failed: {e}"
                                        ))
                                    })?;
                            builder = builder.bearer_auth(jwt);
                        }
                        (Some(PlatformAuth::Cab { auth, did }), None)
                            if at_pds && method.is_some() =>
                        {
                            return auth.pds_exchange(&did, &request).await.map_err(|e| {
                                MLSError::Internal(format!("authenticated PDS request failed: {e}"))
                            });
                        }
                        (Some(PlatformAuth::Bearer(token)), Some(nsid)) => {
                            let jwt = crate::mls::mint_delivery_service_token(
                                &http,
                                &pds_endpoint,
                                &home_ds_did,
                                nsid,
                                &token,
                                allow_loopback,
                            )
                            .await
                            .map_err(|e| {
                                MLSError::Internal(format!("getServiceAuth for {nsid} failed: {e}"))
                            })?;
                            builder = builder.bearer_auth(jwt);
                        }
                        (Some(PlatformAuth::Bearer(token)), None) if at_pds => {
                            builder = builder.bearer_auth(token);
                        }
                        _ => {}
                    }
                }
                if let Some(body) = request.body {
                    builder = builder.body(body);
                }
                let resp = builder
                    .send()
                    .await
                    .map_err(|e| MLSError::Internal(format!("HTTP transport failed: {e}")))?;
                let status = resp.status().as_u16();
                if resp.status().is_redirection() {
                    return Err(MLSError::Internal(format!(
                        "HTTP redirect ({status}) rejected"
                    )));
                }
                let headers = resp
                    .headers()
                    .iter()
                    .filter_map(|(k, v)| {
                        v.to_str().ok().map(|val| PlatformHttpHeader {
                            name: k.as_str().to_string(),
                            value: val.to_string(),
                        })
                    })
                    .collect();
                let body =
                    crate::http_policy::read_bounded_bytes_with_limit(resp, max_response_bytes)
                        .await
                        .map_err(|e| MLSError::Internal(format!("read HTTP body: {e}")))?;
                Ok(PlatformHttpResponse {
                    status,
                    headers,
                    body,
                })
            })
        })
        .join()
        .map_err(|_| MLSError::Internal("HTTP transport thread panicked".to_string()))?
    }

    fn connect_realtime_stream(
        &self,
        _home_ds_endpoint: String,
        _cursor_seq: Option<i64>,
    ) -> Result<(), MLSError> {
        Ok(())
    }

    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
        Ok(())
    }
}

struct CliChangeObserver {
    tx: tokio::sync::broadcast::Sender<PlatformChangeEvent>,
}

impl PlatformChangeObserver for CliChangeObserver {
    fn on_change(&self, event: PlatformChangeEvent) {
        tracing::debug!(?event, "catmos-cli unified MLS state change");
        let _ = self.tx.send(event);
    }
}

pub struct CliUnifiedMlsClient {
    storage_root: PathBuf,
    normalized_did: String,
    did_hash: String,
    device_id: String,
    keystore: Arc<CliPlatformKeyStore>,
    transport: Arc<CliPlatformTransport>,
    sdk: Arc<CatbirdMlsClient>,
    change_events: tokio::sync::broadcast::Sender<PlatformChangeEvent>,
}

impl CliUnifiedMlsClient {
    pub fn is_opted_in(storage_root: &Path, account_did: &str) -> bool {
        let Ok(norm) = normalize_account_did(account_did) else {
            return false;
        };
        let Ok(hash) = account_did_hash_hex(&norm) else {
            return false;
        };
        storage_root
            .join("mls-opt-in")
            .join(format!("{hash}.enabled"))
            .exists()
    }

    pub fn set_opted_in(
        storage_root: &Path,
        account_did: &str,
        enabled: bool,
    ) -> anyhow::Result<()> {
        let norm = normalize_account_did(account_did)?;
        let hash = account_did_hash_hex(&norm)?;
        let dir = storage_root.join("mls-opt-in");
        std::fs::create_dir_all(&dir)?;
        let marker = dir.join(format!("{hash}.enabled"));
        if enabled {
            std::fs::write(&marker, b"1")?;
        } else if marker.exists() {
            let _ = std::fs::remove_file(&marker);
        }
        Ok(())
    }

    pub fn open_desktop(
        storage_root: PathBuf,
        account_did: &str,
        home_ds_did: String,
        home_ds_endpoint: String,
        pds_endpoint: String,
    ) -> anyhow::Result<Self> {
        Self::open_inner(
            storage_root,
            account_did,
            home_ds_did,
            home_ds_endpoint,
            pds_endpoint,
            Arc::new(CliPlatformKeyStore::new_os_keyring()),
            Arc::new(CliPlatformTransport::try_new()?),
        )
    }

    pub fn set_bearer_token(&self, token: Option<String>) {
        self.transport.set_bearer_token(token);
    }

    pub fn set_session_auth(&self, method: &crate::auth::AuthMethod) {
        match method {
            crate::auth::AuthMethod::Cab { auth, account } => {
                self.transport
                    .set_cab_auth(Arc::clone(auth), account.did.clone());
            }
            crate::auth::AuthMethod::OAuth { session_cookie, .. } => {
                self.set_bearer_token(Some(session_cookie.clone()));
            }
            crate::auth::AuthMethod::AppPassword { .. } => self.set_bearer_token(None),
        }
    }

    /// Open a fresh hermetic account using the ordinary native reader and an
    /// in-memory keyring. The extra database handle seeds recorded test rows.
    #[cfg(feature = "fixture-storage")]
    pub fn open_local_fixture(
        root: &Path,
        account_did: &str,
    ) -> anyhow::Result<(Self, catbird_mls::storage::MlsAccountDb)> {
        use catbird_mls::storage::{MlsAccountDb, OpenMode};
        let keystore = Arc::new(CliPlatformKeyStore::new_in_memory());
        let client = Self::open_inner(
            root.to_path_buf(),
            account_did,
            "did:web:localhost".into(),
            "http://127.0.0.1:9".into(),
            "http://127.0.0.1:9".into(),
            Arc::clone(&keystore),
            Arc::new(CliPlatformTransport::try_new()?),
        )?;
        let key = keystore.load_or_create_db_key(client.did_hash.clone())?;
        let db = MlsAccountDb::open_native(
            &account_db_path(root, account_did)?,
            key.as_slice().try_into()?,
            OpenMode::App,
        )?;
        Ok((client, db))
    }

    #[cfg(test)]
    pub fn open_for_testing(
        storage_root: PathBuf,
        account_did: &str,
        pds_supports_spaces: bool,
    ) -> anyhow::Result<Self> {
        Self::open_inner(
            storage_root,
            account_did,
            "did:web:chat.catbird.blue".to_string(),
            "https://chat.catbird.blue".to_string(),
            "https://swan.place".to_string(),
            Arc::new(CliPlatformKeyStore::new_in_memory()),
            Arc::new(CliPlatformTransport::new_mock(pds_supports_spaces, true)),
        )
    }

    #[cfg(test)]
    pub(crate) fn open_live_for_testing(
        storage_root: PathBuf,
        account_did: &str,
        pds_supports_spaces: bool,
    ) -> anyhow::Result<Self> {
        Self::open_inner(
            storage_root,
            account_did,
            "did:web:chat.catbird.blue".to_string(),
            "https://chat.catbird.blue".to_string(),
            "https://swan.place".to_string(),
            Arc::new(CliPlatformKeyStore::new_in_memory()),
            Arc::new(CliPlatformTransport::new_mock(pds_supports_spaces, false)),
        )
    }

    #[cfg(test)]
    pub(crate) fn open_for_testing_with_transport(
        storage_root: PathBuf,
        account_did: &str,
        transport: Arc<CliPlatformTransport>,
    ) -> anyhow::Result<Self> {
        Self::open_inner(
            storage_root,
            account_did,
            "did:web:chat.catbird.blue".to_string(),
            "https://chat.catbird.blue".to_string(),
            "https://swan.place".to_string(),
            Arc::new(CliPlatformKeyStore::new_in_memory()),
            transport,
        )
    }

    fn open_inner(
        storage_root: PathBuf,
        account_did: &str,
        home_ds_did: String,
        home_ds_endpoint: String,
        pds_endpoint: String,
        keystore: Arc<CliPlatformKeyStore>,
        transport: Arc<CliPlatformTransport>,
    ) -> anyhow::Result<Self> {
        let normalized_did = normalize_account_did(account_did)?;
        let did_hash = account_did_hash_hex(&normalized_did)?;
        let dev_dir = storage_root.join("mls-opt-in");
        std::fs::create_dir_all(&dev_dir)?;
        let dev_file = dev_dir.join(format!("{did_hash}.device"));
        let device_id = std::fs::read_to_string(&dev_file)
            .ok()
            .and_then(|raw| {
                uuid::Uuid::parse_str(raw.trim())
                    .ok()
                    .filter(|u| u.get_version_num() == 4)
                    .map(|u| u.hyphenated().to_string())
            })
            .map(Ok::<String, std::io::Error>)
            .unwrap_or_else(|| {
                let d = uuid::Uuid::new_v4().hyphenated().to_string();
                std::fs::write(&dev_file, d.as_bytes())?;
                Ok(d)
            })?;

        transport.configure_endpoints(&pds_endpoint, &home_ds_endpoint, &home_ds_did);

        let cfg = CatbirdMlsClientConfig {
            storage_root: storage_root.to_string_lossy().to_string(),
            account_did: normalized_did.clone(),
            device_id: device_id.clone(),
            home_ds_did,
            home_ds_endpoint,
            pds_endpoint,
        };
        let (change_events, _) = tokio::sync::broadcast::channel(128);
        let observer: Arc<dyn PlatformChangeObserver> = Arc::new(CliChangeObserver {
            tx: change_events.clone(),
        });
        let keystore_for_sdk = Arc::clone(&keystore);
        #[cfg(test)]
        let sdk = {
            let sdk_transport: Arc<dyn PlatformTransport> = if transport.mock_space_store.is_some()
            {
                catbird_mls::client::traits::in_memory_public_reads(transport.clone())
            } else {
                transport.clone()
            };
            let open = if transport.offline_archive_for_test {
                CatbirdMlsClient::open_offline_archive_for_test
            } else {
                CatbirdMlsClient::open
            };
            open(cfg, keystore_for_sdk, sdk_transport, Some(observer))?
        };
        #[cfg(not(test))]
        let sdk = CatbirdMlsClient::open(cfg, keystore_for_sdk, transport.clone(), Some(observer))?;
        Ok(Self {
            storage_root,
            normalized_did,
            did_hash,
            device_id,
            keystore,
            transport,
            sdk,
            change_events,
        })
    }

    #[cfg(test)]
    pub(crate) fn enroll_with_fixture_grant(
        &self,
    ) -> anyhow::Result<(EnrollmentReceipt, LabyrinthBackupStatus)> {
        let granted = catbird_mls::client::REQUIRED_LABYRINTH_OAUTH_SCOPES
            .iter()
            .map(|scope| scope.to_string())
            .collect::<Vec<_>>();
        self.enable_and_enroll(&granted)
    }

    pub fn enable_and_enroll(
        &self,
        granted_scopes: &[String],
    ) -> anyhow::Result<(EnrollmentReceipt, LabyrinthBackupStatus)> {
        let receipt = self.sdk.enroll_device(granted_scopes)?;
        Self::set_opted_in(&self.storage_root, &self.normalized_did, true)?;
        let status = self.sdk.labyrinth_status()?;
        Ok((receipt, status))
    }

    pub fn sdk(&self) -> &Arc<CatbirdMlsClient> {
        &self.sdk
    }

    pub fn transport(&self) -> Arc<CliPlatformTransport> {
        Arc::clone(&self.transport)
    }

    pub fn subscribe_change_events(&self) -> tokio::sync::broadcast::Receiver<PlatformChangeEvent> {
        self.change_events.subscribe()
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn home_ds_did(&self) -> String {
        self.transport
            .home_ds_did
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "did:web:chat.catbird.blue".to_string())
    }

    pub fn did_hash(&self) -> &str {
        &self.did_hash
    }

    pub fn set_local_device_name(&self, name: Option<&str>) -> anyhow::Result<()> {
        let dir = self.storage_root.join("mls-opt-in");
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{}.device-name", self.did_hash));
        if let Some(trimmed) = name.map(str::trim).filter(|s| !s.is_empty()) {
            std::fs::write(&path, trimmed.as_bytes())?;
        } else if path.exists() {
            let _ = std::fs::remove_file(&path);
        }
        Ok(())
    }

    pub fn local_device_name(&self) -> Option<String> {
        let path = self
            .storage_root
            .join("mls-opt-in")
            .join(format!("{}.device-name", self.did_hash));
        std::fs::read_to_string(path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn list_devices(&self) -> anyhow::Result<Vec<RegisteredDeviceInfo>> {
        let mut devices = self.sdk.list_devices()?;
        if let Some(custom_name) = self.local_device_name() {
            for dev in &mut devices {
                if dev.is_current_device || dev.device_id == self.device_id {
                    dev.device_name = Some(custom_name.clone());
                }
            }
        }
        Ok(devices)
    }

    pub fn is_device_pending_approval(&self) -> anyhow::Result<bool> {
        Ok(self.sdk.is_device_pending_approval()?)
    }

    pub fn prepare_approved_archive(&self) -> anyhow::Result<Option<LabyrinthBackupStatus>> {
        if self.is_device_pending_approval()? {
            let device = self.device_id();
            anyhow::bail!(
                "Device {device} is pending approval. From an active device, run `catmos device approve {device}`, \
                 or unlock an existing backup with `catmos partridge recovery-restore` or `catmos partridge otc-start`. \
                 Then rerun `catmos partridge enable`."
            );
        }
        Ok(self.sdk.prepare_labyrinth_archive()?)
    }

    pub fn approve_device(&self, target_device_id: &str) -> anyhow::Result<()> {
        Ok(self.sdk.approve_device(target_device_id)?)
    }

    pub fn approve_device_with_key(
        &self,
        target_device_id: &str,
        target_signature_public_key: &[u8],
        target_auth_generation: i64,
    ) -> anyhow::Result<()> {
        Ok(self.sdk.approve_device_with_key(
            target_device_id,
            target_signature_public_key,
            target_auth_generation,
        )?)
    }

    pub fn sign_sibling_leaf_approval(
        &self,
        target_device_id: &str,
        target_signature_public_key: &[u8],
        target_auth_generation: i64,
    ) -> anyhow::Result<String> {
        Ok(self.sdk.sign_sibling_leaf_approval(
            target_device_id,
            target_signature_public_key,
            target_auth_generation,
        )?)
    }

    pub fn issued_sibling_leaf_approval(
        &self,
        target_device_id: &str,
    ) -> anyhow::Result<Option<String>> {
        Ok(self.sdk.issued_sibling_leaf_approval(target_device_id)?)
    }

    pub fn store_own_admission_proof(&self, proof_json: &str) -> anyhow::Result<()> {
        Ok(self.sdk.store_own_admission_proof(proof_json)?)
    }

    pub fn revoke_device_unified(
        &self,
        target_device_id: &str,
    ) -> anyhow::Result<DeviceRevocationReport> {
        Ok(self.sdk.revoke_device(target_device_id)?)
    }

    pub fn retire_current_device(&self) -> anyhow::Result<()> {
        self.sdk.retire_current_device()?;
        self.wipe_local_device_markers()
    }

    pub fn logout_and_retire(&self) -> anyhow::Result<()> {
        let _ = self.sdk.retire_current_device();
        let _ = self.sdk.prepare_for_background();
        self.wipe_local_device_markers()
    }

    fn wipe_local_device_markers(&self) -> anyhow::Result<()> {
        let opt_dir = self.storage_root.join("mls-opt-in");
        for suffix in ["enabled", "device", "device-name"] {
            let p = opt_dir.join(format!("{}.{suffix}", self.did_hash));
            if p.exists() {
                let _ = std::fs::remove_file(&p);
            }
        }
        if let Ok(db_path) = account_db_path(&self.storage_root, &self.normalized_did) {
            for candidate in [
                db_path.clone(),
                PathBuf::from(format!("{}-wal", db_path.display())),
                PathBuf::from(format!("{}-shm", db_path.display())),
            ] {
                if candidate.exists() {
                    let _ = std::fs::remove_file(&candidate);
                }
            }
        }
        let _ = self.keystore.delete_account_keys(self.did_hash.clone());
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn append_unverified_entry(&self, conversation_id: &str) {
        self.transport.append_unverified_entry(conversation_id);
    }

    pub fn status(&self) -> anyhow::Result<LabyrinthBackupStatus> {
        Ok(self.sdk.labyrinth_status()?)
    }

    pub fn setup_recovery_code(&self) -> anyhow::Result<String> {
        Ok(self.sdk.setup_recovery_code()?)
    }

    pub fn restore_recovery_code(&self, code: &str) -> anyhow::Result<LabyrinthBackupStatus> {
        Ok(self.sdk.restore_with_recovery_code(code)?)
    }

    pub fn initiate_otc(&self) -> anyhow::Result<OtcPairingOffer> {
        Ok(self.sdk.initiate_otc_pairing()?)
    }

    pub fn start_otc(&self, six_digit_code: &str) -> anyhow::Result<OtcInitiatedSession> {
        Ok(self.sdk.start_otc_pairing(six_digit_code)?)
    }

    pub fn start_otc_with_generated_code(&self) -> anyhow::Result<OtcInitiatedPairing> {
        Ok(self.sdk.start_otc_pairing_with_generated_code()?)
    }

    pub fn list_pending_otc_sessions(&self) -> anyhow::Result<Vec<PendingOtcSessionInfo>> {
        Ok(self.sdk.list_pending_otc_sessions()?)
    }

    pub fn poll_otc(&self, six_digit_code: &str) -> anyhow::Result<OtcPairingPollOutcome> {
        Ok(self.sdk.poll_otc_pairing(six_digit_code)?)
    }

    pub fn cancel_otc(&self) -> anyhow::Result<()> {
        Ok(self.sdk.cancel_otc_pairing()?)
    }

    pub fn respond_otc(
        &self,
        session_id_hex: &str,
        six_digit_code: Option<&str>,
    ) -> anyhow::Result<()> {
        Ok(self
            .sdk
            .respond_otc_pairing(session_id_hex, six_digit_code)?)
    }

    pub fn complete_otc(&self, six_digit_code: &str) -> anyhow::Result<OtcPairingCompletion> {
        Ok(self.sdk.complete_otc_pairing(six_digit_code)?)
    }

    pub fn propose_peer_repin(&self, peer_did: &str) -> anyhow::Result<PeerRepinProposalInfo> {
        Ok(self.sdk.propose_peer_repin(peer_did)?)
    }

    pub fn repin_peer(&self, peer_did: &str, confirmed_head: Vec<u8>) -> anyhow::Result<()> {
        Ok(self.sdk.repin_peer(peer_did, confirmed_head)?)
    }

    pub fn set_witness_endpoint(&self, endpoint: Option<String>) -> anyhow::Result<()> {
        Ok(self.sdk.set_witness_endpoint(endpoint)?)
    }

    pub fn cross_check_witness_for_did(
        &self,
        did: &str,
        pds_devices: &BTreeMap<String, Vec<u8>>,
    ) -> anyhow::Result<WitnessCrossCheckReport> {
        Ok(self.sdk.cross_check_witness_for_did(did, pds_devices)?)
    }

    pub fn check_own_witness(&self) -> anyhow::Result<WitnessCrossCheckReport> {
        let devices = self.list_devices()?;
        let pds_devices: BTreeMap<String, Vec<u8>> = devices
            .into_iter()
            .filter(|d| {
                d.status != "revoked"
                    && d.status != "witness_only"
                    && d.signature_public_key.len() == 32
            })
            .map(|d| (d.device_id, d.signature_public_key))
            .collect();
        self.cross_check_witness_for_did(&self.normalized_did, &pds_devices)
    }

    pub fn verify_and_reindex_history(&self, conversation_id: &str) -> anyhow::Result<u32> {
        Ok(self.sdk.verify_and_reindex_history(conversation_id)?)
    }

    pub fn get_read_state(
        &self,
        conversation_id: &str,
    ) -> anyhow::Result<Option<MailboxReadStateRecord>> {
        Ok(self.sdk.get_read_state(conversation_id)?)
    }

    pub fn advance_read_state(
        &self,
        conversation_id: &str,
        candidate_seq: u64,
    ) -> anyhow::Result<MailboxReadStateRecord> {
        Ok(self
            .sdk
            .advance_read_state(conversation_id, candidate_seq)?)
    }

    pub fn list_read_states(&self) -> anyhow::Result<Vec<MailboxReadStateRecord>> {
        Ok(self.sdk.list_read_states()?)
    }

    pub fn leave_conversation(
        &self,
        conversation_id: &str,
    ) -> anyhow::Result<LeaveConversationOutcome> {
        Ok(self.sdk.leave_conversation(conversation_id)?)
    }

    pub fn fulfill_pending_group_leaves(&self) -> anyhow::Result<u32> {
        Ok(self.sdk.fulfill_pending_group_leaves()?)
    }

    pub fn replenish_key_packages(&self, count: u32) -> anyhow::Result<u32> {
        Ok(self.sdk.replenish_key_packages(count)?)
    }

    pub fn create_invite_link(
        &self,
        input: CreateInviteLinkInput,
    ) -> anyhow::Result<InviteLinkInfo> {
        Ok(self.sdk.create_invite_link(input)?)
    }

    pub fn redeem_invite_link(
        &self,
        raw_url_or_fragment: &str,
    ) -> anyhow::Result<RedeemInviteLinkResult> {
        Ok(self.sdk.redeem_invite_link(raw_url_or_fragment)?)
    }

    pub fn upload_conversation_attachment(
        &self,
        conversation_id: &str,
        plaintext: Vec<u8>,
        mime_type: String,
    ) -> anyhow::Result<UploadedConversationAttachment> {
        Ok(self
            .sdk
            .upload_conversation_attachment(conversation_id, plaintext, mime_type)?)
    }

    pub fn download_space_blob(
        &self,
        space_uri: &str,
        repo_did: &str,
        cid: &str,
    ) -> anyhow::Result<Vec<u8>> {
        let space_trimmed = space_uri.trim();
        let repo_trimmed = repo_did.trim();
        let cid_trimmed = cid.trim();
        if space_trimmed.is_empty() || repo_trimmed.is_empty() || cid_trimmed.is_empty() {
            anyhow::bail!(
                "Space attachment locator requires non-empty space_uri, repo_did, and cid"
            );
        }
        let pds_endpoint = self
            .transport
            .pds_endpoint
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "https://swan.place".to_string());
        let mut parsed = reqwest::Url::parse(&format!(
            "{}/xrpc/com.atproto.space.getBlob",
            pds_endpoint.trim_end_matches('/')
        ))?;
        parsed
            .query_pairs_mut()
            .append_pair("space", space_trimmed)
            .append_pair("repo", repo_trimmed)
            .append_pair("cid", cid_trimmed);
        let resp = self.transport.execute_http(PlatformHttpRequest {
            method: "GET".to_string(),
            url: parsed.to_string(),
            headers: Vec::new(),
            body: None,
        })?;
        if resp.status < 200 || resp.status >= 300 {
            let text = String::from_utf8_lossy(&resp.body);
            anyhow::bail!(
                "com.atproto.space.getBlob returned HTTP {}: {}",
                resp.status,
                text
            );
        }
        Ok(resp.body)
    }

    pub fn revoke_device(
        &self,
        target_device_id: &str,
    ) -> anyhow::Result<LabyrinthRevocationOutcome> {
        Ok(self.sdk.revoke_labyrinth_device(target_device_id)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn partridge_request_uses_method_scoped_service_auth() {
        use axum::{extract::Query, http::HeaderMap, routing::get, Json, Router};
        const METHOD: &str = "blue.catbird.partridge.getRecoveryShareCapabilities";
        const AUDIENCE: &str = "did:web:delivery.test";
        let pds = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let delivery = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pds_url = format!("http://{}", pds.local_addr().unwrap());
        let delivery_url = format!("http://{}", delivery.local_addr().unwrap());

        let issuer = Router::new().route(
            "/xrpc/com.atproto.server.getServiceAuth",
            get(
                |headers: HeaderMap, Query(query): Query<HashMap<String, String>>| async move {
                    assert_eq!(headers["authorization"], "Bearer test-pds-token");
                    assert_eq!(query.get("aud").map(String::as_str), Some(AUDIENCE));
                    assert_eq!(query.get("lxm").map(String::as_str), Some(METHOD));
                    Json(serde_json::json!({"token": "test-method-token"}))
                },
            ),
        );
        let service = Router::new().route(
            &format!("/xrpc/{METHOD}"),
            get(|headers: HeaderMap| async move {
                assert_eq!(headers["authorization"], "Bearer test-method-token");
                "ok"
            }),
        );
        let pds_service = service.clone();
        let pds_task =
            tokio::spawn(async move { axum::serve(pds, issuer.merge(pds_service)).await.unwrap() });
        let ds_task = tokio::spawn(async move { axum::serve(delivery, service).await.unwrap() });
        for delivery_url in [&delivery_url, &pds_url] {
            let transport = CliPlatformTransport::new();
            transport.configure_endpoints(&pds_url, delivery_url, AUDIENCE);
            transport.set_bearer_token(Some("test-pds-token".into()));
            let request = PlatformHttpRequest {
                method: "GET".into(),
                url: format!("{delivery_url}/xrpc/{METHOD}"),
                headers: Vec::new(),
                body: None,
            };
            let response = tokio::task::spawn_blocking(move || transport.execute_http(request))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(response.status, 200);
            assert_eq!(response.body, b"ok");
        }
        pds_task.abort();
        ds_task.abort();
    }

    #[test]
    fn diagnostics_use_the_enrolled_device_and_propagate_authorization_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let client = CliUnifiedMlsClient::open_live_for_testing(
            tmp.path().into(),
            "did:plc:z72i7hdynmk6r22z27h6tvur",
            true,
        )
        .unwrap();
        let sdk = client.sdk();
        let cid = uuid::Uuid::new_v4().to_string();
        assert!(sdk.available_key_package_count().is_err());
        assert!(sdk.signed_conversation_state(&cid).is_err());
        client.enroll_with_fixture_grant().unwrap();
        assert!(sdk.available_key_package_count().unwrap() > 0);
        sdk.create_group(
            &cid,
            "did:web:chat.catbird.blue",
            vec![],
            Some("diagnostics".into()),
            None,
        )
        .unwrap();
        let state = sdk.signed_conversation_state(&cid).unwrap();
        assert_eq!(state["state"]["coordinates"]["conversationId"], cid);
        assert_eq!(sdk.confirmed_tree_hash(&cid).unwrap().len(), 32);
        client
            .transport
            .mock_space_store
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .reject_diagnostic_reads = true;
        assert!(sdk
            .available_key_package_count()
            .unwrap_err()
            .to_string()
            .contains("NotAuthorized"));
        assert!(sdk
            .signed_conversation_state(&cid)
            .unwrap_err()
            .to_string()
            .contains("NotAuthorized"));
    }

    #[test]
    fn pending_enrollment_requires_approval_before_archive_setup() {
        let tmp = tempfile::tempdir().unwrap();
        let client = CliUnifiedMlsClient::open_for_testing(
            tmp.path().to_owned(),
            "did:plc:z72i7hdynmk6r22z27h6tvur",
            true,
        )
        .unwrap();
        let store = client.transport.mock_space_store.as_ref().unwrap();
        store.lock().unwrap().enrollment_requires_approval = true;
        client.enroll_with_fixture_grant().unwrap();
        assert!(client.is_device_pending_approval().unwrap());
        let error = client.prepare_approved_archive().unwrap_err();
        assert!(error
            .to_string()
            .contains(&format!("catmos device approve {}", client.device_id())));
        assert!(store.lock().unwrap().spaces.is_empty());
        store.lock().unwrap().enrollment_requires_approval = false;
        client.enroll_with_fixture_grant().unwrap();
        assert!(!client.is_device_pending_approval().unwrap());
        assert!(client.prepare_approved_archive().unwrap().is_some());
    }

    #[test]
    fn missing_session_grant_refuses_enrollment_and_leaves_opt_in_unset() {
        let tmp = tempfile::tempdir().unwrap();
        let did = "did:plc:catmoscliunified00001";
        let client =
            CliUnifiedMlsClient::open_for_testing(tmp.path().to_owned(), did, true).unwrap();
        assert!(client.enable_and_enroll(&[]).is_err());
        assert!(!CliUnifiedMlsClient::is_opted_in(tmp.path(), did));
    }

    #[test]
    fn cli_unified_client_enforces_ctl2_and_completes_labyrinth_flows() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let did = "did:plc:catmoscliunified00001";
        assert!(!CliUnifiedMlsClient::is_opted_in(tmp.path(), did));

        // Seed a legacy non-UUIDv4 `.device` file and verify migration to canonical lowercase UUIDv4.
        let did_hash = account_did_hash_hex(did).expect("did hash");
        let opt_dir = tmp.path().join("mls-opt-in");
        std::fs::create_dir_all(&opt_dir).expect("mkdir mls-opt-in");
        std::fs::write(
            opt_dir.join(format!("{did_hash}.device")),
            b"catmos-cli-not-a-uuid",
        )
        .expect("seed legacy device file");

        let client = CliUnifiedMlsClient::open_for_testing(tmp.path().to_path_buf(), did, true)
            .expect("open unified client");
        let (receipt, status) = client.enroll_with_fixture_grant().expect("enroll");
        let parsed_uuid =
            uuid::Uuid::parse_str(&receipt.device_id).expect("device_id must be valid UUID");
        assert_eq!(parsed_uuid.get_version_num(), 4);
        assert_eq!(receipt.device_id, parsed_uuid.hyphenated().to_string());
        assert!(CliUnifiedMlsClient::is_opted_in(tmp.path(), did));
        assert!(receipt.labyrinth_backup_enabled);
        assert_eq!(status.epoch_seq, 1);

        let code = client.setup_recovery_code().expect("recovery code");
        assert_eq!(
            code.chars().filter(|c| c.is_ascii_alphanumeric()).count(),
            40
        );

        let after_restore = client.restore_recovery_code(&code).expect("restore");
        assert_eq!(after_restore.epoch_seq, 2);

        let offer = client.initiate_otc().expect("initiate OTC");
        let otc_done = client
            .complete_otc(&offer.six_digit_code)
            .expect("complete PQ OTC");
        assert_eq!(otc_done.initiator_mlkem768_ek_len, 1184);
        assert_eq!(otc_done.responder_mlkem768_ct_len, 1088);
        assert_eq!(otc_done.new_epoch_seq, 3);
    }

    #[test]
    fn cli_unified_client_restores_recovery_code_on_fresh_device_from_space_records() {
        let shared_transport = Arc::new(CliPlatformTransport::new_mock(true, true));
        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";

        let dev_a_dir = tempfile::tempdir().expect("dev_a tempdir");
        let dev_a = CliUnifiedMlsClient::open_inner(
            dev_a_dir.path().to_path_buf(),
            did,
            "did:web:chat.catbird.blue".to_string(),
            "https://chat.catbird.blue".to_string(),
            "https://swan.place".to_string(),
            Arc::new(CliPlatformKeyStore::new_in_memory()),
            shared_transport.clone(),
        )
        .expect("open dev_a");
        let (_receipt, status_a) = dev_a.enroll_with_fixture_grant().expect("enroll dev_a");
        assert_eq!(status_a.epoch_seq, 1);
        let code = dev_a.setup_recovery_code().expect("recovery code on dev_a");

        // Fresh Device B has empty local SQLite storage and restores purely via Space listRecords.
        shared_transport
            .mock_space_store
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .enrollment_requires_approval = true;
        let dev_b_dir = tempfile::tempdir().expect("dev_b tempdir");
        let dev_b = CliUnifiedMlsClient::open_inner(
            dev_b_dir.path().to_path_buf(),
            did,
            "did:web:chat.catbird.blue".to_string(),
            "https://chat.catbird.blue".to_string(),
            "https://swan.place".to_string(),
            Arc::new(CliPlatformKeyStore::new_in_memory()),
            shared_transport,
        )
        .expect("open dev_b");
        let (_receipt_b, _) = dev_b.enroll_with_fixture_grant().expect("enroll dev_b");
        assert!(dev_b.is_device_pending_approval().unwrap());
        assert!(dev_b.prepare_approved_archive().is_err());
        let restored_b = dev_b
            .restore_recovery_code(&code)
            .expect("restore on fresh dev_b from Space listRecords");
        assert!(restored_b.epoch_seq >= 2);
    }

    #[test]
    fn live_mock_proves_control_receipts_are_required() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let transport = Arc::new(CliPlatformTransport::new_mock(true, false));
        let client = CliUnifiedMlsClient::open_inner(
            tmp.path().to_path_buf(),
            did,
            "did:web:chat.catbird.blue".to_string(),
            "https://chat.catbird.blue".to_string(),
            "https://swan.place".to_string(),
            Arc::new(CliPlatformKeyStore::new_in_memory()),
            transport.clone(),
        )
        .expect("open live client");
        client
            .enroll_with_fixture_grant()
            .expect("enroll live client");
        transport.omit_next_control_receipt();
        let error = client
            .sdk()
            .create_group(
                &uuid::Uuid::new_v4().to_string(),
                "did:web:chat.catbird.blue",
                Vec::new(),
                Some("receipt control".to_string()),
                None,
            )
            .expect_err("Task 5 must reject a receiptless creation answer");
        let msg = error.to_string();
        assert!(
            msg.contains("sequencerReceipt") || msg.contains("CreationEntryUnverified"),
            "unexpected strict-receipt error: {error}"
        );
    }

    #[test]
    fn cli_unified_client_lists_named_device_downloads_space_blob_and_retires_cleanly() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let client = CliUnifiedMlsClient::open_for_testing(tmp.path().to_path_buf(), did, true)
            .expect("open unified client");
        let (receipt, _) = client.enroll_with_fixture_grant().expect("enroll");
        client
            .set_local_device_name(Some("MacBook CLI"))
            .expect("persist local device name");

        let devices = client.list_devices().expect("list devices");
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].device_id, receipt.device_id);
        assert_eq!(devices[0].device_name.as_deref(), Some("MacBook CLI"));
        assert!(devices[0].is_current_device);
        assert!(
            !client
                .is_device_pending_approval()
                .expect("pending approval check"),
            "active enrolled device must not report pending approval"
        );

        let space_uri =
            format!("at://{did}/blue.catbird.partridge.conversation/convo-attachment-test");
        let sample_ciphertext = b"encrypted-space-attachment-bytes".to_vec();
        let upload_resp = client
            .transport
            .execute_http(PlatformHttpRequest {
                method: "POST".to_string(),
                url: format!(
                    "https://swan.place/xrpc/com.atproto.space.uploadBlob?space={}",
                    url::form_urlencoded::byte_serialize(space_uri.as_bytes()).collect::<String>()
                ),
                headers: Vec::new(),
                body: Some(sample_ciphertext.clone()),
            })
            .expect("mock space uploadBlob");
        assert_eq!(upload_resp.status, 200);
        let uploaded_json: serde_json::Value =
            serde_json::from_slice(&upload_resp.body).expect("decode uploadBlob json");
        let cid = uploaded_json["cid"].as_str().expect("cid");

        let fetched_blob = client
            .download_space_blob(&space_uri, did, cid)
            .expect("download_space_blob roundtrip");
        assert_eq!(fetched_blob, sample_ciphertext);
        assert!(
            client.download_space_blob("", did, cid).is_err(),
            "empty space_uri must fail closed"
        );
        assert!(
            client
                .download_space_blob(&space_uri, did, "bafkreimissing")
                .is_err(),
            "missing Space blob CID must fail closed"
        );

        let first_dev_id = client.device_id().to_string();
        client.logout_and_retire().expect("logout_and_retire");
        assert!(!CliUnifiedMlsClient::is_opted_in(tmp.path(), did));

        let reopened = CliUnifiedMlsClient::open_for_testing(tmp.path().to_path_buf(), did, true)
            .expect("reopen after retire");
        assert_ne!(
            reopened.device_id(),
            first_dev_id,
            "logout_and_retire must rotate the local UUIDv4 device identifier on next open"
        );
    }

    #[test]
    fn cli_keystore_fails_closed_when_os_keyring_unavailable() {
        let store = CliPlatformKeyStore::new_simulated_unavailable("secret-service bus locked");
        let err = store
            .load_or_create_db_key("0123456789abcdef".to_string())
            .expect_err("locked OS keyring must fail closed without ephemeral RAM fallback");
        assert!(err.to_string().contains("fail-closed"), "{err}");
        assert!(store
            .store_signature_keypair("mls-signer:test".to_string(), vec![1, 2, 3])
            .is_err());
        assert!(store
            .load_signature_keypair("mls-signer:test".to_string())
            .is_err());
        assert!(store
            .delete_account_keys("0123456789abcdef".to_string())
            .is_err());
    }

    #[test]
    fn loopback_enrollment_and_signed_inventory_roundtrip() {
        use axum::extract::{Query, State};
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use base64::Engine as _;
        use openmls::prelude::{OpenMlsCrypto as _, OpenMlsProvider as _, SignatureScheme};
        use sha2::{Digest as _, Sha256};
        use std::collections::{HashMap, HashSet};

        const ACTOR: &str = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
        const AUDIENCE: &str = "did:web:package-delivery.example";
        const INITIAL_REPLENISH_COUNT: usize = 16;

        fn decode_b64_field(value: &serde_json::Value) -> Vec<u8> {
            let raw = value
                .as_str()
                .or_else(|| value.get("$bytes").and_then(|v| v.as_str()))
                .expect("base64 string or $bytes");
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(raw)
                .or_else(|_| base64::engine::general_purpose::STANDARD.decode(raw))
                .expect("valid base64")
        }

        #[derive(Default)]
        struct GatewayState {
            session: String,
            issued: HashMap<String, String>,
            device: Option<serde_json::Value>,
            records: HashSet<String>,
            uploads: usize,
            reads: usize,
        }

        let state = Arc::new(Mutex::new(GatewayState {
            session: "loopback-fixture-session-token".to_string(),
            ..Default::default()
        }));

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");

        let (origin, server_handle) = rt.block_on(async {
            let app = Router::new()
                .route(
                    "/xrpc/com.atproto.server.getServiceAuth",
                    get(
                        |State(st): State<Arc<Mutex<GatewayState>>>,
                         headers: HeaderMap,
                         Query(q): Query<HashMap<String, String>>| async move {
                            let mut guard = st.lock().unwrap();
                            let auth = headers
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            assert_eq!(auth, format!("Bearer {}", guard.session));
                            assert_eq!(q.get("aud").map(String::as_str), Some(AUDIENCE));
                            let lxm = q.get("lxm").cloned().expect("lxm query param");
                            let token = format!("svc-token-{}-{}", guard.issued.len(), lxm);
                            guard.issued.insert(token.clone(), lxm);
                            (StatusCode::OK, Json(serde_json::json!({ "token": token })))
                        },
                    ),
                )
                .route(
                    "/xrpc/com.atproto.space.getSpace",
                    get(|| async {
                        (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({ "error": "InvalidRequest" })),
                        )
                    }),
                )
                .route(
                    "/xrpc/com.atproto.repo.createRecord",
                    post(
                        |State(st): State<Arc<Mutex<GatewayState>>>,
                         headers: HeaderMap,
                         Json(body): Json<serde_json::Value>| async move {
                            let mut guard = st.lock().unwrap();
                            let auth = headers
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            assert_eq!(auth, format!("Bearer {}", guard.session));
                            assert_eq!(body["repo"].as_str(), Some(ACTOR));
                            let collection = body["collection"].as_str().unwrap().to_string();
                            let rkey = body["rkey"].as_str().unwrap().to_string();
                            guard.records.insert(collection.clone());
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "uri": format!("at://{ACTOR}/{collection}/{rkey}")
                                })),
                            )
                        },
                    ),
                )
                .route(
                    "/xrpc/blue.catbird.chat.enrollDevice",
                    post(
                        |State(st): State<Arc<Mutex<GatewayState>>>,
                         headers: HeaderMap,
                         Json(body): Json<serde_json::Value>| async move {
                            let mut guard = st.lock().unwrap();
                            let bearer = headers
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .and_then(|v| v.strip_prefix("Bearer "))
                                .expect("bearer auth");
                            assert_eq!(
                                guard.issued.remove(bearer).as_deref(),
                                Some("blue.catbird.chat.enrollDevice")
                            );
                            let dev = &body["signedRequest"]["body"];
                            assert_eq!(dev["actorDid"].as_str(), Some(ACTOR));
                            assert_eq!(dev["keyPackages"].as_array().map(Vec::len), Some(2));
                            let key = decode_b64_field(&dev["signaturePublicKey"]);
                            assert_eq!(key.len(), 32);
                            assert_eq!(
                                decode_b64_field(&dev["keyId"]),
                                Sha256::digest(&key).to_vec()
                            );
                            let enrolled = serde_json::json!({
                                "deviceId": dev["deviceId"],
                                "keyId": dev["keyId"],
                                "signaturePublicKey": dev["signaturePublicKey"],
                                "status": "active",
                                "authGeneration": 1,
                            });
                            guard.device = Some(enrolled.clone());
                            (StatusCode::OK, Json(serde_json::json!({ "device": enrolled })))
                        },
                    ),
                )
                .route(
                    "/xrpc/blue.catbird.chat.publishDirectRequestKeys",
                    post(
                        |State(st): State<Arc<Mutex<GatewayState>>>, headers: HeaderMap| async move {
                            let mut guard = st.lock().unwrap();
                            let bearer = headers
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .and_then(|v| v.strip_prefix("Bearer "))
                                .expect("bearer auth");
                            assert_eq!(
                                guard.issued.remove(bearer).as_deref(),
                                Some("blue.catbird.chat.publishDirectRequestKeys")
                            );
                            (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
                        },
                    ),
                )
                .route(
                    "/xrpc/blue.catbird.chat.replenishKeyPackages",
                    post(
                        |State(st): State<Arc<Mutex<GatewayState>>>,
                         headers: HeaderMap,
                         Json(body): Json<serde_json::Value>| async move {
                            let mut guard = st.lock().unwrap();
                            let bearer = headers
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .and_then(|v| v.strip_prefix("Bearer "))
                                .expect("bearer auth");
                            assert_eq!(
                                guard.issued.remove(bearer).as_deref(),
                                Some("blue.catbird.chat.replenishKeyPackages")
                            );
                            let packages = body["signedRequest"]["body"]["keyPackages"]
                                .as_array()
                                .expect("keyPackages array");
                            assert_eq!(packages.len(), INITIAL_REPLENISH_COUNT);
                            for pkg in packages {
                                assert!(!decode_b64_field(&pkg["keyPackageRef"]).is_empty());
                            }
                            guard.uploads += packages.len();
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({ "acceptedCount": packages.len() })),
                            )
                        },
                    ),
                )
                .route(
                    "/xrpc/blue.catbird.chat.getOwnDevices",
                    get(
                        |State(st): State<Arc<Mutex<GatewayState>>>,
                         headers: HeaderMap,
                         uri: axum::http::Uri| async move {
                            let mut guard = st.lock().unwrap();
                            let bearer = headers
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .and_then(|v| v.strip_prefix("Bearer "))
                                .expect("bearer auth");
                            assert_eq!(
                                guard.issued.remove(bearer).as_deref(),
                                Some("blue.catbird.chat.getOwnDevices")
                            );
                            let claim = decode_b64_field(&serde_json::Value::String(
                                headers
                                    .get("catbird-chat-read")
                                    .expect("catbird-chat-read header")
                                    .to_str()
                                    .unwrap()
                                    .to_string(),
                            ));
                            let proof = decode_b64_field(&serde_json::Value::String(
                                headers
                                    .get("catbird-chat-read-signature")
                                    .expect("catbird-chat-read-signature header")
                                    .to_str()
                                    .unwrap()
                                    .to_string(),
                            ));
                            let fields: serde_json::Value =
                                serde_json::from_slice(&claim).expect("read claim json");
                            let device = guard.device.clone().expect("enrolled device");
                            assert_eq!(fields["did"].as_str(), Some(ACTOR));
                            assert_eq!(fields["deviceId"], device["deviceId"]);
                            assert_eq!(
                                fields["nsid"].as_str(),
                                Some("blue.catbird.chat.getOwnDevices")
                            );
                            assert_eq!(
                                fields["query"].as_str(),
                                Some(uri.query().unwrap_or(""))
                            );
                            let pub_key = decode_b64_field(&device["signaturePublicKey"]);
                            let mut transcript = b"CATBIRD-CHAT-READ\0".to_vec();
                            transcript.extend_from_slice(&claim);
                            let provider = openmls_libcrux_crypto::Provider::default();
                            provider
                                .crypto()
                                .verify_signature(
                                    SignatureScheme::ED25519,
                                    &transcript,
                                    &pub_key,
                                    &proof,
                                )
                                .expect("valid Ed25519 CATBIRD-CHAT-READ signature");
                            guard.reads += 1;
                            let mut dev_with_count = device;
                            dev_with_count["availablePackageCount"] =
                                serde_json::json!(guard.uploads + 2);
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "items": [{ "device": dev_with_count }],
                                    "hasMore": false,
                                })),
                            )
                        },
                    ),
                )
                .with_state(Arc::clone(&state));

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind loopback gateway");
            let addr = listener.local_addr().expect("gateway local_addr");
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (format!("http://{addr}"), handle)
        });

        let tmp = tempfile::tempdir().expect("tempdir");
        let client = CliUnifiedMlsClient::open_inner(
            tmp.path().to_path_buf(),
            ACTOR,
            AUDIENCE.to_string(),
            origin.clone(),
            origin,
            Arc::new(CliPlatformKeyStore::new_in_memory()),
            Arc::new(CliPlatformTransport::new()),
        )
        .expect("open_inner");
        client.set_bearer_token(Some("loopback-fixture-session-token".to_string()));
        let scopes: Vec<String> = vec![
            "atproto",
            "blob:*/*",
            "repo:blue.catbird.partridge.mailboxKeys",
            "repo:blue.catbird.chat.device?action=create",
            "repo:blue.catbird.chat.deviceRevocation?action=create",
            "space:blue.catbird.partridge.mailbox?collection=*&manage=create&manage=delete",
            "space:blue.catbird.partridge.conversation?authority=*&collection=*",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let (receipt, _status) = client
            .enable_and_enroll(&scopes)
            .expect("first enable_and_enroll");
        {
            let guard = state.lock().unwrap();
            assert_eq!(
                guard.device.as_ref().and_then(|d| d["deviceId"].as_str()),
                Some(receipt.device_id.as_str())
            );
            assert_eq!(guard.uploads, INITIAL_REPLENISH_COUNT);
            assert!(guard.records.contains("blue.catbird.chat.device"));
            assert!(guard.records.contains("blue.catbird.chat.declaration"));
            assert_eq!(guard.records.len(), 2);
        }

        let available = client
            .sdk()
            .available_key_package_count()
            .expect("available_key_package_count");
        assert_eq!(available as usize, INITIAL_REPLENISH_COUNT + 2);
        assert_eq!(state.lock().unwrap().reads, 1);

        let (receipt2, _status2) = client
            .enable_and_enroll(&scopes)
            .expect("idempotent second enable_and_enroll");
        assert_eq!(receipt2.device_id, receipt.device_id);
        assert_eq!(state.lock().unwrap().uploads, INITIAL_REPLENISH_COUNT);

        server_handle.abort();
    }

    #[tokio::test]
    async fn platform_transport_enforces_https_redirects_and_bounded_reads() {
        use axum::http::StatusCode;
        use axum::routing::get;
        use axum::Router;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sink_hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&sink_hits);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route(
                "/xrpc/com.atproto.test.redirect",
                get(|| async { (StatusCode::FOUND, [("location", "/sink")]) }),
            )
            .route(
                "/sink",
                get(move || {
                    let counter = Arc::clone(&counter);
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        "redirected"
                    }
                }),
            )
            .route(
                "/xrpc/com.atproto.test.oversized",
                get(|| async { "x".repeat(256) }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let base = format!("http://{addr}");

        // 1. Non-HTTPS remote URL rejected before network or auth attachment.
        let transport = CliPlatformTransport::try_new().unwrap();
        transport.set_bearer_token(Some("secret-token".into()));
        let remote_err = tokio::task::spawn_blocking(move || {
            transport.execute_http(PlatformHttpRequest {
                method: "GET".into(),
                url: "http://remote.example/xrpc/com.atproto.server.getSession".into(),
                headers: Vec::new(),
                body: None,
            })
        })
        .await
        .unwrap()
        .unwrap_err();
        assert!(remote_err.to_string().contains("https://"), "{remote_err}");

        // 2. Loopback rejected when allow_loopback is explicitly disabled.
        let transport = CliPlatformTransport::try_new().unwrap();
        transport.set_allow_loopback(false);
        let base_clone = base.clone();
        let loopback_err = tokio::task::spawn_blocking(move || {
            transport.execute_http(PlatformHttpRequest {
                method: "GET".into(),
                url: format!("{base_clone}/xrpc/com.atproto.test.oversized"),
                headers: Vec::new(),
                body: None,
            })
        })
        .await
        .unwrap()
        .unwrap_err();
        assert!(
            loopback_err.to_string().contains("loopback"),
            "{loopback_err}"
        );

        // 3. Redirect rejected without following to /sink.
        let transport = CliPlatformTransport::try_new().unwrap();
        let base_clone = base.clone();
        let redir_err = tokio::task::spawn_blocking(move || {
            transport.execute_http(PlatformHttpRequest {
                method: "GET".into(),
                url: format!("{base_clone}/xrpc/com.atproto.test.redirect"),
                headers: Vec::new(),
                body: None,
            })
        })
        .await
        .unwrap()
        .unwrap_err();
        assert!(redir_err.to_string().contains("redirect"), "{redir_err}");
        assert_eq!(sink_hits.load(Ordering::SeqCst), 0);

        // 4. Oversized response rejected when exceeding cap.
        let mut transport = CliPlatformTransport::try_new().unwrap();
        transport.set_max_response_bytes(128);
        let size_err = tokio::task::spawn_blocking(move || {
            transport.execute_http(PlatformHttpRequest {
                method: "GET".into(),
                url: format!("{base}/xrpc/com.atproto.test.oversized"),
                headers: Vec::new(),
                body: None,
            })
        })
        .await
        .unwrap()
        .unwrap_err();
        assert!(size_err.to_string().contains("size limit"), "{size_err}");

        server.abort();
    }
}
