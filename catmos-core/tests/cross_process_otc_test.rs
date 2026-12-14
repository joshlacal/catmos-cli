//! Mandatory A2 cross-process OTC integration test.
//!
//! Proves that two separate `CatbirdMlsClient` instances opened sequentially against the
//! same SQLCipher DB path on disk (simulating two separate `catmos` CLI process invocations)
//! complete hybrid PQ (`CPace + ML-KEM-768`) live OTC pairing cleanly via SQLCipher-persisted
//! `pending_otc_initiator` state:
//! 1. Process 1 opens `CatbirdMlsClient` for Device B, calls `start_otc_pairing_with_generated_code`
//!    (or `start_otc_pairing`), and drops completely (wiping all in-memory state).
//! 2. Existing enrolled Device A discovers the pending session via `list_pending_otc_sessions`
//!    and replies via `respond_otc_pairing`.
//! 3. Process 2 opens a brand-new `CatbirdMlsClient` against the exact same SQLCipher DB path
//!    and completes pairing via `complete_otc_pairing` / `poll_otc_pairing`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use atproto_spaces::{
    http_signature::{verify_credential_request, SpaceRequestHeaders},
    kem::{decapsulate_p256, decode_p256_did_key, encode_p256_did_key, P256SecretKey},
    lthash::{compute_dagcbor_cid, LtHash},
    mac::{
        parse_accept_signature, sign_commit_mac, sign_record_mac, MacProfile,
        SpaceMacResponseHeaders, ACCEPT_SIGNATURE_HEADER, SIGNATURE_HEADER, SIGNATURE_INPUT_HEADER,
    },
    star::{validate_canonical_dagcbor_record, write_star_repo, StarRecordEntry},
    tokens::{
        mint_space_token, verify_space_token, SpaceKeyResolver, SpaceSigningKey, SpaceTokenClaims,
        SpaceTokenKind, SpaceVerifyingKey,
    },
    SpaceUri,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use catbird_mls::client::{
    CatbirdMlsClient, CatbirdMlsClientConfig, OtcPairingPollOutcome, PlatformHttpHeader,
    PlatformHttpRequest, PlatformHttpResponse, PlatformKeyStore, PlatformTransport,
    REQUIRED_LABYRINTH_OAUTH_SCOPES,
};
use catbird_mls::MLSError;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const ALICE: &str = "did:plc:catmoscliotaaaaaaaaaaaaa";
const DS_DID: &str = "did:web:ds.catmos.test";
const DS_URL: &str = "https://ds.catmos.test";
const PDS_URL: &str = "https://pds.catmos.test";
const PLC_URL: &str = "https://plc.directory/";
const MAILBOX_KEYS: &str = "blue.catbird.partridge.mailboxKeys";

fn all_scopes() -> Vec<String> {
    REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

/// Persistent keyring mock simulating the OS keyring across separate CLI processes.
#[derive(Default)]
struct PersistentKeyStore {
    map: Mutex<HashMap<String, Vec<u8>>>,
}

impl PlatformKeyStore for PersistentKeyStore {
    fn load_or_create_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
        Ok(self
            .map
            .lock()
            .unwrap()
            .entry(format!("db:{account_did_hash}"))
            .or_insert_with(|| vec![0x7b; 32])
            .clone())
    }

    fn load_signature_keypair(&self, key_id: String) -> Result<Option<Vec<u8>>, MLSError> {
        Ok(self.map.lock().unwrap().get(&key_id).cloned())
    }

    fn store_signature_keypair(&self, key_id: String, bytes: Vec<u8>) -> Result<(), MLSError> {
        self.map.lock().unwrap().insert(key_id, bytes);
        Ok(())
    }

    fn delete_account_keys(&self, account_did_hash: String) -> Result<(), MLSError> {
        self.map
            .lock()
            .unwrap()
            .retain(|k, _| !k.contains(&account_did_hash));
        Ok(())
    }

    fn load_cached_chat_dpop_token(&self, _: String) -> Result<Option<String>, MLSError> {
        Ok(None)
    }

    fn store_cached_chat_dpop_token(&self, _: String, _: String, _: i64) -> Result<(), MLSError> {
        Ok(())
    }
}

#[derive(Clone)]
struct StoredRecord {
    value: Value,
    dagcbor: Vec<u8>,
    cid: String,
}

#[derive(Clone)]
struct EnrolledDevice {
    device_id: String,
    key_id: String,
    signature_public_key_json: Value,
    auth_generation: i64,
    status: String,
}

type SpaceKey = (String, String, String, String);

#[derive(Default)]
struct MockWorldState {
    repo: BTreeMap<(String, String, String), StoredRecord>,
    space_records: BTreeMap<SpaceKey, StoredRecord>,
    space_ops: BTreeMap<(String, String), Vec<Value>>,
    space_revs: BTreeMap<(String, String), String>,
    created_spaces: BTreeSet<String>,
    spent_delegations: BTreeSet<String>,
    heads: HashMap<String, Vec<Value>>,
    devices: HashMap<String, Vec<EnrolledDevice>>,
    sequence: u64,
}

impl MockWorldState {
    fn next_seq(&mut self) -> u64 {
        self.sequence += 1;
        self.sequence
    }
}

#[derive(Clone)]
struct MockWorld {
    state: Arc<Mutex<MockWorldState>>,
}

struct MockKeys;

#[async_trait::async_trait(?Send)]
impl SpaceKeyResolver for MockKeys {
    async fn resolve_atproto_key(
        &self,
        issuer: &str,
        _: bool,
    ) -> atproto_spaces::Result<SpaceVerifyingKey> {
        let did = issuer.split('#').next().unwrap_or(issuer);
        Ok(SpaceSigningKey::from_p256_secret(&did_key(did, b"sign"), "#atproto").verifying_key())
    }
}

fn did_key(did: &str, purpose: &[u8]) -> P256SecretKey {
    for attempt in 0u32..128 {
        let mut h = Sha256::new();
        h.update(b"catmos-cli-cross-process-otc-test\0");
        h.update(purpose);
        h.update(did.as_bytes());
        h.update(attempt.to_be_bytes());
        if let Ok(secret) = P256SecretKey::from_slice(&h.finalize()) {
            return secret;
        }
    }
    panic!("fixture P-256 key derivation exhausted");
}

fn did_document(did: &str) -> Value {
    let sign_pub = encode_p256_did_key(&did_key(did, b"sign").public_key());
    let kem_pub = encode_p256_did_key(&did_key(did, b"kem").public_key());
    json!({
        "id": did,
        "verificationMethod": [
            {
                "id": format!("{did}#atproto"),
                "controller": did,
                "type": "Multikey",
                "publicKeyMultibase": sign_pub.strip_prefix("did:key:").unwrap(),
            },
            {
                "id": format!("{did}#atproto_kem"),
                "controller": did,
                "type": "Multikey",
                "publicKeyMultibase": kem_pub.strip_prefix("did:key:").unwrap(),
            },
        ],
        "service": [{
            "id": format!("{did}#atproto_pds"),
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": PDS_URL,
        }],
    })
}

fn to_stored_record(value: &Value) -> Result<StoredRecord, MLSError> {
    let raw = serde_json::to_vec(value).map_err(|e| MLSError::Internal(e.to_string()))?;
    let typed: petrel_core::Value =
        petrel_core::from_json(&raw).map_err(|e| MLSError::Internal(e.to_string()))?;
    let dagcbor =
        petrel_core::to_dag_cbor(&typed).map_err(|e| MLSError::Internal(e.to_string()))?;
    validate_canonical_dagcbor_record(&dagcbor).map_err(|e| MLSError::Internal(e.to_string()))?;
    let cid = compute_dagcbor_cid(&dagcbor).to_string();
    Ok(StoredRecord {
        value: value.clone(),
        dagcbor,
        cid,
    })
}

fn tid(seq: u64) -> String {
    const ALPHABET: &[u8; 32] = b"234567abcdefghijklmnopqrstuvwxyz";
    let value = (1u64 << 62) | seq;
    (0..13)
        .rev()
        .map(|i| ALPHABET[((value >> (5 * i)) & 31) as usize] as char)
        .collect()
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&raw[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_map(query: Option<&str>) -> BTreeMap<String, String> {
    query
        .unwrap_or_default()
        .split('&')
        .filter(|s| !s.is_empty())
        .filter_map(|p| {
            let (k, v) = p.split_once('=')?;
            Some((percent_decode(k), percent_decode(v)))
        })
        .collect()
}

fn json_resp(status: u16, value: Value) -> PlatformHttpResponse {
    PlatformHttpResponse {
        status,
        headers: vec![PlatformHttpHeader {
            name: "content-type".into(),
            value: "application/json".into(),
        }],
        body: serde_json::to_vec(&value).unwrap(),
    }
}

fn with_mac(mut resp: PlatformHttpResponse, mac: SpaceMacResponseHeaders) -> PlatformHttpResponse {
    resp.headers.push(PlatformHttpHeader {
        name: mac.covered_header_name.into(),
        value: mac.covered_header,
    });
    resp.headers.push(PlatformHttpHeader {
        name: SIGNATURE_INPUT_HEADER.into(),
        value: mac.signature_input,
    });
    resp.headers.push(PlatformHttpHeader {
        name: SIGNATURE_HEADER.into(),
        value: mac.signature,
    });
    resp.headers.push(PlatformHttpHeader {
        name: "vary".into(),
        value: ACCEPT_SIGNATURE_HEADER.into(),
    });
    resp
}

fn poll_now<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = std::pin::pin!(future);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("mock resolver unexpectedly suspended"),
    }
}

fn lthash_commitment(entries: &[(&SpaceKey, &StoredRecord)]) -> [u8; 32] {
    let mut h = LtHash::empty();
    for ((_, _, col, rkey), rec) in entries {
        let cid = rec.cid.parse().expect("valid CID");
        h.add_record(col, rkey, &cid);
    }
    h.commitment()
}

impl MockWorld {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(MockWorldState::default())),
        }
    }

    fn open_client(
        &self,
        did: &str,
        device_id: &str,
        storage_root: &Path,
        keystore: Arc<PersistentKeyStore>,
    ) -> Arc<CatbirdMlsClient> {
        let decl = to_stored_record(&json!({
            "$type": "blue.catbird.chat.declaration",
            "deliveryService": DS_DID,
            "allowIncoming": "all",
            "protocolVersion": "2",
            "createdAt": "2026-12-14T00:00:00.000Z",
        }))
        .unwrap();
        self.state
            .lock()
            .unwrap()
            .repo
            .entry((
                did.to_owned(),
                "blue.catbird.chat.declaration".to_owned(),
                "self".to_owned(),
            ))
            .or_insert(decl);

        let transport = Arc::new(MockTransport {
            did: did.to_owned(),
            state: Arc::clone(&self.state),
        });
        CatbirdMlsClient::open(
            CatbirdMlsClientConfig {
                storage_root: storage_root.display().to_string(),
                account_did: did.to_owned(),
                device_id: device_id.to_owned(),
                home_ds_did: DS_DID.to_owned(),
                home_ds_endpoint: DS_URL.to_owned(),
                pds_endpoint: PDS_URL.to_owned(),
            },
            keystore,
            catbird_mls::client::traits::in_memory_public_reads(transport),
            None,
        )
        .expect("open CatbirdMlsClient")
    }
}

struct MockTransport {
    did: String,
    state: Arc<Mutex<MockWorldState>>,
}

impl PlatformTransport for MockTransport {
    fn execute_http(&self, request: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        if let Some(did) = request.url.strip_prefix(PLC_URL) {
            return Ok(json_resp(200, did_document(&percent_decode(did))));
        }
        let (path, query) = request
            .url
            .split_once('?')
            .map_or((request.url.as_str(), None), |(p, q)| (p, Some(q)));
        let Some((base, nsid)) = path.rsplit_once("/xrpc/") else {
            return Ok(json_resp(404, json!({ "error": "NotFound" })));
        };
        let q = query_map(query);
        let body: Value = request
            .body
            .as_deref()
            .and_then(|b| serde_json::from_slice(b).ok())
            .unwrap_or(Value::Null);
        if nsid == "com.atproto.identity.resolveDid" {
            let did = q.get("did").cloned().unwrap_or_default();
            return Ok(json_resp(200, json!({ "didDoc": did_document(&did) })));
        }

        if base == PDS_URL {
            return self.handle_pds(nsid, &request, &q, &body);
        }
        if base == DS_URL {
            return self.handle_ds(nsid, &q, &body);
        }
        Ok(json_resp(404, json!({ "error": "NotFound" })))
    }

    fn connect_realtime_stream(&self, _: String, _: Option<i64>) -> Result<(), MLSError> {
        Ok(())
    }

    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
        Ok(())
    }
}

impl MockTransport {
    fn handle_pds(
        &self,
        nsid: &str,
        request: &PlatformHttpRequest,
        q: &BTreeMap<String, String>,
        body: &Value,
    ) -> Result<PlatformHttpResponse, MLSError> {
        let now_secs = chrono::Utc::now().timestamp().max(0) as u64;
        match nsid {
            "com.atproto.sync.getRecord" => {
                let did = q.get("did").cloned().unwrap_or_default();
                let col = q.get("collection").cloned().unwrap_or_default();
                let rkey = q.get("rkey").cloned().unwrap_or_default();
                let st = self.state.lock().unwrap();
                let mut entries: Vec<(String, Vec<u8>)> = st
                    .repo
                    .iter()
                    .filter(|((owner, _, _), _)| owner == &did)
                    .map(|((_, c, k), rec)| (format!("{c}/{k}"), rec.dagcbor.clone()))
                    .collect();
                let target_path = format!("{col}/{rkey}");
                let has_target = entries.iter().any(|(p, _)| p == &target_path);
                if !has_target && col != "blue.catbird.chat.declaration" {
                    return Ok(json_resp(404, json!({ "error": "RecordNotFound" })));
                }
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                let signing_key =
                    SpaceSigningKey::from_p256_secret(&did_key(&did, b"sign"), "#atproto");
                let (_, car) = catbird_mls::labyrinth::repo_proof::build_repo_proof_car_v1(
                    &did,
                    "3lb2zzzzzzzzz",
                    &entries,
                    &signing_key,
                )
                .map_err(|e| MLSError::Internal(e.to_string()))?;
                Ok(PlatformHttpResponse {
                    status: 200,
                    headers: vec![PlatformHttpHeader {
                        name: "content-type".into(),
                        value: "application/vnd.ipld.car".into(),
                    }],
                    body: car,
                })
            }
            "com.atproto.repo.createRecord" => {
                let key = (
                    body["repo"].as_str().unwrap_or_default().to_owned(),
                    body["collection"].as_str().unwrap_or_default().to_owned(),
                    body["rkey"].as_str().unwrap_or_default().to_owned(),
                );
                let mut st = self.state.lock().unwrap();
                if st.repo.contains_key(&key) {
                    return Ok(json_resp(400, json!({ "error": "InvalidRequest" })));
                }
                let rec = to_stored_record(&body["record"])?;
                let cid = rec.cid.clone();
                let uri = format!("at://{}/{}/{}", key.0, key.1, key.2);
                st.repo.insert(key, rec);
                Ok(json_resp(200, json!({ "uri": uri, "cid": cid })))
            }
            "com.atproto.repo.putRecord" => {
                let key = (
                    body["repo"].as_str().unwrap_or_default().to_owned(),
                    body["collection"].as_str().unwrap_or_default().to_owned(),
                    body["rkey"].as_str().unwrap_or_default().to_owned(),
                );
                let mut st = self.state.lock().unwrap();
                if let Some(swap) = body["swapRecord"].as_str() {
                    if st.repo.get(&key).map(|r| r.cid.as_str()) != Some(swap) {
                        return Ok(json_resp(400, json!({ "error": "InvalidSwap" })));
                    }
                }
                let rec = to_stored_record(&body["record"])?;
                let cid = rec.cid.clone();
                let uri = format!("at://{}/{}/{}", key.0, key.1, key.2);
                st.repo.insert(key, rec);
                Ok(json_resp(200, json!({ "uri": uri, "cid": cid })))
            }
            "com.atproto.repo.getRecord" => {
                let key = (
                    q.get("repo").cloned().unwrap_or_default(),
                    q.get("collection").cloned().unwrap_or_default(),
                    q.get("rkey").cloned().unwrap_or_default(),
                );
                let st = self.state.lock().unwrap();
                match st.repo.get(&key) {
                    Some(rec) => Ok(json_resp(
                        200,
                        json!({
                            "uri": format!("at://{}/{}/{}", key.0, key.1, key.2),
                            "cid": rec.cid,
                            "value": rec.value,
                        }),
                    )),
                    None => Ok(json_resp(404, json!({ "error": "RecordNotFound" }))),
                }
            }
            "com.atproto.repo.listRecords" => {
                let repo = q.get("repo").cloned().unwrap_or_default();
                let col = q.get("collection").cloned().unwrap_or_default();
                let st = self.state.lock().unwrap();
                let records: Vec<Value> = st
                    .repo
                    .iter()
                    .filter(|((r, c, _), _)| r == &repo && c == &col)
                    .map(|((r, c, k), rec)| {
                        json!({ "uri": format!("at://{r}/{c}/{k}"), "cid": rec.cid, "value": rec.value })
                    })
                    .collect();
                Ok(json_resp(200, json!({ "records": records })))
            }
            "com.atproto.space.getSpace" if !q.contains_key("space") => {
                Ok(json_resp(400, json!({ "error": "InvalidRequest" })))
            }
            "com.atproto.space.createSpace" => {
                let st_type = body["spaceType"].as_str().unwrap_or_default();
                let skey = body["skey"].as_str().unwrap_or_default();
                let uri = format!("at:space/{}/{st_type}/{skey}", self.did);
                let mut st = self.state.lock().unwrap();
                if !st.created_spaces.insert(uri.clone()) {
                    return Ok(json_resp(400, json!({ "error": "SpaceAlreadyExists" })));
                }
                Ok(json_resp(200, json!({ "space": uri })))
            }
            "com.atproto.space.getDelegationToken" => {
                let space =
                    SpaceUri::parse_hedged(q.get("space").map(String::as_str).unwrap_or(""))
                        .map_err(|e| MLSError::Internal(e.to_string()))?;
                let seq = self.state.lock().unwrap().next_seq();
                let claims = SpaceTokenClaims {
                    iss: self.did.clone(),
                    sub: space.raw,
                    aud: Some(format!("{}#atproto_pds", space.authority)),
                    iat: now_secs,
                    exp: now_secs + 60,
                    jti: format!("deleg-{seq}"),
                    cnf_kid: None,
                };
                let tok = mint_space_token(
                    SpaceTokenKind::Delegation,
                    &SpaceSigningKey::from_p256_secret(&did_key(&self.did, b"sign"), "#atproto"),
                    &claims,
                )
                .map_err(|e| MLSError::Internal(e.to_string()))?;
                Ok(json_resp(200, json!({ "token": tok })))
            }
            "com.atproto.space.authorizeSpaceSync" => {
                let space = SpaceUri::parse_hedged(body["space"].as_str().unwrap_or(""))
                    .map_err(|e| MLSError::Internal(e.to_string()))?;
                let kid = body["credentialKey"].as_str().unwrap_or_default();
                decode_p256_did_key(kid).map_err(|e| MLSError::Internal(e.to_string()))?;
                let deleg = poll_now(verify_space_token(
                    SpaceTokenKind::Delegation,
                    body["delegationToken"].as_str().unwrap_or_default(),
                    &MockKeys,
                    now_secs,
                ))
                .map_err(|e| MLSError::Internal(e.to_string()))?;
                let mut st = self.state.lock().unwrap();
                if !st
                    .spent_delegations
                    .insert(format!("{}:{}", deleg.iss, deleg.jti))
                {
                    return Err(MLSError::Internal("delegation replay".into()));
                }
                let seq = st.next_seq();
                let claims = SpaceTokenClaims {
                    iss: space.authority.clone(),
                    sub: space.raw,
                    aud: None,
                    iat: now_secs,
                    exp: now_secs + 600,
                    jti: format!("cred-{seq}"),
                    cnf_kid: Some(kid.to_owned()),
                };
                let cred = mint_space_token(
                    SpaceTokenKind::Credential,
                    &SpaceSigningKey::from_p256_secret(
                        &did_key(&space.authority, b"sign"),
                        "#atproto",
                    ),
                    &claims,
                )
                .map_err(|e| MLSError::Internal(e.to_string()))?;
                let exp = chrono::DateTime::from_timestamp(claims.exp as i64, 0)
                    .unwrap()
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                Ok(json_resp(
                    200,
                    json!({ "credential": cred, "expiresAt": exp }),
                ))
            }
            "com.atproto.space.applyWrites" => {
                let space = SpaceUri::parse_hedged(body["space"].as_str().unwrap_or(""))
                    .map_err(|e| MLSError::Internal(e.to_string()))?;
                let repo = body["repo"].as_str().unwrap_or_default();
                let writes = body["writes"].as_array().cloned().unwrap_or_default();
                let mut st = self.state.lock().unwrap();
                let rev = tid(st.next_seq());
                let mut results = Vec::new();
                let mut ops = Vec::new();
                for (idx, w) in writes.iter().enumerate() {
                    let col = w["collection"].as_str().unwrap_or_default();
                    let rkey = w["rkey"]
                        .as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| tid(st.sequence + idx as u64 + 1));
                    let uri = space
                        .record_uri(repo, col, &rkey)
                        .map_err(|e| MLSError::Internal(e.to_string()))?;
                    let key = (
                        space.raw.clone(),
                        repo.to_owned(),
                        col.to_owned(),
                        rkey.clone(),
                    );
                    let prev = st.space_records.get(&key).map(|r| r.cid.clone());
                    let action = w["$type"]
                        .as_str()
                        .unwrap_or("")
                        .rsplit('#')
                        .next()
                        .unwrap_or("");
                    let cid = match action {
                        "create" | "update" => {
                            let rec = to_stored_record(&w["value"])?;
                            let c = rec.cid.clone();
                            st.space_records.insert(key, rec);
                            Some(c)
                        }
                        "delete" => {
                            st.space_records.remove(&key);
                            None
                        }
                        _ => return Ok(json_resp(400, json!({ "error": "InvalidRequest" }))),
                    };
                    let mut res =
                        json!({ "$type": format!("com.atproto.space.applyWrites#{action}Result") });
                    if let Some(ref c) = cid {
                        res["uri"] = json!(uri);
                        res["cid"] = json!(c);
                    }
                    results.push(res);
                    ops.push(json!({ "collection": col, "rkey": rkey, "rev": rev, "cid": cid, "prev": prev }));
                }
                st.space_revs
                    .insert((space.raw.clone(), repo.to_owned()), rev);
                st.space_ops
                    .entry((space.raw, repo.to_owned()))
                    .or_default()
                    .extend(ops);
                Ok(json_resp(200, json!({ "results": results })))
            }
            nsid if nsid.starts_with("com.atproto.space.") && request.method == "GET" => {
                self.handle_space_read(nsid, request, q, now_secs)
            }
            _ => Ok(json_resp(501, json!({ "error": "Unmocked", "nsid": nsid }))),
        }
    }

    fn handle_space_read(
        &self,
        nsid: &str,
        request: &PlatformHttpRequest,
        q: &BTreeMap<String, String>,
        now_secs: u64,
    ) -> Result<PlatformHttpResponse, MLSError> {
        let space = SpaceUri::parse_hedged(q.get("space").map(String::as_str).unwrap_or(""))
            .map_err(|e| MLSError::Internal(e.to_string()))?;
        let authority_read = matches!(
            nsid,
            "com.atproto.space.getSpace" | "com.atproto.space.listWriters"
        );
        let writer = if authority_read {
            space.authority.as_str()
        } else {
            q.get("repo").map(String::as_str).unwrap_or("")
        };
        let hdr = |name: &str| {
            request
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case(name))
                .map(|h| h.value.as_str())
        };
        let headers = SpaceRequestHeaders {
            authorization: hdr("authorization").unwrap_or("").to_owned(),
            atproto_space_audience: hdr("atproto-space-audience").unwrap_or("").to_owned(),
            signature_input: hdr("signature-input").unwrap_or("").to_owned(),
            signature: hdr("signature").unwrap_or("").to_owned(),
        };
        let jwt = headers
            .authorization
            .strip_prefix("Atproto-Space-Credential ")
            .ok_or_else(|| MLSError::Internal("missing Space credential".into()))?;
        let claims = poll_now(verify_space_token(
            SpaceTokenKind::Credential,
            jwt,
            &MockKeys,
            now_secs,
        ))
        .map_err(|e| MLSError::Internal(e.to_string()))?;
        let _ = verify_credential_request(
            &headers
                .to_header_map()
                .map_err(|e| MLSError::Internal(e.to_string()))?,
            claims.cnf_kid.as_deref().unwrap_or(""),
            now_secs,
        )
        .map_err(|e| MLSError::Internal(e.to_string()))?;

        let accept_sig = hdr(ACCEPT_SIGNATURE_HEADER);
        let shared =
            |target: &str, profile: MacProfile| -> Result<(String, String, [u8; 32]), MLSError> {
                let h = accept_sig
                    .ok_or_else(|| MLSError::Internal("missing Accept-Signature".into()))?;
                let (label, share) = parse_accept_signature(h, profile)
                    .map_err(|e| MLSError::Internal(e.to_string()))?;
                let secret = decapsulate_p256(&did_key(target, b"kem"), &share)
                    .map_err(|e| MLSError::Internal(e.to_string()))?;
                Ok((label, share, secret))
            };

        let st = self.state.lock().unwrap();
        let entries: Vec<_> = st
            .space_records
            .iter()
            .filter(|((s, r, _, _), _)| s == &space.raw && r == writer)
            .collect();
        let rev = st
            .space_revs
            .get(&(space.raw.clone(), writer.to_owned()))
            .cloned()
            .unwrap_or_else(|| tid(0));
        let commit = lthash_commitment(&entries);
        let commit_json = json!({
            "space": space.raw,
            "repo": writer,
            "ver": 1,
            "rev": rev,
            "data": { "$bytes": STANDARD.encode(commit) },
        });

        match nsid {
            "com.atproto.space.getSpace" => Ok(json_resp(
                200,
                json!({
                    "uri": space.raw,
                    "policy": { "$type": "com.atproto.personalspace.policy", "authority": space.authority }
                }),
            )),
            "com.atproto.space.getRecord" => {
                let col = q.get("collection").map(String::as_str).unwrap_or("");
                let rkey = q.get("rkey").map(String::as_str).unwrap_or("");
                let Some(rec) = st.space_records.get(&(
                    space.raw.clone(),
                    writer.to_owned(),
                    col.to_owned(),
                    rkey.to_owned(),
                )) else {
                    return Ok(json_resp(404, json!({ "error": "RecordNotFound" })));
                };
                let uri = space
                    .record_uri(writer, col, rkey)
                    .map_err(|e| MLSError::Internal(e.to_string()))?;
                let (label, share, secret) = shared(writer, MacProfile::Record)?;
                let (mac, _) = sign_record_mac(&secret, &share, &label, &uri, &rec.cid)
                    .map_err(|e| MLSError::Internal(e.to_string()))?;
                Ok(with_mac(
                    json_resp(
                        200,
                        json!({ "uri": uri, "cid": rec.cid, "value": rec.value }),
                    ),
                    mac,
                ))
            }
            "com.atproto.space.listRecords" => {
                let col = q.get("collection");
                let records: Vec<Value> = entries
                    .into_iter()
                    .filter(|((_, _, c, _), _)| col.is_none_or(|wanted| c == wanted))
                    .map(|((_, _, c, r), rec)| {
                        json!({
                            "collection": c,
                            "rkey": r,
                            "cid": rec.cid,
                            "value": rec.value,
                        })
                    })
                    .collect();
                Ok(json_resp(200, json!({ "records": records })))
            }
            "com.atproto.space.listWriters" => {
                let dids: BTreeSet<_> = st
                    .space_records
                    .keys()
                    .filter(|(s, _, _, _)| s == &space.raw)
                    .map(|(_, d, _, _)| d)
                    .collect();
                let mut inv = LtHash::empty();
                let mut repos = Vec::new();
                for did in dids {
                    let recs: Vec<_> = st
                        .space_records
                        .iter()
                        .filter(|((s, r, _, _), _)| s == &space.raw && r == did)
                        .collect();
                    let rrev = st
                        .space_revs
                        .get(&(space.raw.clone(), did.clone()))
                        .cloned()
                        .unwrap_or_else(|| tid(0));
                    let data = lthash_commitment(&recs);
                    inv.add_inventory_entry(did, &rrev, &rrev, &data)
                        .map_err(|e| MLSError::Internal(e.to_string()))?;
                    repos.push(json!({
                        "$type": "com.atproto.space.defs#repoWrite",
                        "repo": did,
                        "repoRev": rrev,
                        "spaceRev": rrev,
                        "data": { "$bytes": STANDARD.encode(data) },
                    }));
                }
                let inv_data = inv.commitment();
                let snap_rev = tid(st.sequence);
                let (label, share, secret) = shared(&space.authority, MacProfile::Commit)?;
                let (mac, _) = sign_commit_mac(
                    &secret,
                    &share,
                    &label,
                    &space.raw,
                    &space.authority,
                    &snap_rev,
                    &inv_data,
                )
                .map_err(|e| MLSError::Internal(e.to_string()))?;
                Ok(with_mac(
                    json_resp(
                        200,
                        json!({
                            "repos": repos,
                            "complete": true,
                            "commit": {
                                "space": space.raw,
                                "repo": space.authority,
                                "rev": snap_rev,
                                "ver": 1,
                                "data": { "$bytes": STANDARD.encode(inv_data) },
                            }
                        }),
                    ),
                    mac,
                ))
            }
            "com.atproto.space.getRepo"
            | "com.atproto.space.getLatestCommit"
            | "com.atproto.space.listRepoOps" => {
                let (label, share, secret) = shared(writer, MacProfile::Commit)?;
                let (mac, _) =
                    sign_commit_mac(&secret, &share, &label, &space.raw, writer, &rev, &commit)
                        .map_err(|e| MLSError::Internal(e.to_string()))?;
                if nsid == "com.atproto.space.getRepo" {
                    let mut recs: Vec<_> = entries
                        .into_iter()
                        .map(|((_, _, c, r), rec)| StarRecordEntry {
                            path: format!("{c}/{r}"),
                            record_dagcbor: rec.dagcbor.clone(),
                        })
                        .collect();
                    recs.sort_by(|a, b| a.path.cmp(&b.path));
                    let star = write_star_repo(&space.raw, writer, &rev, &commit, &recs)
                        .map_err(|e| MLSError::Internal(e.to_string()))?;
                    return Ok(with_mac(
                        PlatformHttpResponse {
                            status: 200,
                            headers: vec![PlatformHttpHeader {
                                name: "content-type".into(),
                                value: "application/vnd.dasl.star".into(),
                            }],
                            body: star,
                        },
                        mac,
                    ));
                }
                if nsid == "com.atproto.space.getLatestCommit" {
                    return Ok(with_mac(
                        json_resp(200, json!({ "commit": commit_json })),
                        mac,
                    ));
                }
                let mut ops = st
                    .space_ops
                    .get(&(space.raw.clone(), writer.to_owned()))
                    .cloned()
                    .unwrap_or_default();
                if let Some(since) = q.get("since") {
                    ops.retain(|op| op["rev"].as_str().unwrap_or("") > since.as_str());
                }
                for op in &mut ops {
                    let c = op["collection"].as_str().unwrap_or("");
                    let r = op["rkey"].as_str().unwrap_or("");
                    if let Some(rec) = st.space_records.get(&(
                        space.raw.clone(),
                        writer.to_owned(),
                        c.to_owned(),
                        r.to_owned(),
                    )) {
                        if op["cid"].as_str() == Some(rec.cid.as_str()) {
                            op["value"] = rec.value.clone();
                        }
                    }
                }
                Ok(with_mac(
                    json_resp(200, json!({ "ops": ops, "commit": commit_json })),
                    mac,
                ))
            }
            _ => Ok(json_resp(501, json!({ "error": "Unmocked", "nsid": nsid }))),
        }
    }

    fn handle_ds(
        &self,
        nsid: &str,
        q: &BTreeMap<String, String>,
        body: &Value,
    ) -> Result<PlatformHttpResponse, MLSError> {
        let mut st = self.state.lock().unwrap();
        match nsid {
            "blue.catbird.chat.enrollDevice" => {
                let b = &body["signedRequest"]["body"];
                let dev_id = b["deviceId"].as_str().unwrap_or_default().to_owned();
                let pk_raw = catbird_mls::client::chat_wire::json_bytes(&b["signaturePublicKey"])?;
                let key_id = catbird_mls::canonical_transport::derive_key_id(&pk_raw);
                let pk = if b["signaturePublicKey"].is_string() {
                    json!({ "$bytes": b["signaturePublicKey"] })
                } else {
                    b["signaturePublicKey"].clone()
                };
                let devices = st.devices.entry(self.did.clone()).or_default();
                let status = if devices.is_empty()
                    || devices
                        .iter()
                        .any(|d| d.device_id == dev_id && d.status == "active")
                {
                    "active"
                } else {
                    "pending_approval"
                };
                devices.retain(|d| d.device_id != dev_id);
                devices.push(EnrolledDevice {
                    device_id: dev_id.clone(),
                    key_id: key_id.clone(),
                    signature_public_key_json: pk.clone(),
                    auth_generation: 1,
                    status: status.to_owned(),
                });
                Ok(json_resp(
                    200,
                    json!({
                        "device": {
                            "deviceId": dev_id,
                            "keyId": key_id,
                            "signaturePublicKey": pk,
                            "authGeneration": 1,
                            "status": status,
                            "createdAt": "2026-12-14T00:00:00.000Z",
                            "updatedAt": "2026-12-14T00:00:00.000Z",
                            "availablePackageCount": 2,
                            "reservedPackageCount": 0,
                        }
                    }),
                ))
            }
            "blue.catbird.chat.getOwnDevices" => {
                let items: Vec<Value> = st
                    .devices
                    .get(&self.did)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|d| {
                        json!({
                            "deviceId": d.device_id,
                            "keyId": d.key_id,
                            "signaturePublicKey": d.signature_public_key_json,
                            "authGeneration": d.auth_generation,
                            "status": d.status,
                            "createdAt": "2026-12-14T00:00:00.000Z",
                        })
                    })
                    .collect();
                Ok(json_resp(200, json!({ "items": items })))
            }
            "blue.catbird.chat.replenishKeyPackages" => {
                Ok(json_resp(200, json!({ "acceptedCount": 4 })))
            }
            "blue.catbird.chat.publishDirectRequestKeys" => {
                Ok(json_resp(200, json!({ "published": true })))
            }
            "blue.catbird.partridge.publishEpochHead" => {
                let epoch = body["epoch"].clone();
                let n = epoch["epochNumber"].as_u64().unwrap_or(0);
                let list = st.heads.entry(self.did.clone()).or_default();
                list.retain(|e| e["epochNumber"].as_u64() != Some(n));
                list.push(epoch);
                list.sort_by_key(|e| e["epochNumber"].as_u64());
                if let Some(devices) = st.devices.get_mut(&self.did) {
                    for d in devices.iter_mut() {
                        if d.status == "pending_approval" {
                            d.status = "active".to_owned();
                        }
                    }
                }
                Ok(json_resp(200, json!({})))
            }
            "blue.catbird.partridge.getEpochHead" => {
                let did = q.get("did").cloned().unwrap_or_default();
                let seq = q.get("epochNumber").and_then(|s| s.parse::<u64>().ok());
                let list = st.heads.get(&did).cloned().unwrap_or_default();
                let found = match seq {
                    Some(n) => list
                        .iter()
                        .find(|e| e["epochNumber"].as_u64() == Some(n))
                        .cloned(),
                    None => list.last().cloned(),
                };
                match found {
                    Some(epoch) => {
                        let upto = epoch["epochNumber"].as_u64();
                        let chain: Vec<Value> = list
                            .iter()
                            .filter(|e| e["epochNumber"].as_u64() <= upto)
                            .cloned()
                            .collect();
                        let floor = chain
                            .first()
                            .and_then(|e| e["epochNumber"].as_u64())
                            .unwrap_or(0);
                        Ok(json_resp(
                            200,
                            json!({
                                "epoch": epoch,
                                "chain": chain,
                                "floorSeq": floor,
                                "receivedAt": "2026-12-14T00:00:00Z",
                            }),
                        ))
                    }
                    None => Ok(json_resp(404, json!({ "error": "EpochNotFound" }))),
                }
            }
            "blue.catbird.partridge.getMailboxKeysRecord" => {
                let did = q.get("did").cloned().unwrap_or_default();
                let rkey = q.get("rkey").cloned().unwrap_or_default();
                match st
                    .repo
                    .get(&(did.clone(), MAILBOX_KEYS.to_owned(), rkey.clone()))
                {
                    Some(rec) => Ok(json_resp(
                        200,
                        json!({
                            "uri": format!("at://{did}/{MAILBOX_KEYS}/{rkey}"),
                            "cid": rec.cid,
                            "value": rec.value,
                        }),
                    )),
                    None => Ok(json_resp(404, json!({ "error": "RecordNotFound" }))),
                }
            }
            "blue.catbird.partridge.getChatDeviceKeys" => {
                let did = q.get("did").cloned().unwrap_or_default();
                let items: Vec<Value> = st
                    .devices
                    .get(&did)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|d| d.status == "active")
                    .map(|d| {
                        json!({
                            "deviceId": d.device_id,
                            "signingPublicKey": d.signature_public_key_json,
                            "status": d.status,
                            "joinedSeq": 0,
                        })
                    })
                    .collect();
                Ok(json_resp(200, json!({ "items": items })))
            }
            _ => Ok(json_resp(501, json!({ "error": "Unmocked", "nsid": nsid }))),
        }
    }
}

#[test]
fn cross_process_otc_start_and_complete_survives_client_restart_via_sqlcipher() {
    let world = MockWorld::new();
    let scopes = all_scopes();

    // Device A: existing enrolled device with Partridge backup active at epoch 1.
    let dir_a = tempfile::tempdir().expect("tempdir A");
    let dev_a_id = uuid::Uuid::new_v4().hyphenated().to_string();
    let ks_a = Arc::new(PersistentKeyStore::default());
    let dev_a = world.open_client(ALICE, &dev_a_id, dir_a.path(), ks_a);
    dev_a.enroll_device(&scopes).expect("enroll device A");
    let status_a = dev_a
        .prepare_labyrinth_archive()
        .expect("prepare archive A")
        .expect("archive status A");
    assert_eq!(status_a.epoch_seq, 0);

    // Device B persistent disk directory + persistent OS keyring mock.
    let dir_b = tempfile::tempdir().expect("tempdir B");
    let dev_b_id = uuid::Uuid::new_v4().hyphenated().to_string();
    let ks_b = Arc::new(PersistentKeyStore::default());

    // ── Process 1 (`catmos partridge otc-start`) ─────────────────────────────
    let (session_id_hex, six_digit_code) = {
        let dev_b_proc1 = world.open_client(ALICE, &dev_b_id, dir_b.path(), Arc::clone(&ks_b));
        dev_b_proc1.enroll_device(&scopes).expect("enroll device B");
        let pairing = dev_b_proc1
            .start_otc_pairing_with_generated_code()
            .expect("process 1 start_otc_pairing_with_generated_code");
        assert_eq!(pairing.initiator_mlkem768_ek_len, 1184);
        assert_eq!(pairing.six_digit_code.len(), 6);
        (pairing.session_id_hex, pairing.six_digit_code)
        // `dev_b_proc1` drops here, closing SQLCipher and discarding all RAM state!
    };

    // ── Responder (`catmos partridge otc-list` + `otc-respond` on Device A) ──
    let pending = dev_a
        .list_pending_otc_sessions()
        .expect("device A list_pending_otc_sessions");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].session_id_hex, session_id_hex);
    dev_a
        .respond_otc_pairing(&session_id_hex, Some(&six_digit_code))
        .expect("device A respond_otc_pairing");

    // ── Process 2 (`catmos partridge otc-complete`) ──────────────────────────
    // Brand-new `CatbirdMlsClient` instance opened from disk against the exact same SQLCipher DB.
    let dev_b_proc2 = world.open_client(ALICE, &dev_b_id, dir_b.path(), Arc::clone(&ks_b));
    let completion = dev_b_proc2
        .complete_otc_pairing(&six_digit_code)
        .expect("process 2 complete_otc_pairing must restore initiator state from SQLCipher");
    assert_eq!(completion.initiator_mlkem768_ek_len, 1184);
    assert_eq!(completion.responder_mlkem768_ct_len, 1088);
    assert!(
        completion.new_epoch_seq >= 1,
        "expected epoch advancement after cross-process OTC, got {}",
        completion.new_epoch_seq
    );
    assert!(
        !dev_b_proc2.is_device_pending_approval().unwrap(),
        "device B must be active after OTC promotion"
    );

    // Zeroize-on-consume check: a third process must not replay the consumed OTC initiator.
    drop(dev_b_proc2);
    let dev_b_proc3 = world.open_client(ALICE, &dev_b_id, dir_b.path(), Arc::clone(&ks_b));
    assert!(
        dev_b_proc3.complete_otc_pairing(&six_digit_code).is_err(),
        "consumed pending_otc_initiator must be deleted from SQLCipher"
    );
}

#[test]
fn cross_process_otc_start_with_explicit_code_and_poll_completes_cleanly() {
    let world = MockWorld::new();
    let scopes = all_scopes();

    let dir_a = tempfile::tempdir().expect("tempdir A");
    let dev_a_id = uuid::Uuid::new_v4().hyphenated().to_string();
    let ks_a = Arc::new(PersistentKeyStore::default());
    let dev_a = world.open_client(ALICE, &dev_a_id, dir_a.path(), ks_a);
    dev_a.enroll_device(&scopes).expect("enroll device A");
    dev_a
        .prepare_labyrinth_archive()
        .expect("prepare archive A");

    let offer = dev_a.initiate_otc_pairing().expect("device A initiate_otc");

    let dir_b = tempfile::tempdir().expect("tempdir B");
    let dev_b_id = uuid::Uuid::new_v4().hyphenated().to_string();
    let ks_b = Arc::new(PersistentKeyStore::default());

    // Process 1: explicit `--code` start, then drop.
    let session_id = {
        let dev_b_proc1 = world.open_client(ALICE, &dev_b_id, dir_b.path(), Arc::clone(&ks_b));
        dev_b_proc1.enroll_device(&scopes).expect("enroll device B");
        let started = dev_b_proc1
            .start_otc_pairing(&offer.six_digit_code)
            .expect("process 1 start_otc_pairing");
        assert_eq!(started.initiator_mlkem768_ek_len, 1184);
        started.session_id_hex
    };

    // Process 2 (before reply): poll returns WaitingForApproval and preserves DB state.
    {
        let dev_b_proc2 = world.open_client(ALICE, &dev_b_id, dir_b.path(), Arc::clone(&ks_b));
        let outcome = dev_b_proc2
            .poll_otc_pairing(&offer.six_digit_code)
            .expect("process 2 poll_otc_pairing before responder reply");
        assert_eq!(outcome, OtcPairingPollOutcome::WaitingForApproval);
    }

    // Device A responds using its initiated offer.
    dev_a
        .respond_otc_pairing(&session_id, None)
        .expect("device A respond_otc_pairing");

    // Process 3 (after reply): fresh instance opens from disk and polls to Completed.
    let dev_b_proc3 = world.open_client(ALICE, &dev_b_id, dir_b.path(), Arc::clone(&ks_b));
    let outcome = dev_b_proc3
        .poll_otc_pairing(&offer.six_digit_code)
        .expect("process 3 poll_otc_pairing after responder reply");
    match outcome {
        OtcPairingPollOutcome::Completed { completion } => {
            assert_eq!(completion.initiator_mlkem768_ek_len, 1184);
            assert_eq!(completion.responder_mlkem768_ct_len, 1088);
            assert!(completion.new_epoch_seq >= 1);
        }
        other => panic!("expected Completed poll outcome, got {other:?}"),
    }
}
