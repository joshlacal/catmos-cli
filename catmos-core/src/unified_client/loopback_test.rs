//! Synthetic enrollment and inventory interop from catmos-cli PR 32.
//! The test uses one temporary database and an in-memory key store across two
//! client instances. The loopback transport is never part of a release build.

use std::sync::{Arc, Mutex};

use super::{CliPlatformKeyStore, CliPlatformTransport, CliUnifiedMlsClient};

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
        .worker_threads(2)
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
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({ "device": enrolled })),
                        )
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
                        assert_eq!(fields["query"].as_str(), Some(uri.query().unwrap_or("")));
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
    let keys = Arc::new(CliPlatformKeyStore::new_in_memory());
    let open_client = || {
        let client = CliUnifiedMlsClient::open_inner(
            tmp.path().to_path_buf(),
            ACTOR,
            AUDIENCE.to_string(),
            origin.clone(),
            origin.clone(),
            Arc::clone(&keys),
            Arc::new(CliPlatformTransport::new()),
        )
        .expect("open_inner");
        client.set_bearer_token(Some("loopback-fixture-session-token".to_string()));
        client
    };
    let client = open_client();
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

    drop(client);
    let reopened = open_client();
    assert_eq!(reopened.device_id(), receipt.device_id);
    let (receipt2, _status2) = reopened
        .enable_and_enroll(&scopes)
        .expect("idempotent second enable_and_enroll");
    assert_eq!(receipt2.device_id, receipt.device_id);
    assert_eq!(state.lock().unwrap().uploads, INITIAL_REPLENISH_COUNT);

    assert_eq!(
        reopened.sdk().available_key_package_count().unwrap() as usize,
        INITIAL_REPLENISH_COUNT + 2
    );
    assert!(state.lock().unwrap().reads > 1);
    server_handle.abort();
}
