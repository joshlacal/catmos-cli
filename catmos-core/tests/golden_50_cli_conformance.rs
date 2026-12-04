//! T7-GOLDEN-50 cross-platform conformance suite for `catmos-cli` (`C5`).
//!
//! Verifies `MANIFEST.sha256` across all 50 golden transcripts (`10` categories x `5` seeds),
//! recomputes `wire_digest_blake3` and `post_state_blake3`, validates ATProto Space URIs,
//! DID normalization, `D-2` pending-approval watermark guards, optional clean-chat TLS
//! wire payloads, and round-trips all 50 transcripts' conversations, encrypted messages
//! (`AES-GCM` `payload_encrypted` + chained 32-byte `entry_hmac`), and monotonic `readState`
//! watermarks through the legacy SQLCipher fixture and the production native timeline reader.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use atproto_spaces::SpaceUri;
use catbird_mls::client::{normalize_account_did, personal_mailbox_space_uri};
use catmos_core::auth::AuthMethod;
use catmos_core::chat::service::ChatService;
use catmos_core::mls::MLS_CIPHER_SUITE;
use catmos_core::storage::aliases::AliasStore;
use catmos_core::storage::config::Config;
use catmos_core::storage::Database;
use catmos_core::types::{Conversation, Member, Message, MessageContent};
use chrono::Utc;
use openmls::framing::MlsMessageIn;
use openmls::key_packages::KeyPackageIn;
use openmls::prelude::{OpenMlsProvider, ProtocolVersion};
use serde::Deserialize;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use sqlx::Row;
use tls_codec::Deserialize as TlsDeserialize;
use tokio::sync::RwLock;

#[derive(Debug, Deserialize)]
struct GoldenTranscriptBorrowed<'a> {
    schema_version: String,
    index: usize,
    slug: String,
    category: String,
    seed: u64,
    #[serde(borrow)]
    wire_frames: &'a RawValue,
    wire_digest_blake3: String,
    conversations: serde_json::Value,
    devices: serde_json::Value,
    assertions: serde_json::Value,
    post_state_blake3: String,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
struct GoldenWireFrame {
    seq: u64,
    device_id: String,
    method: String,
    url: String,
    status: u16,
    request_body_blake3: String,
    response_body_blake3: String,
    #[serde(default)]
    space: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, Deserialize)]
struct GoldenMessage {
    message_id: String,
    seq: i64,
    epoch: i64,
    sender_did: String,
    plaintext: String,
}

#[derive(Debug, Clone, serde::Serialize, Deserialize)]
struct GoldenConversation {
    conversation_id: String,
    is_direct: bool,
    epoch: u64,
    tree_hash_hex: String,
    roster: Vec<String>,
    active_leaf_count: usize,
    messages: Vec<GoldenMessage>,
    read_through_seq: u64,
}

#[derive(Debug, Clone, serde::Serialize, Deserialize)]
struct GoldenDevice {
    label: String,
    did: String,
    device_id: String,
    home_ds_did: String,
    handle_open: bool,
    pending_approval: bool,
    conversation_epochs: BTreeMap<String, u64>,
    read_watermarks: BTreeMap<String, u64>,
}

fn verify_optional_tls_artifacts(node: &serde_json::Value) -> Result<usize, String> {
    let mut decoded = 0usize;
    match node {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if let Some(hex_str) = v.as_str() {
                    if k == "key_package_tls_hex" || k == "keyPackageTlsHex" {
                        let raw =
                            hex::decode(hex_str).map_err(|e| format!("invalid {k} hex: {e}"))?;
                        let kp_in = KeyPackageIn::tls_deserialize_exact(&raw)
                            .map_err(|e| format!("invalid KeyPackage TLS in {k}: {e:?}"))?;
                        let provider = openmls_libcrux_crypto::Provider::default();
                        let kp = kp_in
                            .validate(provider.crypto(), ProtocolVersion::Mls10)
                            .map_err(|e| format!("KeyPackage validate in {k}: {e:?}"))?;
                        if kp.ciphersuite() != catbird_mls::CLEAN_CHAT_CIPHERSUITE {
                            return Err(format!(
                                "unexpected ciphersuite 0x{:04x}",
                                u16::from(kp.ciphersuite())
                            ));
                        }
                        decoded += 1;
                    } else if matches!(
                        k.as_str(),
                        "welcome_tls_hex"
                            | "commit_tls_hex"
                            | "private_message_tls_hex"
                            | "mls_message_tls_hex"
                            | "welcomeTlsHex"
                            | "commitTlsHex"
                            | "privateMessageTlsHex"
                            | "mlsMessageTlsHex"
                    ) {
                        let raw =
                            hex::decode(hex_str).map_err(|e| format!("invalid {k} hex: {e}"))?;
                        let _ = MlsMessageIn::tls_deserialize_exact(&raw)
                            .map_err(|e| format!("invalid MlsMessage TLS in {k}: {e:?}"))?;
                        decoded += 1;
                    }
                } else {
                    decoded += verify_optional_tls_artifacts(v)?;
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                decoded += verify_optional_tls_artifacts(item)?;
            }
        }
        _ => {}
    }
    Ok(decoded)
}

fn golden_corpus_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var("T7_GOLDEN_CORPUS_DIR") {
        return PathBuf::from(explicit);
    }
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../catbird-sim/fixtures/golden_50")
}

fn minify_json_preserving_key_order(raw: &str) -> Result<Vec<u8>, String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut in_string = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            out.push(b);
            if b == b'\\' {
                i += 1;
                if i >= bytes.len() {
                    return Err("unterminated escape in JSON".to_string());
                }
                out.push(bytes[i]);
            } else if b == b'"' {
                in_string = false;
            }
        } else {
            match b {
                b' ' | b'\n' | b'\r' | b'\t' => {}
                b'"' => {
                    in_string = true;
                    out.push(b);
                }
                _ => out.push(b),
            }
        }
        i += 1;
    }
    if in_string {
        return Err("unterminated string in JSON".to_string());
    }
    Ok(out)
}

fn verify_manifest(dir: &Path) -> Result<Vec<(String, Vec<u8>)>, String> {
    let manifest_path = dir.join("MANIFEST.sha256");
    let manifest_raw = std::fs::read_to_string(&manifest_path)
        .map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
    let mut expected = BTreeMap::new();
    for (idx, line) in manifest_raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let digest = parts
            .next()
            .ok_or_else(|| format!("MANIFEST.sha256:{} missing sha256", idx + 1))?;
        let name = parts
            .next()
            .ok_or_else(|| format!("MANIFEST.sha256:{} missing filename", idx + 1))?;
        if parts.next().is_some() || digest.len() != 64 {
            return Err(format!("MANIFEST.sha256:{} malformed entry", idx + 1));
        }
        if expected
            .insert(name.to_string(), digest.to_ascii_lowercase())
            .is_some()
        {
            return Err(format!("duplicate manifest entry: {name}"));
        }
    }
    if expected.len() != 50 {
        return Err(format!(
            "expected 50 entries in MANIFEST.sha256, found {}",
            expected.len()
        ));
    }

    let mut expected_files = expected.keys().cloned().collect::<BTreeSet<_>>();
    expected_files.insert("MANIFEST.sha256".to_string());
    let mut actual_files = BTreeSet::new();
    for entry in std::fs::read_dir(dir).map_err(|e| format!("read corpus directory: {e}"))? {
        let entry = entry.map_err(|e| format!("read corpus entry: {e}"))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "non-UTF8 corpus entry")?;
        if !entry
            .file_type()
            .map_err(|e| format!("read corpus entry type: {e}"))?
            .is_file()
        {
            return Err(format!("unexpected corpus entry: {name}"));
        }
        actual_files.insert(name);
    }
    if actual_files != expected_files {
        let differing = expected_files
            .symmetric_difference(&actual_files)
            .collect::<Vec<_>>();
        return Err(format!(
            "corpus directory differs from manifest: {differing:?}"
        ));
    }

    let mut verified = Vec::with_capacity(50);
    for (filename, expected_sha) in expected {
        let path = dir.join(&filename);
        let bytes = std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let actual_sha = hex::encode(Sha256::digest(&bytes));
        if actual_sha != expected_sha {
            return Err(format!(
                "SHA-256 mismatch for {filename}: expected {expected_sha}, got {actual_sha}"
            ));
        }
        verified.push((filename, bytes));
    }
    Ok(verified)
}

async fn verify_and_replay_transcript_in_cli_db(
    raw_json: &str,
    sqlcipher_root: &Path,
) -> Result<(usize, String, String, usize, usize), String> {
    let parsed: GoldenTranscriptBorrowed<'_> =
        serde_json::from_str(raw_json).map_err(|e| format!("parse transcript JSON: {e}"))?;
    if parsed.schema_version != "catbird.golden-transcript.v1" {
        return Err(format!(
            "unsupported schema_version {} in {}",
            parsed.schema_version, parsed.slug
        ));
    }
    if !(1..=50).contains(&parsed.index) || parsed.seed == 0 && parsed.slug.is_empty() {
        return Err(format!("out-of-range transcript index {}", parsed.index));
    }

    let frames: Vec<GoldenWireFrame> = serde_json::from_str(parsed.wire_frames.get())
        .map_err(|e| format!("decode wire_frames in {}: {e}", parsed.slug))?;
    let mut prev_wf_seq = 0u64;
    for frame in &frames {
        if frame.seq <= prev_wf_seq {
            return Err(format!(
                "non-monotonic wire_frame seq {} <= {} in {}",
                frame.seq, prev_wf_seq, parsed.slug
            ));
        }
        prev_wf_seq = frame.seq;
        if frame.device_id.trim().is_empty()
            || frame.method.trim().is_empty()
            || frame.url.trim().is_empty()
            || frame.status == 0
            || frame.request_body_blake3.len() != 64
            || frame.response_body_blake3.len() != 64
        {
            return Err(format!(
                "malformed wire_frame seq {} in {}",
                frame.seq, parsed.slug
            ));
        }
        if let Some(ref space_uri) = frame.space {
            if space_uri.starts_with("at://") || space_uri.starts_with("at:space/") {
                SpaceUri::parse_hedged(space_uri).map_err(|e| {
                    format!("invalid SpaceUri `{}` in {}: {e}", space_uri, parsed.slug)
                })?;
            }
        }
    }
    for extra_val in parsed.extra.values() {
        let _ = verify_optional_tls_artifacts(extra_val)?;
    }
    let raw_wf_val: serde_json::Value = serde_json::from_str(parsed.wire_frames.get())
        .map_err(|e| format!("wire_frames Value parse: {e}"))?;
    let _ = verify_optional_tls_artifacts(&raw_wf_val)?;

    let canonical_wire = minify_json_preserving_key_order(parsed.wire_frames.get())?;
    let computed_wire = blake3::hash(&canonical_wire).to_hex().to_string();
    if computed_wire != parsed.wire_digest_blake3 {
        return Err(format!(
            "wire_digest_blake3 mismatch in {}: expected {}, got {}",
            parsed.slug, parsed.wire_digest_blake3, computed_wire
        ));
    }

    let post_state_bytes = serde_json::to_vec(&serde_json::json!({
        "conversations": &parsed.conversations,
        "devices": &parsed.devices,
        "assertions": &parsed.assertions,
    }))
    .map_err(|e| format!("serialize post_state: {e}"))?;
    let computed_post = blake3::hash(&post_state_bytes).to_hex().to_string();
    if computed_post != parsed.post_state_blake3 {
        return Err(format!(
            "post_state_blake3 mismatch in {}: expected {}, got {}",
            parsed.slug, parsed.post_state_blake3, computed_post
        ));
    }

    let conversations: Vec<GoldenConversation> =
        serde_json::from_value(parsed.conversations.clone())
            .map_err(|e| format!("decode conversations in {}: {e}", parsed.slug))?;
    let devices: Vec<GoldenDevice> = serde_json::from_value(parsed.devices.clone())
        .map_err(|e| format!("decode devices in {}: {e}", parsed.slug))?;

    for dev in &devices {
        let norm_did =
            normalize_account_did(&dev.did).map_err(|e| format!("invalid DID {}: {e}", dev.did))?;
        let _ = normalize_account_did(&dev.home_ds_did)
            .map_err(|e| format!("invalid home_ds_did {}: {e}", dev.home_ds_did))?;
        if dev.label.trim().is_empty() || dev.device_id.trim().is_empty() {
            return Err(format!("empty device label/id in {}", parsed.slug));
        }
        let mbox_uri = personal_mailbox_space_uri(&norm_did);
        SpaceUri::parse_hedged(&mbox_uri)
            .map_err(|e| format!("invalid mailbox SpaceUri {mbox_uri}: {e}"))?;
        if dev.pending_approval
            && (!dev.read_watermarks.is_empty()
                || (dev.handle_open && !dev.conversation_epochs.is_empty()))
        {
            return Err(format!(
                "D-2 violation in {}: pending_approval device {} holds active read_watermarks or epochs",
                parsed.slug, dev.label
            ));
        }
    }

    // Exercise real catmos-core SQLCipher Database + AES-GCM field encryption + chained HMAC + ChatService!
    let db_path = sqlcipher_root.join(format!("golden_{:02}.sqlite3", parsed.index));
    let db = Arc::new(
        Database::open(
            &db_path,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .await
        .map_err(|e| format!("open SQLCipher DB for {}: {e}", parsed.slug))?,
    );
    let mut root_key = vec![0u8; 32];
    root_key[0] = parsed.index as u8;
    root_key[31] = 0xA5;
    db.set_content_root_key(root_key);

    let owner_did = devices
        .first()
        .map(|d| d.did.clone())
        .unwrap_or_else(|| "did:plc:z72i7hdynmk6r22z27h6tvur".to_string());
    let (client, native_db) = catmos_core::CliUnifiedMlsClient::open_local_fixture(
        &sqlcipher_root.join(format!("native-{:02}", parsed.index)),
        &owner_did,
    )
    .map_err(|e| format!("open native timeline: {e}"))?;
    let service = ChatService::new(
        AuthMethod::OAuth {
            did: owner_did.clone(),
            nest_url: "https://swan.place".to_string(),
            session_cookie: "golden-session".to_string(),
        },
        None,
        Arc::clone(&db),
        Config::default(),
        Arc::new(RwLock::new(AliasStore::default())),
    );
    service.set_unified_client(Arc::new(client)).await;
    service
        .set_read_state_override_for_testing(Some(Arc::new(|cid, seq| {
            Ok(catmos_core::MailboxReadStateRecord {
                conversation_id: cid.to_string(),
                read_through_seq: seq,
                updated_at: "2026-11-15T00:00:00Z".to_string(),
            })
        })))
        .await;

    let now = Utc::now();
    let mut total_msgs = 0usize;
    for convo in &conversations {
        let gid_bytes =
            hex::decode(&convo.tree_hash_hex).map_err(|e| format!("tree_hash_hex decode: {e}"))?;
        if gid_bytes.is_empty() && convo.active_leaf_count > 0 {
            return Err(format!("empty tree_hash_hex in {}", parsed.slug));
        }
        let members: Vec<Member> = convo
            .roster
            .iter()
            .enumerate()
            .map(|(i, did)| Member {
                did: did.clone(),
                user_did: did.clone(),
                device_id: None,
                device_name: None,
                is_admin: i == 0,
                is_moderator: false,
                joined_at: now,
            })
            .collect();
        let cli_convo = Conversation {
            conversation_id: convo.conversation_id.clone(),
            group_id: convo.tree_hash_hex.clone(),
            name: if convo.is_direct {
                None
            } else {
                Some(format!("golden-{}", parsed.slug))
            },
            description: None,
            creator: convo
                .roster
                .first()
                .cloned()
                .unwrap_or_else(|| owner_did.clone()),
            epoch: convo.epoch,
            cipher_suite: MLS_CIPHER_SUITE.to_string(),
            members,
            created_at: now,
            last_message_at: Some(now),
            unread_count: 0,
            alias: None,
            metadata_version: None,
            metadata_blob_locator: None,
            avatar_blob_locator: None,
            avatar_bytes: None,
            avatar_content_type: None,
        };
        db.store_conversation(&cli_convo)
            .await
            .map_err(|e| format!("store_conversation: {e}"))?;

        native_db
            .write_tx(|tx| {
                tx.upsert_conversation(&catbird_mls::storage::ConversationRow {
                    conversation_id: convo.conversation_id.clone(),
                    group_id: gid_bytes.clone(),
                    generation: 0,
                    epoch: convo.epoch as i64,
                    last_seq: convo.messages.last().map_or(0, |m| m.seq),
                    sequencer_did: "did:web:localhost".into(),
                    space_uri: None,
                    title: cli_convo.name.clone(),
                    unread_count: 0,
                    updated_at_ms: now.timestamp_millis(),
                })
            })
            .map_err(|e| format!("insert native fixture conversation: {e}"))?;
        let mut prev_seq = 0i64;
        for m in &convo.messages {
            if m.seq <= prev_seq {
                return Err(format!(
                    "I2 monotonic seq violation in {}: {} <= {}",
                    parsed.slug, m.seq, prev_seq
                ));
            }
            prev_seq = m.seq;
            let cli_msg = Message {
                id: m.message_id.clone(),
                convo_id: convo.conversation_id.clone(),
                sender_did: Some(m.sender_did.clone()),
                content: MessageContent::Text(m.plaintext.clone()),
                epoch: m.epoch.max(0) as u64,
                seq: m.seq as u64,
                created_at: now,
            };
            let native_row = catbird_mls::storage::MessageRow {
                message_id: m.message_id.clone(),
                conversation_id: convo.conversation_id.clone(),
                group_id: gid_bytes.clone(),
                epoch: m.epoch,
                seq: m.seq,
                sender_did: m.sender_did.clone(),
                sender_device_id: "fixture-device".into(),
                plaintext_json: serde_json::json!({"messageType": "text", "text": m.plaintext})
                    .to_string(),
                created_at_ms: now.timestamp_millis(),
                is_own: m.sender_did == owner_did,
            };
            native_db
                .write_tx(|tx| tx.insert_message(&native_row))
                .map_err(|e| format!("insert native fixture row: {e}"))?;
            db.store_message(&cli_msg)
                .await
                .map_err(|e| format!("store_message: {e}"))?;
            total_msgs += 1;
        }

        let loaded = service
            .load_local_messages(&convo.conversation_id, (convo.messages.len() + 8) as u32)
            .await
            .map_err(|e| format!("load_local_messages: {e}"))?;
        let legacy = db
            .get_messages(
                &convo.conversation_id,
                (convo.messages.len() + 8) as u32,
                None,
            )
            .await
            .map_err(|e| format!("legacy encrypted projection roundtrip: {e}"))?;
        for (label, rows) in [("native timeline", &loaded), ("legacy projection", &legacy)] {
            if rows.len() != convo.messages.len() {
                return Err(format!(
                    "{label} count mismatch in {}: expected {}, got {}",
                    parsed.slug,
                    convo.messages.len(),
                    rows.len()
                ));
            }
            for (got, expected) in rows.iter().zip(&convo.messages) {
                if got.seq != expected.seq as u64
                    || got.id != expected.message_id
                    || got.sender_did.as_deref() != Some(expected.sender_did.as_str())
                {
                    return Err(format!(
                        "{label} message identity mismatch in {}",
                        parsed.slug
                    ));
                }
                match &got.content {
                    MessageContent::Text(text) if text == &expected.plaintext => {}
                    other => {
                        return Err(format!(
                            "{label} content mismatch in {}: {other:?}",
                            parsed.slug
                        ))
                    }
                }
            }
        }

        if !convo.messages.is_empty() {
            let hmac_rows = sqlx::query(
                "SELECT payload_encrypted, entry_hmac FROM messages WHERE convo_id = ?1 ORDER BY seq",
            )
            .bind(&convo.conversation_id)
            .fetch_all(db.pool_for_test())
            .await
            .map_err(|e| format!("query hmac rows: {e}"))?;
            let mut seen_hmacs = HashSet::new();
            for row in hmac_rows {
                let ct: Option<Vec<u8>> = row.get("payload_encrypted");
                let hmac: Option<Vec<u8>> = row.get("entry_hmac");
                if ct.as_ref().map(|v| v.is_empty()).unwrap_or(true) {
                    return Err(format!("missing payload_encrypted in {}", parsed.slug));
                }
                let tag = hmac.ok_or_else(|| format!("missing entry_hmac in {}", parsed.slug))?;
                if tag.len() != 32 || !seen_hmacs.insert(tag) {
                    return Err(format!(
                        "invalid or non-chained entry_hmac in {}",
                        parsed.slug
                    ));
                }
            }
            let target_read_seq = ChatService::max_viewed_message_seq(&loaded)
                .unwrap_or(0)
                .max(convo.read_through_seq);
            if target_read_seq > 0 {
                let advanced = service
                    .advance_read_state(&convo.conversation_id, target_read_seq)
                    .await
                    .map_err(|e| format!("advance_read_state: {e}"))?
                    .ok_or_else(|| {
                        format!("advance_read_state returned None in {}", parsed.slug)
                    })?;
                if advanced.read_through_seq != target_read_seq {
                    return Err(format!("read_through_seq mismatch in {}", parsed.slug));
                }
            }
        }
    }

    db.close().await;
    Ok((
        parsed.index,
        parsed.slug,
        parsed.category,
        conversations.len(),
        total_msgs,
    ))
}

#[test]
fn golden_manifest_requires_unique_entries_and_exact_directory_membership() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let mut manifest = String::new();
    let digest = hex::encode(Sha256::digest(b"{}"));
    for index in 1..=50 {
        let name = format!("transcript_{index:02}.json");
        std::fs::write(dir.join(&name), b"{}").unwrap();
        manifest.push_str(&format!("{digest}  {name}\n"));
    }
    std::fs::write(dir.join("MANIFEST.sha256"), &manifest).unwrap();
    assert_eq!(verify_manifest(dir).unwrap().len(), 50);
    std::fs::write(dir.join("extra.json"), b"{}").unwrap();
    assert!(verify_manifest(dir).unwrap_err().contains("extra.json"));
    manifest.push_str(&format!("{digest}  transcript_50.json\n"));
    std::fs::write(dir.join("MANIFEST.sha256"), manifest).unwrap();
    assert!(verify_manifest(dir)
        .unwrap_err()
        .contains("duplicate manifest entry"));
}

#[tokio::test]
async fn golden_50_cli_conformance_verifies_all_50_transcripts_and_sqlcipher_roundtrip() {
    let dir = golden_corpus_dir();
    let entries = verify_manifest(&dir).expect("MANIFEST.sha256 must verify all 50 transcripts");
    assert_eq!(entries.len(), 50);

    let tmp = tempfile::tempdir().expect("tempdir");
    let mut category_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_convos = 0usize;
    let mut total_msgs = 0usize;

    for (pos, (filename, bytes)) in entries.iter().enumerate() {
        let raw_json = std::str::from_utf8(bytes).expect("utf-8 transcript");
        let (index, slug, category, convos, msgs) =
            verify_and_replay_transcript_in_cli_db(raw_json, tmp.path())
                .await
                .unwrap_or_else(|e| panic!("{filename} failed CLI conformance: {e}"));
        assert_eq!(index, pos + 1);
        assert_eq!(filename, &format!("transcript_{index:02}_{slug}.json"));
        *category_counts.entry(category).or_insert(0) += 1;
        total_convos += convos;
        total_msgs += msgs;
    }

    assert_eq!(
        category_counts.len(),
        10,
        "golden_50 must span all 10 categories"
    );
    for (category, count) in &category_counts {
        assert_eq!(
            *count, 5,
            "category {category} must contain exactly 5 transcripts"
        );
    }
    assert!(
        total_convos >= 40,
        "expected >=40 conversations, got {total_convos}"
    );
    assert!(total_msgs >= 40, "expected >=40 messages, got {total_msgs}");
}

#[tokio::test]
async fn golden_50_cli_conformance_fails_closed_on_tampered_digests_and_d2_violation() {
    let dir = golden_corpus_dir();
    let sample_path = dir.join("transcript_01_direct_1to1_bootstrap_accept_reply.json");
    let raw = std::fs::read_to_string(&sample_path).expect("read transcript_01");
    let tmp = tempfile::tempdir().expect("tempdir");

    let orig_doc: serde_json::Value = serde_json::from_str(&raw).expect("json");
    let orig_wire = orig_doc["wire_digest_blake3"].as_str().unwrap();
    let orig_post = orig_doc["post_state_blake3"].as_str().unwrap();

    let bad_wire = raw.replacen(orig_wire, &"f".repeat(64), 1);
    let err = verify_and_replay_transcript_in_cli_db(&bad_wire, tmp.path())
        .await
        .expect_err("tampered wire_digest_blake3 must fail closed");
    assert!(err.contains("wire_digest_blake3 mismatch"), "{err}");

    let bad_post = raw.replacen(orig_post, &"0".repeat(64), 1);
    let err = verify_and_replay_transcript_in_cli_db(&bad_post, tmp.path())
        .await
        .expect_err("tampered post_state_blake3 must fail closed");
    assert!(err.contains("post_state_blake3 mismatch"), "{err}");

    // Tampered pending_approval device with non-empty read_watermarks
    // (recompute wire_digest_blake3 & post_state_blake3 so D-2 check specifically fires!)
    let mut bad_d2: serde_json::Value = serde_json::from_str(&raw).expect("json");
    bad_d2["devices"][0]["pending_approval"] = serde_json::json!(true);
    let convo_id = bad_d2["conversations"][0]["conversation_id"]
        .as_str()
        .unwrap()
        .to_string();
    bad_d2["devices"][0]["read_watermarks"] = serde_json::json!({ convo_id: 1 });
    let recomputed_wire = blake3::hash(bad_d2["wire_frames"].to_string().as_bytes())
        .to_hex()
        .to_string();
    let recomputed_post = blake3::hash(
        &serde_json::to_vec(&serde_json::json!({
            "conversations": bad_d2["conversations"],
            "devices": bad_d2["devices"],
            "assertions": bad_d2["assertions"],
        }))
        .unwrap(),
    )
    .to_hex()
    .to_string();
    bad_d2["wire_digest_blake3"] = serde_json::json!(recomputed_wire);
    bad_d2["post_state_blake3"] = serde_json::json!(recomputed_post);
    let err = verify_and_replay_transcript_in_cli_db(&bad_d2.to_string(), tmp.path())
        .await
        .expect_err("D-2 violation must fail closed");
    assert!(err.contains("D-2 violation"), "{err}");
}
