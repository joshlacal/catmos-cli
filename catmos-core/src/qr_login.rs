//! P2 CLI Hybrid-PQ QR Partridge Linking (`docs/specs/partridge-stateless-qr-rendezvous.md`).
//!
//! Orchestrates the 3-stage hybrid PQ (`ML-KEM-768 + X25519`) QR rendezvous handshake over an
//! untrusted stateless relay (`POST /rendezvous`, `GET/PUT/DELETE /rendezvous/:id`) for
//! Partridge sibling-leaf / epoch-root E2EE handoff alongside standard ATProto OAuth 2.1.

use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use catbird_mls::client::qr_rendezvous::{
    relay_http, PartridgeAppHandoff, QrRendezvousChannelKind, QrRendezvousInitiator,
    QrRendezvousOffer, QrRendezvousQrPayload, QrRendezvousResponder, RendezvousChannelCreated,
    RendezvousHandoffBundle, RendezvousPollResult, RENDEZVOUS_PROTOCOL_VERSION,
};
use catbird_mls::client::PlatformTransport;
use rand::TryRng as _;

use crate::unified_client::CliUnifiedMlsClient;

/// Maximum UTF-8 byte length of a QR rendezvous device label (matches `catbird-mls`).
pub const MAX_DEVICE_LABEL_BYTES: usize = 128;

/// Generate a fresh 32-byte OS-CSPRNG unpadded base64url binding nonce for `jkt_new`.
pub fn generate_binding_nonce() -> Result<String> {
    let mut bytes = [0u8; 32];
    rand::rngs::SysRng
        .try_fill_bytes(&mut bytes)
        .map_err(|e| anyhow!("OS randomness unavailable: {e}"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Sanitize a display device label to valid UTF-8 printable characters within 128 bytes.
pub fn sanitize_device_label(raw: &str) -> String {
    let sanitized = crate::sanitize::sanitize_single_line(raw);
    let cleaned = sanitized.trim();
    if cleaned.is_empty() {
        return "catmos-cli".to_string();
    }
    let mut out = String::new();
    for ch in cleaned.chars() {
        if out.len() + ch.len_utf8() > MAX_DEVICE_LABEL_BYTES {
            break;
        }
        out.push(ch);
    }
    if out.is_empty() {
        "catmos-cli".to_string()
    } else {
        out
    }
}

/// Derive a sensible default device label from the system hostname.
pub fn default_device_label() -> String {
    let host = hostname::get()
        .ok()
        .and_then(|os| os.into_string().ok())
        .unwrap_or_else(|| "catmos-cli".to_string());
    sanitize_device_label(&format!("catmos-cli ({host})"))
}

/// Active New-Device QR login offer posted to a stateless rendezvous relay (`seq = 1`).
pub struct QrLoginOfferState {
    initiator: QrRendezvousInitiator,
    pub channel: RendezvousChannelCreated,
    pub qr_payload: QrRendezvousQrPayload,
    pub qr_json: String,
    pub terminal_qr: String,
}

impl QrLoginOfferState {
    /// Start Stage 1: build ephemeral `ML-KEM-768 + X25519` offer bound to `jkt_new`,
    /// post it to `relay_base_url/rendezvous`, and render compact Unicode half-block terminal QR.
    pub fn start(
        transport: &dyn PlatformTransport,
        relay_base_url: &str,
        jkt_new: &str,
        client_id: Option<&str>,
        device_label: Option<&str>,
    ) -> Result<Self> {
        let sanitized = device_label.map(sanitize_device_label);
        let initiator = QrRendezvousInitiator::start(jkt_new, client_id, sanitized.as_deref())
            .context("create P2 QR rendezvous offer")?;
        let channel =
            relay_http::post_rendezvous_offer(transport, relay_base_url, &initiator.offer_bytes)
                .context("post Stage-1 offer to rendezvous relay")?;
        let qr_payload = initiator
            .qr_payload(&channel.url)
            .context("build QR rendezvous payload")?;
        let qr_json = qr_payload
            .to_qr_json()
            .context("serialize QR rendezvous payload")?;
        let terminal_qr =
            crate::qr::render_terminal_qr(&qr_json).context("encode terminal Unicode QR code")?;
        Ok(Self {
            initiator,
            channel,
            qr_payload,
            qr_json,
            terminal_qr,
        })
    }

    /// Poll `GET <channel_url>` until Stage-2 `kem_accept` arrives, decapsulate hybrid KEM,
    /// and return `(two_digit_check_code, stage2_etag)`.
    pub async fn wait_for_kem_accept(
        &mut self,
        transport: &dyn PlatformTransport,
        poll_interval: Duration,
        timeout: Duration,
    ) -> Result<(String, String)> {
        let deadline = Instant::now() + timeout;
        let expected_etag = self.channel.etag.clone();
        loop {
            match relay_http::get_rendezvous_frame(
                transport,
                &self.channel.url,
                Some(expected_etag.as_str()),
            )? {
                RendezvousPollResult::NotModified { .. } => {}
                RendezvousPollResult::ExpiredOrNotFound => {
                    bail!("QR rendezvous channel expired or was cancelled before scan");
                }
                RendezvousPollResult::Payload { etag, body, .. } => {
                    if etag == expected_etag {
                        // Relay ignored If-None-Match and echoed Stage-1 offer.
                    } else {
                        let check_code = self
                            .initiator
                            .accept_kem_reply(&body)
                            .context("decapsulate Stage-2 kem_accept")?;
                        return Ok((check_code, etag));
                    }
                }
            }
            if Instant::now() >= deadline {
                let _ = relay_http::delete_rendezvous_channel(transport, &self.channel.url);
                bail!("Timed out waiting for an existing device to scan the QR code");
            }
            tokio::time::sleep(poll_interval).await;
        }
    }

    /// Poll `GET <channel_url>` until Stage-3 `handoff_bundle` arrives, immediately `DELETE`
    /// the relay channel, and decrypt/return [`RendezvousHandoffBundle`].
    pub async fn wait_for_handoff(
        self,
        transport: &dyn PlatformTransport,
        stage2_etag: &str,
        poll_interval: Duration,
        timeout: Duration,
    ) -> Result<RendezvousHandoffBundle> {
        let deadline = Instant::now() + timeout;
        loop {
            match relay_http::get_rendezvous_frame(transport, &self.channel.url, Some(stage2_etag))?
            {
                RendezvousPollResult::NotModified { .. } => {}
                RendezvousPollResult::ExpiredOrNotFound => {
                    bail!("QR rendezvous was cancelled or rejected by the existing device");
                }
                RendezvousPollResult::Payload { etag, body, .. } => {
                    if etag == stage2_etag {
                        // Still at Stage 2.
                    } else {
                        let _ = relay_http::delete_rendezvous_channel(transport, &self.channel.url);
                        let bundle = self
                            .initiator
                            .finish_handoff(&body)
                            .context("decrypt Stage-3 handoff_bundle")?;
                        return Ok(bundle);
                    }
                }
            }
            if Instant::now() >= deadline {
                let _ = relay_http::delete_rendezvous_channel(transport, &self.channel.url);
                bail!("Timed out waiting for existing device confirmation");
            }
            tokio::time::sleep(poll_interval).await;
        }
    }

    /// Destroy the rendezvous channel early on cancellation/error.
    pub fn abort(&self, transport: &dyn PlatformTransport) {
        let _ = relay_http::delete_rendezvous_channel(transport, &self.channel.url);
    }
}

/// Active Existing-Device QR link session after fetching Stage-1 offer and posting Stage-2 `kem_accept`.
pub struct QrLinkResponderSession {
    channel_url: String,
    stage2_etag: String,
    responder: QrRendezvousResponder,
}

impl QrLinkResponderSession {
    /// Parse scanned/pasted QR JSON, fetch Stage-1 offer from the relay, verify commitment `k`
    /// in constant time, perform hybrid `ML-KEM-768 + X25519` encapsulation, and write Stage-2
    /// `kem_accept` (`seq = 1 → 2`) so the new device can display its 2-digit check code.
    pub fn accept_qr_payload(transport: &dyn PlatformTransport, qr_json: &str) -> Result<Self> {
        let qr = QrRendezvousQrPayload::from_qr_json(qr_json)
            .context("parse P2 QR rendezvous JSON payload")?;
        ensure!(
            qr.channel_kind()? == QrRendezvousChannelKind::StatelessRelay,
            "QR payload does not target a stateless HTTPS rendezvous relay"
        );
        let (stage1_etag, offer_bytes) =
            match relay_http::get_rendezvous_frame(transport, &qr.r, None)? {
                RendezvousPollResult::Payload { etag, body, .. } => (etag, body),
                RendezvousPollResult::ExpiredOrNotFound => {
                    bail!("QR rendezvous channel expired or was not found on the relay");
                }
                RendezvousPollResult::NotModified { .. } => {
                    bail!("Unexpected 304 Not Modified while fetching Stage-1 offer");
                }
            };
        let responder = QrRendezvousResponder::accept_offer(&qr, &offer_bytes)
            .context("verify QR offer commitment and encapsulate hybrid PQ KEM")?;
        let expected_match = if stage1_etag.is_empty() {
            "\"1\"".to_string()
        } else {
            stage1_etag
        };
        let stage2_etag = relay_http::put_rendezvous_frame(
            transport,
            &qr.r,
            &expected_match,
            &responder.kem_accept_bytes,
        )
        .context("post Stage-2 kem_accept to rendezvous relay")?;
        Ok(Self {
            channel_url: qr.r,
            stage2_etag,
            responder,
        })
    }

    pub fn offer(&self) -> &QrRendezvousOffer {
        &self.responder.offer
    }

    /// Sanitized single-line device label for safe terminal display.
    /// Use [`Self::offer`] if the raw protocol value is needed.
    pub fn device_label(&self) -> Option<String> {
        self.responder
            .offer
            .device_label
            .as_deref()
            .map(|raw| {
                crate::sanitize::sanitize_single_line(raw)
                    .trim()
                    .to_string()
            })
            .filter(|s| !s.is_empty())
    }

    /// Sanitized single-line client ID for safe terminal display.
    /// Use [`Self::offer`] if the raw protocol value is needed.
    pub fn client_id(&self) -> Option<String> {
        self.responder
            .offer
            .client_id
            .as_deref()
            .map(|raw| {
                crate::sanitize::sanitize_single_line(raw)
                    .trim()
                    .to_string()
            })
            .filter(|s| !s.is_empty())
    }

    pub fn jkt_new(&self) -> &str {
        &self.responder.offer.jkt_new
    }

    pub fn expected_check_code(&self) -> &str {
        self.responder.check_code()
    }

    /// Verify the user-entered 2-digit check code in constant time BEFORE signing any
    /// Partridge sibling approval or releasing handoff secrets (P2 draft §4.4).
    pub fn verify_check_code(&self, entered_check_code: &str) -> bool {
        use subtle::ConstantTimeEq as _;
        let entered = entered_check_code.trim().as_bytes();
        let expected = self.responder.check_code().as_bytes();
        entered.len() == expected.len() && bool::from(entered.ct_eq(expected))
    }

    pub fn channel_url(&self) -> &str {
        &self.channel_url
    }

    /// Abort linking and immediately destroy the relay channel (`DELETE`).
    pub fn abort(self, transport: &dyn PlatformTransport) {
        let _ = relay_http::delete_rendezvous_channel(transport, &self.channel_url);
    }

    /// Verify the user-entered 2-digit check code in constant time; on mismatch, immediately
    /// call `DELETE` on the relay channel and return an error without sending any secrets.
    /// On match, encrypt `bundle` and write Stage-3 `handoff_bundle` (`seq = 2 → 3`).
    pub fn confirm_and_send_handoff(
        self,
        transport: &dyn PlatformTransport,
        entered_check_code: &str,
        bundle: &RendezvousHandoffBundle,
    ) -> Result<String> {
        let channel_url = self.channel_url;
        let stage2_etag = self.stage2_etag;
        let frame_bytes = match self
            .responder
            .seal_confirmed_handoff(entered_check_code, bundle)
        {
            Ok(bytes) => bytes,
            Err(err) => {
                let _ = relay_http::delete_rendezvous_channel(transport, &channel_url);
                return Err(anyhow!(
                    "2-digit check code mismatch — aborted linking and destroyed relay channel ({err})"
                ));
            }
        };
        let expected_match = if stage2_etag.is_empty() {
            "\"2\"".to_string()
        } else {
            stage2_etag
        };
        relay_http::put_rendezvous_frame(transport, &channel_url, &expected_match, &frame_bytes)
            .context("write Stage-3 encrypted handoff_bundle to rendezvous relay")
    }
}

/// Construct a [`RendezvousHandoffBundle`] carrying an optional [`PartridgeAppHandoff`]
/// (always with `delegated_auth_code: None`; OAuth runs via standard ATProto PAR/PKCE).
pub fn build_handoff_bundle(
    did: &str,
    app_handoff: Option<PartridgeAppHandoff>,
) -> RendezvousHandoffBundle {
    RendezvousHandoffBundle {
        v: RENDEZVOUS_PROTOCOL_VERSION,
        did: did.to_owned(),
        issuer: None,
        token_endpoint: None,
        delegated_auth_code: None,
        scope: None,
        app_handoff,
    }
}

/// Approve `target_device_id` on the delivery service (cross-verifying against PDS via
/// [`CliUnifiedMlsClient::approve_device`], persisting local sibling recognition and the
/// canonical `#siblingLeafApproval` certificate atomically) and build a [`PartridgeAppHandoff`]
/// from the persisted certificate.
///
/// Fails closed if approval is rejected by the delivery service, if no issued certificate was
/// persisted, or if the issued certificate's target device ID, signing key, or auth generation
/// differs from the device details confirmed with the user.
pub fn approve_and_build_partridge_app_handoff(
    client: &CliUnifiedMlsClient,
    target_device_id: &str,
    expected_signature_public_key: &[u8],
    expected_auth_generation: i64,
    epoch_root: Option<&[u8; 32]>,
) -> Result<PartridgeAppHandoff> {
    // Re-verify live DS device key and auth generation BEFORE submitting approveDevice
    // so a key rotation or substitution between prompt and confirmation fails closed
    // without approving an unconfirmed key on the delivery service.
    let canonical_target = target_device_id.trim();
    let live_target = client
        .list_devices()
        .context("refresh device list before approving target device")?
        .into_iter()
        .find(|d| d.device_id.eq_ignore_ascii_case(canonical_target))
        .ok_or_else(|| {
            anyhow!("target device {canonical_target} no longer present in device list")
        })?;
    ensure!(
        live_target.signature_public_key.as_slice() == expected_signature_public_key,
        "live target device {canonical_target} requesterSigningPublicKey changed since confirmation"
    );
    ensure!(
        live_target.auth_generation == expected_auth_generation,
        "live target device {canonical_target} requesterAuthGeneration {} changed from confirmed {}",
        live_target.auth_generation,
        expected_auth_generation
    );

    client
        .approve_device(canonical_target)
        .context("approve target device on delivery service before QR handoff")?;
    let sibling_leaf_cert_json = client
        .issued_sibling_leaf_approval(canonical_target)
        .context("load issued blue.catbird.chat.defs#siblingLeafApproval")?
        .ok_or_else(|| {
            anyhow!(
                "device {canonical_target} was approved but no issued siblingLeafApproval certificate was persisted"
            )
        })?;
    verify_issued_cert_matches_target(
        &sibling_leaf_cert_json,
        canonical_target,
        expected_signature_public_key,
        expected_auth_generation,
    )?;
    let sig_bytes = extract_cert_signature_bytes(&sibling_leaf_cert_json)?;
    Ok(PartridgeAppHandoff {
        partridge_epoch_root: epoch_root
            .map(|r| URL_SAFE_NO_PAD.encode(r))
            .unwrap_or_default(),
        sibling_approve_sig: URL_SAFE_NO_PAD.encode(sig_bytes),
        sibling_leaf_cert_json,
    })
}

/// Build a [`PartridgeAppHandoff`] on an existing active device by signing a canonical
/// `blue.catbird.chat.defs#siblingLeafApproval` certificate locally without submitting
/// `blue.catbird.chat.approveDevice`.
///
/// Live linking flows (such as `catmos partridge link --target-device-id`) MUST call
/// [`approve_and_build_partridge_app_handoff`] so the target device is approved on the
/// delivery service and recognized locally before sealing the handoff bundle.
pub fn build_partridge_app_handoff(
    client: &CliUnifiedMlsClient,
    target_device_id: &str,
    target_signature_public_key: &[u8],
    target_auth_generation: i64,
    epoch_root: Option<&[u8; 32]>,
) -> Result<PartridgeAppHandoff> {
    let sibling_leaf_cert_json = client
        .sign_sibling_leaf_approval(
            target_device_id,
            target_signature_public_key,
            target_auth_generation,
        )
        .context("sign blue.catbird.chat.defs#siblingLeafApproval")?;
    let sig_bytes = extract_cert_signature_bytes(&sibling_leaf_cert_json)?;
    Ok(PartridgeAppHandoff {
        partridge_epoch_root: epoch_root
            .map(|r| URL_SAFE_NO_PAD.encode(r))
            .unwrap_or_default(),
        sibling_approve_sig: URL_SAFE_NO_PAD.encode(sig_bytes),
        sibling_leaf_cert_json,
    })
}

fn decode_lexicon_bytes_field(value: &serde_json::Value, field: &str) -> Result<Vec<u8>> {
    let raw = value
        .get(field)
        .ok_or_else(|| anyhow!("siblingLeafApproval missing {field} field"))?;
    let encoded = raw
        .get("$bytes")
        .and_then(serde_json::Value::as_str)
        .or_else(|| raw.as_str())
        .ok_or_else(|| anyhow!("siblingLeafApproval {field} is not bytes/string"))?;
    STANDARD
        .decode(encoded)
        .or_else(|_| STANDARD_NO_PAD.decode(encoded))
        .or_else(|_| URL_SAFE_NO_PAD.decode(encoded))
        .with_context(|| format!("decode siblingLeafApproval {field}"))
}

fn verify_issued_cert_matches_target(
    cert_json: &str,
    expected_device_id: &str,
    expected_signature_public_key: &[u8],
    expected_auth_generation: i64,
) -> Result<()> {
    let parsed: serde_json::Value =
        serde_json::from_str(cert_json).context("parse siblingLeafApproval JSON")?;
    let cert_device_id = parsed
        .get("requesterDeviceId")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow!("siblingLeafApproval missing requesterDeviceId field"))?;
    ensure!(
        cert_device_id.eq_ignore_ascii_case(expected_device_id.trim()),
        "issued siblingLeafApproval requesterDeviceId {cert_device_id} did not match confirmed target {expected_device_id}"
    );
    let cert_pk = decode_lexicon_bytes_field(&parsed, "requesterSigningPublicKey")?;
    ensure!(
        cert_pk.as_slice() == expected_signature_public_key,
        "issued siblingLeafApproval requesterSigningPublicKey did not match confirmed target key"
    );
    let cert_auth_gen = parsed
        .get("requesterAuthGeneration")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| anyhow!("siblingLeafApproval missing requesterAuthGeneration field"))?;
    ensure!(
        cert_auth_gen == expected_auth_generation,
        "issued siblingLeafApproval requesterAuthGeneration {cert_auth_gen} did not match confirmed generation {expected_auth_generation}"
    );
    Ok(())
}

fn extract_cert_signature_bytes(cert_json: &str) -> Result<Vec<u8>> {
    let parsed: serde_json::Value =
        serde_json::from_str(cert_json).context("parse siblingLeafApproval JSON")?;
    let decoded = decode_lexicon_bytes_field(&parsed, "signature")?;
    ensure!(
        decoded.len() == 64,
        "expected 64-byte Ed25519 signature, got {} bytes",
        decoded.len()
    );
    Ok(decoded)
}

/// Summary of E2EE Partridge handoff artifacts applied on the new device.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppliedPartridgeHandoff {
    pub admission_proof_stored: bool,
    pub has_epoch_root: bool,
    pub has_sibling_approve_sig: bool,
}

/// Validate and apply a received [`PartridgeAppHandoff`] on the new device (persisting
/// `sibling_leaf_cert_json` via `store_own_admission_proof`).
pub fn apply_partridge_app_handoff(
    client: &CliUnifiedMlsClient,
    handoff: &PartridgeAppHandoff,
) -> Result<AppliedPartridgeHandoff> {
    let mut summary = AppliedPartridgeHandoff::default();
    if !handoff.partridge_epoch_root.trim().is_empty() {
        let root_bytes = URL_SAFE_NO_PAD
            .decode(handoff.partridge_epoch_root.trim())
            .context("decode partridge_epoch_root base64url")?;
        ensure!(
            root_bytes.len() == 32,
            "partridge_epoch_root must decode to 32 bytes"
        );
        summary.has_epoch_root = true;
    }
    if !handoff.sibling_approve_sig.trim().is_empty() {
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(handoff.sibling_approve_sig.trim())
            .context("decode sibling_approve_sig base64url")?;
        ensure!(
            sig_bytes.len() == 64,
            "sibling_approve_sig must decode to 64 bytes"
        );
        summary.has_sibling_approve_sig = true;
    }
    if !handoff.sibling_leaf_cert_json.trim().is_empty() {
        client
            .store_own_admission_proof(&handoff.sibling_leaf_cert_json)
            .context("store own siblingLeafApproval admissionProof")?;
        summary.admission_proof_stored = true;
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use catbird_mls::client::{PlatformHttpHeader, PlatformHttpRequest, PlatformHttpResponse};
    use catbird_mls::MLSError;
    use serde_json::json;

    use super::*;

    /// In-memory stateless rendezvous relay implementing draft spec §3 (`POST/GET/PUT/DELETE`).
    struct MockRelayTransport {
        base_url: String,
        channels: Mutex<HashMap<String, (u8, Vec<u8>)>>,
        deleted: Mutex<Vec<String>>,
    }

    impl MockRelayTransport {
        fn new(base_url: &str) -> Self {
            Self {
                base_url: base_url.trim_end_matches('/').to_owned(),
                channels: Mutex::new(HashMap::new()),
                deleted: Mutex::new(Vec::new()),
            }
        }

        fn was_deleted(&self, url: &str) -> bool {
            self.deleted.lock().unwrap().iter().any(|u| u == url)
        }
    }

    impl PlatformTransport for MockRelayTransport {
        fn execute_http(
            &self,
            request: PlatformHttpRequest,
        ) -> Result<PlatformHttpResponse, MLSError> {
            let post_url = format!("{}/rendezvous", self.base_url);
            if request.method == "POST" && request.url == post_url {
                let body = request.body.unwrap_or_default();
                let id = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
                let url = format!("{}/rendezvous/{id}", self.base_url);
                self.channels.lock().unwrap().insert(id.clone(), (1, body));
                return Ok(PlatformHttpResponse {
                    status: 201,
                    headers: vec![PlatformHttpHeader {
                        name: "etag".into(),
                        value: "\"1\"".into(),
                    }],
                    body: serde_json::to_vec(&json!({
                        "id": id,
                        "url": url,
                        "expires_in": 180,
                        "etag": "\"1\"",
                    }))
                    .unwrap(),
                });
            }

            let prefix = format!("{}/rendezvous/", self.base_url);
            let Some(id) = request.url.strip_prefix(&prefix) else {
                return Ok(PlatformHttpResponse {
                    status: 404,
                    headers: Vec::new(),
                    body: Vec::new(),
                });
            };

            let hdr = |name: &str| {
                request
                    .headers
                    .iter()
                    .find(|h| h.name.eq_ignore_ascii_case(name))
                    .map(|h| h.value.as_str())
            };

            match request.method.as_str() {
                "GET" => {
                    let guard = self.channels.lock().unwrap();
                    let Some((seq, data)) = guard.get(id) else {
                        return Ok(PlatformHttpResponse {
                            status: 404,
                            headers: Vec::new(),
                            body: Vec::new(),
                        });
                    };
                    let etag = format!("\"{seq}\"");
                    if hdr("if-none-match") == Some(etag.as_str()) {
                        return Ok(PlatformHttpResponse {
                            status: 304,
                            headers: vec![
                                PlatformHttpHeader {
                                    name: "etag".into(),
                                    value: etag,
                                },
                                PlatformHttpHeader {
                                    name: "x-rendezvous-expires-in".into(),
                                    value: "170".into(),
                                },
                            ],
                            body: Vec::new(),
                        });
                    }
                    Ok(PlatformHttpResponse {
                        status: 200,
                        headers: vec![
                            PlatformHttpHeader {
                                name: "etag".into(),
                                value: etag,
                            },
                            PlatformHttpHeader {
                                name: "x-rendezvous-expires-in".into(),
                                value: "170".into(),
                            },
                        ],
                        body: data.clone(),
                    })
                }
                "PUT" => {
                    let mut guard = self.channels.lock().unwrap();
                    let Some((seq, data)) = guard.get_mut(id) else {
                        return Ok(PlatformHttpResponse {
                            status: 404,
                            headers: Vec::new(),
                            body: Vec::new(),
                        });
                    };
                    let current_etag = format!("\"{seq}\"");
                    if let Some(if_match) = hdr("if-match") {
                        if if_match != current_etag {
                            return Ok(PlatformHttpResponse {
                                status: 412,
                                headers: Vec::new(),
                                body: Vec::new(),
                            });
                        }
                    }
                    if *seq >= 3 {
                        return Ok(PlatformHttpResponse {
                            status: 409,
                            headers: Vec::new(),
                            body: Vec::new(),
                        });
                    }
                    *seq += 1;
                    *data = request.body.unwrap_or_default();
                    let next_etag = format!("\"{seq}\"");
                    Ok(PlatformHttpResponse {
                        status: 200,
                        headers: vec![PlatformHttpHeader {
                            name: "etag".into(),
                            value: next_etag.clone(),
                        }],
                        body: serde_json::to_vec(&json!({
                            "etag": next_etag,
                            "expires_in": 165,
                        }))
                        .unwrap(),
                    })
                }
                "DELETE" => {
                    let removed = self.channels.lock().unwrap().remove(id).is_some();
                    self.deleted.lock().unwrap().push(request.url);
                    Ok(PlatformHttpResponse {
                        status: if removed { 204 } else { 404 },
                        headers: Vec::new(),
                        body: Vec::new(),
                    })
                }
                _ => Ok(PlatformHttpResponse {
                    status: 405,
                    headers: Vec::new(),
                    body: Vec::new(),
                }),
            }
        }

        fn connect_realtime_stream(&self, _: String, _: Option<i64>) -> Result<(), MLSError> {
            Ok(())
        }

        fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
            Ok(())
        }
    }

    #[test]
    fn binding_nonce_is_fresh_32_byte_base64url() {
        let a = generate_binding_nonce().unwrap();
        let b = generate_binding_nonce().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), 43);
        assert_eq!(URL_SAFE_NO_PAD.decode(&a).unwrap().len(), 32);
    }

    #[tokio::test]
    async fn p2_qr_handshake_roundtrip_verifies_check_code_deletes_relay_and_applies_handoff() {
        let relay = Arc::new(MockRelayTransport::new("https://relay.catmos.test"));
        let relay_transport = catbird_mls::client::traits::in_memory_public_reads(relay.clone());
        let binding_nonce = generate_binding_nonce().unwrap();
        let mut offer = QrLoginOfferState::start(
            relay_transport.as_ref(),
            "https://relay.catmos.test",
            &binding_nonce,
            Some("https://catmos.catbird.blue/oauth/client-metadata.json"),
            Some("MacBook Pro CLI"),
        )
        .expect("start Stage-1 QR offer");

        // Compact Unicode QR must use only half-block characters.
        assert!(offer
            .terminal_qr
            .chars()
            .all(|c| matches!(c, '▀' | '▄' | '█' | ' ' | '\n')));
        let channel_url = offer.channel.url.clone();

        // Existing device scans QR JSON, verifies `k`, and posts Stage-2 `kem_accept`.
        let responder =
            QrLinkResponderSession::accept_qr_payload(relay_transport.as_ref(), &offer.qr_json)
                .expect("responder accept QR payload");
        assert_eq!(responder.device_label().as_deref(), Some("MacBook Pro CLI"));
        assert_eq!(responder.jkt_new(), binding_nonce);

        // New device polls Stage-2 `kem_accept` and derives identical 2-digit check code.
        let (new_check_code, stage2_etag) = offer
            .wait_for_kem_accept(
                relay_transport.as_ref(),
                Duration::from_millis(5),
                Duration::from_secs(2),
            )
            .await
            .expect("new device Stage-2 kem_accept");
        assert_eq!(new_check_code, responder.expected_check_code());
        assert_eq!(new_check_code.len(), 2);

        // Existing device creates a real signed siblingLeafApproval cert and seals Stage-3 bundle.
        let tmp_existing = tempfile::tempdir().unwrap();
        let existing_client = CliUnifiedMlsClient::open_for_testing(
            tmp_existing.path().to_path_buf(),
            "did:plc:z72i7hdynmk6r22z27h6tvur",
            true,
        )
        .unwrap();
        existing_client.enroll_with_fixture_grant().unwrap();
        let target_dev_id = uuid::Uuid::new_v4().hyphenated().to_string();
        let handoff = build_partridge_app_handoff(
            &existing_client,
            &target_dev_id,
            &[0x33u8; 32],
            1,
            Some(&[0xAAu8; 32]),
        )
        .expect("build PartridgeAppHandoff");
        let bundle =
            build_handoff_bundle("did:plc:z72i7hdynmk6r22z27h6tvur", Some(handoff.clone()));
        assert!(bundle.delegated_auth_code.is_none());

        responder
            .confirm_and_send_handoff(relay_transport.as_ref(), &new_check_code, &bundle)
            .expect("responder seal & send Stage-3 handoff");

        // New device polls Stage-3 handoff, deletes channel, and decrypts exact bundle.
        let recovered = offer
            .wait_for_handoff(
                relay_transport.as_ref(),
                &stage2_etag,
                Duration::from_millis(5),
                Duration::from_secs(2),
            )
            .await
            .expect("new device decrypt Stage-3 handoff");
        assert!(
            relay.was_deleted(&channel_url),
            "new device must DELETE relay channel after reading Stage-3 frame"
        );
        assert_eq!(recovered, bundle);
        assert!(recovered.delegated_auth_code.is_none());

        // New device persists received siblingLeafApproval via `store_own_admission_proof`.
        let tmp_new = tempfile::tempdir().unwrap();
        let new_client = CliUnifiedMlsClient::open_for_testing(
            tmp_new.path().to_path_buf(),
            "did:plc:z72i7hdynmk6r22z27h6tvur",
            true,
        )
        .unwrap();
        let applied =
            apply_partridge_app_handoff(&new_client, recovered.app_handoff.as_ref().unwrap())
                .expect("apply PartridgeAppHandoff");
        assert!(applied.admission_proof_stored);
        assert!(applied.has_epoch_root);
        assert!(applied.has_sibling_approve_sig);
    }

    #[tokio::test]
    async fn p2_qr_check_code_mismatch_aborts_and_deletes_relay_channel() {
        let relay = Arc::new(MockRelayTransport::new("https://relay.catmos.test"));
        let relay_transport = catbird_mls::client::traits::in_memory_public_reads(relay.clone());
        let binding_nonce = generate_binding_nonce().unwrap();
        let mut offer = QrLoginOfferState::start(
            relay_transport.as_ref(),
            "https://relay.catmos.test",
            &binding_nonce,
            None,
            Some("Linux Laptop"),
        )
        .unwrap();
        let channel_url = offer.channel.url.clone();

        let responder =
            QrLinkResponderSession::accept_qr_payload(relay_transport.as_ref(), &offer.qr_json)
                .unwrap();
        let (good_code, stage2_etag) = offer
            .wait_for_kem_accept(
                relay_transport.as_ref(),
                Duration::from_millis(5),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        let wrong_code = format!("{:02}", (good_code.parse::<u32>().unwrap() + 1) % 100);
        // Constant-time check gate must accept the matching code (trimmed)
        // and reject wrong/malformed codes before any signing or SQLCipher write.
        assert!(responder.verify_check_code(&good_code));
        assert!(responder.verify_check_code(&format!("  {good_code}\n")));
        assert!(!responder.verify_check_code(&wrong_code));
        assert!(!responder.verify_check_code(""));
        assert!(!responder.verify_check_code(&format!("{good_code}0")));

        let bundle = build_handoff_bundle("did:plc:z72i7hdynmk6r22z27h6tvur", None);

        let err = responder
            .confirm_and_send_handoff(relay_transport.as_ref(), &wrong_code, &bundle)
            .expect_err("wrong 2-digit check code MUST fail");
        assert!(err.to_string().contains("mismatch"));
        assert!(
            relay.was_deleted(&channel_url),
            "check-code mismatch MUST call DELETE on the rendezvous relay"
        );

        let wait_err = offer
            .wait_for_handoff(
                relay_transport.as_ref(),
                &stage2_etag,
                Duration::from_millis(5),
                Duration::from_secs(2),
            )
            .await
            .expect_err("new device must see cancelled/deleted channel");
        assert!(wait_err.to_string().contains("cancelled"));
    }

    #[test]
    fn sanitize_device_label_strips_ansi_c1_and_bidi_controls() {
        assert_eq!(
            sanitize_device_label(
                "  \x1b[31mMacBook\x1b[0m \x1b]52;c;cHduZWQ=\x07\u{009B}32mPro\u{202E}CLI  "
            ),
            "MacBook ProCLI"
        );
        assert_eq!(
            sanitize_device_label("\x1b[31m\u{202E}\u{0090}x\u{009C}"),
            "catmos-cli"
        );
        assert_eq!(
            sanitize_device_label("開発用 Laptop 🚀"),
            "開発用 Laptop 🚀"
        );
    }

    #[test]
    fn responder_getters_sanitize_malicious_relay_offer_fields() {
        let relay = Arc::new(MockRelayTransport::new("https://relay.catmos.test"));
        let relay_transport = catbird_mls::client::traits::in_memory_public_reads(relay);
        let binding_nonce = generate_binding_nonce().unwrap();
        // Bypass initiator-side sanitize_device_label by building a raw protocol offer directly
        // (simulating an untrusted peer/relay supplying malicious Stage-1 fields).
        let malicious_label =
            "\x1b[31mEvil\x1b]8;;https://phish.test\x07Laptop\x1b]8;;\x07\u{202E}\u{009B}2J";
        let malicious_client_id = "https://evil.test/\x1b]52;c;cHduZWQ=\x07client\r\nspoof";
        let initiator = QrRendezvousInitiator::start(
            &binding_nonce,
            Some(malicious_client_id),
            Some(malicious_label),
        )
        .unwrap();
        let channel = relay_http::post_rendezvous_offer(
            relay_transport.as_ref(),
            "https://relay.catmos.test",
            &initiator.offer_bytes,
        )
        .unwrap();
        let qr_json = initiator
            .qr_payload(&channel.url)
            .unwrap()
            .to_qr_json()
            .unwrap();

        let responder =
            QrLinkResponderSession::accept_qr_payload(relay_transport.as_ref(), &qr_json).unwrap();
        assert_eq!(responder.device_label().as_deref(), Some("EvilLaptop"));
        assert_eq!(
            responder.client_id().as_deref(),
            Some("https://evil.test/client spoof")
        );
        // Canonical raw offer remains untouched.
        assert_eq!(
            responder.offer().device_label.as_deref(),
            Some(malicious_label)
        );
    }

    #[test]
    fn p2_qr_approve_and_build_handoff_approves_on_ds_persists_cert_and_applies_on_new_device() {
        let shared_transport = Arc::new(crate::unified_client::CliPlatformTransport::new_mock(
            true, true,
        ));
        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";

        let dev_a_dir = tempfile::tempdir().unwrap();
        let dev_a = CliUnifiedMlsClient::open_for_testing_with_transport(
            dev_a_dir.path().to_path_buf(),
            did,
            shared_transport.clone(),
        )
        .unwrap();
        dev_a.enroll_with_fixture_grant().unwrap();

        shared_transport.set_mock_enrollment_requires_approval(true);
        let dev_b_dir = tempfile::tempdir().unwrap();
        let dev_b = CliUnifiedMlsClient::open_for_testing_with_transport(
            dev_b_dir.path().to_path_buf(),
            did,
            shared_transport.clone(),
        )
        .unwrap();
        dev_b.enroll_with_fixture_grant().unwrap();
        assert!(dev_b.is_device_pending_approval().unwrap());

        let listed_b = dev_a
            .list_devices()
            .unwrap()
            .into_iter()
            .find(|d| d.device_id == dev_b.device_id())
            .expect("pending device B visible in list_devices");
        assert_eq!(listed_b.status, "pending_approval");
        assert!(shared_transport.mock_approve_device_calls().is_empty());

        let handoff = approve_and_build_partridge_app_handoff(
            &dev_a,
            &listed_b.device_id,
            &listed_b.signature_public_key,
            listed_b.auth_generation,
            Some(&[0xBBu8; 32]),
        )
        .expect("approve target device on DS and build PartridgeAppHandoff");

        assert_eq!(
            shared_transport.mock_approve_device_calls(),
            vec![listed_b.device_id.clone()],
            "QR handoff MUST call blue.catbird.chat.approveDevice on the DS"
        );
        let listed_b_after = dev_a
            .list_devices()
            .unwrap()
            .into_iter()
            .find(|d| d.device_id == dev_b.device_id())
            .expect("device B still visible after approval");
        assert_eq!(listed_b_after.status, "active");

        let persisted_cert = dev_a
            .issued_sibling_leaf_approval(&listed_b.device_id)
            .unwrap()
            .expect("issued siblingLeafApproval must be persisted after approval");
        assert_eq!(handoff.sibling_leaf_cert_json, persisted_cert);

        let applied = apply_partridge_app_handoff(&dev_b, &handoff)
            .expect("apply approved PartridgeAppHandoff on new device");
        assert!(applied.admission_proof_stored);
        assert!(applied.has_epoch_root);
        assert!(applied.has_sibling_approve_sig);
    }

    #[test]
    fn p2_qr_approve_and_build_handoff_fails_closed_when_ds_rejects_approval() {
        let shared_transport = Arc::new(crate::unified_client::CliPlatformTransport::new_mock(
            true, true,
        ));
        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";

        let dev_a_dir = tempfile::tempdir().unwrap();
        let dev_a = CliUnifiedMlsClient::open_for_testing_with_transport(
            dev_a_dir.path().to_path_buf(),
            did,
            shared_transport.clone(),
        )
        .unwrap();
        dev_a.enroll_with_fixture_grant().unwrap();

        shared_transport.set_mock_enrollment_requires_approval(true);
        let dev_b_dir = tempfile::tempdir().unwrap();
        let dev_b = CliUnifiedMlsClient::open_for_testing_with_transport(
            dev_b_dir.path().to_path_buf(),
            did,
            shared_transport.clone(),
        )
        .unwrap();
        dev_b.enroll_with_fixture_grant().unwrap();

        let listed_b = dev_a
            .list_devices()
            .unwrap()
            .into_iter()
            .find(|d| d.device_id == dev_b.device_id())
            .unwrap();

        shared_transport.set_mock_fail_approve_device(true);
        let err = approve_and_build_partridge_app_handoff(
            &dev_a,
            &listed_b.device_id,
            &listed_b.signature_public_key,
            listed_b.auth_generation,
            None,
        )
        .expect_err("DS rejection of approveDevice MUST fail closed");
        assert!(err
            .to_string()
            .contains("approve target device on delivery service"));
        assert_eq!(
            shared_transport.mock_approve_device_calls(),
            vec![listed_b.device_id.clone()]
        );
        assert!(
            dev_a
                .issued_sibling_leaf_approval(&listed_b.device_id)
                .unwrap()
                .is_none(),
            "no siblingLeafApproval certificate may be persisted when approveDevice fails"
        );
    }

    #[test]
    fn p2_qr_approve_and_build_handoff_rejects_mismatched_expected_key() {
        let shared_transport = Arc::new(crate::unified_client::CliPlatformTransport::new_mock(
            true, true,
        ));
        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";

        let dev_a_dir = tempfile::tempdir().unwrap();
        let dev_a = CliUnifiedMlsClient::open_for_testing_with_transport(
            dev_a_dir.path().to_path_buf(),
            did,
            shared_transport.clone(),
        )
        .unwrap();
        dev_a.enroll_with_fixture_grant().unwrap();

        shared_transport.set_mock_enrollment_requires_approval(true);
        let dev_b_dir = tempfile::tempdir().unwrap();
        let dev_b = CliUnifiedMlsClient::open_for_testing_with_transport(
            dev_b_dir.path().to_path_buf(),
            did,
            shared_transport.clone(),
        )
        .unwrap();
        dev_b.enroll_with_fixture_grant().unwrap();

        let listed_b = dev_a
            .list_devices()
            .unwrap()
            .into_iter()
            .find(|d| d.device_id == dev_b.device_id())
            .unwrap();

        let mut wrong_key = listed_b.signature_public_key.clone();
        wrong_key[0] ^= 0xff;
        let err = approve_and_build_partridge_app_handoff(
            &dev_a,
            &listed_b.device_id,
            &wrong_key,
            listed_b.auth_generation,
            None,
        )
        .expect_err("key mismatch against confirmed target MUST fail closed");
        assert!(err.to_string().contains("requesterSigningPublicKey"));
        assert!(
            shared_transport.mock_approve_device_calls().is_empty(),
            "key mismatch MUST fail closed before calling approveDevice on the DS"
        );
        assert!(dev_a
            .issued_sibling_leaf_approval(&listed_b.device_id)
            .unwrap()
            .is_none());
    }
}
