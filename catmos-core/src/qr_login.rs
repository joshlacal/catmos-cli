//! P2 CLI QR Login & Existing-Device Linking (`atproto-device-delegation-rendezvous-draft.md`).
//!
//! Orchestrates the 3-stage hybrid PQ (`ML-KEM-768 + X25519`) QR rendezvous handshake over an
//! untrusted stateless relay (`POST /rendezvous`, `GET/PUT/DELETE /rendezvous/:id`) combined
//! with optional `.well-known`-discoverable ATProto OAuth AS device delegation (`Petrel`) and
//! Partridge sibling-leaf / epoch-root E2EE handoff.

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
use petrel::oauth::{
    DeviceDelegationRequest, DeviceDelegationResponse, PreparedDeviceDelegationKey,
    RedeemDeviceDelegationOptions, MAX_DEVICE_LABEL_BYTES,
};

use crate::auth::cab::{CabAccount, CabAuth};
use crate::unified_client::CliUnifiedMlsClient;

/// Sanitize a display device label to valid UTF-8 printable characters within 128 bytes.
pub fn sanitize_device_label(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|&c| c >= ' ' && c != '\x7f')
        .collect();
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

    pub fn device_label(&self) -> Option<&str> {
        self.responder.offer.device_label.as_deref()
    }

    pub fn client_id(&self) -> Option<&str> {
        self.responder.offer.client_id.as_deref()
    }

    pub fn jkt_new(&self) -> &str {
        &self.responder.offer.jkt_new
    }

    pub fn expected_check_code(&self) -> &str {
        self.responder.check_code()
    }

    /// Verify the user-entered 2-digit check code in constant time BEFORE minting any
    /// delegated OAuth code on the AS or signing any Partridge sibling approval (P2 draft §4.4).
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

/// Probe the user's PDS Authorization Server (`/.well-known/oauth-authorization-server`) via
/// Petrel and request a single-use `jkt_new`-bound delegated authorization code when supported.
/// Returns `Ok(None)` gracefully on standard non-delegating PDS Authorization Servers.
pub async fn probe_and_request_delegation(
    cab_auth: &CabAuth,
    did: &str,
    offer: &QrRendezvousOffer,
) -> Result<Option<DeviceDelegationResponse>> {
    if !cab_auth.supports_device_delegation(did).await? {
        return Ok(None);
    }
    cab_auth
        .request_device_delegation(
            did,
            DeviceDelegationRequest {
                jkt: &offer.jkt_new,
                scope: None,
                client_id: offer.client_id.as_deref(),
                device_label: offer.device_label.as_deref(),
            },
        )
        .await
}

/// Redeem `bundle.delegated_auth_code` via Petrel when present, returning `Ok(Some(CabAccount))`.
/// When `delegated_auth_code` is absent (non-delegating PDS Authorization Server), discards the
/// unused prepared DPoP key and returns `Ok(None)` so the caller can fall back to standard OAuth.
pub async fn redeem_handoff_session(
    cab_auth: &CabAuth,
    prepared: &PreparedDeviceDelegationKey,
    bundle: &RendezvousHandoffBundle,
) -> Result<Option<CabAccount>> {
    let (Some(code), Some(issuer)) = (
        bundle.delegated_auth_code.as_deref(),
        bundle.issuer.as_deref(),
    ) else {
        let _ = cab_auth.discard_device_delegation_key(prepared).await;
        return Ok(None);
    };
    let expected_did = petrel_core::Did::parse(&bundle.did)
        .context("invalid account DID in rendezvous handoff bundle")?;
    let account = cab_auth
        .redeem_device_delegation(
            code,
            issuer,
            prepared,
            RedeemDeviceDelegationOptions {
                token_endpoint: bundle.token_endpoint.as_deref(),
                client_id: Some(cab_auth.client_id()),
                expected_did: Some(&expected_did),
            },
        )
        .await
        .context("redeem delegated auth code at Authorization Server")?;
    Ok(Some(account))
}

/// Construct a [`RendezvousHandoffBundle`] combining optional AS delegation response and
/// optional [`PartridgeAppHandoff`].
pub fn build_handoff_bundle(
    did: &str,
    delegation: Option<&DeviceDelegationResponse>,
    app_handoff: Option<PartridgeAppHandoff>,
) -> RendezvousHandoffBundle {
    RendezvousHandoffBundle {
        v: RENDEZVOUS_PROTOCOL_VERSION,
        did: did.to_owned(),
        issuer: delegation.map(|d| d.issuer.clone()),
        token_endpoint: delegation.map(|d| d.token_endpoint.clone()),
        delegated_auth_code: delegation.map(|d| d.code.clone()),
        scope: delegation.map(|d| d.scope.clone()),
        app_handoff,
    }
}

/// Build a [`PartridgeAppHandoff`] on an existing active device by signing a canonical
/// `blue.catbird.chat.defs#siblingLeafApproval` certificate for the target device.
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

fn extract_cert_signature_bytes(cert_json: &str) -> Result<Vec<u8>> {
    let parsed: serde_json::Value =
        serde_json::from_str(cert_json).context("parse siblingLeafApproval JSON")?;
    let sig_field = parsed
        .get("signature")
        .ok_or_else(|| anyhow!("siblingLeafApproval missing signature field"))?;
    let encoded = sig_field
        .get("$bytes")
        .and_then(serde_json::Value::as_str)
        .or_else(|| sig_field.as_str())
        .ok_or_else(|| anyhow!("siblingLeafApproval signature is not bytes/string"))?;
    let decoded = STANDARD
        .decode(encoded)
        .or_else(|_| STANDARD_NO_PAD.decode(encoded))
        .or_else(|_| URL_SAFE_NO_PAD.decode(encoded))
        .context("decode siblingLeafApproval signature")?;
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

    use bytes::Bytes;
    use catbird_mls::client::{PlatformHttpHeader, PlatformHttpRequest, PlatformHttpResponse};
    use catbird_mls::MLSError;
    use http::{header, Request, Response};
    use petrel::net::{HttpTransport, SendOptions, SharedTransport, TransportError};
    use petrel::oauth::{
        Account, ClientAuth, EphemeralDpopKey, OAuthConfig, OAuthIdentity, OAuthIdentityError,
        OAuthIdentityResolver, Session, SessionRecord, DEVICE_DELEGATION_GRANT_TYPE,
    };
    use petrel::rt::{BoxFuture, MaybeSend};
    use petrel::storage::{MemorySecretStore, SessionStore};
    use petrel_core::{AtIdentifier, Did};
    use serde_json::{json, Value};
    use url::Url;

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

    #[tokio::test]
    async fn p2_qr_handshake_roundtrip_verifies_check_code_deletes_relay_and_applies_handoff() {
        let relay = Arc::new(MockRelayTransport::new("https://relay.catmos.test"));
        let ephemeral = EphemeralDpopKey::generate().unwrap();
        let mut offer = QrLoginOfferState::start(
            relay.as_ref(),
            "https://relay.catmos.test",
            ephemeral.jkt(),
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
        let responder = QrLinkResponderSession::accept_qr_payload(relay.as_ref(), &offer.qr_json)
            .expect("responder accept QR payload");
        assert_eq!(responder.device_label(), Some("MacBook Pro CLI"));
        assert_eq!(responder.jkt_new(), ephemeral.jkt());

        // New device polls Stage-2 `kem_accept` and derives identical 2-digit check code.
        let (new_check_code, stage2_etag) = offer
            .wait_for_kem_accept(
                relay.as_ref(),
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
        let bundle = build_handoff_bundle(
            "did:plc:z72i7hdynmk6r22z27h6tvur",
            None,
            Some(handoff.clone()),
        );

        responder
            .confirm_and_send_handoff(relay.as_ref(), &new_check_code, &bundle)
            .expect("responder seal & send Stage-3 handoff");

        // New device polls Stage-3 handoff, deletes channel, and decrypts exact bundle.
        let recovered = offer
            .wait_for_handoff(
                relay.as_ref(),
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
        let ephemeral = EphemeralDpopKey::generate().unwrap();
        let mut offer = QrLoginOfferState::start(
            relay.as_ref(),
            "https://relay.catmos.test",
            ephemeral.jkt(),
            None,
            Some("Linux Laptop"),
        )
        .unwrap();
        let channel_url = offer.channel.url.clone();

        let responder =
            QrLinkResponderSession::accept_qr_payload(relay.as_ref(), &offer.qr_json).unwrap();
        let (good_code, stage2_etag) = offer
            .wait_for_kem_accept(
                relay.as_ref(),
                Duration::from_millis(5),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        let wrong_code = format!("{:02}", (good_code.parse::<u32>().unwrap() + 1) % 100);
        // Pre-delegation constant-time check gate must accept the matching code (trimmed)
        // and reject wrong/malformed codes before any AS call or SQLCipher write.
        assert!(responder.verify_check_code(&good_code));
        assert!(responder.verify_check_code(&format!("  {good_code}\n")));
        assert!(!responder.verify_check_code(&wrong_code));
        assert!(!responder.verify_check_code(""));
        assert!(!responder.verify_check_code(&format!("{good_code}0")));

        let bundle = build_handoff_bundle("did:plc:z72i7hdynmk6r22z27h6tvur", None, None);

        let err = responder
            .confirm_and_send_handoff(relay.as_ref(), &wrong_code, &bundle)
            .expect_err("wrong 2-digit check code MUST fail");
        assert!(err.to_string().contains("mismatch"));
        assert!(
            relay.was_deleted(&channel_url),
            "check-code mismatch MUST call DELETE on the rendezvous relay"
        );

        let wait_err = offer
            .wait_for_handoff(
                relay.as_ref(),
                &stage2_etag,
                Duration::from_millis(5),
                Duration::from_secs(2),
            )
            .await
            .expect_err("new device must see cancelled/deleted channel");
        assert!(wait_err.to_string().contains("cancelled"));
    }

    // ── Petrel AS device-delegation probe + fallback integration test ─────────

    const AS_ISSUER: &str = "https://as.delegation.test";
    const AS_PDS: &str = "https://pds.delegation.test";
    const AS_DID: &str = "did:plc:delegationtestaaaaaaaaaa";
    const AS_CLIENT_ID: &str = "https://client.delegation.test/client-metadata.json";
    const AS_REDIRECT: &str = "https://client.delegation.test/callback";

    struct MockAsState {
        supports_delegation: bool,
        delegated_codes: HashMap<String, (String, String, String, bool)>,
        delegator_tokens: HashMap<String, (String, String, String)>,
    }

    struct MockAsTransport {
        state: Arc<Mutex<MockAsState>>,
    }

    fn parse_dpop_jkt_and_claims(jwt: &str) -> Option<(String, Value)> {
        let mut parts = jwt.split('.');
        let hdr_raw = URL_SAFE_NO_PAD.decode(parts.next()?).ok()?;
        let body_raw = URL_SAFE_NO_PAD.decode(parts.next()?).ok()?;
        let hdr: Value = serde_json::from_slice(&hdr_raw).ok()?;
        let claims: Value = serde_json::from_slice(&body_raw).ok()?;
        let jwk = hdr.get("jwk")?;
        let canonical = format!(
            r#"{{"crv":"{}","kty":"{}","x":"{}","y":"{}"}}"#,
            jwk["crv"].as_str()?,
            jwk["kty"].as_str()?,
            jwk["x"].as_str()?,
            jwk["y"].as_str()?,
        );
        use sha2::{Digest, Sha256};
        let jkt = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));
        Some((jkt, claims))
    }

    fn as_json(status: u16, extra_headers: &[(&str, &str)], body: &Value) -> Response<Bytes> {
        let mut builder = Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json");
        for &(k, v) in extra_headers {
            builder = builder.header(k, v);
        }
        builder
            .body(Bytes::from(serde_json::to_vec(body).unwrap()))
            .unwrap()
    }

    impl MockAsTransport {
        fn handle_sync(&self, request: &Request<Bytes>) -> Response<Bytes> {
            let uri = request.uri().to_string();
            let mut st = self.state.lock().unwrap();
            if uri == format!("{AS_PDS}/.well-known/oauth-protected-resource") {
                return as_json(
                    200,
                    &[],
                    &json!({ "resource": AS_PDS, "authorization_servers": [AS_ISSUER] }),
                );
            }
            if uri == format!("{AS_ISSUER}/.well-known/oauth-authorization-server") {
                let mut meta = json!({
                    "issuer": AS_ISSUER,
                    "authorization_endpoint": format!("{AS_ISSUER}/oauth/authorize"),
                    "token_endpoint": format!("{AS_ISSUER}/oauth/token"),
                    "pushed_authorization_request_endpoint": format!("{AS_ISSUER}/oauth/par"),
                    "revocation_endpoint": format!("{AS_ISSUER}/oauth/revoke"),
                    "response_types_supported": ["code"],
                    "grant_types_supported": if st.supports_delegation {
                        json!(["authorization_code", "refresh_token", DEVICE_DELEGATION_GRANT_TYPE])
                    } else {
                        json!(["authorization_code", "refresh_token"])
                    },
                    "code_challenge_methods_supported": ["S256"],
                    "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
                    "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
                    "scopes_supported": ["atproto", "transition:generic"],
                    "dpop_signing_alg_values_supported": ["ES256"],
                    "authorization_response_iss_parameter_supported": true,
                    "require_pushed_authorization_requests": true,
                    "client_id_metadata_document_supported": true,
                    "protected_resources": [AS_PDS],
                });
                if st.supports_delegation {
                    meta["atproto_device_delegation_endpoint"] =
                        json!(format!("{AS_ISSUER}/oauth/device-delegation"));
                }
                return as_json(200, &[], &meta);
            }
            if uri == format!("{AS_ISSUER}/oauth/device-delegation") {
                let auth = request
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("DPoP "))
                    .unwrap_or("");
                let dpop_hdr = request
                    .headers()
                    .get("DPoP")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let Some((jkt, claims)) = parse_dpop_jkt_and_claims(dpop_hdr) else {
                    return as_json(401, &[], &json!({ "error": "invalid_dpop_proof" }));
                };
                if claims.get("nonce").and_then(Value::as_str) != Some("nonce-1") {
                    return as_json(
                        401,
                        &[
                            ("DPoP-Nonce", "nonce-1"),
                            ("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\""),
                        ],
                        &json!({ "error": "use_dpop_nonce" }),
                    );
                }
                let Some((did, bound_jkt, granted_scope)) = st.delegator_tokens.get(auth).cloned()
                else {
                    return as_json(401, &[], &json!({ "error": "invalid_token" }));
                };
                assert_eq!(bound_jkt, jkt);
                let body: Value = serde_json::from_slice(request.body()).unwrap();
                let new_jkt = body["jkt"].as_str().unwrap().to_owned();
                let scope = body["scope"].as_str().unwrap_or(&granted_scope).to_owned();
                let code = "delegated-code-catmos-cli-1".to_owned();
                st.delegated_codes
                    .insert(code.clone(), (did, scope.clone(), new_jkt.clone(), false));
                return as_json(
                    201,
                    &[("DPoP-Nonce", "nonce-1")],
                    &json!({
                        "code": code,
                        "expires_in": 60,
                        "scope": scope,
                        "jkt": new_jkt,
                        "issuer": AS_ISSUER,
                        "token_endpoint": format!("{AS_ISSUER}/oauth/token"),
                    }),
                );
            }
            if uri == format!("{AS_ISSUER}/oauth/token") {
                let dpop_hdr = request
                    .headers()
                    .get("DPoP")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let Some((jkt, claims)) = parse_dpop_jkt_and_claims(dpop_hdr) else {
                    return as_json(401, &[], &json!({ "error": "invalid_dpop_proof" }));
                };
                if claims.get("nonce").and_then(Value::as_str) != Some("nonce-1") {
                    return as_json(
                        400,
                        &[("DPoP-Nonce", "nonce-1")],
                        &json!({ "error": "use_dpop_nonce" }),
                    );
                }
                let form: HashMap<String, String> = url::form_urlencoded::parse(request.body())
                    .into_owned()
                    .collect();
                assert_eq!(
                    form.get("grant_type").map(String::as_str),
                    Some(DEVICE_DELEGATION_GRANT_TYPE)
                );
                let code = form.get("code").cloned().unwrap_or_default();
                let Some((did, scope, expected_jkt, consumed)) = st.delegated_codes.get_mut(&code)
                else {
                    return as_json(400, &[], &json!({ "error": "invalid_grant" }));
                };
                if *consumed || *expected_jkt != jkt {
                    *consumed = true;
                    return as_json(400, &[], &json!({ "error": "invalid_grant" }));
                }
                *consumed = true;
                return as_json(
                    200,
                    &[("DPoP-Nonce", "nonce-1")],
                    &json!({
                        "access_token": "independent-new-device-access-token",
                        "token_type": "DPoP",
                        "expires_in": 3600,
                        "refresh_token": "independent-new-device-refresh-token",
                        "scope": scope.clone(),
                        "sub": did.clone(),
                    }),
                );
            }
            as_json(404, &[], &json!({ "error": "not_found" }))
        }
    }

    impl HttpTransport for MockAsTransport {
        fn send(
            &self,
            request: Request<Bytes>,
            _options: &SendOptions,
        ) -> impl std::future::Future<Output = Result<Response<Bytes>, TransportError>> + MaybeSend
        {
            std::future::ready(Ok(self.handle_sync(&request)))
        }
    }

    struct StaticIdentityResolver;

    impl OAuthIdentityResolver for StaticIdentityResolver {
        fn resolve_identity<'a>(
            &'a self,
            _id: &'a AtIdentifier,
            _no_cache: bool,
        ) -> BoxFuture<'a, Result<OAuthIdentity, OAuthIdentityError>> {
            Box::pin(async move {
                Ok(OAuthIdentity {
                    did: Did::parse(AS_DID).unwrap(),
                    handle: Some("alice.deleg.test".parse().unwrap()),
                    pds: Url::parse(AS_PDS).unwrap(),
                })
            })
        }
    }

    async fn build_test_cab_pair(supports_delegation: bool) -> (CabAuth, CabAuth) {
        let state = Arc::new(Mutex::new(MockAsState {
            supports_delegation,
            delegated_codes: HashMap::new(),
            delegator_tokens: HashMap::new(),
        }));
        let transport: SharedTransport = Arc::new(MockAsTransport {
            state: Arc::clone(&state),
        });
        let identity: Arc<dyn OAuthIdentityResolver> = Arc::new(StaticIdentityResolver);

        let make_cab = || {
            let store = SessionStore::new(Arc::new(MemorySecretStore::new()), "test-cab").unwrap();
            let redirect = Url::parse(AS_REDIRECT).unwrap();
            let config = OAuthConfig::new(
                AS_CLIENT_ID,
                redirect.clone(),
                "atproto transition:generic",
                ClientAuth::Public,
            )
            .unwrap();
            (
                CabAuth::assemble(
                    Arc::clone(&transport),
                    Arc::clone(&identity),
                    store.clone(),
                    config,
                    AS_CLIENT_ID.to_string(),
                    redirect,
                    true,
                )
                .unwrap(),
                store,
            )
        };

        let (existing_dev, existing_store) = make_cab();
        let (new_dev, _) = make_cab();

        // Seed an authenticated DPoP session on the existing device.
        let key_a = EphemeralDpopKey::generate().unwrap();
        let key_id_a = "delegator-key-a".to_owned();
        existing_store
            .save_dpop_key(&key_id_a, &key_a.to_bytes())
            .await
            .unwrap();
        let did = Did::parse(AS_DID).unwrap();
        let token_a = "existing-device-access-token".to_owned();
        state.lock().unwrap().delegator_tokens.insert(
            token_a.clone(),
            (
                AS_DID.to_owned(),
                key_a.jkt().to_owned(),
                "atproto transition:generic".to_owned(),
            ),
        );
        let now_secs = chrono::Utc::now().timestamp().max(0) as u64;
        let session: Session = serde_json::from_value(json!({
            "did": AS_DID,
            "access_token": token_a,
            "refresh_token": "existing-refresh-token",
            "created_at": now_secs,
            "expires_in": 3600,
            "scope": "atproto transition:generic",
        }))
        .unwrap();
        existing_store
            .save_session(&SessionRecord {
                account: Account {
                    did,
                    handle: Some("alice.deleg.test".parse().unwrap()),
                    pds: AS_PDS.to_owned(),
                    authorization_server: None,
                    expected_issuer: Some(AS_ISSUER.to_owned()),
                },
                session,
                dpop_key_id: key_id_a,
                dpop_jkt: key_a.jkt().to_owned(),
            })
            .await
            .unwrap();

        (existing_dev, new_dev)
    }

    #[tokio::test]
    async fn as_device_delegation_probe_delegates_and_redeems_independent_dpop_session() {
        let (existing_dev, new_dev) = build_test_cab_pair(true).await;
        let relay = Arc::new(MockRelayTransport::new("https://relay.catmos.test"));

        let prepared = new_dev.prepare_device_delegation_key().await.unwrap();
        let mut offer = QrLoginOfferState::start(
            relay.as_ref(),
            "https://relay.catmos.test",
            &prepared.jkt,
            Some(new_dev.client_id()),
            Some("New MacBook"),
        )
        .unwrap();

        let responder =
            QrLinkResponderSession::accept_qr_payload(relay.as_ref(), &offer.qr_json).unwrap();
        let (check_code, stage2_etag) = offer
            .wait_for_kem_accept(
                relay.as_ref(),
                Duration::from_millis(5),
                Duration::from_secs(2),
            )
            .await
            .unwrap();

        let delegation = probe_and_request_delegation(&existing_dev, AS_DID, responder.offer())
            .await
            .expect("probe & request delegation")
            .expect("delegating AS must return delegated auth code");
        assert_eq!(delegation.jkt, prepared.jkt);

        let bundle = build_handoff_bundle(AS_DID, Some(&delegation), None);
        responder
            .confirm_and_send_handoff(relay.as_ref(), &check_code, &bundle)
            .unwrap();

        let received = offer
            .wait_for_handoff(
                relay.as_ref(),
                &stage2_etag,
                Duration::from_millis(5),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        let redeemed = redeem_handoff_session(&new_dev, &prepared, &received)
            .await
            .expect("redeem delegated auth code for independent DPoP session")
            .expect("delegated bundle must yield CabAccount");
        assert_eq!(redeemed.did, AS_DID);
        assert_eq!(redeemed.handle, "alice.deleg.test");
    }

    #[tokio::test]
    async fn non_delegating_as_falls_back_gracefully_without_delegated_auth_code() {
        let (existing_dev, new_dev) = build_test_cab_pair(false).await;
        let relay = Arc::new(MockRelayTransport::new("https://relay.catmos.test"));

        let prepared = new_dev.prepare_device_delegation_key().await.unwrap();
        let mut offer = QrLoginOfferState::start(
            relay.as_ref(),
            "https://relay.catmos.test",
            &prepared.jkt,
            Some(new_dev.client_id()),
            Some("Fallback CLI"),
        )
        .unwrap();

        let responder =
            QrLinkResponderSession::accept_qr_payload(relay.as_ref(), &offer.qr_json).unwrap();
        let (check_code, stage2_etag) = offer
            .wait_for_kem_accept(
                relay.as_ref(),
                Duration::from_millis(5),
                Duration::from_secs(2),
            )
            .await
            .unwrap();

        // Standard PDS without `atproto_device_delegation_endpoint`: returns Ok(None).
        let delegation = probe_and_request_delegation(&existing_dev, AS_DID, responder.offer())
            .await
            .expect("probe non-delegating AS must not error");
        assert!(delegation.is_none());

        let bundle = build_handoff_bundle(AS_DID, delegation.as_ref(), None);
        responder
            .confirm_and_send_handoff(relay.as_ref(), &check_code, &bundle)
            .unwrap();

        let received = offer
            .wait_for_handoff(
                relay.as_ref(),
                &stage2_etag,
                Duration::from_millis(5),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(received.did, AS_DID);
        assert!(received.delegated_auth_code.is_none());
        // `redeem_handoff_session` returns Ok(None) and cleans up the prepared key.
        assert!(redeem_handoff_session(&new_dev, &prepared, &received)
            .await
            .expect("non-delegating fallback must return Ok(None)")
            .is_none());
    }
}
