//! Exercise the CLI's hosted-callback flow against Petrel's Swift authorization
//! server and client assertion backend. Set PETREL_E2E_SERVER_BIN_DIR to run.
use std::{
    future::{ready, Future},
    net::IpAddr,
    path::Path,
    sync::Arc,
};

use catbird_mls::client::{PlatformHttpRequest, PlatformTransport};
use petrel::{
    identity::{
        DnsError, DnsResolver, HandleLookup, HandleStrategy, IdentityError, IdentityOptions,
        IdentityResolver,
    },
    net::{ReqwestTransport, SharedTransport},
    oauth::{ClientAuth, OAuthConfig, OAuthIdentityAdapter},
    rt::BoxFuture,
    storage::{FileSecretStore, SessionStore},
};
use petrel_core::{Did, Handle};
use petrel_e2e::{
    headless_approve, CabClient, ExampleServer, FakePlc, ServerBins, CAB_CLIENT_ID, CAB_REDIRECT,
    DEMO_DID, DEMO_HANDLE, DEMO_SCOPE,
};
use url::Url;

use super::CabAuth;

#[derive(Clone, Copy)]
struct NoDns;

impl DnsResolver for NoDns {
    fn txt(&self, _: &str) -> impl Future<Output = Result<Vec<String>, DnsError>> + Send {
        ready(Err(DnsError::Lookup(
            "DNS is disabled in this fixture".into(),
        )))
    }

    fn lookup_ip(&self, _: &str) -> impl Future<Output = Result<Vec<IpAddr>, DnsError>> + Send {
        ready(Err(DnsError::Lookup(
            "DNS is disabled in this fixture".into(),
        )))
    }
}

struct DemoHandle;
impl HandleLookup for DemoHandle {
    fn lookup<'a>(
        &'a self,
        handle: &'a Handle,
    ) -> BoxFuture<'a, Result<Option<Did>, IdentityError>> {
        Box::pin(async move {
            Ok((handle.as_str() == DEMO_HANDLE).then(|| DEMO_DID.parse().expect("demo DID")))
        })
    }
}

fn open_profile(dir: &Path, plc: &FakePlc, cab: &Url) -> CabAuth {
    let transport: SharedTransport = Arc::new(ReqwestTransport::with_dns(NoDns).unwrap());
    let resolver = IdentityResolver::new(
        Arc::clone(&transport),
        NoDns,
        IdentityOptions {
            plc_directory: plc.origin().clone(),
            handle_strategy: HandleStrategy::Custom {
                lookup: Arc::new(DemoHandle),
                fallback_to_direct: false,
            },
            allow_development_identifiers: true,
            ..IdentityOptions::default()
        },
    );
    let redirect = Url::parse(CAB_REDIRECT).unwrap();
    let config = OAuthConfig::new(
        CAB_CLIENT_ID,
        redirect.clone(),
        DEMO_SCOPE,
        ClientAuth::Cab {
            backend_url: cab.clone(),
            client_id: CAB_CLIENT_ID.to_string(),
        },
    )
    .unwrap()
    .with_loopback_development();
    let secrets = FileSecretStore::open_v2_strict(dir.join("oauth"), &[91; 32]).unwrap();
    CabAuth::assemble(
        transport,
        Arc::new(OAuthIdentityAdapter::new(resolver).with_loopback_development()),
        SessionStore::new(Arc::new(secrets), "cli-cab-test").unwrap(),
        config,
        CAB_CLIENT_ID.to_string(),
        redirect,
        true,
    )
    .unwrap()
}

#[tokio::test]
#[ignore = "requires local Petrel server binaries"]
async fn cli_cab_sign_in_reopens_encrypted_session_and_signs_a_pds_request() {
    let bins =
        ServerBins::from_env().expect("set PETREL_E2E_SERVER_BIN_DIR to Swift fixture binaries");
    let client = CabClient::generate();
    let issuer = ExampleServer::spawn(&bins, &[client.metadata()])
        .await
        .unwrap();
    let cab = client
        .spawn(&bins, issuer.origin(), true, &[])
        .await
        .unwrap();
    prove_login(issuer.origin(), cab.origin(), false).await;
}

#[path = "cab_portable_fixture.rs"]
mod portable;

#[tokio::test]
async fn portable_cab_login_reopens_and_signs_pds_request() {
    let origin = portable::start().await;
    prove_login(&origin, &origin, true).await;
}

async fn prove_login(issuer: &Url, cab: &Url, rust_consent: bool) {
    let plc = FakePlc::start(DEMO_DID, issuer).await.unwrap();
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().canonicalize().unwrap();
    let auth = open_profile(&dir, &plc, cab);
    let issuer_url = issuer.clone();
    let signed_in = auth
        .login_with_opener(DEMO_HANDLE, move |authorization| async move {
            let callback = if rust_consent {
                portable::approve(&issuer_url, &authorization).await?
            } else {
                headless_approve(&issuer_url, &authorization)
                    .await
                    .map_err(anyhow::Error::from_boxed)?
            };
            assert_eq!(callback.origin(), Url::parse(CAB_REDIRECT)?.origin());
            let state = callback
                .query_pairs()
                .find(|(k, _)| k == "state")
                .unwrap()
                .1;
            let port: u16 = state.split_once('.').unwrap().0.parse()?;
            let mut loopback = Url::parse(&format!("http://127.0.0.1:{port}/callback"))?;
            loopback.set_query(callback.query());
            let response = reqwest::Client::builder()
                .no_proxy()
                .build()?
                .get(loopback)
                .send()
                .await?;
            anyhow::ensure!(
                response.status().is_success(),
                "callback returned {}",
                response.status()
            );
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(signed_in.did, DEMO_DID);
    assert_eq!(signed_in.handle, DEMO_HANDLE);
    assert_eq!(signed_in.granted_scopes, ["atproto", "transition:generic"]);
    drop(auth);

    let restarted = Arc::new(open_profile(&dir, &plc, cab));
    let restored = restarted.restore_for_did(DEMO_DID).await.unwrap();
    assert_eq!(restored.did, DEMO_DID);
    let transport = crate::unified_client::CliPlatformTransport::new();
    transport.configure_endpoints(
        &restored.pds,
        "https://delivery.example",
        "did:web:delivery.example",
    );
    transport.set_cab_auth(Arc::clone(&restarted), restored.did);
    let response = tokio::task::spawn_blocking(move || {
        transport.execute_http(PlatformHttpRequest {
            method: "GET".into(),
            url: format!(
                "{}/xrpc/com.atproto.server.getSession",
                restored.pds.trim_end_matches('/')
            ),
            headers: vec![],
            body: None,
        })
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&response.body).unwrap()["did"],
        DEMO_DID
    );
    restarted.logout(DEMO_DID).await.unwrap();
    assert!(open_profile(&dir, &plc, cab)
        .restore_for_did(DEMO_DID)
        .await
        .is_err());
}
