//! Loopback Petrel authorization server, confidential assertion backend and DPoP PDS.
use std::sync::Arc;

use axum::{Json, Router, routing::get};
use petrel::rt::BoxFuture;
use petrel_e2e::{CAB_CLIENT_ID, CAB_REDIRECT, DEMO_DID, DEMO_HANDLE, DEMO_SCOPE};
use petrel_server::{
    OAuthServerError,
    axum::{DpopResourceAuth, DpopVerifierState, cab_router, oauth_router},
    cab::{
        CabKeyStore, CabServerConfig, CabServerCore, InMemoryCabDeviceStore, InMemoryCabReplayStore,
    },
    clients::{OAuthClientKind, OAuthResolvedClientMetadata, StaticOAuthClientResolver},
    jose::{OAuthJsonWebKeySet, OAuthJwsAlgorithm, OAuthSigningKey},
    oauth::{
        OAuthAuthorizationServer, OAuthAuthorizationServerConfiguration,
        config::OAuthAccessTokenFormat,
        interface::{
            DefaultOAuthHtmlRenderer, OAuthAccountAuthenticateRequest, OAuthAccountAuthenticating,
            OAuthAuthenticatedAccount,
        },
    },
    store::{InMemoryOAuthStore, OAuthGrantBinding, OAuthServerStores},
    support::{SystemOAuthClock, SystemOAuthRandomSource},
};
use serde_json::json;
use url::Url;

const DEMO_PASSWORD: &str = "portable-fixture-consent";

struct DemoAccount;
impl OAuthAccountAuthenticating for DemoAccount {
    fn authenticate(
        &self,
        request: OAuthAccountAuthenticateRequest,
    ) -> BoxFuture<'_, Result<Option<OAuthAuthenticatedAccount>, OAuthServerError>> {
        Box::pin(async move {
            let valid = request
                .form_fields
                .get("identifier")
                .is_some_and(|s| s == DEMO_HANDLE)
                && request
                    .form_fields
                    .get("password")
                    .is_some_and(|s| s == DEMO_PASSWORD);
            Ok(valid.then(|| OAuthAuthenticatedAccount {
                binding: OAuthGrantBinding::Subject {
                    did: DEMO_DID.into(),
                },
                handle: Some(DEMO_HANDLE.into()),
            }))
        })
    }
}

pub(super) async fn start() -> Url {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let key =
        OAuthSigningKey::generate(OAuthJwsAlgorithm::Es256, Some("portable-cab".into())).unwrap();
    let jwks = OAuthJsonWebKeySet::new(vec![key.public_jwk(true).unwrap()]);
    let metadata = json!({
        "client_id": CAB_CLIENT_ID, "client_name": "CLI integration test", "application_type": "web",
        "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
        "redirect_uris": [CAB_REDIRECT], "scope": DEMO_SCOPE,
        "token_endpoint_auth_method": "private_key_jwt", "token_endpoint_auth_signing_alg": "ES256",
        "dpop_bound_access_tokens": true, "jwks": jwks,
    });
    let clients = Arc::new(StaticOAuthClientResolver::new());
    clients
        .register(OAuthResolvedClientMetadata {
            kind: OAuthClientKind::Trusted,
            metadata: serde_json::from_value(metadata.clone()).unwrap(),
            key_set: Some(jwks),
        })
        .await;
    let mut auth_config =
        OAuthAuthorizationServerConfiguration::with_testing_http_allowed(&base, vec![13; 32], true)
            .unwrap();
    auth_config.access_token_format = OAuthAccessTokenFormat::Jwt;
    let auth = Arc::new(
        OAuthAuthorizationServer::with_dependencies(
            auth_config,
            OAuthServerStores::from_unified(Arc::new(InMemoryOAuthStore::new())),
            Arc::new(DemoAccount),
            clients,
            None,
            Arc::new(DefaultOAuthHtmlRenderer),
            Arc::new(SystemOAuthClock),
            Arc::new(SystemOAuthRandomSource),
        )
        .unwrap(),
    );
    let mut cab_config = CabServerConfig::new(&base, CAB_CLIENT_ID);
    cab_config.allow_loopback_http_for_testing = true;
    cab_config.allowed_audiences = vec![base.clone()];
    cab_config.client_metadata = Some(metadata);
    let keys = CabKeyStore::new(vec![key], "portable-cab").unwrap();
    let cab = Arc::new(
        CabServerCore::new(
            cab_config,
            keys,
            &[17; 32],
            Arc::new(InMemoryCabDeviceStore::new()),
            Arc::new(InMemoryCabReplayStore::new()),
        )
        .unwrap(),
    );
    let state = DpopVerifierState::new(Arc::new(auth.resource_verifier()), Some(base.clone()));
    let router = Router::new()
        .route(
            "/xrpc/com.atproto.server.getSession",
            get(|DpopResourceAuth(grant): DpopResourceAuth| async move {
                Json(json!({"did": grant.did, "handle": DEMO_HANDLE}))
            }),
        )
        .merge(oauth_router(auth))
        .merge(cab_router(cab))
        .with_state(state);
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    Url::parse(&base).unwrap()
}

pub(super) async fn approve(origin: &Url, authorize: &Url) -> anyhow::Result<Url> {
    anyhow::ensure!(
        authorize.origin() == origin.origin() && authorize.path() == "/oauth/authorize"
    );
    let browser = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let page = browser
        .get(authorize.clone())
        .send()
        .await?
        .error_for_status()?;
    let cookie = page.headers()[reqwest::header::SET_COOKIE]
        .to_str()?
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let html = page.text().await?;
    let input = |name: &str| -> anyhow::Result<&str> {
        html.split_once(&format!("name=\"{name}\" value=\""))
            .and_then(|(_, v)| v.split_once('"'))
            .map(|(v, _)| v)
            .ok_or_else(|| anyhow::anyhow!("Missing consent field: {name}"))
    };
    let response = browser
        .post(origin.join("/oauth/authorize")?)
        .header(reqwest::header::COOKIE, cookie)
        .form(&[
            ("flow_id", input("flow_id")?),
            ("csrf_token", input("csrf_token")?),
            ("identifier", DEMO_HANDLE),
            ("password", DEMO_PASSWORD),
            ("decision", "approve"),
        ])
        .send()
        .await?;
    anyhow::ensure!(
        response.status() == reqwest::StatusCode::SEE_OTHER,
        "consent status {}",
        response.status()
    );
    Ok(Url::parse(
        response.headers()[reqwest::header::LOCATION].to_str()?,
    )?)
}
