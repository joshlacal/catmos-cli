//! Direct AT Protocol OAuth with the Catmos client assertion backend.
//! Petrel owns token refresh, DPoP proofs and persistence. The backend signs
//! OAuth client assertions; PDS requests go to the account's own server.

use std::fs::File;
use std::future::Future;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Context, Result};
use axum::extract::{RawQuery, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use bytes::Bytes;
use catbird_mls::client::{
    PlatformHttpHeader, PlatformHttpRequest, PlatformHttpResponse, REQUIRED_LABYRINTH_OAUTH_SCOPES,
};
use http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use petrel::identity::{HickoryResolver, IdentityOptions, IdentityResolver};
use petrel::net::{ReqwestTransport, SharedTransport};
use petrel::oauth::{
    ClientAuth, DeviceDelegationRequest, DeviceDelegationResponse, EphemeralDpopKey, OAuthClient,
    OAuthConfig, OAuthError, OAuthIdentityAdapter, OAuthIdentityResolver, OAuthStartOptions,
    OAuthTarget, PendingOAuthFlow, PreparedDeviceDelegationKey, RedeemDeviceDelegationOptions,
};
use petrel::service_auth::ServiceRef;
use petrel::storage::{FileSecretStore, SessionStore};
use petrel::xrpc::{CallOptions, XrpcBody, XrpcClient};
use petrel_core::{AtIdentifier, Did, Nsid};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use url::Url;

use crate::storage::config::Config;

const CLIENT_ID: &str = "https://catmos.catbird.blue/oauth/client-metadata.json";
const CAB_URL: &str = "https://api.catbird.blue/cab/catmos";
const REDIRECT_URI: &str = "https://catmos.catbird.blue/auth/desktop-callback";
const HOME_DS_DID: &str = "did:web:chat.catbird.blue";

#[derive(Clone, Debug)]
pub struct CabAccount {
    pub did: String,
    pub handle: String,
    pub pds: String,
    pub granted_scopes: Vec<String>,
}

pub struct CabAuth {
    transport: SharedTransport,
    client: Arc<OAuthClient>,
    store: SessionStore,
    client_id: String,
    redirect_uri: Url,
    allow_loopback: bool,
}

fn setting(name: &str, fallback: &str) -> String {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| fallback.to_owned())
}

fn oauth_scope(delivery_did: &Did) -> String {
    let mut scopes = REQUIRED_LABYRINTH_OAUTH_SCOPES.join(" ");
    scopes.push_str(" repo:blue.catbird.chat.declaration?action=create&action=update");
    scopes.push_str(
        " repo:app.bsky.graph.block?action=create repo:app.bsky.graph.block?action=delete",
    );
    scopes.push_str(&format!(" rpc:*?aud={delivery_did}%23atproto_mls"));
    scopes
}

impl CabAuth {
    pub fn open_profile() -> Result<Self> {
        Self::open(
            &Config::data_dir()?,
            &setting("CATMOS_MLS_DS_DID", HOME_DS_DID),
        )
    }

    pub fn open(profile_root: &Path, home_ds_did: &str) -> Result<Self> {
        let delivery_did = Did::parse(home_ds_did).context("invalid delivery service DID")?;
        let client_id = setting("CATMOS_OAUTH_CLIENT_ID", CLIENT_ID);
        let redirect_uri = Url::parse(&setting("CATMOS_OAUTH_REDIRECT_URI", REDIRECT_URI))?;
        let authentication = ClientAuth::Cab {
            backend_url: Url::parse(&setting("CATMOS_CAB_URL", CAB_URL))?,
            client_id: client_id.clone(),
        };
        let config = OAuthConfig::new(
            client_id.clone(),
            redirect_uri.clone(),
            &oauth_scope(&delivery_did),
            authentication,
        )?;
        let store = open_store(profile_root)?;
        let transport: SharedTransport = Arc::new(ReqwestTransport::new()?);
        let resolver = IdentityResolver::new(
            Arc::clone(&transport),
            HickoryResolver::system()?,
            IdentityOptions::default(),
        );
        Self::assemble(
            transport,
            Arc::new(OAuthIdentityAdapter::new(resolver)),
            store,
            config,
            client_id,
            redirect_uri,
            false,
        )
    }

    pub(crate) fn assemble(
        transport: SharedTransport,
        identity: Arc<dyn OAuthIdentityResolver>,
        store: SessionStore,
        config: OAuthConfig,
        client_id: String,
        redirect_uri: Url,
        allow_loopback: bool,
    ) -> Result<Self> {
        let client = OAuthClient::new(Arc::clone(&transport), identity, store.clone(), config)?;
        Ok(Self {
            client: Arc::new(client),
            transport,
            store,
            client_id,
            redirect_uri,
            allow_loopback,
        })
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn oauth_client(&self) -> &Arc<OAuthClient> {
        &self.client
    }

    pub async fn prepare_device_delegation_key(&self) -> Result<PreparedDeviceDelegationKey> {
        Ok(self.client.prepare_device_delegation_key().await?)
    }

    pub async fn discard_device_delegation_key(
        &self,
        key: &PreparedDeviceDelegationKey,
    ) -> Result<()> {
        Ok(self.client.discard_device_delegation_key(key).await?)
    }

    pub async fn supports_device_delegation(&self, did: &str) -> Result<bool> {
        let parsed = Did::parse(did)?;
        Ok(self.client.supports_device_delegation(&parsed).await?)
    }

    /// Requests a single-use delegated authorization code from the account's AS when
    /// `atproto_device_delegation_endpoint` is advertised; returns `Ok(None)` when the AS
    /// does not support device delegation so callers fall back cleanly to standard OAuth.
    pub async fn request_device_delegation(
        &self,
        did: &str,
        request: DeviceDelegationRequest<'_>,
    ) -> Result<Option<DeviceDelegationResponse>> {
        let parsed = Did::parse(did)?;
        match self
            .client
            .request_device_delegation(&parsed, request)
            .await
        {
            Ok(resp) => Ok(Some(resp)),
            Err(OAuthError::DeviceDelegationUnsupported) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    pub async fn redeem_device_delegation(
        &self,
        code: &str,
        issuer: &str,
        key: &PreparedDeviceDelegationKey,
        options: RedeemDeviceDelegationOptions<'_>,
    ) -> Result<CabAccount> {
        let session = self
            .client
            .redeem_device_delegation(code, issuer, key, options)
            .await?;
        self.restore_for_did(session.did.as_str()).await
    }

    pub async fn redeem_device_delegation_with_ephemeral_key(
        &self,
        code: &str,
        issuer: &str,
        key: &EphemeralDpopKey,
        options: RedeemDeviceDelegationOptions<'_>,
    ) -> Result<CabAccount> {
        let session = self
            .client
            .redeem_device_delegation_with_ephemeral_key(code, issuer, key, options)
            .await?;
        self.restore_for_did(session.did.as_str()).await
    }

    async fn begin_login(&self, identifier: &str, port: u16) -> Result<PendingOAuthFlow> {
        let identifier = identifier.trim().trim_start_matches('@');
        let target = if identifier.starts_with("https://") {
            OAuthTarget::Server(Url::parse(identifier)?)
        } else {
            OAuthTarget::Identifier(AtIdentifier::parse(identifier)?)
        };
        let prefix = port.to_string();
        let options = OAuthStartOptions {
            scope: None,
            state_prefix: Some(&prefix),
        };
        Ok(self
            .client
            .start_authorization_with_options(target, options)
            .await?)
    }

    async fn finish_login(&self, query: &str) -> Result<CabAccount> {
        let mut callback = self.redirect_uri.clone();
        callback.set_query(Some(query));
        let session = self.client.complete_authorization(&callback).await?;
        self.restore_for_did(session.did.as_str()).await
    }

    pub async fn login(&self, identifier: &str) -> Result<CabAccount> {
        self.login_with_opener(identifier, |url| async move {
            if open::that(url.as_str()).is_err() {
                eprintln!("Open this URL in your browser to sign in:\n  {url}");
            }
            Ok(())
        })
        .await
    }

    async fn login_with_opener<F, Fut>(&self, identifier: &str, open: F) -> Result<CabAccount>
    where
        F: FnOnce(Url) -> Fut,
        Fut: Future<Output = Result<()>>,
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let flow = self
            .begin_login(identifier, listener.local_addr()?.port())
            .await?;
        let (tx, rx) = oneshot::channel();
        let state = Arc::new(Callback {
            expected: flow.state.clone(),
            tx: Mutex::new(Some(tx)),
        });
        let router = Router::new()
            .route("/callback", get(callback))
            .with_state(state);
        let (stop, stopped) = oneshot::channel::<()>();
        let server = axum::serve(listener, router).with_graceful_shutdown(async {
            let _ = stopped.await;
        });
        let wait = async {
            open(flow.authorize_url.clone()).await?;
            rx.await.context("OAuth callback was interrupted")
        };
        let callback = async {
            let result = tokio::time::timeout(Duration::from_secs(300), wait).await;
            let _ = stop.send(());
            result.context("OAuth login timed out")?
        };
        use std::future::IntoFuture;
        // Dropping the server after a short grace period prevents an unrelated
        // loopback connection from keeping the command alive after callback.
        let mut server = Box::pin(server.into_future());
        let query = tokio::select! {
            result = callback => {
                let _ = tokio::time::timeout(Duration::from_secs(1), &mut server).await;
                result
            }
            outcome = &mut server => Err(anyhow!("OAuth callback server exited early: {outcome:?}")),
        };
        let result = match query {
            Ok(query) => self.finish_login(&query).await,
            Err(err) => Err(err),
        };
        if result.is_err() {
            let _ = self.client.cancel_authorization(&flow.state).await;
        }
        result
    }

    pub async fn restore_for_did(&self, expected_did: &str) -> Result<CabAccount> {
        let did = Did::parse(expected_did)?;
        let session = self
            .client
            .session(&did)
            .await?
            .context("No saved CAB sign-in for this account")?;
        ensure!(
            session.did == did,
            "Stored CAB session belongs to another account"
        );
        let account = self
            .store
            .get_account(&did)
            .await?
            .context("Missing saved CAB account")?;
        ensure!(
            account.did == did,
            "Stored CAB account DID does not match the profile"
        );
        Ok(CabAccount {
            did: did.to_string(),
            handle: account
                .handle
                .map_or_else(|| did.to_string(), |h| h.to_string()),
            pds: account.pds.trim_end_matches('/').to_owned(),
            granted_scopes: session
                .scope()
                .split_ascii_whitespace()
                .map(str::to_owned)
                .collect(),
        })
    }

    pub async fn logout(&self, did: &str) -> Result<()> {
        self.client.logout(&Did::parse(did)?).await?;
        Ok(())
    }

    pub async fn service_token(&self, did: &str, audience: &str, method: &str) -> Result<String> {
        let service = ServiceRef::parse(audience)?;
        let method = method.parse::<Nsid>()?;
        let token = self
            .client
            .session_auth(Did::parse(did)?)
            .get_service_auth(&service, Some(&method), None)
            .await?;
        Ok(token.as_str().into())
    }

    /// Only the profile's own PDS receives its DPoP-bound authorization.
    /// Separate Space-credential exchanges retain their own authentication.
    pub async fn pds_exchange(
        &self,
        did: &str,
        request: &PlatformHttpRequest,
    ) -> Result<PlatformHttpResponse> {
        let did = Did::parse(did)?;
        let account = self
            .store
            .get_account(&did)
            .await?
            .context("Missing saved CAB account")?;
        ensure!(
            account.did == did,
            "Stored CAB account DID does not match the profile"
        );
        let pds = Url::parse(&account.pds)?;
        let url = Url::parse(&request.url)?;
        ensure!(
            url.origin() == pds.origin()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none(),
            "CAB request is outside the account's PDS"
        );
        let prefix = format!("{}/xrpc/", pds.path().trim_end_matches('/'));
        let nsid = url
            .path()
            .strip_prefix(&prefix)
            .context("Expected a PDS XRPC method")?;
        let method = Method::from_bytes(request.method.as_bytes())?;
        let mut headers = HeaderMap::new();
        let mut content_type = "application/json";
        for header in &request.headers {
            let name = HeaderName::from_bytes(header.name.as_bytes())?;
            match name.as_str() {
                "authorization" | "dpop" => bail!("CAB request already carries authorization"),
                "content-type" => content_type = header.value.as_str(),
                "content-length" | "host" => continue,
                _ => {
                    headers.append(name, HeaderValue::from_str(&header.value)?);
                }
            }
        }
        let body = request
            .body
            .as_ref()
            .map(|b| XrpcBody::bytes(Bytes::copy_from_slice(b), content_type))
            .transpose()?;
        let client = XrpcClient::new(pds, Arc::clone(&self.transport))?
            .with_auth_provider(Arc::new(self.client.session_auth(did)));
        let params = url.query_pairs().into_owned();
        let mut opts = CallOptions {
            headers,
            ..Default::default()
        };
        opts.transport.timeout = Some(Duration::from_secs(60));
        opts.transport.max_response_bytes = Some(128 * 1024 * 1024);
        opts.transport.allow_loopback = self.allow_loopback;
        let res = client.exchange(method, nsid, params, body, &opts).await?;
        Ok(PlatformHttpResponse {
            status: res.status().as_u16(),
            headers: res
                .headers()
                .iter()
                .filter_map(|(name, value)| {
                    Some(PlatformHttpHeader {
                        name: name.to_string(),
                        value: value.to_str().ok()?.to_owned(),
                    })
                })
                .collect(),
            body: res.into_body().to_vec(),
        })
    }
}

struct Callback {
    expected: String,
    tx: Mutex<Option<oneshot::Sender<String>>>,
}

async fn callback(State(state): State<Arc<Callback>>, RawQuery(query): RawQuery) -> Response {
    let query = query.unwrap_or_default();
    let mut states = url::form_urlencoded::parse(query.as_bytes()).filter(|(k, _)| k == "state");
    if states.next().is_none_or(|(_, v)| v != state.expected) || states.next().is_some() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let mut answers = url::form_urlencoded::parse(query.as_bytes())
        .filter(|(k, v)| (k == "code" || k == "error") && !v.is_empty());
    if answers.next().is_none() || answers.next().is_some() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(tx) = state.tx.lock().ok().and_then(|mut tx| tx.take()) else {
        return StatusCode::GONE.into_response();
    };
    let _ = tx.send(query);
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        "Return to Catmos to see the result of your sign-in.",
    )
        .into_response()
}

fn open_store(profile_root: &Path) -> Result<SessionStore> {
    std::fs::create_dir_all(profile_root)?;
    let root = profile_root.canonicalize()?;
    // First-time sign-ins in separate CLI processes must agree on one key.
    let initialization = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(root.join("cab-store.lock"))?;
    initialization.lock()?;
    let directory = root.join("cab-oauth");
    let keyring = crate::native_keyring::entry("catmos-cli-cab", "session-store-key")
        .map_err(|e| anyhow!("Could not open the CAB keyring entry: {e}"))?;
    let key: [u8; 32] = match keyring.get_password() {
        Ok(encoded) => hex::decode(encoded)?
            .try_into()
            .map_err(|_| anyhow!("Invalid stored CAB encryption key"))?,
        Err(keyring::Error::NoEntry) => {
            ensure!(
                !directory.try_exists()? || directory.read_dir()?.next().is_none(),
                "The saved CAB key is missing from the system keyring"
            );
            let key = rand::random::<[u8; 32]>();
            keyring
                .set_password(&hex::encode(key))
                .map_err(|e| anyhow!("Could not save the CAB encryption key: {e}"))?;
            key
        }
        Err(e) => bail!("Could not load the CAB encryption key: {e}"),
    };
    let files = FileSecretStore::open_v2_strict(directory, &key)?;
    Ok(SessionStore::new(Arc::new(files), "catmos-cli-cab")?)
}

#[cfg(test)]
mod registration_tests {
    use super::*;

    #[test]
    fn oauth_scope_uses_partridge_namespaces_with_full_mailbox_keys_crud_and_invite_secret() {
        let scope = oauth_scope(&Did::parse(HOME_DS_DID).unwrap());
        let legacy_prefix = concat!("blue.catbird.", "labyrinth.");
        assert!(
            !scope.contains(legacy_prefix),
            "OAuth scope must not contain retired legacy NSIDs: {scope}"
        );
        assert!(
            scope
                .split_ascii_whitespace()
                .any(|s| s == "repo:blue.catbird.partridge.mailboxKeys"),
            "mailboxKeys repo scope must grant full CRUD (unparameterized): {scope}"
        );
        assert!(
            scope.contains("collection=blue.catbird.partridge.inviteLinkSecret"),
            "mailbox space scope must include blue.catbird.partridge.inviteLinkSecret: {scope}"
        );
        assert!(
            scope.contains("space:blue.catbird.partridge.mailbox?"),
            "missing partridge mailbox space scope: {scope}"
        );
        assert!(
            scope.contains("space:blue.catbird.partridge.conversation?"),
            "missing partridge conversation space scope: {scope}"
        );
    }

    #[test]
    #[ignore = "set CATMOS_CAB_CLIENT_METADATA to the registered OAuth client metadata JSON"]
    fn production_settings_match_registered_metadata() {
        let path = std::env::var_os("CATMOS_CAB_CLIENT_METADATA").expect("registration JSON path");
        let metadata: serde_json::Value =
            serde_json::from_reader(File::open(path).unwrap()).unwrap();
        assert_eq!(metadata["client_id"], CLIENT_ID);
        assert!(metadata["redirect_uris"]
            .as_array()
            .unwrap()
            .iter()
            .any(|uri| uri == REDIRECT_URI));
        assert_eq!(
            metadata["scope"],
            oauth_scope(&Did::parse(HOME_DS_DID).unwrap())
        );
        assert_eq!(
            metadata["jwks_uri"],
            format!("{CAB_URL}/.well-known/jwks.json")
        );
        assert_eq!(metadata["token_endpoint_auth_method"], "private_key_jwt");
        assert_eq!(metadata["dpop_bound_access_tokens"], true);
    }
}

#[cfg(test)]
#[path = "cab_tests.rs"]
mod cab_tests;
