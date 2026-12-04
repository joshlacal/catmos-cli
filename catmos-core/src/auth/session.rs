//! App-password sessions use Petrel for identity discovery and token rotation.
//! SQLCipher retains the existing session keys so users can reopen old profiles.

use std::sync::Arc;

use petrel::{
    account::AccountManager,
    auth::{LegacyPasswordStrategy, LegacySession},
    identity::{HickoryResolver, IdentityOptions, IdentityResolver},
    net::{ReqwestTransport, SharedTransport},
    oauth::{OAuthIdentityAdapter, OAuthIdentityResolver},
    storage::{MemorySecretStore, SessionStore},
};
use petrel_api::generated::com::atproto::server::create_session;
use petrel_core::{Did, Handle};
use tokio::sync::Mutex;
use url::Url;

use crate::error::{CatmosError, Result};
use crate::storage::db::Database;

#[derive(Clone)]
pub struct TokenSession {
    strategy: Arc<LegacyPasswordStrategy>,
    did: Did,
    handle: String,
    pds_url: String,
    published: Arc<Mutex<LegacySession>>,
}

impl TokenSession {
    pub fn did(&self) -> &str {
        self.did.as_str()
    }

    pub fn handle(&self) -> &str {
        &self.handle
    }

    pub fn pds_url(&self) -> &str {
        &self.pds_url
    }

    fn network() -> Result<(SharedTransport, Arc<dyn OAuthIdentityResolver>)> {
        let dns = HickoryResolver::system()
            .map_err(|_| CatmosError::AuthFailed("cannot initialize DNS resolver".into()))?;
        let transport: SharedTransport =
            Arc::new(ReqwestTransport::with_dns(dns.clone()).map_err(|_| {
                CatmosError::AuthFailed("cannot initialize Petrel transport".into())
            })?);
        let identity = IdentityResolver::new(transport.clone(), dns, IdentityOptions::default());
        Ok((transport, Arc::new(OAuthIdentityAdapter::new(identity))))
    }

    pub async fn login(handle: &str, app_password: &str) -> Result<Self> {
        let (transport, identity) = Self::network()?;
        Self::login_with_network(handle, app_password, transport, identity).await
    }

    async fn login_with_network(
        handle: &str,
        app_password: &str,
        transport: SharedTransport,
        identity: Arc<dyn OAuthIdentityResolver>,
    ) -> Result<Self> {
        let store = SessionStore::new(Arc::new(MemorySecretStore::new()), "catmos")
            .map_err(|_| CatmosError::AuthFailed("cannot initialize session store".into()))?;
        let strategy = Arc::new(
            LegacyPasswordStrategy::new(
                Arc::new(AccountManager::new(store)),
                transport,
                identity,
                Url::parse("https://bsky.social").expect("valid default PDS origin"),
            )
            .with_loopback_development(cfg!(test)),
        );
        let login = strategy
            .login_with_password(handle, app_password, None)
            .await
            .map_err(|_| CatmosError::AuthFailed("app-password sign-in failed".into()))?;
        let handle = login
            .handle
            .ok_or_else(|| CatmosError::AuthFailed("missing account handle".into()))?;
        Self::from_strategy(
            strategy,
            login.did,
            handle.to_string(),
            login.pds_url.origin().ascii_serialization(),
        )
        .await
    }

    /// Import an existing SQLCipher session without any network requests.
    pub async fn restore(
        handle: String,
        did_str: String,
        access_jwt: String,
        refresh_jwt: String,
        pds_url: String,
    ) -> Result<Self> {
        let did = Did::parse(did_str)
            .map_err(|_| CatmosError::AuthFailed("invalid DID in stored session".into()))?;
        let parsed_handle = Handle::parse(&handle)
            .map_err(|_| CatmosError::AuthFailed("invalid handle in stored session".into()))?;
        let url = Url::parse(&pds_url)
            .map_err(|_| CatmosError::AuthFailed("invalid PDS URL in stored session".into()))?;
        let (transport, identity) = Self::network()?;
        let credentials =
            create_session::Output::new(access_jwt, refresh_jwt, parsed_handle, did.clone());
        let strategy = Arc::new(
            LegacyPasswordStrategy::resume_in_memory(
                transport,
                identity,
                url,
                credentials,
                cfg!(test),
            )
            .await
            .map_err(|_| CatmosError::AuthFailed("invalid saved app-password session".into()))?,
        );
        Self::from_strategy(strategy, did, handle, pds_url).await
    }

    async fn from_strategy(
        strategy: Arc<LegacyPasswordStrategy>,
        did: Did,
        handle: String,
        pds_url: String,
    ) -> Result<Self> {
        let tokens = Self::read_tokens(&strategy, &did).await?;
        Ok(Self {
            strategy,
            did,
            handle,
            pds_url,
            published: Arc::new(Mutex::new(tokens)),
        })
    }

    async fn read_tokens(strategy: &LegacyPasswordStrategy, did: &Did) -> Result<LegacySession> {
        strategy
            .get_session(did)
            .await
            .map_err(|_| CatmosError::AuthFailed("cannot read Petrel session".into()))?
            .ok_or_else(|| CatmosError::AuthFailed("app-password session is missing".into()))
    }

    pub async fn current_bearer(&self) -> Result<String> {
        Ok(self.published.lock().await.access_jwt().to_owned())
    }

    pub async fn refresh(&self, db: &Database) -> Result<String> {
        let mut published = self.published.lock().await;
        let mut tokens = Self::read_tokens(&self.strategy, &self.did).await?;
        // A previous caller may have been cancelled between a successful rotation
        // and its SQL commit. Retry persistence before consuming another token.
        if tokens.generation() == published.generation() {
            self.strategy
                .refresh_token_for_did(&self.did, true)
                .await
                .map_err(|_| {
                    CatmosError::AuthFailed("app-password session renewal failed".into())
                })?;
            tokens = Self::read_tokens(&self.strategy, &self.did).await?;
        }
        self.persist_tokens(db, &tokens).await?;
        *published = tokens;
        Ok(published.access_jwt().to_owned())
    }

    pub async fn persist(&self, db: &Database) -> Result<()> {
        let mut published = self.published.lock().await;
        let tokens = Self::read_tokens(&self.strategy, &self.did).await?;
        self.persist_tokens(db, &tokens).await?;
        *published = tokens;
        Ok(())
    }

    async fn persist_tokens(&self, db: &Database, tokens: &LegacySession) -> Result<()> {
        db.store_session_values(&[
            ("auth_method", "app_password"),
            ("handle", &self.handle),
            ("did", self.did()),
            ("access_jwt", tokens.access_jwt()),
            ("refresh_jwt", tokens.refresh_jwt()),
            ("pds_url", &self.pds_url),
        ])
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::app_password::AppPasswordAuth;
    use axum::{http::HeaderMap, routing::post, Json, Router};

    struct LocalIdentity(Url);

    impl OAuthIdentityResolver for LocalIdentity {
        fn resolve_identity<'a>(
            &'a self,
            _: &'a petrel_core::AtIdentifier,
            _: bool,
        ) -> petrel::rt::BoxFuture<
            'a,
            std::result::Result<petrel::oauth::OAuthIdentity, petrel::oauth::OAuthIdentityError>,
        > {
            Box::pin(async move {
                Ok(petrel::oauth::OAuthIdentity {
                    did: "did:plc:z72i7hdynmk6r22z27h6tvur".parse().unwrap(),
                    handle: Some("alice.test".parse().unwrap()),
                    pds: self.0.clone(),
                })
            })
        }
    }

    #[tokio::test]
    async fn app_password_login_uses_resolved_pds_and_petrel_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pds = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().route(
            "/xrpc/com.atproto.server.createSession",
            post(|Json(input): Json<serde_json::Value>| async move {
                assert_eq!(input["identifier"], "alice.test");
                assert_eq!(input["password"], "fixture-only");
                Json(
                    serde_json::json!({"did": "did:plc:z72i7hdynmk6r22z27h6tvur",
                    "handle": "alice.test", "accessJwt": "from-pds", "refreshJwt": "refresh"}),
                )
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let (transport, _) = TokenSession::network().unwrap();
        let session = TokenSession::login_with_network(
            "alice.test",
            "fixture-only",
            transport,
            Arc::new(LocalIdentity(pds.parse().unwrap())),
        )
        .await
        .unwrap();
        assert_eq!(session.pds_url(), pds);
        assert_eq!(session.current_bearer().await.unwrap(), "from-pds");
        server.abort();
    }

    #[tokio::test]
    async fn old_sqlcipher_profile_rotates_and_reopens_with_new_tokens() {
        const DID: &str = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pds = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().route(
            "/xrpc/com.atproto.server.refreshSession",
            post(|headers: HeaderMap, body: bytes::Bytes| async move {
                assert_eq!(headers["authorization"], "Bearer old-refresh");
                assert!(body.is_empty());
                Json(serde_json::json!({
                    "did": DID, "handle": "alice.test",
                    "accessJwt": "new-access", "refreshJwt": "new-refresh"
                }))
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chat.db");
        let db = Database::open(&path, "local-test-only").await.unwrap();
        for (key, value) in [
            ("did", DID),
            ("auth_method", "app_password"),
            ("handle", "alice.test"),
            ("pds_url", pds.as_str()),
            ("access_jwt", "old-access"),
            ("refresh_jwt", "old-refresh"),
        ] {
            db.store_session_value(key, value).await.unwrap();
        }
        let auth = AppPasswordAuth::load(&db).await.unwrap().unwrap();
        assert_eq!(auth.session.current_bearer().await.unwrap(), "old-access");
        assert_eq!(auth.session.refresh(&db).await.unwrap(), "new-access");
        drop(auth);
        db.close().await;
        drop(db);
        let reopened = Database::open(&path, "local-test-only").await.unwrap();
        let auth = AppPasswordAuth::load(&reopened).await.unwrap().unwrap();
        assert_eq!(auth.session.current_bearer().await.unwrap(), "new-access");
        assert_eq!(
            reopened
                .get_session_value("refresh_jwt")
                .await
                .unwrap()
                .as_deref(),
            Some("new-refresh")
        );
        reopened.close().await;
        server.abort();
    }
}
