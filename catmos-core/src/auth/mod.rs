pub mod app_password;
pub mod cab;
pub mod oauth;
pub mod session;

use crate::auth::app_password::AppPasswordAuth;
use crate::auth::oauth::OAuthAuth;
use crate::error::{CatmosError, Result};
use crate::storage::config::ProfileContext;
use crate::storage::db::Database;

pub use session::TokenSession;

/// Represents the active authentication method for a session.
///
/// For AppPassword auth, live tokens are owned by `TokenSession` on ChatService;
/// this enum only carries metadata needed for routing / display.
#[derive(Clone)]
pub enum AuthMethod {
    Cab {
        auth: std::sync::Arc<cab::CabAuth>,
        account: cab::CabAccount,
    },
    OAuth {
        session_cookie: String,
        did: String,
        nest_url: String,
    },
    AppPassword {
        handle: String,
        did: String,
        pds_url: String,
    },
}

impl AuthMethod {
    /// Endpoint used for authenticated repository operations by this profile.
    pub fn pds_endpoint(&self) -> &str {
        match self {
            Self::Cab { account, .. } => &account.pds,
            Self::AppPassword { pds_url, .. } => pds_url,
            Self::OAuth { nest_url, .. } => nest_url,
        }
    }
}

pub struct RestoredAuth {
    pub auth: AuthMethod,
    pub token_session: Option<TokenSession>,
    pub granted_scopes: Vec<String>,
}

pub async fn restore_saved_auth_for(
    ctx: &ProfileContext,
    db: &Database,
    expected_did: &str,
) -> Result<Option<RestoredAuth>> {
    if db.get_session_value("auth_method").await?.as_deref() == Some("cab") {
        if db.get_session_value("did").await?.as_deref() != Some(expected_did) {
            return Err(CatmosError::AuthFailed(
                "CAB account and profile DID differ".into(),
            ));
        }
        let auth =
            cab::CabAuth::open_for(ctx).map_err(|err| CatmosError::AuthFailed(err.to_string()))?;
        let account = auth
            .restore_for_did(expected_did)
            .await
            .map_err(|err| CatmosError::AuthFailed(err.to_string()))?;
        return Ok(Some(RestoredAuth {
            granted_scopes: account.granted_scopes.clone(),
            auth: AuthMethod::Cab {
                auth: std::sync::Arc::new(auth),
                account,
            },
            token_session: None,
        }));
    }
    if let Some(oauth) = OAuthAuth::load(db).await? {
        let validated = match oauth.validate_for_did(expected_did).await {
            Ok(validated) => validated,
            Err(err) => {
                db.clear_auth_session().await?;
                return Err(err);
            }
        };

        return Ok(Some(RestoredAuth {
            granted_scopes: validated.granted_scopes,
            auth: AuthMethod::OAuth {
                session_cookie: oauth.session_cookie,
                did: validated.did,
                nest_url: oauth.nest_url,
            },
            token_session: None,
        }));
    }

    if let Some(ap) = AppPasswordAuth::load(db).await? {
        if ap.did != expected_did {
            db.clear_auth_session().await?;
            return Err(CatmosError::AuthFailed(format!(
                "restored app-password session DID mismatch: expected {expected_did}, stored {}. Run `catmos login` again.",
                ap.did
            )));
        }

        return Ok(Some(RestoredAuth {
            granted_scopes: Vec::new(),
            auth: AuthMethod::AppPassword {
                handle: ap.handle,
                did: ap.did,
                pds_url: ap.pds_url,
            },
            token_session: Some(ap.session),
        }));
    }

    Ok(None)
}

pub async fn restore_saved_auth(db: &Database, expected_did: &str) -> Result<Option<RestoredAuth>> {
    restore_saved_auth_for(&ProfileContext::current()?, db, expected_did).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cab_marker_rejects_a_different_did_before_restoring_credentials() {
        let temp = tempfile::tempdir().unwrap();
        let db = Database::open(&temp.path().join("account.db"), "test-db-key")
            .await
            .unwrap();
        db.save_cab_account("did:plc:alice", "alice.test")
            .await
            .unwrap();
        let result = restore_saved_auth(&db, "did:plc:bob").await;
        assert!(
            matches!(result, Err(CatmosError::AuthFailed(message)) if message.contains("profile DID differ"))
        );
        assert_eq!(
            db.get_session_value("did").await.unwrap().as_deref(),
            Some("did:plc:alice")
        );
        db.close().await;
    }
}
