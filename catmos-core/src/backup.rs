//! Read-only Labyrinth account checks that can run before MLS enrollment.
use crate::auth::oauth::OAuthAuth;
use crate::device_records::{public_client, resolve_pds, response_json, xrpc_url};
use crate::error::{CatmosError, Result};
use crate::storage::db::Database;
use catbird_mls::client::{
    evaluate_spaces_eligibility, SpacesEligibilityInput, SpacesEligibilityStatus,
};
use reqwest::{Client, StatusCode, Url};

/// Verify the actual grant returned by Nest and probe the account's own PDS.
/// The public Spaces probe never carries the Nest cookie.
pub async fn check_eligibility(db: &Database, did: &str) -> Result<SpacesEligibilityStatus> {
    if db.get_session_value("auth_method").await?.as_deref() == Some("app_password") {
        return Err(CatmosError::AuthFailed(
            "Labyrinth requires OAuth Spaces permissions. Use `catmos login` for this account."
                .into(),
        ));
    }
    let session = OAuthAuth::load(db)
        .await?
        .ok_or(CatmosError::NotAuthenticated)?;
    let grant = session.validate_for_did(did).await?;
    let client = public_client()?;
    let pds = resolve_pds(&client, &grant.did).await?;
    let supports_spaces = probe_spaces(&client, &pds).await?;
    Ok(evaluate_spaces_eligibility(&SpacesEligibilityInput {
        account_did: grant.did,
        pds_endpoint: pds.to_string(),
        pds_supports_spaces: supports_spaces,
        granted_oauth_scopes: grant.granted_scopes,
    }))
}

async fn probe_spaces(client: &Client, pds: &Url) -> Result<bool> {
    let response = client
        .get(xrpc_url(pds, "com.atproto.space.getSpace"))
        .send()
        .await
        .map_err(|_| CatmosError::Network("Spaces capability probe failed".into()))?;
    let status = response.status();
    if matches!(status, StatusCode::NOT_FOUND | StatusCode::NOT_IMPLEMENTED) {
        return Ok(false);
    }
    if matches!(
        status,
        StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::OK
    ) {
        let result = response_json(response).await?;
        match result.get("error").and_then(|v| v.as_str()) {
            Some("XRPCNotSupported" | "MethodNotImplemented") => return Ok(false),
            Some("InvalidRequest") if status == StatusCode::BAD_REQUEST => {
                // Some proxies give the same generic error for every XRPC route.
                let control = client
                    .get(xrpc_url(pds, "blue.catbird.diagnostic.unknownMethod"))
                    .send()
                    .await
                    .map_err(|_| CatmosError::Network("Spaces capability probe failed".into()))?;
                if matches!(
                    control.status(),
                    StatusCode::NOT_FOUND | StatusCode::NOT_IMPLEMENTED
                ) {
                    return Ok(true);
                }
                if control.status() == StatusCode::BAD_REQUEST
                    || control.status() == StatusCode::UNAUTHORIZED
                {
                    let control = response_json(control).await?;
                    if control
                        .get("error")
                        .and_then(|v| v.as_str())
                        .is_some_and(|code| {
                            matches!(
                                code,
                                "XRPCNotSupported"
                                    | "MethodNotImplemented"
                                    | "AuthMissing"
                                    | "AuthenticationRequired"
                            )
                        })
                    {
                        return Ok(true);
                    }
                }
            }
            None if status == StatusCode::OK
                && result["space"].is_string()
                && result["policy"].is_object() =>
            {
                return Ok(true)
            }
            _ => {}
        }
    }
    Err(CatmosError::Network(format!(
        "Spaces capability could not be determined (HTTP {status})"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::get, Json, Router};
    use serde_json::json;

    #[tokio::test]
    async fn spaces_probe_distinguishes_supported_missing_and_inconclusive() {
        for (status, code, expected) in [
            (StatusCode::BAD_REQUEST, "InvalidRequest", Some(true)),
            (StatusCode::BAD_REQUEST, "XRPCNotSupported", Some(false)),
            (StatusCode::NOT_FOUND, "NotFound", Some(false)),
            (StatusCode::UNAUTHORIZED, "AuthMissing", None),
            (StatusCode::TOO_MANY_REQUESTS, "RateLimitExceeded", None),
        ] {
            let app = Router::new().route(
                "/xrpc/com.atproto.space.getSpace",
                get(move |headers: axum::http::HeaderMap| async move {
                    assert!(headers.get("cookie").is_none());
                    assert!(headers.get("authorization").is_none());
                    (status, Json(json!({ "error": code })))
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let pds = Url::parse(&format!("http://{address}")).unwrap();
            assert_eq!(
                probe_spaces(&public_client().unwrap(), &pds).await.ok(),
                expected
            );
            server.abort();
        }
    }
}
