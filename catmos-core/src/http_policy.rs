//! Centralized HTTP transport policy for `catmos-core`.
//!
//! Enforces consistent hardening across all HTTP clients and responses:
//! - Automatic redirects disabled (`reqwest::redirect::Policy::none()`).
//! - Explicit connect and request timeouts per client profile.
//! - Profile-appropriate response byte caps enforced via both `Content-Length`
//!   and incremental chunk streaming.
//! - Bounded, UTF-8-safe error snippet truncation for `CatmosError::Xrpc`.
//! - Strict `https://` scheme validation for remote endpoints, permitting
//!   `http://` only for explicit loopback hosts (`127.0.0.1`, `::1`, `localhost`)
//!   when loopback mode is enabled.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use serde::de::DeserializeOwned;
use thiserror::Error;
use url::{Host, Url};

use crate::error::{CatmosError, Result};

/// Maximum length (in bytes) of an upstream XRPC error body embedded in
/// `CatmosError::Xrpc`.
pub(crate) const MAX_XRPC_ERROR_SNIPPET_BYTES: usize = 512;

/// Hardened HTTP client profiles with explicit connect/request timeouts and
/// redirects disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HttpClientProfile {
    /// OAuth exchange/session validation, `getServiceAuth`, and `resolveHandle`.
    AuthControl,
    /// `ChatService` XRPC requests.
    Xrpc,
    /// `CliPlatformTransport` requests for `catbird-mls` (MLS state, key
    /// packages, Spaces records, and encrypted attachments).
    UnifiedTransport,
}

impl HttpClientProfile {
    pub(crate) const fn connect_timeout(self) -> Duration {
        match self {
            Self::AuthControl => Duration::from_secs(5),
            Self::Xrpc | Self::UnifiedTransport => Duration::from_secs(10),
        }
    }

    pub(crate) const fn request_timeout(self) -> Duration {
        match self {
            Self::AuthControl => Duration::from_secs(10),
            Self::Xrpc | Self::UnifiedTransport => Duration::from_secs(30),
        }
    }

    pub(crate) const fn pool_idle_timeout(self) -> Duration {
        Duration::from_secs(60)
    }
}

/// Explicit response body size caps for different endpoint classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResponseSizeProfile {
    /// 16 KiB cap for OAuth, `getServiceAuth`, and `resolveHandle` responses.
    AuthControl,
    /// 16 MiB cap for `ChatService` XRPC responses (conversations, messages,
    /// key packages, group state, attachment metadata).
    Xrpc,
    /// 64 MiB cap for `CliPlatformTransport` responses (MLS group state,
    /// Spaces records, and encrypted attachment payloads).
    UnifiedTransport,
}

impl ResponseSizeProfile {
    pub(crate) const fn max_bytes(self) -> usize {
        match self {
            Self::AuthControl => 16 * 1024,
            Self::Xrpc => 16 * 1024 * 1024,
            Self::UnifiedTransport => 64 * 1024 * 1024,
        }
    }
}

/// Errors returned by bounded HTTP response readers.
#[derive(Debug, Error)]
pub(crate) enum BoundedReadError {
    #[error("HTTP response exceeded size limit of {limit} bytes")]
    TooLarge { limit: usize },
    #[error("failed to read HTTP response body: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("failed to parse JSON response body: {0}")]
    Json(#[from] serde_json::Error),
}

/// Build a hardened `reqwest::Client` for the given profile.
///
/// Always disables automatic redirects and enforces explicit connect and
/// request timeouts. Returns an explicit error instead of falling back to
/// `reqwest::Client::new()`.
pub(crate) fn build_http_client(profile: HttpClientProfile) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(profile.connect_timeout())
        .timeout(profile.request_timeout())
        .pool_idle_timeout(profile.pool_idle_timeout())
        .build()
        .map_err(|e| CatmosError::Network(format!("failed to build hardened HTTP client: {e}")))
}

/// Read an HTTP response body into memory while enforcing `profile.max_bytes()`.
pub(crate) async fn read_bounded_bytes(
    response: reqwest::Response,
    profile: ResponseSizeProfile,
) -> std::result::Result<Vec<u8>, BoundedReadError> {
    read_bounded_bytes_with_limit(response, profile.max_bytes()).await
}

/// Read an HTTP response body into memory while enforcing an explicit `max_bytes`
/// cap. Checks `Content-Length` up front and enforces the cap incrementally
/// while streaming chunks.
pub(crate) async fn read_bounded_bytes_with_limit(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, BoundedReadError> {
    if response
        .content_length()
        .is_some_and(|length| length > max_bytes as u64)
    {
        return Err(BoundedReadError::TooLarge { limit: max_bytes });
    }

    let initial_cap = response
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .map(|len| len.min(max_bytes).min(64 * 1024))
        .unwrap_or(0);
    let mut body = Vec::with_capacity(initial_cap);

    while let Some(chunk) = response.chunk().await? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(BoundedReadError::TooLarge { limit: max_bytes });
        }
        body.extend_from_slice(&chunk);
    }

    Ok(body)
}

/// Read and deserialize a JSON HTTP response body while enforcing
/// `profile.max_bytes()`.
pub(crate) async fn read_bounded_json<T: DeserializeOwned>(
    response: reqwest::Response,
    profile: ResponseSizeProfile,
) -> std::result::Result<T, BoundedReadError> {
    read_bounded_json_with_limit(response, profile.max_bytes()).await
}

/// Read and deserialize a JSON HTTP response body while enforcing an explicit
/// `max_bytes` cap.
pub(crate) async fn read_bounded_json_with_limit<T: DeserializeOwned>(
    response: reqwest::Response,
    max_bytes: usize,
) -> std::result::Result<T, BoundedReadError> {
    let bytes = read_bounded_bytes_with_limit(response, max_bytes).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Truncate an error response body into a bounded, UTF-8-safe string snippet
/// suitable for embedding in `CatmosError::Xrpc`.
pub(crate) fn truncate_error_snippet(body: &[u8], max_bytes: usize) -> String {
    let text = String::from_utf8_lossy(body);
    if text.len() <= max_bytes {
        return text.into_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

/// Default loopback HTTP allowance for transports that do not specify one
/// explicitly: permits `http://` ONLY for explicit loopback hosts
/// (`127.0.0.1`, `::1`, `localhost`) so local gateways and release-binary
/// qualification harnesses (e.g. `scripts/qualify-packaged-session.py`) work
/// consistently with `GroupHostConfig::parse`, while strictly enforcing
/// `https://` for all remote hosts. Transports with stricter requirements
/// (such as `CabAuth`) explicitly pass `allow_loopback = false`.
pub(crate) const fn default_allow_loopback() -> bool {
    true
}

/// Return `true` only when `url` targets an explicit loopback host
/// (`127.0.0.1`, `::1`, or `localhost`).
pub(crate) fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
        None => false,
    }
}

/// Validate an endpoint URL before attaching credentials or launching an
/// external browser via `open::that`.
///
/// - Remote endpoints MUST use `https://`.
/// - Non-HTTP schemes (`file://`, `javascript:`, `ftp://`, etc.) are always
///   rejected.
/// - Plaintext `http://` is permitted ONLY for explicit loopback hosts
///   (`127.0.0.1`, `::1`, `localhost`) when `allow_loopback` is `true`.
/// - Embedded userinfo (`user:pass@host`) and URL fragments are rejected.
pub(crate) fn validate_endpoint_url(raw_url: &str, allow_loopback: bool) -> Result<Url> {
    let trimmed = raw_url.trim();
    let url = Url::parse(trimmed)
        .map_err(|e| CatmosError::Config(format!("invalid endpoint URL '{trimmed}': {e}")))?;

    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| CatmosError::Config(format!("endpoint URL missing host: '{trimmed}'")))?;

    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(CatmosError::Config(
            "endpoint URL must not contain embedded credentials or a fragment".into(),
        ));
    }

    match url.scheme() {
        "https" => Ok(url),
        "http" if allow_loopback && is_loopback_host(&url) => Ok(url),
        "http" if is_loopback_host(&url) => Err(CatmosError::Config(format!(
            "plaintext http:// is disabled for loopback host '{host}'; use https:// or enable loopback mode"
        ))),
        "http" => Err(CatmosError::Config(format!(
            "remote endpoint URL must use https:// (refused plaintext http:// for host '{host}')"
        ))),
        other => Err(CatmosError::Config(format!(
            "unsupported endpoint URL scheme '{other}://' (expected https://)"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::StatusCode;
    use axum::response::Response;
    use axum::routing::get;
    use axum::Router;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::net::TcpListener;

    #[test]
    fn validate_endpoint_url_enforces_https_and_strict_loopback_scope() {
        // Remote HTTPS is allowed regardless of allow_loopback.
        assert!(validate_endpoint_url("https://api.catbird.blue", false).is_ok());
        assert!(validate_endpoint_url("https://chat.catbird.blue/xrpc/foo", true).is_ok());
        assert!(validate_endpoint_url("https://127.0.0.1:8443", false).is_ok());

        // Remote HTTP is ALWAYS rejected, even when allow_loopback is true.
        for remote in [
            "http://api.catbird.blue",
            "http://chat.catbird.blue/xrpc/foo",
            "http://192.168.1.1:8080",
            "http://127.0.0.2:8080",
            "http://0.0.0.0:8080",
            "http://localhost.evil.com",
            "http://127.0.0.1.evil.com",
        ] {
            assert!(
                validate_endpoint_url(remote, false).is_err(),
                "should reject remote http with allow_loopback=false: {remote}"
            );
            assert!(
                validate_endpoint_url(remote, true).is_err(),
                "should reject remote http with allow_loopback=true: {remote}"
            );
        }

        // Non-HTTP schemes are ALWAYS rejected.
        for bad_scheme in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ftp://example.com/file",
            "data:text/html,<h1>hi</h1>",
            "ws://127.0.0.1:8080",
        ] {
            assert!(
                validate_endpoint_url(bad_scheme, true).is_err(),
                "should reject non-HTTP scheme: {bad_scheme}"
            );
        }

        // Loopback HTTP is rejected when allow_loopback=false, allowed when true.
        for loopback in [
            "http://127.0.0.1:8080",
            "http://localhost:3000/xrpc/test",
            "http://LOCALHOST:3000",
            "http://[::1]:8080",
        ] {
            assert!(
                validate_endpoint_url(loopback, false).is_err(),
                "should reject loopback http when disabled: {loopback}"
            );
            assert!(
                validate_endpoint_url(loopback, true).is_ok(),
                "should allow loopback http when enabled: {loopback}"
            );
        }

        // Embedded userinfo and fragments are rejected.
        assert!(validate_endpoint_url("https://user:pass@api.catbird.blue", true).is_err());
        assert!(validate_endpoint_url("https://api.catbird.blue#frag", true).is_err());
    }

    #[test]
    fn truncate_error_snippet_is_bounded_and_utf8_safe() {
        assert_eq!(truncate_error_snippet(b"short error", 32), "short error");

        let long = "a".repeat(1000);
        let truncated = truncate_error_snippet(long.as_bytes(), 64);
        assert_eq!(truncated.len(), 64 + 3);
        assert!(truncated.ends_with("..."));

        // Multi-byte UTF-8 boundary: "🦀" is 4 bytes.
        let crabs = "🦀".repeat(10); // 40 bytes
        let truncated_utf8 = truncate_error_snippet(crabs.as_bytes(), 6);
        assert_eq!(truncated_utf8, "🦀...");
    }

    #[tokio::test]
    async fn hardened_client_never_follows_redirects() {
        let sink_hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&sink_hits);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route(
                "/start",
                get(|| async { (StatusCode::FOUND, [("location", "/sink")]) }),
            )
            .route(
                "/sink",
                get(move || {
                    let counter = Arc::clone(&counter);
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        "redirected"
                    }
                }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        for profile in [
            HttpClientProfile::AuthControl,
            HttpClientProfile::Xrpc,
            HttpClientProfile::UnifiedTransport,
        ] {
            let client = build_http_client(profile).unwrap();
            let resp = client
                .get(format!("http://{addr}/start"))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FOUND);
        }
        assert_eq!(sink_hits.load(Ordering::SeqCst), 0);
        server.abort();
    }

    #[tokio::test]
    async fn bounded_reader_rejects_oversized_content_length_and_chunked_bodies() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/fixed", get(|| async { "x".repeat(129) }))
            .route(
                "/chunked",
                get(|| async {
                    let chunks = futures_util::stream::iter([
                        Ok::<_, std::convert::Infallible>(bytes::Bytes::from(vec![b'x'; 100])),
                        Ok(bytes::Bytes::from(vec![b'y'; 29])),
                    ]);
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Body::from_stream(chunks))
                        .unwrap()
                }),
            )
            .route("/ok", get(|| async { r#"{"ok":true}"# }));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let client = build_http_client(HttpClientProfile::AuthControl).unwrap();

        let fixed_resp = client
            .get(format!("http://{addr}/fixed"))
            .send()
            .await
            .unwrap();
        assert!(matches!(
            read_bounded_bytes_with_limit(fixed_resp, 128).await,
            Err(BoundedReadError::TooLarge { limit: 128 })
        ));

        let chunked_resp = client
            .get(format!("http://{addr}/chunked"))
            .send()
            .await
            .unwrap();
        assert!(matches!(
            read_bounded_bytes_with_limit(chunked_resp, 128).await,
            Err(BoundedReadError::TooLarge { limit: 128 })
        ));

        let ok_resp = client
            .get(format!("http://{addr}/ok"))
            .send()
            .await
            .unwrap();
        let val: serde_json::Value = read_bounded_json_with_limit(ok_resp, 128).await.unwrap();
        assert_eq!(val["ok"], true);

        server.abort();
    }

    #[test]
    fn http_client_profiles_define_bounded_connect_request_and_pool_idle_timeouts() {
        for profile in [
            HttpClientProfile::AuthControl,
            HttpClientProfile::Xrpc,
            HttpClientProfile::UnifiedTransport,
        ] {
            assert!(profile.connect_timeout() <= Duration::from_secs(10));
            assert!(profile.request_timeout() <= Duration::from_secs(30));
            assert_eq!(profile.pool_idle_timeout(), Duration::from_secs(60));
            assert!(build_http_client(profile).is_ok());
        }
    }
}
