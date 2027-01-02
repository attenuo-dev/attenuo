//! Extractors that refuse in the JSON error shape of [`crate::error`] (K-10).
//!
//! axum's own `Query`, `Path` and `Bytes` extractors answer a refusal as `text/plain`
//! (`Failed to deserialize query string: ...`, `Invalid URL: Cannot parse "abc" to a u64`,
//! `Failed to buffer the request body: length limit exceeded`), which is neither the documented
//! `{"error", "detail"}` shape nor safe to show: the text quotes the request. These wrappers run
//! the same extraction and turn a refusal into an [`ApiError`]:
//!
//! | Refusal | Status | `error` |
//! | --- | --- | --- |
//! | a query parameter that does not parse | 400 | `invalid_request` |
//! | a path parameter that does not parse or is not UTF-8 | 400 | `invalid_request` |
//! | a body over the limit (2 MiB), or with more than `[limits] max_body_values` JSON values | 413 | `request_too_large` |
//! | a long body while there is no room for it (`crate::body_rooms`) | 503 | `temporarily_unavailable` |
//! | a body that cannot be read | 400 | `invalid_request` |
//! | a body not read within `[limits] request_body_timeout_seconds` | 408 | `request_timeout` |
//! | a tenant route whose tenant was reloaded while its body was read | 503 | `temporarily_unavailable` |
//!
//! `detail` names the parameter (a name from the route or the query struct, never a value from
//! the request) and the expected type; it never quotes what was sent. A route-definition error
//! (a handler that asks for parameters the route does not have) is a 500, as in axum.
//!
//! Every REST and AuthZEN route uses these instead of axum's. A JSON body is read as [`Body`]
//! and parsed with `routes::parse_json`, which already answers in this shape.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use attenuo_proxy::request_body;
use axum::body::{Bytes, HttpBody as _};
use axum::extract::rejection::{BytesRejection, PathRejection};
use axum::extract::{ConnectInfo, FromRequest, FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::{header, Extensions, HeaderMap, StatusCode};
use futures_util::StreamExt as _;
use serde::de::DeserializeOwned;

use crate::body_rooms::Caller;
use crate::error::ApiError;
use crate::operators::AdminIdentity;
use crate::state::AppState;
use crate::tenant::RoutedTenant;

/// `error` of a body over the size limit.
pub const REQUEST_TOO_LARGE: &str = "request_too_large";

/// A name from the request that is safe to repeat in `detail`: a short identifier.
fn printable_name(name: &str) -> Option<&str> {
    (!name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
    .then_some(name)
}

/// The query string, deserialized as `T`. A value that does not parse is 400 `invalid_request`
/// naming the parameter.
#[derive(Debug, Clone, Copy, Default)]
pub struct Query<T>(pub T);

impl<T> std::ops::Deref for Query<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: DeserializeOwned> Query<T> {
    /// Deserialize `query` (the part of the URI after `?`, or empty).
    ///
    /// # Errors
    ///
    /// 400 `invalid_request` when `query` does not deserialize as `T`.
    pub fn parse(query: &str) -> Result<Self, ApiError> {
        let de = serde_urlencoded::Deserializer::new(form_urlencoded::parse(query.as_bytes()));
        serde_path_to_error::deserialize(de)
            .map(Query)
            .map_err(|e| {
                let path = e.path().to_string();
                tracing::debug!(error = ?e.inner().to_string(), param = ?path, "query string refused");
                let detail = match printable_name(&path) {
                    Some(p) => format!("the query parameter `{p}` has an invalid value"),
                    None => "the query string is invalid".to_string(),
                };
                ApiError::bad_request("invalid_request", detail)
            })
    }
}

impl<T: DeserializeOwned, S: Send + Sync> FromRequestParts<S> for Query<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, ApiError> {
        Self::parse(parts.uri.query().unwrap_or_default())
    }
}

/// The route's path parameters, deserialized as `T`. A parameter that does not parse or is not
/// UTF-8 is 400 `invalid_request` naming the parameter.
#[derive(Debug, Clone, Copy, Default)]
pub struct Path<T>(pub T);

impl<T> std::ops::Deref for Path<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

/// The path parameter `key` of `params`, for a handler that a tenant route also serves (plan
/// PR 8): that route's own `{tenant}` stays among the request's parameters, as the outer
/// router's do under axum's `nest`, so a single-value `Path<String>` would see two and fail.
/// A handler takes `Path<HashMap<String, String>>` and this.
///
/// # Errors
///
/// 500 `server_error` when the route has no such parameter (a handler mounted on the wrong
/// template).
pub fn param(
    params: &mut std::collections::HashMap<String, String>,
    key: &str,
) -> Result<String, ApiError> {
    params
        .remove(key)
        .ok_or_else(|| ApiError::internal(format!("the route has no path parameter `{key}`")))
}

/// The [`ApiError`] for a refused path. `only_key` is the route's parameter when it has exactly
/// one, to name it when the rejection does not (a path deserialized into a single value).
pub fn path_rejection(rejection: PathRejection, only_key: Option<&str>) -> ApiError {
    use axum::extract::path::ErrorKind as K;
    let PathRejection::FailedToDeserializePathParams(e) = rejection else {
        // `MissingPathParams`: the handler is mounted on a route without parameters.
        return ApiError::internal(rejection.body_text());
    };
    let detail = match e.kind() {
        K::ParseErrorAtKey {
            key, expected_type, ..
        } => format!("the path parameter `{key}` is not a valid {expected_type}"),
        K::ParseErrorAtIndex {
            index,
            expected_type,
            ..
        } => format!("path parameter {index} is not a valid {expected_type}"),
        K::ParseError { expected_type, .. } => match only_key {
            Some(key) => format!("the path parameter `{key}` is not a valid {expected_type}"),
            None => format!("a path parameter is not a valid {expected_type}"),
        },
        K::InvalidUtf8InPathParam { key } => {
            format!("the path parameter `{key}` is not valid UTF-8")
        }
        K::DeserializeError { key, .. } => format!("the path parameter `{key}` is invalid"),
        // Route-definition errors, as axum classes them.
        K::WrongNumberOfParameters { .. } | K::UnsupportedType { .. } => {
            return ApiError::internal(e.body_text())
        }
        _ => "a path parameter is invalid".to_string(),
    };
    tracing::debug!(error = ?e.body_text(), "path refused");
    ApiError::bad_request("invalid_request", detail)
}

impl<T: DeserializeOwned + Send, S: Send + Sync> FromRequestParts<S> for Path<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        match axum::extract::Path::<T>::from_request_parts(parts, state).await {
            Ok(axum::extract::Path(t)) => Ok(Path(t)),
            Err(rejection) => {
                // The route template's parameter names, never the request's values.
                let keys: Vec<String> =
                    axum::extract::RawPathParams::from_request_parts(parts, state)
                        .await
                        .map(|raw| raw.iter().map(|(k, _)| k.to_string()).collect())
                        .unwrap_or_default();
                let only_key = match keys.as_slice() {
                    [k] => Some(k.as_str()),
                    _ => None,
                };
                Err(path_rejection(rejection, only_key))
            }
        }
    }
}

/// The request body, read whole. Over the size limit it is 413 `request_too_large`; a body that
/// cannot be read is 400 `invalid_request`. Parse it with `routes::parse_json`.
///
/// On a tenant route (`/t/{tenant}/...`) the tenant and, on an admin route, the caller were
/// looked up before the body was read. So once it is read, the tenant's state must still be the
/// one in force (`crate::tenancy::require_in_force`): 503 `temporarily_unavailable`
/// (`tenant_changed`) when a reload replaced it meanwhile, 404 `tenant_unknown` when the tenant is
/// served no more.
#[derive(Debug, Clone, Default)]
pub struct Body(pub Bytes);

impl std::ops::Deref for Body {
    type Target = Bytes;
    fn deref(&self) -> &Bytes {
        &self.0
    }
}

/// The [`ApiError`] for a body of the identity provider's listener that could not be read.
pub(crate) fn body_rejection(rejection: BytesRejection) -> ApiError {
    tracing::debug!(error = ?rejection.body_text(), "request body refused");
    body_refused(
        crate::limits::is_body_timeout(&rejection),
        rejection.status() == StatusCode::PAYLOAD_TOO_LARGE,
    )
}

/// The [`ApiError`] for a body that `timed_out`, that is `too_large`, or that could not be read
/// for another reason.
pub(crate) fn body_refused(timed_out: bool, too_large: bool) -> ApiError {
    if timed_out {
        return ApiError::new(
            StatusCode::REQUEST_TIMEOUT,
            crate::limits::REQUEST_TIMEOUT,
            "the request body did not arrive in time",
        );
    }
    if too_large {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            REQUEST_TOO_LARGE,
            "the request body is over the size limit",
        )
    } else {
        ApiError::bad_request("invalid_request", "the request body could not be read")
    }
}

impl FromRequest<Arc<AppState>> for Body {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &Arc<AppState>) -> Result<Self, ApiError> {
        let (parts, body) = req.into_parts();
        let caller = caller_of(&parts.extensions);
        let body = read(state, &parts.headers, &parts.extensions, body, &caller).await?;
        if let Some(RoutedTenant(tenant)) = parts.extensions.get::<RoutedTenant>() {
            crate::tenancy::require_in_force(state, tenant)?;
        }
        Ok(Self(body))
    }
}

/// The caller of a request with `extensions`: the operator it authenticated as, by the subject,
/// which no two accounts share, and else its address.
fn caller_of(extensions: &Extensions) -> Caller {
    match extensions.get::<AdminIdentity>() {
        Some(operator) => Caller::Known {
            run: operator.subject(),
            agent: None,
        },
        None => unknown_caller(extensions),
    }
}

/// The caller of a request with `extensions` whose credentials were not looked at yet.
pub(crate) fn unknown_caller(extensions: &Extensions) -> Caller {
    let peer = extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    Caller::Unknown(crate::limits::peer_key(peer))
}

/// Read the `body` of a request of `caller` ([`crate::body_rooms::BodyRooms::read`]), under the
/// tenant in `extensions`.
pub(crate) async fn read(
    state: &AppState,
    headers: &HeaderMap,
    extensions: &Extensions,
    body: axum::body::Body,
    caller: &Caller,
) -> Result<Bytes, ApiError> {
    let (tenant, prefixed) = RoutedTenant::of_request(extensions);
    let tenant = (prefixed && !tenant.is_default()).then(|| tenant.as_str());
    state.body_rooms.read(headers, body, tenant, caller).await
}

/// The longest body [`read_off`] reads: what a body may be long without taking a room.
const READ_OFF_BYTES: u64 = request_body::FREE_UNITS * request_body::BYTES_PER_UNIT as u64;
/// How long [`read_off`] waits for it.
const READ_OFF_WAIT: Duration = Duration::from_secs(1);

/// Read a short `body` of a request that is refused already and throw it away, so that its
/// HTTP/1 connection can carry the next request: a proxy sends those of many clients on one.
/// A body that is longer, that does not arrive soon, or that the client sends only once it is
/// asked to (`Expect: 100-continue`) is left, and the connection ends with the answer
/// ([`crate::early_close`]).
pub(crate) async fn read_off(headers: &HeaderMap, body: axum::body::Body) {
    if headers.contains_key(header::EXPECT) || body.size_hint().lower() > READ_OFF_BYTES {
        return;
    }
    let mut frames = body.into_data_stream();
    let all = async {
        let mut read = 0u64;
        while let Some(Ok(frame)) = frames.next().await {
            read += frame.len() as u64;
            if read > READ_OFF_BYTES {
                return;
            }
        }
    };
    // Late or not, the answer is the refusal.
    let _ = tokio::time::timeout(READ_OFF_WAIT, all).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, serde::Deserialize)]
    struct Q {
        #[allow(dead_code)]
        from: Option<u64>,
    }

    /// A refused request's body is read off to its end when it is short, no further than
    /// [`READ_OFF_BYTES`] when it is not, and not at all when the client waits to be asked for it.
    #[tokio::test]
    async fn a_refused_body_is_read_off_up_to_a_bound() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        const FRAME: usize = 10_000;
        let most = usize::try_from(READ_OFF_BYTES).unwrap() / FRAME;
        for (expect, frames, asked) in [
            (false, most, most + 1),
            (false, most * 10, most + 1),
            (true, 1, 0),
        ] {
            let count = Arc::new(AtomicUsize::new(0));
            let polls = Arc::clone(&count);
            let body = axum::body::Body::from_stream(futures_util::stream::poll_fn(move |_| {
                let n = polls.fetch_add(1, Ordering::SeqCst);
                let frame = (n < frames).then(|| Ok::<_, std::io::Error>(vec![b' '; FRAME]));
                std::task::Poll::Ready(frame)
            }));
            let mut headers = HeaderMap::new();
            if expect {
                headers.insert(header::EXPECT, "100-continue".parse().unwrap());
            }
            read_off(&headers, body).await;
            assert_eq!(count.load(Ordering::SeqCst), asked, "{expect} {frames}");
        }
    }

    /// Two accounts that show the same name are two callers.
    #[test]
    fn an_operators_bodies_are_counted_by_account() {
        let caller = |sub: &str| {
            let mut extensions = Extensions::new();
            extensions.insert(AdminIdentity {
                sso: Some(Arc::new(crate::operators::SsoOperator {
                    issuer: "https://idp.test".into(),
                    sub: sub.into(),
                    display: "Alice".into(),
                })),
                name: "Alice".into(),
                ..AdminIdentity::unknown_sso()
            });
            caller_of(&extensions)
        };
        assert!(matches!(caller("a"), Caller::Known { agent: None, .. }));
        assert_eq!(caller("a"), caller("a"));
        assert_ne!(caller("a"), caller("b"));
        assert!(matches!(caller_of(&Extensions::new()), Caller::Unknown(_)));
    }

    #[test]
    fn a_query_refusal_names_the_parameter_not_the_value() {
        let e = Query::<Q>::parse("from=%3Cscript%3E").unwrap_err();
        assert_eq!(e.status, StatusCode::BAD_REQUEST);
        assert_eq!(e.code, "invalid_request");
        assert_eq!(e.detail, "the query parameter `from` has an invalid value");
        assert!(Query::<Q>::parse("").is_ok());
        assert!(Query::<Q>::parse("from=3&other=x").is_ok());
    }

    #[test]
    fn only_short_identifiers_are_repeated() {
        assert_eq!(printable_name("max_nodes"), Some("max_nodes"));
        assert_eq!(printable_name("."), None);
        assert_eq!(printable_name("a\nb"), None);
        assert_eq!(printable_name(&"a".repeat(65)), None);
        assert_eq!(printable_name(""), None);
    }
}
