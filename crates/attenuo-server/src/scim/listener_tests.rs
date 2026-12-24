//! The parts of the listener that need no server: its routes, the form of its refusals, and the
//! header with the token. The calls themselves are tested over HTTP in
//! `console_oidc/flow_tests/scim_tests/provider_tests.rs`.

use std::io::Write;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use tower::ServiceExt as _;

use super::*;

#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl Lines {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// With one subscriber alone, tracing keeps the interest of a call site that another thread met first
/// without one. A second one makes it ask again.
fn ask_at_every_line() {
    static OTHER: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    OTHER.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
}

/// What `f` writes to the log.
pub(crate) fn lines_of(f: impl FnOnce()) -> String {
    ask_at_every_line();
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, f);
    lines.text()
}

/// What this thread, and the blocking work that it starts, write to the log at `DEBUG` and above
/// until the guard is dropped.
pub(crate) fn debug_lines() -> (tracing::subscriber::DefaultGuard, impl Fn() -> String) {
    ask_at_every_line();
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || writer.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    (guard, move || lines.text())
}

/// The paths of the `.route(` calls in `code`.
fn paths(code: &str) -> Vec<String> {
    let code = code.split("\n#[cfg(test)]\nmod ").next().unwrap();
    code.split(".route(")
        .skip(1)
        .map(|rest| {
            let rest = rest
                .trim_start()
                .strip_prefix('"')
                .expect("a route with a literal path");
            rest[..rest.find('"').unwrap()].to_owned()
        })
        .collect()
}

/// The listener has these routes and no other, and nothing is merged or nested into it: no admin
/// route, no metrics, no health.
#[test]
fn the_listener_has_the_scim_routes_and_no_other() {
    let source = include_str!("mod.rs");
    assert_eq!(
        paths(source),
        [
            "/scim/v2/Users",
            "/scim/v2/Users/{id}",
            "/scim/v2/Groups",
            "/scim/v2/Groups/{id}",
            "/scim/v2/ServiceProviderConfig",
            "/scim/v2/ResourceTypes",
            "/scim/v2/ResourceTypes/{id}",
            "/scim/v2/Schemas",
            "/scim/v2/Schemas/{id}",
            "/scim/v2/Me",
            "/scim/v2/Bulk",
        ]
    );
    let code: String = source
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    for way in [".merge(", ".nest(", ".nest_service(", ".route_service("] {
        assert!(!code.contains(way), "{way}");
    }
}

/// No other listener has a SCIM route, no table of admin routes names one, and no module of the
/// listener makes a router of its own.
#[test]
fn no_other_router_has_a_scim_route() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut dirs = vec![src.clone()];
    let mut seen = 0;
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            let name = path
                .strip_prefix(&src)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            if !name.ends_with(".rs") || name.ends_with("_tests.rs") || name == "scim/mod.rs" {
                continue;
            }
            let code = std::fs::read_to_string(&path).unwrap();
            let code = code.split("\n#[cfg(test)]\nmod ").next().unwrap();
            for call in code.split(".route(").skip(1) {
                let call = call.trim_start();
                seen += 1;
                assert!(!call.starts_with("\"/scim"), "{name}");
                assert!(!name.starts_with("scim/"), "{name} has a route");
            }
        }
    }
    assert!(seen > 50, "only {seen} routes were found");
    for (method, path, _, _) in crate::operators::ROUTE_ROLES {
        assert!(!path.starts_with("/scim"), "{method} {path}");
    }
}

#[test]
fn only_one_bearer_header_holds_a_token() {
    let headers = |values: &[&str]| {
        let mut h = HeaderMap::new();
        for v in values {
            h.append(header::AUTHORIZATION, HeaderValue::from_str(v).unwrap());
        }
        h
    };
    for value in ["Bearer abc", "bearer abc", "BEARER abc"] {
        assert_eq!(bearer_token(&headers(&[value])), Presented::Token("abc"));
    }
    assert_eq!(bearer_token(&headers(&[])), Presented::Nothing);
    for values in [
        &["Bearer abc", "Bearer abc"][..],
        &["Bearer abc", "Basic abc"],
        &["Basic abc"],
        &["DPoP abc"],
        &["Bearer"],
        &["Bearer "],
        &["abc"],
        &[""],
    ] {
        assert_eq!(
            bearer_token(&headers(values)),
            Presented::Unreadable,
            "{values:?}"
        );
    }
    let mut no_text = HeaderMap::new();
    no_text.insert(
        header::AUTHORIZATION,
        HeaderValue::from_bytes(b"Bearer \xff").unwrap(),
    );
    assert_eq!(bearer_token(&no_text), Presented::Unreadable);
}

/// A refusal of a shared layer gets SCIM's form, with its status and its headers; an answer of
/// this listener stays as it is.
#[tokio::test]
async fn a_foreign_refusal_gets_the_form_of_scim() {
    async fn foreign() -> ApiError {
        crate::limits::rate_limited("come back later", 7)
    }
    async fn plain() -> (StatusCode, String) {
        (StatusCode::REQUEST_TIMEOUT, "something\"else".into())
    }
    async fn long() -> (StatusCode, String) {
        (
            StatusCode::BAD_GATEWAY,
            "x".repeat(FOREIGN_ANSWER_LIMIT + 1),
        )
    }
    async fn own() -> ScimError {
        ScimError::bad_request("invalidValue", "own")
    }
    let app = Router::new()
        .route("/foreign", get(foreign))
        .route("/plain", get(plain))
        .route("/long", get(long))
        .route("/own", get(own))
        .route("/fine", get(|| async { "as it is" }))
        .layer(axum::middleware::from_fn(in_scim_form));
    let send = |method: &str, path: &str| {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .body(Body::empty())
            .unwrap();
        let app = app.clone();
        async move {
            let answer = app.oneshot(req).await.unwrap();
            let (parts, body) = answer.into_parts();
            let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
            (parts, body)
        }
    };
    for (method, path, status, detail) in [
        ("GET", "/foreign", 429, "rate_limited: come back later"),
        ("GET", "/plain", 408, "Request Timeout"),
        ("GET", "/long", 502, "Bad Gateway"),
        ("GET", "/own", 400, "own"),
        ("POST", "/own", 405, "Method Not Allowed"),
    ] {
        let (parts, body) = send(method, path).await;
        assert_eq!(parts.status.as_u16(), status, "{path}");
        assert_eq!(parts.headers[header::CONTENT_TYPE], SCIM_JSON, "{path}");
        assert_eq!(parts.headers[header::CACHE_CONTROL], "no-store", "{path}");
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["schemas"], json!([names::ERROR_URN]), "{path}");
        assert_eq!(body["status"], status.to_string(), "{path}");
        assert_eq!(body["detail"], detail, "{path}");
        assert_eq!(body.get("scimType").is_some(), status == 400, "{path}");
        match path {
            "/foreign" => assert_eq!(parts.headers[header::RETRY_AFTER], "7"),
            _ => assert!(!parts.headers.contains_key(header::RETRY_AFTER), "{path}"),
        }
        if status == 405 {
            assert_eq!(parts.headers[header::ALLOW], "GET,HEAD");
        }
    }
    let (parts, body) = send("GET", "/fine").await;
    assert_eq!((parts.status.as_u16(), &body[..]), (200, &b"as it is"[..]));
    assert_ne!(parts.headers[header::CONTENT_TYPE], SCIM_JSON);
}

/// A 401 says how to sign in, a 429 when to come back, and the cause of a 500 is not in it.
#[test]
fn a_refusal_has_its_headers_and_no_cause() {
    let e = ScimError::new(StatusCode::UNAUTHORIZED, None, "no").into_response();
    assert_eq!(e.headers()[header::WWW_AUTHENTICATE], "Bearer");
    let e = ScimError::too_many("later", 0).into_response();
    assert_eq!(e.headers()[header::RETRY_AFTER], "1");
    let e = ScimError::from(ApiError::internal("the database is at 192.0.2.1"));
    assert_eq!(e.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!e.body().to_string().contains("192.0.2.1"), "{e:?}");
    assert!(e.body()["detail"]
        .as_str()
        .unwrap()
        .starts_with("server_error: "));
}
