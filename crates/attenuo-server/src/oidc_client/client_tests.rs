//! The values the console derives, the cookies, the checks of the discovery document, the
//! authorization URL and the log lines.

use axum::http::StatusCode;
use axum::{Json, Router};
use serde_json::json;

use super::*;
use crate::console_oidc::{csrf_token_of, derived};

const ISSUER: &str = "https://id.example/realms/main";
/// A login secret: the bytes 0 to 31 in base64url.
const SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
/// The login cookie's value of a step-up: a login secret and the digest of a session's id.
const STEP_UP: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8.\
                       ctu3M2x2eAAj-D2kw1Xy7uqFczsT00d2l5F3kMEikIQ";

fn client(issuer: &str) -> OidcClient {
    static LOG: LogLimit = LogLimit::new(Duration::from_secs(60));
    OidcClient::new(
        "console sign-in",
        &LOG,
        Registration {
            issuer: issuer.into(),
            client_id: "attenuo-console".into(),
            redirect_uri: "https://console.example/admin/ui/callback".into(),
            scopes: vec!["openid".into(), "email".into()],
        },
        Zeroizing::new("not a secret".into()),
        jwks::fetch_client(Duration::from_secs(10), &[]).unwrap(),
    )
}

fn endpoints(base: &str) -> Discovery {
    Discovery {
        authorization_endpoint: format!("{base}/authorize"),
        token_endpoint: format!("{base}/token"),
        end_session_endpoint: None,
    }
}

/// The `nonce`, the verifier with its challenge and the CSRF token are these for these inputs.
/// The browser keeps only the login secret and the session id, so with another label or
/// another encoding a sign-in under way would fail after an update of the server, and the page
/// of a live session would hold a CSRF token that is refused. The expected values were worked
/// out apart from this code.
#[test]
fn the_values_the_console_derives_are_fixed() {
    for (secret, nonce, verifier, challenge) in [
        (
            SECRET,
            "m5NLix-efQTUecYg3yB9SEE9FSHQH8R4fKYcGfvX1co",
            "GzoyURZWAVlQlv-XMwdJdbf2MWzuH1ojBHDgem9fSB0",
            "EepjtwT-WFU84UMrXw_63-bgSwyQkHj25PGz2AdmySM",
        ),
        (
            STEP_UP,
            "fwkO-a17uy_4jfXA91SZiW1NnQzsZ8QWEGDJ2IKnWrQ",
            "-72MAj-S7Sv44aKYN1h_j3Sidgz-7k1Jl61oJBOM2-8",
            "pASPlrMp5A4XUZtJfAr6aeSE6mhcciKPRbbS7wVpBaw",
        ),
    ] {
        let (n, v) = derived(secret);
        assert_eq!(n, nonce);
        assert_eq!(v.as_str(), verifier);
        assert_eq!(b64(&sha256(v.as_bytes())), challenge);
    }
    let id = cookie_bytes(SECRET).unwrap();
    assert_eq!(
        csrf_token_of(&id),
        "zWLZwtRb7ECxIPctYO8CI3mjNJz4ad5c8VCxZ2LGwYw"
    );
}

/// A cookie that is there twice reads as absent, in one header or in two, with one value or
/// with two.
#[test]
fn a_cookie_that_is_there_twice_is_refused() {
    let read = |lines: &[&'static str]| {
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append(header::COOKIE, HeaderValue::from_static(line));
        }
        cookie(&headers, "__Host-a").map(str::to_owned)
    };
    assert_eq!(read(&["__Host-a=1"]).as_deref(), Some("1"));
    assert_eq!(
        read(&["b=2; __Host-a=1", "__Host-ab=3"]).as_deref(),
        Some("1")
    );
    for twice in [
        &["__Host-a=1; __Host-a=2"][..],
        &["__Host-a=1; __Host-a=1"],
        &["__Host-a=1; b=2; __Host-a="],
        &["__Host-a=1", "__Host-a=2"],
        &["__Host-a=1", "b=2; __Host-a=1"],
    ] {
        assert_eq!(read(twice), None, "{twice:?}");
    }
    assert_eq!(read(&["b=2"]), None);
    assert_eq!(read(&[]), None);
}

/// The text of `Set-Cookie`, for a cookie that is set and for one that is removed.
#[test]
fn cookies_are_host_wide_secure_and_out_of_reach_of_scripts() {
    assert_eq!(
        set_cookie("__Host-a", SECRET, "Lax"),
        format!("__Host-a={SECRET}; HttpOnly; Secure; SameSite=Lax; Path=/").as_str()
    );
    assert_eq!(
        clear_cookie("__Host-a", "Strict"),
        "__Host-a=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"
    );
}

/// Only a document that names the configured issuer, to the letter, gives endpoints.
#[test]
fn a_discovery_document_of_another_issuer_is_refused() {
    let c = client(ISSUER);
    let doc = |issuer: Value| {
        json!({
            "issuer": issuer,
            "authorization_endpoint": "https://id.example/authorize",
            "token_endpoint": "https://id.example/token",
        })
    };
    assert_eq!(
        c.read_discovery(&doc(json!(ISSUER))),
        Ok(endpoints("https://id.example"))
    );
    for other in [
        json!("https://other.example/realms/main"),
        json!(format!("{ISSUER}/")),
        json!("https://id.example/realms/Main"),
        json!(""),
        json!([ISSUER]),
        Value::Null,
    ] {
        let refused = c.read_discovery(&doc(other.clone())).unwrap_err();
        assert!(refused.contains("a different issuer"), "{other}: {refused}");
    }
}

/// No endpoint a discovery document names carries user info.
#[test]
fn a_discovered_endpoint_with_user_info_is_refused() {
    let c = client(ISSUER);
    for key in [
        "authorization_endpoint",
        "token_endpoint",
        "end_session_endpoint",
    ] {
        let mut doc = json!({
            "issuer": ISSUER,
            "authorization_endpoint": "https://id.example/authorize",
            "token_endpoint": "https://id.example/token",
            "end_session_endpoint": "https://id.example/logout",
        });
        assert!(c.read_discovery(&doc).is_ok());
        doc[key] = json!("https://u:s3cret@id.example/x");
        let refused = c.read_discovery(&doc).unwrap_err();
        assert!(
            refused.starts_with(key) && refused.contains("carries user info"),
            "{refused}"
        );
        assert!(!refused.contains("s3cret"), "{refused}");
    }
}

/// The parameters of a sign-in, in their order, and those a caller adds after them.
#[test]
fn the_authorization_url_is_fixed() {
    let c = client(ISSUER);
    let mut d = endpoints("https://id.example");
    d.authorization_endpoint.push_str("?ui=dark");
    let (nonce, verifier) = derived(SECRET);
    let plain = "https://id.example/authorize?ui=dark&response_type=code\
         &client_id=attenuo-console\
         &redirect_uri=https%3A%2F%2Fconsole.example%2Fadmin%2Fui%2Fcallback\
         &scope=openid+email&state=st&nonce=m5NLix-efQTUecYg3yB9SEE9FSHQH8R4fKYcGfvX1co\
         &code_challenge=EepjtwT-WFU84UMrXw_63-bgSwyQkHj25PGz2AdmySM\
         &code_challenge_method=S256";
    let url = |more: &[(&str, &str)]| c.authorization_url(&d, "st", &nonce, &verifier, more);
    assert_eq!(url(&[]).as_deref(), Ok(plain));
    assert_eq!(
        url(&[("prompt", "login"), ("acr_values", "a b")]),
        Ok(format!("{plain}&prompt=login&acr_values=a+b"))
    );
}

/// The lines about a provider that fails keep their target and their text, and have neither the
/// code nor the client secret in them. The answer is `CodeRefused` when the token endpoint
/// refuses the code and `Unavailable` when nothing answers.
#[tokio::test]
async fn the_log_lines_keep_their_target_and_text() {
    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    // Refuses a code at `/a/token`, and gives no ID token anywhere else.
    let idp = attenuo_proxy::testing::spawn_router(Router::new().fallback(
        |uri: axum::http::Uri| async move {
            if uri.path() == "/a/token" {
                let error = json!({ "error": "invalid_grant" });
                (StatusCode::BAD_REQUEST, Json(error))
            } else {
                (StatusCode::OK, Json(json!({})))
            }
        },
    ))
    .await
    .unwrap();
    let c = client(&idp.url(""));
    let refused = attenuo_proxy::testing::refused_addr();
    let nobody = refused.url("");
    let gone = client(&nobody);
    let buf = Buf::default();
    let w = buf.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || w.clone())
        .with_ansi(false)
        .finish();
    // The test runtime has one thread.
    let guard = tracing::subscriber::set_default(sub);
    for path in ["/a", "/b"] {
        assert_eq!(
            c.redeem(&endpoints(&idp.url(path)), "the-code", "v").await,
            Err(ProviderFault::CodeRefused)
        );
    }
    assert_eq!(
        gone.redeem(&endpoints(&nobody), "the-code", "v").await,
        Err(ProviderFault::Unavailable)
    );
    assert_eq!(gone.discovery().await, Err(ProviderFault::Unavailable));
    drop(guard);
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("console sign-in"))
        .collect();
    assert_eq!(lines.len(), 4, "{text}");
    let warned = format!("issuer={nobody:?} detail=");
    for (line, (level, message, fields)) in lines.iter().zip([
        (
            "INFO",
            "the token endpoint refused the code",
            "status=400 Bad Request error=\"invalid_grant\"",
        ),
        ("INFO", "the token endpoint answered no id_token", ""),
        ("WARN", "the token endpoint failed", warned.as_str()),
        ("WARN", "the provider's discovery failed", warned.as_str()),
    ]) {
        let want =
            format!(" {level} attenuo_server::console_oidc: console sign-in: {message} {fields}");
        assert!(line.contains(want.trim_end()), "{line}");
    }
    assert!(!text.contains("the-code"), "{text}");
    assert!(!text.contains("not+a+secret") && !text.contains("not a secret"));
}
