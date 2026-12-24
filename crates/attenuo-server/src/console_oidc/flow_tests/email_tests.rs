//! Role mappings on `email` (`[[admin_ui.oidc.roles]]` with `claim = "email"`), end to end
//! against the test provider of the parent module: such a mapping gives its role only when
//! the ID token says the provider verified the address (`email_verified` `true`, or the string
//! `"true"`), on the sign-in and on every request after it; other mappings are not affected;
//! a mapping held back is logged once, without the address; `[admin_ui.oidc]
//! allow_unverified_email` lifts the rule.

use super::*;

/// The address the mapping names, built at run time.
fn address() -> String {
    format!("alice@{}", "example.com")
}

/// The parent's config with one more mapping, `email` = [`address`] gives `admin`, and
/// `allow_unverified_email` as given.
async fn start(allow_unverified_email: bool) -> H {
    H::start_with(|oidc| {
        oidc.roles.push(
            serde_json::from_value(json!({
                "claim": "email", "value": address(), "role": "admin",
            }))
            .unwrap(),
        );
        oidc.allow_unverified_email = allow_unverified_email;
    })
    .await
}

/// The ID token holds [`address`], `groups` (none when empty) and `email_verified` as given
/// (left out when `None`).
fn claims(h: &H, groups: &[&str], verified: Option<Value>) {
    let groups: Vec<String> = groups.iter().map(|g| (*g).to_owned()).collect();
    h.idp.claims(move |c| {
        c.insert("email".into(), json!(address()));
        c.insert("groups".into(), json!(groups));
        match &verified {
            Some(v) => {
                c.insert("email_verified".into(), v.clone());
            }
            None => {
                c.remove("email_verified");
            }
        }
    });
}

/// A sign-in's role, read back on a request after it (so from the claims kept with the
/// session), or the refusal's code.
async fn role(h: &H) -> Result<String, String> {
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    let r = h
        .callback(
            &[("code", &code), ("state", &s.state)],
            Some(&s.login_cookie),
        )
        .await;
    if r.status() != StatusCode::SEE_OTHER {
        let body: Value = r.json().await.unwrap();
        return Err(body["code"].as_str().unwrap().to_owned());
    }
    let session = cookie_value(&set_cookies(r.headers()), super::super::SESSION_COOKIE).unwrap();
    let (status, who) = h.whoami(&session).await;
    assert_eq!(status, StatusCode::OK, "{who}");
    Ok(who["role"].as_str().unwrap().to_owned())
}

/// A mapping on `email` gives its role for an address the provider verified: `true`, or the
/// string `"true"`. Any other value, or none, gives nothing, and a sign-in with no other
/// mapping is refused as before.
#[tokio::test]
async fn a_mapping_on_email_needs_a_verified_address() {
    let h = start(false).await;
    for verified in [json!(true), json!("true")] {
        claims(&h, &[], Some(verified.clone()));
        assert_eq!(role(&h).await.as_deref(), Ok("admin"), "{verified}");
    }
    for unverified in [
        Some(json!(false)),
        Some(json!("false")),
        Some(json!("True")),
        Some(json!("yes")),
        Some(json!(1)),
        Some(json!(null)),
        Some(json!([true])),
        None,
    ] {
        claims(&h, &[], unverified.clone());
        assert_eq!(
            role(&h).await,
            Err("console_login_no_role".to_owned()),
            "{unverified:?}"
        );
    }
}

/// Only the mapping on `email` is held back: the sign-in gets what the other mappings give.
#[tokio::test]
async fn only_the_mapping_on_email_is_held_back() {
    let h = start(false).await;
    claims(&h, &[VIEWERS], Some(json!(false)));
    assert_eq!(role(&h).await.as_deref(), Ok("viewer"));
    claims(&h, &[VIEWERS], None);
    assert_eq!(role(&h).await.as_deref(), Ok("viewer"));
    claims(&h, &[VIEWERS], Some(json!(true)));
    assert_eq!(role(&h).await.as_deref(), Ok("admin"));
    // A mapping on another claim needs no verified address.
    claims(&h, &[ADMINS], None);
    assert_eq!(role(&h).await.as_deref(), Ok("admin"));
}

/// `allow_unverified_email = true` lets the mapping match whatever the provider says.
#[tokio::test]
async fn allow_unverified_email_lifts_the_rule() {
    let h = start(true).await;
    for verified in [None, Some(json!(false)), Some(json!(true))] {
        claims(&h, &[], verified.clone());
        assert_eq!(role(&h).await.as_deref(), Ok("admin"), "{verified:?}");
    }
}

/// What the test logs while `f` runs, as text.
pub(super) async fn logged<F: std::future::Future>(f: F) -> (F::Output, String) {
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
    let buf = Buf::default();
    let w = buf.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || w.clone())
        .with_ansi(false)
        .finish();
    // A dispatcher that lives as long as the process keeps tracing's cached interest in these
    // events when another test drops its own.
    static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
    // The test runtime has one thread, which runs the server's tasks too.
    let guard = tracing::subscriber::set_default(sub);
    let out = f.await;
    drop(guard);
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

const HELD_BACK: &str = "a role mapping on `email` was not applied";

/// A mapping held back is logged once per sign-in, at warn, with the reason and without the
/// address, though every request after the sign-in works the role out again. A verified
/// address logs nothing.
#[tokio::test]
async fn a_held_back_mapping_is_logged_once_without_the_address() {
    let h = start(false).await;
    claims(&h, &[VIEWERS], Some(json!(false)));
    let (got, text) = logged(async {
        let s = h.start_login().await;
        let code = h.idp.authorize(&s.location);
        let r = h
            .callback(
                &[("code", &code), ("state", &s.state)],
                Some(&s.login_cookie),
            )
            .await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let session =
            cookie_value(&set_cookies(r.headers()), super::super::SESSION_COOKIE).unwrap();
        for _ in 0..3 {
            assert_eq!(h.whoami(&session).await.1["role"], "viewer");
        }
    })
    .await;
    let () = got;
    assert_eq!(text.matches(HELD_BACK).count(), 1, "{text}");
    let line = text.lines().find(|l| l.contains(HELD_BACK)).unwrap();
    assert!(line.contains("WARN"), "{line}");
    assert!(line.contains("email_verified"), "{line}");
    assert!(!text.contains(&address()), "{text}");
    assert!(!text.contains("example.com"), "{text}");

    claims(&h, &[VIEWERS], Some(json!(true)));
    let (got, text) = logged(role(&h)).await;
    assert_eq!(got.as_deref(), Ok("admin"));
    assert!(!text.contains(HELD_BACK), "{text}");
}
