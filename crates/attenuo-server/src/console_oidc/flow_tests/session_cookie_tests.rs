//! The session cookie ([`super::super::sign_in_cookie`]), route by route: one that this server
//! did not make is refused without the store, and the store says what becomes of the others.

use super::lookup_tests::{answer, counted, waited, LOOKED_UP};
use super::*;
use crate::console_oidc::{SessionCookie, BROWSER_COOKIE, SESSION_COOKIE};

/// What the cookie `value` says, with this server's key.
fn said(h: &H, value: &str) -> SessionCookie {
    h.oidc.sign_ins.open_session(value).expect("made here")
}

/// With every turn and every place in the line taken, a cookie that this server did not make is
/// answered on each route as one of no session, so the store was not asked; it is cleared where
/// a session is, and counted.
#[tokio::test]
async fn a_cookie_of_another_make_is_refused_without_the_store() {
    let h = tenant_views_tests::start("alpha-op-of-the-made-up-tests").await;
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    let query = [("code", code.as_str()), ("state", s.state.as_str())];
    let r = h.callback(&query, Some(&s.login_cookie)).await;
    let set = set_cookies(r.headers());
    let session = cookie_value(&set, SESSION_COOKIE).unwrap();
    let browser = cookie_value(&set, BROWSER_COOKIE).unwrap();
    assert_eq!(h.whoami(&session).await.0, StatusCode::OK);

    let random = || super::super::b64(&super::super::random32());
    let signed = URL_SAFE_NO_PAD.decode(&session[3..]).unwrap();
    let mut foreign = vec![
        // As before this form: the id alone.
        super::super::b64(&session_id(&session)),
        random(),
        // The right form, and no signature of this server.
        format!(
            "v1.{}",
            super::super::b64(&[&signed[..57], &super::super::random32()].concat())
        ),
        s.login_cookie.clone(),
        browser,
        "x".into(),
        String::new(),
        "A".repeat(4_000),
    ];
    // A change of the id, the end, the account, the mark and the signature.
    for at in [0, 31, 32, 39, 40, 55, 56, 57, 88] {
        let mut changed = signed.clone();
        changed[at] ^= 1;
        foreign.push(format!("v1.{}", super::super::b64(&changed)));
    }

    let taken = h.oidc.sessions().lookups().take_all(true);
    let none = h.made_cookie(super::super::random32());
    for (method, path) in LOOKED_UP {
        let (status, _, _) = answer(&h, method, path, &none).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: a look-up");
    }
    let mut asked = 0;
    for (method, path) in LOOKED_UP {
        for cookie in &foreign {
            let (status, headers, body) = answer(&h, method, path, cookie).await;
            asked += 1;
            if path.starts_with("/t/") {
                assert_eq!(status, StatusCode::NOT_FOUND, "{path} {cookie}: {body}");
                assert_eq!(body["code"], "tenant_unknown", "{path} {cookie}");
            } else {
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{path} {cookie}: {body}");
                assert_eq!(body["code"], "console_session_invalid", "{path} {cookie}");
                let clear = format!("set-cookie: {SESSION_COOKIE}=; ");
                assert!(headers.contains(&clear), "{path} {cookie}: {headers}");
            }
            assert_eq!(counted(&h, "foreign"), asked, "{path} {cookie}");
        }
    }
    assert_eq!(counted(&h, "overloaded"), LOOKED_UP.len() as u64);
    assert_eq!(counted(&h, "none"), 0);
    drop(taken);

    // And it is no cookie of another kind.
    let code = h.idp.authorize(&h.start_login().await.location);
    let query = [("code", code.as_str()), ("state", s.state.as_str())];
    let r = h.callback(&query, Some(&session)).await;
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["code"], "console_login_state_invalid", "{v}");
    assert!(h.oidc.sign_ins.known(&session).is_none());
    assert_eq!(h.whoami(&session).await.0, StatusCode::OK);
}

/// A cookie whose mark says the other kind of account waits with that kind, and gets the answers
/// of the one with the right mark.
#[tokio::test]
async fn the_mark_says_only_with_whom_a_look_up_waits() {
    let h = tenant_views_tests::start("alpha-op-of-the-mark-tests").await;
    for (claim, value, of_tenant) in [("groups", "staff", false), ("team", "alpha-ops", true)] {
        h.idp.claims(move |c| {
            c.retain(|k, _| k != "groups" && k != "team");
            c.insert(claim.into(), json!([value]));
        });
        let session = h.sign_in().await;
        let made = said(&h, &session);
        assert_eq!(made.waits_with_tenants, of_tenant);
        let other = h.oidc.sign_ins.session(&SessionCookie {
            waits_with_tenants: !of_tenant,
            ..made
        });
        for path in ["/admin/whoami", "/admin/audit", "/t/alpha/admin/audit"] {
            let mut answers = Vec::new();
            for (cookie, with_tenants) in [(&session, of_tenant), (&other, !of_tenant)] {
                let mut waits = (0, 0);
                let see = || waits = h.oidc.sessions().lookups().waiting_by_group();
                answers.push(waited(&h, ("GET", path), cookie, see).await);
                let expected = if with_tenants { (1, 0) } else { (0, 1) };
                assert_eq!(waits, expected, "{claim} {path}");
            }
            assert_eq!(answers[0], answers[1], "{claim} {path}");
        }
    }
}

/// The time in the cookie only refuses early; the store has the answer. After it has passed the
/// store is not asked. Before, a session that the store has ended has ended, whatever the cookie
/// says, and one that it holds lives on, also when `session_max_hours` was lowered since.
#[tokio::test]
async fn the_store_says_whether_a_session_lives() {
    let mut h = H::start_with(|oidc| {
        (oidc.session_max_hours, oidc.session_idle_minutes) = (3, 60);
    })
    .await;
    let session = h.sign_in().await;
    let stands = h.sign_in().await;
    let made = said(&h, &session);
    let hours = made.ends_at - h.state.now().unix_timestamp();
    assert!((3 * 3600 - 5..=3 * 3600).contains(&hours), "{hours}");

    // The same session in a cookie that says another end.
    let until = |h: &H, ends_at: i64| h.oidc.sign_ins.session(&SessionCookie { ends_at, ..made });
    let late = until(&h, made.ends_at + 360_000);
    let over = until(&h, h.state.now().unix_timestamp());
    assert_eq!(h.whoami(&late).await.0, StatusCode::OK);
    let taken = h.oidc.sessions().lookups().take_all(true);
    assert_eq!(h.whoami(&over).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!((counted(&h, "none"), counted(&h, "foreign")), (1, 0));
    drop(taken);

    // Lowered to one hour: the session keeps the end it was made with.
    h.cfg.admin_ui.oidc.as_mut().unwrap().session_max_hours = 1;
    let h = h.restart().await;
    for _ in 0..3 {
        h.clock.advance(Duration::from_secs(50 * 60));
        for cookie in [&session, &late, &stands] {
            assert_eq!(h.whoami(cookie).await.0, StatusCode::OK);
        }
    }
    let fresh = said(&h, &h.sign_in().await).ends_at - h.state.now().unix_timestamp();
    assert!((3600 - 5..=3600).contains(&fresh), "{fresh}");

    // Ended before its time: signed out, and then past the end that the store has.
    h.oidc
        .sessions()
        .delete(super::super::sha256(&session_id(&stands)))
        .await
        .unwrap();
    assert_eq!(h.whoami(&stands).await.0, StatusCode::UNAUTHORIZED);
    h.clock.advance(Duration::from_secs(31 * 60));
    let none = counted(&h, "none");
    assert_eq!(h.whoami(&late).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(h.whoami(&session).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(counted(&h, "none"), none + 2);
}

/// The cookie names its account: with the id of a live session of another one it is of no
/// session, for a use and under the prefix of a tenant, and the session goes on.
#[tokio::test]
async fn the_account_in_the_cookie_must_be_the_one_of_the_session() {
    let h = tenant_views_tests::start("alpha-op-of-the-account-tests").await;
    h.idp.claims(|c| {
        c.insert("team".into(), json!(["alpha-ops"]));
    });
    let session = h.sign_in().await;
    let whoami = "/t/alpha/admin/whoami";
    assert_eq!(
        answer(&h, "GET", whoami, &session).await.0,
        StatusCode::OK,
        "it reaches the tenant"
    );
    let cookies = &h.oidc.sign_ins;
    let mine = said(&h, &session);
    assert_eq!(
        mine.account,
        cookies.session_account(&h.idp.issuer, "alice-0001")
    );
    for (issuer, subject) in [
        (h.idp.issuer.as_str(), "bob"),
        ("https://other.example", "alice-0001"),
    ] {
        let account = cookies.session_account(issuer, subject);
        let other = cookies.session(&SessionCookie { account, ..mine });
        let none = counted(&h, "none");
        assert_eq!(h.whoami(&other).await.0, StatusCode::UNAUTHORIZED);
        let (status, _, body) = answer(&h, "GET", whoami, &other).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(counted(&h, "none"), none + 2);
    }
    assert_eq!(h.whoami(&session).await.0, StatusCode::OK);
}

/// Two servers on one store take each other's session cookies when they have the same issuer
/// key. With another key at the start, as after the key file was replaced, the browser has to
/// sign in again, and the session is still there for a server with the key it was made under.
#[tokio::test]
async fn servers_with_one_issuer_key_take_each_others_sessions() {
    let mut h = H::start().await;
    let session = h.sign_in().await;
    let dir = h.dir.path().to_owned();
    for (name, ours) in [
        ("issuer.pem", true),
        ("another.pem", false),
        ("issuer.pem", true),
    ] {
        h.cfg.issuer.private_key_pem_path = Some(dir.join(name));
        h = h.restart().await;
        let (status, body) = h.whoami(&session).await;
        let (expected, foreign) = match ours {
            true => (StatusCode::OK, 0),
            false => (StatusCode::UNAUTHORIZED, 1),
        };
        assert_eq!(status, expected, "{name}: {body}");
        assert_eq!(counted(&h, "foreign"), foreign, "{name}");
        assert_eq!(h.live().await, 1, "{name}");
    }
}

/// The tag that the log gives an account with many look-ups waiting is the one in the line of its
/// sign-in, beside the issuer and the subject. The look-ups of a cookie wait as its account's.
#[tokio::test]
async fn the_log_joins_the_tag_of_an_account_with_its_sign_in() {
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
    static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
    let buf = Buf::default();
    let w = buf.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || w.clone())
        .with_ansi(false)
        .finish();
    // The server of the test runs on this thread.
    let _here = tracing::subscriber::set_default(sub);
    let h = H::start().await;
    let session = h.sign_in().await;
    let tag = hex::encode(said(&h, &session).account);
    let lines = |what: &str| {
        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let found = text.lines().filter(|l| l.contains(what));
        found.map(str::to_owned).collect::<Vec<_>>()
    };
    let signed_in = lines("console sign-in account=");
    assert_eq!(signed_in.len(), 1, "{signed_in:?}");
    for part in [
        &format!("session_account={tag}"),
        &h.idp.issuer,
        "alice-0001",
    ] {
        assert!(signed_in[0].contains(part), "{part}: {signed_in:?}");
    }
    let lookups = h.oidc.sessions().lookups();
    let taken = lookups.take_all(false);
    let many = super::super::lookups::MANY_WAITING + 2;
    let asked = (0..many).map(|_| h.whoami(&session));
    let (answers, ()) = tokio::join!(futures_util::future::join_all(asked), async {
        while lookups.free().1 > super::super::lookups::WAITING - many {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        drop(taken);
    });
    assert!(answers.iter().all(|a| a.0 == StatusCode::OK));
    let warned = lines("many requests of one console account are waiting");
    assert_eq!(warned.len(), 1, "{warned:?}");
    assert!(warned[0].contains(" WARN ") && warned[0].contains(&tag));
}

/// One function reads the session cookie: outside the tests its name is used to set it, to clear
/// it and there, and written out once.
#[test]
fn one_function_reads_the_session_cookie() {
    fn sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap();
            if path.is_dir() && !name.ends_with("_tests") {
                sources(&path, out);
            } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    for dir in ["attenuo-server", "attenuo-proxy", "attenuo-cli"] {
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent();
        sources(&crates.unwrap().join(dir).join("src"), &mut files);
    }
    let lines_with = |names: &[&str]| {
        let mut used = Vec::new();
        for file in &files {
            for line in std::fs::read_to_string(file).unwrap().lines() {
                let line = line.trim();
                if names.iter().any(|n| line.contains(n)) && !line.starts_with("//") {
                    let name = file.file_name().unwrap().to_str().unwrap();
                    used.push(format!("{name}: {line}"));
                }
            }
        }
        used
    };
    assert_eq!(
        lines_with(&["SESSION_COOKIE", "attenuo-session"]),
        [
            "mod.rs: pub const SESSION_COOKIE: &str = \"__Host-attenuo-session\";",
            "mod.rs: set_cookie(SESSION_COOKIE, value, \"Strict\")",
            "mod.rs: clear_cookie(SESSION_COOKIE, \"Strict\")",
            "mod.rs: match cookie(headers, SESSION_COOKIE) {",
        ]
    );
    // The mark says in whose turns a look-up waits and decides nothing else: outside of the
    // cookie's own file one line sets it, and the turns take it from `asks`.
    let marks = lines_with(&["waits_with_tenants"]);
    assert_eq!(
        marks
            .iter()
            .filter(|l| !l.starts_with("sign_in_cookie.rs"))
            .collect::<Vec<_>>(),
        ["mod.rs: waits_with_tenants: tenant_only,"]
    );
    let mut asked = lines_with(&["sent.asks()", "asks.of_tenants", "self.waits_with_tenants"]);
    asked.sort();
    assert_eq!(
        asked,
        [
            "lookups.rs: let group = if asks.of_tenants {",
            "mod.rs: .touch(sha256(&sent.id), sent.asks(), now)",
            "mod.rs: LookUp::Peek => oidc.sessions.peek(sha256(&sent.id), sent.asks(), now).await,",
            "sign_in_cookie.rs: of_tenants: self.waits_with_tenants,",
        ]
    );
}
