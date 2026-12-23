//! The console on a store whose platform rows are sealed under a real key ring, with a fake key
//! service (`crate::encryption::store_tests`): sign-in, use, step-up and its undo, the end of an
//! account's sessions, a restart, and what an outage of the key service does to each. No config
//! reaches this: `[encryption]` is refused at start.

use attenuo_audit::seal::{SEALED_VALUE_V1, TAG_PREFIX};
use attenuo_kms::WrapErrorKind;

use super::*;
use crate::encryption::store_tests::Deployment;
use crate::error::ENCRYPTION_KEY_UNAVAILABLE;
use crate::operators::SsoOperator;

/// A server whose console sessions are sealed by the keys of `d`.
async fn sealed(d: &Deployment) -> H {
    let h = H::start_config(|_, _| d.seal_the_next_store()).await;
    assert!(crate::state::SHARE_FOR_TESTS.take().is_none());
    h
}

/// The text of `sql` in the server's database, read as another process would.
fn stored(h: &H, sql: &str) -> String {
    let db = rusqlite::Connection::open(h.dir.path().join("audit.sqlite")).unwrap();
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}

/// Every session's columns that name an account.
fn cells(h: &H) -> String {
    stored(
        h,
        "SELECT coalesce(group_concat(subject || display || claims), '') FROM console_sessions",
    )
}

fn sign_in_as(h: &H, sub: &'static str) {
    h.idp.claims(move |c| {
        c.insert("sub".into(), json!(sub));
    });
}

async fn assert_gone(h: &H, session: &str) {
    let (st, v) = h.whoami(session).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{v}");
    assert_eq!(v["code"], "console_session_invalid");
}

/// Sign-in, use, step-up, a restart, and the end of another's and of one's own sessions work
/// as on a store that is not encrypted, and no name, subject or group is stored.
#[tokio::test]
async fn the_console_works_on_a_sealed_store() {
    let d = Deployment::default();
    let h = sealed(&d).await;
    let alice = [h.sign_in().await, h.sign_in().await];
    sign_in_as(&h, "bob-0002");
    let bob = h.sign_in().await;
    let rows = cells(&h);
    assert_eq!(rows.matches(SEALED_VALUE_V1).count(), 6, "{rows}");
    assert_eq!(rows.matches(TAG_PREFIX).count(), 3, "{rows}");
    for clear in ["Alice Example", "alice-0001", "bob-0002", ADMINS] {
        assert!(!rows.contains(clear), "{clear} is stored: {rows}");
    }
    let subjects = "SELECT CAST(count(DISTINCT subject) AS TEXT) FROM console_sessions";
    assert_eq!(stored(&h, subjects), "2");
    let (st, who) = h.whoami(&alice[0]).await;
    assert_eq!(st, StatusCode::OK, "{who}");
    assert_eq!(who["name"], "Alice Example");
    assert_eq!(who["sso"]["sub"], "alice-0001");
    assert_eq!(who["role"], "admin");

    // The keys are read back from the store by the next process.
    d.seal_the_next_store();
    let h = h.restart().await;
    h.clock.advance(Duration::from_secs(301));
    let path = super::super::super::REVOKE_PATH;
    let (st, v) = h.post_with(&bob, path, r#"{"sub": "alice-0001"}"#).await;
    assert_step_up_required(st, &v, "auth_time_too_old", "a revocation");
    let before = h.auth_time(&bob).await;
    assert_eq!(h.step_up(&bob).await.status(), StatusCode::SEE_OTHER);
    assert_ne!(h.auth_time(&bob).await, before);
    // Another's sessions, all and only them.
    let (st, v) = h.post_with(&bob, path, r#"{"sub": "alice-0001"}"#).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["revoked"], 2, "{v}");
    for s in &alice {
        assert_gone(&h, s).await;
    }
    // One's own.
    let (st, v) = h.post_with(&bob, path, r#"{"sub": "bob-0002"}"#).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["revoked"], 1, "{v}");
    assert_gone(&h, &bob).await;
    assert_eq!(h.live().await, 0);
}

/// A step-up of another account's sign-in is refused by the opened subject, and one that maps
/// to no role ends the session.
#[tokio::test]
async fn a_step_up_on_a_sealed_store_compares_the_account() {
    let d = Deployment::default();
    let h = sealed(&d).await;
    let session = h.sign_in().await;
    let before = h.auth_time(&session).await;
    h.clock.advance(Duration::from_secs(301));
    sign_in_as(&h, "bob-0002");
    let (st, code) = refused_step_up(&h, &session).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(code, "console_step_up_subject_mismatch");
    assert_eq!(h.auth_time(&session).await, before);
    h.idp.claims(|c| {
        c.insert("groups".into(), json!(["staff"]));
    });
    let (st, code) = refused_step_up(&h, &session).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(code, "console_step_up_no_role");
    assert_gone(&h, &session).await;
}

/// A step-up whose record cannot be written is undone: the session has the time and the claims
/// from before it.
#[tokio::test]
async fn a_step_up_without_its_record_is_undone_on_a_sealed_store() {
    let d = Deployment::default();
    let h = sealed(&d).await;
    h.idp.claims(|c| {
        c.insert("groups".into(), json!([VIEWERS]));
    });
    let session = h.sign_in().await;
    let (_, before) = h.whoami(&session).await;
    assert_eq!(before["role"], "viewer");
    h.clock.advance(Duration::from_secs(301));
    h.idp.claims(|c| {
        c.insert("groups".into(), json!([ADMINS]));
    });
    let exec = |sql: &str| {
        let db = rusqlite::Connection::open(h.dir.path().join("audit.sqlite")).unwrap();
        db.execute_batch(sql).unwrap();
    };
    exec(
        "CREATE TRIGGER test_fault BEFORE INSERT ON audit \
         WHEN NEW.tool = 'admin.console.step_up' BEGIN SELECT RAISE(ABORT, 'a test fault'); END;",
    );
    let (_, code) = refused_step_up(&h, &session).await;
    assert_eq!(code, "admin_action_not_audited");
    exec("DROP TRIGGER test_fault;");
    let (st, after) = h.whoami(&session).await;
    assert_eq!(st, StatusCode::OK, "{after}");
    assert_eq!(after["role"], "viewer");
    assert_eq!(after["sso"], before["sso"]);
}

/// The answer while the keys cannot be used: for now, with no word of the cause.
fn assert_no_keys(st: StatusCode, v: &Value, what: &str) {
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{what}: {v}");
    assert_eq!(v["error"], "temporarily_unavailable", "{what}: {v}");
    assert_eq!(v["code"], ENCRYPTION_KEY_UNAVAILABLE, "{what}: {v}");
    assert!(
        v["detail"].as_str().unwrap().contains("retry later"),
        "{what}: {v}"
    );
    let text = v.to_string();
    for named in ["alice", "Alice", "ix", "dek"] {
        assert!(!text.contains(named), "{what} says {named}: {v}");
    }
}

/// With the key service gone and the keys out of the cache, a sign-in and a step-up are
/// refused and store nothing, a session is refused and not ended, and the end of an account's
/// sessions is an error that ends nothing. The admin token works all the while. Once the keys
/// are back so are the sessions, and they can be ended.
#[tokio::test]
async fn an_outage_of_the_key_service_refuses_the_console_sessions() {
    let d = Deployment::default();
    let h = sealed(&d).await;
    let session = h.sign_in().await;
    let before = h.auth_time(&session).await;
    let step_up = h.start_step_up(&session).await;
    let row = "SELECT claims || last_seen || auth_time FROM console_sessions";
    let kept = stored(&h, row);
    d.lose_the_keys(WrapErrorKind::Unavailable);

    let (st, v) = h.whoami(&session).await;
    assert_no_keys(st, &v, "a use of the session");
    let r = h
        .session_req(reqwest::Method::GET, "/admin/whoami", &session)
        .send()
        .await
        .unwrap();
    assert_eq!(r.headers()["retry-after"], "5");
    let started = h.start_login().await;
    for (what, s) in [("a sign-in", &started), ("a step-up", &step_up)] {
        let code = h.idp.authorize(&s.location);
        let (st, _, text) = h
            .refused(
                &[("code", &code), ("state", &s.state)],
                Some(&s.login_cookie),
            )
            .await;
        assert_no_keys(st, &serde_json::from_str(&text).unwrap(), what);
    }
    assert_eq!(h.live().await, 1);
    assert_eq!(stored(&h, row), kept);
    for tool in ["admin.console.login", "admin.console.step_up"] {
        let last = h.records_of(tool).pop().unwrap();
        assert_eq!(last.decision, attenuo_core::Decision::Deny, "{tool}");
        assert_eq!(last.reason, ENCRYPTION_KEY_UNAVAILABLE, "{tool}");
    }
    let revoke = || async {
        let r = client()
            .post(h.admin.url(super::super::super::REVOKE_PATH))
            .bearer_auth(ADMIN)
            .json(&json!({"sub": "alice-0001"}))
            .send()
            .await
            .unwrap();
        (r.status(), r.json::<Value>().await.unwrap())
    };
    let (st, v) = revoke().await;
    assert_no_keys(st, &v, "the end of the sessions");
    assert_eq!(h.live().await, 1);
    assert!(h.records_of("admin.console.sessions.revoke").is_empty());

    d.find_the_keys();
    assert_eq!(h.auth_time(&session).await, before);
    let (st, v) = revoke().await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["revoked"], 1, "{v}");
    assert_gone(&h, &session).await;
}

/// A key that was withdrawn is no outage: a use of a session is a 500 and leaves it, and a
/// step-up is a 500 that ends it, since the server cannot read what the session holds then.
#[tokio::test]
async fn a_step_up_with_a_withdrawn_key_ends_the_session() {
    let d = Deployment::default();
    let h = sealed(&d).await;
    let session = h.sign_in().await;
    let step_up = h.start_step_up(&session).await;
    d.lose_the_keys(WrapErrorKind::KeyDisabled);
    let (st, v) = h.whoami(&session).await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert_eq!(v["code"], "server_error", "{v}");
    assert_eq!(h.live().await, 1);
    let code = h.idp.authorize(&step_up.location);
    let (st, code, _) = h
        .refused(
            &[("code", &code), ("state", &step_up.state)],
            Some(&step_up.login_cookie),
        )
        .await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(code, "server_error");
    assert_eq!(h.live().await, 0);
    let last = h.records_of("admin.console.step_up").pop().unwrap();
    assert_eq!(last.decision, attenuo_core::Decision::Deny);
}

/// `POST /admin/ui/logout` with `session`, from `origin` and with the token `csrf`.
async fn logout(h: &H, session: &str, origin: &str, csrf: &str) -> (StatusCode, Value) {
    let r = h
        .session_req(reqwest::Method::POST, "/admin/ui/logout", session)
        .header("origin", origin)
        .header(super::super::super::CSRF_HEADER, csrf)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    let st = r.status();
    let cleared = cookie_value(
        &set_cookies(r.headers()),
        super::super::super::SESSION_COOKIE,
    );
    let gone = st == StatusCode::OK || st == StatusCode::UNAUTHORIZED;
    assert_eq!(cleared.as_deref(), gone.then_some(""), "{st}");
    (st, r.json().await.unwrap())
}

/// A logout needs no key: while the keys cannot be used, for now or at all, it ends the session
/// of its cookie, and only that one, under the same rules as ever, and answers as ever. Its
/// record names no account, since the session was not opened.
#[tokio::test]
async fn a_logout_ends_a_session_that_cannot_be_opened() {
    for fault in [WrapErrorKind::Unavailable, WrapErrorKind::KeyDisabled] {
        let d = Deployment::default();
        let h = sealed(&d).await;
        h.idp.knobs(|k| k.end_session = true);
        let (session, other) = (h.sign_in().await, h.sign_in().await);
        let (csrf, others) = (h.csrf(&session).await, h.csrf(&other).await);
        d.lose_the_keys(fault);

        for (origin, token, code) in [
            (
                "https://elsewhere.example",
                &csrf,
                "console_origin_mismatch",
            ),
            (h.origin.as_str(), &others, "console_csrf_mismatch"),
            (h.origin.as_str(), &String::new(), "console_csrf_mismatch"),
        ] {
            let (st, v) = logout(&h, &session, origin, token).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
            assert_eq!(v["code"], code, "{v}");
        }
        assert_ne!(h.whoami(&session).await.0, StatusCode::OK);
        assert_eq!(h.live().await, 2);
        assert!(h.records_of("admin.console.logout").is_empty());

        let (st, v) = logout(&h, &session, &h.origin, &csrf).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let end = v["end_session_url"].as_str().unwrap();
        assert!(end.starts_with(&format!("{}/logout?", h.idp.issuer)));
        assert_eq!(h.live().await, 1);
        let (st, v) = logout(&h, &session, &h.origin, &csrf).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{v}");
        assert_eq!(v["code"], "console_session_invalid", "{v}");
        let records = h.records_of("admin.console.logout");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].decision, attenuo_core::Decision::Allow);
        assert_eq!(
            records[0].originating_subject,
            "urn:attenuo:admin:oidc:unknown"
        );
        let none = json!({"issuer": null, "sub": null});
        let none = attenuo_core::ToolCall::new("attenuo", "admin.console.logout", none);
        assert_eq!(records[0].arguments_digest, none.arguments_digest());

        d.find_the_keys();
        assert_gone(&h, &session).await;
        assert_eq!(h.whoami(&other).await.0, StatusCode::OK);
        let (st, v) = logout(&h, &other, &h.origin, &others).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let who = h.records_of("admin.console.logout").pop().unwrap();
        let account = SsoOperator::digest(&h.idp.issuer, "alice-0001");
        assert_eq!(
            who.originating_subject,
            format!("urn:attenuo:admin:oidc:{account}")
        );
    }
}

/// When a step-up has no record and its undo cannot tell whether what it wrote still stands,
/// the session ends: it never keeps the raised role.
#[tokio::test]
async fn a_step_up_whose_undo_keeps_losing_ends_the_session() {
    let d = Deployment::default();
    let h = sealed(&d).await;
    h.idp.claims(|c| {
        c.insert("groups".into(), json!([VIEWERS]));
    });
    let session = h.sign_in().await;
    h.clock.advance(Duration::from_secs(301));
    h.idp.claims(|c| {
        c.insert("groups".into(), json!([ADMINS]));
    });
    // The record of the step-up fails. The statement of its undo, which alone sets an earlier
    // time, changes no row, as when the row was written again after each look.
    let db = rusqlite::Connection::open(h.dir.path().join("audit.sqlite")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER test_fault BEFORE INSERT ON audit \
         WHEN NEW.tool = 'admin.console.step_up' BEGIN SELECT RAISE(ABORT, 'a test fault'); END; \
         CREATE TRIGGER test_race BEFORE UPDATE ON console_sessions \
         WHEN NEW.auth_time < OLD.auth_time BEGIN SELECT RAISE(IGNORE); END;",
    )
    .unwrap();
    let (_, code) = refused_step_up(&h, &session).await;
    assert_eq!(code, "admin_action_not_audited");
    assert_gone(&h, &session).await;
    assert_eq!(h.live().await, 0);
}

/// A session whose stored text was changed is refused as a fault of the server, and is not
/// used in part.
#[tokio::test]
async fn a_changed_session_is_refused_by_the_console() {
    let d = Deployment::default();
    let h = sealed(&d).await;
    let alice = h.sign_in().await;
    sign_in_as(&h, "bob-0002");
    let bob = h.sign_in().await;
    let db = rusqlite::Connection::open(h.dir.path().join("audit.sqlite")).unwrap();
    // Both sessions get the claims of the one with the smaller id: one of them holds its own.
    db.execute_batch(
        "UPDATE console_sessions SET claims = \
         (SELECT claims FROM console_sessions ORDER BY id_sha256 LIMIT 1);",
    )
    .unwrap();
    let mut answers = Vec::new();
    for s in [&alice, &bob] {
        let (st, v) = h.whoami(s).await;
        if st != StatusCode::OK {
            assert_eq!(v["code"], "server_error", "{v}");
            assert!(!v.to_string().contains("console_sessions."), "{v}");
        }
        answers.push(st);
    }
    answers.sort();
    assert_eq!(answers, [StatusCode::OK, StatusCode::INTERNAL_SERVER_ERROR]);
    assert_eq!(h.live().await, 2, "a refused session is not ended");
}
