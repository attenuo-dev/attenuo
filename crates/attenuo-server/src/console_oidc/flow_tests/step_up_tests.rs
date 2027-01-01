//! Step-up and session revocation (multi-tenancy plan PR 15), end to end against the test
//! provider of the parent module: every step-up route refused with an old sign-in and allowed
//! after a step-up; `auth_time` read, never `iat`; a provider that sends no `auth_time` fails
//! closed; `step_up_acr`; a step-up cannot attach to another account's session, nor to another
//! session of the same account, and cannot be replayed; a step-up takes the role of its own ID
//! token (none ends the session); a store fault in a step-up is audited; revocation ends every
//! session of an account and only those, also when another handle on the store revokes them,
//! and cancels the sign-ins in progress, so a callback held back from before it makes no
//! session; the step-up list is complete; the bounds the gate and the callback read.

use super::*;

mod order_tests;
mod sealed_tests;

/// The step-up routes the console listener mounts (with `allow_write`), with a body each.
/// The handlers' own answers do not matter here, only whether the step-up rule let them run.
const ON_THE_CONSOLE: &[(&str, &str)] = &[
    ("/admin/policies/reload", "{}"),
    ("/admin/operators/reload", "{}"),
    ("/admin/agents/reload", "{}"),
    ("/admin/keys/reload", "{}"),
    ("/admin/tls/reload", "{}"),
    (
        "/admin/budgets/refund",
        r#"{"decision_id": "00000000-0000-0000-0000-000000000000", "reason": "test"}"#,
    ),
    (
        "/admin/leases/revoke",
        r#"{"user": {"issuer": "https://idp.example", "subject": "nobody"}}"#,
    ),
    (super::super::REVOKE_PATH, r#"{"sub": "nobody-0001"}"#),
];

impl H {
    /// `POST path` with `session`, its CSRF token, the console's `Origin` and a JSON body.
    async fn post_with(&self, session: &str, path: &str, body: &str) -> (StatusCode, Value) {
        let csrf = self.csrf(session).await;
        let r = self
            .session_req(reqwest::Method::POST, path, session)
            .header("origin", &self.origin)
            .header(super::super::CSRF_HEADER, csrf)
            .header("content-type", "application/json")
            .body(body.to_owned())
            .send()
            .await
            .unwrap();
        let status = r.status();
        (status, r.json().await.unwrap_or(Value::Null))
    }

    /// Start a step-up of `session`: the provider URL and the login cookie it set.
    pub(super) async fn start_step_up(&self, session: &str) -> Started {
        let csrf = self.csrf(session).await;
        let r = self
            .session_req(reqwest::Method::POST, super::super::STEP_UP_PATH, session)
            .header("origin", &self.origin)
            .header(super::super::CSRF_HEADER, csrf)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let set = set_cookies(r.headers());
        assert_cookie_flags(&set);
        let v: Value = r.json().await.unwrap();
        let location = v["authorization_url"].as_str().unwrap().to_owned();
        let state = reqwest::Url::parse(&location)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "state")
            .unwrap()
            .1
            .into_owned();
        Started {
            location,
            state,
            login_cookie: cookie_value(&set, super::super::LOGIN_COOKIE).unwrap(),
            set_cookies: set,
        }
    }

    /// A whole step-up of `session`: the callback's answer.
    async fn step_up(&self, session: &str) -> reqwest::Response {
        let s = self.start_step_up(session).await;
        let code = self.idp.authorize(&s.location);
        self.callback(
            &[("code", &code), ("state", &s.state)],
            Some(&s.login_cookie),
        )
        .await
    }

    /// `auth_time` of `session`, as `whoami` answers it.
    async fn auth_time(&self, session: &str) -> Value {
        let (st, who) = self.whoami(session).await;
        assert_eq!(st, StatusCode::OK, "{who}");
        who["sso"]["auth_time"].clone()
    }

    fn now(&self) -> i64 {
        self.state.now().unix_timestamp()
    }

    fn records_of(&self, tool: &str) -> Vec<attenuo_core::DecisionRecord> {
        self.records()
            .into_iter()
            .filter(|r| r.tool == tool)
            .collect()
    }
}

/// A refused callback's status and code, after a step-up whose provider answer is what the
/// test set: a refusal never sets a session cookie.
async fn refused_step_up(h: &H, session: &str) -> (StatusCode, String) {
    let r = h.step_up(session).await;
    let status = r.status();
    let cookies = set_cookies(r.headers());
    assert!(
        cookie_value(&cookies, super::super::SESSION_COOKIE).is_none(),
        "{cookies:?}"
    );
    let v: Value = r.json().await.unwrap();
    (status, v["code"].as_str().unwrap().to_owned())
}

fn assert_step_up_required(st: StatusCode, v: &Value, reason: &str, what: &str) {
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{what}: {v}");
    assert_eq!(v["code"], "step_up_required", "{what}: {v}");
    assert_eq!(v["step_up"]["start"], "/admin/ui/step-up", "{v}");
    assert_eq!(v["step_up"]["method"], "POST", "{v}");
    assert_eq!(v["step_up"]["max_age_seconds"], 300, "{v}");
    assert_eq!(v["step_up"]["reason"], reason, "{what}: {v}");
}

fn assert_ran(st: StatusCode, v: &Value, what: &str) {
    assert_ne!(st, StatusCode::UNAUTHORIZED, "{what}: {v}");
    assert_ne!(v["code"], "step_up_required", "{what}: {v}");
    assert_ne!(v["code"], "admin_role_insufficient", "{what}: {v}");
}

/// Plan test 1: every step-up route the console mounts is refused with `401
/// step_up_required` once the sign-in is older than `step_up_max_age_seconds`, and runs after
/// a step-up, which asks the provider for a new sign-in (`prompt=login`, `max_age=0`), raises
/// the session's `auth_time`, makes no new session and is audited. The routes off the list,
/// the selector dry run and an admin bearer are not affected.
#[tokio::test]
async fn each_step_up_route_needs_a_recent_sign_in_and_runs_after_a_step_up() {
    let h = H::start().await;
    let session = h.sign_in().await;
    // Fresh: the sign-in itself is recent enough (`auth_time` five seconds ago).
    let (st, v) = h.post_with(&session, "/admin/policies/reload", "{}").await;
    assert_ran(st, &v, "a fresh sign-in");
    // Older than 300 seconds: refused, with what the page needs.
    h.clock.advance(Duration::from_secs(301));
    for (path, body) in ON_THE_CONSOLE {
        let (st, v) = h.post_with(&session, path, body).await;
        assert_step_up_required(st, &v, "auth_time_too_old", path);
    }
    // Not on the list: the dry run of a selector revocation, one lease, reads.
    let (st, v) = h
        .post_with(
            &session,
            "/admin/leases/revoke?preview=true",
            r#"{"user": {"issuer": "https://idp.example", "subject": "nobody"}}"#,
        )
        .await;
    assert_ran(st, &v, "the dry run");
    let lease = h.mint_lease().await;
    let (st, v) = h
        .post_with(&session, &format!("/admin/leases/{lease}/revoke"), "{}")
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    // A bearer on the console is not a session: no step-up.
    let r = client()
        .post(h.url("/admin/policies/reload"))
        .bearer_auth(ADMIN)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    let st = r.status();
    let v: Value = r.json().await.unwrap();
    assert_ran(st, &v, "an admin bearer");

    // The step-up: a new sign-in at the provider for this session.
    let before = h.auth_time(&session).await;
    let live = h.live().await;
    let earliest = h.now();
    let s = h.start_step_up(&session).await;
    let q: HashMap<String, String> = reqwest::Url::parse(&s.location)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect();
    assert_eq!(q["prompt"], "login");
    assert_eq!(q["max_age"], "0");
    assert!(!q.contains_key("acr_values"), "{q:?}");
    assert_eq!(q["client_id"], CLIENT_ID);
    assert_eq!(q["code_challenge_method"], "S256");
    let code = h.idp.authorize(&s.location);
    let r = h
        .callback(
            &[("code", &code), ("state", &s.state)],
            Some(&s.login_cookie),
        )
        .await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(r.headers()["location"], "/admin/ui/?step_up=done");
    let cookies = set_cookies(r.headers());
    assert_eq!(
        cookie_value(&cookies, super::super::SESSION_COOKIE),
        None,
        "a step-up set a session cookie"
    );
    assert_eq!(
        cookie_value(&cookies, super::super::LOGIN_COOKIE).as_deref(),
        Some("")
    );
    assert_eq!(h.live().await, live, "a step-up made a session");
    // The provider stamps `auth_time` with its own read of the clock, which may be a second
    // before this one: the new value lies between the start of the step-up and now.
    let after = h.auth_time(&session).await.as_i64().unwrap();
    assert!(
        (earliest..=h.now()).contains(&after),
        "after: {after}, before: {before}"
    );
    for (path, body) in ON_THE_CONSOLE {
        let (st, v) = h.post_with(&session, path, body).await;
        assert_ran(st, &v, path);
    }
    let up = h.records_of("admin.console.step_up");
    assert_eq!(up.len(), 1);
    assert_eq!(up[0].decision, attenuo_core::Decision::Allow);
    // And again once that step-up is older than the bound.
    h.clock.advance(Duration::from_secs(301));
    let (st, v) = h.post_with(&session, "/admin/keys/reload", "{}").await;
    assert_step_up_required(st, &v, "auth_time_too_old", "after the bound");
}

/// Plan mutation "read `iat` instead of `auth_time`": a provider whose `iat` is now but whose
/// `auth_time` is an hour old (a token refreshed from an old sign-in) gives a session that may
/// not use a step-up route, and a step-up answered with such a token is refused.
#[tokio::test]
async fn the_step_up_reads_auth_time_never_iat() {
    let h = H::start().await;
    h.idp.claims(|c| {
        let iat = c["iat"].as_i64().unwrap();
        c.insert("auth_time".into(), json!(iat - 3600));
    });
    let session = h.sign_in().await;
    let (st, v) = h.post_with(&session, "/admin/operators/reload", "{}").await;
    assert_step_up_required(
        st,
        &v,
        "auth_time_too_old",
        "an old auth_time and a new iat",
    );
    let before = h.auth_time(&session).await;
    let (st, code) = refused_step_up(&h, &session).await;
    assert_eq!(
        (st, code.as_str()),
        (StatusCode::BAD_REQUEST, "console_step_up_not_fresh")
    );
    assert_eq!(
        h.auth_time(&session).await,
        before,
        "the session was raised"
    );
    let denied = h.records_of("admin.console.step_up");
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].decision, attenuo_core::Decision::Deny);
    assert_eq!(denied[0].reason, "console_step_up_not_fresh");
    // An `auth_time` ahead of the server's clock by more than a minute is refused too. Two
    // minutes, not 61 seconds: the server reads its clock after the provider stamped `iat`,
    // so a second that ticks over in between would put `iat + 61` inside the allowed minute.
    h.idp.claims(|c| {
        let iat = c["iat"].as_i64().unwrap();
        c.insert("auth_time".into(), json!(iat + 120));
    });
    let (st, code) = refused_step_up(&h, &session).await;
    assert_eq!(
        (st, code.as_str()),
        (StatusCode::BAD_REQUEST, "console_step_up_not_fresh")
    );
}

/// An `auth_time` that is present and not a number gives no session, and raises none: the sign-in
/// and the step-up are refused, audited, and the token's `iat` is not read in its place.
#[tokio::test]
async fn an_auth_time_that_is_not_a_number_is_refused() {
    let h = H::start().await;
    let session = h.sign_in().await;
    let before = h.auth_time(&session).await;
    let bad = crate::idp::not_numeric_dates();
    for v in &bad {
        let auth_time = v.clone();
        h.idp.claims(move |c| {
            c.insert("auth_time".into(), auth_time.clone());
        });
        let (st, code, text) = h.sign_in_refused().await;
        assert_eq!(
            (st, code.as_str()),
            (StatusCode::BAD_REQUEST, "console_login_id_token_invalid"),
            "{v}"
        );
        assert!(text.contains("auth_time_invalid"), "{v}: {text}");
        assert_eq!(h.live().await, 1, "{v}");
        let (st, code) = refused_step_up(&h, &session).await;
        assert_eq!(
            (st, code.as_str()),
            (StatusCode::BAD_REQUEST, "console_step_up_auth_time_missing"),
            "{v}"
        );
        assert_eq!(h.auth_time(&session).await, before, "{v}");
    }
    for (tool, reason) in [
        ("admin.console.login", "console_login_id_token_invalid"),
        ("admin.console.step_up", "console_step_up_auth_time_missing"),
    ] {
        let denied: Vec<_> = h
            .records_of(tool)
            .into_iter()
            .filter(|r| r.decision == attenuo_core::Decision::Deny)
            .collect();
        assert_eq!(denied.len(), bad.len(), "{tool}");
        assert!(denied.iter().all(|r| r.reason == reason), "{tool}");
    }
}

/// A provider that sends no `auth_time` cannot do step-up: the step-up routes are refused to
/// its sessions (fail closed), the step-up itself is refused, and an admin bearer still works.
#[tokio::test]
async fn a_provider_without_auth_time_fails_closed() {
    let h = H::start().await;
    h.idp.claims(|c| {
        c.remove("auth_time");
    });
    let session = h.sign_in().await;
    assert_eq!(h.auth_time(&session).await, Value::Null);
    // Even straight after the sign-in.
    for (path, body) in ON_THE_CONSOLE {
        let (st, v) = h.post_with(&session, path, body).await;
        assert_step_up_required(st, &v, "auth_time_missing", path);
    }
    let (st, code) = refused_step_up(&h, &session).await;
    assert_eq!(
        (st, code.as_str()),
        (StatusCode::BAD_REQUEST, "console_step_up_auth_time_missing")
    );
    let (st, v) = h.post_with(&session, "/admin/policies/reload", "{}").await;
    assert_step_up_required(st, &v, "auth_time_missing", "after the refused step-up");
    let r = client()
        .post(h.url("/admin/policies/reload"))
        .bearer_auth(ADMIN)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    let st = r.status();
    let v: Value = r.json().await.unwrap();
    assert_ran(st, &v, "an admin bearer");
}

/// With `step_up_acr`, a step-up route needs the session's `acr` to be that value: a fresh
/// sign-in with another `acr` is refused, the step-up asks for it (`acr_values`), and a
/// step-up answered with another `acr` is refused and changes nothing.
#[tokio::test]
async fn step_up_acr_is_asked_for_and_checked() {
    const PHR: &str = "urn:test:phr";
    let h = H::start_with(|o| o.step_up_acr = Some(PHR.into())).await;
    let session = h.sign_in().await;
    let (st, v) = h.post_with(&session, "/admin/agents/reload", "{}").await;
    assert_step_up_required(st, &v, "acr_mismatch", "a fresh sign-in with another acr");
    assert_eq!(v["step_up"]["acr"], PHR);
    let s = h.start_step_up(&session).await;
    let q: HashMap<String, String> = reqwest::Url::parse(&s.location)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect();
    assert_eq!(q["acr_values"], PHR);
    // The provider answers its default `acr`, not the one asked for.
    let before = h.whoami(&session).await.1["sso"].clone();
    let (st, code) = refused_step_up(&h, &session).await;
    assert_eq!(
        (st, code.as_str()),
        (StatusCode::FORBIDDEN, "console_step_up_acr_mismatch")
    );
    assert_eq!(
        h.whoami(&session).await.1["sso"],
        before,
        "the session changed"
    );
    // Now with the `acr` asked for.
    h.idp.claims(|c| {
        c.insert("acr".into(), json!(PHR));
    });
    let r = h.step_up(&session).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(h.whoami(&session).await.1["sso"]["acr"], PHR);
    let (st, v) = h.post_with(&session, "/admin/agents/reload", "{}").await;
    assert_ran(st, &v, "after the step-up with the acr");
}

/// Plan test 4: a step-up callback cannot attach to another account's session. Started from
/// Bob's session, a sign-in of Alice at the provider is refused (audited), and neither
/// session is raised. And the session a step-up raises is fixed at its start: a login cookie
/// changed in the browser to name another session (here Alice's second one, so the account
/// check alone would not catch it) does not complete.
#[tokio::test]
async fn a_step_up_cannot_attach_to_another_session() {
    let h = H::start().await;
    let alice = h.sign_in().await;
    let alice_two = h.sign_in().await;
    h.idp.claims(|c| {
        c.insert("sub".into(), json!("bob-0002"));
        c.insert("name".into(), json!("Bob Example"));
    });
    let bob = h.sign_in().await;
    h.clock.advance(Duration::from_secs(301));
    let (a0, b0) = (h.auth_time(&alice).await, h.auth_time(&bob).await);
    // Alice's second session has its own sign-in time: the clock runs on between the two
    // sign-ins, and may cross a second.
    let a2 = h.auth_time(&alice_two).await;

    // Bob's browser starts a step-up; the provider signs in Alice.
    h.idp.knobs(|k| k.claims = None);
    let (st, code) = refused_step_up(&h, &bob).await;
    assert_eq!(
        (st, code.as_str()),
        (StatusCode::FORBIDDEN, "console_step_up_subject_mismatch")
    );
    assert_eq!(h.auth_time(&bob).await, b0, "Bob's session was raised");
    assert_eq!(h.auth_time(&alice).await, a0, "Alice's session was raised");
    let (st, v) = h.post_with(&bob, "/admin/keys/reload", "{}").await;
    assert_step_up_required(st, &v, "auth_time_too_old", "Bob after the refused step-up");
    let denied = h.records_of("admin.console.step_up");
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].decision, attenuo_core::Decision::Deny);
    assert_eq!(denied[0].reason, "console_step_up_subject_mismatch");

    // Alice starts a step-up of her first session; the cookie names that one, and with the part
    // that names it from a step-up of her second it does not open.
    let s = h.start_step_up(&alice).await;
    let digest = |session: &str| -> [u8; 32] {
        Sha256::digest(URL_SAFE_NO_PAD.decode(session).unwrap()).into()
    };
    let named = |cookie: &str| {
        h.oidc
            .sign_ins
            .open(cookie)
            .map(|(start, _)| start.step_up.map(|of| of.session))
    };
    assert_eq!(named(&s.login_cookie), Some(Some(digest(&alice))));
    let other = h.start_step_up(&alice_two).await;
    assert_eq!(named(&other.login_cookie), Some(Some(digest(&alice_two))));
    // The random bytes are the first 32, and 43 characters.
    let (ours, theirs) = (&s.login_cookie[..3 + 43], &other.login_cookie[3 + 43..]);
    let swapped = format!("{ours}{theirs}");
    let code = h.idp.authorize(&s.location);
    let (st, code, _) = h
        .refused(&[("code", &code), ("state", &s.state)], Some(&swapped))
        .await;
    assert_eq!(
        (st, code.as_str()),
        (StatusCode::BAD_REQUEST, "console_login_state_invalid")
    );
    assert_eq!(
        h.auth_time(&alice_two).await,
        a2,
        "the other session was raised"
    );
    assert_eq!(h.auth_time(&alice).await, a0);
    // A step-up of a session that ended in the meantime makes nothing.
    let s = h.start_step_up(&alice).await;
    let csrf = h.csrf(&alice).await;
    let r = h
        .session_req(reqwest::Method::POST, "/admin/ui/logout", &alice)
        .header("origin", &h.origin)
        .header(super::super::CSRF_HEADER, csrf)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let live = h.live().await;
    let code = h.idp.authorize(&s.location);
    let (st, code, _) = h
        .refused(
            &[("code", &code), ("state", &s.state)],
            Some(&s.login_cookie),
        )
        .await;
    assert_eq!(
        (st, code.as_str()),
        (StatusCode::UNAUTHORIZED, "console_session_invalid")
    );
    assert_eq!(
        h.live().await,
        live,
        "a step-up of an ended session made one"
    );
}

/// A session made with another client id than the configured one ends at the start of a step-up.
#[tokio::test]
async fn a_session_of_another_client_id_starts_no_step_up() {
    let h = H::start().await;
    let session = h.sign_in().await;
    let csrf = h.csrf(&session).await;
    rusqlite::Connection::open(&h.cfg.audit.sqlite_path)
        .unwrap()
        .execute("UPDATE console_sessions SET client_id = 'another'", [])
        .unwrap();
    let r = h
        .session_req(reqwest::Method::POST, super::super::STEP_UP_PATH, &session)
        .header("origin", &h.origin)
        .header(super::super::CSRF_HEADER, csrf)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["code"], "console_session_invalid", "{v}");
    assert_eq!(h.live().await, 0);
}

/// A step-up callback is used once: replayed with the same `state`, code and cookie, it is
/// refused and raises nothing, also when the provider takes the code again.
#[tokio::test]
async fn a_step_up_callback_cannot_be_replayed() {
    let h = H::start().await;
    h.idp.knobs(|k| k.reuse_codes = true);
    let session = h.sign_in().await;
    h.clock.advance(Duration::from_secs(301));
    let s = h.start_step_up(&session).await;
    let code = h.idp.authorize(&s.location);
    let query = [("code", code.as_str()), ("state", s.state.as_str())];
    let r = h.callback(&query, Some(&s.login_cookie)).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let raised = h.auth_time(&session).await;
    h.clock.advance(Duration::from_secs(301));
    let (st, code, _) = h.refused(&query, Some(&s.login_cookie)).await;
    assert_eq!(
        (st, code.as_str()),
        (StatusCode::BAD_REQUEST, "console_login_state_invalid")
    );
    assert_eq!(h.auth_time(&session).await, raised);
    let (st, v) = h.post_with(&session, "/admin/tls/reload", "{}").await;
    assert_step_up_required(st, &v, "auth_time_too_old", "after the replay");
    // The step-up start follows the CSRF rules of every write.
    let r = h
        .session_req(reqwest::Method::POST, "/admin/ui/step-up", &session)
        .header("origin", &h.origin)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        r.json::<Value>().await.unwrap()["code"],
        "console_csrf_mismatch"
    );
}

/// Plan test 3: `POST /admin/console/sessions/revoke` ends every session of an account, and
/// only those, audited. From the admin listener with a bearer (the CLI's way, no step-up);
/// from the console, a session needs a recent sign-in and the `admin` role. Another handle on
/// the same store revoking them (another node) ends them for this server at its next request.
#[tokio::test]
async fn revocation_ends_every_session_of_an_account() {
    let h = H::start().await;
    let mut alice = Vec::new();
    for _ in 0..3 {
        alice.push(h.sign_in().await);
    }
    h.idp.claims(|c| {
        c.insert("sub".into(), json!("bob-0002"));
    });
    let bob = h.sign_in().await;
    h.idp.claims(|c| {
        c.insert("sub".into(), json!("vera-0003"));
        c.insert("groups".into(), json!([VIEWERS]));
    });
    let vera = h.sign_in().await;

    // A viewer may not revoke.
    let (st, v) = h
        .post_with(&vera, super::super::REVOKE_PATH, r#"{"sub": "alice-0001"}"#)
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["code"], "admin_role_insufficient");

    // The admin listener, with the admin token.
    let r = client()
        .post(h.admin.url(super::super::REVOKE_PATH))
        .bearer_auth(ADMIN)
        .json(&json!({"sub": "alice-0001"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["revoked"], 3, "{v}");
    assert_eq!(v["sub"], "alice-0001");
    assert_eq!(v["issuer"], h.idp.issuer);
    assert!(v["audit_id"].is_string(), "{v}");
    for s in &alice {
        let (st, v) = h.whoami(s).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{v}");
        assert_eq!(v["code"], "console_session_invalid");
    }
    assert_eq!(h.whoami(&bob).await.0, StatusCode::OK);
    assert_eq!(h.whoami(&vera).await.0, StatusCode::OK);
    let rec = h.records_of("admin.console.sessions.revoke");
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].decision, attenuo_core::Decision::Allow);
    assert!(
        !rec[0].originating_subject.contains(":oidc:"),
        "{}",
        rec[0].originating_subject
    );
    // Again: nothing left; a bad body is 400.
    let again: Value = client()
        .post(h.admin.url(super::super::REVOKE_PATH))
        .bearer_auth(ADMIN)
        .json(&json!({"sub": "alice-0001"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(again["revoked"], 0);
    for bad in [json!({}), json!({"sub": ""}), json!({"sub": "a", "x": 1})] {
        let r = client()
            .post(h.admin.url(super::super::REVOKE_PATH))
            .bearer_auth(ADMIN)
            .json(&bad)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(r.json::<Value>().await.unwrap()["code"], "invalid_request");
    }

    // From the console: Bob (admin) needs a recent sign-in, then may revoke Vera.
    h.clock.advance(Duration::from_secs(301));
    let (st, v) = h
        .post_with(&bob, super::super::REVOKE_PATH, r#"{"sub": "vera-0003"}"#)
        .await;
    assert_step_up_required(st, &v, "auth_time_too_old", "a revocation from the console");
    assert_eq!(h.whoami(&vera).await.0, StatusCode::OK);
    h.idp.claims(|c| {
        c.insert("sub".into(), json!("bob-0002"));
    });
    assert_eq!(h.step_up(&bob).await.status(), StatusCode::SEE_OTHER);
    let (st, v) = h
        .post_with(&bob, super::super::REVOKE_PATH, r#"{"sub": "vera-0003"}"#)
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["revoked"], 1);
    assert_eq!(h.whoami(&vera).await.0, StatusCode::UNAUTHORIZED);
    let rec = h.records_of("admin.console.sessions.revoke");
    assert_eq!(rec.len(), 3);
    assert!(rec[2]
        .originating_subject
        .starts_with("urn:attenuo:admin:oidc:"));

    // Another handle on the same database (another node) revokes Bob: this server refuses
    // his cookie at the next request, with nothing cached.
    let other = attenuo_audit::SqliteLeaseStore::open(h.dir.path().join("audit.sqlite")).unwrap();
    let limits = *h.oidc.sessions().limits();
    let n = attenuo_audit::ConsoleSessionStore::console_revoke_subject(
        &other,
        &h.idp.issuer,
        "bob-0002",
        &limits,
        h.now(),
    )
    .unwrap();
    assert_eq!(n.sessions, 1);
    assert_eq!(h.whoami(&bob).await.0, StatusCode::UNAUTHORIZED);
}

/// Without console sign-in the revocation route answers 404 `not_found`, on the admin API.
#[tokio::test]
async fn revocation_without_sign_in_is_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.audit.sqlite_path = dir
        .path()
        .join("audit.sqlite")
        .to_string_lossy()
        .into_owned();
    cfg.admin.token = Some(ADMIN.into());
    let state = Arc::new(AppState::from_config(&cfg).unwrap());
    let admin = spawn_router(crate::admin_router(state)).await.unwrap();
    let r = client()
        .post(admin.url(super::super::REVOKE_PATH))
        .bearer_auth(ADMIN)
        .json(&json!({"sub": "alice-0001"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert_eq!(r.json::<Value>().await.unwrap()["code"], "not_found");
}

/// The step-up list: every route on it has an entry in `ROUTE_ROLES` above `viewer` and is a
/// `POST`; the dry run and the tenant prefix; a query the handler's parser refuses is no dry
/// run; an unknown route is on it (fail closed); routes off the list.
#[test]
fn the_step_up_list() {
    use super::super::{is_step_up_route, STEP_UP_ROUTES};
    use crate::operators::{AdminRole, ROUTE_ROLES};
    use axum::http::Method;
    for (m, p) in STEP_UP_ROUTES {
        assert_eq!(*m, "POST", "{p}");
        let role = ROUTE_ROLES
            .iter()
            .find(|(m2, p2, _, _)| m2 == m && p2 == p)
            .unwrap_or_else(|| panic!("{p} is not in ROUTE_ROLES"))
            .2;
        assert!(role > AdminRole::Viewer, "{p}");
        assert!(is_step_up_route(&Method::POST, Some(p), None), "{p}");
    }
    let post = Method::POST;
    let revoke = Some("/admin/leases/revoke");
    assert!(!is_step_up_route(&post, revoke, Some("preview=true")));
    assert!(is_step_up_route(&post, revoke, Some("preview=false")));
    assert!(is_step_up_route(&post, revoke, Some("preview=yes")));
    assert!(is_step_up_route(
        &post,
        revoke,
        Some("preview=true&preview=true")
    ));
    assert!(is_step_up_route(&post, revoke, None));
    assert!(is_step_up_route(
        &post,
        Some("/t/{tenant}/admin/keys/reload"),
        None
    ));
    assert!(is_step_up_route(&post, None, None));
    for (m, p) in [
        (Method::POST, "/admin/leases/{lease_id}/revoke"),
        (Method::POST, "/admin/approvals/{id}"),
        (Method::POST, "/admin/policies/evaluate"),
        (Method::GET, "/admin/audit"),
        (Method::GET, "/admin/policies/reload"),
    ] {
        assert!(!is_step_up_route(&m, Some(p), None), "{m} {p}");
    }
}

/// Fix 1 of the review: a step-up re-reads the role from its own ID token with the mappings in
/// force. Demoted at the provider, the session goes on with the lower role (and a step-up of an
/// admin action is then refused for the role); removed from every mapped group, the step-up is
/// refused with `console_step_up_no_role` and the session is gone. Both audited.
#[tokio::test]
async fn a_step_up_takes_the_role_of_its_new_id_token() {
    let h = H::start().await;
    let alice = h.sign_in().await;
    h.idp.claims(|c| {
        c.insert("sub".into(), json!("bob-0002"));
    });
    let bob = h.sign_in().await;
    assert_eq!(h.whoami(&alice).await.1["role"], "admin");
    h.clock.advance(Duration::from_secs(301));

    // Alice is moved from the admins to the viewers at the provider.
    h.idp.claims(|c| {
        c.insert("groups".into(), json!(["staff", VIEWERS]));
    });
    let r = h.step_up(&alice).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let (st, who) = h.whoami(&alice).await;
    assert_eq!(st, StatusCode::OK, "{who}");
    assert_eq!(who["role"], "viewer", "the old role was kept: {who}");
    let (st, v) = h.post_with(&alice, "/admin/keys/reload", "{}").await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["code"], "admin_role_insufficient");
    let up = h.records_of("admin.console.step_up");
    assert_eq!(up.len(), 1);
    assert_eq!(up[0].decision, attenuo_core::Decision::Allow);

    // Bob is removed from every mapped group: the step-up ends his session.
    h.idp.claims(|c| {
        c.insert("sub".into(), json!("bob-0002"));
        c.insert("groups".into(), json!(["staff"]));
    });
    let live = h.live().await;
    let (st, code) = refused_step_up(&h, &bob).await;
    assert_eq!(
        (st, code.as_str()),
        (StatusCode::FORBIDDEN, "console_step_up_no_role")
    );
    let (st, v) = h.whoami(&bob).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{v}");
    assert_eq!(v["code"], "console_session_invalid");
    assert_eq!(h.live().await, live - 1);
    let up = h.records_of("admin.console.step_up");
    assert_eq!(up.len(), 2);
    assert_eq!(up[1].decision, attenuo_core::Decision::Deny);
    assert_eq!(up[1].reason, "console_step_up_no_role");
    // Alice is untouched by Bob's step-up.
    assert_eq!(h.whoami(&alice).await.1["role"], "viewer");
}

/// Fix 4 of the review: a store fault while a step-up writes is answered 500 and audited as a
/// deny, like every other refusal after the provider's signature verified. The fault is a
/// trigger that refuses every update of `console_sessions`, put in after the step-up started.
/// The session does not hold the raise, and whether the store wrote it is not known, so the
/// session ends.
#[tokio::test]
async fn a_store_fault_in_a_step_up_is_audited() {
    let h = H::start().await;
    let session = h.sign_in().await;
    h.clock.advance(Duration::from_secs(301));
    let s = h.start_step_up(&session).await;
    let code = h.idp.authorize(&s.location);
    {
        let conn = rusqlite::Connection::open(h.dir.path().join("audit.sqlite")).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER test_fault BEFORE UPDATE ON console_sessions \
             BEGIN SELECT RAISE(ABORT, 'a test fault'); END;",
        )
        .unwrap();
    }
    let (st, code, _) = h
        .refused(
            &[("code", &code), ("state", &s.state)],
            Some(&s.login_cookie),
        )
        .await;
    assert_eq!(
        (st, code.as_str()),
        (StatusCode::INTERNAL_SERVER_ERROR, "server_error")
    );
    let denied = h.records_of("admin.console.step_up");
    assert_eq!(denied.len(), 1, "the fault was not audited");
    assert_eq!(denied[0].decision, attenuo_core::Decision::Deny);
    assert_eq!(denied[0].reason, "server_error");
    {
        let conn = rusqlite::Connection::open(h.dir.path().join("audit.sqlite")).unwrap();
        conn.execute_batch("DROP TRIGGER test_fault;").unwrap();
    }
    assert_eq!(h.whoami(&session).await.0, StatusCode::UNAUTHORIZED);
}

/// Fix 2 of the review: a revocation cancels the sign-ins in progress. A callback that opened its
/// sign-in and is held at the provider's token endpoint when the revocation comes makes no
/// session when it goes on; a sign-in started before the revocation and not yet back is refused
/// too, and a sign-in started after it works.
#[tokio::test]
async fn a_revocation_cancels_a_sign_in_held_back_at_the_provider() {
    let h = H::start().await;
    let revoke = || async {
        let r = client()
            .post(h.admin.url(super::super::REVOKE_PATH))
            .bearer_auth(ADMIN)
            .json(&json!({"sub": "alice-0001"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        r.json::<Value>().await.unwrap()
    };
    // The callback takes its sign-in, then waits at the token endpoint.
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    let hold = Arc::new(Hold::default());
    h.idp.knobs(|k| k.hold_token = Some(hold.clone()));
    let held = {
        let url = h.url("/admin/ui/callback");
        let (code, state, cookie) = (code.clone(), s.state.clone(), s.login_cookie.clone());
        tokio::spawn(async move {
            client()
                .get(url)
                .query(&[("code", code.as_str()), ("state", state.as_str())])
                .header("cookie", format!("{}={cookie}", super::super::LOGIN_COOKIE))
                .send()
                .await
                .unwrap()
        })
    };
    hold.entered.notified().await;
    h.idp.knobs(|k| k.hold_token = None);
    let v = revoke().await;
    assert_eq!(v["revoked"], 0, "{v}");
    hold.release.notify_one();
    let r = held.await.unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(
        cookie_value(&set_cookies(r.headers()), super::super::SESSION_COOKIE).is_none(),
        "a cancelled sign-in set a session cookie"
    );
    assert_eq!(
        r.json::<Value>().await.unwrap()["code"],
        "console_login_state_invalid"
    );
    assert_eq!(h.live().await, 0, "a session outlived its revocation");
    let denied = h.records_of("admin.console.login");
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].decision, attenuo_core::Decision::Deny);
    assert_eq!(denied[0].reason, "console_login_state_invalid");

    // Started before the revocation, back after it.
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    revoke().await;
    let (st, code, _) = h
        .refused(
            &[("code", &code), ("state", &s.state)],
            Some(&s.login_cookie),
        )
        .await;
    assert_eq!(
        (st, code.as_str()),
        (StatusCode::BAD_REQUEST, "console_login_state_invalid")
    );
    assert_eq!(h.live().await, 0);
    // A sign-in started after the revocation is a new one.
    let session = h.sign_in().await;
    assert_eq!(h.whoami(&session).await.0, StatusCode::OK);
}

/// Fix 3 of the review: the step-up list is complete. Every route the console mounts with a
/// method other than `GET`, and every entry of `ROUTE_ROLES` above `viewer`, is on the list or
/// in `STEP_UP_EXEMPT` with a reason; the two lists do not overlap; every exempt entry is a
/// route that exists; the gate agrees with both lists.
#[test]
fn every_console_route_is_on_the_step_up_list_or_exempt() {
    use super::super::{is_step_up_route, STEP_UP_EXEMPT, STEP_UP_ROUTES};
    use crate::operators::{mounted_routes, AdminRole, ROUTE_ROLES};
    use axum::http::Method;
    // With tenancy on the console also mounts the tenants' admin routes
    // (`tenancy/admin_routes.rs`, with the console's own handlers in `admin_ui.rs`); a write
    // there is checked below by its unprefixed template, as the gate matches it.
    let console = mounted_routes(
        &[
            include_str!("../../admin_ui.rs"),
            include_str!("../mod.rs"),
            include_str!("../../tenancy/admin_routes.rs"),
            include_str!("../../routes/platform_chain.rs"),
        ],
        true,
    );
    // The tenants' admin routes (plan PR 10): every write mounted under `/t/{tenant}/admin/`
    // is on one of the lists by its unprefixed template, and the gate treats the prefixed
    // template as it treats that one.
    let tenant_mounted = mounted_routes(&[include_str!("../../tenancy/admin_routes.rs")], false);
    let tenant_writes: Vec<&(String, String)> = tenant_mounted
        .iter()
        .filter(|(m, p)| m != "GET" && p.starts_with(crate::operators::TENANT_ADMIN_PREFIX))
        .collect();
    assert!(tenant_writes.len() >= 6, "{tenant_writes:?}");
    let listed = |m: &str, p: &str| STEP_UP_ROUTES.iter().any(|(m2, p2)| *m2 == m && *p2 == p);
    let exempt = |m: &str, p: &str| {
        STEP_UP_EXEMPT
            .iter()
            .any(|(m2, p2, _)| *m2 == m && *p2 == p)
    };
    let writes: Vec<&(String, String)> = console.iter().filter(|(m, _)| m != "GET").collect();
    // A floor, so a scan that finds nothing cannot pass.
    assert!(writes.len() >= 12, "{writes:?}");
    for (m, p) in &writes {
        let p = p.strip_prefix("/t/{tenant}").unwrap_or(p);
        assert!(
            listed(m, p) || exempt(m, p),
            "{m} {p} is mounted on the console but neither in STEP_UP_ROUTES nor in STEP_UP_EXEMPT"
        );
    }
    for (m, p, role, _) in ROUTE_ROLES {
        if *role > AdminRole::Viewer {
            assert!(
                listed(m, p) || exempt(m, p),
                "{m} {p} needs {role} but is neither in STEP_UP_ROUTES nor in STEP_UP_EXEMPT"
            );
        }
    }
    for (m, outer) in &tenant_writes {
        let p = outer.strip_prefix("/t/{tenant}").unwrap();
        assert!(
            listed(m, p) || exempt(m, p),
            "{m} {outer} is mounted for the tenants but {p} is neither in STEP_UP_ROUTES nor in \
             STEP_UP_EXEMPT"
        );
        let method = Method::from_bytes(m.as_bytes()).unwrap();
        assert_eq!(
            is_step_up_route(&method, Some(outer), None),
            listed(m, p),
            "{m} {outer}"
        );
    }
    for (m, p, reason) in STEP_UP_EXEMPT {
        assert!(!listed(m, p), "{m} {p} is on both lists");
        assert!(!reason.trim().is_empty(), "{m} {p} has no reason");
        assert!(
            ROUTE_ROLES.iter().any(|(m2, p2, _, _)| m2 == m && p2 == p)
                || console.iter().any(|(m2, p2)| m2 == m && p2 == p),
            "{m} {p} is exempt but no such route exists"
        );
        let method = Method::from_bytes(m.as_bytes()).unwrap();
        assert!(!is_step_up_route(&method, Some(p), None), "{m} {p}");
    }
    for (m, p) in STEP_UP_ROUTES {
        let method = Method::from_bytes(m.as_bytes()).unwrap();
        assert!(is_step_up_route(&method, Some(p), None), "{m} {p}");
    }
    // Fail closed (round 2, item 2): a write on neither list is a step-up route; a read is not.
    for route in ["/admin/new", "/t/acme/admin/new"] {
        for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            assert!(
                is_step_up_route(&method, Some(route), None),
                "{method} {route}"
            );
        }
        assert!(
            !is_step_up_route(&Method::GET, Some(route), None),
            "GET {route}"
        );
        assert!(
            !is_step_up_route(&Method::HEAD, Some(route), None),
            "HEAD {route}"
        );
    }
}

/// The bounds the gate and the callback read (review item 5). The gate refuses a sign-in whose
/// `auth_time` is ahead of the server's clock by more than the minute of leeway, and allows
/// one within it; since the sign-in refuses such an ID token (round 2, item 6), a session gets
/// one only when the clock went back, so the rule is read at the shared check, and a session
/// 60 seconds ahead runs end to end. The callback's lower bound is the step-up's start, not
/// `step_up_max_age_seconds` before now: a token whose `auth_time` is between the two (recent
/// enough for the gate, but from before the step-up began) is refused.
#[tokio::test]
async fn the_gate_and_the_callback_bounds() {
    let h = H::start().await;
    let now = h.now();
    let acr = Some("urn:test:mfa");
    for (ahead, refused) in [(61, true), (60, false), (0, false)] {
        let r = super::super::require_recent(&h.oidc, Some(now + ahead), acr, now);
        assert_eq!(r.is_err(), refused, "{ahead} seconds ahead");
        if let Err(e) = r {
            let v: Value = serde_json::from_slice(
                &axum::body::to_bytes(e.into_response().into_body(), usize::MAX)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_step_up_required(StatusCode::UNAUTHORIZED, &v, "auth_time_too_old", "ahead");
        }
    }
    // 60 seconds ahead of a time read before the sign-in: the callback reads its clock before
    // it redeems the code, and the provider stamps `iat` after, so a claim made from `iat`
    // could be 61 seconds ahead of the callback's clock when a second passes between the two.
    let base = h.now();
    h.idp.claims(move |c| {
        c.insert("auth_time".into(), json!(base + 60));
    });
    let within = h.sign_in().await;
    let (st, v) = h.post_with(&within, "/admin/keys/reload", "{}").await;
    assert_ran(st, &v, "60 seconds ahead");

    // The callback: the step-up starts at T, the provider answers at T + 200 with an
    // `auth_time` of T - 90: within 300 seconds of now (T - 100 would be the bound), but more
    // than a minute before the step-up began.
    h.idp.knobs(|k| k.claims = None);
    let session = h.sign_in().await;
    h.clock.advance(Duration::from_secs(301));
    let before = h.auth_time(&session).await;
    let t = h.now();
    let s = h.start_step_up(&session).await;
    h.clock.advance(Duration::from_secs(200));
    h.idp.claims(move |c| {
        c.insert("auth_time".into(), json!(t - 90));
    });
    let code = h.idp.authorize(&s.location);
    let (st, code, _) = h
        .refused(
            &[("code", &code), ("state", &s.state)],
            Some(&s.login_cookie),
        )
        .await;
    assert_eq!(
        (st, code.as_str()),
        (StatusCode::BAD_REQUEST, "console_step_up_not_fresh")
    );
    assert_eq!(h.auth_time(&session).await, before);
    // At T - 60, the leeway: accepted. The clock is read after the start, so a second that
    // passes between the two leaves the claim inside the leeway, never a second outside it.
    let s = h.start_step_up(&session).await;
    let t = h.now();
    h.clock.advance(Duration::from_secs(200));
    h.idp.claims(move |c| {
        c.insert("auth_time".into(), json!(t - 60));
    });
    let code = h.idp.authorize(&s.location);
    let r = h
        .callback(
            &[("code", &code), ("state", &s.state)],
            Some(&s.login_cookie),
        )
        .await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(h.auth_time(&session).await, json!(t - 60));
}

/// The step-up start keeps the rules of every cookie write (review item 5): another `Origin`,
/// no `Origin`, a body that is not JSON and a missing CSRF token are each refused with their
/// own code, and none of them starts a sign-in.
#[tokio::test]
async fn the_step_up_start_keeps_the_csrf_rules() {
    let h = H::start().await;
    let session = h.sign_in().await;
    let csrf = h.csrf(&session).await;
    let req = || h.session_req(reqwest::Method::POST, super::super::STEP_UP_PATH, &session);
    let cases = [
        (
            req()
                .header("origin", "http://localhost:1")
                .header(super::super::CSRF_HEADER, &csrf)
                .json(&json!({})),
            StatusCode::FORBIDDEN,
            "console_origin_mismatch",
        ),
        (
            req()
                .header(super::super::CSRF_HEADER, &csrf)
                .json(&json!({})),
            StatusCode::FORBIDDEN,
            "console_origin_mismatch",
        ),
        (
            req()
                .header("origin", &h.origin)
                .header(super::super::CSRF_HEADER, &csrf)
                .header("content-type", "text/plain")
                .body("{}"),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
        ),
        (
            req().header("origin", &h.origin).json(&json!({})),
            StatusCode::FORBIDDEN,
            "console_csrf_mismatch",
        ),
    ];
    for (i, (r, status, code)) in cases.into_iter().enumerate() {
        let r = r.send().await.unwrap();
        assert_eq!(r.status(), status, "case {i}");
        assert!(
            cookie_value(&set_cookies(r.headers()), super::super::LOGIN_COOKIE).is_none(),
            "case {i} started a sign-in"
        );
        assert_eq!(r.json::<Value>().await.unwrap()["code"], code, "case {i}");
    }
}

/// The revocation body (review item 5): `sub` and `issuer` of 1 to 1024 bytes with no control
/// character; an explicit `issuer` names another account than the same `sub` at the
/// provider's issuer.
#[tokio::test]
async fn the_revocation_body_and_an_explicit_issuer() {
    let h = H::start().await;
    let alice = h.sign_in().await;
    let post = |body: Value| {
        let url = h.admin.url(super::super::REVOKE_PATH);
        async move {
            let r = client()
                .post(url)
                .bearer_auth(ADMIN)
                .json(&body)
                .send()
                .await
                .unwrap();
            let st = r.status();
            (st, r.json::<Value>().await.unwrap())
        }
    };
    let long = "a".repeat(super::super::MAX_REVOKE_FIELD + 1);
    for bad in [
        json!({"sub": "alice\n0001"}),
        json!({"sub": "alice\u{7f}"}),
        json!({"sub": long.clone()}),
        json!({"sub": "alice-0001", "issuer": ""}),
        json!({"sub": "alice-0001", "issuer": "https://idp.example\t"}),
        json!({"sub": "alice-0001", "issuer": long}),
    ] {
        let (st, v) = post(bad.clone()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}: {v}");
        assert_eq!(v["code"], "invalid_request", "{bad}");
    }
    assert_eq!(h.whoami(&alice).await.0, StatusCode::OK);
    // The longest allowed: accepted, nothing to end.
    let (st, v) = post(json!({"sub": "a".repeat(super::super::MAX_REVOKE_FIELD)})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["revoked"], 0);
    // Alice at another issuer is another account.
    let (st, v) = post(json!({"sub": "alice-0001", "issuer": "https://other.example"})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["issuer"], "https://other.example");
    assert_eq!(v["revoked"], 0);
    assert_eq!(h.whoami(&alice).await.0, StatusCode::OK);
    // Named explicitly with the provider's issuer: hers.
    let (st, v) = post(json!({"sub": "alice-0001", "issuer": h.idp.issuer})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["revoked"], 1);
    assert_eq!(h.whoami(&alice).await.0, StatusCode::UNAUTHORIZED);
}
