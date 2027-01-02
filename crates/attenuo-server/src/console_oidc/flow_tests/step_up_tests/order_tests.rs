//! Review round 2 of the step-up (multi-tenancy plan PR 15): an approval grant from a console
//! session needs a recent sign-in, a decline does not; a step-up or a sign-in stands only with
//! its record (a trigger refuses the record), and a commit whose outcome the store could not
//! report is recorded as what it did; a store fault while a sign-in makes its session is
//! audited; a sign-in with an `auth_time` ahead of the clock is refused; revocations are rate
//! limited per caller; a session that a step-up may have raised with no record ends; what a
//! route writes is recorded when the client goes away.

use axum::response::Response;

use super::*;

/// A trigger in the test's SQLite file named `name`, made from `sql` (the trigger body after
/// `CREATE TRIGGER <name>`); dropped by [`drop_trigger`].
fn add_trigger(h: &H, name: &str, sql: &str) {
    let conn = rusqlite::Connection::open(h.dir.path().join("audit.sqlite")).unwrap();
    conn.execute_batch(&format!("CREATE TRIGGER {name} {sql}"))
        .unwrap();
}

fn drop_trigger(h: &H, name: &str) {
    let conn = rusqlite::Connection::open(h.dir.path().join("audit.sqlite")).unwrap();
    conn.execute_batch(&format!("DROP TRIGGER {name};"))
        .unwrap();
}

/// A trigger body that refuses the audit record of `tool`.
fn refuse_record_of(tool: &str) -> String {
    format!(
        "BEFORE INSERT ON audit WHEN NEW.tool = '{tool}' \
         BEGIN SELECT RAISE(ABORT, 'a test fault'); END;"
    )
}

/// A pending approval on the default tenant, expiring in ten minutes of the server's clock;
/// its id.
fn pending_approval(h: &H, n: usize) -> String {
    use attenuo_audit::{Approval, ApprovalState, ApprovalStore, LeaseRegistry};
    use attenuo_core::{AgentId, Capability, CapabilitySet, DelegationChain, OriginatingUser};
    let now = h.state.now();
    let lease = attenuo_core::LeaseId::new(format!("approval-run-{n}"));
    let stores = h.state.tenants().default_tenant().stores.clone();
    stores
        .leases
        .register(&lease, None, now + time::Duration::hours(1))
        .unwrap();
    let chain = DelegationChain::root(
        OriginatingUser {
            subject: "carol".into(),
            issuer: "https://idp.example".into(),
            authenticated_at: now,
            attributes: Default::default(),
        },
        AgentId::new("planner"),
        CapabilitySet::from_iter(vec![Capability::new("github", "*")]),
        now,
        time::Duration::hours(1),
        lease.clone(),
    )
    .unwrap();
    let a = Approval {
        id: uuid::Uuid::new_v4().to_string(),
        chain_id: lease.clone(),
        lease,
        call_hash: format!("{n:064x}"),
        server: "github".into(),
        tool: "delete_repo".into(),
        arguments: json!({ "n": n }),
        labels: Vec::new(),
        untrusted_args: Vec::new(),
        untrusted_args_left_out: 0,
        index_incomplete: false,
        decision_id: uuid::Uuid::new_v4().to_string(),
        chain,
        created_at: now,
        expires_at: now + time::Duration::minutes(10),
        state: ApprovalState::Pending,
        approver: None,
        decided_at: None,
        consumed_by: None,
        jkt: None,
        x5t_s256: None,
    };
    let (a, created) = stores.leases.create_approval(&a).unwrap();
    assert!(created);
    a.id
}

fn approval_state(h: &H, id: &str) -> attenuo_audit::ApprovalState {
    use attenuo_audit::ApprovalStore;
    h.state
        .tenants()
        .default_tenant()
        .stores
        .leases
        .approval(id)
        .unwrap()
        .unwrap()
        .state
}

/// Round 2, item 1: `POST /admin/approvals/{id}` with `decision: grant` from a console
/// session whose sign-in is old is refused with the gate's `401 step_up_required` and grants
/// nothing; a decline goes through; after a step-up the grant goes through; an admin bearer on
/// the console grants without one.
#[tokio::test]
async fn an_approval_grant_from_the_console_needs_a_recent_sign_in() {
    use attenuo_audit::ApprovalState;
    let h = H::start().await;
    let session = h.sign_in().await;
    let held = pending_approval(&h, 1);
    let declined = pending_approval(&h, 2);
    let by_bearer = pending_approval(&h, 3);
    h.clock.advance(Duration::from_secs(301));

    let path = format!("/admin/approvals/{held}");
    let (st, v) = h
        .post_with(&session, &path, r#"{"decision": "grant"}"#)
        .await;
    assert_step_up_required(st, &v, "auth_time_too_old", "an old grant");
    assert_eq!(approval_state(&h, &held), ApprovalState::Pending);

    let (st, v) = h
        .post_with(
            &session,
            &format!("/admin/approvals/{declined}"),
            r#"{"decision": "decline"}"#,
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(approval_state(&h, &declined), ApprovalState::Declined);

    let r = client()
        .post(h.url(&format!("/admin/approvals/{by_bearer}")))
        .bearer_auth(ADMIN)
        .json(&json!({"decision": "grant"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{:?}", r.text().await);
    assert_eq!(approval_state(&h, &by_bearer), ApprovalState::Granted);

    let r = h.step_up(&session).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let (st, v) = h
        .post_with(&session, &path, r#"{"decision": "grant"}"#)
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(approval_state(&h, &held), ApprovalState::Granted);
}

/// Round 2, item 3: the record of a step-up cannot be written (a trigger refuses it), so the
/// raise is undone: `auth_time`, role and claims stay as they were, no allow is recorded, and
/// the answer is `admin_action_not_audited`.
#[tokio::test]
async fn a_step_up_without_its_record_is_undone() {
    let h = H::start().await;
    let session = h.sign_in().await;
    h.clock.advance(Duration::from_secs(301));
    let before = h.whoami(&session).await.1;
    assert_eq!(before["role"], "admin");
    // The step-up would lower the role: the undo must put it back too.
    h.idp.claims(|c| {
        c.insert("groups".into(), json!([VIEWERS]));
    });
    add_trigger(
        &h,
        "refuse_step_up",
        &refuse_record_of("admin.console.step_up"),
    );
    let r = h.step_up(&session).await;
    assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["code"], "admin_action_not_audited", "{v}");
    drop_trigger(&h, "refuse_step_up");
    let after = h.whoami(&session).await.1;
    assert_eq!(
        after["sso"]["auth_time"], before["sso"]["auth_time"],
        "{after}"
    );
    assert_eq!(after["role"], "admin", "{after}");
    assert!(h.records_of("admin.console.step_up").is_empty());
    let (st, v) = h.post_with(&session, "/admin/keys/reload", "{}").await;
    assert_step_up_required(st, &v, "auth_time_too_old", "after the undo");
}

/// The record of a step-up cannot be written, and another step-up of the session wrote it since
/// (a trigger gives it a later `auth_time`): it cannot be put back, and the session ends.
#[tokio::test]
async fn a_step_up_without_its_record_ends_a_session_that_changed_since() {
    let h = H::start().await;
    let (session, other) = (h.sign_in().await, h.sign_in().await);
    h.clock.advance(Duration::from_secs(301));
    add_trigger(
        &h,
        "refuse_step_up",
        &refuse_record_of("admin.console.step_up"),
    );
    add_trigger(
        &h,
        "later_step_up",
        "AFTER UPDATE OF auth_time ON console_sessions WHEN NEW.auth_time > OLD.auth_time \
         BEGIN UPDATE console_sessions SET auth_time = NEW.auth_time + 1 \
         WHERE id_sha256 = NEW.id_sha256; END;",
    );
    let r = h.step_up(&session).await;
    assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["code"], "admin_action_not_audited", "{v}");
    let (st, v) = h.whoami(&session).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{v}");
    assert_eq!(h.whoami(&other).await.0, StatusCode::OK);
    assert_eq!(h.live().await, 1);
    assert!(h.records_of("admin.console.step_up").is_empty());
}

/// Round 2, item 3: the record of a sign-in cannot be written, so its session is deleted
/// before its cookie is sent: no session, and `admin_action_not_audited`.
#[tokio::test]
async fn a_sign_in_without_its_record_makes_no_session() {
    let h = H::start().await;
    add_trigger(&h, "refuse_login", &refuse_record_of("admin.console.login"));
    let (st, code, _) = h.sign_in_refused().await;
    assert_eq!(
        (st, code.as_str()),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "admin_action_not_audited"
        )
    );
    drop_trigger(&h, "refuse_login");
    assert_eq!(h.live().await, 0, "a session without its record stands");
    assert!(h.records_of("admin.console.login").is_empty());
}

/// Round 2, item 3: a step-up whose commit the store could not report (the change made, an
/// error answered, as Postgres can) is looked up again and recorded as what is true: the
/// session was raised, so an allow and no deny, and the raise stands.
#[tokio::test]
async fn a_step_up_whose_commit_is_unknown_records_what_happened() {
    let h = H::start().await;
    let session = h.sign_in().await;
    h.clock.advance(Duration::from_secs(301));
    let before = h.auth_time(&session).await;
    h.oidc.sessions().fail_after_commit("step_up");
    let r = h.step_up(&session).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_ne!(h.auth_time(&session).await, before, "the raise was lost");
    let up = h.records_of("admin.console.step_up");
    assert_eq!(up.len(), 1, "{up:?}");
    assert_eq!(up[0].decision, attenuo_core::Decision::Allow);
    let (st, v) = h.post_with(&session, "/admin/keys/reload", "{}").await;
    assert_ran(st, &v, "after the unknown commit");
}

/// A step-up whose write the store refused, on a session that holds the same raise already, is
/// answered as made. Its sign-in is not marked as used, since nothing was written.
#[tokio::test]
async fn a_step_up_found_on_its_session_leaves_no_mark() {
    let h = H::start().await;
    let session = h.sign_in().await;
    h.clock.advance(Duration::from_secs(301));
    // The person signed in once for both step-ups, whichever second the second one runs in.
    let signed_in = h.state.now().unix_timestamp() + 5;
    h.idp.claims(move |c| {
        c.insert("auth_time".into(), json!(signed_in));
    });
    assert_eq!(h.step_up(&session).await.status(), StatusCode::SEE_OTHER);
    // The same raise: the provider answers the second step-up with the `auth_time` the session
    // holds. Its own read of the clock may be a second later, and that would be a newer raise,
    // which a refused write does not leave on the session.
    let held = h.auth_time(&session).await.as_i64().unwrap();
    h.idp.claims(move |c| {
        c.insert("auth_time".into(), json!(held));
    });
    add_trigger(
        &h,
        "refuse_raise",
        "BEFORE UPDATE OF auth_time ON console_sessions \
         BEGIN SELECT RAISE(ABORT, 'test'); END;",
    );
    assert_eq!(h.step_up(&session).await.status(), StatusCode::SEE_OTHER);
    assert_eq!(h.used_sign_ins(), 2, "the sign-in and the first step-up");
    drop_trigger(&h, "refuse_raise");
}

/// A step-up whose commit the store could not report, and whose session does not hold what it
/// wrote (a trigger writes another `acr`, as another step-up would): the session ends, and the
/// refusal is recorded.
#[tokio::test]
async fn a_step_up_of_unknown_outcome_that_is_not_found_ends_the_session() {
    let h = H::start().await;
    let (session, other) = (h.sign_in().await, h.sign_in().await);
    h.clock.advance(Duration::from_secs(301));
    add_trigger(
        &h,
        "another_step_up",
        "AFTER UPDATE OF auth_time ON console_sessions WHEN NEW.auth_time > OLD.auth_time \
         BEGIN UPDATE console_sessions SET acr = 'urn:test:another' \
         WHERE id_sha256 = NEW.id_sha256; END;",
    );
    h.oidc.sessions().fail_after_commit("step_up");
    let (st, code) = refused_step_up(&h, &session).await;
    assert_eq!(
        (st, code.as_str()),
        (StatusCode::INTERNAL_SERVER_ERROR, "server_error")
    );
    assert_eq!(h.whoami(&session).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(h.whoami(&other).await.0, StatusCode::OK);
    let up = h.records_of("admin.console.step_up");
    assert_eq!(up.len(), 1, "{up:?}");
    assert_eq!(up[0].decision, attenuo_core::Decision::Deny);
    assert_eq!(up[0].reason, "server_error");
}

/// The task that finishes what a route writes runs in the scope and under the span of the
/// request that started it.
#[tokio::test]
async fn work_to_the_end_keeps_the_scope_and_the_span_of_its_request() {
    use crate::cluster::{scoped, Scope};
    use tracing::Instrument;
    let scope = Some(Scope::Term { term: 3, epoch: 7 });
    let _log = tracing::subscriber::set_default(tracing_subscriber::registry());
    let span = tracing::info_span!("a_request");
    let seen = super::super::super::to_the_end(async {
        tokio::task::yield_now().await;
        (Scope::current(), tracing::Span::current().id())
    });
    let seen = scoped(scope, seen.instrument(span.clone())).await;
    assert!(span.id().is_some());
    assert_eq!(seen, (scope, span.id()));
    assert_eq!(Scope::current(), None);
}

/// Poll the handler `work` until the value `sql` reads is `want`, then drop it, as the server
/// does when the client goes away, and wait for the record of `tool`. The handler is polled
/// only from here, so it is dropped with its write made and its record not begun by it.
async fn dropped_after_its_write(
    h: &H,
    work: impl std::future::Future<Output = Response>,
    sql: &str,
    want: i64,
    tool: &str,
) -> attenuo_core::DecisionRecord {
    let conn = rusqlite::Connection::open(h.dir.path().join("audit.sqlite")).unwrap();
    let written = || conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap() == want;
    let before = h.records_of(tool).len();
    assert!(!written(), "{tool}: nothing to wait for");
    let mut work = Box::pin(work);
    while !written() {
        let polled =
            std::future::poll_fn(|cx| std::task::Poll::Ready(work.as_mut().poll(cx))).await;
        assert!(polled.is_pending(), "{tool}: answered with nothing written");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    drop(work);
    for _ in 0..500 {
        let mut records = h.records_of(tool);
        if records.len() > before {
            return records.pop().unwrap();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{tool}: no record");
}

/// A sign-in, a step-up, a logout and a revocation of sessions are recorded also when the
/// client goes away before the answer.
#[tokio::test]
async fn what_the_console_writes_is_recorded_when_the_client_goes_away() {
    use crate::console_oidc as console;
    use axum::extract::{Extension, State};

    const LIVE: &str = "SELECT count(*) FROM console_sessions";
    let h = H::start().await;
    let ctx = || console::Ctx {
        state: h.state.clone(),
        oidc: h.oidc.clone(),
    };
    let callback = |s: &Started| {
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("code", &h.idp.authorize(&s.location))
            .append_pair("state", &s.state)
            .finish();
        let request = axum::http::Request::get(format!("/admin/ui/callback?{query}"))
            .header(
                "cookie",
                format!("{}={}", console::LOGIN_COOKIE, s.login_cookie),
            )
            .body(axum::body::Body::empty())
            .unwrap();
        console::callback(State(ctx()), request)
    };
    let allowed = |r: &attenuo_core::DecisionRecord| {
        assert_eq!(r.decision, attenuo_core::Decision::Allow, "{r:?}");
    };

    let started = h.start_login().await;
    allowed(&dropped_after_its_write(&h, callback(&started), LIVE, 1, "admin.console.login").await);

    let session = h.sign_in().await;
    h.clock.advance(Duration::from_secs(301));
    let started = h.start_step_up(&session).await;
    let raised = format!(
        "SELECT count(*) FROM console_sessions WHERE auth_time > {}",
        h.auth_time(&session).await
    );
    let work = callback(&started);
    allowed(&dropped_after_its_write(&h, work, &raised, 1, "admin.console.step_up").await);

    let request = axum::http::Request::post("/admin/ui/logout")
        .header("origin", &h.origin)
        .header("content-type", "application/json")
        .header("cookie", format!("{}={session}", console::SESSION_COOKIE))
        .header(console::CSRF_HEADER, h.csrf(&session).await)
        .body(axum::body::Body::from("{}"))
        .unwrap();
    let work = console::logout(State(ctx()), request);
    allowed(&dropped_after_its_write(&h, work, LIVE, 1, "admin.console.logout").await);

    let body = json!({ "sub": "alice-0001" }).to_string();
    let work = async {
        axum::response::IntoResponse::into_response(
            console::revoke_sessions(
                State(h.state.clone()),
                Extension(crate::operators::AdminIdentity::unknown_sso()),
                crate::routes::extract::Body(body.into()),
            )
            .await,
        )
    };
    let tool = "admin.console.sessions.revoke";
    allowed(&dropped_after_its_write(&h, work, LIVE, 0, tool).await);
}

/// Round 2, item 3: a sign-in whose commit the store could not report finds its session and
/// records the sign-in.
#[tokio::test]
async fn a_sign_in_whose_commit_is_unknown_records_what_happened() {
    let h = H::start().await;
    h.oidc.sessions().fail_after_commit("finish");
    let session = h.sign_in().await;
    assert_eq!(h.whoami(&session).await.0, StatusCode::OK);
    let rec = h.records_of("admin.console.login");
    assert_eq!(rec.len(), 1, "{rec:?}");
    assert_eq!(rec[0].decision, attenuo_core::Decision::Allow);
}

/// Round 2, item 7: a store fault while the callback makes the session (a trigger refuses the
/// insert) is answered 500 and audited as a deny, and no session stands.
#[tokio::test]
async fn a_store_fault_when_a_sign_in_makes_its_session_is_audited() {
    let h = H::start().await;
    add_trigger(
        &h,
        "refuse_session",
        "BEFORE INSERT ON console_sessions BEGIN SELECT RAISE(ABORT, 'a test fault'); END;",
    );
    let (st, code, _) = h.sign_in_refused().await;
    assert_eq!(
        (st, code.as_str()),
        (StatusCode::INTERNAL_SERVER_ERROR, "server_error")
    );
    drop_trigger(&h, "refuse_session");
    assert_eq!(h.live().await, 0);
    let rec = h.records_of("admin.console.login");
    assert_eq!(rec.len(), 1, "the fault was not audited");
    assert_eq!(rec[0].decision, attenuo_core::Decision::Deny);
    assert_eq!(rec[0].reason, "server_error");
}

/// Round 2, item 6: a sign-in whose `auth_time` is more than a minute ahead of the server's
/// clock is refused, audited.
#[tokio::test]
async fn a_sign_in_from_the_future_is_refused() {
    let h = H::start().await;
    h.idp.claims(|c| {
        let iat = c["iat"].as_i64().unwrap();
        c.insert("auth_time".into(), json!(iat + 3600));
    });
    let (st, code, text) = h.sign_in_refused().await;
    assert_eq!(
        (st, code.as_str()),
        (StatusCode::BAD_REQUEST, "console_login_id_token_invalid")
    );
    assert!(text.contains("auth_time_in_the_future"), "{text}");
    assert_eq!(h.live().await, 0);
    let rec = h.records_of("admin.console.login");
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].decision, attenuo_core::Decision::Deny);
    assert_eq!(rec[0].reason, "console_login_id_token_invalid");
}

/// Round 2, item 4: one caller makes at most `REVOCATIONS_PER_MINUTE` revocations
/// a minute (each cancels every sign-in in progress): the next is `429
/// rate_limited` with `Retry-After`, changes nothing and is not counted for another caller;
/// a minute later the caller may again.
#[tokio::test]
async fn revocations_are_rate_limited_per_caller() {
    let h = H::start().await;
    let alice = h.sign_in().await;
    let bearer = || async {
        client()
            .post(h.admin.url(super::super::super::REVOKE_PATH))
            .bearer_auth(ADMIN)
            .json(&json!({"sub": "nobody-0001"}))
            .send()
            .await
            .unwrap()
    };
    for i in 0..super::super::super::REVOCATIONS_PER_MINUTE {
        assert_eq!(bearer().await.status(), StatusCode::OK, "revocation {i}");
    }
    let pending = h.start_login().await;
    let r = bearer().await;
    assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(r.headers().contains_key("retry-after"), "{:?}", r.headers());
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["code"], "rate_limited", "{v}");
    // The refused one cancelled nothing: the sign-in started before it still works.
    let code = h.idp.authorize(&pending.location);
    let r = h
        .callback(
            &[("code", &code), ("state", &pending.state)],
            Some(&pending.login_cookie),
        )
        .await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    // Another caller: a console session.
    let (st, v) = h
        .post_with(
            &alice,
            super::super::super::REVOKE_PATH,
            r#"{"sub": "nobody-0001"}"#,
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let records = h.records_of("admin.console.sessions.revoke").len();
    assert_eq!(
        records,
        usize::try_from(super::super::super::REVOCATIONS_PER_MINUTE).unwrap() + 1
    );
    h.clock.advance(Duration::from_secs(60));
    assert_eq!(bearer().await.status(), StatusCode::OK);
}
