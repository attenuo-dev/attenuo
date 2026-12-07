//! Review round 2 of the step-up (multi-tenancy plan PR 15): an approval grant from a console
//! session needs a recent sign-in, a decline does not; a step-up or a sign-in stands only with
//! its record (a trigger refuses the record), and a commit whose outcome the store could not
//! report is recorded as what it did; a store fault while a sign-in makes its session is
//! audited; a sign-in with an `auth_time` ahead of the clock is refused; revocations are rate
//! limited per caller.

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
