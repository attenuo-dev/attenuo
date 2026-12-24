//! The console's sign-in with `[admin_ui.scim]` on a node of a cluster on Postgres, through its
//! listeners. The database is that of `crate::join_settings::cluster_tests`.

use attenuo_audit::postgres::CommitFault;

use super::provider_tests::fault_tests::{between, digest, refused_block, says, NOT_DONE};
use super::provider_tests::{
    access_tests, records_by, scenarios_tests as scenarios, state_of, told, user, with, Answer,
    Provider, ACTIVATE, BY_REFUSED, CREATE, DEACTIVATE, DELETE, DONE, GROUPS, USERS,
};
use super::*;
use crate::join_settings::cluster_tests::Db;
use crate::join_settings::cluster_tests::Node;
use crate::scim::limits::Step;

/// A node that leads, with its listeners and the test provider; `None` without a database.
pub(super) async fn leader(test: &str) -> Option<(Db, Node, H)> {
    let db = Db::new(test).await?;
    let (node, h) = lead(&db, |_| {}).await;
    Some((db, node, h))
}

/// The same on `db`, with the config of the node changed by `f` and not in its file.
pub(super) async fn lead(db: &Db, f: impl FnOnce(&mut Config)) -> (Node, H) {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualClock::new();
    let secret = format!("s{}", hex::encode(super::super::super::random32()));
    let idp = Idp::start(clock.clone(), &secret).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut cfg = config(dir.path(), addr, &idp.issuer, &secret);
    let key = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.example".into(),
        audience: "attenuo-test".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    });
    let pem = dir.path().join("k1.pem");
    std::fs::write(&pem, key.private_key_pem()).unwrap();
    cfg.issuer.private_key_pem_path = Some(pem);
    cfg.admin_ui.scim = Some(section(UnknownAccountsRule::Refuse));
    // A takeover reads the file again.
    let path = dir.path().join("attenuo.toml");
    std::fs::write(&path, toml::to_string(&cfg).unwrap()).unwrap();
    cfg.source_path = Some(path);
    f(&mut cfg);
    idp_names(&idp, json!(ALICE));
    let node = db.start_with("a", cfg.clone(), clock.clone()).await;
    assert!(node.eventually_serving().await.is_some());
    let h = listen(node.state().clone(), idp, clock, cfg, dir, listener).await;
    (node, h)
}

/// Every step a browser takes, on a node that leads: a sign-in, a request with the session, a
/// step-up, the end of every session, and a refused sign-in of an account that is switched
/// off. Each is a write or a fenced read of the leader, for the term its request came in, and
/// each leaves its record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_console_sign_in_works_on_the_leader_of_a_cluster() {
    let test = "a_console_sign_in_works_on_the_leader_of_a_cluster";
    let Some((db, node, h)) = leader(test).await else {
        return;
    };

    let account = node.as_leader(async { create(&h, ALICE, true) }).await;
    let s = h.sign_in().await;
    assert_eq!(h.whoami(&s).await.0, StatusCode::OK);
    db.assert("(SELECT external_id FROM console_sessions) = 'ext-alice'");
    h.clock.advance(Duration::from_secs(301));
    let r = step_up(&h, &s).await;
    assert_eq!(r.0, StatusCode::SEE_OTHER, "{}", r.2);
    let (st, v) = revoke(&h, r#"{"all": true}"#).await;
    assert_eq!((st, &v["revoked"]), (StatusCode::OK, &json!(1)), "{v}");
    assert!(v["audit_id"].is_string(), "{v}");
    assert_eq!(h.whoami(&s).await.0, StatusCode::UNAUTHORIZED);

    node.as_leader(async { set_active(&h, &account.id, &[false]) })
        .await;
    assert_eq!(as_str(&h.sign_in_refused().await), INACTIVE);
    for (tool, decision, n) in [
        (LOGIN, "allow", 1),
        (LOGIN, "deny", 1),
        (STEP_UP, "allow", 1),
        ("admin.console.sessions.revoke", "allow", 1),
    ] {
        db.assert(&format!(
            "(SELECT count(*) FROM audit WHERE tool = '{tool}' AND decision = '{decision}') = {n}"
        ));
    }
}

/// Everything that the identity provider's calls do on SQLite, on a node that leads: each store
/// call and each record is made in the term of its request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_providers_calls_work_on_the_leader_of_a_cluster() {
    let test = "the_providers_calls_work_on_the_leader_of_a_cluster";
    let Some((db, node, h)) = leader(test).await else {
        return;
    };
    let p = Provider::of(&h).await;
    scenarios::life(&h, &p).await;
    scenarios::repeated(&h, &p).await;
    scenarios::held(&h, &p).await;
    scenarios::creates(&h, &p).await;
    scenarios::at_once(&h, &p).await;
    scenarios::forms(&h, &p).await;
    scenarios::pages(&h, &p).await;
    let foreign = node
        .as_leader(async {
            let new = NewAccount {
                external_id: "foreign".into(),
                user_name: Some("foreign".into()),
                active: true,
                refused: false,
                seen_last_change: None,
            };
            let made = h.state.unscoped_leases().console_create_account(
                "https://other.example",
                &new,
                &bounds(&h),
                now(&h),
            );
            match made.unwrap() {
                AccountCreate::Created { account, .. } => account.id,
                other => panic!("{other:?}"),
            }
        })
        .await;
    scenarios::other_issuer(&h, &p, |_| foreign).await;
    db.assert(
        "(SELECT state = 'active' AND NOT held FROM console_accounts \
         WHERE issuer = 'https://other.example')",
    );

    // Beside the console's sign-in: a callback held at the provider, and a live session.
    let id = p.made(ALICE).await;
    access_tests::off_and_on(&h, &p, &id).await;
    access_tests::signed_out(&h, &p, &id).await;

    // A store that fails is never a success.
    db.run("ALTER TABLE console_accounts RENAME TO away");
    assert_eq!(p.get(USERS).await.status, 500);
    assert_eq!(p.post(&user("x", "x")).await.status, 500);
    assert_eq!(p.set(&id, false).await.status, 500);
    assert_eq!(p.set(&id, true).await.status, 500);
    db.run("ALTER TABLE away RENAME TO console_accounts");
    db.assert("(SELECT count(*) FROM console_accounts WHERE external_id = 'x') = 0");
}

/// The refusals, on a node that leads. They make many accounts, so they have a test of their
/// own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_providers_refused_calls_work_on_the_leader_of_a_cluster() {
    let test = "the_providers_refused_calls_work_on_the_leader_of_a_cluster";
    let Some((_db, _node, h)) = leader(test).await else {
        return;
    };
    let p = Provider::of(&h).await;
    scenarios::refused(&h, &p).await;
}

/// A node that does not lead answers the provider with a 503 before it looks at the token, and
/// changes nothing. The provider then calls the leader, or this node once it leads: it finds the
/// accounts there, and the metrics count them from the first moment on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_that_does_not_lead_sends_the_provider_away() {
    let test = "a_node_that_does_not_lead_sends_the_provider_away";
    let Some((db, a, h)) = leader(test).await else {
        return;
    };
    let on_a = Provider::of(&h).await;
    let id = on_a.made(ALICE).await;
    let group = json!({"displayName": "Staff", "members": [{"value": id}],
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"]});
    let made = on_a.text("POST", GROUPS, &group.to_string()).await;
    assert_eq!(made.status, 201, "{made:?}");
    let b = db.start_with("b", h.cfg.clone(), h.clock.clone()).await;
    let on_b = Provider::on(b.state()).await;
    let at = format!("{USERS}/{id}");
    let refused = [
        on_b.get(&at).await,
        on_b.set(&id, false).await,
        on_b.post(&user("x", "x")).await,
        on_b.get("/scim/v2/Schemas").await,
        on_b.get(GROUPS).await,
        on_b.text("POST", GROUPS, &group.to_string()).await,
        on_b.get("/scim/v2/nothing").await,
        on_b.send("GET", USERS, &[], Vec::new()).await,
    ];
    for r in &refused {
        assert_eq!(r.status, 503, "{r:?}");
        let detail = r.body["detail"].as_str().unwrap();
        assert!(detail.starts_with("not_leader: "), "{detail}");
        assert!(r.headers.contains_key("retry-after"), "{r:?}");
    }
    // The two that would change an account had their number before the gate looked at them.
    assert_eq!(b.state().scim_limits.as_ref().unwrap().calls_arrived(), 2);
    db.assert("(SELECT count(*) FROM console_accounts WHERE state = 'active' AND NOT held) = 1");
    db.assert("(SELECT count(*) FROM audit WHERE tool LIKE 'admin.console.accounts.%') = 1");

    // The first node stops. The files that both read stay.
    let H {
        state,
        oidc,
        console,
        main,
        admin,
        idp: _idp,
        dir: _dir,
        ..
    } = h;
    drop((on_a, oidc, console, main, admin, state, a));
    db.run_out();
    assert!(b.eventually_serving().await.is_some());
    let text = b.state().metrics.render();
    assert!(
        text.contains("attenuo_scim_accounts{state=\"active\"} 1\n"),
        "{text}"
    );
    for line in ["scim_groups 1", "scim_group_members 1"] {
        assert!(text.contains(&format!("attenuo_{line}\n")), "{text}");
    }
    let groups = on_b.get(GROUPS).await;
    assert_eq!(groups.body["Resources"][0]["members"][0]["value"], *id);
    let shown = on_b.get(&at).await;
    assert_eq!((shown.status, &shown.body["active"]), (200, &json!(true)));
    assert_eq!(on_b.set(&id, false).await.status, 200);
    db.assert(
        "(SELECT count(*) FROM audit WHERE tool = 'admin.console.accounts.deactivate' \
         AND originating_subject = 'urn:attenuo:admin:scim:test-idp') = 1",
    );
}

/// People who began to sign in on one node, and whose browsers come back to the next leader. Whoever
/// was taken out of a group or switched off in between gets no session, whether the first node did
/// it or the second one. Whoever was left alone gets one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_in_that_crosses_a_takeover_sees_who_was_taken_out() {
    let test = "a_sign_in_that_crosses_a_takeover_sees_who_was_taken_out";
    let Some((db, a, h)) = leader(test).await else {
        return;
    };
    let p = Provider::of(&h).await;
    // Taken out and switched off by the first node, the same by the second one, and left alone.
    let people = ["out-a", "off-a", "out-b", "off-b", "stays"];
    let mut ids = Vec::new();
    for person in people {
        ids.push(p.made(person).await);
    }
    let members: Vec<Value> = ids.iter().map(|id| json!({ "value": id })).collect();
    let group = json!({"displayName": "Staff", "members": members,
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"]});
    let made = p.text("POST", GROUPS, &group.to_string()).await;
    assert_eq!(made.status, 201, "{made:?}");
    let group = format!("{GROUPS}/{}", made.body["id"].as_str().unwrap());
    let take_out = async |p: &Provider, id: &str| {
        let out = json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "remove", "path": format!("members[value eq \"{id}\"]")}]});
        assert_eq!(p.text("PATCH", &group, &out.to_string()).await.status, 204);
    };

    let mut begun = Vec::new();
    for _ in people {
        let s = h.start_login().await;
        let code = h.idp.authorize(&s.location);
        begun.push((s, code));
    }
    take_out(&p, &ids[0]).await;
    assert_eq!(p.set(&ids[1], false).await.status, 200);

    // The first node stops, and the second one leads.
    let b = db.start_with("b", h.cfg.clone(), h.clock.clone()).await;
    let H {
        state,
        oidc,
        console,
        main,
        admin,
        idp,
        clock,
        cfg,
        dir,
        ..
    } = h;
    drop((p, oidc, console, main, admin, state, a));
    db.run_out();
    assert!(b.eventually_serving().await.is_some());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h = listen(b.state().clone(), idp, clock, cfg, dir, listener).await;
    let p = Provider::of(&h).await;
    take_out(&p, &ids[2]).await;
    assert_eq!(p.set(&ids[3], false).await.status, 200);

    let refusals = [
        Some(AGAIN),
        Some(INACTIVE),
        Some(AGAIN),
        Some(INACTIVE),
        None,
    ];
    for ((person, (s, code)), refusal) in people.iter().zip(&begun).zip(refusals) {
        idp_names(&h.idp, json!(person));
        let query = [("code", code.as_str()), ("state", s.state.as_str())];
        if let Some(refusal) = refusal {
            let r = h.refused(&query, Some(&s.login_cookie)).await;
            assert_eq!(as_str(&r), refusal, "{person}");
        } else {
            let r = h.callback(&query, Some(&s.login_cookie)).await;
            assert_eq!(r.status(), StatusCode::SEE_OTHER, "{person}");
        }
    }
    db.assert("(SELECT array_agg(external_id) FROM console_sessions) = ARRAY['stays']");
    // Someone who was only taken out of the group signs in again.
    idp_names(&h.idp, json!("out-a"));
    let again = h.sign_in().await;
    assert_eq!(h.whoami(&again).await.0, StatusCode::OK);
}

/// The reason of the second record of a change that may have been made.
const NOT_KNOWN: &str = "change_outcome_unknown";
/// A part of the line for access that may have been taken away, with no record of it.
pub(super) const NO_RECORD: &str = "what it did is not known";

/// The faults of the account store of a node that leads.
pub(super) struct Faults<'a> {
    pub(super) h: &'a H,
    pub(super) p: Provider,
}

impl Faults<'_> {
    /// Run `f` at `step` of the next call.
    pub(super) fn at(&self, step: Step, f: impl FnOnce() + Send + 'static) {
        let limits = self.h.state.scim_limits.as_ref().unwrap();
        limits.hooks.lock().unwrap().push((step, Box::new(f)));
    }

    /// The `COMMIT` of the next change of an account meets `fault`.
    pub(super) fn next(&self, fault: CommitFault) {
        self.next_after(fault, || {});
    }

    /// The same, with `f` run just before it, after the first look.
    pub(super) fn next_after(&self, fault: CommitFault, f: impl FnOnce() + Send + 'static) {
        let state = self.h.state.clone();
        self.at(Step::Write, move || {
            f();
            state
                .unscoped_leases()
                .as_any()
                .downcast_ref::<attenuo_audit::PostgresLeaseStore>()
                .expect("a store on Postgres")
                .fail_next_write_commit(fault);
        });
    }

    /// The same, and the accounts are away when the call looks at them again.
    fn next_and_away(&self, fault: CommitFault, db: &Arc<Db>) {
        self.next(fault);
        let db = db.clone();
        self.at(Step::SecondLook, move || {
            db.run("ALTER TABLE console_accounts RENAME TO away");
        });
    }

    /// The accounts are away at the first look of the next call, and back when its change meets
    /// `fault`.
    fn next_with_no_first_look(&self, db: &Arc<Db>, fault: CommitFault) {
        db.run("ALTER TABLE console_accounts RENAME TO away");
        let db = db.clone();
        self.next_after(fault, move || {
            db.run("ALTER TABLE away RENAME TO console_accounts");
        });
    }

    /// Whether the last call came past every step that was set for it.
    pub(super) fn all_ran(&self) -> bool {
        let limits = self.h.state.scim_limits.as_ref().unwrap();
        let left = std::mem::take(&mut *limits.hooks.lock().unwrap());
        left.is_empty()
    }

    /// The records of the person after the first `n`.
    async fn after(&self, person: &str, n: usize) -> Vec<(String, String, String)> {
        let all = records_by(self.h, &digest(self.h, person)).await;
        all[n..].to_vec()
    }

    /// A `PATCH` that says `active: false` and is refused.
    async fn refused_patch(&self, id: &str) -> Answer {
        let bad = json!([{"op": "replace", "path": "active", "value": false}, {"op": "remove"}]);
        self.p.patch(id, bad).await
    }

    /// A create for a person who may have an account, with `active: false`.
    async fn create_off(&self, person: &str) -> Answer {
        let new = with(user(person, person), "active", json!(false));
        self.p.post(&new).await
    }
}

/// The store made the change and its answer was lost. The provider gets an error and sends the call
/// again. The log has the records of a change that was made, with the reason of the call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_whose_answer_was_lost_has_its_records() {
    let test = "a_change_whose_answer_was_lost_has_its_records";
    let Some((_db, _node, h)) = leader(test).await else {
        return;
    };
    let f = Faults {
        h: &h,
        p: Provider::of(&h).await,
    };
    let lost = |a: Answer| {
        assert_eq!(a.status, 500, "{a:?}");
        assert!(f.all_ran());
    };
    let arm = || f.next(CommitFault::ErrorAfterCommit);

    arm();
    lost(f.p.post(&user("on", "on")).await);
    assert_eq!(state_of(&h, "on").await, ("active".into(), false));
    assert_eq!(f.after("on", 0).await, told(&[(CREATE, "allow", DONE)]));
    // The last record says whether the person may sign in.
    arm();
    lost(f.create_off("off").await);
    assert_eq!(state_of(&h, "off").await, ("inactive".into(), false));
    assert_eq!(
        f.after("off", 0).await,
        told(&[(CREATE, "allow", DONE), (DEACTIVATE, "allow", DONE)])
    );

    let id = f.p.made("both").await;
    arm();
    lost(f.p.set(&id, false).await);
    assert_eq!(state_of(&h, "both").await, ("inactive".into(), false));
    arm();
    lost(f.p.set(&id, true).await);
    assert_eq!(state_of(&h, "both").await, ("active".into(), false));
    arm();
    lost(f.refused_patch(&id).await);
    assert_eq!(state_of(&h, "both").await, ("active".into(), true));
    // The same call again changes nothing, so it has no record.
    arm();
    lost(f.refused_patch(&id).await);
    assert_eq!(f.p.set(&id, true).await.status, 200);
    arm();
    lost(f.create_off("both").await);
    assert_eq!(state_of(&h, "both").await, ("active".into(), true));
    arm();
    lost(f.p.delete(&id).await);
    assert_eq!(state_of(&h, "both").await, ("deleted".into(), false));
    assert_eq!(f.p.delete(&id).await.status, 404);
    assert_eq!(
        f.after("both", 1).await,
        told(&[
            (DEACTIVATE, "allow", DONE),
            (ACTIVATE, "allow", DONE),
            (DEACTIVATE, "allow", BY_REFUSED),
            (ACTIVATE, "allow", DONE),
            (DEACTIVATE, "allow", BY_REFUSED),
            (DELETE, "allow", DONE),
        ])
    );
}

/// The store failed at a change that gives access, whose record is written. The second record says
/// that the change was not made only when the database answered that it took it back. It says that
/// this is not known when the connection was lost, whatever the account looks like then, and when
/// the account cannot be looked at.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_that_may_not_have_been_made_says_what_is_known() {
    let test = "a_change_that_may_not_have_been_made_says_what_is_known";
    let Some((db, _node, h)) = leader(test).await else {
        return;
    };
    let db = Arc::new(db);
    let f = Faults {
        h: &h,
        p: Provider::of(&h).await,
    };
    let back = || db.run("ALTER TABLE away RENAME TO console_accounts");
    let id = f.p.made("off").await;
    assert_eq!(f.p.set(&id, false).await.status, 200);
    let n = f.after("off", 0).await.len();
    let mut said = Vec::new();

    for (person, fault, reason) in [
        ("a", CommitFault::ServerRefused, NOT_DONE),
        ("b", CommitFault::LostBeforeCommit, NOT_KNOWN),
    ] {
        f.next(fault);
        assert_eq!(f.p.post(&user(person, person)).await.status, 500);
        assert!(f.all_ran());
        db.assert(&format!(
            "(SELECT count(*) FROM console_accounts WHERE external_id = '{person}') = 0"
        ));
        assert_eq!(
            f.after(person, 0).await,
            told(&[(CREATE, "allow", DONE), (CREATE, "deny", reason)])
        );
        f.next(fault);
        assert_eq!(f.p.set(&id, true).await.status, 500);
        assert!(f.all_ran());
        assert_eq!(state_of(&h, "off").await, ("inactive".into(), false));
        said.extend([(ACTIVATE, "allow", DONE), (ACTIVATE, "deny", reason)]);
        assert_eq!(f.after("off", n).await, told(&said), "{person}");
    }

    // Another call changes the account before the second look. It is not taken for this one.
    f.next(CommitFault::LostBeforeCommit);
    let (state, of) = (h.state.clone(), id.clone());
    f.at(Step::SecondLook, move || {
        refused_block(&crate::scim::accounts::Accounts::of(&state).unwrap(), &of);
    });
    assert_eq!(f.p.set(&id, true).await.status, 500);
    assert!(f.all_ran());
    assert_eq!(state_of(&h, "off").await, ("inactive".into(), true));
    said.extend([
        (ACTIVATE, "allow", DONE),
        (DEACTIVATE, "allow", BY_REFUSED),
        (ACTIVATE, "deny", NOT_KNOWN),
    ]);
    assert_eq!(f.after("off", n).await, told(&said));

    // The change was made, and nobody can look.
    f.next_and_away(CommitFault::ErrorAfterCommit, &db);
    assert_eq!(f.p.set(&id, true).await.status, 500);
    assert!(f.all_ran());
    back();
    said.extend([(ACTIVATE, "allow", DONE), (ACTIVATE, "deny", NOT_KNOWN)]);
    assert_eq!(f.after("off", n).await, told(&said));
    f.next_and_away(CommitFault::ErrorAfterCommit, &db);
    assert_eq!(f.p.post(&user("c", "c")).await.status, 500);
    assert!(f.all_ran());
    back();
    assert_eq!(state_of(&h, "c").await, ("active".into(), false));
    assert_eq!(
        f.after("c", 0).await,
        told(&[(CREATE, "allow", DONE), (CREATE, "deny", NOT_KNOWN)])
    );
}

/// The `COMMIT` of the record that comes first went through and its answer was lost. The log has the
/// record, and nothing is changed without knowing that. So a second record says that the change was
/// not made, for a create and for an activate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_record_that_may_be_in_the_log_has_a_second_one() {
    let test = "a_first_record_that_may_be_in_the_log_has_a_second_one";
    let Some((db, _node, h)) = leader(test).await else {
        return;
    };
    let p = Provider::of(&h).await;
    let trail = async |person: &str| records_by(&h, &digest(&h, person)).await;
    let id = p.made("off").await;
    assert_eq!(p.set(&id, false).await.status, 200);
    let mut said = vec![(CREATE, "allow", DONE), (DEACTIVATE, "allow", DONE)];
    let not_recorded = |a: &Answer| {
        assert_eq!(a.status, 503, "{a:?}");
        let detail = a.body["detail"].as_str().unwrap();
        assert!(detail.starts_with("admin_action_not_audited: "), "{detail}");
    };
    let audit = h.state.unscoped_audit().as_any();
    let audit = audit
        .downcast_ref::<attenuo_audit::PostgresAudit>()
        .expect("a log on Postgres");

    // Whether the store then finds the record or cannot even look for it.
    for (n, answers) in [true, false].into_iter().enumerate() {
        let person = format!("new-{n}");
        audit.fail_next_commit(CommitFault::ErrorAfterCommit, answers);
        not_recorded(&p.post(&user(&person, &person)).await);
        db.assert(&format!(
            "(SELECT count(*) FROM console_accounts WHERE external_id = '{person}') = 0"
        ));
        assert_eq!(
            trail(&person).await,
            told(&[(CREATE, "allow", DONE), (CREATE, "deny", NOT_DONE)])
        );
        audit.fail_next_commit(CommitFault::ErrorAfterCommit, answers);
        not_recorded(&p.set(&id, true).await);
        assert_eq!(state_of(&h, "off").await, ("inactive".into(), false));
        said.extend([(ACTIVATE, "allow", DONE), (ACTIVATE, "deny", NOT_DONE)]);
        assert_eq!(trail("off").await, told(&said));
    }

    // The call blocks as any refused one, and the record of that is the last one.
    assert_eq!(p.set(&id, true).await.status, 200);
    audit.fail_next_commit(CommitFault::ErrorAfterCommit, true);
    let both = json!([
        {"op": "replace", "path": "active", "value": false},
        {"op": "replace", "path": "active", "value": true},
    ]);
    not_recorded(&p.patch(&id, both).await);
    assert_eq!(state_of(&h, "off").await, ("active".into(), true));
    said.extend([
        (ACTIVATE, "allow", DONE),
        (ACTIVATE, "allow", DONE),
        (ACTIVATE, "deny", NOT_DONE),
        (DEACTIVATE, "allow", BY_REFUSED),
    ]);
    assert_eq!(trail("off").await, told(&said));

    // A record that is not in the log for certain has no second one.
    audit.fail_next_commit(CommitFault::ServerRefused, true);
    not_recorded(&p.post(&user("refused", "refused")).await);
    assert_eq!(trail("refused").await, told(&[]));

    // The same calls again, with a log that answers.
    assert_eq!(p.set(&id, true).await.status, 200);
    assert_eq!(p.post(&user("new-0", "new-0")).await.status, 201);
}

/// The store failed at a call that takes access away, and what it did cannot be told: there is no
/// record that could be wrong, and the server's log has a line. When the database answered that it
/// took the change back, there is neither.
#[tokio::test]
async fn a_block_that_may_have_been_made_has_a_line_in_the_log() {
    let test = "a_block_that_may_have_been_made_has_a_line_in_the_log";
    let Some((db, _node, h)) = leader(test).await else {
        return;
    };
    let db = Arc::new(db);
    let f = Faults {
        h: &h,
        p: Provider::of(&h).await,
    };
    let back = || db.run("ALTER TABLE away RENAME TO console_accounts");
    let (_guard, log) = crate::scim::listener_tests::debug_lines();
    let lines = || log().matches(NO_RECORD).count();
    let mut id = f.p.made("ann").await;
    let mut n = 1;

    // Taken back for certain: nothing to say.
    f.next(CommitFault::ServerRefused);
    assert_eq!(f.p.set(&id, false).await.status, 500);
    f.next(CommitFault::ServerRefused);
    assert_eq!(f.refused_patch(&id).await.status, 500);
    f.next(CommitFault::ServerRefused);
    assert_eq!(f.create_off("ann").await.status, 500);
    f.next(CommitFault::ServerRefused);
    assert_eq!(f.p.delete(&id).await.status, 500);
    assert!(f.all_ran());
    assert_eq!(state_of(&h, "ann").await, ("active".into(), false));
    assert_eq!((lines(), f.after("ann", n).await.len()), (0, 0));

    // Each way to take access away, made and lost, with the accounts away afterwards.
    for way in 0..4 {
        f.next_and_away(CommitFault::ErrorAfterCommit, &db);
        let a = match way {
            0 => f.p.set(&id, false).await,
            1 => f.refused_patch(&id).await,
            2 => f.create_off("ann").await,
            _ => f.p.delete(&id).await,
        };
        assert_eq!(a.status, 500, "{way}: {a:?}");
        assert!(f.all_ran(), "{way}");
        back();
        assert_ne!(state_of(&h, "ann").await, ("active".into(), false), "{way}");
        assert_eq!(lines(), way + 1, "{way}");
        assert_eq!(f.after("ann", n).await, told(&[]), "{way}");
        if way < 3 {
            assert_eq!(f.p.set(&id, true).await.status, 200, "{way}");
            n += 1;
        }
    }
    id = f.p.made("ben").await;

    // Not made, as far as the account shows, or made and lifted by another call since.
    f.next(CommitFault::LostBeforeCommit);
    assert_eq!(f.p.set(&id, false).await.status, 500);
    assert_eq!((f.all_ran(), lines()), (true, 5));
    for way in 0..2 {
        f.next(CommitFault::ErrorAfterCommit);
        let (state, of) = (h.state.clone(), id.clone());
        f.at(Step::SecondLook, move || {
            let accounts = crate::scim::accounts::Accounts::of(&state).unwrap();
            accounts.update(&of, &says(true), true, None).unwrap();
        });
        let a = if way == 0 {
            f.p.set(&id, false).await
        } else {
            f.create_off("ben").await
        };
        assert_eq!((a.status, f.all_ran()), (500, true));
        assert_eq!(state_of(&h, "ben").await, ("active".into(), false));
        assert_eq!(lines(), 6 + way);
    }
    // The last record says that the person may sign in, which is so.
    assert_eq!(
        f.after("ben", 1).await,
        told(&[(ACTIVATE, "allow", DONE), (ACTIVATE, "allow", DONE)])
    );

    // The first look failed. A block shows in the account, and a delete does not.
    f.next_with_no_first_look(&db, CommitFault::ErrorAfterCommit);
    assert_eq!(f.p.set(&id, false).await.status, 500);
    assert_eq!((f.all_ran(), lines()), (true, 7));
    assert_eq!(
        f.after("ben", 3).await,
        told(&[(DEACTIVATE, "allow", DONE)])
    );
    f.next_with_no_first_look(&db, CommitFault::ErrorAfterCommit);
    assert_eq!(f.p.delete(&id).await.status, 500);
    assert_eq!((f.all_ran(), lines()), (true, 8));
    assert_eq!(state_of(&h, "ben").await, ("deleted".into(), false));
    assert_eq!(f.after("ben", 4).await, told(&[]));
    // Nobody is named in the line.
    assert!(!log().contains("ann") && !log().contains("ben"));
}

/// [`a_block_after_the_look_is_not_lifted`](super::provider_tests::fault_tests) on Postgres.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_after_the_look_is_not_lifted_on_the_leader() {
    let test = "a_block_after_the_look_is_not_lifted_on_the_leader";
    let Some((_db, _node, h)) = leader(test).await else {
        return;
    };
    let p = Provider::of(&h).await;
    let id = p.made("ann").await;
    assert_eq!(p.set(&id, false).await.status, 200);
    between(&h, refused_block, &id);
    let a = p.set(&id, true).await;
    assert_eq!((a.status, a.body.get("scimType")), (409, None));
    assert_eq!(state_of(&h, "ann").await, ("inactive".into(), true));
    let all = records_by(&h, &digest(&h, "ann")).await;
    assert_eq!(all.last(), told(&[(ACTIVATE, "deny", NOT_DONE)]).last());
}
