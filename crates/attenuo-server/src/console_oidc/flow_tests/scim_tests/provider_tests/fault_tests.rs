//! What happens when the store or the audit log fails (ADR-0045 section 8). A trigger or a table
//! that is not there is the fault.

use super::*;
use crate::scim::accounts::Accounts;
use crate::scim::limits::Step;
use crate::scim::read::UserCall;
use crate::scim::ScimError;

/// The refused change of a record that was written first.
pub(in super::super) const NOT_DONE: &str = "change_not_applied";
pub(super) const UNAUDITED: &str = "attenuo_admin_actions_unaudited_total";

/// Run `sql` on the server's database, beside the server.
pub(super) fn sql(h: &H, sql: &str) {
    rusqlite::Connection::open(h.dir.path().join("audit.sqlite"))
        .unwrap()
        .execute_batch(sql)
        .unwrap();
}

pub(in super::super) fn digest(h: &H, person: &str) -> String {
    crate::scim::accounts::records_digest(&h.idp.issuer, person)
}

/// A 500 that does not say why.
pub(super) fn assert_fault(a: &Answer, what: &str) {
    assert_eq!(a.status, 500, "{what}: {a:?}");
    let detail = a.body["detail"].as_str().unwrap();
    assert!(detail.starts_with("server_error: "), "{what}: {detail}");
    assert!(!detail.contains("console_accounts"), "{what}: {detail}");
}

/// Point 7: with the store away every call answers 500, and nothing changed.
#[tokio::test]
async fn a_store_that_fails_is_never_a_success() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let p = Provider::of(&h).await;
    let on = p.made("on").await;
    let off = p.made("off").await;
    assert_eq!(p.set(&off, false).await.status, 200);
    let records = log_length(&h).await;
    sql(&h, "ALTER TABLE console_accounts RENAME TO away");
    for id in [&on, &off] {
        assert_fault(&p.get(&format!("{USERS}/{id}")).await, "show");
        assert_fault(&p.set(id, true).await, "on");
        assert_fault(&p.set(id, false).await, "off");
        assert_fault(&p.put(id, &user("on", "x")).await, "a new name");
        assert_fault(&p.delete(id).await, "delete");
    }
    assert_fault(&p.get(USERS).await, "list");
    assert_fault(&p.list(&[("filter", "userName eq \"a\"")]).await, "filter");
    for active in [true, false] {
        let new = with(user("new", "new"), "active", json!(active));
        assert_fault(&p.post(&new).await, "create");
    }
    // A sign-in is not let in either.
    assert_ne!(h.sign_in_refused().await.0, StatusCode::SEE_OTHER);
    sql(&h, "ALTER TABLE away RENAME TO console_accounts");
    assert_eq!(state_of(&h, "on").await, is("active", false));
    assert_eq!(state_of(&h, "off").await, is("inactive", false));
    assert_eq!(accounts(&h).await.len(), 2);
    let calls: Vec<_> = records_by(&h, &digest(&h, "new")).await;
    assert_eq!(calls, told(&[]));
    // One record more: the refused sign-in.
    assert_eq!(log_length(&h).await, records + 1);
}

/// A change that gives access is recorded before it is made. When the store then fails, a second
/// record says so.
#[tokio::test]
async fn a_change_that_was_recorded_and_not_made_has_a_second_record() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let p = Provider::of(&h).await;
    let off = p.made("off").await;
    assert_eq!(p.set(&off, false).await.status, 200);
    let on = p.made("on").await;
    sql(
        &h,
        "CREATE TRIGGER no_insert BEFORE INSERT ON console_accounts \
         BEGIN SELECT RAISE(ABORT, 'a test fault'); END; \
         CREATE TRIGGER no_update BEFORE UPDATE ON console_accounts \
         BEGIN SELECT RAISE(ABORT, 'a test fault'); END;",
    );
    assert_fault(&p.post(&user("new", "new")).await, "create");
    assert_eq!(
        records_by(&h, &digest(&h, "new")).await,
        told(&[(CREATE, "allow", DONE), (CREATE, "deny", NOT_DONE)])
    );
    assert_fault(&p.set(&off, true).await, "activate");
    assert_eq!(
        trail(&h, "off").await,
        told(&[
            (CREATE, "allow", DONE),
            (DEACTIVATE, "allow", DONE),
            (ACTIVATE, "allow", DONE),
            (ACTIVATE, "deny", NOT_DONE),
        ])
    );
    // What takes access away is recorded after it, so a block that was not made has no record.
    assert_fault(&p.set(&on, false).await, "deactivate");
    assert_fault(&p.delete(&on).await, "delete");
    let gone = with(user("someone-else", "x"), "active", json!(false));
    assert_fault(&p.put(&on, &gone).await, "refused put");
    assert_eq!(trail(&h, "on").await, told(&[(CREATE, "allow", DONE)]));
    sql(&h, "DROP TRIGGER no_insert; DROP TRIGGER no_update;");
    assert_eq!(state_of(&h, "off").await, is("inactive", false));
    assert_eq!(state_of(&h, "on").await, is("active", false));
}

/// With an audit log that takes no record: what takes access away stands and is counted, and what
/// gives access is not done, and still blocks when it says so.
#[tokio::test]
async fn access_is_taken_away_without_a_record_and_never_given_without_one() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let p = Provider::of(&h).await;
    let alice = p.made(ALICE).await;
    let session = h.sign_in().await;
    for person in ["off", "held", "both", "renamed", "gone", "there"] {
        p.made(person).await;
    }
    let mut ids = HashMap::new();
    for a in accounts(&h).await {
        ids.insert(
            a["external_id"].as_str().unwrap().to_owned(),
            a["id"].as_str().unwrap().to_owned(),
        );
    }
    let refused_off = json!([
        {"op": "replace", "path": "active", "value": false},
        {"op": "remove"},
    ]);
    assert_eq!(p.set(&ids["off"], false).await.status, 200);
    assert_eq!(p.patch(&ids["held"], refused_off).await.status, 400);
    let records = log_length(&h).await;
    sql(
        &h,
        "CREATE TRIGGER no_record BEFORE INSERT ON audit \
         WHEN NEW.tool LIKE 'admin.console.accounts.%' \
         BEGIN SELECT RAISE(ABORT, 'a test fault'); END;",
    );
    let not_recorded = |a: &Answer, what: &str| {
        assert_eq!(a.status, 503, "{what}: {a:?}");
        let detail = a.body["detail"].as_str().unwrap();
        assert!(detail.contains("audit"), "{what}: {detail}");
    };

    // Taken away.
    assert_eq!(p.set(&alice, false).await.status, 200);
    assert_eq!(h.whoami(&session).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(state_of(&h, ALICE).await, is("inactive", false));
    assert_eq!(p.delete(&ids["gone"]).await.status, 204);
    assert_eq!(state_of(&h, "gone").await, is("deleted", false));
    let there = with(user("there", "x"), "active", json!(false));
    assert_eq!(p.post(&there).await.status, 409);
    assert_eq!(state_of(&h, "there").await, is("active", true));
    let count = |tool: &str| sample(&h, &format!("{UNAUDITED}{{tool=\"{tool}\"}}"));
    assert!((count(DEACTIVATE) - 2.0).abs() < 0.5);
    assert!((count(DELETE) - 1.0).abs() < 0.5);

    // Not given.
    for active in [true, false] {
        let new = with(user("new", "new"), "active", json!(active));
        not_recorded(&p.post(&new).await, "create");
    }
    assert!(accounts(&h).await.iter().all(|a| a["external_id"] != "new"));
    not_recorded(&p.set(&ids["off"], true).await, "activate");
    let whole = with(user("off", "new-name"), "active", json!(true));
    not_recorded(&p.put(&ids["off"], &whole).await, "activate and rename");
    assert_eq!(state_of(&h, "off").await, is("inactive", false));
    assert_eq!(seen(&h, "off").await["user_name"], name_of("off"));
    not_recorded(&p.set(&ids["held"], true).await, "clear the mark");
    assert_eq!(state_of(&h, "held").await, is("active", true));
    let both = json!([
        {"op": "replace", "path": "active", "value": false},
        {"op": "replace", "path": "active", "value": true},
    ]);
    not_recorded(&p.patch(&ids["both"], both).await, "off and on");
    assert_eq!(state_of(&h, "both").await, is("active", true));

    // What needs no record is done.
    let a = p.put(&ids["renamed"], &user("renamed", "new-name")).await;
    assert_eq!((a.status, &a.body["userName"]), (200, &json!("new-name")));
    assert_eq!(log_length(&h).await, records);

    // The provider sends it again when the log is back.
    sql(&h, "DROP TRIGGER no_record");
    assert_eq!(p.set(&ids["off"], true).await.status, 200);
    assert_eq!(state_of(&h, "off").await, is("active", false));
    assert_eq!(p.post(&user("new", "new")).await.status, 201);
}

/// Signs with a key of its own, until it is switched off.
struct Switched {
    key: ring::signature::Ed25519KeyPair,
    off: std::sync::atomic::AtomicBool,
}

impl attenuo_token::ExternalSigner for Switched {
    fn backend(&self) -> &'static str {
        "test"
    }
    fn public_key(&self) -> Result<attenuo_token::VerifyingKey, attenuo_token::TokenError> {
        use ring::signature::KeyPair as _;
        attenuo_token::VerifyingKey::from_ed25519(
            self.key.public_key().as_ref().try_into().unwrap(),
        )
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, attenuo_token::SignerError> {
        if self.off.load(std::sync::atomic::Ordering::SeqCst) {
            let kind = attenuo_token::SignerErrorKind::Unavailable;
            return Err(attenuo_token::SignerError::new("test", kind, "off"));
        }
        Ok(self.key.sign(message).as_ref().to_vec())
    }
}

/// Bring the audit log to its bound of records without a checkpoint, with a signer that is away.
/// The answer to the first create that was not recorded.
pub(super) async fn at_the_bound(h: &H, p: &Provider, every: u64) -> Answer {
    let pkcs8 =
        ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    let signer = Arc::new(Switched {
        key: ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap(),
        off: false.into(),
    });
    let config = attenuo_token::IssuerConfig {
        issuer: "https://attenuo.example".into(),
        audience: "attenuo-test".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    };
    let issuer = attenuo_token::Issuer::with_external_signer(config, signer.clone()).unwrap();
    let state = h.state.clone();
    tokio::task::spawn_blocking(move || {
        let audit = state.unscoped_audit();
        audit
            .set_checkpoint_signer(issuer.detached_signer())
            .unwrap();
    })
    .await
    .unwrap();
    signer.off.store(true, std::sync::atomic::Ordering::SeqCst);

    for filled in 0..4 * every {
        let person = format!("fill-{filled}");
        let a = p.post(&user(&person, &person)).await;
        if a.status != 201 {
            assert!(accounts(h).await.iter().all(|a| a["external_id"] != person));
            return a;
        }
    }
    panic!("the log has no bound");
}

/// While the signer is away and the log is at its bound, the record of access that was taken away
/// uses the slack, and nothing else does: not a create, not an activate, and not a block of a
/// person who was blocked already. So the provider cannot spend the slack with calls that change
/// nothing for anybody.
#[tokio::test]
async fn only_access_that_was_there_uses_the_slack_when_it_is_taken_away() {
    const EVERY: u64 = 6;
    let h = start(UnknownAccountsRule::Refuse).await;
    let h = restart(h, |c| c.audit.checkpoint_every = EVERY).await;
    let p = Provider::of(&h).await;
    let mut ids = HashMap::new();
    for person in [ALICE, "refused", "gone", "off"] {
        ids.insert(person, p.made(person).await);
    }
    assert_eq!(p.set(&ids["off"], false).await.status, 200);
    let session = h.sign_in().await;

    let refused = at_the_bound(&h, &p, EVERY).await;
    let not_recorded = |a: &Answer| {
        assert_eq!(a.status, 503, "{a:?}");
        let detail = a.body["detail"].as_str().unwrap();
        assert!(detail.starts_with("admin_action_not_audited: "), "{detail}");
    };
    not_recorded(&refused);
    not_recorded(&p.set(&ids["off"], true).await);
    assert_eq!(state_of(&h, "off").await, is("inactive", false));
    let at_the_bound = log_length(&h).await;

    // Twice the slack of blocks of a person who is blocked. Each changes the mark, and none has a
    // record in the log.
    let there = with(user("off", "x"), "active", json!(false));
    for _ in 0..EVERY {
        assert_eq!(p.post(&there).await.status, 409);
        assert_eq!(state_of(&h, "off").await, is("inactive", true));
        assert_eq!(p.set(&ids["off"], false).await.status, 200);
        assert_eq!(state_of(&h, "off").await, is("inactive", false));
    }
    assert_eq!(log_length(&h).await, at_the_bound);
    let name = |tool: &str| format!("{UNAUDITED}{{tool=\"{tool}\"}}");
    let without = u32::try_from(2 * EVERY).unwrap();
    assert!((sample(&h, &name(DEACTIVATE)) - f64::from(without)).abs() < 0.5);

    // The slack is still there for people who could sign in: a block, a refused call that blocks,
    // a delete.
    assert_eq!(p.set(&ids[ALICE], false).await.status, 200);
    assert_eq!(h.whoami(&session).await.0, StatusCode::UNAUTHORIZED);
    let there = with(user("refused", "x"), "active", json!(false));
    assert_eq!(p.post(&there).await.status, 409);
    assert_eq!(p.delete(&ids["gone"]).await.status, 204);
    assert_eq!(log_length(&h).await, at_the_bound + 3);
    for (person, tool, reason) in [
        (ALICE, DEACTIVATE, DONE),
        ("refused", DEACTIVATE, BY_REFUSED),
        ("gone", DELETE, DONE),
    ] {
        assert_eq!(
            trail(&h, person).await.last(),
            told(&[(tool, "allow", reason)]).last(),
            "{person}"
        );
    }
    assert!((sample(&h, &name(DEACTIVATE)) - f64::from(without)).abs() < 0.5);
    assert!(sample(&h, &name(DELETE)).abs() < 0.5);
}

/// A person who has no account and a session, as `unknown_accounts = "allow"` lets one have: the
/// record of the refused create that ends the session uses the slack too.
#[tokio::test]
async fn a_session_that_a_refused_create_ends_uses_the_slack() {
    const EVERY: u64 = 6;
    let h = start(UnknownAccountsRule::Allow).await;
    let h = restart(h, |c| c.audit.checkpoint_every = EVERY).await;
    let p = Provider::of(&h).await;
    p.made("holder").await;
    let session = h.sign_in().await;
    at_the_bound(&h, &p, EVERY).await;
    let records = log_length(&h).await;

    // The name is in use, so there is no account to block.
    let new = with(user(ALICE, &name_of("holder")), "active", json!(false));
    assert_eq!(p.post(&new).await.refusal(), (409, Some("uniqueness")));
    assert_eq!(h.whoami(&session).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        records_by(&h, &digest(&h, ALICE)).await,
        told(&[(DEACTIVATE, "allow", BY_REFUSED)])
    );
    // The same call again ends nothing.
    assert_eq!(p.post(&new).await.status, 409);
    assert_eq!(log_length(&h).await, records + 1);
}

/// A call of the provider on the account with the id, or the `externalId`.
pub(in super::super) type Call = fn(&Accounts<'_>, &str);

/// Make `call` on `of` between the look and the write of the next call.
pub(in super::super) fn between(h: &H, call: Call, of: &str) {
    let (state, of) = (h.state.clone(), of.to_owned());
    let hook = move || call(&Accounts::of(&state).unwrap(), &of);
    let limits = h.state.scim_limits.as_ref().unwrap();
    limits
        .hooks
        .lock()
        .unwrap()
        .push((Step::Write, Box::new(hook)));
}

pub(in super::super) fn says(active: bool) -> UserCall {
    UserCall {
        active: vec![active],
        ..UserCall::default()
    }
}

/// An accepted block.
fn block(accounts: &Accounts<'_>, id: &str) {
    accounts.update(id, &says(false), true, None).unwrap();
}

/// A block in a call that is refused.
pub(in super::super) fn refused_block(accounts: &Accounts<'_>, id: &str) {
    let why = ScimError::new(StatusCode::BAD_REQUEST, None, "a test");
    assert!(accounts.update(id, &says(false), true, Some(why)).is_err());
}

/// A create of the person, and the delete of what it made.
fn create_and_delete(accounts: &Accounts<'_>, external_id: &str) {
    let new = UserCall {
        external_id: Some(external_id.to_owned()),
        user_name: Some(name_of(external_id)),
        ..UserCall::default()
    };
    let made = accounts.create(&new, None).unwrap();
    accounts.delete(&made.id).unwrap();
}

/// Another call that takes access away comes between the look and the write of one that gives it.
/// The access stays away, whatever the account was at the look; a second record says that the
/// change was not made, and the answer tells the provider to send the call again.
#[tokio::test]
async fn a_block_after_the_look_is_not_lifted() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let p = Provider::of(&h).await;
    let overtaken = |a: &Answer| {
        assert_eq!(a.refusal(), (409, None), "{a:?}");
        let detail = a.body["detail"].as_str().unwrap();
        assert!(detail.contains("send the call again"), "{detail}");
    };
    // The last two records of the person.
    let end = |trail: Vec<(String, String, String)>| trail[trail.len() - 2..].to_vec();
    let not_made = |tool: &str| told(&[(tool, "deny", NOT_DONE)]);

    for (person, held) in [("inactive", false), ("held", true)] {
        for call in [block as Call, refused_block as Call] {
            let id = match accounts(&h)
                .await
                .iter()
                .find(|a| a["external_id"] == person)
            {
                Some(a) => a["id"].as_str().unwrap().to_owned(),
                None => p.made(person).await,
            };
            assert_eq!(p.set(&id, true).await.status, 200);
            if held {
                let bad = json!([{"op": "replace", "path": "active", "value": false},
                    {"op": "remove"}]);
                assert_eq!(p.patch(&id, bad).await.status, 400);
            } else {
                assert_eq!(p.set(&id, false).await.status, 200);
            }
            between(&h, call, &id);
            overtaken(&p.set(&id, true).await);
            let now = state_of(&h, person).await;
            assert_ne!(now, is("active", false), "{person}");
            let last = end(trail(&h, person).await);
            assert_eq!(last[1..], not_made(ACTIVATE), "{person}");
            // A PUT is no way round it.
            between(&h, call, &id);
            let whole = with(user(person, &name_of(person)), "active", json!(true));
            overtaken(&p.put(&id, &whole).await);
            assert_eq!(state_of(&h, person).await, now, "{person}");
            // The call that is sent again finds the account as it is.
            assert_eq!(p.set(&id, true).await.status, 200, "{person}");
            assert_eq!(state_of(&h, person).await, is("active", false));
        }
    }

    // Deleted at the look, and signed out once more before the write.
    let id = p.made("deleted").await;
    assert_eq!(p.delete(&id).await.status, 204);
    between(&h, create_and_delete, "deleted");
    overtaken(&p.post(&user("deleted", &name_of("deleted"))).await);
    assert_eq!(state_of(&h, "deleted").await, is("deleted", false));
    let last = end(trail(&h, "deleted").await);
    assert_eq!(
        last,
        told(&[(DELETE, "allow", DONE), (CREATE, "deny", NOT_DONE)])
    );
    assert_eq!(
        p.post(&user("deleted", &name_of("deleted"))).await.status,
        201
    );

    // No account at the look.
    between(&h, create_and_delete, "nobody");
    overtaken(&p.post(&user("nobody", &name_of("nobody"))).await);
    assert_eq!(state_of(&h, "nobody").await, is("deleted", false));
    assert_eq!(
        trail(&h, "nobody").await,
        told(&[
            (CREATE, "allow", DONE),
            (CREATE, "allow", DONE),
            (DELETE, "allow", DONE),
            (CREATE, "deny", NOT_DONE),
        ])
    );
}

/// Another call between the look at an account and the write. The access that it takes away stays
/// away, and a record of a change that was not made is followed by one that says so.
#[tokio::test]
async fn a_call_between_the_look_and_the_write_is_not_undone() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let p = Provider::of(&h).await;
    let between = |call: Call, of: &str| between(&h, call, of);

    // The account is active at the look, so `active: true` has no record and lifts nothing.
    let id = p.made("active").await;
    between(block, &id);
    let a = p.set(&id, true).await;
    assert_eq!((a.status, &a.body["active"]), (200, &json!(false)));
    assert_eq!(state_of(&h, "active").await, is("inactive", false));
    assert_eq!(
        trail(&h, "active").await,
        told(&[(CREATE, "allow", DONE), (DEACTIVATE, "allow", DONE)])
    );

    // The account is deleted before its block is lifted.
    let id = p.made("deleted").await;
    assert_eq!(p.set(&id, false).await.status, 200);
    between(|accounts, id| accounts.delete(id).unwrap(), &id);
    assert_eq!(p.set(&id, true).await.status, 404);
    assert_eq!(state_of(&h, "deleted").await, is("deleted", false));
    assert_eq!(
        trail(&h, "deleted").await,
        told(&[
            (CREATE, "allow", DONE),
            (DEACTIVATE, "allow", DONE),
            (ACTIVATE, "allow", DONE),
            (DELETE, "allow", DONE),
            (ACTIVATE, "deny", NOT_DONE),
        ])
    );

    // The user name that comes with an `active: true` is taken by then.
    let id = p.made("renamed").await;
    assert_eq!(p.set(&id, false).await.status, 200);
    let rename = |accounts: &Accounts<'_>, id: &str| {
        let name = UserCall {
            user_name: Some("in-use".into()),
            ..UserCall::default()
        };
        accounts.update(id, &name, true, None).unwrap();
    };
    between(rename, &p.made("other").await);
    let whole = with(user("renamed", "in-use"), "active", json!(true));
    assert_eq!(
        p.put(&id, &whole).await.refusal(),
        (409, Some("uniqueness"))
    );
    assert_eq!(state_of(&h, "renamed").await, is("inactive", false));
    assert_eq!(
        trail(&h, "renamed").await,
        told(&[
            (CREATE, "allow", DONE),
            (DEACTIVATE, "allow", DONE),
            (ACTIVATE, "allow", DONE),
            (ACTIVATE, "deny", NOT_DONE),
        ])
    );

    // The person has an account by then, and it is blocked. The create does not lift that.
    let create = |accounts: &Accounts<'_>, external_id: &str| {
        let new = UserCall {
            external_id: Some(external_id.to_owned()),
            user_name: Some("first".into()),
            active: vec![false],
            ..UserCall::default()
        };
        accounts.create(&new, None).unwrap();
    };
    between(create, "created");
    let a = p.post(&user("created", "second")).await;
    assert_eq!(a.refusal(), (409, Some("uniqueness")));
    assert_eq!(state_of(&h, "created").await, is("inactive", false));
    assert_eq!(
        trail(&h, "created").await,
        told(&[
            (CREATE, "allow", DONE),
            (CREATE, "allow", DONE),
            (DEACTIVATE, "allow", DONE),
            (CREATE, "deny", NOT_DONE),
        ])
    );
}

/// A start without the section warns when accounts are left that the provider blocked, and only
/// then.
#[tokio::test]
async fn a_start_without_the_section_warns_of_people_who_were_blocked() {
    const WARNING: &str = "[admin_ui.scim] is not set, and the store has accounts";
    let h = start(UnknownAccountsRule::Refuse).await;
    let p = Provider::of(&h).await;
    let id = p.made(ALICE).await;
    drop(p);
    let started = |s: &Stopped, cfg: &Config| {
        let mut state = None;
        let lines = crate::scim::listener_tests::lines_of(|| {
            state = Some(AppState::from_config_with_clock(cfg, s.clock.clone()).unwrap());
        });
        (state.unwrap().released(), lines)
    };
    let s = stop(h).await;
    let mut without = s.cfg.clone();
    without.admin_ui.scim = None;
    let (released, lines) = started(&s, &without);
    released.await;
    assert!(!lines.contains(WARNING), "{lines}");

    let h = s.serve().await;
    let p = Provider::of(&h).await;
    p.set(&id, false).await;
    let bad = json!([{"op": "replace", "path": "active", "value": false}, {"op": "remove"}]);
    let held = p.made("held").await;
    assert_eq!(p.patch(&held, bad).await.status, 400);
    drop(p);
    let s = stop(h).await;
    let (released, lines) = started(&s, &without);
    released.await;
    let warning = lines
        .lines()
        .find(|l| l.contains(WARNING))
        .expect("a warning");
    for part in ["WARN", "inactive=1", "held=1", "deleted=0"] {
        assert!(warning.contains(part), "{warning}");
    }
    assert!(!lines.contains(ALICE), "{lines}");
    // With the section there is nothing to say, and the metrics have the numbers at once.
    let (released, lines) = started(&s, &s.cfg);
    released.await;
    assert!(!lines.contains(WARNING), "{lines}");
    let h = s.serve().await;
    for (state, n) in [
        ("active", 0.0),
        ("held", 1.0),
        ("inactive", 1.0),
        ("deleted", 0.0),
    ] {
        let name = format!("attenuo_scim_accounts{{state=\"{state}\"}}");
        assert!((sample(&h, &name) - n).abs() < 0.5, "{state}");
    }
}
