//! `[admin_ui.scim]` (ADR-0045) at the console's sign-in, end to end against the test provider
//! of the parent module: which account may sign in and step up, an ID token whose join claim
//! names no account, what ends every session when the settings change, the revocation of
//! everyone, and the reload of the provider's tokens.
//!
//! Here the accounts are written to the store as the provider's calls write them; the calls
//! themselves are in [`provider_tests`].

use attenuo_audit::{
    AccountBounds, AccountCreate, AccountState, AccountUpdate, ConsoleAccount, GroupChange,
    GroupCreate, MemberOp, NewAccount, NewGroup,
};
use attenuo_core::Decision;

use super::*;
use crate::config::{ConsoleScimSection, UnknownAccountsRule};
use crate::console_scim::TokenCheck;

#[cfg(feature = "postgres")]
mod cluster_group_tests;
#[cfg(feature = "postgres")]
mod cluster_store_tests;
#[cfg(feature = "postgres")]
mod cluster_tests;
mod provider_tests;

/// The claim that names the account in these tests: not `sub`, whose own checks would refuse
/// some of the values before the join claim is read.
const CLAIM: &str = "oid";
/// Its value for the provider's one user.
const ALICE: &str = "ext-alice";
const LOGIN: &str = "admin.console.login";
const STEP_UP: &str = "admin.console.step_up";
const RESET: &str = crate::join_settings::SESSIONS_RESET_TOOL;
const BOTH: [UnknownAccountsRule; 2] = [UnknownAccountsRule::Refuse, UnknownAccountsRule::Allow];

/// The section, with the provider's one token `scim-one`.
pub(super) fn section(unknown: UnknownAccountsRule) -> ConsoleScimSection {
    serde_json::from_value(json!({
        "listen": "127.0.0.1:9104",
        "name": "test-idp",
        "join_claim": CLAIM,
        "unknown_accounts": unknown,
        "tokens": [{ "token_sha256": crate::operators::token_sha256_hex("scim-one") }],
    }))
    .unwrap()
}

/// A server with the section, its provider naming `ALICE` in [`CLAIM`].
async fn start(unknown: UnknownAccountsRule) -> H {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualClock::new();
    let secret = format!("s{}", hex::encode(super::super::random32()));
    let idp = Idp::start(clock.clone(), &secret).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut cfg = config(dir.path(), addr, &idp.issuer, &secret);
    cfg.admin_ui.scim = Some(section(unknown));
    let path = dir.path().join("attenuo.toml");
    std::fs::write(&path, "").unwrap();
    cfg.source_path = Some(path);
    idp_names(&idp, json!(ALICE));
    serve(idp, clock, cfg, dir, listener).await
}

/// A server with `cfg` that reads the time from `clock`.
async fn serve(
    idp: Idp,
    clock: Arc<ManualClock>,
    cfg: Config,
    dir: tempfile::TempDir,
    listener: tokio::net::TcpListener,
) -> H {
    let state = Arc::new(AppState::from_config_with_clock(&cfg, clock.clone()).unwrap());
    listen(state, idp, clock, cfg, dir, listener).await
}

/// The listeners of `state`, started with `cfg`.
async fn listen(
    state: Arc<AppState>,
    idp: Idp,
    clock: Arc<ManualClock>,
    cfg: Config,
    dir: tempfile::TempDir,
    listener: tokio::net::TcpListener,
) -> H {
    let oidc = state.console_oidc().expect("sign-in is on").clone();
    let console = spawn_router_on(listener, crate::admin_ui::router(state.clone(), &cfg))
        .await
        .unwrap();
    let main = spawn_router(crate::router(state.clone(), Vec::new(), &cfg))
        .await
        .unwrap();
    let admin = spawn_router(crate::admin_router(state.clone()))
        .await
        .unwrap();
    H {
        idp,
        state,
        oidc,
        clock,
        console,
        main,
        admin,
        origin: format!("http://localhost:{}", cfg.admin_ui.listen.port()),
        cfg,
        dir,
    }
}

/// What is left of a stopped server: what its next start needs.
struct Stopped {
    idp: Idp,
    clock: Arc<ManualClock>,
    cfg: Config,
    dir: tempfile::TempDir,
}

/// Stop the server and wait until it let go of its store.
async fn stop(h: H) -> Stopped {
    let H {
        idp,
        state,
        oidc,
        clock,
        console,
        main,
        admin,
        cfg,
        dir,
        ..
    } = h;
    let released = state.released();
    drop((oidc, state, console, main, admin));
    tokio::time::timeout(Duration::from_secs(30), released)
        .await
        .expect("the server let go of its store");
    Stopped {
        idp,
        clock,
        cfg,
        dir,
    }
}

impl Stopped {
    /// Start a server with `cfg`, which may be without sign-in, and stop it again.
    async fn start_and_stop(&self, cfg: &Config) {
        let state = AppState::from_config_with_clock(cfg, self.clock.clone()).unwrap();
        let released = state.released();
        drop(state);
        tokio::time::timeout(Duration::from_secs(30), released)
            .await
            .expect("the server let go of its store");
    }

    /// Serve with this config.
    async fn serve(self) -> H {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        serve(self.idp, self.clock, self.cfg, self.dir, listener).await
    }
}

/// Stop the server and start it again with its config changed by `f`.
async fn restart(h: H, f: impl FnOnce(&mut Config)) -> H {
    let mut s = stop(h).await;
    f(&mut s.cfg);
    s.serve().await
}

/// The provider's ID tokens hold `value` in [`CLAIM`].
fn idp_names(idp: &Idp, value: Value) {
    idp.claims(move |c| {
        c.insert(CLAIM.into(), value.clone());
    });
}

// ---------------------------------------------------------------------------------------------
// The provider's side: accounts and groups in the store.
// ---------------------------------------------------------------------------------------------

fn bounds(h: &H) -> AccountBounds {
    AccountBounds {
        sessions: *h.oidc.sessions().limits(),
        max_accounts: 100,
        max_groups: 100,
        max_members: 100,
    }
}

/// The helpers below write to the store as another server would. A call of the provider to this
/// server has the next sign-in read the counters again, and so has this.
fn changed_here(h: &H) {
    h.oidc.sessions().forget_counters();
}

fn create(h: &H, external_id: &str, active: bool) -> ConsoleAccount {
    let made = h
        .state
        .unscoped_leases()
        .console_create_account(
            &h.idp.issuer,
            &NewAccount {
                external_id: external_id.into(),
                user_name: Some(format!("user-of-{}", external_id.len())),
                active,
                refused: false,
                seen_last_change: None,
            },
            &bounds(h),
            now(h),
        )
        .unwrap();
    changed_here(h);
    match made {
        AccountCreate::Created { account, .. } => account,
        other => panic!("{other:?}"),
    }
}

fn set_active(h: &H, id: &str, active: &[bool]) {
    let done = h
        .state
        .unscoped_leases()
        .console_update_account(
            &h.idp.issuer,
            id,
            &AccountUpdate {
                external_id: None,
                user_name: None,
                active: active.to_vec(),
                refused: false,
                atomic: false,
                seen_last_change: None,
            },
            &bounds(h),
            now(h),
        )
        .unwrap()
        .unwrap();
    changed_here(h);
    assert!(done.problems.is_empty(), "{done:?}");
}

fn delete(h: &H, id: &str) {
    h.state
        .unscoped_leases()
        .console_delete_account(&h.idp.issuer, id, &bounds(h), now(h))
        .unwrap()
        .unwrap();
    changed_here(h);
}

/// A refused call that said `active: false`: the account keeps its state and is held.
fn hold(h: &H, id: &str) {
    let done = h
        .state
        .unscoped_leases()
        .console_update_account(
            &h.idp.issuer,
            id,
            &AccountUpdate {
                external_id: None,
                user_name: None,
                active: vec![false],
                refused: true,
                atomic: true,
                seen_last_change: None,
            },
            &bounds(h),
            now(h),
        )
        .unwrap()
        .unwrap();
    changed_here(h);
    assert!(
        done.after.held && done.after.state == AccountState::Active,
        "{done:?}"
    );
}

/// A group with the members `ids`; its id.
fn group(h: &H, ids: &[&str]) -> String {
    let made = h
        .state
        .unscoped_leases()
        .console_create_group(
            &h.idp.issuer,
            &NewGroup {
                display_name: "staff".into(),
                external_id: None,
                members: ids.iter().map(|s| (*s).to_owned()).collect(),
                refused: false,
                unread_members: false,
            },
            &bounds(h),
            now(h),
        )
        .unwrap();
    changed_here(h);
    match made {
        GroupCreate::Created { group, problems } if problems.is_empty() => group.id,
        other => panic!("{other:?}"),
    }
}

/// The provider takes the account `account` out of the group `id`.
fn leave(h: &H, id: &str, account: &str) {
    h.state
        .unscoped_leases()
        .console_change_group(
            &h.idp.issuer,
            id,
            &GroupChange {
                ops: vec![MemberOp::Remove {
                    ids: vec![account.to_owned()],
                }],
                ..GroupChange::default()
            },
            &bounds(h),
            now(h),
        )
        .unwrap()
        .unwrap();
    changed_here(h);
}

fn incomplete(h: &H, id: &str) -> bool {
    h.state
        .unscoped_leases()
        .console_group(&h.idp.issuer, id)
        .unwrap()
        .unwrap()
        .group
        .incomplete
}

// ---------------------------------------------------------------------------------------------
// The browser's side.
// ---------------------------------------------------------------------------------------------

fn now(h: &H) -> i64 {
    h.state.now().unix_timestamp()
}

/// The deny and allow records of `tool`.
fn records(h: &H, tool: &str) -> Vec<attenuo_core::DecisionRecord> {
    h.records().into_iter().filter(|r| r.tool == tool).collect()
}

/// The session of a cookie as the store holds it.
async fn stored(h: &H, cookie: &str) -> Option<attenuo_audit::ConsoleSession> {
    let id = super::super::cookie_bytes(cookie).unwrap();
    h.oidc
        .sessions()
        .peek(super::super::sha256(&id), now(h))
        .await
        .unwrap()
}

async fn post(h: &H, session: &str, path: &str, body: Value) -> (StatusCode, Value) {
    let csrf = h.csrf(session).await;
    let r = h
        .session_req(reqwest::Method::POST, path, session)
        .header("origin", &h.origin)
        .header(super::super::CSRF_HEADER, csrf)
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = r.status();
    (status, r.json().await.unwrap_or(Value::Null))
}

/// The provider's URL and the login cookie of a step-up of `session`.
async fn begin_step_up(h: &H, session: &str) -> (String, String, String) {
    let csrf = h.csrf(session).await;
    let r = h
        .session_req(reqwest::Method::POST, super::super::STEP_UP_PATH, session)
        .header("origin", &h.origin)
        .header(super::super::CSRF_HEADER, csrf)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let cookie = cookie_value(&set_cookies(r.headers()), super::super::LOGIN_COOKIE).unwrap();
    let v: Value = r.json().await.unwrap();
    let location = v["authorization_url"].as_str().unwrap().to_owned();
    let state = reqwest::Url::parse(&location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    (location, state, cookie)
}

/// The end of a step-up started with [`begin_step_up`]: status, code and body; `303` has no
/// code.
async fn end_step_up(
    h: &H,
    (location, state, cookie): (String, String, String),
) -> (StatusCode, String, String) {
    let code = h.idp.authorize(&location);
    let r = h
        .callback(&[("code", &code), ("state", &state)], Some(&cookie))
        .await;
    let status = r.status();
    assert!(
        cookie_value(&set_cookies(r.headers()), super::super::SESSION_COOKIE).is_none(),
        "a step-up set a session cookie"
    );
    let text = r.text().await.unwrap();
    let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    (
        status,
        v["code"].as_str().unwrap_or_default().to_owned(),
        text,
    )
}

async fn step_up(h: &H, session: &str) -> (StatusCode, String, String) {
    end_step_up(h, begin_step_up(h, session).await).await
}

/// The last record of `tool` is a deny with `reason`, and its arguments name the ID token's
/// issuer and `sub` and nothing else: never the join claim's value.
fn assert_denied(h: &H, tool: &str, reason: &str) {
    let last = records(h, tool).pop().expect("a record");
    assert_eq!(
        (&last.decision, last.reason.as_str()),
        (&Decision::Deny, reason)
    );
    let shown = serde_json::to_string(&last).unwrap();
    assert!(!shown.contains(ALICE), "{shown}");
}

/// The `arguments_digest` a record of `tool` with these arguments has.
fn digest_of(tool: &str, args: Value) -> String {
    attenuo_core::ToolCall::new(crate::routes::AUDIT_SERVER, tool, args).arguments_digest()
}

fn as_str(r: &(StatusCode, String, String)) -> (StatusCode, &str) {
    (r.0, r.1.as_str())
}

const INACTIVE: (StatusCode, &str) = (StatusCode::FORBIDDEN, "console_account_inactive");
const UNKNOWN: (StatusCode, &str) = (StatusCode::FORBIDDEN, "console_account_unknown");
const AGAIN: (StatusCode, &str) = (StatusCode::UNAUTHORIZED, "console_sign_in_again");
const BAD_TOKEN: (StatusCode, &str) = (StatusCode::BAD_REQUEST, "console_login_id_token_invalid");
const NOT_THE_SAME: (StatusCode, &str) =
    (StatusCode::FORBIDDEN, "console_step_up_subject_mismatch");

// ---------------------------------------------------------------------------------------------
// The rule.
// ---------------------------------------------------------------------------------------------

/// The rule table of ADR-0045 section 6 at a sign-in, under both values of
/// `unknown_accounts`: an active account signs in and its session holds the claim's value; an
/// inactive, a deleted and a held one never do; an unknown one does only under `"allow"`. Each
/// refusal makes no session, is recorded, and says where the fix is.
#[tokio::test]
async fn a_sign_in_needs_an_account_that_may_sign_in() {
    for unknown in BOTH {
        let h = start(unknown).await;
        // No account yet.
        if unknown == UnknownAccountsRule::Refuse {
            let r = h.sign_in_refused().await;
            assert_eq!(as_str(&r), UNKNOWN, "{}", r.2);
            assert!(
                r.2.contains("identity provider") && r.2.contains("no attenuo admin"),
                "{}",
                r.2
            );
            assert_denied(&h, LOGIN, UNKNOWN.1);
        } else {
            let s = h.sign_in().await;
            assert_eq!(
                stored(&h, &s).await.unwrap().external_id.as_deref(),
                Some(ALICE)
            );
            h.oidc.sessions().revoke_all(now(&h)).await.unwrap();
        }
        // Active.
        let account = create(&h, ALICE, true);
        let s = h.sign_in().await;
        let session = stored(&h, &s).await.unwrap();
        assert_eq!(session.external_id.as_deref(), Some(ALICE));
        assert_eq!(h.whoami(&s).await.0, StatusCode::OK);
        // Inactive: the switch ends the session, and a sign-in makes none.
        set_active(&h, &account.id, &[false]);
        assert_eq!(h.whoami(&s).await.0, StatusCode::UNAUTHORIZED);
        let r = h.sign_in_refused().await;
        assert_eq!(as_str(&r), INACTIVE, "{}", r.2);
        assert!(
            r.2.contains("identity provider") && r.2.contains("no attenuo admin"),
            "{}",
            r.2
        );
        assert_denied(&h, LOGIN, INACTIVE.1);
        // Held, with the state still active.
        set_active(&h, &account.id, &[true]);
        h.sign_in().await;
        hold(&h, &account.id);
        assert_eq!(as_str(&h.sign_in_refused().await), INACTIVE);
        // Deleted, also from active: not unknown, so not let in under "allow".
        set_active(&h, &account.id, &[true]);
        h.sign_in().await;
        delete(&h, &account.id);
        assert_eq!(as_str(&h.sign_in_refused().await), INACTIVE);
        assert_eq!(h.live().await, 0);
    }
}

/// The same table at a step-up. A refusal ends the session, so the page's next request shows
/// the sign-in. In each case the account changes only after the session was made, in a way that
/// leaves the session to the step-up: the row is changed in the database file, as a restore
/// would.
#[tokio::test]
async fn a_step_up_needs_an_account_that_may_sign_in() {
    for unknown in BOTH {
        for (change, refused) in [
            ("", None),
            (
                "UPDATE console_accounts SET state = 'inactive'",
                Some(INACTIVE),
            ),
            (
                "UPDATE console_accounts SET state = 'deleted'",
                Some(INACTIVE),
            ),
            ("UPDATE console_accounts SET held = 1", Some(INACTIVE)),
            (
                "UPDATE console_accounts SET external_id = 'ext-other'",
                (unknown == UnknownAccountsRule::Refuse).then_some(UNKNOWN),
            ),
        ] {
            let h = start(unknown).await;
            create(&h, ALICE, true);
            let s = h.sign_in().await;
            h.clock.advance(Duration::from_secs(301));
            let before = stored(&h, &s).await.unwrap().auth_time;
            rusqlite::Connection::open(h.dir.path().join("audit.sqlite"))
                .unwrap()
                .execute_batch(change)
                .unwrap();
            let r = step_up(&h, &s).await;
            match refused {
                None => {
                    assert_eq!(r.0, StatusCode::SEE_OTHER, "{change}: {}", r.2);
                    let session = stored(&h, &s).await.unwrap();
                    assert!(session.auth_time > before);
                    assert_eq!(session.external_id.as_deref(), Some(ALICE));
                }
                Some(want) => {
                    assert_eq!(as_str(&r), want, "{change}: {}", r.2);
                    assert_denied(&h, STEP_UP, want.1);
                    let (st, v) = h.whoami(&s).await;
                    assert_eq!(st, StatusCode::UNAUTHORIZED);
                    assert_eq!(v["code"], "console_session_invalid");
                    assert_eq!(h.live().await, 0);
                }
            }
        }
    }
}

/// A step-up at the provider while its account changes: the change ended the session, so the
/// step-up raises nothing and makes no other one, also when the account may sign in again.
#[tokio::test]
async fn a_change_of_the_account_during_a_step_up_leaves_no_session() {
    for unknown in BOTH {
        let h = start(unknown).await;
        let account = create(&h, ALICE, true);
        let staff = group(&h, &[&account.id]);
        let changes: [&dyn Fn(); 3] = [
            &|| set_active(&h, &account.id, &[false]),
            &|| set_active(&h, &account.id, &[true, false, true]),
            &|| leave(&h, &staff, &account.id),
        ];
        for change in changes {
            set_active(&h, &account.id, &[true]);
            let s = h.sign_in().await;
            h.clock.advance(Duration::from_secs(301));
            let started = begin_step_up(&h, &s).await;
            change();
            let r = end_step_up(&h, started).await;
            assert_eq!(
                as_str(&r),
                (StatusCode::UNAUTHORIZED, "console_session_invalid"),
                "{}",
                r.2
            );
            assert_eq!(h.live().await, 0);
        }
    }
}

/// An account that changed after the sign-in began, and may sign in again by its end: that
/// sign-in makes no session, because its ID token can be older than the change. The next one
/// does.
#[tokio::test]
async fn a_sign_in_from_before_a_change_of_the_account_starts_again() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let account = create(&h, ALICE, true);
    let staff = group(&h, &[&account.id]);
    let changes: [&dyn Fn(); 2] = [&|| set_active(&h, &account.id, &[false, true]), &|| {
        leave(&h, &staff, &account.id);
    }];
    for change in changes {
        let s = h.start_login().await;
        change();
        let code = h.idp.authorize(&s.location);
        let r = h
            .refused(
                &[("code", &code), ("state", &s.state)],
                Some(&s.login_cookie),
            )
            .await;
        assert_eq!(as_str(&r), AGAIN, "{}", r.2);
        assert_denied(&h, LOGIN, AGAIN.1);
        assert_eq!(h.live().await, 0);
        h.sign_in().await;
        h.oidc.sessions().revoke_all(now(&h)).await.unwrap();
    }
}

/// Every value of the join claim that names no account, with the fixed reason it is refused
/// with.
fn unusable() -> Vec<(Option<Value>, &'static str)> {
    vec![
        (None, "join_claim_missing"),
        (Some(Value::Null), "join_claim_not_a_string"),
        (Some(json!(7)), "join_claim_not_a_string"),
        (Some(json!(true)), "join_claim_not_a_string"),
        (Some(json!([ALICE])), "join_claim_not_a_string"),
        (Some(json!([ALICE, "ext-bob"])), "join_claim_not_a_string"),
        (Some(json!([])), "join_claim_not_a_string"),
        (Some(json!({ "id": ALICE })), "join_claim_not_a_string"),
        (Some(json!("")), "join_claim_empty"),
        (Some(json!("ext\0alice")), "join_claim_nul"),
        (Some(json!("x".repeat(1025))), "join_claim_too_long"),
        // 1024 bytes that are more in lower case, which the store keeps too.
        (Some(json!("\u{130}".repeat(512))), "join_claim_too_long"),
    ]
}

fn idp_gives(h: &H, value: &Option<Value>) {
    let value = value.clone();
    h.idp.claims(move |c| {
        if let Some(v) = &value {
            c.insert(CLAIM.into(), v.clone());
        }
    });
}

/// An ID token whose join claim names no account is refused at a sign-in and at a step-up,
/// under `"refuse"` and under `"allow"`: it is not an unknown account. A step-up leaves the
/// session as it was, as the other faults of an ID token do. The answer holds a fixed reason,
/// and neither the answer nor the record holds the value.
#[tokio::test]
async fn an_id_token_whose_join_claim_names_no_account_is_refused() {
    for unknown in BOTH {
        let h = start(unknown).await;
        create(&h, ALICE, true);
        let s = h.sign_in().await;
        h.clock.advance(Duration::from_secs(301));
        let before = stored(&h, &s).await.unwrap();
        for (value, reason) in unusable() {
            idp_gives(&h, &value);
            for (what, r) in [
                (LOGIN, h.sign_in_refused().await),
                (STEP_UP, step_up(&h, &s).await),
            ] {
                assert_eq!(as_str(&r), BAD_TOKEN, "{what} {value:?}: {}", r.2);
                let v: Value = serde_json::from_str(&r.2).unwrap();
                assert_eq!(v["detail"], reason, "{what} {value:?}");
                assert!(!r.2.contains(ALICE), "{}", r.2);
                assert_denied(&h, what, BAD_TOKEN.1);
            }
            let after = stored(&h, &s).await.expect("the session stands");
            assert_eq!(
                (after.auth_time, &after.external_id, &after.claims),
                (before.auth_time, &before.external_id, &before.claims)
            );
            assert_eq!(h.live().await, 1, "{value:?}");
        }
    }
}

/// The longest value there is, exactly 1024 bytes, is an account's like any other; and a value
/// is compared as it is: another case, or a space at the end, is another account.
#[tokio::test]
async fn a_join_claim_is_compared_exactly() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let long = "x".repeat(1024);
    let account = create(&h, &long, true);
    idp_names(&h.idp, json!(long));
    let s = h.sign_in().await;
    assert_eq!(stored(&h, &s).await.unwrap().external_id, Some(long));
    delete(&h, &account.id);

    create(&h, ALICE, true);
    for other in ["EXT-ALICE", "Ext-Alice", "ext-alice ", " ext-alice"] {
        idp_names(&h.idp, json!(other));
        assert_eq!(as_str(&h.sign_in_refused().await), UNKNOWN, "{other:?}");
    }
    idp_names(&h.idp, json!(ALICE));
    let s = h.sign_in().await;
    h.clock.advance(Duration::from_secs(301));

    // And at a step-up: another value is another account, though the `sub` is the same one.
    // The session is left as it was.
    let before = stored(&h, &s).await.unwrap();
    for other in ["ext-bob", "EXT-ALICE"] {
        idp_names(&h.idp, json!(other));
        let r = step_up(&h, &s).await;
        assert_eq!(as_str(&r), NOT_THE_SAME, "{other}: {}", r.2);
        assert_denied(&h, STEP_UP, NOT_THE_SAME.1);
        let after = stored(&h, &s).await.expect("the session stands");
        assert_eq!(after.auth_time, before.auth_time);
        assert_eq!(after.external_id, before.external_id);
    }
    assert_eq!(h.whoami(&s).await.0, StatusCode::OK);
}

/// The warning about a join claim names the claim and the reason, once a minute for each issuer
/// and reason, and has no value to log. A refused sign-in and a refused step-up use it.
#[tokio::test]
async fn the_warning_about_a_join_claim_is_bounded_and_holds_no_value() {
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
    // As in `the_unusable_id_token_warning_is_bounded_and_names_no_subject`.
    static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
    let limit = attenuo_core::log_limit::LogLimit::new(Duration::from_secs(60));
    let written = tracing::subscriber::with_default(sub, || {
        [
            "join_claim_missing",
            "join_claim_missing",
            "join_claim_empty",
        ]
        .map(|r| super::super::warn_unusable_join_claim(&limit, "https://idp.example", "oid\n", r))
    });
    assert_eq!(written, [true, false, true]);
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    assert_eq!(text.lines().count(), 2, "{text}");
    assert!(
        text.contains("claim=\"oid\\n\"") && text.contains("reason=\"join_claim_missing\""),
        "{text}"
    );

    let h = start(UnknownAccountsRule::Allow).await;
    let issuer = h.idp.issuer.clone();
    let logged = |reason: &str| {
        super::super::REFUSED_ID_TOKEN_LOG
            .allow(&format!("{issuer}\u{0}{reason}"))
            .is_none()
    };
    let s = h.sign_in().await;
    idp_gives(&h, &None);
    h.sign_in_refused().await;
    assert!(logged("join_claim_missing"));
    idp_gives(&h, &Some(json!("")));
    step_up(&h, &s).await;
    assert!(logged("join_claim_empty"));
}

/// A sign-in held at the provider while its account is switched off makes no session.
#[tokio::test]
async fn a_callback_held_while_its_account_is_switched_off_makes_no_session() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let account = create(&h, ALICE, true);
    let r = held_callback(&h, || set_active(&h, &account.id, &[false])).await;
    assert_eq!(as_str(&r), INACTIVE, "{}", r.2);
    assert_eq!(h.live().await, 0);
}

/// Run `meanwhile` while a callback of a new sign-in waits at the provider's token endpoint;
/// the callback's status, code and body.
async fn held_callback(h: &H, meanwhile: impl FnOnce()) -> (StatusCode, String, String) {
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    let hold = Arc::new(Hold::default());
    h.idp.knobs(|k| k.hold_token = Some(hold.clone()));
    let query = [("code", code.as_str()), ("state", s.state.as_str())];
    let callback = h.refused(&query, Some(&s.login_cookie));
    let release = async {
        hold.entered.notified().await;
        h.idp.knobs(|k| k.hold_token = None);
        meanwhile();
        hold.release.notify_one();
    };
    tokio::join!(callback, release).0
}

/// A commit whose outcome the store could not report, with the rule: a sign-in and a step-up
/// that were made are recorded as made, and those the rule refused are never recorded as
/// allowed and leave no session.
#[tokio::test]
async fn an_unknown_commit_with_the_rule_records_what_happened() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let account = create(&h, ALICE, true);
    h.oidc.sessions().fail_after_commit("finish");
    let s = h.sign_in().await;
    assert_eq!(records(&h, LOGIN).pop().unwrap().decision, Decision::Allow);
    h.clock.advance(Duration::from_secs(301));
    h.oidc.sessions().fail_after_commit("step_up");
    assert_eq!(step_up(&h, &s).await.0, StatusCode::SEE_OTHER);
    assert_eq!(
        records(&h, STEP_UP).pop().unwrap().decision,
        Decision::Allow
    );

    // The rule refuses, and its answer is lost.
    h.clock.advance(Duration::from_secs(301));
    let begun = begin_step_up(&h, &s).await;
    rusqlite::Connection::open(h.dir.path().join("audit.sqlite"))
        .unwrap()
        .execute_batch("UPDATE console_accounts SET state = 'inactive'")
        .unwrap();
    h.oidc.sessions().fail_after_commit("step_up");
    let r = end_step_up(&h, begun).await;
    assert_eq!(as_str(&r).1, "server_error");
    assert_denied(&h, STEP_UP, "server_error");
    assert_eq!(h.live().await, 0);
    h.oidc.sessions().fail_after_commit("finish");
    let r = h.sign_in_refused().await;
    assert_eq!(as_str(&r).1, "server_error");
    assert_denied(&h, LOGIN, "server_error");
    assert_eq!(h.live().await, 0);
    set_active(&h, &account.id, &[true]);
    h.sign_in().await;
}

/// With every account switched off, an admin token still logs in at the console and at the
/// admin API: accounts decide sign-ins only.
#[tokio::test]
async fn an_admin_token_still_logs_in_when_every_account_is_off() {
    let h = start(UnknownAccountsRule::Refuse).await;
    create(&h, ALICE, false);
    assert_eq!(as_str(&h.sign_in_refused().await), INACTIVE);
    for url in [h.url("/admin/whoami"), h.admin.url("/admin/whoami")] {
        let r = client().get(url).bearer_auth(ADMIN).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.json::<Value>().await.unwrap()["role"], "admin");
    }
    // The provider's token is no admin's, on any listener that is served.
    for url in [
        h.url("/admin/whoami"),
        h.admin.url("/admin/whoami"),
        h.main.url("/admin/whoami"),
    ] {
        let r = client()
            .get(url)
            .bearer_auth("scim-one")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
}

/// No code that works out or answers a role reads an account or a group of the provider: such a
/// call can never give or raise one. The names of the account store appear in none of it, and
/// in this module only where the one rule is passed on.
#[test]
fn no_role_is_worked_out_from_an_account_or_a_group() {
    let names = [
        "ConsoleAccount",
        "ConsoleGroup",
        "console_account",
        "console_group",
        "console_list_",
        "console_count_",
        "AccountRule",
        "external_id",
        "unscoped_leases",
    ];
    for (file, text) in [
        ("roles.rs", include_str!("../roles.rs")),
        ("operators.rs", include_str!("../../operators.rs")),
    ] {
        let code = text.split("\nmod tests {").next().unwrap();
        for name in names {
            assert!(!code.contains(name), "{file} names {name}");
        }
    }
    let module = include_str!("../mod.rs");
    for name in &names[..7] {
        for (i, line) in module.lines().enumerate() {
            let known = line.contains("console_accounts::{name_key")
                || line.contains("console_accounts::name_key")
                || line.contains("\"console_account_inactive\"")
                || line.contains("\"console_account_unknown\"");
            assert!(!line.contains(name) || known, "mod.rs:{}: {line}", i + 1);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The settings that decide which account a sign-in belongs to.
// ---------------------------------------------------------------------------------------------

/// A server with one live session, one sign-in in progress and one group; the group's id.
async fn with_a_session(unknown: UnknownAccountsRule) -> (H, String) {
    let h = start(unknown).await;
    let account = create(&h, ALICE, true);
    let staff = group(&h, &[&account.id]);
    h.sign_in().await;
    h.start_login().await;
    assert_eq!(h.live().await, 1);
    assert!(!incomplete(&h, &staff));
    // Of the first start: the store had no settings before.
    assert_eq!(records(&h, RESET).len(), 1);
    (h, staff)
}

/// A start with the same settings ends nothing and marks nothing, also when settings that do
/// not decide which account a sign-in belongs to changed.
#[tokio::test]
async fn a_start_with_the_same_settings_ends_no_session() {
    for unknown in BOTH {
        let (h, staff) = with_a_session(unknown).await;
        let h = restart(h, |c| {
            let scim = c.admin_ui.scim.as_mut().unwrap();
            scim.name = "renamed".into();
            scim.max_accounts = 7;
            scim.tokens[0].token_sha256 = crate::operators::token_sha256_hex("scim-two");
            c.admin_ui.oidc.as_mut().unwrap().scopes = vec!["openid".into()];
        })
        .await;
        assert_eq!(h.live().await, 1);
        assert!(!incomplete(&h, &staff));
        assert_eq!(records(&h, RESET).len(), 1);
    }
}

/// A start with other settings ends every session and every sign-in in progress, under
/// `"refuse"` and `"allow"` alike, and marks every group incomplete: `join_claim`,
/// `unknown_accounts`, the `client_id`, the issuer, and accounts no longer looked up. One
/// record says so, by the server and not by an operator.
#[tokio::test]
async fn a_start_with_other_settings_ends_every_session() {
    type Change = fn(&mut Config);
    let changes: [(&str, Change); 5] = [
        ("join_claim", |c| {
            c.admin_ui.scim.as_mut().unwrap().join_claim = "employee_id".into();
        }),
        ("unknown_accounts", |c| {
            let rule = &mut c.admin_ui.scim.as_mut().unwrap().unknown_accounts;
            *rule = match rule {
                UnknownAccountsRule::Refuse => UnknownAccountsRule::Allow,
                UnknownAccountsRule::Allow => UnknownAccountsRule::Refuse,
            };
        }),
        ("client_id", |c| {
            c.admin_ui.oidc.as_mut().unwrap().client_id = "another-client".into();
        }),
        ("issuer", |c| {
            c.admin_ui.oidc.as_mut().unwrap().issuer = "http://127.0.0.1:9".into();
        }),
        ("off", |c| c.admin_ui.scim = None),
    ];
    for unknown in BOTH {
        for (what, change) in changes {
            let (h, staff) = with_a_session(unknown).await;
            let h = restart(h, change).await;
            assert_eq!(h.live().await, 0, "{what}");
            assert!(incomplete(&h, &staff), "{what}");
            let made = records(&h, RESET);
            assert_eq!(made.len(), 2, "{what}");
            assert_eq!(made[1].decision, Decision::Allow);
            assert_eq!(
                made[1].originating_subject,
                "urn:attenuo:admin:server.start"
            );
            let args = json!({"sessions": 1, "accounts": what != "off"});
            assert_eq!(made[1].arguments_digest, digest_of(RESET, args), "{what}");
            // And not again at the next start.
            let h = restart(h, |_| {}).await;
            assert_eq!(records(&h, RESET).len(), 2, "{what}");
        }
    }
}

/// A change of the rule for who may sign in leaves its record also when nobody was signed in.
#[tokio::test]
async fn a_change_of_the_settings_with_no_session_leaves_its_record() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let h = restart(h, |c| {
        c.admin_ui.scim.as_mut().unwrap().unknown_accounts = UnknownAccountsRule::Allow;
    })
    .await;
    let made = records(&h, RESET);
    assert_eq!(made.len(), 2);
    let args = json!({"sessions": 0, "accounts": true});
    assert_eq!(made[1].arguments_digest, digest_of(RESET, args));
}

/// The line in the log about other settings names all four that are in force now, whether a session
/// ended or not. Without the section it names none.
#[tokio::test]
async fn the_log_names_the_settings_that_changed() {
    let (h, _) = with_a_session(UnknownAccountsRule::Refuse).await;
    let mut s = stop(h).await;
    let mut line = |change: fn(&mut Config), says: &str| {
        change(&mut s.cfg);
        let said = crate::scim::listener_tests::lines_of(|| {
            drop(AppState::from_config(&s.cfg).unwrap());
        });
        let found = said.lines().find(|l| l.contains(says));
        found.unwrap_or_else(|| panic!("{said}")).to_owned()
    };
    let ended = line(
        |c| {
            let oidc = c.admin_ui.oidc.as_mut().unwrap();
            oidc.issuer = "http://127.0.0.1:9".into();
            oidc.client_id = "another-client".into();
            let scim = c.admin_ui.scim.as_mut().unwrap();
            scim.join_claim = "employee_id".into();
            scim.unknown_accounts = UnknownAccountsRule::Allow;
        },
        "every console session ended",
    );
    let none = line(
        |c| c.admin_ui.scim.as_mut().unwrap().join_claim = "oid".into(),
        "no console session was live",
    );
    for (line, claim) in [(&ended, "employee_id"), (&none, "oid")] {
        for field in [
            "issuer=\"http://127.0.0.1:9\"",
            "client_id=\"another-client\"",
            &format!("join_claim=\"{claim}\""),
            "unknown_accounts=Allow",
            "accounts=true",
        ] {
            assert!(line.contains(field), "{field}: {line}");
        }
    }
    let off = line(|c| c.admin_ui.scim = None, "no console session was live");
    assert!(
        off.contains("accounts=false") && !off.contains("issuer="),
        "{off}"
    );
}

/// Turned on for a console that ran without it: the sessions of before have no `external_id`,
/// so no switch could end them; they end at the start.
#[tokio::test]
async fn turning_it_on_ends_the_sessions_of_before() {
    for unknown in BOTH {
        let h = start(unknown).await;
        let mut s = stop(h).await;
        let on = s.cfg.admin_ui.scim.take();
        let h = s.serve().await;
        let cookie = h.sign_in().await;
        assert!(stored(&h, &cookie).await.unwrap().external_id.is_none());
        let h = restart(h, |c| c.admin_ui.scim = on).await;
        assert_eq!(h.live().await, 0);
        // On, off, on.
        assert_eq!(records(&h, RESET).len(), 3);
    }
}

/// Off and on again with the same values ends every session, also when the server in between
/// had no sign-in, or no console at all: changes of the provider were missed meanwhile. A
/// session left in the store by the first server must not live on in the third.
#[tokio::test]
async fn off_and_on_again_ends_every_session() {
    type Change = fn(&mut Config);
    let between: [(&str, Change); 3] = [
        ("without the section", |c| c.admin_ui.scim = None),
        ("without sign-in", |c| {
            c.admin_ui.scim = None;
            c.admin_ui.oidc = None;
        }),
        ("without the console", |c| {
            c.admin_ui = crate::config::AdminUiSection::default();
        }),
    ];
    for (what, off) in between {
        let (h, staff) = with_a_session(UnknownAccountsRule::Allow).await;
        let s = stop(h).await;
        let mut cfg = s.cfg.clone();
        off(&mut cfg);
        s.start_and_stop(&cfg).await;
        let h = s.serve().await;
        assert_eq!(h.live().await, 0, "{what}");
        assert!(incomplete(&h, &staff), "{what}");
        // On, off, on.
        assert_eq!(records(&h, RESET).len(), 3, "{what}");
    }
}

/// The first start of a server without the section, on a store that never heard of the
/// settings, ends no session: an upgrade signs nobody out.
#[tokio::test]
async fn a_first_start_without_the_section_ends_no_session() {
    let h = H::start().await;
    h.sign_in().await;
    // As the migration leaves the store: no server said anything about the settings yet.
    rusqlite::Connection::open(h.dir.path().join("audit.sqlite"))
        .unwrap()
        .execute_batch("DELETE FROM console_scim_state")
        .unwrap();
    let h = h.restart().await;
    assert_eq!(h.live().await, 1);
    assert!(records(&h, RESET).is_empty());
}

/// The sessions stay ended when the record cannot be written, and the server starts; a store
/// that cannot apply the settings refuses the start, so that no server serves the sessions of
/// other settings.
#[tokio::test]
async fn the_settings_stand_without_the_record_and_not_without_the_store() {
    let trigger = |dir: &std::path::Path, sql: &str| {
        rusqlite::Connection::open(dir.join("audit.sqlite"))
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    };
    let (h, _) = with_a_session(UnknownAccountsRule::Refuse).await;
    let mut s = stop(h).await;
    s.cfg.admin_ui.scim.as_mut().unwrap().join_claim = "employee_id".into();

    trigger(
        s.dir.path(),
        "CREATE TRIGGER fault BEFORE DELETE ON console_sessions \
         BEGIN SELECT RAISE(ABORT, 'a test fault'); END;",
    );
    let e = AppState::from_config_with_clock(&s.cfg, s.clock.clone())
        .err()
        .expect("the start is refused");
    assert!(
        format!("{e:#}").contains("the settings of the console's accounts could not be applied"),
        "{e:#}"
    );
    trigger(
        s.dir.path(),
        &format!(
            "DROP TRIGGER fault; CREATE TRIGGER fault BEFORE INSERT ON audit \
             WHEN NEW.tool = '{RESET}' BEGIN SELECT RAISE(ABORT, 'a test fault'); END;"
        ),
    );
    let h = s.serve().await;
    assert_eq!(h.live().await, 0);
    assert_eq!(records(&h, RESET).len(), 1);
}

// ---------------------------------------------------------------------------------------------
// The revocation of everyone.
// ---------------------------------------------------------------------------------------------

async fn revoke(h: &H, body: &str) -> (StatusCode, Value) {
    let r = client()
        .post(h.admin.url(super::super::REVOKE_PATH))
        .bearer_auth(ADMIN)
        .header("content-type", "application/json")
        .body(body.to_owned())
        .send()
        .await
        .unwrap();
    let status = r.status();
    (status, r.json().await.unwrap_or(Value::Null))
}

/// `{"all": true}` ends every session and every sign-in in progress of every account, and marks
/// every group incomplete, on a server without the section too. The answer and the record say
/// `all` and name no account.
#[tokio::test]
async fn everyone_can_be_signed_out_at_once() {
    // Without the section.
    let h = H::start().await;
    h.sign_in().await;
    h.idp.claims(|c| {
        c.insert("sub".into(), "bob-0002".into());
    });
    h.sign_in().await;
    h.start_login().await;
    let (st, v) = revoke(&h, r#"{"all": true}"#).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let keys: std::collections::BTreeSet<&str> =
        v.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(keys, ["all", "audit_id", "revoked"].into());
    assert_eq!((&v["all"], &v["revoked"]), (&json!(true), &json!(2)));
    assert_eq!(h.live().await, 0);
    let rec = records(&h, "admin.console.sessions.revoke").pop().unwrap();
    assert_eq!(v["audit_id"], json!(rec.id));
    assert_eq!(
        rec.arguments_digest,
        digest_of(
            "admin.console.sessions.revoke",
            json!({"all": true, "revoked": 2})
        )
    );

    let (h, staff) = with_a_session(UnknownAccountsRule::Refuse).await;
    assert_eq!(revoke(&h, r#"{"all": true}"#).await.0, StatusCode::OK);
    assert_eq!(h.live().await, 0);
    assert!(incomplete(&h, &staff));
}

/// The body names one account or everyone: a body with both, with neither, with `all: false` or
/// with an `issuer` beside `all` is refused and ends nothing, whatever it could mean. The
/// answer for one account is as it was, byte for byte.
#[tokio::test]
async fn a_revocation_names_one_account_or_everyone() {
    let h = H::start().await;
    h.sign_in().await;
    let started = h.start_login().await;
    for body in [
        r#"{"all": true, "sub": "alice-0001"}"#,
        r#"{"all": false, "sub": "alice-0001"}"#,
        r#"{"all": true, "issuer": "https://idp.example"}"#,
        r#"{"all": true, "sub": "alice-0001", "issuer": "https://idp.example"}"#,
        r#"{"all": false}"#,
        r#"{"all": null}"#,
        r#"{"all": true, "sub": null}"#,
        r#"{"all": true, "issuer": null}"#,
        r#"{"all": null, "sub": "alice-0001"}"#,
        r#"{"sub": null}"#,
        r#"{"all": 1}"#,
        r#"{"all": "true"}"#,
        r#"{"all": true, "all": true}"#,
        r#"{"All": true}"#,
        r#"{"issuer": "https://idp.example"}"#,
        r#"{}"#,
        r#"{"sub": ""}"#,
    ] {
        let (st, v) = revoke(&h, body).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}: {v}");
        assert_eq!(v["code"], "invalid_request", "{body}: {v}");
    }
    assert_eq!(h.live().await, 1);
    assert!(records(&h, "admin.console.sessions.revoke").is_empty());
    // The sign-in in progress is still good.
    let code = h.idp.authorize(&started.location);
    let r = h
        .callback(
            &[("code", &code), ("state", &started.state)],
            Some(&started.login_cookie),
        )
        .await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);

    let r = client()
        .post(h.admin.url(super::super::REVOKE_PATH))
        .bearer_auth(ADMIN)
        .json(&json!({"sub": "alice-0001", "issuer": null}))
        .send()
        .await
        .unwrap();
    let text = r.text().await.unwrap();
    let id = records(&h, "admin.console.sessions.revoke")
        .pop()
        .unwrap()
        .id;
    let want = serde_json::to_string(&json!({
        "issuer": h.idp.issuer,
        "sub": "alice-0001",
        "revoked": 2,
        "audit_id": id,
    }))
    .unwrap();
    assert_eq!(text, want);
}

/// `{"all": true}` has the rules of the route: role `admin`, a recent sign-in from the console,
/// the bound per caller, and it stands without its record.
#[tokio::test]
async fn signing_everyone_out_has_the_rules_of_the_route() {
    // A viewer's session may not.
    let h = H::start().await;
    h.idp.claims(|c| {
        c.insert("groups".into(), json!([VIEWERS]));
    });
    let viewer = h.sign_in().await;
    let everyone = json!({"all": true});
    let (st, v) = post(&h, &viewer, super::super::REVOKE_PATH, everyone.clone()).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
    // An admin's with an old sign-in may not either.
    h.idp.knobs(|k| *k = Knobs::default());
    let admin = h.sign_in().await;
    h.clock.advance(Duration::from_secs(301));
    let (st, v) = post(&h, &admin, super::super::REVOKE_PATH, everyone.clone()).await;
    assert_eq!(
        (st, &v["code"]),
        (StatusCode::UNAUTHORIZED, &json!("step_up_required"))
    );
    assert_eq!(h.live().await, 2);
    // After a step-up it may, and its own session ends too.
    assert_eq!(step_up(&h, &admin).await.0, StatusCode::SEE_OTHER);
    let (st, v) = post(&h, &admin, super::super::REVOKE_PATH, everyone).await;
    assert_eq!((st, &v["revoked"]), (StatusCode::OK, &json!(2)));
    assert_eq!(h.whoami(&admin).await.0, StatusCode::UNAUTHORIZED);

    // Without its record it stands, and says so.
    h.sign_in().await;
    let db = rusqlite::Connection::open(h.dir.path().join("audit.sqlite")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER fault BEFORE INSERT ON audit \
         WHEN NEW.tool = 'admin.console.sessions.revoke' \
         BEGIN SELECT RAISE(ABORT, 'a test fault'); END;",
    )
    .unwrap();
    let (st, v) = revoke(&h, r#"{"all": true}"#).await;
    assert_eq!((st, &v["audit_id"]), (StatusCode::OK, &Value::Null), "{v}");
    assert_eq!(h.live().await, 0);
    db.execute_batch("DROP TRIGGER fault;").unwrap();

    // The bound per caller counts both kinds together.
    for i in 1..super::super::REVOCATIONS_PER_MINUTE {
        let body = [r#"{"all": true}"#, r#"{"sub": "x"}"#][usize::from(i % 2 == 0)];
        assert_eq!(revoke(&h, body).await.0, StatusCode::OK, "{i}");
    }
    h.idp.knobs(|k| *k = Knobs::default());
    h.sign_in().await;
    let (st, v) = revoke(&h, r#"{"all": true}"#).await;
    assert_eq!(
        (st, &v["code"]),
        (StatusCode::TOO_MANY_REQUESTS, &json!("rate_limited"))
    );
    assert_eq!(h.live().await, 1);
}

/// `{"all": true}` against a callback that already took its sign-in, and against a group call
/// that takes the same person out, on threads that start together: nobody waits for ever, and
/// no session is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signing_everyone_out_against_a_callback_and_a_group_removal() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let account = create(&h, ALICE, true);
    // Before the callback comes back.
    let r = held_callback(&h, || {
        let store = h.state.unscoped_leases();
        store
            .console_revoke_all(h.oidc.sessions().limits(), now(&h))
            .unwrap();
        changed_here(&h);
    })
    .await;
    assert_eq!(as_str(&r).1, "console_login_state_invalid", "{}", r.2);
    assert_eq!(h.live().await, 0);

    for _ in 0..20 {
        let staff = group(&h, &[&account.id]);
        h.sign_in().await;
        let begun = h.start_login().await;
        let code = h.idp.authorize(&begun.location);
        let start = Arc::new(tokio::sync::Barrier::new(3));
        let (issuer, limits, at) = (h.idp.issuer.clone(), bounds(&h), now(&h));
        let (state, id) = (h.state.clone(), account.id.clone());
        let gate = start.clone();
        let removal = tokio::spawn(async move {
            gate.wait().await;
            tokio::task::spawn_blocking(move || {
                let store = state.unscoped_leases();
                let change = GroupChange {
                    ops: vec![MemberOp::Remove { ids: vec![id] }],
                    ..GroupChange::default()
                };
                store
                    .console_change_group(&issuer, &staff, &change, &limits, at)
                    .unwrap()
                    .unwrap();
                store
                    .console_delete_group(&issuer, &staff, &limits, at)
                    .unwrap()
                    .unwrap();
            })
            .await
            .unwrap();
        });
        let (oidc, gate) = (h.oidc.clone(), start.clone());
        let everyone = tokio::spawn(async move {
            gate.wait().await;
            oidc.sessions().revoke_all(at).await.unwrap();
        });
        let callback = async {
            start.wait().await;
            h.callback(
                &[("code", &code), ("state", &begun.state)],
                Some(&begun.login_cookie),
            )
            .await
            .status()
        };
        let all = async { tokio::join!(callback, removal, everyone) };
        let (status, removal, everyone) = tokio::time::timeout(Duration::from_secs(30), all)
            .await
            .expect("no call waits for ever");
        removal.unwrap();
        everyone.unwrap();
        // The sign-in began before both, so its session was refused, or made first and ended.
        assert_eq!(h.live().await, 0, "{status}");
    }
}

// ---------------------------------------------------------------------------------------------
// The provider's tokens, the reload and the digest.
// ---------------------------------------------------------------------------------------------

/// A config file with the mappings and the section of [`start`], with the tokens `tokens` (each
/// with its `expires_at`), and `more` after it.
pub(super) fn file(h: &H, tokens: &[(&str, Option<&str>)], more: &str) -> String {
    let mut t = roles_file(h, &[(VIEWERS, "viewer"), (ADMINS, "admin")]);
    t.push_str("[admin_ui.scim]\nname = \"test-idp\"\n");
    for (token, expires) in tokens {
        t.push_str(&format!(
            "[[admin_ui.scim.tokens]]\ntoken_sha256 = \"{}\"\n",
            crate::operators::token_sha256_hex(token)
        ));
        if let Some(at) = expires {
            t.push_str(&format!("expires_at = \"{at}\"\n"));
        }
    }
    t.push_str(more);
    t
}

/// An `[[admin.operators]]` entry with the token `token`.
fn operator(name: &str, token: &str, more: &str) -> String {
    format!(
        "[[admin.operators]]\nname = \"{name}\"\nrole = \"viewer\"\ntoken_sha256 = \"{}\"\n{more}",
        crate::operators::token_sha256_hex(token)
    )
}

fn check(h: &H, token: &str) -> TokenCheck {
    h.state
        .console_scim()
        .unwrap()
        .tokens()
        .check(token, h.state.now())
}

pub(super) fn digest(h: &H) -> String {
    crate::cluster_status::in_memory(&h.state).0[crate::cluster_status::CONSOLE_ROLES].clone()
}

/// What the operators reload takes as less than the tokens in force: one removed, or one that
/// ends earlier. Not a new one, also in the place of another, and not one that lives longer.
#[tokio::test]
async fn a_new_token_of_the_provider_gives_and_a_removed_one_takes_away() {
    const SOON: &str = "2100-01-01T00:00:00Z";
    const LATER: &str = "2101-01-01T00:00:00Z";
    let h = start(UnknownAccountsRule::Refuse).await;
    let two = file(&h, &[("scim-one", Some(LATER)), ("scim-two", None)], "");
    assert_eq!(h.reload(&two).await.0, StatusCode::OK);
    let oidc = h.state.console_oidc().unwrap();
    let narrows = |tokens: &[(&str, Option<&str>)]| {
        super::super::reload::ReadAgain::from_toml(oidc, &file(&h, tokens, ""))
            .unwrap()
            .tokens_narrow(oidc)
    };
    assert!(narrows(&[("scim-one", Some(LATER)), ("scim-two", None)]));
    assert!(narrows(&[("scim-two", None)]));
    assert!(narrows(&[("scim-one", Some(SOON))]));
    assert!(!narrows(&[("scim-one", None)]));
    assert!(!narrows(&[("scim-three", None)]));
    assert!(!narrows(&[("scim-two", None), ("scim-three", Some(SOON))]));
}

/// The operators reload reads the provider's tokens again: the old one stops, the new one
/// works, and the digest of the cluster is of the new ones. The answer and the record say
/// `changed` or `unchanged`, never a digest. The other keys of the section are not read.
#[tokio::test]
async fn a_reload_changes_the_providers_tokens() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let before = digest(&h);
    assert_eq!(check(&h, "scim-one"), TokenCheck::Live);
    let (st, v) = h.reload(&file(&h, &[("scim-one", None)], "")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["console_scim_tokens"], "unchanged", "{v}");
    assert_eq!(digest(&h), before);

    // Two, so that the provider can be given the new one without a gap; then the new one alone.
    let two = file(&h, &[("scim-two", None), ("scim-one", None)], "");
    let (st, v) = h.reload(&two).await;
    assert_eq!(
        (st, &v["console_scim_tokens"]),
        (StatusCode::OK, &json!("changed"))
    );
    assert_eq!(check(&h, "scim-one"), TokenCheck::Live);
    assert_eq!(check(&h, "scim-two"), TokenCheck::Live);
    let both = digest(&h);
    assert_ne!(both, before);
    let swapped = file(&h, &[("scim-one", None), ("scim-two", None)], "");
    assert_eq!(
        h.reload(&swapped).await.1["console_scim_tokens"],
        "unchanged"
    );
    assert_eq!(digest(&h), both);
    let (st, v) = h.reload(&file(&h, &[("scim-two", None)], "")).await;
    assert_eq!(
        (st, &v["console_scim_tokens"]),
        (StatusCode::OK, &json!("changed"))
    );
    assert_eq!(check(&h, "scim-one"), TokenCheck::Unknown);
    assert_eq!(check(&h, "scim-two"), TokenCheck::Live);

    // An end in the past stops the token at once, and is another digest.
    let new = digest(&h);
    let ended = file(&h, &[("scim-two", Some("2001-01-01T00:00:00Z"))], "");
    let (st, v) = h.reload(&ended).await;
    assert_eq!(
        (st, &v["console_scim_tokens"]),
        (StatusCode::OK, &json!("changed"))
    );
    assert_eq!(check(&h, "scim-two"), TokenCheck::Expired);
    assert_ne!(digest(&h), new);

    let last = records(&h, "admin.operators.reload").pop().unwrap();
    let args = json!({
        "path": h.cfg.source_path,
        "added": [],
        "removed": [],
        "changed": [],
        "console_roles": "unchanged",
        "console_scim_tokens": "changed",
    });
    assert_eq!(
        last.arguments_digest,
        digest_of("admin.operators.reload", args)
    );
    for token in ["scim-one", "scim-two"] {
        let hex = crate::operators::token_sha256_hex(token);
        assert!(!v.to_string().contains(&hex), "{v}");
    }
}

/// A reload is all or nothing: with a mistake in the operators, the mappings or the tokens, the
/// old ones of all three stay in force. A token that is an operator's is a mistake in both
/// directions, also when the operator's entry has expired and when the file has no section and
/// the token is the one in force.
#[tokio::test]
async fn a_refused_reload_leaves_the_tokens_in_force() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let before = digest(&h);
    let good = [("scim-two", None)];
    let expired = "expires_at = \"2001-01-01T00:00:00Z\"\n";
    let roles = roles_file(&h, &[(VIEWERS, "viewer"), (ADMINS, "admin")]);
    for (what, text) in [
        ("no token", file(&h, &[], "")),
        (
            "three tokens",
            file(&h, &[("a", None), ("b", None), ("c", None)], ""),
        ),
        ("one twice", file(&h, &[("a", None), ("a", None)], "")),
        (
            "an unknown key",
            file(&h, &good, "[[admin_ui.scim.tokens]]\nrole = \"admin\"\n"),
        ),
        ("a bad end", file(&h, &[("scim-two", Some("soon"))], "")),
        ("[admin] token", file(&h, &[(ADMIN, None)], "")),
        (
            "an operator with a bad name",
            file(&h, &good, &operator("Alice", "alice-token", "")),
        ),
        (
            "an operator with the new token",
            file(&h, &good, &operator("alice", "scim-two", "")),
        ),
        (
            "an expired operator with the new token",
            file(&h, &good, &operator("alice", "scim-two", expired)),
        ),
        (
            "a new operator with the token in force",
            format!("{roles}{}", operator("alice", "scim-one", "")),
        ),
        ("no mapping", {
            let t = file(&h, &good, "");
            t.replace(&roles, "[admin_ui.oidc]\nroles = []\n")
        }),
    ] {
        let (st, v) = h.reload(&text).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{what}: {v}");
        assert_eq!(v["code"], "operators_invalid", "{what}: {v}");
        assert_eq!(check(&h, "scim-one"), TokenCheck::Live, "{what}");
        assert_eq!(check(&h, "scim-two"), TokenCheck::Unknown, "{what}");
        assert_eq!(digest(&h), before, "{what}");
        for token in ["scim-one", "scim-two", "alice-token", ADMIN] {
            assert!(
                !v.to_string()
                    .contains(&crate::operators::token_sha256_hex(token)),
                "{what}: {v}"
            );
        }
    }
    assert!(h
        .state
        .admin_credentials
        .snapshot()
        .named_digests()
        .all(|(n, _)| n == "admin"));
}

/// A file without the section leaves the tokens in force and says that a restart is needed; a
/// section that turns up while it is off is not turned on and not mentioned.
#[tokio::test]
async fn a_reload_turns_the_section_neither_off_nor_on() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let before = digest(&h);
    let roles = roles_file(&h, &[(VIEWERS, "viewer"), (ADMINS, "admin")]);
    let (st, v) = h.reload(&roles).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["console_scim_tokens"], "restart_needed");
    assert_eq!(check(&h, "scim-one"), TokenCheck::Live);
    assert_eq!(digest(&h), before);
    // Sign-in's part may be missing on its own.
    let text = file(&h, &[("scim-two", None)], "").replace(&roles, "");
    let (st, v) = h.reload(&text).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["console_roles"], "restart_needed");
    assert_eq!(v["console_scim_tokens"], "changed");
    assert_eq!(check(&h, "scim-two"), TokenCheck::Live);

    let h = restart(h, |c| c.admin_ui.scim = None).await;
    let off = digest(&h);
    let (st, v) = h.reload(&file(&h, &[("scim-one", None)], "")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(v.get("console_scim_tokens").is_none(), "{v}");
    assert!(h.state.console_scim().is_none());
    assert_eq!(digest(&h), off);
}

/// What the cluster's digest covers: the settings that decide who may sign in and what is
/// kept, and the tokens with their end. Not the address and the certificate, which are each
/// node's own. Without the section the digest is the one of a server that never had it.
#[tokio::test]
async fn the_digest_covers_the_settings_and_the_tokens() {
    let console_digest = |change: &dyn Fn(&mut Config), base: &Config| {
        let mut cfg = base.clone();
        change(&mut cfg);
        let oidc = super::super::ConsoleOidc::from_config(
            &cfg,
            crate::metrics::Metrics::new(),
            Arc::new(attenuo_audit::MemoryLeaseStore::new()),
            super::sign_in_key(),
        )
        .unwrap()
        .unwrap();
        oidc.console_digest(&oidc.roles(), oidc.scim().map(|s| s.tokens()).as_deref())
    };
    let h = start(UnknownAccountsRule::Refuse).await;
    let base = console_digest(&|_| {}, &h.cfg);
    assert_eq!(base, digest(&h));
    type Change = fn(&mut ConsoleScimSection);
    let covered: [(&str, Change); 9] = [
        ("join_claim", |s| s.join_claim = "sub".into()),
        ("unknown_accounts", |s| {
            s.unknown_accounts = UnknownAccountsRule::Allow;
        }),
        ("name", |s| s.name = "other".into()),
        ("max_accounts", |s| s.max_accounts += 1),
        ("max_groups", |s| s.max_groups += 1),
        ("max_members", |s| s.max_members += 1),
        ("token", |s| {
            s.tokens[0].token_sha256 = crate::operators::token_sha256_hex("scim-two");
        }),
        ("expires_at", |s| {
            s.tokens[0].expires_at = Some(time::OffsetDateTime::UNIX_EPOCH);
        }),
        ("another token", |s| {
            let mut t = s.tokens[0].clone();
            t.token_sha256 = crate::operators::token_sha256_hex("scim-two");
            s.tokens.push(t);
        }),
    ];
    let mut seen = vec![base.clone()];
    for (what, change) in covered {
        let d = console_digest(&|c| change(c.admin_ui.scim.as_mut().unwrap()), &h.cfg);
        assert!(!seen.contains(&d), "{what}");
        seen.push(d);
    }
    let own: Change = |s| {
        s.listen = "10.0.0.5:9999".parse().unwrap();
        s.tls_proxy = true;
    };
    assert_eq!(
        console_digest(&|c| own(c.admin_ui.scim.as_mut().unwrap()), &h.cfg),
        base
    );
    let off = console_digest(&|c| c.admin_ui.scim = None, &h.cfg);
    let o = h.cfg.admin_ui.oidc.as_ref().unwrap();
    assert_eq!(
        off,
        crate::cluster_status::console_roles_digest(
            &o.roles,
            &crate::cluster_status::console_settings(o, true)
        )
    );
}

// ---------------------------------------------------------------------------------------------
// The start.
// ---------------------------------------------------------------------------------------------

/// A start takes the section, and says once that it is experimental. A mistake in it still refuses
/// the start, and so does `[encryption]` beside it. Without the section there is no such line. On
/// Postgres it is `a_start_takes_the_section_for_a_scim_provider` in `tenancy::cluster_tests`.
#[tokio::test]
async fn a_start_takes_the_section_and_says_that_it_is_experimental() {
    const LINE: &str = "[admin_ui.scim] is experimental";
    let h = start(UnknownAccountsRule::Refuse).await;
    let mut s = stop(h).await;
    // From a file, as `attenuo-server --config` reads it.
    let text = toml::to_string(&s.cfg).unwrap();
    let mut read = Config::from_toml(&text).unwrap();
    read.apply_env();
    let lines = |cfg: &Config| {
        crate::scim::listener_tests::lines_of(|| drop(AppState::from_config(cfg).unwrap()))
    };
    let said = lines(&read);
    let warned: Vec<&str> = said.lines().filter(|l| l.contains(LINE)).collect();
    assert_eq!(warned.len(), 1, "{said}");
    assert!(
        warned[0].contains(" WARN ") && !warned[0].contains("scim-one"),
        "{warned:?}"
    );

    let refused = |cfg: &Config| format!("{:#}", AppState::from_config(cfg).err().unwrap());
    let mut sealed = s.cfg.clone();
    sealed.encryption = Some(serde_json::from_value(json!({ "backend": "file" })).unwrap());
    let e = refused(&sealed);
    assert!(e.contains("[encryption]"), "{e}");
    let scim = s.cfg.admin_ui.scim.as_mut().unwrap();
    scim.join_claim = "email".into();
    let e = refused(&s.cfg);
    assert!(e.contains("join_claim = \"email\""), "{e}");
    s.cfg.admin_ui.scim = None;
    assert!(!lines(&s.cfg).contains(LINE));
}
