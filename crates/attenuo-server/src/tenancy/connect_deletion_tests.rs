//! An operator deletes all connections of one user (ADR-0046 section 8), through a whole server:
//! `POST /admin/connections/delete`, the page sessions, the store, the record and the requests to
//! the tools.

use super::*;
use crate::connect::callbacks::STEPS;
use crate::connect::deletion::{AtDeletion, AT_DELETION, TOOL};
use crate::connect::flow::HOLD_THE_STORE;
use crate::routes::{REASON_ADMIN_ACTION, REASON_ADMIN_ACTION_UNFINISHED};

const ROLES: [&str; 3] = ["viewer", "operator", "admin"];

/// As long as the admin token has to be when other hosts reach the server.
fn role_token(tenant: &str, role: &str) -> String {
    format!("{tenant}-{role}-pass").repeat(3)
}

/// Each tenant gets an operator of each role, and the default one the platform's admin.
pub(in super::super) fn put_operators(f: &mut Fixture) {
    f.config.admin.token = Some(role_token("default", "admin"));
    for tenant in ["alpha", "beta"] {
        for role in ROLES {
            let hash = crate::operators::token_sha256_hex(&role_token(tenant, role));
            f.edit_tenant(tenant, |t| {
                format!(
                    "[[operators]]\nname = \"{role}-op\"\ntoken_sha256 = \"{hash}\"\n\
                     role = \"{role}\"\n{t}"
                )
            });
        }
    }
}

async fn ask_as(app: &axum::Router, tenant: &str, token: Option<&str>, body: Value) -> Answer {
    let path = format!("{}/admin/connections/delete", start(tenant));
    let token = token.map(bearer);
    let auth = token.as_deref().map(|t| ("authorization", t));
    send(app, "POST", &path, auth.as_slice(), Some(body)).await
}

/// `alpha` has two tools more than `tracker`: `wiki` and `board`.
struct Three {
    it: Flows,
    wiki: (Arc<AtTool>, Spawned),
    board: (Arc<AtTool>, Spawned),
}

impl Three {
    async fn new() -> Self {
        let all = Self {
            it: Flows::new().await,
            wiki: AtTool::spawn("github").await,
            board: AtTool::spawn("slack").await,
        };
        for (name, tool) in all.more() {
            let section = tool
                .section("", "")
                .replace("\"tracker\"", &format!("\"{name}\""));
            all.it.bed.f.edit_tenant("alpha", |t| {
                format!(
                    "{t}{section}[[upstreams]]\nname = \"{name}\"\n\
                     url = \"https://mcp.example.com/{name}\"\n\
                     [upstreams.credential]\nkind = \"user_connection\"\nprovider = \"{name}\"\n"
                )
            });
        }
        all.it.bed.reload().await;
        all
    }

    fn more(&self) -> [(&'static str, &Arc<AtTool>); 2] {
        [("wiki", &self.wiki.0), ("board", &self.board.0)]
    }

    fn all(&self) -> [(&'static str, &Arc<AtTool>); 3] {
        let [wiki, board] = self.more();
        [("board", board.1), ("tracker", &self.it.tool), wiki]
    }

    /// The user of `browser` connects all three.
    async fn connect(&self, browser: &mut Browser) {
        self.it.connect(browser, "alpha").await;
        self.connect_more(browser).await;
    }

    /// The user of `browser` connects `wiki` and `board`.
    async fn connect_more(&self, browser: &mut Browser) {
        for (name, tool) in self.more() {
            self.connect_to(browser, name, tool).await;
        }
    }

    async fn connect_to(&self, browser: &mut Browser, name: &str, tool: &Arc<AtTool>) {
        let path = format!("/t/alpha/connect/to/{name}");
        let page = browser.get(&self.it.bed.app, &path).await;
        let form = format!("csrf={}&settings={}", page.form_token(), settings(&page));
        let app = &self.it.bed.app;
        let page = browser.send(app, "POST", &path, &FORM, form).await;
        let back = tool.agree(&onward(&page));
        let page = browser.get(app, &back.url()).await;
        assert_eq!(page.to(), "/t/alpha/connect");
    }

    fn at(&self, name: &str, key: &str) -> Who {
        let provider = name.to_owned();
        let who = self.it.who(key);
        Who { provider, ..who }
    }

    /// The connections of the user: the id by the tool.
    async fn ids(&self, key: &str) -> BTreeMap<String, String> {
        self.it.ids("alpha", key).await
    }

    async fn connections(&self) -> Arc<crate::user_connection::Connections> {
        let pages = self.it.tenant("alpha").await.connect.clone().unwrap();
        Arc::clone(pages.place().connections())
    }
}

impl Flows {
    fn user(&self, key: &str) -> Value {
        json!({ "issuer": self.bed.idps[0].issuer, "user_key": key, "reason": "left" })
    }

    async fn delete_all(&self, tenant: &str, key: &str) -> Answer {
        let token = role_token(tenant, "admin");
        ask_as(&self.bed.app, tenant, Some(&token), self.user(key)).await
    }

    /// The same, in a task of its own.
    fn deleting_all(&self, tenant: &'static str, key: &str) -> tokio::task::JoinHandle<Answer> {
        let (app, body) = (self.bed.app.clone(), self.user(key));
        let token = role_token(tenant, "admin");
        tokio::spawn(async move { ask_as(&app, tenant, Some(&token), body).await })
    }

    /// The connections of the user: the id by the tool.
    async fn ids(&self, tenant: &str, key: &str) -> BTreeMap<String, String> {
        let who = self.who(key);
        let user = ConnectionUser::new(&who.issuer, &who.user_key).unwrap();
        let store = self.tenant(tenant).await;
        let all = store.stores.leases.connections_of_user(&user).unwrap();
        all.into_iter().map(|c| (c.provider, c.at.id)).collect()
    }

    /// The records of the deletes in the chain of `tenant`.
    async fn deletions(&self, tenant: &str) -> Vec<attenuo_core::DecisionRecord> {
        let all = self.tenant(tenant).await;
        let all = all.stores.audit.range(1, 10_000).unwrap().into_iter();
        all.map(|e| e.record).filter(|r| r.tool == TOOL).collect()
    }

    /// The last record of a delete is of `connections`.
    async fn assert_deleted(&self, tenant: &str, sessions: usize, connections: Value, done: bool) {
        let record = self.deletions(tenant).await.pop().unwrap();
        let arguments = json!({
            "issuer": self.bed.idps[0].issuer, "user_key": ALICE, "reason": "left",
            "page_sessions_ended": sessions, "connections": connections, "finished": done,
        });
        assert_eq!(record.arguments_digest, digest(TOOL, arguments));
        let reason = match done {
            true => REASON_ADMIN_ACTION,
            false => REASON_ADMIN_ACTION_UNFINISHED,
        };
        assert_eq!(record.reason, reason);
        assert_eq!(record.decision, Decision::Allow);
    }

    /// How many records of a delete, of one that ended `sessions` page sessions, are of
    /// `connections`.
    async fn recorded(&self, sessions: usize, connections: &Value, done: bool) -> usize {
        let arguments = json!({
            "issuer": self.bed.idps[0].issuer, "user_key": ALICE, "reason": "left",
            "page_sessions_ended": sessions, "connections": connections, "finished": done,
        });
        let digest = digest(TOOL, arguments);
        let all = self.deletions("alpha").await;
        let all = all.iter().filter(|r| r.arguments_digest == digest);
        all.count()
    }

    /// The index key goes out by which every connection made so far is found. Its id.
    fn lose_the_index_key(&self) -> String {
        let db = rusqlite::Connection::open(&self.bed.f.config.audit.sqlite_path).unwrap();
        let key =
            "SELECT dek_id FROM encryption_keys WHERE tenant = 'alpha' AND purpose = 'index' \
                   ORDER BY created_at LIMIT 1";
        let key: String = db.query_row(key, [], |r| r.get(0)).unwrap();
        self.bed.deployment.lose_the_key(&key);
        key
    }

    /// Nothing of the user is in the store, and nothing in the memory once the tools have answered.
    async fn assert_nothing_is_left(&self, tenant: &str, key: &str) {
        assert_eq!(self.ids(tenant, key).await, BTreeMap::new());
        assert!(self.opened(tenant, key).await.is_none());
        until("the entry goes", async || {
            !self.is_closed(tenant, key).await
        })
        .await;
    }
}

/// `connections` of an answer or a record.
fn shown(ids: &[(&str, &str, Value)]) -> Value {
    let one = |(id, provider, asked): &(&str, &str, Value)| json!({ "id": id, "provider": provider, "tool_is_asked": asked });
    ids.iter().map(one).collect()
}

/// `shown` in the order of the answer.
fn in_order_of(answer: &Value, mut shown: Value) -> Value {
    let place = |c: &Value| {
        let all = answer["connections"].as_array().unwrap();
        all.iter().position(|a| a["id"] == c["id"])
    };
    shown.as_array_mut().unwrap().sort_by_key(place);
    shown
}

// --- the whole way ----------------------------------------------------------------------------

/// Three connections go at once with their access tokens, the user's page sessions end in every
/// browser, each tool is asked once, and one record names all. Another user, the user with the same
/// key of another issuer, and the same user in another tenant keep theirs and stay signed in.
#[tokio::test]
async fn an_operator_deletes_all_connections_of_a_user() {
    let three = Three::new().await;
    let it = &three.it;
    let mut bob = it.signed_in("alpha", BOB).await;
    it.connect(&mut bob, "alpha").await;
    let mut beta = it.signed_in("beta", ALICE).await;
    it.connect(&mut beta, "beta").await;
    let mut partner = Browser::default();
    it.bed
        .sign_in(&mut partner, "alpha", "partner", json!({"sub": ALICE}))
        .await;
    it.connect(&mut partner, "alpha").await;
    let of_partner = it.rows_there();

    let mut alice = it.signed_in("alpha", ALICE).await;
    three.connect(&mut alice).await;
    let laptop = it.signed_in("alpha", ALICE).await;
    let ids = three.ids(ALICE).await;
    assert_eq!(ids.len(), 3);
    assert_eq!(it.rows_there(), of_partner + 3);
    let codes = three.all().map(|(name, tool)| (name, tool.codes()));
    let codes = BTreeMap::from(codes);

    let answer = it.delete_all("alpha", ALICE).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.json());
    let answer = answer.json();
    let want = three
        .all()
        .map(|(name, _)| (&*ids[name], name, json!(true)));
    let want = in_order_of(&answer, shown(&want));
    assert_eq!(
        answer,
        json!({
            "issuer": it.bed.idps[0].issuer, "issuer_in_force": true,
            "user_key": ALICE, "page_sessions_ended": 2,
            "deleted": 3, "connections": want, "reason": "left", "audit_id": answer["audit_id"],
        })
    );
    it.assert_nothing_is_left("alpha", ALICE).await;
    it.assert_deleted("alpha", 2, want, true).await;
    let record = it.deletions("alpha").await.pop().unwrap();
    assert_eq!(answer["audit_id"], record.id.to_string());
    for browser in [&alice, &laptop] {
        assert!(!it.bed.is_in(browser, "alpha").await);
    }
    let connections = three.connections().await;
    for (name, tool) in three.all() {
        until("the tool is asked", async || !tool.ends().is_empty()).await;
        tool.assert_ended_once();
        assert_eq!(tool.codes(), codes[name], "no refresh");
        let who = three.at(name, ALICE);
        assert!(connections.opened(&who).is_none(), "{name}");
        until("the entry goes", async || !connections.is_closed(&who)).await;
    }

    assert_eq!(it.rows_there(), of_partner);
    for (tenant, browser) in [("alpha", &bob), ("beta", &beta), ("alpha", &partner)] {
        assert!(it.bed.is_in(browser, tenant).await, "{tenant}");
    }
    for (tenant, key) in [("alpha", BOB), ("beta", ALICE)] {
        assert_eq!(it.rows(tenant, key).await.len(), 1, "{tenant}");
        assert!(it.opened(tenant, key).await.is_some(), "{tenant}");
    }
    let issuer = it.bed.idps[1].issuer.clone();
    let same_key = Who {
        issuer,
        ..it.who(ALICE)
    };
    assert!(connections.opened(&same_key).is_some());
    assert!(it.deletions("beta").await.is_empty());

    // The user can come back for as long as the company's provider signs them in.
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    assert!(it.opened("alpha", ALICE).await.is_some());
}

/// The default tenant's route has no prefix. A user without a connection is no error, and has a
/// record: the page sessions end all the same.
#[tokio::test]
async fn a_user_without_a_connection_is_no_error() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("default", ALICE).await;
    it.connect(&mut alice, "default").await;
    let (id, _) = it.row("default", ALICE).await;
    let answer = it.delete_all("default", ALICE).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.json());
    let want = shown(&[(&id, "tracker", json!(true))]);
    it.assert_deleted("default", 1, want, true).await;
    it.ended(1).await;
    it.assert_nothing_is_left("default", ALICE).await;

    let alice = it.signed_in("default", ALICE).await;
    let answer = it.delete_all("default", ALICE).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.json());
    let answer = answer.json();
    assert_eq!(answer["deleted"], 0);
    assert_eq!(answer["page_sessions_ended"], 1);
    assert_eq!(answer["connections"], json!([]));
    it.assert_deleted("default", 1, json!([]), true).await;
    assert!(!it.bed.is_in(&alice, "default").await);
    assert_eq!(it.deletions("default").await.len(), 2);
    it.assert_nothing_is_left("default", ALICE).await;
    it.ended(1).await;
}

/// An operator and an admin of the tenant may, and the default reason names them. A viewer, an
/// operator of another tenant, a wrong credential and nobody may not, and nothing changes.
#[tokio::test]
async fn the_route_needs_the_role_operator() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let app = &it.bed.app;
    let [viewer, operator, admin] = ROLES.map(|role| role_token("alpha", role));
    let other = role_token("beta", "admin");
    for (token, status, code) in [
        (Some(&*viewer), 403, "admin_role_insufficient"),
        (Some(&*other), 404, "tenant_unknown"),
        (Some("wrong"), 404, "tenant_unknown"),
        (None, 401, "missing_token"),
    ] {
        let answer = ask_as(app, "alpha", token, it.user(ALICE)).await;
        assert_eq!(answer.status, status, "{token:?} {}", answer.json());
        assert_eq!(answer.code(), code, "{token:?}");
    }
    assert!(it.bed.is_in(&alice, "alpha").await);
    assert!(it.opened("alpha", ALICE).await.is_some());
    assert!(it.deletions("alpha").await.is_empty());
    for (token, role, deleted) in [(operator, "operator", 1), (admin, "admin", 0)] {
        let mut body = it.user(ALICE);
        body.as_object_mut().unwrap().remove("reason");
        let answer = ask_as(app, "alpha", Some(&token), body).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.json());
        assert_eq!(answer.json()["deleted"], deleted);
        let reason = format!("deleted by {role}-op");
        assert_eq!(answer.json()["reason"], reason);
        let record = it.deletions("alpha").await.pop().unwrap();
        let who = format!("urn:attenuo:admin:t:alpha:{role}-op");
        assert_eq!(record.originating_subject, who);
    }
}

/// A body that does not name one user, or whose reason is against the rules of a revocation's,
/// changes nothing.
#[tokio::test]
async fn a_body_names_one_user() {
    let it = Flows::new().await;
    let alice = it.signed_in("alpha", ALICE).await;
    let issuer = it.bed.idps[0].issuer.clone();
    let token = role_token("alpha", "admin");
    for body in [
        json!({}),
        json!({ "issuer": issuer }),
        json!({ "user_key": ALICE }),
        json!({ "issuer": issuer, "user_key": "" }),
        json!({ "issuer": "", "user_key": ALICE }),
        json!({ "issuer": issuer, "user_key": "10\n01" }),
        json!({ "issuer": issuer, "user_key": 1001 }),
        json!({ "issuer": issuer, "user_key": ALICE, "provider": "tracker" }),
        json!({ "issuer": issuer, "user_key": ALICE, "reason": " " }),
        json!({ "issuer": issuer, "user_key": ALICE, "reason": "left\nthe company" }),
        json!({ "issuer": issuer, "user_key": ALICE, "reason": "x".repeat(501) }),
    ] {
        let answer = ask_as(&it.bed.app, "alpha", Some(&token), body.clone()).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(answer.code(), "invalid_request", "{body}");
    }
    assert!(it.bed.is_in(&alice, "alpha").await);
    assert!(it.deletions("alpha").await.is_empty());
}

// --- what is under way ------------------------------------------------------------------------

/// Where a flow of the user is when the delete begins.
#[derive(Clone, Copy, Debug, PartialEq)]
enum At {
    /// The user agrees at the tool.
    Tool,
    /// The callback waits for the tool to take the code.
    Code,
    /// The callback has the login and the record, and stores the row next.
    Store,
}

/// A flow that was begun before the delete leaves nothing behind, whichever step it is at.
#[tokio::test]
async fn a_flow_under_way_leaves_no_connection() {
    for at in [At::Tool, At::Code, At::Store] {
        let it = Flows::new().await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        let back = it.at_tool(&mut alice, "alpha").await;
        let hold = Arc::new(Semaphore::new(0));
        match at {
            At::Tool => {}
            At::Code => it.tool.set(|k| k.hold = Some(hold.clone())),
            At::Store => HOLD_THE_STORE.set(Some(hold.clone())),
        }
        let (app, url, mut tab) = (it.bed.app.clone(), it.url(&back), alice.clone());
        let callback = tokio::spawn(async move {
            if at == At::Tool {
                std::future::pending::<()>().await;
            }
            tab.get(&app, &url).await
        });
        match at {
            At::Tool => {}
            At::Code => until("the code is sent", async || it.tool.codes() == 1).await,
            At::Store => {
                until("it stores", async || it.is_closed("alpha", ALICE).await).await;
            }
        }
        let deleting = it.deleting_all("alpha", ALICE);
        if at == At::Tool {
            deleting.await.unwrap();
            callback.abort();
            let page = it.back(&mut alice, &back).await;
            assert!(page.status.is_client_error(), "{}", page.text);
            assert_eq!(it.tool.codes(), 0);
        } else {
            until("the session ends", async || it.bed.sessions("alpha") == 0).await;
            hold.add_permits(1);
            let page = callback.await.unwrap();
            let answer = deleting.await.unwrap();
            assert_eq!(answer.status, StatusCode::OK, "{at:?} {}", answer.json());
            if at == At::Code {
                assert_eq!(answer.json()["deleted"], 0);
                assert_refused(&page, StatusCode::FORBIDDEN, "not signed in here any more");
            } else {
                assert_eq!(answer.json()["deleted"], 1);
            }
            it.ended(1).await;
            it.tool.assert_ended_once();
        }
        assert!(!it.bed.is_in(&alice, "alpha").await, "{at:?}");
        it.assert_nothing_is_left("alpha", ALICE).await;
    }
}

/// A callback that stores a login is waited for, for longer than the 12 seconds that the delete
/// waits for the place of a connection.
#[tokio::test]
async fn the_delete_waits_for_a_callback_that_stores() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    let hold = Arc::new(Semaphore::new(0));
    HOLD_THE_STORE.set(Some(hold.clone()));
    let (app, url, mut tab) = (it.bed.app.clone(), it.url(&back), alice.clone());
    let callback = tokio::spawn(async move { tab.get(&app, &url).await });
    until("it stores", async || it.is_closed("alpha", ALICE).await).await;
    let deleting = it.deleting_all("alpha", ALICE);
    until("the session ends", async || it.bed.sessions("alpha") == 0).await;
    tokio::time::pause();
    tokio::time::sleep(Duration::from_secs(25)).await;
    assert!(!deleting.is_finished());
    // One of another user holds up nothing.
    let answer = it.delete_all("alpha", BOB).await;
    assert_eq!(answer.status, StatusCode::OK);
    tokio::time::resume();
    hold.add_permits(1);
    callback.await.unwrap().to();
    assert_eq!(deleting.await.unwrap().json()["deleted"], 1);
    it.ended(1).await;
    it.assert_nothing_is_left("alpha", ALICE).await;
}

/// The callback of a sign-in on the page runs when the delete begins: it is waited for, and the
/// session that it makes ends.
#[tokio::test]
async fn a_sign_in_under_way_leaves_no_session() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let mut other = Browser::default();
    let to = it.bed.begin(&mut other, "alpha", "company").await;
    let back = it.bed.idps[0].sign_in(&to, json!({ "sub": ALICE }));
    let hold = Arc::new(Semaphore::new(0));
    let asked = it.bed.idps[0].asked();
    it.bed.idps[0].set(|k| k.hold = Some(hold.clone()));
    let (app, url) = (it.bed.app.clone(), back.url());
    let callback = tokio::spawn(async move {
        let page = other.get(&app, &url).await;
        (page, other)
    });
    until("the code is sent", async || it.bed.idps[0].asked() > asked).await;
    let deleting = it.deleting_all("alpha", ALICE);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!deleting.is_finished());
    // That of another tenant holds up nothing.
    let answer = it.delete_all("beta", ALICE).await;
    assert_eq!(answer.status, StatusCode::OK);
    hold.add_permits(1);
    let (page, other) = callback.await.unwrap();
    page.to();
    let answer = deleting.await.unwrap().json();
    assert_eq!(answer["page_sessions_ended"], 2, "{answer}");
    assert_eq!(answer["deleted"], 1, "{answer}");
    assert!(!it.bed.is_in(&other, "alpha").await);
    it.assert_nothing_is_left("alpha", ALICE).await;
}

/// The caller goes away while the delete waits: it goes to its end.
#[tokio::test]
async fn a_delete_goes_on_without_its_caller() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let place = it.has_place("alpha", ALICE).await;
    let deleting = it.deleting_all("alpha", ALICE);
    until("it began", async || it.is_closed("alpha", ALICE).await).await;
    deleting.abort();
    assert!(deleting.await.is_err());
    drop(place);
    it.ended(1).await;
    it.assert_nothing_is_left("alpha", ALICE).await;
    assert_eq!(it.deletions("alpha").await.len(), 1);
}

// --- the tools --------------------------------------------------------------------------------

/// A tool that does not answer holds up neither the answer nor the other tools.
#[tokio::test]
async fn a_tool_that_does_not_answer_holds_up_nothing() {
    let three = Three::new().await;
    let it = &three.it;
    let mut alice = it.signed_in("alpha", ALICE).await;
    three.connect(&mut alice).await;
    let hold = Arc::new(Semaphore::new(0));
    // The first in the order of the names.
    three.board.0.set(|k| k.hold_end = Some(hold.clone()));
    let answer = it.delete_all("alpha", ALICE).await;
    assert_eq!(answer.json()["deleted"], 3, "{}", answer.json());
    for (_, tool) in three.all() {
        until("the tool is asked", async || !tool.ends().is_empty()).await;
    }
    let connections = three.connections().await;
    for (name, closed) in [("tracker", false), ("wiki", false), ("board", true)] {
        let who = three.at(name, ALICE);
        until(name, async || connections.is_closed(&who) == closed).await;
    }
    hold.add_permits(1);
    let who = three.at("board", ALICE);
    until("the entry goes", async || !connections.is_closed(&who)).await;
}

/// Something else has the places, as a refresh has that waits for its tool. The delete waits 12
/// seconds for all of them together, no call gets a token meanwhile, and each tool is asked once
/// its place is free.
#[tokio::test]
async fn the_places_are_waited_for_together() {
    let three = Three::new().await;
    let it = &three.it;
    let mut alice = it.signed_in("alpha", ALICE).await;
    three.connect(&mut alice).await;
    let ids = three.ids(ALICE).await;
    let connections = three.connections().await;
    let mut places = Vec::new();
    for (name, _) in three.all() {
        places.push(connections.place(&three.at(name, ALICE)).await);
    }
    let deleting = it.deleting_all("alpha", ALICE);
    until("it began", async || it.is_closed("alpha", ALICE).await).await;
    tokio::time::pause();
    let began = tokio::time::Instant::now();
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(!deleting.is_finished());
    for (name, _) in three.all() {
        assert!(connections.opened(&three.at(name, ALICE)).is_none());
    }
    assert_eq!(three.ids(ALICE).await, ids);
    let answer = deleting.await.unwrap().json();
    // It began a moment before.
    assert!((11..20).contains(&began.elapsed().as_secs()));
    let want = three
        .all()
        .map(|(name, _)| (&*ids[name], name, Value::Null));
    let want = in_order_of(&answer, shown(&want));
    assert_eq!(answer["connections"], want);
    assert!(three.ids(ALICE).await.is_empty());
    tokio::time::sleep(Duration::from_secs(60)).await;
    tokio::time::resume();
    for (_, tool) in three.all() {
        assert!(tool.ends().is_empty());
        drop(places.remove(0));
        until("the tool is asked", async || !tool.ends().is_empty()).await;
        tool.assert_ended_once();
    }
}

/// The settings of a tool changed after the sign-in: its connection goes, and it is not asked. The
/// others are.
#[tokio::test]
async fn a_tool_of_other_settings_is_not_asked() {
    let three = Three::new().await;
    let it = &three.it;
    let mut alice = it.signed_in("alpha", ALICE).await;
    three.connect(&mut alice).await;
    let ids = three.ids(ALICE).await;
    it.bed
        .f
        .edit_tenant("alpha", |t| t.replace("/revoke\"", "/other\""));
    it.bed.reload().await;
    let answer = it.delete_all("alpha", ALICE).await.json();
    let want = three
        .all()
        .map(|(name, _)| (&*ids[name], name, json!(name != "tracker")));
    let want = in_order_of(&answer, shown(&want));
    assert_eq!(answer["connections"], want);
    it.assert_deleted("alpha", 1, want, true).await;
    for (_, tool) in three.more() {
        until("the tool is asked", async || !tool.ends().is_empty()).await;
    }
    it.assert_nothing_is_left("alpha", ALICE).await;
    drop(it.has_place("alpha", ALICE).await);
    assert!(it.tool.ends().is_empty() && it.tool.at("/other").is_empty());
}

/// No upstream uses the tool any more, or it is not in the settings: its connection goes too.
#[tokio::test]
async fn a_connection_to_a_tool_that_is_not_in_the_settings_goes_too() {
    let three = Three::new().await;
    let it = &three.it;
    let mut alice = it.signed_in("alpha", ALICE).await;
    three.connect(&mut alice).await;
    let ids = three.ids(ALICE).await;
    it.bed.f.edit_tenant("alpha", |t| {
        let (rest, _) = t.rsplit_once("[[upstream_providers]]").unwrap();
        rest.to_owned()
    });
    it.bed.reload().await;
    let logged = Logged::default();
    let _log = tracing::subscriber::set_default(logged.subscriber());
    let answer = it.delete_all("alpha", ALICE).await.json();
    let want = three
        .all()
        .map(|(name, _)| (&*ids[name], name, json!(name != "board")));
    assert_eq!(answer["connections"], in_order_of(&answer, shown(&want)));
    assert!(three.ids(ALICE).await.is_empty());
    assert_eq!(it.rows_there(), 0);
    until("the log says so", async || {
        logged.lines("no upstream uses the provider").len() == 1
    })
    .await;
    assert!(three.board.0.ends().is_empty());
    let connections = three.connections().await;
    for (name, _) in three.all() {
        let who = three.at(name, ALICE);
        until("the entry goes", async || !connections.is_closed(&who)).await;
    }
}

// --- the store and the keys -------------------------------------------------------------------

/// The keys are out, so nobody can tell which rows are the user's: the answer is an error that says
/// so, the page sessions have ended, and the same call deletes them once the keys are back.
#[tokio::test]
async fn nothing_is_said_to_be_deleted_without_the_keys() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    it.bed.deployment.lose_the_keys(WrapErrorKind::Unavailable);
    let answer = it.delete_all("alpha", ALICE).await;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer.code(), "encryption_key_unavailable");
    let body = answer.json();
    assert_eq!(body["connections"]["deleted"], 0, "{body}");
    assert_eq!(body["connections"]["left"], 1, "{body}");
    let detail = body["detail"].as_str().unwrap();
    assert!(detail.contains("Send the same call again"), "{detail}");
    assert!(!detail.contains("is tried again"), "{detail}");
    it.bed.deployment.find_the_keys();
    it.assert_deleted("alpha", 1, json!([]), false).await;
    let record = it.deletions("alpha").await.pop().unwrap();
    assert_eq!(body["connections"]["audit_id"], record.id.to_string());
    assert!(!it.bed.is_in(&alice, "alpha").await);
    // It is not tried again by itself, and the row counts.
    until("the entry goes", async || {
        !it.is_closed("alpha", ALICE).await
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_eq!(it.row("alpha", ALICE).await.0, id);
    assert!(it.tool.ends().is_empty());

    let answer = it.delete_all("alpha", ALICE).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.json());
    let want = shown(&[(&id, "tracker", json!(true))]);
    it.assert_deleted("alpha", 0, want, true).await;
    it.ended(1).await;
    it.assert_nothing_is_left("alpha", ALICE).await;
}

/// One index key is out, so the user's own list cannot be had: all connections go all the same, and
/// the tools are asked, since the logins are found in the list of all, on whatever page. Those of
/// another user, and of the user with the same key at another issuer, stay and are in no record.
#[tokio::test]
async fn an_index_key_that_is_out_stops_nothing() {
    for answer_is_lost in [false, true] {
        let three = Three::new().await;
        let it = &three.it;
        let mut bob = it.signed_in("alpha", BOB).await;
        it.connect(&mut bob, "alpha").await;
        let mut partner = Browser::default();
        it.bed
            .sign_in(&mut partner, "alpha", "partner", json!({"sub": ALICE}))
            .await;
        it.connect(&mut partner, "alpha").await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        three.connect(&mut alice).await;
        let ids = three.ids(ALICE).await;
        it.lose_the_index_key();
        AT_DELETION.set(answer_is_lost.then_some(AtDeletion::AnswerIsLost));
        let answer = it.delete_all("alpha", ALICE).await;
        assert_eq!(answer.status.is_success(), !answer_is_lost);
        if answer_is_lost {
            // Whether the user has a newer connection cannot be known, so no tool is asked.
            let ids: Vec<_> = ids
                .iter()
                .map(|(p, id)| (&**id, &**p, Value::Null))
                .collect();
            until("the next try", async || {
                it.deletions("alpha").await.len() == 2
            })
            .await;
            let mut any_order = permutations(shown(&ids));
            let mut found = 0;
            for order in &mut any_order {
                found += it.recorded(1, order, true).await;
            }
            assert_eq!(found, 1);
            let connections = three.connections().await;
            for (name, tool) in three.all() {
                // A tool that was asked would have answered by then.
                let who = three.at(name, ALICE);
                until("the entry goes", async || !connections.is_closed(&who)).await;
                assert!(tool.ends().is_empty());
            }
        } else {
            let answer = answer.json();
            let want = three
                .all()
                .map(|(name, _)| (&*ids[name], name, json!(true)));
            let want = in_order_of(&answer, shown(&want));
            assert_eq!(answer["connections"], want);
            for (_, tool) in three.all() {
                until("the tool is asked", async || !tool.ends().is_empty()).await;
                tool.assert_ended_once();
            }
            it.assert_deleted("alpha", 1, want, true).await;
        }
        assert_eq!(it.rows_there(), 2);
        assert!(it.opened("alpha", BOB).await.is_some());
    }
}

/// The members of the list in every order.
fn permutations(list: Value) -> Vec<Value> {
    let all = list.as_array().unwrap();
    if all.len() < 2 {
        return vec![list];
    }
    let mut orders = Vec::new();
    for (at, first) in all.iter().enumerate() {
        let mut rest = all.clone();
        rest.remove(at);
        for mut order in permutations(Value::Array(rest)) {
            order.as_array_mut().unwrap().insert(0, first.clone());
            orders.push(order);
        }
    }
    orders
}

/// An index key is out, so the rows under it go one by one, and those of two tools cannot go. The
/// answer names the one that went, and its tool is asked at once. That one hangs, and the delete is
/// tried again all the same. What a try deletes has a record of its own, also when the try leaves
/// some, and its tool is asked once all have gone: the key is back by then, so it is known that the
/// user has no newer connection. No call uses any of the three until all have gone.
#[tokio::test]
async fn a_part_that_went_is_named_and_ended_and_the_rest_is_tried_again() {
    let three = Three::new().await;
    let it = &three.it;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    three.connect_to(&mut alice, "wiki", &three.wiki.0).await;
    let month = Duration::from_secs(31 * 24 * 3600);
    it.bed.deployment.clock.advance(month);
    it.next_second();
    let (board, hold) = (&three.board.0, Arc::new(Semaphore::new(0)));
    three.connect_to(&mut alice, "board", board).await;
    let ids = three.ids(ALICE).await;
    board.set(|k| k.hold_end = Some(hold.clone()));
    let stays = |name: &str| {
        it.sql(&format!(
            "CREATE TRIGGER {name}_stays BEFORE DELETE ON user_connections WHEN OLD.id = '{}' \
             BEGIN SELECT RAISE(ABORT, 'full'); END",
            ids[name]
        ));
    };
    stays("tracker");
    stays("wiki");
    let key = it.lose_the_index_key();
    let began = std::time::Instant::now();
    let answer = it.delete_all("alpha", ALICE).await;
    assert!(answer.status.is_server_error(), "{}", answer.json());
    let answer = answer.json();
    assert_eq!(answer["connections"]["deleted"], 1, "{answer}");
    let gone = shown(&[(&ids["board"], "board", json!(true))]);
    assert_eq!(answer["connections"]["gone"], gone);
    it.assert_deleted("alpha", 1, gone, false).await;
    until("the tool is asked", async || !board.ends().is_empty()).await;
    let connections = three.connections().await;
    let all_are_closed = || {
        for (name, _) in three.all() {
            assert!(connections.is_closed(&three.at(name, ALICE)), "{name}");
        }
    };
    all_are_closed();

    it.sql("DROP TRIGGER tracker_stays");
    until("one more goes", async || it.rows_there() == 1).await;
    // A request to a tool ends after 10 seconds.
    assert!(began.elapsed() < Duration::from_secs(8));
    until("its record", async || {
        it.deletions("alpha").await.len() == 2
    })
    .await;
    let gone = shown(&[(&ids["tracker"], "tracker", Value::Null)]);
    it.assert_deleted("alpha", 1, gone, false).await;
    all_are_closed();
    it.bed.deployment.find_the_key(&key);
    it.sql("DROP TRIGGER wiki_stays");
    until("the rest goes", async || it.rows_there() == 0).await;
    assert_eq!(hold.available_permits(), 0, "the tool still hangs");
    until("its record", async || {
        it.deletions("alpha").await.len() == 3
    })
    .await;
    let gone = shown(&[(&ids["wiki"], "wiki", Value::Null)]);
    it.assert_deleted("alpha", 1, gone, true).await;
    hold.add_permits(1);
    for (name, _) in three.all() {
        let who = three.at(name, ALICE);
        until("the entry goes", async || !connections.is_closed(&who)).await;
    }
    for (_, tool) in three.all() {
        tool.assert_ended_once();
    }
}

/// The work holds the place of its request until the last tool has answered, also when the caller
/// has gone.
#[tokio::test]
async fn a_delete_keeps_the_place_of_its_request_to_the_end() {
    for leaves in [false, true] {
        let it = Flows::new().await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        it.connect(&mut alice, "alpha").await;
        let hold = Arc::new(Semaphore::new(0));
        it.tool.set(|k| k.hold_end = Some(hold.clone()));
        let of_the_request = Arc::new(());
        let holders = || Arc::strong_count(&of_the_request) - 1;
        let request = it.delete_all("alpha", ALICE);
        let request = crate::place::holding(Arc::clone(&of_the_request), request);
        if leaves {
            // The work waits for the place of the connection.
            let place = it.has_place("alpha", ALICE).await;
            let waited = tokio::time::timeout(Duration::from_millis(500), request).await;
            assert!(waited.is_err());
            assert_eq!(holders(), 1, "the caller has gone");
            drop(place);
        } else {
            assert_eq!(request.await.status, StatusCode::OK);
        }
        it.ended(1).await;
        assert_eq!(holders(), 1, "{leaves}: the tool is asked");
        hold.add_permits(1);
        until("the place comes back", async || holders() == 0).await;
    }
}

/// A delete that is tried again holds no place of a request, between the tries and while a tool is
/// asked after them. The first run does for as long as a tool has not answered it.
#[tokio::test]
async fn a_delete_that_is_tried_again_holds_no_place_of_a_request() {
    let three = Three::new().await;
    let it = &three.it;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    // The next row is under another index key. Without the first one the store deletes each row by
    // itself, so one can go without the other.
    let month = Duration::from_secs(31 * 24 * 3600);
    it.bed.deployment.clock.advance(month);
    it.next_second();
    let (board, first) = (&three.board.0, Arc::new(Semaphore::new(0)));
    three.connect_to(&mut alice, "board", board).await;
    board.set(|k| k.hold_end = Some(first.clone()));
    let again = Arc::new(Semaphore::new(0));
    it.tool.set(|k| k.hold_end = Some(again.clone()));
    let ids = three.ids(ALICE).await;
    it.sql(&format!(
        "CREATE TRIGGER stays BEFORE DELETE ON user_connections WHEN OLD.id = '{}' \
         BEGIN SELECT RAISE(ABORT, 'full'); END",
        ids["tracker"]
    ));
    let key = it.lose_the_index_key();
    let of_the_request = Arc::new(());
    let holders = || Arc::strong_count(&of_the_request) - 1;
    let request = it.delete_all("alpha", ALICE);
    let answer = crate::place::holding(Arc::clone(&of_the_request), request).await;
    assert!(answer.status.is_server_error(), "{}", answer.json());
    assert_eq!(answer.json()["connections"]["deleted"], 1);
    until("the first tool is asked", async || !board.ends().is_empty()).await;
    assert_eq!(holders(), 1, "a tool of the first run is asked");
    first.add_permits(1);
    until("the place comes back", async || holders() == 0).await;
    let who = three.at("tracker", ALICE);
    let connections = three.connections().await;
    assert!(connections.is_closed(&who), "it goes on");
    it.bed.deployment.find_the_key(&key);
    it.sql("DROP TRIGGER stays");
    it.ended(1).await;
    assert_eq!(holders(), 0, "the tool is asked");
    again.add_permits(1);
    until("the entry goes", async || !connections.is_closed(&who)).await;
}

/// The store deletes some and fails: the answer is an error with their number, no call uses any of
/// the connections, the tools of those that went are asked, and the others go when the store is
/// back, with a record of their own.
#[tokio::test]
async fn a_delete_in_part_is_an_error_and_is_tried_again() {
    let three = Three::new().await;
    let it = &three.it;
    let mut alice = it.signed_in("alpha", ALICE).await;
    three.connect(&mut alice).await;
    let ids = three.ids(ALICE).await;
    it.sql(&format!(
        "CREATE TRIGGER stays BEFORE DELETE ON user_connections WHEN OLD.id = '{}' \
         BEGIN SELECT RAISE(ABORT, 'full'); END",
        ids["tracker"]
    ));
    let answer = it.delete_all("alpha", ALICE).await;
    assert!(answer.status.is_server_error(), "{}", answer.json());
    let body = answer.json();
    let left = three.ids(ALICE).await;
    assert_eq!(body["connections"]["deleted"], 3 - left.len(), "{body}");
    assert!(left.contains_key("tracker"));
    let detail = body["detail"].as_str().unwrap();
    assert!(detail.contains("is tried again"), "{detail}");
    let first = it.deletions("alpha").await;
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].reason, REASON_ADMIN_ACTION_UNFINISHED);
    assert!(!it.bed.is_in(&alice, "alpha").await);
    let connections = three.connections().await;
    tokio::time::sleep(Duration::from_millis(1800)).await;
    for (name, _) in three.all() {
        assert!(connections.is_closed(&three.at(name, ALICE)), "{name}");
    }
    assert!(it.tool.ends().is_empty());

    it.sql("DROP TRIGGER stays");
    for (name, tool) in three.all() {
        until("the tool is asked", async || !tool.ends().is_empty()).await;
        tool.assert_ended_once();
        let who = three.at(name, ALICE);
        until("the entry goes", async || !connections.is_closed(&who)).await;
    }
    assert!(three.ids(ALICE).await.is_empty());
    // One of the answer, and one of the try that deleted them. A try that deletes nothing has none.
    let records = it.deletions("alpha").await;
    let reasons: Vec<_> = records.iter().map(|r| &*r.reason).collect();
    assert_eq!(
        reasons,
        [REASON_ADMIN_ACTION_UNFINISHED, REASON_ADMIN_ACTION]
    );
}

/// The delete is tried again when it is sent once more, and this time the keys are gone. That second
/// one drops what it closed, and the entry stays closed for the first one, which goes on until the
/// keys are back.
#[tokio::test]
async fn the_entry_stays_closed_for_the_delete_that_goes_on() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    it.no_delete();
    let answer = it.delete_all("alpha", ALICE).await;
    assert!(answer.status.is_server_error(), "{}", answer.json());
    it.bed.deployment.lose_the_keys(WrapErrorKind::Unavailable);
    let answer = it.delete_all("alpha", ALICE).await;
    assert_eq!(answer.code(), "encryption_key_unavailable");
    drop(it.has_place("alpha", ALICE).await);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(it.is_closed("alpha", ALICE).await);
    it.bed.deployment.find_the_keys();
    it.sql("DROP TRIGGER stays");
    it.ended(1).await;
    it.assert_nothing_is_left("alpha", ALICE).await;
}

/// The answer to the delete is lost, and the rows have gone: the next try finds none, so they are
/// recorded as deleted, and the tool is asked.
#[tokio::test]
async fn a_delete_whose_answer_is_lost_is_recorded() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    AT_DELETION.set(Some(AtDeletion::AnswerIsLost));
    let answer = it.delete_all("alpha", ALICE).await;
    assert!(answer.status.is_server_error(), "{}", answer.json());
    let body = answer.json();
    assert_eq!(body["connections"]["deleted"], 0);
    assert_eq!(body["connections"]["left"], Value::Null);
    it.assert_deleted("alpha", 1, json!([]), false).await;
    it.ended(1).await;
    it.tool.assert_ended_once();
    let want = shown(&[(&id, "tracker", Value::Null)]);
    it.assert_deleted("alpha", 1, want, true).await;
    it.assert_nothing_is_left("alpha", ALICE).await;
}

/// The user signs in anew while the delete is tried again: the new connection goes with the others,
/// and no call uses it any more. A sign-in after that stays.
#[tokio::test]
async fn a_sign_in_before_the_delete_has_ended_is_deleted_too() {
    let it = Flows::of("github", "").await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    it.no_delete();
    let answer = it.delete_all("alpha", ALICE).await;
    assert!(answer.status.is_server_error(), "{}", answer.json());
    it.next_second();
    // The first try after this comes later than the sign-in.
    tokio::time::sleep(Duration::from_millis(1600)).await;
    it.sql("DROP TRIGGER stays");
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let codes = it.tool.codes();
    until("the rows go", async || it.rows_there() == 0).await;
    assert!(it.opened("alpha", ALICE).await.is_none());
    it.assert_nothing_is_left("alpha", ALICE).await;
    until("the tool is asked", async || !it.tool.ends().is_empty()).await;
    let (access, _) = it.tool.last();
    let ends = it.tool.ends();
    assert!(ends.iter().any(|end| end.body.contains(&access)));
    assert_eq!(it.tool.codes(), codes, "no refresh");
    let records = it.deletions("alpha").await;
    assert_eq!(records.last().unwrap().reason, REASON_ADMIN_ACTION);

    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(it.rows("alpha", ALICE).await.len(), 1);
    assert!(it.opened("alpha", ALICE).await.is_some());
}

/// The user signs in anew while the delete is tried again. The next try closes the new entry before
/// it deletes the rows: while that delete is under way no call has the token.
#[tokio::test]
async fn an_entry_that_opened_since_is_closed_before_its_row_goes() {
    let it = Flows::of("github", "").await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    it.no_delete();
    let answer = it.delete_all("alpha", ALICE).await;
    assert!(answer.status.is_server_error(), "{}", answer.json());
    it.next_second();
    // The first try after this comes later than the sign-in.
    tokio::time::sleep(Duration::from_millis(1600)).await;
    it.sql("DROP TRIGGER stays");
    AT_DELETION.set(Some(AtDeletion::AnswerIsSlow));
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    assert!(it.opened("alpha", ALICE).await.is_some());
    until("the rows go", async || it.rows_there() == 0).await;
    let tries = it.deletions("alpha").await;
    assert_ne!(tries.last().unwrap().reason, REASON_ADMIN_ACTION);
    assert!(it.opened("alpha", ALICE).await.is_none());
    assert!(it.is_closed("alpha", ALICE).await);
    it.assert_nothing_is_left("alpha", ALICE).await;
}

/// The node loses the lead, or the tenant is not served any more, while the delete is tried again:
/// the tries end with a line in the log.
#[tokio::test]
async fn a_delete_is_not_tried_again_without_the_lead_or_the_tenant() {
    for lead in [true, false] {
        let mut it = Flows::new().await;
        it.restart_as_leader();
        let mut alice = it.signed_in("alpha", ALICE).await;
        it.connect(&mut alice, "alpha").await;
        it.no_delete();
        let logged = Logged::default();
        let _log = tracing::subscriber::set_default(logged.subscriber());
        let answer = it.delete_all("alpha", ALICE).await;
        assert!(answer.status.is_server_error(), "{}", answer.json());
        let pages = it.tenant("alpha").await.connect.clone().unwrap();
        if lead {
            it.bed.state.leadership.set_serving(None);
            it.bed.state.leadership.set_serving(Some(2));
        } else {
            pages.place().connections().shut_down();
        }
        it.sql("DROP TRIGGER stays");
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert_eq!(it.rows("alpha", ALICE).await.len(), 1, "{lead}");
        let ends = logged.lines("some may still be stored");
        assert_eq!(ends.len(), 1, "{lead}");
        assert_eq!(it.deletions("alpha").await.len(), 1);
        assert!(it.tool.ends().is_empty());
    }
}

/// The delete stands when its record cannot be written: the answer says so, and it is counted.
#[tokio::test]
async fn a_delete_without_a_record_stands() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    it.no_record(TOOL);
    let answer = it.delete_all("alpha", ALICE).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.json());
    assert_eq!(answer.json()["deleted"], 1);
    assert_eq!(answer.json()["audit_id"], Value::Null);
    it.ended(1).await;
    it.assert_nothing_is_left("alpha", ALICE).await;
    assert!(it.deletions("alpha").await.is_empty());
}

/// An older row that is beside the newest one of its tool goes too, and the tool is asked once to
/// end each of the two logins, also when an index key is out.
#[tokio::test]
async fn an_older_row_beside_the_newer_one_goes_too() {
    for key_is_out in [false, true] {
        let it = Flows::new().await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        let ids = it.two_rows(&mut alice, false).await;
        if key_is_out {
            it.lose_the_index_key();
        }
        let answer = it.delete_all("alpha", ALICE).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.json());
        let answer = answer.json();
        assert_eq!(answer["deleted"], 2, "{answer}");
        let want = ids.each_ref().map(|id| (&**id, "tracker", json!(true)));
        let want = in_order_of(&answer, shown(&want));
        assert_eq!(answer["connections"], want, "{key_is_out}");
        assert_eq!(it.rows_there(), 0);
        it.ended(2).await;
        let ends = it.tool.ends();
        assert_ne!(ends[0].body, ends[1].body);
        assert!(it.opened("alpha", ALICE).await.is_none());
        it.ended(2).await;
    }
}

// --- several at once --------------------------------------------------------------------------

/// The answer to the delete is lost, and so is the one to the call that the operator sends then.
/// The connection has gone with the first and nobody knows: the later delete goes on for both, and
/// it has one record with its id, a line in the log, and one request to the tool.
#[tokio::test]
async fn a_later_delete_goes_on_with_what_is_not_known() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    let logged = Logged::default();
    let _log = tracing::subscriber::set_default(logged.subscriber());
    for _ in 0..2 {
        AT_DELETION.set(Some(AtDeletion::AnswerIsLost));
        let answer = it.delete_all("alpha", ALICE).await;
        assert!(answer.status.is_server_error(), "{}", answer.json());
        assert_eq!(answer.json()["connections"]["gone"], json!([]));
    }
    it.ended(1).await;
    it.assert_nothing_is_left("alpha", ALICE).await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    // Two of the answers, and one of the delete that went on.
    assert_eq!(it.deletions("alpha").await.len(), 3);
    let want = shown(&[(&id, "tracker", Value::Null)]);
    it.assert_deleted("alpha", 0, want, true).await;
    let lines = logged.lines("an operator deleted a user's connections");
    let named = lines.iter().filter(|line| line.contains(&id));
    assert_eq!(named.count(), 1, "{lines:?}");
    it.tool.assert_ended_once();
}

/// A sign-in that replaces a connection, a disconnect and an operator's delete wait while another
/// has the user's turn at the store, and go on after it.
#[tokio::test]
async fn whoever_deletes_a_connection_waits_for_a_turn() {
    async fn waits<T>(it: &Flows, work: impl std::future::Future<Output = T>) -> T {
        let who = it.who(ALICE);
        let user = ConnectionUser::new(&who.issuer, &who.user_key).unwrap();
        let pages = it.tenant("alpha").await.connect.clone().unwrap();
        let (id, _) = it.row("alpha", ALICE).await;
        let turn = pages.turn_of(&user).await;
        let other = async {
            tokio::time::sleep(Duration::from_millis(400)).await;
            assert_eq!(it.row("alpha", ALICE).await.0, id);
            drop(turn);
        };
        tokio::join!(work, other).0
    }
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (first, _) = it.row("alpha", ALICE).await;
    it.next_second();
    let back = it.at_tool(&mut alice, "alpha").await;
    waits(&it, it.back(&mut alice, &back)).await;
    assert_ne!(it.row("alpha", ALICE).await.0, first);
    let page = waits(&it, it.disconnect(&mut alice, "alpha")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    assert_eq!(it.rows_there(), 0);
    it.next_second();
    it.connect(&mut alice, "alpha").await;
    let answer = waits(&it, it.delete_all("alpha", ALICE)).await;
    assert_eq!(answer.json()["deleted"], 1, "{}", answer.json());
}

/// The answer to the delete is lost, and the operator's next call has one: it names what the first
/// one deleted. The first is not tried again after that, and has no second record.
#[tokio::test]
async fn the_next_call_says_what_became_of_the_first() {
    let it = Flows::of("github", "").await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    AT_DELETION.set(Some(AtDeletion::AnswerIsLost));
    let answer = it.delete_all("alpha", ALICE).await;
    assert!(answer.status.is_server_error(), "{}", answer.json());
    let answer = it.delete_all("alpha", ALICE).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.json());
    let want = shown(&[(&id, "tracker", json!(true))]);
    assert_eq!(answer.json()["connections"], want);
    // The first would be tried after half a second.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(it.deletions("alpha").await.len(), 2);
    it.ended(1).await;
    it.assert_nothing_is_left("alpha", ALICE).await;
    it.ended(1).await;
    // With the access token that the first delete took from the memory, so without a refresh.
    it.tool.assert_ended_once();
    assert_eq!(it.tool.codes(), 1);
}

/// The store fails for an operator's delete and then for the user's own disconnect, at the one tool
/// that is still in the settings. The delete goes on beside it, so the connections to the other
/// tools go too.
#[tokio::test]
async fn a_disconnect_does_not_stop_a_delete() {
    let three = Three::new().await;
    let it = &three.it;
    let mut alice = it.signed_in("alpha", ALICE).await;
    three.connect(&mut alice).await;
    it.bed.f.edit_tenant("alpha", |t| {
        let mut sections = t.split("[[upstream_providers]]");
        let first = [sections.next().unwrap(), sections.next().unwrap()];
        first.join("[[upstream_providers]]")
    });
    it.bed.reload().await;
    it.no_delete();
    let answer = it.delete_all("alpha", ALICE).await;
    assert!(answer.status.is_server_error(), "{}", answer.json());
    let mut alice = it.signed_in("alpha", ALICE).await;
    let page = it.disconnect(&mut alice, "alpha").await;
    assert!(page.status.is_server_error(), "{}", page.text);
    assert_eq!(it.rows_there(), 3);
    it.sql("DROP TRIGGER stays");
    until("all rows go", async || it.rows_there() == 0).await;
    it.assert_nothing_is_left("alpha", ALICE).await;
    it.ended(1).await;
}

/// The store did not say whether the delete took the connection, and it had not. The user's own
/// disconnect deletes it and has the record, so the delete says nothing of it.
#[tokio::test]
async fn a_row_that_a_disconnect_deletes_is_not_in_the_record_of_the_delete() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    AT_DELETION.set(Some(AtDeletion::AnswerIsLostAndRowsStay));
    let answer = it.delete_all("alpha", ALICE).await;
    assert!(answer.status.is_server_error(), "{}", answer.json());
    it.no_delete();
    let mut alice = it.signed_in("alpha", ALICE).await;
    // The next try after this comes two seconds later.
    tokio::time::sleep(Duration::from_millis(1600)).await;
    it.sql("DROP TRIGGER stays");
    let page = it.disconnect(&mut alice, "alpha").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    assert_eq!(it.rows_there(), 0);
    until("the delete ends", async || {
        it.deletions("alpha").await.len() == 2
    })
    .await;
    it.assert_deleted("alpha", 1, json!([]), true).await;
    let ended = it.events("alpha").await;
    let ended = ended
        .iter()
        .filter(|(tool, _)| tool == "connect.disconnected");
    assert_eq!(ended.count(), 1);
    it.ended(1).await;
    it.assert_nothing_is_left("alpha", ALICE).await;
}

/// The delete fails and is tried again. Meanwhile the login in the row changes, as by a refresh
/// that was under way: the tool is asked to end the one that the row has when it goes. A row that
/// does not open any more by then is ended with the login that was read before.
#[tokio::test]
async fn the_login_that_is_ended_is_the_one_that_the_row_had_last() {
    for is_replaced in [true, false] {
        let it = Flows::new().await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        it.connect(&mut alice, "alpha").await;
        it.no_delete();
        let answer = it.delete_all("alpha", ALICE).await;
        assert!(answer.status.is_server_error(), "{}", answer.json());
        let row = it.rows("alpha", ALICE).await.remove(0);
        let before = row.credential.unwrap();
        // No try is at the store meanwhile.
        let turn = it.turn(ALICE).await;
        let last = match is_replaced {
            true => "the-next-login",
            false => before.token(),
        };
        if is_replaced {
            let token = zeroize::Zeroizing::new(last.to_owned());
            let next = attenuo_audit::ConnectionCredential::new(
                before.kind(),
                token,
                before.data().clone(),
            );
            let alpha = attenuo_core::TenantId::parse("alpha").unwrap();
            let (store, now) = (it.bed.state.unscoped_leases(), it.bed.state.now());
            let next = next.unwrap();
            let done = store.replace_connection_credential(&alpha, "tracker", &row.at, &next, now);
            let done = done.unwrap();
            assert!(matches!(done, attenuo_audit::ConnectionChange::Done(_)));
        } else {
            it.spoil();
        }
        it.sql("DROP TRIGGER stays");
        drop(turn);
        it.ended(1).await;
        let asked = it.tool.ends().remove(0).body;
        assert!(asked.contains(last), "{asked}");
        assert_eq!(asked.contains(before.token()), !is_replaced, "{asked}");
        it.assert_nothing_is_left("alpha", ALICE).await;
    }
}

/// The store fails for a first delete and answers the next one. What the user connects after that
/// answer stays: the first one is not tried again.
#[tokio::test]
async fn a_delete_that_has_its_answer_ends_the_tries_of_an_earlier_one() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    it.no_delete();
    let answer = it.delete_all("alpha", ALICE).await;
    assert!(answer.status.is_server_error(), "{}", answer.json());
    // The next try after this comes two seconds later, and the sign-in is ahead of it.
    tokio::time::sleep(Duration::from_millis(1600)).await;
    it.sql("DROP TRIGGER stays");
    let answer = it.delete_all("alpha", ALICE).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.json());
    assert_eq!(it.rows_there(), 0);
    let records = it.deletions("alpha").await.len();
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    tokio::time::sleep(Duration::from_millis(3000)).await;
    assert_eq!(it.row("alpha", ALICE).await.0, id);
    assert_eq!(it.opened("alpha", ALICE).await.unwrap().0, id);
    assert!(!it.is_closed("alpha", ALICE).await);
    assert_eq!(it.deletions("alpha").await.len(), records);
    it.ended(1).await;
}

/// The store loses the answer again and again, and the connection stays. It is known once as one of
/// which nobody knows whether it went, however many tries there were.
#[tokio::test]
async fn a_row_that_is_not_known_is_kept_once() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    let logged = Logged::default();
    let _log = tracing::subscriber::set_default(logged.subscriber());
    AT_DELETION.set(Some(AtDeletion::AnswerIsLostAndRowsStay));
    let answer = it.delete_all("alpha", ALICE).await;
    assert!(answer.status.is_server_error(), "{}", answer.json());
    for _ in 0..2 {
        AT_DELETION.set(Some(AtDeletion::AnswerIsLostAndRowsStay));
        until("the next try", async || {
            let left = AT_DELETION.take();
            AT_DELETION.set(left);
            left.is_none()
        })
        .await;
    }
    // The try that took the last one has ended.
    drop(it.turn(ALICE).await);
    let pages = it.tenant("alpha").await.connect.clone().unwrap();
    pages.place().connections().shut_down();
    let ends = || logged.lines("some may still be stored");
    until("the tries end", async || !ends().is_empty()).await;
    assert_eq!(ends()[0].matches(&*id).count(), 1, "{:?}", ends());
    assert_eq!(it.row("alpha", ALICE).await.0, id);
}

/// A try of a delete that failed waits for the user's turn at the store, as the first one does.
#[tokio::test]
async fn a_delete_that_is_tried_again_waits_for_a_turn() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    it.no_delete();
    let answer = it.delete_all("alpha", ALICE).await;
    assert!(answer.status.is_server_error(), "{}", answer.json());
    let turn = it.turn(ALICE).await;
    it.sql("DROP TRIGGER stays");
    // The tries come half a second, one and two seconds after each other.
    tokio::time::sleep(Duration::from_millis(2200)).await;
    assert_eq!(it.row("alpha", ALICE).await.0, id);
    drop(turn);
    it.ended(1).await;
    it.assert_nothing_is_left("alpha", ALICE).await;
}

/// The same with a sign-in that replaces the connection: that has the record, and the delete names
/// the new connection only.
#[tokio::test]
async fn a_row_that_a_sign_in_replaced_is_not_in_the_record_of_the_delete() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    AT_DELETION.set(Some(AtDeletion::AnswerIsLostAndRowsStay));
    let answer = it.delete_all("alpha", ALICE).await;
    assert!(answer.status.is_server_error(), "{}", answer.json());
    it.no_delete();
    it.next_second();
    let mut alice = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    // The next try after this comes two seconds later.
    tokio::time::sleep(Duration::from_millis(1600)).await;
    it.sql("DROP TRIGGER stays");
    it.back(&mut alice, &back).await.to();
    let (new, _) = it.row("alpha", ALICE).await;
    until("the delete ends", async || {
        it.deletions("alpha").await.len() == 2
    })
    .await;
    let want = shown(&[(&new, "tracker", Value::Null)]);
    it.assert_deleted("alpha", 1, want, true).await;
    it.assert_nothing_is_left("alpha", ALICE).await;
}

/// The same the other way round: the store did not say whether a disconnect took the connection,
/// and an operator's delete takes it.
#[tokio::test]
async fn a_row_that_the_delete_takes_is_not_in_the_record_of_a_disconnect() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    AT_DELETE.set(Some(AtDelete::AnswerIsLostAndRowStays));
    let page = it.disconnect(&mut alice, "alpha").await;
    assert_eq!(
        page.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        page.text
    );
    let answer = it.delete_all("alpha", ALICE).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.json());
    let want = shown(&[(&id, "tracker", json!(true))]);
    assert_eq!(answer.json()["connections"], want);
    // The next try of the disconnect.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let ended = it.events("alpha").await;
    let ended = ended
        .iter()
        .filter(|(tool, _)| tool == "connect.disconnected");
    assert_eq!(ended.count(), 0);
    it.ended(1).await;
    it.assert_nothing_is_left("alpha", ALICE).await;
}

/// The delete is tried again without the place, and the user signs in anew. The callback has stored
/// its row and not opened the entry yet when the row is deleted: once it has, the entry is closed
/// again, and the tool is asked to end that login with its access token.
#[tokio::test]
async fn an_entry_that_opens_after_its_row_has_gone_is_closed() {
    let it = Flows::of("github", "").await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    it.no_delete();
    let answer = it.delete_all("alpha", ALICE).await;
    assert!(answer.status.is_server_error(), "{}", answer.json());
    it.next_second();
    let mut alice = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    let hold = Arc::new(Semaphore::new(0));
    HOLD_AFTER_THE_STORE.set(Some(hold.clone()));
    it.sql("DROP TRIGGER stays");
    let callback = it.coming_back(&alice, &back);
    until("the rows go", async || {
        it.tool.codes() == 2 && it.rows_there() == 0
    })
    .await;
    let (access, _) = it.tool.last();
    hold.add_permits(1);
    callback.await.unwrap();
    it.assert_nothing_is_left("alpha", ALICE).await;
    let ends = || it.tool.ends();
    until("the tool is asked", async || {
        ends().iter().any(|end| end.body.contains(&access))
    })
    .await;
    drop(it.has_place("alpha", ALICE).await);
    assert!(it.opened("alpha", ALICE).await.is_none());
}

/// Two deletes wait for the same callback, and both go on once it has ended.
#[tokio::test]
async fn two_deletes_wait_for_one_callback() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    let hold = Arc::new(Semaphore::new(0));
    HOLD_THE_STORE.set(Some(hold.clone()));
    let callback = it.coming_back(&alice, &back);
    until("it stores", async || it.is_closed("alpha", ALICE).await).await;
    let both = [(); 2].map(|()| it.deleting_all("alpha", ALICE));
    tokio::time::sleep(Duration::from_millis(300)).await;
    hold.add_permits(1);
    callback.await.unwrap();
    let mut deleted = 0;
    for one in both {
        let answer = tokio::time::timeout(Duration::from_secs(10), one).await;
        let answer = answer.expect("it goes on").unwrap();
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.json());
        deleted += answer.json()["deleted"].as_u64().unwrap();
    }
    assert_eq!(deleted, 1);
    it.ended(1).await;
    it.assert_nothing_is_left("alpha", ALICE).await;
}

/// A callback is in the list that a delete waits for from before its last look at the page session
/// until its entry is open. One of a sign-in on the page is there from before its provider is asked
/// until its session is there.
#[tokio::test]
async fn a_callback_is_in_the_list_for_as_long_as_it_can_leave_something() {
    let it = Flows::new().await;
    STEPS.take();
    let mut alice = it.signed_in("alpha", ALICE).await;
    let of_the_page = [
        ("the provider is asked", true),
        ("the session begins", true),
    ];
    assert_eq!(STEPS.take(), of_the_page);
    it.connect(&mut alice, "alpha").await;
    let of_a_tool = [
        ("the last look at the session", true),
        ("the entry is opened", true),
    ];
    assert_eq!(STEPS.take(), of_a_tool);
}

// --- the tenant and the lead ------------------------------------------------------------------

/// The tenant is disabled and served again while the delete waits. The connections and sessions of
/// the state that is served now are not those that this can end: nothing is deleted, and the answer
/// says so. The same call deletes them.
#[tokio::test]
async fn a_delete_ends_with_the_state_it_began_in() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    let place = it.has_place("alpha", ALICE).await;
    let deleting = it.deleting_all("alpha", ALICE);
    until("it began", async || it.is_closed("alpha", ALICE).await).await;
    let f = &it.bed.f;
    f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
    it.bed.reload().await;
    f.edit_tenant("alpha", |t| t.replacen("enabled = false\n", "", 1));
    it.bed.reload().await;
    let alice = it.signed_in("alpha", ALICE).await;
    drop(place);
    let answer = deleting.await.unwrap();
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer.code(), "tenant_changed");
    let body = answer.json();
    assert_eq!(body["connections"]["deleted"], 0, "{body}");
    assert_eq!(body["connections"]["left"], Value::Null, "{body}");
    assert_eq!(it.row("alpha", ALICE).await.0, id);
    assert!(it.bed.is_in(&alice, "alpha").await);
    assert!(it.tool.ends().is_empty());

    let answer = it.delete_all("alpha", ALICE).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.json());
    assert_eq!(answer.json()["deleted"], 1);
    assert!(!it.bed.is_in(&alice, "alpha").await);
    it.ended(1).await;
    it.assert_nothing_is_left("alpha", ALICE).await;
}

/// The tenant is not served any more right after the rows have gone: the answer names them and is
/// an error all the same, and the tool is not asked.
#[tokio::test]
async fn success_is_said_only_while_the_tenant_is_served() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    AT_DELETION.set(Some(AtDeletion::TenantGoes));
    let answer = it.delete_all("alpha", ALICE).await;
    assert_eq!(answer.code(), "tenant_changed", "{}", answer.json());
    let want = shown(&[(&id, "tracker", json!(false))]);
    assert_eq!(answer.json()["connections"]["gone"], want);
    it.assert_deleted("alpha", 1, want, false).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(it.tool.ends().is_empty());
    assert_eq!(it.rows_there(), 0);
}

/// The node loses the lead while the delete waits, whether it leads again in another term or not:
/// nothing is deleted, no tool is asked, and the answer is that of every request then.
#[tokio::test]
async fn a_delete_of_an_earlier_term_deletes_nothing() {
    for again in [None, Some(2)] {
        let mut it = Flows::new().await;
        it.restart_as_leader();
        let mut alice = it.signed_in("alpha", ALICE).await;
        it.connect(&mut alice, "alpha").await;
        let place = it.has_place("alpha", ALICE).await;
        let deleting = it.deleting_all("alpha", ALICE);
        until("it began", async || it.is_closed("alpha", ALICE).await).await;
        it.bed.state.leadership.set_serving(None);
        it.bed.state.leadership.set_serving(again);
        drop(place);
        let answer = deleting.await.unwrap();
        assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(answer.code(), "not_leader");
        assert_eq!(answer.json()["connections"], Value::Null);
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(it.rows_there(), 1, "{again:?}");
        assert!(it.tool.ends().is_empty());
    }
}

/// No entry of the settings signs the users of the issuer in: the answer says so, whether it is a
/// typing mistake, or an issuer that left the settings and whose users still have connections.
#[tokio::test]
async fn an_issuer_that_is_not_in_the_settings_is_said() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let issuer = &it.bed.idps[0].issuer;
    let gone = "https://gone.example";
    let put = {
        let id = attenuo_audit::NewConnectionId::random().unwrap();
        let user = ConnectionUser::new(gone, ALICE).unwrap();
        let row = it.rows("alpha", ALICE).await.remove(0);
        let store = it.tenant("alpha").await;
        let store = &store.stores.leases;
        store.put_user_connection(
            id,
            "tracker",
            &user,
            &row.credential.unwrap(),
            row.created_at,
        )
    };
    put.unwrap();
    let token = role_token("alpha", "operator");
    for (issuer, in_force, deleted) in [
        (format!("{issuer}/"), false, 0),
        (gone.to_owned(), false, 1),
        (issuer.clone(), true, 1),
        (issuer.clone(), true, 0),
    ] {
        let body = json!({ "issuer": issuer, "user_key": ALICE });
        let answer = ask_as(&it.bed.app, "alpha", Some(&token), body).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.json());
        assert_eq!(answer.json()["issuer_in_force"], in_force, "{issuer}");
        assert_eq!(answer.json()["deleted"], deleted, "{issuer}");
    }
}

/// No token is in an answer or in a line of the log, and no line names the user.
#[tokio::test]
async fn no_secret_and_no_user_is_in_the_log() {
    let logged = Logged::default();
    let _log = tracing::subscriber::set_default(logged.subscriber());
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", "someone-9f3c").await;
    it.connect(&mut alice, "alpha").await;
    let (access, refresh) = it.tool.last();
    let answer = it.delete_all("alpha", "someone-9f3c").await;
    let text = String::from_utf8(answer.bytes).unwrap();
    it.ended(1).await;
    drop(it.has_place("alpha", "someone-9f3c").await);
    let lines = logged.lines("an operator deleted a user's connections");
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("operator=admin-op"), "{lines:?}");
    assert!(
        lines[0].contains("connections=[(\"tracker\", \""),
        "{lines:?}"
    );
    for secret in [&*access, &refresh] {
        assert!(!text.contains(secret));
        assert_eq!(logged.lines(secret), Vec::<String>::new());
    }
    for message in ["an operator deleted", "a tool was asked"] {
        let lines = logged.lines(message);
        assert!(!lines.is_empty(), "{message}");
        assert!(!lines.concat().contains("someone-9f3c"), "{lines:?}");
    }
}

#[cfg(feature = "postgres")]
#[path = "connect_deletion_postgres_tests.rs"]
mod on_postgres;
