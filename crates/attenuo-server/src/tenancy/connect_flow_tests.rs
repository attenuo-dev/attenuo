//! A user connects a tool (ADR-0046 section 8), through a whole server: the link of an agent, the
//! page on which the user agrees, the flow at a tool on loopback and the callback. The tool behaves
//! as an OAuth provider, as GitHub or as Slack, and the test is the browser and the user at it.

use std::collections::VecDeque;

use attenuo_audit::{
    AuditError, AuditSink as _, ConnectionUser, PutConnection, PutError, UserConnection,
};
use attenuo_core::Decision;
use attenuo_kms::WrapErrorKind;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;

use super::*;
use crate::connect::flow::{HOLD_AFTER_THE_STORE, LOSE_THE_ANSWER, STORE_IS_READY};
use crate::connect::records::{LATER, LOSE_THE_RECORD};
use crate::upstream_provider::slack::STAND_INS;
use crate::user_connection::{Links as _, Who};

const ALICE: &str = "1001";
const BOB: &str = "1002";
const KINDS: [&str; 3] = ["oauth", "github", "slack"];

// --- the tool ---------------------------------------------------------------------------------

/// A request that the tool got.
#[derive(Clone, Debug)]
struct Got {
    path: String,
    body: String,
    authorization: String,
}

#[derive(Default)]
struct ToolKnobs {
    /// Codes wait for a permit.
    hold: Option<Arc<Semaphore>>,
    /// The next answers to a code, in turn.
    answers: VecDeque<(u16, Value)>,
    /// Members of a good answer that are other ones, or not there.
    changed: Value,
    /// The status of the answer to a request to end a login.
    end: Option<u16>,
    /// Such requests wait for a permit.
    hold_end: Option<Arc<Semaphore>>,
}

struct AtTool {
    base: String,
    kind: &'static str,
    client_id: String,
    knobs: Mutex<ToolKnobs>,
    /// By the code: the challenge and the address to come back to.
    grants: Mutex<HashMap<String, (Option<String>, String)>>,
    got: Mutex<Vec<Got>>,
    /// The access and the refresh token of each login.
    given: Mutex<Vec<(String, String)>>,
}

async fn at_tool(Shared(tool): Shared<Arc<AtTool>>, req: Request<Body>) -> Response {
    let (head, body) = req.into_parts();
    let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();
    let path = head.uri.path().to_owned();
    let authorization = head.headers.get("authorization");
    let authorization = authorization.map(|v| v.to_str().unwrap().to_owned());
    tool.got.lock().unwrap().push(Got {
        path: path.clone(),
        body: body.clone(),
        authorization: authorization.unwrap_or_default(),
    });
    let json = |status: u16, body: Value| {
        let status = StatusCode::from_u16(status).unwrap();
        (status, axum::Json(body)).into_response()
    };
    if path != tool.token_path() {
        let (status, hold) = {
            let knobs = tool.knobs.lock().unwrap();
            (knobs.end, knobs.hold_end.clone())
        };
        if let Some(hold) = hold {
            hold.acquire().await.unwrap().forget();
        }
        return match (tool.kind, status) {
            (_, Some(status)) => json(status, json!({})),
            ("github", None) => StatusCode::NO_CONTENT.into_response(),
            _ => json(200, json!({"ok": true, "revoked": true})),
        };
    }
    let hold = tool.knobs.lock().unwrap().hold.clone();
    if let Some(hold) = hold {
        hold.acquire().await.unwrap().forget();
    }
    if let Some((status, body)) = tool.knobs.lock().unwrap().answers.pop_front() {
        return json(status, body);
    }
    let form: HashMap<String, String> = serde_urlencoded::from_str(&body).unwrap();
    let refreshes = form["grant_type"] == "refresh_token";
    let good = if refreshes {
        let given = tool.given.lock().unwrap();
        given.last().map(|(_, refresh)| refresh) == form.get("refresh_token")
    } else {
        let grant = tool.grants.lock().unwrap().remove(&form["code"]);
        grant.is_some_and(|(challenge, back)| {
            let made = form
                .get("code_verifier")
                .map(|verifier| B64.encode(sha2::Sha256::digest(verifier.as_bytes())));
            made == challenge && back == form["redirect_uri"]
        })
    };
    if !good {
        return match tool.kind {
            "oauth" => json(400, json!({"error": "invalid_grant"})),
            "github" => json(200, json!({"error": "bad_verification_code"})),
            _ => json(200, json!({"ok": false, "error": "invalid_code"})),
        };
    }
    let token = |what: &str| format!("{what}-{}", uuid::Uuid::new_v4().simple());
    let (access, refresh) = (token("access"), token("refresh"));
    let mut answer = json!({
        "access_token": access, "refresh_token": refresh, "expires_in": 3600,
        "token_type": if tool.kind == "slack" { "user" } else { "bearer" },
        "scope": "read",
    });
    let members = answer.as_object_mut().unwrap();
    if let Value::Object(changed) = &tool.knobs.lock().unwrap().changed {
        members.extend(changed.clone());
        members.retain(|_, value| !value.is_null());
    }
    tool.given.lock().unwrap().push((access, refresh));
    if tool.kind == "slack" && refreshes {
        answer["ok"] = json!(true);
    } else if tool.kind == "slack" {
        answer = json!({
            "ok": true, "access_token": token("bot"), "token_type": "bot", "scope": "chat",
            "team": {"id": "T1", "name": "Alice's workspace"}, "authed_user": answer,
        });
    }
    json(200, answer)
}

impl AtTool {
    async fn spawn(kind: &'static str) -> (Arc<Self>, Spawned) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let client_id = format!("client-{}", uuid::Uuid::new_v4().simple());
        if kind == "slack" {
            let mut all = STAND_INS.lock().unwrap();
            all.insert(client_id.clone(), base.clone());
        }
        let tool = Arc::new(Self {
            base,
            kind,
            client_id,
            knobs: Mutex::default(),
            grants: Mutex::default(),
            got: Mutex::default(),
            given: Mutex::default(),
        });
        let app = axum::Router::new()
            .fallback(at_tool)
            .with_state(tool.clone());
        let spawned = attenuo_proxy::testing::spawn_router_on(listener, app).await;
        (tool, spawned.unwrap())
    }

    /// The `[[upstream_providers]]` entry, with the lines `more`.
    fn section(&self, dir: &str, more: &str) -> String {
        let base = &self.base;
        let own = match self.kind {
            "oauth" => format!(
                "authorize_url = \"{base}/authorize\"\ntoken_url = \"{base}/token\"\n\
                 revoke_url = \"{base}/revoke\"\nissuer = \"{base}\"\n"
            ),
            "github" => format!("base_url = \"{base}\"\n"),
            _ => String::new(),
        };
        format!(
            "[[upstream_providers]]\nname = \"tracker\"\nkind = \"{}\"\nclient_id = \"{}\"\n\
             client_secret_path = \"{dir}tracker.secret\"\nscopes = [\"read\"]\n{own}{more}\n",
            self.kind, self.client_id
        )
    }

    fn token_path(&self) -> &'static str {
        match self.kind {
            "oauth" => "/token",
            "github" => "/login/oauth/access_token",
            _ => "/api/oauth.v2.access",
        }
    }

    fn end_path(&self) -> String {
        match self.kind {
            "oauth" => "/revoke".into(),
            "github" => format!("/api/v3/applications/{}/token", self.client_id),
            _ => "/api/auth.revoke".into(),
        }
    }

    /// The host that the pages name.
    fn host(&self) -> &str {
        match self.kind {
            "slack" => "slack.com",
            _ => self.base.strip_prefix("http://").unwrap(),
        }
    }

    /// The user agrees at the address `to`.
    fn agree(&self, to: &str) -> Back {
        let authorize = match self.kind {
            "oauth" => format!("{}/authorize?", self.base),
            "github" => format!("{}/login/oauth/authorize?", self.base),
            _ => "https://slack.com/oauth/v2/authorize?".into(),
        };
        assert!(to.starts_with(&authorize), "{to}");
        let url = reqwest::Url::parse(to).unwrap();
        let asked: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(asked["client_id"], self.client_id);
        let challenge = asked.get("code_challenge").cloned();
        assert_eq!(challenge.is_some(), self.kind != "slack", "{to}");
        let back = asked["redirect_uri"].clone();
        let code = format!("code-{}", uuid::Uuid::new_v4().simple());
        let grant = (challenge, back.clone());
        self.grants.lock().unwrap().insert(code.clone(), grant);
        Back {
            path: back.strip_prefix(PUBLIC).unwrap().into(),
            state: asked["state"].clone(),
            code,
        }
    }

    fn set(&self, change: impl FnOnce(&mut ToolKnobs)) {
        change(&mut self.knobs.lock().unwrap());
    }

    /// The requests at `path`.
    fn at(&self, path: &str) -> Vec<Got> {
        let got = self.got.lock().unwrap();
        got.iter().filter(|g| g.path == path).cloned().collect()
    }

    fn codes(&self) -> usize {
        self.at(self.token_path()).len()
    }

    fn ends(&self) -> Vec<Got> {
        self.at(&self.end_path())
    }

    fn last(&self) -> (String, String) {
        self.given.lock().unwrap().last().unwrap().clone()
    }

    /// The tool was asked once to end the last login, and has not been asked for more.
    fn assert_ended_once(&self) {
        let ends = self.ends();
        assert_eq!(ends.len(), 1, "{ends:?}");
        let (access, refresh) = self.last();
        let token = if self.kind == "oauth" {
            refresh
        } else {
            access
        };
        let there = ends[0].body.contains(&token) || ends[0].authorization.contains(&token);
        assert!(there, "{ends:?}");
    }
}

// --- the bed ----------------------------------------------------------------------------------

struct Flows {
    bed: Bed,
    tool: Arc<AtTool>,
    _spawned: Spawned,
}

impl Flows {
    async fn new() -> Self {
        Self::of("oauth", "").await
    }

    /// Each tenant has the tool of this `kind` with the lines `more` in its entry.
    async fn of(kind: &'static str, more: &str) -> Self {
        Self::with(kind, more, |_| {}).await
    }

    /// The same, when `edit` has changed what the server starts with.
    async fn with(kind: &'static str, more: &str, edit: impl FnOnce(&mut Fixture)) -> Self {
        let (tool, spawned) = AtTool::spawn(kind).await;
        let bed = Bed::with(|f| {
            let store = f._tmp.path().join("flows.sqlite");
            f.config.audit.sqlite_path = store.to_str().unwrap().to_owned();
            let tenancy = f.config.tenancy.as_mut().unwrap();
            tenancy.egress_allow.push("slack.com".into());
            let platform = f._tmp.path().canonicalize().unwrap();
            let own = tool.section(&format!("{}/", platform.display()), more);
            let own = format!(
                "[server]\npublic_url = \"{PUBLIC}\"\n[issuer]\nissuer = \"{PUBLIC}\"\n{own}"
            );
            f.config.upstream_providers = Config::from_toml(&own).unwrap().upstream_providers;
            for tenant in ["alpha", "beta"] {
                put_section(f, tenant, &tool.section("", more));
            }
            connect_disconnect_tests::connect_deletion_tests::put_operators(f);
            edit(f);
        })
        .await;
        Self {
            bed,
            tool,
            _spawned: spawned,
        }
    }

    /// The entry of `tenant` gets the lines `more`, and the tenants are read again.
    async fn change(&self, tenant: &str, more: &str) {
        put_section(&self.bed.f, tenant, &self.tool.section("", more));
        self.bed.reload().await;
    }

    /// Another process with the same settings, and a store of its own.
    fn restart(&mut self) {
        let bed = &mut self.bed;
        let store = bed.f._tmp.path().join("again.sqlite");
        bed.f.config.audit.sqlite_path = store.to_str().unwrap().to_owned();
        bed.deployment.seal_the_next_store();
        (bed.app, bed.state) = bed.f.server_on(bed.clock.clone());
    }

    async fn tenant(&self, name: &str) -> Arc<TenantState> {
        tenant(&self.bed.state, name).await
    }

    fn who(&self, key: &str) -> Who {
        Who {
            provider: "tracker".into(),
            issuer: self.bed.idps[0].issuer.clone(),
            user_key: key.into(),
        }
    }

    /// The link that an agent of the user `key` gets: its path, and its `e`.
    async fn link(&self, tenant: &str, key: &str) -> (String, String) {
        let state = &self.bed.state;
        let pages = self.tenant(tenant).await.connect.clone().unwrap();
        let clock = self.bed.clock.clone();
        let links = crate::connect::Links::new(pages, clock, state.leadership.clone());
        let (url, e) = links.link(&self.who(key)).unwrap();
        (url.strip_prefix(PUBLIC).unwrap().to_owned(), e)
    }

    /// `browser` with the user `key` signed in.
    async fn signed_in(&self, tenant: &str, key: &str) -> Browser {
        let mut browser = Browser::default();
        self.sign_in(&mut browser, tenant, key).await;
        browser
    }

    async fn sign_in(&self, browser: &mut Browser, tenant: &str, key: &str) {
        self.bed
            .sign_in(browser, tenant, "company", json!({"sub": key}))
            .await;
    }

    /// The button of the consent page `page`.
    async fn press(&self, browser: &mut Browser, tenant: &str, page: &Page) -> Page {
        let form = format!("csrf={}&settings={}", page.form_token(), settings(page));
        self.post(browser, tenant, &FORM, form).await
    }

    async fn post(
        &self,
        browser: &mut Browser,
        tenant: &str,
        headers: &[(&str, &str)],
        form: String,
    ) -> Page {
        let path = format!("{}/connect/to/tracker", start(tenant));
        browser
            .send(&self.bed.app, "POST", &path, headers, form)
            .await
    }

    async fn consent(&self, browser: &mut Browser, tenant: &str) -> Page {
        let path = format!("{}/connect/to/tracker", start(tenant));
        let page = browser.get(&self.bed.app, &path).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text);
        page
    }

    /// The user agrees on the page and at the tool: what the browser comes back with.
    async fn at_tool(&self, browser: &mut Browser, tenant: &str) -> Back {
        let page = self.consent(browser, tenant).await;
        let page = self.press(browser, tenant, &page).await;
        self.tool.agree(&onward(&page))
    }

    /// The address the tool sends the browser to.
    fn url(&self, back: &Back) -> String {
        match self.tool.kind {
            "oauth" => back.url_with(&iss(&self.tool.base)),
            _ => back.url(),
        }
    }

    async fn back(&self, browser: &mut Browser, back: &Back) -> Page {
        browser.get(&self.bed.app, &self.url(back)).await
    }

    async fn connect(&self, browser: &mut Browser, tenant: &str) {
        let back = self.at_tool(browser, tenant).await;
        let page = self.back(browser, &back).await;
        assert_eq!(page.to(), format!("{}/connect", start(tenant)));
    }

    /// The connections of the user `key`. Listed again when one of them goes before it is read.
    async fn rows(&self, tenant: &str, key: &str) -> Vec<UserConnection> {
        let who = self.who(key);
        let user = ConnectionUser::new(&who.issuer, &who.user_key).unwrap();
        let store = self.tenant(tenant).await;
        let store = &store.stores.leases;
        loop {
            let all = store.connections_of_user(&user).unwrap();
            let read = |id: &str| store.connection_by_id(id).unwrap();
            if let Some(rows) = all.iter().map(|row| read(&row.at.id)).collect() {
                return rows;
            }
        }
    }

    /// The id of the one connection of the user, and its refresh token.
    async fn row(&self, tenant: &str, key: &str) -> (String, String) {
        let rows = self.rows(tenant, key).await;
        assert_eq!(rows.len(), 1);
        let token = rows[0].credential.as_ref().unwrap().token().to_owned();
        (rows[0].at.id.clone(), token)
    }

    /// The id and the access token that a call of the user gets without a request to the tool.
    async fn opened(&self, tenant: &str, key: &str) -> Option<(String, String)> {
        let pages = self.tenant(tenant).await.connect.clone().unwrap();
        pages.place().connections().opened(&self.who(key))
    }

    async fn is_closed(&self, tenant: &str, key: &str) -> bool {
        let pages = self.tenant(tenant).await.connect.clone().unwrap();
        pages.place().connections().is_closed(&self.who(key))
    }

    /// The records of the pages in the chain of `tenant`.
    async fn records(&self, tenant: &str) -> Vec<attenuo_core::DecisionRecord> {
        let all = self.tenant(tenant).await;
        let all = all.stores.audit.range(1, 10_000).unwrap();
        let records = all.into_iter().map(|e| e.record);
        records.filter(|r| r.tool.starts_with("connect.")).collect()
    }

    /// The tool and the reason of each of them.
    async fn events(&self, tenant: &str) -> Vec<(String, String)> {
        let records = self.records(tenant).await.into_iter();
        records.map(|r| (r.tool, r.reason)).collect()
    }

    /// The browser comes back from the tool, in a task of its own.
    fn coming_back(&self, browser: &Browser, back: &Back) -> tokio::task::JoinHandle<Page> {
        let (app, url, mut tab) = (self.bed.app.clone(), self.url(back), browser.clone());
        tokio::spawn(async move { tab.get(&app, &url).await })
    }

    /// Wait until the tool was sent `n` codes.
    async fn sent(&self, n: usize) {
        let began = std::time::Instant::now();
        while self.tool.codes() < n {
            assert!(began.elapsed().as_secs() < 20);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(self.tool.codes(), n);
    }

    /// Wait for the end of a callback whose browser got the answer of a node that does not lead.
    async fn has_ended(&self, tenant: &str, key: &str) {
        drop(self.has_place(tenant, key).await);
    }

    /// Another process that leads, and can lose the lead.
    fn restart_as_leader(&mut self) {
        let bed = &mut self.bed;
        let store = bed.f._tmp.path().join("led.sqlite");
        bed.f.config.audit.sqlite_path = store.to_str().unwrap().to_owned();
        bed.deployment.seal_the_next_store();
        let lead = crate::cluster::Leadership::manual(Some(1));
        let state = AppState::on_enabled_store_for_tests(
            &bed.f.config,
            bed.clock.clone(),
            crate::state::Storage::Sqlite(Some(Box::new(lead))),
            None,
        );
        bed.state = Arc::new(state.unwrap());
        bed.app = bed.f.router(&bed.state);
    }

    /// How many connections the store has, of whomever.
    /// The user's turn at the store: until this goes nobody else deletes or replaces a connection.
    async fn turn(&self, key: &str) -> crate::connect::HeldTurn {
        let who = self.who(key);
        let user = ConnectionUser::new(&who.issuer, &who.user_key).unwrap();
        let pages = self.tenant("alpha").await.connect.clone().unwrap();
        pages.turn_of(&user).await
    }

    fn rows_there(&self) -> i64 {
        let db = rusqlite::Connection::open(&self.bed.f.config.audit.sqlite_path).unwrap();
        db.query_row("SELECT count(*) FROM user_connections", [], |r| r.get(0))
            .unwrap()
    }

    fn sql(&self, sql: &str) {
        let db = rusqlite::Connection::open(&self.bed.f.config.audit.sqlite_path).unwrap();
        db.execute_batch(sql).unwrap();
    }

    /// No record of `tool` can be written to a tenant's chain, until [`Self::sql`] drops
    /// `no_record`.
    fn no_record(&self, tool: &str) {
        self.sql(&format!(
            "CREATE TRIGGER no_record BEFORE INSERT ON tenant_audit \
             WHEN instr(NEW.record_json, '\"{tool}\"') BEGIN SELECT RAISE(ABORT, 'full'); END"
        ));
    }

    /// No connection can be stored, until [`Self::sql`] drops `no_row`.
    fn no_row(&self) {
        self.sql(
            "CREATE TRIGGER no_row BEFORE INSERT ON user_connections \
             BEGIN SELECT RAISE(ABORT, 'full'); END",
        );
    }
}

fn put_section(f: &Fixture, tenant: &str, section: &str) {
    f.edit_tenant(tenant, |t| {
        let (before, rest) = t.split_once("[[upstream_providers]]").unwrap();
        let (_, after) = rest.split_once("[[upstreams]]").unwrap();
        format!("{before}{section}[[upstreams]]{after}")
    });
}

/// The node loses the lead, and leads again in another term.
fn lead_goes(state: &AppState) {
    state.leadership.set_serving(None);
    state.leadership.set_serving(Some(2));
    // As the next request would do it, for tests that call this in the middle of one.
    let leadership = state.leadership.clone();
    let ready = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        runtime.unwrap().block_on(leadership.ensure_ready());
    });
    ready.join().unwrap();
    assert!(state.leadership.serving().is_some());
}

/// The headers of a form that a browser sends.
const FORM: [(&str, &str); 3] = [
    ("origin", PUBLIC),
    ("sec-fetch-site", "same-origin"),
    ("content-type", "application/x-www-form-urlencoded"),
];

/// The digest in the form of the page.
fn settings(page: &Page) -> &str {
    let (_, rest) = page.text.split_once("name=\"settings\" value=\"").unwrap();
    rest.split_once('"').unwrap().0
}

/// The address at the tool on the page that goes on to it.
fn onward(page: &Page) -> String {
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    let (_, rest) = page.text.split_once("rel=\"noreferrer\" href=\"").unwrap();
    rest.split_once('"').unwrap().0.replace("&amp;", "&")
}

fn digest(tool: &str, arguments: Value) -> String {
    attenuo_core::ToolCall::new(crate::routes::AUDIT_SERVER, tool, arguments).arguments_digest()
}

fn events(want: &[(&str, &str)]) -> Vec<(String, String)> {
    let owned = |(tool, reason): &(&str, &str)| (format!("connect.{tool}"), (*reason).to_owned());
    want.iter().map(owned).collect()
}

const CONNECTED: (&str, &str) = ("connected", "signed_in_at_tool");
const REPLACED: (&str, &str) = ("ended", "replaced");
const NOT_KNOWN: (&str, &str) = ("not_stored", "not_known");

// --- the whole way ----------------------------------------------------------------------------

/// The link, the sign-in, the page on which the user agrees, the tool, and back: at each kind of
/// tool in each tenant. The calls get the first access token at once, the store has the refresh
/// token, and the record names both the connection and the account.
#[tokio::test]
async fn a_user_connects_a_tool_from_the_link_of_an_agent() {
    for kind in KINDS {
        let it = Flows::of(kind, "").await;
        for tenant in TENANTS {
            let mut browser = Browser::default();
            let (path, e) = it.link(tenant, ALICE).await;
            assert_eq!(path, format!("{}/connect/to/tracker?e={e}", start(tenant)));
            let page = browser.get(&it.bed.app, &path).await;
            assert!(page.text.contains("Sign in with company"), "{}", page.text);
            assert!(!page.text.contains("not connected"));

            // The sign-in comes back to the link.
            let on = format!("&amp;to=tracker&amp;e={e}\"");
            assert!(page.text.contains(&on), "{}", page.text);
            let to = format!(
                "{}/connect/sign-in?with=company&to=tracker&e={e}",
                start(tenant)
            );
            let to = browser.get(&it.bed.app, &to).await.to().to_owned();
            let back = it.bed.idps[0].sign_in(&to, json!({}));
            let page = browser.get(&it.bed.app, &back.url()).await;
            assert_eq!(page.to(), path);

            let page = browser.get(&it.bed.app, &path).await;
            assert_eq!(page.status, StatusCode::OK, "{}", page.text);
            for shown in [
                "Alice Example",
                ALICE,
                "company",
                "tracker",
                "github",
                "read",
            ] {
                assert!(page.text.contains(shown), "{shown}: {}", page.text);
            }
            assert!(page.text.contains(it.tool.host()), "{}", page.text);
            assert!(!page.text.contains("without a link"), "{}", page.text);
            // Nothing has begun.
            assert_eq!(browser.cookies.len(), 1);
            assert!(!page.text.contains("state="));

            let page = it.press(&mut browser, tenant, &page).await;
            assert_eq!(browser.cookies.len(), 2);
            let back = it.tool.agree(&onward(&page));
            let own = format!("{}/connect/callback/tracker", start(tenant));
            assert_eq!(back.path, own);
            let page = it.back(&mut browser, &back).await;
            assert_eq!(page.to(), format!("{}/connect", start(tenant)));
            assert_eq!(browser.cookies.len(), 1, "the cookie of the flow went");

            let page = it.bed.home(&mut browser, tenant).await;
            assert!(page.text.contains("connected"), "{}", page.text);
            assert!(!page.text.contains("not connected"), "{}", page.text);
            let (access, refresh) = it.tool.last();
            let (id, stored) = it.row(tenant, ALICE).await;
            assert_eq!(stored, refresh);
            assert_eq!(it.opened(tenant, ALICE).await, Some((id.clone(), access)));
            assert!(it.tool.ends().is_empty());

            // The tool was asked with the tenant's own secret.
            let asked = it.tool.at(it.tool.token_path()).pop().unwrap();
            let basic = format!("{}:{}", it.tool.client_id, idp_secret(tenant, "tracker"));
            let secret = match kind {
                "oauth" | "slack" => {
                    asked.authorization == format!("Basic {}", STANDARD.encode(basic))
                }
                _ => asked.body.contains(&idp_secret(tenant, "tracker")),
            };
            assert!(secret, "{asked:?}");

            let records = it.records(tenant).await;
            assert_eq!(records.len(), 1);
            let mut arguments = json!({
                "provider": "tracker", "issuer": it.bed.idps[0].issuer, "user_key": ALICE,
                "connection": id,
            });
            if kind == "slack" {
                arguments["account"] = json!("Alice's workspace");
            }
            let record = &records[0];
            assert_eq!(record.originating_subject, ALICE);
            assert_eq!(record.decision, Decision::Allow);
            let want = digest("connect.connected", arguments);
            assert_eq!(record.arguments_digest, want);
        }
    }
}

/// A second sign-in replaces the first one: the calls get the new token, the old connection has a
/// record with its account, and the tool is not asked to end the old login.
#[tokio::test]
async fn a_new_sign_in_replaces_the_connection() {
    let it = Flows::of("slack", "").await;
    let mut browser = it.signed_in("alpha", ALICE).await;
    it.connect(&mut browser, "alpha").await;
    let (first, _) = it.row("alpha", ALICE).await;
    it.connect(&mut browser, "alpha").await;
    let (second, stored) = it.row("alpha", ALICE).await;
    assert_ne!(first, second);
    let (access, refresh) = it.tool.last();
    assert_eq!(stored, refresh);
    let opened = it.opened("alpha", ALICE).await;
    assert_eq!(opened, Some((second, access)));
    assert!(it.tool.ends().is_empty());
    let want = events(&[CONNECTED, CONNECTED, REPLACED]);
    assert_eq!(it.events("alpha").await, want);
    let ended = it.records("alpha").await.pop().unwrap();
    let arguments = json!({
        "provider": "tracker", "issuer": it.bed.idps[0].issuer, "user_key": ALICE,
        "connection": first, "account": "Alice's workspace", "tool_is_asked": false,
    });
    assert_eq!(ended.arguments_digest, digest("connect.ended", arguments));
    assert_eq!(ended.originating_subject, ALICE);
    // The other tenants know nothing of it.
    assert!(it.rows("beta", ALICE).await.is_empty() && it.records("beta").await.is_empty());
}

/// Two flows in two tabs end well, in whichever order, also when the second tab signed the same
/// user in anew while the first one was at the tool.
#[tokio::test]
async fn two_tabs_both_connect() {
    let it = Flows::new().await;
    // One cookie jar, as two tabs have it.
    let mut browser = it.signed_in("alpha", ALICE).await;
    let first = it.at_tool(&mut browser, "alpha").await;
    let second = it.at_tool(&mut browser, "alpha").await;
    assert_eq!(browser.cookies.len(), 3);
    it.sign_in(&mut browser, "alpha", ALICE).await;
    for back in [second, first] {
        it.back(&mut browser, &back).await.to();
    }
    assert_eq!(browser.cookies.len(), 1);
    let want = events(&[CONNECTED, CONNECTED, REPLACED]);
    assert_eq!(it.events("alpha").await, want);
}

// --- the link ---------------------------------------------------------------------------------

/// Each row of the table of links in the ADR, for a user who is signed in: what the page says,
/// that nothing begins, and which one has a record.
#[tokio::test]
async fn a_link_opens_the_page_of_its_own_user_only() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let mut bob = it.signed_in("alpha", BOB).await;
    let (path, e) = it.link("alpha", ALICE).await;
    let app = &it.bed.app;

    let page = alice.get(app, &path).await;
    assert!(page.text.contains("You are about to connect"));
    let page = bob.get(app, &path).await;
    assert_refused(&page, StatusCode::FORBIDDEN, "made for someone else");
    assert!(!page.text.contains("<form"), "{}", page.text);
    assert!(!page.text.contains(ALICE) && page.text.contains("again=1"));
    assert_eq!(
        it.events("alpha").await,
        events(&[("refused", "link_of_another_user")])
    );
    let record = it.records("alpha").await.pop().unwrap();
    assert_eq!(record.originating_subject, BOB);
    assert_eq!(record.decision, Decision::Deny);

    // Over: of another tenant or tool, damaged, two of them, or none.
    let (_, beta) = it.link("beta", ALICE).await;
    let mut damaged = e.clone().into_bytes();
    damaged[40] = if damaged[40] == b'A' { b'B' } else { b'A' };
    let damaged = String::from_utf8(damaged).unwrap();
    for e in [
        beta,
        damaged,
        format!("{e}&e={e}"),
        String::new(),
        "x".repeat(76),
    ] {
        let page = alice
            .get(app, &format!("/t/alpha/connect/to/tracker?e={e}"))
            .await;
        assert_refused(&page, StatusCode::BAD_REQUEST, "no longer valid");
        assert!(!page.text.contains("<form"), "{}", page.text);
    }
    let page = alice
        .get(app, &format!("/t/alpha/connect/to/wiki?e={e}"))
        .await;
    assert_refused(&page, StatusCode::NOT_FOUND, "no tool of this name");

    // Without one: the user's own account, and a word about the link.
    let page = it.consent(&mut bob, "alpha").await;
    assert!(page.text.contains("without a link"), "{}", page.text);
    it.connect(&mut bob, "alpha").await;
    assert!(it.rows("alpha", ALICE).await.is_empty());
    assert_eq!(it.rows("alpha", BOB).await.len(), 1);

    it.bed.clock.advance(Duration::from_secs(14 * 60));
    let mut alice = it.signed_in("alpha", ALICE).await;
    assert_eq!(alice.get(app, &path).await.status, StatusCode::OK);
    it.bed.clock.advance(Duration::from_secs(60));
    let page = alice.get(app, &path).await;
    assert_refused(&page, StatusCode::BAD_REQUEST, "no longer valid");
}

/// A link of before a restart is no longer valid once the user has signed in again, and a flow of
/// before it is over.
#[tokio::test]
async fn a_restart_ends_the_links_and_the_flows() {
    let mut it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    let (path, _) = it.link("alpha", ALICE).await;
    it.restart();
    let over = "This sign-in at the tool is over";
    let page = it.back(&mut alice, &back).await;
    assert_refused(&page, StatusCode::BAD_REQUEST, over);
    assert_eq!(it.tool.codes(), 0);
    it.sign_in(&mut alice, "alpha", ALICE).await;
    let page = alice.get(&it.bed.app, &path).await;
    assert_refused(&page, StatusCode::BAD_REQUEST, "no longer valid");
}

/// A link that another user opens a hundred times makes one record a minute, and the next one says
/// how many were left out.
#[tokio::test]
async fn a_foreign_link_makes_one_record_a_minute() {
    let logged = Logged::default();
    let _log = tracing::subscriber::set_default(logged.subscriber());
    let it = Flows::new().await;
    let mut bob = it.signed_in("alpha", BOB).await;
    let (path, e) = it.link("alpha", ALICE).await;
    for _ in 0..100 {
        let page = bob.get(&it.bed.app, &path).await;
        assert_eq!(page.status, StatusCode::FORBIDDEN);
    }
    assert_eq!(it.records("alpha").await.len(), 1);
    assert_eq!(logged.lines("left_out=0").len(), 1);
    assert_eq!(logged.lines(&e), Vec::<String>::new());
    // Another user has one of their own.
    let mut carol = it.signed_in("alpha", "1003").await;
    carol.get(&it.bed.app, &path).await;
    assert_eq!(it.records("alpha").await.len(), 2);

    LATER.set(Duration::from_secs(59));
    bob.get(&it.bed.app, &path).await;
    assert_eq!(it.records("alpha").await.len(), 2);
    LATER.set(Duration::from_secs(61));
    bob.get(&it.bed.app, &path).await;
    let records = it.records("alpha").await;
    assert_eq!(records.len(), 3);
    let arguments = json!({
        "provider": "tracker", "issuer": it.bed.idps[0].issuer, "user_key": BOB, "left_out": 100,
    });
    let want = digest("connect.refused", arguments);
    assert_eq!(records[2].arguments_digest, want);
    assert_eq!(logged.lines("left_out=100").len(), 1);
}

/// The minute is that of one user of one identity provider in one tenant. When the record cannot be
/// written, the next refusal has one.
#[tokio::test]
async fn the_minute_of_a_refusal_is_for_one_user_of_one_tenant() {
    let it = Flows::new().await;
    for tenant in ["alpha", "beta"] {
        let (path, _) = it.link(tenant, ALICE).await;
        for (n, entry) in ENTRIES.into_iter().enumerate() {
            let mut bob = Browser::default();
            let who = json!({"sub": BOB});
            it.bed.sign_in(&mut bob, tenant, entry, who).await;
            for _ in 0..2 {
                let page = bob.get(&it.bed.app, &path).await;
                assert_eq!(page.status, StatusCode::FORBIDDEN);
                assert_eq!(it.records(tenant).await.len(), n + 1, "{tenant} {entry}");
            }
        }
    }
    let (path, _) = it.link("alpha", ALICE).await;
    let mut carol = it.signed_in("alpha", "1003").await;
    it.no_record("connect.refused");
    let page = carol.get(&it.bed.app, &path).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert_eq!(it.records("alpha").await.len(), 2);
    assert_eq!(it.bed.state.connect.as_ref().unwrap().unwritten(), 1);
    it.sql("DROP TRIGGER no_record");
    carol.get(&it.bed.app, &path).await;
    assert_eq!(it.records("alpha").await.len(), 3);
}

// --- the start --------------------------------------------------------------------------------

/// Without the button of the page nothing begins: no `state`, no cookie, no flow.
#[tokio::test]
async fn a_flow_begins_with_the_button_of_the_page_only() {
    let it = Flows::new().await;
    let mut browser = it.signed_in("alpha", ALICE).await;
    let page = it.consent(&mut browser, "alpha").await;
    let (token, digest) = (page.form_token(), settings(&page).to_owned());
    let form = format!("csrf={token}&settings={digest}");
    let forbidden = StatusCode::FORBIDDEN;

    let without = |name: &str| -> Vec<(&str, &str)> {
        FORM.into_iter().filter(|(n, _)| *n != name).collect()
    };
    let with = |name: &'static str, value: &'static str| {
        let mut all = without(name);
        all.push((name, value));
        all
    };
    for headers in [
        without("origin"),
        with("origin", "https://elsewhere.test"),
        with("origin", "null"),
        with("sec-fetch-site", "cross-site"),
        with("sec-fetch-site", "same-site"),
    ] {
        let page = it.post(&mut browser, "alpha", &headers, form.clone()).await;
        assert_refused(&page, forbidden, "was not sent from a page of this server");
    }
    let mut other = it.signed_in("alpha", ALICE).await;
    let others = it.consent(&mut other, "alpha").await.form_token();
    for form in [
        format!("settings={digest}"),
        format!("csrf=&settings={digest}"),
        format!("csrf={others}&settings={digest}"),
        format!("csrf={token}&csrf={token}&settings={digest}"),
    ] {
        let page = it.post(&mut browser, "alpha", &FORM, form).await;
        assert_eq!(page.status, forbidden, "{}", page.text);
        assert!(page.set_cookies().is_empty());
    }
    // Nobody is signed in.
    let page = it
        .post(&mut Browser::default(), "alpha", &FORM, form.clone())
        .await;
    assert_refused(&page, forbidden, "");
    // The settings are not those of the page.
    for form in [
        format!("csrf={token}"),
        format!("csrf={token}&settings=x"),
        format!("csrf={token}&settings={digest}&settings={digest}"),
    ] {
        let page = it.post(&mut browser, "alpha", &FORM, form).await;
        assert_refused(&page, StatusCode::CONFLICT, "Please read them again");
        assert_eq!(settings(&page), digest);
    }
    assert_eq!(browser.cookies.len(), 1);
    let page = it.post(&mut browser, "alpha", &FORM, form).await;
    onward(&page);
    assert_eq!(browser.cookies.len(), 2);
}

/// The settings change between the page and its button: the page is shown again with the new ones,
/// and its button works.
#[tokio::test]
async fn the_page_is_shown_again_when_the_settings_changed() {
    let it = Flows::new().await;
    let mut browser = it.signed_in("alpha", ALICE).await;
    let before = it.consent(&mut browser, "alpha").await;
    it.change("alpha", "resource = \"https://mcp.example.com/github\"")
        .await;
    let page = it.press(&mut browser, "alpha", &before).await;
    assert_refused(&page, StatusCode::CONFLICT, "Please read them again");
    assert_ne!(settings(&page), settings(&before));
    let page = it.press(&mut browser, "alpha", &page).await;
    assert!(onward(&page).contains("resource="));
}

/// The settings change while the form is still on its way, so the state that has the request is not
/// the one in force: nothing begins, and the page asks the user to read it again.
#[tokio::test]
async fn a_button_of_settings_that_are_not_in_force_begins_nothing() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let page = it.consent(&mut alice, "alpha").await;
    let form = format!("csrf={}&settings={}", page.form_token(), settings(&page));
    let (body, parts) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(1);
    let parts = futures_util::stream::unfold(parts, async |mut parts| {
        parts.recv().await.map(|part| (part, parts))
    });
    let mut req = Request::builder()
        .method("POST")
        .uri("/t/alpha/connect/to/tracker")
        .header(header::COOKIE, alice.cookie_header());
    for (name, value) in FORM {
        req = req.header(name, value);
    }
    let req = req.body(Body::from_stream(parts)).unwrap();
    let answer = tokio::spawn(it.bed.app.clone().oneshot(req));
    // Taken once the handler reads the body, so the tenant's state was looked up before.
    let (first, rest) = form.split_at(5);
    body.send(Ok(first.to_owned())).await.unwrap();
    body.send(Ok(rest.to_owned())).await.unwrap();
    it.change("alpha", "extra_authorize_params = { audience = \"x\" }")
        .await;
    drop(body);
    let answer = answer.await.unwrap().unwrap();
    assert_eq!(answer.status(), StatusCode::CONFLICT);
    assert!(answer.headers().get(header::SET_COOKIE).is_none());
    let text = axum::body::to_bytes(answer.into_body(), 1 << 20).await;
    let text = String::from_utf8(text.unwrap().to_vec()).unwrap();
    assert!(text.contains("Please read them again"), "{text}");
}

/// The user begins a fifth flow: the cookie of the one that it ended goes from the browser.
#[tokio::test]
async fn a_browser_has_the_cookies_of_four_flows() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    for _ in 0..7 {
        it.at_tool(&mut alice, "alpha").await;
    }
    let names = alice.cookies.keys();
    assert_eq!(names.filter(|n| n.contains("connect-to")).count(), 4);
}

// --- the callback -----------------------------------------------------------------------------

/// A callback that is not the answer to a flow of this browser, user, tool and time sends no code
/// to the tool and stores nothing.
#[tokio::test]
async fn a_callback_of_something_else_connects_nothing() {
    let it = Flows::new().await;
    let app = &it.bed.app;
    let over = "This sign-in at the tool is over";
    let bad = StatusCode::BAD_REQUEST;
    let mut alice = it.signed_in("alpha", ALICE).await;

    // Another browser, signed in as the same user, as another one, and not at all. The flow is
    // used up by it.
    for who in [Some(ALICE), Some(BOB), None] {
        let back = it.at_tool(&mut alice, "alpha").await;
        let mut other = match who {
            Some(key) => it.signed_in("alpha", key).await,
            None => Browser::default(),
        };
        let page = it.back(&mut other, &back).await;
        assert_refused(&page, bad, over);
        let page = it.back(&mut alice, &back).await;
        assert_refused(&page, bad, over);
    }
    let want = events(&[("refused", "another_session"); 2]);
    assert_eq!(it.events("alpha").await, want);
    let subjects = it.records("alpha").await;
    let subjects: Vec<_> = subjects.iter().map(|r| &r.originating_subject).collect();
    assert_eq!(subjects, [ALICE, BOB]);

    // The same session without the cookie of the flow, and with another one's.
    let back = it.at_tool(&mut alice, "alpha").await;
    let session = alice.cookies[&session_cookie("alpha")].clone();
    let mut without = Browser::default();
    without.cookies.insert(session_cookie("alpha"), session);
    assert_refused(&it.back(&mut without, &back).await, bad, over);
    alice
        .cookies
        .retain(|name, _| name == &session_cookie("alpha"));
    let one = it.at_tool(&mut alice, "alpha").await;
    let names = |b: &Browser| -> Vec<String> {
        let all = b.cookies.keys().filter(|n| n.contains("connect-to"));
        all.cloned().collect()
    };
    let first = names(&alice)[0].clone();
    it.at_tool(&mut alice, "alpha").await;
    let second = names(&alice).into_iter().find(|n| *n != first).unwrap();
    let value = alice.cookies[&second].clone();
    alice.cookies.insert(first, value);
    assert_refused(&it.back(&mut alice, &one).await, bad, over);

    // `state`: another one, two of them, none, and one of another tenant.
    let made_up = Back {
        path: "/t/alpha/connect/callback/tracker".into(),
        state: "x".repeat(43),
        code: "code".into(),
    };
    assert_refused(&it.back(&mut alice, &made_up).await, bad, over);
    let path = &made_up.path;
    let page = alice.get(app, &format!("{path}?code=x")).await;
    assert_refused(&page, bad, over);
    let page = alice.get(app, path).await;
    assert_refused(&page, bad, "");
    it.sign_in(&mut alice, "beta", ALICE).await;
    let mut beta = it.at_tool(&mut alice, "beta").await;
    beta.path.clone_from(path);
    assert_refused(&it.back(&mut alice, &beta).await, bad, over);

    // Without a code, and with an error of the tool.
    let back = it.at_tool(&mut alice, "alpha").await;
    let url = it.url(&back);
    let page = alice.get(app, &url.replace("code=", "kode=")).await;
    assert_eq!(page.status, bad);
    let back = it.at_tool(&mut alice, "alpha").await;
    let url = format!(
        "{path}?error=access_denied&state={}&{}",
        back.state,
        iss(&it.tool.base)
    );
    let page = alice.get(app, &url).await;
    assert_refused(&page, bad, "ended the sign-in with an error");

    // Its ten minutes are over.
    let back = it.at_tool(&mut alice, "alpha").await;
    it.bed.clock.advance(Duration::from_secs(540));
    assert!(it.bed.is_in(&alice, "alpha").await);
    it.bed.clock.advance(Duration::from_secs(60));
    assert_refused(&it.back(&mut alice, &back).await, bad, over);

    assert_eq!(it.tool.codes(), 0);
    for tenant in TENANTS {
        assert!(it.rows(tenant, ALICE).await.is_empty());
    }
    // A good one is used once.
    let back = it.at_tool(&mut alice, "alpha").await;
    it.back(&mut alice, &back).await.to();
    assert_refused(&it.back(&mut alice, &back).await, bad, over);
    assert_eq!(it.tool.codes(), 1);
}

/// Another method than `GET` ends no flow: the callback is there for the `GET` after it.
#[tokio::test]
async fn only_get_ends_a_flow() {
    let it = Flows::new().await;
    for tenant in ["default", "alpha"] {
        let mut alice = it.signed_in(tenant, ALICE).await;
        let back = it.at_tool(&mut alice, tenant).await;
        for method in ["HEAD", "POST", "PUT", "DELETE", "OPTIONS"] {
            let url = it.url(&back);
            let page = alice
                .send(&it.bed.app, method, &url, &[], String::new())
                .await;
            assert_eq!(page.status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
            assert_eq!(page.headers[header::ALLOW], "GET", "{method}");
            assert!(page.set_cookies().is_empty(), "{method}");
        }
        it.back(&mut alice, &back).await.to();
    }
    assert_eq!(it.tool.codes(), 2);
}

/// `iss` has to be the one of the entry, to the last character. An entry without an issuer refuses
/// an answer that names one, and one that asks for it refuses an answer without.
#[tokio::test]
async fn an_answer_of_another_issuer_is_refused() {
    let what = "did not come from the tool that was asked";
    let bad = StatusCode::BAD_REQUEST;
    let it = Flows::of("oauth", "iss_required = true").await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let own = it.tool.base.clone();
    for more in [
        iss("https://elsewhere.test"),
        iss(&format!("{own}/")),
        iss(""),
        "x=1".to_owned(),
    ] {
        let back = it.at_tool(&mut alice, "alpha").await;
        let page = alice.get(&it.bed.app, &back.url_with(&more)).await;
        assert_refused(&page, bad, what);
    }
    let back = it.at_tool(&mut alice, "alpha").await;
    let twice = format!("{}&{}", iss(&own), iss(&own));
    let page = alice.get(&it.bed.app, &back.url_with(&twice)).await;
    assert_eq!(page.status, bad);
    assert_eq!(it.tool.codes(), 0);

    let it = Flows::of("slack", "").await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    let page = alice
        .get(&it.bed.app, &back.url_with(&iss("https://slack.com")))
        .await;
    assert_refused(&page, bad, what);
    assert_eq!(it.tool.codes(), 0);
}

/// The address of another tool of the same tenant takes no answer of this one.
#[tokio::test]
async fn an_answer_at_the_address_of_another_tool_is_refused() {
    let it = Flows::new().await;
    // A second tool with the same issuer, so that only the path tells them apart.
    it.bed.f.edit_tenant("alpha", |t| {
        let (_, rest) = t.split_once("[[upstream_providers]]").unwrap();
        let (entry, upstream) = rest.split_once("[[upstreams]]").unwrap();
        let wiki = |s: &str| s.replace("\"tracker\"", "\"wiki\"");
        let entry = wiki(entry).replace(&it.tool.client_id, "another-client");
        let upstream = wiki(upstream).replace("name = \"github\"", "name = \"pages\"");
        format!("{t}\n[[upstream_providers]]{entry}[[upstreams]]{upstream}")
    });
    it.bed.reload().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let mut back = it.at_tool(&mut alice, "alpha").await;
    back.path = back.path.replace("tracker", "wiki");
    let page = it.back(&mut alice, &back).await;
    let what = "did not come from the tool that was asked";
    assert_refused(&page, StatusCode::BAD_REQUEST, what);
    assert_eq!(it.tool.codes(), 0);
}

/// Another user signs in in the same browser while the first is at the tool: the flow has ended.
#[tokio::test]
async fn a_flow_ends_when_another_user_signs_in() {
    let it = Flows::new().await;
    let mut browser = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut browser, "alpha").await;
    it.sign_in(&mut browser, "alpha", BOB).await;
    let page = it.back(&mut browser, &back).await;
    let over = "This sign-in at the tool is over";
    assert_refused(&page, StatusCode::BAD_REQUEST, over);
    assert_eq!(it.tool.codes(), 0);
    assert!(it.rows("alpha", BOB).await.is_empty());
}

/// The settings change before the callback: the code is not sent.
#[tokio::test]
async fn a_flow_ends_when_the_settings_change() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    it.change("alpha", "extra_authorize_params = { audience = \"x\" }")
        .await;
    let page = it.back(&mut alice, &back).await;
    assert_refused(
        &page,
        StatusCode::CONFLICT,
        "settings of this tool were changed",
    );
    assert_eq!(it.tool.codes(), 0);
}

// --- what fails before the code is sent -------------------------------------------------------

/// The keys are gone, all of them or the one index key: the tool is not asked, and the same user
/// can start again when they are back.
#[tokio::test]
async fn a_code_is_not_sent_when_the_login_could_not_be_stored() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    it.bed.deployment.lose_the_keys(WrapErrorKind::Unavailable);
    let page = it.back(&mut alice, &back).await;
    let what = "cannot be stored now";
    assert_refused(&page, StatusCode::SERVICE_UNAVAILABLE, what);
    assert_eq!((it.tool.codes(), it.tool.ends().len()), (0, 0));
    assert!(it.records("alpha").await.is_empty());
    it.bed.deployment.find_the_keys();
    it.connect(&mut alice, "alpha").await;

    // There is a second index key after a while, and only the first one cannot be opened: the user
    // may have a connection under it.
    let month = Duration::from_secs(31 * 24 * 3600);
    it.bed.deployment.clock.advance(month);
    it.connect(&mut alice, "alpha").await;
    let back = it.at_tool(&mut alice, "alpha").await;
    let db = rusqlite::Connection::open(&it.bed.f.config.audit.sqlite_path).unwrap();
    let id = "SELECT dek_id FROM encryption_keys WHERE tenant = 'alpha' AND purpose = 'index' \
              ORDER BY created_at LIMIT 1";
    let id: String = db.query_row(id, [], |r| r.get(0)).unwrap();
    it.bed.deployment.lose_the_key(&id);
    let page = it.back(&mut alice, &back).await;
    assert_refused(&page, StatusCode::SERVICE_UNAVAILABLE, what);
    assert_eq!(it.tool.codes(), 2);
}

/// Another request has the place of the connection for longer than a callback waits.
#[tokio::test]
async fn a_callback_waits_thirty_seconds_for_the_place() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    let pages = it.tenant("alpha").await.connect.clone().unwrap();
    let place = pages.place().connections().place(&it.who(ALICE)).await;
    // From here on nothing is on its way over the network.
    tokio::time::pause();
    let began = tokio::time::Instant::now();
    let page = it.back(&mut alice, &back).await;
    assert_refused(
        &page,
        StatusCode::SERVICE_UNAVAILABLE,
        "being used or changed",
    );
    assert!((30..40).contains(&began.elapsed().as_secs()));
    assert_eq!(it.tool.codes(), 0);
    drop(place);
}

/// While the callback waits for the place, the settings change, the page session ends or the node
/// loses the lead: the code is not sent.
#[tokio::test]
async fn what_changes_during_the_wait_stops_the_code() {
    for (what, status, says) in [
        ("settings", 409, "settings of this tool were changed"),
        ("session", 403, "not signed in any more"),
        ("lead", 503, "not_leader"),
    ] {
        let mut it = Flows::new().await;
        if what == "lead" {
            it.restart_as_leader();
        }
        let mut alice = it.signed_in("alpha", ALICE).await;
        let back = it.at_tool(&mut alice, "alpha").await;
        let place = it.has_place("alpha", ALICE).await;
        let callback = it.coming_back(&alice, &back);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!callback.is_finished());
        match what {
            "settings" => {
                let more = "extra_authorize_params = { audience = \"x\" }";
                it.change("alpha", more).await;
            }
            "session" => {
                let token = it.bed.home(&mut alice, "alpha").await.form_token();
                alice.sign_out(&it.bed.app, "alpha", &token).await.to();
            }
            _ => lead_goes(&it.bed.state),
        }
        drop(place);
        let page = callback.await.unwrap();
        assert_eq!(page.status.as_u16(), status, "{what}: {}", page.text);
        assert!(page.text.contains(says), "{what}: {}", page.text);
        it.has_ended("alpha", ALICE).await;
        assert_eq!(it.tool.codes(), 0, "{what}");
    }
}

// --- what fails after it ----------------------------------------------------------------------

/// The lead goes while the code is at the tool: nothing is stored, and this node asks the tool for
/// nothing more. The page says that the login may still be there.
#[tokio::test]
async fn a_node_without_the_lead_keeps_and_ends_no_login() {
    let mut it = Flows::new().await;
    it.restart_as_leader();
    let mut alice = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    let hold = Arc::new(Semaphore::new(0));
    it.tool.set(|k| {
        k.hold = Some(hold.clone());
        k.changed = json!({"refresh_token": null});
    });
    let callback = it.coming_back(&alice, &back);
    it.sent(1).await;
    lead_goes(&it.bed.state);
    hold.add_permits(1);
    let page = callback.await.unwrap();
    assert!(page.text.contains("not_leader"), "{}", page.text);
    it.has_ended("alpha", ALICE).await;
    assert_eq!(it.rows_there(), 0);
    assert!(it.tool.ends().is_empty());
}

/// The places for the requests that end a login are taken for more than 10 seconds: the tool is not
/// asked to end the next one. It is asked when there is a place.
#[tokio::test]
async fn a_login_is_ended_when_there_is_a_place_for_it() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let pages = it.tenant("alpha").await.connect.clone().unwrap();
    let connections = pages.place().connections();
    let mut held = Vec::new();
    for _ in 0..16 {
        held.push(connections.place_to_end(&it.who(ALICE)).await.unwrap());
    }
    let hold = Arc::new(Semaphore::new(0));
    it.tool.set(|k| {
        k.hold = Some(hold.clone());
        k.changed = json!({"refresh_token": null});
    });
    for ends in [0, 1] {
        let back = it.at_tool(&mut alice, "alpha").await;
        let callback = it.coming_back(&alice, &back);
        it.sent(ends + 1).await;
        hold.add_permits(1);
        if ends == 0 {
            // Until it waits for its place.
            tokio::time::sleep(Duration::from_millis(500)).await;
            tokio::time::pause();
        }
        let page = callback.await.unwrap();
        if ends == 0 {
            tokio::time::resume();
        }
        assert_eq!(it.tool.ends().len(), ends, "{}", page.text);
        assert_eq!(page.text.contains("may still be listed"), ends == 0);
        held.clear();
    }
}

/// The codes to one tool wait for each other only until the tool has answered them, and not for the
/// end of a login that is not kept.
#[tokio::test]
async fn the_place_of_a_code_is_free_once_the_tool_has_answered() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    let (codes, ends) = (Arc::new(Semaphore::new(0)), Arc::new(Semaphore::new(0)));
    it.tool.set(|k| {
        k.hold = Some(codes.clone());
        k.hold_end = Some(ends.clone());
    });
    it.no_row();
    let pages = it.tenant("alpha").await.connect.clone().unwrap();
    let all = pages.free_codes("tracker");
    let callback = it.coming_back(&alice, &back);
    it.sent(1).await;
    assert_eq!(pages.free_codes("tracker"), all - 1);
    codes.add_permits(1);
    it.ended(1).await;
    assert_eq!(pages.free_codes("tracker"), all);
    ends.add_permits(1);
    let page = callback.await.unwrap();
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
}

/// While a code is on its way to a tool, its place is taken also when the tenant's settings are read
/// again, and again after that.
#[tokio::test]
async fn a_reload_gives_no_more_places_for_codes() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    let codes = Arc::new(Semaphore::new(0));
    it.tool.set(|k| k.hold = Some(codes.clone()));
    let pages = it.tenant("alpha").await.connect.clone().unwrap();
    let (lane, all) = (pages.lane_to("tracker"), pages.free_codes("tracker"));
    let callback = it.coming_back(&alice, &back);
    it.sent(1).await;
    drop(pages);
    for more in ["allow_non_expiring = true", "", "allow_non_expiring = true"] {
        it.change("alpha", more).await;
        let pages = it.tenant("alpha").await.connect.clone().unwrap();
        assert!(Arc::ptr_eq(&lane, &pages.lane_to("tracker")), "{more}");
        assert_eq!(pages.free_codes("tracker"), all - 1, "{more}");
    }
    codes.add_permits(1);
    callback.await.unwrap();
    assert_eq!(lane.free().0, all);
}

/// All places for the codes to a tool are taken for longer than a callback waits: the page says so,
/// and no code is sent. The next callback has its turn when one has come back.
#[tokio::test]
async fn no_code_is_sent_without_a_place_at_the_tool() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    let pages = it.tenant("alpha").await.connect.clone().unwrap();
    let lane = pages.lane_to("tracker");
    assert_eq!(lane.free().0, 16);
    lane.wait_for(Duration::from_millis(50));
    let all = lane.hold(false);
    let page = it.back(&mut alice, &back).await;
    assert_refused(
        &page,
        StatusCode::SERVICE_UNAVAILABLE,
        "Too many people are connecting this tool now. Nothing was sent to the tool.",
    );
    assert_eq!(it.tool.codes(), 0);
    assert!(it.rows("alpha", ALICE).await.is_empty());
    assert!(it.events("alpha").await.is_empty());
    drop(all);
    it.connect(&mut alice, "alpha").await;
    assert_eq!(it.tool.codes(), 1);
}

/// A server without tenancy: the settings of its tools are in force from the start, so a user
/// connects a tool and disconnects it.
#[tokio::test]
async fn a_user_connects_a_tool_on_a_server_without_tenancy() {
    let it = Flows::with("oauth", "", |f| f.config.tenancy = None).await;
    assert!(it.bed.state.tenancy().is_none());
    let mut alice = it.signed_in("default", ALICE).await;
    it.connect(&mut alice, "default").await;
    let (id, token) = it.opened("default", ALICE).await.unwrap();
    assert_eq!(token, it.tool.last().0);
    assert_eq!(it.row("default", ALICE).await.0, id);
    assert_eq!(it.events("default").await, events(&[CONNECTED]));
    let page = it.disconnect(&mut alice, "default").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    assert!(it.rows("default", ALICE).await.is_empty());
    it.ended(1).await;
    it.tool.assert_ended_once();
}

/// What the row holds beside the token: the time at which the code was sent, by the clock that the
/// connections go by, and the end of the refresh token when the tool named it. An access token that
/// never ends is kept in memory as one.
#[tokio::test]
async fn a_row_has_the_times_of_its_login() {
    let it = Flows::of("oauth", "allow_non_expiring = true").await;
    it.bed.clock.advance(Duration::from_secs(3600));
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.tool
        .set(|k| k.changed = json!({"refresh_token_expires_in": 7200}));
    let before = time::OffsetDateTime::now_utc();
    it.connect(&mut alice, "alpha").await;
    let after = time::OffsetDateTime::now_utc();
    let row = it.rows("alpha", ALICE).await.remove(0);
    assert!((before..=after).contains(&row.created_at));
    let kept = crate::user_connection::Kept::of(row.credential.as_ref().unwrap()).unwrap();
    let end = row.created_at + time::Duration::hours(2);
    assert_eq!(kept.refresh_ends_at, end.replace_nanosecond(0).ok());

    let pages = it.tenant("alpha").await.connect.clone().unwrap();
    let connections = pages.place().connections();
    let mut later = connections.now();
    later.boot += Duration::from_secs(24 * 3600);
    for (changed, ends) in [
        (json!({}), true),
        (json!({"refresh_token": null, "expires_in": null}), false),
    ] {
        it.tool.set(|k| k.changed = changed);
        it.connect(&mut alice, "alpha").await;
        let token = connections.close(&it.who(ALICE)).token.unwrap();
        assert_eq!(token.has_ended(later), ends);
    }
}

thread_local! {
    /// The node that loses the lead once the row is stored.
    static LEADS: std::cell::RefCell<Option<Arc<AppState>>> = const { std::cell::RefCell::new(None) };
}

/// The lead goes after the last question to the store: the code is not sent.
#[tokio::test]
async fn a_node_without_the_lead_sends_no_code() {
    let mut it = Flows::new().await;
    it.restart_as_leader();
    let mut alice = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    LEADS.set(Some(it.bed.state.clone()));
    STORE_IS_READY.set(Some(|| lead_goes(&LEADS.take().unwrap())));
    let page = it.back(&mut alice, &back).await;
    assert!(page.text.contains("not_leader"), "{}", page.text);
    it.has_ended("alpha", ALICE).await;
    assert!(LEADS.take().is_none());
    assert_eq!(it.tool.codes(), 0);
}

/// The lead goes when the row is stored: this node puts no token in its memory.
#[tokio::test]
async fn a_node_without_the_lead_opens_no_entry() {
    let mut it = Flows::new().await;
    it.restart_as_leader();
    let mut alice = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    let pages = it.tenant("alpha").await.connect.clone().unwrap();
    LEADS.set(Some(it.bed.state.clone()));
    LOSE_THE_ANSWER.set(Some(|put| {
        lead_goes(&LEADS.take().unwrap());
        Ok(put)
    }));
    let page = it.back(&mut alice, &back).await;
    assert!(page.text.contains("not_leader"), "{}", page.text);
    let connections = pages.place().connections();
    drop(connections.place(&it.who(ALICE)).await);
    assert_eq!(it.rows_there(), 1);
    assert!(connections.opened(&it.who(ALICE)).is_none());
}

/// The tool refuses the code, gives no answer that can be used, or gives a login that cannot be
/// kept. What the user is told of the login, and that the older connection is as it was.
#[tokio::test]
async fn a_tool_that_gives_no_login_to_keep_connects_nothing() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    let opened = it.opened("alpha", ALICE).await;
    let listed = "may still be listed at the tool";
    let older = "may not work any more";
    for (answer, status, says, left) in [
        (
            (400, json!({"error": "invalid_grant"})),
            400,
            "did not confirm",
            false,
        ),
        ((500, json!({})), 502, "no answer that can be used", true),
        (
            (200, json!({"access_token": 1})),
            502,
            "no answer that can be used",
            true,
        ),
    ] {
        it.tool.set(|k| k.answers.push_back(answer));
        let back = it.at_tool(&mut alice, "alpha").await;
        let page = it.back(&mut alice, &back).await;
        assert_eq!(page.status.as_u16(), status, "{}", page.text);
        assert!(page.text.contains(says), "{says}: {}", page.text);
        assert_eq!(page.text.contains(listed), left, "{}", page.text);
        assert!(!page.text.contains(older));
    }
    assert!(it.tool.ends().is_empty());

    // No refresh token beside a token that ends: it is not kept, and the tool ends it.
    it.tool.set(|k| k.changed = json!({"refresh_token": null}));
    let back = it.at_tool(&mut alice, "alpha").await;
    let page = it.back(&mut alice, &back).await;
    assert_refused(&page, StatusCode::BAD_GATEWAY, "offline_access");
    assert!(page.text.contains(older) && !page.text.contains(listed));
    let ends = it.tool.ends();
    assert!(ends.len() == 1 && ends[0].body.contains(&it.tool.last().0));

    assert_eq!(it.row("alpha", ALICE).await.0, id);
    assert_eq!(it.opened("alpha", ALICE).await, opened);
    assert_eq!(it.events("alpha").await, events(&[CONNECTED]));
}

/// The record cannot be written: nothing is stored, the older connection works on, and the tool
/// ends the new login. At GitHub and Slack that is said to be so of the access token only.
#[tokio::test]
async fn a_login_without_a_record_is_not_stored() {
    for kind in KINDS {
        let it = Flows::of(kind, "").await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        it.connect(&mut alice, "alpha").await;
        let (id, _) = it.row("alpha", ALICE).await;
        let opened = it.opened("alpha", ALICE).await;
        it.no_record("connect.connected");
        let back = it.at_tool(&mut alice, "alpha").await;
        let page = it.back(&mut alice, &back).await;
        assert_refused(
            &page,
            StatusCode::SERVICE_UNAVAILABLE,
            "could not be stored",
        );
        assert_eq!(page.text.contains("may still be listed"), kind != "oauth");
        assert!(page.text.contains("may not work any more"));
        it.tool.assert_ended_once();
        assert_eq!(it.row("alpha", ALICE).await.0, id);
        assert_eq!(it.opened("alpha", ALICE).await, opened);
        assert!(!it.is_closed("alpha", ALICE).await);
        assert_eq!(it.events("alpha").await, events(&[CONNECTED]));
        it.sql("DROP TRIGGER no_record");
        it.connect(&mut alice, "alpha").await;
    }
}

/// The store fails: the log has both records, the second with the id of the first, the tool ends
/// the new login, and no call uses the older access token any more. The older row is there.
#[tokio::test]
async fn a_login_that_is_not_stored_is_ended_and_recorded() {
    for before in [false, true] {
        let it = Flows::new().await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        if before {
            it.connect(&mut alice, "alpha").await;
        }
        it.no_row();
        let back = it.at_tool(&mut alice, "alpha").await;
        let page = it.back(&mut alice, &back).await;
        assert_refused(
            &page,
            StatusCode::SERVICE_UNAVAILABLE,
            "could not be stored",
        );
        assert_eq!(page.text.contains("may not work any more"), before);
        assert!(!page.text.contains("may still be listed"), "{}", page.text);
        assert!(!page.text.contains("not connected any more"));
        it.tool.assert_ended_once();
        assert_eq!(it.rows("alpha", ALICE).await.len(), usize::from(before));
        // The entry is not closed: the row counts.
        assert!(it.opened("alpha", ALICE).await.is_none());
        assert!(!it.is_closed("alpha", ALICE).await);
        let records = it.records("alpha").await;
        let [.., announced, not_stored] = &records[..] else {
            panic!("{}", records.len());
        };
        assert_eq!(records.len(), 2 + usize::from(before));
        assert_eq!(not_stored.tool, "connect.not_stored");
        assert_eq!(not_stored.reason, "not_stored");
        assert_eq!(not_stored.decision_id, Some(announced.id));
        assert_eq!(not_stored.decision, Decision::Deny);
        it.sql("DROP TRIGGER no_row");
        it.connect(&mut alice, "alpha").await;
    }
}

/// The record is in the log before the row is in the store, and that of the replaced connection
/// comes after it. So a stop in between leaves a record without a row, and never a row without one.
#[tokio::test]
async fn the_record_comes_before_the_row() {
    let it = Flows::new().await;
    let rows = "(SELECT count(*) FROM user_connections)";
    let records = "(SELECT count(*) FROM tenant_audit \
                   WHERE instr(record_json, '\"connect.connected\"'))";
    it.sql(&format!(
        "CREATE TABLE seen (what TEXT, records INTEGER, rows INTEGER); \
         CREATE TRIGGER at_row AFTER INSERT ON user_connections \
         BEGIN INSERT INTO seen VALUES ('row', {records}, {rows}); END; \
         CREATE TRIGGER at_end AFTER INSERT ON tenant_audit \
         WHEN instr(NEW.record_json, '\"connect.ended\"') \
         BEGIN INSERT INTO seen VALUES ('ended', {records}, {rows}); END"
    ));
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    it.connect(&mut alice, "alpha").await;
    let db = rusqlite::Connection::open(&it.bed.f.config.audit.sqlite_path).unwrap();
    let mut seen = db.prepare("SELECT what, records, rows FROM seen").unwrap();
    let seen = seen.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
        ))
    });
    let seen: Vec<_> = seen.unwrap().map(Result::unwrap).collect();
    let want = [("row", 1, 1), ("row", 2, 1), ("ended", 2, 1)];
    let want = want.map(|(what, records, rows)| (what.to_owned(), records, rows));
    assert_eq!(seen, want);
}

/// The records of the pages are on disk before the work goes on, on a store that commits the others
/// without waiting for the disk (`[audit] durability = "normal"`, the default). A trigger of the
/// log's own connection notes the level inside each transaction.
#[tokio::test]
async fn the_records_of_the_pages_are_synced() {
    let it = Flows::new().await;
    let level = attenuo_audit::Durability::Normal;
    assert_eq!(it.bed.f.config.audit.durability, level);
    let log = (**it.bed.state.unscoped_audit()).as_any();
    let log: &attenuo_audit::SqliteAudit = log.downcast_ref().unwrap();
    log.with_connection(|c| {
        Ok(c.execute_batch(
            "CREATE TEMP TABLE seen (tool TEXT, level INTEGER);
             CREATE TEMP TRIGGER on_insert AFTER INSERT ON main.tenant_audit
             WHEN NEW.tenant = 'alpha' BEGIN
                 INSERT INTO seen SELECT NEW.tool, synchronous FROM pragma_synchronous;
             END;",
        )?)
    })
    .unwrap();
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    it.disconnect(&mut alice, "alpha").await;
    let (path, _) = it.link("alpha", BOB).await;
    alice.get(&it.bed.app, &path).await;
    let seen: Vec<(String, i64)> = log
        .with_connection(|c| {
            let mut read = c.prepare("SELECT tool, level FROM seen ORDER BY rowid")?;
            let rows = read.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
        .unwrap();
    let full = |tool: &str| (format!("connect.{tool}"), 2);
    let want = ["connected", "disconnected", "refused"].map(full);
    assert_eq!(seen, want);
}

/// The log does not say whether it has `connect.connected`: nothing is stored, and the next record
/// says so of the same connection, whether the first one is there or not.
#[tokio::test]
async fn a_record_that_may_be_in_the_log_is_followed_by_not_stored() {
    for is_there in [true, false] {
        let it = Flows::new().await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        if !is_there {
            it.no_record("connect.connected");
        }
        let logged = Logged::default();
        let _log = tracing::subscriber::set_default(logged.subscriber());
        let back = it.at_tool(&mut alice, "alpha").await;
        LOSE_THE_RECORD.set(true);
        let page = it.back(&mut alice, &back).await;
        let what = "could not be stored";
        assert_refused(&page, StatusCode::SERVICE_UNAVAILABLE, what);
        it.tool.assert_ended_once();
        assert!(it.rows("alpha", ALICE).await.is_empty());
        let mut records = it.records("alpha").await;
        let last = records.pop().unwrap();
        assert_eq!(last.tool, "connect.not_stored");
        assert_eq!(last.reason, "not_stored");
        assert_eq!(records.len(), usize::from(is_there));
        let line = logged.lines("connect.connected was not audited").remove(0);
        let named = last.decision_id.unwrap();
        assert!(line.contains(&format!("record={named}")), "{line}");
        assert!(records.iter().all(|first| first.id == named));
    }
}

/// A login that may still be at the tool has a line in the log with the tenant, the tool and the id
/// that the connection would have had, and without the user, also when the browser has gone.
#[tokio::test]
async fn a_login_that_may_be_left_at_the_tool_is_in_the_log() {
    let left = "was not kept, and the login may still be there";
    for (kind, status, is_left) in [
        ("oauth", Some(500), true),
        ("oauth", None, false),
        ("github", None, true),
    ] {
        let it = Flows::of(kind, "").await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        let back = it.at_tool(&mut alice, "alpha").await;
        let hold = Arc::new(Semaphore::new(0));
        it.tool.set(|k| {
            k.hold = Some(hold.clone());
            k.answers.extend(status.map(|status| (status, json!({}))));
        });
        it.no_row();
        let logged = Logged::default();
        let _log = tracing::subscriber::set_default(logged.subscriber());
        let callback = it.coming_back(&alice, &back);
        it.sent(1).await;
        callback.abort();
        assert!(callback.await.is_err());
        hold.add_permits(1);
        drop(it.has_place("alpha", ALICE).await);
        let lines = logged.lines(left);
        assert_eq!(lines.len(), usize::from(is_left), "{kind} {status:?}");
        assert_eq!(logged.lines("was not kept").len(), 1);
        for line in lines {
            for has in ["WARN", "tenant=alpha", "provider=tracker", "connection="] {
                assert!(line.contains(has), "{has}: {line}");
            }
            let id = line.split_once("connection=").unwrap().1;
            let id = id.split(' ').next().unwrap();
            assert_eq!(id.len(), 32, "{line}");
            // The id is random, and can have the digits of the user's key in it.
            let rest = line.replace(id, "");
            assert!(!rest.contains(ALICE) && !rest.contains("Alice"), "{line}");
            // The records name the same id.
            let recorded = logged.lines("connect.not_stored");
            assert_eq!(recorded.len(), usize::from(status.is_none()));
            assert!(
                recorded.iter().all(|line| line.contains(id)),
                "{recorded:?}"
            );
        }
    }
}

/// Neither the row nor the second record can be written. The login is ended all the same, and the
/// record is counted.
#[tokio::test]
async fn both_faults_at_once_leave_no_login() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.no_row();
    it.no_record("connect.not_stored");
    let logged = Logged::default();
    let _log = tracing::subscriber::set_default(logged.subscriber());
    let back = it.at_tool(&mut alice, "alpha").await;
    let page = it.back(&mut alice, &back).await;
    assert_refused(
        &page,
        StatusCode::SERVICE_UNAVAILABLE,
        "could not be stored",
    );
    it.tool.assert_ended_once();
    assert!(it.rows("alpha", ALICE).await.is_empty());
    assert_eq!(it.events("alpha").await, events(&[CONNECTED]));
    assert_eq!(logged.lines("connect.not_stored was not audited").len(), 1);
    assert_eq!(it.bed.state.connect.as_ref().unwrap().unwritten(), 1);
}

/// What the store says when the answer to its commit is lost, and then the row cannot be taken back.
fn lost(deleted: Vec<attenuo_audit::DeletedConnection>) -> PutError {
    PutError::NotKnown(AuditError::ConnectionsDeletedInPart {
        deleted,
        left: None,
        error: Box::new(AuditError::Storage("the answer is lost".into())),
    })
}

fn named(put: PutConnection) -> Result<PutConnection, PutError> {
    Err(lost(put.replaced))
}

fn unnamed(_: PutConnection) -> Result<PutConnection, PutError> {
    Err(lost(Vec::new()))
}

/// The store does not say whether the row is there, and it is: no call uses it, the user is told
/// that they are not connected, and the row goes when the store answers. The replaced connection
/// has one record, whether the store named it or not.
#[tokio::test]
async fn a_login_that_may_be_stored_is_deleted_in_the_end() {
    for (is_named, answer) in [(true, named as fn(PutConnection) -> _), (false, unnamed)] {
        let it = Flows::new().await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        it.connect(&mut alice, "alpha").await;
        let (older, _) = it.row("alpha", ALICE).await;
        let back = it.at_tool(&mut alice, "alpha").await;
        LOSE_THE_ANSWER.set(Some(answer));
        it.sql(&format!(
            "CREATE TRIGGER stays BEFORE DELETE ON user_connections WHEN OLD.id <> '{older}' \
             BEGIN SELECT RAISE(ABORT, 'full'); END"
        ));
        let page = it.back(&mut alice, &back).await;
        assert_refused(
            &page,
            StatusCode::SERVICE_UNAVAILABLE,
            "could not be stored",
        );
        assert!(page.text.contains("You are not connected any more"));
        it.tool.assert_ended_once();
        // Longer than the wait before the second try.
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(it.is_closed("alpha", ALICE).await);
        assert_ne!(it.row("alpha", ALICE).await.0, older);
        let before = [CONNECTED, CONNECTED, NOT_KNOWN];
        let after = [CONNECTED, CONNECTED, NOT_KNOWN, REPLACED];
        let now = if is_named { &after[..] } else { &before[..] };
        assert_eq!(it.events("alpha").await, events(now));

        it.sql("DROP TRIGGER stays");
        let began = std::time::Instant::now();
        while it.is_closed("alpha", ALICE).await {
            assert!(began.elapsed().as_secs() < 20);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(it.rows("alpha", ALICE).await.is_empty());
        assert!(it.opened("alpha", ALICE).await.is_none());
        assert_eq!(it.events("alpha").await, events(&after));
        let ended = it.records("alpha").await.pop().unwrap();
        let arguments = json!({
            "provider": "tracker", "issuer": it.bed.idps[0].issuer, "user_key": ALICE,
            "connection": older, "tool_is_asked": false,
        });
        assert_eq!(ended.arguments_digest, digest("connect.ended", arguments));
        it.connect(&mut alice, "alpha").await;
    }
}

/// The store does not say whether the row is there, and it is not. The user is told that the older
/// connection may be gone, and the record says so too. It is there, so no record says that it ended,
/// and the calls go by its row again.
#[tokio::test]
async fn an_older_connection_that_is_there_after_all_has_not_ended() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (older, _) = it.row("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    it.no_row();
    LOSE_THE_ANSWER.set(Some(Ok));
    let logged = Logged::default();
    let _log = tracing::subscriber::set_default(logged.subscriber());
    let page = it.back(&mut alice, &back).await;
    let gone = "You are not connected any more";
    assert_refused(&page, StatusCode::SERVICE_UNAVAILABLE, gone);
    let began = std::time::Instant::now();
    while it.is_closed("alpha", ALICE).await {
        assert!(began.elapsed().as_secs() < 20);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(it.row("alpha", ALICE).await.0, older);
    let want = events(&[CONNECTED, CONNECTED, NOT_KNOWN]);
    assert_eq!(it.events("alpha").await, want);
    let line = logged.lines("connect.not_stored").remove(0);
    let id = line.split_once("connection=").unwrap().1;
    let arguments = json!({
        "provider": "tracker", "issuer": it.bed.idps[0].issuer, "user_key": ALICE,
        "connection": id.split(' ').next().unwrap(), "older_may_be_gone": true,
    });
    let record = it.records("alpha").await.pop().unwrap();
    let want = digest("connect.not_stored", arguments);
    assert_eq!(record.arguments_digest, want);
}

/// The row that may be there was deleted, and the look for the older one waits for the user's turn
/// at the store. When it fails it is made again, and the record of the older connection follows.
/// When the node loses the lead, or the tenant is not served any more, a line in the log names it.
#[tokio::test]
async fn a_look_for_the_older_connection_that_fails_is_made_again() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Then {
        StoreIsBack,
        LeadGoes,
        TenantGoes,
    }
    for then in [Then::StoreIsBack, Then::LeadGoes, Then::TenantGoes] {
        let mut it = Flows::new().await;
        it.restart_as_leader();
        let mut alice = it.signed_in("alpha", ALICE).await;
        it.connect(&mut alice, "alpha").await;
        let (older, _) = it.row("alpha", ALICE).await;
        let back = it.at_tool(&mut alice, "alpha").await;
        let logged = Logged::default();
        let _log = tracing::subscriber::set_default(logged.subscriber());
        let wait_for = async |what: &str, is_so: &dyn Fn() -> bool| {
            let began = std::time::Instant::now();
            while !is_so() {
                assert!(began.elapsed().as_secs() < 20, "{then:?}: {what}");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        LOSE_THE_ANSWER.set(Some(unnamed));
        let hold = Arc::new(Semaphore::new(0));
        HOLD_AFTER_THE_STORE.set(Some(hold.clone()));
        let callback = it.coming_back(&alice, &back);
        while it.row("alpha", ALICE).await.0 == older {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let turn = it.turn(ALICE).await;
        hold.add_permits(1);
        let page = callback.await.unwrap();
        assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
        wait_for("the new row goes", &|| it.rows_there() == 0).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let before = [CONNECTED, CONNECTED, NOT_KNOWN];
        assert_eq!(it.events("alpha").await, events(&before), "{then:?}");

        it.sql("ALTER TABLE user_connections RENAME TO away");
        drop(turn);
        // The look was the next one in the line, and has failed when the turn is free again.
        drop(it.turn(ALICE).await);
        assert_eq!(it.events("alpha").await, events(&before), "{then:?}");
        assert!(it.is_closed("alpha", ALICE).await);
        match then {
            Then::StoreIsBack => {}
            Then::LeadGoes => lead_goes(&it.bed.state),
            Then::TenantGoes => {
                let pages = it.tenant("alpha").await.connect.clone().unwrap();
                pages.place().connections().shut_down();
            }
        }
        if then == Then::StoreIsBack {
            it.sql("ALTER TABLE away RENAME TO user_connections");
            while it.is_closed("alpha", ALICE).await {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let after = [CONNECTED, CONNECTED, NOT_KNOWN, REPLACED];
            assert_eq!(it.events("alpha").await, events(&after));
            let ended = it.records("alpha").await.pop().unwrap();
            let arguments = json!({
                "provider": "tracker", "issuer": it.bed.idps[0].issuer, "user_key": ALICE,
                "connection": older, "tool_is_asked": false,
            });
            assert_eq!(ended.arguments_digest, digest("connect.ended", arguments));
        } else {
            let ends = || logged.lines("there is no record that it ended");
            wait_for("the line", &|| !ends().is_empty()).await;
            assert!(
                ends()[0].contains(&format!("older=\"{older}\"")),
                "{:?}",
                ends()
            );
        }
    }
}

/// Whoever has the user's turn at the store and finds a connection replaced knows that the sign-in
/// has its record.
#[tokio::test]
async fn a_sign_in_keeps_its_turn_until_it_noted_what_it_replaced() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (older, _) = it.row("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    let who = it.who(ALICE);
    let user = ConnectionUser::new(&who.issuer, &who.user_key).unwrap();
    let pages = it.tenant("alpha").await.connect.clone().unwrap();
    let hold = Arc::new(Semaphore::new(0));
    HOLD_AFTER_THE_STORE.set(Some(hold.clone()));
    let callback = it.coming_back(&alice, &back);
    let is_there = || {
        let db = rusqlite::Connection::open(&it.bed.f.config.audit.sqlite_path).unwrap();
        let count = "SELECT count(*) FROM user_connections WHERE id = ?1";
        db.query_row(count, [&older], |r| r.get::<_, i64>(0))
            .unwrap()
            == 1
    };
    let began = std::time::Instant::now();
    loop {
        // While the sign-in is at the store this is the next one in the line.
        let _turn = pages.turn_of(&user).await;
        if !is_there() {
            assert!(pages.has_record(&user, &older));
            break;
        }
        assert!(began.elapsed().as_secs() < 20);
        drop(_turn);
        tokio::task::yield_now().await;
    }
    hold.add_permits(1);
    callback.await.unwrap().to();
    let want = events(&[CONNECTED, CONNECTED, REPLACED]);
    assert_eq!(it.events("alpha").await, want);
}

/// The node loses the lead, or the tenant is not served any more, while the delete of a row that may
/// be there is tried: the tries end with a line in the log, which names the connection that it would
/// have replaced too, and the row stays.
#[tokio::test]
async fn a_row_is_not_taken_back_without_the_lead_or_the_tenant() {
    for lead in [true, false] {
        let mut it = Flows::new().await;
        it.restart_as_leader();
        let mut alice = it.signed_in("alpha", ALICE).await;
        it.connect(&mut alice, "alpha").await;
        let (older, _) = it.row("alpha", ALICE).await;
        let back = it.at_tool(&mut alice, "alpha").await;
        LOSE_THE_ANSWER.set(Some(unnamed));
        it.sql(&format!(
            "CREATE TRIGGER stays BEFORE DELETE ON user_connections WHEN OLD.id <> '{older}' \
             BEGIN SELECT RAISE(ABORT, 'full'); END"
        ));
        let logged = Logged::default();
        let _log = tracing::subscriber::set_default(logged.subscriber());
        let page = it.back(&mut alice, &back).await;
        assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
        match lead {
            true => lead_goes(&it.bed.state),
            false => {
                let pages = it.tenant("alpha").await.connect.clone().unwrap();
                pages.place().connections().shut_down();
            }
        }
        let began = std::time::Instant::now();
        while logged.lines("cannot delete it any more").is_empty() {
            assert!(began.elapsed().as_secs() < 20, "{lead}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let line = logged.lines("cannot delete it any more").remove(0);
        assert!(line.contains(&format!("older=\"{older}\"")), "{line}");
        assert_eq!(it.rows_there(), 1, "{lead}");
    }
}

/// The user signs in anew before the row that may be there is deleted: the new connection stays,
/// and the calls use it.
#[tokio::test]
async fn a_new_sign_in_is_not_deleted_with_the_last_one() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    LOSE_THE_ANSWER.set(Some(|_| {
        let error = AuditError::Storage("the answer is lost".into());
        Err(PutError::NotKnown(error))
    }));
    it.sql(
        "CREATE TRIGGER stays BEFORE DELETE ON user_connections \
         BEGIN SELECT RAISE(ABORT, 'full'); END",
    );
    let page = it.back(&mut alice, &back).await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    let (lost, _) = it.row("alpha", ALICE).await;
    it.sql("DROP TRIGGER stays");
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    assert_ne!(id, lost);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(it.row("alpha", ALICE).await.0, id);
    let opened = it.opened("alpha", ALICE).await.unwrap();
    assert_eq!(opened, (id, it.tool.last().0));
    assert!(!it.is_closed("alpha", ALICE).await);
}

/// While the code is at the tool the page session ends, or its user is another one: the login is
/// not kept. With a new session of the same user it is.
#[tokio::test]
async fn a_login_is_kept_for_the_user_who_is_still_signed_in() {
    for (what, kept) in [("sign out", false), ("bob", false), ("again", true)] {
        let it = Flows::new().await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        let back = it.at_tool(&mut alice, "alpha").await;
        let hold = Arc::new(Semaphore::new(0));
        it.tool.set(|k| k.hold = Some(hold.clone()));
        let mut other_tab = alice.clone();
        let (app, url) = (it.bed.app.clone(), it.url(&back));
        let callback = tokio::spawn(async move { alice.get(&app, &url).await });
        let began = std::time::Instant::now();
        while it.tool.codes() == 0 {
            assert!(began.elapsed().as_secs() < 10);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        match what {
            "bob" => it.sign_in(&mut other_tab, "alpha", BOB).await,
            "again" => it.sign_in(&mut other_tab, "alpha", ALICE).await,
            _ => {
                let page = it.bed.home(&mut other_tab, "alpha").await;
                let token = page.form_token();
                other_tab.sign_out(&it.bed.app, "alpha", &token).await.to();
            }
        }
        hold.add_permits(1);
        let page = callback.await.unwrap();
        assert_eq!(it.rows("alpha", ALICE).await.len(), usize::from(kept));
        assert!(it.rows("alpha", BOB).await.is_empty());
        if kept {
            page.to();
            continue;
        }
        assert_refused(&page, StatusCode::FORBIDDEN, "not signed in here any more");
        it.tool.assert_ended_once();
        assert!(it.records("alpha").await.is_empty());
    }
}

/// The settings change while the code is at the tool. The row has the digest of the old ones, so no
/// call gets the token. A login that is not kept is not sent to the new settings either: the page
/// says where the user can end it.
#[tokio::test]
async fn a_login_of_older_settings_goes_nowhere() {
    for fault in [false, true] {
        let it = Flows::new().await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        let page = it.consent(&mut alice, "alpha").await;
        let agreed = settings(&page).to_owned();
        let back = it.at_tool(&mut alice, "alpha").await;
        let hold = Arc::new(Semaphore::new(0));
        it.tool.set(|k| k.hold = Some(hold.clone()));
        if fault {
            it.no_row();
        }
        let (app, url) = (it.bed.app.clone(), it.url(&back));
        let callback = tokio::spawn(async move { alice.get(&app, &url).await });
        let began = std::time::Instant::now();
        while it.tool.codes() == 0 {
            assert!(began.elapsed().as_secs() < 10);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        it.change("alpha", "extra_authorize_params = { audience = \"x\" }")
            .await;
        hold.add_permits(1);
        let page = callback.await.unwrap();
        assert!(it.opened("alpha", ALICE).await.is_none());
        assert!(it.tool.ends().is_empty());
        if fault {
            assert_refused(
                &page,
                StatusCode::SERVICE_UNAVAILABLE,
                "may still be listed",
            );
            assert!(page.text.contains(it.tool.host()), "{}", page.text);
            continue;
        }
        page.to();
        let rows = it.rows("alpha", ALICE).await;
        let kept = crate::user_connection::Kept::of(rows[0].credential.as_ref().unwrap());
        assert_eq!(kept.unwrap().settings, agreed);
    }
}

/// A login that is not kept is still being ended at the tool: the next sign-in of the user waits,
/// so that the tool does not end the new login with the old one.
#[tokio::test]
async fn a_new_sign_in_waits_until_the_tool_ended_the_last_one() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let first = it.at_tool(&mut alice, "alpha").await;
    let second = it.at_tool(&mut alice, "alpha").await;
    let hold = Arc::new(Semaphore::new(0));
    it.tool.set(|k| k.hold_end = Some(hold.clone()));
    it.no_row();
    let send = |back: &Back| {
        let (app, url, mut tab) = (it.bed.app.clone(), it.url(back), alice.clone());
        tokio::spawn(async move { tab.get(&app, &url).await })
    };
    let one = send(&first);
    let began = std::time::Instant::now();
    while it.tool.ends().is_empty() {
        assert!(began.elapsed().as_secs() < 10);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    it.sql("DROP TRIGGER no_row");
    let other = send(&second);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(it.tool.codes(), 1);
    assert!(!one.is_finished() && !other.is_finished());
    hold.add_permits(1);
    let page = one.await.unwrap();
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    other.await.unwrap().to();
    assert_eq!(it.tool.codes(), 2);
    assert_eq!(it.rows("alpha", ALICE).await.len(), 1);
}

/// A login that may be stored is deleted again and again for as long as the store fails. That holds
/// no place of the request whose callback began it.
#[tokio::test]
async fn a_login_that_may_be_stored_holds_no_place_of_its_request() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    LOSE_THE_ANSWER.set(Some(named));
    it.sql(
        "CREATE TRIGGER stays BEFORE DELETE ON user_connections \
         BEGIN SELECT RAISE(ABORT, 'full'); END",
    );
    let of_the_request = Arc::new(());
    let request = it.back(&mut alice, &back);
    let page = crate::place::holding(Arc::clone(&of_the_request), request).await;
    assert_refused(
        &page,
        StatusCode::SERVICE_UNAVAILABLE,
        "could not be stored",
    );
    let holders = || Arc::strong_count(&of_the_request) - 1;
    let began = std::time::Instant::now();
    while holders() > 0 {
        assert!(began.elapsed().as_secs() < 20, "the place comes back");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // It goes on.
    assert!(it.is_closed("alpha", ALICE).await);
    assert_eq!(it.rows_there(), 1);
    it.sql("DROP TRIGGER stays");
    while it.is_closed("alpha", ALICE).await {
        assert!(began.elapsed().as_secs() < 40);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(it.rows_there(), 0);
}

/// The browser goes away while the code is at the tool: the login is stored and recorded. Until then
/// the callback holds the place of its request.
#[tokio::test]
async fn a_callback_goes_on_without_its_browser() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    let hold = Arc::new(Semaphore::new(0));
    it.tool.set(|k| k.hold = Some(hold.clone()));
    let (app, url) = (it.bed.app.clone(), it.url(&back));
    let of_the_request = Arc::new(());
    let held = Arc::clone(&of_the_request);
    let callback = tokio::spawn(async move {
        let request = alice.get(&app, &url);
        crate::place::holding(held, request).await
    });
    let began = std::time::Instant::now();
    while it.tool.codes() == 0 {
        assert!(began.elapsed().as_secs() < 10);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    callback.abort();
    assert!(callback.await.is_err());
    let holders = || Arc::strong_count(&of_the_request) - 1;
    assert_eq!(holders(), 1, "the code is at the tool");
    hold.add_permits(1);
    while it.opened("alpha", ALICE).await.is_none() {
        assert!(began.elapsed().as_secs() < 10);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(it.events("alpha").await, events(&[CONNECTED]));
    while holders() > 0 {
        assert!(began.elapsed().as_secs() < 10, "the place comes back");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

// --- no secret elsewhere ----------------------------------------------------------------------

/// No token, code, `state`, `e` or cookie is in a page, a record or a log line, but the link to the
/// tool, which has `state`.
#[tokio::test]
async fn no_secret_is_in_a_page_a_record_or_the_log() {
    let logged = Logged::default();
    let writer = logged.clone();
    // Keeps the cached interest of the callsites alive whatever other tests drop.
    let _kept = Logged::default().subscriber();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_span_events(tracing_subscriber::fmt::format::FmtSpan::FULL)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let _log = tracing::subscriber::set_default(subscriber);
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let (path, e) = it.link("alpha", ALICE).await;
    let mut pages = vec![alice.get(&it.bed.app, &path).await.text];
    let mut secrets = vec![e];
    for fault in ["", "record", "row"] {
        match fault {
            "record" => it.no_record("connect.connected"),
            "row" => {
                it.sql("DROP TRIGGER no_record");
                it.no_row();
            }
            _ => {}
        }
        let page = it.consent(&mut alice, "alpha").await;
        let token = page.form_token();
        pages.push(page.text.clone());
        let page = it.press(&mut alice, "alpha", &page).await;
        let back = it.tool.agree(&onward(&page));
        pages.push(page.text.replace(&back.state, ""));
        let cookies = alice.cookies.values().cloned();
        secrets.extend(cookies.chain([token, back.state.clone(), back.code.clone()]));
        pages.push(it.back(&mut alice, &back).await.text);
        let (access, refresh) = it.tool.last();
        secrets.extend([access, refresh]);
        pages.push(it.bed.home(&mut alice, "alpha").await.text);
    }
    it.sql("DROP TRIGGER no_row");
    it.connect(&mut alice, "alpha").await;
    let (access, refresh) = it.tool.last();
    secrets.extend([access, refresh]);
    let ends = it.tool.ends().len();
    pages.push(it.disconnect(&mut alice, "alpha").await.text);
    it.ended(ends + 1).await;
    it.has_place("alpha", ALICE).await;
    for got in it.tool.at(it.tool.token_path()) {
        let form: HashMap<String, String> = serde_urlencoded::from_str(&got.body).unwrap();
        secrets.push(form["code_verifier"].clone());
    }
    // A page has the token of its own form, which is one for the session.
    let token = it.bed.home(&mut alice, "alpha").await.form_token();
    for page in &mut pages {
        *page = page.replace(&token, "");
    }
    // A refusal has a line with the path of its request.
    let back = it.at_tool(&mut alice, "alpha").await;
    alice.get(&it.bed.app, &back.url()).await;
    let page = alice.get(&it.bed.app, &back.url()).await;
    assert_eq!(page.status, StatusCode::BAD_REQUEST);
    secrets.extend([back.state, back.code]);
    let records = serde_json::to_string(&it.records("alpha").await).unwrap();
    assert!(!logged.lines("connect.connected").is_empty());
    assert!(!logged
        .lines("/t/{tenant}/connect/callback/{provider}")
        .is_empty());
    assert!(secrets.len() > 15);
    for (n, secret) in secrets.iter().enumerate() {
        assert!(secret.len() > 20, "{n}");
        assert_eq!(logged.lines(secret), Vec::<String>::new(), "{n}");
        assert!(!records.contains(secret.as_str()), "{n}");
        // The session's cookie and form are the user's own; no page shows the first.
        let shown = pages.iter().position(|page| page.contains(secret.as_str()));
        assert_eq!(shown, None, "{n}");
    }
}

#[path = "connect_disconnect_tests.rs"]
mod connect_disconnect_tests;
