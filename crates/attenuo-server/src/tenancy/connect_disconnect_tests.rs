//! A user disconnects a tool (ADR-0046 section 8), through a whole server: the button on the list,
//! the store, the record and the request to the tool. And what the list shows of a connection.

use attenuo_audit::ConnectionChange;

use super::*;
use crate::connect::disconnect::{AtDelete, AT_DELETE};
use crate::connect::flow::HOLD_AFTER_THE_STORE;

const DISCONNECTED: (&str, &str) = ("disconnected", "disconnected_by_user");
const ENDED: &str = "You ended your connection to <strong>tracker</strong>.";
const ASKED: &str = "asks the tool now to end the sign-in there too";
const LISTED: &str = "The sign-in may still be listed at the tool.";
const CHANGED: &str = "a new sign-in is needed, because the settings of the tool changed";

/// What the list shows of the tool: its state and the account there.
fn cells(page: &Page) -> (&str, &str) {
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    let row = page.text.split_once("<tr><td>tracker</td>").unwrap().1;
    let mut cells = row.split("<td>").skip(2);
    let mut next = || cells.next().unwrap().split_once("</td>").unwrap().0;
    (next(), next())
}

async fn until(what: &str, mut is_so: impl AsyncFnMut() -> bool) {
    let began = std::time::Instant::now();
    while !is_so().await {
        assert!(began.elapsed().as_secs() < 20, "{what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

impl Flows {
    /// The button of the list.
    pub(super) async fn disconnect(&self, browser: &mut Browser, tenant: &str) -> Page {
        let form = self.form(browser, tenant).await;
        let path = format!("{}/connect/disconnect/tracker", start(tenant));
        browser
            .send(&self.bed.app, "POST", &path, &FORM, form)
            .await
    }

    async fn form(&self, browser: &mut Browser, tenant: &str) -> String {
        let page = self.bed.home(browser, tenant).await;
        format!("csrf={}", page.form_token())
    }

    /// The same, in a task of its own.
    async fn disconnecting(
        &self,
        browser: &mut Browser,
        tenant: &str,
    ) -> tokio::task::JoinHandle<Page> {
        let form = self.form(browser, tenant).await;
        let path = format!("{}/connect/disconnect/tracker", start(tenant));
        let (app, mut tab) = (self.bed.app.clone(), browser.clone());
        tokio::spawn(async move { tab.send(&app, "POST", &path, &FORM, form).await })
    }

    /// Wait until the tool was asked `n` times to end a login.
    pub(super) async fn ended(&self, n: usize) {
        until("the tool is asked", async || self.tool.ends().len() >= n).await;
        assert_eq!(self.tool.ends().len(), n);
    }

    /// Wait for the place of the user's connection: nobody who came before is at work on it.
    pub(super) async fn has_place(&self, tenant: &str, key: &str) -> crate::user_connection::Place {
        let pages = self.tenant(tenant).await.connect.clone().unwrap();
        let connections = pages.place().connections().clone();
        let who = self.who(key);
        let place = connections.place(&who);
        let place = tokio::time::timeout(Duration::from_secs(20), place).await;
        place.unwrap()
    }

    /// How many disconnects of the user are at work, and how many have the place of the connection
    /// or wait for it.
    async fn at_work(&self, tenant: &str, key: &str) -> (usize, usize) {
        let pages = self.tenant(tenant).await.connect.clone().unwrap();
        pages.place().connections().at_work(&self.who(key))
    }

    /// Wait until no disconnect of the user is at work any more. So the tool has been asked what it is
    /// asked.
    async fn no_disconnect(&self, tenant: &str, key: &str) {
        let has_ended = async || self.at_work(tenant, key).await.0 == 0;
        until("the disconnects end", has_ended).await;
    }

    /// The digest of the arguments of `connect.disconnected`.
    fn arguments(&self, id: &str, asked: Option<bool>, account: Option<&str>) -> String {
        let mut arguments = json!({
            "provider": "tracker", "issuer": self.bed.idps[0].issuer, "user_key": ALICE,
            "connection": id, "tool_is_asked": asked,
        });
        if let Some(account) = account {
            arguments["account"] = json!(account);
        }
        digest("connect.disconnected", arguments)
    }

    /// The last record is that of a disconnect of the connection `id`.
    async fn assert_recorded(&self, id: &str, asked: Option<bool>, account: Option<&str>) {
        let record = self.records("alpha").await.pop().unwrap();
        assert_eq!(record.tool, "connect.disconnected");
        assert_eq!(record.reason, "disconnected_by_user");
        assert_eq!(record.decision, Decision::Allow);
        assert_eq!(record.originating_subject, ALICE);
        assert_eq!(
            record.arguments_digest,
            self.arguments(id, asked, account),
            "{asked:?} {account:?}"
        );
    }

    /// No connection can be deleted, until [`Self::sql`] drops `stays`.
    fn no_delete(&self) {
        self.sql(
            "CREATE TRIGGER stays BEFORE DELETE ON user_connections \
             BEGIN SELECT RAISE(ABORT, 'full'); END",
        );
    }

    /// What is stored of the login does not open any more.
    fn spoil(&self) {
        self.sql(
            "UPDATE user_connections SET version = version + 1, \
             credential = '{\"ct\":\"AAAA' || substr(credential, 12)",
        );
    }

    /// The tool refused the login.
    async fn mark(&self, tenant: &str) {
        let at = self.rows(tenant, ALICE).await.remove(0).at;
        let store = self.bed.state.unscoped_leases();
        let tenant = attenuo_core::TenantId::parse(tenant).unwrap();
        let marked = store.mark_connection_sign_in_needed(&tenant, &at, self.bed.state.now());
        assert!(matches!(marked, Ok(ConnectionChange::Done(_))));
    }

    /// The row `id` says that the user signed in at `at`.
    fn signed_in_at(&self, id: &str, at: &str) {
        self.sql(&format!(
            "DROP TRIGGER user_connections_update; \
             UPDATE user_connections SET created_at = '{at}' WHERE id = '{id}'"
        ));
    }

    /// The user signs in twice, and both rows are there. Their ids, the older one first. The clock
    /// says that the older one is the newer one with `clock_is_back`.
    async fn two_rows(&self, browser: &mut Browser, clock_is_back: bool) -> [String; 2] {
        self.connect(browser, "alpha").await;
        let (older, _) = self.row("alpha", ALICE).await;
        if clock_is_back {
            self.signed_in_at(&older, "2099-01-01T00:00:00Z");
        }
        self.sql("CREATE TABLE kept AS SELECT * FROM user_connections");
        // The next row is under another index key.
        let month = Duration::from_secs(31 * 24 * 3600);
        self.bed.deployment.clock.advance(month);
        self.connect(browser, "alpha").await;
        let (newer, _) = self.row("alpha", ALICE).await;
        self.sql("INSERT INTO user_connections SELECT * FROM kept; DROP TABLE kept");
        assert_eq!(self.rows_there(), 2);
        // The list of a user names the newest one only.
        assert_eq!(self.row("alpha", ALICE).await.0, newer);
        [older, newer]
    }

    /// The user signs in once more, and the row of that comes back in the moment in which the row that
    /// is there now is deleted. Its id.
    async fn a_newer_row_comes(&self, browser: &mut Browser) -> String {
        let (first, _) = self.row("alpha", ALICE).await;
        self.sql("CREATE TABLE first AS SELECT * FROM user_connections");
        self.connect(browser, "alpha").await;
        let (newer, _) = self.row("alpha", ALICE).await;
        self.sql(&format!(
            "CREATE TABLE newer AS SELECT * FROM user_connections; DELETE FROM user_connections; \
             INSERT INTO user_connections SELECT * FROM first; \
             CREATE TRIGGER comes AFTER DELETE ON user_connections WHEN OLD.id = '{first}' \
             BEGIN INSERT INTO user_connections SELECT * FROM newer; END"
        ));
        newer
    }

    /// The store did not say whether a disconnect took the user's connection, and it had not. The
    /// disconnect is tried again, and none of its tries deletes the connection until
    /// [`back_before_the_disconnect`](Self::back_before_the_disconnect) has ended.
    async fn disconnect_is_not_known(&self, browser: &mut Browser) {
        self.no_delete();
        AT_DELETE.set(Some(AtDelete::AnswerIsLostAndRowStays));
        let page = self.disconnect(browser, "alpha").await;
        assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// The browser comes back from the tool, and the sign-in replaces the connection before the
    /// disconnect of [`disconnect_is_not_known`](Self::disconnect_is_not_known) deletes it, however
    /// long each of them takes. `sql` runs before it, and no connection is kept from going any more.
    async fn back_before_the_disconnect(&self, browser: &Browser, back: &Back, sql: &str) -> Page {
        // None of its tries is at the store when the trigger goes.
        let turn = self.turn(ALICE).await;
        AT_DELETE.set(Some(AtDelete::AnswerIsLostAndRowStays));
        self.sql(&format!("DROP TRIGGER stays; {sql}"));
        drop(turn);
        let callback = self.coming_back(browser, back);
        while !callback.is_finished() {
            // For a try that took the one before. They are half a second apart or more.
            AT_DELETE.set(Some(AtDelete::AnswerIsLostAndRowStays));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        AT_DELETE.set(None);
        callback.await.unwrap()
    }

    fn next_second(&self) {
        self.bed.clock.advance(Duration::from_secs(1));
    }
}

// --- the whole way ----------------------------------------------------------------------------

/// The button ends the connection at each kind of tool in each tenant: the row and the access token
/// go, the record names the connection and the account, and the tool is asked once. The list shows
/// the state and the account before it, and that the tool is not connected after it. The connection
/// of another user, and that of the same one in the other tenants, stays.
#[tokio::test]
async fn a_user_disconnects_a_tool() {
    for kind in KINDS {
        let it = Flows::of(kind, "").await;
        let mut bob = it.signed_in("alpha", BOB).await;
        it.connect(&mut bob, "alpha").await;
        let mut beta = it.signed_in("beta", ALICE).await;
        it.connect(&mut beta, "beta").await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        assert_eq!(
            cells(&it.bed.home(&mut alice, "alpha").await),
            ("not connected", "")
        );
        it.connect(&mut alice, "alpha").await;
        let account = (kind == "slack").then_some("Alice's workspace");
        let shown = match kind {
            "slack" => "Alice&#39;s workspace",
            _ => "not named by the tool",
        };
        let page = it.bed.home(&mut alice, "alpha").await;
        assert_eq!(cells(&page), ("connected", shown));
        assert!(page
            .text
            .contains("/t/alpha/connect/to/tracker\">Sign in again"));
        let (id, _) = it.row("alpha", ALICE).await;

        let page = it.disconnect(&mut alice, "alpha").await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text);
        assert!(page.text.contains(ENDED), "{}", page.text);
        assert!(page.text.contains(ASKED), "{}", page.text);
        assert!(page.text.contains(it.tool.host()), "{}", page.text);
        assert!(it.rows("alpha", ALICE).await.is_empty());
        assert!(it.opened("alpha", ALICE).await.is_none());
        it.ended(1).await;
        it.tool.assert_ended_once();
        it.assert_recorded(&id, Some(true), account).await;
        drop(it.has_place("alpha", ALICE).await);
        until("the entry goes", async || {
            !it.is_closed("alpha", ALICE).await
        })
        .await;
        assert_eq!(
            cells(&it.bed.home(&mut alice, "alpha").await),
            ("not connected", "")
        );

        // Nothing is there any more.
        let records = it.records("alpha").await.len();
        let page = it.disconnect(&mut alice, "alpha").await;
        assert_eq!(page.status, StatusCode::OK);
        assert!(
            page.text.contains("You have no connection to"),
            "{}",
            page.text
        );
        assert_eq!(it.records("alpha").await.len(), records);
        drop(it.has_place("alpha", ALICE).await);
        assert_eq!(it.tool.ends().len(), 1);

        for (tenant, key) in [("alpha", BOB), ("beta", ALICE)] {
            assert_eq!(it.rows(tenant, key).await.len(), 1, "{tenant}");
            assert!(it.opened(tenant, key).await.is_some(), "{tenant}");
        }
        it.connect(&mut alice, "alpha").await;
        assert!(it.opened("alpha", ALICE).await.is_some());
    }
}

/// The default tenant has the button at its own address.
#[tokio::test]
async fn a_user_of_the_default_tenant_disconnects_a_tool() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("default", ALICE).await;
    it.connect(&mut alice, "default").await;
    let page = it.bed.home(&mut alice, "default").await;
    assert!(page.text.contains("action=\"/connect/disconnect/tracker\""));
    let page = it.disconnect(&mut alice, "default").await;
    assert!(page.text.contains(ENDED), "{}", page.text);
    assert!(it.rows("default", ALICE).await.is_empty());
    it.ended(1).await;
}

/// A form of another page, of nobody who is signed in, or for a tool that is not there ends nothing.
#[tokio::test]
async fn a_disconnect_begins_with_the_button_of_the_list_only() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let opened = it.opened("alpha", ALICE).await;
    let form = it.form(&mut alice, "alpha").await;
    let path = "/t/alpha/connect/disconnect/tracker";
    let own = "was not sent from a page";
    let app = &it.bed.app;

    let foreign = [("origin", "https://elsewhere.example"), FORM[1], FORM[2]];
    let page = alice.send(app, "POST", path, &foreign, form.clone()).await;
    assert_refused(&page, StatusCode::FORBIDDEN, own);
    let page = alice
        .send(app, "POST", path, &FORM[2..], form.clone())
        .await;
    assert_refused(&page, StatusCode::FORBIDDEN, own);
    for wrong in ["", "csrf=", &format!("{form}x"), "settings=x"] {
        let page = alice.send(app, "POST", path, &FORM, wrong.into()).await;
        assert_refused(&page, StatusCode::FORBIDDEN, own);
    }
    let mut nobody = Browser::default();
    let page = nobody.send(app, "POST", path, &FORM, form.clone()).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN, "{}", page.text);
    // The token of another user's session is not that of this one.
    let mut bob = it.signed_in("alpha", BOB).await;
    let page = bob.send(app, "POST", path, &FORM, form.clone()).await;
    assert_refused(&page, StatusCode::FORBIDDEN, own);
    let other = "/t/alpha/connect/disconnect/other";
    let page = alice.send(app, "POST", other, &FORM, form.clone()).await;
    assert_eq!(page.status, StatusCode::NOT_FOUND, "{}", page.text);
    let page = alice.get(app, path).await;
    assert_eq!(page.status, StatusCode::METHOD_NOT_ALLOWED);

    assert_eq!(it.opened("alpha", ALICE).await, opened);
    assert_eq!(it.events("alpha").await, events(&[CONNECTED]));
    assert!(it.tool.ends().is_empty());
}

// --- the tool ---------------------------------------------------------------------------------

/// GitHub and Slack end an access token. Without one, or with one that has ended, the connection is
/// refreshed once and the token that this gives is ended.
#[tokio::test]
async fn a_login_without_an_access_token_is_refreshed_to_end_it() {
    for kind in ["github", "slack"] {
        for ended in [false, true] {
            let it = Flows::of(kind, "").await;
            let mut alice = it.signed_in("alpha", ALICE).await;
            if ended {
                // Such a short one is used for half of its time.
                it.tool.set(|k| k.changed = json!({"expires_in": 2}));
            }
            it.connect(&mut alice, "alpha").await;
            let (first, _) = it.tool.last();
            if ended {
                tokio::time::sleep(Duration::from_millis(1200)).await;
            } else {
                let pages = it.tenant("alpha").await.connect.clone().unwrap();
                let connections = pages.place().connections();
                let closing = connections.close(&it.who(ALICE));
                connections.drop_closed(&it.who(ALICE), closing.number);
            }
            let page = it.disconnect(&mut alice, "alpha").await;
            assert!(page.text.contains(ASKED), "{}", page.text);
            it.ended(1).await;
            assert_eq!(it.tool.codes(), 2, "a code and a refresh");
            assert_ne!(it.tool.last().0, first);
            it.tool.assert_ended_once();
        }
    }
}

/// What the tool answers is in the log. The token may be used up when no answer came to the
/// refresh, and nobody asks a second time.
#[tokio::test]
async fn the_log_says_what_the_tool_answered() {
    let refused = json!({"error": "bad_refresh_token"});
    for (refresh, end, outcome, ends) in [
        (None, None, "access_token_ended", 1),
        (None, Some(500), "refreshed_and_not_ended", 1),
        (Some((200, refused)), None, "refused_by_tool", 0),
        (Some((500, json!({}))), None, "not_known", 0),
    ] {
        let it = Flows::of("github", "").await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        it.connect(&mut alice, "alpha").await;
        let pages = it.tenant("alpha").await.connect.clone().unwrap();
        let connections = pages.place().connections();
        let closing = connections.close(&it.who(ALICE));
        connections.drop_closed(&it.who(ALICE), closing.number);
        it.tool.set(|k| {
            k.answers.extend(refresh);
            k.end = end;
        });
        let logged = Logged::default();
        let _log = tracing::subscriber::set_default(logged.subscriber());
        it.disconnect(&mut alice, "alpha").await;
        drop(it.has_place("alpha", ALICE).await);
        let lines = logged.lines("a tool was asked to end the login");
        assert_eq!(lines.len(), 1, "{outcome}");
        assert!(
            lines[0].contains(&format!("outcome=\"{outcome}\"")),
            "{lines:?}"
        );
        assert_eq!(
            (it.tool.codes(), it.tool.ends().len()),
            (2, ends),
            "{outcome}"
        );
    }
}

/// The file has another `revoke_url` than at the sign-in: the list says that a new sign-in is
/// needed, and the disconnect deletes the row and sends nothing to either address.
#[tokio::test]
async fn a_login_of_older_settings_is_not_sent_to_the_new_ones() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    it.bed
        .f
        .edit_tenant("alpha", |t| t.replace("/revoke\"", "/other\""));
    it.bed.reload().await;
    let page = it.bed.home(&mut alice, "alpha").await;
    assert_eq!(cells(&page), (CHANGED, "not named by the tool"));
    let page = it.disconnect(&mut alice, "alpha").await;
    assert!(page.text.contains(ENDED), "{}", page.text);
    assert!(page.text.contains(LISTED), "{}", page.text);
    assert!(!page.text.contains(ASKED), "{}", page.text);
    drop(it.has_place("alpha", ALICE).await);
    assert!(it.rows("alpha", ALICE).await.is_empty());
    assert!(it.tool.ends().is_empty() && it.tool.at("/other").is_empty());
    it.assert_recorded(&id, Some(false), None).await;
}

/// The settings change after the row went and before the tool is asked.
#[tokio::test]
async fn the_settings_are_compared_right_before_the_tool_is_asked() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let place = it.has_place("alpha", ALICE).await;
    let disconnecting = it.disconnecting(&mut alice, "alpha").await;
    let page = disconnecting.await.unwrap();
    assert!(page.text.contains(LISTED), "{}", page.text);
    it.bed
        .f
        .edit_tenant("alpha", |t| t.replace("/revoke\"", "/other\""));
    it.bed.reload().await;
    drop(place);
    drop(it.has_place("alpha", ALICE).await);
    assert!(it.tool.ends().is_empty() && it.tool.at("/other").is_empty());
}

/// An entry without `revoke_url`: the row goes, and the page says where the user can end the login.
#[tokio::test]
async fn a_tool_without_a_revoke_url_is_not_asked() {
    let it = Flows::new().await;
    let base = &it.tool.base;
    let line = format!("revoke_url = \"{base}/revoke\"\n");
    it.bed.f.edit_tenant("alpha", |t| t.replace(&line, ""));
    it.bed.reload().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    let page = it.disconnect(&mut alice, "alpha").await;
    assert!(page.text.contains(LISTED), "{}", page.text);
    assert!(!page.text.contains(ASKED), "{}", page.text);
    assert!(page.text.contains(it.tool.host()), "{}", page.text);
    it.assert_recorded(&id, Some(false), None).await;
}

/// The tool is still asked to end the old login: a new sign-in waits, so that the tool does not end
/// the new login with the old one.
#[tokio::test]
async fn a_new_sign_in_waits_until_the_tool_ended_the_login() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let back = it.at_tool(&mut alice, "alpha").await;
    let hold = Arc::new(Semaphore::new(0));
    it.tool.set(|k| k.hold_end = Some(hold.clone()));
    let page = it.disconnect(&mut alice, "alpha").await;
    assert!(
        page.text.contains(ASKED),
        "the answer does not wait for the tool"
    );
    let (app, url, mut tab) = (it.bed.app.clone(), it.url(&back), alice.clone());
    let callback = tokio::spawn(async move { tab.get(&app, &url).await });
    it.ended(1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(it.tool.codes(), 1);
    assert!(!callback.is_finished());
    hold.add_permits(1);
    callback.await.unwrap().to();
    assert_eq!(it.tool.codes(), 2);
    let (id, _) = it.row("alpha", ALICE).await;
    assert_eq!(it.opened("alpha", ALICE).await.unwrap().0, id);
    it.ended(1).await;
}

// --- the place --------------------------------------------------------------------------------

/// Something else has the place, as a refresh does. For 12 seconds the disconnect waits, and no
/// call gets the token meanwhile. Then the row goes and the answer comes, and the tool is asked
/// once the place is free.
#[tokio::test]
async fn a_disconnect_waits_twelve_seconds_for_the_place() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    let place = it.has_place("alpha", ALICE).await;
    let disconnecting = it.disconnecting(&mut alice, "alpha").await;
    // From here on nothing is on its way over the network.
    tokio::time::pause();
    let began = tokio::time::Instant::now();
    tokio::time::sleep(Duration::from_secs(11)).await;
    assert!(!disconnecting.is_finished());
    assert!(it.is_closed("alpha", ALICE).await);
    assert!(it.opened("alpha", ALICE).await.is_none());
    assert_eq!(it.rows("alpha", ALICE).await.len(), 1);
    let page = disconnecting.await.unwrap();
    assert!((12..20).contains(&began.elapsed().as_secs()));
    assert!(page.text.contains(ENDED), "{}", page.text);
    assert!(page.text.contains(LISTED), "{}", page.text);
    assert!(it.rows("alpha", ALICE).await.is_empty());
    it.assert_recorded(&id, None, None).await;
    assert!(it.is_closed("alpha", ALICE).await);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(it.tool.ends().is_empty());
    tokio::time::resume();
    drop(place);
    it.ended(1).await;
    it.tool.assert_ended_once();
    drop(it.has_place("alpha", ALICE).await);
    until("the entry goes", async || {
        !it.is_closed("alpha", ALICE).await
    })
    .await;
}

/// A sign-in had its turn before the disconnect, and ends after the answer: its row stays, the
/// calls use it, and the tool is asked nothing. When it cannot be known whether there is one, it is
/// not asked either.
#[tokio::test]
async fn a_newer_sign_in_stays_and_the_tool_is_asked_nothing() {
    for keys in [true, false] {
        let it = Flows::new().await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        it.connect(&mut alice, "alpha").await;
        it.next_second();
        let place = it.has_place("alpha", ALICE).await;
        let back = it.at_tool(&mut alice, "alpha").await;
        let (app, url, mut tab) = (it.bed.app.clone(), it.url(&back), alice.clone());
        let callback = keys.then(|| tokio::spawn(async move { tab.get(&app, &url).await }));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let disconnecting = it.disconnecting(&mut alice, "alpha").await;
        tokio::time::pause();
        let page = disconnecting.await.unwrap();
        tokio::time::resume();
        assert!(page.text.contains(LISTED), "{}", page.text);
        assert!(it.rows("alpha", ALICE).await.is_empty());
        let mut want = vec![CONNECTED, DISCONNECTED];
        if let Some(callback) = callback {
            drop(place);
            callback.await.unwrap().to();
            drop(it.has_place("alpha", ALICE).await);
            let (id, _) = it.row("alpha", ALICE).await;
            assert_eq!(it.opened("alpha", ALICE).await.unwrap().0, id);
            assert!(!it.is_closed("alpha", ALICE).await);
            want.push(CONNECTED);
        } else {
            it.bed.deployment.lose_the_keys(WrapErrorKind::Unavailable);
            drop(place);
            drop(it.has_place("alpha", ALICE).await);
        }
        assert!(it.tool.ends().is_empty());
        assert_eq!(it.events("alpha").await, events(&want));
    }
}

/// A sign-in was ahead of the disconnect and has opened the entry when the disconnect has its turn.
/// The button ends that connection too: the entry is closed again, and its access token is the one
/// that the tool ends.
#[tokio::test]
async fn a_sign_in_that_was_ahead_is_ended_too() {
    let it = Flows::of("github", "").await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let place = it.has_place("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    let (app, url, mut tab) = (it.bed.app.clone(), it.url(&back), alice.clone());
    let callback = tokio::spawn(async move { tab.get(&app, &url).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let disconnecting = it.disconnecting(&mut alice, "alpha").await;
    until("it began", async || it.is_closed("alpha", ALICE).await).await;
    drop(place);
    callback.await.unwrap().to();
    let page = disconnecting.await.unwrap();
    assert!(page.text.contains(ASKED), "{}", page.text);
    assert!(it.rows("alpha", ALICE).await.is_empty());
    assert!(it.opened("alpha", ALICE).await.is_none());
    it.ended(1).await;
    it.tool.assert_ended_once();
    assert_eq!(it.tool.codes(), 1, "no refresh");
    let want = events(&[CONNECTED, DISCONNECTED]);
    assert_eq!(it.events("alpha").await, want);
}

/// A callback that was ahead does not store its login. Meanwhile the disconnect waits, and the entry
/// stays closed for it, also while the tool is asked to end the new login.
#[tokio::test]
async fn a_callback_that_fails_does_not_open_the_entry() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let back = it.at_tool(&mut alice, "alpha").await;
    let (codes, ends) = (Arc::new(Semaphore::new(0)), Arc::new(Semaphore::new(0)));
    it.tool.set(|k| {
        k.hold = Some(codes.clone());
        k.hold_end = Some(ends.clone());
    });
    it.no_row();
    let callback = it.coming_back(&alice, &back);
    it.sent(2).await;
    let disconnecting = it.disconnecting(&mut alice, "alpha").await;
    until("it began", async || it.is_closed("alpha", ALICE).await).await;
    codes.add_permits(1);
    it.ended(1).await;
    assert!(!disconnecting.is_finished());
    assert_eq!(it.rows("alpha", ALICE).await.len(), 1);
    assert!(it.is_closed("alpha", ALICE).await);
    ends.add_permits(2);
    let page = callback.await.unwrap();
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    let page = disconnecting.await.unwrap();
    assert!(page.text.contains(ENDED), "{}", page.text);
    it.ended(2).await;
}

/// The row of a sign-in is stored, and a disconnect that waited for 12 seconds deletes it before the
/// sign-in opens the entry. The disconnect closes the entry once it has its turn, and the access
/// token that the entry had is the one that the tool ends.
#[tokio::test]
async fn an_entry_that_opens_after_its_row_has_gone_is_closed() {
    let it = Flows::of("github", "").await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    let hold = Arc::new(Semaphore::new(0));
    HOLD_AFTER_THE_STORE.set(Some(hold.clone()));
    let callback = it.coming_back(&alice, &back);
    until("the row is there", async || it.rows_there() == 1).await;
    let (id, _) = it.row("alpha", ALICE).await;
    let disconnecting = it.disconnecting(&mut alice, "alpha").await;
    tokio::time::pause();
    let page = disconnecting.await.unwrap();
    tokio::time::resume();
    assert!(page.text.contains(ENDED), "{}", page.text);
    assert_eq!(it.rows_there(), 0);
    it.assert_recorded(&id, None, None).await;
    hold.add_permits(1);
    callback.await.unwrap().to();
    it.ended(1).await;
    it.tool.assert_ended_once();
    assert_eq!(it.tool.codes(), 1, "no refresh");
    drop(it.has_place("alpha", ALICE).await);
    until("the entry goes", async || {
        !it.is_closed("alpha", ALICE).await
    })
    .await;
    assert!(it.opened("alpha", ALICE).await.is_none());
}

/// A sign-in opens its entry while a disconnect waits for its turn. The disconnect closes the entry
/// before it deletes the row: while that delete is under way no call has the token.
#[tokio::test]
async fn an_entry_that_opens_before_the_delete_is_closed_when_it_begins() {
    let it = Flows::of("github", "").await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    let hold = Arc::new(Semaphore::new(0));
    HOLD_AFTER_THE_STORE.set(Some(hold.clone()));
    let callback = it.coming_back(&alice, &back);
    until("the row is there", async || it.rows_there() == 1).await;
    let disconnecting = it.disconnecting(&mut alice, "alpha").await;
    until("the disconnect waits", async || {
        it.at_work("alpha", ALICE).await == (1, 2)
    })
    .await;
    AT_DELETE.set(Some(AtDelete::AnswerIsSlow));
    hold.add_permits(1);
    callback.await.unwrap().to();
    until("the row goes", async || it.rows_there() == 0).await;
    assert!(!disconnecting.is_finished(), "its delete is under way");
    assert!(it.opened("alpha", ALICE).await.is_none());
    assert!(it.is_closed("alpha", ALICE).await);
    let page = disconnecting.await.unwrap();
    assert!(page.text.contains(ENDED), "{}", page.text);
    it.ended(1).await;
    it.tool.assert_ended_once();
}

/// Four disconnects of one user and tool wait for the place. A fifth has its answer at once and
/// changes nothing, and other users are served. Once the four have ended, the button works again.
#[tokio::test]
async fn a_fifth_disconnect_is_answered_at_once() {
    let it = Flows::new().await;
    let mut bob = it.signed_in("alpha", BOB).await;
    it.connect(&mut bob, "alpha").await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let place = it.has_place("alpha", ALICE).await;
    let mut waiting = Vec::new();
    for _ in 0..4 {
        waiting.push(it.disconnecting(&mut alice, "alpha").await);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let began = std::time::Instant::now();
    let page = it.disconnect(&mut alice, "alpha").await;
    assert!(began.elapsed().as_secs() < 8, "it does not wait");
    let what = "ending your connection to this tool already";
    assert_refused(&page, StatusCode::SERVICE_UNAVAILABLE, what);
    assert_eq!(page.headers[header::RETRY_AFTER], "5");
    assert!(waiting.iter().all(|one| !one.is_finished()));
    assert!(it.is_closed("alpha", ALICE).await);
    let page = it.disconnect(&mut bob, "alpha").await;
    assert!(page.text.contains(ENDED), "{}", page.text);
    drop(place);
    for one in waiting {
        assert_eq!(one.await.unwrap().status, StatusCode::OK);
    }
    drop(it.has_place("alpha", ALICE).await);
    until("the entry goes", async || {
        !it.is_closed("alpha", ALICE).await
    })
    .await;
    let page = it.disconnect(&mut alice, "alpha").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    let all = it.events("alpha").await;
    assert_eq!(
        all.iter().filter(|e| e.0.ends_with("disconnected")).count(),
        2
    );
}

/// The tenant is disabled and served again while a disconnect waits. A call has opened the entry
/// that counts now, which the disconnect cannot close: it deletes nothing, and the page does not
/// say that no agent can use the connection.
#[tokio::test]
async fn a_disconnect_ends_with_the_state_it_began_in() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    let _place = it.has_place("alpha", ALICE).await;
    let disconnecting = it.disconnecting(&mut alice, "alpha").await;
    until("it began", async || it.is_closed("alpha", ALICE).await).await;
    let f = &it.bed.f;
    f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
    it.bed.reload().await;
    f.edit_tenant("alpha", |t| t.replacen("enabled = false\n", "", 1));
    it.bed.reload().await;
    assert!(!it.is_closed("alpha", ALICE).await);
    tokio::time::pause();
    let page = disconnecting.await.unwrap();
    tokio::time::resume();
    let what = "cannot be read or changed now";
    assert_refused(&page, StatusCode::SERVICE_UNAVAILABLE, what);
    assert_eq!(it.row("alpha", ALICE).await.0, id);
    assert_eq!(it.events("alpha").await, events(&[CONNECTED]));
    assert!(it.tool.ends().is_empty());
}

/// The tenant is not served any more right after the row has gone. The record is written, and the
/// page does not say that no agent can use the connection.
#[tokio::test]
async fn the_page_says_ended_only_while_the_tenant_is_served() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    AT_DELETE.set(Some(AtDelete::TenantGoes));
    let page = it.disconnect(&mut alice, "alpha").await;
    let what = "cannot be read or changed now";
    assert_refused(&page, StatusCode::SERVICE_UNAVAILABLE, what);
    assert_eq!(it.rows_there(), 0);
    let want = events(&[CONNECTED, DISCONNECTED]);
    assert_eq!(it.events("alpha").await, want);
    assert!(it.tool.ends().is_empty());
}

/// The same with an older row beside it: the tenant is looked at before each delete, so the older one
/// stays.
#[tokio::test]
async fn the_older_row_stays_when_the_tenant_goes_after_the_first() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let [older, newer] = it.two_rows(&mut alice, false).await;
    let before = it.records("alpha").await.len();
    AT_DELETE.set(Some(AtDelete::TenantGoes));
    let page = it.disconnect(&mut alice, "alpha").await;
    let what = "cannot be read or changed now";
    assert_refused(&page, StatusCode::SERVICE_UNAVAILABLE, what);
    assert_eq!(it.row("alpha", ALICE).await.0, older);
    assert_eq!(it.records("alpha").await.len(), before + 1);
    it.assert_recorded(&newer, Some(false), None).await;
}

/// The node loses the lead while a disconnect waits, or after its row has gone: the page does not
/// say that no agent can use the connection when it is still stored, and the tool is asked nothing.
#[tokio::test]
async fn a_disconnect_without_the_lead_asks_nothing() {
    for is_deleted in [true, false] {
        let mut it = Flows::new().await;
        it.restart_as_leader();
        let mut alice = it.signed_in("alpha", ALICE).await;
        it.connect(&mut alice, "alpha").await;
        let place = it.has_place("alpha", ALICE).await;
        let disconnecting = it.disconnecting(&mut alice, "alpha").await;
        until("it began", async || it.is_closed("alpha", ALICE).await).await;
        if !is_deleted {
            it.no_delete();
            lead_goes(&it.bed.state);
        }
        tokio::time::pause();
        let page = disconnecting.await.unwrap();
        tokio::time::resume();
        if is_deleted {
            assert!(page.text.contains(ENDED), "{}", page.text);
            lead_goes(&it.bed.state);
        } else {
            assert!(page.text.contains("not_leader"), "{}", page.text);
        }
        assert_eq!(it.rows_there(), i64::from(!is_deleted));
        drop(place);
        tokio::time::sleep(Duration::from_millis(1000)).await;
        assert!(it.tool.ends().is_empty());
    }
}

/// The lead goes when the row has just gone, while the disconnect has the place.
#[tokio::test]
async fn a_disconnect_that_loses_the_lead_after_the_delete_asks_nothing() {
    let mut it = Flows::new().await;
    it.restart_as_leader();
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let pages = it.tenant("alpha").await.connect.clone().unwrap();
    AT_DELETE.set(Some(AtDelete::LeadGoes(lead_goes)));
    let page = it.disconnecting(&mut alice, "alpha").await.await.unwrap();
    assert!(page.text.contains("not_leader"), "{}", page.text);
    drop(pages.place().connections().place(&it.who(ALICE)).await);
    assert_eq!(it.rows_there(), 0);
    assert!(it.tool.ends().is_empty());
}

/// As many logins are being ended at the tool as it may have at once. A disconnect waits ten seconds
/// for a place there. Without one the tool is not asked, and the log says so.
#[tokio::test]
async fn a_disconnect_without_a_place_at_the_tool_asks_nothing() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    let pages = it.tenant("alpha").await.connect.clone().unwrap();
    let connections = pages.place().connections();
    let mut held = Vec::new();
    for _ in 0..16 {
        held.push(connections.place_to_end(&it.who(BOB)).await.unwrap());
    }
    let logged = Logged::default();
    let _log = tracing::subscriber::set_default(logged.subscriber());
    let page = it.disconnect(&mut alice, "alpha").await;
    assert!(page.text.contains(ENDED), "{}", page.text);
    let lines = || logged.lines("the tool is not asked to end the login");
    assert!(lines().is_empty());
    tokio::time::pause();
    tokio::time::sleep(Duration::from_secs(11)).await;
    tokio::time::resume();
    drop(it.has_place("alpha", ALICE).await);
    assert!(it.tool.ends().is_empty());
    assert_eq!(lines().len(), 1);
    let why = "too many logins are being ended at the tool";
    for has in [why, &format!("connection={id}")] {
        assert!(lines()[0].contains(has), "{has}: {:?}", lines());
    }
}

/// The browser goes away while the disconnect waits: it goes to its end.
#[tokio::test]
async fn a_disconnect_goes_on_without_its_browser() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let place = it.has_place("alpha", ALICE).await;
    let disconnecting = it.disconnecting(&mut alice, "alpha").await;
    until("it began", async || it.is_closed("alpha", ALICE).await).await;
    disconnecting.abort();
    assert!(disconnecting.await.is_err());
    drop(place);
    it.ended(1).await;
    assert!(it.rows("alpha", ALICE).await.is_empty());
    assert_eq!(it.events("alpha").await, events(&[CONNECTED, DISCONNECTED]));
}

/// The work holds the place of its request until the tool has answered, also while it waits for its
/// turn after the page.
#[tokio::test]
async fn a_disconnect_keeps_the_place_of_its_request_to_the_end() {
    for waits in [false, true] {
        let it = Flows::new().await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        it.connect(&mut alice, "alpha").await;
        let hold = Arc::new(Semaphore::new(0));
        it.tool.set(|k| k.hold_end = Some(hold.clone()));
        let turn = match waits {
            true => Some(it.has_place("alpha", ALICE).await),
            false => None,
        };
        let of_the_request = Arc::new(());
        let request = it.disconnect(&mut alice, "alpha");
        let page = crate::place::holding(Arc::clone(&of_the_request), request).await;
        assert!(page.text.contains(ENDED), "{}", page.text);
        let holders = || Arc::strong_count(&of_the_request) - 1;
        assert_eq!(holders(), 1, "{waits}: after the answer");
        drop(turn);
        it.ended(1).await;
        assert_eq!(holders(), 1, "{waits}: the tool is asked");
        hold.add_permits(1);
        until("the place comes back", async || holders() == 0).await;
    }
}

/// Nothing was there to delete, or the list cannot be read: the work ends with the page, although another request still has the
/// place of the connection. So it keeps no place of its request, and is not one of the user's four.
#[tokio::test]
async fn a_disconnect_that_deleted_nothing_does_not_wait_for_its_turn() {
    for keys in [true, false] {
        let it = Flows::new().await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        if !keys {
            it.connect(&mut alice, "alpha").await;
        }
        let place = it.has_place("alpha", ALICE).await;
        let form = it.form(&mut alice, "alpha").await;
        if !keys {
            it.bed.deployment.lose_the_keys(WrapErrorKind::Unavailable);
        }
        let of_the_request = Arc::new(());
        let (app, held) = (it.bed.app.clone(), Arc::clone(&of_the_request));
        let disconnecting = tokio::spawn(async move {
            let path = "/t/alpha/connect/disconnect/tracker";
            let request = alice.send(&app, "POST", path, &FORM, form);
            crate::place::holding(held, request).await
        });
        tokio::time::pause();
        let page = disconnecting.await.unwrap();
        tokio::time::resume();
        match keys {
            true => assert!(page.text.contains("You have no connection to")),
            false => assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE),
        }
        it.no_disconnect("alpha", ALICE).await;
        let holders = || Arc::strong_count(&of_the_request) - 1;
        until("the place comes back", async || holders() == 0).await;
        assert!(!it.is_closed("alpha", ALICE).await, "{keys}");
        assert_eq!(it.at_work("alpha", ALICE).await, (0, 1), "{keys}");
        drop(place);
    }
}

// --- the store --------------------------------------------------------------------------------

/// The delete fails: the page says so, no call uses the connection, and the row goes when the store
/// is back, with one record. A second press of the button in between does not make another.
#[tokio::test]
async fn a_delete_that_fails_is_tried_again() {
    for again in [false, true] {
        let it = Flows::new().await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        it.connect(&mut alice, "alpha").await;
        let (id, _) = it.row("alpha", ALICE).await;
        it.no_delete();
        for _ in 0..=usize::from(again) {
            let page = it.disconnect(&mut alice, "alpha").await;
            assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
            assert!(
                page.text.contains("it may still be stored"),
                "{}",
                page.text
            );
            assert!(page.text.contains(LISTED), "{}", page.text);
            assert!(!page.text.contains(ENDED), "{}", page.text);
        }
        // The place is free for a new sign-in, and the entry stays closed over several tries.
        drop(it.has_place("alpha", ALICE).await);
        tokio::time::sleep(Duration::from_millis(1800)).await;
        assert!(it.is_closed("alpha", ALICE).await);
        assert_eq!(it.row("alpha", ALICE).await.0, id);
        assert_eq!(it.events("alpha").await, events(&[CONNECTED]));
        assert!(it.tool.ends().is_empty());

        it.sql("DROP TRIGGER stays");
        it.ended(1).await;
        it.tool.assert_ended_once();
        assert!(it.rows("alpha", ALICE).await.is_empty());
        assert_eq!(it.events("alpha").await, events(&[CONNECTED, DISCONNECTED]));
        it.assert_recorded(&id, None, None).await;
        drop(it.has_place("alpha", ALICE).await);
        until("the entry goes", async || {
            !it.is_closed("alpha", ALICE).await
        })
        .await;
        it.ended(1).await;
    }
}

/// A delete that is tried again holds no place of a request: not between the tries, and not while
/// the tool is asked after them.
#[tokio::test]
async fn a_delete_that_is_tried_again_holds_no_place_of_a_request() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let hold = Arc::new(Semaphore::new(0));
    it.tool.set(|k| k.hold_end = Some(hold.clone()));
    it.no_delete();
    let of_the_request = Arc::new(());
    let request = it.disconnect(&mut alice, "alpha");
    let page = crate::place::holding(Arc::clone(&of_the_request), request).await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    let holders = || Arc::strong_count(&of_the_request) - 1;
    until("the place comes back", async || holders() == 0).await;
    assert!(it.is_closed("alpha", ALICE).await, "it goes on");
    it.sql("DROP TRIGGER stays");
    it.ended(1).await;
    assert_eq!(holders(), 0, "the tool is asked");
    hold.add_permits(1);
    until("the entry goes", async || {
        !it.is_closed("alpha", ALICE).await
    })
    .await;
}

/// The delete is tried again when the user presses the button once more, and this time the keys are
/// gone. That second one drops what it closed, and the entry stays closed for the first one.
#[tokio::test]
async fn the_entry_stays_closed_for_the_one_who_still_deletes() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    it.no_delete();
    it.disconnect(&mut alice, "alpha").await;
    let form = it.form(&mut alice, "alpha").await;
    it.bed.deployment.lose_the_keys(WrapErrorKind::Unavailable);
    let path = "/t/alpha/connect/disconnect/tracker";
    let page = alice.send(&it.bed.app, "POST", path, &FORM, form).await;
    let what = "cannot be read or changed now";
    assert_refused(&page, StatusCode::SERVICE_UNAVAILABLE, what);
    drop(it.has_place("alpha", ALICE).await);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(it.is_closed("alpha", ALICE).await);
    it.bed.deployment.find_the_keys();
    it.sql("DROP TRIGGER stays");
    it.ended(1).await;
    assert!(it.rows("alpha", ALICE).await.is_empty());
    let want = events(&[CONNECTED, DISCONNECTED]);
    assert_eq!(it.events("alpha").await, want);
}

/// The answer to the delete is lost, and the row has gone: its record is written once the store has
/// said that the row is not there, and the tool is asked to end the login.
#[tokio::test]
async fn a_delete_whose_answer_is_lost_is_recorded() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    AT_DELETE.set(Some(AtDelete::AnswerIsLost));
    let page = it.disconnect(&mut alice, "alpha").await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        page.text.contains("it may still be stored"),
        "{}",
        page.text
    );
    assert_eq!(it.events("alpha").await, events(&[CONNECTED]));
    it.ended(1).await;
    it.tool.assert_ended_once();
    let want = events(&[CONNECTED, DISCONNECTED]);
    assert_eq!(it.events("alpha").await, want);
    it.assert_recorded(&id, None, None).await;
}

/// The node loses the lead, or the tenant is not served any more, while the delete is tried again:
/// the tries end with a line in the log, and nothing is deleted, recorded or sent.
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
        let page = it.disconnect(&mut alice, "alpha").await;
        assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
        let pages = it.tenant("alpha").await.connect.clone().unwrap();
        if lead {
            lead_goes(&it.bed.state);
        } else {
            pages.place().connections().shut_down();
        }
        it.sql("DROP TRIGGER stays");
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert_eq!(it.rows("alpha", ALICE).await.len(), 1, "{lead}");
        let ends = logged.lines("the connection may still be stored");
        assert_eq!(ends.len(), 1, "{lead}");
        assert_eq!(it.events("alpha").await, events(&[CONNECTED]));
        assert!(it.tool.ends().is_empty());
    }
}

/// The user signs in anew while the delete is tried again: the new connection stays and is used,
/// and the tool is asked nothing, whatever the clock said at the two sign-ins.
#[tokio::test]
async fn a_new_sign_in_ends_a_delete_that_is_tried_again() {
    for clock_is_back in [false, true] {
        let it = Flows::new().await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        it.connect(&mut alice, "alpha").await;
        if clock_is_back {
            let (first, _) = it.row("alpha", ALICE).await;
            it.signed_in_at(&first, "2099-01-01T00:00:00Z");
        }
        it.no_delete();
        let page = it.disconnect(&mut alice, "alpha").await;
        assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
        // The tries are far apart by now: the next one comes after more than 20 seconds.
        let pass = async || {
            tokio::time::pause();
            tokio::time::sleep(Duration::from_secs(40)).await;
            tokio::time::resume();
        };
        pass().await;
        assert!(it.is_closed("alpha", ALICE).await);
        it.sql("DROP TRIGGER stays");
        it.connect(&mut alice, "alpha").await;
        let (id, _) = it.row("alpha", ALICE).await;
        pass().await;
        drop(it.has_place("alpha", ALICE).await);
        assert_eq!(it.row("alpha", ALICE).await.0, id);
        assert_eq!(it.opened("alpha", ALICE).await.unwrap().0, id);
        assert!(!it.is_closed("alpha", ALICE).await);
        assert!(it.tool.ends().is_empty());
        assert_eq!(
            it.events("alpha").await,
            events(&[CONNECTED, CONNECTED, REPLACED])
        );
    }
}

/// The answer to the delete is lost, and the user signs in anew before it is tried again. The
/// connection that went has its record all the same, and the new one stays.
#[tokio::test]
async fn a_delete_whose_answer_is_lost_is_recorded_after_a_new_sign_in() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (first, _) = it.row("alpha", ALICE).await;
    // Only the callback is left to do before the second try.
    let back = it.at_tool(&mut alice, "alpha").await;
    AT_DELETE.set(Some(AtDelete::AnswerIsLost));
    let page = it.disconnect(&mut alice, "alpha").await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    it.back(&mut alice, &back).await.to();
    let (id, _) = it.row("alpha", ALICE).await;
    let is_recorded = async || it.records("alpha").await.len() == 3;
    until("the record", is_recorded).await;
    it.no_disconnect("alpha", ALICE).await;
    let digests = it.records("alpha").await;
    let digests: Vec<_> = digests.into_iter().map(|r| r.arguments_digest).collect();
    assert!(digests.contains(&it.arguments(&first, None, None)));
    assert_eq!(it.row("alpha", ALICE).await.0, id);
    assert_eq!(it.opened("alpha", ALICE).await.unwrap().0, id);
    assert!(it.tool.ends().is_empty());
}

/// The store does not answer, and the row is still there: it has one record, once it has gone.
#[tokio::test]
async fn a_row_that_stayed_has_one_record() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    AT_DELETE.set(Some(AtDelete::AnswerIsLostAndRowStays));
    let page = it.disconnect(&mut alice, "alpha").await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(it.rows("alpha", ALICE).await.len(), 1);
    it.ended(1).await;
    drop(it.has_place("alpha", ALICE).await);
    assert!(it.rows("alpha", ALICE).await.is_empty());
    let want = events(&[CONNECTED, DISCONNECTED]);
    assert_eq!(it.events("alpha").await, want);
    it.ended(1).await;
}

/// The same, and a later disconnect goes on with the row: the first one writes no record of it.
#[tokio::test]
async fn a_row_that_a_later_disconnect_deletes_has_one_record() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    it.no_delete();
    AT_DELETE.set(Some(AtDelete::AnswerIsLostAndRowStays));
    for _ in 0..2 {
        let page = it.disconnect(&mut alice, "alpha").await;
        assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    }
    // The first one looks after half a second.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(it.events("alpha").await, events(&[CONNECTED]));
    it.sql("DROP TRIGGER stays");
    it.ended(1).await;
    // Until the first one has looked too.
    until("both have ended", async || {
        !it.is_closed("alpha", ALICE).await
    })
    .await;
    let want = events(&[CONNECTED, DISCONNECTED]);
    assert_eq!(it.events("alpha").await, want);
    it.ended(1).await;
}

/// The same, and the store is slow to tell the later one that it deleted the row. The first one sees
/// before that that the row has gone.
#[tokio::test]
async fn a_row_has_one_record_when_the_answer_is_slow() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    it.no_delete();
    AT_DELETE.set(Some(AtDelete::AnswerIsLostAndRowStays));
    for _ in 0..2 {
        it.disconnect(&mut alice, "alpha").await;
    }
    AT_DELETE.set(Some(AtDelete::AnswerIsSlow));
    it.sql("DROP TRIGGER stays");
    until("both have ended", async || {
        !it.is_closed("alpha", ALICE).await
    })
    .await;
    let want = events(&[CONNECTED, DISCONNECTED]);
    assert_eq!(it.events("alpha").await, want);
    it.ended(1).await;
}

/// The answer to a delete is lost and the row can still be seen, because the delete is not committed
/// yet. The next delete finds no row, or it fails and the look after it finds none. The row went by
/// the first delete, so its record is written and the tool is asked.
#[tokio::test]
async fn a_row_that_goes_after_it_was_seen_again_is_recorded() {
    for next_fails in [false, true] {
        let it = Flows::new().await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        it.connect(&mut alice, "alpha").await;
        let (id, _) = it.row("alpha", ALICE).await;
        AT_DELETE.set(Some(AtDelete::AnswerIsLostAndRowStays));
        let page = it.disconnect(&mut alice, "alpha").await;
        assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
        if next_fails {
            it.no_delete();
            tokio::time::sleep(Duration::from_millis(900)).await;
            assert_eq!(it.events("alpha").await, events(&[CONNECTED]));
            it.sql("DROP TRIGGER stays; DELETE FROM user_connections");
        } else {
            AT_DELETE.set(Some(AtDelete::AnotherIsFirst));
        }
        it.ended(1).await;
        assert_eq!(it.rows_there(), 0);
        let want = events(&[CONNECTED, DISCONNECTED]);
        assert_eq!(it.events("alpha").await, want);
        it.assert_recorded(&id, None, None).await;
        drop(it.has_place("alpha", ALICE).await);
        it.ended(1).await;
    }
}

/// The same, and a later disconnect goes on with the delete. It finds no row, so the first one waits
/// until the row has gone and has its record. A look that fails says nothing of the row.
#[tokio::test]
async fn a_row_that_goes_while_a_later_disconnect_deletes_is_recorded() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    it.no_delete();
    AT_DELETE.set(Some(AtDelete::AnswerIsLostAndRowStays));
    for _ in 0..2 {
        let page = it.disconnect(&mut alice, "alpha").await;
        assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    }
    it.bed.deployment.lose_the_keys(WrapErrorKind::Unavailable);
    tokio::time::sleep(Duration::from_millis(900)).await;
    it.bed.deployment.find_the_keys();
    assert_eq!(it.events("alpha").await, events(&[CONNECTED]));
    // The next look of both sees the row.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_eq!(it.events("alpha").await, events(&[CONNECTED]));
    assert!(it.is_closed("alpha", ALICE).await);
    it.sql("DROP TRIGGER stays; DELETE FROM user_connections");
    it.ended(1).await;
    let want = events(&[CONNECTED, DISCONNECTED]);
    assert_eq!(it.events("alpha").await, want);
    it.assert_recorded(&id, None, None).await;
}

/// The same with a sign-in that replaced the row, and of which the store does not say whether it was
/// stored. The disconnect sees first that the row has gone and has its record. Once the sign-in is
/// taken back it looks for the row too, and writes no second record.
#[tokio::test]
async fn a_row_that_a_sign_in_may_have_replaced_has_one_record() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (older, _) = it.row("alpha", ALICE).await;
    it.disconnect_is_not_known(&mut alice).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    LOSE_THE_ANSWER.set(Some(unnamed));
    let new_stays = format!(
        "CREATE TRIGGER stays BEFORE DELETE ON user_connections WHEN OLD.id <> '{older}' \
         BEGIN SELECT RAISE(ABORT, 'full'); END"
    );
    let page = it
        .back_before_the_disconnect(&alice, &back, &new_stays)
        .await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    // The disconnect writes the record at its next look, before or after that of the sign-in.
    until("the record", async || it.events("alpha").await.len() == 4).await;
    let is_recorded = async || {
        let records = it.records("alpha").await;
        let digest = it.arguments(&older, Some(false), None);
        let all = records.iter().filter(|r| r.arguments_digest == digest);
        all.count() == 1
    };
    assert!(is_recorded().await);

    it.sql("DROP TRIGGER stays");
    until("the sign-in is taken back", async || {
        it.rows_there() == 0 && !it.is_closed("alpha", ALICE).await
    })
    .await;
    let mut all = it.events("alpha").await;
    all.sort();
    let mut want = events(&[CONNECTED, CONNECTED, NOT_KNOWN, DISCONNECTED]);
    want.sort();
    assert_eq!(all, want);
    assert!(is_recorded().await);
}

/// The store says that the sign-in replaced the row, and not whether the new one was stored. So the
/// sign-in has the record of the older one, and the disconnect that finds it gone writes none.
#[tokio::test]
async fn a_row_that_a_failed_sign_in_replaced_has_one_record() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    it.disconnect_is_not_known(&mut alice).await;
    let back = it.at_tool(&mut alice, "alpha").await;
    LOSE_THE_ANSWER.set(Some(named));
    let page = it.back_before_the_disconnect(&alice, &back, "").await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    until("both have ended", async || {
        it.rows_there() == 0 && !it.is_closed("alpha", ALICE).await
    })
    .await;
    let want = events(&[CONNECTED, CONNECTED, NOT_KNOWN, REPLACED]);
    assert_eq!(it.events("alpha").await, want);
}

/// The next look still sees the row, and then the node leads no more, or the tenant is not served:
/// the row has not gone, so no record says so.
#[tokio::test]
async fn a_row_that_can_be_seen_has_no_record_when_the_tries_end() {
    for lead in [true, false] {
        let mut it = Flows::new().await;
        it.restart_as_leader();
        let mut alice = it.signed_in("alpha", ALICE).await;
        it.connect(&mut alice, "alpha").await;
        let (id, _) = it.row("alpha", ALICE).await;
        let logged = Logged::default();
        let _log = tracing::subscriber::set_default(logged.subscriber());
        AT_DELETE.set(Some(AtDelete::AnswerIsLostAndRowStays));
        let page = it.disconnect(&mut alice, "alpha").await;
        assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
        AT_DELETE.set(Some(AtDelete::AnswerIsLostAndRowStays));
        until("the next try", async || {
            let left = AT_DELETE.take();
            AT_DELETE.set(left);
            left.is_none()
        })
        .await;
        match lead {
            true => lead_goes(&it.bed.state),
            false => {
                let pages = it.tenant("alpha").await.connect.clone().unwrap();
                pages.place().connections().shut_down();
            }
        }
        let ends = || logged.lines("the connection may still be stored");
        until("the tries end", async || !ends().is_empty()).await;
        drop(it.has_place("alpha", ALICE).await);
        assert_eq!(it.row("alpha", ALICE).await.0, id);
        assert_eq!(it.events("alpha").await, events(&[CONNECTED]), "{lead}");
        assert!(logged.lines("connect.disconnected").is_empty(), "{lead}");
    }
}

/// The answer to a delete is lost, and the next look at the list fails. The row is not forgotten.
#[tokio::test]
async fn a_look_that_fails_does_not_forget_a_row() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    AT_DELETE.set(Some(AtDelete::AnswerIsLost));
    let page = it.disconnect(&mut alice, "alpha").await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    it.bed.deployment.lose_the_keys(WrapErrorKind::Unavailable);
    tokio::time::sleep(Duration::from_millis(900)).await;
    it.bed.deployment.find_the_keys();
    assert_eq!(it.events("alpha").await, events(&[CONNECTED]));
    it.ended(1).await;
    it.assert_recorded(&id, None, None).await;
}

/// The tries end because the node does not lead any more, and it is not known whether the row went:
/// the log names the connection.
#[tokio::test]
async fn the_log_names_a_row_of_which_nothing_is_known() {
    let mut it = Flows::new().await;
    it.restart_as_leader();
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    let logged = Logged::default();
    let _log = tracing::subscriber::set_default(logged.subscriber());
    AT_DELETE.set(Some(AtDelete::AnswerIsLostAndRowStays));
    let page = it.disconnect(&mut alice, "alpha").await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    lead_goes(&it.bed.state);
    let ends = || logged.lines("the connection may still be stored");
    until("the tries end", async || !ends().is_empty()).await;
    assert!(
        ends()[0].contains(&format!("not_known=\"{id}\"")),
        "{:?}",
        ends()
    );
}

/// Somebody else deletes the row first: that one has the record and asks the tool.
#[tokio::test]
async fn a_row_that_another_deleted_has_no_record_here() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    AT_DELETE.set(Some(AtDelete::AnotherIsFirst));
    let page = it.disconnect(&mut alice, "alpha").await;
    assert!(page.text.contains(ENDED), "{}", page.text);
    assert!(page.text.contains(LISTED), "{}", page.text);
    drop(it.has_place("alpha", ALICE).await);
    assert_eq!(it.events("alpha").await, events(&[CONNECTED]));
    assert!(it.tool.ends().is_empty());
}

/// The clock went back between two sign-ins, so the older of two rows has the later time. Both go.
#[tokio::test]
async fn an_older_row_with_a_later_time_goes_too() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.two_rows(&mut alice, true).await;
    let page = it.disconnect(&mut alice, "alpha").await;
    assert!(page.text.contains(ENDED), "{}", page.text);
    assert_eq!(it.rows_there(), 0);
    it.ended(2).await;
}

/// A newer row comes while the older one is deleted, and the disconnect has the place all the time.
/// The newer one stays, so the tool is asked nothing, and the record and the log say so.
#[tokio::test]
async fn the_tool_is_asked_nothing_beside_a_newer_row() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (first, _) = it.row("alpha", ALICE).await;
    let newer = it.a_newer_row_comes(&mut alice).await;
    let logged = Logged::default();
    let _log = tracing::subscriber::set_default(logged.subscriber());
    let page = it.disconnect(&mut alice, "alpha").await;
    assert_eq!(page.to(), "/t/alpha/connect");
    drop(it.has_place("alpha", ALICE).await);
    assert_eq!(it.row("alpha", ALICE).await.0, newer);
    assert!(it.tool.ends().is_empty());
    it.assert_recorded(&first, Some(false), None).await;
    let lines = logged.lines("the tool is not asked to end the login");
    assert_eq!(lines.len(), 1);
    for has in ["alpha", "provider=tracker", &format!("connection={first}")] {
        assert!(lines[0].contains(has), "{has}: {lines:?}");
    }
    assert!(!lines[0].contains(ALICE), "{lines:?}");
}

/// The same after the tries: the answer to the delete is lost, and the next look finds a newer row.
/// The record says that the tool is not asked.
#[tokio::test]
async fn the_record_after_the_tries_knows_of_a_newer_row() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (first, _) = it.row("alpha", ALICE).await;
    it.a_newer_row_comes(&mut alice).await;
    let before = it.records("alpha").await.len();
    AT_DELETE.set(Some(AtDelete::AnswerIsLost));
    let page = it.disconnect(&mut alice, "alpha").await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    until("the record", async || {
        it.records("alpha").await.len() > before
    })
    .await;
    it.assert_recorded(&first, Some(false), None).await;
    drop(it.has_place("alpha", ALICE).await);
    assert!(it.tool.ends().is_empty());
}

/// GitHub ends an access token. That of the newer connection does not end the older login: this one
/// is refreshed with its own refresh token.
#[tokio::test]
async fn an_access_token_ends_the_login_of_its_own_connection_only() {
    let it = Flows::of("github", "").await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.two_rows(&mut alice, false).await;
    let (access, _) = it.tool.last();
    let older = it.tool.given.lock().unwrap()[0].1.clone();
    it.disconnect(&mut alice, "alpha").await;
    drop(it.has_place("alpha", ALICE).await);
    let ends = it.tool.ends();
    assert_eq!(ends.len(), 1);
    assert!(ends[0].body.contains(&access));
    let asked = it.tool.at(it.tool.token_path());
    assert_eq!(asked.len(), 3, "two codes and a refresh");
    assert!(asked[2].body.contains(&older));
}

/// An older row beside the newer one goes too, and has its own record. The tool is asked for both.
#[tokio::test]
async fn an_older_row_beside_the_newer_one_goes_too() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let [older, newer] = it.two_rows(&mut alice, false).await;
    let before = it.records("alpha").await.len();
    let page = it.disconnect(&mut alice, "alpha").await;
    assert!(page.text.contains(ASKED), "{}", page.text);
    assert_eq!(it.rows_there(), 0);
    let records = it.records("alpha").await.split_off(before);
    let digests: Vec<_> = records.into_iter().map(|r| r.arguments_digest).collect();
    let want = [newer, older].map(|id| it.arguments(&id, Some(true), None));
    assert_eq!(digests, want);
    it.ended(2).await;
}

/// The newer row goes and the older one beside it stays for now: the tool is asked to end the first
/// login at once, and the second one when its row has gone.
#[tokio::test]
async fn a_login_is_ended_while_an_older_row_stays() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let [older, _] = it.two_rows(&mut alice, false).await;
    it.sql(&format!(
        "CREATE TRIGGER stays BEFORE DELETE ON user_connections WHEN OLD.id = '{older}' \
         BEGIN SELECT RAISE(ABORT, 'full'); END"
    ));
    let before = it.records("alpha").await.len();
    let page = it.disconnect(&mut alice, "alpha").await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        page.text.contains("it may still be stored"),
        "{}",
        page.text
    );
    assert_eq!(it.rows_there(), 1);
    assert_eq!(it.records("alpha").await.len(), before + 1);
    it.ended(1).await;
    it.tool.assert_ended_once();
    it.sql("DROP TRIGGER stays");
    it.ended(2).await;
    assert_eq!(it.rows_there(), 0);
    assert_eq!(it.records("alpha").await.len(), before + 2);
}

/// The same while another request has the place of the connection: the tool is asked nothing before
/// the disconnect has its turn. Then it is asked to end both logins, also that of the row that went
/// in the first run.
#[tokio::test]
async fn a_row_that_went_before_the_tries_is_not_forgotten() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    let [older, newer] = it.two_rows(&mut alice, false).await;
    let logins: Vec<_> = it.tool.given.lock().unwrap().clone();
    it.sql(&format!(
        "CREATE TRIGGER stays BEFORE DELETE ON user_connections WHEN OLD.id = '{older}' \
         BEGIN SELECT RAISE(ABORT, 'full'); END"
    ));
    let place = it.has_place("alpha", ALICE).await;
    let disconnecting = it.disconnecting(&mut alice, "alpha").await;
    tokio::time::pause();
    let page = disconnecting.await.unwrap();
    tokio::time::resume();
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    it.assert_recorded(&newer, None, None).await;
    it.sql("DROP TRIGGER stays");
    until("the older row goes", async || it.rows_there() == 0).await;
    until("its turn", async || it.at_work("alpha", ALICE).await.1 == 2).await;
    it.assert_recorded(&older, None, None).await;
    assert!(it.tool.ends().is_empty());
    drop(place);
    it.ended(2).await;
    it.no_disconnect("alpha", ALICE).await;
    let ends = it.tool.ends();
    assert_eq!(ends.len(), 2);
    for (_, refresh) in logins {
        assert!(ends.iter().any(|end| end.body.contains(&refresh)));
    }
}

/// After the tries the tool is asked with the place of the connection only: while another request has
/// it, it is asked nothing.
#[tokio::test]
async fn after_the_tries_the_tool_is_asked_in_turn() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    it.no_delete();
    let page = it.disconnect(&mut alice, "alpha").await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    let place = it.has_place("alpha", ALICE).await;
    it.sql("DROP TRIGGER stays");
    // The record is there before it waits.
    until("its turn", async || it.at_work("alpha", ALICE).await.1 == 2).await;
    let want = events(&[CONNECTED, DISCONNECTED]);
    assert_eq!(it.events("alpha").await, want);
    assert!(it.tool.ends().is_empty());
    drop(place);
    it.ended(1).await;
    it.no_disconnect("alpha", ALICE).await;
    it.tool.assert_ended_once();
}

/// The keys are gone, so nobody can tell which row is the user's: nothing is deleted, the answer is
/// `503`, and the entry in memory goes, so that the row counts.
#[tokio::test]
async fn nothing_is_deleted_without_the_keys() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let form = it.form(&mut alice, "alpha").await;
    it.bed.deployment.lose_the_keys(WrapErrorKind::Unavailable);
    let path = "/t/alpha/connect/disconnect/tracker";
    let page = alice.send(&it.bed.app, "POST", path, &FORM, form).await;
    let what = "cannot be read or changed now";
    assert_refused(&page, StatusCode::SERVICE_UNAVAILABLE, what);
    drop(it.has_place("alpha", ALICE).await);
    until("the entry goes", async || {
        !it.is_closed("alpha", ALICE).await
    })
    .await;
    it.bed.deployment.find_the_keys();
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_eq!(it.rows("alpha", ALICE).await.len(), 1);
    assert_eq!(it.events("alpha").await, events(&[CONNECTED]));
    assert!(it.tool.ends().is_empty());
    it.disconnect(&mut alice, "alpha").await;
    it.ended(1).await;
}

/// The record cannot be written: the delete stands, the tool is asked, and the record is counted.
#[tokio::test]
async fn a_disconnect_without_a_record_stands() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    it.no_record("connect.disconnected");
    let logged = Logged::default();
    let _log = tracing::subscriber::set_default(logged.subscriber());
    let page = it.disconnect(&mut alice, "alpha").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    assert!(page.text.contains(ENDED), "{}", page.text);
    it.ended(1).await;
    assert!(it.rows("alpha", ALICE).await.is_empty());
    assert_eq!(it.events("alpha").await, events(&[CONNECTED]));
    let missed = logged.lines("connect.disconnected was not audited");
    assert_eq!(missed.len(), 1);
    assert_eq!(it.bed.state.connect.as_ref().unwrap().unwritten(), 1);
}

/// What is stored of the login does not open: the list shows the connection without an account, and
/// a disconnect deletes the row and cannot ask the tool.
#[tokio::test]
async fn a_login_that_does_not_open_does_not_stop_a_disconnect() {
    let it = Flows::new().await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.connect(&mut alice, "alpha").await;
    let (id, _) = it.row("alpha", ALICE).await;
    it.spoil();
    let page = it.bed.home(&mut alice, "alpha").await;
    assert_eq!(cells(&page), ("connected", ""));
    let page = it.disconnect(&mut alice, "alpha").await;
    assert!(page.text.contains(ENDED), "{}", page.text);
    assert!(page.text.contains(LISTED), "{}", page.text);
    it.assert_recorded(&id, Some(false), None).await;
    drop(it.has_place("alpha", ALICE).await);
    assert!(it.rows("alpha", ALICE).await.is_empty() && it.tool.ends().is_empty());
}

/// The tool refused the login before, so the row holds none. The list asks for a new sign-in. A
/// disconnect deletes the row and writes its record, and a new sign-in writes that of the connection
/// that it replaced.
#[tokio::test]
async fn a_connection_without_a_login_is_disconnected_and_replaced() {
    for disconnects in [true, false] {
        let it = Flows::new().await;
        let mut alice = it.signed_in("alpha", ALICE).await;
        it.connect(&mut alice, "alpha").await;
        let (id, _) = it.row("alpha", ALICE).await;
        it.mark("alpha").await;
        let page = it.bed.home(&mut alice, "alpha").await;
        assert_eq!(cells(&page), ("a new sign-in is needed", ""));
        if disconnects {
            let page = it.disconnect(&mut alice, "alpha").await;
            assert!(page.text.contains(ENDED), "{}", page.text);
            assert!(!page.text.contains("at the tool"), "{}", page.text);
            it.assert_recorded(&id, Some(false), None).await;
            drop(it.has_place("alpha", ALICE).await);
            assert!(it.rows("alpha", ALICE).await.is_empty());
        } else {
            it.connect(&mut alice, "alpha").await;
            let want = events(&[CONNECTED, CONNECTED, REPLACED]);
            assert_eq!(it.events("alpha").await, want);
        }
        assert!(it.tool.ends().is_empty());
    }
}

// --- the list ---------------------------------------------------------------------------------

/// A connection that a call cannot use is not shown as connected: one past its age, and one whose
/// token never ends when the entry does not allow that any more.
#[tokio::test]
async fn the_list_asks_for_a_sign_in_where_a_call_would() {
    let it = Flows::of("oauth", "allow_non_expiring = true").await;
    let mut alice = it.signed_in("alpha", ALICE).await;
    it.tool
        .set(|k| k.changed = json!({"refresh_token": null, "expires_in": null}));
    it.connect(&mut alice, "alpha").await;
    let unnamed = "not named by the tool";
    let page = it.bed.home(&mut alice, "alpha").await;
    assert_eq!(cells(&page), ("connected", unnamed));
    it.change("alpha", "allow_non_expiring = false").await;
    let page = it.bed.home(&mut alice, "alpha").await;
    assert_eq!(cells(&page), ("a new sign-in is needed", unnamed));
    it.change("alpha", "allow_non_expiring = true").await;
    let page = it.bed.home(&mut alice, "alpha").await;
    assert_eq!(cells(&page), ("connected", unnamed));

    it.bed.clock.advance(Duration::from_secs(181 * 24 * 3600));
    it.sign_in(&mut alice, "alpha", ALICE).await;
    let page = it.bed.home(&mut alice, "alpha").await;
    assert_eq!(cells(&page), ("a new sign-in is needed", unnamed));
}

#[path = "connect_deletion_tests.rs"]
pub(super) mod connect_deletion_tests;
