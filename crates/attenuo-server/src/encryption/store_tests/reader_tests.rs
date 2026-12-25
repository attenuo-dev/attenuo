//! Readers of the audit list beside the calls of a running server: what they ask of the key
//! service takes nothing from the decisions. The Postgres half starts in `cluster_tests.rs`.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Condvar;
use std::time::Instant;

use attenuo_kms::{KeyPurpose, KeyWrapper, WrapContext, WrapError, Wrapped, KEY_LEN};
use zeroize::Zeroizing;

use super::server_tests::{enabled_store, KeyFile};
use super::*;
use crate::encryption::outage::KeyState;
use crate::encryption::ring::REFUSED_FOR;
use crate::routes::shown_entry::{
    KeyReaders, NO_PLACE_DETAIL, PAGES_AT_ONCE, PAGES_OF_ONE_TENANT, PLACE_WAIT,
};
use attenuo_encryption::build_wrapper;

/// A day, after which a data key seals no more.
const DAY: Duration = Duration::from_secs(24 * 3600);

/// The key service of a key file, which a test can have refuse, or not answer for, every data
/// key and index key but the newest of each.
pub(crate) struct OldRows {
    inner: Arc<dyn KeyWrapper>,
    /// The keys it wrapped, in order.
    made: Mutex<Vec<(KeyPurpose, String)>>,
    refuses: AtomicBool,
    /// The calls for old keys.
    asked: AtomicUsize,
    /// Whether calls for old keys wait, and how many do.
    held: Mutex<(bool, usize)>,
    let_go: Condvar,
}

impl OldRows {
    pub(crate) fn of(d: &Deployment) -> Arc<Self> {
        Arc::new(Self {
            inner: build_wrapper(d.section.as_ref().unwrap()).unwrap(),
            made: Mutex::default(),
            refuses: AtomicBool::default(),
            asked: AtomicUsize::default(),
            held: Mutex::default(),
            let_go: Condvar::new(),
        })
    }

    /// How many old data keys there are.
    fn old(&self) -> usize {
        let made = self.made.lock().unwrap();
        made.iter().filter(|(p, _)| *p == KeyPurpose::Dek).count() - 1
    }

    fn hold(&self, hold: bool) {
        self.held.lock().unwrap().0 = hold;
        self.let_go.notify_all();
    }

    fn waiting(&self) -> usize {
        self.held.lock().unwrap().1
    }
}

impl KeyWrapper for OldRows {
    fn backend(&self) -> &'static str {
        self.inner.backend()
    }
    fn key_ref(&self) -> &str {
        self.inner.key_ref()
    }
    fn wrap(
        &self,
        key: &[u8; KEY_LEN],
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        let made = (ctx.purpose(), ctx.key_id().to_owned());
        self.made.lock().unwrap().push(made);
        self.inner.wrap(key, ctx, deadline)
    }
    fn unwrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, WrapError> {
        let old = {
            let made = self.made.lock().unwrap();
            let like = made.iter().rev().filter(|(p, _)| *p == ctx.purpose());
            like.skip(1).any(|(_, id)| id == ctx.key_id())
        };
        if old {
            self.asked.fetch_add(1, Ordering::SeqCst);
            let mut held = self.held.lock().unwrap();
            held.1 += 1;
            let left = deadline.saturating_duration_since(Instant::now());
            let waited = self.let_go.wait_timeout_while(held, left, |h| h.0);
            waited.unwrap().0 .1 -= 1;
            if self.refuses.load(Ordering::SeqCst) {
                return Err(WrapError::new(WrapErrorKind::KeyDisabled, "too old"));
            }
        }
        self.inner.unwrap(wrapped, ctx, deadline)
    }
    fn rewrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.inner.rewrap(wrapped, ctx, deadline)
    }
}

/// Entries under `n` old data keys and one that is in use. The token of a run.
async fn under_old_keys(s: &Server, d: &Deployment, rows: &OldRows, n: usize) -> String {
    let (token, _) = s.root("alice-0001").await;
    // The key of the step that encrypted the store may be an old one too, with no entry under it.
    let before = rows.old();
    for _ in 0..n {
        d.clock.advance(DAY);
        works(s, &token).await;
    }
    assert_eq!(rows.old(), before + n);
    token
}

async fn works(s: &Server, token: &str) {
    let v = s.read_web(token, "harbour-7").await;
    assert!(v.get("result").is_some(), "{v}");
}

/// Until every place is taken and a call waits for the key service.
async fn all_places_wait(readers: &KeyReaders, rows: &OldRows) {
    let began = Instant::now();
    while readers.free() > 0 || rows.waiting() == 0 {
        assert!(
            began.elapsed() < 2 * PLACE_WAIT,
            "free places: {}, calls that wait: {}",
            readers.free(),
            rows.waiting()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn contents(page: &Value) -> Vec<&str> {
    let entries = page["entries"].as_array().unwrap().iter();
    entries.filter_map(|e| e["content"].as_str()).collect()
}

/// Viewers read a page of entries whose keys are refused, over and over, while calls are
/// decided: every call is allowed, the old entries are shown as not opened and the others opened,
/// and the server's keys never count as withdrawn. The clock goes on, so that what was refused is
/// asked for again and again.
pub(crate) async fn readers_take_no_key_from_the_calls(s: &Server, d: &Deployment, rows: &OldRows) {
    let token = under_old_keys(s, d, rows, 6).await;
    rows.refuses.store(true, Ordering::SeqCst);
    d.clock.advance(Duration::from_secs(300));
    let done = AtomicBool::new(false);
    let reader = || async {
        let (mut pages, mut shown) = (0, HashSet::new());
        while !done.load(Ordering::SeqCst) {
            let (status, page) = s.admin("/admin/audit?limit=1000", None).await;
            assert_eq!(status, StatusCode::OK, "{page}");
            assert!(page.get("not_asked_cursor").is_none(), "{page}");
            shown.extend(contents(&page).into_iter().map(str::to_owned));
            pages += 1;
        }
        (pages, shown)
    };
    let calls = async {
        for _ in 0..30 {
            works(s, &token).await;
            d.clock.advance(REFUSED_FOR);
        }
        done.store(true, Ordering::SeqCst);
    };
    let (a, b, ()) = tokio::join!(reader(), reader(), calls);
    for (pages, shown) in [a, b] {
        assert!(pages > 3, "{pages}");
        let want = ["not_opened", "opened"].map(str::to_owned);
        assert_eq!(shown, HashSet::from(want));
    }
    assert!(rows.asked.load(Ordering::SeqCst) > 3 * rows.old());
    assert_eq!(s.keys().state(), KeyState::Up);
    // Of a refused row nobody asks twice in the time it is remembered for.
    s.admin("/admin/audit?limit=1000", None).await;
    let asked = rows.asked.load(Ordering::SeqCst);
    for _ in 0..3 {
        s.admin("/admin/audit?limit=1000", None).await;
    }
    assert_eq!(rows.asked.load(Ordering::SeqCst), asked);
}

async fn server(key: &KeyFile) -> (Deployment, Arc<OldRows>, Server) {
    let mut d = key.deployment();
    let rows = OldRows::of(&d);
    d.service = Some(rows.clone());
    let s = Server::start(&d, enabled_store(&d), None).await;
    (d, rows, s)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn readers_of_refused_rows_take_no_key_from_the_calls() {
    let key = KeyFile::new();
    let (d, rows, s) = server(&key).await;
    readers_take_no_key_from_the_calls(&s, &d, &rows).await;
    assert_eq!(s.key_states(), [""; 0]);
    s.stop().await;
}

/// A key service that does not answer for old keys, and more readers than places: only as many
/// pages and views of one entry as there are places wait for it, also after their requests were
/// given up. Another page is answered with what is in memory and says where to go on from, a
/// search by a tag and a view of one entry are refused for now, and calls are decided meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn readers_that_wait_for_the_key_service_hold_up_neither_the_calls_nor_each_other() {
    let key = KeyFile::new();
    let (d, rows, s) = server(&key).await;
    // One more old key than places, each asked for by one reader.
    let token = under_old_keys(&s, &d, &rows, PAGES_AT_ONCE + 1).await;
    d.clock.advance(Duration::from_secs(300));
    works(&s, &token).await;
    let (_, all) = s.admin("/admin/audit?limit=1000", None).await;
    assert!(contents(&all).iter().all(|c| *c == "opened"), "{all}");
    // The oldest sealed entry, whose key is one of the old ones.
    let mut entries = all["entries"].as_array().unwrap().iter();
    let old = entries.find(|e| e["content"] == "opened").unwrap();
    let by_seq = format!("/admin/audit/entries/{}", old["seq"]);
    let id = old["record"]["id"].as_str().unwrap();
    let by_id = format!("/admin/audit/records/{id}");
    d.clock.advance(Duration::from_secs(300));
    works(&s, &token).await;
    rows.hold(true);
    let readers = &s.state.encryption().readers;
    assert_eq!(readers.free(), PAGES_AT_ONCE);
    let reads = ["/admin/audit?limit=1000", &by_seq, &by_id];
    let given_up: Vec<_> = (0..PAGES_AT_ONCE)
        .map(|n| {
            let url = s.http.url(reads[n % reads.len()]);
            let request = s.client.get(&url).bearer_auth(&s.admin);
            tokio::spawn(async move { request.send().await })
        })
        .collect();
    all_places_wait(readers, &rows).await;
    for request in given_up {
        request.abort();
        let _ = request.await;
    }

    let began = Instant::now();
    let fifth = async {
        let page = s.admin("/admin/audit?limit=1000", None).await;
        (page, began.elapsed())
    };
    let refused = async {
        tokio::join!(
            s.admin("/admin/audit?subject=alice-0001", None),
            s.admin(&by_seq, None),
            s.admin(&by_id, None),
        )
    };
    let calls = async {
        for _ in 0..5 {
            works(&s, &token).await;
        }
        began.elapsed()
    };
    let (((status, page), waited), refused, decided) = tokio::join!(fifth, refused, calls);
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(decided < PLACE_WAIT, "{decided:?}");
    assert!(
        waited >= PLACE_WAIT && waited < 2 * PLACE_WAIT,
        "{waited:?}"
    );
    // Nothing is wrong with the keys, and the answer does not say so.
    for (refused, why) in [refused.0, refused.1, refused.2] {
        assert_eq!(refused, StatusCode::SERVICE_UNAVAILABLE, "{why}");
        assert_eq!(why["code"], "overloaded", "{why}");
        assert_eq!(why["detail"], NO_PLACE_DETAIL, "{why}");
    }
    let shown = contents(&page);
    assert!(
        shown.contains(&"not_asked") && shown.contains(&"opened"),
        "{shown:?}"
    );
    assert_eq!(
        readers.free(),
        0,
        "their work goes on, in the places they have"
    );

    rows.hold(false);
    while readers.free() < PAGES_AT_ONCE {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for view in [&by_seq, &by_id] {
        let (status, view) = s.admin(view, None).await;
        assert_eq!(status, StatusCode::OK, "{view}");
        assert_eq!(view["entry"]["content"], "opened", "{view}");
        assert_eq!(view["policy_reloaded_after"], Value::Null, "{view}");
        assert!(view.get("policy_reloaded_after").is_some(), "{view}");
    }
    assert_eq!(readers.free(), PAGES_AT_ONCE);
    // The answer's own cursor starts at the first entry that was not asked for.
    let of = |order: &str, page: &Value| {
        let cursor = page["not_asked_cursor"].as_str().unwrap();
        format!("/admin/audit?limit=1000&order={order}&cursor={cursor}")
    };
    let first = |page: &Value| {
        let mut entries = page["entries"].as_array().unwrap().iter();
        entries.find(|e| e["content"] == "not_asked").unwrap()["seq"].clone()
    };
    let (_, rest) = s.admin(&of("asc", &page), None).await;
    assert_eq!(rest["entries"][0]["seq"], first(&page));
    assert!(contents(&rest).iter().all(|c| *c == "opened"), "{rest}");
    assert!(rest.get("not_asked_cursor").is_none());

    // Newest first, with no place free from the start.
    d.clock.advance(Duration::from_secs(300));
    works(&s, &token).await;
    let mut places = Vec::new();
    for _ in 0..PAGES_AT_ONCE {
        places.push(
            readers
                .place(Some(&TenantId::default_tenant()))
                .await
                .unwrap(),
        );
    }
    let (_, page) = s.admin("/admin/audit?limit=1000&order=desc", None).await;
    drop(places);
    let (_, rest) = s.admin(&of("desc", &page), None).await;
    assert_eq!(rest["entries"][0]["seq"], first(&page));
    assert!(contents(&rest).iter().all(|c| *c == "opened"), "{rest}");
    s.stop().await;
}

/// The page of one entry in the console asks for the entry, then for the timeline of its chain and,
/// for a prune, for the newest entry. Also when all three come at once and have to wait for the key
/// service, a server that is quiet but for them answers each with nothing left out, in the places
/// that one tenant may have. This server has no tenancy, so any read may take any of the places:
/// the test holds the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_consoles_page_of_one_entry_fits_in_the_places_of_one_tenant() {
    let key = KeyFile::new();
    let (d, rows, s) = server(&key).await;
    let token = under_old_keys(&s, &d, &rows, 1).await;
    d.clock.advance(Duration::from_secs(300));
    works(&s, &token).await;
    let (_, all) = s.admin("/admin/audit?limit=1000", None).await;
    let mut entries = all["entries"].as_array().unwrap().iter();
    let old = entries.find(|e| e["content"] == "opened").unwrap();
    let view = format!("/admin/audit/entries/{}", old["seq"]);
    let chain = old["record"]["chain_id"].as_str().unwrap();
    let timeline = format!("/admin/audit?chain_id={chain}&order=asc&limit=200");
    d.clock.advance(Duration::from_secs(300));
    works(&s, &token).await;

    // What is left is the share of one tenant.
    let readers = &s.state.encryption().readers;
    let tenant = TenantId::default_tenant();
    let mut others = Vec::new();
    for _ in PAGES_OF_ONE_TENANT..PAGES_AT_ONCE {
        others.push(readers.place(Some(&tenant)).await.unwrap());
    }
    rows.hold(true);
    let release = async {
        all_places_wait(readers, &rows).await;
        rows.hold(false);
    };
    let ((), view, newest, timeline) = tokio::join!(
        release,
        s.admin(&view, None),
        s.admin("/admin/audit?order=desc&limit=1", None),
        s.admin(&timeline, None),
    );
    let (status, view) = view;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["entry"]["content"], "opened", "{view}");
    assert!(view.get("policy_reloaded_after").is_some(), "{view}");
    for (status, page) in [newest, timeline] {
        assert_eq!(status, StatusCode::OK, "{page}");
        let shown = contents(&page);
        assert!(!shown.is_empty(), "{page}");
        assert!(shown.iter().all(|c| *c == "opened"), "{page}");
    }
    assert_eq!(readers.free(), PAGES_OF_ONE_TENANT);
    drop(others);
    s.stop().await;
}

/// A search by a tag needs every index key of the chain. With one of them refused alone it is a
/// server error, and the list without such a filter is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_index_key_fails_a_search_by_a_tag_and_no_other_list() {
    let key = KeyFile::new();
    let (d, rows, s) = server(&key).await;
    let (token, _) = s.root("alice-0001").await;
    // The record of the key that the enable step made has the real time, and `d.clock` starts
    // before it: go past that, so that the server makes an index key, and one a month later.
    d.clock.advance(36_500 * DAY);
    works(&s, &token).await;
    d.clock.advance(31 * DAY);
    works(&s, &token).await;
    let search = "/admin/audit?limit=1000&subject=alice-0001";
    let (status, found) = s.admin(search, None).await;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert!(contents(&found).iter().all(|c| *c == "opened"), "{found}");

    rows.refuses.store(true, Ordering::SeqCst);
    d.clock.advance(Duration::from_secs(300));
    works(&s, &token).await;
    let (status, why) = s.admin(search, None).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{why}");
    assert_eq!(why["code"], "server_error", "{why}");
    for filter in ["", "&kind=decision&decision=allow"] {
        let url = format!("/admin/audit?limit=1000{filter}");
        let (status, page) = s.admin(&url, None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let shown: HashSet<_> = contents(&page).into_iter().collect();
        assert_eq!(shown, HashSet::from(["not_opened", "opened"]), "{filter}");
    }
    works(&s, &token).await;
    s.stop().await;
}
