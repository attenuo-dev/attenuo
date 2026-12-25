//! A rewrap of a server that runs, on SQLite with the fake key service, which has versions.

use attenuo_kms::testing::FakeWrapper;
use attenuo_policy::OutputLabel;

use super::server_tests::{enabled_store, limited_and_not, with_repo, KeyFile};
use super::*;
use crate::encryption::outage::KeyState;
use crate::encryption::rewrap::{Bounds, End, RewrapRun};
use crate::encryption::ring::RingConfig;

/// A deployment whose key service is the fake one.
fn with_versions() -> (Deployment, Arc<FakeWrapper>) {
    let mut d = KeyFile::new().deployment();
    let kek = Arc::new(FakeWrapper::default());
    d.service = Some(kek.clone());
    (d, kek)
}

impl Server {
    async fn rewrap(&self) -> RewrapRun {
        let (keys, state) = (self.keys().clone(), self.state.clone());
        let run = move || {
            let limits = &**state.unscoped_leases();
            keys.rewrap(limits, "urn:attenuo:admin:ops", &Bounds::default())
        };
        tokio::task::spawn_blocking(run).await.unwrap().unwrap()
    }

    /// How many entries a search for the calls of alice finds.
    async fn found(&self) -> usize {
        let search = "/admin/audit?subject=alice-0001&tool=read_web";
        let (status, v) = self.admin(search, None).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        v["entries"].as_array().unwrap().len()
    }

    /// Whether a call with `repo` is let through.
    async fn may_read(&self, token: &str, repo: &str) -> bool {
        self.read_web(token, repo).await.get("result").is_some()
    }
}

/// After a rewrap the old version of the KEK is disabled and the row of the store's first data key
/// taken away. The server goes on, a restart does too, and a limit on the values of an argument
/// counts on from where it was.
#[tokio::test]
async fn the_run_limits_count_on_without_the_first_data_key() {
    let trusted = |cfg: &mut Config| with_repo(cfg, OutputLabel::Trusted);
    let (d, kek) = with_versions();
    let dir = enabled_store(&d);
    d.clock.advance(Duration::from_secs(1));
    let s = Server::start_with(&d, dir, None, trusted).await;
    let [limited, _] = limited_and_not(&s).await;
    assert!(s.may_read(&limited, "one").await);
    assert!(s.may_read(&limited, "two").await);
    let first = "SELECT dek_id FROM encryption_keys WHERE purpose = 'dek' ORDER BY created_at \
                 LIMIT 1";
    let first = s.stored(first);
    let under = "SELECT json_extract(value, '$.dek') FROM budget_meta WHERE key = 'value_key'";
    assert_eq!(s.stored(under), first);

    kek.wrap_with(2);
    let rows = s.key_rows();
    let run = s.rewrap().await;
    assert!(matches!(run.end, End::Finished), "{run:?}");
    assert_eq!(run.rewrapped, rows);
    assert_ne!(s.stored(under), first);
    kek.allow_from(2);
    d.clock.advance(Duration::from_secs(301));
    let gone = format!("DELETE FROM encryption_keys WHERE dek_id = '{first}'");
    assert_eq!(s.change(&gone), 1);
    s.tick().await;
    assert_eq!(s.keys().state(), KeyState::Up);
    // One of the values from before is no new one, and the third is the last.
    assert!(s.may_read(&limited, "two").await);
    let dir = s.stop().await;

    let s = Server::start_with(&d, dir, None, trusted).await;
    assert_eq!(s.keys().state(), KeyState::Up);
    assert_eq!(s.keys().0.run_limits.open_copies(), 1);
    assert!(s.may_read(&limited, "one").await);
    assert!(s.may_read(&limited, "three").await);
    assert!(!s.may_read(&limited, "four").await);
    assert!(s.key_states().is_empty());
    let chain = s.state.unscoped_audit().verify_chain().unwrap();
    assert!(chain.ok, "{chain:?}");
    s.stop().await;
}

/// A search by name covers what was sealed under each of three index keys, before a rewrap and
/// after it with the old version disabled, in the running server and in the next one.
#[tokio::test]
async fn a_search_covers_three_index_keys_after_a_rewrap() {
    let (d, kek) = with_versions();
    let s = Server::start(&d, enabled_store(&d), None).await;
    let (token, _) = s.root("alice-0001").await;
    for epoch in 1..=3 {
        if epoch > 1 {
            d.clock.advance(RingConfig::default().index_key_max_age);
        }
        assert!(s.may_read(&token, "x").await);
        let keys = "SELECT CAST(count(*) AS TEXT) FROM encryption_keys WHERE purpose = 'index'";
        assert_eq!(s.stored(keys), epoch.to_string());
    }
    // The decision and the result of each call.
    assert_eq!(s.found().await, 6);
    kek.wrap_with(2);
    let run = s.rewrap().await;
    assert!(matches!(run.end, End::Finished), "{run:?}");
    kek.allow_from(2);
    d.clock.advance(Duration::from_secs(301));
    assert_eq!(s.found().await, 6);
    let s = Server::start(&d, s.stop().await, None).await;
    assert_eq!(s.found().await, 6);
    assert_eq!(s.keys().state(), KeyState::Up);
    s.stop().await;
}

const ROUTE: &str = "/admin/encryption/rewrap";

impl Server {
    /// The seqs of the records of `tool` in the log.
    async fn records_of(&self, tool: &str) -> Vec<u64> {
        let (status, v) = self.admin(&format!("/admin/audit?tool={tool}"), None).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let seq = |e: &Value| e["seq"].as_u64().unwrap();
        v["entries"].as_array().unwrap().iter().map(seq).collect()
    }
}

/// The route does the keys in parts, each call from where the one before stopped. Who asked is in
/// the log before each part, and that all are done once, at the end.
#[tokio::test]
async fn the_route_wraps_the_keys_again_in_parts() {
    let (d, kek) = with_versions();
    let s = Server::start(&d, enabled_store(&d), None).await;
    s.root("alice-0001").await;
    kek.wrap_with(2);
    let rows = s.key_rows();
    assert!(rows > 2, "{rows} rows");
    let mut after = Value::Null;
    for n in 1..=rows {
        let body = json!({ "max_keys": 1, "after": after });
        let (status, v) = s.admin(ROUTE, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let state = if n < rows { "more_to_do" } else { "finished" };
        assert_eq!(v["state"], state, "{v}");
        assert_eq!(
            (&v["kek_version"], &v["rewrapped"], &v["left"]),
            (&json!(2), &json!(1), &json!(rows - n))
        );
        assert_eq!(v["not_rewrapped"], json!([]));
        assert_eq!(v["next"].is_null(), n == rows, "{v}");
        assert_eq!(s.records_of("admin.encryption.rewrap").await.len(), n);
        let done = s.records_of("encryption.rewrap").await.len();
        assert_eq!(done, usize::from(n == rows));
        after = v["next"].clone();
        let audit_id = v["audit_id"].as_str().unwrap();
        let (status, v) = s
            .admin(&format!("/admin/audit/records/{audit_id}"), None)
            .await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["entry"]["record"]["tool"], "admin.encryption.rewrap");
    }
    let asked = s.records_of("admin.encryption.rewrap").await;
    let done = s.records_of("encryption.rewrap").await;
    assert!(asked.iter().all(|seq| *seq < done[0]), "{asked:?} {done:?}");
    // Nothing is left, and only the call is recorded.
    let (status, v) = s.admin(ROUTE, Some(json!({}))).await;
    assert_eq!((status, &v["state"]), (StatusCode::OK, &json!("finished")));
    assert_eq!(v["rewrapped"], 0);
    assert_eq!(s.records_of("encryption.rewrap").await, done);
    kek.allow_from(2);
    d.clock.advance(Duration::from_secs(301));
    s.root("bob-0002").await;
    s.stop().await;
}

/// A call begins no key after half of the time that the server gives a request, and says where the
/// next one goes on.
#[tokio::test]
async fn a_call_of_the_route_ends_in_time() {
    let (d, kek) = with_versions();
    let change = |cfg: &mut Config| cfg.limits.request_timeout_seconds = 1;
    let s = Server::start_with(&d, enabled_store(&d), None, change).await;
    s.root("alice-0001").await;
    kek.wrap_with(2);
    let rows = s.key_rows();
    // The new wrapped key of each row is opened before it is stored.
    kek.on_unwrap(Some(Box::new(|| {
        std::thread::sleep(Duration::from_millis(600));
    })));
    let (status, v) = s.admin(ROUTE, Some(json!({}))).await;
    kek.on_unwrap(None);
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(
        (&v["state"], &v["rewrapped"], &v["left"]),
        (&json!("more_to_do"), &json!(1), &json!(rows - 1))
    );
    let (_, v) = s.admin(ROUTE, Some(json!({ "after": v["next"] }))).await;
    assert_eq!(
        (&v["state"], &v["rewrapped"]),
        (&json!("finished"), &json!(rows - 1))
    );
    s.stop().await;
}

/// A key that does not come back is named and stays, and the log does not say that it is done.
#[tokio::test]
async fn the_route_names_a_key_that_stays() {
    let (d, kek) = with_versions();
    let s = Server::start(&d, enabled_store(&d), None).await;
    d.clock.advance(Duration::from_secs(1));
    s.root("alice-0001").await;
    let first = "SELECT dek_id FROM encryption_keys WHERE purpose = 'dek' ORDER BY created_at \
                 LIMIT 1";
    let first = s.stored(first);
    let damage =
        format!("UPDATE encryption_keys SET wrapped = zeroblob(16) WHERE dek_id = '{first}'");
    assert_eq!(s.change(&damage), 1);
    kek.wrap_with(2);
    let (status, v) = s.admin(ROUTE, Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!((&v["state"], &v["left"]), (&json!("keys_left"), &json!(1)));
    let of = &v["not_rewrapped"][0];
    assert_eq!(
        (&of["key_id"], &of["kek_version"], &of["reason"]),
        (&json!(first), &json!(1), &json!("key_service"))
    );
    assert!(s.records_of("encryption.rewrap").await.is_empty());

    // In parts too, each call goes on after the one before, and the key that stays is met once.
    kek.wrap_with(3);
    let (mut after, mut named, rows) = (Value::Null, 0, s.key_rows());
    for n in 1..=rows {
        let body = json!({ "max_keys": 1, "after": after });
        let (_, v) = s.admin(ROUTE, Some(body)).await;
        let state = if n < rows { "more_to_do" } else { "keys_left" };
        assert_eq!(v["state"], state, "{n}: {v}");
        named += v["not_rewrapped"].as_array().unwrap().len();
        after = v["next"].clone();
    }
    assert_eq!(named, 1);
    s.stop().await;
}

/// A call that is refused changes no key: one that cannot be read, one while another runs, and one
/// in an outage of the key service, after which the next goes on.
#[tokio::test]
async fn a_refused_call_wraps_nothing_again() {
    let (d, kek) = with_versions();
    let s = Server::start(&d, enabled_store(&d), None).await;
    s.root("alice-0001").await;
    kek.wrap_with(2);
    for body in [
        json!({ "max_keys": 0 }),
        json!({ "max_keys": -1 }),
        json!({ "after": "" }),
        json!({ "after": "dek-1 or more" }),
        json!({ "after": "d".repeat(65) }),
        json!({ "all": true }),
        json!([]),
    ] {
        let (status, v) = s.admin(ROUTE, Some(body.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {v}");
        assert_eq!(v["error"], "invalid_request", "{body}: {v}");
    }
    let state = s.state.clone();
    let (begun, wait) = std::sync::mpsc::channel();
    let (end, ends) = std::sync::mpsc::channel::<()>();
    let other = std::thread::spawn(move || {
        let _turn = state.encryption().rewrap_turn().unwrap().unwrap();
        begun.send(()).unwrap();
        ends.recv().unwrap();
    });
    wait.recv().unwrap();
    let (status, v) = s.admin(ROUTE, Some(json!({}))).await;
    assert_eq!(
        (status, &v["error"]),
        (StatusCode::CONFLICT, &json!("rewrap_in_progress"))
    );
    end.send(()).unwrap();
    other.join().unwrap();
    assert!(s.records_of("admin.encryption.rewrap").await.is_empty());

    // Out for so long that no record can be sealed either: nothing is begun.
    kek.fail_all(Some(attenuo_kms::WrapErrorKind::Unavailable));
    d.clock.advance(Duration::from_secs(3600));
    let (status, v) = s.admin(ROUTE, Some(json!({}))).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(v["code"], "admin_action_not_audited", "{v}");
    kek.fail_all(None);
    d.clock.advance(attenuo_kms::RETRY_PAUSE);
    s.root("bob-0002").await;

    kek.fail_all(Some(attenuo_kms::WrapErrorKind::Unavailable));
    let (status, v) = s.admin(ROUTE, Some(json!({}))).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(v["code"], "encryption_key_unavailable", "{v}");
    let of_first = "SELECT CAST(count(*) AS TEXT) FROM encryption_keys WHERE kek_version = 1";
    assert_eq!(s.stored(of_first), s.key_rows().to_string());
    kek.fail_all(None);
    d.clock.advance(attenuo_kms::RETRY_PAUSE);
    // One call does them all, as long as it has time.
    let rows = s.key_rows();
    assert!(rows > 2, "{rows} rows");
    let (status, v) = s.admin(ROUTE, Some(json!({}))).await;
    assert_eq!((status, &v["state"]), (StatusCode::OK, &json!("finished")));
    assert_eq!(v["rewrapped"], rows);
    s.stop().await;
}
