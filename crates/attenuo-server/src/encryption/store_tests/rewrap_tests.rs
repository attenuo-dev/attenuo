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
