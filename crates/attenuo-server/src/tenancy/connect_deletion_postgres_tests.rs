//! An operator's delete of a user's connections on Postgres, through the route, with sealed values
//! and two nodes.

use super::*;
use crate::cluster::Role;
use crate::encryption::cluster_tests::{enable, leader};
use crate::encryption::of_server::TestKeys;
use crate::encryption::store_tests::server_tests::KeyFile;
use crate::encryption::store_tests::Deployment;
use crate::tenancy::cluster_tests::{Db, Node};

async fn node(it: &Flows, db: &Db, d: &Deployment, name: &str) -> Node {
    let mut cfg = it.bed.f.config.clone();
    cfg.tenancy = None;
    cfg.encryption = d.section.clone();
    let own = Config::load(&db.dir.path().join("attenuo.toml")).unwrap();
    cfg.issuer.private_key_pem_path = own.issuer.private_key_pem_path;
    let storage = crate::state::Storage::Postgres {
        config: Box::new(db.config.clone()),
        leader: leader(name),
        checks: None,
    };
    let keys = TestKeys {
        clock: Some(d.clock.clone()),
        wrapper: d.service.clone(),
    };
    let clock = it.bed.clock.clone();
    let state = tokio::task::spawn_blocking(move || {
        AppState::from_config_accepting_encryption_for_tests(&cfg, clock, storage, keys, None)
            .map(Arc::new)
    });
    let state = state.await.unwrap().expect("a node");
    crate::takeover::install(&state);
    state.leadership.pause_ticks(true);
    Node { state: Some(state) }
}

/// A standby deletes nothing. The leader deletes the rows of one user. While the table is locked for
/// longer than the store waits the answer is an error, and the row goes later. A node that is
/// deposed while its delete waits deletes nothing, and the same call to the next leader does.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn an_operator_deletes_the_connections_of_a_user_on_postgres() {
    let Some(db) = Db::new("connections_delete").await else {
        return;
    };
    let key = KeyFile::new();
    let d = key.deployment();
    enable(&db, &d).await;
    let mut it = Flows::new().await;
    let a = node(&it, &db, &d, "a").await;
    let b = node(&it, &db, &d, "b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(a.ready().await, Some(2));
    assert_eq!(b.tick().await, Role::Standby);
    it.bed.state = a.state().clone();
    it.bed.app = it.bed.f.router(a.state());
    let rows = || {
        let count = "SELECT count(*) FROM user_connections";
        tokio::task::block_in_place(|| db.admin.with_raw_tx(|tx| tx.value_i64(count))).unwrap()
    };
    let mut bob = it.signed_in("default", BOB).await;
    it.connect(&mut bob, "default").await;
    let mut alice = it.signed_in("default", ALICE).await;
    it.connect(&mut alice, "default").await;

    let standby = it.bed.f.router(b.state());
    let token = role_token("default", "admin");
    let answer = ask_as(&standby, "default", Some(&token), it.user(ALICE)).await;
    assert_eq!(answer.code(), "not_leader");
    assert_eq!(rows(), 2);
    let answer = it.delete_all("default", ALICE).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.json());
    assert_eq!(answer.json()["deleted"], 1);
    assert_eq!(rows(), 1);
    it.ended(1).await;
    assert!(it.opened("default", BOB).await.is_some());

    let mut alice = it.signed_in("default", ALICE).await;
    it.connect(&mut alice, "default").await;
    let sql = |sql: &str| {
        let schema = format!("\"{}\"", db.config.schema);
        let sql = sql.replace("$S", &schema);
        tokio::task::block_in_place(|| db.admin.with_raw_tx(|tx| tx.batch(&sql))).unwrap();
    };
    sql(
        "CREATE FUNCTION $S.stays() RETURNS trigger LANGUAGE plpgsql AS \
         $f$ BEGIN RAISE EXCEPTION 'full'; END $f$; \
         CREATE TRIGGER stays BEFORE DELETE ON $S.user_connections FOR EACH ROW \
         EXECUTE FUNCTION $S.stays()",
    );
    let answer = it.delete_all("default", ALICE).await;
    assert!(answer.status.is_server_error(), "{}", answer.json());
    assert_eq!(rows(), 2);
    sql("DROP TRIGGER stays ON $S.user_connections");
    until("the row goes", async || {
        assert_eq!(a.tick().await, Role::Leader { epoch: 2 });
        rows() == 1
    })
    .await;
    it.ended(2).await;
    assert!(it.opened("default", ALICE).await.is_none());
    until("the entry goes", async || {
        !it.is_closed("default", ALICE).await
    })
    .await;

    assert_eq!(a.tick().await, Role::Leader { epoch: 2 });
    let mut alice = it.signed_in("default", ALICE).await;
    it.connect(&mut alice, "default").await;
    let place = it.has_place("default", ALICE).await;
    let deleting = it.deleting_all("default", ALICE);
    until("it began", async || it.is_closed("default", ALICE).await).await;
    tokio::task::block_in_place(|| db.run_out());
    assert_eq!(b.tick().await, Role::Leader { epoch: 3 });
    assert_eq!(b.ready().await, Some(3));
    drop(place);
    let answer = deleting.await.unwrap();
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(rows(), 2);
    it.ended(2).await;
    it.bed.state = b.state().clone();
    it.bed.app = it.bed.f.router(b.state());
    assert!(!it.bed.is_in(&alice, "default").await);
    let answer = it.delete_all("default", ALICE).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.json());
    assert_eq!(rows(), 1);
    it.ended(3).await;
}
