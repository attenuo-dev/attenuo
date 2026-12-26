//! What each chain is owed at the checkpoint sink, sent by [`crate::sink::owed`] after a
//! takeover and in the term served.

use std::sync::atomic::Ordering;

use attenuo_core::tenant::PLATFORM;

use super::*;
use crate::cluster::Job;
use crate::sink::owed::{owed_ticks, Pace};

/// Often enough for a test to see several runs.
const OFTEN: Pace = Pace {
    every: Duration::from_millis(100),
    settle: Duration::from_secs(10),
    page: 256,
    record: Duration::from_secs(5),
};

/// The job, running on a node as the server runs it.
struct Running {
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Running {
    fn on(node: &Node, pace: Pace) -> Self {
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let state = Arc::clone(node.state());
        let task = tokio::spawn(owed_ticks(state, pace, async move {
            let _ = stopped.await;
        }));
        Self { stop, task }
    }

    /// Stop the job; it ends at once, whatever it waits for.
    async fn end(self) {
        let _ = self.stop.send(());
        tokio::time::timeout(Duration::from_secs(5), self.task)
            .await
            .expect("the job went on after the stop")
            .unwrap();
    }
}

/// Wait until the job has begun `n` more runs on `node`.
async fn more_runs(node: &Node, n: u64) {
    let runs = || node.state().leadership.counters().job_runs(Job::SinkOwed);
    let (until, deadline) = (runs() + n, Instant::now() + Duration::from_secs(30));
    while runs() < until {
        assert!(Instant::now() < deadline, "{} runs of {until}", runs());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The checkpoints of `tenant`'s chain the sink took, by seq, in the order it took them.
fn sent(reference: &Reference, tenant: &str) -> Vec<u64> {
    let tenant = Some(tenant).filter(|t| *t != "default");
    let got = reference.got.lock().unwrap();
    got.iter()
        .flat_map(|b| std::str::from_utf8(b).unwrap().lines())
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .filter(|v| v["checkpoint"]["tenant"].as_str() == tenant)
        .filter_map(|v| v["checkpoint"]["seq"].as_u64())
        .collect()
}

/// The newest checkpoint of the platform chain that `node`'s log holds.
async fn platform_signed(node: &Node) -> u64 {
    let state = Arc::clone(node.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    let read = state.blocking(|s| {
        let platform = attenuo_core::TenantId::platform();
        let log = s.unscoped_audit();
        let signed = log.chain_checkpoints_before(&platform, u64::MAX, 1);
        signed.unwrap()[0].seq
    });
    crate::cluster::scoped(Some(crate::cluster::Scope::Term { term, epoch }), read).await
}

/// The leader `a` signs a checkpoint of each of `tenants` (and of the platform chain) while the
/// sink refuses everything, and stops; `b` leads after it, and the sink takes what it is sent.
/// `before` runs on `a` just before it stops.
async fn handed_over(
    db: &Db,
    reference: &Reference,
    url: &str,
    tenants: &'static [&'static str],
    before: impl AsyncFnOnce(&Node),
) -> Node {
    for t in tenants.iter().filter(|t| **t != "default") {
        db.write_tenant(t, "");
        db.write_key(t, &new_key());
    }
    let a = db.start("a", url).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    reference.refuse.store(true, Ordering::SeqCst);
    for signed in three_records_in(&a, tenants).await {
        signed.unwrap();
    }
    timer_run(&a).await;
    before(&a).await;
    let b = db.start("b", url).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.eventually_serving().await, Some(2));
    for t in tenants {
        assert_eq!(sent(reference, t), [0_u64; 0], "{t}");
    }
    reference.refuse.store(false, Ordering::SeqCst);
    b
}

/// A new leader ships the newest checkpoint of each chain that no node delivered: of a tenant's
/// chain and the default chain, both idle since, and of the platform chain, whose checkpoint
/// may have been signed inside the takeover. Each delivery is recorded, and each is sent once,
/// however often the job runs. The sink then holds what the log signed: a database that loses
/// the end of the idle chain, its records of deliveries included, is refused at the next start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_leader_ships_what_each_idle_chain_is_owed() {
    let Some(db) = Db::new("a_new_leader_ships_what_each_idle_chain_is_owed").await else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    let b = handed_over(&db, &reference, &url, &["acme", "default"], async |_| {}).await;
    let platform = platform_signed(&b).await;
    let job = Running::on(&b, OFTEN);
    delivered_on(&b, "acme", 3).await;
    delivered_on(&b, "default", 4).await;
    delivered_on(&b, PLATFORM, platform).await;
    more_runs(&b, 3).await;
    assert_eq!(sent(&reference, "acme"), [3]);
    assert_eq!(sent(&reference, "default"), [4]);
    let of_platform = sent(&reference, PLATFORM);
    let newest = of_platform.iter().filter(|s| **s == platform).count();
    assert_eq!(newest, 1, "{of_platform:?}");
    job.end().await;
    drop(b);

    db.admin
        .execute_batch(
            "SET session_replication_role = replica; \
             DELETE FROM checkpoint_deliveries WHERE chain = 'acme'; \
             DELETE FROM tenant_checkpoints WHERE tenant = 'acme' AND seq > 1; \
             DELETE FROM tenant_audit WHERE tenant = 'acme' AND seq > 1; \
             UPDATE tenant_audit_heads SET seq = 1, entry_hash = (SELECT entry_hash FROM \
             tenant_audit WHERE tenant = 'acme' AND seq = 1) WHERE tenant = 'acme'; \
             SET session_replication_role = origin",
        )
        .unwrap();
    db.run_out();
    let err = format!("{:#}", db.start("c", &url).await.err().expect("refused"));
    assert!(err.contains(crate::rollback::ROLLBACK_DETECTED), "{err}");
    assert!(err.contains("tenant `acme`"), "{err}");
}

/// Prune acme's chain through 3 on the leader `a`: its record is at 4, and is signed.
async fn prune_acme(a: &Node) {
    let (term, epoch) = a.state().leadership.serving().expect("the node serves");
    let done = a.state().blocking(|s| {
        let acme = attenuo_core::TenantId::parse("acme").unwrap();
        let log = s.unscoped_audit();
        let limits = attenuo_audit::PruneLimits {
            min_age: time::Duration::ZERO,
            sink: None,
            now: s.now(),
        };
        let record = |arguments: &Value| {
            crate::routes::admin_record(
                &crate::operators::AdminIdentity::legacy(),
                attenuo_audit::PRUNE_TOOL,
                attenuo_core::Decision::Allow,
                crate::routes::REASON_ADMIN_ACTION,
                Vec::new(),
                arguments.clone(),
                s.now(),
            )
        };
        let chain = log.chain_retention(&acme).unwrap();
        chain
            .prune_through_expecting(3, None, &Default::default(), &limits, &record)
            .unwrap();
        while !chain.prune_step(100).unwrap().done {}
        log.chain_checkpoint_signed(&acme, s.now()).unwrap().seq
    });
    let scope = crate::cluster::Scope::Term { term, epoch };
    assert_eq!(crate::cluster::scoped(Some(scope), done).await, 4);
}

/// The anchors and checkpoints of acme's chain the sink took, in order.
fn sent_of_acme(reference: &Reference) -> Vec<(&'static str, Value)> {
    let got = reference.got.lock().unwrap();
    got.iter()
        .map(|b| serde_json::from_slice::<Value>(b).unwrap())
        .filter_map(|v| {
            ["anchor", "checkpoint"].into_iter().find_map(|kind| {
                let seq = if kind == "anchor" {
                    "through_seq"
                } else {
                    "seq"
                };
                (v[kind]["tenant"] == "acme").then(|| (kind, v[kind][seq].clone()))
            })
        })
        .collect()
}

/// A new leader ships the anchor of a prune of a tenant's chain that no node delivered, once,
/// before the checkpoint after it, and marks it as shipped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_leader_ships_the_anchor_of_a_tenants_prune() {
    let Some(db) = Db::new("a_new_leader_ships_the_anchor_of_a_tenants_prune").await else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    let b = handed_over(&db, &reference, &url, &["acme"], prune_acme).await;
    let shipped = "SELECT count(*) FROM tenant_audit_anchors \
                   WHERE tenant = 'acme' AND through_seq = 3 AND shipped_at IS NOT NULL";
    assert_eq!(db.count(shipped), 0);
    let job = Running::on(&b, OFTEN);
    delivered_on(&b, "acme", 4).await;
    more_runs(&b, 3).await;
    assert_eq!(db.count(shipped), 1);
    let of_acme = sent_of_acme(&reference);
    assert_eq!(of_acme, [("anchor", json!(3)), ("checkpoint", json!(4))]);
    job.end().await;
}

/// The signer of a new leader can hand over a checkpoint of a tenant's chain before the job
/// that ships what is owed has looked at the chain: here that job does not run at all. The
/// anchor that the last leader left goes before it all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_leaders_first_checkpoint_goes_after_the_anchor_the_last_one_left() {
    let Some(db) =
        Db::new("a_new_leaders_first_checkpoint_goes_after_the_anchor_the_last_one_left").await
    else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    let b = handed_over(&db, &reference, &url, &["acme"], prune_acme).await;
    for signed in three_records_in(&b, &["acme"]).await {
        signed.unwrap();
    }
    timer_run(&b).await;
    delivered_on(&b, "acme", 7).await;
    let of_acme = sent_of_acme(&reference);
    assert_eq!(of_acme[0], ("anchor", json!(3)), "{of_acme:?}");
    let anchors = of_acme.iter().filter(|(kind, _)| *kind == "anchor").count();
    assert_eq!(anchors, 1, "{of_acme:?}");
}

/// The read of the anchors is refused while something else holds the store connection of the
/// deliveries. The lane then sends nothing, reads again, and the anchor still goes first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lane_refused_a_connection_reads_again_before_it_sends() {
    let test = "a_lane_refused_a_connection_reads_again_before_it_sends";
    let Some(mut db) = Db::new(test).await else {
        return;
    };
    db.config.checkout_timeout = Duration::from_millis(300);
    let (reference, _sink, url) = Reference::start().await;
    let b = handed_over(&db, &reference, &url, &["acme"], prune_acme).await;
    let audit = Arc::clone(b.state().unscoped_audit());
    // Of the kinds in the order of `BackgroundJob::ALL`, the second.
    let held = tokio::task::block_in_place(|| {
        let store = audit.postgres().store();
        store.hold_job_connections().into_iter().nth(1).unwrap()
    });
    let refused = || {
        let jobs = audit.chain_shares().job_connections();
        jobs.refusals(attenuo_audit::BackgroundJob::Delivery)
    };
    for signed in three_records_in(&b, &["acme"]).await {
        signed.unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    while refused() < 2 {
        assert!(Instant::now() < deadline, "refused {} times", refused());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(sent_of_acme(&reference), [], "sent before a read");
    tokio::task::block_in_place(|| drop(held));
    delivered_on(&b, "acme", 7).await;
    let of_acme = sent_of_acme(&reference);
    assert_eq!(of_acme[0], ("anchor", json!(3)), "{of_acme:?}");
}

/// A database that fails the read of all the lanes that share it holds each of them back, and
/// the anchor still goes first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lane_whose_shared_read_failed_reads_again_before_it_sends() {
    let test = "a_lane_whose_shared_read_failed_reads_again_before_it_sends";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    let b = handed_over(&db, &reference, &url, &["acme"], prune_acme).await;
    let rename = |from: &str, to: &str| {
        db.admin
            .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
            .unwrap();
    };
    rename("checkpoint_deliveries", "away");
    for signed in three_records_in(&b, &["acme"]).await {
        signed.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(sent_of_acme(&reference), [], "sent before a read");
    rename("away", "checkpoint_deliveries");
    delivered_on(&b, "acme", 7).await;
    let of_acme = sent_of_acme(&reference);
    assert_eq!(of_acme[0], ("anchor", json!(3)), "{of_acme:?}");
}

/// Nothing of a tenant that is not served is shipped. Once it is served again, in the same
/// term, its chain is shipped what it is owed, though it gets no new entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_served_again_is_shipped_what_it_is_owed() {
    let Some(db) = Db::new("a_tenant_served_again_is_shipped_what_it_is_owed").await else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    let away = async |a: &Node| {
        db.write_tenant("acme", "enabled = false\n");
        reload_tenants_on(a).await.unwrap();
    };
    let b = handed_over(&db, &reference, &url, &["acme"], away).await;
    let job = Running::on(&b, OFTEN);
    more_runs(&b, 3).await;
    assert_eq!(sent(&reference, "acme"), [0_u64; 0], "shipped while off");
    db.write_tenant("acme", "");
    reload_tenants_on(&b).await.unwrap();
    assert_eq!(chain_head_on(&b, "acme").await.seq, 3, "an idle chain");
    delivered_on(&b, "acme", 3).await;
    job.end().await;
}

/// A read of what is owed that the database fails is tried again at the next run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_read_of_what_is_owed_is_tried_again() {
    let Some(db) = Db::new("a_failed_read_of_what_is_owed_is_tried_again").await else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    let b = handed_over(&db, &reference, &url, &["acme"], async |_| {}).await;
    let rename = |from: &str, to: &str| {
        db.admin
            .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
            .unwrap();
    };
    rename("tenant_checkpoints", "away");
    let job = Running::on(&b, OFTEN);
    more_runs(&b, 2).await;
    assert_eq!(sent(&reference, "acme"), [0_u64; 0]);
    rename("away", "tenant_checkpoints");
    delivered_on(&b, "acme", 3).await;
    job.end().await;
}

/// The next chains wait for what the last ones were owed to be delivered, but not without end:
/// a receiver that goes on refusing one chain does not keep the others from being shipped. A
/// stop ends the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_waits_for_the_last_one_but_not_without_end() {
    for case in ["delivered", "refused", "stopped"] {
        let Some(db) = Db::new("a_page_waits_for_the_last_one_but_not_without_end").await else {
            return;
        };
        let (reference, _sink, url) = Reference::start().await;
        let b = handed_over(&db, &reference, &url, &["acme", "beta"], async |_| {}).await;
        *reference.refuse_of.lock().unwrap() = Some("acme".into());
        let settle = if case == "refused" { 300 } else { 600_000 };
        let pace = Pace {
            every: Duration::from_secs(600),
            settle: Duration::from_millis(settle),
            page: 1,
            ..OFTEN
        };
        let job = Running::on(&b, pace);
        if case != "refused" {
            let deadline = Instant::now() + Duration::from_secs(30);
            while reference.refused.load(Ordering::SeqCst) == 0 {
                assert!(Instant::now() < deadline, "acme was not tried");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(sent(&reference, "beta"), [0_u64; 0], "beta did not wait");
        }
        if case == "delivered" {
            *reference.refuse_of.lock().unwrap() = None;
            delivered_on(&b, "acme", 3).await;
        }
        if case != "stopped" {
            delivered_on(&b, "beta", 3).await;
        }
        assert_eq!(
            sent(&reference, "acme").len(),
            usize::from(case == "delivered")
        );
        job.end().await;
    }
}
