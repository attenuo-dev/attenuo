//! The database's own rules for the leader rows (ADR-0037 section 2; plan PR 7a), shown with
//! raw SQL as the runtime role: what a login that holds the runtime credential but skips the
//! store's code can and cannot do. Each test runs on a schema of its own and needs the roles
//! of `roles.sql`; none sleeps: a waiter is shown waiting (`wait_blocked`).

use std::sync::mpsc;

use attenuo_audit::{AuditError, LeaderRole, LeaseRegistry};
use attenuo_core::LeaseId;

use crate::audit::roles_ready;
use crate::cluster::{fenced, leader, refused, resources_row, Bare};
use crate::{base, hold, sqlstate, wait_blocked};

/// A schema led by node `a` at epoch 1 with a live lease of 30 s, or `None` when the test
/// does not run.
fn led(test: &str) -> Option<(Bare, attenuo_audit::LeaderLease)> {
    let config = base(test)?;
    if !roles_ready(test, &config) {
        return None;
    }
    let db = Bare::new(test).unwrap();
    let mut a = db.lease("a", 30_000, 1_000, 1_000);
    assert_eq!(a.tick().unwrap(), leader(1));
    Some((db, a))
}

/// Run `stmts` as the runtime role in one `READ COMMITTED` transaction of its own (a real
/// `BEGIN`, so `SAVEPOINT` and `SET CONSTRAINTS` work), committed at the end.
fn runtime(db: &Bare, stmts: &str) -> Result<(), AuditError> {
    db.admin
        .with_raw_tx(|tx| tx.batch(&format!("SET LOCAL ROLE attenuo_runtime; {stmts}")))
}

/// An audit row past the head, of epoch `epoch` (an SQL expression).
fn row(epoch: &str) -> String {
    format!(
        "INSERT INTO audit (seq, prev_hash, entry_hash, record_id, at, decision, reason, \
         originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
         arguments_digest, session_id, policy_ids, record_json, kind, chain_id, epoch) \
         SELECT x.s, x.p, audit_entry_hash(x.s, x.p, x.j), 'r' || x.s, x.j::json ->> 'at', \
         'allow', 'r', 's', '[]', 0, 'd', '[]', 'srv', 'tool', 'ad', NULL, '[]', x.j, \
         'decision', NULL, ({epoch}) FROM (SELECT h.seq + 1 AS s, h.entry_hash AS p, \
         '{{\"at\":\"2026-10-22T21:00:00Z\",\"id\":\"r' || (h.seq + 1) || '\"}}' AS j \
         FROM audit_head h) x;"
    )
}

/// The head moved over the newest row, at that row's epoch.
const HEAD: &str = "UPDATE audit_head SET seq = a.seq, entry_hash = a.entry_hash, \
    epoch = a.epoch FROM (SELECT seq, entry_hash, epoch FROM audit ORDER BY seq DESC LIMIT 1) a \
    WHERE id = 1;";

/// A release of the lease and a takeover by `node`, one epoch up, in the same transaction:
/// what the runtime role may do even to a live lease.
fn take(node: &str) -> String {
    format!(
        "UPDATE cluster_lease SET lease_until = '-infinity'; \
         UPDATE cluster_lease SET node_id = '{node}', epoch = epoch + 1, \
         lease_until = now() + interval '50 seconds'; \
         UPDATE cluster_epoch SET epoch = epoch + 1, node_id = '{node}';"
    )
}

/// Every commit check run early, except the one that the two leader rows agree, which a
/// takeover in steps must leave to the commit (else its first step is refused).
const EARLY: &str = "SET CONSTRAINTS ALL IMMEDIATE; \
    SET CONSTRAINTS cluster_lease_agrees, cluster_epoch_agrees DEFERRED;";

const MOVED: &str = "no takeover in a transaction that moved the audit head";

/// How many rows the audit log holds.
fn rows(db: &Bare) -> i64 {
    db.value("SELECT count(*) FROM audit")
}

const MOVED_TENANT: &str = "no takeover in a transaction that moved a tenant's audit head";

/// The chain of tenant `t` started (its `chain_meta` row and its head at genesis), as the
/// store's first append makes it, at the leader epoch.
fn start_tenant(t: &str) -> String {
    format!(
        "INSERT INTO chain_meta VALUES ('{t}', 2, 1); \
         INSERT INTO tenant_audit_heads (tenant, seq, entry_hash, epoch) \
         VALUES ('{t}', 0, tenant_genesis('{t}'), (SELECT epoch FROM cluster_epoch));"
    )
}

/// A row of tenant `t`'s chain past its head, of the leader epoch, and the head moved over it.
fn tenant_append(t: &str) -> String {
    format!(
        "INSERT INTO tenant_audit (tenant, seq, prev_hash, entry_hash, record_id, at, decision, \
         reason, originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
         arguments_digest, session_id, policy_ids, record_json, kind, chain_id, epoch) \
         SELECT '{t}', x.s, x.p, audit_entry_hash(x.s, x.p, x.j), 'r' || x.s, \
         x.j::json ->> 'at', 'allow', 'r', 's', '[]', 0, 'd', '[]', 'srv', 'tool', 'ad', NULL, \
         '[]', x.j, 'decision', NULL, (SELECT epoch FROM cluster_epoch) FROM (SELECT \
         h.seq + 1 AS s, h.entry_hash AS p, '{{\"at\":\"2026-10-22T21:00:00Z\",\"id\":\"r' \
         || (h.seq + 1) || '\",\"tenant\":\"{t}\"}}' AS j FROM tenant_audit_heads h \
         WHERE h.tenant = '{t}') x; \
         UPDATE tenant_audit_heads SET seq = a.seq, entry_hash = a.entry_hash, epoch = a.epoch \
         FROM (SELECT seq, entry_hash, epoch FROM tenant_audit WHERE tenant = '{t}' \
         ORDER BY seq DESC LIMIT 1) a WHERE tenant = '{t}';"
    )
}

/// As for the default chain's head: a transaction of a tenant that moved its own chain's head
/// cannot then raise the epoch, even after it switched to another tenant (whose rows hide the
/// head it moved) or to no tenant, or ran its commit checks early. A transaction that moved
/// no head takes over. Nothing is written by the refused ones.
#[test]
fn a_transaction_that_moved_a_tenant_head_cannot_take_over() {
    let Some((db, _a)) = led("a_transaction_that_moved_a_tenant_head_cannot_take_over") else {
        return;
    };
    let tenant = |t: &str| format!("SET LOCAL attenuo.tenant = '{t}';");
    runtime(
        &db,
        &format!(
            "{} {} {}",
            tenant("aa"),
            start_tenant("aa"),
            tenant_append("aa")
        ),
    )
    .unwrap();
    let rows = || db.value("SELECT count(*) FROM tenant_audit");
    assert_eq!(rows(), 1);
    let (append, t) = (tenant_append("aa"), take("evil"));
    for (case, stmts) in [
        ("plain", format!("{} {append} {t}", tenant("aa"))),
        (
            "checks run early",
            format!("{} {append} {EARLY} {t}", tenant("aa")),
        ),
        (
            "another tenant set before the takeover",
            format!("{} {append} {} {t}", tenant("aa"), tenant("bb")),
        ),
        (
            "no tenant set before the takeover",
            format!(
                "{} {append} SET LOCAL attenuo.tenant TO DEFAULT; {t}",
                tenant("aa")
            ),
        ),
    ] {
        let err = runtime(&db, &stmts).expect_err(case);
        assert_eq!(sqlstate(&err).as_deref(), Some("P0001"), "{case}: {err}");
        assert!(err.to_string().contains(MOVED_TENANT), "{case}: {err}");
    }
    assert_eq!(rows(), 1);
    // A transaction that started a chain (its head at genesis) but moved no head takes over,
    // and the scope the guard reads in is put back: the tenant's transaction is still its own
    // after the check passed.
    runtime(
        &db,
        &format!(
            "{} {} {t} DO $s$ BEGIN IF current_setting('attenuo.scope', true) IS DISTINCT FROM '' \
             AND current_setting('attenuo.scope', true) IS NOT NULL THEN \
             RAISE EXCEPTION 'scope left as %', current_setting('attenuo.scope', true); \
             END IF; END $s$;",
            tenant("cc"),
            start_tenant("cc")
        ),
    )
    .unwrap();
    assert_eq!(rows(), 1);
}

/// A transaction that wrote audit rows of the epoch and moved the head over them cannot then
/// raise the epoch itself, however it orders its commit checks: run early (`SET CONSTRAINTS
/// ... IMMEDIATE`, all or by name, deferred again or not), moved inside a savepoint, in one
/// statement, or with `seq_xid` set by hand. A head moved inside a savepoint rolled back does
/// not count, and the row it covered then fails at commit. Nothing is written by any of them.
#[test]
fn a_transaction_that_moved_the_head_cannot_take_over() {
    let Some((db, a)) = led("a_transaction_that_moved_the_head_cannot_take_over") else {
        return;
    };
    let me = "(SELECT epoch FROM cluster_epoch)";
    let (r, t) = (row(me), take("evil"));
    // An append committed first, so `seq_xid` names an earlier transaction, as it will in use.
    runtime(&db, &format!("{r} {HEAD}")).unwrap();
    for (case, stmts) in [
        ("plain", format!("{r} {HEAD} {t}")),
        ("checks run early", format!("{r} {HEAD} {EARLY} {t}")),
        (
            "checks run early, then deferred again",
            format!("{r} {HEAD} SET CONSTRAINTS ALL IMMEDIATE; SET CONSTRAINTS ALL DEFERRED; {t}"),
        ),
        (
            "named checks run early",
            format!(
                "{r} {HEAD} SET CONSTRAINTS audit_head_covers, audit_head_names_the_top \
                 IMMEDIATE; {t}"
            ),
        ),
        (
            "named checks run early, head relabelled after",
            format!(
                "{r} {HEAD} SET CONSTRAINTS audit_head_covers, audit_head_names_the_top \
                 IMMEDIATE; {t} \
                 UPDATE audit_head SET epoch = {me}; {}",
                row(me)
            ),
        ),
        (
            "head moved in a savepoint released",
            format!("SAVEPOINT s; {r} {HEAD} {EARLY} RELEASE SAVEPOINT s; {t}"),
        ),
        (
            "head moved in a nested savepoint",
            format!(
                "SAVEPOINT s; SAVEPOINT s2; {r} {HEAD} RELEASE SAVEPOINT s2; \
                 {EARLY} {t}"
            ),
        ),
        (
            "seq_xid set by hand with the move",
            format!(
                "{r} UPDATE audit_head SET seq = a.seq, entry_hash = a.entry_hash, \
                 epoch = a.epoch, seq_xid = NULL FROM (SELECT seq, entry_hash, epoch FROM audit \
                 ORDER BY seq DESC LIMIT 1) a WHERE id = 1; \
                 UPDATE audit_head SET seq_xid = '1'; {EARLY} {t}"
            ),
        ),
    ] {
        let err = runtime(&db, &stmts).expect_err(case);
        assert_eq!(sqlstate(&err).as_deref(), Some("P0001"), "{case}: {err}");
        assert!(err.to_string().contains(MOVED), "{case}: {err}");
    }
    // The head and the takeover in one statement: refused too (by this rule or at commit).
    let one = format!(
        "UPDATE cluster_lease SET lease_until = '-infinity'; \
         WITH l AS (UPDATE cluster_lease SET node_id = 'evil', epoch = epoch + 1, \
         lease_until = now() + interval '50 seconds' RETURNING epoch), \
         r AS (INSERT INTO audit (seq, prev_hash, entry_hash, record_id, at, decision, reason, \
         originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
         arguments_digest, session_id, policy_ids, record_json, kind, chain_id, epoch) \
         SELECT x.s, x.p, audit_entry_hash(x.s, x.p, x.j), 'r' || x.s, x.j::json ->> 'at', \
         'allow', 'r', 's', '[]', 0, 'd', '[]', 'srv', 'tool', 'ad', NULL, '[]', x.j, \
         'decision', NULL, {me} FROM (SELECT h.seq + 1 AS s, h.entry_hash AS p, \
         '{{\"at\":\"2026-10-22T21:00:00Z\",\"id\":\"r' || (h.seq + 1) || '\"}}' AS j \
         FROM audit_head h) x RETURNING seq, entry_hash, epoch), \
         h AS (UPDATE audit_head SET seq = r.seq, entry_hash = r.entry_hash, epoch = r.epoch \
         FROM r WHERE id = 1 RETURNING 1) \
         UPDATE cluster_epoch SET epoch = epoch + 1, node_id = 'evil' \
         WHERE (SELECT count(*) FROM l) + (SELECT count(*) FROM h) >= 0; {EARLY}"
    );
    let err = runtime(&db, &one).expect_err("one statement");
    assert_eq!(sqlstate(&err).as_deref(), Some("P0001"), "{err}");
    // A head moved in a savepoint rolled back: `seq_xid` goes back with it, so the takeover
    // passes this rule, but the row the head covered no longer has it at commit.
    let err = runtime(
        &db,
        &format!(
            "{r} SAVEPOINT s; {HEAD} SET CONSTRAINTS ALL IMMEDIATE; ROLLBACK TO SAVEPOINT s; {t}"
        ),
    )
    .expect_err("savepoint rolled back");
    assert_eq!(sqlstate(&err).as_deref(), Some("P0001"), "{err}");
    assert!(err.to_string().contains("audit"), "{err}");
    // A row of the old epoch, then the takeover, then the head moved over the row at the new
    // epoch: the takeover passes this rule (the head had not moved), but the row is not of the
    // leader epoch at commit.
    let err = runtime(
        &db,
        &format!(
            "{r} {t} UPDATE audit_head SET seq = a.seq, entry_hash = a.entry_hash, epoch = {me} \
             FROM (SELECT seq, entry_hash FROM audit ORDER BY seq DESC LIMIT 1) a WHERE id = 1;"
        ),
    )
    .expect_err("row, takeover, head");
    assert!(
        err.to_string().contains("not the leader epoch at commit"),
        "{err}"
    );
    assert_eq!(rows(&db), 1);
    assert!(db.rows_are(a.node_id(), 1));
    // `seq_xid` is not the caller's to set: an update that leaves the head where it is keeps
    // the value it had.
    let before = db.value("SELECT coalesce(seq_xid::text::bigint, -1) FROM audit_head");
    runtime(&db, "UPDATE audit_head SET seq_xid = '12345'").unwrap();
    runtime(&db, "UPDATE audit_head SET seq_xid = NULL").unwrap();
    assert_eq!(
        db.value("SELECT coalesce(seq_xid::text::bigint, -1) FROM audit_head"),
        before
    );
}

/// The other order is allowed: a takeover, then audit rows of the new epoch, in the same
/// transaction (as the new leader's first record may be written with its takeover) or in a
/// later one. A takeover in a transaction after the one that moved the head is allowed too.
#[test]
fn a_takeover_then_an_append_commits() {
    let Some((db, mut a)) = led("a_takeover_then_an_append_commits") else {
        return;
    };
    let me = "(SELECT epoch FROM cluster_epoch)";
    runtime(&db, &format!("{} {HEAD}", row(me))).unwrap();
    runtime(&db, &take("b")).unwrap();
    assert!(db.rows_are("b", 2));
    runtime(&db, &format!("{} {} {HEAD}", take("c"), row(me))).unwrap();
    assert!(db.rows_are("c", 3));
    runtime(&db, &format!("{} {HEAD} {} {HEAD}", row(me), row(me))).unwrap();
    assert_eq!(rows(&db), 4);
    assert_eq!(
        db.value("SELECT string_agg(epoch::text, '' ORDER BY seq)::bigint FROM audit"),
        1333
    );
    assert_eq!(db.value("SELECT epoch FROM audit_head"), 3);
    assert_eq!(
        a.tick().unwrap(),
        LeaderRole::Standby {
            leader: Some("c".into()),
            epoch: 3
        }
    );
}

/// The holder of the runtime credential can release a live lease and take it in one
/// transaction, any number of times: each step raises the epoch by one, so one commit can
/// raise it by more than one. It is allowed, and no second writer follows from it: the epoch's
/// update still waits for the share lock of every write of the old epoch, and that write
/// commits first; a later write of the old epoch is refused.
#[test]
fn a_live_lease_released_and_taken_in_one_transaction_waits_for_the_writes() {
    let Some((db, a)) =
        led("a_live_lease_released_and_taken_in_one_transaction_waits_for_the_writes")
    else {
        return;
    };
    let sa = db.store(&a.fence());
    std::thread::scope(|s| {
        let held = hold(s, &sa, resources_row("held"), true);
        let takeover = s.spawn(|| runtime(&db, &take("evil")));
        assert!(
            wait_blocked(&db.admin, held.pid, 1, || takeover.is_finished()),
            "the takeover did not wait for the write in flight"
        );
        assert!(db.epoch_is(1), "the epoch moved under a write in flight");
        held.finish();
        takeover.join().unwrap().unwrap();
    });
    assert!(db.rows_are("evil", 2));
    let r = sa.record_resources(&LeaseId::new("late"), &["late".into()]);
    assert_eq!(fenced(&r), Some((true, Some(1))), "{r:?}");
    // Two steps in one commit: the epoch rises by two, one at a time.
    runtime(&db, &format!("{} {}", take("x"), take("y"))).unwrap();
    assert!(db.rows_are("y", 4));
    // A skip in one step is still refused.
    refused(
        runtime(
            &db,
            "UPDATE cluster_lease SET lease_until = '-infinity'; \
             UPDATE cluster_lease SET node_id = 'z', epoch = epoch + 2, lease_until = now(); \
             UPDATE cluster_epoch SET epoch = epoch + 2, node_id = 'z'",
        ),
        "P0001",
        "by one",
    );
}

/// The triggers' own share lock: a transaction of the runtime role that skips the store's
/// fence, writes an audit row of the epoch, moves the head and runs its commit checks early,
/// still holds the epoch row `FOR SHARE` (taken by the row's trigger): a takeover in another
/// session waits until it commits, so the row never commits after the epoch moved.
#[test]
fn the_triggers_share_lock_holds_a_takeover() {
    let Some((db, _a)) = led("the_triggers_share_lock_holds_a_takeover") else {
        return;
    };
    db.run_out();
    let (ready, ready_rx) = mpsc::channel::<i32>();
    let (release, release_rx) = mpsc::channel::<()>();
    let db = &db;
    std::thread::scope(|s| {
        let writer = s.spawn(move || {
            db.admin.with_raw_tx(|tx| {
                tx.batch(&format!(
                    "SET LOCAL ROLE attenuo_runtime; {} {HEAD} SET CONSTRAINTS ALL IMMEDIATE;",
                    row("1")
                ))?;
                ready.send(tx.backend_pid()?).unwrap();
                let _ = release_rx.recv();
                Ok(())
            })
        });
        let pid = ready_rx.recv().expect("the writer started");
        let takeover = s.spawn(move || {
            runtime(
                db,
                "UPDATE cluster_lease SET node_id = 'b', epoch = 2, \
                 lease_until = now() + interval '5 seconds'; \
                 UPDATE cluster_epoch SET epoch = 2, node_id = 'b'",
            )
        });
        let blocked = wait_blocked(&db.admin, pid, 1, || takeover.is_finished());
        drop(release);
        writer.join().unwrap().unwrap();
        assert!(
            blocked,
            "the takeover did not wait for the trigger's share lock"
        );
        takeover.join().unwrap().unwrap();
    });
    assert!(db.rows_are("b", 2));
    assert_eq!(db.value("SELECT max(epoch) FROM audit"), 1);
}

/// A takeover needs the lease run out by the database's clock at the start of its
/// transaction: a lease with 2 s left is refused; one that ran out in an earlier transaction
/// is taken.
#[test]
fn a_takeover_waits_for_the_end_of_the_lease_by_the_database_clock() {
    let Some((db, _a)) = led("a_takeover_waits_for_the_end_of_the_lease_by_the_database_clock")
    else {
        return;
    };
    let take_b = "UPDATE cluster_lease SET node_id = 'b', epoch = 2, \
        lease_until = now() + interval '5 seconds'; \
        UPDATE cluster_epoch SET epoch = 2, node_id = 'b'";
    db.sql("UPDATE cluster_lease SET lease_until = clock_timestamp() + interval '2 seconds'")
        .unwrap();
    refused(runtime(&db, take_b), "P0001", "has not run out");
    db.sql("UPDATE cluster_lease SET lease_until = clock_timestamp() - interval '1 millisecond'")
        .unwrap();
    runtime(&db, take_b).unwrap();
    assert!(db.rows_are("b", 2));
}
