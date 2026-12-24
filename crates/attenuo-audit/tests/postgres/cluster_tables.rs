//! The cluster tables of plan PR 7b-2a: each node's report (`cluster_nodes`), the digests in
//! force (`cluster_in_force`) and the stored ceilings of dropped checkpoint keys
//! (`audit_key_ceilings`); and the clock check of the lease. Each attack is made as the role
//! that could make it: the runtime role where it has the grant, the superuser as a stand-in
//! where only a grant made by mistake would let it. What the runtime role can still insert
//! counts only when its signature verifies under a key the reader's keys file lists.

use std::time::Duration;

use attenuo_audit::{
    AuditLog, AuditSink, CeilingWrite, ClusterStore, Fence, InForceDigests, KeyCeiling, LeaderRole,
    PostgresLeaseStore, KEY_CEILING_CONTEXT, KEY_CEILING_V2_CONTEXT,
};
use serde_json::json;

use crate::audit::{issuer, keys, keys_of, roles_ready, signed, switched_issuer};
use crate::cluster::{leader, refused, Bare};
use crate::common::record;
use crate::{base, hold, wait_blocked, Schema};

/// A leader of a fresh schema at epoch 1 (lease of 30 s), with its cluster store.
pub(crate) fn led(db: &Bare, name: &str) -> (attenuo_audit::LeaderLease, ClusterStore) {
    let mut lease = db.lease(name, 30_000, 1_000, 1_000);
    assert_eq!(lease.tick().unwrap(), leader(1));
    let store = ClusterStore::open(&db.config, &lease.fence(), lease.node_id()).unwrap();
    (lease, store)
}

/// The runtime role reads the cluster tables, and writes only what it must: a node report
/// only through the function (and only its own row), a record of the digests in force only at
/// the leader epoch in the name of its holder, a key ceiling only up to the audit head; and
/// none of them is ever changed or removed, by it or by a superuser.
#[test]
fn the_runtime_role_cannot_rewrite_the_cluster_tables() {
    const TEST: &str = "the_runtime_role_cannot_rewrite_the_cluster_tables";
    let Some(config) = base(TEST) else {
        return;
    };
    if !roles_ready(TEST, &config) {
        return;
    }
    let db = Bare::new(TEST).unwrap();
    let (lease, _) = led(&db, "a");
    let me = lease.node_id().to_string();
    let runtime = |stmt: &str| db.sql(&format!("SET LOCAL ROLE attenuo_runtime; {stmt}"));
    let prune = |stmt: &str| db.sql(&format!("SET LOCAL ROLE attenuo_prune; {stmt}"));
    let nonce = |b: u8| format!("'\\x{}'::bytea", hex::encode([b; 32]));

    // Node reports: through the function only, and a row only by the process that made it.
    runtime(&format!(
        "SELECT cluster_node_report('n1', {}, 'standby', 1, '{{}}')",
        nonce(1)
    ))
    .unwrap();
    runtime(&format!(
        "SELECT cluster_node_report('n1', {}, 'leader', 2, '{{\"a\":1}}')",
        nonce(1)
    ))
    .unwrap();
    refused(
        runtime(&format!(
            "SELECT cluster_node_report('n1', {}, 'leader', 2, '{{}}')",
            nonce(2)
        )),
        "P0001",
        "written only by the process that made it",
    );
    for bad in [
        format!(
            "SELECT cluster_node_report('n 2', {}, 'leader', 2, '{{}}')",
            nonce(1)
        ),
        "SELECT cluster_node_report('n2', '\\x01'::bytea, 'leader', 2, '{}')".to_owned(),
        format!(
            "SELECT cluster_node_report('n2', {}, 'king', 2, '{{}}')",
            nonce(1)
        ),
        format!(
            "SELECT cluster_node_report('n2', {}, 'leader', -1, '{{}}')",
            nonce(1)
        ),
        format!(
            "SELECT cluster_node_report('n2', {}, 'leader', 1, repeat('x', 16385))",
            nonce(1)
        ),
    ] {
        refused(runtime(&bad), "P0001", "a node report names its node");
    }
    assert_eq!(
        db.value("SELECT count(*) FROM cluster_nodes WHERE node_id = 'n1' AND epoch = 2"),
        1
    );
    for stmt in [
        "INSERT INTO cluster_nodes (node_id, nonce_sha256, role, epoch, report) VALUES \
         ('x', sha256('\\x00'::bytea), 'leader', 1, '{}')"
            .to_string(),
        "UPDATE cluster_nodes SET role = 'leader'".to_string(),
        "DELETE FROM cluster_nodes".to_string(),
        "TRUNCATE cluster_nodes".to_string(),
    ] {
        refused(runtime(&stmt), "42501", "");
        refused(prune(&stmt), "42501", "");
    }
    refused(
        prune(&format!(
            "SELECT cluster_node_report('n3', {}, 'leader', 1, '{{}}')",
            nonce(3)
        )),
        "42501",
        "",
    );

    // Digests in force: only at the leader epoch now, in its holder's name.
    let in_force = |epoch: i64, node: &str| {
        format!(
            "INSERT INTO cluster_in_force (epoch, seq, node_id, digests, kid, signature, \
             recorded_at) VALUES ({epoch}, 1, '{node}', '{{}}', 'k', 's', now())"
        )
    };
    let not_now = "recorded only at the leader epoch now";
    refused(runtime(&in_force(1, "evil")), "P0001", not_now);
    refused(runtime(&in_force(2, &me)), "P0001", not_now);
    // The holder's name at its epoch goes through: the database cannot tell who wrote it.
    // Its signature does not verify, so no reader counts it (the tests below).
    runtime(&in_force(1, &me)).unwrap();
    // Key ceilings: capped at the audit head (no rows yet: 0).
    runtime(&format!(
        "INSERT INTO audit_key_ceilings (kid, signer_kid, public_key, ceiling, signature, \
         recorded_at) VALUES ('k', 's', '\\x{}', 1000, 'sig', now())",
        "00".repeat(32)
    ))
    .unwrap();
    assert_eq!(db.value("SELECT ceiling FROM audit_key_ceilings"), 0);
    for table in ["cluster_in_force", "audit_key_ceilings"] {
        for stmt in [
            format!("UPDATE {table} SET signature = 'x'"),
            format!("DELETE FROM {table}"),
            format!("TRUNCATE {table}"),
        ] {
            refused(runtime(&stmt), "42501", "");
            refused(db.sql(&stmt), "P0001", "append-only");
        }
        refused(
            runtime(&format!("ALTER TABLE {table} DISABLE TRIGGER USER")),
            "42501",
            "",
        );
    }
    // The entries of the digests in force: the runtime role writes them, at the leader epoch
    // now, and never empties the table with one command.
    let entry = |epoch: i64| {
        format!(
            "INSERT INTO cluster_in_force_entries (name, digest, epoch, seq) \
             VALUES ('tenant:acme', 'aa', {epoch}, 1)"
        )
    };
    let only_now = "written only at the leader epoch now";
    refused(runtime(&entry(2)), "P0001", only_now);
    runtime(&entry(1)).unwrap();
    refused(
        runtime("UPDATE cluster_in_force_entries SET epoch = 2"),
        "P0001",
        only_now,
    );
    // The same when the insert meets a row that is there and changes it instead.
    let or_change = "ON CONFLICT (name) DO UPDATE SET digest = 'cc', epoch = EXCLUDED.epoch";
    refused(
        runtime(&format!("{} {or_change}", entry(2))),
        "P0001",
        only_now,
    );
    runtime(&format!("{} {or_change}", entry(1))).unwrap();
    runtime("UPDATE cluster_in_force_entries SET digest = 'bb'").unwrap();
    refused(runtime("TRUNCATE cluster_in_force_entries"), "42501", "");
    refused(
        db.sql("TRUNCATE cluster_in_force_entries"),
        "P0001",
        "append-only",
    );
    refused(
        prune("SELECT count(*) FROM cluster_in_force_entries"),
        "42501",
        "",
    );
    // Every change waits for the lock of the leader epoch, a delete too: so a node that lost the
    // lead takes no row from the record of the next one.
    let (deleted, changed) = db
        .admin
        .with_raw_tx(|tx| {
            tx.value_text("SELECT epoch::text FROM cluster_epoch WHERE id = 1 FOR UPDATE")?;
            let other = |stmt: &str| {
                PostgresLeaseStore::open(&db.config, &Fence::new())
                    .expect("another session")
                    .execute_batch(&format!(
                        "SET LOCAL ROLE attenuo_runtime; SET LOCAL lock_timeout = '200ms'; {stmt}"
                    ))
            };
            Ok((
                other("DELETE FROM cluster_in_force_entries"),
                other("UPDATE cluster_in_force_entries SET digest = 'cc'"),
            ))
        })
        .unwrap();
    refused(deleted, "55P03", "");
    refused(changed, "55P03", "");
    runtime("DELETE FROM cluster_in_force_entries").unwrap();
    // A superuser that writes a node row directly is the owner's member: the guard is for a
    // grant made by mistake to another role.
    db.sql("GRANT INSERT, UPDATE, DELETE ON cluster_nodes TO attenuo_prune")
        .unwrap();
    for stmt in [
        "INSERT INTO cluster_nodes (node_id, nonce_sha256, role, epoch, report) VALUES \
         ('x', sha256('\\x00'::bytea), 'leader', 1, '{}')",
        "UPDATE cluster_nodes SET role = 'leader'",
        "DELETE FROM cluster_nodes",
    ] {
        refused(
            prune(stmt),
            "P0001",
            "changes only through cluster_node_report",
        );
    }
}

/// The digests in force: recorded only while the node leads at the epoch, signed, the newest
/// read back; a row in another node's name or epoch is refused, and one the runtime role
/// planted does not verify.
/// No more than 1024 nodes are listed: past that a new node's report is refused, and a
/// listed node still reports.
#[test]
fn the_node_list_is_capped_at_1024_rows() {
    const TEST: &str = "the_node_list_is_capped_at_1024_rows";
    if base(TEST).is_none() {
        return;
    }
    let db = Bare::new(TEST).unwrap();
    let (_lease, _) = led(&db, "a");
    let listed = db.value("SELECT count(*) FROM cluster_nodes");
    assert!(listed < 1024, "{listed}");
    let report = |from: i64, to: i64| {
        db.sql(&format!(
            "SELECT count(cluster_node_report('cap' || g, \
             decode(lpad(to_hex(g), 64, '0'), 'hex'), 'standby', 1, '{{}}')) \
             FROM generate_series({from}, {to}) g"
        ))
    };
    report(1, 1024 - listed).unwrap();
    assert_eq!(db.value("SELECT count(*) FROM cluster_nodes"), 1024);
    refused(
        report(1025, 1025),
        "P0001",
        "1024 nodes reported within a day",
    );
    report(1, 1).unwrap();
    assert_eq!(db.value("SELECT count(*) FROM cluster_nodes"), 1024);
}

#[test]
fn the_digests_in_force_are_signed_and_fenced() {
    let Some(db) = Bare::new("the_digests_in_force_are_signed_and_fenced") else {
        return;
    };
    let (_lease, store) = led(&db, "a");
    let leader_key = issuer();
    let other = issuer();
    let signer = leader_key.detached_signer();
    assert_eq!(store.newest_in_force().unwrap(), None);
    let first = store
        .record_in_force(1, &InForceDigests::of_text(r#"{"keys":"aa"}"#), &signer)
        .unwrap();
    assert_eq!((first.epoch, first.seq), (1, 1));
    let second = store
        .record_in_force(1, &InForceDigests::of_text(r#"{"keys":"bb"}"#), &signer)
        .unwrap();
    assert_eq!(second.seq, 2);
    let newest = store.newest_in_force().unwrap().unwrap();
    assert_eq!(newest.digests, r#"{"keys":"bb"}"#);
    newest.verify(&keys(&leader_key)).unwrap();
    assert!(newest.verify(&keys(&other)).is_err());
    // Changed digests under the same signature: no longer verifies.
    let mut changed = newest.clone();
    changed.digests = r#"{"keys":"cc"}"#.into();
    assert!(changed.verify(&keys(&leader_key)).is_err());
    let mut moved = newest.clone();
    moved.epoch = 2;
    assert!(moved.verify(&keys(&leader_key)).is_err());

    // Another node's name at the leader's epoch: the trigger refuses it.
    let impostor = ClusterStore::open(&db.config, &_lease.fence(), "impostor/0").unwrap();
    let err = impostor
        .record_in_force(1, &InForceDigests::of_text("{}"), &signer)
        .expect_err("refused");
    assert!(err.to_string().contains("in the name of the node"), "{err}");
    // A node that acts at another epoch: fenced, nothing written.
    let stale = ClusterStore::open(&db.config, &Bare::pinned(2), "a").unwrap();
    assert!(matches!(
        stale.record_in_force(2, &InForceDigests::of_text("{}"), &signer),
        Err(attenuo_audit::AuditError::LeaderFenced { .. })
    ));
    let none = ClusterStore::open(&db.config, &Fence::new(), "a").unwrap();
    assert!(none
        .record_in_force(1, &InForceDigests::of_text("{}"), &signer)
        .is_err());
    assert_eq!(db.value("SELECT count(*) FROM cluster_in_force"), 2);

    // A planted newer row (as the runtime role may write it): newest, and does not verify.
    db.sql(&format!(
        "INSERT INTO cluster_in_force (epoch, seq, node_id, digests, kid, signature, \
         recorded_at) VALUES (1, 9, '{}', '{{}}', '{}', 'AAAA', now())",
        store.node_id(),
        signer.kid()
    ))
    .unwrap();
    let planted = store.newest_in_force().unwrap().unwrap();
    assert_eq!(planted.seq, 9);
    assert!(planted.verify(&keys(&leader_key)).is_err());
}

/// Digests with one entry per number of `of`, with that digest.
fn entries(signed: &str, of: impl IntoIterator<Item = (usize, usize)>) -> InForceDigests {
    InForceDigests {
        signed: signed.to_owned(),
        entries: of
            .into_iter()
            .map(|(name, digest)| (format!("tenant:t-{name}"), format!("d{digest}")))
            .collect(),
    }
}

/// The entries of a record take the place of those of the record before: a new one is added, a
/// changed one changed, one that is gone deleted, and one that is the same is not written, so
/// its row still names the record that wrote it. A row that was changed by hand is put right by
/// the next record. The entries are read with their record, and its signature does not cover
/// them.
#[test]
fn the_entries_in_force_are_those_of_the_newest_record() {
    let Some(db) = Bare::new("the_entries_in_force_are_those_of_the_newest_record") else {
        return;
    };
    let (_lease, store) = led(&db, "a");
    let key = issuer();
    let signer = key.detached_signer();
    let record = |of: &InForceDigests| {
        let made = store.record_in_force(1, of, &signer).unwrap();
        assert_eq!(made.entries.as_ref(), Some(&of.entries));
        let newest = store.newest_in_force().unwrap().unwrap();
        assert_eq!(
            (&newest.digests, &newest.entries),
            (&of.signed, &made.entries)
        );
        newest.verify(&keys(&key)).unwrap();
    };
    let seqs = || {
        db.text(
            "SELECT coalesce(string_agg(name || ' ' || digest || ' ' || epoch || '.' || seq, ', ' \
             ORDER BY name), '') FROM cluster_in_force_entries",
        )
    };
    record(&entries("one", [(1, 1), (2, 2), (3, 3)]));
    record(&entries("two", [(1, 1), (2, 9), (4, 4)]));
    assert_eq!(
        seqs(),
        "tenant:t-1 d1 1.1, tenant:t-2 d9 1.2, tenant:t-4 d4 1.2"
    );
    // By hand: another digest, a row more, a row less. The next record puts all three right.
    db.sql(
        "UPDATE cluster_in_force_entries SET digest = 'x' WHERE name = 'tenant:t-1'; \
         INSERT INTO cluster_in_force_entries VALUES ('tenant:t-8', 'x', 1, 1); \
         DELETE FROM cluster_in_force_entries WHERE name = 'tenant:t-4'",
    )
    .unwrap();
    let changed = store.newest_in_force().unwrap().unwrap();
    assert_eq!(changed.digests, "two");
    assert_eq!(
        changed.entries,
        Some(
            [
                ("tenant:t-1", "x"),
                ("tenant:t-2", "d9"),
                ("tenant:t-8", "x")
            ]
            .map(|(n, d)| (n.to_owned(), d.to_owned()))
            .into()
        )
    );
    changed.verify(&keys(&key)).unwrap();
    record(&entries("two", [(1, 1), (2, 9), (4, 4)]));
    assert_eq!(
        seqs(),
        "tenant:t-1 d1 1.3, tenant:t-2 d9 1.2, tenant:t-4 d4 1.3"
    );
    record(&InForceDigests::of_text("none"));
    assert_eq!(seqs(), "");

    // A node at another epoch writes no entry either.
    let stale = ClusterStore::open(&db.config, &Bare::pinned(2), "a").unwrap();
    stale
        .record_in_force(2, &entries("x", [(1, 1)]), &signer)
        .expect_err("fenced");
    assert_eq!(seqs(), "");
}

/// Entries that take more than one statement are written with their record or not at all: when a
/// later statement fails, the rows of the ones before it and the record are gone too.
#[test]
fn many_entries_are_written_together_or_not_at_all() {
    let Some(db) = Bare::new("many_entries_are_written_together_or_not_at_all") else {
        return;
    };
    let (_lease, store) = led(&db, "a");
    let signer = issuer().detached_signer();
    let before = entries("before", [(1, 1), (2, 1)]);
    store.record_in_force(1, &before, &signer).unwrap();
    // The last name in order, so the last statement writes it. The first writes 8,192.
    db.sql("ALTER TABLE cluster_in_force_entries ADD CHECK (name <> 'tenant:t-9999')")
        .unwrap();
    let many = entries("many", (0..10_000).map(|i| (i, 2)));
    store.record_in_force(1, &many, &signer).unwrap_err();
    let newest = store.newest_in_force().unwrap().unwrap();
    assert_eq!(newest.digests, "before");
    assert_eq!(newest.entries.as_ref(), Some(&before.entries));
    let fewer = entries("fewer", (0..9_999).map(|i| (i, 2)));
    store.record_in_force(1, &fewer, &signer).unwrap();
    let newest = store.newest_in_force().unwrap().unwrap();
    assert_eq!(newest.entries.as_ref(), Some(&fewer.entries));
}

/// A record and its entries are read as of one time: a change of the entries that commits
/// between the two reads is not seen, so a reader never takes the rows of the next record for
/// those of the one it read.
#[test]
fn a_record_is_read_with_the_entries_of_its_time() {
    let Some(db) = Bare::new("a_record_is_read_with_the_entries_of_its_time") else {
        return;
    };
    let (_lease, store) = led(&db, "a");
    let of = entries("{}", [(1, 1)]);
    let signer = issuer().detached_signer();
    store.record_in_force(1, &of, &signer).unwrap();
    let gate = db.store(&Bare::pinned(1));
    let read = std::thread::scope(|scope| {
        let change = "LOCK TABLE cluster_in_force_entries IN ACCESS EXCLUSIVE MODE; \
                      UPDATE cluster_in_force_entries SET digest = 'x'";
        let held = hold(scope, &gate, change.to_owned(), true);
        let r = scope.spawn(|| store.newest_in_force().unwrap().unwrap());
        assert!(
            wait_blocked(&db.admin, held.pid, 1, || r.is_finished()),
            "the read did not wait for the entries"
        );
        held.finish();
        r.join().unwrap()
    });
    assert_eq!(read.entries.as_ref(), Some(&of.entries));
    let now = store.newest_in_force().unwrap().unwrap();
    assert_ne!(now.entries.as_ref(), Some(&of.entries));
}

/// More entries than the store takes are refused before the signer is asked, as a text that is
/// too long is; exactly as many are taken. Rows past the limit read as no entries.
#[test]
fn the_number_of_entries_in_force_is_bounded() {
    use attenuo_audit::{IN_FORCE_DIGESTS_MAX, IN_FORCE_ENTRIES_MAX};
    let Some(db) = Bare::new("the_number_of_entries_in_force_is_bounded") else {
        return;
    };
    let (_lease, store) = led(&db, "a");
    let (switch, key) = switched_issuer();
    let signer = key.detached_signer();
    let of = |n: usize| entries("many", (0..n).map(|i| (i, 1)));
    let max = of(IN_FORCE_ENTRIES_MAX);
    store.record_in_force(1, &max, &signer).unwrap();
    let newest = store.newest_in_force().unwrap().unwrap();
    assert_eq!(newest.entries.as_ref(), Some(&max.entries));
    let entry = |name: &str, digest: &str| InForceDigests {
        signed: "one".into(),
        entries: [(name.to_owned(), digest.to_owned())].into(),
    };
    store
        .record_in_force(1, &entry(&"é".repeat(64), &"d".repeat(64)), &signer)
        .unwrap();
    // From here on the signer refuses: what is too large is told all the same.
    switch.set_down(true);
    let long = InForceDigests::of_text("x".repeat(IN_FORCE_DIGESTS_MAX + 1));
    for (more, why) in [
        (of(IN_FORCE_ENTRIES_MAX + 1), "would have 65537 entries"),
        (long, "4097 characters long"),
        (entry("n", &"d".repeat(65)), "those of `n` do not"),
        (entry(&"n".repeat(65), "d"), "do not"),
        (entry("n", ""), "do not"),
        (entry("", "d"), "do not"),
    ] {
        let e = store.record_in_force(1, &more, &signer).unwrap_err();
        assert!(e.to_string().contains(why), "{e}");
        assert!(more.check_size().is_err());
    }
    store.record_in_force(1, &max, &signer).unwrap_err();
    switch.set_down(false);
    store.record_in_force(1, &max, &signer).unwrap();
    db.sql("INSERT INTO cluster_in_force_entries VALUES ('tenant:more', 'x', 1, 1)")
        .unwrap();
    assert_eq!(store.newest_in_force().unwrap().unwrap().entries, None);
}

/// A node's report row: written and read back, the newest first, and bound to the process.
#[test]
fn a_node_reports_its_own_row() {
    let Some(db) = Bare::new("a_node_reports_its_own_row") else {
        return;
    };
    let (lease, store) = led(&db, "a");
    assert!(store.lease_holder_node().unwrap().is_none(), "no row yet");
    store
        .report("leader", 1, &json!({"digests": {"keys": "aa"}}))
        .unwrap();
    store
        .report("leader", 1, &json!({"digests": {"keys": "bb"}}))
        .unwrap();
    // Another process with the same node id: refused (its nonce differs).
    let twin = ClusterStore::open(&db.config, &lease.fence(), lease.node_id()).unwrap();
    let err = twin.report("standby", 1, &json!({})).expect_err("refused");
    assert!(
        err.to_string().contains("written only by the process"),
        "{err}"
    );
    let other = ClusterStore::open(&db.config, &Fence::new(), "b/1").unwrap();
    other.report("standby", 1, &json!({"x": 1})).unwrap();
    let rows = store.nodes().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].node_id, "b/1");
    let mine = rows.iter().find(|r| r.node_id == lease.node_id()).unwrap();
    assert_eq!(mine.role, "leader");
    assert_eq!(mine.report["digests"]["keys"], "bb");
    assert!(mine.seen_ms_ago >= 0);
    let view = store.lease().unwrap();
    assert_eq!(view.holder.as_deref(), Some(lease.node_id()));
    assert_eq!(view.epoch, 1);
    assert!(!view.expired);
    // The lease holder's row, though another node reported last.
    let holder = store.lease_holder_node().unwrap().expect("its row");
    assert_eq!(holder.node_id, lease.node_id());
    assert_eq!(holder.report, mine.report);
}

/// A stored ceiling counts for a reader only when a key its file lists signed it, for a key
/// the file does not list, with the key its kid names: then the key is trusted up to the
/// lowest such ceiling and no higher. A planted row (no valid signature, a signer the file
/// does not list, the key signing its own ceiling) counts for nothing: the key is not trusted
/// at all, which fails closed.
#[test]
fn a_stored_ceiling_counts_only_when_a_listed_key_signed_it() {
    let Some(config) = base("a_stored_ceiling_counts_only_when_a_listed_key_signed_it") else {
        return;
    };
    let schema = Schema::new(config);
    let leader_key = issuer();
    let dropped = issuer();
    let stranger = issuer();
    let log = signed(&schema, &leader_key, 2);
    for i in 0..6 {
        log.append(record(i)).unwrap();
        log.settle_checkpoints().unwrap();
    }
    let head = log.head().unwrap().unwrap().seq;
    assert!(head >= 6, "{head}");
    let store = ClusterStore::open(&schema.config, &schema.fence, "a").unwrap();
    let d = dropped.detached_signer();
    let (kid, pk) = (d.kid(), d.public_key());
    let listed = keys(&leader_key);

    // Nothing stored: a key the file does not list is not trusted.
    let plan = log.listed_checkpoint_trust(&listed).unwrap();
    assert!(!plan.kids().any(|k| k == kid));

    // Planted rows first: none counts.
    let plant = |signer_kid: &str, ceiling: u64, signature: &str| {
        crate::audit::sql(
            &schema,
            &format!(
                "INSERT INTO audit_key_ceilings (kid, signer_kid, public_key, ceiling, \
                 signature, recorded_at) VALUES ('{kid}', '{signer_kid}', '\\x{}', {ceiling}, \
                 '{signature}', now())",
                hex::encode(&pk)
            ),
        )
        .unwrap();
    };
    plant(&leader_key.detached_signer().kid(), 1, "AAAA");
    let by_stranger = stranger
        .detached_signer()
        .sign(
            KEY_CEILING_CONTEXT,
            &KeyCeiling::signing_payload(&kid, &pk, 2),
        )
        .unwrap();
    plant(&stranger.detached_signer().kid(), 2, &by_stranger);
    let by_itself = d
        .sign(
            KEY_CEILING_CONTEXT,
            &KeyCeiling::signing_payload(&kid, &pk, 2),
        )
        .unwrap();
    plant(&kid, 2, &by_itself);
    let plan = log.listed_checkpoint_trust(&listed).unwrap();
    assert!(!plan.kids().any(|k| k == kid), "a planted row counted");
    // The key's own ceiling under a file that lists both the dropped key and the stranger:
    // the stranger's row counts now, the key's own does not.
    let plan = log
        .listed_checkpoint_trust(&keys_of(&[&leader_key, &stranger]))
        .unwrap();
    assert_eq!(plan.ceiling(&kid), Some(2));

    // The leader's own row: a planted row of the same key and signer came first, so the
    // insert finds it. It does not verify under that signer: an error that names the key and
    // the signer, so the operator deletes it (finding B4). The key stays untrusted for a
    // reader of that file meanwhile, which fails closed.
    let signer_kid = leader_key.detached_signer().kid();
    let err = store
        .record_key_ceiling(&kid, &pk, 4, &leader_key.detached_signer())
        .unwrap_err()
        .to_string();
    assert!(
        err.contains(&kid) && err.contains(&signer_kid) && err.contains("does not verify"),
        "{err}"
    );
    assert!(!log
        .listed_checkpoint_trust(&listed)
        .unwrap()
        .kids()
        .any(|k| k == kid));
    // The row of a later leader key: counts, at its ceiling.
    let next = issuer();
    let write = store
        .record_key_ceiling(&kid, &pk, 4, &next.detached_signer())
        .unwrap();
    assert_eq!(write, CeilingWrite::Inserted(4));
    let plan = log
        .listed_checkpoint_trust(&keys_of(&[&leader_key, &next]))
        .unwrap();
    assert_eq!(plan.ceiling(&kid), Some(4));
    // Twice: the row there is given back, unchanged.
    match store
        .record_key_ceiling(&kid, &pk, 5, &next.detached_signer())
        .unwrap()
    {
        CeilingWrite::Present(row) => assert_eq!(row.ceiling, 4),
        other => panic!("{other:?}"),
    }
    // A file that lists the dropped key: trusted for every seq, no ceiling.
    let plan = log
        .listed_checkpoint_trust(&keys_of(&[&next, &dropped]))
        .unwrap();
    assert_eq!(plan.ceiling(&kid), None);
    assert!(plan.kids().any(|k| k == kid));
    // Two valid rows: the lowest counts.
    let third = issuer();
    store
        .record_key_ceiling(&kid, &pk, 3, &third.detached_signer())
        .unwrap();
    let plan = log
        .listed_checkpoint_trust(&keys_of(&[&next, &third]))
        .unwrap();
    assert_eq!(plan.ceiling(&kid), Some(3));
    // A ceiling above the head is capped by the trigger: the row then does not verify, and
    // counts for nothing (fails closed).
    let late = issuer();
    let k2 = issuer().detached_signer();
    assert_eq!(
        store
            .record_key_ceiling(
                &k2.kid(),
                &k2.public_key(),
                head + 50,
                &late.detached_signer()
            )
            .unwrap(),
        CeilingWrite::Inserted(head)
    );
    let plan = log.listed_checkpoint_trust(&keys(&late)).unwrap();
    assert!(!plan.kids().any(|k| k == k2.kid()));
    // A node that does not lead stores nothing.
    let standby = ClusterStore::open(&schema.config, &Fence::new(), "b").unwrap();
    assert!(standby
        .record_key_ceiling(&k2.kid(), &k2.public_key(), 1, &next.detached_signer())
        .is_err());
    let rows = store.key_ceilings().unwrap();
    assert!(rows.iter().any(|r| r.kid == kid && r.ceiling == 1));
    assert!(rows.iter().any(|r| r.kid == kid && r.ceiling == 3));
}

/// The leader's own plan for a keys reload that drops a key takes the lower of the ceiling it
/// finds in the log and a stored ceiling of that key that verifies: a ceiling only goes down.
#[test]
fn a_leader_drops_a_key_at_the_lower_of_its_own_and_a_stored_ceiling() {
    let Some(config) = base("a_leader_drops_a_key_at_the_lower_of_its_own_and_a_stored_ceiling")
    else {
        return;
    };
    let schema = Schema::new(config);
    let dropped = issuer();
    let next = issuer();
    let log = signed(&schema, &dropped, 2);
    for i in 0..6 {
        log.append(record(i)).unwrap();
        log.settle_checkpoints().unwrap();
    }
    let d = dropped.detached_signer();
    let kid = d.kid();
    // With nothing stored, the ceiling is the highest seq the key signed.
    let own = log
        .plan_checkpoint_trust(&keys(&next))
        .unwrap()
        .ceiling(&kid)
        .expect("a ceiling of the dropped key");
    assert!(own >= 2, "{own}");
    // A lower ceiling stored (by an earlier leader, signed by a key the new file lists).
    let store = ClusterStore::open(&schema.config, &schema.fence, "a").unwrap();
    store
        .record_key_ceiling(&kid, &d.public_key(), 1, &next.detached_signer())
        .unwrap();
    let plan = log.plan_checkpoint_trust(&keys(&next)).unwrap();
    assert_eq!(plan.ceiling(&kid), Some(1));
    // A stored ceiling above its own changes nothing.
    let other = issuer();
    store
        .record_key_ceiling(&kid, &d.public_key(), own, &other.detached_signer())
        .unwrap();
    let plan = log
        .plan_checkpoint_trust(&keys_of(&[&next, &other]))
        .unwrap();
    assert_eq!(plan.ceiling(&kid), Some(1));
}

/// A stored ceiling row's own checks, without a database: the kid must be the digest of the
/// key, the key not weak, and the signer another key the file lists.
#[test]
fn a_ceiling_row_is_checked_before_its_signature() {
    let leader_key = issuer();
    let dropped = issuer().detached_signer();
    let s = leader_key.detached_signer();
    let row = |kid: &str, pk: Vec<u8>, ceiling: u64| {
        let signature = s
            .sign(
                KEY_CEILING_CONTEXT,
                &KeyCeiling::signing_payload(kid, &pk, ceiling),
            )
            .unwrap();
        KeyCeiling {
            chain: None,
            kid: kid.into(),
            signer_kid: s.kid(),
            public_key: pk,
            ceiling,
            signature,
            recorded_at: None,
        }
    };
    let listed = keys(&leader_key);
    row(&dropped.kid(), dropped.public_key(), 3)
        .verify(&listed)
        .unwrap();
    // The kid of another key.
    let other = issuer().detached_signer();
    assert!(row(&other.kid(), dropped.public_key(), 3)
        .verify(&listed)
        .is_err());
    // Not 32 bytes; a weak key (all zero) under a kid made for it.
    assert!(row(&dropped.kid(), vec![1; 31], 3).verify(&listed).is_err());
    let weak = attenuo_token::Issuer::public_key_id([0; 32]);
    assert!(row(&weak, vec![0; 32], 3).verify(&listed).is_err());
    // A changed ceiling.
    let mut raised = row(&dropped.kid(), dropped.public_key(), 3);
    raised.ceiling = 30;
    assert!(raised.verify(&listed).is_err());
}

/// A key ceiling of a chain other than the default (schema 20) signs bytes that name its
/// chain, under a context of its own: it verifies as a row of that chain only. Moved to
/// another chain, or to the default chain, it does not verify, and neither does a row of the
/// default chain given a chain name, whatever the name. A source store's key signs none.
#[test]
fn a_chain_ceiling_row_verifies_for_its_own_chain_only() {
    let chain_key = issuer();
    let s = chain_key.detached_signer();
    let dropped = issuer().detached_signer();
    let v2 = |chain: &str, ceiling: u64| KeyCeiling {
        chain: Some(chain.into()),
        kid: dropped.kid(),
        signer_kid: s.kid(),
        public_key: dropped.public_key(),
        ceiling,
        signature: s
            .sign(
                KEY_CEILING_V2_CONTEXT,
                &KeyCeiling::signing_payload_in(
                    chain,
                    &dropped.kid(),
                    &dropped.public_key(),
                    ceiling,
                ),
            )
            .unwrap(),
        recorded_at: None,
    };
    let v1 = KeyCeiling {
        chain: None,
        kid: dropped.kid(),
        signer_kid: s.kid(),
        public_key: dropped.public_key(),
        ceiling: 3,
        signature: s
            .sign(
                KEY_CEILING_CONTEXT,
                &KeyCeiling::signing_payload(&dropped.kid(), &dropped.public_key(), 3),
            )
            .unwrap(),
        recorded_at: None,
    };
    let listed = keys(&chain_key);
    let a = v2("chain-a", 3);
    a.verify_in(Some("chain-a"), &listed).unwrap();
    // Read for another chain, or for the default chain.
    assert!(a.verify_in(Some("chain-b"), &listed).is_err());
    assert!(a.verify_in(None, &listed).is_err());
    assert!(a.verify(&listed).is_err());
    // Its signature moved to a row of another chain, or of the default chain.
    let mut moved = a.clone();
    moved.chain = Some("chain-b".into());
    assert!(moved.verify_in(Some("chain-b"), &listed).is_err());
    moved.chain = None;
    assert!(moved.verify_in(None, &listed).is_err());
    // The default chain's row keeps its version 1 bytes, and counts for no other chain.
    v1.verify(&listed).unwrap();
    for name in ["chain-a", "default", ""] {
        let mut named = v1.clone();
        named.chain = Some(name.into());
        assert!(named.verify_in(Some(name), &listed).is_err(), "{name}");
    }
    // A raised ceiling; a chain named `default` even when signed so.
    let mut raised = v2("chain-a", 3);
    raised.ceiling = 4;
    assert!(raised.verify_in(Some("chain-a"), &listed).is_err());
    for name in ["default", ""] {
        assert!(
            v2(name, 3).verify_in(Some(name), &listed).is_err(),
            "{name}"
        );
    }
    // The bytes signed, exactly: compact JSON, the key in lowercase hex.
    assert_eq!(
        KeyCeiling::signing_payload_in("chain-a", "k", &[1, 0xab], 7),
        br#"["attenuo-key-ceiling-v2","chain-a","k","01ab",7]"#.to_vec()
    );
    // The same row under keys that hold its signer as a source store's key only.
    assert!(a
        .verify_in(Some("chain-a"), &listed.clone().as_source())
        .is_err());
}

/// A node whose clock is further from the database's than the bound does not take the lease
/// over; with its clock right again it does. A leader whose clock goes off keeps leading (the
/// lease runs on the database's clock), and the gap is measured at every tick.
#[test]
fn a_node_whose_clock_is_off_does_not_take_over() {
    let Some(db) = Bare::new("a_node_whose_clock_is_off_does_not_take_over") else {
        return;
    };
    let mut a = db.lease("a", 30_000, 1_000, 1_000);
    a.set_clock_offset_for_tests(Duration::from_secs(10), true);
    assert_eq!(
        a.tick().unwrap(),
        LeaderRole::Standby {
            leader: None,
            epoch: 0
        }
    );
    assert_eq!(a.skew_refusals(), 1);
    let skew = a.clock_skew().unwrap();
    assert!(skew.seconds() < -9.0, "{skew:?}");
    assert!(skew.exceeds(Duration::from_secs(2)));
    // Behind by as much: refused too.
    a.set_clock_offset_for_tests(Duration::from_secs(10), false);
    assert!(matches!(a.tick().unwrap(), LeaderRole::Standby { .. }));
    assert_eq!(a.skew_refusals(), 2);
    assert!(a.clock_skew().unwrap().seconds() > 9.0);
    // Within the bound (1 s of a 2 s bound): takes over.
    a.set_clock_offset_for_tests(Duration::from_secs(1), true);
    assert_eq!(a.tick().unwrap(), leader(1));
    assert_eq!(a.skew_refusals(), 2);
    // Its clock goes off while it leads: it keeps leading, and the gap shows.
    a.set_clock_offset_for_tests(Duration::from_secs(10), true);
    assert_eq!(a.tick().unwrap(), leader(1));
    assert!(a.clock_skew().unwrap().exceeds(Duration::from_secs(2)));
    // A wider bound lets a node with that gap take over.
    let mut b = db.lease("b", 30_000, 1_000, 1_000);
    b.set_clock_offset_for_tests(Duration::from_secs(10), true);
    assert!(matches!(b.tick().unwrap(), LeaderRole::Standby { .. }));
    assert_eq!(b.skew_refusals(), 0, "a live lease is no refusal");
    a.step_down().unwrap();
    assert!(matches!(b.tick().unwrap(), LeaderRole::Standby { .. }));
    assert_eq!(b.skew_refusals(), 1);
    let mut c = {
        let mut cfg = attenuo_audit::LeaderConfig::new("c");
        cfg.ttl = Duration::from_secs(30);
        cfg.max_clock_skew = Duration::from_secs(20);
        attenuo_audit::LeaderLease::new(&db.config, cfg).unwrap()
    };
    c.set_clock_offset_for_tests(Duration::from_secs(10), true);
    assert_eq!(c.tick().unwrap(), leader(2));
}

/// A change unit of the cluster tables ([`ClusterStore::begin_change`], plan PR 7b-2c): the
/// digests in force, a key ceiling and the unit's record commit in one transaction. A commit
/// the server refuses, or one whose connection is lost before it, leaves none of the three;
/// one that goes through leaves all three. A unit at an epoch the node does not act at writes
/// nothing.
#[test]
fn a_cluster_change_commits_its_rows_with_its_record_or_none() {
    use attenuo_audit::postgres::CommitFault;
    use attenuo_audit::{ChainOptions, PostgresAudit};
    let Some(db) = Bare::new("a_cluster_change_commits_its_rows_with_its_record_or_none") else {
        return;
    };
    let (lease, store) = led(&db, "a");
    let audit = std::sync::Arc::new(PostgresAudit::open(&db.config, &lease.fence()).unwrap());
    audit.append(record(0)).unwrap();
    let store = store.with_records(std::sync::Arc::clone(&audit));
    let signer = issuer().detached_signer();
    let dropped = issuer().detached_signer();
    let opts = ChainOptions {
        slack: false,
        synced: false,
    };
    let rows = || {
        (
            db.value("SELECT count(*) FROM cluster_in_force"),
            db.value("SELECT count(*) FROM audit_key_ceilings"),
            db.value("SELECT count(*) FROM audit"),
            db.value("SELECT count(*) FROM cluster_in_force_entries"),
        )
    };
    let change = |fault: Option<CommitFault>| {
        let change = store.begin_change().unwrap();
        change
            .record_in_force(1, &entries("{}", [(1, 1), (2, 2)]), &signer)
            .unwrap();
        change
            .record_key_ceiling(&dropped.kid(), &dropped.public_key(), 1, &signer)
            .unwrap();
        change.chain(vec![record(1)], opts).unwrap();
        if let Some(fault) = fault {
            audit.fail_next_commit(fault, true);
        }
        change.commit()
    };
    for fault in [CommitFault::ServerRefused, CommitFault::LostBeforeCommit] {
        // A lost commit's outcome is open to the caller; the rows say which.
        change(Some(fault)).expect_err("the commit fails");
        assert_eq!(rows(), (0, 0, 1, 0), "{fault:?}: a row without the others");
    }
    change(None).unwrap();
    assert_eq!(rows(), (1, 1, 2, 2));
    let newest = store.newest_in_force().unwrap().unwrap();
    assert_eq!((newest.epoch, newest.seq), (1, 1));

    // Another epoch than the one the node acts at: fenced, and the unit writes nothing.
    let change = store.begin_change().unwrap();
    assert!(matches!(
        change.record_in_force(2, &InForceDigests::of_text("{}"), &signer),
        Err(attenuo_audit::AuditError::LeaderFenced { .. })
    ));
    drop(change.abandon(attenuo_audit::AuditError::Storage("given up".into())));
    assert_eq!(rows(), (1, 1, 2, 2));
}

/// A cluster change unit (no tenant) drains the default tenant's pending records before its
/// own records, as at schema 14: `audit_pending` has row-level security from schema 15, so the
/// unit drains in the default tenant's scope. The log runs as a member of the owner, which
/// row-level security holds (a superuser would see the row either way).
#[test]
fn a_cluster_change_chains_the_default_pending_records_first() {
    use attenuo_audit::{AuditSink, ChainOptions, PostgresAudit};
    let Some(db) = Bare::new("a_cluster_change_chains_the_default_pending_records_first") else {
        return;
    };
    let (lease, store) = led(&db, "a");
    let mut config = db.config.clone();
    config.session_role = Some(crate::row_security::owner_member_role(&db.admin).into());
    let audit = std::sync::Arc::new(
        PostgresAudit::open(&config, &lease.fence())
            .unwrap()
            .with_drain_interval(std::time::Duration::from_secs(3600)),
    );
    let first = audit.append(record(0)).unwrap();
    let store = store.with_records(std::sync::Arc::clone(&audit));
    let signer = issuer().detached_signer();
    let change = store.begin_change().unwrap();
    change
        .record_in_force(1, &InForceDigests::of_text("{}"), &signer)
        .unwrap();
    // A pending record of the default tenant, as a revocation leaves it, planted here so that
    // no drain is woken for it.
    let pending = record(5);
    let json = attenuo_audit::canonical_record_json(&pending).replace('\'', "''");
    db.sql(&format!(
        "INSERT INTO audit_pending (tenant, record_id, record_json, slack, created_at) \
         VALUES ('default', '{}', '{json}', false, '2026-10-23T00:00:00Z')",
        pending.id
    ))
    .unwrap();
    let own = record(1);
    change
        .chain(
            vec![own.clone()],
            ChainOptions {
                slack: false,
                synced: false,
            },
        )
        .unwrap();
    change.commit().unwrap();
    let ids: Vec<String> = audit
        .range(1, 10)
        .unwrap()
        .into_iter()
        .map(|e| e.record.id.to_string())
        .collect();
    assert_eq!(
        ids,
        vec![
            first.record.id.to_string(),
            pending.id.to_string(),
            own.id.to_string()
        ],
        "the pending record goes first"
    );
    assert_eq!(db.value("SELECT count(*) FROM audit_pending"), 0);
    assert!(audit.verify_chain().unwrap().ok);
}

/// A change unit of the cluster tables in a chain of the tenant tables
/// (`ClusterStore::begin_change_in`): the platform's promotion writes the digests in force, a
/// ceiling of the platform chain and its record in one transaction. The record goes on the
/// platform chain, the ceiling row names that chain, and the default chain is untouched; a
/// commit that fails leaves none of them. For the default tenant it is the unit of
/// `begin_change`, whose ceiling is the default chain's.
#[test]
fn a_change_unit_in_the_platform_chain_commits_its_rows_with_its_record_or_none() {
    use attenuo_audit::postgres::CommitFault;
    use attenuo_audit::{AuditChainsIn as _, ChainOptions, PostgresAudit};
    use attenuo_core::TenantId;
    let Some(db) =
        Bare::new("a_change_unit_in_the_platform_chain_commits_its_rows_with_its_record_or_none")
    else {
        return;
    };
    let (lease, store) = led(&db, "a");
    let audit = std::sync::Arc::new(PostgresAudit::open(&db.config, &lease.fence()).unwrap());
    let opts = ChainOptions {
        slack: false,
        synced: false,
    };
    let platform = TenantId::platform();
    audit.chain_append(&platform, record(0), opts).unwrap();
    audit.append(record(1)).unwrap();
    let store = store.with_records(std::sync::Arc::clone(&audit));
    let signer = issuer().detached_signer();
    let dropped = issuer().detached_signer();
    let rows = || {
        (
            db.value("SELECT count(*) FROM cluster_in_force"),
            db.value("SELECT count(*) FROM audit_key_ceilings WHERE chain = 'platform'"),
            db.value("SELECT count(*) FROM audit_key_ceilings WHERE chain IS NULL"),
            db.value("SELECT count(*) FROM tenant_audit WHERE tenant = 'platform'"),
            db.value("SELECT count(*) FROM audit"),
        )
    };
    let own = record(2);
    let change = |fault: Option<CommitFault>| {
        let change = store.begin_change_in(&platform).unwrap();
        assert_eq!(change.tenant(), Some(&platform));
        change
            .record_in_force(1, &InForceDigests::of_text("{}"), &signer)
            .unwrap();
        change
            .record_key_ceiling(&dropped.kid(), &dropped.public_key(), 1, &signer)
            .unwrap();
        change.chain(vec![own.clone()], opts).unwrap();
        if let Some(fault) = fault {
            audit.fail_next_commit(fault, true);
        }
        change.commit()
    };
    for fault in [CommitFault::ServerRefused, CommitFault::LostBeforeCommit] {
        change(Some(fault)).expect_err("the commit fails");
        assert_eq!(
            rows(),
            (0, 0, 0, 1, 1),
            "{fault:?}: a row without the others"
        );
    }
    change(None).unwrap();
    assert_eq!(rows(), (1, 1, 0, 2, 1));
    let entry = audit
        .chain_entry_by_record_id(&platform, &own.id.to_string())
        .unwrap()
        .expect("the record is on the platform chain");
    assert_eq!(entry.seq, 2);
    assert!(audit
        .entry_by_record_id(&own.id.to_string())
        .unwrap()
        .is_none());
    // The default tenant's unit is `begin_change`'s: its ceiling is the default chain's.
    let change = store.begin_change_in(&TenantId::default_tenant()).unwrap();
    assert_eq!(change.tenant(), None);
    let other = issuer().detached_signer();
    change
        .record_key_ceiling(&other.kid(), &other.public_key(), 1, &signer)
        .unwrap();
    change.commit().unwrap();
    assert_eq!(rows(), (1, 1, 1, 2, 1));
}
