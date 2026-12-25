//! One audit chain per tenant on Postgres (ADR-0039 section 6; plan PR 5, part 5a): the
//! triggers of schema 14, each refusing what it is there for, as the runtime role with its
//! tenant set (so row-level security holds too) and as the superuser; verify finding a copied
//! entry and a relabelled chain at their first seq; the version of a checkpoint held to its
//! chain; and row-level security on the new tables.

use attenuo_audit::{
    genesis_v2, AuditChainsIn, AuditError, AuditLog, AuditSink, ChainOptions, ChainRef, Checkpoint,
};
use attenuo_core::TenantId;

use crate::audit::{issuer, keys, log, now, refused_with, roles_ready, signed, sql};
use crate::common::record;
use crate::{base, sqlstate, Schema};

pub(crate) const PLAIN: ChainOptions = ChainOptions {
    slack: false,
    synced: false,
};

pub(crate) fn t(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

/// A fresh schema whose runtime role has its grants, or `None` after saying why `test` is
/// skipped.
pub(crate) fn ready(test: &str) -> Option<Schema> {
    let config = base(test)?;
    if std::env::var("ATTENUO_TEST_POSTGRES_THROWAWAY").as_deref() != Ok("1") {
        eprintln!(
            "{test}: skipped, it runs as the roles of roles.sql; set \
             ATTENUO_TEST_POSTGRES_THROWAWAY=1 on a cluster made for the tests"
        );
        return None;
    }
    roles_ready(test, &config).then(|| Schema::new(config))
}

/// Run `stmts` as the runtime role with the tenant `tenant` set, in one transaction.
fn as_tenant(schema: &Schema, tenant: &str, stmts: &str) -> Result<(), AuditError> {
    sql(
        schema,
        &format!("SET LOCAL ROLE attenuo_runtime; SET LOCAL attenuo.tenant = '{tenant}'; {stmts}"),
    )
}

/// The leader epoch now.
const EPOCH: &str = "(SELECT epoch FROM cluster_epoch WHERE id = 1)";

/// A row of `to` at `seq` made from the row of `from` at `from_seq`: linked to `prev` (an SQL
/// expression), hashed as `hash` says (`rehash`: as `audit_entry_hash` makes it; else as
/// stored), holding the record of the row it copies, at the leader epoch. A record id is in a
/// chain once, so a copy within one chain takes a record id that ends in `seq`.
fn copy_row(from: &str, from_seq: u64, to: &str, seq: u64, prev: &str, rehash: bool) -> String {
    let hash = if rehash {
        format!("audit_entry_hash({seq}, {prev}, a.record_json)")
    } else {
        "a.entry_hash".to_string()
    };
    let rows = if from == to {
        format!("({})", crate::audit::fresh_id_rows("tenant_audit", seq))
    } else {
        "tenant_audit".to_string()
    };
    format!(
        "INSERT INTO tenant_audit (tenant, seq, prev_hash, entry_hash, record_id, at, decision, \
         reason, originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
         arguments_digest, session_id, policy_ids, record_json, kind, chain_id, epoch) \
         SELECT '{to}', {seq}, {prev}, {hash}, a.record_id, a.at, a.decision, a.reason, \
         a.originating_subject, a.agents, a.chain_depth, a.chain_digest, a.leases, a.server, \
         a.tool, a.arguments_digest, a.session_id, a.policy_ids, a.record_json, a.kind, \
         a.chain_id, {EPOCH} FROM {rows} a WHERE a.tenant = '{from}' AND a.seq = {from_seq}"
    )
}

/// The hash of the row of `tenant` at `seq`, as an SQL expression.
fn hash_of(tenant: &str, seq: u64) -> String {
    format!("(SELECT entry_hash FROM tenant_audit WHERE tenant = '{tenant}' AND seq = {seq})")
}

/// The head of `tenant` moved over its newest row.
fn head_to_top(tenant: &str) -> String {
    format!(
        "UPDATE tenant_audit_heads SET seq = a.seq, entry_hash = a.entry_hash, epoch = a.epoch \
         FROM (SELECT seq, entry_hash, epoch FROM tenant_audit WHERE tenant = '{tenant}' \
         ORDER BY seq DESC LIMIT 1) a WHERE tenant = '{tenant}'"
    )
}

/// Test 2 of the plan on Postgres: an entry of A copied into B is refused by the triggers,
/// whether it keeps its link, takes B's link, or is hashed again for it; with the triggers
/// off (the superuser's `session_replication_role = replica`), verify finds it at its seq.
#[test]
fn an_entry_copied_to_another_chain_is_refused_and_verify_finds_it() {
    let Some(schema) = ready("an_entry_copied_to_another_chain_is_refused_and_verify_finds_it")
    else {
        return;
    };
    let log = log(&schema);
    let (a, b) = (t("chain-a"), t("chain-b"));
    log.chain_append(&a, record(0), PLAIN).unwrap();
    log.chain_append(&a, record(1), PLAIN).unwrap();
    log.chain_append(&b, record(2), PLAIN).unwrap();
    let b1 = hash_of("chain-b", 1);
    let rehashed = format!(
        "{}; {}",
        copy_row("chain-a", 2, "chain-b", 2, &b1, true),
        head_to_top("chain-b")
    );
    // The runtime role of B does not even see A's rows (row-level security): it copies
    // nothing.
    as_tenant(&schema, "chain-b", &rehashed).unwrap();
    assert_eq!(log.chain_head(&b).unwrap().unwrap().seq, 1);
    // The superuser sees them; the triggers hold it. As stored: A's link, A's hash.
    refused_with(
        sql(
            &schema,
            &format!(
                "{}; {}",
                copy_row("chain-a", 2, "chain-b", 2, "a.prev_hash", false),
                head_to_top("chain-b")
            ),
        ),
        "P0001",
        "does not link",
    );
    // B's link, A's hash.
    refused_with(
        sql(&schema, &copy_row("chain-a", 2, "chain-b", 2, &b1, false)),
        "P0001",
        "does not hash",
    );
    // B's link, hashed again: still A's record.
    refused_with(
        sql(&schema, &rehashed),
        "P0001",
        "names another tenant in its record",
    );
    assert_eq!(log.chain_head(&b).unwrap().unwrap().seq, 1);

    sql(
        &schema,
        &format!("SET LOCAL session_replication_role = replica; {rehashed}"),
    )
    .unwrap();
    let report = log.chain_verify(&b).unwrap();
    assert!(!report.ok, "{report:?}");
    assert_eq!(report.first_bad_seq, Some(2));
    assert!(log.chain_verify(&a).unwrap().ok);
}

/// Test 3 of the plan on Postgres: A's chain relabelled as B's (every row, its head and its
/// `chain_meta` row, with the triggers off) fails verify at seq 1.
#[test]
fn a_chain_relabelled_to_another_tenant_fails_at_seq_1() {
    let Some(schema) = ready("a_chain_relabelled_to_another_tenant_fails_at_seq_1") else {
        return;
    };
    let log = log(&schema);
    let (a, b) = (t("chain-a"), t("chain-b"));
    for i in 0..3 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    refused_with(
        sql(
            &schema,
            "UPDATE tenant_audit SET tenant = 'chain-b' WHERE tenant = 'chain-a'",
        ),
        "P0001",
        "append-only",
    );
    sql(
        &schema,
        "SET LOCAL session_replication_role = replica; \
         INSERT INTO chain_meta VALUES ('chain-b', 2, 1); \
         UPDATE tenant_audit_heads SET tenant = 'chain-b' WHERE tenant = 'chain-a'; \
         UPDATE tenant_audit SET tenant = 'chain-b' WHERE tenant = 'chain-a';",
    )
    .unwrap();
    let report = log.chain_verify(&b).unwrap();
    assert!(!report.ok, "{report:?}");
    assert_eq!(report.first_bad_seq, Some(1));
}

/// The head triggers: a head starts at seq 0 at its own tenant's genesis (not the default
/// chain's), with its `chain_meta` row, at the leader epoch; a head names its tenant's newest
/// row at commit, so a row of B with A's head moved over it (the wrong head) is refused, and
/// so is a head that names a row of another tenant; a head never goes back or changes tenant.
#[test]
fn the_head_triggers_keep_each_tenants_head_on_its_own_rows() {
    let Some(schema) = ready("the_head_triggers_keep_each_tenants_head_on_its_own_rows") else {
        return;
    };
    let log = log(&schema);
    let (a, b) = (t("chain-a"), t("chain-b"));
    log.chain_append(&a, record(0), PLAIN).unwrap();
    log.chain_append(&b, record(1), PLAIN).unwrap();
    let zeros = "0".repeat(64);
    let meta = "INSERT INTO chain_meta VALUES ('chain-c', 2, 1)";
    // The default chain's genesis, or seq 1, for a new head.
    refused_with(
        as_tenant(
            &schema,
            "chain-c",
            &format!(
                "{meta}; INSERT INTO tenant_audit_heads (tenant, seq, entry_hash, epoch) \
                 VALUES ('chain-c', 0, '{zeros}', {EPOCH})"
            ),
        ),
        "P0001",
        "starts at seq 0, at its genesis",
    );
    refused_with(
        as_tenant(
            &schema,
            "chain-c",
            &format!(
                "{meta}; INSERT INTO tenant_audit_heads (tenant, seq, entry_hash, epoch) \
                 VALUES ('chain-c', 1, tenant_genesis('chain-c'), {EPOCH})"
            ),
        ),
        "P0001",
        "starts at seq 0, at its genesis",
    );
    // No chain_meta row; another epoch.
    refused_with(
        as_tenant(
            &schema,
            "chain-c",
            &format!(
                "INSERT INTO tenant_audit_heads (tenant, seq, entry_hash, epoch) \
                 VALUES ('chain-c', 0, tenant_genesis('chain-c'), {EPOCH})"
            ),
        ),
        "P0001",
        "needs its chain_meta row",
    );
    refused_with(
        as_tenant(
            &schema,
            "chain-c",
            &format!(
                "{meta}; INSERT INTO tenant_audit_heads (tenant, seq, entry_hash, epoch) \
                 VALUES ('chain-c', 0, tenant_genesis('chain-c'), {EPOCH} + 1)"
            ),
        ),
        "P0001",
        "starts at the leader epoch",
    );
    // The genesis is the one the store computes.
    assert_eq!(
        schema
            .admin
            .with_raw_tx(|tx| tx.value_text("SELECT tenant_genesis('chain-c')"))
            .unwrap(),
        genesis_v2("chain-c")
    );
    // A good row of B (B's record, B's link, hashed for it) with A's head moved instead of
    // B's: refused at commit, as the superuser too.
    let wrong_head = format!(
        "{}; UPDATE tenant_audit_heads SET seq = 2, entry_hash = {} WHERE tenant = 'chain-a'",
        copy_row("chain-b", 1, "chain-b", 2, &hash_of("chain-b", 1), true),
        hash_of("chain-b", 2),
    );
    let err = sql(&schema, &wrong_head).expect_err("the wrong head");
    assert_eq!(sqlstate(&err).as_deref(), Some("P0001"), "{err}");
    assert!(err.to_string().contains("audit head of tenant"), "{err}");
    // B's row with B's head: it commits.
    sql(
        &schema,
        &format!(
            "{}; {}",
            copy_row("chain-b", 1, "chain-b", 2, &hash_of("chain-b", 1), true),
            head_to_top("chain-b")
        ),
    )
    .unwrap();
    assert!(log.chain_verify(&b).unwrap().ok);
    // A head that goes back, or moves to another tenant.
    refused_with(
        sql(
            &schema,
            "UPDATE tenant_audit_heads SET seq = 1 WHERE tenant = 'chain-b'",
        ),
        "P0001",
        "only moves forward",
    );
    refused_with(
        sql(
            &schema,
            "UPDATE tenant_audit_heads SET tenant = 'chain-b' WHERE tenant = 'chain-a'",
        ),
        "P0001",
        "only moves forward",
    );
    // A row of the default tenant's name is no tenant chain's.
    refused_with(
        sql(&schema, "INSERT INTO chain_meta VALUES ('default', 2, 1)"),
        "23514",
        "chain_meta",
    );
    // The form of schema 19: a version 1 chain's imported section ends below its first
    // version 2 seq; a version 2 chain has no imported section; the version is 1 or 2.
    for (version, v2_from, base) in [(1, 1, 1), (1, 3, 5), (2, 4, 3), (2, 1, 1), (3, 1, 0)] {
        refused_with(
            sql(
                &schema,
                &format!(
                    "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq, base_seq) \
                     VALUES ('chain-d', {version}, {v2_from}, {base})"
                ),
            ),
            "23514",
            "chain_meta",
        );
    }
    refused_with(
        sql(
            &schema,
            "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq, base_seq) \
             VALUES ('chain-d', 1, 4, -1)",
        ),
        "23514",
        "chain_meta",
    );
}

/// The append-only rules of the tenant tables, for the superuser too: no update, no truncate,
/// a delete only under the tenant's anchor (schema 15), an anchor only as a prune stores it; a
/// checkpoint names a row of its tenant that is there.
#[test]
fn the_tenant_tables_are_append_only() {
    let Some(schema) = ready("the_tenant_tables_are_append_only") else {
        return;
    };
    let log = log(&schema);
    let a = t("chain-a");
    log.chain_append(&a, record(0), PLAIN).unwrap();
    log.chain_append(&a, record(1), PLAIN).unwrap();
    for (stmt, text) in [
        ("UPDATE chain_meta SET v2_from_seq = 1", "append-only"),
        ("DELETE FROM chain_meta", "append-only"),
        ("TRUNCATE chain_meta CASCADE", "append-only"),
        ("UPDATE tenant_audit SET tool = 'x'", "append-only"),
        ("DELETE FROM tenant_audit", "not covered by a prune anchor"),
        ("TRUNCATE tenant_audit", "append-only"),
        ("DELETE FROM tenant_audit_heads", "append-only"),
        ("TRUNCATE tenant_audit_heads CASCADE", "append-only"),
        ("TRUNCATE tenant_checkpoints", "append-only"),
        ("TRUNCATE tenant_audit_anchors", "append-only"),
        (
            "INSERT INTO tenant_audit_anchors VALUES ('chain-a', 1, repeat('a', 64), 2, \
             repeat('b', 64), NULL, NULL, 'at', 'k', 's', 'done', NULL)",
            "stored as deleting",
        ),
        (
            "INSERT INTO tenant_checkpoints VALUES ('chain-a', 2, \
             (SELECT entry_hash FROM tenant_audit WHERE tenant = 'chain-a' AND seq = 1), \
             'at', 'k', 's')",
            "another hash",
        ),
        (
            "INSERT INTO tenant_checkpoints VALUES ('chain-a', 3, \
             (SELECT entry_hash FROM tenant_audit WHERE tenant = 'chain-a' AND seq = 2), \
             'at', 'k', 's')",
            "past the head",
        ),
        (
            "INSERT INTO tenant_checkpoints VALUES ('chain-a', 0, tenant_genesis('chain-a'), \
             'at', 'k', 's')",
            "another hash",
        ),
    ] {
        refused_with(sql(&schema, stmt), "P0001", text);
    }
    // A record whose tenant is missing, a row past a gap, one of another record id or epoch.
    refused_with(
        sql(
            &schema,
            &copy_row("chain-a", 2, "chain-a", 4, &hash_of("chain-a", 2), true),
        ),
        "P0001",
        "does not link",
    );
    refused_with(
        sql(
            &schema,
            &copy_row("chain-a", 2, "chain-a", 3, &hash_of("chain-a", 2), true)
                .replace(&format!(", {EPOCH} FROM"), &format!(", {EPOCH} + 1 FROM")),
        ),
        "P0001",
        "leader epoch",
    );
    refused_with(
        sql(
            &schema,
            &copy_row("chain-a", 2, "chain-a", 3, &hash_of("chain-a", 2), true)
                .replace("a.record_id,", "'other',"),
        ),
        "P0001",
        "another record id",
    );
}

/// Test 4 of the plan on Postgres: a version 1 checkpoint is none of a tenant's chain, and a
/// version 2 one is none of the default chain. The store refuses to sign or keep either for
/// the wrong chain, and a row put there by someone with the insert grant does not count: not
/// in the reads, not as the head's checkpoint, and a signed verify reports it.
#[test]
fn a_checkpoint_of_the_wrong_version_counts_for_nothing() {
    let Some(schema) = ready("a_checkpoint_of_the_wrong_version_counts_for_nothing") else {
        return;
    };
    let issuer = issuer();
    let log = signed(&schema, &issuer, 1000);
    let keys = keys(&issuer);
    let a = t("chain-a");
    let e = log.chain_append(&a, record(0), PLAIN).unwrap();
    let d = log.append(record(1)).unwrap();
    let signer = issuer.detached_signer();
    let v1 = Checkpoint::sign(&signer, 1, &e.entry_hash, now()).unwrap();
    let v2 = Checkpoint::sign_in(&signer, &ChainRef::of(&a), 1, &d.entry_hash, now()).unwrap();
    // A's head with a version 1 checkpoint, the default head with a version 2 one, by the
    // runtime role as the triggers let it.
    as_tenant(
        &schema,
        "chain-a",
        &format!(
            "INSERT INTO tenant_checkpoints VALUES ('chain-a', 1, '{}', '{}', '{}', '{}')",
            v1.head_hash, v1.at, v1.kid, v1.signature
        ),
    )
    .unwrap();
    sql(
        &schema,
        &format!(
            "SET LOCAL ROLE attenuo_runtime; INSERT INTO checkpoints VALUES (1, '{}', '{}', \
             '{}', '{}')",
            v2.head_hash, v2.at, v2.kid, v2.signature
        ),
    )
    .unwrap();
    assert!(log.chain_checkpoints_between(&a, 0, 9).unwrap().is_empty());
    assert!(log.checkpoints_between(0, 9).unwrap().is_empty());
    let report = log.chain_verify_signed(&a, &keys).unwrap();
    assert!(
        !report.ok && report.bad_checkpoints.len() == 1,
        "{report:?}"
    );
    let report = log.verify_chain_signed(&keys).unwrap();
    assert!(
        !report.ok && report.bad_checkpoints.len() == 1,
        "{report:?}"
    );
    // The head's checkpoint is asked for: the row there does not verify, so it is refused,
    // not taken.
    let r = log.chain_checkpoint_signed(&a, now());
    assert!(matches!(r, Err(AuditError::Corrupt { .. })), "{r:?}");
}

/// Test 5 of the plan on Postgres: A's checkpoint copied into B's chain at a seq whose head
/// hash it names (the triggers then let it in) does not verify for B and counts for nothing.
#[test]
fn a_checkpoint_of_one_chain_does_not_count_for_another() {
    let Some(schema) = ready("a_checkpoint_of_one_chain_does_not_count_for_another") else {
        return;
    };
    let issuer = issuer();
    let log = signed(&schema, &issuer, 1000);
    let keys = keys(&issuer);
    let (a, b) = (t("chain-a"), t("chain-b"));
    log.chain_append(&a, record(0), PLAIN).unwrap();
    log.chain_append(&b, record(1), PLAIN).unwrap();
    let cp = log.chain_checkpoint_signed(&a, now()).unwrap();
    let copy = "INSERT INTO tenant_checkpoints SELECT 'chain-b', seq, head_hash, at, kid, \
                signature FROM tenant_checkpoints WHERE tenant = 'chain-a' AND seq = 1";
    refused_with(sql(&schema, copy), "P0001", "another hash");
    sql(
        &schema,
        &format!("SET LOCAL session_replication_role = replica; {copy}"),
    )
    .unwrap();
    assert!(log.chain_checkpoints_between(&b, 0, 9).unwrap().is_empty());
    let report = log.chain_verify_signed(&b, &keys).unwrap();
    assert!(
        !report.ok && report.bad_checkpoints.len() == 1,
        "{report:?}"
    );
    assert_eq!(log.chain_checkpoints_between(&a, 0, 9).unwrap(), vec![cp]);
}

/// Row-level security on the tables of schema 14, as the runtime role: a transaction of A
/// reads only A's rows of each, a filter on B reads nothing, and it can make no row for B;
/// with no tenant set it reads nothing; in platform scope it reads every row and writes none.
#[test]
fn the_chain_tables_keep_to_their_tenant() {
    let Some(schema) = ready("the_chain_tables_keep_to_their_tenant") else {
        return;
    };
    let issuer = issuer();
    let log = signed(&schema, &issuer, 1000);
    for (tenant, n) in [("chain-a", 2), ("chain-b", 3)] {
        for i in 0..n {
            log.chain_append(&t(tenant), record(i), PLAIN).unwrap();
        }
        log.chain_checkpoint_signed(&t(tenant), now()).unwrap();
    }
    let count = |setup: &str, table: &str, filter: &str| -> i64 {
        schema
            .admin
            .with_raw_tx(|tx| {
                tx.batch(&format!("SET LOCAL ROLE attenuo_runtime; {setup}"))?;
                tx.value_i64(&format!("SELECT count(*) FROM {table} WHERE {filter}"))
            })
            .unwrap()
    };
    let a = "SET LOCAL attenuo.tenant = 'chain-a';";
    let platform = "SET LOCAL attenuo.scope = 'platform';";
    for (table, of_a, all) in [
        ("chain_meta", 1, 2),
        ("tenant_audit_heads", 1, 2),
        ("tenant_audit", 2, 5),
        ("tenant_checkpoints", 1, 2),
    ] {
        assert_eq!(count(a, table, "true"), of_a, "{table}");
        assert_eq!(count(a, table, "tenant = 'chain-b'"), 0, "{table}");
        assert_eq!(count("", table, "true"), 0, "{table}");
        assert_eq!(count(platform, table, "true"), all, "{table}");
    }
    // A transaction of A makes no row of B, and moves no head of B.
    let err = as_tenant(
        &schema,
        "chain-a",
        "INSERT INTO chain_meta VALUES ('chain-c', 2, 1)",
    )
    .expect_err("a row of another tenant");
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
    as_tenant(
        &schema,
        "chain-a",
        "DO $m$ BEGIN UPDATE tenant_audit_heads SET seq = seq WHERE tenant = 'chain-b'; \
         IF FOUND THEN RAISE EXCEPTION 'moved'; END IF; END $m$",
    )
    .unwrap();
    // Platform scope writes nothing.
    let err = sql(
        &schema,
        &format!("SET LOCAL ROLE attenuo_runtime; {platform} INSERT INTO chain_meta VALUES ('chain-c', 2, 1)"),
    )
    .expect_err("platform scope writes nothing");
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
}

/// Plan test 8 on Postgres: with the signer down, each tenant's chain is stopped at its own
/// bound, and B keeps appending until B's bound whatever A's tail. Once the signer is back,
/// A's next append waits at A's bound for a checkpoint of A, and is written. The store's
/// signing kids then name the key of A's checkpoint.
#[test]
fn a_down_signer_stops_each_chain_at_its_own_bound() {
    let Some(schema) = ready("a_down_signer_stops_each_chain_at_its_own_bound") else {
        return;
    };
    let (switch, issuer) = crate::audit::switched_issuer();
    let every = 3;
    let log = log(&schema).with_checkpointing(issuer.detached_signer(), every);
    let (a, b) = (t("acme"), t("beta"));
    switch.set_down(true);
    let bound = attenuo_audit::ordinary_tail_limit(every) - 1;
    for tenant in [&a, &b] {
        for i in 0..bound {
            log.chain_append(tenant, record(i as usize), PLAIN)
                .unwrap_or_else(|e| panic!("{tenant} at {i}: {e}"));
        }
        let r = log.chain_append(tenant, record(99), PLAIN);
        assert!(matches!(r, Err(AuditError::Signer(_))), "{tenant}: {r:?}");
        assert_eq!(log.chain_head(tenant).unwrap().unwrap().seq, bound);
    }
    assert!(log
        .chain_checkpoints_between(&a, 0, u64::MAX)
        .unwrap()
        .is_empty());
    switch.set_down(false);
    let next = log.chain_append(&a, record(100), PLAIN).unwrap();
    assert_eq!(next.seq, bound + 1);
    assert!(log.chain_checkpoint_covering(&a, 1).unwrap().is_some());
    log.chain_settle_checkpoints(&a).unwrap();
    let report = log.chain_verify_signed(&a, &keys(&issuer)).unwrap();
    assert!(report.ok, "{report:?}");
    assert!(log.signing_kids().unwrap().contains(&issuer.key_id()));
    assert_eq!(
        log.chain_append(&b, record(101), PLAIN).unwrap().seq,
        bound + 1
    );
}

/// Plan test 7 on Postgres: while chain A is appended to without pause on another thread, and
/// with one chain served per pass, B's checkpoint asked for is signed (a settle of B returns
/// within the signing budget, not after A's flood).
#[test]
fn a_flood_in_one_chain_does_not_hold_back_anothers_checkpoint() {
    let Some(schema) = ready("a_flood_in_one_chain_does_not_hold_back_anothers_checkpoint") else {
        return;
    };
    let issuer = issuer();
    let log = std::sync::Arc::new(signed(&schema, &issuer, 2).with_chains_per_pass(1));
    let (a, b) = (t("a-flood"), t("b-quiet"));
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flood = {
        let (log, stop, a) = (log.clone(), stop.clone(), a.clone());
        std::thread::spawn(move || {
            let mut n = 0usize;
            while !stop.load(std::sync::atomic::Ordering::Acquire) {
                log.chain_append(&a, record(n), PLAIN).unwrap();
                n += 1;
            }
            n
        })
    };
    // A has crossed a few boundaries before B owes one (or the flood stopped: its join
    // below says why).
    while log.chain_head(&a).unwrap().map_or(0, |e| e.seq) < 6 && !flood.is_finished() {
        std::thread::yield_now();
    }
    log.chain_append(&b, record(0), PLAIN).unwrap();
    log.chain_append(&b, record(1), PLAIN).unwrap();
    let settled = log.chain_settle_checkpoints(&b);
    stop.store(true, std::sync::atomic::Ordering::Release);
    let appended = flood.join().unwrap();
    settled.unwrap();
    assert!(appended >= 6);
    let cps = log.chain_checkpoints_between(&b, 0, u64::MAX).unwrap();
    assert_eq!(cps.iter().map(|c| c.seq).collect::<Vec<_>>(), [2]);
    assert!(log.chain_verify_signed(&a, &keys(&issuer)).unwrap().ok);
}

/// Plan PR 7: in one pass of the signer, a tenant's key that fails holds back only the chains
/// that key signs. Own keys required, two chains a pass: A's key goes down once A owes a
/// checkpoint, D (another key) owes one too, and both are served in one pass, A first. D's
/// head is signed by D's key, and A is answered with its signer's error.
#[test]
fn a_failing_key_holds_back_only_its_own_chains_in_a_pass() {
    let Some(schema) = ready("a_failing_key_holds_back_only_its_own_chains_in_a_pass") else {
        return;
    };
    let platform = issuer();
    let log = signed(&schema, &platform, 3).with_chains_per_pass(2);
    log.chains_require_own_keys();
    let (switch, own_a) = crate::audit::switched_issuer();
    let own_d = issuer();
    let (a, d) = (t("a-down"), t("d-good"));
    log.chain_set_signer(&a, Some(own_a.detached_signer()))
        .unwrap();
    log.chain_set_signer(&d, Some(own_d.detached_signer()))
        .unwrap();
    // Below the boundary: no pass is asked for yet.
    for i in 0..2 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
        log.chain_append(&d, record(i), PLAIN).unwrap();
    }
    switch.set_down(true);
    // One pass for both heads, A first in the round.
    let r = log.chains_checkpoint_if_new(now());
    assert!(matches!(r, Err(AuditError::Signer(_))), "{r:?}");
    let cp = log
        .chain_checkpoint_covering(&d, 2)
        .unwrap()
        .expect("D's head is checkpointed in the same pass");
    assert_eq!((cp.seq, cp.kid), (2, own_d.key_id()));
    assert!(log.chain_checkpoint_covering(&a, 2).unwrap().is_none());
    switch.set_down(false);
}

/// Plan PR 7: a chain whose pass fails does not hold back the chains the cap left out of that
/// pass: the round goes on at once for them, and the failed chain waits for the retry. One
/// chain a pass, the retry an hour away: A's key is down, A and D both owe a boundary (written
/// by another handle, so no pass is asked for), and one pass serves A first. D's boundary is
/// signed by the next pass, at once, not at the retry.
#[test]
fn a_failed_chain_does_not_hold_back_the_chains_the_cap_left_out() {
    let Some(schema) = ready("a_failed_chain_does_not_hold_back_the_chains_the_cap_left_out")
    else {
        return;
    };
    let platform = issuer();
    let log = signed(&schema, &platform, 3)
        .with_chains_per_pass(1)
        .with_signer_retry_every(std::time::Duration::from_secs(3600));
    log.chains_require_own_keys();
    let (switch, own_a) = crate::audit::switched_issuer();
    let own_d = issuer();
    let (a, d) = (t("a-down"), t("d-good"));
    log.chain_set_signer(&a, Some(own_a.detached_signer()))
        .unwrap();
    log.chain_set_signer(&d, Some(own_d.detached_signer()))
        .unwrap();
    // The signer's thread runs, and its passes so far had no tenant chain to serve.
    log.append(record(0)).unwrap();
    log.checkpoint_signed(now()).unwrap();
    // Another handle writes both chains past a boundary: it asks this handle for nothing.
    let writer = crate::audit::log(&schema);
    switch.set_down(true);
    for i in 0..3 {
        writer.chain_append(&a, record(i), PLAIN).unwrap();
        writer.chain_append(&d, record(i), PLAIN).unwrap();
    }
    // One pass: the default chain's head, then A (first in the round, its key down).
    log.append(record(1)).unwrap();
    let _ = log.checkpoint_signed(now());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let cp = loop {
        if let Some(cp) = log.chain_checkpoint_covering(&d, 3).unwrap() {
            break cp;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "D's boundary waits for the retry of A's failed pass"
        );
        std::thread::yield_now();
    };
    assert_eq!((cp.seq, cp.kid), (3, own_d.key_id()));
    assert!(log.chain_checkpoint_covering(&a, 3).unwrap().is_none());
    switch.set_down(false);
}

/// Plan PR 7: a chain with no key fails closed on its own and is no failure of the signer:
/// its waiters are answered `NoCheckpointSigner`, and the signer is not reported failing.
#[test]
fn a_keyless_chain_does_not_make_the_signer_failing() {
    let Some(schema) = ready("a_keyless_chain_does_not_make_the_signer_failing") else {
        return;
    };
    let log = signed(&schema, &issuer(), 3);
    log.chains_require_own_keys();
    let (keyless, own) = (t("keyless"), t("owned"));
    log.chain_set_signer(&own, Some(issuer().detached_signer()))
        .unwrap();
    for i in 0..3 {
        log.chain_append(&own, record(i), PLAIN).unwrap();
        log.chain_append(&keyless, record(i), PLAIN).unwrap();
    }
    let r = log.chain_settle_checkpoints(&keyless);
    assert!(matches!(r, Err(AuditError::NoCheckpointSigner)), "{r:?}");
    log.chain_settle_checkpoints(&own).unwrap();
    assert!(
        !log.signer_state().0,
        "a keyless chain is no failure of the signer"
    );
}

/// A flood of one chain's appends holds one connection of the pool: one append at a time
/// takes the chain's turn, a place among its tenant's connections and a connection, and waits
/// on the chain's head; the others wait for the turn holding neither. So with a pool of 4,
/// B's append and the default tenant's are written while A's head is held, and once it is
/// free every one of A's appends is written, in turn.
#[test]
fn a_flood_of_one_chain_leaves_the_pool_to_another() {
    let Some(schema) = ready("a_flood_of_one_chain_leaves_the_pool_to_another") else {
        return;
    };
    let mut config = schema.config.clone();
    config.pool_size = 4;
    config.checkout_timeout = std::time::Duration::from_secs(3);
    config.lock_timeout = std::time::Duration::from_secs(60);
    config.statement_timeout = std::time::Duration::from_secs(60);
    config.io_timeout = std::time::Duration::from_secs(60);
    let log = attenuo_audit::PostgresAudit::open(&config, &schema.fence)
        .unwrap()
        .with_drain_interval(std::time::Duration::from_secs(3600));
    let (a, b) = (t("a-flood"), t("b-quiet"));
    log.chain_shares().set(&a, 16);
    log.chain_append(&a, record(0), PLAIN).unwrap();
    let (gate, watcher) = (schema.open(|_| {}), schema.open(|_| {}));
    let flood = 6;
    std::thread::scope(|scope| {
        let held = crate::hold(
            scope,
            &gate,
            "SELECT 1 FROM tenant_audit_heads WHERE tenant = 'a-flood' FOR UPDATE".into(),
            false,
        );
        let share = log.chain_shares().get(&a).unwrap();
        let appends: Vec<_> = (1..=flood)
            .map(|n| {
                let (log, a) = (&log, a.clone());
                scope.spawn(move || log.chain_append(&a, record(n), PLAIN))
            })
            .collect();
        // One waits for A's head with a connection; the rest wait for the turn without one.
        assert!(
            crate::wait_blocked(&watcher, held.pid, 1, || appends
                .iter()
                .any(|h| h.is_finished())),
            "one append of A waits for A's head"
        );
        assert!(crate::eventually(|| share.held() == flood));
        let quiet = log.chain_append(&b, record(100), PLAIN);
        assert_eq!(quiet.expect("B's append is written while A's wait").seq, 1);
        log.append(record(200))
            .expect("the default chain's append is written while A's wait");
        held.finish();
        for h in appends {
            h.join()
                .unwrap()
                .expect("each of A's appends is written in its turn");
        }
    });
    assert_eq!(log.chain_head(&a).unwrap().unwrap().seq, 1 + flood as u64);
    assert_eq!(log.chain_shares().get(&a).unwrap().held(), 0);
    assert!(log.chain_verify(&a).unwrap().ok);
}

/// Twenty appends of one healthy tenant at once, with a pool of 16 (a bound of 8 for the
/// tenant), are all written: they wait for the chain's turn, they are not refused.
#[test]
fn many_appends_of_one_tenant_at_once_all_go_through() {
    let Some(schema) = ready("many_appends_of_one_tenant_at_once_all_go_through") else {
        return;
    };
    let mut config = schema.config.clone();
    config.pool_size = 16;
    let log = attenuo_audit::PostgresAudit::open(&config, &schema.fence)
        .unwrap()
        .with_drain_interval(std::time::Duration::from_secs(3600));
    let a = t("a-busy");
    log.chain_shares().set(&a, 64);
    let n = 20;
    let barrier = std::sync::Barrier::new(n);
    let outcomes: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..n)
            .map(|i| {
                let (log, a, barrier) = (&log, a.clone(), &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    log.chain_append(&a, record(i), PLAIN)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for r in &outcomes {
        assert!(r.is_ok(), "{outcomes:?}");
    }
    assert_eq!(log.chain_head(&a).unwrap().unwrap().seq, n as u64);
    assert!(log.chain_verify(&a).unwrap().ok);
}

/// An append that holds the chain's turn and stalls on the chain's head (held elsewhere)
/// past the lock timeout fails with `Overloaded` (the head's `55P03`), and the appends that
/// wait for the turn fail with `Overloaded` at their deadline too: none hangs.
#[test]
fn a_stalled_turn_makes_its_waiters_fail_busy() {
    let Some(schema) = ready("a_stalled_turn_makes_its_waiters_fail_busy") else {
        return;
    };
    let mut config = schema.config.clone();
    config.pool_size = 8;
    config.lock_timeout = std::time::Duration::from_millis(300);
    let log = attenuo_audit::PostgresAudit::open(&config, &schema.fence)
        .unwrap()
        .with_drain_interval(std::time::Duration::from_secs(3600));
    let a = t("a-stall");
    log.chain_append(&a, record(0), PLAIN).unwrap();
    let gate = schema.open(|_| {});
    let started = std::time::Instant::now();
    let outcomes: Vec<_> = std::thread::scope(|scope| {
        let held = crate::hold(
            scope,
            &gate,
            "SELECT 1 FROM tenant_audit_heads WHERE tenant = 'a-stall' FOR UPDATE".into(),
            false,
        );
        let handles: Vec<_> = (1..=4)
            .map(|n| {
                let (log, a) = (&log, a.clone());
                scope.spawn(move || log.chain_append(&a, record(n), PLAIN))
            })
            .collect();
        let out: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        held.finish();
        out
    });
    assert!(
        started.elapsed() < std::time::Duration::from_secs(20),
        "bounded: {:?}",
        started.elapsed()
    );
    for r in &outcomes {
        assert!(
            matches!(r, Err(AuditError::Overloaded(why)) if *why == attenuo_audit::CHAIN_BUSY),
            "{outcomes:?}"
        );
    }
    // Nothing is left held: the chain takes appends again.
    assert_eq!(log.chain_append(&a, record(9), PLAIN).unwrap().seq, 2);
}

/// Two tenants flooding at once hold at most the tenants' total of the pool together: with a
/// pool of 4 (2 for a tenant, 3 for the tenants together), two calls of A and one of B wait
/// with a connection each (replay markers, on a lock of the markers' table: calls that take a
/// place and no turn), the rest of both tenants' calls are refused (`CONNECTIONS_FULL`), and
/// the default tenant's unit, and then the platform chain's append, still get the last
/// connection.
#[test]
fn two_tenants_flooding_leave_the_default_tenant_a_connection() {
    use attenuo_audit::ReplayStore;
    let Some(schema) = ready("two_tenants_flooding_leave_the_default_tenant_a_connection") else {
        return;
    };
    let mut config = schema.config.clone();
    config.pool_size = 4;
    config.checkout_timeout = std::time::Duration::from_secs(2);
    config.lock_timeout = std::time::Duration::from_secs(60);
    config.statement_timeout = std::time::Duration::from_secs(60);
    config.io_timeout = std::time::Duration::from_secs(60);
    let log = attenuo_audit::PostgresAudit::open(&config, &schema.fence)
        .unwrap()
        .with_drain_interval(std::time::Duration::from_secs(3600));
    let store = log.store();
    let (gate, watcher) = (
        // Held while the calls open their connections.
        schema.open(|c| c.idle_in_transaction_timeout = std::time::Duration::from_secs(60)),
        schema.open(|_| {}),
    );
    let mark = |tenant: &str, i: usize| {
        let key = format!("{tenant}-{i}");
        store.use_all_once_for(&t(tenant), &[(&key, 1_800_000_060)], 1_800_000_000, 1000)
    };
    std::thread::scope(|scope| {
        let held = crate::hold(
            scope,
            &gate,
            "LOCK TABLE used_credentials IN ACCESS EXCLUSIVE MODE".into(),
            false,
        );
        let mut waiting: Vec<_> = (0..2)
            .map(|i| {
                let mark = &mark;
                scope.spawn(move || mark("a-two", i))
            })
            .collect();
        assert!(
            crate::wait_blocked(&watcher, held.pid, 2, || waiting
                .iter()
                .any(|h| h.is_finished())),
            "two calls of A wait on the table"
        );
        let third = mark("a-two", 2);
        assert!(
            matches!(third, Err(AuditError::Overloaded(why)) if why == attenuo_audit::CONNECTIONS_FULL),
            "A at its bound: {third:?}"
        );
        waiting.push({
            let mark = &mark;
            scope.spawn(move || mark("b-two", 0))
        });
        assert!(
            crate::wait_blocked(&watcher, held.pid, 3, || waiting
                .iter()
                .any(|h| h.is_finished())),
            "a call of B waits on the table"
        );
        let second = mark("b-two", 1);
        assert!(
            matches!(second, Err(AuditError::Overloaded(why)) if why == attenuo_audit::CONNECTIONS_FULL),
            "the tenants together hold their total: {second:?}"
        );
        let unit = attenuo_audit::RecordedChanges::begin_change(&log);
        unit.chain(vec![record(200)], PLAIN).unwrap();
        unit.commit()
            .map_err(|f| f.error)
            .expect("the default tenant's unit gets the connection left");
        // The platform chain is not a tenant's: it takes no place among the tenants'
        // connections either.
        log.chain_append(&TenantId::platform(), record(201), PLAIN)
            .expect("the platform chain gets the connection left");
        held.finish();
        for h in waiting {
            h.join().unwrap().unwrap();
        }
    });
}

/// A store that keeps one connection for the platform's own work counts the tenants' bounds from
/// the others: with a pool of 4 they have two of three places together. With the other three
/// connections taken by the default tenant, the platform's work on a tenant's chain gets the
/// kept one, which no other call takes. A pool of one is refused.
#[test]
fn a_connection_kept_for_the_platforms_work_is_not_the_tenants_or_the_defaults() {
    const TEST: &str =
        "a_connection_kept_for_the_platforms_work_is_not_the_tenants_or_the_defaults";
    let Some(schema) = ready(TEST) else {
        return;
    };
    let mut config = schema.config.clone();
    config.pool_size = 4;
    config.checkout_timeout = std::time::Duration::from_millis(500);
    let open = |config: &attenuo_audit::PostgresConfig| {
        attenuo_audit::PostgresAudit::open(config, &schema.fence)
            .unwrap()
            .with_drain_interval(std::time::Duration::from_secs(3600))
            .with_platform_connection()
    };
    let log = open(&config).unwrap();
    let (a, b) = (t("a-kept"), t("b-kept"));
    let held = [&a, &b].map(|t| log.hold_tenant_connections(t));
    assert_eq!(held.each_ref().map(Vec::len), [1, 1]);
    let rest = log.hold_shared_connections();
    assert_eq!(rest.len(), 3, "all but the kept one");
    let read = || log.range(1, 1);
    assert!(attenuo_audit::is_load(&read().unwrap_err()));
    let on_a = || log.chain_head(&a);
    drop(held);
    assert!(attenuo_audit::is_load(&on_a().unwrap_err()));
    attenuo_audit::platform_work(on_a).expect("the kept connection");
    assert!(attenuo_audit::is_load(&read().unwrap_err()), "still kept");
    drop(rest);
    read().unwrap();
    on_a().unwrap();

    config.pool_size = 1;
    let refused = open(&config).map(drop).unwrap_err().to_string();
    assert!(refused.contains("it needs 2 at least"), "{refused}");
}

/// A tenant at its bound of connections: its replay markers and an admin retention call made
/// for it (a request's thread) wait for a place among its connections like its other calls
/// and are refused (`CONNECTIONS_FULL`); they never use a background job's connection. The
/// background work on its chain (the signer, a delivery the sink records) runs on its kind's
/// own connection, and the default tenant's markers are not held back. With a pool of 3 (one
/// connection for a tenant), one append of A waits on A's head holding A's place.
#[test]
fn a_tenant_at_its_bound_waits_for_its_markers_and_leaves_its_jobs_a_connection() {
    use attenuo_audit::ReplayStore;
    let Some(schema) = ready("a_tenant_at_its_bound_waits_for_its_markers_and_leaves_its_jobs")
    else {
        return;
    };
    let mut config = schema.config.clone();
    config.pool_size = 3;
    config.checkout_timeout = std::time::Duration::from_secs(2);
    config.lock_timeout = std::time::Duration::from_secs(60);
    config.statement_timeout = std::time::Duration::from_secs(60);
    config.io_timeout = std::time::Duration::from_secs(60);
    let log = attenuo_audit::PostgresAudit::open(&config, &schema.fence)
        .unwrap()
        .with_drain_interval(std::time::Duration::from_secs(3600));
    let a = t("a-bound");
    log.chain_append(&a, record(0), PLAIN).unwrap();
    let store = log.store();
    assert_eq!(store.tenant_connection_bounds(), (1, 2));
    let now = 1_800_000_000;
    fn full<T>(r: &Result<T, AuditError>) -> bool {
        matches!(r, Err(AuditError::Overloaded(why)) if *why == attenuo_audit::CONNECTIONS_FULL)
    }
    let (gate, watcher) = (schema.open(|_| {}), schema.open(|_| {}));
    std::thread::scope(|scope| {
        let held = crate::hold(
            scope,
            &gate,
            "SELECT 1 FROM tenant_audit_heads WHERE tenant = 'a-bound' FOR UPDATE".into(),
            false,
        );
        let waiting = {
            let (log, a) = (&log, a.clone());
            scope.spawn(move || log.chain_append(&a, record(1), PLAIN))
        };
        assert!(
            crate::wait_blocked(&watcher, held.pid, 1, || waiting.is_finished()),
            "an append of A waits for A's head"
        );
        let marked = store.use_all_once_for(&a, &[("a-key", now + 60)], now, 100);
        assert!(full(&marked), "A's markers wait for A's place: {marked:?}");
        let read = store.is_used_for(&a, "a-key", now);
        assert!(full(&read), "A's marker reads wait for A's place: {read:?}");
        let admin = log.chain_retention(&a).unwrap().newest_anchor();
        assert!(
            full(&admin),
            "an admin retention call for A takes A's place, not a job's connection: {admin:?}"
        );
        assert_eq!(
            store
                .use_all_once_for(
                    &TenantId::default_tenant(),
                    &[("d-key", now + 60)],
                    now,
                    100
                )
                .unwrap(),
            attenuo_audit::ReplayOutcome::Recorded,
            "the default tenant takes no tenant's place"
        );
        attenuo_audit::BackgroundJob::Delivery
            .run(|| log.chain_retention(&a).unwrap().newest_anchor())
            .expect("the sink's record for A runs on the delivery connection");
        attenuo_audit::FenceScope::Background
            .run(|| log.chain_head(&a))
            .expect("the signer's read of A runs on the signer's connection");
        held.finish();
        assert_eq!(waiting.join().unwrap().unwrap().seq, 2);
    });
}

/// Two tenants flooding while every kind of background job holds its connection still leave
/// the default tenant a connection, on a small pool and on the default pool of 16: the
/// tenants' calls (replay markers here, each waiting on a lock of the markers' table with a
/// connection) take at most what the tenants and the jobs may hold together, the pool less
/// one (without jobs, the tenants' total), and the rest are refused (`CONNECTIONS_FULL`).
#[test]
fn two_tenants_flooding_beside_every_job_leave_the_default_tenant_a_connection() {
    use attenuo_audit::ReplayStore;
    let Some(schema) = ready("two_tenants_flooding_beside_every_job_leave_the_default") else {
        return;
    };
    // (pool, whether the jobs run, the job connections that fit, the tenants' calls that get a
    // connection). Without jobs, the tenants together hold at most their total (14 of 16).
    for (pool, run_jobs, jobs, tenants) in [(4, true, 3, 0), (16, true, 4, 11), (16, false, 0, 14)]
    {
        let mut config = schema.config.clone();
        config.pool_size = pool;
        config.checkout_timeout = std::time::Duration::from_secs(2);
        config.lock_timeout = std::time::Duration::from_secs(60);
        config.statement_timeout = std::time::Duration::from_secs(60);
        config.io_timeout = std::time::Duration::from_secs(60);
        let log = attenuo_audit::PostgresAudit::open(&config, &schema.fence)
            .unwrap()
            .with_drain_interval(std::time::Duration::from_secs(3600));
        let store = log.store();
        let held_jobs = if run_jobs {
            store.hold_job_connections()
        } else {
            Vec::new()
        };
        assert_eq!(held_jobs.len(), jobs, "pool {pool}: the jobs that fit");
        // The connections the flood opens may take a while: the lock stays held meanwhile.
        let gate =
            schema.open(|c| c.idle_in_transaction_timeout = std::time::Duration::from_secs(60));
        std::thread::scope(|scope| {
            let held = crate::hold(
                scope,
                &gate,
                "LOCK TABLE used_credentials IN ACCESS EXCLUSIVE MODE".into(),
                false,
            );
            let calls: Vec<_> = ["a-flood", "b-flood"]
                .into_iter()
                .flat_map(|name| {
                    (0..pool).map(move |i| (t(name), format!("{name}-{pool}-{jobs}-{i}")))
                })
                .map(|(tenant, key)| {
                    scope.spawn(move || {
                        store.use_all_once_for(
                            &tenant,
                            &[(&key, 1_800_000_060)],
                            1_800_000_000,
                            1000,
                        )
                    })
                })
                .collect();
            // The calls past the bound are refused within the short wait; then every call
            // left holds a place and a connection, waiting on the table (none can finish while
            // it is locked).
            let refused = calls.len() - tenants;
            assert!(
                crate::eventually(|| calls.iter().filter(|h| h.is_finished()).count() >= refused),
                "pool {pool}: the calls past the bound are answered"
            );
            assert_eq!(
                calls.iter().filter(|h| h.is_finished()).count(),
                refused,
                "pool {pool}: {tenants} calls hold a connection"
            );
            log.append(record(500))
                .expect("the default tenant gets the connection left");
            held.finish();
            let outcomes: Vec<_> = calls.into_iter().map(|h| h.join().unwrap()).collect();
            let ok = outcomes.iter().filter(|r| r.is_ok()).count();
            let full = outcomes
                .iter()
                .filter(|r| matches!(r, Err(AuditError::Overloaded(why)) if *why == attenuo_audit::CONNECTIONS_FULL))
                .count();
            assert_eq!((ok, full), (tenants, refused), "pool {pool}: {outcomes:?}");
        });
        drop(held_jobs);
    }
}

/// With the default timeouts (`lock_timeout` and `statement_timeout` both 5 s), a wait for
/// the chain's head held elsewhere ends at the statement's timeout as often as at the lock's:
/// either way the append fails `CHAIN_BUSY` (a 503), never as a fault of the store.
#[test]
fn a_wait_for_the_head_with_the_default_timeouts_is_busy() {
    let Some(schema) = ready("a_wait_for_the_head_with_the_default_timeouts_is_busy") else {
        return;
    };
    let defaults = attenuo_audit::PostgresConfig::new("");
    let mut config = schema.config.clone();
    config.lock_timeout = defaults.lock_timeout;
    config.statement_timeout = defaults.statement_timeout;
    config.io_timeout = defaults.io_timeout;
    assert_eq!(config.lock_timeout, config.statement_timeout);
    let log = attenuo_audit::PostgresAudit::open(&config, &schema.fence)
        .unwrap()
        .with_drain_interval(std::time::Duration::from_secs(3600));
    let a = t("a-default");
    log.chain_append(&a, record(0), PLAIN).unwrap();
    let gate = schema.open(|c| c.idle_in_transaction_timeout = std::time::Duration::from_secs(60));
    std::thread::scope(|scope| {
        let held = crate::hold(
            scope,
            &gate,
            "SELECT 1 FROM tenant_audit_heads WHERE tenant = 'a-default' FOR UPDATE".into(),
            false,
        );
        let r = log.chain_append(&a, record(1), PLAIN);
        assert!(
            matches!(&r, Err(AuditError::Overloaded(why)) if *why == attenuo_audit::CHAIN_BUSY),
            "{r:?}"
        );
        held.finish();
    });
    assert_eq!(log.chain_append(&a, record(2), PLAIN).unwrap().seq, 2);
}

/// A lock timeout on the fence's epoch row (a takeover holding it) is a fault of the store,
/// not a busy chain: the append fails with the database's error, never with `CHAIN_BUSY`,
/// while a lock timeout on the chain's head is `CHAIN_BUSY`
/// (`a_stalled_turn_makes_its_waiters_fail_busy`).
#[test]
fn a_fence_lock_timeout_is_not_a_busy_chain() {
    let Some(schema) = ready("a_fence_lock_timeout_is_not_a_busy_chain") else {
        return;
    };
    let mut config = schema.config.clone();
    config.lock_timeout = std::time::Duration::from_millis(300);
    let log = attenuo_audit::PostgresAudit::open(&config, &schema.fence)
        .unwrap()
        .with_drain_interval(std::time::Duration::from_secs(3600));
    let a = t("a-fence");
    log.chain_append(&a, record(0), PLAIN).unwrap();
    let gate = schema.open(|_| {});
    std::thread::scope(|scope| {
        let held = crate::hold(
            scope,
            &gate,
            "SELECT 1 FROM cluster_epoch WHERE id = 1 FOR UPDATE".into(),
            false,
        );
        let r = log.chain_append(&a, record(1), PLAIN);
        assert!(
            matches!(&r, Err(e) if !matches!(e, AuditError::Overloaded(_))),
            "{r:?}"
        );
        held.finish();
    });
    assert_eq!(log.chain_append(&a, record(2), PLAIN).unwrap().seq, 2);
}

/// A slack batch (a revocation, a narrowing reload) takes neither the chain's turn nor a
/// place among the tenant's connections: with the tenant's one place held by a call waiting
/// on a lock (a pool of 2), its slack append still commits, while an ordinary append waits for the
/// place and is refused.
#[test]
fn a_slack_append_needs_no_place_of_its_tenant() {
    use attenuo_audit::ReplayStore;
    let Some(schema) = ready("a_slack_append_needs_no_place_of_its_tenant") else {
        return;
    };
    let mut config = schema.config.clone();
    config.pool_size = 2;
    config.checkout_timeout = std::time::Duration::from_secs(2);
    config.lock_timeout = std::time::Duration::from_secs(60);
    config.statement_timeout = std::time::Duration::from_secs(60);
    config.io_timeout = std::time::Duration::from_secs(60);
    let log = attenuo_audit::PostgresAudit::open(&config, &schema.fence)
        .unwrap()
        .with_drain_interval(std::time::Duration::from_secs(3600));
    let a = t("a-slack");
    log.chain_append(&a, record(0), PLAIN).unwrap();
    let (gate, watcher) = (
        // Held while the calls open their connections.
        schema.open(|c| c.idle_in_transaction_timeout = std::time::Duration::from_secs(60)),
        schema.open(|_| {}),
    );
    std::thread::scope(|scope| {
        let held = crate::hold(
            scope,
            &gate,
            "LOCK TABLE used_credentials IN ACCESS EXCLUSIVE MODE".into(),
            false,
        );
        // A's markers wait on the table, on A's one place.
        let marking = {
            let (store, a) = (log.store(), a.clone());
            scope.spawn(move || {
                store.use_all_once_for(&a, &[("k", 1_800_000_060)], 1_800_000_000, 100)
            })
        };
        assert!(
            crate::wait_blocked(&watcher, held.pid, 1, || marking.is_finished()),
            "A's markers wait on the table"
        );
        let plain = log.chain_append(&a, record(1), PLAIN);
        assert!(
            matches!(plain, Err(AuditError::Overloaded(why)) if why == attenuo_audit::CONNECTIONS_FULL),
            "{plain:?}"
        );
        let slack = ChainOptions {
            slack: true,
            ..PLAIN
        };
        assert_eq!(log.chain_append(&a, record(2), slack).unwrap().seq, 2);
        // A change unit of A takes A's place like any call made for a request.
        let unit = attenuo_audit::RecordedChangesIn::begin_change(&log, &a);
        let chained = unit.chain(vec![record(3)], PLAIN);
        assert!(
            matches!(&chained, Err(AuditError::Overloaded(why)) if *why == attenuo_audit::CONNECTIONS_FULL),
            "{chained:?}"
        );
        drop(unit);
        held.finish();
        marking.join().unwrap().unwrap();
    });
}

/// A change unit holds a place among its tenant's connections from its first write to its
/// end: with a bound of one connection (a pool of 2), A's other calls are refused while A's
/// unit is open, and go through once it ends.
#[test]
fn a_change_unit_holds_its_tenants_place() {
    use attenuo_audit::{RecordedChangesIn, ReplayStore};
    let Some(schema) = ready("a_change_unit_holds_its_tenants_place") else {
        return;
    };
    let mut config = schema.config.clone();
    config.pool_size = 2;
    config.checkout_timeout = std::time::Duration::from_secs(2);
    let log = attenuo_audit::PostgresAudit::open(&config, &schema.fence)
        .unwrap()
        .with_drain_interval(std::time::Duration::from_secs(3600));
    let a = t("a-unit-place");
    let store = log.store();
    let unit = RecordedChangesIn::begin_change(&log, &a);
    let issued = attenuo_audit::IssuedLease::new(
        attenuo_core::LeaseId::new("lease-1"),
        None,
        crate::audit::now(),
        "b",
        "https://idp.example",
        "alice",
    );
    unit.register_issued(&issued).unwrap();
    let marked = store.use_all_once_for(&a, &[("k1", 1_800_000_060)], 1_800_000_000, 100);
    assert!(
        matches!(&marked, Err(AuditError::Overloaded(why)) if *why == attenuo_audit::CONNECTIONS_FULL),
        "{marked:?}"
    );
    unit.commit().map_err(|f| f.error).unwrap();
    store
        .use_all_once_for(&a, &[("k2", 1_800_000_060)], 1_800_000_000, 100)
        .expect("the place came back");
}

/// A unit's commit whose outcome is open is looked up under the place the unit holds, never
/// a second one: with a bound of one connection for the tenant (a pool of 2), the lookup still
/// runs and finds the record (`found: true`), rather than being refused and leaving the outcome
/// unknown.
#[test]
fn an_open_commit_is_looked_up_under_the_place_held() {
    use attenuo_audit::RecordedChangesIn;
    let Some(schema) = ready("an_open_commit_is_looked_up_under_the_place_held") else {
        return;
    };
    let mut config = schema.config.clone();
    config.pool_size = 2;
    config.checkout_timeout = std::time::Duration::from_secs(2);
    let log = attenuo_audit::PostgresAudit::open(&config, &schema.fence)
        .unwrap()
        .with_drain_interval(std::time::Duration::from_secs(3600));
    let a = t("a-open");
    log.chain_append(&a, record(0), PLAIN).unwrap();
    log.fail_next_commit(attenuo_audit::postgres::CommitFault::ErrorAfterCommit, true);
    let unit = RecordedChangesIn::begin_change(&log, &a);
    unit.chain(vec![record(1)], PLAIN).unwrap();
    let err = unit.commit().map_err(|f| f.error).unwrap_err();
    assert!(
        matches!(err, AuditError::OutcomeUnknown { found: true }),
        "{err:?}"
    );
    assert_eq!(log.chain_head(&a).unwrap().unwrap().seq, 2);
}

/// A change unit gives its chain's turn back as soon as its transaction ends: while its commit
/// still looks up an outcome left open, the next append of the chain goes ahead.
#[test]
fn a_unit_gives_its_turn_back_when_its_transaction_ends() {
    use attenuo_audit::RecordedChangesIn;
    let Some(schema) = ready("a_unit_gives_its_turn_back_when_its_transaction_ends") else {
        return;
    };
    let mut config = schema.config.clone();
    config.lock_timeout = std::time::Duration::from_secs(2);
    let log = attenuo_audit::PostgresAudit::open(&config, &schema.fence)
        .unwrap()
        .with_drain_interval(std::time::Duration::from_secs(3600));
    let a = t("a-gives");
    log.chain_append(&a, record(0), PLAIN).unwrap();
    let (in_lookup, wait_lookup) = std::sync::mpsc::channel::<()>();
    let (go, wait_go) = std::sync::mpsc::channel::<()>();
    log.fail_next_commit(attenuo_audit::postgres::CommitFault::ErrorAfterCommit, true);
    log.before_next_lookup(move || {
        in_lookup.send(()).unwrap();
        let _ = wait_go.recv_timeout(std::time::Duration::from_secs(30));
    });
    std::thread::scope(|scope| {
        let unit = {
            let (log, a) = (&log, a.clone());
            scope.spawn(move || {
                let unit = RecordedChangesIn::begin_change(log, &a);
                unit.chain(vec![record(1)], PLAIN)?;
                unit.commit().map_err(|f| f.error)
            })
        };
        wait_lookup
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the unit's commit looks up its outcome");
        let next = log.chain_append(&a, record(2), PLAIN);
        go.send(()).unwrap();
        assert_eq!(next.unwrap().seq, 3, "the turn was given back");
        let done = unit.join().unwrap();
        assert!(
            matches!(done, Err(AuditError::OutcomeUnknown { found: true })),
            "{done:?}"
        );
    });
}

/// A tenant's flood of change units (an issuance, a renewal or an approval writes its lease
/// change and its record in one) holds one connection of the pool: each unit takes the chain's
/// turn before its place and connection, so with a pool of 4 one of A's units waits on A's
/// head with a connection, the two others wait for the turn holding none, and a unit of B and
/// one of the default tenant still commit. Once A's head is free all of A's units commit in
/// turn, and every place is given back.
#[test]
fn a_flood_of_one_tenants_units_leaves_the_pool_to_another() {
    use attenuo_audit::RecordedChangesIn;
    let Some(schema) = ready("a_flood_of_one_tenants_units_leaves_the_pool_to_another") else {
        return;
    };
    let mut config = schema.config.clone();
    config.pool_size = 4;
    config.checkout_timeout = std::time::Duration::from_secs(3);
    config.lock_timeout = std::time::Duration::from_secs(60);
    config.statement_timeout = std::time::Duration::from_secs(60);
    config.io_timeout = std::time::Duration::from_secs(60);
    let log = attenuo_audit::PostgresAudit::open(&config, &schema.fence)
        .unwrap()
        .with_drain_interval(std::time::Duration::from_secs(3600));
    let (a, b) = (t("a-units"), t("b-units"));
    log.chain_append(&a, record(0), PLAIN).unwrap();
    let unit_of = |tenant: &TenantId, n: usize| -> Result<(), AuditError> {
        let unit = RecordedChangesIn::begin_change(&log, tenant);
        unit.chain(vec![record(n)], PLAIN)?;
        unit.commit().map_err(|f| f.error)
    };
    let (gate, watcher) = (schema.open(|_| {}), schema.open(|_| {}));
    std::thread::scope(|scope| {
        let held = crate::hold(
            scope,
            &gate,
            "SELECT 1 FROM tenant_audit_heads WHERE tenant = 'a-units' FOR UPDATE".into(),
            false,
        );
        let waiting: Vec<_> = (1..=3)
            .map(|n| {
                let (a, unit_of) = (a.clone(), &unit_of);
                scope.spawn(move || unit_of(&a, n))
            })
            .collect();
        assert!(
            crate::wait_blocked(&watcher, held.pid, 1, || waiting
                .iter()
                .any(|h| h.is_finished())),
            "one unit of A waits for A's head"
        );
        assert!(
            crate::eventually(|| log.chain_turn_waiters(&a) == 2),
            "the two others wait for the chain's turn"
        );
        unit_of(&b, 100).expect("B's unit commits while A's wait");
        let unit = attenuo_audit::RecordedChanges::begin_change(&log);
        unit.chain(vec![record(200)], PLAIN).unwrap();
        unit.commit()
            .map_err(|f| f.error)
            .expect("the default tenant's unit commits while A's wait");
        assert_eq!(
            watcher.blocked_by(held.pid).unwrap(),
            1,
            "A's flood holds one connection"
        );
        held.finish();
        for h in waiting {
            h.join().unwrap().unwrap();
        }
    });
    assert_eq!(log.chain_head(&a).unwrap().unwrap().seq, 4);
    assert!(log.chain_verify(&a).unwrap().ok);
    // Every place and the turn were given back.
    unit_of(&a, 4).unwrap();
}

/// The first record the store takes in the own section of `tenant`'s imported chain: the
/// `tenant.import` record of an import marker the schema's owner writes here, as the import
/// command does.
pub(crate) fn first_own(
    schema: &Schema,
    log: &attenuo_audit::PostgresAudit,
    tenant: &TenantId,
    source: &attenuo_token::Issuer,
) -> attenuo_core::DecisionRecord {
    use attenuo_audit::tenant_import::{import_record, marker_for_tests, ImportRecord};
    let marker = marker_for_tests(&log.chain_head(tenant).unwrap().unwrap(), source);
    sql(
        schema,
        &format!(
            "INSERT INTO audit_meta (key, value) VALUES ('tenant_import:{tenant}', '{}')",
            marker.to_text()
        ),
    )
    .unwrap();
    import_record(&marker, tenant, ImportRecord::Tenant, now())
}

/// What a single-tenant SQLite log signed by `issuer` every two entries retains after four
/// entries, never pruned: an import of seqs 1 to 4 and their checkpoints.
pub(crate) fn sqlite_source(issuer: &attenuo_token::Issuer) -> attenuo_audit::ChainImport {
    let source = attenuo_audit::SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 2);
    for i in 0..4 {
        source.append(record(i)).unwrap();
        source.settle_checkpoints().unwrap();
    }
    attenuo_audit::ChainImport {
        entries: source.range(1, 100).unwrap(),
        checkpoints: source.checkpoints_between(0, u64::MAX).unwrap(),
        anchors: Vec::new(),
    }
}

/// `stmt`, which reads its source rows from `pg_temp.src`, as the runtime role with the tenant
/// `tenant` set, in one transaction: `src` holds the rows `query` reads as the superuser, so
/// that row-level security does not empty the source and pass the insert for nothing.
fn runtime_from(tenant: &str, query: &str, stmt: &str) -> String {
    format!(
        "CREATE TEMP TABLE src ON COMMIT DROP AS {query}; \
         GRANT SELECT ON src TO attenuo_runtime; \
         SET LOCAL ROLE attenuo_runtime; SET LOCAL attenuo.tenant = '{tenant}'; {stmt}"
    )
}

/// A source of [`runtime_from`]: the rows of `table` of `tenant`, with `rest`.
fn src_of(table: &str, tenant: &str, rest: &str) -> (String, String) {
    (
        format!("SELECT * FROM {table} WHERE tenant = '{tenant}' {rest}"),
        format!("FROM {table} WHERE tenant = '{tenant}' {rest}"),
    )
}

/// The imported section of a tenant's chain (schema 19) is written only by a member of the
/// schema owner's role: its `chain_meta` row, the head at its base, its rows, its checkpoints
/// and its anchors are each refused to the runtime role, with its tenant set. The owner's
/// writes are held to the form: a row of the section names no tenant, the head starts at the
/// base, an imported anchor is done and at or below the base, and a row at or past
/// `v2_from_seq` names its tenant. The guards hold with `standard_conforming_strings` off.
#[test]
fn an_imported_section_is_written_only_by_the_owner() {
    let Some(schema) = ready("an_imported_section_is_written_only_by_the_owner") else {
        return;
    };
    let (source, target) = (issuer(), issuer());
    let log = signed(&schema, &target, 2);
    let a = t("chain-a");
    let both = crate::audit::keys_of(&[&source, &target]);
    let import = sqlite_source(&source);
    let meta = log
        .chain_import(&a, &import, &crate::audit::keys_of(&[&source]))
        .unwrap();
    assert_eq!((meta.base_seq(), meta.v2_from_seq()), (0, 5));
    assert!(log.chain_verify_signed(&a, &both).unwrap().ok);
    log.chain_append(&a, first_own(&schema, &log, &a, &source), PLAIN)
        .unwrap();
    let owner = "attenuo: the chain_meta row of the imported chain";
    let x_meta = "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq, base_seq) \
                  VALUES ('chain-x', 1, 3, 0)";

    // chain_meta: a version 1 row is the owner's; a version 2 row the runtime's as before.
    refused_with(as_tenant(&schema, "chain-x", x_meta), "P0001", owner);
    as_tenant(
        &schema,
        "chain-v",
        "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq) VALUES ('chain-v', 2, 1)",
    )
    .unwrap();
    sql(&schema, x_meta).unwrap();

    // The head of an imported chain: started by the owner only, at its base and the genesis.
    let zeros = "repeat('0', 64)";
    let head = |seq: u64, hash: &str| {
        format!(
            "INSERT INTO tenant_audit_heads (tenant, seq, entry_hash, epoch) \
             VALUES ('chain-x', {seq}, {hash}, {EPOCH})"
        )
    };
    refused_with(
        as_tenant(&schema, "chain-x", &head(0, zeros)),
        "P0001",
        "is started only by the schema's owner",
    );
    for (seq, hash) in [(1, zeros), (0, "tenant_genesis('chain-x')")] {
        refused_with(
            sql(&schema, &head(seq, hash)),
            "P0001",
            "starts at its base_seq",
        );
    }
    sql(&schema, &head(0, zeros)).unwrap();

    // Rows below v2_from_seq: the owner's only, and naming no tenant.
    let row = |from_seq: u64, seq: u64, prev: &str| {
        format!(
            "{}; {}",
            copy_row("chain-a", from_seq, "chain-x", seq, prev, true),
            head_to_top("chain-x")
        )
    };
    refused_with(
        sql(
            &schema,
            &runtime_from(
                "chain-x",
                "SELECT * FROM tenant_audit WHERE tenant = 'chain-a' AND seq = 1",
                &row(1, 1, zeros).replace(
                    "FROM tenant_audit a WHERE a.tenant = 'chain-a' AND a.seq = 1",
                    "FROM pg_temp.src a",
                ),
            ),
        ),
        "P0001",
        "written only by the schema's owner",
    );
    refused_with(
        sql(&schema, &row(5, 1, zeros)),
        "P0001",
        "is in the imported section",
    );
    sql(&schema, &row(1, 1, zeros)).unwrap();
    sql(&schema, &row(2, 2, &hash_of("chain-x", 1))).unwrap();
    // At v2_from_seq a row names its tenant: a row of the imported section is refused there.
    refused_with(
        sql(&schema, &row(3, 3, &hash_of("chain-x", 2))),
        "P0001",
        "names another tenant",
    );

    // Checkpoints below v2_from_seq: the owner's only.
    let checkpoint = |seq: u64, hash: &str| {
        format!(
            "INSERT INTO tenant_checkpoints (tenant, seq, head_hash, at, kid, signature) \
             SELECT 'chain-x', {seq}, {hash}, at, kid, signature FROM tenant_checkpoints \
             WHERE tenant = 'chain-a' AND seq = 2"
        )
    };
    refused_with(
        {
            let (query, from) = src_of("tenant_checkpoints", "chain-a", "AND seq = 2");
            sql(
                &schema,
                &runtime_from(
                    "chain-x",
                    &query,
                    &checkpoint(2, &hash_of("chain-x", 2)).replace(&from, "FROM pg_temp.src"),
                ),
            )
        },
        "P0001",
        "written only by the schema's owner",
    );
    sql(&schema, &checkpoint(0, zeros)).unwrap();
    sql(&schema, &checkpoint(2, &hash_of("chain-x", 2))).unwrap();

    // Anchors below v2_from_seq: the owner's only, done, at or below the base, before any
    // row; none on a chain that is not imported.
    sql(
        &schema,
        "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq, base_seq) \
         VALUES ('chain-y', 1, 9, 4)",
    )
    .unwrap();
    let anchor = |tenant: &str, through: u64, state: &str| {
        format!(
            "INSERT INTO tenant_audit_anchors (tenant, through_seq, through_hash, prune_seq, \
             prune_entry_hash, previous_through_seq, archive_sha256, at, kid, signature, state, \
             shipped_at) SELECT '{tenant}', {through}, entry_hash, 6, entry_hash, NULL, NULL, \
             at, 'k', 's', '{state}', NULL FROM tenant_audit WHERE tenant = 'chain-a' AND seq = 1"
        )
    };
    refused_with(
        {
            let (query, from) = src_of("tenant_audit", "chain-a", "AND seq = 1");
            sql(
                &schema,
                &runtime_from(
                    "chain-y",
                    &query,
                    &anchor("chain-y", 4, "done").replace(&from, "FROM pg_temp.src"),
                ),
            )
        },
        "P0001",
        "is written only by the schema's owner",
    );
    refused_with(
        sql(&schema, &anchor("chain-y", 5, "done")),
        "P0001",
        "is an imported one",
    );
    refused_with(
        sql(&schema, &anchor("chain-y", 4, "deleting")),
        "P0001",
        "an imported anchor is done",
    );
    refused_with(
        sql(&schema, &anchor("chain-x", 0, "done")),
        "P0001",
        "is an imported one",
    );
    sql(&schema, &anchor("chain-y", 4, "done")).unwrap();

    // With standard_conforming_strings off, on a fresh connection: the same rules.
    let fresh = attenuo_audit::PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap();
    let old_strings = |stmt: &str| {
        fresh.with_write_tx(|_, tx| {
            tx.batch(&format!(
                "SET LOCAL standard_conforming_strings = off; {stmt}"
            ))
        })
    };
    sql(
        &schema,
        "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq, base_seq) \
         VALUES ('chain-z', 1, 3, 0); \
         INSERT INTO tenant_audit_heads (tenant, seq, entry_hash, epoch) \
         VALUES ('chain-z', 0, repeat('0', 64), (SELECT epoch FROM cluster_epoch WHERE id = 1))",
    )
    .unwrap();
    let z_row = |from_seq: u64, seq: u64, prev: &str| {
        format!(
            "{}; {}",
            copy_row("chain-a", from_seq, "chain-z", seq, prev, true),
            head_to_top("chain-z")
        )
    };
    refused_with(
        old_strings(&z_row(5, 1, zeros)),
        "P0001",
        "is in the imported section",
    );
    refused_with(
        old_strings(&runtime_from(
            "chain-z",
            "SELECT * FROM tenant_audit WHERE tenant = 'chain-a' AND seq = 1",
            &z_row(1, 1, zeros).replace(
                "FROM tenant_audit a WHERE a.tenant = 'chain-a' AND a.seq = 1",
                "FROM pg_temp.src a",
            ),
        )),
        "P0001",
        "written only by the schema's owner",
    );
    old_strings(&z_row(1, 1, zeros)).unwrap();

    // The imported chain the store wrote still verifies, and goes on.
    assert!(log.chain_verify_signed(&a, &both).unwrap().ok);
    let six = log.chain_append(&a, record(10), PLAIN).unwrap();
    assert_eq!(six.seq, 6);
}

/// A schema at version 18, or at 17 (both steps in one run), with the chain of a tenant, three
/// rows long and checkpointed: migration 19 adds `base_seq` (0 in every row) and the form of
/// `chain_meta`, replaces the chain's guards, and rewrites no table; the chain goes on from its
/// head, native.
#[test]
fn migration_19_loosens_chain_meta_and_rewrites_no_table() {
    let Some(base) = base("migration_19_loosens_chain_meta_and_rewrites_no_table") else {
        return;
    };
    for from in [18, 17] {
        migration_19_from(&base, from);
    }
}

/// [`migration_19_loosens_chain_meta_and_rewrites_no_table`] from version `from`.
fn migration_19_from(base: &attenuo_audit::PostgresConfig, from: u32) {
    let schema = Schema::new(base.clone());
    let mut config = base.clone();
    config.schema = crate::fresh("pgimported");
    let at = attenuo_audit::PostgresLeaseStore::migrate_to_for_tests(&config, from).unwrap();
    assert_eq!(at.version, from);
    let s = config.schema.clone();
    let admin = &schema.admin;
    let next_row = "INSERT INTO tenant_audit (tenant, seq, prev_hash, entry_hash, record_id, at, \
         decision, reason, originating_subject, agents, chain_depth, chain_digest, leases, \
         server, tool, arguments_digest, session_id, policy_ids, record_json, kind, \
         chain_id, epoch) \
         SELECT 'aa', x.s, x.p, audit_entry_hash(x.s, x.p, x.j), 'r' || x.s, \
         x.j::json ->> 'at', 'allow', 'r', 's', '[]', 0, 'd', '[]', 'srv', 'tool', 'ad', \
         NULL, '[]', x.j, 'decision', NULL, (SELECT epoch FROM cluster_epoch) FROM (SELECT \
         h.seq + 1 AS s, h.entry_hash AS p, '{\"at\":\"2026-10-22T21:00:00Z\",\"id\":\"r' \
         || (h.seq + 1) || '\",\"tenant\":\"aa\"}' AS j FROM tenant_audit_heads h \
         WHERE h.tenant = 'aa') x; \
         UPDATE tenant_audit_heads SET seq = t.seq, entry_hash = t.entry_hash, \
         epoch = t.epoch FROM (SELECT seq, entry_hash, epoch FROM tenant_audit \
         WHERE tenant = 'aa' ORDER BY seq DESC LIMIT 1) t WHERE tenant = 'aa';";
    admin
        .execute_batch(&format!(
            "SET search_path TO {s};
             INSERT INTO chain_meta VALUES ('aa', 2, 1);
             INSERT INTO tenant_audit_heads (tenant, seq, entry_hash, epoch)
                 VALUES ('aa', 0, tenant_genesis('aa'), (SELECT epoch FROM cluster_epoch));
             {next_row} {next_row} {next_row}
             INSERT INTO tenant_checkpoints (tenant, seq, head_hash, at, kid, signature)
                 SELECT 'aa', 2, entry_hash, at, 'k', 's' FROM tenant_audit
                 WHERE tenant = 'aa' AND seq = 2;
             RESET search_path;"
        ))
        .unwrap();
    let int = |sql: &str| admin.with_raw_tx(|tx| tx.value_i64(sql)).unwrap();
    let tables = [
        "chain_meta",
        "tenant_audit",
        "tenant_audit_heads",
        "tenant_checkpoints",
        "tenant_audit_anchors",
        "audit",
    ];
    let filenodes = || -> Vec<i64> {
        tables
            .iter()
            .map(|t| int(&format!("SELECT pg_relation_filenode('{s}.{t}')::bigint")))
            .collect()
    };
    let before = filenodes();
    let rows = |t: &str| int(&format!("SELECT count(*) FROM {s}.{t}"));
    let counts_before: Vec<i64> = tables.iter().map(|t| rows(t)).collect();
    assert_eq!(counts_before[1], 3);
    let done = attenuo_audit::PostgresLeaseStore::migrate(&config).unwrap();
    assert_eq!(
        (done.version, done.migrated_from),
        (attenuo_audit::postgres::POSTGRES_SCHEMA_VERSION, Some(from))
    );
    assert_eq!(filenodes(), before, "a migration rewrote a table");
    assert_eq!(
        tables.iter().map(|t| rows(t)).collect::<Vec<_>>(),
        counts_before
    );
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM {s}.chain_meta WHERE base_seq = 0 AND genesis_version = 2 \
             AND v2_from_seq = 1"
        )),
        1
    );
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM pg_constraint WHERE conrelid = '{s}.chain_meta'::regclass \
             AND conname IN ('chain_meta_genesis_version_check', 'chain_meta_v2_from_seq_check', \
             'chain_meta_base_seq_check', 'chain_meta_form_check')"
        )),
        4
    );
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM pg_trigger t WHERE NOT t.tgisinternal \
             AND t.tgname = 'chain_meta_insert' AND t.tgrelid = '{s}.chain_meta'::regclass"
        )),
        1
    );
    // The store opens at the current version with its expected triggers and guards; the chain
    // goes on.
    let fence = attenuo_audit::postgres::lead_for_tests(&config).unwrap();
    let log = attenuo_audit::PostgresAudit::open(&config, &fence).unwrap();
    let aa = t("aa");
    assert_eq!(
        log.chain_meta(&aa).unwrap(),
        Some(attenuo_audit::ChainMeta::NATIVE)
    );
    // The rows written here hold a short record, which the triggers hash but no reader
    // parses: the chain goes on from its head, linked to it.
    let head = int(&format!(
        "SELECT count(*) FROM {s}.tenant_audit_heads WHERE tenant = 'aa' AND seq = 3"
    ));
    assert_eq!(head, 1);
    let four = log.chain_append(&aa, record(4), PLAIN).unwrap();
    assert_eq!(four.seq, 4);
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM {s}.tenant_audit WHERE tenant = 'aa' AND seq = 3 \
             AND entry_hash = '{}'",
            four.prev_hash
        )),
        1
    );
    drop(log);
    crate::drop_schema(admin, &config);
}

/// The checks of `chain_meta` keep the imported form in range (schema 19): at least one
/// imported row, an imported head of at most `IMPORTED_HEAD_MAX`, and never the platform
/// chain, for the owner as for anyone. A forged imported section, which only the owner can
/// write here, holds up the tenant's first own record until its head has a checkpoint.
#[test]
fn chain_meta_is_kept_in_range_and_the_first_own_row_needs_the_imported_head_signed() {
    let Some(schema) =
        ready("chain_meta_is_kept_in_range_and_the_first_own_row_needs_the_imported_head_signed")
    else {
        return;
    };
    let (source, target) = (issuer(), issuer());
    let log = signed(&schema, &target, 2);
    log.chain_import(
        &t("chain-a"),
        &sqlite_source(&source),
        &crate::audit::keys_of(&[&source]),
    )
    .unwrap();
    let meta = |tenant: &str, v2_from: u64, base: u64| {
        format!(
            "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq, base_seq) \
             VALUES ('{tenant}', 1, {v2_from}, {base})"
        )
    };
    let max = attenuo_audit::IMPORTED_HEAD_MAX;
    for (tenant, v2_from, base) in [
        ("chain-e", 1, 0),
        ("chain-e", 5, 4),
        ("chain-g", max + 2, 0),
        ("chain-g", 1 << 62, 0),
        ("platform", 3, 0),
    ] {
        refused_with(
            sql(&schema, &meta(tenant, v2_from, base)),
            "23514",
            "chain_meta",
        );
    }
    sql(&schema, &meta("chain-g", max + 1, 0)).unwrap();

    // A forged section of two rows for a tenant with no chain, written as the owner.
    let zeros = "repeat('0', 64)";
    sql(
        &schema,
        &format!(
            "{}; INSERT INTO tenant_audit_heads (tenant, seq, entry_hash, epoch) \
             VALUES ('victim', 0, {zeros}, {EPOCH})",
            meta("victim", 3, 0)
        ),
    )
    .unwrap();
    for (from, seq, prev) in [(1, 1, zeros.to_string()), (2, 2, hash_of("victim", 1))] {
        sql(
            &schema,
            &format!(
                "{}; {}",
                copy_row("chain-a", from, "victim", seq, &prev, true),
                head_to_top("victim")
            ),
        )
        .unwrap();
    }
    let victim = t("victim");
    // With no import marker the store takes nothing.
    let r = log.chain_append(&victim, record(9), PLAIN);
    assert!(
        matches!(&r, Err(attenuo_audit::AuditError::Tenancy { code, .. })
            if *code == attenuo_audit::tenant_import::TENANT_IMPORT_UNRECORDED),
        "{r:?}"
    );
    // With a marker the owner forged too, the database still refuses the first own row.
    let first = first_own(&schema, &log, &victim, &source);
    let r = log.chain_append(&victim, first.clone(), PLAIN);
    assert!(
        matches!(&r, Err(e) if e.to_string().contains("needs the checkpoint of its head")),
        "{r:?}"
    );
    sql(
        &schema,
        &format!(
            "INSERT INTO tenant_checkpoints (tenant, seq, head_hash, at, kid, signature) \
             SELECT 'victim', 2, {}, at, kid, signature FROM tenant_checkpoints \
             WHERE tenant = 'chain-a' AND seq = 2",
            hash_of("victim", 2)
        ),
    )
    .unwrap();
    assert_eq!(log.chain_append(&victim, first, PLAIN).unwrap().seq, 3);
}

/// A record that waits for an imported chain whose own section is still empty stays where it
/// is while the chain's `tenant.import` record is written, and goes in right after it: the
/// import can be finished with records waiting.
#[test]
fn a_waiting_record_goes_in_after_the_import_record() {
    let Some(schema) = ready("a_waiting_record_goes_in_after_the_import_record") else {
        return;
    };
    let source = issuer();
    let log =
        signed(&schema, &issuer(), 100).with_drain_interval(std::time::Duration::from_secs(3600));
    let a = t("chain-w");
    let source_keys = crate::audit::keys_of(&[&source]);
    log.chain_import(&a, &sqlite_source(&source), &source_keys)
        .unwrap();
    let first = first_own(&schema, &log, &a, &source);
    let mut waiting = record(5);
    waiting.tenant = Some("chain-w".into());
    let json = attenuo_audit::canonical_record_json(&waiting).replace('\'', "''");
    sql(
        &schema,
        &format!(
            "INSERT INTO audit_pending (tenant, record_id, record_json, slack, created_at) \
             VALUES ('chain-w', '{}', '{json}', false, '2026-10-23T00:00:00Z')",
            waiting.id
        ),
    )
    .unwrap();
    assert_eq!(log.chain_append(&a, first.clone(), PLAIN).unwrap().seq, 5);
    let own = log.chain_append(&a, record(6), PLAIN).unwrap();
    let ids: Vec<_> = log
        .chain_range(&a, 5, 10)
        .unwrap()
        .iter()
        .map(|e| e.record.id)
        .collect();
    assert_eq!(ids, [first.id, waiting.id, own.record.id]);
    assert!(log.chain_verify(&a).unwrap().ok);
}

/// A source's key vouches for the imported section only (`CheckpointTrust::with_source_keys`):
/// a version 2 checkpoint of the tenant's own section that it signed, written by the owner with
/// a good signature, is passed over by the reads that keep to the chain's trust, and reported
/// by a verify under it. A trust that holds the same key for every row is refused.
#[test]
fn a_source_key_vouches_for_the_imported_section_only() {
    let Some(schema) = ready("a_source_key_vouches_for_the_imported_section_only") else {
        return;
    };
    let (source, target) = (issuer(), issuer());
    // A wide interval: the store signs only when asked, so seq 6 is the owner's row.
    let log = signed(&schema, &target, 100);
    let a = t("chain-s");
    let source_keys = crate::audit::keys_of(&[&source]);
    log.chain_import(&a, &sqlite_source(&source), &source_keys)
        .unwrap();
    let scoped = attenuo_audit::CheckpointTrust::of_keys(&crate::audit::keys_of(&[&target]))
        .with_source_keys(&source_keys);
    log.chain_apply_trust(&a, scoped).unwrap();
    let first = first_own(&schema, &log, &a, &source);
    assert_eq!(log.chain_append(&a, first, PLAIN).unwrap().seq, 5);
    log.chain_checkpoint_signed(&a, time::OffsetDateTime::now_utc())
        .unwrap();
    let six = log.chain_append(&a, record(10), PLAIN).unwrap();
    let chain =
        attenuo_audit::ChainRef::with_meta(&a, log.chain_meta(&a).unwrap().unwrap()).unwrap();
    let forged = attenuo_audit::Checkpoint::sign_in(
        &source.detached_signer(),
        &chain,
        6,
        &six.entry_hash,
        time::OffsetDateTime::now_utc(),
    )
    .unwrap();
    sql(
        &schema,
        &format!(
            "INSERT INTO tenant_checkpoints (tenant, seq, head_hash, at, kid, signature) \
             VALUES ('chain-s', 6, '{}', '{}', '{}', '{}')",
            forged.head_hash, forged.at, forged.kid, forged.signature
        ),
    )
    .unwrap();
    let seqs = |log: &attenuo_audit::PostgresAudit| {
        log.chain_checkpoints_between(&a, 0, u64::MAX)
            .unwrap()
            .iter()
            .map(|c| c.seq)
            .collect::<Vec<_>>()
    };
    // The imported section's checkpoints at 2 and 4 count under the source's key; its
    // version 2 checkpoint at 6 does not.
    assert_eq!(seqs(&log), vec![2, 4, 5]);
    let report = log
        .chain_verify_signed(&a, &log.chain_trust(&a).uncapped_keys())
        .unwrap();
    assert_eq!(
        report
            .bad_checkpoints
            .iter()
            .map(|b| (b.seq, b.reason.contains("for the imported section only")))
            .collect::<Vec<_>>(),
        vec![(6, true)],
        "{report:?}"
    );
    // The source's key is never trusted for every row of the chain: such a trust is refused,
    // and one that holds it for every row and as a source's key keeps it to the section.
    let full = attenuo_audit::CheckpointTrust::of_keys(&crate::audit::keys_of(&[&source, &target]));
    let r = log.chain_apply_trust(&a, full.clone());
    assert!(
        matches!(&r, Err(attenuo_audit::AuditError::ChainNotServed(m)) if m.contains("as a source's key only")),
        "{r:?}"
    );
    log.chain_apply_trust(&a, full.with_source_keys(&source_keys))
        .unwrap();
    assert_eq!(seqs(&log), vec![2, 4, 5]);
    // The store's own chain is given no source's key: its rows are all version 1.
    attenuo_audit::AuditLog::apply_checkpoint_trust(
        &log,
        attenuo_audit::CheckpointTrust::of_keys(&crate::audit::keys_of(&[&target]))
            .with_source_keys(&source_keys),
    );
    let store = attenuo_audit::AuditLog::checkpoint_trust(&log);
    assert!(!store.kids().any(|k| k == source.key_id()), "{store:?}");
    assert!(store.kids().any(|k| k == target.key_id()), "{store:?}");
}

/// The list of the chains cannot be read while no caller waits: the signer says that it fails,
/// and tries again by itself until it can.
#[test]
fn a_list_of_chains_that_cannot_be_read_is_read_again() {
    let Some(schema) = ready("a_list_of_chains_that_cannot_be_read_is_read_again") else {
        return;
    };
    let log = signed(&schema, &issuer(), 4);
    log.append(record(0)).unwrap();
    log.checkpoint_signed(now()).unwrap();
    // Written by another handle, so that no commit wakes this one's signer.
    let other = crate::audit::log(&schema);
    for i in 0..4 {
        other.chain_append(&t("owed"), record(i), PLAIN).unwrap();
    }
    let rename = |from: &str, to: &str| {
        sql(&schema, &format!("ALTER TABLE {from} RENAME TO {to}")).unwrap();
    };
    rename("chain_meta", "chain_meta_away");
    log.append(record(1)).unwrap();
    log.checkpoint_signed(now()).unwrap();
    assert_eq!(log.signer_state(), (true, None));
    rename("chain_meta_away", "chain_meta");
    // Nothing asks for a pass from here on.
    let signed_at = || -> Vec<u64> {
        let found = log.chain_checkpoints_between(&t("owed"), 0, u64::MAX);
        found.unwrap().iter().map(|cp| cp.seq).collect()
    };
    assert!(crate::eventually(|| signed_at() == [4]));
    assert!(crate::eventually(|| log.signer_state() == (false, None)));
}

/// Callers wait on chains with nothing to sign while the list of the chains cannot be read: a
/// chain with no key, one with no record, and one whose checkpoints are all signed. The first is
/// told that it has no key, the others get the error of the read, and the signer counts as
/// failing until the list can be read again, not until those chains are asked for again.
#[test]
fn a_chain_waited_on_while_the_list_is_unread_is_not_left_failing() {
    let Some(schema) = ready("a_chain_waited_on_while_the_list_is_unread_is_not_left_failing")
    else {
        return;
    };
    let log = signed(&schema, &issuer(), 4);
    log.chains_require_own_keys();
    let (keyless, empty, settled) = (t("keyless"), t("empty"), t("settled"));
    for tenant in [&empty, &settled] {
        log.chain_set_signer(tenant, Some(issuer().detached_signer()))
            .unwrap();
    }
    for i in 0..4 {
        log.chain_append(&settled, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&settled).unwrap();
    sql(&schema, "ALTER TABLE chain_meta RENAME TO chain_meta_away").unwrap();
    let r = log.chain_settle_checkpoints(&keyless);
    assert!(matches!(r, Err(AuditError::NoCheckpointSigner)), "{r:?}");
    for tenant in [&empty, &settled] {
        let r = log.chain_settle_checkpoints(tenant);
        assert!(matches!(r, Err(AuditError::Storage(_))), "{r:?}");
    }
    assert_eq!(log.signer_state(), (true, None));
    sql(&schema, "ALTER TABLE chain_meta_away RENAME TO chain_meta").unwrap();
    assert!(crate::eventually(|| log.signer_state() == (false, None)));
}

/// A node that stops leading after its signer could not read the list of the chains has no
/// failure of the signer left: a new leader signs what is owed.
#[test]
fn a_node_that_no_longer_leads_keeps_no_failure_of_the_list() {
    let Some(schema) = ready("a_node_that_no_longer_leads_keeps_no_failure_of_the_list") else {
        return;
    };
    let log = signed(&schema, &issuer(), 4);
    sql(&schema, "ALTER TABLE chain_meta RENAME TO chain_meta_away").unwrap();
    log.append(record(0)).unwrap();
    log.checkpoint_signed(now()).unwrap();
    assert_eq!(log.signer_state(), (true, None));
    // From here on no part of the node may act.
    schema.fence.require_admission();
    assert!(crate::eventually(|| log.signer_state() == (false, None)));
}
