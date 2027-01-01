//! What the Postgres audit log trusts (ADR-0037 section 8): the chain grows at its head only,
//! the trigger functions read only the audit tables, and the store relies on a checkpoint or
//! a prune anchor only when its signature verifies under a key it knows. Each attack is made
//! as the role that could make it: the runtime role where it has the grant, the superuser as
//! a stand-in where only the superuser can (a temp table in these tests, or a row written with
//! the triggers off).

use std::time::Duration as StdDuration;

use attenuo_audit::{
    AuditError, AuditExportCursors, AuditLog, AuditRetention, AuditSink, ExportSinkSpec,
    ExportStart, PendingRecords, PostgresAudit, PostgresLeaseStore,
};

use crate::audit::{
    as_role, forged_row, head_to, issuer, keys, keys_of, limits, log, now, pending_sql,
    prune_record, refused_with, revocation, roles_ready, setup, signed, sql, switched_issuer,
};
use crate::common::record;
use crate::{base, Schema};

/// A row of record id `id` with a JSON that names only that id.
fn bare(id: &str) -> String {
    format!(r#"{{"id":"{id}"}}"#)
}

const ANCHOR_COLUMNS: &str = "INSERT INTO audit_anchors (through_seq, through_hash, prune_seq, \
     prune_entry_hash, previous_through_seq, archive_sha256, at, kid, signature, state, \
     shipped_at)";

/// The runtime role can insert rows, checkpoints and anchors, and none of them lets it put a
/// row anywhere but at the head: not past a gap behind a planted anchor, not below the head
/// where a row is missing, not back into a pruned range; nor a checkpoint past the head or of
/// another hash, nor an anchor that is not the one a prune writes; nor jump the epoch.
#[test]
fn the_runtime_role_cannot_extend_or_refill_the_chain() {
    const TEST: &str = "the_runtime_role_cannot_extend_or_refill_the_chain";
    let Some(config) = base(TEST) else {
        return;
    };
    if !roles_ready(TEST, &config) {
        return;
    }
    let schema = Schema::new(config);
    let issuer = issuer();
    let log = signed(&schema, &issuer, 2);
    for i in 0..6 {
        log.append(record(i)).unwrap();
        log.settle_checkpoints().unwrap();
    }
    log.prune_through_expecting(2, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    while !log.prune_step(100).unwrap().done {}
    // Rows 3 to 7 (7 the prune record), the head at 7, an anchor through 2.
    let runtime = |stmt: &str| as_role(&schema, "attenuo_runtime", stmt);

    // An anchor far past the head: refused by its insert guard.
    refused_with(
        runtime(&format!(
            "{ANCHOR_COLUMNS} VALUES (1000, repeat('e', 64), 1001, repeat('f', 64), 2, NULL, \
             't', 'k', 's', 'deleting', NULL)"
        )),
        "P0001",
        "prune record is the head",
    );
    // An anchor naming the head as its prune record, which another transaction wrote.
    refused_with(
        runtime(&format!(
            "{ANCHOR_COLUMNS} SELECT 4, (SELECT entry_hash FROM audit WHERE seq = 4), h.seq, \
             h.entry_hash, 2, NULL, 't', 'k', 's', 'deleting', NULL FROM audit_head h"
        )),
        "P0001",
        "written in its transaction",
    );
    // An anchor with its own prune record, through a row with no checkpoint.
    refused_with(
        runtime(&format!(
            "{}; {}; {ANCHOR_COLUMNS} SELECT 5, (SELECT entry_hash FROM audit WHERE seq = 5), \
             8, (SELECT entry_hash FROM audit WHERE seq = 8), 2, NULL, 't', 'k', 's', \
             'deleting', NULL",
            forged_row(
                8,
                "SELECT entry_hash FROM audit WHERE seq = 7",
                "p8",
                &bare("p8"),
                "1"
            ),
            head_to(8)
        )),
        "P0001",
        "a row with a checkpoint",
    );
    // Even with an anchor far past the head in place (planted with the triggers off), a row
    // that jumps the head over the gap to it is refused: the chain trigger reads no anchor.
    refused_with(
        sql(
            &schema,
            &format!(
                "SET LOCAL session_replication_role = replica; {ANCHOR_COLUMNS} VALUES (1000, \
                 repeat('e', 64), 1001, repeat('f', 64), 2, NULL, 't', 'k', 's', 'done', NULL); \
                 SET LOCAL session_replication_role = origin; SET LOCAL ROLE attenuo_runtime; \
                 {}; {}",
                forged_row(1001, "repeat('e', 64)", "gap", &bare("gap"), "1"),
                head_to(1001)
            ),
        ),
        "P0001",
        "does not link",
    );
    // Below the head, where a row is missing (deleted with the triggers off).
    refused_with(
        sql(
            &schema,
            &format!(
                "SET LOCAL session_replication_role = replica; DELETE FROM audit WHERE seq = 5; \
                 SET LOCAL session_replication_role = origin; SET LOCAL ROLE attenuo_runtime; \
                 {}",
                forged_row(
                    5,
                    "SELECT entry_hash FROM audit WHERE seq = 4",
                    "late",
                    &bare("late"),
                    "1"
                )
            ),
        ),
        "P0001",
        "is not past the head at seq 7",
    );
    // The pruned range made again from the genesis hash.
    refused_with(
        runtime(&forged_row(
            1,
            "repeat('0', 64)",
            "again",
            &bare("again"),
            "1",
        )),
        "P0001",
        "is not past the head at seq 7",
    );
    // The epoch jumped, with a row or alone.
    refused_with(
        runtime(&format!(
            "{}; {}; UPDATE audit_head SET epoch = 9223372036854775807 WHERE id = 1",
            forged_row(
                8,
                "SELECT entry_hash FROM audit WHERE seq = 7",
                "ep",
                &bare("ep"),
                "9223372036854775807"
            ),
            head_to(8)
        )),
        "P0001",
        "the leader epoch is 1",
    );
    for raise in ["epoch + 1", "epoch + 2"] {
        refused_with(
            runtime(&format!(
                "UPDATE audit_head SET epoch = {raise} WHERE id = 1"
            )),
            "P0001",
            "moves at the leader epoch 1",
        );
    }
    // A checkpoint past the head, or of another hash than the row's.
    refused_with(
        runtime(
            "INSERT INTO checkpoints (seq, head_hash, at, kid, signature) \
             VALUES (1000000, repeat('0', 64), 't', 'k', 's')",
        ),
        "P0001",
        "is past the head at seq 7",
    );
    refused_with(
        runtime(
            "INSERT INTO checkpoints (seq, head_hash, at, kid, signature) \
             VALUES (5, repeat('0', 64), 't', 'k', 's')",
        ),
        "P0001",
        "names another hash",
    );
    // An anchor's state is the prune role's to change.
    refused_with(
        runtime("UPDATE audit_anchors SET state = 'deleting'"),
        "42501",
        "",
    );
    // The chain still grows at its head, and verifies under the signer's keys.
    assert_eq!(log.append(record(20)).unwrap().seq, 8);
    let report = log.verify_chain_signed(&keys(&issuer)).unwrap();
    assert!(report.ok, "{report:?}");
}

/// The trigger functions name every table with its schema, so a temp table of the same name
/// (searched first for an unqualified name) changes nothing they check. Made as the
/// superuser, a stand-in for any role with `TEMP` on the database.
#[test]
fn the_audit_functions_read_only_the_audit_tables() {
    let Some(schema) = setup("the_audit_functions_read_only_the_audit_tables") else {
        return;
    };
    let s = schema.config.schema.clone();
    let log = signed(&schema, &issuer(), 2);
    for i in 0..4 {
        log.append(record(i)).unwrap();
        log.settle_checkpoints().unwrap();
    }
    let fake_head = "CREATE TEMP TABLE audit_head (id int, seq bigint, entry_hash text, \
                     epoch bigint) ON COMMIT DROP; \
                     INSERT INTO pg_temp.audit_head VALUES (1, 2000, repeat('d', 64), 1);";
    // The chain check and the checkpoint guard read the real head.
    refused_with(
        sql(
            &schema,
            &format!(
                "{fake_head} {}",
                forged_row(2001, "repeat('d', 64)", "t", &bare("t"), "1")
            ),
        ),
        "P0001",
        "does not link",
    );
    refused_with(
        sql(
            &schema,
            &format!(
                "{fake_head} INSERT INTO {s}.checkpoints (seq, head_hash, at, kid, signature) \
                 VALUES (1500, repeat('d', 64), 't', 'k', 's')"
            ),
        ),
        "P0001",
        "is past the head at seq 4",
    );
    // The delete guards read the real anchors.
    let fake_anchor = "CREATE TEMP TABLE audit_anchors (through_seq bigint, state text) \
                       ON COMMIT DROP; \
                       INSERT INTO pg_temp.audit_anchors VALUES (9000000, 'done');";
    refused_with(
        sql(
            &schema,
            &format!("{fake_anchor} DELETE FROM {s}.audit WHERE seq = 1"),
        ),
        "P0001",
        "not covered by a prune anchor",
    );
    refused_with(
        sql(
            &schema,
            &format!("{fake_anchor} DELETE FROM {s}.checkpoints"),
        ),
        "P0001",
        "not below a prune anchor",
    );
    // The pending guard reads the real log.
    let r = record(9);
    sql(&schema, &pending_sql(&r, false)).unwrap();
    let json = attenuo_audit::canonical_record_json(&r).replace('\'', "''");
    refused_with(
        sql(
            &schema,
            &format!(
                "CREATE TEMP TABLE audit (record_id text, record_json text) ON COMMIT DROP; \
                 INSERT INTO pg_temp.audit VALUES ('{}', '{json}'); \
                 DELETE FROM {s}.audit_pending",
                r.id
            ),
        ),
        "P0001",
        "not in the audit log yet",
    );
    // Every function of the schema runs with the search path pinned, `pg_temp` last.
    sql(
        &schema,
        "DO $$ DECLARE bad text; BEGIN \
         SELECT string_agg(p.proname, ', ') INTO bad FROM pg_catalog.pg_proc p \
         WHERE p.pronamespace = pg_catalog.to_regnamespace(pg_catalog.current_schema()) \
         AND NOT EXISTS (SELECT 1 FROM unnest(p.proconfig) c \
         WHERE c LIKE 'search\\_path=pg\\_catalog, %, pg\\_temp'); \
         IF bad IS NOT NULL THEN RAISE EXCEPTION 'search path not pinned: %', bad; END IF; \
         END $$",
    )
    .unwrap();
    assert!(log.verify_chain().unwrap().ok);
}

/// An anchor that passes the insert guard (the runtime role's grant allows it: here written
/// by the superuser, which the guard treats the same) but that nobody signed hides no row from
/// a read and gets no row deleted: the prune checks its signature, the checkpoint at its
/// boundary and its prune record first, and refuses.
#[test]
fn a_prune_deletes_only_under_an_anchor_it_trusts() {
    let Some(schema) = setup("a_prune_deletes_only_under_an_anchor_it_trusts") else {
        return;
    };
    let issuer = issuer();
    let log = signed(&schema, &issuer, 2);
    for i in 0..6 {
        log.append(record(i)).unwrap();
        log.settle_checkpoints().unwrap();
    }
    // Its "prune record" is a copy of row 1, linked and hashed as row 7.
    sql(
        &schema,
        &format!(
            "{}; {}; {ANCHOR_COLUMNS} SELECT 4, (SELECT entry_hash FROM audit WHERE seq = 4), 7, \
             (SELECT entry_hash FROM audit WHERE seq = 7), NULL, NULL, 't', 'k', 's', \
             'deleting', NULL",
            crate::audit::copy_row(1, 7),
            head_to(7)
        ),
    )
    .unwrap();
    assert_eq!(log.len().unwrap(), 7);
    assert_eq!(log.newest_anchor().unwrap(), None);
    assert_eq!(log.range(1, 100).unwrap().len(), 7);
    let err = log.prune_step(100).unwrap_err();
    assert!(
        matches!(&err, AuditError::Storage(m) if m.contains("not trusted")),
        "{err:?}"
    );
    assert_eq!(log.range(1, 100).unwrap().len(), 7);
}

/// A prune deletes under an anchor signed by a key it knows: a handle that signs with another
/// key refuses an anchor of the first, until it is given the first's keys
/// (`with_trusted_keys`, the JWKS); reads then start after the anchor.
#[test]
fn a_prune_trusts_only_the_keys_it_knows() {
    let Some(schema) = setup("a_prune_trusts_only_the_keys_it_knows") else {
        return;
    };
    let (first, second) = (issuer(), issuer());
    let a = signed(&schema, &first, 2);
    for i in 0..6 {
        a.append(record(i)).unwrap();
        a.settle_checkpoints().unwrap();
    }
    a.prune_through_expecting(2, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    let b = signed(&schema, &second, 2);
    let err = b.prune_step(100).unwrap_err();
    assert!(
        matches!(&err, AuditError::Storage(m) if m.contains("not trusted")),
        "{err:?}"
    );
    assert_eq!(b.len().unwrap(), 7);
    let c = signed(&schema, &second, 2).with_trusted_keys(&keys(&first));
    while !c.prune_step(100).unwrap().done {}
    // Done: every handle reads from after the anchor (only the prune role marks one done).
    assert_eq!(b.len().unwrap(), 5);
    assert_eq!(b.range(1, 100).unwrap().first().unwrap().seq, 3);
}

/// A checkpoint row nobody signed (written by the superuser here; the runtime role's grant
/// allows the same, of the right hash) is not counted: with the signer down, the bound of
/// unsigned entries counts from the newest checkpoint that verifies. When the signer comes
/// back, it refuses to sign over it (it cannot replace the row): fail closed.
#[test]
fn a_forged_checkpoint_is_neither_counted_nor_kept() {
    let Some(schema) = setup("a_forged_checkpoint_is_neither_counted_nor_kept") else {
        return;
    };
    let (switch, issuer) = switched_issuer();
    let a = log(&schema).with_checkpointing(issuer.detached_signer(), 4);
    for i in 0..4 {
        a.append(record(i)).unwrap();
    }
    a.settle_checkpoints().unwrap();
    assert_eq!(a.last_checkpoint().unwrap().unwrap().seq, 4);
    switch.set_down(true);
    crate::audit::fill_to(&a, 8);
    sql(
        &schema,
        "INSERT INTO checkpoints (seq, head_hash, at, kid, signature) \
         SELECT 8, entry_hash, 't', 'k', 's' FROM audit WHERE seq = 8",
    )
    .unwrap();
    let mut i = 100;
    let err = loop {
        match a.append(record(i)) {
            Ok(_) => i += 1,
            Err(e) => break e,
        }
    };
    assert!(matches!(err, AuditError::Signer(_)), "{err:?}");
    let limit = attenuo_audit::ordinary_tail_limit(4);
    let head = a.checkpoint().unwrap().0;
    assert_eq!(head, 4 + limit - 1);
    // Another such row where the signer signs next (the head): it refuses to sign over it.
    sql(
        &schema,
        &format!(
            "INSERT INTO checkpoints (seq, head_hash, at, kid, signature) \
             SELECT {head}, entry_hash, 't', 'k', 's' FROM audit WHERE seq = {head}"
        ),
    )
    .unwrap();
    switch.set_down(false);
    let err = a.settle_checkpoints().unwrap_err();
    assert!(
        matches!(&err, AuditError::Storage(m)
            if m.contains(&format!("corrupt audit entry at seq {head}"))),
        "{err:?}"
    );
    assert_eq!(a.last_checkpoint().unwrap().unwrap().seq, 4);
}

/// A pending row is deleted only with its own record in the log, not with another record
/// under its id; and a drain refuses to chain a pending record whose id the log holds already.
#[test]
fn a_pending_row_goes_only_with_its_own_record() {
    let Some(schema) = setup("a_pending_row_goes_only_with_its_own_record") else {
        return;
    };
    let a = log(&schema);
    a.append(record(0)).unwrap();
    let real = revocation(1);
    sql(&schema, &pending_sql(&real, true)).unwrap();
    let mut other = real.clone();
    other.reason = "another record".into();
    let planted = format!(
        "{}; {}",
        forged_row(
            2,
            "SELECT entry_hash FROM audit WHERE seq = 1",
            &real.id.to_string(),
            &attenuo_audit::canonical_record_json(&other),
            "1"
        ),
        head_to(2)
    );
    refused_with(
        sql(
            &schema,
            &format!(
                "{planted}; DELETE FROM audit_pending WHERE record_id = '{}'",
                real.id
            ),
        ),
        "P0001",
        "not in the audit log yet",
    );
    sql(&schema, &planted).unwrap();
    let err = a.append(record(5)).unwrap_err();
    assert!(
        matches!(&err, AuditError::Corrupt { detail, .. } if detail.contains("in the audit log already")),
        "{err:?}"
    );
    assert_eq!(a.pending_records().unwrap(), 1);
    assert_eq!(a.len().unwrap(), 2);
}

/// The prune login needs the prune role only: a handle whose main login is the runtime role
/// cannot delete, one given a login of the prune role alone deletes what the anchor covers,
/// and that login cannot write an anchor.
#[test]
fn the_prune_login_needs_only_the_prune_role() {
    const TEST: &str = "the_prune_login_needs_only_the_prune_role";
    let Some(config) = base(TEST) else {
        return;
    };
    if !roles_ready(TEST, &config) {
        return;
    }
    let schema = Schema::new(config);
    let with_role = |role: &str| {
        let mut c = schema.config.clone();
        c.session_role = Some(role.into());
        c
    };
    let issuer = issuer();
    let open = || {
        PostgresAudit::open(&with_role("attenuo_runtime"), &schema.fence)
            .unwrap()
            .with_drain_interval(StdDuration::from_secs(3600))
            .with_checkpointing(issuer.detached_signer(), 2)
    };
    let main = open();
    for i in 0..6 {
        main.append(record(i)).unwrap();
        main.settle_checkpoints().unwrap();
    }
    main.prune_through_expecting(2, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    let err = main.prune_step(100).unwrap_err();
    assert!(err.to_string().contains("permission denied"), "{err}");
    let pruner = open()
        .with_prune_login(&with_role("attenuo_prune"))
        .unwrap();
    while !pruner.prune_step(100).unwrap().done {}
    assert_eq!(main.len().unwrap(), 5);
    refused_with(
        as_role(
            &schema,
            "attenuo_prune",
            &format!(
                "{ANCHOR_COLUMNS} VALUES (5, repeat('e', 64), 7, repeat('f', 64), 2, NULL, \
                 't', 'k', 's', 'deleting', NULL)"
            ),
        ),
        "42501",
        "",
    );
    assert_eq!(main.append(record(9)).unwrap().seq, 8);
    // Only the prune login marks an anchor shipped: the runtime role has no grant for it.
    assert_eq!(main.unshipped_anchors().unwrap().len(), 1);
    let err = main.mark_anchor_shipped(2, now()).unwrap_err();
    assert!(err.to_string().contains("permission denied"), "{err}");
    assert_eq!(main.unshipped_anchors().unwrap().len(), 1);
    pruner.mark_anchor_shipped(2, now()).unwrap();
    assert!(main.unshipped_anchors().unwrap().is_empty());
}

/// The runtime role cannot raise `min_reader_version` (a migration's), write a marker that is
/// not a plain integer, lower the DPoP marker, or move an export cursor back, past the head,
/// or to another blind key.
#[test]
fn the_runtime_role_cannot_bend_the_markers_or_the_cursors() {
    const TEST: &str = "the_runtime_role_cannot_bend_the_markers_or_the_cursors";
    let Some(config) = base(TEST) else {
        return;
    };
    if !roles_ready(TEST, &config) {
        return;
    }
    let schema = Schema::new(config);
    let a = log(&schema);
    for i in 0..3 {
        a.append(record(i)).unwrap();
    }
    a.export_register(
        &[ExportSinkSpec {
            name: "s".into(),
            max_lag_records: None,
            start: ExportStart::Beginning,
        }],
        now(),
    )
    .unwrap();
    let runtime = |stmt: &str| as_role(&schema, "attenuo_runtime", stmt);
    refused_with(
        runtime("UPDATE audit_meta SET value = '2' WHERE key = 'min_reader_version'"),
        "P0001",
        "changed by a migration",
    );
    // The marker of `attenuo store import` is the owner's: the runtime role can neither
    // write one nor mark an unfinished import done.
    refused_with(
        runtime(
            "INSERT INTO audit_meta (key, value) \
             VALUES ('import_from_sqlite', '{\"state\":\"done\"}')",
        ),
        "P0001",
        "is written by a migration",
    );
    sql(
        &schema,
        "INSERT INTO audit_meta (key, value) \
         VALUES ('import_from_sqlite', '{\"state\":\"pending\"}')",
    )
    .unwrap();
    refused_with(
        runtime(
            "UPDATE audit_meta SET value = '{\"state\":\"done\"}' \
             WHERE key = 'import_from_sqlite'",
        ),
        "P0001",
        "is written by an import",
    );
    sql(
        &schema,
        "UPDATE audit_meta SET value = '{\"state\":\"done\"}' WHERE key = 'import_from_sqlite'",
    )
    .unwrap();
    for bad in [" 1", "-5"] {
        refused_with(
            runtime(&format!(
                "INSERT INTO audit_meta (key, value) VALUES ('dpop_max_iat', '{bad}')"
            )),
            "P0001",
            "is a decimal integer",
        );
    }
    runtime("INSERT INTO audit_meta (key, value) VALUES ('dpop_max_iat', '5')").unwrap();
    refused_with(
        runtime("UPDATE audit_meta SET value = '4' WHERE key = 'dpop_max_iat'"),
        "P0001",
        "only grows",
    );
    refused_with(
        runtime("UPDATE audit_export_cursors SET delivered_seq = 4 WHERE name = 's'"),
        "P0001",
        "not moved past the head",
    );
    runtime("UPDATE audit_export_cursors SET delivered_seq = 2 WHERE name = 's'").unwrap();
    for stmt in [
        "UPDATE audit_export_cursors SET delivered_seq = 1 WHERE name = 's'",
        "UPDATE audit_export_cursors SET blind_key = decode(repeat('00', 32), 'hex') \
         WHERE name = 's'",
    ] {
        refused_with(runtime(stmt), "P0001", "only moves forward");
    }
}

/// The tenancy markers (`tenancy` and `tenant_import:<tenant>`, schema 18) are the schema
/// owner's: the runtime role can neither write, change nor delete one, and once written not
/// even the owner changes or deletes it. Other keys keep their rules.
#[test]
fn the_runtime_role_cannot_write_or_change_the_tenancy_marker() {
    const TEST: &str = "the_runtime_role_cannot_write_or_change_the_tenancy_marker";
    let Some(config) = base(TEST) else {
        return;
    };
    if !roles_ready(TEST, &config) {
        return;
    }
    let schema = Schema::new(config);
    drop(log(&schema));
    let runtime = |stmt: &str| as_role(&schema, "attenuo_runtime", stmt);
    for key in ["tenancy", "tenant_import:acme"] {
        refused_with(
            runtime(&format!(
                "INSERT INTO audit_meta (key, value) VALUES ('{key}', '{{}}')"
            )),
            "P0001",
            "written only by the schema's owner",
        );
        refused_with(
            runtime(&format!(
                "INSERT INTO audit_meta (key, value) VALUES ('{key}', '{{}}') \
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
            )),
            "P0001",
            "written only by the schema's owner",
        );
        // The owner writes it once.
        sql(
            &schema,
            &format!("INSERT INTO audit_meta (key, value) VALUES ('{key}', '{{\"a\":1}}')"),
        )
        .unwrap();
        for stmt in [
            format!("UPDATE audit_meta SET value = '{{}}' WHERE key = '{key}'"),
            format!("UPDATE audit_meta SET value = value WHERE key = '{key}'"),
        ] {
            refused_with(runtime(&stmt), "P0001", "never changed");
            refused_with(sql(&schema, &stmt), "P0001", "never changed");
        }
        let rename = format!("UPDATE audit_meta SET key = 'other' WHERE key = '{key}'");
        refused_with(runtime(&rename), "P0001", "never deleted or renamed");
        refused_with(sql(&schema, &rename), "P0001", "never deleted or renamed");
        // The runtime role has no DELETE on `audit_meta` at all; the owner is refused by the
        // guard.
        let delete = format!("DELETE FROM audit_meta WHERE key = '{key}'");
        refused_with(runtime(&delete), "42501", "permission denied");
        refused_with(sql(&schema, &delete), "P0001", "never deleted or renamed");
        refused_with(
            sql(
                &schema,
                &format!(
                    "INSERT INTO audit_meta (key, value) VALUES ('{key}', '{{}}') \
                     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
                ),
            ),
            "P0001",
            "never changed",
        );
    }
    // No other key is renamed into a marker.
    sql(
        &schema,
        "INSERT INTO audit_meta (key, value) VALUES ('dpop_max_iat', '1')",
    )
    .unwrap();
    refused_with(
        sql(
            &schema,
            "UPDATE audit_meta SET key = 'tenant_import:other' WHERE key = 'dpop_max_iat'",
        ),
        "P0001",
        "never deleted or renamed",
    );
    let value = schema
        .admin
        .with_raw_tx(|tx| tx.value_i64("SELECT count(*) FROM audit_meta WHERE value = '{\"a\":1}'"))
        .unwrap();
    assert_eq!(value, 2, "both markers kept as written");
}

/// `tenant_names` (schema 18): in platform scope the runtime role reads, inserts a served row
/// and moves a served row to retired, and nothing else; only the owner serves a retired name
/// again; no role renames, deletes or truncates a row.
#[test]
fn the_runtime_role_keeps_the_tenant_names() {
    const TEST: &str = "the_runtime_role_keeps_the_tenant_names";
    let Some(config) = base(TEST) else {
        return;
    };
    if !roles_ready(TEST, &config) {
        return;
    }
    let schema = Schema::new(config);
    drop(log(&schema));
    // The table is the platform's: the runtime role reads and writes it in platform scope
    // only (`row_security.rs` checks the other scopes).
    let runtime = |stmt: &str| {
        as_role(
            &schema,
            "attenuo_runtime",
            &format!("SET LOCAL attenuo.scope = 'platform'; {stmt}"),
        )
    };
    let only_forward = "attenuo: a tenant name only moves from served to retired";
    runtime(
        "INSERT INTO tenant_names (tenant, state, changed_at) VALUES ('acme', 'served', now())",
    )
    .unwrap();
    refused_with(
        runtime(
            "INSERT INTO tenant_names (tenant, state, changed_at) \
             VALUES ('beta', 'retired', now())",
        ),
        "P0001",
        "attenuo: a tenant name is inserted as served",
    );
    // A served row changes only to retired: not to served again with a new time or record.
    refused_with(
        runtime("UPDATE tenant_names SET record_id = 'r-0' WHERE tenant = 'acme'"),
        "P0001",
        only_forward,
    );
    runtime(
        "UPDATE tenant_names SET state = 'retired', changed_at = now(), record_id = 'r-1' \
         WHERE tenant = 'acme'",
    )
    .unwrap();
    runtime("SELECT 1 FROM tenant_names").unwrap();
    // A retired row never changes: not back to served, not its time or record.
    for stmt in [
        "UPDATE tenant_names SET state = 'served' WHERE tenant = 'acme'",
        "UPDATE tenant_names SET changed_at = now() WHERE tenant = 'acme'",
        "UPDATE tenant_names SET record_id = 'r-2' WHERE tenant = 'acme'",
        "UPDATE tenant_names SET state = 'retired' WHERE tenant = 'acme'",
    ] {
        refused_with(runtime(stmt), "P0001", only_forward);
    }
    // Nobody renames a row: the runtime role has no grant on the column, and the owner's
    // rename is refused by the trigger.
    refused_with(
        runtime("UPDATE tenant_names SET tenant = 'acme2' WHERE tenant = 'acme'"),
        "42501",
        "permission denied",
    );
    refused_with(
        sql(
            &schema,
            "UPDATE tenant_names SET tenant = 'acme2' WHERE tenant = 'acme'",
        ),
        "P0001",
        "attenuo: tenant_names rows are never renamed",
    );
    // The owner may serve a retired name again, in platform scope only: the row-level
    // security is forced, so an owner that is not a superuser sees no row without it and its
    // update changes 0 rows with no error. The table is given to such a role here.
    sql(
        &schema,
        &format!(
            "GRANT USAGE ON SCHEMA \"{s}\" TO attenuo_migrate; \
             ALTER TABLE tenant_names OWNER TO attenuo_migrate",
            s = schema.config.schema
        ),
    )
    .unwrap();
    let owner = |scope: &str| {
        as_role(
            &schema,
            "attenuo_migrate",
            &format!(
                "{scope} DO $$ DECLARE n bigint; BEGIN \
                 UPDATE tenant_names SET state = 'served', changed_at = now() \
                 WHERE tenant = 'acme'; \
                 GET DIAGNOSTICS n = ROW_COUNT; \
                 IF n <> 1 THEN RAISE EXCEPTION 'attenuo-test: % rows changed', n; END IF; \
                 END $$"
            ),
        )
    };
    refused_with(owner(""), "P0001", "attenuo-test: 0 rows changed");
    owner("SET LOCAL attenuo.scope = 'platform';").unwrap();
    // Served again: the runtime role may retire it once more.
    runtime("UPDATE tenant_names SET state = 'retired', changed_at = now() WHERE tenant = 'acme'")
        .unwrap();
    for stmt in ["DELETE FROM tenant_names", "TRUNCATE tenant_names"] {
        refused_with(runtime(stmt), "42501", "permission denied");
    }
    refused_with(
        sql(&schema, "DELETE FROM tenant_names"),
        "P0001",
        "attenuo: DELETE on tenant_names is refused: the audit tables are append-only",
    );
    refused_with(
        sql(&schema, "TRUNCATE tenant_names"),
        "P0001",
        "attenuo: TRUNCATE on tenant_names is refused: the audit tables are append-only",
    );
    for bad in [
        "default",
        "platform",
        "attenuo-x",
        "Acme",
        "1acme",
        "ac_me",
        "",
    ] {
        refused_with(
            sql(
                &schema,
                &format!(
                    "INSERT INTO tenant_names (tenant, state, changed_at) \
                     VALUES ('{bad}', 'served', now())"
                ),
            ),
            "23514",
            "tenant_names",
        );
    }
    refused_with(
        sql(
            &schema,
            "INSERT INTO tenant_names (tenant, state, changed_at) VALUES ('beta', 'gone', now())",
        ),
        "23514",
        "tenant_names",
    );
}

/// The record format gate on Postgres: while `min_reader_version` is 1 a record of format 2
/// is refused before anything is written, on the default chain and on a tenant's chain; once
/// the owner raises it (as a later build turning tenancy on does) the same handles append it,
/// and the chains verify.
#[test]
fn a_v2_record_appends_once_the_owner_raises_the_reader_version() {
    let Some(schema) = setup("a_v2_record_appends_once_the_owner_raises_the_reader_version") else {
        return;
    };
    let a = log(&schema);
    a.append(record(0)).unwrap();
    let acme = attenuo_audit::TenantScoped::new(
        attenuo_core::TenantId::parse("acme").unwrap(),
        std::sync::Arc::new(log(&schema)),
    );
    let mut r = record(1);
    r.access = Some(attenuo_core::AccessInfo {
        tenant: "acme".into(),
        reason: "support case".into(),
        expires_at: now(),
        tenant_record_id: uuid::Uuid::from_u128(1),
        platform_record_id: uuid::Uuid::from_u128(2),
    });
    let mut t = record(2);
    t.access = r.access.clone();
    for refused in [a.append(r.clone()), acme.append(t.clone())] {
        match refused {
            Err(AuditError::FormatGate {
                needed: 2,
                min_reader_version: 1,
            }) => {}
            other => panic!("expected the format gate, got {other:?}"),
        }
    }
    assert_eq!(a.head().unwrap().unwrap().seq, 1);
    assert!(
        acme.head().unwrap().is_none(),
        "nothing on the tenant's chain"
    );
    sql(
        &schema,
        "UPDATE audit_meta SET value = '2' WHERE key = 'min_reader_version'",
    )
    .unwrap();
    let e = a.append(r.clone()).unwrap();
    assert_eq!(e.seq, 2);
    assert_eq!(a.range(2, 1).unwrap()[0].record, r);
    assert!(a.verify_chain().unwrap().ok);
    let e = acme.append(t).unwrap();
    assert_eq!(e.seq, 1);
    assert!(e.record.access.is_some());
    assert!(acme.verify_chain().unwrap().ok);
}

/// The record format gate in the database (schema 18): while `min_reader_version` is below
/// 2, raw SQL as the runtime role cannot add a record that names `tenancy` or `access` (even
/// through an escaped key) to the default chain or to a tenant's chain; a record without them,
/// or with them null, is taken. Once the owner raises the version the same rows are taken.
#[test]
fn the_database_refuses_a_format_2_record_below_reader_version_2() {
    const TEST: &str = "the_database_refuses_a_format_2_record_below_reader_version_2";
    let Some(config) = base(TEST) else {
        return;
    };
    if !roles_ready(TEST, &config) {
        return;
    }
    let schema = Schema::new(config);
    let a = log(&schema);
    a.append(record(0)).unwrap();
    let runtime = |stmt: &str| as_role(&schema, "attenuo_runtime", stmt);
    let epoch = "(SELECT epoch FROM audit_head WHERE id = 1)";
    let row = |seq: u64, extra: &str| {
        let json = format!(r#"{{"id":"f{seq}"{extra}}}"#);
        let prev = format!("SELECT entry_hash FROM audit WHERE seq = {}", seq - 1);
        format!(
            "{}; {}",
            forged_row(seq, &prev, &format!("f{seq}"), &json, epoch),
            head_to(seq)
        )
    };
    // The tenant chain of `aa`, started as the store's first append starts it.
    runtime(
        "SET LOCAL attenuo.tenant = 'aa'; \
         INSERT INTO chain_meta VALUES ('aa', 2, 1); \
         INSERT INTO tenant_audit_heads (tenant, seq, entry_hash, epoch) \
         VALUES ('aa', 0, tenant_genesis('aa'), (SELECT epoch FROM cluster_epoch))",
    )
    .unwrap();
    let tenant_row = |extra: &str| {
        let extra = extra.replace('\'', "''");
        format!(
            "SET LOCAL attenuo.tenant = 'aa'; \
             INSERT INTO tenant_audit (tenant, seq, prev_hash, entry_hash, record_id, at, \
             decision, reason, originating_subject, agents, chain_depth, chain_digest, leases, \
             server, tool, arguments_digest, session_id, policy_ids, record_json, kind, \
             chain_id, epoch) \
             SELECT 'aa', x.s, x.p, audit_entry_hash(x.s, x.p, x.j), 'r' || x.s, \
             x.j::json ->> 'at', 'allow', 'r', 's', '[]', 0, 'd', '[]', 'srv', 'tool', 'ad', \
             NULL, '[]', x.j, 'decision', NULL, (SELECT epoch FROM cluster_epoch) FROM (SELECT \
             h.seq + 1 AS s, h.entry_hash AS p, '{{\"at\":\"2026-10-22T21:00:00Z\",\"id\":\"r' \
             || (h.seq + 1) || '\",\"tenant\":\"aa\"{extra}}}' AS j FROM tenant_audit_heads h \
             WHERE h.tenant = 'aa') x; \
             UPDATE tenant_audit_heads SET seq = t.seq, entry_hash = t.entry_hash, \
             epoch = t.epoch FROM (SELECT seq, entry_hash, epoch FROM tenant_audit \
             WHERE tenant = 'aa' ORDER BY seq DESC LIMIT 1) t WHERE tenant = 'aa'"
        )
    };
    let gate = "attenuo: a record of format 2 needs min_reader_version 2";
    let v2 = [
        r#","access":{"tenant":"acme"}"#,
        r#","tenancy":{"tenant":"acme"}"#,
        r#","\u0061ccess":{"tenant":"acme"}"#,
        r#","tenancy":"x""#,
    ];
    for extra in v2 {
        refused_with(runtime(&row(2, extra)), "P0001", gate);
        refused_with(runtime(&tenant_row(extra)), "P0001", gate);
    }
    // A record of format 1: no member, or a null one; a word in a value is not a member.
    // The forged rows hold no whole record, so the next seq is counted here.
    let mut seq = 1;
    for extra in ["", r#","access":null"#, r#","reason":"tenancy access""#] {
        seq += 1;
        runtime(&row(seq, extra)).unwrap();
        runtime(&tenant_row(extra)).unwrap();
    }
    // The gate does not depend on `standard_conforming_strings`: on a new connection, whose
    // functions are compiled with it off, a record of format 1 is taken and an escaped key
    // is still refused.
    let fresh = PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap();
    let old_strings = |stmt: &str| {
        fresh.with_write_tx(|_, tx| {
            tx.batch(&format!(
                "SET LOCAL standard_conforming_strings = off; \
                 SET LOCAL ROLE attenuo_runtime; {stmt}"
            ))
        })
    };
    seq += 1;
    old_strings(&row(seq, "")).unwrap();
    old_strings(&tenant_row("")).unwrap();
    refused_with(old_strings(&row(seq + 1, v2[2])), "P0001", gate);
    refused_with(old_strings(&tenant_row(v2[2])), "P0001", gate);
    sql(
        &schema,
        "UPDATE audit_meta SET value = '2' WHERE key = 'min_reader_version'",
    )
    .unwrap();
    for extra in v2 {
        seq += 1;
        runtime(&row(seq, extra)).unwrap();
        runtime(&tenant_row(extra)).unwrap();
    }
}

/// The format gate holds a pending record too: an effect whose record is of format 2 is
/// refused while `min_reader_version` is 1, before its pending row is written, and its effect
/// (the revocation) is not applied.
#[test]
fn a_format_2_pending_record_is_refused_before_its_row_is_written() {
    let Some(schema) = setup("a_format_2_pending_record_is_refused_before_its_row_is_written")
    else {
        return;
    };
    let a = log(&schema);
    let lease = attenuo_core::LeaseId::new("gone");
    attenuo_audit::LeaseRegistry::register(
        &schema.admin,
        &lease,
        None,
        now() + time::Duration::hours(1),
    )
    .unwrap();
    let mut r = revocation(1);
    r.access = Some(attenuo_core::AccessInfo {
        tenant: "acme".into(),
        reason: "support case".into(),
        expires_at: now(),
        tenant_record_id: uuid::Uuid::from_u128(1),
        platform_record_id: uuid::Uuid::from_u128(2),
    });
    match a.revoke_recorded(&lease, "t", now(), &|_| r.clone()) {
        Err(AuditError::FormatGate {
            needed: 2,
            min_reader_version: 1,
        }) => {}
        other => panic!("expected the format gate, got {other:?}"),
    }
    assert_eq!(a.pending_records().unwrap(), 0);
    let rows = schema
        .admin
        .with_raw_tx(|tx| tx.value_i64("SELECT count(*) FROM audit_pending"))
        .unwrap();
    assert_eq!(rows, 0, "no pending row");
    let revoked = schema
        .admin
        .with_raw_tx(|tx| {
            tx.value_i64("SELECT count(*) FROM leases WHERE id = 'gone' AND revoked_at IS NOT NULL")
        })
        .unwrap();
    assert_eq!(revoked, 0, "the revocation rolled back with its record");
}

/// `min_reader_version` on Postgres is what a reader parses (schema 18): a decimal integer
/// from 1 of at most 9 digits, for the owner too; it only grows.
#[test]
fn the_reader_version_is_a_short_decimal_integer() {
    let Some(schema) = setup("the_reader_version_is_a_short_decimal_integer") else {
        return;
    };
    let set = |v: &str| {
        sql(
            &schema,
            &format!("UPDATE audit_meta SET value = '{v}' WHERE key = 'min_reader_version'"),
        )
    };
    for bad in ["1000000000", "01", "0", " 2", "2 ", "+2", ""] {
        refused_with(set(bad), "P0001", "of at most 9 digits");
    }
    set("9").unwrap();
    set("10").unwrap();
    refused_with(set("9"), "P0001", "only grows");
    set("999999999").unwrap();
}

/// A guard function of schema 18 or later that is not the one the migration made last is
/// refused at open, each of the nineteen: its body replaced (here by one that passes every
/// row), made `SECURITY DEFINER` (its owner check would then be true for every role) with its
/// body kept, its `search_path` removed, or a second function of the same name added. Put
/// back as it was, the schema opens again.
#[test]
fn a_replaced_guard_function_is_refused_at_open() {
    const TEST: &str = "a_replaced_guard_function_is_refused_at_open";
    let Some(config) = base(TEST) else {
        return;
    };
    // The owner case gives a function to another role of `roles.sql`.
    if !roles_ready(TEST, &config) {
        return;
    }
    let schema = Schema::new(config);
    let open = || PostgresLeaseStore::open(&schema.config, &schema.fence).map(|_| ());
    open().unwrap();
    for name in [
        "audit_meta_guard",
        "audit_format_guard",
        "tenant_names_guard",
        "chain_meta_insert_guard",
        "tenant_audit_head_start",
        "tenant_audit_chain_check",
        "tenant_checkpoint_insert_guard",
        "tenant_audit_anchor_insert_guard",
        "audit_key_ceiling_guard",
        "audit_chain_check",
        "audit_pending_check",
        "audit_export_cursor_guard",
        "tenant_export_cursor_guard",
        "encryption_state_guard",
        "encryption_forget_guard",
        "delegated_keys_guard",
        "cluster_in_force_entries_guard",
        "key_history_guard",
        "user_connections_guard",
    ] {
        let made = schema
            .admin
            .with_raw_tx(|tx| {
                tx.value_text(&format!("SELECT pg_get_functiondef('{name}'::regproc)"))
            })
            .unwrap();
        for (weaken, undo) in [
            (
                format!(
                    "CREATE OR REPLACE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql AS \
                     $$ BEGIN RETURN NEW; END $$"
                ),
                made.clone(),
            ),
            (
                format!("ALTER FUNCTION {name}() SECURITY DEFINER"),
                format!("ALTER FUNCTION {name}() SECURITY INVOKER"),
            ),
            (
                format!("ALTER FUNCTION {name}() RESET search_path"),
                made.clone(),
            ),
            (
                format!(
                    "CREATE FUNCTION {name}(integer) RETURNS integer LANGUAGE sql AS \
                     'SELECT 1'"
                ),
                format!("DROP FUNCTION {name}(integer)"),
            ),
            (
                format!("ALTER FUNCTION {name}() OWNER TO attenuo_migrate"),
                format!("ALTER FUNCTION {name}() OWNER TO CURRENT_USER"),
            ),
        ] {
            schema.admin.execute_batch(&weaken).unwrap();
            let err = open().unwrap_err().to_string();
            assert!(
                err.contains(&format!("function {name} is missing or not the one")),
                "{name}: {weaken}: {err}"
            );
            schema.admin.execute_batch(&undo).unwrap();
            open().unwrap_or_else(|e| panic!("{name}: put back after {weaken}: {e}"));
        }
    }
}

/// A schema whose audit triggers are missing or disabled is refused at open and by a
/// migration; so is one a build of PR 5 migrated (no audit tables), with the advice to drop
/// it and migrate again.
#[test]
fn a_schema_without_its_audit_triggers_is_refused() {
    let Some(schema) = setup("a_schema_without_its_audit_triggers_is_refused") else {
        return;
    };
    let admin = &schema.admin;
    admin
        .execute_batch("ALTER TABLE audit DISABLE TRIGGER audit_chain")
        .unwrap();
    for err in [
        PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap_err(),
        PostgresLeaseStore::migrate(&schema.config).unwrap_err(),
    ] {
        assert!(err.to_string().contains("(audit_chain)"), "{err}");
    }
    admin
        .execute_batch("ALTER TABLE audit ENABLE TRIGGER audit_chain")
        .unwrap();
    PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap();
    // The leader fence's triggers too, and its tables.
    for (table, trigger) in [
        ("cluster_epoch", "cluster_epoch_no_insert_delete"),
        ("cluster_epoch", "cluster_epoch_no_truncate"),
        ("cluster_epoch", "cluster_epoch_takeover"),
        ("cluster_epoch", "cluster_epoch_agrees"),
        ("cluster_lease", "cluster_lease_no_insert_delete"),
        ("cluster_lease", "cluster_lease_no_truncate"),
        ("cluster_lease", "cluster_lease_renew_or_take"),
        ("cluster_lease", "cluster_lease_agrees"),
    ] {
        admin
            .execute_batch(&format!("ALTER TABLE {table} DISABLE TRIGGER {trigger}"))
            .unwrap();
        let err = PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap_err();
        assert!(err.to_string().contains(&format!("({trigger})")), "{err}");
        admin
            .execute_batch(&format!("ALTER TABLE {table} ENABLE TRIGGER {trigger}"))
            .unwrap();
    }
    PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap();
    admin
        .execute_batch("ALTER TABLE cluster_lease RENAME TO cluster_lease_gone")
        .unwrap();
    let err = PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap_err();
    assert!(err.to_string().contains("no leader fence tables"), "{err}");
    admin
        .execute_batch("ALTER TABLE cluster_lease_gone RENAME TO cluster_lease")
        .unwrap();
    PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap();
    admin
        .execute_batch("ALTER TABLE audit_head RENAME TO audit_head_gone")
        .unwrap();
    for err in [
        PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap_err(),
        PostgresLeaseStore::migrate(&schema.config).unwrap_err(),
    ] {
        assert!(err.to_string().contains("drop it"), "{err}");
    }
}

/// A trigger the migration did not make, on any table the server uses, refuses the open: it
/// could change or hide what is written (finding B3). So does an expected trigger made again
/// on its table with another function, or under its name on another table.
#[test]
fn a_schema_with_a_trigger_of_its_own_is_refused() {
    let Some(schema) = setup("a_schema_with_a_trigger_of_its_own_is_refused") else {
        return;
    };
    let admin = &schema.admin;
    let refused = |needle: &str| {
        let err = PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap_err();
        assert!(err.to_string().contains(needle), "{needle}: {err}");
    };
    PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap();
    admin
        .execute_batch(
            "CREATE FUNCTION extra_noop() RETURNS trigger LANGUAGE plpgsql \
             AS $f$ BEGIN RETURN NEW; END $f$; \
             CREATE TRIGGER extra_on_audit BEFORE INSERT ON audit \
             FOR EACH ROW EXECUTE FUNCTION extra_noop()",
        )
        .unwrap();
    refused("extra_on_audit on audit calling extra_noop");
    admin
        .execute_batch("DROP TRIGGER extra_on_audit ON audit")
        .unwrap();
    PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap();
    // A lease-store table is a store table too.
    admin
        .execute_batch(
            "CREATE TRIGGER extra_on_leases BEFORE UPDATE ON leases \
             FOR EACH ROW EXECUTE FUNCTION extra_noop()",
        )
        .unwrap();
    refused("extra_on_leases on leases");
    admin
        .execute_batch("DROP TRIGGER extra_on_leases ON leases")
        .unwrap();
    // An expected name with another function.
    admin
        .execute_batch(
            "DROP TRIGGER audit_chain ON audit; \
             CREATE TRIGGER audit_chain BEFORE INSERT ON audit \
             FOR EACH ROW EXECUTE FUNCTION extra_noop()",
        )
        .unwrap();
    refused("audit_chain on audit calling extra_noop");
    admin
        .execute_batch(
            "DROP TRIGGER audit_chain ON audit; \
             CREATE TRIGGER audit_chain BEFORE INSERT ON audit \
             FOR EACH ROW EXECUTE FUNCTION audit_chain_check()",
        )
        .unwrap();
    PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap();
    // An expected name on another table.
    admin
        .execute_batch(
            "CREATE TRIGGER audit_no_update BEFORE UPDATE ON leases \
             FOR EACH ROW EXECUTE FUNCTION audit_refuse()",
        )
        .unwrap();
    refused("audit_no_update on leases calling audit_refuse");
    admin
        .execute_batch("DROP TRIGGER audit_no_update ON leases")
        .unwrap();
    // A table of the schema the server does not use is not its business.
    admin
        .execute_batch(
            "CREATE TABLE not_the_servers (x int); \
             CREATE TRIGGER extra_elsewhere BEFORE INSERT ON not_the_servers \
             FOR EACH ROW EXECUTE FUNCTION extra_noop()",
        )
        .unwrap();
    PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap();
}

/// A prune by another handle, signed with a key this handle does not know, deletes rows this
/// handle handed to its signer: once the prune is done (only the prune role marks it done,
/// after it checked the anchor), the rows count as gone under a prune, and the signer does
/// not latch. It owes no checkpoint of the prune record either: it takes a prune record's
/// time only from an anchor that verifies under its keys, and this one does not. Every handle
/// on one database needs every signer's keys (`with_trusted_keys`).
#[test]
fn a_finished_prune_under_another_key_does_not_latch_the_signer() {
    let Some(schema) = setup("a_finished_prune_under_another_key_does_not_latch_the_signer") else {
        return;
    };
    let (first, second) = (issuer(), issuer());
    // No checkpoint of its own covers what it handed over, so the signer checks those rows.
    let a = signed(&schema, &first, 100);
    for i in 0..6 {
        a.append(record(i)).unwrap();
    }
    let c = signed(&schema, &second, 2).with_trusted_keys(&keys(&first));
    c.settle_checkpoints().unwrap();
    c.prune_through_expecting(6, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    while !c.prune_step(100).unwrap().done {}
    a.settle_checkpoints().unwrap();
    assert_eq!(a.signer_state(), (false, None));
    assert_eq!(a.append(record(9)).unwrap().seq, 8);
}

/// A standby that was not given the key the leader rotated to finds the leader's checkpoints
/// unsigned, so its signer owes a boundary where a row already stands and is refused with the
/// cause named. Told every key the keys file lists (`trust_checkpoint_keys`), it signs on.
/// This is the store half of a standby that could never take over after a rotation at a
/// small `checkpoint_every`.
#[test]
fn a_standby_signs_on_after_it_trusts_a_rotated_key() {
    let Some(schema) = setup("a_standby_signs_on_after_it_trusts_a_rotated_key") else {
        return;
    };
    let (first, rotated) = (issuer(), issuer());
    let leader = signed(&schema, &first, 1);
    let standby = signed(&schema, &first, 1);
    leader.append(record(0)).unwrap();
    leader.settle_checkpoints().unwrap();
    leader
        .set_checkpoint_signer(rotated.detached_signer())
        .unwrap();
    for i in 1..4 {
        leader.append(record(i)).unwrap();
        leader.settle_checkpoints().unwrap();
    }
    // The append commits; the pass it waits for is refused.
    let err = standby
        .append(record(4))
        .map(|_| ())
        .and_then(|()| standby.settle_checkpoints())
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("a checkpoint is stored at its seq under a key this handle does not trust"),
        "{err:?}"
    );
    let both = keys_of(&[&first, &rotated]);
    standby.trust_checkpoint_keys(&both).unwrap();
    standby.append(record(5)).unwrap();
    standby.settle_checkpoints().unwrap();
    let report = standby.verify_chain_signed(&both).unwrap();
    assert!(report.ok, "{report:?}");
}

/// The keys reload's trust is the file's: a key the file no longer lists is no longer
/// trusted, so a checkpoint it signs from then on counts as an unsigned row; listed again it
/// is trusted again. A key that signed a checkpoint the log still holds stays trusted for the
/// rows that were there, so the signer can go on past that checkpoint (as on SQLite, where
/// such rows stay counted and only `verify` with the server's verifying set fails on them).
/// The handle's own signer stays trusted throughout.
#[test]
fn a_key_the_file_no_longer_lists_is_no_longer_trusted() {
    let Some(schema) = setup("a_key_the_file_no_longer_lists_is_no_longer_trusted") else {
        return;
    };
    let (first, rotated) = (issuer(), issuer());
    let newest = |log: &PostgresAudit| log.last_checkpoint().unwrap().map(|c| c.seq);
    let standby = signed(&schema, &rotated, 100).with_trusted_keys(&keys(&first));
    standby.trust_checkpoint_keys(&keys(&rotated)).unwrap();
    // A checkpoint the removed key signs after the reload is not accepted.
    let other = signed(&schema, &first, 1);
    other.append(record(0)).unwrap();
    other.settle_checkpoints().unwrap();
    assert_eq!(newest(&other), Some(1));
    assert_eq!(newest(&standby), None, "a removed key is still trusted");
    standby
        .trust_checkpoint_keys(&keys_of(&[&first, &rotated]))
        .unwrap();
    assert_eq!(newest(&standby), Some(1));
    // Now it signed a checkpoint the log holds: it stays trusted, listed or not.
    standby.trust_checkpoint_keys(&keys(&rotated)).unwrap();
    assert_eq!(newest(&standby), Some(1));
    // Its own signer is trusted whatever the file lists.
    standby.trust_checkpoint_keys(&keys(&first)).unwrap();
    standby.append(record(1)).unwrap();
    assert_eq!(standby.checkpoint_signed(now()).unwrap().seq, 2);
    assert_eq!(newest(&standby), Some(2));
}

/// A key the store keeps under a ceiling stays so for the store's own chain when it is also
/// given as a source store's key, however it is given: in a plan with the source's keys added,
/// as keys marked as the source's to trust, or to plan from. The rows it signed at or below
/// its ceiling keep counting, and it is never trusted for every row.
#[test]
fn a_capped_key_given_as_a_source_key_keeps_its_ceiling() {
    let Some(schema) = setup("a_capped_key_given_as_a_source_key_keeps_its_ceiling") else {
        return;
    };
    let (first, rotated) = (issuer(), issuer());
    let newest = |log: &PostgresAudit| log.last_checkpoint().unwrap().map(|c| c.seq);
    let standby = signed(&schema, &rotated, 100).with_trusted_keys(&keys(&first));
    let other = signed(&schema, &first, 1);
    for i in 0..2 {
        other.append(record(i)).unwrap();
        other.settle_checkpoints().unwrap();
    }
    standby.trust_checkpoint_keys(&keys(&rotated)).unwrap();
    let capped = |log: &PostgresAudit, how: &str| {
        let trust = log.checkpoint_trust();
        assert_eq!(trust.ceiling(&first.key_id()), Some(2), "{how}");
        assert_eq!(trust.source_kids().count(), 0, "{how}");
        assert_eq!(newest(log), Some(2), "{how}");
    };
    capped(&standby, "dropped");
    let plan = standby
        .plan_checkpoint_trust(&keys(&rotated))
        .unwrap()
        .with_source_keys(&keys(&first));
    standby.apply_checkpoint_trust(plan);
    capped(&standby, "a plan with the source's keys added");
    standby
        .trust_checkpoint_keys(&keys(&first).as_source())
        .unwrap();
    capped(&standby, "planned from keys marked as the source's");
    let standby = standby.with_trusted_keys(&keys(&first).as_source());
    capped(&standby, "trusted as keys marked as the source's");
    // The rows it signed past its ceiling do not count.
    other.append(record(2)).unwrap();
    other.settle_checkpoints().unwrap();
    assert_eq!(newest(&other), Some(3));
    capped(&standby, "after a row past the ceiling");
}

/// A key the file dropped stays trusted only for the rows that were in the log when it was
/// dropped (round four of the PR 7b-1 review, probe P2). Whoever holds that key also holds
/// the runtime credential, which may insert checkpoints: a checkpoint signed with it after
/// the drop counts as unsigned, however many reloads follow, and no reload raises the
/// ceiling. A handle opened from the same keys (a restart) does not trust the key at all.
/// Listed again, the key is trusted for every seq.
#[test]
fn a_dropped_key_is_not_kept_alive_by_rows_its_holder_inserts() {
    let Some(config) = base("a_dropped_key_is_not_kept_alive_by_rows_its_holder_inserts") else {
        return;
    };
    if !roles_ready(
        "a_dropped_key_is_not_kept_alive_by_rows_its_holder_inserts",
        &config,
    ) {
        return;
    }
    let schema = Schema::new(config);
    let (dropped, current) = (issuer(), issuer());
    let newest = |log: &PostgresAudit| log.last_checkpoint().unwrap().map(|c| c.seq);
    // The node signs with `current` and still lists `dropped` (a previous key); no boundary
    // falls in this test (every 100), so only the rows inserted below name `dropped`.
    let node = signed(&schema, &current, 100).with_trusted_keys(&keys(&dropped));
    for i in 0..6 {
        node.append(record(i)).unwrap();
    }
    let hash = |seq: u64| node.range(seq, 1).unwrap()[0].entry_hash.clone();
    let insert = |seq: u64| {
        let cp =
            attenuo_audit::Checkpoint::sign(&dropped.detached_signer(), seq, &hash(seq), now())
                .unwrap();
        as_role(
            &schema,
            "attenuo_runtime",
            &format!(
                "INSERT INTO checkpoints (seq, head_hash, at, kid, signature) VALUES ({}, '{}', \
                 '{}', '{}', '{}')",
                cp.seq, cp.head_hash, cp.at, cp.kid, cp.signature
            ),
        )
        .unwrap();
    };
    // Before the drop: a checkpoint it signed is in the log.
    insert(1);
    assert_eq!(newest(&node), Some(1));
    for seq in 2..5u64 {
        node.trust_checkpoint_keys(&keys(&current)).unwrap();
        assert_eq!(node.checkpoint_trust().ceiling(&dropped.key_id()), Some(1));
        insert(seq);
        assert_eq!(
            newest(&node),
            Some(1),
            "a checkpoint signed after the drop counts"
        );
    }
    // A restart from the same keys: the key is not trusted at all.
    let restarted = signed(&schema, &current, 100);
    assert_eq!(newest(&restarted), None);
    // Listed again: every seq.
    node.trust_checkpoint_keys(&keys_of(&[&dropped, &current]))
        .unwrap();
    assert_eq!(node.checkpoint_trust().ceiling(&dropped.key_id()), None);
    assert_eq!(newest(&node), Some(4));
    // Dropped again: the ceiling is what the log holds now, and rises no more after.
    node.trust_checkpoint_keys(&keys(&current)).unwrap();
    assert_eq!(node.checkpoint_trust().ceiling(&dropped.key_id()), Some(4));
    insert(5);
    node.trust_checkpoint_keys(&keys(&current)).unwrap();
    assert_eq!(node.checkpoint_trust().ceiling(&dropped.key_id()), Some(4));
    assert_eq!(newest(&node), Some(4));
    // A plan that kept the key under its ceiling, applied after the key stopped being trusted
    // at all (a put back in between): it does not bring the key back.
    let plan = node.plan_checkpoint_trust(&keys(&current)).unwrap();
    assert_eq!(plan.ceiling(&dropped.key_id()), Some(4));
    node.apply_checkpoint_trust(restarted.checkpoint_trust());
    node.apply_checkpoint_trust(plan);
    assert_eq!(
        node.checkpoint_trust().kids().collect::<Vec<_>>(),
        [current.key_id()],
        "a key no longer trusted came back with a plan made before"
    );
    assert_eq!(newest(&node), None);
}

/// A key the file dropped that signed nothing the log holds is no longer trusted at all, and
/// a reload whose read of the log's keys fails changes nothing (it does not keep every key).
#[test]
fn a_reload_that_cannot_read_the_logs_keys_changes_nothing() {
    let Some(schema) = setup("a_reload_that_cannot_read_the_logs_keys_changes_nothing") else {
        return;
    };
    let (first, current) = (issuer(), issuer());
    let node = signed(&schema, &current, 100).with_trusted_keys(&keys(&first));
    node.append(record(0)).unwrap();
    let before = node.checkpoint_trust();
    assert!(before.kids().any(|k| k == first.key_id()));
    sql(
        &schema,
        "ALTER TABLE checkpoints RENAME TO checkpoints_gone",
    )
    .unwrap();
    assert!(node.trust_checkpoint_keys(&keys(&current)).is_err());
    assert_eq!(
        node.checkpoint_trust(),
        before,
        "a failed read changed the trust"
    );
    sql(
        &schema,
        "ALTER TABLE checkpoints_gone RENAME TO checkpoints",
    )
    .unwrap();
    node.trust_checkpoint_keys(&keys(&current)).unwrap();
    assert!(!node.checkpoint_trust().kids().any(|k| k == first.key_id()));
}
