//! Forged checkpoint and anchor rows (ADR-0037 section 8): the runtime role may insert both,
//! and the triggers cannot check a signature, so no read, no signer pass and no prune may act
//! on one the store has not verified (`postgres/trust.rs`). The forged rows here carry a key
//! id the handle knows and a real signature over other bytes, the strongest forgery the
//! runtime role can make without the key. Also: each check a prune step makes before it
//! deletes, each branch of the anchor guards, the epoch of the head and of the rows, and the
//! repair of a row only the owner may remove.

use attenuo_audit::{
    Anchor, AuditError, AuditExportCursors, AuditLog, AuditRetention, AuditSink, ExportSinkSpec,
    ExportStart, PendingRecords, PlanBound, PostgresAudit, PruneGuard,
};

use crate::audit::{
    as_role, copy_row, forged_row, head_to, issuer, keys, keys_of, limits, log, now, prune_record,
    refused_with, roles_ready, setup, signed, sql, switched_issuer,
};
use crate::common::record;
use crate::{base, Schema};

const ANCHOR_COLUMNS: &str = "INSERT INTO audit_anchors (through_seq, through_hash, prune_seq, \
     prune_entry_hash, previous_through_seq, archive_sha256, at, kid, signature, state, \
     shipped_at)";

/// A schema of its own, when the roles of `roles.sql` are there.
fn with_roles(test: &str) -> Option<Schema> {
    let config = base(test)?;
    roles_ready(test, &config).then(|| Schema::new(config))
}

/// Fail unless the SQL condition `cond` holds in `schema`.
fn holds(schema: &Schema, cond: &str) {
    sql(
        schema,
        &format!("DO $c$ BEGIN IF NOT ({cond}) THEN RAISE EXCEPTION 'false'; END IF; END $c$"),
    )
    .unwrap_or_else(|e| panic!("does not hold: {cond}: {e}"));
}

/// A checkpoint row at `seq`, of the row's hash, with the key id and the signature of the
/// real checkpoint at `from`: a signature by a key the handle knows, over other bytes.
fn forged_checkpoints(seqs: &str, from: u64) -> String {
    format!(
        "INSERT INTO checkpoints (seq, head_hash, at, kid, signature) SELECT a.seq, \
         a.entry_hash, c.at, c.kid, c.signature FROM audit a, checkpoints c \
         WHERE c.seq = {from} AND a.seq {seqs}"
    )
}

/// The rows a runtime role adds to plant an anchor through `t`, with its own "prune record"
/// at `t + 1` (a copy of the row at `copy`), above the head at `t - 1`: the row at `t`, the
/// prune record, the head over it, a checkpoint at `t` and the anchor, which names `prev` and
/// carries `at`, and the key id and signature of the real anchor through `real`.
fn plant(t: u64, copy: u64, prev: u64, real: u64, at: &str) -> String {
    format!(
        "{}; {}; {}; {}; {ANCHOR_COLUMNS} SELECT {t}, (SELECT entry_hash FROM audit WHERE seq = \
         {t}), {p}, (SELECT entry_hash FROM audit WHERE seq = {p}), {prev}, NULL, '{at}', r.kid, \
         r.signature, 'deleting', NULL FROM audit_anchors r WHERE r.through_seq = {real}",
        copy_row(copy, t),
        copy_row(copy, t + 1),
        head_to(t + 1),
        forged_checkpoints(&format!("= {t}"), real),
        p = t + 1,
    )
}

/// A log of six entries checkpointed every two, pruned through 2 (done): rows 3 to 7, the
/// prune record at 7, the head at 7.
fn pruned_through_2(schema: &Schema, issuer: &attenuo_token::Issuer) -> PostgresAudit {
    let a = signed(schema, issuer, 2);
    for i in 0..6 {
        a.append(record(i)).unwrap();
        a.settle_checkpoints().unwrap();
    }
    a.prune_through_expecting(2, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    while !a.prune_step(100).unwrap().done {}
    a
}

fn seqs(log: &PostgresAudit) -> Vec<u64> {
    log.range(1, 1000).unwrap().iter().map(|e| e.seq).collect()
}

fn not_verified(e: &AuditError) -> bool {
    matches!(e, AuditError::Storage(m) if m.contains("does not verify under a key"))
}

/// A forged checkpoint between two real ones is never a prune boundary: the plan passes it
/// over, a prune through it is refused before anything is signed, and the reads do not move.
#[test]
fn a_forged_checkpoint_is_never_a_prune_boundary() {
    let Some(schema) = with_roles("a_forged_checkpoint_is_never_a_prune_boundary") else {
        return;
    };
    let issuer = issuer();
    let a = signed(&schema, &issuer, 4);
    for i in 0..10 {
        a.append(record(i)).unwrap();
        a.settle_checkpoints().unwrap();
    }
    as_role(&schema, "attenuo_runtime", &forged_checkpoints("= 6", 4)).unwrap();
    holds(&schema, "(SELECT count(*) FROM checkpoints) = 3");
    let plan = a.prune_plan(PlanBound::Through(7), &limits()).unwrap();
    assert_eq!(plan.through, Some(4));
    assert_eq!(plan.checkpoint.map(|c| c.seq), Some(4));
    assert_eq!(
        plan.guards.limited_by,
        Some(PruneGuard::NotAtCheckpoint.code())
    );
    let err = a
        .prune_through_expecting(6, None, &Default::default(), &limits(), &prune_record)
        .unwrap_err();
    assert!(
        matches!(
            &err,
            AuditError::PruneRefused {
                guard: PruneGuard::NotAtCheckpoint,
                ..
            }
        ),
        "{err:?}"
    );
    // Nothing signed, nothing stored, nothing hidden.
    holds(
        &schema,
        "(SELECT count(*) FROM audit_anchors) = 0 AND (SELECT count(*) FROM checkpoints) = 3 \
         AND (SELECT count(*) FROM audit) = 10",
    );
    assert_eq!(a.len().unwrap(), 10);
    assert_eq!(seqs(&a), (1..=10).collect::<Vec<_>>());
    let listed: Vec<u64> = a
        .checkpoints_between(0, 100)
        .unwrap()
        .iter()
        .map(|c| c.seq)
        .collect();
    assert_eq!(listed, [4, 8]);
    // The real boundary below it still prunes.
    a.prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    while !a.prune_step(100).unwrap().done {}
    assert_eq!(seqs(&a).first(), Some(&5));
}

/// A forged checkpoint at the head is not the head's checkpoint: asked for one, the store
/// refuses (it cannot replace the row), and the head does not count as checkpointed.
#[test]
fn a_forged_checkpoint_at_the_head_is_not_handed_out() {
    let Some(schema) = with_roles("a_forged_checkpoint_at_the_head_is_not_handed_out") else {
        return;
    };
    let issuer = issuer();
    let a = signed(&schema, &issuer, 100);
    for i in 0..2 {
        a.append(record(i)).unwrap();
    }
    assert_eq!(a.checkpoint_signed(now()).unwrap().seq, 2);
    a.append(record(2)).unwrap();
    as_role(&schema, "attenuo_runtime", &forged_checkpoints("= 3", 2)).unwrap();
    for r in [
        a.checkpoint_signed(now()),
        a.checkpoint_if_new(now()).map(|c| c.unwrap()),
    ] {
        assert!(
            matches!(&r, Err(AuditError::Corrupt { seq: 3, .. })),
            "{r:?}"
        );
    }
    assert_eq!(a.last_checkpoint().unwrap().map(|c| c.seq), Some(2));
    assert_eq!(a.checkpoint_covering(3).unwrap(), None);
}

/// The search for the newest signed checkpoint looks at the newest 256 checkpoint rows:
/// with 255 forged rows above the real one it finds it; with 257 it finds none, and the bound
/// counts from 0 (fail closed).
#[test]
fn the_newest_signed_checkpoint_is_looked_for_in_256_rows() {
    let Some(schema) = with_roles("the_newest_signed_checkpoint_is_looked_for_in_256_rows") else {
        return;
    };
    let (switch, issuer) = switched_issuer();
    let a = log(&schema).with_checkpointing(issuer.detached_signer(), 4);
    for i in 0..4 {
        a.append(record(i)).unwrap();
    }
    a.settle_checkpoints().unwrap();
    // Nothing more is signed from here: only the forged rows are added.
    switch.set_down(true);
    let rows: Vec<String> = (5..=262).map(|s| copy_row(1, s)).collect();
    as_role(
        &schema,
        "attenuo_runtime",
        &format!(
            "{}; {}; {}",
            rows.join("; "),
            head_to(262),
            forged_checkpoints("BETWEEN 5 AND 259", 4)
        ),
    )
    .unwrap();
    assert_eq!(a.last_checkpoint().unwrap().map(|c| c.seq), Some(4));
    // 256 forged rows above it: the real one is the 257th, past the scan.
    as_role(&schema, "attenuo_runtime", &forged_checkpoints("= 260", 4)).unwrap();
    assert_eq!(a.last_checkpoint().unwrap(), None);
    as_role(&schema, "attenuo_runtime", &forged_checkpoints("= 261", 4)).unwrap();
    assert_eq!(a.last_checkpoint().unwrap(), None);
}

/// Twenty anchors planted above a finished prune (each with the key id and signature of the
/// real anchor) move no read, no verify start and no export cursor; no anchor of theirs is
/// listed or shipped; the signer goes on; and a prune is refused, before it signs, while the
/// newest anchor row does not verify.
#[test]
fn planted_anchors_move_no_read() {
    let Some(schema) = with_roles("planted_anchors_move_no_read") else {
        return;
    };
    let issuer = issuer();
    let a = pruned_through_2(&schema, &issuer);
    let mut prev = 2;
    for k in 0..20u64 {
        let t = 8 + 2 * k;
        as_role(
            &schema,
            "attenuo_runtime",
            &plant(t, 7, prev, 2, "2026-01-01T00:00:00Z"),
        )
        .unwrap();
        prev = t;
    }
    let head = a.checkpoint().unwrap().0;
    assert_eq!(head, 47);
    assert_eq!(
        a.newest_anchor().unwrap().map(|x| x.anchor.through_seq),
        Some(2)
    );
    assert_eq!(a.first_retained_seq().unwrap(), 3);
    assert_eq!(a.len().unwrap(), head - 2);
    assert_eq!(seqs(&a).first(), Some(&3));
    let mut out = Vec::new();
    let err = a
        .write_export(1, 9, "2026-01-01T00:00:00Z".into(), &mut out)
        .unwrap_err();
    assert!(
        matches!(&err, AuditError::Export(m) if m.contains("pruned")),
        "{err:?}"
    );
    assert_eq!(a.verify_chain().unwrap().unauthenticated_start, Some(2));
    let cursors = a
        .export_register(
            &[ExportSinkSpec {
                name: "s".into(),
                max_lag_records: None,
                start: ExportStart::Beginning,
            }],
            now(),
        )
        .unwrap();
    assert_eq!(cursors[0].delivered_seq, 2);
    assert_eq!(a.export_skip_pruned("s", now()).unwrap(), None);
    let listed = |v: Vec<attenuo_audit::StoredAnchor>| -> Vec<u64> {
        v.iter().map(|x| x.anchor.through_seq).collect()
    };
    assert_eq!(listed(a.unshipped_anchors().unwrap()), [2]);
    assert_eq!(listed(a.anchors_before(1000, 5).unwrap()), [2]);
    // The signer signs on, with no time from a planted anchor (a handle that checkpoints every
    // 100: the forged checkpoints at the planted boundaries stop a signer that would sign
    // there, a stop of its own, fail closed).
    let b = signed(&schema, &issuer, 100);
    assert_eq!(b.append(record(40)).unwrap().seq, head + 1);
    b.settle_checkpoints().unwrap();
    assert_eq!(b.signer_state(), (false, None));
    assert_eq!(b.checkpoint_signed(now()).unwrap().seq, head + 1);
    // A prune: refused before anything is signed.
    let plan = a.prune_plan(PlanBound::Through(4), &limits()).unwrap_err();
    assert!(not_verified(&plan), "{plan:?}");
    let err = a
        .prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
        .unwrap_err();
    assert!(not_verified(&err), "{err:?}");
    // Asked again for a prune through a planted anchor: not taken as a repeat of it.
    let err = a
        .prune_through_expecting(8, None, &Default::default(), &limits(), &prune_record)
        .unwrap_err();
    assert!(not_verified(&err), "{err:?}");
    holds(&schema, "(SELECT count(*) FROM audit_anchors) = 21");
}

/// More forged checkpoints naming a trusted key above its newest real one than a keys reload
/// looks at: the reload's count of what that key signed fails, rather than read them all.
#[test]
fn more_forged_checkpoints_than_a_keys_reload_reads_fail_it() {
    let Some(schema) = with_roles("more_forged_checkpoints_than_a_keys_reload_reads_fail_it")
    else {
        return;
    };
    let issuer = issuer();
    let a = signed(&schema, &issuer, 2);
    for i in 0..2 {
        a.append(record(i)).unwrap();
    }
    a.settle_checkpoints().unwrap();
    drop(a);
    // A handle that signs no more boundaries in this test.
    let b = signed(&schema, &issuer, 1_000_000);
    for i in 2..302 {
        b.append(record(i)).unwrap();
    }
    let plan = || b.plan_checkpoint_trust(&keys_of(&[&issuer]));
    // Some 300 forged: past the cap.
    as_role(&schema, "attenuo_runtime", &forged_checkpoints("> 3", 2)).unwrap();
    let e = plan().unwrap_err();
    assert!(
        matches!(&e, AuditError::Storage(m) if m.contains("more than 256 checkpoint")),
        "{e:?}"
    );
}

/// More planted anchors above the trusted one than a read looks at: every read fails, none
/// starts from the beginning of the log.
#[test]
fn more_planted_anchors_than_a_read_passes_over_fail_the_reads() {
    let Some(schema) = with_roles("more_planted_anchors_than_a_read_passes_over_fail_the_reads")
    else {
        return;
    };
    let issuer = issuer();
    let a = pruned_through_2(&schema, &issuer);
    let mut stmts = Vec::new();
    let mut prev = 2;
    for k in 0..257u64 {
        let t = 8 + 2 * k;
        stmts.push(plant(t, 7, prev, 2, "2026-01-01T00:00:00Z"));
        prev = t;
    }
    as_role(&schema, "attenuo_runtime", &stmts.join("; ")).unwrap();
    let too_many =
        |e: &AuditError| matches!(e, AuditError::Storage(m) if m.contains("more than 256"));
    let e = a.newest_anchor().unwrap_err();
    assert!(too_many(&e), "{e:?}");
    let e = a.len().unwrap_err();
    assert!(too_many(&e), "{e:?}");
    let e = a.range(1, 10).unwrap_err();
    assert!(too_many(&e), "{e:?}");
    // A keys reload's count of what the trusted key signed stops there too: the reload
    // fails, no unbounded scan.
    let e = a.plan_checkpoint_trust(&keys_of(&[&issuer])).unwrap_err();
    assert!(too_many(&e), "{e:?}");
    // Whether the store was ever enabled for tenancy, which every start reads, asks no anchor
    // of a store without the marker: the anchors do not keep a server from starting.
    assert_eq!(
        attenuo_audit::AuditTenancy::tenancy_state(&a).unwrap(),
        attenuo_audit::TenancyState::NotEnabled
    );
    // One fewer: the trusted anchor is found.
    let Some(schema) = with_roles("more_planted_anchors_than_a_read_passes_over_fail_the_reads")
    else {
        return;
    };
    let a = pruned_through_2(&schema, &issuer);
    as_role(&schema, "attenuo_runtime", &stmts[..256].join("; ")).unwrap();
    assert_eq!(
        a.newest_anchor().unwrap().map(|x| x.anchor.through_seq),
        Some(2)
    );
    // And by the keys reload's count: 256 rows that do not verify are not more than 256.
    let plan = a.plan_checkpoint_trust(&keys_of(&[&issuer])).unwrap();
    assert!(plan.kids().any(|k| k == issuer.key_id()));
}

/// A planted anchor with a time that does not parse, or a time far ahead: the signer takes
/// no time from it, signs on, and no checkpoint carries the planted time.
#[test]
fn a_planted_anchor_gives_the_signer_no_time() {
    for at in ["garbage", "2099-01-01T00:00:00Z"] {
        let Some(schema) = with_roles("a_planted_anchor_gives_the_signer_no_time") else {
            return;
        };
        let issuer = issuer();
        pruned_through_2(&schema, &issuer);
        as_role(&schema, "attenuo_runtime", &plant(8, 7, 2, 2, at)).unwrap();
        // The planted prune record at 9 is past the newest signed checkpoint (7).
        let b = signed(&schema, &issuer, 100);
        b.settle_checkpoints().unwrap();
        assert_eq!(b.signer_state(), (false, None), "{at}");
        assert_eq!(b.append(record(30)).unwrap().seq, 10);
        b.settle_checkpoints().unwrap();
        assert_eq!(b.signer_state(), (false, None), "{at}");
        assert_eq!(b.checkpoint_signed(now()).unwrap().seq, 10);
        let signed = b.checkpoints_between(0, 100).unwrap();
        assert!(signed.iter().all(|c| c.at != at), "{signed:?}");
    }
}

/// A finished prune by another handle, with an anchor planted on top: the handle whose rows
/// were pruned finds them under the trusted anchor, and does not latch.
#[test]
fn a_planted_anchor_over_a_finished_prune_does_not_latch_the_signer() {
    let Some(schema) =
        with_roles("a_planted_anchor_over_a_finished_prune_does_not_latch_the_signer")
    else {
        return;
    };
    let (first, second) = (issuer(), issuer());
    let a = signed(&schema, &first, 100).with_trusted_keys(&keys(&second));
    for i in 0..6 {
        a.append(record(i)).unwrap();
    }
    let c = signed(&schema, &second, 2).with_trusted_keys(&keys(&first));
    c.settle_checkpoints().unwrap();
    c.prune_through_expecting(6, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    while !c.prune_step(100).unwrap().done {}
    as_role(
        &schema,
        "attenuo_runtime",
        &plant(8, 7, 6, 6, "2026-01-01T00:00:00Z"),
    )
    .unwrap();
    a.settle_checkpoints().unwrap();
    assert_eq!(a.signer_state(), (false, None));
    assert_eq!(a.append(record(9)).unwrap().seq, 10);
}

/// A planted anchor marked done by hand (the runtime role and the prune role together): the
/// reads trust it, as the prune role vouches for it, but no prune runs past it, and the
/// signer takes no time from it.
#[test]
fn a_done_anchor_that_does_not_verify_stops_the_prunes() {
    let Some(schema) = with_roles("a_done_anchor_that_does_not_verify_stops_the_prunes") else {
        return;
    };
    let issuer = issuer();
    let a = pruned_through_2(&schema, &issuer);
    as_role(&schema, "attenuo_runtime", &plant(8, 7, 2, 2, "garbage")).unwrap();
    as_role(
        &schema,
        "attenuo_prune",
        "UPDATE audit_anchors SET state = 'done' WHERE through_seq = 8",
    )
    .unwrap();
    assert_eq!(a.first_retained_seq().unwrap(), 9);
    let b = signed(&schema, &issuer, 100);
    b.settle_checkpoints().unwrap();
    assert_eq!(b.signer_state(), (false, None));
    let e = a.prune_plan(PlanBound::Through(9), &limits()).unwrap_err();
    assert!(
        matches!(&e, AuditError::Storage(m) if m.contains("through seq 8 does not verify")),
        "{e:?}"
    );
    let e = a
        .prune_through_expecting(9, None, &Default::default(), &limits(), &prune_record)
        .unwrap_err();
    assert!(
        matches!(&e, AuditError::Storage(m) if m.contains("through seq 8 does not verify")),
        "{e:?}"
    );
    holds(&schema, "(SELECT count(*) FROM audit_anchors) = 2");
}

/// A prune through 4 left deleting: rows 1 to 7, the prune record at 7, checkpoints at 2, 4
/// and 6, the "before" at 6 and the "after" at 7.
fn deleting_through_4(schema: &Schema, issuer: &attenuo_token::Issuer) -> PostgresAudit {
    let a = signed(schema, issuer, 2);
    for i in 0..6 {
        a.append(record(i)).unwrap();
        a.settle_checkpoints().unwrap();
    }
    a.prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    a
}

/// `prune_step` under `a` fails with `why`, and deletes nothing.
fn step_refused(schema: &Schema, a: &PostgresAudit, why: &str) {
    let err = a.prune_step(100).unwrap_err();
    assert!(
        matches!(&err, AuditError::Storage(m) if m.contains("is not trusted") && m.contains(why)),
        "{err:?}"
    );
    holds(schema, "(SELECT count(*) FROM audit) = 7");
}

/// Run `stmt` as the superuser with the triggers off: a change no guard lets through.
fn untriggered(schema: &Schema, stmt: &str) {
    sql(
        schema,
        &format!("SET LOCAL session_replication_role = replica; {stmt}"),
    )
    .unwrap();
}

/// The entry at the head, which the prune's record is chained to and its "before" checkpoint
/// names, must be there, hash and link when another handle prunes.
#[test]
fn a_prune_signs_no_head_that_does_not_hold_together() {
    let test = "a_prune_signs_no_head_that_does_not_hold_together";
    let hash = "repeat('a', 64)";
    for (stmt, detail) in [
        ("DELETE FROM audit WHERE seq = 7".to_string(), "missing"),
        (
            format!(
                "UPDATE audit SET entry_hash = {hash} WHERE seq = 7; \
                 UPDATE audit_head SET entry_hash = {hash}"
            ),
            "does not hash",
        ),
        (
            format!("UPDATE audit SET entry_hash = {hash} WHERE seq = 6"),
            "does not link",
        ),
    ] {
        let Some(schema) = setup(test) else {
            return;
        };
        let issuer = issuer();
        let a = signed(&schema, &issuer, 4);
        for i in 0..7 {
            a.append(record(i)).unwrap();
            a.settle_checkpoints().unwrap();
        }
        untriggered(&schema, &stmt);
        let next = signed(&schema, &issuer, 4);
        let e = next
            .prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
            .unwrap_err();
        assert!(
            matches!(&e, AuditError::Corrupt { seq: 7, detail: d } if d.contains(detail)),
            "{stmt}: {e:?}"
        );
        holds(&schema, "(SELECT count(*) FROM checkpoints) = 1");
        holds(&schema, "(SELECT count(*) FROM audit_anchors) = 0");
    }
}

/// A prune step checks the anchor's own signature: a real key id and signature over other
/// bytes, everything else right, is refused.
#[test]
fn a_prune_step_checks_the_anchors_signature() {
    let Some(schema) = setup("a_prune_step_checks_the_anchors_signature") else {
        return;
    };
    let issuer = issuer();
    let a = deleting_through_4(&schema, &issuer);
    untriggered(
        &schema,
        "UPDATE audit_anchors SET signature = (SELECT signature FROM checkpoints WHERE seq = 4)",
    );
    step_refused(&schema, &a, "its signature does not verify");
}

/// A prune step checks the signature of the checkpoint at the anchor's boundary.
#[test]
fn a_prune_step_checks_the_boundary_checkpoint() {
    let Some(schema) = setup("a_prune_step_checks_the_boundary_checkpoint") else {
        return;
    };
    let issuer = issuer();
    let a = deleting_through_4(&schema, &issuer);
    untriggered(
        &schema,
        "UPDATE checkpoints SET signature = (SELECT signature FROM checkpoints WHERE seq = 2) \
         WHERE seq = 4",
    );
    step_refused(
        &schema,
        &a,
        "no signed checkpoint of its hash at its boundary",
    );
}

/// A prune step checks that the anchor's prune record is a prune record: here an anchor,
/// signed by the handle's own key, names a plain entry.
#[test]
fn a_prune_step_checks_the_prune_record() {
    let Some(schema) = setup("a_prune_step_checks_the_prune_record") else {
        return;
    };
    let issuer = issuer();
    let a = signed(&schema, &issuer, 2);
    for i in 0..7 {
        a.append(record(i)).unwrap();
        a.settle_checkpoints().unwrap();
    }
    let at = |s: u64| a.entry_at(s).unwrap().unwrap().entry_hash;
    let anchor = Anchor::sign(
        &issuer.detached_signer(),
        4,
        &at(4),
        7,
        &at(7),
        None,
        None,
        now(),
    )
    .unwrap();
    untriggered(
        &schema,
        &format!(
            "{ANCHOR_COLUMNS} VALUES (4, '{}', 7, '{}', NULL, NULL, '{}', '{}', '{}', \
             'deleting', NULL)",
            anchor.through_hash, anchor.prune_entry_hash, anchor.at, anchor.kid, anchor.signature
        ),
    );
    step_refused(&schema, &a, "its prune record is not in the log");
}

/// A prune step checks that the anchor names the anchor before it.
#[test]
fn a_prune_step_checks_the_previous_anchor() {
    let Some(schema) = setup("a_prune_step_checks_the_previous_anchor") else {
        return;
    };
    let issuer = issuer();
    let a = deleting_through_4(&schema, &issuer);
    untriggered(
        &schema,
        &format!(
            "{ANCHOR_COLUMNS} VALUES (2, repeat('a', 64), 1000, repeat('b', 64), NULL, NULL, \
             't', 'k', 's', 'done', NULL)"
        ),
    );
    step_refused(&schema, &a, "it does not name the anchor before it");
}

/// Each branch of the anchor guards, alone: an anchor that breaks one rule, and keeps every
/// other, is refused; the one that keeps them all is taken.
#[test]
fn each_anchor_guard_refuses_on_its_own() {
    let Some(schema) = with_roles("each_anchor_guard_refuses_on_its_own") else {
        return;
    };
    let issuer = issuer();
    let a = signed(&schema, &issuer, 2);
    for i in 0..6 {
        a.append(record(i)).unwrap();
        a.settle_checkpoints().unwrap();
    }
    // Through 2, still deleting: rows 1 to 7 are there, the prune record at 7.
    a.prune_through_expecting(2, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    let runtime = |stmt: &str| as_role(&schema, "attenuo_runtime", stmt);
    let anchor = |through: u64, previous: &str, state: &str, shipped: &str, extra: &str| {
        format!(
            "{}; {}; {extra} {ANCHOR_COLUMNS} SELECT {through}, (SELECT entry_hash FROM audit \
             WHERE seq = {through}), 8, (SELECT entry_hash FROM audit WHERE seq = 8), \
             {previous}, NULL, 't', 'k', 's', '{state}', {shipped}",
            copy_row(7, 8),
            head_to(8)
        )
    };
    // All rules kept: taken (then rolled back on purpose).
    refused_with(
        runtime(&format!(
            "{}; SELECT 1 / 0",
            anchor(4, "2", "deleting", "NULL", "")
        )),
        "22012",
        "division by zero",
    );
    let stored = "is stored as deleting and not shipped";
    let boundary = "boundary is past the newest anchor";
    let cp8 = "INSERT INTO checkpoints (seq, head_hash, at, kid, signature) SELECT 8, \
               entry_hash, 't', 'k', 's' FROM audit WHERE seq = 8;";
    for (stmt, why) in [
        (anchor(4, "2", "done", "NULL", ""), stored),
        (anchor(4, "2", "deleting", "'t'", ""), stored),
        (anchor(8, "2", "deleting", "NULL", cp8), boundary),
        (anchor(4, "NULL", "deleting", "NULL", ""), boundary),
        (anchor(2, "2", "deleting", "NULL", ""), boundary),
    ] {
        refused_with(runtime(&stmt), "P0001", why);
    }
    // Once done, an anchor is not set back to deleting, even by the prune role.
    while !a.prune_step(100).unwrap().done {}
    refused_with(
        as_role(
            &schema,
            "attenuo_prune",
            "UPDATE audit_anchors SET state = 'deleting' WHERE through_seq = 2",
        ),
        "P0001",
        "changes only its state and shipped_at, once",
    );
}

/// The head of an empty log stays at 0; the head and every row are of the leader epoch
/// (`cluster_epoch`), whatever the transaction does, savepoints or not; after a takeover the
/// rows of the epoch before are refused and the new leader's appends move the head's epoch.
#[test]
fn the_head_and_the_rows_keep_the_leader_epoch() {
    let Some(schema) = setup("the_head_and_the_rows_keep_the_leader_epoch") else {
        return;
    };
    refused_with(
        sql(
            &schema,
            "UPDATE audit_head SET seq = 1, entry_hash = repeat('a', 64), epoch = 1 WHERE id = 1",
        ),
        "P0001",
        "but the log is empty",
    );
    let a = log(&schema);
    for i in 0..2 {
        a.append(record(i)).unwrap();
    }
    let raise = "UPDATE audit_head SET epoch = epoch + 1 WHERE id = 1";
    for stmt in [
        raise.to_owned(),
        format!("SAVEPOINT s; {raise}; RELEASE SAVEPOINT s"),
    ] {
        refused_with(sql(&schema, &stmt), "P0001", "moves at the leader epoch 1");
    }
    let row_of = |epoch: &str| {
        forged_row(
            3,
            "SELECT entry_hash FROM audit WHERE seq = 2",
            "e3",
            r#"{"id":"e3"}"#,
            epoch,
        )
    };
    // A row of the next epoch: refused at its insert, with the head moved or not.
    for stmt in [
        row_of("2"),
        format!("{}; {}", row_of("2"), head_to(3)),
        format!(
            "SAVEPOINT s; {}; RELEASE SAVEPOINT s; {}",
            row_of("2"),
            head_to(3)
        ),
    ] {
        refused_with(sql(&schema, &stmt), "P0001", "the leader epoch is 1");
    }
    // A row of the leader epoch with the head over it is taken (rolled back here).
    refused_with(
        sql(
            &schema,
            &format!("{}; {}; SELECT 1 / 0", row_of("1"), head_to(3)),
        ),
        "22012",
        "division by zero",
    );
    // A takeover: the lease run out (its holder may shorten it), another node takes it.
    sql(
        &schema,
        "UPDATE cluster_lease SET lease_until = '-infinity' WHERE id = 1",
    )
    .unwrap();
    let fence = attenuo_audit::postgres::lead_for_tests(&schema.config).unwrap();
    assert_eq!(fence.epoch(), Some(2));
    // The rows and the head of epoch 1 are refused now, as the old leader's appends are.
    let new_admin = attenuo_audit::PostgresLeaseStore::open(&schema.config, &fence).unwrap();
    let as_new = |stmt: &str| new_admin.with_write_tx(|_, tx| tx.batch(stmt));
    refused_with(
        as_new(&format!("{}; {}", row_of("1"), head_to(3))),
        "P0001",
        "the leader epoch is 2",
    );
    assert!(matches!(
        a.append(record(2)),
        Err(AuditError::LeaderFenced { epoch: Some(1) })
    ));
    let b = PostgresAudit::open(&schema.config, &fence)
        .unwrap()
        .with_drain_interval(std::time::Duration::from_secs(3600));
    assert_eq!(b.append(record(3)).unwrap().seq, 3);
    let holds_now = |cond: &str| {
        as_new(&format!(
            "DO $c$ BEGIN IF NOT ({cond}) THEN RAISE EXCEPTION 'false'; END IF; END $c$"
        ))
        .unwrap_or_else(|e| panic!("does not hold: {cond}: {e}"));
    };
    holds_now("(SELECT epoch FROM audit_head) = 2");
    holds_now("(SELECT array_agg(epoch ORDER BY seq) FROM audit) = ARRAY[1, 1, 2]::bigint[]");
    // The head's epoch never goes back.
    refused_with(
        as_new("UPDATE audit_head SET epoch = 1 WHERE id = 1"),
        "P0001",
        "only moves forward",
    );
}

/// The repair of a row the triggers keep (here a pending row that does not decode): the
/// schema's owner cannot turn the triggers off with `session_replication_role` (that needs a
/// superuser), but can disable the one trigger in the transaction of the repair.
#[test]
fn the_owner_repairs_with_the_trigger_disabled_in_one_transaction() {
    let Some(schema) = with_roles("the_owner_repairs_with_the_trigger_disabled_in_one_transaction")
    else {
        return;
    };
    let a = log(&schema);
    a.append(record(0)).unwrap();
    let name = &schema.config.schema;
    // The owner as `roles.sql` makes it: here the table is handed to it.
    sql(
        &schema,
        &format!(
            "GRANT USAGE ON SCHEMA {name} TO attenuo_migrate; \
             ALTER TABLE audit_pending OWNER TO attenuo_migrate; \
             ALTER TABLE audit OWNER TO attenuo_migrate; \
             INSERT INTO audit_pending (record_id, record_json, slack, created_at) \
             VALUES ('abc', '{{\"id\":\"abc\"}}', false, 'now')"
        ),
    )
    .unwrap();
    assert!(a.append(record(1)).is_err());
    let owner = |stmt: &str| as_role(&schema, "attenuo_migrate", stmt);
    refused_with(
        owner("SET LOCAL session_replication_role = replica"),
        "42501",
        "session_replication_role",
    );
    // Row-level security holds the owner too (schema 15): with no tenant set, it sees no
    // pending row, and deletes nothing.
    owner("DELETE FROM audit_pending WHERE record_id = 'abc'").unwrap();
    assert_eq!(a.pending_records().unwrap(), 1);
    // The repair names the row's tenant.
    refused_with(
        owner(
            "SET LOCAL attenuo.tenant = 'default'; \
             DELETE FROM audit_pending WHERE record_id = 'abc'",
        ),
        "P0001",
        "not in the audit log yet",
    );
    owner(
        "SET LOCAL attenuo.tenant = 'default'; \
         ALTER TABLE audit_pending DISABLE TRIGGER audit_pending_delete; \
         DELETE FROM audit_pending WHERE record_id = 'abc'; \
         ALTER TABLE audit_pending ENABLE TRIGGER audit_pending_delete",
    )
    .unwrap();
    assert_eq!(a.append(record(2)).unwrap().seq, 2);
    assert_eq!(a.pending_records().unwrap(), 0);
    // The trigger is on again.
    sql(
        &schema,
        "INSERT INTO audit_pending (record_id, record_json, slack, created_at) \
         VALUES ('def', '{\"id\":\"def\"}', false, 'now')",
    )
    .unwrap();
    refused_with(
        sql(&schema, "DELETE FROM audit_pending WHERE record_id = 'def'"),
        "P0001",
        "not in the audit log yet",
    );
}

/// A record whose text holds a backslash and then `u0000` (no U+0000 in it) is stored and
/// reads back the same: only the escape of U+0000 is refused.
#[test]
fn a_backslash_before_u0000_is_stored() {
    let Some(schema) = setup("a_backslash_before_u0000_is_stored") else {
        return;
    };
    let a = log(&schema);
    for (i, reason) in ["literal\\u0000", "two\\\\u0000", "\"\\u0000"]
        .into_iter()
        .enumerate()
    {
        let mut r = record(i);
        r.reason = reason.into();
        let id = r.id.to_string();
        a.append(r).unwrap();
        assert_eq!(
            a.entry_by_record_id(&id).unwrap().unwrap().record.reason,
            reason
        );
    }
    let mut r = record(9);
    r.reason = "nul\u{0}".into();
    assert!(a.append(r).is_err());
    assert!(a.verify_chain().unwrap().ok);
}

/// Rows that do not verify are checked once (M1 of the third review): 256 planted anchors,
/// each with a forged checkpoint, cost the first read 256 or so signature checks and every
/// later read none, until a key is added; then they are checked once more.
#[test]
fn rows_that_do_not_verify_are_checked_once() {
    let Some(schema) = with_roles("rows_that_do_not_verify_are_checked_once") else {
        return;
    };
    let issuer = issuer();
    let a = pruned_through_2(&schema, &issuer);
    let mut prev = 2;
    let mut plants = Vec::new();
    for k in 0..256u64 {
        let t = 8 + 2 * k;
        plants.push(plant(t, 7, prev, 2, "2026-01-01T00:00:00Z"));
        prev = t;
    }
    as_role(&schema, "attenuo_runtime", &plants.join("; ")).unwrap();
    let reads = |a: &PostgresAudit| {
        assert_eq!(a.len().unwrap(), 517);
        assert_eq!(a.range(3, 2).unwrap().len(), 2);
        assert_eq!(a.entry_at(3).unwrap().map(|e| e.seq), Some(3));
        assert_eq!(
            a.newest_anchor().unwrap().map(|x| x.anchor.through_seq),
            Some(2)
        );
        a.last_checkpoint().unwrap();
    };
    let start = a.signature_checks();
    reads(&a);
    let first = a.signature_checks() - start;
    assert!((256..=600).contains(&first), "{first}");
    for _ in 0..3 {
        reads(&a);
    }
    assert_eq!(a.signature_checks() - start, first);
    // A key added: a row that did not verify may now, so each is checked once more.
    let a = a.with_trusted_keys(&keys(&crate::audit::issuer()));
    let start = a.signature_checks();
    reads(&a);
    let again = a.signature_checks() - start;
    assert!(again >= 256, "{again}");
    reads(&a);
    assert_eq!(a.signature_checks() - start, again);
}

/// Handle `a` does not hold the key of handle `c`, whose prune deletes rows: while rows are
/// missing past `a`'s floor, every read of `a` fails rather than answer over the hole; before
/// the first delete and once `c` marked its prune done, `a` reads as `c` does.
#[test]
fn a_read_never_answers_over_a_hole_another_handle_left() {
    let Some(schema) = setup("a_read_never_answers_over_a_hole_another_handle_left") else {
        return;
    };
    let (first, second) = (issuer(), issuer());
    let c = signed(&schema, &second, 2).with_trusted_keys(&keys(&first));
    for i in 0..10 {
        c.append(record(i)).unwrap();
        c.settle_checkpoints().unwrap();
    }
    let a = signed(&schema, &first, 100);
    c.prune_through_expecting(6, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    assert_eq!(a.len().unwrap(), 11);
    assert_eq!(seqs(&a), (1..=11).collect::<Vec<_>>());
    assert_eq!(c.prune_step(3).unwrap().deleted, 3);
    let hole = |e: &AuditError| matches!(e, AuditError::Corrupt { seq: 1, detail } if detail.contains("is missing"));
    let e = a.len().unwrap_err();
    assert!(hole(&e), "{e:?}");
    let e = a.range(1, 100).unwrap_err();
    assert!(hole(&e), "{e:?}");
    let e = a.range(5, 100).unwrap_err();
    assert!(hole(&e), "{e:?}");
    let e = a.entry_at(5).unwrap_err();
    assert!(hole(&e), "{e:?}");
    let mut out = Vec::new();
    let e = a
        .write_export(1, 9, "2026-01-01T00:00:00Z".into(), &mut out)
        .unwrap_err();
    assert!(hole(&e), "{e:?}");
    // `c` trusts its anchor: it reads from 7.
    assert_eq!(c.len().unwrap(), 5);
    while !c.prune_step(100).unwrap().done {}
    assert_eq!(a.len().unwrap(), 5);
    assert_eq!(seqs(&a), (7..=11).collect::<Vec<_>>());
    let mut out = Vec::new();
    assert_eq!(
        a.write_export(7, 9, "2026-01-01T00:00:00Z".into(), &mut out)
            .unwrap(),
        3
    );
}

/// With both credentials (the runtime role plants an anchor, the prune role deletes under it
/// by hand and does not mark it done): a row missing in the middle fails every read that
/// covers it, and the rows missing from the floor up fail every read. `len` counts from the
/// head and cannot see a hole in the middle.
#[test]
fn a_read_never_answers_over_a_hole_deleted_by_hand() {
    let Some(schema) = with_roles("a_read_never_answers_over_a_hole_deleted_by_hand") else {
        return;
    };
    let issuer = issuer();
    let a = signed(&schema, &issuer, 2);
    for i in 0..10 {
        a.append(record(i)).unwrap();
        a.settle_checkpoints().unwrap();
    }
    a.prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    while !a.prune_step(100).unwrap().done {}
    as_role(
        &schema,
        "attenuo_runtime",
        &plant(12, 11, 4, 4, "2026-01-01T00:00:00Z"),
    )
    .unwrap();
    as_role(&schema, "attenuo_prune", "DELETE FROM audit WHERE seq = 7").unwrap();
    let at = |seq: u64| move |e: &AuditError| matches!(e, AuditError::Corrupt { seq: s, .. } if *s == seq);
    assert_eq!(a.len().unwrap(), 9);
    let e = a.range(5, 100).unwrap_err();
    assert!(at(7)(&e), "{e:?}");
    assert_eq!(a.range(5, 2).unwrap().len(), 2);
    let e = a.entry_at(7).unwrap_err();
    assert!(at(7)(&e), "{e:?}");
    // The reads with no filter check the same; a real filter cannot tell a row it leaves out
    // from a missing one (ADR-0037).
    let all = attenuo_audit::RecordFilter::default();
    let e = a.range_filtered(5, 13, &all, 100).unwrap_err();
    assert!(at(7)(&e), "{e:?}");
    let e = a
        .entries_matching(
            5,
            13,
            &Default::default(),
            attenuo_audit::Order::Descending,
            100,
        )
        .unwrap_err();
    assert!(at(7)(&e), "{e:?}");
    assert_eq!(a.range_filtered(5, 6, &all, 100).unwrap().len(), 2);
    assert_eq!(a.entry_at(6).unwrap().map(|e| e.seq), Some(6));
    let mut out = Vec::new();
    let e = a
        .write_export(5, 13, "2026-01-01T00:00:00Z".into(), &mut out)
        .unwrap_err();
    assert!(at(7)(&e), "{e:?}");
    as_role(
        &schema,
        "attenuo_prune",
        "DELETE FROM audit WHERE seq BETWEEN 5 AND 9",
    )
    .unwrap();
    for e in [
        a.len().map(|_| ()).unwrap_err(),
        a.range(1, 100).map(|_| ()).unwrap_err(),
        a.entry_at(10).map(|_| ()).unwrap_err(),
        a.write_export(5, 13, "2026-01-01T00:00:00Z".into(), &mut Vec::new())
            .map(|_| ())
            .unwrap_err(),
    ] {
        assert!(at(5)(&e), "{e:?}");
    }
}

/// `signing_kids` names only the keys of rows that verify: a forged checkpoint naming a key
/// nobody has does not make a server refuse to start. The name is in `unverified_kids`, for
/// a warning.
#[test]
fn only_rows_that_verify_name_a_signing_key() {
    let Some(schema) = with_roles("only_rows_that_verify_name_a_signing_key") else {
        return;
    };
    let issuer = issuer();
    let a = signed(&schema, &issuer, 2);
    for i in 0..4 {
        a.append(record(i)).unwrap();
        a.settle_checkpoints().unwrap();
    }
    let real = a.signing_kids().unwrap();
    assert_eq!(real.len(), 1);
    assert!(a.unverified_kids().unwrap().is_empty());
    let made_up = format!("kid-{}", "made-up");
    as_role(
        &schema,
        "attenuo_runtime",
        &format!(
            "INSERT INTO checkpoints (seq, head_hash, at, kid, signature) SELECT 3, \
             entry_hash, 't', '{made_up}', 's' FROM audit WHERE seq = 3; {}",
            forged_checkpoints("= 1", 2)
        ),
    )
    .unwrap();
    assert_eq!(a.signing_kids().unwrap(), real);
    assert_eq!(
        a.unverified_kids().unwrap().into_iter().collect::<Vec<_>>(),
        [made_up]
    );
}

/// The anchors listed below a seq: a done anchor the handle has no key for is listed (the
/// prune role marked it done after it checked it), and the listing pages past planted rows.
#[test]
fn a_done_anchor_is_listed_without_its_key() {
    let Some(schema) = with_roles("a_done_anchor_is_listed_without_its_key") else {
        return;
    };
    let issuer = issuer();
    let a = pruned_through_2(&schema, &issuer);
    let mut prev = 2;
    let mut plants = Vec::new();
    for k in 0..70u64 {
        let t = 8 + 2 * k;
        plants.push(plant(t, 7, prev, 2, "2026-01-01T00:00:00Z"));
        prev = t;
    }
    as_role(&schema, "attenuo_runtime", &plants.join("; ")).unwrap();
    let listed = |log: &PostgresAudit, n| -> Vec<u64> {
        log.anchors_before(u64::MAX, n)
            .unwrap()
            .iter()
            .map(|x| x.anchor.through_seq)
            .collect()
    };
    assert_eq!(listed(&a, 1), [2]);
    assert_eq!(listed(&a, 5), [2]);
    let b = signed(&schema, &crate::audit::issuer(), 100);
    assert_eq!(listed(&b, 5), [2]);
    assert!(b.unshipped_anchors().unwrap().len() == 1);
}

/// A `deleting` anchor older than the newest one that does not verify stops a prune with an
/// error that names it, not as a prune in progress. Only the owner can build this state (an
/// anchor below the newest is refused by the insert trigger): defence in depth.
#[test]
fn an_older_deleting_anchor_that_does_not_verify_stops_a_prune() {
    let Some(schema) = with_roles("an_older_deleting_anchor_that_does_not_verify_stops_a_prune")
    else {
        return;
    };
    let issuer = issuer();
    let a = pruned_through_2(&schema, &issuer);
    for i in 10..14 {
        a.append(record(i)).unwrap();
        a.settle_checkpoints().unwrap();
    }
    untriggered(
        &schema,
        &format!(
            "{ANCHOR_COLUMNS} VALUES (1, repeat('e', 64), 2, repeat('f', 64), NULL, NULL, 't', \
             'k', 's', 'deleting', NULL)"
        ),
    );
    let named = |e: &AuditError| matches!(e, AuditError::Storage(m) if m.contains("through seq 1 does not verify"));
    let e = a.prune_plan(PlanBound::Through(10), &limits()).unwrap_err();
    assert!(named(&e), "{e:?}");
    let e = a
        .prune_through_expecting(8, None, &Default::default(), &limits(), &prune_record)
        .unwrap_err();
    assert!(named(&e), "{e:?}");
    // The reads start after the done anchor as before.
    assert_eq!(a.first_retained_seq().unwrap(), 3);
}

/// Only the prune role marks an anchor shipped: the trigger refuses another role, even one
/// given the column (the migrations give it to the prune role only).
#[test]
fn only_the_prune_role_marks_an_anchor_shipped() {
    let Some(schema) = with_roles("only_the_prune_role_marks_an_anchor_shipped") else {
        return;
    };
    let issuer = issuer();
    let _a = pruned_through_2(&schema, &issuer);
    let ship = "UPDATE audit_anchors SET shipped_at = 'x' WHERE through_seq = 2";
    refused_with(
        as_role(&schema, "attenuo_runtime", ship),
        "42501",
        "permission denied",
    );
    sql(
        &schema,
        "GRANT UPDATE (shipped_at) ON audit_anchors TO attenuo_runtime",
    )
    .unwrap();
    refused_with(
        as_role(&schema, "attenuo_runtime", ship),
        "P0001",
        "only the prune role marks an anchor shipped",
    );
    as_role(&schema, "attenuo_prune", ship).unwrap();
    refused_with(
        as_role(
            &schema,
            "attenuo_prune",
            "UPDATE audit_anchors SET shipped_at = 'y'",
        ),
        "P0001",
        "changes only its state and shipped_at, once",
    );
}

/// An anchor signed with a key the file dropped, above that key's ceiling, moves no read
/// (round four of the PR 7b-1 review): the key signed the log's checkpoints and its anchor
/// through 2 before the drop, so it stays trusted for those rows only. Whoever holds it and
/// the runtime credential plants a well signed anchor through 8 with its own prune record:
/// the reads still start after 2. Before the drop, the same anchor would have moved them.
#[test]
fn an_anchor_a_dropped_key_signs_later_moves_no_read() {
    let Some(schema) = with_roles("an_anchor_a_dropped_key_signs_later_moves_no_read") else {
        return;
    };
    let (dropped, current) = (issuer(), issuer());
    let a = pruned_through_2(&schema, &dropped);
    assert_eq!(a.checkpoint().unwrap().0, 7);
    a.set_checkpoint_signer(current.detached_signer()).unwrap();
    a.trust_checkpoint_keys(&keys(&current)).unwrap();
    let ceiling = a.checkpoint_trust().ceiling(&dropped.key_id());
    assert_eq!(ceiling, Some(7), "the prune record of the anchor through 2");
    // The planted rows: copies of the prune record at 7 as the rows at 8 and 9, the head at
    // 9, a checkpoint at 8, and an anchor through 8 whose prune record is 9, signed with the
    // dropped key.
    let seven = a.range(7, 1).unwrap().remove(0);
    let h8 = attenuo_audit::compute_entry_hash(
        8,
        &seven.entry_hash,
        &crate::audit::copied_record(&seven.record, 8),
    );
    let h9 =
        attenuo_audit::compute_entry_hash(9, &h8, &crate::audit::copied_record(&seven.record, 9));
    let anchor = Anchor::sign(
        &dropped.detached_signer(),
        8,
        &h8,
        9,
        &h9,
        Some(2),
        None,
        now(),
    )
    .unwrap();
    as_role(
        &schema,
        "attenuo_runtime",
        &format!(
            "{}; {}; {}; {}; {ANCHOR_COLUMNS} VALUES (8, '{h8}', 9, '{h9}', 2, NULL, '{}', '{}', \
             '{}', 'deleting', NULL)",
            copy_row(7, 8),
            copy_row(7, 9),
            head_to(9),
            forged_checkpoints("= 8", 4),
            anchor.at,
            anchor.kid,
            anchor.signature,
        ),
    )
    .unwrap();
    assert_eq!(a.first_retained_seq().unwrap(), 3);
    assert_eq!(seqs(&a).first(), Some(&3));
    assert_eq!(
        a.newest_anchor().unwrap().map(|x| x.anchor.through_seq),
        Some(2)
    );
    // Listed again, the key vouches for every seq: the same anchor moves the reads.
    a.trust_checkpoint_keys(&keys_of(&[&dropped, &current]))
        .unwrap();
    assert_eq!(a.first_retained_seq().unwrap(), 9);
}

/// A node that takes over trusts the keys its file lists and no other, as a node that starts
/// does (round five of the PR 7b-1 review, probe P1). The leader drops a key and keeps it
/// under a ceiling; whoever holds that key and the runtime credential then plants a
/// checkpoint and an anchor signed with it. A standby that ran since before the drop, and so
/// still trusted the key, takes over: it does not trust the key at all, takes neither row as
/// signed, and the anchor moves no read. A ceiling read from the log at the takeover would
/// have counted both rows.
#[test]
fn a_node_that_takes_over_does_not_trust_a_key_another_node_dropped() {
    let Some(schema) =
        with_roles("a_node_that_takes_over_does_not_trust_a_key_another_node_dropped")
    else {
        return;
    };
    let (dropped, current) = (issuer(), issuer());
    let leader = pruned_through_2(&schema, &dropped);
    // The standby: running since before the drop, with the same keys.
    let standby = signed(&schema, &dropped, 100);
    let newest = |log: &PostgresAudit| log.last_checkpoint().unwrap().map(|c| c.seq);
    let before = newest(&leader);
    // The leader's keys reload drops the key: it keeps it under a ceiling.
    leader
        .set_checkpoint_signer(current.detached_signer())
        .unwrap();
    leader.trust_checkpoint_keys(&keys(&current)).unwrap();
    assert_eq!(
        leader.checkpoint_trust().ceiling(&dropped.key_id()),
        Some(7)
    );
    // Planted after the drop, signed with the dropped key: checkpoints at 8 and 9, and an
    // anchor through 8 with its prune record at 9.
    let seven = leader.range(7, 1).unwrap().remove(0);
    let h8 = attenuo_audit::compute_entry_hash(
        8,
        &seven.entry_hash,
        &crate::audit::copied_record(&seven.record, 8),
    );
    let h9 =
        attenuo_audit::compute_entry_hash(9, &h8, &crate::audit::copied_record(&seven.record, 9));
    let anchor = Anchor::sign(
        &dropped.detached_signer(),
        8,
        &h8,
        9,
        &h9,
        Some(2),
        None,
        now(),
    )
    .unwrap();
    let checkpoint = |seq: u64, hash: &str| {
        let cp =
            attenuo_audit::Checkpoint::sign(&dropped.detached_signer(), seq, hash, now()).unwrap();
        format!(
            "INSERT INTO checkpoints (seq, head_hash, at, kid, signature) VALUES ({seq}, '{}', \
             '{}', '{}', '{}')",
            cp.head_hash, cp.at, cp.kid, cp.signature
        )
    };
    as_role(
        &schema,
        "attenuo_runtime",
        &format!(
            "{}; {}; {}; {}; {ANCHOR_COLUMNS} VALUES (8, '{h8}', 9, '{h9}', 2, NULL, '{}', \
             '{}', '{}', 'deleting', NULL); {}",
            copy_row(7, 8),
            copy_row(7, 9),
            head_to(9),
            checkpoint(8, &h8),
            anchor.at,
            anchor.kid,
            anchor.signature,
            checkpoint(9, &h9),
        ),
    )
    .unwrap();
    // The leader: neither row counts.
    assert_eq!(newest(&leader), before);
    assert_eq!(leader.first_retained_seq().unwrap(), 3);
    // Failover: the standby's takeover signs with the file's key and trusts what it lists.
    standby
        .prepare_checkpoint_signer(current.detached_signer())
        .unwrap()
        .commit()
        .unwrap();
    standby.apply_checkpoint_trust(standby.listed_checkpoint_trust(&keys(&current)).unwrap());
    let trust = standby.checkpoint_trust();
    assert_eq!(trust.kids().collect::<Vec<_>>(), [current.key_id()]);
    assert_eq!(trust.ceiling(&dropped.key_id()), None);
    assert_eq!(
        newest(&standby),
        None,
        "the planted checkpoint is not signed"
    );
    assert_ne!(
        standby
            .newest_anchor()
            .unwrap()
            .map(|x| x.anchor.through_seq),
        Some(8),
        "the planted anchor verifies"
    );
    assert_ne!(standby.first_retained_seq().unwrap(), 9);
    // A ceiling read from the log at the takeover (what this test guards against) would have
    // trusted both rows.
    let derived = signed(&schema, &dropped, 100)
        .plan_checkpoint_trust(&keys(&current))
        .unwrap();
    assert_eq!(derived.ceiling(&dropped.key_id()), Some(9));
}
