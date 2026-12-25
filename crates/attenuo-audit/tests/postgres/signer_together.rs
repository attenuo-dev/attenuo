//! What the checkpoint signer reads of many chains at once (`postgres/signer/settled.rs`): a
//! signer that has read no chain yet, as on a new leader, finds the chains that owe nothing
//! with a few statements for them all; a chain that owes is still signed, whatever rows are
//! beside it; and a row that changed still stops the signer.

use attenuo_audit::postgres::{statements_of_schema, CHAINS_PER_READ};
use attenuo_audit::{AuditChainsIn, AuditLog, AuditSink, CheckpointTrust, KeyRowsIn};
use attenuo_core::TenantId;

use crate::audit::{issuer as issuer_of, keys, limits, log, now, prune_record, signed, sql};
use crate::common::record;
use crate::common::sealed::sealing_for;
use crate::owed_to_sink::pruned_source;
use crate::sealed_writer::raise_gate;
use crate::tenant_chain::{first_own, ready, t, PLAIN};
use crate::Schema;

/// The statements the signers of this process sent to `schema`.
fn signer_statements(schema: &Schema) -> u64 {
    statements_of_schema(&schema.config.schema)
        .get("attenuo-audit-pg-signer")
        .copied()
        .unwrap_or_default()
}

fn append(log: &attenuo_audit::PostgresAudit, tenant: &TenantId, rows: std::ops::Range<usize>) {
    for i in rows {
        log.chain_append(tenant, record(i), PLAIN).unwrap();
    }
}

/// The seqs of the checkpoints of `tenant` that verify.
fn checkpoints(log: &attenuo_audit::PostgresAudit, tenant: &str) -> Vec<u64> {
    log.chain_checkpoints_between(&t(tenant), 0, u64::MAX)
        .unwrap()
        .iter()
        .map(|cp| cp.seq)
        .collect()
}

/// A new handle on the log of `schema` as the runtime role, whom row-level security holds.
fn runtime(schema: &Schema, issuer: &attenuo_token::Issuer) -> attenuo_audit::PostgresAudit {
    let mut config = schema.config.clone();
    config.session_role = Some("attenuo_runtime".into());
    attenuo_audit::PostgresAudit::open(&config, &schema.fence)
        .unwrap()
        .with_drain_interval(std::time::Duration::from_secs(3600))
        .with_checkpointing(issuer.detached_signer(), 4)
}

/// More chains that owe nothing than one read takes, and beside them chains that owe, or that a
/// row makes look otherwise. A new signer signs what is owed, also for the last chain by name,
/// and for the others it sends fewer statements than one for each.
#[test]
fn a_new_signer_reads_the_chains_that_owe_nothing_together() {
    const QUIET: usize = CHAINS_PER_READ + 4;
    let Some(schema) = ready("a_new_signer_reads_the_chains_that_owe_nothing_together") else {
        return;
    };
    let issuer = issuer_of();
    let first = signed(&schema, &issuer, 4);
    let settled = |name: &str, rows: usize| {
        append(&first, &t(name), 0..rows);
        first.chain_settle_checkpoints(&t(name)).unwrap();
    };
    for i in 0..QUIET {
        settled(&format!("quiet-{i:03}"), 4 + i % 2);
    }
    for name in ["anchor-hidden", "anchor-owed", "anchor-planted"] {
        settled(name, 8);
        first
            .chain_retention(&t(name))
            .unwrap()
            .prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
            .unwrap();
    }
    drop(first);
    // Written by a handle with no signer: past a boundary that nobody signed.
    let writer = log(&schema);
    for name in ["checkpoint-planted", "z-owed"] {
        append(&writer, &t(name), 0..5);
    }
    // The prune's own record is entry 9, and its checkpoint goes. A checkpoint past the boundary
    // and two anchors carry a signature nobody made: one names a prune record that is not there,
    // the other would hide the anchor behind it.
    sql(
        &schema,
        "SET LOCAL session_replication_role = replica; \
         DELETE FROM tenant_checkpoints WHERE tenant IN ('anchor-owed', 'anchor-hidden') \
             AND seq > 8; \
         INSERT INTO tenant_checkpoints (tenant, seq, head_hash, at, kid, signature) \
             SELECT 'checkpoint-planted', 5, entry_hash, at, (SELECT kid FROM tenant_checkpoints \
             LIMIT 1), 'not-a-signature' FROM tenant_audit \
             WHERE tenant = 'checkpoint-planted' AND seq = 5; \
         INSERT INTO tenant_audit_anchors (tenant, through_seq, through_hash, prune_seq, \
             prune_entry_hash, previous_through_seq, archive_sha256, at, kid, signature, state, \
             shipped_at) SELECT tenant, 7, through_hash, \
             CASE tenant WHEN 'anchor-planted' THEN 1000 ELSE 1 END, prune_entry_hash, \
             through_seq, NULL, at, kid, 'not-a-signature', 'deleting', NULL \
             FROM tenant_audit_anchors WHERE tenant IN ('anchor-planted', 'anchor-hidden')",
    )
    .unwrap();
    let planted = checkpoints(&writer.with_trusted_keys(&keys(&issuer)), "anchor-planted");

    let before = signer_statements(&schema);
    let second = runtime(&schema, &issuer);
    second.append(record(0)).unwrap();
    assert!(
        crate::eventually(|| !checkpoints(&second, "z-owed").is_empty()
            && !checkpoints(&second, "checkpoint-planted").is_empty()
            && checkpoints(&second, "anchor-hidden").contains(&9)
            && checkpoints(&second, "anchor-owed").contains(&9)),
        "a chain that owes was not signed"
    );
    // One more pass, so that the count holds all of the first.
    second.checkpoint_signed(now()).unwrap();
    let sent = signer_statements(&schema) - before;
    assert_eq!(checkpoints(&second, "z-owed"), [4]);
    assert_eq!(checkpoints(&second, "checkpoint-planted"), [4]);
    assert_eq!(checkpoints(&second, "anchor-planted"), planted);
    assert_eq!(second.signer_state(), (false, None));
    println!("the signer sent {sent} statements");
    // Those that owe or look so are read by themselves, about 100 statements.
    assert!(sent < QUIET as u64, "the signer sent {sent} statements");
}

/// A row this handle wrote changes before the signer read the chain: the read of many chains
/// does not pass it over, and the signer stops. So too when another node has signed a checkpoint
/// past that row since.
#[test]
fn a_changed_row_stops_the_signer_when_it_reads_many_chains() {
    let test = "a_changed_row_stops_the_signer_when_it_reads_many_chains";
    for signed_past_it in [false, true] {
        let Some(schema) = ready(test) else {
            return;
        };
        let issuer = issuer_of();
        let log = signed(&schema, &issuer, 4);
        log.append(record(0)).unwrap();
        log.checkpoint_signed(now()).unwrap();
        // Below the boundary, so no pass is asked for.
        for name in ["acme", "beta"] {
            append(&log, &t(name), 0..2);
        }
        if signed_past_it {
            let other = signed(&schema, &issuer, 4);
            append(&other, &t("beta"), 2..4);
            other.chain_settle_checkpoints(&t("beta")).unwrap();
            assert_eq!(checkpoints(&other, "beta"), [4]);
        }
        sql(
            &schema,
            "SET LOCAL session_replication_role = replica; \
             UPDATE tenant_audit SET entry_hash = repeat('0', 64) \
             WHERE tenant = 'beta' AND seq = 2",
        )
        .unwrap();
        assert_eq!(log.signer_state().1, None);
        log.append(record(1)).unwrap();
        let _ = log.checkpoint_signed(now());
        assert_eq!(log.signer_state().1, Some(2), "{signed_past_it}");
    }
}

/// A checkpoint row that does not decode fails the read of many chains: each chain is then read
/// on its own, and what the others owe is signed.
#[test]
fn a_row_that_does_not_decode_keeps_no_other_chain_from_its_checkpoint() {
    let test = "a_row_that_does_not_decode_keeps_no_other_chain_from_its_checkpoint";
    let Some(schema) = ready(test) else {
        return;
    };
    let issuer = issuer_of();
    let first = signed(&schema, &issuer, 4);
    append(&first, &t("broken"), 0..4);
    first.chain_settle_checkpoints(&t("broken")).unwrap();
    drop(first);
    append(&log(&schema), &t("owed"), 0..5);
    sql(
        &schema,
        "ALTER TABLE tenant_checkpoints ALTER signature DROP NOT NULL; \
         SET LOCAL session_replication_role = replica; \
         UPDATE tenant_checkpoints SET signature = NULL WHERE tenant = 'broken'",
    )
    .unwrap();
    let second = signed(&schema, &issuer, 4);
    second.append(record(0)).unwrap();
    assert!(crate::eventually(|| checkpoints(&second, "owed") == [4]));
}

/// A chain of each other form is found to owe nothing in the read of many chains, and not by a
/// read of its own: the platform chain, one with a key of its own, and three brought in
/// from another store that had pruned them. In as many passes, a new signer sends as many
/// statements for them as for one plain chain.
#[test]
fn chains_of_every_form_are_read_together() {
    // By the passes that ran, a pass more or less by when the signer started: the statements for
    // the plain chain, and for them all.
    let mut sent = std::collections::BTreeMap::<u64, [Option<u64>; 2]>::new();
    for all in [false, true].repeat(10) {
        let Some(schema) = ready("chains_of_every_form_are_read_together") else {
            return;
        };
        let (issuer, own, source) = (issuer_of(), issuer_of(), issuer_of());
        let first = signed(&schema, &issuer, 4);
        let imported = ["import-a", "import-b", "import-c"].map(t);
        let mut tenants = vec![t("plain")];
        if all {
            first
                .chain_set_signer(&t("own-key"), Some(own.detached_signer()))
                .unwrap();
            tenants.extend([t("own-key"), TenantId::platform()]);
            for imported in &imported {
                first
                    .chain_import(imported, &pruned_source(&source), &keys(&source))
                    .unwrap();
                let record = first_own(&schema, &first, imported, &source);
                first.chain_append(imported, record, PLAIN).unwrap();
            }
        }
        for tenant in &tenants {
            append(&first, tenant, 0..5);
            first.chain_settle_checkpoints(tenant).unwrap();
        }
        drop(first);
        let before = signer_statements(&schema);
        let second = runtime(&schema, &issuer);
        for imported in &imported {
            let trust = CheckpointTrust::of_keys(&keys(&issuer)).with_source_keys(&keys(&source));
            second.chain_apply_trust(imported, trust).unwrap();
        }
        if all {
            second
                .chain_set_signer(&t("own-key"), Some(own.detached_signer()))
                .unwrap();
        }
        // The signer starts with the first record, and each checkpoint waits for a pass.
        for i in 0..2 {
            second.append(record(i)).unwrap();
            second.checkpoint_signed(now()).unwrap();
        }
        assert_eq!(second.signer_state(), (false, None));
        let statements = signer_statements(&schema) - before;
        sent.entry(second.signer_passes()).or_default()[usize::from(all)] = Some(statements);
        if let Some((plain, every)) = sent.values().find_map(|[a, b]| a.zip(*b)) {
            println!("the signer sent {sent:?} statements");
            // A read of its own is 7 for each chain.
            assert!(every < plain + 7, "{sent:?}");
            return;
        }
    }
    panic!("no two signers ran as many passes: {sent:?}");
}

/// A chain brought in from another store owes the first boundary of its own section, though its
/// newest checkpoint is the source's: the read of many chains takes that one for no more than
/// the end of the imported section.
#[test]
fn an_imported_chain_that_owes_is_signed() {
    let Some(schema) = ready("an_imported_chain_that_owes_is_signed") else {
        return;
    };
    let (issuer, source, acme) = (issuer_of(), issuer_of(), t("acme"));
    // No signer: past a boundary that nobody signed.
    let writer = log(&schema);
    writer
        .chain_import(&acme, &pruned_source(&source), &keys(&source))
        .unwrap();
    let first = first_own(&schema, &writer, &acme, &source);
    writer.chain_append(&acme, first, PLAIN).unwrap();
    append(&writer, &acme, 0..3);

    let trust = CheckpointTrust::of_keys(&keys(&issuer)).with_source_keys(&keys(&source));
    let new = signed(&schema, &issuer, 4);
    new.chain_apply_trust(&acme, trust).unwrap();
    new.append(record(0)).unwrap();
    assert!(crate::eventually(
        || checkpoints(&new, "acme").last() == Some(&8)
    ));
}

/// While the keys of one chain cannot be had, the signer finds the others that owe nothing
/// together, more of them than one read takes, and still counts as failing. The waiting chain
/// is read by no pass until its keys are there, and then it is signed.
#[test]
fn a_chain_that_waits_for_its_keys_leaves_the_others_read_together() {
    const QUIET: usize = CHAINS_PER_READ + 4;
    let test = "a_chain_that_waits_for_its_keys_leaves_the_others_read_together";
    let Some(schema) = ready(test) else {
        return;
    };
    raise_gate(&schema);
    let within = std::time::Duration::from_secs(30);
    let log = std::sync::Arc::new(signed(&schema, &issuer_of(), 5).with_chains_per_pass(1));
    let sealing = sealing_for(&[t("acme")], &log, &schema.admin as &dyn KeyRowsIn);
    log.set_record_sealing(sealing.clone()).unwrap();
    // What the signer sends in a pass in which only the default chain owes: the fewest of a few,
    // as another pass can run beside.
    let a_pass = || {
        let sent = (0..12).filter_map(|i| {
            let before = (log.signer_passes(), signer_statements(&schema));
            log.append(record(i)).unwrap();
            log.checkpoint_signed(now()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(100));
            let ran = log.signer_passes() - before.0;
            (ran == 1).then(|| signer_statements(&schema) - before.1)
        });
        sent.min().expect("a pass with none beside it")
    };
    let sealer = sealing.sealer(&t("acme"));
    sealer.hang(true);
    // Its two key records come first.
    append(&log, &t("acme"), 0..3);
    crate::common::wait_for("the signer to wait", within, || log.signer_state().0);

    let before = signer_statements(&schema);
    for i in 0..QUIET {
        append(&log, &t(&format!("quiet-{i:03}")), 0..1);
    }
    append(&log, &t("z-owed"), 0..5);
    crate::common::wait_for("the chain that owes", within, || {
        checkpoints(&log, "z-owed") == [5]
    });
    let sent = signer_statements(&schema) - before;
    let while_it_waits = a_pass();
    println!("the signer sent {sent} statements, and {while_it_waits} in a pass");
    assert!(sent < QUIET as u64, "the signer sent {sent} statements");
    assert!(checkpoints(&log, "acme").is_empty());
    assert!(log.signer_state().0, "a chain waits for its keys");

    sealer.hang(false);
    crate::common::wait_for("its checkpoint", within, || {
        checkpoints(&log, "acme") == [5] && log.signer_state() == (false, None)
    });
    // The shared read alone is four statements.
    let after = a_pass();
    assert!(while_it_waits < after + 4, "{while_it_waits}, then {after}");
}
