//! The store's tenancy state (`AuditTenancy`): read from the marker and the chains, the
//! marker written once, and the two records that finish turning tenancy on, which a prune past
//! them does not undo. The memory store keeps no marker (`differences.rs`).

use attenuo_audit::{
    complete_enable, AuditError, ChainOptions, EnablePoint, PruneExpect, TenancyMarker,
    TenancyState,
};
use attenuo_core::TenantId;

use crate::cases::signed_log::{limits, now, signed, DIGEST};
use crate::common::{record, t0};
use crate::factory::{Cap, Db, Factory};
use crate::harness::other_handle;
use crate::support::prune_record;

fn code<T: std::fmt::Debug>(r: Result<T, AuditError>) -> &'static str {
    match r {
        Err(AuditError::Tenancy { code, .. }) => code,
        other => panic!("expected a tenancy refusal, got {other:?}"),
    }
}

fn marker() -> TenancyMarker {
    TenancyMarker::new("conformance", t0()).unwrap()
}

/// A new store is not enabled, on every backend.
pub fn a_new_store_is_not_enabled(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let facts = db.raw_log.tenancy_facts().unwrap();
    assert_eq!(facts.marker, None, "{name}");
    assert!(
        !facts.platform_rows && facts.platform_anchor.is_none(),
        "{name}"
    );
    assert_eq!(
        db.raw_log.tenancy_state().unwrap(),
        TenancyState::NotEnabled,
        "{name}"
    );
    // Records of the default chain change nothing.
    db.raw_log.append(record(1)).unwrap();
    assert_eq!(
        db.raw_log.tenancy_state().unwrap(),
        TenancyState::NotEnabled,
        "{name}"
    );
}

/// Every handle on a store shows a tenant's secret file as the same value, and another store
/// shows it as another one.
pub fn a_store_shows_a_secret_file_its_own_way(f: &dyn Factory) {
    let name = f.name();
    let shown = |db: &Db| {
        let tenant = TenantId::parse("acme").unwrap();
        db.raw_log
            .tenant_file_key()
            .unwrap()
            .shown(&tenant, "token", &[7; 32])
    };
    let db = f.open();
    let stored = f.has(Cap::RawKeyRows).then(|| {
        let sql = "SELECT value FROM budget_meta WHERE key = 'value_key'";
        f.value(&db, sql).unwrap()
    });
    if stored.is_some_and(|text| text.starts_with('{')) {
        let e = db.raw_log.tenant_file_key().unwrap_err().to_string();
        assert!(
            e.ends_with("value_key is not 32 bytes in clear hex"),
            "{name}: {e}"
        );
        return;
    }
    let first = shown(&db);
    assert_eq!(shown(&db), first, "{name}");
    assert_eq!(shown(&other_handle(f, &db)), first, "{name}");
    assert_ne!(shown(&f.open()), first, "{name}");
}

/// The marker is written once and read back as written; a second one is refused with
/// nothing written.
pub fn the_marker_is_written_once(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let raw = db.raw_audit();
    raw.append(record(1)).unwrap();
    let m = marker();
    let m = raw.enable_mark(&m).unwrap();
    let TenancyState::Pending(p) = raw.tenancy_state().unwrap() else {
        panic!("{name}: not pending");
    };
    assert_eq!(p.marker, m, "{name}");
    assert!(!p.platform_done && !p.default_done, "{name}");
    assert_eq!(
        raw.tenancy_facts().unwrap().marker.as_deref(),
        Some(m.to_text().as_str()),
        "{name}"
    );
    let other = marker();
    assert_eq!(code(raw.enable_mark(&other)), "tenancy_marked", "{name}");
    assert_eq!(
        raw.tenancy_state().unwrap().progress().unwrap().marker,
        m,
        "{name}"
    );
    // The default chain goes on as before.
    raw.append(record(2)).unwrap();
    assert!(raw.verify_chain().unwrap().ok, "{name}");
}

/// A tenant chain without a marker is refused by the state read and by the marker's write.
pub fn a_tenant_chain_without_a_marker_is_refused(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let raw = db.raw_audit();
    let acme = TenantId::parse("acme").unwrap();
    raw.chain_append(&acme, record(1), ChainOptions::default())
        .unwrap();
    assert_eq!(
        code(raw.tenancy_state()),
        attenuo_audit::enable::TENANT_ROWS_WITHOUT_TENANCY,
        "{name}"
    );
    assert_eq!(code(raw.enable_mark(&marker())), "tenant_rows", "{name}");
    assert_eq!(raw.tenancy_facts().unwrap().marker, None, "{name}");
}

/// The default chain's record of the step is written with the chain at its bound of unsigned
/// entries and no signer to shorten it, as in a takeover before the new leader's keys are in
/// force. An ordinary record is refused there, before the step and after it, and the signer
/// covers them all once it answers.
pub fn the_default_chains_record_is_written_at_the_bound(f: &dyn Factory) {
    let name = f.name();
    let (switch, _, db) = signed(f, 2);
    let raw = db.raw_audit();
    let m = raw.enable_mark(&marker()).unwrap();
    let platform_key = crate::support::switched_issuer().1;
    raw.chain_set_signer(&TenantId::platform(), Some(platform_key.detached_signer()))
        .unwrap();
    switch.set_down(true);
    let at = usize::try_from(attenuo_audit::ordinary_tail_limit(2)).unwrap() - 1;
    for i in 0..at {
        raw.append(record(i)).unwrap();
    }
    let refused = |when: &str| {
        let r = raw.append(record(at));
        assert!(
            matches!(r, Err(AuditError::Signer(_))),
            "{name}: {when}: {r:?}"
        );
    };
    refused("before the step");
    let mut none = |_: EnablePoint| -> Result<(), AuditError> { Ok(()) };
    let out = complete_enable(raw, &platform_key.key_id(), t0(), false, &mut none).unwrap();
    assert!(out.wrote_platform && out.wrote_default, "{name}");
    assert_eq!(raw.tenancy_state().unwrap().as_str(), "enabled", "{name}");
    let e = raw
        .entry_by_record_id(&m.default_record_id.to_string())
        .unwrap()
        .unwrap();
    assert_eq!(e.seq, at as u64 + 1, "{name}");
    refused("after the step");
    switch.set_down(false);
    assert_eq!(raw.checkpoint_signed(now()).unwrap().seq, e.seq, "{name}");
    raw.append(record(at)).unwrap();
    assert!(raw.verify_chain().unwrap().ok, "{name}");
}

/// The step that finishes turning tenancy on: the platform chain's first record, then the
/// default chain's, each once; a second run writes nothing. A run stopped between the two
/// (as a crash would stop it) is finished by the next one.
pub fn the_step_writes_both_records_once(f: &dyn Factory) {
    let name = f.name();
    let (_, _, db) = signed(f, 2);
    let raw = db.raw_audit();
    for i in 0..3 {
        raw.append(record(i)).unwrap();
        raw.settle_checkpoints().unwrap();
    }
    let m = marker();
    let m = raw.enable_mark(&m).unwrap();
    let platform_key = crate::support::switched_issuer().1;
    let platform = TenantId::platform();
    let kid = platform_key.key_id();
    // Refused while the platform chain has no signer, or another one.
    let mut none = |_: EnablePoint| -> Result<(), AuditError> { Ok(()) };
    assert_eq!(
        code(complete_enable(raw, &kid, t0(), false, &mut none)),
        "platform_key_mismatch",
        "{name}"
    );
    raw.chain_set_signer(&platform, Some(platform_key.detached_signer()))
        .unwrap();
    assert_eq!(
        code(complete_enable(raw, "another-kid", t0(), false, &mut none)),
        "platform_key_mismatch",
        "{name}"
    );
    // Stopped after the platform chain's record.
    let mut stop = |p: EnablePoint| -> Result<(), AuditError> {
        if p == EnablePoint::AfterPlatform {
            Err(AuditError::Storage("stopped".into()))
        } else {
            Ok(())
        }
    };
    assert!(complete_enable(raw, &kid, t0(), false, &mut stop).is_err());
    let TenancyState::Pending(p) = raw.tenancy_state().unwrap() else {
        panic!("{name}: not pending");
    };
    assert!(p.platform_done && !p.default_done, "{name}");
    assert_eq!(p.platform_kid(), Some(kid.as_str()), "{name}");
    let p1 = p.platform_record.clone().unwrap();
    assert_eq!((p1.seq, p1.record.id), (1, m.platform_record_id), "{name}");
    let info = p1.record.tenancy.as_ref().unwrap();
    assert_eq!(info.default_head_seq, Some(3), "{name}");
    // The next run writes only the default chain's.
    let mut seen = Vec::new();
    let mut note = |p: EnablePoint| -> Result<(), AuditError> {
        seen.push(p);
        Ok(())
    };
    let out = complete_enable(raw, &kid, t0(), true, &mut note).unwrap();
    assert!(!out.wrote_platform && out.wrote_default, "{name}");
    assert_eq!(seen, [EnablePoint::AfterDefault], "{name}");
    let TenancyState::Enabled(p) = raw.tenancy_state().unwrap() else {
        panic!("{name}: not enabled");
    };
    let e = raw
        .entry_by_record_id(&m.default_record_id.to_string())
        .unwrap()
        .unwrap();
    assert_eq!(e.seq, 4, "{name}");
    let e_info = e.record.tenancy.as_ref().unwrap();
    assert_eq!(
        e_info.platform_first_hash.as_deref(),
        Some(p1.entry_hash.as_str()),
        "{name}"
    );
    assert_eq!(e_info.marker, p.marker_digest, "{name}");
    assert_eq!(
        e.record.originating_subject, "urn:attenuo:cli:conformance",
        "{name}"
    );
    // Again: nothing written.
    let out = complete_enable(raw, &kid, t0(), true, &mut none).unwrap();
    assert!(!out.wrote_platform && !out.wrote_default, "{name}");
    assert_eq!(
        raw.chain_head(&platform).unwrap().map(|h| h.seq),
        Some(1),
        "{name}"
    );
    assert!(raw.verify_chain().unwrap().ok, "{name}");
}

/// A prune of the default chain past the default chain's record keeps the store enabled:
/// the anchor past the head the platform chain's record names says it was written.
pub fn a_prune_past_the_records_keeps_the_store_enabled(f: &dyn Factory) {
    let name = f.name();
    let (_, _, db) = signed(f, 2);
    let raw = db.raw_audit();
    for i in 0..4 {
        raw.append(record(i)).unwrap();
        raw.settle_checkpoints().unwrap();
    }
    let m = marker();
    let m = raw.enable_mark(&m).unwrap();
    let platform_key = crate::support::switched_issuer().1;
    raw.chain_set_signer(&TenantId::platform(), Some(platform_key.detached_signer()))
        .unwrap();
    let mut none = |_: EnablePoint| -> Result<(), AuditError> { Ok(()) };
    complete_enable(raw, &platform_key.key_id(), t0(), true, &mut none).unwrap();
    for i in 4..8 {
        raw.append(record(i)).unwrap();
        raw.settle_checkpoints().unwrap();
    }
    // E is at seq 5; prune through 6.
    let e = raw
        .entry_by_record_id(&m.default_record_id.to_string())
        .unwrap()
        .unwrap();
    assert_eq!(e.seq, 5, "{name}");
    let expect = PruneExpect {
        from: Some(1),
        through_hash: Some(raw.entry_at(6).unwrap().unwrap().entry_hash),
    };
    raw.prune_through_expecting(6, Some(DIGEST.into()), &expect, &limits(), &prune_record)
        .unwrap();
    loop {
        let step = raw.prune_step(100).unwrap();
        if step.through_seq.is_none() || step.done {
            break;
        }
    }
    assert!(raw
        .entry_by_record_id(&m.default_record_id.to_string())
        .unwrap()
        .is_none());
    let facts = raw.tenancy_facts().unwrap();
    assert_eq!(facts.default_record, None, "{name}");
    assert_eq!(facts.default_anchor, Some(6), "{name}");
    assert!(facts.default_pruned_after_head, "{name}");
    let TenancyState::Enabled(_) = raw.tenancy_state().unwrap() else {
        panic!("{name}: not enabled after the prune");
    };
    // And the step, run again, writes nothing.
    let out = complete_enable(raw, &platform_key.key_id(), now(), false, &mut none).unwrap();
    assert!(!out.wrote_platform && !out.wrote_default, "{name}");
}

/// The platform chain's first record as anyone who can append to the platform chain could
/// write it before the server does: the marker's ids and digest, the head `head` names.
fn planted(raw: &dyn attenuo_audit::AuditStore, m: &TenancyMarker, kid: &str, head: (u64, String)) {
    use attenuo_core::{TenancyInfo, TenancyStep};
    let digest = attenuo_audit::enable::marker_digest(&m.to_text());
    let info = TenancyInfo {
        step: TenancyStep::PlatformStart,
        platform_genesis: attenuo_audit::chain::genesis_v2(attenuo_core::tenant::PLATFORM),
        platform_kid: kid.to_owned(),
        default_head_seq: Some(head.0),
        default_head_hash: Some(head.1),
        platform_first_hash: None,
        marker: digest,
    };
    let record = attenuo_audit::enable::enable_record(m, m.platform_record_id, info, t0());
    raw.chain_append(&TenantId::platform(), record, ChainOptions::default())
        .unwrap();
}

/// A first record of the platform chain that names a head the default chain does not hold
/// is refused by every read of the state, and the step writes nothing.
pub fn a_first_record_naming_another_head_is_refused(f: &dyn Factory) {
    let name = f.name();
    let (_, _, db) = signed(f, 2);
    let raw = db.raw_audit();
    for i in 0..3 {
        raw.append(record(i)).unwrap();
    }
    let m = marker();
    let m = raw.enable_mark(&m).unwrap();
    let mut forged = raw.entry_at(3).unwrap().unwrap().entry_hash;
    forged.replace_range(0..2, if forged.starts_with("00") { "11" } else { "00" });
    planted(raw, &m, "planted-kid", (3, forged));
    let mismatch = attenuo_audit::enable::TENANCY_RECORDS_MISMATCH;
    assert_eq!(code(raw.tenancy_state()), mismatch, "{name}");
    let mut none = |_: EnablePoint| -> Result<(), AuditError> { Ok(()) };
    assert_eq!(
        code(complete_enable(raw, "any-kid", t0(), false, &mut none)),
        mismatch,
        "{name}"
    );
    assert_eq!(raw.head().unwrap().map(|h| h.seq), Some(3), "{name}");
}

/// A first record the step did not write may name a head older than the default chain's head
/// now, since rows can land between the two records: the step takes it, and writes the default
/// chain's record after it. A first record in the server's form, with a key the server holds,
/// is all the store can tell.
pub fn a_first_record_found_may_name_an_older_head(f: &dyn Factory) {
    let name = f.name();
    let (_, _, db) = signed(f, 2);
    let raw = db.raw_audit();
    raw.append(record(0)).unwrap();
    let m = marker();
    let m = raw.enable_mark(&m).unwrap();
    assert_eq!(m.default_head, 1, "{name}");
    for i in 1..3 {
        raw.append(record(i)).unwrap();
    }
    // It names the platform key, so the key check passes.
    let platform_key = crate::support::switched_issuer().1;
    raw.chain_set_signer(&TenantId::platform(), Some(platform_key.detached_signer()))
        .unwrap();
    let older = raw.entry_at(2).unwrap().unwrap().entry_hash;
    planted(raw, &m, &platform_key.key_id(), (2, older));
    let TenancyState::Pending(p) = raw.tenancy_state().unwrap() else {
        panic!("{name}: not pending");
    };
    assert!(p.platform_done && !p.default_done, "{name}");
    let mut none = |_: EnablePoint| -> Result<(), AuditError> { Ok(()) };
    let out = complete_enable(raw, &platform_key.key_id(), t0(), false, &mut none).unwrap();
    assert!(!out.wrote_platform && out.wrote_default, "{name}");
    assert!(
        matches!(raw.tenancy_state().unwrap(), TenancyState::Enabled(_)),
        "{name}"
    );
    assert_eq!(raw.head().unwrap().map(|h| h.seq), Some(4), "{name}");
}

/// A run stopped after the platform chain's first record, then a row of the default chain
/// (a pending record drained, say), then the next run: the step finishes, and the default
/// chain's record comes after that row. The store is never left pending for good.
pub fn a_default_row_between_the_records_is_kept(f: &dyn Factory) {
    let name = f.name();
    let (_, _, db) = signed(f, 2);
    let raw = db.raw_audit();
    for i in 0..3 {
        raw.append(record(i)).unwrap();
        raw.settle_checkpoints().unwrap();
    }
    let m = marker();
    let m = raw.enable_mark(&m).unwrap();
    let platform_key = crate::support::switched_issuer().1;
    let kid = platform_key.key_id();
    raw.chain_set_signer(&TenantId::platform(), Some(platform_key.detached_signer()))
        .unwrap();
    let mut stop = |p: EnablePoint| -> Result<(), AuditError> {
        if p == EnablePoint::AfterPlatform {
            Err(AuditError::Storage("stopped".into()))
        } else {
            Ok(())
        }
    };
    assert!(complete_enable(raw, &kid, t0(), false, &mut stop).is_err());
    raw.append(record(3)).unwrap();
    let TenancyState::Pending(p) = raw.tenancy_state().unwrap() else {
        panic!("{name}: not pending");
    };
    assert!(p.platform_done && !p.default_done, "{name}");
    let mut none = |_: EnablePoint| -> Result<(), AuditError> { Ok(()) };
    let out = complete_enable(raw, &kid, t0(), false, &mut none).unwrap();
    assert!(!out.wrote_platform && out.wrote_default, "{name}");
    let TenancyState::Enabled(p) = raw.tenancy_state().unwrap() else {
        panic!("{name}: not enabled");
    };
    let head = p
        .platform_record
        .as_ref()
        .unwrap()
        .record
        .tenancy
        .as_ref()
        .unwrap();
    assert_eq!(head.default_head_seq, Some(3), "{name}");
    let e = raw
        .entry_by_record_id(&m.default_record_id.to_string())
        .unwrap()
        .unwrap();
    assert_eq!(e.seq, 5, "{name}");
    assert!(raw.verify_chain().unwrap().ok, "{name}");
}

/// Records the marker names that differ from the server's own in any member but their time
/// are refused: a first record bound to a proof key or to a session, a default chain's record
/// with a delegation depth, or bound to a proof key. A pair in the server's form is taken, whatever head
/// of the default chain it names, as long as the default chain holds it.
pub fn records_not_in_the_servers_form_are_refused(f: &dyn Factory) {
    use attenuo_core::{TenancyInfo, TenancyStep};
    let name = f.name();
    let mismatch = attenuo_audit::enable::TENANCY_RECORDS_MISMATCH;
    let platform_key = crate::support::switched_issuer().1;
    let kid = platform_key.key_id();
    let genesis = attenuo_audit::chain::genesis_v2(attenuo_core::tenant::PLATFORM);
    // `change` alters the first record (`true`) or the default chain's (`false`).
    let run = |first: bool, change: &dyn Fn(&mut attenuo_core::DecisionRecord)| {
        let (_, _, db) = signed(f, 2);
        let raw = db.raw_audit();
        raw.append(record(0)).unwrap();
        let m = marker();
        let m = raw.enable_mark(&m).unwrap();
        for i in 1..3 {
            raw.append(record(i)).unwrap();
        }
        let digest = attenuo_audit::enable::marker_digest(&m.to_text());
        let older = raw.entry_at(1).unwrap().unwrap().entry_hash;
        let p1_info = TenancyInfo {
            step: TenancyStep::PlatformStart,
            platform_genesis: genesis.clone(),
            platform_kid: kid.clone(),
            default_head_seq: Some(1),
            default_head_hash: Some(older),
            platform_first_hash: None,
            marker: digest.clone(),
        };
        let mut p1 = attenuo_audit::enable::enable_record(&m, m.platform_record_id, p1_info, t0());
        if first {
            change(&mut p1);
        }
        raw.chain_append(&TenantId::platform(), p1, ChainOptions::default())
            .unwrap();
        let p1_hash = raw
            .chain_head(&TenantId::platform())
            .unwrap()
            .unwrap()
            .entry_hash;
        let e_info = TenancyInfo {
            step: TenancyStep::DefaultMark,
            platform_genesis: genesis.clone(),
            platform_kid: kid.clone(),
            default_head_seq: None,
            default_head_hash: None,
            platform_first_hash: Some(p1_hash),
            marker: digest,
        };
        let mut e = attenuo_audit::enable::enable_record(&m, m.default_record_id, e_info, now());
        if !first {
            change(&mut e);
        }
        raw.append(e).unwrap();
        raw.tenancy_state()
    };
    let bound = |r: &mut attenuo_core::DecisionRecord| {
        r.dpop_bound = true;
    };
    let deeper = |r: &mut attenuo_core::DecisionRecord| {
        r.chain_depth = 2;
    };
    let with_session = |r: &mut attenuo_core::DecisionRecord| {
        r.session_id = Some("session-1".into());
    };
    for (first, change) in [
        (true, &bound as &dyn Fn(&mut attenuo_core::DecisionRecord)),
        (true, &with_session),
        (false, &deeper),
        (false, &bound),
    ] {
        assert_eq!(code(run(first, change)), mismatch, "{name}: first {first}");
    }
    // The same pair, unchanged, is taken: it is in the server's form and names a head the
    // default chain holds.
    let state = run(true, &|_| {}).unwrap();
    assert!(matches!(state, TenancyState::Enabled(_)), "{name}");
}

/// The head the first record names is judged as the store finds it: a seq past any row is
/// refused, and a seq at or below the default chain's newest anchor is past checking (a
/// checkpoint covered that row before the prune), whatever hash it names.
pub fn a_head_past_the_chain_or_pruned_is_judged_as_found(f: &dyn Factory) {
    let name = f.name();
    let mismatch = attenuo_audit::enable::TENANCY_RECORDS_MISMATCH;
    let platform_key = crate::support::switched_issuer().1;
    let kid = platform_key.key_id();
    // A seq too large for a row's.
    let (_, _, db) = signed(f, 2);
    let raw = db.raw_audit();
    for i in 0..3 {
        raw.append(record(i)).unwrap();
    }
    let m = marker();
    let m = raw.enable_mark(&m).unwrap();
    let hash = raw.entry_at(3).unwrap().unwrap().entry_hash;
    planted(raw, &m, &kid, (u64::MAX, hash));
    assert_eq!(code(raw.tenancy_state()), mismatch, "{name}");
    // A seq pruned after the record was written, with a hash that was never the row's:
    // past checking. One past the anchor is checked: there the row is kept.
    let pruned_under = |seq: u64| {
        let (_, _, db) = signed(f, 2);
        let raw = db.raw_audit();
        raw.append(record(0)).unwrap();
        raw.settle_checkpoints().unwrap();
        let m = marker();
        let m = raw.enable_mark(&m).unwrap();
        for i in 1..4 {
            raw.append(record(i)).unwrap();
            raw.settle_checkpoints().unwrap();
        }
        let mut other = raw.entry_at(4).unwrap().unwrap().entry_hash;
        other.replace_range(0..2, if other.starts_with("00") { "11" } else { "00" });
        planted(raw, &m, &kid, (seq, other));
        let expect = PruneExpect {
            from: Some(1),
            through_hash: Some(raw.entry_at(2).unwrap().unwrap().entry_hash),
        };
        raw.prune_through_expecting(2, Some(DIGEST.into()), &expect, &limits(), &prune_record)
            .unwrap();
        while !raw.prune_step(100).unwrap().done {}
        raw.tenancy_state()
    };
    let TenancyState::Pending(p) = pruned_under(2).unwrap() else {
        panic!("{name}: not pending");
    };
    assert!(p.platform_done, "{name}");
    assert_eq!(code(pruned_under(3)), mismatch, "{name}");
}

/// A first record planted on a store whose default chain was pruned before the mark, naming a
/// head below the anchor, is refused: the record is written after the mark, so it names no
/// head older than the one the store held then. It is never read as enabled with the default
/// chain's record taken for pruned; and a first record naming the head the store holds now,
/// with no default chain's record, leaves the store pending, so the step writes that record.
pub fn a_first_record_planted_on_a_store_pruned_before_the_mark_is_refused(f: &dyn Factory) {
    let name = f.name();
    let mismatch = attenuo_audit::enable::TENANCY_RECORDS_MISMATCH;
    let platform_key = crate::support::switched_issuer().1;
    let kid = platform_key.key_id();
    let pruned_then_marked = || {
        let (_, _, db) = signed(f, 2);
        for i in 0..4 {
            db.raw_audit().append(record(i)).unwrap();
            db.raw_audit().settle_checkpoints().unwrap();
        }
        let raw = db.raw_audit();
        let expect = PruneExpect {
            from: Some(1),
            through_hash: Some(raw.entry_at(2).unwrap().unwrap().entry_hash),
        };
        raw.prune_through_expecting(2, Some(DIGEST.into()), &expect, &limits(), &prune_record)
            .unwrap();
        while !raw.prune_step(100).unwrap().done {}
        let m = raw.enable_mark(&marker()).unwrap();
        (db, m)
    };
    // Named head 1, pruned under the anchor at 2: refused.
    let (db, m) = pruned_then_marked();
    let raw = db.raw_audit();
    assert!(m.default_head > 2, "{name}: {}", m.default_head);
    let facts = raw.tenancy_facts().unwrap();
    assert_eq!(facts.default_anchor, Some(2), "{name}");
    planted(raw, &m, &kid, (1, "ab".repeat(32)));
    let facts = raw.tenancy_facts().unwrap();
    assert!(facts.default_pruned_after_head, "{name}");
    assert_eq!(code(raw.tenancy_state()), mismatch, "{name}");
    // Named the head the store held at the mark: pending, and the step writes E.
    let (db, m) = pruned_then_marked();
    let raw = db.raw_audit();
    let head = raw.head().unwrap().unwrap();
    assert_eq!(head.seq, m.default_head, "{name}");
    raw.chain_set_signer(&TenantId::platform(), Some(platform_key.detached_signer()))
        .unwrap();
    planted(raw, &m, &kid, (head.seq, head.entry_hash));
    let TenancyState::Pending(p) = raw.tenancy_state().unwrap() else {
        panic!("{name}: not pending");
    };
    assert!(p.platform_done && !p.default_done, "{name}");
    let mut none = |_: EnablePoint| -> Result<(), AuditError> { Ok(()) };
    let out = complete_enable(raw, &kid, t0(), false, &mut none).unwrap();
    assert!(!out.wrote_platform && out.wrote_default, "{name}");
    assert!(
        matches!(raw.tenancy_state().unwrap(), TenancyState::Enabled(_)),
        "{name}"
    );
}

/// The platform chain is never pruned: its first record binds the platform key, and a start
/// refuses every platform key once that record is gone. The prune is refused with nothing
/// changed, and the store stays enabled under the key the first record names.
pub fn the_platform_chain_is_not_pruned(f: &dyn Factory) {
    let name = f.name();
    let (_, _, db) = signed(f, 2);
    let raw = db.raw_audit();
    for i in 0..3 {
        raw.append(record(i)).unwrap();
        raw.settle_checkpoints().unwrap();
    }
    raw.enable_mark(&marker()).unwrap();
    let platform = TenantId::platform();
    let platform_key = crate::support::switched_issuer().1;
    raw.chain_set_signer(&platform, Some(platform_key.detached_signer()))
        .unwrap();
    let mut none = |_: EnablePoint| -> Result<(), AuditError> { Ok(()) };
    complete_enable(raw, &platform_key.key_id(), t0(), true, &mut none).unwrap();
    raw.chain_settle_checkpoints(&platform).unwrap();
    for i in 10..13 {
        raw.chain_append(&platform, record(i), ChainOptions::default())
            .unwrap();
        raw.chain_settle_checkpoints(&platform).unwrap();
    }
    let retention = raw.chain_retention(&platform).unwrap();
    let refused = retention
        .prune_through_expecting(2, None, &Default::default(), &limits(), &prune_record)
        .unwrap_err();
    assert!(
        matches!(&refused, AuditError::ChainNotServed(why) if why.contains("platform chain is not pruned")),
        "{name}: {refused:?}"
    );
    let facts = raw.tenancy_facts().unwrap();
    assert_eq!(facts.platform_anchor, None, "{name}");
    assert!(facts.platform_first.is_some(), "{name}");
    let TenancyState::Enabled(p) = raw.tenancy_state().unwrap() else {
        panic!("{name}: not enabled");
    };
    assert_eq!(
        p.platform_kid(),
        Some(platform_key.key_id().as_str()),
        "{name}"
    );
}
