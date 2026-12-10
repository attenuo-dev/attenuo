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
use crate::factory::Factory;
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

/// The marker is written once and read back as written; a second one is refused with
/// nothing written.
pub fn the_marker_is_written_once(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let raw = db.raw_audit();
    raw.append(record(1)).unwrap();
    let m = marker();
    raw.enable_mark(&m).unwrap();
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
    raw.enable_mark(&m).unwrap();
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
    raw.enable_mark(&m).unwrap();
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
    let TenancyState::Enabled(_) = raw.tenancy_state().unwrap() else {
        panic!("{name}: not enabled after the prune");
    };
    // And the step, run again, writes nothing.
    let out = complete_enable(raw, &platform_key.key_id(), now(), false, &mut none).unwrap();
    assert!(!out.wrote_platform && !out.wrote_default, "{name}");
}
