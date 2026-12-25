//! The Postgres store writes the records of an encrypted tenant sealed (ADR-0040 sections 2
//! and 3): the checks every store passes (`common/sealed.rs`), and what only this store has: a
//! change unit's records, the cluster's, and the pending records, which are sealed when they
//! are written and reach the chain as they are.

use std::sync::Arc;
use std::time::Duration as StdDuration;

use attenuo_audit::record_seal::testing::unavailable;
use attenuo_audit::seal::SEALED_VALUE_V1;
use attenuo_audit::value_seal::testing::{unavailable as value_unavailable, TestSealing};
use attenuo_audit::{
    canonical_record_json, ordinary_tail_limit, slack_tail_limit, ApprovalState, ApprovalStoreIn,
    AuditChainsIn, AuditError, AuditSink, KeyRowsIn, LeaseRegistryIn, PendingRecordsIn,
    PostgresAudit, PostgresLeaseStore, RecordedChangesIn, SealingFault,
};
use attenuo_core::{LeaseId, TenantId};
use time::Duration;

use crate::audit::{log, signed, sql};
use crate::cluster::Bare;
use crate::common::sealed::{
    a_failed_commit_of_a_sealed_record_is_told_apart,
    a_record_that_cannot_be_sealed_is_not_written,
    a_slow_key_service_holds_no_place_of_other_tenants, acme, an_entry_gives_its_record,
    an_outage_is_recorded_in_the_clear, chains_link_under_load,
    denials_and_revocations_are_recorded_without_keys, encrypted,
    records_are_sealed_after_their_keys, revocation, sealing_of, stamped,
    the_key_records_of_a_chain_are_read_back, Sealed, PLAIN, SLACK,
};
use crate::common::searching::{
    a_sealed_chain_is_searched_as_a_clear_one, a_search_without_its_keys_fails,
    the_newest_admin_records_of_sealed_chains_are_found,
};
use crate::common::{record, t0};
use crate::logs::logged;
use crate::recorded::{approval, approver};
use crate::tenant_chain::ready;
use crate::Schema;

/// Raise the schema's `min_reader_version` to 3, as turning encryption on does.
pub(crate) fn raise_gate(schema: &Schema) {
    sql(
        schema,
        "UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'",
    )
    .unwrap();
    attenuo_audit::read_as_sealed_build_for_tests(&schema.config.schema);
}

/// `log` over `schema`, its default chain and tenant `acme` encrypted.
fn sealed(schema: &Schema, log: PostgresAudit) -> Sealed<PostgresAudit> {
    let log = Arc::new(log);
    let sealing = sealing_of(&log, &schema.admin as &dyn KeyRowsIn);
    log.set_record_sealing(sealing.clone()).unwrap();
    Sealed { log, sealing }
}

fn check(test: &str, f: impl FnOnce(&Schema, &Sealed<PostgresAudit>)) {
    let Some(schema) = ready(test) else {
        return;
    };
    raise_gate(&schema);
    f(&schema, &sealed(&schema, log(&schema)));
}

#[test]
fn records_of_an_encrypted_tenant_are_sealed_after_its_key_records() {
    check(
        "records_of_an_encrypted_tenant_are_sealed_after_its_key_records",
        |_, s| records_are_sealed_after_their_keys(s),
    );
}

#[test]
fn denials_and_revocations_are_written_while_the_keys_cannot_be_used() {
    check(
        "denials_and_revocations_are_written_while_the_keys_cannot_be_used",
        |_, s| denials_and_revocations_are_recorded_without_keys(s),
    );
}

#[test]
fn nothing_is_written_for_a_record_that_cannot_be_sealed() {
    check(
        "nothing_is_written_for_a_record_that_cannot_be_sealed",
        |_, s| a_record_that_cannot_be_sealed_is_not_written(s),
    );
}

#[test]
fn a_slow_key_service_leaves_the_others_their_places() {
    check(
        "a_slow_key_service_leaves_the_others_their_places",
        |_, s| a_slow_key_service_holds_no_place_of_other_tenants(s),
    );
}

#[test]
fn each_chain_links_under_load() {
    check("each_chain_links_under_load", |_, s| {
        chains_link_under_load(s)
    });
}

#[test]
fn a_sealed_log_is_searched_as_a_clear_one() {
    let Some(schema) = ready("a_sealed_log_is_searched_as_a_clear_one") else {
        return;
    };
    raise_gate(&schema);
    let rows = &schema.admin as &dyn KeyRowsIn;
    a_sealed_chain_is_searched_as_a_clear_one(Arc::new(log(&schema)), rows, |log, sealing| {
        log.set_record_sealing(sealing).unwrap();
    });
}

#[test]
fn a_search_fails_without_its_keys() {
    check("a_search_fails_without_its_keys", |_, s| {
        a_search_without_its_keys_fails(s)
    });
}

#[test]
fn an_outage_is_recorded_while_the_keys_are_out() {
    check("an_outage_is_recorded_while_the_keys_are_out", |_, s| {
        an_outage_is_recorded_in_the_clear(s)
    });
}

#[test]
fn newest_admin_records_of_sealed_chains() {
    let Some(schema) = ready("newest_admin_records_of_sealed_chains") else {
        return;
    };
    raise_gate(&schema);
    let rows = &schema.admin as &dyn KeyRowsIn;
    let log = Arc::new(log(&schema));
    the_newest_admin_records_of_sealed_chains_are_found(log, rows, |log, sealing| {
        log.set_record_sealing(sealing).unwrap();
    });
}

#[test]
fn a_sealed_entry_gives_its_record() {
    // With one connection, which must be free while the entry is opened.
    let Some(schema) = ready("a_sealed_entry_gives_its_record") else {
        return;
    };
    raise_gate(&schema);
    an_entry_gives_its_record(&sealed(&schema, one_connection(&schema)));
}

#[test]
fn key_records_are_read_back() {
    check("key_records_are_read_back", |_, s| {
        the_key_records_of_a_chain_are_read_back(s)
    });
}

#[test]
fn a_failed_commit_is_told_apart() {
    use attenuo_audit::postgres::CommitFault;
    check("a_failed_commit_is_told_apart", |_, s| {
        let fail = |t: &TenantId, fault| match t.is_default() {
            true => s.log.fail_next_commit(fault, true),
            false => s.log.fail_next_tenant_commit(fault),
        };
        a_failed_commit_of_a_sealed_record_is_told_apart(
            s,
            |t| fail(t, CommitFault::ServerRefused),
            |t| fail(t, CommitFault::ErrorAfterCommit),
        );
    });
}

/// The records of the keys are appended while the record that needs them waits: that takes no
/// connection and no place of the tenant's share beside the ones the append has.
#[test]
fn one_connection_and_a_share_of_one_are_enough() {
    let Some(schema) = ready("one_connection_and_a_share_of_one_are_enough") else {
        return;
    };
    raise_gate(&schema);
    let log = one_connection(&schema);
    log.chain_shares().set(&acme(), 1);
    let s = sealed(&schema, log);
    for t in encrypted() {
        s.append(&t, record(0), PLAIN).unwrap();
        s.append(&t, revocation(1), SLACK).unwrap();
        assert_eq!(s.entries(&t).len(), 4, "{t}");
        s.verifies(&t);
    }
}

/// A log over `schema` with one connection for all it does.
fn one_connection(schema: &Schema) -> PostgresAudit {
    let mut config = schema.config.clone();
    config.pool_size = 1;
    PostgresAudit::open(&config, &schema.fence)
        .unwrap()
        .with_drain_interval(StdDuration::from_secs(3600))
}

fn is_unavailable(e: &AuditError) -> bool {
    matches!(
        e,
        AuditError::Sealing {
            kind: SealingFault::Unavailable,
            ..
        }
    )
}

fn lease(schema: &Schema, t: &TenantId, name: &str) -> LeaseId {
    let id = LeaseId::new(format!("{t}-{name}"));
    schema
        .admin
        .register(t, &id, None, t0() + Duration::hours(1))
        .unwrap();
    id
}

fn is_active(schema: &Schema, t: &TenantId, id: &LeaseId) -> bool {
    schema.admin.is_active(t, id, t0()).unwrap()
}

/// A change unit's records are sealed as any others, the records of the tenant's keys before
/// them. A unit begins without the keys: a lease revocation is then recorded with its header
/// only, in the unit's own transaction, while a change whose record needs its content is not
/// written, and neither is that record. So it is when the keys are dropped while a unit runs.
#[test]
fn a_change_units_records_are_sealed() {
    check("a_change_units_records_are_sealed", |schema, s| {
        for t in encrypted() {
            let (kept, revoked) = (lease(schema, &t, "kept"), lease(schema, &t, "revoked"));
            let sealer = s.sealing.sealer(&t);

            sealer.fail_prepare(unavailable());
            let unit = s.log.begin_change(&t);
            unit.revoke(&kept, "test", t0()).unwrap();
            let e = unit.chain(vec![record(0)], PLAIN).unwrap_err();
            assert!(is_unavailable(&e), "{e}");
            assert!(!unit.commit().unwrap_err().applied);
            assert!(is_active(schema, &t, &kept));
            assert!(s.entries(&t).is_empty(), "{t}");
            let unit = s.log.begin_change(&t);
            unit.revoke(&kept, "test", t0()).unwrap();
            sealer.fail_seal(unavailable());
            let e = unit.chain(vec![record(0)], PLAIN).unwrap_err();
            assert!(is_unavailable(&e), "{e}");
            assert!(!unit.commit().unwrap_err().applied);
            assert!(is_active(schema, &t, &kept));

            let unit = s.log.begin_change(&t);
            unit.revoke(&revoked, "test", t0()).unwrap();
            let records = [record(1), revocation(2)];
            let entries = unit.chain(records.to_vec(), PLAIN).unwrap();
            unit.commit().unwrap();
            assert!(!is_active(schema, &t, &revoked));
            assert_eq!(s.entries(&t)[2..], entries[..], "{t}");
            let want = records.map(|r| stamped(&t, r));
            assert_eq!(s.opened(&t, 2), want, "{t}");

            let unkeyed = lease(schema, &t, "unkeyed");
            sealer.fail_prepare(unavailable());
            let unit = s.log.begin_change(&t);
            unit.revoke(&unkeyed, "test", t0()).unwrap();
            let e = unit.chain(vec![revocation(3)], SLACK).unwrap().remove(0);
            unit.commit().unwrap();
            assert!(!is_active(schema, &t, &unkeyed), "{t}");
            assert!(e.is_header_only(), "{t}");
            assert_eq!(e.record.leases, revocation(3).leases, "{t}");
            assert_eq!(s.entries(&t).last(), Some(&e), "{t}");
            s.verifies(&t);
        }
    });
}

/// Whatever the keys fail with, a change unit begins and writes. When that is no outage and no
/// refusal by the key service, not even a lease revocation has a record: the unit and the write
/// with a pending record give the error back and undo the revocation, and the caller then makes
/// it with no record.
#[test]
fn a_unit_writes_whatever_its_keys_fail_with() {
    let test = "a_unit_writes_whatever_its_keys_fail_with";
    check(test, |schema, s| {
        let faults: [fn() -> AuditError; 3] = [
            || AuditError::Sealing {
                kind: SealingFault::Refused,
                detail: "another key came back".into(),
            },
            || AuditError::Storage("no connection".into()),
            || AuditError::Overloaded("the chain is busy"),
        ];
        for t in encrypted() {
            let sealer = s.sealing.sealer(&t);
            for (n, fault) in faults.iter().enumerate() {
                let id = lease(schema, &t, &format!("l{n}"));
                let is_the_fault = |e: AuditError| assert_eq!(e.to_string(), fault().to_string());

                sealer.fail_prepare(fault());
                let unit = s.log.begin_change(&t);
                assert_eq!(unit.revoke(&id, "test", t0()).unwrap(), 1, "{t}");
                is_the_fault(unit.chain(vec![revocation(1)], SLACK).unwrap_err());
                assert!(!unit.commit().unwrap_err().applied, "{t}");

                sealer.fail_prepare(fault());
                let again = s
                    .log
                    .revoke_recorded(&t, &id, "test", t0(), &|_| revocation(1));
                is_the_fault(again.unwrap_err());
                assert!(is_active(schema, &t, &id), "{t}: nothing of it stands");
                assert_eq!(schema.admin.revoke(&t, &id, "test", t0()).unwrap(), 1);

                // An append with no unit fails with it too, that of a denial and of a revocation.
                assert_eq!(record(3).decision, attenuo_core::Decision::Deny);
                for r in [revocation(1), record(3)] {
                    sealer.fail_prepare(fault());
                    is_the_fault(s.append(&t, r, SLACK).unwrap_err());
                }
            }
            assert_eq!(pending(schema, &t), 0, "{t}");
            assert!(s.entries(&t).is_empty(), "{t}");
        }
    });
}

/// How many records of `t` are pending.
fn pending(schema: &Schema, t: &TenantId) -> i64 {
    let count = format!("SELECT count(*) FROM audit_pending WHERE tenant = '{t}'");
    schema.admin.with_raw_tx(|tx| tx.value_i64(&count)).unwrap()
}

/// With the tenant's values sealed as well, a change unit and a write with a pending record
/// seal both what they store and their records. The unit asks for the keys of each before its
/// transaction begins, so one connection and one place of the tenant's share are enough. A
/// revocation is made without either: the text of its reason is then missing, and its record
/// holds its header only.
#[test]
fn values_and_records_are_sealed_together() {
    let test = "values_and_records_are_sealed_together";
    let Some(schema) = ready(test) else {
        return;
    };
    raise_gate(&schema);
    let mut config = schema.config.clone();
    config.pool_size = 1;
    let values = Arc::new(TestSealing::default());
    let log = PostgresAudit::open(&config, &schema.fence)
        .unwrap()
        .with_value_sealing(values.clone())
        .with_drain_interval(StdDuration::from_secs(3600));
    log.chain_shares().set(&acme(), 1);
    let s = sealed(&schema, log);
    let store = PostgresLeaseStore::open(&config, &schema.fence)
        .unwrap()
        .with_value_sealing(values.clone());
    let stored = |id: &LeaseId| {
        let of = format!("FROM leases WHERE id = '{}'", id.0);
        let is = |what: &str| {
            let query = format!("SELECT count(*) {of} AND revoke_reason {what}");
            schema.admin.with_raw_tx(|tx| tx.value_i64(&query)).unwrap() == 1
        };
        let sealed = is(&format!("LIKE '%{SEALED_VALUE_V1}%'"));
        assert!(sealed || is("IS NULL"), "a clear reason");
        sealed
    };
    for (n, t) in (1..).zip(encrypted()) {
        let [unit_made, pending_made, alone] =
            ["unit", "pending", "alone"].map(|n| lease(&schema, &t, n));

        let records = [revocation(1), revocation(2)];
        let unit = s.log.begin_change(&t);
        unit.revoke(&unit_made, "left", t0()).unwrap();
        unit.chain(vec![records[0].clone()], SLACK).unwrap();
        unit.commit().unwrap();
        assert!(stored(&unit_made), "{t}");

        let sealer = s.sealing.sealer(&t);
        let revoke = |id: &LeaseId| {
            s.log
                .revoke_recorded(&t, id, "left", t0(), &|_| records[1].clone())
        };
        // A key of the record is not taken for one of the reason: that one is not asked for
        // again, and the reason is not left out.
        let before = values.calls();
        let done = revoke(&pending_made).unwrap();
        assert_eq!(values.calls(), before + 1, "{t}");
        let wait = StdDuration::from_secs(10);
        let recorded = |id: &str| {
            let entry = s.log.wait_recorded(&t, id, wait).unwrap();
            entry.expect("drained")
        };
        assert!(recorded(&done.record_id).is_sealed());
        assert!(stored(&pending_made), "{t}");
        let want = records.clone().map(|r| stamped(&t, r));
        assert_eq!(s.opened(&t, 2), want, "{t}");
        let records_only = lease(&schema, &t, "records-only");
        sealer.fail_prepare(unavailable());
        let before = values.calls();
        let third = |_: u64| revocation(4);
        let done = s
            .log
            .revoke_recorded(&t, &records_only, "left", t0(), &third)
            .unwrap();
        assert_eq!(values.calls(), before + 1, "{t}");
        assert!(recorded(&done.record_id).is_header_only(), "{t}");
        assert!(stored(&records_only), "{t}: the reason has its key");

        // Nor is it for a key of a decided approval.
        let hop = lease(&schema, &t, "hop");
        let mut asked = approval(n);
        (asked.chain_id, asked.lease) = (hop.clone(), hop);
        let id = store.create_approval(&t, &asked).unwrap().0.id;
        let grant = || {
            s.log
                .grant_approval_recorded(&t, &id, &approver(), t0(), &|_| record(3))
        };
        sealer.fail_prepare(unavailable());
        assert!(is_unavailable(&grant().unwrap_err()));
        let done = grant().unwrap();
        assert_eq!(done.value.state, ApprovalState::Granted, "{t}");
        assert!(recorded(&done.record_id).is_sealed());

        // The key service is out of reach for the records and for the values.
        values.on_call(|_, _| Err(value_unavailable("no answer")));
        sealer.fail_prepare(unavailable());
        const LEFT_OUT: &str = "they are revoked without it";
        let [by_unit, by_pending] = ["by-unit", "by-pending"].map(|n| lease(&schema, &t, n));
        let ((), log) = logged(|| {
            let unit = s.log.begin_change(&t);
            unit.revoke(&by_unit, "left", t0()).unwrap();
            let e = unit.chain(vec![revocation(5)], SLACK).unwrap().remove(0);
            assert!(e.is_header_only(), "{t}");
            unit.commit().unwrap();
        });
        assert!(log.contains(LEFT_OUT), "{t}: {log}");
        sealer.fail_prepare(unavailable());
        let sixth = |_: u64| revocation(6);
        let done = s
            .log
            .revoke_recorded(&t, &by_pending, "left", t0(), &sixth)
            .unwrap();
        assert!(recorded(&done.record_id).is_header_only(), "{t}");
        let (revoked, log) = logged(|| store.revoke(&t, &alone, "left", t0()));
        assert_eq!(revoked.unwrap(), 1);
        assert!(log.contains(LEFT_OUT), "{t}: {log}");
        for id in [&by_unit, &by_pending, &alone] {
            assert!(!is_active(&schema, &t, id), "{t}");
            assert!(!stored(id), "{t}: the reason is left out");
        }
        assert_eq!(s.entries(&t).len(), 8, "{t}");
        values.no_hook();
        s.verifies(&t);
    }
}

/// A pending record is sealed when it is written, and its row leaves for the entry that holds
/// the same text. The record of a revocation holds its header only when the keys cannot be had,
/// or are dropped each time they are got ready; keys dropped once are got ready again. Of an
/// approval, whose record needs its content, neither the grant nor the record is stored then.
#[test]
fn a_pending_record_is_sealed_when_it_is_written() {
    check(
        "a_pending_record_is_sealed_when_it_is_written",
        |schema, s| {
            for t in encrypted() {
                let id = lease(schema, &t, "l1");
                let sealer = s.sealing.sealer(&t);
                let r = revocation(1);
                let revoke = || s.log.revoke_recorded(&t, &id, "test", t0(), &|_| r.clone());
                let hop = lease(schema, &t, "hop");
                let mut asked = approval(if t.is_default() { 1 } else { 2 });
                (asked.chain_id, asked.lease) = (hop.clone(), hop);
                let asked = schema.admin.create_approval(&t, &asked).unwrap().0;
                let grant = || {
                    let of = |_: &_| record(10);
                    s.log
                        .grant_approval_recorded(&t, &asked.id, &approver(), t0(), &of)
                };
                sealer.fail_prepare(unavailable());
                assert!(is_unavailable(&grant().unwrap_err()));
                sealer.fail_seal(unavailable());
                sealer.fail_seal(unavailable());
                assert!(is_unavailable(&grant().unwrap_err()));
                let now = schema.admin.approval(&t, &asked.id).unwrap().unwrap();
                assert_eq!(
                    now.state,
                    ApprovalState::Pending,
                    "{t}: nothing was applied"
                );
                assert_eq!(pending(schema, &t), 0);

                sealer.fail_seal(unavailable());
                let done = revoke().unwrap();
                assert!(!is_active(schema, &t, &id));
                // The table lets a row go only for the entry that holds the same text, so a
                // sealed entry and no row left say that the row was sealed as well.
                let e = s
                    .log
                    .wait_recorded(&t, &done.record_id, StdDuration::from_secs(10))
                    .unwrap()
                    .expect("drained");
                assert!(e.is_sealed());
                assert_eq!(pending(schema, &t), 0);
                assert_eq!(s.opened(&t, 2), [stamped(&t, r.clone())]);

                for (n, dropped) in [(4, false), (5, true)] {
                    let id = lease(schema, &t, &format!("l{n}"));
                    if dropped {
                        sealer.fail_seal(unavailable());
                        sealer.fail_seal(unavailable());
                    } else {
                        sealer.fail_prepare(unavailable());
                    }
                    let done = s
                        .log
                        .revoke_recorded(&t, &id, "test", t0(), &|_| revocation(n))
                        .unwrap();
                    assert!(!is_active(schema, &t, &id), "{t}");
                    let e = s
                        .log
                        .wait_recorded(&t, &done.record_id, StdDuration::from_secs(10))
                        .unwrap()
                        .expect("drained");
                    assert!(e.is_header_only(), "{t}, dropped: {dropped}");
                }
                s.verifies(&t);
            }
        },
    );
}

/// At the bound of unsigned entries a revocation still gets in, sealed: its pending row says
/// that it may use the slack, and its header that it is a revocation. A sealed row of another
/// kind of record does not, whatever its row says, and neither does an ordinary append. The
/// records of the keys may, or no revocation could follow them.
#[test]
fn a_sealed_revocation_uses_the_slack_and_no_other_record_does() {
    const EVERY: u64 = 5;
    let test = "a_sealed_revocation_uses_the_slack_and_no_other_record_does";
    let Some(schema) = ready(test) else {
        return;
    };
    raise_gate(&schema);
    let (switch, issuer) = crate::audit::switched_issuer();
    let clear = signed(&schema, &issuer, EVERY);
    switch.set_down(true);
    let bound = usize::try_from(ordinary_tail_limit(EVERY)).unwrap() - 1;
    for i in 0..bound {
        clear.append(record(i)).unwrap();
        clear.chain_append(&acme(), record(i), PLAIN).unwrap();
    }
    let s = sealed(&schema, clear);
    for t in encrypted() {
        let live = lease(&schema, &t, "live");
        assert!(s.append(&t, record(80), PLAIN).is_err());
        assert_eq!(s.entries(&t).len(), bound + 2, "the key records went in");
        // A decision whose row says that it may use the slack, by a hand that wrote it.
        let asks = s
            .log
            .revoke_recorded(&t, &live, "test", t0(), &|_| record(81))
            .unwrap();
        let rows = format!("SELECT count(*) FROM audit_pending WHERE slack AND tenant = '{t}'");
        let asking = schema.admin.with_raw_tx(|tx| tx.value_i64(&rows)).unwrap();
        assert_eq!(asking, 0, "{t}: decided on the record before it was sealed");
        sql(
            &schema,
            &format!(
                "ALTER TABLE audit_pending DISABLE TRIGGER USER; \
                 UPDATE audit_pending SET slack = true WHERE tenant = '{t}'; \
                 ALTER TABLE audit_pending ENABLE TRIGGER USER"
            ),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let other = lease(&schema, &t, "other");
        let revoked = s
            .log
            .revoke_recorded(&t, &other, "test", t0(), &|_| revocation(82))
            .unwrap();
        let recorded = |id: &str, secs| {
            s.log
                .wait_recorded(&t, id, StdDuration::from_secs(secs))
                .unwrap()
        };
        assert!(recorded(&revoked.record_id, 10).is_some(), "{t}");
        assert!(recorded(&asks.record_id, 0).is_none(), "{t}");
        assert_eq!(s.entries(&t).len(), bound + 3);
        s.append(&t, revocation(83), SLACK).unwrap();
        assert!(s.entries(&t).len() < usize::try_from(slack_tail_limit(EVERY)).unwrap());
        s.verifies(&t);
    }
    switch.set_down(false);
}

/// A pending row in the clear, left from before the tenant was encrypted, never follows a
/// sealed entry: the chain takes no record until it is gone.
#[test]
fn a_clear_pending_row_stops_an_encrypted_chain() {
    let Some(schema) = ready("a_clear_pending_row_stops_an_encrypted_chain") else {
        return;
    };
    raise_gate(&schema);
    let s = sealed(&schema, log(&schema));
    // Planted, so that no drain is woken for it; the keys' own records are in already.
    for t in encrypted() {
        s.append(&t, record(0), PLAIN).unwrap();
        let r = stamped(&t, revocation(1));
        let json = canonical_record_json(&r).replace('\'', "''");
        sql(
            &schema,
            &format!(
                "INSERT INTO audit_pending (tenant, record_id, record_json, slack, created_at) \
                 VALUES ('{t}', '{}', '{json}', true, '2026-10-23T00:00:00Z')",
                r.id
            ),
        )
        .unwrap_or_else(|e| panic!("{e}"));
    }
    for t in encrypted() {
        let e = s.append(&t, record(2), PLAIN).unwrap_err();
        assert!(e.to_string().contains("is not sealed"), "{t}: {e}");
        let unit = s.log.begin_change(&t);
        let e = unit.chain(vec![record(3)], PLAIN).unwrap_err();
        assert!(e.to_string().contains("is not sealed"), "{t}: {e}");
        unit.abandon(e);
        assert_eq!(s.entries(&t).len(), 3);
        assert_eq!(pending(&schema, &t), 1);
    }
}

/// The records of a change of the cluster's rows go to the default chain, sealed when that is
/// encrypted; and of a unit of one tenant, to that tenant's.
#[test]
fn a_cluster_changes_records_are_sealed() {
    let Some(db) = Bare::new("a_cluster_changes_records_are_sealed") else {
        return;
    };
    db.sql("UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'")
        .unwrap();
    attenuo_audit::read_as_sealed_build_for_tests(&db.config.schema);
    let (lease, cluster) = crate::cluster_tables::led(&db, "a");
    let log = Arc::new(PostgresAudit::open(&db.config, &lease.fence()).unwrap());
    let sealing = sealing_of(&log, &db.store(&lease.fence()) as &dyn KeyRowsIn);
    log.set_record_sealing(sealing.clone()).unwrap();
    let cluster = cluster.with_records(log.clone());
    let s = Sealed { log, sealing };
    let r = record(1);
    let change = cluster.begin_change().unwrap();
    change.chain(vec![r.clone()], PLAIN).unwrap();
    change.commit().unwrap();
    let change = cluster.begin_change_in(&acme()).unwrap();
    change.chain(vec![r.clone()], PLAIN).unwrap();
    change.commit().unwrap();
    for t in encrypted() {
        assert_eq!(s.opened(&t, 2), [stamped(&t, r.clone())], "{t}");
        s.verifies(&t);
    }
}
