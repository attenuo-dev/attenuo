//! The names tenants were served under (`AuditTenancy`'s name methods, `tenant_names`): a
//! name gets one `served` row, keeps it while its directory comes and goes, is retired only
//! from `served` (its export cursors marked inactive with it, another tenant's left alone),
//! and is served again only from `retired`, which the Postgres store refuses (the schema
//! owner's step there). The counts of a name are of its own rows only.

use attenuo_audit::{AuditError, ChainOptions, ExportSinkSpec, ExportStart, NameState, TenantName};
use attenuo_core::{Decision, DecisionRecord, LeaseId, RecordKind, TenantId};
use time::Duration;

use crate::cases::signed_log::{now, signed};
use crate::common::connections::{insert_sql, MARK};
use crate::common::{record, t0};
use crate::factory::{Cap, Factory};
use crate::support::{own_record, switched_issuer};

const PLAIN: ChainOptions = ChainOptions {
    slack: false,
    synced: false,
};

fn tenant(s: &str) -> TenantId {
    TenantId::parse(s).unwrap()
}

fn code<T: std::fmt::Debug>(r: Result<T, AuditError>) -> &'static str {
    match r {
        Err(AuditError::Tenancy { code, .. }) => code,
        other => panic!("expected a tenancy refusal, got {other:?}"),
    }
}

fn row<'a>(rows: &'a [TenantName], name: &str) -> &'a TenantName {
    rows.iter()
        .find(|r| r.tenant.as_str() == name)
        .unwrap_or_else(|| panic!("no row for {name}"))
}

/// A name is inserted once as served, a second serve keeps its row as it is (retired too),
/// a retire moves it only from served, and the reserved names have no row.
pub fn a_name_is_served_once_and_retired_only_from_served(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let log = &db.raw_log;
    let (a, b, c) = (tenant("name-a"), tenant("name-b"), tenant("name-c"));
    assert!(log.tenant_names().unwrap().is_empty(), "{name}");
    let first = log
        .tenant_names_serve(&[a.clone(), b.clone()], t0())
        .unwrap();
    assert_eq!(first, vec![a.clone(), b.clone()], "{name}");
    let later = t0() + Duration::minutes(1);
    let second = log
        .tenant_names_serve(&[a.clone(), c.clone()], later)
        .unwrap();
    assert_eq!(
        second,
        vec![c.clone()],
        "{name}: a name with a row keeps it"
    );
    let rows = log.tenant_names().unwrap();
    assert_eq!(rows.len(), 3, "{name}");
    assert_eq!(row(&rows, "name-a").changed_at, t0(), "{name}");
    assert!(
        rows.iter()
            .all(|r| r.state == NameState::Served && r.record_id.is_none()),
        "{name}"
    );
    log.tenant_name_retire(&a, "r-1", later).unwrap();
    let rows = log.tenant_names().unwrap();
    let ra = row(&rows, "name-a");
    assert_eq!(
        (ra.state, ra.record_id.as_deref(), ra.changed_at),
        (NameState::Retired, Some("r-1"), later),
        "{name}"
    );
    assert_eq!(row(&rows, "name-b").state, NameState::Served, "{name}");
    assert_eq!(
        code(log.tenant_name_retire(&a, "r-2", later)),
        "tenant_name_retired",
        "{name}"
    );
    assert_eq!(
        code(log.tenant_name_retire(&tenant("name-d"), "r-3", later)),
        "tenant_name_unknown",
        "{name}: a name never served is not retired"
    );
    // Serving the names again changes nothing of a retired row.
    assert!(log
        .tenant_names_serve(&[a.clone(), b.clone()], later)
        .unwrap()
        .is_empty());
    let rows = log.tenant_names().unwrap();
    assert_eq!(row(&rows, "name-a").state, NameState::Retired, "{name}");
    assert_eq!(row(&rows, "name-a").record_id.as_deref(), Some("r-1"));
    for reserved in [TenantId::default_tenant(), TenantId::platform()] {
        assert!(
            matches!(
                log.tenant_names_serve(std::slice::from_ref(&reserved), later),
                Err(AuditError::ChainNotServed(_))
            ),
            "{name}: {reserved}"
        );
        assert!(
            matches!(
                log.tenant_name_retire(&reserved, "r", later),
                Err(AuditError::ChainNotServed(_))
            ),
            "{name}: {reserved}"
        );
        assert!(matches!(
            log.tenant_name_counts(&reserved, later),
            Err(AuditError::ChainNotServed(_))
        ));
    }
    assert_eq!(log.tenant_names().unwrap().len(), 3, "{name}");
}

/// A retired name is served again only from retired; on Postgres the server may not (the
/// schema owner's step) and nothing changes.
pub fn a_retired_name_is_served_again_only_where_the_store_may(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let log = &db.raw_log;
    let a = tenant("name-a");
    log.tenant_names_serve(std::slice::from_ref(&a), t0())
        .unwrap();
    let later = t0() + Duration::minutes(1);
    if name == "postgres" {
        assert!(matches!(
            log.tenant_name_reuse(&a, "r-0", later),
            Err(AuditError::ChainNotServed(_))
        ));
        log.tenant_name_retire(&a, "r-1", later).unwrap();
        assert!(matches!(
            log.tenant_name_reuse(&a, "r-2", later),
            Err(AuditError::ChainNotServed(_))
        ));
        let rows = log.tenant_names().unwrap();
        assert_eq!(row(&rows, "name-a").state, NameState::Retired);
        assert_eq!(row(&rows, "name-a").record_id.as_deref(), Some("r-1"));
        return;
    }
    assert_eq!(
        code(log.tenant_name_reuse(&a, "r-0", later)),
        "tenant_name_not_retired",
        "{name}"
    );
    assert_eq!(
        code(log.tenant_name_reuse(&tenant("name-z"), "r-0", later)),
        "tenant_name_not_retired",
        "{name}"
    );
    log.tenant_name_retire(&a, "r-1", later).unwrap();
    let again = later + Duration::minutes(1);
    log.tenant_name_reuse(&a, "r-2", again).unwrap();
    let rows = log.tenant_names().unwrap();
    let ra = row(&rows, "name-a");
    assert_eq!(
        (ra.state, ra.record_id.as_deref(), ra.changed_at),
        (NameState::Served, Some("r-2"), again),
        "{name}"
    );
    // And retired again, as any served name.
    log.tenant_name_retire(&a, "r-3", again).unwrap();
    assert_eq!(
        row(&log.tenant_names().unwrap(), "name-a").state,
        NameState::Retired
    );
}

/// A retire marks the retired tenant's export cursors inactive, in the same change as its
/// row, and leaves another tenant's alone; the counts of a name are of its own chain and rows.
pub fn a_retire_marks_only_its_tenants_cursors_and_counts_its_own_rows(f: &dyn Factory) {
    let name = f.name();
    let (_switch, _issuer, db) = signed(f, 100);
    let log = db.raw_audit();
    let (a, b) = (tenant("name-a"), tenant("name-b"));
    for i in 0..3 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    log.chain_append(&b, record(9), PLAIN).unwrap();
    let spec = |n: &str| ExportSinkSpec {
        name: n.into(),
        max_lag_records: None,
        start: ExportStart::Beginning,
    };
    log.chain_export_cursors(&a)
        .unwrap()
        .export_register(&[spec("siem"), spec("lake")], now())
        .unwrap();
    log.chain_export_cursors(&b)
        .unwrap()
        .export_register(&[spec("siem")], now())
        .unwrap();
    // A live lease of A, a lease of B: each counts for its own tenant only.
    let far = t0() + Duration::days(3650);
    db.in_tenant("name-a")
        .leases
        .register(&LeaseId::new("name-a-lease"), None, far)
        .unwrap();
    db.in_tenant("name-b")
        .leases
        .register(&LeaseId::new("name-b-lease"), None, far)
        .unwrap();
    // Two connections of users of A and one of B, of values that open under no key.
    let connections = u64::from(f.has(Cap::RawKeyRows));
    if connections == 1 {
        for (tenant, id) in [("'name-a'", 1), ("'name-a'", 2), ("'name-b'", 3)] {
            let (id, tag) = (format!("'{id:032x}'"), format!("'t1:{id:032x}'"));
            f.exec(
                &db,
                &insert_sql(&[("tenant", tenant), ("id", &id), ("user_tag", &tag)]),
            );
        }
        // One of A needs a new sign-in. It is counted all the same.
        f.exec(&db, &format!("{MARK} WHERE id = '{:032x}'", 2));
    }
    // A SQLite store opened in memory keeps its lease tables in another database, which
    // the audit store does not see: its leases count 0 (a known limit of that store).
    let lease = u64::from(name != "sqlite-memory");
    let ca = log.tenant_name_counts(&a, now()).unwrap();
    assert_eq!(
        (
            ca.head_seq,
            ca.entries,
            ca.active_export_cursors,
            ca.live_leases,
            ca.user_connections
        ),
        (3, 3, 2, lease, 2 * connections),
        "{name}"
    );
    let cb = log.tenant_name_counts(&b, now()).unwrap();
    assert_eq!(
        (
            cb.head_seq,
            cb.entries,
            cb.active_export_cursors,
            cb.live_leases,
            cb.user_connections
        ),
        (1, 1, 1, lease, connections),
        "{name}"
    );
    assert_ne!(
        ca.digest(&a, Default::default()),
        cb.digest(&b, Default::default()),
        "{name}"
    );
    log.tenant_names_serve(&[a.clone(), b.clone()], t0())
        .unwrap();
    log.tenant_name_retire(&a, "r-1", now()).unwrap();
    let cursors = |t: &TenantId| {
        log.chain_export_cursors(t)
            .unwrap()
            .export_cursors()
            .unwrap()
            .into_iter()
            .map(|c| (c.name, c.active))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        cursors(&a),
        vec![("lake".to_owned(), false), ("siem".to_owned(), false)],
        "{name}: the rows stay, inactive"
    );
    assert_eq!(cursors(&b), vec![("siem".to_owned(), true)], "{name}");
    let after = log.tenant_name_counts(&a, now()).unwrap();
    assert_eq!(after.active_export_cursors, 0, "{name}");
    assert_ne!(
        after.digest(&a, Default::default()),
        ca.digest(&a, Default::default()),
        "{name}: the digest moved"
    );
    assert_eq!(log.tenant_name_counts(&b, now()).unwrap(), cb, "{name}");
    // A name with no chain and no rows counts nothing.
    assert_eq!(
        log.tenant_name_counts(&tenant("name-z"), now()).unwrap(),
        attenuo_audit::NameCounts::default(),
        "{name}"
    );
}

/// The record of a retire and the `deny` of one that was not made are written to a chain with no
/// signer that is at its bound of unsigned entries, as the chain of a disabled tenant can be, and
/// again past it, and so is the record of the name's reuse. An ordinary record is refused there,
/// a `deny` with another reason among them. Under its key again, the chain is signed over them
/// all.
pub fn the_record_of_a_retire_is_written_at_the_bound(f: &dyn Factory) {
    let name = f.name();
    let (_switch, _, db) = signed(f, 2);
    let raw = db.raw_audit();
    let acme = tenant("bound-acme");
    raw.chains_require_own_keys();
    let at = attenuo_audit::ordinary_tail_limit(2) - 1;
    for i in 0..at {
        raw.chain_append(&acme, record(usize::try_from(i).unwrap()), PLAIN)
            .unwrap();
    }
    let retired = |i| own_record(i, RecordKind::Admin, attenuo_audit::TOOL_TENANT_RETIRED);
    let refused = |r: DecisionRecord| {
        let e = raw.chain_append(&acme, r, PLAIN).unwrap_err().to_string();
        assert!(e.contains("no checkpoint signer"), "{name}: {e}");
    };
    let mut other = retired(50);
    other.decision = Decision::Deny;
    let mut reuse_unsigned =
        own_record(6, RecordKind::Admin, attenuo_audit::TOOL_TENANT_NAME_REUSED);
    reuse_unsigned.reason = attenuo_audit::TENANT_RETIRED_UNSIGNED.into();
    let mut seq = at;
    for i in 1..=3 {
        refused(record(60));
        refused(reuse_unsigned.clone());
        refused(other.clone());
        let mut not_made = retired(10 + i);
        not_made.decision = Decision::Deny;
        not_made.reason = attenuo_audit::TENANT_NOT_RETIRED.into();
        let mut unsigned = retired(30 + i);
        unsigned.reason = attenuo_audit::TENANT_RETIRED_UNSIGNED.into();
        for r in [retired(i), not_made, unsigned] {
            seq += 1;
            let e = raw.chain_append(&acme, r, PLAIN).unwrap();
            assert_eq!(e.seq, seq, "{name}");
        }
    }
    let reused = own_record(4, RecordKind::Admin, attenuo_audit::TOOL_TENANT_NAME_REUSED);
    raw.chain_append(&acme, reused, PLAIN).unwrap();
    refused(record(60));
    let key = switched_issuer().1;
    raw.chain_set_signer(&acme, Some(key.detached_signer()))
        .unwrap();
    let cp = raw.chain_checkpoint_signed(&acme, now()).unwrap();
    assert_eq!(cp.seq, seq + 1, "{name}");
    raw.chain_append(&acme, record(61), PLAIN).unwrap();
}

/// How far a tenant's chain is signed: by the newest of its checkpoints and anchors, with or
/// without a key in force, and not at all without one. Another tenant's say nothing about it.
pub fn how_far_a_chain_is_signed_is_read_without_its_key(f: &dyn Factory) {
    let name = f.name();
    let (_switch, _, db) = signed(f, 100);
    let raw = db.raw_audit();
    let (a, b) = (tenant("signed-a"), tenant("signed-b"));
    raw.chains_require_own_keys();
    let signed = |t: &TenantId| {
        let s = raw.tenant_chain_signed(t).unwrap();
        (s.head_seq, s.signed_through)
    };
    assert_eq!(signed(&a), (0, None), "{name}");
    let key = switched_issuer().1;
    raw.chain_set_signer(&a, Some(key.detached_signer()))
        .unwrap();
    raw.chain_checkpoint_signed(&a, now()).unwrap();
    assert_eq!(signed(&a), (0, Some(0)), "{name}: a chain with no record");
    for i in 0..5 {
        raw.chain_append(&a, record(i), PLAIN).unwrap();
        raw.chain_append(&b, record(i), PLAIN).unwrap();
    }
    assert_eq!(signed(&a), (5, Some(0)), "{name}");
    raw.chain_checkpoint_signed(&a, now()).unwrap();
    raw.chain_append(&a, record(5), PLAIN).unwrap();
    assert_eq!(signed(&a), (6, Some(5)), "{name}");
    raw.chain_set_signer(&a, None).unwrap();
    assert_eq!(signed(&a), (6, Some(5)), "{name}: the key is gone");
    assert_eq!(signed(&b), (5, None), "{name}: nothing of A's");
    for reserved in [TenantId::default_tenant(), TenantId::platform()] {
        assert!(matches!(
            raw.tenant_chain_signed(&reserved),
            Err(AuditError::ChainNotServed(_))
        ));
    }
}
