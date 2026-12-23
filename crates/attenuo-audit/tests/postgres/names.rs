//! The names tenants were served under on Postgres, as the runtime role the server logs in
//! as (row-level security holds it, unlike the superuser of the tests): a name is retired in a
//! change unit of the platform chain with its record, and its export cursors with it, or not
//! at all; the unit sets the platform scope and the tenant's scope for its own statements
//! only; and the runtime role never serves a retired name again.

use std::sync::Arc;

use attenuo_audit::postgres::CommitFault;
use attenuo_audit::{
    AuditChainsIn as _, AuditError, AuditTenancy as _, ChainOptions, ClusterStore, ExportSinkSpec,
    ExportStart, NameState, PostgresAudit,
};
use attenuo_core::TenantId;

use crate::audit::roles_ready;
use crate::cluster::{leader, Bare};
use crate::common::{record, t0};

const PLAIN: ChainOptions = ChainOptions {
    slack: false,
    synced: false,
};

fn tenant(s: &str) -> TenantId {
    TenantId::parse(s).unwrap()
}

/// The state of `name`'s row and its record, read as the superuser.
fn name_row(db: &Bare, name: &str) -> (String, Option<String>) {
    db.admin
        .with_raw_tx(|tx| {
            Ok((
                tx.value_text(&format!(
                    "SELECT state FROM tenant_names WHERE tenant = '{name}'"
                ))?,
                Some(tx.value_text(&format!(
                    "SELECT coalesce(record_id, '') FROM tenant_names WHERE tenant = '{name}'"
                ))?)
                .filter(|s| !s.is_empty()),
            ))
        })
        .unwrap()
}

/// A retire in a change unit of the platform chain commits the row, the tenant's cursors and
/// the platform's record together, or none of them; another tenant's cursors and name are
/// never touched; a unit of another chain refuses it; and the unit's own records still go to
/// the platform chain after the unit set and set back the scopes.
#[test]
fn a_name_is_retired_with_its_platform_record_or_not_at_all() {
    const TEST: &str = "a_name_is_retired_with_its_platform_record_or_not_at_all";
    let Some(db) = Bare::new(TEST) else {
        return;
    };
    if !roles_ready(TEST, &db.config) {
        return;
    }
    let mut runtime = db.config.clone();
    runtime.session_role = Some("attenuo_runtime".into());
    let mut lease = db.lease("a", 30_000, 1_000, 1_000);
    assert_eq!(lease.tick().unwrap(), leader(1));
    let audit = Arc::new(PostgresAudit::open(&runtime, &lease.fence()).unwrap());
    let store = ClusterStore::open(&runtime, &lease.fence(), lease.node_id())
        .unwrap()
        .with_records(Arc::clone(&audit));
    let platform = TenantId::platform();
    let (a, b) = (tenant("acme"), tenant("beta"));
    audit.chain_append(&platform, record(0), PLAIN).unwrap();
    audit.chain_append(&a, record(1), PLAIN).unwrap();
    audit.chain_append(&b, record(2), PLAIN).unwrap();
    let spec = ExportSinkSpec {
        name: "siem".into(),
        max_lag_records: None,
        start: ExportStart::Beginning,
    };
    for t in [&a, &b] {
        audit
            .chain_export_cursors(t)
            .unwrap()
            .export_register(std::slice::from_ref(&spec), t0())
            .unwrap();
    }
    assert_eq!(
        audit
            .tenant_names_serve(&[a.clone(), b.clone()], t0())
            .unwrap(),
        vec![a.clone(), b.clone()]
    );
    let rows = || {
        (
            name_row(&db, "acme").0,
            db.value("SELECT count(*) FROM tenant_export_cursors WHERE tenant = 'acme' AND active"),
            db.value("SELECT count(*) FROM tenant_export_cursors WHERE tenant = 'beta' AND active"),
            db.value("SELECT count(*) FROM tenant_audit WHERE tenant = 'platform'"),
        )
    };
    let own = record(3);
    let id = own.id.to_string();
    let retire = |fault: Option<CommitFault>| {
        let change = store.begin_change_in(&platform).unwrap();
        change.retire_name(&a, &id, t0()).unwrap();
        change.chain(vec![own.clone()], PLAIN).unwrap();
        if let Some(fault) = fault {
            audit.fail_next_commit(fault, true);
        }
        change.commit()
    };
    for fault in [CommitFault::ServerRefused, CommitFault::LostBeforeCommit] {
        retire(Some(fault)).expect_err("the commit fails");
        assert_eq!(rows(), ("served".into(), 1, 1, 1), "{fault:?}");
    }
    // A unit of a tenant's chain may not retire a name.
    let other = store.begin_change_in(&b).unwrap();
    assert!(matches!(
        other.retire_name(&a, &id, t0()),
        Err(AuditError::Storage(_))
    ));
    drop(other);
    retire(None).unwrap();
    assert_eq!(rows(), ("retired".into(), 0, 1, 2));
    assert_eq!(name_row(&db, "acme").1.as_deref(), Some(id.as_str()));
    assert_eq!(name_row(&db, "beta"), ("served".into(), None));
    let entry = audit
        .chain_entry_by_record_id(&platform, &id)
        .unwrap()
        .expect("the record is on the platform chain");
    assert_eq!(entry.seq, 2);
    // The store reads the row back as the runtime role, in the platform scope.
    let names = audit.tenant_names().unwrap();
    assert_eq!(
        names
            .iter()
            .map(|n| (n.tenant.as_str(), n.state))
            .collect::<Vec<_>>(),
        vec![("acme", NameState::Retired), ("beta", NameState::Served)]
    );
    // Retired already: the unit is refused, and nothing of it is written.
    let again = store.begin_change_in(&platform).unwrap();
    let refused = again
        .retire_name(&a, "r-2", t0())
        .expect_err("retired already");
    assert!(
        matches!(
            refused,
            AuditError::Tenancy {
                code: "tenant_name_retired",
                ..
            }
        ),
        "{refused}"
    );
    drop(again);
    assert_eq!(rows(), ("retired".into(), 0, 1, 2));
}

/// The runtime role never serves a retired name again, through the store or by hand; and a
/// statement on the names outside the platform scope sees no row and changes none.
#[test]
fn the_runtime_role_never_serves_a_retired_name_again() {
    const TEST: &str = "the_runtime_role_never_serves_a_retired_name_again";
    let Some(db) = Bare::new(TEST) else {
        return;
    };
    if !roles_ready(TEST, &db.config) {
        return;
    }
    let mut runtime = db.config.clone();
    runtime.session_role = Some("attenuo_runtime".into());
    let mut lease = db.lease("a", 30_000, 1_000, 1_000);
    assert_eq!(lease.tick().unwrap(), leader(1));
    let audit = PostgresAudit::open(&runtime, &lease.fence()).unwrap();
    let a = tenant("acme");
    audit
        .tenant_names_serve(std::slice::from_ref(&a), t0())
        .unwrap();
    audit.tenant_name_retire(&a, "r-1", t0()).unwrap();
    assert!(matches!(
        audit.tenant_name_reuse(&a, "r-2", t0()),
        Err(AuditError::ChainNotServed(_))
    ));
    // By hand as the runtime role: in the platform scope the guard refuses; outside it the
    // row is not seen and nothing changes.
    let by_hand = db.sql(
        "SET LOCAL ROLE attenuo_runtime; SET LOCAL attenuo.scope = 'platform'; \
         UPDATE tenant_names SET state = 'served' WHERE tenant = 'acme'",
    );
    assert!(
        by_hand.is_err(),
        "the guard refuses a retired name served again"
    );
    db.sql(
        "SET LOCAL ROLE attenuo_runtime; \
         UPDATE tenant_names SET state = 'served' WHERE tenant = 'acme'",
    )
    .unwrap();
    assert_eq!(
        name_row(&db, "acme"),
        ("retired".into(), Some("r-1".into()))
    );
    // A follower's read of the names needs no fence.
    let standby = PostgresAudit::open(&runtime, &crate::cluster::Bare::pinned(7)).unwrap();
    assert_eq!(standby.tenant_names().unwrap().len(), 1);
}

/// [`ClusterStore::name_settled`] waits for a transaction that is changing the name's row, and
/// answers what it left: the retire that lands while it waits, or the row as it was when that
/// transaction ends without it. A wait past the lock timeout is an error, never the old row.
#[test]
fn a_name_is_settled_only_once_its_change_has_ended() {
    const TEST: &str = "a_name_is_settled_only_once_its_change_has_ended";
    let Some(db) = Bare::new(TEST) else {
        return;
    };
    if !roles_ready(TEST, &db.config) {
        return;
    }
    let mut runtime = db.config.clone();
    runtime.session_role = Some("attenuo_runtime".into());
    let mut lease = db.lease("a", 30_000, 1_000, 1_000);
    assert_eq!(lease.tick().unwrap(), leader(1));
    let audit = PostgresAudit::open(&runtime, &lease.fence()).unwrap();
    let store = ClusterStore::open(&runtime, &lease.fence(), lease.node_id()).unwrap();
    let a = tenant("acme");
    assert_eq!(store.name_settled(&a).unwrap(), None);
    audit
        .tenant_names_serve(std::slice::from_ref(&a), t0())
        .unwrap();
    assert_eq!(
        store.name_settled(&a).unwrap(),
        Some((NameState::Served, None))
    );
    let mut hasty = runtime.clone();
    hasty.lock_timeout = std::time::Duration::from_millis(300);
    let hasty = ClusterStore::open(&hasty, &lease.fence(), lease.node_id()).unwrap();

    let change = "UPDATE tenant_names SET state = 'retired', record_id = 'r-1' \
                  WHERE tenant = 'acme'";
    let settle_during = |lands: bool| {
        std::thread::scope(|threads| {
            let out = db.admin.with_raw_tx(|tx| {
                tx.batch(change)?;
                hasty.name_settled(&a).expect_err("the row is held");
                let waits = threads.spawn(|| store.name_settled(&a));
                std::thread::sleep(std::time::Duration::from_millis(300));
                assert!(!waits.is_finished(), "it waits for the change to end");
                if lands {
                    Ok(waits)
                } else {
                    tx.batch("ROLLBACK; BEGIN")?;
                    Ok(waits)
                }
            });
            out.unwrap().join().unwrap().unwrap()
        })
    };
    assert_eq!(settle_during(false), Some((NameState::Served, None)));
    assert_eq!(
        settle_during(true),
        Some((NameState::Retired, Some("r-1".into())))
    );
    assert_eq!(name_row(&db, "acme").0, "retired");
}
