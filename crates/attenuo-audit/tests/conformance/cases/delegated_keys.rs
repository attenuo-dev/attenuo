//! The delegated token keys (`DelegatedKeysIn`, the table `delegated_keys`, ADR-0041
//! section 2): a row is inserted once per tenant and `kid` and read back whatever its state,
//! the rows in force are those neither withdrawn nor past `verify_until`, a withdrawal takes
//! all of them at once and is kept, and every method keeps to the tenant it names. The keys
//! and the authority are made at run time.

use attenuo_audit::{AuditError, DelegatedKeyRow};
use attenuo_core::TenantId;
use attenuo_token::{DelegatedKey, Issuer, IssuerConfig};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

use crate::factory::Factory;

const T0: OffsetDateTime = datetime!(2026-12-01 10:00:00 UTC);

fn authority() -> Issuer {
    Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    })
}

/// The row of a new key of `tenant`: it signs for an hour from `hour` hours after [`T0`] and
/// verifies for two hours.
fn row(authority: &Issuer, tenant: &TenantId, hour: i64) -> DelegatedKeyRow {
    row_for(authority, tenant, hour, 2)
}

/// [`row`], of a key that verifies for `hours`.
fn row_for(authority: &Issuer, tenant: &TenantId, hour: i64, hours: i64) -> DelegatedKeyRow {
    row_of(
        &DelegatedKey::generate().unwrap(),
        authority,
        tenant,
        hour,
        hours,
    )
}

/// [`row_for`], of the key `key`.
fn row_of(
    key: &DelegatedKey,
    authority: &Issuer,
    tenant: &TenantId,
    hour: i64,
    hours: i64,
) -> DelegatedKeyRow {
    let from = T0 + Duration::hours(hour);
    let certificate = authority
        .certify(
            key,
            tenant.as_str(),
            "node-a",
            from,
            from + Duration::hours(1),
            from + Duration::hours(hours),
        )
        .unwrap();
    DelegatedKeyRow::new(tenant, &certificate, Some(3), from - Duration::minutes(5)).unwrap()
}

/// [`row`], of a key with a `kid` that `takes` accepts.
fn row_where(
    authority: &Issuer,
    tenant: &TenantId,
    hour: i64,
    takes: impl Fn(&str) -> bool,
) -> DelegatedKeyRow {
    loop {
        let r = row(authority, tenant, hour);
        if takes(&r.kid) {
            return r;
        }
    }
}

/// A tenant other than `mine`.
fn other(mine: &TenantId) -> TenantId {
    if mine.is_default() {
        TenantId::parse("tenant-x").unwrap()
    } else {
        TenantId::default_tenant()
    }
}

fn kids(rows: &[DelegatedKeyRow]) -> Vec<&str> {
    rows.iter().map(|r| r.kid.as_str()).collect()
}

/// A row is read back as written, with and without an epoch; a second row of the same `kid`
/// is refused with nothing changed; a row not of the stored form, one of another tenant's
/// certificate and one already withdrawn are refused before anything is written.
pub fn insert_and_read_back(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let t = db.tenant.clone();
    let keys = &db.raw;
    let a = authority();
    let first = row(&a, &t, 0);
    assert_eq!(keys.delegated_key(&t, &first.kid).unwrap(), None, "{name}");
    assert!(keys.insert_delegated_key(&t, &first).unwrap(), "{name}");
    assert_eq!(
        keys.delegated_key(&t, &first.kid).unwrap(),
        Some(first.clone()),
        "{name}"
    );

    let again = DelegatedKeyRow {
        epoch: None,
        created_at: first.created_at + Duration::hours(1),
        ..first.clone()
    };
    assert!(!keys.insert_delegated_key(&t, &again).unwrap(), "{name}");
    assert_eq!(
        keys.delegated_key(&t, &first.kid).unwrap(),
        Some(first.clone()),
        "{name}"
    );

    // No epoch, and a time in another offset, which is stored as the same instant.
    let second = DelegatedKeyRow {
        epoch: None,
        created_at: datetime!(2026-12-01 12:00:05.25 +02:00),
        ..row(&a, &t, 1)
    };
    assert!(keys.insert_delegated_key(&t, &second).unwrap(), "{name}");
    let back = keys.delegated_key(&t, &second.kid).unwrap().unwrap();
    assert_eq!(back, second, "{name}");
    assert_eq!(back.created_at.offset(), time::UtcOffset::UTC, "{name}");

    let base = row(&a, &t, 2);
    for bad in [
        DelegatedKeyRow {
            node: "node-b".into(),
            ..base.clone()
        },
        DelegatedKeyRow {
            verify_until: base.verify_until + 1,
            ..base.clone()
        },
        DelegatedKeyRow {
            certificate: "{}".into(),
            ..base.clone()
        },
        DelegatedKeyRow {
            epoch: Some(u64::MAX),
            ..base.clone()
        },
        DelegatedKeyRow {
            withdrawn_at: Some(T0),
            ..base.clone()
        },
        row(&a, &other(&t), 2),
    ] {
        assert!(
            matches!(
                keys.insert_delegated_key(&t, &bad),
                Err(AuditError::Storage(_))
            ),
            "{name}: {bad:?}"
        );
        assert_eq!(keys.delegated_key(&t, &bad.kid).unwrap(), None, "{name}");
    }
    assert!(keys.insert_delegated_key(&t, &base).unwrap(), "{name}");
}

/// The rows in force are those whose `verify_until` is after the time given, by `not_before`
/// and then `kid`, whatever the order they were written in or end in; a key that signs later
/// only is one of them.
pub fn the_rows_in_force_by_time_and_in_order(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let t = db.tenant.clone();
    let keys = &db.raw;
    let a = authority();
    let late = row(&a, &t, 5);
    let early = row(&a, &t, 0);
    // The first by `not_before`, and the last to end.
    let long = row_for(&a, &t, -1, 9);
    let mut same: Vec<_> = (0..4).map(|_| row(&a, &t, 1)).collect();
    // One that comes first by its bytes and last by its letters: `Z` before `a`.
    same.push(row_where(&a, &t, 1, |kid| {
        kid.starts_with(|c| ('N'..='Z').contains(&c))
    }));
    same.push(row_where(&a, &t, 1, |kid| {
        kid.starts_with(|c| ('a'..='m').contains(&c))
    }));
    for r in [&late].into_iter().chain(&same).chain([&early, &long]) {
        assert!(keys.insert_delegated_key(&t, r).unwrap(), "{name}");
    }
    same.sort_by(|x, y| x.kid.cmp(&y.kid));
    let all: Vec<DelegatedKeyRow> = [long.clone(), early.clone()]
        .into_iter()
        .chain(same.clone())
        .chain([late.clone()])
        .collect();
    let at = |now| keys.delegated_keys_in_force(&t, now).unwrap();
    assert_eq!(at(T0), all, "{name}");
    let end = OffsetDateTime::from_unix_timestamp(early.verify_until).unwrap();
    // In force up to the last instant before `verify_until`, and not at it.
    assert_eq!(at(end - Duration::nanoseconds(1)), all, "{name}");
    let without_early: Vec<_> = all.iter().filter(|r| **r != early).cloned().collect();
    assert_eq!(at(end), without_early, "{name}");
    assert_eq!(at(end + Duration::hours(1)), [long.clone(), late], "{name}");
    assert_eq!(at(end + Duration::hours(5)), [long], "{name}");
    assert!(at(end + Duration::hours(6)).is_empty(), "{name}");
    // A row past its time is still read by its name.
    assert_eq!(
        keys.delegated_key(&t, &early.kid).unwrap(),
        Some(early),
        "{name}"
    );
}

/// A withdrawal marks every row in force, and one that ended less than an hour before, and
/// names them in the order of the rows in force; it leaves the rows longer past their time and
/// the ones withdrawn before as they are; a row inserted later is in force. The rows in force
/// an hour before are the ones it marks.
pub fn a_withdrawal_takes_every_row_in_force_once(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let t = db.tenant.clone();
    let keys = &db.raw;
    let a = authority();
    let (old, now, next) = (row(&a, &t, 0), row(&a, &t, 3), row(&a, &t, 4));
    // Ends a second later than `old`.
    let ended = {
        let from = T0 + Duration::seconds(1);
        let (to, until) = (from + Duration::hours(1), from + Duration::hours(2));
        let key = DelegatedKey::generate().unwrap();
        let c = a.certify(&key, t.as_str(), "node-a", from, to, until);
        DelegatedKeyRow::new(&t, &c.unwrap(), Some(3), T0).unwrap()
    };
    for r in [&next, &old, &now, &ended] {
        assert!(keys.insert_delegated_key(&t, r).unwrap(), "{name}");
    }
    let at = OffsetDateTime::from_unix_timestamp(old.verify_until).unwrap() + Duration::hours(1);
    assert_eq!(
        keys.delegated_keys_in_force(&t, at).unwrap(),
        [now.clone(), next.clone()],
        "{name}"
    );
    assert_eq!(
        keys.delegated_keys_in_force(&t, at - Duration::hours(1))
            .unwrap(),
        [ended.clone(), now.clone(), next.clone()],
        "{name}"
    );
    let withdrawn = keys.withdraw_delegated_keys(&t, at).unwrap();
    assert_eq!(
        withdrawn,
        kids(&[ended.clone(), now.clone(), next.clone()]),
        "{name}"
    );
    assert!(
        keys.delegated_keys_in_force(&t, T0).unwrap() == [old.clone()],
        "{name}: only the row that ended an hour before has no mark"
    );
    for r in [&ended, &now, &next] {
        let back = keys.delegated_key(&t, &r.kid).unwrap().unwrap();
        let want = DelegatedKeyRow {
            withdrawn_at: Some(at),
            ..r.clone()
        };
        assert_eq!(back, want, "{name}");
        // A withdrawn key does not come back by an insert.
        assert!(!keys.insert_delegated_key(&t, r).unwrap(), "{name}");
    }

    // Again, with a new row there: only that one, and the first marks stay.
    let new = row(&a, &t, 4);
    assert!(keys.insert_delegated_key(&t, &new).unwrap(), "{name}");
    let later = at + Duration::minutes(1);
    let again = keys.withdraw_delegated_keys(&t, later).unwrap();
    assert_eq!(again, std::slice::from_ref(&new.kid), "{name}");
    assert!(
        keys.withdraw_delegated_keys(&t, later).unwrap().is_empty(),
        "{name}"
    );
    let marked = |kid: &str| {
        let row = keys.delegated_key(&t, kid).unwrap().unwrap();
        row.withdrawn_at
    };
    assert_eq!(marked(&now.kid), Some(at), "{name}");
    assert_eq!(marked(&new.kid), Some(later), "{name}");
    assert_eq!(marked(&old.kid), None, "{name}");
}

/// A retire of a name withdraws the keys made under it with the name's row, and no other
/// tenant's; one that is refused withdraws none. A key that is stored for the name after that
/// keeps the name from being served again until an hour past its time.
pub fn a_retired_name_keeps_none_in_force(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let (keys, log) = (&db.raw, &db.raw_log);
    let (mine, theirs) = (
        TenantId::parse("name-a").unwrap(),
        TenantId::parse("name-b").unwrap(),
    );
    let a = authority();
    log.tenant_names_serve(&[mine.clone(), theirs.clone()], T0)
        .unwrap();
    // It ended half an hour ago: a clock that is behind may find it in force.
    let ended = row(&a, &mine, -2);
    let (now, next) = (row(&a, &mine, 0), row(&a, &mine, 1));
    let other = row(&a, &theirs, 0);
    for r in [&ended, &now, &next] {
        assert!(keys.insert_delegated_key(&mine, r).unwrap(), "{name}");
    }
    assert!(keys.insert_delegated_key(&theirs, &other).unwrap());
    let at = T0 + Duration::minutes(30);
    // A memory store and a SQLite store in memory keep the keys apart from the names.
    if name.ends_with("memory") {
        assert_eq!(
            log.tenant_name_counts(&mine, at)
                .unwrap()
                .delegated_keys_until,
            None,
            "{name}"
        );
        return;
    }
    let until = |tenant: &TenantId, at| {
        let counts = log.tenant_name_counts(tenant, at).unwrap();
        let refused = match counts.keys_in_force(tenant) {
            None => false,
            Some(AuditError::Tenancy { code, .. }) => code == "tenant_name_keys_in_force",
            Some(e) => panic!("{name}: {e}"),
        };
        assert_eq!(refused, counts.delegated_keys_until.is_some(), "{name}");
        counts.delegated_keys_until
    };
    assert_eq!(until(&mine, at), Some(next.verify_until), "{name}");
    log.tenant_name_retire(&mine, "r-1", at).unwrap();
    for r in [&ended, &now, &next] {
        let row = keys.delegated_key(&mine, &r.kid).unwrap().unwrap();
        assert_eq!(row.withdrawn_at, Some(at), "{name}");
    }
    assert_eq!(until(&mine, at), None, "{name}");
    assert_eq!(until(&theirs, at), Some(other.verify_until), "{name}");
    let kept = keys.delegated_keys_in_force(&theirs, at).unwrap();
    assert_eq!(kept, [other], "{name}");

    let late = row(&a, &mine, 0);
    assert!(keys.insert_delegated_key(&mine, &late).unwrap(), "{name}");
    assert!(log.tenant_name_retire(&mine, "r-2", at).is_err(), "{name}");
    let back = keys.delegated_key(&mine, &late.kid).unwrap();
    assert_eq!(back, Some(late.clone()), "{name}: a refused retire");
    let end = OffsetDateTime::from_unix_timestamp(late.verify_until).unwrap() + Duration::HOUR;
    let second = Duration::SECOND;
    assert_eq!(until(&mine, end - second), Some(late.verify_until));
    assert_eq!(until(&mine, end), None, "{name}");
    if name == "postgres" {
        // Serving the name again is the schema owner's step.
        return;
    }
    let state = || {
        let rows = log.tenant_names().unwrap();
        let row = rows.into_iter().find(|r| r.tenant == mine).unwrap();
        (row.state, row.record_id)
    };
    let before = state();
    let refused = log.tenant_name_reuse(&mine, "r-3", end - second);
    assert!(
        matches!(&refused, Err(AuditError::Tenancy { code, .. })
            if *code == "tenant_name_keys_in_force"),
        "{name}: {refused:?}"
    );
    assert_eq!(state(), before, "{name}");
    log.tenant_name_reuse(&mine, "r-3", end).unwrap();
    assert_ne!(state(), before, "{name}");
}

/// Every method keeps to the tenant it names: a row of one tenant is unknown to every other,
/// and the platform, which signs no tokens, can hold none.
pub fn each_tenant_keeps_its_rows(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let keys = &db.raw;
    let mine = db.tenant.clone();
    let theirs = other(&mine);
    let a = authority();
    let (m, t) = (row(&a, &mine, 1), row(&a, &theirs, 0));
    assert!(keys.insert_delegated_key(&mine, &m).unwrap(), "{name}");
    assert!(keys.insert_delegated_key(&theirs, &t).unwrap(), "{name}");
    assert_eq!(keys.delegated_key(&mine, &t.kid).unwrap(), None, "{name}");
    assert_eq!(
        keys.delegated_keys_in_force(&mine, T0).unwrap(),
        std::slice::from_ref(&m),
        "{name}"
    );
    assert_eq!(
        keys.withdraw_delegated_keys(&mine, T0).unwrap(),
        [m.kid],
        "{name}"
    );
    assert_eq!(
        keys.delegated_keys_in_force(&theirs, T0).unwrap(),
        std::slice::from_ref(&t),
        "{name}"
    );
    // A `kid` is taken within one tenant only.
    let key = DelegatedKey::generate().unwrap();
    for tenant in [&mine, &theirs] {
        let r = row_of(&key, &a, tenant, 0, 2);
        assert!(keys.insert_delegated_key(tenant, &r).unwrap(), "{name}");
        let back = keys.delegated_key(tenant, &r.kid).unwrap();
        assert_eq!(back, Some(r), "{name}");
    }
    let platform = TenantId::platform();
    assert!(keys.insert_delegated_key(&platform, &t).is_err(), "{name}");
    assert!(
        keys.delegated_keys_in_force(&platform, T0)
            .unwrap()
            .is_empty(),
        "{name}"
    );
}

/// A second handle on the database (the next process, a standby) reads the rows the first
/// wrote, and a withdrawal by one is seen by the other.
pub fn a_second_handle_sees_them(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let t = db.tenant.clone();
    let r = row(&authority(), &t, 0);
    assert!(db.raw.insert_delegated_key(&t, &r).unwrap(), "{name}");
    let second = f.open_second(&db);
    assert_eq!(
        second.raw.delegated_keys_in_force(&t, T0).unwrap(),
        std::slice::from_ref(&r),
        "{name}"
    );
    assert!(!second.raw.insert_delegated_key(&t, &r).unwrap(), "{name}");
    assert_eq!(
        second.raw.withdraw_delegated_keys(&t, T0).unwrap(),
        [r.kid],
        "{name}"
    );
    assert!(
        db.raw.delegated_keys_in_force(&t, T0).unwrap().is_empty(),
        "{name}"
    );
}

/// A row written behind the store whose certificate names another key passes the schema and is
/// a store error in every read that meets it, never a row handed on. A withdrawal does not
/// stop at it.
pub fn a_row_that_does_not_check_is_a_store_error(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let t = db.tenant.clone();
    let a = authority();
    let good = row(&a, &t, 0);
    assert!(db.raw.insert_delegated_key(&t, &good).unwrap(), "{name}");
    f.plant_bad_delegated_key(&db, &good.kid, "-");
    assert!(db.raw.delegated_key(&t, "-").is_err(), "{name}");
    assert!(db.raw.delegated_keys_in_force(&t, T0).is_err(), "{name}");
    assert_eq!(
        db.raw.delegated_key(&t, &good.kid).unwrap(),
        Some(good.clone()),
        "{name}"
    );
    let withdrawn = db.raw.withdraw_delegated_keys(&t, T0).unwrap();
    assert_eq!(withdrawn, ["-", good.kid.as_str()], "{name}");
    assert!(
        db.raw.delegated_keys_in_force(&t, T0).unwrap().is_empty(),
        "{name}"
    );
}
