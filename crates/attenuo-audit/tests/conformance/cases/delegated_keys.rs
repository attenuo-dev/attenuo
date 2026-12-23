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

/// A withdrawal marks every row in force and names them in the order of the rows in force; it
/// leaves the rows past their time and the ones withdrawn before as they are; a row inserted
/// later is in force.
pub fn a_withdrawal_takes_every_row_in_force_once(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let t = db.tenant.clone();
    let keys = &db.raw;
    let a = authority();
    let (old, now, next) = (row(&a, &t, 0), row(&a, &t, 3), row(&a, &t, 4));
    for r in [&next, &old, &now] {
        assert!(keys.insert_delegated_key(&t, r).unwrap(), "{name}");
    }
    let at = OffsetDateTime::from_unix_timestamp(old.verify_until).unwrap();
    let withdrawn = keys.withdraw_delegated_keys(&t, at).unwrap();
    assert_eq!(withdrawn, kids(&[now.clone(), next.clone()]), "{name}");
    assert!(
        keys.delegated_keys_in_force(&t, T0).unwrap() == [old.clone()],
        "{name}: only the row that was past its time has no mark"
    );
    for r in [&now, &next] {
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

/// The first time an authority delegated is the earliest `not_before` of the rows it
/// certified, withdrawn and expired ones included, whatever the order of the inserts.
pub fn the_first_delegation_of_an_authority(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let t = db.tenant.clone();
    let keys = &db.raw;
    let (a, b) = (authority(), authority());
    let first = |of: &Issuer| keys.first_delegated_at(&t, &of.key_id()).unwrap();
    assert_eq!(first(&a), None, "{name}");
    // The earliest is not the first by `kid`.
    let later = row_where(&a, &t, 6, |kid| !kid.starts_with(['y', 'z']));
    let earliest = row_where(&a, &t, 4, |kid| *kid > *later.kid);
    for r in [later, earliest, row(&b, &t, 1), row(&a, &t, 5)] {
        assert!(keys.insert_delegated_key(&t, &r).unwrap(), "{name}");
    }
    let hour = |h| Some(T0 + Duration::hours(h));
    assert_eq!((first(&a), first(&b)), (hour(4), hour(1)), "{name}");
    assert_eq!(keys.withdraw_delegated_keys(&t, T0).unwrap().len(), 4);
    assert_eq!((first(&a), first(&b)), (hour(4), hour(1)), "{name}");
    assert_eq!(first(&authority()), None, "{name}");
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
        keys.first_delegated_at(&mine, &a.key_id()).unwrap(),
        Some(T0 + Duration::hours(1)),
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
    // The planted row is of the same time as the good one and sorts before it.
    assert!(
        db.raw.first_delegated_at(&t, &a.key_id()).is_err(),
        "{name}"
    );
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
