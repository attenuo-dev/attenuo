//! The key rows of customer-held encryption keys (`KeyRowsIn`, schema 21's `encryption_keys`,
//! ADR-0040 plan PR 4): a row is inserted once per tenant and id, a spare moves to `active`
//! only for the node and epoch that claimed it, a row is retired once, and every method keeps
//! to the tenant it names. So does the time a tenant's values were all sealed
//! (`encryption_state`). The wrapped bytes and commitments here are made at run time; they
//! are no real key's.

use attenuo_audit::value_seal::testing::TestSealer;
use attenuo_audit::{AuditError, KeyRow, KeyRowPurpose, KeyRowState, Rewrapped};
use attenuo_core::TenantId;
use time::macros::datetime;
use time::OffsetDateTime;

use crate::factory::Factory;

fn node(name: &str, n: u8) -> String {
    format!("{name}/{}", format!("{n:02x}").repeat(16))
}

/// Bytes that stand for a wrapped key: `seed` repeated, so that rows differ.
fn wrapped(seed: u8) -> Vec<u8> {
    (0..60u8)
        .map(|i| i.wrapping_mul(7).wrapping_add(seed))
        .collect()
}

/// A commitment-shaped value made from `seed`.
fn commitment(seed: u8) -> String {
    (0..32u8)
        .map(|i| format!("{:02x}", i.wrapping_mul(13).wrapping_add(seed)))
        .collect()
}

fn row(id: &str, seed: u8, state: KeyRowState) -> KeyRow {
    KeyRow {
        id: id.into(),
        purpose: KeyRowPurpose::Dek,
        kek_backend: "file".into(),
        kek_ref: "/etc/attenuo/kek.b64".into(),
        kek_version: 1,
        wrapped: wrapped(seed),
        commitment: commitment(seed),
        state,
        claimed_by: Some(node("node-a", 1)),
        claimed_epoch: Some(3),
        created_at: datetime!(2026-12-01 10:00:00 UTC) + time::Duration::seconds(i64::from(seed)),
        retired_at: None,
    }
}

fn tenant(s: &str) -> TenantId {
    TenantId::parse(s).unwrap()
}

/// A row is read back as written; a second row of the same tenant and id (of either purpose)
/// is refused with nothing changed; a row not of the stored form is refused before anything
/// is written; the rows come back by `created_at`.
pub fn insert_and_read_back(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let t = db.tenant.clone();
    let keys = &db.raw;
    assert_eq!(keys.key_row(&t, "dek-1").unwrap(), None, "{name}");
    assert!(keys.key_rows(&t).unwrap().is_empty(), "{name}");

    let first = row("dek-1", 1, KeyRowState::Active);
    assert!(keys.insert_key_row(&t, &first).unwrap(), "{name}");
    assert_eq!(
        keys.key_row(&t, "dek-1").unwrap(),
        Some(first.clone()),
        "{name}"
    );

    let mut other = row("dek-1", 2, KeyRowState::Active);
    other.purpose = KeyRowPurpose::Index;
    assert!(!keys.insert_key_row(&t, &other).unwrap(), "{name}");
    assert_eq!(
        keys.key_row(&t, "dek-1").unwrap(),
        Some(first.clone()),
        "{name}"
    );

    // Older than the first, so listed before it; an index key without a claim.
    let mut ix = row("ix-1", 0, KeyRowState::Active);
    ix.purpose = KeyRowPurpose::Index;
    ix.claimed_by = None;
    ix.claimed_epoch = None;
    assert!(keys.insert_key_row(&t, &ix).unwrap(), "{name}");
    assert_eq!(
        keys.key_rows(&t).unwrap(),
        vec![ix.clone(), first.clone()],
        "{name}"
    );

    // A time in another offset is stored as the same instant.
    let mut offset = row("dek-2", 3, KeyRowState::Active);
    offset.created_at = datetime!(2026-12-01 12:00:05 +02:00);
    assert!(keys.insert_key_row(&t, &offset).unwrap(), "{name}");
    let back = keys.key_row(&t, "dek-2").unwrap().unwrap();
    assert_eq!(
        back.created_at,
        datetime!(2026-12-01 10:00:05 UTC),
        "{name}"
    );

    for bad in [
        KeyRow {
            commitment: "Z".repeat(64),
            ..row("bad-1", 4, KeyRowState::Active)
        },
        KeyRow {
            claimed_by: None,
            ..row("bad-2", 4, KeyRowState::Spare)
        },
        KeyRow {
            retired_at: None,
            ..row("bad-3", 4, KeyRowState::Retired)
        },
        KeyRow {
            wrapped: Vec::new(),
            ..row("bad-4", 4, KeyRowState::Active)
        },
        KeyRow {
            id: "not an id".into(),
            ..row("bad-5", 4, KeyRowState::Active)
        },
    ] {
        let id = bad.id.clone();
        assert!(
            matches!(keys.insert_key_row(&t, &bad), Err(AuditError::Storage(_))),
            "{name}: {id}"
        );
        assert_eq!(keys.key_row(&t, &id).unwrap(), None, "{name}: {id}");
    }
    assert_eq!(keys.key_rows(&t).unwrap().len(), 3, "{name}");
}

/// A spare moves to `active` only for the node and the epoch that claimed it, once; the
/// claim stays on the row.
pub fn a_spare_moves_only_for_its_claim(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let t = db.tenant.clone();
    let keys = &db.raw;
    let spare = row("dek-s", 5, KeyRowState::Spare);
    assert!(keys.insert_key_row(&t, &spare).unwrap(), "{name}");
    let mine = node("node-a", 1);
    // Another process of the same node name, another node, another epoch: nothing moves.
    for (who, epoch) in [
        (node("node-a", 2), 3),
        (node("node-b", 1), 3),
        (mine.clone(), 4),
    ] {
        assert!(
            !keys.activate_spare(&t, "dek-s", &who, epoch).unwrap(),
            "{name}: {who}"
        );
        assert_eq!(
            keys.key_row(&t, "dek-s").unwrap(),
            Some(spare.clone()),
            "{name}"
        );
    }
    assert!(
        !keys.activate_spare(&t, "dek-none", &mine, 3).unwrap(),
        "{name}"
    );
    assert!(
        keys.activate_spare(&t, "dek-s", &mine, 3).unwrap(),
        "{name}"
    );
    let active = keys.key_row(&t, "dek-s").unwrap().unwrap();
    assert_eq!(active.state, KeyRowState::Active, "{name}");
    assert_eq!(active.claimed_by.as_deref(), Some(mine.as_str()), "{name}");
    assert_eq!(active.claimed_epoch, Some(3), "{name}");
    // Once only: it is no longer a spare.
    assert!(
        !keys.activate_spare(&t, "dek-s", &mine, 3).unwrap(),
        "{name}"
    );
    // An active row made as active is never "activated" again.
    let made = row("dek-a", 6, KeyRowState::Active);
    assert!(keys.insert_key_row(&t, &made).unwrap(), "{name}");
    assert!(
        !keys.activate_spare(&t, "dek-a", &mine, 3).unwrap(),
        "{name}"
    );
}

/// A row is retired once, from spare or active, and keeps its first `retired_at`; a retired
/// spare cannot be made active.
pub fn a_row_is_retired_once(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let t = db.tenant.clone();
    let keys = &db.raw;
    let at: OffsetDateTime = datetime!(2026-12-02 00:00:00 UTC);
    keys.insert_key_row(&t, &row("dek-a", 7, KeyRowState::Active))
        .unwrap();
    keys.insert_key_row(&t, &row("dek-s", 8, KeyRowState::Spare))
        .unwrap();
    assert!(keys.retire_key_row(&t, "dek-a", at).unwrap(), "{name}");
    assert!(keys.retire_key_row(&t, "dek-s", at).unwrap(), "{name}");
    assert!(
        !keys
            .retire_key_row(&t, "dek-a", at + time::Duration::hours(1))
            .unwrap(),
        "{name}"
    );
    assert!(!keys.retire_key_row(&t, "dek-none", at).unwrap(), "{name}");
    for id in ["dek-a", "dek-s"] {
        let r = keys.key_row(&t, id).unwrap().unwrap();
        assert_eq!(r.state, KeyRowState::Retired, "{name}: {id}");
        assert_eq!(r.retired_at, Some(at), "{name}: {id}");
    }
    assert!(
        !keys
            .activate_spare(&t, "dek-s", &node("node-a", 1), 3)
            .unwrap(),
        "{name}"
    );
}

/// A spare-only retire changes a row only while it is `spare`: an active row, a retired row
/// and a missing row are left as they are, and another tenant's spare of that id too.
pub fn a_spare_only_retire_leaves_other_rows(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let t = db.tenant.clone();
    let keys = &db.raw;
    let at: OffsetDateTime = datetime!(2026-12-02 00:00:00 UTC);
    keys.insert_key_row(&t, &row("dek-a", 9, KeyRowState::Active))
        .unwrap();
    keys.insert_key_row(&t, &row("dek-s", 10, KeyRowState::Spare))
        .unwrap();
    keys.insert_key_row(&t, &row("dek-r", 11, KeyRowState::Spare))
        .unwrap();
    assert!(keys.retire_key_row(&t, "dek-r", at).unwrap(), "{name}");
    let other = if t.is_default() {
        tenant("tenant-x")
    } else {
        TenantId::default_tenant()
    };
    keys.insert_key_row(&other, &row("dek-s", 12, KeyRowState::Spare))
        .unwrap();
    let later = at + time::Duration::hours(1);
    assert!(
        !keys.retire_spare_row(&t, "dek-a", later).unwrap(),
        "{name}"
    );
    assert!(
        !keys.retire_spare_row(&t, "dek-r", later).unwrap(),
        "{name}"
    );
    assert!(
        !keys.retire_spare_row(&t, "dek-none", later).unwrap(),
        "{name}"
    );
    assert!(keys.retire_spare_row(&t, "dek-s", later).unwrap(), "{name}");
    assert!(
        !keys.retire_spare_row(&t, "dek-s", later).unwrap(),
        "{name}"
    );
    let state = |tenant: &TenantId, id: &str| keys.key_row(tenant, id).unwrap().unwrap();
    assert_eq!(state(&t, "dek-a").state, KeyRowState::Active, "{name}");
    assert_eq!(state(&t, "dek-r").retired_at, Some(at), "{name}");
    let s = state(&t, "dek-s");
    assert_eq!(
        (s.state, s.retired_at),
        (KeyRowState::Retired, Some(later)),
        "{name}"
    );
    assert_eq!(state(&other, "dek-s").state, KeyRowState::Spare, "{name}");
}

/// The wrapped key of a row is replaced, with the name and version of its KEK, only over the
/// bytes that were read and never by an older version of the same KEK, in every state of the
/// row. Nothing else of the row changes, and no other row.
pub fn a_wrapped_key_is_replaced_over_the_bytes_that_were_read(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let t = db.tenant.clone();
    let keys = &db.raw;
    let at = datetime!(2026-12-02 00:00:00 UTC);
    let now = |version: u32, seed: u8| Rewrapped {
        kek_backend: "file".into(),
        kek_ref: "/etc/attenuo/kek.b64".into(),
        kek_version: version,
        wrapped: wrapped(seed),
    };
    let other = if t.is_default() {
        tenant("tenant-x")
    } else {
        TenantId::default_tenant()
    };
    let states = [
        ("dek-a", KeyRowState::Active),
        ("dek-s", KeyRowState::Spare),
        ("dek-r", KeyRowState::Active),
    ];
    for (id, state) in states {
        for of in [&t, &other] {
            assert!(keys.insert_key_row(of, &row(id, 1, state)).unwrap());
        }
    }
    assert!(keys.retire_key_row(&t, "dek-r", at).unwrap(), "{name}");
    let theirs = keys.key_rows(&other).unwrap();
    let replace = |id: &str, before: u8, now: &Rewrapped| {
        let out = keys.replace_wrapped_key(&t, id, &wrapped(before), now);
        out.unwrap_or_else(|e| panic!("{name}: {id}: {e}"))
    };
    for (id, _) in states {
        let before = keys.key_row(&t, id).unwrap().unwrap();
        assert!(!replace(id, 2, &now(3, 3)), "{name}: {id}: other bytes");
        assert_eq!(keys.key_row(&t, id).unwrap(), Some(before.clone()));
        assert!(replace(id, 1, &now(3, 3)), "{name}: {id}");
        let want = KeyRow {
            kek_version: 3,
            wrapped: wrapped(3),
            ..before
        };
        assert_eq!(keys.key_row(&t, id).unwrap(), Some(want.clone()), "{name}");
        // The one that read the row before finds other bytes.
        assert!(!replace(id, 1, &now(3, 4)), "{name}: {id}: a second run");
        assert!(
            !replace(id, 3, &now(2, 4)),
            "{name}: {id}: an older version"
        );
        assert_eq!(keys.key_row(&t, id).unwrap(), Some(want.clone()), "{name}");
        assert!(replace(id, 3, &now(3, 5)), "{name}: {id}: the same version");
        // The versions of two KEKs have no order.
        let moved = Rewrapped {
            kek_backend: "vault".into(),
            kek_ref: "transit/attenuo".into(),
            ..now(1, 6)
        };
        assert!(replace(id, 5, &moved), "{name}: {id}: another KEK");
        let want = KeyRow {
            kek_backend: moved.kek_backend,
            kek_ref: moved.kek_ref,
            kek_version: 1,
            wrapped: moved.wrapped,
            ..want
        };
        assert_eq!(keys.key_row(&t, id).unwrap(), Some(want), "{name}: {id}");
    }
    assert!(!replace("dek-none", 1, &now(3, 3)), "{name}");
    assert_eq!(keys.key_rows(&other).unwrap(), theirs, "{name}");

    type Edit = fn(&mut Rewrapped);
    let bad: [(&str, Edit); 5] = [
        ("KEK backend", |r| r.kek_backend = "File".into()),
        ("KEK reference", |r| r.kek_ref = String::new()),
        ("KEK version", |r| r.kek_version = 0),
        ("wrapped key", |r| r.wrapped = Vec::new()),
        ("wrapped key", |r| r.wrapped = vec![1; 8193]),
    ];
    let held = keys.key_rows(&t).unwrap();
    for (what, edit) in bad {
        let mut new = now(9, 9);
        edit(&mut new);
        let e = keys.replace_wrapped_key(&t, "dek-a", &wrapped(6), &new);
        let e = e.unwrap_err().to_string();
        assert!(e.contains(what), "{name}: {what}: {e}");
    }
    assert_eq!(keys.key_rows(&t).unwrap(), held, "{name}");
}

/// Run-limit keys in the clear are not sealed by a rewrap, and are replaced by nothing. Sealed
/// ones are the texts of the store, replaced only over themselves (`sealing/hmac.rs` has the
/// rest).
pub fn run_limit_keys_are_sealed_again_only_when_sealed(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let sealer = TestSealer::new("default");
    let envelopes =
        ["value_key", "span_key", "user_key"].map(|key| sealer.hmac_key(key, &"ab".repeat(32)));
    let replaced = db.raw.replace_run_limit_keys(&envelopes, &envelopes);
    assert!(!replaced.unwrap(), "{name}");
    if let Some(held) = db.raw.sealed_run_limit_keys().unwrap() {
        assert_ne!(held, envelopes, "{name}");
        return;
    }
    assert!(!db.raw.reseal_run_limit_keys(&sealer).unwrap(), "{name}");
    assert_eq!(db.raw.sealed_run_limit_keys().unwrap(), None, "{name}");
}

/// Every method keeps to the tenant it names: two tenants (the case's own, another, the
/// platform) hold rows of one id with other contents, each reads its own, and a write in one
/// tenant never changes another's row.
pub fn each_tenant_keeps_its_rows(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let keys = &db.raw;
    let mine = db.tenant.clone();
    let theirs = if mine.is_default() {
        tenant("tenant-x")
    } else {
        TenantId::default_tenant()
    };
    let platform = TenantId::platform();
    let a = row("dek-1", 10, KeyRowState::Spare);
    let b = row("dek-1", 11, KeyRowState::Spare);
    let p = KeyRow {
        purpose: KeyRowPurpose::Index,
        ..row("dek-1", 12, KeyRowState::Active)
    };
    assert!(keys.insert_key_row(&mine, &a).unwrap(), "{name}");
    assert!(keys.insert_key_row(&theirs, &b).unwrap(), "{name}");
    assert!(keys.insert_key_row(&platform, &p).unwrap(), "{name}");
    assert_eq!(
        keys.key_row(&mine, "dek-1").unwrap(),
        Some(a.clone()),
        "{name}"
    );
    assert_eq!(
        keys.key_row(&theirs, "dek-1").unwrap(),
        Some(b.clone()),
        "{name}"
    );
    assert_eq!(
        keys.key_row(&platform, "dek-1").unwrap(),
        Some(p.clone()),
        "{name}"
    );
    assert_eq!(keys.key_rows(&mine).unwrap(), vec![a.clone()], "{name}");
    assert_eq!(keys.key_rows(&theirs).unwrap(), vec![b.clone()], "{name}");

    // A row only the other tenant holds is unknown here, to every method.
    let only = row("dek-only", 13, KeyRowState::Spare);
    assert!(keys.insert_key_row(&theirs, &only).unwrap(), "{name}");
    assert_eq!(keys.key_row(&mine, "dek-only").unwrap(), None, "{name}");
    let claim = node("node-a", 1);
    assert!(
        !keys.activate_spare(&mine, "dek-only", &claim, 3).unwrap(),
        "{name}"
    );
    let at = datetime!(2026-12-03 00:00:00 UTC);
    assert!(
        !keys.retire_key_row(&mine, "dek-only", at).unwrap(),
        "{name}"
    );
    assert_eq!(
        keys.key_row(&theirs, "dek-only").unwrap(),
        Some(only),
        "{name}"
    );

    // A write of one tenant's row of a shared id leaves the other's as it was.
    assert!(
        keys.activate_spare(&mine, "dek-1", &claim, 3).unwrap(),
        "{name}"
    );
    assert!(keys.retire_key_row(&mine, "dek-1", at).unwrap(), "{name}");
    assert_eq!(keys.key_row(&theirs, "dek-1").unwrap(), Some(b), "{name}");
    assert_eq!(keys.key_row(&platform, "dek-1").unwrap(), Some(p), "{name}");
}

/// A second handle on the database (the next process, another pool connection) reads the
/// rows the first wrote, and its claim and retire reach the first; so it is with the time the
/// tenant's values were all sealed.
pub fn a_second_handle_sees_them(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let t = db.tenant.clone();
    let spare = row("dek-s", 20, KeyRowState::Spare);
    assert!(db.raw.insert_key_row(&t, &spare).unwrap(), "{name}");
    let second = f.open_second(&db);
    assert_eq!(
        second.raw.key_row(&t, "dek-s").unwrap(),
        Some(spare),
        "{name}"
    );
    assert!(
        !second
            .raw
            .insert_key_row(&t, &row("dek-s", 21, KeyRowState::Active))
            .unwrap(),
        "{name}"
    );
    assert!(
        second
            .raw
            .activate_spare(&t, "dek-s", &node("node-a", 1), 3)
            .unwrap(),
        "{name}"
    );
    assert_eq!(
        db.raw.key_row(&t, "dek-s").unwrap().unwrap().state,
        KeyRowState::Active,
        "{name}"
    );

    // Since when the tenant's values are sealed: set through the first after the second read
    // it unset.
    assert_eq!(second.raw.values_sealed_at(&t).unwrap(), None, "{name}");
    let at = datetime!(2026-12-10 12:00:00 UTC);
    db.raw.set_values_sealed_at_for_tests(&t, Some(at)).unwrap();
    assert_eq!(second.raw.values_sealed_at(&t).unwrap(), Some(at), "{name}");
}

/// A row changed behind the store into a form its own checks refuse (on SQLite a commitment
/// in capitals, past the table's checks; on Postgres a creation time that is no time, past
/// the trigger) is a store error when read, one row or all of them: never a row handed on.
pub fn a_row_not_of_the_stored_form_is_a_store_error(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let t = db.tenant.clone();
    let good = row("dek-g", 30, KeyRowState::Active);
    let bad = row("dek-b", 31, KeyRowState::Active);
    assert!(db.raw.insert_key_row(&t, &good).unwrap(), "{name}");
    assert!(db.raw.insert_key_row(&t, &bad).unwrap(), "{name}");
    f.plant_bad_key_row(&db, "dek-b");
    assert!(db.raw.key_row(&t, "dek-b").is_err(), "{name}");
    assert!(db.raw.key_rows(&t).is_err(), "{name}");
    assert_eq!(db.raw.key_row(&t, "dek-g").unwrap(), Some(good), "{name}");
}

/// When the values of a tenant were all sealed: unset with no row and with a row that holds no
/// time, read as set once it is, by the store that read it unset before; another tenant's time
/// (and the platform's) is never seen.
pub fn the_sealing_time_of_values_is_each_tenants_own(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let mine = db.tenant.clone();
    let theirs = if mine.is_default() {
        tenant("tenant-x")
    } else {
        TenantId::default_tenant()
    };
    let platform = TenantId::platform();
    let at = datetime!(2026-12-10 12:00:00.5 UTC);
    let set = |t: &TenantId, at| db.raw.set_values_sealed_at_for_tests(t, at).unwrap();
    let read = |t: &TenantId| db.raw.values_sealed_at(t).unwrap();
    for t in [&mine, &theirs, &platform] {
        assert_eq!(read(t), None, "{name}: {t}");
    }
    set(&theirs, Some(at));
    set(&mine, None);
    assert_eq!(read(&theirs), Some(at), "{name}");
    assert_eq!(read(&mine), None, "{name}");
    assert_eq!(read(&platform), None, "{name}");

    let later = at + time::Duration::hours(1);
    set(&mine, Some(later));
    // Twice: a set time may be answered from memory.
    for _ in 0..2 {
        assert_eq!(read(&mine), Some(later), "{name}");
        assert_eq!(read(&theirs), Some(at), "{name}");
        assert_eq!(read(&platform), None, "{name}");
    }
}
