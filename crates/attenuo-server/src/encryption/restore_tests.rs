//! The search of a restore over kept keys in memory, with the fake key service. What the owner's
//! login reads and writes is tested on Postgres, in the audit crate and with the command.

use std::cell::Cell;

use attenuo_audit::replaced_keys::{KeptKey, KeptRunLimitKeys};
use attenuo_audit::seal::IndexKey;
use attenuo_kms::testing::FakeWrapper;
use attenuo_kms::KeyPurpose;
use time::OffsetDateTime;

use super::*;

/// The kept rows of one key, the oldest first: a version and its bytes, or a row that is none.
#[derive(Default)]
struct Rows {
    kept: Vec<Option<(u32, Vec<u8>)>>,
    read: Cell<usize>,
}

impl Kept for Rows {
    fn keys_of(&self, _: &str) -> Result<Vec<i64>, EnableCommandError> {
        Ok((0..).take(self.kept.len()).collect())
    }

    fn key(&self, n: i64) -> Result<Option<KeptKey>, EnableCommandError> {
        self.read.set(self.read.get() + 1);
        let row = self.kept[usize::try_from(n).unwrap()].clone();
        Ok(row.map(|(kek_version, wrapped)| KeptKey {
            n,
            id: "ix-1".into(),
            kek_version,
            wrapped,
            replaced_at: OffsetDateTime::UNIX_EPOCH,
        }))
    }

    fn run_limit_sets(&self) -> Result<Vec<[i64; 3]>, EnableCommandError> {
        Ok(Vec::new())
    }

    fn run_limit_set(&self, _: [i64; 3]) -> Result<Option<KeptRunLimitKeys>, EnableCommandError> {
        Ok(None)
    }
}

const KEY: [u8; KEY_LEN] = [7; KEY_LEN];

fn wrapped(kek: &FakeWrapper, version: u32) -> (u32, Vec<u8>) {
    let ctx = WrapContext::new(DEFAULT_TENANT, "ix-1", KeyPurpose::Index).unwrap();
    kek.wrap_with(version);
    let key = kek.wrap(&KEY, &ctx, Instant::now() + CALL).unwrap();
    (version, key.as_bytes().to_vec())
}

fn garbage(version: u32) -> (u32, Vec<u8>) {
    (version, b"garbage".to_vec())
}

fn in_place((version, wrapped): (u32, Vec<u8>)) -> HeldKeys {
    let material = KeyMaterial::from_bytes(Zeroizing::new(KEY));
    let key = IndexKey::fixed_for_tests(DEFAULT_TENANT, "ix-1", material).unwrap();
    HeldKeys {
        keys: vec![KeyInPlace {
            id: "ix-1".into(),
            purpose: KeyRowPurpose::Index,
            kek_version: Some(version),
            wrapped,
            commitment: key.commitment().to_string(),
            recorded: true,
        }],
        run_limits: None,
        clear: false,
        pruned: false,
    }
}

/// What goes back: the number of the kept row.
fn back(found: &Restore<'_>) -> Option<i64> {
    found.back.keys.first().map(|(_, kept)| kept.n)
}

/// The kept key that opens is found soon, however often something was put in its place since, and
/// it is the newest that opens.
#[test]
fn what_opens_is_found_among_any_number_that_does_not() {
    let kek = FakeWrapper::default();
    let (v1, v2) = (wrapped(&kek, 1), wrapped(&kek, 2));
    let held = in_place(garbage(2));
    let mut rows = Rows {
        kept: vec![Some(v1), Some(v2)],
        ..Rows::default()
    };
    // A version that is none, and any number of bytes.
    rows.kept.push(None);
    rows.kept.extend((0..5000).map(|_| Some(garbage(2))));
    let found = look(&kek, 2, &held, &rows).unwrap();
    assert_eq!((back(&found), found.needs), (Some(1), None));
    assert!(rows.read.get() < 10, "{} rows were read", rows.read.get());

    // Or put there before it.
    let mut last = Rows {
        kept: (0..5000).map(|_| Some(garbage(2))).collect(),
        ..Rows::default()
    };
    last.kept.push(rows.kept[1].clone());
    assert_eq!(back(&look(&kek, 2, &held, &last).unwrap()), Some(5000));
    assert!(last.read.get() < 10, "{} rows were read", last.read.get());

    // The same with the older version disabled.
    kek.allow_from(2);
    let found = look(&kek, 2, &held, &rows).unwrap();
    assert_eq!(back(&found), Some(1));
    assert!(found.lost.is_empty() && found.open == 0);

    // With nothing in between, and with the good one replaced last.
    kek.allow_from(1);
    let newest = Rows {
        kept: vec![Some(garbage(1)), Some(wrapped(&kek, 2))],
        ..Rows::default()
    };
    assert_eq!(back(&look(&kek, 2, &held, &newest).unwrap()), Some(1));
}

/// A key that goes back with an older version says that this version is needed again, and one that
/// opens as it is with an older version too.
#[test]
fn a_restore_says_which_version_is_needed() {
    let kek = FakeWrapper::default();
    let (v1, v2) = (wrapped(&kek, 1), wrapped(&kek, 2));
    let rows = Rows {
        kept: vec![Some(v1.clone())],
        ..Rows::default()
    };
    let held = in_place(garbage(2));
    let found = look(&kek, 2, &held, &rows).unwrap();
    assert_eq!((back(&found), found.needs), (Some(0), Some(1)));
    let held = in_place(v1);
    let found = look(&kek, 2, &held, &rows).unwrap();
    assert_eq!((found.open, back(&found), found.needs), (1, None, Some(1)));
    let held = in_place(v2);
    assert_eq!(look(&kek, 2, &held, &rows).unwrap().needs, None);
}

/// An outage and an answer that is not valid end it: neither says that a key does not open. Only
/// for a version newer than the newest is such an answer about the key, once it came twice.
#[test]
fn a_fault_of_the_key_service_moves_no_key() {
    let kek = FakeWrapper::default();
    let (v1, v2) = (wrapped(&kek, 1), wrapped(&kek, 2));
    let rows = Rows {
        kept: vec![Some(v1)],
        ..Rows::default()
    };
    let held = in_place(v2.clone());
    for kind in [WrapErrorKind::Unavailable, WrapErrorKind::BadResponse] {
        kek.fail_all(Some(kind));
        let fault = look(&kek, 2, &held, &rows).unwrap_err();
        assert!(
            matches!(&fault, Fault::KeyService(e) if e.kind() == kind),
            "{fault:?}"
        );
    }
    let calls = kek.unwraps();
    kek.fail_all(Some(WrapErrorKind::BadResponse));
    let fault = look(&kek, 1, &held, &rows).unwrap_err();
    // Asked twice, and then the kept one, whose version is not too new.
    assert!(matches!(fault, Fault::KeyService(_)), "{fault:?}");
    assert_eq!(kek.unwraps() - calls, 3);
    kek.fail_all(None);
    let found = look(&kek, 1, &held, &rows).unwrap();
    assert_eq!((found.open, back(&found)), (1, None));
}

/// A node of the key service that knows version 1 only.
struct Behind(FakeWrapper);

impl KeyWrapper for Behind {
    fn backend(&self) -> &'static str {
        self.0.backend()
    }
    fn key_ref(&self) -> &str {
        self.0.key_ref()
    }
    fn wrap(
        &self,
        key: &[u8; KEY_LEN],
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.0.wrap(key, ctx, deadline)
    }
    fn unwrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, WrapError> {
        match wrapped.kek_version() {
            1 => self.0.unwrap(wrapped, ctx, deadline),
            _ => Err(WrapError::new(
                WrapErrorKind::BadResponse,
                "no such version",
            )),
        }
    }
    fn rewrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.0.rewrap(wrapped, ctx, deadline)
    }
}

/// When the key service seems to be behind, an older key goes back in the place of one that may be
/// good. The answer names both that and the version that is needed then.
#[test]
fn a_restore_beside_a_node_that_is_behind_names_the_version() {
    let kek = FakeWrapper::default();
    let (v1, v2) = (wrapped(&kek, 1), wrapped(&kek, 2));
    let rows = Rows {
        kept: vec![Some(v1)],
        ..Rows::default()
    };
    let held = in_place(v2);
    let found = look(&Behind(kek), 1, &held, &rows).unwrap();
    assert_eq!((back(&found), found.needs), (Some(0), Some(1)));
    assert_eq!(found.too_new.len(), 1);
}

/// A wrapped key that opens and gives another key than the commitment names is no key of the row,
/// neither in place nor kept.
#[test]
fn another_key_does_not_go_back() {
    let kek = FakeWrapper::default();
    let ctx = WrapContext::new(DEFAULT_TENANT, "ix-1", KeyPurpose::Index).unwrap();
    let other = kek
        .wrap(&[8; KEY_LEN], &ctx, Instant::now() + CALL)
        .unwrap();
    let other = (1, other.as_bytes().to_vec());
    let held = in_place(other.clone());
    let mut rows = Rows {
        kept: vec![Some(other.clone())],
        ..Rows::default()
    };
    let found = look(&kek, 1, &held, &rows).unwrap();
    assert_eq!((found.open, back(&found), found.lost.len()), (0, None, 1));
    rows.kept = vec![Some(wrapped(&kek, 1)), Some(other)];
    assert_eq!(back(&look(&kek, 1, &held, &rows).unwrap()), Some(0));
}

/// A row that no record of the log names had nothing sealed under it: it is no lost key while the
/// whole log is there. A row with a version that is none is looked for like
/// any other.
#[test]
fn a_row_that_never_was_a_key_is_not_lost() {
    let kek = FakeWrapper::default();
    let good = wrapped(&kek, 1);
    let none = Rows::default();
    let mut held = in_place(garbage(1));
    let of = |held: &HeldKeys, rows: &Rows| {
        let found = look(&kek, 1, held, rows).unwrap();
        (found.lost.len(), found.unused.len(), found.back.keys.len())
    };
    assert_eq!(of(&held, &none), (1, 0, 0));
    held.keys[0].recorded = false;
    assert_eq!(of(&held, &none), (0, 1, 0));
    held.pruned = true;
    assert_eq!(of(&held, &none), (1, 0, 0), "its record can be gone");
    held.keys[0].kek_version = None;
    let rows = Rows {
        kept: vec![Some(good)],
        ..Rows::default()
    };
    assert_eq!(of(&held, &rows), (0, 0, 1));
    held.keys[0].commitment = "no commitment".into();
    assert_eq!(of(&held, &rows), (1, 0, 0));
}
