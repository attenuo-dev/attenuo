//! The node marker (`NodeMarker`): the `dpop_max_iat` second of the DPoP restart fence. It
//! starts absent, only ever moves forward, and what one handle wrote is what the next server
//! on the same database reads.

use crate::factory::Factory;

pub fn never_goes_back(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let m = db.marker();
    assert_eq!(m.dpop_max_iat().unwrap(), None, "{name}: a new database");
    assert_eq!(
        m.extend_dpop_max_iat(1_800_000_100).unwrap(),
        1_800_000_100,
        "{name}"
    );
    assert_eq!(m.dpop_max_iat().unwrap(), Some(1_800_000_100), "{name}");
    // An earlier second keeps the stored one, and says so.
    assert_eq!(
        m.extend_dpop_max_iat(1_800_000_050).unwrap(),
        1_800_000_100,
        "{name}"
    );
    assert_eq!(
        m.extend_dpop_max_iat(1_800_000_100).unwrap(),
        1_800_000_100,
        "{name}"
    );
    assert_eq!(m.dpop_max_iat().unwrap(), Some(1_800_000_100), "{name}");
    assert_eq!(
        m.extend_dpop_max_iat(1_800_000_200).unwrap(),
        1_800_000_200,
        "{name}"
    );
    assert_eq!(m.dpop_max_iat().unwrap(), Some(1_800_000_200), "{name}");
}

/// A second handle on the database, as the next server process opens it: it reads what the
/// first wrote, and neither can move the marker back.
pub fn a_second_handle_sees_it(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    db.marker().extend_dpop_max_iat(1_800_000_300).unwrap();
    let second = f.open_second(&db);
    assert_eq!(
        second.marker().dpop_max_iat().unwrap(),
        Some(1_800_000_300),
        "{name}"
    );
    assert_eq!(
        second.marker().extend_dpop_max_iat(1_800_000_000).unwrap(),
        1_800_000_300,
        "{name}"
    );
    assert_eq!(
        second.marker().extend_dpop_max_iat(1_800_000_400).unwrap(),
        1_800_000_400,
        "{name}"
    );
    assert_eq!(
        db.marker().dpop_max_iat().unwrap(),
        Some(1_800_000_400),
        "{name}"
    );
    assert_eq!(
        db.marker().extend_dpop_max_iat(1_800_000_350).unwrap(),
        1_800_000_400,
        "{name}"
    );
    drop(db);
    let third = f.open_second(&second);
    assert_eq!(
        third.marker().dpop_max_iat().unwrap(),
        Some(1_800_000_400),
        "{name}"
    );
}
