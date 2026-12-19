//! `REASONS` names every reason code the crate declares, so a list built from it (the fuzz
//! targets use it) does not miss a reason added later.

use std::collections::BTreeSet;

#[test]
fn reasons_lists_every_reason_constant() {
    let source = include_str!("../src/lib.rs");
    let declared: BTreeSet<&str> = source
        .lines()
        .filter_map(|l| l.trim().strip_prefix("pub const REASON_"))
        .filter(|rest| rest.contains(": &str = \""))
        .filter_map(|rest| rest.split('"').nth(1))
        .collect();
    assert!(
        declared.len() >= 11,
        "the scan found too few reason constants: {declared:?}"
    );
    let listed: BTreeSet<&str> = attenuo_policy::REASONS.iter().copied().collect();
    assert_eq!(
        listed.len(),
        attenuo_policy::REASONS.len(),
        "REASONS lists a code twice"
    );
    assert_eq!(
        declared, listed,
        "REASONS and the REASON_* constants differ"
    );
}
