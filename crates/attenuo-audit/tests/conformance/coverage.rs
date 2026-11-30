//! Every method a backend implements is exercised by a case, or owed with a reason. The
//! method names are read from the trait sources (`src/store.rs`, `src/replay.rs`,
//! `src/log.rs`, `src/audit_store.rs`), and a method counts as called when a case file
//! (`cases/*.rs`) calls it (`.name(`). A new trait method with no case and no [`OWED`] entry
//! fails here, and so does an [`OWED`] entry a case now calls.
//!
//! What it cannot see: whether a call asserts anything about the answer, and which receiver
//! a call has (a method named `get` is matched by any `.get(`, `LeaseTree::get` included). It is a tripwire for
//! a method nobody calls, not a proof that every method is tested well.

use std::collections::BTreeSet;
use std::path::Path;

/// The traits a backend implements, by the file that defines them.
const TRAITS: &[(&str, &[&str])] = &[
    (
        "store.rs",
        &[
            "LeaseRegistry",
            "RunState",
            "ApprovalStore",
            "RunLimits",
            "StoreRetention",
            "LeaseTree",
            "NoticeOutbox",
            "NodeMarker",
        ],
    ),
    ("replay.rs", &["ReplayStore"]),
    ("log.rs", &["AuditSink"]),
    (
        "audit_store.rs",
        &["AuditLog", "AuditRetention", "AuditExportCursors"],
    ),
];

/// Methods no case calls yet, with the reason. Each one is owed to the conformance suite
/// (`docs/design/postgres-ha-plan.md`, PR 5, "Left from PR 3").
const OWED: &[(&str, &str)] = &[];

/// The methods of `name` in `source`: every `fn` at the trait's first indent.
fn methods(source: &str, name: &str) -> Vec<String> {
    let start = source
        .find(&format!("pub trait {name}"))
        .unwrap_or_else(|| panic!("no trait {name}"));
    let body = &source[start..];
    let end = body.find("\n}\n").expect("the trait's closing brace");
    body[..end]
        .lines()
        .filter_map(|l| l.strip_prefix("    fn "))
        .map(|rest| {
            rest.split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .next()
                .unwrap()
                .to_string()
        })
        .collect()
}

/// Every `.name(` in the case files.
fn called() -> BTreeSet<String> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/conformance/cases");
    let mut out = BTreeSet::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let text = std::fs::read_to_string(entry.unwrap().path()).unwrap();
        for (i, _) in text.match_indices('.') {
            let rest = &text[i + 1..];
            let ident: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if !ident.is_empty() && rest[ident.len()..].starts_with('(') {
                out.insert(ident);
            }
        }
    }
    out
}

#[test]
fn every_store_method_is_called_by_a_case_or_owed() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let called = called();
    let mut all = Vec::new();
    for (file, traits) in TRAITS {
        let source = std::fs::read_to_string(src.join(file)).unwrap();
        for t in *traits {
            let found = methods(&source, t);
            assert!(!found.is_empty(), "no methods read for {t}");
            all.extend(found.into_iter().map(|m| (*t, m)));
        }
    }
    let owed: BTreeSet<&str> = OWED.iter().map(|(m, _)| *m).collect();
    let missing: Vec<String> = all
        .iter()
        .filter(|(_, m)| !called.contains(m) && !owed.contains(m.as_str()))
        .map(|(t, m)| format!("{t}::{m}"))
        .collect();
    assert!(
        missing.is_empty(),
        "no case calls these, and OWED does not list them: {missing:?}"
    );
    let stale: Vec<&str> = owed
        .iter()
        .copied()
        .filter(|m| called.contains(*m) || !all.iter().any(|(_, a)| a == m))
        .collect();
    assert!(
        stale.is_empty(),
        "OWED lists methods a case calls, or that no trait has: {stale:?}"
    );
    // The scan reads what it should: a method every backend has, and the newest trait.
    assert!(all
        .iter()
        .any(|(t, m)| *t == "LeaseRegistry" && m == "register"));
    assert!(all
        .iter()
        .any(|(t, m)| *t == "AuditExportCursors" && m == "export_head"));
}
