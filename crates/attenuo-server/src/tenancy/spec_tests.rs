//! Tests of what only [`super`] sees of a tenant file: the list of its paths, and the rule that
//! its policy file is a file of its own.

use super::*;
use crate::tenancy::registry_tests::files_beside_the_policies;
use std::collections::BTreeSet;

/// The keys that the section under `headers` (its own header last) takes, as the refusal of an
/// unknown one lists them; `None` where `headers` lead to no section.
fn keys_of(headers: &str) -> Option<Vec<String>> {
    const UNKNOWN: &str = "unknown field `not_a_key`, expected";
    let e = toml::from_str::<TenantFile>(&format!("{headers}not_a_key = 1\n")).err()?;
    let known = e.message().strip_prefix(UNKNOWN)?;
    Some(
        known
            .split('`')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect(),
    )
}

/// Every key under `at` (its headers, and its name with dots) that names a file or a directory,
/// the sections in it included.
fn paths_under(headers: &str, at: &str, found: &mut BTreeSet<String>) {
    for key in keys_of(headers).unwrap_or_else(|| panic!("`{at}` is no section")) {
        let name = if at.is_empty() {
            key.clone()
        } else {
            format!("{at}.{key}")
        };
        let inner = [format!("[{name}]\n"), format!("[[{name}]]\n")]
            .map(|header| format!("{headers}{header}"))
            .into_iter()
            .find(|h| keys_of(h).is_some());
        if let Some(inner) = inner {
            paths_under(&inner, &name, found);
        } else if ["path", "paths", "_file", "_files", "_dir", "directory"]
            .iter()
            .any(|end| key.ends_with(end))
        {
            found.insert(name);
        }
    }
}

/// A field as [`path_fields`] names it, without the name of its entry and with dots.
fn plain(field: &str) -> String {
    let outside: Vec<&str> = field.split('`').step_by(2).collect();
    outside
        .concat()
        .replace(['[', ']'], "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(".")
}

/// [`path_fields`] and the kinds of file that the test of the policy file goes through are both
/// every path that a tenant file can hold, as its types say: a key added to one of its sections
/// fails here until both know it.
#[test]
fn every_path_a_tenant_file_can_hold_is_in_the_list_of_its_paths() {
    let mut can_hold = BTreeSet::new();
    paths_under("", "", &mut can_hold);
    let policy = "[policy]\npolicies_path = \"policy.cedar\"\n";
    let mut listed = BTreeSet::new();
    let mut gone_through = BTreeSet::from([plain(POLICIES_PATH)]);
    for (field, toml) in files_beside_the_policies() {
        let text = format!("{policy}{}\n", toml.replace("{}", "own"));
        let mut file: TenantFile = toml::from_str(&text).unwrap_or_else(|e| panic!("{field}: {e}"));
        let fields: Vec<String> = path_fields(&mut file).into_iter().map(|p| p.0).collect();
        assert!(fields.contains(&field), "{field}: {fields:?}");
        listed.extend(fields.iter().map(|f| plain(f)));
        assert!(gone_through.insert(plain(&field)), "{field} twice");
    }
    assert_eq!(gone_through, can_hold);
    assert_eq!(listed, can_hold);
}

/// Two names of one file are one file to the rule, and one name is, whatever is known of the
/// file; a file that is not there yet is no other file.
#[test]
fn the_policy_file_is_known_by_its_name_and_by_the_file_itself() {
    let named = |field: &str, file: &str, id: Option<FileId>| Named {
        field: field.to_owned(),
        as_written: file.into(),
        file: file.to_owned(),
        id,
    };
    let policy = |id| named(POLICIES_PATH, "policy.cedar", id);
    let other = |file: &str, id| named("[leases.notify] secret_path", file, id);
    let (one, two) = (Some((1, 7)), Some((1, 8)));
    // Two files, the same inode number on two devices, and files of which nothing is known.
    for (p, o) in [(one, two), (one, Some((2, 7))), (one, None), (None, None)] {
        let named = [policy(p), other("Policy.cedar", o)];
        assert_eq!(policy_file_is_its_own(&named, Some((1, 9))), Ok(()));
        assert_eq!(policy_file_is_its_own(&named, None), Ok(()));
    }
    for (file, p, o) in [
        ("Policy.cedar", one, one),
        ("policy.cedar", one, two),
        ("policy.cedar", None, None),
    ] {
        let e = policy_file_is_its_own(&[policy(p), other(file, o)], two).unwrap_err();
        let want = format!("[leases.notify] secret_path `{file}` is the file of {POLICIES_PATH}");
        assert!(e.starts_with(&want), "{e}");
    }
    let e = policy_file_is_its_own(&[policy(one)], one).unwrap_err();
    assert!(e.contains("is the tenant's tenant.toml"), "{e}");
}
