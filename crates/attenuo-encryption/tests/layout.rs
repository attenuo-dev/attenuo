//! Which crates of the workspace this one is built on (ADR-0004).

use std::collections::BTreeSet;
use std::path::Path;

/// The crates of the workspace that the manifest of `krate` names, for a build (dev-dependencies
/// are left out), on any target.
fn workspace_dependencies(krate: &str) -> BTreeSet<String> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(krate)
        .join("Cargo.toml");
    let text = std::fs::read_to_string(&manifest).unwrap();
    let manifest: toml::Table = toml::from_str(&text).unwrap();
    let mut tables = vec![&manifest];
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        tables.extend(targets.values().filter_map(toml::Value::as_table));
    }
    let mut found = BTreeSet::new();
    for table in tables {
        for kind in ["dependencies", "build-dependencies"] {
            let Some(deps) = table.get(kind).and_then(toml::Value::as_table) else {
                continue;
            };
            for (name, spec) in deps {
                // `other = { package = "attenuo-…" }` names it too.
                let package = spec.get("package").and_then(toml::Value::as_str);
                let name = package.unwrap_or(name);
                if name.starts_with("attenuo-") {
                    found.insert(name.to_owned());
                }
            }
        }
    }
    found
}

/// An auditor's command opens a log with this crate, so it brings neither the server nor what
/// only the server needs, directly or through another crate.
#[test]
fn the_crate_is_built_on_no_part_of_the_server() {
    let direct = workspace_dependencies("attenuo-encryption");
    let want: BTreeSet<String> = ["attenuo-audit", "attenuo-core", "attenuo-kms"]
        .map(str::to_owned)
        .into();
    assert_eq!(direct, want);
    let mut all = direct.clone();
    let mut next: Vec<String> = direct.into_iter().collect();
    while let Some(krate) = next.pop() {
        for dep in workspace_dependencies(&krate) {
            if all.insert(dep.clone()) {
                next.push(dep);
            }
        }
    }
    // `attenuo-audit` checks the signatures of checkpoints with `attenuo-token`; `attenuo-kms`
    // makes its HTTP client with `attenuo-tls`.
    let mut want = want;
    want.extend(["attenuo-tls", "attenuo-token"].map(str::to_owned));
    assert_eq!(all, want, "through its dependencies");
}
