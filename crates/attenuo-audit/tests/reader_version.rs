//! The record format this build reads stays 1 until tenancy can be turned on: the members of
//! record format 2 (`tenancy` and `access`) exist and are refused by every store's gate, and
//! no shipped code reads them as allowed. These tests fail when a change raises the shipped
//! reader version, or names the test-only reader of format 2 or the platform tenant outside
//! the places that define them.
//!
//! The scan reads every `crates/*/src` of the workspace without its test code (see
//! `tests/source_scan/mod.rs`): an identifier counts only in code, not in a comment or a
//! string.

mod source_scan;

use std::path::Path;

use source_scan::{ident_byte, lex, test_code, workspace_sources};

/// Every place `ident` is named as a whole identifier in the non-test code of the workspace:
/// `(file under crates, line)`.
fn named_in_code(ident: &str) -> Vec<(String, usize)> {
    named_in_code_where(ident, |_, _, _| true)
}

/// The identifier at `at` (of `len` bytes) is the last segment of a path: `::` before it
/// (white space allowed) and no `::` after it, so `TenantId::platform` and not
/// `crate::platform::run`.
fn path_end(code: &[u8], at: usize, len: usize) -> bool {
    let mut before = code[..at]
        .iter()
        .rev()
        .copied()
        .filter(|b| !b.is_ascii_whitespace());
    let after = code[at + len..]
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace());
    before.next() == Some(b':') && before.next() == Some(b':') && after != Some(b':')
}

/// As [`named_in_code`], keeping only the places where `keep(code, at, len)` holds (`at` is
/// the identifier's first byte in the lexed code, `len` its length).
fn named_in_code_where(
    ident: &str,
    keep: impl Fn(&[u8], usize, usize) -> bool,
) -> Vec<(String, usize)> {
    let files = workspace_sources();
    let mut test_files: Vec<String> = Vec::new();
    let mut lexed = Vec::new();
    for (name, text) in &files {
        let l = lex(text).unwrap_or_else(|e| panic!("{name}: {e}"));
        let (_, declared) = test_code(&l.code);
        let dir = Path::new(name)
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        let stem = Path::new(name)
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned());
        for d in declared {
            let base = match stem.as_deref() {
                Some("lib" | "mod" | "main") | None => dir.clone(),
                Some(s) => dir.join(s),
            };
            test_files.push(base.join(format!("{d}.rs")).to_string_lossy().into_owned());
            test_files.push(base.join(&d).join("mod.rs").to_string_lossy().into_owned());
        }
        lexed.push((name.clone(), l));
    }
    let mut out = Vec::new();
    for (name, l) in lexed {
        if test_files.contains(&name) {
            continue;
        }
        let (ranges, _) = test_code(&l.code);
        let code = &l.code;
        let needle = ident.as_bytes();
        let mut from = 0;
        while let Some(n) = code[from..].windows(needle.len()).position(|w| w == needle) {
            let at = from + n;
            from = at + 1;
            let before = at.checked_sub(1).map(|i| code[i]);
            let after = code.get(at + needle.len()).copied();
            if before.is_some_and(ident_byte) || after.is_some_and(ident_byte) {
                continue;
            }
            if ranges.iter().any(|&(a, e)| at >= a && at < e) {
                continue;
            }
            if !keep(code, at, needle.len()) {
                continue;
            }
            let line = code[..at].iter().filter(|&&b| b == b'\n').count() + 1;
            out.push((name.clone(), line));
        }
    }
    out
}

/// The shipped reader version is 1, on every store, until the configuration that turns
/// tenancy on is accepted.
#[test]
fn the_shipped_reader_version_is_one_until_the_config_is_accepted() {
    assert_eq!(attenuo_audit::READER_VERSION, 1);
    assert_eq!(
        attenuo_audit::READER_VERSION,
        attenuo_core::RECORD_FORMAT_FIRST
    );
    #[cfg(feature = "postgres")]
    assert_eq!(
        attenuo_audit::postgres::READER_VERSION,
        attenuo_audit::READER_VERSION
    );
    // The reader of format 2 is for tests only: defined in `log.rs`, exported from `lib.rs`
    // (both under the `testing` feature), and named by no other shipped code. The server's
    // `platform_tests.rs` is compiled for tests only; the scan reads it because its module is
    // declared with a `#[path]`.
    let mut found: Vec<String> = named_in_code("TENANCY_READER_VERSION")
        .into_iter()
        .map(|(f, _)| f)
        .collect();
    found.dedup();
    assert_eq!(
        found,
        [
            "attenuo-audit/src/lib.rs",
            "attenuo-audit/src/log.rs",
            "attenuo-server/src/tenancy/platform_tests.rs",
        ],
        "TENANCY_READER_VERSION is named in shipped code"
    );
    // The same for the reader of format 3, sealed records.
    let mut found: Vec<String> = named_in_code("SEALED_READER_VERSION")
        .into_iter()
        .map(|(f, _)| f)
        .collect();
    found.dedup();
    assert_eq!(
        found,
        ["attenuo-audit/src/lib.rs", "attenuo-audit/src/log.rs"],
        "SEALED_READER_VERSION is named in shipped code"
    );
}

/// The platform tenant is made only by its constructor in `tenant.rs`, and named only by the
/// code that turns tenancy on and keeps the platform chain: the step that finishes it
/// (`enable.rs`), the store's tenancy rules and the platform key (`tenancy/platform.rs` and
/// its tests, `tenancy/keys.rs`, `tenancy/key_reload.rs`, and the list of the key ids a server
/// holds, `tenancy/held.rs` and its tests), the platform chain's lane
/// (`tenancy/workers.rs`), its rollback check (`rollback.rs`), the store's refusal to prune
/// it (`chains.rs`), the store import that moves the platform chain to Postgres
/// (`sqlite/import_source.rs`) and the name of a stored chain it reads back
/// (`chains.rs`, for the heads the SQLite store's single-writer latch remembers), the twin record of a tenant's import, which the leader
/// writes to the platform chain (`tenant_import.rs`), the platform's writers (the choice point and its guard in
/// `routes/mod.rs`, the handle in `state.rs`, the promotion in `cluster_status.rs`, the access
/// in `tenancy/access.rs`) and the tenants' shares the platform chain takes no part of
/// (`chain_share.rs`, `postgres/mod.rs`); the list of the tenants' chains, which leaves the
/// platform chain out for the readers that ask for it by itself (`postgres/tenant_chain.rs`);
/// the names tenants were served under, where the
/// platform has no name row (`names.rs`); the delegated token keys, of which the platform has
/// none, since it signs no tokens (`delegated_keys.rs`); a name is retired only in a change unit of the
/// platform chain (`postgres/recorded.rs`), and the server's name guard and retire read and
/// write the platform's records (`tenancy/names.rs`); the platform chain's keys reload
/// (`tenancy/platform_keys.rs`), the export header that names the platform chain
/// (`export.rs`), the CLI's `--platform`, which reads that header as the platform chain's
/// (`attenuo-cli/src/main.rs`), and the sealer of the platform's own rows, which refuses the
/// cells of any other tenant (`encryption/service.rs`). The test of what is shown of a tenant's
/// files reads the record of a tenants reload in the platform chain
/// (`tenancy/digests_tests.rs`). `platform` is also an ordinary word in code (a field, a variable, a
/// module), so what counts is the constructor named as a path segment
/// (`TenantId::platform()`, `Self::platform`, or the path passed as a function,
/// `.map(TenantId::platform)`), or the test `is_platform`, called or passed.
#[test]
fn the_platform_tenant_is_named_only_where_it_is_defined() {
    const ALLOWED: &[&str] = &[
        "attenuo-core/src/tenant.rs",
        "attenuo-audit/src/chain_share.rs",
        "attenuo-audit/src/chains.rs",
        "attenuo-audit/src/delegated_keys.rs",
        "attenuo-audit/src/enable.rs",
        "attenuo-audit/src/export.rs",
        "attenuo-audit/src/names.rs",
        "attenuo-audit/src/postgres/mod.rs",
        "attenuo-audit/src/postgres/recorded.rs",
        "attenuo-audit/src/postgres/tenant_chain.rs",
        "attenuo-server/src/cluster_status.rs",
        "attenuo-server/src/encryption/service.rs",
        "attenuo-audit/src/sqlite/import_source.rs",
        "attenuo-audit/src/tenant_import.rs",
        "attenuo-cli/src/main.rs",
        "attenuo-server/src/rollback.rs",
        "attenuo-server/src/routes/mod.rs",
        "attenuo-server/src/sink/owed.rs",
        "attenuo-server/src/state.rs",
        "attenuo-server/src/tenancy/access.rs",
        "attenuo-server/src/tenancy/cluster_tests/sink_owed_tests.rs",
        "attenuo-server/src/tenancy/digests_tests.rs",
        "attenuo-server/src/tenancy/held.rs",
        "attenuo-server/src/tenancy/held_tests.rs",
        "attenuo-server/src/tenancy/key_reload.rs",
        "attenuo-server/src/tenancy/keys.rs",
        "attenuo-server/src/tenancy/names.rs",
        "attenuo-server/src/tenancy/platform.rs",
        "attenuo-server/src/tenancy/platform_keys.rs",
        "attenuo-server/src/tenancy/platform_tests.rs",
        "attenuo-server/src/tenancy/workers.rs",
    ];
    let defined = |(f, _): &(String, usize)| !ALLOWED.contains(&f.as_str());
    let constructor = named_in_code_where("platform", path_end);
    let test = named_in_code("is_platform");
    let found: Vec<(String, usize)> = constructor
        .into_iter()
        .chain(test)
        .filter(defined)
        .collect();
    assert!(found.is_empty(), "{found:#?}");
}

/// `stored_chain_tenant` answers the platform tenant for the name `platform`, so it reads only
/// names a store kept or signed: the places below, and no place that reads a request.
#[test]
fn a_stored_chain_name_is_read_only_where_a_store_kept_it() {
    const ALLOWED: &[&str] = &[
        "attenuo-audit/src/chains.rs",
        // The tenant of a key bundle, as the server that wrote the bundle named it. Only the CLI
        // reads one, and holds the name against the tenant it was asked for.
        "attenuo-audit/src/key_bundle.rs",
        "attenuo-audit/src/lib.rs",
        "attenuo-audit/src/postgres/deliveries.rs",
        "attenuo-audit/src/postgres/signer.rs",
        "attenuo-audit/src/postgres/tenant_chain.rs",
        "attenuo-audit/src/sqlite/backup.rs",
        "attenuo-audit/src/sqlite/compact.rs",
        "attenuo-audit/src/sqlite/single_writer.rs",
        "attenuo-audit/src/sqlite/tenant_chain.rs",
        // The items the sink delivered, which name the chain of the checkpoint they carry.
        "attenuo-server/src/state.rs",
    ];
    let found: Vec<(String, usize)> = named_in_code("stored_chain_tenant")
        .into_iter()
        .filter(|(f, _)| !ALLOWED.contains(&f.as_str()))
        .collect();
    assert!(found.is_empty(), "{found:#?}");
}

/// The scan of the test above sees the constructor however it is named: called, passed as a
/// path, spread over lines, through `Self`; and not a field, a module or a string.
#[test]
fn the_platform_scan_sees_every_form_of_the_constructor() {
    let hits = |src: &str| -> usize {
        let l = lex(src).unwrap();
        let code = &l.code;
        let needle = b"platform";
        let mut n = 0;
        let mut from = 0;
        while let Some(k) = code[from..].windows(needle.len()).position(|w| w == needle) {
            let at = from + k;
            from = at + 1;
            let before = at.checked_sub(1).map(|i| code[i]);
            let after = code.get(at + needle.len()).copied();
            if before.is_some_and(ident_byte) || after.is_some_and(ident_byte) {
                continue;
            }
            n += usize::from(path_end(code, at, needle.len()));
        }
        n
    };
    for found in [
        "fn f() { let t = TenantId::platform(); }",
        "fn f() { let t = attenuo_core::TenantId::platform(); }",
        "fn f() { let t = x.map(TenantId::platform); }",
        "fn f() { let g: fn() -> TenantId = TenantId::platform; }",
        "fn f() { let t = TenantId::\n    platform(); }",
        "fn f() { let t = Self::platform(); }",
    ] {
        assert_eq!(hits(found), 1, "{found}");
    }
    for not_found in [
        "fn f() { let platform = 1; s.platform = 2; }",
        "fn f() { crate::platform::run(); }",
        "fn f() { let s = \"TenantId::platform()\"; }",
        "// TenantId::platform()\nfn f() {}",
    ] {
        assert_eq!(hits(not_found), 0, "{not_found}");
    }
}

/// The marker of `attenuo store enable-tenancy` is written only by the command: no server
/// code calls `enable_mark`, so a server never turns tenancy on by itself.
#[test]
fn no_server_code_writes_the_tenancy_marker() {
    let found: Vec<String> = named_in_code("enable_mark")
        .into_iter()
        .map(|(f, _)| f)
        .filter(|f| !f.starts_with("attenuo-audit/src/"))
        .collect();
    assert!(found.is_empty(), "{found:?}");
    // The scan sees the stores' own definitions.
    assert!(named_in_code("enable_mark")
        .iter()
        .any(|(f, _)| f == "attenuo-audit/src/enable.rs"));
}
