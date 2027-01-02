//! The server reaches its stores only through the store traits (`attenuo_audit::AuditStore`
//! and `attenuo_audit::ServerStore`), so that a second backend can be added behind them. The
//! two SQLite types, `SqliteAudit` and `SqliteLeaseStore`, may be named in `src/state.rs`,
//! which opens the stores, and in unit tests; any other file of `src` that names one fails.
//! Code outside `state.rs` and the unit tests may not downcast or name `Any` either, since
//! that is the way back from a trait object to the SQLite type.
//!
//! The sources are read as text. The module tree is walked from `src/lib.rs` and
//! `src/main.rs`: a module declared under `#[cfg(test)]`, inline or in a file of its own, is
//! test code and is left out, with every module inside it. Nothing is skipped for its file
//! name. A file that no module declares is searched as code. Comments, strings, raw strings
//! and char literals are read as such, so that a quote or a brace in one of them cannot hide
//! code; a file that ends inside one, or with a brace left open, fails.
//!
//! The test hooks that `attenuo-audit` gates behind its `testing` feature (`with_connection`,
//! `as_any` and the others on `dyn AuditStore` and `dyn ServerStore`) are not text this test
//! looks for. `cargo test` and `cargo clippy --all-targets` build the server's library with
//! its dev-dependencies, which turn `testing` on, so they would accept a call of one from
//! production code, and `cargo doc` does not check function bodies. CI stops such a call in
//! the `fuzz-check` job (`cargo check --manifest-path fuzz/Cargo.toml`), which builds the
//! server's library without its dev-dependencies, where those hooks do not exist; so does
//! `cargo check -p attenuo-server --lib` locally.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

/// The concrete SQLite store types.
const TYPES: &[&str] = &["SqliteAudit", "SqliteLeaseStore"];

/// The one file of `src` that may name them.
const ALLOWED: &str = "state.rs";

/// The downcasts outside `state.rs` that are not on a store: the file and the exact text.
/// `tls.rs` reads the kind of a rustls error out of an `std::io::Error`; `tenancy/egress.rs`
/// finds the egress rule's refusal in the source chain of an HTTP client's error;
/// `tenancy/platform.rs` tells the refusal of a key another chain holds, and a refusal of the
/// tenancy rules, from a store fault;
/// `token_endpoint.rs` finds in an HTTP client's error that the answer was not HTTP;
/// `external_signer/mod.rs` reads the kind of a key service's error.
const ALLOWED_DOWNCASTS: &[(&str, &str)] = &[
    ("tls.rs", "i.downcast_ref::<E>()"),
    ("tenancy/egress.rs", "err.downcast_ref::<EgressRefused>()"),
    ("tenancy/platform.rs", "e.downcast_ref::<KeyShared>()"),
    ("tenancy/platform.rs", "e.downcast_ref::<Refusal>()"),
    ("token_endpoint.rs", "e.downcast_ref::<hyper::Error>()"),
    ("external_signer/mod.rs", "e.downcast_ref::<KeyNotRead>()"),
    ("external_signer/mod.rs", "e.downcast_ref::<TokenError>()"),
];

// ---------------------------------------------------------------------------------------
// The lexer.

fn ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

/// The length in bytes of the UTF-8 character that starts with `b`.
fn utf8_len(b: u8) -> usize {
    match b {
        0xF0..=0xFF => 4,
        0xE0..=0xEF => 3,
        0xC0..=0xDF => 2,
        _ => 1,
    }
}

/// `text` with every comment, string, raw string and char literal replaced by spaces (new
/// lines kept), so that what is left is code only, at the same byte offsets. An error when
/// the text ends inside one of them.
fn code_mask(text: &str) -> Result<Vec<u8>, String> {
    let b = text.as_bytes();
    let mut out = b.to_vec();
    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        for c in &mut out[from..to] {
            if *c != b'\n' {
                *c = b' ';
            }
        }
    };
    let line_of = |at: usize| text[..at].matches('\n').count() + 1;
    let mut i = 0;
    while i < b.len() {
        let prev_ident = i > 0 && ident_byte(b[i - 1]);
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let end = text[i..].find('\n').map_or(b.len(), |n| i + n);
                blank(&mut out, i, end);
                i = end;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let (start, mut depth) = (i, 0usize);
                loop {
                    if i + 1 >= b.len() {
                        return Err(format!(
                            "line {}: the file ends inside a block comment",
                            line_of(start)
                        ));
                    }
                    if b[i] == b'/' && b[i + 1] == b'*' {
                        depth += 1;
                        i += 2;
                    } else if b[i] == b'*' && b[i + 1] == b'/' {
                        depth -= 1;
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                blank(&mut out, start, i);
            }
            // A raw string: `r"`, `r#"`, `br#"`, `cr#"`, with the `r` not inside a longer name.
            b'r' if (!prev_ident
                || (i >= 1
                    && matches!(b[i - 1], b'b' | b'c')
                    && (i < 2 || !ident_byte(b[i - 2]))))
                && {
                    let hashes = b[i + 1..].iter().take_while(|&&c| c == b'#').count();
                    b.get(i + 1 + hashes) == Some(&b'"')
                } =>
            {
                let start = i;
                let hashes = b[i + 1..].iter().take_while(|&&c| c == b'#').count();
                let close = format!("\"{}", "#".repeat(hashes));
                let body = i + 2 + hashes;
                let Some(n) = text[body..].find(&close) else {
                    return Err(format!(
                        "line {}: the file ends inside a raw string",
                        line_of(start)
                    ));
                };
                i = body + n + close.len();
                blank(&mut out, start, i);
            }
            b'"' => {
                let start = i;
                i += 1;
                loop {
                    match b.get(i) {
                        None => {
                            return Err(format!(
                                "line {}: the file ends inside a string",
                                line_of(start)
                            ))
                        }
                        Some(b'\\') => i += 2,
                        Some(b'"') => {
                            i += 1;
                            break;
                        }
                        Some(_) => i += 1,
                    }
                }
                blank(&mut out, start, i);
            }
            b'\'' => {
                // A char literal (`'x'`, `'\n'`, `'\u{7f}'`, `'"'`) or a lifetime (`'a`).
                let start = i;
                if b.get(i + 1) == Some(&b'\\') {
                    let Some(n) = text[i + 3..].find('\'') else {
                        return Err(format!(
                            "line {}: the file ends inside a char literal",
                            line_of(start)
                        ));
                    };
                    i = i + 3 + n + 1;
                    blank(&mut out, start, i);
                } else if let Some(&c) = b.get(i + 1) {
                    let after = i + 1 + utf8_len(c);
                    if c != b'\'' && b.get(after) == Some(&b'\'') {
                        i = after + 1;
                        blank(&mut out, start, i);
                    } else {
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------
// The module tree.

/// The searched files and the files left out as test modules.
#[derive(Default)]
struct Tree {
    searched: Vec<(PathBuf, String)>,
    test_files: BTreeSet<PathBuf>,
}

/// A `mod` item found in the code mask.
struct ModItem {
    /// Where its attributes start.
    start: usize,
    name: String,
    /// `Some((open, close))` for an inline module, `None` for `mod name;`.
    body: Option<(usize, usize)>,
    /// The byte after the item.
    end: usize,
    is_test: bool,
    path_attr: Option<String>,
}

fn skip_ws_back(mask: &[u8], mut at: usize) -> usize {
    while at > 0 && mask[at - 1].is_ascii_whitespace() {
        at -= 1;
    }
    at
}

/// The bracket that opens the one that closes at `close`, searching backwards.
fn open_of(mask: &[u8], close: usize, open: u8, shut: u8) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = close + 1;
    while i > 0 {
        i -= 1;
        if mask[i] == shut {
            depth += 1;
        } else if mask[i] == open {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

/// The brace that closes the one that opens at `open`.
fn close_of(mask: &[u8], open: usize, limit: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (i, &c) in mask.iter().enumerate().take(limit).skip(open) {
        if c == b'{' {
            depth += 1;
        } else if c == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

/// The next `mod` item at or after `from`, before `limit`.
fn next_mod(text: &str, mask: &[u8], from: usize, limit: usize) -> Result<Option<ModItem>, String> {
    let line_of = |at: usize| text[..at].matches('\n').count() + 1;
    let mut i = from;
    while i + 3 <= limit {
        let word = &mask[i..i + 3] == b"mod"
            && (i == 0 || !ident_byte(mask[i - 1]))
            && mask.get(i + 3).is_some_and(|c| c.is_ascii_whitespace());
        if !word {
            i += 1;
            continue;
        }
        // The name, then `;` or `{`.
        let mut j = i + 3;
        while mask[j].is_ascii_whitespace() {
            j += 1;
        }
        let name_start = j;
        while j < limit && (ident_byte(mask[j]) || mask[j] == b'#') {
            j += 1;
        }
        let name = text[name_start..j].trim_start_matches("r#").to_owned();
        while j < limit && mask[j].is_ascii_whitespace() {
            j += 1;
        }
        let (body, end) = match mask.get(j) {
            Some(b';') => (None, j + 1),
            Some(b'{') => {
                let close = close_of(mask, j, limit).ok_or_else(|| {
                    format!(
                        "line {}: the module `{name}` has no closing brace",
                        line_of(i)
                    )
                })?;
                (Some((j, close)), close + 1)
            }
            _ => {
                return Err(format!(
                    "line {}: `mod` is not followed by a module",
                    line_of(i)
                ))
            }
        };
        // Back over the visibility and the attributes.
        let mut start = skip_ws_back(mask, i);
        let is_pub = |at: usize| at >= 3 && &mask[at - 3..at] == b"pub";
        if start > 0 && mask[start - 1] == b')' {
            // `pub(crate)`, `pub(super)`, `pub(in path)`.
            if let Some(open) = open_of(mask, start - 1, b'(', b')') {
                let before = skip_ws_back(mask, open);
                if is_pub(before) {
                    start = before;
                }
            }
        }
        if is_pub(start) {
            start -= 3;
        }
        let (mut is_test, mut path_attr) = (false, None);
        loop {
            let at = skip_ws_back(mask, start);
            if at == 0 || mask[at - 1] != b']' {
                break;
            }
            let open = open_of(mask, at - 1, b'[', b']')
                .ok_or_else(|| format!("line {}: unbalanced brackets", line_of(i)))?;
            if open == 0 || mask[open - 1] != b'#' {
                break;
            }
            let attr: String = text[open - 1..at]
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if attr == "#[cfg(test)]" {
                is_test = true;
            } else if let Some(rest) = attr.strip_prefix("#[path=\"") {
                path_attr = Some(rest.trim_end_matches("\"]").to_owned());
            }
            start = open - 1;
        }
        return Ok(Some(ModItem {
            start,
            name,
            body,
            end,
            is_test,
            path_attr,
        }));
    }
    Ok(None)
}

/// `text[from..limit]` without its test modules, visiting the module files it declares.
/// `dir` is where the files of its child modules are.
#[allow(clippy::too_many_arguments)]
fn visit_items(
    file: &Path,
    text: &str,
    mask: &[u8],
    from: usize,
    limit: usize,
    dir: &Path,
    in_test: bool,
    tree: &mut Tree,
) -> Result<String, String> {
    let mut out = String::new();
    let mut pos = from;
    while let Some(m) = next_mod(text, mask, pos, limit)? {
        let test = in_test || m.is_test;
        let cut = m.is_test && !in_test;
        match m.body {
            None => {
                let child = match &m.path_attr {
                    Some(p) => resolved(file.parent().unwrap(), p),
                    None => {
                        let flat = dir.join(format!("{}.rs", m.name));
                        if flat.exists() {
                            flat
                        } else {
                            dir.join(&m.name).join("mod.rs")
                        }
                    }
                };
                visit_file(&child, test, tree)?;
                out.push_str(&text[pos..if cut { m.start } else { m.end }]);
            }
            Some((open, close)) => {
                let inner = visit_items(
                    file,
                    text,
                    mask,
                    open + 1,
                    close,
                    &dir.join(&m.name),
                    test,
                    tree,
                )?;
                if cut {
                    out.push_str(&text[pos..m.start]);
                } else {
                    out.push_str(&text[pos..=open]);
                    out.push_str(&inner);
                    out.push('}');
                }
            }
        }
        pos = m.end;
    }
    out.push_str(&text[pos..limit]);
    Ok(out)
}

/// The file that `path` of a `#[path]` names from `dir`, with its `..` resolved, so that it is
/// the same file as the one found by walking the tree.
fn resolved(dir: &Path, path: &str) -> PathBuf {
    let mut file = dir.to_path_buf();
    for part in Path::new(path).components() {
        match part {
            Component::ParentDir => {
                file.pop();
            }
            part => file.push(part),
        }
    }
    file
}

/// The directory of the files of the child modules of `file`.
fn child_dir(file: &Path) -> PathBuf {
    let name = file.file_name().unwrap().to_string_lossy();
    let parent = file.parent().unwrap();
    if matches!(&*name, "lib.rs" | "main.rs" | "mod.rs") {
        parent.to_path_buf()
    } else {
        parent.join(file.file_stem().unwrap())
    }
}

/// Visit one source file: left out when `in_test`, else searched without its test modules.
fn visit_file(file: &Path, in_test: bool, tree: &mut Tree) -> Result<(), String> {
    let text = std::fs::read_to_string(file)
        .map_err(|e| format!("{}: cannot be read: {e}", file.display()))?;
    visit_text(file, &text, in_test, tree)
}

fn visit_text(file: &Path, text: &str, in_test: bool, tree: &mut Tree) -> Result<(), String> {
    let at = |e: String| format!("{}: {e}", file.display());
    let mask = code_mask(text).map_err(at)?;
    let mut depth = 0i64;
    for &c in &mask {
        match c {
            b'{' => depth += 1,
            b'}' => depth -= 1,
            _ => {}
        }
        if depth < 0 {
            return Err(at("a brace closes that was not opened".into()));
        }
    }
    if depth != 0 {
        return Err(at(format!("the scan ends with {depth} braces open")));
    }
    if in_test {
        tree.test_files.insert(file.to_path_buf());
    }
    let kept = visit_items(
        file,
        text,
        &mask,
        0,
        text.len(),
        &child_dir(file),
        in_test,
        tree,
    )
    .map_err(|e| if e.contains(".rs:") { e } else { at(e) })?;
    if !in_test {
        if kept.contains("#[test]") || kept.contains("#[tokio::test") {
            return Err(at(
                "a unit test is left outside the #[cfg(test)] modules".into()
            ));
        }
        tree.searched.push((file.to_path_buf(), kept));
    }
    Ok(())
}

/// Walk `src` from its crate roots; every `.rs` file no module declares is searched too.
fn walk(src: &Path) -> Result<Tree, String> {
    let mut tree = Tree::default();
    for root in ["lib.rs", "main.rs"] {
        let p = src.join(root);
        if p.exists() {
            visit_file(&p, false, &mut tree)?;
        }
    }
    let mut stack = vec![src.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).map_err(|e| e.to_string())? {
            let p = entry.map_err(|e| e.to_string())?.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|e| e == "rs")
                && !tree.test_files.contains(&p)
                && !tree.searched.iter().any(|(s, _)| *s == p)
            {
                visit_file(&p, false, &mut tree)?;
            }
        }
    }
    tree.searched.sort();
    Ok(tree)
}

// ---------------------------------------------------------------------------------------
// The checks.

/// Whether `text` names `word` as a whole word.
fn names(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(at, _)| {
        let before = text[..at].bytes().next_back();
        let after = text[at + word.len()..].bytes().next();
        !before.is_some_and(ident_byte) && !after.is_some_and(ident_byte)
    })
}

/// Whether `text` holds `dyn` followed by `Any` (as `Any`, `std::any::Any` or
/// `core::any::Any`), whatever the white space between.
fn names_dyn_any(text: &str) -> bool {
    let squeezed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    [
        "dyn Any",
        "dyn std::any::Any",
        "dyn core::any::Any",
        "dyn ::std::any::Any",
    ]
    .iter()
    .any(|p| names(&squeezed, p))
}

/// What file `rel` (searched text `text`) does that it may not.
fn findings(rel: &Path, text: &str) -> Vec<String> {
    let mut found = Vec::new();
    if rel == Path::new(ALLOWED) {
        return found;
    }
    for ty in TYPES {
        if names(text, ty) {
            found.push(format!("{}: names {ty}", rel.display()));
        }
    }
    let mut rest = text.to_owned();
    for (file, allowed) in ALLOWED_DOWNCASTS {
        if rel == Path::new(file) {
            rest = rest.replacen(allowed, "", 1);
        }
    }
    if rest.contains("downcast") {
        found.push(format!("{}: downcasts", rel.display()));
    }
    if names_dyn_any(text) || text.contains("std::any") || text.contains("core::any") {
        found.push(format!("{}: names Any", rel.display()));
    }
    found
}

/// Every finding of the tree under `src`.
fn check_tree(src: &Path) -> Result<(Tree, Vec<String>), String> {
    let tree = walk(src)?;
    let mut found = Vec::new();
    for (path, text) in &tree.searched {
        found.extend(findings(path.strip_prefix(src).unwrap(), text));
    }
    Ok((tree, found))
}

#[test]
fn the_sqlite_store_types_are_named_only_where_the_stores_are_opened() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let (tree, found) = check_tree(&src).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        tree.searched.len() > 50,
        "found only {} files under src",
        tree.searched.len()
    );
    assert!(
        tree.test_files.len() >= 6,
        "found only {} test module files under src",
        tree.test_files.len()
    );
    assert!(
        found.is_empty(),
        "these files reach a SQLite store type; use the store traits instead:\n{}",
        found.join("\n")
    );
    // The check is not empty: the file that opens the stores names both.
    let state = &tree
        .searched
        .iter()
        .find(|(p, _)| p.strip_prefix(&src).unwrap() == Path::new(ALLOWED))
        .expect("src/state.rs")
        .1;
    for ty in TYPES {
        assert!(names(state, ty), "src/{ALLOWED} no longer names {ty}");
    }
}

// ---------------------------------------------------------------------------------------
// The scanner's own tests, on small sources.

/// A scratch `src` with the given files.
fn scratch(name: &str, files: &[(&str, &str)]) -> PathBuf {
    let src = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("store_traits")
        .join(name)
        .join("src");
    let _ = std::fs::remove_dir_all(&src);
    for (path, text) in files {
        let p = src.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    src
}

fn check(name: &str, files: &[(&str, &str)]) -> Result<Vec<String>, String> {
    check_tree(&scratch(name, files)).map(|(_, found)| found)
}

/// Already caught: a type named in production code.
#[test]
fn scanner_finds_a_type_named_in_code() {
    let found = check("named", &[("lib.rs", "fn f(_: &SqliteAudit) {}\n")]).unwrap();
    assert_eq!(found, ["lib.rs: names SqliteAudit"]);
}

/// Already caught: a type named after a test module, which is cut out alone.
#[test]
fn scanner_finds_a_type_named_after_a_test_module() {
    let lib = "#[cfg(test)]\nmod tests {\n    fn t(_: &SqliteAudit) {}\n}\n\
               fn f(_: &SqliteLeaseStore) {}\n";
    let found = check("after", &[("lib.rs", lib)]).unwrap();
    assert_eq!(found, ["lib.rs: names SqliteLeaseStore"]);
}

/// Got through before: a double quote in a comment of a test module put the old scanner in
/// a string, and it dropped the rest of the file.
#[test]
fn scanner_is_not_fooled_by_a_quote_in_a_comment() {
    let lib = "#[cfg(test)]\nmod tests {\n    // a 3.5\" disk\n    fn t() {}\n}\n\
               fn f(_: &SqliteAudit) {}\n";
    let found = check("quote", &[("lib.rs", lib)]).unwrap();
    assert_eq!(found, ["lib.rs: names SqliteAudit"]);
    // Nor by braces and quotes in a block comment, a raw string or a char literal.
    let lib = "#[cfg(test)]\nmod tests {\n    /* } \" /* nested } */ */\n    \
               const R: &str = r#\"}\"\"#;\n    const C: char = '}';\n    \
               const Q: char = '\"';\n    \
               fn t<'a>(_: &'a str) {}\n}\nfn f(_: &SqliteAudit) {}\n";
    let found = check("literals", &[("lib.rs", lib)]).unwrap();
    assert_eq!(found, ["lib.rs: names SqliteAudit"]);
}

/// Got through before: a file named `tests.rs` was skipped for its name alone.
#[test]
fn scanner_skips_a_file_only_when_its_module_is_a_test_module() {
    let files = [
        ("lib.rs", "mod tests;\n#[cfg(test)]\nmod real_tests;\n"),
        ("tests.rs", "fn f(_: &SqliteAudit) {}\n"),
        ("real_tests.rs", "fn t(_: &SqliteAudit) {}\nmod inner;\n"),
        ("real_tests/inner.rs", "fn u(_: &SqliteLeaseStore) {}\n"),
    ];
    let found = check("names", &files).unwrap();
    assert_eq!(found, ["tests.rs: names SqliteAudit"]);
    // A `*_tests.rs` file no module declares is searched as well.
    let files = [
        ("lib.rs", "pub fn f() {}\n"),
        ("orphan_tests.rs", "fn f(_: &SqliteAudit) {}\n"),
    ];
    let found = check("orphan", &files).unwrap();
    assert_eq!(found, ["orphan_tests.rs: names SqliteAudit"]);
}

/// A file in a directory above, named by `#[path]`, is the module that declares it: left out when
/// that is a test module, and searched once when it is not.
#[test]
fn scanner_follows_a_path_to_a_directory_above() {
    let inner = "#[cfg(test)]\n#[path = \"../above_tests.rs\"]\nmod above;\n\
                 #[path = \"../shared.rs\"]\nmod shared;\n";
    let files = [
        ("lib.rs", "mod routes;\n"),
        ("routes/mod.rs", "mod inner;\n"),
        ("routes/inner.rs", inner),
        ("above_tests.rs", "#[test]\nfn t(_: &SqliteAudit) {}\n"),
        ("shared.rs", "fn f(_: &SqliteLeaseStore) {}\n"),
    ];
    let found = check("above", &files).unwrap();
    assert_eq!(found, ["shared.rs: names SqliteLeaseStore"]);
}

/// Got through before: a downcast through `Any` reached the SQLite type without naming it
/// outside `state.rs`.
#[test]
fn scanner_finds_a_downcast_and_any() {
    let lib = "fn f(s: &dyn AuditStore) {\n    let a: &dyn  Any = s;\n    \
               let _ = a.downcast_ref::<Alias>();\n}\n";
    let found = check("downcast", &[("lib.rs", lib)]).unwrap();
    assert_eq!(found, ["lib.rs: downcasts", "lib.rs: names Any"]);
    let lib = "use std::any::Any as A;\nfn f(s: &dyn A) {}\n";
    let found = check("any_alias", &[("lib.rs", lib)]).unwrap();
    assert_eq!(found, ["lib.rs: names Any"]);
    // `state.rs`, which opens the stores, may.
    let files = [("lib.rs", "mod state;\n"), ("state.rs", lib)];
    assert_eq!(check("any_state", &files).unwrap(), Vec::<String>::new());
}

/// A file that ends inside a string or a comment, or with a brace open, fails.
#[test]
fn scanner_fails_on_a_file_it_cannot_follow() {
    for (name, lib, want) in [
        ("string", "fn f() { let s = \"open; }\n", "inside a string"),
        ("comment", "fn f() {}\n/* open\n", "inside a block comment"),
        (
            "raw",
            "const R: &str = r#\"open\";\n",
            "inside a raw string",
        ),
        (
            "brace",
            "#[cfg(test)]\nmod tests {\n    fn t() {\n}\n",
            "braces open",
        ),
        ("extra", "fn f() {}\n}\n", "closes that was not opened"),
    ] {
        let err = check(name, &[("lib.rs", lib)]).unwrap_err();
        assert!(err.contains(want), "{name}: {err}");
    }
}

/// A unit test outside a `#[cfg(test)]` module fails, so that no test code is searched as
/// if it were production code, or the other way round.
#[test]
fn scanner_fails_on_a_unit_test_outside_a_test_module() {
    let lib = "#[cfg(test)]\nmod tests {}\n#[test]\nfn t() {}\n";
    let err = check("loose", &[("lib.rs", lib)]).unwrap_err();
    assert!(err.contains("unit test is left"), "{err}");
}
