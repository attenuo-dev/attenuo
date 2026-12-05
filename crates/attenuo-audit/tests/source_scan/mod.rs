//! The string literals of Rust sources, for the tests that check the SQL in the code
//! (`tests/span_count_writers.rs`, `tests/tenant_sql.rs`).
//!
//! A source is read as text and every string literal (plain, raw and byte) is taken out,
//! with comments and char literals skipped, so that a quote in a comment or a `'"'` cannot
//! hide or fake one. Test code is left out: a module file declared under `#[cfg(test)]` and
//! an inline `#[cfg(test)] mod ... { ... }`.

#![allow(dead_code)]

use std::path::{Path, PathBuf};

pub fn ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

pub fn utf8_len(b: u8) -> usize {
    match b {
        0xF0..=0xFF => 4,
        0xE0..=0xEF => 3,
        0xC0..=0xDF => 2,
        _ => 1,
    }
}

/// What a source is made of: its string literals (start offset, contents as written), and
/// the text with every comment, string and char literal blanked (same offsets), for finding
/// `#[cfg(test)]` modules.
pub struct Lexed {
    pub strings: Vec<(usize, String)>,
    pub code: Vec<u8>,
}

pub fn lex(text: &str) -> Result<Lexed, String> {
    let b = text.as_bytes();
    let mut code = b.to_vec();
    let mut strings = Vec::new();
    let blank = |code: &mut Vec<u8>, from: usize, to: usize| {
        for c in &mut code[from..to] {
            if *c != b'\n' {
                *c = b' ';
            }
        }
    };
    let line = |at: usize| text[..at].matches('\n').count() + 1;
    let mut i = 0;
    while i < b.len() {
        let prev_ident = i > 0 && ident_byte(b[i - 1]);
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let end = text[i..].find('\n').map_or(b.len(), |n| i + n);
                blank(&mut code, i, end);
                i = end;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let (start, mut depth) = (i, 0usize);
                loop {
                    if i + 1 >= b.len() {
                        return Err(format!("comment from line {} never ends", line(start)));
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
                blank(&mut code, start, i);
            }
            // Raw strings: r"..", r#".."#, br#".."#.
            b'r' | b'b' if !prev_ident && raw_start(b, i).is_some() => {
                let (open, hashes) = raw_start(b, i).unwrap_or_default();
                let close = format!("\"{}", "#".repeat(hashes));
                let body = open + 1;
                let end = text[body..]
                    .find(&close)
                    .map(|n| body + n)
                    .ok_or_else(|| format!("raw string from line {} never ends", line(i)))?;
                strings.push((i, text[body..end].to_string()));
                blank(&mut code, i, end + close.len());
                i = end + close.len();
            }
            b'"' => {
                let start = i;
                i += 1;
                loop {
                    match b.get(i) {
                        None => return Err(format!("string from line {} never ends", line(start))),
                        Some(b'\\') => i += 2,
                        Some(b'"') => break,
                        Some(&c) => i += utf8_len(c),
                    }
                }
                strings.push((start, text[start + 1..i].to_string()));
                i += 1;
                blank(&mut code, start, i);
            }
            b'\'' => {
                // A char literal ('x', '\n', '\u{..}', '"'), or a lifetime or label.
                let start = i;
                if b.get(i + 1) == Some(&b'\\') {
                    let end = text[i + 2..]
                        .find('\'')
                        .map(|n| i + 2 + n)
                        .ok_or_else(|| format!("char from line {} never ends", line(start)))?;
                    i = end + 1;
                    blank(&mut code, start, i);
                } else if let Some(&c) = b.get(i + 1) {
                    let after = i + 1 + utf8_len(c);
                    if b.get(after) == Some(&b'\'') {
                        i = after + 1;
                        blank(&mut code, start, i);
                    } else {
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            }
            c => i += utf8_len(c),
        }
    }
    Ok(Lexed { strings, code })
}

/// At `i`, the start of a raw string: the offset of its opening quote and its `#` count.
pub fn raw_start(b: &[u8], i: usize) -> Option<(usize, usize)> {
    let mut j = i;
    if b[j] == b'b' {
        j += 1;
    }
    if b.get(j) != Some(&b'r') {
        return None;
    }
    j += 1;
    let mut hashes = 0;
    while b.get(j) == Some(&b'#') {
        hashes += 1;
        j += 1;
    }
    (b.get(j) == Some(&b'"')).then_some((j, hashes))
}

/// The byte ranges of `#[cfg(test)]` inline modules in the blanked code, and the names of the
/// module files declared under `#[cfg(test)]` (`mod tests;`).
pub fn test_code(code: &[u8]) -> (Vec<(usize, usize)>, Vec<String>) {
    let text = String::from_utf8_lossy(code);
    let mut ranges = Vec::new();
    let mut files = Vec::new();
    let mut from = 0;
    while let Some(n) = text[from..].find("#[cfg(test)]") {
        let at = from + n;
        let rest = text[at + "#[cfg(test)]".len()..].trim_start();
        from = at + 1;
        let Some(after_mod) = rest
            .strip_prefix("pub(crate) mod ")
            .or_else(|| rest.strip_prefix("mod "))
        else {
            continue;
        };
        let name: String = after_mod
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let tail = after_mod[name.len()..].trim_start();
        if tail.starts_with(';') {
            files.push(name);
            continue;
        }
        if !tail.starts_with('{') {
            continue;
        }
        let open = text.len() - tail.len();
        let mut depth = 0usize;
        let mut end = text.len();
        for (k, c) in text[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + k + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        ranges.push((at, end));
    }
    (ranges, files)
}

/// Every literal of the non-test code of `files` for which `keep` holds:
/// `(file, line, literal)`.
pub fn literals(
    files: &[(String, String)],
    keep: impl Fn(&str) -> bool,
) -> Result<Vec<(String, usize, String)>, String> {
    let mut test_files: Vec<String> = Vec::new();
    let mut lexed = Vec::new();
    for (name, text) in files {
        let l = lex(text).map_err(|e| format!("{name}: {e}"))?;
        let (_, declared) = test_code(&l.code);
        let dir = Path::new(name)
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        // `mod x;` in `a.rs` is `a/x.rs`; in `a/mod.rs` or `lib.rs` it is next to it.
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
        lexed.push((name.clone(), text.clone(), l));
    }
    let mut out = Vec::new();
    for (name, text, l) in lexed {
        if test_files.contains(&name) {
            continue;
        }
        let (ranges, _) = test_code(&l.code);
        for (at, s) in l.strings {
            if ranges.iter().any(|&(a, e)| at >= a && at < e) || !keep(&s) {
                continue;
            }
            out.push((name.clone(), text[..at].matches('\n').count() + 1, s));
        }
    }
    Ok(out)
}

pub fn sources(dir: &Path, root: &Path, out: &mut Vec<(String, String)>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            sources(&p, root, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            let name = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.push((name, std::fs::read_to_string(&p).unwrap()));
        }
    }
}

/// Every `crates/*/src` of the workspace, as `(path under crates, text)`.
pub fn workspace_sources() -> Vec<(String, String)> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the crate sits in crates/")
        .to_path_buf();
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(&crates)
        .unwrap()
        .map(|e| e.unwrap().path().join("src"))
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    let mut files = Vec::new();
    for dir in dirs {
        sources(&dir, &crates, &mut files);
    }
    files
}
