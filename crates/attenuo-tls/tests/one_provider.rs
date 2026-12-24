//! Every TLS connection of the workspace gets its cryptography from this crate: no other code
//! makes an HTTP client or a rustls provider of its own.

use std::path::{Path, PathBuf};

/// What only `attenuo-tls` may use.
const REFUSED: [&str; 11] = [
    "reqwest::Client::new",
    "reqwest::Client::builder",
    "reqwest::Client::default",
    "reqwest::ClientBuilder::new",
    "reqwest::ClientBuilder::default",
    " ClientBuilder::new",
    "(ClientBuilder::new",
    "reqwest::get(",
    "reqwest::blocking",
    "rustls::crypto::ring",
    "rustls::crypto::aws_lc_rs",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The lines of `text` outside comments and outside `#[cfg(test)]` items that start at the
/// margin (a test module, a `use`, a function), whose end is a closing brace or a `;` there.
fn shipped(text: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut in_test = false;
    for (i, line) in text.lines().enumerate() {
        if line == "#[cfg(test)]" {
            in_test = true;
            continue;
        }
        if in_test {
            let one_line = !line.starts_with([' ', '}', '#', '/']) && line.ends_with(';');
            if line.starts_with('}') || one_line {
                in_test = false;
            }
            continue;
        }
        if !line.trim_start().starts_with("//") {
            out.push((i + 1, line));
        }
    }
    out
}

#[test]
fn no_other_code_makes_a_client_or_a_provider() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut found = Vec::new();
    let mut builders = 0;
    for entry in std::fs::read_dir(crates).unwrap() {
        let dir = entry.unwrap().path();
        if dir.ends_with("attenuo-tls") || !dir.join("src").is_dir() {
            continue;
        }
        let mut files = Vec::new();
        rust_files(&dir.join("src"), &mut files);
        for file in files {
            let name = file.file_name().unwrap().to_str().unwrap();
            if name == "tests.rs" || name.ends_with("_tests.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&file).unwrap();
            for (n, line) in shipped(&text) {
                builders += usize::from(line.contains("attenuo_tls::http_client_builder()"));
                if REFUSED.iter().any(|r| line.contains(r)) {
                    found.push(format!("{}:{n}: {}", file.display(), line.trim()));
                }
            }
        }
    }
    assert!(
        found.is_empty(),
        "use attenuo_tls::http_client_builder or attenuo_tls::provider:\n{}",
        found.join("\n")
    );
    // The scan reads the code it is meant to read.
    assert!(builders >= 15, "{builders}");
}

#[test]
fn the_scan_leaves_out_tests_and_comments_only() {
    let text = "a\n// b\n#[cfg(test)]\nuse c;\nd\n#[cfg(test)]\nmod t {\n    e\n}\nf\n";
    let lines: Vec<&str> = shipped(text).into_iter().map(|(_, l)| l).collect();
    assert_eq!(lines, ["a", "d", "f"]);
}
