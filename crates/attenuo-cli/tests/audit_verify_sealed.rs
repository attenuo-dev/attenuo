//! `attenuo audit verify --file` on exports that hold sealed entries (the golden files of
//! `testdata/sealed-logs/`), without any key: what it says, in text and in `--json`, and its
//! exit code.

mod common;

use std::path::PathBuf;
use std::process::Output;

use common::attenuo;
use serde_json::Value;

fn golden(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/sealed-logs")
        .join(name)
}

fn verify(files: &[&str], extra: &[&str]) -> Output {
    let mut c = attenuo();
    c.args(["audit", "verify", "--jwks"])
        .arg(golden("jwks.json"));
    for f in files {
        c.arg("--file").arg(golden(f));
    }
    c.args(extra).output().unwrap()
}

fn text(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

/// An OK says how many entries are sealed and that what is sealed in them was not checked; a
/// log with none says nothing of it.
#[test]
fn a_sealed_log_verifies_and_the_answer_names_its_sealed_entries() {
    let line = |n: u64| {
        format!(
            "sealed entries: {n}. Their hashes, links and clear headers were checked, not what \
             is sealed in them: that needs the key\n"
        )
    };
    let out = verify(&["sealed.jsonl"], &[]);
    let stdout = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(
        stdout.contains("audit chain OK: 11 entries verified\n"),
        "{stdout}"
    );
    assert!(stdout.contains(&line(4)), "{stdout}");

    let out = verify(&["tenant-sealed.jsonl"], &["--tenant", "acme"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(text(&out).contains(&line(2)), "{}", text(&out));

    let out = verify(&["sealed.jsonl"], &["--json"]);
    let v: Value = serde_json::from_str(&text(&out)).unwrap();
    assert_eq!((&v["ok"], &v["sealed_entries"]), (&true.into(), &4.into()));

    let out = verify(&["sealed-archive.jsonl", "sealed-pruned.jsonl"], &[]);
    let stdout = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(
        stdout.contains(&line(1)) && stdout.contains(&line(3)),
        "{stdout}"
    );
}

/// A clear entry after a sealed one is the first break, with exit code 2.
#[test]
fn a_clear_entry_after_a_sealed_one_fails() {
    let out = verify(&["clear-after-sealed.jsonl"], &["--json"]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    let v: Value = serde_json::from_str(&text(&out)).unwrap();
    assert_eq!((&v["ok"], &v["first_bad_seq"]), (&false.into(), &12.into()));
}

/// A list written as the text of it, in the member `serde_json` keeps for unparsed JSON, is not
/// read as that list: the file is refused.
#[test]
fn a_member_reserved_by_the_json_library_is_refused() {
    let log = std::fs::read_to_string(golden("sealed.jsonl")).unwrap();
    let from = r#""leases":["lease-1","lease-2"]"#;
    let to = r#""leases":{"$serde_json::private::RawValue":"[\"lease-1\",\"lease-2\"]"}"#;
    assert!(log.contains(from));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("export.jsonl");
    std::fs::write(&path, log.replacen(from, to, 1)).unwrap();
    let out = verify(&[path.to_str().unwrap()], &[]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(said.contains("reserved member"), "{said}");
}
