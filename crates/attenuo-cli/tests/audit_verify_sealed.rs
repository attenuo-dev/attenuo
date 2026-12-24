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

/// The same after the record that encryption was turned on or the one of a key, before any entry
/// is sealed: in one file, in the log after a prune, and in a later file.
#[test]
fn a_clear_entry_after_encryption_was_turned_on_fails() {
    for (file, seq) in [
        ("clear-after-enable.jsonl", 3),
        ("clear-after-data-key-record.jsonl", 4),
        ("clear-after-index-key-record.jsonl", 3),
        ("enabled-pruned-then-clear-after-a-key.jsonl", 4),
    ] {
        let out = verify(&[file], &["--json"]);
        assert_eq!(out.status.code(), Some(2), "{file}: {}", text(&out));
        let v: Value = serde_json::from_str(&text(&out)).unwrap();
        assert_eq!(
            (&v["ok"], &v["first_bad_seq"]),
            (&false.into(), &seq.into())
        );
    }
    let archive = "enabled-archive.jsonl";
    for good in [vec!["enabled.jsonl"], vec![archive, "enabled-pruned.jsonl"]] {
        let out = verify(&good, &[]);
        assert_eq!(out.status.code(), Some(0), "{good:?}: {}", text(&out));
    }
    let out = verify(&[archive, "enabled-pruned-then-clear.jsonl"], &[]);
    let stdout = text(&out);
    assert_eq!(out.status.code(), Some(2), "{stdout}");
    let line = stdout
        .lines()
        .find(|l| l.starts_with("files do NOT link: "))
        .unwrap_or_else(|| panic!("no such line in {stdout}"));
    assert!(
        line.ends_with("the later file's entry at seq 3 is in the clear"),
        "{line}"
    );
}

/// The files of `acme`'s chain, imported from an encrypted source through seq `through`, checked
/// with the tenant's keys and those of the source.
fn verify_imported(files: &[&str], through: u64, extra: &[&str]) -> Output {
    let mut c = attenuo();
    c.args(["audit", "verify", "--tenant", "acme", "--jwks"])
        .arg(golden("imported-jwks.json"))
        .arg("--source-jwks")
        .arg(golden("jwks.json"))
        .args(["--imported-through", &through.to_string()]);
    for f in files {
        c.arg("--file").arg(golden(f));
    }
    c.args(extra).output().unwrap()
}

/// In a tenant's chain that was imported from an encrypted source, clear entries may follow the
/// source's sealed ones from the tenant's `tenant.import` record on, up to the tenant's own first
/// key: in one file, and in the archive and the log after the tenant's prune.
#[test]
fn an_imported_chain_of_an_encrypted_source_verifies() {
    for (files, through) in [
        (&["imported-sealed.jsonl"][..], 5),
        (
            &[
                "imported-sealed-archive.jsonl",
                "imported-sealed-pruned.jsonl",
            ],
            5,
        ),
        (&["imported-after-enable.jsonl"], 2),
        (&["imported-pruned-source.jsonl"], 7),
        (&["imported-enable-in-own-section.jsonl"], 5),
    ] {
        let out = verify_imported(files, through, &[]);
        assert_eq!(out.status.code(), Some(0), "{files:?}: {}", text(&out));
    }
}

/// Every other clear entry after a sealed one, or after the record of a key, is the first break of
/// such a chain, with exit code 2.
#[test]
fn a_clear_entry_in_an_imported_chain_fails_elsewhere() {
    for (file, through, seq) in [
        ("imported-clear-in-section.jsonl", 6, 6),
        ("imported-pruned-source-clear-in-section.jsonl", 8, 8),
        ("imported-clear-after-own-key.jsonl", 5, 8),
        ("imported-clear-after-own-sealed.jsonl", 5, 13),
        ("imported-twice.jsonl", 5, 13),
    ] {
        let out = verify_imported(&[file], through, &["--json"]);
        assert_eq!(out.status.code(), Some(2), "{file}: {}", text(&out));
        let v: Value = serde_json::from_str(&text(&out)).unwrap();
        assert_eq!(
            (&v["ok"], &v["first_bad_seq"]),
            (&false.into(), &seq.into()),
            "{file}"
        );
    }
    // Another record where the tenant's own rows start: the form in the header is not the chain's.
    let out = verify_imported(&["imported-other-record.jsonl"], 5, &[]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(said.contains("tenant.import"), "{said}");
}

/// A sealed record that is in one file twice fails at the second entry, and the answer says why
/// in text; the report of `--json` has the seq.
#[test]
fn a_sealed_record_twice_in_one_file_fails() {
    let out = verify(&["sealed-twice.jsonl"], &[]);
    let stdout = text(&out);
    assert_eq!(out.status.code(), Some(2), "{stdout}");
    let why = stdout
        .lines()
        .find(|l| l.starts_with("why: "))
        .unwrap_or_else(|| panic!("no reason in {stdout}"));
    assert!(
        why.starts_with("why: the record id ") && why.ends_with(" and seq 12 of the file"),
        "{why}"
    );

    let out = verify(&["sealed-twice.jsonl"], &["--json"]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    let v: Value = serde_json::from_str(&text(&out)).unwrap();
    assert_eq!((&v["ok"], &v["first_bad_seq"]), (&false.into(), &12.into()));

    let out = verify(&["clear-id-twice.jsonl"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));

    // An entry before it is the first break here, so the id is not why.
    let whole = std::fs::read_to_string(golden("sealed-twice.jsonl")).unwrap();
    let mut entry: Value = serde_json::from_str(whole.lines().nth(3).unwrap()).unwrap();
    entry["entry_hash"] = "00".repeat(32).into();
    let entry = entry.to_string();
    let lines: Vec<&str> = whole
        .lines()
        .enumerate()
        .map(|(i, l)| if i == 3 { &*entry } else { l })
        .collect();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("broken.jsonl");
    std::fs::write(&path, lines.join("\n")).unwrap();
    let out = verify(&[path.to_str().unwrap()], &[]);
    let stdout = text(&out);
    assert_eq!(out.status.code(), Some(2), "{stdout}");
    assert!(!stdout.contains("why: "), "{stdout}");
    assert!(stdout.contains("\nalso: the record id "), "{stdout}");
}

/// A copy of an archived sealed record in the log after the prune is found by the archive and
/// the log together. The log's own file holds the id once.
#[test]
fn a_copy_of_an_archived_record_fails_the_files_together() {
    let live = "sealed-pruned-with-a-copy.jsonl";
    let out = verify(&[live], &["--allow-unsigned-tail"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));

    let both = ["sealed-archive.jsonl", live];
    let out = verify(&both, &["--allow-unsigned-tail"]);
    let stdout = text(&out);
    assert_eq!(out.status.code(), Some(2), "{stdout}");
    let line = stdout
        .lines()
        .find(|l| l.starts_with("files do NOT link: "))
        .unwrap_or_else(|| panic!("no such line in {stdout}"));
    assert!(
        line.contains("the record id ") && line.ends_with(" and seq 12 of the later one"),
        "{line}"
    );

    let out = verify(&both, &["--allow-unsigned-tail", "--json"]);
    let v: Value = serde_json::from_str(&text(&out)).unwrap();
    assert_eq!(v["ok"], false);
    let links = v["links"].as_array().unwrap();
    assert_eq!(links.len(), 1, "{links:?}");
    for (side, file) in [("earlier", both[0]), ("later", both[1])] {
        assert!(
            links[0][side].as_str().unwrap().ends_with(file),
            "{links:?}"
        );
    }
}

/// An opened copy is no evidence: the answer says what the file is and what to take instead,
/// whether it is given alone or beside an export.
#[test]
fn an_opened_copy_is_refused_as_what_it_is() {
    for files in [&["opened.jsonl"][..], &["sealed.jsonl", "opened.jsonl"]] {
        let out = verify(files, &[]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(
            err.contains("this file is an opened copy of an audit log")
                && err.contains("Take an export without `--open`"),
            "{err}"
        );
    }
}

/// A sealed entry in a file of the format of clear logs is refused, with the seq and the format
/// it needs.
#[test]
fn a_sealed_entry_in_a_file_of_version_2_is_refused() {
    let log = std::fs::read_to_string(golden("sealed.jsonl")).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("export.jsonl");
    let old = log.replacen("attenuo-audit-export-v4", "attenuo-audit-export-v2", 1);
    assert_ne!(old, log);
    std::fs::write(&path, old).unwrap();
    let out = verify(&[path.to_str().unwrap()], &[]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        said.contains("the entry at seq 5 is sealed") && said.contains("attenuo-audit-export-v4"),
        "{said}"
    );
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
