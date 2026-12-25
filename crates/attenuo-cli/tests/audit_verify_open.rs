//! `attenuo audit verify --file ... --open` on the golden files of `testdata/sealed-logs/`: a
//! real key file wraps the keys those files were sealed with (the key of id `X` is the SHA-256
//! of the text `X`), and the command unwraps them and opens every sealed entry. One test has a
//! fake Vault in the place of the key file. No server runs.

#![cfg(unix)]

// The audit crate's record builders, under another name than this crate's `common`.
#[path = "../../attenuo-audit/tests/common/mod.rs"]
mod audit_common;
mod common;
mod fake_vault;

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, Instant};

use attenuo_audit::{KeyBundle, KeyRow, KeyRowPurpose, KeyRowState};
use attenuo_core::TenantId;
use attenuo_encryption::build_wrapper;
use attenuo_kms::{FileWrapper, KeyPurpose, KeyWrapper, WrapContext};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use common::{attenuo, sha256_hex};
use fake_vault::wrap::{Fault, Op};
use fake_vault::{FakeVault, Mode};
use serde_json::{json, Value};
use time::OffsetDateTime;

fn golden(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/sealed-logs")
        .join(name)
}

fn write_private(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// The commitment that the key record of `id` in the golden file names.
fn recorded_commitment(file: &str, id: &str) -> String {
    let text = std::fs::read_to_string(golden(file)).unwrap();
    text.lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .map(|v| v["record"]["encryption"].clone())
        .find(|e| e["key_id"] == id)
        .and_then(|e| e["commitment"].as_str().map(str::to_owned))
        .unwrap_or_else(|| panic!("no record of {id} in {file}"))
}

/// An auditor's directory: the KEK as a key file, the `--kms` file that names it, and the
/// bundle.
struct Auditor {
    dir: tempfile::TempDir,
}

impl Auditor {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let a = Self { dir };
        write_private(&a.path("kek"), &STANDARD.encode([7u8; 32]));
        a.kms(&format!(
            "[encryption]\nbackend = \"file\"\nkey_path = {:?}\n",
            a.path("kek")
        ));
        a
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn kms(&self, text: &str) {
        write_private(&self.path("kms.toml"), text);
    }

    /// The row of the key `id` of `tenant`, wrapped by this auditor's KEK for `wrapped_as`.
    /// The golden files' keys have ids that say their purpose: `-i1` and `-d1`.
    fn row(&self, tenant: &str, id: &str, wrapped_as: &str, commitment: String) -> KeyRow {
        let kek = FileWrapper::open(self.path("kek")).unwrap();
        // Where the server has the key file, which is not where the auditor has it.
        let kek_ref = "/etc/attenuo/kek";
        KeyRow {
            kek_ref: kek_ref.into(),
            ..Self::row_by(&kek, tenant, id, wrapped_as, commitment)
        }
    }

    /// As [`Self::row`], wrapped by `kek`.
    fn row_by(
        kek: &dyn KeyWrapper,
        tenant: &str,
        id: &str,
        wrapped_as: &str,
        commitment: String,
    ) -> KeyRow {
        let (purpose, of) = match id.contains("-i") {
            true => (KeyRowPurpose::Index, KeyPurpose::Index),
            false => (KeyRowPurpose::Dek, KeyPurpose::Dek),
        };
        let key: [u8; 32] = hex::decode(sha256_hex(id)).unwrap().try_into().unwrap();
        let ctx = WrapContext::new(wrapped_as, id, of).unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        let wrapped = kek.wrap(&key, &ctx, deadline).unwrap();
        assert!(id.starts_with(tenant));
        KeyRow {
            id: id.into(),
            purpose,
            kek_backend: kek.backend().into(),
            kek_ref: kek.key_ref().into(),
            kek_version: wrapped.kek_version(),
            wrapped: wrapped.as_bytes().to_vec(),
            commitment,
            state: KeyRowState::Active,
            claimed_by: None,
            claimed_epoch: None,
            created_at: OffsetDateTime::UNIX_EPOCH,
            retired_at: None,
        }
    }

    /// The rows of the default tenant's log.
    fn rows(&self) -> Vec<KeyRow> {
        ["default-d1", "default-d2", "default-i1"]
            .map(|id| {
                self.row(
                    "default",
                    id,
                    "default",
                    recorded_commitment("sealed.jsonl", id),
                )
            })
            .into()
    }

    fn bundle(&self, tenant: &str, rows: Vec<KeyRow>) {
        let tenant = match tenant {
            "default" => TenantId::default_tenant(),
            t => TenantId::parse(t).unwrap(),
        };
        let bundle = KeyBundle::new(tenant, OffsetDateTime::UNIX_EPOCH, rows).unwrap();
        std::fs::write(self.path("keys.json"), bundle.to_json().unwrap()).unwrap();
    }

    fn verify(&self, files: &[&Path], extra: &[&str]) -> Output {
        let mut c = attenuo();
        // The most the program would ever say.
        c.env("RUST_LOG", "trace")
            .args(["audit", "verify", "--jwks"])
            .arg(golden("jwks.json"));
        for f in files {
            c.arg("--file").arg(f);
        }
        c.arg("--open").arg("--keys").arg(self.path("keys.json"));
        c.arg("--kms").arg(self.path("kms.toml"));
        c.args(extra).output().unwrap()
    }

    /// Exit code and answer of `--json` on the golden files `files`.
    #[track_caller]
    fn json(&self, files: &[&str], extra: &[&str]) -> (Option<i32>, Value) {
        let paths: Vec<PathBuf> = files.iter().map(|f| golden(f)).collect();
        let paths: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
        let out = self.verify(&paths, &[&["--json"], extra].concat());
        let v = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {out:?}"));
        (out.status.code(), v)
    }

    /// What a run says that could not open anything, with files that verify: exit 1, the report
    /// of the checks without a key as it is without `--open`, and the reason beside it, in the
    /// text and in the JSON alike.
    #[track_caller]
    fn error(&self) -> String {
        let file = golden("sealed.jsonl");
        let (code, mut v) = self.json(&["sealed.jsonl"], &[]);
        assert_eq!((code, &v["ok"]), (Some(1), &json!(false)), "{v}");
        let open = v.as_object_mut().unwrap().remove("open").unwrap();
        let error = open["error"].as_str().unwrap().to_owned();
        assert_eq!(open, json!({ "ok": false, "error": error }));
        v["ok"] = json!(true);
        let mut plain = attenuo();
        plain.args(["audit", "verify", "--jwks"]);
        plain.arg(golden("jwks.json")).arg("--file").arg(&file);
        let alone = |c: &mut std::process::Command| {
            let out = c.output().unwrap();
            assert_eq!(out.status.code(), Some(0), "{out:?}");
            String::from_utf8(out.stdout).unwrap()
        };
        let text = alone(&mut plain);
        let alone: Value = serde_json::from_str(&alone(plain.arg("--json"))).unwrap();
        assert_eq!(v, alone);

        let out = self.verify(&[&file], &[]);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let said = String::from_utf8(out.stdout).unwrap();
        let last = said.strip_prefix(&text).unwrap_or_else(|| panic!("{said}"));
        assert!(last.starts_with("NOT opened: the files verify"), "{last}");
        assert!(last.contains(&error), "{last}: {error}");
        error
    }
}

/// The member `open` when `opened` of `sealed` opened and `rest` did not.
fn open_member(sealed: u64, opened: u64, asked: u64, rest: Value) -> Value {
    json!({
        "ok": sealed == opened,
        "sealed_entries": sealed,
        "opened": opened,
        "not_opened": rest,
        "records_disagree": null,
        "keys_asked": asked,
    })
}

#[test]
fn every_sealed_entry_opens() {
    let a = Auditor::new();
    a.bundle("default", a.rows());
    let (code, v) = a.json(&["sealed.jsonl"], &[]);
    assert_eq!((code, &v["ok"]), (Some(0), &json!(true)), "{v}");
    assert_eq!(v["open"], open_member(4, 4, 3, json!([])));

    // An archive and the log after its prune are one log, with the first key's record in the
    // archive only.
    let (code, v) = a.json(&["sealed-archive.jsonl", "sealed-pruned.jsonl"], &[]);
    assert_eq!((code, &v["ok"]), (Some(0), &json!(true)), "{v}");
    assert_eq!(v["open"], open_member(4, 4, 3, json!([])));

    let out = a.verify(&[&golden("sealed.jsonl")], &[]);
    let text = String::from_utf8(out.stdout).unwrap();
    let line =
        "opened: 4 of 4 sealed entries open under their keys and match their clear headers\n";
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains(line), "{text}");
}

/// A log that encryption was turned on for later, with the three records about an outage and what
/// was recorded in the clear meanwhile; and one that was pruned through the record that
/// encryption was turned on, alone and with its archive. All of it opens, each key asked for once.
#[test]
fn a_log_enabled_later_with_an_outage_opens() {
    let a = Auditor::new();
    a.bundle("default", a.rows());
    for (files, sealed) in [
        (&["enabled.jsonl"][..], 2),
        (&["enabled-pruned.jsonl"], 1),
        (&["enabled-archive.jsonl", "enabled-pruned.jsonl"], 1),
    ] {
        let (code, v) = a.json(files, &[]);
        assert_eq!((code, &v["ok"]), (Some(0), &json!(true)), "{files:?}: {v}");
        let want = open_member(sealed, sealed, 2, json!([]));
        assert_eq!(v["open"], want, "{files:?}");
    }
    let text = std::fs::read_to_string(golden("enabled.jsonl")).unwrap();
    for tool in attenuo_audit::sealed_log::KEY_STATE_TOOLS {
        assert!(text.contains(tool), "the file has no record of {tool}");
    }
}

/// The KEK in Vault, reached with the auditor's own token: every entry opens and each key is asked
/// for once. A refusal of the key is told from a Vault that does not answer, and the token is in
/// nothing that is printed, with the log at the lowest level.
#[test]
fn a_key_in_vault_opens_the_entries() {
    let a = Auditor::new();
    let vault = FakeVault::start("transit", "issuer");
    vault.make_wrap_key("kek");
    write_private(&a.path("vault-token"), &vault.token());
    let section = format!(
        "backend = \"vault\"\n[VAULT]\naddress = {:?}\nkey = \"kek\"\ntoken_path = {:?}\n",
        vault.address(),
        a.path("vault-token")
    );
    a.kms(&format!(
        "[encryption]\n{}",
        section.replace("[VAULT]", "[encryption.vault]")
    ));
    let kek = toml::from_str(&section.replace("[VAULT]", "[vault]")).unwrap();
    let kek = build_wrapper(&kek).unwrap();
    let rows = ["default-d1", "default-d2", "default-i1"].map(|id| {
        let commitment = recorded_commitment("sealed.jsonl", id);
        Auditor::row_by(&*kek, "default", id, "default", commitment)
    });
    a.bundle("default", rows.into());

    // Both streams of a run, with its log at the lowest level.
    let says_no_token = |out: &Output, code: i32| {
        let said = [&out.stdout[..], &out.stderr].concat();
        let said = String::from_utf8(said).unwrap();
        assert!(!said.contains(&vault.token()), "the token is printed");
        assert_eq!(out.status.code(), Some(code), "{said}");
    };
    let opens = || {
        let (code, v) = a.json(&["sealed.jsonl"], &[]);
        assert_eq!((code, &v["ok"]), (Some(0), &json!(true)), "{v}");
        assert_eq!(v["open"], open_member(4, 4, 3, json!([])));
        says_no_token(&a.verify(&[&golden("sealed.jsonl")], &[]), 0);
    };
    let (code, _) = a.json(&["sealed.jsonl"], &[]);
    assert_eq!((code, vault.calls(Op::Decrypt)), (Some(0), 3));
    opens();

    let does_not = |class: &str| {
        let (code, v) = a.json(&["sealed.jsonl"], &[]);
        assert_eq!((code, &v["ok"]), (Some(1), &json!(false)), "{v}");
        assert_eq!(v["open"]["opened"], 0, "{v}");
        assert_eq!(v["open"]["not_opened"][0]["class"], class, "{v}");
        says_no_token(&a.verify(&[&golden("sealed.jsonl")], &[]), 1);
    };
    let denied = Fault::Errors(403, vec!["permission denied".into()]);
    vault.set_fault(Op::Decrypt, Some(denied));
    does_not("kek_refused");
    vault.set_fault(Op::Decrypt, None);
    vault.set_mode(Mode::Down);
    does_not("key_service_away");
    vault.set_mode(Mode::Normal);
    opens();
}

/// A tenant's log, whose sealed records hold everything but the header: nothing of them is in
/// what the command prints, on either stream, with its log at the lowest level.
#[test]
fn nothing_that_was_opened_is_printed() {
    let a = Auditor::new();
    let rows = ["acme-d1", "acme-i1"];
    let rows = rows.map(|id| {
        a.row(
            "acme",
            id,
            "acme",
            recorded_commitment("tenant-sealed.jsonl", id),
        )
    });
    a.bundle("acme", rows.into());
    let sealed = audit_common::record(0);
    let words = [sealed.originating_subject, sealed.tool, sealed.server];
    for extra in [&["--tenant", "acme"][..], &["--tenant", "acme", "--json"]] {
        let out = a.verify(&[&golden("tenant-sealed.jsonl")], extra);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let said = [out.stdout, out.stderr].concat();
        let said = String::from_utf8(said).unwrap();
        assert!(said.contains("2"), "{said}");
        for word in &words {
            assert!(!word.is_empty() && !said.contains(word.as_str()), "{said}");
        }
    }
    let left: Vec<_> = std::fs::read_dir(a.dir.path()).unwrap().collect();
    assert_eq!(left.len(), 3, "the command writes no file: {left:?}");
}

/// Files that verify, with a sealed entry that was not opened: exit 1 and `ok` false, each
/// cause under its own name with its first seq.
#[test]
fn a_sealed_entry_that_does_not_open_is_not_ok() {
    let a = Auditor::new();
    let one = |class: &str, n: u64, seq: u64, key: &str| json!([{"class": class, "entries": n, "first_seq": seq, "first_key": key}]);
    let check = |files: &[&str], opened: u64, asked: u64, sealed: u64, rest: Value| {
        let (code, v) = a.json(files, &[]);
        assert_eq!((code, &v["ok"]), (Some(1), &json!(false)), "{v}");
        assert_eq!(v["open"], open_member(sealed, opened, asked, rest));
    };
    let all = &["sealed.jsonl"][..];

    // No row in the bundle.
    let mut rows = a.rows();
    rows.remove(1);
    a.bundle("default", rows);
    let rest = one("not_in_bundle", 2, 10, "default-d2");
    check(all, 2, 2, 4, rest.clone());
    // Several files are held to the same.
    let two = &["sealed-archive.jsonl", "sealed-pruned.jsonl"][..];
    check(two, 2, 2, 4, rest);

    // The archive that holds the records of the first two keys is not given.
    a.bundle("default", a.rows());
    let rest = json!([{"class": "no_key_record", "entries": 3, "first_seq": 6, "first_key": "default-d1"}]);
    check(&["sealed-pruned.jsonl"], 0, 1, 3, rest);
    let out = a.verify(&[&golden("sealed-pruned.jsonl")], &[]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("audit chain OK: "), "{text}");
    assert!(text.contains("opened: 0 of 3 sealed entries"), "{text}");
    let line = "NOT opened: 3 entries, the first at seq 6 (key `default-d1`): no file given holds";
    assert!(text.contains(line), "{text}");
    assert!(
        text.contains("Give the archive that holds it too"),
        "{text}"
    );

    // The commitment of the bundle is not the audit log's.
    let mut rows = a.rows();
    rows[0].commitment = "0".repeat(64);
    a.bundle("default", rows);
    check(all, 2, 2, 4, one("does_not_match", 2, 5, "default-d1"));

    // A key wrapped for another tenant, under the same KEK and id.
    let mut rows = a.rows();
    rows[1] = a.row("default", "default-d2", "acme", rows[1].commitment.clone());
    a.bundle("default", rows);
    check(all, 2, 3, 4, one("kek_refused", 2, 10, "default-d2"));

    // Another KEK. The key it is not given for is named, and the text says what to do.
    a.bundle("default", a.rows());
    write_private(&a.path("kek"), &STANDARD.encode([8u8; 32]));
    let rest = one("kek_refused", 4, 5, "default-d1");
    check(all, 0, 2, 4, rest);
}

/// The export `text` with `more` appended to its log as whoever holds the file can append it:
/// entries that link, and a header whose `to` covers them. No checkpoint does.
fn with_tail(text: &str, more: Vec<Value>) -> String {
    let mut lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let at = |v: &Value| v["seq"].as_u64().unwrap();
    let is_entry = |v: &Value| v["type"] == "entry";
    let last = lines.iter().rposition(is_entry).unwrap();
    let (mut seq, mut hash) = (at(&lines[last]), lines[last]["entry_hash"].clone());
    for (n, mut record) in more.into_iter().enumerate() {
        record["id"] = json!(format!("00000000-0000-4000-9000-{n:012}"));
        let record: attenuo_core::DecisionRecord = serde_json::from_value(record).unwrap();
        seq += 1;
        let entry_hash = attenuo_audit::compute_entry_hash(seq, hash.as_str().unwrap(), &record);
        let entry = json!({
            "type": "entry", "seq": seq, "prev_hash": hash, "entry_hash": entry_hash,
            "record": record,
        });
        hash = json!(entry_hash);
        lines.insert(last + 1 + n, entry);
    }
    lines[0]["to"] = json!(seq);
    lines.iter().map(|l| format!("{l}\n")).collect()
}

/// A key record that somebody appended after the last checkpoint vouches for no entry the
/// checkpoints cover, with `--allow-unsigned-tail` as without it: the same log says the same as
/// before the lines were added.
#[test]
fn a_key_record_in_the_unsigned_tail_vouches_for_nothing_signed() {
    let a = Auditor::new();
    a.bundle("default", a.rows());
    let archive = std::fs::read_to_string(golden("sealed-archive.jsonl")).unwrap();
    let records: Vec<Value> = archive
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap()["record"].clone())
        .filter(|r| r.get("encryption").is_some())
        .collect();
    assert_eq!(records.len(), 2);
    let file = a.path("with-tail.jsonl");
    let pruned = std::fs::read_to_string(golden("sealed-pruned.jsonl")).unwrap();
    std::fs::write(&file, with_tail(&pruned, records)).unwrap();
    let run = |files: &[&Path], extra: &[&str]| {
        let out = a.verify(files, &[&["--json"], extra].concat());
        let v: Value =
            serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {out:?}"));
        (out.status.code(), v)
    };
    let tail = ["--allow-unsigned-tail"];

    let (code, v) = run(&[&file], &[]);
    assert_eq!((code, &v["unsigned_tail"]), (Some(2), &json!(2)), "{v}");
    assert!(v["open"]["skipped"].is_string(), "{v}");

    let (code, v) = run(&[&file], &tail);
    assert_eq!((code, &v["ok"]), (Some(1), &json!(false)), "{v}");
    assert_eq!(
        (&v["last_signed_seq"], &v["unsigned_tail"]),
        (&json!(11), &json!(2))
    );
    let rest = json!([{
        "class": "no_key_record", "entries": 3, "first_seq": 6, "first_key": "default-d1",
        "record_seq": 13,
    }]);
    assert_eq!(v["open"], open_member(3, 0, 1, rest));
    let out = a.verify(&[&file], &tail);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("the audit record of that key is at seq 13"),
        "{text}"
    );

    // With the archive that holds the signed records, all of it opens, tail or not.
    let archive = golden("sealed-archive.jsonl");
    let (code, v) = run(&[&archive, &file], &tail);
    assert_eq!((code, &v["ok"]), (Some(0), &json!(true)), "{v}");
    assert_eq!(v["open"], open_member(4, 4, 3, json!([])));
}

/// Files that fail a check without a key exit 2, as they do without `--open`, and no key is
/// asked for: the KEK does not even exist here.
#[test]
fn files_that_do_not_verify_ask_for_no_key() {
    let a = Auditor::new();
    let rows = a.rows();
    a.bundle("default", rows.clone());
    std::fs::remove_file(a.path("kek")).unwrap();
    let (code, v) = a.json(&["clear-after-sealed.jsonl"], &[]);
    assert_eq!((code, &v["ok"]), (Some(2), &json!(false)), "{v}");
    assert_eq!(
        (&v["first_bad_seq"], &v["open"]["ok"]),
        (&json!(12), &json!(false))
    );
    assert!(v["open"]["skipped"]
        .as_str()
        .unwrap()
        .contains("no key was asked for"));
    let copy = "sealed-pruned-with-a-copy.jsonl";
    let tail = ["--allow-unsigned-tail"];
    let (code, v) = a.json(&["sealed-archive.jsonl", copy], &tail);
    assert_eq!((code, &v["open"]["ok"]), (Some(2), &json!(false)), "{v}");

    // Files that verify do need it.
    let e = a.error();
    assert!(e.contains("key_path"), "{e}");

    // A bundle that is not theirs, or no bundle at all, does not hide that they do not verify.
    a.bundle("acme", rows);
    let (code, v) = a.json(&["clear-after-sealed.jsonl"], &[]);
    assert_eq!((code, &v["first_bad_seq"]), (Some(2), &json!(12)), "{v}");
    assert!(v["open"]["skipped"].is_string(), "{v}");
    std::fs::remove_file(a.path("keys.json")).unwrap();
    std::fs::remove_file(a.path("kms.toml")).unwrap();
    let (code, v) = a.json(&["clear-after-sealed.jsonl"], &[]);
    assert_eq!((code, &v["first_bad_seq"]), (Some(2), &json!(12)), "{v}");
    let out = a.verify(&[&golden("clear-after-sealed.jsonl")], &[]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(2), "{text}");
    assert!(text.contains("so no key was asked for"), "{text}");
}

/// The first two entries of the golden log, which a checkpoint at 2 signs: nothing sealed.
fn clear_start() -> String {
    let text = std::fs::read_to_string(golden("sealed.jsonl")).unwrap();
    text.lines()
        .filter(|l| {
            let v: Value = serde_json::from_str(l).unwrap();
            v["type"] == "header" || v["seq"].as_u64().unwrap() <= 2
        })
        .map(|l| match l.contains("\"type\":\"header\"") {
            true => format!("{}\n", l.replacen("\"to\":11", "\"to\":2", 1)),
            false => format!("{l}\n"),
        })
        .collect()
}

/// Files with nothing sealed need no key either: the keyless checks are the whole answer.
#[test]
fn a_log_with_nothing_sealed_needs_no_key() {
    let a = Auditor::new();
    a.bundle("default", a.rows());
    std::fs::remove_file(a.path("kek")).unwrap();
    let file = a.path("clear.jsonl");
    std::fs::write(&file, clear_start()).unwrap();
    let out = a.verify(&[&file], &["--json"]);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "{v}");
    assert_eq!(v["open"], open_member(0, 0, 0, json!([])));
    let text = String::from_utf8(a.verify(&[&file], &[]).stdout).unwrap();
    let nothing = "opened: nothing. No entry of the files is sealed\n";
    assert!(text.ends_with(nothing), "{text}");
}

/// Two records of one key that do not say the same make the answer not ok also where nothing is
/// sealed, and no KEK is read for it: here there is none.
#[test]
fn records_that_disagree_are_not_ok_with_nothing_sealed() {
    let a = Auditor::new();
    a.bundle("default", a.rows());
    std::fs::remove_file(a.path("kek")).unwrap();
    let text = std::fs::read_to_string(golden("sealed.jsonl")).unwrap();
    let record = text
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap()["record"].clone())
        .find(|r| r["encryption"]["key_id"] == "default-d1")
        .unwrap();
    let mut other = record.clone();
    other["encryption"]["commitment"] = json!("0".repeat(64));
    let digest = attenuo_core::digest::sha256_json(&other["encryption"]);
    other["arguments_digest"] = json!(digest);
    let file = a.path("clear.jsonl");
    let run = |records: Vec<Value>, extra: &[&str]| {
        std::fs::write(&file, with_tail(&clear_start(), records)).unwrap();
        let out = a.verify(&[&file], &[&["--allow-unsigned-tail"], extra].concat());
        let said = String::from_utf8(out.stdout).unwrap();
        (out.status.code(), said)
    };

    let (code, said) = run(vec![record.clone(), record.clone()], &["--json"]);
    let v: Value = serde_json::from_str(&said).unwrap();
    assert_eq!((code, &v["ok"]), (Some(0), &json!(true)), "{v}");
    assert_eq!(v["open"], open_member(0, 0, 0, json!([])));

    let (code, said) = run(vec![record.clone(), other.clone()], &["--json"]);
    let v: Value = serde_json::from_str(&said).unwrap();
    assert_eq!((code, &v["ok"]), (Some(1), &json!(false)), "{v}");
    let mut want = open_member(0, 0, 0, json!([]));
    want["ok"] = json!(false);
    want["records_disagree"] = json!({"keys": 1, "first_seq": 4, "first_key": "default-d1"});
    assert_eq!(v["open"], want);
    let (code, said) = run(vec![record, other], &[]);
    assert_eq!(code, Some(1), "{said}");
    let nothing = "opened: nothing. No entry of the files is sealed\n";
    let disagree = "key records DISAGREE: 1 keys have audit records";
    assert!(said.contains(nothing) && said.contains(disagree), "{said}");
}

/// In files that start at seq 1 an entry that comes before the record of its key is not one the
/// server wrote, and the text does not send for an archive.
#[test]
fn an_entry_before_its_keys_record_from_genesis_is_not_the_servers() {
    let a = Auditor::new();
    a.bundle("default", a.rows());
    let parse = |text: &str| attenuo_audit::parse_export(text).unwrap();
    let whole = parse(&std::fs::read_to_string(golden("sealed.jsonl")).unwrap());
    // The log up to its checkpoint at 6, then the golden entry at 10, sealed under the second
    // key, and then that key's record at 9.
    let mut lines = vec![json!({})];
    let mut entries: Vec<attenuo_audit::AuditEntry> = whole.entries[..6].to_vec();
    let chain = attenuo_audit::ChainRef::of(&TenantId::default_tenant());
    let sealed = whole.entries[9].envelope().unwrap().clone();
    let next = attenuo_audit::AuditEntry::next_sealed_in(&chain, entries.last(), sealed);
    entries.push(next.unwrap());
    let record = whole.entries[8].record.clone();
    let next = attenuo_audit::AuditEntry::next_in(&chain, entries.last(), record);
    entries.push(next);
    let typed = |kind: &str, mut v: Value| {
        v["type"] = json!(kind);
        v
    };
    let mut header = serde_json::to_value(whole.header.as_ref().unwrap()).unwrap();
    header["to"] = json!(8);
    lines[0] = typed("header", header);
    let as_json = |e| typed("entry", serde_json::to_value(e).unwrap());
    lines.extend(entries.iter().map(as_json));
    let signed = whole.checkpoints.iter().filter(|c| c.seq <= 6);
    lines.extend(signed.map(|c| typed("checkpoint", serde_json::to_value(c).unwrap())));
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    let file = a.path("turned.jsonl");
    std::fs::write(&file, text).unwrap();

    let out = a.verify(&[&file], &["--allow-unsigned-tail", "--json"]);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {out:?}"));
    assert_eq!(out.status.code(), Some(1), "{v}");
    assert_eq!(v["from_genesis"], json!(true));
    let rest = json!([{
        "class": "no_key_record", "entries": 1, "first_seq": 7, "first_key": "default-d2",
        "record_seq": 8,
    }]);
    assert_eq!(v["open"], open_member(3, 2, 2, rest));
    let out = a.verify(&[&file], &["--allow-unsigned-tail"]);
    let said = String::from_utf8(out.stdout).unwrap();
    assert!(
        said.contains("is at seq 8, after the entry") && said.contains("no archive helps"),
        "{said}"
    );
    assert!(!said.contains("Give the archive"), "{said}");
}

/// A bundle of another log is an error before any key is asked for: the KEK does not exist.
#[test]
fn a_bundle_of_another_log_is_refused_first() {
    let a = Auditor::new();
    let rows = a.rows();
    std::fs::remove_file(a.path("kek")).unwrap();
    a.bundle("acme", rows.clone());
    let e = a.error();
    let want = "the key bundle is of `acme`, and the files are the audit log of `default`";
    assert!(e.contains(want), "{e}");
    let mut other = rows;
    for row in &mut other {
        row.id = format!("x{}", row.id);
    }
    a.bundle("default", other);
    let e = a.error();
    assert!(e.contains("none of the 2 data keys"), "{e}");
}

/// What `--keys` and `--kms` may be. No message repeats a value of the `--kms` file.
#[test]
fn a_bundle_or_a_kms_file_that_is_not_one_is_refused() {
    let a = Auditor::new();
    a.bundle("default", a.rows());
    let good = std::fs::read_to_string(a.path("kms.toml")).unwrap();
    let secret = "pasted-by-mistake";
    for (text, want) in [
        (
            format!("{good}[server]\nlisten = \"{secret}\"\n"),
            "line 4: unknown field `server`",
        ),
        (
            format!("{good}token = \"{secret}\"\n"),
            "unknown field `token`",
        ),
        (
            format!("token = \"{secret}\"\n{good}"),
            "line 1: unknown field `token`",
        ),
        (
            format!("[encryption]\nbackend = \"{secret}\"\n"),
            "line 2: it does not read",
        ),
        (
            format!("[encryption]\nbackend = {secret}\n"),
            "line 2: it does not read",
        ),
        (
            "[encryption]\nbackend = \"file\"\n".into(),
            "key_path is required",
        ),
        (String::new(), "missing field `encryption`"),
    ] {
        a.kms(&text);
        let e = a.error();
        assert!(e.contains("--kms ") && e.contains(want), "{e}");
        assert!(!e.contains(secret), "{e}");
    }
    // Open to others, as the key file may not be.
    a.kms(&good);
    let loose = std::fs::Permissions::from_mode(0o644);
    std::fs::set_permissions(a.path("kms.toml"), loose).unwrap();
    let e = a.error();
    assert!(
        e.contains("kms.toml") && e.contains("cannot be used"),
        "{e}"
    );
    a.kms(&good);

    let bundle = std::fs::read_to_string(a.path("keys.json")).unwrap();
    let more = bundle.replacen('{', "{\"note\":\"x\",", 1);
    std::fs::write(a.path("keys.json"), more).unwrap();
    let e = a.error();
    assert!(e.contains("--keys ") && e.contains("note"), "{e}");
    std::fs::remove_file(a.path("keys.json")).unwrap();
    assert!(a.error().contains("--keys "));
}

/// The three options go together and only with `--file`.
#[test]
fn the_options_go_together() {
    let run = |args: &[&str]| {
        let out = attenuo().args(["audit", "verify"]).args(args).output();
        let out = out.unwrap();
        (out.status.code(), String::from_utf8(out.stderr).unwrap())
    };
    let file = ["--file", "x"];
    for (args, missing) in [
        (&["--open"][..], "--keys"),
        (&["--open", "--keys", "k"], "--kms"),
        (&["--open", "--kms", "k"], "--keys"),
        (&["--keys", "k", "--kms", "k"], "--open"),
        (&["--keys", "k"], "--open"),
        (&["--kms", "k"], "--open"),
    ] {
        let (code, e) = run(&[&file, args].concat());
        assert_eq!(code, Some(1), "{args:?}: {e}");
        assert!(
            e.contains("required") && e.contains(missing),
            "{args:?}: {e}"
        );
    }
    let (code, e) = run(&["--open", "--keys", "k", "--kms", "k"]);
    assert_eq!(code, Some(1), "{e}");
    assert!(e.contains("give the files with --file"), "{e}");
}

/// The command opens a log with `attenuo-encryption` and uses nothing of the server.
#[test]
fn the_command_uses_nothing_of_the_server() {
    let code = include_str!("../src/open_cmd.rs");
    assert!(code.contains("attenuo_encryption::"));
    assert!(!code.contains("attenuo_server"));
}
