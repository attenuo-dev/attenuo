//! SR-21: `attenuo audit verify --file <export> --checkpoints <shipped>` reports a
//! checkpoint signed again after it was shipped off the host.

// The audit crate's record builders, under another name than this crate's `common`.
#[path = "../../attenuo-audit/tests/common/mod.rs"]
mod audit_common;
mod common;

use attenuo_audit::{
    checkpoint_line, entry_line, header_line, AuditLog, AuditSink, ExportHeader, ShippedCheckpoint,
    SqliteAudit,
};
use attenuo_token::{Issuer, IssuerConfig};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Value};

use common::attenuo;

fn log(issuer: &Issuer, offset: usize) -> SqliteAudit {
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 2);
    for i in offset..offset + 6 {
        log.append(audit_common::record(i)).unwrap();
        // Checkpoints are signed after the commit: wait for each one, so every boundary
        // gets its own.
        log.settle_checkpoints().unwrap();
    }
    log
}

fn issuer_named(name: &str) -> Issuer {
    Issuer::generate(IssuerConfig {
        issuer: name.into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    })
}

/// The JWK Set of the issuers' public keys.
fn jwks_of(issuers: &[&Issuer]) -> Value {
    let keys: Vec<Value> = issuers
        .iter()
        .flat_map(|i| i.trusted_public_keys())
        .map(|(kid, pem)| {
            let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let der = STANDARD.decode(b64).unwrap();
            json!({"kty": "OKP", "crv": "Ed25519", "kid": kid,
                   "x": URL_SAFE_NO_PAD.encode(&der[der.len() - 32..])})
        })
        .collect();
    json!({ "keys": keys })
}

fn export_text(log: &SqliteAudit) -> String {
    let mut out = header_line(&ExportHeader::new(1, 6, "2026-10-23T00:00:00Z".into()));
    for e in log.range(1, 6).unwrap() {
        out.push_str(&entry_line(&e));
    }
    for c in log.checkpoints_between(1, 6).unwrap() {
        out.push_str(&checkpoint_line(&c));
    }
    out
}

#[test]
fn audit_verify_cross_checks_shipped_checkpoints_sr21() {
    let issuer = Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    });
    let keys: Vec<Value> = issuer
        .trusted_public_keys()
        .into_iter()
        .map(|(kid, pem)| {
            let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let der = STANDARD.decode(b64).unwrap();
            json!({"kty": "OKP", "crv": "Ed25519", "kid": kid,
                   "x": URL_SAFE_NO_PAD.encode(&der[der.len() - 32..])})
        })
        .collect();
    let dir = tempfile::tempdir().unwrap();
    let path = |n: &str| dir.path().join(n);
    std::fs::write(path("jwks.json"), json!({ "keys": keys }).to_string()).unwrap();

    let original = log(&issuer, 0);
    let shipped: String = original
        .checkpoints_between(0, 6)
        .unwrap()
        .iter()
        .map(|c| ShippedCheckpoint::new(c, None).to_line())
        .collect();
    std::fs::write(path("shipped.jsonl"), shipped).unwrap();
    std::fs::write(path("genuine.jsonl"), export_text(&original)).unwrap();
    // Rewritten history, re-signed with the same key.
    std::fs::write(path("tampered.jsonl"), export_text(&log(&issuer, 100))).unwrap();

    let run = |export: &str, extra: &[&str]| {
        let mut c = attenuo();
        c.args(["audit", "verify", "--file"])
            .arg(path(export))
            .arg("--jwks")
            .arg(path("jwks.json"))
            .args(extra);
        c.output().unwrap()
    };
    let shipped_arg = path("shipped.jsonl");
    let shipped_arg = shipped_arg.to_str().unwrap();

    let out = run("genuine.jsonl", &["--checkpoints", shipped_arg]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(
        text.contains("3 inside the export's range, 3 match"),
        "{text}"
    );
    assert!(text.contains("shipped checkpoints: OK"), "{text}");

    // The same entries with no checkpoint at all, their unsigned tail allowed: they verify,
    // and no signature says what chain they are of, whatever the shipped file holds.
    let whole = std::fs::read_to_string(path("genuine.jsonl")).unwrap();
    let bare: String = whole
        .lines()
        .filter(|l| !l.contains("\"checkpoint\""))
        .map(|l| format!("{l}\n"))
        .collect();
    assert_ne!(bare, whole);
    std::fs::write(path("bare.jsonl"), bare).unwrap();
    for (file, extra, signed) in [
        ("genuine.jsonl", vec!["--json"], true),
        ("bare.jsonl", vec!["--json", "--allow-unsigned-tail"], false),
        (
            "bare.jsonl",
            vec![
                "--json",
                "--allow-unsigned-tail",
                "--checkpoints",
                shipped_arg,
            ],
            false,
        ),
    ] {
        let out = run(file, &extra);
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["entries"], 6, "{file}: {v}");
        assert_eq!(v["unsigned_tail"], if signed { 0 } else { 6 }, "{v}");
        assert_eq!(v["chain"]["form_signed"], signed, "{file} {extra:?}: {v}");
    }

    // Alone, the tampered export verifies: the attacker had the key.
    let out = run("tampered.jsonl", &[]);
    assert_eq!(out.status.code(), Some(0));

    let out = run("tampered.jsonl", &["--checkpoints", shipped_arg]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(2), "{text}");
    assert_eq!(
        text.matches("RE-SIGNED after shipping").count(),
        3,
        "{text}"
    );
    assert!(text.contains("shipped checkpoints: FAILED"), "{text}");

    let out = run("tampered.jsonl", &["--checkpoints", shipped_arg, "--json"]);
    assert_eq!(out.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["shipped"]["ok"], false);
    assert_eq!(v["chain"]["form_signed"], false, "{v}");
    assert_eq!(v["shipped"]["mismatches"].as_array().unwrap().len(), 3);
    assert_eq!(v["shipped"]["mismatches"][0]["seq"], 2);

    // A shipped file that is not checkpoints is an error, not a pass.
    std::fs::write(path("junk.jsonl"), "{\"type\":\"entry\"}\n").unwrap();
    let junk = path("junk.jsonl");
    let out = run("genuine.jsonl", &["--checkpoints", junk.to_str().unwrap()]);
    assert_ne!(out.status.code(), Some(0));

    // Pass 20: the same answers when the reader of stdout or stderr has already gone.
    let closed = || {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        writer
    };
    for (export, want) in [("genuine.jsonl", 0), ("tampered.jsonl", 2)] {
        for json in [false, true] {
            for (out_closed, err_closed) in [(true, false), (false, true), (true, true)] {
                let mut c = attenuo();
                if json {
                    c.arg("--json");
                }
                c.args(["audit", "verify", "--file"])
                    .arg(path(export))
                    .arg("--jwks")
                    .arg(path("jwks.json"))
                    .args(["--checkpoints", shipped_arg]);
                if out_closed {
                    c.stdout(closed());
                }
                if err_closed {
                    c.stderr(closed());
                }
                let status = c.status().unwrap();
                assert_eq!(
                    status.code(),
                    Some(want),
                    "{export} json={json} stdout closed={out_closed} stderr closed={err_closed}"
                );
            }
        }
    }
}

/// `--expect-head`: the last file is to run to the head of the log, so newer shipped
/// checkpoints fail it. `--allow-empty`: a file with no entry fails without it, whatever is
/// shipped.
#[test]
fn audit_verify_holds_a_file_to_the_shipped_head_and_refuses_an_empty_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = |n: &str| dir.path().join(n).to_str().unwrap().to_owned();
    let issuer = issuer_named("https://attenuo.test");
    std::fs::write(path("jwks.json"), jwks_of(&[&issuer]).to_string()).unwrap();
    let source = log(&issuer, 0);
    let export = |from: u64, to: u64| {
        let mut out = header_line(&ExportHeader::new(from, to, "2026-10-23T00:00:00Z".into()));
        for e in source.range(from, (to + 1 - from) as usize).unwrap() {
            out.push_str(&entry_line(&e));
        }
        for c in source.checkpoints_between(from, to).unwrap() {
            out.push_str(&checkpoint_line(&c));
        }
        out
    };
    std::fs::write(path("whole.jsonl"), export(1, 6)).unwrap();
    std::fs::write(path("first.jsonl"), export(1, 4)).unwrap();
    std::fs::write(path("last.jsonl"), export(5, 6)).unwrap();
    std::fs::write(path("none.jsonl"), export(1, 0)).unwrap();
    let shipped: String = source
        .checkpoints_between(0, 6)
        .unwrap()
        .iter()
        .map(|c| ShippedCheckpoint::new(c, None).to_line())
        .collect();
    std::fs::write(path("shipped.jsonl"), shipped).unwrap();
    std::fs::write(path("nothing.jsonl"), "").unwrap();

    let run = |files: &[&str], extra: &[&str]| {
        let mut c = attenuo();
        c.args(["audit", "verify", "--jwks", &path("jwks.json")]);
        for f in files {
            c.args(["--file", &path(f)]);
        }
        let out = c.args(extra).output().unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let copies = path("shipped.jsonl");
    let shipped = ["--checkpoints", copies.as_str()];
    let head = ["--checkpoints", copies.as_str(), "--expect-head"];

    // A file that ends before the newest shipped checkpoint.
    let (code, out, _) = run(&["first.jsonl"], &shipped);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("pass --expect-head"), "{out}");
    let (code, out, _) = run(&["first.jsonl"], &head);
    assert_eq!(code, Some(2), "{out}");
    assert!(
        out.contains("shipped checkpoint seq 6 (line 3) MISMATCH: it is past the export's end"),
        "{out}"
    );
    assert!(!out.contains("were not checked"), "{out}");
    let (code, out, _) = run(&["first.jsonl"], &[&head[..], &["--json"]].concat());
    assert_eq!(code, Some(2), "{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!((&v["ok"], &v["expect_head"]), (&json!(false), &json!(true)));
    assert_eq!(v["shipped"]["mismatches"][0]["seq"], 6, "{v}");
    assert_eq!(v["chain"]["form_signed"], false, "{v}");

    // One that runs to it, alone and as the last of two.
    for files in [&["whole.jsonl"][..], &["first.jsonl", "last.jsonl"][..]] {
        let (code, out, err) = run(files, &head);
        assert_eq!(code, Some(0), "{files:?}: {out} {err}");
        // The note on the first of two does not name an option that was given.
        assert_eq!(out.contains("newer than this export"), files.len() == 2);
        assert!(!out.contains("pass --expect-head"), "{out}");
    }

    // Nothing shipped shows no head.
    let nothing = path("nothing.jsonl");
    let (code, out, _) = run(&["whole.jsonl"], &["--checkpoints", &nothing]);
    assert_eq!(code, Some(0), "{out}");
    let (code, out, _) = run(
        &["whole.jsonl"],
        &["--checkpoints", &nothing, "--expect-head"],
    );
    assert_eq!(code, Some(2), "{out}");
    assert!(out.contains("holds no checkpoint"), "{out}");
    let (code, _, err) = run(&["whole.jsonl"], &["--expect-head"]);
    assert!(code != Some(0) && err.contains("--checkpoints"), "{err}");

    // The prune anchors are held to it as well: the archive of a first prune ends before the
    // records of both prunes, the retained export of the same log does not.
    let golden =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/audit-retention");
    let anchors = |files: &[&str], extra: &[&str]| {
        let mut c = attenuo();
        c.args(["audit", "verify", "--json", "--jwks"])
            .arg(golden.join("jwks.json"))
            .arg("--checkpoints")
            .arg(golden.join("shipped.jsonl"));
        for f in files {
            c.arg("--file").arg(golden.join(f));
        }
        let out = c.args(extra).output().unwrap();
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        (out.status.code(), v)
    };
    let (code, v) = anchors(&["archive-1.jsonl"], &[]);
    assert_eq!(code, Some(0), "{v}");
    let (code, v) = anchors(&["archive-1.jsonl"], &["--expect-head"]);
    assert_eq!(code, Some(2), "{v}");
    let past: Vec<_> = v["shipped_anchors"]["mismatches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["seq"].as_u64().unwrap())
        .collect();
    assert_eq!(past, [5, 10], "{v}");
    let all = ["archive-1.jsonl", "archive-2.jsonl", "retained.jsonl"];
    let (code, v) = anchors(&all, &["--expect-head"]);
    assert_eq!(code, Some(0), "{v}");

    // No entry.
    let (code, out, _) = run(&["none.jsonl"], &[]);
    assert_eq!(code, Some(2), "{out}");
    assert!(out.contains("audit chain: no entries to verify"), "{out}");
    assert!(out.contains("--allow-empty"), "{out}");
    let (code, out, _) = run(&["none.jsonl"], &["--json"]);
    assert_eq!(code, Some(2), "{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (&v["ok"], &v["empty_rejected"]),
        (&json!(false), &json!(true))
    );
    let (code, out, _) = run(&["none.jsonl"], &["--allow-empty"]);
    assert_eq!(code, Some(0), "{out}");
    // Accepted as empty, it still does not run to the shipped head, whatever range it names.
    std::fs::write(path("later.jsonl"), export(1000, 999)).unwrap();
    std::fs::write(path("after.jsonl"), export(7, 6)).unwrap();
    for file in ["none.jsonl", "later.jsonl", "after.jsonl"] {
        let (code, out, _) = run(&[file], &[&shipped[..], &["--allow-empty"]].concat());
        assert_eq!(code, Some(0), "{file}: {out}");
        let (code, out, _) = run(&[file], &[&head[..], &["--allow-empty"]].concat());
        assert_eq!(code, Some(2), "{file}: {out}");
        assert!(out.contains("past the export's end at seq 0"), "{out}");
    }
    let (code, _, err) = run(&[], &["--allow-empty"]);
    assert!(code != Some(0) && err.contains("--file"), "{err}");
}

/// `audit verify --file <export> --tenant <name>` verifies an export of that tenant's chain
/// (multi-tenancy plan PR 5, part 5c): it passes for its own tenant. The export is in format
/// v3 and names its chain (step 13b-4), so read as the default chain's, as another tenant's or
/// as the platform chain's it is refused before any check, with the flag that reads it.
#[test]
fn audit_verify_checks_a_named_tenants_export() {
    use attenuo_audit::{AuditChainsIn, ChainOptions};
    let issuer = Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    });
    let keys: Vec<Value> = issuer
        .trusted_public_keys()
        .into_iter()
        .map(|(kid, pem)| {
            let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let der = STANDARD.decode(b64).unwrap();
            json!({"kty": "OKP", "crv": "Ed25519", "kid": kid,
                   "x": URL_SAFE_NO_PAD.encode(&der[der.len() - 32..])})
        })
        .collect();
    let dir = tempfile::tempdir().unwrap();
    let path = |n: &str| dir.path().join(n);
    std::fs::write(path("jwks.json"), json!({ "keys": keys }).to_string()).unwrap();

    let acme = attenuo_core::TenantId::parse("acme").unwrap();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 2);
    log.start_checkpoint_signer();
    let plain = ChainOptions {
        slack: false,
        synced: false,
    };
    for i in 0..6 {
        log.chain_append(&acme, audit_common::record(i), plain)
            .unwrap();
    }
    log.chain_settle_checkpoints(&acme).unwrap();
    let mut out = Vec::new();
    log.chain_retention(&acme)
        .unwrap()
        .write_export(1, 6, "2026-10-23T00:00:00Z".into(), &mut out)
        .unwrap();
    std::fs::write(path("acme.jsonl"), out).unwrap();

    let run = |extra: &[&str]| {
        let mut c = attenuo();
        c.args(["audit", "verify", "--file"])
            .arg(path("acme.jsonl"))
            .arg("--jwks")
            .arg(path("jwks.json"))
            .args(extra)
            .arg("--json");
        let out = c.output().unwrap();
        let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        (
            out.status.code(),
            v,
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (code, v, err) = run(&["--tenant", "acme"]);
    assert_eq!(code, Some(0), "{v} {err}");
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["checkpoints"], 3, "{v}");
    let header: Value = serde_json::from_str(
        std::fs::read_to_string(path("acme.jsonl"))
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(header["format"], "attenuo-audit-export-v3", "{header}");
    assert_eq!(header["chain"]["tenant"], "acme", "{header}");
    for other in [
        &[][..],
        &["--tenant", "default"][..],
        &["--tenant", "beta"][..],
        &["--platform"][..],
    ] {
        let (code, v, err) = run(other);
        assert_eq!(code, Some(1), "{other:?}: {v} {err}");
        assert!(err.contains("acme"), "{other:?}: {err}");
    }
    // `--source-jwks` vouches for an imported section only: a native chain's export is
    // refused with it, and it needs `--imported-through`.
    std::fs::write(
        path("source.json"),
        jwks_of(&[&issuer_named("https://source.test")]).to_string(),
    )
    .unwrap();
    let source = path("source.json");
    let source = source.to_str().unwrap();
    let (code, _, err) = run(&[
        "--tenant",
        "acme",
        "--source-jwks",
        source,
        "--imported-through",
        "6",
    ]);
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("not imported"), "{err}");
    let (code, _, err) = run(&["--tenant", "acme", "--source-jwks", source]);
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("--imported-through"), "{err}");
    // And it is for a tenant's chain only.
    let (code, _, err) = run(&["--source-jwks", path("jwks.json").to_str().unwrap()]);
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("--tenant"), "{err}");
    // `--tenant` and `--platform` name one chain.
    let (code, _, err) = run(&["--tenant", "acme", "--platform"]);
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("--platform"), "{err}");
    // Shipped items are checked for the default chain only: the two are refused together.
    let (code, _, err) = run(&["--tenant", "acme", "--checkpoints", "x"]);
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("--checkpoints"), "{err}");
    // A name that is no tenant's is refused before anything is read.
    let (code, _, err) = run(&["--tenant", "Not A Tenant"]);
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("--tenant"), "{err}");
}

/// `audit verify --platform --file` verifies an export of the platform chain (format v3,
/// `audit export --platform`) under the platform chain's keys; read as the default chain's or
/// as a tenant's it is refused, and a file of the platform's form with its header edited to
/// another chain fails.
#[test]
fn audit_verify_checks_the_platform_chains_export() {
    use attenuo_audit::{AuditChainsIn, ChainOptions};
    let issuer = Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    });
    let keys: Vec<Value> = issuer
        .trusted_public_keys()
        .into_iter()
        .map(|(kid, pem)| {
            let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let der = STANDARD.decode(b64).unwrap();
            json!({"kty": "OKP", "crv": "Ed25519", "kid": kid,
                   "x": URL_SAFE_NO_PAD.encode(&der[der.len() - 32..])})
        })
        .collect();
    let dir = tempfile::tempdir().unwrap();
    let path = |n: &str| dir.path().join(n);
    std::fs::write(path("jwks.json"), json!({ "keys": keys }).to_string()).unwrap();
    let platform = attenuo_core::TenantId::platform();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 2);
    log.start_checkpoint_signer();
    let plain = ChainOptions {
        slack: false,
        synced: false,
    };
    for i in 0..4 {
        log.chain_append(&platform, audit_common::record(i), plain)
            .unwrap();
    }
    log.chain_settle_checkpoints(&platform).unwrap();
    let mut out = Vec::new();
    log.chain_retention(&platform)
        .unwrap()
        .write_export(1, 4, "2026-12-01T00:00:00Z".into(), &mut out)
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    std::fs::write(path("platform.jsonl"), &text).unwrap();
    std::fs::write(
        path("renamed.jsonl"),
        text.replacen("\"tenant\":\"platform\"", "\"tenant\":\"acme\"", 1),
    )
    .unwrap();
    let run = |file: &str, extra: &[&str]| {
        let mut c = attenuo();
        c.args(["audit", "verify", "--file"])
            .arg(path(file))
            .arg("--jwks")
            .arg(path("jwks.json"))
            .args(extra)
            .arg("--json");
        let out = c.output().unwrap();
        let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        (
            out.status.code(),
            v,
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (code, v, err) = run("platform.jsonl", &["--platform"]);
    assert_eq!(code, Some(0), "{v} {err}");
    assert_eq!(v["ok"], true, "{v}");
    for other in [&[][..], &["--tenant", "acme"][..]] {
        let (code, v, err) = run("platform.jsonl", other);
        assert_eq!(code, Some(1), "{other:?}: {v} {err}");
        assert!(err.contains("--platform"), "{other:?}: {err}");
    }
    // The platform chain's rows read as tenant `acme`'s: every entry names the platform
    // chain, not `acme`, and its checkpoints are signed for the platform chain.
    let (code, v, err) = run("renamed.jsonl", &["--tenant", "acme"]);
    assert_eq!(code, Some(2), "{v} {err}");
    assert_eq!(v["ok"], false, "{v}");
    let (code, v, err) = run("renamed.jsonl", &["--platform"]);
    assert_eq!(code, Some(1), "{v} {err}");
    // Shipped items are the default chain's only.
    let (code, _, err) = run("platform.jsonl", &["--platform", "--checkpoints", "x"]);
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("--checkpoints"), "{err}");
}

/// An imported chain's export verifies with `--source-jwks` only where
/// `--imported-through` says the import ended, and the header's form must agree with it. A
/// source store's later export relabelled as the tenant's chain with the import moved past
/// the source's newer rows is refused; files given in a row must name one form; the report
/// names the chain and its form; `--tenant default` takes no source keys.
#[test]
fn audit_verify_pins_where_an_imported_chain_was_imported() {
    use attenuo_audit::tenant_import::{import_record, marker_for_tests, ImportRecord};
    use attenuo_audit::{
        AuditChainsIn, ChainImport, ChainOptions, CheckpointKeys, CheckpointTrust,
    };
    let (source, target) = (
        issuer_named("https://source.test"),
        issuer_named("https://attenuo.test"),
    );
    let dir = tempfile::tempdir().unwrap();
    let path = |n: &str| dir.path().join(n);
    std::fs::write(path("jwks.json"), jwks_of(&[&target]).to_string()).unwrap();
    std::fs::write(path("source.json"), jwks_of(&[&source]).to_string()).unwrap();
    std::fs::write(path("both.json"), jwks_of(&[&source, &target]).to_string()).unwrap();
    // The source: six rows, imported into `acme`, then four more of its own.
    let source_log = log(&source, 0);
    let import = ChainImport {
        entries: source_log.range(1, 100).unwrap(),
        checkpoints: source_log.checkpoints_between(0, u64::MAX).unwrap(),
        anchors: Vec::new(),
    };
    let acme = attenuo_core::TenantId::parse("acme").unwrap();
    let store = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(target.detached_signer(), 100);
    let source_keys = CheckpointKeys::from_jwks(&jwks_of(&[&source])).unwrap();
    store.chain_import(&acme, &import, &source_keys).unwrap();
    let own = CheckpointKeys::from_jwks(&jwks_of(&[&target])).unwrap();
    store
        .chain_apply_trust(
            &acme,
            CheckpointTrust::of_keys(&own).with_source_keys(&source_keys),
        )
        .unwrap();
    let head = import.entries.last().unwrap();
    let at = time::OffsetDateTime::now_utc();
    let marker = marker_for_tests(head, &source);
    store
        .with_connection(|c| {
            c.execute(
                "INSERT INTO audit_meta (key, value) VALUES ('tenant_import:acme', ?1)",
                [marker.to_text()],
            )?;
            Ok(())
        })
        .unwrap();
    let plain = ChainOptions {
        slack: false,
        synced: false,
    };
    store
        .chain_append(
            &acme,
            import_record(&marker, &acme, ImportRecord::Tenant, at),
            plain,
        )
        .unwrap();
    store.chain_checkpoint_signed(&acme, at).unwrap();
    store
        .chain_append(&acme, audit_common::record(9), plain)
        .unwrap();
    store.chain_checkpoint_signed(&acme, at).unwrap();
    for i in 6..10 {
        source_log.append(audit_common::record(i)).unwrap();
        source_log.settle_checkpoints().unwrap();
    }
    let export = |from: u64, to: u64, name: &str| {
        let mut out = Vec::new();
        store
            .chain_retention(&acme)
            .unwrap()
            .write_export(from, to, "2026-12-01T00:00:00Z".into(), &mut out)
            .unwrap();
        std::fs::write(path(name), out).unwrap();
    };
    export(1, 8, "whole.jsonl");
    export(1, 6, "imported.jsonl");
    export(7, 8, "own.jsonl");
    export(8, 8, "tail.jsonl");
    // The source's export of seq 1 to 10, relabelled as `acme`'s chain imported through 10.
    let mut relabelled = ExportHeader::new(1, 10, "2026-12-01T00:00:00Z".into());
    relabelled.format = attenuo_audit::EXPORT_FORMAT_V3.into();
    relabelled.chain = Some(attenuo_audit::ExportChain {
        tenant: "acme".into(),
        genesis_version: 1,
        base_seq: 0,
        v2_from_seq: 11,
    });
    let mut text = header_line(&relabelled);
    for e in source_log.range(1, 10).unwrap() {
        text.push_str(&entry_line(&e));
    }
    for c in source_log.checkpoints_between(0, 10).unwrap() {
        text.push_str(&checkpoint_line(&c));
    }
    std::fs::write(path("relabelled.jsonl"), text).unwrap();
    // `own.jsonl` with its header's `base_seq` changed: a form of its own.
    let own_text = std::fs::read_to_string(path("own.jsonl")).unwrap();
    let moved = own_text.replacen("\"base_seq\":0", "\"base_seq\":3", 1);
    assert_ne!(moved, own_text);
    std::fs::write(path("own-moved.jsonl"), moved).unwrap();
    // `tail.jsonl` relabelled as a chain started here.
    let tail = std::fs::read_to_string(path("tail.jsonl")).unwrap();
    let native = tail
        .replacen("\"genesis_version\":1", "\"genesis_version\":2", 1)
        .replacen("\"v2_from_seq\":7", "\"v2_from_seq\":1", 1);
    assert_ne!(native, tail);
    std::fs::write(path("native.jsonl"), native).unwrap();

    let run = |files: &[&str], keys: &str, extra: &[&str], json: bool| {
        let mut c = attenuo();
        c.args(["audit", "verify"]);
        for f in files {
            c.arg("--file").arg(path(f));
        }
        c.arg("--jwks").arg(path(keys)).args(extra);
        if json {
            c.arg("--json");
        }
        let out = c.output().unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let src = path("source.json");
    let src = src.to_str().unwrap();
    let pinned = |through: &str| -> Vec<String> {
        [
            "--tenant",
            "acme",
            "--source-jwks",
            src,
            "--imported-through",
            through,
        ]
        .iter()
        .map(ToString::to_string)
        .collect()
    };
    fn args(v: &[String]) -> Vec<&str> {
        v.iter().map(String::as_str).collect()
    }
    // The whole chain, with the import's end as it is: ok, and the report names the form.
    let (code, out, err) = run(&["whole.jsonl"], "jwks.json", &args(&pinned("6")), true);
    assert_eq!(code, Some(0), "{out} {err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        v["chain"],
        json!({
            "name": "acme",
            "genesis_version": 1,
            "base_seq": 0,
            "v2_from_seq": 7,
            "form_signed": true,
        }),
        "{v}"
    );
    let (code, out, err) = run(&["whole.jsonl"], "jwks.json", &args(&pinned("6")), false);
    assert_eq!(code, Some(0), "{out} {err}");
    assert!(
        out.contains("chain: acme (genesis_version 1, base_seq 0, v2_from_seq 7)\n"),
        "{out}"
    );
    // A file that neither starts at seq 1 nor holds the tenant's first own row: nothing in it
    // vouches for the form, so the report gives it as the header states it, not as a fact.
    let (code, out, err) = run(&["tail.jsonl"], "jwks.json", &["--tenant", "acme"], false);
    assert_eq!(code, Some(0), "{out} {err}");
    assert!(
        out.contains(
            "chain: acme (genesis_version 1, base_seq 0, v2_from_seq 7), as the header states, \
             not signed"
        ),
        "{out}"
    );
    let (code, out, err) = run(&["tail.jsonl"], "jwks.json", &["--tenant", "acme"], true);
    assert_eq!(code, Some(0), "{out} {err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["chain"]["form_signed"], false, "{v}");
    // The tenant's own rows, from its `tenant.import` record: they show where the import
    // ended, not where it started (`own-moved.jsonl` is the same file with another
    // `base_seq`, and verifies as well), so the form is the header's.
    for f in ["own.jsonl", "own-moved.jsonl"] {
        let (code, out, err) = run(&[f], "jwks.json", &args(&pinned("6")), false);
        assert_eq!(code, Some(0), "{f}: {out} {err}");
        assert!(
            out.contains("as the header states, not signed"),
            "{f}: {out}"
        );
    }
    // The tenant's last row with a header that calls the chain a native one: it verifies
    // under the tenant's checkpoint, which does not name the form, so the form is the
    // header's.
    let (code, out, err) = run(&["native.jsonl"], "jwks.json", &["--tenant", "acme"], true);
    assert_eq!(code, Some(0), "{out} {err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["chain"]["genesis_version"], 2, "{v}");
    assert!(v["last_signed_seq"].is_u64(), "{v}");
    assert_eq!(v["chain"]["form_signed"], false, "{v}");
    // The imported rows alone start at seq 1 but end below the tenant's first own row: they
    // verify, but say nothing of where the import ended, so the form is the header's.
    let (code, out, err) = run(&["imported.jsonl"], "jwks.json", &args(&pinned("6")), true);
    assert_eq!(code, Some(0), "{out} {err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["chain"]["form_signed"], false, "{v}");
    // Any other end: refused, saying why.
    for wrong in ["5", "7"] {
        let (code, out, err) = run(&["whole.jsonl"], "jwks.json", &args(&pinned(wrong)), true);
        assert_eq!(code, Some(1), "{wrong}: {out} {err}");
        assert!(err.contains("not signed"), "{wrong}: {err}");
    }
    // The imported rows alone: only with the true end.
    let (code, out, err) = run(&["imported.jsonl"], "jwks.json", &args(&pinned("6")), true);
    assert_eq!(code, Some(0), "{out} {err}");
    let (code, _, err) = run(&["imported.jsonl"], "jwks.json", &args(&pinned("7")), true);
    assert_eq!(code, Some(1), "{err}");
    let (code, out, _) = run(
        &["imported.jsonl"],
        "jwks.json",
        &["--tenant", "acme", "--source-jwks", src],
        true,
    );
    assert_ne!(code, Some(0), "{out}");
    // The relabelled source export: refused under the true end.
    let (code, out, err) = run(
        &["relabelled.jsonl"],
        "jwks.json",
        &args(&pinned("6")),
        true,
    );
    assert_eq!(code, Some(1), "{out} {err}");
    assert!(err.contains("ends at seq 10"), "{err}");
    // Files in a row: one form, or the set fails.
    let (code, out, err) = run(
        &["imported.jsonl", "own.jsonl"],
        "jwks.json",
        &args(&pinned("6")),
        true,
    );
    assert_eq!(code, Some(0), "{out} {err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["chain"]["v2_from_seq"], 7, "{v}");
    let (code, out, err) = run(
        &["imported.jsonl", "own-moved.jsonl"],
        "jwks.json",
        &args(&pinned("6")),
        true,
    );
    assert_eq!(code, Some(2), "{out} {err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert!(
        v["links"].as_array().unwrap().iter().any(|l| l["reason"]
            .as_str()
            .unwrap()
            .contains("different chains or forms")),
        "{v}"
    );
    // A key given in both sets is refused.
    let (code, _, err) = run(&["whole.jsonl"], "both.json", &args(&pinned("6")), true);
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("--source-jwks alone"), "{err}");
    // The default chain is never imported: no source keys for it.
    std::fs::write(path("default.jsonl"), export_text(&log(&target, 0))).unwrap();
    let (code, out, err) = run(
        &["default.jsonl"],
        "jwks.json",
        &[
            "--tenant",
            "default",
            "--source-jwks",
            src,
            "--imported-through",
            "6",
        ],
        true,
    );
    assert_eq!(code, Some(1), "{out} {err}");
    assert!(err.contains("never imported"), "{err}");
}

/// A server that answers `GET <path>` with `body` and anything else with a 404, until the
/// test ends.
fn serving(path: &'static str, body: String) -> String {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if stream.read(&mut byte).unwrap_or(0) == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head).into_owned();
            let first = head.lines().next().unwrap_or_default().to_string();
            let (status, body) = if first == format!("GET {path} HTTP/1.1") {
                ("200 OK", body.clone())
            } else {
                ("404 Not Found", "{}".to_owned())
            };
            let answer = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                 connection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(answer.as_bytes());
            let _ = stream.flush();
        }
    });
    url
}

/// Without `--jwks`, `audit verify --file --tenant <name>` takes the tenant's keys from
/// `<server>/t/<name>/.well-known/jwks.json`, the tenant's JWKS, and from nowhere else.
#[test]
fn audit_verify_fetches_a_tenants_keys_from_its_jwks_url() {
    use attenuo_audit::{AuditChainsIn, ChainOptions};
    let issuer = issuer_named("https://attenuo.test");
    let dir = tempfile::tempdir().unwrap();
    let acme = attenuo_core::TenantId::parse("acme").unwrap();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 2);
    log.start_checkpoint_signer();
    let plain = ChainOptions {
        slack: false,
        synced: false,
    };
    for i in 0..4 {
        log.chain_append(&acme, audit_common::record(i), plain)
            .unwrap();
    }
    log.chain_settle_checkpoints(&acme).unwrap();
    let mut out = Vec::new();
    log.chain_retention(&acme)
        .unwrap()
        .write_export(1, 4, "2026-12-01T00:00:00Z".into(), &mut out)
        .unwrap();
    let file = dir.path().join("acme.jsonl");
    std::fs::write(&file, out).unwrap();
    let url = serving(
        "/t/acme/.well-known/jwks.json",
        jwks_of(&[&issuer]).to_string(),
    );
    let run = |tenant: &str| {
        let mut c = attenuo();
        c.args(["--server", &url, "audit", "verify", "--file"])
            .arg(&file)
            .args(["--tenant", tenant, "--json"]);
        c.output().unwrap()
    };
    let out = run("acme");
    assert_eq!(
        out.status.code(),
        Some(0),
        "{} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true, "{v}");
}
