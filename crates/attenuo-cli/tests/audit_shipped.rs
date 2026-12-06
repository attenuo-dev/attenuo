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

/// `audit verify --file <export> --tenant <name>` verifies an export of that tenant's chain
/// (multi-tenancy plan PR 5, part 5c): it passes for its own tenant and fails as the default
/// chain's or as another tenant's, since the chain starts from the tenant's own genesis and
/// its checkpoints are signed for it.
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
    for other in [
        &[][..],
        &["--tenant", "default"][..],
        &["--tenant", "beta"][..],
    ] {
        let (code, v, err) = run(other);
        assert_eq!(code, Some(2), "{other:?}: {v} {err}");
        assert_eq!(v["ok"], false, "{other:?}: {v}");
    }
    // Shipped items are checked for the default chain only: the two are refused together.
    let (code, _, err) = run(&["--tenant", "acme", "--checkpoints", "x"]);
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("--checkpoints"), "{err}");
    // A name that is no tenant's is refused before anything is read.
    let (code, _, err) = run(&["--tenant", "Not A Tenant"]);
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("--tenant"), "{err}");
}
