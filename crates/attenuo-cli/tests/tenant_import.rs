//! `attenuo tenant import` as the binary runs it: its checks and its flags. Into a SQLite file it
//! runs in every build, and needs a build with Postgres support for a URL. A whole import, with
//! servers before and after it, is in `tests/tenancy.rs`.

#[path = "../../attenuo-audit/tests/common/mod.rs"]
mod audit_common;
mod common;

use attenuo_audit::AuditSink as _;
use serde_json::Value;

use common::attenuo;

/// A SQLite store with records.
fn store(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    let log = attenuo_audit::SqliteAudit::open(&path).unwrap();
    for i in 0..3 {
        log.append(audit_common::record(i)).unwrap();
    }
    drop(log);
    path
}

/// The JWK Set of `key`, its public part only.
fn jwks_of(key: &attenuo_token::Issuer) -> String {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine as _;
    let pem = key.public_key_pem();
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = STANDARD.decode(b64).unwrap();
    let x = URL_SAFE_NO_PAD.encode(&der[der.len() - 32..]);
    let key = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "kid": key.key_id(), "x": x});
    serde_json::json!({ "keys": [key] }).to_string()
}

/// Write a file that only its owner reads.
fn private(path: &std::path::Path, text: &str) {
    std::fs::write(path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn import_args(cmd: &mut std::process::Command, dir: &std::path::Path, from: &std::path::Path) {
    cmd.args(["tenant", "import", "--from"])
        .arg(from)
        .args(["--as", "gamma", "--jwks"])
        .arg(dir.join("source.jwks.json"))
        .arg("--config")
        .arg(dir.join("attenuo.toml"))
        .args(["--operator", "ops"]);
}

/// `tenant import` of the shipped command, in every build: its checks run. The name comes first,
/// then the keys, then the config; nothing is written.
#[test]
fn tenant_import_makes_its_checks_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let source = store(dir.path(), "source.sqlite");
    let target = store(dir.path(), "target.sqlite");
    let (source_before, target_before) = (
        std::fs::read(&source).unwrap(),
        std::fs::read(&target).unwrap(),
    );
    let refused = |code: &str| {
        let mut cmd = attenuo();
        import_args(&mut cmd, dir.path(), &source);
        let out = cmd.arg("--db").arg(&target).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains(&format!("tenant import refused ({code})")),
            "{err}"
        );
        assert!(out.stdout.is_empty());
        let mut cmd = attenuo();
        cmd.arg("--json");
        import_args(&mut cmd, dir.path(), &source);
        let out = cmd.arg("--db").arg(&target).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["refused"]["code"], code);
    };
    refused("jwks_invalid");
    std::fs::write(dir.path().join("source.jwks.json"), r#"{"keys":[]}"#).unwrap();
    refused("config_invalid");
    // The config of a server without tenancy.
    std::fs::write(dir.path().join("attenuo.toml"), "").unwrap();
    refused("config_invalid");
    assert!(std::fs::read(&source).unwrap() == source_before);
    assert!(
        std::fs::read(&target).unwrap() == target_before,
        "the target is not changed"
    );
}

/// A Postgres target needs a build with Postgres support. A build without it says so and exits
/// 1, once the keys and the config were read and before any connection. A build with it goes on
/// to the source, which it checks before it connects, and refuses this one: nothing in it is
/// signed.
#[test]
fn tenant_import_into_a_url_needs_postgres_support() {
    let dir = tempfile::tempdir().unwrap();
    let source = store(dir.path(), "source.sqlite");
    let url = "postgres://attenuo@127.0.0.1:1/none";
    let platform = dir.path().join("keys/platform");
    std::fs::create_dir_all(dir.path().join("tenants")).unwrap();
    std::fs::create_dir_all(&platform).unwrap();
    let issuer = || {
        attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.test".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        })
    };
    let source_keys = jwks_of(&issuer());
    std::fs::write(dir.path().join("source.jwks.json"), source_keys).unwrap();
    for name in [platform.join("signing.pem"), dir.path().join("issuer.pem")] {
        private(&name, &issuer().private_key_pem());
    }
    let path = |p: &str| dir.path().join(p).display().to_string();
    std::fs::write(
        dir.path().join("attenuo.toml"),
        format!(
            "[server]\npublic_url = \"https://attenuo.test\"\n\
             [issuer]\nprivate_key_pem_path = {:?}\n\
             [store]\nbackend = \"postgres\"\nurl = {url:?}\npool_size = 4\n\
             [tenancy]\nenabled = true\ndirectory = {:?}\nkeys_directory = {:?}\n\
             egress_allow = [\"10.0.0.0/8\"]\n",
            path("issuer.pem"),
            path("tenants"),
            path("keys"),
        ),
    )
    .unwrap();
    for json in [false, true] {
        let mut cmd = attenuo();
        if json {
            cmd.arg("--json");
        }
        import_args(&mut cmd, dir.path(), &source);
        let out = cmd.args(["--url", url]).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        let says = err.contains("built without Postgres support")
            && err.contains("`attenuo tenant import --url` is not available");
        if cfg!(feature = "postgres") {
            assert_eq!(out.status.code(), Some(2), "{out:?}");
            let all = err + String::from_utf8_lossy(&out.stdout);
            assert!(!says && all.contains("source_unverified"), "{all}");
        } else {
            assert_eq!(out.status.code(), Some(1), "{out:?}");
            assert!(says, "{err}");
        }
    }
}

/// Its flags are checked as usage: a source, a name, keys, a config, one
/// target and an operator are required.
#[test]
fn tenant_import_needs_its_source_name_keys_config_and_one_target() {
    let full = [
        "tenant",
        "import",
        "--from",
        "s.sqlite",
        "--as",
        "gamma",
        "--jwks",
        "k.json",
        "--config",
        "a.toml",
        "--db",
        "t.sqlite",
        "--operator",
        "ops",
    ];
    let mut cases: Vec<Vec<&str>> = Vec::new();
    // Each required flag left out, with its value.
    for at in [2, 4, 6, 8, 10, 12] {
        let mut v = full.to_vec();
        v.drain(at..at + 2);
        cases.push(v);
    }
    let mut both = full.to_vec();
    both.extend(["--url", "postgres://u@h/d"]);
    cases.push(both);
    for args in cases {
        let out = attenuo().args(&args).output().unwrap();
        assert_ne!(out.status.code(), Some(0), "{args:?}");
        assert_ne!(
            out.status.code(),
            Some(2),
            "{args:?}: a usage error is not a refusal"
        );
    }
    // All of them: no usage error, and the first file that is not there is named.
    let out = attenuo().args(full).output().unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("refused (jwks_invalid)"), "{err}");
}
