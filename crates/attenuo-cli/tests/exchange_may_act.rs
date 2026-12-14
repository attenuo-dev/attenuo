//! `attenuo token exchange` and `token root` with `--no-delegation | --may-act` against a real server: what the new
//! token's `may_act` says, and who can exchange it next.

// Configs are built field by field from `Config::default()`, as in the server tests.
#![allow(clippy::field_reassign_with_default)]

mod common;

use std::process::{Command, Output};

use attenuo_proxy::testing::spawn_router;
use attenuo_server::config::AgentConfig;
use attenuo_server::Config;
use serde_json::Value;

use common::attenuo;

const ADMIN: &str = "may-act-test-admin";

/// Run the CLI off the async runtime (the server runs on it).
async fn run(mut cmd: Command) -> Output {
    tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap()
}

fn ok(out: &Output) -> String {
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    stdout
}

fn agent(id: &str) -> AgentConfig {
    use sha2::Digest;
    AgentConfig::with_secret_sha256(
        id,
        hex::encode(sha2::Sha256::digest(format!("{id}-secret").as_bytes())),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn no_delegation_makes_a_token_nobody_may_exchange() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.issuer.private_key_pem_path = Some(dir.path().join("issuer.pem"));
    cfg.audit.sqlite_path = ":memory:".into();
    cfg.admin.token = Some(ADMIN.into());
    cfg.dev.allow_root_mint = true;
    cfg.agents = vec![agent("coder"), agent("reviewer")];
    let (router, state) = attenuo_server::build(&cfg).unwrap();
    let server = spawn_router(router).await.unwrap();
    let url = server.url("").trim_end_matches('/').to_string();

    let mut c = attenuo();
    c.env("ATTENUO_ADMIN_TOKEN", ADMIN)
        .args(["--server", &url, "--json", "token", "root"])
        .args([
            "--subject",
            "alice",
            "--agent",
            "planner",
            "--cap",
            "github:*",
        ]);
    let root: Value = serde_json::from_str(&ok(&run(c).await)).unwrap();
    let root = root["access_token"].as_str().unwrap().to_string();
    let exchange = |parent: &str, actor: &str, extra: &[&str]| {
        let mut c = attenuo();
        c.env("ATTENUO_TOKEN", parent)
            .env("ATTENUO_CLIENT_SECRET", format!("{actor}-secret"))
            .args(["--server", &url, "--json", "token", "exchange"])
            .args(["--actor", actor, "--cap", "github:read_file"])
            .args(extra);
        c
    };
    let may_act = |token: &str| {
        state
            .tenants()
            .default_tenant()
            .keys()
            .verifier
            .verify(token, time::OffsetDateTime::now_utc())
            .unwrap()
            .claims
            .may_act
            .map(|m| m.sub)
    };

    // --no-delegation: `may_act: []` in the token, and the next exchange is refused (and
    // audited, so the error names the record).
    let child: Value =
        serde_json::from_str(&ok(
            &run(exchange(&root, "coder", &["--no-delegation"])).await
        ))
        .unwrap();
    let child = child["access_token"].as_str().unwrap().to_string();
    assert_eq!(may_act(&child), Some(Vec::new()));
    let out = run(exchange(&child, "reviewer", &[])).await;
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("(may_act)"), "{err}");
    assert!(err.contains("\ndecision "), "{err}");
    let refused_id = err
        .lines()
        .find_map(|l| l.strip_prefix("decision "))
        .unwrap()
        .trim()
        .to_string();

    // The refusal is found by tool and decision (it is kind `decision`, not `exchange`), and
    // `audit show --id` opens it.
    let audit = |args: &[&str]| {
        let mut c = attenuo();
        c.env("ATTENUO_ADMIN_TOKEN", ADMIN)
            .args(["--server", &url])
            .args(args);
        c
    };
    let lines = ok(&run(audit(&[
        "--json",
        "audit",
        "tail",
        "--tool",
        "token.exchange",
        "--decision",
        "deny",
    ]))
    .await);
    let refused: Vec<Value> = lines
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(refused.len(), 1, "{lines}");
    let record = &refused[0]["record"];
    assert_eq!(record["id"], refused_id.as_str());
    assert_eq!(record["kind"], "decision");
    assert_eq!(record["reason"], "exchange_actor_not_permitted");
    let shown = ok(&run(audit(&["audit", "show", "--id", &refused_id])).await);
    assert!(shown.contains("DENY  attenuo/token.exchange"), "{shown}");
    assert!(
        shown.contains("reason=exchange_actor_not_permitted"),
        "{shown}"
    );
    let issued = ok(&run(audit(&["audit", "export", "--kind", "exchange"])).await);
    assert!(
        !issued.contains(&refused_id),
        "--kind exchange lists issued exchanges only"
    );

    // `audit export --tool token.exchange --decision deny` holds exactly the refusal, and its
    // header names both filters.
    let export = ok(&run(audit(&[
        "audit",
        "export",
        "--tool",
        "token.exchange",
        "--decision",
        "deny",
    ]))
    .await);
    let lines: Vec<Value> = export
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines[0]["type"], "header", "{export}");
    assert_eq!(
        lines[0]["filter"],
        serde_json::json!({"tool": "token.exchange", "decision": "deny"}),
        "{export}"
    );
    let entries: Vec<&Value> = lines.iter().filter(|l| l["type"] == "entry").collect();
    assert_eq!(entries.len(), 1, "{export}");
    assert_eq!(entries[0]["record"]["id"], refused_id.as_str());
    assert_eq!(entries[0]["record"]["tool"], "token.exchange");
    assert_eq!(entries[0]["record"]["decision"], "deny");

    // `audit verify --file` refuses it exactly as it refuses a `--kind` export, and accepts
    // the unfiltered one.
    let verify_file = |name: &str, args: &[&str]| {
        let path = dir.path().join(name);
        let mut c = audit(&["audit", "export", "--out"]);
        c.arg(&path).args(args);
        (c, path)
    };
    let mut refusals = Vec::new();
    for (name, args) in [
        ("kind.jsonl", &["--kind", "exchange"][..]),
        (
            "tool.jsonl",
            &["--tool", "token.exchange", "--decision", "deny"][..],
        ),
        ("decision.jsonl", &["--decision", "allow"][..]),
    ] {
        let (c, path) = verify_file(name, args);
        ok(&run(c).await);
        let mut v = audit(&["audit", "verify", "--allow-unsigned-tail", "--file"]);
        v.arg(&path);
        let out = run(v).await;
        let err = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(err.contains("the export is filtered"), "{name}: {err}");
        // The message names the file it is about; the rest must be the same for all three.
        let file = path.display().to_string();
        assert!(err.contains(&file), "{name}: {err}");
        refusals.push((out.status.code(), err.replace(&file, "<file>")));
    }
    assert!(refusals.windows(2).all(|w| w[0] == w[1]), "{refusals:?}");
    let (c, path) = verify_file("all.jsonl", &[]);
    ok(&run(c).await);
    let mut v = audit(&["audit", "verify", "--allow-unsigned-tail", "--file"]);
    v.arg(&path);
    ok(&run(v).await);

    // A bad value fails before any request, as on `audit tail`: a usage error, exit 1.
    let out = run(audit(&["audit", "export", "--decision", "maybe"])).await;
    assert_eq!(out.status.code(), Some(1));
    let out = run(audit(&["audit", "export", "--tool", ""])).await;
    assert_eq!(out.status.code(), Some(1));

    // Without either flag the new token carries no `may_act`: anyone authenticated may
    // exchange it (it does not inherit the parent's list).
    let root2 = {
        let mut c = attenuo();
        c.env("ATTENUO_ADMIN_TOKEN", ADMIN)
            .args(["--server", &url, "--json", "token", "root"])
            .args([
                "--subject",
                "bob",
                "--agent",
                "planner",
                "--cap",
                "github:*",
            ])
            .args(["--may-act", "coder"]);
        let v: Value = serde_json::from_str(&ok(&run(c).await)).unwrap();
        v["access_token"].as_str().unwrap().to_string()
    };
    assert_eq!(may_act(&root2), Some(vec!["coder".to_string()]));
    let open: Value =
        serde_json::from_str(&ok(&run(exchange(&root2, "coder", &[])).await)).unwrap();
    let open = open["access_token"].as_str().unwrap().to_string();
    assert_eq!(may_act(&open), None);
    ok(&run(exchange(&open, "reviewer", &[])).await);

    // `token root --no-delegation`: the root token carries `may_act: []`, so no agent may
    // exchange it; an all-empty `--may-act` on `token root` is refused before sending, and the
    // two flags conflict there too.
    let root_cmd = |subject: &str, extra: &[&str]| {
        let mut c = attenuo();
        c.env("ATTENUO_ADMIN_TOKEN", ADMIN)
            .args(["--server", &url, "--json", "token", "root"])
            .args([
                "--subject",
                subject,
                "--agent",
                "planner",
                "--cap",
                "github:*",
            ])
            .args(extra);
        c
    };
    let sealed: Value =
        serde_json::from_str(&ok(&run(root_cmd("carol", &["--no-delegation"])).await)).unwrap();
    let sealed = sealed["access_token"].as_str().unwrap().to_string();
    assert_eq!(may_act(&sealed), Some(Vec::new()));
    for actor in ["coder", "reviewer"] {
        let out = run(exchange(&sealed, actor, &[])).await;
        assert_eq!(out.status.code(), Some(1));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("(may_act)"), "{err}");
    }
    let out = run(root_cmd("dave", &["--may-act", " , "])).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--no-delegation"));
    let out = run(root_cmd("dave", &["--no-delegation", "--may-act", "coder"])).await;
    assert_eq!(out.status.code(), Some(1), "clap usage error");

    // An empty --may-act is refused before anything is sent, and the two flags conflict.
    let out = run(exchange(&root, "reviewer", &["--may-act", ""])).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--no-delegation"));
    let out = run(exchange(
        &root,
        "reviewer",
        &["--no-delegation", "--may-act", "x"],
    ))
    .await;
    assert_eq!(out.status.code(), Some(1), "clap usage error");

    // `token inspect` says who may exchange each token, and `--verify` covers it: the same
    // token with its `may_act` rewritten decodes to the new list but fails verification.
    let inspect = |token: &str, verify: bool| {
        let mut c = attenuo();
        c.args(["--server", &url, "token", "inspect", token]);
        if verify {
            c.arg("--verify");
        }
        c
    };
    let text = ok(&run(inspect(&child, true)).await);
    assert!(
        text.contains("\nmay_act []: no agent may exchange this token\n"),
        "{text}"
    );
    assert!(text.contains("\nverified: "), "{text}");
    // The key line: the server's one key signed the token and made its `ou_sig`.
    let kid_line = text
        .lines()
        .find(|l| l.starts_with("kid "))
        .expect("kid line");
    let kids: Vec<&str> = kid_line.split_whitespace().collect();
    assert_eq!(kids.len(), 4, "{kid_line}");
    assert_eq!((kids[0], kids[2]), ("kid", "ou_kid"), "{kid_line}");
    assert_eq!(kids[1], kids[3], "{kid_line}");
    let text = ok(&run(inspect(&open, true)).await);
    assert!(
        text.contains("\nmay_act (absent): any authenticated agent may exchange this token\n"),
        "{text}"
    );
    let text = ok(&run(inspect(&root2, false)).await);
    assert!(
        text.contains("\nmay_act coder: only this agent may exchange this token\n"),
        "{text}"
    );
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let parts: Vec<&str> = child.split('.').collect();
    let mut claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    claims["may_act"] = serde_json::json!({"sub": ["reviewer"]});
    let forged = format!(
        "{}.{}.{}",
        parts[0],
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap()),
        parts[2]
    );
    let text = ok(&run(inspect(&forged, false)).await);
    assert!(text.contains("\nmay_act reviewer: "), "{text}");
    assert!(text.contains("signature NOT verified"), "{text}");
    let out = run(inspect(&forged, true)).await;
    assert_eq!(out.status.code(), Some(2), "a failed verification exits 2");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("verification FAILED"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    drop(server);
}
