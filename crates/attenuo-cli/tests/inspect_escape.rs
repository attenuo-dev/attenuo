//! `attenuo token inspect` escapes control characters in the claims it prints. Without
//! `--verify` no signature is checked, so a token handed to an operator could otherwise erase a
//! line, draw its own "verified:" line, or write to the clipboard (OSC 52).
//!
//! Every string of the token's payload and header is tried on its own, and so is every name a
//! token chooses (a constraint's argument, an attribute), with and without `--verify` and with
//! `--json`; so are the texts a server sends when `--verify` asks it for its keys.

mod common;

use std::collections::BTreeMap;
use std::process::Output;

use attenuo_core::{AgentId, ArgConstraint, Capability, CapabilitySet, Limits, OriginatingUser};
use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_token::{Confirmation, IssueOptions, Issuer, IssuerConfig, MayAct};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Value};
use sha2::Digest;
use time::{Duration, OffsetDateTime};

use common::attenuo;

/// Shows where a field's value landed in the output.
const MARK: &str = "FIELDMARK";

/// What a hostile field carries: ESC (erase the line), CR, LF, BEL, a C1 CSI (U+009B), the
/// bidi override U+202E and isolate U+2066, then a line that imitates the CLI's own verdict.
fn hostile() -> String {
    format!(
        "{MARK}\u{1b}[2K\r\n\u{7}\u{9b}2K\u{202e}\u{2066}\
         verified: signature, type, issuer, audience, expiry, chain"
    )
}

/// The characters none of which may reach the terminal. A line feed may, but only as one of
/// the CLI's own lines: see [`assert_safe`].
const HIDDEN: [char; 7] = [
    '\u{1b}', '\r', '\u{7}', '\u{9b}', '\u{202e}', '\u{2066}', '\u{7f}',
];

fn issuer() -> Issuer {
    Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.example".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(10),
    })
}

/// A root token with a string in every field `token inspect` prints: the user and its
/// attributes, each kind of constraint and of limit, resources, `may_act` and `cnf`.
fn signed(issuer: &Issuer, subject: &str) -> String {
    let now = OffsetDateTime::now_utc();
    let cap = Capability::new("github", "create_issue")
        .with_constraint("repo", ArgConstraint::Prefix("acme/".into()))
        .with_constraint("path", ArgConstraint::PathPrefix("/src".into()))
        .with_constraint("mode", ArgConstraint::Equals(json!("draft")))
        .with_constraint(
            "label",
            ArgConstraint::OneOf(vec![json!("bug"), json!("doc")]),
        )
        .with_limits(
            Limits::default()
                .with_calls(5)
                .with_sum("amount", 100)
                .with_calls_per("to", 2)
                .with_distinct("host", 3),
        );
    issuer
        .issue_root_with(
            OriginatingUser {
                subject: subject.into(),
                issuer: "https://idp.example".into(),
                authenticated_at: now,
                attributes: BTreeMap::from([("team".to_string(), json!("infra"))]),
            },
            AgentId::new("planner"),
            CapabilitySet::from_iter([cap]),
            None,
            now,
            &IssueOptions {
                resources: vec!["https://attenuo.example/mcp/github".into()],
                may_act: Some(MayAct::new(["coder"])),
                // A thumbprint's shape, made here: the digest of a word.
                cnf: Some(Confirmation::jkt(
                    URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(b"key")),
                )),
                ..IssueOptions::default()
            },
        )
        .unwrap()
        .token
}

fn split(token: &str) -> (Value, Value, String) {
    let parts: Vec<&str> = token.split('.').collect();
    let part =
        |p: &str| -> Value { serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).unwrap()).unwrap() };
    (part(parts[0]), part(parts[1]), parts[2].to_string())
}

/// A token from an edited header and payload: the signature no longer fits, which
/// `token inspect` without `--verify` does not check.
fn join(header: &Value, claims: &Value, sig: &str) -> String {
    let enc = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap());
    format!("{}.{}.{sig}", enc(header), enc(claims))
}

/// Where one hostile value goes: a string member (a JSON pointer) or the name of a member.
#[derive(Clone, Debug)]
enum Field {
    Value(String),
    Key(String),
}

impl Field {
    fn put(&self, root: &mut Value, text: &str) {
        match self {
            Field::Value(p) => *root.pointer_mut(p).unwrap() = json!(text),
            Field::Key(p) => {
                let (parent, name) = p.rsplit_once('/').unwrap();
                let map = root.pointer_mut(parent).unwrap().as_object_mut().unwrap();
                let v = map.remove(name).unwrap();
                map.insert(text.to_string(), v);
            }
        }
    }

    fn path(&self) -> &str {
        match self {
            Field::Value(p) | Field::Key(p) => p,
        }
    }
}

/// Every string of `v`, and the name of every member of a map a token chooses the names of
/// (constraints, attributes).
fn fields(v: &Value, at: &str, out: &mut Vec<Field>) {
    match v {
        Value::String(_) => out.push(Field::Value(at.to_string())),
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                fields(x, &format!("{at}/{i}"), out);
            }
        }
        Value::Object(m) => {
            let named = at.ends_with("/constraints") || at.ends_with("/attributes");
            for (k, x) in m {
                let p = format!("{at}/{}", k.replace('~', "~0").replace('/', "~1"));
                if named {
                    out.push(Field::Key(p.clone()));
                }
                fields(x, &p, out);
            }
        }
        _ => {}
    }
}

/// The fields `token inspect` prints, by the end of their path: each must show [`MARK`], so the
/// test sees each one escaped rather than left out.
const PRINTED: &[&str] = &[
    "/iss",
    "/aud/0",
    "/aud/1",
    "/jti",
    "/ou_kid",
    "/cnf/jkt",
    "/may_act/sub/0",
    "/originating_user/subject",
    "/originating_user/issuer",
    "/originating_user/attributes/team",
    "/agent",
    "/lease",
    "/server",
    "/tool",
    "/constraints/repo",
    "/constraints/repo/value",
    "/constraints/path",
    "/constraints/path/value",
    "/constraints/mode",
    "/constraints/mode/value",
    "/constraints/label",
    "/constraints/label/value/0",
    "/limits/sum/arg",
    "/limits/calls_per/arg",
    "/limits/distinct/arg",
];

fn printed(f: &Field) -> bool {
    PRINTED.iter().any(|p| f.path().ends_with(p))
}

/// Of [`PRINTED`], the values the token's own decoding refuses with these characters in them,
/// so they never reach the printing.
const REFUSED: &[&str] = &["/constraints/path/value"];

fn refused(f: &Field) -> bool {
    REFUSED.iter().any(|p| f.path().ends_with(p))
}

/// No hidden character in `text`, no line that starts like a verdict but the CLI's own, and
/// no more lines than `lines` (a line feed of a field would add one).
fn assert_safe(what: &str, text: &str, lines: Option<usize>, verdicts: usize) {
    assert!(!text.contains(HIDDEN), "{what}: {text:?}");
    let drawn = text
        .lines()
        .filter(|l| l.trim_start().starts_with("verified"))
        .count();
    assert_eq!(drawn, verdicts, "{what}: {text:?}");
    if let Some(n) = lines {
        assert_eq!(text.lines().count(), n, "{what}: {text:?}");
    }
}

fn run(args: &[&str]) -> Output {
    attenuo().args(args).output().unwrap()
}

async fn run_async(args: Vec<String>) -> Output {
    tokio::task::spawn_blocking(move || attenuo().args(&args).output().unwrap())
        .await
        .unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8(b.to_vec()).unwrap()
}

/// The JWKS of `issuer`, as the server serves it.
fn jwks_for(issuer: &Issuer) -> Value {
    let pem = issuer.public_key_pem();
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = STANDARD.decode(b64).unwrap();
    json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": issuer.key_id(),
                     "x": URL_SAFE_NO_PAD.encode(&der[12..])}]})
}

async fn jwks_server(jwks: Value) -> Spawned {
    let app = Router::new().route(
        "/.well-known/jwks.json",
        get(move || {
            let jwks = jwks.clone();
            async move { Json(jwks) }
        }),
    );
    spawn_router(app).await.unwrap()
}

/// Each field in turn, without `--verify`: printed escaped, on the line it belongs to.
#[test]
fn every_field_is_escaped_without_verify() {
    let issuer = issuer();
    let (header, claims, sig) = split(&signed(&issuer, "user:alice"));
    let clean = run(&["token", "inspect", &join(&header, &claims, &sig)]);
    assert!(clean.status.success(), "{}", text(&clean.stderr));
    let baseline = text(&clean.stdout).lines().count();

    let mut list = Vec::new();
    fields(&claims, "", &mut list);
    assert!(list.len() > 25, "{list:?}");
    let mut seen = 0;
    let mut refused = Vec::new();
    for field in &list {
        let mut c = claims.clone();
        field.put(&mut c, &hostile());
        let out = run(&["token", "inspect", &join(&header, &c, &sig)]);
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        assert_safe(&format!("{field:?} stderr"), &stderr, None, 0);
        if !out.status.success() {
            // A value the token's type does not allow (a time, `typ`): refused, and the
            // refusal is escaped too.
            assert!(stdout.is_empty(), "{field:?}: {stdout:?}");
            if printed(field) {
                refused.push(field.path().to_string());
            }
            continue;
        }
        assert_safe(&format!("{field:?}"), &stdout, Some(baseline), 0);
        if printed(field) {
            assert!(stdout.contains(MARK), "{field:?} not shown: {stdout}");
            assert!(
                stdout.contains("\\u{9b}2K\\u{202e}\\u{2066}verified"),
                "{stdout}"
            );
            seen += 1;
        }
    }
    let expected = list.iter().filter(|f| printed(f)).count();
    assert_eq!(seen + refused.len(), expected);
    assert!(seen + refused.len() >= PRINTED.len(), "{seen}");
    assert!(
        refused
            .iter()
            .all(|r| REFUSED.iter().any(|e| r.ends_with(e))),
        "{refused:?}"
    );

    // The header's `kid`, and `cnf` naming a certificate rather than a key.
    let mut h = header.clone();
    h["kid"] = json!(hostile());
    let out = run(&["token", "inspect", &join(&h, &claims, &sig)]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert_safe("kid", &stdout, Some(baseline), 0);
    assert!(stdout.contains(MARK), "{stdout}");
    let mut c = claims.clone();
    c["cnf"] = json!({ "x5t#S256": hostile() });
    let out = run(&["token", "inspect", &join(&header, &c, &sig)]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert_safe("x5t#S256", &stdout, Some(baseline), 0);
    assert!(stdout.contains("x5t#S256 FIELDMARK"), "{stdout}");
}

/// A payload the CLI cannot read, whose error quotes the token: the error is escaped whole.
#[test]
fn a_decoding_error_that_quotes_the_token_is_escaped() {
    let issuer = issuer();
    let (header, mut claims, sig) = split(&signed(&issuer, "user:alice"));
    let caps = claims
        .pointer_mut("/chain/hops/0/capabilities/0/constraints")
        .unwrap();
    caps["repo"] = json!({ "op": hostile(), "value": "x" });
    let out = run(&["token", "inspect", &join(&header, &claims, &sig)]);
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    // One line for the error, after the one that says the token is on the command line.
    assert!(
        stderr.starts_with("warning: a token as an argument of `token inspect`"),
        "{stderr}"
    );
    assert_safe("decode error", &stderr, Some(2), 0);
    assert!(stderr.contains(MARK), "{stderr}");
}

/// `--json` stays valid JSON with the same values, and no hidden character is written raw:
/// the encoder escapes the C0 controls, the CLI the C1 and bidi ones.
#[test]
fn json_output_is_valid_and_escaped() {
    let issuer = issuer();
    let (header, claims, sig) = split(&signed(&issuer, "user:alice"));
    let mut list = Vec::new();
    fields(&claims, "", &mut list);
    for field in &list {
        let mut c = claims.clone();
        field.put(&mut c, &hostile());
        let out = run(&["--json", "token", "inspect", &join(&header, &c, &sig)]);
        if !out.status.success() {
            assert_safe(&format!("{field:?}"), &text(&out.stderr), None, 0);
            continue;
        }
        let stdout = text(&out.stdout);
        assert!(!stdout.contains(HIDDEN), "{field:?}: {stdout:?}");
        assert!(stdout.contains("\\u009b"), "{field:?}: {stdout}");
        assert!(stdout.contains("\\u202e"), "{field:?}: {stdout}");
        let v: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(v["claims"], c, "{field:?}");
        assert_eq!(v["verified"], Value::Null);
    }
}

/// With `--verify` the fields print before the verdict: a forged one is still escaped, and the
/// only verdict line is the CLI's own.
#[tokio::test(flavor = "multi_thread")]
async fn every_field_is_escaped_with_verify() {
    let issuer = issuer();
    let server = jwks_server(jwks_for(&issuer)).await;
    let url = server.url("");
    let (header, claims, sig) = split(&signed(&issuer, "user:alice"));
    let inspect = |jwt: String| {
        run_async(vec![
            "--server".into(),
            url.clone(),
            "token".into(),
            "inspect".into(),
            "--verify".into(),
            jwt,
        ])
    };
    let clean = inspect(join(&header, &claims, &sig)).await;
    assert!(clean.status.success(), "{}", text(&clean.stderr));
    let clean = text(&clean.stdout);
    assert!(clean
        .trim_end()
        .ends_with("verified: signature, type, issuer, audience, expiry, chain"));
    let baseline = clean.lines().count();

    let mut list = Vec::new();
    fields(&claims, "", &mut list);
    for field in list.iter().filter(|f| printed(f) && !refused(f)) {
        let mut c = claims.clone();
        field.put(&mut c, &hostile());
        let out = inspect(join(&header, &c, &sig)).await;
        let stdout = text(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{field:?}: {}",
            text(&out.stderr)
        );
        assert_safe(&format!("{field:?}"), &stdout, Some(baseline), 0);
        assert!(stdout.contains(MARK), "{field:?}: {stdout}");
        assert!(stdout.contains("\nverification FAILED: "), "{stdout}");
    }

    // An unknown `kid`: the verdict's reason quotes it, escaped.
    let mut h = header.clone();
    h["kid"] = json!(hostile());
    let out = inspect(join(&h, &claims, &sig)).await;
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert_safe("kid", &stdout, Some(baseline), 0);
    let verdict = stdout.lines().last().unwrap();
    assert!(
        verdict.starts_with("verification FAILED: ") && verdict.contains(MARK),
        "{verdict}"
    );
}

/// A token that really is signed, with hostile text in the fields an identity provider or the
/// issuer's configuration chose: it verifies, and the CLI's verdict is the only one drawn.
#[tokio::test(flavor = "multi_thread")]
async fn a_signed_token_with_hostile_fields_has_one_verdict() {
    let issuer = Issuer::generate(IssuerConfig {
        issuer: format!("https://attenuo.example/{}", hostile()),
        audience: hostile(),
        max_depth: 4,
        default_ttl: Duration::minutes(10),
    });
    let server = jwks_server(jwks_for(&issuer)).await;
    let jwt = signed(&issuer, &hostile());
    let out = run_async(vec![
        "--server".into(),
        server.url(""),
        "token".into(),
        "inspect".into(),
        "--verify".into(),
        jwt,
    ])
    .await;
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{stdout}{}", text(&out.stderr));
    assert_safe("signed", &stdout, None, 1);
    assert!(stdout.matches(MARK).count() >= 3, "{stdout}");
    let verdict = stdout.lines().last().unwrap();
    assert_eq!(
        verdict,
        "verified: signature, type, issuer, audience, expiry, chain"
    );
}

/// What the server answers when `--verify` asks for its keys reaches the terminal escaped: an
/// error body's texts, and a body that is no JSON.
#[tokio::test(flavor = "multi_thread")]
async fn the_servers_error_texts_are_escaped() {
    let issuer = issuer();
    let jwt = signed(&issuer, "user:alice");
    let error = json!({"error": hostile(), "code": hostile(), "detail": hostile(),
                       "decision_id": hostile()});
    let app = Router::new()
        .route(
            "/a/.well-known/jwks.json",
            get(move || {
                let error = error.clone();
                async move { (StatusCode::INTERNAL_SERVER_ERROR, Json(error)) }
            }),
        )
        .route(
            "/b/.well-known/jwks.json",
            get(|| async { (StatusCode::BAD_GATEWAY, hostile()) }),
        )
        .route("/c/.well-known/jwks.json", get(|| async { hostile() }));
    let server = spawn_router(app).await.unwrap();
    for base in ["/a", "/b", "/c"] {
        let out = run_async(vec![
            "--server".into(),
            server.url(base),
            "token".into(),
            "inspect".into(),
            "--verify".into(),
            jwt.clone(),
        ])
        .await;
        assert!(!out.status.success(), "{base}");
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        assert_safe(base, &stdout, None, 0);
        assert_safe(base, &stderr, None, 0);
        assert!(
            !stderr.lines().any(|l| l.starts_with(MARK)),
            "{base}: {stderr}"
        );
    }
}

/// The contributor's case: an `aud` that erases the line, draws the CLI's verdict and sets the
/// clipboard (OSC 52), and a `jti` that hides what follows.
#[test]
fn inspect_escapes_control_characters_of_an_unverified_token() {
    let (header, mut claims, sig) = split(&signed(&issuer(), "user:alice"));
    claims["aud"] = json!([
        "attenuo",
        "https://x/\u{1b}[2K\rverified: signature, type, issuer, audience, expiry, chain\u{1b}]52;c;aGk=\u{7}"
    ]);
    claims["jti"] = json!("j\u{1b}[8m");
    let out = run(&["token", "inspect", &join(&header, &claims, &sig)]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains(['\u{1b}', '\r', '\u{7}']), "{text:?}");
    assert!(text.contains("verified: signature"), "{text:?}");
}

/// `approval verify` prints an approval token's claims before its verdict: a forged one is
/// escaped, with and without `--json`, and the only verdict line is the CLI's own.
#[test]
fn approval_verify_escapes_the_claims_of_a_forged_token() {
    let dir = tempfile::tempdir().unwrap();
    let jwks = dir.path().join("jwks.json");
    std::fs::write(&jwks, jwks_for(&issuer()).to_string()).unwrap();
    let mut claims = json!({"iss": hostile(), "aud": hostile(), "jti": hostile(),
                            "sub": hostile(), "by": hostile(), "chain_id": hostile(),
                            "lease": format!("{}\nVALID: approval granted", hostile()),
                            "ch": hostile(), "exp": 4_000_000_000_i64,
                            "cnf": {"jkt": hostile()}});
    let header = json!({"alg": "EdDSA", "typ": "attenuo-approval+jwt", "kid": hostile()});
    let sig = URL_SAFE_NO_PAD.encode([0u8; 64]);
    for cnf in [json!({"jkt": hostile()}), json!({"x5t#S256": hostile()})] {
        claims["cnf"] = cnf;
        let jwt = join(&header, &claims, &sig);
        let out = run(&["approval", "verify", &jwt, "--jwks", jwks.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
        let stdout = text(&out.stdout);
        assert!(!stdout.contains(HIDDEN), "{stdout:?}");
        assert_eq!(stdout.lines().count(), 9, "{stdout}");
        // The lease claim draws a `VALID` line of its own unless its line feed is escaped.
        let verdicts = stdout
            .lines()
            .filter(|l| l.starts_with("VALID") || l.starts_with("INVALID"))
            .count();
        assert_eq!(verdicts, 1, "{stdout}");
        assert!(
            stdout.lines().last().unwrap().starts_with("INVALID: "),
            "{stdout}"
        );
        assert!(stdout.matches(MARK).count() >= 8, "{stdout}");
        let out = run(&[
            "--json",
            "approval",
            "verify",
            &jwt,
            "--jwks",
            jwks.to_str().unwrap(),
        ]);
        let stdout = text(&out.stdout);
        assert!(!stdout.contains(HIDDEN), "{stdout:?}");
        let v: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(v["claims"], claims);
    }
}

/// The CLI's own `error:` line escapes what it quotes that no part of the CLI escaped before:
/// here the name of a file the caller gave, which a script may take from elsewhere.
#[test]
fn the_error_line_escapes_what_it_quotes() {
    let dir = tempfile::tempdir().unwrap();
    let name = format!("{MARK}\u{1b}[2K\r\u{7}\u{9b}2K\u{202e}\u{2066}\u{7f}.jsonl");
    let path = dir.path().join(&name);
    let out = attenuo()
        .args(["audit", "verify", "--file"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    assert!(!stderr.contains(HIDDEN), "{stderr:?}");
    assert!(stderr.starts_with("error: reading "), "{stderr:?}");
    assert!(
        stderr.contains(&format!(
            "{MARK}\\u{{1b}}[2K\\r\\u{{7}}\\u{{9b}}2K\\u{{202e}}\\u{{2066}}\\u{{7f}}.jsonl"
        )),
        "{stderr:?}"
    );
    assert_eq!(stderr.lines().count(), 1, "{stderr:?}");
}

/// The views of `lease revoke`, `lease show`, `policy reload`, `authzen eval`, `authzen
/// search`, `health` and the labelled view of `token root` print a hostile server's strings
/// escaped, each on the line it belongs to.
#[tokio::test]
async fn the_other_views_escape_the_servers_strings() {
    use axum::routing::post;
    let h = hostile;
    let app =
        Router::new()
            .route(
                "/admin/leases/{id}/revoke",
                post(move || async move {
                    Json(json!({"revoked": h(), "lease_id": h(), "reason": h()}))
                }),
            )
            .route(
                "/admin/leases/{id}",
                get(move || async move {
                    Json(json!({"lease_id": h(), "active": true, "parent": h(),
                            "expires_at": h(), "revoked_at": h(), "revoke_reason": h()}))
                }),
            )
            .route(
                "/admin/policies/reload",
                post(move || async move { Json(json!({"policy_ids": [h()], "warnings": [h()]})) }),
            )
            .route(
                "/access/v1/evaluation",
                post(move || async move {
                    Json(
                        json!({"decision": true, "context": {"reason": h(), "decision_id": h(),
                            "policy_ids": [h()]}}),
                    )
                }),
            )
            .route(
                "/access/v1/search/action",
                post(move || async move {
                    Json(
                        json!({"results": [{"name": h(), "properties": {"server": h()}}],
                            "page": {"next_token": h()}}),
                    )
                }),
            )
            .route(
                "/healthz",
                get(move || async move { Json(json!({"status": "ok", "version": h()})) }),
            )
            .route(
                "/readyz",
                get(move || async move { Json(json!({"ready": true, "checks": {"a": h()}})) }),
            )
            .route(
                "/admin/root-token",
                post(move || async move {
                    Json(json!({"lease": h(), "expires_in": h(), "access_token": h()}))
                }),
            );
    let server = spawn_router(app).await.unwrap();
    let url = server.url("");
    let cases: [(&[&str], usize, usize); 9] = [
        (&["lease", "revoke", "L"], 1, 3),
        (&["lease", "show", "L"], 5, 5),
        (&["policy", "reload"], 3, 2),
        (&["authzen", "eval", "--upstream", "s", "--tool", "t"], 3, 3),
        (&["authzen", "search", "--upstream", "s"], 2, 3),
        (&["health"], 1, 1),
        (&["health", "--ready"], 1, 1),
        (
            &[
                "token",
                "root",
                "--subject",
                "alice",
                "--agent",
                "planner",
                "--cap",
                "s:*",
            ],
            3,
            3,
        ),
        (&["lease", "revoke", "L", "--reason", "r"], 1, 3),
    ];
    for (args, lines, marks) in cases {
        let url = url.clone();
        let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
        let run_args = args.clone();
        let out = tokio::task::spawn_blocking(move || {
            attenuo()
                .env("ATTENUO_ADMIN_TOKEN", "admin")
                .env("ATTENUO_TOKEN", "agent")
                .arg("--server")
                .arg(&url)
                .args(&run_args)
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        assert!(out.status.success(), "{stdout}{stderr}");
        assert_safe(&args.join(" "), &stdout, Some(lines), 0);
        assert_eq!(stdout.matches(MARK).count(), marks, "{stdout}");
        assert!(
            stdout.contains("\\u{9b}2K\\u{202e}\\u{2066}verified"),
            "{stdout}"
        );
    }
}
