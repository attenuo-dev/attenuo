//! `attenuo token inspect` names the MCP endpoints a token is bound to (RFC 8707, ADR-0032).

mod common;

use std::collections::BTreeMap;

use attenuo_core::{AgentId, Capability, CapabilitySet, OriginatingUser};
use attenuo_token::{IssueOptions, Issuer, IssuerConfig};
use time::{Duration, OffsetDateTime};

use common::attenuo;

fn token(resources: &[&str]) -> String {
    let issuer = Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.example".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(10),
    });
    let now = OffsetDateTime::now_utc();
    issuer
        .issue_root_with(
            OriginatingUser {
                subject: "user:alice".into(),
                issuer: "https://idp.example".into(),
                authenticated_at: now,
                attributes: BTreeMap::new(),
            },
            AgentId::new("planner"),
            CapabilitySet::from_iter([Capability::new("github", "*")]),
            None,
            now,
            &IssueOptions {
                resources: resources.iter().map(|r| (*r).to_owned()).collect(),
                ..IssueOptions::default()
            },
        )
        .unwrap()
        .token
}

fn inspect(jwt: &str) -> String {
    let out = attenuo().args(["token", "inspect", jwt]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn inspect_prints_the_resources_of_a_bound_token_adr0032() {
    let files = "https://attenuo.example/mcp/files";
    let github = "https://attenuo.example/mcp/github";
    let text = inspect(&token(&[github, files]));
    assert!(text.contains("aud attenuo "), "{text}");
    assert!(
        text.contains(&format!("\nresources {files} {github}\n")),
        "{text}"
    );
    assert!(!inspect(&token(&[])).contains("resources "));
}

// ---------------------------------------------------------------------------------------------
// `token exchange --resource` against a real server
// ---------------------------------------------------------------------------------------------

use std::process::{Command, Output};

use attenuo_proxy::testing::{spawn_router_on, Spawned};
use attenuo_server::config::{AgentConfig, ResourceIndicatorsMode};
use attenuo_server::Config;
use serde_json::Value;

const ADMIN: &str = "resource-cli-test-admin";

async fn run(mut cmd: Command) -> Output {
    tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).to_string()
}

fn ok(out: &Output) -> String {
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        text(&out.stdout),
        text(&out.stderr)
    );
    text(&out.stdout)
}

fn agent(id: &str) -> AgentConfig {
    AgentConfig::with_secret_sha256(id, common::sha256_hex(&format!("{id}-secret")))
}

/// A server with the `github` and `files` upstreams, agents `coder` and `reviewer`, and the
/// dev root mint. With `discovery`, its `public_url` and issuer are its own URL, so each
/// endpoint has a canonical URL (ADR-0031) that `resource` may name.
struct Server {
    url: String,
    _task: Spawned,
    _dir: tempfile::TempDir,
}

impl Server {
    async fn start(discovery: bool, mode: ResourceIndicatorsMode) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let mut cfg = Config::default();
        cfg.issuer.private_key_pem_path = Some(dir.path().join("issuer.pem"));
        cfg.audit.sqlite_path = ":memory:".into();
        cfg.admin.token = Some(ADMIN.into());
        cfg.dev.allow_root_mint = true;
        cfg.agents = vec![agent("coder"), agent("reviewer")];
        cfg.upstreams = vec![
            attenuo_proxy::UpstreamConfig::new("github", "http://127.0.0.1:9/mcp"),
            attenuo_proxy::UpstreamConfig::new("files", "http://127.0.0.1:9/mcp"),
        ];
        if discovery {
            cfg.server.public_url = Some(url.clone());
            cfg.issuer.issuer = url.clone();
        }
        cfg.token.resource_indicators = mode;
        let (router, _state) = attenuo_server::build(&cfg).unwrap();
        Server {
            url,
            _task: spawn_router_on(listener, router).await.unwrap(),
            _dir: dir,
        }
    }

    fn endpoint(&self, name: &str) -> String {
        format!("{}/mcp/{name}", self.url)
    }

    /// An unbound root token for `planner` with `github:*` and `files:*`. A token delegates
    /// to an agent once, so each exchange that succeeds needs a new one.
    async fn root(&self) -> String {
        let mut c = attenuo();
        c.env("ATTENUO_ADMIN_TOKEN", ADMIN)
            .args(["--server", &self.url, "token", "root", "--subject", "alice"])
            .args([
                "--agent", "planner", "--cap", "github:*", "--cap", "files:*",
            ])
            .args(["--print", "token"]);
        ok(&run(c).await).trim().to_owned()
    }

    /// `token exchange` of `parent` for `actor`, with `extra` flags.
    fn exchange(&self, parent: &str, actor: &str, extra: &[&str]) -> Command {
        let mut c = attenuo();
        c.env("ATTENUO_TOKEN", parent)
            .env("ATTENUO_CLIENT_SECRET", format!("{actor}-secret"))
            .args(["--server", &self.url, "token", "exchange", "--actor", actor])
            .args(extra);
        c
    }
}

/// The resources in a token's `aud`, after the audience.
fn bound_to(token: &str) -> Vec<String> {
    use base64::Engine;
    let part = token.split('.').nth(1).unwrap();
    let claims: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(part)
            .unwrap(),
    )
    .unwrap();
    match &claims["aud"] {
        Value::Array(a) => a[1..]
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect(),
        _ => Vec::new(),
    }
}

/// The refusal of a command: exit 1 and its stderr.
fn refused(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(1), "stdout: {}", text(&out.stdout));
    text(&out.stderr)
}

#[tokio::test(flavor = "multi_thread")]
async fn exchange_binds_the_new_token_to_the_resources_it_names_adr0032() {
    let s = Server::start(true, ResourceIndicatorsMode::Optional).await;
    let (github, files) = (s.endpoint("github"), s.endpoint("files"));

    // One `--resource`: the text output names it, and so does the token.
    let out = ok(&run(s.exchange(
        &s.root().await,
        "coder",
        &["--cap", "github:*", "--resource", &github],
    ))
    .await);
    assert!(out.contains(&format!("\nresources   {github}\n")), "{out}");
    let token = out
        .lines()
        .find_map(|l| l.strip_prefix("token       "))
        .unwrap();
    assert_eq!(bound_to(token), std::slice::from_ref(&github));

    // Two, sorted in the token whatever the order of the flags.
    let both = ok(&run(s.exchange(
        &s.root().await,
        "coder",
        &[
            "--cap",
            "github:*",
            "--cap",
            "files:*",
            "--resource",
            &github,
            "--resource",
            &files,
            "--print",
            "token",
        ],
    ))
    .await);
    assert_eq!(bound_to(both.trim()), [files.clone(), github.clone()]);

    // `ATTENUO_RESOURCE`, as `attenuo connect` sets it, when no flag is given.
    let mut c = s.exchange(
        &s.root().await,
        "coder",
        &["--cap", "github:*", "--print", "token"],
    );
    c.env("ATTENUO_RESOURCE", format!(" {github} "));
    assert_eq!(
        bound_to(ok(&run(c).await).trim()),
        std::slice::from_ref(&github)
    );
    // A flag wins over it, and an empty one is none.
    let mut c = s.exchange(
        &s.root().await,
        "coder",
        &["--cap", "files:*", "--resource", &files, "--print", "token"],
    );
    c.env("ATTENUO_RESOURCE", &github);
    assert_eq!(
        bound_to(ok(&run(c).await).trim()),
        std::slice::from_ref(&files)
    );
    let mut c = s.exchange(
        &s.root().await,
        "coder",
        &["--cap", "github:*", "--print", "token"],
    );
    c.env("ATTENUO_RESOURCE", "");
    assert!(bound_to(ok(&run(c).await).trim()).is_empty());

    // Without one, nothing changes: an unbound token, and no `resources` line.
    let out = ok(&run(s.exchange(&s.root().await, "coder", &["--cap", "github:*"])).await);
    assert!(!out.contains("resources"), "{out}");

    // A value that is not UTF-8 is an error, not quietly no binding.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let mut c = s.exchange(&s.root().await, "coder", &["--cap", "github:*"]);
        c.env(
            "ATTENUO_RESOURCE",
            std::ffi::OsStr::from_bytes(b"https://attenuo.example/mcp/\xff"),
        );
        let out = run(c).await;
        assert_eq!(out.status.code(), Some(1), "{}", text(&out.stdout));
        assert!(
            text(&out.stderr).contains("ATTENUO_RESOURCE is not UTF-8"),
            "{}",
            text(&out.stderr)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn each_resource_refusal_says_what_to_change_adr0032() {
    let s = Server::start(true, ResourceIndicatorsMode::Optional).await;
    let (github, files) = (s.endpoint("github"), s.endpoint("files"));
    let root = s.root().await;

    // Not an endpoint's URL, byte for byte.
    let err = refused(
        &run(s.exchange(
            &root,
            "coder",
            &["--cap", "github:*", "--resource", &format!("{github}/")],
        ))
        .await,
    );
    assert!(err.contains("invalid_target (resource_unknown)"), "{err}");
    assert!(
        err.contains("\nhint: each resource must be the URL"),
        "{err}"
    );

    // No capability for the endpoint's server.
    let err = refused(
        &run(s.exchange(&root, "coder", &["--cap", "github:*", "--resource", &files])).await,
    );
    assert!(err.contains("(resource_without_capability)"), "{err}");
    assert!(
        err.contains("\nhint: the new token would hold no capability"),
        "{err}"
    );

    // A child that names an endpoint its parent is not bound to.
    let parent = ok(&run(s.exchange(
        &root,
        "coder",
        &[
            "--cap",
            "github:*",
            "--cap",
            "files:*",
            "--resource",
            &github,
            "--print",
            "token",
        ],
    ))
    .await);
    let err = refused(
        &run(s.exchange(
            parent.trim(),
            "reviewer",
            &["--cap", "files:*", "--resource", &files],
        ))
        .await,
    );
    assert!(err.contains("(resource_exceeds_parent)"), "{err}");
    assert!(
        err.contains("\nhint: the subject token is bound to fewer"),
        "{err}"
    );
    // The audited refusal still names its record.
    assert!(err.contains("\ndecision "), "{err}");

    // What can never be an endpoint's URL is refused before anything is sent.
    let err = refused(
        &run(s.exchange(
            &root,
            "coder",
            &["--cap", "github:*", "--resource", "github"],
        ))
        .await,
    );
    assert!(
        err.contains("--resource: \"github\" is not an http"),
        "{err}"
    );
    assert!(!err.contains("server answered"), "{err}");
}

/// A server that cannot bind tokens refuses `resource` with `resource_unavailable`, and the
/// CLI says to leave it out: `"off"`, and a server without OAuth discovery.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_binds_nothing_refuses_resource_with_a_hint_adr0032() {
    for (discovery, mode) in [
        (true, ResourceIndicatorsMode::Off),
        (false, ResourceIndicatorsMode::Optional),
    ] {
        let s = Server::start(discovery, mode).await;
        let root = s.root().await;
        let err = refused(
            &run(s.exchange(
                &root,
                "coder",
                &["--cap", "github:*", "--resource", &s.endpoint("github")],
            ))
            .await,
        );
        assert!(
            err.contains("invalid_target (resource_unavailable)"),
            "{mode:?}: {err}"
        );
        assert!(err.contains("\nhint: this server binds no token"), "{err}");
        assert!(err.contains("unset ATTENUO_RESOURCE"), "{err}");
        // Without `resource`, the same server mints as before.
        ok(&run(s.exchange(&root, "coder", &["--cap", "github:*"])).await);
    }
}
