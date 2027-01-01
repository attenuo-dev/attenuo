//! `[admin_ui.scim]` (ADR-0045) with the real binary, from its config file: the provider makes an
//! account and a group over HTTP, the person signs in to the console, and leaves the group. The
//! calls themselves are tested in the library (`console_oidc::flow_tests::scim_tests`), and two
//! servers on Postgres in `cluster_postgres`.

mod common;

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use attenuo_server::operators::token_sha256_hex;
use common::console_idp::{whoami, Provider, Scim, CAROL, CLIENT_ID};
use reqwest::StatusCode;
use serde_json::Value;

const ADMIN: &str = "scim-binary-admin-credential";
const TOKEN: &str = "scim-binary-provider-credential";

/// A server process, stopped at the end of the test.
struct Server {
    child: Child,
    log: std::path::PathBuf,
}

impl Server {
    /// Start the binary with the config file `config`, and wait until it serves at `ready`.
    async fn start(config: &std::path::Path, ready: &str) -> Self {
        let log = config.with_extension("log");
        let out = std::fs::File::create(&log).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_attenuo-server"));
        cmd.arg("--config")
            .arg(config)
            .env("RUST_LOG", "info")
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(out.try_clone().unwrap())
            .stderr(out);
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("ATTENUO_") {
                cmd.env_remove(name);
            }
        }
        let mut server = Self {
            child: cmd.spawn().unwrap(),
            log,
        };
        let begun = Instant::now();
        loop {
            if let Ok(r) = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
                .build()
                .unwrap()
                .get(format!("{ready}/healthz"))
                .send()
                .await
            {
                if r.status() == StatusCode::OK {
                    return server;
                }
            }
            let ended = server.child.try_wait().unwrap();
            assert!(ended.is_none(), "{ended:?}: {}", server.lines());
            assert!(
                begun.elapsed() < Duration::from_secs(30),
                "{}",
                server.lines()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn lines(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test]
async fn the_binary_ends_the_session_of_a_person_who_leaves_a_group() {
    let dir = tempfile::tempdir().unwrap();
    let provider = Provider::start().await;
    let [main, console, scim] = [(); 3].map(|()| common::free_port());
    let at = |addr: std::net::SocketAddr| format!("http://{addr}");
    let secret = dir.path().join("client-secret");
    std::fs::write(&secret, format!("s{}\n", uuid::Uuid::new_v4().simple())).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let config = dir.path().join("attenuo.toml");
    let text = format!(
        r#"
[server]
listen = "{main}"

[audit]
sqlite_path = {sqlite:?}

[admin]
token = "{ADMIN}"

[admin_ui]
enabled = true
listen = "{console}"

[admin_ui.oidc]
issuer = "{issuer}"
client_id = "{CLIENT_ID}"
client_secret_file = {secret:?}
redirect_uri = "http://localhost:{port}/admin/ui/callback"

[[admin_ui.oidc.roles]]
claim = "groups"
value = "ops"
role = "admin"

[[admin_ui.oidc.roles]]
claim = "groups"
value = "staff"
role = "viewer"

[admin_ui.scim]
listen = "{scim}"
name = "test-idp"
join_claim = "sub"
unknown_accounts = "refuse"

[[admin_ui.scim.tokens]]
token_sha256 = "{digest}"
"#,
        sqlite = dir.path().join("audit.sqlite").display().to_string(),
        issuer = provider.served.url(""),
        secret = secret.display().to_string(),
        port = console.port(),
        digest = token_sha256_hex(TOKEN),
    );
    std::fs::write(&config, text).unwrap();
    let server = Server::start(&config, &at(main)).await;
    let warned = server
        .lines()
        .matches("[admin_ui.scim] is experimental")
        .count();
    assert_eq!(warned, 1, "{}", server.lines());

    // Nobody signs in before the provider names them.
    let refused = provider.sign_in(&at(console)).await.unwrap_err();
    assert_eq!(refused.1["code"], "console_account_unknown", "{refused:?}");
    let idp = Scim {
        at: at(scim),
        token: TOKEN.to_owned(),
    };
    let person = idp.person(CAROL).await;
    let group = idp.group("ops", &person).await;
    let session = provider.sign_in(&at(console)).await.unwrap();
    let admin = whoami(&at(console), &session).await;
    assert_eq!(admin, (StatusCode::OK, Value::from("admin")));

    // Out of the group: the session ends, and the next one has the role of the new claims.
    assert_eq!(idp.take_out(&group, &person).await, 204);
    let (status, _) = whoami(&at(console), &session).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    *provider.groups.lock().unwrap() = vec!["staff".to_owned()];
    let session = provider.sign_in(&at(console)).await.unwrap();
    let viewer = whoami(&at(console), &session).await;
    assert_eq!(viewer, (StatusCode::OK, Value::from("viewer")));

    // An admin sees both, and the record of the change.
    let read = |path: &str| {
        let req = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
            .build()
            .unwrap()
            .get(format!("{}{path}", at(main)))
            .bearer_auth(ADMIN);
        async move { req.send().await.unwrap().json::<Value>().await.unwrap() }
    };
    let accounts = read("/admin/console/accounts").await;
    assert_eq!(accounts["accounts"][0]["may_sign_in"], true, "{accounts}");
    let groups = read("/admin/console/groups").await;
    assert_eq!(groups["groups"][0]["members"], 0, "{groups}");
    let digest = groups["groups"][0]["records_digest"].as_str().unwrap();
    let records = read(&format!("/admin/audit?arguments_digest={digest}")).await;
    let tools: Vec<&str> = records["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["record"]["tool"].as_str().unwrap())
        .collect();
    assert!(tools.contains(&"admin.console.groups.create"), "{tools:?}");
    assert!(tools.contains(&"admin.console.groups.change"), "{tools:?}");
}
