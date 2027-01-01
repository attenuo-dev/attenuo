//! A server in a process of its own, and what the tests ask it.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use reqwest::StatusCode;
use serde_json::{json, Value};

use crate::common::attenuo;
use crate::site::{Site, ADMIN};

/// Names the `attenuo-server` binary to run.
const BIN_ENV: &str = "ATTENUO_TEST_SERVER_BIN";
/// The config file of [`process`], and the value of `--accept-cluster-digests`.
const CONFIG_ENV: &str = "TENANCY_TEST_SERVER_CONFIG";
const ACCEPT_ENV: &str = "TENANCY_TEST_SERVER_ACCEPT";

/// The server's `main`, from a config file named in the environment. Nothing without it.
pub fn process() {
    let Some(path) = std::env::var_os(CONFIG_ENV) else {
        return;
    };
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let ended: anyhow::Result<()> = runtime.block_on(async {
        let (mut config, _) = attenuo_server::config::Config::load_with_env(
            &PathBuf::from(path),
            std::env::vars_os(),
        )?;
        config.apply_env();
        config.store.accept_cluster_digests = std::env::var(ACCEPT_ENV).ok();
        let _telemetry = attenuo_server::telemetry::init(&config.logging, &config.telemetry)?;
        attenuo_server::serve(config).await
    });
    if let Err(e) = ended {
        println!("Error: {e:?}");
        std::process::exit(1);
    }
}

/// The command that starts a server from `config`, with its output in `log`.
fn command(config: &Path, accept: Option<&str>, log: &Path) -> Command {
    let out = std::fs::File::create(log).unwrap();
    let mut cmd = if let Some(bin) = std::env::var_os(BIN_ENV) {
        let mut c = Command::new(bin);
        c.arg("--config").arg(config);
        if let Some(v) = accept {
            c.args(["--accept-cluster-digests", v]);
        }
        c
    } else {
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", "server_process", "--nocapture"])
            .env(CONFIG_ENV, config);
        if let Some(v) = accept {
            c.env(ACCEPT_ENV, v);
        }
        c
    };
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("ATTENUO_") {
            cmd.env_remove(name);
        }
    }
    cmd.env("RUST_LOG", "info")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(out.try_clone().unwrap())
        .stderr(out);
    cmd
}

/// A running server, killed at the end of a test that failed.
pub struct Server {
    child: Child,
    log: PathBuf,
    url: String,
    http: reqwest::Client,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Start a server that must refuse to: what it said.
pub async fn refused(config: &Path, log: &Path) -> String {
    let mut child = command(config, None, log).spawn().unwrap();
    let end = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > end {
            let _ = child.kill();
            let _ = child.wait();
            panic!("it started: {}", std::fs::read_to_string(log).unwrap());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let said = std::fs::read_to_string(log).unwrap();
    assert!(!status.success(), "{said}");
    said
}

impl Server {
    /// Start a server from `config` and wait until it listens. The port is the system's choice
    /// (`listen = "127.0.0.1:0"`), read from the server's log.
    pub async fn start(config: &Path, accept: Option<&str>, log: &Path) -> Self {
        let child = command(config, accept, log).spawn().unwrap();
        let mut server = Self {
            child,
            log: log.to_owned(),
            url: String::new(),
            http: attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
                .build()
                .unwrap(),
        };
        let addr = server
            .waits(|said| {
                let line = said
                    .lines()
                    .find(|l| l.contains("attenuo server listening"))?;
                let (_, rest) = line.split_once("addr=")?;
                Some(rest.split_whitespace().next()?.to_owned())
            })
            .await;
        server.url = format!("http://{addr}");
        server
    }

    /// Poll the server's log until `found` answers.
    async fn waits<T>(&mut self, found: impl Fn(&str) -> Option<T>) -> T {
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            let said = std::fs::read_to_string(&self.log).unwrap();
            if let Some(v) = found(&said) {
                return v;
            }
            let ended = self.child.try_wait().unwrap();
            assert!(ended.is_none(), "{ended:?}: {said}");
            assert!(Instant::now() < end, "timed out: {said}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// The value a node gives for its files when its takeover is refused for them. A node takes
    /// over when something asks it whether it leads.
    #[cfg(feature = "postgres")]
    pub async fn refused_takeover(&mut self) -> String {
        assert_ne!(self.get("/leaderz", "").await.0, StatusCode::OK);
        self.waits(|said| {
            let line = said.lines().find(|l| l.contains("takeover refused"))?;
            let (_, rest) = line.split_once("accept_value=")?;
            let value = rest.split_whitespace().next()?;
            Some(value.trim_matches('"').to_owned())
        })
        .await
    }

    /// Wait until this node leads, which a server on SQLite always does.
    pub async fn leads(self) -> Self {
        let end = Instant::now() + Duration::from_secs(60);
        while self.get("/leaderz", "").await.0 != StatusCode::OK {
            assert!(Instant::now() < end, "it never led: {}", self.said());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self
    }

    fn said(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap()
    }

    /// Ask the process to end, as a service manager does, and wait until it did.
    pub async fn stop(mut self) {
        let pid = rustix::process::Pid::from_child(&self.child);
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "{status}: {}", self.said());
                return;
            }
            assert!(Instant::now() < end, "it did not stop: {}", self.said());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn answer(&self, req: reqwest::RequestBuilder, token: &str) -> (StatusCode, Value) {
        let req = if token.is_empty() {
            req
        } else {
            req.bearer_auth(token)
        };
        let resp = req.send().await.unwrap();
        let status = resp.status();
        let text = resp.text().await.unwrap();
        let body = serde_json::from_str(&text).unwrap_or(Value::String(text));
        (status, body)
    }

    pub async fn get(&self, path: &str, token: &str) -> (StatusCode, Value) {
        let req = self.http.get(format!("{}{path}", self.url));
        self.answer(req, token).await
    }

    pub async fn post(&self, path: &str, token: &str, body: &Value) -> (StatusCode, Value) {
        let req = self.http.post(format!("{}{path}", self.url)).json(body);
        self.answer(req, token).await
    }

    /// `/readyz` says that the platform chain is served.
    pub async fn platform_chain_is_ok(&self) {
        let (_, ready) = self.get("/readyz", "").await;
        assert_eq!(ready["checks"]["platform_chain"], "ok", "{ready}");
    }

    pub async fn reload_tenants_answer(&self) -> Value {
        let (status, v) = self.post("/admin/tenants/reload", ADMIN, &json!({})).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        v
    }

    /// Reload the tenants: all of them, and `name` with them, are served.
    pub async fn reload_tenants(&self, name: &str) {
        let v = self.reload_tenants_answer().await;
        assert_eq!(v["complete"], true, "{v}: {}", self.said());
        let (status, v) = self.get("/admin/tenants", ADMIN).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let tenants = v["tenants"].as_array().unwrap();
        let t = tenants.iter().find(|t| t["name"] == name);
        let t = t.unwrap_or_else(|| panic!("no {name}: {v}"));
        assert_eq!(t["ready"]["status"], "ready", "{t}");
    }

    /// Ask for a token at `base` for `user`, as the agent `coder` with the secret of `tenant`.
    pub async fn try_token(
        &self,
        site: &Site,
        base: &str,
        user: &str,
        tenant: &str,
    ) -> (StatusCode, Value) {
        let form = [
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", &site.idp.id_token(user)),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:id_token",
            ),
            ("client_id", "coder"),
            ("client_secret", &site.secret(tenant)),
            ("scope", "github:*"),
        ];
        let req = self.http.post(format!("{}{base}/token", self.url));
        self.answer(req.form(&form), "").await
    }

    /// The token of a new run of `user` at `base`.
    pub async fn token(&self, site: &Site, base: &str, user: &str, tenant: &str) -> String {
        let (status, v) = self.try_token(site, base, user, tenant).await;
        assert_eq!(status, StatusCode::OK, "{v}: {}", self.said());
        v["access_token"].as_str().unwrap().to_owned()
    }

    /// Call `tool` of the upstream `github` of `base`.
    pub async fn try_call(&self, token: &str, base: &str, tool: &str) -> (StatusCode, Value) {
        let req = self
            .http
            .post(format!("{}{base}/mcp/github", self.url))
            .header("accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": tool, "arguments": {"repo": "a/site"}}}));
        self.answer(req, token).await
    }

    pub async fn call(&self, token: &str, base: &str, tool: &str) -> Value {
        let (status, v) = self.try_call(token, base, tool).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        v
    }

    /// The `attenuo` binary with this server and `admin`'s token, off the runtime's thread.
    fn cli(&self, admin: &str, args: &[&str]) -> std::process::Output {
        let mut c = attenuo();
        c.args(["--server", &self.url])
            .args(args)
            .env("ATTENUO_ADMIN_TOKEN", admin);
        tokio::task::block_in_place(|| c.output().unwrap())
    }

    /// End every run of `user`, with the binary.
    pub fn revoke_user(&self, user: &str, admin: &str) {
        let out = self.cli(admin, &["--json", "lease", "revoke", "--user", user]);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
    }

    /// `attenuo audit verify` with `chain`: its exit status is `code`, and its report agrees.
    pub fn verify(&self, chain: &[&str], admin: &str, code: i32) {
        let out = self.cli(admin, &[&["--json", "audit", "verify"], chain].concat());
        assert_eq!(out.status.code(), Some(code), "{chain:?}: {out:?}");
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["ok"], code == 0, "{chain:?}: {v}");
    }

    /// Export the log of `tenant`, whose records up to `through` were imported, and verify the
    /// file with the tenant's keys and the source's.
    pub async fn verify_exported(&self, site: &Site, tenant: &str, source: &Path, through: u64) {
        let (file, jwks) = (site.at("exported.jsonl"), site.at("exported.jwks.json"));
        let keys = format!("/t/{tenant}/.well-known/attenuo-audit-keys.json");
        let (status, v) = self.get(&keys, "").await;
        assert_eq!(status, StatusCode::OK, "{v}");
        std::fs::write(&jwks, v.to_string()).unwrap();
        let admin = site.admin(tenant);
        let file = file.to_str().unwrap();
        let out = self.cli(
            &admin,
            &["audit", "export", "--tenant", tenant, "--out", file],
        );
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let through = through.to_string();
        let mut args = vec!["audit", "verify", "--file", file, "--tenant", tenant];
        args.extend(["--jwks", jwks.to_str().unwrap(), "--allow-unsigned-tail"]);
        // Without the source's keys the imported part is not vouched for.
        let out = self.cli("", &args);
        assert_ne!(out.status.code(), Some(0), "{out:?}");
        args.extend(["--source-jwks", source.to_str().unwrap()]);
        args.extend(["--imported-through", &through]);
        let out = self.cli("", &args);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        // The same with the tenant's keys as the CLI fetches them.
        let jwks_flag = args.iter().position(|a| *a == "--jwks").unwrap();
        args.drain(jwks_flag..jwks_flag + 2);
        let out = self.cli("", &args);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
    }
}
