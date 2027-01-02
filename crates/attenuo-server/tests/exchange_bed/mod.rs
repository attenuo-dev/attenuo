//! What the tests of ADR-0046 through a whole server run on: a fake identity provider, a fake
//! token broker with two realms, fake upstreams, and a server built from its TOML file.
//!
//! The broker checks a statement with the keys the server publishes at
//! `/.well-known/jwks.json` and with nothing else, and gives a random token. It keeps for whom
//! each token was made, as the statement said it. An upstream looks a token up there. So a
//! token that reaches an upstream is compared with what attenuo signed, not with what the test
//! or the server says.
//!
//! [`Bed::finish`] searches all that the test's server wrote for every token, statement and
//! secret there was.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex, Once, OnceLock};
use std::time::Duration;

use attenuo_core::{Clock, ManualClock};
use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_server::{AppState, Config};
use axum::body::Bytes;
use axum::extract::Path as UrlPath;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::{json, Value};
use tokio::sync::Semaphore;

use crate::common::second_issuer::{claims, SecondIssuer};
use crate::common::sha256_hex;

pub const AUDIENCE: &str = "attenuo-aud";
/// The capabilities of a run, unless a test says otherwise.
const EVERY_TOOL: &str = "jira:* wiki:* crm:* ops:*";
/// attenuo's client at the brokers.
const CLIENT: &str = "attenuo-proxy+1";
/// Longer than anything here takes.
pub const PATIENCE: Duration = Duration::from_secs(30);

// --- the log ------------------------------------------------------------------------------

static LOG: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Log;

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        LOG.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Keep every line of the process, at every level.
fn keep_the_log() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(|| Log)
            .with_ansi(false)
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
    });
}

pub fn log() -> String {
    String::from_utf8_lossy(&LOG.lock().unwrap()).into_owned()
}

/// The lines of the log with every one of `parts`.
pub fn log_lines(parts: &[&str]) -> Vec<String> {
    let has_all = |line: &&str| parts.iter().all(|part| line.contains(part));
    log().lines().filter(has_all).map(str::to_owned).collect()
}

// --- the broker -----------------------------------------------------------------------------

/// For whom and for what a token was made, as the statement and the request said it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MadeFor {
    pub realm: String,
    pub user: String,
    /// The first one the user started first.
    pub agents: Vec<String>,
    pub scope: String,
}

/// One request to the broker whose statement was good.
#[derive(Debug, Clone)]
pub struct Asked {
    pub made_for: MadeFor,
    pub kid: String,
    pub claims: Value,
    pub form: HashMap<String, String>,
}

/// What the broker answers to a user.
#[derive(Clone)]
pub enum Says {
    /// A token that lives for so long.
    Token { expires_in: Option<u64> },
    /// This status, `Retry-After` and body. `ASSERTION` in the body is the statement, and
    /// `SECRET` the client secret.
    Raw(u16, Option<&'static str>, String),
}

pub struct Broker {
    /// Where attenuo is.
    attenuo: OnceLock<String>,
    clock: Arc<ManualClock>,
    client: reqwest::Client,
    /// attenuo's client secret at each realm.
    secrets: HashMap<&'static str, String>,
    /// In each answer with a token, though nobody asked for one.
    refresh_token: String,
    /// What is not what it should be in a request.
    pub faults: Mutex<Vec<String>>,
    /// Requests of any kind, by realm.
    pub requests: Mutex<Vec<String>>,
    pub asked: Mutex<Vec<Asked>>,
    seen_jtis: Mutex<HashSet<String>>,
    /// By token.
    pub made: Mutex<HashMap<String, MadeFor>>,
    pub statements: Mutex<Vec<String>>,
    says: Mutex<HashMap<String, Says>>,
    /// Users whose requests wait for a permit.
    held: Mutex<HashMap<String, Arc<Semaphore>>>,
}

impl Broker {
    fn new(clock: Arc<ManualClock>) -> Arc<Self> {
        Arc::new(Self {
            attenuo: OnceLock::new(),
            clock,
            client: attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
                .build()
                .unwrap(),
            // With characters that form encoding changes.
            secrets: ["corp", "second"]
                .map(|realm| {
                    (
                        realm,
                        format!("{realm}/{}+=&", uuid::Uuid::new_v4().simple()),
                    )
                })
                .into(),
            refresh_token: format!("refresh-{}", uuid::Uuid::new_v4().simple()),
            faults: Default::default(),
            requests: Default::default(),
            asked: Default::default(),
            seen_jtis: Default::default(),
            made: Default::default(),
            statements: Default::default(),
            says: Default::default(),
            held: Default::default(),
        })
    }

    /// From now on, answer to `user` like this.
    pub fn says(&self, user: &str, says: Says) {
        self.says.lock().unwrap().insert(user.to_owned(), says);
    }

    /// Requests about `user` wait until [`Semaphore::add_permits`] of the answer.
    pub fn hold(&self, user: &str) -> Arc<Semaphore> {
        let gate = Arc::new(Semaphore::new(0));
        let held = &mut self.held.lock().unwrap();
        held.insert(user.to_owned(), gate.clone());
        gate
    }

    /// How many requests came, good or not.
    pub fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    /// The good requests about `user`.
    pub fn asked_about(&self, user: &str) -> Vec<Asked> {
        let mut asked = self.asked.lock().unwrap().clone();
        asked.retain(|a| a.made_for.user == user);
        asked
    }

    /// The newest token made for `user` through `agents` with `scope`.
    pub fn token_of(&self, user: &str, agents: &[&str], scope: &str) -> String {
        let made = self.made.lock().unwrap();
        let mut found = made
            .iter()
            .filter(|(_, m)| m.user == user && m.agents == agents && m.scope == scope);
        let token = found.next().expect("no such token").0.clone();
        assert!(found.next().is_none(), "more than one token");
        token
    }

    /// What is wrong with `token` as a statement for `realm`: every rule it breaks.
    pub async fn check(&self, realm: &str, token: &str) -> Vec<String> {
        let mut wrong = Vec::new();
        let jwks: Value = self
            .client
            .get(format!(
                "{}/.well-known/jwks.json",
                self.attenuo.get().unwrap()
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let header = part(token, 0);
        let kid = header["kid"].as_str().unwrap_or_default();
        let key = jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["kid"] == kid);
        match key {
            None => wrong.push("kid".to_owned()),
            Some(key) => {
                let key: jsonwebtoken::jwk::Jwk = serde_json::from_value(key.clone()).unwrap();
                let key = jsonwebtoken::DecodingKey::from_jwk(&key).unwrap();
                let mut rules = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::EdDSA);
                rules.validate_exp = false;
                rules.validate_aud = false;
                rules.required_spec_claims.clear();
                if jsonwebtoken::decode::<Value>(token, &key, &rules).is_err() {
                    wrong.push("signature".to_owned());
                }
            }
        }
        let expected = json!({"alg": "EdDSA", "typ": "attenuo-user+jwt", "kid": kid});
        if header != expected {
            wrong.push("typ".to_owned());
        }
        let claims = claims(token);
        if claims["aud"] != audience(realm) {
            wrong.push("aud".to_owned());
        }
        if claims["iss"] != "https://attenuo.test" {
            wrong.push("iss".to_owned());
        }
        let now = self.clock.now_utc().unix_timestamp();
        let (iat, exp) = (claims["iat"].as_i64(), claims["exp"].as_i64());
        if iat.is_none_or(|iat| (now - iat).abs() > 20) || exp != iat.map(|iat| iat + 60) {
            wrong.push("iat and exp".to_owned());
        }
        wrong
    }

    async fn answer(&self, realm: String, headers: HeaderMap, body: Bytes) -> Response {
        self.requests.lock().unwrap().push(realm.clone());
        let form: HashMap<String, String> = serde_urlencoded::from_bytes(&body).unwrap();
        let get = |name: &str| form.get(name).map(String::as_str);
        let mut wrong = Vec::new();
        let secret = self.secrets[realm.as_str()].clone();
        // `corp` takes the JWT bearer grant with Basic, `second` the token exchange with the
        // secret in the form.
        let statement = if realm == "corp" {
            let encoded = |text: &str| -> String {
                form_urlencoded::byte_serialize(text.as_bytes()).collect()
            };
            let basic = STANDARD.encode(format!("{}:{}", encoded(CLIENT), encoded(&secret)));
            if headers.get("authorization").map(|v| v.as_bytes())
                != Some(format!("Basic {basic}").as_bytes())
            {
                wrong.push("client".to_owned());
            }
            if get("grant_type") != Some("urn:ietf:params:oauth:grant-type:jwt-bearer") {
                wrong.push("grant_type".to_owned());
            }
            get("assertion")
        } else {
            if get("client_id") != Some(CLIENT) || get("client_secret") != Some(&secret) {
                wrong.push("client".to_owned());
            }
            if get("grant_type") != Some("urn:ietf:params:oauth:grant-type:token-exchange") {
                wrong.push("grant_type".to_owned());
            }
            get("subject_token")
        };
        let statement = statement.unwrap().to_owned();
        self.statements.lock().unwrap().push(statement.clone());
        wrong.extend(self.check(&realm, &statement).await);
        let claims = claims(&statement);
        let jti = claims["jti"].as_str().unwrap_or_default().to_owned();
        if !self.seen_jtis.lock().unwrap().insert(jti) {
            wrong.push("jti used before".to_owned());
        }
        if !wrong.is_empty() {
            self.faults.lock().unwrap().extend(wrong.clone());
            let body = json!({"error": "invalid_grant", "error_description": wrong.join(", ")});
            return (StatusCode::BAD_REQUEST, Json(body)).into_response();
        }
        let user = claims["sub"].as_str().unwrap().to_owned();
        let mut agents = Vec::new();
        let mut act = &claims["act"];
        while let Some(agent) = act["sub"].as_str() {
            agents.insert(0, agent.to_owned());
            act = &act["act"];
        }
        let made_for = MadeFor {
            realm,
            user: user.clone(),
            agents,
            scope: get("scope").unwrap_or_default().to_owned(),
        };
        self.asked.lock().unwrap().push(Asked {
            made_for: made_for.clone(),
            kid: part(&statement, 0)["kid"].as_str().unwrap().to_owned(),
            claims,
            form: form.clone(),
        });
        let gate = self.held.lock().unwrap().get(&user).cloned();
        if let Some(gate) = gate {
            gate.acquire().await.unwrap().forget();
        }
        let says = self.says.lock().unwrap().get(&user).cloned();
        match says.unwrap_or(Says::Token {
            expires_in: Some(300),
        }) {
            Says::Token { expires_in } => {
                let token = format!("user-token-{}", uuid::Uuid::new_v4().simple());
                self.made.lock().unwrap().insert(token.clone(), made_for);
                let mut body = json!({
                    "access_token": token,
                    "token_type": "Bearer",
                    "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                    "refresh_token": self.refresh_token,
                });
                if let Some(seconds) = expires_in {
                    body["expires_in"] = json!(seconds);
                }
                Json(body).into_response()
            }
            Says::Raw(status, retry_after, body) => {
                let body = body
                    .replace("ASSERTION", &statement)
                    .replace("SECRET", &secret);
                let mut answer = (StatusCode::from_u16(status).unwrap(), body).into_response();
                if let Some(value) = retry_after {
                    answer
                        .headers_mut()
                        .insert("retry-after", value.parse().unwrap());
                }
                if status == 302 {
                    answer
                        .headers_mut()
                        .insert("location", "/corp/token".parse().unwrap());
                }
                answer
            }
        }
    }
}

/// The name of `realm` in a statement.
pub fn audience(realm: &str) -> String {
    format!("https://sso.test/realms/{realm}")
}

/// Header (0) or claims (1) of a token, not checked.
pub fn part(token: &str, i: usize) -> Value {
    let part = token.split('.').nth(i).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

// --- the upstreams --------------------------------------------------------------------------

/// One request an upstream got.
#[derive(Debug, Clone)]
pub struct Seen {
    pub method: Method,
    /// The bearer token.
    pub token: Option<String>,
    pub headers: HeaderMap,
    pub body: Value,
}

type Script = Arc<dyn Fn(&Seen) -> Option<Response> + Send + Sync>;

/// An MCP server that answers every `tools/call`, unless its script says something else.
#[derive(Clone, Default)]
pub struct Upstream {
    seen: Arc<Mutex<Vec<Seen>>>,
    script: Arc<Mutex<Option<Script>>>,
}

impl Upstream {
    async fn spawn(&self) -> Spawned {
        let me = self.clone();
        let handler = move |method: Method, headers: HeaderMap, body: Bytes| {
            let me = me.clone();
            async move { me.answer(method, headers, &body) }
        };
        spawn_router(Router::new().route("/mcp", any(handler)))
            .await
            .unwrap()
    }

    fn answer(&self, method: Method, headers: HeaderMap, body: &[u8]) -> Response {
        let bearer = headers.get("authorization").and_then(|v| v.to_str().ok());
        let seen = Seen {
            method,
            token: bearer
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(str::to_owned),
            headers,
            body: serde_json::from_slice(body).unwrap_or(Value::Null),
        };
        self.seen.lock().unwrap().push(seen.clone());
        let script = self.script.lock().unwrap().clone();
        script
            .and_then(|script| script(&seen))
            .unwrap_or_else(|| result(&seen.body["id"], "done"))
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    pub fn script(&self, script: impl Fn(&Seen) -> Option<Response> + Send + Sync + 'static) {
        *self.script.lock().unwrap() = Some(Arc::new(script));
    }
}

/// The result of the call `id`, with this text.
pub fn result(id: &Value, text: &str) -> Response {
    Json(json!({"jsonrpc": "2.0", "id": id,
                "result": {"content": [{"type": "text", "text": text}]}}))
    .into_response()
}

// --- the server -----------------------------------------------------------------------------

/// What a test changes in the configuration of [`Bed::with`].
#[derive(Default)]
pub struct Change {
    /// Keys of `[issuer]`, in place of the key file, and what follows them.
    pub issuer: Option<String>,
    /// `corp`'s token endpoint, when it is not the fake's.
    pub corp_url: Option<String>,
    /// More of `[server]`.
    pub server: String,
    /// More of the file, at its end.
    pub end: String,
    /// `[proxy]`.
    pub proxy: String,
    /// More keys of the first `[[idps]]`.
    pub idp: String,
    /// The capability for `crm` that the planner's users give, in place of all of it.
    pub crm: Option<String>,
}

pub struct Bed {
    pub broker: Arc<Broker>,
    /// `jira` and `wiki` take the tokens of `corp`, `crm` those of `second`, and `ops` a shared
    /// secret.
    pub upstreams: HashMap<&'static str, Upstream>,
    pub clock: Arc<ManualClock>,
    pub server: Spawned,
    pub state: Arc<AppState>,
    pub client: reqwest::Client,
    pub dir: tempfile::TempDir,
    pub config: Config,
    idp: SecondIssuer,
    shared: String,
    /// The bodies and headers the agents got.
    answers: Mutex<String>,
    _tasks: Vec<Spawned>,
}

/// A run as its last agent has it.
#[derive(Debug, Clone)]
pub struct Run {
    pub token: String,
    pub user: String,
    pub agents: Vec<String>,
}

/// An answer to an agent.
#[derive(Debug)]
pub struct Answer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub text: String,
}

impl Answer {
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or_else(|e| panic!("{e}: {self:?}"))
    }

    /// Status, JSON-RPC code, reason, and `Retry-After` in seconds.
    pub fn failure(&self) -> (u16, i64, String, Option<u64>) {
        let body = self.json();
        let retry_after = self.headers.get("retry-after");
        (
            self.status.as_u16(),
            body["error"]["code"].as_i64().unwrap(),
            body["error"]["data"]["reason"].as_str().unwrap().to_owned(),
            retry_after.map(|v| v.to_str().unwrap().parse().unwrap()),
        )
    }
}

/// Made at run time, so that no secret stands here.
pub fn admin_token() -> String {
    format!("admin-{}", "0123456789".repeat(4))
}

fn agent_secret(agent: &str) -> String {
    format!("{agent}-{}", "0123456789".repeat(4))
}

pub fn write_secret(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// The scope an upstream's token is asked for with.
pub fn scope(upstream: &str) -> &'static str {
    match upstream {
        "jira" => "jira.read jira.write",
        "wiki" => "wiki.read",
        "crm" => "all",
        other => panic!("{other} takes no token of a user"),
    }
}

impl Bed {
    pub async fn new() -> Self {
        Self::with(|_| {}).await
    }

    pub async fn with(change: impl FnOnce(&mut Change)) -> Self {
        keep_the_log();
        let mut c = Change::default();
        change(&mut c);
        let dir = tempfile::tempdir().unwrap();
        let clock = ManualClock::new();
        let mut tasks = Vec::new();

        let idp = SecondIssuer::new();
        let keys = json!({"keys": [idp.jwk()]});
        let jwks = Router::new().route("/jwks", get(move || async move { Json(keys) }));
        let jwks = spawn_router(jwks).await.unwrap();

        let broker = Broker::new(clock.clone());
        let handler = {
            let broker = broker.clone();
            move |UrlPath(realm): UrlPath<String>, headers: HeaderMap, body: Bytes| {
                let broker = broker.clone();
                async move { broker.answer(realm, headers, body).await }
            }
        };
        let brokers = Router::new().route("/{realm}/token", post(handler));
        let brokers = spawn_router(brokers).await.unwrap();
        // One line end, which is not part of the secret.
        let secret_path = |realm: &str| dir.path().join(format!("{realm}.secret"));
        for (realm, secret) in &broker.secrets {
            write_secret(&secret_path(realm), &format!("{secret}\n"));
        }

        let mut upstreams = HashMap::new();
        let mut entries = String::new();
        let shared = format!("shared-{}", uuid::Uuid::new_v4().simple());
        let shared_path = dir.path().join("shared.secret");
        write_secret(&shared_path, &shared);
        for name in ["jira", "wiki", "crm", "ops"] {
            let upstream = Upstream::default();
            let task = upstream.spawn().await;
            entries += &format!(
                "[[upstreams]]\nname = {name:?}\nurl = {:?}\n",
                task.url("/mcp")
            );
            entries += "[upstreams.credential]\n";
            entries += &match name {
                "ops" => format!("kind = \"bearer\"\nsecret_path = {shared_path:?}\n"),
                _ => format!(
                    "kind = \"user_exchange\"\nbroker = {:?}\nscope = {:?}\n",
                    if name == "crm" { "second" } else { "corp" },
                    scope(name)
                ),
            };
            upstreams.insert(name, upstream);
            tasks.push(task);
        }

        let key_path = dir.path().join("issuer.pem");
        write_secret(&key_path, &issuer_pem());
        let policy = dir.path().join("policies.cedar");
        std::fs::write(
            &policy,
            "permit(principal, action, resource);\n\
             forbid(principal, action == Action::\"jira/delete_all\", resource);\n\
             @obligation(\"approval\")\n\
             forbid(principal, action == Action::\"crm/delete_all\", resource)\n\
             when { !context.approval.present };\n",
        )
        .unwrap();
        let catalog: String = ["jira", "wiki", "crm", "ops"]
            .iter()
            .flat_map(|s| {
                ["read_file", "delete_all"].map(|t| format!("[policy.catalog.{s}.{t}]\n"))
            })
            .collect();
        let agents: String = ["planner", "coder"]
            .iter()
            .map(|id| {
                format!(
                    "[[agents]]\nid = {id:?}\nsecret_sha256 = {:?}\n",
                    sha256_hex(&agent_secret(id))
                )
            })
            .collect();
        let crm = c.crm.as_deref().unwrap_or("\"crm:*\"");
        let idps: String = ["https://idp.test", "https://other-idp.test"]
            .iter()
            .map(|issuer| {
                let more = if *issuer == "https://idp.test" {
                    c.idp.as_str()
                } else {
                    ""
                };
                format!(
                    "[[idps]]\nissuer = {issuer:?}\njwks_url = {:?}\n\
                     allowed_algs = [\"EdDSA\"]\n{more}\n\
                     [[root_grants]]\nissuer = {issuer:?}\nagent = \"planner\"\n\
                     capabilities = [\"jira:*\", \"wiki:*\", {crm}, \"ops:*\"]\n",
                    jwks.url("/jwks")
                )
            })
            .collect();
        let issuer_keys = c
            .issuer
            .unwrap_or_else(|| format!("private_key_pem_path = {key_path:?}\n"));
        let corp_url = c.corp_url.unwrap_or_else(|| brokers.url("/corp/token"));
        let text = format!(
            "[issuer]\nissuer = \"https://attenuo.test\"\naudience = {AUDIENCE:?}\n{issuer_keys}\n\
             [server]\npublic_url = \"https://attenuo.test\"\n{}\n\
             [proxy]\nstream_recheck_seconds = 1\n{}\n\
             [audit]\nsqlite_path = {:?}\n\
             [admin]\nserve_on_main_listener = true\ntoken = {:?}\n\
             [approvals]\nclient_id = \"approval-page\"\n\
             [policy]\npolicies_path = {policy:?}\n{catalog}\n{idps}\n{agents}\n\
             [[token_brokers]]\nname = \"corp\"\ntoken_url = {corp_url:?}\n\
             grant = \"jwt_bearer\"\nassertion_audience = {:?}\nidp = \"https://idp.test\"\n\
             client_id = {CLIENT:?}\nclient_auth = \"client_secret_basic\"\n\
             client_secret_path = {:?}\n\
             [[token_brokers]]\nname = \"second\"\ntoken_url = {:?}\n\
             grant = \"token_exchange\"\nassertion_audience = {:?}\nidp = \"https://idp.test\"\n\
             client_id = {CLIENT:?}\nclient_auth = \"client_secret_post\"\n\
             client_secret_path = {:?}\n\
             {entries}\n{}\n",
            c.server,
            c.proxy,
            dir.path().join("audit.sqlite"),
            admin_token(),
            audience("corp"),
            secret_path("corp"),
            brokers.url("/second/token"),
            audience("second"),
            secret_path("second"),
            c.end,
        );
        // Read from a file, as a reload reads it again.
        let path = dir.path().join("attenuo.toml");
        std::fs::write(&path, text).unwrap();
        let config = Config::load(&path).unwrap();
        let (router, state) = attenuo_server::build_with_clock(&config, clock.clone()).unwrap();
        // The secret in use is the one that was checked at start.
        for realm in ["corp", "second"] {
            write_secret(&secret_path(realm), &format!("changed-{}", "x".repeat(20)));
        }
        let server = spawn_router(router).await.unwrap();
        let url = server.url("");
        broker
            .attenuo
            .set(url.trim_end_matches('/').to_owned())
            .unwrap();
        tasks.extend([jwks, brokers]);
        Self {
            broker,
            upstreams,
            clock,
            server,
            state,
            client: attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
                .build()
                .unwrap(),
            dir,
            config,
            idp,
            shared,
            answers: Default::default(),
            _tasks: tasks,
        }
    }

    pub fn upstream(&self, name: &str) -> &Upstream {
        &self.upstreams[name]
    }

    /// The run of `user` of the brokers' provider through `agents`.
    pub async fn run(&self, user: &str, agents: &[&str]) -> Run {
        self.run_at("https://idp.test", user, agents, json!({}))
            .await
    }

    /// The run of `user` of `issuer`, whose ID token has these claims too.
    pub async fn run_at(&self, issuer: &str, user: &str, agents: &[&str], more: Value) -> Run {
        self.run_for(issuer, user, agents, more, EVERY_TOOL).await
    }

    /// [`run_at`](Self::run_at) with the capabilities of `scope`.
    pub async fn run_for(
        &self,
        issuer: &str,
        user: &str,
        agents: &[&str],
        more: Value,
        scope: &str,
    ) -> Run {
        let now = self.clock.now_utc().unix_timestamp();
        let mut id_token = json!({
            "iss": issuer, "aud": agents[0], "sub": user, "iat": now, "exp": now + 300,
            "jti": uuid::Uuid::new_v4().to_string(),
        });
        for (name, value) in more.as_object().unwrap() {
            id_token[name] = value.clone();
        }
        let id_token = self.idp.sign(Some("JWT"), &id_token);
        let mut token = self.exchange(&id_token, "id_token", agents[0], scope).await;
        for agent in &agents[1..] {
            token = self.exchange(&token, "jwt", agent, scope).await;
        }
        Run {
            token,
            user: user.to_owned(),
            agents: agents.iter().map(|a| (*a).to_owned()).collect(),
        }
    }

    async fn exchange(&self, subject: &str, kind: &str, agent: &str, scope: &str) -> String {
        let secret = agent_secret(agent);
        let kind = format!("urn:ietf:params:oauth:token-type:{kind}");
        let mut form = vec![
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", subject),
            ("subject_token_type", &kind),
            ("client_id", agent),
            ("client_secret", &secret),
            ("scope", scope),
        ];
        // The next agent of a run is named; the first one is the client.
        if !kind.ends_with("id_token") {
            form.push(("actor", agent));
        }
        let answer = self
            .client
            .post(self.server.url("/token"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(serde_urlencoded::to_string(form).unwrap())
            .send()
            .await
            .unwrap();
        let status = answer.status();
        let body: Value = answer.json().await.unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    pub fn request(&self, run: &Run, upstream: &str, method: Method) -> reqwest::RequestBuilder {
        self.client
            .request(method, self.server.url(&format!("/mcp/{upstream}")))
            .bearer_auth(&run.token)
            .header("accept", "application/json, text/event-stream")
    }

    /// Send `body` for `run` to `upstream`.
    pub async fn post(&self, run: &Run, upstream: &str, body: &Value) -> Answer {
        let request = self.request(run, upstream, Method::POST).json(body);
        self.read(request.send().await.unwrap()).await
    }

    /// Call `read_file` for `run` at `upstream`. The arguments say for whom and where, so that
    /// the upstream can compare them with the token.
    pub async fn call(&self, run: &Run, upstream: &str) -> Answer {
        self.post(run, upstream, &call_of(run, upstream, "read_file"))
            .await
    }

    /// [`call`](Self::call) for a run whose user the broker knows as `user`.
    pub async fn call_as(&self, run: &Run, upstream: &str, user: &str) -> Answer {
        let known = Run {
            user: user.to_owned(),
            ..run.clone()
        };
        self.call(&known, upstream).await
    }

    /// The answer, kept for [`finish`](Self::finish).
    pub async fn read(&self, response: reqwest::Response) -> Answer {
        let answer = Answer {
            status: response.status(),
            headers: response.headers().clone(),
            text: response.text().await.unwrap(),
        };
        *self.answers.lock().unwrap() += &format!("{:?} {}\n", answer.headers, answer.text);
        answer
    }

    /// `GET` or `POST` an admin route.
    pub async fn admin(&self, method: Method, path: &str, body: &Value) -> Answer {
        let request = self
            .client
            .request(method.clone(), self.server.url(path))
            .bearer_auth(admin_token());
        let request = match method {
            Method::GET => request,
            _ => request.json(body),
        };
        self.read(request.send().await.unwrap()).await
    }

    /// The records of the audit log.
    pub async fn records(&self) -> Vec<Value> {
        let export = self
            .admin(Method::GET, "/admin/audit/export", &Value::Null)
            .await;
        assert_eq!(export.status, StatusCode::OK, "{export:?}");
        export
            .text
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap()["record"].take())
            .filter(|record| !record.is_null())
            .collect()
    }

    /// The records of the decisions on calls.
    pub async fn decisions(&self) -> Vec<Value> {
        let mut records = self.records().await;
        records.retain(|r| r["kind"] == "decision");
        records
    }

    /// The value of `upstream_user_tokens_total`.
    pub fn counted(&self, upstream: &str, outcome: &str) -> u64 {
        let text = self.state.metrics.render();
        let series = format!(
            "attenuo_upstream_user_tokens_total{{upstream=\"{upstream}\",outcome=\"{outcome}\"}} "
        );
        let line = text.lines().find_map(|l| l.strip_prefix(series.as_str()));
        line.unwrap_or_else(|| panic!("no {series}"))
            .parse()
            .unwrap()
    }

    /// Every token of a user that reached an upstream was made for the user, the agents and the
    /// upstream its request names, and no request came without one. How many came.
    pub fn check_upstreams(&self) -> usize {
        let made = self.broker.made.lock().unwrap();
        let mut requests = 0;
        for name in ["jira", "wiki", "crm"] {
            for seen in self.upstream(name).seen() {
                requests += 1;
                let token = seen.token.as_deref().expect("a request without a token");
                let made_for = made.get(token).expect("a token that no broker made");
                assert_eq!(made_for.scope, scope(name), "{name}: {seen:?}");
                assert_eq!(
                    made_for.realm,
                    if name == "crm" { "second" } else { "corp" }
                );
                assert_eq!(seen.headers.get_all("authorization").iter().count(), 1);
                let arguments = &seen.body["params"]["arguments"];
                if arguments.is_object() {
                    assert_eq!(arguments["user"], json!(made_for.user));
                    assert_eq!(arguments["agents"], json!(made_for.agents));
                    assert_eq!(arguments["upstream"], json!(name));
                }
            }
        }
        requests
    }

    /// Nothing the server wrote holds a token, a statement or a secret: the log of the whole
    /// process, the answers to the agents and to the admin, the audit log and the metrics. And
    /// each statement was good.
    pub async fn finish(self) {
        self.check_upstreams();
        let faults = self.broker.faults.lock().unwrap().clone();
        assert!(faults.is_empty(), "{faults:?}");
        let records = self.records().await;
        let places = [
            ("records", serde_json::to_string(&records).unwrap()),
            ("metrics", self.state.metrics.render()),
            ("answers", self.answers.lock().unwrap().clone()),
            ("the configuration", format!("{:?}", self.config)),
            ("log", log()),
        ];
        let encode =
            |text: &str| -> String { form_urlencoded::byte_serialize(text.as_bytes()).collect() };
        let mut secrets = vec![self.shared.clone(), self.broker.refresh_token.clone()];
        for secret in self.broker.secrets.values() {
            let encoded = encode(secret);
            let basic = STANDARD.encode(format!("{}:{encoded}", encode(CLIENT)));
            secrets.extend([secret.clone(), encoded, basic]);
        }
        secrets.extend(self.broker.made.lock().unwrap().keys().cloned());
        for statement in self.broker.statements.lock().unwrap().iter() {
            // Each part: the claims name the user, and the signature makes it usable.
            secrets.extend(statement.split('.').skip(1).map(str::to_owned));
        }
        for (place, text) in &places {
            for secret in &secrets {
                assert!(!text.contains(secret.as_str()), "{place} holds {secret}");
            }
        }
    }
}

/// A call of `tool` for `run`.
pub fn call_of(run: &Run, upstream: &str, tool: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": uuid::Uuid::new_v4().to_string(), "method": "tools/call",
           "params": {"name": tool, "arguments": {
               "user": run.user, "agents": run.agents, "upstream": upstream}}})
}

/// A new key for an issuer.
pub fn issuer_pem() -> String {
    attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: String::new(),
        audience: String::new(),
        max_depth: 1,
        default_ttl: time::Duration::minutes(1),
    })
    .private_key_pem()
}
