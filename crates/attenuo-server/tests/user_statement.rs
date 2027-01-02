//! ADR-0046 sections 2 and 3, on a running server and proxy: the statement attenuo signs for a
//! token broker is no token here, the proxy refuses a run whose user a broker does not serve,
//! by the user key of `attenuo_server::user_exchange`, and the statement for a run it does
//! serve names that user and those agents.

mod common;

use std::sync::Arc;

use attenuo_core::{
    AgentId, Capability, CapabilitySet, Decision, DelegationChain, OriginatingUser,
};
use attenuo_proxy::testing::{spawn_router, test_chain, FakeMcpServer, Spawned, StaticAuthorizer};
use attenuo_proxy::{
    CredentialKey, CredentialUser, Obtained, ProxyConfig, SearchList, UpstreamConfig,
    UserCredential, UserCredentialError, UserCredentialSource,
};
use attenuo_server::user_exchange::{AnotherProvider, UserKeys};
use attenuo_server::Config;
use attenuo_token::{
    ActClaim, ApprovalGrant, DpopKey, Issuer, IssuerConfig, UserKeyClaim, UserStatement,
    USER_STATEMENT_TYPE,
};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use time::{Duration, OffsetDateTime};

const ISSUER: &str = "https://attenuo.test";
/// The audience of the server's tokens.
const AUDIENCE: &str = "attenuo-aud";
/// The provider whose users the broker of [`user_keys`] serves, and the broker's name.
const IDP: &str = "https://idp.test";
const BROKER: &str = "https://sso.test/Realms/Corp/";

fn issuer() -> Issuer {
    Issuer::generate(IssuerConfig {
        issuer: ISSUER.into(),
        audience: AUDIENCE.into(),
        max_depth: 1_000,
        default_ttl: Duration::minutes(5),
    })
}

/// Header (0) or claims (1) of a token, not checked.
fn part(token: &str, i: usize) -> Value {
    let part = token.split('.').nth(i).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

/// The server, and an issuer with its key.
struct Setup {
    server: Spawned,
    issuer: Issuer,
    client: reqwest::Client,
    _upstream: Spawned,
    _dir: tempfile::TempDir,
}

impl Setup {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer();
        let key = dir.path().join("issuer.pem");
        std::fs::write(&key, issuer.private_key_pem()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let policy = dir.path().join("policies.cedar");
        std::fs::write(&policy, "permit(principal, action, resource);").unwrap();
        let upstream = FakeMcpServer::new(&["read_file"]).spawn().await.unwrap();
        let config = Config::from_toml(&format!(
            "[issuer]\nissuer = {ISSUER:?}\naudience = {AUDIENCE:?}\n\
             private_key_pem_path = {key:?}\n\
             [audit]\nsqlite_path = {:?}\n\
             [policy]\npolicies_path = {policy:?}\n\
             [policy.catalog.jira.read_file]\nreadonly = true\n\
             [admin]\ntoken = {:?}\n\
             [dev]\nallow_root_mint = true\n\
             [[agents]]\nid = \"coder\"\nsecret_sha256 = {:?}\n\
             [[upstreams]]\nname = \"jira\"\nurl = {:?}\n",
            dir.path().join("audit.sqlite"),
            admin_token(),
            common::sha256_hex(&coder_secret()),
            upstream.url("/mcp"),
        ))
        .unwrap();
        let (router, _state) = attenuo_server::build(&config).unwrap();
        Self {
            server: spawn_router(router).await.unwrap(),
            issuer,
            client: reqwest::Client::new(),
            _upstream: upstream,
            _dir: dir,
        }
    }

    /// A token the server issued.
    async fn token(&self) -> String {
        let answer = self
            .client
            .post(self.server.url("/admin/root-token"))
            .bearer_auth(admin_token())
            .json(&json!({
                "subject": "alice", "issuer": "https://idp.test", "agent": "planner",
                "capabilities": ["jira:*"],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        let answer: Value = answer.json().await.unwrap();
        answer["access_token"].as_str().unwrap().to_owned()
    }

    /// `token`, good in every other way, with the header `typ` of a statement.
    fn as_statement(&self, token: &str) -> String {
        let mut header = part(token, 0);
        header["typ"] = json!(USER_STATEMENT_TYPE);
        issuer_key(&self.issuer).sign_jws(&header, &part(token, 1))
    }

    /// What each place that takes a token answers to `token`.
    async fn offer(&self, token: &str) -> Vec<(&'static str, StatusCode, String)> {
        let exchange = json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": token,
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "actor": "coder",
            "authorization_details": [{
                "type": "attenuo_capabilities",
                "capabilities": [{"server": "jira", "tool": "read_file"}],
            }],
            "client_id": "coder",
            "client_secret": coder_secret(),
        });
        let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": "read_file", "arguments": {}}});
        let evaluation = json!({
            "subject": {"type": "agent", "id": "planner"},
            "action": {"name": "read_file"},
            "resource": {"type": "tool", "id": "jira/read_file"},
        });
        let post = |path: &str| self.client.post(self.server.url(path));
        let mut answers = Vec::new();
        for (what, request) in [
            ("exchange", post("/token").json(&exchange)),
            ("renew", post("/token/renew").bearer_auth(token)),
            (
                "proxy",
                post("/mcp/jira")
                    .bearer_auth(token)
                    .header("accept", "application/json, text/event-stream")
                    .json(&call),
            ),
            (
                "authzen",
                post("/access/v1/evaluation")
                    .bearer_auth(token)
                    .json(&evaluation),
            ),
        ] {
            let answer = request.send().await.unwrap();
            answers.push((what, answer.status(), answer.text().await.unwrap()));
        }
        answers
    }
}

/// Made at run time, so that no secret stands here.
fn admin_token() -> String {
    format!("admin-{}", "0123456789".repeat(4))
}

fn coder_secret() -> String {
    format!("coder-{}", "0123456789".repeat(4))
}

/// The issuer's key as one that signs any header.
fn issuer_key(issuer: &Issuer) -> DpopKey {
    let pem = issuer.private_key_pem();
    let der: String = pem.lines().filter(|l| !l.starts_with("---")).collect();
    let der = STANDARD.decode(der).unwrap();
    // PKCS#8 of an Ed25519 key: 16 bytes, then the 32 of the seed.
    let public: String = issuer
        .public_key_pem()
        .lines()
        .filter(|l| !l.starts_with("---"))
        .collect();
    let public = STANDARD.decode(public).unwrap();
    DpopKey::from_jwk(&json!({
        "kty": "OKP", "crv": "Ed25519",
        "d": URL_SAFE_NO_PAD.encode(&der[16..48]),
        "x": URL_SAFE_NO_PAD.encode(&public[public.len() - 32..]),
    }))
    .unwrap()
}

/// The server and its proxy refuse a statement everywhere a token goes, also one whose `aud`
/// is theirs. The same goes for a delegation token under the `typ` of a statement, which the
/// `typ` alone gives away.
#[tokio::test]
async fn no_route_takes_a_statement_for_a_token() {
    let s = Setup::new().await;
    let token = s.token().await;
    let now = OffsetDateTime::now_utc();
    let statement = UserStatement {
        provider: IDP,
        user_key: "alice",
        user_key_claim: UserKeyClaim::Sub,
        agents: &[AgentId::new("planner")],
        audience: AUDIENCE,
    };
    let statement = s.issuer.issue_user_statement(&statement, now).unwrap();
    for refused in [statement, s.as_statement(&token)] {
        for (what, status, text) in s.offer(&refused).await {
            assert!(
                matches!(status, StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED),
                "{what}: {status} {text}"
            );
            assert!(!text.contains("alice"), "{what}: {text}");
        }
    }
    // Under its own `typ` the same token is taken everywhere.
    for (what, status, text) in s.offer(&token).await {
        assert_eq!(status, StatusCode::OK, "{what}: {text}");
    }
    // The verifier the server is built on, with the reason.
    let error = s
        .issuer
        .verifier()
        .verify(&s.as_statement(&token), now)
        .unwrap_err();
    assert!(matches!(error, attenuo_token::TokenError::WrongType));
    let approval = s
        .issuer
        .issue_approval(&ApprovalGrant {
            approval_id: "a1",
            approver: "alice",
            by: "user",
            chain_id: "L0",
            lease: "L1",
            call_hash: "h",
            granted_at: now,
            expires_at: now + Duration::minutes(1),
            jkt: None,
            x5t_s256: None,
        })
        .unwrap();
    let verifier = s.issuer.verifier();
    verifier.verify_approval(&approval, now).unwrap();
    let error = verifier
        .verify_approval(&s.as_statement(&approval), now)
        .unwrap_err();
    assert!(matches!(error, attenuo_token::TokenError::WrongType));
}

/// A source that knows its users by [`UserKeys`], signs the statement for the key it is asked
/// with, and gives each user a token. It keeps both.
struct Broker {
    keys: UserKeys,
    issuer: Issuer,
    asked: std::sync::Mutex<Vec<(CredentialKey, String)>>,
}

impl Broker {
    /// Of the users of [`IDP`], who are known by `claim`.
    fn new(claim: &str) -> Self {
        Self {
            keys: user_keys(claim),
            issuer: issuer(),
            asked: Default::default(),
        }
    }
}

/// The token of the user with this key.
fn token_of(user_key: &str) -> String {
    format!("token-of-{}", common::sha256_hex(user_key))
}

#[async_trait::async_trait]
impl UserCredentialSource for Broker {
    fn record_value(&self) -> &'static str {
        "user_exchange"
    }
    fn user_key<'c>(&self, _upstream: &str, chain: &'c DelegationChain) -> Option<&'c str> {
        self.keys.user_key(chain)
    }
    async fn credential(&self, key: &CredentialKey) -> Result<Obtained, UserCredentialError> {
        let statement = self.keys.statement(key).unwrap();
        let signed = self
            .issuer
            .issue_user_statement(&statement, OffsetDateTime::now_utc())
            .unwrap();
        self.asked.lock().unwrap().push((key.clone(), signed));
        let token = token_of(key.user().user_key());
        Ok(Obtained::after_waiting(
            UserCredential::new(key, &token, None).unwrap(),
        ))
    }
    fn newest(&self, _key: &CredentialKey) -> Option<UserCredential> {
        None
    }
    fn to_search_for(&self, _user: &CredentialUser) -> SearchList {
        SearchList::default()
    }
    fn refused(&self, _credential: &UserCredential) -> Option<attenuo_proxy::SignIn> {
        None
    }
}

/// The configuration of a broker for the users of `https://idp.test`, who are known by
/// `claim`, and with workloads of another issuer.
fn user_keys(claim: &str) -> UserKeys {
    let config = Config::from_toml(&format!(
        r#"
[[idps]]
issuer = "https://other-idp.test"

[[idps]]
issuer = "https://idp.test"
attribute_claims = ["oid"]
user_key_claim = "{claim}"

[[token_brokers]]
name = "corp"
token_url = "https://sso.test/token"
grant = "jwt_bearer"
assertion_audience = "{BROKER}"
idp = "https://idp.test"
client_id = "attenuo-proxy"
client_auth = "client_secret_basic"
client_secret_path = "/run/secrets/broker"
"#
    ))
    .unwrap();
    UserKeys::of(&config.token_brokers[0], &config.idps).unwrap()
}

/// A run of another provider, of a workload, and one without the claim get `403` and a `deny`
/// record, on each method, and neither the broker nor the upstream hears of them. The same
/// user name at another provider is another user.
#[tokio::test]
async fn a_run_the_broker_does_not_serve_gets_403_and_a_deny_record() {
    let run = |issuer: &str, subject: &str, oid: Option<Value>| {
        let mut chain = test_chain(subject, "planner", [Capability::new("*", "*")]);
        chain.originating_user.issuer = issuer.to_owned();
        if let Some(oid) = oid {
            chain
                .originating_user
                .attributes
                .insert("oid".to_owned(), oid);
        }
        chain
    };
    let idp = IDP;
    for (claim, good, key, refused) in [
        (
            "sub",
            run(idp, "1001", None),
            "1001",
            vec![
                run("https://other-idp.test", "1001", None),
                run("https://idp.test/", "1001", None),
                // As a run of a `[[wag_issuers]]` entry has it.
                run("https://agents.test", "wag/agents.test/1001", None),
            ],
        ),
        (
            "oid",
            run(idp, "1001", Some(json!("0b1c"))),
            "0b1c",
            vec![
                run(idp, "1001", None),
                run(idp, "1001", Some(json!(["0b1c"]))),
                run(idp, "1001", Some(json!(" 0b1c"))),
                run("https://other-idp.test", "1001", Some(json!("0b1c"))),
            ],
        ),
    ] {
        let fake = FakeMcpServer::new(&["read_file"]);
        let upstream = fake.spawn().await.unwrap();
        let source = Arc::new(Broker::new(claim));
        let mut people = StaticAuthorizer::new();
        people.insert("good", good);
        for (i, chain) in refused.iter().enumerate() {
            people.insert(format!("refused-{i}"), chain.clone());
        }
        let people = Arc::new(people);
        let config = ProxyConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            vec![UpstreamConfig::new("jira", upstream.url("/mcp"))],
        )
        .with_user_credential_source("jira", source.clone())
        .unwrap();
        let router = attenuo_proxy::router(config, people.clone());
        let proxy = spawn_router(router).await.unwrap();
        let client = reqwest::Client::new();
        let send = |bearer: &str, method: Method| {
            let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                              "params": {"name": "read_file", "arguments": {}}});
            let request = client
                .request(method.clone(), proxy.url("/mcp/jira"))
                .bearer_auth(bearer)
                .header("accept", "application/json, text/event-stream");
            if method == Method::POST {
                request.json(&call).send()
            } else {
                request.send()
            }
        };

        for i in 0..refused.len() {
            for method in [Method::POST, Method::GET, Method::DELETE] {
                let before = people.decisions().len();
                let answer = send(&format!("refused-{i}"), method.clone()).await.unwrap();
                assert_eq!(
                    answer.status(),
                    StatusCode::FORBIDDEN,
                    "{claim} {i} {method}"
                );
                let body: Value = answer.json().await.unwrap();
                assert_eq!(body["error"]["code"], -32003, "{body}");
                assert_eq!(
                    body["error"]["data"]["reason"],
                    "upstream_user_not_eligible"
                );
                let records = people.decisions();
                assert_eq!(records.len(), before + 1);
                let record = records.last().unwrap();
                assert_eq!(record.decision, Decision::Deny);
                assert_eq!(record.reason, "upstream_user_not_eligible");
            }
        }
        assert!(source.asked.lock().unwrap().is_empty());
        assert!(fake.recorded_requests().is_empty());

        // The one the broker serves is asked for by its key, and gets through.
        let answer = send("good", Method::POST).await.unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        let asked = source.asked.lock().unwrap();
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].0.user().user_key(), key);
        assert_eq!(asked[0].0.user().issuer(), idp);
        let sent = fake.recorded_requests();
        let expected = format!("Bearer {}", token_of(key));
        assert_eq!(sent[0].headers["authorization"], expected.as_str());
    }
}

/// The verified chain of a run of the user with this `sub` and these attributes at `idp`,
/// through `agents`.
fn verified_run(idp: &str, sub: &str, attributes: Value, agents: &[&str]) -> DelegationChain {
    let issuer = issuer();
    let now = OffsetDateTime::now_utc();
    let user = OriginatingUser {
        subject: sub.to_owned(),
        issuer: idp.to_owned(),
        authenticated_at: now,
        attributes: serde_json::from_value(attributes).unwrap(),
    };
    let caps = CapabilitySet::from_iter([Capability::new("*", "*")]);
    let first = AgentId::new(agents[0]);
    let mut token = issuer
        .issue_root(user, first, caps.clone(), None, now)
        .unwrap();
    for agent in &agents[1..] {
        token = issuer
            .exchange(&token.token, AgentId::new(*agent), caps.clone(), None, now)
            .unwrap();
    }
    let verified = issuer.verifier().verify(&token.token, now).unwrap();
    verified.claims.chain
}

/// The user key the gate gives a run, the one in the key the source is asked with and the
/// `sub` of the signed statement are the same bytes: letter case and letters outside ASCII
/// stay, and an attribute that is called `sub` is not the user's `sub`.
#[tokio::test]
async fn the_user_key_is_the_same_from_the_gate_to_the_statement() {
    let (sub, oid) = ("\u{c4}lice.B+1", "0B1C-\u{d6}Lice/\u{130}");
    let attributes = json!({"oid": oid, "sub": "mallory", "email": "alice@corp.test"});
    let chain = verified_run(IDP, sub, attributes, &["Planner", "coder"]);
    for (claim, want) in [("sub", sub), ("oid", oid)] {
        let upstream = FakeMcpServer::new(&["read_file"]).spawn().await.unwrap();
        let source = Arc::new(Broker::new(claim));
        assert_eq!(source.keys.user_key(&chain), Some(want));
        let mut people = StaticAuthorizer::new();
        people.insert("run", chain.clone());
        let config = ProxyConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            vec![UpstreamConfig::new("jira", upstream.url("/mcp"))],
        )
        .with_user_credential_source("jira", source.clone())
        .unwrap();
        let router = attenuo_proxy::router(config, Arc::new(people));
        let proxy = spawn_router(router).await.unwrap();
        let answer = reqwest::Client::new()
            .post(proxy.url("/mcp/jira"))
            .bearer_auth("run")
            .header("accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": "read_file", "arguments": {}}}))
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::OK);

        let asked = source.asked.lock().unwrap();
        let [(key, statement)] = &asked[..] else {
            panic!("asked {} times", asked.len());
        };
        assert_eq!(key.user().user_key(), want);
        let claims = part(statement, 1);
        assert_eq!(claims["sub"], want);
        assert_eq!(claims["aud"], BROKER);
        assert_eq!(
            claims["act"],
            json!({"sub": "coder", "act": {"sub": "Planner"}})
        );
        // `iss_sub` stands for the provider's own `sub`, so it is not there with an `oid`.
        let sub_id = json!({"format": "iss_sub", "iss": IDP, "sub": want});
        assert_eq!(claims.get("sub_id"), (claim == "sub").then_some(&sub_id));
    }
}

/// The agents of a statement are those of the key, nested as `act` of the run's own token is,
/// for runs of 1, 2, 3 and 8 (the default `max_depth`) agents and for one as long as a token
/// can be read back.
#[test]
fn the_agents_of_a_statement_are_nested_as_those_of_the_run() {
    let source = Broker::new("sub");
    let names: Vec<String> = (1..=100).map(|i| format!("agent-{i}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    for depth in [1, 2, 3, 8, 100] {
        let chain = verified_run(IDP, "alice", json!({}), &names[..depth]);
        let key = CredentialKey::of(&source, "jira", "https://jira.test/mcp", &chain).unwrap();
        let statement = source.keys.statement(&key).unwrap();
        let signed = source
            .issuer
            .issue_user_statement(&statement, OffsetDateTime::now_utc())
            .unwrap();
        let own = serde_json::to_value(ActClaim::from_chain(&chain)).unwrap();
        assert_eq!(part(&signed, 1)["act"], own, "depth {depth}");
    }
}

/// A key for a user of another provider is not a statement of this broker, whatever the
/// spelling of the issuer.
#[test]
fn a_key_of_another_provider_gives_no_statement() {
    /// Serves everyone.
    struct Anyone;
    #[async_trait::async_trait]
    impl UserCredentialSource for Anyone {
        fn record_value(&self) -> &'static str {
            "user_exchange"
        }
        fn user_key<'c>(&self, _: &str, chain: &'c DelegationChain) -> Option<&'c str> {
            Some(&chain.originating_user.subject)
        }
        async fn credential(&self, _: &CredentialKey) -> Result<Obtained, UserCredentialError> {
            Err(UserCredentialError::BrokerUnusable)
        }
        fn newest(&self, _: &CredentialKey) -> Option<UserCredential> {
            None
        }
        fn to_search_for(&self, _: &CredentialUser) -> SearchList {
            SearchList::default()
        }
        fn refused(&self, _: &UserCredential) -> Option<attenuo_proxy::SignIn> {
            None
        }
    }
    let keys = user_keys("sub");
    let key_at = |idp: &str| {
        let chain = verified_run(idp, "alice", json!({}), &["planner"]);
        CredentialKey::of(&Anyone, "jira", "https://jira.test/mcp", &chain).unwrap()
    };
    assert_eq!(keys.statement(&key_at(IDP)).unwrap().provider, IDP);
    for other in [
        "https://other-idp.test",
        "https://idp.test/",
        "https://IDP.test",
    ] {
        let refused = keys
            .statement(&key_at(other))
            .map(|s| s.provider.to_owned());
        assert_eq!(refused, Err(AnotherProvider), "{other}");
    }
}
