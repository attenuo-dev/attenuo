//! The client against a tool on loopback, one of each kind.

use std::sync::{Arc, Mutex};

use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::idp::jwks::with_egress;
use crate::tenancy::egress::{Egress, EgressAllow};

const REDIRECT: &str = "https://attenuo.test/connect/callback/tool";

/// Everything the test logged, at every level, by every crate.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logs {
    fn start() -> (Self, tracing::subscriber::DefaultGuard) {
        // A subscriber that lives as long as the process keeps every line on, whichever thread
        // reaches it first.
        static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
        KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
        let logs = Self::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        (logs, tracing::subscriber::set_default(subscriber))
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    /// The warnings and errors of this module since the last call.
    fn lines(&self) -> Vec<String> {
        let text = std::mem::take(&mut *self.0.lock().unwrap());
        String::from_utf8(text)
            .unwrap()
            .lines()
            .filter(|l| l.contains("upstream_provider"))
            .filter(|l| l.contains("WARN") || l.contains("ERROR"))
            .map(str::to_owned)
            .collect()
    }
}

/// What the tool got.
#[derive(Debug)]
struct Got {
    method: String,
    uri: String,
    headers: axum::http::HeaderMap,
    body: String,
}

impl Got {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|v| v.to_str().unwrap())
    }

    fn fields(&self) -> Vec<(String, String)> {
        form_urlencoded::parse(self.body.as_bytes())
            .into_owned()
            .collect()
    }

    fn field(&self, name: &str) -> Option<String> {
        self.fields()
            .into_iter()
            .find_map(|(k, v)| (k == name).then_some(v))
    }
}

/// A tool that keeps what it got and gives the answers it was told to, in turn. The last one is
/// given again.
#[derive(Clone)]
struct Tool {
    base: String,
    got: Arc<Mutex<Vec<Got>>>,
    answers: Arc<Mutex<Vec<(u16, String)>>>,
}

impl Tool {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let it = Self {
            base: format!("http://{}", listener.local_addr().unwrap()),
            got: Arc::default(),
            answers: Arc::new(Mutex::new(vec![(200, good().to_string())])),
        };
        let state = it.clone();
        let app = axum::Router::new().fallback(move |request: Request| async move {
            let (head, body) = request.into_parts();
            let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            state.got.lock().unwrap().push(Got {
                method: head.method.to_string(),
                uri: head.uri.to_string(),
                headers: head.headers,
                body: String::from_utf8(body.to_vec()).unwrap(),
            });
            state.next()
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        it
    }

    fn next(&self) -> Response {
        let mut answers = self.answers.lock().unwrap();
        let (status, text) = if answers.len() > 1 {
            answers.remove(0)
        } else {
            answers[0].clone()
        };
        let mut response = (StatusCode::from_u16(status).unwrap(), text).into_response();
        // Read for a status that has a use for them only.
        let headers = response.headers_mut();
        headers.insert("retry-after", "7".parse().unwrap());
        headers.insert("location", "/elsewhere".parse().unwrap());
        response
    }

    fn answer(&self, status: u16, body: &impl ToString) {
        self.in_turn(&[(status, body.to_string())]);
    }

    fn in_turn(&self, answers: &[(u16, String)]) {
        *self.answers.lock().unwrap() = answers.to_vec();
    }

    fn all(&self) -> Vec<Got> {
        std::mem::take(&mut *self.got.lock().unwrap())
    }

    /// The one request since the last call.
    fn one(&self) -> Got {
        let mut got = self.all();
        assert_eq!(got.len(), 1, "{got:?}");
        got.pop().unwrap()
    }

    /// An entry of `kind` at this tool, with more keys.
    fn entry(&self, kind: &str, more: Value) -> UpstreamProvider {
        let mut entry = json!({
            "name": "tool", "kind": kind, "client_id": "id:1 /x", "client_secret_path": "unused",
            "scopes": ["read:a", "write:b"], "pkce": true,
        });
        let members = entry.as_object_mut().unwrap();
        match kind {
            "oauth" => {
                members.insert("authorize_url".into(), json!(format!("{}/auth", self.base)));
                members.insert("token_url".into(), json!(format!("{}/token", self.base)));
                members.insert("revoke_url".into(), json!(format!("{}/revoke", self.base)));
            }
            "github" => {
                members.insert("base_url".into(), json!(self.base));
            }
            _ => {}
        }
        for (key, value) in more.as_object().unwrap() {
            if value.is_null() {
                members.remove(key);
            } else {
                members.insert(key.clone(), value.clone());
            }
        }
        serde_json::from_value(entry).unwrap()
    }

    fn try_client(&self, p: &UpstreamProvider) -> Result<ProviderClient, String> {
        let secret = Zeroizing::new(secret());
        if p.kind != UpstreamProviderKind::Slack {
            return ProviderClient::new(p, secret);
        }
        let here = |path: &str| format!("{}/{path}", self.base);
        let addresses = Addresses {
            authorize: slack::addresses().authorize,
            token: here("api/oauth.v2.access"),
            end: Some(here("api/auth.revoke")),
        };
        ProviderClient::at(p, secret, addresses)
    }

    fn client(&self, kind: &str, more: Value) -> ProviderClient {
        self.try_client(&self.entry(kind, more)).unwrap()
    }
}

/// A server that reads one request from each connection, writes `answer` byte for byte, and then
/// closes the connection or keeps it open. It counts the connections.
async fn raw(answer: &'static [u8], close: bool) -> (String, Arc<Mutex<usize>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let count = Arc::new(Mutex::new(0));
    let counted = count.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            *counted.lock().unwrap() += 1;
            tokio::spawn(async move {
                let mut request = Vec::new();
                while !String::from_utf8_lossy(&request).contains("refresh_token=") {
                    let mut chunk = [0; 4096];
                    match stream.read(&mut chunk).await {
                        Ok(n) if n > 0 => request.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                stream.write_all(answer).await.unwrap();
                if !close {
                    std::future::pending::<()>().await;
                }
            });
        }
    });
    (base, count)
}

// Made when the test runs, so that no text here looks like a secret.
fn secret() -> String {
    format!("p+/ %&=:~~~???{}", "Zq7".repeat(8))
}
fn access() -> String {
    "acc-".repeat(8)
}
fn renewed() -> String {
    "new-".repeat(8)
}
fn old_token() -> Secret {
    Secret::new("old~".repeat(8))
}
fn code() -> Secret {
    Secret::new("cod.".repeat(8))
}
fn verifier() -> Secret {
    Secret::new("ver_".repeat(11))
}

fn good() -> Value {
    json!({
        "access_token": access(), "token_type": "Bearer", "expires_in": 3600,
        "refresh_token": renewed(), "scope": "read:a",
    })
}

/// `answer` with members changed, or taken out with `null`.
fn with(mut answer: Value, changed: Value) -> Value {
    let members = answer.as_object_mut().unwrap();
    for (name, value) in changed.as_object().unwrap() {
        if value.is_null() {
            members.remove(name);
        } else {
            members.insert(name.clone(), value.clone());
        }
    }
    answer
}

fn slack_user() -> Value {
    with(
        good(),
        json!({"token_type": "user", "scope": "read:a,write:b", "id": "U1"}),
    )
}

/// The answer of Slack to a code, with the tokens of a bot at the top.
fn slack_sign_in() -> Value {
    json!({
        "ok": true, "access_token": "bot-".repeat(8), "token_type": "bot", "scope": "chat",
        "refresh_token": "bot~".repeat(8), "expires_in": 60, "bot_user_id": "B1",
        "team": {"id": "T1", "name": "Workspace"}, "enterprise": null,
        "authed_user": slack_user(),
    })
}

async fn redeem(client: &ProviderClient) -> Result<NewLogin, RedeemError> {
    client.redeem(&code(), REDIRECT, &verifier()).await
}

fn pairs(want: &[(&str, &str)]) -> Vec<(String, String)> {
    let owned = |(k, v): &(&str, &str)| ((*k).to_owned(), (*v).to_owned());
    want.iter().map(owned).collect()
}

fn failed(e: AskError) -> RedeemError {
    RedeemError::Failed(e)
}

const BUSY: AskError = AskError::Busy {
    retry_after_seconds: None,
};

/// Each parameter of the address, for each kind, and that there is no other.
#[tokio::test]
async fn the_address_of_a_sign_in_has_the_parameters_of_its_kind_and_no_others() {
    let tool = Tool::start().await;
    // The example of RFC 7636 appendix B.
    let example = Secret::new(["dBjftJeZ4CVP-mB92K27u", "hbUJU1p1r_wW1gFWFOEjXk"].concat());
    let challenge = ["E9Melhoa2OwvFrEMTJguC", "HaoeK1t8URWbuGJSstw-cM"].concat();
    let first = [
        ("response_type", "code"),
        ("client_id", "id:1 /x"),
        ("redirect_uri", REDIRECT),
        ("state", "a&state=b"),
    ];
    let pkce = [
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    let resource = ("resource", "https://up.test/mcp?a=b");
    let more = json!({"resource": resource.1, "extra_authorize_params": {"access_type": "o&p"}});
    let own = format!("{}/auth", tool.base);
    let github = format!("{}/login/oauth/authorize", tool.base);
    let slack = "https://slack.com/oauth/v2/authorize";
    let account = ("prompt", "select_account");
    let extra = ("access_type", "o&p");
    let offline = ("scope", "read:a write:b offline_access");
    for (kind, page, scope, prompt) in [
        ("oauth", own.as_str(), ("scope", "read:a write:b"), None),
        ("github", &github, offline, Some(account)),
        ("slack", slack, ("user_scope", "read:a,write:b"), None),
    ] {
        for sends_pkce in [true, false] {
            let more = with(more.clone(), json!({"pkce": sends_pkce}));
            let client = tool.client(kind, more);
            let url = client.authorization_url(REDIRECT, "a&state=b", &example);
            let (got, query) = url.expose().split_once('?').unwrap();
            assert_eq!(got, page);
            let mut want = [first.as_slice(), &[scope]].concat();
            if sends_pkce {
                want.extend(pkce);
            }
            want.push(resource);
            want.extend(prompt);
            want.push(extra);
            let got: Vec<_> = form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect();
            assert_eq!(got, pairs(&want), "{kind}");
        }
    }
    // GitHub is asked for `offline_access` once, also when the entry names it, and a tool for no
    // scope when the entry has none.
    for (kind, scopes, want) in [
        (
            "github",
            json!(["offline_access"]),
            "&scope=offline_access&",
        ),
        ("github", json!([]), "&scope=offline_access&"),
        ("oauth", json!([]), "&state=s&code_challenge="),
    ] {
        let client = tool.client(kind, json!({ "scopes": scopes }));
        let url = client.authorization_url(REDIRECT, "s", &example);
        assert!(url.expose().contains(want), "{}", url.expose());
    }
    assert!(tool.all().is_empty());
}

/// The addresses that a kind knows, and one that no secret is sent to.
#[tokio::test]
async fn each_kind_has_the_addresses_of_its_tool() {
    let tool = Tool::start().await;
    let addresses = |kind: &str, more: Value| {
        let client = ProviderClient::new(&tool.entry(kind, more), Zeroizing::new(secret()))?;
        let end = client.end.map(|a| a.url.to_string());
        Ok::<_, String>([
            client.authorize_url,
            client.token.url.to_string(),
            end.unwrap_or_default(),
        ])
    };
    let end = "applications/id:1%20%2Fx/token";
    for (base, api) in [
        (json!(null), "https://api.github.com"),
        (json!("https://github.com"), "https://api.github.com"),
        (json!("https://acme.ghe.com/"), "https://api.acme.ghe.com"),
        (
            json!("https://ghe.test:8443"),
            "https://ghe.test:8443/api/v3",
        ),
    ] {
        let host = base.as_str().unwrap_or("https://github.com");
        let host = host.trim_end_matches('/').to_owned();
        assert_eq!(
            addresses("github", json!({ "base_url": base })).unwrap(),
            [
                format!("{host}/login/oauth/authorize"),
                format!("{host}/login/oauth/access_token"),
                format!("{api}/{end}"),
            ]
        );
    }
    assert_eq!(
        addresses("slack", json!({})).unwrap(),
        [
            "https://slack.com/oauth/v2/authorize",
            "https://slack.com/api/oauth.v2.access",
            "https://slack.com/api/auth.revoke",
        ]
    );
    for key in ["token_url", "revoke_url"] {
        let refused = addresses("oauth", json!({ key: "http://tool.test/x" })).unwrap_err();
        assert!(refused.starts_with(key), "{refused}");
        assert!(refused.contains("https://"), "{refused}");
    }
    let refused = addresses("oauth", json!({"ca_pem_path": "/nowhere/ca.pem"})).unwrap_err();
    assert!(
        refused.starts_with("ca_pem_path /nowhere/ca.pem"),
        "{refused}"
    );
}

/// Every field of the two requests, for each kind and each way to authenticate, and no other.
#[tokio::test]
async fn a_request_has_the_fields_of_its_kind_and_no_others() {
    let tool = Tool::start().await;
    let secret = secret();
    let post = [("client_id", "id:1 /x"), ("client_secret", secret.as_str())];
    let id_only = [post[0]];
    let basic = basic_header("id:1 /x", &secret).unwrap();
    let basic = Some(basic.to_str().unwrap());
    let resource = ("resource", "https://up.test/mcp");
    let (code, verifier, old) = (code(), verifier(), old_token());
    for (kind, more, path, header, in_form) in [
        ("oauth", json!({}), "/token", basic, &[][..]),
        (
            "oauth",
            json!({"client_auth": "client_secret_post"}),
            "/token",
            None,
            &post[..],
        ),
        (
            "github",
            json!({}),
            "/login/oauth/access_token",
            None,
            &post[..],
        ),
        (
            "slack",
            json!({"pkce": false}),
            "/api/oauth.v2.access",
            basic,
            &[][..],
        ),
        (
            "slack",
            json!({}),
            "/api/oauth.v2.access",
            None,
            &id_only[..],
        ),
    ] {
        let sends_pkce = more.get("pkce").is_none();
        let client = tool.client(kind, with(more, json!({"resource": resource.1})));
        let check = |first: &[(&str, &str)]| {
            let got = tool.one();
            assert_eq!((got.method.as_str(), got.uri.as_str()), ("POST", path));
            assert_eq!(got.header("accept"), Some("application/json"));
            let form = "application/x-www-form-urlencoded";
            assert_eq!(got.header("content-type"), Some(form));
            assert!(got.header("user-agent").unwrap().starts_with("attenuo/"));
            assert_eq!(got.header("authorization"), header, "{kind}");
            let mut want = first.to_vec();
            want.push(resource);
            want.extend(in_form);
            assert_eq!(got.fields(), pairs(&want), "{kind}");
        };
        tool.answer(
            200,
            &if kind == "slack" {
                slack_sign_in()
            } else {
                good()
            },
        );
        redeem(&client).await.unwrap();
        let mut want = vec![
            ("grant_type", "authorization_code"),
            ("code", code.expose()),
            ("redirect_uri", REDIRECT),
        ];
        if sends_pkce {
            want.push(("code_verifier", verifier.expose()));
        }
        check(&want);
        tool.answer(200, &with(slack_user(), json!({"ok": true})));
        if kind != "slack" {
            tool.answer(200, &good());
        }
        client.refresh(&old).await.unwrap();
        check(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", old.expose()),
        ]);
    }
}

/// Each rule about an answer with tokens: what passes and what it gives, and what is refused, with
/// the rule in one line of the log that has no part of the answer.
#[tokio::test]
async fn an_answer_is_read_strictly_and_the_log_names_the_rule() {
    let (logs, _guard) = Logs::start();
    let tool = Tool::start().await;
    let seconds = |n| Some(Duration::from_secs(n));
    for (changed, life, ends) in [
        (json!({}), seconds(3600), None),
        (json!({"token_type": "bEARER"}), seconds(3600), None),
        // Atlassian's documentation has no type.
        (json!({"token_type": null}), seconds(3600), None),
        (json!({"expires_in": null}), None, None),
        (json!({"expires_in": 5}), seconds(5), None),
        (json!({"expires_in": 90.0}), seconds(90), None),
        // Some tools put the number between quotes.
        (json!({"expires_in": "3599"}), seconds(3599), None),
        (
            json!({"expires_in": "9999999999"}),
            seconds(MAX_EXPIRES_IN),
            None,
        ),
        (
            json!({"refresh_token_expires_in": "86400"}),
            seconds(3600),
            seconds(86400),
        ),
        (
            json!({"expires_in": u64::MAX}),
            seconds(MAX_EXPIRES_IN),
            None,
        ),
        (
            json!({"refresh_token_expires_in": 15_897_600}),
            seconds(3600),
            seconds(15_897_600),
        ),
        (
            json!({"refresh_token_expires_in": u64::MAX}),
            seconds(3600),
            seconds(MAX_REFRESH_EXPIRES_IN),
        ),
        (
            json!({"refresh_token_expires_in": "x"}),
            seconds(3600),
            None,
        ),
        (json!({"id_token": "ignored", "ok": 1}), seconds(3600), None),
    ] {
        let client = tool.client("oauth", json!({}));
        tool.answer(200, &with(good(), changed.clone()));
        let login = redeem(&client).await.unwrap();
        assert_eq!(login.access.token.expose(), access());
        assert_eq!(login.access.expires_in, life, "{changed}");
        assert_eq!(login.refresh_expires_in, ends, "{changed}");
        assert_eq!(
            login.credential,
            Credential::Refresh(Secret::new(renewed()))
        );
        assert_eq!(login.scopes, ["read:a"]);
        assert_eq!(login.account, None);
    }
    assert_eq!(logs.lines(), Vec::<String>::new());

    let twice = good()
        .to_string()
        .replace("\"scope\"", "\"access_token\":\"x\",\"scope\"");
    let long = "t".repeat(MAX_REFRESH_TOKEN + 1);
    let changed = |changed| with(good(), changed).to_string();
    for (body, rule) in [
        ("not JSON".to_owned(), "not a JSON object"),
        (json!([good()]).to_string(), "not a JSON object"),
        ("{".to_owned(), "not JSON"),
        (twice, "has a member twice"),
        (
            changed(json!({"access_token": null})),
            "has no access_token",
        ),
        (
            changed(json!({"access_token": 7})),
            "access_token is not a string",
        ),
        (
            changed(json!({"access_token": "short"})),
            "16 to 16384 characters",
        ),
        (
            changed(json!({"access_token": "a b".repeat(9)})),
            "16 to 16384 characters",
        ),
        (
            changed(json!({"token_type": "DPoP"})),
            "token_type is not Bearer",
        ),
        (
            changed(json!({"token_type": 1})),
            "token_type is not Bearer",
        ),
        (
            changed(json!({"expires_in": "+3600"})),
            "expires_in is not a whole number",
        ),
        (
            changed(json!({"expires_in": "3600.0"})),
            "expires_in is not a whole number",
        ),
        (
            changed(json!({"expires_in": ""})),
            "expires_in is not a whole number",
        ),
        (
            changed(json!({"expires_in": "0".repeat(MAX_DIGITS + 1)})),
            "expires_in is not a whole number",
        ),
        (
            changed(json!({"expires_in": -1})),
            "expires_in is not a whole number",
        ),
        (changed(json!({"refresh_token": 7})), "refresh_token is not"),
        (
            changed(json!({"refresh_token": "caf\u{e9}"})),
            "refresh_token is not",
        ),
        (
            changed(json!({ "refresh_token": long })),
            "refresh_token is not",
        ),
        (
            changed(json!({"x": "x".repeat(64 * 1024)})),
            "larger than 64 KiB",
        ),
    ] {
        tool.answer(200, &body);
        let client = tool.client("oauth", json!({}));
        assert_eq!(redeem(&client).await, Err(failed(AskError::Unreadable)));
        assert_eq!(
            client.refresh(&old_token()).await,
            Err(AskError::Unreadable)
        );
        let lines = logs.lines();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines.iter().all(|l| l.contains(rule)), "{rule}: {lines:?}");
        assert!(lines[0].contains("provider=\"tool\" request=\"redeem a code\" status=200"));
    }
}

/// A redirect is not followed, and no other status is taken for an answer.
#[tokio::test]
async fn a_redirect_and_another_status_are_no_answer() {
    let tool = Tool::start().await;
    for kind in ["oauth", "github", "slack"] {
        let client = tool.client(kind, json!({}));
        for (status, want) in [
            (201, AskError::Unreadable),
            (204, AskError::Unreadable),
            (302, AskError::Unreadable),
            (307, AskError::Unreadable),
            (308, AskError::Unreadable),
            (
                429,
                AskError::Busy {
                    retry_after_seconds: Some(7),
                },
            ),
            (
                500,
                AskError::Busy {
                    retry_after_seconds: Some(7),
                },
            ),
            (
                503,
                AskError::Busy {
                    retry_after_seconds: Some(7),
                },
            ),
            (
                408,
                AskError::Busy {
                    retry_after_seconds: Some(7),
                },
            ),
        ] {
            // A refusal in the body changes nothing about it.
            tool.answer(status, &json!({"error": "invalid_grant"}));
            assert_eq!(client.refresh(&old_token()).await, Err(want), "{status}");
            assert!(tool.one().uri.ends_with(client.token.url.path()));
            assert_eq!(redeem(&client).await, Err(failed(want)), "{status}");
            tool.one();
        }
    }
}

/// What each error code means at each kind, with the status that the tools use.
#[tokio::test]
async fn an_error_code_means_what_it_means_at_its_kind() {
    let tool = Tool::start().await;
    let (refused, not_accepted) = (AskError::Refused, AskError::NotAccepted);
    for (kind, code, want) in [
        ("oauth", "invalid_grant", refused),
        ("oauth", "interaction_required", refused),
        ("oauth", "login_required", refused),
        ("oauth", "consent_required", refused),
        ("oauth", "invalid_client", not_accepted),
        ("oauth", "unauthorized_client", not_accepted),
        ("oauth", "invalid_scope", not_accepted),
        ("oauth", "unsupported_grant_type", not_accepted),
        ("oauth", "access_denied", not_accepted),
        ("oauth", "INVALID_GRANT", not_accepted),
        ("oauth", "", not_accepted),
        ("oauth", "temporarily_unavailable", BUSY),
        ("oauth", "server_error", BUSY),
        ("oauth", "slow_down", BUSY),
        // The words of one tool say nothing at another.
        ("oauth", "bad_refresh_token", not_accepted),
        ("oauth", "token_revoked", not_accepted),
        ("github", "bad_refresh_token", refused),
        ("github", "bad_verification_code", refused),
        ("github", "invalid_grant", refused),
        ("github", "incorrect_client_credentials", not_accepted),
        ("github", "redirect_uri_mismatch", not_accepted),
        ("slack", "invalid_refresh_token", refused),
        ("slack", "token_expired", refused),
        ("slack", "token_revoked", refused),
        ("slack", "account_inactive", refused),
        ("slack", "invalid_code", refused),
        ("slack", "code_already_used", refused),
        ("slack", "code_expired", refused),
        ("slack", "invalid_code_verifier", refused),
        ("slack", "invalid_grant", refused),
        ("slack", "invalid_auth", not_accepted),
        ("slack", "bad_client_secret", not_accepted),
        ("slack", "ratelimited", BUSY),
        ("slack", "internal_error", BUSY),
        ("slack", "fatal_error", BUSY),
        ("slack", "service_unavailable", BUSY),
        ("slack", "request_timeout", BUSY),
    ] {
        let client = tool.client(kind, json!({}));
        // Atlassian refuses a refresh token with 403.
        for status in [200, 400, 401, 403] {
            let mut answer = json!({"ok": false, "error": code, "access_token": ""});
            if status != 200 {
                // Tokens in a refusal are none.
                answer = with(with(good(), slack_sign_in()), answer);
            }
            tool.answer(status, &answer);
            let got = client.refresh(&old_token()).await;
            assert_eq!(got, Err(want), "{kind} {code} {status}");
            assert_eq!(redeem(&client).await, Err(failed(want)), "{kind} {code}");
        }
    }
    // A refusal with no code of its own is one of attenuo's request, and ends no login.
    for body in [
        "",
        "<html>",
        "{}",
        "[]",
        "{\"error\":7}",
        "{\"error\":null}",
    ] {
        for status in [400, 401, 403, 404] {
            tool.answer(status, &body);
            let client = tool.client("oauth", json!({}));
            let got = client.refresh(&old_token()).await;
            assert_eq!(got, Err(not_accepted), "{status} {body}");
        }
    }
}

/// GitHub asks a user to verify the primary address. The code is lost then, and the refresh token
/// is not said to be.
#[tokio::test]
async fn an_address_that_is_not_verified_at_github_ends_no_login() {
    let tool = Tool::start().await;
    tool.answer(200, &json!({"error": "unverified_user_email"}));
    let client = tool.client("github", json!({}));
    assert_eq!(redeem(&client).await, Err(failed(AskError::Refused)));
    let got = client.refresh(&old_token()).await;
    assert_eq!(got, Err(AskError::NotAccepted));
}

/// An answer with status 200 that has a token beside an error code may have used up the refresh
/// token that was sent, whatever the code is.
#[tokio::test]
async fn a_token_beside_an_error_is_no_refusal() {
    let tool = Tool::start().await;
    for kind in ["oauth", "github", "slack"] {
        let client = tool.client(kind, json!({}));
        for code in [
            "",
            "none",
            "invalid_grant",
            "invalid_client",
            "server_error",
        ] {
            for left_out in ["access_token", "refresh_token", "scope"] {
                let changed = json!({"ok": true, "error": code, (left_out): null});
                tool.answer(200, &with(good(), changed));
                let got = client.refresh(&old_token()).await;
                assert_eq!(got, Err(AskError::Unreadable), "{kind} {code} {left_out}");
            }
        }
    }
}

/// A member that is `null` is one that is not there.
#[tokio::test]
async fn a_member_that_is_null_is_missing() {
    let tool = Tool::start().await;
    let client = tool.client("oauth", json!({}));
    let mut answer = good();
    for name in [
        "ok",
        "error",
        "error_description",
        "token_type",
        "expires_in",
        "refresh_token",
        "refresh_token_expires_in",
        "scope",
    ] {
        answer[name] = Value::Null;
    }
    tool.answer(200, &answer);
    let got = client.refresh(&old_token()).await.unwrap();
    assert_eq!(got.access.token.expose(), access());
    assert_eq!(got.access.expires_in, None);
    assert_eq!((got.new_refresh_token, got.scopes), (None, None));
    answer["access_token"] = Value::Null;
    tool.answer(200, &answer);
    let got = client.refresh(&old_token()).await;
    assert_eq!(got, Err(AskError::Unreadable));
}

/// Which failures say that the login has ended, and which leave the refresh token as it was.
#[test]
fn a_failure_says_whether_the_token_may_have_been_used() {
    for (error, used) in [
        (AskError::Refused, false),
        (AskError::NotAccepted, false),
        (AskError::NoConnection, false),
        (AskError::Unreadable, true),
        (BUSY, true),
        (AskError::NoAnswer, true),
    ] {
        assert_eq!(error.may_have_been_used(), used, "{error:?}");
    }
}

/// A login that would end within hours is not kept, one that never ends only with
/// `allow_non_expiring`, and the caller gets the token to end it with.
#[tokio::test]
async fn a_login_without_a_refresh_token_is_kept_only_when_it_never_ends_and_may() {
    let tool = Tool::start().await;
    let token = Secret::new(access());
    let ends = json!({"refresh_token": null});
    let empty = json!({"refresh_token": ""});
    let never = json!({"refresh_token": null, "expires_in": null, "refresh_token_expires_in": 9});
    for kind in ["oauth", "github", "slack"] {
        for (changed, allowed, why) in [
            (&ends, false, Some(NotKept::EndsSoon)),
            (&ends, true, Some(NotKept::EndsSoon)),
            (&empty, true, Some(NotKept::EndsSoon)),
            (&never, false, Some(NotKept::NeverEnds)),
            (&never, true, None),
        ] {
            let client = tool.client(kind, json!({ "allow_non_expiring": allowed }));
            let answer = match kind {
                "slack" => {
                    let user = with(slack_user(), changed.clone());
                    with(slack_sign_in(), json!({ "authed_user": user }))
                }
                _ => with(good(), changed.clone()),
            };
            tool.answer(200, &answer);
            let got = redeem(&client).await;
            match why {
                Some(why) => {
                    let login = Credential::Access(token.clone());
                    assert_eq!(got, Err(RedeemError::NotKept { why, login }), "{kind}");
                }
                None => {
                    let login = got.unwrap();
                    assert_eq!(login.credential, Credential::Access(token.clone()));
                    assert_eq!(login.access.expires_in, None);
                    assert_eq!(login.refresh_expires_in, None);
                }
            }
        }
    }
}

/// Slack: the user's token is inside `authed_user` for a code and at the top for a refresh, and a
/// token of another type is refused.
#[tokio::test]
async fn slacks_tokens_are_read_from_their_level_and_are_a_users() {
    let (logs, _guard) = Logs::start();
    let tool = Tool::start().await;
    let client = || tool.client("slack", json!({}));
    tool.answer(200, &slack_sign_in());
    let login = redeem(&client()).await.unwrap();
    assert_eq!(login.access.token.expose(), access());
    assert_eq!(
        login.credential,
        Credential::Refresh(Secret::new(renewed()))
    );
    assert_eq!(login.access.expires_in, Some(Duration::from_secs(3600)));
    assert_eq!(login.scopes, ["read:a", "write:b"]);
    assert_eq!(login.account.as_deref(), Some("Workspace"));

    let top = with(slack_user(), json!({"ok": true}));
    tool.answer(200, &top);
    let new = client().refresh(&old_token()).await.unwrap();
    assert_eq!(new.access.token.expose(), access());
    assert_eq!(new.new_refresh_token, Some(Secret::new(renewed())));
    assert_eq!(new.scopes.unwrap(), ["read:a", "write:b"]);
    logs.lines();

    let user = |changed| {
        let user = with(slack_user(), changed);
        with(slack_sign_in(), json!({ "authed_user": user }))
    };
    let kind = "token_type is not that of a user's token";
    for (answer, rule) in [
        (top.clone(), "no authed_user"),
        (user(json!({"token_type": "bot"})), kind),
        (user(json!({"token_type": "Bearer"})), kind),
        (user(json!({"token_type": null})), kind),
        (user(json!({"access_token": null})), "has no access_token"),
        (with(slack_sign_in(), json!({"ok": null})), "ok is not true"),
        (
            with(slack_sign_in(), json!({"ok": false})),
            "ok is not true",
        ),
        (
            with(slack_sign_in(), json!({"ok": "true"})),
            "ok is not true",
        ),
        (
            with(slack_sign_in(), json!({"authed_user": 7})),
            "one of another form",
        ),
    ] {
        tool.answer(200, &answer);
        assert_eq!(redeem(&client()).await, Err(failed(AskError::Unreadable)));
        let lines = logs.lines();
        assert!(lines[0].contains(rule), "{rule}: {lines:?}");
    }
    // At a refresh the token of a bot is at the same place.
    for answer in [slack_sign_in(), with(top, json!({"ok": null}))] {
        tool.answer(200, &answer);
        let got = client().refresh(&old_token()).await;
        assert_eq!(got, Err(AskError::Unreadable));
    }
}

/// The refresh token that a tool gives takes the place of the old one, and without one the old one
/// stays.
#[tokio::test]
async fn a_refresh_tells_a_new_refresh_token_from_none() {
    let tool = Tool::start().await;
    let client = tool.client("oauth", json!({}));
    let old = old_token();
    for (given, want) in [
        (json!(renewed()), Some(Secret::new(renewed()))),
        (json!(null), None),
        (json!(""), None),
        (json!(old.expose()), None),
    ] {
        tool.answer(200, &with(good(), json!({ "refresh_token": given })));
        let got = client.refresh(&old).await.unwrap();
        assert_eq!(got.new_refresh_token, want);
        assert_eq!(got.access.token.expose(), access());
    }
    tool.answer(
        200,
        &with(good(), json!({"scope": null, "expires_in": null})),
    );
    let got = client.refresh(&old).await.unwrap();
    assert_eq!((got.scopes, got.access.expires_in), (None, None));
}

/// The scopes are those of the answer, or those asked for. Text that is no scope is left out.
#[tokio::test]
async fn the_scopes_are_those_that_the_tool_names() {
    let tool = Tool::start().await;
    let long = format!("{} b", "a".repeat(MAX_SCOPES + 1));
    for (kind, scope, want) in [
        ("oauth", json!("a  b,c"), &["a", "b,c"][..]),
        ("oauth", json!("a \"b\" \u{202e}c d\\ e"), &["a", "e"]),
        ("oauth", json!(null), &["read:a", "write:b"]),
        ("oauth", json!(long), &[]),
        ("github", json!("a,b c"), &["a", "b", "c"]),
        ("github", json!(""), &[]),
        (
            "github",
            json!(null),
            &["read:a", "write:b", "offline_access"],
        ),
    ] {
        let client = tool.client(kind, json!({}));
        tool.answer(200, &with(good(), json!({ "scope": scope })));
        assert_eq!(redeem(&client).await.unwrap().scopes, want, "{scope}");
    }
}

/// The name of a workspace: cut, with no character that hides or moves text, and otherwise as it
/// is, since the page escapes it.
#[tokio::test]
async fn the_name_of_an_account_is_cut_and_has_no_hidden_character() {
    let tool = Tool::start().await;
    let client = tool.client("slack", json!({}));
    let html = "<b onclick=\"x('&amp;')\">Acme</b>";
    let named = |name: Value| json!({"team": {"name": name}});
    let long = "\u{fc}".repeat(MAX_ACCOUNT + 50);
    let cut = "\u{fc}".repeat(MAX_ACCOUNT);
    let before_the_space = "a".repeat(MAX_ACCOUNT - 1);
    for (changed, want) in [
        (named(json!(html)), Some(html)),
        (named(json!(long)), Some(cut.as_str())),
        (
            named(json!(format!("{before_the_space} b"))),
            Some(before_the_space.as_str()),
        ),
        (
            named(json!(" A\u{0}c\u{202e}m\u{200b}e\n\u{2028}Inc\u{1b}[1m ")),
            Some("Acme  Inc[1m"),
        ),
        (named(json!("\u{200b} \n")), None),
        (named(json!(7)), None),
        (named(json!(null)), None),
        (json!({"team": null}), None),
        // An app of a whole organization.
        (
            json!({"team": null, "enterprise": {"name": "Org"}}),
            Some("Org"),
        ),
        (
            json!({"team": {"name": "W"}, "enterprise": {"name": "Org"}}),
            Some("W"),
        ),
    ] {
        tool.answer(200, &with(slack_sign_in(), changed.clone()));
        let login = redeem(&client).await.unwrap();
        assert_eq!(login.account.as_deref(), want, "{changed}");
    }
}

/// RFC 7009: what is sent, and which answers say that the token has ended.
#[tokio::test]
async fn a_login_is_ended_as_rfc_7009_has_it() {
    let tool = Tool::start().await;
    let post = json!({"client_auth": "client_secret_post"});
    let client = tool.client("oauth", post);
    let (old, secret) = (old_token(), secret());
    let refresh = Credential::Refresh(old.clone());
    let never = Credential::Access(old.clone());
    let other = Secret::new(access());
    for (credential, hint) in [(&refresh, "refresh_token"), (&never, "access_token")] {
        tool.answer(200, &"");
        let ended = client.end_login(credential, Some(&other)).await;
        assert_eq!(ended, Ok(Ended::Login));
        let got = tool.one();
        assert_eq!((got.method.as_str(), got.uri.as_str()), ("POST", "/revoke"));
        let want = [
            ("token", old.expose()),
            ("token_type_hint", hint),
            ("client_id", "id:1 /x"),
            ("client_secret", &secret),
        ];
        assert_eq!(got.fields(), pairs(&want));
    }
    let ended = Ok(Ended::Login);
    let failed = |e| Err(EndError::Failed(e));
    let busy = AskError::Busy {
        retry_after_seconds: Some(7),
    };
    for (status, body, want) in [
        (200, "{}", ended),
        (200, "<html>", ended),
        (204, "", ended),
        (
            200,
            r#"{"error":"invalid_client"}"#,
            failed(AskError::NotAccepted),
        ),
        (400, r#"{"error":"invalid_token"}"#, ended),
        (400, r#"{"error":"invalid_grant"}"#, ended),
        (
            400,
            r#"{"error":"login_required"}"#,
            failed(AskError::NotAccepted),
        ),
        (
            400,
            r#"{"error":"unsupported_token_type"}"#,
            failed(AskError::NotAccepted),
        ),
        (400, r#"{"error":"server_error"}"#, failed(BUSY)),
        (401, "", failed(AskError::NotAccepted)),
        (302, "", failed(AskError::Unreadable)),
        (503, "", failed(busy)),
    ] {
        tool.answer(status, &body);
        let got = client.end_login(&refresh, None).await;
        assert_eq!(got, want, "{status} {body}");
        tool.one();
    }
    // Without the address nothing is sent.
    let client = tool.client("oauth", json!({"revoke_url": null}));
    let got = client.end_login(&refresh, None).await;
    assert_eq!(got, Err(EndError::NoAddress));
    assert!(tool.all().is_empty());
}

/// GitHub's own call ends one token. It gets an access token and never a refresh token.
#[tokio::test]
async fn a_login_at_github_is_ended_with_an_access_token() {
    let tool = Tool::start().await;
    let client = tool.client("github", json!({}));
    let old = old_token();
    let refresh = Credential::Refresh(old.clone());
    let token = Secret::new(access());
    let basic = basic_header("id:1 /x", &secret()).unwrap();
    let check = |got: &Got, token: &str| {
        assert_eq!(got.method, "DELETE");
        assert_eq!(got.uri, "/api/v3/applications/id:1%20%2Fx/token");
        assert_eq!(got.header("authorization"), basic.to_str().ok());
        assert_eq!(got.header("accept"), Some("application/vnd.github+json"));
        assert_eq!(got.header("content-type"), Some("application/json"));
        assert!(got.header("user-agent").is_some());
        let body: Value = serde_json::from_str(&got.body).unwrap();
        assert_eq!(body, json!({ "access_token": token }));
    };
    // With an access token, that one alone.
    tool.answer(204, &"");
    let got = client.end_login(&refresh, Some(&token)).await;
    assert_eq!(got, Ok(Ended::AccessToken));
    check(&tool.one(), &access());
    let never = Credential::Access(old.clone());
    let got = client.end_login(&never, Some(&token)).await;
    assert_eq!(got, Ok(Ended::Login));
    check(&tool.one(), old.expose());

    // With a refresh token only, one refresh, and then the token that it gave.
    tool.in_turn(&[(200, good().to_string()), (204, String::new())]);
    let got = client.end_login(&refresh, None).await;
    assert_eq!(got, Ok(Ended::AccessToken));
    let all = tool.all();
    assert_eq!(all.len(), 2, "{all:?}");
    assert_eq!(all[0].uri, "/login/oauth/access_token");
    assert_eq!(all[0].field("refresh_token").as_deref(), Some(old.expose()));
    check(&all[1], &access());

    // GitHub does not know the refresh token any more, which does not say that the login has
    // ended. Any other failure is one.
    tool.answer(200, &json!({"error": "bad_refresh_token"}));
    assert_eq!(client.end_login(&refresh, None).await, Ok(Ended::NotKnown));
    tool.one();
    tool.answer(200, &json!({"error": "incorrect_client_credentials"}));
    let got = client.end_login(&refresh, None).await;
    assert_eq!(got, Err(EndError::Failed(AskError::NotAccepted)));
    tool.one();
    for (status, body, want) in [
        (404, r#"{"message":"Not Found"}"#, AskError::NotAccepted),
        (
            422,
            r#"{"error":"bad_refresh_token"}"#,
            AskError::NotAccepted,
        ),
        (200, "{}", AskError::Unreadable),
    ] {
        tool.answer(status, &body);
        let got = client.end_login(&refresh, Some(&token)).await;
        assert_eq!(got, Err(EndError::Failed(want)), "{status}");
        tool.one();
    }
}

/// The refresh that comes first uses the stored token up, and the error of the call after it says
/// so.
#[tokio::test]
async fn an_end_that_fails_after_its_refresh_says_that_the_token_is_used_up() {
    let tool = Tool::start().await;
    let refresh = Credential::Refresh(old_token());
    let token = Secret::new(access());
    for kind in ["github", "slack"] {
        let client = tool.client(kind, json!({}));
        let new = with(good(), json!({"ok": true, "token_type": "user"}));
        let new = if kind == "slack" { new } else { good() };
        for (status, want) in [
            (404, AskError::NotAccepted),
            (
                503,
                AskError::Busy {
                    retry_after_seconds: Some(7),
                },
            ),
        ] {
            tool.in_turn(&[(200, new.to_string()), (status, "{}".to_owned())]);
            let got = client.end_login(&refresh, None).await;
            assert_eq!(got, Err(EndError::AfterRefresh(want)), "{kind}");
            assert_eq!(tool.all().len(), 2);
            // Without a refresh it is a plain failure.
            let got = client.end_login(&refresh, Some(&token)).await;
            assert_eq!(got, Err(EndError::Failed(want)), "{kind}");
            let never = Credential::Access(token.clone());
            let got = client.end_login(&never, None).await;
            assert_eq!(got, Err(EndError::Failed(want)), "{kind}");
            assert_eq!(tool.all().len(), 2);
        }
        // When the refresh itself fails, the call that ends a token is not made.
        tool.answer(500, &"");
        let got = client.end_login(&refresh, None).await.unwrap_err();
        assert!(
            matches!(got, EndError::Failed(AskError::Busy { .. })),
            "{got:?}"
        );
        assert_eq!(tool.all().len(), 1);
    }
}

/// The header with a token or with the client secret is marked, so that no layer of the HTTP
/// library shows it.
#[tokio::test]
async fn the_credential_in_a_header_is_marked_sensitive() {
    let tool = Tool::start().await;
    let token = Secret::new(access());
    let slack = tool.client("slack", json!({}));
    let github = tool.client("github", json!({}));
    let (at_slack, at_github) = (slack.end.as_ref(), github.end.as_ref());
    let requests = [
        slack::end_request(at_slack.unwrap(), &token).unwrap(),
        github::end_request(at_github.unwrap(), "id", &secret(), &token).unwrap(),
        tool.client("oauth", json!({}))
            .form_request(at_slack.unwrap(), Vec::new()),
    ];
    for request in requests {
        let request = request.build().unwrap();
        assert!(request.headers()["authorization"].is_sensitive());
    }
}

/// Slack's own call ends the access token that it is made with.
#[tokio::test]
async fn a_login_at_slack_is_ended_with_an_access_token() {
    let tool = Tool::start().await;
    let client = tool.client("slack", json!({}));
    let refresh = Credential::Refresh(old_token());
    let token = Secret::new(access());
    let bearer = format!("Bearer {}", access());
    let done = json!({"ok": true, "revoked": true}).to_string();
    let check = |got: &Got| {
        assert_eq!(
            (got.method.as_str(), got.uri.as_str()),
            ("POST", "/api/auth.revoke")
        );
        assert_eq!(got.header("authorization"), Some(bearer.as_str()));
        assert_eq!(got.body, "");
    };
    tool.answer(200, &done);
    let got = client.end_login(&refresh, Some(&token)).await;
    assert_eq!(got, Ok(Ended::AccessToken));
    check(&tool.one());

    let refreshed = with(slack_user(), json!({"ok": true})).to_string();
    tool.in_turn(&[(200, refreshed), (200, done)]);
    let got = client.end_login(&refresh, None).await;
    assert_eq!(got, Ok(Ended::AccessToken));
    let all = tool.all();
    assert_eq!(all.len(), 2, "{all:?}");
    check(&all[1]);

    let ended = Ok(Ended::AccessToken);
    let failed = |e| Err(EndError::Failed(e));
    // A stored refresh token that Slack refuses says nothing about an access token from before.
    tool.answer(200, &json!({"ok": false, "error": "invalid_refresh_token"}));
    assert_eq!(client.end_login(&refresh, None).await, Ok(Ended::NotKnown));
    for (body, want) in [
        (
            json!({"ok": true, "revoked": false}),
            failed(AskError::Unreadable),
        ),
        (json!({"ok": true}), failed(AskError::Unreadable)),
        (json!({"revoked": true}), failed(AskError::Unreadable)),
        (json!({"ok": false, "error": "token_revoked"}), ended),
        (json!({"ok": false, "error": "account_inactive"}), ended),
        // The access token is past its time, and the login may not be.
        (
            json!({"ok": false, "error": "token_expired"}),
            failed(AskError::NotAccepted),
        ),
        (
            json!({"ok": false, "error": "invalid_refresh_token"}),
            failed(AskError::NotAccepted),
        ),
        (json!({"ok": false, "error": "ratelimited"}), failed(BUSY)),
    ] {
        tool.answer(200, &body);
        let got = client.end_login(&refresh, Some(&token)).await;
        assert_eq!(got, want, "{body}");
    }
}

/// A refresh whose answer is lost says so, and the token went out once.
#[tokio::test]
async fn a_lost_answer_is_not_asked_for_again() {
    for (answer, want) in [
        (&b""[..], AskError::NoAnswer),
        (b"HTTP/1.1 200 OK\r\ncontent-le", AskError::NoAnswer),
        (
            b"HTTP/1.1 200 OK\r\ncontent-length: 500\r\n\r\n{\"access",
            AskError::NoAnswer,
        ),
        (
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\n{\"acc\r\n",
            AskError::NoAnswer,
        ),
        (b"no HTTP at all\r\n\r\n", AskError::Unreadable),
    ] {
        let (base, count) = raw(answer, true).await;
        let tool = Tool {
            base,
            got: Arc::default(),
            answers: Arc::default(),
        };
        let client = tool.client("oauth", json!({}));
        let got = client.refresh(&old_token()).await.unwrap_err();
        assert_eq!(got, want);
        assert!(got.may_have_been_used());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(*count.lock().unwrap(), 1);
    }
    // A refusal that is cut off gave nothing that could be lost.
    let cut = b"HTTP/1.1 400 Bad\r\ncontent-length: 500\r\n\r\n{\"error\":\"invalid_grant\"}";
    let tool = Tool {
        base: raw(cut, true).await.0,
        got: Arc::default(),
        answers: Arc::default(),
    };
    let client = tool.client("oauth", json!({}));
    let got = client.refresh(&old_token()).await;
    assert_eq!(got, Err(AskError::NotAccepted));
    // Nobody listens there.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let tool = Tool {
        base,
        got: Arc::default(),
        answers: Arc::default(),
    };
    let client = tool.client("oauth", json!({}));
    let got = client.refresh(&old_token()).await;
    assert_eq!(got, Err(AskError::NoConnection));
}

/// A tool that does not answer has 10 seconds.
#[tokio::test(start_paused = true)]
async fn a_tool_that_hangs_is_waited_for_ten_seconds() {
    let (base, count) = raw(b"HTTP/1.1 200 OK\r\n", false).await;
    let tool = Tool {
        base,
        got: Arc::default(),
        answers: Arc::default(),
    };
    let client = tool.client("oauth", json!({}));
    // A paused clock runs ahead whenever nothing is left to do but wait for a socket, so that it
    // stands still until the request is there.
    let (keep, wait) = std::sync::mpsc::channel::<()>();
    tokio::task::spawn_blocking(move || {
        let _ = wait.recv();
    });
    let before = tokio::time::Instant::now();
    let asked = tokio::spawn(async move { client.refresh(&old_token()).await });
    while *count.lock().unwrap() == 0 {
        tokio::task::yield_now().await;
    }
    drop(keep);
    assert_eq!(asked.await.unwrap(), Err(AskError::TimedOut));
    let waited = before.elapsed();
    let ten = Duration::from_secs(10);
    assert!(waited >= ten && waited < ten * 2, "{waited:?}");
    assert_eq!(*count.lock().unwrap(), 1);
}

/// The CAs of `ca_pem_path` count at both addresses, for the platform's client and for a tenant's.
#[tokio::test]
async fn the_ca_of_the_entry_is_accepted_at_both_addresses() {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
    let issuer = rcgen::Issuer::from_params(&ca, &ca_key);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("ca.pem");
    std::fs::write(&file, ca_pem).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let provider = attenuo_tls::provider(attenuo_tls::KeyExchange::RequirePostQuantum);
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                continue;
            };
            let mut request = String::new();
            while !request.contains("token=") {
                let mut chunk = [0; 4096];
                match tls.read(&mut chunk).await {
                    Ok(n) if n > 0 => request += &String::from_utf8_lossy(&chunk[..n]),
                    _ => break,
                }
            }
            let body = good().to_string();
            let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
            let _ = tls.write_all((head + &body).as_bytes()).await;
            let _ = tls.shutdown().await;
        }
    });
    let tool = Tool {
        base,
        got: Arc::default(),
        answers: Arc::default(),
    };
    let with_ca = || tool.client("oauth", json!({ "ca_pem_path": file }));
    let egress = Egress::new(EgressAllow::parse(&["127.0.0.0/8".to_owned()]).unwrap());
    let old = Credential::Refresh(old_token());
    for client in [with_ca(), with_egress(&egress, "acme", with_ca)] {
        client.refresh(&old_token()).await.unwrap();
        assert_eq!(client.end_login(&old, None).await, Ok(Ended::Login));
    }
    let without = tool.client("oauth", json!({}));
    let none = AskError::NoConnection;
    assert_eq!(without.refresh(&old_token()).await, Err(none));
    let ended = without.end_login(&old, None).await;
    assert_eq!(ended, Err(EndError::Failed(none)));
}

/// The two addresses of an entry share a client with the CA of the entry. A client of the platform
/// takes the environment's proxy or not by its address, so there an address on loopback and another
/// one have two.
#[test]
fn the_addresses_of_an_entry_share_a_client() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("ca.pem");
    let ca = rcgen::generate_simple_self_signed(["ca.test".to_owned()]).unwrap();
    std::fs::write(&file, ca.cert.pem()).unwrap();
    let egress = Egress::new(EgressAllow::parse(&["127.0.0.0/8".to_owned()]).unwrap());
    let (local, far) = ("http://127.0.0.1:9", "https://tool.test");
    let made = |token: &str, end: &str| {
        let tool = Tool {
            base: token.to_owned(),
            got: Arc::default(),
            answers: Arc::default(),
        };
        let more = json!({ "ca_pem_path": file, "revoke_url": format!("{end}/revoke") });
        let count = || crate::idp::jwks::CA_CLIENTS_MADE.with(std::cell::Cell::get);
        let before = count();
        let client = tool.client("oauth", more.clone());
        let platform = count() - before;
        assert_eq!(client.end.unwrap().url.as_str(), format!("{end}/revoke"));
        let tenants = with_egress(&egress, "acme", || tool.client("oauth", more));
        assert_eq!(tenants.end.unwrap().egress.unwrap().tenant(), "acme");
        (platform, count() - before - platform)
    };
    for (token, end, want) in [
        (local, local, (1, 1)),
        (far, far, (1, 1)),
        (local, far, (2, 1)),
        (far, local, (2, 1)),
    ] {
        assert_eq!(made(token, end), want, "{token} {end}");
    }
}

/// A tenant's client asks the tenant's egress rule for each address, right before the request.
#[tokio::test]
async fn a_tenants_client_keeps_to_its_egress_rule() {
    let (logs, _guard) = Logs::start();
    let tool = Tool::start().await;
    let egress = |allow: &[String]| Egress::new(EgressAllow::parse(allow).unwrap());
    let refresh = Credential::Refresh(old_token());
    let token = Secret::new(access());

    let open = egress(&["127.0.0.0/8".to_owned()]);
    let client = with_egress(&open, "acme", || tool.client("oauth", json!({})));
    assert_eq!(client.bound_to(), Some("acme"));
    client.refresh(&old_token()).await.unwrap();
    client.end_login(&refresh, None).await.unwrap();
    assert_eq!(tool.all().len(), 2);

    let closed = egress(&["tool.test".to_owned()]);
    for kind in ["oauth", "github", "slack"] {
        let client = with_egress(&closed, "acme", || tool.client(kind, json!({})));
        let none = AskError::NoConnection;
        logs.lines();
        assert_eq!(client.refresh(&old_token()).await, Err(none));
        assert!(logs.lines()[0].contains("tenant=\"acme\" provider=\"tool\""));
        assert_eq!(redeem(&client).await, Err(failed(none)));
        let ended = client.end_login(&refresh, Some(&token)).await;
        assert_eq!(ended, Err(EndError::Failed(none)));
    }
    assert!(tool.all().is_empty());
    assert_eq!(tool.client("oauth", json!({})).bound_to(), None);
}

/// Every secret of a request and of an answer, in none of the lines of any crate and in no
/// `Debug`, also when the tool repeats one of its request, whole or in part.
#[tokio::test]
async fn no_secret_reaches_the_log_or_a_debug_output() {
    let (logs, _guard) = Logs::start();
    let tool = Tool::start().await;
    let refresh = Credential::Refresh(old_token());
    let token = Secret::new(access());
    let of = |s: &Secret| s.expose().to_owned();
    let form_encoded: String = form_urlencoded::byte_serialize(secret().as_bytes()).collect();
    let basic = basic_header("id:1 /x", &secret()).unwrap();
    let basic = basic
        .to_str()
        .unwrap()
        .trim_start_matches("Basic ")
        .to_owned();
    // Those of attenuo's client are in every request.
    let own = [secret(), form_encoded, basic];
    let mut debug = String::new();
    for kind in ["oauth", "github", "slack"] {
        for more in [json!({}), json!({"pkce": false})] {
            let client = tool.client(kind, more);
            debug += &format!("{client:?}");
            let url = client.authorization_url(REDIRECT, &of(&verifier()), &verifier());
            debug += &format!("{url:?}");
            let sign_in = slack_sign_in();
            let good = if kind == "slack" { &sign_in } else { &good() };
            for changed in [json!({}), json!({"expires_in": "x", "ok": 0})] {
                tool.answer(200, &with(good.clone(), changed));
                debug += &format!("{:?}", redeem(&client).await);
                debug += &format!("{:?}", client.refresh(&old_token()).await);
                debug += &format!("{:?}", client.end_login(&refresh, Some(&token)).await);
            }
        }
        let ended = if kind == "oauth" {
            old_token()
        } else {
            token.clone()
        };
        for (purpose, sent) in [
            (Purpose::Redeem, vec![of(&code()), of(&verifier())]),
            (Purpose::Refresh, vec![of(&old_token())]),
            (Purpose::End, vec![of(&ended)]),
        ] {
            let parts: Vec<String> = [&sent[..], &own[..1]]
                .concat()
                .iter()
                .map(|s| s[4..s.len() - 4].to_owned())
                .collect();
            for said in [&sent[..], &own, &parts].concat() {
                let text = format!("bad {said}");
                let answer = json!({"ok": false, "error": text, "error_description": text});
                tool.answer(400, &answer);
                let client = tool.client(kind, json!({}));
                debug += &logs.text();
                logs.lines();
                match purpose {
                    Purpose::Redeem => drop(redeem(&client).await.unwrap_err()),
                    Purpose::Refresh => {
                        client.refresh(&old_token()).await.unwrap_err();
                    }
                    Purpose::End => {
                        client.end_login(&refresh, Some(&token)).await.unwrap_err();
                    }
                }
                let text = logs.text();
                let left_out = "(left out: it repeats a secret of the request)";
                assert_eq!(
                    text.matches(left_out).count(),
                    2,
                    "{kind} {purpose:?}: {text}"
                );
                debug += &text;
            }
        }
        debug += &logs.text();
    }
    for secret in [
        of(&code()),
        of(&verifier()),
        of(&old_token()),
        access(),
        renewed(),
        "bot-".repeat(8),
        "bot~".repeat(8),
    ]
    .iter()
    .chain(&own)
    {
        for part in [secret.as_str(), &secret[4..secret.len() - 4]] {
            assert!(!debug.contains(part), "{part}");
        }
    }
}

/// What a refusal says is in the log: a registered code as it is, other text cut and escaped, and
/// at most one line a minute for a request and a kind of failure.
#[tokio::test(start_paused = true)]
async fn a_refusal_is_logged_with_its_code_and_once_a_minute() {
    let (logs, _guard) = Logs::start();
    let tool = Tool::start().await;
    let client = tool.client("oauth", json!({}));
    let answer = json!({"error": "invalid_grant", "error_description": "a\n\"b\"\u{202e}"});
    tool.answer(400, &answer);
    for _ in 0..3 {
        client.refresh(&old_token()).await.unwrap_err();
    }
    let lines = logs.lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    for part in [
        "WARN",
        "provider=\"tool\" request=\"refresh\" status=400 error=invalid_grant",
        r#"description="a\u{a}\"b\"\u{202e}""#,
        "left_out=0",
        "a tool refused the login of a user",
    ] {
        assert!(lines[0].contains(part), "{part}: {lines:?}");
    }
    // Another request, and another kind of failure, have a line of their own.
    redeem(&client).await.unwrap_err();
    assert_eq!(logs.lines().len(), 1);
    tool.answer(401, &json!({"error": "un known"}));
    client.refresh(&old_token()).await.unwrap_err();
    let lines = logs.lines();
    assert!(lines[0].contains("ERROR"), "{lines:?}");
    assert!(
        lines[0].contains("error=\"un known\" description=(none)"),
        "{lines:?}"
    );
    tokio::time::advance(LOG_EVERY).await;
    tool.answer(400, &answer);
    client.refresh(&old_token()).await.unwrap_err();
    assert!(logs.lines()[0].contains("left_out=2"));
}

/// RFC 9207 section 2.4, byte for byte.
#[tokio::test]
async fn the_iss_of_an_answer_is_the_issuer_of_the_entry() {
    let (logs, _guard) = Logs::start();
    let tool = Tool::start().await;
    let issuer = "https://tool.test/a";
    let set = json!({ "issuer": issuer });
    let required = json!({"issuer": issuer, "iss_required": true});
    let another = Err(IssRefused::Another);
    for (more, iss, want) in [
        (&set, Some(issuer), Ok(())),
        (&set, None, Ok(())),
        (&set, Some("https://tool.test/a/"), another),
        (&set, Some("https://TOOL.test/a"), another),
        (&set, Some("https://tool.test"), another),
        (&set, Some(""), another),
        (&required, Some(issuer), Ok(())),
        (&required, None, Err(IssRefused::Missing)),
        (&required, Some("https://other.test"), another),
        (&json!({}), None, Ok(())),
        (&json!({}), Some(issuer), Err(IssRefused::NoIssuer)),
    ] {
        let client = tool.client("oauth", more.clone());
        assert_eq!(client.check_iss(iss), want, "{more} {iss:?}");
        let lines = logs.lines();
        assert_eq!(lines.len(), usize::from(want.is_err()), "{lines:?}");
        if want.is_err() {
            assert!(lines[0].contains("setting=\"iss"), "{lines:?}");
            assert!(!lines[0].contains("https://"), "{lines:?}");
        }
    }
    assert!(tool.all().is_empty());
}

/// What an entry does without a value for `issuer` or `pkce` is up to its kind.
#[tokio::test]
async fn a_kind_decides_what_the_entry_leaves_open() {
    let tool = Tool::start().await;
    let known = "https://github.com/login/oauth";
    for (base, iss, want) in [
        (json!(null), Some(known), Ok(())),
        (json!(null), None, Ok(())),
        (
            json!(null),
            Some("https://github.com"),
            Err(IssRefused::Another),
        ),
        (
            json!("https://acme.ghe.com"),
            Some(known),
            Err(IssRefused::NoIssuer),
        ),
        (json!("https://acme.ghe.com"), None, Ok(())),
    ] {
        let client = tool.client("github", json!({ "base_url": base }));
        assert_eq!(client.check_iss(iss), want, "{base} {iss:?}");
    }
    for (kind, sends) in [("oauth", true), ("github", true), ("slack", false)] {
        let client = tool.client(kind, json!({"pkce": null}));
        let url = client.authorization_url(REDIRECT, "s", &verifier());
        assert_eq!(url.expose().contains("code_challenge="), sends, "{kind}");
    }
    // A Slack app that is no public client authenticates with its secret.
    tool.answer(200, &slack_sign_in());
    let client = tool.client("slack", json!({"pkce": null}));
    redeem(&client).await.unwrap();
    let got = tool.one();
    assert!(got.header("authorization").is_some());
    assert_eq!(got.field("code_verifier"), None);
}
