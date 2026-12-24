//! The identity provider of the console's operators, on loopback, for tests that use the server
//! from outside.

use std::sync::{Arc, Mutex};

use attenuo_proxy::testing::{spawn_router_on, Spawned};
use attenuo_server::console_oidc::{LOGIN_COOKIE, SESSION_COOKIE};
use reqwest::StatusCode;
use serde_json::{json, Value};

use super::second_issuer::SecondIssuer;

/// The `client_id` of the console at this provider.
pub const CLIENT_ID: &str = "console";

/// A provider for one operator, `carol` of the group `ops`: discovery, its JWKS and a token
/// endpoint, whose ID token has the nonce the test read from the sign-in it started.
pub struct Provider {
    pub served: Spawned,
    pub nonce: Arc<Mutex<String>>,
    /// The groups that its ID tokens name.
    pub groups: Arc<Mutex<Vec<String>>>,
}

/// The `sub` of the operator.
pub const CAROL: &str = "carol-0001";

impl Provider {
    pub async fn start() -> Self {
        use axum::routing::{get, post};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let key = Arc::new(SecondIssuer::new());
        let nonce = Arc::new(Mutex::new(String::new()));
        let groups = Arc::new(Mutex::new(vec!["ops".to_owned()]));
        let discovery = json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/jwks"),
        });
        let jwks = json!({ "keys": [key.jwk()] });
        let token = {
            let (nonce, groups) = (nonce.clone(), groups.clone());
            move || {
                let now = time::OffsetDateTime::now_utc().unix_timestamp();
                let id_token = key.sign(
                    None,
                    &json!({
                        "iss": issuer, "aud": CLIENT_ID, "sub": CAROL,
                        "iat": now, "exp": now + 300, "auth_time": now,
                        "nonce": *nonce.lock().unwrap(), "groups": *groups.lock().unwrap(),
                    }),
                );
                let answer = json!({
                    "access_token": "opaque", "token_type": "Bearer", "id_token": id_token,
                });
                async move { axum::Json(answer) }
            }
        };
        let app = axum::Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || async move { axum::Json(discovery) }),
            )
            .route("/jwks", get(move || async move { axum::Json(jwks) }))
            .route("/token", post(token));
        Self {
            served: spawn_router_on(listener, app).await.unwrap(),
            nonce,
            groups,
        }
    }

    /// Sign the operator in at the console at `console`, and give the cookie of the session, or
    /// the refusal.
    pub async fn sign_in(&self, console: &str) -> Result<String, (StatusCode, Value)> {
        let browser = browser();
        let started = browser
            .get(format!("{console}/admin/ui/login"))
            .send()
            .await
            .unwrap();
        assert_eq!(started.status(), StatusCode::SEE_OTHER);
        let location = reqwest::Url::parse(started.headers()["location"].to_str().unwrap());
        let location = location.unwrap();
        let of = |name: &str| {
            let found = location.query_pairs().find(|(k, _)| k == name);
            found.unwrap().1.into_owned()
        };
        *self.nonce.lock().unwrap() = of("nonce");
        let login = cookie_set(&started, LOGIN_COOKIE);
        let back = browser
            .get(format!("{console}/admin/ui/callback"))
            .query(&[("code", "granted"), ("state", &of("state"))])
            .header("cookie", format!("{LOGIN_COOKIE}={login}"))
            .send()
            .await
            .unwrap();
        if back.status() == StatusCode::SEE_OTHER {
            let session = cookie_set(&back, SESSION_COOKIE);
            Ok(format!("{SESSION_COOKIE}={session}"))
        } else {
            Err((back.status(), back.json().await.unwrap()))
        }
    }
}

/// A client that follows no redirect.
pub fn browser() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// `GET /admin/whoami` at the console with the cookie `session`: the status and the role.
pub async fn whoami(console: &str, session: &str) -> (StatusCode, Value) {
    let r = browser()
        .get(format!("{console}/admin/whoami"))
        .header("cookie", session)
        .send()
        .await
        .unwrap();
    let status = r.status();
    let who: Value = r.json().await.unwrap_or(Value::Null);
    (status, who["role"].clone())
}

/// The value a `Set-Cookie` of `answer` gives the cookie `name`.
pub fn cookie_set(answer: &reqwest::Response, name: &str) -> String {
    answer
        .headers()
        .get_all("set-cookie")
        .iter()
        .find_map(|c| {
            let (k, rest) = c.to_str().unwrap().split_once('=')?;
            (k == name).then(|| rest.split(';').next().unwrap().to_owned())
        })
        .unwrap_or_else(|| panic!("no cookie {name}"))
}

/// A SCIM client with the token `token`, for the listener at `at`.
pub struct Scim {
    pub at: String,
    pub token: String,
}

impl Scim {
    /// The status and the body of the answer to `method path` with `body`.
    pub async fn call(&self, method: &str, path: &str, body: &Value) -> (u16, Value) {
        let mut req = reqwest::Client::new()
            .request(
                method.parse().unwrap(),
                format!("{}/scim/v2{path}", self.at),
            )
            .bearer_auth(&self.token);
        if !body.is_null() {
            req = req
                .header("content-type", "application/scim+json")
                .body(body.to_string());
        }
        let r = req.send().await.unwrap();
        let status = r.status().as_u16();
        (status, r.json().await.unwrap_or(Value::Null))
    }

    /// The account of `external_id`, made now; its id.
    pub async fn person(&self, external_id: &str) -> String {
        let body = json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": external_id,
            "userName": format!("{external_id}@example.com"),
        });
        let (status, made) = self.call("POST", "/Users", &body).await;
        assert_eq!(status, 201, "{made}");
        made["id"].as_str().unwrap().to_owned()
    }

    /// A group with one member, made now; its id.
    pub async fn group(&self, name: &str, member: &str) -> String {
        let body = json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "displayName": name,
            "members": [{"value": member}],
        });
        let (status, made) = self.call("POST", "/Groups", &body).await;
        assert_eq!(status, 201, "{made}");
        assert_eq!(made["members"][0]["value"], member, "{made}");
        made["id"].as_str().unwrap().to_owned()
    }

    /// Take `member` out of the group `group`; the status.
    pub async fn take_out(&self, group: &str, member: &str) -> u16 {
        let body = json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "remove", "path": format!("members[value eq \"{member}\"]")}],
        });
        self.call("PATCH", &format!("/Groups/{group}"), &body)
            .await
            .0
    }
}
