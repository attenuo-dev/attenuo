//! The fake identity provider of the console browser test (`scripts/console-smoke.sh`,
//! `tests/console/signin.test.cjs`). **For tests only**: it signs in one fixed user for anyone
//! who asks, with no login at all.
//!
//! ```sh
//! cargo run -p attenuo-server --example console_sso -- \
//!     --config console-sso.toml --idp-port 18555
//! ```
//!
//! The console itself is a real `attenuo-server` started from the same config file: this
//! program reads the file's `[admin_ui.oidc]` only to play the provider it names (the issuer,
//! the client and its secret, the redirect URI). It serves one listener, the provider, on
//! `127.0.0.1:<--idp-port>`, which must be the port of the section's `issuer`. It plays a
//! provider the way a browser meets one: discovery, `GET /authorize` (no login page: it
//! redirects straight back to `redirect_uri` with a fresh code, `state` and `iss`),
//! `POST /token` (checks the client secret from `client_secret_file`, the code's single use,
//! the redirect URI and PKCE `S256`, and answers an EdDSA ID token with the `nonce`),
//! `GET /jwks` (an Ed25519 key made at start), and `GET /logout` (its `end_session_endpoint`:
//! redirects to a `post_logout_redirect_uri` on the console's origin).
//!
//! The ID token's `sub` is `--subject`, its `name` is `--name` and its `groups` claim holds
//! each `--group`. Its `auth_time` is now for an authorization request with `prompt=login` (a
//! step-up), and otherwise now less the sign-in age, 0 at start: `POST /control/auth-age`
//! with the body `{"seconds": N}` sets it, so a test makes an old sign-in without waiting.
//! `POST /control/groups` with the body `{"groups": [..]}` sets the `groups` of the next sign-ins,
//! so a test signs in as a user of other groups. It prints `listening` once its listener is
//! bound.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use clap::Parser;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use attenuo_server::Config;

const KID: &str = "console-sso-test-key";

#[derive(Parser)]
struct Args {
    /// The server config, with `[admin_ui]` and `[admin_ui.oidc]`.
    #[arg(long)]
    config: PathBuf,
    /// The fake provider's port on 127.0.0.1 (the issuer's port).
    #[arg(long)]
    idp_port: u16,
    /// The ID token's `sub`.
    #[arg(long, default_value = "ada-0001")]
    subject: String,
    /// The ID token's `name`, the display name the console shows.
    #[arg(long, default_value = "Ada")]
    name: String,
    /// A value of the ID token's `groups` claim; repeat for more.
    #[arg(long = "group")]
    groups: Vec<String>,
}

/// One code the provider handed out: what the token endpoint checks.
struct Grant {
    nonce: String,
    challenge: String,
    redirect_uri: String,
    used: bool,
    /// The request had `prompt=login`: the user signed in just now.
    fresh: bool,
}

struct Idp {
    issuer: String,
    client_id: String,
    secret: String,
    redirect_uri: String,
    console_origin: String,
    subject: String,
    name: String,
    groups: Mutex<Vec<String>>,
    key: EncodingKey,
    x: String,
    grants: Mutex<HashMap<String, Grant>>,
    /// Seconds before now of `auth_time` for a request without `prompt=login`.
    auth_age: AtomicI64,
}

type Shared = Arc<Idp>;

fn random() -> String {
    let mut b = [0u8; 32];
    SystemRandom::new().fill(&mut b).expect("random bytes");
    URL_SAFE_NO_PAD.encode(b)
}

fn refuse(error: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response()
}

async fn discovery(State(s): State<Shared>) -> Json<Value> {
    let i = &s.issuer;
    Json(json!({
        "issuer": i,
        "authorization_endpoint": format!("{i}/authorize"),
        "token_endpoint": format!("{i}/token"),
        "jwks_uri": format!("{i}/jwks"),
        "end_session_endpoint": format!("{i}/logout"),
    }))
}

async fn jwks(State(s): State<Shared>) -> Json<Value> {
    Json(
        json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
                          "kid": KID, "x": s.x}]}),
    )
}

/// The authorization request: no login page, the one user is signed in at once.
async fn authorize(State(s): State<Shared>, Query(q): Query<HashMap<String, String>>) -> Response {
    let get = |k: &str| q.get(k).cloned().unwrap_or_default();
    if get("response_type") != "code"
        || get("client_id") != s.client_id
        || get("redirect_uri") != s.redirect_uri
        || get("code_challenge_method") != "S256"
        || get("state").is_empty()
        || get("nonce").is_empty()
    {
        return refuse("invalid_request");
    }
    let code = random();
    s.grants.lock().unwrap().insert(
        code.clone(),
        Grant {
            nonce: get("nonce"),
            challenge: get("code_challenge"),
            redirect_uri: get("redirect_uri"),
            used: false,
            fresh: get("prompt") == "login",
        },
    );
    // `redirect_uri` has no query of its own: the config check refuses one.
    let back = format!(
        "{}?code={}&state={}&iss={}",
        s.redirect_uri,
        enc(&code),
        enc(&get("state")),
        enc(&s.issuer)
    );
    Redirect::to(&back).into_response()
}

fn enc(s: &str) -> String {
    form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

async fn token(State(s): State<Shared>, headers: HeaderMap, body: String) -> Response {
    let want = format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", enc(&s.client_id), enc(&s.secret)))
    );
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        != Some(want.as_str())
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid_client"})),
        )
            .into_response();
    }
    let form: HashMap<String, String> = form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect();
    if form.get("grant_type").map(String::as_str) != Some("authorization_code") {
        return refuse("unsupported_grant_type");
    }
    let code = form.get("code").cloned().unwrap_or_default();
    let (nonce, fresh) = {
        let mut grants = s.grants.lock().unwrap();
        let Some(g) = grants.get_mut(&code) else {
            return refuse("invalid_grant");
        };
        if g.used {
            return refuse("invalid_grant");
        }
        g.used = true;
        let verifier = form.get("code_verifier").cloned().unwrap_or_default();
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        if challenge != g.challenge || form.get("redirect_uri") != Some(&g.redirect_uri) {
            return refuse("invalid_grant");
        }
        (g.nonce.clone(), g.fresh)
    };
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let auth_time = if fresh {
        now
    } else {
        now - s.auth_age.load(Ordering::SeqCst)
    };
    let claims = json!({
        "iss": s.issuer, "aud": s.client_id, "sub": s.subject,
        "iat": now, "exp": now + 300, "auth_time": auth_time,
        "nonce": nonce, "name": s.name, "groups": s.groups.lock().expect("groups lock").clone(),
    });
    let mut h = Header::new(Algorithm::EdDSA);
    h.kid = Some(KID.into());
    let Ok(id_token) = jsonwebtoken::encode(&h, &claims, &s.key) else {
        return refuse("server_error");
    };
    // The access token is never used by the console; a fresh random value stands in for one.
    Json(json!({"access_token": random(), "token_type": "Bearer", "id_token": id_token}))
        .into_response()
}

/// `POST /control/auth-age`, body `{"seconds": N}` (0 to one day): how old the sign-in of the
/// next requests without `prompt=login` is. A test control, as the rest of this provider.
async fn auth_age(State(s): State<Shared>, Json(body): Json<Value>) -> Response {
    match body.get("seconds").and_then(Value::as_i64) {
        Some(n) if (0..=86_400).contains(&n) => {
            s.auth_age.store(n, Ordering::SeqCst);
            Json(json!({ "seconds": n })).into_response()
        }
        _ => refuse("invalid_request"),
    }
}

/// `POST /control/groups`, body `{"groups": ["..", ..]}` (at most 16 short strings): the
/// `groups` claim of the next sign-ins. A test control, as the rest of this provider.
async fn groups(State(s): State<Shared>, Json(body): Json<Value>) -> Response {
    let list: Option<Vec<String>> = body.get("groups").and_then(Value::as_array).and_then(|a| {
        a.iter()
            .map(|v| {
                v.as_str()
                    .filter(|g| !g.is_empty() && g.len() <= 64)
                    .map(str::to_owned)
            })
            .collect()
    });
    match list {
        Some(list) if list.len() <= 16 => {
            *s.groups.lock().expect("groups lock") = list.clone();
            Json(json!({ "groups": list })).into_response()
        }
        _ => refuse("invalid_request"),
    }
}

/// The provider's sign-out page: back to the console, and only to the console.
async fn logout(State(s): State<Shared>, Query(q): Query<HashMap<String, String>>) -> Response {
    let back = q
        .get("post_logout_redirect_uri")
        .cloned()
        .unwrap_or_default();
    let on_console = back
        .strip_prefix(&s.console_origin)
        .is_some_and(|rest| rest.starts_with('/'));
    if q.get("client_id") != Some(&s.client_id) || !on_console {
        return refuse("invalid_request");
    }
    Redirect::to(&back).into_response()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let config = Config::load(&args.config)?;
    let section = config
        .admin_ui
        .oidc
        .clone()
        .ok_or_else(|| anyhow::anyhow!("the config has no [admin_ui.oidc]"))?;
    let issuer = format!("http://127.0.0.1:{}", args.idp_port);
    if section.issuer != issuer {
        anyhow::bail!("[admin_ui.oidc] issuer must be {issuer}");
    }
    let secret_file = section
        .client_secret_file
        .clone()
        .ok_or_else(|| anyhow::anyhow!("[admin_ui.oidc] has no client_secret_file"))?;
    let secret = std::fs::read_to_string(&secret_file)?;
    let secret = secret.strip_suffix('\n').unwrap_or(&secret).to_owned();
    let console_origin = section
        .redirect_uri
        .strip_suffix("/admin/ui/callback")
        .ok_or_else(|| anyhow::anyhow!("redirect_uri must end in /admin/ui/callback"))?
        .to_owned();

    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| anyhow::anyhow!("cannot make a key"))?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| anyhow::anyhow!("cannot read the key"))?;
    let idp = Arc::new(Idp {
        issuer,
        client_id: section.client_id.clone(),
        secret,
        redirect_uri: section.redirect_uri.clone(),
        console_origin,
        subject: args.subject,
        name: args.name,
        groups: Mutex::new(args.groups),
        key: EncodingKey::from_ed_der(pkcs8.as_ref()),
        x: URL_SAFE_NO_PAD.encode(pair.public_key().as_ref()),
        grants: Mutex::default(),
        auth_age: AtomicI64::new(0),
    });
    let idp_app = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/authorize", get(authorize))
        .route("/token", post(token))
        .route("/jwks", get(jwks))
        .route("/logout", get(logout))
        .route("/control/auth-age", post(auth_age))
        .route("/control/groups", post(groups))
        .with_state(idp);
    let idp_listener = tokio::net::TcpListener::bind(("127.0.0.1", args.idp_port)).await?;

    println!("listening");
    axum::serve(idp_listener, idp_app).await?;
    Ok(())
}
