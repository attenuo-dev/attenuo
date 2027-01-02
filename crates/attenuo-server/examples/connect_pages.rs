//! A server with the connect pages on (`[connect]`, ADR-0046 section 8), the identity provider of its
//! users and a tool they can connect, for the browser test of the pages (`scripts/console-smoke.sh`,
//! `tests/console/connect.test.cjs`). **For tests only**: `attenuo-server` refuses `[connect]` at
//! start, and this program accepts it through a function of the crate's `testing` feature, which
//! is never part of a release build or the image. The provider signs in whoever asks, with no
//! login at all.
//!
//! ```sh
//! cargo run -p attenuo-server --features testing --example connect_pages -- \
//!     --config connect.toml --name Ada
//! ```
//!
//! The config has one `[[connect.sign_in]]` entry, whose provider is on a port of `127.0.0.1` that
//! this program listens on. Its user has the `sub` `ada-0001`, and after a request with
//! `prompt=login` it is `grace-0002`. The users' connections are sealed under keys that are made at
//! the start and are in memory only. The tool is at `/tool` on the provider's port. It asks the user
//! to agree and then gives a login to whoever did. `/tool/ended` says how many of its logins were
//! ended (`revoke_url` is `/tool/revoke`). `/link?user=<sub>` there goes on to the link that an agent
//! of that user gets. It prints `listening` once both listeners are bound.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use attenuo_server::{AppState, Config};
use aws_lc_rs::digest::{digest, SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use clap::Parser;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{json, Value};

const KID: &str = "connect-pages-test-key";

#[derive(Parser)]
struct Args {
    /// The server config, with `[connect]`.
    #[arg(long)]
    config: PathBuf,
    /// The name of the users, as the pages show it.
    #[arg(long, default_value = "Ada")]
    name: String,
}

type Asked = HashMap<String, String>;

struct Idp {
    issuer: String,
    name: String,
    key: EncodingKey,
    x: String,
    /// The request for each code that is not used yet.
    codes: Mutex<HashMap<String, Asked>>,
    /// The refresh tokens of the tool, and whether each was ended.
    logins: Mutex<HashMap<String, bool>>,
    /// The server, once it is there.
    server: OnceLock<Arc<AppState>>,
}

async fn discovery(State(idp): State<Arc<Idp>>) -> Json<Value> {
    let at = &idp.issuer;
    Json(json!({
        "issuer": at, "authorization_endpoint": format!("{at}/authorize"),
        "token_endpoint": format!("{at}/token"), "jwks_uri": format!("{at}/jwks"),
        "authorization_response_iss_parameter_supported": true,
    }))
}

async fn jwks(State(idp): State<Arc<Idp>>) -> Json<Value> {
    Json(
        json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
        "kid": KID, "x": idp.x}]}),
    )
}

fn random() -> Option<String> {
    let mut bytes = [0; 32];
    SystemRandom::new().fill(&mut bytes).ok()?;
    Some(URL_SAFE_NO_PAD.encode(bytes))
}

/// Where the browser goes with the answer of `issuer` to the request `asked`: back, with a code.
fn back(idp: &Idp, issuer: &str, asked: Asked) -> Option<String> {
    let code = random()?;
    let answer = form_urlencoded::Serializer::new(String::new())
        .append_pair("code", &code)
        .append_pair("state", asked.get("state")?)
        .append_pair("iss", issuer)
        .finish();
    let back = format!("{}?{answer}", asked.get("redirect_uri")?);
    idp.codes.lock().expect("codes").insert(code, asked);
    Some(back)
}

/// No login page: straight back.
async fn authorize(State(idp): State<Arc<Idp>>, Query(asked): Query<Asked>) -> Response {
    match back(&idp, &idp.issuer, asked) {
        Some(back) => Redirect::to(&back).into_response(),
        None => StatusCode::BAD_REQUEST.into_response(),
    }
}

/// The request that the code in `form` stands for, when the verifier fits.
fn redeemed(idp: &Idp, form: &Asked) -> Option<Asked> {
    let sent = |name: &str| form.get(name).map(String::as_str).unwrap_or_default();
    let asked = idp.codes.lock().expect("codes").remove(sent("code"))?;
    let verifier = digest(&SHA256, sent("code_verifier").as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(verifier);
    (asked.get("code_challenge") == Some(&challenge)).then_some(asked)
}

fn invalid_grant() -> Response {
    let error = json!({"error": "invalid_grant"});
    (StatusCode::BAD_REQUEST, Json(error)).into_response()
}

/// The page of the tool, with a link for the user who agrees.
async fn tool_authorize(State(idp): State<Arc<Idp>>, Query(asked): Query<Asked>) -> Response {
    let Some(back) = back(&idp, &format!("{}/tool", idp.issuer), asked) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let back = back.replace('&', "&amp;");
    let page = format!(
        "<!doctype html><html lang=\"en\"><title>The tool</title><link rel=\"icon\" \
         href=\"data:,\"><p><a href=\"{back}\">Allow</a></p></html>"
    );
    Html(page).into_response()
}

async fn tool_token(State(idp): State<Arc<Idp>>, Form(form): Form<Asked>) -> Response {
    if redeemed(&idp, &form).is_none() {
        return invalid_grant();
    }
    let (Some(access), Some(refresh)) = (random(), random()) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut logins = idp.logins.lock().expect("logins");
    logins.insert(refresh.clone(), false);
    Json(json!({
        "access_token": access, "refresh_token": refresh, "token_type": "Bearer",
        "expires_in": 3600,
    }))
    .into_response()
}

/// The tool ends a login (RFC 7009).
async fn tool_revoke(State(idp): State<Arc<Idp>>, Form(form): Form<Asked>) -> StatusCode {
    let mut logins = idp.logins.lock().expect("logins");
    if let Some(ended) = form.get("token").and_then(|token| logins.get_mut(token)) {
        *ended = true;
    }
    StatusCode::OK
}

async fn tool_ended(State(idp): State<Arc<Idp>>) -> Json<Value> {
    let logins = idp.logins.lock().expect("logins");
    Json(json!(logins.values().filter(|ended| **ended).count()))
}

/// On to the link that an agent of the user gets.
async fn link(State(idp): State<Arc<Idp>>, Query(asked): Query<Asked>) -> Response {
    let link = idp.server.get().zip(asked.get("user"));
    let link =
        link.and_then(|(server, user)| server.connect_link_for_tests("tracker", &idp.issuer, user));
    match link {
        Some(link) => Redirect::to(&link).into_response(),
        None => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn token(State(idp): State<Arc<Idp>>, Form(form): Form<Asked>) -> Response {
    let Some(asked) = redeemed(&idp, &form) else {
        return invalid_grant();
    };
    let again = asked.get("prompt").is_some_and(|p| p == "login");
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let claims = json!({
        "iss": idp.issuer, "aud": asked.get("client_id"), "nonce": asked.get("nonce"),
        "sub": if again { "grace-0002" } else { "ada-0001" }, "name": idp.name,
        "iat": now, "exp": now + 300,
    });
    let mut head = Header::new(Algorithm::EdDSA);
    head.kid = Some(KID.into());
    match jsonwebtoken::encode(&head, &claims, &idp.key) {
        Ok(id_token) => Json(json!({
            "access_token": "unused", "token_type": "Bearer", "id_token": id_token,
        }))
        .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    let args = Args::parse();
    let config = Config::load(&args.config)?.accepting_user_connections_for_tests();
    let sign_in = config.connect.as_ref().and_then(|c| c.sign_in.first());
    let sign_in = sign_in.ok_or_else(|| anyhow::anyhow!("the config has no sign-in"))?;
    let issuer = sign_in.idp.clone();
    let port = issuer.strip_prefix("http://127.0.0.1:");
    let port: u16 = port
        .ok_or_else(|| anyhow::anyhow!("the provider must be on http://127.0.0.1"))?
        .parse()?;
    let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| anyhow::anyhow!("cannot make a key"))?;
    let pair = Ed25519KeyPair::from_pkcs8(key.as_ref())
        .map_err(|_| anyhow::anyhow!("cannot read the key"))?;
    let idp = Arc::new(Idp {
        issuer,
        name: args.name,
        key: EncodingKey::from_ed_der(key.as_ref()),
        x: URL_SAFE_NO_PAD.encode(pair.public_key().as_ref()),
        codes: Mutex::default(),
        logins: Mutex::default(),
        server: OnceLock::new(),
    });
    let provider = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/authorize", get(authorize))
        .route("/token", post(token))
        .route("/jwks", get(jwks))
        .route("/tool/authorize", get(tool_authorize))
        .route("/tool/token", post(tool_token))
        .route("/tool/revoke", post(tool_revoke))
        .route("/tool/ended", get(tool_ended))
        .route("/link", get(link))
        .with_state(idp.clone());
    let at_provider = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    tokio::spawn(async move { axum::serve(at_provider, provider).await });

    attenuo_server::AppState::seal_the_next_store_for_tests();
    let (app, state) = attenuo_server::build(&config)?;
    let _ = idp.server.set(state.clone());
    let listener = tokio::net::TcpListener::bind(config.server.listen).await?;
    println!("listening");
    attenuo_server::run(
        &config,
        state,
        app,
        listener,
        attenuo_server::shutdown_signal(),
    )
    .await
}
