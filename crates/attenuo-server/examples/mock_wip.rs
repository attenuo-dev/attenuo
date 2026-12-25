//! A mock Workload Identity Provider (WIP) for the Workload Authorization Grant demo
//! (`examples/wag-demo`). **A mock, for demonstration only**: it signs a grant for any
//! workload name anyone asks for, with no check at all.
//!
//! ```sh
//! cargo run -p attenuo-server --example mock_wip -- --port 0 --audience http://127.0.0.1:18092
//! ```
//!
//! It binds `127.0.0.1` only, makes a fresh P-256 key at start, prints
//! `listening on http://127.0.0.1:<port>` once bound (that URL is the issuer), and serves:
//!
//! | Route | Answer |
//! |---|---|
//! | `GET /jwks` | the public key, `kid` `wip-key-1`, ES256 |
//! | `GET /demo/wag?sub=<id>&lifetime=<s>&roles=<a,b>` | a fresh grant, as `text/plain` |
//!
//! Each grant is a JWT with header `typ` `oauth-wag+jwt` (draft-carleton-workload-authz-grant-02),
//! `iss` this mock's URL, `aud` `--audience` (the authorization server's issuer), `sub` the
//! `sub` parameter (default `agent-1`), `iat` now, `exp` `lifetime` seconds later (default 120),
//! a fresh `jti`, and `roles`: the comma-separated `roles` parameter, `databases-team` when it is
//! absent, none when it is empty.
//!
//! It lives here as an example, not a binary, so it is never part of a release build or the
//! container image.

use std::collections::HashMap;
use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use axum::extract::Query;
use axum::http::header;
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{json, Value};

const KID: &str = "wip-key-1";
/// The header `typ` of a grant (draft-carleton-workload-authz-grant-02 §5.1).
const WAG_TYP: &str = "oauth-wag+jwt";
/// The default lifetime of a grant, in seconds.
const DEFAULT_LIFETIME: i64 = 120;

struct Wip {
    issuer: String,
    audience: String,
    jwk: Value,
    key: EncodingKey,
}

impl Wip {
    fn grant(&self, q: &HashMap<String, String>) -> anyhow::Result<String> {
        let sub = q.get("sub").map_or("agent-1", String::as_str);
        let lifetime = match q.get("lifetime") {
            Some(s) => s
                .parse::<i64>()
                .map_err(|_| anyhow::anyhow!("lifetime must be a number of seconds"))?,
            None => DEFAULT_LIFETIME,
        };
        let roles: Vec<&str> = match q.get("roles") {
            None => vec!["databases-team"],
            Some(r) => r.split(',').filter(|r| !r.is_empty()).collect(),
        };
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(KID.into());
        header.typ = Some(WAG_TYP.into());
        let claims = json!({
            "iss": self.issuer,
            "aud": self.audience,
            "sub": sub,
            "iat": now,
            "exp": now + lifetime,
            "jti": uuid::Uuid::new_v4().to_string(),
            "roles": roles,
        });
        Ok(jsonwebtoken::encode(&header, &claims, &self.key)?)
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut port: u16 = 0;
    let mut audience: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut value = |name: &str| {
            args.next()
                .ok_or_else(|| anyhow::anyhow!("{name} needs a value"))
        };
        match a.as_str() {
            "--port" => {
                port = value("--port")?
                    .parse()
                    .map_err(|_| anyhow::anyhow!("--port needs a number"))?
            }
            "--audience" => audience = Some(value("--audience")?),
            other => anyhow::bail!("unknown argument `{other}` (try --port N, --audience URL)"),
        }
    }
    let audience =
        audience.ok_or_else(|| anyhow::anyhow!("--audience (the server's issuer) is required"))?;

    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| anyhow::anyhow!("cannot generate a P-256 key"))?;
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
        .map_err(|_| anyhow::anyhow!("cannot load the generated key"))?;
    // Uncompressed point: 0x04 || x || y.
    let point = pair.public_key().as_ref();
    let jwk = json!({
        "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": KID,
        "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
        "y": URL_SAFE_NO_PAD.encode(&point[33..]),
    });

    // Loopback only: this signs grants for anyone who asks.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    let issuer = format!("http://{}", listener.local_addr()?);
    let wip = Arc::new(Wip {
        issuer: issuer.clone(),
        audience,
        jwk,
        key: EncodingKey::from_ec_der(pkcs8.as_ref()),
    });

    let (keys, mint) = (wip.clone(), wip);
    let router = Router::new()
        .route(
            "/jwks",
            get(move || async move {
                eprintln!("GET /jwks");
                Json(json!({ "keys": [keys.jwk] }))
            }),
        )
        .route(
            "/demo/wag",
            get(move |Query(q): Query<HashMap<String, String>>| async move {
                eprintln!(
                    "GET /demo/wag (sub {})",
                    q.get("sub")
                        .map_or("agent-1", String::as_str)
                        .escape_debug()
                );
                match mint.grant(&q) {
                    Ok(t) => Ok(([(header::CONTENT_TYPE, "text/plain")], t)),
                    Err(e) => Err((axum::http::StatusCode::BAD_REQUEST, format!("{e}"))),
                }
            }),
        );
    println!("listening on {issuer}");
    axum::serve(listener, router).await?;
    Ok(())
}
