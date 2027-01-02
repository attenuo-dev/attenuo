//! The words of GitHub: `github.com`, a company's host with data residency, and a GitHub
//! Enterprise Server.

use axum::body::Bytes;
use reqwest::{header, RequestBuilder, StatusCode};
use serde::Serialize;
use zeroize::Zeroizing;

use super::{oauth, refusal, Address, Addresses, Answer, Meaning, Purpose, Secret};
use crate::config::UpstreamProvider;
use crate::token_endpoint::{basic_header, Failure};

/// The scope that makes the access token end and gives a refresh token, whatever the settings of
/// the App are.
const OFFLINE_ACCESS: &str = "offline_access";

/// The addresses of the entry. `None` when its `base_url` is no address.
pub(super) fn addresses(p: &UpstreamProvider) -> Option<Addresses> {
    let origin = p.github_origin()?;
    let api = p.github_api()?;
    // One part of the path, whatever is in it.
    let mut end = reqwest::Url::parse(&api).ok()?;
    end.path_segments_mut()
        .ok()?
        .extend(["applications", &p.client_id, "token"]);
    Some(Addresses {
        authorize: format!("{origin}/login/oauth/authorize"),
        token: format!("{origin}/login/oauth/access_token"),
        end: Some(end.into()),
    })
}

/// Ask for a login that ends and can be refreshed.
pub(super) fn add_offline_access(scopes: &mut Vec<String>) {
    if !scopes.iter().any(|s| s == OFFLINE_ACCESS) {
        scopes.push(OFFLINE_ACCESS.to_owned());
    }
}

/// An answer lists the scopes of an OAuth App with commas.
pub(super) fn between_scopes(c: char) -> bool {
    c == ',' || c.is_whitespace()
}

/// GitHub answers a refusal with 200 and codes of its own.
pub(super) fn meaning(purpose: Purpose, code: &str) -> Meaning {
    match code {
        "bad_refresh_token" | "bad_verification_code" => Meaning::Refused,
        // The user has to verify the primary address first. The code is of no use after it. Of a
        // refresh token the documentation does not say that, so the login stays.
        "unverified_user_email" if purpose == Purpose::Redeem => Meaning::Refused,
        code => oauth::meaning(code),
    }
}

/// The request that ends one access token and not the user's whole grant, because another tenant
/// may use the same App. Authentication is by the client id and secret.
pub(super) fn end_request(
    end: &Address,
    client_id: &str,
    client_secret: &str,
    access_token: &Secret,
) -> Result<RequestBuilder, &'static str> {
    #[derive(Serialize)]
    struct Body<'a> {
        access_token: &'a str,
    }
    let authorization = basic_header(client_id, client_secret)
        .map_err(|_| "the client secret cannot be sent in a header")?;
    let access_token = access_token.expose();
    // Room for every byte as `\u00xx`, so that growing leaves no copy of the token behind.
    let mut body = Zeroizing::new(Vec::with_capacity(6 * access_token.len() + 32));
    serde_json::to_writer(&mut *body, &Body { access_token })
        .map_err(|_| "the access token cannot be sent")?;
    Ok(end
        .http
        .delete(end.url.clone())
        .header(header::ACCEPT, "application/vnd.github+json")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, authorization)
        .body(Bytes::from_owner(body)))
}

/// Whether the token was ended: 204. Any other answer does not say so, also 404, which GitHub
/// gives for a token it does not know and for a client it does not know.
pub(super) fn read_end(answer: &Answer) -> Result<(), Failure> {
    if answer.status == StatusCode::NO_CONTENT {
        return Ok(());
    }
    refusal(answer, |_| Meaning::NotAccepted)?;
    Err(Failure::rule(answer.status, "the status is not 204"))
}
