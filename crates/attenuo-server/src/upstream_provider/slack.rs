//! The words of Slack. Its answers have status 200 also for a refusal, with `ok` and an `error` of
//! its own.

use axum::body::Bytes;
use reqwest::{header, RequestBuilder};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::{
    account_name, member, object, refusal, Address, Addresses, Answer, Given, Meaning, Member,
    Members, Purpose, Secret, TokenType,
};
use crate::token_endpoint::Failure;

/// The type of a user's token. The other types are those of a bot and of the app itself.
const USER: TokenType = TokenType::Exactly("user");

/// The addresses of Slack.
pub(super) fn addresses() -> Addresses {
    Addresses {
        authorize: "https://slack.com/oauth/v2/authorize".to_owned(),
        token: "https://slack.com/api/oauth.v2.access".to_owned(),
        end: Some("https://slack.com/api/auth.revoke".to_owned()),
    }
}

/// Tests: the address of the tool that stands for Slack, by the client id of the entry.
#[cfg(test)]
pub(crate) static STAND_INS: std::sync::Mutex<std::collections::BTreeMap<String, String>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// The addresses of the entry with this `client_id`: those of Slack.
pub(super) fn addresses_of(_client_id: &str) -> Addresses {
    #[cfg(test)]
    if let Some(base) = STAND_INS.lock().unwrap().get(_client_id) {
        return Addresses {
            token: format!("{base}/api/oauth.v2.access"),
            end: Some(format!("{base}/api/auth.revoke")),
            ..addresses()
        };
    }
    addresses()
}

/// What an error code of `oauth.v2.access` says. `invalid_auth` is not among those that end a
/// login: Slack gives it also for a request from an address that it does not allow.
pub(super) fn meaning(code: &str) -> Meaning {
    match code {
        // The refresh token, or the user or workspace behind it.
        "invalid_refresh_token" | "token_expired" | "token_revoked" | "account_inactive"
        // The code.
        | "invalid_code" | "code_already_used" | "code_expired" | "invalid_code_verifier"
        // The one code of the RFCs that says the same.
        | "invalid_grant" => Meaning::Refused,
        "ratelimited" | "internal_error" | "fatal_error" | "service_unavailable"
        | "request_timeout" => Meaning::Busy,
        _ => Meaning::NotAccepted,
    }
}

/// What the answer to a code has besides the tokens of a bot. Each may stand once.
#[derive(Deserialize)]
struct SignIn {
    #[serde(default)]
    authed_user: Option<Members>,
    #[serde(default)]
    team: Option<Named>,
    #[serde(default)]
    enterprise: Option<Named>,
}

#[derive(Deserialize)]
struct Named {
    #[serde(default, deserialize_with = "member")]
    name: Option<Member>,
}

/// The user's tokens: inside `authed_user` for a code, where the top has those of a bot, and at the
/// top for a refresh. `members` are those at the top of `body`.
pub(super) fn read_tokens(
    purpose: Purpose,
    members: Members,
    body: &[u8],
) -> Result<Given, &'static str> {
    if !members.ok.as_ref().is_some_and(Member::is_true) {
        return Err("ok is not true");
    }
    let comma = |c| c == ',';
    if purpose != Purpose::Redeem {
        return super::read_tokens(members, USER, comma);
    }
    let answer: SignIn = object(body)?;
    let user = answer
        .authed_user
        .ok_or("the answer has no authed_user with the user's token")?;
    let mut given = super::read_tokens(user, USER, comma)?;
    // An app that was installed for a whole organization has no team.
    given.account = [answer.team, answer.enterprise]
        .into_iter()
        .flatten()
        .filter_map(|named| account_name(named.name?.text()?))
        .next();
    Ok(given)
}

/// The request that ends one access token (`auth.revoke`), which is its own authentication.
pub(super) fn end_request(
    end: &Address,
    access_token: &Secret,
) -> Result<RequestBuilder, &'static str> {
    let value = Zeroizing::new(format!("Bearer {}", access_token.expose()).into_bytes());
    // The value keeps these bytes and makes no copy of them.
    let mut value = header::HeaderValue::from_maybe_shared(Bytes::from_owner(value))
        .map_err(|_| "the access token cannot be sent in a header")?;
    value.set_sensitive(true);
    Ok(end
        .http
        .post(end.url.clone())
        .header(header::ACCEPT, "application/json")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::AUTHORIZATION, value))
}

/// Whether the token was ended: `ok` and `revoked` are true, or the code says that it was ended
/// before. An access token that is past its time says nothing about the login.
pub(super) fn read_end(answer: &Answer) -> Result<(), Failure> {
    #[derive(Deserialize)]
    struct Revoked {
        #[serde(default, deserialize_with = "member")]
        revoked: Option<Member>,
    }
    let said = refusal(answer, |code| match code {
        "token_revoked" | "account_inactive" => Meaning::Refused,
        "token_expired" => Meaning::NotAccepted,
        code => match meaning(code) {
            Meaning::Refused => Meaning::NotAccepted,
            other => other,
        },
    });
    match said {
        Err(Failure::UserRefused(_)) => return Ok(()),
        Err(failure) => return Err(failure),
        Ok(top) => {
            let is_true = |m: Option<Member>| m.as_ref().is_some_and(Member::is_true);
            let done = object::<Revoked>(&answer.body).is_ok_and(|r| is_true(r.revoked));
            if is_true(top.ok) && done {
                return Ok(());
            }
        }
    }
    Err(Failure::rule(
        answer.status,
        "ok and revoked are not both true",
    ))
}
