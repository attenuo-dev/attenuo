//! The words of a tool that keeps to the RFCs, which is every tool without a kind of its own.

use reqwest::StatusCode;

use super::{object, refusal, Addresses, Answer, Meaning, Members};
use crate::config::UpstreamProvider;
use crate::token_endpoint::Failure;

/// The addresses of the entry. `None` when it has not both that are required.
pub(super) fn addresses(p: &UpstreamProvider) -> Option<Addresses> {
    Some(Addresses {
        authorize: p.authorize_url.clone()?,
        token: p.token_url.clone()?,
        end: p.revoke_url.clone(),
    })
}

/// What an error code of a token endpoint says about the code or the refresh token it was sent.
/// The three of OpenID Connect say that the user has to sign in, and nothing else helps.
pub(super) fn meaning(code: &str) -> Meaning {
    match code {
        "invalid_grant" | "interaction_required" | "login_required" | "consent_required" => {
            Meaning::Refused
        }
        "temporarily_unavailable" | "server_error" | "slow_down" => Meaning::Busy,
        _ => Meaning::NotAccepted,
    }
}

/// Whether the token was ended (RFC 7009 section 2.2): 200, also for one that the tool does not
/// know any more. The body does not count then, unless it is an object with an `error`. Google
/// answers 400 for a token it does not know, with a code that says so.
pub(super) fn read_end(answer: &Answer) -> Result<(), Failure> {
    let done = answer.status == StatusCode::NO_CONTENT
        || answer.status == StatusCode::OK
            && object::<Members>(&answer.body).map_or(true, |m| m.error.is_none());
    if done {
        return Ok(());
    }
    let known = |code: &str| match (code, meaning(code)) {
        ("invalid_token" | "invalid_grant", _) => Meaning::Refused,
        (_, Meaning::Busy) => Meaning::Busy,
        _ => Meaning::NotAccepted,
    };
    match refusal(answer, known) {
        Ok(_) | Err(Failure::UserRefused(_)) => Ok(()),
        Err(failure) => Err(failure),
    }
}
