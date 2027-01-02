//! The link that an agent gets for its user: `<public_url>/connect/to/<provider>?e=<elicitationId>`
//! (ADR-0046 section 8, "The link and who may use it").
//!
//! **The `elicitationId`** is a note of [`NOTE_BYTES`] bytes in base64url: [`FORMAT`], 16 random
//! bytes, the time it ends (Unix seconds, 8 bytes, big-endian), and two tags. Each tag is an
//! HMAC-SHA-256 over canonical JSON (RFC 8785), cut to 16 bytes, with a label of its own in the
//! text. The first is over the tenant, the provider, the issuer, the user key, the random bytes
//! and the end time. The second is over the tenant, the provider and all bytes before it.
//!
//! The key is 32 random bytes of the process, another one than that of the sign-ins, and another
//! one in each term of the leader. It is never stored. So nothing is kept for a link, and a
//! restart and a takeover end those that were given out.
//!
//! **The note opens nothing and names nobody.** The page decides with who is signed in, and the
//! note can only stop: [`Links`] makes it for the user of a run, and [`LinkKey::check`] says
//! whether it was made here, for this tenant and tool, is not over, and is this user's.
//!
//! The address is made from `[server] public_url`, the tenant and the provider's name. Nothing of
//! a request is in it.

use std::sync::Arc;

use attenuo_audit::ConnectionUser;
use attenuo_core::Clock;
use aws_lc_rs::hmac;
use serde_json::{json, Value};

use super::signed_in::{decode, Key};
use super::Pages;
use crate::cluster::Leadership;
use crate::oidc_client::{b64, random32};
use crate::routes::admin::constant_time_eq;
use crate::user_connection::Who;

/// The first byte of a note. Another one is refused.
const FORMAT: u8 = 1;
/// How long a link is good: 15 minutes.
pub(super) const LINK_SECONDS: i64 = 15 * 60;
const RANDOM: usize = 16;
const TAG: usize = 16;
/// How long a note is before it is written as text.
const NOTE_BYTES: usize = 1 + RANDOM + 8 + TAG + TAG;
/// How long the text is.
pub(super) const E_CHARS: usize = 76;

const USER_TAG: &str = "attenuo.connect.link.user.v1";
const OUTER_TAG: &str = "attenuo.connect.link.note.v1";

/// The key of the links.
pub(super) struct LinkKey(Key);

/// Whose a link is that was made here and is not over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Whose {
    /// The user's who is signed in.
    Theirs,
    /// Another user's.
    Another,
}

/// The first 16 bytes of the HMAC over the canonical JSON of `of`.
fn tag(key: &hmac::Key, of: &Value) -> [u8; TAG] {
    let text = attenuo_core::jcs::to_vec(of).expect("strings and an integer have a canonical form");
    let whole = hmac::sign(key, &text);
    let mut cut = [0; TAG];
    cut.copy_from_slice(&whole.as_ref()[..TAG]);
    cut
}

fn user_tag(
    key: &hmac::Key,
    tenant: &str,
    provider: &str,
    (issuer, user_key): (&str, &str),
    random: &[u8],
    ends_at: i64,
) -> [u8; TAG] {
    tag(
        key,
        &json!({
            "form": USER_TAG,
            "tenant": tenant,
            "provider": provider,
            "issuer": issuer,
            "user_key": user_key,
            "random": b64(random),
            // As text: a number of JSON holds 53 bits.
            "ends_at": ends_at.to_string(),
        }),
    )
}

fn outer_tag(key: &hmac::Key, tenant: &str, provider: &str, before: &[u8]) -> [u8; TAG] {
    tag(
        key,
        &json!({
            "form": OUTER_TAG,
            "tenant": tenant,
            "provider": provider,
            "note": b64(before),
        }),
    )
}

impl LinkKey {
    pub(super) fn new() -> Self {
        Self(Key::new())
    }

    /// A new `elicitationId` for `user` at the tool `provider` of `tenant`, made at `now` in the
    /// term `term` of the leader.
    pub(super) fn make(
        &self,
        term: u64,
        now: i64,
        tenant: &str,
        provider: &str,
        user: (&str, &str),
    ) -> String {
        let key = self.0.in_term(term);
        let (random, ends_at) = (&random32()[..RANDOM], now + LINK_SECONDS);
        let mut note = Vec::with_capacity(NOTE_BYTES);
        note.push(FORMAT);
        note.extend_from_slice(random);
        note.extend_from_slice(&ends_at.to_be_bytes());
        note.extend_from_slice(&user_tag(&key, tenant, provider, user, random, ends_at));
        note.extend_from_slice(&outer_tag(&key, tenant, provider, &note));
        b64(&note)
    }

    /// Whose the link with the note `e` is, for `user` at the tool `provider` of `tenant`. `None`
    /// when it was not made here for this tool in this term, was changed, or is over at `now`.
    pub(super) fn check(
        &self,
        term: u64,
        now: i64,
        tenant: &str,
        provider: &str,
        e: &str,
        user: &ConnectionUser,
    ) -> Option<Whose> {
        let key = self.0.in_term(term);
        let note = decode(e).filter(|note| note.len() == NOTE_BYTES)?;
        let (before, outer) = note.split_at(NOTE_BYTES - TAG);
        if !constant_time_eq(outer, &outer_tag(&key, tenant, provider, before)) {
            return None;
        }
        let (format, rest) = before.split_first()?;
        let (random, rest) = rest.split_first_chunk::<RANDOM>()?;
        let (ends_at, theirs) = rest.split_first_chunk::<8>()?;
        let ends_at = i64::from_be_bytes(*ends_at);
        // One that ends later than a link made now, by more than a minute, was made by a clock
        // that was ahead.
        if *format != FORMAT || ends_at <= now || ends_at > now + LINK_SECONDS + 60 {
            return None;
        }
        let user = (user.issuer(), user.key());
        let expected = user_tag(&key, tenant, provider, user, random, ends_at);
        Some(match constant_time_eq(theirs, &expected) {
            true => Whose::Theirs,
            false => Whose::Another,
        })
    }
}

/// The links of one tenant's pages, for what the agents are told
/// ([`crate::user_connection::Links`]).
pub(crate) struct Links {
    pages: Arc<Pages>,
    clock: Arc<dyn Clock>,
    leadership: Arc<Leadership>,
}

impl Links {
    #[allow(dead_code)] // As the import in `mod.rs`.
    pub(crate) fn new(
        pages: Arc<Pages>,
        clock: Arc<dyn Clock>,
        leadership: Arc<Leadership>,
    ) -> Self {
        Self {
            pages,
            clock,
            leadership,
        }
    }
}

impl crate::user_connection::Links for Links {
    fn link(&self, who: &Who) -> Option<(String, String)> {
        let (term, _) = self.leadership.serving()?;
        let tool = self.pages.tool(&who.provider)?;
        let e = self.pages.shared.links.make(
            term,
            self.clock.now_utc().unix_timestamp(),
            &self.pages.tenant,
            &tool.provider,
            (&who.issuer, &who.user_key),
        );
        let address = &self.pages.address;
        // Neither the name of a provider nor base64url needs encoding.
        let url = format!("{address}/connect/to/{}?e={e}", tool.provider);
        Some((url, e))
    }
}

#[cfg(test)]
#[path = "link_tests.rs"]
mod tests;
