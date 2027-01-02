//! The sign-in on the pages: `GET /connect/sign-in` sends the browser to the identity provider,
//! and `GET /connect/signed-in/{name}` is where it comes back.
//!
//! **A sign-in that is not finished is kept in its cookie and nowhere else.** Nobody has signed in
//! at that point, so a list on the server could be filled by anybody. The cookie
//! ([`Unfinished`]) holds [`FORMAT`], 32 random bytes, the time it ends, the name of the sign-in
//! entry, the digest of its settings, the link the user came with (the provider and its `e`), and
//! an HMAC-SHA-256 over all of it, the tenant and the mark of the entry. The key ([`Key`]) is made
//! when the process starts, is another one in each term of the leader, and is never stored: a
//! restart and a takeover end the sign-ins under way. The mark is 32 random bytes that the entry
//! has at its tenant's place among the sessions ([`super::sessions::Place::mark_of`]). It is another
//! one after the tenant was disabled or the settings of the entry were changed, so the sign-ins
//! from before have ended, also when the tenant is served again or the settings are put back.
//!
//! **The secret of a sign-in** is an HMAC of the random bytes under the same key and another
//! label. `state`, the nonce and the PKCE verifier are made from it, so the cookie shows none of
//! them, and a copy of the cookie alone gives nothing. The name of the cookie ends in the first 16
//! hex digits of the SHA-256 of `state`, so each sign-in has its own and the callback finds it by
//! the `state` it got.
//!
//! **The callback** compares, before it sends the code: the checksum and the end time of the
//! cookie, `state`, the name in its path with the one in the cookie, the digest with the one in
//! force, and `iss` with the issuer. When there is no `iss` although the provider's metadata says
//! that it sends one, it is refused too. The metadata may have to be fetched first, and at most
//! [`crate::oidc_client::DISCOVERY_WAITING`] requests wait for it, those that begin a sign-in among
//! them. Then the code needs a place in the lane of its entry ([`CODES`]), which bounds how many
//! are sent at once and in a second. The others wait in turns by client address, and a provider
//! that asks for less ([`ProviderFault::AskLess`]) gets no code until its time is over. The ID token
//! is checked by the `[[idps]]` entry of the sign-in alone, with its keys and algorithms and the entry's `client_id` as the `aud`, then the nonce, and the
//! `tenant` claim when the `[[idps]]` entry sets one. Its user is told apart as a run's is
//! ([`crate::user_exchange::user_key_of`]).
//!
//! No value of a request, of the cookie or of the provider's answer is in a log line or on the
//! page of a refusal.

use std::sync::Arc;
use std::time::Duration;

use attenuo_audit::ConnectionUser;
use attenuo_core::log_limit::LogLimit;
use attenuo_token::UserKeyClaim;
use aws_lc_rs::hmac;
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::Response;
use serde_json::Value;
use zeroize::Zeroizing;

use super::link::E_CHARS;
use super::pages::Refusal;
use super::records::Refused;
use super::sessions::{Mark, NoSession, SettingsDigest, SignedIn};
use super::{Pages, SignIn};
use crate::idp::{claims, IntakeError, VerifiedAssertion};
use crate::oidc_client::places::{Group, LaneLimits};
use crate::oidc_client::{
    b64, clear_cookie, cookie, derived_value, random32, set_cookie, sha256, ProviderFault,
};
use crate::routes::admin::constant_time_eq;
use crate::state::AppState;
use crate::tenant::TenantCtx;

/// The first byte of the cookie of a sign-in. Another one is refused.
const FORMAT: u8 = 1;
/// How long a sign-in may take: 10 minutes.
pub(super) const SIGN_IN_SECONDS: i64 = 600;
/// Most unfinished sign-ins of one tenant in one browser, and most unfinished flows at tools. One
/// more removes the cookie of the one that ends first.
pub(super) const IN_ONE_BROWSER: usize = 4;
/// The places for the codes of one sign-in entry of one tenant. The rate, the burst and the time a
/// code waits ([`crate::oidc_client::places::WAIT`]) are those of the console's open places, the
/// rate as it is there when it is not set. As there, one client address may have every place, since
/// the users of one company often share an address, and the turns keep the others going. The places
/// and the room are smaller than the console's, because each entry of each tenant has its own.
pub(super) const CODES: LaneLimits = LaneLimits {
    places: 16,
    per_second: Some(crate::config::DEFAULT_SIGN_IN_CALLS_PER_SECOND),
    burst: crate::console_oidc::CALLBACK_BURST,
    room: 32,
    wait: crate::oidc_client::places::WAIT,
    per_key: 16,
    // All come as one group.
    tenants: 16,
};
/// The places for the codes that one tenant sends to one of its tools. Their turns go by user. They
/// have no rate: only a user who is signed in can have a code sent, and only one at a time to a
/// tool, for as long as the place of the connection is held.
pub(super) const CODES_TO_A_TOOL: LaneLimits = LaneLimits {
    per_second: None,
    ..CODES
};
/// Largest query of a callback, in bytes.
pub(super) const MAX_QUERY: usize = 8 * 1024;
/// Largest `code`, in bytes.
pub(super) const MAX_CODE: usize = 4 * 1024;

const CHECKSUM: &[u8] = b"attenuo connect sign-in checksum v1\0";
const SECRET: &[u8] = b"attenuo connect sign-in secret v1\0";
const STATE: &[u8] = b"attenuo connect sign-in state v1\0";
const NONCE: &[u8] = b"attenuo connect sign-in nonce v1\0";
const VERIFIER: &[u8] = b"attenuo connect sign-in pkce verifier v1\0";

/// The bound on the log lines about a provider that fails, or whose tokens cannot be used: one a
/// minute for each tenant, provider and reason. Each names the tenant.
pub(super) static LOG: LogLimit = LogLimit::new(Duration::from_secs(60));

/// A key of the pages, that of the sign-ins or that of the links: 32 random bytes of the process.
pub(super) struct Key(Zeroizing<[u8; 32]>);

impl Key {
    pub(super) fn new() -> Self {
        Self(Zeroizing::new(random32()))
    }

    /// The key in the term `term` of the leader.
    pub(super) fn in_term(&self, term: u64) -> hmac::Key {
        let process = hmac::Key::new(hmac::HMAC_SHA256, &*self.0);
        let of_term = hmac::sign(&process, &term.to_be_bytes());
        hmac::Key::new(hmac::HMAC_SHA256, of_term.as_ref())
    }
}

/// The link a user came with: a tool's provider and the note `e`. The pages check neither here;
/// the page the link leads to does.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Link {
    provider: String,
    e: String,
}

impl Link {
    /// The link of a request for a sign-in, when it has the form of one: the name of a tool and
    /// [`E_CHARS`] characters of base64url.
    pub(super) fn of(provider: &str, e: &str) -> Option<Self> {
        let ok = crate::audit_export::config::name_ok(provider)
            && e.len() == E_CHARS
            && e.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        ok.then(|| Self {
            provider: provider.to_owned(),
            e: e.to_owned(),
        })
    }

    /// The two parts as parameters of a request for a sign-in.
    pub(super) fn query(&self) -> String {
        format!("to={}&e={}", self.provider, self.e)
    }

    /// Where it leads, after the start of the pages' paths. Both parts need no encoding.
    fn path(&self) -> String {
        format!("/connect/to/{}?e={}", self.provider, self.e)
    }
}

/// A sign-in that is not finished, as its cookie holds it.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Unfinished {
    random: [u8; 32],
    /// Unix seconds.
    ends_at: i64,
    entry: String,
    settings: SettingsDigest,
    link: Option<Link>,
}

/// What a sign-in is made of, worked out from its random bytes.
struct Secrets {
    state: String,
    nonce: String,
    verifier: Zeroizing<String>,
}

impl Unfinished {
    fn body(&self) -> Vec<u8> {
        let mut out = vec![FORMAT];
        out.extend_from_slice(&self.random);
        out.extend_from_slice(&self.ends_at.to_be_bytes());
        out.extend_from_slice(&self.settings);
        let (provider, e) = match &self.link {
            Some(link) => (link.provider.as_str(), link.e.as_str()),
            None => ("", ""),
        };
        for text in [self.entry.as_str(), provider, e] {
            // Names have at most 64 characters, and `e` has 76.
            out.push(u8::try_from(text.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(text.as_bytes());
        }
        out
    }

    /// The value of the cookie, for `tenant` and the `mark` of the entry.
    fn seal(&self, key: &hmac::Key, tenant: &str, mark: &Mark) -> String {
        let mut out = self.body();
        let tag = hmac::sign(key, &checked(tenant, mark, &out));
        out.extend_from_slice(tag.as_ref());
        b64(&out)
    }

    /// The sign-in of `value`, if this process made it for `tenant` in the term of `key`, and under
    /// the mark that its entry has now, which `mark_of` gives by the entry's name.
    fn open(
        key: &hmac::Key,
        tenant: &str,
        mark_of: impl Fn(&str) -> Option<Mark>,
        value: &str,
    ) -> Option<Self> {
        let bytes = decode(value)?;
        let (body, tag) = bytes.split_at_checked(bytes.len().checked_sub(32)?)?;
        let sign_in = Self::read(body)?;
        let mark = mark_of(&sign_in.entry)?;
        hmac::verify(key, &checked(tenant, &mark, body), tag).ok()?;
        Some(sign_in)
    }

    /// The parts of a cookie, whose checksum the caller looks at.
    fn read(body: &[u8]) -> Option<Self> {
        let (format, rest) = body.split_first()?;
        if *format != FORMAT {
            return None;
        }
        let (random, rest) = rest.split_first_chunk::<32>()?;
        let (ends_at, rest) = rest.split_first_chunk::<8>()?;
        let (settings, mut rest) = rest.split_first_chunk::<32>()?;
        let mut text = || -> Option<String> {
            let (len, after) = rest.split_first()?;
            let (text, after) = after.split_at_checked(usize::from(*len))?;
            rest = after;
            String::from_utf8(text.to_vec()).ok()
        };
        let (entry, provider, e) = (text()?, text()?, text()?);
        if !rest.is_empty() {
            return None;
        }
        Some(Self {
            random: *random,
            ends_at: i64::from_be_bytes(*ends_at),
            entry,
            settings: *settings,
            link: (!provider.is_empty()).then_some(Link { provider, e }),
        })
    }

    /// Whether its time is not over at `now`. One that ends later than a sign-in from now, by more
    /// than a minute, was begun by a clock that was ahead, and is refused too.
    fn is_under_way(&self, now: i64) -> bool {
        self.ends_at > now && self.ends_at <= now + SIGN_IN_SECONDS + 60
    }

    fn secrets(&self, key: &hmac::Key) -> Secrets {
        let secret = hmac::sign(key, &[SECRET, &self.random].concat());
        let secret = Zeroizing::new(b64(secret.as_ref()));
        Secrets {
            state: derived_value(STATE, &secret),
            nonce: derived_value(NONCE, &secret),
            verifier: Zeroizing::new(derived_value(VERIFIER, &secret)),
        }
    }
}

/// What the checksum of a cookie is over: a label, the tenant with its length, the mark of the
/// entry, and the rest.
fn checked(tenant: &str, mark: &Mark, body: &[u8]) -> Vec<u8> {
    let length = (tenant.len() as u64).to_be_bytes();
    [CHECKSUM, &length, tenant.as_bytes(), mark, body].concat()
}

pub(super) fn decode(value: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value)
        .ok()
}

/// How the names of the cookies of a tenant's sign-ins begin. A tenant's name has no dot.
fn cookie_prefix(tenant: &str) -> String {
    format!("__Host-attenuo-connect-in.{tenant}.")
}

/// The name of the cookie of the sign-in with `state`.
fn cookie_name(tenant: &str, state: &str) -> String {
    let digest = hex::encode(&sha256(state.as_bytes())[..8]);
    format!("{}{digest}", cookie_prefix(tenant))
}

/// When the sign-in of a cookie ends, by what the cookie says.
fn ends_by_cookie(value: &[u8]) -> Option<i64> {
    let body = value.get(..value.len().checked_sub(32)?)?;
    Some(Unfinished::read(body)?.ends_at)
}

/// The cookies of the browser's other sign-ins, or flows at tools, that have to go when one more
/// begins at `now`. Their names begin with `prefix`, each lasts `lasts` seconds, and `ends_at` reads
/// from a value when it ends. Those that are over or cannot be read go, and of the others the ones
/// that end first, until [`IN_ONE_BROWSER`] less one are left. The checksums are not looked at:
/// whatever a browser holds counts.
pub(super) fn cookies_to_clear(
    headers: &HeaderMap,
    prefix: &str,
    now: i64,
    lasts: i64,
    ends_at: impl Fn(&[u8]) -> Option<i64>,
) -> Vec<String> {
    let mut kept: Vec<(i64, &str)> = Vec::new();
    let mut gone = Vec::new();
    let pairs = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|text| text.split(';'))
        .filter_map(|pair| pair.trim().split_once('='));
    for (name, value) in pairs {
        let digits = name.strip_prefix(prefix);
        if !digits.is_some_and(|d| d.len() == 16 && d.bytes().all(|b| b.is_ascii_hexdigit())) {
            continue;
        }
        let ends_at = decode(value)
            .and_then(|bytes| ends_at(&bytes))
            .filter(|at| (now + 1..=now + lasts).contains(at));
        match ends_at {
            Some(at) => kept.push((at, name)),
            None => gone.push(name.to_owned()),
        }
    }
    kept.sort_unstable();
    let over = kept.len().saturating_sub(IN_ONE_BROWSER - 1);
    gone.extend(kept[..over].iter().map(|(_, name)| (*name).to_owned()));
    gone
}

/// Where a sign-in goes on, and the cookies the answer sets.
pub(super) struct Onward {
    pub(super) to: String,
    pub(super) cookies: Vec<HeaderValue>,
}

/// Begin a sign-in through `entry`. With `again` the provider is asked to show its sign-in
/// although the user is signed in there (`prompt=login`).
pub(super) async fn begin(
    pages: &Pages,
    entry: &SignIn,
    headers: &HeaderMap,
    now: i64,
    term: u64,
    again: bool,
    link: Option<Link>,
) -> Result<Onward, Refusal> {
    let d = entry.client.discovery().await?;
    if d.pairwise_only && entry.claim == UserKeyClaim::Sub {
        if let Some(suppressed) = LOG.allow(&entry.log_key("pairwise")) {
            tracing::error!(
                tenant = %entry.tenant, issuer = ?entry.issuer, entry = %entry.name, suppressed,
                "sign-in on the connect pages refused: the provider gives each of its clients \
                 another `sub` for one user (subject_types_supported has \"pairwise\" only), so \
                 a user of the pages would be no user of a run. Set [[idps]] user_key_claim = \
                 \"oid\" if the provider has that claim"
            );
        }
        return Err(Refusal::NoUserKey);
    }
    let sign_in = Unfinished {
        random: random32(),
        ends_at: now + SIGN_IN_SECONDS,
        entry: entry.name.clone(),
        settings: entry.settings,
        link,
    };
    let key = pages.shared.key.in_term(term);
    let Secrets {
        state,
        nonce,
        verifier,
    } = sign_in.secrets(&key);
    let more: &[(&str, &str)] = if again { &[("prompt", "login")] } else { &[] };
    let to = entry
        .client
        .authorization_url(&d, &state, &nonce, &verifier, more)?;
    let prefix = cookie_prefix(&pages.tenant);
    let mut cookies: Vec<HeaderValue> =
        cookies_to_clear(headers, &prefix, now, SIGN_IN_SECONDS, ends_by_cookie)
            .iter()
            .map(|name| clear_cookie(name, "Lax"))
            .collect();
    let value = sign_in.seal(&key, &pages.tenant, &entry.mark);
    cookies.push(set_cookie(
        &cookie_name(&pages.tenant, &state),
        &value,
        "Lax",
    ));
    Ok(Onward { to, cookies })
}

/// The query of a callback, with each parameter that is read.
pub(super) struct Answer {
    pub(super) state: String,
    pub(super) code: Option<String>,
    pub(super) iss: Option<String>,
    pub(super) error: bool,
}

impl Answer {
    /// # Errors
    ///
    /// [`Refusal::SignInOver`] without a `state`, and [`Refusal::BadRequest`].
    pub(super) fn of(query: &str) -> Result<Self, Refusal> {
        if query.len() > MAX_QUERY {
            return Err(Refusal::BadRequest);
        }
        let (mut state, mut code, mut iss, mut error) = (None, None, None, None);
        for (name, value) in form_urlencoded::parse(query.as_bytes()) {
            let slot = match &*name {
                "state" => &mut state,
                "code" => &mut code,
                "iss" => &mut iss,
                "error" => &mut error,
                _ => continue,
            };
            // RFC 6749 section 3.1: a parameter is there once.
            if slot.replace(value.into_owned()).is_some() {
                return Err(Refusal::BadRequest);
            }
        }
        if code.as_ref().is_some_and(|c| c.len() > MAX_CODE) {
            return Err(Refusal::BadRequest);
        }
        Ok(Self {
            state: state.filter(|s| !s.is_empty()).ok_or(Refusal::SignInOver)?,
            code: code.filter(|c| !c.is_empty()),
            iss,
            error: error.is_some(),
        })
    }
}

/// What a callback knows of the browser that sent it.
pub(super) struct Browser<'a> {
    pub(super) headers: &'a HeaderMap,
    /// The address whose turns its code waits in.
    pub(super) address: &'a str,
}

/// Finish the sign-in whose answer came to the address of the entry `name`. Once `state` led to the
/// cookie of a sign-in, it is removed whatever comes of it, but for one case: there was no place in
/// a queue, so the code was not sent ([`Refusal::leaves_the_sign_in`]).
pub(super) async fn finish(
    pages: &Pages,
    server: &Arc<AppState>,
    tenant: &TenantCtx,
    name: &str,
    query: &str,
    browser: &Browser<'_>,
) -> (Result<Onward, Refusal>, Option<HeaderValue>) {
    let answer = match Answer::of(query) {
        Ok(answer) => answer,
        Err(refusal) => return (Err(refusal), None),
    };
    let cookie_name = cookie_name(&pages.tenant, &answer.state);
    let Some(value) = cookie(browser.headers, &cookie_name) else {
        return (Err(Refusal::SignInOver), None);
    };
    let done = finish_with(pages, server, tenant, name, answer, value, browser).await;
    let stays = done.as_ref().is_err_and(|r| r.leaves_the_sign_in());
    let clear = (!stays).then(|| clear_cookie(&cookie_name, "Lax"));
    (done, clear)
}

async fn finish_with(
    pages: &Pages,
    server: &Arc<AppState>,
    tenant: &TenantCtx,
    name: &str,
    answer: Answer,
    value: &str,
    browser: &Browser<'_>,
) -> Result<Onward, Refusal> {
    let (now, term) = (server.now(), super::term(server));
    let seconds = now.unix_timestamp();
    let key = pages.shared.key.in_term(term);
    let mark_of = |entry: &str| pages.entry(entry).map(|e| e.mark);
    let sign_in = Unfinished::open(&key, &pages.tenant, mark_of, value);
    let sign_in = sign_in.ok_or(Refusal::SignInOver)?;
    if !sign_in.is_under_way(seconds) {
        return Err(Refusal::SignInOver);
    }
    let secrets = sign_in.secrets(&key);
    if !constant_time_eq(secrets.state.as_bytes(), answer.state.as_bytes()) {
        return Err(Refusal::SignInOver);
    }
    if sign_in.entry != name {
        return Err(Refusal::OtherProvider);
    }
    let entry = pages.entry(name).ok_or(Refusal::SignInOver)?;
    if sign_in.settings != entry.settings {
        return Err(Refusal::SignInOver);
    }
    if answer.iss.as_ref().is_some_and(|iss| *iss != entry.issuer) {
        return Err(Refusal::OtherProvider);
    }
    if answer.error {
        return Err(Refusal::ProviderSaidNo);
    }
    let code = answer.code.ok_or(Refusal::BadRequest)?;
    // Until the session is there or cannot be made any more.
    let _runs = pages.shared.callbacks.sign_in(&pages.tenant);
    #[cfg(test)]
    let note = |step| pages.shared.callbacks.note(step, &pages.tenant, None);
    #[cfg(test)]
    note("the provider is asked");
    let d = entry.client.discovery().await?;
    if d.names_itself && answer.iss.is_none() {
        return Err(Refusal::OtherProvider);
    }
    let token = {
        let place = entry.lane.place(Group::Main, browser.address).await;
        let _place = place.map_err(Refusal::TooManyCodes)?;
        let token = entry.client.redeem(&d, &code, &secrets.verifier).await;
        if let Err(ProviderFault::AskLess(pause)) = &token {
            entry.lane.pause(*pause);
        }
        Zeroizing::new(token?)
    };
    let verified = entry
        .verifier
        .verify_approval(&token, Some(&entry.client_id), "", now)
        .await
        .map_err(|e| entry.refused_token(&e))?;
    let nonce = verified.claims.get("nonce").and_then(Value::as_str);
    if !nonce.is_some_and(|n| constant_time_eq(n.as_bytes(), secrets.nonce.as_bytes())) {
        return Err(Refusal::TokenRefused);
    }
    let who = match entry.signed_in(&verified) {
        Err(Refusal::NoUserKey) => {
            let user = (entry.issuer.as_str(), verified.subject.as_str());
            let provider = sign_in.link.as_ref().map(|link| link.provider.as_str());
            let records = &pages.shared.records;
            records
                .refused(server, tenant, provider, user, Refused::NoUserKey)
                .await;
            return Err(Refusal::NoUserKey);
        }
        who => who?,
    };

    let id = random32();
    let old = super::session_id(browser.headers, &pages.tenant);
    // The requests to the provider took a while. The term is that of the beginning: when it is
    // over, there is no session.
    let seconds = server.now().unix_timestamp();
    let sessions = &pages.shared.sessions;
    #[cfg(test)]
    note("the session begins");
    sessions
        .begin(&pages.place, term, seconds, old.as_ref(), sha256(&id), who)
        .map_err(|e| match e {
            NoSession::TenantFull => Refusal::TooManySessions,
            NoSession::Closed => Refusal::SignInOver,
        })?;
    let to = match &sign_in.link {
        Some(link) => format!("{}{}", pages.start, link.path()),
        None => format!("{}/connect", pages.start),
    };
    let session = set_cookie(&super::session_cookie(&pages.tenant), &b64(&id), "Lax");
    Ok(Onward {
        to,
        cookies: vec![session],
    })
}

impl SignIn {
    /// What [`LOG`] counts a line about the provider under: each tenant's by itself.
    fn log_key(&self, what: &str) -> String {
        format!("{what}\0{}\0{}", self.issuer, self.tenant)
    }

    /// Why the ID token was refused: for the log, when the provider or a setting has to be put
    /// right, never the token or a value in it.
    fn refused_token(&self, e: &IntakeError) -> Refusal {
        let (refusal, detail) = match e {
            IntakeError::JwksUnavailable { detail, .. } => {
                (Refusal::ProviderUnavailable, detail.as_str())
            }
            _ => (Refusal::TokenRefused, ""),
        };
        let reason = e.description();
        if let Some(suppressed) = LOG.allow(&self.log_key(&format!("token\0{reason}"))) {
            tracing::warn!(
                tenant = %self.tenant, issuer = ?self.issuer, entry = %self.name, reason, detail = ?detail, suppressed,
                "sign-in on the connect pages refused: the provider's ID token cannot be used"
            );
        }
        refusal
    }

    /// Whose the verified ID token is.
    fn signed_in(&self, verified: &VerifiedAssertion) -> Result<SignedIn, Refusal> {
        if let Some(tenant) = &self.idp_tenant {
            // Two tenants of one issuer can have the same `sub`.
            if verified.claims.get("tenant").and_then(Value::as_str) != Some(tenant) {
                return Err(Refusal::OtherTenant);
            }
        }
        let user = claims::originating_user(verified).map_err(|e| self.refused_token(&e))?;
        let key = crate::user_exchange::user_key_of(&user, &self.issuer, self.claim);
        let user = key.and_then(|key| ConnectionUser::new(self.issuer.as_str(), key).ok());
        let Some(user) = user else {
            if let Some(suppressed) = LOG.allow(&self.log_key("user_key")) {
                tracing::warn!(
                    tenant = %self.tenant, issuer = ?self.issuer, entry = %self.name, claim = self.claim.as_str(),
                    suppressed,
                    "sign-in on the connect pages refused: the provider's ID token does not have \
                     the claim that names the user, or not as text that can name one"
                );
            }
            return Err(Refusal::NoUserKey);
        };
        Ok(SignedIn {
            user,
            shown: crate::console_oidc::display_of(&verified.claims, &verified.subject),
            entry: self.name.clone(),
            settings: self.settings,
        })
    }
}

impl From<ProviderFault> for Refusal {
    fn from(fault: ProviderFault) -> Self {
        match fault {
            ProviderFault::Unavailable | ProviderFault::AskLess(_) => Refusal::ProviderUnavailable,
            ProviderFault::TooManyWaiting => Refusal::TooManyWaiting,
            ProviderFault::CodeRefused | ProviderFault::ClientRefused => Refusal::CodeRefused,
        }
    }
}

/// `answer` with the cookies `cookies`.
pub(super) fn with_cookies(
    mut answer: Response,
    cookies: impl IntoIterator<Item = HeaderValue>,
) -> Response {
    for cookie in cookies {
        answer.headers_mut().append(header::SET_COOKIE, cookie);
    }
    answer
}

#[cfg(test)]
#[path = "signed_in_tests.rs"]
mod tests;
