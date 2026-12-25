//! The HTTP client of a Vault Transit mount: the checks on what the config says, the token and
//! reading it again, one request with every failure mapped.
//!
//! What it never does: print the token (it is in no `Debug` and no message of its own, the
//! header is marked sensitive, and an answer that repeats the start of it is not quoted), follow
//! a redirect, send the token over plain `http://` off loopback, or
//! reach a loopback Vault through a forward proxy. It logs nothing: a caller logs under its
//! own name.

use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use reqwest::header::{HeaderValue, CONTENT_TYPE, LOCATION};
use serde_json::Value;
use subtle::ConstantTimeEq;
use tokio::sync::Notify;
use zeroize::Zeroizing;

use crate::blocking::blocking;
use crate::net::{error_chain, host_is_loopback_address, url_host_is_loopback};

/// Longest Vault token accepted, in bytes.
pub const MAX_TOKEN_BYTES: usize = 4096;

/// Largest answer read from Vault. A key with many versions is a few KiB.
const MAX_BODY_BYTES: usize = 256 * 1024;

/// Most characters of one of Vault's `errors` strings that a message keeps.
const MAX_ERROR_CHARS: usize = 200;

/// Most characters of all of Vault's `errors` strings together that a message keeps.
const MAX_ERRORS_CHARS: usize = 512;

/// Why a setting of a Vault connection was refused. The text names the config section and the
/// setting, never a token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{text}")]
pub struct VaultConfigError {
    text: String,
    token_unread: bool,
}

impl VaultConfigError {
    pub(crate) fn new(text: String) -> Self {
        Self {
            text,
            token_unread: false,
        }
    }

    /// The token file could not be read, though it breaks no rule.
    pub(crate) fn token_unread(text: String) -> Self {
        Self {
            text,
            token_unread: true,
        }
    }

    /// Whether the token file is only missing, or the system could not read it now: what a
    /// Vault agent that has not written it yet leaves. The same settings may open later. False
    /// for a setting that is wrong, and for a token file that breaks a rule or holds no token,
    /// which stay so until an operator changes them.
    pub fn is_token_unread(&self) -> bool {
        self.token_unread
    }
}

fn refuse(text: String) -> Result<(), VaultConfigError> {
    Err(VaultConfigError::new(text))
}

/// Check the `address` of config section `at` (`[issuer.vault]`): an `https://` URL with a host
/// and no user info, query or path, or `http://` to a loopback address written as one.
/// `carries` is what crosses the connection beside the token (`every signature`), for the
/// message.
///
/// # Errors
///
/// A [`VaultConfigError`] that names the section.
pub fn check_address(at: &str, carries: &str, address: &str) -> Result<(), VaultConfigError> {
    let url = reqwest::Url::parse(address)
        .map_err(|e| VaultConfigError::new(format!("{at} address is not a URL: {e}")))?;
    if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none_or(str::is_empty) {
        return refuse(format!("{at} address must be an https:// URL with a host"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return refuse(format!(
            "{at} address carries user info; remove it from the URL"
        ));
    }
    if url.query().is_some() || url.fragment().is_some() || !matches!(url.path(), "" | "/") {
        return refuse(format!(
            "{at} address is the Vault server only (scheme, host, port), with no path or query"
        ));
    }
    if url.scheme() == "http" && !host_is_loopback_address(&url) {
        return refuse(format!(
            "{at} address is plain http:// on a host that is not a loopback address \
             (127.0.0.0/8 or [::1], written as an address: a name such as localhost is not \
             taken, as it can resolve elsewhere), so the Vault token and {carries} \
             could cross the network in cleartext; use https://"
        ));
    }
    Ok(())
}

fn segment_ok(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Check the `mount` of config section `at`: letters, digits, `_`, `-` and `.`, with `/`
/// between segments, no `.` or `..` segment.
///
/// # Errors
///
/// A [`VaultConfigError`] that names the section.
pub fn check_mount(at: &str, mount: &str) -> Result<(), VaultConfigError> {
    if mount.split('/').all(segment_ok) {
        return Ok(());
    }
    refuse(format!(
        "{at} mount must be a Transit mount path: letters, digits, `_`, `-` and `.`, with \
         `/` between segments, no `.` or `..` segment"
    ))
}

/// Check the `key` of config section `at`: letters, digits, `_`, `-` and `.`.
///
/// # Errors
///
/// A [`VaultConfigError`] that names the section.
pub fn check_key(at: &str, key: &str) -> Result<(), VaultConfigError> {
    if segment_ok(key) {
        return Ok(());
    }
    refuse(format!(
        "{at} key must be a Transit key name: letters, digits, `_`, `-` and `.`"
    ))
}

/// Check the `namespace` of config section `at`.
///
/// # Errors
///
/// A [`VaultConfigError`] that names the section.
pub fn check_namespace(at: &str, namespace: &str) -> Result<(), VaultConfigError> {
    if namespace
        .split('/')
        .filter(|s| !s.is_empty())
        .all(segment_ok)
        && !namespace.trim_matches('/').is_empty()
    {
        return Ok(());
    }
    refuse(format!(
        "{at} namespace must be a Vault namespace path (letters, digits, `_`, `-`, `.`, `/`)"
    ))
}

/// `text` without one newline at its end.
pub fn strip_one_newline(text: &str) -> &str {
    text.strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text)
}

/// The token in `raw`, as a file or a variable of config section `at` holds it.
///
/// # Errors
///
/// A [`VaultConfigError`] for a token that is not 1 to [`MAX_TOKEN_BYTES`] bytes of printable
/// ASCII with no space. The text does not hold the token.
pub fn check_token(at: &str, raw: &str) -> Result<Zeroizing<String>, VaultConfigError> {
    let token = strip_one_newline(raw);
    if token.is_empty()
        || token.len() > MAX_TOKEN_BYTES
        || !token.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(VaultConfigError::new(format!(
            "{at}: the Vault token must be 1 to {MAX_TOKEN_BYTES} bytes of printable ASCII \
             with no space (one trailing newline is dropped)"
        )));
    }
    Ok(Zeroizing::new(token.to_owned()))
}

/// Reads the token again from where it came from. The error text must not hold what was read.
/// It runs on a thread of its own, one run at a time for each client; only a run that has not
/// ended after 30 seconds is given up and another one started beside it.
pub type TokenReader = Box<dyn Fn() -> Result<Zeroizing<String>, String> + Send + Sync>;

/// What reading the token again gave ([`VaultClient::refresh_token`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TokenRefresh {
    /// Another token than the refused one was read: it is used from now on. One caller is told
    /// so for each new token, and those that waited with it get [`TokenRefresh::Replaced`].
    New,
    /// The refused token had been replaced already, by a read for another caller: a request
    /// made now uses the new one.
    Replaced,
    /// The refused token again.
    Same,
    /// The token has no source to read again.
    NoSource,
    /// What was read is not a token; the one held is kept.
    NotAToken,
    /// It could not be read, for this reason; the one held is kept.
    Failed(String),
    /// The read did not end in time. It goes on, and what it reads is used once it ends, unless
    /// it was given up for a later one by then.
    StillReading,
}

/// How to reach a Transit mount.
pub struct VaultClientConfig<'a> {
    /// The config section, for messages: `[issuer.vault]`.
    pub section: &'a str,
    /// What crosses the connection beside the token, for messages: `every signature`.
    pub carries: &'a str,
    /// The Vault server: scheme, host and port.
    pub address: &'a str,
    /// The Transit mount's path.
    pub mount: &'a str,
    /// The Vault namespace, sent as `X-Vault-Namespace`.
    pub namespace: Option<&'a str>,
    /// The longest one request takes, and the longest one connection takes to open.
    pub timeout: Duration,
    /// The only certificate authorities to trust; `None` for the built-in ones.
    pub roots: Option<Vec<reqwest::Certificate>>,
    /// The token, as [`check_token`] gave it.
    pub token: Zeroizing<String>,
    /// Reads the token again; `None` for a token that cannot change.
    pub read_again: Option<TokenReader>,
}

/// What went wrong with a request to Vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ClientErrorKind {
    /// No answer in time.
    Timeout,
    /// Vault cannot be reached, redirected, cut its answer off, or answered 5xx, or 412, 472
    /// or 473 (a node that cannot serve the request yet).
    Unavailable,
    /// Vault answered `429`: too many requests.
    RateLimited,
    /// Vault answered `401` or `403`.
    Denied,
    /// Vault answered something else than was asked for.
    BadResponse,
}

/// A failed request to Vault. Nothing of the request is written into its text. What the text
/// quotes of the answer is the strings of its `errors` list, cut and cleaned, and of a redirect
/// the scheme, host and port it names. Whoever answered wrote those, Vault or a proxy. The quote
/// is left out when it repeats the start of the token, or all of a token shorter than 16
/// characters; the key wrapper also leaves it out when it repeats the start of the key it sent.
/// Anything else of the request that an answer repeats is quoted: the body given to
/// [`VaultClient::post`] is not looked for.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{detail}")]
pub struct ClientError {
    kind: ClientErrorKind,
    status: Option<u16>,
    errors: Option<Vec<String>>,
    detail: String,
}

impl ClientError {
    fn new(kind: ClientErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            status: None,
            errors: None,
            detail: detail.into(),
        }
    }

    /// What went wrong.
    pub fn kind(&self) -> ClientErrorKind {
        self.kind
    }

    /// The HTTP status, when Vault answered and the status is why this is an error.
    pub fn status(&self) -> Option<u16> {
        self.status
    }

    /// Vault's `errors` strings, each cut and cleaned; `None` when the answer was not of
    /// Vault's form (a proxy's page, no body, a list that holds anything but strings), so an
    /// empty list means that Vault gave none.
    pub fn vault_errors(&self) -> Option<&[String]> {
        self.errors.as_deref()
    }

    /// The text.
    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// This error without what it quotes of the answer, if that repeats the first 16 characters
    /// of one of `secrets` (what the request held), or all of a shorter one. An error with no
    /// status quotes nothing.
    pub(crate) fn without(mut self, secrets: &[&str]) -> Self {
        let Some(status) = self.status else {
            return self;
        };
        let quoted = || {
            let errors = self.errors.iter().flatten().map(String::as_str);
            errors.chain([self.detail.as_str()])
        };
        let repeats = secrets
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| s.get(..16).unwrap_or(s))
            .any(|start| quoted().any(|text| text.contains(start)));
        if repeats {
            self.errors = self.errors.map(|_| vec!["(left out)".into()]);
            self.detail = format!("HTTP {status}: (left out: it repeats the request)");
        }
        self
    }
}

/// The body of a `200` answer. Its buffer is zeroed when it drops, as an answer can hold a key;
/// the HTTP and TLS buffers it was copied from are not.
pub struct Answer(Zeroizing<Vec<u8>>);

impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Answer")
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

impl Answer {
    /// The body's bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// The body as JSON. Not for an answer that holds a key: a [`Value`]'s strings are not
    /// zeroed.
    ///
    /// # Errors
    ///
    /// [`ClientErrorKind::BadResponse`] when it is not JSON.
    pub fn json(&self) -> Result<Value, ClientError> {
        serde_json::from_slice(&self.0).map_err(|_| not_json())
    }
}

/// The error of an answer that is not JSON.
pub(crate) fn not_json() -> ClientError {
    ClientError::new(ClientErrorKind::BadResponse, "the answer is not JSON")
}

/// A token as one request used it ([`VaultClient::token`]), so that a later request can use the
/// same one and [`VaultClient::refresh_token`] knows which one was refused.
#[derive(Clone)]
pub struct TokenInUse(Arc<Zeroizing<String>>);

impl fmt::Debug for TokenInUse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenInUse([redacted])")
    }
}

impl TokenInUse {
    /// Whether both are the same token.
    pub(crate) fn is(&self, other: &Self) -> bool {
        self.same(&other.0)
    }

    fn same(&self, other: &str) -> bool {
        bool::from(self.0.as_bytes().ct_eq(other.as_bytes()))
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How long a read of the token's source may take before it is given up: the next refused call
/// after that starts another. A read of a mount that went away may never end, and what is
/// mounted there later is seen only by a read that begins after it.
const READ_GIVEN_UP_AFTER: Duration = Duration::from_secs(30);

/// How long a read may take that begins while `hung` others, given up, have not ended: twice as
/// long for each, and at most 32 minutes, since each of them can keep a thread for good.
fn patience(hung: u32) -> Duration {
    READ_GIVEN_UP_AFTER * (1 << hung.min(6))
}

/// The token in use and how it is read again, shared with the thread that reads.
struct Tokens {
    current: Mutex<TokenInUse>,
    /// The read under way. Held only to look at it and to put its result in place, never while
    /// the source is read, so a source that hangs holds up nothing here. Taken before
    /// `current` when both are.
    reading: Mutex<Reads>,
    source: Option<TokenReader>,
}

/// The reads of the token's source that have not ended.
#[derive(Default)]
struct Reads {
    /// The one that counts, and when it is given up.
    under_way: Option<(Arc<Reading>, Instant)>,
    /// How many were given up and still hold their thread.
    hung: u32,
}

/// One read of the token's source, for everyone who waits for it.
#[derive(Default)]
struct Reading {
    outcome: Mutex<Option<TokenRefresh>>,
    /// Wakes the threads that wait, `ended` the tasks.
    done: Condvar,
    ended: Notify,
}

impl Reading {
    fn end(&self, outcome: TokenRefresh) {
        *lock(&self.outcome) = Some(outcome);
        self.done.notify_all();
        self.ended.notify_waiters();
    }

    /// What the read came to, if it ended. The first to ask of a new token is told that it is
    /// new, so that it is logged once.
    fn result(outcome: &mut Option<TokenRefresh>) -> Option<TokenRefresh> {
        match outcome {
            Some(TokenRefresh::New) => outcome.replace(TokenRefresh::Replaced),
            other => other.clone(),
        }
    }

    /// Wait for the end of the read on this thread, until `by`.
    fn wait(&self, by: Instant) -> TokenRefresh {
        let left = by.saturating_duration_since(Instant::now());
        let (mut outcome, _) = self
            .done
            .wait_timeout_while(lock(&self.outcome), left, |o| o.is_none())
            .unwrap_or_else(PoisonError::into_inner);
        Self::result(&mut outcome).unwrap_or(TokenRefresh::StillReading)
    }

    /// Wait for the end of the read in a task, until `by`.
    async fn wait_in_task(&self, by: Instant) -> TokenRefresh {
        let ended = self.ended.notified();
        tokio::pin!(ended);
        // From here on the end is not missed.
        ended.as_mut().enable();
        if lock(&self.outcome).is_none() {
            let _ = tokio::time::timeout_at(by.into(), ended).await;
        }
        Self::result(&mut lock(&self.outcome)).unwrap_or(TokenRefresh::StillReading)
    }
}

impl Tokens {
    fn current(&self) -> TokenInUse {
        lock(&self.current).clone()
    }

    /// The read that a caller whose token `refused` was refused waits for: the one under way,
    /// or one started now on a thread of its own when there is none or it is given up. An error
    /// is the answer when there is nothing to wait for.
    fn read_after(self: &Arc<Self>, refused: &TokenInUse) -> Result<Arc<Reading>, TokenRefresh> {
        if self.source.is_none() {
            return Err(TokenRefresh::NoSource);
        }
        let mut reads = lock(&self.reading);
        if !self.current().is(refused) {
            return Err(TokenRefresh::Replaced);
        }
        let now = Instant::now();
        let overdue = match &reads.under_way {
            Some((read, until)) if now < *until => return Ok(Arc::clone(read)),
            Some((read, _)) => Some(Arc::clone(read)),
            None => None,
        };
        let started = Arc::new(Reading::default());
        let (tokens, read) = (Arc::clone(self), Arc::clone(&started));
        std::thread::Builder::new()
            .name("attenuo-vault-token".into())
            .spawn(move || tokens.read_source(&read))
            .map_err(|e| TokenRefresh::Failed(format!("starting the thread that reads it: {e}")))?;
        if overdue.is_some() {
            reads.hung = reads.hung.saturating_add(1);
        }
        reads.under_way = Some((Arc::clone(&started), now + patience(reads.hung)));
        drop(reads);
        if let Some(given_up) = overdue {
            // Those who still wait for it come back here and wait for the new one.
            given_up.end(TokenRefresh::StillReading);
        }
        Ok(started)
    }

    /// Read the source, put what it holds in use and end `read`. What a read gives that was
    /// given up is dropped: a later one may have put a newer token in place.
    fn read_source(&self, read: &Arc<Reading>) {
        let raw = self.source.as_ref().map(|source| {
            catch_unwind(AssertUnwindSafe(source))
                .unwrap_or_else(|_| Err("reading it panicked".into()))
        });
        let outcome = {
            // Both under one hold: whoever is refused from now on finds the new token, or
            // starts a read of its own.
            let mut reads = lock(&self.reading);
            let counts = |(r, _): &(Arc<Reading>, Instant)| Arc::ptr_eq(r, read);
            if !reads.under_way.as_ref().is_some_and(counts) {
                reads.hung = reads.hung.saturating_sub(1);
                return;
            }
            reads.under_way = None;
            match raw {
                None => TokenRefresh::NoSource,
                Some(Err(why)) => TokenRefresh::Failed(why),
                Some(Ok(raw)) => self.put(&raw),
            }
        };
        read.end(outcome);
    }

    /// Use the token in `raw` from now on, if it is one.
    fn put(&self, raw: &str) -> TokenRefresh {
        let fresh = strip_one_newline(raw);
        if fresh.is_empty() || !fresh.bytes().all(|b| b.is_ascii_graphic()) {
            return TokenRefresh::NotAToken;
        }
        let mut current = lock(&self.current);
        if current.same(fresh) {
            return TokenRefresh::Same;
        }
        *current = TokenInUse(Arc::new(Zeroizing::new(fresh.to_owned())));
        TokenRefresh::New
    }
}

/// One request, with the token and the deadline its caller chose.
pub(crate) struct Call<'a> {
    pub(crate) path: Path<'a>,
    /// JSON to `POST`; `None` for a `GET`.
    pub(crate) body: Option<Zeroizing<Vec<u8>>>,
    pub(crate) token: &'a TokenInUse,
    pub(crate) by: Instant,
}

/// What a [`Call`] asks for.
#[derive(Clone, Copy)]
pub(crate) enum Path<'a> {
    /// Under the Transit mount.
    Mount(&'a str),
    /// Under `/v1/`.
    Root(&'a str),
}

/// The connection to one Transit mount: what every request to it needs.
pub struct VaultClient {
    client: reqwest::Client,
    /// `<address>/v1/`.
    root: reqwest::Url,
    /// `<address>/v1/<mount>/`.
    base: reqwest::Url,
    namespace: Option<HeaderValue>,
    tokens: Arc<Tokens>,
}

impl fmt::Debug for VaultClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultClient")
            .field("base", &self.base.as_str())
            .field("token", &format_args!("[redacted]"))
            .finish_non_exhaustive()
    }
}

impl VaultClient {
    /// The client of `c`. Nothing is sent.
    ///
    /// # Errors
    ///
    /// As [`check_address`], [`check_mount`], [`check_namespace`] and [`check_token`]; and when
    /// the HTTP client cannot be built.
    pub fn new(c: VaultClientConfig<'_>) -> Result<Self, VaultConfigError> {
        let at = c.section;
        check_address(at, c.carries, c.address)?;
        check_mount(at, c.mount)?;
        if let Some(ns) = c.namespace {
            check_namespace(at, ns)?;
        }
        let token = check_token(at, &c.token)?;
        let mut builder = attenuo_tls::http_client_builder(attenuo_tls::Peer::KeyService)
            .timeout(c.timeout)
            .connect_timeout(c.timeout)
            .redirect(reqwest::redirect::Policy::none());
        if url_host_is_loopback(c.address) {
            // A loopback Vault (an agent on this host) is never reached through a forward
            // proxy.
            builder = builder.no_proxy();
        }
        if let Some(roots) = c.roots {
            builder = roots
                .into_iter()
                .fold(builder.tls_built_in_root_certs(false), |b, c| {
                    b.add_root_certificate(c)
                });
        }
        let client = builder.build().map_err(|e| {
            VaultConfigError::new(format!(
                "{at}: the HTTP client cannot be built ({})",
                error_chain(&e)
            ))
        })?;
        let url = |segments: &[&str]| {
            let mut url = reqwest::Url::parse(c.address)
                .map_err(|e| VaultConfigError::new(format!("{at} address: {e}")))?;
            url.path_segments_mut()
                .map_err(|()| VaultConfigError::new(format!("{at} address cannot hold a path")))?
                .pop_if_empty()
                .push("v1")
                .extend(segments)
                // A trailing empty segment, so `join` keeps the mount.
                .push("");
            Ok(url)
        };
        let mount: Vec<&str> = c.mount.split('/').collect();
        let namespace = c
            .namespace
            .map(|ns| {
                HeaderValue::from_str(ns).map_err(|e| {
                    VaultConfigError::new(format!("{at} namespace is not a header value: {e}"))
                })
            })
            .transpose()?;
        Ok(Self {
            client,
            root: url(&[])?,
            base: url(&mount)?,
            namespace,
            tokens: Arc::new(Tokens {
                current: Mutex::new(TokenInUse(Arc::new(token))),
                reading: Mutex::default(),
                source: c.read_again,
            }),
        })
    }

    /// The token requests use now. A caller that may have to tell
    /// [`VaultClient::refresh_token`] which token was refused takes it before its request.
    pub fn token(&self) -> TokenInUse {
        self.tokens.current()
    }

    /// Read the token again from its source after Vault refused `refused`, and use what was
    /// read from now on if it is a token. Waits for the read on this thread, until `by`.
    ///
    /// When another token is in use by now, nothing is read. One read runs at a time, on a
    /// thread of its own; calls made while it runs wait for that one. A source that hangs so
    /// costs each call its time until `by`, and holds up no request that does not come here. A
    /// read that has not ended after 30 seconds is given up: the next call starts another, so a
    /// source that works again is read again. The time is twice as long for each given up before
    /// that still hangs, up to 32 minutes, so few threads are held (some fifty for a day).
    pub fn refresh_token(&self, refused: &TokenInUse, by: Instant) -> TokenRefresh {
        loop {
            let told = match self.tokens.read_after(refused) {
                Ok(read) => blocking(|| read.wait(by)),
                Err(answer) => return answer,
            };
            // Before its time that is a read given up for a later one: wait for that one.
            if told != TokenRefresh::StillReading || Instant::now() >= by {
                return told;
            }
        }
    }

    /// [`VaultClient::refresh_token`], waiting in a task.
    pub(crate) async fn refresh_token_in_task(
        &self,
        refused: &TokenInUse,
        by: Instant,
    ) -> TokenRefresh {
        loop {
            let told = match self.tokens.read_after(refused) {
                Ok(read) => read.wait_in_task(by).await,
                Err(answer) => return answer,
            };
            // As in `refresh_token`.
            if told != TokenRefresh::StillReading || Instant::now() >= by {
                return told;
            }
        }
    }

    /// `GET /v1/<mount>/<path>`.
    ///
    /// # Errors
    ///
    /// A [`ClientError`] for every answer that is not a `200`, and for none.
    pub async fn get(&self, path: &str) -> Result<Answer, ClientError> {
        let token = self.token();
        let req = self.request(reqwest::Method::GET, &self.base, path, &token)?;
        send(req, &token).await
    }

    /// `POST /v1/<mount>/<path>` with `body`, which is JSON text. The buffer is zeroed when the
    /// request is done with it; the copies the HTTP and TLS layers make are not.
    ///
    /// # Errors
    ///
    /// As [`VaultClient::get`].
    pub async fn post(&self, path: &str, body: Zeroizing<Vec<u8>>) -> Result<Answer, ClientError> {
        let token = self.token();
        let req = self.request(reqwest::Method::POST, &self.base, path, &token)?;
        send(with_body(req, body), &token).await
    }

    /// Make `call`, ending it at its deadline.
    pub(crate) async fn call(&self, call: Call<'_>) -> Result<Answer, ClientError> {
        let (under, path) = match call.path {
            Path::Mount(p) => (&self.base, p),
            Path::Root(p) => (&self.root, p),
        };
        let method = match call.body {
            Some(_) => reqwest::Method::POST,
            None => reqwest::Method::GET,
        };
        let mut req = self
            .request(method, under, path, call.token)?
            .timeout(call.by.saturating_duration_since(Instant::now()));
        if let Some(body) = call.body {
            req = with_body(req, body);
        }
        send(req, call.token).await
    }

    fn request(
        &self,
        method: reqwest::Method,
        under: &reqwest::Url,
        path: &str,
        token: &TokenInUse,
    ) -> Result<reqwest::RequestBuilder, ClientError> {
        let url = under.join(path).map_err(|e| {
            ClientError::new(ClientErrorKind::BadResponse, format!("request URL: {e}"))
        })?;
        let mut token = HeaderValue::from_str(&token.0).map_err(|_| {
            ClientError::new(
                ClientErrorKind::Denied,
                "the Vault token is not a header value",
            )
        })?;
        token.set_sensitive(true);
        // `X-Vault-Request` is what a Vault Agent or Proxy listener with
        // `require_request_header` asks for; Vault itself ignores it.
        let mut req = self
            .client
            .request(method, url)
            .header("X-Vault-Token", token)
            .header("X-Vault-Request", "true");
        if let Some(ns) = &self.namespace {
            req = req.header("X-Vault-Namespace", ns.clone());
        }
        Ok(req)
    }
}

fn with_body(req: reqwest::RequestBuilder, body: Zeroizing<Vec<u8>>) -> reqwest::RequestBuilder {
    req.header(CONTENT_TYPE, "application/json")
        .body(bytes::Bytes::from_owner(body))
}

/// Send `req`, which holds `token`, and read the answer. No error repeats the token.
async fn send(req: reqwest::RequestBuilder, token: &TokenInUse) -> Result<Answer, ClientError> {
    answer(req).await.map_err(|e| e.without(&[&token.0]))
}

/// Send `req` and read the answer, mapping every failure to a [`ClientError`].
async fn answer(req: reqwest::RequestBuilder) -> Result<Answer, ClientError> {
    use ClientErrorKind as Kind;
    let mut resp = req.send().await.map_err(|e| {
        let kind = if e.is_timeout() {
            Kind::Timeout
        } else {
            Kind::Unavailable
        };
        ClientError::new(
            kind,
            format!("request failed: {}", error_chain(&e.without_url())),
        )
    })?;
    let status = resp.status();
    if status.is_redirection() {
        // A standby node answers so, naming the active one. Redirects are not followed: the
        // token would go wherever `Location` says.
        let target = resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|l| reqwest::Url::parse(l).ok())
            .map(|u| {
                let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
                format!(" to {}://{}{port}", u.scheme(), u.host_str().unwrap_or("?"))
            })
            .unwrap_or_default();
        return Err(ClientError {
            status: Some(status.as_u16()),
            ..ClientError::new(
                Kind::Unavailable,
                format!(
                    "HTTP {}: Vault redirected{target}, as a standby node does; redirects are \
                     not followed, so set address to the active node or to a load balancer that \
                     sends requests to it",
                    status.as_u16()
                ),
            )
        });
    }
    // Room for a usual answer at once, so that one which holds a key is not left behind in a
    // smaller buffer that was outgrown; past it, each larger buffer is filled and the old one
    // zeroed.
    let mut body = Zeroizing::new(Vec::with_capacity(4096));
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if body.len() + chunk.len() > MAX_BODY_BYTES {
                    return Err(ClientError::new(
                        Kind::BadResponse,
                        "the answer is larger than 256 KiB",
                    ));
                }
                if body.len() + chunk.len() > body.capacity() {
                    let mut larger = Zeroizing::new(Vec::with_capacity(MAX_BODY_BYTES));
                    larger.extend_from_slice(&body);
                    body = larger;
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                let kind = if e.is_timeout() {
                    Kind::Timeout
                } else {
                    Kind::Unavailable
                };
                return Err(ClientError::new(kind, "the answer was cut off"));
            }
        }
    }
    let kind = match status.as_u16() {
        200 => return Ok(Answer(body)),
        401 | 403 => Kind::Denied,
        429 => Kind::RateLimited,
        // A node that does not have the needed data yet (412), and what Vault's health check
        // answers on a disaster recovery secondary (472) and a performance standby (473): the
        // same request may be served later, or by another node.
        412 | 472 | 473 | 500..=599 => Kind::Unavailable,
        _ => Kind::BadResponse,
    };
    // Vault's `errors` are fixed words of its own ("permission denied"); they hold no token.
    // Still text from the network: cut and cleaned before it reaches a log line, an answer or
    // an audit record ([`error_list`], [`join_errors`]).
    let list = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| error_list(&v))
        .unwrap_or_default();
    Err(ClientError {
        kind,
        status: Some(status.as_u16()),
        detail: format!("HTTP {}: {}", status.as_u16(), join_errors(&list.strings)),
        errors: list.vaults_form.then_some(list.strings),
    })
}

/// The `errors` list of an answer.
#[derive(Debug, Default, PartialEq, Eq)]
struct ErrorList {
    /// Its strings, for the text of an error.
    strings: Vec<String>,
    /// Whether it holds nothing but strings, as Vault's own always does. Only then does it say
    /// anything of the key: a proxy's `[{"status":"404"}]` is not Vault's empty list.
    vaults_form: bool,
}

/// The `errors` of a Vault answer: control characters (a newline, an escape sequence)
/// each become a space, and each string is cut at [`MAX_ERROR_CHARS`], with `...` where it was
/// cut. `None` when the answer has no `errors` list.
fn error_list(doc: &Value) -> Option<ErrorList> {
    let clean = |s: &str| -> String {
        let mut out: String = s
            .chars()
            .take(MAX_ERROR_CHARS)
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        if s.chars().count() > MAX_ERROR_CHARS {
            out.push_str("...");
        }
        out
    };
    let list = doc.get("errors")?.as_array()?;
    Some(ErrorList {
        strings: list.iter().filter_map(Value::as_str).map(clean).collect(),
        vaults_form: list.iter().all(Value::is_string),
    })
}

/// `errors` joined with `; ` and cut at [`MAX_ERRORS_CHARS`], with `...` if it was cut.
fn join_errors(errors: &[String]) -> String {
    let joined = errors.join("; ");
    if joined.chars().count() <= MAX_ERRORS_CHARS {
        return joined;
    }
    let mut cut: String = joined.chars().take(MAX_ERRORS_CHARS).collect();
    cut.push_str("...");
    cut
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc::{channel, Sender};

    fn vault_errors(doc: &Value) -> String {
        join_errors(&error_list(doc).unwrap_or_default().strings)
    }

    /// Vault's `errors` reach a log line, an answer and an audit record only cut and without
    /// control characters.
    #[test]
    fn vault_errors_are_cut_and_cleaned() {
        let doc = json!({"errors": ["permission denied", "line\nbreak\u{1b}[31m"]});
        assert_eq!(vault_errors(&doc), "permission denied; line break [31m");
        let long = "x".repeat(300);
        let one = vault_errors(&json!({"errors": [long]}));
        assert_eq!(one, format!("{}...", "x".repeat(MAX_ERROR_CHARS)));
        let many: Vec<String> = (0..10).map(|_| "y".repeat(150)).collect();
        let all = vault_errors(&json!({ "errors": many }));
        assert_eq!(all.chars().count(), MAX_ERRORS_CHARS + 3, "{all}");
        assert!(all.ends_with("..."));
        assert!(!all.chars().any(char::is_control));
        assert_eq!(vault_errors(&json!({"errors": "not a list"})), "");
        assert_eq!(vault_errors(&json!({})), "");
        assert_eq!(error_list(&json!({})), None);
    }

    /// The text shows the strings of any list; only a list of nothing but strings is Vault's.
    #[test]
    fn a_list_with_anything_but_strings_is_not_vaults() {
        for (errors, shown, vaults) in [
            (json!([]), "", true),
            (json!(["a", "b"]), "a; b", true),
            (json!([{"status": "404"}]), "", false),
            (json!([5]), "", false),
            (json!([{}]), "", false),
            (json!([null]), "", false),
            (json!(["a", {"status": "404"}, "b"]), "a; b", false),
        ] {
            let list = error_list(&json!({ "errors": errors })).unwrap();
            assert_eq!(list.vaults_form, vaults, "{errors}");
            assert_eq!(join_errors(&list.strings), shown, "{errors}");
        }
    }

    #[test]
    fn an_answer_that_repeats_the_request_is_not_quoted() {
        let secret = "k".repeat(43);
        let error = |text: &str| ClientError {
            kind: ClientErrorKind::BadResponse,
            status: Some(400),
            errors: Some(vec![text.to_owned()]),
            detail: format!("HTTP 400: {text}"),
        };
        let e = error(&format!("bad plaintext {secret}")).without(&[&secret]);
        assert!(!format!("{e:?} {e}").contains("kkkk"), "{e:?}");
        assert!(e.detail().starts_with("HTTP 400"));
        let plain = error("encryption key not found");
        assert_eq!(plain.clone().without(&[&secret, "", "short"]), plain);
        // A short one is looked for whole: `encryption` is, and `encryption keys` is not.
        let e = plain.clone().without(&["encryption"]);
        assert!(!format!("{e:?} {e}").contains("encryption"), "{e:?}");
        assert_eq!(plain.clone().without(&["encryption keys"]), plain);
        // An error with no status quotes no answer.
        let unanswered = ClientError::new(ClientErrorKind::Unavailable, "request failed: reset");
        assert_eq!(unanswered.clone().without(&["reset"]), unanswered);
    }

    fn config<'a>(address: &'a str, token: &str) -> VaultClientConfig<'a> {
        VaultClientConfig {
            section: "[test.vault]",
            carries: "every test",
            address,
            mount: "team/transit",
            namespace: None,
            timeout: Duration::from_secs(1),
            roots: None,
            token: Zeroizing::new(token.to_owned()),
            read_again: None,
        }
    }

    /// The constructor holds the rules itself, so no caller can forget them.
    #[test]
    fn a_client_is_not_built_for_a_refused_setting() {
        let token = "t".repeat(24);
        let ok = VaultClient::new(config("https://vault.example:8200", &token)).unwrap();
        assert_eq!(
            ok.base.as_str(),
            "https://vault.example:8200/v1/team/transit/"
        );
        assert_eq!(ok.root.as_str(), "https://vault.example:8200/v1/");
        assert!(!format!("{ok:?}").contains(&token));
        for (address, want) in [
            ("http://vault.example:8200", "cleartext"),
            ("http://localhost:8200", "cleartext"),
            ("https://user:pw@vault.example", "user info"),
            ("https://vault.example/v1", "no path"),
            ("ftp://vault.example", "https://"),
        ] {
            let e = VaultClient::new(config(address, &token)).unwrap_err();
            assert!(e.to_string().starts_with("[test.vault] address"), "{e}");
            assert!(e.to_string().contains(want), "{address}: {e}");
        }
        for mount in ["", "a//b", "../x", "/transit"] {
            let mut c = config("https://vault.example", &token);
            c.mount = mount;
            assert!(VaultClient::new(c).is_err(), "{mount}");
        }
        let mut c = config("https://vault.example", &token);
        c.namespace = Some("team a");
        assert!(VaultClient::new(c).is_err());
        let spaced = format!("{token} x");
        let e = VaultClient::new(config("https://vault.example", &spaced)).unwrap_err();
        assert!(!e.to_string().contains(&token), "{e}");
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(20)
    }

    #[test]
    fn a_token_is_read_again_from_its_source() {
        let (one, two) = ("a".repeat(24), "b".repeat(24));
        let answer = Arc::new(Mutex::new(Ok(format!("{one}\n"))));
        let mut c = config("https://vault.example", &one);
        let source = Arc::clone(&answer);
        c.read_again = Some(Box::new(move || {
            source.lock().unwrap().clone().map(Zeroizing::new)
        }));
        let client = VaultClient::new(c).unwrap();
        let used = client.token();
        let read = || client.refresh_token(&used, soon());
        assert_eq!(read(), TokenRefresh::Same);
        assert!(client.token().same(&used.0));
        for bad in ["", "\n", "two words"] {
            *answer.lock().unwrap() = Ok(bad.to_owned());
            assert_eq!(read(), TokenRefresh::NotAToken, "{bad:?}");
        }
        *answer.lock().unwrap() = Err("no file".to_owned());
        assert_eq!(read(), TokenRefresh::Failed("no file".into()));
        assert!(client.token().same(&used.0));
        *answer.lock().unwrap() = Ok(two.clone());
        assert_eq!(read(), TokenRefresh::New);
        assert!(client.token().same(&two));
        assert!(!format!("{:?}", client.token()).contains(&two));

        let fixed = VaultClient::new(config("https://vault.example", &one)).unwrap();
        assert_eq!(
            fixed.refresh_token(&fixed.token(), soon()),
            TokenRefresh::NoSource
        );
    }

    /// A client whose source gives what the test sends, one text for each read, and the count
    /// of the reads begun.
    fn told_what_it_reads(token: &str) -> (VaultClient, Sender<String>, Arc<AtomicUsize>) {
        let (tell, told) = channel::<String>();
        let (told, reads) = (Mutex::new(told), Arc::new(AtomicUsize::new(0)));
        let mut c = config("https://vault.example", token);
        let begun = Arc::clone(&reads);
        c.read_again = Some(Box::new(move || {
            begun.fetch_add(1, Ordering::SeqCst);
            let told = told.lock().unwrap().recv();
            told.map(Zeroizing::new)
                .map_err(|_| "the test ended".into())
        }));
        (VaultClient::new(c).unwrap(), tell, reads)
    }

    /// Two calls refused with the token that was replaced: the second is told of the new token
    /// and nothing is read for it.
    #[test]
    fn a_token_replaced_already_is_not_read_again() {
        let (old, new) = ("a".repeat(24), "b".repeat(24));
        let (client, tell, reads) = told_what_it_reads(&old);
        let refused = client.token();
        tell.send(new.clone()).unwrap();
        assert_eq!(client.refresh_token(&refused, soon()), TokenRefresh::New);
        assert_eq!(
            client.refresh_token(&refused, soon()),
            TokenRefresh::Replaced
        );
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        // The new token refused: that is a read.
        tell.send(new).unwrap();
        assert_eq!(
            client.refresh_token(&client.token(), soon()),
            TokenRefresh::Same
        );
        assert_eq!(reads.load(Ordering::SeqCst), 2);
    }

    /// A source that hangs costs each call its own time and one thread in all. What it gives
    /// in the end is used.
    #[test]
    fn a_read_that_hangs_is_not_started_twice() {
        let (old, new) = ("a".repeat(24), "b".repeat(24));
        let (client, tell, reads) = told_what_it_reads(&old);
        let refused = client.token();
        for _ in 0..5 {
            let by = Instant::now() + Duration::from_millis(5);
            assert_eq!(
                client.refresh_token(&refused, by),
                TokenRefresh::StillReading
            );
        }
        // The token in use is there for the taking meanwhile.
        assert!(client.token().is(&refused));
        std::thread::scope(|s| {
            let calls: Vec<_> = (0..8)
                .map(|_| s.spawn(|| client.refresh_token(&refused, soon())))
                .collect();
            tell.send(new.clone()).unwrap();
            let told: Vec<_> = calls.into_iter().map(|c| c.join().unwrap()).collect();
            let new = told.iter().filter(|t| **t == TokenRefresh::New).count();
            assert!(new <= 1, "a new token is told of once: {told:?}");
            let replaced = |t: &&TokenRefresh| **t == TokenRefresh::Replaced;
            assert_eq!(told.iter().filter(replaced).count(), 8 - new, "{told:?}");
        });
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        assert!(client.token().same(&new));
    }

    /// Wait until `what` holds.
    fn wait_until(what: impl Fn() -> bool) {
        let by = soon();
        while !what() {
            assert!(Instant::now() < by, "it never came to that");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Say that the read under way began so long ago that it is given up.
    fn make_overdue(client: &VaultClient) {
        let mut reads = lock(&client.tokens.reading);
        let (_, until) = reads.under_way.as_mut().expect("a read is under way");
        *until = Instant::now();
    }

    /// The reads given up that still hang.
    fn hung(client: &VaultClient) -> u32 {
        lock(&client.tokens.reading).hung
    }

    /// A read that never ends (its mount went away) is given up, and the next refused call
    /// reads again. Who still waits for the first one gets what the second one gives, and what
    /// the first one gives if it ends after all is not used.
    #[test]
    fn a_read_that_never_ends_is_given_up_for_another() {
        let (old, stale, new) = ("a".repeat(24), "c".repeat(24), "b".repeat(24));
        let reads = Arc::new(AtomicUsize::new(0));
        let (release, released) = channel::<()>();
        let released = Mutex::new(released);
        let mut c = config("https://vault.example", &old);
        let (begun, late, fresh) = (Arc::clone(&reads), stale, new.clone());
        c.read_again = Some(Box::new(move || {
            if begun.fetch_add(1, Ordering::SeqCst) > 0 {
                return Ok(Zeroizing::new(fresh.clone()));
            }
            let _ = released.lock().unwrap().recv();
            Ok(Zeroizing::new(late.clone()))
        }));
        let client = VaultClient::new(c).unwrap();
        let refused = client.token();
        let long = soon();
        std::thread::scope(|s| {
            let first = s.spawn(|| client.refresh_token(&refused, long));
            let task = s.spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(client.refresh_token_in_task(&refused, long))
            });
            wait_until(|| reads.load(Ordering::SeqCst) == 1);
            make_overdue(&client);
            let told = [
                client.refresh_token(&refused, soon()),
                first.join().unwrap(),
                task.join().unwrap(),
            ];
            for t in &told {
                assert!(
                    matches!(t, TokenRefresh::New | TokenRefresh::Replaced),
                    "{told:?}"
                );
            }
        });
        assert_eq!(reads.load(Ordering::SeqCst), 2);
        assert!(client.token().same(&new));
        assert_eq!(hung(&client), 1);

        release.send(()).unwrap();
        wait_until(|| hung(&client) == 0);
        assert!(client.token().same(&new), "the older token is not put back");
    }

    /// Each read given up that still hangs gives the next one twice the time, so a source that
    /// hangs for a day keeps some fifty threads and not one for each refused call, also when it
    /// fails or answers between. A read that ends no longer counts.
    #[test]
    fn each_read_that_hangs_gives_the_next_more_time() {
        let secs: Vec<u64> = (0..9).map(|n| patience(n).as_secs()).collect();
        assert_eq!(secs, [30, 60, 120, 240, 480, 960, 1920, 1920, 1920]);
        assert_eq!(patience(u32::MAX).as_secs(), 1920);

        // A read hangs until it is told, or fails at once when the test says so.
        let (tell, told) = channel::<()>();
        let (told, begun) = (Mutex::new(told), Arc::new(AtomicUsize::new(0)));
        let fails = Arc::new(AtomicBool::new(false));
        let mut c = config("https://vault.example", &"a".repeat(24));
        let (count, fail) = (Arc::clone(&begun), Arc::clone(&fails));
        c.read_again = Some(Box::new(move || {
            // Looked at before the read is counted: the test changes it once it is.
            let hangs = !fail.load(Ordering::SeqCst);
            count.fetch_add(1, Ordering::SeqCst);
            if hangs {
                let _ = told.lock().unwrap().recv();
            }
            Err("no file".into())
        }));
        let client = VaultClient::new(c).unwrap();
        let refused = client.token();
        let ask = |by| client.refresh_token(&refused, by);
        let short = || Instant::now() + Duration::from_millis(5);
        let given = |began: Instant| {
            let reads = lock(&client.tokens.reading);
            reads.under_way.as_ref().unwrap().1.duration_since(began)
        };
        for n in 0..3u32 {
            let began = Instant::now();
            for _ in 0..2 {
                // The second time the read under way is joined.
                assert_eq!(ask(short()), TokenRefresh::StillReading);
            }
            assert_eq!(hung(&client), n);
            assert!(given(began) >= patience(n), "read {n}");
            wait_until(|| begun.load(Ordering::SeqCst) == n as usize + 1);
            make_overdue(&client);
        }
        // One that fails at once takes nothing from the count.
        fails.store(true, Ordering::SeqCst);
        assert_eq!(ask(soon()), TokenRefresh::Failed("no file".into()));
        assert_eq!(hung(&client), 3);
        fails.store(false, Ordering::SeqCst);
        let began = Instant::now();
        assert_eq!(ask(short()), TokenRefresh::StillReading);
        assert!(given(began) >= patience(3));
        // All of them end.
        for _ in 0..4 {
            tell.send(()).unwrap();
        }
        wait_until(|| {
            let reads = lock(&client.tokens.reading);
            reads.hung == 0 && reads.under_way.is_none()
        });
    }

    /// Those who wait for a read go on as soon as it ends, on a thread and in a task: a
    /// signature or an unwrap does not wait out its time for a token that is there.
    #[test]
    fn the_end_of_a_read_wakes_those_who_wait() {
        let long = || Instant::now() + Duration::from_secs(600);
        let refresh_when_told = |in_task: bool| {
            let (client, tell, _reads) = told_what_it_reads(&"a".repeat(24));
            let (done, is_done) = channel();
            std::thread::spawn(move || {
                let refused = client.token();
                let told = if in_task {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(client.refresh_token_in_task(&refused, long()))
                } else {
                    client.refresh_token(&refused, long())
                };
                let _ = done.send(told);
            });
            // Long enough that the call is waiting by then; if it is not, the test is weaker
            // that time and does not fail.
            std::thread::sleep(Duration::from_millis(200));
            tell.send("b".repeat(24)).unwrap();
            is_done.recv_timeout(Duration::from_secs(60))
        };
        for in_task in [false, true] {
            assert_eq!(
                refresh_when_told(in_task),
                Ok(TokenRefresh::New),
                "in a task: {in_task}"
            );
        }
    }

    /// The wait of a call that comes from a worker of a runtime leaves the worker's other tasks
    /// to run.
    #[test]
    fn a_wait_for_a_read_does_not_hold_the_runtimes_worker() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (client, tell, reads) = told_what_it_reads(&"a".repeat(24));
        let told = runtime.block_on(async move {
            let waits = tokio::spawn(async move {
                let refused = client.token();
                client.refresh_token(&refused, Instant::now() + Duration::from_secs(60))
            });
            // The one worker is in the call above once its read has begun.
            while reads.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            tokio::spawn(async move { tell.send("b".repeat(24)).unwrap() })
                .await
                .unwrap();
            waits.await.unwrap()
        });
        assert_eq!(told, TokenRefresh::New);
    }

    /// A read that panics ends too, and the next one is made.
    #[test]
    fn a_read_that_panics_strands_nobody() {
        let mut c = config("https://vault.example", &"a".repeat(24));
        c.read_again = Some(Box::new(|| panic!("told to")));
        let client = VaultClient::new(c).unwrap();
        for _ in 0..2 {
            assert_eq!(
                client.refresh_token(&client.token(), soon()),
                TokenRefresh::Failed("reading it panicked".into())
            );
        }
    }

    /// What an older read gives never takes the place of what a later one gave: a read starts
    /// only after the one before it has ended or was given up, and the token read last is used.
    #[test]
    fn an_older_read_does_not_put_an_old_token_back() {
        let (first, old, new) = ("c".repeat(24), "a".repeat(24), "b".repeat(24));
        let (client, tell, reads) = told_what_it_reads(&first);
        let refused = client.token();
        std::thread::scope(|s| {
            // Both are refused with the first token, and the source holds the old one.
            let slow = s.spawn(|| client.refresh_token(&refused, soon()));
            let other = s.spawn(|| client.refresh_token(&refused, soon()));
            while reads.load(Ordering::SeqCst) == 0 {
                std::thread::yield_now();
            }
            tell.send(old.clone()).unwrap();
            for call in [slow, other] {
                let told = call.join().unwrap();
                assert!(matches!(told, TokenRefresh::New | TokenRefresh::Replaced));
            }
        });
        assert!(client.token().same(&old));
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        // The old one is refused as well, and the source holds the new one by now.
        let refused = client.token();
        tell.send(new.clone()).unwrap();
        assert_eq!(client.refresh_token(&refused, soon()), TokenRefresh::New);
        assert!(client.token().same(&new), "the token read last is used");
    }
}
