//! Temporary credentials of a cloud signer, kept fresh (ADR-0041 section 4): one [`Provider`]
//! per configured connection, whatever the credentials are. The AWS ones come from
//! [`super::aws::creds`], the Google Cloud access token from [`super::gcp::token`].
//!
//! **One refresh at a time.** A provider runs one thread, and only that thread asks for
//! credentials: at two thirds of their lifetime, and when a caller needs new ones
//! ([`Provider::credentials`] once they have expired, [`Provider::refresh`] once the key service
//! refused them). Callers wait for the refresh in progress and share its outcome. A refresh
//! that fails leaves the credentials in use until they expire, and is tried again after 1 s,
//! then after twice as long each time, up to 60 s. However many callers there are and however
//! short the credentials live, a refresh starts 1 s after the end of the one before it at the
//! earliest.
//!
//! **What it never does**: put a token or a secret in a message, a log line or a `Debug`; or
//! hand out expired credentials.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use tokio::sync::{mpsc, watch};

use super::http::{Answer, HttpError};

/// Within this of their expiry, credentials are [`CredentialStatus::Expiring`].
pub const EXPIRING_WITHIN: Duration = Duration::from_secs(5 * 60);

/// Tries of the first refresh, at start, while it fails in a way that may pass.
const START_ATTEMPTS: u32 = 3;
/// The shortest time between the end of one refresh and the start of the next, and the first
/// pause after a failed one.
const MIN_PAUSE: Duration = Duration::from_secs(1);
/// The longest pause after a failed refresh.
const MAX_PAUSE: Duration = Duration::from_secs(60);
/// Credentials are refreshed at least this often, whatever expiry the answer gives.
const MAX_AGE: Duration = Duration::from_secs(12 * 60 * 60);
/// The longest sleep of the thread, so that a wall clock set forward is noticed.
const MAX_SLEEP: Duration = Duration::from_secs(30);

/// What `/readyz` shows as `checks.signer_credentials`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialStatus {
    /// Valid for more than [`EXPIRING_WITHIN`], or without an expiry.
    Ok,
    /// Valid, and within [`EXPIRING_WITHIN`] of their expiry: the refreshes since two thirds of
    /// the lifetime failed, or the source hands out credentials that short. Google's metadata
    /// server does for a few minutes of each token's life ([`super::gcp::token`]).
    Expiring,
    /// Expired: nothing can be signed.
    Failing,
}

impl CredentialStatus {
    /// `ok`, `expiring` or `failing`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Expiring => "expiring",
            Self::Failing => "failing",
        }
    }

    fn of(expires: Option<SystemTime>, now: SystemTime) -> Self {
        match expires.map(|e| e.duration_since(now).unwrap_or_default()) {
            None => Self::Ok,
            Some(Duration::ZERO) => Self::Failing,
            Some(left) if left <= EXPIRING_WITHIN => Self::Expiring,
            Some(_) => Self::Ok,
        }
    }
}

/// The kind of a [`CredentialError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialErrorKind {
    /// The endpoint cannot be reached, or answers that it cannot serve now.
    Unavailable,
    /// No answer in time.
    Timeout,
    /// The endpoint refused the token or the role.
    Denied,
    /// The answer is not one that holds usable credentials.
    BadAnswer,
    /// A file cannot be read or does not hold what it should.
    File,
    /// The last refresh gave credentials that have expired since, and it is too soon for
    /// another one.
    Expired,
}

/// Why there are no credentials. Its text holds no token and no secret, and of an answer only
/// its status, STS's error code, and the scheme, host and port a redirect names.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{detail}")]
pub struct CredentialError {
    /// The kind.
    pub kind: CredentialErrorKind,
    /// What happened.
    pub detail: String,
}

impl CredentialError {
    pub(crate) fn new(kind: CredentialErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }

    fn is_transient(&self) -> bool {
        matches!(
            self.kind,
            CredentialErrorKind::Unavailable | CredentialErrorKind::Timeout
        )
    }
}

/// Credentials and when they expire.
pub(crate) struct Issued<T> {
    pub(crate) creds: Arc<T>,
    pub(crate) expires: Option<SystemTime>,
}

impl<T> Issued<T> {
    /// Credentials that expire at `expires`, which has not passed.
    ///
    /// # Errors
    ///
    /// It has.
    pub(crate) fn until(creds: T, expires: SystemTime) -> Result<Self, String> {
        if expires <= SystemTime::now() {
            return Err(
                "the credentials have already expired (or this host's clock is wrong)".into(),
            );
        }
        Ok(Self {
            creds: Arc::new(creds),
            expires: Some(expires),
        })
    }

    fn is_valid(&self) -> bool {
        self.expires.is_none_or(|e| SystemTime::now() < e)
    }
}

/// Where the credentials of one connection come from. Only the refresh thread asks it.
pub(crate) trait Source: Send + 'static {
    /// The credentials it gives. Its `Debug`, if any, shows no secret.
    type Creds: Send + Sync + 'static;

    /// The name of the refresh thread.
    const THREAD: &'static str;

    /// The value of the `credentials` key.
    fn name(&self) -> &'static str;

    /// Get credentials once. `first`: this is the first try at start.
    async fn fetch(&self, first: bool) -> Result<Issued<Self::Creds>, CredentialError>;

    /// Whether `new` are `old` once more. A refresh that gives the same ones leaves the value
    /// in use in place, so that a caller whose credentials were refused sees that it got no
    /// others ([`Provider::refresh`]).
    fn is_same(&self, _old: &Self::Creds, _new: &Self::Creds) -> bool {
        false
    }
}

/// The first credentials: tried again while the failure may pass.
async fn fetch_first<S: Source>(source: &S) -> Result<Issued<S::Creds>, CredentialError> {
    let mut tries = 1;
    loop {
        match source.fetch(tries == 1).await {
            Err(e) if e.is_transient() && tries < START_ATTEMPTS => {
                tries += 1;
                tokio::time::sleep(MIN_PAUSE / 4).await;
            }
            other => return other,
        }
    }
}

/// What the callers and the refresh thread share.
struct State<T> {
    current: Issued<T>,
    /// The error of the last refresh, when it failed.
    last_error: Option<CredentialError>,
    /// When the last refresh ended.
    ended: Instant,
}

impl<T> State<T> {
    /// What the last refresh gave. Never expired credentials.
    fn outcome(&self) -> Result<Arc<T>, CredentialError> {
        match &self.last_error {
            Some(e) => Err(e.clone()),
            None if self.current.is_valid() => Ok(Arc::clone(&self.current.creds)),
            None => Err(CredentialError::new(
                CredentialErrorKind::Expired,
                "the credentials of the last refresh have expired, and it is too soon for \
                 another one",
            )),
        }
    }
}

/// What a caller finds: its answer, or the count of refreshes that have ended, to wait for the
/// next one.
enum Look<T> {
    Answer(Result<Arc<T>, CredentialError>),
    Wait(u64),
}

/// The work of the refresh thread.
type Job = Box<dyn FnOnce() + Send>;

/// The credentials of one configured connection, kept fresh by a thread of its own. Shared by
/// every signer on the connection. The thread ends when the provider is dropped. Made by the
/// `connect` of its credentials: [`CredentialProvider`](super::aws::creds::CredentialProvider)
/// or [`TokenProvider`](super::gcp::token::TokenProvider).
pub struct Provider<T> {
    section: &'static str,
    source: &'static str,
    state: Arc<Mutex<State<T>>>,
    /// Asks the thread for a refresh, naming the count of [`done`](Self::done) the caller saw.
    demand: mpsc::UnboundedSender<u64>,
    /// How many refreshes have ended. Counted, and read to wait for the next one, with `state`
    /// locked.
    done: watch::Receiver<u64>,
}

impl<T> std::fmt::Debug for Provider<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialProvider")
            .field("section", &self.section)
            .field("source", &self.source)
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl<T: Send + Sync + 'static> Provider<T> {
    /// Get the first credentials from `source` (up to three tries while its endpoint cannot be
    /// reached), then keep them fresh on a thread. `timeout` bounds one request of the source.
    /// Blocks; it may be called inside a runtime.
    ///
    /// # Errors
    ///
    /// The reason there are no credentials. The message starts with the section and holds no
    /// token or secret.
    pub(crate) fn start<S: Source<Creds = T>>(
        section: &'static str,
        timeout: Duration,
        source: S,
    ) -> anyhow::Result<Arc<Self>> {
        Self::start_on(section, timeout, source, |job| {
            std::thread::Builder::new()
                .name(S::THREAD.into())
                .spawn(job)
                .map(drop)
        })
    }

    /// [`start`](Self::start), with the refresh thread started by `spawn`.
    fn start_on<S: Source<Creds = T>>(
        section: &'static str,
        timeout: Duration,
        source: S,
        spawn: impl FnOnce(Job) -> std::io::Result<()>,
    ) -> anyhow::Result<Arc<Self>> {
        let name = source.name();
        let (first_tx, first_rx) = std::sync::mpsc::sync_channel(1);
        let (demand, demands) = mpsc::unbounded_channel();
        let (done_tx, done) = watch::channel(0);
        spawn(Box::new(move || {
            // Built on this thread: one built by the caller would be dropped there when the
            // thread cannot start, and a runtime dropped inside another one panics.
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(e) => {
                    let _ = first_tx.send(Err(CredentialError::new(
                        CredentialErrorKind::Unavailable,
                        format!("the refresh thread has no runtime: {e}"),
                    )));
                    return;
                }
            };
            runtime.block_on(async move {
                let first = match fetch_first(&source).await {
                    Ok(first) => first,
                    Err(e) => {
                        let _ = first_tx.send(Err(e));
                        return;
                    }
                };
                let due = Due::after(first.expires);
                let state = Arc::new(Mutex::new(State {
                    current: first,
                    last_error: None,
                    ended: Instant::now(),
                }));
                if first_tx.send(Ok(Arc::clone(&state))).is_err() {
                    return;
                }
                Refresher {
                    section,
                    source,
                    state,
                    done: done_tx,
                }
                .run(demands, due)
                .await;
            });
        }))
        .map_err(|e| {
            anyhow::anyhow!("{section} credentials ({name}): the refresh thread cannot start: {e}")
        })?;
        // The client bounds each request; this is the backstop.
        let bound = (timeout + 2 * MIN_PAUSE) * START_ATTEMPTS;
        let wait = move || first_rx.recv_timeout(bound);
        let first = match tokio::runtime::Handle::try_current() {
            Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(wait)
            }
            _ => wait(),
        };
        let state = first
            .map_err(|_| anyhow::anyhow!("{section} credentials ({name}): no answer in time"))?
            .map_err(|e| anyhow::anyhow!("{section} credentials ({name}): {e}"))?;
        Ok(Arc::new(Self {
            section,
            source: name,
            state,
            demand,
            done,
        }))
    }
}

impl<T> Provider<T> {
    /// The credentials to sign with now. They are returned at once while they are valid; when
    /// they have expired, this waits for a refresh, or fails at once when the last one ended
    /// less than 1 s ago. The caller bounds its wait, and may drop this future at any time.
    ///
    /// # Errors
    ///
    /// The credentials have expired, and the refresh failed or gave others that have expired
    /// too.
    pub async fn credentials(&self) -> Result<Arc<T>, CredentialError> {
        self.valid(None).await
    }

    /// New credentials in place of `refused`, which the key service refused. When others are
    /// already in use, those; otherwise this waits for a refresh. Callers that ask together
    /// share one refresh.
    ///
    /// The answer is `refused` itself ([`Arc::ptr_eq`]) when the last refresh ended less than
    /// 1 s ago and gave these (a refusal of credentials that new is not about their age), or
    /// when a source that hands out the same ones again did so now. Asking the key service
    /// again with them is no use.
    ///
    /// # Errors
    ///
    /// The refresh failed, or gave credentials that have expired since.
    pub async fn refresh(&self, refused: &Arc<T>) -> Result<Arc<T>, CredentialError> {
        self.valid(Some(refused)).await
    }

    /// Valid credentials other than `refused`, or the outcome of a refresh.
    async fn valid(&self, refused: Option<&Arc<T>>) -> Result<Arc<T>, CredentialError> {
        match self.look(refused) {
            Look::Answer(answer) => answer,
            Look::Wait(seen) => self.refreshed(seen).await,
        }
    }

    fn look(&self, refused: Option<&Arc<T>>) -> Look<T> {
        let state = lock(&self.state);
        let current = &state.current;
        if current.is_valid() && !refused.is_some_and(|r| Arc::ptr_eq(r, &current.creds)) {
            return Look::Answer(Ok(Arc::clone(&current.creds)));
        }
        // Whatever the last refresh gave: callers do not ask for more than one a second.
        if state.ended.elapsed() < MIN_PAUSE {
            return Look::Answer(state.outcome());
        }
        // Read before the lock goes: a refresh that ends after this look is counted above it,
        // so the caller takes its outcome and does not ask for another one.
        Look::Wait(*self.done.borrow())
    }

    /// Wait for the first refresh to end after the count was `seen` (the one in progress, or
    /// one that starts now), and its outcome.
    async fn refreshed(&self, seen: u64) -> Result<Arc<T>, CredentialError> {
        let stopped = || {
            CredentialError::new(
                CredentialErrorKind::Unavailable,
                "the credential refresh thread has stopped",
            )
        };
        let mut done = self.done.clone();
        self.demand.send(seen).map_err(|_| stopped())?;
        done.wait_for(|n| *n > seen).await.map_err(|_| stopped())?;
        lock(&self.state).outcome()
    }

    /// Whether the credentials are valid, and for long enough. Reads memory only.
    pub fn status(&self) -> CredentialStatus {
        CredentialStatus::of(lock(&self.state).current.expires, SystemTime::now())
    }

    /// The source's name, for logs: the value of the `credentials` key.
    pub fn source(&self) -> &'static str {
        self.source
    }
}

fn lock<T>(state: &Mutex<State<T>>) -> MutexGuard<'_, State<T>> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// When the next refresh is due, on both clocks: the monotonic one stands still while a host
/// is suspended, and the wall clock can be set back.
#[derive(Debug, Clone, Copy)]
struct Due {
    mono: Instant,
    wall: SystemTime,
}

impl Due {
    fn in_(pause: Duration) -> Self {
        Self {
            mono: Instant::now() + pause,
            wall: SystemTime::now() + pause,
        }
    }

    /// The refresh of credentials just received; none for those without an expiry.
    fn after(expires: Option<SystemTime>) -> Option<Self> {
        expires.map(|e| Self::in_(refresh_after(e, SystemTime::now())))
    }

    fn left(self) -> Duration {
        let mono = self.mono.saturating_duration_since(Instant::now());
        let wall = self.wall.duration_since(SystemTime::now());
        mono.min(wall.unwrap_or_default())
    }
}

/// How long after `now`, when they were received, credentials that expire at `expires` are
/// refreshed: two thirds of the time they have.
fn refresh_after(expires: SystemTime, now: SystemTime) -> Duration {
    let lifetime = expires.duration_since(now).unwrap_or_default();
    (lifetime / 3 * 2).clamp(MIN_PAUSE, MAX_AGE)
}

/// The pause after `failures` failed refreshes in a row.
fn pause_after(failures: u32) -> Duration {
    (MIN_PAUSE * (1 << failures.saturating_sub(1).min(6))).min(MAX_PAUSE)
}

/// The refresh thread's side: the only place that asks for credentials after the start.
struct Refresher<S: Source> {
    section: &'static str,
    source: S,
    state: Arc<Mutex<State<S::Creds>>>,
    done: watch::Sender<u64>,
}

impl<S: Source> Refresher<S> {
    /// Refresh when due and on demand, one at a time, until the provider is dropped.
    async fn run(self, mut demands: mpsc::UnboundedReceiver<u64>, mut due: Option<Due>) {
        let mut failures = 0;
        loop {
            let sleep = async {
                match due {
                    Some(d) => tokio::time::sleep(d.left().min(MAX_SLEEP)).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                demand = demands.recv() => match demand {
                    None => return,
                    // A refresh ended since the caller looked: it has its answer.
                    Some(seen) if *self.done.borrow() > seen => continue,
                    Some(_) => {}
                },
                () = sleep => {
                    if due.is_some_and(|d| !d.left().is_zero()) {
                        continue;
                    }
                }
            }
            let result = tokio::select! {
                // First, so that nothing is kept or logged for a provider that is gone.
                biased;
                () = self.done.closed() => return,
                result = self.source.fetch(false) => result,
            };
            due = self.ended(result, &mut failures);
        }
    }

    /// The end of one refresh: its outcome in the state, and the callers woken.
    fn ended(
        &self,
        mut result: Result<Issued<S::Creds>, CredentialError>,
        failures: &mut u32,
    ) -> Option<Due> {
        let (section, source) = (self.section, self.source.name());
        let due = match &mut result {
            Ok(issued) => {
                *failures = 0;
                // Only this thread changes them, so they are still the ones in use below.
                let old = Arc::clone(&lock(&self.state).current.creds);
                if self.source.is_same(&old, &issued.creds) {
                    issued.creds = old;
                    tracing::debug!(
                        source,
                        "{section}: a refresh gave the cloud credentials in use once more"
                    );
                } else {
                    tracing::info!(source, "{section}: the cloud credentials were refreshed");
                }
                Due::after(issued.expires)
            }
            Err(e) => {
                *failures += 1;
                let pause = pause_after(*failures);
                tracing::warn!(
                    source,
                    error = %e,
                    retry_seconds = pause.as_secs(),
                    "{section}: refreshing the cloud credentials failed; those in use stay in use \
                     until they expire"
                );
                Some(Due::in_(pause))
            }
        };
        let mut state = lock(&self.state);
        state.ended = Instant::now();
        match result {
            Ok(issued) => {
                state.current = issued;
                state.last_error = None;
            }
            Err(e) => state.last_error = Some(e),
        }
        // Counted with the state still locked: whoever sees this outcome sees it counted.
        self.done.send_modify(|n| *n += 1);
        due
    }
}

/// `T` read from a JSON object. The derived reader of a struct would also take an array of its
/// members' values in order, so anything but an object is refused first.
pub(crate) fn object<T: serde::de::DeserializeOwned>(json: &[u8]) -> Option<T> {
    let first = json.iter().find(|b| !b" \t\r\n".contains(b))?;
    (*first == b'{')
        .then(|| serde_json::from_slice(json).ok())
        .flatten()
}

/// The error of a request to `who` that got no answer.
pub(crate) fn http_error(who: &str, e: &HttpError) -> CredentialError {
    let kind = match e {
        HttpError::Timeout => CredentialErrorKind::Timeout,
        HttpError::Unavailable(_) => CredentialErrorKind::Unavailable,
        _ => CredentialErrorKind::BadAnswer,
    };
    CredentialError::new(kind, format!("{who}: {e}"))
}

/// The error of an answer that is not 200: its status and the error code read from it.
pub(crate) fn refused(who: &str, answer: &Answer, code: Option<String>) -> CredentialError {
    let kind = match answer.status {
        400 | 401 | 403 => CredentialErrorKind::Denied,
        429 | 500..=599 => CredentialErrorKind::Unavailable,
        _ => CredentialErrorKind::BadAnswer,
    };
    let code = code.map(|c| format!(" ({c})")).unwrap_or_default();
    CredentialError::new(kind, format!("{who} answered HTTP {}{code}", answer.status))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);

    #[test]
    fn a_refresh_is_due_at_two_thirds_of_the_lifetime() {
        let now = SystemTime::UNIX_EPOCH + 1000 * HOUR;
        assert_eq!(refresh_after(now + HOUR, now), Duration::from_secs(2400));
        assert_eq!(refresh_after(now + 6 * HOUR, now), 4 * HOUR);
        // Bounded both ways.
        assert_eq!(refresh_after(now + 1000 * HOUR, now), MAX_AGE);
        assert_eq!(refresh_after(now, now), MIN_PAUSE);
        assert_eq!(refresh_after(now - HOUR, now), MIN_PAUSE);
    }

    #[test]
    fn a_failed_refresh_is_tried_again_after_1_to_60_seconds() {
        let secs: Vec<u64> = (1..=8).map(|n| pause_after(n).as_secs()).collect();
        assert_eq!(secs, [1, 2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(pause_after(u32::MAX), MAX_PAUSE);
    }

    #[test]
    fn the_status_follows_the_time_left() {
        let now = SystemTime::UNIX_EPOCH + 1000 * HOUR;
        let of = |left: Duration| CredentialStatus::of(Some(now + left), now).as_str();
        assert_eq!(of(HOUR), "ok");
        assert_eq!(of(Duration::from_secs(301)), "ok");
        assert_eq!(of(Duration::from_secs(300)), "expiring");
        assert_eq!(of(Duration::from_secs(1)), "expiring");
        assert_eq!(of(Duration::ZERO), "failing");
        let past = CredentialStatus::of(Some(now - HOUR), now);
        assert_eq!(past, CredentialStatus::Failing);
        assert_eq!(CredentialStatus::of(None, now), CredentialStatus::Ok);
    }

    #[test]
    fn a_refresh_is_due_when_either_clock_says_so() {
        let (mono, wall) = (Instant::now(), SystemTime::now());
        let due = |m: Duration, w: Duration| Due {
            mono: mono + m,
            wall: wall + w,
        };
        // The wall clock was set forward, or the host was suspended.
        let past = Due {
            mono: mono + HOUR,
            wall: wall - HOUR,
        };
        assert_eq!(past.left(), Duration::ZERO);
        // The wall clock was set back.
        assert_eq!(due(Duration::ZERO, HOUR).left(), Duration::ZERO);
        let left = due(HOUR, 2 * HOUR).left();
        assert!(left <= HOUR && left > HOUR / 2, "{left:?}");
        let left = due(2 * HOUR, HOUR).left();
        assert!(left <= HOUR && left > HOUR / 2, "{left:?}");
    }

    fn creds(id: &str) -> Arc<String> {
        Arc::new(id.to_owned())
    }

    /// A provider with credentials `current` that expired a second ago, and the ends its
    /// thread would hold.
    fn expired(
        current: &Arc<String>,
        ended: Instant,
    ) -> (
        Provider<String>,
        mpsc::UnboundedReceiver<u64>,
        watch::Sender<u64>,
    ) {
        let (demand, demands) = mpsc::unbounded_channel();
        let (done_tx, done) = watch::channel(0);
        let provider = Provider {
            section: "[test]",
            source: "web_identity",
            state: Arc::new(Mutex::new(State {
                current: Issued {
                    creds: Arc::clone(current),
                    expires: Some(SystemTime::now() - Duration::from_secs(1)),
                },
                last_error: None,
                ended,
            })),
            demand,
            done,
        };
        (provider, demands, done_tx)
    }

    /// What the thread does at the end of a refresh that worked.
    fn end_refresh(
        p: &Provider<String>,
        done: &watch::Sender<u64>,
        creds: &Arc<String>,
        expires: SystemTime,
    ) {
        let mut state = lock(&p.state);
        state.current = Issued {
            creds: Arc::clone(creds),
            expires: Some(expires),
        };
        state.last_error = None;
        state.ended = Instant::now();
        done.send_modify(|n| *n += 1);
    }

    #[tokio::test]
    async fn expired_credentials_are_never_an_answer() {
        let (old, new) = (creds("OLD"), creds("NEW"));
        let (p, mut demands, done) = expired(&old, Instant::now());
        // Less than 1 s after the last refresh, although it worked: no answer, and no refresh.
        let at_once = async {
            [
                p.credentials().await,
                p.refresh(&old).await,
                p.refresh(&new).await,
            ]
        };
        let answers = tokio::time::timeout(Duration::from_millis(500), at_once).await;
        for answer in answers.expect("a caller waits for a refresh") {
            assert_eq!(answer.unwrap_err().kind, CredentialErrorKind::Expired);
        }
        assert!(demands.try_recv().is_err(), "a refresh was asked for");

        // Later, a refresh is asked for. What it gives has expired by the time it is read.
        lock(&p.state).ended = Instant::now().checked_sub(MIN_PAUSE).unwrap();
        let past = SystemTime::now() - Duration::from_secs(1);
        for refused in [None, Some(&old)] {
            let caller = async {
                match refused {
                    None => p.credentials().await,
                    Some(r) => p.refresh(r).await,
                }
            };
            let thread = async {
                demands.recv().await.unwrap();
                end_refresh(&p, &done, &new, past);
            };
            let (answer, ()) = tokio::join!(caller, thread);
            assert_eq!(answer.unwrap_err().kind, CredentialErrorKind::Expired);
            lock(&p.state).ended = Instant::now().checked_sub(MIN_PAUSE).unwrap();
        }
    }

    /// A refresh that ends between a caller's look at the state and its wait is its answer: it
    /// does not wait for, or ask for, another one.
    #[tokio::test]
    async fn a_refresh_that_ends_after_the_look_is_the_answer() {
        let (old, new) = (creds("OLD"), creds("NEW"));
        let long_ago = Instant::now().checked_sub(MIN_PAUSE).unwrap();
        let (p, mut demands, done) = expired(&old, long_ago);
        let Look::Wait(seen) = p.look(None) else {
            panic!("an answer from expired credentials");
        };
        end_refresh(&p, &done, &new, SystemTime::now() + HOUR);
        let answer = tokio::time::timeout(Duration::from_secs(5), p.refreshed(seen));
        let answer = answer.await.expect("it waits for another refresh");
        assert!(Arc::ptr_eq(&answer.unwrap(), &new));
        // The thread passes over the demand: a refresh has ended since the count it names.
        assert!(*done.borrow() > demands.try_recv().unwrap());
    }

    /// A source whose first credentials never come.
    struct Never;

    impl Source for Never {
        type Creds = String;
        const THREAD: &'static str = "test";
        fn name(&self) -> &'static str {
            "never"
        }
        async fn fetch(&self, _: bool) -> Result<Issued<String>, CredentialError> {
            std::future::pending().await
        }
    }

    /// Inside a runtime, as at a server's start.
    #[tokio::test]
    async fn a_thread_that_cannot_start_is_an_error() {
        let e = Provider::start_on("[test]", HOUR, Never, |job| {
            drop(job);
            Err(std::io::Error::other("no more threads"))
        })
        .unwrap_err()
        .to_string();
        assert!(
            e.starts_with("[test] ") && e.ends_with("no more threads"),
            "{e}"
        );
    }

    /// Google's metadata server hands out one token until it has less than 5 minutes left, then
    /// a new one. Whenever a provider starts, on the schedule of [`refresh_after`]: a token is
    /// never expired when the next refresh comes, `expiring` shows for no more than about 200 s
    /// in a row (the seconds left come rounded down), and refreshes are at least 199 s apart.
    #[test]
    fn a_source_that_keeps_a_token_until_its_last_minutes_is_not_asked_in_a_loop() {
        const LIFETIME: u64 = 3599;
        let zero = SystemTime::UNIX_EPOCH + 1000 * HOUR;
        let at = |secs: f64| zero + Duration::from_secs_f64(secs);
        for start in 0..LIFETIME {
            // The server got its token at 0, and is asked for the first time at `start`.
            let (mut now, mut expires) = (start as f64, LIFETIME as f64);
            let mut asked = 0;
            let mut expiring_since: Option<f64> = None;
            while now < 4.0 * LIFETIME as f64 {
                if expires - now < 300.0 {
                    expires = now + LIFETIME as f64;
                }
                asked += 1;
                // Whole seconds, rounded down.
                let expires_in = (expires - now).floor();
                let status = CredentialStatus::of(Some(at(now + expires_in)), at(now));
                assert_ne!(status, CredentialStatus::Failing);
                if status == CredentialStatus::Ok {
                    if let Some(since) = expiring_since.take() {
                        assert!(now - since < 201.0, "from {since} to {now}");
                    }
                }
                let pause = refresh_after(at(now + expires_in), at(now)).as_secs_f64();
                assert!(pause >= 199.0, "{pause} s");
                assert!(pause < expires_in, "expired before the next refresh");
                if expires_in - pause <= 300.0 {
                    let since = (now + expires_in - 300.0).max(now);
                    expiring_since.get_or_insert(since);
                }
                now += pause;
            }
            assert!(asked <= 4 * 5, "{asked} requests in 4 lifetimes");
        }
    }
}
