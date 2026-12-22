//! What every external signer shares, whatever the key service (ADR-0041): the thread that
//! runs the calls ([`Runner`]), the bound on one signature with its retries ([`Link`]), the
//! fail-fast window, the check of the keys against `expected_kids` ([`pin`]), the check of
//! every signature against the signing version's public key, and the metrics.
//!
//! A key service is a [`Backend`]: it lists the key's versions, asks for one signature, and
//! gives the words of its messages ([`Words`]). [`Signer`] makes an
//! [`attenuo_token::ExternalSigner`] of it.
//!
//! The backend is not trusted to say which keys are the issuer's: only versions whose `kid` is
//! in `expected_kids` are used, and the signing version's must be.
//!
//! One signature waits at most [`max_wait`], which a backend holds to [`MAX_WAIT_MS`]
//! (attempts, the pauses between them and a credential read again included). After a failed
//! signature the signer fails fast for [`FAIL_FAST`], then lets one request through as a
//! probe, so callers queued behind an outage do not each wait the full bound. A backend that
//! is down, slow or refuses is an error, never an unsigned token.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use attenuo_token::{ExternalSigner, SignerError, SignerErrorKind};
use ring::signature::{UnparsedPublicKey, ED25519};

use crate::metrics::Metrics;

/// The longest one signature may wait in all: `timeout_ms` x `max_attempts`, plus
/// [`BACKOFF_MAX_MS`] between attempts. An audit checkpoint is signed while the audit writer
/// holds the SQLite write lock, and other writers of the file (a lease revocation, a lease
/// registration) wait for it up to the 5 s busy timeout; half of that leaves them room.
pub(super) const MAX_WAIT_MS: u64 = 2_500;
/// The longest pause between two attempts (jittered, from a quarter of it).
pub(super) const BACKOFF_MAX_MS: u64 = 100;
/// After a failed signature, how long every signature fails at once, without asking the
/// backend.
const FAIL_FAST: Duration = Duration::from_secs(2);
/// The target of the signer's log lines. It is the path of the module this code was first in,
/// kept because the target is part of every line and operators filter on it with `RUST_LOG`.
pub(super) const LOG_TARGET: &str = "attenuo_server::vault_signer";

/// A key service that holds an Ed25519 key and signs with it.
///
/// The calls run on the signer's thread, one runtime for all of them, so they must not block
/// it. Each is given `by`, when the core stops waiting for it; the core stops waiting whether
/// or not the backend heeds it, and does the retries.
pub(crate) trait Backend: Send + Sync + 'static {
    /// [`ExternalSigner::backend`] of this backend.
    const NAME: &'static str;
    /// The words of its messages.
    const WORDS: Words<Self::Version>;
    /// What names a version of the key.
    type Version: Clone + Eq + tracing::Value + Send + Sync + 'static;

    /// The versions of the key: every version the service lists, or the `wanted` ones when it
    /// lists none.
    fn read_listing(
        &self,
        wanted: &Wanted<Self::Version>,
        by: Instant,
    ) -> impl Future<Output = Result<Listing<Self::Version>, SignerError>> + Send;

    /// One signature of `message` by `version`, asked once. [`Signer`] checks it.
    fn sign_once(
        &self,
        version: &Self::Version,
        message: &[u8],
        by: Instant,
    ) -> impl Future<Output = Result<Vec<u8>, SignerError>> + Send;

    /// Read the credential again after the service refused it. `true` when there is a new one,
    /// and the call is worth making again. Called at most once per signature, on the caller's
    /// thread.
    fn refresh_credential(&self) -> bool;
}

/// The words a backend's messages use: they name its config section and its service, so an
/// operator reads which one to look at.
pub(crate) struct Words<V> {
    /// The name of the signer's thread.
    pub(super) thread: &'static str,
    /// The signer's runtime could not be started.
    pub(super) no_runtime: &'static str,
    /// The signer's thread could not be started.
    pub(super) no_thread: &'static str,
    /// The error of a signature refused inside the fail-fast window, given its length.
    pub(super) failing_fast: fn(Duration) -> String,
    /// The error of a signature that does not verify, given the key's label and version.
    pub(super) bad_signature: fn(&str, &V) -> String,
    /// The log line when the fail-fast window opens.
    pub(super) window_opened: &'static str,
    /// The log line when it closes.
    pub(super) window_closed: &'static str,
}

/// The versions the config asks for.
pub(crate) enum Wanted<V> {
    /// The version the service calls its latest.
    Latest,
    /// These versions; the first one signs.
    Named(Vec<V>),
}

/// One version of a key: its name and raw Ed25519 public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyVersion<V> {
    /// The version (Vault's `key_version`).
    pub(crate) version: V,
    /// The raw 32-byte public key.
    pub(crate) public_key: [u8; 32],
}

/// The versions of the key the backend reported, and its latest.
pub(crate) struct Listing<V> {
    pub(super) latest: V,
    pub(super) versions: Vec<KeyVersion<V>>,
}

/// A [`Listing`] held to `expected_kids`.
pub(super) struct Pinned<V> {
    /// The version that signs. Its kid is in `expected_kids`.
    pub(super) signing: KeyVersion<V>,
    /// The other versions whose kid is in `expected_kids`.
    pub(super) others: Vec<KeyVersion<V>>,
    /// The other versions, which are not trusted.
    pub(super) ignored: Vec<KeyVersion<V>>,
    /// The `expected_kids` that no listed version has.
    pub(super) missing: Vec<String>,
}

/// Why [`pin`] refused a [`Listing`].
pub(super) enum PinRefusal {
    /// `expected_kids` is empty.
    NoExpectedKids,
    /// The version that should sign is not listed.
    NotListed,
    /// The version that should sign has this kid, which `expected_kids` does not list.
    NotExpected(String),
}

/// The `kid` of a version.
pub(super) fn kid<V>(v: &KeyVersion<V>) -> String {
    attenuo_token::Issuer::public_key_id(v.public_key)
}

/// The signing version and the other trusted versions of `listing`, held to `wanted` and
/// `expected_kids`.
///
/// # Errors
///
/// When `expected_kids` is empty, when the version `wanted` names is not listed, and when the
/// signing version's kid is not in `expected_kids`.
pub(super) fn pin<V: Clone + Eq>(
    wanted: &Wanted<V>,
    expected_kids: &[String],
    listing: &Listing<V>,
) -> Result<Pinned<V>, PinRefusal> {
    if expected_kids.is_empty() {
        return Err(PinRefusal::NoExpectedKids);
    }
    let want = match wanted {
        Wanted::Latest => Some(&listing.latest),
        Wanted::Named(versions) => versions.first(),
    };
    let Some(signing) = listing.versions.iter().find(|v| Some(&v.version) == want) else {
        return Err(PinRefusal::NotListed);
    };
    let signing_kid = kid(signing);
    if !expected_kids.contains(&signing_kid) {
        return Err(PinRefusal::NotExpected(signing_kid));
    }
    let (others, ignored) = listing
        .versions
        .iter()
        .filter(|v| v.version != signing.version)
        .cloned()
        .partition(|v| expected_kids.contains(&kid(v)));
    let seen: Vec<String> = listing.versions.iter().map(kid).collect();
    let missing = expected_kids
        .iter()
        .filter(|k| !seen.contains(k))
        .cloned()
        .collect();
    Ok(Pinned {
        signing: signing.clone(),
        others,
        ignored,
        missing,
    })
}

/// The longest one signature waits: every attempt's `timeout_ms` and the longest pause between
/// attempts.
pub(super) fn max_wait(timeout_ms: u64, max_attempts: u32) -> Duration {
    let attempts = u64::from(max_attempts);
    Duration::from_millis(
        timeout_ms
            .saturating_mul(attempts)
            .saturating_add(BACKOFF_MAX_MS.saturating_mul(attempts.saturating_sub(1))),
    )
}

type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A thread with a single-thread runtime of its own that runs the backend's calls, so that a
/// synchronous [`ExternalSigner::sign`] can wait for one from any thread, inside a tokio
/// runtime or not. It ends when the last [`Runner`] is dropped.
struct Runner {
    tx: tokio::sync::mpsc::UnboundedSender<Task>,
}

impl Runner {
    fn start<V>(words: &Words<V>) -> anyhow::Result<Self> {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Task>();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context(words.no_runtime)?;
        std::thread::Builder::new()
            .name(words.thread.into())
            .spawn(move || {
                runtime.block_on(async move {
                    while let Some(task) = rx.recv().await {
                        tokio::spawn(task);
                    }
                });
            })
            .context(words.no_thread)?;
        Ok(Self { tx })
    }

    /// Run `fut` on the signer's thread and wait for it, at most `wait`. `None` when it did not
    /// finish in time or the thread is gone.
    fn run<T: Send + 'static>(
        &self,
        fut: impl Future<Output = T> + Send + 'static,
        wait: Duration,
    ) -> Option<T> {
        let (done, result) = std::sync::mpsc::sync_channel(1);
        let task: Task = Box::pin(async move {
            let _ = done.send(fut.await);
        });
        self.tx.send(task).ok()?;
        let wait_for_it = move || result.recv_timeout(wait).ok();
        // On a worker of a multi-thread runtime, let the runtime move its other tasks away
        // while this thread waits. Elsewhere (a blocking thread, startup) just wait.
        match tokio::runtime::Handle::try_current() {
            Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(wait_for_it)
            }
            _ => wait_for_it(),
        }
    }
}

/// A backend with the thread its calls run on and their bounds. What the signer and its calls
/// share.
pub(super) struct Link<B> {
    runner: Runner,
    backend: B,
    /// The time one attempt has.
    timeout: Duration,
    max_attempts: u32,
    /// [`max_wait`]: the deadline of one call.
    max_wait: Duration,
    metrics: Option<Arc<Metrics>>,
}

impl<B: Backend> Link<B> {
    /// Start the thread that runs `backend`'s calls. Nothing is asked yet.
    ///
    /// # Errors
    ///
    /// When the thread or its runtime cannot be started.
    pub(super) fn start(
        backend: B,
        timeout_ms: u64,
        max_attempts: u32,
        metrics: Option<Arc<Metrics>>,
    ) -> anyhow::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            runner: Runner::start(&B::WORDS)?,
            backend,
            timeout: Duration::from_millis(timeout_ms),
            max_attempts,
            max_wait: max_wait(timeout_ms, max_attempts),
            metrics,
        }))
    }

    /// [`Backend::read_listing`], with the retries and the bound of a signature.
    pub(super) fn read_listing(
        self: &Arc<Self>,
        wanted: Wanted<B::Version>,
    ) -> Result<Listing<B::Version>, SignerError> {
        let wanted = Arc::new(wanted);
        self.call_by(
            move |link, by| {
                let wanted = Arc::clone(&wanted);
                async move { link.backend.read_listing(&wanted, by).await }
            },
            Instant::now() + self.max_wait,
        )
    }

    /// Run `attempt` on the signer's thread up to `max_attempts` times while it fails with
    /// [`SignerErrorKind::Unavailable`] or [`SignerErrorKind::Timeout`], with a short jittered
    /// pause between attempts, and once more after [`Backend::refresh_credential`] when the
    /// backend refuses the credential. Everything ends by `deadline`: an attempt that would
    /// start after it is not made, and the wait for one is cut at it. That `deadline` is at
    /// most `max_wait` from now is the caller's business; the budget of an audit transaction
    /// can end it sooner.
    fn call_by<T: Send + 'static, F>(
        self: &Arc<Self>,
        attempt: impl Fn(Arc<Self>, Instant) -> F,
        deadline: Instant,
    ) -> Result<T, SignerError>
    where
        F: Future<Output = Result<T, SignerError>> + Send + 'static,
    {
        let started = Instant::now();
        let mut refresh = true;
        let mut tries = 0;
        loop {
            tries += 1;
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(error::<B>(
                    SignerErrorKind::Timeout,
                    format!(
                        "no answer within {} ms in all (the bound of timeout_ms and \
                         max_attempts, or what was left of the audit transaction's signing \
                         budget)",
                        deadline.saturating_duration_since(started).as_millis()
                    ),
                ));
            }
            // The backend's own timeout ends each request; this is the backstop.
            let wait = left.min(self.timeout + Duration::from_millis(50));
            let result = self
                .runner
                .run(attempt(Arc::clone(self), Instant::now() + wait), wait)
                .unwrap_or_else(|| {
                    Err(error::<B>(
                        SignerErrorKind::Timeout,
                        format!("no answer within {} ms", wait.as_millis()),
                    ))
                });
            match result {
                Err(e)
                    if matches!(
                        e.kind,
                        SignerErrorKind::Unavailable | SignerErrorKind::Timeout
                    ) && tries < self.max_attempts =>
                {
                    let pause =
                        backoff(tries).min(deadline.saturating_duration_since(Instant::now()));
                    std::thread::sleep(pause);
                    continue;
                }
                Err(e) if e.kind == SignerErrorKind::Denied && refresh => {
                    refresh = false;
                    if self.backend.refresh_credential() {
                        continue;
                    }
                    return Err(e);
                }
                other => return other,
            }
        }
    }
}

fn error<B: Backend>(kind: SignerErrorKind, detail: impl Into<String>) -> SignerError {
    SignerError::new(B::NAME, kind, detail)
}

/// The pause after the `tries`-th failed attempt: from a quarter of [`BACKOFF_MAX_MS`] doubling
/// with each try, at most [`BACKOFF_MAX_MS`], and a random part of it, so replicas that saw the
/// same failure do not retry in step.
pub(super) fn backoff(tries: u32) -> Duration {
    use ring::rand::SecureRandom as _;
    let ceiling = (BACKOFF_MAX_MS / 4)
        .saturating_mul(1u64 << tries.saturating_sub(1).min(4))
        .min(BACKOFF_MAX_MS);
    let mut byte = [0u8; 1];
    let random = ring::rand::SystemRandom::new()
        .fill(&mut byte)
        .map_or(255, |()| u64::from(byte[0]));
    // Half the ceiling, plus up to half again at random.
    Duration::from_millis(ceiling / 2 + ceiling * random / 255 / 2)
}

/// The fail-fast window: after a failed signature, every signature fails at once until
/// `open_until`; then one is let through as a probe, and the others still fail while it runs.
/// Only the probe's own end clears `probing` ([`ProbeGuard`]): a signature that was already
/// in flight when the window opened, and ends while the probe runs, does not let a second
/// probe through.
#[derive(Debug, Default)]
struct FailFast {
    open_until: Option<Instant>,
    probing: bool,
}

/// What [`FailFast::admit`] says about a signature that is about to be asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gate {
    /// Ask the backend: the window is closed.
    Ask,
    /// Ask the backend as the one probe of an open window whose time is up.
    Probe,
    /// Fail at once.
    Refuse,
}

impl FailFast {
    /// Whether a signature asked for at `now` may ask the backend. The first one after the
    /// window's time is up is the probe, and sets `probing` until its [`ProbeGuard`] drops.
    fn admit(&mut self, now: Instant) -> Gate {
        match self.open_until {
            None => Gate::Ask,
            Some(until) if now < until || self.probing => Gate::Refuse,
            Some(_) => {
                self.probing = true;
                Gate::Probe
            }
        }
    }

    /// Record how a signature asked of the backend at all went: a failure opens the window (again)
    /// until `now + FAIL_FAST`, a success closes it. Returns whether the window was open
    /// before. `probing` is left alone: only the probe's guard clears it.
    fn settle(&mut self, ok: bool, now: Instant) -> bool {
        let was_open = self.open_until.is_some();
        self.open_until = if ok { None } else { Some(now + FAIL_FAST) };
        was_open
    }
}

/// Held by the probe while it asks the backend: dropping it, at the probe's end or when it
/// unwinds, lets the next probe through once the window's time is up again.
struct ProbeGuard<'a>(&'a Mutex<FailFast>);

impl Drop for ProbeGuard<'_> {
    fn drop(&mut self) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .probing = false;
    }
}

/// The key of a [`Backend`] as an [`ExternalSigner`]: signs with one version and knows the
/// public keys of the other versions `expected_kids` lists.
pub(crate) struct Signer<B: Backend> {
    link: Arc<Link<B>>,
    signing: KeyVersion<B::Version>,
    others: Vec<KeyVersion<B::Version>>,
    label: String,
    fail_fast: Mutex<FailFast>,
}

impl<B: Backend> Signer<B> {
    /// The signer of the versions [`pin`] let through. `label` names the key in logs.
    pub(super) fn new(
        link: Arc<Link<B>>,
        signing: KeyVersion<B::Version>,
        others: Vec<KeyVersion<B::Version>>,
        label: String,
    ) -> Self {
        Self {
            link,
            signing,
            others,
            label,
            fail_fast: Mutex::new(FailFast::default()),
        }
    }

    /// The version that signs.
    pub(crate) fn signing_version(&self) -> &KeyVersion<B::Version> {
        &self.signing
    }

    /// The key's other pinned versions (older ones, and newer ones when the config pins an
    /// older one): trusted for verification, never used to sign.
    pub(crate) fn other_versions(&self) -> &[KeyVersion<B::Version>] {
        &self.others
    }

    /// The key's name, for logs.
    pub(crate) fn label(&self) -> &str {
        &self.label
    }

    /// Record how a signature that was asked of the backend went ([`FailFast::settle`]), and
    /// log when the window opens or closes.
    fn settle(&self, ok: bool) {
        let was_open = self
            .fail_fast
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .settle(ok, Instant::now());
        if ok {
            if was_open {
                tracing::info!(
                    target: LOG_TARGET,
                    key = %self.label,
                    "{}",
                    B::WORDS.window_closed
                );
            }
        } else {
            if !was_open {
                tracing::warn!(
                    target: LOG_TARGET,
                    key = %self.label,
                    seconds = FAIL_FAST.as_secs(),
                    "{}",
                    B::WORDS.window_opened
                );
            }
        }
    }

    /// Ask the backend for a signature of `message`, by `deadline`, and check it.
    fn sign_now(&self, message: &[u8], deadline: Instant) -> Result<Vec<u8>, SignerError> {
        let started = Instant::now();
        let input: Arc<[u8]> = message.into();
        let version = &self.signing.version;
        let result = self
            .link
            .call_by(
                |link, by| {
                    let (version, input) = (version.clone(), Arc::clone(&input));
                    async move { link.backend.sign_once(&version, &input, by).await }
                },
                deadline,
            )
            .and_then(|sig| {
                let ok = UnparsedPublicKey::new(&ED25519, &self.signing.public_key)
                    .verify(message, &sig)
                    .is_ok();
                if ok {
                    Ok(sig)
                } else {
                    Err(error::<B>(
                        SignerErrorKind::BadSignature,
                        (B::WORDS.bad_signature)(&self.label, version),
                    ))
                }
            });
        if let Some(m) = &self.link.metrics {
            m.signer_request(result.as_ref().err().map(|e| e.kind), started.elapsed());
        }
        if let Err(e) = &result {
            tracing::warn!(
                target: LOG_TARGET,
                key = %self.label,
                version,
                kind = e.kind.label(),
                error = %e.detail,
                "the external signer gave no usable signature"
            );
        }
        result
    }
}

impl<B: Backend> ExternalSigner for Signer<B> {
    fn backend(&self) -> &'static str {
        B::NAME
    }

    fn public_key(&self) -> [u8; 32] {
        self.signing.public_key
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.sign_by(message, Instant::now() + self.link.max_wait)
    }

    /// Ends its wait by `deadline` or after `max_wait`, whichever comes first.
    fn sign_by(&self, message: &[u8], deadline: Instant) -> Result<Vec<u8>, SignerError> {
        let gate = self
            .fail_fast
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .admit(Instant::now());
        // Dropped at the end of this call (also when it unwinds), after `settle`.
        let _probe = (gate == Gate::Probe).then(|| ProbeGuard(&self.fail_fast));
        if gate == Gate::Refuse {
            if let Some(m) = &self.link.metrics {
                m.signer_fail_fast();
            }
            return Err(error::<B>(
                SignerErrorKind::Unavailable,
                (B::WORDS.failing_fast)(FAIL_FAST),
            ));
        }
        let deadline = deadline.min(Instant::now() + self.link.max_wait);
        let result = self.sign_now(message, deadline);
        self.settle(result.is_ok());
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// L-1: one probe at a time. While the probe runs every other signature fails at once,
    /// even past the window's time and even when a signature that was already in flight ends
    /// meanwhile (only the probe's guard clears `probing`); the guard clears it also when the
    /// probe unwinds.
    #[test]
    fn only_one_probe_runs_and_only_its_own_end_lets_the_next_through() {
        let t0 = Instant::now();
        let ff = Mutex::new(FailFast::default());
        let admit = |at: Duration| ff.lock().unwrap().admit(t0 + at);
        let settle = |ok: bool, at: Duration| ff.lock().unwrap().settle(ok, t0 + at);
        // Closed: everyone asks. A failure opens the window.
        assert_eq!(admit(Duration::ZERO), Gate::Ask);
        assert!(!settle(false, Duration::ZERO));
        assert_eq!(admit(Duration::from_millis(10)), Gate::Refuse);
        // The time is up: one probe, and nobody else while it runs.
        let late = FAIL_FAST + Duration::from_millis(1);
        assert_eq!(admit(late), Gate::Probe);
        let probe = ProbeGuard(&ff);
        assert_eq!(admit(late), Gate::Refuse);
        // A signature asked before the window opened fails now: the window opens again; and
        // once its time is up too, the probe still runs, so still nobody else.
        assert!(settle(false, late));
        let later = late + FAIL_FAST + Duration::from_millis(1);
        assert_eq!(admit(later), Gate::Refuse);
        // The probe ends: the next one is let through.
        assert!(settle(false, later));
        drop(probe);
        let last = later + FAIL_FAST + Duration::from_millis(1);
        assert_eq!(admit(last), Gate::Probe);
        // A probe that panics still clears `probing`.
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = ProbeGuard(&ff);
            panic!("probe");
        }));
        assert!(unwound.is_err());
        assert!(!ff.lock().unwrap().probing);
        // A success closes the window for everyone.
        assert!(settle(true, last));
        assert_eq!(admit(last), Gate::Ask);
    }
}
