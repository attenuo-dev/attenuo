//! What every external signer shares, whatever the key service (ADR-0041): the thread that
//! runs the calls ([`Runner`]), the bound on one signature with its retries ([`Link`]), the
//! fail-fast window, the check of the keys against `expected_kids` ([`super::pins`]), the check of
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
//! (attempts, the pauses between them, a credential read again and the limiter's wait
//! included). After a failed signature the signer fails fast for [`FAIL_FAST`], then lets one
//! request through as a probe, so callers queued behind an outage do not each wait the full
//! bound. A backend that is down, slow or refuses is an error, never an unsigned token.
//!
//! The audit log's signatures and the tokens are two classes ([`SignatureClass`]), each with
//! its own fail-fast window and probe, so that no failure of a token signature stops the audit
//! log from being signed, or the reverse. A signature passes, in this order: the backend's
//! message limit, the window of its class, the limiter ([`super::limiter`]) when there is one.
//! What one of these refuses was never asked of the backend, so it opens no window; nor does
//! what a backend dropped from a queue of its own ([`Backend::OWN_QUEUE`]). Nor does a message
//! that the backend itself refuses for its size: that is about the message and not about the
//! service, and one caller's long token must not stop the others' tokens.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use attenuo_token::{
    ExternalSigner, SignatureClass, SignerError, SignerErrorKind, TokenError, VerifyingKey,
};
use ring::signature::{UnparsedPublicKey, ED25519};

use super::limiter::{Share, SystemTime, Time};
use super::pins::{KeyVersion, Listing, Pinned, Wanted};
use crate::metrics::Metrics;

/// The longest one signature may wait in all: `timeout_ms` x `max_attempts`, plus
/// [`BACKOFF_MAX_MS`] between attempts. While a checkpoint is signed, an append at the bound of
/// unsigned entries waits for it, and so does everything while a prune signs, up to the 5 s
/// busy timeout; half of that leaves room.
pub(super) const MAX_WAIT_MS: u64 = 2_500;
/// The longest pause between two attempts (jittered, from a quarter of it).
pub(super) const BACKOFF_MAX_MS: u64 = 100;
/// After a failed signature, how long every signature of its class fails at once, without
/// asking the backend.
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
    /// Whether the service signs one message twice with the same bytes
    /// ([`ExternalSigner::is_deterministic`]).
    const DETERMINISTIC: bool;
    /// Whether the backend has a queue of its own, so that [`SignerErrorKind::Throttled`] from
    /// [`Backend::sign_once`] says that the request was dropped there and never reached the
    /// service. Such an answer is treated as the limiter's: it is no failure of the service
    /// and opens no window. Without a queue it is the service's own answer (a `429`).
    const OWN_QUEUE: bool;
    /// What names a version of the key.
    type Version: Clone + Eq + std::fmt::Debug + tracing::Value + Send + Sync + 'static;

    /// The versions of the key: every version the service lists, or the `wanted` ones when it
    /// lists none.
    fn read_listing(
        &self,
        wanted: &Wanted<Self::Version>,
        by: Instant,
    ) -> impl Future<Output = Result<Listing<Self::Version>, SignerError>> + Send;

    /// One signature of `message` by `version`, asked once. [`Signer`] checks it. A backend
    /// whose calls wait for each other must not let the tokens' hold up the audit log's: that
    /// is what `class` is for.
    ///
    /// [`SignerErrorKind::MessageTooLarge`] is for a service that refuses the message for its
    /// size, where [`Backend::max_message`] could not say so before.
    fn sign_once(
        &self,
        class: SignatureClass,
        version: &Self::Version,
        message: &[u8],
        by: Instant,
    ) -> impl Future<Output = Result<Vec<u8>, SignerError>> + Send;

    /// Read the credential again after the service refused it. `true` when there is a new one,
    /// and the call is worth making again. Called at most once per signature, on the caller's
    /// thread.
    fn refresh_credential(&self) -> bool;

    /// The longest message the service signs, in bytes, when it has a limit. A longer one is
    /// refused without asking.
    fn max_message(&self) -> Option<usize>;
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
        Self::start_on(words, |job| {
            std::thread::Builder::new()
                .name(words.thread.into())
                .spawn(job)
                .map(drop)
        })
    }

    /// [`start`](Self::start), with the thread started by `spawn`.
    fn start_on<V>(
        words: &Words<V>,
        spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<()>,
    ) -> anyhow::Result<Self> {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Task>();
        let (built_tx, built) = std::sync::mpsc::sync_channel(1);
        spawn(Box::new(move || {
            // Built on this thread: one built by the caller would be dropped there when the
            // thread cannot start, and a runtime dropped inside another one panics.
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(e) => {
                    let _ = built_tx.send(Err(e));
                    return;
                }
            };
            if built_tx.send(Ok(())).is_err() {
                return;
            }
            runtime.block_on(async move {
                while let Some(task) = rx.recv().await {
                    tokio::spawn(task);
                }
            });
        }))
        .context(words.no_thread)?;
        built
            .recv()
            .context(words.no_thread)?
            .context(words.no_runtime)?;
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
    time: Arc<dyn Time>,
}

impl<B: Backend> Link<B> {
    /// Start the thread that runs `backend`'s calls. Nothing is asked yet.
    ///
    /// # Errors
    ///
    /// When one signature could wait more than [`MAX_WAIT_MS`], whatever the backend's own check
    /// of its section let through, or could not be asked for at all (`timeout_ms` or
    /// `max_attempts` 0); and when the thread or its runtime cannot be started.
    pub(super) fn start(
        backend: B,
        timeout_ms: u64,
        max_attempts: u32,
        metrics: Option<Arc<Metrics>>,
    ) -> anyhow::Result<Arc<Self>> {
        let wait = max_wait(timeout_ms, max_attempts);
        if timeout_ms == 0 || max_attempts == 0 || wait > Duration::from_millis(MAX_WAIT_MS) {
            anyhow::bail!(
                "the {} signer's timeout_ms {timeout_ms} and max_attempts {max_attempts} let one \
                 signature wait {} ms; both must be at least 1, and the wait at most \
                 {MAX_WAIT_MS} ms",
                B::NAME,
                wait.as_millis()
            );
        }
        Self::start_at(
            backend,
            timeout_ms,
            max_attempts,
            metrics,
            Arc::new(SystemTime),
        )
    }

    /// [`Link::start`] with a clock of the caller's.
    fn start_at(
        backend: B,
        timeout_ms: u64,
        max_attempts: u32,
        metrics: Option<Arc<Metrics>>,
        time: Arc<dyn Time>,
    ) -> anyhow::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            runner: Runner::start(&B::WORDS)?,
            backend,
            timeout: Duration::from_millis(timeout_ms),
            max_attempts,
            max_wait: max_wait(timeout_ms, max_attempts),
            metrics,
            time,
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
            self.time.now() + self.max_wait,
            || true,
        )
    }

    /// Run `attempt` on the signer's thread up to `max_attempts` times while it fails with
    /// [`SignerErrorKind::Unavailable`] or [`SignerErrorKind::Timeout`], with a short jittered
    /// pause between attempts, and once more after [`Backend::refresh_credential`] when the
    /// backend refuses the credential. A backend that says it is asked too often
    /// ([`SignerErrorKind::Throttled`]) is not asked again; when that came from the backend's own
    /// queue ([`Backend::OWN_QUEUE`]) after an attempt that failed, the failure is the answer.
    /// Every attempt but the first is made only when `again` allows it (the limiter's slot; the
    /// first one's is the caller's business), and the last error stands when it does not.
    /// Everything ends by `deadline`: an attempt that would start after it is not made, and the
    /// wait for one is cut at it. That `deadline` is at most `max_wait` from now is the caller's
    /// business; the budget of an audit transaction can end it sooner.
    fn call_by<T: Send + 'static, F>(
        self: &Arc<Self>,
        attempt: impl Fn(Arc<Self>, Instant) -> F,
        deadline: Instant,
        again: impl Fn() -> bool,
    ) -> Result<T, SignerError>
    where
        F: Future<Output = Result<T, SignerError>> + Send + 'static,
    {
        let started = self.time.now();
        let mut refresh = true;
        let mut tries = 0;
        // How the last attempt failed.
        let mut failed = None;
        loop {
            tries += 1;
            let left = deadline.saturating_duration_since(self.time.now());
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
                .run(attempt(Arc::clone(self), self.time.now() + wait), wait)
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
                        backoff(tries).min(deadline.saturating_duration_since(self.time.now()));
                    self.time.sleep(pause);
                    if !again() {
                        return Err(e);
                    }
                    failed = Some(e);
                    continue;
                }
                Err(e) if e.kind == SignerErrorKind::Denied && refresh => {
                    refresh = false;
                    if self.backend.refresh_credential() && again() {
                        failed = Some(e);
                        continue;
                    }
                    return Err(e);
                }
                Err(e) if B::OWN_QUEUE && e.kind == SignerErrorKind::Throttled => {
                    return Err(failed.unwrap_or(e));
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

/// The fail-fast window of one class: after a failed signature, every one fails at once until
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
    keys: Pinned<B::Version>,
    label: String,
    /// One fail-fast window per [`SignatureClass`], in the order of [`SignatureClass::ALL`].
    windows: [Mutex<FailFast>; 2],
    /// Its part of the server's limiter, which has a limit in force or none; no share at all
    /// only in tests.
    share: Option<Share>,
}

impl<B: Backend> Signer<B> {
    /// The signer of the versions [`super::pins::pin`] let through, which is the only way to
    /// have a [`Pinned`]. `label` names the key in logs. Every request takes a slot of the
    /// limiter of `share`; several signers hold shares of one limiter.
    pub(super) fn new(
        link: Arc<Link<B>>,
        keys: Pinned<B::Version>,
        label: String,
        share: Option<Share>,
    ) -> Self {
        Self {
            link,
            keys,
            label,
            windows: Default::default(),
            share,
        }
    }

    /// The signer signed its self-test and is about to be used ([`Share::connected`]).
    pub(crate) fn connected(&self) {
        if let Some(share) = &self.share {
            share.connected();
        }
    }

    /// The version that signs.
    pub(crate) fn signing_version(&self) -> &KeyVersion<B::Version> {
        self.keys.signing()
    }

    /// The key's other pinned versions (older ones, and newer ones when the config pins an
    /// older one): trusted for verification, never used to sign.
    pub(crate) fn other_versions(&self) -> &[KeyVersion<B::Version>] {
        self.keys.others()
    }

    /// The key's name, for logs.
    pub(crate) fn label(&self) -> &str {
        &self.label
    }

    #[cfg(all(test, feature = "pkcs11", target_os = "linux"))]
    pub(super) fn backend_for_tests(&self) -> &B {
        &self.link.backend
    }

    /// The fail-fast window of `class`.
    fn window(&self, class: SignatureClass) -> &Mutex<FailFast> {
        match class {
            SignatureClass::Audit => &self.windows[0],
            SignatureClass::Token => &self.windows[1],
        }
    }

    /// Record how a signature of `class` that was asked of the backend went
    /// ([`FailFast::settle`]), and log when the window of the class opens or closes.
    fn settle(&self, class: SignatureClass, ok: bool) {
        let was_open = self
            .window(class)
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .settle(ok, self.link.time.now());
        if ok {
            if was_open {
                tracing::info!(
                    target: LOG_TARGET,
                    key = %self.label,
                    class = class.label(),
                    "{}",
                    B::WORDS.window_closed
                );
            }
        } else {
            if !was_open {
                tracing::warn!(
                    target: LOG_TARGET,
                    key = %self.label,
                    class = class.label(),
                    seconds = FAIL_FAST.as_secs(),
                    "{}",
                    B::WORDS.window_opened
                );
            }
        }
    }

    /// Whether the signer is still being connected ([`Share::connecting`]).
    fn is_connecting(&self) -> bool {
        self.share.as_ref().is_some_and(Share::is_connecting)
    }

    /// Take a slot of the limiter for one request of `class`: how long it waited for one, or
    /// `None` when there is none. With no limit in force there always is.
    fn slot(&self, class: SignatureClass, deadline: Instant) -> Option<Duration> {
        self.share
            .as_ref()
            .map_or(Some(Duration::ZERO), |s| s.take(class, deadline))
    }

    /// The error of a signature of `class` that the limiter, or the backend's own queue, held
    /// back, counted. The backend is not known to have failed, so the caller opens no window
    /// for it.
    fn held_back(&self, class: SignatureClass, detail: impl Into<String>) -> SignerError {
        if let Some(m) = &self.link.metrics {
            m.signer_rate_limited(class);
        }
        error::<B>(SignerErrorKind::Throttled, detail)
    }

    /// Ask the backend for a signature of `message`, by `deadline`, and check it.
    fn sign_now(
        &self,
        class: SignatureClass,
        message: &[u8],
        deadline: Instant,
    ) -> Result<Vec<u8>, SignerError> {
        let input: Arc<[u8]> = message.into();
        let version = &self.signing_version().version;
        self.link
            .call_by(
                |link, by| {
                    let (version, input) = (version.clone(), Arc::clone(&input));
                    async move {
                        let backend = &link.backend;
                        backend.sign_once(class, &version, &input, by).await
                    }
                },
                deadline,
                || self.slot(class, deadline).is_some(),
            )
            .and_then(|sig| {
                let ok = UnparsedPublicKey::new(&ED25519, &self.signing_version().public_key)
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
            })
    }

    /// Count a signature that was asked of the backend, log why there is none, and settle the
    /// window of its class.
    fn done(
        &self,
        class: SignatureClass,
        result: Result<Vec<u8>, SignerError>,
        took: Duration,
    ) -> Result<Vec<u8>, SignerError> {
        if let Some(m) = &self.link.metrics {
            m.signer_request(class, result.as_ref().err().map(|e| e.kind), took);
        }
        if let Err(e) = &result {
            tracing::warn!(
                target: LOG_TARGET,
                key = %self.label,
                version = &self.signing_version().version,
                class = class.label(),
                kind = e.kind.label(),
                error = %e.detail,
                "the external signer gave no usable signature"
            );
        }
        self.settle(class, result.is_ok());
        result
    }
}

impl<B: Backend> ExternalSigner for Signer<B> {
    fn backend(&self) -> &'static str {
        B::NAME
    }

    fn public_key(&self) -> Result<VerifyingKey, TokenError> {
        VerifyingKey::from_ed25519(self.signing_version().public_key)
    }

    fn is_deterministic(&self) -> bool {
        B::DETERMINISTIC
    }

    /// A signature whose class nobody stated is a token's.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.sign_class(SignatureClass::Token, message, None)
    }

    /// As [`ExternalSigner::sign`], ending its wait by `deadline`.
    fn sign_by(&self, message: &[u8], deadline: Instant) -> Result<Vec<u8>, SignerError> {
        self.sign_class(SignatureClass::Token, message, Some(deadline))
    }

    /// Ends its wait, the limiter's included, by `deadline` or after `max_wait`, whichever
    /// comes first. For a signer that is being connected `max_wait` begins once the limiter let
    /// the request through: nothing waits for its signatures but the read of its key, whose
    /// limit the wait for a slot has.
    fn sign_class(
        &self,
        class: SignatureClass,
        message: &[u8],
        deadline: Option<Instant>,
    ) -> Result<Vec<u8>, SignerError> {
        let longest = self.link.backend.max_message();
        if let Some(longest) = longest.filter(|longest| message.len() > *longest) {
            return Err(error::<B>(
                SignerErrorKind::MessageTooLarge,
                format!(
                    "the message to sign is {} bytes and the key service signs at most \
                     {longest}; it was not asked",
                    message.len()
                ),
            ));
        }
        let time = &self.link.time;
        let window = self.window(class);
        let gate = window
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .admit(time.now());
        // Dropped at the end of this call (also when it unwinds), after `settle`; a probe the
        // limiter holds back leaves the window as it was, and the next request is the probe.
        let _probe = (gate == Gate::Probe).then(|| ProbeGuard(window));
        if gate == Gate::Refuse {
            if let Some(m) = &self.link.metrics {
                m.signer_fail_fast();
            }
            return Err(error::<B>(
                SignerErrorKind::Unavailable,
                (B::WORDS.failing_fast)(FAIL_FAST),
            ));
        }
        let bound = || {
            let bound = time.now() + self.link.max_wait;
            deadline.map_or(bound, |d| d.min(bound))
        };
        let mut by = bound();
        let Some(waited) = self.slot(class, by) else {
            return Err(self.held_back(
                class,
                "max_signatures_per_second is used up, so this signature was not asked for",
            ));
        };
        if self.is_connecting() {
            by = bound();
        }
        let started = time.now();
        let result = self.sign_now(class, message, by);
        if B::OWN_QUEUE {
            if let Err(e) = &result {
                if e.kind == SignerErrorKind::Throttled {
                    return Err(self.held_back(class, e.detail.clone()));
                }
            }
        }
        if !waited.is_zero() {
            // The limiter's wait can leave the backend less than one attempt's time. An answer
            // that did not come in what was left says nothing about the backend.
            let left = by.saturating_duration_since(started);
            if left < self.link.timeout
                && matches!(&result, Err(e) if e.kind == SignerErrorKind::Timeout)
            {
                return Err(self.held_back(
                    class,
                    format!(
                        "max_signatures_per_second was used up, and the wait for it left {} ms \
                         for the answer, which did not come in them",
                        left.as_millis()
                    ),
                ));
            }
        }
        if let Err(e) = &result {
            if e.kind == SignerErrorKind::MessageTooLarge {
                if let Some(m) = &self.link.metrics {
                    let took = time.now().saturating_duration_since(started);
                    m.signer_request(class, Some(e.kind), took);
                }
                // The service answered, so it is there: its probe closes the window. Were the
                // window left as it is, whoever sends messages that are too long could use up
                // the probes and keep everyone else waiting.
                if gate == Gate::Probe {
                    window
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .settle(true, time.now());
                }
                tracing::warn!(
                    target: LOG_TARGET,
                    key = %self.label,
                    class = class.label(),
                    error = %e.detail,
                    closes_the_window = gate == Gate::Probe,
                    "the key service refused a message for its size"
                );
                return result;
            }
        }
        let took = time.now().saturating_duration_since(started);
        self.done(class, result, took)
    }
}

#[cfg(test)]
mod tests {
    use super::super::limiter::{Limiter, ManualTime};
    use super::super::pins::{kid, pin};
    use super::*;
    use ring::signature::KeyPair as _;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use SignatureClass::{Audit, Token};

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

    /// A thread that cannot be started is an error of the start, also inside a runtime (a keys
    /// reload connects there), and not a panic.
    #[tokio::test]
    async fn a_thread_that_cannot_start_is_an_error() {
        let e = Runner::start_on(&<Memory>::WORDS, |job| {
            drop(job);
            Err(std::io::Error::other("no more threads"))
        })
        .err()
        .expect("no thread, no runner");
        assert_eq!(format!("{e:#}"), "no thread: no more threads");
    }

    /// The bound on one signature is the core's: no backend can start with a longer one, even
    /// one whose own checks forgot it.
    #[test]
    fn no_backend_starts_with_a_longer_wait() {
        let start = |timeout_ms, attempts| {
            Link::start(<Memory>::new(ManualTime::new()), timeout_ms, attempts, None).map(|_| ())
        };
        for (timeout_ms, attempts) in [(2_500, 1), (1_200, 2), (1, 5)] {
            start(timeout_ms, attempts).unwrap();
        }
        for (timeout_ms, attempts) in [(2_501, 1), (1_201, 2), (u64::MAX, 5), (0, 1), (1, 0)] {
            let e = start(timeout_ms, attempts).unwrap_err().to_string();
            assert!(e.contains("at most 2500 ms"), "{e}");
        }
    }

    /// What [`Memory`] answers to one request.
    #[derive(Clone, Copy)]
    enum Answer {
        Fails(SignerErrorKind),
        /// Bytes that do not verify.
        Garbage,
    }

    /// A key in memory with the answers a test asks for, then good signatures. With `QUEUE`,
    /// "too many" is said by a queue of its own.
    struct Memory<const QUEUE: bool = false> {
        key: ring::signature::Ed25519KeyPair,
        time: Arc<ManualTime>,
        /// How long an answer takes, on the test's clock.
        takes: Mutex<Duration>,
        answers: Mutex<Vec<Answer>>,
        asked: AtomicUsize,
        refreshed: AtomicUsize,
    }

    impl<const QUEUE: bool> Memory<QUEUE> {
        fn new(time: Arc<ManualTime>) -> Self {
            let rng = ring::rand::SystemRandom::new();
            let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            Self {
                key: ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap(),
                time,
                takes: Mutex::default(),
                answers: Mutex::default(),
                asked: AtomicUsize::new(0),
                refreshed: AtomicUsize::new(0),
            }
        }
    }

    /// The longest message [`Memory`] signs.
    const LONGEST: usize = 100;

    impl<const QUEUE: bool> Backend for Memory<QUEUE> {
        const NAME: &'static str = "memory";
        const WORDS: Words<u64> = Words {
            thread: "memory-signer",
            no_runtime: "no runtime",
            no_thread: "no thread",
            failing_fast: |_| "failing fast".into(),
            bad_signature: |label, version| format!("{label} {version} does not verify"),
            window_opened: "failing",
            window_closed: "signing again",
        };
        const DETERMINISTIC: bool = true;
        const OWN_QUEUE: bool = QUEUE;
        type Version = u64;

        async fn read_listing(
            &self,
            _: &Wanted<u64>,
            _: Instant,
        ) -> Result<Listing<u64>, SignerError> {
            Err(error::<Self>(SignerErrorKind::Unavailable, "no listing"))
        }

        async fn sign_once(
            &self,
            _: SignatureClass,
            _: &u64,
            message: &[u8],
            by: Instant,
        ) -> Result<Vec<u8>, SignerError> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            let takes = *self.takes.lock().unwrap();
            self.time
                .advance(takes.min(by.saturating_duration_since(self.time.now())));
            let answer = {
                let mut answers = self.answers.lock().unwrap();
                (!answers.is_empty()).then(|| answers.remove(0))
            };
            match answer {
                None => Ok(self.key.sign(message).as_ref().to_vec()),
                Some(Answer::Fails(kind)) => Err(error::<Self>(kind, "as asked")),
                Some(Answer::Garbage) => Ok(vec![0; 64]),
            }
        }

        fn refresh_credential(&self) -> bool {
            self.refreshed.fetch_add(1, Ordering::SeqCst);
            true
        }

        fn max_message(&self) -> Option<usize> {
            Some(LONGEST)
        }
    }

    /// A [`Signer`] over [`Memory`] with a clock moved by hand.
    struct Fixture {
        signer: Signer<Memory>,
        time: Arc<ManualTime>,
        metrics: Arc<Metrics>,
    }

    /// The time one attempt has, on both clocks: far more than an answer from memory takes.
    const TIMEOUT: Duration = Duration::from_secs(2);

    impl Fixture {
        /// `rate` signatures a second when there is one, and up to `attempts` for each.
        fn new(rate: Option<u32>, attempts: u32) -> Self {
            let time = ManualTime::new();
            let share = rate.map(|r| Limiter::new(r, time.clone()).share("k"));
            Self::with(share, time, attempts)
        }

        fn with(share: Option<Share>, time: Arc<ManualTime>, attempts: u32) -> Self {
            let memory: Memory = Memory::new(time.clone());
            let public_key = memory.key.public_key().as_ref().try_into().unwrap();
            let metrics = Metrics::new();
            let millis = u64::try_from(TIMEOUT.as_millis()).unwrap();
            let link = Link::start_at(
                memory,
                millis,
                attempts,
                Some(metrics.clone()),
                time.clone(),
            )
            .unwrap();
            let listing = Listing {
                latest: Some(1),
                versions: vec![KeyVersion {
                    version: 1,
                    public_key,
                }],
            };
            let kids = [kid(&listing.versions[0])];
            let Ok(keys) = pin(&Wanted::Latest, &kids, &listing) else {
                panic!("the one version is pinned");
            };
            Self {
                signer: Signer::new(link, keys, "k".into(), share),
                time,
                metrics,
            }
        }

        fn memory(&self) -> &Memory {
            &self.signer.link.backend
        }

        /// The next requests answer so.
        fn answer(&self, answers: &[Answer]) {
            *self.memory().answers.lock().unwrap() = answers.to_vec();
        }

        /// Sign as `class`: how it went, and how many requests that took.
        fn sign(&self, class: SignatureClass) -> (Result<(), SignerErrorKind>, usize) {
            self.sign_until(class, None)
        }

        fn sign_until(
            &self,
            class: SignatureClass,
            within: Option<Duration>,
        ) -> (Result<(), SignerErrorKind>, usize) {
            let before = self.memory().asked.load(Ordering::SeqCst);
            let deadline = within.map(|d| self.time.now() + d);
            let got = self.signer.sign_class(class, b"message", deadline);
            let asked = self.memory().asked.load(Ordering::SeqCst) - before;
            (got.map(|_| ()).map_err(|e| e.kind), asked)
        }

        /// The value of one series.
        fn metric(&self, series: &str) -> u64 {
            let out = self.metrics.render();
            let line = out
                .lines()
                .find_map(|l| l.strip_prefix(series)?.strip_prefix(' '));
            line.unwrap_or_else(|| panic!("no {series}"))
                .parse()
                .unwrap()
        }

        /// Every signature asked of the signer so far, as `signer_request_duration_seconds`
        /// counts them.
        fn counted(&self) -> u64 {
            self.metric("attenuo_signer_request_duration_seconds_count")
        }
    }

    const DOWN: Answer = Answer::Fails(SignerErrorKind::Unavailable);
    const BUSY: Answer = Answer::Fails(SignerErrorKind::Throttled);
    const SIZE: Answer = Answer::Fails(SignerErrorKind::MessageTooLarge);
    const TOO_LARGE: &str = "attenuo_signer_requests_total{result=\"message_too_large\"}";

    /// A class whose signatures fail closes its own window only, in both directions, and each
    /// class has its own probe.
    #[test]
    fn a_failing_class_leaves_the_other_one_signing() {
        for (down, up) in [(Token, Audit), (Audit, Token)] {
            let f = Fixture::new(None, 1);
            f.answer(&[DOWN]);
            assert_eq!(f.sign(down), (Err(SignerErrorKind::Unavailable), 1));
            assert_eq!(f.sign(down), (Err(SignerErrorKind::Unavailable), 0));
            assert_eq!(f.sign(up), (Ok(()), 1));
            // The other class's success closed nothing.
            assert_eq!(f.sign(down), (Err(SignerErrorKind::Unavailable), 0));
            assert_eq!(f.metrics.signer_failing(down), Some(true));
            assert_eq!(f.metrics.signer_failing(up), Some(false));
            // Both windows open: a probe of one is not the probe of the other.
            f.answer(&[DOWN]);
            assert_eq!(f.sign(up), (Err(SignerErrorKind::Unavailable), 1));
            f.time.advance(FAIL_FAST);
            f.answer(&[DOWN]);
            assert_eq!(f.sign(up), (Err(SignerErrorKind::Unavailable), 1));
            assert_eq!(f.sign(down), (Ok(()), 1));
            assert_eq!(f.sign(up), (Err(SignerErrorKind::Unavailable), 0));
            f.time.advance(FAIL_FAST);
            assert_eq!(f.sign(up), (Ok(()), 1));
        }
    }

    /// A signature whose class nobody stated is a token's.
    #[test]
    fn a_signature_without_a_class_is_a_tokens() {
        let f = Fixture::new(None, 1);
        f.answer(&[DOWN]);
        assert!(f.signer.sign(b"m").is_err());
        assert_eq!(f.sign(Token), (Err(SignerErrorKind::Unavailable), 0));
        assert_eq!(f.sign(Audit), (Ok(()), 1));
        let by = f.time.now() + TIMEOUT;
        assert!(f.signer.sign_by(b"m", by).is_err());
        assert_eq!(f.metrics.signer_failing(Token), Some(true));
    }

    /// The service saying it is asked too often opens the window of the class that asked, is
    /// not asked again for that signature, and the probe after the window closes it.
    #[test]
    fn a_throttled_service_closes_the_window_of_its_class() {
        for (class, other) in [(Token, Audit), (Audit, Token)] {
            let f = Fixture::new(None, 5);
            f.answer(&[BUSY]);
            assert_eq!(f.sign(class), (Err(SignerErrorKind::Throttled), 1));
            assert_eq!(f.sign(class), (Err(SignerErrorKind::Unavailable), 0));
            assert_eq!(f.sign(other), (Ok(()), 1));
            f.time.advance(FAIL_FAST);
            assert_eq!(f.sign(class), (Ok(()), 1));
            assert_eq!(f.sign(class), (Ok(()), 1));
            let throttled = "attenuo_signer_requests_total{result=\"throttled\"}";
            assert_eq!(f.metric(throttled), 1);
            // Not the limiter's doing.
            let held = format!(
                "attenuo_signer_rate_limited_total{{class=\"{}\"}}",
                class.label()
            );
            assert_eq!(f.metric(&held), 0);
        }
    }

    /// A message longer than the service signs is refused before everything: no request, no
    /// slot, no window opened, no count of a failure, also inside an open window.
    #[test]
    fn a_message_too_long_counts_nothing() {
        let f = Fixture::new(Some(5), 1);
        let long = [0u8; LONGEST + 1];
        for class in SignatureClass::ALL {
            for _ in 0..10 {
                let e = f.signer.sign_class(class, &long, None).unwrap_err();
                assert_eq!(e.kind, SignerErrorKind::MessageTooLarge);
                assert!(e.detail.contains("101 bytes"), "{}", e.detail);
            }
            assert_eq!(f.metrics.signer_failing(class), None);
        }
        assert_eq!(f.memory().asked.load(Ordering::SeqCst), 0);
        assert_eq!(f.counted(), 0);
        // No window, and every slot is still there: three for tokens, two kept for the audit log.
        for _ in 0..3 {
            assert_eq!(f.sign(Token), (Ok(()), 1));
        }
        f.answer(&[DOWN]);
        assert_eq!(f.sign(Audit), (Err(SignerErrorKind::Unavailable), 1));
        let e = f.signer.sign_class(Audit, &long, None).unwrap_err();
        assert_eq!(e.kind, SignerErrorKind::MessageTooLarge);
        // It was not the probe either.
        f.time.advance(FAIL_FAST);
        assert!(f.signer.sign_class(Audit, &long, None).is_err());
        assert_eq!(f.sign(Audit), (Ok(()), 1));
        // The longest message is signed.
        let longest = [0u8; LONGEST];
        assert!(f.signer.sign_class(Audit, &longest, None).is_ok());
    }

    /// When it is the service that refuses the message for its size, it was asked once and that
    /// is counted, no window opens, and nothing counts as a failure of the service.
    #[test]
    fn a_message_the_service_refuses_for_its_size_opens_no_window() {
        for class in SignatureClass::ALL {
            let f = Fixture::new(None, 5);
            f.answer(&[SIZE]);
            assert_eq!(f.sign(class), (Err(SignerErrorKind::MessageTooLarge), 1));
            assert_eq!(f.metrics.signer_failing(class), None);
            assert_eq!(f.counted(), 1);
            assert_eq!(f.metric(TOO_LARGE), 1);
            assert_eq!(f.sign(class), (Ok(()), 1));
        }
    }

    /// Messages that are too long do not use up the probes after an outage: the service answered
    /// the probe, so the window closes for everyone.
    #[test]
    fn a_probe_refused_for_its_size_closes_the_window() {
        for class in SignatureClass::ALL {
            let f = Fixture::new(None, 5);
            f.answer(&[DOWN; 5]);
            assert_eq!(f.sign(class), (Err(SignerErrorKind::Unavailable), 5));
            f.time.advance(FAIL_FAST);
            f.answer(&[SIZE]);
            assert_eq!(f.sign(class), (Err(SignerErrorKind::MessageTooLarge), 1));
            assert_eq!(f.signer.window(class).lock().unwrap().open_until, None);
            // No signature was made yet, so the class still shows as failing.
            assert_eq!(f.metrics.signer_failing(class), Some(true));
            assert_eq!(f.sign(class), (Ok(()), 1));
            assert_eq!(f.metrics.signer_failing(class), Some(false));
        }
    }

    /// Every request takes a slot: a signature that is tried again stops when there is none
    /// left, and answers what the service said.
    #[test]
    fn a_retry_takes_a_slot() {
        let f = Fixture::new(Some(5), 5);
        f.answer(&[DOWN; 5]);
        // Three slots are not reserved. The pauses add up to less than one more.
        assert_eq!(f.sign(Token), (Err(SignerErrorKind::Unavailable), 3));
        assert!(f.time.passed() < Duration::from_millis(200));
        // The service failed, so the window is open, and the limiter held no signature back.
        assert_eq!(f.sign(Token), (Err(SignerErrorKind::Unavailable), 0));
        let held = "attenuo_signer_rate_limited_total{class=\"token\"}";
        assert_eq!(f.metric(held), 0);
        // Without the limit, all five.
        let f = Fixture::new(None, 5);
        f.answer(&[DOWN; 5]);
        assert_eq!(f.sign(Token), (Err(SignerErrorKind::Unavailable), 5));
    }

    /// The request after the credential was read again takes a slot too.
    #[test]
    fn the_request_with_a_new_credential_takes_a_slot() {
        let denied = Answer::Fails(SignerErrorKind::Denied);
        for (used, want) in [(1, (Ok(()), 2)), (2, (Err(SignerErrorKind::Denied), 1))] {
            let f = Fixture::new(Some(5), 1);
            for _ in 0..used {
                assert_eq!(f.sign(Token), (Ok(()), 1));
            }
            f.answer(&[denied]);
            assert_eq!(f.sign(Token), want, "{used} used");
            assert_eq!(f.memory().refreshed.load(Ordering::SeqCst), 1);
        }
    }

    /// The backend's queue drops the second attempt. The answer is why there was a second: the
    /// failure of the first, or the refusal after which the credential was read again.
    #[test]
    fn what_failed_first_is_the_answer_when_the_queue_drops_the_retry() {
        for first in [SignerErrorKind::Unavailable, SignerErrorKind::Denied] {
            let time = ManualTime::new();
            let memory = Memory::<true>::new(time.clone());
            let link = Link::start_at(memory, 2_000, 2, None, time.clone()).unwrap();
            let ask = || {
                let attempt = |link: Arc<Link<Memory<true>>>, by| async move {
                    link.backend.sign_once(Token, &1, b"message", by).await
                };
                link.call_by(attempt, time.now() + TIMEOUT, || true)
            };
            *link.backend.answers.lock().unwrap() = vec![Answer::Fails(first), BUSY, BUSY];
            assert_eq!(ask().unwrap_err().kind, first);
            assert_eq!(link.backend.asked.load(Ordering::SeqCst), 2);
            assert_eq!(ask().unwrap_err().kind, SignerErrorKind::Throttled);
        }
    }

    /// Of several attempts that failed before that, the last one is the answer: it says how the
    /// backend is now.
    #[test]
    fn the_last_failure_is_the_answer_when_the_queue_drops_the_retry() {
        use SignerErrorKind::{Denied, Timeout, Unavailable};
        for (first, last) in [
            (Unavailable, Timeout),
            (Timeout, Unavailable),
            (Denied, Unavailable),
            (Unavailable, Denied),
        ] {
            let time = ManualTime::new();
            let link = Link::start_at(
                Memory::<true>::new(time.clone()),
                600,
                3,
                None,
                time.clone(),
            );
            let link = link.unwrap();
            *link.backend.answers.lock().unwrap() =
                vec![Answer::Fails(first), Answer::Fails(last), BUSY];
            let attempt = |link: Arc<Link<Memory<true>>>, by| async move {
                link.backend.sign_once(Token, &1, b"message", by).await
            };
            let got = link.call_by(attempt, time.now() + TIMEOUT, || true);
            assert_eq!(got.unwrap_err().kind, last, "{first:?}");
            assert_eq!(link.backend.asked.load(Ordering::SeqCst), 3);
        }
    }

    /// Only what may pass by itself is asked again.
    #[test]
    fn a_refusal_and_a_bad_signature_are_not_asked_again() {
        for (answer, kind) in [
            (BUSY, SignerErrorKind::Throttled),
            (
                Answer::Fails(SignerErrorKind::BadResponse),
                SignerErrorKind::BadResponse,
            ),
            (Answer::Garbage, SignerErrorKind::BadSignature),
        ] {
            let f = Fixture::new(None, 5);
            f.answer(&[answer]);
            assert_eq!(f.sign(Token), (Err(kind), 1));
        }
        // Without a queue of the backend's own, "too many" is the service's last word, also
        // after another failure.
        let f = Fixture::new(None, 5);
        f.answer(&[DOWN, BUSY]);
        assert_eq!(f.sign(Token), (Err(SignerErrorKind::Throttled), 2));
    }

    /// With its slots used up a token signature fails at once, asks nothing, opens no window
    /// and is no failure of the service; the audit log still has its slots.
    #[test]
    fn the_limiter_refuses_tokens_without_opening_a_window() {
        let f = Fixture::new(Some(5), 1);
        for _ in 0..3 {
            assert_eq!(f.sign(Token), (Ok(()), 1));
        }
        for _ in 0..4 {
            assert_eq!(f.sign(Token), (Err(SignerErrorKind::Throttled), 0));
        }
        assert_eq!(f.time.passed(), Duration::ZERO, "a token signature waited");
        assert_eq!(
            f.metric("attenuo_signer_rate_limited_total{class=\"token\"}"),
            4
        );
        assert_eq!(f.counted(), 3);
        assert_eq!(f.metrics.signer_failing(Token), Some(false));
        for _ in 0..2 {
            assert_eq!(f.sign(Audit), (Ok(()), 1));
        }
        assert_eq!(f.time.passed(), Duration::ZERO);
        // The next slot after the reserve is whole again: no window holds it back.
        f.time.advance(Duration::from_millis(600));
        assert_eq!(f.sign(Token), (Ok(()), 1));
        assert_eq!(f.metric("attenuo_signer_fail_fast_total"), 0);
    }

    /// The window comes before the limiter: what it refuses takes no slot. A probe that finds
    /// no slot leaves the window as it was, and the next request is the probe.
    #[test]
    fn a_probe_without_a_slot_leaves_the_next_one_to_probe() {
        let f = Fixture::new(Some(5), 1);
        f.answer(&[DOWN]);
        assert_eq!(f.sign(Token), (Err(SignerErrorKind::Unavailable), 1));
        for _ in 0..20 {
            assert_eq!(f.sign(Token), (Err(SignerErrorKind::Unavailable), 0));
        }
        f.time.advance(FAIL_FAST);
        for _ in 0..5 {
            assert_eq!(f.sign(Audit), (Ok(()), 1));
        }
        for _ in 0..2 {
            assert_eq!(f.sign(Token), (Err(SignerErrorKind::Throttled), 0));
        }
        assert_eq!(f.metrics.signer_failing(Token), Some(true));
        f.time.advance(Duration::from_secs(1));
        // Still the one probe: its failure opens the window again.
        f.answer(&[DOWN]);
        assert_eq!(f.sign(Token), (Err(SignerErrorKind::Unavailable), 1));
        assert_eq!(f.sign(Token), (Err(SignerErrorKind::Unavailable), 0));
        f.time.advance(FAIL_FAST);
        assert_eq!(f.sign(Token), (Ok(()), 1));
        assert_eq!(f.sign(Token), (Ok(()), 1));
    }

    /// The bound on one signature holds with the limiter's wait in it, retries and all.
    #[test]
    fn the_limiters_wait_is_part_of_the_bound() {
        let f = Fixture::new(Some(5), 2);
        for _ in 0..5 {
            assert_eq!(f.sign(Audit), (Ok(()), 1));
        }
        *f.memory().takes.lock().unwrap() = TIMEOUT;
        f.answer(&[Answer::Fails(SignerErrorKind::Timeout); 2]);
        assert_eq!(f.sign(Audit), (Err(SignerErrorKind::Timeout), 2));
        let bound = max_wait(2_000, 2);
        assert_eq!(f.time.passed(), bound);
        // The first attempt had its whole time, so the service failed.
        assert_eq!(f.sign(Audit), (Err(SignerErrorKind::Unavailable), 0));
        // The caller's deadline ends the wait for a slot too: none comes in 100 ms.
        let f = Fixture::new(Some(5), 2);
        for _ in 0..5 {
            assert_eq!(f.sign(Audit), (Ok(()), 1));
        }
        let soon = Some(Duration::from_millis(100));
        assert_eq!(
            f.sign_until(Audit, soon),
            (Err(SignerErrorKind::Throttled), 0)
        );
        assert_eq!(f.time.passed(), Duration::ZERO);
        // One comes in 200 ms, and the signature with it: no window was opened.
        assert_eq!(f.sign(Audit), (Ok(()), 1));
        assert_eq!(f.time.passed(), Duration::from_millis(200));
        assert_eq!(
            f.metric("attenuo_signer_rate_limited_total{class=\"audit\"}"),
            1
        );
    }

    /// The bound of a signer being connected begins after the wait for its slots, which is no
    /// signature's: each of its attempts has its whole time.
    #[test]
    fn the_wait_of_a_signer_being_connected_is_no_part_of_the_bound() {
        let time = ManualTime::new();
        let limiter = Limiter::new(5, time.clone());
        while limiter.audit_slot(Duration::ZERO).is_some() {}
        let share = limiter.share("a").connecting(Duration::from_secs(5));
        let f = Fixture::with(Some(share), time, 1);
        *f.memory().takes.lock().unwrap() = TIMEOUT;
        f.answer(&[Answer::Fails(SignerErrorKind::Timeout)]);
        assert_eq!(f.sign(Token), (Err(SignerErrorKind::Timeout), 1));
        // Three slots at five a second, then the request.
        assert_eq!(f.time.passed(), Duration::from_millis(600) + TIMEOUT);
    }

    /// An answer that did not come in the little time the limiter's wait left says nothing
    /// about the service: no window opens. Any other failure still does, and so does the same
    /// deadline without a wait.
    #[test]
    fn a_wait_that_leaves_too_little_time_opens_no_window() {
        let late = Answer::Fails(SignerErrorKind::Timeout);
        let within = Some(Duration::from_millis(1_200));
        for (used, answer, want, open) in [
            (5, late, SignerErrorKind::Throttled, false),
            (5, DOWN, SignerErrorKind::Unavailable, true),
            (0, late, SignerErrorKind::Timeout, true),
        ] {
            let f = Fixture::new(Some(5), 1);
            for _ in 0..used {
                assert_eq!(f.sign(Audit), (Ok(()), 1));
            }
            let counted = f.counted();
            f.answer(&[answer]);
            assert_eq!(f.sign_until(Audit, within), (Err(want), 1));
            assert_eq!(f.counted() - counted, u64::from(open));
            f.time.advance(Duration::from_secs(1));
            let after = f.sign(Audit);
            if open {
                assert_eq!(after, (Err(SignerErrorKind::Unavailable), 0));
            } else {
                assert_eq!(after, (Ok(()), 1));
            }
        }
    }

    /// Two signers with shares of one limiter ask for no more than its rate together, and one
    /// that signs all it can leaves the other its part.
    #[test]
    fn signers_share_one_limiter() {
        let time = ManualTime::new();
        let limiter = Limiter::new(10, time.clone());
        let [a, b] =
            ["a", "b"].map(|name| Fixture::with(Some(limiter.share(name)), time.clone(), 1));
        time.advance(Duration::from_secs(1));
        let signed = |f: &Fixture| (0..20).filter(|_| f.sign(Token).0.is_ok()).count();
        assert_eq!((signed(&a), signed(&b)), (4, 4));
        // The reserve is one for both. The next slot is 100 ms away.
        // The slots are asked for directly: a request to the backend within so short a time
        // would hang on how fast this machine is.
        const SOON: Duration = Duration::from_millis(90);
        let audits = |f: &Fixture| {
            (0..5)
                .filter(|_| f.signer.slot(Audit, time.now() + SOON).is_some())
                .count()
        };
        assert_eq!((audits(&a), audits(&b)), (2, 0));
    }
}
