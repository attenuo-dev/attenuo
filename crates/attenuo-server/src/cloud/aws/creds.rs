//! The AWS credentials of a cloud signer (ADR-0041 section 4): where they come from
//! ([`CredentialSource`]) and one object per configured connection that keeps them fresh
//! ([`CredentialProvider`]).
//!
//! - `web_identity`: `AssumeRoleWithWebIdentity` at a configured STS endpoint, with a token
//!   file (IRSA, or any OIDC workload identity);
//! - `container`: a configured URL with a token file (EKS Pod Identity, ECS);
//! - `static`: an access key in two files, with a warning at start.
//!
//! Every path, role and URL is a setting. No `AWS_*` environment variable is read: a chain of
//! defaults can pick up a developer's key where a role was meant.
//!
//! **One refresh at a time.** A provider runs one thread, and only that thread asks for
//! credentials: at two thirds of their lifetime, and when a caller needs new ones
//! ([`CredentialProvider::credentials`] once they have expired, [`CredentialProvider::refresh`]
//! once AWS refused them). Callers wait for the refresh in progress and share its outcome. The
//! token file is read again for each. A refresh that fails leaves the credentials in use until
//! they expire, and is tried again after 1 s, then after twice as long each time, up to 60 s.
//! However many callers there are and however short the credentials live, a refresh starts 1 s
//! after the end of the one before it at the earliest.
//!
//! **What it never does**: put a token or a secret in a message, a log line or a `Debug`; hand
//! out expired credentials; follow a redirect; or send a token over plain `http://` but to the
//! addresses [`super::super::http::Endpoint::parse`] takes.

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use serde::Deserialize;
use tokio::sync::{mpsc, watch};
use zeroize::{Zeroize as _, Zeroizing};

use super::sigv4::AwsCredentials;
use super::xml;
use crate::cloud::http::{secret_header, Answer, Client, Endpoint, HttpError};

/// The link-local addresses a `container` source may use over plain `http://`: the ECS
/// endpoint and the EKS Pod Identity agent.
pub const CONTAINER_ADDRESSES: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(169, 254, 170, 2)),
    IpAddr::V4(Ipv4Addr::new(169, 254, 170, 23)),
];

/// Within this of their expiry, credentials are [`CredentialStatus::Expiring`].
pub const EXPIRING_WITHIN: Duration = Duration::from_secs(5 * 60);

/// The `RoleSessionName` sent to STS: the name CloudTrail shows for the session.
const ROLE_SESSION_NAME: &str = "attenuo";
/// Longest token file, in bytes.
const MAX_TOKEN_BYTES: u64 = 16 * 1024;
/// Longest file of a static key, in bytes.
const MAX_KEY_FILE_BYTES: u64 = 4 * 1024;
/// Largest answer read.
const MAX_BODY: usize = xml::MAX_DOCUMENT;
/// Tries of the first refresh, at start, while it fails in a way that may pass.
const START_ATTEMPTS: u32 = 3;
/// The shortest time between the end of one refresh and the start of the next, and the first
/// pause after a failed one.
const MIN_PAUSE: Duration = Duration::from_secs(1);
/// The longest pause after a failed refresh.
const MAX_PAUSE: Duration = Duration::from_secs(60);
/// Credentials are refreshed at least this often, whatever expiry the answer gives.
const MAX_AGE: Duration = Duration::from_secs(12 * 60 * 60);
/// The error codes of STS's `400` answers that say nothing about the token or the role: STS
/// could not reach the identity provider, or takes no more requests now.
const PASSING_CODES: [&str; 4] = [
    "IDPCommunicationError",
    "Throttling",
    "ThrottlingException",
    "RequestLimitExceeded",
];
/// The longest sleep of the thread, so that a wall clock set forward is noticed.
const MAX_SLEEP: Duration = Duration::from_secs(30);

/// Where credentials come from. Paths, a role and URLs; no secret. `Debug` shows a URL's scheme,
/// host and port only: the path of a container's credentials URL can identify the task.
#[derive(Clone, PartialEq, Eq)]
pub enum CredentialSource {
    /// `credentials = "web_identity"`.
    WebIdentity {
        /// The STS server: scheme, host and port.
        sts_endpoint: String,
        /// The role to assume.
        role_arn: String,
        /// The OIDC token of this workload, read again at each refresh.
        web_identity_token_path: PathBuf,
        /// The only CA certificates trusted for `sts_endpoint`, instead of the built-in roots.
        ca_pem_path: Option<PathBuf>,
    },
    /// `credentials = "container"`.
    Container {
        /// The URL that answers with the credentials.
        credentials_url: String,
        /// The value of the `Authorization` header, read again at each refresh. EKS Pod
        /// Identity needs one; ECS may have none.
        authorization_token_path: Option<PathBuf>,
        /// The only CA certificates trusted for an `https://` URL, instead of the built-in
        /// roots.
        ca_pem_path: Option<PathBuf>,
    },
    /// `credentials = "static"`: a long-lived key. The files must not be open to others.
    Static {
        /// The file with the access key id.
        access_key_id_path: PathBuf,
        /// The file with the secret access key.
        secret_access_key_path: PathBuf,
    },
}

impl std::fmt::Debug for CredentialSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let origin = |url: &str| {
            reqwest::Url::parse(url).map_or_else(
                |_| "not a URL".to_owned(),
                |u| u.origin().ascii_serialization(),
            )
        };
        // By name and with no `..`, so that a new field does not build until it is added here.
        match self {
            Self::WebIdentity {
                sts_endpoint,
                role_arn,
                web_identity_token_path,
                ca_pem_path,
            } => f
                .debug_struct("WebIdentity")
                .field("sts_endpoint", &origin(sts_endpoint))
                .field("role_arn", role_arn)
                .field("web_identity_token_path", web_identity_token_path)
                .field("ca_pem_path", ca_pem_path)
                .finish(),
            Self::Container {
                credentials_url,
                authorization_token_path,
                ca_pem_path,
            } => f
                .debug_struct("Container")
                .field("credentials_url", &origin(credentials_url))
                .field("authorization_token_path", authorization_token_path)
                .field("ca_pem_path", ca_pem_path)
                .finish(),
            Self::Static {
                access_key_id_path,
                secret_access_key_path,
            } => f
                .debug_struct("Static")
                .field("access_key_id_path", access_key_id_path)
                .field("secret_access_key_path", secret_access_key_path)
                .finish(),
        }
    }
}

impl CredentialSource {
    /// The value of the `credentials` key.
    pub fn name(&self) -> &'static str {
        match self {
            Self::WebIdentity { .. } => "web_identity",
            Self::Container { .. } => "container",
            Self::Static { .. } => "static",
        }
    }
}

/// What a [`CredentialProvider`] is made from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialSettings {
    /// The config section, for messages: `[issuer.aws_kms]`.
    pub section: &'static str,
    /// Where the credentials come from.
    pub source: CredentialSource,
    /// The bound on one request for credentials.
    pub timeout: Duration,
}

/// What `/readyz` shows as `checks.signer_credentials`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialStatus {
    /// Valid for more than [`EXPIRING_WITHIN`], or without an expiry.
    Ok,
    /// Valid, and within [`EXPIRING_WITHIN`] of their expiry: the refreshes since two thirds of
    /// the lifetime failed (or the source hands out credentials that short).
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
    fn new(kind: CredentialErrorKind, detail: impl Into<String>) -> Self {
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
struct Issued {
    creds: Arc<AwsCredentials>,
    expires: Option<SystemTime>,
}

impl Issued {
    fn is_valid(&self) -> bool {
        self.expires.is_none_or(|e| SystemTime::now() < e)
    }
}

/// What the callers and the refresh thread share.
struct State {
    current: Issued,
    /// The error of the last refresh, when it failed.
    last_error: Option<CredentialError>,
    /// When the last refresh ended.
    ended: Instant,
}

impl State {
    /// What the last refresh gave. Never expired credentials.
    fn outcome(&self) -> Result<Arc<AwsCredentials>, CredentialError> {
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
enum Look {
    Answer(Result<Arc<AwsCredentials>, CredentialError>),
    Wait(u64),
}

/// The work of the refresh thread.
type Job = Box<dyn FnOnce() + Send>;

/// The credentials of one configured connection, kept fresh by a thread of its own. Shared by
/// every signer on the connection. The thread ends when the provider is dropped.
pub struct CredentialProvider {
    section: &'static str,
    source: &'static str,
    state: Arc<Mutex<State>>,
    /// Asks the thread for a refresh, naming the count of [`done`](Self::done) the caller saw.
    demand: mpsc::UnboundedSender<u64>,
    /// How many refreshes have ended. Counted, and read to wait for the next one, with `state`
    /// locked.
    done: watch::Receiver<u64>,
}

impl std::fmt::Debug for CredentialProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialProvider")
            .field("section", &self.section)
            .field("source", &self.source)
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl CredentialProvider {
    /// Check `settings`, get the first credentials (up to three tries while the endpoint cannot
    /// be reached) and start the refresh thread. Blocks; it may be called inside a runtime.
    ///
    /// # Errors
    ///
    /// A setting that is not usable, or the reason there are no credentials. The message starts
    /// with the section and holds no token or secret.
    pub fn connect(settings: &CredentialSettings) -> anyhow::Result<Arc<Self>> {
        Self::connect_on(settings, |job| {
            std::thread::Builder::new()
                .name("attenuo-aws-creds".into())
                .spawn(job)
                .map(drop)
        })
    }

    /// [`connect`](Self::connect), with the refresh thread started by `spawn`.
    fn connect_on(
        settings: &CredentialSettings,
        spawn: impl FnOnce(Job) -> std::io::Result<()>,
    ) -> anyhow::Result<Arc<Self>> {
        let section = settings.section;
        let source = Source::new(settings).map_err(|e| anyhow::anyhow!("{section} {e}"))?;
        let name = settings.source.name();
        if name == "static" {
            tracing::warn!(
                "{section} credentials = \"static\": a long-lived access key is on this host and \
                 nothing rotates it; use web_identity or container where the platform has them"
            );
        }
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
                let first = match source.first().await {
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
        let bound = (settings.timeout + 2 * MIN_PAUSE) * START_ATTEMPTS;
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

    /// The credentials to sign with now. They are returned at once while they are valid; when
    /// they have expired, this waits for a refresh, or fails at once when the last one ended
    /// less than 1 s ago. The caller bounds its wait, and may drop this future at any time.
    ///
    /// # Errors
    ///
    /// The credentials have expired, and the refresh failed or gave others that have expired
    /// too.
    pub async fn credentials(&self) -> Result<Arc<AwsCredentials>, CredentialError> {
        self.valid(None).await
    }

    /// New credentials in place of `refused`, which AWS answered with a 403. When others are
    /// already in use, those; otherwise this waits for a refresh. Callers that ask together
    /// share one refresh.
    ///
    /// The answer is `refused` itself ([`Arc::ptr_eq`]) when the last refresh ended less than
    /// 1 s ago and gave these: a refusal of credentials that new is not about their age, so
    /// asking AWS again with them is no use.
    ///
    /// # Errors
    ///
    /// The refresh failed, or gave credentials that have expired since.
    pub async fn refresh(
        &self,
        refused: &Arc<AwsCredentials>,
    ) -> Result<Arc<AwsCredentials>, CredentialError> {
        self.valid(Some(refused)).await
    }

    /// Valid credentials other than `refused`, or the outcome of a refresh.
    async fn valid(
        &self,
        refused: Option<&Arc<AwsCredentials>>,
    ) -> Result<Arc<AwsCredentials>, CredentialError> {
        match self.look(refused) {
            Look::Answer(answer) => answer,
            Look::Wait(seen) => self.refreshed(seen).await,
        }
    }

    fn look(&self, refused: Option<&Arc<AwsCredentials>>) -> Look {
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
    async fn refreshed(&self, seen: u64) -> Result<Arc<AwsCredentials>, CredentialError> {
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

    /// The source's name, for logs: `web_identity`, `container` or `static`.
    pub fn source(&self) -> &'static str {
        self.source
    }
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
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
struct Refresher {
    section: &'static str,
    source: Source,
    state: Arc<Mutex<State>>,
    done: watch::Sender<u64>,
}

impl Refresher {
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
    fn ended(&self, result: Result<Issued, CredentialError>, failures: &mut u32) -> Option<Due> {
        let (section, source) = (self.section, self.source.name());
        let due = match &result {
            Ok(issued) => {
                *failures = 0;
                tracing::info!(source, "{section}: the cloud credentials were refreshed");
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

/// A checked [`CredentialSource`], with its HTTP client.
enum Source {
    WebIdentity {
        client: Client,
        role_arn: String,
        token_path: PathBuf,
    },
    Container {
        client: Client,
        token_path: Option<PathBuf>,
    },
    Static {
        id_path: PathBuf,
        secret_path: PathBuf,
    },
}

impl Source {
    /// The error follows the section's name.
    fn new(settings: &CredentialSettings) -> Result<Self, String> {
        if settings.timeout.is_zero() {
            return Err("the timeout of a credential request must be above 0".into());
        }
        let client = |endpoint: Endpoint, ca: &Option<PathBuf>| {
            Client::new(endpoint, settings.timeout, ca.as_deref())
        };
        match &settings.source {
            CredentialSource::WebIdentity {
                sts_endpoint,
                role_arn,
                web_identity_token_path,
                ca_pem_path,
            } => {
                let endpoint =
                    Endpoint::parse(sts_endpoint, &[]).map_err(|e| format!("sts_endpoint {e}"))?;
                if !endpoint.is_base() {
                    return Err(
                        "sts_endpoint is the STS server only (scheme, host, port), with \
                                no path"
                            .into(),
                    );
                }
                if !is_role_arn(role_arn) {
                    return Err("role_arn is not the ARN of an IAM role \
                                (arn:<partition>:iam::<account>:role/<name>)"
                        .into());
                }
                Ok(Self::WebIdentity {
                    client: client(endpoint, ca_pem_path)?,
                    role_arn: role_arn.clone(),
                    token_path: web_identity_token_path.clone(),
                })
            }
            CredentialSource::Container {
                credentials_url,
                authorization_token_path,
                ca_pem_path,
            } => {
                let endpoint = Endpoint::parse(credentials_url, &CONTAINER_ADDRESSES)
                    .map_err(|e| format!("credentials_url {e}"))?;
                Ok(Self::Container {
                    client: client(endpoint, ca_pem_path)?,
                    token_path: authorization_token_path.clone(),
                })
            }
            CredentialSource::Static {
                access_key_id_path,
                secret_access_key_path,
            } => Ok(Self::Static {
                id_path: access_key_id_path.clone(),
                secret_path: secret_access_key_path.clone(),
            }),
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Self::WebIdentity { .. } => "web_identity",
            Self::Container { .. } => "container",
            Self::Static { .. } => "static",
        }
    }

    /// The first credentials: tried again while the failure may pass.
    async fn first(&self) -> Result<Issued, CredentialError> {
        let mut tries = 1;
        loop {
            match self.fetch(tries == 1).await {
                Err(e) if e.is_transient() && tries < START_ATTEMPTS => {
                    tries += 1;
                    tokio::time::sleep(MIN_PAUSE / 4).await;
                }
                other => return other,
            }
        }
    }

    /// Get credentials once, reading every file again. `warn`: log a token file that others
    /// can read.
    async fn fetch(&self, warn: bool) -> Result<Issued, CredentialError> {
        match self {
            Self::WebIdentity {
                client,
                role_arn,
                token_path,
            } => {
                let token = read_token("web_identity_token_path", token_path, warn)?;
                assume_role(client, role_arn, &token).await
            }
            Self::Container { client, token_path } => {
                let token = match token_path {
                    Some(p) => Some(read_token("authorization_token_path", p, warn)?),
                    None => None,
                };
                from_container(client, token.as_ref().map(|t| t.as_str())).await
            }
            Self::Static {
                id_path,
                secret_path,
            } => {
                let read = |key: &str, path: &Path| {
                    crate::tls::read_file(path, MAX_KEY_FILE_BYTES, true)
                        .map(Zeroizing::new)
                        .map_err(|why| file_error(key, path, &why))
                        .and_then(|bytes| one_line(key, path, &bytes))
                };
                let id = read("access_key_id_path", id_path)?;
                let secret = read("secret_access_key_path", secret_path)?;
                usable(&id, &secret, None)
                    .map(|creds| Issued {
                        creds: Arc::new(creds),
                        expires: None,
                    })
                    .map_err(|why| CredentialError::new(CredentialErrorKind::File, why))
            }
        }
    }
}

/// `POST` `AssumeRoleWithWebIdentity`, with the parameters in the form body so that the token
/// is in no URL. The call carries no AWS signature: the token is what proves the caller.
async fn assume_role(
    client: &Client,
    role_arn: &str,
    token: &str,
) -> Result<Issued, CredentialError> {
    let form = form_urlencoded::Serializer::new(String::new())
        .append_pair("Action", "AssumeRoleWithWebIdentity")
        .append_pair("Version", "2011-06-15")
        .append_pair("RoleArn", role_arn)
        .append_pair("RoleSessionName", ROLE_SESSION_NAME)
        .append_pair("WebIdentityToken", token)
        .finish();
    let request = client
        .request(reqwest::Method::POST, "/")
        .map_err(|e| http_error("STS", &e))?
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded; charset=utf-8",
        )
        .body(form);
    let answer = client
        .send(request, MAX_BODY)
        .await
        .map_err(|e| http_error("STS", &e))?;
    if answer.status != 200 {
        return Err(refused("STS", &answer, xml::error_code(&answer.body)));
    }
    let bad = |why: &str| {
        CredentialError::new(
            CredentialErrorKind::BadAnswer,
            format!("STS answered, but {why}"),
        )
    };
    let c = xml::sts_credentials(&answer.body).map_err(bad)?;
    issued(
        c.access_key_id,
        c.secret_access_key,
        c.session_token,
        c.expiration,
    )
    .map_err(|why| bad(&why))
}

/// The answer of a container credentials endpoint. A member given twice is refused.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ContainerAnswer {
    access_key_id: String,
    secret_access_key: String,
    token: String,
    expiration: String,
}

impl Drop for ContainerAnswer {
    fn drop(&mut self) {
        self.secret_access_key.zeroize();
        self.token.zeroize();
    }
}

/// `T` read from a JSON object. The derived reader of a struct would also take an array of its
/// members' values in order, so anything but an object is refused first.
fn object<T: serde::de::DeserializeOwned>(json: &[u8]) -> Option<T> {
    let first = json.iter().find(|b| !b" \t\r\n".contains(b))?;
    (*first == b'{')
        .then(|| serde_json::from_slice(json).ok())
        .flatten()
}

/// `GET` the credentials URL with the token as the `Authorization` header.
async fn from_container(client: &Client, token: Option<&str>) -> Result<Issued, CredentialError> {
    const WHO: &str = "the credentials URL";
    let mut request = client
        .request(reqwest::Method::GET, client.endpoint().path())
        .map_err(|e| http_error(WHO, &e))?;
    if let Some(token) = token {
        let value = secret_header(token).map_err(|e| http_error(WHO, &e))?;
        request = request.header(reqwest::header::AUTHORIZATION, value);
    }
    let answer = client
        .send(request, MAX_BODY)
        .await
        .map_err(|e| http_error(WHO, &e))?;
    if answer.status != 200 {
        return Err(refused(WHO, &answer, None));
    }
    let bad = |why: &str| {
        CredentialError::new(
            CredentialErrorKind::BadAnswer,
            format!("{WHO} answered, but {why}"),
        )
    };
    // The parser's own message can quote a value, so it is not passed on.
    let c: ContainerAnswer = object(&answer.body).ok_or_else(|| {
        bad("not with a JSON object of AccessKeyId, SecretAccessKey, Token and Expiration")
    })?;
    issued(
        &c.access_key_id,
        &c.secret_access_key,
        &c.token,
        &c.expiration,
    )
    .map_err(|why| bad(&why))
}

fn http_error(who: &str, e: &HttpError) -> CredentialError {
    let kind = match e {
        HttpError::Timeout => CredentialErrorKind::Timeout,
        HttpError::Unavailable(_) => CredentialErrorKind::Unavailable,
        _ => CredentialErrorKind::BadAnswer,
    };
    CredentialError::new(kind, format!("{who}: {e}"))
}

/// The error of an answer that is not 200: its status and, from STS, the error code.
fn refused(who: &str, answer: &Answer, code: Option<String>) -> CredentialError {
    let kind = match answer.status {
        400 if code.as_deref().is_some_and(|c| PASSING_CODES.contains(&c)) => {
            CredentialErrorKind::Unavailable
        }
        400 | 401 | 403 => CredentialErrorKind::Denied,
        429 | 500..=599 => CredentialErrorKind::Unavailable,
        _ => CredentialErrorKind::BadAnswer,
    };
    let code = code.map(|c| format!(" ({c})")).unwrap_or_default();
    CredentialError::new(kind, format!("{who} answered HTTP {}{code}", answer.status))
}

/// Temporary credentials of an answer, checked. The error quotes no value.
fn issued(id: &str, secret: &str, token: &str, expiration: &str) -> Result<Issued, String> {
    let creds = usable(id, secret, Some(token))?;
    let expires =
        time::OffsetDateTime::parse(expiration, &time::format_description::well_known::Rfc3339)
            .map_err(|_| "Expiration is not an RFC 3339 time".to_owned())?;
    let expires = SystemTime::from(expires);
    if expires <= SystemTime::now() {
        return Err("the credentials have already expired (or this host's clock is wrong)".into());
    }
    Ok(Issued {
        creds: Arc::new(creds),
        expires: Some(expires),
    })
}

/// Credentials whose parts can go into a SigV4 header. The error quotes none of them.
fn usable(id: &str, secret: &str, token: Option<&str>) -> Result<AwsCredentials, String> {
    let graphic = |s: &str, max: usize| {
        (1..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
    };
    let id_ok = (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    if !id_ok {
        return Err("the access key id is not 1 to 128 letters, digits, `_` or `-`".into());
    }
    if !graphic(secret, 1024) {
        return Err("the secret access key is not 1 to 1024 characters of ASCII".into());
    }
    if token.is_some_and(|t| !graphic(t, 32 * 1024)) {
        return Err("the session token is not 1 to 32768 characters of ASCII".into());
    }
    Ok(AwsCredentials {
        access_key_id: id.to_owned(),
        secret_access_key: secret.to_owned(),
        session_token: token.map(str::to_owned),
    })
}

/// `arn:<partition>:iam::<12 digits>:role/<path and name>`.
fn is_role_arn(arn: &str) -> bool {
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    let [prefix, partition, service, region, account, resource] = parts[..] else {
        return false;
    };
    arn.len() <= 2048
        && prefix == "arn"
        && partition.starts_with("aws")
        && partition
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'-')
        && service == "iam"
        && region.is_empty()
        && account.len() == 12
        && account.bytes().all(|b| b.is_ascii_digit())
        && resource.strip_prefix("role/").is_some_and(|name| {
            !name.is_empty()
                && !name.ends_with('/')
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_+=,.@-/".contains(&b))
        })
}

fn file_error(key: &str, path: &Path, why: &str) -> CredentialError {
    CredentialError::new(
        CredentialErrorKind::File,
        format!("{key} {}: {why}", path.display()),
    )
}

/// The token in the file `path`. Unlike a key file, one that others can read is taken, with a
/// warning at start: the platform writes these files and chooses their mode (Kubernetes makes
/// a projected token readable by all unless the pod sets `runAsUser` or `fsGroup`).
fn read_token(key: &str, path: &Path, warn: bool) -> Result<Zeroizing<String>, CredentialError> {
    let bytes = match crate::tls::read_file(path, MAX_TOKEN_BYTES, true) {
        Ok(bytes) => bytes,
        Err(strict) => {
            let bytes = crate::tls::read_file(path, MAX_TOKEN_BYTES, false)
                .map_err(|why| file_error(key, path, &why))?;
            if warn {
                tracing::warn!("{key} {}: {strict}", path.display());
            }
            bytes
        }
    };
    one_line(key, path, &Zeroizing::new(bytes))
}

/// The one line of printable ASCII in a file, without the newline at its end.
fn one_line(key: &str, path: &Path, bytes: &[u8]) -> Result<Zeroizing<String>, CredentialError> {
    let text = std::str::from_utf8(bytes)
        .unwrap_or_default()
        .trim_end_matches(['\r', '\n']);
    // A space may be inside (`Basic ...`), not at either end.
    if text.is_empty()
        || text.trim() != text
        || !text.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
    {
        return Err(file_error(
            key,
            path,
            "the file must hold one line of printable ASCII",
        ));
    }
    Ok(Zeroizing::new(text.to_owned()))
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

    fn creds(id: &str) -> Arc<AwsCredentials> {
        Arc::new(usable(id, "made-up", None).unwrap())
    }

    /// A provider with credentials `current` that expired a second ago, and the ends its
    /// thread would hold.
    fn expired(
        current: &Arc<AwsCredentials>,
        ended: Instant,
    ) -> (
        CredentialProvider,
        mpsc::UnboundedReceiver<u64>,
        watch::Sender<u64>,
    ) {
        let (demand, demands) = mpsc::unbounded_channel();
        let (done_tx, done) = watch::channel(0);
        let provider = CredentialProvider {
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
        p: &CredentialProvider,
        done: &watch::Sender<u64>,
        creds: &Arc<AwsCredentials>,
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

    /// Inside a runtime, as at a server's start.
    #[tokio::test]
    async fn a_thread_that_cannot_start_is_an_error() {
        let settings = CredentialSettings {
            section: "[test]",
            source: CredentialSource::Container {
                credentials_url: "http://127.0.0.1:9/".into(),
                authorization_token_path: None,
                ca_pem_path: None,
            },
            timeout: Duration::from_secs(1),
        };
        let e = CredentialProvider::connect_on(&settings, |job| {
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

    #[test]
    fn a_role_arn_names_a_role() {
        let account = "1".repeat(12);
        for ok in ["aws", "aws-us-gov", "aws-cn"] {
            assert!(is_role_arn(&format!("arn:{ok}:iam::{account}:role/a/b-c")));
        }
        for bad in [
            String::new(),
            "attenuo".into(),
            format!("arn:aws:iam::{account}:user/x"),
            format!("arn:aws:iam::{account}:role/"),
            format!("arn:aws:iam::{account}:role/a b"),
            format!("arn:aws:iam::{}:role/x", &account[1..]),
            format!("arn:aws:iam:eu-west-1:{account}:role/x"),
            format!("arn:other:iam::{account}:role/x"),
            format!("arn:aws:sts::{account}:role/x"),
        ] {
            assert!(!is_role_arn(&bad), "{bad}");
        }
    }

    #[test]
    fn unusable_credentials_are_refused_without_quoting_them() {
        assert!(usable("ID1", "s/+=", None).is_ok());
        for (id, secret, token) in [
            ("", "s", None),
            ("id marker", "s", None),
            ("id/marker", "s", None),
            ("ID", "", None),
            ("ID", "se marker", None),
            ("ID", "s", Some("")),
            ("ID", "s", Some("to\nmarker")),
        ] {
            let e = usable(id, secret, token).unwrap_err();
            assert!(!e.contains("marker"), "{e}");
        }
        let soon = "2999-01-01T00:00:00Z";
        assert!(issued("ID", "s", "t", soon).is_ok());
        for at in ["2001-01-01T00:00:00Z", "marker", "2999-01-01"] {
            let e = issued("ID", "s", "t", at).err().unwrap();
            assert!(!e.contains("marker"), "{e}");
        }
    }
}
