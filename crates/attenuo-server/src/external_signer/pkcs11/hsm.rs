//! The HSM as a [`Backend`] of the external signer's core.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use attenuo_token::{Issuer, SignatureClass, SignerError, SignerErrorKind};
use cryptoki::context::Pkcs11;
use cryptoki::error::RvError;
use ring::signature::{UnparsedPublicKey, ED25519};

use super::check::{check, Checked};
use super::fault::{clean, error};
use super::login::{Pin, PinFile};
use super::lost::MAX_LOST;
use super::module::{load_pkcs11, Module, LOAD_LIMIT, MODULE};
use super::sessions::{NotOpened, Went};
use super::token::{Class, KeyName, Session, Token};
use super::workers::{Deliver, GivenUp, Job, Opener, Pool, Refused, MAX_WAITING, OPEN_LIMIT};
use super::{key, BACKEND, SECTION};
use crate::config::Pkcs11SignerSection;
use crate::external_signer::core::{Backend, Link, Signer, Words, LOG_TARGET};
use crate::external_signer::limiter::Limiter;
use crate::external_signer::pins::{kid, pin, KeyVersion, Listing, PinRefusal, Wanted};
use crate::external_signer::KeyNotRead;
use crate::metrics::Metrics;
use crate::tenancy::key_reload::KEY_READ_DEADLINE;

/// The key in the HSM: what each session needs to find it, and the threads that sign.
pub(super) struct Hsm<T: Token> {
    pool: Pool<Open<T::Session>>,
    access: Arc<Access<T>>,
    /// The time one attempt has.
    timeout: Duration,
    max_message: Option<usize>,
    /// What the key was at the start.
    key: KeyVersion<String>,
    /// The last refusal of the PIN, for [`Backend::refresh_credential`], which is told neither
    /// the PIN nor the time that is left.
    refused: Mutex<Option<Refusal>>,
    pin_file: PinFile,
}

/// A login that was refused.
#[derive(Clone)]
struct Refusal {
    pin: Arc<Pin>,
    /// How long the signature may wait for the PIN's file.
    by: Instant,
}

/// What a session needs to be ready to sign.
struct Access<T: Token> {
    module: Arc<Module<T>>,
    slot_label: String,
    slot_serial: Option<String>,
    key: KeyName,
    pin: Mutex<Arc<Pin>>,
    /// The key as the first session found it, which every session must sign with.
    public: OnceLock<[u8; 32]>,
    /// The longest message signed yet, in bytes ([`super::fault::Fault::of_message`]).
    longest: AtomicUsize,
}

/// A session that is logged in.
struct Open<S: Session> {
    session: S,
    /// The key's handle in it.
    key: S::Object,
    /// The module said that the user was logged in when it was opened.
    already: bool,
}

/// What the first session is asked for beside that.
struct First {
    public: key::Public,
    /// How long it took to open, without what only the first one does.
    took: Duration,
}

impl<T: Token> Access<T> {
    /// Whether `signature` of `message` is one of the key that the first session found.
    fn verifies(&self, message: &[u8], signature: &[u8]) -> bool {
        self.public.get().is_some_and(|public| {
            let public = UnparsedPublicKey::new(&ED25519, public);
            public.verify(message, signature).is_ok()
        })
    }

    fn pin(&self) -> Arc<Pin> {
        Arc::clone(&self.pin.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// A new session with the token, its user logged in and the key found. When it is the
    /// `first` the public key is read too.
    fn ready(
        &self,
        by: Instant,
        first: bool,
    ) -> Result<(Open<T::Session>, Option<First>), NotOpened> {
        let started = Instant::now();
        let token = &self.module.token;
        let serial = self.slot_serial.as_deref();
        // Found again each time: a token that was taken out may come back in another slot.
        let (slot, facts) = key::find_slot(token, &self.slot_label, serial)?;
        let session = token.open(slot).map_err(|fault| NotOpened {
            full: fault.rv() == Some(RvError::SessionCount),
            ..fault.signer_error().into()
        })?;
        // Kept only for the case that the token hides it after the login; what fails here is
        // asked again then.
        let own = Instant::now();
        let before = if first && !session.logged_in().map_err(|f| f.signer_error())? {
            key::publics(&session, &self.key).unwrap_or_default()
        } else {
            Vec::new()
        };
        let own = own.elapsed();
        let login = self.module.logins.of(&facts);
        let already = login.ensure(&session, &self.pin(), || token.facts(slot), by)?;
        let private = key::find_private(&session, &self.key).map_err(|error| {
            // The first session saw the key. A token hides it from a user who is not logged in.
            let hidden =
                || matches!(session.find(Class::Private, &self.key), Ok(k) if k.is_empty());
            NotOpened {
                login_lost: already && hidden(),
                ..error.into()
            }
        })?;
        let took = started.elapsed().saturating_sub(own);
        let mut found = None;
        if first {
            for (attribute, means) in key::copies_may_exist(&session, private)? {
                tracing::warn!(
                    target: LOG_TARGET,
                    attribute,
                    "{SECTION}: the token does not say that this attribute of the private key is \
                     true: {means}, so a copy may exist. Expected for a key that was imported on \
                     purpose; otherwise make a new key in the HSM"
                );
            }
            found = Some(First {
                public: key::public_key(&session, private, &before)?,
                took,
            });
        }
        let open = Open {
            session,
            key: private,
            already,
        };
        Ok((open, found))
    }
}

/// Sessions are opened and tested beside the signatures.
impl<T: Token> Opener<Open<T::Session>> for Arc<Access<T>> {
    fn open(&self, by: Instant) -> Result<Open<T::Session>, NotOpened> {
        self.ready(by, false).map(|(open, _)| open)
    }

    /// The message is that of the issuer's own self-test, so its signature is good for nothing
    /// else.
    fn test(&self, open: &mut Open<T::Session>) -> Result<(), NotOpened> {
        let Some(public) = self.public.get() else {
            return Err(no_answer().into());
        };
        let message = Issuer::self_test_message(&Issuer::public_key_id(*public));
        let signed = open.session.sign(open.key, &message);
        let signature = signed.map_err(|fault| NotOpened {
            login_lost: open.already && fault.rv() == Some(RvError::UserNotLoggedIn),
            ..fault.signer_error().into()
        })?;
        if self.verifies(&message, &signature) {
            return Ok(());
        }
        let detail = "the HSM answered a test with a signature that does not verify under the \
                      key's public key";
        Err(error(SignerErrorKind::BadSignature, detail).into())
    }
}

/// The error of a call that was not made.
///
/// [`SignerErrorKind::Throttled`] when the HSM is behind: the core counts it as held back, does
/// not ask again and opens no fail-fast window ([`Backend::OWN_QUEUE`]), so that more load than
/// the HSM can sign costs the signatures that are too many and nothing else.
fn not_made(why: &Refused) -> SignerError {
    match why {
        Refused::AllLost => error(
            SignerErrorKind::Unavailable,
            format!(
                "the PKCS#11 module hangs: {MAX_LOST} or more calls have not come back, and until \
                 one does no new thread asks it. If none does, the server must be started again"
            ),
        ),
        Refused::Behind {
            waited,
            left,
            needed,
        } => error(
            SignerErrorKind::Throttled,
            format!(
                "the HSM is behind: this signature waited {} ms for a session, and the {} ms left \
                 of its time are less than the {} ms it is given now, going by the last \
                 signatures. It was not asked for",
                waited.as_millis(),
                left.as_millis(),
                needed.as_millis()
            ),
        ),
        Refused::NoSession { waited, opening } => error(
            SignerErrorKind::Unavailable,
            format!(
                "no session with the HSM works: this signature waited {} ms for one{}. It was \
                 not asked for",
                waited.as_millis(),
                if *opening {
                    ", and a new one is still being opened"
                } else {
                    ""
                }
            ),
        ),
        Refused::NotOpened(e) => e.clone(),
        Refused::Full => error(
            SignerErrorKind::Throttled,
            format!(
                "the HSM is behind: {MAX_WAITING} signatures wait for a session already, and this \
                 one was not asked for"
            ),
        ),
        Refused::NoThread(e) => error(
            SignerErrorKind::Unavailable,
            format!("no thread could be started to ask the HSM: {e}"),
        ),
    }
}

/// The error of a call whose answer never came although it is over: it panicked.
fn no_answer() -> SignerError {
    error(
        SignerErrorKind::BadResponse,
        "the module's answer made no sense, and the call was given up",
    )
}

impl<T: Token> Hsm<T> {
    fn timed_out(limit: Duration) -> SignerError {
        error(
            SignerErrorKind::Timeout,
            format!(
                "the PKCS#11 module did not answer within {} ms; the call was given up",
                limit.as_millis()
            ),
        )
    }

    /// Open the first session and find the key, on one of the threads and within `limit`.
    fn find_key(&self, limit: Duration) -> Result<First, SignerError> {
        // A wait of the call itself (for another login) ends a little sooner, so that its own
        // words are the answer.
        let now = Instant::now();
        let by = now + limit * 9 / 10;
        let (send, answer) = sync_channel(1);
        let access = Arc::clone(&self.access);
        let job = move |go: Result<(), Refused>| -> (Option<Open<T::Session>>, Deliver) {
            let found = go.map_err(|why| not_made(&why));
            let found = found.and_then(|()| access.ready(by, true).map_err(|why| why.error));
            let (session, found) = match found {
                Ok((session, public)) => {
                    if let Some(first) = &public {
                        let _ = access.public.set(first.public.1);
                    }
                    (Some(session), Ok(public))
                }
                Err(e) => (None, Err(e)),
            };
            (session, Box::new(move || drop(send.send(found))))
        };
        let ticket = self.pool.submit(now + limit, Job::Start(Box::new(job)));
        let _ticket = ticket.map_err(|why| not_made(&why))?;
        match answer.recv_timeout(limit) {
            Ok(found) => found?.ok_or_else(no_answer),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(Self::timed_out(limit)),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(no_answer()),
        }
    }

    /// Read the PIN's file again after `refused` was refused; `true` when it holds another PIN,
    /// or one was read meanwhile. A file that cannot be read to its end does not hold the
    /// signature past `by`.
    fn read_pin_again(&self, refused: &Refusal) -> bool {
        if !self.access.pin().is(&refused.pin) {
            return true;
        }
        match self.pin_file.read_again(refused.by) {
            None => false,
            Some(Ok(new)) if new.is(&refused.pin) => false,
            Some(Ok(new)) => {
                let mut pin = self
                    .access
                    .pin
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if !pin.is(&refused.pin) {
                    return true;
                }
                *pin = Arc::new(new);
                // Before anybody who has the new PIN asks again.
                self.pool.may_open_now();
                drop(pin);
                tracing::info!(target: LOG_TARGET, "{SECTION}: read a new PIN from pin_path");
                true
            }
            Some(Err(e)) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    error = %format!("{e:#}"),
                    "{SECTION}: reading the PIN again"
                );
                false
            }
        }
    }
}

impl<T: Token> Backend for Hsm<T> {
    const NAME: &'static str = BACKEND;
    const WORDS: Words<String> = Words {
        thread: "attenuo-pkcs11-signer",
        no_runtime: "[issuer.pkcs11]: starting the signer's runtime",
        no_thread: "[issuer.pkcs11]: starting the signer's thread",
        failing_fast: |window| {
            format!(
                "a signature failed less than {} s ago, so this one fails at once without \
                 asking the HSM; one request is let through after that to see whether the HSM \
                 signs again",
                window.as_secs()
            )
        },
        bad_signature: |label, id| {
            format!(
                "the HSM answered for {label} (id {id}) with a signature that does not verify \
                 under the key's public key"
            )
        },
        window_opened: "[issuer.pkcs11]: a signature failed; failing fast, then one probe",
        window_closed: "[issuer.pkcs11]: the HSM signs again; no longer failing fast",
    };
    /// As RFC 8032 says. An HSM may mix randomness in all the same, and nobody can tell from
    /// one signature: the self-test at every start and keys reload asks for two and refuses an
    /// HSM whose signatures differ. To use one, the secret that is made from a signature has to
    /// come from a file (`secret_material_path`), which no config key names yet.
    const DETERMINISTIC: bool = true;
    /// The calls that wait for a session. No code of a module is read as "too many".
    const OWN_QUEUE: bool = true;
    /// The key's `CKA_ID` in hex. A key of an HSM has no versions, so there is one.
    type Version = String;

    /// The key as it was read when the signer was made, with a limit of its own
    /// ([`OPEN_LIMIT`]). There is no latest version.
    async fn read_listing(
        &self,
        _wanted: &Wanted<String>,
        _by: Instant,
    ) -> Result<Listing<String>, SignerError> {
        Ok(Listing {
            latest: None,
            versions: vec![self.key.clone()],
        })
    }

    async fn sign_once(
        &self,
        class: SignatureClass,
        _version: &String,
        message: &[u8],
        by: Instant,
    ) -> Result<Vec<u8>, SignerError> {
        let started = Instant::now();
        // A little sooner than the core stops waiting, so that this message is the one given:
        // only here is it known whether the call was made.
        let time = by.saturating_duration_since(started);
        let time = (time - (time / 10).min(Duration::from_millis(50))).min(self.timeout);
        let deadline = started + time;
        let pin = self.access.pin();
        let message = message.to_vec();
        let access = Arc::clone(&self.access);
        let (send, mut answer) = tokio::sync::oneshot::channel();
        // Dropped at the end, also when the core stops waiting for this: that gives the call up.
        let job = move |open: Result<&mut Open<T::Session>, Refused>| -> (Went, Deliver) {
            let mut verifies = false;
            let signature = open.map_err(|why| not_made(&why)).and_then(|open| {
                let (signed, len) = (open.session.sign(open.key, &message), message.len());
                match signed {
                    Ok(signature) => {
                        verifies = access.verifies(&message, &signature);
                        if verifies {
                            access.longest.fetch_max(len, Ordering::Relaxed);
                        }
                        Ok(signature)
                    }
                    Err(fault) => {
                        Err(fault.of_message(len, access.longest.load(Ordering::Relaxed)))
                    }
                }
            });
            let went = match &signature {
                Ok(_) if verifies => Went::Well,
                // The core checks every signature by itself, whatever is found here, and refuses
                // this one. Here it is about the session, which nobody else can tell.
                Ok(_) => Went::Wrong,
                Err(e) if e.kind == SignerErrorKind::Unavailable => Went::MayPass,
                Err(e) if e.kind == SignerErrorKind::MessageTooLarge => Went::TooLong,
                Err(_) => Went::ForGood,
            };
            (went, Box::new(move || drop(send.send(signature))))
        };
        let ticket = self.pool.submit(deadline, Job::Sign(class, Box::new(job)));
        let ticket = ticket.map_err(|why| not_made(&why))?;
        let result = match tokio::time::timeout_at(deadline.into(), &mut answer).await {
            Ok(answer) => answer.unwrap_or_else(|_| Err(no_answer())),
            Err(_) => match ticket.give_up() {
                GivenUp::UnderWay => Err(Self::timed_out(time)),
                GivenUp::NotMade(why) => Err(not_made(&why)),
                // It came at the last moment and is being handed over.
                GivenUp::Ended => answer.await.unwrap_or_else(|_| Err(no_answer())),
            },
        };
        if matches!(&result, Err(e) if e.kind == SignerErrorKind::Denied) {
            let mut refused = self.refused.lock().unwrap_or_else(PoisonError::into_inner);
            *refused = Some(Refusal { pin, by });
        }
        result
    }

    fn refresh_credential(&self) -> bool {
        // There is one: the core calls this for a refusal only.
        let refused = self
            .refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        refused.is_some_and(|refused| self.read_pin_again(&refused))
    }

    fn max_message(&self) -> Option<usize> {
        self.max_message
    }
}

impl<T: Token> std::fmt::Debug for Signer<Hsm<T>> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkcs11Signer")
            .field("key", &self.label())
            .field("id", &self.signing_version().version)
            .finish_non_exhaustive()
    }
}

/// Build the signer of `c`: check it, read the PIN, load the module (or find it loaded), open a
/// session, log in and find the key. Nothing is signed yet;
/// [`attenuo_token::Issuer::self_test`] does that, and [`Signer::connected`] says that it did.
///
/// Every request for a signature takes a slot of `limiter`, the server's one limiter, as a share
/// of `tenant`, as [`crate::external_signer::vault::connect`] says. The limiter's rate is the one
/// in force for the server, whatever `c` sets. Opening a session and testing one
/// ([`super::sessions`]) take none.
///
/// # Errors
///
/// As [`check`]; a PIN file that cannot be read or is open to others; a module that is refused
/// or does not load ([`super::module::Registry::get`]); every failure of the login and of
/// finding the key; and a key whose `kid` is not in `expected_kids`.
pub(super) fn connect(
    c: &Pkcs11SignerSection,
    tenant: &str,
    limiter: &Arc<Limiter>,
    metrics: Option<Arc<Metrics>>,
) -> anyhow::Result<Signer<Hsm<Pkcs11>>> {
    let module = |checked: &Checked| {
        MODULE.get(
            &c.module_path,
            checked.module_sha256,
            LOAD_LIMIT,
            load_pkcs11,
        )
    };
    connect_to(module, c, tenant, limiter, metrics)
}

/// The key `c` names in the HSM of `module`, once a session found it.
fn open<T: Token>(
    module: Arc<Module<T>>,
    c: &Pkcs11SignerSection,
    checked: Checked,
    pin: Pin,
) -> anyhow::Result<Hsm<T>> {
    let lost = Arc::clone(&module.lost);
    let access = Arc::new(Access {
        module,
        slot_label: c.slot_label.clone(),
        slot_serial: c.slot_serial.clone(),
        key: KeyName {
            label: c.key_label.clone(),
            id: checked.key_id,
        },
        pin: Mutex::new(Arc::new(pin)),
        public: OnceLock::new(),
        longest: AtomicUsize::new(0),
    });
    let most = usize::try_from(c.max_sessions).unwrap_or(1);
    let timeout = Duration::from_millis(c.timeout_ms);
    let mut hsm = Hsm {
        pool: Pool::new(most, timeout, lost, Arc::clone(&access)),
        access,
        timeout,
        max_message: checked.max_message,
        key: KeyVersion {
            version: String::new(),
            public_key: [0; 32],
        },
        refused: Mutex::new(None),
        pin_file: PinFile::at(&c.pin_path),
    };
    let First { public, took } = hsm.find_key(OPEN_LIMIT).map_err(not_read)?;
    say_what_a_session_takes(took, timeout);
    let (id, public_key) = public;
    let id = if id.is_empty() {
        "none".to_owned()
    } else {
        clean(&hex::encode(id))
    };
    hsm.key = KeyVersion {
        version: id,
        public_key,
    };
    Ok(hsm)
}

/// The key was not read, for the reason `e`.
fn not_read(e: SignerError) -> KeyNotRead {
    KeyNotRead {
        shown: format!("{SECTION}: {e}"),
        kind: e.kind,
    }
}

/// Log how long the first session took, as a warning when that is more than a signature may.
fn say_what_a_session_takes(took: Duration, timeout: Duration) {
    let (ms, timeout_ms) = (took.as_millis(), timeout.as_millis());
    if took > timeout {
        tracing::warn!(
            target: LOG_TARGET,
            ms,
            timeout_ms,
            "{SECTION}: opening a session with the HSM took longer than timeout_ms. Sessions are \
             opened beside the signatures, so that slows none down; but after a restart of the \
             HSM signatures fail until the first new session is there"
        );
    } else {
        tracing::info!(
            target: LOG_TARGET,
            ms,
            timeout_ms,
            "{SECTION}: opened the first session with the HSM"
        );
    }
}

/// [`connect`], with the module that `module` gives.
pub(super) fn connect_to<T: Token>(
    module: impl FnOnce(&Checked) -> anyhow::Result<Arc<Module<T>>>,
    c: &Pkcs11SignerSection,
    tenant: &str,
    limiter: &Arc<Limiter>,
    metrics: Option<Arc<Metrics>>,
) -> anyhow::Result<Signer<Hsm<T>>> {
    let checked = check(c)?;
    let pin = Pin::read(&c.pin_path)?;
    let module = module(&checked)?;
    let hsm = open(module, c, checked, pin)?;
    let id = hsm.key.version.clone();
    let link = Link::start(hsm, c.timeout_ms, c.max_attempts, metrics)?;
    let label = match &c.key_label {
        Some(key) => format!("{}/{key}", c.slot_label),
        None => format!("{}/{id}", c.slot_label),
    };
    let wanted = || Wanted::Named(vec![id.clone()]);
    let listing = link.read_listing(wanted()).map_err(not_read)?;
    let keys = pin_key(c, &label, &wanted(), &listing)?;
    // The time to wait for a slot begins here: a slow module may have used up more than that.
    let share = limiter.share(tenant).connecting(KEY_READ_DEADLINE);
    Ok(Signer::new(link, keys, label, Some(share)))
}

/// The key, when its `kid` is one the config lists.
fn pin_key(
    c: &Pkcs11SignerSection,
    label: &str,
    wanted: &Wanted<String>,
    listing: &Listing<String>,
) -> anyhow::Result<crate::external_signer::pins::Pinned<String>> {
    let found: Vec<String> = listing.versions.iter().map(kid).collect();
    let found = found.join(", ");
    let keys = pin(wanted, &c.expected_kids, listing).map_err(|refusal| match refusal {
        PinRefusal::NoExpectedKids => anyhow::anyhow!(
            "{SECTION} expected_kids is empty. The HSM's key {label} has the kid `{found}`. Check \
             it against the key's public half, read from the HSM with the vendor's own tool on a \
             host you trust (the deploying guide shows how), then list it in expected_kids"
        ),
        PinRefusal::NotListed | PinRefusal::NotExpected(_) => anyhow::anyhow!(
            "{SECTION} the HSM's key {label} has the kid `{found}`, which expected_kids does not \
             list, so it is not trusted to sign. If this key is yours (check it in the HSM from \
             a host you trust), add `{found}` to expected_kids"
        ),
    })?;
    if !keys.missing().is_empty() {
        tracing::info!(
            target: LOG_TARGET,
            key = %label,
            others = ?keys.missing(),
            "{SECTION}: expected_kids lists kids that the HSM's key does not have; tokens and \
             audit checkpoints of another key verify only when previous_key_paths names its \
             public file, and with previous_audit_key_paths its checkpoints alone"
        );
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::super::fake::{facts, logged, Call, FakeHsm, Sign, State, PASSING};
    use super::super::login::UNCLEAR_PAUSE;
    use super::super::sessions::MAX_OPENING;
    use super::super::token::Flag;
    use super::*;
    use crate::config::Config;
    use crate::external_signer::limiter::ManualTime;
    use attenuo_token::{ExternalSigner as _, VerifyingKey};
    use std::os::unix::fs::PermissionsExt as _;

    type Signs = Signer<Hsm<FakeHsm>>;

    /// A module with one token, and a PIN file with its PIN.
    struct Setup {
        hsm: FakeHsm,
        module: Arc<Module<FakeHsm>>,
        /// The clock of the logins.
        time: Arc<ManualTime>,
        metrics: Arc<Metrics>,
        dir: tempfile::TempDir,
        section: Pkcs11SignerSection,
    }

    impl Setup {
        fn new() -> Self {
            let hsm = FakeHsm::new();
            let dir = tempfile::tempdir().unwrap();
            let text = super::super::tests::SECTION_TOML;
            let mut section = Config::from_toml(text).unwrap().issuer.pkcs11.unwrap();
            section.pin_path = dir.path().join("pin");
            section.expected_kids = vec![Issuer::public_key_id(hsm.public())];
            section.timeout_ms = 300;
            section.max_attempts = 1;
            let time = ManualTime::new();
            let setup = Self {
                module: Arc::new(Module::at(hsm.clone(), time.clone())),
                hsm,
                time,
                metrics: Metrics::new(),
                dir,
                section,
            };
            let pin = setup.hsm.state().pin.clone();
            setup.write_pin(&pin);
            setup
        }

        fn write_pin(&self, pin: &str) {
            let path = self.dir.path().join("pin");
            std::fs::write(&path, format!("{pin}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        fn open(&self) -> Hsm<FakeHsm> {
            self.open_for(Duration::from_millis(self.section.timeout_ms))
        }

        /// As [`Self::open`], with a time for one signature that may be more than a config may
        /// give.
        fn open_for(&self, timeout: Duration) -> Hsm<FakeHsm> {
            let pin = Pin::read(&self.section.pin_path).unwrap();
            let checked = check(&self.section).unwrap();
            let mut section = self.section.clone();
            section.timeout_ms = u64::try_from(timeout.as_millis()).unwrap();
            open(Arc::clone(&self.module), &section, checked, pin).unwrap()
        }

        /// As a start does, with the module loaded and no self-test.
        fn connect(&self) -> anyhow::Result<Signs> {
            let limiter = Limiter::of(self.section.max_signatures_per_second);
            let (module, metrics) = (Arc::clone(&self.module), Arc::clone(&self.metrics));
            let module = |_: &Checked| Ok(module);
            let signer = connect_to(module, &self.section, "default", &limiter, Some(metrics))?;
            signer.connected();
            Ok(signer)
        }

        /// The value of one series.
        fn metric(&self, series: &str) -> String {
            let out = self.metrics.render();
            let line = out
                .lines()
                .find_map(|l| l.strip_prefix(series)?.strip_prefix(' '));
            line.unwrap_or_else(|| panic!("no {series}")).to_owned()
        }

        fn refused(&self) -> String {
            let e = format!("{:#}", self.connect().map(drop).unwrap_err());
            assert!(e.starts_with(SECTION), "{e}");
            assert!(!e.contains(&self.hsm.state().pin), "{e}");
            e
        }

        fn logins(&self) -> usize {
            self.hsm.state().logins.len()
        }

        /// Wait until no thread is lost.
        fn settled(&self) {
            for _ in 0..1000 {
                if self.module.lost.count() == 0 {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("threads are still lost");
        }
    }

    /// Wait until `done`, at most ten seconds, with nothing of the HSM locked.
    fn until(what: &str, done: impl Fn() -> bool) {
        for _ in 0..1000 {
            if done() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("never: {what}");
    }

    fn verifies(hsm: &FakeHsm, message: &[u8], signature: &[u8]) -> bool {
        UnparsedPublicKey::new(&ED25519, hsm.public())
            .verify(message, signature)
            .is_ok()
    }

    /// Sign as the class whose fail-fast window is not the subject of the test: each failure
    /// opens one, so a test that signs after a failure takes the other class or a new signer.
    fn sign(signer: &Signs) -> Result<Vec<u8>, SignerError> {
        signer.sign_class(SignatureClass::Token, b"message", None)
    }

    /// The whole of it, against the self-test of the issuer: one login, one session for calls
    /// one after the other and one for the audit log, and both closed when the signer goes.
    #[test]
    fn the_hsm_signs_for_the_issuer() {
        let setup = Setup::new();
        let signer = setup.connect().unwrap();
        let public = VerifyingKey::from_ed25519(setup.hsm.public()).unwrap();
        assert_eq!(signer.public_key().unwrap(), public);
        assert_eq!(signer.signing_version().version, "01");
        // So the self-test asks for two signatures and wants them equal.
        assert!(signer.is_deterministic());
        assert_eq!(
            format!("{signer:?}"),
            "Pkcs11Signer { key: \"attenuo/issuer\", id: \"01\", .. }"
        );
        for _ in 0..5 {
            let signature = sign(&signer).unwrap();
            assert!(verifies(&setup.hsm, b"message", &signature));
        }
        setup.hsm.until("the other one is open", |s| s.opened == 2);
        assert_eq!(setup.logins(), 1);
        drop(signer);
        setup
            .hsm
            .until("the sessions are closed", |s| s.sessions == 0);
        assert_eq!(setup.hsm.state().opened, 2);
    }

    /// The key must be one the config names; the refusal of an empty list names its kid.
    #[test]
    fn only_an_expected_key_is_used() {
        let mut setup = Setup::new();
        let kid = std::mem::take(&mut setup.section.expected_kids).remove(0);
        let e = setup.refused();
        assert!(
            e.contains("expected_kids is empty") && e.contains(&kid),
            "{e}"
        );
        setup.section.expected_kids = vec![Issuer::public_key_id([7; 32])];
        let e = setup.refused();
        assert!(e.contains("not trusted to sign") && e.contains(&kid), "{e}");
        setup.section.expected_kids.push(kid);
        setup.connect().unwrap();
    }

    /// A signature the key did not make is refused by the core, whatever the module says.
    #[test]
    fn a_signature_that_does_not_verify_is_refused() {
        let setup = Setup::new();
        let signer = setup.connect().unwrap();
        setup.hsm.state().signs.push_back(Sign::Garbage);
        let e = sign(&signer).unwrap_err();
        assert_eq!(e.kind, SignerErrorKind::BadSignature);
        assert!(e.detail.contains("attenuo/issuer (id 01)"), "{}", e.detail);
    }

    /// Sessions that are gone, a token that was taken out, a lost login: one new session, one
    /// login, and the signature is there. When it happens again at once, the signature fails.
    #[test]
    fn a_lost_session_is_opened_again_with_one_login() {
        let mut setup = Setup::new();
        setup.section.max_attempts = 2;
        setup.section.max_sessions = 1;
        setup.section.timeout_ms = 1_200;
        let signer = setup.connect().unwrap();
        setup.hsm.lose_sessions();
        assert!(verifies(&setup.hsm, b"message", &sign(&signer).unwrap()));
        assert_eq!((setup.logins(), setup.hsm.state().opened), (2, 2));
        // The login alone is gone, as when another session of the process logged out.
        setup.hsm.state().logged_in = false;
        sign(&signer).unwrap();
        assert_eq!(setup.logins(), 3);
        // The token went out and is back in another slot.
        setup.hsm.state().tokens[0].0 = 9;
        setup.hsm.state().signs.push_back(Sign::LosesAll);
        sign(&signer).unwrap();
        assert_eq!(setup.logins(), 4);
        for _ in 0..3 {
            setup.hsm.state().signs.push_back(Sign::LosesAll);
        }
        let e = sign(&signer).unwrap_err();
        assert_eq!(e.kind, SignerErrorKind::Unavailable);
        // The session for the next one is opened at once: one more login each, and no loop.
        let pool = &signer.backend_for_tests().pool;
        setup.hsm.until("it is quiet", |_| pool.is_quiet());
        assert_eq!(setup.logins(), 6);
    }

    /// The signature after a lost session is the core's second attempt: it takes a slot of the
    /// rate limit, and there is none when the config allows one attempt.
    #[test]
    fn the_signature_after_a_lost_session_is_an_attempt() {
        let mut setup = Setup::new();
        let signer = setup.connect().unwrap();
        setup.hsm.lose_sessions();
        let e = sign(&signer).unwrap_err();
        assert_eq!(e.kind, SignerErrorKind::Unavailable);
        assert_eq!(setup.hsm.state().signed, 1);
        // Three slots are not kept for the audit log.
        for (used, want) in [(1, true), (2, false)] {
            setup.section.max_attempts = 5;
            setup.section.max_signatures_per_second = Some(5);
            let signer = setup.connect().unwrap();
            for _ in 0..used {
                sign(&signer).unwrap();
            }
            setup.hsm.lose_sessions();
            assert_eq!(sign(&signer).is_ok(), want, "{used} used");
        }
    }

    /// However long the module takes to load, the signer then has its whole time to wait for the
    /// slots of its self-test.
    #[test]
    fn a_module_that_loads_slowly_leaves_the_time_to_wait_for_a_slot() {
        let setup = Setup::new();
        let time = ManualTime::new();
        let limiter = Limiter::new(5, time.clone());
        let load = |_: &Checked| {
            time.advance(KEY_READ_DEADLINE * 2);
            Ok(Arc::clone(&setup.module))
        };
        let signer = connect_to(load, &setup.section, "a", &limiter, None).unwrap();
        while limiter.audit_slot(Duration::ZERO).is_some() {}
        sign(&signer).unwrap();
        assert!(time.passed() > KEY_READ_DEADLINE * 2, "it waited");
    }

    /// `n` signatures of the audit log at the same time, all of them under way when `then` runs.
    /// Each must succeed.
    fn sign_at_once(setup: &Setup, signer: &Signs, n: usize, then: impl FnOnce()) {
        setup.hsm.hold(Call::Sign);
        std::thread::scope(|all| {
            for _ in 0..n {
                all.spawn(|| {
                    let signature = signer.sign_class(SignatureClass::Audit, b"m", None);
                    assert!(verifies(&setup.hsm, b"m", &signature.unwrap()));
                });
            }
            setup.hsm.until("all are under way", |s| s.hanging == n);
            then();
            setup.hsm.release(Call::Sign);
        });
        // Nothing is left to do for the sessions, and all are good.
        let pool = &signer.backend_for_tests().pool;
        setup.hsm.until("it is quiet", |_| pool.is_quiet());
    }

    /// The HSM is started again, and the module answers for the old sessions with any code that
    /// may pass. A signature that was under way fails once, one that comes later fails only when
    /// it is the first to find out, each is made in its second attempt, and there is one login.
    /// A single such answer of an HSM that is well costs no login and no session.
    #[test]
    fn a_restart_of_the_hsm_fails_no_signature() {
        std::thread::scope(|all| {
            for sessions in [1, 4, 16] {
                all.spawn(move || {
                    let mut setup = Setup::new();
                    setup.section.max_sessions = u32::try_from(sessions).unwrap();
                    setup.section.max_attempts = 2;
                    setup.section.timeout_ms = 1_200;
                    let signer = setup.connect().unwrap();
                    let counts = || {
                        let state = setup.hsm.state();
                        (state.signed, state.logins.len(), state.opened)
                    };
                    let one_by_one = || {
                        for _ in 0..2 * sessions {
                            signer
                                .sign_class(SignatureClass::Audit, b"m", None)
                                .unwrap();
                        }
                    };
                    for rv in PASSING {
                        sign_at_once(&setup, &signer, sessions, || ());
                        let (signed, logins, _) = counts();
                        one_by_one();
                        setup.hsm.restart(rv);
                        one_by_one();
                        let now = counts();
                        assert_eq!(now.0, signed + 4 * sessions + 1, "{rv:?} {sessions}");
                        assert_eq!(now.1, logins + 1, "{rv:?} {sessions}");

                        sign_at_once(&setup, &signer, sessions, || setup.hsm.restart(rv));
                        let after = counts();
                        assert_eq!(after.0, now.0 + 2 * sessions, "{rv:?} {sessions}");
                        assert_eq!(after.1, now.1 + 1, "{rv:?} {sessions}");

                        // Every thread has a session that signs, and one of them fails once.
                        sign_at_once(&setup, &signer, sessions, || ());
                        let (signed, logins, opened) = counts();
                        setup.hsm.state().signs.push_back(Sign::Fails(rv));
                        one_by_one();
                        sign_at_once(&setup, &signer, sessions, || ());
                        let now = counts();
                        assert_eq!(now.0, signed + 3 * sessions + 1, "{rv:?} {sessions}");
                        assert_eq!((now.1, now.2), (logins, opened), "{rv:?} {sessions}");
                    }
                    assert_eq!(setup.metric("attenuo_signer_fail_fast_total"), "0");
                    // Old sessions were closed as new ones came.
                    let state = setup.hsm.state();
                    assert_eq!(state.sessions, sessions);
                    assert!(state.most_seen <= sessions + MAX_OPENING);
                });
            }
        });
    }

    /// A signature that fails costs no login, for good or not, also with one session: that one
    /// is asked for a test, and used again. One that is stuck in the middle of an operation is
    /// closed only when the next is open. That a module sticks after a message was refused for
    /// its size is not known before the first time, which costs one attempt.
    #[test]
    fn a_failed_signature_costs_no_login() {
        let mut setup = Setup::new();
        setup.section.max_sessions = 1;
        let hsm = setup.open();
        let fails = [
            RvError::DataLenRange,
            RvError::DeviceError,
            RvError::DeviceError,
            RvError::MechanismInvalid,
        ];
        for (sticks, opened) in [(false, 1), (true, 6)] {
            setup.hsm.state().sticks = sticks;
            if sticks {
                let fails = Sign::Fails(RvError::DataLenRange);
                setup.hsm.state().signs.push_back(fails);
                ask(&hsm, SignatureClass::Audit).unwrap_err();
                let e = ask(&hsm, SignatureClass::Audit).unwrap_err();
                assert_eq!(e.kind, SignerErrorKind::Unavailable);
            }
            for rv in fails {
                setup.hsm.state().signs.push_back(Sign::Fails(rv));
                ask(&hsm, SignatureClass::Audit).unwrap_err();
                ask(&hsm, SignatureClass::Audit).unwrap();
            }
            assert_eq!((setup.logins(), setup.hsm.state().opened), (1, opened));
        }
        setup
            .hsm
            .until("the others are closed", |s| s.sessions == 1);
        assert_eq!(setup.hsm.state().tests, 3 + 5 * 2);
    }

    /// An HSM that gives no more sessions than there are has no room for a new one beside the
    /// old: that one is closed first, within the same attempt. It costs the login.
    #[test]
    fn a_new_session_takes_the_place_of_the_old_one() {
        let mut setup = Setup::new();
        setup.section.max_sessions = 1;
        setup.section.max_attempts = 2;
        setup.section.timeout_ms = 1_200;
        setup.hsm.state().most_sessions = Some(1);
        let signer = setup.connect().unwrap();
        sign(&signer).unwrap();
        setup.hsm.restart(RvError::DeviceError);
        sign(&signer).unwrap();
        assert_eq!((setup.logins(), setup.hsm.state().sessions), (2, 1));
        // With no dead session to close, it is an answer for whoever has none.
        setup.hsm.restart(RvError::DeviceError);
        setup.hsm.state().most_sessions = Some(0);
        let e = sign(&signer).unwrap_err();
        assert!(e.detail.contains("lower max_sessions"), "{e}");
    }

    /// The HSM lost the login, and the module says that the user is logged in for as long as it
    /// has a session, whether it hides the private key then or not. All sessions are closed
    /// before the next is opened, there is one login, and no signature fails.
    #[test]
    fn a_login_the_module_only_believes_in_ends() {
        std::thread::scope(|all| {
            for (sessions, hides_key) in [1, 4, 16].map(|n| [(n, false), (n, true)]).concat() {
                all.spawn(move || {
                    let mut setup = Setup::new();
                    setup.section.max_sessions = u32::try_from(sessions).unwrap();
                    setup.section.max_attempts = 2;
                    setup.section.timeout_ms = 1_200;
                    let signer = setup.connect().unwrap();
                    sign_at_once(&setup, &signer, sessions, || ());
                    let signed = setup.hsm.state().signed;
                    setup.hsm.lose_the_login_unnoticed(hides_key);
                    for _ in 0..2 * sessions {
                        sign(&signer).unwrap();
                    }
                    assert_eq!(setup.hsm.state().signed, signed + 2 * sessions + 1);
                    assert_eq!(setup.logins(), 2, "{sessions} {hides_key}");
                    // As many as before are there again.
                    sign_at_once(&setup, &signer, sessions, || ());
                    assert_eq!(setup.logins(), 2);
                    // Nor does any fail that is under way when it happens.
                    let lose = || setup.hsm.lose_the_login_unnoticed(hides_key);
                    sign_at_once(&setup, &signer, sessions, lose);
                    assert_eq!(setup.logins(), 3, "{sessions} {hides_key}");
                });
            }
        });
    }

    /// What signatures of one class got, one after the other, every 20 ms.
    #[derive(Default)]
    struct Got {
        asked: usize,
        /// When each began that failed, and why, those apart that failed without asking the HSM.
        failed: Vec<(Duration, String)>,
        /// How long the slowest took that did not fail.
        slowest: Duration,
    }

    /// Sign `message` as `class` every `pause`, for `time`.
    fn keep_asking(
        signer: &Signs,
        class: SignatureClass,
        message: &[u8],
        pause: Duration,
        time: Duration,
    ) -> Got {
        let (began, mut got) = (Instant::now(), Got::default());
        while began.elapsed() < time {
            let (at, asked) = (began.elapsed(), Instant::now());
            got.asked += 1;
            match signer.sign_class(class, message, None) {
                Ok(_) => got.slowest = got.slowest.max(asked.elapsed()),
                Err(e) if e.detail.contains("fails at once") => {}
                Err(e) => got.failed.push((at, e.detail)),
            }
            std::thread::sleep(pause);
        }
        got
    }

    /// A signer with `sessions` that are all open, with the defaults of the config, and then an
    /// HSM on the network, whose calls each take `call`.
    fn far_away(sessions: usize, call: u64, open: u64) -> (Setup, Signs) {
        let mut setup = Setup::new();
        setup.section.max_sessions = u32::try_from(sessions).unwrap();
        setup.section.max_attempts = 2;
        setup.section.timeout_ms = 1_000;
        let signer = setup.connect().unwrap();
        sign_at_once(&setup, &signer, sessions, || ());
        let mut state = setup.hsm.state();
        state.call_takes = Duration::from_millis(call);
        state.open_takes = Duration::from_millis(open);
        drop(state);
        (setup, signer)
    }

    /// A token request that the HSM answers with "try again" each time, again and again, with an
    /// HSM so far away that opening a session takes longer than a signature may. No signature
    /// of the audit log fails or waits for a session: none is opened. Each failure costs one
    /// test signature, and one for the size of the message none. A module that leaves the
    /// session of a failure in the middle of an operation, against the standard, costs a new one
    /// for each, and no more.
    #[test]
    fn a_token_that_always_fails_leaves_the_audit_log_alone() {
        std::thread::scope(|all| {
            for (call, open, sticks, rv) in [
                (10, 0, false, RvError::DeviceMemory),
                (40, 0, false, RvError::DeviceMemory),
                (50, 0, false, RvError::DeviceMemory),
                (40, 1_500, false, RvError::DeviceMemory),
                (40, 0, true, RvError::DeviceMemory),
                (40, 0, false, RvError::DataLenRange),
                (40, 0, true, RvError::DataLenRange),
            ] {
                all.spawn(move || {
                    let (setup, signer) = far_away(4, call, open);
                    setup.hsm.state().poison = Some(rv);
                    setup.hsm.state().sticks = sticks;
                    let (signed, opened) = setup.hsm.counted();
                    let time = Duration::from_secs(6);
                    let (audit, token) = std::thread::scope(|both| {
                        let token = both.spawn(|| {
                            let pause = Duration::from_millis(50);
                            let class = SignatureClass::Token;
                            keep_asking(&signer, class, FakeHsm::POISON, pause, time)
                        });
                        let pause = Duration::from_millis(100);
                        let audit = keep_asking(&signer, SignatureClass::Audit, b"m", pause, time);
                        (audit, token.join().unwrap())
                    });
                    let state = setup.hsm.state();
                    let failures = state.signed - signed - audit.asked;
                    eprintln!(
                        "{call} ms a call, {open} more to open: audit {} asked, {} failed, slowest \
                         {:?}; tokens {} failed; {failures} failures, {} tests, {} sessions opened",
                        audit.asked,
                        audit.failed.len(),
                        audit.slowest,
                        token.failed.len(),
                        state.tests,
                        state.opened - opened,
                    );
                    assert!(audit.failed.is_empty() && token.failed.len() > 1);
                    let most = if sticks { failures } else { 0 };
                    assert!(state.opened <= opened + most, "{}", state.opened - opened);
                    // Those of the first sessions, and of new ones, apart.
                    let tests = state.tests - 3 - (state.opened - opened);
                    let each = match (rv, sticks) {
                        (RvError::DataLenRange, false) => 0,
                        (_, sticks) => 1 + usize::from(sticks),
                    };
                    assert!(tests <= failures * each, "{tests}");
                });
            }
        });
    }

    /// One bad answer of an HSM that is well and far away costs one attempt, and no signature
    /// fails, also when opening a session takes one and a half times as long as a signature
    /// may.
    #[test]
    fn one_bad_answer_fails_no_signature() {
        std::thread::scope(|all| {
            for (sessions, call, open) in [(1, 40, 0), (4, 40, 0), (16, 50, 0), (4, 40, 1_500)] {
                all.spawn(move || {
                    let (setup, signer) = far_away(sessions, call, open);
                    let (signed, opened) = setup.hsm.counted();
                    let fails = Sign::Fails(RvError::DeviceError);
                    setup.hsm.state().signs.push_back(fails);
                    let (pause, time) = (Duration::from_millis(20), Duration::from_secs(4));
                    let got = std::thread::scope(|both| {
                        let ask = |class| keep_asking(&signer, class, b"m", pause, time);
                        let audit = both.spawn(move || ask(SignatureClass::Audit));
                        let token = ask(SignatureClass::Token);
                        [audit.join().unwrap(), token]
                    });
                    let state = setup.hsm.state();
                    let asked = got.iter().map(|got| got.asked).sum::<usize>();
                    eprintln!(
                        "{sessions} sessions, {call} ms a call, {open} more to open: {asked} asked, \
                         {} failed, slowest {:?}, {} sessions opened",
                        got.iter().map(|got| got.failed.len()).sum::<usize>(),
                        got.iter().map(|got| got.slowest).max().unwrap(),
                        state.opened - opened,
                    );
                    assert!(got.iter().all(|got| got.failed.is_empty()));
                    assert_eq!(state.signed, signed + asked + 1);
                    assert_eq!(state.opened, opened);
                });
            }
        });
    }

    /// An HSM far away is started again, or forgets the login without a word of it. Opening a
    /// session after a restart takes longer than a signature may, so signatures fail until the
    /// first is there: within one fail-fast window, however many sessions there are.
    ///
    /// Three cases at a time, and far from what the probe after the window has time for, so that
    /// a slow machine does not make a second one of it.
    #[test]
    fn a_restart_with_slow_sessions_costs_one_window() {
        let window = Duration::from_secs(2);
        let ways = [
            ("a restart", None),
            ("the login", Some(RvError::UserNotLoggedIn)),
            ("the login, unsaid", Some(RvError::DeviceError)),
        ];
        let run = |sessions: usize, what: &str, login: Option<RvError>| {
            let (call, open) = if login.is_some() {
                (1, 100)
            } else {
                (5, 1_200)
            };
            let (setup, signer) = far_away(sessions, call, open);
            match login {
                None => setup.hsm.restart(RvError::GeneralError),
                Some(rv) => {
                    setup.hsm.state().no_login_answer = Some(rv);
                    setup.hsm.lose_the_login_unnoticed(false);
                }
            }
            let (pause, time) = (Duration::from_millis(20), Duration::from_secs(6));
            let got = std::thread::scope(|both| {
                let ask = |class| keep_asking(&signer, class, b"m", pause, time);
                let audit = both.spawn(move || ask(SignatureClass::Audit));
                let token = ask(SignatureClass::Token);
                [audit.join().unwrap(), token]
            });
            for got in &got {
                eprintln!("{what}, {sessions} sessions: failed at {:?}", got.failed);
                // Each class asks one at a time, so one failure is one window.
                assert!(got.failed.len() <= 1, "{what} {sessions}: {:?}", got.failed);
                assert!(got.failed.iter().all(|(at, _)| *at < window));
            }
            assert_eq!(setup.logins(), 2, "{what} {sessions}");
            assert!(setup.hsm.state().most_seen <= sessions + MAX_OPENING);
        };
        for sessions in [1, 4, 16] {
            std::thread::scope(|all| {
                for (what, login) in ways {
                    all.spawn(move || run(sessions, what, login));
                }
            });
        }
    }

    /// What a session costs is measured at the start, and said as a warning when it is more
    /// than a signature may take.
    #[test]
    fn a_start_says_what_a_session_takes() {
        let ms = Duration::from_millis;
        for (took, warns) in [(ms(5), false), (ms(300), false), (ms(301), true)] {
            let out = logged(|| say_what_a_session_takes(took, ms(300)));
            assert_eq!(out.contains("WARN"), warns, "{out}");
            let took = format!("ms={}", took.as_millis());
            assert!(
                out.contains(&took) && out.contains("timeout_ms=300"),
                "{out}"
            );
        }
        let mut setup = Setup::new();
        setup.section.timeout_ms = 100;
        setup.hsm.state().open_takes = ms(150);
        let out = logged(|| drop(setup.connect().unwrap()));
        assert!(out.contains("took longer than timeout_ms"), "{out}");
        // What only the first session does, for the public key, is not counted: that alone is
        // more than half of its calls.
        setup.hsm.state().open_takes = Duration::ZERO;
        setup.hsm.state().call_takes = ms(40);
        let hsm = setup.open();
        setup.hsm.lose_sessions();
        let by = Instant::now() + Duration::from_secs(60);
        let began = Instant::now();
        let (_, first) = hsm
            .access
            .ready(by, true)
            .unwrap_or_else(|e| panic!("{e:?}"));
        let whole = began.elapsed();
        let took = first.unwrap().took;
        assert!(took < whole / 2, "{took:?} of {whole:?}");
    }

    /// What `hsm` is told to do, and how often a session may be asked for then.
    struct Away {
        what: &'static str,
        set: fn(&mut State),
        /// It is asked again and again, and not once.
        again: bool,
        /// Each opening sends the PIN.
        logs_in: bool,
    }

    const AWAY: [Away; 6] = [
        Away {
            what: "no session is opened",
            set: |s| s.open_fails = Some(RvError::DeviceError),
            again: true,
            logs_in: false,
        },
        Away {
            what: "a new session fails its test",
            set: |s| s.tests_fail = Some(RvError::DeviceError),
            again: true,
            logs_in: true,
        },
        Away {
            what: "C_Login: not initialized",
            set: |s| {
                let rv = RvError::CryptokiNotInitialized;
                s.login_answers.extend(vec![rv; 100_000]);
            },
            again: true,
            logs_in: true,
        },
        Away {
            what: "C_Login: no such session",
            set: |s| {
                let rv = RvError::SessionHandleInvalid;
                s.login_answers.extend(vec![rv; 100_000]);
            },
            again: true,
            logs_in: true,
        },
        Away {
            what: "C_Login: a wrong PIN",
            set: |s| s.pin = "another".into(),
            again: true,
            logs_in: false,
        },
        Away {
            what: "C_Login: a code of the vendor's own",
            set: |s| {
                let rv = RvError::VendorDefined(0x8000_0001);
                s.login_answers.extend(vec![rv; 100_000]);
            },
            again: true,
            logs_in: false,
        },
    ];

    /// The HSM went away while one signature hangs, or takes a while, and another waits for a
    /// session. One is asked for about ten times a second, however fast each of them fails and
    /// however short `timeout_ms` is: so are the logins that say the PIN was not looked at, and a
    /// PIN that may have been is sent once.
    #[test]
    fn an_hsm_that_is_away_is_not_flooded() {
        std::thread::scope(|all| {
            for Away {
                what,
                set,
                again,
                logs_in,
            } in &AWAY
            {
                for (hangs, timeout) in [(true, 2_400), (false, 2_400), (true, 100), (false, 100)] {
                    all.spawn(move || {
                        let mut setup = Setup::new();
                        setup.section.max_sessions = 3;
                        let hsm = setup.open_for(Duration::from_millis(timeout));
                        setup.hsm.until("the other one is open", |s| s.opened == 2);
                        until("they are quiet", || hsm.pool.is_quiet());
                        setup.hsm.hold(Call::SignToken);
                        let within = |class, message, ms| {
                            let by = Instant::now() + Duration::from_millis(ms);
                            block_on(hsm.sign_once(class, &String::new(), message, by))
                        };
                        std::thread::scope(|both| {
                            let token =
                                both.spawn(|| within(SignatureClass::Token, FakeHsm::TOKEN, 9_000));
                            setup.hsm.until("the token's hangs", |s| s.hanging == 1);
                            let (openings, logins) = {
                                let mut state = setup.hsm.state();
                                set(&mut state);
                                (state.openings, state.logins.len())
                            };
                            setup.hsm.lose_sessions();
                            let began = Instant::now();
                            // The first finds out, and the others wait: one, or as many as
                            // it takes, since none waits longer than its timeout.
                            let ask = || {
                                let asked = Instant::now();
                                while asked.elapsed() < Duration::from_millis(900) {
                                    within(SignatureClass::Audit, b"m", 1_500).unwrap_err();
                                }
                            };
                            ask();
                            if !hangs {
                                std::thread::sleep(Duration::from_millis(300));
                                setup.hsm.release(Call::SignToken);
                            }
                            ask();
                            let state = setup.hsm.state();
                            let openings = state.openings - openings;
                            let logins = state.logins.len() - logins;
                            drop(state);
                            // One that failed while others may still sign, one for a new
                            // login, and one right at the end.
                            let most = began.elapsed().as_millis() / 100 + 3;
                            let most = usize::try_from(most).unwrap();
                            eprintln!(
                                "{what}, hangs: {hangs}, {timeout} ms: {openings} openings, \
                                 {logins} logins, at most {most}"
                            );
                            assert!(openings <= most, "{what}: {openings} of {most}");
                            assert!(!(*again && hangs) || openings > 2, "{what}: {openings}");
                            match (*logs_in, what.contains("PIN") || what.contains("own")) {
                                (true, _) => assert_eq!(logins, openings, "{what}"),
                                (false, true) => assert_eq!(logins, 1, "{what}"),
                                (false, false) => assert_eq!(logins, 0, "{what}"),
                            }
                            setup.hsm.release(Call::SignToken);
                            token.join().unwrap().unwrap_err();
                        });
                    });
                }
            }
        });
    }

    /// Opening a session or its test hangs: that is one opening for as long as it may take, and
    /// not one for each signature that waits.
    #[test]
    fn an_opening_that_hangs_is_one() {
        for call in [Call::Slots, Call::Login, Call::Test] {
            let mut setup = Setup::new();
            setup.section.max_sessions = 1;
            let hsm = setup.open_for(Duration::from_millis(300));
            let openings = setup.hsm.state().openings;
            setup.hsm.hold(call);
            setup.hsm.lose_sessions();
            for class in [SignatureClass::ALL; 3].concat() {
                ask(&hsm, class).unwrap_err();
            }
            let state = setup.hsm.state();
            assert!(state.openings - openings <= 2 && state.logins.len() <= 3);
            drop(state);
            setup.hsm.release(call);
        }
    }

    /// One session signs with something else than the key, and the others do not. Its signature
    /// is refused as every wrong one is, and that is the last one it is asked for: it is
    /// tested and replaced, and no other session is touched.
    #[test]
    fn a_session_that_signs_wrong_is_replaced_alone() {
        std::thread::scope(|all| {
            for (youngest, busy) in [(true, false), (true, true), (false, false), (false, true)] {
                all.spawn(move || {
                    let (setup, signer) = far_away(4, u64::from(busy), 0);
                    sign(&signer).unwrap();
                    let bad = if youngest { setup.hsm.state().last } else { 1 };
                    setup.hsm.state().wrong.insert(bad);
                    let opened = setup.hsm.state().opened;
                    let (pause, time) = (Duration::from_millis(5), Duration::from_secs(4));
                    let got = std::thread::scope(|asks| {
                        let asks: Vec<_> = (0..if busy { 4 } else { 1 })
                            .flat_map(|_| SignatureClass::ALL)
                            .map(|class| {
                                let signer = &signer;
                                asks.spawn(move || keep_asking(signer, class, b"m", pause, time))
                            })
                            .collect();
                        let got = asks.into_iter().map(|one| one.join().unwrap());
                        got.collect::<Vec<_>>()
                    });
                    let failed: Vec<_> = got.iter().flat_map(|got| &got.failed).collect();
                    let at = format!("youngest: {youngest}, busy: {busy}: {failed:?}");
                    eprintln!("{at}");
                    assert!(
                        failed.len() <= 1 && !(youngest && failed.is_empty()),
                        "{at}"
                    );
                    assert!(
                        failed
                            .iter()
                            .all(|(_, why)| why.contains("id 01) with a signature that does not")),
                        "{at}"
                    );
                    let wrong = "attenuo_signer_requests_total{result=\"bad_signature\"}";
                    assert_eq!(setup.metric(wrong), failed.len().to_string());
                    let state = setup.hsm.state();
                    assert_eq!(state.opened, opened + failed.len(), "{at}");
                    assert_eq!(state.logins.len(), 1);
                    drop(state);
                    for class in SignatureClass::ALL {
                        until("both classes sign", || {
                            signer.sign_class(class, b"m", None).is_ok()
                        });
                        assert_eq!(setup.metrics.signer_failing(class), Some(false));
                    }
                });
            }
        });
    }

    /// A session can sign the test's message well and others wrong. It is kept after the first
    /// wrong signature, and replaced after a second. How long a message with a wrong signature
    /// was says nothing of how long one may be.
    #[test]
    fn a_session_that_signs_only_its_test_well_is_replaced() {
        let mut setup = Setup::new();
        setup.section.max_sessions = 1;
        let hsm = setup.open_for(Duration::from_secs(5));
        let ask = |len: usize, how| {
            setup.hsm.state().signs.extend(how);
            let (message, by) = (vec![0; len], Instant::now() + Duration::from_secs(5));
            let class = SignatureClass::Audit;
            let signature = block_on(hsm.sign_once(class, &String::new(), &message, by))?;
            until("it is quiet", || hsm.pool.is_quiet());
            let verifies = verifies(&setup.hsm, &message, &signature);
            Ok::<_, SignerError>((verifies, setup.hsm.state().opened))
        };
        assert_eq!(ask(10, None).unwrap(), (true, 1));
        assert_eq!(ask(20, Some(Sign::Garbage)).unwrap(), (false, 1));
        assert_eq!(setup.hsm.state().tests, 1);
        assert_eq!(ask(10, None).unwrap(), (true, 1));
        let refused = Some(Sign::Fails(RvError::DataInvalid));
        let e = ask(15, refused).unwrap_err();
        assert_eq!(e.kind, SignerErrorKind::MessageTooLarge, "{e}");
        assert_eq!(ask(10, Some(Sign::Garbage)).unwrap(), (false, 2));
        assert_eq!(ask(10, None).unwrap(), (true, 2));
        assert_eq!(setup.logins(), 1);
    }

    /// The key was replaced in the token under the same name, so every session signs with
    /// another one, the new ones too. Nothing it signs gets out, the state shows as for any
    /// wrong signature, and it costs few sessions and no login. When the key is back, the
    /// server signs without a restart.
    #[test]
    fn a_key_that_was_replaced_signs_nothing_until_it_is_back() {
        let (setup, signer) = far_away(4, 0, 0);
        let openings = setup.hsm.state().openings;
        setup.hsm.state().all_wrong = true;
        let class = SignatureClass::Audit;
        let (pause, time) = (Duration::from_millis(5), Duration::from_secs(9));
        let got = keep_asking(&signer, class, b"m", pause, time);
        let failed = got.failed.len();
        eprintln!("{} asked, {failed} failed", got.asked);
        assert_eq!(got.slowest, Duration::ZERO, "none was signed");
        assert!(failed > 1);
        for (_, why) in &got.failed {
            assert!(why.contains("does not verify"), "{why}");
        }
        let wrong = "attenuo_signer_requests_total{result=\"bad_signature\"}";
        assert_eq!(setup.metric(wrong), failed.to_string());
        assert_eq!(setup.metrics.signer_failing(class), Some(true));
        let state = setup.hsm.state();
        assert!(state.openings - openings <= 2 * failed + 1);
        assert_eq!(state.logins.len(), 1);
        drop(state);
        setup.hsm.state().all_wrong = false;
        until("it signs again", || {
            signer.sign_class(class, b"m", None).is_ok()
        });
        assert_eq!(setup.metrics.signer_failing(class), Some(false));
        assert_eq!(setup.logins(), 1);
    }

    /// What is wrong with one session alone does not make a signature on another one wait: a
    /// wrong signature, and a failure that cannot pass.
    #[test]
    fn a_failure_of_one_session_holds_up_no_other() {
        for fails in [Sign::Garbage, Sign::Fails(RvError::MechanismInvalid)] {
            let setup = Setup::new();
            let hsm = setup.open_for(Duration::from_secs(60));
            setup.hsm.until("the other one is open", |s| s.opened == 2);
            until("they are quiet", || hsm.pool.is_quiet());
            setup.hsm.hold(Call::Test);
            setup.hsm.state().signs.push_back(fails);
            // The core is what refuses a wrong signature.
            let first = ask(&hsm, SignatureClass::Token);
            assert!(first.map_or(true, |s| !verifies(&setup.hsm, b"m", &s)));
            setup.hsm.until("its session is tested", |s| s.hanging == 1);
            // One that waited would take a session whose standing is not known after 18 s.
            let asked = Instant::now();
            ask(&hsm, SignatureClass::Audit).unwrap();
            assert!(asked.elapsed() < Duration::from_secs(9), "{fails:?}");
            setup.hsm.release(Call::Test);
        }
    }

    /// Two signers on one module, as during a keys reload. The HSM lost the login and the module
    /// does not know: it logs in again only when the process has no session any more. The signer
    /// that is used finds out, and has the other one close its sessions too.
    #[test]
    fn a_lost_login_is_found_for_every_signer() {
        std::thread::scope(|all| {
            for (hides_key, rv, none_left) in [
                (true, RvError::UserNotLoggedIn, false),
                (false, RvError::UserNotLoggedIn, false),
                (false, RvError::DeviceError, false),
                // It has no session of its own to close.
                (true, RvError::UserNotLoggedIn, true),
                (false, RvError::UserNotLoggedIn, true),
            ] {
                all.spawn(move || {
                    let setup = Setup::new();
                    let (used, idle) = (setup.open(), setup.open());
                    until("both are quiet", || {
                        used.pool.is_quiet() && idle.pool.is_quiet()
                    });
                    if none_left {
                        drop(used.pool.without_sessions());
                    }
                    setup.hsm.state().no_login_answer = Some(rv);
                    setup.hsm.lose_the_login_unnoticed(hides_key);
                    let within = |hsm| {
                        let by = Instant::now() + Duration::from_secs(1);
                        let class = SignatureClass::Audit;
                        block_on(Hsm::sign_once(hsm, class, &String::new(), b"m", by)).is_ok()
                    };
                    until("the used one signs", || within(&used));
                    until("the idle one signs", || within(&idle));
                    assert_eq!(setup.logins(), 2, "{hides_key} {rv:?} {none_left}");
                });
            }
        });
    }

    /// Closing an old session hangs, one that another replaced or one that is closed for a new
    /// login. It is given up as any call is, and new sessions are opened.
    #[test]
    fn sessions_that_never_close_do_not_end_the_opening() {
        // One that another replaced: each of the two that may be opened at a time.
        let setup = Setup::new();
        let hsm = setup.open();
        until("they are quiet", || hsm.pool.is_quiet());
        setup.hsm.hold(Call::Close);
        setup.hsm.lose_sessions();
        let signs = || ask(&hsm, SignatureClass::Audit).is_ok();
        until("a new one signs", signs);
        setup.hsm.until("both close", |s| s.hanging == 2);
        assert_eq!(setup.module.lost.count(), 0);
        hsm.pool.chores_are_late();
        until("they are given up", || setup.module.lost.count() == 2);
        setup.hsm.lose_sessions();
        until("a newer one signs", signs);
        setup.hsm.release(Call::Close);
        setup.settled();

        // The only one, closed for a new login.
        let mut setup = Setup::new();
        setup.section.max_sessions = 1;
        let hsm = setup.open();
        setup.hsm.hold(Call::Close);
        setup.hsm.lose_the_login_unnoticed(true);
        setup.module.lost.login_may_be_gone();
        setup.hsm.until("it closes", |s| s.hanging == 1);
        hsm.pool.chores_are_late();
        until("it is given up", || setup.module.lost.count() == 1);
        // The module lets go of the login with the last session.
        setup.hsm.release(Call::Close);
        until("a new one signs", || {
            ask(&hsm, SignatureClass::Audit).is_ok()
        });
        setup.settled();
        assert_eq!(setup.logins(), 2);
    }

    /// Which key signs is what the section says in full: the token's serial number and the
    /// key's id count beside the labels, at the start and for each later session.
    #[test]
    fn the_serial_and_the_id_choose_the_key() {
        let mut setup = Setup::new();
        let another = facts("attenuo", "s2");
        setup.hsm.state().tokens.push((8, Ok(another)));
        assert!(setup.refused().contains("set slot_serial"));
        setup.section.slot_serial = Some("s1".into());
        {
            let mut state = setup.hsm.state();
            let mut twin = state.objects[0].clone();
            twin.id = vec![2];
            state.objects.push(twin);
        }
        assert!(setup.refused().contains("2 private keys have"));
        setup.section.key_id = Some("02".into());
        assert_eq!(setup.section.key_label.as_deref(), Some("issuer"));
        assert!(
            !setup.refused().contains("private keys have"),
            "that is the twin"
        );
        setup.section.key_id = Some("01".into());
        let signer = setup.connect().unwrap();
        assert_eq!(signer.signing_version().version, "01");
        setup.hsm.lose_sessions();
        until("a new session signs", || sign(&signer).is_ok());
    }

    /// Some tokens show the public key only to a user who is not logged in. It is looked for
    /// before the login too.
    #[test]
    fn a_public_key_seen_only_before_the_login_is_used() {
        let setup = Setup::new();
        setup.hsm.public_object(|key| key.before_login = true);
        let signer = setup.connect().unwrap();
        assert!(verifies(&setup.hsm, b"message", &sign(&signer).unwrap()));
    }

    /// Only a login that the module believed in can be lost, and a key that is there and must
    /// not be used is no lost login: closing every session would change neither.
    #[test]
    fn what_a_new_login_does_not_mend_is_no_lost_login() {
        let setup = Setup::new();
        let hsm = setup.open();
        let by = Instant::now() + Duration::from_secs(60);
        let ready = || hsm.access.ready(by, false);
        let (mut second, _) = ready().unwrap_or_else(|e| panic!("{e:?}"));
        let extractable = |is| {
            setup.hsm.private(|key| {
                key.flags.insert(Flag::Extractable, is);
            });
        };
        extractable(true);
        assert!(!ready().err().unwrap().login_lost);
        extractable(false);
        setup.hsm.lose_the_login_unnoticed(false);
        assert!(hsm.access.test(&mut second).unwrap_err().login_lost);
        second.already = false;
        assert!(!hsm.access.test(&mut second).unwrap_err().login_lost);
    }

    /// The answer to a test must be a signature of the key, and not only an answer.
    #[test]
    fn a_test_signature_must_verify() {
        let setup = Setup::new();
        let hsm = setup.open();
        let by = Instant::now() + Duration::from_secs(60);
        let (mut open, _) = hsm
            .access
            .ready(by, false)
            .unwrap_or_else(|e| panic!("{e:?}"));
        hsm.access.test(&mut open).unwrap();
        setup.hsm.state().garbage = true;
        let e = hsm.access.test(&mut open).unwrap_err();
        assert_eq!(e.error.kind, SignerErrorKind::BadSignature);
    }

    /// A key that is gone is no lost login: the user was logged in just now, and closing every
    /// session would change nothing.
    #[test]
    fn a_key_that_is_gone_is_no_lost_login() {
        let setup = Setup::new();
        let hsm = setup.open();
        let by = Instant::now() + Duration::from_secs(60);
        setup.hsm.private(|key| key.label = "another".into());
        let why = hsm.access.ready(by, false).err().unwrap();
        assert!(why.login_lost, "it cannot be told while there is a session");
        setup.hsm.lose_sessions();
        let why = hsm.access.ready(by, false).err().unwrap();
        assert!(!why.login_lost, "{why:?}");
    }

    /// Closing holds as many threads as opening may, and no more are started for the calls that
    /// wait then.
    #[test]
    fn a_pool_has_two_threads_more_than_sessions() {
        let mut setup = Setup::new();
        setup.section.max_sessions = 2;
        setup.section.timeout_ms = 2_400;
        let signer = setup.connect().unwrap();
        sign_at_once(&setup, &signer, 2, || ());
        setup.hsm.hold(Call::Close);
        setup.hsm.restart(RvError::DeviceError);
        sign(&signer).unwrap_err();
        setup.hsm.until("the old ones close", |s| s.hanging == 2);
        setup.hsm.hold(Call::Sign);
        std::thread::scope(|all| {
            let ask = || signer.sign_class(SignatureClass::Audit, b"m", None);
            let asked = [(); 3].map(|()| all.spawn(ask));
            let pool = &signer.backend_for_tests().pool;
            setup
                .hsm
                .until("two sign", |s| s.hanging == 4 && pool.waiting() == 1);
            std::thread::sleep(Duration::from_millis(100));
            assert_eq!(pool.threads(), 2 + MAX_OPENING);
            setup.hsm.release(Call::Sign);
            for one in asked {
                one.join().unwrap().unwrap();
            }
        });
        setup.hsm.release(Call::Close);
        setup.hsm.until("they are closed", |s| s.sessions == 2);
    }

    /// An attempt ends before the core stops waiting for it, so that its own words are the
    /// answer: whether the module was asked is known only here.
    #[test]
    fn an_attempt_ends_before_the_core_gives_it_up() {
        let setup = Setup::new();
        let hsm = setup.open_for(Duration::from_secs(1));
        setup.hsm.hold(Call::Sign);
        let by = Instant::now() + Duration::from_millis(400);
        let key = String::new();
        let e = block_on(hsm.sign_once(SignatureClass::Audit, &key, b"m", by)).unwrap_err();
        setup.hsm.release(Call::Sign);
        assert_eq!(e.kind, SignerErrorKind::Timeout);
        let within = e.detail.split("within ").nth(1).unwrap();
        let within: u64 = within.split(' ').next().unwrap().parse().unwrap();
        assert!(within <= 360, "{e}");
    }

    /// A session that came too late for a signature is there for the next one. The signature
    /// was not asked for, and says that no session worked.
    #[test]
    fn a_signature_without_time_is_not_asked_for() {
        let mut setup = Setup::new();
        setup.section.max_sessions = 1;
        let hsm = setup.open();
        setup.hsm.lose_sessions();
        setup.hsm.hold(Call::Slots);
        ask(&hsm, SignatureClass::Audit).unwrap_err();
        setup.hsm.until("one is opened", |s| s.hanging == 1);
        let signed = setup.hsm.state().signed;
        // As if the old session were not there: it would be asked in the end.
        let e = {
            let (taken, none) = (hsm.pool.without_sessions(), String::new());
            let by = Instant::now() + Duration::from_millis(200);
            let signed = hsm.sign_once(SignatureClass::Audit, &none, b"m", by);
            let e = block_on(signed).unwrap_err();
            drop(taken);
            e
        };
        assert_eq!(e.kind, SignerErrorKind::Unavailable);
        assert!(e.detail.contains("a new one is still being opened"), "{e}");
        assert_eq!(setup.hsm.state().signed, signed);
        setup.hsm.release(Call::Slots);
        ask(&hsm, SignatureClass::Audit).unwrap();
        assert_eq!((setup.logins(), setup.hsm.state().signed), (2, signed + 1));
        assert_eq!(setup.module.lost.count(), 0);
    }

    fn block_on<T>(work: impl std::future::Future<Output = T>) -> T {
        let mut runtime = tokio::runtime::Builder::new_current_thread();
        runtime.enable_all().build().unwrap().block_on(work)
    }

    /// Ask as the core does, but without its fail-fast window.
    fn ask(hsm: &Hsm<FakeHsm>, class: SignatureClass) -> Result<Vec<u8>, SignerError> {
        let by = Instant::now() + Duration::from_secs(30);
        block_on(hsm.sign_once(class, &String::new(), b"m", by))
    }

    /// The PIN works, the sessions go, and the module answers each login with a code that says
    /// nothing. Both classes ask from several threads at once: one login each half minute
    /// reaches the token, and three in all.
    #[test]
    fn unclear_logins_are_bounded_for_every_class_and_thread() {
        let mut setup = Setup::new();
        setup.section.timeout_ms = 2_000;
        let hsm = setup.open();
        for class in SignatureClass::ALL {
            ask(&hsm, class).unwrap();
        }
        assert_eq!(setup.logins(), 1);
        setup.hsm.lose_sessions();
        let odd = [RvError::VendorDefined(0x8000_0001); 100];
        setup.hsm.state().login_answers.extend(odd);
        for logins in [2, 3, 4, 4, 4] {
            std::thread::scope(|all| {
                for class in [SignatureClass::ALL, SignatureClass::ALL].concat() {
                    let hsm = &hsm;
                    all.spawn(move || {
                        for _ in 0..3 {
                            // The first may still have a session, which is found to be gone.
                            let e = ask(hsm, class).unwrap_err();
                            let kinds = [SignerErrorKind::Denied, SignerErrorKind::Unavailable];
                            assert!(kinds.contains(&e.kind), "{e}");
                            assert!(!hsm.refresh_credential(), "the same PIN");
                        }
                    });
                }
            });
            assert_eq!(setup.logins(), logins);
            setup.time.advance(UNCLEAR_PAUSE);
        }
        // A reload does not start the count again, another PIN does.
        assert!(setup.refused().contains("not tried again"));
        assert_eq!(setup.logins(), 4);
        setup.hsm.state().login_answers.clear();
        setup.hsm.state().pin = "another".into();
        setup.write_pin("another");
        assert!(hsm.refresh_credential());
        ask(&hsm, SignatureClass::Audit).unwrap();
        assert_eq!(setup.logins(), 5);
    }

    /// An HSM that cannot be reached fails before the login, so an outage uses up none of the
    /// tries, and the PIN works when it is over.
    #[test]
    fn an_outage_is_not_a_login() {
        let setup = Setup::new();
        let hsm = setup.open();
        setup.hsm.lose_sessions();
        let good = setup.hsm.state().tokens[0].1.clone();
        for facts in [Err(RvError::DeviceError), good] {
            setup.hsm.state().tokens[0].1 = facts;
            setup.hsm.state().open_fails = Some(RvError::DeviceRemoved);
            for class in [SignatureClass::ALL; 5].concat() {
                let e = ask(&hsm, class).unwrap_err();
                assert_eq!(e.kind, SignerErrorKind::Unavailable, "{e}");
                setup.time.advance(UNCLEAR_PAUSE);
            }
        }
        assert_eq!(setup.logins(), 1);
        setup.hsm.state().open_fails = None;
        ask(&hsm, SignatureClass::Token).unwrap();
        assert_eq!(setup.logins(), 2);
    }

    /// More tokens are asked for than the HSM signs. The audit log's signatures are made all
    /// the same, a keys reload works, no thread counts as lost, and the tokens that waited too
    /// long are told that the HSM is behind. How fast the machine is does not matter: the HSM
    /// signs when the test lets it, and a signature has a minute.
    #[test]
    fn token_load_does_not_hold_up_the_audit_log() {
        let mut setup = Setup::new();
        setup.section.max_sessions = 3;
        let hsm = setup.open_for(Duration::from_secs(60));
        setup.hsm.hold(Call::SignToken);
        let ask = |class, message, within| {
            let by = Instant::now() + Duration::from_secs(within);
            block_on(hsm.sign_once(class, &String::new(), message, by))
        };
        let token = |within| ask(SignatureClass::Token, FakeHsm::TOKEN, within);
        std::thread::scope(|all| {
            let good = [(); 2].map(|()| all.spawn(|| token(100)));
            setup.hsm.until("two tokens are signed", |s| s.hanging == 2);
            // Less than a tenth of the time a signature has: too little once they had to wait.
            let late: Vec<_> = (0..50).map(|_| all.spawn(|| token(5))).collect();
            setup.hsm.until("they wait", |_| hsm.pool.waiting() == 50);
            let signed = setup.hsm.state().signed;
            for _ in 0..20 {
                ask(SignatureClass::Audit, b"checkpoint", 100).unwrap();
                assert_eq!(setup.hsm.state().hanging, 2, "one thread is kept");
            }
            assert_eq!(setup.hsm.state().signed, signed + 20);
            // A keys reload gets its session and its self-test beside all that.
            setup.connect().unwrap().sign(b"self-test").unwrap();
            setup.hsm.release(Call::SignToken);
            for token in good {
                token.join().unwrap().unwrap();
            }
            for token in late {
                let e = token.join().unwrap().unwrap_err();
                assert_eq!(e.kind, SignerErrorKind::Throttled, "{e}");
                assert!(e.detail.contains("the HSM is behind"), "{e}");
            }
            assert_eq!(setup.hsm.state().signed, signed + 21, "the late ones");
        });
        assert_eq!(setup.module.lost.count(), 0);
    }

    /// A signature that was not asked for since the HSM is behind is counted as held back and
    /// opens no fail-fast window. When the HSM had failed the attempt before, that is the
    /// answer, and the window opens.
    ///
    /// The pool refuses each of these when a session is free again, long before its caller stops
    /// waiting, so that no two times are close to each other here.
    #[test]
    fn a_signature_that_came_too_late_opens_no_window() {
        let mut setup = Setup::new();
        setup.section.timeout_ms = 2_400;
        setup.section.max_sessions = 1;
        let signer = &setup.connect().unwrap();
        let waiting = |n| signer.backend_for_tests().pool.waiting() == n;
        setup.hsm.hold(Call::Sign);
        std::thread::scope(|all| {
            let one = all.spawn(|| signer.sign_class(SignatureClass::Audit, b"m", None));
            setup.hsm.until("the session is taken", |s| s.hanging == 1);
            let late = SignatureClass::ALL.map(|class| {
                let late = all.spawn(move || signer.sign_class(class, b"m", None));
                (class, late)
            });
            setup.hsm.until("both wait", |_| waiting(2));
            // So a signature is given 1.8 s now, and these two have at most 1.4 s left.
            std::thread::sleep(Duration::from_secs(1));
            setup.hsm.release(Call::Sign);
            one.join().unwrap().unwrap();
            for (class, late) in late {
                let e = late.join().unwrap().unwrap_err();
                assert_eq!(e.kind, SignerErrorKind::Throttled, "{e}");
                assert!(e.detail.contains("the HSM is behind"), "{e}");
                let class = class.label();
                let held = format!("attenuo_signer_rate_limited_total{{class=\"{class}\"}}");
                assert_eq!(setup.metric(&held), "1");
            }
            assert_eq!(setup.hsm.state().signed, 1);
        });
        // One that did not wait is made, however little time its caller has.
        for class in SignatureClass::ALL {
            let soon = Instant::now() + Duration::from_millis(600);
            signer.sign_class(class, b"m", Some(soon)).unwrap();
            signer.sign_class(class, b"m", None).unwrap();
        }
        assert_eq!(setup.metric("attenuo_signer_fail_fast_total"), "0");
        assert_eq!(setup.module.lost.count(), 0);

        // The token's first attempt fails, and the audit log's signature holds up the second.
        setup.section.timeout_ms = 1_200;
        setup.section.max_attempts = 2;
        let signer = &setup.connect().unwrap();
        let waiting = |n| signer.backend_for_tests().pool.waiting() == n;
        let fails = Sign::Fails(RvError::DeviceError);
        setup.hsm.state().signs.push_back(fails);
        setup.hsm.hold(Call::SignToken);
        setup.hsm.hold(Call::Sign);
        std::thread::scope(|all| {
            let class = SignatureClass::Token;
            let token = all.spawn(move || signer.sign_class(class, FakeHsm::TOKEN, None));
            setup.hsm.until("the token's is made", |s| s.hanging == 1);
            let audit = all.spawn(|| signer.sign_class(SignatureClass::Audit, b"m", None));
            setup.hsm.until("the audit log's waits", |_| waiting(1));
            let signed = setup.hsm.state().signed;
            setup.hsm.release(Call::SignToken);
            setup.hsm.until("the audit log's is made", |s| {
                s.signed == signed + 1 && waiting(1)
            });
            // A signature is given 0.9 s then, and the token's has at most 0.6 s left.
            std::thread::sleep(Duration::from_millis(600));
            setup.hsm.release(Call::Sign);
            let e = token.join().unwrap().unwrap_err();
            assert_eq!(e.kind, SignerErrorKind::Unavailable, "{e}");
            assert!(e.detail.contains("CKR_DEVICE_ERROR"), "{e}");
            audit.join().unwrap().unwrap();
        });
        sign(signer).unwrap_err();
        assert_eq!(setup.metric("attenuo_signer_fail_fast_total"), "1");
    }

    /// A signature whose caller stops waiting while no session is free was not asked for: it
    /// says so, and no thread counts as lost for it.
    #[test]
    fn a_signature_that_is_given_up_while_it_waits_is_held_back() {
        let mut setup = Setup::new();
        setup.section.max_sessions = 1;
        let hsm = &setup.open_for(Duration::from_secs(60));
        setup.hsm.hold(Call::Sign);
        std::thread::scope(|all| {
            let one = all.spawn(|| ask(hsm, SignatureClass::Audit));
            setup.hsm.until("the session is taken", |s| s.hanging == 1);
            for class in SignatureClass::ALL {
                let by = Instant::now() + Duration::from_millis(50);
                let e = block_on(hsm.sign_once(class, &String::new(), b"m", by)).unwrap_err();
                assert_eq!(e.kind, SignerErrorKind::Throttled, "{e}");
                assert!(e.detail.contains("the HSM is behind"), "{e}");
            }
            setup.hsm.release(Call::Sign);
            one.join().unwrap().unwrap();
        });
        assert_eq!(setup.hsm.state().signed, 1);
        assert_eq!(setup.module.lost.count(), 0);
    }

    /// A device that fails is asked again by the core, up to max_attempts, in a new session and
    /// with no new login; what cannot be mended is asked once.
    #[test]
    fn a_failing_device_is_asked_again_and_a_wrong_mechanism_is_not() {
        let mut setup = Setup::new();
        setup.section.max_attempts = 2;
        let signer = setup.connect().unwrap();
        let fails = |rv| setup.hsm.state().signs.push_back(Sign::Fails(rv));
        sign(&signer).unwrap();
        fails(RvError::DeviceError);
        sign(&signer).unwrap();
        assert_eq!(setup.hsm.state().signed, 3);
        assert_eq!((setup.logins(), setup.hsm.state().opened), (1, 2));
        fails(RvError::MechanismInvalid);
        let e = sign(&signer).unwrap_err();
        assert_eq!(e.kind, SignerErrorKind::BadResponse);
        assert!(e.detail.contains("CKM_EDDSA"), "{}", e.detail);
        assert_eq!(setup.hsm.state().signed, 4);
    }

    /// A wrong PIN reaches the token once, across starts and reloads of this process, until the
    /// file holds another one.
    #[test]
    fn a_wrong_pin_is_tried_once_across_reloads() {
        let setup = Setup::new();
        let right = setup.hsm.state().pin.clone();
        setup.write_pin("mistyped");
        for _ in 0..3 {
            let e = setup.refused();
            assert!(
                e.contains("PIN in pin_path") && !e.contains("mistyped"),
                "{e}"
            );
        }
        assert_eq!(setup.logins(), 1);
        setup.write_pin(&right);
        setup.connect().unwrap();
        assert_eq!(setup.logins(), 2);
    }

    /// A start that does not get the key keeps the kind of the failure under its one line of
    /// text: an HSM that has no session to give may have one later, a PIN that is refused is not
    /// taken later.
    #[test]
    fn a_key_that_is_not_read_says_whether_it_may_be_later() {
        for (pin, may_pass) in [(None, true), (Some("mistyped"), false)] {
            let setup = Setup::new();
            match pin {
                None => setup.hsm.state().open_fails = Some(RvError::DeviceError),
                Some(pin) => setup.write_pin(pin),
            }
            let e = setup.connect().map(drop).unwrap_err();
            assert!(e.to_string().starts_with("[issuer.pkcs11]: "), "{e:#}");
            assert_eq!(e.chain().count(), 1, "{e:?}");
            assert_eq!(crate::external_signer::may_pass(&e), may_pass, "{e:#}");
        }
    }

    /// The PIN is changed at the HSM and in the file while the server runs. The old one is
    /// refused once; the file is read again, and its new PIN is tried. With the file unchanged
    /// nothing is tried.
    #[test]
    fn a_new_pin_in_the_file_is_taken_up() {
        let mut setup = Setup::new();
        setup.section.max_attempts = 2;
        let signer = setup.connect().unwrap();
        setup.hsm.state().pin = "new pin".into();
        setup.hsm.lose_sessions();
        // Both classes, so that no fail-fast window hides a login.
        for class in SignatureClass::ALL {
            let e = signer.sign_class(class, b"m", None).unwrap_err();
            assert_eq!(e.kind, SignerErrorKind::Denied);
        }
        assert_eq!(setup.logins(), 2, "the old PIN, once more, and no more");
        setup.write_pin("new pin");
        let renewed = setup.connect().unwrap();
        sign(&renewed).unwrap();
        assert_eq!(setup.logins(), 3);
        // The core reads the file by itself, within one signature.
        setup.hsm.state().pin = "newer pin".into();
        setup.hsm.lose_sessions();
        setup.write_pin("newer pin");
        sign(&renewed).unwrap();
        assert_eq!(setup.logins(), 5);
    }

    /// So it is with a short `timeout_ms`, when a signature waits for less time than the pause
    /// between two openings that fail one after the other. A machine that is busy can use up such
    /// a time by itself, so there are some tries.
    #[test]
    fn a_new_pin_is_taken_up_within_one_signature_at_a_short_timeout() {
        for timeout in [60, 100, 120] {
            let taken_up = || {
                let mut setup = Setup::new();
                setup.section.max_attempts = 2;
                setup.section.timeout_ms = timeout;
                let Ok(signer) = setup.connect() else {
                    return false;
                };
                setup.hsm.state().pin = "new pin".into();
                setup.hsm.lose_sessions();
                setup.write_pin("new pin");
                let signed = sign(&signer);
                eprintln!("{timeout} ms: {:?}", signed.as_ref().map(drop));
                let signed = signed.is_ok();
                assert!(!signed || setup.logins() == 3, "the old PIN once");
                signed
            };
            assert!((0..50).any(|_| taken_up()), "{timeout} ms");
        }
    }

    /// A file that was not changed says so, and one that was is told from the PIN that was
    /// refused, not from the last one read: of two signatures refused at once, both go on.
    #[test]
    fn only_another_pin_is_worth_another_call() {
        let setup = Setup::new();
        let hsm = setup.open();
        assert!(!hsm.refresh_credential(), "nothing was refused");
        let refuse = |pin: &Arc<Pin>| {
            *hsm.refused.lock().unwrap() = Some(Refusal {
                pin: Arc::clone(pin),
                by: Instant::now() + Duration::from_secs(10),
            });
        };
        let old = hsm.access.pin();
        refuse(&old);
        assert!(!hsm.refresh_credential(), "the file has the same PIN");
        std::fs::remove_file(&setup.section.pin_path).unwrap();
        assert!(!hsm.refresh_credential(), "and no file has none");
        setup.write_pin("another");
        assert!(hsm.refresh_credential());
        assert_eq!(hsm.access.pin().text(), "another");
        assert!(hsm.refresh_credential(), "the other signature");
        refuse(&hsm.access.pin());
        assert!(!hsm.refresh_credential());
    }

    /// A file that cannot be read to its end, as on a share that is gone, holds the signature
    /// that was refused until its time is over and no longer. One that takes a while within that
    /// time is waited for.
    #[test]
    fn the_file_is_waited_for_as_long_as_the_signature_has() {
        let refused = |time| {
            let mut setup = Setup::new();
            setup.section.max_sessions = 1;
            let mut hsm = setup.open();
            let (go, wait) = std::sync::mpsc::channel::<()>();
            let wait = Mutex::new(wait);
            hsm.pin_file = PinFile::reads(move || {
                let _ = wait.lock().unwrap().recv();
                Ok(Pin::new("another"))
            });
            setup.hsm.state().pin = "another".into();
            setup.hsm.lose_sessions();
            // The first finds out, and the next is refused.
            ask(&hsm, SignatureClass::Audit).unwrap_err();
            let by = Instant::now() + time;
            let e = block_on(hsm.sign_once(SignatureClass::Audit, &String::new(), b"m", by));
            assert_eq!(e.unwrap_err().kind, SignerErrorKind::Denied);
            (setup, hsm, go, by)
        };
        let (_setup, hsm, go, by) = refused(Duration::from_secs(2));
        assert!(!hsm.refresh_credential());
        let late = Instant::now().saturating_duration_since(by);
        assert!(
            Instant::now() >= by && late < Duration::from_secs(20),
            "{late:?}"
        );
        drop(go);
        let (_setup, hsm, go, _) = refused(Duration::from_secs(60));
        std::thread::scope(|all| {
            let read = all.spawn(|| hsm.refresh_credential());
            std::thread::sleep(Duration::from_millis(500));
            drop(go);
            assert!(read.join().unwrap());
        });
        ask(&hsm, SignatureClass::Audit).unwrap();
    }

    /// A signature that hangs costs its caller the timeout and nobody else anything: the others
    /// have threads of their own. When too many hang the signer says so at once; when they come
    /// back it signs again.
    #[test]
    fn a_module_that_hangs_is_given_up_and_bounded() {
        let mut setup = Setup::new();
        setup.section.max_sessions = 2;
        setup.section.timeout_ms = 300;
        let signer = setup.connect().unwrap();
        let hsm = setup.open();
        setup.hsm.hold(Call::Sign);
        let started = Instant::now();
        let e = sign(&signer).unwrap_err();
        assert_eq!(e.kind, SignerErrorKind::Timeout);
        assert!(started.elapsed() < Duration::from_secs(3));
        // Another signer, as a keys reload makes one, has the same bound. It is asked without
        // the core, whose fail-fast window would let one signature through every two seconds.
        let ask = || ask(&hsm, SignatureClass::Audit);
        // Every thread that both pools have when no more is started can be lost.
        let most = MAX_LOST - 1 + 2 * (2 + MAX_OPENING);
        let mut lost = 1;
        let e = loop {
            let asked = Instant::now();
            let e = ask().unwrap_err();
            assert!(asked.elapsed() < Duration::from_secs(3), "given up in time");
            if e.kind != SignerErrorKind::Timeout {
                break e;
            }
            assert!(e.detail.contains("not answer within 300 ms"), "{e}");
            lost += 1;
            assert!(lost <= most, "more threads than there may be");
        };
        assert!(
            e.detail.contains("the PKCS#11 module hangs"),
            "{}",
            e.detail
        );
        assert_eq!(setup.module.lost.count(), lost);
        assert!(lost >= MAX_LOST);
        // At once: a wait would end as a timeout.
        assert_eq!(ask().unwrap_err().kind, SignerErrorKind::Unavailable);
        let e = setup.refused();
        assert!(e.contains("the PKCS#11 module hangs"), "a reload too: {e}");
        setup.hsm.release(Call::Sign);
        setup.settled();
        assert!(verifies(&setup.hsm, b"m", &ask().unwrap()));
    }

    /// The first session, the login and the key at a start have a limit too.
    #[test]
    fn a_start_with_a_module_that_hangs_ends() {
        let setup = Setup::new();
        setup.hsm.hold(Call::Login);
        let started = Instant::now();
        let e = setup.refused();
        assert!(e.contains("did not answer within"), "{e}");
        assert!(started.elapsed() < OPEN_LIMIT * 2);
        // The next one does not log in beside it.
        let e = setup.refused();
        assert!(e.contains("login"), "{e}");
        assert_eq!(setup.logins(), 1);
        setup.hsm.release(Call::Login);
        setup.settled();
        // The late session was closed, and as the last one it took the login with it.
        sign(&setup.connect().unwrap()).unwrap();
        assert_eq!(setup.logins(), 2);
    }

    /// A signer that is replaced by a reload closes its sessions on its own threads, however
    /// many: that holds nobody, and the signer that comes has its threads. Sessions that do not
    /// close for as long as a call may take are lost threads like any other, so that reloads
    /// cannot add up threads without end.
    #[test]
    fn closing_sessions_holds_nobody() {
        for sessions in [16, 32] {
            let mut setup = Setup::new();
            setup.section.max_sessions = u32::try_from(sessions).unwrap();
            // The time that closing may take: more than this test needs.
            setup.section.timeout_ms = 2_500;
            let signer = setup.connect().unwrap();
            sign_at_once(&setup, &signer, sessions, || ());
            assert_eq!(setup.hsm.state().sessions, sessions);
            let replaces = setup.connect().unwrap();
            setup.hsm.hold(Call::Close);
            let started = Instant::now();
            drop(signer);
            assert!(started.elapsed() < Duration::from_secs(1));
            setup.hsm.until("they hang", |s| s.hanging == sessions);
            assert_eq!(setup.module.lost.count(), 0);
            let tokens = || {
                std::thread::scope(|all| {
                    let all = [(); 5].map(|()| all.spawn(|| sign(&replaces)));
                    all.map(|one| one.join().unwrap())
                })
            };
            for token in tokens() {
                token.unwrap();
            }
            // Too long: no thread is started any more, for this signer or for the next.
            setup.module.lost.closing_took_too_long();
            assert_eq!(setup.module.lost.count(), sessions);
            let e = setup.refused();
            assert!(e.contains("the PKCS#11 module hangs"), "{e}");
            replaces
                .sign_class(SignatureClass::Audit, b"m", None)
                .unwrap();
            setup.hsm.release(Call::Close);
            setup.settled();
            setup.connect().unwrap();
            assert_eq!(setup.logins(), 1);
        }
    }

    /// An answer that breaks a rule of the library in between is an error, and no crash.
    #[test]
    fn a_module_that_lies_is_an_error() {
        let setup = Setup::new();
        let signer = setup.connect().unwrap();
        setup.hsm.state().signs.push_back(Sign::Panics);
        let e = sign(&signer).unwrap_err();
        assert_eq!(e.kind, SignerErrorKind::BadResponse);
        assert!(e.detail.contains("made no sense"), "{}", e.detail);
        let again = signer.sign_class(SignatureClass::Audit, b"m", None);
        assert!(verifies(&setup.hsm, b"m", &again.unwrap()));
    }

    /// A message over max_message_bytes is not asked for.
    #[test]
    fn a_message_over_the_limit_is_not_asked_for() {
        let mut setup = Setup::new();
        setup.section.max_message_bytes = Some(1024);
        let signer = setup.connect().unwrap();
        signer.sign(&[0; 1024]).unwrap();
        let e = signer.sign(&[0; 1025]).unwrap_err();
        assert_eq!(e.kind, SignerErrorKind::MessageTooLarge);
        assert_eq!(setup.hsm.state().signed, 1);
    }

    /// A message that the HSM itself refuses for its size is about that message: it opens no
    /// fail-fast window, closes the one it was the probe of, and its session goes on without a
    /// test. So one caller's long token holds up nobody. A module that calls a message bad data
    /// says the same when no message as long was ever signed.
    #[test]
    fn a_message_the_hsm_refuses_for_its_size_holds_up_nobody() {
        for rv in [
            RvError::DataLenRange,
            RvError::DataInvalid,
            RvError::ArgumentsBad,
        ] {
            let mut setup = Setup::new();
            setup.section.max_sessions = 1;
            let signer = setup.connect().unwrap();
            let ask = |len: usize| signer.sign_class(SignatureClass::Token, &vec![0; len], None);
            ask(100).unwrap();
            for _ in 0..3 {
                setup.hsm.state().signs.push_back(Sign::Fails(rv));
                let e = ask(101).unwrap_err();
                assert_eq!(e.kind, SignerErrorKind::MessageTooLarge, "{e}");
                assert!(e.detail.contains("set max_message_bytes"), "{e}");
                ask(100).unwrap();
            }
            assert_eq!(setup.metric("attenuo_signer_fail_fast_total"), "0");
            let counted = "attenuo_signer_requests_total{result=\"message_too_large\"}";
            assert_eq!(setup.metric(counted), "3");
            {
                let state = setup.hsm.state();
                assert_eq!((state.opened, state.tests, state.signed), (1, 0, 7));
            }

            // The same word for a message as long as one that was signed is a failure.
            setup.hsm.state().signs.push_back(Sign::Fails(rv));
            let e = ask(100).unwrap_err();
            let long = rv == RvError::DataLenRange;
            assert_eq!(e.kind == SignerErrorKind::MessageTooLarge, long, "{e}");
            assert_eq!(ask(100).is_ok(), long);
        }
    }

    /// `max_sessions` signatures run at the same time, and no more; of tokens one less, since
    /// one session is kept for the audit log.
    #[test]
    fn signatures_run_side_by_side_up_to_max_sessions() {
        for (class, most) in [(SignatureClass::Audit, 3), (SignatureClass::Token, 2)] {
            let mut setup = Setup::new();
            setup.section.max_sessions = 3;
            setup.section.timeout_ms = 2_000;
            let signer = setup.connect().unwrap();
            setup.hsm.hold(Call::Sign);
            let sign = || signer.sign_class(class, b"message", None);
            std::thread::scope(|threads| {
                let all = [(); 5].map(|()| threads.spawn(sign));
                setup.hsm.until("as many as may run", |s| s.hanging == most);
                std::thread::sleep(Duration::from_millis(100));
                assert_eq!(setup.hsm.state().hanging, most);
                setup.hsm.release(Call::Sign);
                for one in all {
                    let signature = one.join().unwrap().unwrap();
                    assert!(verifies(&setup.hsm, b"message", &signature));
                }
            });
            setup.hsm.until("all are open", |s| s.sessions == 3);
            assert_eq!(setup.logins(), 1);
        }
    }
}
