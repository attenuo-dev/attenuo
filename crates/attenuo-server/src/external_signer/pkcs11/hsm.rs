//! The HSM as a [`Backend`] of the external signer's core.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use attenuo_token::{SignatureClass, SignerError, SignerErrorKind};
use cryptoki::context::Pkcs11;
use cryptoki::error::RvError;

use super::check::{check, Checked};
use super::fault::{clean, error, Fault};
use super::login::{Pin, PinFile};
use super::module::{load_pkcs11, Module, LOAD_LIMIT, MODULE};
use super::token::{KeyName, Session, Token};
use super::workers::{GivenUp, Pool, Refused, Ticket, Work, MAX_LOST, MAX_WAITING};
use super::{key, BACKEND, SECTION};
use crate::config::Pkcs11SignerSection;
use crate::external_signer::core::{Backend, Link, Signer, Words, LOG_TARGET};
use crate::external_signer::limiter::{Limiter, SystemTime};
use crate::external_signer::pins::{kid, pin, KeyVersion, Listing, PinRefusal, Wanted};
use crate::metrics::Metrics;

/// The longest a start or a keys reload waits for the first session, the login and the key. A
/// login to an HSM on the network can take longer than a signature may.
const START_LIMIT: Duration = Duration::from_secs(5);

/// The key in the HSM: what each session needs to find it, and the threads that sign.
pub(super) struct Hsm<T: Token> {
    pool: Pool<Worker<T>>,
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
    /// Counts the times a session failed in a way that may pass. When the HSM was restarted, the
    /// sessions of the other threads are gone too, and a module need not say so in a code that
    /// means it. So each thread opens a new one before its next signature.
    age: AtomicU64,
}

impl<T: Token> Access<T> {
    fn pin(&self) -> Arc<Pin> {
        Arc::clone(&self.pin.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// What one thread works with.
struct Worker<T: Token> {
    access: Arc<Access<T>>,
    open: Option<Open<T::Session>>,
    /// The session that was open before, which signs no more. A token logs the user out when
    /// the process closes its last session, so this one is closed only when the next is open.
    old: Option<T::Session>,
}

/// A session that is logged in.
struct Open<S: Session> {
    session: S,
    /// The key's handle in it.
    key: S::Object,
    /// [`Access::age`] when it was opened.
    age: u64,
    /// It has made a signature.
    signed: bool,
}

impl<T: Token> Worker<T> {
    fn new(access: Arc<Access<T>>) -> Self {
        Self {
            access,
            open: None,
            old: None,
        }
    }

    /// A new session with the token in `slot`, and then the end of the old one. When none can
    /// be opened beside it, the old one goes all the same, since it may be what is in the way:
    /// for an HSM that says it has no session free, the new one is asked for again at once.
    fn renew(&mut self, slot: u64) -> Result<T::Session, Fault> {
        let token = &self.access.module.token;
        let opened = token.open(slot);
        let Some(old) = self.old.take() else {
            return opened;
        };
        drop(old);
        match opened {
            Err(fault) if fault.rv() == Some(RvError::SessionCount) => token.open(slot),
            opened => opened,
        }
    }

    /// A new session with the token, its user logged in and the key found. The public key is
    /// read too, when `first`.
    fn ready(&mut self, by: Instant, first: bool) -> Result<Option<key::Public>, SignerError> {
        let access = Arc::clone(&self.access);
        let age = access.age.load(Ordering::SeqCst);
        let token = &access.module.token;
        let serial = access.slot_serial.as_deref();
        // Found again each time: a token that was taken out may come back in another slot.
        let (slot, facts) = key::find_slot(token, &access.slot_label, serial)?;
        let session = self.renew(slot).map_err(|f| f.signer_error())?;
        // Kept only for the case that the token hides it after the login; what fails here is
        // asked again then.
        let before = if first && !session.logged_in().map_err(|f| f.signer_error())? {
            key::publics(&session, &access.key).unwrap_or_default()
        } else {
            Vec::new()
        };
        let login = access.module.logins.of(&facts);
        login.ensure(&session, &access.pin(), || token.facts(slot), by)?;
        let private = key::find_private(&session, &access.key)?;
        let mut public = None;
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
            public = Some(key::public_key(&session, private, &before)?);
        }
        self.open = Some(Open {
            session,
            key: private,
            age,
            signed: false,
        });
        Ok(public)
    }

    /// One signature, asked for once. When it fails, that is for the core, which may ask again,
    /// with a slot of the rate limit: that attempt has a new session, on whichever thread it
    /// runs.
    fn sign(&mut self, message: &[u8], by: Instant) -> Result<Vec<u8>, SignerError> {
        let age = self.access.age.load(Ordering::SeqCst);
        if self.open.as_ref().is_some_and(|open| open.age != age) {
            self.old = self.open.take().map(|open| open.session);
        }
        if self.open.is_none() {
            self.ready(by, false)?;
            if Instant::now() >= by {
                return Err(error(
                    SignerErrorKind::Timeout,
                    "opening a session and logging in took the time this signature had; it was \
                     not asked for. The session is open for the next one",
                ));
            }
        }
        let Some(mut open) = self.open.take() else {
            return Err(error(SignerErrorKind::Unavailable, "no session"));
        };
        let failed = match open.session.sign(open.key, message) {
            Ok(signature) => {
                open.signed = true;
                self.open = Some(open);
                return Ok(signature);
            }
            Err(fault) => fault.signer_error(),
        };
        // Whatever failed, the session may be in the middle of an operation: the next signature
        // gets a new one.
        let may_pass = failed.kind == SignerErrorKind::Unavailable;
        if may_pass {
            // Once for all the threads that lose theirs together: a session that was opened
            // since then is good.
            let (ages, age) = (&self.access.age, open.age);
            let _ = ages.compare_exchange(age, age + 1, Ordering::SeqCst, Ordering::SeqCst);
        }
        if open.signed || !may_pass {
            self.old = Some(open.session);
        }
        // One that never signed is closed now. The module may take the user for logged in when
        // the HSM does not, for as long as the process has a session: then only a new login
        // helps, and there is none before the last session is closed.
        Err(failed)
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
    /// Have `call` run on one of the threads for somebody who waits until `by`, its answer sent
    /// by `send`, or why the call is not made.
    fn submit<R: Send + 'static>(
        &self,
        work: Work,
        by: Instant,
        call: impl FnOnce(&mut Worker<T>) -> Result<R, SignerError> + Send + 'static,
        send: impl FnOnce(Result<R, SignerError>) + Send + 'static,
    ) -> Result<Ticket<Worker<T>>, SignerError> {
        let job = move |worker: Result<&mut Worker<T>, Refused>| -> Box<dyn FnOnce()> {
            let answer = worker.map_err(|why| not_made(&why)).and_then(call);
            Box::new(move || send(answer))
        };
        self.pool
            .submit(work, by, Box::new(job))
            .map_err(|why| not_made(&why))
    }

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
    fn find_key(&self, limit: Duration) -> Result<key::Public, SignerError> {
        // A wait of the call itself (for another login) ends a little sooner, so that its own
        // words are the answer.
        let now = Instant::now();
        let by = now + limit * 9 / 10;
        let (send, answer) = sync_channel(1);
        let _ticket = self.submit(
            Work::Start,
            now + limit,
            move |worker| worker.ready(by, true),
            move |found| drop(send.send(found)),
        )?;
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
                *pin = Arc::new(new);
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
    /// ([`START_LIMIT`]). There is no latest version.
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
        // The call's own waits end sooner still, as in `find_key`.
        let ends = started + time * 9 / 10;
        let pin = self.access.pin();
        let message = message.to_vec();
        let (send, mut answer) = tokio::sync::oneshot::channel();
        // Dropped at the end, also when the core stops waiting for this: that gives the call up.
        let ticket = self.submit(
            Work::Sign(class),
            deadline,
            move |worker| worker.sign(&message, ends),
            move |signature| drop(send.send(signature)),
        )?;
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
/// [`attenuo_token::Issuer::self_test`] does that.
///
/// # Errors
///
/// As [`check`]; a PIN file that cannot be read or is open to others; a module that is refused
/// or does not load ([`super::module::Registry::get`]); every failure of the login and of
/// finding the key; and a key whose `kid` is not in `expected_kids`.
pub(super) fn connect(
    c: &Pkcs11SignerSection,
    metrics: Option<Arc<Metrics>>,
) -> anyhow::Result<Signer<Hsm<Pkcs11>>> {
    let checked = check(c)?;
    let pin = Pin::read(&c.pin_path)?;
    let module = MODULE.get(
        &c.module_path,
        checked.module_sha256,
        LOAD_LIMIT,
        load_pkcs11,
    )?;
    connect_to(module, c, checked, pin, metrics)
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
        age: AtomicU64::new(0),
    });
    let of_worker = Arc::clone(&access);
    let most = usize::try_from(c.max_sessions).unwrap_or(1);
    let timeout = Duration::from_millis(c.timeout_ms);
    let mut hsm = Hsm {
        pool: Pool::new(most, timeout, lost, move || {
            Worker::new(Arc::clone(&of_worker))
        }),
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
    let (id, public_key) = hsm
        .find_key(START_LIMIT)
        .map_err(|e| anyhow::anyhow!("{SECTION}: {e}"))?;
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

/// [`connect`], once the module is there.
fn connect_to<T: Token>(
    module: Arc<Module<T>>,
    c: &Pkcs11SignerSection,
    checked: Checked,
    pin: Pin,
    metrics: Option<Arc<Metrics>>,
) -> anyhow::Result<Signer<Hsm<T>>> {
    let hsm = open(module, c, checked, pin)?;
    let id = hsm.key.version.clone();
    let link = Link::start(hsm, c.timeout_ms, c.max_attempts, metrics)?;
    let label = match &c.key_label {
        Some(key) => format!("{}/{key}", c.slot_label),
        None => format!("{}/{id}", c.slot_label),
    };
    let wanted = || Wanted::Named(vec![id.clone()]);
    let listing = link
        .read_listing(wanted())
        .map_err(|e| anyhow::anyhow!("{SECTION}: {e}"))?;
    let keys = pin_key(c, &label, &wanted(), &listing)?;
    let share = c
        .max_signatures_per_second
        .map(|rate| Limiter::new(rate, Arc::new(SystemTime)).share(&label));
    Ok(Signer::new(link, keys, label, share))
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
             public file"
        );
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::super::fake::{Call, FakeHsm, Sign};
    use super::super::fault::tests::PASSING;
    use super::super::login::UNCLEAR_PAUSE;
    use super::*;
    use crate::config::Config;
    use crate::external_signer::limiter::ManualTime;
    use attenuo_token::{ExternalSigner as _, Issuer};
    use ring::signature::{UnparsedPublicKey, ED25519};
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

        /// As a start or a keys reload does, with the module loaded.
        fn connect(&self) -> anyhow::Result<Signs> {
            let checked = check(&self.section)?;
            let pin = Pin::read(&self.section.pin_path)?;
            let (module, metrics) = (Arc::clone(&self.module), Arc::clone(&self.metrics));
            connect_to(module, &self.section, checked, pin, Some(metrics))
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
    /// one after the other, and the session closed when the signer goes.
    #[test]
    fn the_hsm_signs_for_the_issuer() {
        let setup = Setup::new();
        let signer = setup.connect().unwrap();
        assert_eq!(signer.public_key(), setup.hsm.public());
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
        assert_eq!(setup.logins(), 1);
        assert_eq!(setup.hsm.state().opened, 1);
        drop(signer);
        setup
            .hsm
            .until("the session is closed", |s| s.sessions == 0);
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
        assert_eq!(setup.logins(), 5, "one more login and no loop");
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

    /// The sessions of all threads are lost together, and each thread finds out from the first
    /// one: none asks for a signature in a session that is gone.
    #[test]
    fn one_lost_session_renews_the_others() {
        let mut setup = Setup::new();
        setup.section.max_sessions = 4;
        let hsm = setup.open();
        let mut workers = [(); 4].map(|()| Worker::new(Arc::clone(&hsm.access)));
        let far = Instant::now() + Duration::from_secs(60);
        for worker in &mut workers {
            worker.sign(b"m", far).unwrap();
        }
        assert_eq!((setup.logins(), setup.hsm.state().signed), (1, 4));
        setup.hsm.lose_sessions();
        let e = workers[0].sign(b"m", far).unwrap_err();
        assert_eq!(e.kind, SignerErrorKind::Unavailable);
        for worker in &mut workers {
            worker.sign(b"m", far).unwrap();
        }
        assert_eq!((setup.logins(), setup.hsm.state().signed), (2, 9));
        // Two threads that lose their sessions at once count as one loss.
        let sessions = setup.hsm.state().opened;
        setup.hsm.state().signs.push_back(Sign::LosesAll);
        workers[1].sign(b"m", far).unwrap_err();
        for worker in &mut workers {
            worker.sign(b"m", far).unwrap();
            worker.sign(b"m", far).unwrap();
        }
        assert_eq!(setup.hsm.state().opened, sessions + 4);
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
    }

    /// The HSM is started again, and the module answers for the old sessions with any code that
    /// may pass. A signature that was under way fails once, one that comes later fails only when
    /// it is the first to find out, each is made in its second attempt, and there is one login.
    /// A single such answer of an HSM that is well costs no login at all.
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
                        assert_eq!(now.1, logins, "{rv:?} {sessions}");
                        assert!(now.2 <= opened + sessions, "{rv:?} {sessions}");
                    }
                    assert_eq!(setup.metric("attenuo_signer_fail_fast_total"), "0");
                    // Old sessions were closed as new ones came.
                    assert!(setup.hsm.state().sessions <= sessions);
                });
            }
        });
    }

    /// A signature that fails for good does not log the user out either, also one session at a
    /// time: the next session is opened before the last one is closed.
    #[test]
    fn a_failed_signature_costs_no_login() {
        let mut setup = Setup::new();
        setup.section.max_sessions = 1;
        let hsm = setup.open();
        let mut worker = Worker::new(Arc::clone(&hsm.access));
        drop(hsm);
        let far = Instant::now() + Duration::from_secs(60);
        worker.sign(b"m", far).unwrap();
        setup.hsm.until("it is the only one", |s| s.sessions == 1);
        let logins = setup.logins();
        // Twice in a row for the message; the device answers well in between.
        for rv in [
            RvError::DataLenRange,
            RvError::DataLenRange,
            RvError::DeviceError,
        ] {
            setup.hsm.state().signs.push_back(Sign::Fails(rv));
            worker.sign(b"m", far).unwrap_err();
        }
        assert_eq!((setup.logins(), setup.hsm.state().sessions), (logins, 0));
        // Two device errors in a row are one too many: that session never signed.
        worker.sign(b"m", far).unwrap();
        assert_eq!(setup.logins(), logins + 1);
        setup
            .hsm
            .state()
            .signs
            .push_back(Sign::Fails(RvError::DeviceError));
        worker.sign(b"m", far).unwrap_err();
        assert_eq!(
            setup.hsm.state().sessions,
            1,
            "it is kept until the next is open"
        );
        worker.sign(b"m", far).unwrap();
        assert_eq!(
            (setup.logins(), setup.hsm.state().sessions),
            (logins + 1, 1)
        );
        // Another thread's first signature fails, which ends its session and renews this one.
        let mut other = Worker::new(Arc::clone(&worker.access));
        let fails = Sign::Fails(RvError::DeviceError);
        setup.hsm.state().signs.push_back(fails);
        other.sign(b"m", far).unwrap_err();
        assert_eq!(setup.hsm.state().sessions, 1);
        let opened = setup.hsm.state().opened;
        worker.sign(b"m", far).unwrap();
        assert_eq!(setup.hsm.state().opened, opened + 1);
        assert_eq!(setup.hsm.state().sessions, 1);
        assert_eq!(setup.logins(), logins + 1);
    }

    /// An HSM that gives no more sessions than there are has no room for a new one beside the
    /// old: that one is closed first, within the same attempt. It costs the login.
    #[test]
    fn a_new_session_takes_the_place_of_the_old_one() {
        let mut setup = Setup::new();
        setup.section.max_sessions = 1;
        setup.section.max_attempts = 2;
        setup.hsm.state().most_sessions = Some(1);
        let signer = setup.connect().unwrap();
        sign(&signer).unwrap();
        let fails = Sign::Fails(RvError::DeviceError);
        setup.hsm.state().signs.push_back(fails);
        sign(&signer).unwrap();
        assert_eq!((setup.logins(), setup.hsm.state().sessions), (2, 1));
        // Any other failure to open one takes the old one too, and is an answer.
        setup.hsm.state().signs.push_back(fails);
        setup.hsm.state().open_fails = Some(RvError::DeviceError);
        sign(&signer).unwrap_err();
        assert_eq!(setup.hsm.state().sessions, 0);
    }

    /// The HSM lost the login, and the module says that the user is logged in for as long as it
    /// has a session. A session that never signed is closed before the next is opened, so that
    /// there comes a time without one, and then a login.
    #[test]
    fn a_login_the_module_only_believes_in_ends() {
        let mut setup = Setup::new();
        setup.section.max_sessions = 1;
        let hsm = setup.open();
        ask(&hsm, SignatureClass::Token).unwrap();
        {
            let mut state = setup.hsm.state();
            state.logged_in = false;
            state.believes_login = true;
        }
        let answers = [(); 3].map(|()| ask(&hsm, SignatureClass::Token).is_ok());
        assert_eq!(answers, [false, false, true]);
        assert_eq!(setup.logins(), 2);
    }

    /// Two threads lose their sessions together, and one of them hears of it late: a session
    /// that was opened meanwhile is good and stays.
    #[test]
    fn a_loss_that_is_heard_of_twice_is_one() {
        let setup = Setup::new();
        let hsm = setup.open();
        let mut workers = [(); 2].map(|()| Worker::new(Arc::clone(&hsm.access)));
        let far = Instant::now() + Duration::from_secs(60);
        for worker in &mut workers {
            worker.sign(b"m", far).unwrap();
        }
        let [first, late] = &mut workers;
        std::thread::scope(|threads| {
            setup.hsm.hold(Call::SignToken);
            let late = threads.spawn(|| late.sign(FakeHsm::TOKEN, far).map(drop));
            setup.hsm.until("a signature waits", |s| s.hanging == 1);
            setup.hsm.lose_sessions();
            let answers = [(); 2].map(|()| first.sign(b"m", far).is_ok());
            setup.hsm.release(Call::SignToken);
            assert_eq!(answers, [false, true]);
            assert!(late.join().unwrap().is_err());
        });
        let sessions = setup.hsm.state().opened;
        first.sign(b"m", far).unwrap();
        let now = setup.hsm.state().opened;
        assert_eq!(now, sessions);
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

    /// A login that used up the signature's time leaves none to sign in: the signature is not
    /// asked for, and the next one finds the session.
    #[test]
    fn a_signature_without_time_is_not_asked_for() {
        let setup = Setup::new();
        let hsm = setup.open();
        setup.hsm.lose_sessions();
        let mut worker = Worker::new(Arc::clone(&hsm.access));
        let e = worker.sign(b"m", Instant::now()).unwrap_err();
        assert_eq!(e.kind, SignerErrorKind::Timeout);
        assert!(e.detail.contains("logging in took the time"), "{e}");
        assert_eq!((setup.logins(), setup.hsm.state().signed), (2, 0));
        let far = Instant::now() + Duration::from_secs(60);
        worker.sign(b"m", far).unwrap();
        assert_eq!((setup.logins(), setup.hsm.state().signed), (2, 1));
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
    /// opens no fail-fast window, also when its caller gives it up while it waits. When the HSM
    /// had failed the attempt before, that is the answer, and the window opens.
    #[test]
    fn a_signature_that_came_too_late_opens_no_window() {
        let mut setup = Setup::new();
        setup.section.timeout_ms = 1_200;
        setup.section.max_attempts = 2;
        setup.section.max_sessions = 1;
        let signer = &setup.connect().unwrap();
        let soon = |ms| Some(Instant::now() + Duration::from_millis(ms));
        setup.hsm.hold(Call::Sign);
        std::thread::scope(|all| {
            let one = all.spawn(|| signer.sign_class(SignatureClass::Audit, b"m", None));
            setup.hsm.until("the session is taken", |s| s.hanging == 1);
            for class in SignatureClass::ALL {
                let e = signer.sign_class(class, b"m", soon(100)).unwrap_err();
                assert_eq!(e.kind, SignerErrorKind::Throttled, "{e}");
                assert!(e.detail.contains("the HSM is behind"), "{e}");
                let held = format!(
                    "attenuo_signer_rate_limited_total{{class=\"{}\"}}",
                    class.label()
                );
                assert_eq!(setup.metric(&held), "1");
            }
            assert_eq!(setup.hsm.state().signed, 1);
            setup.hsm.release(Call::Sign);
            one.join().unwrap().unwrap();
        });
        // One that did not wait is made, however little time its caller has.
        for class in SignatureClass::ALL {
            signer.sign_class(class, b"m", soon(100)).unwrap();
            signer.sign_class(class, b"m", None).unwrap();
        }
        assert_eq!(setup.metric("attenuo_signer_fail_fast_total"), "0");
        assert_eq!(setup.module.lost.count(), 0);
        // The token's first attempt fails, and the audit log's signature holds up the second.
        let fails = Sign::Fails(RvError::DeviceError);
        setup.hsm.state().signs.push_back(fails);
        setup.hsm.hold(Call::SignToken);
        setup.hsm.hold(Call::Sign);
        std::thread::scope(|all| {
            let class = SignatureClass::Token;
            let token = all.spawn(move || signer.sign_class(class, FakeHsm::TOKEN, soon(600)));
            setup.hsm.until("the token's is made", |s| s.hanging == 1);
            let audit = all.spawn(|| signer.sign_class(SignatureClass::Audit, b"m", None));
            let waits = || signer.backend_for_tests().pool.waiting() == 1;
            setup.hsm.until("the audit log's waits", |_| waits());
            setup.hsm.release(Call::SignToken);
            let e = token.join().unwrap().unwrap_err();
            assert_eq!(e.kind, SignerErrorKind::Unavailable, "{e}");
            assert!(e.detail.contains("CKR_DEVICE_ERROR"), "{e}");
            setup.hsm.release(Call::Sign);
            audit.join().unwrap().unwrap();
        });
        sign(signer).unwrap_err();
        assert_eq!(setup.metric("attenuo_signer_fail_fast_total"), "1");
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
            assert!(lost <= MAX_LOST, "more threads than there may be");
        };
        assert!(
            e.detail.contains("the PKCS#11 module hangs"),
            "{}",
            e.detail
        );
        assert_eq!(setup.module.lost.count(), MAX_LOST);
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
        assert!(started.elapsed() < START_LIMIT * 2);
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
            assert_eq!(setup.hsm.state().sessions, most);
            assert_eq!(setup.logins(), 1);
        }
    }
}
