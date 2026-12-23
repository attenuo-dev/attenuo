//! The HSM as a [`Backend`] of the external signer's core.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use attenuo_token::{SignerError, SignerErrorKind};
use cryptoki::context::Pkcs11;

use super::check::{check, Checked};
use super::fault::{clean, error};
use super::login::Pin;
use super::module::{load_pkcs11, Module, LOAD_LIMIT, MODULE};
use super::token::{KeyName, Session, Token};
use super::workers::{Pool, Refused, Ticket, MAX_LOST};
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
    /// The PIN's file is being read again. It stays so when the read never ends, so that there
    /// is one such thread at most.
    reading: Arc<AtomicBool>,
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
    pin_path: PathBuf,
    pin: Mutex<Arc<Pin>>,
}

impl<T: Token> Access<T> {
    fn pin(&self) -> Arc<Pin> {
        Arc::clone(&self.pin.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// What one thread works with.
struct Worker<T: Token> {
    access: Arc<Access<T>>,
    /// The session, and the key's handle in it.
    open: Option<(T::Session, <T::Session as Session>::Object)>,
}

/// A public key and its `CKA_ID`.
type Public = (Vec<u8>, [u8; 32]);

impl<T: Token> Worker<T> {
    /// A new session with the token, its user logged in and the key found. The public key is
    /// read too, when `first`.
    fn ready(&mut self, by: Instant, first: bool) -> Result<Option<Public>, SignerError> {
        let access = Arc::clone(&self.access);
        let token = &access.module.token;
        let serial = access.slot_serial.as_deref();
        // Found again each time: a token that was taken out may come back in another slot.
        let (slot, facts) = key::find_slot(token, &access.slot_label, serial)?;
        let session = token.open(slot).map_err(|f| f.signer_error())?;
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
        self.open = Some((session, private));
        Ok(public)
    }

    /// One signature. When the session, the login or the key's handle was lost, a new session
    /// is opened and the signature asked for once more, if there is time.
    fn sign(&mut self, message: &[u8], by: Instant) -> Result<Vec<u8>, SignerError> {
        let mut again = true;
        loop {
            if self.open.is_none() {
                self.ready(by, false)?;
            }
            let Some((session, key)) = &self.open else {
                return Err(error(SignerErrorKind::Unavailable, "no session"));
            };
            let fault = match session.sign(*key, message) {
                Ok(signature) => return Ok(signature),
                Err(fault) => fault,
            };
            // Whatever failed, the session may be in the middle of an operation: the next
            // signature gets a new one.
            self.open = None;
            if !(fault.lost_session() && again && Instant::now() < by) {
                return Err(fault.signer_error());
            }
            again = false;
        }
    }
}

impl<T: Token> Hsm<T> {
    /// Have `call` run on one of the threads, its answer sent by `send`.
    fn submit<R: Send + 'static>(
        &self,
        call: impl FnOnce(&mut Worker<T>) -> R + Send + 'static,
        send: impl FnOnce(R) + Send + 'static,
    ) -> Result<Ticket<Worker<T>>, SignerError> {
        self.pool
            .submit(Box::new(move |worker| {
                let answer = call(worker);
                Box::new(move || send(answer))
            }))
            .map_err(|refused| match refused {
                Refused::AllLost => self.no_answer(),
                Refused::Full => error(
                    SignerErrorKind::Unavailable,
                    "too many signatures wait for the HSM already; this one was not asked for",
                ),
                Refused::NoThread(e) => error(
                    SignerErrorKind::Unavailable,
                    format!("no thread could be started to ask the HSM: {e}"),
                ),
            })
    }

    /// The error of a call whose answer never came although its time is not up.
    fn no_answer(&self) -> SignerError {
        if self.pool.all_lost() {
            return error(
                SignerErrorKind::Unavailable,
                format!(
                    "the PKCS#11 module hangs: {MAX_LOST} or more calls have not come back and no \
                     more are made until one does. If none does, the server must be started \
                     again"
                ),
            );
        }
        error(
            SignerErrorKind::BadResponse,
            "the module's answer made no sense, and the call was given up",
        )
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
    fn find_key(&self, limit: Duration) -> Result<Public, SignerError> {
        // A wait of the call itself (for another login) ends a little sooner, so that its own
        // words are the answer.
        let by = Instant::now() + limit * 9 / 10;
        let (send, answer) = sync_channel(1);
        let _ticket = self.submit(
            move |worker| worker.ready(by, true),
            move |found| drop(send.send(found)),
        )?;
        match answer.recv_timeout(limit) {
            Ok(found) => found?.ok_or_else(|| self.no_answer()),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(Self::timed_out(limit)),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(self.no_answer()),
        }
    }

    /// Read the PIN's file again after `refused` was refused; `true` when it holds another PIN,
    /// or one was read meanwhile. A file that cannot be read to its end does not hold the
    /// signature past `by`.
    fn read_pin_again(&self, refused: &Refusal) -> bool {
        if !self.access.pin().is(&refused.pin) {
            return true;
        }
        if self.reading.swap(true, Ordering::SeqCst) {
            return false;
        }
        let (send, read) = sync_channel(1);
        let (path, reading) = (self.access.pin_path.clone(), Arc::clone(&self.reading));
        let started = std::thread::Builder::new()
            .name("attenuo-pkcs11-pin".into())
            .spawn(move || {
                let pin = Pin::read(&path);
                reading.store(false, Ordering::SeqCst);
                let _ = send.send(pin);
            });
        if let Err(e) = started {
            self.reading.store(false, Ordering::SeqCst);
            tracing::warn!(target: LOG_TARGET, error = %e, "{SECTION}: reading the PIN again");
            return false;
        }
        let left = refused.by.saturating_duration_since(Instant::now());
        match read.recv_timeout(left) {
            Ok(Ok(new)) if new.is(&refused.pin) => false,
            Ok(Ok(new)) => {
                let mut pin = self
                    .access
                    .pin
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                *pin = Arc::new(new);
                tracing::info!(target: LOG_TARGET, "{SECTION}: read a new PIN from pin_path");
                true
            }
            Ok(Err(e)) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    error = %format!("{e:#}"),
                    "{SECTION}: reading the PIN again"
                );
                false
            }
            Err(_) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    error = "pin_path has not been read within the signature's time",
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
        _version: &String,
        message: &[u8],
        by: Instant,
    ) -> Result<Vec<u8>, SignerError> {
        let started = Instant::now();
        // A little sooner than the core stops waiting, so that this message is the one given.
        let deadline = by.min(started + self.timeout);
        let pin = self.access.pin();
        let message = message.to_vec();
        let (send, answer) = tokio::sync::oneshot::channel();
        // Dropped at the end, also when the core stops waiting for this: that gives the call up.
        let _ticket = self.submit(
            move |worker| worker.sign(&message, deadline),
            move |signature| drop(send.send(signature)),
        )?;
        let result = match tokio::time::timeout_at(deadline.into(), answer).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(self.no_answer()),
            Err(_) => Err(Self::timed_out(deadline.duration_since(started))),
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
        pin_path: c.pin_path.clone(),
        pin: Mutex::new(Arc::new(pin)),
    });
    let of_worker = Arc::clone(&access);
    let most = usize::try_from(c.max_sessions).unwrap_or(1);
    let mut hsm = Hsm {
        pool: Pool::new(most, lost, move || Worker {
            access: Arc::clone(&of_worker),
            open: None,
        }),
        access,
        timeout: Duration::from_millis(c.timeout_ms),
        max_message: checked.max_message,
        key: KeyVersion {
            version: String::new(),
            public_key: [0; 32],
        },
        refused: Mutex::new(None),
        reading: Arc::default(),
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
    use super::*;
    use crate::config::Config;
    use attenuo_token::{ExternalSigner as _, Issuer, SignatureClass};
    use cryptoki::error::RvError;
    use ring::signature::{UnparsedPublicKey, ED25519};
    use std::os::unix::fs::PermissionsExt as _;

    type Signs = Signer<Hsm<FakeHsm>>;

    /// A module with one token, and a PIN file with its PIN.
    struct Setup {
        hsm: FakeHsm,
        module: Arc<Module<FakeHsm>>,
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
            let setup = Self {
                module: Arc::new(Module::new(hsm.clone())),
                hsm,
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
            let pin = Pin::read(&self.section.pin_path).unwrap();
            let checked = check(&self.section).unwrap();
            open(Arc::clone(&self.module), &self.section, checked, pin).unwrap()
        }

        /// As a start or a keys reload does, with the module loaded.
        fn connect(&self) -> anyhow::Result<Signs> {
            let checked = check(&self.section)?;
            let pin = Pin::read(&self.section.pin_path)?;
            connect_to(Arc::clone(&self.module), &self.section, checked, pin, None)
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
        let setup = Setup::new();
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

    /// A device that fails is asked again by the core, up to max_attempts, in a new session and
    /// with no new login; what cannot be mended is asked once.
    #[test]
    fn a_failing_device_is_asked_again_and_a_wrong_mechanism_is_not() {
        let mut setup = Setup::new();
        setup.section.max_attempts = 2;
        let signer = setup.connect().unwrap();
        let fails = |rv| setup.hsm.state().signs.push_back(Sign::Fails(rv));
        fails(RvError::DeviceError);
        sign(&signer).unwrap();
        assert_eq!(setup.hsm.state().signed, 2);
        assert_eq!((setup.logins(), setup.hsm.state().opened), (1, 2));
        fails(RvError::MechanismInvalid);
        let e = sign(&signer).unwrap_err();
        assert_eq!(e.kind, SignerErrorKind::BadResponse);
        assert!(e.detail.contains("CKM_EDDSA"), "{}", e.detail);
        assert_eq!(setup.hsm.state().signed, 3);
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
        let setup = Setup::new();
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
        setup.section.timeout_ms = 100;
        let signer = setup.connect().unwrap();
        let hsm = setup.open();
        setup.hsm.hold(Call::Sign);
        let started = Instant::now();
        let e = sign(&signer).unwrap_err();
        assert_eq!(e.kind, SignerErrorKind::Timeout);
        assert!(started.elapsed() < Duration::from_secs(2));
        // Another signer, as a keys reload makes one, has the same bound. It is asked without
        // the core, whose fail-fast window would let one signature through every two seconds.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ask = || {
            let by = Instant::now() + Duration::from_secs(5);
            runtime.block_on(hsm.sign_once(&String::new(), b"m", by))
        };
        let mut lost = 1;
        let e = loop {
            let asked = Instant::now();
            let e = ask().unwrap_err();
            assert!(asked.elapsed() < Duration::from_secs(1), "given up in time");
            if e.kind != SignerErrorKind::Timeout {
                break e;
            }
            assert!(e.detail.contains("not answer within 100 ms"), "{e}");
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
        sign(&setup.connect().unwrap()).unwrap();
        assert_eq!(setup.logins(), 1);
    }

    /// A signer that is replaced by a reload closes its sessions on its own threads: one that
    /// hangs there holds nobody, and counts as lost.
    #[test]
    fn closing_a_session_holds_nobody() {
        let setup = Setup::new();
        let signer = setup.connect().unwrap();
        setup.hsm.hold(Call::Close);
        let started = Instant::now();
        drop(signer);
        assert!(started.elapsed() < Duration::from_secs(1));
        setup.hsm.until("it hangs", |s| s.hanging == 1);
        assert_eq!(setup.module.lost.count(), 1);
        setup.hsm.release(Call::Close);
        setup.settled();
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

    /// `max_sessions` signatures run at the same time, and no more.
    #[test]
    fn signatures_run_side_by_side_up_to_max_sessions() {
        let mut setup = Setup::new();
        setup.section.max_sessions = 3;
        setup.section.timeout_ms = 2_000;
        let signer = Arc::new(setup.connect().unwrap());
        setup.hsm.hold(Call::Sign);
        let all: Vec<_> = (0..5)
            .map(|_| {
                let signer = Arc::clone(&signer);
                std::thread::spawn(move || sign(&signer))
            })
            .collect();
        setup.hsm.until("three run", |s| s.hanging == 3);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(setup.hsm.state().hanging, 3);
        setup.hsm.release(Call::Sign);
        for one in all {
            assert!(verifies(
                &setup.hsm,
                b"message",
                &one.join().unwrap().unwrap()
            ));
        }
        assert_eq!(setup.hsm.state().sessions, 3);
        assert_eq!(setup.logins(), 1);
    }
}
