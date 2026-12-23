//! Logging in to a token without ever locking it.
//!
//! The login belongs to the token, for every session of this process, and not to a session. A
//! token counts wrong PINs and locks after a few, which only its security officer can undo. So,
//! for the whole process and across keys reloads, a token has one [`TokenLogin`] that
//!
//! - lets one login run at a time: the sessions that need one meanwhile wait for its end, and
//!   a login that never comes back is never followed by another;
//! - remembers, by a keyed digest and never as text, each PIN the token refused, and does not
//!   try it again: only another PIN in the file is;
//! - treats an answer that does not say whether the PIN was looked at as a refusal, unless the
//!   token took this PIN before;
//! - stops for good when the token says that its PIN is locked, and does not make the last try
//!   that the token has left.
//!
//! A new process knows none of this. A server that is started again and again with a wrong PIN
//! tries it once each time, until the token says that one try is left.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use attenuo_token::{SignerError, SignerErrorKind};
use cryptoki::error::RvError;
use ring::hmac;
use zeroize::Zeroizing;

use super::fault::{clean, error, Fault};
use super::token::{Facts, Session};
use super::SECTION;
use crate::external_signer::core::LOG_TARGET;

/// The longest PIN, in bytes. PKCS#11 sets no limit; AWS CloudHSM's holds a user name too.
const MAX_PIN_BYTES: usize = 256;

/// The PIN of a token's user. It is zeroed when dropped, and `Debug` does not show it.
pub(super) struct Pin(Zeroizing<String>);

impl std::fmt::Debug for Pin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pin([redacted])")
    }
}

impl Pin {
    /// The PIN in the file `path`: a regular file of the server's user or of root that is not
    /// open to others, as a private key file. A newline at its end is not part of the PIN.
    ///
    /// # Errors
    ///
    /// When the file cannot be read by these rules, or holds no PIN. No message shows what it
    /// holds.
    pub(super) fn read(path: &Path) -> anyhow::Result<Self> {
        let at = || format!("{SECTION} pin_path {}", path.display());
        let most = u64::try_from(MAX_PIN_BYTES + 2).unwrap_or(u64::MAX);
        let bytes = crate::tls::read_file(path, most, true)
            .map(Zeroizing::new)
            .map_err(|why| anyhow::anyhow!("{}: {why}", at()))?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| anyhow::anyhow!("{}: the file is not UTF-8 text", at()))?;
        let pin = text.strip_suffix('\n').unwrap_or(text);
        let pin = pin.strip_suffix('\r').unwrap_or(pin);
        if pin.is_empty() || pin.len() > MAX_PIN_BYTES || pin.chars().any(char::is_control) {
            anyhow::bail!(
                "{}: the file must hold the PIN alone, on one line, of 1 to {MAX_PIN_BYTES} bytes",
                at()
            );
        }
        Ok(Self(Zeroizing::new(pin.to_owned())))
    }

    /// Whether both are the same PIN.
    pub(super) fn is(&self, other: &Self) -> bool {
        *self.0 == *other.0
    }

    #[cfg(test)]
    pub(super) fn new(text: &str) -> Self {
        Self(Zeroizing::new(text.to_owned()))
    }

    #[cfg(test)]
    pub(super) fn text(&self) -> &str {
        &self.0
    }
}

/// The logins of one module's tokens.
#[derive(Default)]
pub(super) struct Logins(Mutex<HashMap<(String, String), Arc<TokenLogin>>>);

impl Logins {
    /// The login of the token that says `facts` of itself, the same one each time.
    pub(super) fn of(&self, facts: &Facts) -> Arc<TokenLogin> {
        let mut tokens = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let name = (facts.serial.clone(), facts.label.clone());
        Arc::clone(tokens.entry(name).or_default())
    }
}

/// What is known of the logins of one token.
pub(super) struct TokenLogin {
    /// Keys the digests of PINs, with a key of this process alone: a PIN is short, and a plain
    /// digest of it could be tried out.
    key: hmac::Key,
    state: Mutex<State>,
    /// A login ended.
    ended: Condvar,
}

type PinDigest = [u8; 32];

#[derive(Default)]
struct State {
    /// A login is under way. It stays so when the module never answers.
    trying: bool,
    /// The PINs not to try again.
    refused: Vec<PinDigest>,
    /// The PIN the token took last.
    taken: Option<PinDigest>,
    /// The token said that its PIN is locked.
    locked: bool,
}

impl Default for TokenLogin {
    fn default() -> Self {
        let rng = ring::rand::SystemRandom::new();
        // Only when the system has no randomness. A key of zeroes still keeps the rules, and
        // the digests never leave the process.
        let key = hmac::Key::generate(hmac::HMAC_SHA256, &rng)
            .unwrap_or_else(|_| hmac::Key::new(hmac::HMAC_SHA256, &[0; 32]));
        Self {
            key,
            state: Mutex::default(),
            ended: Condvar::new(),
        }
    }
}

/// Ends a login that began, when it is dropped: also when the call panics, and then its
/// outcome is not known.
struct Trying<'a> {
    login: &'a TokenLogin,
    digest: PinDigest,
    outcome: Outcome,
}

/// How a login ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// The token took the PIN.
    LoggedIn,
    /// The user was logged in already, which says nothing of the PIN.
    Already,
    /// The token refused the PIN.
    Refused,
    /// The token's PIN is locked.
    Locked,
    /// The call failed before the token looked at the PIN.
    NotLookedAt,
    /// The answer does not say whether the token looked at the PIN.
    Unknown,
}

impl Outcome {
    /// What the answer of `C_Login` says of the PIN.
    fn of(answer: &Result<(), Fault>) -> Self {
        let fault = match answer {
            Ok(()) => return Self::LoggedIn,
            Err(fault) => fault,
        };
        match fault.rv() {
            Some(RvError::UserAlreadyLoggedIn) => Self::Already,
            Some(RvError::PinLocked) => Self::Locked,
            Some(
                RvError::PinIncorrect
                | RvError::PinInvalid
                | RvError::PinLenRange
                | RvError::PinExpired
                | RvError::PinTooWeak,
            ) => Self::Refused,
            // There was no session to log in with, no user to log in, or somebody else is.
            Some(
                RvError::SessionHandleInvalid
                | RvError::SessionClosed
                | RvError::CryptokiNotInitialized
                | RvError::UserPinNotInitialized
                | RvError::UserAnotherAlreadyLoggedIn
                | RvError::SessionReadWriteSoExists,
            ) => Self::NotLookedAt,
            _ => Self::Unknown,
        }
    }
}

impl Drop for Trying<'_> {
    fn drop(&mut self) {
        let mut state = self.login.state();
        state.trying = false;
        match self.outcome {
            Outcome::LoggedIn => state.taken = Some(self.digest),
            Outcome::Already | Outcome::NotLookedAt => {}
            Outcome::Unknown if state.taken == Some(self.digest) => {}
            Outcome::Refused | Outcome::Unknown => {
                state.taken = None;
                state.refused.push(self.digest);
            }
            Outcome::Locked => {
                state.taken = None;
                state.locked = true;
            }
        }
        drop(state);
        self.login.ended.notify_all();
    }
}

impl TokenLogin {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Have the token's user logged in, with `pin` when they are not. `facts` asks the token
    /// what it says of itself now. It waits for another login until `by`.
    ///
    /// # Errors
    ///
    /// [`SignerErrorKind::Denied`] when the PIN is not tried or is refused, and the kind of the
    /// failure when the login fails in another way.
    pub(super) fn ensure<S: Session>(
        &self,
        session: &S,
        pin: &Pin,
        facts: impl Fn() -> Result<Facts, Fault>,
        by: Instant,
    ) -> Result<(), SignerError> {
        let denied = |detail: String| error(SignerErrorKind::Denied, detail);
        let digest: PinDigest = {
            let tag = hmac::sign(&self.key, pin.0.as_bytes());
            let mut digest = [0; 32];
            digest.copy_from_slice(tag.as_ref());
            digest
        };
        let mut trying = loop {
            if session.logged_in().map_err(|f| f.signer_error())? {
                return Ok(());
            }
            let mut state = self.state();
            if state.trying {
                let left = by.saturating_duration_since(Instant::now());
                let (state, _) = self
                    .ended
                    .wait_timeout_while(state, left, |s| s.trying)
                    .unwrap_or_else(PoisonError::into_inner);
                if state.trying {
                    return Err(error(
                        SignerErrorKind::Timeout,
                        "another login to the token has not come back; no second one is tried, \
                         since the first may have been refused",
                    ));
                }
                // It ended: ask the session again.
                continue;
            }
            if state.locked {
                return Err(denied(
                    "the PIN of the token's user is locked; no login is tried until the server \
                     is started again. The HSM's security officer can unlock it"
                        .into(),
                ));
            }
            if state.refused.contains(&digest) {
                return Err(denied(
                    "the HSM refused the PIN in pin_path before; it is not tried again until \
                     the file holds another one, since a few wrong PINs lock the token"
                        .into(),
                ));
            }
            state.trying = true;
            break Trying {
                login: self,
                digest,
                outcome: Outcome::NotLookedAt,
            };
        };
        // From here on this is the one login under way.
        match facts() {
            Err(fault) => return Err(fault.signer_error()),
            Ok(facts) if facts.pin_locked => {
                trying.outcome = Outcome::Locked;
                return Err(denied(
                    "the token says that the PIN of its user is locked; it was not tried. The \
                     HSM's security officer can unlock it, and then the server must be started \
                     again"
                        .into(),
                ));
            }
            Ok(facts) if facts.pin_final_try => {
                return Err(denied(
                    "the token says that one more wrong PIN locks it, so the PIN in pin_path \
                     was not tried. Find out who tried wrong ones, and log in once with the \
                     HSM's own tool: a right PIN sets the count back"
                        .into(),
                ));
            }
            Ok(facts) if facts.pin_count_low => tracing::warn!(
                target: LOG_TARGET,
                token = %clean(&facts.label),
                "{SECTION}: the token says that a wrong PIN was given since its last login"
            ),
            Ok(_) => {}
        }
        // Unless the call comes back and says so, nobody knows what became of the PIN.
        trying.outcome = Outcome::Unknown;
        let answer = session.login(&pin.0);
        trying.outcome = Outcome::of(&answer);
        let outcome = trying.outcome;
        let taken_before = self.state().taken == Some(digest);
        drop(trying);
        match (outcome, answer) {
            (Outcome::Already, _) | (_, Ok(())) => Ok(()),
            (Outcome::Locked, Err(fault)) => Err(denied(format!(
                "{fault}: the PIN of the token's user is locked. No login is tried until the \
                 server is started again"
            ))),
            (Outcome::Refused, Err(fault)) => Err(denied(format!(
                "{fault}: the HSM refused the PIN in pin_path. It is not tried again until the \
                 file holds another one, since a few wrong PINs lock the token"
            ))),
            (Outcome::Unknown, Err(fault)) if !taken_before => Err(denied(format!(
                "{fault}, which does not say whether the HSM looked at the PIN in pin_path. It \
                 is not tried again until the file holds another one or the server is started \
                 again, since a few wrong PINs lock the token"
            ))),
            (_, Err(fault)) => Err(fault.signer_error()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::fake::{Call, FakeHsm};
    use super::super::token::Token as _;
    use super::*;
    use std::time::Duration;

    const SOON: Duration = Duration::from_millis(100);

    struct Hsm {
        hsm: FakeHsm,
        login: Arc<TokenLogin>,
    }

    impl Hsm {
        fn new() -> Self {
            Self {
                hsm: FakeHsm::new(),
                login: Arc::default(),
            }
        }

        fn right(&self) -> String {
            self.hsm.state().pin.clone()
        }

        fn login(&self, pin: &str) -> Result<(), String> {
            let session = self.hsm.open(7).unwrap();
            let facts = || self.hsm.facts(7);
            self.login
                .ensure(&session, &Pin::new(pin), facts, Instant::now() + SOON)
                .map_err(|e| {
                    assert!(!e.to_string().contains(pin), "{e}");
                    format!("{:?}: {}", e.kind, e.detail)
                })
        }

        /// The logins that reached the token.
        fn tried(&self) -> usize {
            self.hsm.state().logins.len()
        }
    }

    /// The login is the token's: the next session needs none.
    #[test]
    fn a_token_is_logged_in_to_once() {
        let t = Hsm::new();
        for _ in 0..3 {
            t.login(&t.right()).unwrap();
        }
        assert_eq!(t.tried(), 1);
        t.hsm.lose_sessions();
        t.login(&t.right()).unwrap();
        assert_eq!(t.tried(), 2);
        // Somebody was faster: that is a login too.
        t.hsm.lose_sessions();
        let faster = RvError::UserAlreadyLoggedIn;
        t.hsm.state().login_answers.push_back(faster);
        t.login(&t.right()).unwrap();
    }

    /// Each wrong PIN reaches the token once, however often it is asked for, also after a right
    /// one and with others tried in between.
    #[test]
    fn a_wrong_pin_is_tried_once() {
        let t = Hsm::new();
        let e = t.login("wrong 1").unwrap_err();
        assert!(
            e.starts_with("Denied") && e.contains("CKR_PIN_INCORRECT"),
            "{e}"
        );
        for _ in 0..5 {
            let e = t.login("wrong 1").unwrap_err();
            assert!(e.starts_with("Denied") && e.contains("refused"), "{e}");
        }
        assert_eq!(t.tried(), 1);
        t.login("wrong 2").unwrap_err();
        t.login(&t.right()).unwrap();
        t.hsm.lose_sessions();
        for pin in ["wrong 1", "wrong 2", "wrong 1"] {
            t.login(pin).unwrap_err();
        }
        assert_eq!(t.tried(), 3);
        // The right PIN was changed at the HSM: the old one is a wrong one now, once.
        let old = t.right();
        t.hsm.state().pin = "new".into();
        t.login(&old).unwrap_err();
        t.login(&old).unwrap_err();
        assert_eq!(t.tried(), 4);
        t.login("new").unwrap();
    }

    /// A locked PIN ends every login, also with another PIN.
    #[test]
    fn a_locked_pin_stops_every_login() {
        let t = Hsm::new();
        t.hsm.state().login_answers.push_back(RvError::PinLocked);
        let e = t.login("wrong").unwrap_err();
        assert!(e.contains("CKR_PIN_LOCKED") && e.contains("locked."), "{e}");
        let e = t.login(&t.right()).unwrap_err();
        assert!(e.contains("is locked; no login is tried"), "{e}");
        assert_eq!(t.tried(), 1);
        // The token says so before anyone tried.
        let t = Hsm::new();
        t.hsm.state().tokens[0].1.as_mut().unwrap().pin_locked = true;
        assert!(t.login(&t.right()).unwrap_err().contains("not tried"));
        t.hsm.state().tokens[0].1.as_mut().unwrap().pin_locked = false;
        t.login(&t.right()).unwrap_err();
        assert_eq!(t.tried(), 0);
    }

    /// The last try before the lock is left to a person, whatever PIN it is; afterwards the
    /// same PIN may be tried.
    #[test]
    fn the_last_try_is_not_used_up() {
        let t = Hsm::new();
        let last = |is| t.hsm.state().tokens[0].1.as_mut().unwrap().pin_final_try = is;
        last(true);
        for _ in 0..3 {
            let e = t.login(&t.right()).unwrap_err();
            assert!(e.contains("one more wrong PIN locks it"), "{e}");
        }
        assert_eq!(t.tried(), 0);
        last(false);
        t.login(&t.right()).unwrap();
    }

    /// An answer that leaves open whether the PIN was looked at counts as a refusal, but not
    /// for a PIN the token took before. One that says it was not looked at does not count.
    #[test]
    fn an_unclear_answer_is_not_followed_by_another_try() {
        let t = Hsm::new();
        let answer = |rv| t.hsm.state().login_answers.push_back(rv);
        answer(RvError::UserPinNotInitialized);
        t.login(&t.right()).unwrap_err();
        answer(RvError::DeviceError);
        let e = t.login(&t.right()).unwrap_err();
        assert!(e.starts_with("Denied") && e.contains("does not say"), "{e}");
        let e = t.login(&t.right()).unwrap_err();
        assert!(e.contains("not tried again"), "{e}");
        assert_eq!(t.tried(), 2);
        let t = Hsm::new();
        t.login(&t.right()).unwrap();
        t.hsm.lose_sessions();
        t.hsm.state().login_answers.push_back(RvError::DeviceError);
        let e = t.login(&t.right()).unwrap_err();
        assert!(e.starts_with("Unavailable"), "{e}");
        t.login(&t.right()).unwrap();
        assert_eq!(t.tried(), 3);
        // Somebody else of this process logged in: good, but not a word on this PIN.
        let t = Hsm::new();
        let answers = [RvError::UserAlreadyLoggedIn, RvError::DeviceError];
        t.hsm.state().login_answers.extend(answers);
        t.login(&t.right()).unwrap();
        t.hsm.lose_sessions();
        let e = t.login(&t.right()).unwrap_err();
        assert!(e.starts_with("Denied") && e.contains("does not say"), "{e}");
    }

    /// While a login hangs there is no second one, and the sessions that wait for it go on
    /// when it is back.
    #[test]
    fn a_login_that_hangs_is_not_followed_by_another() {
        let t = Arc::new(Hsm::new());
        t.hsm.hold(Call::Login);
        let first = {
            let t = Arc::clone(&t);
            std::thread::spawn(move || t.login(&t.right()))
        };
        t.hsm.until("the login hangs", |s| s.hanging == 1);
        for _ in 0..3 {
            let e = t.login(&t.right()).unwrap_err();
            assert!(
                e.starts_with("Timeout") && e.contains("not come back"),
                "{e}"
            );
        }
        assert_eq!(t.tried(), 1);
        let waiting = {
            let t = Arc::clone(&t);
            std::thread::spawn(move || {
                let session = t.hsm.open(7).unwrap();
                let by = Instant::now() + Duration::from_secs(10);
                t.login
                    .ensure(&session, &Pin::new(&t.right()), || t.hsm.facts(7), by)
            })
        };
        t.hsm.release(Call::Login);
        first.join().unwrap().unwrap();
        waiting.join().unwrap().unwrap();
        assert_eq!(t.tried(), 1);
    }

    /// Two tokens have a login each; the same token has one, whoever asks.
    #[test]
    fn each_token_has_its_own_login() {
        let logins = Logins::default();
        let facts = super::super::fake::facts;
        let one = logins.of(&facts("a", "1"));
        assert!(Arc::ptr_eq(&one, &logins.of(&facts("a", "1"))));
        assert!(!Arc::ptr_eq(&one, &logins.of(&facts("a", "2"))));
        assert!(!Arc::ptr_eq(&one, &logins.of(&facts("b", "1"))));
    }

    /// The file's rules are those of a private key file, and nothing shows what it holds.
    #[test]
    fn the_pin_file_is_private_and_holds_one_pin() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pin");
        let read = |text: &[u8], mode| {
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            Pin::read(&path).map_err(|e| format!("{e:#}"))
        };
        for text in [&b"se cret"[..], b"se cret\n", b"se cret\r\n"] {
            let pin = read(text, 0o600).unwrap();
            assert_eq!(pin.text(), "se cret");
            assert_eq!(format!("{pin:?}"), "Pin([redacted])");
        }
        for (text, mode, why) in [
            (&b"secret"[..], 0o644, "gives others access"),
            (b"", 0o600, "the PIN alone"),
            (b"\n", 0o600, "the PIN alone"),
            (b"secret\nmore\n", 0o600, "the PIN alone"),
            (b"secret\n\n", 0o600, "the PIN alone"),
            (b"secret\xff", 0o600, "not UTF-8"),
            (&[b's'; 257], 0o600, "of 1 to 256 bytes"),
            (&[b's'; 300], 0o600, "larger than"),
        ] {
            let e = read(text, mode).unwrap_err();
            assert!(
                e.contains("[issuer.pkcs11] pin_path") && e.contains(why),
                "{e}"
            );
            assert!(!e.contains("secret"), "{e}");
        }
    }
}
