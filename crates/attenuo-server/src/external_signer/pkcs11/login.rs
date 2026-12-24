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
//! - treats an answer that does not say whether the PIN was looked at as a refusal. For the PIN
//!   the token took last it is not one yet: the HSM may be in trouble. It may also be that the
//!   PIN was changed at the HSM and the module says so in a code of its own, so such a PIN is
//!   tried again only [`UNCLEAR_PAUSE`] later, and after [`MAX_UNCLEAR`] such answers in a row
//!   it counts as refused;
//! - stops for good when the token says that its PIN is locked, and does not make the last try
//!   that the token has left.
//!
//! A new process knows none of this. A server that is started again and again with a wrong PIN
//! tries it once each time, until the token says that one try is left.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use attenuo_token::{SignerError, SignerErrorKind};
use cryptoki::error::RvError;
use ring::hmac;
use zeroize::Zeroizing;

use super::fault::{clean, error, Fault};
use super::token::{Facts, Session};
use super::SECTION;
use crate::external_signer::core::LOG_TARGET;
use crate::external_signer::limiter::Time;

/// So many logins in a row may end with an answer that does not say whether the token looked at
/// the PIN, when the token took that PIN before. Tokens lock after three wrong PINs or more.
const MAX_UNCLEAR: u32 = 3;
/// The time between such a login and the next.
pub(super) const UNCLEAR_PAUSE: Duration = Duration::from_secs(30);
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

type Reads = dyn Fn() -> anyhow::Result<Pin> + Send + Sync;

/// The PIN's file, to be read again while the server signs. A read can hang (a network file
/// system), so it runs on a thread of its own.
pub(super) struct PinFile {
    read: Arc<Reads>,
    /// It is being read. It stays so when the read never ends, so that there is one such thread
    /// at most.
    reading: Arc<AtomicBool>,
}

impl PinFile {
    pub(super) fn at(path: &Path) -> Self {
        let path = path.to_owned();
        Self::reads(move || Pin::read(&path))
    }

    pub(super) fn reads(read: impl Fn() -> anyhow::Result<Pin> + Send + Sync + 'static) -> Self {
        Self {
            read: Arc::new(read),
            reading: Arc::default(),
        }
    }

    /// The PIN the file holds now, waited for until `by`. `None` when it is being read already.
    pub(super) fn read_again(&self, by: Instant) -> Option<anyhow::Result<Pin>> {
        if self.reading.swap(true, Ordering::SeqCst) {
            return None;
        }
        let (send, pin) = sync_channel(1);
        let (read, reading) = (Arc::clone(&self.read), Arc::clone(&self.reading));
        let started = std::thread::Builder::new()
            .name("attenuo-pkcs11-pin".into())
            .spawn(move || {
                let pin = read();
                reading.store(false, Ordering::SeqCst);
                let _ = send.send(pin);
            });
        if let Err(e) = started {
            self.reading.store(false, Ordering::SeqCst);
            return Some(Err(e.into()));
        }
        let left = by.saturating_duration_since(Instant::now());
        Some(pin.recv_timeout(left).unwrap_or_else(|_| {
            Err(anyhow::anyhow!(
                "pin_path has not been read within the signature's time"
            ))
        }))
    }
}

/// The logins of one module's tokens.
pub(super) struct Logins {
    tokens: Mutex<HashMap<(String, String), Arc<TokenLogin>>>,
    time: Arc<dyn Time>,
}

impl Logins {
    pub(super) fn new(time: Arc<dyn Time>) -> Self {
        Self {
            tokens: Mutex::default(),
            time,
        }
    }

    /// The login of the token that says `facts` of itself, the same one each time.
    pub(super) fn of(&self, facts: &Facts) -> Arc<TokenLogin> {
        let mut tokens = self.tokens.lock().unwrap_or_else(PoisonError::into_inner);
        let name = (facts.serial.clone(), facts.label.clone());
        let login = tokens
            .entry(name)
            .or_insert_with(|| Arc::new(TokenLogin::new(Arc::clone(&self.time))));
        Arc::clone(login)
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
    /// What [`UNCLEAR_PAUSE`] is measured with.
    time: Arc<dyn Time>,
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
    /// Of a PIN the token took: its logins since the last good one whose answer was unclear.
    /// Only an outcome of that same PIN changes it. What becomes of another says nothing of it,
    /// so a file that holds another one for a while does not give this one more tries.
    unclear: HashMap<PinDigest, Unclear>,
    /// The token said that its PIN is locked.
    locked: bool,
}

/// Logins in a row whose answers did not say whether the token looked at the PIN.
#[derive(Clone, Copy)]
struct Unclear {
    times: u32,
    /// When the last of them ended.
    at: Instant,
}

impl TokenLogin {
    pub(super) fn new(time: Arc<dyn Time>) -> Self {
        let rng = ring::rand::SystemRandom::new();
        // Only when the system has no randomness. A key of zeroes still keeps the rules, and
        // the digests never leave the process.
        let key = hmac::Key::generate(hmac::HMAC_SHA256, &rng)
            .unwrap_or_else(|_| hmac::Key::new(hmac::HMAC_SHA256, &[0; 32]));
        Self {
            key,
            state: Mutex::default(),
            ended: Condvar::new(),
            time,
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
            Outcome::LoggedIn => {
                state.taken = Some(self.digest);
                state.unclear.remove(&self.digest);
            }
            Outcome::Already | Outcome::NotLookedAt => {}
            Outcome::Unknown
                if state.taken == Some(self.digest)
                    && state.unclear_so_far(&self.digest) + 1 < MAX_UNCLEAR =>
            {
                let times = state.unclear_so_far(&self.digest) + 1;
                let at = self.login.time.now();
                state.unclear.insert(self.digest, Unclear { times, at });
            }
            Outcome::Refused | Outcome::Unknown => {
                if state.taken == Some(self.digest) {
                    state.taken = None;
                }
                state.unclear.remove(&self.digest);
                state.refused.push(self.digest);
            }
            Outcome::Locked => state.locked = true,
        }
        drop(state);
        self.login.ended.notify_all();
    }
}

impl State {
    fn unclear_so_far(&self, digest: &PinDigest) -> u32 {
        self.unclear.get(digest).map_or(0, |unclear| unclear.times)
    }
}

impl TokenLogin {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Have the token's user logged in, with `pin` when they are not. `facts` asks the token
    /// what it says of itself now. It waits for another login until `by`. Whether the module
    /// said that the user was logged in already.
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
    ) -> Result<bool, SignerError> {
        let denied = |detail: String| error(SignerErrorKind::Denied, detail);
        let digest: PinDigest = {
            let tag = hmac::sign(&self.key, pin.0.as_bytes());
            let mut digest = [0; 32];
            digest.copy_from_slice(tag.as_ref());
            digest
        };
        let mut trying = loop {
            if session.logged_in().map_err(|f| f.signer_error())? {
                return Ok(true);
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
                    "the HSM refused the PIN in pin_path before, or did not say whether it \
                     looked at it; it is not tried again until the file holds another one, since \
                     a few wrong PINs lock the token"
                        .into(),
                ));
            }
            if let Some(unclear) = state.unclear.get(&digest) {
                let since = self.time.now().saturating_duration_since(unclear.at);
                let left = UNCLEAR_PAUSE.saturating_sub(since);
                if !left.is_zero() {
                    return Err(denied(format!(
                        "the last login failed and the HSM did not say whether it looked at the \
                         PIN in pin_path ({} of at most {MAX_UNCLEAR} such answers in a row). A \
                         few wrong PINs lock the token, so the next login is tried in {} s, or \
                         when the file holds another PIN",
                        unclear.times,
                        left.as_millis().div_ceil(1000)
                    )));
                }
            }
            state.trying = true;
            break Trying {
                login: self,
                digest,
                outcome: Outcome::NotLookedAt,
            };
        };
        // From here on this is the one login under way. Another one may have ended since the
        // session was asked, and then the PIN is not needed.
        if session.logged_in().map_err(|f| f.signer_error())? {
            return Ok(true);
        }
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
        drop(trying);
        // An unclear answer: whether this PIN may be tried again.
        let again = self.state().unclear.get(&digest).copied();
        match (outcome, answer) {
            (Outcome::Already, _) | (_, Ok(())) => Ok(outcome == Outcome::Already),
            (Outcome::Locked, Err(fault)) => Err(denied(format!(
                "{fault}: the PIN of the token's user is locked. No login is tried until the \
                 server is started again"
            ))),
            (Outcome::Refused, Err(fault)) => Err(denied(format!(
                "{fault}: the HSM refused the PIN in pin_path. It is not tried again until the \
                 file holds another one, since a few wrong PINs lock the token"
            ))),
            (Outcome::Unknown, Err(fault)) => Err(denied(match again {
                Some(unclear) => format!(
                    "{fault}, which does not say whether the HSM looked at the PIN in pin_path. \
                     The token took this PIN before, so it is tried again, in {} s at the \
                     earliest ({} of at most {MAX_UNCLEAR} such answers in a row)",
                    UNCLEAR_PAUSE.as_secs(),
                    unclear.times
                ),
                None => format!(
                    "{fault}, which does not say whether the HSM looked at the PIN in pin_path. \
                     It is not tried again until the file holds another one or the server is \
                     started again, since a few wrong PINs lock the token"
                ),
            })),
            (_, Err(fault)) => Err(fault.signer_error()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::fake::{logged, Call, FakeHsm, FakeSession};
    use super::super::token::Token as _;
    use super::*;
    use crate::external_signer::limiter::ManualTime;
    use cryptoki::context::Function;

    const SOON: Duration = Duration::from_millis(100);

    struct Hsm {
        hsm: FakeHsm,
        /// The last session. The next one is opened before it is closed, since the login ends
        /// with the last session of all.
        last: Mutex<Option<FakeSession>>,
        login: Arc<TokenLogin>,
        time: Arc<ManualTime>,
    }

    impl Hsm {
        fn new() -> Self {
            let time = ManualTime::new();
            Self {
                hsm: FakeHsm::new(),
                last: Mutex::default(),
                login: Arc::new(TokenLogin::new(time.clone())),
                time,
            }
        }

        fn right(&self) -> String {
            self.hsm.state().pin.clone()
        }

        fn login(&self, pin: &str) -> Result<(), String> {
            self.already(pin).map(drop)
        }

        /// As [`Self::login`]. Whether the user was logged in already.
        fn already(&self, pin: &str) -> Result<bool, String> {
            let session = self.hsm.open(7).unwrap();
            let facts = || self.hsm.facts(7);
            let by = Instant::now() + SOON;
            let done = self.login.ensure(&session, &Pin::new(pin), facts, by);
            *self.last.lock().unwrap() = Some(session);
            done.map_err(|e| {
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
        // Another session logged in between the question and the login: the PIN is not sent.
        t.hsm.state().logged_in_late = 1;
        t.login(&t.right()).unwrap();
        assert_eq!(t.tried(), 2);
        // Somebody was faster: that is a login too.
        t.hsm.lose_sessions();
        let faster = RvError::UserAlreadyLoggedIn;
        t.hsm.state().login_answers.push_back(faster);
        assert!(t.already(&t.right()).unwrap(), "and none of this session's");
    }

    /// Each wrong PIN reaches the token once, however often it is asked for, also after a right
    /// one and with others tried in between. That is so for each code that refuses a PIN.
    #[test]
    fn a_wrong_pin_is_tried_once() {
        for (rv, name) in [
            (RvError::PinIncorrect, "CKR_PIN_INCORRECT"),
            (RvError::PinInvalid, "CKR_PIN_INVALID"),
            (RvError::PinLenRange, "CKR_PIN_LEN_RANGE"),
            (RvError::PinExpired, "CKR_PIN_EXPIRED"),
            (RvError::PinTooWeak, "CKR_PIN_TOO_WEAK"),
        ] {
            let t = Hsm::new();
            // What the token answers to the next login, whatever its PIN.
            let refuses = || t.hsm.state().login_answers.push_back(rv);
            refuses();
            let e = t.login("wrong 1").unwrap_err();
            assert!(e.starts_with("Denied") && e.contains(name), "{e}");
            for _ in 0..5 {
                let e = t.login("wrong 1").unwrap_err();
                assert!(e.starts_with("Denied") && e.contains("refused"), "{e}");
            }
            assert_eq!(t.tried(), 1, "{name}");
            refuses();
            t.login("wrong 2").unwrap_err();
            t.login(&t.right()).unwrap();
            t.hsm.lose_sessions();
            for pin in ["wrong 1", "wrong 2", "wrong 1"] {
                t.login(pin).unwrap_err();
            }
            assert_eq!(t.tried(), 3, "{name}");
            // The right PIN was changed at the HSM: the old one is a wrong one now, once.
            let old = t.right();
            t.hsm.state().pin = "new".into();
            refuses();
            t.login(&old).unwrap_err();
            t.login(&old).unwrap_err();
            assert_eq!(t.tried(), 4, "{name}");
            t.login("new").unwrap();
        }
    }

    /// A wrong PIN that somebody gave the token is said in the log: a few lock it.
    #[test]
    fn a_wrong_pin_of_somebody_else_is_said() {
        let t = Hsm::new();
        assert!(!logged(|| t.login(&t.right()).unwrap()).contains("wrong PIN"));
        t.hsm.lose_sessions();
        t.hsm.state().tokens[0].1.as_mut().unwrap().pin_count_low = true;
        let out = logged(|| t.login(&t.right()).unwrap());
        assert!(
            out.contains("a wrong PIN was given since its last login"),
            "{out}"
        );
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

    /// A token that does not even say how its PIN stands was sent none: no PIN is given up for
    /// an outage that shows before the login.
    #[test]
    fn a_token_that_does_not_answer_is_sent_no_pin() {
        let t = Hsm::new();
        let session = t.hsm.open(7).unwrap();
        let gone = || Err(Fault::new(RvError::DeviceError, Function::GetTokenInfo));
        for _ in 0..3 {
            let by = Instant::now() + SOON;
            let e = t.login.ensure(&session, &Pin::new(&t.right()), gone, by);
            assert_eq!(e.unwrap_err().kind, SignerErrorKind::Unavailable);
        }
        assert_eq!(t.tried(), 0);
        t.login(&t.right()).unwrap();
        assert_eq!(t.tried(), 1);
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
        // Somebody else of this process logged in: good, but not a word on this PIN.
        let t = Hsm::new();
        let answers = [RvError::UserAlreadyLoggedIn, RvError::DeviceError];
        t.hsm.state().login_answers.extend(answers);
        t.login(&t.right()).unwrap();
        t.hsm.lose_sessions();
        let e = t.login(&t.right()).unwrap_err();
        assert!(e.starts_with("Denied"), "{e}");
        assert!(e.contains("not tried again until the file"), "{e}");
    }

    /// A PIN that the token took is tried again after an unclear answer, a while later and a few
    /// times only: a PIN that was changed at the HSM can look like that. Another PIN need not
    /// wait. A good login sets the count back.
    #[test]
    fn unclear_answers_for_a_good_pin_are_bounded() {
        let t = Hsm::new();
        let right = t.right();
        let unclear = || {
            t.hsm.lose_sessions();
            let odd = RvError::VendorDefined(0x8000_0001);
            t.hsm.state().login_answers.push_back(odd);
            let before = t.tried();
            let e = t.login(&right).unwrap_err();
            assert_eq!(t.tried(), before + 1);
            assert!(e.starts_with("Denied") && e.contains("does not say"), "{e}");
            assert!(e.contains("0x80000001"), "{e}");
            e
        };
        let waits = |n: u32| {
            let before = t.tried();
            let almost = UNCLEAR_PAUSE - Duration::from_millis(1);
            for pass in [Duration::ZERO, Duration::ZERO, almost] {
                t.time.advance(pass);
                let e = t.login(&right).unwrap_err();
                let count = format!("{n} of at most 3 such answers in a row");
                assert!(e.starts_with("Denied") && e.contains(&count), "{e}");
                assert!(e.contains("the next login is tried in "), "{e}");
            }
            assert_eq!(t.tried(), before);
            t.time.advance(UNCLEAR_PAUSE - almost);
        };
        t.login(&right).unwrap();
        // Two, and then a good one, as often as it happens.
        for _ in 0..3 {
            for n in [1, 2] {
                assert!(unclear().contains("in 30 s at the earliest"));
                waits(n);
            }
            t.login(&right).unwrap();
        }
        // Three: that is all, however long one waits, and also when the HSM is well again.
        for n in [1, 2] {
            unclear();
            waits(n);
        }
        assert!(unclear().contains("not tried again until the file holds another one"));
        let tried = t.tried();
        for _ in 0..3 {
            t.time.advance(UNCLEAR_PAUSE * 100);
            let e = t.login(&right).unwrap_err();
            assert!(e.contains("not tried again"), "{e}");
        }
        assert_eq!(t.tried(), tried);
        // Another PIN is tried at once, and does not bring the first one back.
        t.hsm.state().pin = "another".into();
        t.login("another").unwrap();
        t.hsm.lose_sessions();
        t.login(&right).unwrap_err();
        assert_eq!(t.tried(), tried + 1);
    }

    /// The user was logged in already, or the token did not look at the PIN: that says nothing
    /// of it, so its count of unclear answers and its pause go on where they were.
    #[test]
    fn an_answer_that_says_nothing_of_a_pin_keeps_its_count() {
        let odd = RvError::VendorDefined(0x8000_0001);
        for (other, goes) in [
            (RvError::UserAlreadyLoggedIn, true),
            (RvError::UserPinNotInitialized, false),
        ] {
            let t = Hsm::new();
            let right = t.right();
            t.login(&right).unwrap();
            for times in [1, 2] {
                t.hsm.lose_sessions();
                t.hsm.state().login_answers.push_back(odd);
                t.login(&right).unwrap_err();
                t.time.advance(UNCLEAR_PAUSE);
                t.hsm.state().login_answers.push_back(other);
                assert_eq!(t.login(&right).is_ok(), goes, "{other}");
                t.hsm.lose_sessions();
                assert_eq!(t.tried(), 1 + 2 * times);
            }
            // The third in a row, whatever came in between.
            t.hsm.state().login_answers.push_back(odd);
            let e = t.login(&right).unwrap_err();
            assert!(e.contains("not tried again until the file"), "{other}: {e}");
            t.time.advance(UNCLEAR_PAUSE);
            t.login(&right).unwrap_err();
            assert_eq!(t.tried(), 6, "{other}");
        }
    }

    /// During the pause another PIN is tried at once.
    #[test]
    fn a_new_pin_does_not_wait_for_the_old_one() {
        let t = Hsm::new();
        t.login(&t.right()).unwrap();
        t.hsm.lose_sessions();
        t.hsm.state().login_answers.push_back(RvError::DeviceError);
        t.login(&t.right()).unwrap_err();
        t.hsm.state().pin = "another".into();
        t.login("another").unwrap();
        assert_eq!(t.tried(), 3);
    }

    /// The file holds another PIN for a while. Whatever becomes of that one says nothing of the
    /// PIN that worked: its pause and its count go on where they were.
    #[test]
    fn another_pin_does_not_give_the_old_one_more_tries() {
        let odd = RvError::VendorDefined(0x8000_0001);
        // Refused, unclear, and not looked at: none of them is an outcome of the first PIN.
        let of_other = [None, Some(odd), Some(RvError::UserPinNotInitialized)];
        for (n, other) in of_other.into_iter().enumerate() {
            let t = Hsm::new();
            let right = t.right();
            t.login(&right).unwrap();
            for times in [1, 2] {
                t.hsm.lose_sessions();
                t.hsm.state().login_answers.push_back(odd);
                t.login(&right).unwrap_err();
                t.hsm.state().login_answers.extend(other);
                t.login(&format!("other {times}")).unwrap_err();
                let tried = t.tried();
                let e = t.login(&right).unwrap_err();
                assert!(e.contains(&format!("({times} of at most 3")), "{n}: {e}");
                assert_eq!(t.tried(), tried, "{n}");
                t.time.advance(UNCLEAR_PAUSE);
            }
            t.hsm.state().login_answers.push_back(odd);
            let e = t.login(&right).unwrap_err();
            assert!(e.contains("not tried again until the file"), "{n}: {e}");
            t.time.advance(UNCLEAR_PAUSE);
            t.login(&right).unwrap_err();
            assert_eq!(t.tried(), 6, "{n}");
        }
        // The other one works. The first waits for its pause all the same, and is a PIN like
        // any other then: one unclear answer is enough.
        let t = Hsm::new();
        let right = t.right();
        t.login(&right).unwrap();
        t.hsm.lose_sessions();
        t.hsm.state().login_answers.push_back(odd);
        t.login(&right).unwrap_err();
        t.hsm.state().pin = "other".into();
        t.login("other").unwrap();
        t.hsm.lose_sessions();
        assert!(t.login(&right).unwrap_err().contains("(1 of at most 3"));
        t.time.advance(UNCLEAR_PAUSE);
        t.hsm.state().login_answers.push_back(odd);
        let e = t.login(&right).unwrap_err();
        assert!(e.contains("not tried again until the file"), "{e}");
        assert_eq!(t.tried(), 4);
    }

    /// A PIN that expired was looked at: it is a refusal, also of a PIN that worked.
    #[test]
    fn an_expired_pin_is_a_refused_one() {
        let t = Hsm::new();
        t.login(&t.right()).unwrap();
        t.hsm.lose_sessions();
        t.hsm.state().login_answers.push_back(RvError::PinExpired);
        let e = t.login(&t.right()).unwrap_err();
        assert!(e.contains("CKR_PIN_EXPIRED: the HSM refused"), "{e}");
        t.time.advance(UNCLEAR_PAUSE * 2);
        t.login(&t.right()).unwrap_err();
        assert_eq!(t.tried(), 2);
    }

    /// A login that panics may have reached the token: it counts as an unclear answer, and the
    /// next login does not wait for it.
    #[test]
    fn a_login_that_panics_is_an_unclear_answer() {
        let panics = |t: &Hsm| {
            t.hsm.state().login_panics = true;
            let login = std::panic::AssertUnwindSafe(|| t.login(&t.right()));
            assert!(std::panic::catch_unwind(login).is_err());
        };
        let t = Hsm::new();
        panics(&t);
        let e = t.login(&t.right()).unwrap_err();
        assert!(
            e.starts_with("Denied") && e.contains("not tried again"),
            "{e}"
        );
        assert_eq!(t.tried(), 1);
        // Of a PIN that worked.
        let t = Hsm::new();
        t.login(&t.right()).unwrap();
        t.hsm.lose_sessions();
        panics(&t);
        let e = t.login(&t.right()).unwrap_err();
        assert!(e.contains("1 of at most 3"), "{e}");
        assert_eq!(t.tried(), 2);
    }

    /// A read of the PIN's file that hangs holds nobody past the time given, and is not
    /// followed by a second one.
    #[test]
    fn a_pin_file_that_hangs_is_read_once() {
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let (wait, reads) = (Mutex::new(wait), Arc::new(Mutex::new(0)));
        let count = Arc::clone(&reads);
        let file = PinFile::reads(move || {
            *count.lock().unwrap() += 1;
            let _ = wait.lock().unwrap().recv();
            Ok(Pin::new("right"))
        });
        let file = Arc::new(file);
        let (send, first) = sync_channel(1);
        let of_thread = Arc::clone(&file);
        std::thread::spawn(move || {
            let _ = send.send(of_thread.read_again(Instant::now() + SOON));
        });
        let e = first.recv_timeout(Duration::from_secs(10));
        let e = e.expect("a bound").unwrap().unwrap_err().to_string();
        assert!(e.contains("not been read within"), "{e}");
        let within = |d| file.read_again(Instant::now() + d);
        for _ in 0..3 {
            assert!(within(Duration::from_secs(10)).is_none(), "a second read");
        }
        assert_eq!(*reads.lock().unwrap(), 1);
        go.send(()).unwrap();
        while file.reading.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        go.send(()).unwrap();
        let pin = within(Duration::from_secs(10)).unwrap().unwrap();
        assert_eq!(pin.text(), "right");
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
        let logins = Logins::new(ManualTime::new());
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
            (&[b's'; 300], 0o600, "larger than 258 bytes"),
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
