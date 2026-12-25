//! An HSM in memory in place of a module, for what a real one cannot be made to do: answer with
//! a chosen error, hang, panic, give odd attributes, lose its sessions. It counts the logins.

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use attenuo_token::Issuer;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use cryptoki::context::Function;
use cryptoki::error::RvError;

use super::fault::Fault;
use super::module::Module;
use super::token::{Class, Facts, Field, Flag, KeyName, Session, Token};

/// The codes that may pass, two of nobody's standard among them.
pub(super) const PASSING: [RvError; 21] = [
    RvError::DeviceError,
    RvError::DeviceMemory,
    RvError::DeviceRemoved,
    RvError::HostMemory,
    RvError::TokenNotPresent,
    RvError::SlotIdInvalid,
    RvError::SessionClosed,
    RvError::SessionHandleInvalid,
    RvError::UserNotLoggedIn,
    RvError::KeyHandleInvalid,
    RvError::ObjectHandleInvalid,
    RvError::OperationActive,
    RvError::OperationNotInitialized,
    RvError::FunctionCanceled,
    RvError::Cancel,
    RvError::CryptokiNotInitialized,
    RvError::SessionCount,
    RvError::GeneralError,
    RvError::FunctionFailed,
    RvError::VendorDefined(0x8000_0123),
    RvError::UnknownErrorCode(0x777),
];

/// The modules of the [`TestHsm`]s, by the path that their config names.
static MODULES: Mutex<BTreeMap<PathBuf, Arc<Module<FakeHsm>>>> = Mutex::new(BTreeMap::new());

fn modules() -> MutexGuard<'static, BTreeMap<PathBuf, Arc<Module<FakeHsm>>>> {
    MODULES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The module at `path` when a [`TestHsm`] is there.
pub(super) fn test_module(path: &Path) -> Option<Arc<Module<FakeHsm>>> {
    modules().get(path).cloned()
}

/// An HSM for a server that the crate's tests start from a config. Dropping it takes its module
/// away.
pub(in crate::external_signer) struct TestHsm {
    hsm: FakeHsm,
    dir: tempfile::TempDir,
}

impl TestHsm {
    pub(in crate::external_signer) fn new() -> Self {
        let (hsm, dir) = (FakeHsm::new(), tempfile::tempdir().unwrap());
        let pin = dir.path().join("pin");
        std::fs::write(&pin, &hsm.state().pin).unwrap();
        std::fs::set_permissions(&pin, std::fs::Permissions::from_mode(0o600)).unwrap();
        let this = Self { hsm, dir };
        let module = Arc::new(Module::new(this.hsm.clone()));
        modules().insert(this.module_path(), module);
        this
    }

    fn module_path(&self) -> PathBuf {
        self.dir.path().join("module.so")
    }

    /// `[issuer.pkcs11]` for its key.
    pub(in crate::external_signer) fn section(&self, limit: Option<u32>) -> String {
        let limit = limit.map_or(String::new(), |l| {
            format!("max_signatures_per_second = {l}\n")
        });
        format!(
            "[issuer.pkcs11]\nmodule_path = \"{}\"\nmodule_sha256 = \"{}\"\n\
             slot_label = \"attenuo\"\nkey_label = \"issuer\"\nmechanism = \"eddsa\"\n\
             token_signing = \"direct\"\npin_path = \"{}\"\nexpected_kids = [\"{}\"]\n{limit}",
            self.module_path().display(),
            "0".repeat(64),
            self.dir.path().join("pin").display(),
            Issuer::public_key_id(self.hsm.public()),
        )
    }

    /// How many signatures it was asked for: those of the self-test's message, which test a
    /// session too, and the others.
    pub(in crate::external_signer) fn signatures(&self) -> (usize, usize) {
        let state = self.hsm.state();
        (state.tests, state.signed)
    }

    /// The sessions opened so far.
    pub(in crate::external_signer) fn opened(&self) -> usize {
        self.hsm.state().opened
    }

    /// How often a PIN was sent, and how many sessions are open now.
    #[cfg(feature = "postgres")]
    pub(in crate::external_signer) fn logins_and_sessions(&self) -> (usize, usize) {
        let state = self.hsm.state();
        (state.logins.len(), state.sessions)
    }

    /// The HSM takes another PIN from now on than the one in the file.
    #[cfg(feature = "postgres")]
    pub(in crate::external_signer) fn change_the_pin(&self) {
        self.hsm.state().pin = "another".into();
    }

    /// The next signature fails as one of a device that has a fault for the moment.
    pub(in crate::external_signer) fn fail_once(&self) {
        let fails = Sign::Fails(RvError::DeviceError);
        self.hsm.state().signs.push_back(fails);
    }

    /// Every session is gone, as when the HSM is started again.
    pub(in crate::external_signer) fn restart(&self) {
        self.hsm.lose_sessions();
    }

    /// No session can be opened from now on, or as usual again.
    pub(in crate::external_signer) fn refuse(&self, refuse: bool) {
        self.hsm.state().open_fails = refuse.then_some(RvError::DeviceError);
    }

    /// Wait until `done` of [`Self::signatures`] and [`Self::opened`].
    pub(in crate::external_signer) fn until(
        &self,
        what: &str,
        done: impl Fn((usize, usize), usize) -> bool,
    ) {
        self.hsm
            .until(what, |s| done((s.tests, s.signed), s.opened));
    }
}

impl Drop for TestHsm {
    fn drop(&mut self) {
        modules().remove(&self.module_path());
    }
}

/// What `f` logs on this thread, in the text format.
pub(super) fn logged(f: impl FnOnce()) -> String {
    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            all.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    // A second dispatcher that lives as long as the process: without it, the interest that
    // `tracing` keeps for each event can come from another test's alone, and miss these.
    static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
    let buf = Buf::default();
    let writer = buf.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    tracing::subscriber::with_default(sub, f);
    let out = buf.0.lock().unwrap_or_else(PoisonError::into_inner);
    String::from_utf8_lossy(&out).into_owned()
}

/// The calls that can be held back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Call {
    Slots,
    Login,
    Sign,
    /// A signature of [`FakeHsm::TOKEN`].
    SignToken,
    /// A signature of the message of the issuer's self-test.
    Test,
    Close,
}

/// How one signature goes, in place of a good one.
#[derive(Debug, Clone, Copy)]
pub(super) enum Sign {
    Fails(RvError),
    /// Every session is gone, and the login with them.
    LosesAll,
    Panics,
    Garbage,
}

/// A key object of the token.
#[derive(Debug, Clone)]
pub(super) struct Object {
    pub(super) class: Class,
    pub(super) label: String,
    pub(super) id: Vec<u8>,
    pub(super) edwards: Result<(), String>,
    pub(super) flags: HashMap<Flag, bool>,
    pub(super) bytes: HashMap<Field, Vec<u8>>,
    /// Shown only to a session that is not logged in.
    pub(super) before_login: bool,
}

#[derive(Default)]
pub(super) struct State {
    /// The tokens by slot; the first is the one with the key.
    pub(super) tokens: Vec<(u64, Result<Facts, RvError>)>,
    pub(super) pin: String,
    pub(super) objects: Vec<Object>,
    pub(super) logged_in: bool,
    /// Each PIN that a login was tried with.
    pub(super) logins: Vec<String>,
    /// What the next logins answer, in place of checking the PIN.
    pub(super) login_answers: VecDeque<RvError>,
    /// The next login panics.
    pub(super) login_panics: bool,
    /// No session can be opened, for this reason.
    pub(super) open_fails: Option<RvError>,
    /// How the next signatures go.
    pub(super) signs: VecDeque<Sign>,
    /// Signatures asked for, the test signatures apart.
    pub(super) signed: usize,
    pub(super) tests: usize,
    /// What every signature of [`FakeHsm::POISON`] answers.
    pub(super) poison: Option<RvError>,
    /// A signature that failed leaves its session in the middle of an operation, against the
    /// standard.
    pub(super) sticks: bool,
    /// Test signatures are of something else.
    pub(super) garbage: bool,
    /// So is every signature of these sessions, by the order in which they were opened; or of
    /// all, as when the key was replaced in the token.
    pub(super) wrong: HashSet<usize>,
    pub(super) all_wrong: bool,
    /// Every test signature fails so.
    pub(super) tests_fail: Option<RvError>,
    /// The session that was last asked for a signature, by that order.
    pub(super) last: usize,
    /// How long one call of the module takes, and opening a session on top of its calls.
    pub(super) call_takes: Duration,
    pub(super) open_takes: Duration,
    /// Sessions of an earlier age are gone, and answer everything with `gone`.
    age: u64,
    gone: Option<RvError>,
    /// Sessions of this age that are open: the login ends with the last of them.
    alive: usize,
    /// Most sessions there may be, when there is a limit.
    pub(super) most_sessions: Option<usize>,
    /// The module takes the user for logged in until its last session is closed, although the
    /// HSM lost the login.
    pub(super) believes_login: bool,
    /// It hides the private key then.
    pub(super) hides_key: bool,
    /// What a signature answers when the user is not logged in, in place of the code for that.
    pub(super) no_login_answer: Option<RvError>,
    /// So many of the next sessions that are asked are told that the user is not logged in.
    pub(super) logged_in_late: usize,
    /// Sessions open now, and opened so far.
    pub(super) sessions: usize,
    pub(super) opened: usize,
    /// How often one was asked for, given or not.
    pub(super) openings: usize,
    pub(super) most_seen: usize,
    held: HashSet<Call>,
    /// Calls that hang now.
    pub(super) hanging: usize,
}

struct Inner {
    key: Ed25519KeyPair,
    state: Mutex<State>,
    changed: Condvar,
}

/// The HSM; a clone is the same one.
#[derive(Clone)]
pub(super) struct FakeHsm(Arc<Inner>);

pub(super) struct FakeSession {
    hsm: FakeHsm,
    /// Its place in the order in which they were opened, from 1.
    nth: usize,
    age: u64,
    stuck: Cell<bool>,
}

impl State {
    /// Every session is gone, and the login with them; what is asked of one answers `rv`.
    fn lose(&mut self, rv: RvError) {
        self.age += 1;
        self.gone = Some(rv);
        self.alive = 0;
        self.logged_in = false;
    }
}

impl FakeHsm {
    /// A message whose signatures are held back apart from the others'.
    pub(super) const TOKEN: &'static [u8] = b"token";
    /// A message that the HSM never signs, when it is told so ([`State::poison`]).
    pub(super) const POISON: &'static [u8] = b"poison";

    /// One token, `attenuo`, with one good key pair, `issuer` with the id 01.
    pub(super) fn new() -> Self {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let point = [&[0x04, 0x20], key.public_key().as_ref()].concat();
        let public = HashMap::from([
            (Field::EcParams, b"\x13\x0cedwards25519".to_vec()),
            (Field::EcPoint, point),
        ]);
        let private = HashMap::from([
            (Flag::Sign, true),
            (Flag::Sensitive, true),
            (Flag::Extractable, false),
            (Flag::AlwaysSensitive, true),
            (Flag::NeverExtractable, true),
            (Flag::Local, true),
            (Flag::AlwaysAuthenticate, false),
        ]);
        let object = |class, flags, bytes| Object {
            class,
            label: "issuer".into(),
            id: vec![1],
            edwards: Ok(()),
            flags,
            bytes,
            before_login: false,
        };
        let state = State {
            tokens: vec![(7, Ok(facts("attenuo", "s1")))],
            pin: uuid::Uuid::new_v4().simple().to_string(),
            objects: vec![
                object(Class::Private, private, HashMap::new()),
                object(Class::Public, HashMap::new(), public),
            ],
            ..State::default()
        };
        Self(Arc::new(Inner {
            key,
            state: Mutex::new(state),
            changed: Condvar::new(),
        }))
    }

    pub(super) fn state(&self) -> MutexGuard<'_, State> {
        // A failed assertion may have held it; sessions are closed after that.
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn public(&self) -> [u8; 32] {
        self.0.key.public_key().as_ref().try_into().unwrap()
    }

    /// The private key object, to change.
    pub(super) fn private(&self, change: impl FnOnce(&mut Object)) {
        change(&mut self.state().objects[0]);
    }

    /// The public key object, to change.
    pub(super) fn public_object(&self, change: impl FnOnce(&mut Object)) {
        change(&mut self.state().objects[1]);
    }

    /// So many calls of the module, one after the other.
    fn takes(&self, calls: u32) {
        let one = self.state().call_takes;
        std::thread::sleep(one * calls);
    }

    /// The HSM lost the login, and the module believes in it until its last session is closed.
    pub(super) fn lose_the_login_unnoticed(&self, hides_key: bool) {
        let mut state = self.state();
        (state.logged_in, state.believes_login) = (false, true);
        state.hides_key = hides_key;
    }

    /// Every session is closed by the token, and the login is gone.
    pub(super) fn lose_sessions(&self) {
        self.restart(RvError::SessionHandleInvalid);
    }

    /// The HSM is started again: every session is gone, and the module answers `rv` for them.
    pub(super) fn restart(&self, rv: RvError) {
        self.state().lose(rv);
    }

    /// Every `call` from now on hangs until [`FakeHsm::release`].
    pub(super) fn hold(&self, call: Call) {
        self.state().held.insert(call);
    }

    pub(super) fn release(&self, call: Call) {
        self.state().held.remove(&call);
        self.0.changed.notify_all();
    }

    /// The signatures that were asked for so far, and the sessions that were opened.
    pub(super) fn counted(&self) -> (usize, usize) {
        let state = self.state();
        (state.signed, state.opened)
    }

    /// Wait until `done`, at most ten seconds.
    pub(super) fn until(&self, what: &str, done: impl Fn(&State) -> bool) {
        for _ in 0..1000 {
            if done(&self.state()) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("never: {what}");
    }

    fn enter(&self, call: Call) -> MutexGuard<'_, State> {
        let mut state = self.state();
        if state.held.contains(&call) {
            state.hanging += 1;
            state = self
                .0
                .changed
                .wait_while(state, |s| s.held.contains(&call))
                .unwrap_or_else(PoisonError::into_inner);
            state.hanging -= 1;
        }
        state
    }
}

pub(super) fn facts(label: &str, serial: &str) -> Facts {
    Facts {
        label: label.into(),
        serial: serial.into(),
        ..Facts::default()
    }
}

impl Token for FakeHsm {
    type Session = FakeSession;

    fn slots(&self) -> Result<Vec<u64>, Fault> {
        self.takes(2);
        let state = self.enter(Call::Slots);
        Ok(state.tokens.iter().map(|(slot, _)| *slot).collect())
    }

    fn facts(&self, slot: u64) -> Result<Facts, Fault> {
        self.takes(1);
        let state = self.state();
        let token = state.tokens.iter().find(|(s, _)| *s == slot);
        token
            .map_or(Err(RvError::SlotIdInvalid), |(_, facts)| facts.clone())
            .map_err(|rv| Fault::new(rv, Function::GetTokenInfo))
    }

    fn open(&self, slot: u64) -> Result<FakeSession, Fault> {
        self.takes(1);
        let takes = self.state().open_takes;
        std::thread::sleep(takes);
        let mut state = self.state();
        assert_eq!(state.tokens[0].0, slot, "a session with another token");
        state.openings += 1;
        if let Some(rv) = state.open_fails {
            return Err(Fault::new(rv, Function::OpenSession));
        }
        if state
            .most_sessions
            .is_some_and(|most| state.sessions >= most)
        {
            return Err(Fault::new(RvError::SessionCount, Function::OpenSession));
        }
        state.sessions += 1;
        state.alive += 1;
        state.opened += 1;
        state.most_seen = state.most_seen.max(state.sessions);
        Ok(FakeSession {
            hsm: self.clone(),
            nth: state.opened,
            age: state.age,
            stuck: Cell::new(false),
        })
    }
}

impl FakeSession {
    fn enter(&self, call: Call, function: Function) -> Result<MutexGuard<'_, State>, Fault> {
        let state = self.hsm.enter(call);
        self.fresh(state, function)
    }

    fn fresh<'a>(
        &self,
        state: MutexGuard<'a, State>,
        function: Function,
    ) -> Result<MutexGuard<'a, State>, Fault> {
        if state.age == self.age {
            Ok(state)
        } else {
            let gone = state.gone.unwrap_or(RvError::SessionHandleInvalid);
            Err(Fault::new(gone, function))
        }
    }
}

impl Drop for FakeSession {
    fn drop(&mut self) {
        self.hsm.takes(1);
        let mut state = self.hsm.enter(Call::Close);
        state.sessions -= 1;
        if state.age == self.age {
            state.alive -= 1;
            // As the standard says of C_CloseSession.
            if state.alive == 0 {
                state.logged_in = false;
                state.believes_login = false;
            }
        }
    }
}

impl Session for FakeSession {
    type Object = usize;

    fn logged_in(&self) -> Result<bool, Fault> {
        self.hsm.takes(1);
        let mut state = self.fresh(self.hsm.state(), Function::GetSessionInfo)?;
        if state.logged_in_late > 0 {
            state.logged_in_late -= 1;
            return Ok(false);
        }
        Ok(state.logged_in || state.believes_login)
    }

    fn login(&self, pin: &str) -> Result<(), Fault> {
        self.hsm.takes(1);
        self.hsm.state().logins.push(pin.to_owned());
        let mut state = self.enter(Call::Login, Function::Login)?;
        if std::mem::take(&mut state.login_panics) {
            drop(state);
            panic!("the module lied");
        }
        let answer = match state.login_answers.pop_front() {
            Some(rv) => Err(rv),
            None if state.logged_in => Err(RvError::UserAlreadyLoggedIn),
            None if state.pin != pin => Err(RvError::PinIncorrect),
            None => Ok(()),
        };
        state.logged_in |= matches!(answer, Ok(()) | Err(RvError::UserAlreadyLoggedIn));
        answer.map_err(|rv| Fault::new(rv, Function::Login))
    }

    fn find(&self, class: Class, name: &KeyName) -> Result<Vec<usize>, Fault> {
        self.hsm.takes(3);
        let state = self.fresh(self.hsm.state(), Function::FindObjects)?;
        let shown = |o: &Object| match class {
            Class::Private => state.logged_in || (state.believes_login && !state.hides_key),
            Class::Public => !(o.before_login && state.logged_in),
        };
        let named = |o: &Object| {
            name.label.as_ref().is_none_or(|l| *l == o.label)
                && name.id.as_ref().is_none_or(|i| *i == o.id)
        };
        let all = state.objects.iter().enumerate();
        Ok(all
            .filter(|(_, o)| o.class == class && shown(o) && named(o))
            .map(|(i, _)| i)
            .collect())
    }

    fn flag(&self, object: usize, flag: Flag) -> Result<Option<bool>, Fault> {
        self.hsm.takes(3);
        let state = self.fresh(self.hsm.state(), Function::GetAttributeValue)?;
        Ok(state.objects[object].flags.get(&flag).copied())
    }

    fn bytes(&self, object: usize, field: Field) -> Result<Option<Vec<u8>>, Fault> {
        self.hsm.takes(3);
        let state = self.fresh(self.hsm.state(), Function::GetAttributeValue)?;
        let object = &state.objects[object];
        if field == Field::Id {
            return Ok(Some(object.id.clone()).filter(|id| !id.is_empty()));
        }
        Ok(object.bytes.get(&field).cloned())
    }

    fn edwards(&self, object: usize) -> Result<Result<(), String>, Fault> {
        self.hsm.takes(3);
        let state = self.fresh(self.hsm.state(), Function::GetAttributeValue)?;
        Ok(state.objects[object].edwards.clone())
    }

    fn sign(&self, _key: usize, message: &[u8]) -> Result<Vec<u8>, Fault> {
        self.hsm.takes(2);
        let answer = self.sign_now(message);
        if answer.is_err() && self.hsm.state().sticks {
            self.stuck.set(true);
        }
        answer
    }
}

impl FakeSession {
    fn sign_now(&self, message: &[u8]) -> Result<Vec<u8>, Fault> {
        let kid = Issuer::public_key_id(self.hsm.public());
        let test = message == Issuer::self_test_message(&kid);
        let call = if test {
            self.hsm.state().tests += 1;
            Call::Test
        } else {
            self.hsm.state().signed += 1;
            if message == FakeHsm::TOKEN {
                Call::SignToken
            } else {
                Call::Sign
            }
        };
        let mut state = self.enter(call, Function::SignInit)?;
        let failed = |rv| Err(Fault::new(rv, Function::Sign));
        if self.stuck.get() {
            return failed(RvError::OperationActive);
        }
        if let Some(rv) = state.poison.filter(|_| message == FakeHsm::POISON) {
            return failed(rv);
        }
        state.last = self.nth;
        let next = if test {
            let garbage = state.garbage.then_some(Sign::Garbage);
            state.tests_fail.map(Sign::Fails).or(garbage)
        } else {
            state.signs.pop_front()
        };
        let wrong = state.all_wrong || state.wrong.contains(&self.nth);
        let next = next.or(wrong.then_some(Sign::Garbage));
        match next {
            Some(Sign::Fails(rv)) => failed(rv),
            Some(Sign::LosesAll) => {
                state.lose(RvError::SessionHandleInvalid);
                failed(RvError::DeviceRemoved)
            }
            Some(Sign::Panics) => {
                drop(state);
                panic!("the module lied");
            }
            Some(Sign::Garbage) => Ok(vec![0; 64]),
            None if !state.logged_in => {
                failed(state.no_login_answer.unwrap_or(RvError::UserNotLoggedIn))
            }
            None => Ok(self.hsm.0.key.sign(message).as_ref().to_vec()),
        }
    }
}
