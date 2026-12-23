//! An HSM in memory in place of a module, for what a real one cannot be made to do: answer with
//! a chosen error, hang, panic, give odd attributes, lose its sessions. It counts the logins.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use cryptoki::context::Function;
use cryptoki::error::RvError;
use ring::signature::{Ed25519KeyPair, KeyPair as _};

use super::fault::Fault;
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

/// The calls that can be held back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Call {
    Slots,
    Login,
    Sign,
    /// A signature of [`FakeHsm::TOKEN`].
    SignToken,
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
    /// Signatures asked for.
    pub(super) signed: usize,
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
    /// So many of the next sessions that are asked are told that the user is not logged in.
    pub(super) logged_in_late: usize,
    /// Sessions open now, and opened so far.
    pub(super) sessions: usize,
    pub(super) opened: usize,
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
    age: u64,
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

    /// One token, `attenuo`, with one good key pair, `issuer` with the id 01.
    pub(super) fn new() -> Self {
        let rng = ring::rand::SystemRandom::new();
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
        let state = self.enter(Call::Slots);
        Ok(state.tokens.iter().map(|(slot, _)| *slot).collect())
    }

    fn facts(&self, slot: u64) -> Result<Facts, Fault> {
        let state = self.state();
        let token = state.tokens.iter().find(|(s, _)| *s == slot);
        token
            .map_or(Err(RvError::SlotIdInvalid), |(_, facts)| facts.clone())
            .map_err(|rv| Fault::new(rv, Function::GetTokenInfo))
    }

    fn open(&self, slot: u64) -> Result<FakeSession, Fault> {
        let mut state = self.state();
        assert_eq!(state.tokens[0].0, slot, "a session with another token");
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
        Ok(FakeSession {
            hsm: self.clone(),
            age: state.age,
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
        let mut state = self.fresh(self.hsm.state(), Function::GetSessionInfo)?;
        if state.logged_in_late > 0 {
            state.logged_in_late -= 1;
            return Ok(false);
        }
        Ok(state.logged_in || state.believes_login)
    }

    fn login(&self, pin: &str) -> Result<(), Fault> {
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
        let state = self.fresh(self.hsm.state(), Function::FindObjects)?;
        let shown = |o: &Object| match class {
            Class::Private => state.logged_in || state.believes_login,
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
        let state = self.fresh(self.hsm.state(), Function::GetAttributeValue)?;
        Ok(state.objects[object].flags.get(&flag).copied())
    }

    fn bytes(&self, object: usize, field: Field) -> Result<Option<Vec<u8>>, Fault> {
        let state = self.fresh(self.hsm.state(), Function::GetAttributeValue)?;
        let object = &state.objects[object];
        if field == Field::Id {
            return Ok(Some(object.id.clone()).filter(|id| !id.is_empty()));
        }
        Ok(object.bytes.get(&field).cloned())
    }

    fn edwards(&self, object: usize) -> Result<Result<(), String>, Fault> {
        let state = self.fresh(self.hsm.state(), Function::GetAttributeValue)?;
        Ok(state.objects[object].edwards.clone())
    }

    fn sign(&self, _key: usize, message: &[u8]) -> Result<Vec<u8>, Fault> {
        self.hsm.state().signed += 1;
        let call = if message == FakeHsm::TOKEN {
            Call::SignToken
        } else {
            Call::Sign
        };
        let mut state = self.enter(call, Function::SignInit)?;
        let failed = |rv| Err(Fault::new(rv, Function::Sign));
        match state.signs.pop_front() {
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
            None if !state.logged_in => failed(RvError::UserNotLoggedIn),
            None => Ok(self.hsm.0.key.sign(message).as_ref().to_vec()),
        }
    }
}
