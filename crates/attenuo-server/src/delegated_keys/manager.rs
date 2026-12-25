//! The [`Manager`] of one tenant's delegated keys: see the [module](super).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::Context;
use attenuo_audit::{AuditError, AuditLog, AuditSink, DelegatedKeyRow, DelegatedKeys};
use attenuo_core::{Clock, Decision};
use attenuo_token::{DelegatedKey, Issuer, KeyCertificate};
use time::OffsetDateTime;

use super::known::{marked_from, Known};
use super::schedule::{Schedule, Times, MOST_IN_FORCE};
use super::{Gate, KeyStatus, ONLY_NODE};
use crate::cluster::{Leadership, Role, Scope};
use crate::config::{DelegatedKeyTimes, DELEGATED_KEY_LIFETIME_RANGE};
use crate::error::ApiError;
use crate::issuer_keys::{IssuerKeys, SharedKeys};
use crate::metrics::{DelegatedKeyStep, Metrics};
use crate::operators::AdminIdentity;
use crate::tenant::TenantStores;

/// The tool of a new key's audit record.
pub(crate) const TOOL: &str = "admin.keys.delegate";
/// The reason of a new key's audit record.
const REASON: &str = "token_key_certified";
/// The reason of the refusal of a key whose `kid` has a row with another certificate.
const CONFLICT: &str = "token_key_conflict";
/// The tool of a withdrawal's audit record.
pub(crate) const WITHDRAW_TOOL: &str = "admin.keys.withdraw";
/// The error code of a withdrawal that the store did not take.
pub(crate) const NOT_WITHDRAWN: &str = "delegated_keys_not_withdrawn";
/// The audit record's subject: the server itself. Under the reserved prefix `urn:attenuo:` and
/// not under `urn:attenuo:admin`, so it is neither a user's nor an operator's.
pub(crate) const SUBJECT: &str = "urn:attenuo:token-keys";

/// The pause after a failed try: the time for which a failed signature makes the next ones of
/// its class fail at once.
const FIRST_PAUSE: Duration = Duration::from_secs(2);
/// The longest pause.
const LAST_PAUSE: Duration = Duration::from_secs(60);
/// The shortest time between two keys made, so that a clock that keeps jumping does not make
/// one after another. In step with the clock no two come closer than several minutes.
const BETWEEN: Duration = Duration::from_secs(10);
/// For how long past its `verify_until` a certificate is kept in memory: a clock that is set
/// back by less finds it again. It verifies nothing meanwhile.
const KEPT_AFTER: i64 = 3_600;

/// What a [`Manager`] works with.
pub(crate) struct Parts {
    /// The tenant's handles on the stores. They say which tenant it is.
    pub(crate) stores: TenantStores,
    /// The tenant's keys in force. Their issuer signs with delegated keys only when `times` is
    /// there, and with the issuer key when it is not.
    pub(crate) keys: SharedKeys,
    pub(crate) leadership: Arc<Leadership>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) metrics: Arc<Metrics>,
    /// The times of the keys to make; `None` when the issuer key signs the tokens. Then no key
    /// is made, and those of a time before are trusted until theirs.
    pub(crate) times: Option<DelegatedKeyTimes>,
    /// The longest lifetime of a token or an approval.
    pub(crate) longest: time::Duration,
}

/// Makes, publishes, replaces and withdraws the delegated keys of one tenant.
///
/// Everything it knows is under one lock ([`Manager::lock`]), and whoever puts other token keys
/// in force holds it: a step that makes or changes keys, a withdrawal, a keys reload while it
/// swaps ([`Adopting`]). The one exception is the put back after a failed takeover, which no step
/// can run beside: the node does not serve then.
///
/// No key is certified under this lock, so none of them waits for that. A keys reload does ask
/// the key service while it holds it: on a leader on Postgres the digests in force, and the
/// ceiling of each issuer key it drops, are signed with the new key before the swap, and the
/// change of the audit signer waits for a checkpoint that is being stored. So a withdrawal that
/// comes in the last part of a keys reload waits for that part: for each of these signatures at
/// most the time one may take ([`attenuo_audit::SIGNING_BUDGET`]). An audit record at the bound of
/// unsigned ones waits as long once. A withdrawal that comes first waits for no signature but
/// that one.
pub(crate) struct Manager {
    parts: Parts,
    schedule: Schedule,
    state: Mutex<State>,
    /// Held for the whole of a step, the signature of the authority included, so that two of
    /// them do not each make a key. Taken before `state`.
    stepping: Mutex<()>,
    /// Whether the last try to make a key, to read the rows or to withdraw them failed.
    failing: AtomicBool,
    /// Whether no key signs only because the next one has to wait for room.
    waiting: AtomicBool,
    /// Whether this node took over and has not read the rows since: until then it trusts no key
    /// of before.
    unread: AtomicBool,
    gate: Gate,
    started: std::time::Instant,
}

/// A key this node made.
#[derive(Clone)]
struct Held {
    key: Arc<DelegatedKey>,
    certificate: KeyCertificate,
}

impl Held {
    fn times(&self) -> Times {
        Times::of(&self.certificate)
    }
}

/// A withdrawal that the store did not take.
struct Owed {
    who: AdminIdentity,
    /// The keys that were in force when it was asked for.
    in_force: Vec<String>,
    /// Whether it took a key out of memory.
    dropped: bool,
}

#[derive(Default)]
struct State {
    /// The (term, epoch) all of this is of. Another one starts with nothing.
    pair: Option<(u64, u64)>,
    /// Counts what makes a key that is being certified useless: a new term, a keys reload, a
    /// withdrawal.
    changes: u64,
    /// The withdrawal to make before anything else. No key is trusted, made or used before.
    owed: Option<Owed>,
    /// Whether the rows of the store were read.
    read: bool,
    /// The certificates in force, this node's own included.
    certificates: Vec<KeyCertificate>,
    /// Every row that was read or written in this term, until the store took a withdrawal.
    known: Known,
    signing: Option<Held>,
    /// The key that is published and does not sign yet.
    next: Option<Held>,
    /// No try before this (a time since the start), and the pause after the next failure.
    not_before: Duration,
    pause: Option<Duration>,
    /// Whether the log says that no key signs.
    said_none: bool,
}

impl State {
    /// Set the pause after a failure at `since`, twice as long as the one before, and answer it.
    fn wait_longer(&mut self, since: Duration) -> Duration {
        let pause = self.pause.unwrap_or(FIRST_PAUSE);
        self.not_before = since + pause;
        self.pause = Some((pause * 2).min(LAST_PAUSE));
        pause
    }

    /// The next step need not wait for a pause of before.
    fn at_once(&mut self) {
        self.not_before = Duration::ZERO;
        self.pause = None;
    }

    /// Nothing of the keys, and no pause: what a new term and a withdrawal start from. The rows
    /// that are known stay, for the store to mark them.
    fn clear(&mut self) {
        self.changes += 1;
        self.read = false;
        self.certificates.clear();
        self.signing = None;
        self.next = None;
        self.at_once();
    }
}

/// What is due at a step.
enum Plan {
    /// Nothing.
    Done,
    /// Something, after a pause.
    Later,
    Make(Due),
}

/// A key to make.
struct Due {
    first_use: i64,
    /// [`State::changes`] when it was planned.
    changes: u64,
    /// The name its certificate gives this node, and the epoch of its row.
    node: String,
    epoch: Option<u64>,
}

/// Why a step was not done.
#[derive(Debug, thiserror::Error)]
enum StepError {
    #[error("{1:#}")]
    Failed(DelegatedKeyStep, anyhow::Error),
    /// The record of a key cannot be sealed: the key of `[encryption]` cannot be used now.
    #[error("{0:#}")]
    NotSealed(anyhow::Error),
    /// The server ends.
    #[error("the server is shutting down")]
    Closed,
    /// The key was planned before a new term, a keys reload or a withdrawal.
    #[error("the keys were changed while this one was certified")]
    Overtaken,
    /// The term the step is of has ended ([`Leadership::may_change_memory`]).
    #[error("this node's term ended")]
    Ended,
}

impl StepError {
    fn at(step: DelegatedKeyStep) -> impl FnOnce(anyhow::Error) -> Self {
        move |e| Self::Failed(step, e)
    }

    /// Which step failed, of an error that is one of a step.
    fn step(&self) -> Option<DelegatedKeyStep> {
        match self {
            Self::Failed(step, _) => Some(*step),
            Self::NotSealed(_) => Some(DelegatedKeyStep::Record),
            Self::Closed | Self::Overtaken | Self::Ended => None,
        }
    }

    /// Whether a server starts without a first key for this: its rows cannot be read, or the
    /// record of the key cannot be sealed. A server starts without the key of `[encryption]` too
    /// (ADR-0040 section 4).
    fn lets_start(&self) -> bool {
        matches!(
            self,
            Self::Failed(DelegatedKeyStep::Read, _) | Self::NotSealed(_)
        )
    }
}

/// What a withdrawal did.
#[derive(Debug)]
pub(crate) struct Withdrawal {
    /// When it was made, by the clock of this server.
    pub(crate) asked_at: OffsetDateTime,
    /// The `kid`s of the keys that the store withdrew.
    pub(crate) withdrawn: Vec<String>,
    /// The `kid`s of the keys in force before, one hour back included; those known in memory
    /// when the rows could not be read.
    pub(crate) in_force: Vec<String>,
    /// Whether the rows could not be read before the withdrawal, as with a damaged one.
    pub(crate) read_failed: bool,
    /// The id of its audit record; `None` when it could not be written.
    pub(crate) audit_id: Option<uuid::Uuid>,
}

impl Withdrawal {
    /// What an answer says of a withdrawal that marked no row: the store goes by this server's
    /// clock, which may be wrong. `None` when it marked one.
    pub(crate) fn found_none(&self) -> Option<String> {
        self.withdrawn.is_empty().then(|| {
            format!(
                "no delegated token key was withdrawn: by this server's clock none was in force \
                 in the hour before {}. If there should have been one, look whether the clock is \
                 right and send this request again",
                shown(self.asked_at.unix_timestamp())
            )
        })
    }
}

impl Manager {
    pub(crate) fn new(parts: Parts) -> Self {
        let times = parts.times.unwrap_or_default();
        Self {
            schedule: Schedule::new(&times, parts.longest),
            parts,
            state: Mutex::default(),
            stepping: Mutex::default(),
            failing: AtomicBool::new(false),
            waiting: AtomicBool::new(false),
            unread: AtomicBool::new(false),
            gate: Gate::default(),
            started: std::time::Instant::now(),
        }
    }

    pub(super) fn gate(&self) -> &Gate {
        &self.gate
    }

    fn tenant(&self) -> &str {
        self.parts.stores.leases.tenant().as_str()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn stepping(&self) -> MutexGuard<'_, ()> {
        self.stepping.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> OffsetDateTime {
        self.parts.clock.now_utc()
    }

    /// The time since the start, which the pauses between tries go by.
    pub(super) fn since(&self) -> Duration {
        self.started.elapsed()
    }

    /// Have `time` gone by since the start.
    #[cfg(test)]
    pub(super) fn let_pass(&mut self, time: Duration) {
        self.started = self.started.checked_sub(time).unwrap();
    }

    /// Whether delegated keys sign the tokens.
    pub(super) fn delegates(&self) -> bool {
        self.parts.times.is_some()
    }

    pub(super) fn times(&self) -> Option<DelegatedKeyTimes> {
        self.parts.times
    }

    /// The (term, epoch) the work on this thread acts in: the one its scope names, and on the
    /// only node of a store always the same.
    fn pair(&self) -> Option<(u64, u64)> {
        if self.parts.leadership.is_single() {
            return self.parts.leadership.serving();
        }
        match Scope::current()? {
            Scope::Term { term, epoch } | Scope::Takeover { term, epoch, .. } => {
                Some((term, epoch))
            }
        }
    }

    /// Whether there is something for the thread to do from time to time. With the issuer key
    /// signing the tokens only what could not be done yet, and with a leader lease to take the
    /// keys of the time before out of memory once the node does not lead.
    pub(super) fn has_work(&self) -> bool {
        let state = self.lock();
        let may_lose_them = !self.parts.leadership.is_single();
        self.delegates()
            || state.owed.is_some()
            || (state.pair.is_some() && !state.read)
            || (may_lose_them && self.parts.keys.snapshot().has_delegated_keys())
    }

    /// Before the server serves: check the retired keys, trust the rows in force, make the first
    /// key, and sign with it. It is not published ahead, since nothing else could sign. A node
    /// with a leader lease checks the retired keys only: the rest is for its takeover
    /// ([`step_now`](Self::step_now)).
    ///
    /// Rows that cannot be read do not refuse the start (see the [module](super)): then there is
    /// no key. Neither does a first key that has to wait for room
    /// ([`Schedule::wait_for_room`]), nor one whose record cannot be sealed because the key of
    /// `[encryption]` cannot be used ([`StepError::lets_start`]).
    ///
    /// # Errors
    ///
    /// As [`check_retired_keys`](Self::check_retired_keys); times with which the JWK Set would
    /// be too long; the first key cannot be made: the authority does not certify it, or its
    /// record or its row cannot be written for another cause than those above.
    pub(super) fn start(&self) -> anyhow::Result<()> {
        self.check_retired_keys()?;
        let most = self.schedule.in_force();
        if self.delegates() && most > MOST_IN_FORCE {
            anyhow::bail!(
                "delegated_key_lifetime_seconds is too short for the lifetimes of the tokens and \
                 approvals: {most} keys would be in the JWKS at a time, and at most \
                 {MOST_IN_FORCE} may be. Raise it, or lower [issuer] max_ttl_seconds or \
                 [approvals] ttl_seconds"
            );
        }
        let Some(pair) = self.pair() else {
            return Ok(());
        };
        let _stepping = self.stepping();
        let started = self.step_in(pair, Duration::ZERO);
        let mut state = self.lock();
        if let Err(e) = started {
            if !e.lets_start() {
                anyhow::bail!("the first delegated token key: {e}");
            }
            self.failed(&mut state, Duration::ZERO, &e);
        }
        self.show(&mut state);
        Ok(())
    }

    /// Refuse a retired key of the config, or another version of the authority's key, that was a
    /// delegated one: such a key is trusted with no end, for tokens and for the audit log, and a
    /// delegated key is for a short time and for tokens only. Every row counts, whatever its
    /// state, the withdrawn ones above all.
    ///
    /// # Errors
    ///
    /// There is such a row, or the store cannot say.
    pub(crate) fn check_retired_keys(&self) -> anyhow::Result<()> {
        let keys = self.parts.keys.snapshot();
        if let Some(kid) = self.delegated_among(&keys)? {
            anyhow::bail!(
                "[issuer] {}: the key {kid} was a delegated token key of this \
                 server. Such a key is trusted for the time of its certificate only; take its \
                 file out of the list",
                keys.list_of(&kid)
            );
        }
        Ok(())
    }

    /// The first of the keys in `keys` that has a row: of all but the issuer key, those for the
    /// audit log only among them.
    pub(super) fn delegated_among(&self, keys: &IssuerKeys) -> anyhow::Result<Option<String>> {
        for kid in keys.all_kids().into_iter().skip(1) {
            let row = self.parts.stores.leases.delegated_key(&kid);
            let row = row.with_context(|| {
                format!("whether the retired key {kid} was a delegated token key")
            })?;
            if row.is_some() {
                return Ok(Some(kid));
            }
        }
        Ok(None)
    }

    /// One turn of the thread: a step in the term this node serves, or, when it serves none, the
    /// end of the keys it held ([`stand_down`](Self::stand_down)).
    pub(super) fn turn(&self) {
        match self.parts.leadership.serving() {
            None => self.stand_down(),
            Some(_) if self.parts.leadership.is_single() => self.step(self.since()),
            Some((term, epoch)) => {
                let scope = Some(Scope::Term { term, epoch });
                Scope::run(scope, || self.step(self.since()));
            }
        }
    }

    /// Do what is due now, in the scope of this thread, and wait for it: at a takeover, and
    /// after a keys reload or a withdrawal that left no key to sign with.
    pub(super) fn step_now(&self) {
        self.step(self.since());
    }

    /// Do what is due at this time. `since` counts from the start of the server and is not
    /// moved when the clock is set: the pauses between tries go by it.
    ///
    /// A step whose term has ended changes nothing, also when the node leads again by the time
    /// its turn comes: what is there then is of the new term.
    pub(crate) fn step(&self, since: Duration) {
        let Some(pair) = self.pair() else {
            return;
        };
        let _stepping = self.stepping();
        let done = self.step_in(pair, since);
        if matches!(done, Err(StepError::Ended)) {
            return;
        }
        let mut state = self.lock();
        if state.pair != Some(pair) {
            return;
        }
        match done {
            Ok(done) => {
                if done && self.failing.fetch_and(false, Ordering::Relaxed) {
                    tracing::info!("the delegated token keys are in order again");
                }
            }
            Err(e) => self.failed(&mut state, since, &e),
        }
        self.show(&mut state);
    }

    /// [`step`](Self::step). Whether nothing is left that is due.
    fn step_in(&self, pair: (u64, u64), since: Duration) -> Result<bool, StepError> {
        let plan = {
            let mut state = self.lock();
            self.goes_on()?;
            self.enter(&mut state, pair);
            self.plan(&mut state, since)?
        };
        let due = match plan {
            Plan::Done => return Ok(true),
            Plan::Later => return Ok(false),
            Plan::Make(due) => due,
        };
        // The authority is asked with no lock held that a request or a reload waits for: the
        // key service may take seconds, and a reload may be what replaces it.
        let certified = self.certify(&due);
        let mut state = self.lock();
        self.make(&mut state, &due, certified)?;
        state.pause = None;
        state.not_before = since + BETWEEN;
        Ok(true)
    }

    /// That the term of the work on this thread is the one served, or the one this node takes
    /// over now. Asked with the lock held, after every wait.
    fn goes_on(&self) -> Result<(), StepError> {
        let goes_on = self.parts.leadership.may_change_memory();
        goes_on.then_some(()).ok_or(StepError::Ended)
    }

    /// At the start of a takeover, before the node can serve the new term: forget the keys of an
    /// earlier one and have the keys in force trust none of them. Another leader may have
    /// withdrawn them, and whether it did stands in the rows, which are read later and may not be
    /// readable then.
    ///
    /// It does not wait for a step that waits for the authority. It does wait for the last part
    /// of a keys reload, and for a key that is being recorded and stored.
    ///
    /// # Errors
    ///
    /// The takeover has ended; the keys in force cannot be built without them.
    pub(super) fn begin_term(&self) -> anyhow::Result<()> {
        let Some(pair) = self.pair() else {
            return Ok(());
        };
        let mut state = self.lock();
        self.goes_on()?;
        self.forget(&mut state);
        state.pair = Some(pair);
        self.unread.store(true, Ordering::Relaxed);
        self.hold_none()?;
        Ok(())
    }

    /// Start with nothing when `pair` is another one than before: the keys of an earlier term
    /// sign no more, and other nodes may have made some or withdrawn some since.
    fn enter(&self, state: &mut State, pair: (u64, u64)) {
        if state.pair == Some(pair) {
            return;
        }
        self.forget(state);
        state.pair = Some(pair);
    }

    /// Drop everything that is of a term.
    fn forget(&self, state: &mut State) {
        if state.owed.take().is_some() {
            tracing::error!(
                "a withdrawal of the delegated token keys was not made before this node's term \
                 ended: whoever leads now trusts them; ask for it again"
            );
        }
        state.clear();
        state.known.clear();
        state.pair = None;
        state.said_none = false;
        self.failing.store(false, Ordering::Relaxed);
        self.waiting.store(false, Ordering::Relaxed);
    }

    /// What is due at this time, with all of it done that needs no signature of the authority.
    fn plan(&self, state: &mut State, since: Duration) -> Result<Plan, StepError> {
        let waits = since < state.not_before;
        if waits && (state.owed.is_some() || !state.read) {
            return Ok(Plan::Later);
        }
        if let Some(owed) = &state.owed {
            let kids = self.withdraw_rows(&state.known);
            let kids = kids.map_err(|e| StepError::at(DelegatedKeyStep::Withdraw)(e.into()))?;
            tracing::warn!(kids = ?kids, "the delegated token keys are withdrawn now");
            let args = withdrawal_args(&owed.in_force, None, Some(&kids));
            self.record_withdrawal(&owed.who, args, owed.dropped || !kids.is_empty());
            state.owed = None;
            state.known.clear();
        }
        if !state.read {
            // What is not known to have a row in force is not trusted, whatever the read says.
            self.hold_none()
                .map_err(StepError::at(DelegatedKeyStep::Publish))?;
            self.read_rows(state)?;
        }
        if !self.delegates() {
            return Ok(Plan::Done);
        }
        let now = self.now().unix_timestamp();
        let signing = state.signing.as_ref().map(Held::times);
        if let Some(next) = state.next.clone() {
            if Schedule::takes_over(signing, next.times(), now) {
                self.publish(&state.certificates, Some(&next))?;
                tracing::info!(
                    kid = %next.certificate.kid,
                    not_after = %shown(next.certificate.not_after),
                    "a new delegated key signs the tokens"
                );
                state.signing = Some(next);
                state.next = None;
            }
        }
        let authority = self.parts.keys.snapshot().issuer.key_id();
        let signing = state.signing.as_ref().map(Held::times);
        let next = state.next.as_ref().map(Held::times);
        let replaced = state
            .signing
            .as_ref()
            .is_some_and(|s| s.certificate.certified_by != authority);
        let mut first_use = self.schedule.due(signing, next, now);
        let in_turn = first_use.is_some() && signing.is_some_and(|s| s.sign_at(now));
        if replaced && first_use.is_none() {
            first_use = self.schedule.due_after_a_change(signing, next, now);
        }
        let Some(first_use) = first_use else {
            self.waiting.store(false, Ordering::Relaxed);
            return Ok(Plan::Done);
        };
        if waits {
            return Ok(Plan::Later);
        }
        let in_force: Vec<Times> = state.certificates.iter().map(Times::of).collect();
        let wait = self.schedule.wait_for_room(&in_force, now);
        if let Some(seconds) = wait.filter(|_| !in_turn) {
            if !self.waiting.fetch_or(true, Ordering::Relaxed) {
                tracing::error!(
                    listed = in_force.iter().filter(|k| now < k.verify_until).count(),
                    seconds,
                    "the next delegated token key has to wait: so many are in force that a server \
                     must have been started, or have taken over, over and over. Find out why; a \
                     withdrawal of the keys makes room at once"
                );
            }
            return Ok(Plan::Later);
        }
        self.waiting.store(false, Ordering::Relaxed);
        let epoch = state.pair.filter(|_| !self.parts.leadership.is_single());
        Ok(Plan::Make(Due {
            first_use,
            changes: state.changes,
            node: epoch.map_or(ONLY_NODE.to_owned(), |(_, epoch)| format!("leader-{epoch}")),
            epoch: epoch.map(|(_, epoch)| epoch),
        }))
    }

    /// Without the lead: drop the private keys and have the keys in force trust and use no
    /// delegated one. Nothing on a node that leads and does not serve yet, since its takeover
    /// may be under way, nor when there is nothing to drop.
    /// The next takeover reads the rows again.
    fn stand_down(&self) {
        let mut state = self.lock();
        let role = self.parts.leadership.state();
        let leads = |(term, epoch)| role.term == term && role.role == Role::Leader { epoch };
        if state.pair.is_some_and(leads) {
            return;
        }
        if state.pair.is_some() {
            self.forget(&mut state);
        }
        match self.hold_none() {
            Ok(false) => {}
            Ok(true) => tracing::info!("this node does not lead: it holds no delegated token key"),
            Err(error) => {
                tracing::error!(%error, "the delegated token keys of an ended term stay in memory");
            }
        }
        self.parts.metrics.delegated_keys(0, 0);
    }

    /// Have the keys in force trust and use no delegated one. Whether they did before.
    ///
    /// It only takes keys away, whatever the term, so it needs none
    /// ([`Leadership::hold_memory`]). Called with the state locked.
    fn hold_none(&self) -> anyhow::Result<bool> {
        self.parts.leadership.hold_memory(|c| {
            let current = self.parts.keys.snapshot();
            if !current.has_delegated_keys() {
                return Ok(false);
            }
            let new = self.assemble(&current, &[], None)?;
            self.parts.keys.swap(new, c);
            Ok(true)
        })
    }

    /// Note a failed step: the next try is after a pause that doubles. The log says so once,
    /// until a step goes well.
    fn failed(&self, state: &mut State, since: Duration, error: &StepError) {
        let Some(step) = error.step() else {
            return;
        };
        self.parts.metrics.delegated_key_failed(step);
        let pause_seconds = state.wait_longer(since).as_secs();
        if self.failing.fetch_or(true, Ordering::Relaxed) {
            tracing::debug!(step = step.label(), %error, pause_seconds, "it failed again");
        } else if step == DelegatedKeyStep::Withdraw {
            tracing::error!(
                %error,
                pause_seconds,
                "the delegated token keys are not withdrawn yet: none of them is trusted here, \
                 no key is made and no token is signed until they are (trying again)"
            );
        } else if step == DelegatedKeyStep::Read && !self.delegates() {
            tracing::error!(
                %error,
                pause_seconds,
                "the certificates of the delegated token keys of before cannot be read: none of \
                 them is trusted until they can (trying again)"
            );
        } else if step == DelegatedKeyStep::Read {
            tracing::error!(
                %error,
                pause_seconds,
                "the certificates of the delegated token keys cannot be read: none of them is \
                 trusted, no key is made and no token is signed until they can (trying again)"
            );
        } else {
            tracing::warn!(
                step = step.label(),
                %error,
                pause_seconds,
                "a delegated token key could not be made: the one in use, when there is one, signs \
                 until its end (trying again)"
            );
        }
    }

    /// Note a [`step`](Self::step) that panicked: it is made again after the pause of a failed
    /// one, since the authority may have been asked in it.
    pub(super) fn panicked(&self, since: Duration) {
        let pause_seconds = self.lock().wait_longer(since).as_secs();
        self.failing.store(true, Ordering::Relaxed);
        tracing::error!(
            pause_seconds,
            "the thread of the delegated token keys panicked (trying again)"
        );
    }

    /// Put what there is into the metrics, and say when no key signs, once.
    fn show(&self, state: &mut State) {
        let now = self.now();
        let keys = self.parts.keys.snapshot();
        let signing = signing_certificate(&keys, now);
        self.parts.metrics.delegated_keys(
            keys.certificates(now).len(),
            signing.map(|c| c.not_after).unwrap_or_default(),
        );
        let none = self.delegates() && signing.is_none();
        if none && !state.said_none {
            tracing::error!(
                "no delegated key signs: every request for a token is refused with \
                 signer_unavailable until there is one"
            );
        }
        state.said_none = none;
    }

    /// How the delegated keys are; `None` when the issuer key signs the tokens and nothing is
    /// wrong with the rows of the time before. A new leader that serves and has not read them yet
    /// is `failing` too: the read may be slow and never fail, and the tokens of those keys are
    /// refused meanwhile.
    pub(super) fn status(&self) -> Option<KeyStatus> {
        let failing = self.failing.load(Ordering::Relaxed);
        if !self.delegates() {
            let unread = self.unread.load(Ordering::Relaxed) && self.parts.leadership.is_serving();
            return (failing || unread).then_some(KeyStatus::Failing);
        }
        Some(if self.signs().is_some() {
            if failing {
                KeyStatus::Failing
            } else {
                KeyStatus::Ok
            }
        } else if self.waiting.load(Ordering::Relaxed) {
            KeyStatus::Waiting
        } else {
            KeyStatus::None
        })
    }

    /// The `kid` of the delegated key that signs now.
    pub(super) fn signs(&self) -> Option<String> {
        let keys = self.parts.keys.snapshot();
        signing_certificate(&keys, self.now()).map(|c| c.kid.clone())
    }

    /// Read the rows in force and trust those that [`admit`] lets through.
    fn read_rows(&self, state: &mut State) -> Result<(), StepError> {
        let now = self.now();
        let keys = self.parts.keys.snapshot();
        let (rows, certificates) = self
            .trusted_rows(&keys.issuer, now)
            .map_err(|e| StepError::at(DelegatedKeyStep::Read)(e.into()))?;
        if self.delegates() || !certificates.is_empty() {
            self.publish(&certificates, None)?;
        }
        self.know(state, &rows);
        if !rows.is_empty() {
            tracing::info!(
                rows = rows.len(),
                trusted = certificates.len(),
                "read the delegated token keys in force"
            );
        }
        state.certificates = certificates;
        state.read = true;
        self.unread.store(false, Ordering::Relaxed);
        Ok(())
    }

    /// Keep `rows` in mind for a withdrawal.
    fn know(&self, state: &mut State, rows: &[DelegatedKeyRow]) {
        let (now, since) = (self.now(), self.since());
        for row in rows {
            state.known.add(&row.kid, row.verify_until, now, since);
        }
    }

    /// The rows in force at `now`, and the certificates among them that `issuer`
    /// trusts ([`admit`]).
    fn trusted_rows(
        &self,
        issuer: &Issuer,
        now: OffsetDateTime,
    ) -> Result<(Vec<DelegatedKeyRow>, Vec<KeyCertificate>), AuditError> {
        let rows = self.parts.stores.leases.delegated_keys_in_force(now)?;
        let own = issuer.key_id();
        let changed = if rows.iter().all(|r| r.certified_by == own) {
            None
        } else {
            self.changed_at(issuer, now)
        };
        let certificates = admit(issuer, self.tenant(), &rows, changed);
        Ok((rows, certificates))
    }

    /// When the issuer key became the authority, as far as the rows can say: the earliest time
    /// of a certificate it signed, among all rows that were not withdrawn, or `now` before its
    /// first one. `None` when they cannot be read. A row that is past its time counts too: a
    /// time worked out from those in force alone would move on with them, and never bound
    /// anything.
    ///
    /// The key history of the authority will say it exactly, and takes the place of this. Until
    /// then an authority that was replaced and is used again counts from its first use, so what
    /// the one in between certified is refused a day after that.
    fn changed_at(&self, issuer: &Issuer, now: OffsetDateTime) -> Option<i64> {
        let ever = OffsetDateTime::UNIX_EPOCH;
        let rows = match self.parts.stores.leases.delegated_keys_in_force(ever) {
            Ok(rows) => rows,
            Err(error) => {
                tracing::error!(
                    %error,
                    "a row of the delegated token keys cannot be read, so it is not known since \
                     when the issuer key is in use: no certificate of a retired one is trusted"
                );
                return None;
            }
        };
        let own = issuer.key_id();
        let mut probe = issuer.without_delegated_keys();
        // They come by `not_before`: the first one that verifies is the earliest.
        let first = rows.iter().filter(|r| r.certified_by == own).find_map(|r| {
            let c = r.read_certificate().ok()?;
            let trusted = probe.trust_delegated_key(&c, self.tenant(), &[]);
            trusted.is_ok().then_some(c.not_before)
        });
        let now = now.unix_timestamp();
        Some(first.map_or(now, |first| first.min(now)))
    }

    /// Put the key of `certified` to use, as `due` says: the steps of the [module](super)'s
    /// table from the third on.
    fn make(
        &self,
        state: &mut State,
        due: &Due,
        certified: anyhow::Result<(DelegatedKey, KeyCertificate)>,
    ) -> Result<(), StepError> {
        let at = StepError::at;
        let first_use = due.first_use;
        // From here to the end of this function, nothing more once the server ends.
        let _open = self.gate.enter().ok_or(StepError::Closed)?;
        self.goes_on()?;
        if state.changes != due.changes {
            return Err(StepError::Overtaken);
        }
        let (key, certificate) = certified.map_err(at(DelegatedKeyStep::Certify))?;
        let authority = self.parts.keys.snapshot().issuer.key_id();
        if authority != certificate.certified_by {
            return Err(at(DelegatedKeyStep::Certify)(anyhow::anyhow!(
                "the issuer key changed to {authority} while the key was certified"
            )));
        }
        self.record(&certificate)?;
        self.insert(&certificate, due.epoch)
            .map_err(at(DelegatedKeyStep::Store))?;
        let held = Held {
            key: Arc::new(key),
            certificate: certificate.clone(),
        };
        // It has a row: every later change of keys lists it, whatever becomes of this one.
        let (now, since) = (self.now(), self.since());
        let known = &mut state.known;
        known.add(&certificate.kid, certificate.verify_until, now, since);
        let gone = now.unix_timestamp() - KEPT_AFTER;
        state.certificates.retain(|c| c.verify_until > gone);
        state.certificates.push(certificate);
        let now = self.now().unix_timestamp();
        let at_once = now >= first_use;
        let signs = if at_once {
            Some(&held)
        } else {
            state.signing.as_ref()
        };
        self.publish(&state.certificates, signs)?;
        let c = &held.certificate;
        tracing::info!(
            kid = %c.kid,
            certified_by = %c.certified_by,
            first_use = %shown(first_use),
            not_after = %shown(c.not_after),
            verify_until = %shown(c.verify_until),
            "a new delegated token key is published"
        );
        if at_once {
            tracing::info!(kid = %c.kid, "it signs at once: no other key could");
            state.signing = Some(held);
            state.next = None;
        } else {
            let ahead = self.publish_ahead().whole_seconds();
            if first_use - now < ahead {
                tracing::warn!(
                    kid = %c.kid,
                    seconds = first_use - now,
                    wanted = ahead,
                    "it was made late: a verifier that keeps the JWKS for longer than this may \
                     refuse its first tokens until it reads the JWKS again"
                );
            }
            state.next = Some(held);
        }
        Ok(())
    }

    /// A new key and the authority's certificate for it, which was checked
    /// ([`Issuer::certify`]).
    fn certify(&self, due: &Due) -> anyhow::Result<(DelegatedKey, KeyCertificate)> {
        let times = self.schedule.key_used_from(due.first_use);
        let key = DelegatedKey::generate()?;
        let time = |t| OffsetDateTime::from_unix_timestamp(t).context("a time out of range");
        let certificate = self.parts.keys.snapshot().issuer.certify(
            &key,
            self.tenant(),
            &due.node,
            time(times.not_before)?,
            time(times.not_after)?,
            time(times.verify_until)?,
        )?;
        Ok((key, certificate))
    }

    /// The audit record of a key, written before anybody else hears of it. Its arguments are the
    /// certificate, signature included, so the digest in the record names the very certificate
    /// that the table holds and the published list shows.
    fn record(&self, certificate: &KeyCertificate) -> Result<(), StepError> {
        let arguments = serde_json::to_value(certificate)
            .map_err(|e| StepError::at(DelegatedKeyStep::Record)(e.into()))?;
        let done = self.append(Decision::Allow, REASON, arguments);
        done.map_err(|e| {
            if e.is_key_unusable() {
                StepError::NotSealed(e.into())
            } else {
                StepError::at(DelegatedKeyStep::Record)(e.into())
            }
        })
    }

    fn append(
        &self,
        decision: Decision,
        reason: &str,
        arguments: serde_json::Value,
    ) -> Result<(), AuditError> {
        let mut record = crate::routes::admin_record(
            &AdminIdentity::legacy(),
            TOOL,
            decision,
            reason,
            Vec::new(),
            arguments,
            self.now(),
        );
        record.originating_subject = SUBJECT.to_owned();
        self.parts
            .metrics
            .time_audit_append(|| AuditSink::append(&*self.parts.stores.audit, record))?;
        Ok(())
    }

    /// Store the row of `certificate`.
    ///
    /// The store answers `false` for every `kid` it has a row of, and an error may come after
    /// the row was written. So the row is read back: with this very certificate it is the row
    /// that was to be written, and with another one the key is refused, and the refusal
    /// recorded, since two keys cannot have one `kid`.
    fn insert(&self, certificate: &KeyCertificate, epoch: Option<u64>) -> anyhow::Result<()> {
        let leases = &self.parts.stores.leases;
        let row = DelegatedKeyRow::new(leases.tenant(), certificate, epoch, self.now())?;
        let inserted = leases.insert_delegated_key(&row);
        if matches!(inserted, Ok(true)) {
            return Ok(());
        }
        let found = leases.delegated_key(&row.kid);
        let there = match (inserted, found) {
            (_, Ok(Some(there))) => there,
            // The row was not written, or nobody knows: the first error says why.
            (Err(e), _) | (Ok(_), Err(e)) => return Err(e.into()),
            (Ok(_), Ok(None)) => anyhow::bail!(
                "the store answered that it holds a delegated key {}, and it has none",
                row.kid
            ),
        };
        if there.certificate == row.certificate && there.withdrawn_at.is_none() {
            tracing::warn!(kid = %row.kid, "the row of the new key was there already");
            return Ok(());
        }
        let arguments = serde_json::json!({
            "certificate": certificate,
            "stored_certificate": there.certificate,
            "withdrawn": there.withdrawn_at.is_some(),
        });
        if let Err(error) = self.append(Decision::Deny, CONFLICT, arguments) {
            tracing::error!(%error, kid = %row.kid, "the refusal of a key was not recorded");
        }
        anyhow::bail!(
            "the store holds another certificate for the key {}, or a withdrawn one: the new key \
             is not used",
            row.kid
        )
    }

    /// Put a new set of token keys in force: every key of `certificates`, and `signs` to sign
    /// with.
    fn publish(
        &self,
        certificates: &[KeyCertificate],
        signs: Option<&Held>,
    ) -> Result<(), StepError> {
        let at = StepError::at;
        let new = self
            .assemble(&self.parts.keys.snapshot(), certificates, signs)
            .map_err(at(DelegatedKeyStep::Publish))?;
        self.parts
            .leadership
            .change_memory(|c| self.parts.keys.swap(new, c))
            // The only thing it is refused for.
            .map_err(|_| StepError::Ended)?;
        Ok(())
    }

    /// The keys of `base` with every key of `certificates`, and `signs` to sign with. The issuer
    /// is built anew, since an issuer keeps every delegated key it was given.
    fn assemble(
        &self,
        base: &IssuerKeys,
        certificates: &[KeyCertificate],
        signs: Option<&Held>,
    ) -> anyhow::Result<IssuerKeys> {
        let now = self.now();
        let mut issuer = base.issuer.without_delegated_keys();
        if self.delegates() {
            // An issuer read from the files says nothing of who signs the tokens.
            issuer = issuer.with_delegated_tokens();
        }
        let earlier = issuer.previous_public_keys();
        for certificate in certificates {
            issuer.trust_delegated_key(certificate, self.tenant(), &earlier)?;
        }
        // A key outside its times stays listed and signs nothing.
        if let Some(held) = signs.filter(|h| h.times().sign_at(now.unix_timestamp())) {
            // One that an earlier authority certified goes on after a change of the authority.
            // A new one is always of the authority in force ([`make`](Self::make)).
            let key = Arc::clone(&held.key);
            issuer.keep_delegated_key(key, &held.certificate, self.tenant(), &earlier, now)?;
        }
        Ok(IssuerKeys::new(issuer)?
            .with_paths(base.paths().clone())
            .with_max_ttl(base.max_ttl())
            .with_certificates(certificates.to_vec(), self.publish_ahead()))
    }

    fn publish_ahead(&self) -> time::Duration {
        self.parts.times.unwrap_or_default().publish_ahead()
    }

    /// Withdraw every delegated key of the tenant, for a private half that somebody else may
    /// know: nothing of them is trusted once this returns, whatever it returns. The next step
    /// makes a new key.
    ///
    /// They go out of memory first, before anything that can fail. Then the rows in force are
    /// read, those that ended within the hour included, which are the ones the store marks; one
    /// that cannot be read does not stop the withdrawal. Then the store withdraws them, and with
    /// them every row this node had in this term, also when none of them is in force by a clock
    /// that is wrong now ([`Known`]). Then the record is written. The withdrawal stands when it
    /// cannot be recorded, as every action that only takes trust away does (it is logged and
    /// counted). With `record_first`, for a caller whose rights are a tenant's, the record comes
    /// first and has to succeed.
    ///
    /// A withdrawal that the store does not take is owed: no key is trusted, made or used here
    /// until it is made, which every step tries first.
    ///
    /// # Errors
    ///
    /// `503 not_leader` when the work on this thread may not act now; with `record_first`, that
    /// the record cannot be written: nothing changed then. `503`
    /// `delegated_keys_not_withdrawn` when the store did not take it.
    pub(super) fn withdraw(
        &self,
        who: &AdminIdentity,
        record_first: bool,
    ) -> Result<Withdrawal, ApiError> {
        self.parts.leadership.may_change()?;
        let mut state = self.lock();
        // Once more: the term may have ended during the wait.
        self.parts.leadership.may_change()?;
        if let Some(pair) = self.pair() {
            self.enter(&mut state, pair);
        }
        let in_memory = |state: &State| {
            state
                .certificates
                .iter()
                .map(|c| c.kid.clone())
                .collect::<Vec<_>>()
        };
        let now = self.now();
        let since = self.since();
        let from = marked_from(state.known.withdraw_at(now, since));
        let read = |state: &State, in_memory: Vec<String>| {
            let rows = self.parts.stores.leases.delegated_keys_in_force(from);
            let (kids, failed) = match rows {
                Ok(rows) => (rows.into_iter().map(|r| r.kid).collect(), false),
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "the rows cannot be read: they are withdrawn all the same"
                    );
                    (in_memory, true)
                }
            };
            (state.known.and(kids, since), failed)
        };
        let mut before = None;
        let mut audit_id = None;
        if record_first {
            let (in_force, read_failed) = read(&state, in_memory(&state));
            let args = withdrawal_args(&in_force, Some(read_failed), None);
            let record = withdrawal_record(who, args, now);
            audit_id = Some(record.id);
            self.parts
                .metrics
                .time_audit_append(|| AuditSink::append(&*self.parts.stores.audit, record))?;
            before = Some((in_force, read_failed));
        }
        let in_memory = in_memory(&state);
        state.clear();
        self.waiting.store(false, Ordering::Relaxed);
        let mut dropped = state.owed.as_ref().is_some_and(|owed| owed.dropped);
        if self.parts.keys.snapshot().has_delegated_keys() {
            self.publish(&[], None).map_err(|e| match e {
                StepError::Ended => AuditError::NotLeader { epoch: None }.into(),
                e => ApiError::internal(e.to_string()),
            })?;
            dropped = true;
        }
        let (in_force, read_failed) = before.unwrap_or_else(|| read(&state, in_memory));
        let withdrawn = match self.withdraw_rows(&state.known) {
            Ok(kids) => kids,
            Err(e @ AuditError::NotLeader { .. }) => return Err(e.into()),
            Err(e) => {
                let e = StepError::at(DelegatedKeyStep::Withdraw)(e.into());
                self.failed(&mut state, self.since(), &e);
                self.show(&mut state);
                state.owed = Some(Owed {
                    who: who.clone(),
                    in_force,
                    dropped,
                });
                return Err(ApiError::new(
                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    "temporarily_unavailable",
                    format!(
                        "the store did not take the withdrawal of the delegated token keys \
                         ({e}). This server trusts none of them from now on, signs no token, and \
                         tries again by itself. After a restart, or on another node, they are \
                         trusted again: send this request again until it is answered 200"
                    ),
                )
                .with_code(NOT_WITHDRAWN)
                .with_retry_after(FIRST_PAUSE.as_secs()));
            }
        };
        state.owed = None;
        state.known.clear();
        self.failing.store(false, Ordering::Relaxed);
        self.unread.store(false, Ordering::Relaxed);
        tracing::warn!(
            withdrawn = ?withdrawn,
            in_force = ?in_force,
            read_failed,
            "the delegated token keys were withdrawn"
        );
        if !record_first {
            let args = withdrawal_args(&in_force, Some(read_failed), Some(&withdrawn));
            audit_id = self.record_withdrawal(who, args, dropped || !withdrawn.is_empty());
        }
        self.show(&mut state);
        Ok(Withdrawal {
            asked_at: now,
            withdrawn,
            in_force,
            read_failed,
            audit_id,
        })
    }

    /// Have the store withdraw the rows in force and those of `known`.
    fn withdraw_rows(&self, known: &Known) -> Result<Vec<String>, AuditError> {
        let at = known.withdraw_at(self.now(), self.since());
        self.parts.stores.leases.withdraw_delegated_keys(at)
    }

    /// The record of a withdrawal that was made. One that took a key away (`took`) may use the
    /// checkpoint slack: the key service that signs the checkpoints may be away, which is a time
    /// to withdraw keys in too. One that found nothing to take is appended as any other record,
    /// as with a keys reload that changed nothing.
    fn record_withdrawal(
        &self,
        who: &AdminIdentity,
        arguments: serde_json::Value,
        took: bool,
    ) -> Option<uuid::Uuid> {
        let record = withdrawal_record(who, arguments.clone(), self.now());
        let (id, logged) = (
            record.id,
            serde_json::to_string(&record).unwrap_or_default(),
        );
        let metrics = &self.parts.metrics;
        let appended = metrics.time_audit_append(|| {
            let audit = &self.parts.stores.audit;
            if took {
                audit.append_with_slack(record)
            } else {
                AuditSink::append(&**audit, record)
            }
        });
        if let Err(e) = appended {
            crate::routes::log_unaudited(metrics, who, WITHDRAW_TOOL, &arguments, &logged, &e);
            return None;
        }
        Some(id)
    }

    /// Hold the keys for a keys reload, from before it judges the new ones until it swapped
    /// them. Nothing else changes them meanwhile.
    pub(super) fn adopting(&self) -> Adopting<'_> {
        Adopting {
            manager: self,
            state: self.lock(),
            after: None,
        }
    }
}

/// Why a keys reload was refused for its delegated keys.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AdoptError {
    /// A retired key of the new set was a delegated key: this one, of this list of `[issuer]`.
    #[error("the key `{0}` was a delegated token key")]
    Delegated(String, &'static str),
    #[error("{0:#}")]
    Failed(anyhow::Error),
}

/// The delegated keys that a keys reload keeps ([`Manager::adopting`]): [`keys`](Self::keys)
/// makes the set to put in force, and [`done`](Self::done) says that it is. Dropped without
/// that, nothing changed.
pub(crate) struct Adopting<'m> {
    manager: &'m Manager,
    state: MutexGuard<'m, State>,
    after: Option<After>,
}

/// What [`State`] is once the reload is in force.
struct After {
    read: bool,
    /// The rows that were read for it.
    rows: Vec<DelegatedKeyRow>,
    certificates: Vec<KeyCertificate>,
    signing: Option<Held>,
    next: Option<Held>,
}

impl Adopting<'_> {
    /// The keys of `new`, read from the files, with the delegated keys that are still trusted
    /// under them: those that the new authority certified, or a retired key that `new` lists. A
    /// key in use goes on, and the one that was to come next only if the new authority
    /// certified it. At a takeover, and while a withdrawal is owed, there are none.
    ///
    /// The rows are read again, since the retired keys may be others now. When they cannot be
    /// read, what this node knows of them is taken, which is all of them once it read them: a
    /// reload is the way to put a key right and must not need more of the store than before.
    ///
    /// # Errors
    ///
    /// A retired key of `new` that was a delegated one; the store cannot say whether one was.
    pub(crate) fn keys(&mut self, new: IssuerKeys) -> Result<IssuerKeys, AdoptError> {
        let m = self.manager;
        let kid = m.delegated_among(&new).map_err(AdoptError::Failed)?;
        if let Some(kid) = kid {
            let list = new.list_of(&kid);
            return Err(AdoptError::Delegated(kid, list));
        }
        let after = if super::in_takeover() || self.state.owed.is_some() {
            After {
                read: false,
                rows: Vec::new(),
                certificates: Vec::new(),
                signing: None,
                next: None,
            }
        } else {
            self.kept(&new)
        };
        let (certificates, signing) = (&after.certificates, after.signing.as_ref());
        let keys = if m.delegates() || !certificates.is_empty() {
            m.assemble(&new, certificates, signing)
        } else {
            Ok(new)
        };
        self.after = Some(after);
        keys.map_err(AdoptError::Failed)
    }

    fn kept(&self, new: &IssuerKeys) -> After {
        let (m, now) = (self.manager, self.manager.now());
        let (read, rows, certificates) = match m.trusted_rows(&new.issuer, now) {
            Ok((rows, certificates)) => (true, rows, certificates),
            Err(error) => {
                tracing::warn!(
                    %error,
                    "keys reload: the rows of the delegated token keys cannot be read; those this \
                     node knows are taken"
                );
                let tenant = m.parts.stores.leases.tenant();
                let row = |c| DelegatedKeyRow::new(tenant, c, None, now).ok();
                let rows: Vec<_> = self.state.certificates.iter().filter_map(row).collect();
                // Each was admitted before under the issuer keys of then, so for one of a retired
                // key the change is no later than now.
                let changed = Some(now.unix_timestamp());
                let trusted = admit(&new.issuer, m.tenant(), &rows, changed);
                (self.state.read, Vec::new(), trusted)
            }
        };
        let trusted = |h: &&Held| certificates.contains(&h.certificate);
        let signing = self.state.signing.as_ref().filter(trusted).cloned();
        let own = new.issuer.key_id();
        let next = self.state.next.as_ref().filter(trusted);
        let next = next.filter(|h| h.certificate.certified_by == own).cloned();
        After {
            read,
            rows,
            certificates,
            signing,
            next,
        }
    }

    /// The set that [`keys`](Self::keys) made is in force. Whether no delegated key signs now
    /// though one should: a step is due then ([`Manager::step_now`]).
    pub(crate) fn done(mut self) -> bool {
        let Some(after) = self.after.take() else {
            return false;
        };
        let state = &mut *self.state;
        state.changes += 1;
        state.read = after.read;
        if after.read {
            self.manager.unread.store(false, Ordering::Relaxed);
        }
        self.manager.know(state, &after.rows);
        state.certificates = after.certificates;
        state.signing = after.signing;
        state.next = after.next;
        state.at_once();
        self.manager.show(state);
        self.manager.delegates() && self.manager.signs().is_none()
    }
}

/// The arguments of a withdrawal's record: the `kid`s that were in force, whether they could not
/// be read, and those the store withdrew. What is not known when it is written is left out.
fn withdrawal_args(
    in_force: &[String],
    read_failed: Option<bool>,
    withdrawn: Option<&[String]>,
) -> serde_json::Value {
    let mut args = serde_json::json!({ "in_force": in_force });
    if let Some(read_failed) = read_failed {
        args["read_failed"] = read_failed.into();
    }
    if let Some(withdrawn) = withdrawn {
        args["withdrawn"] = withdrawn.into();
    }
    args
}

fn withdrawal_record(
    who: &AdminIdentity,
    arguments: serde_json::Value,
    now: OffsetDateTime,
) -> attenuo_core::DecisionRecord {
    crate::routes::admin_record(
        who,
        WITHDRAW_TOOL,
        Decision::Allow,
        crate::routes::REASON_ADMIN_ACTION,
        Vec::new(),
        arguments,
        now,
    )
}

/// The certificate of the delegated key that signs at `now`, if one does.
fn signing_certificate(keys: &IssuerKeys, now: OffsetDateTime) -> Option<&KeyCertificate> {
    let kid = keys.issuer.token_key_id()?;
    keys.certificates(now)
        .into_iter()
        .find(|c| c.kid == kid && Times::of(c).sign_at(now.unix_timestamp()))
}

/// `seconds` as a date, for the log.
fn shown(seconds: i64) -> String {
    OffsetDateTime::from_unix_timestamp(seconds)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| seconds.to_string())
}

/// The certificates of `rows` that `issuer` trusts for the tokens of `tenant`. The store does not
/// check a signature, so each is checked here: it must be signed by the authority, or by a
/// retired key `issuer` still trusts, and be for this issuer and tenant.
///
/// A certificate of a retired authority must also not reach past `changed`, the time from which
/// the authority in force was used, by more than one key lifetime, the longest there may be:
/// whoever kept the old authority cannot have new keys certified by it for as long as its file
/// stays in the config. Without that time none of them is trusted.
///
/// What is left out is named in the log. Its tokens are refused, and every other key goes on.
fn admit(
    issuer: &Issuer,
    tenant: &str,
    rows: &[DelegatedKeyRow],
    changed: Option<i64>,
) -> Vec<KeyCertificate> {
    let own = issuer.key_id();
    let earlier = issuer.previous_public_keys();
    let retired: Vec<String> = earlier.iter().map(|k| Issuer::public_key_id(*k)).collect();
    let mut probe = issuer.without_delegated_keys();
    let latest = changed.map(|t| t + longest_key_lifetime());
    let mut admitted = Vec::new();
    for row in rows {
        if row.certified_by != own {
            if !retired.contains(&row.certified_by) {
                tracing::warn!(
                    kid = %row.kid,
                    certified_by = %row.certified_by,
                    "a delegated token key is not trusted: the issuer key that certified it is \
                     not among the keys of [issuer]"
                );
                continue;
            }
            if latest.is_none_or(|latest| row.not_after > latest) {
                tracing::error!(
                    kid = %row.kid,
                    certified_by = %row.certified_by,
                    not_after = %shown(row.not_after),
                    "a delegated token key is not trusted: a retired issuer key certified it \
                     for a time too long after the issuer key was changed"
                );
                continue;
            }
        }
        admitted.extend(checked(&mut probe, row, tenant, &earlier));
    }
    admitted
}

/// The certificate of `row`, once `probe` trusts it.
fn checked(
    probe: &mut Issuer,
    row: &DelegatedKeyRow,
    tenant: &str,
    earlier: &[[u8; 32]],
) -> Option<KeyCertificate> {
    let trusted = row.read_certificate().map_err(anyhow::Error::from);
    let trusted = trusted.and_then(|c| {
        probe.trust_delegated_key(&c, tenant, earlier)?;
        Ok(c)
    });
    trusted
        .inspect_err(|error| {
            tracing::error!(
                kid = %row.kid,
                certified_by = %row.certified_by,
                error = %format!("{error:#}"),
                "a row of the delegated token keys is not trusted, and neither is what its key \
                 signed"
            );
        })
        .ok()
}

fn longest_key_lifetime() -> i64 {
    i64::try_from(DELEGATED_KEY_LIFETIME_RANGE.1).unwrap_or(i64::MAX)
}
