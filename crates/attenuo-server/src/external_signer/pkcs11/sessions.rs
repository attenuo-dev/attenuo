//! The sessions of a pool, and which of them the HSM still knows.
//!
//! After a signature that failed in a way that may pass, nobody knows what happened: the HSM
//! was started again and every session is gone, whatever code the module answers with, or it
//! was that one message, or that moment. So the other sessions are *doubted* and kept. What
//! decides is a test signature, of a message of the server's own, first on the session that
//! failed:
//!
//! - It is good. Then the HSM was not started again, and no session is doubted any more. None
//!   was opened, and whoever sends a message that the HSM never signs costs it one test
//!   signature for each failure.
//! - It fails too. Then that session is *dead*, a new one is opened in its place, and another
//!   is tested: first the oldest, since its good answer speaks for the younger ones too, and
//!   then the youngest, since its bad one speaks for the older ones.
//!
//! A good signature that somebody asked for says the same as a good test. A message that was
//! refused for its size says nothing: each session is what it was, and none is tested for it.
//! Only a module that was seen to leave the operation open after that, against the standard,
//! costs a test and a new session each time.
//!
//! A signature that does not verify under the key speaks against its own session alone: that
//! one is tested, and replaced when it fails or gives a second such signature.
//!
//! Nothing here calls the module or waits. [`super::workers`] does what this decides.

use std::time::{Duration, Instant};

use attenuo_token::{SignerError, SignerErrorKind};

/// Most sessions that are opened at the same time, and only one until the first is there: that
/// one may have to log in, and shows whether the HSM is back. Two, so that a module that hangs
/// or an HSM that is slow with one does not hold up the others, while an HSM that signs has at
/// most two sessions more than it was given, and two threads' worth of work, on top.
pub(super) const MAX_OPENING: usize = 2;
/// After a session could not be opened while others sign, the next is tried only so much later:
/// an HSM that has no more to give is not asked for one with every signature.
pub(super) const OPEN_PAUSE: Duration = Duration::from_secs(5);
/// The same when none signs and somebody waits: short, since that signature needs it, and long
/// enough that an HSM that comes back is not met by a flood of openings and logins, however fast
/// each of them fails.
pub(super) const RETRY_PAUSE: Duration = Duration::from_millis(100);
/// How long nothing has to work before the old sessions are closed for the sake of a new login,
/// when the module does not say that it is the login that is gone. An HSM that is only in
/// trouble for a moment keeps its sessions, and needs no login after it. Less than the core's
/// fail-fast window, so that the first signature after one finds it over.
pub(super) const NOTHING_WORKS: Duration = Duration::from_secs(1);

/// Why there is no new session.
#[derive(Debug, Clone)]
pub(super) struct NotOpened {
    pub(super) error: SignerError,
    /// The HSM gives no more sessions.
    pub(super) full: bool,
    /// The module says that the user is logged in, and the new session shows that the HSM does
    /// not. That ends only when the process has no session any more.
    pub(super) login_lost: bool,
}

impl From<SignerError> for NotOpened {
    fn from(error: SignerError) -> Self {
        Self {
            error,
            full: false,
            login_lost: false,
        }
    }
}

/// How a signature went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Went {
    Well,
    /// It failed in a way that may pass: perhaps every session is gone.
    MayPass,
    /// It failed for good. That says nothing of the other sessions.
    ForGood,
    /// The signature does not verify under the key. That says nothing of the other sessions.
    Wrong,
    /// The message was refused for its size. That says nothing of any session, this one
    /// included: it is about the message, which the standard says ends the operation.
    TooLong,
}

/// What is known of a session. The best comes first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Standing {
    Good,
    /// Another one failed since it last signed.
    Doubted,
    /// It failed itself, and may be in the middle of an operation.
    Failed,
    /// Its test failed.
    Dead,
}

#[derive(Debug, Clone, Copy)]
struct Record {
    /// Its place in the order in which they were opened.
    nth: u64,
    /// [`Sessions::failures`] when it was opened, when it last began a signature, and when it
    /// began the last good one.
    opened: u64,
    began: u64,
    good: u64,
    failed: bool,
    dead: bool,
    /// Its last message was refused for its size.
    refused: bool,
    /// It gave a signature that does not verify. After another one no good test helps it.
    wrong: bool,
}

/// A session with what is known of it.
pub(super) struct Kept<S> {
    pub(super) session: S,
    record: Record,
}

impl<S> Kept<S> {
    /// Which one it is.
    pub(super) fn nth(&self) -> u64 {
        self.record.nth
    }
}

pub(super) struct Sessions<S> {
    /// Most sessions, those that are being opened not counted.
    most: usize,
    /// How many there should be: none before the first is there, and then it grows with the
    /// signatures that are asked for at once.
    target: usize,
    /// Those nobody uses now.
    idle: Vec<Kept<S>>,
    /// Those that sign now.
    busy: Vec<Record>,
    opening: usize,
    /// Those that are closed now for a new login.
    closing: usize,
    /// Those that are closed now since another one took their place.
    leaving: usize,
    /// Failures that may pass, so far.
    failures: u64,
    next: u64,
    /// Tests that failed since the last good answer.
    bad_tests: u32,
    /// Since when no session could be opened and none was good.
    nothing_works: Option<Instant>,
    /// When one could not be opened last, when none was since.
    not_opened: Option<Instant>,
    /// The HSM refused that one, for this reason (the PIN, or the key), and nobody was told yet.
    refused: Option<SignerError>,
    /// Every session is closed, so that the next one logs in.
    resetting: bool,
    /// The session that is opened now is that next one.
    logs_in: bool,
    /// Another signer of the module found the login gone, and no session was good since.
    told: bool,
    /// One hangs, and no other came for it yet.
    one_hangs: bool,
    /// One failed right after a message was refused for its size. So this module may leave the
    /// operation open then, against the standard, and such a session is tested from now on.
    sticks: bool,
}

impl<S> Sessions<S> {
    pub(super) fn new(most: usize) -> Self {
        Self {
            most,
            target: 0,
            idle: Vec::new(),
            busy: Vec::new(),
            opening: 0,
            closing: 0,
            leaving: 0,
            failures: 0,
            next: 0,
            bad_tests: 0,
            nothing_works: None,
            not_opened: None,
            refused: None,
            resetting: false,
            logs_in: false,
            told: false,
            one_hangs: false,
            sticks: false,
        }
    }

    fn standing(&self, of: &Record) -> Standing {
        match of {
            Record { dead: true, .. } => Standing::Dead,
            Record { failed: true, .. } => Standing::Failed,
            _ if of.good < self.failures => Standing::Doubted,
            _ => Standing::Good,
        }
    }

    fn records(&self) -> impl Iterator<Item = &Record> {
        self.idle.iter().map(|kept| &kept.record).chain(&self.busy)
    }

    fn records_mut(&mut self) -> impl Iterator<Item = &mut Record> {
        let idle = self.idle.iter_mut().map(|kept| &mut kept.record);
        idle.chain(&mut self.busy)
    }

    /// How many there are, in use or not.
    fn kept(&self) -> usize {
        self.idle.len() + self.busy.len()
    }

    /// Those that are not dead.
    fn usable(&self) -> usize {
        self.records().filter(|r| !r.dead).count()
    }

    /// Whether there is a good one, in use or not.
    pub(super) fn any_good(&self) -> bool {
        self.records().any(|r| self.standing(r) == Standing::Good)
    }

    pub(super) fn good_and_idle(&self) -> usize {
        let good = |kept: &&Kept<S>| self.standing(&kept.record) == Standing::Good;
        self.idle.iter().filter(good).count()
    }

    pub(super) fn any_idle(&self) -> bool {
        !self.idle.is_empty() && !self.resetting
    }

    /// Whether nobody uses one that may still sign.
    pub(super) fn any_usable_and_idle(&self) -> bool {
        self.any_idle() && self.idle.iter().any(|kept| !kept.record.dead)
    }

    /// The best session nobody uses, for a signature: a good one, or any when `at_last`, since
    /// there is no more time to wait for a good one. Of two that are as good, the younger.
    pub(super) fn pick(&self, at_last: bool) -> Option<usize> {
        if self.resetting {
            return None;
        }
        let best = |(_, kept): &(usize, &Kept<S>)| {
            (
                self.standing(&kept.record),
                std::cmp::Reverse(kept.record.nth),
            )
        };
        let (at, kept) = self.idle.iter().enumerate().min_by_key(best)?;
        (at_last || self.standing(&kept.record) == Standing::Good).then_some(at)
    }

    /// Take a session to sign with.
    pub(super) fn take(&mut self, at: usize) -> Kept<S> {
        let mut kept = self.idle.swap_remove(at);
        kept.record.began = self.failures;
        self.busy.push(kept.record);
        kept
    }

    /// The session that is tested next.
    pub(super) fn to_test(&self) -> Option<usize> {
        if self.resetting {
            return None;
        }
        let open = self.idle.iter().enumerate();
        let open = open.filter(|(_, kept)| {
            let standing = self.standing(&kept.record);
            standing == Standing::Doubted || standing == Standing::Failed
        });
        let nth = |(_, kept): &(usize, &Kept<S>)| kept.record.nth;
        let at = match self.bad_tests {
            0 => open.min_by_key(|one| (!one.1.record.failed, nth(one))),
            1 => open.min_by_key(nth),
            _ => open.max_by_key(nth),
        };
        at.map(|(at, _)| at)
    }

    /// The record of the session `nth` that signed until now. `None` when it was given up.
    fn end(&mut self, nth: u64) -> Option<Record> {
        let at = self.busy.iter().position(|r| r.nth == nth)?;
        Some(self.busy.swap_remove(at))
    }

    /// A signature that somebody asked for is over, and its session is there for the next one.
    pub(super) fn signed(&mut self, kept: Kept<S>, went: Went) {
        let mut record = self.end(kept.nth()).unwrap_or(kept.record);
        let refused = std::mem::take(&mut record.refused);
        if refused && went == Went::MayPass {
            self.is_seen_to_stick();
        }
        match went {
            Went::Well => self.is_good(&mut record),
            Went::MayPass => {
                // One that was dead says nothing new.
                if !record.dead {
                    self.failures += 1;
                }
                record.failed = true;
            }
            Went::ForGood => record.failed = true,
            Went::Wrong => {
                record.dead |= record.wrong;
                (record.failed, record.wrong) = (true, true);
            }
            Went::TooLong if self.sticks => record.failed = true,
            Went::TooLong => record.refused = true,
        }
        let session = kept.session;
        self.idle.push(Kept { session, record });
    }

    /// One failed right after a message was refused for its size. The others with such a message
    /// are taken to be stuck too.
    fn is_seen_to_stick(&mut self) {
        self.sticks = true;
        for other in self.records_mut() {
            other.failed |= std::mem::take(&mut other.refused);
        }
    }

    /// A test signature is over.
    pub(super) fn tested(&mut self, kept: Kept<S>, good: bool) {
        let mut record = self.end(kept.nth()).unwrap_or(kept.record);
        if std::mem::take(&mut record.refused) && !good {
            self.is_seen_to_stick();
        }
        if good {
            self.is_good(&mut record);
        } else {
            record.dead = true;
            self.bad_test(record.nth);
        }
        let session = kept.session;
        self.idle.push(Kept { session, record });
        self.reset_when_told();
    }

    /// Another signer of the module found that the login is gone, or that nothing works. A login
    /// ends only when the process has no session any more, so if it is gone these have to be
    /// closed as well, also when nobody uses them. Their tests decide.
    pub(super) fn login_may_be_gone(&mut self) {
        if self.kept() == 0 || self.resetting {
            return;
        }
        self.failures += 1;
        self.told = true;
        self.reset_when_told();
    }

    fn reset_when_told(&mut self) {
        self.resetting |= self.told && self.kept() > 0 && self.usable() == 0;
    }

    /// The session `of` made a signature. The HSM was not started again between the time it was
    /// opened and the time that signature began.
    fn is_good(&mut self, of: &mut Record) {
        let was_dead = of.dead;
        (of.failed, of.dead, of.good) = (false, false, of.good.max(of.began));
        let of = *of;
        let trusted = self.bad_tests == 0;
        for other in self.records_mut() {
            let younger = other.nth >= of.nth;
            // One that was not doubted when `of` was opened is as `of` is.
            if other.good >= of.opened && (younger || trusted) {
                other.good = other.good.max(of.began);
            }
            // The tests failed for a reason that passed.
            if was_dead && younger && other.dead {
                (other.dead, other.failed) = (false, true);
            }
        }
        self.bad_tests = 0;
        self.nothing_works = None;
        self.told &= of.good < self.failures;
    }

    /// The test of the session `nth` failed. With another one that did, that says that the HSM
    /// was started again after it was opened, and so after the older ones were.
    fn bad_test(&mut self, nth: u64) {
        self.bad_tests += 1;
        if self.bad_tests > 1 {
            let failures = self.failures;
            for other in self.records_mut() {
                other.dead |= other.nth <= nth && (other.failed || other.good < failures);
            }
        }
    }

    /// The session `nth` is lost to the module: its signature, or its test, did not come back.
    pub(super) fn lost(&mut self, nth: u64, tested: bool) {
        self.end(nth);
        self.one_hangs = true;
        if tested {
            self.bad_test(nth);
            self.reset_when_told();
        }
    }

    /// A session that is not in the books any more is back: it is kept when there is room.
    pub(super) fn back(&mut self, kept: Kept<S>, went: Went) -> Option<S> {
        if self.kept() >= self.most || self.resetting {
            return Some(kept.session);
        }
        self.signed(kept, went);
        None
    }

    /// Whether a session is to be opened now, with `signing` signatures under way and `waiting`
    /// that wait.
    pub(super) fn wants_one(&mut self, signing: usize, waiting: usize, now: Instant) -> bool {
        if self.resetting {
            return self.kept() + self.closing + self.opening == 0;
        }
        let good = self.any_good();
        if good {
            // One more than are in use, so that the next signature finds one, and with two or
            // more never fewer than two: one is kept for the audit log.
            let wanted = (signing + waiting + 1).max(2).min(self.most);
            self.target = self.target.max(wanted);
        }
        let allowed = match self.not_opened {
            Some(at) if good => now.saturating_duration_since(at) >= OPEN_PAUSE,
            // Nothing works: when somebody asks.
            Some(at) => waiting > 0 && now.saturating_duration_since(at) >= RETRY_PAUSE,
            None => true,
        };
        let most = if good { MAX_OPENING } else { 1 };
        // One that still closes has its place at the HSM for so long.
        allowed && self.opening + self.leaving < most && self.usable() + self.opening < self.target
    }

    /// When a session may be opened for those who wait, while none works and the last one could
    /// not be opened a moment ago.
    pub(super) fn opens_again(&self) -> Option<Instant> {
        let at = self.not_opened.filter(|_| !self.any_good())?;
        Some(at + RETRY_PAUSE)
    }

    /// What the last opening failed for is not so any more, so the next one waits for no pause.
    pub(super) fn may_open_now(&mut self) {
        self.not_opened = None;
    }

    /// Why the last opening was refused, until somebody is told: when no session may work any
    /// more, and it is not time for the next opening. That is the answer for whoever waits.
    /// Without it, a signature would wait for the next opening to be refused too, only since
    /// nobody waited when this one was, or another session could still work then
    /// ([`Self::could_not_open`]). Time does not mend a refusal, but another PIN does, and it is
    /// read only when somebody is told.
    pub(super) fn refusal(&self, now: Instant) -> Option<&SignerError> {
        let none_comes = self.usable() == 0 && self.opening == 0 && !self.resetting;
        let early = self.opens_again().is_some_and(|at| now < at);
        self.refused.as_ref().filter(|_| none_comes && early)
    }

    /// Somebody was told why the last session could not be opened. Whoever asks from now on waits
    /// for the next one.
    pub(super) fn is_told(&mut self) {
        self.refused = None;
    }

    pub(super) fn begins_opening(&mut self) {
        self.opening += 1;
        self.logs_in = self.resetting;
    }

    /// Whether every session is closed now for a new login.
    pub(super) fn is_resetting(&self) -> bool {
        self.resetting
    }

    /// Failures that may pass, so far.
    pub(super) fn failures(&self) -> u64 {
        self.failures
    }

    /// The first session of all: there was nothing to compare it with, and it signs next.
    pub(super) fn first(&mut self, session: S) {
        self.target = self.target.max(1);
        self.push(session, self.failures);
    }

    fn push(&mut self, session: S, failures: u64) {
        let nth = self.next;
        self.next += 1;
        self.idle.push(Kept {
            session,
            record: Record {
                nth,
                opened: failures,
                began: failures,
                good: failures,
                failed: false,
                dead: false,
                refused: false,
                wrong: false,
            },
        });
    }

    /// A session was opened and made its test signature after `failures` failures. Returned is
    /// one to close in its place.
    pub(super) fn opened(&mut self, session: S, failures: u64) -> Option<S> {
        self.opening -= 1;
        (self.resetting, self.told, self.one_hangs) = (false, false, false);
        (self.nothing_works, self.not_opened) = (None, None);
        self.push(session, failures);
        let left = self.take_dead().or_else(|| {
            let over = self.kept() > self.most;
            over.then(|| self.pop_worst()).flatten()
        });
        self.leaving += usize::from(left.is_some());
        left
    }

    /// The session that [`Self::opened`] returned is closed, or its closing hangs.
    pub(super) fn has_left(&mut self) {
        self.leaving -= 1;
    }

    /// A session was opened, but too late: it was given up. It is kept when there is room.
    pub(super) fn opened_late(&mut self, session: S, failures: u64) -> Option<S> {
        if self.kept() >= self.most || self.resetting {
            return Some(session);
        }
        self.push(session, failures);
        None
    }

    /// A dead session, which is of no more use.
    pub(super) fn take_dead(&mut self) -> Option<S> {
        let at = self.idle.iter().position(|kept| kept.record.dead)?;
        Some(self.idle.swap_remove(at).session)
    }

    fn pop_worst(&mut self) -> Option<S> {
        let worst = |(_, kept): &(usize, &Kept<S>)| {
            (
                self.standing(&kept.record),
                std::cmp::Reverse(kept.record.nth),
            )
        };
        let (at, _) = self.idle.iter().enumerate().max_by_key(worst)?;
        Some(self.idle.swap_remove(at).session)
    }

    /// No session could be opened. Whether that is the answer for the signatures that wait:
    /// not when others sign or may still, nor when all are closed now for a new login.
    pub(super) fn could_not_open(&mut self, why: &NotOpened, now: Instant) -> bool {
        self.opening -= 1;
        self.not_opened = Some(now);
        let refused = why.error.kind == SignerErrorKind::Denied;
        self.refused = refused.then(|| why.error.clone());
        if self.resetting && !self.logs_in {
            // It began before the others were closed, so it says nothing of the new login.
            return false;
        }
        self.resetting = false;
        if why.full {
            self.target = self.target.min(self.usable().max(1));
        }
        if self.any_good() {
            return false;
        }
        let since = *self.nothing_works.get_or_insert(now);
        let long = now.saturating_duration_since(since) >= NOTHING_WORKS;
        let passes = why.error.kind == SignerErrorKind::Unavailable;
        if self.kept() > 0 && (why.login_lost || (passes && long)) {
            self.resetting = true;
            return false;
        }
        self.usable() == 0
    }

    pub(super) fn any_to_reset(&self) -> bool {
        self.resetting && !self.idle.is_empty()
    }

    /// One of the sessions that are all closed now.
    pub(super) fn next_to_reset(&mut self) -> Option<S> {
        if !self.resetting {
            return None;
        }
        let kept = self.idle.pop()?;
        self.closing += 1;
        Some(kept.session)
    }

    /// One of [`Self::next_to_reset`]'s is closed, or its closing hangs.
    pub(super) fn is_closed(&mut self) {
        self.closing -= 1;
    }

    /// Any session, for a pool that ends.
    pub(super) fn any(&mut self) -> Option<S> {
        self.idle.pop().map(|kept| kept.session)
    }

    pub(super) fn is_opening(&self) -> bool {
        self.opening > 0
    }

    /// How many signatures for tokens there may be at a time: one fewer than there are
    /// sessions, so that one is there for the audit log. When a single one is left tokens use it
    /// too, since the audit log's signature is the next one on it. Not so after another one hung
    /// and while one comes for it (`another_comes`): what hung that one may hang this one. Nor
    /// with a module that sticks: each token that is too long takes a session there, and no
    /// window holds the next one back.
    pub(super) fn for_tokens(&self, another_comes: bool) -> usize {
        if self.most == 1 {
            return 1;
        }
        let works = |r: &&Record| !r.dead && !(self.sticks && r.failed);
        match self.records().filter(works).count() {
            0 => self.kept().saturating_sub(1).max(1),
            1 => usize::from(!(self.one_hangs || self.sticks) || !another_comes),
            n => n - 1,
        }
    }
}

#[cfg(test)]
impl<S> Sessions<S> {
    /// As if one were closed for a new login.
    pub(super) fn closes_one(&mut self) {
        self.closing += 1;
    }

    /// As if the last one that could not be opened had failed at `at`.
    pub(super) fn failed_at(&mut self, at: Instant) {
        self.not_opened = Some(at);
    }

    /// As if one were closed since another came.
    pub(super) fn leaves_one(&mut self) {
        self.leaving += 1;
    }

    /// There are as many as there should be, and all are good.
    pub(super) fn is_quiet(&mut self) -> bool {
        let all_good = self.records().all(|r| self.standing(r) == Standing::Good);
        all_good && self.kept() >= self.target.max(self.most.min(2)) && !self.resetting
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Standing::{Dead, Doubted, Failed, Good};

    /// The sessions are numbers, in the order in which they are opened.
    struct Books(Sessions<u64>, Instant);

    impl Books {
        /// A pool that may have `most`, with `n` that are open.
        fn with(most: usize, n: u64) -> Self {
            let mut books = Self(Sessions::new(most), Instant::now());
            books.0.first(0);
            books.0.target = usize::try_from(n).unwrap();
            for _ in 1..n {
                books.open();
            }
            books
        }

        /// Open one more, whatever is wanted. What it takes the place of.
        fn open(&mut self) -> Option<u64> {
            self.0.begins_opening();
            let failures = self.0.failures();
            let left = self.0.opened(self.0.next, failures);
            if left.is_some() {
                self.0.has_left();
            }
            left
        }

        fn cannot_open(&mut self, kind: SignerErrorKind, login_lost: bool) -> bool {
            self.0.begins_opening();
            let why = NotOpened {
                login_lost,
                ..SignerError::new("test", kind, "no").into()
            };
            self.0.could_not_open(&why, self.1)
        }

        fn wants(&mut self, signing: usize, waiting: usize) -> bool {
            self.0.wants_one(signing, waiting, self.1)
        }

        fn take(&mut self, n: u64) -> Kept<u64> {
            let at = self.0.idle.iter().position(|k| k.session == n).unwrap();
            self.0.take(at)
        }

        fn sign(&mut self, n: u64, went: Went) {
            let kept = self.take(n);
            self.0.signed(kept, went);
        }

        /// Test the session that is tested next, and say which it was.
        fn test(&mut self, good: impl Fn(u64) -> bool) -> Option<u64> {
            let kept = self.0.to_test().map(|at| self.0.take(at))?;
            let n = kept.session;
            self.0.tested(kept, good(n));
            Some(n)
        }

        fn standings(&self) -> Vec<Standing> {
            let mut all: Vec<_> = self.0.idle.iter().collect();
            all.sort_by_key(|kept| kept.session);
            let all = all.iter().map(|kept| self.0.standing(&kept.record));
            all.collect()
        }
    }

    /// One bad answer of an HSM that is well: the session that gave it is tested, all are good
    /// again, and none is opened. That holds for each such answer, also with others under way.
    #[test]
    fn one_bad_answer_costs_one_test() {
        let mut b = Books::with(4, 4);
        b.sign(2, Went::MayPass);
        assert_eq!(b.standings(), [Doubted, Doubted, Failed, Doubted]);
        assert!(!b.wants(0, 3), "none is opened for a doubt");
        assert_eq!(b.0.pick(false), None);
        let last = b.0.pick(true).unwrap();
        assert_eq!(b.0.idle[last].session, 3, "not the one that failed");
        assert_eq!(b.test(|_| true), Some(2));
        assert_eq!(b.standings(), [Good; 4]);
        assert!(b.0.to_test().is_none() && !b.wants(0, 0));
        // While it is tested another one fails: that one is tested too.
        b.sign(1, Went::MayPass);
        let kept = b.0.to_test().map(|at| b.0.take(at)).unwrap();
        b.sign(3, Went::MayPass);
        b.0.tested(kept, true);
        assert_eq!(b.standings(), [Doubted, Doubted, Doubted, Failed]);
        assert_eq!(b.test(|_| true), Some(3));
        assert_eq!(b.standings(), [Good; 4]);
    }

    /// A good signature that somebody asked for ends the doubt as a test does, but only one
    /// that began after the failure.
    #[test]
    fn a_good_signature_ends_the_doubt() {
        let mut b = Books::with(4, 3);
        let early = b.take(0);
        b.sign(1, Went::MayPass);
        b.0.signed(early, Went::Well);
        assert_eq!(b.standings(), [Doubted, Failed, Doubted]);
        b.sign(0, Went::Well);
        assert_eq!(b.standings(), [Good, Failed, Good]);
        // The one that failed is tested all the same: it may be in the middle of an operation.
        assert_eq!(b.test(|_| true), Some(1));
    }

    /// The HSM was started again. Three tests say so, however many sessions there are, and a
    /// new one is opened from the first bad test on: alone, and then two at a time.
    #[test]
    fn a_restart_is_known_after_three_tests() {
        for n in [1, 2, 4, 16] {
            let mut b = Books::with(n, n as u64);
            for i in 0..n as u64 {
                // Some fail together, the others were not in use.
                if i % 2 == 0 {
                    b.sign(i, Went::MayPass);
                }
            }
            assert!(!b.wants(0, 5));
            let mut tests = 0;
            while b.test(|_| false).is_some() {
                tests += 1;
                assert!(b.wants(0, 0), "without anybody who asks");
            }
            assert!(tests <= 3, "{tests}");
            assert_eq!(b.standings(), vec![Dead; n]);
            b.0.begins_opening();
            assert!(!b.wants(0, 5), "the first alone");
            assert!(b.0.opened(100, b.0.failures()).is_some());
            // The old one has its place until it is closed.
            assert_eq!(b.wants(0, 0), n > 1);
            b.0.begins_opening();
            assert!(!b.wants(0, 9));
            b.0.opening -= 1;
            b.0.has_left();
            for left in (1..n).rev() {
                assert!(b.wants(0, 0));
                b.0.begins_opening();
                assert_eq!(b.wants(0, 0), left > 1);
                b.0.begins_opening();
                assert!(!b.wants(0, 9), "two at a time");
                b.0.opening -= 2;
                assert!(b.open().is_some(), "in the place of a dead one");
            }
            assert_eq!(b.standings(), vec![Good; n]);
            assert!(!b.wants(0, 0));
        }
    }

    /// A failure that cannot pass says nothing of the other sessions, and its own is tested.
    #[test]
    fn a_failure_for_good_doubts_no_other_session() {
        let mut b = Books::with(4, 3);
        b.sign(1, Went::ForGood);
        assert_eq!(b.standings(), [Good, Failed, Good]);
        // It was in the middle of an operation: it alone is replaced.
        assert_eq!(b.test(|_| false), Some(1));
        assert_eq!(b.standings(), [Good, Dead, Good]);
        assert_eq!(b.test(|_| true), None);
        assert!(b.wants(0, 0));
        assert_eq!(b.open(), Some(1));
    }

    /// A message refused for its size changes nothing of what is known: a good session is good
    /// and is not tested, and one that was doubted or failed is so still.
    #[test]
    fn a_message_that_is_too_long_says_nothing_of_a_session() {
        let mut b = Books::with(4, 3);
        b.sign(1, Went::TooLong);
        assert_eq!(b.standings(), [Good; 3]);
        assert_eq!(b.test(|_| false), None);
        b.sign(2, Went::MayPass);
        b.sign(0, Went::TooLong);
        b.sign(2, Went::TooLong);
        assert_eq!(b.standings(), [Doubted, Doubted, Failed]);
    }

    /// A module that leaves the operation open after it refused a message for its size: that is
    /// seen once, by a signature or by a test, and then such a session is tested.
    #[test]
    fn a_module_that_sticks_on_a_long_message_is_known_after_the_first() {
        for by_test in [false, true] {
            let mut b = Books::with(4, 3);
            b.sign(1, Went::TooLong);
            if by_test {
                b.sign(0, Went::MayPass);
                assert_eq!(b.test(|n| n != 1), Some(0));
                assert!(!b.0.sticks);
                b.sign(1, Went::TooLong);
                b.sign(0, Went::MayPass);
                assert_eq!(b.test(|_| false), Some(0));
                assert_eq!(b.test(|_| false), Some(1));
            } else {
                b.sign(1, Went::MayPass);
            }
            assert!(b.0.sticks);
            let mut b = Books::with(4, 4);
            b.sign(1, Went::TooLong);
            b.sign(2, Went::TooLong);
            b.sign(1, Went::MayPass);
            assert_eq!(b.standings(), [Doubted, Failed, Failed, Doubted]);
            let mut after = Books::with(4, 3);
            after.0.sticks = b.0.sticks;
            after.sign(1, Went::TooLong);
            assert_eq!(after.standings(), [Good, Failed, Good]);
        }
        // Another failure in between, or a good signature: nothing is known to stick.
        let mut b = Books::with(4, 3);
        b.sign(1, Went::TooLong);
        b.sign(1, Went::Well);
        b.sign(1, Went::MayPass);
        assert!(!b.0.sticks);
    }

    /// A module that leaves an operation open after a failure: that session is replaced, and
    /// the oldest speaks for the others.
    #[test]
    fn a_session_that_is_stuck_is_replaced_alone() {
        let mut b = Books::with(4, 4);
        b.sign(1, Went::MayPass);
        assert_eq!(b.test(|n| n != 1), Some(1));
        assert_eq!(b.test(|n| n != 1), Some(0));
        assert_eq!(b.standings(), [Good, Dead, Good, Good]);
        assert_eq!(b.open(), Some(1));
        assert_eq!(b.standings(), [Good; 4]);
    }

    /// The HSM was started again and nobody noticed before a session was opened. That one's
    /// good answer does not speak for the older ones.
    #[test]
    fn a_younger_session_does_not_speak_for_the_older_ones() {
        let works = |n| n >= 3;
        let mut b = Books::with(6, 4);
        b.sign(1, Went::MayPass);
        for asked in [1, 0, 3, 2] {
            assert_eq!(b.test(works), Some(asked));
        }
        assert_eq!(b.standings(), [Dead, Dead, Dead, Good]);
        // Nor does one that was opened after the failure.
        let mut b = Books::with(4, 2);
        b.sign(1, Went::MayPass);
        assert_eq!(b.test(|_| false), Some(1));
        assert_eq!(b.open(), Some(1));
        b.sign(2, Went::Well);
        assert_eq!(b.standings(), [Doubted, Good]);
        b.sign(2, Went::MayPass);
        assert_eq!(b.test(|_| true), Some(2));
        assert_eq!(b.standings(), [Doubted, Good]);
        assert_eq!(b.test(|_| false), Some(0));
    }

    /// The HSM was in trouble for a moment: every test failed, and then a session signs all the
    /// same. The others get another test instead of being replaced.
    #[test]
    fn a_dead_session_that_signs_is_not_dead() {
        let mut b = Books::with(4, 4);
        b.sign(1, Went::MayPass);
        while b.test(|_| false).is_some() {}
        assert_eq!(b.standings(), [Dead; 4]);
        let failures = b.0.failures();
        b.sign(3, Went::MayPass);
        assert_eq!(b.0.failures(), failures, "nothing new");
        assert_eq!(b.standings(), [Dead; 4]);
        b.sign(1, Went::Well);
        assert_eq!(b.standings(), [Dead, Good, Failed, Failed]);
        assert_eq!(b.test(|_| true), Some(2));
        assert_eq!(b.test(|_| true), Some(3));
        // A session that comes when all places are taken takes the worst one's.
        assert_eq!(b.open(), Some(0));
        assert_eq!(b.open(), Some(1));
        assert_eq!(b.standings(), [Good; 4]);
    }

    /// One session more than are in use, and two at least: the next signature finds one, and
    /// the audit log does while a token's hangs.
    #[test]
    fn one_more_session_is_there_than_is_used() {
        let mut b = Books::with(1, 1);
        assert!(!b.wants(1, 200));
        let mut b = Books::with(5, 1);
        assert!(b.wants(0, 0));
        b.open();
        assert!(!b.wants(0, 0) && !b.wants(1, 0));
        assert!(b.wants(1, 1) && b.wants(2, 0));
        b.open();
        assert!(!b.wants(2, 0));
        for _ in 0..2 {
            assert!(b.wants(9, 9));
            b.open();
        }
        assert!(!b.wants(9, 9), "no more than there may be");
        // One that is lost to the module, or whose answer made no sense, is replaced.
        let kept = b.take(3);
        b.0.lost(kept.nth(), false);
        assert!(b.wants(0, 0));
        // Nothing is opened before the first.
        assert!(!Sessions::<u64>::new(4).wants_one(0, 0, b.1));
    }

    /// The HSM gives no more sessions, or none for a while. While others sign, it is asked again
    /// later. When none does, it is asked when somebody waits, who gets the answer.
    #[test]
    fn a_session_that_cannot_be_opened_is_asked_for_later() {
        let mut b = Books::with(4, 2);
        assert!(b.wants(2, 0));
        assert!(!b.cannot_open(SignerErrorKind::Unavailable, false));
        assert!(!b.wants(3, 9));
        b.1 += OPEN_PAUSE;
        assert!(b.wants(3, 9));
        b.0.begins_opening();
        let why = NotOpened {
            full: true,
            ..SignerError::new("test", SignerErrorKind::Unavailable, "full").into()
        };
        b.0.could_not_open(&why, b.1);
        b.1 += OPEN_PAUSE;
        assert!(!b.wants(0, 0), "two are what there is");
        assert!(b.wants(2, 0), "until more are needed");

        let mut b = Books::with(4, 2);
        b.sign(0, Went::MayPass);
        assert!(!b.cannot_open(SignerErrorKind::Unavailable, false));
        while b.test(|_| false).is_some() {}
        assert!(b.cannot_open(SignerErrorKind::Unavailable, false));
        assert!(!b.wants(0, 0) && !b.wants(0, 1), "not at once");
        assert_eq!(b.0.opens_again(), Some(b.1 + RETRY_PAUSE));
        b.1 += RETRY_PAUSE;
        assert!(!b.wants(0, 0) && b.wants(0, 1));
        // Another PIN waits for no pause, and when it is refused too the next one does.
        assert!(b.cannot_open(SignerErrorKind::Denied, false) && !b.wants(0, 1));
        b.0.may_open_now();
        assert!(b.0.opens_again().is_none() && b.wants(0, 1));
        assert!(b.cannot_open(SignerErrorKind::Denied, false) && !b.wants(0, 1));
        b.1 += RETRY_PAUSE;
        b.open();
        assert_eq!(b.0.opens_again(), None);
        assert!(b.wants(0, 0), "the other one now");
    }

    /// An opening is refused while another session may still work. When that one does not, whoever
    /// waits is told of the refusal at once; not of a failure that may pass, for which the next
    /// opening is soon enough.
    #[test]
    fn a_refusal_is_the_answer_once_no_session_may_work() {
        use SignerErrorKind::{Denied, Unavailable};
        for (kind, told) in [(Denied, true), (Unavailable, false)] {
            let mut b = Books::with(4, 2);
            b.sign(0, Went::MayPass);
            assert_eq!(b.test(|_| false), Some(0));
            assert!(!b.cannot_open(kind, false), "the other one may work");
            assert!(b.0.refusal(b.1).is_none());
            assert_eq!(b.test(|_| false), Some(1));
            assert_eq!(b.0.refusal(b.1).is_some(), told, "{kind:?}");
            b.0.is_told();
            assert!(b.0.refusal(b.1).is_none(), "once");
        }
        // When it is time for the next opening, or one is under way, that is the answer.
        for next in [
            |b: &mut Books| b.1 += RETRY_PAUSE,
            |b: &mut Books| b.0.begins_opening(),
            |b: &mut Books| b.0.may_open_now(),
        ] {
            let mut b = Books::with(4, 2);
            b.sign(0, Went::MayPass);
            assert_eq!(b.test(|_| false), Some(0));
            assert!(!b.cannot_open(Denied, false));
            assert_eq!(b.test(|_| false), Some(1));
            next(&mut b);
            assert!(b.0.refusal(b.1).is_none());
        }
    }

    /// While another session is busy that may still work, nobody is told that none can be
    /// opened, and the next is tried after the same pause.
    #[test]
    fn a_busy_session_does_not_make_the_others_open_faster() {
        let mut b = Books::with(3, 3);
        let busy = b.take(2);
        b.sign(1, Went::MayPass);
        while b.test(|_| false).is_some() {}
        for _ in 0..3 {
            assert!(b.wants(1, 1));
            assert!(!b.cannot_open(SignerErrorKind::BadResponse, false));
            assert!(!b.wants(1, 1));
            b.1 += RETRY_PAUSE;
        }
        b.0.signed(busy, Went::MayPass);
    }

    /// A signature that does not verify speaks for its own session alone. That one is tested,
    /// and when it gives a second one it is replaced whatever its test said.
    #[test]
    fn a_wrong_signature_doubts_its_own_session_alone() {
        for bad in [0, 1, 3] {
            let mut b = Books::with(4, 4);
            let mut want = [Good; 4];
            want[usize::try_from(bad).unwrap()] = Failed;
            b.sign(bad, Went::Wrong);
            assert_eq!(b.standings(), want);
            assert!(b.0.pick(false).is_some() && !b.wants(0, 1));
            assert_eq!(b.test(|n| n != bad), Some(bad));
            assert_eq!(b.test(|_| false), None, "nor by a bad test");
            assert!(b.wants(0, 0));
            assert_eq!(b.open(), Some(bad));
            assert_eq!(b.standings(), [Good; 4]);

            let mut b = Books::with(4, 4);
            b.sign(bad, Went::Wrong);
            assert_eq!(b.test(|_| true), Some(bad));
            assert_eq!(b.standings(), [Good; 4]);
            b.sign(bad, Went::Well);
            b.sign(bad, Went::Wrong);
            assert_eq!(b.test(|_| true), None);
            assert!(b.wants(0, 0));
            assert_eq!(b.open(), Some(bad));
        }
    }

    /// A test that hangs speaks as a bad one does: the oldest is tested next, and then the
    /// youngest.
    #[test]
    fn a_test_that_hangs_is_a_bad_one() {
        let mut b = Books::with(5, 5);
        b.sign(2, Went::MayPass);
        for asked in [2, 0, 4] {
            let kept = b.0.to_test().map(|at| b.0.take(at)).unwrap();
            assert_eq!(kept.session, asked);
            b.0.lost(kept.nth(), true);
        }
        assert_eq!(b.standings(), [Dead; 2]);
    }

    /// After a session hung, tokens leave the last one to the audit log while another comes,
    /// and only until it is there.
    #[test]
    fn the_last_session_is_the_audit_logs_after_one_hung() {
        let mut b = Books::with(2, 2);
        let kept = b.take(0);
        b.0.lost(kept.nth(), false);
        assert_eq!((b.0.for_tokens(true), b.0.for_tokens(false)), (0, 1));
        b.open();
        b.sign(1, Went::ForGood);
        assert_eq!(b.test(|_| false), Some(1));
        assert_eq!(b.0.for_tokens(true), 1, "nothing hung since");
    }

    /// An opening that began before all are closed for a new login says nothing of that login
    /// when it fails: the next one logs in, without anybody told in between.
    #[test]
    fn an_opening_from_before_does_not_end_the_reset() {
        use SignerErrorKind::Unavailable;
        for first_closed in [false, true] {
            let mut b = Books::with(4, 3);
            // Two are opened when the login goes.
            b.0.begins_opening();
            b.sign(0, Went::MayPass);
            while b.test(|_| false).is_some() {}
            assert!(!b.cannot_open(Unavailable, true));
            assert!(b.0.is_resetting());
            let close = |b: &mut Books| {
                while b.0.next_to_reset().is_some() {
                    b.0.is_closed();
                }
            };
            if first_closed {
                close(&mut b);
            }
            assert!(!b.wants(0, 1));
            let why = SignerError::new("test", Unavailable, "no").into();
            assert!(!b.0.could_not_open(&why, b.1), "nobody is told");
            assert!(b.0.is_resetting());
            close(&mut b);
            assert!(b.wants(0, 0), "at once");
            assert!(b.cannot_open(Unavailable, false), "this one counts");
            assert!(!b.0.is_resetting() && !b.wants(0, 1));
        }
    }

    /// Another signer of the module found the login gone. The sessions here are tested, one
    /// good answer ends it, and when none works all are closed though nobody asked for one.
    #[test]
    fn a_login_that_another_signer_lost_is_looked_for() {
        let mut b = Books::with(4, 3);
        b.0.login_may_be_gone();
        assert_eq!(b.standings(), [Doubted; 3]);
        assert_eq!(b.test(|_| true), Some(0));
        assert_eq!(b.standings(), [Good; 3]);
        // That is over: a restart later is one like any other.
        b.sign(0, Went::MayPass);
        while b.test(|_| false).is_some() {}
        assert!(!b.0.is_resetting());

        for dead_before in [false, true] {
            let mut b = Books::with(4, 3);
            if dead_before {
                b.sign(0, Went::MayPass);
                while b.test(|_| false).is_some() {}
            }
            b.0.login_may_be_gone();
            while b.test(|_| false).is_some() {}
            assert!(b.0.any_to_reset() && !b.wants(0, 0));
            while b.0.next_to_reset().is_some() {
                b.0.is_closed();
            }
            assert!(b.wants(0, 0));
            b.0.begins_opening();
            assert_eq!(b.0.opened(9, b.0.failures()), None);
            assert!(!b.0.is_resetting() && !b.0.told);
        }
        // The last test hangs: that says the same as a bad one.
        let mut b = Books::with(4, 3);
        b.0.login_may_be_gone();
        for asked in [0, 1] {
            assert_eq!(b.test(|_| false), Some(asked));
        }
        let hangs = b.0.to_test().map(|at| b.0.take(at)).unwrap();
        assert!(!b.0.is_resetting(), "one may still work");
        b.0.lost(hangs.nth(), true);
        assert!(b.0.any_to_reset());
        // A good signature that began before this signer was told says nothing of the login.
        let mut b = Books::with(4, 3);
        let early = b.take(0);
        b.0.login_may_be_gone();
        b.0.signed(early, Went::Well);
        while b.test(|_| false).is_some() {}
        assert!(b.0.any_to_reset());
        // One with no session has nothing to close.
        let mut none = Sessions::<u64>::new(4);
        none.login_may_be_gone();
        assert!(!none.is_resetting() && none.failures() == 0);
    }

    /// The module believes in a login that the HSM lost. All sessions are closed, those in use
    /// when they are back, and only then is one opened. A login that is not known to be lost is
    /// given up only when nothing has worked for a while, and never for a refusal.
    #[test]
    fn a_login_that_is_lost_ends_with_the_last_session() {
        use SignerErrorKind::{Denied, Unavailable};
        let dead = |n| {
            let mut b = Books::with(4, n);
            b.sign(0, Went::MayPass);
            while b.test(|_| false).is_some() {}
            b
        };
        let mut b = dead(3);
        let used = b.take(2);
        assert!(!b.cannot_open(Unavailable, true), "nobody is told yet");
        assert!(b.0.any_to_reset() && !b.0.any_idle());
        assert!(b.0.pick(true).is_none() && b.0.to_test().is_none());
        assert!(b.0.next_to_reset().is_some() && b.0.next_to_reset().is_some());
        assert!(b.0.next_to_reset().is_none() && !b.wants(1, 9));
        b.0.is_closed();
        b.0.is_closed();
        assert!(!b.wants(1, 9), "one signs");
        b.0.signed(used, Went::MayPass);
        assert!(b.0.next_to_reset().is_some() && !b.wants(0, 9));
        b.0.is_closed();
        assert!(b.wants(0, 0));
        b.0.begins_opening();
        assert!(!b.wants(0, 9), "one alone, which logs in");
        // That was the first. There are as many again as there were.
        assert_eq!(b.0.opened(9, 0), None);
        assert!(b.wants(0, 0));

        let mut b = dead(3);
        assert!(b.cannot_open(Unavailable, false));
        b.1 += NOTHING_WORKS / 2;
        assert!(b.cannot_open(Unavailable, false));
        b.1 += NOTHING_WORKS / 2;
        assert!(b.cannot_open(Denied, false));
        assert!(!b.0.any_to_reset());
        assert!(!b.cannot_open(Unavailable, false));
        assert!(b.0.any_to_reset());
        // It failed again: that is the answer, and there is nothing more to close.
        while b.0.next_to_reset().is_some() {
            b.0.is_closed();
        }
        assert!(b.cannot_open(Unavailable, true) && !b.0.any_to_reset());
        // A signature that worked meanwhile starts the time again.
        let mut b = dead(3);
        assert!(b.cannot_open(Unavailable, false));
        b.sign(1, Went::Well);
        b.sign(1, Went::MayPass);
        while b.test(|_| false).is_some() {}
        b.1 += NOTHING_WORKS;
        assert!(b.cannot_open(Unavailable, false));
        // Nor is a login given up while a session signs.
        let mut b = Books::with(4, 3);
        assert!(!b.cannot_open(Unavailable, true) && !b.0.any_to_reset());
    }

    /// One session is left to the audit log, and one that is dead does not count. The only one
    /// that works is for tokens too, unless another one hangs.
    #[test]
    fn tokens_leave_a_session_that_works() {
        assert_eq!(Books::with(1, 1).0.for_tokens(true), 1);
        for n in [1, 2, 3, 4] {
            let places = usize::try_from(n - 1).unwrap().max(1);
            assert_eq!(Books::with(4, n).0.for_tokens(true), places);
        }
        let mut b = Books::with(4, 2);
        b.sign(0, Went::ForGood);
        b.test(|_| false);
        assert_eq!(b.standings(), [Dead, Good]);
        assert_eq!(b.0.for_tokens(true), 1);
        b.sign(1, Went::ForGood);
        b.test(|_| false);
        assert_eq!(b.0.for_tokens(true), 1, "none works");

        let mut b = Books::with(4, 4);
        for n in [0, 1] {
            b.sign(n, Went::ForGood);
            b.test(|_| false);
        }
        assert_eq!(b.0.for_tokens(true), 1, "of the two that work");

        let mut b = Books::with(4, 2);
        let hangs = b.take(0);
        b.0.lost(hangs.nth(), false);
        assert_eq!(b.0.for_tokens(true), 0, "another one comes");
        assert_eq!(b.0.for_tokens(false), 1);
        b.open();
        assert_eq!(b.0.for_tokens(true), 1);
        let hangs = b.take(1);
        b.0.lost(hangs.nth(), false);
        b.open();
        let hangs = b.take(3);
        b.0.lost(hangs.nth(), false);
        assert_eq!(b.0.for_tokens(true), 0, "each time");

        // A module that sticks: the session of a token that was too long is as good as gone.
        let mut b = Books::with(4, 3);
        b.0.sticks = true;
        assert_eq!(b.0.for_tokens(true), 2);
        b.sign(0, Went::TooLong);
        assert_eq!(b.0.for_tokens(true), 1);
        b.sign(1, Went::TooLong);
        assert_eq!(b.0.for_tokens(true), 0, "the last is for the audit log");
        assert_eq!(b.0.for_tokens(false), 1);
    }

    /// What comes back after it was given up is kept only when there is room.
    #[test]
    fn what_is_late_is_kept_when_there_is_room() {
        let mut b = Books::with(2, 2);
        let late = b.take(1);
        b.0.lost(late.nth(), false);
        assert!(b.0.back(late, Went::Well).is_none());
        assert_eq!(b.standings(), [Good, Good]);
        let late = b.take(1);
        b.0.lost(late.nth(), true);
        assert_eq!(b.0.opened_late(5, 0), None);
        assert_eq!(b.0.back(late, Went::Well), Some(1));
        assert_eq!(b.0.opened_late(6, 0), Some(6));
        // While all are closed for a new login, it is closed too.
        let mut b = Books::with(4, 2);
        let late = b.take(1);
        b.0.lost(late.nth(), false);
        b.sign(0, Went::MayPass);
        while b.test(|_| false).is_some() {}
        b.cannot_open(SignerErrorKind::Unavailable, true);
        assert_eq!(b.0.back(late, Went::Well), Some(1));
        assert_eq!(b.0.opened_late(6, 0), Some(6));
    }
}
