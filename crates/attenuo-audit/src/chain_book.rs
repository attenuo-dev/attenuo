//! What a checkpoint signer keeps for the chains of the tenants other than the default
//! (ADR-0039 section 6, point 7; multi-tenancy plan PR 5, part 5b): the checkpoints asked for,
//! the callers waiting at a chain's bound, the head each chain had when the signer last looked,
//! the rows each chain's commits handed over, where the last pass stopped in its round, and
//! what the last pass that served each chain answered. Both stores' signers keep one, under the
//! lock of their own flags, so the rules are the same on SQLite and on Postgres.
//!
//! The default chain keeps its own fields in each signer, as before: nothing here touches it.

use std::collections::BTreeMap;

use attenuo_core::TenantId;
use time::OffsetDateTime;

use crate::chain_engine::round_robin;

/// A link of a chain: `(seq, entry_hash)`.
pub(crate) type Link = (u64, String);

/// The most tenant chains one signer pass serves, beside the few that a thread is free for
/// ([`crate::key_waits`]). A pass that leaves owed chains unserved asks
/// for the next pass at once, so every owed chain is served within one round of passes; the
/// cap keeps one pass short, so that a caller waiting on the default chain, or on any one
/// chain, never waits behind every tenant's signature at once.
pub(crate) const CHAINS_PER_PASS: usize = 32;

/// What one chain's commits handed over to the signer, as the default chain's fields of each
/// signer: a pass signs one of these seqs only while the row still holds that hash.
#[derive(Debug, Clone, Default)]
pub(crate) struct Handed {
    /// The newest boundary (a multiple of `every`) a commit of this process wrote.
    pub(crate) boundary: Option<Link>,
    /// The head a commit of this process wrote last.
    pub(crate) head: Option<Link>,
    /// The newest checkpoint of this chain this process stored: rows at or below it (and at
    /// or below the newest checkpoint of the chain in the store) are not checked again.
    pub(crate) trusted: u64,
}

impl Handed {
    /// The rows to check above `floor`, boundary first.
    pub(crate) fn above(&self, floor: u64) -> Vec<Link> {
        [self.boundary.clone(), self.head.clone()]
            .into_iter()
            .flatten()
            .filter(|(s, _)| *s > floor)
            .collect()
    }

    /// An append's check of the head it chained onto, `below` (its first entry's seq minus one
    /// and its `prev_hash`): `Some(seq)` of a handed-over row that it shows changed. A head
    /// handed over above `below` is gone from under the head (no prune of a tenant chain does
    /// that); one below it was appended past by another handle, which the signer checks.
    pub(crate) fn changed_below(&self, below: (u64, &str)) -> Option<u64> {
        let (seq, hash) = self.head.as_ref()?;
        let holds = match seq.cmp(&below.0) {
            std::cmp::Ordering::Equal => hash == below.1,
            std::cmp::Ordering::Greater => false,
            std::cmp::Ordering::Less => true,
        };
        (!holds).then_some(*seq)
    }
}

/// What callers asked of one chain and no pass has met yet: the first pass that may meet it and
/// the last pass a caller waits for, each with what was asked of it. A pass that serves the
/// chain meets the callers that asked before it began. One that asked while it ran waits for
/// the next, and stays.
#[derive(Debug, Clone, Copy)]
struct Asked<T> {
    first: (u64, T),
    last: (u64, T),
}

impl<T: Copy> Asked<T> {
    /// Ask `what` of pass `want` or a later one, beside what `asked` holds.
    fn add(asked: &mut BTreeMap<TenantId, Self>, tenant: &TenantId, want: u64, what: T) {
        let new = (want, what);
        let a = asked.entry(tenant.clone()).or_insert(Self {
            first: new,
            last: new,
        });
        if want < a.first.0 {
            a.first = new;
        }
        if want > a.last.0 {
            a.last = new;
        }
    }

    /// Pass `pass` served `tenant`: what was asked of it, or of one before it, is met.
    fn meet(asked: &mut BTreeMap<TenantId, Self>, tenant: &TenantId, pass: u64) {
        if let Some(a) = asked.get_mut(tenant) {
            if a.last.0 <= pass {
                asked.remove(tenant);
            } else if a.first.0 <= pass {
                a.first = a.last;
            }
        }
    }
}

/// The callers who wait for one chain in the same pass, and what the first pass that met them
/// answered. No later pass changes it.
#[derive(Debug)]
struct Callers<E> {
    count: usize,
    answer: Option<Result<(), E>>,
}

/// The per-chain part of a signer's flags (see the module docs). `E` is the store's own error
/// of a pass, kept to answer the callers that waited on it.
#[derive(Debug)]
pub(crate) struct ChainBook<E> {
    /// A checkpoint of the chain's head was asked for, at this time, by a caller that waits
    /// for pass `want` or a later one.
    requests: BTreeMap<TenantId, Asked<OffsetDateTime>>,
    /// A caller waits for the chain's owed checkpoints (an append at its bound, a settle) in
    /// pass `want` or a later one.
    wanted: BTreeMap<TenantId, Asked<()>>,
    /// The head of each chain as the signer last saw it.
    observed: BTreeMap<TenantId, u64>,
    /// The last chain the previous pass served: the next pass starts past it.
    cursor: Option<TenantId>,
    /// What each chain's commits handed over.
    handed: BTreeMap<TenantId, Handed>,
    /// The pass that last served each chain, and what it answered for that chain.
    served: BTreeMap<TenantId, (u64, Result<(), E>)>,
    /// The callers of each chain by the pass they wait for (that one or a later one), until they
    /// [leave](Self::leave). Their answer is kept apart from `served`: a pass that did not look at
    /// the chain says nothing of what is in it, and one that ran after a caller was answered,
    /// also with nobody asking, says nothing of what that caller asked for.
    callers: BTreeMap<TenantId, BTreeMap<u64, Callers<E>>>,
    /// Why the last pass could not read which chains there are, until a pass can again.
    unread: Option<E>,
    /// The cap of one pass ([`CHAINS_PER_PASS`]; tests set it lower).
    cap: usize,
    /// The chains whose pass failed while the round goes on at once for the chains a pass
    /// left out (the cap): they do not count as left out, so a key that is down does not keep
    /// the passes running back to back, and they are served again when the round comes back
    /// to them.
    resting: std::collections::BTreeSet<TenantId>,
    /// The chains that wait for their keys ([`crate::key_waits`]), with the pass in which each
    /// gave way last. A caller waiting on one of them waits on: no pass at once would serve it.
    gave_way: BTreeMap<TenantId, u64>,
    /// The last chain that the running pass serves in turn ([`round_at`](Self::round_at)).
    round: Option<TenantId>,
    /// The chains a read of many chains did not settle ([`PassAsk::together`]): each is read on
    /// its own until a pass served it.
    apart: std::collections::BTreeSet<TenantId>,
    /// The last chain read together with others: the next such read starts past it.
    together_through: Option<TenantId>,
    /// The chains whose pass failed since the reads of many chains last came round
    /// ([`PassAsk::together`]).
    had_their_turn: std::collections::BTreeSet<TenantId>,
}

impl<E> Default for ChainBook<E> {
    fn default() -> Self {
        Self {
            requests: BTreeMap::new(),
            wanted: BTreeMap::new(),
            observed: BTreeMap::new(),
            cursor: None,
            handed: BTreeMap::new(),
            served: BTreeMap::new(),
            callers: BTreeMap::new(),
            unread: None,
            cap: CHAINS_PER_PASS,
            resting: std::collections::BTreeSet::new(),
            gave_way: BTreeMap::new(),
            round: None,
            apart: std::collections::BTreeSet::new(),
            together_through: None,
            had_their_turn: std::collections::BTreeSet::new(),
        }
    }
}

/// What a pass takes from the book when it starts: the chains a caller waits on, with the head
/// requests among them, and the heads observed.
#[derive(Debug, Default)]
pub(crate) struct PassAsk {
    /// Chains a caller waits on in this pass (an append at the bound, a settle, a request).
    pub(crate) wanted: Vec<TenantId>,
    /// Head requests this pass may take.
    pub(crate) requests: BTreeMap<TenantId, OffsetDateTime>,
    /// The head of each chain as last seen.
    pub(crate) observed: BTreeMap<TenantId, u64>,
    /// Where the round goes on from.
    pub(crate) cursor: Option<TenantId>,
    /// The chains whose last pass answered `Ok`.
    pub(crate) ok: std::collections::BTreeSet<TenantId>,
    /// The cap of this pass.
    pub(crate) cap: usize,
    /// The chains whose last pass failed while the round went on at once
    /// ([`ChainBook::after_pass`]): they do not count as left out.
    pub(crate) resting: std::collections::BTreeSet<TenantId>,
    /// The chains to read on their own: those a read of many chains did not settle, those
    /// whose last pass failed, and those that wait for their keys.
    pub(crate) apart: std::collections::BTreeSet<TenantId>,
    /// Where the round of the chains read together goes on from.
    pub(crate) together_through: Option<TenantId>,
    /// The chains whose pass failed in that round.
    pub(crate) had_their_turn: std::collections::BTreeSet<TenantId>,
    /// The chains whose last pass failed: a pass looks at them again also when they owe nothing
    /// now, so that the failure ends.
    pub(crate) failed: std::collections::BTreeSet<TenantId>,
}

impl PassAsk {
    /// This ask without the chains `out` picks, waited on or failed, and those chains among the
    /// waited ones: a pass serves none of them. The waiters of a chain with no key (plan PR 7) are
    /// answered apart; those of a chain that waits for its keys wait on.
    pub(crate) fn without(&self, out: impl Fn(&TenantId) -> bool) -> (Self, Vec<TenantId>) {
        let (dropped, wanted): (Vec<TenantId>, Vec<TenantId>) =
            self.wanted.iter().cloned().partition(|t| out(t));
        let ask = Self {
            wanted,
            requests: self.requests.clone(),
            observed: self.observed.clone(),
            cursor: self.cursor.clone(),
            ok: self.ok.clone(),
            cap: self.cap,
            resting: self.resting.clone(),
            apart: self.apart.clone(),
            together_through: self.together_through.clone(),
            had_their_turn: self.had_their_turn.clone(),
            failed: self.failed.iter().filter(|t| !out(t)).cloned().collect(),
        };
        (ask, dropped)
    }

    /// Of `may_owe` (in ascending order), the chains this pass reads together, at most `most` of
    /// them, in turn from past the last one read so, and those it reads on their own: the ones
    /// a caller waits on, the ones whose head a caller asked for and the ones in `apart`. And
    /// whether it leaves out a chain that is to be read together. While it does, a chain
    /// whose pass failed since the pages last came round is left out too, unless a caller waits
    /// on it: a key that is down is not asked at each page.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn together(
        &self,
        may_owe: Vec<TenantId>,
        most: usize,
    ) -> (Vec<TenantId>, Vec<TenantId>, bool) {
        let waited: std::collections::BTreeSet<&TenantId> =
            self.wanted.iter().chain(self.requests.keys()).collect();
        let (mut alone, shared): (Vec<TenantId>, Vec<TenantId>) = may_owe
            .into_iter()
            .partition(|t| self.apart.contains(t) || waited.contains(t));
        let through = self.together_through.as_ref();
        let page = round_robin(&shared, through, most);
        let left = page.len() < shared.len();
        if left && !comes_round(&page, through) {
            alone.retain(|t| waited.contains(t) || !self.had_their_turn.contains(t));
        }
        (page, alone, left)
    }

    /// Whether the chain of `tenant`, whose head is `head` now, may owe something: its head
    /// moved since the signer last read it, or its last pass did not answer `Ok`. A store whose
    /// list of chains reads no checkpoint (Postgres: only `trust.rs` reads them) visits these.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn may_owe(&self, tenant: &TenantId, head: u64) -> bool {
        head > 0 && (self.observed.get(tenant) != Some(&head) || !self.ok.contains(tenant))
    }

    /// The chains this pass serves, in order, from the chains that owe a boundary
    /// (`boundary_owed`) and those a caller waits on ([`round_robin`]); and whether it leaves
    /// out a chain that owes and is not resting (the cap). A resting chain is not skipped: the
    /// round goes on past the chain that failed, so it comes round again only once every other
    /// owed chain has had its turn, and then it is served like any other. It only does not
    /// count as left out, so a round whose only chains left are resting ones waits for the
    /// retry instead of running the next pass at once.
    pub(crate) fn chosen(
        &self,
        boundary_owed: impl IntoIterator<Item = TenantId>,
    ) -> (Vec<TenantId>, bool) {
        let mut owed: Vec<TenantId> = boundary_owed.into_iter().collect();
        owed.extend(self.wanted.iter().cloned());
        owed.sort();
        owed.dedup();
        let chosen = round_robin(&owed, self.cursor.as_ref(), self.cap);
        let more = owed
            .iter()
            .any(|t| !chosen.contains(t) && !self.resting.contains(t));
        (chosen, more)
    }
}

/// Whether `page`, read past the chain `through`, begins the round of the chains anew.
fn comes_round(page: &[TenantId], through: Option<&TenantId>) -> bool {
    page.iter().any(|t| Some(t) <= through)
}

impl<E: Clone> ChainBook<E> {
    /// Tests: serve at most `cap` chains a pass.
    #[cfg(any(test, all(feature = "testing", feature = "postgres")))]
    pub(crate) fn set_cap(&mut self, cap: usize) {
        self.cap = cap.max(1);
    }

    /// Tests: whether anything is kept of a caller.
    #[cfg(test)]
    pub(crate) fn has_callers(&self) -> bool {
        !self.callers.is_empty()
    }

    /// A caller waits for `tenant`'s chain in pass `want` or later, with a checkpoint of its
    /// head at `head_request` when set. It reads its [`answer`](Self::answer), and says when it
    /// [leaves](Self::leave). `want` is a pass that did not begin yet.
    pub(crate) fn ask(
        &mut self,
        tenant: &TenantId,
        want: u64,
        head_request: Option<OffsetDateTime>,
    ) {
        Asked::add(&mut self.wanted, tenant, want, ());
        let callers = self.callers.entry(tenant.clone()).or_default();
        let none = Callers {
            count: 0,
            answer: None,
        };
        callers.entry(want).or_insert(none).count += 1;
        if let Some(now) = head_request {
            Asked::add(&mut self.requests, tenant, want, now);
        }
    }

    /// What pass `pass` takes when it starts.
    pub(crate) fn begin(&self, pass: u64) -> PassAsk {
        PassAsk {
            wanted: self
                .wanted
                .iter()
                .filter(|(_, a)| a.first.0 <= pass)
                .map(|(t, _)| t.clone())
                .collect(),
            requests: self
                .requests
                .iter()
                .filter(|(_, a)| a.first.0 <= pass)
                .map(|(t, a)| (t.clone(), a.first.1))
                .collect(),
            observed: self.observed.clone(),
            cursor: self.cursor.clone(),
            ok: self
                .served
                .iter()
                .filter(|(_, (_, r))| r.is_ok())
                .map(|(t, _)| t.clone())
                .collect(),
            cap: self.cap,
            resting: self.resting.clone(),
            apart: self
                .served
                .iter()
                .filter(|(_, (_, r))| r.is_err())
                .map(|(t, _)| t)
                .chain(&self.apart)
                .chain(self.gave_way.keys())
                .cloned()
                .collect(),
            together_through: self.together_through.clone(),
            had_their_turn: self.had_their_turn.clone(),
            failed: self.failed(|_| true).into_iter().collect(),
        }
    }

    /// Pass `pass` read the chains of `page` together. Those of `settled`, each with the head it
    /// was read at, owe nothing: they count as served. The others are read on their own from now
    /// on, until a pass served them.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn read_together(
        &mut self,
        pass: u64,
        page: &[TenantId],
        settled: &BTreeMap<TenantId, u64>,
    ) {
        for t in page {
            match settled.get(t) {
                Some(head) => {
                    self.observed.insert(t.clone(), *head);
                    self.served.insert(t.clone(), (pass, Ok(())));
                }
                None => drop(self.apart.insert(t.clone())),
            }
        }
        if comes_round(page, self.together_through.as_ref()) {
            self.had_their_turn.clear();
        }
        if let Some(last) = page.last() {
            self.together_through = Some(last.clone());
        }
    }

    /// Pass `pass` ended, `more` when it left out a chain that owes and is not resting (the
    /// cap): whether the next pass runs at once. It does when `more`, and then the chains whose
    /// pass failed in this pass (with an error `skip` does not pass over), and those that gave way
    /// in it, rest: they no longer count as left out, so once only resting chains are left the
    /// passes wait for the retry.
    /// A resting chain is still served when the round comes back to it (see
    /// [`PassAsk::chosen`]), and its rest ends when a pass serves it, so a chain that failed
    /// once is served again within one round however many chains owe. While pages of chains are
    /// left to be read together, that round begins for it when those pages come round.
    pub(crate) fn after_pass(&mut self, pass: u64, more: bool, skip: impl Fn(&E) -> bool) -> bool {
        self.cursor = self.round.take().or(self.cursor.take());
        if !more {
            self.resting.clear();
            self.had_their_turn.clear();
            return false;
        }
        let failed: Vec<TenantId> = self
            .served
            .iter()
            .filter(|(_, (p, r))| *p == pass && r.as_ref().is_err_and(|e| !skip(e)))
            .map(|(t, _)| t.clone())
            .collect();
        self.had_their_turn.extend(failed.iter().cloned());
        self.resting.extend(failed);
        let waits = self.gave_way.iter().filter(|(_, p)| **p == pass);
        self.resting.extend(waits.map(|(t, _)| t.clone()));
        true
    }

    /// Pass `pass` meets what callers asked of `tenant`, and answers those who have no answer yet.
    fn meet(&mut self, tenant: &TenantId, pass: u64, result: &Result<(), E>) {
        Asked::meet(&mut self.requests, tenant, pass);
        Asked::meet(&mut self.wanted, tenant, pass);
        let Some(callers) = self.callers.get_mut(tenant) else {
            return;
        };
        for (_, met) in callers.range_mut(..=pass) {
            met.answer.get_or_insert_with(|| result.clone());
        }
    }

    /// Pass `pass` served `tenant` with `result`; it read the chain's head at `head` when it
    /// did. Its request and its waiters for that pass are met.
    pub(crate) fn served(
        &mut self,
        pass: u64,
        tenant: &TenantId,
        head: Option<u64>,
        result: Result<(), E>,
    ) {
        self.meet(tenant, pass, &result);
        if let Some(h) = head {
            self.observed.insert(tenant.clone(), h);
        }
        self.cursor = Some(tenant.clone());
        self.resting.remove(tenant);
        self.gave_way.remove(tenant);
        self.apart.remove(tenant);
        self.had_their_turn.remove(tenant);
        self.served.insert(tenant.clone(), (pass, result));
    }

    /// The chain of `tenant` waits for its keys, as pass `pass` found: it has no answer yet, so
    /// its request, its waiters and the head it had when it was last served stay. Those of pass
    /// `answered`, whose targets are signed now, are met. The round goes on past it.
    pub(crate) fn gives_way(&mut self, pass: u64, tenant: &TenantId, answered: Option<u64>) {
        // A pass after it can have failed meanwhile, and answered.
        let newer = |before: &u64| self.served.get(tenant).is_none_or(|(p, _)| p < before);
        if let Some(before) = answered.filter(newer) {
            self.served(before, tenant, None, Ok(()));
        }
        self.cursor = Some(tenant.clone());
        self.had_their_turn.remove(tenant);
        self.gave_way.insert(tenant.clone(), pass);
    }

    /// The pass that runs serves `last` as the last one in turn: the next round starts past it,
    /// whatever else the pass serves.
    pub(crate) fn round_at(&mut self, last: Option<&TenantId>) {
        self.round = last.cloned();
    }

    /// The chains of `tenants` wait for their keys still, so pass `pass` leaves them out: it has no
    /// answer for them, whatever an earlier one had.
    pub(crate) fn wait_on(&mut self, pass: u64, tenants: &std::collections::BTreeSet<TenantId>) {
        for t in tenants {
            self.gave_way.entry(t.clone()).or_insert(pass);
        }
    }

    /// Pass `pass` could not read which chains there are, for the reason `error`: the callers
    /// waiting on `wanted` get that error. It counts as a failure
    /// ([`any_failed_but`](Self::any_failed_but)) until a pass can ([`read`](Self::read)), and
    /// not as one of those chains.
    pub(crate) fn unread(&mut self, pass: u64, wanted: &[TenantId], error: E) {
        for t in wanted {
            self.turn_away(pass, t, error.clone());
        }
        self.unread = Some(error);
    }

    /// Pass `pass` answers the callers waiting on `tenant` with `error`, which says nothing of what
    /// the last pass that served the chain found: that stays.
    pub(crate) fn turn_away(&mut self, pass: u64, tenant: &TenantId, error: E) {
        self.meet(tenant, pass, &Err(error));
    }

    /// A pass read which chains there are, or this node has none to look at.
    pub(crate) fn read(&mut self) {
        self.unread = None;
    }

    /// Why the last pass could not read which chains there are, if it could not.
    pub(crate) fn why_unread(&self) -> Option<&E> {
        self.unread.as_ref()
    }

    /// The answer for the callers who [asked](Self::ask) for the chain of `tenant` in pass `want`
    /// or a later one: that of the first such pass that served the chain or turned its callers
    /// away.
    pub(crate) fn answer(&self, tenant: &TenantId, want: u64) -> Option<Result<(), E>> {
        self.callers.get(tenant)?.get(&want)?.answer.clone()
    }

    /// Whether there is an [`answer`](Self::answer).
    pub(crate) fn is_answered(&self, tenant: &TenantId, want: u64) -> bool {
        let callers = self.callers.get(tenant).and_then(|c| c.get(&want));
        callers.is_some_and(|c| c.answer.is_some())
    }

    /// A caller who asked for the chains of `tenants` in pass `want` waits no more. What it asked
    /// for is still done.
    pub(crate) fn leave(&mut self, tenants: &[TenantId], want: u64) {
        for tenant in tenants {
            let Some(callers) = self.callers.get_mut(tenant) else {
                continue;
            };
            if let Some(same) = callers.get_mut(&want) {
                same.count -= 1;
                if same.count == 0 {
                    callers.remove(&want);
                }
            }
            if callers.is_empty() {
                self.callers.remove(tenant);
            }
        }
    }

    /// Whether any chain's last pass failed, or the last pass could not read which chains there
    /// are, with an error `skip` does not pass over.
    pub(crate) fn any_failed_but(&self, skip: impl Fn(&E) -> bool) -> bool {
        self.unread.as_ref().is_some_and(|e| !skip(e)) || self.any_chain_failed_but(skip)
    }

    /// Whether any chain's last pass failed with an error `skip` does not pass over.
    pub(crate) fn any_chain_failed_but(&self, skip: impl Fn(&E) -> bool) -> bool {
        self.served
            .values()
            .any(|(_, r)| r.as_ref().is_err_and(|e| !skip(e)))
    }

    /// The chains whose last pass failed with an error `which` picks.
    pub(crate) fn failed(&self, which: impl Fn(&E) -> bool) -> Vec<TenantId> {
        let failed = |(_, r): &(u64, Result<(), E>)| r.as_ref().is_err_and(&which);
        let chains = self.served.iter().filter(|(_, answer)| failed(answer));
        chains.map(|(t, _)| t.clone()).collect()
    }

    /// The chains of `tenants`, whose last pass failed, have no key any more: they are answered
    /// `no_key` instead.
    pub(crate) fn lost_their_keys(&mut self, tenants: &[TenantId], no_key: &E) {
        for t in tenants {
            if let Some((_, r @ Err(_))) = self.served.get_mut(t) {
                *r = Err(no_key.clone());
            }
        }
    }

    /// Whether a caller still waits on a chain that does not wait for its keys (an asked pass left
    /// it out).
    pub(crate) fn has_waiters(&self) -> bool {
        self.wanted.keys().any(|t| !self.gave_way.contains_key(t))
    }

    /// A commit of this process wrote `head` on `tenant`'s chain, and `boundary` when the
    /// batch had one. The newer seq is kept.
    pub(crate) fn hand_off(&mut self, tenant: &TenantId, head: Link, boundary: Option<Link>) {
        let h = self.handed.entry(tenant.clone()).or_default();
        if let Some(b) = boundary {
            if h.boundary.as_ref().is_none_or(|(s, _)| b.0 >= *s) {
                h.boundary = Some(b);
            }
        }
        if h.head.as_ref().is_none_or(|(s, _)| head.0 >= *s) {
            h.head = Some(head);
        }
    }

    /// This process stored a checkpoint of `tenant`'s chain at `seq`.
    pub(crate) fn trust(&mut self, tenant: &TenantId, seq: u64) {
        let h = self.handed.entry(tenant.clone()).or_default();
        h.trusted = h.trusted.max(seq);
    }

    /// What `tenant`'s chain handed over.
    pub(crate) fn handed(&self, tenant: &TenantId) -> Handed {
        self.handed.get(tenant).cloned().unwrap_or_default()
    }
}

/// Log that a pass could not read which chains there are, or that one can again: the first of a
/// row of such passes, `was` saying whether the pass before could not, and `now` why this one
/// could not. The default chain is not concerned, so this is apart from what a signer logs of
/// its own failures.
pub(crate) fn log_unread<E: std::fmt::Display>(
    was: bool,
    now: Option<&E>,
    retry_every: std::time::Duration,
) {
    match (now, was) {
        (Some(e), false) => tracing::error!(
            error = %e,
            "attenuo-audit: the checkpoint signer cannot read the list of the tenants' chains: no \
             checkpoint of theirs is signed until it can; it tries again every {} s",
            retry_every.as_secs()
        ),
        (None, true) => tracing::warn!(
            "attenuo-audit: the checkpoint signer reads the list of the tenants' chains again"
        ),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(n: &str) -> TenantId {
        TenantId::parse(n).unwrap()
    }

    /// Two callers ask for a checkpoint of one chain's head, the second while the pass of the
    /// first runs: that pass meets the first only. The next one is asked for the chain and its
    /// head again, at the time the second named, and reads the chain on its own.
    #[test]
    fn a_caller_that_asks_while_a_pass_runs_is_met_by_the_next() {
        let mut b: ChainBook<String> = ChainBook::default();
        let (early, late) = (
            time::OffsetDateTime::UNIX_EPOCH,
            time::OffsetDateTime::UNIX_EPOCH + time::Duration::hours(1),
        );
        b.ask(&t("acme"), 5, Some(early));
        b.ask(&t("beta"), 5, None);
        assert_eq!(b.begin(5).requests, BTreeMap::from([(t("acme"), early)]));
        // Pass 5 runs.
        b.ask(&t("acme"), 6, Some(late));
        b.served(5, &t("acme"), Some(2), Ok(()));
        b.served(5, &t("beta"), Some(2), Ok(()));
        assert!(b.has_waiters());
        let ask = b.begin(6);
        assert_eq!(ask.wanted, [t("acme")]);
        assert_eq!(ask.requests, BTreeMap::from([(t("acme"), late)]));
        let (page, alone, _) = ask.together(vec![t("acme"), t("beta")], 9);
        assert_eq!((page, alone), (vec![t("beta")], vec![t("acme")]));
        b.served(6, &t("acme"), Some(3), Ok(()));
        assert!(!b.has_waiters() && b.begin(7).requests.is_empty());
    }

    /// The chains read together go round in turn from past the last one read, and those a caller
    /// waits on, those whose pass failed and those such a read did not settle are read on their
    /// own, the last until a pass served them.
    #[test]
    fn the_chains_read_together_go_round_and_leave_out_those_to_read_alone() {
        let mut b: ChainBook<String> = ChainBook::default();
        let may_owe: Vec<TenantId> = ["a", "b", "c", "d", "e", "f"].map(t).into();
        b.served(1, &t("b"), Some(3), Err("down".into()));
        b.ask(&t("c"), 2, None);
        let (page, alone, left) = b.begin(2).together(may_owe.clone(), 2);
        assert_eq!(page, [t("a"), t("d")]);
        assert_eq!(alone, [t("b"), t("c")]);
        assert!(left);
        // a owes nothing; d is read on its own from now on.
        b.read_together(2, &page, &BTreeMap::from([(t("a"), 7)]));
        assert!(!b.begin(3).may_owe(&t("a"), 7));
        assert!(b.begin(3).may_owe(&t("a"), 8));
        assert!(b.begin(3).may_owe(&t("d"), 7));
        b.served(2, &t("c"), Some(3), Ok(()));
        let (page, alone, left) = b.begin(3).together(may_owe.clone(), 2);
        assert_eq!(page, [t("e"), t("f")]);
        assert_eq!(alone, [t("b"), t("d")]);
        assert!(left);
        b.read_together(3, &page, &BTreeMap::new());
        for name in ["b", "d"] {
            b.served(3, &t(name), Some(3), Ok(()));
        }
        // Round again, whatever the page before found.
        let (page, alone, left) = b.begin(4).together(may_owe, 9);
        assert_eq!(page, [t("a"), t("b"), t("c"), t("d")]);
        assert_eq!(alone, [t("e"), t("f")]);
        assert!(!left);
        assert!(b.begin(4).together(Vec::new(), 9).0.is_empty());
    }

    /// While pages are left a chain whose pass failed is asked again once in a round of the pages
    /// only, and with the last page. One that a caller waits on is asked in every pass.
    #[test]
    fn a_chain_that_failed_rests_until_the_pages_come_round() {
        let mut b: ChainBook<String> = ChainBook::default();
        let may_owe: Vec<TenantId> = ["a", "b", "c", "d", "e", "f"].map(t).into();
        b.served(1, &t("c"), Some(3), Err("down".into()));
        assert!(b.after_pass(1, true, |_| false));
        // The others have new records all the time.
        for (pass, pages, asked) in [
            (2, ["a", "b"], false),
            (3, ["d", "e"], false),
            (4, ["f", "a"], true),
            (5, ["b", "d"], false),
            (6, ["e", "f"], false),
            (7, ["a", "b"], true),
        ] {
            let (page, alone, left) = b.begin(pass).together(may_owe.clone(), 2);
            assert_eq!((page.clone(), left), (pages.map(t).into(), true), "{pass}");
            assert_eq!(alone, if asked { vec![t("c")] } else { vec![] }, "{pass}");
            b.read_together(pass, &page, &page.iter().map(|t| (t.clone(), 7)).collect());
            if asked {
                b.served(pass, &t("c"), Some(3), Err("down".into()));
            }
            b.after_pass(pass, true, |_| false);
        }
        // With the last page it is asked again, though that page does not come round.
        let last = ["c", "d", "e", "f"].map(t).into();
        let (page, alone, left) = b.begin(8).together(last, 9);
        assert_eq!((page.len(), alone, left), (3, vec![t("c")], false));
        b.ask(&t("c"), 8, None);
        let (page, alone, _) = b.begin(8).together(may_owe.clone(), 2);
        assert_eq!((page, alone), (["d", "e"].map(t).into(), vec![t("c")]));
        // Nothing is left out.
        let (_, alone, left) = b.begin(7).together(may_owe, 9);
        assert_eq!((alone, left), (vec![t("c")], false));
    }

    /// Two chains failed, and the key of `c` is back; `e` owes at every look. Though a pass serves
    /// one chain, each has its turn in a round of the pages or two, however long the others have
    /// new records, and the key that is down is asked once in a round.
    #[test]
    fn a_chain_whose_key_is_back_is_served_while_pages_are_left() {
        let mut b: ChainBook<String> = ChainBook::default();
        b.set_cap(1);
        let may_owe: Vec<TenantId> = ["a", "b", "c", "d", "e", "f"].map(t).into();
        for name in ["c", "f"] {
            b.served(1, &t(name), Some(3), Err("down".into()));
        }
        b.after_pass(1, true, |_| false);
        let mut serves = Vec::new();
        for pass in 2..22 {
            let ask = b.begin(pass);
            let (page, mut alone, left) = ask.together(may_owe.clone(), 2);
            assert!(left);
            let settled = page.iter().filter(|p| **p != t("e"));
            let settled = settled.map(|t| (t.clone(), 7)).collect();
            b.read_together(pass, &page, &settled);
            alone.extend(page.into_iter().filter(|t| !settled.contains_key(t)));
            let (chosen, _) = ask.chosen(alone);
            b.round_at(chosen.last());
            for t in chosen {
                let down = t.as_str() == "f";
                let answer = if down { Err("down".into()) } else { Ok(()) };
                b.served(pass, &t, Some(3), answer);
                serves.push(t.to_string());
            }
            b.after_pass(pass, true, |_| false);
        }
        let first = serves.iter().position(|t| t == "c");
        assert!(first.is_some_and(|at| at < 6), "{serves:?}");
        // 20 passes of two of at least four chains are ten rounds at most.
        let asked = serves.iter().filter(|t| *t == "f").count();
        assert!((2..=10).contains(&asked), "{serves:?}");
    }

    /// A chain that waits for its keys is read in every pass while pages are left: what was
    /// opened for it is signed at once.
    #[test]
    fn a_chain_that_waits_for_its_keys_does_not_wait_for_the_pages() {
        let mut b: ChainBook<String> = ChainBook::default();
        // Its pass had failed before.
        b.served(1, &t("a"), Some(3), Err("down".into()));
        b.after_pass(1, true, |_| false);
        b.gives_way(2, &t("a"), None);
        b.after_pass(2, true, |_| false);
        let (_, alone, left) = b.begin(3).together(["a", "b", "c"].map(t).into(), 1);
        assert_eq!((alone, left), (vec![t("a")], true));
    }

    /// A chain whose pass failed is named to the passes until one answers for it. When it has lost
    /// its key it is answered that instead, and callers turned away leave what the pass found.
    #[test]
    fn a_failed_chain_is_named_until_it_is_answered() {
        let mut b: ChainBook<String> = ChainBook::default();
        for (name, answer) in [
            ("a", Err("down".into())),
            ("b", Ok(())),
            ("c", Err("bad".into())),
        ] {
            b.served(1, &t(name), Some(3), answer);
        }
        let found = |b: &ChainBook<String>, name| b.served.get(&t(name)).map(|(_, r)| r.clone());
        assert_eq!(b.begin(2).failed, ["a", "c"].map(t).into());
        assert_eq!(
            b.begin(2).without(|n| *n == t("a")).0.failed,
            [t("c")].into()
        );
        assert_eq!(b.failed(|e| e == "down"), [t("a")]);
        b.lost_their_keys(&["a", "b", "none"].map(t), &"no key".into());
        assert_eq!(found(&b, "a"), Some(Err("no key".into())));
        assert_eq!(found(&b, "b"), Some(Ok(())));
        assert_eq!(found(&b, "none"), None);
        b.ask(&t("c"), 2, Some(OffsetDateTime::UNIX_EPOCH));
        b.turn_away(2, &t("c"), "no key".into());
        assert_eq!(b.answer(&t("c"), 2), Some(Err("no key".into())));
        assert_eq!(b.failed(|e| e == "bad"), [t("c")]);
        assert!(!b.has_waiters() && b.begin(3).requests.is_empty());
        b.served(3, &t("c"), Some(3), Ok(()));
        assert!(b.begin(4).failed.contains(&t("a")) && b.failed(|e| e == "bad").is_empty());
    }

    /// Each caller has the answer of the first pass that met what it asked for, however many ran
    /// since: one nobody asked for (the signer looks again at a chain that failed), or one that
    /// met another caller. A pass that ran before those it waits for answers nobody.
    #[test]
    fn no_later_pass_changes_the_answer_of_a_caller() {
        let mut b: ChainBook<String> = ChainBook::default();
        let a = t("a");
        let failed = |why: &str| Some(Err(why.to_string()));
        b.ask(&a, 2, Some(OffsetDateTime::UNIX_EPOCH));
        b.served(1, &a, Some(3), Ok(()));
        assert_eq!(b.answer(&a, 2), None);
        b.served(2, &a, Some(3), Err("down".into()));
        b.served(3, &a, Some(3), Ok(()));
        assert!(b.failed(|_| true).is_empty());
        b.ask(&a, 4, None);
        b.served(4, &a, Some(3), Ok(()));
        b.ask(&a, 5, None);
        b.turn_away(6, &a, "unread".into());
        b.ask(&a, 7, None);
        b.served(7, &a, Some(3), Err("again".into()));
        b.lost_their_keys(std::slice::from_ref(&a), &"no key".into());
        b.served(8, &a, Some(3), Ok(()));
        for (want, answer) in [
            (2, failed("down")),
            (4, Some(Ok(()))),
            (5, failed("unread")),
            (7, failed("again")),
        ] {
            assert_eq!(b.answer(&a, want), answer, "{want}");
        }
    }

    /// Callers who wait for one pass share its answer until the last of them has left, also one
    /// that leaves with no answer. Nothing is kept of them then, but what they asked for is done.
    #[test]
    fn an_answer_is_kept_until_the_last_caller_has_left() {
        let mut b: ChainBook<String> = ChainBook::default();
        let both = ["a", "b"].map(t);
        for name in both.iter().chain(&both) {
            b.ask(name, 2, None);
        }
        b.ask(&both[0], 3, None);
        b.leave(&both, 2);
        b.served(2, &both[0], None, Ok(()));
        assert_eq!(b.answer(&both[0], 2), Some(Ok(())));
        b.leave(&both, 2);
        assert_eq!(b.answer(&both[0], 2), None);
        assert_eq!(b.callers.keys().collect::<Vec<_>>(), [&both[0]]);
        b.leave(&both[..1], 3);
        assert!(!b.has_callers());
        assert_eq!(b.begin(3).wanted, both);
    }

    /// A chain that had no key when the pass began is no longer among those waited on. When it
    /// has one again in the same pass, the checkpoint of its head that was asked for still keeps
    /// it from the chains read together, which are not looked at for that.
    #[test]
    fn a_chain_whose_head_was_asked_for_is_read_alone() {
        let mut b: ChainBook<String> = ChainBook::default();
        b.ask(&t("a"), 2, Some(OffsetDateTime::UNIX_EPOCH));
        let (ask, dropped) = b.begin(2).without(|_| true);
        assert_eq!((ask.wanted.len(), dropped), (0, vec![t("a")]));
        let (page, alone, _) = ask.together(["a", "b"].map(t).into(), 9);
        assert_eq!((page, alone), (vec![t("b")], vec![t("a")]));
    }

    /// A chain that waits for its keys is not read together with others, whether a pass found so
    /// or left it out because its entries are being opened, until a pass served it.
    #[test]
    fn a_chain_that_waits_for_its_keys_is_read_alone() {
        let mut b: ChainBook<String> = ChainBook::default();
        let may_owe: Vec<TenantId> = ["a", "b", "c"].map(t).into();
        b.gives_way(1, &t("a"), None);
        b.wait_on(1, &std::collections::BTreeSet::from([t("b")]));
        for pass in [2, 3] {
            let (page, alone, _) = b.begin(pass).together(may_owe.clone(), 9);
            assert_eq!((page, alone), (vec![t("c")], vec![t("a"), t("b")]));
        }
        b.served(3, &t("a"), Some(5), Ok(()));
        let (page, alone, _) = b.begin(4).together(may_owe, 9);
        assert_eq!((page, alone), (vec![t("a"), t("c")], vec![t("b")]));
    }

    /// A chain read together with others counts as served in that pass and moves no turn of the
    /// chains served one by one.
    #[test]
    fn a_chain_settled_with_others_keeps_the_round_of_the_others() {
        let mut b: ChainBook<String> = ChainBook::default();
        b.served(1, &t("b"), Some(3), Ok(()));
        b.read_together(2, &[t("a")], &BTreeMap::from([(t("a"), 7)]));
        assert_eq!(b.begin(3).cursor, Some(t("b")));
        assert_eq!(b.served.get(&t("a")), Some(&(2, Ok(()))));
    }

    #[test]
    fn a_pass_takes_only_what_was_asked_of_it_or_before() {
        let mut b: ChainBook<String> = ChainBook::default();
        let now = time::OffsetDateTime::UNIX_EPOCH;
        b.ask(&t("acme"), 3, Some(now));
        b.ask(&t("beta"), 5, None);
        let ask = b.begin(4);
        assert_eq!(ask.wanted, [t("acme")]);
        assert!(ask.requests.contains_key(&t("acme")));
        b.served(4, &t("acme"), Some(7), Ok(()));
        assert_eq!(b.answer(&t("acme"), 3), Some(Ok(())));
        assert_eq!(
            b.answer(&t("beta"), 5),
            None,
            "pass 4 does not answer a wait for 5"
        );
        assert_eq!(b.begin(5).wanted, [t("beta")]);
        assert_eq!(b.begin(5).observed.get(&t("acme")), Some(&7));
    }

    #[test]
    fn the_round_goes_on_past_the_last_chain_served() {
        let mut b: ChainBook<String> = ChainBook::default();
        b.set_cap(1);
        let owed = [t("a"), t("b"), t("c")];
        let mut order = Vec::new();
        for pass in 1..=4 {
            let (chosen, _) = b.begin(pass).chosen(owed.iter().cloned());
            assert_eq!(chosen.len(), 1);
            b.served(pass, &chosen[0], None, Ok(()));
            order.push(chosen[0].clone());
        }
        assert_eq!(order, [t("a"), t("b"), t("c"), t("a")]);
    }

    /// Plan PR 7: a chain whose pass fails while the cap left chains out rests until the
    /// round ends: the next pass, at once, serves the chains left out and not it, and once the
    /// round ends every chain is served again.
    #[test]
    fn a_failed_chain_rests_while_the_round_goes_on_at_once() {
        let mut b: ChainBook<String> = ChainBook::default();
        b.set_cap(1);
        let owed = [t("a"), t("b")];
        let (chosen, more) = b.begin(1).chosen(owed.iter().cloned());
        assert_eq!((chosen.clone(), more), (vec![t("a")], true));
        b.served(1, &t("a"), None, Err("down".into()));
        assert!(
            b.after_pass(1, more, |_| false),
            "the round goes on at once"
        );
        let (chosen, more) = b.begin(2).chosen(owed.iter().cloned());
        assert_eq!(
            (chosen, more),
            (vec![t("b")], false),
            "a rests, b is served"
        );
        b.served(2, &t("b"), None, Ok(()));
        assert!(!b.after_pass(2, more, |_| false), "the round ended");
        let (chosen, _) = b.begin(3).chosen(owed.iter().cloned());
        assert_eq!(chosen, [t("a")], "a is served again after the round");
        // An error `skip` passes over does not rest.
        b.served(3, &t("a"), None, Err("no key".into()));
        assert!(b.after_pass(3, true, |e| e == "no key"));
        assert!(b.begin(4).resting.is_empty());
    }

    /// A pass that cannot read the list of the chains answers those who wait on it, and counts as failed
    /// until a pass can: not as a failure of the chains they wait on, which may have nothing to
    /// be served for again. What a chain's own last pass answered stays.
    #[test]
    fn a_pass_that_reads_no_chain_is_no_failure_of_the_chains_waited_on() {
        let mut b: ChainBook<String> = ChainBook::default();
        let now = time::OffsetDateTime::UNIX_EPOCH;
        b.served(1, &t("down"), Some(3), Err("signer".into()));
        b.served(1, &t("fine"), Some(3), Ok(()));
        for name in ["down", "fine", "empty"] {
            b.ask(&t(name), 2, Some(now));
        }
        b.ask(&t("later"), 3, None);
        let wanted = b.begin(2).wanted;
        b.unread(2, &wanted, "list".into());
        for name in ["down", "fine", "empty"] {
            assert_eq!(b.answer(&t(name), 2), Some(Err("list".into())), "{name}");
            assert_eq!(b.answer(&t(name), 3), None, "{name}");
        }
        assert_eq!(b.why_unread(), Some(&"list".to_string()));
        assert!(b.any_failed_but(|e| e == "signer"));
        let ask = b.begin(3);
        assert_eq!(ask.wanted, [t("later")], "the others are answered");
        assert!(ask.requests.is_empty());
        b.read();
        assert!(!b.any_failed_but(|e| e == "signer"), "none of the list");
        assert!(
            b.any_failed_but(|e| e == "list"),
            "a chain that failed by itself still counts"
        );
    }

    /// A chain that failed once while more chains owe than one pass serves, on every pass, is
    /// served again within one round: its rest does not last as long as the load does, and a
    /// caller waiting on it is answered.
    #[test]
    fn a_chain_that_failed_once_is_served_again_within_a_round_under_load() {
        let mut b: ChainBook<String> = ChainBook::default();
        b.set_cap(2);
        let owed: Vec<TenantId> = ["a", "b", "c", "d", "e"].into_iter().map(t).collect();
        let mut failed_once = false;
        let mut served_ok_at = None;
        for pass in 1..=12u64 {
            // Every chain owes on every pass, and a caller waits on `a` from pass 2.
            if pass == 2 {
                b.ask(&t("a"), pass, None);
            }
            let (chosen, more) = b.begin(pass).chosen(owed.iter().cloned());
            assert!(more, "pass {pass}: more chains owe than one pass serves");
            for c in &chosen {
                let result = if *c == t("a") && !failed_once {
                    failed_once = true;
                    Err("down".to_string())
                } else {
                    Ok(())
                };
                if *c == t("a") && result.is_ok() && served_ok_at.is_none() {
                    served_ok_at = Some(pass);
                }
                b.served(pass, c, None, result);
            }
            assert!(b.after_pass(pass, more, |_| false));
        }
        assert!(failed_once);
        // Five chains at two a pass: a round is three passes, so `a` (failed in pass 1) is
        // served again by pass 4.
        let at = served_ok_at.expect("a is served again under load");
        assert!(at <= 4, "a was served again only in pass {at}");
        assert!(!b.has_waiters(), "the caller waiting on a was answered");
        assert!(b.begin(13).resting.is_empty(), "a's rest ended");
    }

    /// A chain that waits for its keys is not answered: its waiters and its request stay, no pass
    /// runs at once for them, and the round goes on past it. It rests while the round goes on at
    /// once for others. What an earlier pass found owed is answered when that is signed.
    #[test]
    fn a_chain_that_waits_for_its_keys_has_no_answer_and_does_not_keep_the_passes_running() {
        let mut b: ChainBook<String> = ChainBook::default();
        b.set_cap(1);
        let now = time::OffsetDateTime::UNIX_EPOCH;
        let owed = [t("a"), t("b")];
        b.served(1, &t("a"), Some(3), Ok(()));
        b.served(1, &t("b"), Some(3), Ok(()));
        b.ask(&t("a"), 2, Some(now));
        let (chosen, more) = b.begin(2).chosen(owed.iter().cloned());
        assert_eq!((chosen, more), (vec![t("a")], true));
        b.gives_way(2, &t("a"), None);
        assert_eq!(b.answer(&t("a"), 2), None);
        assert!(!b.has_waiters(), "it waits for its keys, not for a pass");
        assert!(b.after_pass(2, more, |_| false), "b was left out");
        let ask = b.begin(3);
        assert_eq!((ask.wanted.len(), ask.requests.len()), (1, 1));
        assert_eq!(ask.observed.get(&t("a")), Some(&3));
        let (chosen, more) = ask.chosen(owed.iter().cloned());
        assert_eq!((chosen, more), (vec![t("b")], false), "a rests");
        // A second caller asks. The first is answered with what pass 2 found, the second waits on.
        b.ask(&t("a"), 4, None);
        assert!(!b.has_waiters());
        b.gives_way(4, &t("a"), Some(2));
        assert_eq!(b.answer(&t("a"), 2), Some(Ok(())));
        assert_eq!(b.answer(&t("a"), 4), None);
        let ask = b.begin(4);
        assert_eq!((ask.wanted.len(), ask.requests.len()), (1, 0));
        b.served(5, &t("a"), Some(9), Ok(()));
        assert_eq!(b.answer(&t("a"), 4), Some(Ok(())));
        b.ask(&t("a"), 6, None);
        assert!(
            b.has_waiters(),
            "a chain that has its keys is waited for again"
        );
    }

    /// A chain whose thread runs still waits, though a pass answered for it meanwhile: no pass runs
    /// at once for who asks then. What the thread opened for an earlier pass takes nothing back
    /// that a later one answered.
    #[test]
    fn an_answer_while_a_chain_waits_for_its_keys_does_not_end_the_wait() {
        let mut b: ChainBook<String> = ChainBook::default();
        b.ask(&t("a"), 1, None);
        b.gives_way(1, &t("a"), None);
        b.ask(&t("a"), 2, None);
        b.served(2, &t("a"), None, Err("down".into()));
        b.ask(&t("a"), 3, None);
        assert!(b.has_waiters());
        b.wait_on(3, &[t("a")].into());
        assert!(!b.has_waiters());
        b.gives_way(4, &t("a"), Some(1));
        assert_eq!(b.answer(&t("a"), 2), Some(Err("down".into())));
        assert_eq!(b.answer(&t("a"), 3), None);
        b.gives_way(5, &t("a"), Some(4));
        assert_eq!(b.answer(&t("a"), 3), Some(Ok(())));
        b.ask(&t("a"), 6, None);
        b.unread(6, &[t("a")], "unread".into());
        b.gives_way(7, &t("a"), Some(5));
        assert_eq!(b.answer(&t("a"), 6), Some(Err("unread".into())));
    }

    /// A chain served beside the round does not move it.
    #[test]
    fn a_chain_beside_the_round_does_not_move_it() {
        let mut b: ChainBook<String> = ChainBook::default();
        b.set_cap(1);
        let owed = [t("a"), t("b"), t("c")];
        let (chosen, more) = b.begin(1).chosen(owed.iter().cloned());
        assert_eq!(chosen, [t("a")]);
        b.round_at(chosen.last());
        b.served(1, &t("a"), Some(1), Ok(()));
        b.served(1, &t("c"), Some(1), Ok(()));
        assert!(b.after_pass(1, more, |_| false));
        let (chosen, _) = b.begin(2).chosen(owed.iter().cloned());
        assert_eq!(chosen, [t("b")]);
        b.gives_way(2, &t("b"), None);
        b.after_pass(2, true, |_| false);
        assert_eq!(b.begin(3).chosen(owed.iter().cloned()).0, [t("c")]);
    }

    /// The round starts past the key given, wraps, and takes at most `cap`.
    #[test]
    fn round_robin_starts_past_the_last_key() {
        let keys = [1, 3, 5, 7];
        assert_eq!(round_robin(&keys, None, 2), [1, 3]);
        assert_eq!(round_robin(&keys, Some(&3), 2), [5, 7]);
        assert_eq!(round_robin(&keys, Some(&7), 3), [1, 3, 5]);
        // A key gone from the list: the round goes on at the next one after it.
        assert_eq!(round_robin(&keys, Some(&4), 9), [5, 7, 1, 3]);
        assert!(round_robin::<u8>(&[], Some(&1), 3).is_empty());
    }

    #[test]
    fn a_handed_over_head_is_checked_against_the_link_an_append_chains_onto() {
        let mut b: ChainBook<String> = ChainBook::default();
        b.hand_off(&t("a"), (4, "h4".into()), None);
        let h = b.handed(&t("a"));
        assert_eq!(h.changed_below((4, "h4")), None);
        assert_eq!(h.changed_below((4, "other")), Some(4));
        assert_eq!(h.changed_below((3, "h3")), Some(4), "the head went back");
        assert_eq!(
            h.changed_below((9, "h9")),
            None,
            "appended past: the signer checks"
        );
        assert!(b.handed(&t("b")).changed_below((0, "g")).is_none());
    }
}
