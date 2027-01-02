//! Who is signed in on the pages: the page sessions of all tenants, in the memory of the leader.
//!
//! A session is found by the SHA-256 of its id, which only the browser's cookie holds. It names
//! its tenant, its user (the issuer and the user key), the sign-in entry the user came through and
//! the digest of that entry's settings.
//!
//! **What ends one.**
//!
//! - [`IDLE_SECONDS`] without use, or [`LIFE_SECONDS`] in all, by the server's clock. A clock that
//!   went back by more than [`CLOCK_STEP_SECONDS`] ends the sessions used after the time it shows.
//! - A new sign-in in the same browser, or a sign-out.
//! - An operator deletes the connections of its user ([`Sessions::end_all_of`]).
//! - The limits: [`PER_USER`], [`PER_TENANT`], [`IN_ALL`] (see [`Sessions::begin`]).
//! - The term of the leader it was made in is over. The node that leads next has none of them, and
//!   this one does not take them up again when it leads another time.
//! - Its sign-in entry, or the issuer, `user_key_claim` or `tenant` of the `[[idps]]` entry behind
//!   it, is no longer what it was ([`super::settings_digest`]).
//! - Its tenant is no longer served: it was disabled, removed or retired, or has no keys.
//!
//! **A tenant's place.** Each tenant with pages has a [`Place`], kept from one build of the
//! tenant's state to the next. It is closed when the tenant is no longer served, and a closed one
//! takes no session any more. A tenant that is served again gets a new one. So a request that began
//! before the tenant was disabled cannot leave a session behind. The place also has the tenant's
//! access tokens at the tools ([`Connections`]): they are for the settings that are in force, and go
//! with the tenant.
//!
//! **The flows at the tools** that a user began and that have not ended ([`Flow`]) are in the
//! session they were begun in. They end with it, and a new sign-in of the same user in the same
//! browser takes them along. A user has [`FLOWS_PER_USER`] at most, in all sessions together.
//! [`Sessions::take_flow`] gives a flow to one callback, once. It is still counted until that
//! callback has ended ([`Sessions::end_flow`]), and the callback asks with [`Sessions::whose_flow`]
//! whether the session it is in now is still there.
//!
//! **One lock** guards all of it. It is held for looks at the memory only, never over a request to
//! a provider or a call to the store. A new session looks at each session there is, which are
//! [`IN_ALL`] at most.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use attenuo_audit::ConnectionUser;

use super::{CODES, CODES_TO_A_TOOL};
use crate::oidc_client::places::{Lane, LaneLimits};
use crate::oidc_client::random32;
use crate::user_connection::{Connections, Settings, UnderWay};

/// A session that was not used for this long has ended: 15 minutes.
pub(super) const IDLE_SECONDS: i64 = 15 * 60;
/// A session ends this long after its sign-in: 1 hour.
pub(super) const LIFE_SECONDS: i64 = 60 * 60;
/// A session last used more than this many seconds after the server's clock reads now was used
/// before the clock went back, and has ended.
pub(super) const CLOCK_STEP_SECONDS: i64 = 60;
/// Most sessions of one user of a tenant.
pub(super) const PER_USER: usize = 4;
/// Most sessions of one tenant.
pub(super) const PER_TENANT: usize = 2_000;
/// Most unfinished flows at tools of one user of a tenant.
pub(super) const FLOWS_PER_USER: usize = 4;
/// Most sessions of all tenants together.
pub(super) const IN_ALL: usize = 10_000;

/// The digest of the settings of a sign-in entry ([`super::settings_digest`]).
pub(super) type SettingsDigest = [u8; 32];
/// 32 random bytes that a sign-in entry has at its [`Place`].
pub(super) type Mark = [u8; 32];
/// The SHA-256 of a session's id.
pub(super) type IdDigest = [u8; 32];

/// Whose session it is and how the user signed in. No secret is in it, and its `Debug` shows no
/// name.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct SignedIn {
    /// The issuer and the user key, by which a run's user is told apart too.
    pub(super) user: ConnectionUser,
    /// The name to show. It decides nothing.
    pub(super) shown: String,
    /// The `[[connect.sign_in]]` entry.
    pub(super) entry: String,
    /// Its settings at the sign-in.
    pub(super) settings: SettingsDigest,
}

impl std::fmt::Debug for SignedIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedIn")
            .field("entry", &self.entry)
            .finish_non_exhaustive()
    }
}

/// A flow at a tool that a session began and that has not ended. A flow is unfinished until its
/// callback has ended or its time is over. The secrets of it are not here.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(super) struct Flow {
    /// The SHA-256 of its `state`, by which it is found.
    pub(super) id: IdDigest,
    /// The SHA-256 of what its cookie holds.
    pub(super) cookie: [u8; 32],
    /// The `[[upstream_providers]]` entry.
    pub(super) provider: String,
    /// The digest of the settings that the user agreed to
    /// ([`crate::user_connection::ProviderSettings::digest_for`]).
    pub(super) settings: String,
    /// Unix seconds.
    pub(super) ends_at: i64,
    /// Whether its callback has begun.
    pub(super) taken: bool,
}

impl Flow {
    fn is_unfinished(&self, now: i64) -> bool {
        self.taken || self.ends_at > now
    }
}

/// A flow that a callback has taken.
pub(super) struct Taken {
    pub(super) flow: Flow,
    /// The session it is in.
    pub(super) session: IdDigest,
}

/// What is in force for a tenant that is served.
#[derive(Default)]
pub(crate) struct InForce {
    /// The sign-in entries with the digest of the settings of each.
    pub(crate) sign_ins: Vec<(String, SettingsDigest)>,
    /// The tools.
    pub(crate) tools: Arc<Settings>,
}

struct Session {
    who: SignedIn,
    /// The term of the leader it was made in.
    term: u64,
    made_at: i64,
    used_at: i64,
    /// Orders the uses of all sessions, also those within one second.
    used: u64,
    flows: Vec<Flow>,
}

impl Session {
    fn is_live(&self, term: u64, now: i64) -> bool {
        self.term == term
            && now.saturating_sub(self.used_at) < IDLE_SECONDS
            && now.saturating_sub(self.made_at) < LIFE_SECONDS
            && self.used_at <= now.saturating_add(CLOCK_STEP_SECONDS)
    }

    fn has_flow(&self, now: i64) -> bool {
        self.flows.iter().any(|f| f.is_unfinished(now))
    }
}

/// What a tenant has on the pages for as long as it is served, whatever is built for it anew: the
/// right to have sessions, the marks of its sign-in entries, the lane of each of them and of each
/// tool for the codes that are sent, and the users' access tokens at the tools.
pub(crate) struct Place {
    tenant: String,
    connections: Arc<Connections>,
    closed: AtomicBool,
    marks: Mutex<BTreeMap<(String, SettingsDigest), Mark>>,
    lanes: Mutex<BTreeMap<String, Arc<Lane>>>,
}

impl Place {
    /// Whether the tenant was no longer served at some time since the place was made.
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// The mark of the sign-in entry `entry` with these `settings`. The cookies of its sign-ins are
    /// under it, so they end with it: it goes when the entry has other settings in force, or is
    /// not there ([`Sessions::follow`]), and an entry that comes back gets another one. A state
    /// that is still being built from settings no longer in force can make a mark for them after
    /// that. No sign-in from before the change is under it.
    pub(super) fn mark_of(&self, entry: &str, settings: &SettingsDigest) -> Mark {
        let mut marks = self.marks.lock().unwrap_or_else(PoisonError::into_inner);
        *marks
            .entry((entry.to_owned(), *settings))
            .or_insert_with(random32)
    }

    /// Keep what is of the entries `in_force`: the marks of their settings, and the lanes by their
    /// names. The lane of an entry that is gone, and that of a tool, goes once no state has it.
    fn keep_those_of(&self, in_force: &[(String, SettingsDigest)]) {
        let mut marks = self.marks.lock().unwrap_or_else(PoisonError::into_inner);
        marks.retain(|of, _| in_force.contains(of));
        let mut lanes = self.lanes.lock().unwrap_or_else(PoisonError::into_inner);
        let is_there = |name: &String| in_force.iter().any(|(entry, _)| entry == name);
        lanes.retain(|name, lane| is_there(name) || Arc::strong_count(lane) > 1);
    }

    /// The tenant's access tokens at the tools, with the settings in force.
    pub(crate) fn connections(&self) -> &Arc<Connections> {
        &self.connections
    }

    /// The lane for the codes to the tool `provider`.
    pub(super) fn lane_to(&self, provider: &str) -> Arc<Lane> {
        // No name has a slash.
        self.lane(format!("to/{provider}"), CODES_TO_A_TOOL)
    }

    /// The lane for the codes of the sign-in entry `entry`. It stays the same one when the entry
    /// gets other settings, so a change of them gives no more places and does not end a pause.
    pub(super) fn lane_of(&self, entry: &str) -> Arc<Lane> {
        self.lane(entry.to_owned(), CODES)
    }

    fn lane(&self, name: String, limits: LaneLimits) -> Arc<Lane> {
        let mut lanes = self.lanes.lock().unwrap_or_else(PoisonError::into_inner);
        // What a lane counts is for the metrics of the console. Nobody reads it here.
        let new = || Lane::new(limits, None);
        Arc::clone(lanes.entry(name).or_insert_with(new))
    }
}

struct OfTenant {
    place: Arc<Place>,
    sessions: HashMap<IdDigest, Session>,
}

#[derive(Default)]
struct All {
    tenants: BTreeMap<String, OfTenant>,
    /// The latest term of the leader a session was made in.
    term: u64,
    /// Counts the uses.
    uses: u64,
}

/// The term in which this node leads, `None` when it does not.
pub(crate) type Term = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

/// See the module.
pub(crate) struct Sessions {
    all: Mutex<All>,
    term: Term,
    /// The refreshes of the whole server.
    under_way: Arc<UnderWay>,
}

/// Tests: on a node that leads in one term.
#[cfg(test)]
impl Default for Sessions {
    fn default() -> Self {
        Self::new(Arc::new(|| Some(1)))
    }
}

/// Why [`Sessions::begin`] made no session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NoSession {
    /// The tenant has [`PER_TENANT`] sessions, and each has a flow that is not finished.
    TenantFull,
    /// The tenant is not served any more, or the term is over.
    Closed,
}

impl Sessions {
    /// None yet, on a node that leads in the term that `term` gives.
    pub(crate) fn new(term: Term) -> Self {
        Self {
            all: Mutex::default(),
            term,
            under_way: UnderWay::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, All> {
        self.all.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The place of `tenant`, made when it has none. The caller is building what the tenant's
    /// pages are served from.
    pub(super) fn place_of(&self, tenant: &str) -> Arc<Place> {
        let connections = || {
            let name = (tenant != attenuo_core::tenant::DEFAULT_TENANT).then_some(tenant);
            let term = Arc::clone(&self.term);
            Connections::new(name, Box::new(move || term()), Arc::clone(&self.under_way))
        };
        let mut all = self.lock();
        let of = all
            .tenants
            .entry(tenant.to_owned())
            .or_insert_with(|| OfTenant {
                place: Arc::new(Place {
                    tenant: tenant.to_owned(),
                    connections: connections(),
                    closed: AtomicBool::new(false),
                    marks: Mutex::default(),
                    lanes: Mutex::default(),
                }),
                sessions: HashMap::new(),
            });
        Arc::clone(&of.place)
    }

    /// Bring the tenants in line with what is in force: `read` reads it, and what that gives says
    /// it of each tenant, `None` for one that is not served. The place of such a one is closed and
    /// its sessions end, and so does each session whose settings are not among those given. The
    /// marks of such settings go ([`Place::mark_of`]), the lanes of entries and tools that are
    /// gone, and the access tokens of tools whose settings changed.
    ///
    /// `read` is called under the lock, so of two calls the later one never applies an older set.
    pub(crate) fn follow<F: Fn(&str) -> Option<InForce>>(&self, read: impl FnOnce() -> F) {
        let mut all = self.lock();
        let now = read();
        all.tenants.retain(|name, of| match now(name) {
            None => {
                of.place.closed.store(true, Ordering::Release);
                of.place.connections.shut_down();
                false
            }
            Some(InForce { sign_ins, tools }) => {
                let in_force = sign_ins;
                of.place.connections.put_in_force(&tools);
                of.place.keep_those_of(&in_force);
                of.sessions.retain(|_, s| {
                    let has = |(entry, digest): &(String, SettingsDigest)| {
                        *entry == s.who.entry && *digest == s.who.settings
                    };
                    in_force.iter().any(has)
                });
                true
            }
        });
    }

    /// Make the session `id` for `who`, who just signed in at `place`, in the `term` this node
    /// leads in, and end the one the browser had, `old`. When that was the same user's, its
    /// unfinished flows go on in the new one.
    ///
    /// The limits, in this order:
    ///
    /// 1. A user with [`PER_USER`] sessions loses the one that was not used for the longest time,
    ///    with an unfinished flow or without.
    /// 2. A tenant with [`PER_TENANT`] loses the least used one that has no unfinished flow.
    /// 3. With [`IN_ALL`] in all, the tenant with the most loses its least used one, with an
    ///    unfinished flow or without. Of two with as many, it is the one whose least used session
    ///    is older.
    ///
    /// # Errors
    ///
    /// [`NoSession`]. No other session has ended then, but `old`.
    pub(super) fn begin(
        &self,
        place: &Arc<Place>,
        term: u64,
        now: i64,
        old: Option<&IdDigest>,
        id: IdDigest,
        who: SignedIn,
    ) -> Result<(), NoSession> {
        let mut all = self.lock();
        if term < all.term {
            return Err(NoSession::Closed);
        }
        all.term = term;
        for of in all.tenants.values_mut() {
            of.sessions.retain(|_, s| s.is_live(term, now));
        }
        all.uses += 1;
        let used = all.uses;
        let Some(of) = all.at(place) else {
            return Err(NoSession::Closed);
        };
        let old = old.and_then(|old| of.sessions.remove(old));
        let flows = match old {
            Some(old) if old.who.user == who.user => old.flows,
            _ => Vec::new(),
        };
        while of.count(|s| s.who.user == who.user) >= PER_USER {
            of.end_least_used(|s| s.who.user == who.user);
        }
        while of.sessions.len() >= PER_TENANT {
            if !of.end_least_used(|s| !s.has_flow(now)) {
                return Err(NoSession::TenantFull);
            }
        }
        while all.count() >= IN_ALL {
            if !all.end_one_of_the_largest() {
                break;
            }
        }
        let Some(of) = all.at(place) else {
            return Err(NoSession::Closed);
        };
        let session = Session {
            who,
            term,
            made_at: now,
            used_at: now,
            used,
            flows,
        };
        of.sessions.insert(id, session);
        Ok(())
    }

    /// Who is signed in with the session `id` at `place`, if it has not ended. This is a use of
    /// it. `in_force` says whether the settings of a sign-in entry are those in force.
    pub(super) fn who(
        &self,
        place: &Arc<Place>,
        term: u64,
        now: i64,
        id: &IdDigest,
        in_force: impl Fn(&str, &SettingsDigest) -> bool,
    ) -> Option<SignedIn> {
        let mut all = self.lock();
        all.uses += 1;
        let used = all.uses;
        let of = all.at(place)?;
        let s = of.sessions.get_mut(id)?;
        if !s.is_live(term, now) || !in_force(&s.who.entry, &s.who.settings) {
            of.sessions.remove(id);
            return None;
        }
        s.used = used;
        s.used_at = now;
        Some(s.who.clone())
    }

    /// End the session `id` at `place`.
    pub(super) fn end(&self, place: &Arc<Place>, id: &IdDigest) {
        if let Some(of) = self.lock().at(place) {
            of.sessions.remove(id);
        }
    }

    /// End every session of `user` at `place`, with the flows that were begun in them: how many
    /// there were.
    pub(super) fn end_all_of(&self, place: &Arc<Place>, user: &ConnectionUser) -> usize {
        let mut all = self.lock();
        let Some(of) = all.at(place) else {
            return 0;
        };
        let before = of.sessions.len();
        of.sessions.retain(|_, s| s.who.user != *user);
        before - of.sessions.len()
    }

    /// Tests: the lane for the codes of the entry `entry` of `tenant`.
    #[cfg(test)]
    pub(crate) fn lane_of(&self, tenant: &str, entry: &str) -> Arc<Lane> {
        self.place_of(tenant).lane_of(entry)
    }

    /// Tests: give `tenant` as many sessions as it may have, each with a flow that ends at
    /// `until`.
    #[cfg(test)]
    pub(crate) fn fill(&self, tenant: &str, term: u64, now: i64, until: i64) {
        let place = self.place_of(tenant);
        for n in 0..PER_TENANT {
            let id = crate::oidc_client::sha256(&n.to_be_bytes());
            let who = SignedIn {
                user: ConnectionUser::new("https://busy.test", format!("user-{n}")).unwrap(),
                shown: String::new(),
                entry: "company".into(),
                settings: [0; 32],
            };
            self.begin(&place, term, now, None, id, who).unwrap();
            let flow = Flow {
                id,
                cookie: [0; 32],
                provider: "tracker".into(),
                settings: String::new(),
                ends_at: until,
                taken: false,
            };
            assert!(self.begin_flow(&place, term, now, &id, flow));
        }
    }

    /// The session `id` begins `flow`. Of a user with [`FLOWS_PER_USER`] the one that ends first
    /// goes, in whichever of the user's sessions it is, and one whose callback has begun only when
    /// there is no other. `false`, and nothing changes, when the session has ended.
    #[must_use]
    pub(super) fn begin_flow(
        &self,
        place: &Arc<Place>,
        term: u64,
        now: i64,
        id: &IdDigest,
        flow: Flow,
    ) -> bool {
        let mut all = self.lock();
        let Some(of) = all.at(place) else {
            return false;
        };
        let Some(session) = of.sessions.get(id).filter(|s| s.is_live(term, now)) else {
            return false;
        };
        let user = session.who.user.clone();
        for s in of.sessions.values_mut().filter(|s| s.who.user == user) {
            s.flows.retain(|f| f.is_unfinished(now));
        }
        loop {
            let own = of.sessions.iter().filter(|(_, s)| s.who.user == user);
            let flows = own.flat_map(|(at, s)| s.flows.iter().map(move |f| (*at, f)));
            let all: Vec<_> = flows
                .map(|(at, f)| (f.taken, f.ends_at, at, f.id))
                .collect();
            if all.len() < FLOWS_PER_USER {
                break;
            }
            let Some((_, _, at, first)) = all.into_iter().min() else {
                break;
            };
            if let Some(s) = of.sessions.get_mut(&at) {
                s.flows.retain(|f| f.id != first);
            }
        }
        if let Some(s) = of.sessions.get_mut(id) {
            s.flows.push(flow);
        }
        true
    }

    /// The flow with this id, for its callback: it is given out once, whatever comes of it. `None`
    /// when there is none, or its time is over, or its session has ended.
    pub(super) fn take_flow(
        &self,
        place: &Arc<Place>,
        term: u64,
        now: i64,
        id: &IdDigest,
    ) -> Option<Taken> {
        let mut all = self.lock();
        let of = all.at(place)?;
        let live = of.sessions.iter_mut().filter(|(_, s)| s.is_live(term, now));
        for (session, s) in live {
            if let Some(flow) = s.flows.iter_mut().find(|f| f.id == *id) {
                if flow.taken || flow.ends_at <= now {
                    return None;
                }
                flow.taken = true;
                return Some(Taken {
                    flow: flow.clone(),
                    session: *session,
                });
            }
        }
        None
    }

    /// Who is signed in with the session that has the flow `id` now. It is another session than the
    /// one the flow began in when the user signed in anew. This is no use of it.
    pub(super) fn whose_flow(
        &self,
        place: &Arc<Place>,
        term: u64,
        now: i64,
        id: &IdDigest,
    ) -> Option<SignedIn> {
        let mut all = self.lock();
        let mut sessions = all.at(place)?.sessions.values();
        let s = sessions.find(|s| s.flows.iter().any(|f| f.id == *id))?;
        s.is_live(term, now).then(|| s.who.clone())
    }

    /// The flow `id` has ended.
    pub(super) fn end_flow(&self, place: &Arc<Place>, id: &IdDigest) {
        if let Some(of) = self.lock().at(place) {
            for s in of.sessions.values_mut() {
                s.flows.retain(|f| f.id != *id);
            }
        }
    }

    /// Tests: the unfinished flows of the session `id`, `None` when it has ended.
    #[cfg(test)]
    pub(super) fn flows(&self, place: &Arc<Place>, id: &IdDigest) -> Option<Vec<Flow>> {
        Some(self.lock().at(place)?.sessions.get(id)?.flows.clone())
    }

    /// Tests: how many sessions each tenant has.
    #[cfg(test)]
    pub(crate) fn counts(&self) -> BTreeMap<String, usize> {
        let all = self.lock();
        let of = |(name, of): (&String, &OfTenant)| (name.clone(), of.sessions.len());
        all.tenants.iter().map(of).collect()
    }
}

impl All {
    /// What the tenant of `place` has, unless the place was closed.
    fn at(&mut self, place: &Arc<Place>) -> Option<&mut OfTenant> {
        self.tenants
            .get_mut(&place.tenant)
            .filter(|of| Arc::ptr_eq(&of.place, place))
    }

    fn count(&self) -> usize {
        self.tenants.values().map(|of| of.sessions.len()).sum()
    }

    /// End the least used session of the tenant with the most. `false` when there is none.
    fn end_one_of_the_largest(&mut self) -> bool {
        let oldest = |of: &OfTenant| of.sessions.values().map(|s| s.used).min();
        let largest = self.tenants.values_mut().max_by_key(|of| {
            let older = std::cmp::Reverse(oldest(of).unwrap_or(u64::MAX));
            (of.sessions.len(), older)
        });
        largest.is_some_and(|of| of.end_least_used(|_| true))
    }
}

impl OfTenant {
    fn count(&self, which: impl Fn(&Session) -> bool) -> usize {
        self.sessions.values().filter(|s| which(s)).count()
    }

    /// End the session of `which` that was not used for the longest time. `false` when there is
    /// none.
    fn end_least_used(&mut self, which: impl Fn(&Session) -> bool) -> bool {
        let of_these = self.sessions.iter().filter(|(_, s)| which(s));
        let Some(id) = of_these.min_by_key(|(_, s)| s.used).map(|(id, _)| *id) else {
            return false;
        };
        self.sessions.remove(&id).is_some()
    }
}

#[cfg(test)]
#[path = "sessions_tests.rs"]
mod tests;
