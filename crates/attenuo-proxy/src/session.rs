//! `Mcp-Session-Id` binding (SR-11).
//!
//! The upstream assigns a session id in a response header to `initialize`; the proxy binds an
//! id only from a successful answer (one that is not a JSON-RPC error), and removes a new one
//! from any other. A binding is keyed by the upstream server and the session id, so an id
//! one upstream assigned is unknown at every other. The proxy
//! records which principal the id was assigned to: the originating user (`subject`, `issuer`)
//! and the chain's root lease, so every agent of one delegation run shares the session and
//! nobody else can use it. A later request carrying the id, to the same upstream, must come
//! from the same principal:
//!
//! | Session id in the request | Result |
//! |---|---|
//! | none | forwarded; a session id in the answer to `initialize` is bound to the caller |
//! | bound to the caller | forwarded; the binding's idle timer restarts |
//! | bound to someone else | 403, JSON-RPC `-32003` with reason `session_mismatch`, audited |
//! | unknown (never assigned through this proxy to this upstream, or idle past the TTL) | 404, the MCP signal to start a new session |
//!
//! A response that names a session id already bound to another principal has the header
//! removed. A successful `DELETE` ends the binding, and so does an upstream `404` to a `POST`
//! or `DELETE` that carried the id (the MCP signal that the session is gone), if the binding
//! still belongs to the caller then. An upstream `404` to a `GET` ends only the listen
//! stream: an upstream that serves no listen stream may answer `GET` with `404`. The
//! registry is in memory
//! and bounded
//! (SR-36): expired bindings (idle past the TTL) are dropped as new ones arrive, oldest first and
//! without a scan, and when every slot holds a live binding a new one is refused, so the
//! response that would have created it gets `503` with reason `session_registry_full`. A live
//! binding of another user is never evicted to make room. Each principal (the chain's root lease:
//! one run, a root token and every token made from it) may hold at most
//! `max_per_principal` live bindings at each upstream (SR-49); one more there gets `429` with
//! reason `too_many_sessions`, so one run cannot fill the registry and lock everyone else
//! out, and one upstream cannot use up the share the principal has at the others. Session
//! ids are secrets that grant access to a session, so logs only carry [`session_tag`], a short
//! hash prefix.
//!
//! A registry can also count its bindings in a [`SessionPool`] that other registries share
//! ([`SessionRegistry::with_pool`]): a server that runs one proxy per tenant gives each
//! tenant's registry a pool of its own, inside one pool for all tenants, inside one for the
//! whole server. A binding then needs a free place in every pool of that chain, or it is
//! refused as when the registry is full. Each binding holds its places for as long as it is
//! in the registry, and gives them back when it is removed, expires, or the registry is
//! dropped, so a place is never left held and a count never goes below zero.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use attenuo_core::{DelegationChain, LeaseId};
use sha2::{Digest, Sha256};

/// Default idle lifetime of a binding.
pub const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(3600);
/// Default maximum number of bindings held.
pub const DEFAULT_MAX_SESSIONS: usize = 100_000;
/// Default maximum number of live bindings one principal (root lease) holds (SR-49).
pub const DEFAULT_MAX_SESSIONS_PER_PRINCIPAL: usize = 64;

/// Who a session belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionOwner {
    /// The originating user's subject.
    pub subject: String,
    /// The originating user's issuer.
    pub issuer: String,
    /// The root lease of the chain that opened the session.
    pub root_lease: LeaseId,
}

impl SessionOwner {
    /// The owner a chain represents; `None` for a chain with no hops.
    pub fn of(chain: &DelegationChain) -> Option<Self> {
        let root = chain.hops.first()?;
        Some(Self {
            subject: chain.originating_user.subject.clone(),
            issuer: chain.originating_user.issuer.clone(),
            root_lease: root.lease.clone(),
        })
    }
}

/// Outcome of [`SessionRegistry::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionCheck {
    /// Bound to this owner.
    Owned,
    /// Bound to a different owner.
    Mismatch,
    /// Not bound (or expired).
    Unknown,
}

struct Entry {
    owner: SessionOwner,
    last_seen: Instant,
    /// This entry's key in [`Inner::by_age`].
    seq: u64,
    /// The client of the session opens URLs for its user ([`SessionRegistry::opens_urls`]).
    opens_urls: bool,
    /// The places this binding holds in the registry's pools, given back when the entry is
    /// dropped. `None` for a registry with no pool.
    _place: Option<SessionPlace>,
}

/// A count of session bindings that more than one [`SessionRegistry`] may share, with a most
/// that can change while places are held, inside an optional parent pool. Open streams are
/// counted in pools of their own ([`crate::answer_room`]).
///
/// A place is taken in this pool and in each parent, or in none ([`SessionPool::try_take`]).
/// Lowering the most never ends a binding: places already held stay held, and no new one is
/// given until fewer than the new most are held.
pub struct SessionPool {
    counts: Mutex<Counts>,
    parent: Option<Arc<SessionPool>>,
    /// What this pool bounds, named in the log line of a refusal ([`FullAt::Pool`]).
    name: &'static str,
    /// The registries whose bindings take places here, swept by [`SessionPool::sweep`].
    registries: Mutex<Vec<Weak<SessionRegistry>>>,
}

/// The counts of a [`SessionPool`], changed together under its lock.
#[derive(Debug, Default)]
struct Counts {
    held: usize,
    /// Those of `held` that are listen streams ([`SessionPool::take_for`]).
    listening: usize,
    most: usize,
    /// Tests: every place ever taken here, also those given back at once by a refusal further
    /// up the chain.
    #[cfg(test)]
    taken: usize,
}

impl std::fmt::Debug for SessionPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (held, most) = {
            let c = self.lock();
            (c.held, c.most)
        };
        f.debug_struct("SessionPool")
            .field("name", &self.name)
            .field("held", &held)
            .field("most", &most)
            .field("parent", &self.parent)
            .finish_non_exhaustive()
    }
}

/// Two pools are equal only when they are the same pool.
impl PartialEq for SessionPool {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for SessionPool {}

impl SessionPool {
    /// A pool of at most `most` places, with no parent.
    pub fn new(most: usize) -> Arc<Self> {
        Self::named("pool", None, most)
    }

    /// A pool of at most `most` places inside `parent`: each place taken here is also taken
    /// there.
    pub fn inside(parent: &Arc<Self>, most: usize) -> Arc<Self> {
        Self::named("pool", Some(parent), most)
    }

    /// A pool of at most `most` places, inside `parent` when given, called `name` in the log
    /// line of a binding it refuses ([`FullAt::Pool`]).
    pub fn named(name: &'static str, parent: Option<&Arc<Self>>, most: usize) -> Arc<Self> {
        Arc::new(Self {
            counts: Mutex::new(Counts {
                most,
                ..Counts::default()
            }),
            parent: parent.map(Arc::clone),
            name,
            registries: Mutex::new(Vec::new()),
        })
    }

    /// What this pool bounds, as [`SessionPool::named`] called it.
    pub fn name(&self) -> &'static str {
        self.name
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Counts> {
        // Two numbers changed together under the lock: a panic elsewhere cannot leave them
        // half written.
        self.counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Change the most to `most`. Places held above it stay held; no new place is given until
    /// fewer than `most` are held.
    pub fn set_most(&self, most: usize) {
        self.lock().most = most;
    }

    /// The most places now.
    pub fn most(&self) -> usize {
        self.lock().most
    }

    /// The places held now.
    pub fn held(&self) -> usize {
        self.lock().held
    }

    /// One place in this pool and in every parent, or `None` (and nothing held) when any of
    /// them has no free place.
    pub fn try_take(self: &Arc<Self>) -> Option<SessionPlace> {
        self.take_or_refuse().ok()
    }

    /// [`SessionPool::try_take`], or the pool of the chain that had no free place. Places are
    /// taken from this pool up to the root, so a refusal at this pool or at one between never
    /// counts in the pools above it, not even for a moment: a tenant at its share never makes
    /// the whole look full to the default tenant.
    pub(crate) fn take_or_refuse(self: &Arc<Self>) -> Result<SessionPlace, &Arc<Self>> {
        self.take_for(false)
    }

    /// [`SessionPool::take_or_refuse`], for a listen stream when `listen` is set: those have at
    /// most [`crate::answer_room::listen_most`] places of each pool, so that the last ones are there for calls.
    pub(crate) fn take_for(self: &Arc<Self>, listen: bool) -> Result<SessionPlace, &Arc<Self>> {
        let mut taken: Vec<&Arc<Self>> = Vec::new();
        let mut at = Some(self);
        while let Some(pool) = at {
            let ok = {
                let mut c = pool.lock();
                let free = c.held < c.most
                    && !(listen && c.listening >= crate::answer_room::listen_most(c.most));
                if free {
                    c.held += 1;
                    c.listening += usize::from(listen);
                    #[cfg(test)]
                    {
                        c.taken += 1;
                    }
                }
                free
            };
            if !ok {
                for p in taken {
                    p.give_one_back(listen);
                }
                return Err(pool);
            }
            taken.push(pool);
            at = pool.parent.as_ref();
        }
        Ok(SessionPlace {
            pool: Arc::clone(self),
            listen,
        })
    }

    fn give_one_back(&self, listen: bool) {
        let mut c = self.lock();
        // Each place given back was taken once: a count at zero here is a bug.
        debug_assert!(c.held > 0, "a place given back that was not held");
        c.held = c.held.saturating_sub(1);
        c.listening = c.listening.saturating_sub(usize::from(listen));
    }

    /// Sweep `registry` at each [`SessionPool::sweep`] of this pool: its expired bindings are
    /// dropped and give their places back without waiting for its next bind or check. Held
    /// weakly: a registry dropped is no longer swept.
    pub fn watch(&self, registry: &Arc<SessionRegistry>) {
        let mut regs = self
            .registries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        regs.retain(|r| r.strong_count() > 0);
        regs.push(Arc::downgrade(registry));
    }

    /// Drop the expired bindings of every registry this pool watches
    /// ([`SessionRegistry::sweep`]), so their places come back. A server calls this on a
    /// timer: a quiet registry's expired bindings then hold no place longer than one period.
    pub fn sweep(&self, now: Instant) {
        let live: Vec<Arc<SessionRegistry>> = {
            let mut regs = self
                .registries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            regs.retain(|r| r.strong_count() > 0);
            regs.iter().filter_map(Weak::upgrade).collect()
        };
        // Swept outside this lock: a dropped binding gives its places back in the pools.
        for r in live {
            r.sweep(now);
        }
    }

    /// Tests: every place ever taken here, given back at once or not.
    #[cfg(test)]
    fn taken(&self) -> usize {
        self.lock().taken
    }
}

/// Which bound refused a binding as [`BindOutcome::Full`] ([`SessionRegistry::bind_at`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FullAt {
    /// The registry's own most bindings (`max_sessions` of its proxy).
    Registry,
    /// A pool of the registry's chain, by its name ([`SessionPool::named`]).
    Pool(&'static str),
}

impl FullAt {
    /// The bound as it is logged: `registry_max`, or the pool's name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Registry => "registry_max",
            Self::Pool(name) => name,
        }
    }
}

/// One place in a [`SessionPool`] and in each of its parents, given back when dropped.
pub struct SessionPlace {
    pool: Arc<SessionPool>,
    listen: bool,
}

impl Drop for SessionPlace {
    fn drop(&mut self) {
        let mut at = Some(&self.pool);
        while let Some(pool) = at {
            pool.give_one_back(self.listen);
            at = pool.parent.as_ref();
        }
    }
}

/// Outcome of [`SessionRegistry::bind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindOutcome {
    /// Bound (or already bound) to this owner; the idle timer restarted.
    Bound,
    /// Live and bound to someone else; nothing changed.
    Taken,
    /// The registry holds `max` live bindings; nothing changed. No live binding is ever
    /// evicted to make room (SR-36).
    Full,
    /// This owner's root lease already holds `max_per_principal` live bindings; nothing
    /// changed (SR-49).
    PrincipalFull,
}

/// A binding's key: the upstream server's name and the session id. The same id at two
/// upstreams is two sessions, so a session id one upstream assigned never opens a session at
/// another.
type Key = (String, String);

fn key(server: &str, session_id: &str) -> Key {
    (server.to_owned(), session_id.to_owned())
}

#[derive(Default)]
struct Inner {
    entries: HashMap<Key, Entry>,
    /// `(last_seen, seq)` to binding key, oldest first, so expired entries are found without
    /// a scan.
    by_age: BTreeMap<(Instant, u64), Key>,
    /// Live bindings per root lease and upstream server (SR-49). A pair with none has no key.
    per_principal: HashMap<(LeaseId, String), usize>,
    next_seq: u64,
}

impl Inner {
    fn insert(
        &mut self,
        k: Key,
        owner: SessionOwner,
        opens_urls: bool,
        now: Instant,
        place: Option<SessionPlace>,
    ) {
        self.remove(&k);
        let seq = self.next_seq;
        self.next_seq += 1;
        self.by_age.insert((now, seq), k.clone());
        *self
            .per_principal
            .entry((owner.root_lease.clone(), k.0.clone()))
            .or_default() += 1;
        self.entries.insert(
            k,
            Entry {
                owner,
                last_seen: now,
                seq,
                opens_urls,
                _place: place,
            },
        );
    }

    fn touch(&mut self, k: &Key, now: Instant) {
        if let Some(e) = self.entries.get_mut(k) {
            let id = self
                .by_age
                .remove(&(e.last_seen, e.seq))
                .unwrap_or_else(|| k.clone());
            e.last_seen = now;
            self.by_age.insert((now, e.seq), id);
        }
    }

    fn remove(&mut self, k: &Key) {
        if let Some(e) = self.entries.remove(k) {
            self.by_age.remove(&(e.last_seen, e.seq));
            self.uncount(&e.owner, &k.0);
        }
    }

    fn uncount(&mut self, owner: &SessionOwner, server: &str) {
        let pk = (owner.root_lease.clone(), server.to_owned());
        if let Some(n) = self.per_principal.get_mut(&pk) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_principal.remove(&pk);
            }
        }
    }

    fn held_by(&self, owner: &SessionOwner, server: &str) -> usize {
        self.per_principal
            .get(&(owner.root_lease.clone(), server.to_owned()))
            .copied()
            .unwrap_or(0)
    }

    /// Drop every entry idle for `ttl` or longer, oldest first; stops at the first live one.
    fn purge_expired(&mut self, now: Instant, ttl: Duration) {
        while let Some(((seen, _), _)) = self.by_age.first_key_value() {
            if now.saturating_duration_since(*seen) < ttl {
                break;
            }
            if let Some((_, k)) = self.by_age.pop_first() {
                if let Some(e) = self.entries.remove(&k) {
                    self.uncount(&e.owner, &k.0);
                }
            }
        }
    }
}

/// The in-memory map of (upstream server, session id) to owner.
pub struct SessionRegistry {
    inner: Mutex<Inner>,
    ttl: Duration,
    max: usize,
    max_per_principal: usize,
    /// The pool every binding takes a place in besides this registry's own `max`
    /// ([`SessionRegistry::with_pool`]); `None`: only `max` bounds it.
    pool: Option<Arc<SessionPool>>,
}

impl Default for SessionRegistry {
    fn default() -> Self {
        Self::new(DEFAULT_SESSION_TTL, DEFAULT_MAX_SESSIONS)
    }
}

impl SessionRegistry {
    /// A registry whose bindings last `ttl` since last use, holding at most `max` (at least one).
    pub fn new(ttl: Duration, max: usize) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            ttl,
            max: max.max(1),
            max_per_principal: DEFAULT_MAX_SESSIONS_PER_PRINCIPAL,
            pool: None,
        }
    }

    /// Count every binding in `pool` too (and in its parents): a new binding that finds no
    /// free place there is refused as [`BindOutcome::Full`]. A binding holds its places while
    /// it is in the registry.
    pub fn with_pool(mut self, pool: Arc<SessionPool>) -> Self {
        self.pool = Some(pool);
        self
    }

    /// Set the most live bindings one principal (root lease) may hold at each upstream server
    /// (SR-49); at least one.
    pub fn with_max_per_principal(mut self, max: usize) -> Self {
        self.max_per_principal = max.max(1);
        self
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A panic while holding the lock cannot leave a half-written entry; keep going.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn expired(&self, e: &Entry, now: Instant) -> bool {
        now.saturating_duration_since(e.last_seen) >= self.ttl
    }

    /// Is `session_id` at upstream `server` bound to `owner`? Refreshes the idle timer when it
    /// is. An id bound at another server only is [`SessionCheck::Unknown`] here.
    pub fn check(
        &self,
        server: &str,
        session_id: &str,
        owner: &SessionOwner,
        now: Instant,
    ) -> SessionCheck {
        let k = key(server, session_id);
        let mut inner = self.lock();
        let (expired, owned) = match inner.entries.get(&k) {
            None => return SessionCheck::Unknown,
            Some(e) => (self.expired(e, now), &e.owner == owner),
        };
        if expired {
            inner.remove(&k);
            SessionCheck::Unknown
        } else if owned {
            inner.touch(&k, now);
            SessionCheck::Owned
        } else {
            SessionCheck::Mismatch
        }
    }

    /// Bind `session_id` at upstream `server` to `owner`, unless it is live and bound to
    /// someone else ([`BindOutcome::Taken`]), the owner's root lease already holds
    /// `max_per_principal` live bindings at `server` ([`BindOutcome::PrincipalFull`], SR-49:
    /// counted per upstream, so one upstream cannot use up the share a principal has at
    /// another), or the registry is full of live
    /// bindings ([`BindOutcome::Full`]). This registry's expired bindings are dropped first,
    /// oldest first, in time proportional to how many expired, so only its live bindings count
    /// against its own limits; a live binding is never evicted.
    ///
    /// With a pool ([`SessionRegistry::with_pool`]) a new binding also needs a free place in
    /// each pool of the chain. The expired bindings of the other registries in those pools
    /// are not dropped here: each registry drops its own at its next bind or check, or at a
    /// [`SessionPool::sweep`] of a pool that watches it. Until then they hold their places.
    pub fn bind(
        &self,
        server: &str,
        session_id: &str,
        owner: &SessionOwner,
        now: Instant,
    ) -> BindOutcome {
        self.bind_at(server, session_id, owner, now).0
    }

    /// [`SessionRegistry::bind`], with the bound that refused it when the outcome is
    /// [`BindOutcome::Full`]: the registry's own most, or the pool of the chain that was full.
    pub fn bind_at(
        &self,
        server: &str,
        session_id: &str,
        owner: &SessionOwner,
        now: Instant,
    ) -> (BindOutcome, Option<FullAt>) {
        self.bind_client(server, session_id, owner, false, now)
    }

    /// [`SessionRegistry::bind_at`] for a session whose client said at `initialize` whether it
    /// opens URLs for its user. That is kept with the binding and goes with it. When the owner
    /// binds the same id again, the later word counts.
    pub fn bind_client(
        &self,
        server: &str,
        session_id: &str,
        owner: &SessionOwner,
        opens_urls: bool,
        now: Instant,
    ) -> (BindOutcome, Option<FullAt>) {
        let k = key(server, session_id);
        let mut inner = self.lock();
        inner.purge_expired(now, self.ttl);
        if let Some(e) = inner.entries.get_mut(&k) {
            if &e.owner != owner {
                return (BindOutcome::Taken, None);
            }
            e.opens_urls = opens_urls;
            inner.touch(&k, now);
            return (BindOutcome::Bound, None);
        }
        if inner.held_by(owner, server) >= self.max_per_principal {
            return (BindOutcome::PrincipalFull, None);
        }
        if inner.entries.len() >= self.max {
            return (BindOutcome::Full, Some(FullAt::Registry));
        }
        // The place is a guard: kept by the entry, or given back if anything below fails.
        let place = match &self.pool {
            Some(pool) => match pool.take_or_refuse() {
                Ok(place) => Some(place),
                Err(full) => return (BindOutcome::Full, Some(FullAt::Pool(full.name))),
            },
            None => None,
        };
        inner.insert(k, owner.clone(), opens_urls, now, place);
        (BindOutcome::Bound, None)
    }

    /// Did the client that opened session `session_id` at upstream `server` say that it opens
    /// URLs for its user ([`SessionRegistry::bind_client`])? `false` for an id that is not
    /// bound to `owner`, or whose binding has expired.
    pub fn opens_urls(
        &self,
        server: &str,
        session_id: &str,
        owner: &SessionOwner,
        now: Instant,
    ) -> bool {
        let inner = self.lock();
        let entry = inner.entries.get(&key(server, session_id));
        entry.is_some_and(|e| e.opens_urls && &e.owner == owner && !self.expired(e, now))
    }

    /// Drop every binding idle past the TTL, giving back its places in the pools
    /// ([`SessionPool::sweep`]).
    pub fn sweep(&self, now: Instant) {
        self.lock().purge_expired(now, self.ttl);
    }

    /// Forget session `session_id` at upstream `server` (after a successful `DELETE`).
    pub fn remove(&self, server: &str, session_id: &str) {
        self.lock().remove(&key(server, session_id));
    }

    /// Forget session `session_id` at upstream `server` only if it is still bound to `owner`,
    /// checked under the lock at the time of removal; `true` when it was removed. For an end
    /// the upstream reported after the request left (its `404`): by then the binding may have
    /// expired and been bound again to someone else, whose binding must stay.
    pub fn remove_if_owned(&self, server: &str, session_id: &str, owner: &SessionOwner) -> bool {
        let k = key(server, session_id);
        let mut inner = self.lock();
        if inner.entries.get(&k).is_some_and(|e| &e.owner == owner) {
            inner.remove(&k);
            true
        } else {
            false
        }
    }

    /// How many bindings the registry holds, expired ones not yet swept included.
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    /// Whether the registry holds no bindings.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The SHA-256 of a session id, in lowercase hex: what the server stores to find the chain
/// that opened a session (`RunState::record_session`), so a raw session id is never stored.
/// [`session_tag`] is its first 12 characters.
pub fn session_digest(session_id: &str) -> String {
    hex::encode(Sha256::digest(session_id.as_bytes()))
}

/// A short, stable tag for a session id that is safe to log: the first 12 hex characters of
/// its SHA-256 ([`session_digest`]).
pub fn session_tag(session_id: &str) -> String {
    let mut s = session_digest(session_id);
    s.truncate(12);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const UP: &str = "up";

    fn owner(subject: &str, lease: &str) -> SessionOwner {
        SessionOwner {
            subject: subject.into(),
            issuer: "idp".into(),
            root_lease: LeaseId::new(lease),
        }
    }

    #[test]
    fn bind_check_mismatch_expiry() {
        let reg = SessionRegistry::new(Duration::from_secs(10), 10);
        let t = Instant::now();
        let (alice, bob) = (owner("alice", "l1"), owner("bob", "l2"));
        assert_eq!(reg.check(UP, "s1", &alice, t), SessionCheck::Unknown);
        assert_eq!(reg.bind(UP, "s1", &alice, t), BindOutcome::Bound);
        assert_eq!(reg.check(UP, "s1", &alice, t), SessionCheck::Owned);
        assert_eq!(reg.check(UP, "s1", &bob, t), SessionCheck::Mismatch);
        // The same user under another root lease (another run) is someone else too.
        assert_eq!(
            reg.check(UP, "s1", &owner("alice", "l9"), t),
            SessionCheck::Mismatch
        );
        assert_eq!(
            reg.bind(UP, "s1", &bob, t),
            BindOutcome::Taken,
            "cannot steal a live binding"
        );
        // Use keeps it alive; idleness past the TTL expires it.
        let t2 = t + Duration::from_secs(8);
        assert_eq!(reg.check(UP, "s1", &alice, t2), SessionCheck::Owned);
        let t3 = t2 + Duration::from_secs(10);
        assert_eq!(reg.check(UP, "s1", &alice, t3), SessionCheck::Unknown);
        assert_eq!(reg.bind(UP, "s1", &bob, t3), BindOutcome::Bound);
        reg.remove(UP, "s1");
        assert!(reg.is_empty());
    }

    /// SR-36: a full registry refuses new bindings; it never evicts a live one.
    #[test]
    fn a_full_registry_refuses_instead_of_evicting_live_bindings() {
        let reg = SessionRegistry::new(Duration::from_secs(10), 3);
        let t = Instant::now();
        let (a, b) = (owner("a", "l"), owner("b", "l2"));
        for (i, s) in ["s1", "s2", "s3"].iter().enumerate() {
            assert_eq!(
                reg.bind(UP, s, &a, t + Duration::from_millis(i as u64)),
                BindOutcome::Bound
            );
        }
        // Another user flooding the registry gets nothing, and a's sessions survive.
        assert_eq!(reg.bind(UP, "s4", &b, t), BindOutcome::Full);
        assert_eq!(reg.len(), 3);
        for s in ["s1", "s2", "s3"] {
            assert_eq!(reg.check(UP, s, &a, t), SessionCheck::Owned, "{s}");
        }
        // Re-binding an id already held is not a new slot.
        assert_eq!(reg.bind(UP, "s1", &a, t), BindOutcome::Bound);
        // Once idle past the TTL, entries are reclaimed, oldest first.
        let later = t + Duration::from_secs(10) + Duration::from_millis(1);
        assert_eq!(
            reg.check(UP, "s3", &a, later - Duration::from_secs(1)),
            SessionCheck::Owned
        );
        assert_eq!(reg.bind(UP, "s4", &b, later), BindOutcome::Bound);
        assert_eq!(reg.len(), 2, "s1 and s2 expired, s3 was refreshed");
        assert_eq!(reg.check(UP, "s3", &a, later), SessionCheck::Owned);
        assert_eq!(reg.check(UP, "s1", &a, later), SessionCheck::Unknown);
    }

    /// SR-49: one principal (root lease) holds at most `max_per_principal` live bindings, other
    /// principals keep binding, and an expired or removed binding frees the principal's slot.
    #[test]
    fn a_principal_cannot_hold_more_than_its_share_sr49() {
        let reg = SessionRegistry::new(Duration::from_secs(10), 100).with_max_per_principal(2);
        let t = Instant::now();
        let (a, a_other_run, b) = (owner("a", "l1"), owner("a", "l3"), owner("b", "l2"));
        assert_eq!(reg.bind(UP, "s1", &a, t), BindOutcome::Bound);
        assert_eq!(
            reg.bind(UP, "s2", &a, t + Duration::from_secs(1)),
            BindOutcome::Bound
        );
        assert_eq!(reg.bind(UP, "s3", &a, t), BindOutcome::PrincipalFull);
        // Re-binding a held id is not a new slot.
        assert_eq!(reg.bind(UP, "s1", &a, t), BindOutcome::Bound);
        // Other principals, including another root grant of the same user, are unaffected.
        assert_eq!(reg.bind(UP, "b1", &b, t), BindOutcome::Bound);
        assert_eq!(reg.bind(UP, "x1", &a_other_run, t), BindOutcome::Bound);
        // A removed binding frees a slot.
        reg.remove(UP, "s2");
        assert_eq!(reg.bind(UP, "s3", &a, t), BindOutcome::Bound);
        assert_eq!(reg.bind(UP, "s4", &a, t), BindOutcome::PrincipalFull);
        // Expired bindings stop counting: s1 and s3 were last seen at t.
        let later = t + Duration::from_secs(10);
        assert_eq!(reg.bind(UP, "s4", &a, later), BindOutcome::Bound);
        assert_eq!(reg.bind(UP, "s5", &a, later), BindOutcome::Bound);
        assert_eq!(reg.bind(UP, "s6", &a, later), BindOutcome::PrincipalFull);
        let inner = reg.lock();
        let counted: usize = inner.per_principal.values().sum();
        assert_eq!(counted, inner.entries.len());
    }

    /// A binding is keyed by upstream and session id: the same id at another upstream is
    /// unknown there and binds apart, and the SR-49 share is counted at each upstream, so a
    /// principal at its share at one upstream still binds at another.
    #[test]
    fn bindings_and_the_share_are_per_upstream() {
        let reg = SessionRegistry::new(Duration::from_secs(10), 100).with_max_per_principal(2);
        let t = Instant::now();
        let (a, b) = (owner("a", "l1"), owner("b", "l2"));
        assert_eq!(reg.bind("bad", "s1", &a, t), BindOutcome::Bound);
        assert_eq!(reg.bind("bad", "s2", &a, t), BindOutcome::Bound);
        assert_eq!(reg.bind("bad", "s3", &a, t), BindOutcome::PrincipalFull);
        assert_eq!(reg.check("good", "s1", &a, t), SessionCheck::Unknown);
        assert_eq!(reg.bind("good", "s1", &a, t), BindOutcome::Bound);
        assert_eq!(reg.bind("good", "g2", &a, t), BindOutcome::Bound);
        assert_eq!(reg.bind("good", "g3", &a, t), BindOutcome::PrincipalFull);
        // The same id at another upstream can be someone else's.
        assert_eq!(reg.bind("other", "s1", &b, t), BindOutcome::Bound);
        assert_eq!(reg.check("bad", "s1", &a, t), SessionCheck::Owned);
        assert_eq!(reg.check("other", "s1", &a, t), SessionCheck::Mismatch);
        // Removing at one upstream leaves the same id at another.
        reg.remove("bad", "s1");
        assert_eq!(reg.check("bad", "s1", &a, t), SessionCheck::Unknown);
        assert_eq!(reg.check("good", "s1", &a, t), SessionCheck::Owned);
        assert_eq!(reg.bind("bad", "s3", &a, t), BindOutcome::Bound);
        let inner = reg.lock();
        let counted: usize = inner.per_principal.values().sum();
        assert_eq!(counted, inner.entries.len());
    }

    /// What the client said at `initialize` is read for its owner only, and goes with the
    /// binding: when it is removed, when it expires, and when the id is bound anew.
    #[test]
    fn whether_the_client_opens_urls_is_kept_with_the_binding() {
        let r = SessionRegistry::new(Duration::from_secs(10), 10);
        let (alice, bob) = (owner("alice", "la"), owner("bob", "lb"));
        let t0 = Instant::now();
        let bind = |sid, opens| {
            assert_eq!(
                r.bind_client("u", sid, &alice, opens, t0).0,
                BindOutcome::Bound
            )
        };
        bind("yes", true);
        bind("no", false);
        assert!(r.opens_urls("u", "yes", &alice, t0));
        assert!(!r.opens_urls("u", "no", &alice, t0));
        assert!(!r.opens_urls("u", "never", &alice, t0));
        assert!(!r.opens_urls("v", "yes", &alice, t0), "at another upstream");
        assert!(!r.opens_urls("u", "yes", &bob, t0), "for another owner");
        assert_eq!(r.check("u", "yes", &alice, t0), SessionCheck::Owned);
        assert!(r.opens_urls("u", "yes", &alice, t0), "a use keeps it");
        let ended = t0 + Duration::from_secs(10);
        assert!(!r.opens_urls("u", "yes", &alice, ended), "expired");

        bind("yes", false);
        assert!(
            !r.opens_urls("u", "yes", &alice, t0),
            "the later word counts"
        );
        bind("yes", true);
        r.remove("u", "yes");
        assert!(!r.opens_urls("u", "yes", &alice, t0));
        assert_eq!(r.bind("u", "yes", &alice, t0), BindOutcome::Bound);
        assert!(!r.opens_urls("u", "yes", &alice, t0), "bound anew");

        // A registry that takes its places from a pool keeps it too.
        let r = SessionRegistry::new(Duration::from_secs(10), 10).with_pool(SessionPool::new(2));
        for (sid, opens) in [("yes", true), ("no", false)] {
            let bound = r.bind_client("u", sid, &alice, opens, t0).0;
            assert_eq!(bound, BindOutcome::Bound);
            assert_eq!(r.opens_urls("u", sid, &alice, t0), opens, "{sid}");
        }
    }

    /// `remove_if_owned` removes only a binding still held by the owner named, at the
    /// upstream named: one that expired and was bound again to someone else stays.
    #[test]
    fn remove_if_owned_leaves_another_owners_binding() {
        let reg = SessionRegistry::new(Duration::from_secs(10), 100);
        let t = Instant::now();
        let (a, b) = (owner("a", "l1"), owner("b", "l2"));
        assert_eq!(reg.bind(UP, "s1", &a, t), BindOutcome::Bound);
        let later = t + Duration::from_secs(10);
        assert_eq!(reg.bind(UP, "s1", &b, later), BindOutcome::Bound);
        assert!(!reg.remove_if_owned(UP, "s1", &a));
        assert!(!reg.remove_if_owned("elsewhere", "s1", &b));
        assert_eq!(reg.check(UP, "s1", &b, later), SessionCheck::Owned);
        assert!(reg.remove_if_owned(UP, "s1", &b));
        assert!(reg.is_empty());
    }

    #[test]
    fn index_stays_consistent_through_touch_and_remove() {
        let reg = SessionRegistry::new(Duration::from_secs(5), 100);
        let t = Instant::now();
        let a = owner("a", "l");
        for i in 0..50u64 {
            reg.bind(UP, &format!("s{i}"), &a, t + Duration::from_millis(i));
        }
        for i in (0..50u64).step_by(2) {
            assert_eq!(
                reg.check(UP, &format!("s{i}"), &a, t + Duration::from_secs(3)),
                SessionCheck::Owned
            );
        }
        reg.remove(UP, "s1");
        // Odd ones (never refreshed) expire; even ones (refreshed at +3 s) do not.
        reg.bind(UP, "new", &a, t + Duration::from_secs(6));
        assert_eq!(reg.len(), 26);
        let inner = reg.lock();
        assert_eq!(inner.by_age.len(), inner.entries.len());
    }

    /// Two registries, each with a pool of its own inside one shared total: one that fills its
    /// own pool is refused alone, the other still binds up to its own, and the total bounds
    /// both. A refusal at any pool of the chain holds nothing in any of them.
    #[test]
    fn registries_in_pools_are_refused_alone_at_their_share() {
        let total = SessionPool::new(5);
        let (pa, pb) = (
            SessionPool::inside(&total, 3),
            SessionPool::inside(&total, 3),
        );
        let a = SessionRegistry::new(Duration::from_secs(10), 100).with_pool(Arc::clone(&pa));
        let b = SessionRegistry::new(Duration::from_secs(10), 100).with_pool(Arc::clone(&pb));
        let t = Instant::now();
        let (alice, bob) = (owner("alice", "la"), owner("bob", "lb"));
        for i in 0..3 {
            assert_eq!(a.bind(UP, &format!("a{i}"), &alice, t), BindOutcome::Bound);
        }
        // A at its share: refused, and the total is not touched.
        assert_eq!(a.bind(UP, "a3", &alice, t), BindOutcome::Full);
        assert_eq!((pa.held(), total.held()), (3, 3));
        // B still gets its sessions, up to what the total leaves.
        assert_eq!(b.bind(UP, "b0", &bob, t), BindOutcome::Bound);
        assert_eq!(b.bind(UP, "b1", &bob, t), BindOutcome::Bound);
        // The total is full: B is refused below its own share, and B's pool is not touched.
        assert_eq!(b.bind(UP, "b2", &bob, t), BindOutcome::Full);
        assert_eq!((pb.held(), total.held()), (2, 5));
        // Rebinding a held id takes no new place.
        assert_eq!(a.bind(UP, "a0", &alice, t), BindOutcome::Bound);
        assert_eq!(total.held(), 5);
        // A removed binding gives its places back in every pool.
        a.remove(UP, "a0");
        assert_eq!((pa.held(), total.held()), (2, 4));
        assert_eq!(b.bind(UP, "b2", &bob, t), BindOutcome::Bound);
        assert_eq!((pb.held(), total.held()), (3, 5));
    }

    /// A lower most ends no binding: the bindings held go on, and no new one is given until
    /// fewer than the new most are held. A higher one gives room at once.
    #[test]
    fn a_lower_most_keeps_live_bindings_and_admits_none_above_it() {
        let pool = SessionPool::new(4);
        let reg = SessionRegistry::new(Duration::from_secs(10), 100).with_pool(Arc::clone(&pool));
        let t = Instant::now();
        let a = owner("a", "l");
        for i in 0..4 {
            assert_eq!(reg.bind(UP, &format!("s{i}"), &a, t), BindOutcome::Bound);
        }
        pool.set_most(2);
        for i in 0..4 {
            assert_eq!(reg.check(UP, &format!("s{i}"), &a, t), SessionCheck::Owned);
        }
        assert_eq!(reg.bind(UP, "s4", &a, t), BindOutcome::Full);
        reg.remove(UP, "s0");
        reg.remove(UP, "s1");
        assert_eq!(
            reg.bind(UP, "s4", &a, t),
            BindOutcome::Full,
            "2 held, the most is 2"
        );
        reg.remove(UP, "s2");
        assert_eq!(reg.bind(UP, "s4", &a, t), BindOutcome::Bound);
        assert_eq!(pool.held(), 2);
        pool.set_most(10);
        assert_eq!(reg.bind(UP, "s5", &a, t), BindOutcome::Bound);
    }

    /// Places come back on every way a binding ends: removed, expired (swept by a later bind,
    /// or found expired by a check), the registry dropped, and a panic while one is held.
    #[test]
    fn places_are_given_back_however_a_binding_ends() {
        let total = SessionPool::new(100);
        let pool = SessionPool::inside(&total, 10);
        let t = Instant::now();
        let a = owner("a", "l");
        let reg = SessionRegistry::new(Duration::from_secs(10), 100).with_pool(Arc::clone(&pool));
        for i in 0..5 {
            assert_eq!(reg.bind(UP, &format!("s{i}"), &a, t), BindOutcome::Bound);
        }
        reg.remove(UP, "s0");
        assert_eq!((pool.held(), total.held()), (4, 4));
        let later = t + Duration::from_secs(10);
        assert_eq!(reg.check(UP, "s1", &a, later), SessionCheck::Unknown);
        assert_eq!((pool.held(), total.held()), (3, 3));
        assert_eq!(reg.bind(UP, "new", &a, later), BindOutcome::Bound);
        assert_eq!(
            (pool.held(), total.held()),
            (1, 1),
            "the expired ones swept"
        );
        drop(reg);
        assert_eq!((pool.held(), total.held()), (0, 0));
        // A panic while a place is held gives it back as the stack unwinds.
        let p = Arc::clone(&pool);
        let r = std::panic::catch_unwind(move || {
            let _place = p.try_take().unwrap();
            assert_eq!(p.held(), 1);
            panic!("while a place is held");
        });
        assert!(r.is_err());
        assert_eq!((pool.held(), total.held()), (0, 0));
        // A registry whose lock was poisoned by a panic still counts right.
        let reg = Arc::new(
            SessionRegistry::new(Duration::from_secs(10), 100).with_pool(Arc::clone(&pool)),
        );
        let r2 = Arc::clone(&reg);
        let _ = std::thread::spawn(move || {
            let _g = r2.lock();
            panic!("poison the lock");
        })
        .join();
        assert_eq!(reg.bind(UP, "p", &a, t), BindOutcome::Bound);
        reg.remove(UP, "p");
        assert_eq!((pool.held(), total.held()), (0, 0));
    }

    /// Many threads binding and removing at once leave the pools counting exactly the
    /// bindings held, and nothing held once the registries are dropped.
    #[test]
    fn pools_hold_under_concurrent_binds() {
        let total = SessionPool::new(40);
        let pools: Vec<_> = (0..4).map(|_| SessionPool::inside(&total, 15)).collect();
        let regs: Vec<_> = pools
            .iter()
            .map(|p| {
                Arc::new(
                    SessionRegistry::new(Duration::from_secs(10), 1000).with_pool(Arc::clone(p)),
                )
            })
            .collect();
        let t = Instant::now();
        std::thread::scope(|s| {
            for (r, reg) in regs.iter().enumerate() {
                for w in 0..4 {
                    let reg = Arc::clone(reg);
                    s.spawn(move || {
                        let a = owner("a", &format!("l{r}-{w}"));
                        for i in 0..200 {
                            let id = format!("{r}-{w}-{i}");
                            if reg.bind(UP, &id, &a, t) == BindOutcome::Bound && i % 3 == 0 {
                                reg.remove(UP, &id);
                            }
                        }
                    });
                }
            }
        });
        let held: usize = pools.iter().map(|p| p.held()).sum();
        assert_eq!(held, total.held());
        assert_eq!(held, regs.iter().map(|r| r.len()).sum::<usize>());
        drop(regs);
        assert_eq!(total.held(), 0);
    }

    /// A quiet registry's expired bindings give their places back at the next sweep of the
    /// pool that watches it, not only at its own next bind: the other registry of the same
    /// pool then binds again. A registry dropped is no longer swept.
    #[test]
    fn a_sweep_gives_back_the_places_of_a_quiet_registrys_expired_bindings() {
        use attenuo_core::Clock as _;
        let clock = attenuo_core::clock::ManualClock::new();
        let ttl = Duration::from_secs(10);
        let pool = SessionPool::new(4);
        let quiet = Arc::new(SessionRegistry::new(ttl, 100).with_pool(Arc::clone(&pool)));
        let busy = Arc::new(SessionRegistry::new(ttl, 100).with_pool(Arc::clone(&pool)));
        pool.watch(&quiet);
        pool.watch(&busy);
        let (q, b) = (owner("q", "lq"), owner("b", "lb"));
        for i in 0..3 {
            assert_eq!(
                quiet.bind(UP, &format!("q{i}"), &q, clock.now()),
                BindOutcome::Bound
            );
        }
        assert_eq!(busy.bind(UP, "b0", &b, clock.now()), BindOutcome::Bound);
        clock.advance(ttl);
        // The quiet registry's bindings expired, but it has not bound or checked since: the
        // busy one's own bind drops only its own expired binding.
        assert_eq!(
            busy.bind_at(UP, "b1", &b, clock.now()),
            (BindOutcome::Bound, None)
        );
        assert_eq!(
            busy.bind_at(UP, "b2", &b, clock.now()),
            (BindOutcome::Full, Some(FullAt::Pool("pool"))),
            "the quiet registry's expired bindings still hold 3 places"
        );
        assert_eq!((pool.held(), quiet.len()), (4, 3));
        pool.sweep(clock.now());
        assert_eq!((pool.held(), quiet.len()), (1, 0));
        for i in 2..5 {
            assert_eq!(
                busy.bind(UP, &format!("b{i}"), &b, clock.now()),
                BindOutcome::Bound
            );
        }
        // A live binding is never swept.
        pool.sweep(clock.now());
        assert_eq!((pool.held(), busy.len()), (4, 4));
        // A dropped registry: its places come back, and the pool forgets it.
        drop(busy);
        assert_eq!(pool.held(), 0);
        pool.sweep(clock.now());
        assert_eq!(pool.registries.lock().unwrap().len(), 1);
    }

    /// A refusal names the bound that was hit: the registry's own most, or the pool of the
    /// chain that was full, by its name.
    #[test]
    fn a_refusal_names_the_bound_it_hit() {
        let whole = SessionPool::named("whole", None, 3);
        let tenants = SessionPool::named("tenants_total", Some(&whole), 2);
        let share = SessionPool::named("tenant_share", Some(&tenants), 1);
        let t = Instant::now();
        let a = owner("a", "la");
        let reg = SessionRegistry::new(Duration::from_secs(10), 100).with_pool(Arc::clone(&share));
        assert_eq!(reg.bind_at(UP, "s0", &a, t), (BindOutcome::Bound, None));
        assert_eq!(
            reg.bind_at(UP, "s1", &a, t),
            (BindOutcome::Full, Some(FullAt::Pool("tenant_share")))
        );
        share.set_most(5);
        let other =
            SessionRegistry::new(Duration::from_secs(10), 100).with_pool(Arc::clone(&whole));
        assert_eq!(other.bind(UP, "o0", &a, t), BindOutcome::Bound);
        assert_eq!(other.bind(UP, "o1", &a, t), BindOutcome::Bound);
        assert_eq!(
            reg.bind_at(UP, "s1", &a, t),
            (BindOutcome::Full, Some(FullAt::Pool("whole")))
        );
        whole.set_most(10);
        assert_eq!(reg.bind(UP, "s1", &a, t), BindOutcome::Bound);
        assert_eq!(
            reg.bind_at(UP, "s2", &a, t),
            (BindOutcome::Full, Some(FullAt::Pool("tenants_total")))
        );
        let small = SessionRegistry::new(Duration::from_secs(10), 1).with_pool(Arc::clone(&whole));
        assert_eq!(small.bind(UP, "x0", &a, t), BindOutcome::Bound);
        assert_eq!(
            small.bind_at(UP, "x1", &a, t),
            (BindOutcome::Full, Some(FullAt::Registry))
        );
        assert_eq!(FullAt::Registry.as_str(), "registry_max");
        assert_eq!(FullAt::Pool("whole").as_str(), "whole");
    }

    /// Places are taken from the leaf to the root: a refusal at a share never counts in the
    /// pools above it, not even for a moment, so a tenant at its share never makes the whole
    /// look full to anyone else. A refusal at the whole counts in the pools below it only
    /// until it is given back.
    #[test]
    fn places_are_taken_from_the_leaf_to_the_root() {
        let whole = SessionPool::new(2);
        let tenants = SessionPool::inside(&whole, 10);
        let share = SessionPool::inside(&tenants, 1);
        let held = share.try_take().unwrap();
        assert_eq!((whole.taken(), tenants.taken(), share.taken()), (1, 1, 1));
        // At the share: refused there, and nothing above it was ever taken.
        assert!(share.try_take().is_none());
        assert_eq!((whole.taken(), tenants.taken(), share.taken()), (1, 1, 1));
        // At the whole: the whole is never counted past its most, the pools below give back
        // what they took.
        let other = whole.try_take().unwrap();
        share.set_most(5);
        assert!(share.try_take().is_none());
        assert_eq!((whole.taken(), whole.held()), (2, 2));
        assert_eq!((tenants.held(), share.held()), (1, 1));
        drop((held, other));
        assert_eq!((whole.held(), tenants.held(), share.held()), (0, 0, 0));
    }

    #[test]
    fn tags_are_short_and_do_not_contain_the_id() {
        let tag = session_tag("very-secret-session-id");
        assert_eq!(tag.len(), 12);
        assert!(!tag.contains("secret"));
        assert_eq!(tag, session_tag("very-secret-session-id"));
    }
}
