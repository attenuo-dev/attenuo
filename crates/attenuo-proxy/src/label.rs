//! Output labelling at the proxy (ADR-0009), and which upstream responses reach the client.
//!
//! Every response the upstream gives to an allowed mediated call (`tools/call`,
//! `resources/read`, `prompts/get`, `completion/complete`), JSON-RPC errors included, is
//! handed to [`Authorizer::record_result`] before it is relayed. The server's authorizer
//! appends a `tool_result` audit record and, for an untrusted result, labels the delegation
//! run. When that fails, the response is replaced by a JSON-RPC error with reason
//! `label_error`: the call ran upstream, but its result never reaches the agent.
//!
//! A client routes a response by its id, whatever body or stream it arrives in, and some
//! clients match ids loosely (a JavaScript client reads `1.0` as `1`). So the proxy relays a
//! response (a message with a `result` or an `error`, or with an `id` and no string `method`,
//! `response_shaped`) only when `BodyAnswers::admit` lets it: its id is exactly, as a JSON
//! value, the id of a request awaited in its scope when the message is read, and it takes
//! that request's entry under one lock (`AwaitedResults::take_any`); an answer in the body of
//! the `POST` that sent the request takes that `POST`'s own entry and no other
//! (`AwaitedResults::take_own`). So two answers to one id cannot both pass. Every other
//! response is dropped, logged and counted ([`Authorizer::observe_dropped_responses`]): a
//! look-alike id, a second answer, an answer read before its request was remembered, one to a
//! request the proxy refused, and a message with a string `method` and a `result` or an
//! `error`. An error with a null id passes; a result with none does not. This holds in every
//! `POST` body (a JSON body once it is whole, each SSE event as it passes), on the `GET`
//! listen stream, and in a JSON or SSE answer to a `DELETE` and an error answer to a `GET`,
//! which answer no request. A `POST` whose client sent no request gets no body: the client
//! reads none.
//!
//! What a response claims is recorded or filtered: an answer to an allowed call is labelled
//! with that call's chain and `decision_id`, and an answer to a list request is filtered as
//! that list. A body whose media type is neither `application/json` nor `text/event-stream`
//! cannot be searched, so such a body to a request is never relayed: an empty one keeps its
//! status, a `404` to a request with a session id becomes the proxy's own `session_unknown`,
//! an error status with nothing of the request's own pending keeps its status without the
//! body, and any other fails closed.
//!
//! The proxy remembers every request before it screens it and says what it waits for before
//! it forwards it: an allowed call with its chain and decision, a list request (SR-87) with its
//! [`ListKind`], any other request by its id. With a session id, the entry is kept by
//! upstream, `Mcp-Session-Id`, run (`chain_id`) and request id, and holds the agent (the
//! lease of the chain's last hop) that sent it: the upstream tells requests apart by session
//! and id only, so one id is awaited once in a session over every agent of the run, and an
//! agent takes only answers to its own requests. A request whose id, or a number a client may
//! read as it (`1.0` for `1`), is awaited in its session already is refused before it is
//! screened or sent, with a null id: whatever answer comes for that id is the awaited
//! request's, recorded and filtered as that request's. Without a session id the upstream has
//! only the connection to tie an answer to, so no entry is kept in the map: the `POST` that
//! sent the request awaits it, only that `POST`'s body takes its answer, several `POST`s may
//! await one id at once, and the listen stream takes none. Either way a batch's requests past
//! [`MAX_AWAITED_RESULTS_PER_SESSION`] are refused (counted first, so their ids are not
//! read), and so are an id longer than [`MAX_REQUEST_ID_BYTES`] as JSON and an id the batch
//! holds twice.
//!
//! An answer in the `POST`'s own body takes its entry. In a session an upstream may answer on
//! the `GET` listen stream instead (after answering the `POST` with `202`, or when the client
//! resumes a `POST` stream that broke off with `Last-Event-ID`), or in the body of a later
//! `POST` of the same scope, or of an earlier one whose body is still open (SR-85): there the
//! answer takes the entry. A `Hold` keeps a `POST`'s entries. Dropped before the request is
//! sent (the connection failed, the proxy answered the request itself, the client went away)
//! it drops them, so the ids may be sent again at once; dropped after (a timeout, `401`/`407`,
//! two `Content-Type` headers, the proxy's credential in the headers, a body too large or
//! unreadable, the client gone, or the body relayed without the answer) it marks them left
//! behind, as the upstream may still answer. A new request may replace a left-behind entry of
//! a plain request or a list request: a late answer is then taken as the new request's,
//! recorded and labelled if it is a call, filtered by shape if it looks like a list. A
//! left-behind call keeps its id refused until its answer comes or the entry expires, so its
//! late result is recorded as that call's. An entry whose `POST` is still open is never
//! replaced. The map is bounded ([`MAX_AWAITED_RESULTS`], [`MAX_AWAITED_RESULTS_PER_SESSION`])
//! and entries expire after [`AWAITED_RESULT_TTL`]; when the map is full, the run holding the
//! most entries gives up its oldest (SR-86), so one run cannot push out the entries of the
//! others. An answer that arrives after its entry expired or was evicted, or after a restart,
//! is dropped, in the `POST`'s own body too. Only the object elements of an upstream batch
//! pass; any other element is dropped and counted.
//!
//! An entry is reserved before the request is screened and takes no answer until the request
//! is about to be forwarded. An answer that the upstream writes after that and before it got
//! the request is taken as the answer: the upstream guessed the id, and the answer is recorded
//! and filtered as that request's.

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use attenuo_core::{DelegationChain, ToolCall};
use axum::body::Bytes;
use futures_util::{Stream, StreamExt};
use serde_json::Value;
use time::OffsetDateTime;
use tracing::Instrument;
use uuid::Uuid;

use crate::auth::{Authorizer, REASON_LABEL_ERROR};
use crate::filter::{same_id, ListKind};
use crate::jsonrpc::{self, denied_response, id_of};

/// The methods whose responses are labelled.
pub const LABELLED_METHODS: &[&str] = &[
    jsonrpc::METHOD_TOOLS_CALL,
    jsonrpc::METHOD_RESOURCES_READ,
    jsonrpc::METHOD_PROMPTS_GET,
    jsonrpc::METHOD_COMPLETION_COMPLETE,
];

/// An allowed call whose response must be labelled before it is relayed.
#[derive(Debug, Clone)]
pub(crate) struct PendingResult {
    /// The JSON-RPC id of the request.
    pub id: Value,
    pub call: ToolCall,
    pub decision_id: Uuid,
    /// The trace context of the request that made the call, when tracing is on: a result
    /// recorded after that request returned (on a stream) links its span to it.
    pub origin: Option<crate::traceparent::TraceParent>,
}

/// How long a forwarded request is remembered for an answer in another body or on the `GET`
/// listen stream. An answer that arrives later is dropped, like any response with an unknown
/// id.
pub const AWAITED_RESULT_TTL: Duration = Duration::from_secs(10 * 60);

/// Most requests remembered, over all sessions. When full, expired entries are dropped, then
/// the oldest entry of the run (`chain_id`) that holds the most (SR-86).
pub const MAX_AWAITED_RESULTS: usize = 10_000;

/// Most requests remembered for one upstream session, over all the agents of its run, and
/// most requests one `POST` may send. One more in a session drops that session's oldest entry,
/// so one session cannot push out the entries of the others.
pub const MAX_AWAITED_RESULTS_PER_SESSION: usize = 256;

/// The upstream, the `Mcp-Session-Id` and the run (`chain_id`, the root lease): where the
/// upstream sees one request per id. The proxy binds a session id to the run's root lease
/// (SR-11), so every agent of the run shares the session.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SessionKey {
    server: String,
    session: Option<String>,
    run: Option<String>,
}

/// Where a request was sent from: its [`SessionKey`] and the agent (the lease of the chain's
/// last hop, which a token renewal keeps and a new token exchange changes). In a session, an
/// id is awaited once over all the agents of the run, as the upstream keys requests by session
/// and id, and an answer is taken only on the streams of the agent that sent the request.
/// Without a session, the upstream has nothing but the connection to key on: a request is
/// awaited by the `POST` that carried it and no other stream, so several `POST`s may send one
/// id at once.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ResultScope {
    key: SessionKey,
    agent: Option<String>,
}

impl ResultScope {
    pub(crate) fn new(server: &str, session: Option<&str>, chain: &DelegationChain) -> Self {
        Self {
            key: SessionKey {
                server: server.to_owned(),
                session: session.map(str::to_owned),
                run: attenuo_core::chain_id_of(chain),
            },
            agent: chain.hops.last().map(|h| h.lease.0.clone()),
        }
    }

    /// Does the scope have a session: are its requests awaited where other streams may take
    /// their answers?
    fn shared(&self) -> bool {
        self.key.session.is_some()
    }
}

/// The key of a request id: two ids a client may read as one have one key. A number is keyed
/// by its value as a double, as a JavaScript or Python client reads it (`1` and `1.0`, `0` and
/// `-0.0`, two integers past 2^53 that round to one double); a string by its text; any other
/// id (which JSON-RPC does not allow) shares one key per JSON type. Two ids with one key are
/// never awaited at once in a session, so an answer a client routes by a loose match still
/// reaches the request the proxy took it for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum IdKey {
    Number(u64),
    Text(String),
    Other(u8),
}

fn id_key(id: &Value) -> IdKey {
    match id {
        Value::Number(n) => match n.as_f64() {
            // A float pattern compares as `==` does, so `-0.0` matches here too.
            Some(0.0) => IdKey::Number(0),
            Some(x) => IdKey::Number(x.to_bits()),
            None => IdKey::Other(0),
        },
        Value::String(s) => IdKey::Text(s.clone()),
        Value::Null => IdKey::Other(1),
        Value::Bool(_) => IdKey::Other(2),
        Value::Array(_) => IdKey::Other(3),
        Value::Object(_) => IdKey::Other(4),
    }
}

/// What an [`Awaited`] entry waits for an answer to.
enum Waiting {
    /// A request held for a `POST` while it is screened: nothing may take it.
    Reserved { id: Value },
    /// An allowed call, labelled with its own chain and decision when answered.
    Call {
        pending: PendingResult,
        chain: Arc<DelegationChain>,
    },
    /// A list request (SR-87): its answer is filtered for whoever's body it arrives in.
    List { id: Value, kind: ListKind },
    /// Any other request the proxy forwarded (`ping`, `initialize`, ...): its answer needs no
    /// record and no filter, only a request it answers.
    Request { id: Value },
}

/// The kind of an [`Awaited`] entry.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Reserved,
    Call,
    List,
    Request,
}

impl Waiting {
    fn id(&self) -> &Value {
        match self {
            Waiting::Call { pending, .. } => &pending.id,
            Waiting::Reserved { id } | Waiting::List { id, .. } | Waiting::Request { id } => id,
        }
    }

    fn kind(&self) -> Kind {
        match self {
            Waiting::Reserved { .. } => Kind::Reserved,
            Waiting::Call { .. } => Kind::Call,
            Waiting::List { .. } => Kind::List,
            Waiting::Request { .. } => Kind::Request,
        }
    }

    fn taken(self) -> Taken {
        match self {
            Waiting::Call { pending, chain } => Taken::Call(pending, chain),
            Waiting::List { id, kind } => Taken::List(id, kind),
            Waiting::Reserved { .. } | Waiting::Request { .. } => Taken::Request,
        }
    }
}

struct Awaited {
    what: Waiting,
    expires: Instant,
    /// Insertion order, for evicting the oldest when the map is full.
    seq: u64,
    /// The `POST` that forwarded the request ([`AwaitedResults::reserve`]).
    owner: u64,
    /// The agent that sent it ([`ResultScope`]): only its streams take the answer.
    agent: Option<String>,
    /// The `POST` ended without the answer ([`Hold`]): a new request with the same id may
    /// take the entry's place unless it waits for a call.
    left: bool,
}

impl Awaited {
    /// May a new request with the same id take this entry's place? When it expired, or its
    /// `POST` ended without the answer and it waits for no call: the late answer then lands
    /// on the new entry, recorded as a call, filtered as a list, or relayed as a plain answer.
    /// A call's entry stays until its answer or its expiry, so its late result is never taken
    /// for anything else.
    fn replaceable(&self, now: Instant) -> bool {
        self.expires <= now || (self.left && matches!(self.what.kind(), Kind::List | Kind::Request))
    }
}

/// The entries of one [`SessionKey`], at most one per [`IdKey`].
type Entries = HashMap<IdKey, Awaited>;

#[derive(Default)]
struct AwaitedInner {
    sessions: HashMap<SessionKey, Entries>,
    len: usize,
    next_seq: u64,
}

impl AwaitedInner {
    fn drop_expired(&mut self, now: Instant) {
        let mut len = 0;
        self.sessions.retain(|_, v| {
            v.retain(|_, a| a.expires > now);
            len += v.len();
            !v.is_empty()
        });
        self.len = len;
    }

    /// Drop the oldest entry of the run that holds the most (SR-86). Evicting the oldest
    /// entry overall let one run, with many sessions and requests whose answers never come,
    /// push out every other run's entries. A run that fills the map now evicts its own first.
    fn evict_oldest(&mut self) {
        // Per run: how many entries it holds, and its oldest entry's (seq, session, id).
        let mut runs: HashMap<&Option<String>, (usize, u64, &SessionKey, &IdKey)> = HashMap::new();
        for (k, v) in &self.sessions {
            let Some((id, first)) = v.iter().min_by_key(|(_, a)| a.seq) else {
                continue;
            };
            let e = runs.entry(&k.run).or_insert((0, first.seq, k, id));
            e.0 += v.len();
            if first.seq < e.1 {
                (e.1, e.2, e.3) = (first.seq, k, id);
            }
        }
        let victim = runs
            .into_values()
            .max_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)))
            .map(|(_, _, k, id)| (k.clone(), id.clone()));
        if let Some((key, id)) = victim {
            self.remove(&key, &id);
        }
    }

    fn remove(&mut self, key: &SessionKey, id: &IdKey) -> Option<Awaited> {
        let entries = self.sessions.get_mut(key)?;
        let removed = entries.remove(id)?;
        if entries.is_empty() {
            self.sessions.remove(key);
        }
        self.len -= 1;
        Some(removed)
    }

    /// Drop the entries of `owner` in `key` for which `keep` says no; `keep` may change them.
    fn retain_owned(
        &mut self,
        key: &SessionKey,
        owner: u64,
        mut keep: impl FnMut(&mut Awaited) -> bool,
    ) {
        let Some(entries) = self.sessions.get_mut(key) else {
            return;
        };
        let before = entries.len();
        entries.retain(|_, a| a.owner != owner || keep(a));
        let dropped = before - entries.len();
        if entries.is_empty() {
            self.sessions.remove(key);
        }
        self.len -= dropped;
    }

    /// Reserve `id` (keyed `key`) in `scope` for `owner`, unless an entry with its key is
    /// awaited there that it may not replace ([`Awaited::replaceable`]). Within the bounds of
    /// the module docs.
    fn reserve_one(
        &mut self,
        scope: &ResultScope,
        key: IdKey,
        id: &Value,
        owner: u64,
        now: Instant,
    ) -> Result<(), IdRefused> {
        if let Some(entries) = self.sessions.get(&scope.key) {
            match entries.get(&key) {
                Some(a) if !a.replaceable(now) => return Err(IdRefused::InUse),
                Some(_) => {
                    self.remove(&scope.key, &key);
                }
                None => {}
            }
        }
        if let Some(entries) = self.sessions.get(&scope.key) {
            if entries.len() >= MAX_AWAITED_RESULTS_PER_SESSION {
                let oldest = entries
                    .iter()
                    .min_by_key(|(_, a)| (a.expires > now, a.seq))
                    .map(|(k, _)| k.clone());
                if let Some(oldest) = oldest {
                    self.remove(&scope.key, &oldest);
                }
            }
        }
        if self.len >= MAX_AWAITED_RESULTS {
            self.drop_expired(now);
            if self.len >= MAX_AWAITED_RESULTS {
                tracing::warn!("awaited answers full; forgetting the oldest entry");
                self.evict_oldest();
            }
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.sessions.entry(scope.key.clone()).or_default().insert(
            key,
            Awaited {
                what: Waiting::Reserved { id: id.clone() },
                expires: now + AWAITED_RESULT_TTL,
                seq,
                owner,
                agent: scope.agent.clone(),
                left: false,
            },
        );
        self.len += 1;
        Ok(())
    }

    /// Remove and return the unexpired entry of `scope`'s agent that `id` answers exactly
    /// ([`same_id`]), unless it is still reserved, and, with `owner`, unless another `POST`
    /// made it.
    fn take(
        &mut self,
        scope: &ResultScope,
        id: &Value,
        owner: Option<u64>,
        now: Instant,
    ) -> Option<Taken> {
        // No longer id was ever reserved; its key is not worth building.
        if !scope.shared() || id_too_long(id) {
            return None;
        }
        let key = id_key(id);
        let a = self.sessions.get(&scope.key)?.get(&key)?;
        let found = a.expires > now
            && same_id(a.what.id(), id)
            && a.agent == scope.agent
            && a.what.kind() != Kind::Reserved
            && owner.is_none_or(|o| o == a.owner);
        if !found {
            return None;
        }
        Some(self.remove(&scope.key, &key)?.what.taken())
    }

    /// Is an unexpired entry of this kind remembered for `scope`'s agent?
    fn any(&self, scope: &ResultScope, kind: Kind, now: Instant) -> bool {
        self.sessions.get(&scope.key).is_some_and(|v| {
            v.values()
                .any(|a| a.expires > now && a.agent == scope.agent && a.what.kind() == kind)
        })
    }
}

/// An entry taken from [`AwaitedResults`] by the answer that claims it.
pub(crate) enum Taken {
    /// An allowed call: its answer is recorded with this chain and decision.
    Call(PendingResult, Arc<DelegationChain>),
    /// A list request: its answer is filtered as this kind.
    List(Value, ListKind),
    /// Another request.
    Request,
}

/// The requests whose answers may still arrive on the `GET` listen stream or in another
/// `POST` body of their session: allowed calls, list requests, and every other request
/// forwarded with a session id. At most one entry per id in a session, so an answer is taken
/// for the request it answers and no other. Bounded and expiring; see the module docs.
/// Requests sent without a session id are awaited by their `POST` alone and never enter the
/// map.
#[derive(Default)]
pub(crate) struct AwaitedResults {
    inner: Mutex<AwaitedInner>,
    next_owner: AtomicU64,
}

/// Longest request id the proxy forwards, in bytes as JSON. A longer one is refused before it
/// is sent, so each entry the proxy keeps for an awaited request stays small.
pub const MAX_REQUEST_ID_BYTES: usize = 256;

/// Why [`AwaitedResults::reserve`] did not reserve an id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdRefused {
    /// The id is awaited already in the session, and the new request may not take its place.
    InUse,
    /// The same `POST` asked for it before.
    Repeated,
    /// Longer than [`MAX_REQUEST_ID_BYTES`] as JSON.
    TooLong,
    /// Past the first [`MAX_AWAITED_RESULTS_PER_SESSION`] requests of the `POST`.
    TooMany,
}

/// The requests a `POST` forwards ([`AwaitedResults::settle`]).
pub(crate) struct Forwarded<'a> {
    /// The chain its allowed calls were decided for.
    pub(crate) chain: &'a DelegationChain,
    /// Its allowed calls.
    pub(crate) calls: &'a [PendingResult],
    /// Its list requests.
    pub(crate) lists: &'a [(Value, ListKind)],
    /// The ids of its other requests.
    pub(crate) others: &'a [Value],
}

/// What [`AwaitedResults::reserve`] gives a `POST`.
pub(crate) struct Reservation {
    /// The owner of the entries made for this `POST`.
    pub(crate) owner: u64,
    /// Per id asked for: reserved, or why not.
    pub(crate) ids: Vec<Result<(), IdRefused>>,
}

/// Is `id` longer than [`MAX_REQUEST_ID_BYTES`] as JSON? Counted without building the text.
fn id_too_long(id: &Value) -> bool {
    struct Count(usize);
    impl io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0 += buf.len();
            if self.0 > MAX_REQUEST_ID_BYTES {
                return Err(io::Error::other("too long"));
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(&mut Count(0), id).is_err()
}

impl AwaitedResults {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, AwaitedInner> {
        // A panic while holding the lock leaves the map consistent enough to keep using.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Reserve the ids of the requests of one `POST` in `scope`, in one step. Past the first
    /// [`MAX_AWAITED_RESULTS_PER_SESSION`] ids every one is refused unread. Of those, an id
    /// is refused when it is longer than [`MAX_REQUEST_ID_BYTES`], when the `POST` asked for
    /// it (or one a client may read as it) before, and, with a session, when it is awaited in
    /// the session already by any agent of the run and the new request may not take its place
    /// ([`Awaited::replaceable`]). Without a session nothing is remembered here: the `POST`
    /// awaits its own answers. A reserved entry takes no answer until
    /// [`settle`](Self::settle) says what it waits for.
    pub(crate) fn reserve(&self, scope: &ResultScope, ids: &[Value], now: Instant) -> Reservation {
        let owner = self.next_owner.fetch_add(1, Ordering::Relaxed);
        let read = ids.len().min(MAX_AWAITED_RESULTS_PER_SESSION);
        let mut out = Vec::with_capacity(ids.len());
        // The keys of the ids read, worked out before the lock is taken.
        let mut keys = Vec::with_capacity(read);
        let mut seen = HashSet::with_capacity(read);
        for id in &ids[..read] {
            let verdict = if id_too_long(id) {
                Err(IdRefused::TooLong)
            } else {
                let key = id_key(id);
                if seen.insert(key.clone()) {
                    keys.push((out.len(), key));
                    Ok(())
                } else {
                    Err(IdRefused::Repeated)
                }
            };
            out.push(verdict);
        }
        out.resize(ids.len(), Err(IdRefused::TooMany));
        if scope.shared() && !keys.is_empty() {
            let mut inner = self.lock();
            for (i, key) in keys {
                out[i] = inner.reserve_one(scope, key, &ids[i], owner, now);
            }
        }
        Reservation { owner, ids: out }
    }

    /// Say what the entries `owner` reserved in `scope` wait for, just before the `POST` is
    /// forwarded ([`Forwarded`]). An entry of a request not forwarded is dropped. An entry
    /// lost meanwhile (evicted) is not made again, so its answer will be dropped.
    pub(crate) fn settle(
        &self,
        scope: &ResultScope,
        owner: u64,
        forwarded: Forwarded<'_>,
        now: Instant,
    ) {
        if !scope.shared() {
            return;
        }
        let Forwarded {
            chain,
            calls,
            lists,
            others,
        } = forwarded;
        // Cloned once, for the calls only.
        let chain = (!calls.is_empty()).then(|| Arc::new(chain.clone()));
        self.lock().retain_owned(&scope.key, owner, |a| {
            let id = a.what.id();
            let call = calls.iter().find(|p| same_id(&p.id, id));
            let what = if let (Some(p), Some(chain)) = (call, &chain) {
                Waiting::Call {
                    pending: p.clone(),
                    chain: chain.clone(),
                }
            } else if let Some((l, k)) = lists.iter().find(|(l, _)| same_id(l, id)) {
                Waiting::List {
                    id: l.clone(),
                    kind: *k,
                }
            } else if others.iter().any(|o| same_id(o, id)) {
                Waiting::Request { id: id.clone() }
            } else {
                return false;
            };
            a.what = what;
            a.expires = now + AWAITED_RESULT_TTL;
            true
        });
    }

    /// Drop every entry `owner` made in `scope`: its request never left, or its answer was
    /// withheld whole.
    pub(crate) fn release(&self, scope: &ResultScope, owner: u64) {
        if scope.shared() {
            self.lock().retain_owned(&scope.key, owner, |_| false);
        }
    }

    /// Mark every entry `owner` made in `scope` as left behind: its `POST` ended without
    /// their answers ([`Awaited::replaceable`]).
    pub(crate) fn leave(&self, scope: &ResultScope, owner: u64) {
        if scope.shared() {
            self.lock().retain_owned(&scope.key, owner, |a| {
                a.left = true;
                true
            });
        }
    }

    /// Remove and return the unexpired entry of `scope`'s agent in its session that `id`
    /// answers, unless it is still reserved. One lock: two answers to one id cannot both take
    /// it. Nothing without a session.
    pub(crate) fn take_any(&self, scope: &ResultScope, id: &Value, now: Instant) -> Option<Taken> {
        self.lock().take(scope, id, None, now)
    }

    /// Remove and return the entry in `scope` that `id` answers when `owner` made it.
    pub(crate) fn take_own(
        &self,
        scope: &ResultScope,
        id: &Value,
        owner: u64,
        now: Instant,
    ) -> Option<Taken> {
        self.lock().take(scope, id, Some(owner), now)
    }

    /// Is an unexpired list request of `scope`'s agent remembered in its session?
    pub(crate) fn any_list_in(&self, scope: &ResultScope) -> bool {
        scope.shared() && self.lock().any(scope, Kind::List, Instant::now())
    }

    /// Remember `calls` of `chain` in `scope` as one `POST` would, skipping an id in use.
    #[cfg(test)]
    pub(crate) fn remember(
        &self,
        scope: &ResultScope,
        chain: &DelegationChain,
        calls: &[PendingResult],
        now: Instant,
    ) -> u64 {
        let ids: Vec<Value> = calls.iter().map(|c| c.id.clone()).collect();
        let r = self.reserve(scope, &ids, now);
        let forwarded = Forwarded {
            chain,
            calls,
            lists: &[],
            others: &[],
        };
        self.settle(scope, r.owner, forwarded, now);
        r.owner
    }

    /// Remember list requests in `scope` as one `POST` would, skipping an id in use.
    #[cfg(test)]
    pub(crate) fn remember_lists(
        &self,
        scope: &ResultScope,
        lists: &[(Value, ListKind)],
        now: Instant,
    ) -> u64 {
        let ids: Vec<Value> = lists.iter().map(|l| l.0.clone()).collect();
        let r = self.reserve(scope, &ids, now);
        let chain = crate::testing::test_chain(
            "user:a",
            "agent:a",
            [attenuo_core::Capability::new("s", "*")],
        );
        let forwarded = Forwarded {
            chain: &chain,
            calls: &[],
            lists,
            others: &[],
        };
        self.settle(scope, r.owner, forwarded, now);
        r.owner
    }

    /// Remember other requests in `scope` as one `POST` would, skipping an id in use.
    #[cfg(test)]
    pub(crate) fn remember_requests(
        &self,
        scope: &ResultScope,
        ids: &[Value],
        now: Instant,
    ) -> u64 {
        let r = self.reserve(scope, ids, now);
        let chain = crate::testing::test_chain(
            "user:a",
            "agent:a",
            [attenuo_core::Capability::new("s", "*")],
        );
        let forwarded = Forwarded {
            chain: &chain,
            calls: &[],
            lists: &[],
            others: ids,
        };
        self.settle(scope, r.owner, forwarded, now);
        r.owner
    }

    /// How many entries are remembered, expired ones included until they are dropped.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lock().len
    }

    /// Is an unexpired entry of `scope`'s agent answered by `id`?
    #[cfg(test)]
    fn awaits(&self, scope: &ResultScope, id: &Value, now: Instant) -> bool {
        let inner = self.lock();
        inner
            .sessions
            .get(&scope.key)
            .and_then(|v| v.get(&id_key(id)))
            .is_some_and(|a| a.expires > now && same_id(a.what.id(), id) && a.agent == scope.agent)
    }

    /// Is an unexpired call remembered in `scope`?
    #[cfg(test)]
    fn any_call_in(&self, scope: &ResultScope) -> bool {
        self.lock().any(scope, Kind::Call, Instant::now())
    }
}

/// The entries of one `POST` in [`AwaitedResults`], from its reservation until it ends:
/// dropped before the request is sent, the entries are released (the request never left);
/// dropped after it ([`sending`](Self::sending)), those not answered are left behind
/// ([`AwaitedResults::leave`]). A [`BodyAnswers`] keeps it for as long as the `POST`'s body
/// is read, so a `POST` ends when its client has its answer or stops reading.
pub(crate) struct Hold {
    awaited: Arc<AwaitedResults>,
    scope: ResultScope,
    owner: u64,
    sent: bool,
}

impl Hold {
    pub(crate) fn new(awaited: Arc<AwaitedResults>, scope: ResultScope, owner: u64) -> Self {
        Self {
            awaited,
            scope,
            owner,
            sent: false,
        }
    }

    /// The owner of the entries ([`AwaitedResults::reserve`]).
    pub(crate) fn owner(&self) -> u64 {
        self.owner
    }

    /// From now on the request may reach the upstream.
    pub(crate) fn sending(&mut self) {
        self.sent = true;
    }

    /// Drop the entries now: the request never reached the upstream.
    pub(crate) fn release(mut self) {
        self.sent = false;
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        if self.sent {
            self.awaited.leave(&self.scope, self.owner);
        } else {
            self.awaited.release(&self.scope, self.owner);
        }
    }
}

/// Is `msg` shaped like a response, as a client may read it: it has a `result` or an `error`
/// (whatever its `method`), or an `id` and no string `method` (SR-69).
pub(crate) fn response_shaped(msg: &Value) -> bool {
    msg.get("result").is_some()
        || msg.get("error").is_some()
        || (msg.get("id").is_some() && jsonrpc::method_of(msg).is_none())
}

/// What the answers of one body (a `POST` answer or the listen stream) may be: the requests
/// the `POST` itself forwarded, and, in a session, those of its agent awaited there that a
/// response in it claims. A client routes a response by its id, whatever body it comes in, so
/// a response is relayed only when its id is exactly one of those, and each such request is
/// answered once ([`admit`](Self::admit)); any other is dropped. What a response claims is
/// kept for the body: the list filter filters its list answers by the kind asked for, and the
/// [`Labeller`] records its call answers.
pub(crate) struct BodyAnswers {
    /// The ids of the requests the `POST` forwarded that are not answered yet.
    own_ids: Mutex<Vec<Value>>,
    /// The `POST`'s own list requests.
    own_lists: Vec<(Value, ListKind)>,
    /// Where awaited entries are taken from: a scope with a session.
    awaited: Option<(Arc<AwaitedResults>, ResultScope)>,
    /// Whether list requests claimed are kept for [`pending`](Self::pending): in a `POST`
    /// body, not on the listen stream, which filters list answers by shape.
    keeps_lists: bool,
    /// The `POST`'s own entries, until the body is dropped.
    hold: Option<Hold>,
    claimed: Mutex<Claimed>,
}

/// The entries the responses of one body took from [`AwaitedResults`], until used.
#[derive(Default)]
struct Claimed {
    /// Calls, until the [`Labeller`] records their answer.
    calls: Vec<(PendingResult, Arc<DelegationChain>)>,
    /// List requests, for the rest of the body.
    lists: Vec<(Value, ListKind)>,
}

impl BodyAnswers {
    /// The answers of a `POST` that forwarded the requests `own_ids`, of which `own_lists`
    /// are list requests. With nothing awaited to claim (see [`held`](Self::held)).
    pub(crate) fn post(own_ids: Vec<Value>, own_lists: Vec<(Value, ListKind)>) -> Self {
        Self {
            own_ids: Mutex::new(own_ids),
            own_lists,
            awaited: None,
            keeps_lists: true,
            hold: None,
            claimed: Mutex::new(Claimed::default()),
        }
    }

    /// The answers of a `GET` listen stream: only what `scope`'s agent awaits in its
    /// session. Without a session, nothing: a request sent without one is awaited by its own
    /// `POST` alone.
    pub(crate) fn listen(awaited: Arc<AwaitedResults>, scope: ResultScope) -> Self {
        let mut answers = Self::post(Vec::new(), Vec::new());
        answers.awaited = scope.shared().then_some((awaited, scope));
        answers.keeps_lists = false;
        answers
    }

    /// The `POST`'s own requests were reserved under `hold`, kept until the body is dropped.
    /// With a session, an answer to one of them is relayed only when it takes that very
    /// entry, and a response may also take an entry its agent awaits in the session.
    pub(crate) fn held(mut self, hold: Hold) -> Self {
        self.awaited = hold
            .scope
            .shared()
            .then(|| (hold.awaited.clone(), hold.scope.clone()));
        self.hold = Some(hold);
        self
    }

    fn lock_claimed(&self) -> std::sync::MutexGuard<'_, Claimed> {
        self.claimed.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// May `msg` reach the client? A request or a notification of the server may. A response
    /// may when its id is exactly that of one of the `POST`'s own requests not answered yet
    /// and it takes that request's entry, or of a request awaited in the session now, whose
    /// entry it takes: a second answer to one id is dropped. An error with a null id passes
    /// (the proxy's own refusals have one; the stream-end shape is disowned elsewhere); a
    /// result with none, and a message that is both a request and a response, never do.
    pub(crate) fn admit(&self, msg: &Value) -> bool {
        if !response_shaped(msg) {
            return true;
        }
        if jsonrpc::method_of(msg).is_some() {
            return false;
        }
        let id = match msg.get("id") {
            None | Some(Value::Null) => return msg.get("result").is_none(),
            Some(id) => id,
        };
        let now = Instant::now();
        if let Some(answered) = self.answer_own(id, now) {
            return answered;
        }
        let Some((awaited, scope)) = &self.awaited else {
            return false;
        };
        let mut claimed = self.lock_claimed();
        match awaited.take_any(scope, id, now) {
            Some(Taken::Call(p, c)) => claimed.calls.push((p, c)),
            Some(Taken::List(l, k)) if self.keeps_lists => claimed.lists.push((l, k)),
            Some(Taken::List(..) | Taken::Request) => {}
            None => return false,
        }
        true
    }

    /// An answer to the `POST`'s own request `id`: `None` when `id` is none of its requests
    /// not answered yet; else whether it takes the request's entry, which the `POST` made
    /// ([`held`](Self::held)) and nobody took before. Either way the request counts as
    /// answered in this body.
    fn answer_own(&self, id: &Value, now: Instant) -> Option<bool> {
        let mut own = self.own_ids.lock().unwrap_or_else(|e| e.into_inner());
        let i = own.iter().position(|o| same_id(o, id))?;
        own.remove(i);
        Some(match (&self.awaited, &self.hold) {
            (Some((awaited, scope)), Some(hold)) => {
                awaited.take_own(scope, id, hold.owner, now).is_some()
            }
            _ => true,
        })
    }

    /// [`admit`](Self::admit) every message of `body` (a message or a batch): a batch keeps
    /// the messages admitted, and a body with none left becomes `null`. An element of a batch
    /// that is no object is no JSON-RPC message, and a client may still find a response in it
    /// (an inner batch): it is dropped too. Returns how many elements were dropped.
    pub(crate) fn admit_body(&self, body: &mut Value) -> usize {
        match body {
            Value::Array(items) if !items.is_empty() => {
                let before = items.len();
                items.retain(|m| m.is_object() && self.admit(m));
                let dropped = before - items.len();
                if items.is_empty() {
                    *body = Value::Null;
                }
                dropped
            }
            other => {
                if !other.is_object() || self.admit(other) {
                    0
                } else {
                    *other = Value::Null;
                    1
                }
            }
        }
    }

    /// Could a body hold a list answer: the `POST` has list requests of its own, or some are
    /// awaited for its agent in its session?
    pub(crate) fn may_answer(&self) -> bool {
        !self.own_lists.is_empty()
            || self
                .awaited
                .as_ref()
                .is_some_and(|(a, scope)| a.any_list_in(scope))
    }

    /// The list requests to filter for: the `POST`'s own and those claimed so far.
    pub(crate) fn pending(&self) -> Vec<(Value, ListKind)> {
        let mut all = self.own_lists.clone();
        all.extend(self.lock_claimed().lists.iter().cloned());
        all
    }

    /// The call a response with `id` claimed in this body, with its chain; with `take`,
    /// removed, as its answer is recorded.
    fn claimed_call(
        &self,
        id: &Value,
        take: bool,
    ) -> Option<(PendingResult, Arc<DelegationChain>)> {
        let mut claimed = self.lock_claimed();
        let i = claimed.calls.iter().position(|(p, _)| same_id(&p.id, id))?;
        Some(if take {
            claimed.calls.remove(i)
        } else {
            claimed.calls[i].clone()
        })
    }

    fn any_claimed_call(&self) -> bool {
        !self.lock_claimed().calls.is_empty()
    }

    /// Drop the entries of the `POST`'s own requests not answered yet.
    fn release_own(&self) {
        if let Some(hold) = &self.hold {
            hold.awaited.release(&hold.scope, hold.owner);
        }
    }
}

/// What the response part of a message is: its `result`, or its `error` (`true`). A message
/// with both or neither is taken whole, so nothing in it goes unrecorded.
fn result_part(msg: &Value) -> (&Value, bool) {
    match (msg.get("result"), msg.get("error")) {
        (Some(r), None) => (r, false),
        (None, Some(e)) => (e, true),
        _ => (msg, false),
    }
}

/// Labels the responses to allowed calls in one body: those of the `POST`'s own calls, and
/// those its [`BodyAnswers`] claimed (an earlier call of the scope, or on the listen stream).
#[derive(Clone)]
pub(crate) struct Labeller {
    authorizer: Arc<dyn Authorizer>,
    /// The `POST`'s own allowed calls and their chain.
    own: Option<(Arc<DelegationChain>, Arc<Vec<PendingResult>>)>,
    answers: Arc<BodyAnswers>,
}

impl Labeller {
    /// A labeller for the answers to the allowed calls of one `POST`, and to the calls its
    /// body claims.
    pub(crate) fn new(
        authorizer: Arc<dyn Authorizer>,
        chain: DelegationChain,
        pending: Vec<PendingResult>,
        answers: Arc<BodyAnswers>,
    ) -> Self {
        Self {
            authorizer,
            own: Some((Arc::new(chain), Arc::new(pending))),
            answers,
        }
    }

    /// A labeller for the calls a body claims: a `GET` listen stream, or a `POST` that
    /// forwarded no allowed call (SR-85).
    pub(crate) fn listen(authorizer: Arc<dyn Authorizer>, answers: Arc<BodyAnswers>) -> Self {
        Self {
            authorizer,
            own: None,
            answers,
        }
    }

    /// The id of `msg` if it is a response: no `method`, or one that is not a string, which no
    /// client reads as a request (SR-69).
    fn response_id(msg: &Value) -> Option<&Value> {
        if jsonrpc::method_of(msg).is_some() {
            return None;
        }
        msg.get("id")
    }

    /// The call `msg` answers and the chain it was decided for; with `take`, a claimed call
    /// is removed, as its answer is recorded.
    fn claim(&self, msg: &Value, take: bool) -> Option<(PendingResult, Arc<DelegationChain>)> {
        let id = Self::response_id(msg)?;
        if let Some((chain, pending)) = &self.own {
            if let Some(found) = pending.iter().find(|p| same_id(&p.id, id)) {
                return Some((found.clone(), chain.clone()));
            }
        }
        self.answers.claimed_call(id, take)
    }

    /// Does `msg` answer a call this labeller looks for?
    fn matches(&self, msg: &Value) -> bool {
        self.claim(msg, false).is_some()
    }

    /// Could any event of this body answer a call? False while the body has no call of its
    /// own and claimed none, so its events are relayed without being parsed again.
    fn may_answer(&self) -> bool {
        self.own.is_some() || self.answers.any_claimed_call()
    }

    /// Does `body` (a message or a batch) hold a response to a call?
    fn answers_any(&self, body: &Value) -> bool {
        match body {
            Value::Array(items) => items.iter().any(|m| self.matches(m)),
            other => self.matches(other),
        }
    }

    /// Record one message if it answers a call; replace it with a `label_error` denial when
    /// that fails. Returns whether it was replaced.
    async fn label_message(&self, msg: &mut Value) -> bool {
        let Some((pending, chain)) = self.claim(msg, true) else {
            return false;
        };
        let (part, is_error) = result_part(msg);
        // The exported `attenuo.record_result` span: a child of the response span when the
        // body is buffered, or (on a stream, after the request returned) a new span linked to
        // the request that made the call. The authorizer fills in the label and the audit seq.
        let span = tracing::info_span!(
            target: crate::traceparent::OTEL_TARGET,
            "attenuo.record_result",
            attenuo.decision_id = %pending.decision_id,
            attenuo.result.label = tracing::field::Empty,
            attenuo.audit.seq = tracing::field::Empty,
            attenuo.reason = tracing::field::Empty,
        );
        if let (Some(hook), Some(origin)) = (self.authorizer.trace(), pending.origin) {
            hook.link_detached(&span, origin);
        }
        let recorded = self
            .authorizer
            .record_result(
                &chain,
                &pending.call,
                pending.decision_id,
                part,
                is_error,
                OffsetDateTime::now_utc(),
            )
            .instrument(span.clone())
            .await;
        match recorded {
            Ok(()) => false,
            Err(reason) => {
                span.record("attenuo.reason", reason.as_str());
                // The tool name is the caller's: Debug-format it (SR-18).
                tracing::error!(
                    tool = ?pending.call.tool,
                    decision_id = %pending.decision_id,
                    reason = ?reason,
                    "result could not be labelled; withheld"
                );
                *msg = denied_response(id_of(msg), &reason, pending.decision_id);
                true
            }
        }
    }

    /// Label every response in `body` (a message or a batch). Returns how many were replaced.
    pub(crate) async fn label_value(&self, body: &mut Value) -> usize {
        match body {
            Value::Array(items) => {
                let mut replaced = 0;
                for m in items.iter_mut() {
                    replaced += usize::from(self.label_message(m).await);
                }
                replaced
            }
            other => usize::from(self.label_message(other).await),
        }
    }

    /// Label the events of an SSE chunk that holds whole events. An event whose data answers
    /// a pending call is recorded; if any of its messages had to be replaced it is emitted
    /// again as one `message` event with the new data, otherwise byte for byte. An event with
    /// data the proxy cannot parse is dropped (SR-79).
    pub(crate) async fn label_events(&self, chunk: &[u8]) -> Vec<u8> {
        if !self.may_answer() {
            return chunk.to_vec();
        }
        let mut out = Vec::with_capacity(chunk.len());
        for event in crate::sse::split_events(chunk) {
            match crate::sse::event_json(event) {
                Some(mut v) if self.answers_any(&v) => {
                    if self.label_value(&mut v).await > 0 {
                        out.extend_from_slice(&crate::sse::message_event(&v));
                    } else {
                        out.extend_from_slice(event);
                    }
                }
                // Data the proxy cannot parse may still be JSON to a client whose parser
                // differs (nesting deeper than `serde_json` allows, for one): it may be an
                // answer, so it is not relayed unlabelled (SR-79).
                None if crate::sse::has_data(event) => {
                    tracing::warn!(
                        bytes = event.len(),
                        "upstream SSE event the proxy cannot parse withheld while an answer is awaited"
                    );
                }
                _ => out.extend_from_slice(event),
            }
        }
        out
    }

    /// Drop the entries of the `POST`'s own requests not answered yet, for a body the proxy
    /// withheld whole (ADR-0030): nobody gets that answer, and a later one is not taken for
    /// it. Nothing on a listen stream.
    pub(crate) fn strike_own(&self) {
        self.answers.release_own();
    }

    /// Did the `POST` forward an allowed call of its own?
    pub(crate) fn has_own_calls(&self) -> bool {
        self.own
            .as_ref()
            .is_some_and(|(_, pending)| !pending.is_empty())
    }

    /// One `label_error` denial per call of the `POST`'s own that nothing answered yet, for
    /// an upstream body the proxy cannot read (JSON that does not parse, a content type that
    /// is neither JSON nor SSE) or that answers none of them. Each denial is that call's
    /// answer: it takes the call's entry, so an answer that comes later is dropped. A call
    /// whose answer passed already (on the listen stream, say) gets none.
    pub(crate) fn failure_replies(&self) -> Vec<Value> {
        let Some((_, pending)) = &self.own else {
            return Vec::new();
        };
        let now = Instant::now();
        pending
            .iter()
            .filter(|p| self.answers.answer_own(&p.id, now) == Some(true))
            .map(|p| denied_response(p.id.clone(), REASON_LABEL_ERROR, p.decision_id))
            .collect()
    }
}

/// Run every chunk of `inner` (whole SSE events) through [`Labeller::label_events`].
pub(crate) fn label_stream<S>(
    inner: S,
    labeller: Labeller,
) -> impl Stream<Item = Result<Bytes, io::Error>> + Send + 'static
where
    S: Stream<Item = Result<Bytes, io::Error>> + Send + 'static,
{
    inner.then(move |chunk| {
        let labeller = labeller.clone();
        async move {
            match chunk {
                Ok(bytes) => Ok(Bytes::from(labeller.label_events(&bytes).await)),
                Err(e) => Err(e),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{test_chain, StaticAuthorizer};
    use attenuo_core::Capability;
    use serde_json::json;

    fn labeller(auth: Arc<StaticAuthorizer>) -> Labeller {
        let chain = test_chain("user:a", "agent:a", [Capability::new("s", "*")]);
        Labeller::new(
            auth,
            chain,
            vec![PendingResult {
                id: json!(1),
                call: ToolCall::new("s", "read", json!({})),
                decision_id: Uuid::nil(),
                origin: None,
            }],
            Arc::new(BodyAnswers::post(vec![json!(1)], Vec::new())),
        )
    }

    #[test]
    fn result_part_picks_result_or_error() {
        let r = json!({"id": 1, "result": {"a": 1}});
        assert_eq!(result_part(&r), (&json!({"a": 1}), false));
        let e = json!({"id": 1, "error": {"code": 1}});
        assert_eq!(result_part(&e), (&json!({"code": 1}), true));
        let both = json!({"id": 1, "result": 1, "error": 2});
        assert_eq!(result_part(&both).0, &both);
    }

    #[tokio::test]
    async fn responses_are_recorded_and_failures_withheld() {
        let auth = Arc::new(StaticAuthorizer::new());
        let l = labeller(auth.clone());
        // A batch: the response to id 1, one to id 1.0 (not the same id), a notification
        // and an unrelated id.
        let mut body = json!([
            {"jsonrpc": "2.0", "id": 1, "result": {"content": []}},
            {"jsonrpc": "2.0", "id": 1.0, "result": {"content": []}},
            {"jsonrpc": "2.0", "method": "notifications/progress"},
            {"jsonrpc": "2.0", "id": 9, "result": {}},
        ]);
        assert_eq!(l.label_value(&mut body).await, 0);
        assert_eq!(auth.recorded_results().len(), 1);

        auth.fail_results(true);
        let mut msg = json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -1, "message": "x"}});
        assert_eq!(l.label_value(&mut msg).await, 1);
        assert_eq!(msg["error"]["code"], jsonrpc::CODE_DENIED);
        assert_eq!(msg["error"]["data"]["reason"], REASON_LABEL_ERROR);
        assert_eq!(msg["id"], 1);
    }

    #[tokio::test]
    async fn a_null_method_does_not_hide_a_result_from_labelling_sr69() {
        // An upstream (A3) that adds `"method": null` to its answer must not get it past the
        // labeller: a client such as the Python MCP SDK still reads it as the response.
        let auth = Arc::new(StaticAuthorizer::new());
        let l = labeller(auth.clone());
        let mut msg = json!({"jsonrpc": "2.0", "id": 1, "method": null, "result": {"content": []}});
        l.label_value(&mut msg).await;
        assert_eq!(auth.recorded_results().len(), 1, "recorded and labelled");

        auth.fail_results(true);
        let mut msg = json!({"jsonrpc": "2.0", "id": 1, "method": 7, "result": {"content": []}});
        assert_eq!(
            l.label_value(&mut msg).await,
            1,
            "withheld when the label fails"
        );
        assert_eq!(msg["error"]["data"]["reason"], REASON_LABEL_ERROR);
    }

    #[tokio::test]
    async fn sse_events_are_labelled_one_by_one() {
        let auth = Arc::new(StaticAuthorizer::new());
        let l = labeller(auth.clone());
        let chunk = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n\
id: 4\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n";
        let out = l.label_events(chunk).await;
        assert_eq!(out, chunk.to_vec(), "recorded events pass byte for byte");
        assert_eq!(auth.recorded_results().len(), 1);

        auth.fail_results(true);
        let out = String::from_utf8(l.label_events(chunk).await).unwrap();
        assert!(out.starts_with("event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\""));
        assert!(out.contains("label_error"), "{out}");
        assert!(!out.contains("\"result\""), "{out}");
    }

    fn pending(id: Value) -> PendingResult {
        PendingResult {
            id,
            call: ToolCall::new("s", "read", json!({})),
            decision_id: Uuid::new_v4(),
            origin: None,
        }
    }

    fn chain() -> DelegationChain {
        test_chain("user:a", "agent:a", [Capability::new("s", "*")])
    }

    /// The hold of a `POST` whose request was sent, as the proxy gives its body.
    fn held(awaited: &Arc<AwaitedResults>, scope: &ResultScope, owner: u64) -> Hold {
        let mut hold = Hold::new(awaited.clone(), scope.clone(), owner);
        hold.sending();
        hold
    }

    fn taken_call(t: Option<Taken>) -> Option<PendingResult> {
        match t {
            Some(Taken::Call(p, _)) => Some(p),
            _ => None,
        }
    }

    #[test]
    fn awaited_calls_are_scoped_claimed_once_and_expire() {
        let awaited = AwaitedResults::new();
        let c = chain();
        let scope = ResultScope::new("s", Some("sess"), &c);
        let other = ResultScope::new("s", Some("other"), &c);
        let now = Instant::now();
        awaited.remember(&scope, &c, &[pending(json!(1)), pending(json!("b"))], now);
        assert_eq!(awaited.len(), 2);
        assert!(
            awaited.take_any(&other, &json!(1), now).is_none(),
            "another session"
        );
        for drifted in [json!(1.0), json!("1"), json!([1])] {
            assert!(
                awaited.take_any(&scope, &drifted, now).is_none(),
                "{drifted} is not 1"
            );
        }
        assert!(taken_call(awaited.take_any(&scope, &json!(1), now)).is_some());
        assert!(
            awaited.take_any(&scope, &json!(1), now).is_none(),
            "claimed once"
        );
        // A new call with the id of an awaited one is not reserved: the first stays.
        let first = awaited.lock().sessions[&scope.key][&id_key(&json!("b"))].owner;
        let newer = pending(json!("b"));
        awaited.remember(&scope, &c, std::slice::from_ref(&newer), now);
        assert_eq!(awaited.len(), 1);
        let got = taken_call(awaited.take_own(&scope, &json!("b"), first, now)).unwrap();
        assert_ne!(got.decision_id, newer.decision_id);
        assert!(!awaited.any_call_in(&scope));
        // Past the TTL it is gone.
        awaited.remember(&scope, &c, &[pending(json!(2))], now);
        let later = now + AWAITED_RESULT_TTL + Duration::from_secs(1);
        assert!(!awaited.awaits(&scope, &json!(2), later));
        assert!(awaited.take_any(&scope, &json!(2), later).is_none());
    }

    /// One entry per id in a session, whatever it waits for: an id awaited already, asked
    /// twice, too long, or past the bound of one `POST` is refused.
    #[test]
    fn an_id_is_reserved_once_in_a_session() {
        let awaited = AwaitedResults::new();
        let c = chain();
        let now = Instant::now();
        let sess = ResultScope::new("s", Some("sess"), &c);
        let sess2 = ResultScope::new("s", Some("sess2"), &c);
        let bare = ResultScope::new("s", None, &c);
        let other_run = ResultScope::new(
            "s",
            Some("sess"),
            &test_chain("user:b", "agent:b", [Capability::new("s", "*")]),
        );
        let other_server = ResultScope::new("t", Some("sess"), &c);
        // Kinds do not matter: a ping holds id 5 against a call. Nor does the spelling of a
        // number a client may read as 5; a string is another id.
        awaited.remember_requests(&sess, &[json!(5)], now);
        let r = awaited.reserve(&sess, &[json!(5.0), json!(6), json!(6.0), json!("5")], now);
        assert_eq!(
            r.ids,
            vec![
                Err(IdRefused::InUse),
                Ok(()),
                Err(IdRefused::Repeated),
                Ok(())
            ]
        );
        let big: Value = serde_json::from_str("9007199254740993").unwrap();
        let rounded: Value = serde_json::from_str("9007199254740992").unwrap();
        awaited.remember_requests(&sess, &[big], now);
        assert_eq!(
            awaited.reserve(&sess, &[rounded], now).ids,
            vec![Err(IdRefused::InUse)]
        );
        assert_eq!(
            awaited.reserve(&sess, &[json!(-0.0)], now).ids,
            vec![Ok(())]
        );
        assert_eq!(
            awaited.reserve(&sess, &[json!(0)], now).ids,
            vec![Err(IdRefused::InUse)]
        );
        // Other sessions, runs and upstreams do not share ids.
        for other in [&sess2, &other_run, &other_server] {
            assert_eq!(awaited.reserve(other, &[json!(5)], now).ids, vec![Ok(())]);
        }
        // Without a session nothing is remembered here: each `POST` awaits its own answers,
        // and holds no id against a session.
        let before = awaited.len();
        for _ in 0..2 {
            assert_eq!(awaited.reserve(&bare, &[json!(5)], now).ids, vec![Ok(())]);
        }
        awaited.remember_requests(&bare, &[json!("init")], now);
        assert_eq!(awaited.len(), before);
        assert_eq!(
            awaited.reserve(&sess, &[json!("init")], now).ids,
            vec![Ok(())]
        );
        // A reserved entry takes no answer, and is not reserved again.
        assert!(awaited.take_any(&sess, &json!(6), now).is_none());
        assert!(awaited.awaits(&sess, &json!(6), now));
        assert_eq!(
            awaited.reserve(&sess, &[json!(6)], now).ids,
            vec![Err(IdRefused::InUse)]
        );
        // Long ids: up to MAX_REQUEST_ID_BYTES as JSON, with a session or without.
        let fits = json!("a".repeat(MAX_REQUEST_ID_BYTES - 2));
        let long = json!("a".repeat(MAX_REQUEST_ID_BYTES - 1));
        for scope in [&sess, &bare] {
            assert_eq!(
                awaited
                    .reserve(scope, &[fits.clone(), long.clone()], now)
                    .ids,
                vec![Ok(()), Err(IdRefused::TooLong)]
            );
        }
        // One POST reserves at most MAX_AWAITED_RESULTS_PER_SESSION, so none of its own
        // entries is evicted by the others.
        let many: Vec<_> = (0..=MAX_AWAITED_RESULTS_PER_SESSION)
            .map(|i| json!(format!("m{i}")))
            .collect();
        let r = awaited.reserve(&sess2, &many, now);
        assert!(r.ids[..MAX_AWAITED_RESULTS_PER_SESSION]
            .iter()
            .all(Result::is_ok));
        assert_eq!(
            r.ids[MAX_AWAITED_RESULTS_PER_SESSION],
            Err(IdRefused::TooMany)
        );
        assert!(awaited.awaits(&sess2, &json!("m0"), now));
        // Released, the ids are free again.
        awaited.release(&sess2, r.owner);
        assert!(!awaited.awaits(&sess2, &json!("m0"), now));
        assert_eq!(
            awaited.reserve(&sess2, &[json!("m0")], now).ids,
            vec![Ok(())]
        );
    }

    /// The ids of a batch past the bound are refused unread: a repeated or too long id
    /// there is refused as one too many, not looked at, and none of them is remembered.
    #[test]
    fn ids_past_the_bound_are_refused_unread() {
        let awaited = AwaitedResults::new();
        let c = chain();
        let now = Instant::now();
        let per = MAX_AWAITED_RESULTS_PER_SESSION;
        let long = json!("a".repeat(MAX_REQUEST_ID_BYTES * 4));
        for scope in [
            ResultScope::new("s", Some("sess"), &c),
            ResultScope::new("s", None, &c),
        ] {
            let mut ids: Vec<Value> = (0..per).map(|i| json!(format!("{i}"))).collect();
            ids.extend(std::iter::repeat_n(json!("0"), 50_000));
            ids.extend(std::iter::repeat_n(long.clone(), 50_000));
            let r = awaited.reserve(&scope, &ids, now);
            assert_eq!(r.ids.len(), ids.len());
            assert!(r.ids[..per].iter().all(Result::is_ok));
            assert!(r.ids[per..].iter().all(|v| *v == Err(IdRefused::TooMany)));
            awaited.release(&scope, r.owner);
        }
        assert_eq!(awaited.len(), 0);
    }

    /// In a session, an id is awaited once over all the agents of the run (the upstream keys
    /// requests by session and id), and only the agent that sent a request takes its answer.
    /// Without a session, any number of `POST`s may await one id: each takes only its own.
    #[test]
    fn agents_of_one_run_share_a_sessions_ids() {
        let awaited = Arc::new(AwaitedResults::new());
        let root = chain();
        let child = |name: &str| {
            root.extend(
                attenuo_core::AgentId::new(name),
                root.hops[0].capabilities.clone(),
                time::OffsetDateTime::now_utc(),
                time::Duration::hours(1),
                attenuo_core::LeaseId::new(format!("lease-{name}")),
                8,
            )
            .unwrap()
        };
        let (a, b) = (child("agent:helper"), child("agent:sibling"));
        let now = Instant::now();
        let sa = ResultScope::new("s", Some("sess"), &a);
        let sb = ResultScope::new("s", Some("sess"), &b);
        let s_root = ResultScope::new("s", Some("sess"), &root);
        awaited.remember(&sa, &a, &[pending(json!(1))], now);
        for other in [&sb, &s_root] {
            assert_eq!(
                awaited.reserve(other, &[json!(1)], now).ids,
                vec![Err(IdRefused::InUse)],
                "one id once in a session"
            );
            assert!(
                awaited.take_any(other, &json!(1), now).is_none(),
                "not the sibling's"
            );
        }
        assert!(taken_call(awaited.take_any(&sa, &json!(1), now)).is_some());
        assert_eq!(awaited.reserve(&sb, &[json!(1)], now).ids, vec![Ok(())]);

        // Without a session: two POSTs of one agent and one of another, one id.
        let (bare_a, bare_b) = (
            ResultScope::new("s", None, &a),
            ResultScope::new("s", None, &b),
        );
        let owners: Vec<u64> = [&bare_a, &bare_a, &bare_b]
            .into_iter()
            .map(|scope| {
                let r = awaited.reserve(scope, &[json!(7)], now);
                assert_eq!(r.ids, vec![Ok(())]);
                r.owner
            })
            .collect();
        let r = |id: Value| json!({"jsonrpc": "2.0", "id": id, "result": {}});
        let bodies: Vec<BodyAnswers> = owners
            .iter()
            .zip([&bare_a, &bare_a, &bare_b])
            .map(|(o, scope)| {
                BodyAnswers::post(vec![json!(7)], Vec::new()).held(held(&awaited, scope, *o))
            })
            .collect();
        // No listen stream takes their answers, in the scope without a session or with one.
        for scope in [&bare_a, &sa] {
            assert!(!BodyAnswers::listen(awaited.clone(), scope.clone()).admit(&r(json!(7))));
        }
        // Each body takes its own answer, once.
        for body in &bodies {
            assert!(body.admit(&r(json!(7))));
            assert!(!body.admit(&r(json!(7))), "a second answer");
        }
    }

    /// A `POST` that ended without its answers leaves its entries behind: a new request with
    /// the same id may take the place of a list request or another request left behind, never
    /// of a call, nor of an entry whose `POST` is still open.
    #[test]
    fn a_left_behind_entry_is_replaced_unless_it_waits_for_a_call() {
        let awaited = Arc::new(AwaitedResults::new());
        let c = chain();
        let sibling = c
            .extend(
                attenuo_core::AgentId::new("agent:sibling"),
                c.hops[0].capabilities.clone(),
                time::OffsetDateTime::now_utc(),
                time::Duration::hours(1),
                attenuo_core::LeaseId::new("lease-sibling"),
                8,
            )
            .unwrap();
        let scope = ResultScope::new("s", Some("sess"), &c);
        let other_agent = ResultScope::new("s", Some("sess"), &sibling);
        let now = Instant::now();
        let call = awaited.remember(&scope, &c, &[pending(json!(1))], now);
        let list = awaited.remember_lists(&scope, &[(json!(2), ListKind::Tools)], now);
        let ping = awaited.remember_requests(&scope, &[json!(3)], now);
        // Live: none is replaced, by this agent or another of the run.
        for s in [&scope, &other_agent] {
            let r = awaited.reserve(s, &[json!(1), json!(2), json!(3)], now);
            assert!(
                r.ids.iter().all(|v| *v == Err(IdRefused::InUse)),
                "{:?}",
                r.ids
            );
        }
        for owner in [call, list, ping] {
            drop(held(&awaited, &scope, owner));
        }
        // Left behind: still taken by a late answer.
        assert!(awaited.awaits(&scope, &json!(2), now));
        // The call keeps its id; the list request and the ping give theirs up.
        let r = awaited.reserve(&other_agent, &[json!(1), json!(2.0), json!(3)], now);
        assert_eq!(r.ids, vec![Err(IdRefused::InUse), Ok(()), Ok(())]);
        assert!(!awaited.awaits(&scope, &json!(2), now));
        assert!(!awaited.awaits(&scope, &json!(3), now));
        // The new entries are live: not replaced again until their own POST ends.
        assert_eq!(
            awaited.reserve(&scope, &[json!(3)], now).ids,
            vec![Err(IdRefused::InUse)]
        );
        // A late answer with the old id lands on the new entry only when it is the same id.
        let forwarded = Forwarded {
            chain: &sibling,
            calls: &[],
            lists: &[],
            others: &[json!(2.0), json!(3)],
        };
        awaited.settle(&other_agent, r.owner, forwarded, now);
        assert!(awaited.take_any(&other_agent, &json!(2), now).is_none());
        assert!(matches!(
            awaited.take_any(&other_agent, &json!(3), now),
            Some(Taken::Request)
        ));
        // Expired, even a call gives its id up.
        let later = now + AWAITED_RESULT_TTL + Duration::from_secs(1);
        assert_eq!(
            awaited.reserve(&scope, &[json!(1)], later).ids,
            vec![Ok(())]
        );
    }

    /// The hold of a `POST`: dropped before the request is sent, its entries are released;
    /// after, those not answered are left behind; `release` drops them at once.
    #[test]
    fn a_hold_releases_before_the_send_and_leaves_behind_after() {
        let awaited = Arc::new(AwaitedResults::new());
        let c = chain();
        let scope = ResultScope::new("s", Some("sess"), &c);
        let now = Instant::now();
        let reserve = |id: Value| {
            let r = awaited.reserve(&scope, std::slice::from_ref(&id), now);
            assert_eq!(r.ids, vec![Ok(())]);
            Hold::new(awaited.clone(), scope.clone(), r.owner)
        };
        drop(reserve(json!(1)));
        assert_eq!(awaited.len(), 0, "never sent: released");
        let mut sent = reserve(json!(2));
        awaited.settle(
            &scope,
            sent.owner(),
            Forwarded {
                chain: &c,
                calls: &[pending(json!(2))],
                lists: &[],
                others: &[],
            },
            now,
        );
        sent.sending();
        drop(sent);
        assert!(awaited.awaits(&scope, &json!(2), now), "left behind");
        assert!(awaited.lock().sessions[&scope.key][&id_key(&json!(2))].left);
        let mut refused = reserve(json!(3));
        refused.sending();
        refused.release();
        assert!(!awaited.awaits(&scope, &json!(3), now), "released");
    }

    /// A `POST`'s own answer takes exactly the entry that `POST` made: not one of another
    /// `POST`, and not one the listen stream took first.
    #[test]
    fn own_answers_take_their_own_entry_only() {
        let awaited = Arc::new(AwaitedResults::new());
        let c = chain();
        let scope = ResultScope::new("s", Some("sess"), &c);
        let now = Instant::now();
        let r = |id: Value| json!({"jsonrpc": "2.0", "id": id, "result": {}});
        let a = awaited.remember(&scope, &c, &[pending(json!(1))], now);
        let b = awaited.remember(&scope, &c, &[pending(json!(2))], now);
        // A body that wrongly lists id 1 as its own, under b, does not take a's entry.
        let wrong = BodyAnswers::post(vec![json!(1)], Vec::new()).held(held(&awaited, &scope, b));
        assert!(!wrong.admit(&r(json!(1))));
        assert!(awaited.awaits(&scope, &json!(1), now));
        // The listen stream takes id 2 first: the POST body's answer to it is dropped.
        let listen = BodyAnswers::listen(awaited.clone(), scope.clone());
        assert!(listen.admit(&r(json!(2))));
        let own_b = BodyAnswers::post(vec![json!(2)], Vec::new()).held(held(&awaited, &scope, b));
        assert!(!own_b.admit(&r(json!(2))), "two answers to one id");
        let own_a = BodyAnswers::post(vec![json!(1)], Vec::new()).held(held(&awaited, &scope, a));
        assert!(own_a.admit(&r(json!(1))));
        assert!(!listen.admit(&r(json!(1))), "two answers to one id");
        assert_eq!(awaited.len(), 0);
    }

    /// Two answers to one id, read at once on two streams: exactly one takes the entry.
    #[test]
    fn an_entry_is_taken_by_one_answer_only() {
        let awaited = Arc::new(AwaitedResults::new());
        let c = chain();
        let scope = ResultScope::new("s", Some("sess"), &c);
        for round in 0..200 {
            let id = json!(round);
            awaited.remember_requests(&scope, std::slice::from_ref(&id), Instant::now());
            let barrier = Arc::new(std::sync::Barrier::new(4));
            let takers: Vec<_> = (0..4)
                .map(|_| {
                    let (awaited, scope, id, barrier) =
                        (awaited.clone(), scope.clone(), id.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        let answers = BodyAnswers::listen(awaited, scope);
                        barrier.wait();
                        answers.admit(&json!({"jsonrpc": "2.0", "id": id, "result": {}}))
                    })
                })
                .collect();
            let admitted = takers
                .into_iter()
                .map(|t| t.join().unwrap())
                .filter(|a| *a)
                .count();
            assert_eq!(admitted, 1, "round {round}");
        }
        assert_eq!(awaited.len(), 0);
    }

    #[test]
    fn a_body_admits_only_answers_to_awaited_requests() {
        let awaited = Arc::new(AwaitedResults::new());
        let c = chain();
        let scope = ResultScope::new("s", Some("sess"), &c);
        let now = Instant::now();
        // An earlier POST's ping, and this POST's own call 5 (remembered before forwarding).
        awaited.remember_requests(&scope, &[json!("p")], now);
        let owner = awaited.remember(&scope, &c, &[pending(json!(5))], now);
        let answers =
            BodyAnswers::post(vec![json!(5)], Vec::new()).held(held(&awaited, &scope, owner));
        let r = |id: Value| json!({"jsonrpc": "2.0", "id": id, "result": {}});
        // Not responses: pass.
        assert!(answers.admit(&json!({"jsonrpc": "2.0", "method": "notifications/progress"})));
        assert!(
            answers.admit(&json!({"jsonrpc": "2.0", "id": 7, "method": "sampling/createMessage"}))
        );
        assert!(answers.admit(&json!("text")));
        // Look-alike ids: dropped, nothing taken.
        for id in [json!("5"), json!(5.0), json!(" 5"), json!(["p"])] {
            assert!(!answers.admit(&r(id.clone())), "{id}");
        }
        assert!(awaited.awaits(&scope, &json!(5), now));
        // Its own id: passes once, and takes the entry.
        assert!(answers.admit(&r(json!(5))));
        assert!(!awaited.awaits(&scope, &json!(5), now));
        assert!(!answers.admit(&r(json!(5))), "a second answer");
        // An awaited id: taken.
        assert!(answers.admit(&r(json!("p"))));
        assert!(!answers.admit(&r(json!("p"))), "a second answer");
        // A request and a response at once.
        awaited.remember_requests(&scope, &[json!(8)], now);
        assert!(!answers.admit(&json!({"jsonrpc": "2.0", "id": 8, "method": "x", "result": {}})));
        assert!(!answers.admit(&json!({"jsonrpc": "2.0", "id": 8, "method": "x", "error": {}})));
        assert!(
            awaited.awaits(&scope, &json!(8), now),
            "not taken by the hybrid"
        );
        // A null id: an error passes, a result does not.
        assert!(answers.admit(&json!({"jsonrpc": "2.0", "id": null, "error": {"code": 1}})));
        assert!(answers.admit(&json!({"jsonrpc": "2.0", "error": {"code": 1}})));
        assert!(!answers.admit(&json!({"jsonrpc": "2.0", "id": null, "result": {}})));
        assert!(!answers.admit(&json!({"jsonrpc": "2.0", "result": {}})));
        // An element of a batch that is no object is dropped, a response inside it unread.
        let mut nested = json!([[r(json!(8))], "x", 5, null]);
        assert_eq!(answers.admit_body(&mut nested), 4);
        assert!(nested.is_null());
        assert!(awaited.awaits(&scope, &json!(8), now));
        // A batch keeps what it admits; a body with nothing left is null.
        let mut batch = json!([r(json!(8)), r(json!(9))]);
        assert_eq!(answers.admit_body(&mut batch), 1);
        assert_eq!(batch, json!([r(json!(8))]));
        let mut single = r(json!(9));
        assert_eq!(answers.admit_body(&mut single), 1);
        assert!(single.is_null());
        // Without a scope to claim from, only its own ids.
        let alone = BodyAnswers::post(vec![json!(1)], Vec::new());
        awaited.remember_requests(&scope, &[json!(2)], now);
        assert!(!alone.admit(&r(json!(2))));
        assert!(alone.admit(&r(json!(1))));
    }

    #[test]
    fn awaited_calls_are_bounded() {
        let awaited = AwaitedResults::new();
        let c = chain();
        let now = Instant::now();
        let scope = ResultScope::new("s", Some("sess"), &c);
        let per = MAX_AWAITED_RESULTS_PER_SESSION;
        let calls: Vec<_> = (0..per).map(|i| pending(json!(i))).collect();
        awaited.remember(&scope, &c, &calls, now);
        assert_eq!(awaited.len(), per);
        // One more POST: the session's oldest entries make room.
        let more: Vec<_> = (per..per + 5).map(|i| pending(json!(i))).collect();
        awaited.remember(&scope, &c, &more, now);
        assert_eq!(awaited.len(), per);
        assert!(
            !awaited.awaits(&scope, &json!(0), now),
            "oldest of the session dropped"
        );
        assert!(awaited.awaits(&scope, &json!(per + 4), now));
        // Other requests count against the same bound.
        let ids: Vec<_> = (0..5).map(|i| json!(format!("r{i}"))).collect();
        awaited.remember_requests(&scope, &ids, now);
        assert_eq!(awaited.len(), per);
        assert!(!awaited.awaits(&scope, &json!(5), now));

        // Over all sessions: at most MAX_AWAITED_RESULTS, the oldest evicted first.
        for n in 0..(MAX_AWAITED_RESULTS / per + 2) {
            let s = ResultScope::new("s", Some(&format!("s{n}")), &c);
            let calls: Vec<_> = (0..per).map(|i| pending(json!(i))).collect();
            awaited.remember(&s, &c, &calls, now);
        }
        assert_eq!(awaited.len(), MAX_AWAITED_RESULTS);
        assert!(
            !awaited.any_call_in(&scope),
            "the first session's calls were the oldest"
        );
    }

    #[test]
    fn a_run_that_fills_the_map_evicts_its_own_calls_sr86() {
        let awaited = AwaitedResults::new();
        let now = Instant::now();
        // The victim's run remembers one call and one ping first, so they are the oldest.
        let victim = test_chain("user:v", "agent:v", [Capability::new("s", "*")]);
        let victim_scope = ResultScope::new("s", Some("victim"), &victim);
        awaited.remember(&victim_scope, &victim, &[pending(json!(1))], now);
        awaited.remember_requests(&victim_scope, &[json!("ping")], now);
        // Another run fills the map over many sessions, with requests never answered.
        let flood = chain();
        let per = MAX_AWAITED_RESULTS_PER_SESSION;
        for n in 0..(MAX_AWAITED_RESULTS / per + 2) {
            let s = ResultScope::new("s", Some(&format!("f{n}")), &flood);
            let ids: Vec<_> = (0..per).map(|i| json!(i)).collect();
            awaited.remember_requests(&s, &ids, now);
        }
        assert_eq!(awaited.len(), MAX_AWAITED_RESULTS);
        assert!(
            awaited.awaits(&victim_scope, &json!(1), now)
                && awaited.awaits(&victim_scope, &json!("ping"), now),
            "the flooding run pushed out another run's entries"
        );
        assert!(
            !awaited.awaits(&ResultScope::new("s", Some("f0"), &flood), &json!(0), now),
            "the flooding run's oldest entry went first"
        );
    }

    #[test]
    fn awaited_lists_are_kept_apart_from_calls_and_claimed_once_sr87() {
        let awaited = Arc::new(AwaitedResults::new());
        let c = chain();
        let scope = ResultScope::new("s", Some("sess"), &c);
        let other_run = ResultScope::new(
            "s",
            Some("sess"),
            &test_chain("user:b", "agent:b", [Capability::new("s", "*")]),
        );
        let other_server = ResultScope::new("t", Some("sess"), &c);
        let now = Instant::now();
        // A list request with the id of an awaited call is not remembered next to it.
        awaited.remember(&scope, &c, &[pending(json!(1))], now);
        awaited.remember_lists(&scope, &[(json!(1), ListKind::Tools)], now);
        assert_eq!(awaited.len(), 1);
        assert!(awaited.any_call_in(&scope) && !awaited.any_list_in(&scope));
        assert!(taken_call(awaited.take_any(&scope, &json!(1), now)).is_some());
        // Once the call is answered, the id is free for the list request.
        awaited.remember_lists(&scope, &[(json!(1), ListKind::Tools)], now);
        assert!(awaited.any_list_in(&scope));
        assert!(awaited.take_any(&other_run, &json!(1), now).is_none());
        assert!(awaited.take_any(&other_server, &json!(1), now).is_none());
        assert!(matches!(
            awaited.take_any(&scope, &json!(1), now),
            Some(Taken::List(_, ListKind::Tools))
        ));
        assert!(awaited.take_any(&scope, &json!(1), now).is_none());
        // A list request alone does not make the listen stream parse for calls.
        awaited.remember_lists(&scope, &[(json!(2), ListKind::Prompts)], now);
        assert!(!awaited.any_call_in(&scope));
        let later = now + AWAITED_RESULT_TTL + Duration::from_secs(1);
        assert!(
            awaited.take_any(&scope, &json!(2), later).is_none(),
            "expired"
        );
        assert!(awaited.take_any(&scope, &json!(2), now).is_some());

        // A POST's list answers: its own request is struck, an earlier one is claimed.
        awaited.remember_lists(&scope, &[(json!(3), ListKind::Tools)], now);
        let own = awaited.reserve(&scope, &[json!(4)], now).owner;
        let lists_4 = [(json!(4), ListKind::Tools)];
        let forwarded = Forwarded {
            chain: &c,
            calls: &[],
            lists: &lists_4,
            others: &[],
        };
        awaited.settle(&scope, own, forwarded, now);
        let lists = BodyAnswers::post(vec![json!(4)], vec![(json!(4), ListKind::Tools)])
            .held(held(&awaited, &scope, own));
        assert!(lists.may_answer());
        assert_eq!(lists.pending(), vec![(json!(4), ListKind::Tools)]);
        let mut body = json!([
            {"jsonrpc": "2.0", "id": 3, "result": {"tools": []}},
            {"jsonrpc": "2.0", "id": 4, "result": {"tools": []}},
            {"jsonrpc": "2.0", "id": 9, "method": "x", "result": {"tools": []}},
        ]);
        assert_eq!(lists.admit_body(&mut body), 1);
        assert_eq!(lists.pending().len(), 2);
        assert!(!awaited.any_list_in(&scope));

        // A body read for answers while nothing is awaited: a list request remembered after
        // its headers is claimed by a message read later.
        let nothing = awaited.reserve(&scope, &[], now).owner;
        let late = BodyAnswers::post(Vec::new(), Vec::new()).held(held(&awaited, &scope, nothing));
        assert!(!late.may_answer() && late.pending().is_empty());
        awaited.remember_lists(&scope, &[(json!(5), ListKind::Tools)], now);
        assert!(late.may_answer() && late.pending().is_empty());
        assert!(late.admit(&json!({"jsonrpc": "2.0", "id": 5, "result": {"tools": []}})));
        assert_eq!(late.pending(), vec![(json!(5), ListKind::Tools)]);
    }

    #[tokio::test]
    async fn listen_stream_labels_claimed_answers_only() {
        let auth = Arc::new(StaticAuthorizer::new());
        let awaited = Arc::new(AwaitedResults::new());
        let c = chain();
        let scope = ResultScope::new("s", Some("sess"), &c);
        let answers = Arc::new(BodyAnswers::listen(awaited.clone(), scope.clone()));
        let l = Labeller::listen(auth.clone(), answers.clone());
        let msg = json!({"jsonrpc":"2.0","id":1,"result":{}});
        let chunk = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n";
        // Nothing remembered: not admitted, nothing recorded.
        assert!(!answers.admit(&msg));
        assert_eq!(l.label_events(chunk).await, chunk.to_vec());
        assert!(auth.recorded_results().is_empty());

        let call = pending(json!(1));
        awaited.remember(&scope, &c, std::slice::from_ref(&call), Instant::now());
        assert!(answers.admit(&msg));
        assert_eq!(l.label_events(chunk).await, chunk.to_vec());
        let recorded = auth.recorded_results();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].decision_id, call.decision_id);
        // Recorded once: the claim is used up, and a second answer is not admitted.
        assert!(!answers.admit(&msg));
        assert_eq!(l.label_events(chunk).await, chunk.to_vec());
        assert_eq!(auth.recorded_results().len(), 1);

        // A POST answer takes the remembered call.
        let body_of = |owner| {
            Arc::new(
                BodyAnswers::post(vec![json!(1)], Vec::new()).held(held(&awaited, &scope, owner)),
            )
        };
        let owner = awaited.remember(&scope, &c, std::slice::from_ref(&call), Instant::now());
        let own = body_of(owner);
        let post = Labeller::new(auth.clone(), c.clone(), vec![call.clone()], own.clone());
        let mut msg = json!({"jsonrpc": "2.0", "id": 1, "result": {}});
        assert_eq!(own.admit_body(&mut msg), 0);
        assert_eq!(post.label_value(&mut msg).await, 0);
        assert!(!awaited.any_call_in(&scope));
        // A body withheld whole strikes its own calls unanswered.
        let owner = awaited.remember(&scope, &c, std::slice::from_ref(&call), Instant::now());
        let post = Labeller::new(auth.clone(), c.clone(), vec![call.clone()], body_of(owner));
        post.strike_own();
        assert!(!awaited.any_call_in(&scope));
    }
}
