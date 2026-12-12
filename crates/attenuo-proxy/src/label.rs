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
//! The proxy remembers every request before it screens it, keyed by upstream,
//! `Mcp-Session-Id`, run (`chain_id`), agent (the lease of the chain's last hop) and request
//! id, and says what it waits for before it forwards it: an allowed call with its chain and decision, a list request (SR-87) with its
//! [`ListKind`], any other request by its id. One id is awaited once where one stream could
//! take its answer: in its scope, and in the scope without a session id of the same upstream,
//! run and agent, which the listen stream also searches (the request that opened the session,
//! `initialize`, was remembered there). A request whose id, or a number a client may read as
//! it (`1.0` for `1`), is awaited there already, or that its batch holds twice, is refused
//! before it is screened or sent, with a null id: whatever answer comes for that id is the
//! awaited request's, recorded and filtered as that request's. So is an id longer than
//! [`MAX_REQUEST_ID_BYTES`] as JSON, and a batch's requests past
//! [`MAX_AWAITED_RESULTS_PER_SESSION`].
//!
//! An answer in the `POST`'s own body takes its entry. An upstream may answer on the `GET`
//! listen stream instead (after answering the `POST` with `202`, or when the client resumes a
//! `POST` stream that broke off with `Last-Event-ID`), or in the body of a later `POST` of the
//! same scope, or of an earlier one whose body is still open (SR-85): there the answer takes
//! the entry. The entries of a `POST` that could not connect to the upstream, or whose answer
//! was withheld whole, are dropped; after any other failure (a timeout, `401`/`407`) they stay,
//! as the upstream may still answer, so the id is refused until the answer comes or the entry
//! expires. The map is bounded ([`MAX_AWAITED_RESULTS`], [`MAX_AWAITED_RESULTS_PER_SESSION`])
//! and entries expire after [`AWAITED_RESULT_TTL`]; when the map is full, the run holding the
//! most entries gives up its oldest (SR-86), so one run cannot push out the entries of the
//! others. An answer that arrives after its entry expired or was evicted, or after a restart,
//! is dropped, in the `POST`'s own body too.
//!
//! An entry is reserved before the request is screened and takes no answer until the request
//! is about to be forwarded. An answer that the upstream writes after that and before it got
//! the request is taken as the answer: the upstream guessed the id, and the answer is recorded
//! and filtered as that request's.

use std::collections::HashMap;
use std::io;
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

/// Most requests remembered for one upstream session of one agent. One more drops that
/// session's oldest entry, so one session cannot push out the entries of the others.
pub const MAX_AWAITED_RESULTS_PER_SESSION: usize = 256;

/// Where an answer on the listen stream may come from: the upstream, the `Mcp-Session-Id`
/// (none for a sessionless upstream), the run (`chain_id`, the root lease) and the agent (the
/// lease of the chain's last hop). The proxy binds a session id to the run's root lease
/// (SR-11), so a `GET` that passed the session gate with the token of its `POST`s has their
/// scope. The agent keeps the sub-agents of one run apart: each numbers its own requests, so
/// two of them may send one id at once, and the answer to one's request is never taken on
/// another's stream.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ResultScope {
    server: String,
    session: Option<String>,
    run: Option<String>,
    agent: Option<String>,
}

impl ResultScope {
    pub(crate) fn new(server: &str, session: Option<&str>, chain: &DelegationChain) -> Self {
        Self {
            server: server.to_owned(),
            session: session.map(str::to_owned),
            run: attenuo_core::chain_id_of(chain),
            agent: chain.hops.last().map(|h| h.lease.0.clone()),
        }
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
}

#[derive(Default)]
struct AwaitedInner {
    scopes: HashMap<ResultScope, Vec<Awaited>>,
    len: usize,
    next_seq: u64,
    next_owner: u64,
}

impl AwaitedInner {
    fn drop_expired(&mut self, now: Instant) {
        let mut len = 0;
        self.scopes.retain(|_, v| {
            v.retain(|a| a.expires > now);
            len += v.len();
            !v.is_empty()
        });
        self.len = len;
    }

    /// Drop the oldest entry of the run that holds the most (SR-86). Evicting the oldest
    /// entry overall let one run, with many sessions and requests whose answers never come,
    /// push out every other run's entries. A run that fills the map now evicts its own first.
    fn evict_oldest(&mut self) {
        // Per run: how many entries it holds, and its oldest entry's (seq, scope).
        let mut runs: HashMap<&Option<String>, (usize, u64, &ResultScope)> = HashMap::new();
        for (k, v) in &self.scopes {
            let Some(first) = v.first() else { continue };
            let e = runs.entry(&k.run).or_insert((0, first.seq, k));
            e.0 += v.len();
            if first.seq < e.1 {
                (e.1, e.2) = (first.seq, k);
            }
        }
        let victim = runs
            .into_values()
            .max_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)))
            .map(|(_, _, k)| k.clone());
        if let Some(key) = victim {
            self.remove_at(&key, 0);
        }
    }

    fn remove_at(&mut self, scope: &ResultScope, index: usize) -> Option<Awaited> {
        let entries = self.scopes.get_mut(scope)?;
        let removed = entries.remove(index);
        if entries.is_empty() {
            self.scopes.remove(scope);
        }
        self.len -= 1;
        Some(removed)
    }

    /// The unexpired entry in `scope` that `id` answers. Ids match exactly ([`same_id`]).
    fn position(&self, scope: &ResultScope, id: &Value, now: Instant) -> Option<usize> {
        self.scopes
            .get(scope)?
            .iter()
            .position(|a| a.expires > now && same_id(a.what.id(), id))
    }

    /// Is an id a client may read as `id` ([`may_read_as_same`]) awaited where a stream of
    /// `scope` could take its answer: in `scope` itself, and, as the listen stream also
    /// searches the scope without a session, in that one for a scope with a session, or in
    /// every scope of the same upstream, run and agent for one without?
    fn in_use(&self, scope: &ResultScope, id: &Value, now: Instant) -> bool {
        let holds = |v: &Vec<Awaited>| {
            v.iter()
                .any(|a| a.expires > now && may_read_as_same(a.what.id(), id))
        };
        if self.scopes.get(scope).is_some_and(holds) {
            return true;
        }
        match scope.session {
            Some(_) => {
                let sessionless = ResultScope {
                    session: None,
                    ..scope.clone()
                };
                self.scopes.get(&sessionless).is_some_and(holds)
            }
            None => self.scopes.iter().any(|(k, v)| {
                k.session.is_some()
                    && k.server == scope.server
                    && k.run == scope.run
                    && k.agent == scope.agent
                    && holds(v)
            }),
        }
    }

    /// Remember `what` in `scope` for `owner`, within the bounds of the module docs. The
    /// caller has made sure `scope` holds no entry with its id.
    fn insert(&mut self, scope: &ResultScope, what: Waiting, owner: u64, now: Instant) {
        if let Some(v) = self.scopes.get_mut(scope) {
            let before = v.len();
            v.retain(|a| a.expires > now);
            let dropped = before - v.len();
            let emptied = v.is_empty();
            self.len -= dropped;
            if emptied {
                self.scopes.remove(scope);
            }
        }
        if self
            .scopes
            .get(scope)
            .is_some_and(|v| v.len() >= MAX_AWAITED_RESULTS_PER_SESSION)
        {
            self.remove_at(scope, 0);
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
        self.scopes.entry(scope.clone()).or_default().push(Awaited {
            what,
            expires: now + AWAITED_RESULT_TTL,
            seq,
            owner,
        });
        self.len += 1;
    }

    /// Is an unexpired entry of this kind remembered in `scope`?
    fn any(&self, scope: &ResultScope, kind: Kind, now: Instant) -> bool {
        self.scopes
            .get(scope)
            .is_some_and(|v| v.iter().any(|a| a.expires > now && a.what.kind() == kind))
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
/// `POST` body: allowed calls, list requests, and every other request forwarded. At most one
/// entry per id where one stream could take it, so an answer is taken for the request it
/// answers and no other. Bounded and expiring; see the module docs.
#[derive(Default)]
pub(crate) struct AwaitedResults {
    inner: Mutex<AwaitedInner>,
}

/// Longest request id the proxy forwards, in bytes as JSON. A longer one is refused before it
/// is sent, so each entry the proxy keeps for an awaited request stays small.
pub const MAX_REQUEST_ID_BYTES: usize = 256;

/// Why [`AwaitedResults::reserve`] did not reserve an id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdRefused {
    /// The id is awaited already, where a stream of the scope could take its answer.
    InUse,
    /// The same `POST` asked for it before.
    Repeated,
    /// Longer than [`MAX_REQUEST_ID_BYTES`] as JSON.
    TooLong,
    /// The `POST` asked for more than [`MAX_AWAITED_RESULTS_PER_SESSION`] answers.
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

/// May a client read the ids `a` and `b` as one: the same JSON value, or two numbers with
/// the same value as a double (`1` and `1.0`, `0` and `-0.0`, two integers past 2^53 that
/// round to one double), as a JavaScript or Python client does. Two such ids are never
/// awaited at once, so an answer a client routes by a loose match still reaches the request
/// the proxy took it for.
fn may_read_as_same(a: &Value, b: &Value) -> bool {
    same_id(a, b)
        || matches!((a.as_f64(), b.as_f64()), (Some(x), Some(y)) if a.is_number() && b.is_number() && x == y)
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

    /// Reserve the ids of the requests of one `POST` in `scope`, in one step. An id is not
    /// reserved when it is awaited already where a stream of `scope` could take its answer,
    /// when the `POST` asked for it before, when it is longer than [`MAX_REQUEST_ID_BYTES`],
    /// or past the first [`MAX_AWAITED_RESULTS_PER_SESSION`] of the `POST`. A reserved entry
    /// takes no answer until [`settle`](Self::settle) says what it waits for.
    pub(crate) fn reserve(&self, scope: &ResultScope, ids: &[Value], now: Instant) -> Reservation {
        let mut inner = self.lock();
        let owner = inner.next_owner;
        inner.next_owner += 1;
        let mut out = Vec::with_capacity(ids.len());
        let mut taken = 0;
        for (i, id) in ids.iter().enumerate() {
            let verdict = if id_too_long(id) {
                Err(IdRefused::TooLong)
            } else if ids[..i].iter().any(|e| may_read_as_same(e, id)) {
                Err(IdRefused::Repeated)
            } else if inner.in_use(scope, id, now) {
                Err(IdRefused::InUse)
            } else if taken >= MAX_AWAITED_RESULTS_PER_SESSION {
                Err(IdRefused::TooMany)
            } else {
                inner.insert(scope, Waiting::Reserved { id: id.clone() }, owner, now);
                taken += 1;
                Ok(())
            };
            out.push(verdict);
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
        let Forwarded {
            chain,
            calls,
            lists,
            others,
        } = forwarded;
        // Cloned once, for the calls only.
        let chain = (!calls.is_empty()).then(|| Arc::new(chain.clone()));
        let mut inner = self.lock();
        let Some(entries) = inner.scopes.get_mut(scope) else {
            return;
        };
        let before = entries.len();
        entries.retain_mut(|a| {
            if a.owner != owner {
                return true;
            }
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
        let dropped = before - entries.len();
        if entries.is_empty() {
            inner.scopes.remove(scope);
        }
        inner.len -= dropped;
    }

    /// Drop every entry `owner` made in `scope`: its `POST` failed before the upstream
    /// answered, or its answer was withheld whole.
    pub(crate) fn release(&self, scope: &ResultScope, owner: u64) {
        let mut inner = self.lock();
        let Some(entries) = inner.scopes.get_mut(scope) else {
            return;
        };
        let before = entries.len();
        entries.retain(|a| a.owner != owner);
        let dropped = before - entries.len();
        if entries.is_empty() {
            inner.scopes.remove(scope);
        }
        inner.len -= dropped;
    }

    /// Remove and return the unexpired entry in `scope` that `id` answers, unless it is still
    /// reserved. One lock: two answers to one id cannot both take it.
    pub(crate) fn take_any(&self, scope: &ResultScope, id: &Value, now: Instant) -> Option<Taken> {
        let mut inner = self.lock();
        let i = inner.position(scope, id, now)?;
        if inner.scopes.get(scope)?[i].what.kind() == Kind::Reserved {
            return None;
        }
        Some(inner.remove_at(scope, i)?.what.taken())
    }

    /// Remove and return the entry in `scope` that `id` answers when `owner` made it.
    pub(crate) fn take_own(
        &self,
        scope: &ResultScope,
        id: &Value,
        owner: u64,
        now: Instant,
    ) -> Option<Taken> {
        let mut inner = self.lock();
        let i = inner.position(scope, id, now)?;
        let a = &inner.scopes.get(scope)?[i];
        if a.owner != owner || a.what.kind() == Kind::Reserved {
            return None;
        }
        Some(inner.remove_at(scope, i)?.what.taken())
    }

    /// Is an unexpired list request remembered in `scope`?
    pub(crate) fn any_list_in(&self, scope: &ResultScope) -> bool {
        self.lock().any(scope, Kind::List, Instant::now())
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
    ) {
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
    }

    /// Remember other requests in `scope` as one `POST` would, skipping an id in use.
    #[cfg(test)]
    pub(crate) fn remember_requests(&self, scope: &ResultScope, ids: &[Value], now: Instant) {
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
    }

    /// How many entries are remembered, expired ones included until they are dropped.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lock().len
    }

    /// Is an unexpired entry in `scope` answered by `id`?
    #[cfg(test)]
    fn awaits(&self, scope: &ResultScope, id: &Value, now: Instant) -> bool {
        self.lock().position(scope, id, now).is_some()
    }

    /// Is an unexpired call remembered in `scope`?
    #[cfg(test)]
    fn any_call_in(&self, scope: &ResultScope) -> bool {
        self.lock().any(scope, Kind::Call, Instant::now())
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
/// the `POST` itself forwarded, and those awaited in its scope that a response in it claims.
/// A client routes a response by its id, whatever body it comes in, so a response is relayed
/// only when its id is exactly one of those, and each such request is answered once
/// ([`admit`](Self::admit)); any other is dropped. What a response claims is kept for the
/// body: the list filter filters its list answers by the kind asked for, and the [`Labeller`]
/// records its call answers.
pub(crate) struct BodyAnswers {
    /// The ids of the requests the `POST` forwarded that are not answered yet.
    own_ids: Mutex<Vec<Value>>,
    /// The `POST`'s own list requests.
    own_lists: Vec<(Value, ListKind)>,
    /// Where awaited entries are taken from, in order.
    awaited: Option<(Arc<AwaitedResults>, Vec<ResultScope>)>,
    /// Whether list requests claimed are kept for [`pending`](Self::pending): in a `POST`
    /// body, not on the listen stream, which filters list answers by shape.
    keeps_lists: bool,
    /// The owner of the `POST`'s own entries ([`AwaitedResults::reserve`]).
    owner: Option<u64>,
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
    /// are list requests. With nothing awaited to claim (see [`claiming`](Self::claiming)).
    pub(crate) fn post(own_ids: Vec<Value>, own_lists: Vec<(Value, ListKind)>) -> Self {
        Self {
            own_ids: Mutex::new(own_ids),
            own_lists,
            awaited: None,
            keeps_lists: true,
            owner: None,
            claimed: Mutex::new(Claimed::default()),
        }
    }

    /// The answers of a `GET` listen stream: only what is awaited in `scopes`.
    pub(crate) fn listen(awaited: Arc<AwaitedResults>, scopes: Vec<ResultScope>) -> Self {
        let mut answers = Self::post(Vec::new(), Vec::new());
        answers.awaited = Some((awaited, scopes));
        answers.keeps_lists = false;
        answers
    }

    /// Also take the entries awaited in `scope` that a response answers; an answer to one of
    /// the `POST`'s own requests takes its own entry ([`owned_by`](Self::owned_by)).
    pub(crate) fn claiming(mut self, awaited: Arc<AwaitedResults>, scope: ResultScope) -> Self {
        self.awaited = Some((awaited, vec![scope]));
        self
    }

    /// The `POST`'s own requests were remembered under `owner`: an answer to one is relayed
    /// only when it takes that very entry.
    pub(crate) fn owned_by(mut self, owner: u64) -> Self {
        self.owner = Some(owner);
        self
    }

    fn lock_claimed(&self) -> std::sync::MutexGuard<'_, Claimed> {
        self.claimed.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// May `msg` reach the client? A request or a notification of the server may. A response
    /// may when its id is exactly that of one of the `POST`'s own requests not answered yet
    /// and it takes that request's entry, or of a request awaited in the scope now, whose
    /// entry it takes: a second answer to one id is dropped. An error with a null id passes (the proxy's own
    /// refusals have one; the stream-end shape is disowned elsewhere); a result with none, and
    /// a message that is both a request and a response, never do.
    pub(crate) fn admit(&self, msg: &Value) -> bool {
        if !msg.is_object() || !response_shaped(msg) {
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
        let Some((awaited, scopes)) = &self.awaited else {
            return false;
        };
        let mut claimed = self.lock_claimed();
        match scopes.iter().find_map(|s| awaited.take_any(s, id, now)) {
            Some(Taken::Call(p, c)) => claimed.calls.push((p, c)),
            Some(Taken::List(l, k)) if self.keeps_lists => claimed.lists.push((l, k)),
            Some(Taken::List(..) | Taken::Request) => {}
            None => return false,
        }
        true
    }

    /// An answer to the `POST`'s own request `id`: `None` when `id` is none of its requests
    /// not answered yet; else whether it takes the request's entry, which the `POST` made
    /// ([`owned_by`](Self::owned_by)) and nobody took before. Either way the request counts
    /// as answered in this body.
    fn answer_own(&self, id: &Value, now: Instant) -> Option<bool> {
        let mut own = self.own_ids.lock().unwrap_or_else(|e| e.into_inner());
        let i = own.iter().position(|o| same_id(o, id))?;
        own.remove(i);
        Some(match (&self.awaited, self.owner) {
            (Some((awaited, scopes)), Some(owner)) => {
                awaited.take_own(&scopes[0], id, owner, now).is_some()
            }
            _ => true,
        })
    }

    /// [`admit`](Self::admit) every message of `body` (a message or a batch): a batch keeps
    /// the messages admitted, and a body with none left becomes `null`. Returns how many
    /// responses were dropped.
    pub(crate) fn admit_body(&self, body: &mut Value) -> usize {
        match body {
            Value::Array(items) if !items.is_empty() => {
                let before = items.len();
                items.retain(|m| self.admit(m));
                let dropped = before - items.len();
                if items.is_empty() {
                    *body = Value::Null;
                }
                dropped
            }
            other => {
                if self.admit(other) {
                    0
                } else {
                    *other = Value::Null;
                    1
                }
            }
        }
    }

    /// Could a body hold a list answer: the `POST` has list requests of its own, or some are
    /// awaited in its scope?
    pub(crate) fn may_answer(&self) -> bool {
        !self.own_lists.is_empty()
            || self
                .awaited
                .as_ref()
                .is_some_and(|(a, scopes)| scopes.iter().any(|s| a.any_list_in(s)))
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
        if let (Some((awaited, scopes)), Some(owner)) = (&self.awaited, self.owner) {
            awaited.release(&scopes[0], owner);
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
        let first = awaited.lock().scopes[&scope][0].owner;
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

    /// One entry per id where a stream could take its answer, whatever it waits for: an id
    /// awaited already, asked twice, too long, or past the bound of one `POST` is refused.
    #[test]
    fn an_id_is_reserved_once_where_one_stream_could_take_it() {
        let awaited = AwaitedResults::new();
        let c = chain();
        let now = Instant::now();
        let sess = ResultScope::new("s", Some("sess"), &c);
        let sess2 = ResultScope::new("s", Some("sess2"), &c);
        let bare = ResultScope::new("s", None, &c);
        let other_run = ResultScope::new(
            "s",
            None,
            &test_chain("user:b", "agent:b", [Capability::new("s", "*")]),
        );
        let other_server = ResultScope::new("t", None, &c);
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
        // The listen stream of a session also takes from the scope without one, so the two
        // share their ids; other sessions, runs and upstreams do not.
        assert_eq!(
            awaited.reserve(&bare, &[json!(5)], now).ids,
            vec![Err(IdRefused::InUse)]
        );
        assert_eq!(awaited.reserve(&sess2, &[json!(5)], now).ids, vec![Ok(())]);
        assert_eq!(
            awaited.reserve(&other_run, &[json!(5)], now).ids,
            vec![Ok(())]
        );
        assert_eq!(
            awaited.reserve(&other_server, &[json!(5)], now).ids,
            vec![Ok(())]
        );
        awaited.remember_requests(&bare, &[json!("init")], now);
        assert_eq!(
            awaited.reserve(&sess, &[json!("init")], now).ids,
            vec![Err(IdRefused::InUse)]
        );
        // A reserved entry takes no answer, and is not reserved again.
        assert!(awaited.take_any(&sess, &json!(6), now).is_none());
        assert!(awaited.awaits(&sess, &json!(6), now));
        assert_eq!(
            awaited.reserve(&sess, &[json!(6)], now).ids,
            vec![Err(IdRefused::InUse)]
        );
        // Long ids: up to MAX_REQUEST_ID_BYTES as JSON.
        let fits = json!("a".repeat(MAX_REQUEST_ID_BYTES - 2));
        let long = json!("a".repeat(MAX_REQUEST_ID_BYTES - 1));
        assert_eq!(
            awaited.reserve(&sess, &[fits, long], now).ids,
            vec![Ok(()), Err(IdRefused::TooLong)]
        );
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

    /// Two sub-agents of one run (one root lease) number their requests apart: each may send
    /// the same id at once, and neither's stream takes the other's answer.
    #[test]
    fn sub_agents_of_one_run_await_apart() {
        let awaited = AwaitedResults::new();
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
        for session in [None, Some("sess")] {
            let sa = ResultScope::new("s", session, &a);
            let sb = ResultScope::new("s", session, &b);
            awaited.remember_requests(&sa, &[json!(1)], now);
            awaited.remember_requests(&sb, &[json!(1)], now);
            assert!(awaited.awaits(&sa, &json!(1), now) && awaited.awaits(&sb, &json!(1), now));
            assert!(awaited.take_any(&sb, &json!(1), now).is_some());
            assert!(
                awaited.take_any(&sb, &json!(1), now).is_none(),
                "not the sibling's"
            );
            assert!(awaited.take_any(&sa, &json!(1), now).is_some());
        }
        // One agent's request in a session does not hold the id against another's request
        // without one.
        awaited.remember_requests(&ResultScope::new("s", Some("sess"), &a), &[json!(2)], now);
        let bare_b = ResultScope::new("s", None, &b);
        assert_eq!(awaited.reserve(&bare_b, &[json!(2)], now).ids, vec![Ok(())]);
        let bare_a = ResultScope::new("s", None, &a);
        assert_eq!(
            awaited.reserve(&bare_a, &[json!(2)], now).ids,
            vec![Err(IdRefused::InUse)]
        );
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
        let wrong = BodyAnswers::post(vec![json!(1)], Vec::new())
            .claiming(awaited.clone(), scope.clone())
            .owned_by(b);
        assert!(!wrong.admit(&r(json!(1))));
        assert!(awaited.awaits(&scope, &json!(1), now));
        // The listen stream takes id 2 first: the POST body's answer to it is dropped.
        let listen = BodyAnswers::listen(awaited.clone(), vec![scope.clone()]);
        assert!(listen.admit(&r(json!(2))));
        let own_b = BodyAnswers::post(vec![json!(2)], Vec::new())
            .claiming(awaited.clone(), scope.clone())
            .owned_by(b);
        assert!(!own_b.admit(&r(json!(2))), "two answers to one id");
        let own_a = BodyAnswers::post(vec![json!(1)], Vec::new())
            .claiming(awaited.clone(), scope.clone())
            .owned_by(a);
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
                        let answers = BodyAnswers::listen(awaited, vec![scope]);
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
        let answers = BodyAnswers::post(vec![json!(5)], Vec::new())
            .claiming(awaited.clone(), scope.clone())
            .owned_by(owner);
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
            .claiming(awaited.clone(), scope.clone())
            .owned_by(own);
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
        let late =
            BodyAnswers::post(Vec::new(), Vec::new()).claiming(awaited.clone(), scope.clone());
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
        let answers = Arc::new(BodyAnswers::listen(awaited.clone(), vec![scope.clone()]));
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
                BodyAnswers::post(vec![json!(1)], Vec::new())
                    .claiming(awaited.clone(), scope.clone())
                    .owned_by(owner),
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
