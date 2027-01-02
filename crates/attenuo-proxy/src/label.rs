//! Output labelling at the proxy (ADR-0009), and which upstream responses reach the client.
//!
//! Every response the upstream gives to an allowed call, JSON-RPC errors included, is handed
//! to [`Authorizer::record_result`] before it is relayed. A call here is a request of any
//! method that got a decision ([`is_labelled_method`]). The server's authorizer
//! appends a `tool_result` audit record and, for an untrusted result, labels the delegation
//! run. When that fails, the response is replaced by a JSON-RPC error with reason
//! `label_error`: the call ran upstream, but its result never reaches the agent.
//!
//! Every request and notification the upstream sends on its own (a message with a string
//! `method`, whatever the method) in a body the proxy relays is handed to
//! [`Authorizer::record_upstream_message`] before it is relayed, for the chain of the request
//! whose body carries it (`MessageOrigin`): on the `GET` listen stream, in the answer to a
//! `POST`, and in the answer to a `DELETE` or an error answer to a `GET`. The server's
//! authorizer labels the run with it as with an untrusted result, unless the catalog trusts the
//! method. When that fails, the message is withheld: dropped from its batch or its event, never
//! relayed unrecorded.
//!
//! A response with a null or missing id answers no request the proxy awaits, so it is handled
//! as such a message too (`answers_nothing`): the whole message is recorded under
//! [`attenuo_core::OTHER_METHOD`] before it is relayed, and withheld when that fails. In the
//! answer to a `DELETE` and an error answer to a `GET` it is dropped instead: the status says what
//! the client needs (`Labeller::dropping_errors_without_id`).
//!
//! An error in answer to a request that was forwarded without a decision (`initialize`, `ping`,
//! a list request) is the upstream's text too, and is handled as such a message on every path
//! (`Labeller::is_undecided_error`); when it cannot be recorded, the client gets a `label_error`
//! for its request and the id stays spent. With the code -32601 the client gets the proxy's own
//! text instead of the upstream's, and nothing is recorded (`method_not_found`).
//!
//! A client routes a response by its id, whatever body or stream it arrives in, and some
//! clients match ids loosely (a JavaScript client reads `1.0` as `1`). So the proxy relays a
//! response (a message with a `result` or an `error`, or with an `id` and no string `method`,
//! `response_shaped`) only when `BodyAnswers::admit` lets it: its id is exactly, as a JSON
//! value, the id of a request awaited in its scope when the message is read, and it takes that
//! request's entry under one lock (`AwaitedResults::take_any`); an answer in the body of the
//! `POST` that sent the request takes that `POST`'s own entry and no other
//! (`AwaitedResults::take_own`). So two answers to one id cannot both pass. Every other
//! response is dropped, logged and counted ([`Authorizer::observe_dropped_responses`]): a
//! look-alike id, a second answer, an answer read before its request was remembered, one to a
//! request the proxy refused, and a message with a string `method` and a `result` or an
//! `error`. An error with a null id passes, once recorded as above; a result with none does
//! not. This holds in every `POST` body (a JSON body once it is whole, each SSE event as it
//! passes), on the `GET` listen stream, and in a JSON or SSE answer to a `DELETE` and an error
//! answer to a `GET`, which answer no request. A `POST` whose client sent no request gets no
//! body: the client reads none.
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
//! read), and so are an id longer than [`MAX_REQUEST_ID_BYTES`] as JSON, an id that is
//! neither a string nor a number, and an id the batch holds twice.
//!
//! An answer in the `POST`'s own body takes its entry. In a session an upstream may answer on
//! the `GET` listen stream instead (after answering the `POST` with `202`, or when the client
//! resumes a `POST` stream that broke off with `Last-Event-ID`), or in the body of a later
//! `POST` of the same scope, or of an earlier one whose body is still open (SR-85): there the
//! answer takes the entry. A `Hold` keeps a `POST`'s entries. Dropped before the request is
//! sent (the connection failed, the proxy answered the request itself, the client went away)
//! it drops them, so the ids may be sent again at once; dropped after (a timeout, `401`/`407`,
//! two `Content-Type` headers, the proxy's credential in the headers or in an event of an SSE
//! answer, a body too large or unreadable, the client gone, or the body relayed without the
//! answer) it marks them left behind, as the upstream may still answer, and their keep time
//! (`ProxyConfig::awaited_keep`, [`AWAITED_RESULT_TTL`] by default, held between
//! [`MIN_AWAITED_KEEP`] and [`MAX_AWAITED_KEEP`]) starts. An entry whose `POST` is open never
//! expires. A new request may replace a left-behind entry of a plain request or a list
//! request: a late answer is then taken as the new request's, recorded and labelled if it is a
//! call, filtered by shape if it looks like a list. A left-behind call keeps its id refused
//! until its answer comes or its keep time ends, so its late result is recorded as that
//! call's; after that the id is free and a later result is no longer tied to the call. An
//! entry whose `POST` is still open is never replaced.
//!
//! An answer takes its entry in two steps. Read, it leaves the entry spent and open: its id
//! stays refused and nothing takes it again. Relayed (a JSON body once it is labelled, an SSE
//! chunk once it passed the credential check and the labeller), the entry is dropped and the
//! id is free. When the proxy withholds an answer it read (an SSE chunk cut because it holds
//! the upstream's credential, a body the client stopped reading) or answers a forwarded call
//! itself with `label_error` (a body it cannot read, a result it could not record), the
//! upstream may still send or replay the real answer: the entry is spent until its keep time
//! ends, so that answer is dropped and counted, never relayed, and its id refused meanwhile.
//! A withheld answer is never recorded, as the labeller comes after the credential check. The
//! `POST`'s other requests that get no answer are left behind as above: a late answer to one
//! that waits for no call records nothing.
//!
//! Neither an open entry, a left-behind call nor a spent entry is ever dropped to make room.
//! They are held, and counted against [`MAX_AWAITED_RESULTS_PER_AGENT`] and
//! [`MAX_AWAITED_RESULTS_PER_SESSION`] in a session, [`MAX_AWAITED_RESULTS_PER_AGENT_IN_RUN`]
//! and [`MAX_AWAITED_RESULTS_PER_RUN`] over a run, [`MAX_AWAITED_RESULTS_PER_UPSTREAM`] over an
//! upstream and [`MAX_AWAITED_RESULTS`] over the proxy. A request past one of them is refused
//! (`IdRefused::Full`). An agent holds at most half a session and half its run, so it never
//! locks its parent and siblings out; a run (one root lease) at most an eighth of an upstream
//! (SR-86); an upstream at most a quarter of the proxy, so an upstream that takes requests and
//! never answers them fills its own share only. A user who starts several runs has a run's
//! share in each: there is no bound per user. A call that timed out stays held for its keep
//! time, counted for its agent, run, upstream and the proxy: such an upstream can have its own
//! session requests refused for that long, and no other upstream's. Only a spare entry (left
//! behind, waiting for no call) gives up its place, oldest first: in a full session its own, in
//! a full map the run's own first. An entry keeps no part of a request but its id: a call's
//! entry keeps an `AwaitedCall`, whose names are bounded (see [`MAX_AWAITED_RESULTS`]), so the
//! count bounds bound the memory too. A reservation drops two expired entries for each id, in
//! the order they expire, and, before it would refuse an id, every expired entry, so a request
//! is refused only for entries still held; each entry is dropped once, so over time the work is
//! that of the entries made.
//! An answer that arrives after its entry expired or gave up its place, or after a restart, is
//! dropped, in the `POST`'s own body too. Only the object elements of an upstream batch pass;
//! any other element is dropped and counted.
//!
//! An entry is reserved before the request is screened and takes no answer until the request
//! is about to be forwarded. An answer that the upstream writes after that and before it got
//! the request is taken as the answer: the upstream guessed the id, and the answer is recorded
//! and filtered as that request's.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use attenuo_core::{ChainNames, DelegationChain, ResultCall, ToolCall};
use axum::body::Bytes;
use futures_util::{Stream, StreamExt};
use serde_json::{json, Value};
use time::OffsetDateTime;
use tracing::Instrument;
use uuid::Uuid;

use crate::answer_room::Held;
use crate::auth::{Authorizer, REASON_LABEL_ERROR};
use crate::filter::{same_id, ListKind};
use crate::jsonrpc::{self, attenuo_error, denied_response, error_response, id_of, CODE_DENIED};
use crate::proxy::upstream_requests::{is_sign_in_lookalike, UpstreamRequests};

/// "Method not found" of JSON-RPC 2.0, section 5.1 ([`method_not_found`]).
const CODE_METHOD_NOT_FOUND: i64 = -32601;

/// Is the answer to an allowed request of `method` labelled? It is for every method that gets
/// a decision: all but those forwarded after a lease check only
/// ([`jsonrpc::is_passthrough_method`]).
pub fn is_labelled_method(method: &str) -> bool {
    !jsonrpc::is_passthrough_method(method)
}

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

/// The keep time: how long a request whose `POST` ended without its answer stays awaited for
/// an answer in another body or on the `GET` listen stream, from the end of that `POST`. An
/// answer that arrives later is dropped, like any response with an unknown id. A request whose
/// `POST` is still open stays awaited for as long as it is open. The default of
/// [`crate::ProxyConfig::awaited_keep`], which is held between [`MIN_AWAITED_KEEP`] and
/// [`MAX_AWAITED_KEEP`].
pub const AWAITED_RESULT_TTL: Duration = Duration::from_secs(10 * 60);

/// The shortest keep time the proxy uses: a shorter [`crate::ProxyConfig::awaited_keep`]
/// (zero, say) is raised to it, so the id of a call that got no answer is never free at once.
/// One second; one millisecond in a build with the `fuzzing` feature, which is not an API.
pub const MIN_AWAITED_KEEP: Duration = if cfg!(feature = "fuzzing") {
    Duration::from_millis(1)
} else {
    Duration::from_secs(1)
};

/// The longest keep time the proxy uses: a longer [`crate::ProxyConfig::awaited_keep`] is
/// lowered to it. One hour.
pub const MAX_AWAITED_KEEP: Duration = Duration::from_secs(60 * 60);

/// `keep` held between [`MIN_AWAITED_KEEP`] and [`MAX_AWAITED_KEEP`].
pub(crate) fn clamp_keep(keep: Duration) -> Duration {
    keep.clamp(MIN_AWAITED_KEEP, MAX_AWAITED_KEEP)
}

/// Most requests awaited at once over the whole proxy, held or spare (see the module docs).
/// An entry keeps its id and its session id (at most 256 bytes each), each in a few indexes,
/// and for a call the names of the call (server and tool, at most 128 bytes each, a session
/// tag and two digests) and of its chain (at most [`MAX_AWAITED_CHAIN_BYTES`], shared by the
/// calls of one `POST`): at most about 8 KiB, so the entries take at most about 256 MiB, and
/// a tenth of that or less with short ids and a short chain. Never the arguments of a call
/// or any other part of a request. A new request past it is refused; a spare entry gives up
/// its place first, the run's own first (SR-86).
pub const MAX_AWAITED_RESULTS: usize = 32_768;

/// Most requests held at once for one upstream, over all its sessions and runs: a quarter of
/// [`MAX_AWAITED_RESULTS`], so an upstream that takes requests and never answers them fills
/// its own share and no other upstream's. At the default timings a held call stays about 12
/// minutes (the 2 minutes of the response timeout, then the 10 of its keep time), so an
/// upstream reaches it at about 11 calls a second that it never answers.
pub const MAX_AWAITED_RESULTS_PER_UPSTREAM: usize = MAX_AWAITED_RESULTS / 4;

/// Most requests awaited at once in one upstream session, over all the agents of its run, and
/// most requests one `POST` may send.
pub const MAX_AWAITED_RESULTS_PER_SESSION: usize = 256;

/// Most requests one agent may have awaited at once in one session: half the session's, so
/// one agent never locks its siblings out of a session they share.
pub const MAX_AWAITED_RESULTS_PER_AGENT: usize = 128;

/// Most requests one run (`chain_id`, the root lease, which a session is bound to) may have
/// awaited at once over all its sessions and upstreams: four full sessions, an eighth of an
/// upstream's share.
pub const MAX_AWAITED_RESULTS_PER_RUN: usize = 1_024;

/// Most requests one agent may have awaited at once over all the sessions and upstreams of its
/// run: half the run's, so one agent never locks its parent and siblings out of the run.
pub const MAX_AWAITED_RESULTS_PER_AGENT_IN_RUN: usize = MAX_AWAITED_RESULTS_PER_RUN / 2;

/// Most bytes, as JSON, of the names of a chain ([`ChainNames`]: the run, the user, and the
/// agent and lease of each hop, with the chain's digest) that a call sent with a session id
/// may have: the entry of the call keeps them, as the record of its answer names them. A call
/// whose chain names more is refused before it is decided, with its own code, and is refused
/// so whenever it is sent with that token. A chain of eight hops with ids of 200 bytes has
/// about half of it.
pub const MAX_AWAITED_CHAIN_BYTES: usize = 4096;

/// Do `names` take more than [`MAX_AWAITED_CHAIN_BYTES`] as JSON?
pub(crate) fn chain_names_too_long(names: &ChainNames) -> bool {
    json_len(names) > MAX_AWAITED_CHAIN_BYTES
}

/// Most expired entries one id's reservation drops before it is checked against the bounds:
/// more than the one entry it adds, so expired entries do not pile up while requests come.
const EXPIRED_DROPPED: usize = 2;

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
    pub(crate) fn shared(&self) -> bool {
        self.key.session.is_some()
    }
}

/// The key of a request id: two ids a client may read as one have one key. A number is keyed
/// by its value as a double, as a JavaScript or Python client reads it (`1` and `1.0`, `0` and
/// `-0.0`, two integers past 2^53 that round to one double); a string by its text; any other
/// id (which JSON-RPC does not allow) shares one key per JSON type. Two ids with one key are
/// never awaited at once in a session, so a client that reads one number for another (`1.0`
/// for `1`) gets an answer for the request the proxy took it for. A string and a number are
/// two keys (`"1"` and `1`): a client that converts between them may still pair an answer with
/// another of its requests, which the proxy did not take it for.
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

/// An allowed call as the proxy keeps it while its answer is awaited: what the record of
/// the answer needs ([`ResultCall`]: the names of the call and of its chain, the digest of
/// its arguments), never the arguments.
#[derive(Debug, Clone)]
pub(crate) struct AwaitedCall {
    /// The JSON-RPC id of the request.
    pub id: Value,
    pub call: ResultCall,
    pub decision_id: Uuid,
    /// As [`PendingResult::origin`].
    pub origin: Option<crate::traceparent::TraceParent>,
}

impl AwaitedCall {
    /// `p`, made under the chain named `chain`.
    pub(crate) fn new(p: &PendingResult, chain: &Arc<ChainNames>) -> Self {
        Self {
            id: p.id.clone(),
            call: ResultCall::new(chain.clone(), &p.call),
            decision_id: p.decision_id,
            origin: p.origin,
        }
    }
}

/// What an [`Awaited`] entry waits for an answer to.
enum Waiting {
    /// A request held for a `POST` while it is screened: nothing may take it.
    Reserved { id: Value },
    /// An allowed call, labelled with its own chain and decision when answered.
    Call(Box<AwaitedCall>),
    /// A list request (SR-87): its answer is filtered for whoever's body it arrives in.
    List { id: Value, kind: ListKind },
    /// Any other request the proxy forwarded (`ping`, `initialize`, ...): its answer needs no
    /// record and no filter, only a request it answers.
    Request { id: Value },
    /// A request whose answer the proxy took, or gave itself, and may not relay a second time:
    /// held, and nothing takes it. While the body that read the answer has not relayed it yet
    /// it never expires (the answer may still be withheld); spent, it keeps its id from reuse
    /// until its keep time ends, as the upstream may still send or replay an answer to it.
    Spent { id: Value },
}

/// The kind of an [`Awaited`] entry.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Reserved,
    Call,
    List,
    Request,
    Spent,
}

impl Waiting {
    fn id(&self) -> &Value {
        match self {
            Waiting::Call(call) => &call.id,
            Waiting::Reserved { id }
            | Waiting::List { id, .. }
            | Waiting::Request { id }
            | Waiting::Spent { id } => id,
        }
    }

    fn kind(&self) -> Kind {
        match self {
            Waiting::Reserved { .. } => Kind::Reserved,
            Waiting::Call(_) => Kind::Call,
            Waiting::List { .. } => Kind::List,
            Waiting::Request { .. } => Kind::Request,
            Waiting::Spent { .. } => Kind::Spent,
        }
    }

    fn taken(self) -> Taken {
        match self {
            Waiting::Call(call) => Taken::Call(call),
            Waiting::List { id, kind } => Taken::List(id, kind),
            Waiting::Reserved { .. } | Waiting::Request { .. } | Waiting::Spent { .. } => {
                Taken::Request
            }
        }
    }
}

struct Awaited {
    what: Waiting,
    /// `None` while the `POST` that sent the request is open: such an entry never expires and
    /// is never dropped to make room. Once the `POST` ended without the answer ([`Hold`]),
    /// the end of its keep time.
    expires: Option<Instant>,
    /// Insertion order, for dropping the oldest spare entry when there is no room.
    seq: u64,
    /// The `POST` that forwarded the request ([`AwaitedResults::reserve_sized`]).
    owner: u64,
    /// The agent that sent it ([`ResultScope`]): only its streams take the answer.
    agent: Option<String>,
}

impl Awaited {
    /// Counted against the bounds, and kept until its answer or the end of its keep time:
    /// its `POST` is open, it waits for a call, or it is spent. A call's entry stays so its
    /// late result is never taken for anything else.
    fn held(&self) -> bool {
        self.expires.is_none() || matches!(self.what.kind(), Kind::Call | Kind::Spent)
    }

    /// Not expired at `now`.
    fn live_at(&self, now: Instant) -> bool {
        self.expires.is_none_or(|e| e > now)
    }
}

/// Where an entry is kept: its session and the key of its id.
type Place = (SessionKey, IdKey);

/// The entries of one [`SessionKey`], at most one per [`IdKey`], with their counts.
#[derive(Default)]
struct Session {
    entries: HashMap<IdKey, Awaited>,
    /// How many entries are held ([`Awaited::held`]).
    held: usize,
    /// How many entries each agent holds.
    agents: HashMap<Option<String>, usize>,
    /// The spare entries (left behind, waiting for no call), oldest first.
    spare: BTreeMap<u64, IdKey>,
}

/// How many entries of some scope are held.
#[derive(Default, Clone, Copy)]
struct Tally {
    held: usize,
}

impl Tally {
    fn add(&mut self) {
        self.held += 1;
    }

    fn sub(&mut self) {
        self.held -= 1;
    }

    /// Is there room for one more entry within `max`?
    fn fits(self, max: usize) -> bool {
        self.held < max
    }
}

/// The counts of one run (`chain_id`), over its sessions and upstreams.
#[derive(Default)]
struct Run {
    tally: Tally,
    /// What each agent of the run holds, over its sessions and upstreams.
    agents: HashMap<Option<String>, Tally>,
    /// The `seq` of its spare entries, oldest first.
    spare: BTreeSet<u64>,
}

struct AwaitedInner {
    sessions: HashMap<SessionKey, Session>,
    runs: HashMap<Option<String>, Run>,
    /// What each upstream holds, over its sessions and runs.
    upstreams: HashMap<String, Tally>,
    /// Every entry kept.
    len: usize,
    /// What the held entries are charged.
    tally: Tally,
    /// Every spare entry, oldest first.
    spare: BTreeMap<u64, Place>,
    /// Every entry with an end, by the end of its keep time.
    expiry: BTreeMap<(Instant, u64), Place>,
    next_seq: u64,
    /// The keep time of an entry left behind or spent.
    keep: Duration,
    /// Entries looked at or changed, so tests can bound the work of one step.
    #[cfg(test)]
    work: usize,
}

impl AwaitedInner {
    fn new(keep: Duration) -> Self {
        Self {
            sessions: HashMap::new(),
            runs: HashMap::new(),
            upstreams: HashMap::new(),
            len: 0,
            tally: Tally::default(),
            spare: BTreeMap::new(),
            expiry: BTreeMap::new(),
            next_seq: 0,
            keep,
            #[cfg(test)]
            work: 0,
        }
    }

    /// The end of a keep time that starts at `now`.
    fn until(&self, now: Instant) -> Instant {
        now.checked_add(self.keep)
            .or_else(|| now.checked_add(MIN_AWAITED_KEEP))
            .unwrap_or(now)
    }

    fn insert(&mut self, key: &SessionKey, id: IdKey, a: Awaited) {
        #[cfg(test)]
        {
            self.work += 1;
        }
        let s = self.sessions.entry(key.clone()).or_default();
        let run = self.runs.entry(key.run.clone()).or_default();
        if a.held() {
            s.held += 1;
            *s.agents.entry(a.agent.clone()).or_default() += 1;
            run.tally.add();
            run.agents.entry(a.agent.clone()).or_default().add();
            self.upstreams.entry(key.server.clone()).or_default().add();
            self.tally.add();
        } else {
            s.spare.insert(a.seq, id.clone());
            run.spare.insert(a.seq);
            self.spare.insert(a.seq, (key.clone(), id.clone()));
        }
        if let Some(e) = a.expires {
            self.expiry.insert((e, a.seq), (key.clone(), id.clone()));
        }
        if s.entries.insert(id, a).is_none() {
            self.len += 1;
        }
    }

    fn remove(&mut self, key: &SessionKey, id: &IdKey) -> Option<Awaited> {
        #[cfg(test)]
        {
            self.work += 1;
        }
        let s = self.sessions.get_mut(key)?;
        let a = s.entries.remove(id)?;
        self.len -= 1;
        let run = self.runs.get_mut(&key.run);
        if a.held() {
            s.held -= 1;
            if let Some(n) = s.agents.get_mut(&a.agent) {
                *n -= 1;
                if *n == 0 {
                    s.agents.remove(&a.agent);
                }
            }
            if let Some(r) = run {
                r.tally.sub();
                if let Some(t) = r.agents.get_mut(&a.agent) {
                    t.sub();
                    if t.held == 0 {
                        r.agents.remove(&a.agent);
                    }
                }
            }
            if let Some(t) = self.upstreams.get_mut(&key.server) {
                t.sub();
                if t.held == 0 {
                    self.upstreams.remove(&key.server);
                }
            }
            self.tally.sub();
        } else {
            s.spare.remove(&a.seq);
            if let Some(r) = run {
                r.spare.remove(&a.seq);
            }
            self.spare.remove(&a.seq);
        }
        if let Some(e) = a.expires {
            self.expiry.remove(&(e, a.seq));
        }
        if s.entries.is_empty() {
            self.sessions.remove(key);
        }
        if self
            .runs
            .get(&key.run)
            .is_some_and(|r| r.tally.held == 0 && r.spare.is_empty())
        {
            self.runs.remove(&key.run);
        }
        Some(a)
    }

    /// Drop at most `max` entries whose keep time ended, in the order they end: each entry
    /// once, so the work is that of the entries dropped.
    fn drop_expired(&mut self, now: Instant, max: usize) {
        for _ in 0..max {
            let Some(entry) = self.expiry.first_entry() else {
                return;
            };
            if entry.key().0 > now {
                return;
            }
            let (key, id) = entry.remove();
            self.remove(&key, &id);
        }
    }

    /// The ids of the entries `owner` made in `key` (at most a session's bound).
    fn owned(&self, key: &SessionKey, owner: u64) -> Vec<IdKey> {
        self.sessions.get(key).map_or_else(Vec::new, |s| {
            s.entries
                .iter()
                .filter(|(_, a)| a.owner == owner)
                .map(|(k, _)| k.clone())
                .collect()
        })
    }

    /// Is a bound of held entries reached for one more entry of `scope`?
    fn full(&self, scope: &ResultScope) -> bool {
        let s = self.sessions.get(&scope.key);
        let session_held = s.map_or(0, |s| s.held);
        let agent_held = s
            .and_then(|s| s.agents.get(&scope.agent))
            .copied()
            .unwrap_or(0);
        let run = self.runs.get(&scope.key.run);
        let run_tally = run.map(|r| r.tally).unwrap_or_default();
        let agent_in_run = run
            .and_then(|r| r.agents.get(&scope.agent))
            .copied()
            .unwrap_or_default();
        let upstream = self
            .upstreams
            .get(&scope.key.server)
            .copied()
            .unwrap_or_default();
        session_held >= MAX_AWAITED_RESULTS_PER_SESSION
            || agent_held >= MAX_AWAITED_RESULTS_PER_AGENT
            || !agent_in_run.fits(MAX_AWAITED_RESULTS_PER_AGENT_IN_RUN)
            || !run_tally.fits(MAX_AWAITED_RESULTS_PER_RUN)
            || !upstream.fits(MAX_AWAITED_RESULTS_PER_UPSTREAM)
            || !self.tally.fits(MAX_AWAITED_RESULTS)
    }

    /// Reserve `id` (keyed `key`) in `scope` for `owner`. Refused
    /// [`IdRefused::InUse`] when an unexpired entry with its key is held in the session; a
    /// spare or expired one gives up its place. Refused [`IdRefused::Full`] when the agent (in
    /// the session or over the run), the session, the run, the upstream or the map holds its
    /// bound of held entries: a held entry is never dropped to make room. Otherwise,
    /// when the session or the map keeps its bound of entries, the oldest spare one is dropped
    /// (in the map, the run's own first). Two expired entries are dropped first, and every
    /// expired entry before a refusal: each entry is dropped once, so over time the work is
    /// that of the entries made, and a reservation that refuses nothing does a few steps per
    /// id.
    fn reserve_one(
        &mut self,
        scope: &ResultScope,
        key: IdKey,
        id: &Value,
        owner: u64,
        now: Instant,
    ) -> Result<(), IdRefused> {
        #[cfg(test)]
        {
            self.work += 1;
        }
        match self
            .sessions
            .get(&scope.key)
            .and_then(|s| s.entries.get(&key))
        {
            Some(a) if a.held() && a.live_at(now) => return Err(IdRefused::InUse),
            Some(_) => {
                self.remove(&scope.key, &key);
            }
            None => {}
        }
        self.drop_expired(now, EXPIRED_DROPPED);
        if self.full(scope) {
            // Expired entries still count until dropped: drop them all before refusing, so a
            // request is refused only for entries still held.
            self.drop_expired(now, usize::MAX);
            if self.full(scope) {
                return Err(IdRefused::Full);
            }
        }
        // Fewer held than the bound: a full session or map has a spare entry to drop.
        let session_spare = self
            .sessions
            .get(&scope.key)
            .filter(|s| s.entries.len() >= MAX_AWAITED_RESULTS_PER_SESSION)
            .and_then(|s| s.spare.first_key_value().map(|(_, k)| k.clone()));
        if let Some(k) = session_spare {
            self.remove(&scope.key, &k);
        }
        if self.len >= MAX_AWAITED_RESULTS {
            let seq = self
                .runs
                .get(&scope.key.run)
                .and_then(|r| r.spare.first().copied())
                .or_else(|| self.spare.first_key_value().map(|(seq, _)| *seq));
            if let Some((k, i)) = seq.and_then(|seq| self.spare.get(&seq).cloned()) {
                tracing::warn!("awaited answers full; forgetting the oldest left behind");
                self.remove(&k, &i);
            }
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.insert(
            &scope.key,
            key,
            Awaited {
                what: Waiting::Reserved { id: id.clone() },
                expires: None,
                seq,
                owner,
                agent: scope.agent.clone(),
            },
        );
        Ok(())
    }

    /// Mark the open entries of `owner` in `key` as left behind: their keep time starts now.
    /// An entry an answer took is not touched: the body that took it commits or spends it.
    fn leave(&mut self, key: &SessionKey, owner: u64, now: Instant) {
        let until = self.until(now);
        for id in self.owned(key, owner) {
            if let Some(mut a) = self.remove(key, &id) {
                if a.expires.is_none() && a.what.kind() != Kind::Spent {
                    a.expires = Some(until);
                }
                self.insert(key, id, a);
            }
        }
    }

    /// Spend the open entries of `owner` in `key` that no answer took: their keep time starts
    /// now, and nothing takes them.
    fn spend_owned(&mut self, key: &SessionKey, owner: u64, now: Instant) {
        let until = self.until(now);
        for id in self.owned(key, owner) {
            let open = self
                .sessions
                .get(key)
                .and_then(|s| s.entries.get(&id))
                .is_some_and(|a| a.expires.is_none() && a.what.kind() != Kind::Spent);
            if !open {
                continue;
            }
            if let Some(mut a) = self.remove(key, &id) {
                a.what = Waiting::Spent {
                    id: a.what.id().clone(),
                };
                a.expires = Some(until);
                self.insert(key, id, a);
            }
        }
    }

    /// Take the unexpired entry of `scope`'s agent that `id` answers exactly ([`same_id`]),
    /// unless it is still reserved or spent, and, with `owner`, unless another `POST` made it.
    /// It stays in place, spent and open, until the body that read the answer relays it
    /// ([`commit`](Self::commit)) or withholds it ([`spend`](Self::spend)), so its id is never
    /// free in between. Returns what it waited for, its key and its `seq`.
    fn take(
        &mut self,
        scope: &ResultScope,
        id: &Value,
        owner: Option<u64>,
        now: Instant,
    ) -> Option<(Taken, IdKey, u64)> {
        // No longer id was ever reserved; its key is not worth building.
        if !scope.shared() || id_too_long(id) {
            return None;
        }
        let key = id_key(id);
        let a = self.sessions.get(&scope.key)?.entries.get(&key)?;
        let found = a.live_at(now)
            && same_id(a.what.id(), id)
            && a.agent == scope.agent
            && !matches!(a.what.kind(), Kind::Reserved | Kind::Spent)
            && owner.is_none_or(|o| o == a.owner);
        if !found {
            return None;
        }
        let a = self.remove(&scope.key, &key)?;
        let seq = a.seq;
        let spent = Awaited {
            what: Waiting::Spent { id: id.clone() },
            expires: None,
            seq,
            owner: a.owner,
            agent: a.agent,
        };
        self.insert(&scope.key, key.clone(), spent);
        Some((a.what.taken(), key, seq))
    }

    /// Drop the entry taken as `seq`: its answer was relayed.
    fn commit(&mut self, key: &SessionKey, id: &IdKey, seq: u64) {
        let taken = self
            .sessions
            .get(key)
            .and_then(|s| s.entries.get(id))
            .is_some_and(|a| a.seq == seq && a.what.kind() == Kind::Spent);
        if taken {
            self.remove(key, id);
        }
    }

    /// Spend the entry taken as `seq`: its answer was withheld, or the proxy answered it
    /// itself, and the upstream may still send or replay one. It keeps its id from reuse until
    /// its keep time, from `now`, ends, and nothing takes it.
    fn spend(&mut self, key: &SessionKey, id: &IdKey, seq: u64, now: Instant) {
        let until = self.until(now);
        let open = self
            .sessions
            .get(key)
            .and_then(|s| s.entries.get(id))
            .is_some_and(|a| a.seq == seq && a.what.kind() == Kind::Spent);
        if open {
            if let Some(mut a) = self.remove(key, id) {
                a.expires = Some(a.expires.map_or(until, |e| e.max(until)));
                self.insert(key, id.clone(), a);
            }
        }
    }

    /// Is an unexpired entry of this kind remembered for `scope`'s agent?
    fn any(&self, scope: &ResultScope, kind: Kind, now: Instant) -> bool {
        self.sessions.get(&scope.key).is_some_and(|s| {
            s.entries
                .values()
                .any(|a| a.live_at(now) && a.agent == scope.agent && a.what.kind() == kind)
        })
    }
}

/// An entry taken from [`AwaitedResults`] by the answer that claims it.
pub(crate) enum Taken {
    /// An allowed call: its answer is recorded as this call's.
    Call(Box<AwaitedCall>),
    /// A list request: its answer is filtered as this kind.
    List(Value, ListKind),
    /// Another request.
    Request,
}

/// The requests whose answers may still arrive on the `GET` listen stream or in another
/// `POST` body of their session: allowed calls, list requests, and every other request
/// forwarded with a session id. At most one entry per id in a session, so an answer is taken
/// for the request it answers and no other. Bounded, and expiring once left behind; see the
/// module docs.
/// Requests sent without a session id are awaited by their `POST` alone and never enter the
/// map.
pub(crate) struct AwaitedResults {
    inner: Mutex<AwaitedInner>,
    next_owner: AtomicU64,
}

impl Default for AwaitedResults {
    fn default() -> Self {
        Self::with_keep(AWAITED_RESULT_TTL)
    }
}

/// Longest request id the proxy forwards, in bytes as JSON. A longer one is refused before it
/// is sent, and so is an id that is not a string or a number (JSON-RPC allows no other), so
/// each entry the proxy keeps for an awaited request stays small.
pub const MAX_REQUEST_ID_BYTES: usize = 256;

/// Why [`AwaitedResults::reserve_sized`] did not reserve an id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdRefused {
    /// The id is awaited already in the session, and the new request may not take its place.
    InUse,
    /// The same `POST` asked for it before.
    Repeated,
    /// Longer than [`MAX_REQUEST_ID_BYTES`] as JSON.
    TooLong,
    /// Neither a string nor a number.
    NotAnId,
    /// A call whose chain names more than [`MAX_AWAITED_CHAIN_BYTES`].
    ChainTooLong,
    /// Past the first [`MAX_AWAITED_RESULTS_PER_SESSION`] requests of the `POST`.
    TooMany,
    /// The agent, the session, the run, the upstream or the proxy awaits as many requests as
    /// it may ([`MAX_AWAITED_RESULTS_PER_AGENT`] and the other bounds): retry once some are
    /// answered.
    Full,
}

/// The requests a `POST` forwards ([`AwaitedResults::settle`]).
pub(crate) struct Forwarded<'a> {
    /// Its allowed calls.
    pub(crate) calls: &'a [AwaitedCall],
    /// Its list requests.
    pub(crate) lists: &'a [(Value, ListKind)],
    /// The ids of its other requests.
    pub(crate) others: &'a [Value],
}

/// What [`AwaitedResults::reserve_with`] gives a `POST`.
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

/// The length of `v` as JSON, counted without building the text.
pub(crate) fn json_len<T: serde::Serialize + ?Sized>(v: &T) -> usize {
    struct Count(usize);
    impl io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut n = Count(0);
    // Writing to a counter fails only for a value that has no JSON form; it then counts what
    // it wrote.
    let _ = serde_json::to_writer(&mut n, v);
    n.0
}

impl AwaitedResults {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// With `keep` as the keep time of an entry left behind or spent ([`AWAITED_RESULT_TTL`] by
    /// default), held between [`MIN_AWAITED_KEEP`] and [`MAX_AWAITED_KEEP`].
    pub(crate) fn with_keep(keep: Duration) -> Self {
        Self {
            inner: Mutex::new(AwaitedInner::new(clamp_keep(keep))),
            next_owner: AtomicU64::new(0),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, AwaitedInner> {
        // A panic while holding the lock leaves the map consistent enough to keep using.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// [`reserve_with`](Self::reserve_with) with no request refused beforehand.
    #[cfg(test)]
    pub(crate) fn reserve(&self, scope: &ResultScope, ids: &[Value], now: Instant) -> Reservation {
        self.reserve_with(scope, ids, &[], now)
    }

    /// Reserve the ids of the requests of one `POST` in `scope`, in one step. Past the first
    /// [`MAX_AWAITED_RESULTS_PER_SESSION`] ids every one is refused unread. Of those, an id is
    /// refused when it is longer than [`MAX_REQUEST_ID_BYTES`] or neither a string nor a
    /// number, when `refused[i]` names why the request of `ids[i]` may not be awaited (none
    /// past the end of `refused`), when the `POST` asked for it (or one a client may read as
    /// it) before, and, with a session, when it is awaited in the session already by any agent
    /// of the run and held there ([`Awaited::held`]), and when a bound of held entries is
    /// reached ([`IdRefused::Full`]). Without a session nothing is remembered here: the `POST`
    /// awaits its own answers. A reserved entry takes no answer until
    /// [`settle`](Self::settle) says what it waits for.
    pub(crate) fn reserve_with(
        &self,
        scope: &ResultScope,
        ids: &[Value],
        refused: &[Option<IdRefused>],
        now: Instant,
    ) -> Reservation {
        let owner = self.next_owner.fetch_add(1, Ordering::Relaxed);
        let read = ids.len().min(MAX_AWAITED_RESULTS_PER_SESSION);
        let mut out = Vec::with_capacity(ids.len());
        // The keys of the ids read, worked out before the lock is taken.
        let mut keys = Vec::with_capacity(read);
        let mut seen = HashSet::with_capacity(read);
        for (i, id) in ids[..read].iter().enumerate() {
            let verdict = if !id.is_string() && !id.is_number() {
                Err(IdRefused::NotAnId)
            } else if id_too_long(id) {
                Err(IdRefused::TooLong)
            } else if let Some(Some(why)) = refused.get(i) {
                Err(*why)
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
    /// forwarded ([`Forwarded`]). An entry of a request not forwarded is dropped. An open entry
    /// is never dropped to make room, so every reserved entry is still there.
    pub(crate) fn settle(&self, scope: &ResultScope, owner: u64, forwarded: Forwarded<'_>) {
        if !scope.shared() {
            return;
        }
        let Forwarded {
            calls,
            lists,
            others,
        } = forwarded;
        let mut inner = self.lock();
        for key in inner.owned(&scope.key, owner) {
            let Some(a) = inner
                .sessions
                .get_mut(&scope.key)
                .and_then(|s| s.entries.get_mut(&key))
            else {
                continue;
            };
            let id = a.what.id();
            let what = if let Some(call) = calls.iter().find(|p| same_id(&p.id, id)) {
                Waiting::Call(Box::new(call.clone()))
            } else if let Some((l, k)) = lists.iter().find(|(l, _)| same_id(l, id)) {
                Waiting::List {
                    id: l.clone(),
                    kind: *k,
                }
            } else if others.iter().any(|o| same_id(o, id)) {
                Waiting::Request { id: id.clone() }
            } else {
                inner.remove(&scope.key, &key);
                continue;
            };
            // Still open, so still held whatever it waits for.
            a.what = what;
        }
    }

    /// Drop the entries `owner` made in `scope`: its request never left. A spent entry stays:
    /// an answer to it was read (the upstream had the request after all), and the body that
    /// read it relays or withholds it.
    pub(crate) fn release(&self, scope: &ResultScope, owner: u64) {
        if scope.shared() {
            let mut inner = self.lock();
            for key in inner.owned(&scope.key, owner) {
                let spent = inner
                    .sessions
                    .get(&scope.key)
                    .and_then(|s| s.entries.get(&key))
                    .is_some_and(|a| a.what.kind() == Kind::Spent);
                if !spent {
                    inner.remove(&scope.key, &key);
                }
            }
        }
    }

    /// Spend the entries `owner` made in `scope` that no answer took yet, at `now`: their
    /// `POST`'s answer was withheld whole, and it may have held an answer to any of them. They
    /// keep their ids from reuse until their keep time ends, and an answer to them that comes
    /// later is dropped. An entry another body took is that body's to relay or withhold.
    pub(crate) fn spend_owned(&self, scope: &ResultScope, owner: u64, now: Instant) {
        if scope.shared() {
            self.lock().spend_owned(&scope.key, owner, now);
        }
    }

    /// Mark every entry `owner` made in `scope` as left behind at `now`: its `POST` ended
    /// without their answers, and their keep time starts ([`Awaited::held`]).
    pub(crate) fn leave(&self, scope: &ResultScope, owner: u64, now: Instant) {
        if scope.shared() {
            self.lock().leave(&scope.key, owner, now);
        }
    }

    /// Take the unexpired entry of `scope`'s agent in its session that `id` answers, unless it
    /// is still reserved or spent, and, with `owner`, unless another `POST` made it. One lock:
    /// two answers to one id cannot both take it. The entry stays, spent and open, until
    /// [`commit`](Self::commit) or [`spend`](Self::spend). Nothing without a session.
    fn take_staged(
        &self,
        scope: &ResultScope,
        id: &Value,
        owner: Option<u64>,
        now: Instant,
    ) -> Option<(Taken, IdKey, u64)> {
        self.lock().take(scope, id, owner, now)
    }

    /// Drop the entries `taken` (key and `seq`) in `scope`: their answers were relayed.
    fn commit(&self, scope: &ResultScope, taken: &[(IdKey, u64)]) {
        if taken.is_empty() {
            return;
        }
        let mut inner = self.lock();
        for (id, seq) in taken {
            inner.commit(&scope.key, id, *seq);
        }
    }

    /// Spend the entries `taken` (key and `seq`) in `scope` at `now`: their answers were
    /// withheld, or answered by the proxy itself.
    fn spend(&self, scope: &ResultScope, taken: &[(IdKey, u64)], now: Instant) {
        if taken.is_empty() {
            return;
        }
        let mut inner = self.lock();
        for (id, seq) in taken {
            inner.spend(&scope.key, id, *seq, now);
        }
    }

    /// Remove and return the unexpired entry of `scope`'s agent in its session that `id`
    /// answers, unless it is still reserved or spent.
    #[cfg(test)]
    pub(crate) fn take_any(&self, scope: &ResultScope, id: &Value, now: Instant) -> Option<Taken> {
        let mut inner = self.lock();
        let (taken, key, seq) = inner.take(scope, id, None, now)?;
        inner.commit(&scope.key, &key, seq);
        Some(taken)
    }

    /// Remove and return the entry in `scope` that `id` answers when `owner` made it.
    #[cfg(test)]
    pub(crate) fn take_own(
        &self,
        scope: &ResultScope,
        id: &Value,
        owner: u64,
        now: Instant,
    ) -> Option<Taken> {
        let mut inner = self.lock();
        let (taken, key, seq) = inner.take(scope, id, Some(owner), now)?;
        inner.commit(&scope.key, &key, seq);
        Some(taken)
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
        let names = Arc::new(ChainNames::of(chain));
        let calls: Vec<AwaitedCall> = calls.iter().map(|p| AwaitedCall::new(p, &names)).collect();
        let forwarded = Forwarded {
            calls: &calls,
            lists: &[],
            others: &[],
        };
        self.settle(scope, r.owner, forwarded);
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
        let forwarded = Forwarded {
            calls: &[],
            lists,
            others: &[],
        };
        self.settle(scope, r.owner, forwarded);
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
        let forwarded = Forwarded {
            calls: &[],
            lists: &[],
            others: ids,
        };
        self.settle(scope, r.owner, forwarded);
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
            .and_then(|s| s.entries.get(&id_key(id)))
            .is_some_and(|a| {
                a.live_at(now)
                    && same_id(a.what.id(), id)
                    && a.agent == scope.agent
                    && a.what.kind() != Kind::Spent
            })
    }

    /// Is the id of `id` kept spent in `scope`'s session, until `now` at least?
    #[cfg(test)]
    fn spent(&self, scope: &ResultScope, id: &Value, now: Instant) -> bool {
        self.lock()
            .sessions
            .get(&scope.key)
            .and_then(|s| s.entries.get(&id_key(id)))
            .is_some_and(|a| a.live_at(now) && a.what.kind() == Kind::Spent)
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
            self.awaited.leave(&self.scope, self.owner, Instant::now());
        } else {
            self.awaited.release(&self.scope, self.owner);
        }
    }
}

/// The only top-level members of a message the proxy relays from an upstream. MCP defines no
/// other; any other one is removed before the message is admitted, labelled or relayed
/// ([`strip_to_envelope`]), so what the proxy records is what the client gets.
pub(crate) const ENVELOPE_MEMBERS: [&str; 6] =
    ["jsonrpc", "id", "method", "params", "result", "error"];

/// Remove every top-level member of `msg` (an object) that is not one of
/// [`ENVELOPE_MEMBERS`], compared exactly: a member whose name differs only in case (`Method`,
/// `ID`, `Result`) is removed too, so a client that matches names loosely finds nothing the
/// proxy did not read. A value that is no object is left as it is (it is dropped). Stripping
/// rather than dropping the message keeps an upstream that adds a member of its own working,
/// and leaves nothing outside the members the proxy labels.
pub(crate) fn strip_to_envelope(msg: &mut Value) {
    if let Value::Object(o) = msg {
        if o.keys().any(|k| !ENVELOPE_MEMBERS.contains(&k.as_str())) {
            o.retain(|k, _| ENVELOPE_MEMBERS.contains(&k.as_str()));
        }
    }
}

/// Does `msg` keep to the strict envelope of what the proxy relays from an upstream? An object
/// whose `jsonrpc`, if present, is `"2.0"`, and that is either shaped like a response
/// ([`response_shaped`], then admitted or dropped as one) or has a string `method` and an `id`
/// that is absent, `null`, a string or a number (a request or a notification). Anything else
/// (no `method` and nothing of a response, a `method` that is no string and no `id`, an `id`
/// that is an object, an array or a boolean) is no message a client should act on, and the
/// proxy cannot tell what it holds: it is dropped and counted. Run after
/// [`strip_to_envelope`].
pub(crate) fn in_envelope(msg: &Value) -> bool {
    let Some(o) = msg.as_object() else {
        return false;
    };
    if o.get("jsonrpc").is_some_and(|v| v != "2.0") {
        return false;
    }
    if response_shaped(msg) {
        return true;
    }
    jsonrpc::method_of(msg).is_some()
        && o.get("id")
            .is_none_or(|id| id.is_null() || id.is_string() || id.is_number())
}

/// Why `msg`, one message a client sent (a body, or a member of a batch), is not a well-formed
/// JSON-RPC 2.0 request, notification or response; `None` when it is one. Well-formed is: an
/// object (never a batch inside a batch); `jsonrpc` exactly `"2.0"`; an `id`, when present,
/// that is `null`, a string or a number; and either a string `method` and neither `result` nor
/// `error` (a request, or with no `id` a notification), or no `method`, an `id` and exactly
/// one of `result` and `error` (a response to a request of the upstream's). A `notifications/*`
/// method with an `id` that is not `null` is none: MCP has no such request, and it would go on
/// as a notification does, with no decision. It is stricter than [`in_envelope`], which judges
/// what an upstream sends, and everything it lets through is [`in_envelope`] too: no message that the upstream direction would drop reaches an upstream
/// from a client. Member names outside the envelope are not judged here: the proxy strips them
/// ([`strip_to_envelope`]) and the gateway adapter refuses them.
pub(crate) fn client_envelope_problem(msg: &Value) -> Option<&'static str> {
    let o = match msg {
        Value::Object(o) => o,
        Value::Array(_) => return Some("a batch inside a batch"),
        _ => return Some("a batch member that is not an object"),
    };
    if o.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some("`jsonrpc` is not \"2.0\"");
    }
    if o.get("id")
        .is_some_and(|id| !(id.is_null() || id.is_string() || id.is_number()))
    {
        return Some("`id` is not a string, a number or null");
    }
    let answer = (o.contains_key("result"), o.contains_key("error"));
    match o.get("method") {
        Some(Value::String(_)) if answer != (false, false) => {
            return Some("a message with a `method` and a `result` or an `error`")
        }
        Some(Value::String(m)) if m.starts_with("notifications/") && jsonrpc::is_request(msg) => {
            return Some("a notification with an `id`")
        }
        Some(Value::String(_)) => {}
        Some(_) => return Some("`method` is not a string"),
        None if !o.contains_key("id") => return Some("a message with no `method` and no `id`"),
        None if answer.0 == answer.1 => {
            return Some("a response without exactly one of `result` and `error`")
        }
        None => {}
    }
    if !in_envelope(msg) {
        return Some("a message outside the JSON-RPC envelope");
    }
    None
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
/// answered once ([`admit`](Self::admit)); any other is dropped. What each response admitted
/// took is kept for it, in the order the responses came: the list filter filters a list answer
/// as the list request it took ([`take_list`](Self::take_list)), and the [`Labeller`] records
/// a call answer as the call it took. Nothing is looked up again by id among requests a
/// response did not take, so an answer is never labelled or filtered as another request with
/// its id, the `POST`'s own included.
pub(crate) struct BodyAnswers {
    /// The ids of the requests the `POST` forwarded that are not answered yet.
    own_ids: Mutex<Vec<Value>>,
    /// The `POST`'s own allowed calls.
    own_calls: Vec<AwaitedCall>,
    /// The `POST`'s own list requests.
    own_lists: Vec<(Value, ListKind)>,
    /// Where awaited entries are taken from: a scope with a session.
    awaited: Option<(Arc<AwaitedResults>, ResultScope)>,
    /// Whether list requests claimed are kept for [`take_list`](Self::take_list): in a `POST`
    /// body, not on the listen stream, which filters list answers by shape.
    keeps_lists: bool,
    /// The `POST`'s own entries, until the body is dropped.
    hold: Option<Hold>,
    claimed: Mutex<Claimed>,
    /// The entries taken by answers not relayed yet (key and `seq`): spent, never free, until
    /// [`commit`](Self::commit) or [`spend`](Self::spend).
    staged: Mutex<Vec<(IdKey, u64)>>,
}

/// What the responses of one body admitted took, the `POST`'s own requests included, in the
/// order they were admitted, until used.
#[derive(Default)]
struct Claimed {
    /// Calls, until the [`Labeller`] records their answer.
    calls: Vec<AwaitedCall>,
    /// List requests, until the list filter filters their answer.
    lists: Vec<(Value, ListKind)>,
}

impl BodyAnswers {
    /// The answers of a `POST` that forwarded the requests `own_ids`, of which `own_calls` are
    /// allowed calls and `own_lists` list requests. With nothing awaited to claim (see
    /// [`held`](Self::held)).
    pub(crate) fn post(
        own_ids: Vec<Value>,
        own_calls: Vec<AwaitedCall>,
        own_lists: Vec<(Value, ListKind)>,
    ) -> Self {
        Self {
            own_ids: Mutex::new(own_ids),
            own_calls,
            own_lists,
            awaited: None,
            keeps_lists: true,
            hold: None,
            claimed: Mutex::new(Claimed::default()),
            staged: Mutex::new(Vec::new()),
        }
    }

    /// The answers of a `GET` listen stream: only what `scope`'s agent awaits in its
    /// session. Without a session, nothing: a request sent without one is awaited by its own
    /// `POST` alone.
    pub(crate) fn listen(awaited: Arc<AwaitedResults>, scope: ResultScope) -> Self {
        let mut answers = Self::post(Vec::new(), Vec::new(), Vec::new());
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

    /// May `msg` reach the client? It must keep to the strict envelope first ([`in_envelope`]):
    /// a value that is neither a response nor a message with a string `method` never does. A
    /// request or a notification of the server may. A response
    /// may when its id is exactly that of one of the `POST`'s own requests not answered yet
    /// and it takes that request's entry, or of a request awaited in the session now, whose
    /// entry it takes: a second answer to one id is dropped. What it took is kept for it. An
    /// error with a null id, or none, passes: it answers no request, so the [`Labeller`]
    /// records it as a message the upstream sent on its own ([`answers_nothing`]), and the
    /// stream-end shape is disowned elsewhere. A result with none, and a message that is both a
    /// request and a response, never pass.
    pub(crate) fn admit(&self, msg: &Value) -> bool {
        if !in_envelope(msg) {
            return false;
        }
        if !response_shaped(msg) {
            // A request or a notification: what is left in the envelope.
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
        if let Some(answered) = self.answer_own(id, now, true) {
            return answered;
        }
        let Some((awaited, scope)) = &self.awaited else {
            return false;
        };
        let Some((taken, key, seq)) = awaited.take_staged(scope, id, None, now) else {
            return false;
        };
        self.lock_staged().push((key, seq));
        match taken {
            Taken::Call(call) => self.lock_claimed().calls.push(*call),
            Taken::List(l, k) if self.keeps_lists => self.lock_claimed().lists.push((l, k)),
            Taken::List(..) | Taken::Request => {}
        }
        true
    }

    fn lock_staged(&self) -> std::sync::MutexGuard<'_, Vec<(IdKey, u64)>> {
        self.staged.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The answers admitted so far were relayed: drop their entries.
    pub(crate) fn commit(&self) {
        let staged = std::mem::take(&mut *self.lock_staged());
        if let Some((awaited, scope)) = &self.awaited {
            awaited.commit(scope, &staged);
        }
    }

    /// The answers admitted so far were withheld, or `only` (by id) was answered by the proxy
    /// itself: spend their entries, so their ids stay refused for the keep time and a late or
    /// replayed answer to them is dropped.
    pub(crate) fn spend(&self, only: Option<&Value>) {
        let spent: Vec<(IdKey, u64)> = {
            let mut staged = self.lock_staged();
            match only {
                None => std::mem::take(&mut *staged),
                Some(id) => {
                    let key = id_key(id);
                    let (hit, rest) = staged.drain(..).partition(|(k, _)| *k == key);
                    *staged = rest;
                    hit
                }
            }
        };
        if let Some((awaited, scope)) = &self.awaited {
            awaited.spend(scope, &spent, Instant::now());
        }
    }

    /// An answer to the `POST`'s own request `id`: `None` when `id` is none of its requests
    /// not answered yet; else whether it takes the request's entry, which the `POST` made
    /// ([`held`](Self::held)) and nobody took before. Either way the request counts as
    /// answered in this body. With `claim`, the request it takes is kept for it, as an answer
    /// taken from the session is ([`admit`](Self::admit)).
    fn answer_own(&self, id: &Value, now: Instant, claim: bool) -> Option<bool> {
        let mut own = self.own_ids.lock().unwrap_or_else(|e| e.into_inner());
        let i = own.iter().position(|o| same_id(o, id))?;
        let own_id = own.remove(i);
        drop(own);
        let taken = match (&self.awaited, &self.hold) {
            (Some((awaited, scope)), Some(hold)) => {
                match awaited.take_staged(scope, id, Some(hold.owner), now) {
                    Some((_, key, seq)) => {
                        self.lock_staged().push((key, seq));
                        true
                    }
                    None => false,
                }
            }
            _ => true,
        };
        if taken && claim {
            if let Some(call) = self.own_calls.iter().find(|p| same_id(&p.id, &own_id)) {
                self.lock_claimed().calls.push(call.clone());
            } else if let Some(list) = self.own_lists.iter().find(|(l, _)| same_id(l, &own_id)) {
                if self.keeps_lists {
                    self.lock_claimed().lists.push(list.clone());
                }
            }
        }
        Some(taken)
    }

    /// [`admit`](Self::admit) every message of `body` (a message or a batch), each first
    /// stripped to the envelope ([`strip_to_envelope`]): a batch keeps the messages admitted,
    /// and a body with none left becomes `null`. A value that is no object (a string, a number,
    /// an empty batch, an element of a batch that is itself a batch) is no JSON-RPC message,
    /// and a client may still find one in it: it is dropped too. Returns how many values were
    /// dropped.
    pub(crate) fn admit_body(&self, body: &mut Value) -> usize {
        match body {
            Value::Array(items) if !items.is_empty() => {
                let before = items.len();
                items.retain_mut(|m| {
                    strip_to_envelope(m);
                    m.is_object() && self.admit(m)
                });
                let dropped = before - items.len();
                if items.is_empty() {
                    *body = Value::Null;
                }
                dropped
            }
            other => {
                strip_to_envelope(other);
                if other.is_object() && self.admit(other) {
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

    /// The list request an admitted response with the id of `msg` took, removed, as its answer
    /// is filtered now: the first such one, in the order they were admitted. `None` for a
    /// response that took no list request (it may still be filtered by its shape).
    pub(crate) fn take_list(&self, msg: &Value) -> Option<(Value, ListKind)> {
        let id = Labeller::response_id(msg)?;
        let mut claimed = self.lock_claimed();
        let i = claimed.lists.iter().position(|(l, _)| same_id(l, id))?;
        Some(claimed.lists.remove(i))
    }

    /// The call an admitted response with `id` took, the first in the order they were
    /// admitted; with `take`, removed, as its answer is recorded.
    fn claimed_call(&self, id: &Value, take: bool) -> Option<AwaitedCall> {
        let mut claimed = self.lock_claimed();
        let i = claimed.calls.iter().position(|p| same_id(&p.id, id))?;
        Some(if take {
            claimed.calls.remove(i)
        } else {
            claimed.calls[i].clone()
        })
    }

    fn any_claimed_call(&self) -> bool {
        !self.lock_claimed().calls.is_empty()
    }

    /// Did the `POST` forward an allowed call of its own?
    fn has_own_calls(&self) -> bool {
        !self.own_calls.is_empty()
    }

    /// For a body the proxy withheld whole: the entries its answers took, and those of the
    /// `POST`'s own requests it may have answered, are spent; the others are left behind.
    /// With `body` read, the answers in it are found as [`admit`](Self::admit) finds them;
    /// without, every own request no answer took yet counts as answered in it.
    fn withhold(&self, body: Option<&Value>) {
        match body {
            Some(body) => {
                let mut body = body.clone();
                self.admit_body(&mut body);
                self.spend(None);
                self.leave_own();
            }
            None => {
                self.spend(None);
                if let Some(hold) = &self.hold {
                    hold.awaited
                        .spend_owned(&hold.scope, hold.owner, Instant::now());
                }
            }
        }
    }

    /// Leave the entries of the `POST`'s own requests not answered yet behind now.
    fn leave_own(&self) {
        if let Some(hold) = &self.hold {
            hold.awaited.leave(&hold.scope, hold.owner, Instant::now());
        }
    }
}

impl Drop for BodyAnswers {
    /// Answers admitted and never relayed (the client went away, the stream failed) are not
    /// known to have reached the client: their entries are spent.
    fn drop(&mut self) {
        self.spend(None);
    }
}

/// What the response part of a message is: its `result`, or its `error` (`true`). A message
/// with both or neither, or that also has `params` or a `method` (which is no string in a
/// response), is taken whole, so nothing in it goes unrecorded.
fn result_part(msg: &Value) -> (&Value, bool) {
    let more = msg.get("params").is_some() || msg.get("method").is_some();
    match (msg.get("result"), msg.get("error")) {
        (Some(r), None) if !more => (r, false),
        (None, Some(e)) => (if more { msg } else { e }, true),
        _ => (msg, false),
    }
}

/// The place of [`result_part`] in `msg`, and its second answer.
fn result_slot(msg: &mut Value) -> (&mut Value, bool) {
    let (part, is_error) = result_part(msg);
    let name = match () {
        () if std::ptr::eq(part, msg) => return (msg, is_error),
        () if is_error => "error",
        () => "result",
    };
    (&mut msg[name], is_error)
}

/// The place of [`message_part`] in `msg`. `None`: it has no `params`, and the part is `null`.
fn message_slot(msg: &mut Value) -> Option<&mut Value> {
    if std::ptr::eq(message_part(msg), msg) {
        return Some(msg);
    }
    msg.get_mut("params")
}

/// Is `msg` a response that names no request: no string `method`, and an `id` that is `null` or
/// missing? No entry is ever awaited under such an id, so it is the answer to no call, yet a
/// client may take it for the answer to the one request it waits for. The proxy records it as
/// it records a message the upstream sent on its own.
fn answers_nothing(msg: &Value) -> bool {
    msg.is_object() && jsonrpc::method_of(msg).is_none() && msg.get("id").is_none_or(Value::is_null)
}

/// Is `msg`, a response, something else than a `result`: an error, or neither of the two, whose
/// other members a client may still show? `"error": null` next to a `result`, as some servers
/// send it, is no error.
fn is_error_answer(msg: &Value) -> bool {
    msg.get("error").is_some_and(|e| !e.is_null()) || msg.get("result").is_none()
}

/// The answer the client gets for `msg`, an error answer to a request that was forwarded without
/// a decision, when its code is [`CODE_METHOD_NOT_FOUND`] (read as a number, so `-32601.0` counts
/// too): the same id, that code, a text of the proxy's own and no `data`. `None` for any other
/// code.
///
/// It is how a server says that it does not have what the client asked for, such as prompts or
/// logging, and clients ask for such things at every start. With nothing of the upstream's text
/// left there is nothing to record, and the run of such a client is not tainted by it.
fn method_not_found(msg: &Value) -> Option<Value> {
    (msg["error"]["code"].as_f64() == Some(CODE_METHOD_NOT_FOUND as f64))
        .then(|| error_response(id_of(msg), CODE_METHOD_NOT_FOUND, "Method not found", None))
}

/// What the value of a message the upstream sent on its own is, as it is recorded and
/// fingerprinted: its `params` (`null` without) when nothing else in it is text the upstream
/// chose, else the whole message. So the whole message is recorded when it is a response
/// ([`answers_nothing`], or an error answer to a request that got no decision), when it has a
/// string `id`, a method that is neither an MCP method name nor one of
/// [`attenuo_core::names::SERVER_TO_CLIENT_METHODS`], or any other member than `jsonrpc`,
/// `id`, `method` and `params` (none is left once it was stripped to the envelope): nothing a client may read in it goes unrecorded.
fn message_part(msg: &Value) -> &Value {
    let Some(o) = msg.as_object() else {
        return msg;
    };
    let only_params = o
        .keys()
        .all(|k| matches!(k.as_str(), "jsonrpc" | "id" | "method" | "params"))
        && !o.get("id").is_some_and(Value::is_string)
        && jsonrpc::method_of(msg).is_some_and(known_method_shape);
    if only_params {
        o.get("params").unwrap_or(&Value::Null)
    } else {
        msg
    }
}

/// Is `method` an MCP method name or one of the fixed server-to-client methods (`ping`)?
/// Such a name is short and of a fixed character set, and is the record's `tool`.
fn known_method_shape(method: &str) -> bool {
    attenuo_core::names::is_method_name(method)
        || attenuo_core::names::is_server_to_client_method(method)
}

/// Does `msg`, a message with a string `method` the upstream sent on its own, carry nothing
/// to record? Only a method of [`attenuo_core::names::SERVER_TO_CLIENT_METHODS`] with no
/// `params` (or `params` that is `null` or `{}`), no string `id` and nothing else
/// (`{"jsonrpc": "2.0", "id": 7, "method": "ping"}`): the specification fixes every part of
/// it, so it holds no text the upstream chose. It is relayed without a record, a label or a
/// place in the run's budget of recorded messages.
fn carries_nothing(msg: &Value) -> bool {
    let Some(o) = msg.as_object() else {
        return false;
    };
    let params_empty = match o.get("params") {
        None | Some(Value::Null) => true,
        Some(Value::Object(p)) => p.is_empty(),
        Some(_) => false,
    };
    params_empty
        && o.keys()
            .all(|k| matches!(k.as_str(), "jsonrpc" | "id" | "method" | "params"))
        && !o.get("id").is_some_and(Value::is_string)
        && jsonrpc::method_of(msg).is_some_and(attenuo_core::names::is_server_to_client_method)
}

/// Who gets the messages an upstream sends on its own in one body (a `POST` answer, the `GET`
/// listen stream, the answer to a `DELETE`): the upstream, the chain of the request that opened
/// the body, and its session. Each such message is recorded under this chain's run before it
/// is relayed ([`Authorizer::record_upstream_message`]), unless it is a request of a kind the
/// upstream may not send, which is refused instead ([`UpstreamRequests`]).
#[derive(Clone)]
pub(crate) struct MessageOrigin {
    server: String,
    chain: Arc<ChainNames>,
    session_id: Option<String>,
    dpop_bound: bool,
    cert_bound: bool,
    requests: Arc<UpstreamRequests>,
}

impl MessageOrigin {
    /// The messages of a body that `server` sends to the holder of the request authenticated
    /// as `who` (whose chain is named `chain`), in session `session_id`, with `requests`
    /// refusing the requests of the kinds the upstream may not send.
    pub(crate) fn new(
        server: &str,
        chain: Arc<ChainNames>,
        session_id: Option<&str>,
        who: &crate::auth::Authenticated,
        requests: Arc<UpstreamRequests>,
    ) -> Self {
        Self {
            server: server.to_owned(),
            chain,
            session_id: session_id.map(str::to_owned),
            dpop_bound: who.dpop_bound,
            cert_bound: who.cert_bound,
            requests,
        }
    }

    fn message(&self, method: &str) -> ResultCall {
        ResultCall::upstream_message(
            self.chain.clone(),
            &self.server,
            method,
            self.session_id.as_deref(),
            self.dpop_bound,
            self.cert_bound,
        )
    }
}

/// What [`Labeller::label_message`] did to one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Labelled {
    /// Relayed as it is.
    Kept,
    /// Withheld (`null`), or replaced by a `label_error` denial: it could not be labelled.
    Withheld,
    /// Replaced by the same error with a text of the proxy's own ([`method_not_found`]).
    Rewritten,
    /// Refused: a request of a kind the upstream may not send (withheld), or an error answer
    /// asking for URL elicitation the upstream may not ask for (replaced by the proxy's
    /// refusal).
    Refused,
    /// Dropped (`null`): an error with a null or missing id in a body that answers no request
    /// ([`Labeller::dropping_errors_without_id`]).
    Dropped,
    /// Relayed without what made it read as the proxy's own answer for a user who has to sign
    /// in ([`UpstreamRequests::disown_sign_in`]).
    Disowned,
}

/// How many messages of a body [`Labeller::label_value`] changed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Changes {
    /// Withheld, replaced or relayed in part, for any reason.
    pub(crate) changed: usize,
    /// Of those, the ones withheld or replaced because they could not be labelled.
    pub(crate) withheld: usize,
}

impl Changes {
    fn add(&mut self, l: Labelled) {
        match l {
            Labelled::Kept => {}
            Labelled::Withheld => {
                self.changed += 1;
                self.withheld += 1;
            }
            Labelled::Rewritten | Labelled::Refused | Labelled::Dropped | Labelled::Disowned => {
                self.changed += 1;
            }
        }
    }
}

/// Labels the responses to allowed calls in one body: each as the call its [`BodyAnswers`]
/// admitted it for (one of the `POST`'s own, an earlier call of the scope, or one on the
/// listen stream), and no other. With a [`MessageOrigin`], it also records every request and
/// notification the upstream sends on its own in the body, every response with a null or
/// missing id, and every error answer to a request that got no decision (but for
/// [`method_not_found`]), before it is relayed, and withholds one that cannot be recorded.
#[derive(Clone)]
pub(crate) struct Labeller {
    authorizer: Arc<dyn Authorizer>,
    answers: Arc<BodyAnswers>,
    origin: Option<Arc<MessageOrigin>>,
    /// See [`Labeller::dropping_errors_without_id`].
    drop_unmatched: bool,
    /// The places of the message that is labelled ([`Labeller::holding`]).
    held: Option<Held>,
}

impl Labeller {
    /// A labeller for the answers `answers` admits: to the `POST`'s own calls, and to the
    /// calls its body claims (on a `GET` listen stream, those alone).
    pub(crate) fn new(authorizer: Arc<dyn Authorizer>, answers: Arc<BodyAnswers>) -> Self {
        Self {
            authorizer,
            answers,
            origin: None,
            drop_unmatched: false,
            held: None,
        }
    }

    /// The messages labelled have the places `held` in memory: a record that outlasts the answer
    /// keeps them until it is written.
    pub(crate) fn holding(mut self, held: Held) -> Self {
        self.held = Some(held);
        self
    }

    /// Run `record`, the record of a message, with the places of the message.
    async fn in_places<F: Future>(&self, record: F) -> F::Output {
        match self.held.as_ref().and_then(Held::kept) {
            Some(places) => places.hold_message(record).await,
            None => record.await,
        }
    }

    /// Drop the errors with a null or missing id in place of recording and relaying them: for a
    /// body that answers no request (the answer to a `DELETE`, an error answer to a `GET`). The
    /// client reads the status, which stays. Many upstreams put such an error in the body of a
    /// plain `405` to the `GET` of a listen stream, and nothing of it is to taint the run.
    pub(crate) fn dropping_errors_without_id(mut self) -> Self {
        self.drop_unmatched = true;
        self
    }

    /// Record the messages the upstream sends on its own in this body for `origin`.
    pub(crate) fn with_origin(mut self, origin: MessageOrigin) -> Self {
        self.origin = Some(Arc::new(origin));
        self
    }

    /// Is `msg` a message the upstream sent on its own (a string `method`), to be recorded?
    fn is_upstream_message(&self, msg: &Value) -> bool {
        self.origin.is_some() && jsonrpc::method_of(msg).is_some()
    }

    /// Is `msg` a response with a null or missing id ([`answers_nothing`]), to be recorded?
    fn is_unmatched_response(&self, msg: &Value) -> bool {
        self.origin.is_some() && answers_nothing(msg)
    }

    /// Is `msg` an error answer ([`is_error_answer`]) to a request the proxy forwarded without a
    /// decision (a list request, `initialize`, `ping`, ...)? Every response in the body was admitted for one
    /// request, so one that took no call answers such a request.
    fn is_undecided_error(&self, msg: &Value) -> bool {
        self.origin.is_some()
            && jsonrpc::method_of(msg).is_none()
            && !answers_nothing(msg)
            && is_error_answer(msg)
            && !self.matches(msg)
    }

    /// Handle `msg`, an error answer to a request the proxy forwarded without a decision
    /// ([`is_undecided_error`](Self::is_undecided_error)). It is the upstream's text in the
    /// client's hands, and no call's result, so it is recorded as a message the upstream sent
    /// on its own; when that fails, the client gets a `label_error` for its request in its
    /// place. The error [`method_not_found`] names is not recorded: the client gets that code
    /// with the proxy's text.
    async fn label_undecided_error(&self, msg: &mut Value) -> Labelled {
        if let Some(fixed) = method_not_found(msg) {
            *msg = fixed;
            return Labelled::Rewritten;
        }
        let id = id_of(msg);
        if !self.record_message(msg).await {
            return self.disown_sign_in(msg);
        }
        // As for a call the proxy answered itself: the upstream's answer, sent again on a
        // resumed stream, must not pass for it.
        self.answers.spend(Some(&id));
        *msg = attenuo_error(
            id,
            CODE_DENIED,
            REASON_LABEL_ERROR,
            format!("attenuo: denied: {REASON_LABEL_ERROR}"),
            Some(json!({ "reason": REASON_LABEL_ERROR })),
        );
        Labelled::Withheld
    }

    /// Refuse `msg`, a message the upstream sent on its own, when it is a request of a kind
    /// the upstream may not send ([`UpstreamRequests::refuse`]): it becomes `null`, withheld
    /// and not labelled. Returns whether it was.
    async fn refuse_request(&self, msg: &mut Value) -> bool {
        let Some(origin) = &self.origin else {
            return false;
        };
        let Some(kind) = origin.requests.refused_kind(msg) else {
            return false;
        };
        origin.requests.refuse(msg, kind).await;
        *msg = Value::Null;
        true
    }

    /// Is `msg` an error answer asking for URL elicitation that this body's upstream may not
    /// send ([`UpstreamRequests::refuses_url_elicitation`])?
    fn refuses_url_elicitation(&self, msg: &Value) -> bool {
        self.origin
            .as_ref()
            .is_some_and(|o| o.requests.refuses_url_elicitation(msg))
    }

    /// Replace `msg`, an error answer asking for URL elicitation that its upstream may not
    /// send, with the proxy's refusal for its id ([`UpstreamRequests::refuse_url_elicitation`]).
    async fn refuse_url_elicitation(&self, msg: &mut Value) {
        if let Some(origin) = &self.origin {
            *msg = origin.requests.refuse_url_elicitation(msg).await;
        }
    }

    /// Take what reads as the proxy's own answer for a user who has to sign in out of `msg`, an
    /// answer that is relayed ([`UpstreamRequests::disown_sign_in`]).
    fn disown_sign_in(&self, msg: &mut Value) -> Labelled {
        match &self.origin {
            Some(origin) if is_sign_in_lookalike(msg) => {
                origin.requests.disown_sign_in(msg);
                Labelled::Disowned
            }
            _ => Labelled::Kept,
        }
    }

    /// Record `msg`, a request or notification the upstream sent on its own, or a response with
    /// a null or missing id or to a request that got no decision, which has no method and is
    /// recorded under [`attenuo_core::OTHER_METHOD`]. When that fails, `msg` becomes `null`: it
    /// is withheld, never relayed unrecorded. Returns whether it was.
    async fn record_message(&self, msg: &mut Value) -> bool {
        let Some(origin) = &self.origin else {
            return false;
        };
        let method = jsonrpc::method_of(msg).unwrap_or(attenuo_core::OTHER_METHOD);
        if carries_nothing(msg) {
            return false;
        }
        let message = origin.message(method);
        // Lent for the call and put back: the authorizer may read it on another thread, and a
        // copy would cost as much as the message is long.
        let mut slot = message_slot(msg);
        let part = Arc::new(slot.as_deref_mut().map_or(Value::Null, Value::take));
        let now = OffsetDateTime::now_utc();
        let recorded = self.in_places(
            self.authorizer
                .record_upstream_message(&message, &part, now),
        );
        let recorded = recorded.await;
        if let Some(slot) = slot {
            *slot = Arc::unwrap_or_clone(part);
        }
        match recorded {
            Ok(()) => false,
            Err(reason) if reason == attenuo_core::REASON_UPSTREAM_MESSAGES_WITHHELD => {
                // Over the run's budget: the authorizer counts it and logs once a window, so
                // this line stays at debug and the log grows no faster than the budget lets.
                tracing::debug!(
                    server = ?message.server,
                    method = ?message.tool,
                    "upstream message over the run's budget of recorded messages; withheld"
                );
                *msg = Value::Null;
                true
            }
            Err(reason) => {
                // The method is the upstream's: Debug-format it (SR-18). At the upstream's
                // pace while the authorizer fails: bounded per server and window.
                crate::log_window::bounded_error!(
                    crate::log_window::STREAM_LOG
                        .allow(&format!("message_unlabelled\0{}", message.server)),
                    server = ?message.server,
                    method = ?message.tool,
                    reason = ?reason,
                    "upstream message could not be labelled; withheld"
                );
                *msg = Value::Null;
                true
            }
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

    /// The call `msg` was admitted for; with `take`, removed, as its answer is recorded.
    fn claim(&self, msg: &Value, take: bool) -> Option<AwaitedCall> {
        let id = Self::response_id(msg)?;
        self.answers.claimed_call(id, take)
    }

    /// Does `msg` answer a call this labeller looks for?
    fn matches(&self, msg: &Value) -> bool {
        self.claim(msg, false).is_some()
    }

    /// Could any event of this body need labelling? False while the `POST` has no call of its
    /// own, the body claimed none and the labeller records no message the upstream sends on its
    /// own, so its events are relayed without being parsed again.
    fn may_answer(&self) -> bool {
        self.origin.is_some() || self.answers.has_own_calls() || self.answers.any_claimed_call()
    }

    /// Does `body` (a message or a batch) hold a response to a call, a message the upstream
    /// sent on its own, a response with a null or missing id, or an error answer to a request
    /// that got no decision?
    fn answers_any(&self, body: &Value) -> bool {
        let labelled = |m: &Value| {
            self.is_upstream_message(m)
                || self.is_unmatched_response(m)
                || self.matches(m)
                || self.refuses_url_elicitation(m)
                || self.is_undecided_error(m)
                || is_sign_in_lookalike(m)
        };
        match body {
            Value::Array(items) => items.iter().any(labelled),
            other => labelled(other),
        }
    }

    /// Record one message if it answers a call; replace it with a `label_error` denial when
    /// that fails. A message the upstream sent on its own, and a response with a null or
    /// missing id, is recorded as such, and becomes `null` when that fails. So is an error
    /// answer to a request that got no decision
    /// ([`label_undecided_error`](Self::label_undecided_error)). An error answer asking for URL
    /// elicitation that the upstream may not send is replaced by the proxy's refusal, after it is
    /// recorded as the answer of the call it answers, if any. Any other error answer that reads as
    /// the proxy's own for a user who has to sign in is relayed without what makes it so, after it
    /// is recorded. Returns what became of it.
    async fn label_message(&self, msg: &mut Value) -> Labelled {
        if self.is_upstream_message(msg) {
            if self.refuse_request(msg).await {
                return Labelled::Refused;
            }
            if self.record_message(msg).await {
                return Labelled::Withheld;
            }
            return Labelled::Kept;
        }
        let refuse = self.refuses_url_elicitation(msg);
        let Some(pending) = self.claim(msg, true) else {
            if refuse {
                self.refuse_url_elicitation(msg).await;
                return Labelled::Refused;
            }
            if self.is_unmatched_response(msg) {
                if self.drop_unmatched {
                    tracing::debug!("dropped an upstream error with no id that answers no request");
                    *msg = Value::Null;
                    return Labelled::Dropped;
                }
                if self.record_message(msg).await {
                    return Labelled::Withheld;
                }
                return self.disown_sign_in(msg);
            }
            if self.is_undecided_error(msg) {
                return self.label_undecided_error(msg).await;
            }
            return self.disown_sign_in(msg);
        };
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
        // Lent for the call and put back, as in `record_message`.
        let (slot, is_error) = result_slot(msg);
        let part = Arc::new(slot.take());
        let recorded = self.authorizer.record_result(
            &pending.call,
            pending.decision_id,
            &part,
            is_error,
            OffsetDateTime::now_utc(),
        );
        let recorded = self.in_places(recorded).instrument(span.clone()).await;
        *slot = Arc::unwrap_or_clone(part);
        match recorded {
            Ok(()) if refuse => {
                // Recorded as the call's answer, which it is; the client gets the refusal.
                self.refuse_url_elicitation(msg).await;
                Labelled::Refused
            }
            Ok(()) => self.disown_sign_in(msg),
            Err(reason) => {
                span.record("attenuo.reason", reason.as_str());
                // The tool name is the caller's: Debug-format it (SR-18).
                tracing::error!(
                    tool = ?pending.call.tool,
                    decision_id = %pending.decision_id,
                    reason = ?reason,
                    "result could not be labelled; withheld"
                );
                let id = id_of(msg);
                // The proxy answered the call itself: the upstream's answer, sent again on a
                // resumed stream, must not pass for it, nor for a new request with its id.
                self.answers.spend(Some(&id));
                *msg = denied_response(id, &reason, pending.decision_id);
                Labelled::Withheld
            }
        }
    }

    /// Label every message in `body` (a message or a batch), in order. Returns how many were
    /// changed, and of those how many were withheld or replaced because they could not be
    /// labelled. A message withheld leaves a batch; a single one, or a batch with none left,
    /// makes `body` `null`.
    pub(crate) async fn label_value(&self, body: &mut Value) -> Changes {
        let mut changes = Changes::default();
        match body {
            Value::Array(items) => {
                for m in items.iter_mut() {
                    changes.add(self.label_message(m).await);
                }
                if changes.changed > 0 {
                    items.retain(|m| !m.is_null());
                    if items.is_empty() {
                        *body = Value::Null;
                    }
                }
            }
            other => changes.add(self.label_message(other).await),
        }
        changes
    }

    /// Label the events of an SSE chunk that holds whole events. An event whose data answers a
    /// pending call, or holds a message the upstream sent on its own or a response with a null
    /// or missing id, is recorded; if any of its messages had to be replaced or withheld it is
    /// emitted again as one `message` event with the new data (not at all when none is left),
    /// otherwise byte for byte. An event with data the proxy cannot parse is dropped (SR-79).
    /// An event with data has the authorizer's room before it is parsed here
    /// ([`Authorizer::room_to_record`]).
    pub(crate) async fn label_events(&self, chunk: &[u8]) -> Vec<u8> {
        if !self.may_answer() {
            return chunk.to_vec();
        }
        let mut out = Vec::new();
        for event in crate::sse::split_events(chunk) {
            // Before the event is parsed here: see `Authorizer::room_to_record`. An event that names
            // no data (a heartbeat) holds nothing to record and does not wait.
            let room = if event.windows(4).any(|w| w == b"data") {
                self.authorizer.room_to_record().await
            } else {
                None
            };
            match crate::sse::event_json(event) {
                Some(mut v) if self.answers_any(&v) => {
                    let labelled = self.label_value(&mut v);
                    let changes = match room {
                        Some(room) => room.hold(labelled).await,
                        None => labelled.await,
                    };
                    if changes.changed > 0 {
                        if !v.is_null() {
                            out.extend_from_slice(&crate::sse::message_event(&v));
                        }
                    } else {
                        out.extend_from_slice(event);
                    }
                }
                // Data the proxy cannot parse may still be JSON to a client whose parser
                // differs (nesting deeper than `serde_json` allows, for one): it may be an
                // answer, so it is not relayed unlabelled (SR-79).
                None if crate::sse::has_data(event) => {
                    crate::log_window::bounded_warn!(
                        crate::log_window::STREAM_LOG.allow("unparsed_awaited_event"),
                        bytes = event.len(),
                        "upstream SSE event the proxy cannot parse withheld while an answer is awaited"
                    );
                }
                _ => out.extend_from_slice(event),
            }
        }
        out
    }

    /// For a JSON body the proxy withheld whole (ADR-0030), read as `body` when it parses:
    /// nobody gets the answers in it, and the upstream may send them again. The entries those
    /// answers take, and those of the `POST`'s own requests it may answer, are spent; the
    /// `POST`'s other requests are left behind, as their answers may still come in the
    /// session. No id of either is free before its keep time ends.
    pub(crate) fn withhold(&self, body: Option<&Value>) {
        self.answers.withhold(body);
    }

    /// For a stream the proxy cut in the chunk just read: the answers that chunk took are
    /// withheld, and an upstream may send them again on a resumed stream, so their entries are
    /// spent; the `POST`'s own requests not answered yet are left behind, as their answers may
    /// come later in the session. No id of either is free before its keep time ends.
    pub(crate) fn cut(&self) {
        self.answers.spend(None);
        self.answers.leave_own();
    }

    /// Did the `POST` forward an allowed call of its own?
    pub(crate) fn has_own_calls(&self) -> bool {
        self.answers.has_own_calls()
    }

    /// One `label_error` denial per call of the `POST`'s own that nothing answered yet, for
    /// an upstream body the proxy cannot read (JSON that does not parse, a content type that
    /// is neither JSON nor SSE) or that answers none of them. Each denial is that call's
    /// answer, given by the proxy while the upstream may still send the real one: the call's
    /// entry is spent, so its id stays refused for the keep time and an answer that comes
    /// later is dropped. A call whose answer passed already (on the listen stream, say) gets
    /// none. The `POST`'s other requests get no answer here; left behind when the body ends,
    /// as their late answers record nothing.
    pub(crate) fn failure_replies(&self) -> Vec<Value> {
        let now = Instant::now();
        let replies = self
            .answers
            .own_calls
            .iter()
            .filter(|p| self.answers.answer_own(&p.id, now, false) == Some(true))
            .map(|p| denied_response(p.id.clone(), REASON_LABEL_ERROR, p.decision_id))
            .collect();
        self.answers.spend(None);
        replies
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
                Ok(bytes) => {
                    let out = labeller.label_events(&bytes).await;
                    // The answers this chunk took are relayed now.
                    labeller.answers.commit();
                    Ok(Bytes::from(out))
                }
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

    #[test]
    fn a_client_message_is_well_formed_json_rpc_or_refused() {
        for ok in [
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}}),
            json!({"jsonrpc": "2.0", "id": "a", "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": null, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": 1.5, "method": "ping"}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": null, "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "notification/x"}),
            json!({"jsonrpc": "2.0", "id": 1, "result": {}}),
            json!({"jsonrpc": "2.0", "id": null, "error": {"code": -1, "message": "x"}}),
            json!({"jsonrpc": "2.0", "id": 1, "result": null}),
            // Members outside the envelope are not judged here.
            json!({"jsonrpc": "2.0", "id": 1, "method": "ping", "extra": 1}),
        ] {
            assert_eq!(client_envelope_problem(&ok), None, "{ok}");
            assert!(in_envelope(&ok), "{ok}");
        }
        for (bad, why) in [
            (
                json!([{"jsonrpc": "2.0", "method": "ping"}]),
                "a batch inside a batch",
            ),
            (json!("ping"), "a batch member that is not an object"),
            (json!(null), "a batch member that is not an object"),
            (
                json!({"id": 1, "method": "ping"}),
                "`jsonrpc` is not \"2.0\"",
            ),
            (
                json!({"jsonrpc": 2.0, "id": 1, "method": "ping"}),
                "`jsonrpc` is not \"2.0\"",
            ),
            (
                json!({"jsonrpc": "2.0", "id": true, "method": "ping"}),
                "`id` is not a string, a number or null",
            ),
            (
                json!({"jsonrpc": "2.0", "id": [1], "result": {}}),
                "`id` is not a string, a number or null",
            ),
            (
                json!({"jsonrpc": "2.0", "id": 1, "method": "notifications/initialized"}),
                "a notification with an `id`",
            ),
            (
                json!({"jsonrpc": "2.0", "id": "a", "method": "notifications/"}),
                "a notification with an `id`",
            ),
            (
                json!({"jsonrpc": "2.0", "id": 1, "method": 1}),
                "`method` is not a string",
            ),
            (
                json!({"jsonrpc": "2.0", "method": null}),
                "`method` is not a string",
            ),
            (
                json!({"jsonrpc": "2.0", "id": 1, "method": "ping", "result": {}}),
                "a message with a `method` and a `result` or an `error`",
            ),
            (
                json!({"jsonrpc": "2.0", "method": "ping", "error": {}}),
                "a message with a `method` and a `result` or an `error`",
            ),
            (
                json!({"jsonrpc": "2.0"}),
                "a message with no `method` and no `id`",
            ),
            (
                json!({"jsonrpc": "2.0", "result": {}}),
                "a message with no `method` and no `id`",
            ),
            (
                json!({"jsonrpc": "2.0", "id": 1}),
                "a response without exactly one of `result` and `error`",
            ),
            (
                json!({"jsonrpc": "2.0", "id": 1, "result": {}, "error": {}}),
                "a response without exactly one of `result` and `error`",
            ),
        ] {
            assert_eq!(client_envelope_problem(&bad), Some(why), "{bad}");
        }
    }

    /// `p` as the proxy keeps it, made under `chain`.
    fn kept(p: &PendingResult, chain: &DelegationChain) -> AwaitedCall {
        AwaitedCall::new(p, &Arc::new(ChainNames::of(chain)))
    }

    fn labeller(auth: Arc<StaticAuthorizer>) -> Labeller {
        labeller_of(auth, 1)
    }

    /// The labeller of a `POST` with the calls 1 to `calls`.
    fn labeller_of(auth: Arc<StaticAuthorizer>, calls: usize) -> Labeller {
        let chain = test_chain("user:a", "agent:a", [Capability::new("s", "*")]);
        let ids: Vec<Value> = (1..=calls).map(|id| json!(id)).collect();
        let call = |id: &Value| PendingResult {
            id: id.clone(),
            call: ToolCall::new("s", "read", json!({})),
            decision_id: Uuid::nil(),
            origin: None,
        };
        let own = ids.iter().map(|id| kept(&call(id), &chain)).collect();
        Labeller::new(auth, Arc::new(BodyAnswers::post(ids, own, Vec::new())))
    }

    /// `body` as the labeller of `l` gets it: its responses admitted first, as on every path.
    fn admitted(l: &Labeller, mut body: Value) -> Value {
        l.answers.admit_body(&mut body);
        body
    }

    /// What is lent to the authorizer is the part that is read, in each form of a message.
    #[test]
    fn the_slots_are_the_places_of_the_parts() {
        for msg in [
            json!({"id": 1, "result": {"a": 1}}),
            json!({"id": 1, "error": {"code": 1}}),
            json!({"id": 1, "error": {"code": 1}, "params": ["x"]}),
            json!({"id": 1, "result": 1, "error": 2}),
            json!({"id": 1, "result": {}, "method": ["x"]}),
            json!({"method": "notifications/message", "params": {"data": "x"}}),
            json!({"method": "notifications/message"}),
            json!({"method": "notifications/message", "other": "x"}),
            json!("text"),
        ] {
            let (part, is_error) = result_part(&msg);
            assert_eq!(result_slot(&mut msg.clone()), (&mut part.clone(), is_error));
            let slot = message_slot(&mut msg.clone()).map(|s| s.clone());
            assert_eq!(slot.unwrap_or(Value::Null), *message_part(&msg), "{msg}");
        }
    }

    #[test]
    fn result_part_picks_result_or_error() {
        let r = json!({"id": 1, "result": {"a": 1}});
        assert_eq!(result_part(&r), (&json!({"a": 1}), false));
        let e = json!({"id": 1, "error": {"code": 1}});
        assert_eq!(result_part(&e), (&json!({"code": 1}), true));
        let both = json!({"id": 1, "result": 1, "error": 2});
        assert_eq!(result_part(&both).0, &both);
        // Any other member with text of the upstream's: the whole message.
        for (msg, is_error) in [
            (json!({"id": 1, "result": {}, "params": {"t": "x"}}), false),
            (json!({"id": 1, "result": {}, "method": ["x"]}), false),
            (
                json!({"id": 1, "error": {"code": 1}, "params": ["x"]}),
                true,
            ),
        ] {
            assert_eq!(result_part(&msg), (&msg, is_error));
        }
    }

    #[tokio::test]
    async fn responses_are_recorded_and_failures_withheld() {
        let auth = Arc::new(StaticAuthorizer::new());
        let l = labeller(auth.clone());
        // A batch: the response to id 1, one to id 1.0 (not the same id), a notification
        // and an unrelated id.
        let mut body = admitted(
            &l,
            json!([
                {"jsonrpc": "2.0", "id": 1, "result": {"content": []}},
                {"jsonrpc": "2.0", "id": 1.0, "result": {"content": []}},
                {"jsonrpc": "2.0", "method": "notifications/progress"},
                {"jsonrpc": "2.0", "id": 9, "result": {}},
            ]),
        );
        assert_eq!(l.label_value(&mut body).await.changed, 0);
        assert_eq!(auth.recorded_results().len(), 1);

        auth.fail_results(true);
        let l = labeller(auth.clone());
        let mut msg = admitted(
            &l,
            json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -1, "message": "x"}}),
        );
        assert_eq!(l.label_value(&mut msg).await.withheld, 1);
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
        let mut msg = admitted(
            &l,
            json!({"jsonrpc": "2.0", "id": 1, "method": null, "result": {"content": []}}),
        );
        l.label_value(&mut msg).await;
        assert_eq!(auth.recorded_results().len(), 1, "recorded and labelled");

        auth.fail_results(true);
        let l = labeller(auth.clone());
        let mut msg = admitted(
            &l,
            json!({"jsonrpc": "2.0", "id": 1, "method": 7, "result": {"content": []}}),
        );
        assert_eq!(
            l.label_value(&mut msg).await.withheld,
            1,
            "withheld when the label fails"
        );
        assert_eq!(msg["error"]["data"]["reason"], REASON_LABEL_ERROR);
    }

    /// A message of a stream waits for the authorizer's room before it is parsed here and before
    /// more is read from the upstream, has it while it is recorded, and is not recorded when
    /// its client goes before. What holds no data does not wait.
    #[tokio::test]
    async fn a_message_waits_for_room_at_its_stream() {
        use futures_util::{FutureExt as _, StreamExt as _};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Semaphore;

        let answer = |n: usize| json!({"jsonrpc": "2.0", "id": n, "result": {}});
        let message = |n| Bytes::from(crate::sse::message_event(&answer(n)));
        let places = Arc::new(Semaphore::new(0));
        let auth = Arc::new(StaticAuthorizer::new().with_room(Arc::clone(&places)));
        let read = Arc::new(AtomicUsize::new(0));
        let chunks = [
            Bytes::from_static(b": still here\n\n"),
            message(1),
            message(2),
            Bytes::from_static(b"data: {not json\n\n"),
            Bytes::from_static(b": still here\n\n"),
        ];
        let count = Arc::clone(&read);
        let upstream = futures_util::stream::iter(chunks.clone()).map(move |c| {
            count.fetch_add(1, Ordering::SeqCst);
            Ok(c)
        });
        let l = labeller_of(auth.clone(), 3);
        for n in [1, 2] {
            admitted(&l, answer(n));
        }
        let mut relayed = Box::pin(label_stream(upstream, l));
        let beat = relayed.next().now_or_never().expect("no wait");
        assert_eq!(beat.unwrap().unwrap(), chunks[0]);
        for (n, chunk) in [(1, &chunks[1]), (2, &chunks[2])] {
            assert!(relayed.next().now_or_never().is_none(), "{n} waits");
            assert_eq!(read.load(Ordering::SeqCst), n + 1, "nothing more is read");
            assert_eq!(auth.recorded_results().len(), n - 1);
            places.add_permits(1);
            let out = relayed.next().now_or_never().expect("there is room");
            assert_eq!(out.unwrap().unwrap(), *chunk);
            assert_eq!(auth.recorded_results().len(), n);
            assert_eq!(places.available_permits(), 1, "the room is free again");
            places.forget_permits(1);
        }
        assert_eq!(auth.rooms_held(), [true, true]);
        // What cannot be parsed waits too: nobody has tried yet.
        assert!(relayed.next().now_or_never().is_none());
        // The client goes.
        drop(relayed);
        places.add_permits(1);
        assert_eq!(read.load(Ordering::SeqCst), 4);
        assert_eq!(auth.recorded_results().len(), 2);
    }

    #[tokio::test]
    async fn sse_events_are_labelled_one_by_one() {
        let auth = Arc::new(StaticAuthorizer::new());
        let l = labeller(auth.clone());
        let chunk = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n\
id: 4\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n";
        let answer = json!({"jsonrpc": "2.0", "id": 1, "result": {}});
        admitted(&l, answer.clone());
        let out = l.label_events(chunk).await;
        assert_eq!(out, chunk.to_vec(), "recorded events pass byte for byte");
        assert_eq!(auth.recorded_results().len(), 1);

        auth.fail_results(true);
        let l = labeller(auth.clone());
        admitted(&l, answer);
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

    fn taken_call(t: Option<Taken>) -> Option<AwaitedCall> {
        match t {
            Some(Taken::Call(p)) => Some(*p),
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
        let first = awaited.lock().sessions[&scope.key].entries[&id_key(&json!("b"))].owner;
        let newer = pending(json!("b"));
        awaited.remember(&scope, &c, std::slice::from_ref(&newer), now);
        assert_eq!(awaited.len(), 1);
        let got = taken_call(awaited.take_own(&scope, &json!("b"), first, now)).unwrap();
        assert_ne!(got.decision_id, newer.decision_id);
        assert!(!awaited.any_call_in(&scope));
        // While its `POST` is open it never expires; left behind, it is gone past its keep
        // time, counted from when it was left.
        let owner = awaited.remember(&scope, &c, &[pending(json!(2))], now);
        let later = now + AWAITED_RESULT_TTL + Duration::from_secs(1);
        assert!(awaited.awaits(&scope, &json!(2), later));
        awaited.leave(&scope, owner, later);
        assert!(awaited.awaits(&scope, &json!(2), later + AWAITED_RESULT_TTL / 2));
        let past = later + AWAITED_RESULT_TTL + Duration::from_secs(1);
        assert!(!awaited.awaits(&scope, &json!(2), past));
        assert!(awaited.take_any(&scope, &json!(2), past).is_none());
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
        // One POST sends at most MAX_AWAITED_RESULTS_PER_SESSION requests, and one agent
        // awaits at most MAX_AWAITED_RESULTS_PER_AGENT in a session: the rest is refused.
        let many: Vec<_> = (0..=MAX_AWAITED_RESULTS_PER_SESSION)
            .map(|i| json!(format!("m{i}")))
            .collect();
        let r = awaited.reserve(&sess2, &many, now);
        // The agent awaits 5 there already.
        let per_agent = MAX_AWAITED_RESULTS_PER_AGENT - 1;
        assert!(r.ids[..per_agent].iter().all(Result::is_ok));
        assert!(r.ids[per_agent..MAX_AWAITED_RESULTS_PER_SESSION]
            .iter()
            .all(|v| *v == Err(IdRefused::Full)));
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
            // In a session one agent awaits at most its share; the rest of the first `per`
            // is refused for that, not as one too many.
            let ok = if scope.shared() {
                MAX_AWAITED_RESULTS_PER_AGENT
            } else {
                per
            };
            assert!(r.ids[..ok].iter().all(Result::is_ok));
            assert!(r.ids[ok..per].iter().all(|v| *v == Err(IdRefused::Full)));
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
                BodyAnswers::post(vec![json!(7)], Vec::new(), Vec::new())
                    .held(held(&awaited, scope, *o))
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
            calls: &[],
            lists: &[],
            others: &[json!(2.0), json!(3)],
        };
        awaited.settle(&other_agent, r.owner, forwarded);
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
                calls: &[kept(&pending(json!(2)), &c)],
                lists: &[],
                others: &[],
            },
        );
        sent.sending();
        drop(sent);
        assert!(awaited.awaits(&scope, &json!(2), now), "left behind");
        assert!(
            awaited.lock().sessions[&scope.key].entries[&id_key(&json!(2))]
                .expires
                .is_some()
        );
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
        let wrong = BodyAnswers::post(vec![json!(1)], Vec::new(), Vec::new())
            .held(held(&awaited, &scope, b));
        assert!(!wrong.admit(&r(json!(1))));
        assert!(awaited.awaits(&scope, &json!(1), now));
        // The listen stream takes id 2 first: the POST body's answer to it is dropped.
        let listen = BodyAnswers::listen(awaited.clone(), scope.clone());
        assert!(listen.admit(&r(json!(2))));
        let own_b = BodyAnswers::post(vec![json!(2)], Vec::new(), Vec::new())
            .held(held(&awaited, &scope, b));
        assert!(!own_b.admit(&r(json!(2))), "two answers to one id");
        let own_a = BodyAnswers::post(vec![json!(1)], Vec::new(), Vec::new())
            .held(held(&awaited, &scope, a));
        assert!(own_a.admit(&r(json!(1))));
        assert!(!listen.admit(&r(json!(1))), "two answers to one id");
        // Each relayed what it took.
        listen.commit();
        own_a.commit();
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
                        let admitted =
                            answers.admit(&json!({"jsonrpc": "2.0", "id": id, "result": {}}));
                        answers.commit();
                        admitted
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
        let answers = BodyAnswers::post(vec![json!(5)], Vec::new(), Vec::new())
            .held(held(&awaited, &scope, owner));
        let r = |id: Value| json!({"jsonrpc": "2.0", "id": id, "result": {}});
        // Not responses: pass.
        assert!(answers.admit(&json!({"jsonrpc": "2.0", "method": "notifications/progress"})));
        assert!(
            answers.admit(&json!({"jsonrpc": "2.0", "id": 7, "method": "sampling/createMessage"}))
        );
        // Off the envelope: dropped.
        assert!(!answers.admit(&json!("text")));
        assert!(!answers.admit(&json!({"jsonrpc": "2.0", "params": {}})));
        assert!(!answers.admit(&json!({"jsonrpc": "2.0", "method": 5})));
        assert!(!answers.admit(&json!({"jsonrpc": "1.0", "method": "notifications/progress"})));
        assert!(!answers.admit(&json!({"jsonrpc": "2.0", "id": [1], "method": "ping"})));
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
        let alone = BodyAnswers::post(vec![json!(1)], Vec::new(), Vec::new());
        awaited.remember_requests(&scope, &[json!(2)], now);
        assert!(!alone.admit(&r(json!(2))));
        assert!(alone.admit(&r(json!(1))));
    }

    /// The number of upstreams the scopes of [`scope_of`] spread over.
    const UPSTREAMS: usize = MAX_AWAITED_RESULTS / MAX_AWAITED_RESULTS_PER_UPSTREAM;

    /// A scope at upstream `server` of run `run`, session `session` and agent `agent`.
    fn scope_at(server: &str, run: usize, session: usize, agent: usize) -> ResultScope {
        ResultScope {
            key: SessionKey {
                server: server.to_owned(),
                session: Some(format!("s{session}")),
                run: Some(format!("r{run}")),
            },
            agent: Some(format!("a{agent}")),
        }
    }

    /// A scope of run `run`, session `session` and agent `agent`, at upstream `run` modulo
    /// [`UPSTREAMS`], so runs fill the upstreams evenly.
    fn scope_of(run: usize, session: usize, agent: usize) -> ResultScope {
        scope_at(&format!("u{}", run % UPSTREAMS), run, session, agent)
    }

    /// Have runs `runs` each await as many requests as they may: four sessions of two agents
    /// at their share. The owners, with their scopes.
    fn fill(
        awaited: &AwaitedResults,
        runs: std::ops::Range<usize>,
        now: Instant,
    ) -> Vec<(ResultScope, u64)> {
        let mut owners = Vec::new();
        for run in runs {
            for session in 0..4 {
                for agent in 0..2 {
                    let scope = scope_of(run, session, agent);
                    let ids: Vec<Value> = (0..MAX_AWAITED_RESULTS_PER_AGENT)
                        .map(|i| json!(format!("{agent}-{i}")))
                        .collect();
                    owners.push((scope.clone(), awaited.reserve(&scope, &ids, now).owner));
                }
            }
        }
        owners
    }

    /// A call whose `POST` is open, or left behind within its keep time, is never dropped to
    /// make room: a request past a bound is refused instead. One agent awaits at most its
    /// share of a session, so it cannot lock its siblings out. A spare entry (left behind,
    /// waiting for no call) gives up its place, oldest first, and its id may be reserved
    /// again.
    #[test]
    fn held_entries_are_never_dropped_to_make_room() {
        let awaited = AwaitedResults::new();
        let c = chain();
        let now = Instant::now();
        let parent = ResultScope::new("s", Some("sess"), &c);
        let mut sibling = parent.clone();
        sibling.agent = Some("lease-sibling".to_owned());
        // A call in flight, then a flood from the same agent: the flood gets the agent's
        // share less the call, and the call stays.
        let call = awaited.remember(&parent, &c, &[pending(json!(7))], now);
        let flood: Vec<Value> = (0..MAX_AWAITED_RESULTS_PER_SESSION)
            .map(|i| json!(format!("f{i}")))
            .collect();
        let r = awaited.reserve(&parent, &flood, now);
        let share = MAX_AWAITED_RESULTS_PER_AGENT - 1;
        assert!(r.ids[..share].iter().all(Result::is_ok));
        assert!(r.ids[share..].iter().all(|v| *v == Err(IdRefused::Full)));
        assert!(awaited.awaits(&parent, &json!(7), now));
        for scope in [&parent, &sibling] {
            assert_eq!(
                awaited.reserve(scope, &[json!(7)], now).ids,
                vec![Err(IdRefused::InUse)]
            );
        }
        // The sibling still has its own share of the session.
        let theirs: Vec<Value> = (0..MAX_AWAITED_RESULTS_PER_AGENT)
            .map(|i| json!(format!("s{i}")))
            .collect();
        let sib = awaited.reserve(&sibling, &theirs, now);
        assert!(sib.ids.iter().all(Result::is_ok), "{:?}", sib.ids);
        assert_eq!(
            awaited.reserve(&sibling, &[json!("one-more")], now).ids,
            vec![Err(IdRefused::Full)]
        );
        // Left behind, the call is still held until its keep time ends, so the parent is
        // still at its share; the flood's entries wait for no call and are spare.
        awaited.leave(&parent, call, now);
        awaited.leave(&parent, r.owner, now);
        let soon = now + AWAITED_RESULT_TTL / 2;
        assert!(awaited.awaits(&parent, &json!(7), soon));
        assert_eq!(
            awaited.reserve(&parent, &[json!(7)], soon).ids,
            vec![Err(IdRefused::InUse)]
        );
        // The session keeps 256 entries: each new one drops the oldest spare entry. The
        // sibling's open entries and the call are never among them.
        let fresh: Vec<Value> = (0..3).map(|i| json!(format!("n{i}"))).collect();
        let n = awaited.reserve(&parent, &fresh, soon);
        assert!(n.ids.iter().all(Result::is_ok), "{:?}", n.ids);
        for gone in ["f0", "f1", "f2"] {
            assert!(!awaited.awaits(&parent, &json!(gone), soon), "{gone}");
        }
        assert!(awaited.awaits(&parent, &json!("f3"), soon));
        assert!(awaited.awaits(&sibling, &json!("s0"), soon));
        assert!(awaited.awaits(&parent, &json!(7), soon));
        // An id dropped to make room may be reserved again, by any agent of the run.
        awaited.release(&parent, n.owner);
        assert_eq!(
            awaited.reserve(&sibling, &[json!("f0")], soon).ids,
            vec![Err(IdRefused::Full)],
            "the sibling is at its share"
        );
        assert_eq!(
            awaited.reserve(&parent, &[json!("f0")], soon).ids,
            vec![Ok(())]
        );
        // Past its keep time the call is gone and its id free again.
        let past = now + AWAITED_RESULT_TTL + Duration::from_secs(1);
        assert!(!awaited.awaits(&parent, &json!(7), past));
        assert_eq!(
            awaited.reserve(&parent, &[json!(7)], past).ids,
            vec![Ok(())]
        );
    }

    /// One run awaits at most MAX_AWAITED_RESULTS_PER_RUN over all its sessions, and one
    /// upstream at most MAX_AWAITED_RESULTS_PER_UPSTREAM over its runs, so every upstream at its
    /// share is needed to fill the map. A full map refuses a new request rather than drop
    /// another run's open or call entries (SR-86); only spare entries give up their place, the
    /// run's own first.
    #[test]
    fn a_full_map_refuses_and_drops_only_spare_entries_sr86() {
        let awaited = AwaitedResults::new();
        let now = Instant::now();
        let victim = test_chain("user:v", "agent:v", [Capability::new("s", "*")]);
        let victim_scope = ResultScope::new("s", Some("victim"), &victim);
        awaited.remember(&victim_scope, &victim, &[pending(json!(1))], now);
        let ping = awaited.reserve(&victim_scope, &[json!("ping")], now).owner;
        awaited.leave(&victim_scope, ping, now);
        // One run alone stops at its bound, over any number of sessions.
        let flood = fill(&awaited, 0..1, now);
        assert_eq!(
            flood.len() * MAX_AWAITED_RESULTS_PER_AGENT,
            MAX_AWAITED_RESULTS_PER_RUN
        );
        assert_eq!(
            awaited.reserve(&scope_of(0, 9, 2), &[json!("x")], now).ids,
            vec![Err(IdRefused::Full)]
        );
        // Every upstream at its share fills the map; then a request to another upstream is
        // refused, and the victim keeps its call.
        let runs = MAX_AWAITED_RESULTS / MAX_AWAITED_RESULTS_PER_RUN;
        let mut owners = fill(&awaited, 1..runs, now);
        owners.extend(flood);
        assert_eq!(awaited.lock().tally.held, MAX_AWAITED_RESULTS);
        let fresh = scope_at("fresh", 99, 0, 0);
        assert_eq!(
            awaited.reserve(&fresh, &[json!("x")], now).ids,
            vec![Err(IdRefused::Full)]
        );
        // The victim's call stayed; its spare ping gave its place to an open entry.
        assert!(awaited.awaits(&victim_scope, &json!(1), now));
        assert!(!awaited.awaits(&victim_scope, &json!("ping"), now));
        // Their requests end without answers: spare now. A new run takes the place of the
        // oldest spare entry, the flooding run's; a run with spare entries of its own drops its
        // own oldest instead.
        for (scope, owner) in &owners {
            awaited.leave(scope, *owner, now);
        }
        assert_eq!(
            awaited.reserve(&fresh, &[json!("x")], now).ids,
            vec![Ok(())]
        );
        assert!(!awaited.awaits(&scope_of(0, 0, 0), &json!("0-0"), now));
        assert!(awaited.awaits(&scope_of(0, 0, 0), &json!("0-1"), now));
        // In a session of the last run that is not full, so only the map is.
        let last = runs - 1;
        assert_eq!(
            awaited
                .reserve(&scope_of(last, 4, 0), &[json!("y")], now)
                .ids,
            vec![Ok(())]
        );
        assert!(!awaited.awaits(&scope_of(last, 0, 0), &json!("0-0"), now));
        assert!(awaited.awaits(&scope_of(0, 0, 0), &json!("0-1"), now));
        assert!(awaited.awaits(&victim_scope, &json!(1), now));
        assert_eq!(awaited.len(), MAX_AWAITED_RESULTS);
    }

    /// One upstream holds at most MAX_AWAITED_RESULTS_PER_UPSTREAM: an upstream that takes
    /// requests and never answers them fills its own share, never another upstream's, and
    /// requests to every other upstream still pass.
    #[test]
    fn a_full_upstream_refuses_and_others_still_pass() {
        let awaited = AwaitedResults::new();
        let now = Instant::now();
        // Runs 0, 4, 8, ... all go to upstream `u0`.
        let per = MAX_AWAITED_RESULTS_PER_UPSTREAM / MAX_AWAITED_RESULTS_PER_RUN;
        let mut owners = Vec::new();
        for k in 0..per {
            owners.extend(fill(&awaited, k * UPSTREAMS..k * UPSTREAMS + 1, now));
        }
        assert_eq!(awaited.lock().tally.held, MAX_AWAITED_RESULTS_PER_UPSTREAM);
        // A new run at that upstream is refused, though it and the map have room.
        let next = per * UPSTREAMS;
        assert_eq!(scope_of(next, 0, 0).key.server, "u0");
        assert_eq!(
            awaited
                .reserve(&scope_of(next, 0, 0), &[json!("x")], now)
                .ids,
            vec![Err(IdRefused::Full)]
        );
        // Every other upstream takes requests, from a new run or from one at the full one.
        for scope in [scope_of(1, 0, 0), scope_of(2, 0, 0), scope_of(3, 0, 0)] {
            assert_ne!(scope.key.server, "u0");
            let r = awaited.reserve(&scope, &[json!("x")], now);
            assert_eq!(r.ids, vec![Ok(())], "{:?}", scope.key);
            awaited.release(&scope, r.owner);
        }
        // Once its requests end without answers (no call among them), the upstream has room.
        for (scope, owner) in &owners {
            awaited.leave(scope, *owner, now);
        }
        assert_eq!(
            awaited
                .reserve(&scope_of(next, 0, 0), &[json!("x")], now)
                .ids,
            vec![Ok(())]
        );
    }

    /// One agent holds at most MAX_AWAITED_RESULTS_PER_AGENT_IN_RUN over all the sessions of
    /// its run, so its parent and siblings always have room in the run.
    #[test]
    fn an_agent_never_locks_its_run_out() {
        let awaited = AwaitedResults::new();
        let now = Instant::now();
        let sessions = MAX_AWAITED_RESULTS_PER_AGENT_IN_RUN / MAX_AWAITED_RESULTS_PER_AGENT;
        for session in 0..sessions {
            let ids: Vec<Value> = (0..MAX_AWAITED_RESULTS_PER_AGENT)
                .map(|i| json!(format!("{session}-{i}")))
                .collect();
            let r = awaited.reserve(&scope_of(0, session, 0), &ids, now);
            assert!(r.ids.iter().all(Result::is_ok));
        }
        // One more session: refused for the agent, though the session and the run have room.
        assert_eq!(
            awaited
                .reserve(&scope_of(0, sessions, 0), &[json!("x")], now)
                .ids,
            vec![Err(IdRefused::Full)]
        );
        // A sibling (or the parent) has the rest of the run, in those sessions or others.
        for session in 0..sessions {
            let ids: Vec<Value> = (0..MAX_AWAITED_RESULTS_PER_AGENT)
                .map(|i| json!(format!("b{session}-{i}")))
                .collect();
            let r = awaited.reserve(&scope_of(0, sessions + session, 1), &ids, now);
            assert!(r.ids.iter().all(Result::is_ok), "{session}");
        }
        // Then the run is at its bound.
        assert_eq!(
            awaited.reserve(&scope_of(0, 99, 2), &[json!("z")], now).ids,
            vec![Err(IdRefused::Full)]
        );
    }

    /// A request the proxy refuses before it is reserved (a call whose chain names too much
    /// to keep) gets that refusal and no entry; the others of its `POST` are reserved as ever.
    #[test]
    fn a_request_refused_beforehand_takes_no_entry() {
        let awaited = AwaitedResults::new();
        let now = Instant::now();
        let a = scope_of(0, 0, 0);
        let r = awaited.reserve_with(
            &a,
            &[json!(1), json!(2), json!(3)],
            &[None, Some(IdRefused::ChainTooLong)],
            now,
        );
        assert_eq!(r.ids, vec![Ok(()), Err(IdRefused::ChainTooLong), Ok(())]);
        assert_eq!(awaited.len(), 2);
        // Its id is free: the next request with it, not refused beforehand, is reserved.
        assert_eq!(awaited.reserve(&a, &[json!(2)], now).ids, vec![Ok(())]);
        // An id that is no id is refused as such first.
        let r = awaited.reserve_with(&a, &[json!(null)], &[Some(IdRefused::ChainTooLong)], now);
        assert_eq!(r.ids, vec![Err(IdRefused::NotAnId)]);
    }

    /// An id that is neither a string nor a number is refused, with a session or without.
    #[test]
    fn an_id_is_a_string_or_a_number() {
        let awaited = AwaitedResults::new();
        let c = chain();
        let now = Instant::now();
        for scope in [
            ResultScope::new("s", Some("sess"), &c),
            ResultScope::new("s", None, &c),
        ] {
            let r = awaited.reserve(
                &scope,
                &[
                    json!([1]),
                    json!(true),
                    json!({"a": 1}),
                    json!(null),
                    json!("ok"),
                    json!(2.5),
                ],
                now,
            );
            assert_eq!(
                r.ids,
                vec![
                    Err(IdRefused::NotAnId),
                    Err(IdRefused::NotAnId),
                    Err(IdRefused::NotAnId),
                    Err(IdRefused::NotAnId),
                    Ok(()),
                    Ok(())
                ]
            );
        }
    }

    /// An answer a body takes stays held, spent and open, until the body relays it; then its id
    /// is free. Withheld, its entry is spent: its id is refused and an answer to it (a replay
    /// on a resumed stream, say) is dropped until its keep time ends. A body dropped before it
    /// relayed what it took spends it too.
    #[test]
    fn a_withheld_answer_spends_its_entry() {
        let awaited = Arc::new(AwaitedResults::new());
        let c = chain();
        let scope = ResultScope::new("s", Some("sess"), &c);
        let now = Instant::now();
        let r = |id: Value| json!({"jsonrpc": "2.0", "id": id, "result": {}});
        awaited.remember(&scope, &c, &[pending(json!(1)), pending(json!(2))], now);
        let listen = BodyAnswers::listen(awaited.clone(), scope.clone());
        assert!(listen.admit(&r(json!(1))));
        // Taken, not relayed yet: the id is not free, and nothing takes it again.
        assert_eq!(
            awaited.reserve(&scope, &[json!(1)], now).ids,
            vec![Err(IdRefused::InUse)]
        );
        assert!(!listen.admit(&r(json!(1))));
        listen.commit();
        assert!(!awaited.spent(&scope, &json!(1), now));
        let again = awaited.reserve(&scope, &[json!(1)], now);
        assert_eq!(again.ids, vec![Ok(())]);
        awaited.release(&scope, again.owner);
        // Withheld: spent for the keep time.
        assert!(listen.admit(&r(json!(2))));
        listen.spend(None);
        listen.commit();
        let soon = Instant::now() + AWAITED_RESULT_TTL / 2;
        assert!(awaited.spent(&scope, &json!(2), soon));
        assert_eq!(
            awaited.reserve(&scope, &[json!(2)], soon).ids,
            vec![Err(IdRefused::InUse)]
        );
        assert!(!listen.admit(&r(json!(2))), "a replay is dropped");
        let past = Instant::now() + AWAITED_RESULT_TTL + Duration::from_secs(1);
        assert_eq!(awaited.reserve(&scope, &[json!(2)], past).ids, vec![Ok(())]);
        // Dropped before it relayed what it took.
        awaited.remember(&scope, &c, &[pending(json!(3))], now);
        let body = BodyAnswers::listen(awaited.clone(), scope.clone());
        assert!(body.admit(&r(json!(3))));
        drop(body);
        assert!(awaited.spent(&scope, &json!(3), soon));
    }

    /// The proxy answers a call itself with `label_error` (a body it cannot read, or a result
    /// it could not record) while the upstream may still send the real answer: the call's
    /// entry is spent, so its id stays refused and that answer is dropped when it comes.
    #[tokio::test]
    async fn a_label_error_reply_spends_the_call() {
        let auth = Arc::new(StaticAuthorizer::new());
        let awaited = Arc::new(AwaitedResults::new());
        let c = chain();
        let scope = ResultScope::new("s", Some("sess"), &c);
        let now = Instant::now();
        let msg = |id: Value| json!({"jsonrpc": "2.0", "id": id, "result": {}});
        // A body the proxy cannot read.
        let call = pending(json!(1));
        let owner = awaited.remember(&scope, &c, std::slice::from_ref(&call), now);
        let answers = Arc::new(
            BodyAnswers::post(vec![json!(1)], vec![kept(&call, &c)], Vec::new())
                .held(held(&awaited, &scope, owner)),
        );
        let l = Labeller::new(auth.clone(), answers.clone());
        let replies = l.failure_replies();
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0]["error"]["data"]["reason"], REASON_LABEL_ERROR);
        drop((l, answers));
        assert_eq!(
            awaited.reserve(&scope, &[json!(1)], now).ids,
            vec![Err(IdRefused::InUse)]
        );
        let listen = Arc::new(BodyAnswers::listen(awaited.clone(), scope.clone()));
        assert!(!listen.admit(&msg(json!(1))), "the real answer, late");
        // A result that could not be recorded on a stream, replaced by `label_error`.
        auth.fail_results(true);
        awaited.remember(&scope, &c, &[pending(json!(2))], now);
        let stream = Labeller::new(auth.clone(), listen.clone());
        assert!(listen.admit(&msg(json!(2))));
        let chunk = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n\n";
        let out = String::from_utf8(stream.label_events(chunk).await).unwrap();
        assert!(out.contains("label_error"), "{out}");
        listen.commit();
        assert!(awaited.spent(&scope, &json!(2), now));
        assert!(!listen.admit(&msg(json!(2))), "the answer, replayed");
    }

    /// An entry an answer took stays spent whatever its `POST` does: released (the request
    /// counts as never sent) or withheld unread, the `POST` leaves it to the body that read the
    /// answer, which relays it or withholds it. Its other entries are released or spent.
    #[test]
    fn a_spent_entry_is_never_released() {
        let awaited = Arc::new(AwaitedResults::new());
        let c = chain();
        let scope = ResultScope::new("s", Some("sess"), &c);
        let now = Instant::now();
        let answer = |id: i64| json!({"jsonrpc": "2.0", "id": id, "result": {}});
        for withheld in [false, true] {
            let owner = awaited.remember(&scope, &c, &[pending(json!(1)), pending(json!(2))], now);
            let listen = BodyAnswers::listen(awaited.clone(), scope.clone());
            assert!(listen.admit(&answer(1)), "taken on the listen stream");
            if withheld {
                let own = BodyAnswers::post(vec![json!(1), json!(2)], Vec::new(), Vec::new())
                    .held(held(&awaited, &scope, owner));
                own.withhold(None);
                assert!(
                    awaited.spent(&scope, &json!(2), now),
                    "its own, unanswered: spent"
                );
            } else {
                Hold::new(awaited.clone(), scope.clone(), owner).release();
                assert!(!awaited.awaits(&scope, &json!(2), now), "its own: released");
                assert_eq!(awaited.reserve(&scope, &[json!(2)], now).ids, vec![Ok(())]);
            }
            assert_eq!(
                awaited.reserve(&scope, &[json!(1)], now).ids,
                vec![Err(IdRefused::InUse)],
                "the entry the listen stream took stays"
            );
            listen.commit();
            assert_eq!(awaited.reserve(&scope, &[json!(1)], now).ids, vec![Ok(())]);
            // Start the next round on an empty map.
            let fresh = AwaitedInner::new(AWAITED_RESULT_TTL);
            *awaited.lock() = fresh;
        }
    }

    /// A chain whose names take exactly [`MAX_AWAITED_CHAIN_BYTES`] as JSON may be kept; one
    /// byte more may not.
    #[test]
    fn chain_names_are_kept_up_to_their_bound() {
        let names = |pad: usize| {
            let user = format!("user:{}", "u".repeat(pad));
            ChainNames::of(&test_chain(&user, "agent:a", [Capability::new("s", "*")]))
        };
        let base = json_len(&names(0));
        let at = names(MAX_AWAITED_CHAIN_BYTES - base);
        assert_eq!(json_len(&at), MAX_AWAITED_CHAIN_BYTES);
        assert!(!chain_names_too_long(&at));
        let over = names(MAX_AWAITED_CHAIN_BYTES - base + 1);
        assert_eq!(json_len(&over), MAX_AWAITED_CHAIN_BYTES + 1);
        assert!(chain_names_too_long(&over));
    }

    /// An entry another body took is not left behind with its `POST`: it stays held until
    /// that body commits or spends it, however long the keep time has run.
    #[test]
    fn a_taken_entry_does_not_expire_with_its_post() {
        let awaited = Arc::new(AwaitedResults::new());
        let c = chain();
        let scope = ResultScope::new("s", Some("sess"), &c);
        let now = Instant::now();
        let owner = awaited.remember(&scope, &c, &[pending(json!(1))], now);
        let listen = BodyAnswers::listen(awaited.clone(), scope.clone());
        assert!(listen.admit(&json!({"jsonrpc": "2.0", "id": 1, "result": {}})));
        awaited.leave(&scope, owner, now);
        let later = now + AWAITED_RESULT_TTL + Duration::from_secs(1);
        assert_eq!(
            awaited.reserve(&scope, &[json!(1)], later).ids,
            vec![Err(IdRefused::InUse)],
            "held for the body that took it"
        );
        listen.commit();
        assert_eq!(
            awaited.reserve(&scope, &[json!(1)], later).ids,
            vec![Ok(())]
        );
    }

    /// The keep time is held within its range, so it is never zero and never overflows.
    #[test]
    fn the_keep_time_is_held_within_its_range() {
        let c = chain();
        let scope = ResultScope::new("s", Some("sess"), &c);
        for (asked, used) in [
            (Duration::ZERO, MIN_AWAITED_KEEP),
            (MAX_AWAITED_KEEP * 2, MAX_AWAITED_KEEP),
            (Duration::MAX, MAX_AWAITED_KEEP),
            (AWAITED_RESULT_TTL, AWAITED_RESULT_TTL),
        ] {
            assert_eq!(clamp_keep(asked), used);
            let config = crate::ProxyConfig::new(([127, 0, 0, 1], 0).into(), Vec::new())
                .with_awaited_keep(asked);
            assert_eq!(config.awaited_keep, used);
            let awaited = AwaitedResults::with_keep(asked);
            assert_eq!(awaited.lock().keep, used);
            let now = Instant::now();
            let owner = awaited.remember(&scope, &c, &[pending(json!(1))], now);
            awaited.leave(&scope, owner, now);
            assert!(awaited.awaits(&scope, &json!(1), now + used - Duration::from_millis(1)));
            assert!(!awaited.awaits(&scope, &json!(1), now + used));
        }
    }

    /// A call is kept as the record of its answer names it: its names, its flags and the
    /// digest of its arguments, never the arguments, so its entry is small whatever the call
    /// sent.
    #[test]
    fn a_kept_call_holds_what_its_record_needs_and_no_arguments() {
        let big = "x".repeat(1 << 20);
        let args = json!({"f": 0.1, "big": big, "a": [1.5, {"x": null}]});
        let p = PendingResult {
            id: json!("id-1"),
            call: ToolCall::new("s", "t", args)
                .with_session("tag")
                .with_dpop_bound(true)
                .with_upstream_credential(Some("bearer")),
            decision_id: Uuid::new_v4(),
            origin: None,
        };
        let c = chain();
        let kept = kept(&p, &c);
        assert_eq!(kept.call, ResultCall::of(&c, &p.call));
        assert_eq!(kept.call.arguments_digest, p.call.arguments_digest());
        assert_eq!(kept.call.session_id.as_deref(), Some("tag"));
        assert!(kept.call.dpop_bound);
        assert_eq!((&kept.id, kept.decision_id), (&p.id, p.decision_id));
        let size = json_len(&*kept.call.chain)
            + kept.call.server.len()
            + kept.call.tool.len()
            + kept.call.arguments_digest.len();
        assert!(size < 1024, "{size} bytes kept for a call of a MiB");
    }

    /// A reservation does a few steps per id, not work for the map: no step walks every entry
    /// or every session. Expired entries are dropped each once, in the order they end: two for
    /// each id reserved, and all of them before a refusal, so a request is refused only for
    /// entries still held.
    #[test]
    fn a_reservation_does_work_for_its_own_ids_only() {
        let awaited = AwaitedResults::new();
        let now = Instant::now();
        let runs = MAX_AWAITED_RESULTS / MAX_AWAITED_RESULTS_PER_RUN;
        let owners = fill(&awaited, 0..runs, now);
        let work = |f: &dyn Fn()| {
            let before = awaited.lock().work;
            f();
            awaited.lock().work - before
        };
        let fresh = |run: usize, id: &str, at: Instant| {
            awaited
                .reserve(&scope_at("fresh", run, 0, 0), &[json!(id)], at)
                .ids
        };
        // Full of open entries: refused, one step.
        let refuse = || assert_eq!(fresh(99, "x", now), vec![Err(IdRefused::Full)]);
        assert!(work(&refuse) <= 1);
        // Full of spare entries: one dropped, one made.
        for (scope, owner) in &owners {
            awaited.leave(scope, *owner, now);
        }
        let room = || assert_eq!(fresh(99, "y", now), vec![Ok(())]);
        assert!(work(&room) <= 3);
        // Every entry expires at once: the next reservation drops two of them, and makes its
        // own.
        let past = now + AWAITED_RESULT_TTL + Duration::from_secs(1);
        let first = || assert_eq!(fresh(98, "z", past), vec![Ok(())]);
        assert!(work(&first) <= 4);
        assert_eq!(awaited.len(), MAX_AWAITED_RESULTS - 1);

        // A run at its bound with calls left behind: once they expire, its next request drops
        // every expired entry rather than be refused for them, even when the entries that
        // expired first are another run's.
        let awaited = AwaitedResults::new();
        let c = chain();
        for (run, left) in [(1, now), (0, now + Duration::from_secs(1))] {
            for session in 0..4 {
                for agent in 0..2 {
                    let scope = scope_of(run, session, agent);
                    let calls: Vec<PendingResult> = (0..MAX_AWAITED_RESULTS_PER_AGENT)
                        .map(|i| pending(json!(format!("{agent}-{i}"))))
                        .collect();
                    let owner = awaited.remember(&scope, &c, &calls, now);
                    awaited.leave(&scope, owner, left);
                }
            }
        }
        let past = past + Duration::from_secs(1);
        let next = scope_of(0, 5, 2);
        assert_eq!(
            awaited.reserve(&next, &[json!("x")], now).ids,
            vec![Err(IdRefused::Full)]
        );
        assert_eq!(
            awaited.reserve(&next, &[json!("x")], past).ids,
            vec![Ok(())]
        );
        assert_eq!(awaited.len(), 1);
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
            awaited.take_any(&scope, &json!(2), later).is_some(),
            "an entry whose POST is open never expires"
        );

        // A POST's list answers: its own request is struck, an earlier one is claimed.
        awaited.remember_lists(&scope, &[(json!(3), ListKind::Tools)], now);
        let own = awaited.reserve(&scope, &[json!(4)], now).owner;
        let lists_4 = [(json!(4), ListKind::Tools)];
        let forwarded = Forwarded {
            calls: &[],
            lists: &lists_4,
            others: &[],
        };
        awaited.settle(&scope, own, forwarded);
        let lists = BodyAnswers::post(
            vec![json!(4)],
            Vec::new(),
            vec![(json!(4), ListKind::Tools)],
        )
        .held(held(&awaited, &scope, own));
        assert!(lists.may_answer());
        let answer = |id: u32| json!({"jsonrpc": "2.0", "id": id, "result": {"tools": []}});
        assert_eq!(lists.take_list(&answer(4)), None, "nothing admitted yet");
        let mut body = json!([
            {"jsonrpc": "2.0", "id": 3, "result": {"tools": []}},
            {"jsonrpc": "2.0", "id": 4, "result": {"tools": []}},
            {"jsonrpc": "2.0", "id": 9, "method": "x", "result": {"tools": []}},
        ]);
        assert_eq!(lists.admit_body(&mut body), 1);
        assert!(!awaited.any_list_in(&scope));
        // Each answer is filtered as the list request it took, once.
        assert_eq!(
            lists.take_list(&answer(3)),
            Some((json!(3), ListKind::Tools))
        );
        assert_eq!(
            lists.take_list(&answer(4)),
            Some((json!(4), ListKind::Tools))
        );
        assert_eq!(lists.take_list(&answer(4)), None);

        // A body read for answers while nothing is awaited: a list request remembered after
        // its headers is claimed by a message read later.
        let nothing = awaited.reserve(&scope, &[], now).owner;
        let late = BodyAnswers::post(Vec::new(), Vec::new(), Vec::new())
            .held(held(&awaited, &scope, nothing));
        assert!(!late.may_answer());
        awaited.remember_lists(&scope, &[(json!(5), ListKind::Tools)], now);
        assert!(late.may_answer());
        assert_eq!(late.take_list(&answer(5)), None);
        assert!(late.admit(&answer(5)));
        assert_eq!(
            late.take_list(&answer(5)),
            Some((json!(5), ListKind::Tools))
        );
    }

    #[tokio::test]
    async fn listen_stream_labels_claimed_answers_only() {
        let auth = Arc::new(StaticAuthorizer::new());
        let awaited = Arc::new(AwaitedResults::new());
        let c = chain();
        let scope = ResultScope::new("s", Some("sess"), &c);
        let answers = Arc::new(BodyAnswers::listen(awaited.clone(), scope.clone()));
        let l = Labeller::new(auth.clone(), answers.clone());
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
        // Relayed, as the stream does after each chunk.
        answers.commit();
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
                BodyAnswers::post(vec![json!(1)], vec![kept(&call, &c)], Vec::new())
                    .held(held(&awaited, &scope, owner)),
            )
        };
        let owner = awaited.remember(&scope, &c, std::slice::from_ref(&call), Instant::now());
        let own = body_of(owner);
        let post = Labeller::new(auth.clone(), own.clone());
        let mut msg = json!({"jsonrpc": "2.0", "id": 1, "result": {}});
        assert_eq!(own.admit_body(&mut msg), 0);
        assert_eq!(post.label_value(&mut msg).await.changed, 0);
        own.commit();
        assert!(!awaited.any_call_in(&scope));
        // A body withheld whole, unread: its own calls unanswered are spent, their ids kept.
        let now = Instant::now();
        let owner = awaited.remember(&scope, &c, std::slice::from_ref(&call), now);
        let post = Labeller::new(auth.clone(), body_of(owner));
        post.withhold(None);
        assert!(!awaited.any_call_in(&scope));
        assert!(awaited.spent(&scope, &json!(1), now));
    }
}
