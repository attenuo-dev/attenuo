---
status: accepted
date: 2026-12-22
decision-makers: [7Mudit]
consulted: []
informed: []
---

# ADR-0014. Request limits: an in-flight cap and deadlines on by default, per-run and per-agent rate limits in process and off by default

## Context and Problem Statement

attenuo sits inline and fails closed, so anything that swamps the process denies every agent (audit finding S-4). Upstream, audit-append and key-fetch deadlines already exist. The server still had no cap on requests in flight, no header, body or handler deadline, and no per-caller rate limit on `POST /token` or `/mcp/{server}`. What should it bound, keyed on what, and with which defaults, given that denial of service stays outside the threat model and attenuo runs as one replica?

## Decision Drivers

- A limit must never let a request through unchecked, and must not be able to refuse everyone silently (counted, logged, tested at its boundaries).
- Count a caller only on an identity it has proved, so nobody can use up another caller's allowance.
- Count before the expensive work (lease lookups, Cedar, the audit append, the upstream call, signing).
- No change for existing deployments, the tests, the demos or the benchmarks with the defaults.
- No new crate; bounded memory; no subject in logs or metric labels.

## Considered Options

- Keying `/mcp` by run (the chain's root lease), or by user subject.
- Rate limits on by default with a generous figure, or off by default.
- `tower`'s `ConcurrencyLimit` and `tower_http`'s `Timeout`, or small `from_fn` layers of our own.

## Decision Outcome

Chosen: key `/mcp` by run, `POST /token` by authenticated agent with the peer address for requests that authenticate none; rate limits off by default; the in-flight cap (1024) and the deadlines (30 s headers, 30 s body, 60 s handler) on by default; our own layers.

- **Run, not subject.** The root lease id is in the verified token, which the server caches, so the check costs a map lookup before any lease read. It is a random id, safe to log; a subject would need the redaction of `[logging] redact_subjects`. A run is what goes wrong in practice (an agent in a loop), and keying by it leaves the same user's other runs alone. A user who opens many runs is bounded by the `POST /token` limit and by `[proxy] max_sessions_per_principal`.
- **Counted after verification.** `/mcp` counts once the token and its DPoP proof verify, so only a holder of the token (and of its key, when it is bound) can use up a run's minute; `POST /token` counts once the client secret or actor token verified, before the subject token or IdP credential.
- **Off by default.** A legitimate rate spans orders of magnitude (one run makes a few calls a minute, a batch run or the benchmark thousands a second), and a limit set too low is a denial the operator did not choose. The cap and the deadlines protect the process without knowing the workload; the rate limits protect callers from each other and need a figure only the operator has.
- **Fixed window, full table refuses.** Easy to state and to test (N admitted, N+1 refused, N again after the minute; at most 2N across a boundary). Dropping only ended windows means a count is never reset early; refusing new keys when every tracked key is active keeps the bound under a flood of distinct callers, at the price of refusing new callers for at most a minute, counted as `table_full`.
- **Own layers.** `ConcurrencyLimit` queues instead of shedding and cannot exempt the probes; `tower_http`'s timeout answers `408` with no body and would cut the proxy's streams.

### Consequences

- Good, because a burst gets fast `503`s instead of a growing queue, slow clients cannot hold connections forever, and an operator can bound a runaway run or agent with one key.
- Bad, because the limits are per process: a restart forgets them and they do not add up across replicas; behind a reverse proxy the per-peer limit is shared by every caller.
- Neutral, because the server now runs its own accept loop (`listen.rs`) instead of `axum::serve`, the only way to give hyper a timer.

### Confirmation

`limits::tests` (boundaries, churn, full table, peer keys, shedding, deadlines), `listen::tests` (slow headers, idle connections), `tests/limits.rs` (each limit over real connections, streams neither cut nor counted, startup refusals), and the existing stream and idle-timeout tests.

## More Information

Keys and defaults: [configuration reference](../reference/config.md#limits). Design notes: [server design, load limits](../design/server.md#load-limits-limits). Revisit if attenuo ever runs more than one replica ([multi-replica readiness](../design/multi-replica.md)).

### Update 2026-11-13: a full peer table lets agents authenticate (SR-109)

The decision above stands and is kept as written, except for the per-peer table of `POST /token`. "Fixed window, full table refuses" chose to refuse a new key when every tracked key is inside its minute, so that a flood of distinct callers cannot push out the count of the one being limited. For the per-agent and per-run tables, and for the per-peer table as it was, that refusal fell on the callers the table counts. Security review pass 12 found that it did not for the per-peer table ([SR-109](../research/security-review-2026-11-13-pass12.md#sr-109-a-full-per-peer-table-refuses-every-agent-that-is-not-in-it-info-fixed)): a request that authenticates an agent is never counted against its address, so an agent's address is never in that table, and one unauthenticated request from each of `rate_limit_max_keys` addresses within a minute (10,000 by default) refused every agent at hop 0 and at every exchange, before it could authenticate, for as long as the flood went on. Turning the limit on was what made agents fail.

Now (option 2 of the report): when the per-peer table is full and the address is not in it, the request is not refused before the handler. The handler, before any work, refuses it unless it carries client credentials (a secret, HTTP Basic or a client assertion) and no actor token. A request that goes on is authenticated; if it authenticates an agent it is served as before and not counted in the peer table, and if it does not, its answer is replaced by the `429` it would have got up front, the same body and `Retry-After`, counted as `table_full`. A peer that is in the table and over its limit is still refused before the handler runs. Nothing changes for the per-agent and per-run tables, which hold the callers they refuse.

What this costs, honestly:

- On a full table, an address not in it can make the server do one client authentication per request: a SHA-256 and a constant-time compare for a secret, or parsing the assertion and one signature verification (with the client's key, or the decoy key of SR-110 for an unknown id). The body is read and parsed first, as for any request that reaches the handler. That is the work every request did with the peer limit off; the flood gets no answer past a refusal. It is bounded in concurrency by `max_in_flight`, the body and handler deadlines, and in cost per request by the keys in the config (an RSA key has no maximum size there; the operator chooses it). It is not bounded in rate: from addresses beyond the table's size, the peer limit no longer limits failed client authentications. Floods from many addresses stay with the network in front of the server, as the threat model says; nothing more was added, because a second global counter would be filled by the same flood and lock agents out again.
- Requests without client credentials stay refused up front on a full table: an exchange without actor authentication (with `require_actor_auth = false`) would go on to verify the subject token and read leases without authenticating anyone, and an actor token may need a JWKS fetch from its issuer, both before the request could be told apart from the flood. So an agent that sends an actor token, alone or with client credentials (`actor_auth = "either"`), is still refused while the table is full; an agent that sends client credentials without an actor token is served.
- A request with client credentials that fails authentication and one refused up front get the same answer, so a flood learns nothing from the change but the timing of a failed authentication, which it had with the limit off.

Rejected: letting every request from a new address through uncounted (option 1), which leaves unauthenticated work from new addresses unbounded on every path, including IdP and actor-token key fetches; a second table of addresses that recently authenticated an agent (option 3), which still refuses an agent from a new address during a flood; documenting the behaviour and asking for a larger `rate_limit_max_keys` (option 4), which leaves the limit refusing the callers it was not meant for.

Confirmation: `limits::tests::a_full_peer_table_still_serves_an_authenticated_agent_sr109` (the middleware with a stand-in handler: agent served from a known and a new address, a failed authentication, no credential and an actor token all `429` with one body, the handler not run for a peer over its limit, the metrics) and `tests/limits.rs` `a_full_peer_table_lets_agents_authenticate_sr109` (the server's own handler, at an exchange and at hop 0).

### Update 2026-11-14: a per-run rate limit on AuthZEN action search (SR-117)

The decision above stands. It keyed `/mcp` by run and `POST /token` by agent and peer, and left the AuthZEN routes to the in-flight cap and the handler deadline. Action search (#310) writes no audit record and takes `context.input` from the caller, so a run could try argument values against the policy as fast as the server answered, leaving only a log line ([SR-117](../research/security-review-2026-11-14-pass14.md#sr-117-action-search-is-an-unaudited-unlimited-oracle-over-chosen-arguments-info-proposed)).

Now (option 2 of the report): `[limits] authzen_search_requests_per_minute`, off by default like the other rate limits, counts searches per run in the same limiter, keyed by the root lease as `/mcp` is. A PEP sending an unsigned chain is keyed on that chain's root lease, once the server has checked that it issued every hop. A search is counted after the caller has authenticated and before any candidate is evaluated, so a caller without the token (and its DPoP key) or the PEP's credentials cannot use up a run's searches. Over the limit: `429` `rate_limited` with `Retry-After`, the code and shape of the other REST rate limits; a refused search writes no audit record and is counted as `requests_rate_limited_total{limit="authzen_search"}`.

- **A table of its own**, not the `/mcp` one: an agent that searches would otherwise spend its run's tool calls, and a busy run could no longer search. The operator who wants one figure for both sets both keys.
- **Evaluations are not counted.** `POST /access/v1/evaluation` and `/access/v1/evaluations` audit every decision, so probing through them is already visible.
- **Off by default**, for the reason the decision gives: the right figure depends on the client. The deploy guide recommends setting it where agents can reach the route.

Not decided here: whether a search should also write one audit record (option 3 of the report), which changes what the audit log holds and every reader of it. That stays open in SR-117.

Confirmation: `limits::tests::the_search_limit_is_per_run_and_apart_from_the_mcp_limit`, and in `tests/limits.rs` `the_search_rate_limit_is_off_by_default`, `the_search_rate_limit_is_per_run` (a delegated token shares the count, another run does not, evaluation, batch evaluation and `/mcp` are unaffected, a bad token counts against no one, no audit record) and `a_pep_search_with_an_unsigned_chain_counts_against_its_run`.

### Update 2026-11-21: a search writes one audit record (SR-117)

The open question above is decided: each answered action search now writes one audit record (option 3 of the report). It is one record per request, not one per candidate. Its kind is `search` and its tool is `authzen.search`. It holds the chain, the searched server, the digest of `context.input` (the same digest an evaluation of the request records) and `search: {evaluated, permitted}`. It is not a decision: it allows nothing, charges nothing and moves no decision metric, and `kind=decision` does not return it. A search refused before it evaluates anything, including a `429` from this limit, writes no record. If the record cannot be written, the search answers 500 and returns nothing. The rate limit above stays as it is and stays off by default: the record shows that a run probed, and the limit bounds how fast. Confirmation: in `tests/authzen_conformance.rs` `action_search_writes_one_search_record_and_charges_nothing`, `action_search_record_names_the_search_sr117`, `a_refused_action_search_writes_no_record_sr117` and `an_action_search_that_cannot_be_recorded_answers_nothing_sr117`, and `the_search_rate_limit_is_per_run` in `tests/limits.rs` (three admitted searches write three records, the two `429`s none).

### Update 2026-12-19: failed sign-ins are visible and limited by default

A wrong client secret, assertion or certificate at `POST /token` or at the AuthZEN routes, and a wrong admin bearer, used to leave no log line and no counter, and with the defaults nothing limited them. Now each is counted (`client_auth_failures_total{kind, reason}`, `admin_auth_failures_total{reason}`, labels from fixed sets) and logged at warn level at most once a minute per peer address, or per client for an id an entry has, with the number left out; an unknown id is cut to 32 characters and escaped, and no credential is logged. The logging reuses the bounded per-key log limit of the tenancy code. Failures still write no audit record, so an anonymous caller cannot write to the log.

Two limits on failures are now on by default, both per TCP peer address in the rate table type above, with its full-table rule: `token_unauthenticated_requests_per_minute` at 1200, and a new `admin_failed_auth_per_minute` at 60. The figure for the token limit follows from what a peer is: attenuo reads the TCP peer, never `X-Forwarded-For`, so behind a reverse proxy, a load balancer or a NAT the whole cluster is one peer. Only failures count, so such a cluster uses none of the limit while its agents sign in, and twenty failures a second is far above a few agents with a stale secret; a flood is held to it. The admin limit counts a bearer that is no credential or an expired operator's, not a request with no bearer, and never one that signs in. Past it every admin request from the peer is refused up front, a right token's too, so a guess past the limit is not told apart from a wrong one; on a full table a new peer is checked and refused only if it fails. Loopback is not exempt: a reverse proxy on the same host makes every caller loopback, and an exemption would leave the admin routes unlimited there. The cost, a noisy local process holding off a local operator for the rest of a minute, is visible in the warning and can be turned off with `0`. Confirmation: in `tests/limits.rs` `failed_client_sign_ins_are_counted_and_logged_once_a_window`, `failed_pep_sign_ins_are_counted`, `failed_admin_sign_ins_are_limited_per_address` and `the_defaults_limit_failed_sign_ins`, and the unit tests of `limits`, `failed_auth` and `clientauth` with an injected clock.

### Note 2026-12-22: text out of date at acceptance

The two limits on failed sign-ins are on by default, as the ADR's last update says. The title still says rate limits are off by default.

### Update 2027-01-02: long request bodies share a room

The in-flight cap counts requests, whatever they cost. What a request costs in memory depends on what its body holds: a parsed JSON value takes from a few times to a few hundred times the bytes of its text, so neither the cap nor the byte limit of a body says how much memory the requests in flight take.

Now `[limits] max_body_values` (default 100,000 values, keys of objects included) is the most one body may have, and a body is measured in units of about 1 KiB before it is parsed: its values, two more for each object, and its bytes divided by 128. A body of up to 1,000 units is free. A longer one takes its units from a room of the whole server, with a part for one tenant, one agent and one caller, or is refused `503` `overloaded`.

- **Counted before the parse, in one place.** The count reads the bytes as they arrive and is never below what a parser makes of them, in a form with each word of a field counted, since some fields are lists of words. The JSON inside a token is not in it: a token is counted again where it is taken apart, and refused over 200 values in its header or, before its signature is checked, 2,000 in its claims. Every route reads its body through it; the listener of the identity provider keeps its own bounds, which are smaller.
- **Refused, not queued,** as at the in-flight cap. A queue of bodies would hold the bytes it was meant to bound.
- **Two rooms.** The credentials of `POST /token` are in the form, those of a PEP with an unsigned chain can be in the body, and `POST /approvals/{id}` checks the user's ID token after it has read the body, so these bodies are read before the caller is known. They have a room of their own by peer address, and cannot take the room of callers that are known. On the AuthZEN routes the bearer is checked before the body is read, so there only a PEP's request with an unsigned chain is in that room.
- **Two sizes.** Each room has places for medium bodies, up to a tenth of the largest, and for large ones. With one size, the few callers that send the largest bodies would have all the room, and the usual long body of some hundred kilobytes would find none. With two, it takes 8 tenants to fill the medium places of the tenants. A body that finds no medium place goes to the large ones: how large a table is, or a body of no declared length, shows only while it arrives, so it must not be refused for a size that it only passes through. For the large ones of known callers it takes 2 at the default, since more would cost memory that few servers use; an operator who needs more sets the key. For the large ones of callers not known yet there is one place for the whole server at the default, the default tenant included: an address costs nothing, so a second place would promise what it cannot hold.
- **An agent's part.** The runs of one agent have three quarters of what its tenant may hold, so a tenant's other agents, and without tenancy the server's, find a quarter. Only a tenant's one large place can be taken whole by one agent, since a largest body always fits.
- **Two keys.** The rooms are multiples of the largest body the limits allow, so a caller with nothing in progress always fits its own part, and an operator who raises the limit raises the memory with it. `long_body_rooms` multiplies the places. Keys for the single parts were left out: nobody would know what to set them to.

Rejected: a lower byte limit (a text of 4 MiB is cheap, and tools that take documents need it); a parser that stops at a memory bound (each route parses into its own types, and the copies that the decision and the record make would still be outside it); counting only bodies over some number of bytes (a short body of many small values costs the most for its size).

Confirmation: `request_body` in `attenuo-proxy` (the count against what the parser makes, for generated texts), `body_rooms` in `attenuo-server` (the parts, the scan for other readers), `routes::authzen::cost_tests` and `routes::token::cost_tests` (what the dearest shapes hold for each unit, measured with a counting allocator, and that a batch does not hold its defaults for each entry) and `tests/request_bodies.rs`.
