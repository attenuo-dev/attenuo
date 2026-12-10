# Security review, pass 25

- Date: 2026-12-09
- Branch: `feat/tenant-readiness-egress` (base: `d65fbdcc` on main)
- Related: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md), [enabling tenancy and importing tenants](../design/tenancy-enable-and-import.md) (sections 4.5 and 4.6), [pass 21](security-review-2026-12-09-pass21.md), [threat model](../spec/threat-model.md)

## Scope and method

Two changes to tenancy, which this release still refuses to turn on:

- **A tenant's readiness.** `GET /t/{tenant}/admin/readyz` (role `viewer`, a tenant's own route) and the `ready` member of each tenant in `GET /admin/tenants`.
- **The tenant egress check below TLS.** A tenant's HTTP client used to find out that it had connected to one of this server's own listeners only once the connection was made, and over `https://` after the TLS handshake. Now each tenant client is bound to the origins (scheme, host and port) it sends to, and its resolver drops every address that is an own listener at those ports, so no TCP connection is opened to one.

The code read was `crates/attenuo-server/src/tenancy/egress.rs`, every place a tenant client is made (`idp/jwks.rs`, `client_spiffe.rs`, `notify.rs`, `audit_export/http.rs`, `tenancy/proxy.rs`), `tenancy/readiness.rs`, `tenancy/admin.rs` and `tenancy/admin_routes.rs`. The attackers are a tenant who writes its own directory (A10 of the threat model) and a tenant's operator who wants to learn about another tenant. Each guard was checked by removing it and seeing a named test fail.

A second round of review on the same branch found thirteen more (SR-213 to SR-225): how the check behaves when this host's interfaces cannot be read, addresses of this server that are not its interfaces, what a tenant can learn from a refusal, the cost of a readiness read, and gaps in the tests and the docs. They are below the first six.

A third round (SR-226 to SR-233) reviewed the second round's fixes: the NAT64 reading of SR-218 had leaked into `egress_allow`, the single read per tenant of SR-216 answered a healthy tenant's second probe with a false `503`, and the snapshot of SR-213 could still fail open at start or after its thread stopped. It also reworded SR-213 and SR-215 (fixed in part) and added what stays open to SR-210, SR-212 and SR-221.

A fourth round (SR-234 to SR-241) reviewed the third: a tenant's policy reload still answered with the egress rule's reason, and a `tenant.toml` swapped in during that reload let a tenant ask for one; on Postgres the list read every head with no term, so the fence refused each read; a read of a head was started while the lock on the reads in flight was held; and a tenant the list did not reach in time looked the same as one whose read failed. It documents three limits (SR-239 to SR-241) and corrects SR-210, SR-215 and SR-231.

Thirty-five findings. They are SR-207 to SR-241. Twenty-four are fixed on this branch, one of them (SR-215) in part; eleven are accepted.

## Summary

| Severity | Found | Fixed (here) | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 |
| High | 1 | 1 (SR-226) | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 |
| Low | 12 | 12 (SR-207, SR-213 to SR-218, SR-227, SR-228, SR-234 to SR-236) | 0 | 0 |
| Info | 22 | 11 (SR-208, SR-219 to SR-223, SR-230, SR-231, SR-233, SR-237, SR-238) | 0 | 11 (SR-209 to SR-212, SR-224, SR-225, SR-229, SR-232, SR-239 to SR-241) |
| **Total** | **35** | **24** | **0** | **11** |

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-207 | Low | `tenancy::egress` | A tenant client opened a TCP connection, and made a TLS handshake, to one of the server's own listeners before it dropped the connection | Fixed: the resolver drops such addresses before any connection |
| SR-208 | Info | `tenancy::egress`, notifiers, export sinks, proxy | A tenant client could be used for any URL the list allows, not only the ones it was made for | Fixed: each client is bound to its origins |
| SR-209 | Info | key fetches | A tenant's key fetches learn new origins at run time | Accepted: each is checked first, and each key source learns at most 4 beyond the ones its entry names |
| SR-210 | Info | `tenancy::egress` | A literal IP address in a URL never reaches the resolver | Accepted: the proxy checks its upstreams once, at mount; the other clients before each request; all again at connect |
| SR-211 | Info | `OwnListeners` | A listener on port 0 is not one of the own listeners | Accepted: the port is not known until bind |
| SR-212 | Info | `GET /admin/tenants` | Each call reads every served tenant's audit head | Accepted: admin only, now bounded (SR-216) |
| SR-213 | Low | `OwnListeners` | When this host's interfaces could not be read, the check failed open | Fixed: it fails closed, from a snapshot read off the request threads |
| SR-214 | Low | `OwnListeners` | An address that reaches this server through a load balancer, a NAT or another node could not be refused | Fixed: `[tenancy] own_addresses`, refused at any port |
| SR-215 | Low | export sinks, notifiers | A refusal told a tenant why: an own listener, an internal address or a name outside the list | Fixed in part: one fixed text, the reason in the platform's log; a tenant that controls DNS for a listed name still learns "own" |
| SR-216 | Low | readiness | A readiness read of a stalled chain had no bound, and the list read every head one after another | Fixed: 2 seconds, one read per tenant at a time, 4 at once in the list |
| SR-217 | Low | `is_public` | Five special-purpose ranges counted as public | Fixed |
| SR-218 | Low | `OwnListeners` | A NAT64 form of an own address was not matched | Fixed |
| SR-219 | Info | key fetches | One key source could use up the learnt-origin allowance of its whole tenant state | Fixed: an allowance per source; the origins an entry names are not counted |
| SR-220 | Info | tenant clients | No test showed that a tenant client takes no proxy from the environment | Fixed: a test per client kind |
| SR-221 | Info | logs | A tenant could make the platform log one line per request | Fixed: at most one line per tenant and stage a minute |
| SR-222 | Info | tenant state | The load-time checks ran outside the tenant's egress rule, and a key source made outside it would have gone unnoticed | Fixed: the checks run under it, and a state with a source not bound to its tenant is not built |
| SR-223 | Info | readiness | A branch reported the chain `ok` without reading it | Fixed: the branch is gone |
| SR-224 | Info | readiness | `checkpoint_lane` shows a tenant a part of the platform's state | Accepted: documented |
| SR-225 | Info | `egress_allow` | One list for every tenant, and a wide range opens loopback and metadata | Accepted: documented; a list per tenant is not built |
| SR-226 | High (when configured) | `egress_allow` | An `egress_allow` entry `64:ff9b::/96` read as `0.0.0.0/0`, opening loopback, metadata and private ranges | Fixed: NAT64 is read as IPv4 for own addresses only |
| SR-227 | Low | readiness | A second probe of a healthy tenant during a read answered a false `503` | Fixed: it waits for the read in flight and shares its answer |
| SR-228 | Low | `OwnListeners` | The interface snapshot was unread at start, dropped at one failed read, and kept for ever by a stopped thread | Fixed: first read before start returns, 30-second grace, a snapshot past it counts as unread |
| SR-229 | Info | `OwnListeners` | An address that comes onto this host is not refused until the next read, and a pooled connection made meanwhile is reused | Accepted: documented; list virtual IPs in `own_addresses` |
| SR-230 | Info | logs | A stream of dull refusals could hide an own-listener refusal from the log | Fixed: the log window is per kind too |
| SR-231 | Info | `GET /admin/tenants` | With every chain stalled the list took one bound per 4 tenants | Fixed: 5 seconds for the whole list |
| SR-232 | Info | `OwnListeners` | 6to4, ISATAP and operator-chosen NAT64 forms of an own address are not matched | Accepted: documented; list them in `own_addresses` |
| SR-233 | Info | tenant state | No test showed that a build with an unbound key source is refused; the load-time test saw IdP and actor sources only | Fixed: a build test, and agent sources in the load-time test |
| SR-234 | Low | tenant policy reload | `policy_invalid` gave a tenant the egress rule's reason for a refused URL | Fixed: the fixed text, the reason in the platform's log |
| SR-235 | Low | tenant policy reload | A `tenant.toml` swapped in between the digest check and the load was loaded, and its refusal answered | Fixed: one read, from the bytes compared; the other files read again before any reason |
| SR-236 | Low | `GET /admin/tenants` | On Postgres the list read every head with no term, and the fence refused each read | Fixed: each read runs under the request's term |
| SR-237 | Info | readiness | A head read was started while the lock on the reads in flight was held | Fixed: started after the lock is released |
| SR-238 | Info | `GET /admin/tenants` | A tenant the list did not reach in time showed `degraded`, as a failed read does | Fixed: `chain` `not_read` |
| SR-239 | Info | `own_addresses` | `own_addresses = ["64:ff9b::/96"]` makes every IPv4 address own | Accepted: documented |
| SR-240 | Info | readiness | A store call that never returns keeps that tenant's chain `degraded` until it ends | Accepted: bounded on Postgres, documented for SQLite |
| SR-241 | Info | `OwnListeners` | When the very first interface read fails, a tenant with a literal URL at a wildcard listener's port is refused at load until a tenants reload | Accepted: documented |

## Findings

### SR-207: a TLS handshake reached an own listener (Low, fixed)

- **What it was.** A tenant client resolved a name through the egress resolver, which knows the name but not the port. So it could not tell whether an address was one of this server's own listeners. That was left to a layer over the connector, which sees the peer only after the connection is made. Over `https://` that layer runs after the TLS handshake. A tenant upstream, notifier, export sink or key URL named by a host that resolves to this host therefore made a TCP connection, and a TLS handshake with the server name of the tenant's choosing, to the platform's own listener before it was dropped. No request was written.
- **Effect.** The listener saw connections and handshakes it should not have seen: a way to probe it, to fill its accept queue, and to make it log failed handshakes. Low: no request reached it.
- **Fix.** Every tenant client is now made from a `ClientEgress`, bound to the origins it sends to. The resolver looks up a name only for one of those origins, and drops every address that is an own listener at any port of that name's origins. With none left, the lookup fails and no connection is opened. The connect layer stays as a second layer. A new counter, `egress_own_listener_refused_total{stage}`, shows each refusal by where it was made: `resolve`, `target` or `connect`. It is shown only with tenancy on.
- **Tests.** Each one checks, with a listener that counts accepted connections, that none is accepted:
  - `a_name_that_resolves_to_an_own_listener_opens_no_connection` (`http://` and `https://`, a name that resolves to an IPv4-mapped IPv6 address, `localhost`, and literal addresses; the same name at another port is still reached)
  - `an_own_listener_sees_no_connection_from_a_tenant_client` (the admin listener over TLS, with a certificate the tenant's export sink trusts, and a sink URL whose name resolves to it; counts TLS handshakes too, and expects none)
  - `a_tenant_upstream_that_resolves_to_an_own_listener_is_never_sent_a_request`
  - `a_redirect_to_an_own_listener_is_not_followed`

### SR-208: tenant clients were not bound to their URLs (Info, fixed)

- **What it was.** A notifier, export sink or proxy client could send to any URL the list allowed. Only the code that held the client kept it to its own URL.
- **Fix.** `Egress::for_urls` binds a client to the origins of its URLs when it is made. `ClientEgress::check_target` refuses any other origin before each request, and the resolver refuses to look up a name that is not the host of one of its origins. A notifier or sink whose URL the list refuses now fails when it is built, not at each send.
- **Tests.**
  - `a_client_sends_to_its_own_origins_only`: another port, scheme or host is refused, and nothing is looked up.
  - The notifier and export sink tests: a client built for one address and then pointed at another is refused.

### SR-209: key fetches learn origins (Info, accepted)

A discovery document can name a key URL on another origin, and the tenant writes the discovery URL. So the key-fetch clients of one tenant state cannot be bound in advance. Each key source starts with the origins of the URLs its entry names (its `jwks_url`, or its issuer's discovery URL), and learns an origin when its URL passes the egress check (the list and the own addresses). Each source learns at most `MAX_LEARNT_PER_SOURCE` (4) more; after that, a new origin is refused, with a warning in the platform's log at most once a minute per tenant, until the tenant's state is built again. A URL the rule refuses is never learnt. The origins of one state are one set, so a client resolves a name for any origin in it; that is only stricter, since an address is dropped when it is an own listener at any port of its name in the set. Each state has its own set, so no two tenants share one.

### SR-210: literal addresses skip the resolver (Info, accepted)

The HTTP client connects to a literal IP address without asking the resolver. So for a URL such as `https://10.0.0.5:8443/` the resolver cannot help. A notifier, an export sink and a key fetch call `ClientEgress::check_target` before each request, which checks a literal address against the list and the own addresses. The proxy does not: it checks each upstream URL once, when it is mounted, and then only the connect layer checks the peer. So when an upstream's literal address becomes an own address after the mount (an interface added, or `own_addresses` changed without a new state), only the connect layer checks it, and only for new connections: a new connection is refused after the TCP connection is made, and over `https://` after the handshake, but a connection the proxy's client opened before the change stays in its pool and may be reused while it stays open (SR-229). And at every stage an address that comes onto this host is seen only from the next read of the interfaces, up to 5 seconds later; a connection opened to it in that window passes the connect layer, and may be reused the same way. A redirect is never followed, so no literal address reaches a client unchecked. Test `internal_addresses_are_refused_before_any_connection` covers loopback, link-local, private ranges and IPv4-mapped IPv6, written as literals and as names.

### SR-211: listeners on port 0 (Info, accepted)

A listener configured with port 0 gets its port from the system when it binds, so it is not in the list of own listeners. This was already so before this change. Tests use port 0. In production a listener has a fixed port.

### SR-212: `GET /admin/tenants` reads each tenant's audit head (Info, accepted)

To fill `ready`, each call reads the audit head of every served tenant, on the blocking pool. The cost grows with the number of tenants. Only the platform's admins can call it, and the read is the same one `/readyz` makes for the default tenant. Since SR-216 each read is bounded, and at most 4 run at once; since SR-231 the whole list answers within 5 seconds. What stays: each stalled tenant holds one blocking thread, and on Postgres one store connection, until its read really ends; a later list neither waits for it nor starts another.

### SR-213: unread interfaces failed open (Low, fixed)

- **What it was.** A listener on `0.0.0.0` or `::` counts at every address of this host. Which addresses those are came from a read of the network interfaces, made inside the resolver's future. When that read failed, only loopback and the unspecified address counted as this host, so a tenant URL at another address of this host, at the port of such a listener, passed every check and reached the listener with a request.
- **Effect.** Low: the read fails rarely, and this review found no way for a tenant to make it fail (it was not shown that none exists), but when it does the check that keeps a tenant off the admin and metrics listeners is off. The read also ran on an async thread.
- **Fix.** A thread of its own reads the interfaces every 5 seconds and keeps a snapshot. No check reads them itself. Before the first read, every address counts as this host's at the port of a listener on the unspecified address, so the check refuses more, never less; SR-228 then made the first read happen before any check, kept the last good read through a failed one for 30 seconds, and aged out a snapshot not read again. A warning is logged at most every ten minutes.
- **Tests.** `with_the_interfaces_unread_a_wildcard_listeners_port_is_refused_everywhere` goes through the resolver with a wildcard listener and an address that is not loopback; `this_host_is_its_interface_addresses_not_what_a_bind_accepts`.

### SR-214: own addresses the server cannot see (Low, fixed)

- **What it was.** A load balancer's or a virtual IP's address, a NAT address, or another node of the cluster reaches this server's listeners, but is not an address of this host's interfaces. Nothing refused it.
- **Effect.** Low: a tenant URL at such an address, inside `egress_allow`, reached this server's listeners with a request of the tenant's choosing, from the server's own host.
- **Fix.** `[tenancy] own_addresses`: IP addresses and CIDR ranges, set by the platform only and checked at start. They are refused at any port, not only the listeners' ports, since such a device may send another port to a listener and the server cannot see how it maps them. What stays open: an address of this kind the operator did not list.
- **Tests.** `own_addresses_are_refused_at_every_port`, `own_listeners_of_a_config_hold_every_listener_and_own_address`, `the_enabled_checks` (an entry that does not parse stops the start).

### SR-215: a refusal told the tenant why (Low, fixed in part)

- **What it was.** An export sink's `last_error`, which the tenant reads at `GET /t/{tenant}/admin/audit/export/sinks`, held the egress rule's reason: that the address was one of the server's own listeners, or was not in a listed range, or that the name was not listed.
- **Effect.** Low: a tenant could map which addresses and ports are the server's own, and what the list holds, one sink URL at a time.
- **Fix.** Every refusal shows as "refused by the egress rule", at every stage (`target`, `resolve`, `connect`); the reason goes to the platform's log with the tenant. Checked, tenant-visible: the export sinks route (`last_error`, fixed text now); the notifiers (no tenant route shows their errors; readiness shows only `ok`, `degraded`, `held` or `off`; their error is the fixed text too); the key fetch errors of IdPs, actor trust, `jwks_url` agents and SPIFFE bundles (a tenant's caller gets a fixed code such as `jwks_unavailable`, the detail only in the log, SR-17); the proxy's upstream error (a fixed `upstream_unreachable`, the error only in the log); readiness (enum values only); audit records (no error text).
- **Tests.** `a_refused_send_reads_the_same_whatever_the_reason` (an own listener, an internal address, a name outside the list, and a listed name that resolves to an own listener read the same, and no listener is connected to); the notifier and sink tests assert the fixed text.
- **What the fixed text does not hide.** A tenant that controls DNS for a listed name can make it resolve to an address that is public or inside a listed range; then the only reason left for a refusal is that the address is one of the server's own, so it learns that one address is the server's, one address at a time. And the stage shows in how a refusal behaves, not in its text: a refusal before the request (`target`) or at lookup (`resolve`) fails the send at once, while one at `connect` comes after a TCP connection; the tenant sees the same text and the same retry, but a tenant that times its sink's `last_error` can tell them apart. It learns neither the listener nor the port mapping.
- **Build-time errors.** The reasons a client's build carries (`detail()`) were traced to where they end: the proxy's `[[upstreams]]` errors (`tenancy/proxy.rs:111`, `:117`) go up through `runtime::build` to the warning at `tenancy/routes.rs:376`, and the tenant gets `404 tenant_unknown`; a sink's build error (`audit_export/http.rs:170`) goes to `failed` at `tenancy/workers.rs:758` (logged at `:608`), so no sink is started and none is listed; a notifier's (`notify.rs:1341`) goes to `held` at `tenancy/workers.rs:665` and `:715` (logged at `:617`), and the tenant sees only `held` in its readiness. No tenant route returns them. One tenant route did return a load-time refusal: `POST /t/{tenant}/admin/policies/reload` answered `policy_invalid` with the egress rule's reason. This round accepted that, but it was wrong on two counts; see SR-234 and SR-235, which fix it.

### SR-216: an unbounded readiness read (Low, fixed)

- **What it was.** The read of a tenant's chain head had no timeout, and `GET /admin/tenants` read every tenant's head one after another.
- **Effect.** Low: a tenant's stalled store held each readiness request, and one blocking thread per request, until it answered; the platform's list waited for it too.
- **Fix.** Each read has 2 seconds from its start. One read per tenant runs at a time: a request that comes while it runs waits for it and shares its answer within the same 2 seconds (SR-227); a read past its 2 seconds keeps its place until it really ends, and a request meanwhile answers `degraded` at once. The list reads at most 4 heads at once, and answers within 5 seconds (SR-231). The tenant route counts in the tenant's admin share of requests in flight (`/t/{tenant}/admin/*`; only `/readyz` itself is not shed).
- **Tests.** `a_stalled_chain_head_read_is_bounded_and_not_repeated` (a stall injected in the read, no sleep), `a_tenant_whose_chain_cannot_be_read_is_not_ready_at_its_route_and_in_the_list`, `the_list_reads_at_most_its_cap_of_heads_at_once`.

### SR-217: special-purpose ranges counted as public (Low, fixed)

`is_public` let a listed name resolve to `192.88.99.0/24` (6to4 relay anycast), `::ffff:0:0:0/96` (IPv4-translated, which a SIIT gateway turns into the IPv4 address it carries), `3fff::/20` (documentation), `5f00::/16` (segment routing) and `2001:20::/28` (ORCHIDv2) without a listed range. They are not public now. Test: the table in `only_public_addresses_pass_without_a_range`.

### SR-218: NAT64 forms of own addresses (Low, fixed)

An address in `64:ff9b::/96` reaches, through a NAT64 gateway, the IPv4 address it carries, but the own-address check compared it as IPv6. It is now read as that IPv4 address, as an IPv4-mapped address already was, and an `own_addresses` range written in either form counts for both. Test: `own_addresses_are_refused_at_every_port` (a range written as IPv4 refuses its NAT64 form).

### SR-219: one learnt-origin allowance per tenant state (Info, fixed)

The 64 origins a tenant state could learn were shared by all its key sources, and the origins the entries name counted against them. So one source with a discovery document full of key URLs used up the allowance of the others, and their own configured URLs were then refused. Now each source has its own allowance of 4, and the configured origins are added without counting. A warning is logged, at most once a minute per tenant, when a source is full. Test `each_key_source_learns_within_its_own_bound`, which also checks that two tenants never share a set.

### SR-220: no test of the proxy variables (Info, fixed)

`ClientEgress::apply` sets `no_proxy()`, but no test showed it. A proxy from the environment would make the resolver check the proxy's name, not the target's. Test `no_tenant_client_takes_a_proxy_from_the_environment` builds a key fetch, the upstream client, a notifier and an export sink with `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` set to a listener that counts its connections, and finds none; a control client built without the rule goes to the proxy. The variables are process-wide, so the test runs the test binary again in a process of its own for this test alone.

### SR-221: logs a tenant could flood (Info, fixed)

The readiness warning and the refusal lines were logged once per request. A tenant could fill the platform's log. Now each is logged at most once a minute per tenant (and stage and kind, own address or not, for a refusal: SR-230), with the count of lines left out. The resolve stage now logs too, with the tenant. Each limiter keeps at most 4096 keys: when it is full and every key is inside its minute, a new key logs nothing until one ages out, so memory stays bounded and many tenants refused at once can lose lines for up to a minute; a key already held keeps its own window.

### SR-222: key sources outside the tenant's rule (Info, fixed)

The checks a `tenant.toml` goes through when it loads made key sources outside `with_egress`, so with the platform's rule. They are dropped when the check ends, but nothing would have noticed a client of a tenant made that way. Now they run under the tenant's rule, and the build of a tenant state counts its key sources not bound to it and fails when there is one. Tests `a_state_with_a_source_not_bound_to_its_tenant_is_refused`, `the_load_checks_build_key_sources_under_the_tenants_rule` and `every_file_a_build_reads_is_the_checked_one` (each of the five key sources of a full state is bound to its tenant).

### SR-223: `ok` for a chain not read (Info, fixed)

The readiness code had a branch for a node that does not read its stores, which reported the chain as its keys said, so `ok`, without a read. Both routes are leader-only, so the branch never ran; it is gone, and the chain is `ok` only after a read answered.

### SR-224: `checkpoint_lane` shows platform state (Info, accepted)

A tenant's readiness has `checkpoint_lane`: whether `[audit.sink]` is configured, and whether the platform's sink takes this tenant's checkpoints. That is the platform's state, shown to the tenant. It names neither the sink nor its errors, and a tenant has a stake in whether its checkpoints leave the server. Documented in the HTTP reference.

### SR-225: one egress list for every tenant (Info, accepted)

`egress_allow` is one list for all tenants: a range listed for one tenant's IdP is open to every tenant. A listed range is allowed whether public or not, so `0.0.0.0/0` or `::/0` opens loopback and `169.254.169.254` too; only the own-address check still holds. A list per tenant is not built. Documented in the threat model and the config reference.

### SR-226: an `egress_allow` range in NAT64 form read as IPv4 (High when configured, fixed)

- **What it was.** The fix of SR-218 taught the one address parser to read a NAT64 (`64:ff9b::/96`) address as the IPv4 address it carries, and that parser served both `own_addresses` and `egress_allow`. So an `egress_allow` entry `64:ff9b::/96` parsed as `0.0.0.0/0`, and `64:ff9b::a00:0/104` as `10.0.0.0/8`. An IPv4-mapped range (`::ffff:0:0/96`) did the same.
- **Effect.** High when an operator lists such a range, none otherwise: every tenant's names could resolve to loopback, `169.254.169.254` and the private ranges. Never released: the parser change came in the same branch.
- **Fix.** Two readings. `canonical_ip` reads only an IPv4-mapped address as IPv4, as before this branch; `own_ip` also reads a NAT64 one, and only `own_addresses` and the listeners use it. An `egress_allow` range keeps its literal meaning: `64:ff9b::/96` holds the NAT64 addresses only. A single IPv4-mapped address is the IPv4 address it carries; a range written in IPv4-mapped form is refused at start ("write it as an IPv4 range"), since it would otherwise read as the IPv4 range.
- **Tests.** `a_nat64_allow_range_is_only_the_nat64_addresses` (`127.0.0.1`, `169.254.169.254`, `10.x`, `8.8.8.8` and `0.0.0.0`, plain and IPv4-mapped, are outside both NAT64 entries; a NAT64 address is inside; the IPv4-mapped ranges are refused; the NAT64 form of an own address and a range in NAT64 form still count), `own_addresses_are_refused_at_every_port`.

### SR-227: a false `503` for a second probe (Low, fixed)

- **What it was.** One read of a tenant's head ran at a time, and any request that came while it ran answered `Busy`, so `degraded` and `503`, even for a healthy chain whose read would answer in a millisecond. Two probes at once, or a probe and the platform's list, made a ready tenant look down.
- **Fix.** A request that finds a read in flight waits for it, within 2 seconds of that read's start, and shares its answer (a `watch` channel). Only once that read is past its 2 seconds does a request answer `degraded` at once.
- **Tests.** `overlapping_probes_of_a_healthy_chain_share_one_read` (two probes and the list overlap one read held by a hook: both `200`, the list `ok`, the store read once), `a_stalled_chain_head_read_is_bounded_and_not_repeated`.

### SR-228: the interface snapshot at start and after its thread stopped (Low, fixed)

- **What it was.** The snapshot of SR-213 was read first by its thread, after `OwnListeners::of` returned, so tenants loaded at start ran without it; a single failed read dropped it; and a thread that died or hung left the last snapshot in force for ever.
- **Effect.** Low: the first two refused too much (a tenant URL at a wildcard listener's port refused at every address); the last failed open for any address added after the thread stopped.
- **Fix.** The first read is made before `start` returns; the process's snapshot is made and started the first time any `OwnListeners` is, so none can read a snapshot that was never started. A failed read keeps the last good one, and a snapshot counts for 30 seconds after its read: past that, with reads failing or no thread reading, the check fails closed. The reader and the clock are injected in the tests.
- **Tests.** `a_snapshot_lasts_its_grace_after_its_read_then_the_check_fails_closed`, `the_first_read_is_made_before_start_returns`, `the_listeners_of_a_config_read_a_snapshot_already_read`.

### SR-229: an address that comes onto the host, and pooled connections (Info, accepted)

An address that comes onto this host while the server runs (a virtual IP that fails over to it, an interface added) is refused at a wildcard listener's port only from the next read, up to 5 seconds later. A connection a tenant client opens to it in that window passes the connect layer, which checks only new connections, and the client's pool may reuse it for later requests while it stays open. reqwest has no way to drop a client's pooled connections when the snapshot changes, so this is documented, not closed: in the code (`OwnListenerLayer`), the config reference, the threat model and the CHANGELOG, with the advice to list virtual IPs in `own_addresses`, which are refused from the start.

### SR-230: an own-listener refusal hidden in the log (Info, fixed)

The refusal log of SR-221 kept one window per tenant and stage, so a tenant could keep that window busy with refusals of a name not listed and have a refusal for an own listener in the same minute left out. The window is now per tenant, stage and kind (own or not), and each line says which. Test `refusals_are_logged_once_a_window_and_an_own_one_is_never_hidden`, which also fails when the limiter is not used.

### SR-231: the list with every chain stalled (Info, fixed)

With every chain stalled, `GET /admin/tenants` took one 2-second bound per 4 tenants. It now answers within 5 seconds; a tenant whose head was not read by then is shown `not_ready` (with `chain` `not_read` since SR-238; `degraded` before), and the reads already started go on alone. Test `the_list_answers_within_its_deadline_with_every_chain_stalled`. The blocking thread and connection a stalled read holds are in SR-212.

### SR-232: other IPv6 forms of an own address (Info, accepted)

Only the IPv4-mapped form and the well-known NAT64 prefix are read as the IPv4 address they carry when matched against own addresses. A 6to4 (`2002::/16`) or ISATAP form, and an address under a NAT64 prefix the operator chose (RFC 6052 network-specific), are not; such an address passes as an IPv6 address unless it is listed. The config reference says to list those forms in `own_addresses` when a tenant's name can resolve to them.

### SR-233: the unbound-source guard untested (Info, fixed)

`all_bound_to` refused a state with a key source not bound to its tenant, but no test made a build with such a source, and the load-time test saw only IdP and actor sources. The guard already covers agents' and PEPs' `jwks_url` caches and SPIFFE bundle sources (`ClientSets::bound_to`, `clientauth.rs`), and the load-time capture now records them too. Tests `a_build_with_a_key_source_not_bound_to_the_tenant_is_refused` (the sources of one build made as if outside `with_egress`) and `the_load_checks_build_key_sources_under_the_tenants_rule` (an IdP and a `jwks_url` agent). What is checked is the handle each source holds; the reqwest client inside cannot be inspected for its resolver, so that it uses it is shown by behaviour: `no_tenant_client_takes_a_proxy_from_the_environment` and the own-listener connection tests of each client kind.
### SR-234: a tenant's policy reload named the egress rule's reason (Low, fixed)

- **What it was.** `POST /t/{tenant}/admin/policies/reload` loads the tenant again, and a refused load answered `422 policy_invalid` with the load's reason, which for a URL held the egress rule's text: an own listener, a range not listed, a name not listed. SR-215 accepted it, reasoning that the tenant's other files must be the ones loaded last, so a refusal only follows a change by the platform. SR-235 shows the tenant could load a file of its choosing, so it was a probe.
- **Effect.** Low: the same as SR-215 before its fix, one URL at a time, through a route the tenant's admin calls.
- **Fix.** A load for a tenant's own route (`spec::load_for_tenant_route`, `tenancy/spec.rs:339`) answers a refused URL with the field and the fixed text "refused by the egress rule" (`tenancy/spec.rs:521`); the reason goes to the platform's log with the tenant and the field, at most one line per tenant a minute.
- **Sweep.** Every route a tenant reaches, for a load of the tenant's files or a reason from one:
  - `POST /t/{tenant}/admin/policies/reload` (`tenancy/policy_reload.rs:287`): the only tenant route that loads `tenant.toml`. Fixed here; it shows the fixed text, and only for the files it compared (SR-235).
  - `POST /t/{tenant}/admin/keys/reload` (`tenancy/key_reload.rs:94`, `:308`): reads no tenant file. Its `iss`, `aud` and lifetimes come from the spec in force (`:353-362`), its key from the platform's key source (files under `[tenancy] keys_directory` or Vault, which no tenant writes); a refusal names the key source's error (`:423-433`), never an egress reason.
  - `GET /t/{tenant}/admin/readyz`: reads no file; enum values only.
  - The tenant's other routes (`/t/{tenant}/...`): built from the spec in force; a build error goes to the log (`tenancy/routes.rs:371-379`) and the tenant gets `404 tenant_unknown`. The proxy, notifiers and sinks as SR-215 traced.
  - `POST /admin/tenants/reload` and `GET /admin/tenants`, whose `refused_entries` and `last_error` carry the full reason (`tenancy/admin.rs:70`, `:97`, with the directory scrubbed): platform scope only (`operators.rs:1249-1260`); no tenant operator reaches them, and a platform operator's access grant to a tenant does not open them to the tenant.
  - The start and a takeover (`state.rs:1644`): the reason goes to the log.
- **Tests.** `a_load_for_a_tenant_route_uses_the_checked_file_and_names_no_egress_reason` (a literal address outside the list: the platform's load names the reason, the route's load only the fixed text), `a_policy_reload_answers_an_egress_refusal_with_the_fixed_text` (through the route, with a refusal injected at the load's URL check).

### SR-235: a `tenant.toml` swapped in during a policy reload (Low, fixed)

- **What it was.** The reload compared the digests of the tenant's files with those of its last tenants reload, then loaded the tenant, which read `tenant.toml` again. A tenant that writes its own directory could swap in a probe `tenant.toml` between the two, and the load's refusal answered for the probe.
- **Fix.** Three parts. The load reads `tenant.toml` once and goes on only when those bytes have the digest the reload compared (`tenancy/spec.rs:464`), else `409 tenant_files_changed`; the policy file was already read once from the bytes digested. Before a `policy_invalid` gives any reason, the reload reads the digests of the other files again (`tenancy/policy_reload.rs:317-332`) and answers `409 tenant_files_changed` when any changed, so a reason is only about the files compared.
- **Tests.** `a_tenant_file_swapped_in_during_a_policy_reload_gets_no_reason` (a hook swaps in a `tenant.toml` with a URL outside the list after the check: `tenant_files_changed`, and the answer names no address and no part of the rule), `another_file_swapped_in_during_a_policy_reload_gets_no_reason` (a secret file emptied after the check, so the load fails on it: `tenant_files_changed`).

### SR-236: the list's head reads with no term on Postgres (Low, fixed)

- **What it was.** `GET /admin/tenants` read each tenant's head in a task of its own (`tokio::spawn` in a `JoinSet`), which does not carry the request's `cluster::Scope`, and the read it started took its scope from that task, so it had none. On Postgres the server requires a term on every fenced read (`require_admission`, `crates/attenuo-server/src/cluster.rs:2171`); `Fence::acting_here` refuses a read with none (`crates/attenuo-audit/src/postgres/cluster.rs:358-412`), and `head()` is such a read (`query_entries` through `fenced_snapshot`, `crates/attenuo-audit/src/postgres/log.rs:1645`, `:820`). So the list showed every tenant's chain `degraded` and `not_ready` on Postgres. A tenant's own route was right: its read ran in the request's task.
- **Fix.** Each of the list's tasks runs under the request's scope (`cluster::scoped`), and so does the read each one starts.
- **Tests.** `a_head_read_runs_under_the_scope_of_the_request_that_started_it` (a hook records the scope each read runs under, for a tenant's probe and for the list), and on a real Postgres `a_tenants_readiness_reads_its_chain_under_the_requests_term_on_postgres` (through the node's own HTTP server: `GET /t/{tenant}/admin/readyz` and the list show `chain` `ok` for two tenants, and a read with no term fails).

### SR-237: a head read started under the lock (Info, fixed)

`read_head` started the read while it held the lock on the reads in flight. The read's guard takes that lock when it is dropped, and a runtime that shuts down drops a task it is given at once, unrun, so the thread would wait on a lock it held itself. The read now starts once the lock is released. Test `a_head_read_dropped_unrun_by_a_runtime_that_shuts_down_answers` (a read started from a runtime that shuts down answers, and leaves no read in flight).

### SR-238: a tenant not read by the list looked like a failed read (Info, fixed)

A tenant whose head the list had not read within its 5 seconds was shown with `chain` `degraded`, as for a read that failed or timed out, so an operator could not tell a slow list from a broken chain. It is now `not_read`, still `not_ready`, and documented in the HTTP reference. Test `the_list_answers_within_its_deadline_with_every_chain_stalled`.

### SR-239: `64:ff9b::/96` in `own_addresses` (Info, accepted)

An `own_addresses` range in NAT64 form counts for the IPv4 range it carries (SR-218), so `own_addresses = ["64:ff9b::/96"]` makes every IPv4 address own: every tenant URL and name that reaches IPv4 is refused. That refuses more, never less, and is what the entry says when read that way. The config reference now says so.

### SR-240: a store call that never returns (Info, accepted)

A head read past its 2 seconds keeps its place until the store call ends, and the tenant's `chain` is `degraded` meanwhile. On Postgres the call is bounded: each store call has a client-side deadline (`io_timeout`, `crates/attenuo-audit/src/postgres/mod.rs:11-13`, `:342`, 10 seconds by default at `:398`, `[store] io_timeout_ms`), after a wait of at most `checkout_timeout` (5 seconds) for a connection, and `statement_timeout` (`:346-348`) bounds the statement on the server too. On SQLite it is not: `head()` waits for the store's read connection with no bound (`crates/attenuo-audit/src/sqlite/log.rs:2113-2118`, a `Mutex`), and SQLite's `busy_timeout` (5 seconds, `crates/attenuo-audit/src/sqlite/connection.rs:16`) bounds only its file locks, not a stalled disk. Documented in the HTTP reference.

### SR-241: the very first interface read fails (Info, accepted)

When the first read of this host's interfaces fails, there is no good read to keep, so every address counts as this host's at the port of a listener on the unspecified address. A tenant whose URL is a literal address at such a port is then refused when it loads, and stays unloaded until a tenants reload after a read has worked; a name is checked at each request and recovers on its own. This refuses more, never less. Documented in the config reference.

## Tried and held

- **One tenant cannot read another's readiness.** At alpha's readiness route, beta's viewer, operator and admin, and a platform viewer or admin without an access grant, get exactly the answer of an unknown tenant (`404 tenant_unknown`: status, headers and body). So do alpha's operators at beta's route. A platform admin with a grant to alpha sees alpha's checks, and still not beta's. Test `a_tenants_readyz_is_unknown_to_another_tenants_operators`.
- **The answer names no tenant.** No member of a tenant's readiness names a tenant, and `/readyz` does not change when a tenant's notifier is held or its chain fails. Test `each_tenants_readyz_is_its_own_parts`.
- **A name that resolves otherwise the second time.** The client connects only to the addresses of the lookup that was checked for that connection. A name that answers another listener first and an own listener second, at the same port, reaches the other listener once and is refused the second time; in the other order, the reverse. The own listener accepts nothing, and each connection makes one lookup. Test `a_name_that_resolves_otherwise_the_second_time_is_connected_where_it_was_checked`.
- **Redirects.** No tenant client follows one. Tests `a_redirect_out_of_the_list_is_not_followed` and `a_redirect_to_an_own_listener_is_not_followed`.
- **Without tenancy.** With `[tenancy]` absent, there is no readiness route, `/readyz` has the same checks as before, and the egress metric is not shown. Test `without_tenancy_no_readiness_route_or_egress_metric_is_there`.

## Mutation checks

Each guard was removed by hand, a named test failed, and the guard was put back:

| Guard removed | Test that failed |
|---|---|
| The resolver keeps own-listener addresses | `a_name_that_resolves_to_an_own_listener_opens_no_connection`, `a_name_that_resolves_otherwise_the_second_time_is_connected_where_it_was_checked`, `an_own_listener_sees_no_connection_from_a_tenant_client`, `a_tenant_url_that_resolves_to_an_own_listener_is_never_sent_a_request`, `a_tenant_upstream_that_resolves_to_an_own_listener_is_never_sent_a_request` |
| `ClientEgress::check_target` admits any origin | `a_client_sends_to_its_own_origins_only` |
| The resolver looks up a name of no origin | `a_client_sends_to_its_own_origins_only` |
| No bound on learnt origins | `a_client_sends_to_its_own_origins_only` |
| A refusal at `target` is not counted | `a_name_that_resolves_to_an_own_listener_opens_no_connection` |
| The connect layer has no own listeners | `the_connect_layer_still_drops_a_connection_to_an_own_listener` |
| The egress metric is shown without tenancy | `without_tenancy_no_readiness_route_or_egress_metric_is_there` |
| The readiness route mounted outside the admin gate | `a_tenants_readyz_is_unknown_to_another_tenants_operators` |
| The readiness route always answers `200` | `each_tenants_readyz_is_its_own_parts`, `a_tenant_whose_chain_cannot_be_read_is_not_ready_at_its_route_and_in_the_list` |

The second round ran the table above again (every row still fails its tests) and these:

| Guard removed | Test that failed |
|---|---|
| Unread interfaces count as no address of this host (fail open) | `with_the_interfaces_unread_a_wildcard_listeners_port_is_refused_everywhere` |
| `own_addresses` not checked | `own_addresses_are_refused_at_every_port` |
| A NAT64 address not read as its IPv4 address | `own_addresses_are_refused_at_every_port` |
| The resolver returns the whole answer, own addresses included | `a_mixed_answer_keeps_only_the_addresses_that_are_not_own` |
| `OwnListeners::of` leaves out the forwarded-client-cert listener | `own_listeners_of_a_config_hold_every_listener_and_own_address` |
| `OwnListeners::of` leaves out the metrics listener | `own_listeners_of_a_config_hold_every_listener_and_own_address` |
| `OwnListeners::of` leaves out the console listener | `own_listeners_of_a_config_hold_every_listener_and_own_address` |
| A key source's configured origins not added | `each_key_source_learns_within_its_own_bound` |
| `no_proxy()` left out of `ClientEgress::apply` | `no_tenant_client_takes_a_proxy_from_the_environment` |
| The notifier sends without `check_target` | `a_tenant_webhook_sends_nothing_where_egress_does_not_allow` |
| The export sink sends without `check_target` | `a_tenant_sink_sends_nothing_where_egress_does_not_allow`, `a_refused_send_reads_the_same_whatever_the_reason` |
| The export sink shows the reason of a refusal before the request | `a_refused_send_reads_the_same_whatever_the_reason`, `a_tenant_sink_sends_nothing_where_egress_does_not_allow` |
| The export sink shows the reason of a refusal by the resolver | `a_refused_send_reads_the_same_whatever_the_reason` |
| The notifier shows the reason of a refusal | `a_tenant_webhook_sends_nothing_where_egress_does_not_allow` |
| A state with an unbound key source is built | `a_state_with_a_source_not_bound_to_its_tenant_is_refused` |
| A key cache made without the tenant's rule | `every_file_a_build_reads_is_the_checked_one` |
| The load-time checks run outside the tenant's rule | `the_load_checks_build_key_sources_under_the_tenants_rule` |
| No timeout on the head read | `a_stalled_chain_head_read_is_bounded_and_not_repeated` (it hangs) |
| Head reads not one per tenant at a time | `a_stalled_chain_head_read_is_bounded_and_not_repeated` |
| `GET /admin/tenants` reads without a cap | `the_list_reads_at_most_its_cap_of_heads_at_once` |
| No rate limit on log lines | `one_line_per_key_and_window` |
| `192.88.99.0/24` counted as public | `only_public_addresses_pass_without_a_range` |
| `2001:20::/28` counted as public | `only_public_addresses_pass_without_a_range` |

The third round:

| Guard removed | Test that failed |
|---|---|
| An `egress_allow` range reads NAT64 addresses as IPv4 | `a_nat64_allow_range_is_only_the_nat64_addresses` |
| An `own_addresses` range does not read NAT64 addresses as IPv4 | `a_nat64_allow_range_is_only_the_nat64_addresses` |
| A range in IPv4-mapped form accepted in `egress_allow` | `a_nat64_allow_range_is_only_the_nat64_addresses` |
| A request during a read of the head answers `degraded` at once | `overlapping_probes_of_a_healthy_chain_share_one_read` |
| No deadline on `GET /admin/tenants` | `the_list_answers_within_its_deadline_with_every_chain_stalled` |
| The first read of the interfaces made after `start` returns | `the_first_read_is_made_before_start_returns`, `the_listeners_of_a_config_read_a_snapshot_already_read` |
| A failed read drops the snapshot | `a_snapshot_lasts_its_grace_after_its_read_then_the_check_fails_closed` |
| A snapshot never ages out | `a_snapshot_lasts_its_grace_after_its_read_then_the_check_fails_closed` |
| The process's snapshot never started | `the_listeners_of_a_config_read_a_snapshot_already_read` |
| Refusals logged without the limiter | `refusals_are_logged_once_a_window_and_an_own_one_is_never_hidden` |
| The log key without own or not | `refusals_are_logged_once_a_window_and_an_own_one_is_never_hidden` |
| `build_checked` without `all_bound_to` | `a_build_with_a_key_source_not_bound_to_the_tenant_is_refused` |
| Agents' key sources left out of `ClientSets::bound_to` | `the_load_checks_build_key_sources_under_the_tenants_rule` |

The fourth round:

| Guard removed | Test that failed |
|---|---|
| A tenant route's load names the egress reason | `a_load_for_a_tenant_route_uses_the_checked_file_and_names_no_egress_reason`, `a_policy_reload_answers_an_egress_refusal_with_the_fixed_text` |
| The load does not compare `tenant.toml` with the digest checked | `a_load_for_a_tenant_route_uses_the_checked_file_and_names_no_egress_reason` (the route test still passes: the second read of the files answers `tenant_files_changed` too) |
| No second read of the other files before a reason | `another_file_swapped_in_during_a_policy_reload_gets_no_reason` |
| The list's tasks without the request's scope | `a_head_read_runs_under_the_scope_of_the_request_that_started_it`, `a_tenants_readiness_reads_its_chain_under_the_requests_term_on_postgres` |
| The head read's task without the request's scope | `a_head_read_runs_under_the_scope_of_the_request_that_started_it`, `a_tenants_readiness_reads_its_chain_under_the_requests_term_on_postgres` |
| The head read started under the lock | `a_head_read_dropped_unrun_by_a_runtime_that_shuts_down_answers` (it hangs, and the test fails at its 20-second bound) |
| A tenant not read shown `degraded` | `the_list_answers_within_its_deadline_with_every_chain_stalled` |

Not a separate row: dropping the check that answers `degraded` at once for a read past its bound changes nothing, since a request then waits until a deadline that has already passed and times out at once, with the same answer.

## Differences from the design

The design (section 4.6) says one client per origin, with a learnt key location getting its own client, cached by origin. Instead:

- A notifier, an export sink and a tenant's proxy are each bound to the fixed set of their URLs' origins. The proxy takes one client for all its upstreams.
- The key fetches of one tenant state share one learning set.

A client still sends only to its own origins, and the resolver drops an address that is an own listener at any port of the name's origins, which refuses at least as much as one client per origin. The difference is within one tenant state: its key sources share one set, so a client of one source resolves a name for an origin another source of the same tenant named or learnt. Each source learns at most 4 origins of its own (SR-219), and no two tenants share a set, so this widens nothing across tenants. Also not in the design: `[tenancy] own_addresses` (SR-214), the fail-closed snapshot of the interfaces (SR-213), and the fixed refusal text (SR-215). The design now has an "as built" note.
