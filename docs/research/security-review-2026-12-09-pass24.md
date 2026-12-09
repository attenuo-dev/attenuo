# Security review, pass 24

- Date: 2026-12-09
- Branch: `feat/tenant-readiness-egress` (base: `d65fbdcc` on main)
- Related: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md), [enabling tenancy and importing tenants](../design/tenancy-enable-and-import.md) (sections 4.5 and 4.6), [pass 21](security-review-2026-12-09-pass21.md), [threat model](../spec/threat-model.md)

## Scope and method

Two changes to tenancy, which this release still refuses to turn on:

- **A tenant's readiness.** `GET /t/{tenant}/admin/readyz` (role `viewer`, a tenant's own route) and the `ready` member of each tenant in `GET /admin/tenants`.
- **The tenant egress check below TLS.** A tenant's HTTP client used to find out that it had connected to one of this server's own listeners only once the connection was made, and over `https://` after the TLS handshake. Now each tenant client is bound to the origins (scheme, host and port) it sends to, and its resolver drops every address that is an own listener at those ports, so no TCP connection is opened to one.

The code read was `crates/attenuo-server/src/tenancy/egress.rs`, every place a tenant client is made (`idp/jwks.rs`, `client_spiffe.rs`, `notify.rs`, `audit_export/http.rs`, `tenancy/proxy.rs`), `tenancy/readiness.rs`, `tenancy/admin.rs` and `tenancy/admin_routes.rs`. The attackers are a tenant who writes its own directory (A10 of the threat model) and a tenant's operator who wants to learn about another tenant. Each guard was checked by removing it and seeing a named test fail.

A second round of review on the same branch found thirteen more (SR-186 to SR-198): how the check behaves when this host's interfaces cannot be read, addresses of this server that are not its interfaces, what a tenant can learn from a refusal, the cost of a readiness read, and gaps in the tests and the docs. They are below the first six.

Nineteen findings. The numbers start at SR-180. That is a range set aside for this pass while other review passes are open on other branches, so they may be renumbered when the passes are merged. Thirteen are fixed on this branch; six are accepted.

## Summary

| Severity | Found | Fixed (here) | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 |
| Low | 7 | 7 (SR-180, SR-186 to SR-191) | 0 | 0 |
| Info | 12 | 6 (SR-181, SR-192 to SR-196) | 0 | 6 (SR-182 to SR-185, SR-197, SR-198) |
| **Total** | **19** | **13** | **0** | **6** |

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-180 | Low | `tenancy::egress` | A tenant client opened a TCP connection, and made a TLS handshake, to one of the server's own listeners before it dropped the connection | Fixed: the resolver drops such addresses before any connection |
| SR-181 | Info | `tenancy::egress`, notifiers, export sinks, proxy | A tenant client could be used for any URL the list allows, not only the ones it was made for | Fixed: each client is bound to its origins |
| SR-182 | Info | key fetches | A tenant's key fetches learn new origins at run time | Accepted: each is checked first, and each key source learns at most 4 beyond the ones its entry names |
| SR-183 | Info | `tenancy::egress` | A literal IP address in a URL never reaches the resolver | Accepted: the proxy checks its upstreams once, at mount; the other clients before each request; all again at connect |
| SR-184 | Info | `OwnListeners` | A listener on port 0 is not one of the own listeners | Accepted: the port is not known until bind |
| SR-185 | Info | `GET /admin/tenants` | Each call reads every served tenant's audit head | Accepted: admin only, now bounded (SR-189) |
| SR-186 | Low | `OwnListeners` | When this host's interfaces could not be read, the check failed open | Fixed: it fails closed, from a snapshot read off the request threads |
| SR-187 | Low | `OwnListeners` | An address that reaches this server through a load balancer, a NAT or another node could not be refused | Fixed: `[tenancy] own_addresses`, refused at any port |
| SR-188 | Low | export sinks, notifiers | A refusal told a tenant why: an own listener, an internal address or a name outside the list | Fixed: one fixed text; the reason goes to the platform's log |
| SR-189 | Low | readiness | A readiness read of a stalled chain had no bound, and the list read every head one after another | Fixed: 2 seconds, one read per tenant at a time, 4 at once in the list |
| SR-190 | Low | `is_public` | Five special-purpose ranges counted as public | Fixed |
| SR-191 | Low | `OwnListeners` | A NAT64 form of an own address was not matched | Fixed |
| SR-192 | Info | key fetches | One key source could use up the learnt-origin allowance of its whole tenant state | Fixed: an allowance per source; the origins an entry names are not counted |
| SR-193 | Info | tenant clients | No test showed that a tenant client takes no proxy from the environment | Fixed: a test per client kind |
| SR-194 | Info | logs | A tenant could make the platform log one line per request | Fixed: at most one line per tenant and stage a minute |
| SR-195 | Info | tenant state | The load-time checks ran outside the tenant's egress rule, and a key source made outside it would have gone unnoticed | Fixed: the checks run under it, and a state with a source not bound to its tenant is not built |
| SR-196 | Info | readiness | A branch reported the chain `ok` without reading it | Fixed: the branch is gone |
| SR-197 | Info | readiness | `checkpoint_lane` shows a tenant a part of the platform's state | Accepted: documented |
| SR-198 | Info | `egress_allow` | One list for every tenant, and a wide range opens loopback and metadata | Accepted: documented; a list per tenant is not built |

## Findings

### SR-180: a TLS handshake reached an own listener (Low, fixed)

- **What it was.** A tenant client resolved a name through the egress resolver, which knows the name but not the port. So it could not tell whether an address was one of this server's own listeners. That was left to a layer over the connector, which sees the peer only after the connection is made. Over `https://` that layer runs after the TLS handshake. A tenant upstream, notifier, export sink or key URL named by a host that resolves to this host therefore made a TCP connection, and a TLS handshake with the server name of the tenant's choosing, to the platform's own listener before it was dropped. No request was written.
- **Effect.** The listener saw connections and handshakes it should not have seen: a way to probe it, to fill its accept queue, and to make it log failed handshakes. Low: no request reached it.
- **Fix.** Every tenant client is now made from a `ClientEgress`, bound to the origins it sends to. The resolver looks up a name only for one of those origins, and drops every address that is an own listener at any port of that name's origins. With none left, the lookup fails and no connection is opened. The connect layer stays as a second layer. A new counter, `egress_own_listener_refused_total{stage}`, shows each refusal by where it was made: `resolve`, `target` or `connect`. It is shown only with tenancy on.
- **Tests.** Each one checks, with a listener that counts accepted connections, that none is accepted:
  - `a_name_that_resolves_to_an_own_listener_opens_no_connection` (`http://` and `https://`, a name that resolves to an IPv4-mapped IPv6 address, `localhost`, and literal addresses; the same name at another port is still reached)
  - `an_own_listener_sees_no_connection_from_a_tenant_client` (the admin listener over TLS, with a certificate the tenant's export sink trusts, and a sink URL whose name resolves to it; counts TLS handshakes too, and expects none)
  - `a_tenant_upstream_that_resolves_to_an_own_listener_is_never_sent_a_request`
  - `a_redirect_to_an_own_listener_is_not_followed`

### SR-181: tenant clients were not bound to their URLs (Info, fixed)

- **What it was.** A notifier, export sink or proxy client could send to any URL the list allowed. Only the code that held the client kept it to its own URL.
- **Fix.** `Egress::for_urls` binds a client to the origins of its URLs when it is made. `ClientEgress::check_target` refuses any other origin before each request, and the resolver refuses to look up a name that is not the host of one of its origins. A notifier or sink whose URL the list refuses now fails when it is built, not at each send.
- **Tests.**
  - `a_client_sends_to_its_own_origins_only`: another port, scheme or host is refused, and nothing is looked up.
  - The notifier and export sink tests: a client built for one address and then pointed at another is refused.

### SR-182: key fetches learn origins (Info, accepted)

A discovery document can name a key URL on another origin, and the tenant writes the discovery URL. So the key-fetch clients of one tenant state cannot be bound in advance. Each key source starts with the origins of the URLs its entry names (its `jwks_url`, or its issuer's discovery URL), and learns an origin when its URL passes the egress check (the list and the own addresses). Each source learns at most `MAX_LEARNT_PER_SOURCE` (4) more; after that, a new origin is refused, with a warning in the platform's log at most once a minute per tenant, until the tenant's state is built again. A URL the rule refuses is never learnt. The origins of one state are one set, so a client resolves a name for any origin in it; that is only stricter, since an address is dropped when it is an own listener at any port of its name in the set. Each state has its own set, so no two tenants share one.

### SR-183: literal addresses skip the resolver (Info, accepted)

The HTTP client connects to a literal IP address without asking the resolver. So for a URL such as `https://10.0.0.5:8443/` the resolver cannot help. A notifier, an export sink and a key fetch call `ClientEgress::check_target` before each request, which checks a literal address against the list and the own addresses. The proxy does not: it checks each upstream URL once, when it is mounted, and then only the connect layer checks the peer. So an upstream whose literal address becomes an own address after the mount (an interface added, or `own_addresses` changed without a new state) is refused at connect, after the TCP connection, and over `https://` after the handshake. A redirect is never followed, so no literal address reaches a client unchecked. Test `internal_addresses_are_refused_before_any_connection` covers loopback, link-local, private ranges and IPv4-mapped IPv6, written as literals and as names.

### SR-184: listeners on port 0 (Info, accepted)

A listener configured with port 0 gets its port from the system when it binds, so it is not in the list of own listeners. This was already so before this change. Tests use port 0. In production a listener has a fixed port.

### SR-185: `GET /admin/tenants` reads each tenant's audit head (Info, accepted)

To fill `ready`, each call reads the audit head of every served tenant, on the blocking pool. The cost grows with the number of tenants. Only the platform's admins can call it, and the read is the same one `/readyz` makes for the default tenant. Since SR-189 each read is bounded, and at most 4 run at once.

### SR-186: unread interfaces failed open (Low, fixed)

- **What it was.** A listener on `0.0.0.0` or `::` counts at every address of this host. Which addresses those are came from a read of the network interfaces, made inside the resolver's future. When that read failed, only loopback and the unspecified address counted as this host, so a tenant URL at another address of this host, at the port of such a listener, passed every check and reached the listener with a request.
- **Effect.** Low: the read fails rarely and a tenant cannot make it fail, but when it does the check that keeps a tenant off the admin and metrics listeners is off. The read also ran on an async thread.
- **Fix.** A thread of its own reads the interfaces every 5 seconds and keeps a snapshot. No check reads them itself. Before the first read and after a failed one, every address counts as this host's at the port of a listener on the unspecified address, so the check refuses more, never less. A warning is logged at most every ten minutes.
- **Tests.** `with_the_interfaces_unread_a_wildcard_listeners_port_is_refused_everywhere` goes through the resolver with a wildcard listener and an address that is not loopback; `this_host_is_its_interface_addresses_not_what_a_bind_accepts`.

### SR-187: own addresses the server cannot see (Low, fixed)

- **What it was.** A load balancer's or a virtual IP's address, a NAT address, or another node of the cluster reaches this server's listeners, but is not an address of this host's interfaces. Nothing refused it.
- **Effect.** Low: a tenant URL at such an address, inside `egress_allow`, reached this server's listeners with a request of the tenant's choosing, from the server's own host.
- **Fix.** `[tenancy] own_addresses`: IP addresses and CIDR ranges, set by the platform only and checked at start. They are refused at any port, not only the listeners' ports, since such a device may send another port to a listener and the server cannot see how it maps them. What stays open: an address of this kind the operator did not list.
- **Tests.** `own_addresses_are_refused_at_every_port`, `own_listeners_of_a_config_hold_every_listener_and_own_address`, `the_enabled_checks` (an entry that does not parse stops the start).

### SR-188: a refusal told the tenant why (Low, fixed)

- **What it was.** An export sink's `last_error`, which the tenant reads at `GET /t/{tenant}/admin/audit/export/sinks`, held the egress rule's reason: that the address was one of the server's own listeners, or was not in a listed range, or that the name was not listed.
- **Effect.** Low: a tenant could map which addresses and ports are the server's own, and what the list holds, one sink URL at a time.
- **Fix.** Every refusal shows as "refused by the egress rule", at every stage (`target`, `resolve`, `connect`); the reason goes to the platform's log with the tenant. Checked, tenant-visible: the export sinks route (`last_error`, fixed text now); the notifiers (no tenant route shows their errors; readiness shows only `ok`, `degraded`, `held` or `off`; their error is the fixed text too); the key fetch errors of IdPs, actor trust, `jwks_url` agents and SPIFFE bundles (a tenant's caller gets a fixed code such as `jwks_unavailable`, the detail only in the log, SR-17); the proxy's upstream error (a fixed `upstream_unreachable`, the error only in the log); readiness (enum values only); audit records (no error text).
- **Tests.** `a_refused_send_reads_the_same_whatever_the_reason` (an own listener, an internal address, a name outside the list, and a listed name that resolves to an own listener read the same, and no listener is connected to); the notifier and sink tests assert the fixed text.

### SR-189: an unbounded readiness read (Low, fixed)

- **What it was.** The read of a tenant's chain head had no timeout, and `GET /admin/tenants` read every tenant's head one after another.
- **Effect.** Low: a tenant's stalled store held each readiness request, and one blocking thread per request, until it answered; the platform's list waited for it too.
- **Fix.** Each read has 2 seconds. One read per tenant runs at a time: a read that timed out keeps its place until it really ends, and a request meanwhile answers `degraded` at once. The list reads at most 4 heads at once. The tenant route counts in the tenant's admin share of requests in flight (`/t/{tenant}/admin/*`; only `/readyz` itself is not shed).
- **Tests.** `a_stalled_chain_head_read_is_bounded_and_not_repeated` (a stall injected in the read, no sleep), `a_tenant_whose_chain_cannot_be_read_is_not_ready_at_its_route_and_in_the_list`, `the_list_reads_at_most_its_cap_of_heads_at_once`.

### SR-190: special-purpose ranges counted as public (Low, fixed)

`is_public` let a listed name resolve to `192.88.99.0/24` (6to4 relay anycast), `::ffff:0:0:0/96` (IPv4-translated, which a SIIT gateway turns into the IPv4 address it carries), `3fff::/20` (documentation), `5f00::/16` (segment routing) and `2001:20::/28` (ORCHIDv2) without a listed range. They are not public now. Test: the table in `only_public_addresses_pass_without_a_range`.

### SR-191: NAT64 forms of own addresses (Low, fixed)

An address in `64:ff9b::/96` reaches, through a NAT64 gateway, the IPv4 address it carries, but the own-address check compared it as IPv6. It is now read as that IPv4 address, as an IPv4-mapped address already was, and an `own_addresses` range written in either form counts for both. Test: `own_addresses_are_refused_at_every_port` (a range written as IPv4 refuses its NAT64 form).

### SR-192: one learnt-origin allowance per tenant state (Info, fixed)

The 64 origins a tenant state could learn were shared by all its key sources, and the origins the entries name counted against them. So one source with a discovery document full of key URLs used up the allowance of the others, and their own configured URLs were then refused. Now each source has its own allowance of 4, and the configured origins are added without counting. A warning is logged, at most once a minute per tenant, when a source is full. Test `each_key_source_learns_within_its_own_bound`, which also checks that two tenants never share a set.

### SR-193: no test of the proxy variables (Info, fixed)

`ClientEgress::apply` sets `no_proxy()`, but no test showed it. A proxy from the environment would make the resolver check the proxy's name, not the target's. Test `no_tenant_client_takes_a_proxy_from_the_environment` builds a key fetch, the upstream client, a notifier and an export sink with `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` set to a listener that counts its connections, and finds none; a control client built without the rule goes to the proxy. The variables are process-wide, so the test runs the test binary again in a process of its own for this test alone.

### SR-194: logs a tenant could flood (Info, fixed)

The readiness warning and the refusal lines were logged once per request. A tenant could fill the platform's log. Now each is logged at most once a minute per tenant (and stage, for a refusal), with the count of lines left out. The resolve stage now logs too, with the tenant.

### SR-195: key sources outside the tenant's rule (Info, fixed)

The checks a `tenant.toml` goes through when it loads made key sources outside `with_egress`, so with the platform's rule. They are dropped when the check ends, but nothing would have noticed a client of a tenant made that way. Now they run under the tenant's rule, and the build of a tenant state counts its key sources not bound to it and fails when there is one. Tests `a_state_with_a_source_not_bound_to_its_tenant_is_refused`, `the_load_checks_build_key_sources_under_the_tenants_rule` and `every_file_a_build_reads_is_the_checked_one` (each of the five key sources of a full state is bound to its tenant).

### SR-196: `ok` for a chain not read (Info, fixed)

The readiness code had a branch for a node that does not read its stores, which reported the chain as its keys said, so `ok`, without a read. Both routes are leader-only, so the branch never ran; it is gone, and the chain is `ok` only after a read answered.

### SR-197: `checkpoint_lane` shows platform state (Info, accepted)

A tenant's readiness has `checkpoint_lane`: whether `[audit.sink]` is configured, and whether the platform's sink takes this tenant's checkpoints. That is the platform's state, shown to the tenant. It names neither the sink nor its errors, and a tenant has a stake in whether its checkpoints leave the server. Documented in the HTTP reference.

### SR-198: one egress list for every tenant (Info, accepted)

`egress_allow` is one list for all tenants: a range listed for one tenant's IdP is open to every tenant. A listed range is allowed whether public or not, so `0.0.0.0/0` or `::/0` opens loopback and `169.254.169.254` too; only the own-address check still holds. A list per tenant is not built. Documented in the threat model and the config reference.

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

## Differences from the design

The design (section 4.6) says one client per origin, with a learnt key location getting its own client, cached by origin. Instead:

- A notifier, an export sink and a tenant's proxy are each bound to the fixed set of their URLs' origins. The proxy takes one client for all its upstreams.
- The key fetches of one tenant state share one learning set.

A client still sends only to its own origins, and the resolver drops an address that is an own listener at any port of the name's origins, which refuses at least as much as one client per origin. The difference is within one tenant state: its key sources share one set, so a client of one source resolves a name for an origin another source of the same tenant named or learnt. Each source learns at most 4 origins of its own (SR-192), and no two tenants share a set, so this widens nothing across tenants. Also not in the design: `[tenancy] own_addresses` (SR-187), the fail-closed snapshot of the interfaces (SR-186), and the fixed refusal text (SR-188). The design now has an "as built" note.
