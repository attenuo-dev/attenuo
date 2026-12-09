# Security review, pass 24

- Date: 2026-12-09
- Branch: `feat/tenant-readiness-egress` (base: `d65fbdcc` on main)
- Related: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md), [enabling tenancy and importing tenants](../design/tenancy-enable-and-import.md) (sections 4.5 and 4.6), [pass 21](security-review-2026-12-09-pass21.md), [threat model](../spec/threat-model.md)

## Scope and method

Two changes to tenancy, which this release still refuses to turn on:

- **A tenant's readiness.** `GET /t/{tenant}/admin/readyz` (role `viewer`, a tenant's own route) and the `ready` member of each tenant in `GET /admin/tenants`.
- **The tenant egress check below TLS.** A tenant's HTTP client used to find out that it had connected to one of this server's own listeners only once the connection was made, and over `https://` after the TLS handshake. Now each tenant client is bound to the origins (scheme, host and port) it sends to, and its resolver drops every address that is an own listener at those ports, so no TCP connection is opened to one.

The code read was `crates/attenuo-server/src/tenancy/egress.rs`, every place a tenant client is made (`idp/jwks.rs`, `client_spiffe.rs`, `notify.rs`, `audit_export/http.rs`, `tenancy/proxy.rs`), `tenancy/readiness.rs`, `tenancy/admin.rs` and `tenancy/admin_routes.rs`. The attackers are a tenant who writes its own directory (A10 of the threat model) and a tenant's operator who wants to learn about another tenant. Each guard was checked by removing it and seeing a named test fail.

Six findings. The numbers start at SR-180. That is a range set aside for this pass while other review passes are open on other branches, so they may be renumbered when the passes are merged. Two are fixed on this branch; four are accepted.

## Summary

| Severity | Found | Fixed (here) | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 |
| Low | 1 | 1 (SR-180) | 0 | 0 |
| Info | 5 | 1 (SR-181) | 0 | 4 (SR-182 to SR-185) |
| **Total** | **6** | **2** | **0** | **4** |

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-180 | Low | `tenancy::egress` | A tenant client opened a TCP connection, and made a TLS handshake, to one of the server's own listeners before it dropped the connection | Fixed: the resolver drops such addresses before any connection |
| SR-181 | Info | `tenancy::egress`, notifiers, export sinks, proxy | A tenant client could be used for any URL the list allows, not only the ones it was made for | Fixed: each client is bound to its origins |
| SR-182 | Info | key fetches | A tenant's key fetches learn new origins at run time | Accepted: each is checked first, and at most 64 are learnt per tenant state |
| SR-183 | Info | `tenancy::egress` | A literal IP address in a URL never reaches the resolver | Accepted: checked before each request and again at connect |
| SR-184 | Info | `OwnListeners` | A listener on port 0 is not one of the own listeners | Accepted: the port is not known until bind |
| SR-185 | Info | `GET /admin/tenants` | Each call reads every served tenant's audit head | Accepted: admin only |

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

A discovery document can name a key URL on another origin, and the tenant writes the discovery URL. So the key-fetch clients of one tenant state cannot be bound in advance. They learn an origin when its URL passes the egress check (the list and the own listeners). They learn at most `MAX_LEARNT_ORIGINS` (64). After that, a new origin is refused until the tenant's state is built again. A URL the rule refuses is never learnt. The learnt set is shared by the key fetches of that state, which is only stricter: an address is dropped when it is an own listener at any learnt port of its name.

### SR-183: literal addresses skip the resolver (Info, accepted)

The HTTP client connects to a literal IP address without asking the resolver. So for a URL such as `https://10.0.0.5:8443/` the resolver cannot help. `ClientEgress::check_target` checks a literal address against the list and the own listeners before each request, every caller calls it, and the connect layer checks the peer again. A redirect is never followed, so no literal address reaches the client unchecked. Test `internal_addresses_are_refused_before_any_connection` covers loopback, link-local, private ranges and IPv4-mapped IPv6, written as literals and as names.

### SR-184: listeners on port 0 (Info, accepted)

A listener configured with port 0 gets its port from the system when it binds, so it is not in the list of own listeners. This was already so before this change. Tests use port 0. In production a listener has a fixed port.

### SR-185: `GET /admin/tenants` reads each tenant's audit head (Info, accepted)

To fill `ready`, each call reads the audit head of every served tenant, on the blocking pool. The cost grows with the number of tenants. Only the platform's admins can call it, and the read is the same one `/readyz` makes for the default tenant. A standby does not read.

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
| The readiness route always answers `200` | `each_tenants_readyz_is_its_own_parts` |

## Differences from the design

The design (section 4.6) says one client per origin, with a learnt key location getting its own client, cached by origin. Instead:

- A notifier, an export sink and a tenant's proxy are each bound to the fixed set of their URLs' origins. The proxy takes one client for all its upstreams.
- The key fetches of one tenant state share one learning set.

Both are as safe as one client per origin. A client still sends only to its own origins, and the resolver drops an address that is an own listener at any port of the name's origins, which refuses at least as much.
