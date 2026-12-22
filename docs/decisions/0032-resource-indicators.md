---
status: accepted
date: 2026-12-22
decision-makers: [7Mudit]
consulted: []
informed: []
---

# ADR-0032. Resource indicators (RFC 8707): a token bound to the MCP endpoints it names, carried in `aud` after the audience, only narrowed by an exchange, refused with `401` elsewhere

## Context and Problem Statement

[ADR-0031](0031-mcp-oauth-discovery.md) made attenuo discoverable by MCP clients, and named one gap with the MCP authorization specification. Every token had the same `aud`, `[issuer] audience`, and `resource` at `POST /token` was ignored. So a token for `github` was accepted at `/mcp/files`. What kept it from doing anything there was its capabilities (`server:tool`), checked on every call: its `tools/list` came back empty and each `tools/call` was refused with `capability_denied`.

The MCP specification asks two things here. A client sends `resource` (RFC 8707) with the canonical URI of the MCP server it wants a token for. An MCP server must check that a token was issued for it, and refuse it otherwise. A token that names no audience, or another one, must not be accepted.

Capabilities already bound a token's *actions* to one upstream, so this is mostly about the token *itself*. A token that leaks from the path of one upstream (a log, a gateway, an MCP client that sends it to the wrong place) should not be accepted at another, even to list nothing. And a client that follows the specification should get what it asked for.

How should a token carry the endpoints it is for, how does an exchange treat them, how does the proxy refuse a token sent to the wrong endpoint, and how does a deployment that relies on today's behaviour keep it?

## Decision Drivers

- Fail closed. A verifier that does not know about resources, such as attenuo 0.2.1 or an SDK's offline `verify_token`, must not accept a bound token as if it were unbound.
- No change for a token minted without `resource`: same bytes in `aud`, same answers everywhere.
- Delegation only narrows. A child token must never reach an endpoint its parent could not.
- The URLs come from configuration only, never from a request, as in ADR-0031.
- Every refusal has a specific code, and a refusal of a token that verified is recorded.
- No new dependency and no new member in audit records. One storage migration, for the PEP chains below (schema version 7).
- Small, local edits to the proxy: the token check, not the forwarding code.

## Considered Options

Where a token carries its resources:

- A. In `aud`, as an array: the audience first, then the resources, sorted. A token with no resource keeps a string `aud`.
- B. In `aud`, as the resources alone, in place of the audience (RFC 9068 §3 style).
- C. In a private claim (`resources`), with `aud` unchanged.

How the proxy refuses a token sent to another endpoint:

- D. `401` with `error="invalid_token"` and the ADR-0031 challenge.
- E. `403` with `insufficient_scope`.

What turns it on:

- F. A setting with three modes, `"off"`, `"optional"` (the default) and `"required"`, like `[token] dpop`.
- G. Always on, and every token must be bound.

## Decision Outcome

Chosen options: A, D and F.

### Asking for a token with `resource`

`POST /token` takes `resource` at hop 0 (an OIDC ID token or an ID-JAG, with the token exchange or the JWT bearer grant) and in an exchange. In JSON it is one string or a list of strings. In a form it is the parameter once per value, as RFC 8707 §2 says. `POST /admin/root-token` and `POST /token/renew` take none: the dev mint gives an unbound root, and a renewal only extends a lease.

Each value must be exactly the canonical URL of an MCP endpoint here: `[server] public_url` followed by `/mcp/{name}` for an `[[upstreams]]` entry. That is the `resource` member of the endpoint's Protected Resource Metadata (ADR-0031), so a client can copy it from there. The comparison is byte for byte. The base URL, another host, a trailing `/`, a different letter case, a query or a fragment are all refused. Normalizing (RFC 3986 §6) was rejected: the metadata already tells the client the one value, and two strings that a normalizer calls equal are a place for a confused-deputy bug to hide.

Refusals are `400` with `error` `invalid_target` (RFC 8707 §2), and the reason in `code` and `error_description`:

| `code` | When | Audited |
| --- | --- | --- |
| `resource_unavailable` | `[token] resource_indicators = "off"`, or OAuth discovery is off, so no endpoint has a canonical URL | no |
| `resource_unknown` | not the URL of an endpoint here | no |
| `resource_without_capability` | the new token holds no capability for the endpoint's server | no |
| `resource_exceeds_parent` | an exchange names a resource its subject token is not bound to | yes, reason `exchange_widening` |
| `invalid_target` | more than 64 resources, or one over 2,048 bytes (the token format's bounds) | in an exchange, yes, reason `exchange_refused`; at hop 0, no |

In an exchange, the first three are checked before the subject token is read, as a malformed request is. Recording them would let anyone write to the audit log (SR-18). At hop 0, `resource_unavailable` and `resource_unknown` are checked before the IdP's credential is read too, but `resource_without_capability` needs the capabilities the root will hold, so it comes after the credential is verified. It is not recorded either: no hop-0 refusal before minting is. `resource_exceeds_parent` needs the verified parent, so it is recorded like every other widening. A bare `invalid_target` comes from the token library when it mints, so in an exchange it is recorded like any other refusal of a verified parent. It can only happen with more than 64 upstreams, or with an endpoint URL over 2,048 bytes: each resource is an endpoint URL here, and repeats are dropped.

`resource_without_capability` is about consistency with capabilities. A token bound to `/mcp/files` that holds only `github:*` can do nothing anywhere: refused at `/mcp/github` by its binding and at `/mcp/files` by its capabilities. That is a client mistake, and the client should hear about it at `/token` rather than through an empty tool list. A capability for `*` names every server. At hop 0 the check is made against the capabilities the root token will hold, after `[[root_grants]]` and an ID-JAG ceiling have narrowed them. In an exchange it is made against the requested capabilities. An exchange that asks for more than its parent is refused anyway, with `scope_exceeds_parent`.

An ID-JAG may carry its own `resource` claim, which `[idps.id_jag_ceiling] resources` maps to upstream names. That claim is not compared with the request's `resource`. They are consistent through the capabilities: the ceiling bounds the capabilities, and the capability check above bounds the request's resources.

### The claim

A token bound to resources carries them in `aud`, after the audience:

```json
{"aud": ["attenuo", "https://attenuo.example.com/mcp/files", "https://attenuo.example.com/mcp/github"]}
```

A token with none has `"aud": "attenuo"`, byte for byte as before.

- The audience is always the first element, so an audience check is "the first element is `[issuer] audience`". RFC 7519 §4.1.3 allows a list, and lets a recipient accept a token when it finds itself in it.
- The resources come after it, sorted and once each. A token is refused at verification when they are not: an empty list, a list of the audience alone (a bound token names at least one resource, and an unbound one has a string `aud`), an unsorted list, a repeated resource, an empty string, the audience among the resources, more than 64 resources, or one over 2,048 bytes. No issuer writes such a token, so a verifier that accepted one would be reading something attenuo never made.
- At startup, `[issuer] audience` may not be one of the endpoint URLs: the audience and the resources must be told apart.
- In Rust, `Claims::aud` stays a `String` (the audience), and `Claims::resources: Vec<String>` holds the rest, empty for an unbound token. Code that reads `aud` keeps compiling and keeps reading the audience.

Why A and not C: a verifier that reads `aud` as a string only, as attenuo 0.2.1 and both SDKs' `verify_token` do, fails to read an array and refuses the token. With a private claim it would ignore the claim and accept a bound token everywhere: fail open, in the one place where the point is to refuse. Why A and not B: RFC 9068 §3 puts the resource in `aud`. Putting only the resources there would break every audience check that exists today, and would make a token bound to two endpoints look like a token with no audience. A keeps the audience check and adds the resources in the place RFC 9068 points to.

### An exchange only narrows

- No `resource` in the request: the child is bound to the parent's resources. An unbound parent gives an unbound child.
- `resource` in the request: each value must be one of the parent's resources when the parent is bound. A child may name fewer of them, never another one.
- An unbound parent may have a bound child. That narrows too: the child can go to fewer places than its parent.

So along any chain the set of endpoints a token reaches never grows. That is the same rule as capabilities, checked in the token library (`Issuer::exchange_with`), not in the server route. A caller of the library cannot skip it.

### Enforcement at the proxy

After the token has verified (signature, issuer, audience, expiry, chain) and so has its DPoP proof or certificate, the proxy checks the token's resources against the endpoint, before the lease check and before anything is decided or forwarded. This holds for `POST`, `GET` and `DELETE /mcp/{server}`.

| Token's resources | `"off"` or `"optional"` | `"required"` |
| --- | --- | --- |
| none | accepted, as before | `401` `resource_required` |
| include the endpoint's URL | accepted | accepted |
| do not include it | `401` `resource_mismatch` | `401` `resource_mismatch` |

The answer is a `401`, JSON-RPC `-32001` with `data.reason` and `data.code`, a `deny` record against the token's chain (tool `http.POST`, `http.GET` or `http.DELETE`, as for lease refusals) named by `X-Attenuo-Decision-Id`, and this challenge:

```text
WWW-Authenticate: Bearer realm="attenuo", error="invalid_token", error_description="resource_mismatch", resource_metadata="https://attenuo.example.com/.well-known/oauth-protected-resource/mcp/files"
```

Why D, a `401`, and not E, a `403`. RFC 6750 §3.1 gives `invalid_token` (401) for a token that is "invalid for other reasons", and `insufficient_scope` (403) for a token that is valid here but lacks the privileges. A token bound to `/mcp/github` is not a token for `/mcp/files` at all. The MCP specification says a token not issued for the server is refused as an invalid token, which is a `401`. And a `401` carries the ADR-0031 challenge, whose metadata names the `resource` the client should ask for. A client that follows it gets a token that works. A `403` carries no challenge and tells the client to give up. A `403` with `capability_denied` stays what it is: a token that is for this endpoint but may not make this call.

A DPoP-bound token gets a `DPoP` challenge instead, as its other refusals do (RFC 9449 §7.1): `DPoP error="invalid_token", error_description="resource_mismatch", algs="EdDSA ES256"`, with the same `resource_metadata`.

This is the first `Bearer` challenge of the proxy with an `error` parameter. The others still name none, as ADR-0031 recorded in its follow-ups.

The refusal records are bounded as lease refusals are, in the same window (`[proxy] record_window_seconds`, default 60 s): one record per delegation chain, server, route (`/mcp/{server}` or the gateway route), tool and reason. So a repeat only ever names a record of the same server and route. The session is not in the key, as for lease refusals, since a client can change it at will. A repeat inside the window is still refused with the `401`, names the window's record in `X-Attenuo-Decision-Id`, and is logged (`warn`, with `record_suppressed` and the chain id). It is not counted in `audit_records_suppressed_total`, whose `reason` labels are those of lease refusals and stream ends; adding one would widen that metric's label set. A record that could not be written opens no window (SR-81). The gateway route uses the same window with its own keys.

### The gateway route and AuthZEN

- The gateway route (`/ext-authz/v1/mcp/{server}`, ext_authz) makes the same check, with the same codes and record, as the proxy would for the request the gateway forwards. Its `401` carries no `resource_metadata`, as ADR-0031 decided for that route: the agent's endpoint is the gateway's URL, and attenuo cannot name its metadata.
- AuthZEN, for a bearer token: before the pipeline, the bearer's resources must allow the server of the evaluation. If not, the answer is `decision: false` with `context.reason` `resource_mismatch` (or `resource_required`) and a `deny` record. No policy runs, nothing is charged and no approval is asked for. AuthZEN answers decisions in the body, not with a `401`, so this follows the rest of AuthZEN. An action search for such a server finds nothing.
- A PEP that sends an unsigned chain (`[authzen] allow_unsigned_chain`) sends no token. Its chain is held to the resources of the token it came from all the same. When a token is issued, `register_issued` records its resources with its lease (`LeaseRegistry::record_resources`, table `lease_resources`), before the lease is bound to its chain. AuthZEN already checks that each hop of an unsigned chain is one this server issued, with that hop's lease bound to that chain prefix (`check_issued`, SR-08), and each lease belongs to one token. So the last hop's lease names the token, and its resources are the ones to check. An evaluation for another server is `decision: false` with `resource_mismatch` and a `deny` record, and under `"required"` a chain whose last lease is bound to no resource gets `resource_required`, as for a bearer. An action search answers the same way. A lease with no row is bound to no resource; a row that cannot be read is a store fault, never "unbound". Without this, a PEP could send the chain of a token bound to `github` that also holds a `files` capability, and have `files` calls allowed. Leases from before the migration have no row and read as unbound. That is no gap: bound tokens did not exist before it.

  This does not hold a child's binding against such a PEP in every case. A PEP that sends unsigned chains can present any ancestor's chain: every prefix of an issued chain was issued too, and `check_issued` accepts it, as it always has (an ancestor's wider capabilities are open to the PEP in the same way). The prefix is held to the ancestor's resources. So a child's narrower binding holds against such a PEP only if every ancestor is bound, or `resource_indicators = "required"`. With an unbound root and a child bound to `github`, the root's one-hop chain is decided for `files` under `"optional"` (`an_ancestors_chain_from_a_pep_has_the_ancestors_binding_adr0032`). The PEP is trusted for its chains, as `allow_unsigned_chain` already says.

- An action search for a server the chain's resources do not allow evaluates nothing. It still writes the usual `search` record (reason `search_answered`, `search: {evaluated: 0, permitted: 0}`), and no `deny` record.
- The policy dry run, `POST /admin/policies/evaluate`, holds a `token` to its resources as AuthZEN does: for another server it answers `deny` with `resource_mismatch` (or `resource_required`) and no policy ids. A chain the admin supplies has no token and so no resources, and is not checked.
- `Authorizer::authenticate`, the method that sees a token and no request, refuses a resource-bound token, as it refuses a DPoP-bound one. Without a request there is no endpoint to hold it to. The server does not call it on any route; it is the trait's fallback.

### The setting

`[token] resource_indicators`:

- `"optional"` (the default): a request with `resource` gets a bound token. A token bound to none is accepted everywhere, as before. Nothing changes for a deployment that does not send `resource`.
- `"required"`: as `"optional"`, and a token bound to no resource is also refused at `/mcp/{server}`, at the gateway route and in AuthZEN decisions for a bearer or a PEP's unsigned chain (`resource_required`). Issuance does not require `resource`: a root may stay unbound so that its children can be bound to different endpoints, and an unbound token is useless at the endpoints anyway. `POST /token/renew` and `GET /approvals/{id}` are not endpoints and accept it.
- `"off"`: `resource` at `/token` is refused with `resource_unavailable`, so an operator can keep tokens as they were. A token bound earlier is still held to its endpoints. Turning the setting off never widens a token.

The canonical URLs exist only when OAuth discovery is on (ADR-0031), since they are its `resource` values. With discovery off, `resource` is refused with `resource_unavailable`, and `"required"` refuses to start: no token could be bound, so every token would be refused. If discovery is turned off later, a token bound earlier is refused everywhere: no endpoint has a URL it could match. The same happens to a bound token after `[server] public_url` changes or an upstream is renamed. That is fail closed, and a new token fixes it.

The Protected Resource Metadata and the Authorization Server Metadata are unchanged. RFC 8707 defines no metadata member that says a server supports it, and none is invented here. A client already has the value to send: the `resource` member of the metadata.

### DPoP and certificate-bound tokens

The resource binding is checked on its own, after the key or certificate binding. A DPoP-bound token with resources needs its proof and the right endpoint. A certificate-bound token with resources needs its certificate and the right endpoint. One never stands in for the other. The tests cover both: a hop-0 token bound to a certificate and a resource, and its child.

### The SDKs

The Python and TypeScript SDKs take an optional `resource` (a string or a list) when they exchange. By default they send nothing, as before. They apply the token format's bounds (64 resources, 2,048 bytes each) before sending. Their offline `verify_token` / `verifyToken` now read an `aud` list. The audience check means "the first element is the expected audience", and the result has the resources.

A verifier that reads the list must not then accept a bound token as if it were unbound: that would undo the fail-closed driver above for every caller that upgrades the SDK. So `verify_token` / `verifyToken` refuse a bound token unless the caller names the endpoint it serves, with `resource=` / `{ resource }`, and that endpoint is one of the token's resources, compared exactly. A caller that names a resource still accepts an unbound token (as the proxy does under `"optional"`). The opt-out is explicit: `ignore_resources=True` / `{ ignoreResources: true }`, for a caller that checks `resources` itself. `Client.inspect` passes both on.

The Rust `Verifier` works the same way. `Verifier::verify` refuses a bound token (`TokenError::ResourceBound`). `Verifier::verify_for(token, resource, now)` accepts it only when `resource` is one of its resources, and accepts an unbound token. `Verifier::verify_ignoring_resources` checks everything but the resources. The server uses it, since it checks resources itself against the endpoint of each request, and so do the issuer's exchange and the CLI.

### Audit

No new member in decision records, so every existing record hashes the same. The arguments of a `token.root` or `token.exchange` record gain `"resources"` only when the token is bound (or, for a refused exchange, when the request named resources). The arguments digest of every other record is unchanged. A proxy refusal is an ordinary `deny` record with reason `resource_mismatch` or `resource_required`.

### Consequences

- Good, because a client that follows the MCP specification gets a token that only the endpoint it asked for accepts, and a token sent to another endpoint gets a `401` that tells the client where to start over.
- Good, because a token minted without `resource` is unchanged, byte for byte, and so are its answers.
- Good, because a verifier that does not know about resources refuses a bound token rather than accepts it unbound, and so do the verifiers that do know, unless they are told the resource or told to skip the check.
- Good, because an exchange can only narrow the endpoints, as it can only narrow capabilities.
- Bad, because a bound token is refused by attenuo 0.2.1 and earlier, and by any other verifier that reads `aud` as a string. A mixed fleet must upgrade every verifier before clients send `resource`, or set `"off"` until then.
- Bad, because a bound token stops working when `public_url` or an upstream's name changes, or discovery is turned off. Clients must get a new one.
- Bad, because a refusal inside the record window is in the proxy log only, not in the audit log or a metric.
- Bad, because the database goes to schema version 7 (`lease_resources`), so a build from before it refuses the migrated file. Back up the file before the upgrade.
- Bad, because `Verifier::verify` now refuses a bound token, so Rust code that verified any token with it must choose `verify_for` or `verify_ignoring_resources` once tokens may be bound.
- Neutral, because the Rust API gains `Verifier::verify_for`, `Verifier::verify_ignoring_resources`, `TokenError::ResourceBound`, `Claims::resources`, `IssueOptions::resources`, `IssuedToken::resources`, `ExchangeRequest::resources`, `TokenError::InvalidResource` and `TokenError::ResourceNotInParent` in `attenuo-token`, the required methods `LeaseRegistry::record_resources` and `LeaseRegistry::resources` in `attenuo-audit`, and `ResourceBinding`, `ProxyConfig::resource_binding`, `ProxyConfig::with_resource_binding`, `Authenticated::resources` and `AuthError::Resource { reason, dpop }` in `attenuo-proxy`. Code that builds these structs with literals must add the fields. `Claims` now serializes through a private wire form, so its serde shape is the same JSON as before for an unbound token.

### Confirmation

- `crates/attenuo-token/tests/resources.rs`: the `aud` of an unbound token is a string; resources follow the audience sorted and once; the format refuses an empty resource, the audience, too many and too long ones; an exchange keeps, narrows and never widens; an unbound parent may have a bound child; `ExchangeRequest` carries `resource`; a verifier that reads `aud` as a string refuses a bound token and accepts an unbound one; `aud` lists that no issuer writes are refused.
- `crates/attenuo-server/tests/resource_indicators.rs`, over real sockets: a bound token for `github` refused at `/mcp/files` with the challenge and a record (`POST`, `GET`, `DELETE`), and accepted at `/mcp/github`; several resources, form encoding with repeated `resource`, unbound tokens everywhere, and renewal of a bound token; every `/token` refusal and its code; narrowing, and widening refused and recorded as `exchange_widening`; `"required"`; `"required"` without discovery refusing to start; `"off"` and no discovery refusing `resource`; DPoP-bound tokens with resources; AuthZEN evaluation, action search and the gateway route; the metadata unchanged.
- `crates/attenuo-server/tests/cert_bound_tokens.rs`, `a_certificate_bound_token_may_be_bound_to_a_resource_adr0032`: hop 0 with an ID token and `resource`, by a certificate; the token needs both its certificate and the right endpoint; its child keeps both; an unknown resource at hop 0 is refused before anything is minted.
- `crates/attenuo-server/tests/oauth_discovery.rs`, `a_token_for_one_server_does_nothing_at_another_adr0031`: the unbound case, unchanged.
- `crates/attenuo-server/tests/e2e.rs`: `resource_unavailable` in the stable-code sweep. The codes are in `ERROR_CODES` and the [HTTP API reference](../reference/http-api.md#errors).
- Unit tests in `crates/attenuo-proxy/src/resource.rs` (the table above, and the byte-for-byte comparison) and `crates/attenuo-server/src/resources.rs` (canonical URLs, the modes, the capability check).
- SDK tests for the `resource` parameter, its bounds, `aud` lists in `verify_token`, the refusal of a bound token without `resource=` (and with another one), `ignore_resources`, and a one-member list.
- `crates/attenuo-proxy/tests/resource_gate.rs`: a failed record write opens no window (SR-81), and the resource check comes before the upstream credential gate on `POST`, `GET` and `DELETE`. `an_unreadable_lease_resources_row_is_a_store_fault` (`crates/attenuo-audit/tests/leases.rs`). In `resource_indicators.rs`: the window keeps servers and routes apart, an ancestor's chain from a PEP under `"optional"` and `"required"`, and the policy dry run.
- `crates/attenuo-token/tests/resources.rs`, `verify_enforces_resources_unless_told_not_to_adr0032`: `verify`, `verify_for` and `verify_ignoring_resources`.
- `crates/attenuo-server/tests/resource_indicators.rs`: `resource_refusals_are_recorded_once_per_window_adr0032` (the window), the `DPoP` challenge in `dpop_bound_tokens_with_resources_adr0032`, `an_audience_that_is_an_endpoint_url_does_not_start_adr0032`, and a non-empty search for the bound server. `crates/attenuo-server/tests/cert_bound_tokens.rs`: `resource_without_capability` at hop 0. `authz::tests::authenticate_refuses_resource_bound_tokens`: `Authorizer::authenticate`. `crates/attenuo-cli/tests/token_resources.rs`: `attenuo token inspect` prints the resources.
- PEP chains, in `crates/attenuo-server/tests/resource_indicators.rs`: `unsigned_pep_chains_are_held_to_their_resources_adr0032` (a token bound to `github` that holds a `files` capability: `decision: false` and a `deny` record for `files`, an empty search for `files` and a non-empty one for `github`, and an unbound token's chain decided as before) and `required_refuses_unbound_pep_chains_adr0032`. The store: `lease_resources_are_write_once_and_only_for_known_leases` (`crates/attenuo-audit/tests/leases.rs`), and `a_version_6_file_gains_the_lease_resources` and `a_build_before_migration_7_refuses_a_migrated_file` for the migration.

### What could not be checked against the texts

The network refused the sites that publish the RFCs and the MCP specification, so nothing was read again for this decision. Used from memory: RFC 8707 §2 (`resource` is an absolute URI with no fragment, may be repeated, and is refused with `invalid_target`), RFC 8693 §2.1 (`resource` and `audience` in a token exchange), RFC 9068 §3 (`aud` holds the resource), RFC 7519 §4.1.3 (`aud` as a string or a list), RFC 6750 §3.1 (`invalid_token` with `401`, `insufficient_scope` with `403`), RFC 9728 §2 and §3.3 (the `resource` member), and the MCP authorization specification (revision 2026-07-28) on canonical server URIs, on the client sending `resource`, and on the server refusing a token not issued for it. In particular, whether the MCP specification asks for `401` or `403` for a token issued for another server was not checked against its text, and neither was the exact wording of its canonical URI rules (for example, whether it allows a trailing `/`). Whether MCP client libraries send `resource` in token exchange requests, and how they react to `error="invalid_token"` with `resource_metadata`, was not tested against any library.

## Pros and Cons of the Options

### A. `aud` as a list, the audience first

- Good, because an old verifier refuses a bound token.
- Good, because every audience check that exists keeps working, through the first element.
- Bad, because a verifier that reads `aud` as a string breaks on a bound token, and must be upgraded before it can accept one.

### B. `aud` as the resources alone

- Good, because it is the plain RFC 9068 shape for one resource.
- Bad, because it breaks the audience check of every existing verifier, also for its own deployment.
- Bad, because a token bound to two endpoints has no single audience, and the issuer's audience no longer says "this is an attenuo delegation token".

### C. A private claim

- Good, because `aud` does not change at all.
- Bad, because an old verifier ignores the claim and accepts a bound token everywhere.

### D. `401 invalid_token` with the challenge

- Good, because it is RFC 6750's error for a token that is not valid here, and the challenge leads the client to the right `resource`.
- Bad, because a client that treats every `401` as "my credential expired" may retry with the same token. The `error_description` names the reason.

### E. `403 insufficient_scope`

- Good, because a `403` says "do not retry with the same token".
- Bad, because the token is not for this endpoint at all, and a `403` carries no challenge to follow.

### F. Three modes, `"optional"` by default

- Good, because nothing changes for a deployment that does not send `resource`, and one that wants it everywhere can say so.
- Bad, because the default still accepts unbound tokens everywhere, as ADR-0031 described.

### G. Always on, every token bound

- Good, because it closes the gap for every token.
- Bad, because every existing client, the SDKs, `attenuo connect` and every unbound root would break on upgrade.

## More Information

Related: [ADR-0031](0031-mcp-oauth-discovery.md) (the metadata and the challenge), [ADR-0022](0022-certificate-bound-tokens.md) (certificate-bound tokens), [ADR-0025](0025-id-jag-certificate-binding.md) (ID-JAG bound to a certificate). The setting is in the [configuration reference](../reference/config.md#token), the parameter and the codes in the [HTTP API reference](../reference/http-api.md#token), and what a client does with it in [Integrating MCP clients](../guides/integrating-mcp-clients.md#oauth-discovery).

Follow-ups, not in this change:

- `attenuo connect` and the CLI's token commands: a `--resource` option. (`attenuo token inspect` prints a bound token's resources.) (Amended 2026-11-29: done. `attenuo token exchange --resource` sends `resource`, and reads `ATTENUO_RESOURCE` when no flag is given; `token root` takes none, as `POST /admin/root-token` does. `attenuo connect --resource URL|auto` cannot send `resource` itself, since it gets its tokens from `--token-command` or a file: it hands the values to the token command in `ATTENUO_RESOURCE` and refuses a token bound to other endpoints. `auto` reads the endpoint's metadata and uses its `resource` only when it is the URL the connector calls. It is opt-in, because the metadata does not say whether the server binds tokens, and a server with `"off"` or without discovery refuses `resource` with `resource_unavailable`. See the [CLI reference](../reference/cli.md#connect---upstream-name).)
- The SDKs: read the challenge and the metadata to find the `resource` to send. (Amended 2026-11-29: done. Python `discover_resource` / `discover_resource_async` and TypeScript `discoverResource`, also as client methods that take an upstream name, read the `resource_metadata` of the `Bearer` or `DPoP` challenge (or the RFC 9728 well-known URL), fetch the document and return its `resource` only when it is the endpoint, byte for byte. The metadata URL must be `https://` or loopback `http://` and on the endpoint's origin unless the caller opts out; no redirect is followed, the body is capped at 64 KiB and the request times out after 10 s. They are helpers the caller invokes: the SDKs never call them, and never mint or replace a token, on their own.)
