---
status: proposed
date: 2026-12-13
decision-makers: []
consulted: []
informed: []
---

# ADR-0042. Workload Authorization Grant (WAG) at hop 0: an experimental, opt-in intake at `POST /token` from a `[[wag_issuers]]` entry pinned to one draft revision, the workload as the run's verified principal, a ceiling per entry, and checks stricter than the draft

## Context and Problem Statement

The Workload Authorization Grant ([draft-carleton-workload-authz-grant-02](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/), 2 November 2026, an individual Internet-Draft, intended status Informational) lets an agent get an access token from an authorization server with no per-agent setup. An administrator registers the platform's Workload Identity Provider (WIP) once. The WIP signs a short-lived JWT (header `typ` `oauth-wag+jwt`) whose `sub` names one agent. The agent sends it to the token endpoint as an RFC 7523 JWT bearer grant (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, `assertion=<WAG>`, `resource` recommended). The authorization server checks it and decides under its own policy what the agent gets, also for an agent it has never seen.

attenuo already takes two hop-0 credentials at `POST /token`: an OIDC ID token and an ID-JAG, both from `[[idps]]`. Both name a user. A WAG names no user: the agent acts for itself. attenuo's hop 0 also always authenticates the agent against `[[agents]]` or `[[actor_trust]]`, while the draft lets the agent send no client authentication and forbids a client registration per agent (§5).

Should attenuo accept a WAG, and if so: how is it told apart from an ID-JAG on the same grant type, who is the run's principal, where does the ceiling come from, and how is a feature that tracks a changing draft kept from becoming a silent hole?

The full design, the threat list and the PR split are in [design/wag-intake.md](../design/wag-intake.md).

## Decision Drivers

- Nothing changes for a deployment that does not configure it, except two refusals that apply to every deployment: a token whose header `typ` is `oauth-wag+jwt` is refused as an `actor_token` and as a client assertion. Off unless configured.
- The draft will change. A server must say which revision it implements, and a config written for one revision must not be read as another.
- Token type confusion is the main new risk: a WAG, an ID-JAG, an ID token, an actor token and a client assertion can share an issuer, a key and an audience. Each must be accepted only where it is meant to be.
- P1 of RFC-0001 (a verified originating principal on every hop) must still hold, with no change to the token's wire format in the first version.
- The run's authority still comes from attenuo's config and Cedar policy, never from the WIP's claims alone (driver of the draft too, §6.2).
- Where the draft leaves a check optional (replay, lifetime) or open (proof of possession), attenuo picks the stricter rule, and says so.

## Considered Options

- A new list, `[[wag_issuers]]`, with its own verifier that reuses the key cache and claim checks of `[[idps]]`.
- A third credential kind in `[[idps]]` (`credentials = ["wag"]`).
- Accept a WAG only as an `actor_token`: it authenticates the agent, and a user credential is still required.
- Do nothing until a working group adopts the draft.

## Decision Outcome

Chosen option: a new list, `[[wag_issuers]]`, because a WAG differs from an `[[idps]]` credential in each thing an `[[idps]]` entry configures (no user, no `client_id`, no per-agent `client_ids`, `[[root_grants]]` keyed by agent cannot name an agent that is first seen at request time), and because a separate list keeps the experimental part out of the code paths that ID tokens and ID-JAGs take today.

The decision has these parts. Each one says whether it follows the draft or is attenuo's choice.

1. **Gate and version (attenuo's choice).** The feature is on only when `[[wag_issuers]]` has at least one entry. Each entry must say `profile = "draft-carleton-workload-authz-grant-02"`. The server knows the profiles it implements and refuses to start on any other value, so a config written for one revision is never read under another's rules. The server logs a warning at start that the feature is experimental. A new draft revision gets a new profile value; where the old one can keep working, it stays for at least one minor release, deprecated. The feature is marked experimental in the config reference and in the API compatibility page, and a change to it still gets a `BREAKING` CHANGELOG entry and a line in the upgrading guide.
2. **Dispatch (attenuo's choice, needed by the draft's reuse of the grant type).** `grant_type=...:jwt-bearer` is already the ID-JAG's grant. The `typ` in the assertion's header, read before any check, picks the verifier: `oauth-wag+jwt` goes to the WAG verifier, anything else to the ID-JAG path as today. This choice only routes. Each verifier then checks `typ` again and refuses any other value, so the routing cannot make one credential pass as the other.
3. **Matching an entry (follows §6.1, §6.3).** `iss` must equal the entry's `issuer` byte for byte. An issuer shared by several WIPs needs `tenant_claim` and `tenant_value`; an assertion without the claim, or with another value, matches nothing. An assertion matches at most one entry: the server refuses to start on two entries that could both match.
4. **Keys (follows §6.1, narrowed by attenuo).** Keys come only from the entry: an inline `jwks` or a `jwks_url`. The draft also allows issuer metadata discovery; the first version does not do it. Never from the assertion (`jku`, `x5u`, `jwk`, `x5c` in the header are not used). Fetches follow the existing `[[idps]]` rules: `https://` only (plain `http://` only to loopback), no redirects, a size and time bound, the entry's `ca_pem_path` only for that entry, at most one early refetch per 30 seconds on an unknown `kid`, and a failed refetch for an unknown `kid` keeps the keys still within their TTL, as for `[[agents]] jwks_url`. Under tenancy (a later change) the tenant's egress rule applies.
5. **Claims (follows §5.1; stricter where noted).** `typ` is `oauth-wag+jwt` (compared as RFC 7515 §4.1.9 says, without case and with or without `application/`). `alg` is in the entry's `allowed_algs`, asymmetric only. `iss`, `sub`, `aud`, `exp`, `iat` and `jti` are required. `aud` is attenuo's own `[issuer] issuer` (the tenant's, under tenancy), as a single string (§5.1: `aud` is one value); the draft's optional "token endpoint URL" audience is not accepted (attenuo's choice). `exp` minus `iat` must be at most the entry's `max_assertion_lifetime_seconds`, 300 by default (attenuo's choice: the draft says only "short-lived"). `nickname` is never read for a decision (§10, MUST). A WAG with a `cnf` claim is refused, not read as a bearer WAG (attenuo's choice: the draft defines no binding, and a later one must never be dropped silently). A WAG with a `scope` claim is refused unless its entry maps scopes (`[wag_issuers.scopes]`), so the grant's own limit is never ignored. With a map, the scopes narrow the ceiling (point 9), and a WAG that names a scope the map does not hold is refused whole rather than narrowed to the scopes that are mapped (attenuo's choice: the draft lets the server grant a subset, §5.1, and attenuo grants a subset of the capabilities, never of the scope list, so the platform learns that a scope was not understood).
6. **Single use (attenuo's choice; the draft leaves it open, §9).** Each WAG is accepted once, keyed by the matched entry and `jti`, recorded in the existing replay store until `exp` plus the clock skew.
7. **Client authentication (follows §5, with an explicit operator choice).** Each entry must set `client_auth`: `"none"` (the WAG alone, as the draft allows) or `"platform"` (the request must also authenticate, with today's methods, as the one `[[agents]]` entry the WAG entry names in `platform_client`; one registration per platform, never per agent, so §5's rule holds). There is no default, so no deployment ends up with bearer-only intake without having chosen it. An entry may also set `require_dpop = true` (attenuo's choice; the draft leaves proof of possession open, §9): the request must then carry a DPoP proof and the token is bound to its key.
8. **Principal (attenuo's choice).** The run's root agent id and its originating subject are the entry's `subject_prefix` followed by `sub`. The originating user block names the workload: `subject` as above, `issuer` = `iss`, `authenticated_at` = `iat`, `attributes` = the entry's `attribute_claims` (never `nickname`) plus `mfa = false`. No wire change; RFC-0001's wording of P1 is widened to "a verified originating principal: a user, or under this ADR a workload". The prefix keeps one WIP from naming a subject or agent id outside its own space.
9. **Ceiling (attenuo's choice, as §6.2 allows).** Each entry has `capabilities`, the most any token from it may carry, with the same attenuation, limit split and limit conflict rules as a `[[root_grants]]` entry. The WAG's `scope` claim, through the entry's `[wag_issuers.scopes]`, narrows it further; a scope mapped to more than the entry allows adds nothing. The request's `authorization_details` or `scope` is attenuated against it. A request that names only `resource` gets the ceiling cut down to the servers those resources name. Cedar decides each call as for any other token, and can read the copied claims (`roles`, say).
10. **Lifetime (follows §5, stricter).** The token lives at most `min(requested, [issuer] default_ttl_seconds, max_token_ttl_seconds, the WAG's exp)`. attenuo issues no refresh tokens (§5, MUST NOT).
11. **Errors (follows §7 for the OAuth `error`).** `invalid_grant` for an untrusted issuer or an invalid assertion, `invalid_scope` for a refused scope, `invalid_target` for a refused `resource`; every refusal also carries a specific attenuo code (`error_description`), each listed in `ERROR_CODES` and the docs table.
12. **Type confusion elsewhere (attenuo's choice, RFC 8725 §3.11).** `oauth-wag+jwt` joins the lists of foreign `typ` values that the actor token verifier and the client assertion verifier refuse, so a WAG can never authenticate an exchange or a client. ID tokens already refuse any explicit `...+jwt` type.
13. **Metadata (follows §8).** With at least one entry, the RFC 8414 document lists `urn:ietf:params:oauth:grant-profile:wag` in `authorization_grant_profiles_supported` and the JWT bearer grant in `grant_types_supported`, and, with at least one `client_auth = "none"` entry, `none` in `token_endpoint_auth_methods_supported` (attenuo's choice: the draft lets the agent send no client authentication, §5).
14. **Audit.** A `token.root` record, `credential` = `wag`, with a `wag` member in its arguments: the entry's profile, the raw `sub`, the tenant value when the entry has one, and `scopes`, the sorted scopes of the grant's `scope` claim, when it has one. Refusals are not audited, as for other intake refusals.

### Consequences

- Good, because a platform that issues WAGs can get attenuo tokens for its agents with one registration, and those agents' calls are still checked per call by capabilities and Cedar, leased and audited.
- Good, because the draft's optional checks (single use, lifetime) are enforced, and a config cannot be read under another revision's rules.
- Good, because the type confusion fixes (WAG as actor token or client assertion) hold even for deployments that never configure the feature. For those deployments the `/token` intake answers as before; the only change is that a token with this `typ` is refused as an actor token and as a client assertion.
- Bad, because with `client_auth = "none"` a stolen WAG is a bearer credential until it is used or expires, as the draft says (§10). Single use and the lifetime bound limit that; DPoP on the request binds the attenuo token, not the WAG.
- Bad, because the workload sits where the user sits in the chain. A policy that assumes a human user (for example `mfa`) treats it as one who did not use a second factor. Policies must be written with that in mind.
- Bad, because every first-seen agent creates a lease and a replay marker. What bounds them: each entry's workloads are counted by `[limits] token_requests_per_minute` in a rate table of the entry's own (`rate_limit_max_keys` divided among the entries, apart from the `[[agents]]` table), so a full table refuses only that entry's new workloads; and the entries together hold at most half of the replay store's markers, each an even part, so an entry at its part is refused `replay_cache_full` while client assertions, actor tokens, other credentials and the other entries go on. The marker count is kept per process from its start, so after a restart or across the nodes of a cluster an entry can hold its part again on top of earlier markers. An entry's `requests_per_minute` holds it as a whole, across all its workloads; a cap on new agents per entry is not built. At most 32 entries are taken, so an entry's part of the markers stays useful; under tenancy the entries' half comes from the default tenant's reserve. Reading an entry's count back from the store would need the entry beside each marker, a schema change not made.
- Neutral, because the draft may change in ways that make this design wrong. The profile pin and the experimental mark are what let attenuo follow it.

### Confirmation

- Integration tests over HTTP in `crates/attenuo-server/tests/wag_intake.rs` (and, for client certificates, `tests/cert_bound_tokens.rs`): one passing case per configuration shape, and one negative test for every rule in the design's security rules table that is built, each paired with the mutation it kills (the design lists them).
- Unit tests of the verifier, the config checks (overlapping entries, bad profile, bad prefix, symmetric algorithms, `nickname` in `attribute_claims`) and the dispatch.
- The type confusion tests in `tests/actor_token_hop0.rs` and `tests/private_key_jwt.rs`: a WAG as an actor token and as a client assertion is refused.
- An end-to-end demo, `examples/wag-demo`, run in CI as the other examples are (design, section 12).

## Pros and Cons of the Options

### A new list, `[[wag_issuers]]`

- Good, because each key in it means something for a WAG; nothing is ignored or reinterpreted.
- Good, because the ID token and ID-JAG paths do not change.
- Bad, because some settings (`allowed_algs`, `jwks_url`, `ca_pem_path`) repeat those of `[[idps]]`.

### A third kind in `[[idps]]`

- Good, because one list holds every hop-0 issuer.
- Bad, because `client_ids`, `tenant` and `[idps.id_jag_ceiling]` do not apply, and `[[root_grants]]` would have to match agents that do not exist yet.
- Bad, because one issuer that is both an OIDC provider and a WIP would need one entry to serve two trust decisions.

### A WAG only as an actor token

- Good, because it fits the existing `[[actor_trust]]` code.
- Bad, because it does not do what the draft is for: there is no user credential to go with it.

### Wait for working group adoption

- Good, because nothing has to follow a moving text.
- Bad, because platforms that issue WAGs now get nothing, and the type confusion fixes would wait too.

## More Information

- Status: proposed; built, experimental. The design page says what is built and what is left for tenancy.
- Source: draft-carleton-workload-authz-grant-02, its full plain text, read on 14 December 2026. The design's section 1 sums it up, with the draft's section numbers.
- Related: ADR-0007 (actor tokens), ADR-0022 and ADR-0025 (certificate binding), ADR-0031 (discovery metadata), ADR-0032 (resource indicators), ADR-0039 (tenancy).
- Revisit when a new revision of the draft is published, when a working group adopts it, or when §9's open issues (proof of possession, replay) are settled.
