# Workload Authorization Grant intake (proposed, experimental)

- Status: proposed. Nothing here is built.
- Date: 2026-12-13
- Decision: [ADR-0042](../decisions/0042-workload-authorization-grant-intake.md)
- Source: [draft-carleton-workload-authz-grant-02](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/), 2 November 2026

This page says how attenuo would accept a Workload Authorization Grant (WAG) at `POST /token` and turn it into a narrowed, short-lived attenuo token. It covers a small first version, marked experimental and off unless configured.

**Positioning.** With this, attenuo would take a WAG at its own token endpoint and give back a short-lived token that is narrowed, leased, audited and checked by Cedar on every tool call. Other implementations exist, small open-source libraries among them; we have not compared them, and this page makes no claim to be first or complete.

## 1. The draft, as read

**Identity.** `draft-carleton-workload-authz-grant-02`, dated 2 November 2026, expires 6 May 2027. An individual draft ("early, exploratory"), not a working group document; intended status Informational. Earlier revisions: -00 (3 August 2026) and -01 (22 September 2026). Five authors from identity and agent-platform companies (see the draft's header).

**How it was read.** On 2026-12-13, through a page-fetch tool that returns extracts and short quotes, section by section, with one cross-check against the HTML copy. The plain-text copy could not be downloaded from where this page was written. So every section number and quote below is as the extracts gave it. **Check each one against the raw text before PR 1 starts.** One point already differs between two extracts: which claim §6.3 recommends for shared issuers (`tenant` in one, `aud_tenant` in the other).

| Topic | What the draft says | Section |
| --- | --- | --- |
| Request | `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, the WAG in `assertion`, the target in `resource` (RFC 8707, RECOMMENDED). The server MAY refuse a request without `resource` with `invalid_target`, and SHOULD restrict the access token's audience to it | §3, §5 |
| Client | The agent MAY send no client authentication. The server MUST NOT require a client registration per agent. `client_id` has no meaning here | §5 |
| Lifetime | Assertions SHOULD be short-lived. No refresh tokens (MUST NOT). Access tokens SHOULD NOT outlive the assertion by much | §5 |
| Header | `typ` MUST be `oauth-wag+jwt`, and a WIP MUST NOT use it for other JWTs (RFC 8725 §3.11). No rule on `alg`; the example uses ES256 with a `kid` | §5.1 |
| Claims | Required: `iss` (an `https` URL, no query or fragment), `sub` (the agent), `aud`, `exp`, `iat`, `jti`. Optional: `scope` (the server may grant a subset), `nickname` (display only, SHOULD be at most 64 characters) | §5.1 |
| Audience | The server MUST accept its issuer identifier as `aud`, and MAY accept its token endpoint URL | §5.1 |
| Agent ids | `sub` is unique per WIP and never reassigned. The server keys its records by (WIP, `sub`) | §4 |
| Registration | Done once per WIP by an administrator: issuer, key, tenant information. Not a client registration | §6 |
| Keys | An inline JWK Set, a JWK Set URL over HTTPS, or `jwks_uri` from issuer metadata (RFC 8414 or OIDC Discovery), whose `issuer` must match. Signatures are checked only under keys for the matched issuer, never under keys or key locations in the assertion (RFC 8725 §3.8, §3.10) | §6.1 |
| Matching | `iss` by simple string comparison; if the registration names a claim, the assertion must carry it with that value; an assertion matches at most one registration; a wrong `typ` and no match MUST be rejected; `sub` and `jti` are read within the matched registration | §6.1 |
| Policy | Local. MAY use claims other than `nickname`. MUST NOT assume that a claim of the same name from another WIP means the same thing | §6.2 |
| Tenants | One registration is one organization's partition. A shared issuer needs a claim that tells WIPs apart; dedicated issuers are RECOMMENDED | §6.3 |
| Errors | `invalid_grant` for an untrusted WIP or a bad assertion; `invalid_scope` or `invalid_target` for a refused scope or resource; `invalid_grant` otherwise. `error_description` should say who must act; `error_uri` SHOULD point to a fix | §7 |
| Metadata | SHOULD list `urn:ietf:params:oauth:grant-profile:wag` in `authorization_grant_profiles_supported`; then MUST list the JWT bearer grant in `grant_types_supported` | §8 |
| Open issues | Agent ownership; whether to require proof of possession (sender-constrained tokens, authenticating the instance, or the platform as a client); whether reuse of a `jti` MUST be refused | §9 |
| Security | First-seen agents create state (cap them per registration); the WAG is a bearer credential; whoever controls the issuer's name controls what is accepted; a shared issuer without a claim trusts every WIP under it; a registration made by the wrong organization routes another's agents to it; `nickname` MUST NOT be used for authorization; error answers show which WIPs a server trusts | §10 |
| IANA | Media type `oauth-wag+jwt`; `urn:ietf:params:oauth:token-type:wag` (for a WIP that issues WAGs by token exchange); `urn:ietf:params:oauth:grant-profile:wag` | §11 |

Not in the draft: DPoP, RFC 8705, or a `cnf` claim. It never names them; §9 mentions sender-constrained tokens only as an open issue.

## 2. What attenuo has today, and what carries over

Hop 0 today (`crates/attenuo-server/src/idp/`, [identity providers guide](../guides/identity-providers.md)) takes an ID token or an ID-JAG from an `[[idps]]` entry, always with an authenticated agent, and issues a root token for the user under a `[[root_grants]]` entry.

| Part | Reuse | Difference for a WAG |
| --- | --- | --- |
| Key cache (`idp::jwks::JwksCache`): https, no redirects, size and time bounds, `ca_pem_path`, refetch on unknown `kid` at most once per 30 s, tenant egress rule | As is | No discovery in the first version: `jwks_url`, or an inline `jwks` read with the rules of `[[agents]] jwks` (no private key members) |
| Claim checks (`idp::check_claims`): signature, `iss`, `aud`, `exp`, `iat`, `nbf`, `sub`, clock skew | As is | Plus `jti` required, lifetime bound, `sub` text rules |
| `typ` compare (`idp::typ_is`) | As is | New value `oauth-wag+jwt` |
| One-element `aud` array rule (ID-JAG) | As is | |
| Tenant claim check (`[[idps]] tenant`) | The idea | The claim name is per entry (`tenant_claim`), as §6.3 does not fix it |
| Replay store (`crate::replay`, `used_credentials`) | As is | New key namespace, `wag` |
| Attenuation against a ceiling (`narrow_with`, `attenuate_root`), limit split and conflict rules | As is | The ceiling is the entry's `capabilities`, not a `[[root_grants]]` entry |
| `[idps.id_jag_ceiling]` scope map and resource narrowing (`idp::ceiling`) | The code | Applied to the WAG's `scope` claim and the request's `resource` |
| DPoP and certificate binding of the issued token (`cert_binding::bind_root`) | As is | The WAG itself is never bound (no `cnf` in the draft) |
| Agent authentication (`authenticate_agent`) | Only with `client_auth = "platform"` | Optional, per entry |
| `token.root` audit record, lease registration, TTL clamp | As is | `credential` = `wag` and a `wag` member in the arguments |
| `/token` dispatch (`idp::intake::credential_of`) | Changes | `jwt-bearer` maps to ID-JAG today; it must look at the header `typ` first |

## 3. Scope of the first version

In:

- Accept a WAG at `POST /token` as `grant_type=...:jwt-bearer` with `assertion`, from a configured `[[wag_issuers]]` entry.
- Verify `typ`, the entry match (issuer, tenant claim), `alg`, the signature under the entry's keys, `aud`, `exp`, `iat`, the lifetime bound, `jti`, `sub`, and use each WAG once.
- Optional platform client authentication per entry.
- Map the workload to the run's principal: the root agent id and originating subject `subject_prefix + sub`.
- Issue a root token narrowed under the entry's ceiling and the request, short-lived, with a lease, bound by DPoP or a certificate when the request asks for it as today.
- One `token.root` audit record per issued token.
- Refusals with specific codes, listed in `ERROR_CODES` and the HTTP API reference.
- The type confusion fixes in the actor token and client assertion verifiers (they apply with or without the feature).
- Discovery metadata (§8).

Out, explicitly:

- Issuer metadata discovery for keys (RFC 8414 or OIDC Discovery at the issuer). Keys are configured.
- `aud` equal to the token endpoint URL.
- A WAG sent as an RFC 8693 `subject_token` (the draft defines no such form for the authorization server).
- A WAG bound to a key (`cnf`): the draft defines none. A WAG with a `cnf` claim is refused, not ignored, so a later binding is never dropped silently.
- A cap on first-seen agents per entry (§10). Only a rate limit per entry.
- Agent ownership (§9 open issue 1) and any per-agent state beyond the lease and the replay marker.
- Mapping `sub` to a configured agent id table, and `[[root_grants]]` for WAG agents.
- Issuing WAGs. attenuo is only the authorization server here.
- Reading `nickname` for anything; it is not logged or recorded in the first version.

## 4. Gating and versioning

- **Off unless configured.** No `[[wag_issuers]]` entry: the WAG path still recognises the `typ` and answers `untrusted_issuer`, so a WAG is never handed to the ID-JAG verifier, and nothing else changes. Metadata lists the WAG profile only when an entry exists.
- **Pinned to a revision.** `profile` is required on each entry. The server accepts only the profile values it implements (today `draft-carleton-workload-authz-grant-02`) and refuses to start on any other. When the draft moves, the code gets a new profile value; the old one stays, deprecated with a warning, for at least one minor release where the two can live side by side, and is removed under the usual `BREAKING` CHANGELOG and upgrading guide rules.
- **Marked experimental.** A warning at start for each entry. The API compatibility page lists `[[wag_issuers]]`, the WAG codes and the `wag` audit member as experimental: they may change in any release, always announced.
- **One module.** As `idp::claims::map_id_jag` does for the ID-JAG, everything that reads the draft's claim names lives in one function, so a new revision changes one place.

## 5. Configuration

```toml
[[wag_issuers]]
profile = "draft-carleton-workload-authz-grant-02"   # required; the draft revision
issuer = "https://agents.example.com"                 # required; exact iss: https, no query or fragment
jwks_url = "https://agents.example.com/.well-known/jwks.json"   # or an inline jwks; one of the two
# ca_pem_path = "/etc/attenuo/agents-ca.pem"          # a private CA for this entry's key URL only
allowed_algs = ["ES256", "EdDSA", "RS256"]            # asymmetric only; this is the default
subject_prefix = "wag/agents.example.com/"            # required; agent id and subject = prefix + sub
client_auth = "none"                                  # required: "none" or "platform"
# platform_client = "agent-platform"                  # with "platform": the [[agents]] id that must authenticate
# tenant_claim = "tenant"                             # for a shared issuer; with tenant_value
# tenant_value = "acme"
capabilities = ["tickets:read_*", "tickets:add_comment", "logs:query"]   # required; the ceiling
attribute_claims = ["roles"]                          # copied to originating_user.attributes; default []
max_assertion_lifetime_seconds = 300                  # exp - iat at most this; at most 3600
max_token_ttl_seconds = 300                           # the token's lifetime cap
clock_skew_seconds = 60
jwks_ttl_seconds = 300
requests_per_minute = 600                             # per entry, across all its agents
require_dpop = false                                  # true: the request must carry a DPoP proof

# Optional: the WAG's own `scope` claim narrows the ceiling, as [idps.id_jag_ceiling] scopes do.
[wag_issuers.scopes]
"tickets:read" = ["tickets:read_*"]
"comments:write" = ["tickets:add_comment"]
```

Checks at start (the first version reads the list at start only; no reload):

- `profile` is a known value; `issuer` is an `https` URL with no query or fragment (plain `http` only on loopback, for tests).
- Exactly one of `jwks` and `jwks_url`; the inline set holds no private key members; the URL passes the key URL rules.
- `allowed_algs` is not empty and holds no symmetric algorithm.
- `client_auth` is set; `platform_client` is set exactly when it is `"platform"`, and names an `[[agents]]` entry.
- `tenant_claim` and `tenant_value` are both set or both absent. Entries with the same `issuer` must all set them, with the same claim name and different values, so no assertion can match two entries.
- `subject_prefix` is not empty, has no control characters, does not start with the reserved `urn:attenuo:`, is not a prefix of another entry's prefix (or the other way round), and no `[[agents]]` id, `[[root_grants]] agent` or `[[actor_trust]]` mapping target starts with it.
- `capabilities` is not empty and parses as `[[root_grants]]` capabilities do.
- `attribute_claims` does not name `nickname`, nor `iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `scope` or `mfa`.
- `max_assertion_lifetime_seconds` is between 1 and 3600; `max_token_ttl_seconds` and `jwks_ttl_seconds` are positive.
- Under tenancy: allowed in a `tenant.toml`; the key URL is in the tenant's URL list and fetched under its egress rule; `aud` is the tenant's issuer.

An issuer listed in both `[[idps]]` and `[[wag_issuers]]` is allowed (one provider can issue ID tokens and WAGs); `typ` keeps the two apart. The server logs it at start.

## 6. Request flow

```
agent ──POST /token (jwt-bearer, assertion=WAG, resource, [scope], [DPoP])──▶ attenuo
  1. parse; header typ = oauth-wag+jwt (unverified) → WAG path, else ID-JAG path as today
  2. iss (+ tenant claim) → one [[wag_issuers]] entry, or untrusted_issuer; no network call before this
  3. a cnf claim → wag_cnf_unsupported (before anything is used up)
  4. client_auth = "platform": authenticate as platform_client (today's methods and codes)
  5. per-entry rate limit; require_dpop
  6. alg, key by kid (fetch only from the entry's source), signature
  7. typ (exact), aud, exp, iat, nbf, lifetime bound, jti, sub text rules
  8. principal = subject_prefix + sub; originating user block from the claims
  9. ceiling = capabilities ∩ scope claim map ∩ resource servers; attenuate the request against it
 10. ttl = min(requested, default_ttl, max_token_ttl, exp - now)
 11. use the WAG once (and the client assertion, if any, as today), issue, register the lease, audit
```

Requested capabilities: `authorization_details` or `scope` as for every `/token` request. A request with neither but with `resource` asks for the whole ceiling cut down to those resources' servers (attenuo's choice, so that a client that only knows the draft's request works). A request with neither and no `resource` is `no_capabilities_requested`. `resource` follows [ADR-0032](../decisions/0032-resource-indicators.md): each must be an MCP endpoint attenuo serves.

The token answer is the usual `/token` answer. No refresh token.

## 7. Errors

The OAuth `error` follows §7. The `error_description` is attenuo's stable code, as for every intake refusal (SR-17); `detail` says, in words, whether the WIP's administrator, attenuo's operator or the platform has to act. Codes reused from hop 0 keep their meaning; new codes are marked. Each new code goes into `ERROR_CODES` and the [HTTP API reference](../reference/http-api.md#errors).

| Status / `error` | Code | When |
| --- | --- | --- |
| 400 `invalid_request` | `malformed_request` | No `assertion` |
| 400 `invalid_grant` | `malformed_token` | Not a three-part JWT |
| 400 `invalid_grant` | `untrusted_issuer` | No entry matches `iss` (also when there is no entry at all) |
| 400 `invalid_grant` | `tenant_mismatch` | The entry's tenant claim has another value |
| 400 `invalid_grant` | `missing_claim` | `iss`, `sub`, `aud`, `exp`, `iat`, `jti` or the tenant claim is missing or not the right type |
| 400 `invalid_grant` | `typ_mismatch` | `typ` is not `oauth-wag+jwt` on the WAG path |
| 400 `invalid_grant` | `unsupported_alg`, `missing_kid`, `unknown_kid`, `bad_signature` | As for `[[idps]]` |
| 400 `invalid_grant` | `audience_mismatch` | `aud` is not attenuo's issuer, or an array of more than one |
| 400 `invalid_grant` | `expired`, `not_yet_valid` | As for `[[idps]]`, with the entry's clock skew |
| 400 `invalid_grant` | `wag_lifetime_too_long` (new) | `exp - iat` over `max_assertion_lifetime_seconds` |
| 400 `invalid_grant` | `wag_subject_invalid` (new) | `sub` empty, over 255 bytes, or with a control character |
| 400 `invalid_grant` | `wag_cnf_unsupported` (new) | The WAG has a `cnf` claim |
| 400 `invalid_grant` | `replayed` | The WAG was used before |
| 400 `invalid_grant` | `credential_expired` | Less than a second left |
| 401 `invalid_client` | `client_auth_missing`, `client_authentication_failed`, ... | `client_auth = "platform"` and the client did not authenticate, as today |
| 401 `invalid_client` | `wag_platform_mismatch` (new) | Authenticated, but not as the entry's `platform_client` |
| 400 `invalid_request` | `wag_dpop_required` (new) | `require_dpop = true` and no DPoP proof |
| 400 `invalid_request` | `no_capabilities_requested` | Neither capabilities nor `resource` |
| 400 `invalid_scope` | `scope_exceeds_wag_ceiling` (new) | The request asks for more than the ceiling allows |
| 400 `invalid_scope` | `wag_ceiling_empty` (new) | The `scope` claim or `resource` leave nothing of the ceiling |
| 400 `invalid_scope` | `limit_split_at_root`, `limit_conflict_at_root`, size codes | As for `[[root_grants]]` |
| 429 `rate_limited` | `wag_rate_limited` (new) | The entry's `requests_per_minute` is used up |
| 503 `temporarily_unavailable` | `jwks_unavailable`, `replay_store_unavailable`, `replay_cache_full` | As today |

Every refusal is answered before the WAG is recorded as used, so a corrected request can send the same WAG again, except `replayed` itself.

## 8. Audit

One `token.root` record per issued token, as for other hop-0 intake, with `credential` = `wag`, `idp` = `iss`, `agent` = the mapped id, `agent_auth` = `wag` or the platform client's method, and a `wag` member: `profile`, the raw `sub`, the tenant value when the entry has one, and the names of the `scope` claim values that narrowed. The member is present only on WAG records, so the digest of every other record is unchanged; no `SCHEMA_VERSION` change. Refusals are not audited (a debug log line with the code, Debug-formatted, as today). The info line `root token issued from IdP credential` gets `credential = "wag"`.

## 9. Security rules and their negative tests

Every rule gets a test through `attenuo_server::run` (in `tests/wag_intake.rs` unless named) and a mutation check: break the rule in the smallest way, see the test fail, restore.

| # | Rule | Source | Negative test | Mutation it kills |
| --- | --- | --- | --- | --- |
| R1 | `typ` must be `oauth-wag+jwt` on the WAG path | §5.1, §6.1 MUST | A WAG with `typ` `JWT`, missing, `oauth-id-jag+jwt`, `at+jwt` is refused `typ_mismatch` or goes to the ID-JAG path and is refused there | Drop the `typ` check in the WAG verifier |
| R2 | Dispatch by `typ` only routes | ours | An ID-JAG with `typ` set to `oauth-wag+jwt` but signed by an `[[idps]]` key is refused (`untrusted_issuer` or `bad_signature`); a WAG with `typ` `oauth-id-jag+jwt` is refused by the ID-JAG verifier | Route by `typ` and skip the second check |
| R3 | A WAG is never an ID token | RFC 8725 §3.11 | A WAG as `subject_token_type=...:id_token` from an issuer also in `[[idps]]` is `typ_mismatch`; the same for an approval ID token | Remove the `...+jwt` refusal for ID tokens |
| R4 | A WAG is never an actor token | ours | A WAG as `actor_token` to an `[[actor_trust]]` entry with the same issuer and audience is refused `actor_token_typ_mismatch` (`tests/actor_token_hop0.rs`) | Remove `oauth-wag+jwt` from the actor token foreign list |
| R5 | A WAG is never a client assertion | ours | A WAG as `client_assertion` is refused (`tests/private_key_jwt.rs`) | Remove it from the client assertion foreign list |
| R6 | `iss` exact | §6.1 | Trailing slash, other case, `http` scheme: `untrusted_issuer`, and no key fetch happened | Compare `iss` without case or with a trimmed slash |
| R7 | At most one entry matches | §6.1 | Two entries for one issuer without tenant claims, or with the same value, refuse to start | Drop the overlap check |
| R8 | Tenant claim required for a shared issuer | §6.3 | Missing claim: `missing_claim`; other value: `tenant_mismatch`; a WAG for tenant A against entry B's value is refused | Accept a missing claim |
| R9 | Keys only from the entry | §6.1 MUST | A WAG signed by a key in its own `jwk` header, or naming a `jku` served by the test, is refused and the test server sees no request | Read `jwk` or `jku` from the header |
| R10 | Key fetch rules | ours, as `[[idps]]` | `http://` off loopback and a redirecting `jwks_url` refuse at start or answer `jwks_unavailable`; an unknown `kid` refetches at most once per 30 s (count fetches) | Follow redirects; drop the refetch floor |
| R11 | Asymmetric algorithms only | RFC 8725 §3.1 | `HS256` in `allowed_algs` refuses to start; a WAG with `alg` `none` or `HS256` made with the public key as the secret is `unsupported_alg` | Allow HS algorithms |
| R12 | `alg` must fit the key | RFC 8725 §3.1 | An RS256 header with an EC key's `kid` is refused | Skip the alg-key match in the key cache |
| R13 | `aud` is attenuo's issuer only | §5.1 MUST, ours for the rest | `aud` = token endpoint URL, another server, `[issuer, other]`: `audience_mismatch` | Accept "contains" for arrays |
| R14 | Under tenancy, `aud` is the tenant's issuer | ADR-0039 | A WAG for tenant A presented at `/t/b/token` is refused | Use the platform issuer as `aud` |
| R15 | Lifetime bound | ours (draft: SHOULD be short) | `exp - iat` = bound + 1: `wag_lifetime_too_long`; `iat` in the future beyond skew: `not_yet_valid`; past `exp` + skew: `expired` | Drop the bound; compare with `>=` |
| R16 | `jti` required, single use | §5.1 REQUIRED; single use ours (§9 open) | No `jti`: `missing_claim`; the same WAG twice: `replayed`, also after a restart; the same `jti` from another entry is accepted (keys are per entry) | Key on `jti` alone; skip the store |
| R17 | Refusals use nothing up | SR-108, SR-111 | After `scope_exceeds_wag_ceiling`, `wag_dpop_required` and `wag_rate_limited`, the same WAG works | Record the WAG before the ceiling check |
| R18 | `sub` stays inside the prefix | ours | `sub` with a newline, empty, 256 bytes: `wag_subject_invalid`; the issued chain's agent and subject start with the prefix | Use `sub` without the prefix |
| R19 | Prefixes cannot collide | ours | A prefix that an `[[agents]]` id starts with, or that is a prefix of another entry's, refuses to start | Drop the start-up check |
| R20 | `nickname` never decides | §10 MUST | `nickname` in `attribute_claims` refuses to start; a WAG whose `nickname` equals another agent id gets the prefixed `sub` as agent | Copy `nickname` into attributes |
| R21 | Ceiling | ours (§6.2) | A request beyond `capabilities`: `scope_exceeds_wag_ceiling`; a `scope` claim mapped to `*:*` adds nothing; an unmapped scope alone: `wag_ceiling_empty` | Attenuate against the request only |
| R22 | Lifetime of the issued token | §5, stricter | `expires_in` is at most `exp - now` and `max_token_ttl_seconds`; no `refresh_token` member | Drop the clamp |
| R23 | Platform client | ours (§9 option) | `client_auth = "platform"`: no credentials `client_auth_missing`; another `[[agents]]` id `wag_platform_mismatch` | Accept any authenticated agent |
| R24 | `cnf` not ignored | ours | A WAG with any `cnf`: `wag_cnf_unsupported`, before anything is used up | Ignore `cnf` |
| R25 | Rate limit per entry | §10 (cap state) | Over `requests_per_minute`, with a new `sub` on each request: `wag_rate_limited` | Key the limit per agent |
| R26 | Profile pin | ours | An unknown `profile`, or none, refuses to start | Default the profile |
| R27 | Off unless configured | ours | With no entry, a WAG gets `untrusted_issuer` and the RFC 8414 document has no WAG profile; every existing hop-0 test passes unchanged | Always list the profile |

## 10. Threats

| Threat | What it looks like | What stops it | Left over |
| --- | --- | --- | --- |
| Issuer confusion | A WIP, or an attacker who owns a look-alike host, signs for another issuer's agents | Exact `iss`; keys only from the matched entry's configured source (R6, R9); https and no redirects (R10) | Whoever controls the issuer's DNS name or key URL controls what attenuo accepts (§10). Pick the `jwks_url` host with that in mind |
| Audience confusion | A WAG for another authorization server, or for several, is redeemed at attenuo | `aud` must be attenuo's issuer alone (R13); the tenant's under tenancy (R14) | A WIP that puts attenuo's issuer in a WAG meant elsewhere. That is the WIP's error |
| Type confusion with ID-JAG, ID tokens, actor tokens, client assertions | One issuer and key sign several kinds of JWT with the same `aud` | `typ` checked on every path (R1 to R5) | A WIP that ignores the draft's MUST and signs other JWTs with `oauth-wag+jwt`. Then a JWT of that WIP that it did not mean as a WAG could pass |
| Replay | A WAG copied from a log or the wire is sent again | Single use per entry and `jti` (R16); short lifetime (R15) | The first use by a thief before the agent. With `client_auth = "none"` the WAG is a bearer credential (§10); `"platform"` or `require_dpop` narrows that only for the token attenuo issues, not for the WAG |
| Key rotation | A new key is not yet fetched; an old key stays trusted | Refetch on an unknown `kid` (R10); `jwks_ttl_seconds` | A removed key works until the cache expires. Lower the TTL if that matters |
| JWKS fetch abuse (SSRF) | A request makes attenuo fetch a URL of the attacker's choice | URLs only from config, never from the assertion or discovery (R9); an unknown issuer makes no network call (R6); tenant egress rule; refetch floor | An operator or tenant admin who writes a bad URL. The tenant egress rule is the fence there |
| Algorithm confusion | `none`, HMAC with the public key, a header `alg` that does not fit the key | Asymmetric allow-list per entry, refused at start (R11); alg and key type must match (R12) | |
| Over-long lifetimes | A WIP issues WAGs that live for days | `max_assertion_lifetime_seconds` (R15); the token's own cap (R22) | |
| Tenant mixing | A shared issuer's WAG for tenant A gets tenant B's ceiling; one WIP names a subject that matches another's | Tenant claim per entry and no overlap (R7, R8); per-tenant `aud` (R14); `subject_prefix` (R18, R19) | Cedar's `User` entity is keyed by subject alone. A human user at an `[[idps]]` issuer whose `sub` starts with a WAG prefix would share that `User`. Pick prefixes no IdP uses; see open question 4 |
| First-seen flood | A WIP, or a thief of its key, mints WAGs for many new `sub` values | Rate limit per entry (R25), tenant lease quota, replay store bound | Each accepted WAG costs a lease and a marker; no cap on distinct agents yet |
| Wrong registration | An entry made for the wrong organization's issuer | Not technical: the operator's check, as §10 says | |
| Trust in claims | A WIP's `roles` decides access | Only through the entry's ceiling and the operator's Cedar policy; claims are not compared across entries (§6.2) | A policy that reads `roles` trusts that WIP's word for it |

## 11. PR split

Each PR is one worker's size and keeps the full gate green.

**PR 1: config, verifier, intake path, type confusion fixes.**
`[[wag_issuers]]` parsing and start-up checks; `idp::wag` (verifier and claim mapping in one place); the `typ` dispatch in `idp::intake`; principal mapping; ceiling (capabilities and resource only); TTL clamp; single use; `client_auth` both modes; `cnf` refusal; audit record; new codes in `ERROR_CODES` and the HTTP API table; `oauth-wag+jwt` in the actor token and client assertion foreign lists. Tests: R1 to R24 except R14, R25; unit tests for the config checks. Docs: the config reference section and the HTTP API rows. CHANGELOG entry (Added; the foreign `typ` additions under Security).

**PR 2: scope map, DPoP, rate limit, tenancy, metadata.**
`[wag_issuers.scopes]` through the `idp::ceiling` code; `require_dpop`; `requests_per_minute`; `[[wag_issuers]]` in `tenant.toml` with the egress rule and URL list; RFC 8414 metadata (§8). Tests: R14, R25, R27, the scope rows of R21, and the tenancy import checks. Docs: the config and discovery reference.

**PR 3: guide, demo, spec text.**
A "Workload Authorization Grant (experimental)" section in the identity providers guide; the demo below; RFC-0001 P1 wording ("a verified originating principal: a user, or a workload"), §4 and §10; threat model rows; the API compatibility page's experimental list; the standards note's entry for the draft with its revision and what was checked. Tests: the demo in CI.

## 12. Demo

`examples/wag-demo/run.sh`, built like `examples/idp-exchange-demo`, loopback only:

- A mock WIP, `crates/attenuo-server/examples/mock_wip.rs`, marked as a mock for demonstration only. It makes a fresh P-256 key at start and serves `GET /jwks` and `GET /demo/wag?sub=<id>&lifetime=<s>`, which signs a WAG with `typ` `oauth-wag+jwt`, `aud` = attenuo's issuer, a fresh `jti` and `roles = ["databases-team"]`.
- attenuo-server with one `[[wag_issuers]]` entry (`client_auth = "none"`, a loopback `jwks_url`, a ceiling over the fake MCP server's tools), a Cedar policy that permits a write tool only for `roles` containing `databases-team`, and the dev mint off.
- The fake MCP server the other examples use.

Steps the script checks, exiting non-zero on any other outcome: the agent gets a WAG for a `sub` attenuo has never seen and exchanges it with `resource` for a token; `attenuo token inspect --verify` shows the prefixed agent and subject; one allowed call; one call denied by the ceiling (`capability_denied`); one denied by Cedar for a WAG without the role (`policy_deny`); the same WAG again is `replayed`; a WAG with a one-hour lifetime is `wag_lifetime_too_long`; the WAG as an `actor_token` is refused; `attenuo audit verify` passes, with the expected entry count and upstream call count.

## 13. What follows the draft and what is ours

Follows the draft: the grant type and parameters; `typ`; the required claims; `aud` as the issuer identifier; keys only from the registration; exact `iss`; at most one match; the tenant claim idea; no per-agent registration; optional client authentication; no refresh tokens; `nickname` never used; the OAuth `error` values; the metadata values.

Ours: the separate config list; dispatch by `typ`; the profile pin; no key discovery; no token endpoint audience; mandatory single use; the lifetime bound and its default; the token's TTL cap; the explicit `client_auth` choice and the platform client; `subject_prefix` and the workload as originating principal; the ceiling per entry; resource-only requests asking for the cut-down ceiling; `cnf` refused; the per-entry rate limit; `require_dpop`; the error code names; the audit member.

## 14. Open questions for the owner

1. **Client authentication default.** Keep `client_auth` required with no default, or default to `"platform"`?
2. **Token endpoint audience.** The draft lets a server accept its token endpoint URL as `aud`. Add it later, or never?
3. **Key discovery.** Add RFC 8414 or OIDC Discovery at the issuer, as the draft allows, or keep keys configured?
4. **Subject collisions.** Is `subject_prefix` enough, or should Cedar's `User` entity be keyed by issuer and subject? That is a wider change that affects every policy.
5. **Telling workloads apart in Cedar.** Add a declared `workload` attribute (or a `principal_kind`) to the schema, or leave policies to test the issuer and agent prefix?
6. **`resource` required?** The draft lets a server refuse a request without it (`invalid_target`). Require it per entry?
7. **`nickname`.** Keep it out of logs and records, or log it, capped and escaped, for operators?
8. **New-agent cap.** Is a per-entry cap on distinct first-seen agents worth the state it needs?
9. **`error_description`.** attenuo uses it for the stable code; the draft wants it to say who must act. Keep the code there and put the words in `detail`, or move the code?
10. **When to build.** Build PR 1 now behind the experimental gate, or wait for a working group to adopt the draft?
11. **Defaults.** 300 seconds for the assertion bound and the token cap, 600 requests per minute per entry: right for the platforms you expect?
12. **P1 wording.** Widening P1 to "a user, or a workload" avoids a wire change. Would you rather have a separate chain member for a workload principal, with an RFC first?
13. **Source check.** The draft was read through extracts. Who rechecks the raw text (and §6.3's claim name) before PR 1?
