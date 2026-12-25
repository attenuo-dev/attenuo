# Workload Authorization Grant intake (experimental)

- Status: built (experimental, off unless configured): the intake, the scope map, `require_dpop`, the per-entry rate limit, the metadata, the guide section, the demo (`examples/wag-demo`) and the spec text. `[[wag_issuers]]` in a `tenant.toml` comes with tenancy itself (marked **with tenancy**).
- Date: 2026-12-13
- Decision: [ADR-0042](../decisions/0042-workload-authorization-grant-intake.md)
- Source: [draft-carleton-workload-authz-grant-02](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/), 2 November 2026

This page says how attenuo accepts a Workload Authorization Grant (WAG) at `POST /token` and turn it into a narrowed, short-lived attenuo token. It covers a small first version, marked experimental and off unless configured.

**Positioning.** With this, attenuo takes a WAG at its own token endpoint and give back a short-lived token that is narrowed, leased, audited and checked by Cedar on every tool call. Other implementations exist, small open-source libraries among them; we have not compared them, and this page makes no claim to be first or complete.

## 1. The draft

**Identity.** `draft-carleton-workload-authz-grant-02`, "Workload Authorization Grant", dated 2 November 2026, expires 6 May 2027. An individual draft, not a working group document; intended status Informational. Earlier revisions: -00 (3 August 2026) and -01 (22 September 2026). Five authors (see the draft's header).

**Source.** The draft's full plain text (896 lines, from the IETF archive), read on 14 December 2026. The section numbers below are the draft's.

| Topic | What the draft says | Section |
| --- | --- | --- |
| Request | `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, the WAG in `assertion`, the target in `resource` (RFC 8707, RECOMMENDED). The server MAY refuse a request without `resource` with `invalid_target`, and SHOULD restrict the access token's audience to it | §3, §5 |
| Client | The agent MAY send no client authentication. The server MUST NOT require a client registration per agent. `client_id` has no meaning here | §5 |
| Lifetime | Assertions SHOULD be short-lived. No refresh tokens (MUST NOT). Access tokens SHOULD NOT outlive the assertion by much | §5 |
| Header | `typ` MUST be `oauth-wag+jwt`, and a WIP MUST NOT use it for other JWTs (RFC 8725 §3.11). No rule on `alg`; the example uses ES256 with a `kid` | §5.1 |
| Claims | Required: `iss` (an `https` URL, no query or fragment, RFC 8414 §2), `sub` (the agent), `aud`, `exp`, `iat`, `jti`. Optional: `scope` (space separated; the server MAY grant a subset), `nickname` (the issuer SHOULD keep it to 64 characters; the recipient MAY cut or ignore it; display only). A WAG MAY carry further claims | §5.1 |
| Audience | `aud` is a single value. The server MUST accept its issuer identifier, and MAY accept its token endpoint URL | §5.1 |
| Agent ids | The server MUST associate an agent's records with the provider and `sub` together, never `sub` alone; `sub` is case-sensitive | §4 |
| Registration | Done once per WIP by an administrator: issuer, key, tenant information. Not a client registration | §6 |
| Keys | A JWK Set entered directly, a JWK Set URL over HTTPS (RFC 9525), or `jwks_uri` from issuer metadata; metadata whose `issuer` differs from the registered one MUST NOT be used. Signatures are checked only under a key configured or fetched for the matched registration, never under key material or key locations in the assertion | §6.1 |
| Matching | `iss` by simple string comparison, plus the registered claim and value where the registration names one; an assertion matches at most one registration (MUST), and one that matches none is rejected (MUST); `typ` compared as RFC 7515 §4.1.9; `sub` and `jti` are read only within the matched registration | §6.1 |
| Policy | Local. MAY use claims other than `nickname`. MUST NOT assume that a claim of the same name from another WIP means the same thing | §6.2 |
| Tenants | A dedicated issuer per partition is RECOMMENDED; otherwise a `tenant` claim is RECOMMENDED. The claim name is not fixed: the registration records the claim name and value. The section mentions the ID-JAG's `tenant` and `aud_tenant` without defining them | §6.3 |
| Errors | `invalid_grant` for an untrusted WIP or a bad assertion; `invalid_scope` or `invalid_target` for a refused scope or resource; `invalid_grant` otherwise. `error_description` should say who must act; `error_uri` SHOULD point to a fix | §7 |
| Metadata | SHOULD list `urn:ietf:params:oauth:grant-profile:wag` in `authorization_grant_profiles_supported`; then MUST list the JWT bearer grant in `grant_types_supported` | §8 |
| Open issues | Agent ownership; whether to require proof of possession; replay: single use of `jti` is not required | §9 |
| Security | First-seen agents create state (a server can cap new agents per registration); the WAG is a bearer credential; whoever controls the issuer's name controls what is accepted; a shared issuer without a claim trusts every WIP under it; a registration made by the wrong organization routes another's agents to it; `nickname` MUST NOT be used in an authorization decision or as an identifier, nor passed on as one; error answers show which WIPs a server trusts | §10 |
| IANA | Media type `oauth-wag+jwt`; `urn:ietf:params:oauth:token-type:wag` (for a WIP that issues WAGs by token exchange); `urn:ietf:params:oauth:grant-profile:wag` | §11 |

Not in the draft: DPoP, mutual TLS, or a `cnf` claim. Proof of possession is only an open issue (§9).

## 2. What attenuo has today, and what carries over

Hop 0 today (`crates/attenuo-server/src/idp/`, [identity providers guide](../guides/identity-providers.md)) takes an ID token or an ID-JAG from an `[[idps]]` entry, always with an authenticated agent, and issues a root token for the user under a `[[root_grants]]` entry.

| Part | Reuse | Difference for a WAG |
| --- | --- | --- |
| Key cache (`idp::jwks::JwksCache`): https, no user info in the URL, no redirects, status 200 only, size and time bounds, `ca_pem_path`, refetch on unknown `kid` at most once per 30 s, tenant egress rule | As is | No discovery in the first version: `jwks_url`, or an inline `jwks` read with the rules of `[[agents]] jwks` (no private key members) |
| Claim checks (`idp::check_claims`): signature, `iss`, `aud`, `exp`, `iat`, `nbf`, `sub`, clock skew | As is | Plus `jti` required, lifetime bound, `sub` text rules |
| `typ` compare (`attenuo_token::jose::typ_is`) | As is | New value `oauth-wag+jwt` |
| One-element `aud` array rule (ID-JAG) | Not reused | A WAG's `aud` is a single value (§5.1): a string, never an array |
| Tenant claim check (`[[idps]] tenant`) | The idea | The claim name is per entry (`tenant_claim`), as §6.3 does not fix it |
| Replay store (`crate::replay`, `used_credentials`) | As is | New key namespace, `wag` |
| Attenuation against a ceiling (`narrow_with`, `attenuate_root`), limit split and conflict rules | As is | The ceiling is the entry's `capabilities`, not a `[[root_grants]]` entry |
| `[idps.id_jag_ceiling]` scope map and resource narrowing (`idp::ceiling`) | The resource cut (`ceiling::meet`); the scope table's checks (`ceiling::scope_map`) | `[wag_issuers.scopes]` per entry. Without it, a WAG with a `scope` claim is refused (`wag_scope_unsupported`); with it, an unmapped scope refuses the grant (`wag_scope_unmapped`), where the ID-JAG ceiling lets an unmapped token name nothing |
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
- Built in PR 2: discovery metadata (§8), the `scope` claim map, `require_dpop`, the per-entry rate limit, at most 32 entries, the entries' marker half taken from the default tenant's reserve under tenancy, and a used platform assertion answered as a replay at every refusal before it is recorded.
- **With tenancy:** `[[wag_issuers]]` in a `tenant.toml`. Not built: a `tenant.toml` that holds it is refused, and a tenant's config never gets the platform's entries (the tenant's registry is built empty).
- **Later:** a way for `"none"` requests to get past a full per-peer table and the forwarding proxy's shared bucket (section 10, "Peer-limit lockout").

Out, explicitly:

- Issuer metadata discovery for keys (RFC 8414 or OIDC Discovery at the issuer). Keys are configured.
- `aud` equal to the token endpoint URL.
- A WAG sent as an RFC 8693 `subject_token` (the draft defines no such form for the authorization server).
- A WAG bound to a key (`cnf`): the draft defines none. A WAG with a `cnf` claim is refused, not ignored, so a later binding is never dropped silently.
- A cap on first-seen agents per entry (§10). Built instead: a rate limit per entry (`requests_per_minute`, across all its workloads), each entry's workloads counted in a rate table of the entry's own, and each entry holding at most its share of replay markers (section 10, "First-seen flood").
- Reading the entry's marker count back from the store at start. The store keeps a digest of each key and the tenant that recorded it, not the entry; counting an entry's markers needs a new column (a schema change), so the count stays per process (section 10, "First-seen flood").
- Agent ownership (§9 open issue 1) and any per-agent state beyond the lease and the replay marker.
- Mapping `sub` to a configured agent id table, and `[[root_grants]]` for WAG agents.
- Issuing WAGs. attenuo is only the authorization server here.
- Reading `nickname` for anything; it is not logged or recorded in the first version.

## 4. Gating and versioning

- **Off unless configured.** No `[[wag_issuers]]` entry: the `/token` intake answers as before. The jwt-bearer assertion goes to the ID-JAG path, which refuses its `typ` (`typ_mismatch`, or `client_auth_missing` when the agent sent no credentials) before any key fetch. As built in PR 1, this replaces the earlier plan to answer `untrusted_issuer` here: the rule that a server with no entry answers as before wins. Separately, and with or without an entry, a token with this `typ` is now refused as an actor token and as a client assertion (R4, R5). Metadata lists the WAG profile, the JWT bearer grant and, for a `"none"` entry, the `none` client authentication method only when an entry exists (R27).
- **Pinned to a revision.** `profile` is required on each entry. The server accepts only the profile values it implements (today `draft-carleton-workload-authz-grant-02`) and refuses to start on any other. When the draft moves, the code gets a new profile value; the old one stays, deprecated with a warning, for at least one minor release where the two can live side by side, and is removed under the usual `BREAKING` CHANGELOG and upgrading guide rules.
- **Marked experimental.** A warning at start for each entry, and the config reference says so. The [API compatibility page](../reference/api-compatibility.md#experimental) lists `[[wag_issuers]]`, the WAG codes and the `wag` audit member as experimental: they may change in any release, always announced.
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
requests_per_minute = 600                             # per entry, across all its agents; 0 (default): off
require_dpop = false                                  # true: the request must carry a DPoP proof

# The WAG's own `scope` claim narrows the ceiling through this table. Without the table a WAG
# with a `scope` claim is refused; with it, a WAG that names a scope the table does not hold is
# refused whole.
[wag_issuers.scopes]
"tickets:read" = ["tickets:read_*"]
"comments:write" = ["tickets:add_comment"]
```

Checks at start (the first version reads the list at start only; no reload):

- `profile` is a known value; `issuer` is an `https` URL with no query or fragment (plain `http` only on loopback, for tests).
- Exactly one of `jwks` and `jwks_url`; the inline set holds no private key members; the URL passes the key URL rules.
- `allowed_algs` is not empty and holds no symmetric algorithm.
- `client_auth` is set; `platform_client` is set exactly when it is `"platform"`, and names an `[[agents]]` entry; `"platform"` is refused with `[token] actor_auth = "actor_token"`, which refuses client credentials.
- `tenant_claim` and `tenant_value` are both set or both absent. Entries with the same `issuer` must all set them, with the same claim name and different values, so no assertion can match two entries.
- `subject_prefix` is not empty, at most 128 bytes, has no control or invisible formatting characters, does not start with the reserved `urn:attenuo:`, is not a prefix of another entry's prefix (or the other way round), no `[[agents]]` id, `[[root_grants]] agent` or `[[actor_trust]]` table target starts with it, and it does not overlap `spiffe://<trust domain>/` of an `[[actor_trust]]` entry in `"sub"` or `"spiffe_path"` mode. Those modes can make other agent ids, so an actor token that maps under a prefix is also refused at request time (`actor_token_unmapped_subject`).
- `capabilities` is not empty and parses as `[[root_grants]]` capabilities do.
- `attribute_claims` does not name `nickname`, nor `iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `scope` or `mfa`.
- `max_assertion_lifetime_seconds` is between 1 and 3600; `max_token_ttl_seconds` and `jwks_ttl_seconds` are positive.
- `scopes`, when set, maps at least one scope; each scope has no white space and maps to at least one capability, checked as `[idps.id_jag_ceiling] scopes` are (`ceiling::scope_map`).
- `require_dpop = true` is refused with `[token] dpop = "off"`, and, with `[token] tls_client_certificate_bound_access_tokens` on, for a `"platform"` entry whose `platform_client` has no secret and no keys (certificates only: its token would be bound to the certificate, which takes no DPoP proof as well; also checked at an agents reload); `requests_per_minute` is at most 1000000.
- At most 32 entries (`wag::MAX_ENTRIES`), so each entry's part of the replay markers stays at 1000 or more with tenancy off. With tenancy on the entries' half comes from the default tenant's reserve (one eighth of the store), so more than 6 entries leave each under 1000 (32 entries: about 195); the server warns at start. A warning when `[limits] rate_limit_max_keys` divided among the entries leaves an entry's workload table under 100 keys.
- Under tenancy, **with tenancy**: allowed in a `tenant.toml`; the key URL is in the tenant's URL list and fetched under its egress rule; `aud` is the tenant's issuer. Until then a `tenant.toml` with `[[wag_issuers]]` is refused, and a tenant never gets the platform's entries.

An issuer listed in both `[[idps]]` and `[[wag_issuers]]` is allowed (one provider can issue ID tokens and WAGs); `typ` keeps the two apart. The server logs it at start.

## 6. Request flow

```
agent ──POST /token (jwt-bearer, assertion=WAG, resource, [scope], [DPoP])──▶ attenuo
  1. parse; header typ = oauth-wag+jwt (unverified) → WAG path, else ID-JAG path as today
  2. every entry "platform": authenticate the client first (today's methods and codes);
     wag_platform_mismatch unless it is some entry's platform_client
  3. iss (+ tenant claim) → one [[wag_issuers]] entry, or untrusted_issuer; no network call before this
  4. client_auth = "none": no client credential; "platform": authenticate as platform_client
     (if not done in 2)
  5. "platform": from the request and the unverified payload alone: a cnf claim
     (wag_cnf_unsupported); a scope claim without the entry's scope map
     (wag_scope_unsupported), not a list of scopes (wag_scope_invalid), or naming an unmapped
     scope (wag_scope_unmapped); no actor_token; actor, if sent, is subject_prefix + sub
     (actor_mismatch); require_dpop and no DPoP proof (wag_dpop_required); capabilities asked
     for, or a bare resource (no_capabilities_requested). Nothing is used up before this.
     "none": the same refusals wait for step 8, so a caller without a valid grant cannot read
     the scope map or require_dpop from them
     From 2 to 6, a refusal of an authenticated platform client answers a used client
     assertion as a replay (client_assertion_replayed), uncounted, and counts an unused one
  6. "platform": a DPoP proof with a certificate binding is refused; count the platform client
     ([limits] token_requests_per_minute), record its assertion
  7. alg, key by kid (fetch only from the entry's source), signature
  8. typ (exact), aud (one string), exp, iat, nbf, exp after iat, lifetime bound, jti, sub text
     rules; "none": the refusals of step 5; a DPoP proof that will be refused (use_dpop_nonce
     above all), when step 6 did not check it
  9. principal = subject_prefix + sub; a WAG used before → replayed, not counted; a workload
     over [limits] token_requests_per_minute → rate_limited, nothing counted; the entry's
     requests_per_minute (wag_rate_limited); the workload counted in the entry's own table
     (until here a "none" request counts against its address as unauthenticated); originating
     user block
 10. DPoP or certificate binding; require_dpop and no DPoP binding → wag_dpop_required
 11. ceiling = capabilities ∩ scope claim map (when the WAG has a scope claim) ∩ resource
     servers; attenuate against each step in turn
 12. ttl = min(requested, default_ttl, max_token_ttl, exp - now)
 13. the entry's share of replay markers; use the WAG once, issue, register the lease, audit
```

Requested capabilities: `authorization_details` or `scope` as for every `/token` request. A request with neither member at all but with `resource` asks for the whole ceiling cut down to those resources' servers (attenuo's choice, so that a client that only knows the draft's request works). A request with neither and no `resource`, or with a `scope` or `authorization_details` member that asks for no capability (an empty form `scope`, a JSON `scope`, entries of another `type` only), is `no_capabilities_requested`. `resource` follows [ADR-0032](../decisions/0032-resource-indicators.md): each must be an MCP endpoint attenuo serves.

The token answer is the usual `/token` answer. No refresh token.

## 7. Errors

The OAuth `error` follows §7. The `error_description` is attenuo's stable code, as for every intake refusal (SR-17); `detail` says, in words, whether the WIP's administrator, attenuo's operator or the platform has to act. Codes reused from hop 0 keep their meaning; new codes are marked. Each new code goes into `ERROR_CODES` and the [HTTP API reference](../reference/http-api.md#errors).

| Status / `error` | Code | When |
| --- | --- | --- |
| 400 `invalid_request` | `malformed_request` | No `assertion` |
| 400 `invalid_grant` | `malformed_token` | Not a three-part JWT |
| 400 `invalid_grant` | `untrusted_issuer` | No entry matches `iss` (with no entry at all, the request takes the ID-JAG path and gets `typ_mismatch`, see section 4) |
| 400 `invalid_grant` | `tenant_mismatch` | The entry's tenant claim has another value |
| 400 `invalid_grant` | `missing_claim` | `iss`, `sub`, `aud`, `exp`, `iat`, `jti` or the tenant claim is missing or not the right type, or `nbf` is present and not a number |
| 400 `invalid_grant` | `typ_mismatch` | `typ` is not `oauth-wag+jwt` on the WAG path |
| 400 `invalid_grant` | `unsupported_alg`, `missing_kid`, `unknown_kid`, `bad_signature` | As for `[[idps]]` |
| 400 `invalid_grant` | `audience_mismatch` | `aud` is not attenuo's issuer as a single string (an array, even of one value, is refused) |
| 400 `invalid_grant` | `expired`, `not_yet_valid` | As for `[[idps]]`, with the entry's clock skew |
| 400 `invalid_grant` | `wag_lifetime_invalid` (new) | `exp` is not after `iat` |
| 400 `invalid_grant` | `wag_lifetime_too_long` (new) | `exp - iat` over `max_assertion_lifetime_seconds` |
| 400 `invalid_grant` | `wag_subject_invalid` (new) | `sub` empty, over 255 bytes with the prefix, with a control or invisible formatting character, or with white space at either end |
| 400 `invalid_grant` | `wag_cnf_unsupported` (new) | The WAG has a `cnf` claim |
| 400 `invalid_grant` | `wag_scope_unsupported` (new) | The WAG has a `scope` claim and the entry has no `[wag_issuers.scopes]` |
| 400 `invalid_grant` | `wag_scope_invalid` (new, PR 2) | With a scope map: the `scope` claim is not a string of scopes separated by single spaces |
| 400 `invalid_scope` | `wag_scope_unmapped` (new, PR 2) | With a scope map: the `scope` claim names a scope the map does not hold; the grant is refused whole |
| 400 `invalid_grant` | `replayed` | The WAG was used before |
| 400 `invalid_grant` | `credential_expired` | Less than a second left |
| 401 `invalid_client` | `client_auth_missing`, `client_authentication_failed`, ... | `client_auth = "platform"` and the client did not authenticate, as today |
| 401 `invalid_client` | `wag_platform_mismatch` (new) | Authenticated, but not as the entry's `platform_client` (when every entry is `"platform"`: not as any entry's, before the entry is looked up) |
| 400 `invalid_request` | `actor_mismatch` | `actor` is sent and is not `subject_prefix` + `sub` |
| 400 `invalid_request` | `wag_dpop_required` (new, PR 2) | `require_dpop = true` and no DPoP proof |
| 400 `invalid_request` | `no_capabilities_requested` | Neither capabilities nor a bare `resource` |
| 400 `invalid_scope` | `scope_exceeds_wag_ceiling` (new) | The request asks for more than the ceiling allows |
| 400 `invalid_target` | `wag_ceiling_empty` (new) | `resource` leaves nothing of the ceiling |
| 400 `invalid_scope` | `wag_ceiling_empty` (PR 2) | The `scope` claim, through the scope map, leaves nothing of the ceiling |
| 400 `invalid_scope` | `limit_split_at_root`, `limit_conflict_at_root`, size codes | As for `[[root_grants]]` |
| 429 `rate_limited` | `rate_limited` | `[limits] token_requests_per_minute` for the platform client or the workload (a new workload when its entry's table is full), or the per-peer limit of unauthenticated requests |
| 429 `rate_limited` | `wag_rate_limited` (new, PR 2) | The entry's `requests_per_minute` is used up |
| 503 `temporarily_unavailable` | `jwks_unavailable`, `replay_store_unavailable`, `replay_cache_full` | As today; `replay_cache_full` also when the entry holds its share of replay markers |

Every refusal is answered before the WAG is recorded as used, so a corrected request can send the same WAG again, except `replayed` itself. A grant refused after step 9 (by the ceiling, say) has counted the entry and the workload; the workload's own limit is what keeps one holder of such a grant from using up the entry's minute, so `[limits] token_requests_per_minute` should be set with `requests_per_minute`. In `"platform"` mode the refusals up to step 6 come before the platform's client assertion is recorded; from there on it is used up, as on every `/token` request. Each of those refusals made after the platform client authenticated answers an assertion that was already used as `client_assertion_replayed` and does not count it (`clientauth::refuse_before_commit`), so the answer tells a holder of an old assertion nothing more. The platform client's own rate limit and a DPoP proof that will be refused, checked just before the assertion is recorded, answer a used assertion as a replay too, and count nothing, as on every `/token` request (SR-108, SR-111).

## 8. Audit

One `token.root` record per issued token, as for other hop-0 intake, with `credential` = `wag`, `idp` = `iss`, `agent` = the mapped id, `agent_auth` = `wag` or the platform client's method, and a `wag` member in the record's arguments (stored, as every record's arguments are, only as their digest): `profile`, the raw `sub`, the tenant value when the entry has one, and `scopes`, the sorted scopes of the `scope` claim that narrowed, when it has one (each a key of the entry's map, since an unmapped one is refused). The member is present only on WAG records, so the digest of every other record is unchanged; no `SCHEMA_VERSION` change. Refusals are not audited (a debug log line with the code, Debug-formatted, as today). The info line `root token issued from IdP credential` gets `credential = "wag"`.

## 9. Security rules and their negative tests

Every rule gets a test (in `tests/wag_intake.rs`, which drives the server's router over HTTP, unless named; the config checks and verifier details in `src/idp/wag_tests.rs`) and a mutation check: break the rule in the smallest way, see the test fail, restore.

| # | Rule | Source | Negative test | Mutation it kills |
| --- | --- | --- | --- | --- |
| R1 | `typ` must be `oauth-wag+jwt` on the WAG path | §5.1, §6.1 MUST | A WAG with `typ` `JWT`, missing, `oauth-id-jag+jwt`, `at+jwt` is refused `typ_mismatch` or goes to the ID-JAG path and is refused there | Drop the `typ` check in the WAG verifier |
| R2 | Dispatch by `typ` only routes | ours | An ID-JAG with `typ` set to `oauth-wag+jwt` but signed by an `[[idps]]` key is refused (`untrusted_issuer` or `bad_signature`); a WAG with `typ` `oauth-id-jag+jwt` is refused by the ID-JAG verifier | Route by `typ` and skip the second check |
| R3 | A WAG is never an ID token | RFC 8725 §3.11 | A WAG as `subject_token_type=...:id_token` from an issuer also in `[[idps]]` is `typ_mismatch`; the same for an approval ID token | Remove the `...+jwt` refusal for ID tokens |
| R4 | A WAG is never an actor token | ours | A WAG as `actor_token` to an `[[actor_trust]]` entry with the same issuer and audience is refused `actor_token_typ_mismatch` (`tests/actor_token_hop0.rs`) | Remove `oauth-wag+jwt` from `idp::FOREIGN_TYPS` (kills `token_types_are_checked_at_start` in `tests/actor_token.rs`: an entry could then list the type) |
| R5 | A WAG is never a client assertion | ours | A WAG as `client_assertion` is refused (`tests/private_key_jwt.rs`) | The same list serves the client assertion |
| R6 | `iss` exact | §6.1 | Trailing slash, other case, `http` scheme: `untrusted_issuer`, and no key fetch happened | Compare `iss` without case or with a trimmed slash |
| R7 | At most one entry matches | §6.1 | Two entries for one issuer without tenant claims, or with the same value, refuse to start | Drop the overlap check |
| R8 | Tenant claim required for a shared issuer | §6.3 | Missing claim: `missing_claim`; other value: `tenant_mismatch`; a WAG for tenant A against entry B's value is refused | Accept a missing claim |
| R9 | Keys only from the entry | §6.1 MUST | A WAG signed by a key in its own `jwk` header, or naming a `jku` served by the test, is refused and the test server sees no request | Read `jwk` or `jku` from the header |
| R10 | Key fetch rules | ours, as `[[idps]]` | `http://` off loopback and a redirecting `jwks_url` refuse at start or answer `jwks_unavailable`; an unknown `kid` refetches at most once per 30 s (count fetches); a failed refetch for a made-up `kid` keeps the real keys | Follow redirects; drop the refetch floor; drop the keys on a failed refetch |
| R11 | Asymmetric algorithms only | RFC 8725 §3.1 | `HS256` in `allowed_algs` refuses to start; a WAG with `alg` `none` or `HS256` made with the public key as the secret is `unsupported_alg` | Allow HS algorithms |
| R12 | `alg` must fit the key | RFC 8725 §3.1 | An RS256 header with an EC key's `kid` is refused | Skip the alg-key match in the key cache |
| R13 | `aud` is attenuo's issuer only, a single value | §5.1 | `aud` = token endpoint URL, another server, `[issuer, other]`, `[issuer]`: `audience_mismatch` | Accept arrays |
| R14 | Under tenancy, `aud` is the tenant's issuer (**with tenancy**) | ADR-0039 | A WAG for tenant A presented at `/t/b/token` is refused. Until then: a `tenant.toml` with `[[wag_issuers]]` is refused and a tenant's config has no entry (`tenancy::registry_tests::wag_issuers_stay_the_platforms`) | Use the platform issuer as `aud` |
| R15 | Lifetime bound | ours (draft: SHOULD be short) | `exp - iat` = bound + 1: `wag_lifetime_too_long`; `iat` in the future beyond skew: `not_yet_valid`; past `exp` + skew: `expired` | Drop the bound; compare with `>=` |
| R16 | `jti` required, single use | §5.1 REQUIRED; single use ours (§9 open) | No `jti`: `missing_claim`; the same WAG twice: `replayed`, also after a restart; the same `jti` from another entry is accepted (keys are per entry); a used WAG is refused before its workload is counted; an entry at its share of markers: `replay_cache_full`. PR 2, in `src/idp/wag_tests.rs`: one WAG sent twice at once, both past the early read, mints one token (`one_wag_sent_twice_at_once_mints_one_token`); a failed marker write gives the share's place back (`a_failed_write_gives_the_place_back`, and over HTTP `a_wag_whose_use_cannot_be_recorded_is_refused` now fails at the write); a WAG used after the early read is still `replayed` at a full share (`a_full_share_answers_a_grant_used_meanwhile_as_a_replay`); under tenancy the entries' half comes from the default reserve, and more than 32 entries refuse to start (`an_entry_holds_at_most_its_share_of_markers`, `the_number_of_entries_is_bounded`) | Key on `jti` alone; skip the store; count before the replay check; drop the share; treat the store's `Replayed` as recorded; keep the place before the write; drop the read in the full-share branch; ignore tenancy in the share |
| R17 | Refusals use nothing up | SR-108, SR-111 | After `scope_exceeds_wag_ceiling`, `wag_ceiling_empty` and `wag_dpop_required`, the same WAG works (`require_dpop_binds_every_token`); after `wag_rate_limited` its marker is not written (`a_grant_refused_by_the_entry_rate_is_not_used_up`) | Record the WAG before the ceiling check |
| R18 | `sub` stays inside the prefix | ours | `sub` with a newline, empty, over 255 bytes with the prefix, with a bidirectional control or zero-width character, or white space at an end: `wag_subject_invalid`; the issued chain's agent and subject start with the prefix | Use `sub` without the prefix |
| R19 | Prefixes cannot collide | ours | A prefix that an `[[agents]]` id, a `[[root_grants]]` agent or an `[[actor_trust]]` table target starts with, that overlaps a SPIFFE trust domain's IDs, or that is a prefix of another entry's, (the `urn:attenuo:` check in any case) refuses to start; an actor token that maps under a prefix, in `sub` or `spiffe_path` mode, at hop 0 or at an exchange, is `actor_token_unmapped_subject` | Drop the start-up check; drop the request-time check; compare case-sensitively |
| R20 | `nickname` never decides | §10 MUST | `nickname` in `attribute_claims` refuses to start; a WAG whose `nickname` equals another agent id gets the prefixed `sub` as agent | Copy `nickname` into attributes |
| R21 | Ceiling | ours (§6.2) | A request beyond `capabilities`, or beyond the cut for `resource`: `scope_exceeds_wag_ceiling`; a `resource` outside it: `wag_ceiling_empty`; without a scope map, a WAG with a `scope` claim: `wag_scope_unsupported`. With a map (`the_grant_scope_narrows_the_ceiling_r21`): a request beyond the scopes' part: `scope_exceeds_wag_ceiling`; a scope mapped to `*:*` adds nothing; an unmapped scope, alone or with mapped ones: `wag_scope_unmapped` (in `"platform"` mode before any key fetch, in `"none"` mode once the grant verifies, `payload_refusals_wait_for_the_signature`); scopes outside the ceiling: `wag_ceiling_empty`; a limit of a mapped scope is one budget over two capabilities of the entry (`a_scope_limit_is_one_budget`); the claim's form (`a_scope_claim_is_read_through_the_map`) | Attenuate against the request only; ignore the `scope` claim; drop unmapped scopes; skip the attenuation against the scopes' own set |
| R22 | Lifetime of the issued token | §5, stricter | `expires_in` is at most `exp - now` and `max_token_ttl_seconds`; no `refresh_token` member | Drop the clamp |
| R23 | Platform client | ours (§9 option) | `client_auth = "platform"`: no credentials `client_auth_missing` (before the WAG is read when every entry is `"platform"`); another `[[agents]]` id `wag_platform_mismatch` (before the WAG names an entry when every entry is `"platform"`); counted by `[limits]` before the WAG is verified. `"none"`: any client credential `client_auth_not_accepted`. PR 2: a used platform assertion sent with an untrusted issuer, another entry's grant or a `cnf` claim gets `client_assertion_replayed`, uncounted, and an unused one, or another client refused `wag_platform_mismatch`, is counted (`a_used_platform_assertion_learns_nothing_and_spends_nothing`, `an_early_refusal_counts_the_platform_once_and_never_a_replay`); a DPoP proof with a certificate binding counts the platform (`tests/cert_bound_tokens.rs`, `workload_authorization_grants_with_client_certificates`) | Accept any authenticated agent; answer a refusal after authentication without the replay check or the count |
| R24 | `cnf` not ignored | ours | A WAG with any `cnf`: `wag_cnf_unsupported`, before anything is used up, the platform client's assertion included (so are `wag_scope_unsupported`, `actor_token_not_accepted`, `actor_mismatch` and `no_capabilities_requested`) | Ignore `cnf`; record the assertion first |
| R25 | Rate limit per entry | §10 (cap state) | Over `requests_per_minute`, with a new `sub` on each request: `wag_rate_limited`, and another entry goes on (`the_entry_rate_limit_holds_every_workload_r25`); a workload over its own limit is refused without counting the entry, and `wag_rate_limited` carries `Retry-After` (`an_over_limit_workload_does_not_count_the_entry_r25`); forged grants and used ones do not count it (`forged_and_used_grants_do_not_count_the_entry_r25`) | Key the limit per agent; count the entry before the workload's check; count it before the signature or the replay read; drop `Retry-After` |
| R26 | Profile pin | ours | An unknown `profile`, or none, refuses to start | Default the profile |
| R28 | In `"none"` mode the payload tells nothing before the signature | §10 (error answers) | A forged grant with an unmapped scope, a mapped one, a `cnf` claim or no DPoP proof for `require_dpop` gets `bad_signature`; a real one gets the specific code, and none of them counts the entry; in `"platform"` mode they come before any key fetch (`payload_refusals_wait_for_the_signature`) | Run the payload refusals before `verify` in `"none"` mode; drop them after it |
| R29 | A DPoP proof that will be refused counts nothing | SR-111 | With `[token] dpop_nonce = "required"` a proof without a nonce is refused before the entry and the workload are counted (`the_nonce_round_trip_counts_once`); an invalid proof (another URL, a used `jti`) uses no grant up and the token is bound to the proof's key (`require_dpop_binds_every_token`); a malformed or doubled `DPoP` header uses nothing up (`a_bad_dpop_header_uses_nothing_up`); a refused proof spends no unused platform assertion (`a_refused_proof_spends_no_platform_assertion`); `require_dpop` is checked again on the binding (`idp::intake::tests::require_dpop_holds_on_the_binding`); a certificate-only platform with `require_dpop` refuses to start (`tests/cert_bound_tokens.rs`, `require_dpop_with_a_certificate_only_platform_refuses_to_start`) | Drop the early proof check in `"none"` mode; count the platform in `replay_first`; drop the second `require_dpop` check; drop the start check |
| R27 | Off unless configured | ours | With no entry, a WAG gets `typ_mismatch` from the ID-JAG path, as before (section 4); every existing hop-0 test passes unchanged. The RFC 8414 document lists the WAG profile, the JWT bearer grant and, for a `"none"` entry, the `none` method only with an entry (`the_metadata_lists_the_profile_only_with_an_entry_r27`) | Route without an entry; always list the profile |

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
| Tenant mixing | A shared issuer's WAG for tenant A gets tenant B's ceiling; one WIP names a subject that matches another's | Tenant claim per entry and no overlap (R7, R8); per-tenant `aud` (R14); `subject_prefix` (R18, R19) | Cedar's `User` entity is keyed by subject alone. A human user at an `[[idps]]` issuer whose `sub` starts with a WAG prefix would share that `User`. Pick prefixes no IdP uses; see decision 4 in section 14 |
| First-seen flood | A WIP, or a thief of its key, mints WAGs for many new `sub` values | `[limits] token_requests_per_minute` per workload, counted in a rate table of the entry's own: `rate_limit_max_keys` divided among the entries, apart from the `[[agents]]` table. A full table refuses only that entry's new workloads (429), never agents or another entry's workloads. Replay markers: the entries together hold at most half of the replay store, each an even part of that half; an entry at its part is refused 503 `replay_cache_full`, never client assertions, actor tokens, other credentials or another entry's grants. A used WAG is refused before its workload is counted | Each accepted WAG costs a lease and a marker, within the entry's part. The marker count is per process from its start: after a restart, or on each node of a cluster, an entry may hold its part again on top of the markers recorded before. Reading it back needs the entry beside each marker in the store, a schema change not made here. The part bounds the rate an entry can sustain: about the part over (`max_assertion_lifetime_seconds` + `clock_skew_seconds`) a second, so one entry at 3600 s sustains about 13 grants a second. `requests_per_minute` (R25) caps the entry as a whole; within it, the entry's own workloads can still lock each other out |
| Peer-limit lockout | A flood of failing requests from many addresses fills the per-peer table, or, behind `[server.forwarded_client_cert]`, uses up the proxy's shared bucket | A `"platform"` request carries client credentials and goes on, as an agent's does (SR-109) | A `"none"` request carries none: it is refused 429 before its WAG is read, as every request without a client credential is (`on_a_full_peer_table_none_mode_is_refused`). The config reference recommends `"platform"` where untrusted callers can reach the listener. A better answer is later work (section 3) |
| Issuer enumeration | A caller tries issuers, scopes or DPoP-less requests to learn which WIPs attenuo trusts and what their entries hold | In `"none"` mode the refusals read from a grant's payload (scope map, `require_dpop`, `cnf`) come only once the grant verifies (R28). When every entry is `"platform"`, the client authenticates before the WAG is read and is refused unless it is some entry's `platform_client`, so neither a caller without credentials nor another `[[agents]]` client learns anything. Nor does a holder of a platform's used client assertion: every refusal after authentication answers it `client_assertion_replayed` before the issuer is looked at (R23) | In `"none"` mode, and with a mix of modes, `untrusted_issuer` and `tenant_mismatch` tell a caller which issuers are trusted, as the draft itself notes (§10) |
| Key fetch abuse by made-up `kid`s | In `"none"` mode anyone sends WAGs with random `kid`s to make attenuo refetch, or to make a failed refetch drop the WIP's keys | Refetch floor of 30 s; a failed refetch keeps the keys within their TTL; 5 s backoff after a failure | |
| Wrong registration | An entry made for the wrong organization's issuer | Not technical: the operator's check, as §10 says | |
| Trust in claims | A WIP's `roles` decides access | Only through the entry's ceiling and the operator's Cedar policy; claims are not compared across entries (§6.2) | A policy that reads `roles` trusts that WIP's word for it |

## 11. PR split

Three changes, each with the full gate green.

**PR 1 (built): config, verifier, intake path, type confusion fixes.**
`[[wag_issuers]]` parsing and start-up checks; `idp::wag` (verifier and claim mapping in one place); the `typ` dispatch in `idp::intake`; principal mapping; ceiling (capabilities and resource only); TTL clamp; single use; `client_auth` both modes; `cnf` and `scope` claim refusal; audit record; new codes in `ERROR_CODES` and the HTTP API table; `oauth-wag+jwt` in the actor token and client assertion foreign lists. Tests: R1 to R24 except R14, R25; unit tests for the config checks. Docs: the config reference section and the HTTP API rows. CHANGELOG entry (Added; the foreign `typ` additions under Security).

**PR 2 (built): scope map, DPoP, rate limit, metadata.**
`[wag_issuers.scopes]` through the `idp::ceiling` code; `require_dpop`; `requests_per_minute`; RFC 8414 metadata (§8); at most 32 entries; the entries' marker half from the default reserve under tenancy; every refusal after the platform client authenticated goes through the replay check and the count. Tests: R25, R27, the scope rows of R21, the PR 2 rows of R16, R17 and R23. Docs: the config and discovery reference. Left for tenancy: `[[wag_issuers]]` in `tenant.toml` with the egress rule and URL list, and R14. Not done: the marker count read back from the store (it needs a schema change; section 3).

**Third change (built): guide, demo, spec text.**
A "Workload Authorization Grant (experimental)" section in the identity providers guide; the demo below; RFC-0001 P1 wording ("a verified originating principal: a user, or a workload"), §4 and §10; threat model rows; the API compatibility page's experimental list; the standards note's entry for the draft with its revision and what was checked. Tests: the demo in CI. Built with it: a workload over its own limit is refused before the entry's `requests_per_minute` is counted; in `"none"` mode the payload refusals come after the signature check (R28); a DPoP proof that will be refused is refused before anything is counted (R29); `require_dpop` with a certificate-only platform refuses to start; a warning at start when an entry's share of markers is under 1000.

## 12. Demo

`examples/wag-demo/run.sh`, built like `examples/idp-exchange-demo`, loopback only, run in CI with the other demos:

- A mock WIP, `crates/attenuo-server/examples/mock_wip.rs`, marked as a mock for demonstration only. It makes a fresh P-256 key at start and serves `GET /jwks` and `GET /demo/wag?sub=<id>&lifetime=<s>`, which signs a WAG with `typ` `oauth-wag+jwt`, `aud` = attenuo's issuer, a fresh `jti` and `roles = ["databases-team"]`.
- attenuo-server with one `[[wag_issuers]]` entry (`client_auth = "none"`, a loopback `jwks_url`, a ceiling over the fake MCP server's tools), a Cedar policy that permits a write tool only for `roles` containing `databases-team`, and the dev mint off.
- The fake MCP server the other examples use.

Steps the script checks, exiting non-zero on any other outcome: the agent gets a WAG for a `sub` attenuo has never seen and exchanges it with `resource` for a token; `attenuo token inspect --verify` shows the prefixed agent and subject; one allowed call; one call denied by the ceiling (`capability_denied`); one denied by Cedar for a WAG without the role (`policy_deny`); the same WAG again is `replayed`; a WAG with a one-hour lifetime is `wag_lifetime_too_long`; the WAG as an `actor_token` is refused; `attenuo audit verify` passes, with the expected entry count and upstream call count.

## 13. What follows the draft and what is ours

Follows the draft: the grant type and parameters; `typ`; the required claims; `aud` as the issuer identifier; keys only from the registration; exact `iss`; at most one match; the tenant claim idea; no per-agent registration; optional client authentication; no refresh tokens; `nickname` never used; the OAuth `error` values; the metadata values.

Ours: the separate config list; dispatch by `typ`; the profile pin; no key discovery; no token endpoint audience; mandatory single use; the lifetime bound and its default; the token's TTL cap; the explicit `client_auth` choice and the platform client; `subject_prefix` and the workload as originating principal; the ceiling per entry; resource-only requests asking for the cut-down ceiling; `cnf` refused; the per-entry rate limit and `require_dpop`; the `scope` claim refused without a scope map, and a grant naming an unmapped scope refused whole; the error code names; the audit member.

## 14. Decisions

1. `client_auth` stays required, with no default.
2. The token endpoint URL is not accepted as `aud`.
3. No key discovery: keys come only from the entry.
4. `subject_prefix` is enough for now.
5. No new Cedar attribute.
6. `resource` is not required.
7. `nickname` stays out of logs and records.
8. No new-agent cap; the per-entry rate limit (`requests_per_minute`) is built in PR 2.
9. `error_description` keeps the stable code; the words go in the existing `detail` field.
10. Build now, behind the experimental gate.
11. Defaults as proposed.
12. P1 wording is widened ("a verified originating principal: a user, or a workload"), with no wire change.
13. Section 1 follows the draft's full text, read on 14 December 2026.
14. A grant whose `scope` claim names a scope the entry's map does not hold is refused (`wag_scope_unmapped`), not narrowed to the mapped scopes: the platform asked for something attenuo does not know, and a silent drop would hide that. The draft lets the server grant a subset (§5.1); attenuo grants a subset of what the mapped scopes stand for, never of the scope list.
15. The per-entry marker count is not read back from the store at start: the store keeps a digest of each key and the tenant, not the entry, and adding the entry is a schema change. Left as a documented limit.
16. `[[wag_issuers]]` in a `tenant.toml` waits for tenancy itself; nothing of it is reachable before (the tenant's registry is built empty).
