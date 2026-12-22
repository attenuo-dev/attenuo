# Per-user upstream credentials: plan

- Status: proposed, with [ADR-0046](../decisions/0046-per-user-upstream-credentials.md). PR 0 and PR 1 are done: the proxy can ask a source for each request, and no configuration sets one yet, so nothing can be turned on.
- Date: 2026-12-22. Base: `main` at c3649a6, schema 21.
- Shape: the proxy asks a credential source for each request instead of reading one secret per upstream. The first source exchanges a statement signed by attenuo at the company's broker and stores nothing. The second uses a refresh token that the user gave by signing in once, stored sealed.
- Builds on: [ADR-0030](../decisions/0030-upstream-credentials.md) (upstream credentials), [ADR-0037](../decisions/0037-postgres-and-high-availability.md) section 11 (the lease check before a send), [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) (tenants, egress, the OIDC code), [ADR-0040](../decisions/0040-customer-held-encryption-keys.md) (sealed values, step 2 only).

New names (config keys, codes, metrics, tables) are proposals until the PR that adds them. The reasons are in the ADR.

## 1. What the work touches

| Part | Where today | Becomes | PR |
|---|---|---|---|
| The secret of an upstream | `UpstreamCredential`, `UpstreamCredentials` (`crates/attenuo-proxy/src/credential.rs`), fixed at start | one kind of a credential source that is asked per request | 1 |
| Setting the header, last | `Upstream::headers`, `Upstream::request` (`crates/attenuo-proxy/src/proxy.rs`) | takes the credential of this request | 1 |
| The gate for upstreams with a credential | `credential_gate` | also checks the user, for a user credential | 1 |
| A `POST` | `handle_post_inner`: decide, `recheck_before_forward`, settle, send | decide, get the credential, then the one `recheck_before_forward` (always, if the request waited for a credential), settle, send | 1 |
| `GET`, `DELETE` | `passthrough_request`: two lease checks | get the credential before the second one | 1 |
| Requests attenuo sends itself | `delete_upstream_session`, refusals to an upstream's own requests | the newest credential in memory for the same user, agents and upstream, else that of the request they follow | 1 |
| Echo check | the one secret of the upstream | the list of secrets to search for, of this user at this upstream | 1 |
| The user in a token | `chain.originating_user` (`crates/attenuo-token/src/claims.rs`), attributes from `[[idps]] attribute_claims` | plus `[[idps]] user_key_claim` | 2a |
| Signing | `Issuer` (`crates/attenuo-token/src/issuer.rs`) | one more token form, `attenuo-user+jwt` | 2a |
| Fetch clients | `crates/attenuo-server/src/idp/jwks.rs`: URL rules, backoff, one fetch at a time | the same URL rules for a token endpoint; its own rules for pauses (ADR section 4) | 2b |
| Secrets from the config | `crates/attenuo-server/src/upstream_credentials.rs` | the broker's client secret | 2a |
| Audit member `upstream_credential` | `"bearer"`, `"header"` | also `"user_exchange"`, later `"user_connection"` | 2b, 7 |
| Tenants | tenant files, `tenancy/egress.rs`, `tenancy/proxy.rs` | `[[token_brokers]]` in a tenant's file | 3 |
| OIDC code flow, cookies, CSRF | `crates/attenuo-server/src/console_oidc/` | shared parts used by the sign-in pages | 6 |
| Store | nothing about user tokens | one table, sealed | 5 |

## 2. Rules for every PR

- With no user credential in the config, every request, record and error is as before, no metric changes its value (a new label value may appear at 0), and the existing suites pass without edits other than added cases.
- A new setting is refused at start until the PR that makes it work.
- PR 0 to PR 4 change no schema. PR 5 does: its number is assigned when it lands.
- `Refs: ADR-0046` in each commit. New codes in `ERROR_CODES` and the docs table, new metrics in the metrics guard, new keys in the configuration reference and the reference config.
- Tests run against fakes on loopback. Nothing in CI calls a real provider.
- No text that looks like a token, key or secret in tests or docs. They are made at run time.
- Race tests use hooks, not sleeps.
- A security-marked PR gets its own reading by someone who did not write it, and a written pass under `docs/research/`, linked from `docs/status.md`.
- Each mutation is applied by hand, the named test fails, and the change is taken back. It is never committed. The standard set:
  1. leave the user key out of the memory key; then the issuer, the tenant, the upstream, the agent list. One provider per broker hides a missing issuer from every test through the server, so a unit test calls the key function with each part changed;
  2. use the shared credential, or none, when the user's cannot be had;
  3. ask the broker before the decision, or for a denied call;
  4. skip the lease check after a fetch; then only for a request that waited for another's fetch;
  5. skip the issuer check in the gate;
  6. take the user from anything but the verified chain;
  7. follow a redirect, or send a secret over plain HTTP off loopback;
  8. put a token, an assertion or a client secret in a log line, error, metric, trace, audit record or `Debug` output;
  9. search an answer for no secret, or for another user's.

## 3. Steps

```
Step 1, nothing stored:
PR 0 (try Keycloak) --> PR 2a (config, assertion) --+
PR 1 (source per request) --------------------------+--> PR 2b (exchange, memory) --+--> PR 3 (tenants)
                                                                                    +--> PR 4 (local Keycloak run)
Step 2, the user signs in once:
owner decisions 1 to 3 + encryption at rest usable --> PR 5 (table) --> PR 6 (pages) --> PR 7 (use, refresh) --> PR 8 (operator tools)
Later:
PR 9 (the company's provider as a source): its own decision
```

Step 1 waits for nothing but the ADR. It already follows the recommended answer to owner question 2 (no fallback to a shared credential). PR 3 is built when tenants can be turned on. Step 2 waits for the sealed-value step of the [encryption plan](byok-plan.md) (PR 6 there) and for the step that lets an operator turn `[encryption]` on.

### PR 0. Two questions to a local Keycloak

- **Scope.** A script under `scripts/` that starts a Keycloak container, sets up the JWT authorization grant with a key made at run time, and sends assertions built by the script. It answers: is Ed25519 accepted; is the header `typ` `attenuo-user+jwt` accepted; does a JWT with attenuo's own `typ` or `aud` get refused; what does the default clock skew of 0 do. No server code.
- **Result (2026-12-22, Keycloak 26.8.2).** `scripts/live-keycloak-exchange-probe.sh`. Ed25519 and the `typ` are accepted, so no fallback is needed. An assertion with `aud` `attenuo` is refused. The `typ` is not checked: with the right `aud`, `attenuo+jwt` passes too. With a skew of 0, an `iat` 5 seconds ahead is refused. A wrong client secret is `401` with `unauthorized_client`, not `invalid_client`. These are in the ADR.

### PR 1. A credential source in the proxy. Security-marked.

- **Scope.** A trait in `attenuo-proxy` that returns the credential for `(upstream, verified identity)`, or says why not. The shared secret becomes one implementation and keeps its behaviour, messages and record values. The order of ADR section 4 for `POST`, `GET` and `DELETE`; the credential taken before `awaited.settle` and `hold.sending()`, so that a failure leaves nothing waiting. The gate asks the source whether this user can be served at all. The echo check asks the source which secrets to search for: for each `POST` answer, and again for each event of a stream. A credential may carry the time at which a `GET` stream opened with it must end. An upstream's `401` tells the source to drop the credential. No new config: a per-user source can be set through the Rust API only.
- **Tests.** With an in-memory source for tests and an upstream that records what it got:
  - 2 users, 2 agents each, 2 upstreams, 5,000 mixed calls at once: each call carries the right user's credential;
  - a call denied by policy, a batch where every call is denied, and a request for another server never reach the source;
  - a batch with one allowed and one denied call asks once;
  - a lease revoked while the source waits (a hook): nothing reaches the upstream, for `POST`, `GET` and `DELETE`. For a batch with two allowed calls there is one follow-up `deny` for each, which names its allow;
  - the same for a request that waited while another request's fetch ran;
  - a user the source does not serve gets `403` with a `deny` record before the body is read, and the source is not asked for a credential;
  - a source that fails: no request goes out, nothing stays in the awaited table, and the same request id can be used again;
  - a `GET` stream opened with an old credential that carries the newer one is cut, and so is a `POST` body that carries the credential of an earlier `POST`;
  - a `GET` stream ends at the time its credential gave, with no error event and no `stream.end` record, and the answer to a running call does not;
  - after a `401` from the upstream the source is told which credential failed, and the tool call was sent once;
  - the `DELETE` of a refused session and a refusal to an upstream request carry a credential of the same user, and fetch none.
- **Mutations.** Standard 2 to 6, 8 and 9. Also: take the credential after `settle`; send the call again after a `401`; fetch after `recheck_before_forward` and call it a second time.
- **Must not break.** All of `upstream_credential` tests, message for message. The proxy benchmark within noise for an upstream with a shared secret and for one with none.
- **As built (2026-12-22).** The trait is `UserCredentialSource` (`crates/attenuo-proxy/src/user_credential.rs`), set with `ProxyConfig::with_user_credential_source`. `crates/attenuo-proxy/src/proxy/upstream.rs` holds the only way to a request to an upstream: an `Upstream` cannot send, the credential gate turns it into a `Caller` for the verified chain, and the source's answer turns that into a `Sender`, which builds every request. So a request without the user's credential cannot be written.

  What differs from the plan, or was left open by it:
  - The source is asked with a `CredentialKey` (upstream, URL, issuer, user key, agents) and not with the chain. The proxy makes the key from the chain in one place, and the source only says which value names the user. Each credential keeps the key it was made for. One with another key is not sent.
  - The question "can this user be served" is `user_key` returning a value or none.
  - The proxy counts a wait when the source reports one, and also when the source did not answer at once.
  - The key names no tenant. A source serves the proxy of one tenant, so two tenants must not share one. PR 3 has to keep to that.
  - The shared secret stays a kind of its own beside the source and is not an implementation of the trait. An upstream with both is refused by the builder, and is not mounted when the public fields were set by hand.
  - The router finds a source by the name and URL its upstream had when the source was set. When no upstream has them (the public fields were changed afterwards), no upstream without a credential of its own is mounted, and an error log says why. An entry with the source's name but another URL is never mounted without a credential, and the builder refuses a source for a name that two upstreams have. Upstreams with a shared credential or a source of their own are mounted.
  - A failure of the source after the decision costs what an unreachable upstream costs: the call stays charged and an approval stays used. The test uses an authorizer of its own that counts both, because the crate's `StaticAuthorizer` has no budget and no approval that is used up. The server's own counters are tested with a source once a configuration can set one (PR 2b).
  - The proxy puts no time limit on the source. PR 2b bounds it (ADR section 4).
  - A user's token may have 16 to 16,384 visible characters. PR 2b can set a lower limit.
  - The rule that a user's credential goes only to an `https` or loopback URL is a start check of PR 2a.
  - When the credential for a `DELETE` cannot be had, the session stays bound, so the client can try again.
  - The new cause of `proxy_streams_ended_total` is `upstream_credential_expired`.
  - Two `[[upstreams]]` of one name are refused when a config is read (a change after PR 1), so an operator's config never reaches the case above.
  - The proxy benchmark shows no change beyond its noise. `attenuo-bench`, allowed calls, 3 hops, audit in memory, 4 s measured per cell, 6 runs of each server in alternating order on a virtual machine with 4 CPUs. Median of the runs, before (`0a6d2a02`) and after (`d2bace32`):

    | Upstream | Clients | p50 us, before / after | p99 us, before / after | Calls per second, before / after |
    |---|---|---|---|---|
    | no credential | 1 | 1588 / 1452 | 2297 / 2261 | 629 / 671 |
    | no credential | 8 | 4608 / 4747 | 8118 / 8552 | 1693 / 1644 |
    | shared secret | 1 | 1547 / 1582 | 2331 / 2252 | 639 / 616 |
    | shared secret | 8 | 4456 / 4588 | 8126 / 8301 | 1750 / 1701 |

    One server's runs differ from each other by 25% and more, so a change of a few percent would not be seen here.

  Mutations, each applied by hand, seen to fail and taken back. The number is that of section 2.

  | Mutation | Failing tests |
  |---|---|
  | 2: send with no credential when the source fails | `a_source_that_fails_sends_nothing_and_keeps_no_id` |
  | 2: send with no credential for a user the source does not serve | `a_user_the_source_does_not_serve_is_refused_before_the_body_is_read` |
  | 3: ask the source before the decisions | `a_request_with_nothing_to_forward_asks_for_no_credential`, `a_batch_with_one_allowed_call_asks_once` |
  | 3: ask the source also when nothing is left to forward | `a_request_with_nothing_to_forward_asks_for_no_credential` |
  | 4: no lease check after a wait | `a_lease_revoked_while_the_source_fetches_stops_a_post`, `a_lease_revoked_while_the_source_fetches_stops_an_undecided_request`, `a_lease_revoked_while_waiting_for_anothers_fetch_stops_the_request` |
  | 4: do not count a wait that only the source reports | `a_wait_counts_whether_the_source_says_so_or_not` |
  | 4: do not count a wait that only the proxy sees | `a_wait_counts_whether_the_source_says_so_or_not` |
  | 4: for `GET` and `DELETE`, get the credential after the second lease check | `a_lease_revoked_while_the_source_fetches_stops_an_undecided_request` |
  | 5: let a user through whom the source does not serve, under the `sub` of the chain | `a_user_the_source_does_not_serve_is_refused_before_the_body_is_read` |
  | 6: leave the issuer out of the key | `a_credential_made_for_any_other_key_is_not_sent`, `a_key_holds_what_the_chain_says_and_there_is_none_without_a_user_or_an_agent` |
  | 6: take the user from the name of the agent | `five_thousand_mixed_calls_each_carry_their_own_credential` |
  | 6: leave the agents out of the key | `five_thousand_mixed_calls_each_carry_their_own_credential` |
  | 8: put the credential in the log line of a wrong one | `no_log_line_holds_a_users_credential_and_a_faulty_source_logs_once` |
  | 9: search for nothing | `an_answer_that_carries_an_earlier_credential_is_withheld`, `the_credential_the_request_carried_is_always_searched_for` |
  | 9: search only for the credential that was sent | `a_listen_stream_that_carries_a_newer_credential_is_cut`, `an_answer_that_carries_an_earlier_credential_is_withheld` |
  | 9: search only for what the source lists | `the_credential_the_request_carried_is_always_searched_for` |
  | 9: search for the list of another user | `an_answer_that_carries_an_earlier_credential_is_withheld` |
  | 9: read the list once per stream | `a_listen_stream_that_carries_a_newer_credential_is_cut` |
  | Take the credential after `settle` and `sending` | `a_source_that_fails_sends_nothing_and_keeps_no_id` |
  | Send the call again after a `401` | `a_credential_the_upstream_refuses_is_reported_and_not_retried` |
  | Fetch after `recheck_before_forward` and call it a second time | `a_lease_revoked_while_the_source_fetches_stops_a_post` |
  | Send a credential made for another key | `a_credential_made_for_another_user_is_not_sent`, `a_credential_made_for_any_other_key_is_not_sent` |
  | Do not tell the source about a `401` | `a_credential_the_upstream_refuses_is_reported_and_not_retried` |
  | Do not tell the source about a `401` to the proxy's own `DELETE` | `a_credential_refused_on_the_delete_of_a_refused_session_is_reported` |
  | Do not tell the source about a `401` to a refusal the proxy sent | `a_credential_refused_on_a_refusal_sent_to_the_upstream_is_reported` |
  | Do not end a `GET` stream with its credential | `a_listen_stream_ends_with_its_credential_and_a_running_answer_does_not`, `the_end_of_the_credential_is_a_clean_end_on_time` |
  | End a `POST` answer with the credential too | `a_listen_stream_ends_with_its_credential_and_a_running_answer_does_not` (20 of 20 runs) |
  | Mount a second entry of a source's name without a credential, or one whose URL changed | `a_source_does_not_follow_its_upstreams_name_to_another_url` |
  | Find a source by the name alone | `a_source_does_not_follow_its_upstreams_name_to_another_url` |
  | Mount an upstream without a credential when a source names no upstream | `a_source_whose_upstream_was_renamed_leaves_none_open_without_a_credential`, `no_log_line_holds_a_users_credential_and_a_faulty_source_logs_once` |
  | Send a user's credential through the proxy of the environment | `an_environment_proxy_never_sees_a_credential_for_http_or_loopback` |
  | Log every credential made for another key at error level | `no_log_line_holds_a_users_credential_and_a_faulty_source_logs_once` |
  | Decide the calls again when the source fails | `a_source_that_fails_keeps_the_charge_and_the_approval_used`, `a_source_that_fails_sends_nothing_and_keeps_no_id` |
  | Requests attenuo sends itself keep the old credential, or carry none | `the_delete_of_a_refused_session_carries_a_credential_of_the_same_user`, `a_refusal_sent_to_the_upstream_carries_a_credential_of_the_same_user` |
  | Leave the decision ids out of the error | `a_source_that_fails_sends_nothing_and_keeps_no_id` |
  | Leave the kind of credential out of the record | `the_record_of_an_allowed_call_says_which_kind_of_credential` |

### PR 2a. Config and the assertion. Security-marked.

- **Scope.** `[[token_brokers]]`, `kind = "user_exchange"` and `[[idps]] user_key_claim` parsed and checked, and still refused at start. Every start check of ADR sections 1 to 3. The user key and the gate rule. The assertion in `attenuo-token`.
- **Tests.**
  - The assertion has exactly the members of the ADR, with `sub` and with `oid`; `act` matches the chain at depth 1, 2 and 3.
  - The server, the proxy, `attenuo` and both SDKs refuse the assertion as a token.
  - One case for each refused start: an `assertion_audience` equal to the token audience, the issuer, the public URL or an MCP endpoint; a `client_id` equal to the token audience; two upstreams with the same target, also with the scopes in another order and through two brokers with one `token_url`; no target; `audience` with `jwt_bearer`; `user_key_claim` with another value, or not in `attribute_claims`; an `idp` that is also a `[[wag_issuers]]` issuer; two brokers with one `token_url` or one audience and two providers; plain HTTP; `allow_insecure_http`; the development root mint.
  - The gate: a run of another provider, of a workload, and one without the claim get `403` and a `deny` record.
- **Mutations.** Standard 5, 6 and 8. Also: sign with `typ` `attenuo+jwt`; use the same `jti` twice; put an `oid` in `sub_id`; drop each start check in turn.
- **Must not break.** Token issuance and the JWKS.

### PR 2b. The exchange and the memory. Security-marked.

- **Scope.** Both grants, the answer rules, the two lists, the limits, the errors, the counter and the new record value of ADR sections 3 to 7. The settings are accepted, as experimental. A guide with the setup for Keycloak and for an RFC 8693 broker, the checks the operator should turn on at the broker, the clock, what to do about runs from before (ADR section 2), and the limits: Okta, Entra ID, GitHub and Slack do not work with this step. The threat model gets the new asset (user tokens in memory) and the new power of the issuer key.
- **Tests.** Against a fake token endpoint that checks signature, `aud`, `exp`, `iat` and `jti` and answers with the codes that PR 0 saw, and gives each token a name for the user, agents and target it was asked for:
  - the mixed run of PR 1 with the real source: each call carries the token of exactly its user, its agent list and its upstream;
  - the memory key, as a unit test, with each part changed;
  - a denied call and a run the gate refuses: the broker is not asked;
  - the fake broker refuses an agent token and an approval token as an assertion;
  - a token type other than `Bearer`, a missing or wrong `issued_token_type`, a redirect, an answer that is too large, a token with a space or a line break, an `expires_in` below 30: `502`, `upstream_credential_unavailable`, and one log line that names the rule;
  - a `refresh_token` in the answer is nowhere afterwards;
  - with a test clock: expiry 30 seconds early, half the life of one that lives under 60 seconds, the `max_cache_seconds` cap, no `expires_in` (60 seconds to send, an hour to search), huge and negative values;
  - each OAuth error code gives the code of ADR section 5. An `error_description` with a marker text is in the log, cut, and nowhere else; one that quotes the assertion or the client secret is not in the log either;
  - an answer with a wider `scope` than was asked for logs one warning, and an equal set in another order none;
  - 100 calls at once for one user make one fetch, and it goes on when the first client goes away;
  - an upstream that always answers `401`, and a broker that always refuses, each see one request in 10 seconds for one key; after that a new one is made; another user is not affected;
  - a broker that answers one user with `500`, `429` or text that does not parse still serves another user at once; one that gives no answer is not asked again for 5 seconds, by anyone, and then is; one that hangs for one user and answers another starts no pause;
  - the 65th fetch of a broker and the 5th of one user wait for a place, get `503` after 5 seconds, and start no pause;
  - the 10,001st token drops the one nearest to expiry, and the key it belonged to can fetch again at once;
  - a late `401` for an old token leaves the newer one in place;
  - a broker that hangs costs at most 10 seconds, and other upstreams go on;
  - a token that left the first list by age, by a `401` and by the 10,000 limit is still found in an answer. With 70 agent lists of one user, each with a live token, all 70 are found. The 65th older token drops the oldest older one, with a warning, and so do the limits for a whole tenant;
  - the whole suite's output searched for every token, assertion and secret used in it.
- **Mutations.** Standard 1 to 9. Also: keep a token past its expiry; keep a refusal for ever; remove the 10-second rule; start the 5-second pause on a `500`, or on a wait for a place; let the limit of the second list drop a live token; count the 4 places per agent and not per user; use one list for both purposes; accept `DPoP`; show `error_description` to the agent.
- **Must not break.** The shared credentials.

### PR 3. Brokers of tenants. Security-marked.

- **Scope.** `[[token_brokers]]` in a tenant's file, with the secret from the tenant's directory only, the tenant's egress rule on `token_url` at start and at each connection, the assertion signed by the tenant's own key with the tenant's issuer. Both token lists, the places and the pauses are per tenant. A tenants reload that changes a broker or its secret empties the list of tokens to send for that broker and keeps the list to search for, one that changes nothing keeps both, and taking a tenant out of service empties all of the tenant's. The provider checks of ADR section 2 are made inside each tenant. A tenant's file cannot hold `[[wag_issuers]]` today; when it can, the workload check goes with it.
- **Tests.** Two tenants with the same provider, users, agents, upstream name and broker name: no token crosses. A broker on a private address is refused. A name that changes to a private address after start is refused. One tenant's slow broker does not hold up another tenant. After a reload with a new secret, a token from before is not sent and is still found in an answer.
- **Mutations.** Standard 1 for the tenant. Sign with the platform's key. Skip the egress rule at connection time.
- **Must not break.** A server without tenants.

### PR 4. A run against a real Keycloak

- **Scope.** A script in the style of `scripts/live-keycloak-smoke.sh`, with a local container: one realm signs the user in for attenuo, another is the broker, set up with the JWT authorization grant and a user linked to attenuo's issuer. A real server, a test MCP server that checks the token against the broker realm's keys, and two users. It builds on the script of PR 0. Not in CI, because it needs Docker.
- **Tests.** Each user is seen as that user at the upstream. A user who is not linked gets `upstream_user_refused`. A user disabled in the broker realm is refused within `max_cache_seconds`.

### PR 5. The table for connections. Security-marked.

- **Scope.** One table on SQLite and Postgres. **Needs a migration, number to be assigned.** Per row: a random id, tenant, provider name, a tag of the user (as the encryption plan does for subjects), the sealed token and its data, state, times. The sealing binds each value to its tenant, table, column and row. Store methods: put, read for one user, replace only if unchanged, delete, list without values, delete all of a user. Nothing calls it yet, and it cannot be opened without encryption.
- **Tests.** Conformance on all stores. A value moved to another row, tenant or column does not open. Two replaces of one row: one wins, the other sees it. The database file and its journal searched for the token text.
- **Mutations.** Leave the row id, or the tenant, out of the sealing context. Replace without the condition. Read without the tenant.
- **Must not break.** Migration from every earlier schema. Key rotation and the shred of the encryption plan cover the new table.

### PR 6. The sign-in pages. Security-marked.

- **Scope.** `[connect]` and `[[upstream_providers]]`, refused at start until PR 7. Pages under `/connect` on the main listener: sign in at the company's provider, list, consent, start, callback, disconnect. The shared parts of the console sign-in move to one module. Only these handlers read a cookie. The page shows who is signed in.
- **Open points, settled in the ADR first.** How a user who came with another user's link is told so, since the MCP specification wants the one who started the request to complete it. What `elicitationId` holds and how long it lives.
- **Tests.** One negative test each: a callback in another browser, with a used, old or foreign `state`, with another `iss`; a start with no consent or no CSRF token; a redirect address that is not registered; a page in a frame; a link opened by another user connects that user's own account and nobody else's; a cookie on `/mcp`, `/token` and `/admin` has no effect; an attenuo agent token on `/connect` has no effect. No token or code in a URL that attenuo makes, in a page, a log or a record.
- **Mutations.** Take the user from the link. Set `state` before consent. Allow a second use of `state`. Leave out PKCE. Compare `iss` loosely.
- **Must not break.** The console sign-in suite, with no edits.

### PR 7. Use and refresh. Security-marked.

- **Scope.** `kind = "user_connection"`; both sections accepted, as experimental, and only with `[encryption]`. Lazy refresh, one at a time per connection, on the leader. The `-32042` answer with its `elicitationId`, and the plain one. New state per session: whether the client said it can open URLs. Records for connect and disconnect, and `upstream_credential: "user_connection"`.
- **Tests.** Two calls at the moment of expiry make one refresh. A crash, by a hook, after the provider answered and before the store wrote: the user is asked to sign in again, and no wrong token is used. A takeover during a refresh. `invalid_grant` marks the connection as ended; a `5xx` does not. A client that did not say it can open URLs never gets `-32042`. A disconnect during a call: the next call is refused. A start without `[encryption]` is refused.
- **Mutations.** Standard 1 to 9. Use the new access token before the refresh token is stored. Refresh on a standby. Mark a connection as ended on a `5xx`.
- **Must not break.** Step 1.

### PR 8. Operator tools

- **Scope.** Admin routes, `attenuo` commands and a console view to list connections (user, tool, state, times) and to delete those of one user or one tool. Never a value. The offboarding guide gets a line. The docs of both steps are finished, and the ADR can be accepted when the owner agrees.
- **Tests.** Each role of the admin API against each route. A list never holds a token, its length or its hash.
- **Must not break.** The admin API's existing routes.

### PR 9. Later: the company's provider as a source

Entra's on-behalf-of flow and Okta's ID-JAG both start from a token the user's own provider issued for attenuo. They use PR 5 to PR 7 with that provider as the "tool" the user connects. This needs an amendment to the ADR and test tenants at both vendors.

## 4. Risks

| Risk | What limits it |
|---|---|
| One user's token is used for another | One place builds the memory key. The concurrency test runs in CI on each PR. Standard mutation 1. |
| A broker accepts an agent's own attenuo token as the statement of a user | Different `aud` and `typ`, client authentication, and the guide's list of checks. |
| Keycloak refuses what attenuo signs | PR 0 asks before the assertion is built. |
| Step 2 is held up by encryption at rest | Step 1 is useful alone for companies with Keycloak, Auth0 or their own broker. |
| The step is built and nobody uses it | Step 2 is the part most tools need. Ask at least one outside team before PR 6. |
