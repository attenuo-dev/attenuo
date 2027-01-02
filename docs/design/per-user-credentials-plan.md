# Per-user upstream credentials: plan

- Status: proposed, with [ADR-0046](../decisions/0046-per-user-upstream-credentials.md). PR 0 to PR 5 are done: step 1 is built, as experimental ([guide](../guides/per-user-credentials.md)). A tenant's file can have it too, with tenancy on, which is experimental as well. Of step 2, PR 5, PR 6b, PR 6c, PR 6d, PR 6e, PR 7a, PR 7b and PR 8a are done: the table for connections, the settings, which are read, checked and refused at start, the client of a tool, the pages with the sign-in on them, what the proxy tells the agent, the use of a connection with its refresh, connecting and disconnecting a tool, and the delete of all connections of a user. No server uses them.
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
| Audit member `upstream_credential` | `"bearer"`, `"header"` | also `"user_exchange"`, later `"user_connection"` | 2b, 7c |
| Tenants | tenant files, `tenancy/egress.rs`, `tenancy/proxy.rs` | `[[token_brokers]]` in a tenant's file | 3 |
| OIDC code flow, cookies, CSRF | `crates/attenuo-server/src/console_oidc/` | shared parts used by the sign-in pages | 6a, 6d |
| MCP sessions | `SessionRegistry` (`crates/attenuo-proxy/src/session.rs`) | one bit more for each binding: the client opens URLs | 7a |
| Requests to a token endpoint | `crates/attenuo-server/src/user_exchange/broker.rs` | the HTTP parts shared with the client of a tool | 6c |
| The list of tokens to search for | `crates/attenuo-server/src/user_exchange/memory.rs` | a module that both sources use | 7b |
| Store | nothing about user tokens | one table, sealed. The caller has the id of a new row before it is stored, and learns whether a row that failed is there | 5, 6e |

## 2. Rules for every PR

- With no user credential in the config, every request, record and error is as before, no metric changes its value (a new label value may appear at 0), and the existing suites pass without edits other than added cases.
- A new setting is refused at start until the PR that makes it work.
- PR 0 to PR 4 change no schema. PR 5 does: it adds one table.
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
PR 5 (table), PR 6a (shared sign-in code), PR 6b (settings), PR 7a (what the proxy tells the agent): in any order
PR 6b ------------------> PR 6c (client of a tool)
PR 5, PR 6a, PR 6b -----> PR 6d (pages, sign-in on them)
PR 5, PR 6c, PR 7a -----> PR 7b (use and refresh)
PR 6c, PR 6d, PR 7b ----> PR 6e (connect, disconnect)
PR 6e ------------------> PR 8a (an operator deletes all of a user)
PR 5, PR 8a ------------> PR 8c (the mark of the place)
PR 8a, PR 8c, encryption at rest can be turned on --> PR 7c (turn it on) --> PR 8b (the other operator tools)
Later:
PR 9 (the company's provider as a source): its own decision
```

Step 1 waits for nothing but the ADR. It already follows the answer to owner question 2 (no fallback to a shared credential). PR 3 is built when tenants can be turned on. Step 2 needs the sealed-value step of the [encryption plan](byok-plan.md) (PR 6 there). Only PR 7c, which turns step 2 on, waits for the step that lets an operator turn `[encryption]` on. The owner decided questions 1 to 3 on 2026-12-24: logins are stored only with encryption on, a user without a login gets an error and never a shared account, and the pages are on the main address, off until turned on. The parts follow the recommended answers to 5, 6 and 7, and each of these is one setting or one rule that can still change. PR 6d and PR 7b can be built side by side.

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
  - A user's token may have 16 to 16,384 characters. PR 2b takes only those of a bearer token (RFC 6750 section 2.1).
  - The rule that a user's credential goes only to an `https` or loopback URL is a start check of PR 2a.
  - When the credential for a `DELETE` cannot be had, the session stays bound, so the client can try again.
  - The new cause of `proxy_streams_ended_total` is `upstream_credential_expired`.
  - Two `[[upstreams]]` of one name are refused at server start and when a tenant's file is loaded (a change after PR 1), so no operator's config gives the router two upstreams of one name.
  - The proxy benchmark shows no change that stands out from its noise. Allowed calls, 3 hops, audit in memory, 4 s measured per cell, 6 runs of each server in alternating order on a virtual machine with 4 CPUs. Median of the 6 runs, before (`0a6d2a02`) and after (`d2bace32`):

    | Upstream | Clients | p50 us, before / after | p99 us, before / after | Calls per second, before / after |
    |---|---|---|---|---|
    | no credential | 1 | 1640 / 1654 | 2351 / 2361 | 606 / 602 |
    | no credential | 8 | 3828 / 3826 | 7281 / 7146 | 2017 / 2017 |
    | shared secret | 1 | 1605 / 1674 | 2342 / 2326 | 619 / 596 |
    | shared secret | 8 | 3918 / 3897 | 7387 / 7154 | 1979 / 1990 |

    The runs of one server differ from each other by up to about 30% (556 to 709 calls per second in one cell), so a change of a few percent would not be seen here.

    To repeat it, build each commit in a worktree and a `CARGO_TARGET_DIR` of its own (with a shared one, cargo can take the first build for the second), and check that the two `attenuo-server` files differ. Then, for each run:

    ```sh
    cargo build --release --locked -p attenuo-bench -p attenuo-server
    cargo build --release --locked -p attenuo-proxy --features testing --example fake_mcp
    # Copy attenuo-bench, attenuo-server and examples/fake_mcp of the build to $DIR.
    $DIR/attenuo-bench --bin-dir $DIR --duration 4 --warmup 1 --concurrency 1,8 --depths 3 \
      --audit memory --outcomes allow --json out.json --markdown out.md
    ```

    For the rows with a shared secret, `$DIR/attenuo-server` was a script that adds `[upstreams.credential]` with `kind = "bearer"` to the config the benchmark writes, and then runs the server.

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
- **As built (2026-12-23).** The statement is `Issuer::issue_user_statement` (`crates/attenuo-token/src/user_statement.rs`). It takes the user's provider, the user key, the claim that is the user key, the agents and the audience as values. The server makes them in one place (`UserKeys::statement` in `crates/attenuo-server/src/user_exchange.rs`) from the `CredentialKey` the proxy asked with, so a statement is about the user and the agents the token is stored under. A key of another provider than the broker's gives none. The signing function applies the rules of a `sub` to the user key itself (`attenuo_token::subject::check_subject`, which the `sub` of every credential taken in at hop 0 has to pass too), and refuses an empty provider, an empty audience and no agents. The settings and their checks are in `crates/attenuo-server/src/config/token_brokers.rs`, for the server's file and for a tenant's. `UserKeys` (`crates/attenuo-server/src/user_exchange.rs`) holds the gate rule. A server or a tenant with any of the settings is checked and then refused with `is not available yet`, before a store is opened. Nothing calls the statement or the gate rule yet.

  What differs from the plan, or was left open by it or the ADR. Where it was open, the stricter reading is built:
  - The key that signs a token signs the statement: the issuer key, or the delegated key in use ([kms-signer-plan](kms-signer-plan.md#pr-3-delegated-token-keys-security-review), step 3a). ADR section 3 says what that changes. No server has a delegated key yet, so the tests make one in `attenuo-token`.
  - `attenuo_token::jose::SIGNED_TYPES` has the statement's `typ`. The server's checks of an actor token and a client assertion read that list, and the tests of every place that takes a JWT go through it.
  - Values that must differ are compared in one normal form, which the [configuration reference](../reference/config.md#how-urls-are-compared) describes. It is stricter than RFC 3986: letter case in a path does not count, nor does a query, nor what follows a `;` in a path segment, also when a `/` is encoded in that. In a `token_url` a `;` in the path, and an encoded `;`, `/`, `\` or `%`, is refused outright: servers read these in different ways, so no comparison is sure to see one endpoint in two spellings. Two `resource` values are compared with their query, so that a server that tells its endpoints apart by it is not refused. `idp` is compared byte for byte.
  - An `assertion_audience` is refused for every URL under `<public_url>/mcp` and `<public_url>/t`, also when no upstream or tenant has it now. The ADR asks a `client_id` only to differ from the token audience. Here it must also not be one of those URLs.
  - In a tenant's file the names of the platform are refused beside those of the tenant.
  - The provider of a broker is compared with `[[wag_issuers]]` in the normal form.
  - There is no key that names an environment variable for the client secret. `client_auth` has no default. The secret has the length and characters of a shared credential.
  - `scope`, `resource`, `audience` and `subject_token_type` are checked for their form at start.
  - `user_key_claim = "sub"` is refused as not available yet too, although it is what unset means.
  - An upstream of kind `user_exchange` is not mounted by the proxy, also when code gives it a shared credential.
  - An `oid` that breaks the rules of a `sub` (ADR section 2: 1 to 255 bytes, no control or invisible formatting character, no white space at either end) gives no user key.
  - `Debug` of a broker and of an upstream's credential shows a URL only when it has a host and no `@`, and without its query and fragment. A secret may stand in any of them by mistake, also in a URL that does not parse.
  - `UserKeys::statement` refuses a key of another provider than the broker's. It does not know the upstreams, since several may use one broker, so it cannot refuse a key of another upstream (SR-792). PR 2b does that: it chooses the broker by the key's upstream.
  - The gate is tested in two parts: the rule on its own, and through the proxy with a source that uses it. No configuration can set a source before PR 2b.
  - The token check of the two SDKs refuses a statement because it has no `chain`, and would refuse it for its header `typ` and for its missing claim `typ` too.

  Mutations, each applied by hand, seen to fail and taken back. The number is that of section 2. The mutation that logs the client secret was first seen by its test in only some runs: a log line that another thread reached first was off for the whole process. The tests now share one subscriber, and it fails every time. No mutation of the table is left without a failing test.

  | Mutation | Failing tests |
  |---|---|
  | Sign with `typ` `attenuo+jwt` | `a_broker_that_checks_typ_takes_a_statement_and_no_other_token`, `a_statement_has_exactly_the_members_of_the_adr`, `an_external_signer_signs_a_statement_or_nothing_is_returned` |
  | Use the same `jti` twice | `each_statement_has_a_jti_of_its_own` |
  | Put an `oid` in `sub_id` | `a_statement_by_oid_has_no_sub_id_and_never_the_sub` |
  | Another `sub` in `sub_id` | `a_statement_has_exactly_the_members_of_the_adr` |
  | attenuo's own issuer in `sub_id` | `a_statement_has_exactly_the_members_of_the_adr` |
  | A statement that lives 300 seconds | `a_statement_by_oid_has_no_sub_id_and_never_the_sub`, `a_statement_has_exactly_the_members_of_the_adr` |
  | Sign for an empty user key | `a_statement_with_a_part_missing_is_not_signed` |
  | 6: take the user of the statement from the name of the agent | `a_statement_by_oid_has_no_sub_id_and_never_the_sub`, `a_statement_has_exactly_the_members_of_the_adr`, `an_external_signer_signs_a_statement_or_nothing_is_returned` |
  | 5: skip the issuer check in the gate | `a_run_of_another_provider_has_no_user_key` |
  | 6: read the `sub` whatever `user_key_claim` says | `a_user_key_that_breaks_the_rules_of_a_sub_is_none`, `the_oid_is_the_key_when_the_entry_says_so_and_nothing_stands_in_for_it` |
  | Take a user key that breaks the rules of a `sub` | `a_user_key_that_breaks_the_rules_of_a_sub_is_none` |
  | 6: take the user key from the name of the agent | `a_run_of_another_provider_has_no_user_key`, `a_user_key_that_breaks_the_rules_of_a_sub_is_none`, `the_oid_is_the_key_when_the_entry_says_so_and_nothing_stands_in_for_it` |
  | 6: use the `sub` when the `oid` is missing (gate) | `the_oid_is_the_key_when_the_entry_says_so_and_nothing_stands_in_for_it` |
  | Compare a broker's `idp` without its final `/` | `a_run_of_another_provider_has_no_user_key`, `a_user_key_that_breaks_the_rules_of_a_sub_is_none`, `the_oid_is_the_key_when_the_entry_says_so_and_nothing_stands_in_for_it` |
  | Drop the check: `oid` without `attribute_claims` | `the_user_key_is_sub_or_oid_and_oid_must_be_carried` |
  | Drop the check: form of a broker's `name` | `the_names_and_values_of_a_broker_are_checked` |
  | Drop the check: two brokers of one name | `the_names_and_values_of_a_broker_are_checked` |
  | Drop the check: characters of `token_url` | `the_names_and_values_of_a_broker_are_checked` |
  | 7: Drop the check: `https` or loopback for `token_url` | `no_secret_is_in_an_error_or_in_the_configuration`, `the_names_and_values_of_a_broker_are_checked` |
  | Drop the check: user info in `token_url` | `no_secret_is_in_an_error_or_in_the_configuration` |
  | Drop the check: fragment in `token_url` | `the_names_and_values_of_a_broker_are_checked` |
  | Drop the check: characters of `assertion_audience` | `the_names_and_values_of_a_broker_are_checked` |
  | Drop the check: `assertion_audience` is a name of attenuo | `the_broker_is_not_named_like_attenuo` |
  | Drop the check: characters of `client_id` | `no_secret_is_in_an_error_or_in_the_configuration`, `the_names_and_values_of_a_broker_are_checked` |
  | Drop the check: `client_id` is a token audience | `the_broker_is_not_named_like_attenuo` |
  | Drop the check: `idp` is an `[[idps]]` issuer | `the_provider_is_an_idps_entry_and_no_wag_issuer` |
  | Drop the check: `idp` is a `[[wag_issuers]]` issuer | `the_provider_is_an_idps_entry_and_no_wag_issuer` |
  | Drop the check: range of `max_cache_seconds` | `the_names_and_values_of_a_broker_are_checked` |
  | Drop the check: `subject_token_type` with `jwt_bearer` | `the_names_and_values_of_a_broker_are_checked` |
  | Drop the check: form of `subject_token_type` | `the_names_and_values_of_a_broker_are_checked` |
  | Drop the check: development root mint | `the_development_root_mint_is_refused_with_a_user_credential` |
  | Drop the check: no `broker` (take the first entry) | `a_user_credential_has_its_own_keys_and_a_safe_url` |
  | Drop the check: unknown `broker` (take the first entry) | `a_user_credential_has_its_own_keys_and_a_safe_url` |
  | Drop the check: `audience` with `jwt_bearer` | `each_upstream_has_a_target_of_its_own` |
  | Drop the check: two upstreams with one target | `each_upstream_has_a_target_of_its_own` |
  | Drop the check: one target through two brokers with one `token_url` | `each_upstream_has_a_target_of_its_own` |
  | Drop the check: one provider for each broker | `one_broker_has_the_users_of_one_provider` |
  | Drop the check: one `token_url`, two providers | `one_broker_has_the_users_of_one_provider` |
  | Drop the check: one `assertion_audience`, two providers | `one_broker_has_the_users_of_one_provider` |
  | Drop the check: all files of a broker | `the_files_of_a_broker_are_checked_at_start` |
  | Drop the check: keys of `user_exchange` with another kind | `a_user_credential_has_its_own_keys_and_a_safe_url` |
  | Drop the check: `secret_env` with `user_exchange` | `a_user_credential_has_its_own_keys_and_a_safe_url` |
  | Drop the check: `secret_path` with `user_exchange` | `a_user_credential_has_its_own_keys_and_a_safe_url` |
  | Drop the check: `header` with `user_exchange` | `a_user_credential_has_its_own_keys_and_a_safe_url` |
  | Drop the check: `allow_insecure_http` with `user_exchange` | `a_user_credential_has_its_own_keys_and_a_safe_url` |
  | Drop the check: form of `scope` | `a_user_credential_has_its_own_keys_and_a_safe_url` |
  | Drop the check: form of `resource` | `a_user_credential_has_its_own_keys_and_a_safe_url` |
  | Drop the check: form of `audience` | `a_user_credential_has_its_own_keys_and_a_safe_url` |
  | Drop the check: no target | `each_upstream_has_a_target_of_its_own` |
  | 7: Drop the check: `https` or loopback for the upstream | `a_user_credential_has_its_own_keys_and_a_safe_url` |
  | Drop the check: user info in the URL of the upstream | `a_user_credential_has_its_own_keys_and_a_safe_url`, `no_secret_is_in_an_error_or_in_the_configuration` |
  | Drop the check: characters of the client secret | `the_files_of_a_broker_are_checked_at_start` |
  | Drop the check: length of the client secret | `the_files_of_a_broker_are_checked_at_start` |
  | Drop the check: the CA file | `the_files_of_a_broker_are_checked_at_start` |
  | Drop the check: `assertion_audience` is the issuer | `the_broker_is_not_named_like_attenuo` |
  | Drop the check: `assertion_audience` is the public URL | `the_broker_is_not_named_like_attenuo` |
  | Drop the check: a name is the token audience | `the_broker_is_not_named_like_attenuo` |
  | Drop the check: a name is an MCP endpoint | `the_broker_is_not_named_like_attenuo` |
  | Drop the check: a name is a tenant's URL | `the_broker_is_not_named_like_attenuo` |
  | Drop the check: the final refusal | `a_broker_no_upstream_uses_is_a_warning`, `a_good_configuration_is_refused_as_not_available_yet`, `the_files_of_a_broker_are_checked_at_start` and 3 more |
  | Drop the check: every check of the brokers | `a_broker_no_upstream_uses_is_a_warning`, `a_user_credential_has_its_own_keys_and_a_safe_url`, `each_upstream_has_a_target_of_its_own` and 8 more |
  | Drop the check: the final refusal of a broker alone | `a_good_configuration_is_refused_as_not_available_yet` |
  | Drop the check: the final refusal of `user_key_claim` alone | `a_good_configuration_is_refused_as_not_available_yet` |
  | Leave out of the normal form: every loopback address is `localhost` | `the_normal_form_of_a_url_is_the_same_for_every_spelling` |
  | Leave out of the normal form: final dot of a host | `the_normal_form_of_a_url_is_the_same_for_every_spelling` |
  | Leave out of the normal form: percent-decoding | `the_normal_form_of_a_url_is_the_same_for_every_spelling` |
  | Leave out of the normal form: the default port | `the_normal_form_of_a_url_is_the_same_for_every_spelling` |
  | Leave out of the normal form: empty segments and a final `/` | `the_normal_form_of_a_url_is_the_same_for_every_spelling` |
  | Leave out of the normal form: letter case of a path | `the_normal_form_of_a_url_is_the_same_for_every_spelling` |
  | Leave out of the normal form: letter case of a value that is no URL | `the_normal_form_of_a_url_is_the_same_for_every_spelling` |
  | Leave out of the normal form: `..` | `the_normal_form_of_a_url_is_the_same_for_every_spelling` |
  | Leave out of the normal form: an IPv6 address that stands for an IPv4 one | `the_normal_form_of_a_url_is_the_same_for_every_spelling` |
  | 8: the client secret in the error of a bad secret file | `the_files_of_a_broker_are_checked_at_start` |
  | 8: the password of `token_url` in `Debug` | `no_secret_is_in_an_error_or_in_the_configuration` |
  | 8: `token_url` in the error of its user info | `no_secret_is_in_an_error_or_in_the_configuration` |
  | 8: the value of `client_id` in its error | `no_secret_is_in_an_error_or_in_the_configuration`, `the_names_and_values_of_a_broker_are_checked` |
  | 8: the client secret in a log line | `a_broker_no_upstream_uses_is_a_warning`, `a_good_configuration_is_refused_as_not_available_yet`, `the_files_of_a_broker_are_checked_at_start` and 3 more |
  | Tenant: no check of the brokers | `a_brokers_provider_is_compared_within_one_tenant`, `a_tenants_token_broker_is_checked_and_then_refused` |
  | Tenant: no final refusal | `a_brokers_provider_is_compared_within_one_tenant`, `a_tenants_token_broker_is_checked_and_then_refused` |
  | Tenant: check only the platform's names | `a_tenants_token_broker_is_checked_and_then_refused` |
  | Tenant: a client secret outside the tenant's directory | `a_brokers_provider_is_compared_within_one_tenant`, `a_tenants_token_broker_is_checked_and_then_refused`, `a_tenants_token_broker_stays_within_the_tenants_bounds` |
  | Tenant: a CA file outside the tenant's directory | `a_tenants_token_broker_stays_within_the_tenants_bounds` |
  | Tenant: no egress rule for `token_url` | `a_tenants_token_broker_stays_within_the_tenants_bounds` |
  | Tenant: see the platform's brokers | `a_tenants_token_broker_is_checked_and_then_refused` |
  | Take a statement for an actor token or a client assertion | `a_token_of_another_kind_is_refused_on_its_typ`, `another_kind_of_token_is_known_by_its_typ`, `no_other_type_attenuo_signs_is_a_client_assertion` |
  | Leave the statement's `typ` out of `SIGNED_TYPES` | `every_typ_this_crate_signs_is_listed` |
  | 2: mount the upstream with a shared credential | `a_shared_credential_never_stands_in_for_a_users_own` |
  | 2: make a shared credential of kind `user_exchange` | `a_user_exchange_has_no_shared_secret` |
  | 6: sign the user key in lower case | `the_user_key_is_the_same_from_the_gate_to_the_statement`, `the_values_are_signed_byte_for_byte` |
  | 6: sign the user key without white space at its ends | `a_statement_with_a_part_missing_is_not_signed` |
  | 6: sign the user key with each letter outside ASCII replaced | `a_statement_with_a_part_missing_is_not_signed`, `the_user_key_is_the_same_from_the_gate_to_the_statement`, `the_values_are_signed_byte_for_byte` |
  | 6: read an attribute called `sub` in place of the `sub` | `the_user_key_is_the_same_from_the_gate_to_the_statement` |
  | 6: the gate gives the user key in lower case | `a_run_the_broker_does_not_serve_gets_403_and_a_deny_record`, `a_user_key_that_breaks_the_rules_of_a_sub_is_none`, `the_user_key_is_the_same_from_the_gate_to_the_statement` |
  | 6: the proxy puts the user key in lower case into its `CredentialKey` | `the_user_key_is_the_same_from_the_gate_to_the_statement` |
  | 6: state an `oid` as if it were the `sub` | `the_user_key_is_the_same_from_the_gate_to_the_statement` |
  | 5: make a statement from a key of another provider | `a_key_of_another_provider_gives_no_statement` |
  | 5: compare the provider of a key without its final `/` | `a_key_of_another_provider_gives_no_statement` |
  | State the broker's `idp` as the `aud` | `the_user_key_is_the_same_from_the_gate_to_the_statement` |
  | State the `aud` in lower case, or without its final `/` | `the_user_key_is_the_same_from_the_gate_to_the_statement`, `the_values_are_signed_byte_for_byte` |
  | State the last agent only | `the_agents_of_a_statement_are_nested_as_those_of_the_run`, `the_user_key_is_the_same_from_the_gate_to_the_statement` |
  | State the last 3 agents only | `act_is_nested_as_in_the_token_of_the_run_at_every_depth`, `the_agents_of_a_statement_are_nested_as_those_of_the_run` |
  | Nest no more than 8 agents | `act_is_nested_as_in_the_token_of_the_run_at_every_depth` |
  | Nest the agents the other way round | `a_statement_has_exactly_the_members_of_the_adr`, `act_is_nested_as_in_the_token_of_the_run_at_every_depth`, `the_agents_of_a_statement_are_nested_as_those_of_the_run`, `the_user_key_is_the_same_from_the_gate_to_the_statement` |
  | Drop the rules of a `sub` when signing, or all but the first | `a_statement_with_a_part_missing_is_not_signed` |
  | Drop the check: empty provider, empty audience, no agents (each alone) | `a_statement_with_a_part_missing_is_not_signed` |
  | 8: the user key in the error of a statement, or in `Debug` | `a_statement_with_a_part_missing_is_not_signed` |
  | A `jti` that counts up, or with 32 random bits and the rest zero | `each_statement_has_a_jti_of_its_own` |
  | A `jti` of 8 bytes | `a_statement_has_exactly_the_members_of_the_adr`, `each_statement_has_a_jti_of_its_own` |
  | Sign a statement in the class `Audit` | `an_external_signer_signs_a_statement_or_nothing_is_returned` |
  | Check only the first `[[token_brokers]]` entry | `the_names_and_values_of_a_broker_are_checked`, `the_provider_is_an_idps_entry_and_no_wag_issuer` |
  | Read only the files of the first entry | `the_files_of_a_broker_are_checked_at_start` |
  | Compare each entry with the next one only | `one_broker_has_the_users_of_one_provider` |
  | Compare `idp` with the first `[[wag_issuers]]` entry only | `the_provider_is_an_idps_entry_and_no_wag_issuer` |
  | Check `oid` only for a provider that a broker names | `the_user_key_is_sub_or_oid_and_oid_must_be_carried` |
  | Leave the `audience`, the `resource` or the `scope` out of the target (each alone) | `what_the_rules_allow_passes_every_check` |
  | Compare the `audience` of two upstreams as it is written | `each_upstream_has_a_target_of_its_own` |
  | Take `<public_url>/token` for a tenant's URL | `what_the_rules_allow_passes_every_check` |
  | Take the bare `<public_url>/mcp` and `<public_url>/t` | `the_broker_is_not_named_like_attenuo` |
  | Another default `subject_token_type` | `the_defaults_of_a_broker` |
  | Take a value of 2,049 characters | `the_names_and_values_of_a_broker_are_checked` |
  | Take a `scope` of 2,049 characters, or one with `"` or with `\` | `a_user_credential_has_its_own_keys_and_a_safe_url` |
  | Refuse a value, or a `scope`, of 2,048 characters | `what_the_rules_allow_passes_every_check` |
  | Take a `resource` with a letter outside ASCII | `a_user_credential_has_its_own_keys_and_a_safe_url` |
  | Take an empty `ca_pem_path`; take a client secret with a space at its end, or one of 4,097 characters; refuse one of 16 | `the_files_of_a_broker_are_checked_at_start` |
  | Leave out of the normal form: the scheme | `the_normal_form_of_a_url_is_the_same_for_every_spelling` |
  | Leave out of the normal form: the end of a segment at `;` | `the_broker_is_not_named_like_attenuo`, `the_normal_form_of_a_url_is_the_same_for_every_spelling` |
  | Resolve `..` before a segment is cut at `;` | `the_normal_form_of_a_url_is_the_same_for_every_spelling` |
  | Compare two `resource` values without the query | `two_resources_may_differ_in_the_query_alone`, `what_the_rules_allow_passes_every_check` |
  | Compare the query of a `resource` in lower case | `two_resources_may_differ_in_the_query_alone` |
  | 8: hide in `Debug` only a password in a `token_url` that parses | `no_secret_is_in_an_error_or_in_the_configuration` |
  | 8: `assertion_audience`, `idp` or `subject_token_type` in `Debug` as it is written (each alone) | `no_secret_is_in_an_error_or_in_the_configuration` |
  | 8: `resource` or `audience` in `Debug` as it is written (each alone) | `debug_shows_no_secret_of_a_url`, `no_secret_is_in_an_error_or_in_the_configuration` |
  | 8: in `Debug`, a URL with an `@`, or with its query | `debug_shows_no_secret_of_a_url`, `no_secret_is_in_an_error_or_in_the_configuration` |
  | 8: in `Debug`, a URL that does not parse or has no host | `debug_shows_no_secret_of_a_url` |
  | Sign a statement with the issuer key also when a delegated key signs the tokens | `a_broker_with_the_jwks_alone_checks_a_statement_of_either_key`, `no_statement_is_signed_outside_the_times_of_the_delegated_key`, `the_exp_of_a_statement_is_never_after_the_end_of_its_key` |
  | Sign with the issuer key only when no delegated key may sign | `no_statement_is_signed_outside_the_times_of_the_delegated_key` |
  | Let a statement live 60 seconds past the time of its delegated key | `the_exp_of_a_statement_is_never_after_the_end_of_its_key` |
  | Name the issuer key in the `kid` of a statement by a delegated key | `a_broker_with_the_jwks_alone_checks_a_statement_of_either_key`, `the_exp_of_a_statement_is_never_after_the_end_of_its_key` |
  | One more member in the header, or no `kid` | `a_broker_with_the_jwks_alone_checks_a_statement_of_either_key`, `a_statement_has_exactly_the_members_of_the_adr` |
  | State the `iss` without its final `/` | `the_values_are_signed_byte_for_byte` |
  | Cut the name of an agent after 64 characters, or after 1,024 | `a_long_name_of_an_agent_is_stated_whole` |
  | Take the `user_key_claim` of any `[[idps]]` entry that sets one | `a_run_of_another_provider_has_no_user_key`, `a_user_key_that_breaks_the_rules_of_a_sub_is_none`, `the_oid_is_the_key_when_the_entry_says_so_and_nothing_stands_in_for_it` |
  | Compare the `idp` of two brokers in the normal form | `one_broker_has_the_users_of_one_provider` |
  | Compare the `token_url` of two upstreams with its query, or as it is written but for a final `/` | `each_upstream_has_a_target_of_its_own` |
  | Compare the `audience` of two upstreams with its query | `each_upstream_has_a_target_of_its_own` |
  | Cut the segments of a path at `;` only after decoding | `the_normal_form_of_a_url_is_the_same_for_every_spelling` |
  | Accept a `token_url` with a `;` or an encoded separator in its path | `a_token_url_has_a_path_every_server_reads_alike`, `a_tenants_token_broker_is_checked_and_then_refused` |
  | Refuse such a `token_url` only when the encoded separator is in lower case | `a_token_url_has_a_path_every_server_reads_alike` |
  | Cut them only before decoding | `the_normal_form_of_a_url_is_the_same_for_every_spelling` |
  | Cut a value that is no URL with a host at `;` or `?` | `the_normal_form_of_a_url_is_the_same_for_every_spelling` |
  | Take an empty query of a `resource` for none, or count its first parameter only | `two_resources_may_differ_in_the_query_alone` |

  The refusal of a tenant's broker is gone since PR 3, and `a_tenants_token_broker_is_checked_and_then_refused` is now `a_tenants_token_broker_loads_when_it_passes_every_check`.

### PR 2b. The exchange and the memory. Security-marked.

- **Scope.** Both grants, the answer rules, the two lists, the limits, the errors, the counter and the new record value of ADR sections 3 to 7. The settings are accepted, as experimental. The source finds the broker of a `CredentialKey` by the key's upstream (`key.user().upstream()` and `url()`) and by nothing else, and refuses a key whose upstream or URL it has no broker for: `UserKeys::statement` checks the provider only, and two brokers may have one provider. When the external signer answers `MessageTooLarge`, the call fails with `upstream_credential_unavailable` (`502`), because an operator has to act and asking again does not help, and one error log a minute names the upstream. It is not `signer_unavailable` with a `Retry-After`, and not the `400` that a token request gets. A guide with the setup for Keycloak and for an RFC 8693 broker, the checks the operator should turn on at the broker, that the broker reads attenuo's keys from the JWKS address and not from a copy, the clock, what to do about runs from before (ADR section 2), and the limits: Okta, Entra ID, GitHub and Slack do not work with this step. The threat model gets the new asset (user tokens in memory) and the new power of the issuer key.
- **Tests.** Against a fake token endpoint that checks signature, `aud`, `exp`, `iat` and `jti` and answers with the codes that PR 0 saw, and gives each token a name for the user, agents and target it was asked for:
  - the mixed run of PR 1 with the real source: each call carries the token of exactly its user, its agent list and its upstream;
  - the memory key, as a unit test, with each part changed;
  - two brokers of one provider, each with an upstream: each statement has the `aud` of its upstream's broker, and a key with the name of one upstream and the URL of the other gets none;
  - a denied call and a run the gate refuses: the broker is not asked;
  - the fake broker refuses an agent token and an approval token as an assertion;
  - a token type other than `Bearer`, a missing or wrong `issued_token_type`, a redirect, an answer that is too large, a token with a space or a line break, an `expires_in` below 30: `502`, `upstream_credential_unavailable`, and one log line that names the rule;
  - a `refresh_token` in the answer is nowhere afterwards;
  - with a test clock: expiry 30 seconds early, half the life of one that lives under 60 seconds, the `max_cache_seconds` cap, no `expires_in` (60 seconds to send, an hour to search), huge and negative values;
  - each signer error gives the code of ADR section 5: `MessageTooLarge` is `502` `upstream_credential_unavailable` with one error log in a minute, and every other kind is `503` `signer_unavailable`;
  - each OAuth error code gives the code of ADR section 5. An `error_description` with a marker text is in the log, cut, and nowhere else; one that quotes the assertion or the client secret is not in the log either;
  - an answer with a wider `scope` than was asked for logs one warning, and an equal set in another order none;
  - 100 calls at once for one user make one fetch, and it goes on when the first client goes away;
  - an upstream that always answers `401`, and a broker that always refuses, each see one request in 10 seconds for one key; after that a new one is made; another user is not affected;
  - a broker that answers one user with `500`, `429` or text that does not parse, or closes the connection on that user's requests, still serves another user at once; one that cannot be reached, or hangs for two users, is not asked again for 5 seconds, by anyone, and then is; one that hangs for one user starts no pause, on a quiet server too;
  - the 65th fetch of a broker and the 5th of one user wait for a place, get `503` after 5 seconds, and start no pause;
  - the 10,001st token drops the one nearest to expiry, and the key it belonged to can fetch again at once;
  - a late `401` for an old token leaves the newer one in place;
  - a broker that hangs costs at most 10 seconds, and other upstreams go on;
  - a token that left the first list by age, by a `401` and by the 10,000 limit is still found in an answer. With 70 agent lists of one user, each with a live token, all 70 are found. The 65th older token drops the oldest older one, with a warning, and so do the limits for a whole tenant;
  - the whole suite's output searched for every token, assertion and secret used in it.
- **Mutations.** Standard 1 to 9. Also: keep a token past its expiry; keep a refusal for ever; remove the 10-second rule; start the 5-second pause on a `500`, or on a wait for a place; let the limit of the second list drop a live token; count the 4 places per agent and not per user; use one list for both purposes; accept `DPoP`; show `error_description` to the agent; take the first broker of the user's provider and not the one of the upstream.
- **Must not break.** The shared credentials.

- **As built (2026-12-23).** `crates/attenuo-server/src/user_exchange/`: `source.rs` is the credential source of the server and joins the parts, `broker.rs` makes the one request, `memory.rs` keeps the tokens. `tests/user_exchange.rs` runs a whole server against a fake identity provider, a fake broker with two realms and fake upstreams. The broker checks a statement with the server's published JWKS and nothing else, and keeps for whom it made each token. So a token at an upstream is compared with what attenuo signed.

  The broker of a key is found by the name and the URL of the key's upstream, both, and a key without such a broker gets no token. SR-792 left that to this step. The test is `a_key_gets_the_broker_of_the_upstream_with_its_name_and_its_url`.

  What differs from the plan, or was left open by it or the ADR. Where it was open, the stricter reading is built:
  - One source and one memory serve all upstreams of the server. (Since PR 3: of each tenant.) The proxy gets the source for an upstream only when the source has a broker for its name and URL. An upstream of this kind without one is not mounted.
  - A statement is signed on the blocking pool, with the key in force at that moment. With `[issuer.vault]` it counts as a token for `max_signatures_per_second` and is refused at once when there is no slot. The signature and the request touch no store, so they need no scope of the cluster. A standby answers `/mcp/{server}` with `not_leader`, so it signs no statement and asks no broker.
  - The request to the broker belongs to no request of an agent. So its log lines are in no request's span.
  - A statement that cannot be made has an outcome of its own (`no_statement`). It says nothing about the broker, so it starts no pause and does not count as an answer. The key rests 10 seconds, as after any failure.
  - Vault has no known limit for the length of a message. So "too long for the signer" is tested with a signer of the tests and not through a whole server.
  - `max_cache_seconds` is at least 30 and not 10. A key rests 10 seconds after a fetch, and the life of a token counts from before it, so with a shorter time a token could end before the next one may be fetched.
  - When an upstream refuses a token that was fetched less than 10 seconds ago, a call for the same user, agents and upstream gets `503` with the time that is left of the 10 seconds. They count from the end of the fetch and not from the refusal.
  - A longer `Retry-After` of the broker makes the key rest longer, for at most 60 seconds. Only a number of seconds is read, not a date.
  - Of the 10 seconds for a request, connecting may take 5. An answer that breaks off after its headers is an answer. A connection that closes before is none. It is a failure of its own beside the time-out and the connection that was not made, because the request may be the cause: the key rests, and the broker is not paused.
  - A time-out pauses the broker when requests of two different users got no answer since it last answered one. The memory keeps one user for each broker to tell.
  - `access_token` has the characters of a bearer token (`b64token`, RFC 6750 section 2.1) and no other visible ones.
  - An answer is searched for many tokens with an index of their last 16 bytes, and a whole token is compared only where its end stands (`crates/attenuo-proxy/src/token_index.rs`). The start of signed tokens is the same for all, and the end is not. The first search with a list makes its index, outside the lock of the memory, and it stays with the list. An automaton over the same 16 bytes was tried too. It took several times the memory for each user and was not faster. The number of bytes compared for one answer is bounded. Only tokens that end with one short text over and over, in an answer full of that text, reach the bound. Then the list is searched for one after the other.
  - `expires_in` must be a whole number and not a string. More than a year counts as a year.
  - When nothing was asked for as `scope` and the answer names one, a warning says so.
  - `invalid_grant` and `access_denied` mean that the user is refused with any `4xx` but `429`.
  - No connection to a broker is kept open between two requests.
  - A server with `[tenancy]` on refused these settings in its own file too, until PR 3.
  - A reload of keys counts from the next statement. A change of a broker, a secret or an upstream needs a restart, as for the other keys of `[[upstreams]]`. A shutdown and `/readyz` do nothing new: a fetch holds no store, and a broker that is down does not make the server unready.

  Mutations, each applied by hand, seen to fail and taken back. The number is that of section 2. The parts were tested with 62 mutations of the request and 82 of the memory, grouped here, and the joining code with 41. The rules of closed connections, of time-outs of two users, of the characters of a token and of the search were tested with 37 more. None is left without a failing test. The tests of the first two groups are unit tests of `broker.rs` and `memory.rs`.

  | Mutation | Failing tests |
  |---|---|
  | **The request** | |
  | 7: follow a redirect; take a `201` | `any_other_status_is_no_token_and_a_redirect_is_not_followed` |
  | 7: no check of the URL; no pin of `localhost`; no egress check | `a_request_goes_only_where_a_key_fetch_would` |
  | Use the proxy of the environment for a loopback broker | `a_loopback_broker_is_never_behind_a_proxy` |
  | Ignore `ca_pem_path` | `the_ca_of_the_entry_is_trusted_and_no_other_certificate_is` |
  | 20 seconds in all; no limit for connecting; a failed connection counts as a time-out | `a_broker_that_hangs_costs_ten_seconds_and_no_more` |
  | Id or secret not form-encoded; the secret also in the form; no `requested_token_type`; `subject_token_type` ignored | `a_request_has_the_fields_of_its_grant_and_no_others` |
  | Leave `audience` out without a word | `a_target_is_that_of_the_entry_and_is_asked_for_whole` |
  | Take a `429` for a refusal; no limit for `Retry-After` | `a_busy_broker_is_no_refusal_and_its_retry_after_has_a_limit` |
  | No limit for the size of an answer, by its header or while reading | `an_answer_that_is_too_large_is_not_read` |
  | Accept `DPoP`, no `token_type`, a wrong `issued_token_type`, a life below 30 seconds, a token with a space, an array | `an_answer_is_read_strictly_and_the_log_names_the_rule` |
  | Compare the scope the wrong way; no warning when none was asked for | `a_wider_scope_is_a_warning_that_names_broker_and_upstream` |
  | Take `invalid_client`, or `invalid_request` of a JWT bearer grant, for a refusal of the user | `each_refusal_of_the_broker_is_the_users_or_the_operators` |
  | Log each failure; one log limit for all kinds | `each_kind_of_failure_is_logged_once_a_minute` |
  | 8: log a description that quotes the secret or the statement, in any of six forms; do not cut or escape it | `what_the_broker_says_is_cut_escaped_and_never_a_secret` |
  | 8: a token, a statement or the secret in a log line or in `Debug` | `no_secret_statement_or_token_is_in_a_log_line_or_debug_output` |
  | An answer that breaks off is no answer; a closed connection is no connection, or a time-out | `an_answer_that_ends_early_is_one_and_a_closed_connection_is_none` |
  | A time-out counts as a closed connection | `a_broker_that_hangs_costs_ten_seconds_and_no_more` |
  | 8: the cause of a failed connection has the whole `token_url` | `the_log_of_a_failed_connection_has_no_path_or_query` |
  | Take a token of any visible characters | `an_answer_is_read_strictly_and_the_log_names_the_rule` |
  | Keep a connection for the next request | `no_connection_is_kept_between_two_requests` |
  | Another `Accept` | `a_request_has_the_fields_of_its_grant_and_no_others` |
  | **The memory** | |
  | 1: leave the upstream, the URL, the issuer, the user key or the agents out of the key; 9: search another user's list, or nothing | `every_part_of_the_key_counts` |
  | Keep a token past its end; no half life; no `max_cache_seconds`; count its life from the answer | `a_token_is_sent_until_30_seconds_before_it_expires_and_not_for_longer_than_configured` |
  | No 10-second rule; keep a refusal for ever; ignore `Retry-After` | `a_key_rests_for_10_seconds_after_a_failure` |
  | A `401` drops any token of the key | `a_late_refusal_leaves_the_newer_token` |
  | A `401` ends the rest of the key | `a_refused_token_is_dropped_and_the_next_one_is_fetched_after_the_rest` |
  | Start the pause on a `500` | `an_answer_starts_no_pause` |
  | Start the pause on every time-out; a failure of the signer counts as an answer | `a_broker_that_hangs_for_one_user_and_answers_another_is_not_paused` |
  | Two time-outs of one user start the pause | `a_broker_that_hangs_for_one_user_on_a_quiet_server_is_not_paused` |
  | An answer does not end the count of users; a pause does; only the last user counts | `a_broker_that_hangs_for_two_users_is_paused_until_it_answers` |
  | A failed connection ends the count of users | `a_failed_connection_does_not_end_the_count_of_users` |
  | A time-out of a request sent before the last answer counts | `requests_sent_before_the_last_answer_do_not_count` |
  | A failed connection waits for a second user | `a_broker_without_an_answer_is_paused_for_everyone` |
  | A closed connection starts the pause; counts as an answer; counts as a time-out; does not make the key rest | `a_closed_connection_counts_for_its_key_only` |
  | A paused broker refuses a call whose key's fetch runs | `a_call_joins_a_running_fetch_during_a_pause` |
  | A call that waited gets a token past its time | `a_waiting_call_does_not_get_a_token_past_its_time` |
  | Start the pause or the rest after a wait for a place; 65 places | `a_broker_has_64_places` |
  | Count the 4 places per agent or per upstream, or without the issuer; 5 places | `a_user_has_4_places_at_a_broker` |
  | A user who waits holds a place of the broker | `a_user_who_waits_takes_no_place_from_others` |
  | A key whose token was dropped for room still rests | `the_token_nearest_to_its_end_makes_room` |
  | The limit of the second list drops or counts a live token | `only_tokens_that_are_not_sent_any_more_have_a_limit` |
  | No limit of the second list for a tenant | `the_limits_of_the_second_list_for_a_tenant` |
  | One list for both purposes | `a_token_is_searched_for_until_it_expires` |
  | The same token twice takes two places; the shorter life of the two counts | `the_same_token_again_takes_no_room` |
  | Ended entries stay | `users_that_never_come_back_do_not_fill_the_memory` |
  | A fetch that panics or is dropped leaves its key locked | `a_fetch_that_panics_leaves_nothing_locked`, `a_fetch_that_is_dropped_leaves_nothing_locked` |
  | A fetch belongs to the call that started it | `a_hundred_calls_make_one_fetch_that_outlives_the_first` |
  | 8: a token or a user in a log line | `no_log_line_holds_a_token_or_a_user` |
  | A statement that cannot be made counts as an answer; starts a pause; is a `503` | `a_broker_that_hangs_for_one_user_and_answers_another_is_not_paused`, `an_answer_starts_no_pause`, `a_key_rests_for_10_seconds_after_a_failure` |
  | **The proxy** | |
  | Search only the first value of a header of an answer | `a_secret_in_any_value_of_a_header_is_found` |
  | Report the newest token as refused and not the one that was sent | `a_late_refusal_names_the_credential_the_request_carried` |
  | End a listen stream with the newest token | `a_listen_stream_does_not_take_the_end_of_a_newer_credential` |
  | Take a token with `"`, with `=` before its end, or of `=` alone; refuse `=` at the end | `a_token_is_held_to_its_bounds` |
  | Search for each token alone | `a_list_of_any_length_finds_each_of_its_tokens` |
  | Compare the end of a token only; leave an end, or the start of the answer, out; look at one token of an end; keep tokens that end with another; the wrong way in the bisection | `it_finds_what_a_search_for_each_token_finds` |
  | No bound on the compared bytes; find nothing when it is reached | `it_gives_up_only_for_tokens_that_repeat_themselves`, `a_list_finds_tokens_that_repeat_themselves` |
  | **The joining code** | |
  | Find the upstream by its name only; by its URL only | `a_key_gets_the_broker_of_the_upstream_with_its_name_and_its_url` |
  | Take the first broker of the provider: for all, for the statement only, for the request only | `a_call_carries_the_token_the_broker_made_for_its_user_and_agents`, `in_a_mixed_run_each_call_carries_exactly_its_own_token` |
  | Ask for the target of another upstream | `a_call_carries_the_token_the_broker_made_for_its_user_and_agents`, `in_a_mixed_run_each_call_carries_exactly_its_own_token` |
  | Give each broker the client secret of the other; keep the line end of the file in it | `a_call_carries_the_token_the_broker_made_for_its_user_and_agents` |
  | 5: no check of the issuer in the gate; read the user by the first broker | `a_key_gets_the_broker_of_the_upstream_with_its_name_and_its_url` |
  | 5, 6: take the `sub` of any run for the user key | `a_user_known_by_oid_is_never_named_by_sub`, `the_broker_is_not_asked_for_what_is_not_forwarded` |
  | 4: no lease check after a wait | `a_run_revoked_while_the_broker_thinks_sends_nothing` |
  | Date the statement by the clock of the system; by the first one ever | `a_listen_stream_ends_with_its_token` |
  | Keep the issuer key of the start | `a_keys_reload_counts_from_the_next_statement` |
  | Sign on the thread of the request | `every_place_that_starts_work_says_how_it_is_scoped` |
  | Too long is a `503`; any failure of the signer is a `502`; log each one; one log limit for all upstreams | `a_signature_that_cannot_be_had_is_for_the_operator_only_when_it_never_comes` |
  | One `max_cache_seconds` for all brokers | `a_key_gets_the_broker_of_the_upstream_with_its_name_and_its_url` |
  | 9: search for nothing; do not tell the memory of a `401`; no newest token | `the_proxy_finds_the_tokens_of_the_memory_through_the_source`, `an_answer_with_any_token_of_the_user_is_withheld`, `a_token_the_upstream_refuses_is_not_sent_again` |
  | 8: log the token, the statement or the client secret | the last lines of every test of `tests/user_exchange.rs` |
  | Record another kind of credential | `a_call_carries_the_token_the_broker_made_for_its_user_and_agents` |
  | Mount only the first upstream; count for an upstream with a shared secret too; count every outcome as the first | `a_call_carries_the_token_the_broker_made_for_its_user_and_agents`, `each_failure_of_the_broker_has_its_code_and_none_of_its_text` |
  | 2: mount an upstream without its source, or with a shared credential beside it | `an_entry_of_kind_user_exchange_is_mounted_with_its_source_only` |
  | Set a source for an upstream with a shared credential | `a_source_with_a_shared_credential_or_for_no_upstream_is_an_error` |
  | No warning at start; `max_cache_seconds` of 10 | `a_good_configuration_starts_and_is_called_experimental`, `the_names_and_values_of_a_broker_are_checked` |

  Mutation 3 (ask the broker before the decision) is in the table of PR 1, with the code it changes. `the_broker_is_not_asked_for_what_is_not_forwarded` tests the same through a whole server.

### PR 3. Brokers of tenants. Security-marked.

- **Scope.** `[[token_brokers]]` in a tenant's file, with the secret from the tenant's directory only, the tenant's egress rule on `token_url` at start and at each connection, the assertion signed by the tenant's own key with the tenant's issuer. Both token lists, the places and the pauses are per tenant. A tenants reload that changes a broker or its secret empties the list of tokens to send for that broker and keeps the list to search for, one that changes nothing keeps both, and taking a tenant out of service empties all of the tenant's. The provider checks of ADR section 2 are made inside each tenant. A tenant's file cannot hold `[[wag_issuers]]` today; when it can, the workload check goes with it.
- **Tests.** Two tenants with the same provider, users, agents, upstream name and broker name: no token crosses. A broker on a private address is refused. A name that changes to a private address after start is refused. One tenant's slow broker does not hold up another tenant. After a reload with a new secret, a token from before is not sent and is still found in an answer.
- **Mutations.** Standard 1 for the tenant. Sign with the platform's key. Skip the egress rule at connection time.
- **Must not break.** A server without tenants.

- **As built (2026-12-23).** `tenancy/user_tokens.rs` keeps the tokens of each tenant beside the tenants in force, `user_exchange/settings.rs` says what a token was got with, and `user_exchange/memory.rs` compares it. `tenancy/runtime.rs` makes the source of a tenant with each build of its state, inside the tenant's egress rule and from the bytes of its files that were checked.

  What differs from the plan, or was left open by it or the ADR:
  - **The memory outlives the tenant's state.** A state is built again for a policy or a guard too. With the memory inside it, each such reload would send every user to the broker at once, and an answer would no longer be searched for older tokens.
  - **The settings are compared whole** and not by a number or a digest of the file: the upstream's URL and credential entry, the broker's entry, the digests of the secret and the CA file, and the claim that names the user. A change elsewhere in the file ends no token. They are read when the tenant loads and kept with its spec, so nothing reads the disk later to compare them.
  - **The change counts at the reload** and not when the next state is built. The memory gives each version of an upstream and of a broker a number of its own. A request of the old state, and a fetch that began before the change, have an old number or old settings and get no token to send. Settings that come back get a new number, so an old fetch does not count for them either.
  - **A call that waited through the change gets `503`** and not the token it waited for, which was got with the old settings. The outcome is `settings_changed` when the broker was not asked, and that of the broker's answer when it was. `settings_changed` exists for tenants only, so the series of a server without tenants are as before.
  - **An old fetch still brings its token.** It is only searched for. A failure from before the change makes nothing rest and pauses nothing.
  - **The settings are looked at again right before a request is sent.** A fetch can wait for a place at the broker, then for a place to sign, and then for the signer. So it is made in two steps, the statement and the request, and the number and the pause are looked at between them. The time of the token and the count of answers start there too. The look is right before the connection is begun, so a request whose connection has begun still goes out, for up to 5 seconds. Each request makes a connection of its own.
  - **The search goes by the upstream's name and not by its URL.** So a changed URL does not end it. Which changes do is in [ADR-0046 section 6](../decisions/0046-per-user-upstream-credentials.md#6-the-echo-check-with-many-secrets). The guide says to end the old tokens at the broker then.
  - **An open session keeps its token for attenuo's own requests.** The proxy answers a request of the upstream with the newest token in memory, or else with that of the session. After a reload there is none in memory, so the second one goes out, to the URL that has it already.
  - **The memory of a tenant that is disabled, held or removed is closed for good.** The question is whether the tenant has routes, the same as for a request. The tenant gets a new one when it is served again. So a fetch, a request or a build from before can put nothing into the new one. A state with a closed memory is not served, but built again.
  - **No request waits for the tokens of another tenant.** Whether a memory is closed is read without a lock. One that is closed is dropped after every shared lock was let go. A reload that changes a broker moves the tenant's tokens under the lock of all tenants, for which only a build and another reload wait. The tenants that were followed last are not followed again, so a thousand builds after a guard reload do not go over a thousand tenants each.
  - **A changed broker starts with free places.** Requests that the old one has got keep theirs until they end, for at most 10 seconds. A fetch that still waits to be signed keeps its place for up to 5 seconds and the time of the signer, and then sends nothing. So for that time up to 128 requests can be at the endpoint: 64 with the old settings and 64 with the new ones.
  - **Moving many tokens at once can reach the limits of the search list.** They are those of the ADR, with their warning.
  - **A tenant that is held loses its memory.** A hold takes away the tenant's keys and routes, so its tokens go as at a disable, and it starts with none once it has keys again. A takeover makes every tenant's keys entry anew, and between two steps of that no tenant has keys. That is no hold: a look that falls there closes no memory, and the look after the last step decides.
  - A build fails when a broker's client is not bound to the tenant's egress rule, as for the key sources.
  - `[issuer.vault] max_signatures_per_second` is refused with `[tenancy.vault]`, and `[issuer.gcp_kms]` and `[issuer.pkcs11]` with tenancy, so tenants share no budget for signatures yet. A statement is signed through the tenant's own keys and counts as a token there, so a budget for each tenant will hold for it too.
  - **Three limits more.** A file has at most 32 brokers and at most 128 upstreams of this kind, and at most 16 statements are signed at once for one tenant. Each upstream has 12 series in `/metrics`. The places at a broker are for each broker, so without these a tenant with many brokers and a slow external signer could hold the threads that all tenants share.
  - Tests with two tenants and the default one are in `tenancy/user_exchange_tests.rs`, inside the crate.

  Mutations, each applied by hand, seen to fail and taken back:

  | Mutation | Failing tests |
  |---|---|
  | 1: one memory for all tenants | `each_tenant_sends_and_searches_for_its_own_tokens`, `calls_of_the_same_users_at_once_do_not_mix_the_tenants_up`, `one_tenants_broker_holds_up_no_other_tenant` |
  | Sign with the platform's key | `each_tenant_sends_and_searches_for_its_own_tokens`, `calls_of_the_same_users_at_once_do_not_mix_the_tenants_up` |
  | **The egress rule** | |
  | No check of `token_url` when the tenant loads | `a_broker_at_an_address_that_is_not_allowed_does_not_load` |
  | Leave the brokers out of the check that a build is bound to the rule | `a_build_with_a_broker_not_bound_to_the_tenant_is_refused` |
  | A client without the rule at the connection | `a_broker_whose_name_turns_to_another_address_is_sent_nothing` |
  | No check of the URL before a request | `a_request_goes_only_where_a_key_fetch_would` |
  | A tenant's client follows redirects | `any_other_status_is_no_token_and_a_redirect_is_not_followed` |
  | A tenant's client takes the proxy that the environment names | `a_loopback_broker_is_never_behind_a_proxy` |
  | A tenant's client does not trust the CA of the entry | `the_ca_of_the_entry_is_trusted_and_no_other_certificate_is` |
  | **What a token was got with** | |
  | Leave out the secret; the URL; the credential entry; the broker's entry; the broker as a whole; compare the name of a file and not its bytes | `a_reload_ends_the_tokens_of_what_changed_and_of_nothing_else`, or `every_part_of_the_settings_counts` |
  | Leave out the CA file; the claim that names the user | `every_part_of_the_settings_counts` |
  | Do not pass the digest of the CA file on from the tenant's files | `other_bytes_in_a_ca_file_end_the_tokens` |
  | Find the digest of a file by its name and not by its whole path | `files_of_one_name_in_two_directories_are_told_apart` |
  | **A change** | |
  | The reload does not reach the memory; go on sending the old tokens; keep the rests | `a_reload_ends_the_tokens_of_what_changed_and_of_nothing_else` |
  | Drop the old tokens from the list to search for; find that list by the URL too | `a_reload_ends_the_tokens_of_what_changed_and_of_nothing_else` |
  | A new memory with each build | `a_reload_ends_the_tokens_of_what_changed_and_of_nothing_else`, `a_refused_reload_keeps_the_tokens` |
  | A changed broker keeps its pause and places | `a_changed_broker_starts_anew_and_the_others_do_not` |
  | A changed upstream makes its broker a new one | `a_changed_upstream_leaves_its_broker_as_it_is` |
  | An old number adds to the tokens to send; its waiters get the token; it ends the fetch of the new state | `a_fetch_from_before_a_change_gives_no_token_to_send` |
  | Join a fetch of the old state | `a_token_that_arrives_after_a_reload_is_only_searched_for`, `a_fetch_from_before_a_change_gives_no_token_to_send` |
  | A source with the old settings goes on; gives out its newest token | `a_changed_broker_starts_anew_and_the_others_do_not` |
  | Ask the broker after a wait for a place though the settings changed | `a_fetch_that_waited_through_a_change_is_not_made` |
  | Do not look again after the signature; look only at the pause | `a_fetch_whose_statement_was_signed_too_late_is_not_sent`, `a_call_that_waited_for_a_place_to_sign_sends_nothing_after_a_change`, `a_call_that_waits_for_a_place_to_sign_through_a_reload_is_not_made` |
  | Look again only at the settings | `a_fetch_whose_statement_was_signed_too_late_is_not_sent`, `a_call_that_waited_for_a_place_to_sign_sends_nothing_after_a_change` |
  | Do not look before the signer is asked | `a_fetch_that_waited_for_its_place_too_long_asks_no_signer` |
  | Count the time of a token, or the answers of the broker, from before the signature | `a_slow_signer_takes_nothing_from_a_tokens_time` |
  | No end of the wait for a signature | `a_statement_that_never_comes_is_given_up` |
  | 60 seconds for the statement and 60 for the request | `the_statement_and_the_request_share_the_limit` |
  | Keep the running fetch of an upstream that goes | `an_upstream_that_comes_back_waits_for_no_fetch_from_before` and seven more |
  | No limit for a token that arrives after the change | `a_fetch_from_before_a_change_gives_no_token_to_send` |
  | Search whatever the user's key is | `a_reload_ends_the_tokens_of_what_changed_and_of_nothing_else` and four more |
  | Search whatever the upstream's name is; whatever the user's issuer is | `a_reload_ends_the_tokens_of_what_changed_and_of_nothing_else` |
  | Close the memory of a tenant that has no upstream of this kind left; keep its old settings in force | `an_upstream_that_is_gone_has_no_series` |
  | Send attenuo's own answer in an open session without a token | `an_answer_in_an_open_session_has_the_token_of_the_session` |
  | A call that waited does not look at the settings again; compares them and not their number | `a_change_right_after_the_fetch_counts_for_the_calls_that_waited` |
  | The same token from the old and the new settings counts as old | `the_same_token_from_before_and_after_a_change_is_sent` |
  | **A tenant that is not served** | |
  | Do not close its memory; keep it; let a late token in; serve a disabled one | `a_disabled_tenant_leaves_nothing_behind` |
  | Open a closed memory again | `what_is_closed_stays_empty` |
  | Close a memory only when it is dropped | `the_tokens_of_a_tenant_end_before_they_are_dropped` |
  | Do not drop what a closed memory kept | `a_disabled_tenant_leaves_nothing_behind`, `a_tenant_whose_tokens_are_changed_or_dropped_holds_up_no_other` |
  | A build that is the first to see a tenant gone does not drop its tokens | `a_build_that_sees_another_tenant_go_drops_its_tokens` |
  | Read the tenants in force before the lock | `a_look_that_was_overtaken_applies_no_older_tenants` |
  | **One tenant and the others** | |
  | A request takes the lock of the tokens of all tenants | `a_tenant_whose_tokens_are_changed_or_dropped_holds_up_no_other` (does not end) |
  | Drop a closed memory under that lock; under the lock of the reloads | `a_tenant_whose_tokens_are_changed_or_dropped_holds_up_no_other` |
  | Follow the same tenants again | `the_same_tenants_are_followed_once` |
  | Serve a state whose memory is closed | `the_tenants_from_before_can_be_put_back` |
  | Make a source for a tenant that is no longer served | `a_build_of_a_tenant_not_served_any_more_makes_no_source` |
  | A build does not look at the tenants in force first | `a_build_right_after_the_tenants_changed_has_a_place_for_its_tokens` |
  | **Counter and log** | |
  | Count one tenant under another; no `tenant` label; start at 0 again at a reload | `users_tokens_of_the_tenants_are_counted_apart`, `each_tenant_sends_and_searches_for_its_own_tokens` |
  | Keep the series of a tenant that is gone; of an upstream that is gone | `a_disabled_tenant_leaves_nothing_behind`, `an_upstream_that_is_gone_has_no_series` |
  | No tenant in the lines about a request; a statement; the memory | `a_broker_whose_name_turns_to_another_address_is_sent_nothing`, `a_log_line_of_a_tenants_statement_names_the_tenant`, `the_log_lines_of_a_tenants_memory_name_the_tenant` |
  | No tenant in the line about a broker that no upstream uses; about an experimental setting | `the_log_of_a_start_names_the_tenant` |
  | **Loading** | |
  | Check the names of the platform only; accept `[dev] allow_root_mint` with a tenant's user credential | `a_tenants_token_broker_loads_when_it_passes_every_check` |
  | Do not give the source to the tenant's proxy | `each_tenant_sends_and_searches_for_its_own_tokens` |
  | **Limits** | |
  | No limit of the signatures at once; one limit for all tenants | `the_signatures_at_once_are_limited_for_each_tenant` |
  | Places to sign for each build of a tenant's state | `a_call_that_waits_for_a_place_to_sign_through_a_reload_is_not_made` (does not end) |
  | One more broker than 32 | `a_file_has_at_most_32_brokers` |
  | No limit of the upstreams; count those of another kind too | `a_file_has_at_most_128_upstreams_with_a_users_token` |
  | Hold the limit of the brokers, or of the upstreams, for the server's own file only | `a_tenants_file_has_at_most_32_brokers_and_128_upstreams` |

### PR 4. A run against a real Keycloak

- **Scope.** A script in the style of `scripts/live-keycloak-smoke.sh`, with a local container: one realm signs the user in for attenuo, another is the broker, set up with the JWT authorization grant and a user linked to attenuo's issuer. A real server, a test MCP server that checks the token against the broker realm's keys, and two users. It builds on the script of PR 0. Not in CI, because it needs Docker.
- **Tests.** Each user is seen as that user at the upstream. A user who is not linked gets `upstream_user_refused`. A user disabled in the broker realm is refused within `max_cache_seconds`.
- **As built (2026-12-23, Keycloak 26.8.2).** `scripts/live-keycloak-user-exchange-smoke.sh`. It sets the broker realm up by the steps of the guide, and takes attenuo's configuration out of the guide itself. This run used the release archive of Keycloak and not the pinned image. The server needed no change. The script also checks:
  - two users at two MCP servers at the same time, with one fetch for each user and server, and one `aud` in each token;
  - a token of one MCP server is refused at the other;
  - an answer with the token in it is withheld, and the metrics count that and the refusals;
  - a run that began before its user was disabled is still decided by the policy. The broker realm decides about the token, and the realm of the sign-in only about new runs;
  - every allowed call has `user_exchange` in its audit record, and no token, statement or client secret is in the log at level `debug`, in the audit export, or in what the agent gets.

  Broken on purpose, the script failed each time: the audience mapper of one scope names another client (`upstream_auth_refused`); a user is not linked (`upstream_user_refused`); two users are linked the wrong way round (each is seen as the other); `assertion_audience` is another realm (`upstream_user_refused` for all); the client keeps `roles` and "Full scope allowed" (more names in `aud`, and roles).

### PR 5. The table for connections. Security-marked.

- **Scope.** One table on SQLite and Postgres, in a schema step of its own. Per row: a random id, tenant, provider name, a tag of the user (as the encryption plan does for subjects), the sealed token and its data, state, times. The sealing binds each value to its tenant, table, column and row. Store methods: put, read for one user, replace only if unchanged, delete, list without values, delete all of a user. For the later steps also: one user's own list, read by id, and whether a token could be stored now. Nothing calls it yet, and it cannot be opened without encryption.
- **Tests.** Conformance on all stores. A value moved to another row, tenant or column does not open. Two replaces of one row: one wins, the other sees it. A row that is given another provider's name does not open. The database file and its journal searched for the token text.
- **Mutations.** Leave the row id, or the tenant, out of the sealing context. Replace without the condition. Read without the tenant.
- **Must not break.** Migration from every earlier schema. Key rotation and the shred of the encryption plan cover the new table.
- **As built.** The table is there and the methods, on SQLite and Postgres. Nothing calls them: no config key, route, command or page, and no server reads or writes a row. `crates/attenuo-audit/src/user_connections.rs` has the types and the trait `UserConnectionsIn`, `sealed_connections.rs` what both stores do outside their transactions, `sqlite/user_connections.rs` and `postgres/user_connections.rs` the statements. Decisions:
  1. **The number of the schema** (32) is one constant, `USER_CONNECTIONS_SCHEMA`. The versions of both stores, both lists of migrations and the start-up checks take it from there. The format of the audit records does not change, so `READER_VERSION` stays.
  2. **A row** of `user_connections` has `tenant`, `id` (16 random bytes in hex), `provider` (the configured name), `user_tag`, `user_info` (sealed: the provider, the issuer, the user key and the id of the index key of the tag), `credential` (sealed: the provider, the token, its kind and its data), `state` (`connected` or `sign_in_needed`), `version`, `created_at`, `updated_at` and `position`. Tenant, id, provider, state, version, times and position are clear. So who reads the database sees how many users of a tenant have a connection at which provider and when they signed in, and, by the tag, which rows are of one user.
  3. **The user** is the issuer and the user key together. The tag has a field of its own, `user_tag`, over the canonical JSON array of both, so it is another tag than that of a subject in `lease_subjects` or in the log.
  4. **Sealed always.** A clear value is refused when it is read, whatever `values_sealed_at` says. A tenant without keys gets `SealingFault::NotConfigured`, whose text names `[encryption]`, from every method that writes, finds or opens a value, before anything is written. The methods that need no key work without: mark as sign-in needed, delete by id, delete by provider, and the list, which then shows no user. The memory store never seals, so it keeps no connection and answers in the same way. The platform has no rows and every method refuses it.
  5. **What a value is bound to** is its tenant, the table, the column and the id of its row (`attenuo-seal-value-v1`, as every sealed value). The provider is not in that context, but both sealed values name it. Each time one is opened, that name is compared with the row's clear column, and a read for a user compares it with the provider that was asked for too. A row that names another provider is refused, and the list shows its user as refused. So the token of one tool cannot be sent to another one by a change of the clear column, nor by a delete and a new insert with the same id.
  6. **One connection per tenant, provider and user.** A sign-in deletes the older one under every index key and stores the new one with a new id, in one transaction. A user has one tag per index key, and another process can make an index key and store a row under it at the same time. So the keys are read again after the commit, and older rows of the user under new keys are deleted. `position`, a number the database counts up and never gives twice, says which row is older. On Postgres the sign-ins of one tenant take one advisory lock, so that they commit in this order. Each deletion takes it too: it waits for a sign-in whose commit the server still works at after its caller gave up, up to the store's lock timeout, and fails when that is not enough. When the keys cannot be read again, or the answer to the commit does not arrive, the new row is taken back and the call fails. **What it replaced stays gone**, so a sign-in that fails can cost the user a connection that worked. The answer has the id and version of the new row and names what it replaced, also the rows of the second look.
  7. **A read** takes the newest row under every index key, and looks once more when there is a new key by then. It opens the user of the row too. It compares the row's tag with that user, and that user and the provider with those asked for. On Postgres it is fenced like a write, so a node that was replaced reads none.
  8. **A change takes id and version.** Replace takes the provider too, because it is sealed with the token: the caller names the one that gave the token, and a row of another provider is `Gone`. Replace and mark answer `Done`, `Changed` (somebody else was first) or `Gone` (deleted, or signed in anew). Mark drops the credential from the row. Every change raises the version, also one that stores the same token sealed again. A marked row takes no new credential: only a sign-in, which makes a new row, ends that state.
  9. **Deleting all of a user** goes on until there is no new index key. When one index key cannot be used, it opens `user_info` of the rows that no usable key names, which takes the data key only. It reads them in pages of 200 by `position`, beginning before the lowest number there is. The table refuses a position below 1. A row that does not open stays, because it can be another user's, and the answer is the error `ConnectionsDeletedInPart` with the rows that were deleted and how many were left, never a success. The error tells of an outage before it tells of a damaged row, because a later try can help then. This differs from the end of a console account's sessions, which ends the sessions it cannot open too: here one damaged value would cost other users their sign-in.
  10. **A sign-in and a read fail when one index key cannot be used.** The user's row could be under it, and to go on would be to miss it without a word.
  11. **The list** gives id, provider, state, times and the user, in the order of the ids. Its statement does not name the column of the credential, and one call gives at most 500 rows. On Postgres `id` has the collation `C`, so that the order is the one of the bytes and the primary key serves it in a database of any collation. A user who does not open is shown as such and does not hide the row.
  12. **The guard** on both databases keeps tenant, id, provider, tag, user, time of the sign-in and position as they were, and lets the version go up by one only. It refuses any change of a marked row. A new row begins connected and at version 1. On Postgres the runtime role can insert every column but `position` and update four: `credential`, `state`, `version` and `updated_at`. The prune role has nothing. Row-level security is as on every tenant table.
  13. **The limits**: 16 KiB for a token, 8 KiB for its data and 32 levels of nesting in it, 2048 bytes for an issuer; a user key is held to the rule of a subject. They are checked before a key or the store is asked. The parser that reads a value back stops at 128 levels, so whatever is within the limits can be read again. A refresh token of Entra ID is up to a few KB.
  14. **Secrets.** The token is wiped from memory when it is dropped. `Debug`, errors and log lines name no user, no token and no length.
  15. **The imports.** `attenuo store import` copies the rows with the encryption keys, `position` included, and moves the count of the positions on, so that a later sign-in comes after every copied one. It checks the forms and the key of each value before it writes. A build that takes no keys refuses a source with a row here, with the code `encryption`, and so does `attenuo tenant import`. Backup and compact carry the rows.
  16. **A deletion names what went**: id, provider and state of each row. So it is for a new sign-in, for the deletion of one connection, of a user's and of a provider's. The callers have to write a record for each and to drop what they keep of it in memory. When a sign-in or the deletion of a user's fails after a row went, the error is `ConnectionsDeletedInPart` and names the rows. When nothing went, the error comes as it is. An error of a commit does not say whether the commit was made. If the transaction deleted rows, those may be gone, and the error is `ConnectionsDeletedInPart` too, for each kind of deletion, with no name for these rows. Only a node that was fenced before its commit is sure to have written nothing. On SQLite a commit whose sync failed is undone in the process, and can be whole in the file, where the next process finds it. So a deletion that finds nothing writes to the file all the same: it raises the count of the positions by one. Then what it did not find does not come back at the next start. The taking back of a failed sign-in is such a deletion. After an error of its commit a sign-in deletes its new row. If the row was there, the commit was made, and the error names what it replaced.
  17. **A provider's connections are deleted in steps** (`delete_provider_connections`). Each call is one transaction, deletes at most `limit` rows and never more than 500, and says whether to call again. A step that fails with another error than `ConnectionsDeletedInPart` deleted nothing. What the steps before it deleted stays deleted, and their answers named it. The caller goes on by the same call. An index of tenant, provider and id serves the steps, so that none reads the tenant's rows of other providers.
  18. **One user's own list** (`connections_of_user`) gives id, version, provider, state and times of the newest row of each provider. It reads no credential. It looks under every index key and again when there is a new one, as a read does. The user of each row it lists is opened and compared. If one does not open, or is another user, the call fails: it does not leave a connection out without a word.
  19. **A read by id** (`connection_by_id`) gives the credential, the provider and the user. It is for whoever has only the id and has to end the token at the tool before the row is deleted. It takes the data key and no index key, so the tag is not compared, and the user in the answer is the sealed one.
  20. **Ready to store** (`ready_to_store_connection`) gets the tenant's keys to seal with, and begins and commits a write transaction that writes nothing. On Postgres that goes through the fence, so a node that no longer leads is told so. It is to be asked before a provider is asked for a token that works only once. It promises nothing about the write that follows: a key can be withdrawn, another node can take the lead, and the row can change in between. It does not look at the index keys. A refresh needs none, but a sign-in needs all of them.
  21. **With tenancy on.** Every tenant but the platform can have rows, and each method is held to the tenant it names. No tenant gets one as long as a start refuses `[encryption]` beside `[tenancy] enabled = true`: without keys nothing is stored. `attenuo tenant import` refuses a source with a row here, and a target where the name has one (`tenant_exists`), as for every table with a `tenant` column. A retire of a tenant's name leaves its rows. Serving the name again would take them over, so the refusal counts them (`user_connections`) and the confirmation covers the count. The count opens no value, so it needs no key. No retention pass deletes a row.
  22. **A restored backup** loses its connections with the rest of its access. The first server on a SQLite file with [the mark of a backup](../guides/backup-restore.md#the-mark-of-a-backup) deletes every row of every tenant, in the transaction that revokes the leases and ends the console sessions, before it serves. The user may have disconnected since the backup, an operator may have deleted the row, and the refresh token has most likely been replaced. It takes no key, because no row is opened. The tools are not asked to end the logins, for want of the tokens. There is no record for each row, only the count in the log and in the digest of `admin.store.restored`. An operator who keeps the access (`--keep-access`) keeps the rows too. On Postgres nothing ends the access of a restored database, so the rows are back there.
- **Limits.**
  - **A whole old row that is put back opens.** Its id, tag, user and token belong together. So who can write the database can bring back a connection that was deleted, or one that needs a new sign-in, from an older copy. Only ending the token at the provider ends it for good.
  - **An older value of the same row opens** (ADR-0040 section 1, "Rollback of a sealed cell"). Who can write the database can put back an older credential of a connection. If the provider replaces the refresh token at each use, the older one was used already: the provider refuses it, and may end the whole grant, and the user signs in again. If it does not, the older token is as good as the newer one. It is never another user's.
  - **A process that stops between the two steps of a sign-in** can leave the older row beside the new one, when an index key was made at that moment. A read gives the newer one. The next sign-in deletes both, and so does deleting all of the user. Deleting only the newer one by its id would let the older one be read again.
  - **An answer that opens no value has the provider's name from the clear column.** That is so for the rows a deletion names, and in the list for a user who does not open. A deletion by provider goes by that column too. So a row whose column was changed is not found under its provider's name, and it does not open under any other.
  - **A sign-in that is still going on** can store its row after all of the user's were deleted. Whoever deletes has to end it first (PR 8a).
  - **What was deleted** can stay, sealed, in free pages, the write-ahead log and backups. A backup that is restored without its mark, or into Postgres, brings back connections that were deleted since, with older credentials.
  - Everything here is at attenuo. Nothing is ended at the provider.
- **What PR 6d, PR 6e and PR 8a have to do.**
  - Call `put_user_connection` with the user of the page's own sign-in, and never with one named in a link. Use the same issuer and user key as the proxy takes from the verified chain (`[[idps]] user_key_claim`), or the proxy will not find the row.
  - End a user's sign-ins in progress before it deletes the user's connections, as the console does. The sign-in in progress is then used up before the row is stored.
  - Put nothing secret into `data`: it is not wiped from memory. A list never shows it.
  - Take the page's list from `connections_of_user`. It fails as a whole when one row does not open, so the page needs a text for that. Deleting all of the user's still works then.
  - Ask `ready_to_store_connection` before it hands the code to the provider. It does not cover the index keys, which a sign-in needs, so the store can still refuse.
  - Write one record for each connection that `put_user_connection` or a deletion names, also for those in `ConnectionsDeletedInPart`.
  - Know that a sign-in that fails after its commit loses the user's earlier connection. The page says that the user is not connected any more and has to sign in again, and not that nothing changed. The provider has given a new token by then, which attenuo did not keep. The caller still has it and ends it at the provider.
  - Know that `ConnectionsDeletedInPart` can name no row. It then means that connections may be gone, and it gets a record too.
  - Answer `NotConfigured`, an outage of the keys and a withdrawn key apart. The first cannot happen on a server that started, because `[connect]` needs `[encryption]`.
  - Delete the row first and then ask the provider to revoke. To do that it takes the id from `connections_of_user` and reads the credential with `connection_by_id` before the delete. A credential that does not open does not stop the delete.
- **What PR 7b and PR 7c have to do.**
  - Read the row, refresh, then `replace_connection_credential` with the provider that gave the new token and the id and version that were read, and use the new access token only after `Done`. `Changed` and `Gone` mean that the new token was not stored. Then it reads again, and never writes the token over the newer row.
  - Know that `Changed` does not mean that there is a newer token. A step that seals rows again raises the version and leaves the token as it was. So after `Changed` it reads the row and compares its refresh token with the one it sent to the provider. If they are the same, nobody refreshed: it replaces with the version it just read, and only then drops the new token. If they differ, somebody else did, and it drops its own.
  - Ask `ready_to_store_connection` before each refresh, and refresh nothing when it fails: a provider that replaces the token at each use has ended the old one by the time the store refuses the new one. A crash or a takeover between the two is still possible, and the user then signs in again.
  - Mark a connection only with the version whose token the provider refused with `invalid_grant`, so that a late answer about an old token does not end a newer one.
  - Refuse to start with `[connect]` on a store whose tenant has no keys.
  - Drop the access tokens it keeps in memory when a tenant's keys are forgotten or withdrawn, and when a connection is deleted. The ids to drop are in the answer of each deletion and of a new sign-in, and in `ConnectionsDeletedInPart`. After any other error of a deletion it drops all that the call could have deleted. The store keeps no opened credential.
  - An error of a replace or a mark does not say that nothing was written, because the answer to its commit can be what was lost. Make the same call again, with the same version. It waits for that commit, and says `Changed` when it was made: the row then has the new token. A read alone does not wait, and can still answer the older one.
- **What PR 8a and PR 8b have to do.**
  - Offboarding deletes all of a user, not single ids (see the limits). It needs the issuer and the user key. It says `ConnectionsDeletedInPart` as not finished, and how many rows were left; an operator can delete those by id or by provider.
  - Deleting a provider's connections is a loop of steps, until `more` is false. Each step's rows are recorded before the next step, so a loop that stops half way leaves no row that went without a record. It can be started again.
  - To end the tokens at the tool too, it reads each connection by its id before it deletes it.
  - The list is in the order of the ids, so a sorted view sorts what it has read. Its cursor is a clear id and says nothing of a user.
  - The guide says what a restore of a backup means for connections. It does so since PR 5, for SQLite and Postgres.
- **What was tested.** 15 cases are in the conformance suite of every store. The first is of a store without keys, and the memory store, which never seals, runs only that one (`tests/conformance/cases/user_connections.rs`). 30 more run with test keys on SQLite and Postgres (`tests/conformance/sealing/connections.rs`). They stop a sign-in, a read, a list and a deletion at the moment another handle makes an index key. The checks and guards of the table are tried by direct SQL, on Postgres also as the runtime role (`tests/user_connections.rs`, `tests/postgres/user_connections.rs`). There the commits are also made to fail: on Postgres before the commit was made, after it, and with the warning that no standby has it, on SQLite before. On SQLite the sync of a commit is made to fail too, and a copy of the files is opened as the next process would (`tests/failed_sync.rs`). On Postgres a commit is also held up until its caller has given up. The import is tried in `tests/postgres/import_keys.rs`, and with a real key ring in `crates/attenuo-server/src/encryption/import_tests.rs`. The order of the list and its index are tried in a Postgres database whose collation compares digits as numbers. The server needs ICU for that, and without it this test is skipped. The migration runs from every earlier version on SQLite. On Postgres it runs from version 10 on, because the test hook cannot stop at an older one.
- Each mutation was made by hand, the tests run, and the change taken back. The tests that failed are in the conformance suite, or in the file that is named:

  | Mutation | Failed |
  |---|---|
  | The row id is left out of what a value is bound to | `a_value_opens_in_its_own_cell_only`, `an_older_value_of_the_same_connection_opens` |
  | The tenant is left out | `a_value_of_another_tenant_is_refused` (unit) and most sealing cases |
  | The column is left out | `a_value_moved_to_another_column_is_refused` (unit) |
  | The table is left out | `every_column_is_sealed_in_its_own_cell_and_reads_back` (unit), `a_value_opens_in_its_own_cell_only` |
  | The tag covers the user key and not the issuer | `the_tag_of_a_user_covers_the_issuer_and_the_key` (unit), `a_row_with_another_users_tag_is_refused`, `each_tenant_provider_and_user_is_its_own` |
  | A clear value is accepted | `a_connection_is_never_clear` (unit), `a_clear_value_is_never_read` |
  | The tag of a row is not compared with its user | `a_connection_is_never_clear` (unit), `a_row_with_another_users_tag_is_refused` |
  | A sign-in looks under the newest index key only | `a_user_is_found_under_every_index_key`, `two_sign_ins_at_the_same_time_leave_one` |
  | A read looks under the newest index key only | `a_user_is_found_under_every_index_key` |
  | A sign-in does not look at the keys again after its transaction, or deletes nothing then | `a_sign_in_under_a_new_key_during_another_leaves_the_later_one` |
  | It deletes newer rows too | `a_sign_in_under_a_new_key_after_another_leaves_the_later_one` |
  | A sign-in that cannot look again keeps its row | `a_sign_in_that_cannot_look_again_is_taken_back` |
  | A read looks once | `a_read_does_not_miss_a_sign_in_under_a_new_key` |
  | Deleting all of a user looks once | `a_sign_in_under_a_new_key_during_the_deletion_is_deleted` |
  | It is a success though an index key could not be used | `one_index_key_that_cannot_be_used_does_not_stop_the_deletion` |
  | Rows that do not open are deleted, or not counted | `connections_that_do_not_open_stay_and_are_counted` |
  | The memory store accepts a connection | `a_store_without_keys_keeps_none` |
  | The platform is accepted | `the_platform_and_unknown_forms_are_refused` |
  | Replace does not look at the version | `a_change_takes_the_version`, `of_two_changes_of_one_version_one_is_made` |
  | Replace goes by the id only | `each_tenant_provider_and_user_is_its_own` (SQLite). On Postgres row-level security still holds it, and `tests/tenant_sql.rs` fails |
  | Replace of a marked row | `nothing_is_changed_once_a_sign_in_is_needed` |
  | Read, list, delete by id or delete by provider does not name the tenant | `each_tenant_provider_and_user_is_its_own` (SQLite), `tests/tenant_sql.rs` (both) |
  | Deleting all of a user does not name the tenant | none at first, because a tag is made for one tenant. Now `a_tag_in_another_tenants_row_reaches_no_other_tenant` |
  | The rows opened one by one are those of every tenant | `one_index_key_that_cannot_be_used_does_not_stop_the_deletion` |
  | A sign-in deletes the user's rows at every provider | `each_tenant_provider_and_user_is_its_own` |
  | A sign-in keeps the old id | `a_sign_in_is_kept_and_read_back` |
  | Postgres: sign-ins take no lock | `the_writes_are_durable_and_sign_ins_take_their_turn` |
  | The list reads the length of the credential | none at first, because no answer shows it. Now `a_list_does_not_name_the_column_of_the_credential` |
  | `Debug` shows the token | `nothing_is_stored_or_said_in_clear` |
  | The guard lets the user or the version change (both databases) | `a_connection_changes_by_its_credential_and_version_only` |
  | The imports do not look at the table | `a_source_with_encryption_rows_is_refused`, `a_source_with_encryption_keys_is_refused` |
  | Postgres: the runtime role may insert every column | `the_runtime_role_writes_a_connection_and_not_whose_it_is`, `a_runtime_login_has_what_connections_need_and_no_more` |
  | A read does not compare the user in the row with the one asked for | `a_row_of_another_user_or_provider_is_refused_whatever_found_it` (unit, with a store that finds the wrong row) |
  | A user's own list does not, or does not open the user at all | the same, `a_row_with_another_users_tag_is_refused`, `a_list_opens_no_credential` |
  | That list takes the oldest row of a provider, or every row in the order it is found | `a_read_of_two_rows_takes_the_later_one` |
  | It looks once, or under the newest index key only | `a_read_does_not_miss_a_sign_in_under_a_new_key`, `a_user_is_found_under_every_index_key` |
  | It shows version 1 always | `a_users_own_list_has_each_provider_once` |
  | That list, the read by id or a step of a deletion does not name the tenant | `each_tenant_provider_and_user_is_its_own` or `a_tag_in_another_tenants_row_reaches_no_other_tenant` (SQLite), `tests/tenant_sql.rs` (both) |
  | A read by id compares the tag, so it needs the index keys | `one_index_key_that_cannot_be_used_fails_a_sign_in_and_a_read` |
  | A read by id asks the database for what is no id | none at first. SQLite finds nothing either, and Postgres refuses a zero byte with an error. Now `the_platform_and_unknown_forms_are_refused` |
  | Ready to store gets no key, or the keys of another tenant | `only_the_sealing_keys_are_got_ready_for_a_store_to_come` |
  | It begins no write transaction (SQLite) | none at first. Now `a_store_is_ready_when_a_write_can_begin` |
  | It reads behind the fence and does not write (Postgres) | none at first, because a read is refused too, with another error. Now `a_node_that_was_replaced_neither_writes_nor_reads_a_connection` compares the error |
  | A sign-in names nothing it replaced, or not what the second look deleted | `a_sign_in_is_kept_and_read_back`, `a_sign_in_under_a_new_key_during_another_leaves_the_later_one` |
  | A sign-in that fails after it replaced a row does not name it | `a_sign_in_that_cannot_look_again_is_taken_back` |
  | A deletion names a wrong state | `a_users_connections_are_deleted_at_every_provider`, `a_providers_connections_are_deleted_in_steps` |
  | The deletion of a user's names not all it deleted, or nothing when it fails | `connections_that_do_not_open_stay_and_are_counted`, `a_deletion_that_cannot_look_again_is_no_success` |
  | A step has no limit, takes 0 as one, or takes more than 500 | `a_providers_connections_are_deleted_in_steps`, `a_page_and_a_step_have_a_most` |
  | A step that is full says that nothing is left | `a_providers_connections_are_deleted_in_steps` |
  | Postgres: a step says so because another transaction deleted some of its rows first | `a_step_that_was_overtaken_does_not_say_that_nothing_is_left` |
  | A step takes rows of other providers | `a_providers_connections_are_deleted_in_steps` |
  | There is no index for the steps | `connections_are_found_by_an_index` |
  | The same token once more is no change and keeps the version | `a_change_takes_the_version` |
  | The list shows a key that the key service refuses as one that is out, or the other way round | `a_list_shows_a_connection_whose_user_does_not_open` |
  | The provider in `user_info` is not compared with the row's | `a_connection_opens_for_its_own_provider_only` (unit), `a_row_of_one_provider_is_none_of_another`, `a_row_the_runtime_role_stores_under_another_provider_does_not_open` |
  | The provider in `credential` is not | `a_connection_opens_for_its_own_provider_only` (unit). Through the store the check of `user_info` refuses the row first |
  | Neither is | all three |
  | A read does not compare the provider with the one asked for | `a_row_of_another_user_or_provider_is_refused_whatever_found_it` (unit, with a store that finds the wrong row) |
  | The provider is not sealed | every case that reads a connection back |
  | Replace takes a row of another provider, or answers `Changed` for it | `a_change_takes_the_version`, `a_row_of_one_provider_is_none_of_another` |
  | Replace takes a provider's name that is none | `the_platform_and_unknown_forms_are_refused` |
  | An error of a commit means that nothing was deleted (for all, for a step of a provider's, or for all of a user) | `an_error_of_a_commit_does_not_say_that_nothing_was_written`, `an_answer_to_a_commit_that_does_not_arrive_is_no_no` |
  | It means that rows may be gone though the transaction deleted none | the second of these |
  | A node that was fenced before its commit says that rows may be gone | `a_failed_commit_may_stand_and_a_fenced_one_does_not` (unit) |
  | A sign-in whose commit got no answer keeps its row | `an_answer_to_a_commit_that_does_not_arrive_is_no_no` |
  | It does not name what it replaced though its row was there, or names it though the row was not | the same |
  | The rows opened one by one are those of the first page only, or the pages do not go on, or the count begins again at each | `a_users_connections_are_looked_for_page_by_page` |
  | The error is that of the first row that stays, or of the last, and not of one that may open later | the same |
  | The rows are read from position 0 on | `a_row_before_the_first_place_is_looked_at` |
  | The table takes a position below 1 | `every_check_of_a_row_holds`, `every_check_of_a_connection_holds` |
  | A list gives more than 500 rows in one call, or at most 499 | `a_page_and_a_step_have_a_most` |
  | A list names the column of the credential | `a_list_does_not_name_the_column_of_the_credential` |
  | The data of a credential may be nested deeper, or arrays do not count | `a_credential_has_its_limits_and_shows_nothing` |
  | Postgres: `id` has the collation of the database | none at first, because an index of that collation serves the list too. Now `the_list_goes_by_an_index_whatever_the_collation` compares the order |
  | Postgres: a deletion does not wait for the sign-ins of its tenant (one line for each of the three) | `a_deletion_waits_for_the_commit_of_a_sign_in_that_gave_up`, `the_writes_are_durable_and_sign_ins_take_their_turn` |
  | Postgres: the pages of a list, or the rows opened one by one, are read without the fence | `a_node_that_was_replaced_neither_writes_nor_reads_a_connection`, `a_node_that_is_replaced_during_a_deletion_does_not_say_that_nothing_is_left` |
  | A commit that no standby has counts as one that wrote nothing | `an_answer_to_a_commit_that_does_not_arrive_is_no_no` |
  | A sign-in that could not take its row back logs nothing, or does not say that rows may be gone | `a_deletion_waits_for_the_commit_of_a_sign_in_that_gave_up` |
  | A read, the own list or the rows opened one by one compare the user key and not the issuer | `a_row_of_another_user_or_provider_is_refused_whatever_found_it` (unit), `a_row_with_another_users_tag_is_refused`, `one_user_key_at_two_issuers_is_two_users` |
  | The newest row is the one with the latest time | `a_read_of_two_rows_takes_the_later_one` |
  | Ready to store asks the store before the keys | `the_store_is_asked_after_the_keys_whether_it_is_ready` (unit) |
  | SQLite: a write is not synced, or does not wait for the write gate | `every_write_is_synced`, `every_write_waits_for_the_gate` (unit) |
  | SQLite: a deletion that finds nothing writes nothing (one line for each of the three), or only the value that is there, or nothing in a file that never had a connection | `what_a_deletion_did_not_find_is_not_in_the_file_either` |
  | The provider is compared without case | `a_row_of_one_provider_is_none_of_another` |
  | A list with no usable key logs nothing | `a_list_shows_a_connection_whose_user_does_not_open` |
  | Replace or mark asks the database for what is no id | `the_platform_and_unknown_forms_are_refused` (Postgres) |
  | A tenant without keys counts as one whose key cannot be used | `a_tenant_without_keys_has_no_unusable_key` (unit) |
  | The import with keys leaves the table out | `no_table_with_sealed_values_is_passed_over` (unit) and most cases of `tests/postgres/import_keys.rs` |
  | It does not move the count of the positions on, or only to the last row it copied, or does so in a dry run | `the_keys_of_every_tenant_go_over_with_the_chains`, `the_connections_of_users_are_checked_before_a_write` |
  | It leaves the guard on for the copy, or does not check a form, a length or two rows of one key | the same two |
  | The first start on a restored backup leaves the rows, or those of one tenant, or those that need a sign-in; or it reports none | `a_marked_file_loses_the_access_of_every_tenant_once` (unit) and two more |
  | It deletes them again at a later start, or when an operator kept the access | the same one, `the_command_sets_and_changes_the_mark` (unit) |
  | It deletes them in a transaction of its own | `an_ending_that_fails_ends_nothing` (unit) |
  | It starts the count of the positions anew | `a_marked_file_loses_the_access_of_every_tenant_once` (unit) |
  | A mark from before the table does not read | `an_ending_that_does_not_name_the_connections_is_read` (unit) |

### PR 6 and PR 7. The user signs in, and the login is used

They are cut into eight parts, and PR 8a comes before the last of them. The decisions and their reasons are in [ADR-0046 section 8](../decisions/0046-per-user-upstream-credentials.md#8-the-second-step-the-user-signs-in-once). The entries below hold the details of the build. Until PR 7c every setting of the second step is refused at start, and the pages are mounted by tests only.

### PR 6a. The shared sign-in code. Security-marked.

- **Scope.** A move with no new behaviour, from `console_oidc/mod.rs` to `crates/attenuo-server/src/oidc_client/`: random values, reading and building a cookie, the values derived from the login secret (the caller gives the labels), discovery with its checks, the authorization URL, redeeming a code, and the bounded log lines. The refusals and their codes stay with the console.
- **Tests.** The console sign-in suite. A fixed input and output for the values that the console derives, so that a sign-in under way survives an update of the server. A cookie that is there twice is refused.
- **Mutations.** Another label. A cookie that is there twice is accepted. A discovery document of another issuer is accepted.
- **Must not break.** The console sign-in suite, with no edits.
- **As built (2026-12-25).** `oidc_client/mod.rs` has `OidcClient`, one client at one provider: its issuer, client id, secret, redirect address, scopes, HTTP client and discovery document. It has the discovery, the authorization URL and the redemption of a code. Its fields are private to the module and `OidcClient::new` takes them, so no other module reads the secret from it. The random values, `derived_value` and the cookie functions are free functions beside it.
  - The caller gives the HTTP client, the labels, the names of the cookies and their `SameSite`, the parameters that come after the usual ones in the authorization URL (`prompt`, `max_age`, `acr_values`), the words each log line begins with, and the bound on the lines. So two callers do not take lines from each other's bound.
  - A failure is a `ProviderFault`, `Unavailable` or `CodeRefused`, which the console turns into its own refusal.
  - The client secret file, the check of the ID token and `derived`, with the console's labels, stay with the console.
  - The log lines keep the target `attenuo_server::console_oidc`, which operators filter on. PR 6d decides on the target for the lines of the pages.
  - Tests: `oidc_client/client_tests.rs`. The three mutations fail there, and the last two in the console's own suite too.
- **After.** Nothing.

### PR 6b. The settings. Security-marked.

- **Scope.** `config/connect.rs` (`[connect]`, `[[connect.sign_in]]`), `config/upstream_providers.rs` (`[[upstream_providers]]`), and `kind = "user_connection"` with `provider`, for the server's own file and a tenant's. All start checks, the digests that nodes compare, and the configuration reference. Still refused at start. The checks:
  - Names follow the rule of the brokers. No two providers have the same one, and no two `[[connect.sign_in]]` entries: each of these needs a `name`, which is part of its redirect address. At most 32 providers.
  - Every URL is `https://` or on loopback, with no user information and no fragment. `public_url` is set.
  - Secret files follow the rules of ADR-0030, and a tenant's come from its own directory.
  - `extra_authorize_params` sets none of `client_id`, `redirect_uri`, `response_type`, `response_mode`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`, `code_verifier`, `client_secret`, `user_scope`, `resource`, `iss`, `request`, `request_uri` and `login_hint`.
  - No `client_id` is the `[issuer] audience`. That of a `[[connect.sign_in]]` entry is no agent's id and is not in `[[idps]] client_ids`.
  - Each `idp` is the issuer of an `[[idps]]` entry and of no `[[wag_issuers]]` entry. With `[dev] allow_root_mint = true` the kind is refused.
  - The scopes of a sign-in hold `openid`, and `profile` when that provider's `user_key_claim` is `oid`.
  - `[encryption]` is on, and for a tenant its own keys.
  - An upstream with this kind needs `[connect]`. Upstreams that share a provider have URLs of one origin.
  - Three things are a warning: a provider that no upstream uses, which the pages do not offer; a provider without `issuer`; and two providers with the same `token_url` and `client_id` whose upstreams have two origins.
  - `max_connection_days` is 1 to 3650, 180 by default. The settings keep apart whether the file has a value.
- **Tests.** Each rule refused alone, in both kinds of file, with a message that names the key and never a secret. Each warning alone, and none for a file without its cause. A file without the new sections gives the same digests as before.
- **Mutations.** Two sign-in entries with one name are accepted. `extra_authorize_params` may set `redirect_uri`, or `user_scope`. The page may have an agent's `client_id`. No `[encryption]` is accepted. The issuer of a workload is accepted. Two hosts for one provider are accepted. `oid` without `profile` is accepted.
- **Must not break.** `[[token_brokers]]` and its checks. The digests of a cluster that has none of the new sections.
- **After.** Nothing.
- **As built (2026-12-25).** `config/connect.rs` and `config/upstream_providers.rs`, with the rules that brokers have too in `config/token_brokers.rs`. `Config::refuse_user_connections_at_start` (`state.rs`) checks everything and then refuses, whatever the settings hold, before the refusal of `[encryption]` and before a store is opened. A tenant's file goes through the same checks and is then refused. Nothing reads the settings at run time.

  What differs from the plan, or was left open by it or the ADR:
  - **The registration of the page.** The user of the page can be the user of a run begun with an ID-JAG only when the page's client is the one the provider knows attenuo by: the registration of attenuo itself at the company's provider, to which the provider issues ID-JAGs. Their `aud` is attenuo's issuer, `[issuer] issuer` or `<public_url>/t/<tenant>`. No agent uses it. Its client id is what the provider gave it. It can be attenuo's issuer by name, and for a tenant that is the audience of its tokens too. So the page's `client_id` may be attenuo's own issuer, byte for byte, although no other `client_id` is a token audience. The checks against `[[agents]]` and `client_ids` have no exception. `the_providers_own_registration_of_attenuo_is_accepted` shows that none of the checks turns that client away. The [configuration reference](../reference/config.md#which-client-the-pages-use) says which registration to use.
  - No `client_id` is an MCP endpoint or a tenant's URL either, as for brokers.
  - `[connect]` has `enabled`, `false` by default. `public_url`, a sign-in entry and the encryption keys are needed only when it is `true`, and an upstream with the kind needs it to be `true`. At most 32 sign-in entries.
  - `public_url` must be `https://` or on loopback also with `[server] allow_insecure_http = true`.
  - No setting gives a tenant encryption keys of its own yet, so a tenant's file with `enabled = true` is refused with that reason. The platform's keys do not count. With tenancy on, a server whose own file has the settings does not start, and a tenant whose file has them is not served while the others are.
  - `kind` is `oauth` when it is not set. `authorize_url` and `token_url` are for `oauth` and needed there. `github` and `slack` know their addresses, and only `github` takes `base_url`, for a host with data residency or a GitHub Enterprise Server. `client_auth` and `revoke_url` are for `oauth` only.
  - `base_url` is a bare origin: nothing stands behind scheme, host and port but one `/`, looked for in the text, because a URL parser reads `\` as `/` and resolves `..`. `UpstreamProvider::github_origin` gives the origin as the parser reads it, and every address at GitHub is built from that.
  - `UpstreamProvider::github_api` gives where the API begins: `https://api.github.com` for `github.com`, `https://api.<name>.ghe.com` for `https://<name>.ghe.com` ([GitHub](https://docs.github.com/en/enterprise-cloud@latest/rest/meta/meta), read on 2026-12-25), and `/api/v3` on the same host for an Enterprise Server ([GitHub](https://docs.github.com/en/enterprise-server@3.22/rest/apps/oauth-applications), read on 2026-12-25). A `base_url` of `https://github.com` means the same as none.
  - `pkce` keeps apart whether the file has a value. `UpstreamProvider::sends_pkce` gives what is done: without a value `oauth` and `github` send a challenge and `slack` does not. Slack's page ([read on 2026-12-25](https://docs.slack.dev/authentication/using-pkce)) says that an app that turns PKCE on becomes a public client, that this cannot be taken back without Slack's support, that all refresh tokens then end after 30 days, and that the client leaves out `client_secret` when it sends the code. It does not say what happens to a challenge from an app without PKCE, but the [method's errors](https://docs.slack.dev/reference/methods/oauth.v2.access/) have `pkce_not_allowed`.
  - `UpstreamProvider::known_issuer` gives what an `iss` has to be equal to: `issuer`, or without it `https://github.com/login/oauth` for `github` at `github.com`. [GitHub's page](https://docs.github.com/en/apps/github-authentication-discovery-endpoints) (read on 2026-12-25) names that issuer, calls the documents a preview, and says that those of other hosts may hold wrong values. So none is made for data residency and Enterprise Server. The page says nothing of an `iss` in an answer, so it is not required. `iss_required` can be set where an issuer is known.
  - `authorize_url` has no query, `issuer` has none, `iss_required` needs `issuer`, and a scope at Slack has no comma. `extra_authorize_params` has at most 16 names of letters, digits, `-` and `_`, compared without regard to letter case, and no `prompt` at GitHub, which attenuo sets. Two names that differ in letter case only are refused.
  - A fourth warning, for `pkce = false` in the file, as the ADR asks. A Slack entry without a value has none.
  - The page's `client_id` is compared with every place where the file names an agent: `[[agents]]`, `[[idps]] client_ids` (the agent and its client), `agent` and `may_act` of `[[root_grants]]`, and the targets of `[[actor_trust]] subject_to_agent`. A `subject_prefix` of `[[wag_issuers]]` is not compared: no agent under it signs in with an ID token, since neither an `[[agents]]` entry nor an actor token can name one.
  - The page's `client_id` is not the `audience` of an `[[actor_trust]]` entry with the same issuer, also when it is attenuo's own issuer. The two values are compared byte for byte, as the check of an actor token does.
  - No two sign-in entries have the same `idp` and `client_id`.
  - At most 128 upstreams of a file have `kind = "user_connection"`, as for `user_exchange`. Each kind is counted alone.
  - A tenant's egress rule is asked about each address the server itself calls: `token_url`, `revoke_url`, `base_url`, the known hosts of `github` and `slack`, and the issuer of a sign-in entry, whose discovery document is read there also when the `[[idps]]` entry has a `jwks_url`. It is not asked about `authorize_url`, which only the browser opens. The `token_endpoint` in the discovery document of a sign-in is not known at the load, so its host is asked about at the connection only (PR 6d).
  - No key of `[connect]` can be set from an environment override.
  - The digest `config` of a cluster's nodes (`config/start_digest.rs`) has each key of the sections, as it has those of `[[token_brokers]]`. A `max_connection_days` that has the default and one that is not in the file are two digests. Of `extra_authorize_params` it has the names and not the values, which no message shows either, and of the files only that `ca_pem_path` is set.

  For the later parts:
  - The client secrets are read, checked and dropped. PR 6d and 7c need a function that returns them, as `BrokerSecrets` does, for a tenant from the bytes that were checked.
  - PR 6c: with `pkce = true` at Slack the client does not send `client_secret` with the code, as Slack's page says.
  - PR 7c: `POST /admin/agents/reload` can bring an agent whose id is the page's `client_id`. That check reads no `[connect]`, so it has to be made there too.
  - PR 7c: a policy reload of a tenant logs the warnings about providers (`log_provider_warnings`). No tenant with the settings can be in force, so no test runs that line yet.
  - `path_fields` in `tenancy/spec.rs` has the three new paths. `client_secret_path` of a sign-in entry and of a provider are marked as secret there, so their SHA-256 is not shown. `ca_pem_path` is not a secret.

  Each mutation was run against the tests of the settings, and each made the tests named here fail. A line with several has each of them alone. No mutation survived.

  | Mutation | Failing tests |
  |---|---|
  | two sign-in entries with one name are accepted; the same for two providers | `names_and_numbers_of_entries_are_checked` |
  | an entry may have a name with other characters (both sections); 33 entries are accepted (both); any `max_connection_days` is accepted; `[connect]` needs no sign-in entry | `names_and_numbers_of_entries_are_checked` |
  | `extra_authorize_params` may set `redirect_uri`; `user_scope`; a name in other letter case; more than 16 | `extra_parameters_are_none_of_attenuos_own` |
  | the page may have an agent's id as its `client_id` | `a_client_id_is_no_name_of_attenuo_and_the_pages_have_no_agents` |
  | the page may have a client of `[[idps]] client_ids` | the same, `the_providers_own_registration_of_attenuo_is_accepted` |
  | the page may have the id of an agent in `client_ids`; of the `agent` of a root grant; of one in `may_act`; of a target in `subject_to_agent` | `the_pages_have_the_id_of_no_agent_that_the_file_names` |
  | the page may have the `audience` of an `[[actor_trust]]` entry; the issuer of that entry is not looked at | `the_pages_client_is_no_audience_of_actor_tokens` |
  | two sign-in entries have one `idp` and `client_id`; only `client_id` is compared; the rules of the entries are left out with `enabled = false`; 129 upstreams are accepted | `names_and_numbers_of_entries_are_checked` |
  | two parameters that differ in letter case only are accepted | `extra_parameters_are_none_of_attenuos_own` |
  | `prompt` at GitHub is compared with letter case; `base_url` may have `\`, or `..`; `iss_required` does not know GitHub's issuer | `github_and_slack_have_the_addresses_of_their_kind` |
  | `github.com` in `base_url` has its API on the same host; a host under `ghe.com` has; any name that ends in `ghe.com` counts as one; `base_url` is used as it is written; every GitHub has the issuer of `github.com`, or none has | `each_github_has_its_own_api_and_github_com_its_issuer` |
  | the egress rule is not asked about the API of a `base_url` | the same, `a_tenants_settings_stay_within_its_bounds` |
  | Slack gets a challenge without a value; a file without `pkce` counts as one with `true` | `pkce_without_a_value_is_up_to_the_kind` |
  | an entry at `github.com` without `issuer` has a warning; a Slack entry without `pkce` has one | `each_warning_is_there_for_its_cause_alone` |
  | `Debug` shows `provider`, or `broker`, as it is | `a_secret_in_the_wrong_place_is_not_shown` |
  | a start with tenancy on does not refuse the settings in the server's file; a tenant's load does not | `beside_tenancy_the_settings_are_refused_for_the_server_and_for_each_tenant` |
  | the page's `client_id`, or a provider's, may be `[issuer] audience` | the same two |
  | the page's `client_id` may not be attenuo's issuer; it may be another spelling of it; the platform's issuer stands for a tenant's | `the_providers_own_registration_of_attenuo_is_accepted` |
  | no `[encryption]` is accepted; the platform's counts for a tenant | `the_pages_need_encryption` |
  | the issuer of a workload is accepted; only the same spelling of it is refused | `the_provider_of_a_sign_in_is_one_of_people` |
  | `oid` without `profile` is accepted; no `openid`; `user_key_claim = "oid"` without `oid` in `attribute_claims` | `the_provider_of_a_sign_in_is_one_of_people` |
  | two hosts for one provider are accepted; the port and the scheme are not compared | `upstreams_that_share_a_provider_have_one_origin` |
  | `http://` to any host is accepted; user info; a fragment; a path that begins with two slashes | `every_address_is_checked`, `the_pages_need_a_public_url_of_their_own_kind` |
  | a query is accepted in `public_url` | `the_pages_need_a_public_url_of_their_own_kind` |
  | a query is accepted in `authorize_url`; in `issuer`; `iss_required` without `issuer`; user info in `resource` | `every_address_is_checked` |
  | a key of one kind of provider is accepted with another (`authorize_url` and `token_url`, `client_auth`, `base_url`); an `oauth` entry without its addresses; a `base_url` with a path; `prompt` at GitHub; a scope with a comma at Slack | `github_and_slack_have_the_addresses_of_their_kind` |
  | `[dev] allow_root_mint` is accepted; no `[connect]`; `enabled = false`; `secret_path` and the other keys of a shared secret; `provider` with another kind; any URL of the upstream | `an_upstream_with_a_connection_is_checked` |
  | the secret file of a sign-in entry is not read; that of a provider | `the_files_are_checked` |
  | a start does not refuse the settings; a tenant's load does not | `a_file_that_passes_every_check_is_refused_as_not_available_yet` |
  | one of the four warnings is left out; the first is logged always; the last without regard to the client, to one origin, or to an entry with no upstream | `each_warning_is_there_for_its_cause_alone` |
  | a quiet check logs warnings | `a_quiet_check_logs_no_warning` |
  | the egress rule is not asked about `revoke_url`, `base_url` or a sign-in's discovery document; one of the three paths is not a path of the tenant; a tenant without the sections has the platform's | `a_tenants_settings_stay_within_its_bounds` |
  | one of the two `client_secret_path` is marked as no secret | `the_fields_that_name_a_secret_are_these` |
  | a file without `max_connection_days` counts as one with 180 | `whether_the_file_has_a_number_of_days_is_kept` |
  | an absent `[connect]` is part of the serialized config | `the_digests_know_the_new_sections_only_when_they_are_there` |
  | `[connect]` can be set from the environment | `connect_keys_are_refused_even_when_the_file_has_the_section` |
  | `Debug` shows the values of `extra_authorize_params`; a URL as it is | `a_secret_in_the_wrong_place_is_not_shown` |

### PR 6c. The client of a tool. Security-marked.

- **Scope.** `upstream_provider/{mod,oauth,github,slack}.rs`: the authorization URL, redeeming a code, refresh and revoke, and reading each answer and error. The first commit moves the HTTP parts that the brokers need too out of `user_exchange/broker.rs` into `token_endpoint.rs`. The fetch rules are those of the brokers: no redirects, bounded answers, the tenant's egress rule before each connection, 10 seconds for a request.
  - `github` always asks for `offline_access`, reads `bad_refresh_token` as a refused login, and ends one token with GitHub's own call and not with RFC 7009. It ends that token and not the user's whole grant, because another tenant may use the same App. The call takes an access token. Without one, a refresh is made first and the access token it gives is ended. `github` also sends `prompt=select_account`.
  - `slack` sends `user_scope`, reads the user's token inside `authed_user` at the sign-in and at the top at a refresh, and refuses a token that is not of type `user`.
  - An answer to a code gives the name of the account or the workspace when there is one (`team.name` at Slack), at most 200 characters and without control or invisible formatting characters. It is text from outside: every page, record and log line escapes it.
  - An answer to a refresh with no new refresh token keeps the old one (RFC 6749 section 6).
- **Before it is built,** someone reads the published pages that could not be opened for the ADR: Atlassian's and Slack's on refresh, GitHub's on whether a refresh token ends with its access token, Google's for web servers, and OpenID Connect Discovery for `subject_types_supported`.
- **Tests.** A fake tool of each kind. Answers that are too large, redirects, a `200` with an error in it, no refresh token, a token that never ends with and without `allow_non_expiring`, another token type. GitHub's address has `prompt=select_account`. Ending a login at GitHub with an access token and with a refresh token only. A name of an account that is too long or full of HTML. The secret and the tokens searched for in the log.
- **Mutations.** Follow a redirect. Read `5xx` as a refused login. Read Slack's token from the wrong level. Keep the old refresh token when a new one came. Put the client secret in a log line. Skip the egress rule. Send GitHub's call a refresh token.
- **Must not break.** The brokers' suite, message for message.
- **After.** PR 6b, for the types.
- **What the published pages say (read on 2026-12-25).** GitHub's were read in the source of its documentation. Of the others a summary of each page was read, not the full text, because their hosts could not be opened from the build machine. Nothing was tried at a real tool.
  - **Slack.** With [token rotation](https://docs.slack.dev/authentication/using-token-rotation) an access token lives 43,200 seconds. A refresh token works once, and the used one is revoked "after a short grace period". A refresh does not end the older access token at once, and of more than two the oldest is revoked. The answer to a refresh has the user's token at its top, with `token_type` `user`. [`oauth.v2.access`](https://docs.slack.dev/reference/methods/oauth.v2.access.md) recommends HTTP Basic, has the user's token in `authed_user`, answers a refusal with `ok: false`, and has the codes that `slack.rs` lists. [With PKCE](https://docs.slack.dev/authentication/using-pkce) an app is a public client: it leaves out `client_secret` for a code, the example of a refresh has none either, and every refresh token ends after 30 days. [`oauth.v2.user.access`](https://docs.slack.dev/reference/methods/oauth.v2.user.access.md) exists and gives the user's token at the top. It is not used: the page of `oauth.v2.access` has an error for a flow that began at another address (`oauth_authorization_url_mismatch`). [`auth.revoke`](https://docs.slack.dev/reference/methods/auth.revoke) ends the token it is called with and says nothing about refresh tokens.
  - **GitHub.** A [refresh](https://github.com/github/docs/blob/main/content/apps/creating-github-apps/authenticating-with-a-github-app/refreshing-user-access-tokens.md) ends the used refresh token and the older access token. A new pair lives 8 hours and 6 months (`refresh_token_expires_in`). `scope` is always empty for a GitHub App. [Refusals](https://github.com/github/docs/blob/main/content/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app.md) have codes of GitHub's own. [The call that ends one token](https://docs.github.com/en/rest/apps/oauth-applications) takes an access token of a GitHub App or an OAuth App, with Basic authentication, and answers 204. No page says whether the refresh token ends with it. Another call, [`POST /credentials/revoke`](https://docs.github.com/en/rest/credentials/revoke), does take refresh tokens of GitHub Apps. It is meant for tokens found in public, takes no authentication, tells the owner of the token, answers 202 without saying what was ended, and is documented for `github.com` only. The client does not use it.
  - **Atlassian.** Its [refresh tokens](https://developer.atlassian.com/cloud/oauth/getting-started/refresh-tokens) rotate: each use gives a new one and disables the old one. A refused one is `403` with `invalid_grant`. The example of an answer has no `token_type`, and the page names no address that ends a login. So the kind `oauth` fits it.
  - **Google.** For [web servers](https://developers.google.com/identity/protocols/oauth2/web-server), a refresh token comes with `access_type=offline` only, and again with `prompt=consent`. The answer to a refresh has none, so the old one stays. The number of refresh tokens for one user and client is limited, and the oldest stop working. The revoke address takes either token, ends the refresh token with the access token, and answers 400 for an error.
  - **Standards.** [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html) section 2.4: `iss` is compared as a plain string, also in an error. [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009.html): 200 also for a token that the server does not know, after 503 the token still exists, and one token may end the whole grant. [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749.html) sections 4.1.2 and 6: a code is used once, and a new refresh token replaces the old. [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html): a verifier has 43 to 128 characters. [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html): `resource` goes with the sign-in, the code and the refresh. [OpenID Connect Discovery](https://openid.net/specs/openid-connect-discovery-1_0-final.html): `subject_types_supported` is required, and nothing says which type a client gets when both are listed.
- **As built (2026-12-25).** `token_endpoint.rs` has what the client of a broker and that of a tool share. `upstream_provider/` has `ProviderClient`, with `authorization_url`, `check_iss`, `redeem`, `refresh` and `end_login`. No part of the server calls it. It is a public module of the crate, as `cloud` and `encryption` were before they were used, so no lint has an exception for it.

  What a caller needs to know:
  - **`AskError`** is a closed list, and holds no text from outside:

    | Value | When | May the token have been used |
    |---|---|---|
    | `Refused` | the codes that refuse a code or a login for good | no, and it is of no use any more |
    | `NotAccepted` | another error code, or a `4xx` without one | no |
    | `Unreadable` | a redirect, an answer that breaks a rule, or a `200` with a token beside an error code | yes |
    | `Busy` | `5xx`, `429`, `408`, or a code that says so (`temporarily_unavailable`, Slack's `ratelimited`) | yes |
    | `NoConnection` | nothing was sent, also because the egress rule refused | no |
    | `NoAnswer` | no answer in 10 seconds, or the connection closed without one or in the middle of a `200` | yes |

  - An `error` counts with status 200 too, for every kind. With a token beside it, the answer cannot be read, since the tool may have used up the refresh token.
  - Nothing is sent twice. The connection is not kept, and the HTTP library's own retry is off. What a caller may call again is in the documentation of each method.
  - `Refreshed::new_refresh_token` is `None` when the tool gave none or the same one again. The caller goes on with the old one.
  - A login without a refresh token comes back as `RedeemError::NotKept`, with the token to end it with: `EndsSoon` with an `expires_in`, `NeverEnds` without one and without `allow_non_expiring`. An answer that breaks a rule gives no token at all, so there is nothing to end such a login with.
  - `end_login` says what the tool ended: the login, or an access token of it (`github` and `slack`). In the second case it is not known whether the refresh token ended too. With a refresh token only, both kinds are asked for an access token first, which uses up the stored one. When the tool refuses the stored one, the answer is `Ended::NotKnown`: the login has ended, or it goes on with a token from an answer that was lost. When the refresh works and the end after it does not, the error is `EndError::AfterRefresh`. `EndError::Failed` can also mean that the stored token is used up: when no answer came to the refresh, or none that can be read, `may_have_been_used` says yes. The page treats all of these as an access token that ended: it says where the user can end the login.
  - GitHub's `unverified_user_email` refuses a code for good, and does not end a login at a refresh.
  - Digits between quotes count as a number of seconds, up to 10 of them.
  - An answer without `token_type` counts as `Bearer` at `oauth` and `github`, because of Atlassian's example. Slack's has to say `user`. Any other type is refused.
  - An `expires_in` below 30 seconds is not refused, as that of a broker is: the refresh token that came with it would be lost.
  - With `pkce = true` at Slack no `client_secret` is sent, for a code and for a refresh. `invalid_auth` does not end a login there: Slack gives it for an address that is not allowed too.
  - The scopes of an answer are kept to be shown. What cannot be a scope is left out, and so is what goes past 4,096 characters.
  - The name of the account is `team.name` at Slack, or `enterprise.name` for an app of a whole organization. The other kinds give none.
  - The digest of the settings, the look whether this node leads, and the 64 requests at one tool belong to PR 7b, which has to do them right before the call. A call that has to be finished belongs in a task of its own: when its future is dropped, the answer is lost.
  - The function that returns the client secrets of the entries is not here. The part that makes the clients for the server needs it (PR 7c, or PR 6d for the sign-in entries).

  Each mutation was switched on alone in one test binary, with the tests of `upstream_provider`, and each made the tests named here fail. A line with several has each of them alone.

  | Mutation | Failing tests |
  |---|---|
  | a redirect is followed; `5xx` is not looked at; `Retry-After` is left out | `a_redirect_and_another_status_are_no_answer`, `a_login_is_ended_as_rfc_7009_has_it` |
  | `5xx` is read as a refused login | the same two, `an_error_code_means_what_it_means_at_its_kind`, `a_login_at_slack_is_ended_with_an_access_token` |
  | Slack's token is read from the top at a sign-in; from `authed_user` at a refresh; `ok` is not read; a token of any type is taken | `slacks_tokens_are_read_from_their_level_and_are_a_users` |
  | the old refresh token is kept when a new one came; the same token counts as a new one | `a_refresh_tells_a_new_refresh_token_from_none` |
  | the client secret is in a log line; the answer is; `Debug` of a secret shows it; a description that repeats the client secret, a token, or a part of one is shown | `no_secret_reaches_the_log_or_a_debug_output` |
  | the egress rule is not part of the client; it is not asked before the request | `a_tenants_client_keeps_to_its_egress_rule` |
  | GitHub's call gets the refresh token; 404 counts as ended; a login that is refused at the refresh before the end is an error, or counts as ended | `a_login_at_github_is_ended_with_an_access_token` |
  | the whole grant is ended at GitHub | the same, `each_kind_has_the_addresses_of_its_tool` |
  | a refresh whose answer was lost is sent again | `a_lost_answer_is_not_asked_for_again`, `a_tool_that_hangs_is_waited_for_ten_seconds` |
  | a lost answer says that the token was not used | `a_failure_says_whether_the_token_may_have_been_used`, `a_lost_answer_is_not_asked_for_again` |
  | a request has 30 seconds | `a_tool_that_hangs_is_waited_for_ten_seconds` |
  | no challenge is sent; the verifier itself is; PKCE is used although it is off; Slack gets `scope`; GitHub is not asked for `offline_access`, or for its account picker | `the_address_of_a_sign_in_has_the_parameters_of_its_kind_and_no_others` |
  | no verifier is sent; Slack gets a secret with PKCE; no `resource` at a refresh; no `User-Agent` | `a_request_has_the_fields_of_its_kind_and_no_others` |
  | an `error` with status 200 is passed over; `invalid_client` ends a login; Slack's `invalid_auth` does; GitHub's `bad_refresh_token` does not; `temporarily_unavailable` is a refusal; a `4xx` without a code is an answer that cannot be read | `an_error_code_means_what_it_means_at_its_kind` |
  | a login that ends soon is kept; one that never ends without `allow_non_expiring`; none that never ends | `a_login_without_a_refresh_token_is_kept_only_when_it_never_ends_and_may` |
  | any `token_type` counts as `Bearer`; an answer needs one; a refresh token may have any character; a time has no upper limit | `an_answer_is_read_strictly_and_the_log_names_the_rule` |
  | the kind of the token to end is wrong; the access token is ended in place of the refresh token; a token the tool does not know is an error; an `error` with status 200 is not looked at | `a_login_is_ended_as_rfc_7009_has_it` |
  | `revoked` is not read; an access token past its time counts as an ended login | `a_login_at_slack_is_ended_with_an_access_token` |
  | `iss` is compared without its last slash; it is accepted without an issuer; a required one may be missing | `the_iss_of_an_answer_is_the_issuer_of_the_entry` |
  | the name of an account is not cut; it keeps hidden characters; the organization comes before the workspace | `the_name_of_an_account_is_cut_and_has_no_hidden_character` |
  | text that is no scope is kept; the scopes asked for are not given when the tool names none | `the_scopes_are_those_that_the_tool_names` |
  | `http://` to any host is accepted; the API of a host with data residency is on the host itself | `each_kind_has_the_addresses_of_its_tool` |
  | all requests and failures share one limit of log lines | `a_refusal_is_logged_with_its_code_and_once_a_minute` |
  | a `200` that is cut off is an answer that cannot be read | `a_lost_answer_is_not_asked_for_again` |
  | an end that fails after its refresh is a plain failure | `an_end_that_fails_after_its_refresh_says_that_the_token_is_used_up` |
  | `unverified_user_email` ends a login | `an_address_that_is_not_verified_at_github_ends_no_login` |
  | a token beside an error is passed over | `a_token_beside_an_error_is_no_refusal` |
  | `null` is a value of the wrong type | `a_member_that_is_null_is_missing`, `the_name_of_an_account_is_cut_and_has_no_hidden_character` |
  | the CAs of the entry are left out at both addresses; at `revoke_url` alone | `the_ca_of_the_entry_is_accepted_at_both_addresses` |
  | a header with a credential is not marked | `the_credential_in_a_header_is_marked_sensitive` |
  | `408` is a refusal | `a_redirect_and_another_status_are_no_answer` |
  | a name that is cut after a space keeps it | `the_name_of_an_account_is_cut_and_has_no_hidden_character` |
  | digits between quotes are refused; a text of any length is a number | `an_answer_is_read_strictly_and_the_log_names_the_rule` |

  Two made no test of `upstream_provider` fail. An answer without `Content-Length` that is too large is read whole: the function is shared, and `an_answer_that_is_too_large_is_not_read` of the brokers' suite fails. The library's own retry is on: it acts on HTTP/2 only, which the build does not have, so the behaviour is the same. The setting is there for the day HTTP/2 is turned on.

### PR 6d. The pages and the sign-in on them. Security-marked.

- **Scope.** `connect/{mod,pages,sessions,signed_in}.rs`: `GET /connect` (the tools and their state, or the choice of a sign-in), `GET /connect/sign-in`, `GET /connect/signed-in/{name}` (the callback, an address for each `[[connect.sign_in]]` entry), `POST /connect/sign-out`, and the style sheet. Page sessions in memory, unfinished sign-ins in their cookies. The user from the ID token, by the same function that the proxy uses for a run. The routes go on the list of leader-only routes.
  - **Headers of every answer:** `Content-Security-Policy: default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `X-Content-Type-Options: nosniff`, `Cross-Origin-Opener-Policy: same-origin`, `Cache-Control: no-store`.
  - **Every `POST`:** the CSRF token of the session, compared in constant time; `Origin` is that of `public_url`, and `Origin: null` or none is refused; `Sec-Fetch-Site`, when sent, is `same-origin`; the content type of a form; at most 4 KiB.
  - **The cookie of a sign-in** has a format byte, 32 random bytes, the end time, the name of the sign-in entry, the digest of the sign-in settings, the provider and `e` of the link when there was one, and an HMAC-SHA-256 over all of it and the tenant. The key is 32 random bytes of the process, another one than the link's. The secret of the sign-in is an HMAC of the 32 random bytes with that key. The checksum and the secret have a label each. `state`, the nonce and the verifier come from the secret by the functions of PR 6a, under labels of the pages. The name of the cookie ends in the first 16 hex digits of the SHA-256 of `state`, so the callback finds it by the `state` it got. A flow at a tool (PR 6e) names its cookie in the same way.
  - **The callback of a sign-in** compares, before it sends the code: the name in its path with the one in the cookie; the digest in the cookie with the one in force; `state`; and `iss` with the issuer, whenever `iss` is there. `iss` is required when the provider's metadata says that it sends it. The `redirect_uri` is the entry's own, in the address and with the code.
  - **A sign-in** makes a new page session with a new id and ends the one the browser had. For the same issuer and user key, the unfinished flows of the old session move to the new one, in one step. For another user they end. "Sign in as someone else" sends `prompt=login`. After the callback the browser goes to `/connect`, or to the link it came with, which is checked then.
  - **The digest of the sign-in settings** is made by one function, over the whole `[[connect.sign_in]]` entry and over the issuer, `user_key_claim` and `tenant` of its `[[idps]]` entry. The page session keeps it too, and has ended when it differs from the one in force.
  - **ID token:** its `aud` is the `client_id` of the `[[connect.sign_in]]` entry. The keys and algorithms are those of the `[[idps]]` entry. With `[[idps]] tenant` set, a `tenant` claim with the same value is required.
  - **Limits:**

    | What | Limit | When it is reached |
    |---|---|---|
    | unfinished sign-ins | 4 in one browser, 10 minutes each | another start removes the cookie that ends first. The server keeps none |
    | codes sent for one sign-in entry of one tenant | 16 at once, and 3 in a second after 32 at once | one more waits up to 10 seconds, in turns by client address, then `503` |
    | codes that wait for their turn there | 32 | with one more, the newest of the address with the most waiting gets `503` at once |
    | codes sent for that entry after the provider's token endpoint answered `429` or a server error | none for the time it names, 1 to 60 seconds; without one, 5 seconds after a `429` and 1 second after an error | they wait as above |
    | fetches of a provider's discovery document for one client | 1 at a time, and none for 5 seconds after one that failed | up to 32 requests wait for the one that runs (next row); after a failure `503` |
    | requests that wait for the discovery document of one client, starts and callbacks together | 32 | one more gets `503` at once |
    | page sessions of a user | 4 | the user's least used one goes, with an unfinished flow or without |
    | page sessions of a tenant | 2,000 | the tenant's least used one with no unfinished flow goes; when there is none, `503`. A flow is unfinished until its callback has ended |
    | page sessions in all | 10,000 | the least used one of the tenant with the most goes, with an unfinished flow or without. Of two tenants with as many, it is the one whose least used session is older |
    | life of a page session | 15 minutes without use, 1 hour in all | sign in again |
    | query of a callback | 8 KiB, and 4 KiB for the `code` | `400` |
    | codes sent to one tool of one tenant (PR 6e) | 16 at once | 32 wait, up to 10 seconds each, in turns by user; then `503`. With one more, the newest of the user with the most waiting gets `503` at once |
    | disconnects of one user at one tool that are at work (PR 6e) | 4 | one more gets `503` at once, and the page says that one is under way |
    | requests to end a login at one tool of one tenant (PR 6e) | 16 at once, beside the 64 for refreshes | one more waits up to 10 seconds, then the tool is not asked, and the log says so |

  - Who starts thousands of sign-ins fills nothing. A callback with a made-up code costs one request to the provider, within the limit above.
- **Tests.** The sign-out form is sent once by a real browser, the headless Chromium that CI has for the console. `Origin: null` and no `Origin` are refused. A sign-in cookie with a changed byte in each part, of another tenant, after its end, after a restart, and with the `state` of another sign-in. A callback sent twice, against a provider that takes a code once. Two sign-ins in two tabs both end well. Two identity providers, H and P: an answer of H at the address of P, and an answer at P's address with the `iss` of H, get no session, and nothing is sent to P. A wrong `iss` is refused also when the metadata does not name `iss`, and a missing one when it does. "Sign in as someone else" has `prompt=login` in the address, and another sign-in has not. A provider that is busy with 16 codes of one tenant takes one of another tenant. The session id from before a sign-in is refused after it. A sign-in entry, a `user_key_claim` and a `tenant` that changed end the session and the sign-in under way. An ID token with another `tenant` and with none. A cookie of another tenant. A cookie on `/mcp`, `/token` and `/admin`, and a bearer token on `/connect`, have no effect. Two providers with the same `sub`. A provider with pairwise subjects only. The end of a session by time without use and in all. Each limit with one entry too many. A user with four sessions, each with an unfinished flow, can sign in. With 10,000 sessions in five tenants, each with an unfinished flow, a user of a sixth tenant can sign in. Every header on every answer, errors included. A name full of HTML. A standby.
- **Mutations.** Leave the tenant out of the lookup of a session. Leave the issuer out of the user. Do not check `Origin`; accept `null`. Do not check the CSRF token. Leave each part of the sign-in cookie out of its checksum. Do not compare `state`, or the nonce. One redirect address for all sign-in entries. Do not compare the name in the path. Compare `iss` only when the metadata names it. Leave `user_key_claim` out of the digest. Pass over a user's session that has an unfinished flow; the same at the limit in all. Keep the session id at a sign-in. Do not look at `tenant`. Take the user key from `sub` always. Leave one header off the error pages.
- **Must not break.** The main listener's other routes. The console, also on the same host.
- **After.** PR 6a, PR 6b, and the method of PR 5 that lists one user's connections without a credential.
- **As built (2026-12-25).** `connect/mod.rs` has the routes, the rules of a `POST`, the headers and the digest of the settings, `connect/signed_in.rs` the cookie of a sign-in and the callback, `connect/sessions.rs` the sessions, `connect/pages.rs` the HTML. No server mounts the routes. A config accepts the settings only through `Config::accepting_user_connections_for_tests`, which a build without the feature `testing` does not have.

  What differs from the plan, or was left open by it or the ADR:
  - **One function for the user key:** `user_exchange::user_key_of`. `UserKeys::user_key`, which the proxy asks for a run, calls it too.
  - **The name of the user's tenant** is in the name of every cookie, `__Host-attenuo-connect.<tenant>` and `__Host-attenuo-connect-in.<tenant>.<16 hex digits>`, because the path of a `__Host-` cookie is always `/`. A tenant's name has no dot. Whose a session is, the server's record says, and the checksum of a sign-in has the tenant in it.
  - **Terms of the leader.** A session names the term it was made in, and the key of the sign-ins under way is another one in each term. So a node that leads again takes up nothing of before.
  - **A tenant's place.** The sessions of all tenants are in one list beside the tenants' states, so a state that is built again has them. Each tenant has a `Place` there, which is closed when the tenant has no routes any more (`TenantRegistry::follow_connect_sessions`, called by `forget_unserved`). A closed place takes no session, so a sign-in whose callback was running when its tenant was disabled ends with a page that says so, also when the tenant is served again by then. The lanes for the codes are kept there too, by the name of the entry, so that a reload does not double the places or end a pause.
  - **The mark of an entry.** A `Place` has 32 random bytes for each sign-in entry with its settings, and they are in the checksum of the cookie. They go when the settings of the entry are no longer in force, and with the place. So a sign-in that had not come back when its tenant was disabled, or when a setting changed, has ended, also when the tenant is served again or the setting is put back before it does. The sign-ins of other entries go on.
  - **The unfinished flows of a session** are in the list, and count in the limits. Nothing adds one yet (PR 6e). `Flow` has the time it ends.
  - **The digest** is looked at three times: at each use of a session, when the tenants in force change, and in the callback.
  - **The headers** are set by a layer around everything the main listener serves, for each path under `/connect` and `/t/<name>/connect`. So the answer of a standby, of a limit and of a method that is not served has them too.
  - **No list, no way in.** When the store cannot list the user's connections, the page is a `503` that says so. It still has the form to sign out.
  - **A form of a session that has ended** gets a page that says so, and does nothing.
  - **The discovery document** is fetched in a task of its own, one at a time for each client, as the keys are (`idp/jwks.rs`). 32 requests wait for it, and one more is refused at once. A failure is the answer for 5 seconds. The console's client is the same code without the limit on those that wait: the console counts its callbacks itself, and a limit that other clients can fill would take the places it keeps for browsers that signed in before.
  - **The places for the codes** are those of the console, in the same code: `oidc_client/places.rs`, which was `console_oidc/places.rs`. Each sign-in entry of each tenant has one open `Lane`. 16 places and 32 that wait are the pages' own numbers, smaller than the console's because each entry has a lane. The rate, the burst and the wait are the console's, the rate as it is there when it is not set. One address may have every place, as there. The address is that of the connection, never one from a header. There is no kept lane, because the pages have no known browsers. The metrics of the console do not count the lanes of the pages, and the pages have no metric for them. Two things of the console are not here: a callback that has its place does not go on when the client goes away, and two callbacks of one sign-in can be sent at the same time.
  - **A full queue does not end a sign-in.** When a callback gets no place, for the discovery document or for the code, the code was not sent. The cookie stays, and the same address works until the sign-in's time is over. After any other refusal of a callback the cookie goes.
  - **`GET` is the only method** on the two addresses of a sign-in. Any other gets `405` with `Allow: GET`, `HEAD` too: it would do what a `GET` does and use the sign-in up.
  - **A form that does not arrive in time** is `408`, as on the other routes.
  - **The egress rule.** Each request to the provider is asked about, the `token_endpoint` of the discovery document too. A tenant's build fails when one of its clients was not made under its rule.
  - **Log lines** have the target `attenuo_server::connect`, those of the shared client too. A refusal has one line with the tenant and one of 19 fixed words. The lines about a provider that fails, or whose tokens cannot be used, name the tenant too, and are bounded for each tenant by itself.

  For the later parts:
  - PR 6e: `checked_form` is the check of every `POST`. The link of a user goes from `/connect/sign-in?with=<name>&to=<provider>&e=<note>` through the cookie to `/connect/to/<provider>?e=<note>`, a path that does not exist yet.
  - PR 6e: a flow is added to a session under the lock of `Sessions`, and has to be looked for there again in the callback.
  - PR 7c: `[admin_ui]` on the same host sets cookies of other names, and neither reads the other's.

  Each mutation was run against `tenancy/connect_tests.rs`, `tenancy/connect_rules_tests.rs`, `connect/sessions_tests.rs`, `connect/signed_in_tests.rs`, `oidc_client/client_tests.rs` and `upstream_provider/client_tests.rs`.

  | Mutation | Failing tests |
  |---|---|
  | a session is looked up without its tenant | `a_session_is_of_one_tenant_and_one_term`, `a_session_of_one_tenant_is_none_at_another` |
  | the issuer is left out of the user | `a_user_sees_their_own_connections` |
  | `Origin` is not checked; `null` is accepted; none is accepted; `Sec-Fetch-Site`, the content type or the size of a form is not checked; the CSRF token is not | `a_form_from_elsewhere_is_refused` |
  | the random bytes, the end time, the entry, the digest, the provider or `e` of a sign-in cookie is left out of its checksum | `a_cookie_with_one_changed_byte_is_refused`, and `each_part_is_under_the_checksum` for all but the provider |
  | the tenant is left out of the checksum | `a_cookie_is_of_one_tenant_term_and_process` |
  | the format byte is left out of the checksum | none: the only value that is read is 1, so a changed byte is refused before the checksum matters |
  | `state` is not compared; the end time is not | `a_cookie_of_a_sign_in_is_good_for_one_sign_in` |
  | the nonce is not compared | `an_id_token_is_checked` |
  | one redirect address for all entries | `a_user_signs_in_and_out` |
  | the name in the path is not compared; `iss` is compared only when the metadata names it; a missing `iss` is accepted when it does | `an_answer_of_another_provider_is_refused` |
  | `user_key_claim`, `tenant` or the entry is left out of the digest | `changed_settings_end_sessions_and_sign_ins` |
  | a change of the tenants does not end the sessions of changed settings | the same, `changed_settings_end_a_session` |
  | a user's session with an unfinished flow is passed over | `a_user_has_four_sessions`, `a_tenant_has_two_thousand_sessions` |
  | the same at the limit in all | `ten_thousand_sessions_of_others_keep_nobody_out` |
  | a tenant at its limit loses a session with an unfinished flow | `a_tenant_has_two_thousand_sessions` |
  | the session id stays at a sign-in; the old session does | `the_session_id_of_before_a_sign_in_is_refused_after_it` |
  | the flows go on for another user | `a_new_sign_in_takes_the_flows_of_the_same_user` |
  | `tenant` is not looked at | `an_id_token_of_another_tenant_of_the_provider_is_refused` |
  | the user key is `sub` always | `the_user_is_told_apart_by_the_claim_of_the_setting` |
  | a provider with pairwise subjects only is accepted | `a_provider_with_pairwise_subjects_only_is_refused` |
  | each sign-in has `prompt=login` | `a_user_signs_in_and_out` |
  | a fifth sign-in removes no cookie | `a_browser_has_four_sign_ins`, `a_browser_has_four_sign_ins_under_way` |
  | a session does not end without use; after an hour | `a_session_ends_by_the_clock`, `a_session_ends_when_it_is_not_used_and_after_an_hour` |
  | a session outlives its term; a term that is over makes one | `a_session_is_of_one_tenant_and_one_term` |
  | the key of the sign-ins is the same in each term | `a_node_that_does_not_lead_serves_no_page`, `a_cookie_is_of_one_tenant_term_and_process` |
  | a closed place takes a session | `a_disabled_tenant_ends_its_sessions`, `a_tenant_that_is_not_served_has_no_session` |
  | a state whose place was closed is served | `a_state_whose_place_was_closed_is_built_again` |
  | the codes of an entry have no limit; the tenants share their places | `a_slow_provider_holds_up_one_tenant` |
  | one of the six headers is left off the error pages, each alone | `every_answer_has_the_headers` |
  | text on a page is not escaped | `text_is_escaped`, `a_name_cannot_be_markup` |
  | `state`, the code or the ID token is in a log line | `no_secret_is_logged` |
  | the mark is left out of the checksum | `a_cookie_is_under_the_mark_of_its_entry`, `a_sign_in_does_not_outlive_its_tenant_or_its_settings` |
  | the marks stay when settings change; every mark goes at each change; all marks are the same | `a_mark_goes_with_its_settings`, and one of the pages' tests |
  | the callback does not compare the digest | none: the mark in the checksum is of these settings, so a cookie of others is refused before |
  | a tenant that is held without keys keeps its sessions | `a_tenant_held_without_keys_ends_its_sessions_and_sign_ins` |
  | a tenant's sessions end while it gets new keys; the default tenant's do at a change of the others | `new_keys_of_the_tenants_end_no_session`; `a_rebuilt_tenant_keeps_its_sessions` |
  | a sign-in from a clock that was ahead is accepted; an empty `code` is sent | `a_sign_in_has_an_end_that_can_be`; `the_query_of_a_callback` |
  | the cookie of a session that is over, or of a sign-in that failed, stays | `cookies_that_are_of_no_use_go` |
  | a form of an ended session with its right token is taken | `a_form_of_an_ended_session_is_refused` |
  | `HEAD` begins a sign-in; it ends one; the `405` of another method names `HEAD` | `only_get_does_something_for_a_sign_in` |
  | a sign-in without a user key has no record | `the_user_is_told_apart_by_the_claim_of_the_setting` |
  | the revoke address of a tool has a client of its own | `the_addresses_of_an_entry_share_a_client`, `the_pages_make_a_client_for_each_ca_file_and_one_for_each_entry` |
  | a client of the platform is shared by an address on loopback and another one | `the_addresses_of_an_entry_share_a_client` |
  | `HEAD` at a tenant without the pages is `405` | `a_tenant_without_the_pages_has_none` |
  | the egress rule is not asked about the discovery document; about the token endpoint | `the_discovery_address_is_under_the_egress_rule`; `a_code_goes_only_where_the_egress_rule_lets_it` |
  | a client that was not made under the egress rule is not reported | `a_client_outside_the_egress_rule_is_not_served` |
  | each caller fetches the discovery document | `all_who_need_the_document_at_once_wait_for_one_fetch` |
  | a failed fetch is no answer; it is one for 5 minutes; a document is kept for ever | `a_failed_fetch_stands_for_5_seconds_and_a_document_for_300` |
  | the requests that wait for the discovery document have no limit; they wait for a place; a place is not given back; a document that is there takes one | `only_so_many_wait_for_the_discovery_document_of_the_pages`, `only_so_many_sign_ins_wait_for_the_discovery_document` |
  | the cookie of a sign-in goes when a queue is full, for the document or for the codes | `a_sign_in_that_met_a_full_queue_can_go_on` |
  | it stays after a provider that failed, or after each refusal | the same, `cookies_that_are_of_no_use_go` |
  | a fetch whose task is gone is waited for | `a_fetch_that_stopped_counts_as_failed` |
  | the waiting codes have no limit; no code waits | `only_so_many_codes_wait_for_a_slow_provider`, `the_codes_of_an_entry_wait_in_a_queue_with_an_end` |
  | the codes have no rate | `the_codes_of_an_entry_have_a_rate` |
  | all codes wait under one address | `one_address_does_not_hold_up_another` |
  | a `429` does not stop the codes | `a_provider_that_asks_for_less_gets_no_code_for_that_time` |
  | the lane of an entry is another one after a change of its settings; it stays when the entry is gone | `the_places_for_codes_are_the_tenants_own` |
  | a token endpoint that fails, or that refuses the client, has the page of the other | `each_answer_of_the_token_endpoint_has_its_page` |
  | an `iss` with one more `/` is accepted | `an_answer_of_another_provider_is_refused` |
  | a tenant with no room for a session says that the sign-in is over | `a_tenant_with_no_room_for_a_session_says_so` |
  | a server that does not accept `[connect]` has the routes | `a_tenant_without_the_pages_has_none` |
  | pairwise subjects are refused with `oid` too | `pairwise_subjects_do_not_matter_with_oid` |
  | the start of a sign-in reads a query of any length | `the_start_of_a_sign_in_takes_so_much` |
  | only the first `Sec-Fetch-Site` counts | `each_sec_fetch_site_counts` |
  | a slow form is `413` | `a_form_that_comes_too_slowly_is_a_408` |
  | the list has a provider with no upstream; "a new sign-in is needed" is "connected" | `the_list_shows_the_state_of_each_tool` |
  | a list that cannot be read says "not connected"; its `503` has no `Retry-After` | `a_list_that_cannot_be_read_is_a_503` |
  | a line about a provider does not name the tenant, or is counted with those of the others; it has the console's target | `the_lines_about_a_provider_name_the_tenant`, `the_lines_of_the_pages_name_the_tenant` |
  | two providers of one tenant, or two reasons, are counted as one | `the_lines_of_the_pages_name_the_tenant`, `the_lines_about_two_providers_or_two_reasons_are_apart` |
  | a redirect of the pages has not all headers | `every_answer_has_the_headers` |

### PR 6e. Connect and disconnect. Security-marked.

- **Scope.** `connect/{link,flow}.rs`: `GET /connect/to/{provider}` (the link and the consent page), `POST` to the same path (makes `state`, sets the flow's cookie, answers a page that goes on to the tool), `GET /connect/callback/{provider}`, `POST /connect/disconnect/{provider}`, and the records `connect.connected`, `connect.not_stored`, `connect.disconnected`, `connect.refused`, and `connect.ended` for a connection that was replaced. The list of PR 6d also shows the account at the tool, and that a connection needs a new sign-in because the settings changed. Both are in the sealed credential, which the list of PR 5 does not read, so the page reads each row by its id. A row whose credential does not open is shown without them. When the user of a row does not open, PR 5 gives no list at all, and the page says so.
  - **`elicitationId`** is the base64url of a format byte, 16 random bytes, the end time in 8 bytes, the user tag and the outer tag: 76 characters. Both tags are HMAC-SHA-256, cut to 16 bytes, over canonical JSON. The user tag is over tenant, provider, issuer, user key, random bytes and end time. The outer tag is over tenant, provider and all bytes before it. The key is 32 random bytes of the process. Tags are compared in constant time. The `POST` needs no `e`: its CSRF token belongs to the page session that was shown the consent page. When the user has to sign in first, the provider and the note go into the cookie of the sign-in (PR 6d), and are checked once the user is known.
  - **The consent page** names the user first and carries the digest of the settings it showed (PR 7b). The `POST` shows it again when the digest is no longer the one in force. The flow keeps the digest.
  - **The verifier** is derived from the 32-byte secret in the flow's cookie, under a label of its own. Each flow has a cookie of its own, up to 4 in one browser. The server keeps SHA-256 values only. A flow lives 10 minutes, a user has at most 4 at once and a fifth ends the oldest, and at most 16 codes of one tenant are redeemed at once at one tool. A flow belongs to the page session it began in, or to the one it moved to (PR 6d).
  - **The callback's order:** take `state` (once, whatever comes after); compare the provider, the cookie and the page session; compare `iss`; compare the digest of the flow with the one in force; take the place of the connection, for which it waits at most 30 seconds, and else the page says to try again; read the user's list, which needs every index key, and by its id the row that will be replaced, for the name of its account; ask the store whether it is ready to store; redeem; look at the page session once more; write `connect.connected`, and when it is not known whether that is in the log, write `connect.not_stored` for the same id and store nothing; close the entry in memory; store, with the digest of the flow and the day the connection ends by its age; open the entry with the new id and the access token; write `connect.ended` for each connection it replaced; give the place back; answer with a redirect to `/connect`, so that the code leaves the address bar. When a step before "redeem" fails, the code is not sent.
  - **What this part adds to the store of PR 5:**
    - *The id comes from the caller.* PR 5 makes it inside `put_user_connection`, so nobody knows it before. This part adds a function that makes an id and an argument that takes it, of a type that only that function gives. The record names this id. The store still refuses an id that is there already.
    - *The error of `put_user_connection` says "not stored" or "not known".* PR 5 gives the same error for both and only logs the difference. "Not stored" means that the new row is not there and cannot appear any more. All else is "not known".
  - **What PR 5 gives already:** a deletion that finds no row proves that there will be none, on both databases. On Postgres it waits for a sign-in of the tenant that is being stored, up to the lock timeout, and is an error after that. So "tried until the store answers" means until it gives no error.
  - **When it fails after "redeem":** the tool is asked to end the new login, with the settings it was asked with and only when they are still in force. When they are not, the page says where the user can end the login. When the record could not be written, nothing is stored. When the store fails, `connect.not_stored` names the id and says "not stored" or "not known", as the store did. The entry in memory follows the rules of PR 7b: after "not stored" it is dropped, and after "not known" it stays closed and the delete by id is tried until the store answers. `ConnectionsDeletedInPart` names what was replaced: `connect.ended` for each. When it names nothing, `connect.not_stored` says that an older connection may be gone. Once the new row is known to be gone the older one is looked for, with the waits of the delete while the store fails, and `connect.ended` follows when it has gone. When the lead or the tenant goes before that, a line in the log names the older connection. The page says that the new sign-in was not kept and that the user can try again. When an older connection has gone or may have gone, it says that the user is not connected any more. Else it says that the older one may not work any more.
  - **Disconnect:** close the entry in memory; wait up to 12 seconds for the place, whoever has it; find the row in the user's list and read its credential by its id; close the entry again if a sign-in has opened it; delete the row; read the user's list once more, and delete an older row at that provider too; write a record for each; answer; compare the digest; ask the tool to end the login, once, with at most 10 seconds for each request. The place is given back only after that. The second look is needed because PR 5 can leave an older row beside the newer one. When the place is not free after the 12 seconds, the disconnect goes on without it as far as the answer, and keeps its turn. Once it has the place, it looks for a newer row of the user, and with one there, or when that cannot be known, it asks the tool nothing. At GitHub the access token in memory is used, or one refresh is made first (PR 6c). When the digest differs, the tool is not asked. A credential that does not open does not stop the delete. When the row cannot be found because the keys are out, nothing is deleted, the entry is dropped and the answer is `503`. When the store fails at the delete or at the second look, the page says that no agent can use the connection now, that it may still be stored, and that attenuo tries again. The record follows when the row has gone.
  - **The place of a connection** and what a closed entry is are in PR 7b.
- **Tests.** One negative test each: a callback in another browser; with a used, old or foreign `state`; with another `iss`, and with one that no `issuer` is set for; at another tool's address; after a restart; a start with no consent or no CSRF token. Each row of the ADR's table of links, and a changed byte in each part of `e`. A link opened by another user connects nothing. A link without `e` connects that user's own account and nobody else's, and its page says to start from a link of the agent. The sealing keys go before the code is redeemed, and one index key alone: the tool is not asked. A record that cannot be written leaves no row, and the tool ends the new login. A store that fails leaves `connect.connected` and `connect.not_stored`, and the tool ends the new login. Both faults at once. A sign-in that fails after it replaced a connection: no call uses the old access token, and the next call is told that a sign-in is needed. A sign-in that fails and replaced nothing: the old connection works on. The first access token is searched for in the answers of the upstream. A stop between the record and the row leaves the record alone, and one after the row leaves both. The answer to the commit is lost: the row is gone in the end, and no call used it. The same with a commit that is made only after the delete was asked for. Two flows in two tabs both end well, also when neither tab had a page session at the start and the second sign-in ends while the first tab is at the tool. The settings change between the consent page and the button, before the callback, and between redeeming and storing: the row then has the digest of the old ones. A disconnect with another `revoke_url` in the file deletes the row and sends nothing. The settings changed and the new login is not kept: the page says where to end it. A new sign-in while the tool is still asked to end the old login waits. A disconnect that waits longer than 12 seconds, for a refresh and for a callback, with a new sign-in after it: the newer row stays and the tool is asked nothing. A call while a disconnect waits is not decided. A disconnect whose delete fails: no call uses the connection, and the row goes when the store is back. A disconnect with an older row beside the newer one leaves neither. A disconnect at GitHub with and without an access token in memory. The account is on the page and in the record when the tool names one, and the page says so when it does not. The record of a replaced connection names its account. At a tenant's limit of page sessions the one with an unfinished flow stays, also while its callback runs. A foreign link that one user opens a hundred times in a minute gives one record, and the next one has the count. A user who is removed while the callback runs gets no row. No token, code, `state` or `e` in a page, a log or a record, and none but the link itself in a URL that attenuo makes, apart from what the flow sends to the tool and the page with the link to it.
- **Mutations.** Take the user from the link. Leave each part out of each tag. Go on when the link does not fit. Make `state` before the consent. Allow a second use of `state`. Leave out PKCE. Compare `iss` without its last slash. Do not compare the page session with the one that began. Store the row before the record. Leave out `connect.not_stored`. Do not ask the tool to end a login that is not kept. Leave out the digest before a request to revoke; store the digest in force. Give the place back before the tool has answered. One cookie name for all flows. End a page session that has an unfinished flow at a tenant's limit. Leave the entry open while the row is stored. Open it again after "not known". Read "not known" as "not stored". After the 12 seconds, ask the tool without a look for a newer row. Leave out the second look at the list.
- **Must not break.** PR 6d. The table's rules of PR 5.
- **After.** PR 6c, PR 6d and PR 7b.
- **As built, part 1 (2026-12-25).** The store's additions, the link, the consent page, the flow, the callback, its records and the flows of a session. `connect/link.rs` has the note, `connect/flow.rs` the cookie of a flow, the callback and what it does when a step fails, `connect/records.rs` the records, `connect/sessions.rs` the flows. No server mounts the routes. Part 2 has the rest of the scope.

  What differs from the plan, or was left open by it or the ADR:
  - **The store.** `NewConnectionId::random` makes an id and `put_user_connection` takes it. Its error is `PutError::NotStored` or `NotKnown`. "Not stored" is said only when the transaction was rolled back or never begun, or when the delete by the id has been answered.
  - **The form of the records** is that of an operator's action, so that the format of the log stays. The user key is the subject, and the reason is a fixed word: `signed_in_at_tool`, `not_stored`, `not_known`, `replaced`, `link_of_another_user`, `another_session`, `no_user_key`. The provider, the issuer, the id of the connection and the name of the account are among the arguments, of which a record keeps the digest. So the user key and the reason can be read in a record, and the rest can only be compared. The log line of a record has its id, the tenant, the provider and the id of the connection. `connect.not_stored` has the id of its `connect.connected` in `decision_id`. A record of these is synced to disk whatever `[audit] durability` says.
  - **`connect.refused`** is written for a link of another user, for a callback in another page session, and for an ID token that does not name the user as the runs do. A record needs a user, so a callback of a browser that is not signed in has a log line only.
  - **The key of the links** is another one in each term of the leader, as that of the sign-ins. A link that ends more than a minute after one made now is refused, since a clock that was ahead made it.
  - **The cookie of a flow** is `__Host-attenuo-connect-to.<tenant>.<16 hex digits>`, and holds the time the flow ends and 32 random bytes. `state` is 32 random bytes of its own. The digits are the start of its SHA-256, by which the flow is found.
  - **A fifth flow** ends the one that ends first. One whose callback has begun goes only when there is no other.
  - **Who is not signed in** and comes with a note of the right form gets the choice of a sign-in, and comes back to the link after it. With a note of another form the page says that the link is no longer valid. Without a note the user signs in and comes to the list.
  - **Just before the code is sent** the callback looks at the settings, the page session and the lead once more, after its waits.
  - **From the code on** the work is a task of its own, so it ends as it should when the browser goes away, also at `[limits] request_timeout_seconds`. When that is over before the code is sent, nothing was sent.
  - **The older connection's access token** goes out of the memory when the store is asked, whatever becomes of the new row. After "not stored" the next call reads the older row and refreshes it.
  - **After "not known"** the delete by the id is tried without the place, so that the user can sign in anew. If that sign-in is there first, its entry stays as it is. When the row had been stored, the older connection is gone, and the delete writes its `connect.ended` if none was written.
  - **The page after a failure** says that the login may still be listed at the tool whenever the tool does not say that the whole login has ended. That is always so at GitHub and Slack, where only the access token is ended.
  - **The tenant's access tokens** (PR 7b) are kept at the tenant's `Place`, and end with it.

  For the later parts:
  - PR 7c: `connect::Links` is to be given to `UserConnections::with_links`, and the source of the proxy to use `Pages::place().connections()`. The orderly stop has to end the refreshes of `Sessions`. The number of records that could not be written needs a metric.
  - PR 8a: a user's page sessions and flows end before the connections are deleted.

  That a user who is removed while the callback runs gets no row is PR 8a's, since nothing removes one yet; here the end of the page session stands for it.

  Each mutation was run by itself against the tests of `connect/` and `tenancy/connect_flow_tests.rs`.

  | Mutation | Failing tests |
  |---|---|
  | the user is taken from the link: a note of another user is as good | `a_link_is_another_users_when_the_issuer_or_the_key_differs`, `a_link_opens_the_page_of_its_own_user_only` |
  | the tenant, the provider, the random bytes or the end time is left out of the user tag | `the_users_tag_covers_the_tenant_the_tool_the_random_bytes_and_the_time` |
  | the issuer or the user key is left out of it | `a_link_is_another_users_when_the_issuer_or_the_key_differs` |
  | the tenant or the provider is left out of the outer tag | `a_link_is_good_at_its_tool_of_its_tenant_in_its_term_and_process_only` |
  | the bytes before it are left out of the outer tag | `a_changed_link_is_none` |
  | the page goes on when the link does not fit | `a_link_opens_the_page_of_its_own_user_only`, `a_restart_ends_the_links_and_the_flows` |
  | the end time of a link is not looked at; its key is the same in each term | `a_link_ends_after_fifteen_minutes`; `a_link_is_good_at_its_tool_of_its_tenant_in_its_term_and_process_only` |
  | `state` is made before the consent | `a_flow_begins_with_the_button_of_the_page_only` |
  | the button is not asked for the digest, `Origin` or the CSRF token | the same |
  | a second use of `state` is allowed | `a_callback_of_something_else_connects_nothing`, `a_flow_is_taken_once_and_counts_until_its_callback_has_ended` |
  | the end time of a flow is not looked at | the same two |
  | the verifier is the same for all flows | `the_verifier_comes_from_the_whole_cookie` |
  | `iss` is not compared (PR 6c has the comparison without the last slash) | `an_answer_of_another_issuer_is_refused` |
  | the page session or the cookie is not compared; an `error` of the tool is passed over | `a_callback_of_something_else_connects_nothing` |
  | the provider in the path is not compared | `an_answer_at_the_address_of_another_tool_is_refused` |
  | the digest is not compared in the callback | `a_flow_ends_when_the_settings_change` |
  | one cookie name for all flows | `two_tabs_both_connect` |
  | the cookie of a flow stays after its callback | the same, `a_user_connects_a_tool_from_the_link_of_an_agent` |
  | a user has more than four flows | `a_user_has_four_flows` |
  | a session whose callback runs goes at a tenant's limit | `a_session_whose_callback_runs_stays_at_the_limit` |
  | the store is not asked before the code is sent | `a_code_is_not_sent_when_the_login_could_not_be_stored` |
  | a list that cannot be read is passed over there | the same |
  | the callback waits longer for the place | `a_callback_waits_thirty_seconds_for_the_place` |
  | the work after the code ends with the request | `a_callback_goes_on_without_its_browser` |
  | the page session is not looked at after the code | `a_login_is_kept_for_the_user_who_is_still_signed_in` |
  | the row is stored before the record | `the_record_comes_before_the_row`, `a_login_without_a_record_is_not_stored` |
  | `connect.not_stored` is left out; it does not name the record it follows | `a_login_that_is_not_stored_is_ended_and_recorded` |
  | the entry stays open while the row is stored; it stays closed after "not stored" | the same |
  | the tool is not asked to end a login that is not kept | `a_login_without_a_record_is_not_stored` and six more |
  | the tool is asked without the access token at hand | `a_login_without_a_record_is_not_stored` |
  | the digest is left out before a request to revoke; the digest in force is stored | `a_login_of_older_settings_goes_nowhere` |
  | the place is given back before the tool has answered | `a_new_sign_in_waits_until_the_tool_ended_the_last_one` |
  | the entry is opened again after "not known"; "not known" is read as "not stored"; the delete is tried once | `a_login_that_may_be_stored_is_deleted_in_the_end` |
  | a replaced connection has no record; the ones that a failed sign-in replaced have none | `a_new_sign_in_replaces_the_connection`; `a_login_that_may_be_stored_is_deleted_in_the_end` |
  | the account is left out of the record | `a_new_sign_in_replaces_the_connection` |
  | a link of another user has no record; each time has one | `a_link_opens_the_page_of_its_own_user_only`; `a_foreign_link_makes_one_record_a_minute` |
  | a record that cannot be written is not counted | `both_faults_at_once_leave_no_login` |
  | just before the code is sent, the settings or the page session is not looked at; the lead is not | `what_changes_during_the_wait_stops_the_code`; `a_node_without_the_lead_sends_no_code` |
  | the digest in force is not asked for at the button; in the callback | `a_button_of_settings_that_are_not_in_force_begins_nothing`; `what_changes_during_the_wait_stops_the_code` |
  | a record is not synced to disk | `the_records_of_the_pages_are_synced` |
  | a record that may be in the log is not followed by `connect.not_stored`; one that is not there is followed | `a_record_that_may_be_in_the_log_is_followed_by_not_stored`; `a_login_without_a_record_is_not_stored` |
  | the minute of a refusal is for all issuers, or for all tenants; it stays after the record failed | `the_minute_of_a_refusal_is_for_one_user_of_one_tenant` |
  | the next record of a refusal does not say how many were left out | `a_foreign_link_makes_one_record_a_minute` |
  | the delete of a row after "not known" goes on without the lead, or when the tenant is not served | `a_row_is_not_taken_back_without_the_lead_or_the_tenant` |
  | `connect.ended` is written for an older connection that is there after all; the record does not say that one may be gone | `an_older_connection_that_is_there_after_all_has_not_ended` |
  | the cookies of a fifth flow stay | `a_browser_has_the_cookies_of_four_flows` |
  | the place of a code is held while the row is stored | `the_place_of_a_code_is_free_once_the_tool_has_answered` |
  | the code is sent without one of the 16 places; the page names another reason | `no_code_is_sent_without_a_place_at_the_tool` |
  | the places of a tool go at a reload while a code is on its way | `a_reload_gives_no_more_places_for_codes`, `the_places_of_a_tool_stay_while_a_code_is_on_its_way` |
  | the work after the code does not hold the place of its request | `a_callback_goes_on_without_its_browser` |
  | the delete of a row after "not known" holds it | `a_login_that_may_be_stored_holds_no_place_of_its_request` |
  | the settings of the default tenant are not put in force at the start | `a_user_connects_a_tool_on_a_server_without_tenancy` |
  | the time of the row is another one; the end of the refresh token is left out; a token that never ends gets an end | `a_row_has_the_times_of_its_login` |
  | without the lead, the entry is opened; the tool is asked to end the login | `a_node_without_the_lead_opens_no_entry`; `a_node_without_the_lead_keeps_and_ends_no_login` |
  | the log does not say that the login may still be at the tool | `a_login_that_may_be_left_at_the_tool_is_in_the_log` |

  The places for the codes to a tool are a lane of its own in the same code as those of the sign-ins on the page (`oidc_client/places.rs`, PR 6d), one for each tool of each tenant. The turns go by user, because a code for a tool is sent only for a user who is signed in. There is no rate, and no pause after a tool has asked for less: a user has one code at a time on its way to a tool, while the place of the connection is held.

- **As built, part 2 (2026-12-25).** The disconnect with its record, in `connect/disconnect.rs`, and what the list shows beside the state.

  What differs from the plan, or was left open by it or the ADR:
  - **The work** is a task of its own from the first step on. The entry in memory is closed before the task begins, so no call uses the connection from the moment the form is accepted.
  - **What is deleted** is the newest row that is there when the work begins, and every older one beside it. The `position` that the store gave each row says which is newer, and `connections_of_user` returns it. No two rows of a tenant have the same one, and a time is not compared. A row with a higher position stays, and the tool is asked nothing after that, also not about an older row that went. The answer is then `303` to the list, which shows it.
  - **A sign-in that was ahead** of the disconnect in the turn for the place ends first, and its row is the newest one then. The button ends that connection too.
  - **When the store fails** at the first look, nothing is deleted and the page says to look at the list again. When it fails after a row was found, the entry stays closed and the same is tried again, 0.5 seconds later and then with twice the wait, 30 seconds at most. This ends when the store has answered, the node leads no more, the tenant is not served any more, or a later disconnect of the same user goes on with it. A new sign-in that is stored opens the entry and ends the tries of every disconnect that was trying (`Connections::signed_in`), before anything looks at the rows again. Without the place another turn is needed before the tool is asked.
  - **The place in `max_in_flight`.** The first run of a disconnect takes the place of its request along, to the end of its last request to the tool, as a refresh does (PR 7b). So a slow tool cannot make more of this work than there are places. A delete that is tried again holds none, and neither does what follows it, because it can go on for as long as the store fails. The same holds for the delete by id after a sign-in that was not stored. A first run that deleted nothing ends with the page and does not wait for its turn: there is no login to end and no entry to close once more. A row that another disconnect claimed is that one's work, and a sign-in that stores its row later keeps it.
  - **The entry stays closed** from the moment the form is accepted until the work has ended, whoever else closes or drops it. Only a sign-in that is stored opens it.
  - **A tenant that is not served any more** has other entries in memory once it is served again, and this work cannot close those. So it looks at that before each delete and before the page is made. Then nothing more is deleted, and the page says to look at the list again. What is left is the moment between that look and the delete: when the tenant is served again in it, and a call fetches an access token in it, that token works until it ends. The page does not say then that the connection has ended.
  - **Four at once.** The count has every disconnect of the user at that tool that has not ended, also one that tries the delete again or waits for the tool.
  - **Requests to end a login** have 16 places of their own for each tool of a tenant, for a disconnect and for a sign-in that is not kept. They do not count in the 64 places of the refreshes.
  - **A delete whose answer is lost** has its record once the next look says that the row is not there. A look that still sees the row, or that fails, says nothing: the delete may still be on its way to its commit. So the row is kept in mind until it has gone, whatever the later deletes find. That holds too when a sign-in has ended the tries or a later disconnect goes on with them: the row is then looked for by its id, with the same waits. The disconnect that first knows that a row has gone claims it (`OfUser::went` in `connect/deletes.rs`, which everybody uses who deletes a row, see PR 8a), so one writes the record and asks the tool. When the tries end without an answer, the log line names the connection.
  - **An entry that opens late.** A sign-in that has the place for more than 12 seconds can store its row, and a disconnect deletes that row before the sign-in opens the entry. The disconnect closes the entry of each row that went once more when it has its turn. The access token works until then, which is the time between the end of the sign-in and that turn.
  - **The record** has `tool_is_asked` among its arguments: `true`, `false`, or `null` when the work has no turn yet and so nobody knows. The reason is `disconnected_by_user`. A connection that the tool had refused before has a record like every other, and so has one that a new sign-in replaces: the record `connect.ended` of the refusal names the refusal, not the end of the row.
  - **The log** has one line with the tenant, the provider and the id of the connection for each login that may still be at the tool, with the reason, and never with the user. These lines have no limit in time. That of a disconnect stands for a login that was stored. A sign-in that is not kept has one when its code was redeemed or may have been. A tool that answers `500` to a code may have redeemed it, so while a tool does that a user can make lines for which no login exists.
  - **The page** says where the user can end the login in every case but two: there was no connection, and it held no login any more. It is sent before the tool is asked, so it does not say what the tool answered. The log does: `ended`, `access_token_ended`, `refused_by_tool`, `not_known`, `not_ended` or `refreshed_and_not_ended`. After the third, the fourth and the last one the stored token may be used up. Nobody asks a second time.
  - **An access token of the memory** that a call would not get any more, because its time is over, is not sent to GitHub or Slack. One refresh is made first, as without one.
  - **The list** asks for a new sign-in where a call would be told so: also for a connection past its age, and for a token that never ends when the entry does not allow that any more. A row that does not open is shown as connected, without an account. "Sign in again" leads to the page on which the user agrees.
  - **`state` is used up on arrival**, as ADR section 8 says: it works once. So a callback that finds 16 codes at the tool, or the place of the connection taken, ends its flow although nothing was sent, and a reload of its address finds none. The page says to start again. A callback that cannot be read uses nothing up: with a parameter that comes twice, a `code` over 4 KiB or a query over 8 KiB, the answer is `400` and the flow stays unfinished. It still needs its cookie and its page session, and ends after its 10 minutes. The callback of a sign-in on the page (PR 6d) can be loaded again, because its cookie stays.

  For PR 7c: a disconnect is not in the list of what is under way, so the orderly stop does not wait for one. A stop while a delete is tried again leaves the row, and the page has said that it may still be stored. `connect_revocations_total` can count the words of the log line.

  Each mutation was run by itself against the tests of `connect/`, `tenancy/connect_flow_tests.rs`, `tenancy/connect_disconnect_tests.rs` and `user_connection/`.

  | Mutation | Failing tests |
  |---|---|
  | the entry is not closed before the wait for the place | `a_disconnect_waits_twelve_seconds_for_the_place` and two more |
  | it is not closed again when a sign-in opened it; the access token of that one is not used | `a_sign_in_that_was_ahead_is_ended_too` |
  | the entry is not dropped at the end | `nothing_is_deleted_without_the_keys` and two more |
  | the wait for the place is longer | `a_disconnect_waits_twelve_seconds_for_the_place` and two more |
  | after the 12 seconds the tool is asked without a look for a newer row; a list that cannot be read is passed over there | `a_newer_sign_in_stays_and_the_tool_is_asked_nothing` |
  | the second look at the list is left out | `an_older_row_beside_the_newer_one_goes_too` |
  | a newer row is deleted too | `the_tool_is_asked_nothing_beside_a_newer_row` |
  | the time of a row says which is newer | `an_older_row_with_a_later_time_goes_too` |
  | the tool is asked beside a newer row; the record says that it is | `the_tool_is_asked_nothing_beside_a_newer_row` |
  | a new sign-in does not end the tries | `a_sign_in_ends_the_tries_of_a_disconnect`, `a_delete_whose_answer_is_lost_is_recorded_after_a_new_sign_in` |
  | a callback that fails opens the entry | `a_callback_that_fails_does_not_open_the_entry` |
  | a fifth disconnect waits too; one that has ended counts | `a_fifth_disconnect_is_answered_at_once` |
  | the tenant's state is not looked at before a delete; before the page | `a_disconnect_ends_with_the_state_it_began_in`; `the_page_says_ended_only_while_the_tenant_is_served` |
  | the access token of another connection is sent | `an_access_token_ends_the_login_of_its_own_connection_only` |
  | a row that is still there has a record; one that another deleted has | `a_row_that_stayed_has_one_record`; `a_row_that_another_deleted_has_no_record_here` |
  | a delete whose answer is lost has no record after a new sign-in; a row that a later disconnect goes on with has one | `a_delete_whose_answer_is_lost_is_recorded_after_a_new_sign_in`; `a_row_that_a_later_disconnect_deletes_has_one_record` |
  | a row that can still be seen after a lost answer is forgotten; it is forgotten when the next delete finds none | `a_row_that_goes_after_it_was_seen_again_is_recorded` |
  | the same when a later disconnect goes on; a look that fails counts as "the row has gone" | `a_row_that_goes_while_a_later_disconnect_deletes_is_recorded` |
  | a row is forgotten when the next look at the list fails | `a_look_that_fails_does_not_forget_a_row` |
  | a row that has gone is not claimed | `a_row_has_one_record_when_the_answer_is_slow`, `a_row_that_a_later_disconnect_deletes_has_one_record` |
  | the entry of a row that went is not closed again | `an_entry_that_opens_after_its_row_has_gone_is_closed` |
  | the tenant's state is looked at before the first delete only | `the_older_row_stays_when_the_tenant_goes_after_the_first` |
  | the record after the tries says `null` beside a newer row | `the_record_after_the_tries_knows_of_a_newer_row` |
  | the tool is asked without one of the 16 places; no line says that it is not asked | `a_disconnect_without_a_place_at_the_tool_asks_nothing` |
  | the log does not name the connection when the tries end | `the_log_names_a_row_of_which_nothing_is_known` |
  | the tool is asked without the lead | `a_disconnect_that_loses_the_lead_after_the_delete_asks_nothing` |
  | requests to end a login take the places of the refreshes; they wait longer | `the_ends_of_logins_have_places_of_their_own` |
  | a login that is not kept is ended without such a place | `a_login_is_ended_when_there_is_a_place_for_it` |
  | a disconnect of an earlier term holds an entry of the next one | `a_new_term_begins_with_no_entry` |
  | the delete is tried again once only; the place is held meanwhile | `a_delete_that_fails_is_tried_again` |
  | the first run does not hold the place of its request; what is tried again holds it | `a_disconnect_keeps_the_place_of_its_request_to_the_end`; `a_delete_that_is_tried_again_holds_no_place_of_a_request` |
  | a first run that deleted nothing waits for its turn | `a_disconnect_that_deleted_nothing_does_not_wait_for_its_turn` |
  | after the tries the tool is asked without another turn | `after_the_tries_the_tool_is_asked_in_turn`, `a_row_that_went_before_the_tries_is_not_forgotten` |
  | after the tries nobody looks for a newer row | `a_delete_whose_answer_is_lost_is_recorded_after_a_new_sign_in` |
  | the rows that went before the tries are forgotten | `a_row_that_went_before_the_tries_is_not_forgotten` |
  | the entry goes when another disconnect drops it, while the delete is tried again | `the_entry_stays_closed_for_the_one_who_still_deletes` |
  | the tries go on without the lead; they go on when the tenant is not served | `a_delete_is_not_tried_again_without_the_lead_or_the_tenant` |
  | a delete whose answer is lost has no record | `a_delete_whose_answer_is_lost_is_recorded` |
  | the tool is not asked for a row that went before the fault | `a_login_is_ended_while_an_older_row_stays` |
  | a fault of the store is shown as "you have no connection" | `nothing_is_deleted_without_the_keys` and four more |
  | a login that does not open stops the delete; it empties the list | `a_login_that_does_not_open_does_not_stop_a_disconnect` |
  | the digest is left out; it is compared for the record only | `the_settings_are_compared_right_before_the_tool_is_asked`, `a_login_of_older_settings_is_not_sent_to_the_new_ones` |
  | the place is given back before the tool has answered | `a_new_sign_in_waits_until_the_tool_ended_the_login` |
  | an access token whose time is over is used | `a_login_without_an_access_token_is_refreshed_to_end_it` |
  | the record is left out; it always says that the tool is asked; the account is left out | `a_user_disconnects_a_tool` and others |
  | a token that may be used up is logged as "not ended" | `the_log_says_what_the_tool_answered` |
  | the work ends with the request | `a_disconnect_goes_on_without_its_browser` and six more |
  | the list passes over the digest | `a_login_of_older_settings_is_not_sent_to_the_new_ones` |
  | the list passes over the age, or over `allow_non_expiring` | `the_list_asks_for_a_sign_in_where_a_call_would` |

  Four mutations of the two parts are found by no test, since something else gives the same result:
  - The callback does not compare the user, or the digest of the sign-in settings, of the page session when it looks at it again. A flow moves only to a session of the same user, and a session whose settings changed ends with the reload (`Sessions::follow`).
  - A new flow does not first drop the user's flows whose time is over. Those end first, so they are the ones that a fifth flow takes the place of.
  - The page of a disconnect does not ask for the lead. The gate of the server answers `503 not_leader` in its place.
  - After the tries, a newer row is not taken as the reason to ask nothing. The look for a newer row that follows finds it.

### PR 7a. What the proxy tells the agent. Security-marked.

- **Scope.** One more question to a credential source, asked once the body is read and before the decision: whether the user has a connection that can be used. It may read the store and never contacts the tool. One more error of the source, for this question, for the credential and for a refused one, which carries the page's address, the `elicitationId` and the text. The three answers of the ADR's table. When the question says no, nothing is decided and one `deny` record has the reason `upstream_sign_in_required`. When the error comes later, with the credential, each allowed call gets a follow-up `deny` record that names its allow, as after a failed lease check. The third place is a `401` from the upstream: `UserCredentialSource::refused` returns nothing today, and the proxy answers `upstream_auth_refused` itself. It now returns whether the agent gets that answer or this error. Such a call was sent, so it gets no follow-up record. Reading `elicitation.url` from a single `initialize` before the member is removed, and one bit in `SessionRegistry` with the binding. Files: `user_credential.rs`, `session.rs`, `proxy.rs`, `proxy/upstream.rs` of `attenuo-proxy`. The code in `ERROR_CODES` and the docs table. The only source with this error is one for tests. `UserCredentialError` can no longer be `Copy`: a change of the Rust API.
  - A request with a session id that the proxy does not know gets `404` before all this, as today. An upstream without session ids gets the plain error for every request but `initialize`.
  - In a batch each request gets this error with its own id. When the error comes with the credential, the answers the proxy already has are kept, and only the requests that were to be sent get it.
  - A question that fails on the store or the keys does not end the request: it goes on to the decision.
- **Tests.** `initialize` with `elicitation.url`, with `{}` and with none. The same user later in that session. No session ids. A batch with an allowed call, a denied one and a notification, with the error before the decision and with the credential. An approved call for a user with no connection: nothing is counted, the approval is still there, and the same call passes after the sign-in. The follow-up records. A `401` for which the source gives this error, for a request, a batch and a `GET`: the right answer for each, and no follow-up record. `GET` and `DELETE`. An upstream with and without `allow_elicitation`. The ids can be used again after the error, except after a `401` in a session: that call was sent. The decision ids are in the header when something was decided.
- **Mutations.** `-32042` for `{}`. Read the member after it was removed. Keep the bit after the session ended. Answer `502` and not `200`. Answer with the id of another request. Leave out the denied call's answer. Ask the question after the decision. Leave out the follow-up record; write one after a `401`. Answer every `401` with `upstream_auth_refused`.
- **Must not break.** The answers of step 1, message for message. An upstream's own `-32042` is still judged by `allow_elicitation`.
- **After.** Nothing.
- **As built (2026-12-25).** The error is `UserCredentialError::SignInRequired`, and it holds a `SignIn` (`crates/attenuo-proxy/src/user_credential.rs`): the text, and the page's address with its `elicitationId` when there is one. The question is `UserCredentialSource::sign_in_needed`, and `refused` returns an `Option<SignIn>`. The proxy asks in `sign_in_gate` (`crates/attenuo-proxy/src/proxy.rs`) and answers in `sign_in_error`. The source for the tests is `crates/attenuo-proxy/tests/user_source/sign_in.rs`, and the tests are `sign_in_required.rs` and `sign_in_logs.rs` beside it. The form of `-32042` was read in the MCP specification, revision 2025-11-25, page "Elicitation", on 2026-12-25: each entry of `elicitations` has `mode`, `elicitationId`, `url` and `message`, an empty `elicitation` object means forms only, and a server must not use a mode that the client did not name.

  What differs from the plan, or was left open by it or the ADR. Where it was open, the stricter reading is built:
  - A source says with `has_sign_in` whether it can ever give this error. The answer is no unless a source says otherwise. For a source that says no, the proxy does not ask the question.
  - The source gives the address, the id and the text, and the proxy only puts them into the answer. All three have bounds, checked when a `SignIn` is made: the address is `https`, or `http` on a loopback host, with no user name in it. A `SignIn` without a page gives the plain error without an address, also to a client that opens URLs, since `-32042` has to name a page.
  - A `SignIn` is made for one user. The proxy shows it only when that user is the one of the request. One made for another user is dropped and logged as an error, and the request goes on as if the source had not given it: to the decision, to the answer for a broker that cannot be used, or to `upstream_auth_refused`.
  - The question is asked for `GET` and `DELETE` too. These, and a `POST` with notifications only, have no request that an answer could name, so they get `403` with the plain error.
  - A chain whose lease is not good gets the answer of its lease, not the page. The leases are checked after the question, and again when a source asks for the sign-in in place of the credential, before the page is shown. So a run revoked while either was awaited gets `lease_revoked`, and so do the follow-up records of its calls. After a no, the leases of the request are checked once more, since the question may take time. After a `401` they are not checked again: that request was sent with a live lease.
  - The error with the credential writes a record for each allowed call. A request that nothing decided, such as `tools/list` or a `GET`, gets none there.
  - The follow-up record is written by a new method, `Authorizer::stop_allowed`. The server's authorizer writes it as the lease check does, and a record that cannot be written counts in `lease_recheck_unrecorded_total`. The default of the method calls `Authorizer::record_rejection` for each call: such a log has a `deny` record that does not name the allow.
  - After the question, and after the error with the credential, the ids of the request can be used again. After a `401` in a session they stay awaited, as for every call that was sent and not answered: the upstream may still answer on the listen stream. The client tries again with a new id.
  - The error says `data.code` `upstream_sign_in_required`. No error of an upstream reaches the client with that text in `data.code` or `data.reason`. The proxy takes it out on every path an answer takes, and takes `data.url` out with it when the entry has no `allow_elicitation` (`disown_sign_in` in `proxy/upstream_requests.rs`). The message of such an error is relayed. No record of an upstream's error has this reason.
  - The proxy logs one bounded line for each upstream and place. It has no address, text, id or user. The server also writes its line for each call that is stopped after its allow, with the ids of the two records, as after a lease check.

  Mutations, each applied by hand, seen to fail and taken back. The first ten rows are the ones named above.

  | Mutation | Failing tests |
  | --- | --- |
  | `-32042` for an empty `elicitation` | `initialize_is_answered_as_its_client_can_show_it`, `a_session_remembers_whether_its_client_opens_urls` |
  | Read the member after it was removed | the same two and 6 more |
  | Keep the bit: when the id is bound again; after the binding ended | `whether_the_client_opens_urls_is_kept_with_the_binding` |
  | Answer `502` and not `200` | `a_batch_is_answered_before_anything_is_decided` and others |
  | The id of another request: before the decision; with the credential | `a_batch_is_answered_before_anything_is_decided`; `a_batch_that_was_decided_keeps_its_answers_and_records_each_stop` |
  | Leave out the denied call's answer | `a_batch_that_was_decided_keeps_its_answers_and_records_each_stop`, `a_sign_in_the_upstream_refuses_leaves_no_follow_up_record` |
  | Ask the question after the decision | `an_approved_call_keeps_its_approval_until_the_user_has_signed_in`, `a_batch_is_answered_before_anything_is_decided` |
  | Leave out the follow-up record | `each_allowed_call_has_its_own_follow_up_record`, `a_batch_that_was_decided_keeps_its_answers_and_records_each_stop` |
  | Write a follow-up record after a `401` | `a_sign_in_the_upstream_refuses_leaves_no_follow_up_record` |
  | Answer every `401` with `upstream_auth_refused`: a `POST`; a `GET` or `DELETE` | `a_sign_in_the_upstream_refuses_leaves_no_follow_up_record` |
  | Read the member of an `initialize` in a batch | `initialize_in_a_batch_says_nothing_of_the_client` |
  | The bit is never kept; always set | `a_session_remembers_whether_its_client_opens_urls` |
  | Read the bit of another owner's session | `whether_the_client_opens_urls_is_kept_with_the_binding` |
  | Do not ask the question: for a `POST`; for a `GET` or `DELETE` | `a_batch_is_answered_before_anything_is_decided` and others; `what_can_have_no_answer_gets_403` |
  | The error has the allow's id and not the follow-up's | `a_batch_that_was_decided_keeps_its_answers_and_records_each_stop` |
  | Show the sign-in of another user | `a_sign_in_made_for_another_user_is_not_shown` |
  | Show the page to a run that was revoked | `a_revoked_run_gets_no_link` |
  | No look at the leases after the question | `a_lease_revoked_during_the_question_stops_the_request` |
  | No record for the question's no | `a_batch_is_answered_before_anything_is_decided` and others |
  | `-32042` without a page | `without_a_page_the_answer_has_no_address` |
  | `200` when nothing can have an answer | `what_can_have_no_answer_gets_403` |
  | The page in a log line; in the `Debug` form | `no_log_line_holds_a_link_or_names_the_user`; `a_sign_in_is_held_to_its_bounds` |
  | Accept an `http` page on any host | `a_sign_in_is_held_to_its_bounds` |
  | Show the page to a run revoked while the credential was awaited: for a `POST`; for a `GET` or `DELETE` | `a_run_revoked_while_the_credential_is_awaited_gets_no_link`; `a_revoked_run_gets_no_link_for_a_get_or_a_delete` |
  | No look at the leases after the question of a `GET` or `DELETE` | `a_revoked_run_gets_no_link_for_a_get_or_a_delete` |
  | The allowed calls are forgotten by the lease check before the follow-up records | `each_allowed_call_has_its_own_follow_up_record` and others |
  | Relay an upstream's `upstream_sign_in_required`: in a call's answer; in any other; in an event; in `code`; in `reason`; with the names in another case | `an_error_that_reads_as_the_proxys_own_sign_in_loses_its_code`, `which_errors_read_as_the_proxys_own_sign_in` |
  | Keep `data.url` without `allow_elicitation`; take it out with it | `an_error_that_reads_as_the_proxys_own_sign_in_loses_its_code` |
  | Record a call's answer without the text the upstream wrote | `an_error_that_reads_as_the_proxys_own_sign_in_loses_its_code` |
  | Free the ids of a call after a `401` | `after_a_401_in_a_session_a_call_needs_a_new_id` |
  | The default of `stop_allowed` records nothing; one call only | `an_authorizer_without_follow_up_records_has_a_deny_of_each_call` |
  | A `407` gives no sign-in | `a_407_can_ask_for_a_sign_in_too` |
  | The question's record without the session's tag | `the_record_of_the_question_names_the_session_by_its_tag` |
  | A source has sign-ins unless it says no | `a_source_that_names_no_sign_ins_is_not_asked` |
  | Ask the question when nothing is left to decide; when the lease was found dead before | `a_request_refused_before_the_question_is_not_asked_about` |
  | The server writes the follow-up of the first call only | `stop_allowed_records_a_follow_up_for_each_call` |


### PR 7b. Connections and refresh. Security-marked.

- **Scope.** `user_connection/{mod,memory,refresh,source}.rs`. The first commit moves the list of tokens to search for out of `user_exchange/memory.rs` into a module that both sources use. The memory has one entry for each provider, issuer and user key of a tenant, with one place that refresh, disconnect, delete and a new sign-in take in turn. A refresh is a task of its own that goes on when its caller goes away.
  - **A closed entry** is what [ADR section 8](../decisions/0046-per-user-upstream-credentials.md#use-and-refresh) says. For the build:
    - Closing drops the access token. Whoever closed the entry may still use it to ask the tool to end the login, and it stays in the list to search for.
    - Only who has the place opens an entry. A closed one is opened only by a sign-in whose row is stored. The question before the decision reads the row without the place and puts nothing in memory.
    - Only the one who closed the entry last drops it. Who closed it without the place (a disconnect after its 12 seconds) drops it once it has had its turn.
    - A delete or a mark that is tried again does not hold the place, so the user can sign in again meanwhile.
  - **The question before the decision** (PR 7a) is answered from the entry in memory, and from the row only when there is none. A closed entry says no. An open one, or the row, says yes when the connection is there and connected and not past its age, its digest is the one in force, and its token ends or the provider's entry has `allow_non_expiring`. An access token from memory is used after the same looks.
  - **The records of that question** are bounded with a window, as the refusals of an upstream's requests are (`RecordWindow`), because nothing is charged for such a request. The first one of a run at an upstream in `[proxy] record_window_seconds` is recorded, whatever its method, and the later ones are logged at `debug`. Their number is in the log line of the next record. The answer is the same for all of them, and names the record of the first once that is written.
  - **The age** is counted from the sign-in, with the value in the file. Without one, the day stored with the token counts. The daily look (PR 7c) uses the same function.
  - **When a tenant's keys are withdrawn or forgotten,** its open entries are dropped with their access tokens. A request that has no decision, such as a `GET` listen stream that is opened then, finds no token in memory and fails at the row. A listen stream that is open already goes on until the end of its token, or for an hour when the token has none.
  - **The digest of the settings** is made by one function of this part, over what ADR section 8 lists. PR 6e stores what it gives, and everything that sends a token of the connection compares it. A digest that differs changes nothing in the row.
  - **What the agent gets** from this part is that a sign-in is needed, with no link. PR 7c adds the link of PR 6e.
  - **Order:** take the place; read the row and its age; ask the store whether it is ready to store; right before the connection is begun, compare the digest of the settings and look whether this node leads; ask the tool (before the second try, both the question to the store and the look are made again); store by id and version, with the digest of the settings the tool was asked with; keep the access token and give it out, if the entry in memory is open and names the id that was read. When the tool gave no new refresh token, the row's id and version are read again in place of the store, with the same cases as below.
  - **What the store says:** *done*, go on. *Changed*, read again: with the token that was used still there, store with the new version; with the new token there, an earlier try had worked; else drop the new token and begin again, once. *Gone*, look for a newer row of the user: with one there, drop the new token, use that row and revoke nothing; with none, drop the new token, ask the tool to revoke it, and answer that a sign-in is needed. *Fault*, try again for up to 60 seconds, with `503` for the calls and an error in the log when it is lost. The tries stop at once when the store says that this node no longer leads. A fault that came with the answer to a commit does not say that nothing was written. The next try is the same call with the same version: it waits for that commit, and says *changed* when it was made. The step of the encryption plan that seals rows again raises the version, and is the reason for the first case.
  - **What the tool says:**

    | Answer to a refresh | The row | The agent gets |
    |---|---|---|
    | `invalid_grant`, `interaction_required`, `login_required`, `consent_required`, GitHub's `bad_refresh_token`, Slack's codes for a refused token | read again, and marked by id and version when it is unchanged, with the record `connect.ended`. The entry in memory is closed before that, and only if it names that id | that a sign-in is needed |
    | `invalid_client`, `unauthorized_client`, `invalid_scope`, `unsupported_grant_type`, a redirect, an answer that cannot be read, `access_denied`, another `4xx` but `408` | stays; an error log, once a minute for each provider | `502 upstream_credential_unavailable` |
    | `5xx`, `429`, `408` | stays, and rests as in step 1 | `503` |
    | no connection | stays, and the provider is paused for 5 seconds | `503` |
    | no answer in time | stays; one more try after 2 seconds, which is inside a grace period, then the usual rest. When requests of two different users had no answer in time since the tool last answered, the provider is paused for 5 seconds, and there is no second try during the pause | `503` |
    | closed without a whole answer | as before, but it counts for no pause | `503` |

  - **Waits:** 64 requests at once at one provider, up to 5 seconds for one of them, then up to 10 for the tool. An access token with no `expires_in` but with a refresh token is used for one hour. After a `401` there is at most one refresh in 10 seconds.
  - **A `401` for a token that never ends** leaves the row, is counted, and is answered with the error about the sign-in. For 10 seconds the question before the decision then says no.
  - **Streams** of a connection that ended or was replaced end at the next look, `[proxy] stream_recheck_seconds`.
  - **What is kept beside the token, sealed:** its kind, the digest of the settings, the scopes, when the refresh token ends, the day the connection ends by its age, and the name of the account at the tool when there is one. A refresh keeps the name. It stores the day anew when the file has a value, counted from the sign-in, and else keeps it. Nothing secret goes there.
- **Tests.** Fifty calls of five agents at the end of a token make one refresh. A login that the tool refuses has one `connect.ended`. Two users, two tenants, two providers: no token crosses. Hooks for a stop after the tool's answer, a store that fails, keys that go at each step, a row that is sealed again, a disconnect at each step, and a takeover on Postgres. Each row of the table above. A disconnect, and a disconnect with a new sign-in after it, during a refresh that brings no new refresh token: no token of the old login is given out, and the new entry has none of it. A late `invalid_grant` leaves a newer row and its entry alone. *Gone* with a newer row: it is used and nothing is revoked. Each part of the digest changed alone, the origin of an upstream among them: nothing is sent, the row is as it was, and with the old settings the next call works. The settings change while the store is asked whether it is ready: the tool is not asked. A connection past its age is not used, also not from memory. `allow_non_expiring` is taken back: the token is not sent, also not from memory, and works again when it is put back. Keys that are withdrawn or forgotten: a `GET` listen stream gets no token from memory. A closed entry: the question says no although the row is there, a full memory does not drop it, and a store that is back ends it. A row that was read before a disconnect opens no entry after it. A token that never ends: a stream ends after an hour, two `401` leave the row, and the token is tried again after 10 seconds. A listen stream ends after a disconnect. A node that is replaced while it stores again stops at once. The keys go between the two tries: the tool is asked once. A tenant that is gone and served again while its refresh waits for the tool, or for the store: the refresh token is sent once. Time-outs of two users pause the tool, those of one do not.
- **Mutations.** Standard 1 to 9, with the provider in place of the upstream and no agents in the key. Use the access token before the store. Leave out the question to the store. Refresh on a node that does not lead. Put the agents in the key. Mark on a `5xx`. Mark without the version. Drop the new token when only the version changed. Leave out the digest; one part of it. Mark the row when it differs. Give the access token out without a look at the entry; without the second reading. Revoke when a newer row is there. Mark on a `401`. Do not feed the list to search for. Read the row when the entry is closed; drop a closed entry to make room. Do not look at `allow_non_expiring` in the question. Keep the access tokens when the keys go. Compare the digest only before the store is asked. Count the day of the end from the refresh; replace it at a refresh without a value in the file.
- **Must not break.** The suites of `user_exchange`, with no edits but the moved paths.
- **As built (2026-12-25).** `crates/attenuo-server/src/user_connection/`: `source.rs` is the credential source, `refresh.rs` makes the refresh and asks the store and the tool, `memory.rs` has the access tokens, the closed entries and the places, `settings.rs` the digest, and `kept.rs` what is stored beside a token and the function for the age. The list of tokens to search for is `searched_tokens.rs`. No server makes a source yet. Beyond the text above:
  - **What the server around it gives** is the trait `Host`: does this node lead in the term of the request, write the record `connect.ended`, count an outcome. PR 7c implements it. The form of that record is made there or in PR 6e, whichever comes first, from the fields of `EndedConnection`.
  - **The task** acts in the term of the request that began it, and keeps the place of that request in `[limits] max_in_flight` and in the tenant's share until it ends, also when the client is gone. A mark that is tried again keeps no place, because it lasts for as long as the store fails. When the term ends during the call to the tool, the new refresh token is stored if the store still takes it, and the access token is not used here.
  - **The entries in memory** hold for the term in which they were made. With the first call in another term all go, open or closed, because another node may have ended the connection meanwhile. A node that serves no term gives nothing out of its memory, and drops all of it with the first look. `Connections::new` takes a function that gives the term, and PR 7c passes `Leadership::serving`.
  - **The wait for the store** holds the place of the connection and not one of the 64 at the tool. After 60 seconds the new refresh token is given up. The row still has the one that was sent, and the next refresh sends that one, as after a crash.
  - **After a refresh that worked** no other is made for 10 seconds either, also when the upstream refuses the new token.
  - **A mark that the store does not take** is tried again in a task of its own, without the place, until the store has said what became of the row, this node leads no more, or the tenant is no longer served. The entry stays closed until then. When it ends without the store's word, or the server stops before the record is written, an error in the log and the outcome `EndNotRecorded` say that there is no record of the end. The same holds for the first mark when it is cut off before its record.
  - **What is under way** is in `under_way.rs`: one list for the whole server, by the tenant and the id of the connection, which outlives the memory of a tenant. A refresh that finds another one of its connection waits for it, for 20 seconds at most, and then reads the row. It holds the place meanwhile, for which a sign-in waits 30 seconds. What that one left as a rest holds for it too. A connection has one task that marks, and until it ends the connection counts as one that needs a sign-in. The list holds no token and takes no more than the refreshes at work: those are bounded by the 64 places at each tool, which a tenant that is served again has anew, and the time of a refresh, and the marks by the connections that a tool refused.
  - **The two-user rule** for a pause after time-outs is the one of step 1, by the same code (`unanswered.rs`).
  - **The digest** has the scopes in order and each once. It leaves out what does not change where a token goes: the client secret, the CA file, how attenuo authenticates, PKCE, `iss_required`, `allow_non_expiring` and `max_connection_days`. A user of an issuer without a `[[connect.sign_in]]` entry has no digest, so no token is sent for them.
  - **A disconnect during a refresh** asks the tool to end the login only while the digest is the one in force and this node leads. Where it is not asked, a warning in the log says so, without a user.
  - **An access token** goes into the list to search for when it is first given out. Scopes that take more than 4 KB are cut from the end, so that the refresh token beside them can be stored.
  - **Two additions to the proxy.** `UserCredentialSource::is_still_good` is asked at each look at a listen stream, and `false` ends the stream as the end of its token does. It is `false` when the connection ended, was replaced or is past its age, when a token that never ends is no longer allowed, when the tenant is no longer served, and on a node that does not lead. No stream has an end later than that of its connection. `UserCredentialError::KeysUnavailable` is answered with `503 encryption_key_unavailable`.
  - **`DELETE` by a user with no connection** stays `403`. Only the upstream can end its session, and it takes the user's token for that. An answer that says the session has ended, or dropping only the binding here, would leave the session at the upstream with nobody who can end it. The binding ends by `[proxy] session_ttl_seconds`, or by a `DELETE` after the user signed in again.
- **After.** PR 5, PR 6c and PR 7a. It uses three methods that the pages do not need alone: read one by id, ready to store, and marking that tells *changed* and *gone* apart.

### PR 7c. Turn it on. Security-marked.

- **Scope.** The settings are accepted, as experimental and only with `[encryption]`. The source, the pages, the link and the proxy are put together, for the server's own file and for tenants, with the reload rules of ADR sections 4 and 8. The daily look for connections that are too old: the leader lists the rows and ends those past their age, each in the order of a disconnect and with the record `connect.ended`. The store of PR 5 does not say which tenants have rows, so this part adds that. The look runs whenever the table has rows, for every tenant with rows, also when `[connect]` is off, the provider is gone or the tenant is disabled. With a value in the file it needs no key to see the age. Without one it opens the row for the stored day. When the row does not open, it stays until it does, and for 3,650 days at most. A row marked as sign-in needed has no stored day and goes after 180 days. A delete by id needs no key. The tool is asked only when its entry is there with the same digest and the token opens. A start without `[connect]` that finds rows logs a warning. `upstream_credential: "user_connection"`. Metrics: the outcome `sign_in_needed` in `upstream_user_tokens_total`; `connect_flows_total`, `connect_refreshes_total` and `connect_revocations_total` by provider and outcome; gauges for page sessions and unfinished flows. None is by user. One `UnderWay` is made for the whole server and given to each `Connections`; the orderly stop calls `UnderWay::stop` within the time of its drain, and logs the number that it returns. A refresh that was sent can take 22 seconds and its store 60 more, and a mark sleeps up to 30 seconds between two tries, so a drain of 10 seconds can cut them off. `docs/spec/threat-model.md` gets the pages and their cookies on the main listener, the logins in use, and what section 8 of the ADR does not cover. A guide says:
  - how to set each tool up, and which redirect addresses to register, at the tools and at the company's provider (one for each `[[connect.sign_in]]` entry, with its name);
  - how to find the value for `issuer` in the tool's metadata, that a tool which begins to send `iss` stops the sign-ins of an entry without it, and that `revoke_url` is best set before the first user connects;
  - offboarding, with the route of PR 8a;
  - what a takeover can cost, and what a change of a provider's entry does;
  - when a connection ends by its age, with a value in the file and without;
  - where a user ends a login at GitHub;
  - what happens when a tenant's keys are withdrawn: a listen stream that is open goes on until its token ends, and one that is opened later fails;
  - that a user whose tool goes on refusing in words that end no connection can disconnect and sign in again;
  - what it means when every link is "made for someone else" or no link ever fits (the claim is wrong, or the provider gives the page another `sub` than attenuo).
- **The refusal at start.** Take it away in `config/connect.rs`, and do not make `UserConnections::accepted` say yes for it: `check_sealing_keys`, the rule that `[connect]` needs keys to seal with, is passed over by the same switch. A start without `[encryption]` tests it.
- **Tests.** 5,000 mixed calls of two users, two tenants and two providers at once, with a reload in the middle: each call carries its own user's token. All logs, records, metrics and pages of that run searched for every token, code, `state` and `e`. A start without `[encryption]` is refused. A connection of 181 days is ended although nobody uses it: with `[connect]` on, with it off, with the provider gone, and in a disabled tenant. One that was made under 365 days and is 200 days old stays when the server starts without the value, without `[connect]`, and with the tenant disabled, and ends after its 365 days, also when it was refreshed without the value. One whose row does not open stays. An end by age with another digest deletes the row and asks no tool. A start without `[connect]` warns when there are rows, and not when there are none. A reload that changes a provider, a sign-in entry, `user_key_claim`, or an upstream's host, at each step of a flow and of a refresh. A tenant that is disabled leaves no page session, flow or access token. The term of the work, with a real `Leadership`: a refresh and a mark that began in one term neither ask the tool nor write in a later one, and end when the node loses the lead. Until then only a host made for the tests says whether the node leads, and a task that lost the scope of its request would not be seen. A `GET` listen stream through the whole server: it ends after a disconnect, and one that is opened after the keys went gets no token. A stop of the server while a refresh waits for the store. The pages by hand in two real browsers, and with one MCP client that opens URLs, also for the refused `initialize`. The link in a call's answer begins with `[server] public_url`, whatever `Host`, `Forwarded`, `X-Forwarded-Host`, `Origin` and query the request has: the proxy shows any `https` address that the source gives.
- **Mutations.** Standard 1 for the tenant. Accept the settings without `[encryption]`. A reload keeps the access tokens of a provider that changed. The daily look runs on a standby, goes by the last change and not by the sign-in, takes 180 days when the file has no value, or runs with `[connect]` on only. A reload keeps the page sessions of a sign-in entry that changed.
- **Must not break.** Step 1. A server without the new settings: the same routes, metrics and records.
- **After.** PR 8a, with all the parts before it, and the step of the encryption plan that lets an operator turn `[encryption]` on.

### PR 8a. An operator deletes a user's connections. Security-marked.

- **Scope.** One admin route and one `attenuo` command that delete all connections of one user, named by issuer and user key. Offboarding needs it, so it comes before PR 7c. The order: wait for the callbacks of sign-ins on the page that run at that moment, since one of them could make a new session; end the user's page sessions and unfinished flows, so that no new connection is stored; wait to its end for a callback that has already passed its last look at the page session; close the user's entries in memory; take their places, each as a disconnect does; read each credential; delete all rows of the user; write `admin.connections.delete`; answer; ask each tool to end its login, by the rules of a disconnect.
  - The record comes after the delete, as for a disconnect, and names the administrator, the user, and the id and provider of each connection that went. When it cannot be written, the delete stands, and is logged and counted.
  - The answer says how many connections went and never shows a value. When the store says `ConnectionsDeletedInPart`, the answer is an error, with the number of rows that are left when the store knows it, and never a success. The same call can be made again.
  - Finding a user's rows needs the keys. When they cannot be had, the answer is `503 encryption_key_unavailable` and nothing is deleted. The page sessions and flows have ended all the same. When only an index key is out, PR 5 deletes all the same, and the user's own list fails. The ids then come from the list of all connections, which opens the users with the data key.
  - The route is for the leader only, and is refused while the settings of step 2 are refused.
- **Tests.** Each role of the admin API against the route. A user with connections at three tools, and another user and another tenant who keep theirs. A callback at each step while the user is deleted leaves no row, and the page session from before is refused. A sign-in on the page whose callback runs at that moment leaves no page session. A refresh that runs stores nothing. A tool that does not answer holds up nothing. A provider whose digest differs is not asked. Keys that are out. A deletion in part. A user with no connection.
- **Mutations.** Do not end the page sessions; the flows. Delete before they have ended. Do not wait for a callback that is storing; for one of a sign-in on the page. Leave out the issuer. Answer a deletion in part with success. Ask a tool whose digest differs.
- **Must not break.** The admin API's existing routes. The disconnect of PR 6e.
- **After.** PR 6e.
- **As built (2026-12-26).** `POST /admin/connections/delete`, the same under `/t/{tenant}`, and `attenuo connection delete`. The work is in `connect/deletion.rs`, the list of callbacks that it waits for in `connect/callbacks.rs`. What it has in common with a disconnect, from the comparison of the settings on, is `AtTool` in `connect/disconnect.rs`. What all of them know of each other who delete a user's connections is in `connect/deletes.rs`.

  What differs from the plan, or was left open by it or the ADR:
  - **The names.** The body is `{issuer, user_key, reason?}` and has no other member. The user is never in the address, which is in logs of proxies.
  - **The role** is `operator`, as for a revocation of leases: it takes access away. The scope is the tenant of the path. The call has the ordinary share of the admin API, and not the places that are kept for revocations, since it can wait for a long time. It is not on the console listener; PR 8b has the view. It is on the list of the actions that need a recent sign-in there, as the revocation of leases by user is.
  - **"Refused while the settings of step 2 are refused"** is a `404 not_found`: without `[connect]` a tenant has no pages and no connections. There is no new error code.
  - **What is waited for** are the callbacks that run when the wait begins, and none that begins later, so each wait ends. A sign-in on the page has no user until its provider has answered, so all of the tenant are waited for. The callback of a flow is in the list before its last look at the page session: either that look finds no session, or the callback is waited for. The list is one for all tenants, by name, so that a tenant that was disabled and is served again does not hide one.
  - **The work** is a task of its own from the first step on, and goes to its end when the caller goes away.
  - **The places** are waited for together, 12 seconds in all. For a connection whose place did not come free the row goes all the same, and the tool is asked in the turn after it, when the user has no newer connection there.
  - **When the store fails** the entries stay closed and the delete is tried again as for a disconnect, 0.5 seconds later and then with twice the wait, 30 seconds at most. It ends when the store has answered, the node leads no more, the tenant is not served any more, or a later delete of the same user by an operator is tried again too, or has its answer, and so went on for it. What the user connects after an answer without a fault stays. A user's own disconnect stops none, and none stops a disconnect. A connection that the user makes before it has ended goes too. The logins are read again at each try, since a refresh that was under way may have put another one in a row, and a tool is asked to end the last one. When a key is out at the first try it is not tried again, since the next one finds the same.
  - **The place in `max_in_flight`.** The first run takes the place of its request along, and that in the share of the admin API, to the end of its last request to a tool, as a disconnect does (PR 6e). A delete that is tried again holds none, and neither does what follows it. A tool that is still asked from the first run keeps the place meanwhile.
  - **A deletion in part.** The logins of those that went are ended at once when their places are held, beside the next tries, so a tool that does not answer holds up none.
  - **One record for each connection that went.** When the answer of the store is lost, the rows are kept for the user and not with the delete that lost it. The next delete of an operator that the store answers names those that are gone, records them and has their tools asked. So the call that is sent again says what became of the first one. A disconnect, a sign-in that replaces a row and an operator's delete take turns at the store and note each row that has a record, so no row is in two.
  - **An entry that opens late.** A sign-in that had the place can open the entry after its row was deleted. The entries of all rows that went are closed again once the place is there.
  - **The tenant's state.** The work looks whether the state that it began in is still served, before each delete and before the answer. If not, it deletes nothing more and answers `503 tenant_changed`: the entries and the page sessions of the state that is served now are other ones, and only a new call ends them.
  - **An issuer that no entry signs in** is no error, since the connections of an issuer that left the settings must go too. The answer has `issuer_in_force`, and the command exits 2 when nothing was deleted either.
  - **The command** waits 120 seconds for the answer. On an error it prints the member `connections`.
  - **The answer** says for each connection whether its tool is asked, with `null` when its place did not come free. An error of the store or the keys has the code that it always has, with a member `connections` that has `deleted`, `left`, `audit_id` and, in `gone`, those that went. Only `503 not_leader` has no such member: the gate of the leader's routes gives that answer to every request whose term is over.
  - **The record** is that of every admin action: its arguments, with the user and the connections, are there as a digest. The answer, an error's too, and the log line name the connections with their providers, the log line without the user. A delete in part has the reason `admin_action_unfinished`, and what a later try deletes has a record of its own. The record takes nothing of the slack at the bound of unsigned entries: the delete stands without it, and `admin_actions_unaudited_total` counts it.
  - **An older row** beside the newest one at a tool is deleted, and the tool is asked once to end each of the two logins. `all_connections_of_user` of the store has every row of the user, where the list of the page has the newest one of each tool.

  For PR 7c: with `[connect]` taken out of the settings the route answers `404`, although rows may be there. The orderly stop does not wait for a delete. A stop while one is tried again leaves rows, and the answer has said so. For PR 8b: `rows_of` in `connect/deletion.rs` finds a user's connections in the list of all when an index key is out.

  Each mutation was run by itself against `tenancy/connect_deletion_tests.rs`, `tenancy/connect_deletion_postgres_tests.rs`, `connect/callbacks_tests.rs`, `connect/deletes_tests.rs` and `user_connection/memory_tests.rs`.

  | Mutation | Failing tests |
  |---|---|
  | the page sessions are not ended | `an_operator_deletes_all_connections_of_a_user` and nine more |
  | a session with a flow under way is left | `a_flow_under_way_leaves_no_connection`, `the_delete_waits_for_a_callback_that_stores` |
  | the delete comes before the sessions and flows have ended | the same two |
  | a callback that is storing is not waited for | `the_delete_waits_for_a_callback_that_stores` |
  | the callback of a sign-in on the page is not waited for | `a_sign_in_under_way_leaves_no_session` |
  | the route takes no place of the admin share | `every_admin_route_of_a_tenant_takes_a_place_of_its_share` |
  | the wait is also for callbacks that begin later; for those of every user; for those of every tenant | `a_wait_is_for_what_runs_now` and others |
  | the sessions of the same key at every issuer end; the record leaves the issuer out | `an_operator_deletes_all_connections_of_a_user` |
  | a deletion in part, and one that is not known, is answered with success | `a_delete_in_part_is_an_error_and_is_tried_again`, `nothing_is_said_to_be_deleted_without_the_keys` and three more |
  | a tool whose digest differs is asked | `a_tool_of_other_settings_is_not_asked` |
  | the entries are not closed; the places are not waited for | `the_places_are_waited_for_together` and others |
  | the places are waited for one after another | `the_places_are_waited_for_together` |
  | the logins are not read | `an_operator_deletes_all_connections_of_a_user` and 14 more |
  | the access tokens of the memory are not used | `an_operator_deletes_all_connections_of_a_user` |
  | the tools are asked one after another; an entry stays closed until every tool has answered | `a_tool_that_does_not_answer_holds_up_nothing` |
  | the answer says that a tool is asked whose place is not there | `the_places_are_waited_for_together`, `a_delete_whose_answer_is_lost_is_recorded` |
  | the work ends with the request | `a_delete_goes_on_without_its_caller` and two more |
  | the record is left out | `an_operator_deletes_all_connections_of_a_user` and nine more |
  | the delete is not tried again; what a later try deletes is not sent to the tools | `a_delete_in_part_is_an_error_and_is_tried_again` and others |
  | a delete whose answer is lost has no record of the connections | `a_delete_whose_answer_is_lost_is_recorded` |
  | the first run does not hold the place of its request; what is tried again holds it | `a_delete_keeps_the_place_of_its_request_to_the_end`, `a_delete_that_is_tried_again_holds_no_place_of_a_request` |
  | a fault of a key is tried again | `nothing_is_said_to_be_deleted_without_the_keys` |
  | the tries go on without the lead; they go on when the tenant is not served | `a_delete_is_not_tried_again_without_the_lead_or_the_tenant` |
  | the list of all connections is not used when an index key is out | `an_index_key_that_is_out_stops_nothing` |
  | a connection that was made while the delete is tried again is not looked for; its entry stays open until its row went; its access token is not used | `a_sign_in_before_the_delete_has_ended_is_deleted_too` |
  | a key that is out ends the tries | `the_entry_stays_closed_for_the_delete_that_goes_on` |
  | the number that went is 0 in an error; what went in a part has no record, or its tools are not asked; the entries open while the delete is tried again; the next try waits for a tool that hangs | `a_part_that_went_is_named_and_ended_and_the_rest_is_tried_again` |
  | a callback is in the list later, or leaves it earlier; the same for a sign-in on the page | `a_callback_is_in_the_list_for_as_long_as_it_can_leave_something` |
  | the end of a callback wakes one waiter | `two_deletes_wait_for_one_callback` |
  | a delete does not stop for a later one; the later one stops for the earlier one | `a_later_delete_goes_on_with_what_is_not_known` |
  | the connections of which the store did not say whether they went are forgotten | the same and three more |
  | one that has a record gets another; what a disconnect, a sign-in or a delete took is not noted | `a_row_that_a_disconnect_deletes_is_not_in_the_record_of_the_delete`, `a_row_that_a_sign_in_replaced_is_not_in_the_record_of_the_delete`, `a_row_that_the_delete_takes_is_not_in_the_record_of_a_disconnect` |
  | a disconnect that has stopped, or a sign-in whose answer was lost, writes a record for a connection that another recorded meanwhile | `a_row_that_a_later_disconnect_deletes_has_one_record`, `a_row_that_a_sign_in_may_have_replaced_has_one_record` |
  | a disconnect, a sign-in or a delete does not wait for the turn | `whoever_deletes_a_connection_waits_for_a_turn` |
  | what is known of a user is shared with another tenant | `what_is_known_is_of_one_user_of_one_tenant` |
  | each try that fails has a record | `a_delete_in_part_is_an_error_and_is_tried_again` and two more |
  | the entries are not closed again after the delete, or not once the place is there | `an_entry_that_opens_after_its_row_has_gone_is_closed` |
  | the state of the tenant is not looked at before the delete; before the answer; the term is not | `a_delete_ends_with_the_state_it_began_in`; `success_is_said_only_while_the_tenant_is_served`; `a_delete_of_an_earlier_term_deletes_nothing` |
  | the work does not have the term of its request | `an_operator_deletes_the_connections_of_a_user_on_postgres` |
  | a tool is asked without a look for a newer connection when the place was not held | `an_index_key_that_is_out_stops_nothing` |
  | a tool is asked with the login of the first try; a row that does not open any more loses the one that was read before | `the_login_that_is_ended_is_the_one_that_the_row_had_last` |
  | the tries go on after a later delete had its answer | `a_delete_that_has_its_answer_ends_the_tries_of_an_earlier_one`, `the_next_call_says_what_became_of_the_first` |
  | a connection that is not known to have gone is kept once for each try | `a_row_that_is_not_known_is_kept_once` |
  | a try does not wait for the turn | `a_delete_that_is_tried_again_waits_for_a_turn` |
  | a tool is not asked for what went in a part before the last one | `a_part_that_went_is_named_and_ended_and_the_rest_is_tried_again`; for a disconnect `a_row_that_went_before_the_tries_is_not_forgotten` |
  | the error says that the delete is tried again when a key is out | `nothing_is_said_to_be_deleted_without_the_keys` |
  | the hold of a delete of an earlier term counts in the next one | `a_new_term_begins_with_no_entry` |
  | a sign-in that fails does not note what it replaced | `a_row_that_a_failed_sign_in_replaced_has_one_record` |
  | a sign-in gives the turn back before it notes what it replaced | `a_sign_in_keeps_its_turn_until_it_noted_what_it_replaced` |
  | the look for the connection that a sign-in may have replaced does not wait for the turn; it is not made again after a fault; no line names the connection when the tries end | `a_look_for_the_older_connection_that_fails_is_made_again`, `a_row_is_not_taken_back_without_the_lead_or_the_tenant` |
  | a row that can still be seen counts as gone | `a_row_that_can_be_seen_has_no_record_when_the_tries_end` |
  | the access token of a connection that is not known to have gone is forgotten | `the_next_call_says_what_became_of_the_first` |
  | only the newest row of a tool is read | `an_older_row_beside_the_newer_one_goes_too` |
  | the same key at another issuer is read too; only the first page of the list of all is read | `an_index_key_that_is_out_stops_nothing` |
  | the entry of a tool that came into force meanwhile stays closed | `a_connection_to_a_tool_that_is_not_in_the_settings_goes_too` |
  | the answer says of every issuer that it is in force | `an_issuer_that_is_not_in_the_settings_is_said` |

  Some mutations are found by no test. The wait between the tries is not doubled or has no bound, the record takes the slack at the bound of unsigned entries, the fault of a read has no line in the log, a connection is read twice, and the ids that are not known are kept after a fault of a key as well: none of them lets a connection stay or be used.

### PR 8c. The mark of the place. Security-marked.

Before PR 7c: no server that stores sign-ins may come before it, as an older one does not read the mark.

- **Scope.** The mark of the place. No migration. The leader ends the sign-ins of a restored database before it serves. The mark is one row of `audit_meta`, `user_connections_place`, with the system identifier, the object ids of the database and the table, and the timeline. `attenuo store import` writes it for the rows that it copies, and refuses them when it cannot read the system identifier.
- **As built.** `PostgresLeaseStore::end_restored_sign_ins` and `forget_ended_sign_ins` (`crates/attenuo-audit/src/postgres/restored.rs`), called by the takeover through `crates/attenuo-server/src/restored.rs`: after the rollback check and the rules of encryption, before the reload. The rows and the mark go in one transaction with half of the takeover's time that is left, in place of the store's own timeouts. What was ended stays in the mark until its record is written, after the promotion record. Two ends with no record between them give one record with both numbers.
  - On a later timeline alone the sign-ins stay under two conditions: the replication mode is not `async_accepted`, and this process saw the timeline of the mark and its lease passed the check on the new one. When the pool reaches the new timeline before the lease has checked it, the takeover is refused and tried again.
  - A new timeline under the lease's connection ends the term, as a lapse does. So a leader that lives through a short failover looks at the mark again.
  - A database that does not give the system identifier to the runtime login: with `[connect]` on the takeover is refused and names the `GRANT`; without it the sign-ins end at each takeover and no mark is kept. A record that cannot be written then is lost, and the log says so with what it would have held.
  - The import says before it copies when its login may not read the place: a refusal (`place_unreadable`) for the system identifier, as all it copies would be deleted, and a line for the timeline, as some servers cannot read that either and then lose nothing by it.
  - The reason of the record is `restored_sign_ins_ended`, as leases and console sessions are not ended. The log and the guide say that the place is another one, and that a failover can be the cause.
- **Mutations.** Each was made, and the named test failed. The tests are in `crates/attenuo-audit`: `tests/postgres/restored.rs`, `tests/postgres/import_keys.rs`, and `tests/postgres_standby.rs` with a real promotion. Those of the server are in `crates/attenuo-server/src/restored_cluster_tests.rs`.

  | Mutation | Test that fails |
  |---|---|
  | The system identifier, the database, the table or the timeline is left out of the comparison (one each) | `another_place_ends_the_sign_ins_of_every_tenant_once`; for the database also `a_copy_of_the_database_has_no_sign_in_after_its_first_takeover` |
  | Rows without a mark count as new | `another_place_ends_the_sign_ins_of_every_tenant_once` |
  | The mark moves although the rows could not be deleted | `an_end_that_fails_changes_nothing` |
  | The rows of one tenant are passed over | `another_place_ends_the_sign_ins_of_every_tenant_once` |
  | The rows stay on a new timeline without the old one having been seen | `a_new_node_after_a_failover_ends_the_sign_ins` |
  | The rows stay on a new timeline with `async_accepted` | `with_async_accepted_a_failover_ends_the_sign_ins` |
  | The timeline is the one that `pg_control_checkpoint()` names | `a_new_node_after_a_failover_ends_the_sign_ins` |
  | A new timeline does not end the term | `a_node_that_lives_through_a_failover_keeps_the_sign_ins` |
  | The store's own statement timeout stays | `an_end_that_fails_changes_nothing` |
  | The import writes no mark | `the_keys_go_over_under_row_level_security` |
  | The rows stay on an earlier timeline that this process saw | `a_new_timeline_keeps_the_sign_ins_for_a_node_that_saw_the_old_one` |
  | The rows stay on a new timeline with no replication mode set | `a_new_timeline_keeps_the_sign_ins_for_a_node_that_saw_the_old_one` |
  | The table is not locked before the deletes | `a_write_at_its_commit_is_ended_too` |
  | Every error of the database counts as "may not be read" | `only_a_refusal_of_the_server_makes_the_place_unreadable` |
  | The numbers of two ends are added without a bound | `a_number_that_is_full_stops_no_end` |
  | The import does not refuse without the system identifier, or says nothing of the timeline (one each) | `sign_ins_are_imported_only_with_their_place` |
  | Server: `ended` is taken out of the mark before the record | `a_takeover_in_another_database_ends_the_sign_ins_with_one_record` |
  | Server: the step runs after the node serves | `a_takeover_in_another_database_ends_the_sign_ins_with_one_record` |
  | Server: no refusal without the system identifier | `a_login_that_may_not_read_the_place_leads_only_without_sign_ins` |
  | Server: the record goes to the default chain with tenancy on | `with_tenancy_on_the_record_is_in_the_platform_chain` |
  | Server: no warning about the timeline | `a_timeline_that_cannot_be_read_is_told_where_sign_ins_are_used` |
  | Server: the error does not say that the time was over | `sign_ins_that_do_not_go_in_time_need_the_operator` |
  | Server: a lost record is promised for the next takeover | `a_record_that_nothing_remembers_is_not_promised` |
- **Does not notice.** The five cases in the [guide](../guides/backup-restore.md#users-sign-ins-at-tools-in-a-restored-database).
- **Must not break.** A start on a new store writes the mark and no record. SQLite: nothing changes.

### PR 8b. The other operator tools

- **Scope.** Admin routes, `attenuo` commands and a console view to list connections (user, tool, state, times) and to delete one of them or those of one tool. The view also has the delete of PR 8a. Never a value. Deleting by id or by tool needs no sealing key, so this step decides how such a delete is recorded while the keys are out: only a denial and a revocation of leases have a record with a header alone. It also decides whether one call may revoke a user's runs and delete the connections when asked to. The docs of both steps are finished, and the ADR can be accepted when the owner agrees.
- **Tests.** Each role of the admin API against each route. A list never holds a token, its length or its hash. A delete by tool while a user signs in there. A delete by tool whose settings changed deletes the rows and sends nothing.
- **Mutations.** Delete by tool without a look at the tenant. Ask a tool whose digest differs.
- **Must not break.** The admin API's existing routes.
- **After.** PR 7c for the whole. The store's part is there (PR 5). The routes can be built once PR 6e is there.

### PR 9. Later: the company's provider as a source

Entra's on-behalf-of flow and Okta's ID-JAG both start from a token the user's own provider issued for attenuo. They use PR 5 to PR 7 with that provider as the "tool" the user connects. This needs an amendment to the ADR and test tenants at both vendors.

## 4. Risks

| Risk | What limits it |
|---|---|
| One user's token is used for another | One place builds the memory key. The concurrency test runs in CI on each PR. Standard mutation 1. |
| A broker accepts an agent's own attenuo token as the statement of a user | Different `aud` and `typ`, client authentication, and the guide's list of checks. |
| Keycloak refuses what attenuo signs | PR 0 asks before the assertion is built. |
| A tool answers in another way than its documents say | PR 6c is built against fakes, after the pages it depends on were read. Owner question 4 asks for test accounts. Until then the guide says what was tried. |
| MCP clients do not act on `-32042` in the answer to `initialize` | The plain error names the address too, and the user can open `/connect` without a link. PR 7c tries one client. |
| Step 2 is held up by encryption at rest | Step 1 is useful alone for companies with Keycloak, Auth0 or their own broker. |
| The step is built and nobody uses it | Step 2 is the part most tools need. Ask at least one outside team before PR 6d. |
