---
status: proposed
date: 2026-12-22
decision-makers: []
consulted: []
informed: []
---

# ADR-0046. An upstream can be called with the user's own token: exchanged at a broker the company runs, or kept from a sign-in the user did once, and never replaced by a shared secret

## Context and Problem Statement

[ADR-0030](0030-upstream-credentials.md) lets the proxy add a credential to the requests it sends to an upstream. It is one secret per upstream, the same for every user. So GitHub sees one account whoever asked, the account needs every right that any user needs, and only attenuo's audit log knows the user. ADR-0030 lists the user's own token as a follow-up (its option D).

What companies ask for is the other way round: when an agent acts for Alice, the tool should see Alice, with Alice's rights.

Every token the proxy verifies names its user: `chain.originating_user` holds the `iss` and `sub` of the identity provider's credential that started the run, and the issuer's signature covers them (`ou_sig`). What is missing is a way from that name to a token of that user at the upstream. attenuo does not have one: the ID token or ID-JAG shown at `POST /token` is checked and dropped, and it was issued for the agent's client, not for the upstream.

How does the proxy get an upstream token for exactly the user of the run, without the agent seeing it, without mixing two users, and without keeping more secrets than it must?

## Decision Drivers

- Everything ADR-0030 promises still holds: the gate before any request, nothing sent for a denied call, only to the configured URL, no redirects, the echo check (with the limits in section 6), and no secret in a log line, error, audit record, metric, trace or admin answer.
- A token of one user is never sent for another. This is the worst failure this feature can have.
- The user comes from the verified chain only. Nothing in a request can name one.
- No fallback. When the user's token cannot be had, the call fails. It never goes out with a shared secret or with none.
- Keep as few stored secrets as possible, and none in clear.
- It must work with what identity providers and tools accept today, and say plainly where it does not.
- Off unless configured. The hash of every existing audit record stays the same.

## What providers accept (checked 2026-12-22)

The choice depends on facts outside this repository. They were read in the vendors' documents on that date. Keycloak was also run locally (see [Facts](#facts-not-verified)).

| Service | What it accepts | What that means here |
| --- | --- | --- |
| [Keycloak](https://www.keycloak.org/securing-apps/jwt-authorization-grant) | A JWT signed by a trusted external issuer, as an RFC 7523 `jwt-bearer` grant ([supported since 26.6](https://www.keycloak.org/2026/04/keycloak-2660-released)). `aud` must be one value, a `jti` is accepted once, and the JWT may live 5 minutes at most by default. The user must already be linked to that issuer. No refresh token comes back. | Works with an assertion attenuo signs. |
| [Auth0](https://auth0.com/docs/api/authentication/custom-token-exchange/get-token) | RFC 8693 token exchange with a `subject_token` of any issuer, checked by code the customer writes. `subject_token_type` must be a URI the customer owns. | Works with an assertion attenuo signs, with a configurable token type. |
| A broker the company wrote | Usually RFC 8693. | Works when it trusts attenuo's keys. |
| [Okta](https://support.okta.com/help/s/article/okta-token-exchange-grant-support-for-subject-tokens-issued-by-third-party-identity-providers) | Token exchange of tokens that the same Okta organization issued. Tokens of other issuers are refused. | An assertion attenuo signs does not work. |
| [Microsoft Entra ID](https://learn.microsoft.com/entra/identity-platform/v2-oauth2-on-behalf-of-flow) | Its on-behalf-of flow takes an access token whose audience is the calling app. It is not RFC 8693. | An assertion attenuo signs does not work. |
| [GitHub](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/refreshing-user-access-tokens) (GitHub Apps) | The user signs in once. The access token lasts 8 hours, the refresh token 6 months, and each refresh replaces both. | Needs a stored refresh token. |
| [Slack](https://docs.slack.dev/ai/slack-mcp-server/) (its MCP server) | The user signs in once, through a Slack app registered in advance. No dynamic registration. Also an [ID-JAG from the company's identity provider](https://docs.slack.dev/authentication/enterprise-managed-authorization), on the Enterprise Grid plan. | Needs a stored token, or the company's identity provider as a source. |

So no single method covers them. A company with Keycloak, Auth0 or its own broker can be served without attenuo storing anything. A company with Okta or Entra ID and hosted tools cannot: someone has to hold a refresh token for the user.

## Considered Options

- A. Forward the user's own credential from hop 0 (the ID token) to the upstream or the broker.
- B. attenuo signs a short statement of who the user is, and exchanges it for an upstream token at a token endpoint the company runs. Nothing is stored.
- C. The user signs in to each tool once through attenuo (authorization code with PKCE). attenuo keeps the refresh token.
- D. B first, then C, behind one interface in the proxy.
- E. Leave it to an outside token vault, and call that vault's own API.

## Decision Outcome

Chosen option: D.

B is built first. It stores nothing, needs no schema change, and brings the part both need: a credential that is looked up for each request. C is what GitHub, Slack and most hosted tools need, so B alone does not finish the job. C waits for encryption at rest ([ADR-0040](0040-customer-held-encryption-keys.md)), because it stores the most valuable secrets attenuo would ever hold.

The steps are in the [plan](../design/per-user-credentials-plan.md).

### 1. One credential per upstream, of one kind

```toml
[[token_brokers]]
name = "corp"
token_url = "https://sso.example.com/realms/corp/protocol/openid-connect/token"
grant = "jwt_bearer"                             # or "token_exchange"
assertion_audience = "https://sso.example.com/realms/corp"
idp = "https://idp.example.com"                  # whose users: the issuer of one [[idps]] entry
client_id = "attenuo-proxy"
client_auth = "client_secret_basic"              # or "client_secret_post"
client_secret_path = "/run/secrets/attenuo-broker-secret"
# max_cache_seconds = 300                        # 30 to 3600
# ca_pem_path = "/etc/attenuo/broker-ca.pem"
# subject_token_type = "..."                     # with "token_exchange" only

[[upstreams]]
name = "jira"
url = "https://jira-mcp.example.com/mcp"

[upstreams.credential]
kind = "user_exchange"
broker = "corp"
scope = "jira.read jira.write"                   # and/or resource, audience
```

`kind = "bearer"` and `"header"` stay as they are. The second step adds `kind = "user_connection"` with `provider`, the name of an `[[upstream_providers]]` entry. An upstream has one kind. There is no "the user's token, or else the shared one" setting: an agent that could make the first fail would get the rights of the second.

The keys of one kind are refused with another. `allow_insecure_http` is refused with a user credential: the upstream is `https://` or on a loopback host. A `[[token_brokers]]` entry that no upstream uses is allowed, with a warning. A change to a broker, its secret or an upstream takes a restart, as for ADR-0030. In a tenant's files it takes a tenants reload (ADR-0039), and section 4 says what that does to the tokens in memory.

### 2. Who the user is

The user is the pair of `originating_user.issuer` and a **user key**. The user key is `originating_user.subject`, unless the `[[idps]]` entry sets `user_key_claim = "oid"`.

The setting exists because of `sub` at Entra ID. There, `sub` is different for each application, so the same person has one `sub` through one agent's client and another through the next, and `oid` is the claim that stays the same. attenuo reads it from the attributes the token already carries, so it must be in the entry's `attribute_claims`, or the server does not start. Its value must be a string that passes the rules for `sub` (1 to 255 bytes, no control or invisible formatting character, no white space at either end). A run without it is refused. `"sub"` and `"oid"` are the only values the setting takes. Claims such as `email`, `upn` or `nickname` can be changed, some by the user, or given to another person later. Another stable claim can be added when a provider needs it.

**Only users of the entry's identity provider.** For an upstream with a user credential, the gate of ADR-0030 also checks that `originating_user.issuer` is the broker's `idp`, byte for byte, and that the user key is there. A run that fails gets `403`, `-32003`, reason `upstream_user_not_eligible`, with a `deny` record, before its body is read.

**No workloads.** A workload of a `[[wag_issuers]]` entry ([ADR-0042](0042-workload-authorization-grant-intake.md)) is not a person, so it has no account to act with. An issuer may be both an `[[idps]]` and a `[[wag_issuers]]` entry, and then the issuer alone does not tell a workload from a user. So the server refuses to start when the `idp` of a broker is also the issuer of a `[[wag_issuers]]` entry.

**One provider per broker.** The broker knows the user by attenuo's issuer and the `sub` attenuo states. If users of two providers came to it that way, user `1001` of one would be user `1001` of the other. So two `[[token_brokers]]` entries of one deployment or tenant with the same `token_url` or the same `assertion_audience` must have the same `idp`. URLs are compared in their normal form here and in every other start check.

**Not with the development root mint.** `POST /admin/root-token` lets an admin name any user, unchecked. With a user credential that would be a way to act as anyone at the upstream. The server refuses to start with `[dev] allow_root_mint = true` and a user credential in its own file. A tenant with a user credential is not loaded with that setting, and the server and the other tenants start.

**Runs from before.** A root token minted before that switch was turned off, and a workload's run from before its `[[wag_issuers]]` entry was removed, live until they expire. The server cannot tell them from a user's run. So the guide says: after either change, wait for the longest `[issuer] max_ttl_seconds` in force since then, or revoke those runs, before giving an upstream the first user credential for that provider.

### 3. The exchange

**What attenuo signs.** A JWT with header `typ` `attenuo-user+jwt`, signed with the key that signs attenuo's tokens:

```json
{
  "iss": "https://attenuo.example.com",
  "sub": "<user key>",
  "aud": "https://sso.example.com/realms/corp",
  "iat": 1798000000,
  "exp": 1798000060,
  "jti": "<128 random bits>",
  "sub_id": { "format": "iss_sub", "iss": "https://idp.example.com", "sub": "<user key>" },
  "act": { "sub": "agent:triage", "act": { "sub": "agent:planner" } }
}
```

- The header has `typ`, `alg` (`EdDSA`) and `kid`, and nothing else.
- It lives 60 seconds and is used for one request. A retry gets a new one.
- `sub_id` (RFC 9493) says which provider the user belongs to. `sub` alone does not. With `user_key_claim = "oid"` it is left out: `iss_sub` stands for the provider's own `sub`, and an `oid` is not that.
- `act` is the chain of agents, nested as in RFC 8693 section 4.1 and as in attenuo's own tokens. The broker then knows that an agent acts for the user, and which one. A broker may ignore it.
- No email, role, capability or lease goes in. The broker decides what the user may do.
- The broker checks it with the keys attenuo already publishes at `/.well-known/jwks.json`.

**With delegated token keys** ([ADR-0041](0041-cloud-kms-and-hsm-signers.md#the-delegated-key), not built into the server yet) the delegated key signs the statement, as it signs a token. A broker can check it with the JWKS alone: a delegated key is an ordinary entry there, listed for as long as anything it signed is good, and before it signs, except the first key after a start or a takeover. It could not check one signed by the issuer key, because in that mode the issuer key is not in the JWKS for tokens. So in that mode the delegated key is the one that has to sign. What it changes:

- In the header only the value of `kid` is another one. No certificate goes with the statement, in a header member or in the payload, and the broker needs none.
- `exp` is never after the time from which the delegated key is no longer trusted (its `verify_until`). That time is normally at least one token lifetime after the last signature, so the 60 seconds are cut only when the longest token lifetime is shorter than that.
- When no delegated key may sign, there is no statement (`signer_unavailable`). The issuer key does not take its place.
- The keys change by themselves, every hour by default. So the broker must read them from the JWKS address and not from a copy, and should read them again when it sees a `kid` it does not know. After a restart or a takeover the server signs at once with a key the broker has not seen (ADR-0041). A broker that keeps its old copy of the JWKS refuses every statement until it reads it again.

**It cannot be taken for another token, nor another for it.** attenuo's own tokens and this one share a key and an issuer. Three things keep them apart. It has a `typ` of its own, and every verifier in attenuo refuses it. The `aud` differs: the server does not start when `assertion_audience` is the `[issuer] audience`, the `[issuer] issuer`, the `public_url` or an MCP endpoint under it. And the broker requires client authentication. An agent holds attenuo tokens signed by the same key, and may be a client of the same broker with a secret of its own, so part of this is up to the broker. The guide tells the operator to allow this grant with attenuo's issuer to attenuo's client only, to check `aud` strictly, to leave off any option that accepts a client id as `aud`, and to check `typ` where the broker can. Keycloak does not look at `typ`, so there `aud` and the client carry this alone. As a second guard the server refuses a `client_id` equal to `[issuer] audience`.

**The request.** One `POST` to `token_url`, form encoded, with attenuo's client authentication.

| Field | `grant = "token_exchange"` (RFC 8693) | `grant = "jwt_bearer"` (RFC 7523) |
| --- | --- | --- |
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` | `urn:ietf:params:oauth:grant-type:jwt-bearer` |
| the JWT | `subject_token`, with `subject_token_type` (default `urn:ietf:params:oauth:token-type:jwt`, configurable) | `assertion` |
| `requested_token_type` | `urn:ietf:params:oauth:token-type:access_token` | not sent |
| `audience` | from the upstream's entry | refused in the config: this grant has no such field |
| `resource`, `scope` | from the upstream's entry | from the upstream's entry |

**One token for one upstream.** The upstream sees the token and could send it somewhere else. So each upstream must name at least one of `audience`, `resource` and `scope`, and two upstreams whose brokers have the same `token_url` must not name the same three values, with `scope` compared as a set and `resource` with its query: the server refuses to start otherwise. attenuo cannot check that the broker really made the token narrow. It treats the token as opaque. When the answer has a `scope` with more than was asked for, a warning names the broker and the upstream.

**The answer** is read strictly: status 200, JSON of at most 64 KiB, `access_token`, `token_type` `Bearer` (any case), and for the token exchange `issued_token_type` equal to the access token type. A `DPoP` or other token type is refused. The token must have 16 to 16,384 characters, and only those of a bearer token (`b64token`, RFC 6750 section 2.1): letters, digits and `-._~+/`, with `=` only at the end. JSON has to escape none of them, so the search of section 6 finds such a token in an ordinary JSON answer. An `expires_in` below 30 seconds is refused: it would mean a request to the broker for almost every call. A `refresh_token` in the answer is dropped at once and never used.

**Fetch rules.** As for the JWKS fetches: `https://`, or `http://` to a loopback host only; no redirects; `localhost` pinned; an optional `ca_pem_path` per entry. One rule is of this client alone: it takes no environment proxy for a loopback host, because the request carries the client secret. A tenant's broker goes through the tenant's egress rule, when the tenant loads and at each connection, and its secret can only come from a file in the tenant's directory ([ADR-0039](0039-multi-tenancy-and-console-sso.md)). The statement of a tenant is signed with the tenant's own key and has the tenant's issuer.

### 4. When the token is fetched

The order for a `POST` is:

1. Authentication, the resource check, the gate (section 2), the session check: as today.
2. Every message is decided, with its lease check, as today. Nothing has been sent to the broker yet, so a denied call tells the broker nothing.
3. If something is left to forward, the proxy gets the user's token: from memory, or from the broker.
4. The one lease check before the send (ADR-0037 section 11) runs now, after step 3 and not before it. Today it is skipped when nothing happened since the last check. It always runs when the request waited for a token, whether it asked the broker itself or waited for another request that did. The wait can be seconds, and a run revoked during it must send nothing. Each allowed call that is stopped gets its follow-up `deny` record, as today.
5. The request goes out with the token.

`GET` and `DELETE` get the token before the lease check that already runs just before their send. The requests attenuo sends on its own (the `DELETE` of a refused session, the refusal of a `sampling` request) use the newest token in memory for the same user, agents and upstream, or else the token of the request they follow. They never fetch one. If that token has expired, the upstream refuses them.

An allowed call whose token cannot be had was still decided and recorded as allowed, and is not sent. That is the same as a call to an upstream that is down, and it costs the same: the call counts against the budget, and an approval it used is used up. The error carries the decision ids.

**Kept in memory only.** A token is kept until 30 seconds before it expires, or for half its life when it lives less than 60 seconds, and at most `max_cache_seconds` (default 300) whatever the broker says. With no `expires_in` it is kept for 60 seconds at most. The key of an entry is all of: tenant, upstream, issuer, user key, and the list of agents in `act`. The token is tied to the upstream's URL, as ADR-0030's credential is. The memory holds at most 10,000 tokens to send, or 64 MiB of them, for each tenant, and drops the ones nearest to expiry first; a dropped one costs one more request to the broker. Nothing is written to the store, so there is no migration, and a restart or a takeover starts empty.

**A tenants reload.** Each tenant has a memory of its own, with its own places and pauses, and the memory outlives the tenant's state, which a reload builds again. What a token was fetched with is compared as a whole: the upstream's URL and credential entry, the broker's entry, the bytes of the client secret and of the CA file, and the provider's `user_key_claim`.

- When all of it is the same, the tokens go on being sent.
- When any of it changed, no token of that upstream from before is sent by a call that comes after the reload. The rests end, and the next call asks the broker. The other upstreams keep theirs. A broker that changed starts without a pause.
- One exception, for the requests attenuo sends on its own (above): the answer to a request of the upstream, or the end of a session, that was open at the reload still goes with the token of that session, to the same URL. The upstream has that token already. The streams of the old state end at the next look, `[proxy] stream_recheck_seconds` (2 by default) after the reload.
- A request to the broker that still waits when the change comes, for a place or for the signature of its statement, is not sent. The settings and the pause are looked at right before the connection to the broker is begun. A request whose connection has begun still goes out, for up to 5 seconds, with the settings from before.
- A request to the broker that began before the change is not joined by a later call. Its token is not sent, and the calls that waited for it get `503`. The token is only searched for (section 6).
- When the tenant is disabled or removed, both lists are emptied, and what arrives later is dropped. A tenant that is served again starts empty.
- A reload that is refused changes nothing.

**How long after the company blocks a user at the broker does attenuo stop?** For new requests, at most `max_cache_seconds`, even with no change in attenuo. A `GET` listen stream is closed when the token it was opened with expires (after an hour, if the broker gave no `expires_in`), and the client opens it again with a new token. It ends as it does when an upstream closes it: no error event, because the agent's attenuo token is fine, and no `stream.end` record. The metric for ended streams gets a new cause. The answer to a call that is already running is not cut. Revoking the run or the user in attenuo stops the next call at once and ends open streams, as today.

**Load on the broker.** These limits hold for an agent in a loop too:

- One request at a time for one key; others wait for it. The fetch belongs to no single request: it goes on when the client that caused it goes away.
- At most one fetch in 10 seconds for one key, counted from the end of the last one, whatever came of it. A refusal, a failure, or a `401` from the upstream for a token that new, is answered from memory until then, and nothing is sent. The rule does not hold for a token that was dropped only to make room.
- **One user's failure stops only that user.** An answer from the broker, whatever it says (`5xx` and `429` included), counts for the key that asked.
- When the broker gave no answer, it can be paused: it is not asked again for 5 seconds, for anyone in that tenant. Which case it is decides:
  - **No connection.** The pause starts at once.
  - **No answer within the 10 seconds a sent request has.** The pause starts only when requests of two different users got no answer since the broker last answered one. A request that was sent before that last answer does not count. So a broker that hangs for one user does not stop the others, also when nobody else calls. Until the broker answers again, each further time-out pauses it.
  - **A connection that the broker closes after the request was sent and before a status line.** No pause. The request may be what the broker closed it for, so it counts for the key that asked, as an answer does, and the agent gets the `503` of section 5. It is not an answer: it does not end the count of users above.
- At most 64 fetches at once per broker, and at most 4 of them for one user, so one user's agents cannot take all the places. One more waits up to 5 seconds for a place, and then gets `503`. That wait is not a failure of the broker and starts no pause.
- At most 128 upstreams with `kind = "user_exchange"` in one file. Each has metric series of its own, and a tenant's file is written by the tenant.
- At most 32 brokers in one file, and at most 16 statements signed at once for one tenant, whatever the number of its brokers. A signature by an external signer holds a thread that all tenants share. One more waits up to 5 seconds, and is then answered as when the signer is not there (section 5).

### 5. When it fails

| Case | The agent gets | Notes |
| --- | --- | --- |
| The run's user is not of this provider, or has no user key | `403`, `-32003`, `upstream_user_not_eligible` | With a `deny` record. |
| The broker refuses the statement: `invalid_grant`, `access_denied`, and `invalid_request` for a token exchange (RFC 8693 section 2.2.2) | `502`, `-32005`, `upstream_user_refused` | The user is unknown there, not linked, or blocked. The same codes come when the broker does not trust attenuo's key, audience or clock, and then for every user. So a warning names the broker and the code, at most one a minute per broker, and the guide says what it means when all users are refused. |
| The broker gives no answer, or answers `5xx` or `429`; or no place is free | `503` with `Retry-After`, `upstream_credential_unavailable` | |
| The broker refuses attenuo itself (`invalid_client`, `unauthorized_client`, `invalid_scope`, `invalid_target`, ...), answers with a redirect, or gives an answer that section 3 refuses | `502`, `-32005`, `upstream_credential_unavailable` | An operator has to act. An error log names the broker and the OAuth error code or the rule, at most once a minute per broker. |
| The signer is not available, or no delegated key may sign now | `503` with `Retry-After`, `signer_unavailable` | As for a token ([ADR-0035](0035-external-signer.md)). The code has no JSON-RPC form yet and gets one. |
| The statement is longer than the signer signs | `502`, `-32005`, `upstream_credential_unavailable` | An operator has to act: asking again does not help. An error log names the upstream, at most once a minute. The statement grows with the names of the agents and with `assertion_audience`. A delegated key has no such limit. |
| The upstream answers `401` | `502`, `upstream_auth_refused`, as today | The token is also dropped from memory, so a later call fetches a new one, within the limits of section 4. Only the token that request carried is dropped, not a newer one. The call is **not** sent again: a tool call may have had an effect before the `401`. |

The broker's `error_description` is not shown to the agent. It goes to the log, cut and escaped, because it is text from outside, and not at all when it contains the client secret, as it is or in Base64, or 16 characters in a row of the assertion's signature. An `error` code that is not a registered one is cut and escaped too. None of these answers is a `401`: the agent's attenuo token is fine, and an MCP client would start a new sign-in on a `401`.

### 6. The echo check with many secrets

ADR-0030 searches every answer of an upstream for the one secret it was sent. Here the secret changes. An answer to one `POST` can come in the body of a later one or on the listen stream, and a token that attenuo no longer uses can still be valid for an hour.

So there are two lists. One holds the tokens to send (section 4). The other holds the tokens to **search for**: every token attenuo got for this tenant, user and upstream, through any of the user's agents, until the token itself expires (an hour, if the broker did not say). A token leaves the first list early, after `max_cache_seconds`, a `401` or a change in a tenants reload, and stays in the second. Every answer of the upstream to this user is searched for all of them, in headers, bodies and each event of a stream, with the list as it is at that moment.

**What ends the search.** The second list goes by the upstream's name, the user's issuer and the user key, and not by the upstream's URL. So a changed URL does not end the search, but these changes do:

- The tenant is disabled or removed: the lists are gone.
- The broker's `idp` is another one, or the upstream has a broker with another `idp`: the same person has another issuer.
- The provider's `user_key_claim` is another one: the user has another key.
- The upstream has another `name`, also when its URL is the same.
- The upstream's credential has another `kind`: no source of users' tokens is asked for it.

The last four end the search for as long as they hold. When one is taken back, the search goes on for the tokens that have not expired. After any of the five the old tokens should be ended at the broker.

The token a request carried, and every token still in the first list, are always searched for. The second list has a limit only for older ones: 64 per user and upstream, and 50,000 tokens or 64 MiB in all for each tenant. When one is reached the oldest of them goes, is no longer searched for, and a warning says so, at most once a minute. An answer is searched for all tokens in one pass, however many there are. (A list of up to four is searched for one after the other, which is as quick. A list of tokens that end with one short text over and over, as no signed or random token does, may be searched for that way too, which takes longer.) After a restart or a takeover both lists are empty, so an answer is no longer searched for the tokens from before. The limits ADR-0030 states stay too: a copy in another encoding passes.

An upstream that gives one user's token to another user is not caught. It is the same as an upstream that shows one user another's data.

### 7. The audit record

An allowed call to such an upstream has `"upstream_credential": "user_exchange"` (later `"user_connection"`). The member exists since ADR-0030 and holds a string, so no record changes its form and older readers still verify. The record already names the user's `sub` and the agents. It does not name the user key: with `user_key_claim = "oid"`, matching a record to the upstream's own log takes a look at the identity provider. It says nothing about the token itself, and it does not show that a token could not be had. That is in the log and in a new counter, `upstream_user_tokens_total`, labelled by upstream and by a fixed list of outcomes, never by user. The series of a tenant other than the default have a `tenant` label too.

### 8. The second step: the user signs in once

This part is decided in outline. The plan holds its open points, and it gets an amendment here before it is built.

- **Pages.** `[connect]` turns on pages under `/connect` on the main listener, off by default. The user signs in with the company's identity provider, sees which tools are connected, connects one, or disconnects it.
- **The connection belongs to whoever signed in on the page.** A link that attenuo gives an agent holds no user name and no secret, only the tool's name. If Alice sends her link to Bob, Bob signs in as Bob and connects Bob's own account to Bob. Nothing of Bob's reaches Alice. The page always shows who is signed in, so a shared browser is noticed. The [MCP specification](https://modelcontextprotocol.io/specification/2025-11-25/client/elicitation) asks for more: that the user who started the request is the one who completes it. How the page tells a user who came with another user's link is an open point of the plan.
- **The flow.** Authorization code with PKCE (S256) and a client registered in advance at the tool. `state` works once, lives 10 minutes and is bound to the browser by a `__Host-` cookie, as in the console sign-in. A page of attenuo asks for consent, with a CSRF token, before the user is sent to the tool. `iss` in the answer is checked when the provider sends it (RFC 9207).
- **What the agent is told.** A call by a user with no connection gets the MCP error `-32042` with the page's URL and an `elicitationId`, if the client said it can open URLs, and otherwise a plain error that names the URL. The proxy has to remember per session what the client said, which it does not do today.
- **What is stored.** The refresh token, sealed (ADR-0040), keyed by tenant, issuer, user key and provider. An access token that does not expire is stored the same way, because the tool gives nothing else. Other access tokens stay in memory. **`[connect]` needs `[encryption]`: the server refuses to store such a token in clear.**
- **Refresh.** Many tools replace the refresh token on each use. So one refresh runs at a time for one connection, only on the leader, and the new token is stored before the new access token is used. A crash between the two costs the user a new sign-in, never a wrong token.
- **Ending it.** Disconnecting deletes the row first and then asks the tool to revoke (RFC 7009) when it can. An operator can list and delete a user's connections, never read a token.
- **Later: the company's own provider as a source.** With a stored refresh token of the company's identity provider, attenuo could use Entra's on-behalf-of flow, or ask Okta for an ID-JAG that tools such as Slack accept. The user would then sign in once for all tools. It uses the same storage. It needs its own decision and real test tenants.

### Consequences

- Good, because the upstream sees the real user and applies that user's rights. An agent cannot use a right that its user does not have there.
- Good, because an upstream that is taken over gets short-lived tokens of the users who called it, not one long-lived secret with everyone's rights.
- Good, because the first step stores nothing: no migration, no new secret in backups.
- Bad, because the first step does not work with Okta or Entra ID as the broker, nor with GitHub or Slack directly. Those need the second step.
- Bad, because the issuer key gets more power. Until now, whoever held it could act through attenuo, and at a service that checks attenuo's tokens by their signature alone. With a broker that trusts attenuo's keys, the holder of the issuer key and of the broker client secret can get a token for any user, for any upstream configured there, and use it outside attenuo. Operators should give attenuo's client at the broker only the scopes it needs, and can keep the key in a signer (ADR-0035).
- Bad, because with delegated token keys (ADR-0041) the server's memory holds both: the key that signs the statements, and the broker client secret. Who copies that memory can get tokens for any user from another machine, for as long as the broker trusts the key. attenuo's own enforcement points hold a token made with such a key to the chains in the lease store ([threat model](../spec/threat-model.md#what-attenuo-does-not-prevent)), and a statement has no lease that a broker could check. A withdrawal of the delegated keys ends every token and statement signed with them, at a broker when it reads the JWKS again. With a signer that signs each statement, this takes access to the signer for as long as it goes on.
- Bad, because a call can now fail for one more reason, and every upstream call depends on the broker once the memory runs out.
- Bad, because the operator of the broker has to link users to attenuo's issuer (Keycloak) or write code that maps them (Auth0).
- Neutral, because each new token costs one signature. With an external signer that is one call to it per user, upstream, agent chain and `max_cache_seconds`. In the terms of [ADR-0041](0041-cloud-kms-and-hsm-signers.md) it is a token signature, so with delegated token keys it is made in memory and the signer is not called.
- Neutral, because the public Rust API of `attenuo-proxy` changes: a credential can be a source that is asked per request.

### What this does not cover

- Upstreams behind an external gateway (`[[ext_authz]]`). attenuo decides there and forwards nothing.
- Tokens bound to a key (DPoP, mTLS) towards the upstream. Only bearer tokens are sent.
- What the token allows. attenuo does not read it. A broker that ignores `scope`, `resource` and `audience` can hand out a broad one.
- An upstream that keeps a token and uses it until it expires. The lifetime is the broker's choice.
- A clock that is wrong. Brokers may allow no difference (Keycloak's default is 0 seconds), so the guide says to allow a few seconds there. With 0, an assertion from a clock 5 seconds ahead is refused, for every user.
- `private_key_jwt` as attenuo's client authentication at a broker. It can be added with a key of its own.
- MCP revision 2026-07-28, where an upstream asks for a URL in another way. The proxy does not speak it yet.

### Confirmation

Each step gets its own reading by someone who did not build it, the tests and the list of mutations in the [plan](../design/per-user-credentials-plan.md). The tests that matter most:

- two users, two agents and two upstreams at the same time, thousands of calls, against an upstream that records which token came with which call: every call carries a token made for exactly its user, its agents and its upstream;
- a denied call, a token of another issuer and a run revoked while the broker is slow send nothing to the upstream, and the first two send nothing to the broker;
- every verifier in the repository, the SDKs included, refuses the assertion, and a broker that checks `aud` refuses every attenuo token;
- no token, assertion or client secret in the logs, errors, metrics, traces, audit records, `Debug` output or admin answers of the whole suite.

## Pros and Cons of the Options

### A. Forward the hop-0 credential

- Good, because it needs no new token.
- Bad, because it was issued for the agent's client. Sending it on is the token passthrough the MCP specification forbids.
- Bad, because it lives for minutes to an hour, and attenuo would have to keep it. An ID-JAG works only once.

### B. Exchange a statement signed by attenuo

- Good, because nothing is stored and the company's broker stays in charge.
- Good, because it uses two published grants that existing products accept.
- Bad, because the largest identity providers do not accept a third party's statement.

### C. The user signs in once per tool

- Good, because it works with any tool that has OAuth.
- Bad, because attenuo then holds long-lived tokens of every user, needs pages for people, and has to manage refresh and revocation.

### E. An outside token vault

- Good, because attenuo would hold nothing.
- Bad, because each vault has its own API, so it means one adapter per product. A vault that speaks RFC 8693 or RFC 7523 is already served by B.

## More Information

- Prior art. [ToolHive](https://docs.stacklok.com/toolhive/concepts/embedded-auth-server) does C for Kubernetes: it is the authorization server for the MCP client, keeps the tool's tokens by session and adds them to requests. [agentgateway](https://agentgateway.dev/blog/2026-07-12-agentgateway-token-exchange-jwt-assertion-entra-obo/) does B with the token the client sent, by both grants, and Entra's flow. It can, because clients sign in to it with the company's provider; attenuo's agents hold attenuo tokens, so attenuo has to state the user itself. The parts that differ here follow from that: the user comes from a signed chain through any number of agents, and revoking the run stops the use of the token at the next call.
- [RFC 10092](https://www.rfc-editor.org/rfc/rfc10092.html) (December 2026) describes a chain of identity across domains with the same two grants. There the first domain's authorization server issues the JWT. attenuo is the issuer of its own domain, so its assertion plays that part.
- Standards: RFC 8693 (token exchange), RFC 7523 (JWT grants), RFC 9493 (subject identifiers), RFC 8725 (JWT practices, explicit types), RFC 9700 (OAuth security), RFC 7636 (PKCE), RFC 9207 (`iss` in the response), RFC 7009 (revocation).

### Owner decisions

Each has a recommended answer. They are about the second step. The first step already follows the recommended answer to question 2: a user the broker refuses gets an error.

1. **May attenuo store users' logins only when encryption is on?** Example: a company turns on GitHub sign-in but has no `[encryption]` section. *Recommended: yes, refuse to start and say what to add. A local key file is enough.* The other way is quicker to try, but one copied database file would then hold every user's GitHub login.
2. **When a user has no login for a tool, should the call fail?** Example: Bob never connected GitHub, and his agent tries to open an issue. *Recommended: yes, fail and tell him where to connect.* The other way sends it with a shared account. Then Bob could do things there that he has no right to do.
3. **Should the sign-in pages be on attenuo's main address?** Example: `https://attenuo.example.com/connect`. *Recommended: yes, off until turned on.* A separate address keeps browsers away from the API, but it is one more name and certificate for each company to set up.
4. **Do we test with real Okta, Entra ID, GitHub and Slack accounts before calling this ready?** *Recommended: yes.* They are free test accounts, but the owner has to create them. Until then the docs say "tested against fakes and a local Keycloak".

### Facts not verified

- That `sub` at Entra ID is different per application and `oid` is not, and that `oid` comes only with the `profile` scope: from its token claims reference, not tested.
- The Auth0 plans that include custom token exchange.
- The entries of the table above come from documents, not from calls, except Keycloak's.

**Verified on 2026-12-22** with Keycloak 26.8.2 in dev mode, by `scripts/live-keycloak-exchange-probe.sh`: it accepts Ed25519 and the header `typ` `attenuo-user+jwt`, ignores `sub_id` and `act`, returns no refresh token, and gives each linked user their own token. It answers `invalid_grant` for a used `jti`, a missing `jti`, a user who is not linked or is disabled, another key, a wrong or second `aud`, and an expired assertion.
