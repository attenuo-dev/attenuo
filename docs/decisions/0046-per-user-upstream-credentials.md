---
status: proposed
date: 2026-12-24
decision-makers: [7Mudit]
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

The order below, and that nothing is sent without the user's token, hold for both steps. The memory, the limits and the reload rules are those of the first step. Section 8 says what differs for a connection.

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
| The user has no connection to the tool, or one that needs a new sign-in (second step) | `200` with `-32042` and the page's address when the client opens URLs, else `-32005`, `upstream_sign_in_required` with the address in the text | Section 8. `403` when the client sent no request that can have an answer. |
| The keys that open the stored login cannot be had (second step) | `503` with `Retry-After`, `encryption_key_unavailable` | Mostly the call is denied with that reason before a token is asked for (ADR-0040 section 4). |

For the second step, read "the tool" for "the broker" in this table. Two rows differ: `invalid_grant` ends the connection and gives the row about the sign-in, and there is no statement and no signer.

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

**A connection of the second step** is searched for in the same way, with these differences. Its tokens are listed by provider and user, and an answer is searched for those of the upstream's provider. A token that never ends stays in the list for as long as the connection is there, and for one hour after. The refresh token is not searched for, since no upstream ever gets it. The search ends when the tenant is disabled or removed, the provider's entry has another `name`, the upstream names another provider or another `kind`, or the `user_key_claim` changes.

The token a request carried, and every token still in the first list, are always searched for. The second list has a limit only for older ones: 64 per user and upstream, and 50,000 tokens or 64 MiB in all for each tenant. When one is reached the oldest of them goes, is no longer searched for, and a warning says so, at most once a minute. An answer is searched for all tokens in one pass, however many there are. (A list of up to four is searched for one after the other, which is as quick. A list of tokens that end with one short text over and over, as no signed or random token does, may be searched for that way too, which takes longer.) After a restart or a takeover both lists are empty, so an answer is no longer searched for the tokens from before. The limits ADR-0030 states stay too: a copy in another encoding passes.

An upstream that gives one user's token to another user is not caught. It is the same as an upstream that shows one user another's data.

### 7. The audit record

An allowed call to such an upstream has `"upstream_credential": "user_exchange"` (later `"user_connection"`). The member exists since ADR-0030 and holds a string, so no record changes its form and older readers still verify. The record already names the user's `sub` and the agents. It does not name the user key: with `user_key_claim = "oid"`, matching a record to the upstream's own log takes a look at the identity provider. It says nothing about the token itself, and it does not show that a token could not be had. That is in the log and in a new counter, `upstream_user_tokens_total`, labelled by upstream and by a fixed list of outcomes, never by user. The series of a tenant other than the default have a `tenant` label too.

The second step adds records of its own, for a connection that was made or ended. They are in section 8.

### 8. The second step: the user signs in once

This section is the decision for the second step. No server can use it yet. Its settings are refused at start until the last part of the [plan](../design/per-user-credentials-plan.md) turns them on, and that part needs `[encryption]`, which is refused at start today. The plan says which parts are done, and it has the details of the build: formats, limits, tests. Names of settings, routes, codes and records are proposals until then.

In short: `[connect]` turns on pages under `/connect` on the main listener, off by default. The user signs in there with the company's identity provider, sees the tools and their state, and connects or disconnects one. attenuo keeps the refresh token, sealed. For each call it gets a short-lived access token with it. An upstream with `kind = "user_connection"` is called with that token.

#### The link and who may use it

**A connection belongs to whoever signed in on the page.** The link that attenuo gives an agent never says whose connection it is. If Alice sends her link to Bob, nothing of Bob's reaches Alice. The link can stop a flow. It cannot choose a user.

The MCP specification of 2025-11-25 ([read in its source repository](https://raw.githubusercontent.com/modelcontextprotocol/modelcontextprotocol/main/docs/specification/2025-11-25/client/elicitation.mdx)) asks for more: "the server **MUST** ensure that the user who started the elicitation request (the end-user who is accessing the server via the MCP client) is the same user who completes the authorization flow." So the link carries an `elicitationId`, `<public_url>/connect/to/<provider>?e=<elicitationId>`, and the page checks it.

**`elicitationId` is a short note with a keyed checksum.** It holds random bytes, the time it ends (15 minutes after it was made) and two HMAC values. One covers the tenant, the provider, the issuer and the user key. The other covers everything else in the note, with the tenant and the provider. The note shows nobody's name and opens nothing. The key is made when the process starts and is never stored. So nothing has to be kept for a link: there is no table, no limit to fill, and nothing to clean up. After a restart or a takeover, older links end, and the agent's next call gets a new one.

After the sign-in, the page works out the user's HMAC again for the user who is signed in, and compares:

| The link | The page |
| --- | --- |
| is good and fits the signed-in user | shows the consent page |
| is damaged, has ended, or was made before a restart or a takeover | says that the link is no longer valid and who is signed in. It starts nothing. The user can go to the list of tools, or start again from the agent. |
| is good but was made for another user | says that it was made for someone else, and who is signed in. It never says who the other user is. It starts nothing, and offers to sign in as someone else. |
| has no `e` | is what the user gets who came without a link: the consent page |

Someone may remove `e` from a link. Bob then connects Bob's own account to Bob, which he may do at any time. The attack that the specification describes needs Bob's token to end up with Alice, and no path leads there.

The specification also says to bind the request to the client. The error with the link is the answer to one request of one client. No later message from a client carries the id, so there is nothing more to compare. The notification `notifications/elicitation/complete` is a MAY there. It is not sent: the revision of 2026-07-28 [removes it](https://raw.githubusercontent.com/modelcontextprotocol/modelcontextprotocol/main/docs/specification/2026-07-28/changelog.mdx), and most often there is no session yet to send it on. The client tries again.

#### What the agent is told

**The first request that fails is `initialize`.** The upstream wants a token for that one too, so a user with no connection has no MCP session yet. The proxy therefore reads from the `initialize` request itself whether the client can open URLs (`params.capabilities.elicitation.url`). It does so before it removes that member for an upstream without `allow_elicitation`. When a session begins, one bit is kept with its binding, for a connection that ends later. The bit goes with the binding.

| A user without a usable connection sends | The agent gets |
| --- | --- |
| a request, and the client said that it opens URLs | `200` with the JSON-RPC error `-32042` for that id, and one entry in `data.elicitations` |
| a request, and the client did not say so, or there is no session to know it by | `200` with `-32005` for that id, `data.reason` `upstream_sign_in_required`, and the page's address in `data.url` and in the text |
| only notifications, or a `GET` or `DELETE` | `403`, `-32005`, `upstream_sign_in_required` |

An empty `elicitation: {}` means forms only in the specification, so it does not count as opening URLs. The status is `200` because these are answers to a JSON-RPC request, as a denial is. There is a second reason: the official TypeScript client ([version 1, source](https://raw.githubusercontent.com/modelcontextprotocol/typescript-sdk/v1.x/src/client/streamableHttp.ts)) turns every other status into a transport error, and the caller never sees the code. In a batch each request that was to be sent gets its own error. As in section 4, a call that was decided counts against its budget although it is not sent.

When the proxy speaks the revision of 2026-07-28, the same case becomes an `InputRequiredResult`. The page and the link stay as they are.

#### Who the user of the page is

A run's user is an issuer and a user key (section 2). The page's user is made in the same way, by the same function, from the ID token of the page's own sign-in: the issuer of the same `[[idps]]` entry, byte for byte, and that entry's `user_key_claim`. Names shown on the page decide nothing.

- **`sub` at Entra ID differs for each application** ([its claims reference, read in the source repository](https://raw.githubusercontent.com/MicrosoftDocs/entra-docs/main/docs/identity-platform/id-token-claims-reference.md)). The page is one application and the agent's client is another, so with `sub` the page would store Alice under a name that none of her runs has. `user_key_claim = "oid"` is needed there, and the page has to ask for the scope `profile` to get it. The server refuses to start without that scope. A provider whose metadata offers pairwise `sub` values only is refused at the first sign-in when the claim is `sub`, with an error log that names the setting.
- **Several identity providers.** `[[connect.sign_in]]` is a list with one entry for each. The page asks which one when there is more than one. The issuer is stored beside the user key, so user `1001` of two providers stays two users. A broker cannot tell them apart and gets one provider only (section 2). An upstream with a connection can serve users of all that are listed.
- **Workloads and the development mint** are kept out as in section 2.
- **A user who was disabled at the company's provider** gets no new run and no new sign-in on the page. A page session lives for an hour at most. A run that is under way goes on until its lease ends or is revoked, and can use the connection until then. The row stays, sealed, until someone deletes it. It is of no use without a run of that user. SCIM (ADR-0045) is about console operators and does not touch connections.

#### The flow

Authorization code with PKCE (S256) and a client that was registered at the tool in advance. `state` works once and lives 10 minutes. The verifier is derived from a secret that only the browser's cookie holds, as in the console sign-in. A tool that refuses the PKCE parameters gets `pkce = false` in its entry, with a warning at start.

- **Consent first.** A page of attenuo names the signed-in user, the tool and its host, the scopes and the upstreams that will get the token. It says that every agent the user starts can use the connection within the policy. The button is a form `POST` with a CSRF token and a check of `Origin`. `state` is made there and not before, so opening a link starts nothing at a tool.
- **The callback needs the browser that started.** The flow's cookie has to be there, and the page session that began the flow. Without this, someone could finish a flow with their own account at the tool in another user's browser, and that user's agents would then work in the wrong account.
- **Two tools cannot be mixed up.** [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.4.2) requires a defence and names two. Both are used. Each provider of each tenant has its own redirect address, and an answer at another one's address is refused. And `iss` in the answer (RFC 9207) is compared byte for byte with `issuer` of the entry. When the entry has no `issuer`, an answer with `iss` is refused, and the log names the setting.
- **The redirect address** comes from `[server] public_url`, never from a header of the request. `public_url` has to be `https://` or on loopback.
- **From the moment the code is redeemed the work runs to its end**, also when the browser goes away. The sealing keys are asked for before the code is redeemed. The page session is looked at once more before the row is stored. The page says "connected" only when the row and its record are written. When the record cannot be written, the row is deleted again, and the user has no connection to that tool.

#### Cookies, pages and tenants

- **Two cookies**, one for the page session and one for the flow, both `__Host-`, `HttpOnly`, `Secure` and `SameSite=Lax`. `Strict` would not work: the user comes from an agent's window and comes back from the tool. Only the handlers of these pages read them. A cookie has no effect on `/mcp`, `/token` or `/admin`, and an `Authorization` header has none on `/connect`.
- **No scripts.** The pages are plain HTML forms. Each answer, errors included, forbids framing, caching, referrers and any content from elsewhere.
- **Tenants** have the pages under `/t/<name>/connect`, with their own providers, secrets, egress rule, memory and audit chain. A `__Host-` cookie always has the path `/` ([RFC 6265bis draft, source](https://raw.githubusercontent.com/httpwg/http-extensions/main/draft-ietf-httpbis-rfc6265bis.md)), so the browser sends it to every tenant. The cookie's name therefore holds the tenant, and the server's record of the session names its tenant too. The record is what decides.
- **All tenants' pages share one origin.** This is why there are no scripts, why text of a tenant is always escaped, and why no `POST` works without the token of its own session. Tenants who must not share an origin need a host name each. The guide will say so.

#### Where the state lives

Page sessions and unfinished flows are in the leader's memory, with a limit in all, for each tenant and for each user. A page session ends after 15 minutes without use and after 1 hour in any case. After a restart or a takeover the user signs in again. That is usually one click, because the company's provider still knows them. No limit goes by the client's address alone, because behind a company's reverse proxy all users have one address. A standby answers `503 not_leader`, as for every route that only the leader serves.

The database has the connections and nothing else: one row for each tenant, provider and user, the user and the credential sealed (ADR-0040). **`[connect]` needs `[encryption]`.** The server refuses to start without it, and a tenant's `[connect]` needs that tenant's keys. A login is never stored in clear.

#### Settings and tools

```toml
[connect]
enabled = true
# max_connection_days = 180

[[connect.sign_in]]
idp = "https://idp.example.com"          # the issuer of one [[idps]] entry
client_id = "attenuo-connect"
client_secret_path = "/run/secrets/connect-idp"

[[upstream_providers]]
name = "github"
kind = "github"                          # "oauth" (default), "github" or "slack"
client_id = "..."
client_secret_path = "/run/secrets/github-app"

[[upstream_providers]]
name = "tracker"
authorize_url = "https://auth.example.com/authorize"
token_url = "https://auth.example.com/oauth/token"
# revoke_url, issuer, iss_required, resource, client_auth, pkce, ca_pem_path, allow_non_expiring
scopes = ["read:work", "offline_access"]
extra_authorize_params = { prompt = "consent" }

[upstreams.credential]
kind = "user_connection"
provider = "github"
```

**A named kind only where the words on the wire differ**, and not one for each vendor. The other tools are entries of the kind `oauth`.

| Tool | What is special (from its source repositories, read on 2026-12-24) | Kind |
| --- | --- | --- |
| GitHub | An access token lives 8 hours, and [one refresh ends the old refresh token and the old access token](https://raw.githubusercontent.com/github/docs/main/content/apps/creating-github-apps/authenticating-with-a-github-app/refreshing-user-access-tokens.md). GitHub Apps and [OAuth Apps](https://raw.githubusercontent.com/github/docs/main/content/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps.md) give such a token when the scope `offline_access` is asked for, so attenuo always asks for it. An older GitHub Enterprise Server may ignore it and give a token that does not end. A refused refresh token is `bad_refresh_token`. | `github`, with `base_url` for GitHub Enterprise Server |
| Slack | The user's scopes go in `user_scope`, separated by commas. The user's token is [inside `authed_user`](https://raw.githubusercontent.com/slackapi/python-slack-sdk/main/docs/english/oauth.md) at the sign-in and [at the top of the answer](https://raw.githubusercontent.com/slackapi/python-slack-sdk/main/slack_sdk/oauth/token_rotation/rotator.py) at a refresh. | `slack` |
| Google | [A refresh token](https://raw.githubusercontent.com/googleapis/google-auth-library-nodejs/main/README.md) needs `access_type=offline`, and `prompt=consent` to get one each time. | `oauth`, with both as extra parameters |
| Entra ID | [Each use gives a new refresh token](https://raw.githubusercontent.com/MicrosoftDocs/entra-docs/main/docs/identity-platform/refresh-tokens.md), and the old ones are not revoked. Needs `offline_access`. | `oauth` |
| Okta | With rotation, [a used refresh token that comes again](https://raw.githubusercontent.com/okta/okta-developer-docs/master/packages/%40okta/vuepress-site/docs/guides/refresh-tokens/main/index.md) ends the newest one too, after a grace period of 0 to 60 seconds. | `oauth` |
| Atlassian | Not checked. | expected to be `oauth` |

- **The addresses are in the file and are not discovered.** The refresh token and the client secret go to `token_url`, so a document from outside must not decide where that is. An upstream that names its own authorization server (RFC 9728) could send users to a sign-in page of its choice.
- **One provider for several upstreams** is allowed only when their URLs have one origin. All of them get the same token. A second host could use it at the first. An upstream elsewhere needs an entry of its own, and with it the user's own consent.
- **A login that ends within hours is refused at once.** When the tool gives an `expires_in` and no refresh token, the callback fails with a page that says what to ask for.
- **A token that never ends** is refused, unless the entry has `allow_non_expiring = true` (owner decision 5). It is then stored like a refresh token.
- **`resource`** (RFC 8707) is sent when the entry has it. Not every tool takes it, so it is not a default.

#### Use and refresh

**One refresh at a time for one connection, only on the leader.** Two agents of one user share the connection, so the memory of access tokens goes by provider and user here, and not by agents as in section 4. Refresh, disconnect, delete and a new sign-in take turns for one connection.

**The order of a refresh:**

1. Read the row.
2. Ask the store whether it could seal and store a new token now.
3. Check that this node still leads, and ask the tool.
4. Store the new refresh token.
5. Only then use the new access token.

The question to the store comes first because asking the tool spends the old refresh token. When the keys cannot be had, the tool is not asked, and the login is not lost.

- The new token is stored only over the version of the row that was read. If somebody else changed the row, it is read again. When it still holds the token that was used, only its seal or its version changed, and the new token is stored after all. When it already holds the new token, an earlier try had worked. When the row is gone, the user disconnected: the new token is dropped and the tool is asked to revoke it. In every other case it is dropped too, and the refresh begins again, once.
- When the store fails after the tool has answered, the new token is held in memory and stored again for up to 60 seconds. It is not used before that.
- **A crash between the tool's answer and the store** loses the new token. The next refresh sends the old one. Entra ID still takes it, Okta takes it within the grace period, and at GitHub the user has to sign in again. A mark "refresh running" in the row would cost a write for each refresh and could only say "perhaps spent".
- **At a takeover** the old leader's request to the tool can still be running when the new leader begins. The old one can store nothing, because the database refuses its write. Both may have sent the same refresh token, and at a tool that detects reuse the user may have to sign in again. No wrong token is ever used.

**Only a clear answer ends a connection.** `invalid_grant` and the codes that mean the same mark the row "sign-in needed" and drop its token. A refusal of attenuo's own client, an answer that cannot be read, `5xx`, `429` and silence leave the row as it is. Otherwise one bad hour at the tool would sign everybody out.

An access token is used until 30 seconds before its end, and is not refreshed early: at GitHub a refresh ends the token that a running request may still carry. A listen stream ends with its token, or after an hour when the token has no end. After a `401` from the upstream the token is dropped and the call is not sent again, as in section 5. A token that never ends cannot be refreshed, so its connection is marked after a second `401` that comes at least 10 seconds after the first.

#### Ending a connection

- **On the page.** The connection is closed in memory first, so the next call is refused. Then the row is deleted, the record written and the page answered. After that attenuo asks the tool once to revoke (RFC 7009, with the refresh token). The row does not wait for the tool. Without a `revoke_url` the page says where the user can end it.
- **By an operator** (plan PR 8). An operator can list connections and delete those of a user or of a tool, and never sees a token.
- **By age.** A connection ends `max_connection_days` after its sign-in, 180 by default (owner decision 7). It then ends as if the user had disconnected. The age is looked at when a connection is used, and the leader looks through all rows once a day, so the token of a user who never comes back does not stay.
- **A new sign-in** replaces the older connection. The older login is not ended at the tool, because it is not known which tools would end the new one with it.
- **Revoking a run never ends a connection**, and neither does revoking all of a user's runs (owner decision 6). Offboarding is three steps: disable the user at the company's provider, revoke the user's runs, delete the user's connections. The last one also ends the user's page sessions and unfinished flows, so nothing is stored after it.

**When the sealing keys cannot be had**, a call that the policy allows is denied with `encryption_key_unavailable` before a token is asked for (ADR-0040 section 4). When they go between the decision and the token, the answer is `503` with the same code, and nothing is sent or spent. The pages answer `503`, also for a disconnect, because attenuo cannot tell then which row is the user's. An operator's delete by id or by tool needs no key.

#### Settings that changed

A digest of what the token was given for is stored, sealed, beside it: the kind, client id, addresses, issuer, scopes, `resource` and the claim that names the user. When it differs from the file, **the stored token is sent nowhere**, and the connection needs a new sign-in. The case that matters is an entry that now points to another host: the tokens of all users must not go there. The rule holds for wider and for narrower scopes too, because one rule is easier to check than three. A new client secret or CA file changes nothing. The rows of a provider that is no longer in the file are not used, and an operator can delete them. After a tenants reload the access tokens of a changed provider are no longer sent, by the rules of section 4.

#### Records

| Record | When | If it cannot be written |
| --- | --- | --- |
| `connect.connected` | after the row was stored | the row is deleted again, and the page reports an error |
| `connect.disconnected` | after the user's delete | the delete stands, and is logged and counted |
| `connect.ended` | the tool refused the login, the settings changed, or it was too old | as above |
| `connect.refused` | a user who signed in with success had the flow refused: a link of another user, another session, no user key | as above |

They are in the chain of the tenant and name the user, the provider and the connection's id, and for an end the reason and whether the tool was asked to revoke. A record names the user key when it is not the `sub`, since a connection is found by it. A sign-in on the page makes no record: it gives no right by itself. What anybody can cause without a good ID token is never a record. No token, code, `state` or cookie is in a record, log line, metric, trace, error or page, whole, in part or as a digest. An `elicitationId` is only in the answer that gives the link, and in the link.

#### Later: the company's own provider as a source

With a stored refresh token of the company's identity provider, attenuo could use Entra's on-behalf-of flow, or ask Okta for an ID-JAG that tools such as Slack accept. The user would then sign in once for all tools. It uses the same storage. It needs its own decision and real test tenants.

### Consequences

- Good, because the upstream sees the real user and applies that user's rights. An agent cannot use a right that its user does not have there.
- Good, because an upstream that is taken over gets short-lived tokens of the users who called it, not one long-lived secret with everyone's rights.
- Good, because the first step stores nothing: no migration, no new secret in backups.
- Bad, because the first step does not work with Okta or Entra ID as the broker, nor with GitHub or Slack directly. Those need the second step.
- Bad, because the issuer key gets more power. Until now, whoever held it could act through attenuo, and at a service that checks attenuo's tokens by their signature alone. With a broker that trusts attenuo's keys, the holder of the issuer key and of the broker client secret can get a token for any user, for any upstream configured there, and use it outside attenuo. Operators should give attenuo's client at the broker only the scopes it needs, and can keep the key in a signer (ADR-0035).
- Bad, because with delegated token keys (ADR-0041) the server's memory holds both: the key that signs the statements, and the broker client secret. Who copies that memory can get tokens for any user from another machine, for as long as the broker trusts the key. attenuo's proxies refuse a token made with such a key, because its lease is not in the store, but a broker has no such check. With a signer that signs each statement, this takes access to the signer for as long as it goes on.
- Bad, because a call can now fail for one more reason, and every upstream call depends on the broker once the memory runs out.
- Bad, because the operator of the broker has to link users to attenuo's issuer (Keycloak) or write code that maps them (Auth0).
- Good, because the second step works with hosted tools that no company broker covers, and the user sees and ends each connection on one page.
- Bad, because with the second step attenuo holds a login of every user at every connected tool. They are sealed, but who has the database and the keys has them all.
- Bad, because the main listener then also serves pages for people, with cookies, next to the API.
- Bad, because the second step cannot be used without `[encryption]`, and an outage of its keys stops the calls.
- Neutral, because each new token costs one signature. With an external signer that is one call to it per user, upstream, agent chain and `max_cache_seconds`. In the terms of [ADR-0041](0041-cloud-kms-and-hsm-signers.md) it is a token signature, so with delegated token keys it is made in memory and the signer is not called.
- Neutral, because the public Rust API of `attenuo-proxy` changes: a credential can be a source that is asked per request. The second step adds one more error of a source, with the address of the page.

### What this does not cover

- Upstreams behind an external gateway (`[[ext_authz]]`). attenuo decides there and forwards nothing.
- Tokens bound to a key (DPoP, mTLS) towards the upstream. Only bearer tokens are sent.
- What the token allows. attenuo does not read it. A broker that ignores `scope`, `resource` and `audience` can hand out a broad one.
- An upstream that keeps a token and uses it until it expires. The lifetime is the broker's choice.
- A clock that is wrong. Brokers may allow no difference (Keycloak's default is 0 seconds), so the guide says to allow a few seconds there. With 0, an assertion from a clock 5 seconds ahead is refused, for every user.
- `private_key_jwt` as attenuo's client authentication at a broker. It can be added with a key of its own.
- MCP revision 2026-07-28, where an upstream asks for a URL in another way. The proxy does not speak it yet.
- Tools that only take clients which register themselves (RFC 7591) or which are named by a metadata document. The second step needs a client that was registered in advance.
- Two leaders for a moment. At a takeover both can send the same refresh token to a tool (section 8). The cost is a new sign-in, never a wrong token.
- What a user can do at a tool with their own login outside attenuo.
- A database that is put back to an older state. Connections that were ended since come back with it, with older tokens. Whether the tool still takes those is up to the tool.

### Confirmation

Each step gets its own reading by someone who did not build it, the tests and the list of mutations in the [plan](../design/per-user-credentials-plan.md). The tests that matter most:

- two users, two agents and two upstreams at the same time, thousands of calls, against an upstream that records which token came with which call: every call carries a token made for exactly its user, its agents and its upstream;
- a denied call, a token of another issuer and a run revoked while the broker is slow send nothing to the upstream, and the first two send nothing to the broker;
- every verifier in the repository, the SDKs included, refuses the assertion, and a broker that checks `aud` refuses every attenuo token;
- no token, assertion or client secret in the logs, errors, metrics, traces, audit records, `Debug` output or admin answers of the whole suite.

For the second step, besides:

- a link opened by another user, a changed link, and a callback in another browser or at another provider's address connect nothing for anybody;
- fifty calls at the end of a token's life make one refresh, and a stop at each point between the tool's answer and the store never leads to a token that was used and not stored;
- an entry that points to another host sends no stored token there;
- the pages are tried in a real browser.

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

Refused inside this option:

- **Take the user from the link.** Whoever sends a link could then choose whose connection it makes.
- **Go on with a warning when the link is another user's.** The specification says MUST.
- **Keep a list of the links that were given out**, in memory or in a table. The list needs a limit, and one agent in a loop could push out the links of others. The table needs a write for each call that fails.
- **Sign the link with a key that outlives the process**, such as the tenant's index key. It would save a click after a takeover, and that key would get one more use and rules for its rotation.
- **Page sessions and flows in the table of the console's sign-ins.** Its limits are made for operators. A crowd of users could push an operator's sign-in out.
- **`__Secure-` cookies with a tenant's path.** A subdomain could set one, and a path is no wall between pages of one origin.
- **Discover a tool's addresses** (RFC 8414, RFC 9728). A document from outside would decide where refresh tokens go.
- **A mark "refresh running" in the row.** Trying the token gives the exact answer.
- **A named kind for each vendor.** Most differ in settings only.

### E. An outside token vault

- Good, because attenuo would hold nothing.
- Bad, because each vault has its own API, so it means one adapter per product. A vault that speaks RFC 8693 or RFC 7523 is already served by B.

## More Information

- Prior art. [ToolHive](https://docs.stacklok.com/toolhive/concepts/embedded-auth-server) does C for Kubernetes: it is the authorization server for the MCP client, keeps the tool's tokens by session and adds them to requests. [agentgateway](https://agentgateway.dev/blog/2026-07-12-agentgateway-token-exchange-jwt-assertion-entra-obo/) does B with the token the client sent, by both grants, and Entra's flow. It can, because clients sign in to it with the company's provider; attenuo's agents hold attenuo tokens, so attenuo has to state the user itself. The parts that differ here follow from that: the user comes from a signed chain through any number of agents, and revoking the run stops the use of the token at the next call.
- [RFC 10092](https://www.rfc-editor.org/rfc/rfc10092.html) (December 2026) describes a chain of identity across domains with the same two grants. There the first domain's authorization server issues the JWT. attenuo is the issuer of its own domain, so its assertion plays that part.
- Standards: RFC 8693 (token exchange), RFC 7523 (JWT grants), RFC 9493 (subject identifiers), RFC 8725 (JWT practices, explicit types), RFC 9700 (OAuth security), RFC 7636 (PKCE), RFC 9207 (`iss` in the response), RFC 7009 (revocation).

### Owner decisions

They are about the second step. On 2026-12-24 the owner decided 1, 2 and 3 as recommended. 4 is open. 5, 6 and 7 came with section 8 and are open too: the build follows the recommended answer until the owner says otherwise. The first step already follows the answer to 2: a user the broker refuses gets an error.

1. **May attenuo store users' logins only when encryption is on?** Example: a company turns on GitHub sign-in but has no `[encryption]` section. Decided: **yes, only with encryption.** The server refuses to start and says what to add. A local key file is enough. The other way is quicker to try, but one copied database file would then hold every user's GitHub login.
2. **When a user has no login for a tool, should the call fail?** Example: Bob never connected GitHub, and his agent tries to open an issue. Decided: **yes, he gets an error that says where to connect, and never a shared account.** With a shared account Bob could do things there that he has no right to do.
3. **Should the sign-in pages be on attenuo's main address?** Example: `https://attenuo.example.com/connect`. Decided: **yes, and off until turned on.** A separate address keeps browsers away from the API, but it is one more name and certificate for each company to set up.
4. **Open. Do we test with real Okta, Entra ID, GitHub and Slack accounts before calling this ready?** *Recommended: yes.* They are free test accounts, but the owner has to create them. Until then the docs say "tested against fakes and a local Keycloak".
5. **Open. May attenuo keep a tool's login that never ends by itself?** Example: a company's older tool gives one token at the sign-in, and it works until somebody revokes it. *Recommended, and the default: only when the operator writes `allow_non_expiring = true` for that tool.* The guide says to turn on tokens that end where the tool has them. The other way is less to set up, but nobody would notice that such a token is kept.
6. **Open. When an admin revokes everything a user is running, are the user's logins deleted too?** Example: Alice's agent goes wild and the admin stops all of her runs. Alice has not left, and she works on tomorrow. *Recommended, and the default: no. These are two actions, and the guide for offboarding lists both.* The other way makes Alice connect every tool again after each such stop.
7. **Open. Does a login end after some time, although it still works?** Example: Alice connected GitHub two years ago and has changed teams since. Nobody has looked at it. *Recommended, and the default: yes, `max_connection_days`, 180 days, counted from the sign-in.* Then she connects again with a few clicks. Without it, old logins pile up.

### Facts not verified

- That `sub` at Entra ID is different per application and `oid` is not, and that `oid` comes only with the `profile` scope: from its token claims reference, not tested.
- The Auth0 plans that include custom token exchange.
- The entries of the table of providers come from documents, not from calls, except Keycloak's.
- **Nothing in section 8 was tried at a real tool or in a browser.** The published pages of the MCP specification, GitHub, Entra ID, Okta, Slack, Google and Atlassian could not be opened when it was written. For the first four the same text was read in their public source repositories on 2026-12-24, and the published page may differ. For Slack and Google only their client libraries were read. For Atlassian nothing was.
- Whether MCP clients act on `-32042` in the answer to `initialize`. The specification allows the error for any request and does not speak of this one.
- That Entra ID's metadata lists pairwise `sub` values only, and that it has no address for RFC 7009.
- That Slack answers an error with status `200` and `ok: false`, that its token lives 12 hours, and that its refresh token works once.
- The form of GitHub's call that ends one token. Its documentation names the call.
- Which tools end an older login when the same user signs in again, or end the newer one when the older is revoked.
- That some browsers apply `form-action` to a redirect that follows a form. So the answer to the consent form is a page with a link and not a redirect.
- That browsers accept `Secure` cookies from `http://` on a loopback host. It matters for trying the pages locally only.

**Verified on 2026-12-22** with Keycloak 26.8.2 in dev mode, by `scripts/live-keycloak-exchange-probe.sh`: it accepts Ed25519 and the header `typ` `attenuo-user+jwt`, ignores `sub_id` and `act`, returns no refresh token, and gives each linked user their own token. It answers `invalid_grant` for a used `jti`, a missing `jti`, a user who is not linked or is disabled, another key, a wrong or second `aud`, and an expired assertion.
