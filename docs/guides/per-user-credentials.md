# Calling an MCP server as the user

**Experimental.** It may change in any release; every change is announced in the CHANGELOG. Off unless you configure it. A tenant's file can have it too ([below](#in-a-tenants-file)), with [tenancy on](turning-tenancy-on.md), which is experimental too and not in a release yet. It was tested against a fake broker, and run with Keycloak 26.8.2 in dev mode, all on one machine over plain HTTP, with two users and two small MCP servers of a script ([what was tried](#what-was-tried)). No other broker was tried.

Without this, attenuo sends one shared secret to an MCP server, whoever the user is ([`[upstreams.credential]`](../reference/config.md#upstreamscredential)). With it:

1. An agent calls a tool in a run that Alice started.
2. When the policy allows the call, attenuo signs a short statement: this is Alice, and these agents act for her.
3. It sends the statement to a token endpoint that your company runs, the **broker**.
4. The broker checks it and gives a token of Alice for that one MCP server.
5. attenuo sends the call with that token, so the MCP server sees Alice, with Alice's rights.

The agent never sees the token. When there is no token for the user, the call fails. attenuo never falls back to a shared secret or to no credential. This is for calls through attenuo's own proxy (`/mcp/{server}`). With [another gateway that only asks attenuo](agentgateway.md), attenuo sends nothing to the MCP server, so there it gives no user a token and does not check that it could. The design is in [ADR-0046](../decisions/0046-per-user-upstream-credentials.md).

## What you need

- A broker that accepts a JWT signed by attenuo and gives a token of the user for it. It takes one of two grants: the JWT bearer grant (RFC 7523) or the token exchange (RFC 8693). Keycloak 26.6 or later has the first. A broker your company wrote often has the second.
- Users who sign in at one identity provider, listed in [`[[idps]]`](../reference/config.md#idps). One broker serves the users of one provider.
- An MCP server that accepts tokens of the broker, at an `https://` URL or on loopback.

It does **not** work with Okta, Microsoft Entra ID, GitHub or Slack as the broker. They do not accept a statement signed by somebody else. Users who sign in at Okta or Entra ID are fine, when the broker is another service that knows them.

## Set up attenuo

```toml
[[idps]]
issuer = "https://idp.example.com"

[[token_brokers]]
name = "corp"
token_url = "https://sso.example.com/realms/corp/protocol/openid-connect/token"
grant = "jwt_bearer"
assertion_audience = "https://sso.example.com/realms/corp"
idp = "https://idp.example.com"
client_id = "attenuo-proxy"
client_auth = "client_secret_basic"
client_secret_path = "/etc/attenuo/broker.secret"

[[upstreams]]
name = "jira"
url = "https://jira-mcp.example.com/mcp"

[upstreams.credential]
kind = "user_exchange"
broker = "corp"
scope = "jira"
```

All keys are in the [configuration reference](../reference/config.md#tokenbrokers). The rules you meet first:

- `assertion_audience` names the broker, and must not be a name of attenuo.
- Each upstream asks for something of its own with `audience`, `resource` or `scope`. The MCP server sees the token and could use it elsewhere, so the token must be good for that server only. attenuo does not read the token, so [look at one yourself](#look-at-a-token-before-you-use-it).
- `[dev] allow_root_mint` must be off.
- One file has at most 32 `[[token_brokers]]` and at most 128 upstreams with `kind = "user_exchange"`.
- The user is named by the `sub` of the identity provider. When your provider gives one person another `sub` in each application, as Entra ID does by its documentation, set `user_key_claim = "oid"` and `attribute_claims = ["oid"]` on the `[[idps]]` entry. A run without the claim is then refused.

The server reads the client secret once, at start. A change of it, or of any of these keys, needs a restart.

### In a tenant's file

This part is only for a server with [tenancy on](turning-tenancy-on.md), which is experimental and off unless you configure it.

The sections go into the tenant's own file, `<directory>/<name>/tenant.toml`. Here is the tenant `acme`:

```toml
[[idps]]
issuer = "https://idp.acme.example"

[[token_brokers]]
name = "corp"
token_url = "https://sso.acme.example/realms/corp/protocol/openid-connect/token"
grant = "jwt_bearer"
assertion_audience = "https://sso.acme.example/realms/corp"
idp = "https://idp.acme.example"
client_id = "attenuo-proxy"
client_auth = "client_secret_basic"
client_secret_path = "broker.secret"

[[upstreams]]
name = "jira"
url = "https://jira-mcp.acme.example/mcp"

[upstreams.credential]
kind = "user_exchange"
broker = "corp"
scope = "jira"
```

What differs from the server's own file:

- **Files.** `client_secret_path` and `ca_pem_path` are paths in the tenant's directory, as [every path of the file](../reference/config.md#the-tenant-file-tenanttoml).
- **Addresses.** `token_url` must be allowed by `[tenancy] egress_allow`. This is checked when the tenant loads and again at each connection.
- **Trust at the broker.** The statement is signed with the tenant's key, and its `iss` is the tenant's issuer, `<public_url>/t/acme`. So the broker needs that issuer and the tenant's JWKS, `<public_url>/t/acme/.well-known/jwks.json`, and not those of the server.
- **Limits.** The two limits of a file hold for each tenant's file. At most 16 statements are signed at once for each tenant, as for a server without tenants, so a slow external signer of one tenant does not hold up the others.
- **Memory.** Each tenant has tokens, limits, places at the broker and pauses of its own. The tokens can take up to 128 MiB for each tenant: 64 MiB of those that are sent and 64 MiB of older ones.
- **Metrics.** The tenant's series of `upstream_user_tokens_total` have a `tenant` label.

A change takes a tenants reload (`POST /admin/tenants/reload`) and no restart:

| What the reload finds | What happens to the tokens in memory |
| --- | --- |
| The upstream, its broker and their files are as before | They are sent as before, also when another part of the file changed. |
| The upstream's `url` changed, or its `broker`, `scope`, `resource` or `audience`, its broker's entry, the client secret or the CA file | A call that comes after the reload is sent with none from before. The first one asks the broker. Answers are still searched for the old ones, unless the `idp` changed too (next row). |
| The upstream's broker has another `idp`, or its provider another `user_key_claim` | None from before is sent, and answers are **not** searched for them: the user has another name in attenuo's memory now. |
| The upstream has another `name`, at the same URL or not | None from before is sent, and answers of the upstream under its new name are **not** searched for them. |
| The upstream's credential has another `kind` | None is sent any more, and answers are **not** searched for them. |
| The upstream is gone | They are not sent any more. |
| The tenant is disabled or removed, or left without keys | All of its tokens are dropped, so there is nothing to search for. |
| The file is refused | Nothing changes. |

- **A call that waits for a token during such a change** gets `503` `upstream_credential_unavailable`, and the next try asks with the new settings. If its request to the broker still waited, for a place or for the signer, it is not sent. A request whose connection has begun still goes out, for up to 5 seconds, with the old client secret and to the old address. Normally that is a matter of milliseconds.
- **A session that is open at the reload.** When the MCP server sends attenuo a request in it that attenuo answers itself, as for `sampling`, that answer goes out with the token of the session, to the same URL. So does the `DELETE` with which attenuo ends a session that it refused. Both send a token only to the server that has it already. Within `[proxy] stream_recheck_seconds` (2 by default) of the reload the streams of the old state end.
- **An old token stays good at the broker** until it expires. End the old tokens at the broker when you change the secret because somebody else has it, and after each change for which the table says that answers are not searched: from then on attenuo does not hold back an answer that has one. When you take back such a change of the `idp`, `user_key_claim`, `name` or `kind`, the search goes on for the tokens that have not expired.

## Set up the broker

These hold for every broker. attenuo cannot check them.

- **Only attenuo's client may use this grant with attenuo's issuer.** Your agents hold tokens signed by the same key, and an agent may be a client of the same broker.
- **Check `aud` strictly.** Accept the one value of `assertion_audience`, and turn off any option that accepts a client id as `aud`.
- **Check `typ` if the broker can.** The header of a statement has `attenuo-user+jwt`. A token of attenuo has another.
- **Check `iss`, `exp`, `iat`, and accept a `jti` only once.** A statement lives 60 seconds and is used for one request.
- **Read attenuo's keys from its JWKS address** (`<public_url>/.well-known/jwks.json`), not from a copy, and read them again on a `kid` you do not know. After a [change of attenuo's key](deploying.md#key-rotation) a copy refuses every user.
- **Allow a few seconds of difference between the clocks.** Without that, a statement from a clock 5 seconds ahead can be refused, for every user.
- **Give attenuo's client only the scopes it needs.** Who holds both attenuo's signing key and this client's secret can get a token for any user. Keep the key in [Vault](deploying.md#when-vault-is-down) if you can.
- **Name users by a value that cannot be changed or given to another person.** The `sub` of the statement is the user's `sub` (or `oid`) at your identity provider. With `sub`, a member `sub_id` names that provider too. With `oid` it is left out. Do not look a user up by an email address.

### Keycloak

These steps were run with Keycloak 26.8.2 in a realm `corp`: once in the admin console, and with `kcadm.sh` in two scripts. `scripts/live-keycloak-exchange-probe.sh` asks Keycloak alone, with statements it makes itself. `scripts/live-keycloak-user-exchange-smoke.sh` runs attenuo with it. The names are those of the console.

#### Trust attenuo

1. *Identity providers*, *JWT Authorization Grant*: set *Issuer* to attenuo's `[issuer] issuer` and *JWKS URL* to the address of attenuo's JWKS, with *Use JWKS URL* on. Set *Allowed clock skew* to a few seconds: it is 0 by default. Leave *Allow assertion reuse* off.
2. *Clients*, *Create client*: set the client id to `attenuo-proxy` and turn *Client authentication* on. Under *Authentication flow* choose *JWT Authorization Grant* and nothing else.
3. After the client is saved, open its *Settings* and choose the provider of step 1 under *Allowed Identity Providers for JWT Authorization Grant*. Do not turn this grant on for any other client. The secret is under *Credentials*: put it in the file of `client_secret_path`.
4. Link each user: *Users*, the user, *Identity provider links*, *Link account*. *User ID* is the `sub` (or `oid`) of the user at your identity provider. A user who is not linked is refused.

#### Give each MCP server a scope of its own

With Keycloak's defaults the token of a new client is good in many places. Its `aud` names every client in which the user has a role, and Keycloak's own `account`, whose API accepts it. It also has all roles of the user. Asking for a `scope` takes none of this away. These steps do:

5. *Client scopes*, *Create client scope*: name it `jira`, and turn *Include in token scope* on. Leave *Type* at *None*.
6. In that scope: *Mappers*, *Configure a new mapper*, *Audience*. Choose the client of the MCP server under *Included Client Audience*. If it has none in Keycloak, put the value that the server expects in `aud` under *Included Custom Audience*. Leave *Add to access token* on.
7. *Clients*, `attenuo-proxy`, *Client scopes*, *Add client scope*: choose `jira` and add it as **Optional**. A scope added as *Default* is in every token, those for the other MCP servers too.
8. In the same list open `attenuo-proxy-dedicated`, then *Scope*, and turn *Full scope allowed* off.
9. Back in the list, remove `roles`, `profile` and `email` with the menu at the end of each row. The list can have a second page. This takes them from this client only, though the question says "Delete".

Do steps 5 to 7 again for each further MCP server. Then set `grant = "jwt_bearer"`, `client_auth = "client_secret_basic"`, `token_url` to the token endpoint of the realm, `assertion_audience` to the URL of the realm, and `scope` of each upstream to its client scope. Do not use `resource` alone with Keycloak: it was ignored, and the token had no `aud`.

When an MCP server reads the user's roles from the token, leave `roles` in step 9. In the client scope of that server, open *Scope*, *Assign role*, and add the roles of that server's client. The token then has those roles that the user has, and no others. A user who has none of them still gets a token, but one without `aud` and `scope`. So the MCP server must refuse a token that does not name it in `aud`.

#### Look at a token before you use it

*Clients*, `attenuo-proxy`, *Client scopes*, *Evaluate*: choose `jira` under *Scope parameter* and a user who has many roles, then open *Generated access token*. It must have:

- `aud`: the MCP server and nothing else;
- `scope`: `jira`, and `openid`, which this page adds;
- no `realm_access`, `email` or `preferred_username`;
- no `resource_access`, or only the roles of this MCP server.

Do this for each scope. With another broker, read one token that it gives to attenuo's client.

#### What was tried

With attenuo, the [configuration above](#set-up-attenuo) and its `scope` for each of two MCP servers. The users signed in at another realm, and the MCP servers checked the signature, `iss`, `aud` and `exp` of each token:

- Two users called both servers, also at the same time. Each server saw the right user of `corp`, in a token with its own `aud` only. It refused the token of the other server.
- A user who was not linked got `502` `upstream_user_refused`, and nothing reached an MCP server. A user who was disabled in `corp` got the same after `max_cache_seconds`, with a run that was still alive. Until then the token in memory was used.
- A wrong `assertion_audience` gave every user `502` `upstream_user_refused`, with `Invalid token audience` in attenuo's log. A client scope without the right audience mapper gave `502` `upstream_auth_refused`, because the MCP server refused the token.
- An answer of an MCP server with the token in it was withheld.
- No token, statement or client secret was in attenuo's log at level `debug`, in the export of its audit log, or in what the agent got.

Without attenuo:

- The token for `scope=jira` had `aud` `jira-mcp` only, and the one for `scope=crm` had only the audience of that server. The account API refused the first with `401`.
- A scope that the client does not have is refused with `invalid_scope`. An agent then gets `502` `upstream_credential_unavailable`.
- Ed25519 signatures are accepted. An agent's token, a statement whose `aud` is the client id or has two values, a second use, a disabled user and a client without the grant are all refused.
- **Keycloak does not check `typ`**, so its `aud` check and step 3 carry the separation alone.

Set with `kcadm.sh` only, and not in the console: the clock skew, a custom audience, and the roles in a client scope.

Not tried: Keycloak behind HTTPS or in production mode, a cluster of Keycloak nodes, linking many users at once, an MCP server that is a product and not a script, `user_key_claim = "oid"` with Keycloak, a change of attenuo's key while Keycloak runs, and calls through more than one agent.

### A broker with the token exchange (RFC 8693)

Set `grant = "token_exchange"`. attenuo sends one `POST` with these fields:

| Field | Value |
| --- | --- |
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` |
| `subject_token` | the statement |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:jwt`, or the entry's `subject_token_type` |
| `requested_token_type` | `urn:ietf:params:oauth:token-type:access_token` |
| `audience`, `resource`, `scope` | those of the upstream's entry |

The client id and secret come with HTTP Basic or in the form, as `client_auth` says. The claims of a statement are in [ADR-0046](../decisions/0046-per-user-upstream-credentials.md#3-the-exchange). `act` holds the agents, the last one outermost.

The answer is a `200` with JSON of at most 64 KiB:

- `access_token`: 16 to 16,384 characters. They are letters, digits and `-._~+/`, with `=` only at the end;
- `token_type`: `Bearer`;
- `issued_token_type`: `urn:ietf:params:oauth:token-type:access_token`;
- `expires_in`: 30 or more. Below 45, calls can fail for some seconds between two tokens when the broker is slow. Without it attenuo uses the token for 60 seconds at most;
- a `refresh_token` is dropped.

Answer `400` with `invalid_grant` for a user you do not know or do not allow.

## Before you change who the users are

**The links at the broker.** Before you change `idp` of a broker or `user_key_claim` of its provider, remove the users' links at the broker. Then restart attenuo with the change. For a tenant's file make a tenants reload, and check in `GET /admin/tenants` that it was not refused. Only then make the links again with the new values. A link holds the user's id and not the provider it came from. If an old link stays, user `1001` of the new provider gets the account of the old provider's `1001`.

**Runs that are still alive.** A run from before a change of the configuration lives until it expires. The server cannot tell these from the run of a user:

- a workload's run from a `[[wag_issuers]]` entry for the same issuer that you removed;
- a root token made with `[dev] allow_root_mint = true`. An admin chose its user freely.

After either of these, wait for the longest `[issuer] max_ttl_seconds` in force since then, or revoke those runs, before you give an upstream its first `user_exchange`.

## When a call fails

Nothing was sent to the MCP server in any of these cases but the last. The agent never gets the broker's own text.

| The agent gets | What it means | What to look at |
| --- | --- | --- |
| `403` `upstream_user_not_eligible` | The user is of another provider than the broker's `idp`, or the claim of `user_key_claim` is missing. | The `deny` record in the audit log. |
| `502` `upstream_user_refused` | The broker knows no such user, has no link for them, or blocks them. | The warning in attenuo's log has the broker's reason, which can name the user. **When every user gets it**, the broker does not trust attenuo: check its issuer, `aud`, key and clock. |
| `502` `upstream_credential_unavailable` | Trying again does not help. The broker refused attenuo's client or a scope, or its answer breaks a rule, or the statement cannot be signed. | The error in the log names the broker or the upstream, and the rule. |
| `503` `upstream_credential_unavailable`, with `Retry-After` | The broker did not answer, or answered `5xx` or `429`, or too many requests wait for it. Also a call for a user whose token was fetched less than 10 seconds ago and then refused by the MCP server. | Is the broker up? |
| `503` `signer_unavailable`, with `Retry-After` | The [external signer](deploying.md#when-vault-is-down) gave no signature, or 16 statements were being signed already and none was done within 5 seconds. | Vault, Google Cloud KMS or the HSM, and `max_signatures_per_second`. How long does a signature take? |
| `502` `upstream_auth_refused` | The MCP server refused the token with a `401`. attenuo does not send the call again. | Does the server accept tokens of this broker, for this audience? |

A call that the policy allowed counts against the run's limits, and uses up its approval, even when it then fails like this.

The counter [`upstream_user_tokens_total`](../reference/http-api.md#metrics) has every outcome by upstream. Alert on `unusable` and `no_statement`. The log has each kind of failure once a minute. An allowed call has `"upstream_credential": "user_exchange"` in its audit record. The record does not say whether a token could be had.

## How long things last

- **A token is sent** until 30 seconds before it expires, and for at most `max_cache_seconds` (300 by default, 30 to 3600). A token that lives less than 60 seconds is sent for half its life.
- **It stays in memory** until it expires, so that attenuo can find it in an answer of the MCP server and hold that answer back. It is never written to disk.
- **A user you block at the broker.** New requests stop after at most `max_cache_seconds`. A stream that is open goes on until the token it was opened with, or the run's own token, expires. To stop a user at once, revoke the runs in attenuo. A token itself is good until it expires, wherever it is.
- **An open listen stream** (`GET`) ends after an hour when the broker did not say how long its token lives. The client opens it again.
- **attenuo asks a broker** at most once in 10 seconds for one user, one list of agents and one MCP server. The answer in between comes from memory, a refusal too. So after you link a user, wait 10 seconds.

An answer is searched for every token of this user and this MCP server that is still sent, and for older ones that have not expired:

- the newest 64 older ones for one user and one MCP server, and 50,000 of them or 64 MiB in all for each tenant. When one is dropped for this, a warning is in the log;
- none from before a restart, a takeover by another node, or the time its tenant was disabled or had no keys: the memory starts empty;
- none from before a tenants reload that gave the user or the upstream another name in the memory, or the upstream another `kind` of credential ([which changes these are](#in-a-tenants-file));
- none in another encoding, and none of another user.

So let tokens live for less than 64 times `max_cache_seconds` at the broker: about 5 hours with the default. When one user works through several lists of agents at one MCP server, they share the 64, so make it shorter.
