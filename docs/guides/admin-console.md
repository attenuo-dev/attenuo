# Admin console

The admin console is a set of pages built into `attenuo-server` for reading what the server decided and why: the audit log, one decision with its delegation chain and policies, a lease and everything delegated from it, the loaded policies, and the signatures over the log. With writes allowed, it can also revoke a lease, decide an approval, and reload the policy file, the admin operators, the agents and PEPs, and the issuer keys.

It calls the same admin API as the `attenuo` CLI, with the same admin token. Everything it shows, you can also get with `curl`; the [HTTP reference](../reference/http-api.md#admin) has the routes.

## Turn it on

The console has a listener of its own, off by default. Add to the server config:

```toml
[admin_ui]
enabled = true
# listen = "127.0.0.1:9101"   # the default
# allow_write = false         # the default: read-only
```

Restart the server. The log says `admin console listening at /admin/ui/`, and `http://127.0.0.1:9101/` redirects to the console.

The server refuses to start when `listen` is not a loopback address, unless you also set `allow_public = true`, and then `[admin] token` must pass the strength check a public listener needs. Keep it on loopback. All keys are in [the configuration reference](../reference/config.md#adminui).

The listener needs an admin credential: `[admin] token` or an `[[admin.operators]]` entry. Without one, every admin route answers 403 and the login screen says the admin API is disabled.

## Reach it from your laptop

On a server, keep the console on loopback and forward the port over SSH:

```console
$ ssh -N -L 9101:127.0.0.1:9101 you@attenuo-host
```

Then open `http://127.0.0.1:9101/` on your laptop. The page and the API it calls come from that one address.

## Serve it over TLS

The console listener can also speak HTTPS itself, with a certificate and key of its own:

```toml
[admin_ui.tls]
cert_pem_path = "/etc/attenuo/console.crt"
key_pem_path = "/etc/attenuo/console.key"
```

The listener then speaks HTTPS only: open `https://<host>:9101/`. A plain `http://` request gets no answer. The files follow the rules of `[server.tls]`, and the server refuses to start when they cannot be used. `POST /admin/tls/reload` (`attenuo admin tls reload`) reads them again together with the main listener's. The console asks for no client certificate. TLS does not replace the loopback rule: a public `listen` still needs `allow_public = true`. See [`[admin_ui.tls]`](../reference/config.md#adminuitls).

## Log in

The login screen asks for an admin token: the value of `[admin] token`, or an operator's token from `attenuo admin operator new` ([admin operators](deploying.md#admin-operators)). The console checks it with `GET /admin/whoami` and keeps it only if the server accepts it. The header then shows the operator's name and role (`alice · operator`; `admin · admin` for `[admin] token`), followed by `expires <date>` when the token has an `expires_at` (an expired token is refused at login with "That token has expired."), and the buttons the role cannot use are disabled: revoking and deciding approvals need `operator`, every reload needs `admin`. Some parts are not shown at all to a role that cannot read them: the automatic prune on the Verify page is for `admin` only. The server checks the role on every request either way; a disabled button only saves a refused request.

The token stays in the memory of that browser tab. It is not written to `localStorage`, `sessionStorage`, a cookie or the URL. It is forgotten when you:

- press **Lock**,
- leave the tab without any keyboard, mouse or touch input for 15 minutes,
- reload the page or close the tab,
- or when the server answers 401 (for example after the token was changed).

Each of these brings back the login screen.

## Console sign-in

**Experimental.** Operators can sign in to the console through an OpenID Connect provider instead of pasting a token. It has been tried against test providers and two open-source ones, Keycloak 26.8.2 ([bridge guide](console-saml-bridge.md)) and [authentik](console-scim/authentik.md) 2026.11.1, and not against Okta, Entra ID, Auth0, Google or any other commercial one. Try it with yours before you rely on it, and keep an admin token for break-glass.

### What you need

- A provider that supports the authorization code flow with PKCE (`S256`) and `client_secret_basic` at its token endpoint, publishes a discovery document at `<issuer>/.well-known/openid-configuration`, and signs ID tokens with RS256, ES256 or EdDSA.
- A client registered at the provider for the console, with its client secret, and the redirect URI `https://<console host>/admin/ui/callback` (or `http://localhost:<port>/admin/ui/callback` when you reach the console over a tunnel on loopback).
- A claim in the ID token that says who may do what, such as `groups`.
- A provider that offers only SAML needs a bridge: see [Console sign-in when your company only has SAML](console-saml-bridge.md).
- The console served over HTTPS (`[admin_ui.tls]` or a proxy in front of it), or reached at `http://localhost` over a tunnel: the session cookie is `Secure`.
- On Postgres, the schema migrated to the server's version, 12 or later (`attenuo store migrate`). On SQLite the server migrates the file at start.

### Turn it on

```toml
[admin_ui]
enabled = true
listen = "127.0.0.1:9101"
allow_write = true

[admin_ui.oidc]
issuer = "https://login.example.com"
client_id = "attenuo-console"
client_secret_file = "/etc/attenuo/console-client-secret"   # mode 0600
redirect_uri = "https://console.example.com/admin/ui/callback"
scopes = ["openid", "profile", "groups"]
# allow_token_login = true   # the default: the token form stays as break-glass

[[admin_ui.oidc.roles]]
claim = "groups"
value = "attenuo-admins"
role = "admin"

[[admin_ui.oidc.roles]]
claim = "groups"
value = "attenuo-viewers"
role = "viewer"
```

Restart the server. It logs a warning that console sign-in is experimental. The console page now shows **Sign in**. A sign-in gets the highest role of the entries that match; someone who matches none is refused and gets no session. Every key is in the [config reference](../reference/config.md#adminuioidc).

Map roles on a claim the account cannot set: `groups` that your identity team manages, or `sub`, the provider's own id for one account, to give one person a role. Avoid `email`. At many providers an account can show an address it does not own until the provider has verified it, so an entry with `claim = "email"` gives its role only when the ID token says `email_verified` is `true` (or the string `"true"`). When it does not, the entry is not applied, the sign-in gets what the other entries give (or is refused when none matches), and the server logs one warning for the sign-in that names the reason but not the address. For a provider that never sends `email_verified`, `allow_unverified_email = true` in `[admin_ui.oidc]` turns the rule off; do that only when the provider lets no account use an address it does not own. `preferred_username`, `upn` and `name` are as weak as an unverified `email` for a role mapping: at many providers the account chooses them, and no claim says the provider checked them.

### Sessions

- A session ends after 15 minutes without a request (`session_idle_minutes`), 8 hours after the sign-in (`session_max_hours`), on **Sign out**, when its role mapping is taken away, or when the server starts with another `issuer`, `client_id` or `redirect_uri` in `[admin_ui.oidc]`, or with another issuer key. The page also signs out after 15 minutes without input.
- Sessions are kept in the server's database, so they survive a restart. On Postgres they survive a failover, and only the leader serves sign-in.
- The database holds only SHA-256 digests of the session ids and tokens. A copy of the database (a backup, say) does not let anyone sign in as an operator.
- `attenuo store import` does not copy sessions: after a move from SQLite to Postgres, operators sign in again.
- At most 8 sessions per account (the least recently used one ends) and 4096 in all (past that a sign-in is refused with 503 `console_sessions_full`).
- The session cookie is signed with a key that comes from the issuer's signing key, like the cookie of a sign-in in progress (below). A cookie that the server did not make is refused without the database. After a restart with another issuer key everyone signs in again. On Postgres, a node that started with another key than the leader before it, for example because the key file was replaced between the two starts, does not take its sessions either: give every node the same key.
- The server looks up only so many session cookies at once: 16 on SQLite, and on Postgres one for each 4 connections of `[store] pool_size`, at least 1 and at most 16. The others wait for up to 5 seconds, in turns by account: one account has at most a quarter of the look-ups at once, at least one. When the line is full, the newest look-up of the account with the most waiting is refused. It gets `503 overloaded`, as does one that waited too long: try again. The pages of a tenant have a second line of this kind, for the tenant's [admin share](../reference/config.md#each-tenants-share). Only requests of a session with a role in that tenant come to it: one account has at most a quarter of it at once, at least two requests. An audit verify holds its place until it is done, also when the page is closed. So while two long ones of yours run in a tenant with a small share, your other pages of that tenant wait and then get `503 overloaded`. Revokes have places of their own. The requests of a platform operator under a tenant's path (`/t/<tenant>/admin/`) count in that tenant's admin share too: when it is full, yours there can get `503 overloaded` as well, so try again. The platform's own pages (`/admin/`) do not use it. The log names an account with many waiting ([below](#find-the-account-behind-a-tag)). A larger pool means more look-ups at once. `console_session_lookups_total` counts what they found. Alert when `result="overloaded"` goes up, and when `result="foreign"` keeps going up: a short rise after an upgrade or a change of the issuer key is normal.
- Any number of sign-ins can be in progress: a sign-in is kept in the browser's login cookie, sealed, and not on the server. When the provider sends the browser back, the server asks it for the ID token, at most 32 sign-ins at once and at most `sign_in_calls_per_second` new ones a second (3 when it is not set, after a burst of 32). Others wait at most 10 seconds, in turns by client address. One that gets no turn, because too many come back at once or the provider asked for a pause, is refused with 503 `console_sign_ins_full` and says when to come back: load the page again then, and the sign-in goes on. Behind a reverse proxy or an SSH tunnel every browser has one address, so they share one turn, and a client there that sends many callbacks can hold the others up while it goes on. Sessions that are open, admin tokens and the CLI are not held up. Where that matters, set a request limit for each client on `/admin/ui/callback` in the proxy in front.
- A browser that signed in here in the last 30 days, and a step-up, do not wait with the others: 16 more places are kept for them, at most 2 at once for one account. The browser is known by the cookie `__Host-attenuo-browser`, which every sign-in renews. It gives no access and holds no name, and **Sign out** leaves it in place. A person who clears cookies, or uses a new or a private window, waits with the others once. When the log warns that the provider refused three codes in a row for one `account`, look for the same value in the lines "console sign-in" to see whose it is: that account has no kept place for 10 minutes, and can sign in as everyone else.
- A sign-in in progress goes on after a restart or a failover when the issuer's signing key is the same (`[issuer] private_key_pem_path`, or an external signer). After a restart with another key, whoever was signing in starts again.
- The server keeps the provider's discovery document for 300 seconds. When it needs a new one and the provider does not answer, or the document is refused, a new sign-in gets 503 `console_idp_unavailable`. A failed fetch is the answer for 5 seconds before the server asks again, however many sign-ins start. So just after an outage a sign-in can be refused for up to 5 seconds more, or up to 15 when a request to the provider was still waiting for its answer.
- A sign-in whose ID token says it happened more than a minute in the future (`auth_time` ahead of the server's clock) is refused with `console_login_id_token_invalid`. Check the clocks of the server and the provider. An `auth_time` that is not a number is refused with the same code.

### Change who has which role

Edit `[[admin_ui.oidc.roles]]` in the config file and run `attenuo admin operator reload` (or press the operators reload on the Reload screen). The answer says `console_roles: changed`. From each session's next request on, its role is worked out again: a lower role applies at once, and a session that matches no entry any more ends. Only the role entries are reloaded; any other change to `[admin_ui.oidc]`, and turning sign-in on or off, needs a restart (the answer says `restart_needed` when the file has no `[admin_ui.oidc]`).

With `[admin_ui.scim]`, a start with another `issuer` or `client_id` ends every console session ([change of the settings](console-scim.md#change-the-claim-later)). Without it, a session of the old settings is refused, and its cookie is cleared at its next request. It is still in the database until it runs out, and the cookie of one that made no request since is good again if you go back to the old settings before that. To end all of them for good, send `{"all": true}` to `POST /admin/console/sessions/revoke` after the change. On Postgres, also with one server, do not just restart: follow [Changing console sign-in](high-availability.md#changing-console-sign-in).

To remove one person at once:

1. Remove them from the group at the provider. From then on a new sign-in of theirs maps to no role and is refused, and a step-up of a session they still have ends it.
2. End every session they have, and every sign-in in progress. `ATTENUO_SERVER` is the address of the admin API here:

```sh
curl -sS -X POST "$ATTENUO_SERVER/admin/console/sessions/revoke" \
  -H "Authorization: Bearer $ATTENUO_ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"sub": "<their sub at the provider>"}'
```

The answer counts the sessions it ended (`revoked`), and the audit log has an `admin.console.sessions.revoke` record. Sessions are in the database, so this ends them on every node. It needs the `admin` role. From the console with a session it also needs a recent sign-in (below). One caller (one admin token, one operator or one console account) may revoke at most 6 times a minute; the next gets 429 `rate_limited` with `Retry-After`.

A sign-in in progress does not say whose it is until the provider sends the browser back, so the revocation cancels every sign-in in progress, of every operator: anyone who was at the provider's sign-in page at that moment gets `console_login_state_invalid` and signs in again. That is what stops a sign-in of the removed person that was already under way (say, held at the provider while step 1 happened) from making a session after step 2. It is also the cost of the route: each call makes everyone who is signing in start again, which is why it needs `admin`, a recent sign-in from the console, and is limited to 6 calls a minute per caller. Revoke the accounts you need, then stop.

To sign everyone out at once, send `{"all": true}` in place of the `sub`. Use it when you cannot tell whose session is a problem, or after the database was restored from a backup. After a restore of a file without the [mark of a backup](backup-restore.md#the-mark-of-a-backup), or with `--keep-access`, a session that was ended after the backup is back, if by the times in the backup it is still alive: last used within `session_idle_minutes`, and not older than `session_max_hours` ([what a restore means](backup-restore.md#what-a-restore-of-an-older-backup-means)). The call ends your own console session too, and it blocks nobody: whoever can still sign in at the provider signs in again. The role, the recent sign-in and the limit are the same as above. A body with both `sub` and `all` is refused.

Reloading a mapping that no longer matches them ends their sessions too. Between sign-ins, a session is checked against the provider again only at a step-up (below), which reads their groups afresh. With [SCIM](#let-the-identity-provider-end-access) (next), the provider ends the sessions itself.

#### Find the account behind a tag

The log names a console account by a tag, `session_account`, in the warning "many requests of one console account are waiting for a turn". It comes when more than 32 requests of one account wait in one line, far more than a page of the console sends. Minutes are counted one after another: in each there is one line for an account at most, and lines for at most 10 accounts; `accounts_not_named_before` says how many were left out before (counted up to 4096).

Look for the same `session_account` in the lines "console sign-in". Each finished sign-in writes one, with the tag, the `issuer` and the `sub`. This line is the only place that joins the tag and the account, so keep the log for at least `session_max_hours`. Then end that account's sessions with the call above. Its cookies open nothing from then on. Requests that still bring them are looked up in that account's turns and get the answer of an ended session, until `session_max_hours` after the sign-in. After a start with another issuer key an account has another tag.

### Let the identity provider end access

**Experimental**, off by default. One real provider has been tried with it, [authentik](console-scim/authentik.md) 2026.11.1, and no commercial one. Without it, attenuo is not told when a person leaves. With `[admin_ui.scim]` your identity provider tells it over SCIM 2.0: a person who is switched off or deleted there loses their open sessions and cannot sign in again, and a person who is taken out of a group loses their sessions and signs in again. No call gives a role.

[End console access from your identity provider](console-scim.md) has the rest: the setup, a test for the first day, what the person sees at a refused sign-in, and what an admin sees. Two things to know before you start:

- **Nobody may be able to set the value of `join_claim` for themselves.** This key names the claim that says which account a sign-in belongs to. Take an id that the provider gives and that people cannot edit ([Choose the claim](console-scim.md#choose-the-claim)).
- **Keep an admin token.** SCIM does not touch admin tokens, so one still works when the provider has switched off everybody.

### When a person leaves

Console access can come from three places. Go through all of them:

1. **The provider.** Disable the account, or take it out of the console groups. This stops new sign-ins. With a [SAML bridge](console-saml-bridge.md), do it at the company's own provider. If the bridge was not set up as that guide says, end the person's session at the bridge too.
2. **Open console sessions.** Run the revocation above with their `sub`. attenuo is not told when an account is disabled, so without this an open session goes on until it is idle for `session_idle_minutes` or reaches `session_max_hours`. With [SCIM](console-scim.md) the provider tells attenuo, and the sessions end with its call. Check that it did: `GET /admin/console/accounts` shows the person as `inactive` or `deleted`.
3. **Admin tokens.** The provider does not know about these, and SCIM does not touch them. Delete the person's `[[admin.operators]]` entry and run `attenuo admin operator reload`. If they knew `[admin] token`, change it and restart the server.

If you cannot run step 2 quickly each time, turn on [SCIM](console-scim.md), or set `session_max_hours = 1`: an open session then ends within an hour by itself.

### Step-up: a recent sign-in for risky actions

Some actions need a sign-in at the provider that is at most `step_up_max_age_seconds` old (default 300): the reloads (policies, operators, agents, keys, TLS, tenants), budget refunds, the audit prune, revoking leases by user, chain or session, revoking console sessions, and granting an approval (the operator lets a held action run). The full list is in the [HTTP API reference](../reference/http-api.md#step-up). Revoking one lease and declining an approval do not need one.

Right after you sign in you can do them at once. Later, the console sends you to the provider to sign in again when you press one of them: the provider asks for your password (and second factor) again, sends you back, and the console does the action once more by itself, once, and says so in the status line.

A step-up re-checks the sign-in from the provider's new ID token:

- **Freshness**: its `auth_time` must be no older than the moment the step-up started (with a minute of leeway for clocks), so the provider must really have signed you in again.
- **Strength**: with `step_up_acr`, its `acr` must be that value.
- **Account**: its issuer and `sub` must be the session's; a sign-in as another account changes nothing. With [SCIM](console-scim.md), the value of `join_claim` must be the session's too.
- **SCIM**: with it on, the account must be one that may sign in. If the provider switched it off, or never sent it, the step-up is refused with `console_account_inactive` or `console_account_unknown`, and the session ends.
- **Role**: its claims are mapped with the role entries in force. The session takes the new claims, so if you were moved to a lower group at the provider you go on with the lower role; if you are in no mapped group any more, the step-up is refused with `console_step_up_no_role` and the session ends.

A failed freshness, strength or account check leaves the session as it was. When the audit record of a step-up cannot be written, the console answers `admin_action_not_audited`, and the session gets its old sign-in time and role back, or ends when that cannot be done (it changed since, or the store failed). When the session store itself fails while it writes a step-up (500 `server_error`), the session ends, unless it holds what the step-up wrote. A sign-in whose record cannot be written makes no session.

- `step_up_acr = "<value>"` also asks the provider for that `acr` (a stronger sign-in, say with a hardware key) and refuses a step-up that comes back without it.
- The provider must send `auth_time` in its ID tokens. One that does not cannot do step-up: these actions are then refused to every console session. Use the CLI with an admin token for them; check with a test sign-in, as `GET /admin/whoami` shows `sso.auth_time`.
- An admin token (the CLI, or the console's token form) never needs a step-up.

### Tenants

This part is only for a server with tenancy on ([Turning tenancy on](turning-tenancy-on.md)). Multi-tenancy is experimental, off unless you configure it, on main and not in a release yet. With tenancy off the console is exactly as described in the rest of this guide.

With tenancy on, a sign-in has a role per place: on the platform, in the default tenant, and in each other tenant. The platform's own `[[admin_ui.oidc.roles]]` give the first two (`scope = "platform"` or `tenant = "default"` on each entry; an entry with neither gives nothing), and each tenant's `[[console_roles]]` in its `tenant.toml` give that tenant's ([config reference](../reference/config.md#the-tenant-file-tenanttoml)):

```toml
# tenants/acme/tenant.toml
[[console_roles]]
claim = "groups"
value = "acme-admins"
role = "admin"
```

A tenant's `[[console_roles]]` decide who gets a console session at all: a sign-in whose claims match only a tenant's entry gets a session, with a role in that tenant only. So the platform says which claims a tenant may map, in `[admin_ui.oidc] tenant_claims` (empty by default, which turns tenants' console roles off). List only claims your provider sets for the person and that no tenant's administrator controls, such as a `groups` claim your identity team manages:

```toml
[admin_ui.oidc]
# ...
tenant_claims = ["groups"]
```

A tenant whose entries read a claim that is not listed is still served, but its entries give no role; `GET /admin/tenants` says why in `console_roles_refused`, and the server logs a warning at start and at each tenants reload. Sessions whose roles all come from tenants' files may fill at most seven eighths of the session table (3584 of 4096); the rest stays free for sign-ins with a role from the platform's own entries, so a tenant whose mapping matches many accounts cannot lock the platform's administrators out. Past that share, such a sign-in is refused with `503 console_sessions_full` and counted in `console_tenant_sessions_refused_total`.

The top bar then has a **Tenant** picker. It lists the tenants you have a role in, from `GET /admin/whoami`, and no other: a tenant you have no role in is never named, and its pages answer as a tenant that does not exist. Every page acts in the selected tenant: it calls `/t/<tenant>/admin/...` (the default tenant keeps the routes without a prefix), and the header shows your role there. A tenant has its own audit log, approvals, leases, policies and keys, so the Reload page offers its policies and keys reloads only, and the Policy page has no lint (the platform's operators, agents and TLS are reloaded from the default tenant). Switching tenant clears the page and drops every answer still on its way, so nothing of the tenant you left shows in the new one. The same happens when the console moves you off a tenant by itself: when your access to it ends, or a tenants reload removes the mapping that gave you a role there, its next page answers as a tenant that does not exist, and the console reads `whoami` again, says you no longer have a role there and shows the default tenant (or the first one listed). The selected tenant is kept in the tab's memory only; a reload of the page starts on the default tenant again (or the first one listed, when you have no role in the default tenant). One exception: a step-up keeps the action it will retry in the tab's `sessionStorage` for the round trip to the provider, and with it the action's `tenant` (a name) and `platform` (whether it is a platform route). Back on the page, the console checks that tenant against `whoami` before it sends anything: if `whoami` no longer lists it, the action is not sent and the status line says so.

With a role on the platform, the **Platform** page is in the menu. With the platform's `admin` role it lists the tenants as loaded, display names included, and opens an access to one tenant: pick it, give a reason and press **Open access for one hour**. It needs a recent sign-in (a step-up), is recorded in the tenant's own audit log, and gives you the tenant's `admin` role for one hour. The picker then lists the tenant with the time the access ends, and **Your accesses** on the Platform page shows it too. The access belongs to that session: another session of yours does not hold it, and it ends with the session, after the hour, or at an operators reload. The reason you give is kept as text in both records once the store is enabled for tenancy: the tenant reads it in its own audit log, and so does anyone who reads the platform's records or receives them. Do not put a secret in it.

With the platform's `viewer` role or above, the Platform page also shows the **Platform records**, the platform's own audit log (`/admin/platform/audit*`). Without that role the panel says so and the console asks for nothing.

- The newest 50 records, newest first: seq, time, decision, tool, who, reason code. **Tools** narrows them to one group: tenants and guard reloads, accesses to a tenant, takeovers, operators and TLS reloads, console sign-ins, or the platform key's reloads. A group of several tools is read once per tool and merged.
- An access to a tenant is marked **platform access**, with its tenant, its reason and when it ends. A store not enabled for tenancy keeps those as a digest only, and the row says so.
- **Verify the platform chain** walks the whole platform chain and checks every stored checkpoint against the platform key this node holds. Only a chain that verified shows **verified**; anything else shows **failed**, with the first bad seq and each checkpoint that failed. A refusal of the server (a store fault, a node that does not hold the platform chain yet) is shown with its code and text, and no verdict.
- **Newest checkpoint**: its seq, time, key id and head hash. The console reads the stored checkpoints only and never asks for a new one. The server does not report yet whether the platform chain's checkpoints reached the audit sink; keep a copy off the host with `attenuo audit export --platform` and check it with `attenuo audit verify --platform`.

A node that does not hold the platform chain yet (its store is not enabled for tenancy, or it has no platform key) answers these reads `503 platform_chain_not_ready`, and the panel shows that code. Every value from the server (a reason, a subject, a key id, an error) is shown as text.

### Break-glass token login

With `allow_token_login = true` (the default) the token form stays under **Sign in**. Use it when the provider is down. Each token login on the console is logged as a warning and counted in `console_token_logins_total`. With `allow_token_login = false` the console refuses tokens (403 `console_token_login_disabled`); the admin listener and the CLI still take them.

With tenancy on, a tenant's own operator (an `[[operators]]` entry of its `tenant.toml`) logs in with the token form too: open **A tenant's operator token?** under the token field and give the tenant's name. The token is a credential under that tenant's path only, so the console then shows that tenant alone, with the operator's role there, and no Platform page. Without console sign-in the same form is the login screen.

## The screens

### Audit

The log, newest first, 100 entries a page: seq, local time (hover for UTC), kind, decision, server and tool, the agents of the chain root first, the user, the reason code, the chain and the leases.

- **Filters**: kind (several), decision, reason, subject, agent, server, tool, chain id, lease, and a time window in local time. Every filter is an exact match. The filters go in the page address (`#/audit?decision=deny`), so Back works and you can bookmark a filtered view. The admin token never goes there.
- **Older**, **Newer**, **Newest** page through the log. A filtered page can come back shorter than 100 entries; the server stops reading after 50,000 entries per request, and the console keeps asking until it has a page or reaches the end.
- **Follow** checks every 2 seconds whether the log grew and adds new entries at the top. It reads the head only; it never signs a checkpoint.
- A chain id narrows the view to that chain. A lease id opens its lease tree. A seq opens the decision.
- With tenancy on, a platform admin's access to the tenant (tool `platform.access`, written by the server) is marked **platform access**, with its reason and end as text when the record carries them. An agent's call to a tool of the same name is a decision and is not marked.
- After a prune (`attenuo audit prune`, or the server's own with `prune = "auto"`; [Bounding the audit log](deploying.md#bounding-the-audit-log)), one line above the table says `Entries before seq N were pruned`. The link to the prune's own record is filled in a moment later: the console reads the entry just below the first retained seq, which the server answers with the newest prune (410 `audit_pruned`, naming its boundary and its record). If that read fails, the line shows without the link. **Older** stops at the first retained entry. The console cannot prune: there is no button for it, and `POST /admin/audit/prune` is not served on the console listener. The state of the automatic prune is on the Verify page.
- **Export this range** downloads the entries between the oldest and newest seq on screen, unfiltered, with the checkpoints in that range, as `attenuo-audit-{from}-{to}.ndjson`. Check it offline with `attenuo audit verify --file`. That check refuses entries newer than the last checkpoint in the file (exit 2), so press **Sign head now** on the Verify page before exporting, or pass `--allow-unsigned-tail` to accept them as covered by the hash chain only.

### Decision

Open from a seq (`#/entry/42`) or from the `decision_id` a denial returns (`#/record/<uuid>`). It shows:

- the decision, the reason code and one line on what the code means;
- for a decision on a tainted run, the `tool_result` entries that tainted it (`labels.tainted_by`) and, when an argument copied an untrusted result, each such argument with the match kind (`leaf`, `entity` or `kgram`) and a link to the result it matched, and each argument that was not checked (`unreadable`) (`labels.untrusted_args`), how many more arguments count as untrusted and are not named (`labels.untrusted_args_left_out`), and a note when the run had read more than the server indexed (`labels.index_incomplete`);
- the delegation chain, the user first, then each hop's agent and lease, with the lease's state **now** (active, expired, or revoked with its reason and time);
- the ids of the policies that decided, with their current text. If the policies were reloaded after the decision, a warning says so: the text shown may not be the text that decided;
- for a call that drew on run limits, **Run limits and usage**: each limit it was charged against (hop and lease, capability index, kind, argument, what the counter held afterwards, the maximum and what was left; for `distinct` the counter is the number of values seen, and a host-derived argument shows as `url#host`), from the record's `budget.charged`; for a `budget_exhausted` denial, the limit that refused the call instead (hop and lease, capability index, kind, argument, what the counter held before the call, the maximum, and what the call asked for: 1 for a count, the amount for a `sum`, the number of new values for a `distinct`), from `budget.refused`; and for a destructive tool, the run's usage of it before the call (`usage`: calls, amount, whether the destination was seen before);
- the hash fields (`seq`, `prev_hash`, `entry_hash`, `chain_digest`, `arguments_digest`) and the signed checkpoint that covers the entry, or "not yet covered by a signed checkpoint";
- every other record of the same chain, oldest first.

A seq that was pruned shows `Entry #N was pruned` instead, with the boundary (`pruned_through`), a link to the prune's record and the first retained seq; the entry is in the archive the prune wrote, if one was kept (an automatic prune keeps one only with `[audit.retention] archive_dir`), which `attenuo audit verify --file` checks. A prune's own record (`admin.audit.prune`) says it is a prune made by an admin, or, when its subject is `urn:attenuo:retention`, an automatic prune made by the server, which kept a copy only if `archive_dir` was set. For the newest prune it names the boundary and the first retained seq; for an earlier prune, or when the lookup fails, it says the boundary is in its signed anchor.

When the record is stored sealed, the page says so, and whether the server opened it. If it did not (the key cannot be had, was withdrawn, or does not open the record), the page says why, and shows only what the log keeps in the clear: the time, the kind, the decision, the reason and the leases. Names read "sealed", and what is missing is not known. The audit log, the list of the same chain and the platform's records say it in the same way, with the reasons above the list. One reason is only of a list: the server asks for a bounded number of keys for one answer, so an entry can be left out; load the page again, or open the entry. A call that was denied while the key could not be used is recorded without its names, and they read "not recorded". No released server writes sealed records yet.

What it cannot show: the tool arguments and the capabilities each hop held. The log stores only their digests. If you have the token, **Decode a token locally** shows its header and claims, decoded in the browser tab. The token is not sent to the server or anywhere else, and its signature is not checked there.

### Lease tree

`#/lease/<id>` shows the leases the lease was delegated from (root first), and the lease with everything delegated from it as an indented tree: lease id, agent, expiry, state (with revocation reason and time), and the seq of the record that issued it. **renewals** lists the renewals of one lease. **Revoke…** opens a confirmation (below).

**Run limits** lists the limits each hop of the chain was issued with, root first down to this lease: the capability, the kind (`calls`, `sum`, `calls_per`, `distinct`), the argument (`url#host` when a limit counts URL hosts), what is used now, the maximum and what is left. For `calls_per` the used figure is the most calls any one value has had, with the number of values seen. Every call is charged to every hop it passes through, so the smallest figure left along the chain is what this lease can still spend. On a run's root lease, **Run usage** shows the run's calls, amount and number of destinations per destructive tool (`context.usage`). Each node of the tree also shows its limits on one line as `kind used/max`. The figures are what the counters hold when the page loads; reload for fresh ones. A hop issued by a server older than this console has counters but no recorded maximum, shown as "not recorded".

**User windows** shows the per-user windows ([run limits phase 3](../design/run-limits-phase3.md)) of the run's originating user for the tools this run used: the tool, the window kind (`hour` or `day`), the window's start in UTC, and the calls and amount that every run of that user (the same issuer and subject) was allowed in the current window, as policies read them in `context.usage.user_window`. Only kinds a loaded policy reads are listed. The panel is absent when there is nothing to show (no window policy, or no run usage yet). A run issued before the server kept the user's issuer says "Not recorded"; the server does not guess an issuer for it. The panel is read only: nothing on the console resets or changes a window, and a refund is an admin API action.

When the server cannot use a key of values it keeps sealed, a note on the page says so. The leases, their state and what a revoke would change are complete then. An agent, a user, a limit or a window that is not shown is not known.

### Approvals

`#/approvals` lists approvals of gated calls, newest first: id, state (with `expired` when past `expires_at`), call, user, run and expiry. Filter by run (chain id) or state. `#/approval/<id>` shows one: the call with its arguments exactly as the agent sent them, the call hash, the user and agents, the run and the calling hop's lease, the labels the run carried (each links to its `tool_result` entry), the arguments that count as untrusted (each with the match kind and the result it matched, or a note that it was not checked), the gated decision, the times, and who decided and which decision used it. A pending approval has **Grant** and **Decline**; they need `allow_write` (below) and record the operator as approver (`by = "operator"`). The user can also decide with their own ID token at `POST /approvals/{id}`, which the console does not do.

### Policy

- The loaded policies: file path, its SHA-256, when it was loaded, warnings, and the text of each policy.
- **Check file on disk** lints the file as it is on disk now against the running schema: errors and warnings with line and column, and whether the file differs from what is loaded. It loads nothing.
- **Reload…** becomes available after a check with no errors (see writes below). It opens a confirmation that says what a reload does. After the reload the panel shows the policy ids, the file's SHA-256, any warnings and a link to the audit record. A file that does not load is refused with its code (`policy_invalid`) and message, and the old policies stay in force. After a reload, **Reload…** waits for the next check.
- **Evaluate this call** is a dry run: give a delegation token (an expired one works) or a chain as JSON, a server, a tool and the arguments, and the console shows what the loaded policies decide, the reason, the policy ids and any diagnostics. It skips the lease check and writes no audit record. The token is sent to this server only. Four sections, closed until opened, state what the dry run would otherwise read from the store or leave out: **Budget** (the run-limit counters), **Run labels** (the run's taint and untrusted arguments), **Run usage** (`context.usage`) and **Approval** (decide the call as a retry that carries an approval granted by `user`, `operator` or `policy`). A section left empty sends nothing. The answer shows the budget, labels, usage and approval the call was decided with, each marked as stated in the request or read from the store (an approval is never read: without one stated, there is none).

### Reload

`#/reload` puts an edited config file in force without a restart. Each panel reloads one part of the server's config file (the file it was started with) and nothing else:

- **Admin operators** reads the `[[admin.operators]]` entries. `[admin] token` is never reloaded. A list that would leave no admin is refused.
- **Agents and PEPs** reads `[[agents]]` and `[[peps]]`. Tokens and leases already issued are not revoked.
- **Issuer keys** reads `[issuer] private_key_pem_path`, `previous_key_paths` and `previous_audit_key_paths` and the key files they name. To rotate without breaking tokens, keep the current key file in `previous_key_paths`.
- **Policies** links to the Policy page, where the policy file is checked and then reloaded.

Each button opens a confirmation that says what the reload does. The agents and keys reloads have safety checks you can turn off there, each with one line on what it guards against. The options all start off, so a reload that one of these checks catches is refused unless you tick that option:

- `allow_empty` (agents and PEPs): accept a file with no `[[agents]]` or no `[[peps]]` while the server has some.
- `allow_mismatch` (agents and PEPs, keys): accept a file whose `[issuer]` or `[audit]` differs from the running config, which may be another server's file. Only the lists, or the keys, are applied.
- `allow_drop_current` (keys): accept a new signing key while the current one is not kept. Every token it signed stops working at once.
- `allow_drop_audit_key` (keys): accept verifying keys that leave out a key that signed audit checkpoints or prune anchors. `attenuo audit verify` then reports those as signed by an unknown key.

After a reload the panel shows what the server answered: the operators added, removed and changed; for agents and PEPs, each list's count, SHA-256 and the ids added, removed and changed; for keys, the signing key, the previous one, the verifying keys, the key ids added and removed, the key that signs the audit log, what stays until a restart. It also shows the sections of the file that differ and need a restart, any warnings, and a link to the audit record. A refusal (a 4xx answer) stays in the confirmation with the server's code and message (for example `config_file_mismatch` or `keys_reload_drops_current`), and nothing changes. When the server cannot be reached or answers 5xx, the confirmation says the outcome is unknown: the reload may or may not have happened, and the audit log shows which. While a reload runs, its confirmation cannot be closed (Cancel is disabled and Escape does nothing), and only one reload of a kind runs at a time. Cancel has the focus when a confirmation opens, so a held Enter does not confirm. The CLI does the same with `attenuo admin operator reload`, `attenuo admin agent reload` and `attenuo admin key reload` ([CLI reference](../reference/cli.md#admin-agent-reload)).

### Verify

- The head of the log and the newest stored checkpoints.
- **Verify now** walks the whole hash chain and checks every checkpoint signature against the server's keys: `ok`, the first bad seq, the last signed seq, how many newest entries no signature covers yet, and any checkpoint that failed. On a large log this takes a while. The span counts of the lease store (schema version 10) are a separate verdict: when a run's count differs from its span index, a second pill, **span counts wrong**, appears next to the chain's, and a table lists each run with its recorded count and its rows. The chain's pill does not change for it; the server recounts such runs at its next start.
- On a pruned log, the head panel shows the first retained seq, and the verification shows `Pruned through` (the boundary of the newest prune; the walk starts at its signed anchor and `Entries` counts the retained entries only), the number of anchors checked, and any anchor that failed, in red with its reason, as a failed checkpoint is. A log never pruned shows `not pruned`. When the log does not start at seq 1, or has anchors, but no anchor verified (a newest anchor that fails, the case a tampered log shows), `Pruned through` shows `none verified (walked from the first retained entry)` in red with a warning, never `not pruned`.
- **Sign head now** stores a signed checkpoint of the current head, after a confirmation. It is the only button on this page that writes, and it changes no audit entry.
- **Automatic prune**, when `[audit.retention] prune = "auto"` and only for the `admin` role: that the server prunes on its own, how long it keeps entries (`keep_seconds`) and how often it checks (`interval_seconds`), in days, hours, minutes or seconds, the most entries one run prunes, and the archive directory. Without `archive_dir` a warning says that each prune deletes the entries it removes and keeps no copy. Below that, the last run since the server started: its time, outcome (`pruned`, `skipped` or `failed`), reason code with one line on what it means, the boundary it pruned through or tried, the prune record and the archive file's name. The server keeps only the last run, and forgets it at a restart. The data comes from `GET /admin/audit/prune/plan`, which needs the `admin` role, so viewers and operators do not see the section and the console does not ask for it. With `prune = "off"` or `"manual"` nothing is shown.

## Writes and `allow_write`

By default the console listener is read-only: `POST /admin/leases/{id}/revoke`, `POST /admin/policies/reload`, `POST /admin/operators/reload`, `POST /admin/agents/reload`, `POST /admin/keys/reload`, `POST /admin/tls/reload`, `POST /admin/approvals/{id}` and `POST /admin/budgets/refund` are not mounted there (404), and `POST /admin/leases/revoke` answers only its `?preview=true` dry run. The console learns this at login (the console listener's `GET /admin/whoami` says `"console": {"allow_write": false, ...}`): the reloads are not offered (the Reload page and the Policy page say why), while **Revoke…**, **Grant** and **Decline** are still shown and pressing them explains that writes are disabled on this listener. Use the CLI against the admin API instead, or set:

```toml
[admin_ui]
allow_write = true
```

With writes on:

- **Revoke** shows how many leases a revoke would change and which active agents hold them, asks for a reason (recorded in the audit log) and the last 6 characters of the lease id, then revokes. It reports the server's count next to the preview's. It cannot be undone.
- **Reload…** swaps in the policy file, after a confirmation. If the file does not load, the old policies stay in force and the console shows the error.
- The **Reload** page reloads the admin operators, the agents and PEPs, and the issuer keys, each after a confirmation (above).
- **Grant** lets the agent's identical retry run once; **Decline** ends the approval; with `[approvals] decline_blocks_retry_seconds` set, it also refuses the same call from the same hop and holder for that long, without a new approval ([ADR-0029](../decisions/0029-declined-approvals.md)). Both are recorded in the audit log as `approval_grant` records.

One action writes even when `allow_write` is off, because it changes no lease, policy or audit entry: **Sign head now** (`GET /admin/audit/checkpoint`, which stores a checkpoint). Evaluate, check and the other reads write nothing.

## Security model

- **Separate listener.** The main listener also serves `/mcp/{server}`, where an upstream MCP server chooses the response type. If the console shared that origin, a hostile upstream could answer with HTML and run script next to the admin token. The console's own listener serves only the console files and the admin API. The files are compiled into the server: the page, its stylesheet and scripts, and the brand favicon (`assets/brand/favicon.svg`, served as `image/svg+xml` under `/admin/ui/` and at `/favicon.svg`, with the same headers as the other files).
- **Same token as the CLI.** Without [console sign-in](#console-sign-in), the console has no accounts or sessions of its own. Anyone with an admin token can do with `curl` everything the console can with it, and no more: the role is checked by the server.
- **No dev mint.** `POST /admin/root-token` is never mounted on the console listener, whatever `[dev] allow_root_mint` says.
- **Strict page policy.** Every response carries a Content-Security-Policy that allows only the console's own scripts, styles and requests, no inline script, no framing and no form posts, and turns on Trusted Types. The console builds every element as text; it never turns a string into HTML. A test in the server scans the embedded files for HTML-parsing calls, `eval`, `javascript:` URLs, inline handlers and inline scripts or styles, and fails the build if one appears. So a tool name such as `<img src=x onerror=alert(1)>` in the log shows up as those characters.
- **No cross-site requests.** No CORS header is ever sent, so another site's page cannot read admin answers. Every `POST` must say `Content-Type: application/json`, which a cross-site form cannot send without a CORS preflight the listener never grants.
- **Nothing cached.** API answers carry `Cache-Control: no-store`. The console files carry `no-cache` with an ETag, so a server upgrade never leaves an old script running.
- **Nothing stored.** The token lives in the tab's memory only and is dropped on lock, idle, reload or a 401. So does the selected tenant: a tenant name from `whoami` is used only after it passes the tenant name rule, and it is URL-encoded in every path; nothing in the page address or in browser storage selects a tenant.

## Limits

- Without [console sign-in](#console-sign-in), operators log in with bearer tokens; there are no sessions, no expiry and no second factor. Sign-in through a provider is experimental. Admin actions are audited as the operator (`urn:attenuo:admin:<name>`), or as `urn:attenuo:admin` for the shared `[admin] token`. Reads are not audited.
- The decision view shows lease states and policy text as they are now, not as they were when the decision was made.
- The lease page shows run-limit counters and the user's windows as they are now. Refunding a charge is not a console action; use `POST /admin/budgets/refund` on the admin API.
- Readiness (`/readyz`) is served on the main listener only; the Verify page says so instead of showing it.
- The console is tested in current Chromium. Other browsers are untested.
