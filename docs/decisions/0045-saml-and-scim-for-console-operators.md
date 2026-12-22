---
status: proposed
date: 2026-12-22
decision-makers: []
consulted: []
informed: []
---

# ADR-0045. SAML and SCIM for console operators: no SAML in attenuo, a tested OIDC bridge guide instead; a small SCIM endpoint that can block a console account or lift a block and can never give a role, one connection for the one console provider, on a listener of its own

## Context and Problem Statement

Companies that buy software for their staff often ask for "SAML and SCIM". SAML is a way to log in. SCIM is a way for the company's identity provider (IdP) to create, change and switch off accounts in other systems.

This ADR is about **console operators** only: the people who log in to the admin console. It is not about agents, and not about the users whose identity arrives at `POST /token`.

Should the console accept SAML logins itself? Should attenuo offer a SCIM endpoint, so that the IdP can switch off a console operator? If yes, what is the smallest safe version? If no, what do we document?

The build steps are in the [SAML and SCIM plan](../design/saml-scim-plan.md). Nothing is built until the owner has answered section 10.

### What the code does today

Read from the code at schema 21 (`SCHEMA_VERSION` in `crates/attenuo-audit/src/sqlite/migrations.rs`).

- **There is no operator table.** An operator who signs in is an OIDC issuer and `sub`, plus a row in `console_sessions` (`CONSOLE_SCHEMA` in `crates/attenuo-audit/src/sqlite/console.rs`). When the session ends, attenuo keeps nothing about the person outside the audit log. So today SCIM would have nothing to create or change.
- **There is one login provider for the whole console.** `[admin_ui.oidc]` is one section with one `issuer` (`ConsoleOidcSection` in `crates/attenuo-server/src/config/console_oidc.rs`). A tenant has no console provider of its own. It only maps claims of that one provider to roles, with `[[console_roles]]`.
- **Roles come from claims.** The claims that the mappings read are kept with the session. Each request works the role out again from those **kept** claims and the mappings in force (`session_roles` in `crates/attenuo-server/src/console_oidc/roles.rs`). So a changed mapping applies at once, but a changed group at the IdP does not.
- **The IdP is asked again only at a step-up.** Risky actions need an IdP login at most 300 seconds old by default (`STEP_UP_ROUTES`, `step_up_max_age_seconds`). A step-up takes the role from the new ID token, and no role ends the session (`finish_step_up` in `crates/attenuo-server/src/console_oidc/mod.rs`).
- **Sessions are short.** 15 minutes idle and 8 hours in all by default; the settings allow at most 1 day and 7 days (`MAX_IDLE_MINUTES`, `MAX_SESSION_HOURS`). The shortest total is 1 hour.
- **An admin can end a person's sessions** with `POST /admin/console/sessions/revoke`. It needs the `admin` role, cancels every login in progress of everybody, and is limited to 6 calls a minute per caller (`revoke_sessions`). It does not block the next login.
- **There is no back-channel logout** and no later check with the IdP. The [multi-tenancy plan](../design/multi-tenancy-plan.md) lists that check as owed under PR 14. [ADR-0039](0039-multi-tenancy-and-console-sso.md) lists SAML, SCIM and back-channel logout as out of scope (section 11).
- **Static tokens are separate.** `[admin] token` and `[[admin.operators]]` do not come from the IdP. No SSO feature can take them away from a person who has left.
- **Console sign-in is experimental.** It has been tried only against test providers ([admin console guide](../guides/admin-console.md#console-sign-in)).

### How big the gap is

Priya signs in at 9:00 and is removed at the IdP at 9:10. Her browser stays open and in use. She has an old session, but the IdP refuses her any new login.

| What she tries | Today |
|---|---|
| A new sign-in, or a step-up | Refused by the IdP |
| Reload policy, keys or operators, refund a budget, grant an approval, revoke leases by user | Refused once her last IdP login is more than 5 minutes old |
| Read the audit log, export it, read leases, policies and approvals | **Works until 17:00**, or until she is idle for 15 minutes |
| Revoke one lease, decline an approval | Works for the same time, and only if `[admin_ui] allow_write` is on (off by default) |

So the gap is real, but it is mostly a **reading** gap. That matters: the audit log can hold sensitive arguments. It is smaller than "a removed person keeps full access".

## Decision Drivers

- A person who leaves should lose console access quickly, on every node, with no action from an attenuo admin.
- No new way to **gain** access. A mistake in new login code gives an attacker the console.
- No heavy or immature dependency. `deny.toml` bans `openssl`, `openssl-sys` and `native-tls`. `Cargo.lock` has no XML parser.
- attenuo is self-hosted. The console is on loopback by default, and an IdP in the cloud cannot call it.
- Nothing changes for a deployment that does not turn it on.
- We do not claim an IdP works until it was tried.

## Considered Options

Login:

- **A1. OIDC only, with a tested bridge guide.** A product such as Keycloak speaks SAML to the company's IdP and OIDC to attenuo. Or the company adds an OIDC app at the IdP it already has.
- **A2. A SAML service provider in attenuo**, for logins that start at attenuo only.
- **A3. A2, plus logins that start at the IdP.**

Removing access:

- **B1. Nothing new.** Short sessions, the revoke route, a checklist in the guide.
- **B2. A small SCIM endpoint that can block an account, lift that block, and nothing more.**
- **B3. Full SCIM**, with groups, bulk, sorting and all filters.
- **B4. OIDC back-channel logout.** The IdP calls attenuo when a login session ends.
- **B5. attenuo asks the IdP again** during a session, with a refresh token.

## Decision Outcome

**A1 and B2.** B1's checklist is written first, with the bridge guide. A2 waits for a real user who cannot use OIDC in any way. A3 is never built. B5 is the fallback for sites where the IdP cannot reach attenuo.

A1, because SAML would add a large amount of dangerous code for a login the console already has another way. B2, because it closes the reading gap for a removed person and cannot give anyone a role.

### 1. SAML: a bridge, with a tested guide

The [guide](../guides/console-saml-bridge.md) shows two ways, in this order:

1. **Add an OIDC app at the IdP you have.** Most IdPs that offer SAML also offer OIDC. Then no bridge is needed.
2. **Run a bridge** when only SAML is possible. The guide uses Keycloak, because it is the one provider this repository already runs for real (`scripts/live-keycloak-smoke.sh`, for `POST /token`, not for the console).

A bridge changes some things, and the guide must say so:

- **The bridge is now trusted.** Whoever runs it can sign in as anyone.
- **`issuer` and `sub` are the bridge's**, not the company IdP's.
- **The bridge has a login session of its own.** While it lasts, a removed person can get a *new* console session from the bridge without asking the company's IdP. The guide turns its reuse off, so that every sign-in goes to the company's IdP.
- **Groups can be old.** A bridge can copy groups at the first login and never again. The guide sets the mapper to update at every login, and tests it.
- **Step-up must reach the real IdP.** attenuo sends `prompt=login` and `max_age=0`. Keycloak 26.8.2 passes this on as `ForceAuthn` (tested, see the guide). The company's IdP may still ignore it. Then `auth_time` only proves a login at the bridge, and the guide says that.

### 2. Why not SAML in attenuo now

- **XML signatures are hard to check safely.** The signature covers one part of the document, and the program may read another part (signature wrapping). Comments inside a name can cut it short. The text must be put in one exact form before it is checked (canonicalization). Well-known SAML libraries have had login bypasses from each of these.
- **There is no good library for this project.** The usual C library brings a second XML and crypto stack, and commonly OpenSSL, which `deny.toml` bans. The pure Rust ones are young.
- **Writing it by hand is possible but large.** `ring`, already a dependency, can check the signature itself. attenuo would still need a strict XML parser, canonicalization, the SAML rules, certificate changes and fuzzing.
- **It does not fit the login cookie.** The SAML answer arrives as a form `POST` from another site. The login cookie is `SameSite=Lax` (`login_cookie`), so the browser would not send it. A second, weaker cookie would be needed.

If the owner later says yes to A2, it needs its own ADR. That ADR starts from these limits: only logins that attenuo started, matched once to a stored request; HTTP-POST for the answer; the assertion itself signed; one pinned certificate list; no encryption, no SHA-1, no DTD; and data read only from the exact bytes whose signature was checked.

**A3 is never built.** A login that starts at the IdP answers no question attenuo asked. So a stolen or planted answer cannot be told apart from a real one by the check that OIDC `state` gives us today.

### 3. SCIM: a block, never a role

A SCIM row says one thing: this account **may** sign in, or **may not**. It never says what the account can do.

- **Roles still come only from ID token claims.** `roles`, `groups` and `entitlements` in a SCIM request are ignored and not stored.
- A row that says "active" gives nothing by itself. The person still needs a login at the IdP and a claim that maps to a role.
- Admin tokens keep working whatever SCIM says, so nobody is locked out for good.

**What a stolen SCIM token can do.** It can:

- block every operator, and end their sessions;
- read the list of accounts and user names;
- lift a block. This matters when the person can still sign in at the provider: they were taken out of the SCIM app but not disabled, or a bridge still has a login session for them (section 1);
- add an account the IdP never assigned, which `unknown_accounts = "refuse"` would have stopped. That person still needs a login and a claim that maps to a role;
- fill the table, so that no new operator can be added;
- make records in the platform chain, which is never pruned, by switching an account back and forth. The call limit bounds how fast.

It can not give a role, and can not reach any other route.

This leaves one case open. If Priya moves to another team but stays in the company, her old groups stay in her session until it ends or until a step-up. Her step-up actions stop at the next step-up. Her reads go on. Section 10, decision 5, is about this.

### 4. One connection, for the one provider

One connection per tenant looks natural, once tenancy is on. The code points the other way:

- Accounts belong to the provider, and the console has **one** provider. So there is one SCIM connection, and it belongs to the platform.
- `console_sessions` is a platform table with no `tenant` column. One session can have roles in tenants A and B. If A's SCIM token could end it, A would act on B.
- So the first version **does not need tenancy**. It works for a single-tenant deployment, which is every deployment today, and works the same when tenancy is on.

A SCIM connection per tenant makes sense only if a tenant can have its **own console login provider**. ADR-0039 has no such thing. If that is added later, its ADR adds the tenant to the account key, puts the route under `/t/{tenant}/`, and needs tenancy step 13c-8 ([tenancy design](../design/tenancy-enable-and-import.md)).

### 5. Matching a SCIM user to a login

This is the hardest part. SCIM and OIDC may use different ids for one person. If they do not match, a "deactivate" call answers success and blocks nobody.

- The operator names one ID token claim, `join_claim` (proposed). It must hold the same value as SCIM's `externalId`. At some IdPs this is `sub`. At others it is another claim, and the IdP admin must choose what is sent as `externalId`.
- Values are compared exactly, byte for byte. `email`, `preferred_username` and `upn` are refused as `join_claim`: names change, and can be given to a new person.
- With SCIM on, an ID token without the claim is refused.
- A create without `externalId` is refused. A change of `externalId` on an existing user is refused.
- With a bridge (section 1), the bridge must pass the company IdP's user id on as a claim.
- The guide has a test to do on day one: deactivate a test user and see its session end.

### 6. Config, storage and the login rule

All names here are proposed.

```toml
[admin_ui.scim]
listen = "10.0.0.5:9104"        # a listener of its own
name = "corp-idp"               # shown in the audit log
token_sha256 = ["<hex digest>"] # one or two, so a token can be changed without a gap
join_claim = "sub"
unknown_accounts = "refuse"     # or "allow"; no default
```

- **Listener.** An IdP in the cloud must be able to call this address. The console and the admin API must not be opened for that. So SCIM has its own listener that serves `/scim/v2/` and nothing else. Off loopback it needs TLS, at the listener or at a proxy the operator names.
- **Token.** Only its SHA-256 is in the config, as for `[[admin.operators]]`. It works on this listener only. No other token works there. `POST /admin/operators/reload` would read the digests again, so a leaked token can be stopped without a restart. Each entry can have an expiry, as `[[admin.operators]]` entries do with `expires_at`; the shape of the key is left to the plan.
- **Table.** `console_accounts (id, issuer, external_id, user_name, state, created_at, updated_at)`, unique on `(issuer, external_id)`; `state` is `active`, `inactive` or `deleted`. It is a platform table like `console_sessions`. `console_sessions` gets one more column, `external_id`. **This needs a migration, number to be assigned.**
- **Deleted rows stay**, as `deleted`. If the row were removed, the block would go with it. A later create with the same `externalId` sets it to `active` with a new SCIM id.

The login rule, with SCIM on:

| Row for this account | Sign-in and step-up |
|---|---|
| `active` | Go on to the role check, as today |
| `inactive` or `deleted` | Refused, `console_account_inactive` (proposed) |
| none | `unknown_accounts` decides |

**One transaction ends the access.** A deactivate or delete sets the state and deletes the person's sessions together. Every node reads sessions from the store on each request, so the next request is refused everywhere.

**No race.** On Postgres, the callback already takes the `console_sessions` lock before it makes a session (`console_finish_sign_in` in `crates/attenuo-audit/src/postgres/console.rs`). It will read the account row under that lock, and the deactivate takes the same lock. So either the session is made first and then deleted, or the callback sees `inactive`. SQLite runs one write at a time. This is why SCIM must not call today's revoke: it does not have to cancel everybody's logins in progress.

A session made before SCIM was on has no `external_id`, so a deactivate could not find it. So the first start with SCIM on, or with another `join_claim`, ends every session that has none, whatever `unknown_accounts` says. Those people sign in again.

**Turning SCIM off lifts every block.** Without the section, nobody reads the account rows, and a blocked person whose IdP login still works can sign in. The server warns at start when blocked rows are left (plan PR 4). In the first version no admin route lists or unblocks accounts. An admin who must let someone in while the IdP is wrong uses an admin token, or turns SCIM off for everybody.

### 7. Which parts of SCIM

| Call | Served | Why |
|---|---|---|
| `POST /Users`, `GET`, `PUT`, `DELETE /Users/{id}` | yes | Create, read, change, delete |
| `PATCH /Users/{id}` | yes, for a few fields | Some IdPs deactivate only this way |
| `GET /Users?filter=` | only `userName eq "x"` and `externalId eq "x"` | IdPs look a user up before they create it |
| `ServiceProviderConfig`, `ResourceTypes`, `Schemas` | yes, fixed answers | Setup pages read them |
| `/Groups`, `/Bulk`, sorting, other filters, `/Me` | no | Not needed to remove a person |

So "no PATCH and no filters" would be too small to work. Both are here in the smallest form.

`active` is read strictly: `true`, `false`, or those words as a string in any case, because one large IdP is known to send strings. Any other value is refused. It is never read as "active".

### 8. Audit records, limits and nodes

- **Records.** Create, deactivate, activate and delete each write one record in the platform's chain (`audit_platform`), or the default chain with tenancy off. The proposed names are `admin.console.accounts.*`, and they join `PLATFORM_TOOLS`. The actor is `urn:attenuo:admin:scim:<name>` (proposed). The record holds the issuer, `externalId`, and how many sessions ended. It does not hold the user name or the request body.
- **When a record cannot be written:** a deactivate or delete still stands, as the revoke route does today. A create or activate does not.
- **A repeated call that changes nothing writes no record.** IdPs send the same thing many times.
- **A wrong token** is counted and logged with a bound. It is not written to the chain, so a stranger cannot grow it.
- **Limits.** A limit on calls per minute, with `429` and `Retry-After`; a separate limit on wrong tokens per address; small bodies; a cap on rows. A full table refuses a create, never a deactivate. Calls that remove access have their own share of the limit, so a flood of lookups cannot hold them up.
- **Several nodes.** Only the leader answers. Others answer `503 not_leader`, as for the admin API, and the IdP tries again.

### 9. What must never happen

1. A SCIM call gives a role, on the platform or in a tenant.
2. A SCIM token works on the admin, console or main listener, or any other token works for SCIM.
3. A SCIM call changes an account of another issuer. If tenants get their own connection later: tenant A's token reads or changes anything of tenant B.
4. While SCIM is on, a deactivated or deleted account gets a session, also when its login was already in progress.
5. A value attenuo does not understand is read as "active".
6. A SCIM call changes `[admin] token` or `[[admin.operators]]`.
7. A deactivate that failed answers success.

### 10. Owner decisions

1. **SAML in attenuo?** Recommended: **no; write the bridge guide.** Example: a bank's IdP team only allows SAML apps. Today: they cannot sign in to the console. With the guide: they run Keycloak between the two and sign in the same day. With native SAML: they need no Keycloak, but every attenuo release carries SAML code that must never have a bug.
2. **What would change that answer?** Recommended: **one real user who cannot use an OIDC app and cannot run a bridge, and says so in writing.** Example: a prospect ticks "SAML" in a form. We send the guide and ask if it works for them. We do not start building because of the form.
3. **Build the small SCIM endpoint?** Recommended: **yes, after the guide.** Example: Priya leaves on Friday at 5 pm with the console open. Today: if she keeps using it, she can read the audit log until 8 hours after her sign-in, or until an admin runs the revoke command. With SCIM: her session ends when the IdP sends the change. That takes seconds at some IdPs and up to about 40 minutes at others.
4. **What about an account SCIM never sent?** Recommended: **refuse it.** Example: Tom signs in, but the IdP admin forgot to assign him to the SCIM app. With "allow": he gets in, and when he leaves nobody tells attenuo. With "refuse": he is stopped on day one, and someone fixes it. Use "allow" only during the first sync.
5. **Should SCIM groups set roles?** Recommended: **no, not in the first version.** Example: Priya moves from Platform to Sales. Without groups: she can read the console until her session ends (8 hours at most by default), and her next step-up is refused. With groups: it ends sooner, but a stolen SCIM token could make anyone an admin.
6. **Wait for tenancy?** Recommended: **no.** Example: a company with one attenuo and no tenants wants SCIM next month. Nothing in this design needs tenancy, so it does not have to wait. Only the schema change must take its turn, because one schema change is in work at a time.
7. **The IdP must be able to call attenuo. Is that acceptable?** Recommended: **yes, on a port of its own and off by default.** Example: a hospital allows no calls from the internet. It leaves SCIM off, sets `session_max_hours = 1`, and Priya's reading ends within an hour. If several users are like this, build B5.
8. **Who gives us test accounts at real IdPs?** Recommended: **the owner opens test tenants before the feature stops being called experimental.** Example: our fake IdP sends `active: false` and all tests pass, but a real IdP sends it in another shape. Only a real tenant shows that.
9. **May the IdP lift a block, or only an attenuo admin?** Recommended: **the IdP may.** Example: Priya was blocked by mistake, and the IdP team puts her back. With "the IdP may": she signs in after the next sync, but a stolen SCIM token could lift a block too. With "only an admin": a stolen token cannot, but every mistake and every returning employee needs an attenuo admin, and a new admin route.

### Consequences

- Good, because a company that only speaks SAML gets a tested path, and attenuo gets no XML code.
- Good, because a removed person loses the console with no action by an attenuo admin, once the IdP sends the change.
- Good, because the new code can block people but cannot give them a role.
- Good, because the bridge test is also the first run of console sign-in against a real provider.
- Bad, because "SAML: through a bridge" is a weaker answer in a buyer's form, and the bridge is one more service to run and patch.
- Bad, because the IdP must reach a new open port. Many self-hosted sites will not want that.
- Bad, because a wrong `join_claim` blocks nobody. `unknown_accounts = "refuse"` turns most such mistakes into a refused login, which people notice.
- Bad, because attenuo now keeps a list of operators, with user names. That is personal data it did not keep before.
- Neutral, because static admin tokens are not covered. The checklist tells the admin to remove them by hand.

### Confirmation

What local tests can prove:

- **Bridge:** a script like `scripts/live-keycloak-smoke.sh`, with one Keycloak realm as the SAML IdP and another as the bridge. It signs in to the console, does a step-up, removes a group and disables a user.
- **SCIM:** HTTP tests with a fake SCIM client. Request bodies are written from the RFCs and from what vendors publish. There is one negative test for each point of section 9.
- **Store:** conformance cases on memory, SQLite and Postgres, with a deactivate racing a callback, a step-up and a revoke.

What needs a real IdP: the exact bodies, order and retries that Okta, Entra ID and others send; which claim equals `externalId`; how long a change takes; whether their setup page accepts our answers. Until then the feature is marked experimental, and the docs name each IdP as untested.

## Pros and Cons of the Options

- **A1, bridge guide.** Good: no login code is added. Bad: the bridge is one more trusted service, and it can hide a change at the real IdP (section 1).
- **A2, SAML started at attenuo.** Good: buyers ask for it by name, and no bridge is needed. Bad: one bug in the signature check lets anyone sign in as an admin; a new parser, a second login path to test and a weaker login cookie.
- **A3, SAML started at the IdP too.** Good: a tile in the IdP's app list works (with OIDC, a tile can link to `/admin/ui/login` for the same result). Bad: attenuo cannot tie the answer to a login it started.
- **B1, nothing new.** Good: it costs nothing. `session_max_hours = 1` already cuts the gap to one hour, and an offboarding script can call the revoke route today. Bad: that script needs an `admin` credential, which can do far more, and each call makes everyone who is signing in start again.
- **B2, a small SCIM endpoint.** Good: it is what buyers ask for, and it acts when the person is removed, not when they log out. Bad: it needs a table, an open port and a correct match of ids.
- **B3, full SCIM.** Good: group changes would also apply quickly. Bad: a SCIM token could then give roles, and there is much more code to get right.

### B4. OIDC back-channel logout, compared with SCIM

- Good, because it is small: one route and one signed token, checked with the key code we have. No list of accounts.
- Bad, because it reports that a **login session ended**. It is not a promise to report that a person was **removed**.
- Bad, because fewer IdPs send it than SCIM. It needs an open port too.
- Bad, because it does not block the next login. With a bridge, that login may still work.
- So it costs less than SCIM but closes less. It can be added later if users of an IdP that supports it ask.

### B5. attenuo asks the IdP again

At sign-in, attenuo also gets a refresh token. Every few minutes it uses it. If the IdP refuses, the session ends. If it answers, the new claims replace the old ones.

- Good, because attenuo calls out. No open port is needed, which fits self-hosting best. It also sees a changed group.
- Bad, because attenuo must keep a long-lived secret per session. Today these tables hold no usable secret (`crates/attenuo-audit/src/console.rs`). It could be sealed with a key made from the session cookie, which only the browser holds.
- Bad, because IdPs differ in when they give a refresh token and what they send back, and one IdP outage could end every session.
- It is not "SCIM" on a buyer's form. It is the best next step if decision 7 shows that open ports are a problem.

## Out of scope

- Users and agents at `POST /token`. Switching off an end user there is a different problem (revoking leases).
- Creating, changing or removing static admin tokens through SCIM.
- SCIM groups, bulk, and SCIM as a client.
- A console login provider per tenant.
- SAML logout, and SAML for anything but the console.

## More Information

Related: [ADR-0008](0008-admin-console.md), [ADR-0013](0013-admin-api-listener.md), [ADR-0016](0016-admin-operators.md), [ADR-0037](0037-postgres-and-high-availability.md), [ADR-0039](0039-multi-tenancy-and-console-sso.md) (sections 9 and 11), [ADR-0041](0041-cloud-kms-and-hsm-signers.md) (the same stance on heavy dependencies), [admin console guide](../guides/admin-console.md), [identity providers guide](../guides/identity-providers.md), [HTTP API](../reference/http-api.md#console-sign-in).

Look at this again when a user meets decision 2, when tenants get their own console provider, or when a real IdP behaves unlike the list below.

### Facts used from memory, not verified

The PRs that rely on these must check them.

1. SAML: the answer comes back by HTTP-POST as a cross-site form post; `InResponseTo` names the request; a login started at the IdP has none; `ForceAuthn` and `AuthnInstant` are the counterparts of `prompt=login` and `auth_time`.
2. SAML libraries in several languages have had login bypasses from signature wrapping, comments in `NameID` and canonicalization. `xmlsec1` is the common C library; it needs `libxml2` and a crypto library, often OpenSSL. Rust XML signature crates are young.
3. `ring` checks the RSA and ECDSA signatures SAML uses. A browser does not send a `SameSite=Lax` cookie on a cross-site `POST`.
4. SCIM: RFC 7643 defines `userName`, `externalId`, `active`; RFC 7644 defines the routes, `PATCH`, filters, and `application/scim+json`. RFC 7644 makes `PATCH` optional.
5. Okta looks a user up by `userName`, then creates it, and deactivates with `PATCH` or `PUT` depending on the app. Its `externalId` is the Okta user id, which is also the `sub` of its ID tokens.
6. Entra ID deactivates with `PATCH`, has sent `active` as the string `"False"`, and runs about every 40 minutes. Its `sub` differs per app, so `oid` would be the `join_claim`, and `externalId` must be mapped to the object id. It can leave the groups claim out when a person is in many groups.
7. Google Workspace offers automatic provisioning to a fixed list of apps, so a custom SCIM endpoint may not be possible. Its ID tokens carry no groups.
8. An IdP does not always send a deactivate for a user it never created in the target system.
9. Back-channel logout: Keycloak and Auth0 support it. Okta, Entra ID and Google do not offer it to ordinary OIDC apps in the standard form.
10. Most IdPs that offer SAML apps also offer OIDC apps.
11. Keycloak can be a SAML client of another IdP, has its own login session (10 hours by default), imports mapped groups once unless told to update at each login. Dex has a SAML connector that its project advises against, and may send no `auth_time`.
12. An IdP refuses a refresh token of a disabled user. Whether the answer has a new ID token with groups differs per IdP.
