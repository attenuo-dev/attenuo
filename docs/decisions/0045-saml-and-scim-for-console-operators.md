---
status: proposed
date: 2026-12-22
decision-makers: [7Mudit]
consulted: []
informed: []
---

# ADR-0045. SAML and SCIM for console operators: no SAML in attenuo, a tested OIDC bridge guide instead; a small SCIM endpoint that can block a console account, lift that block, or end sessions when a person leaves a group, and can never give a role, one connection for the one console provider, on a listener of its own

## Context and Problem Statement

Companies that buy software for their staff often ask for "SAML and SCIM". SAML is a way to log in. SCIM is a way for the company's identity provider (IdP) to create, change and switch off accounts in other systems.

This ADR is about **console operators** only: the people who log in to the admin console. It is not about agents, and not about the users whose identity arrives at `POST /token`.

Should the console accept SAML logins itself? Should attenuo offer a SCIM endpoint, so that the IdP can switch off a console operator? If yes, what is the smallest safe version? If no, what do we document?

The build steps are in the [SAML and SCIM plan](../design/saml-scim-plan.md). The bridge guide is written. The SCIM endpoint is built too: the store part (plan PR 2), the config and the login rule (plan PR 3), and the calls for accounts (plan PR 4) and for groups (plan PR 5). A start accepts `[admin_ui.scim]`, as experimental, and says so in the log. One IdP was tried with it, authentik 2026.11.1, and no commercial one. The [guide](../guides/console-scim.md) is written (plan PR 6). Its setup pages for Okta and Entra ID were tried with no real account. The owner's answers are in section 10. This ADR stays `proposed` until the maintainer accepts it. The facts about SCIM that the code relies on were checked against RFC 7643 and RFC 7644, and those about ID token claims that the login rule relies on against OpenID Connect Core 1.0. What Entra ID and Keycloak do was read on their own pages. What authentik does was seen in the trial. The others, and what other IdPs do, are written from memory and **not checked**. The lists are at the end.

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
- **Console sign-in is experimental.** It has been tried against test providers, and against Keycloak 26.8.2 as a SAML bridge ([bridge guide](../guides/console-saml-bridge.md)) and authentik 2026.11.1 ([guide](../guides/console-scim/authentik.md)). No commercial IdP was tried ([admin console guide](../guides/admin-console.md#console-sign-in)).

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
- **B2. A small SCIM endpoint for accounts** that can block an account, lift that block, and nothing more.
- **B2+. B2, and groups that can only take away:** when a person leaves a group, their sessions end, and the next sign-in takes the role from the IdP again.
- **B3. Full SCIM**, where groups give roles, with bulk, sorting and all filters.
- **B4. OIDC back-channel logout.** The IdP calls attenuo when a login session ends.
- **B5. attenuo asks the IdP again** during a session, with a refresh token.

## Decision Outcome

**A1 and B2+.** B1's checklist was written first, with the bridge guide. A2 waits for a real user who cannot use OIDC in any way. A3 is never built. B5 is the fallback for sites where the IdP cannot reach attenuo.

A1, because SAML would add a large amount of dangerous code for a login the console already has another way. B2+, because it closes the reading gap both for a person who left and for one who changed teams, and it cannot give anyone a role.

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

If a user meets the condition of decision 2, A2 needs its own ADR. That ADR starts from these limits: only logins that attenuo started, matched once to a stored request; HTTP-POST for the answer; the assertion itself signed; one pinned certificate list; no encryption, no SHA-1, no DTD; and data read only from the exact bytes whose signature was checked.

**A3 is never built.** A login that starts at the IdP answers no question attenuo asked. So a stolen or planted answer cannot be told apart from a real one by the check that OIDC `state` gives us today.

### 3. SCIM: it takes away, and never gives a role

A SCIM account row says one thing: this account **may** sign in, or **may not**. It never says what the account can do. A SCIM group change says one thing too: this person must **sign in again**.

- **Roles still come only from ID token claims.** `roles`, `groups` and `entitlements` in a SCIM user are ignored and not stored. The code that works out a role never reads the group tables.
- A row that says "active" gives nothing by itself. The person still needs a login at the IdP and a claim that maps to a role.
- Admin tokens keep working whatever SCIM says, so nobody is locked out for good.

**What a stolen SCIM token can do.** It can:

- block every operator, and end their sessions;
- end the sessions of anyone, again and again, through accounts or groups;
- read the list of accounts, user names, groups and members;
- lift a block. This matters when the person can still sign in at the provider: they were taken out of the SCIM app but not disabled, or a bridge still has a login session for them (section 1);
- add an account the IdP never assigned, which `unknown_accounts = "refuse"` would have stopped. That person still needs a login and a claim that maps to a role;
- fill the table, so that no new operator can be added;
- make records in the platform chain, which is never pruned, by switching an account back and forth. The call limit bounds how fast;
- slow down console sign-ins, and on SQLite the other calls that write, with long lists sent one after the other. Section 8 bounds how many of its calls are inside the store at once.

It can not give a role, and can not reach any other route.

**Groups: a change can only take away.** If Priya moves to another team but stays in the company, her account stays active, and her old groups stay in her session until it ends or until a step-up. With accounts alone her reads would go on. So the endpoint takes groups too, with one effect:

- **When a person is taken out of a group, all their console sessions end.** They sign in again, the IdP gives a new ID token, and the role comes from the groups in it. If no role is left, the sign-in is refused.
- **Adding a person to a group ends nothing**, unless the group is marked `incomplete` (section 5). A session has the highest role that any claim matches (`role_of`), so one more group can never mean less access. The new role comes with the next sign-in. This also means that the first sync, which only adds, signs nobody out.
- **Deleting a group, or changing its `displayName` or `externalId`, counts as taking every member out.** A role mapping may use either value. After a change the members stay stored, and only their sessions end.
- attenuo does not know which SCIM group is which claim value: one may be a name and the other an id. So it does not try to tell if a group matters for a role. Every removal from a pushed group ends the person's sessions. Usually that costs one redirect, because the login session at the IdP still lives. The guide says to push only the groups that the role mappings use.

**Why this is safe where B3 is not.** The call deletes sessions and stops sign-ins in progress, and that is all it does to access. It writes no role and no claim, and it never changes an account's `state` or its `held` mark, so it cannot lift a block either. A stolen token gains a way to sign people out, which it has already. The list of members is new personal data, and a new thing the token can read.

**A sign-in in progress must not get past it.** Priya starts a sign-in, the IdP issues a token with the old groups, the group change arrives, and then her browser comes back with the old token. So the store keeps one counter of such changes. A sign-in stores the counter's value when it **starts**. Every write that ends a person's sessions under this section or section 5, or that leaves an account in any state but `active` or marks it `held` (section 7), raises the counter and writes the new value on the account row (`last_change`), in the same transaction that deletes the sessions. It does so for every account whose sessions the rule ends, also when the account has no session at that moment, and also when it was not a stored member: a known account that a removal names, everyone who is not on the list that completes an `incomplete` group, and everyone at a rename or a delete of such a group. A callback whose sign-in started with a lower value than the account's `last_change` makes no session, and she starts again. No clock is involved, neither the IdP's nor that of another attenuo node. `last_change` never goes down, also when a deleted account is created again. A person who has no row, which `unknown_accounts = "allow"` lets in, has no `last_change`. For them the store keeps one more value, `unknown_change`: the counter at the last time someone without a row may have been signed out. A callback for a person without a row whose sign-in started with a lower value makes no session either, and a new row starts with it as its `last_change`. A deactivate followed quickly by an activate has the same gap, and the same rule closes it. A step-up needs nothing extra: it belongs to a session, and that session is gone.

**What it does not cover.** It works only if the IdP sends groups, and only as fast as it sends them. If Priya left a group before that group was first pushed, no removal is ever sent. A role that depends on another claim, such as a department, still changes at the next sign-in or step-up only. If the IdP's ID token still has the old group when Priya signs in again, she gets the old role back, and nothing ends that session early. That can happen when the IdP sends the change before its own login service has seen it, or when a bridge keeps old groups (section 1). The day-one test of the guide checks it: remove a test user from a group, see the session end, sign in, and look at the role.

### 4. One connection, for the one provider

One connection per tenant looks natural, once tenancy is on. The code points the other way:

- Accounts belong to the provider, and the console has **one** provider. So there is one SCIM connection, and it belongs to the platform.
- `console_sessions` is a platform table with no `tenant` column. One session can have roles in tenants A and B. If A's SCIM token could end it, A would act on B.
- So the first version **does not need tenancy**. It works for a single-tenant deployment, which is every deployment today, and works the same when tenancy is on.

A SCIM connection per tenant makes sense only if a tenant can have its **own console login provider**. ADR-0039 has no such thing. If that is added later, its ADR adds the tenant to the account key, puts the route under `/t/{tenant}/`, and needs tenancy step 13c-8 ([tenancy design](../design/tenancy-enable-and-import.md)).

### 5. Matching a SCIM user to a login

This is the hardest part. SCIM and OIDC may use different ids for one person. If they do not match, a "deactivate" call answers success and blocks nobody.

- The operator names one ID token claim, `join_claim`. It must hold the same value as SCIM's `externalId`. At some IdPs this is `sub`. At others it is another claim, and the IdP admin must choose what is sent as `externalId`.
- **Only the identity team may be able to set that value.** If a person can edit it, in a profile page for example, then a person whose account was switched off writes a colleague's value there and signs in, with the role of their own claims. attenuo cannot notice: the account row holds no `sub`. The config refuses the names of claims that people often edit, but it cannot know them all, so the config reference and the guide say it.
- Values are compared exactly, byte for byte, as SCIM does for `externalId` (RFC 7643 section 3.1). `email`, `preferred_username`, `upn` and the other claims with names and contact data are refused as `join_claim`: they change, and can be given to a new person. So are claims that hold one value for a whole company, for the token or for a group of people (`tid`, `client_id`, `groups` and others). The full list is in the [config reference](../reference/config.md#adminuiscim).
- With SCIM on, an ID token without the claim is refused. So is one whose value is not a string (a list with one entry is a list), and one whose value no account can have, because it cannot be stored (section 7), also under `unknown_accounts = "allow"`: no later call could end that session.
- **The rule behind all the rules below:** attenuo answers success to a SCIM call only when what it has stored afterwards is what the call said, for every field that it keeps. When it cannot read or store a part, it first takes the access away from everyone it can, and then answers an error. What such a call leaves stored depends on the method (*Refused calls*, below). A case that is not listed here follows this rule.
- **A group member is named by the SCIM id that attenuo gave the account.** Adding a member that attenuo does not know, or a group inside a group, is refused. It is never skipped in silence: a member who was not stored could be taken out later with no effect. Taking out an account that attenuo knows, but does not have as a member, still ends its sessions: the IdP's list and ours differ, and signing someone out is the safe side. Taking out an id that attenuo does not know is an error, never a success. The present SCIM id of an account that is `deleted` is no error here: the account is blocked and has no session, so success is true. An id from before the account was created again is unknown. If the same call also takes out people attenuo does know, their sessions are ended first, and then the call answers the error.
- **Refused calls: `PUT`, and the first `POST` of a group.** Removals are not held up by a bad member. When a `PUT` takes people out and also adds someone unknown, a group or one member too many, the removals are committed first. Otherwise a `PUT` without Priya but with an unknown Tom would fail at every retry, and Priya would stay. Then every member that attenuo knows is stored, as far as there is room, and the call answers an error that says which ones it could not store. Storing a known member gives nobody access, and a member who is not stored could leave by a later `PUT` with no effect. A `POST /Groups` with an unknown member works the same way: the group and its known members are stored. In a `PUT`, a new name or `externalId` that can be stored is stored too. One that is refused still ends the sessions of all members (of every account, while the group is `incomplete`).
- **Refused calls: `PATCH`.** RFC 7644 (section 3.5.2) makes a `PATCH` atomic: after an error the resource is as it was. So a refused `PATCH` of a group changes no member, no name and no `externalId`. Sessions and the marks of attenuo are not part of the resource. So in the same transaction it still ends the sessions of everyone whom a part that attenuo can read takes out, and of all members when such a part renames the group or changes its `externalId` (of every account, while the group is `incomplete`). A whole list in a refused `PATCH` ends the sessions of the stored members who are not on it, and leaves the mark `incomplete` as it is. The people whom the call takes out stay stored members, so a later list without them ends their sessions again.
- **Refused calls: a create of a group that is there.** RFC 7644 (section 3.3) asks for `409` with `uniqueness`. attenuo finds the group by `externalId`, answers that, and stores no part of the call; the rule for the mark below still applies. It ends the sessions of the stored members who are not on the list of the call. A create without a list counts as an empty one here. So does a create whose list attenuo cannot read, and that one also sets the mark. If the call has another `displayName` than the stored one, the sessions of all members end (of every account, while the group is `incomplete`), as for a refused rename. A create with the stored name and the stored members ends nothing, so a retry after a lost answer signs nobody out.
- **A group that is not complete is marked.** When a refused call names someone to add or to keep as a member, and that person is not stored as a member afterwards, attenuo cannot tell later that this person has left. So the group is marked `incomplete`. It is marked as well when a part that attenuo cannot read may name such a member. An id that a call only takes out never sets the mark, whatever else the call holds. When a call adds a person and takes them out again, the last operation counts. The next whole list that is stored in full also ends the sessions of every account that is not on it, and clears the mark. A whole list is a `PUT` that holds a list of members, a `PATCH` that replaces all of `members`, or a `PATCH` that removes all of them, which is an empty list. A `remove` on `members` that carries a list of members takes out those members only, and is not a whole list. With an empty list or `null` as its value it takes every member out, as without a value. The RFC gives a `remove` no value (RFC 7644 section 3.5.2.2), so the form with a list is not SCIM's own: it is what Entra ID sends, and it means only those members. Until such a list comes, a person who was never stored and has left keeps the session until it ends, and each call that does not fit answers an error. While the mark is there, a rename or a delete of the group ends the sessions of every account, because attenuo does not know who was in it. A rename without a whole list keeps the mark, since the members are still not all stored. That costs one new sign-in each. It happens after an error, and once for each group after a start with other settings or after `{"all": true}` (section 6), also when the list only adds someone. With an IdP that never sends a whole list the mark stays, and each rename or delete of a group signs everyone out. The guide says so.
- A repeat of a call that takes someone out and answers an error ends the sessions again, until the IdP stops sending it. We accept that limit. It is worth changing when a real IdP is seen to repeat such a call for hours.
- Deleting an account keeps its memberships in the store, but they are not shown. An account created again has a new SCIM id and takes these memberships with it, in the same transaction. The IdP may still count the person in the group and send nothing, and a later list without them must end their sessions. A stored membership gives no access. A list that names the present SCIM id of a deleted account whose membership is stored keeps it and is no error. A whole list without the person, or a delete of the group, removes the membership as usual, also while the account is deleted.
- **How names are compared.** `userName` and a group's `displayName` are compared without regard to case: SCIM says so for `userName` (RFC 7643 section 4.1.1), and `displayName` has the same default (section 4.2). attenuo compares the Unicode lower case of the whole text, as Rust's `to_lowercase` gives it, and then its Unicode normal form NFC, so two ways to write the same accented letter are one name. It does not apply the rest of the PRECIS rules that RFC 7644 section 5 asks for (see *Where this differs from RFC 7644 on purpose* in section 7). `externalId` is compared exactly. So "in use" and "found by" below, and the filters of section 7 on a name, mean the same name in any case. The name shown keeps its case, and a rename that changes only the case is still a rename.
- A create of an account without `externalId` is refused. SCIM makes it optional (RFC 7643 section 3.1), so this is stricter than the RFC: without it a login could not be matched. A group may come without one, but not without a `displayName`, which SCIM requires (section 4.2 with erratum 5368). A repeat of its create is then found by `displayName`, among the groups of the issuer that have no `externalId`, and answers `409` in the same way. A change of `externalId` on an existing user is refused. This is stricter than the RFC too, which lets a client change it: with another `externalId` the row would name another person. The RFC does not ask a server to keep `externalId` unique either; attenuo does, for each issuer. A `PUT` without `externalId` leaves it as it is. A create with a `userName` that another account of the issuer has, and that is not `deleted`, answers `409`. A change of `userName` to one in use is refused in the same way, after a block in the same call. Among groups without `externalId` a `displayName` is used once: a rename to one in use is refused, after the call has taken away what it can. The guide says that such an IdP must not push two groups with one name.
- With a bridge (section 1), the bridge must pass the company IdP's user id on as a claim.
- The guide has a test to do on day one: deactivate a test user and see its session end.

### 6. Config, storage and the login rule

The names here, and those of the records in section 8, are the ones that were built (plan PR 3 to 5).

```toml
[admin_ui.scim]
listen = "10.0.0.5:9104"        # a listener of its own
name = "corp-idp"               # shown in the audit log
join_claim = "sub"
unknown_accounts = "refuse"     # or "allow"; no default
tls_proxy = true                # a proxy ends TLS; or [admin_ui.scim.tls]

[[admin_ui.scim.tokens]]        # one or two, so a token can be changed without a gap
token_sha256 = "<hex digest>"
expires_at = "2027-06-30T00:00:00Z" # may be left out
```

- **Listener.** An IdP in the cloud must be able to call this address. The console and the admin API must not be opened for that. So SCIM has its own listener that serves `/scim/v2/` and nothing else. Off loopback it needs TLS, at the listener or at a proxy the operator names.
- **Token.** Only its SHA-256 is in the config, as for `[[admin.operators]]`. It works on this listener only. No other token works there. `POST /admin/operators/reload` reads the entries again, so a leaked token can be stopped without a restart. Each entry can have an expiry, `expires_at`, as `[[admin.operators]]` entries do. No entry may be the token of an operator, of the platform or of a tenant. Where a tenant keeps such an operator all the same, because a reload refused its files, the token is nobody's in the tenant, and this listener goes on taking it: a call that ends access must not wait for a tenant's file. The digests are part of the cluster's `console_roles` digest, so a standby whose file still lists a token that was taken away does not take over with it.
- **Table.** `console_accounts (id, issuer, external_id, user_name, state, created_at, updated_at)`, unique on `(issuer, external_id)`; `state` is `active`, `inactive` or `deleted`. It is a platform table like `console_sessions`. `console_sessions` gets two more columns, `external_id` and `client_id` (the second for [ADR-0043](0043-removing-a-tenants-data.md) section 10). `console_accounts` also has `last_change` and `held` (true or false, false at first; section 7), `console_logins` gets `started_at_change`, and one row of a table of its own (`console_scim_state`) holds the counter and `unknown_change` (section 3), and the settings below. Groups are two more platform tables: `console_groups (id, issuer, display_name, external_id, incomplete, created_at, updated_at)` and `console_group_members (group_id, account_id)`. The members are stored because a `PUT` sends the new list only, so the server must know who was on the old one. `console_groups` is unique on `(issuer, external_id)` where there is an `external_id`. A change to a value in use is refused, after the removals (section 7). As for accounts, every group call reaches only the groups of the issuer in force. All of this is one migration (plan PR 2).
- **Deleted rows stay**, as `deleted`. If the row were removed, the block would go with it. A later create with the same `externalId` sets it to `active` with a new SCIM id.

The login rule, with SCIM on:

| Row for this account | Sign-in and step-up |
|---|---|
| `active` | Go on to the role check, as today |
| `inactive` or `deleted`, or any row that is `held` | Refused, `console_account_inactive` |
| none | `unknown_accounts` decides |

**One transaction ends the access.** A deactivate, a delete, or a create with `active: false` sets the state, or the `held` mark, and deletes the person's sessions together. A group change stores the new members, writes `last_change` and deletes the sessions of everyone whose sessions it ends (sections 3 and 5), also in one transaction. Every node reads sessions from the store on each request, so the next request is refused everywhere.

**No race.** On Postgres, the callback already takes the `console_sessions` lock before it makes a session (`console_finish_sign_in` in `crates/attenuo-audit/src/postgres/console.rs`). It will read the account row under that lock, and the deactivate takes the same lock. So either the session is made first and then deleted, or the callback sees `inactive`. SQLite runs one write at a time. This is why SCIM must not call today's revoke: it does not have to cancel everybody's logins in progress.

A session made before SCIM was on has no `external_id`, so a deactivate could not find it. A session made with another `join_claim` has a value that no longer matches. So the row of the counter also stores the issuer, the `client_id`, the `join_claim` and `unknown_accounts` in use, or that SCIM is off. When a server starts to lead with other values, it ends every console session and every sign-in in progress, whatever `unknown_accounts` says, and stores the new ones. People sign in again. In a cluster this happens only after the digests of the node's files were compared with those in force: a standby with an old file is refused before it, so it cannot sign everyone out each time it tries. One record in the platform's chain, `console.sessions.reset`, shows the change; it keeps its numbers only as a digest, as every record keeps its arguments, and the log line has them. This covers the first start with SCIM, a changed claim, issuer or client, the change from `"allow"` to `"refuse"`, and SCIM turned off and on again. It does not make the rows new: after SCIM was off, or another issuer was in use, the first two steps under *Copies and restores* are done as well. The same start marks every group `incomplete`, and so does the call of step 3: attenuo may have missed a member, and the next whole list then ends the sessions of everyone who is not on it. The start marks the groups of every issuer, not only those of the one in force, because changes to the groups of another issuer were missed while it was not in force, and that issuer may come back.

After a change of `join_claim`, or of a `client_id` that changes the claim's values, the stored accounts have the old values. They are deleted over SCIM and created again; the guide says so, and says to do it with `"refuse"`.

**A step-up keeps the account.** Its new ID token must hold the same `join_claim` value as the session's `external_id`, besides the same issuer and `sub` as today.

**Lock order on Postgres.** A revoke takes the `console_logins` lock today and not `console_sessions`, and then deletes session rows. So that it and a SCIM write cannot wait for each other, both take the session rows in one fixed order, by `id_sha256`. A call with `{"all": true}` deletes the sign-ins first, then marks the groups, then deletes the sessions, in one transaction. It does not take the `console_sessions` lock after the sign-ins: a callback takes them the other way round.

**Update of 2026-12-26.** With [ADR-0050](0050-console-sign-in-without-a-stored-start.md) there is no `console_logins` any more. A callback, a step-up, a revoke, a sign-out of everyone and a change of an account or a group all take the `console_sessions` lock first. A revoke, a sign-out of everyone and a change of the join settings raise one counter (`cancel_counter` of `console_scim_state`), and a sign-in that started before it moved makes no session.

**With customer-held keys** ([ADR-0040](0040-customer-held-encryption-keys.md)). The tables of accounts and groups, and `external_id` of a session, are stored in clear. So a deactivate, a removal from a group and `{"all": true}` find the sessions to end without a key, also while the key service is down. But user names and the provider's ids are identities, and ADR-0040 wants those sealed or kept as keyed tags. A tag would need the key service at every block. This is not decided. Until it is, a server refuses to start with both `[encryption]` and `[admin_ui.scim]`. On a store where SCIM was never on, these tables are empty and `external_id` is null, so nothing of this is in clear. Turning SCIM off keeps the accounts and groups, so a store that still has rows of them cannot be encrypted either, whatever the config says.

**Copies and restores.** Accounts, groups, members and the counter are copied by `store import`; sessions and sign-ins are not, as today. A restored backup, or a failover that lost the last commits, can bring back an account that was blocked, and an IdP does not send an old change again by itself (from memory, not checked). So after either one, the operator keeps the console closed, or accepts the gap, until three things are done:

1. A full sync at the IdP. It must look every account and group up again, since a restore can bring back older SCIM ids. At Entra ID this is the restart through Microsoft Graph with `resetScope` `Full` (*Notes from vendors' pages*, at the end). An account or group for which the IdP then still gets `404` is deleted with the SCIM token and created again.
2. A comparison. A sync may say nothing about a person who is no longer assigned, so every account that `GET /admin/console/accounts` shows as `active` must be assigned at the IdP today. For one that is not, the IdP admin assigns the person and takes them out again, so that the change is sent. If the person no longer exists there, the admin sends the `DELETE` for that account to attenuo with the SCIM token; the guide shows the call.
3. Every session and sign-in that came back with the restore is ended, in one call: `POST /admin/console/sessions/revoke` with `{"all": true}`.

The guide says so, and says how.

**Turning SCIM off lifts every block.** Without the section, nobody reads the account rows, and a blocked person whose IdP login still works can sign in. The server warns at start when blocked rows, `held` ones included, are left (plan PR 4).

**An admin can look, and cannot overrule.** `GET /admin/console/accounts` (a platform route, role `admin`) lists the accounts with their state, the `held` mark, their groups and the time of the last change, so that an admin can answer "why can she not sign in?". `GET /admin/console/groups`, with the same rules, lists the groups with the mark `incomplete` and the number of members. Without it nobody could see the mark, or a group that has no member. No route lifts a block. The company's directory is the one place that says who works there, and an exception made in attenuo would stay after everyone forgot it. The fix for a wrong block is made at the IdP. Until it arrives, the person can be given an operator token with an `expires_at`, which is a recorded and time-limited exception.

### 7. Which parts of SCIM

| Call | Served | Why |
|---|---|---|
| `POST /Users`, `GET`, `PUT`, `DELETE /Users/{id}` | yes | Create, read, change, delete |
| `PATCH /Users/{id}` | yes, for a few fields | Some IdPs deactivate only this way |
| `GET /Users?filter=` | only `userName eq "x"` and `externalId eq "x"` | IdPs look a user up before they create it |
| `GET /Users` with no filter | yes, a page at a time (`startIndex`, `count`, 200 accounts at most) | A list is what `GET /Users` means in SCIM (RFC 7644 section 3.4.2), and one large IdP is said to ask for the first page at setup (*Notes from vendors' pages*, at the end) |
| `ServiceProviderConfig`, `ResourceTypes`, `Schemas` | yes, fixed answers; a `filter` is `403` (RFC 7644 section 4) | Setup pages read them |
| `POST /Groups`, `GET`, `PUT`, `PATCH`, `DELETE /Groups/{id}` | yes, `displayName`, `externalId` and `members` only | Leaving a group ends sessions (section 3) |
| `GET /Groups?filter=` | only `displayName eq "x"` and `externalId eq "x"` | IdPs look a group up before they create it |
| `GET /Groups` with no filter | yes, a page at a time, 200 groups at most | As for `/Users`. A call with `excludedAttributes=members` reads no member |
| `/Bulk`, `/Me` | no: `501` | Not needed to take access away. The status is the RFC's (section 3.11 for `/Me`, table 8 in section 3.12) |
| Sorting, other filters | no: `sortBy` is ignored, another filter is `400` `invalidFilter` | The same |

So "no PATCH and no filters" would be too small to work. Both are here in the smallest form. RFC 7644 makes both optional (sections 3.5.2 and 3.4.2.2). That Entra ID uses both is on its page (*Notes from vendors' pages*, at the end).

**A block is never held up by the rest of the call.** A valid `active: false` for a known account takes effect, whatever else the call holds. The account is found by the SCIM id in the path. If another part of the call is refused (a changed `externalId`, a value we do not take), the block stays and the call answers an error. How it is kept depends on the method, as listed below. The error for a changed `externalId` says that the user name belongs to another account, and that the old account must be deleted first. The guide says to delete an account before its user name is given to someone else.

- A refused `PUT` stores the state `inactive`.
- A refused `PATCH` must leave the resource as it was (section 5). So `state` stays, and the row gets the mark `held`. A held account is refused at sign-in and step-up as an `inactive` one is, and its sessions end in the same transaction.
- A create of an account that is there, found by its `externalId`, answers `409` with `uniqueness`, and stores nothing of the call. With `active: false` it sets `held` in the same way. A `409` because another account has the `userName` blocks nobody: the call is about someone else.
- A create of an account that is not there, with `active: false`, may store no row: a part of the call is refused (a missing `userName`, for example), the table is full, or the `userName` is in use. Then there is no row to block, and the call answers its error. The sessions with that `externalId` still end, and `unknown_change` goes up (section 3). Under `unknown_accounts = "allow"` that does not block the person: with no row they are unknown, and may sign in again. An account that was deleted has a row already, so there `last_change` goes up on that row in its place, and it stays deleted.

`held` is cleared by a call that is accepted and sets `active`, to either value, by a delete, and by a create after a delete. A refused call never clears it. Setting a mark (`held`, or `incomplete` on a group) does not change `updated_at`, which SCIM shows as the time of the last change. SCIM answers do not show `held`: they show `active` as it is stored. So an IdP that got the error and does not try again may think that the account is active while it is held. The admin's list shows the mark. The IdP admin then takes the person out and assigns them again, or sends one `PATCH` with `active: true` with the SCIM token; the guide shows the call.

Names of fields, paths and operations are read without regard to case, with or without the schema's URN in front. Fields that attenuo does not keep are ignored and are not an error. That never holds for a field, a path or an operation that names `active` on a user, or `members`, `displayName` or `externalId` on a group, in a form we do not read: that is an error, never a success. Taking `active` away (`remove`) is such a form. An `active: true` in a call that is refused is not applied. A key that is in one object twice counts like two values, and nobody can say which one is meant. For `members`, in a `PUT` or the first create of a group, only those on every one of the lists stay, the group is marked `incomplete`, and the call answers an error. In a `PATCH` such an operation is refused, and a repeated create answers its `409`. In both, everyone whom the call takes out in at least one of the readings loses their sessions. For `active` with different values, the account is blocked. If nothing else in the call is refused, the answer is success with `active: false`.

The same holds for groups. Every removal that attenuo can read, for a group it knows, ends the sessions first, whatever else the call holds: an operation we do not read, a name we do not take, or a member we cannot store. Then the call answers an error for the rest (section 5 says what is stored).

**The operations of one `PATCH` are applied in their order**, as RFC 7644 says, and what is stored is what is left at the end. But access that one of them takes away does not come back with a later one: everyone whom one of them takes out of the group is signed out, also when a later one adds the person again. In the same way, `active: false` and then `active: true` leaves the account active, ends its sessions and raises the counter. In a refused `PATCH`, one `active: false` that we can read is enough to set `held`, whatever comes after it. The body limit for groups is large enough for a list with as many members as the cap allows, so a full list is never refused for its size.

Only a deleted account can be created again. To every call but a create, a removal from a group, and a member list that names a membership already stored (section 5), a deleted account is unknown: `404` by its SCIM id, and not in the answer to a filter. RFC 7644 section 3.6 asks for this, and says that a deleted resource must not stand in the way of a new create.

**Texts that cannot be stored.** attenuo keeps a `userName`, a `displayName` or an `externalId` of at most 1024 bytes, also counted in lower case, and none that is empty or holds a NUL character. Postgres refuses a NUL, and a text that is too long for its indexes, with an error, and that error would take back the block in the same call. So a text that breaks one of these rules is a refused part of its call: the block and the removals take effect, a new name or `externalId` of a group counts as a refused rename, and a member id of this kind is an unknown member. A create of an account or a group with such a name or `externalId` stores nothing. A filter with such a text finds nothing.

**Values that cannot be read.** What attenuo does not keep is skipped without a look at what it holds: a number that no 64-bit float can hold, half of a surrogate pair, or deep nesting in a `displayName` must not lose an `active: false` beside it. In a call for an account the names, and the texts that attenuo keeps or decides by, must be readable. When one of them is not, the whole body is `400` and blocks nobody, like a body that is not JSON. The value of `active` is the exception: what cannot be read in it is refused by itself, and a `false` beside it blocks.

In a call for a group each part that cannot be read is refused in its place, and the rest counts. So one name with half of a surrogate pair does not keep a person in the group whom the same call takes out. A value that cannot be read is one of a wrong type there: for `displayName` or `externalId` that is a refused rename, and for the `value` of a member it is an item without an id. A name that cannot be read may be any name, `members` too, so the call is refused and the group gets the mark `incomplete`. Inside of a `remove` it is refused without the mark, because a `remove` adds nobody. What is more than 127 lists and objects deep counts as a value that cannot be read. Only a body that is not one JSON object says nothing about whom it takes out. It signs nobody out, but it may name a member, so the group gets the mark, and the next whole list ends the sessions of everyone who is not on it.

A body that never came in full (`408`, `413`, `415`, `503`) does nothing at all.

**More forms of a group call, and how they are read.** Each follows the rule of section 5:

- **A removal in a form that attenuo refuses still signs out each account whose id can be read in it.** The answer is `400`, and no member is taken out of the store. An id can be read in an item that is no object (`["<id>"]`), in one member or one id in the place of a list, in a `$ref` that ends in `/Users/<id>` when the item has no id as its `value`, in a bare list as the value of a `remove` without a path (`noTarget`), and in a `value` beside a path that names one member or a part of one. Such an id never sets the mark, as no id does that a call only takes out. An id is the UUID as attenuo writes it, in small letters and with hyphens.
- When no id can be read in such a removal, as in a filter with `and` or in a list that holds a number, nobody is signed out for it. The answer is `400`, and the server log has a line with the id of the group, at most one line a minute. The person who was meant may still be a member, so an operator should look.
- A `remove` on `members` whose value is a number, a boolean, another text, or an object without an id signs every member out, with a `400`. The path alone means all of them, and the RFC gives a `remove` no value, so attenuo cannot tell this from "take all out".
- A `remove` whose path names one member and that has an empty list or `null` as its `value` takes that member out. The path says who leaves, and RFC 7643 (section 2.5) takes an empty list, `null` and no value for the same. This is also how a `remove` on `members` with an empty list is read, which takes everyone out.
- A `remove` whose path names the whole group, by the schema's URN or as `Group`, is refused and signs every member out.
- `members` in a form that can mean nothing else and without a value (` members`, `members:`, the URN of SCIM 1.0 in front) means all of them in a `remove`. It is refused, and every member is signed out.
- `Group` alone, as a path or as a key with an object behind it, is the group in a form that is not read. It is refused, and whom its value takes out is signed out.
- An `add` or a `replace` on `members` whose value has members under another name, or none, is refused, and the group is marked: it may have named someone who is not stored.
- One call has at most as many ids and operations as `max_accounts` and `max_members` allow together. A longer one cannot be true for this server. It is refused, every member is signed out, and the group is marked unless the call only takes out. A text in the place of an id that is no id of attenuo is counted in the answer and not repeated.
- An operation that is not `add`, `replace` or `remove`, on `members`: refused, and the group is marked. It takes nobody out, because nobody can say what it does. On a name it counts as a rename.
- `externalId` left out of a `PUT`, or `null` there, leaves the stored one as it is. A `PUT` without a `displayName` is refused, and so is a `remove` of either one (`mutability`). Each of these counts as a refused rename, so every member is signed out.
- The whole group in the place of the operations of a `PATCH`, as SCIM 1.1 had it, is refused. The people who are not on its list are signed out, and the group is marked.
- A `remove` that names a group as the member is refused like an `add` of one.
- A member that is a group is refused also when it has no id that can be read, such as `{"type": "Group"}`. Each item of a list of members is an id that the store gets, or the call is refused.
- `members` under a name that can mean nothing else, as a path or as a key: `Group.members`, `Group:members`, the URN of another version of the schema, a space around the name. It is refused, and what its value takes away is taken away as under the right name: a `remove` takes out whom it names (all of them without a value), and a list everyone who is not on it. In a `PUT` or a create it counts like a second list; alone it is no list, and everyone leaves. `Group.displayName` and `Group.externalId` are names that are not read, so they count as a refused rename. `User.members` is the same as `Group.members`, since only the name of the resource in front is wrong.
- An attribute that attenuo keeps beside `op`, `path` and `value`, such as `{"op": "add", "members": [...]}`: refused, also when the rest of the operation is right. What it takes away is taken away, and members in an operation that is not a `remove` mark the group.

**The order of calls.** attenuo applies calls in the order in which they arrive, but for those that wait for the store at one moment. There a call that takes access away goes ahead of others (section 8). A provider that waits for each answer before it sends the next call never sees this. For all others there are two rules:

- **A call that gives access never undoes a block that arrived after it.** Such a call is an `active: true`, a create, and a create after a delete. When a later call set the account to `inactive`, `deleted` or `held`, or only tried to, it changes nothing and gets the `409` of section 8. The account is found by its id, its `externalId` or its `userName`. A call arrives with its headers, before its body, and before it waits for a node that has just begun to lead. What the IdP sends after the `409` arrives later, so it counts. The order is kept in memory, because calls wait on one node only, the leader. When it loses the lead, those that wait are refused there.
- **The changes of groups are made in the order in which they have come in full**, creates, renames and deletes too: a call takes its place in the line once its body is read. Only a `PATCH` that takes out at most 100 people whom it names, and does nothing else, goes ahead of changes that were in the line before it. That is safe, because whom it names is signed out whether they are stored as members or not. No change that comes into the line later goes ahead of it: an `add` of the same person that did would leave them a member at the IdP and not here, with no mark. A `remove` of all members keeps its place too, because it signs out only who is stored by then.

What is left for calls that are open at the same time. A long list whose body comes slowly, or waits for room, is made after a change of the same group that was sent later and read sooner. So it can take out a person whom that change had just added: they are signed out, but the group has no mark, and the next change of the group does not sign them out again unless it names them. A block that is made late can undo an `active: true` that arrived after it: both answers are a success, and the person is blocked until the next sync. That is the safe side. When a short removal goes ahead of an earlier list or `add` that still names the person, they are signed out and stay stored as a member. The next whole list without them, or a rename or a delete of the group, ends their sessions once more. One case needs no open call: an old `active: true` that the IdP sends after a deactivate lifts the block, until the next sync: attenuo cannot see that it is old.

`active` is read strictly: `true`, `false`, or those words as a string in any case, because one large IdP is known to send strings. Any other value is refused. It is never read as "active". A user in a form that is not read (the schema's URN with a list as its value) is refused in the same way, and so is an operation whose path is no text; a `false` that can be read there blocks. So does one inside a list or an object that is the value of `active`: `[false]`, `{"value": false}`, `{"active": false}`, up to 8 lists and objects inside each other. Of an object only `value` and `active` are looked at, because a `false` under another name says something else. And so does one under `active` in a form we do not read, such as `active.value`, or `User.active` with the name of the resource in front, or in a user under the name `User` alone. And so does one beside `op`, `path` and `value` in an operation of a `PATCH`, whatever the operation is: an attribute that attenuo keeps is refused there, and a `true` there is never applied. All of these are errors, never a success. A `PUT` or `PATCH` that does not hold `active` leaves the state as it is, so it never lifts a block. Only a create without `active` makes an active account. `null` is a value we do not take. A `PUT` of a group without `members`, or with `null`, takes every member out, and marks the group `incomplete`, because the IdP may only have left the list out. A `PUT` with an empty list takes every member out and is a whole list. For the RFC the three are one state (RFC 7643 section 2.5), and in all three the group has no members afterwards. The difference is only in the mark, which is attenuo's own and is not shown over SCIM.

**Where this differs from RFC 7644 on purpose.** A `PUT`, and the first `POST` of a group, can store a part and still answer an error (section 5). We found no rule in the RFC that forbids it, and the other way would leave people in who were taken out. And a refused call can end sessions. Three more differences:

- **The description routes need the token.** RFC 7644 section 4 has them for a client that is not signed in, too, and RFC 7643 section 5 says that a server should show its ways to sign in to anyone. Nobody but the IdP has a reason to ask this listener anything, and it has its token when it does.
- **A `userName` is not put through PRECIS.** RFC 7644 section 5 says that a server must prepare names with the rules of RFC 7613 before it compares them. attenuo takes the lower case and NFC, and no more. PRECIS also joins full-width letters with the usual ones, and refuses some names, such as one with a space. A name that attenuo refused would be a person whom nobody could block. Nothing about access is decided by `userName`: the account is found by its SCIM id or its `externalId`, so the difference shows only in a `409` and in a filter.
- **A `PATCH` may leave out `schemas`.** RFC 7644 section 3.5.2 says that the body must have it, with the name of the message. authentik does not send it when it renames a group. The method and the path already say what the body is, and a refusal would keep an old name for good and end the sessions of the members at each full sync. A `schemas` that is there and names something else is still refused.
- **`externalId` cannot be changed** (section 5). The RFC lets a client change it. The answer is `400` with `mutability`, and the `Schemas` answer says `immutable`.

The builders check the RFC text for each call they write.

### 8. Audit records, limits and nodes

- **Records.** Create, deactivate, activate and delete each write one record in the platform's chain (`audit_platform`), or the default chain with tenancy off. The names are `admin.console.accounts.create`, `.deactivate`, `.activate` and `.delete`, and `admin.console.groups.create`, `.change` and `.delete`, and they are in `PLATFORM_TOOLS`. The actor is `urn:attenuo:admin:scim:<name>`. The arguments of an account's record are the issuer and the `externalId`, and nothing else. It does not hold the user name or the request body. How many sessions ended is in the server log and in a metric. A create with `active: false` writes two records, the create and then a deactivate, so that the last record of a person says whether they may sign in.
- **Records of a group.** A group call has a record when it ended a session, also when it was refused or answered that the group is there already; when it made, renamed or deleted the group, or gave it another `externalId`; and when it set the mark `incomplete`, because of what the next whole list, rename or delete then does. Members who come or go while no session ends have none, and neither has a repeated call. The arguments are the issuer and the SCIM id of the group, and nothing else. A name and an `externalId` of a group can change, and its SCIM id cannot, so all records of one group have the same digest.
- **A group call goes to the store first, always.** No group call gives anyone access, so none waits for its record, and each stands without it. The server log then has the line. A record of a group may use the slack of the audit log (below) only when a session ended.
- **How an admin finds one person's records.** The chain keeps the arguments of a record only as a digest. With the same two arguments in every record of a person, the digest is the same too. `GET /admin/console/accounts` shows it for each account (`records_digest`), `GET /admin/console/groups` for each group, and `GET /admin/audit?arguments_digest=` and `attenuo audit tail --arguments-digest` find the records. With tenancy on the records are in the platform's chain, and the route is `GET /admin/platform/audit`, with the same filter. This finds the entries that are stored in clear. In an entry sealed under [ADR-0040](0040-customer-held-encryption-keys.md) the digest is sealed as well, and the filter does not find it. That costs nothing today, because a server refuses to start with both sections (section 6). Whoever lets the two work together decides how the records of a person are found then.
- **When a record cannot be written:** a deactivate or delete still stands, as the revoke route does today, and so does a group change that takes someone out. The create or activate of an account does not. A refused call that ended sessions, or set `held` or `incomplete`, writes a record too, which says so, and stands without it. Clearing `held` with `active: true` is an activate, also when `state` is `active` already: it writes a record, and does not happen without one. If the record of a call that ends with `active: true` cannot be written, the call is refused, and a readable `active: false` in it blocks as in any refused call.
- **What gives access is recorded first.** The create and the activate of an account look at the stored account, write their record, and only then change the store. When the store then fails or finds something else, a second record, a `deny` with a reason of its own, says that the change was not made (`change_not_applied`), or that nobody can say (`change_outcome_unknown`). The first is written only when the database answered that it took the change back, or when the store never began: after a lost connection a commit can still go through. The store also never begins when the audit log cannot say whether it took the first record (its commit went through, and the answer was lost, for example). So `change_not_applied` is tried then too, and the log can hold it without the first record. The second record is best effort. It can be missing when the server stops or loses the lead in between, or when the audit log takes no record. The server log then has a line at error level, unless the server stopped, and `GET /admin/console/accounts` says what is true. What takes access away is done first and recorded after it.
- **Another call between the look and the write.** The record of a change that gives access can take seconds, when the signer is slow. A call that takes access away never waits for it. So the store gets the `last_change` that the look saw, and gives access only if the person was not signed out since. If they were, the store changes nothing, a `deny` record says so, and the IdP gets `409` without a `scimType` and can send the call again. A lock in the process would have done the same and would have made a deactivate wait. What stays: a deactivate is recorded after it is made, so when a whole activate runs between the two, the records are in the other order than the changes, and the last one is not true. `GET /admin/console/accounts` is. "Not signed out since" needs a row, and it is about calls that come after the look. So there is a second rule beside it, by the order of arrival (section 7): each call for an account has a number, a call that takes access away leaves its number at the id, the `externalId` and the `userName` before it asks the store, and a call that gives access looks for a later number after its look at the account and again after its record. Either it finds the number, or the block is made after its look and the store refuses. A number is kept only while an earlier call is there. What stays without a row: a create that says `active: false`, is refused and stores nothing, while another create for the same person is in its store call at that moment. The IdP got an error for that one, so it knows that it was not taken.
- **A repeated call that changes nothing writes no record.** IdPs send the same thing many times. A call that changes only the `userName` writes none either: it changes nothing about who may sign in.
- **A wrong token** is counted and logged with a bound. It is not written to the chain, so a stranger cannot grow it.
- **Limits.** A limit on calls per minute, with `429` and `Retry-After`; a separate limit on wrong tokens per address; small bodies; a cap on rows, for accounts, groups and members. The three caps are settings of `[admin_ui.scim]` with a default, read at start, because deleted accounts stay and count. So a table that is full, from years of use or from a stolen token, is opened again by a higher number and a restart. Only rows of the issuer in force count. The server warns in the log from 80 percent on, and the refusal names the setting. A full table refuses a create or a new member, never a deactivate or a removal (section 5). Calls that remove access have their own share of the limit, so a flood of lookups cannot hold them up. For groups these are every `PUT` and `DELETE`, and a `PATCH` that can take someone out: with a `remove`, a whole list, a name, or a part that is not read. A create and a `PATCH` that only adds are counted with the lookups. The call limit is a setting too (`requests_per_minute`). The limit on wrong tokens is that of failed admin sign-ins, in a table of its own.
- **Long lists.** The body limit for groups grows with `max_members` (64 KiB, and 512 bytes for each member). At the largest setting that is about 100 MB. So all bodies of more than 64 KiB together share a bound, and wait for a place in it. Once a body has its place, its time to arrive begins again, and the request timeout bounds the two together. A short body never waits, so a delete or the removal of one person is not held up. The bound is on the memory that a call takes, and not on its text: three bytes for each byte of text, or the memory of its ids in the store, whichever is more. The numbers in the code were measured, on SQLite, with bodies made to take the most. The bound is two full bodies: about 62 MB at the default caps and 615 MB at the largest ones. Accounts with names near the limit of 1024 bytes take more.
- **Few calls are inside the store at once.** The store is that of the gateway, and every write of the console's tables takes one lock. Without a bound, a provider that sends many long lists fills the pool of connections with calls that wait for that lock, and a lookup of a lease waits behind them. So a call takes a place before it takes a thread or a connection: on Postgres one for each four connections of the pool, at least one and at most four; on SQLite one, because there is one connection. A call that takes access away goes first (the next point says in which order). A create or an activate takes a place, looks at the account, gives the place back while it writes its first record, and takes one again for the change. The other records are written after the call has left the store. So a slow signer holds no place. A panic after a change does not lose its record: it is written all the same, or logged at error level and counted in `admin_actions_unaudited_total`. When no place comes free for the change within the request timeout, nothing is changed, and the second record says so (`change_not_applied`).
- **The block of one person does not wait for long lists.** Four lines wait for a place, and each keeps the order in which its calls came. First are the calls that take access away from a few people and do nothing else: a deactivate, the delete of an account, and a `PATCH` that only takes out at most 100 people whom it names. Then come all other changes of groups. Then the calls whose record is written, and then all others: lookups, creates and blocks that are lifted. With more than one place the last one is kept for the first line. One change of a group is inside at a time, also on Postgres. Each needs the lock of the console's tables for nearly all of its time, so a second one inside would only be in front of the next block. No line waits for good: the first call of a line has its turn after eight calls of the lines before it, once no call of the first line that came before it waits. The kind of the call and the length of its list decide this, and the store is not asked first. The metric `scim_store_calls` shows how many calls are inside and how many wait.
- **What stays shared.** A short call still waits for the calls that are inside: one on SQLite, and up to three on Postgres, of which one at most is a change of a group. They are before it in the line for the lock of the console's tables. SQLite has one writer, so each write of the gateway waits for the one call that is inside. The lock of the console's tables is one for the provider's calls and for console sign-ins, so a sign-in waits for the call that has it.
- **A store that is too busy is not a fault.** A change waits for the lock of the console's tables for at most `[store] lock_timeout_ms`, or `statement_timeout_ms` when that is less. When the time is over, nothing is changed, and the IdP gets `503 overloaded` with `Retry-After`, as a tenant's token request does when it waits too long for the lock of the tenant's quota. The server log names the two settings. A statement that itself takes longer than `statement_timeout_ms` is a fault, and the answer is a `500`: the next try would end in the same way.
- **A wrong token never holds up the right one.** The token is checked first, and a live one is served. The count of an address changes only the answer to a wrong token, from `401` to `429`. This is not the rule of the admin API, where an address past the limit is refused with the right token too. An operator who is held up tries again. Here a call that is held up keeps the access of a person who left, and whoever sends wrong tokens from the IdP's address could hold it up for as long as they like. Letting only the IdP reach the listener would not close that: customers of one cloud IdP may share its addresses (not checked), and behind a proxy all callers have one. What is lost is a bound on guessing. So the token must be random, and the config reference says to make it with `openssl rand -hex 32`. attenuo sees only its digest and cannot refuse a weak one.
- **Requests at once.** The listener has 64 places of its own, so a busy proxy does not hold the IdP up. Calls that only read take at most 48 of them. A call with a body holds its place while the body comes, and nobody knows before that whether it takes access away, so slow bodies are bounded only by the body timeout. A create or an activate that waits for its record holds a place too, for as long as a slow signer takes, up to the request timeout. Only a caller with the token can hold a place like these.
- **A large sync can spend the checkpoint slack.** The records of a block, of a delete and of a group change that ended a session may use the slack of the audit log while the signer is away ([ADR-0035](0035-external-signer.md)). It has 64 places at most, for all defensive actions together. An IdP that switches off that many people during an outage spends it, and then an operator's revocation in the same outage has its record only in the server log. The record of a call uses the slack only when the person could sign in before the call, or a session ended. So a repeated block does not use it, and each further use needs a create, an activate or a sign-in first, whose record may not.
- **TLS 1.3 only.** The listener's own TLS takes no older version. Microsoft writes that its service accepts TLS 1.2 only ([source](https://learn.microsoft.com/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups), read on 2026-12-23). Such a provider needs a TLS proxy in front (`tls_proxy = true` when the listener is not on loopback).
- **Several nodes.** Only the leader answers. Others answer `503 not_leader`, as for the admin API, and the IdP tries again. A node that loses the lead while it works on a call gives the same answer, and the call may have been done. That is so for `503 request_timeout` too. Both are like a `500`: the IdP sends the call again.

### 9. What must never happen

1. A SCIM call gives or raises a role, on the platform or in a tenant. A group call makes a session or lifts a block.
2. A SCIM token works on the admin, console or main listener, or any other token works for SCIM.
3. A SCIM call changes an account of another issuer. If tenants get their own connection later: tenant A's token reads or changes anything of tenant B.
4. While SCIM is on, a deactivated or deleted account gets a session, also when its login was already in progress. A person taken out of a group gets a session from a login that started before.
5. A value attenuo does not understand is read as "active".
6. A SCIM call changes `[admin] token` or `[[admin.operators]]`.
7. A deactivate or a group removal that failed, or that attenuo could not match to an account, answers success.

### 10. Owner decisions

On 2026-12-22 the owner accepted the recommended answers as a whole, from a shorter list than this one. **Decided** gives the answer in that list. The owner then asked for long-term choices and no short first versions, so number 5 was changed to fit that. The owner has not confirmed the new number 5 separately yet. A note marked *Not in the question* is a detail of this design that the answer did not cover. It is settled before the pull request that builds it.

1. **SAML in attenuo?** Decided: **no; the bridge guide.** It is written. Example: a bank's IdP team only allows SAML apps. With the guide, they run Keycloak between the two and sign in the same day. With native SAML they would need no Keycloak, but every attenuo release would carry SAML code that must never have a bug.
2. **What would change that answer?** Decided: **one real user who cannot use an OIDC app and cannot run a bridge, and says so in writing.** Example: a prospect ticks "SAML" in a form. We send the guide and ask if it works for them. We do not start building because of the form.
3. **Build the small SCIM endpoint?** Decided: **yes.** Example: Priya leaves on Friday at 5 pm with the console open. Today, if she keeps using it, she can read the audit log until 8 hours after her sign-in, or until an admin runs the revoke command. With SCIM, her session ends when the IdP sends the change. How long that takes differs per IdP: seconds at some and up to about 40 minutes at others, from memory and not checked.
4. **What about an account SCIM never sent?** Decided: **refuse it.** Example: Tom signs in, but the IdP admin forgot to assign him to the SCIM app. He is stopped on day one, and someone fixes it. If he got in, nobody would tell attenuo when he leaves. *Not in the question:* the setting `"allow"` exists, for the time of the first sync only.
5. **Should SCIM groups set roles?** The answer given was "no, not in the first version". **Changed after that: no, never, but leaving a group ends the person's sessions** (section 3). Example: Priya moves from Platform to Sales. Her sessions end when the IdP sends the change, and her next sign-in gives what Sales may do. A stolen SCIM token still cannot make anyone an admin.
6. **Wait for tenancy?** Decided: **no.** Example: a company with one attenuo and no tenants wants SCIM next month. Nothing in this design needs tenancy, so it does not have to wait. Only the schema change must take its turn, because one schema change is in work at a time.
7. **The IdP must be able to call attenuo. Is that acceptable?** Decided: **yes, on a port of its own and off by default.** Example: a hospital allows no calls from the internet. It leaves SCIM off, sets `session_max_hours = 1`, and Priya's reading ends within an hour. If several users are like this, B5 is the next step.
8. **Who gives us test accounts at real IdPs?** Decided: **the owner opens test tenants before the feature stops being called experimental.** Example: our fake IdP sends `active: false` and all tests pass, but a real IdP sends it in another shape. Only a real tenant shows that.
9. **May the IdP lift a block, or only an attenuo admin?** Decided: **the IdP may.** Example: Priya was blocked by mistake, and the IdP team puts her back. She signs in after the next sync. *Not in the question:* a stolen SCIM token could lift a block too (section 3).

### Consequences

- Good, because a company that only speaks SAML gets a tested path, and attenuo gets no XML code.
- Good, because a removed person loses the console with no action by an attenuo admin, once the IdP sends the change.
- Good, because a person who changes teams loses the old access too, when the IdP sends groups.
- Good, because the new code can block people but cannot give them a role.
- Good, because the bridge test is also the first run of console sign-in against a real provider.
- Bad, because "SAML: through a bridge" is a weaker answer in a buyer's form, and the bridge is one more service to run and patch.
- Bad, because the IdP must reach a new open port. Many self-hosted sites will not want that.
- Bad, because a wrong `join_claim` blocks nobody. `unknown_accounts = "refuse"` turns most such mistakes into a refused login, which people notice.
- Bad, because attenuo now keeps a list of operators, with user names and groups. That is personal data it did not keep before.
- Bad, because groups add two tables, six calls and one more rule in the sign-in, and a group that no role uses still signs people out when it is pushed.
- Neutral, because static admin tokens are not covered. The checklist tells the admin to remove them by hand.

### Confirmation

What local tests can prove:

- **Bridge:** done, by `scripts/live-saml-bridge-smoke.sh`, with one Keycloak realm as the SAML IdP and another as the bridge. It signs in to the console, does a step-up, removes a group and disables a user. It needs docker and does not run in CI.
- **SCIM:** HTTP tests with a fake SCIM client. Request bodies are written from the RFCs and from what vendors publish. There is one negative test for each point of section 9.
- **Store:** conformance cases on memory, SQLite and Postgres, with a deactivate and a group removal each racing a callback, a step-up and a revoke.

What needs a real IdP: the exact bodies, order and retries that Okta, Entra ID and others send; which claim equals `externalId`; how groups are sent; whether the ID token already has the new groups when the change arrives; how long a change takes; whether their setup page accepts our answers. Until then the feature is marked experimental, and the docs name each IdP as untested.

## Pros and Cons of the Options

- **A1, bridge guide.** Good: no login code is added. Bad: the bridge is one more trusted service, and it can hide a change at the real IdP (section 1).
- **A2, SAML started at attenuo.** Good: buyers ask for it by name, and no bridge is needed. Bad: one bug in the signature check lets anyone sign in as an admin; a new parser, a second login path to test and a weaker login cookie.
- **A3, SAML started at the IdP too.** Good: a tile in the IdP's app list works (with OIDC, a tile can link to `/admin/ui/login` for the same result). Bad: attenuo cannot tie the answer to a login it started.
- **B1, nothing new.** Good: it costs nothing. `session_max_hours = 1` already cuts the gap to one hour, and an offboarding script can call the revoke route today. Bad: that script needs an `admin` credential, which can do far more, and each call makes everyone who is signing in start again.
- **B2, accounts only.** Good: it is what buyers ask for, and it acts when the person is removed, not when they log out. Bad: it needs a table, an open port and a correct match of ids. A person who changes teams keeps reading until the session ends.
- **B2+, and groups that only take away.** Good: it covers the change of team, and adds no way to gain access. Bad: more code and more personal data than B2, and it helps only where the IdP sends groups.
- **B3, full SCIM.** Good: a new role would apply without a new sign-in. Bad: a SCIM token could then give roles, and there is much more code to get right.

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
- It is not "SCIM" on a buyer's form.

**This is a limit of the design today.** A site that cannot open a port gets only short sessions (`session_max_hours`, 1 hour at the least), the revoke route and the checklist. B5 is not designed. It is worth designing when one user with a closed network needs access to end sooner than that. Its design starts with where the refresh token is kept and what happens when the IdP is down.

## Out of scope

- Users and agents at `POST /token`. Switching off an end user there is a different problem (revoking leases).
- Creating, changing or removing static admin tokens through SCIM.
- Roles from SCIM groups, groups inside groups, bulk, and SCIM as a client.
- A console login provider per tenant.
- SAML logout, and SAML for anything but the console.

## More Information

Related: [ADR-0008](0008-admin-console.md), [ADR-0013](0013-admin-api-listener.md), [ADR-0016](0016-admin-operators.md), [ADR-0037](0037-postgres-and-high-availability.md), [ADR-0039](0039-multi-tenancy-and-console-sso.md) (sections 9 and 11), [ADR-0041](0041-cloud-kms-and-hsm-signers.md) (the same stance on heavy dependencies), [admin console guide](../guides/admin-console.md), [identity providers guide](../guides/identity-providers.md), [HTTP API](../reference/http-api.md#console-sign-in).

Look at this again when a user meets decision 2, when tenants get their own console provider, or when a real IdP behaves unlike the list below.

### Facts checked against the RFCs

Checked on 2026-12-22 against RFC 7643 and RFC 7644 for the store part, and on 2026-12-23 for the calls. Section 3.7 of RFC 7644 (bulk) was not read in full, because it is not served.

1. `userName` is required, is unique on the server, and is compared without regard to case (RFC 7643 section 4.1.1).
2. A group's `displayName` is required (RFC 7643 section 4.2, erratum 5368) and is compared without regard to case, which is the default for text (section 2.2).
3. `externalId` is compared with regard to case. It is optional, the client may change it, it has a meaning only in the client's own domain, and the server does not have to keep it unique (RFC 7643 section 3.1).
4. `null`, an empty list and an attribute that is left out are the same state (RFC 7643 section 2.5).
5. `PATCH` is optional (RFC 7644 section 3.5.2), and so are filters (section 3.4.2.2).
6. A `PATCH` is atomic: after an error the resource is as it was. Its operations are applied one after the other (RFC 7644 section 3.5.2). A `remove` whose path is `members` with no filter removes them all, and has no value (section 3.5.2.2).
7. A deleted resource answers `404`, is left out of lists, and does not conflict with a new create (RFC 7644 section 3.6).
8. A create of a resource that is there answers `409` with `uniqueness` (RFC 7644 section 3.3).
9. An error has a body with `schemas`, `status` as a string, and where one fits a `scimType` from table 9 (RFC 7644 section 3.12). A changed `externalId` is `mutability`, a value of `active` that is not read is `invalidValue`, and a `remove` without a path is `noTarget`. `invalidSyntax` is for a `POST` and a `PUT`; a `PATCH` that is not JSON has none.
10. A server must support `attributes` and `excludedAttributes`, on every answer that holds a resource. They exclude each other, and `id` is always there (RFC 7644 sections 3.4.2.5 and 3.9).
11. A query parameter that the server does not know should be ignored. A `startIndex` below 1 is 1, and a negative `count` is 0 (RFC 7644 sections 3.4.2 and 3.4.2.4).
12. `ETag` is optional (RFC 7644 section 3.14). attenuo sends none, and `ServiceProviderConfig` says so.
13. The description routes: `ServiceProviderConfig` names every feature, also those that are not there (RFC 7643 section 5). `ResourceTypes` and `Schemas` are lists. Sorting and paging are ignored there, and a `filter` is answered `403` (RFC 7644 section 4).
14. `/Me` of a server that does not have it is `501` (RFC 7644 section 3.11), and so is any operation that is not supported (table 8 in section 3.12).
15. The media type is `application/scim+json` (RFC 7644 sections 3.8 and 8.1). attenuo sends `location` as a relative reference. That is a fair reading and not a rule that is written there: section 2.3.7 of RFC 7643 allows relative values for attributes of the type "reference", section 3.1 calls `location` the URI of the resource and names no type, and every example in the RFCs is a full URI.
16. A group's `displayName` has `required: false` in the JSON of RFC 7643 section 8.7.1, while its text there and section 4.2 say that it is required; erratum 5368 settles it. `members` has the parts `value`, `$ref` and `type`, all `immutable`.

### Facts checked against OpenID Connect Core 1.0

Checked on 2026-12-23, for the login rule. Section 5.7, about how stable claims are, could not be read.

1. `sub` is "locally unique and never reassigned" at the issuer, has at most 255 ASCII characters, and is case sensitive (section 2). So an exact comparison is right.
2. Section 5.1 lists the standard claims that section 5 refuses as `join_claim`. For `email` and for `preferred_username` it says: "The RP MUST NOT rely upon this value being unique".

`upn`, `unique_name`, `tid`, `ver` and `idp` are claims of single vendors. That they exist, and what they hold, is from memory and not checked.

### Notes from vendors' pages

Only what is said about authentik was seen in a running system, or read in its source where the text says so.

**Entra ID**, read on 2026-12-23 in Microsoft's public repository of its documentation ([MicrosoftDocs/entra-docs](https://github.com/MicrosoftDocs/entra-docs)):

1. It tests a connection with a lookup of a random user and expects `200` with an empty list. After the first cycle, one runs about every 40 minutes. It deactivates with a `PATCH` of `active`, reads groups with `excludedAttributes=members`, and adds and removes members with `PATCH`. It accepts TLS 1.2 only. In its example `externalId` comes from `mailNickname`, so the mapping must be changed to `objectId` ([source](https://learn.microsoft.com/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups)).
2. Without the flag `aadOptscim062020` it sends `active` as the string `"False"`, and a list as the value of a `remove` on `members` ([source](https://learn.microsoft.com/entra/identity/app-provisioning/application-provisioning-config-problem-scim-compatibility)). With the flag it sends the boolean `false`. Neither this page nor the one of note 1 shows `active` in a list or an object (2026-12-24).
3. A person who is unassigned, disabled or soft-deleted is sent as `active: false`. A `DELETE` comes 30 days after a soft delete, and never for one who was unassigned before. Nested groups are not provisioned. **Restart provisioning** keeps the stored ids. Only the restart through Microsoft Graph with `resetScope` `Full` drops them. A person in scope is looked up first and created when nobody is found. With the scope on assigned users and groups, people are provisioned and deprovisioned by their membership of the assigned groups, so who leaves the only such group is sent as `active: false`. A call that failed is sent again in the next cycle, and then less and less often ([source](https://learn.microsoft.com/entra/identity/app-provisioning/how-provisioning-works), 2026-12-24).
4. After many errors it tries less often, down to once a day, and stops after 28 days ([source](https://learn.microsoft.com/entra/identity/app-provisioning/application-provisioning-quarantine-status)).
5. An app registration cannot be provisioned: a second, non-gallery app is needed ([source](https://learn.microsoft.com/entra/identity/app-provisioning/known-issues)).
6. `sub` differs per app. `oid` is the same in every app, never changes, and needs the scope `profile`. A person in more than 200 groups gets no `groups` claim in a JWT ([source](https://learn.microsoft.com/entra/identity-platform/id-token-claims-reference)).

**Keycloak** 26.8.2, read on 2026-12-23: its SCIM support is a server for managing Keycloak's own users. Its documentation describes no client that sends users to other apps ([source](https://github.com/keycloak/keycloak/blob/26.8.2/docs/documentation/server_admin/topics/scim/intro.adoc)).

**authentik** 2026.11.1, run on 2026-12-24 with [`scripts/live-authentik-scim-smoke.sh`](https://github.com/attenuo-dev/attenuo/blob/main/scripts/live-authentik-scim-smoke.sh). With its defaults the `sub` of the ID token and the `externalId` are the same value. It sends the first page of users and of groups without a filter, then a `POST` for each. It sends a `PUT` with `active: false` for a person who is switched off, and a `PATCH` for a change of members, both at once. A person who loses the application is sent as a `DELETE` at the next full sync, and not before. Until then it sends nothing about the person, also when they are switched off. The full sync sends every person as a `PUT` and compares the members of each group. When it renames a group, it leaves `schemas` out of the `PATCH` ([guide](../guides/console-scim/authentik.md)). From its source: the full sync runs every four hours. A call that is sent at once and fails is tried five times more. A failed call of a full sync is left to the next one, but the `DELETE` for a person who lost the application is sent only once. A `DELETE` that attenuo never got is not sent by a later sync.

**Okta: not checked.** A note of 2026-12-22, without links, says: it asks for the first page of users without a filter at setup. A custom app updates and deactivates with a `PUT` of the whole user. An app of the catalog deactivates with a `PATCH` whose operation has no path. It sends no `DELETE` for a user, and expects an empty list for a lookup that finds nobody.

### Facts from memory, not checked

None of these was checked against an RFC, a vendor's page or a running IdP for this ADR, except where the text above says "tested" (Keycloak 26.8.2, in the bridge guide) or names a section of an RFC, and except for the notes on Entra ID and Keycloak above. This holds for every other statement here about Okta, Entra ID, Google Workspace and Auth0, and for those about SCIM that are not in the list above. The PR that relies on one must check it first, and change this text if it is wrong.

1. SAML: the answer comes back by HTTP-POST as a cross-site form post; `InResponseTo` names the request; a login started at the IdP has none; `ForceAuthn` and `AuthnInstant` are the counterparts of `prompt=login` and `auth_time`.
2. SAML libraries in several languages have had login bypasses from signature wrapping, comments in `NameID` and canonicalization. `xmlsec1` is the common C library; it needs `libxml2` and a crypto library, often OpenSSL. Rust XML signature crates are young.
3. `ring` checks the RSA and ECDSA signatures SAML uses. A browser does not send a `SameSite=Lax` cookie on a cross-site `POST`.
4. Okta looks a user up by `userName` before it creates it. Its `externalId` is the Okta user id, which is also the `sub` of its ID tokens.
5. Confirmed since: what stood here about Entra ID is in points 1 and 6 of the notes above.
6. Google Workspace offers automatic provisioning to a fixed list of apps, so a custom SCIM endpoint may not be possible. Its ID tokens carry no groups.
7. Okta can push groups through SCIM, with `PATCH` to add and remove members by SCIM id, or `PUT` with the whole list. Nested groups may be sent flat or not at all. For Entra ID see points 1 to 3 of the notes above; its page shows no `PUT` with a whole list.
8. An IdP does not always send a deactivate for a user it never created in the target system.
9. Back-channel logout: Keycloak and Auth0 support it. Okta, Entra ID and Google do not offer it to ordinary OIDC apps in the standard form.
10. Most IdPs that offer SAML apps also offer OIDC apps.
11. Keycloak can be a SAML client of another IdP, has its own login session (10 hours by default), imports mapped groups once unless told to update at each login. Dex has a SAML connector that its project advises against, and may send no `auth_time`.
12. An IdP refuses a refresh token of a disabled user. Whether the answer has a new ID token with groups differs per IdP.
