# End console access from your identity provider (SCIM)

**Experimental.** Your identity provider (IdP) can tell attenuo when a person may no longer use the [admin console](admin-console.md). The console session of that person then ends, and they cannot sign in again. The IdP does this over SCIM 2.0, the protocol many IdPs use to create and switch off accounts in other apps. It was tried with one real IdP, [authentik](console-scim/authentik.md) 2026.11.1, and with no commercial one. Do the [day-one test](#the-day-one-test) with yours before you rely on it.

This page is about the people who use the console. It is not about agents, or the users behind `POST /token`.

Setup pages: [Okta](console-scim/okta.md), [Microsoft Entra ID](console-scim/entra-id.md), [authentik](console-scim/authentik.md), [another provider](console-scim/other-provider.md). Keycloak has no page. Its SCIM support is a server, with which other systems manage the users in Keycloak. Its documentation describes no client that sends Keycloak's users to an app ([Keycloak 26.8.2 documentation](https://github.com/keycloak/keycloak/blob/26.8.2/docs/documentation/server_admin/topics/scim/intro.adoc), read 2026-12-23).

If something is wrong now: [a person must lose access](#when-the-idp-does-not-send), [a person cannot sign in](#what-an-admin-sees), [the IdP shows failed calls](#when-a-call-fails), [turn it off](#turn-it-off).

## What it does, and what it does not

Without SCIM, attenuo is not told when a person leaves. A session that is open goes on until it is idle for 15 minutes or 8 hours old (the defaults). With SCIM:

| At your IdP | In attenuo |
| --- | --- |
| You switch a person off, or take the app away from them | Their console sessions and sign-ins in progress end. A new sign-in is refused with `console_account_inactive` |
| You delete the person | The same. attenuo keeps a row that says "deleted", so the person stays blocked |
| You take a person out of a group that you send | Their console sessions end. They can sign in again, and get the role that their groups give them now. This is not so when they had the app only through this group ([Groups](#groups)) |
| You rename a group that you send, change its `externalId`, or delete it | The console sessions of all its members end. They can sign in again |
| You add a person to a group | Nothing at once. A new role comes with the next sign-in |

What it does not do:

- **It gives no role.** A role comes only from the ID token at sign-in, through [`[[admin_ui.oidc.roles]]`](../reference/config.md#adminuioidcroles). Groups, roles and entitlements that the IdP sends over SCIM never give one.
- **It is not a way to sign in.** You need [console sign-in](admin-console.md#console-sign-in) with OpenID Connect first. An account that SCIM made is only a permission to try.
- **It does not know about admin tokens.** `[admin] token` and the tokens of `[[admin.operators]]` go on working when the person is switched off. Remove them [yourself](admin-console.md#when-a-person-leaves).
- **It does not ask the IdP.** attenuo waits for calls. If the IdP stops sending, attenuo does not notice ([below](#when-the-idp-does-not-send)).
- **It cannot be used with `[encryption]` yet.** The server does not start with both sections, because `userName`, `externalId` and the groups are stored in clear. With `[tenancy]` it can be used, but only tests have run the two together.

attenuo keeps three things of each person: `externalId`, `userName` and `active`. Of a group it keeps the name, the `externalId` and the members. It drops everything else that the IdP sends.

## Choose the claim

`join_claim` is the most important setting. The IdP sends an account with an `externalId`. The person signs in with an ID token. attenuo has to know that both are the same person. `join_claim` names the claim of the ID token whose value is equal to the `externalId`, character for character.

**Nobody may be able to set the value of this claim for themselves.** If a person can change it, they can sign in with the id of someone else, and the call that should end their access finds the wrong account. The value must also:

- stay the same for the whole life of the account;
- never be given to another person later;
- be a string in the ID token, 1,024 bytes at most;
- be something your IdP can send as `externalId`.

| Your IdP | `join_claim` | Send as `externalId` |
| --- | --- | --- |
| [Okta](console-scim/okta.md) | `sub` | The Okta user id (not checked) |
| [Microsoft Entra ID](console-scim/entra-id.md) | `oid` | `objectId` |
| [authentik](console-scim/authentik.md) | `sub` | authentik's id of the person, the default |
| [Keycloak as a bridge](console-saml-bridge.md#the-companys-user-id-for-scim) | A claim that you add, such as `corp_id` | The user id at your company's IdP |
| [Another one](console-scim/other-provider.md) | `sub`, if the IdP can send the same value | The value of `sub` |

attenuo refuses to start with claims that surely do not fit: `email`, `upn`, `preferred_username`, `name`, `phone_number`, `groups`, `roles`, `tid` and others like them. It cannot know about a claim that you add yourself. Ask the people who run your IdP who can write to it.

A person whose ID token has no such claim cannot sign in. The same holds for an empty value, and for one that is not a string. The server log then names the claim and the reason, such as `join_claim_missing`. This is so under `unknown_accounts = "allow"` too.

## The config

This is an example with a TLS proxy on the same host. Put it into the server's config file, beside `[admin_ui.oidc]`:

```toml
[admin_ui.scim]
listen = "127.0.0.1:9104"
name = "corp-idp"
join_claim = "sub"
unknown_accounts = "refuse"

[[admin_ui.scim.tokens]]
token_sha256 = "<the digest from the next section>"
```

| Key | Meaning |
| --- | --- |
| `listen` | An address and port of its own. No other attenuo listener may have it |
| `name` | A name for the connection: small letters, digits, `-` and `_`. The audit log shows it as `urn:attenuo:admin:scim:<name>` |
| `join_claim` | [See above](#choose-the-claim) |
| `unknown_accounts` | What happens to a person whom the IdP never sent: `"refuse"` or `"allow"`. It has no default. Use `"refuse"` |

Why `"refuse"`: a wrong `join_claim` then shows at once, because nobody can sign in. With `"allow"`, a wrong claim is silent. Everyone signs in, the IdP switches people off, and nobody is blocked. Use `"allow"` only if people must be able to sign in while the first sync runs, and change it afterwards. That change needs a restart, and it ends every console session. On Postgres it needs [more than a restart](#changing-the-settings-on-postgres).

There are more keys, for the size of the tables and the number of calls: see the [config reference](../reference/config.md#adminuiscim).

### Make the token

The IdP proves who it is with one long secret, the SCIM token. Make it yourself. The config file holds only its SHA-256 digest:

```sh
SCIM_TOKEN=$(openssl rand -hex 32)
printf %s "$SCIM_TOKEN" | sha256sum | cut -d' ' -f1    # goes into token_sha256
printf '%s\n' "$SCIM_TOKEN"                            # goes into the IdP, and nowhere else
```

Do not make up a token by hand. attenuo does not slow down someone who guesses, so that wrong calls can never hold up the right ones. A random token of 32 bytes cannot be guessed.

### Change the token

The section takes one or two `[[admin_ui.scim.tokens]]` entries, so you can change the token without a gap:

1. Make a new token. Add a second entry with its digest.
2. Run `attenuo admin operator reload`. The last line must be `console_scim_tokens: changed`. With `unchanged`, the server's config file does not have your new entry.
3. Put the new token into the IdP. Wait until the IdP's own log shows a call that worked after that.
4. Remove the old entry and reload again.

With several nodes, change the file of every node before each reload: see [the steps for a cluster](high-availability.md#changing-the-identity-providers-token).

`expires_at = "2027-06-30T00:00:00Z"` in an entry ends it at that time. An IdP whose token ran out gets 401 and blocks nobody any more, so put the date into your calendar. The metric `scim_auth_failures_total` with `reason="expired"` counts these calls.

If the token was stolen, do not wait for the IdP: replace the entry and reload at once. Then look at [what the token could do](../spec/threat-model.md) and compare the accounts with your IdP.

A reload reads only the tokens again. Every other key of the section needs a restart.

## Let the IdP reach the listener

The IdP calls `https://<your host>/scim/v2`. Most IdPs run in the cloud, so the listener needs a name and a certificate that the internet accepts.

The listener has the SCIM paths and nothing else: no console, no admin API, no health check. Still, open it to as few as you can. If your IdP publishes the addresses it calls from, let only these through in the firewall or the proxy. The token is the only check that attenuo makes.

**With a TLS proxy (needed for Entra ID).** attenuo's own TLS speaks version 1.3 only. Some IdPs do not: Microsoft writes that TLS 1.2 is the only version its service takes ([Entra ID](console-scim/entra-id.md#the-listener-needs-a-tls-proxy)). A proxy on the same host can speak both. An nginx example, not tested:

```nginx
server {
    listen 443 ssl;
    server_name scim.example.com;
    ssl_certificate     /etc/nginx/scim.crt;
    ssl_certificate_key /etc/nginx/scim.key;
    ssl_protocols TLSv1.2 TLSv1.3;

    location /scim/v2/ {
        proxy_pass http://127.0.0.1:9104;
        client_max_body_size 16m;
    }
}
```

- Keep the path as it is. The proxy must not add or remove a part in front of `/scim/v2`.
- A group with many members is a large body, more than 10 MB at the default `max_members`. Many proxies allow less. When you raise `max_members`, raise the limit of the proxy too.
- If the proxy is on another host, `listen` is not a loopback address. Then set `tls_proxy = true` in `[admin_ui.scim]`. It says that you know the traffic between the proxy and attenuo is not encrypted by attenuo, and carries the token.

**With attenuo's own TLS.** For an IdP that speaks TLS 1.3:

```toml
[admin_ui.scim]
listen = "0.0.0.0:9104"
name = "corp-idp"
join_claim = "sub"
unknown_accounts = "refuse"

[admin_ui.scim.tls]
cert_pem_path = "/etc/attenuo/scim.crt"
key_pem_path = "/etc/attenuo/scim.key"

[[admin_ui.scim.tokens]]
token_sha256 = "<the digest>"
```

`POST /admin/tls/reload` puts a renewed certificate in force. `tls_proxy = true` and `[admin_ui.scim.tls]` together are refused. An address other than loopback with neither is refused too.

The Helm chart has no setting for this port. Add the Service and the network policy yourself.

### Check the way in

Do this when the server runs with the section, and before you go to the IdP. Then you know that a failure at the IdP is not the network. Run it from outside your own network, at an address that the firewall lets through. `SCIM_TOKEN` is the token that you [made](#make-the-token):

```sh
curl -sS -o /dev/null -w '%{http_code}\n' "https://scim.example.com/scim/v2/ServiceProviderConfig" \
  -H "Authorization: Bearer $SCIM_TOKEN"
```

| Answer | Meaning |
| --- | --- |
| 200 | The address, the certificate and the token are right |
| 401 | The token does not fit the digest in the config, or it ran out |
| 429 | The same, too many times in a minute from this address. The right token is served all the same |
| 404 | The proxy changes the path, or sends the call to another listener |
| 503 | This node does not lead ([several nodes](#several-nodes)) |
| 502 or 504, or no answer | The proxy or the firewall does not reach attenuo |

For an IdP that speaks TLS 1.2 only, such as Entra ID, run it once more with `--tls-max 1.2`.

## Turn it on without locking everyone out

Turning the section on ends every console session. From then on, with `unknown_accounts = "refuse"`, nobody can sign in whom the IdP has not sent. So your colleagues cannot use the console from step 4 to step 11. Tell them before, or choose a quiet hour. Admin tokens and the CLI go on working. To make this time shorter, prepare the name, the certificate, the proxy and the firewall rule of step 5 first.

**On Postgres, also with one server, do not just restart** when you turn the section on, change it or turn it off. attenuo compares the settings with the last ones in force, and serves nothing until you accept the new ones. So the gateway itself also stops for a short time, for all agents. Read [Changing the settings on Postgres](#changing-the-settings-on-postgres) before step 4.

In the commands, `ATTENUO_SERVER` is the address of the admin API and `ATTENUO_ADMIN_TOKEN` an admin token.

1. **Have a way in that needs no SCIM.** Keep an admin token, and check that its role is `admin`:

   ```sh
   curl -sS "$ATTENUO_SERVER/admin/whoami" -H "Authorization: Bearer $ATTENUO_ADMIN_TOKEN"
   ```

   Leave `allow_token_login` at its default, so that the console takes the token too.
2. **Have console sign-in work first**, with roles, for you and for a test person. If you want `join_claim = "sub"`, open `https://<console host>/admin/whoami` in the browser in which you are signed in, and note the value of `sso.sub`. After step 4 you can sign in only when the IdP has sent you.
3. **Back up the database.** If you have just upgraded attenuo, read [Before you turn on SCIM for the console](upgrading.md#before-you-turn-on-scim-for-the-console) too.
4. **[Make the token](#make-the-token), write [the section](#the-config)** and restart the server. Keep a copy of the old config file. Every rule of the section is checked at the start, and with a mistake in it the server does not start, not even the gateway for the agents. The message names the key that is wrong. If you cannot correct it at once, start with the old file: the server then runs as before, without SCIM. When it runs, it logs a warning that SCIM is experimental. Another line says how many console sessions ended, if there were any, and names the settings now in force: `issuer`, `client_id`, `join_claim` and `unknown_accounts`. Check that they are the ones you want. On Postgres do not just restart: see [below](#changing-the-settings-on-postgres).
5. **Let the IdP reach the listener**, and [check the way in](#check-the-way-in).
6. **Set up the IdP** with the page for it. Assign only yourself and the test person for now. Let it sync.
7. **Look at the accounts.** Ask attenuo what it got:

   ```sh
   curl -sS "$ATTENUO_SERVER/admin/console/accounts?limit=1000" \
     -H "Authorization: Bearer $ATTENUO_ADMIN_TOKEN"
   ```

   Both must be there, `active`, with `may_sign_in: true`. The `external_id` must be the id that the IdP puts into the ID token.
8. **Sign in to the console as yourself.** If it says `console_account_unknown`, the claim and the `external_id` are not equal. Compare them, correct the mapping, and see [Change the claim later](#change-the-claim-later).
9. **Send one group**, if your IdP can send groups and you want that. Take one that gives a role in the console and has only the test person in it. If you have none, make one, with an `[[admin_ui.oidc.roles]]` entry of its own (`attenuo admin operator reload` reads it). People who are in the group and have no account yet make the call fail ([below](#groups)).
10. **Do the [day-one test](#the-day-one-test).** Without groups, leave step 5 of it out.
11. **Assign everyone else** who may use the console. Read [all the accounts](#what-an-admin-sees) again and compare the list with the IdP's.
12. **Send the other groups**, when all their members have accounts.

If something goes wrong, turn SCIM off, and console sign-in works as before. Read [Turn it off](#turn-it-off) first: some people who are blocked now may get back in.

## Groups

Without groups, SCIM still ends the access of a person who leaves the company. Send groups too, and it also acts when a person stays but loses a role.

- Send only the groups that your role mappings use, and those that the page of your IdP names. A person who is taken out of any group that you send is signed out, also when the group gives no role.
- Send the people first. A call for a group with a member whom attenuo does not know is answered 400, and the group gets the mark [`incomplete`](#incomplete-groups). A new group (`POST`) and a whole list (`PUT`) are stored without that member. A change (`PATCH`) is then not stored at all, so the other people in the same call are not added either. A group inside a group is refused in the same way.
- Give every group an `externalId`, if the IdP can. A group without one is known by its name alone. A second group with the same name and no `externalId` counts as a repeat of the first. It is refused with 409, and the members of the first group who are not in the second are signed out. So do not send two groups with one name.
- Think of people who have the app only through a group. When you take such a person out of the group, the IdP may take the app away from them too. The account is then `inactive`, and they cannot sign in again until the IdP gives them the app back. Entra ID does so ([source](console-scim/entra-id.md#what-entra-id-sends)). authentik deletes the account at its next full sync ([what it sends](console-scim/authentik.md#what-authentik-sends)). For other IdPs this was not checked.
- A removal from before the first sync is never sent. If a person left the group before you sent it, attenuo does not hear of it. Their session goes on until its own end. Turning the section on ends all sessions, so this matters only when you add groups later.

The new role comes from the ID token. If the IdP still puts the old group into the next ID token, the person gets the old role back at sign-in. Check this in the test below.

## The day-one test

Do this with a test person before you rely on SCIM, and again after a change at the IdP. The person needs a role in the console. Use a private browser window for them, and an admin token for yourself.

| | Do this | Expect |
| --- | --- | --- |
| 1 | Sign in to the console as the test person | The console opens. `GET /admin/console/accounts` shows the account as `active` |
| 2 | Leave the session open. Switch the person off at the IdP, or take the app away from them. Start a sync if the IdP lets you, and note the time | After the sync, the next click in the console brings back the login screen. The account is `inactive`, or `deleted` |
| 3 | Try to sign in again as the test person | The IdP refuses, or attenuo refuses with `console_account_inactive` |
| 4 | Switch the person on again and sync | The account is `active`. They can sign in |
| 5 | Leave the session open. Take the person out of a group that you send and that gives them a role, and sync | The next click brings back the login screen. After a new sign-in, the role is the one of the groups that are left, or the sign-in is refused with `console_login_no_role`. If it is refused with `console_account_inactive`, the person had the app only through this group |
| 6 | Read the audit log | There is an `admin.console.accounts.deactivate` record from step 2 (or `.delete`) and an `admin.console.groups.change` record from step 5 |

For step 6:

```sh
attenuo audit tail --subject urn:attenuo:admin:scim:corp-idp
```

Note how long steps 2 and 5 took from your change to the end of the session. This is the gap you live with. When you cannot wait that long for a person, [end the access yourself](#when-the-idp-does-not-send).

**If the session in step 2 does not end, SCIM protects nothing yet.** Look at the account. If it is still `active`, the call did not arrive: read the IdP's own log. If it is `inactive` and the session goes on, the sign-in belongs to another account or to none: `join_claim` or the mapping is wrong.

## What an admin sees

`GET /admin/console/accounts` (role `admin`) lists the accounts, with their groups. `GET /admin/console/groups` (role `admin`) lists the groups, with the number of their members and the mark [`incomplete`](#incomplete-groups).

**Read all pages before you compare.** Each answer has at most 100 rows, the oldest first, with deleted accounts among them. Ask for more with `?limit=1000`. When `next_cursor` is not `null`, there are more: ask again with `&cursor=<next_cursor>` until it is `null`. `total` says how many there are. This holds for both lists.

| Account | Meaning | May sign in |
| --- | --- | --- |
| `active` | The IdP sent the person and has not switched them off | Yes, if the ID token gives a role |
| `active` with `held: true` | A call that wanted to switch the person off had a mistake in it. [See below](#held-accounts) | No |
| `inactive` | The IdP switched the person off, or tried to with a `PUT` that had a mistake in another part. [See below](#held-accounts) | No |
| `deleted` | The IdP deleted the account | No |

`records_digest` in both lists finds the audit records about one person or one group. A call that changes nothing about who may sign in has no record. For a group there is a record when a session ended, when the group was made, renamed or deleted or got another `externalId`, and when it got the mark `incomplete`. A person who is added to a group, or taken out while they have no session, leaves no record.

```sh
attenuo audit tail --arguments-digest <records_digest>
```

What the person sees when a sign-in is refused:

| Code | Meaning | What to do |
| --- | --- | --- |
| `console_account_unknown` | The IdP never sent this person | Assign them at the IdP and sync. If it happens to everyone, `join_claim` or the mapping is wrong |
| `console_account_inactive` | The person is inactive, deleted or held | Read the account. Switch them on at the IdP, or [clear the hold](#held-accounts). If it happens to everyone, the IdP switched everyone off. Use the console with an admin token, correct the assignment at the IdP and sync. If the IdP cannot send, lift the block for one person [by hand](#held-accounts) |
| `console_sign_in_again` | They were signed out while the sign-in was in progress | Sign in again |
| `console_login_id_token_invalid`, with `join_claim_...` in the detail | The ID token has no value of `join_claim` that can name an account | Make the IdP send the claim ([Choose the claim](#choose-the-claim)) |

A [step-up](admin-console.md#step-up-a-recent-sign-in-for-risky-actions) looks at the account too. There `console_account_unknown` and `console_account_inactive` also end the session.

There is no admin route that lifts a block. Only a call with the SCIM token does.

## Calls by hand

Sometimes you have to make a SCIM call yourself. Do not take the IdP's token for it. [Make a second one](#make-the-token) that ends soon: a second `[[admin_ui.scim.tokens]]` entry with an `expires_at` one hour from now, then `attenuo admin operator reload`. The section takes two entries at most. While you are [changing the IdP's token](#change-the-token) both are in use, so finish that first. The commands below take the token from `SCIM_TOKEN`. Remove the entry afterwards. In a cluster the entry has to be in the file of [every node](high-availability.md#changing-the-identity-providers-token) for this time.

```sh
SCIM=http://127.0.0.1:9104/scim/v2      # on the attenuo host, or the https address

# find a person by the id that the IdP sends
curl -sS -G "$SCIM/Users" -H "Authorization: Bearer $SCIM_TOKEN" \
  --data-urlencode 'filter=externalId eq "<the external_id>"'
```

The `id` in the answer is the one that the next commands need. It is also the `id` in `GET /admin/console/accounts`. Your calls are in the audit log under the same name as the IdP's.

### Held accounts

A call can say "switch this person off" and have a mistake in another part, such as a user name that is in use. attenuo refuses the call and blocks the person all the same. What you see depends on the call. After a refused `PATCH` or `POST` the account still reads `active` to the IdP, and `held` to you. After a refused `PUT` it is `inactive`.

First correct what was wrong, so that the IdP's next call works. The block goes away when attenuo accepts a call for this person that says `active: true`. Many IdPs send nothing until something changes. If the person should have access, send the call yourself:

```sh
curl -sS -X PATCH "$SCIM/Users/<id>" -H "Authorization: Bearer $SCIM_TOKEN" \
  -H 'Content-Type: application/scim+json' \
  -d '{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
       "Operations":[{"op":"replace","path":"active","value":true}]}'
```

The same call lifts the block of an account that is `inactive`. An account that is `deleted` cannot be switched on: the IdP has to create the person again. With `false` in place of `true`, the account becomes `inactive`. Ask the owner of the IdP which one is right before you send it.

### Incomplete groups

A group with `incomplete: true` may lack a member whom the IdP counts in. attenuo sets the mark:

- when a refused call wanted a member who is not stored afterwards;
- when attenuo could not read whom a call adds or keeps, for example an `add` or a `replace` of `members` that has no `value`, or a field whose name cannot be read;
- when the IdP sends the whole group and leaves the list of members out;
- on every group, when a start ends all sessions (you turn SCIM on or off, or [change the claim](#change-the-claim-later)), at a [revocation of all sessions](admin-console.md#change-who-has-which-role), and at the first start on [a restored backup](backup-restore.md#the-mark-of-a-backup), when it ends the old access.

A person whom a call only takes out never sets the mark. It blocks nobody. While it is set, a rename or a delete of the group signs out every person, not only its members, because attenuo cannot be sure who was in it.

The mark goes when the IdP sends the whole list of members and attenuo can store all of it. That call signs out everyone who is not on the list, also people who were never in this group, and you too. They can sign in again. Some IdPs never send a whole list. Then you can leave the mark, or send the list yourself:

```sh
curl -fsS "$SCIM/Groups/<id>" -H "Authorization: Bearer $SCIM_TOKEN" \
  | jq '{schemas, externalId, displayName, members: [(.members // [])[] | {value}]}
        | with_entries(select(.value != null))' > group.json
```

If `group.json` is empty or has no `displayName`, the call failed: do not send it. Sent all the same, a file without members takes everyone out of the group.

Compare the list in `group.json` with the group at your IdP. Add or remove members. A `value` is the `id` of an account. Then send it:

```sh
curl -sS -X PUT "$SCIM/Groups/<id>" -H "Authorization: Bearer $SCIM_TOKEN" \
  -H 'Content-Type: application/scim+json' --data-binary @group.json
```

### A removal that names nobody

An IdP can send a removal in a form that attenuo does not take. The answer is then 400, and everyone whose id attenuo can read in the call is signed out all the same. When it can read no id, it signs out nobody for it, and the server log has this warning:

```
the identity provider sent a removal from a group of console accounts in which no account can be read; it was refused, and nobody was signed out for it
```

Take it seriously: the person whom the IdP took out may still be a member and have an open session. The line has the `id` of the group. `GET /admin/console/groups` shows its name, and `GET /admin/console/accounts` shows for each person which groups they are in. Read [all pages](#what-an-admin-sees), and compare with the group at your IdP. To put it right, send the whole list [by hand](#incomplete-groups): that signs out whoever is not on it. There is at most one line a minute for all groups together, and `suppressed` in the next one says how many were left out. If there were any, compare every group.

If the line comes back, this IdP takes people out in a form that attenuo does not know. Then do not rely on groups with it. The [HTTP API reference](../reference/http-api.md#groups-from-the-identity-provider) lists the forms.

### Before you give a user name to somebody else

Two accounts cannot have one `userName`, and an account that is `inactive` keeps its name. Say a new colleague gets the user name of one who left. The IdP's call for the new person is then refused with 409 (`uniqueness`), and the new person cannot sign in.

Delete the old account first. If your IdP does not send a delete, do it by hand:

```sh
curl -sS -X DELETE "$SCIM/Users/<id>" -H "Authorization: Bearer $SCIM_TOKEN" -w '%{http_code}\n'
```

The answer is 204. The old person stays blocked, because attenuo knows them by the `externalId`. The name is free. Then let the IdP send the new person again.

## When a call fails

The IdP's own log shows the answer that it got. attenuo counts its answers by route and status in the metric `http_requests_total`. The page of your IdP lists what attenuo refuses in a call. These answers are about the server, or need a decision of yours. The word after `503 with` is at the beginning of the `detail` in the answer.

| Answer | Meaning | What to do |
| --- | --- | --- |
| 400, or 409 with a `scimType` | Something in the call is wrong. Whoever it wanted to switch off or take out may be blocked or signed out all the same | Correct it at the IdP and send it again. Then look for [held accounts](#held-accounts) and [incomplete groups](#incomplete-groups) |
| 401 | The token is wrong or ran out. Nobody is blocked by any call until this is right | [Change the token](#change-the-token) |
| 404 | attenuo has no account or group with this `id`: it was deleted, or the database was restored. Or the proxy changes the path | Let the IdP look the person up again: the page of your IdP says how, under "After a restore" |
| 408 | The body did not arrive in time | The IdP has to send again. If it goes on, look at the proxy and the network |
| 409 without a `scimType` | The call wanted to give a person access, and another call blocked them or signed them out at the same time. This one changed nothing | Nothing, if the person should be blocked. If not, let the IdP send them again |
| 413 | The list of members is longer than `max_members` allows, or than the proxy lets through | Raise the limit [of the proxy](#let-the-idp-reach-the-listener) or [of attenuo](#when-a-table-is-full) |
| 429 | More calls in a minute than `requests_per_minute` (600). A first sync with a lookup and a create for each person can get there with 300 people | The IdP has to send again. If it goes on, raise the number and restart. Calls that take access away are counted apart, so lookups never use up their number. If the `detail` says `wrong token`, it is the case of 401: too many calls with a wrong token came from one address |
| 500 | A fault of the server or its database | Read the server log. On Postgres it can be [a time that is too short](#when-a-table-is-full) |
| 503 with `not_leader` | This node does not lead | [Several nodes](#several-nodes) |
| 503 with `admin_action_not_audited` | The audit log could not take the record, so the person did not get access | Read the server log. Then let the IdP send again |
| 503 with `overloaded`, `temporarily_unavailable` or `request_timeout` | Too many calls at once | The IdP has to send again. See below if it goes on |
| 507 | A table is full | [Raise the number](#when-a-table-is-full) |

**If the call was to take access away** and got 404, 408, 413, 429, 500 or 503, the person may still have access. Look at [the account](#what-an-admin-sees). If you cannot wait for the IdP, [block them by hand](#when-the-idp-does-not-send).

**Too many calls at once.** attenuo lets only a few calls of the IdP into the database at a time, so that a large sync does not slow the gateway down. The others wait in line. The block or the delete of one person goes first. Then come the changes of groups, one after the other, in the order in which they have come in full. Lookups and new people come last. So in a large sync new people take longer, and a block waits only for the few calls that are inside. A call that waits longer than `[limits] request_timeout_seconds` (60) is a 503.

The metric `scim_store_calls{state="waiting"}` shows how many calls wait. It is above 0 for a while in every large sync, so do not wake anyone for it. If it stays above 0 for more than ten minutes, or the IdP shows many 503, send only the groups that your role mappings use. SQLite takes one call at a time. Postgres takes one for each 4 connections of `[store] pool_size`, and 4 at most. The default of 16 gives these 4, so raise the number only if yours is smaller. It takes one change of a group at a time all the same.

**Two calls for one person at once.** The one that arrived last counts when it takes access away. An older call that is still under way, such as a create that waits in line, cannot give the access back: it gets the 409 without a `scimType` from the table. What the IdP sends after that counts again.

## When a table is full

The tables have a size: `max_accounts` (5000), `max_groups` (500) and `max_members` (20000, in all groups together). Deleted accounts count, because their rows are what keeps those people blocked. From 80 percent on, the server logs a warning, at most once an hour. The [`scim_*` metrics](../reference/http-api.md#metrics) show the same.

When the table of accounts is full, a new person is refused with 507 and cannot sign in. A new group, or a new member, is refused with 507 when its own table is full. Switching off, deleting and taking out of a group still work. Raise the number in the config and restart. This does not end any session. On Postgres, see [below](#changing-the-settings-on-postgres).

Higher numbers let the IdP send longer lists, and these take memory: about 62 MB for all long calls together at the defaults, and 615 MB at the largest numbers. The block or the delete of one person goes before the long lists that wait, so a large sync does not hold it up for long.

On Postgres, raise the timeouts of `[store]` together with the numbers. If you do not, a call that signs out many people can fail, and then nobody is signed out. The answer and the server log say which time was too short:

| Answer | In the log | Meaning |
| --- | --- | --- |
| 503 `overloaded` | A warning that names `lock_timeout_ms` and `statement_timeout_ms` | The changes wait too long for each other. The same call can work when the IdP sends it again |
| 500 | An error with `statement timeout` | One statement is too slow. The same call fails each time until you raise `statement_timeout_ms` |

[What the caps cost](../reference/config.md#what-the-caps-cost) has the details.

If the table fills up much faster than your team grows, look at which people the IdP sends. Assign only those who may use the console.

## When the IdP does not send

If the IdP is down, or its token ran out, nothing changes in attenuo. People who were blocked stay blocked. People who were not blocked keep their sessions, and can sign in as long as the IdP's sign-in works. attenuo raises no alarm. Watch for it yourself:

- turn on the IdP's own mails about failed provisioning;
- alert on an increase of `scim_auth_failures_total` with `reason="expired"` or `reason="invalid"`. Leave out `reason="missing"`: these are calls with no token at all, and on a listener that is open to the internet they come from anyone who scans it;
- alert on an increase of `scim_requests_rate_limited_total` with `limit="takes_access_away"`: the IdP has to send such a call again, and until then the person is not blocked;
- alert when the calls to `/scim/v2/Users` in `http_requests_total` stop for longer than your IdP's usual interval, if it calls at an interval.

When a person must go now and the IdP cannot tell attenuo, do one of these:

- Block them with a call by hand. Use the `PATCH` from [Held accounts](#held-accounts) with `"value": false`. It ends their sessions and blocks new sign-ins. The block stays until the IdP sends `active: true` for the person.
- End their sessions with [`POST /admin/console/sessions/revoke`](admin-console.md#change-who-has-which-role). This blocks nothing. Switch the person off at the IdP first, or they sign in again.

When the IdP is back, check that it sends what it missed. Some IdPs slow down or stop after many failures.

## After a restore or a failover that lost data

A backup is older than the last changes. After a restore, a person who was blocked yesterday can be `active` again. A session that had ended can be back too, unless the restored file had [the mark of a backup](backup-restore.md#the-mark-of-a-backup): then the server ended all of them at its start, if nobody ran `--keep-access` on the file. The mark does nothing about blocked accounts. The same is true after a Postgres failover that lost the last commits. The IdP does not know about it and has no reason to send its old changes again.

Keep the console closed until you have done these three steps. Close it at the proxy or the tunnel, not in the config: the section needs the console.

1. **Make the IdP look everything up again**, not only what changed. On some IdPs this is another button than the usual sync. See the page for [Entra ID](console-scim/entra-id.md#after-a-restore), [Okta](console-scim/okta.md#after-a-restore), [authentik](console-scim/authentik.md#after-a-restore) or [another provider](console-scim/other-provider.md#after-a-restore). If the IdP still gets 404 for a person or a group, delete that one by hand, if it is there under another `id`, and let the IdP create it.
2. **Compare.** Every account that is `active` in `GET /admin/console/accounts` must be assigned at the IdP today. If one is not, delete it by hand ([`DELETE`](#before-you-give-a-user-name-to-somebody-else)). Read [all pages](#what-an-admin-sees) of the list. The oldest accounts come first, so a comparison of the first page alone misses the newest ones. Then compare the members of the groups that you send. If a group has someone whom the IdP does not have in it, send the whole list [by hand](#incomplete-groups). Do not delete the account for that: it would block a person who only left a group.
3. **End every session**, those that came back and those that somebody opened since. Do this also after the server ended the old ones, because a person who is `active` again could have signed in:

   ```sh
   curl -sS -X POST "$ATTENUO_SERVER/admin/console/sessions/revoke" \
     -H "Authorization: Bearer $ATTENUO_ADMIN_TOKEN" -H 'Content-Type: application/json' \
     -d '{"all": true}'
   ```

Then open the console again. Every group is marked `incomplete` after step 3; [that is expected](#incomplete-groups). What else a restore brings back is in [Backup and restore](backup-restore.md#what-a-restore-of-an-older-backup-means).

## Several nodes

On a [Postgres cluster](high-availability.md), only the node that leads answers SCIM calls. The others answer 503 `not_leader`.

- Put the same section on every node. Send the IdP's calls to the leader. Metrics are per node: read the `scim_*` ones on the leader. The SCIM listener has no health check: use `GET /leaderz` of the main listener, which only the leader answers with 200.
- To change the token, follow [the steps for a cluster](high-availability.md#changing-the-identity-providers-token). To turn the section on or off, or to change another key, read the next part first.

### Changing the settings on Postgres

A server on Postgres compares its settings with the last ones in force when it takes the lead. A server that runs alone does this too, at each start. When they differ, it does not take the lead until an operator accepts them. When that is so for every node, attenuo serves nothing, not even the gateway for the agents. So do not just restart after you turned the section on or off, or changed one of its keys or tokens: follow [Changing console sign-in](high-availability.md#changing-console-sign-in). It has the steps for several nodes and for one.

`listen`, `tls_proxy`, `requests_per_minute` and `[admin_ui.scim.tls]` are not compared. They may differ between nodes, and a restart is enough to change them. With several nodes, restart one after the other.

## Change the claim later

A change of `join_claim`, of `unknown_accounts`, or of `issuer` or `client_id` in `[admin_ui.oidc]` needs a restart and ends every console session. On Postgres do not just restart: see [above](#changing-the-settings-on-postgres). The accounts stay in the database with their old `externalId`. attenuo refuses to change the `externalId` of an account. So when the new claim has other values:

1. Keep `unknown_accounts = "refuse"`, so that nobody gets past an account that no longer matches.
2. Change `join_claim`, and the mapping of `externalId` at the IdP. After the restart, the log line about the ended sessions shows the `join_claim` now in force.
3. Delete the old accounts, at the IdP or by hand, and let the IdP create them again.
4. Let the IdP send the members of the groups again. An account with another `externalId` is a new one, and it is in no group yet.
5. Do the day-one test.

If only some values were wrong, deleting and creating these accounts is enough.

## Turn it off

Remove `[admin_ui.scim]` and its tables from the config and restart. A reload does not turn it off.

**On Postgres do not just restart**, also with one server: see [Changing the settings on Postgres](#changing-the-settings-on-postgres).

This happens:

- Every console session ends, and people sign in again.
- **Accounts are no longer looked at.** People who are `inactive`, `deleted` or `held` can sign in again if the IdP lets them and their groups give a role. The server logs a warning at start with the number of these accounts. So before you turn it off, check that everyone who left is switched off at the IdP itself, and not only taken out of the SCIM app.
- The rows stay in the database. When you turn the section on again, the old blocks count again. The rows are as old as the day you turned it off, so do steps 1 and 2 of [After a restore](#after-a-restore-or-a-failover-that-lost-data) then.

Going back to an attenuo version without SCIM is another matter: see [Upgrading](upgrading.md#before-you-turn-on-scim-for-the-console).

## More

- Every key: [config reference](../reference/config.md#adminuiscim). Every call and answer: [HTTP API reference](../reference/http-api.md#accounts-from-the-identity-provider).
- What a stolen token can do, and the other limits: [threat model](../spec/threat-model.md).
- Why it is built this way: [ADR-0045](../decisions/0045-saml-and-scim-for-console-operators.md).
