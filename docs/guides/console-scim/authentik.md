# SCIM for the console with authentik

**Tested with authentik 2026.11.1**, on one machine, with attenuo on SQLite ([script](https://github.com/attenuo-dev/attenuo/blob/main/scripts/live-authentik-scim-smoke.sh)). Another version can behave differently, so do the [day-one test](#day-one-test) all the same.

[authentik](https://goauthentik.io) is an open-source identity provider that you run yourself. Read [End console access from your identity provider](../console-scim.md) first. It explains the config and the token. Do steps 1 to 5 of [the order there](../console-scim.md#turn-it-on-without-locking-everyone-out) with the config from this page, then set up authentik, which is step 6.

## In short

| | Value |
| --- | --- |
| `join_claim` | `"sub"` |
| `externalId` | authentik's id of the person. This is the default |
| URL | `https://scim.example.com/scim/v2` |
| Authentication Mode | **Token**, with your SCIM token |
| Property mappings | authentik's defaults |
| How long a change takes | About a second when a person is switched off, deleted or taken out of a group that is sent. **Up to four hours when the application is taken away in another way** |

## Why `sub`

With authentik's default settings, the `sub` of the ID token and the `externalId` of a SCIM call are the same value: an id that authentik makes for the person and that nobody can set.

This holds only while the OAuth2 provider has the **Subject Mode** `Based on the User's hashed ID`, and the SCIM provider has authentik's own user mapping. With another subject mode, `sub` can be a user name or a mail address. Then people cannot sign in, because no account has that id. Do not change `join_claim` to make that work: a user name can be given to somebody else later.

## Set up attenuo

```toml
[admin_ui.oidc]
issuer = "https://auth.example.com/application/o/attenuo-console/"
client_id = "<client id of the OAuth2 provider>"
client_secret_file = "/etc/attenuo/console-client-secret"   # mode 0600
redirect_uri = "https://console.example.com/admin/ui/callback"

[[admin_ui.oidc.roles]]
claim = "groups"
value = "console-admins"
role = "admin"

[admin_ui.scim]
listen = "127.0.0.1:9104"
name = "authentik"
join_claim = "sub"
unknown_accounts = "refuse"

[[admin_ui.scim.tokens]]
token_sha256 = "<the digest of your token>"
```

- `attenuo-console` in the `issuer` is the slug of the application. Keep the `/` at the end.
- authentik puts the names of the groups into the claim `groups` when the app asks for the scope `profile`. attenuo asks for it by default. If you set `scopes` yourself, keep `profile` in the list. Leave **Include claims in id_token** on at the OAuth2 provider: attenuo reads the groups from the ID token.
- `groups` has only the groups that a person is in directly, not the parents of those groups. Put each person into the group of the mapping itself.
- A role mapping names a group by its name. So when somebody gives a group another name at authentik, change the mapping too. Whoever can give a group the name of a mapping can give its members that role.

If authentik runs on the same machine as attenuo, or in the same private network, it can call the listener there. Off loopback the listener needs TLS: see [Let the IdP reach the listener](../console-scim.md#let-the-idp-reach-the-listener).

## In authentik's admin interface

You need one application with two providers: one for sign-in and one for SCIM. The names below are examples.

1. **A group for everyone who may use the console**, such as `console-users`, and one group for each role, such as `console-admins`. Put each person into both, for now only yourself and one test person.
2. **The provider for sign-in**: an **OAuth2/OpenID Provider**, confidential, with the redirect URI `https://console.example.com/admin/ui/callback`, a signing key, and the scopes `openid`, `email` and `profile`.
3. **The provider for SCIM**: a **SCIM Provider** with these fields:

   | Field | Value |
   | --- | --- |
   | **URL** | `https://scim.example.com/scim/v2` |
   | **Authentication Mode** | **Token** |
   | **Token** | The token itself, not its digest |
   | **Compatibility Mode** | **Default** |
   | **Exclude service accounts** | On |
   | **Group Filter** | `console-users` and the groups of your role mappings. **When none is selected, authentik sends all its groups** |
   | **User** and **Group Property Mappings** | The two defaults, as they are |

   Do not leave `console-users` out of the filter. With it, a person who is taken out of that group loses the session at once. Without it, authentik says nothing until the next full sync.

4. **The application**, with the slug `attenuo-console`. Its **Provider** is the one for sign-in. Under **Backchannel Providers**, add the one for SCIM. Without this, authentik sends nothing.
5. **Bind the group `console-users` to the application.** This decides who can sign in, and whom authentik sends. **When nothing is bound, authentik sends all its users.**
6. **Start a sync** on the page of the SCIM provider. Before the first one, attenuo refuses every sign-in with `console_account_unknown`.

Go on with [step 7 of the guide](../console-scim.md#turn-it-on-without-locking-everyone-out).

## What authentik sends

Seen with version 2026.11.1, on 2026-12-24. The script checks each row again by what happens at attenuo. Which call authentik sends was seen by hand.

| At authentik | What it sends | At attenuo |
| --- | --- | --- |
| A person is switched off | `PUT` with `active: false`, at once | The session ends, the account is `inactive` |
| Switched on again | `PUT` with `active: true`, at once | They can sign in |
| A person is deleted | `DELETE`, at once | The session ends, the account is `deleted` |
| Taken out of a group that is sent | `PATCH`, at once | The session ends. The next sign-in has the role of the groups that are left |
| Put into a group that is sent | `PATCH`, at once | Nothing ends. The new role comes with the next sign-in |
| Taken out of `console-users`, which is sent and has the application | `PATCH`, at once. At the next full sync, `DELETE` | The session ends. authentik refuses a new sign-in at once. The account is `active` until the full sync |
| **The application is taken away in another way**, for example with a group that is not sent | **Nothing until the next full sync**, then `DELETE` | The session goes on until then. authentik refuses a new sign-in at once |
| The application is given to a person | Nothing about the person until the next full sync, then `POST` | Until then `console_account_unknown`, or `console_account_inactive` for somebody who had an account before |
| A group gets another name | `PATCH`, at once | The sessions of its members end |
| A group is deleted | `DELETE`, at once | The sessions of its members end |

The **full sync** runs every four hours ([source](https://github.com/goauthentik/authentik/blob/version/2026.11.1/authentik/lib/sync/outgoing/models.py)). authentik's own page says every hour ([page](https://github.com/goauthentik/authentik/blob/version/2026.11.1/website/docs/add-secure-apps/providers/scim/index.mdx)), but version 2026.11.1 does not do that. You can start it by hand on the page of the SCIM provider. Saving the provider starts it too. It sends every person again, also when nothing changed, and reads each group from attenuo to compare the members. When nothing differs, no session ends.

### When somebody must go now

**Switch the person off, and do it before you take anything else away.** Once the application is gone, authentik no longer counts the person as one of those it sends, and it sends nothing when you switch them off. If you already took the application away, start a full sync, or delete the person at authentik: that is sent at once.

An admin can also [end the sessions](../console-scim.md#when-the-idp-does-not-send) at attenuo, without the IdP.

### When attenuo does not answer

When authentik sends a change at once and the call fails, it tries again by itself, but only five times, within about 8 to 15 minutes ([setting](https://github.com/goauthentik/authentik/blob/version/2026.11.1/authentik/lib/default.yml) `worker.task_max_retries`). In the test, a person who was switched off while attenuo was down was blocked about half a minute after it was back.

A full sync does not try a failed call again. The next full sync sends it again, with one exception: **the `DELETE` for a person who no longer has the application is sent only once.** authentik forgets the person first and calls attenuo after that. If attenuo does not answer in that moment, or answers with an error, no later sync sends the call again. The same holds for a person or a group that was deleted at authentik, once the five tries are over. The account or the group then stays at attenuo, and a console session that is still open goes on until it runs out. The person cannot sign in again, because authentik no longer lets them.

So after an outage of more than a few minutes, or one during a full sync:

1. **Start a full sync.** It repairs a switch-off, a switch-on, a new name and a change of members.
2. **Compare the accounts and the groups** with those at authentik, as in [step 2 after a restore](../console-scim.md#after-a-restore-or-a-failover-that-lost-data). Delete by hand every account whose person no longer has the application or is no longer at authentik, and every group that authentik no longer has.

## After a restore

Do the [three steps](../console-scim.md#after-a-restore-or-a-failover-that-lost-data) of the guide.

1. For the first one, start a full sync on the page of the SCIM provider. It sends every person who has the application, with their present state. So somebody whom the older database has as `active` is blocked again, and a person whom it does not have is created again. It also compares the members of each group with those at attenuo and corrects them.
2. **Do not skip the comparison.** The full sync says nothing about people and groups that were deleted at authentik after the backup was made, or about people who lost the application since. Only the comparison finds them. Look at the names of the groups too: one that got another name after the backup has the old name at attenuo. authentik thinks that attenuo has the new name, and does not send it again. Change the name at authentik and change it back: both changes are sent.
3. Do the third step as it is written there.

The third step marks every group [incomplete](../console-scim.md#incomplete-groups). authentik normally does not clear the mark, because it corrects members with `PATCH` and does not send the whole list. (When it could not read what attenuo supports, for example during an outage, it sends whole lists for up to an hour. That clears the mark, and signs out everyone who is not on the list.) While a group is marked, a new name for it or its deletion ends the sessions of everybody. You can leave the mark, or send the list by hand. If a group has its old name, change the name before the third step.

## Day-one test

Do [all six steps](../console-scim.md#the-day-one-test) of the guide. In step 2, do both, with two people: switch the first one off, and take the second one out of `console-users`. Both sessions must end within seconds. Then start a full sync, and see that the account of the second person is `deleted`.
