# SCIM for the console with Okta

**Not tested with a real account. Every statement about Okta here is not checked**, neither in Okta's documentation nor in the product. The names of buttons and fields can be different. Do the [day-one test](#day-one-test) before you rely on it, and trust the test more than this page.

Read [End console access from your identity provider](../console-scim.md) first. It explains the config and the token. Do steps 1 to 5 of [the order there](../console-scim.md#turn-it-on-without-locking-everyone-out) with the config from this page, then set up Okta, which is step 6.

## In short

| | Value |
| --- | --- |
| `join_claim` | `"sub"` |
| `externalId` | The Okta user id. Okta should send it by itself |
| Base URL | `https://scim.example.com/scim/v2` |
| Unique identifier field for users | `userName` |
| Authentication | HTTP header, with your SCIM token as the bearer token |
| How long a change takes | Usually soon after the change (not checked) |

## Why `sub`

In an ID token of Okta, `sub` should be the user id in Okta, a string that begins with `00u`. Okta should send the same id as `externalId`. The person cannot change it.

Check both before you go on. They decide whether SCIM blocks the right person:

1. Before you add `[admin_ui.scim]`, sign in to the console with Okta. (Afterwards you can sign in only when Okta has sent you.) Then open `https://<console host>/admin/whoami` in the same browser. The value of `sso.sub` must begin with `00u`. (Do not share the rest of that page: it has a token of your session.) If it is a mail address or a user name, your authorization server sets another subject. **Then do not use `sub`:** see [another provider](other-provider.md#which-claim-and-which-attribute).
2. After the first sync, `external_id` in `GET /admin/console/accounts` must be the same string.

## Set up attenuo

```toml
[admin_ui.oidc]
issuer = "https://example.okta.com"
client_id = "<client id of the console's app>"
client_secret_file = "/etc/attenuo/console-client-secret"   # mode 0600
redirect_uri = "https://console.example.com/admin/ui/callback"
scopes = ["openid", "profile", "groups"]

[[admin_ui.oidc.roles]]
claim = "groups"
value = "attenuo-admins"
role = "admin"

[admin_ui.scim]
listen = "127.0.0.1:9104"
name = "okta"
join_claim = "sub"
unknown_accounts = "refuse"

[[admin_ui.scim.tokens]]
token_sha256 = "<the digest of your token>"
```

The rest of `[admin_ui]`, and what the sign-in app needs (the redirect URI, a client secret and a claim with the groups), is in [Console sign-in](../admin-console.md#console-sign-in). Sign-in must work before you add `[admin_ui.scim]`.

This example has a [TLS proxy](../console-scim.md#let-the-idp-reach-the-listener) on the same host. Which TLS versions Okta speaks when it calls an app was not checked. attenuo's own TLS speaks 1.3 only, so a proxy that offers 1.2 and 1.3 is the safe choice.

## Set up Okta

You may need two apps: the OpenID Connect app for the sign-in, and an app that can provision over SCIM. Whether one app can do both was not checked. With two apps, assign the same people and groups to both.

1. Open the app that provisions, turn on SCIM provisioning, and open its **Provisioning** settings.
2. Enter:

   | Field | Value |
   | --- | --- |
   | SCIM connector base URL | `https://scim.example.com/scim/v2` |
   | Unique identifier field for users | `userName` |
   | Supported provisioning actions | Push new users, push profile updates, push groups. **Not** the import of users or groups |
   | Authentication mode | HTTP header |
   | Authorization | The token itself, not its digest |

3. Test the connection. Okta should ask for the first page of users, without a filter. attenuo answers that. If the test fails, [check the way in](../console-scim.md#check-the-way-in). attenuo expects the header `Authorization: Bearer <token>`. Whether Okta puts the word `Bearer` in front by itself was not checked: if the way in is right and Okta still gets 401, look at that first.
4. In the settings for sending to the app, turn on **Create users**, **Update user attributes** and **Deactivate users**. **Without the last one, nobody is ever switched off.** Do not turn on the sync of passwords. attenuo drops them, but they should not leave Okta for nothing.
5. Assign yourself and the test person to the app. Compare the accounts in `GET /admin/console/accounts`. This is step 7 of the order. Sign in, as in step 8.
6. For groups, use **Push groups**, and push only the groups that your role mappings use. Begin with one that has only the test person in it. Push the others when all their members are assigned and have accounts. Okta usually advises not to use one group both to assign people to an app and to push it.

If people were assigned to the app before you turned provisioning on, Okta may not send them by itself. Look for people with an error or a warning in the app's list of assignments, and provision them again.

## What Okta sends

| In Okta | What it should send | In attenuo |
| --- | --- | --- |
| Person assigned | A lookup by `userName`, then a create | `active` |
| Person unassigned, deactivated or suspended | `active` = false, as a `PUT` of the whole user or a `PATCH` without a path. Whether a suspended person is sent was not checked | `inactive`, sessions end |
| Person deleted | The same. It sends no `DELETE` for a person | `inactive` |
| Member taken out of a pushed group | A `PATCH` of the group, or a `PUT` with the whole list. Whether Okta also takes the app away from a person who had it only through a group was not checked | Sessions of that person end. If the app is taken away, the account is `inactive` too |

attenuo reads all of these forms.

- **Accounts stay `inactive`.** They keep their user names. Before you give a user name to somebody else, [delete the old account by hand](../console-scim.md#before-you-give-a-user-name-to-somebody-else). Otherwise the create of the new person is refused. Or Okta finds the old account by its `userName` and sends a change of its `externalId`, which attenuo refuses too.
- **Groups may come without an `externalId`.** They are then known by name. Do not push two groups with one name.

What attenuo refuses:

| Call | Answer | When it happens |
| --- | --- | --- |
| A new `externalId` for an account that exists | 400 `mutability` | The user name belonged to somebody else before |
| A `userName` that another account has | 409 `uniqueness` | The same |
| A member that attenuo has no account for | 400 `invalidValue` | The group was pushed before its people |
| A lookup by another attribute than `userName` and `externalId`, or `displayName` and `externalId` for groups | 400 `invalidFilter` | Another unique identifier field is set |
| A call without your token | 401 | The token is wrong or old |
| A create or `active` = true for a person whom another call blocked at the same time | 409, without a `scimType` | Rare. The block counts. If the person should have access, send them again |
| Too many calls in a minute | 429 | A large first sync: raise `requests_per_minute` and restart. Or many calls with a wrong token: the `detail` says so |
| A call to a node that does not lead, or too many calls at once | 503 | [When a call fails](../console-scim.md#when-a-call-fails) |
| A new account, group or member when its table is full | 507 | [Raise the number](../console-scim.md#when-a-table-is-full) |

Correct the cause, then send the person or the group again from Okta. Whether Okta tries again by itself was not checked. Okta should show failed calls in its list of tasks and in its system log.

## After a restore

After a [restore or a failover that lost data](../console-scim.md#after-a-restore-or-a-failover-that-lost-data), Okta has to look every person and group up again. What makes it do so was not checked. Do the comparison of the guide by hand. For a person for whom Okta gets 404, take the app away from them and assign it again. For a group, end the push and start it again (not checked either). Then look at the account or the group in attenuo.

## Day-one test

Do [all six steps](../console-scim.md#the-day-one-test) of the guide, and these:

1. Do step 2 twice: once by taking the test person out of the app, and once by deactivating them in Okta.
2. Compare the `sub` and the `external_id` as [above](#why-sub).
3. Assign a second test person with a group that you push. Take them out of the group and look at the session.

## Sources

None: nothing about Okta on this page is checked. When you set this up, follow Okta's own documentation for SCIM provisioning and for group push where it says something else.
