# SCIM for the console with Microsoft Entra ID

**Not tested with a real account.** This page was written from Microsoft's documentation and attenuo's code. Do the [day-one test](#day-one-test) before you rely on it.

Read [End console access from your identity provider](../console-scim.md) first. It explains the config and the token. Do steps 1 to 5 of [the order there](../console-scim.md#turn-it-on-without-locking-everyone-out) with the config from this page, then set up Entra ID, which is step 6. This page has what is special about Entra ID. Microsoft's statements have a number, and the [sources](#sources) are at the end.

## In short

| | Value |
| --- | --- |
| `join_claim` | `"oid"` |
| `externalId` in Entra ID's user mapping | `objectId`. **Not the default** |
| Tenant URL | `https://scim.example.com/scim/v2` |
| Secret Token | Your SCIM token |
| TLS | Needs a proxy that speaks TLS 1.2 |
| How long a change takes | Up to about 40 minutes, or under a minute on demand |

## Why `oid`

Entra ID gives each person a different `sub` in each app [1]. The app that sends SCIM calls cannot know the `sub` that the sign-in app will see. `oid` is the object id of the person in your tenant. It is the same in every app, never changes and is never given to another person [1]. The person cannot set it.

Entra ID puts `oid` into the ID token when the app asks for the scope `profile` [1]. attenuo asks for it by default. If you set `scopes` in `[admin_ui.oidc]` yourself, keep `profile` in the list.

## The listener needs a TLS proxy

Microsoft writes that TLS 1.2 is the only version its provisioning service accepts [2]. attenuo's own TLS speaks 1.3 only. So `[admin_ui.scim.tls]` does not work with Entra ID as Microsoft describes it. Put a proxy in front that offers TLS 1.2, with a certificate from a public authority: see [Let the IdP reach the listener](../console-scim.md#let-the-idp-reach-the-listener). Microsoft's page also lists the cipher suites it wants.

Microsoft publishes the addresses its service calls from, under the service tag `AzureActiveDirectory` [2]. Let only these through to the SCIM address. Other customers' tenants may call from the same addresses (not checked), so this does not replace the token.

## Set up attenuo

```toml
[admin_ui.oidc]
issuer = "https://login.microsoftonline.com/<tenant id>/v2.0"
client_id = "<application (client) id>"
client_secret_file = "/etc/attenuo/console-client-secret"   # mode 0600
redirect_uri = "https://console.example.com/admin/ui/callback"

[[admin_ui.oidc.roles]]
claim = "groups"
value = "<object id of the group of console admins>"
role = "admin"

[admin_ui.scim]
listen = "127.0.0.1:9104"
name = "entra"
join_claim = "oid"
unknown_accounts = "refuse"

[[admin_ui.scim.tokens]]
token_sha256 = "<the digest of your token>"
```

The rest of `[admin_ui]`, and what the sign-in app needs (the redirect URI and a client secret), is in [Console sign-in](../admin-console.md#console-sign-in). Sign-in must work before you add `[admin_ui.scim]`.

In the ID token Entra ID names a group by its object id, unless you configure it otherwise [3]. So the `value` of a role mapping is an object id.

Two settings of the sign-in app matter here:

- **Groups.** In the group claims of the app, choose **Groups assigned to the application** [3]. A person in more than 200 groups otherwise gets no list of groups in the token [3], and so no role. With this choice, groups inside groups do not count [3].
- **`auth_time`.** Add it as an optional claim of the ID token [4]. Without it, no [step-up](../admin-console.md#step-up-a-recent-sign-in-for-risky-actions) works.

## In the Entra admin center

You need **two apps**. The app for sign-in is an app registration, and Microsoft writes that an app registration cannot be provisioned automatically. Its advice is a second app, made as a non-gallery app, for provisioning [5]. Assign the same people and groups to both.

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), open **Entra ID**, **Enterprise apps**, **New application**, **Create your own application**. Choose **integrate any other application you don't find in the gallery**, and give it a name such as `attenuo console accounts` [2].
2. Open **Provisioning**, **New configuration** [2]:

   | Field | Value |
   | --- | --- |
   | **Tenant URL** | `https://scim.example.com/scim/v2` |
   | **Secret Token** | The token itself, not its digest. **Do not leave it empty**: Entra ID then sends a token of its own [2], and attenuo refuses it with 401 |

3. Press **Test Connection**. Entra ID looks up a person who does not exist and expects an empty list [2]. attenuo answers that. If the test fails, [check the way in](../console-scim.md#check-the-way-in), also with TLS 1.2. Then press **Create**.
4. Open **Attribute mapping** and the mapping for users. Change it to these three:

   | Entra ID (source) | attenuo (target) | Match objects using this attribute |
   | --- | --- | --- |
   | `objectId` | `externalId` | Yes, precedence 1 |
   | `userPrincipalName` | `userName` | No |
   | `IsSoftDeleted` (keep the expression that is there) | `active` | No |

   In Microsoft's example the source of `externalId` is `mailNickname` [2]. **This one you must change.** Match on `externalId`: Entra ID then finds a person by the object id. A user name can pass to someone else. How the matching works is in [6].

   Delete the other rows if Entra ID lets you. attenuo drops these values, so there is no reason to send them.
5. Open the mapping for groups. `displayName` goes to `displayName`, `objectId` to `externalId`, and `members` to `members`. This is Microsoft's example [2]. If you do not want to send groups, turn the mapping off.
6. Open **Users and groups**. Assign yourself and a test person first, and no group yet. Keep the scope on assigned users and groups only.
7. Open **Provision on-demand** and provision yourself and the test person [7]. Check them in `GET /admin/console/accounts`: the `external_id` must be the **Object ID** of the person in Entra ID.
8. In the properties of the provisioning, enter an address for notification mails [2]. Entra ID writes to it when the provisioning goes into quarantine.
9. Press **Start provisioning** [2].
10. Go on with [step 8 of the order](../console-scim.md#turn-it-on-without-locking-everyone-out): sign in, send one group, do the day-one test, then assign the others. Assign people and groups to **both** apps each time.

### If you mapped the wrong attribute first

attenuo refuses to change an `externalId` (400 `mutability`). Correct the mapping. Then delete the accounts that have the wrong value [by hand](../console-scim.md#before-you-give-a-user-name-to-somebody-else), and [restart with a full reset](#after-a-restore) so that Entra ID creates them again.

## What Entra ID sends

| In Entra ID | What it sends | In attenuo |
| --- | --- | --- |
| Person assigned | A lookup, then a create when nobody is found [8] | `active` |
| Person unassigned, disabled or deleted (in the recycle bin) | `active` = false [8] | `inactive`, sessions end |
| Person deleted for good, 30 days later | `DELETE` [8] | `deleted` |
| Member taken out of an assigned group | A change of the group that removes the member [2]. Also `active` = false when the person had the app only through this group: Entra ID provisions people by their membership of the assigned groups [8] | Sessions of that person end. With `active` = false the account is `inactive`, and they cannot sign in again |

- Entra ID can send `active` as the text `"False"`, and a list of members with a removal. Its flag `aadOptscim062020` in the tenant URL changes both forms [9]. attenuo reads both, so you do not need the flag.
- After someone is **unassigned**, Entra ID no longer manages the account and sends no `DELETE`, also when the person is deleted later [8]. The account stays `inactive` and keeps its user name. If a new person gets that name, [delete the old account by hand](../console-scim.md#before-you-give-a-user-name-to-somebody-else).
- Microsoft's page shows no call with the whole list of members, only changes [2]. So expect that a group with the mark `incomplete` keeps it, until you [send the list by hand](../console-scim.md#incomplete-groups).
- Groups inside groups are not provisioned [8]. Assign the groups that have the people in them.

What attenuo refuses:

| Call | Answer | When it happens |
| --- | --- | --- |
| A new `externalId` for an account that exists | 400 `mutability` | You changed the mapping |
| A `userName` that another account has | 409 `uniqueness` | The user name was used before |
| A member that attenuo has no account for | 400 `invalidValue` | The person is in the group, and was not created yet or could not be. Entra ID tries again [8]. Other people in the same call are not added either, until it is accepted |
| A lookup by another attribute than `userName` and `externalId`, or `displayName` and `externalId` for groups | 400 `invalidFilter` | You match on another attribute |
| A call without your token | 401 | **Secret Token** is empty or old |
| A create or `active` = true for a person whom another call blocked at the same time | 409, without a `scimType` | Rare. The block counts. If the person should have access, provision them again |
| Too many calls in a minute | 429 | A large first sync: raise `requests_per_minute` and restart. Or many calls with a wrong token: the `detail` says so |
| A call to a node that does not lead, or too many calls at once | 503 | [When a call fails](../console-scim.md#when-a-call-fails) |
| A new account, group or member when its table is full | 507 | [Raise the number](../console-scim.md#when-a-table-is-full) |

Entra ID sends a call that failed again in the next cycle, and then less and less often [8]. After you corrected the cause, use **Provision on-demand** for a person who cannot wait.

Two settings can stop Entra ID from taking access away:

- `SkipOutOfScopeDeletions` must not be `true`. With it, Entra ID does not switch off people who are unassigned [10].
- With **Prevent accidental deletions** on, Entra ID waits when more people than the threshold would be switched off at once. It goes on when an admin allows it [11]. It protects you from a mistake. It also means that a large change does not end any session until someone looks. Decide whether you want it, and who gets the mail.

## How long a change takes

- A cycle runs about every 40 minutes [2]. The first cycle takes longer. The interval cannot be changed [5].
- **Provision on-demand** for one person usually takes under 30 seconds [7]. It can switch off a person who was unassigned from the app. It cannot do that for one who was disabled or deleted in Entra ID [7]. So for a quick end: unassign the person, then provision them on demand.
- When calls fail, Entra ID puts the provisioning into quarantine and tries less and less often, down to once a day. After 28 days it stops [12]. During that time nobody is switched off in attenuo. Look at the mails, and at the metric `scim_auth_failures_total`.

If you cannot wait, [end the access by hand](../console-scim.md#when-the-idp-does-not-send).

## After a restore

After a [restore or a failover that lost data](../console-scim.md#after-a-restore-or-a-failover-that-lost-data), Entra ID must look every person and group up again. **Restart provisioning** in the portal is not enough: it keeps the ids that Entra ID has stored for the accounts [8]. Restart the job through Microsoft Graph, with the scope `Full` [8]:

```http
POST https://graph.microsoft.com/beta/servicePrincipals/{id}/synchronization/jobs/{jobId}/restart
Content-Type: application/json

{ "criteria": { "resetScope": "Full" } }
```

This is the call that Microsoft's page shows [8]. It needs an access token for Graph with the right to change the provisioning; which right was not checked.

## Day-one test

Do [all six steps](../console-scim.md#the-day-one-test) of the guide, and these:

1. In step 2, **unassign** the test person from the provisioning app, and leave them assigned to the sign-in app. Use **Provision on-demand** for them. The open console session must end. A new sign-in must be refused by attenuo with `console_account_inactive`. This shows that `oid` and `externalId` match.
2. Do it once more without **Provision on-demand**. Note how long it takes.
3. Do it once more by disabling the test person in Entra ID.
4. Take the test person out of an assigned group. Their session must end after the next cycle. If the group was their only way into the app, the account becomes `inactive`. To see step 5 of the guide with a new role, assign the test person to both apps directly too.

## Sources

Read on 2026-12-23 (2, 8 and 12 on 2026-12-24) in Microsoft's public repository of these pages, [MicrosoftDocs/entra-docs](https://github.com/MicrosoftDocs/entra-docs), not on the website.

1. [ID token claims reference](https://learn.microsoft.com/entra/identity-platform/id-token-claims-reference)
2. [Develop and plan provisioning for a SCIM endpoint](https://learn.microsoft.com/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups)
3. [Configure group claims for applications](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-fed-group-claims)
4. [Optional claims reference](https://learn.microsoft.com/entra/identity-platform/optional-claims-reference)
5. [Known issues for provisioning](https://learn.microsoft.com/entra/identity/app-provisioning/known-issues)
6. [Customize attribute mappings](https://learn.microsoft.com/entra/identity/app-provisioning/customize-application-attributes)
7. [On-demand provisioning](https://learn.microsoft.com/entra/identity/app-provisioning/provision-on-demand)
8. [How application provisioning works](https://learn.microsoft.com/entra/identity/app-provisioning/how-provisioning-works)
9. [Known issues with SCIM 2.0 protocol compliance](https://learn.microsoft.com/entra/identity/app-provisioning/application-provisioning-config-problem-scim-compatibility)
10. [Skip deletion of users that go out of scope](https://learn.microsoft.com/entra/identity/app-provisioning/skip-out-of-scope-deletions)
11. [Prevent accidental deletions](https://learn.microsoft.com/entra/identity/app-provisioning/accidental-deletions)
12. [Quarantine status](https://learn.microsoft.com/entra/identity/app-provisioning/application-provisioning-quarantine-status)
