# SCIM for the console with another provider

**Not tested with a real account.** This page says what attenuo needs from an identity provider (IdP) that has no page of its own. Ask the people who run your IdP, or its documentation, about each point. Then do the [day-one test](#day-one-test).

Read [End console access from your identity provider](../console-scim.md) first. It explains the config and the token. Do steps 1 to 5 of [the order there](../console-scim.md#turn-it-on-without-locking-everyone-out), then come here for step 6.

## Can your IdP do it

You need a yes to all of these:

- It can send users to an app of your own over SCIM 2.0. Some IdPs do this only for the apps in their list.
- It lets you enter the address of the app and a **bearer token** that you made. Basic authentication, OAuth client credentials and client certificates do not work with attenuo.
- It sends an `externalId` for each person, and you know which value that is.
- The ID token has a claim with the same value, and no person can set it.
- It sends `active: false`, or a `DELETE`, when a person is switched off **and** when the app is taken away from them.

If the IdP has a SCIM **server** only, it cannot call attenuo. This is a common mix-up: "supports SCIM" can mean that other systems manage the users of the IdP.

If one answer is no, use the [offboarding checklist](../admin-console.md#when-a-person-leaves) and shorter sessions instead.

## Which claim and which attribute

Find one id of the person that never changes and is never used again. Then:

1. Look for the claim that has it. `sub` is the first choice. In many IdPs it is the user id. `GET /admin/whoami` in a console session shows the `sub` of your own sign-in as `sso.sub`.
2. Look at what the IdP sends as `externalId`, or map the same id to it.
3. If `sub` is different in each app, or is a mail address, add a claim of your own to the ID token with the user id, for example `corp_id`. Set `join_claim = "corp_id"`.

**The value must come from the IdP's own record of the person.** Do not use an attribute that people can edit in a profile page. Do not use an attribute that a help desk fills in by hand and may use again. The two values must be equal in every character, with upper and lower case.

## What to enter

| Field at the IdP | Value |
| --- | --- |
| Address or base URL | `https://scim.example.com/scim/v2` |
| Bearer token or API token | The token itself, not its digest |
| Field that identifies a user | `externalId` if you can choose it, else `userName` |
| Send new users, changes and deactivations | On |
| Send groups | On, if you use them |
| Send passwords | Off |
| Read users from the app | Off |

The config of attenuo is the one [in the guide](../console-scim.md#the-config). When the IdP is set up, go on with [step 7 there](../console-scim.md#turn-it-on-without-locking-everyone-out).

## What the IdP must send

The full description is in the [HTTP API reference](../../reference/http-api.md#accounts-from-the-identity-provider).

| Call | What attenuo reads |
| --- | --- |
| Header | `Authorization: Bearer <token>`, and `Content-Type: application/scim+json` or `application/json` |
| `GET /Users` | With `filter=userName eq "..."` or `filter=externalId eq "..."`, or a page of all, 200 at most |
| `POST /Users` | `schemas`, `userName` and `externalId` are required. `active` may be missing and is then true |
| `PUT /Users/{id}` | The whole user |
| `PATCH /Users/{id}` | `add`, `replace` and `remove`, with a path or without one. `active` as `true` or `false`, or as text in any case |
| `DELETE /Users/{id}` | Nothing more |
| `GET /Groups` | With `filter=displayName eq "..."` or `filter=externalId eq "..."`, or a page of all |
| `POST`, `PUT`, `PATCH` and `DELETE` for groups | `displayName`, `externalId` and `members`. The `value` of a member is the `id` that attenuo gave the person |

attenuo drops every other attribute, so the IdP can send what it likes besides.

What attenuo refuses:

| Call | Answer |
| --- | --- |
| No token, or a wrong or old one | 401 |
| Another filter, or `and`, `or`, `co`, `sw` in a filter | 400 `invalidFilter` |
| A person without an `externalId` or a `userName` | 400 `invalidValue` |
| A new `externalId` for an account that exists | 400 `mutability` |
| A `userName` that another account has | 409 `uniqueness` |
| A member of a group who has no account, or who is a group | 400 `invalidValue`. The rest of a `POST` or a `PUT` is stored, nothing of a `PATCH` |
| An `add` or a `replace` of `members` without a `value` | 400 `invalidValue`. The group gets the mark [`incomplete`](../console-scim.md#incomplete-groups) |
| A removal in another form than the two below | 400. Everyone whose `id` can be read in it is signed out. If there is none, [the server log says so](../console-scim.md#a-removal-that-names-nobody). The path `members` with a number or another text as the `value` signs out every member |
| `members`, or the whole group, under a wrong name (`Group`, `Group.members`) | 400. Whoever it takes out is signed out. In a `PUT` that has no `members` beside it, that is every member |
| A name or a text that cannot be read, in a part of a group call that attenuo reads, such as one with half of a surrogate pair (`"\ud83d"`) | 400. Only this part is refused: whoever the rest of the call takes out is signed out. A name that cannot be read also sets the mark [`incomplete`](../console-scim.md#incomplete-groups), but not in a `remove` |
| More members in one call than `max_accounts` and `max_members` together | 400 `invalidValue`. Every member is signed out |
| A create or an `active: true` for a person from whom another call, which arrived later, took access away | 409, without a `scimType`. The account is not changed |
| A new group that is there already, by its `externalId`, or by its name when it has none | 409 `uniqueness` |
| A body that is too large: over 64 KiB for a person. For a group the limit grows with `max_members` | 413 |
| More calls in a minute than `requests_per_minute` | 429, with `Retry-After`. Calls that take access away are counted apart |
| Many calls with a wrong token from one address in a minute | 429 in place of 401, with `Retry-After` |
| A call to a node that does not lead, or too many calls at once | 503. [When a call fails](../console-scim.md#when-a-call-fails) |
| `/Bulk` and `/Me` | 501 |
| A new account, group or member when its table is full | 507. [Raise the number](../console-scim.md#when-a-table-is-full) |

A person can be taken out of a group in two forms: a `remove` with the path `members[value eq "<id>"]` and no `value` (an empty list or `null` is the same), or a `remove` with the path `members` and a list `[{"value": "<id>"}]` as its `value`. A `remove` with the path `members` takes everyone out when it has no `value`, and also when the `value` is `null` or an empty list. The [reference](../../reference/http-api.md#groups-from-the-identity-provider) has every other form, and whom it signs out.

The IdP must send a call again after 401, 408, 429, 500 and 503, and after a 409 without a `scimType`. Such an answer means that attenuo did not do what was asked, or cannot say whether it did. 429 and most 503 have a `Retry-After`. 503 is also the answer to a long list of members that finds no room beside other long lists, and to a call that waited too long for others. 408 is only for a body that does not arrive in time. The time that a long list waits for room does not count for that.

The IdP should wait for each answer before it sends the next call about the same person or group. When it does not, a block is still not undone by a call that arrived before it, and the changes of groups are made in the order in which they have come in full. So a long list can be made after a short change that was sent later. Only a `PATCH` that takes out at most 100 named people, and does nothing else, may go ahead.

attenuo's own TLS speaks version 1.3 only. If your IdP needs 1.2, use a [TLS proxy](../console-scim.md#let-the-idp-reach-the-listener).

## Try it without the IdP

You can make the calls yourself first, on the attenuo host. This shows that the address and the token are right. Use a [token that ends soon](../console-scim.md#calls-by-hand).

```sh
SCIM=http://127.0.0.1:9104/scim/v2

# nobody has this id: the answer is 200 with "totalResults": 0
curl -sS -G "$SCIM/Users" -H "Authorization: Bearer $SCIM_TOKEN" \
  --data-urlencode 'filter=externalId eq "nobody"'

# make a test account; the externalId must be the value of your join_claim
curl -sS "$SCIM/Users" -H "Authorization: Bearer $SCIM_TOKEN" \
  -H 'Content-Type: application/scim+json' \
  -d '{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],
       "externalId":"<id of the test person>","userName":"test.person@example.com","active":true}'
```

Delete the test account before the IdP sends the same person. Then the IdP can create it itself.

## How long a change takes

attenuo acts while it answers the call. The wait is on the side of the IdP. Some send a change at once, others in a cycle of up to an hour. Ask, and measure it in the test. If the time is too long for you, you can [end the access by hand](../console-scim.md#when-the-idp-does-not-send).

Ask also what the IdP does when calls fail: how often it tries again, when it gives up, and who gets a mail.

## After a restore

After a [restore or a failover that lost data](../console-scim.md#after-a-restore-or-a-failover-that-lost-data), the IdP has to look every person and group up again. Ask how to start a full sync that forgets the ids that the IdP stored for the accounts. If there is none, do the comparison of the guide by hand. For a person for whom the IdP gets 404, take the app away from them and assign it again.

## Day-one test

Do [all six steps](../console-scim.md#the-day-one-test) of the guide, and these:

1. Do step 2 in every way that ends access at your IdP: take the app away, disable the person, delete the person. If one of them sends nothing, write it down. attenuo cannot see it.
2. Stop the SCIM listener's proxy for a while, switch the test person off, and start the proxy again. See whether the IdP sends the call again, and when.
