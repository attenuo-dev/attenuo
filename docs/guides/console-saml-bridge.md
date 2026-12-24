# Console sign-in when your company only has SAML

The admin console signs operators in with OpenID Connect ([console sign-in](admin-console.md#console-sign-in), experimental). It does not speak SAML. This guide is for a company whose identity provider (IdP) only gives you a SAML app. It is about people who use the console, not about agents or the users behind `POST /token`.

There are two ways. Try them in this order.

1. **Ask for an OIDC app at the IdP you have.** Many IdPs that offer SAML apps offer OIDC apps too. Then you need nothing from this guide: follow [Console sign-in](admin-console.md#console-sign-in).
2. **Run a bridge.** Keycloak sits between the two. It speaks SAML to your IdP and OIDC to attenuo. The rest of this page sets that up.

```
browser --> attenuo console --(OIDC)--> Keycloak, the bridge --(SAML)--> your company's IdP
```

## What was tested

Run on 2026-12-22 with Keycloak 26.8.2 in dev mode (plain HTTP on loopback) and `attenuo-server` built from `main`, by [`scripts/live-saml-bridge-smoke.sh`](https://github.com/attenuo-dev/attenuo/blob/main/scripts/live-saml-bridge-smoke.sh). One Keycloak realm played the company's SAML IdP and another was the bridge. **No other SAML IdP was tried**, and neither was a production Keycloak with TLS and its own database. The script makes the settings through Keycloak's admin API, not by clicking through its pages. Try the [checks below](#check-it-before-you-rely-on-it) with your own IdP before you rely on this.

## What a bridge changes

- **You must trust the bridge.** Whoever administers it can sign in to the console as anyone. Protect it like attenuo itself: few admins, a second factor for them, updates on time.
- **attenuo sees the bridge, not your IdP.** The issuer is the bridge's. A person's `sub` is their user id at the bridge.
- **The bridge can hide a change at your IdP.** It can reuse its own login and keep old groups. Steps 2 and 3 below turn both off. Do not skip them.

## Set up the bridge

Use a realm of its own, here `bridge`, at `https://bridge.example.com`. Create no users in it: people arrive from your IdP. The names in **bold** are Keycloak's labels. Each one was looked up in the text files of Keycloak 26.8.2, but nobody clicked through the pages, and a label can differ in another version. If you cannot find a setting, do not leave it out: check 5 [below](#check-it-before-you-rely-on-it) shows whether signatures are really checked.

### 1. Connect your company's IdP

In the realm, open **Identity providers** and add **SAML v2.0**, with the alias `corp`.

| Setting | Value |
| --- | --- |
| **Service provider entity ID** | `https://bridge.example.com/realms/bridge` |
| **SAML entity descriptor** | The metadata URL of your IdP. Keycloak reads the sign-in URL and the signing certificate from it |
| **NameID policy format** | Persistent |
| **Principal type** | Subject NameID |
| **HTTP-POST binding response** | On |
| **Validate Signatures** | **On.** Without it, anyone can write a response and sign in as anybody |
| **Want Assertions signed** | On |
| **Want AuthnRequests signed** | On, if your IdP can check them |
| **Trust Email** | Off |
| **Sync mode** | **Force** |

Give your IdP team these two values for the SAML app:

- entity ID (audience): `https://bridge.example.com/realms/bridge`
- reply URL (ACS): `https://bridge.example.com/realms/bridge/broker/corp/endpoint`

Ask them to send a **persistent** name id that is never given to another person, and these attributes: `groups`, `email`, `firstName`, `lastName`. Ask them to assign the app only to people who may use the console.

When your IdP changes its signing certificate, the bridge refuses every sign-in until it has the new one. With **Use metadata descriptor URL** off, you put it into **Validating X509 certificates** by hand, so plan the change together. With it on, Keycloak fetches the certificates from the metadata URL; the script did not test that.

### 2. Bring the groups over, at every sign-in

attenuo gives a role by group, so the bridge must pass on the groups your IdP sends *now*, not the ones it saw first.

1. In the bridge realm, create one group per console role: `console-admins` and `console-viewers`.
2. In the `corp` provider, open **Mappers** and add one **Advanced Attribute to Group** mapper for each: attribute `groups` with the value your IdP sends, group `/console-admins`, **Sync mode override** `Force`.
3. Add three **Attribute Importer** mappers, also with `Force`: `email`, `firstName` and `lastName`, each to the user attribute of the same name. Without them, Keycloak asks each person to fill in the missing ones at the first sign-in.

**`Force` matters.** With `Import`, Keycloak reads the groups at the first sign-in and never again. In our test, a person moved from admins to viewers at the company then stayed an admin in the console.

### 3. Do not let the bridge reuse its own login

Keycloak remembers a sign-in in a cookie. While that lasts, the next sign-in does not go to your IdP at all. In our test, a person who was disabled at the company still got a **new** console session that way.

In **Authentication**, open the realm's `browser` flow:

1. Set the step **Cookie** to **Disabled**.
2. Open the settings of the step **Identity Provider Redirector** and set **Default Identity Provider** to `corp`. People then go straight to your company's sign-in page.

This applies to every app in the realm. That is one more reason to use a realm only for this.

### 4. Add attenuo as a client

Create an OpenID Connect client `attenuo-console`:

- **Client authentication** on, **Standard flow** on, everything else off;
- redirect URI `https://console.example.com/admin/ui/callback`, exactly, with no `*`;
- on its dedicated scope, a **Group Membership** mapper: claim `groups`, **Full group path** off, in the ID token.

Copy the client secret into a file on the attenuo host, mode `0600`.

## Set up attenuo

```toml
[admin_ui]
enabled = true
listen = "127.0.0.1:9101"
allow_write = true

[admin_ui.oidc]
issuer = "https://bridge.example.com/realms/bridge"
client_id = "attenuo-console"
client_secret_file = "/etc/attenuo/console-client-secret"   # mode 0600
redirect_uri = "https://console.example.com/admin/ui/callback"

[[admin_ui.oidc.roles]]
claim = "groups"
value = "console-admins"
role = "admin"

[[admin_ui.oidc.roles]]
claim = "groups"
value = "console-viewers"
role = "viewer"
```

Restart the server. The other keys, such as shorter sessions, are in the [config reference](../reference/config.md#adminuioidc).

## The company's user id, for SCIM

With [SCIM](console-scim.md) your company's IdP can end console access. The IdP calls attenuo directly. The bridge has no part in these calls, and Keycloak cannot make them. attenuo then has to know which sign-in belongs to which account, and `sub` does not help: it is the person's id at the bridge, which your IdP does not know. So bring the user id of your IdP through the bridge into a claim of its own, here `corp_id`.

**This part was not run by the test script.** The labels were looked up in the documentation and the text files of Keycloak 26.8.2.

1. **At your IdP**, find the id of a person that never changes and is never given to somebody else. Send it as an attribute of the SAML app. The IdP must send the same value as `externalId` over SCIM. With Microsoft Entra ID it is the object id, which its SAML tokens carry as `http://schemas.microsoft.com/identity/claims/objectidentifier` ([Microsoft](https://learn.microsoft.com/entra/identity-platform/reference-saml-tokens), read in its public repository on 2026-12-23).
2. **In the bridge realm**, open **Realm settings**, **User profile**, and press **Create attribute** to add `corp_id`. Under **Who can edit?** leave only **Admin**, not **User**. Keycloak ignores an attribute that is not in the profile, unless unmanaged attributes are turned on ([Keycloak](https://github.com/keycloak/keycloak/blob/26.8.2/docs/documentation/server_admin/topics/users/user-profile.adoc), read 2026-12-23). **If people could edit it, they could take the id of someone else.**
3. **In the `corp` provider**, add an **Attribute Importer** mapper: from your IdP's attribute to the user attribute `corp_id`, with **Sync mode override** `Force`.
4. **In the client `attenuo-console`**, on its dedicated scope, add a **User Attribute** mapper: **User Attribute** `corp_id`, **Token Claim Name** `corp_id`, type String, in the ID token. Leave **Multivalued** off, because attenuo refuses a list.
5. **In attenuo**, set `join_claim = "corp_id"` in `[admin_ui.scim]`.

Then check the value. Sign in as a test person, open them under **Users** in Keycloak, and compare their `corp_id` with `external_id` in `GET /admin/console/accounts`. If the claim is missing, the sign-in is refused and the server log says `join_claim_missing`. Do the [day-one test](console-scim.md#the-day-one-test).

Send groups over SCIM with the names or ids your IdP has. They need not be equal to the groups of the bridge, because a group in SCIM only ends sessions and never gives a role.

## Step-up through the bridge

For [risky actions](admin-console.md#step-up-a-recent-sign-in-for-risky-actions) attenuo asks for a fresh sign-in (`prompt=login`, `max_age=0`). In our test Keycloak passed this on: its SAML request carried `ForceAuthn="true"`, and the company's realm asked for the password again.

Two limits:

- **Your IdP decides whether to obey `ForceAuthn`.** If it ignores it, the step-up passes and nobody typed a password. attenuo cannot see this, because the sign-in time it gets is the bridge's. Check it (number 3 below).
- **`step_up_acr` would be the bridge's value**, not your IdP's. We did not test it through a bridge.

If you want the password at **every** sign-in and not only at a step-up, turn on **Force authentication** in the `corp` provider.

## Check it before you rely on it

Use a test person at your IdP.

| | Do this | Expect |
| --- | --- | --- |
| 1 | Put them in the viewers group and sign in | The console opens as viewer |
| 2 | Take them out of the group, sign out, sign in again | Refused with `console_login_no_role` |
| 3 | Sign in as an admin, wait 5 minutes, press a reload | Your IdP asks for the password or second factor **again**. If it does not, see the limits above |
| 4 | Sign in, disable them at your IdP, sign in again in the same browser | Your IdP refuses. If the console opens, step 3 of the setup is missing |
| 5 | In the `corp` provider, note the value of **Validating X509 certificates**. Turn **Use metadata descriptor URL** off if it is on. Replace the certificate with another one, such as the bridge realm's own from **Realm settings**, **Keys**. Save, then sign in | The bridge refuses the response ("Invalid signature in response from identity provider"). **If the console opens, signatures are not checked and anyone can sign in as anybody: stop, and turn on Validate Signatures.** Put the old values back afterwards |

## When a person leaves

Disabling someone at your IdP stops their **next** sign-in. Without [SCIM](#the-companys-user-id-for-scim) attenuo is not told, so a console session that is open goes on until it is idle for 15 minutes, or 8 hours after the sign-in, whichever comes first (the defaults). To end it at once, work through the [offboarding checklist](admin-console.md#when-a-person-leaves). Their `sub` is their user id in the bridge realm: open **Users** there and copy the **ID**.

## Run the test yourself

```sh
scripts/live-saml-bridge-smoke.sh
```

It needs docker, `curl` and `python3`. The first run pulls the Keycloak image from Docker Hub and builds the server; after that a run takes about a minute. It removes the container and the files it made. It is not part of CI.
