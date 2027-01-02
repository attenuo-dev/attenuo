---
status: accepted
date: 2026-12-26
decision-makers: [7Mudit]
consulted: []
informed: []
---

# ADR-0050. A console sign-in in progress is kept in the browser, sealed, and takes a place on the server only while the identity provider is asked

## Context and Problem Statement

A console sign-in ([ADR-0039](0039-multi-tenancy-and-console-sso.md) section 9) starts before anyone knows who is signing in. The server keeps a row for each sign-in in progress, for at most 10 minutes: at most 8 for one client address and 1,024 in all. Past that, older ones give way.

Behind a reverse proxy or an SSH tunnel every browser has the same address, so all operators share 8 places, also with clients that have no account. How can sign-ins of people behind one address not depend on what others there start?

## Decision Drivers

- A client with no account must not decide whether an operator can sign in.
- What a sign-in is protected by today stays: only the browser that started it finishes it, it is used once, it ends after 10 minutes, a revocation cancels it, and the database alone cannot finish one.
- It works with every provider that speaks OpenID Connect with PKCE, and with no change at the proxy.
- On several nodes a sign-in goes on when another node takes over.
- Clients with no account must not use up what the provider allows the console: when the provider refuses the console's calls, nobody signs in.

## Considered Options

1. Keep the sign-in in progress in the login cookie, sealed; take a place only while the provider is asked, in turns; keep places for browsers that signed in before.
2. The same without places for known browsers.
3. Keep the rows, with larger numbers or a shorter life.
4. Count by an address that the proxy names in a header.
5. Let the provider sign its answer (JARM, or an ID token in the redirect), and check that before anything else.

## Decision Outcome

Chosen option: 1, because it is the only one under which what clients with no account do cannot reach the sign-in of an operator who used this browser before, and it needs nothing of the provider or the proxy.

### 1. The start keeps nothing

`GET /admin/ui/login` and `POST /admin/ui/step-up` write nothing to the store. The login cookie (`__Host-attenuo-login`, `HttpOnly; Secure; SameSite=Lax; Path=/`, as today) holds a version, 32 random bytes made for this sign-in, and a sealed part of a fixed length:

| Sealed | Why |
| --- | --- |
| when it started | it ends 10 minutes later, and a step-up needs a sign-in no older than its start |
| the store's *cancel counter* and its change counter at the start | see section 3 |
| for a step-up, the SHA-256 of the session id (zeros otherwise) | as today |

It is about 145 characters long, for a sign-in and a step-up alike. Three values are not in it: `state`, `nonce` and the PKCE verifier. The server derives each from its key and the 32 random bytes, under a label of its own. So neither the cookie nor what the provider and its logs see gives the verifier.

The seal is AES-256-GCM. Its key and its nonce are made for this one cookie with HMAC-SHA256 from the server's key and the 32 random bytes, each under a label of its own, so the number of starts sets no limit. One rule keeps it sound: the server seals only under random bytes it has just made itself, and under bytes that came in a request it only opens. No cookie is ever sealed again, to renew it or to change a value. The version, the issuer, the client id and the `redirect_uri` are bound in as associated data: nobody can change a part of the cookie, and a change of these settings ends the sign-ins under way. A start reads the two counters from the memory of the leader and does not touch the store. They need no more care than that: a counter that is behind can only end a sign-in, since section 3 compares it in the store.

**The server's key** is derived, under a label of its own, from a secret that only a holder of the issuer key has. Which bytes that is depends on the `[issuer]` key only, never on a delegated token key, an audit key or a second key:

| `[issuer]` key | The secret |
| --- | --- |
| Ed25519, from a file | the key's 32 byte seed, so that the file's form makes no difference |
| Ed25519, in a key service that signs one message always the same | its signature over a fixed message in a reserved context, made once at start and never published ([ADR-0035](0035-external-signer.md)) |
| a key whose signatures differ each time (ES256, some hardware modules) or ML-DSA | the file `secret_material_path`, the same on every node, once such an issuer key is supported ([ADR-0047](0047-tokens-signed-with-es256.md), [ADR-0048](0048-post-quantum-cryptography.md)) |

So every node with the same issuer key has the same secret, and a sign-in started before a takeover ends on the new leader. As for DPoP nonces, a keys reload keeps the secret until the next restart. A restart with another issuer key, or a takeover by a node that started with another one, ends the sign-ins under way: the person starts again.

### 2. The callback asks the provider in turns

The callback first checks, with no store and no provider: that the cookie opens, that it started at most 10 minutes ago and at most 60 seconds ahead (the clocks of two nodes may differ), and that `state` is the one derived from the cookie. A request that fails is refused there. An `error` answer of the provider ends there too. A step-up's cookie can raise the one session it names and do nothing else: when that session has ended, or belongs to another account (issuer and subject) than the one that signed in, the callback is refused and never goes on as a plain sign-in. (The session's own cookie is `SameSite=Strict`, so the browser does not send it with the callback; the sealed digest takes its place, as today.)

Then it needs a place, since only the provider can say whether a code is real:

- **By number.** At most 48 callbacks ask the provider at once: **32** places for any browser and **16** kept for known ones (section 4). They are counted in the memory of the leader, the only node that serves these routes.
- **By rate.** The open places start at most **3** calls a second, with a burst of 32, and the kept ones 1 a second, with a burst of 16. That is at most 288 in a minute. The smallest published limit found for a hosted provider is 300 a minute, and it counts the redirects of real sign-ins and the provider's other applications too, so 288 is not safe everywhere. A config key therefore sets the open rate, lower or higher. When the token endpoint answers 429 or a server error, the open places pause first.
- **Waiting.** A callback with no place waits, at most 10 seconds. At most 256 wait for the open places. Places go to the waiting addresses in turns, so one address cannot hold back another; when 256 wait, the newest of the address with the most gives way. Known browsers and step-ups never wait there: they have a room of 64 of their own, with turns by account.
- **No place.** The answer is 503 `console_sign_ins_full` with `Retry-After`. The cookie is kept then, so a reload tries the same sign-in again.
- **When the client goes away** while it waits, its turn is given back. From the moment it has a place a callback runs to its end, as today.
- **One callback at a time** for one sign-in, given back on every way out.

The place is given back when the provider's answer is in, before anything is written.

### 3. Used once, and cancelled by a revocation

**Used once.** The transaction that makes the session, or raises one at a step-up, also inserts the SHA-256 of `state` as a marker. It is a unique key, so the insert itself refuses a second one. A marker stays for 20 minutes from the start of the sign-in, longer than any node still opens the cookie, also when two clocks differ. So of two callbacks of one sign-in, at the same moment or later, at most one succeeds, on every node, whatever the provider does. Such a marker exists only after a full sign-in at the provider that a role mapping admitted, and each comes with an audit record, so it needs no bound of its own. A callback that failed is not kept: a second one needs a new valid code for the same `nonce` and verifier, from the same browser, and that is an ordinary sign-in. The provider refuses a used code as well ([RFC 6749](https://www.rfc-editor.org/rfc/rfc6749) section 4.1.2); this decision does not depend on it.

**Revocation.** `POST /admin/console/sessions/revoke`, and a change of the settings that tie a sign-in to an account, cancel every sign-in in progress. They add one to the *cancel counter* in their transaction. The transaction that makes a session compares it with the one in the cookie and makes none when they differ. So either the session was made first and the revocation ends it, or it is not made. No clock is compared. The change counter does for one account what it does today ([ADR-0045](0045-saml-and-scim-for-console-operators.md)).

### 4. Known browsers

A finished sign-in sets a second cookie, `__Host-attenuo-browser` (`HttpOnly; Secure; SameSite=Lax; Path=/`, 30 days, a new one at each sign-in). It is sealed like the login cookie, with a key and labels of its own, and holds a keyed tag of the account, the day, and whether all roles of the account came from tenants. It gives no access of any kind: a request with it alone is a request with nothing. Its one use is at the callback, where it gives the browser one of the 16 kept places. A step-up is known by its session and needs no such cookie.

Known is not the same as harmless, so three bounds hold:

- one account has at most 2 of the 16 at a time;
- accounts whose roles all come from tenants have at most 8 together, so tenants cannot take the places of the platform's operators;
- after 3 refused codes in a row, the browsers and step-ups of that account count as unknown for 10 minutes, and the log names the account.

An operator who leaves keeps at most the use of 2 places for up to 30 days, and no way to sign in. After a restart with another issuer key these cookies no longer open, and browsers count as unknown until their next sign-in.

### Consequences

- Good, because the number of sign-ins that others start no longer matters to anyone. A start costs the server a few HMACs and one small encryption.
- Good, because sign-ins behind one proxy or tunnel no longer share 8 places, and an operator who signed in here before has places that a client with no account cannot take.
- Good, because the calls to redeem a code are bounded by number and by rate, whatever clients send.
- Good, because a part of the store goes away: the rows of sign-ins in progress, their two bounds and their taken state.
- Bad, because a first sign-in from a new browser can still wait or be refused while a client behind the same address keeps sending callbacks, and a few a second are enough for that. A client with about 30 addresses (an IPv6 /64 counts as one) can do the same to first sign-ins from every address. The bound on calls to the provider has this price; known browsers do not pay it. A request limit for each client on `/admin/ui/login` and `/admin/ui/callback` in the proxy in front bounds that.
- Bad, because the operator's browser keeps one more cookie. It names the account by a tag that only the server can work out.
- Bad, because it needs a new schema version, and sign-ins under way at the upgrade must start again.
- Neutral, because the server no longer knows how many sign-ins are in progress. It counts callbacks: under way, waiting, refused for room.

### Confirmation

Tests on every store: a start writes nothing; a cookie with any part changed, one sealed under another key, a cookie of another issuer or client, an old one and one from the future are refused before the provider is asked; two callbacks of one sign-in at once and one after the other give one session, with a test provider that takes a code twice; a revocation between start and callback, and between the provider's answer and the session, leaves no session; two callbacks on Postgres whose transactions overlap give one session; a sign-in started on one node ends on the next leader. For the places: with every open place and the queue held by one address, a sign-in of another address and one of a known browser at the same address both end; the test provider never sees more than 48 calls at once, nor more than the rate allows in a minute; a 429 pauses the open places and not the kept ones; an account with three refused codes, and tenants' accounts together, do not close the kept places to others; an account that signs in without a pause delays another by no more than one turn; a place, a turn and the hold on a sign-in are free after every way out, a client that goes away included. A step-up's cookie whose session has ended, or whose sign-in is another account's, is refused and makes no session. For the key: two servers with the same issuer key, from a file or from the same key service, open each other's cookies, with the key file in either PKCS#8 form, and with another delegated token key and audit key on each.

## Pros and Cons of the Options

### 2. Without places for known browsers

- Good, because there is no second cookie.
- Bad, because everyone behind one address competes for the same places and the same rate, and a client with no account can keep them busy with few requests.

### 3. Larger numbers or a shorter life

- Good, because it is a change of two numbers.
- Bad, because it only moves the point where it starts. A shorter life also cuts off people who need minutes for their second factor.

### 4. An address from a proxy's header

- Good, because each browser behind a proxy counts for itself.
- Bad, because it does not help an SSH tunnel, where there is no such header.
- Bad, because the server must then know which peers may name an address. That is a wider question, for every limit that counts by address, and needs a decision of its own.

### 5. An answer signed by the provider

With [JARM](https://openid.net/specs/oauth-v2-jarm-final.html) the redirect carries a signed JWT, and with an ID token in the redirect (`response_type=code id_token`) a signed ID token. Either shows that the provider sent the answer before a place is taken.

- Good, because no call to the provider is made for a made-up code.
- Bad, because many providers have no JARM, and an ID token in the redirect comes back as a form post from another site, which needs a login cookie with `SameSite=None`, or in the fragment, which puts it in the reach of scripts and history.
- It can be added later for providers that have JARM, on top of this decision.

## More Information

- Not part of this decision: the bounds on sessions (8 per account, 4,096 in all), which only people with an account can fill.
- It is built in two parts, the sealed cookie with the turns and the rate, then the places for known browsers, and both go into the same release: the rate alone would let a few requests delay everyone at an address.
- The counts of places are fixed numbers and no config keys at first; the open rate has a key.
- The rate comes from [Auth0's limit for free tenants](https://auth0.com/docs/troubleshoot/customer-support/operational-policies/rate-limit-policy/rate-limit-configurations/free-public), read 2026-12-26. Okta shows its limits in each customer's dashboard, and for Entra ID no number was found.
- ADR-0039 section 9 and the [admin console design](../design/admin-console.md) describe the rows this replaces. Both get a dated note when it is built.
- 2026-12-26: both parts are built. The code follows the text above, and is more exact in these points:
  - **Counters at a start.** The leader reads the two counters from the store when what it has of them is more than a second old, with one read at a time for all starts, and forgets them when it changes them itself. A value that is behind can only end a sign-in.
  - **A restored backup.** The first start on a restored SQLite backup raises the cancel counter by more than any number of revocations could have, so a sign-in that was cancelled after the backup stays cancelled.
  - **A step-up's account.** The login cookie of a step-up also seals the keyed tag of the session's account and whether all roles of the account came from tenants, so that its callback finds its places without the store. Every login cookie is 165 characters long, and the browser cookie 101.
  - **Tenants in the kept places.** Accounts of tenants and all others take turns as two groups, and accounts of tenants give way first in a full room while they hold more than half of it.
  - **Refused codes.** An answer that refuses the console's own client (401, or `invalid_client`) says nothing of the account and is not counted. A 429 or a 5xx is not counted either, since an outage of the provider would then make every account unknown; with a provider that answers a made-up code with a 5xx, an account is bounded by its 2 places and the rate alone. When the third code in a row is refused, the callbacks of that account that wait for a kept place are answered 503 and come back as unknown.
  - **The log** names the account by its keyed tag. The line of each finished sign-in has the same tag beside the issuer and the subject.
- 2027-01-01: when the third code in a row is refused, the callbacks of that account that wait leave the room at once. They take no kept place, so the rate stays for the other accounts.
- 2027-01-01: the session cookie is signed under the same key. It was the session's id alone, 32 random bytes, and each one had to be looked up. Now:
  - **Form.** `v1.` and base64url of the id, the latest end of the session, a keyed tag of the account (16 bytes from issuer and subject, under a label of its own, so it is not the tag in the browser cookie), a mark of one byte and an HMAC-SHA256 over these and the associated data of the other two cookies, under a label of its own. Nothing in it is hidden from its browser, so it is not sealed. A cookie of another length is not decoded, and the HMAC is compared in constant time.
  - **What it decides.** Only whether the store is asked. A cookie that no server with this key and these settings made, or whose time has passed, gets the answer of a cookie of no session, without a turn and without the store. Whether a session lives is for the store alone to say, and the account of its row must give the tag in the cookie.
  - **The mark** is 1 when all roles of the account came from tenants' files at the sign-in, else 0, as in the browser cookie; another value is no cookie of this server. It is there for the line in which look-ups wait for a turn, and for nothing else: what an account may do is worked out from the store at each request. It is as of the sign-in: an account that gets a role of the platform later has the tenants' place in the line until it signs in again, and one that loses it has the platform's for `session_max_hours` at most.
  - **Turns by account.** Look-ups wait in the kind of line that the kept places have (section 4), with the tag as the account: the turns go round the accounts, one account has at most a quarter of them at a time, at least one, and in a full line the newest of the account with the most waiting gives way. An account with more than that waits and is not refused, since a page sends several requests at once. The line has no rate: a turn is a read of our own database, not a call to the provider. Accounts of tenants may have all turns when nobody else waits; they take turns with the others, so while an operator of the platform below their share waits, at most one of the tenants' turns comes before theirs, however many of them wait. A turn is held for the store call only. In front of a tenant's admin share the console has a second line of this kind, one for each tenant. Only a request whose session has a role in the tenant comes to it, so the look-up is made before, and its result goes on to the handler. There a turn is held as long as the place in the share, one account has at most a quarter, at least two (an audit verify can hold one for long), and the mark plays no part. A token takes its place in the share as before. The log names an account with many waiting, by its tag, and the line of each finished sign-in has that tag too.
  - **Nodes with different keys.** The rule is the one for sign-ins in progress: the key is the issuer's at the start. Two nodes that started with different ones, for example because the key file was replaced between the two starts, do not take each other's session cookies, so a takeover asks for a sign-in. The row stays until its idle end, and a server with the first key takes the cookie again until then. A reload of the keys changes nothing before the next start.
  - **One reader.** One function reads the cookie, and a test fails when another place does.
  - **Cost.** Everyone signs in once after the upgrade. Cookies of the old form are not taken for a while, since each would have to be looked up.
