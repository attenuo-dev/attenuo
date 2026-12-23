# Security review, pass 70

- Date: 2026-12-23
- Pull requests: [#665](https://github.com/attenuo-dev/attenuo/pull/665) (merged as `de75a058`)
- Related: [ADR-0045](../decisions/0045-saml-and-scim-for-console-operators.md), [its plan](../design/saml-scim-plan.md) (PR 2), [ADR-0040](../decisions/0040-customer-held-encryption-keys.md)

## Scope and method

The store of the accounts and groups of console operators: schema 22, the rules that say who is signed out, the check of the account at a sign-in and a step-up, and all of it beside sealed console sessions. No server fills these tables yet. There is no SCIM endpoint and no config key for one, so nothing listed here can be reached in a release.

Four independent readings. Two read the first version side by side: one the rules (SR-918 to SR-921), the other the storage (SR-922 to SR-925, and SR-918 again, which the first reader had as Low and the second as Medium). Both asked for fixes and ran tests, changes made by hand and random sequences. The third read the whole change and then the fixes, found SR-926 to SR-929, all on texts, and asked for those to be fixed. The fourth read the change after it was merged with the sealed console sessions of [pass 65](security-review-2026-12-23-pass65.md), by reading only, found SR-930 to SR-936 and said to merge. The fixes made after it, to texts and one test, have no independent reading. The project's own review before the merge read the production code and the docs of the final change whole, and its tests in part.

No reader found a sequence in which a person who was blocked, deleted or taken out of a group keeps or gets a session after a call that the store completed.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 2 | 2 | 0 | 0 | 0 |
| Low | 7 | 7 | 0 | 0 | 0 |
| Info | 10 | 7 | 0 | 3 | 0 |
| **Total** | **19** | **16** | **0** | **3** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-918 | Medium | account rules, Postgres | A text that the database cannot store took back the block or the removal in the same call | Fixed: such a text is a refused part of the call on every store, and is not sent to the database |
| SR-919 | Low | account rules | A create of an account could not say that another part of the call was refused | Fixed: it has a field and an answer of its own |
| SR-920 | Low | tests | Two rules could be broken with every test green: an update of a deleted account, and a person taken out after the list that completes a group | Fixed |
| SR-921 | Info | group rules | What a whole list beside members that cannot be read does was not said | Fixed: the text tells the caller how to send such a list |
| SR-922 | Low | tests, Postgres | No test held the row lock that keeps the mark of an incomplete group | Fixed |
| SR-923 | Low | tests | Three statements could lose the issuer with every test green | Fixed |
| SR-924 | Info | account store | The delete of a group named its id and not its issuer | Fixed |
| SR-925 | Info | docs | A comment counted too few paths that change sessions without the lock | Fixed |
| SR-926 | Low | docs | The lock order was stated for every path, and a change of the join settings does not keep it | Fixed: the texts name that path and why it is safe |
| SR-927 | Info | docs | What a refused create does for a deleted account was not exact in the ADR | Fixed |
| SR-928 | Info | docs | `store import` writes the state row without the lock that the text named | Fixed: the text speaks of a running server |
| SR-929 | Info | docs | The reason why that order is safe could be misread | Fixed |
| SR-930 | Medium | docs, plan | ADR-0045 said that the account tables are empty while SCIM is off, and they are not once it was on; the planned start rule for encryption rested on it | Fixed in the ADR and the plan: encryption is to refuse a store that has accounts or groups |
| SR-931 | Low | tests | The test that a block needs no key left out three ways to end sessions | Fixed for a delete and a change of the join settings; a create that blocks uses the same code |
| SR-932 | Low | docs | Three sentences on ending sessions of an encrypted platform did not know the new accounts | Fixed |
| SR-933 | Info | sealed sessions | A step-up for another account of the provider gets the keys ready before it is refused | Accepted: nothing is written |
| SR-934 | Info | docs | The text on the order of session rows left out a create | Fixed |
| SR-935 | Info | tests, Postgres | No test holds the ordered lock in the second look at an account's cap | Accepted: without it a transaction is run again |
| SR-936 | Info | tests | No case changes an account between getting the keys and the transaction | Accepted: the same rule is tested without keys |

## Checks

The rules run in one conformance suite on the memory, SQLite and Postgres stores, with races held open on Postgres. The changes made by hand and the test that each one fails are in the plan. How accounts and groups are to be stored on an encrypted platform is not decided; until it is, SCIM and encryption are to refuse each other at start.
