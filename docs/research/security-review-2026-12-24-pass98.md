# Security review, pass 98

- Date: 2026-12-24
- Pull requests: [#734](https://github.com/attenuo-dev/attenuo/pull/734) (merged as `7b2b9c08`)
- Related: [ADR-0045](../decisions/0045-saml-and-scim-for-console-operators.md), [the plan](../design/saml-scim-plan.md) (PR 4), [pass 82](security-review-2026-12-24-pass82.md)

## Scope and method

The calls with which an identity provider creates, blocks and deletes accounts of console operators (SCIM), on a listener of its own. Every start still refused `[admin_ui.scim]` with this change, so no provider could call a server; the change of [pass 99](security-review-2026-12-24-pass99.md) lets a start take it.

Five independent readings. Two read the first version side by side, by reading only: one the listener (SR-1454 to SR-1467), the other the records and the store (SR-1468 to SR-1481); both asked for changes. The third read the whole change and ran tests and probes of its own, found SR-1482 to SR-1486 and more of three earlier points, and said to merge. The fourth read what had changed since, found SR-1487, SR-1488 and more of earlier points, and said to merge. The fifth read the last changes, found SR-1489 and SR-1490, asked for the fix of the first, two names in a test, and said that no further reading was needed after it. The project's own review read the whole source change and the docs, and then the last merges of the main branch.

The readers found no call that makes an account active without an audit record before it. No real identity provider was tried.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 2 | 2 | 0 | 0 | 0 |
| Low | 20 | 20 | 0 | 0 | 0 |
| Info | 15 | 11 | 0 | 4 | 0 |
| **Total** | **37** | **33** | **0** | **4** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1454 | Medium | limits | Too many wrong tokens from one address held up the right token too, and with it the block of a person | Fixed: a right token always passes. The limit only changes the answer to a wrong one |
| SR-1455 | Low | bodies | A readable `active: false` was lost when another value in the body could not be read | Fixed: what is not kept is skipped, whatever it is |
| SR-1456 | Low | bodies | A user under the schema's name in a form that is not read, or under `User` alone, was ignored with a success | Fixed: it is refused, and a readable `false` in it blocks |
| SR-1457 | Low | bodies | A `PATCH` operation whose path could not be read lost its `false` | Fixed |
| SR-1458 | Low | limits | Lookups could take all 64 places of the listener | Fixed: they take at most 48. The texts say what slow bodies can still do |
| SR-1459 | Low | tests | The places, the time of a body, TLS and the refused `Client-Cert` header had no test on this listener | Fixed |
| SR-1460 | Low | tests | No test held that a log line has no value of a call | Fixed |
| SR-1461 | Low | docs | The reference said that a refused call blocks all the same, also for answers after which nothing was read, and then the other way round for two that can come after the work | Fixed |
| SR-1462 | Info | fuzz target | It could not make the bodies that lose a `false` | Fixed |
| SR-1463 | Info | docs | `requests_shed_total` did not name this listener | Fixed |
| SR-1464 | Info | docs | The alert on calls that take access away missed some of them | Fixed, by the first row |
| SR-1465 | Info | docs | The form of `meta.location` was given as a rule of the RFC | Fixed: as a reading of it |
| SR-1466 | Info | bodies | A `$` in a path was refused | Fixed |
| SR-1467 | Info | docs | The design counted the listeners wrongly | Fixed |
| SR-1468 | Medium | accounts | An `active: true` that waited for its audit record could undo a block that came after it | Fixed: the store refuses it when the person was signed out since. Two calls at one moment can still have their records in the other order, and the reference says so |
| SR-1469 | Low | docs | The texts named a CLI command that does not exist | Fixed: it is `attenuo audit tail` |
| SR-1470 | Low | audit records | The provider's calls could use up the places kept for records that take access away | Fixed: only a call that ended somebody's access uses one. ADR-0035 says that a large sync can use them up |
| SR-1471 | Low | tests | A change that the store made before it gave an error had no test | Fixed |
| SR-1472 | Low | audit records | After a fault of the store some records were not exact, or missing | Fixed |
| SR-1473 | Low | audit records, docs | A record that allows a change can stand alone when the change was not made | Fixed: a second record follows also when the log could not say whether it took the first. The texts say when it can be missing |
| SR-1474 | Low | docs | With `unknown_accounts = "allow"`, a create that is refused does not block a person without an account | Fixed: the reference says so |
| SR-1475 | Low | docs | A page of the account list can miss a row that was made in the same second | Fixed: the texts say so |
| SR-1476 | Low | changelog | Changes of the public Rust API were not named, or with the wrong length of a list | Fixed |
| SR-1477 | Low | tests | No server test showed which calls use the kept places for records | Fixed |
| SR-1478 | Info | docs | The new audit filter was not named among those without an index | Fixed |
| SR-1479 | Info | docs | With tenancy on these records are read on another route | Fixed: the reference names it |
| SR-1480 | Info | accounts | Each create counts the rows of the issuer three times | Accepted: the number of accounts has a cap |
| SR-1481 | Info | start | A server with console sign-in and without the section makes one more query at a start | Accepted: a failure is a warning only |
| SR-1482 | Low | tests | No test held the rules of a TLS reload and of a refused takeover for this listener's certificate | Fixed |
| SR-1483 | Low | bodies | A `false` inside a list or an object that is the value of `active` was lost | Fixed: it blocks, and the call is refused. A first fix lost another `false` beside such a value, and that is fixed too |
| SR-1484 | Low | docs | `last_change` was described wrongly | Fixed |
| SR-1485 | Info | docs | A create that found no row can come after another one that was refused | Fixed as text in ADR-0045 |
| SR-1486 | Info | docs | Calls that wait for their audit record hold a place of the listener too | Fixed: the texts name them |
| SR-1487 | Info | comments, server log | A comment and an error line said more than is known | Fixed |
| SR-1488 | Info | bodies | `{"primary": false}` under `active` does not block, and the path `active.primary` does | Accepted: both calls are refused |
| SR-1489 | Low | tests | After a merge, the test that lists every start had two old names and would have failed | Fixed |
| SR-1490 | Info | bodies | A body with an unreadable item beside the right name in `schemas` is now taken | Accepted: it gives nobody anything |

## Earlier findings

Compared with the merged code:

| ID | Severity | Status now |
|---|---|---|
| SR-1195 | Low | Fixed: a test lists every call that starts a server with what it passes for the section, on SQLite and on Postgres |

## Checks

The tables of the changes made by hand, with the test that each one failed, are in the plan, PR 4. The new fuzz target `scim_body` ran without a crash. CI ran the tests on the merged code.
