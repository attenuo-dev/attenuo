# Security review, pass 99

- Date: 2026-12-24
- Pull requests: [#749](https://github.com/attenuo-dev/attenuo/pull/749) (merged as `9ea220de`), [#752](https://github.com/attenuo-dev/attenuo/pull/752) (merged as `8d6664b6`)
- Related: [ADR-0045](../decisions/0045-saml-and-scim-for-console-operators.md), [the plan](../design/saml-scim-plan.md) (PR 5 and PR 6), [the guide](../guides/console-scim.md), [pass 98](security-review-2026-12-24-pass98.md)

## Scope and method

The calls for groups, and the end of the refusal at a start: `[admin_ui.scim]` is accepted now, as experimental and off by default. With it the guides for operators and the section of the threat model. No release has it yet. It stays refused beside `[encryption]`.

Six independent readings of the code. Two read the first version side by side and ran tests and servers of their own: one the calls (SR-1491 to SR-1500), the other the system (SR-1501 to SR-1508 and more of two of the first); both asked for changes. Two more read the version with the fixes, by reading only: the one of the calls found SR-1509 to SR-1513 and asked for changes, the one of the system found SR-1514 to SR-1520 and said to merge. The fifth read what had changed since, found SR-1521 to SR-1523 and what is left of SR-1510, and said to merge. The sixth read the last commit, found SR-1524 to SR-1526, asked for the fix of the first, and said that no further reading was needed after it.

The guides had three readings of their own, by reading only; the last is a part of the sixth. The first found SR-1527 to SR-1540, the second SR-1541 to SR-1544 and more of earlier points, and both asked for changes. The third said to merge.

No reader found a call that gives a role or a session. No real identity provider was tried, and no command of the guides was run against one.

The project's own review read all the source of the first change outside its tests at the final commit; the tests rest on the independent readings. Of the second it read every changed line, and compared twelve statements on Entra ID with Microsoft's own pages again. The page on Okta says itself that nothing on it was checked.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 7 | 7 | 0 | 0 | 0 |
| Low | 29 | 27 | 1 | 1 | 0 |
| Info | 18 | 15 | 1 | 2 | 0 |
| **Total** | **54** | **49** | **2** | **3** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1491 | Medium | groups | A group as a member of a group, with no readable id, was dropped with a success, and a mark that the list is incomplete was cleared | Fixed: it is refused, and the mark is set |
| SR-1492 | Low | groups | One item with very many `value` keys took quadratic time | Fixed: the time grows with the length |
| SR-1493 | Low | groups, accounts | `Group.members` and `User.active` were taken for unknown names, with a success | Fixed: refused, and whom the value takes out is signed out |
| SR-1494 | Low | groups | A removal in which a part is not read signed nobody out, and nothing said so | Fixed: each id that can be read counts, and a removal with none is logged |
| SR-1495 | Low | limits | The bound on long bodies counted their text and not the memory they take | Fixed |
| SR-1496 | Low | docs | The reference named a 408 where the answer is a 503 | Fixed |
| SR-1497 | Low | changelog | It gave two lengths for one public list | Fixed |
| SR-1498 | Info | groups | An `add` without its value did not set the mark | Fixed |
| SR-1499 | Info | answers | A refused removal said that somebody was not taken as a member | Fixed |
| SR-1500 | Info | fuzz target | It did not ask that each item of a list is taken or refused | Fixed, with a property test beside it |
| SR-1501 | Medium | store | The provider's calls could use up the connections that the gateway needs | Fixed: at most one call on SQLite and four on Postgres is inside the store. What is left is in ADR-0045 |
| SR-1502 | Low | docs | A deleted account was said to show its groups | Fixed |
| SR-1503 | Low | changelog | An entry still said that the section cannot be set | Fixed |
| SR-1504 | Low | store, Postgres | At the largest caps one statement can pass the store's own time limits | Fixed as text: the reference says which limits to raise. A wait for the lock is now a 503 that changed nothing |
| SR-1505 | Info | tests | No test had a sign-in that crosses a takeover | Fixed |
| SR-1506 | Info | config | A missing key was reported in the wrong section | Fixed |
| SR-1507 | Info | docs | The list of design pages still called the plan not built | Fixed |
| SR-1508 | Info | provider's tokens, tenants | A tenant that a reload refuses keeps the operators it had, also one that has the provider's token now | Fixed in part: the reference says so, and the answer names the tenant. Whether it stays so is open before tenancy is turned on |
| SR-1509 | Medium | accounts | A block that went ahead of a waiting `active: true` was undone by it, and both were answered with a success | Fixed: calls have a number from their arrival, also while a takeover runs, and the older one changes nothing and gets a 409 |
| SR-1510 | Low | groups | Changes of one group could be made in another order than they arrived, and a sign-out was lost | Fixed in part: they are made one at a time, in the order in which their bodies had come in full. A long list whose body comes slowly can still come after a later change, and ADR-0045 says so |
| SR-1511 | Info | docs | Nothing said that a page of groups has no bound on memory of its own | Fixed |
| SR-1512 | Info | tests | No test compared the server's own reader of bodies with the JSON library | Fixed: a property test and the fuzz target do |
| SR-1513 | Info | groups | An empty list beside a path that names one member was refused | Fixed: it is a removal of that member |
| SR-1514 | Low | store | Lookups, creates and lifted blocks could wait without end behind long lists | Fixed: each line has its turn |
| SR-1515 | Low | limits | The wait for room used up the time that a long body has to arrive | Fixed |
| SR-1516 | Low | audit records | A panic after a change would have lost its record without a trace | Fixed |
| SR-1517 | Info | docs | The reference said that every 503 changed nothing | Fixed |
| SR-1518 | Info | docs | ADR-0045 was not exact on when a call takes its place in the store | Fixed |
| SR-1519 | Info | tenants | The test that tenants' operators are compared with the provider's tokens knew one spelling only | Fixed: a type makes sure of it, and a place that forgets the comparison does not compile |
| SR-1520 | Info | metrics | Nothing showed how many calls wait for the store | Fixed: `scim_store_calls` |
| SR-1521 | Low | accounts | A block that is made late can undo an `active: true` that arrived after it | Accepted: that is the safe side, until the next sync, and ADR-0045 says so |
| SR-1522 | Info | accounts | A provider that sends the same `active: true` again after the 409 lifts the block | Accepted: what is sent after the answer counts, and the reference says so |
| SR-1523 | Info | docs | Two texts on the time of a body were not exact | Fixed |
| SR-1524 | Medium | build | Two test helpers would have failed the lint without the Postgres feature | Fixed |
| SR-1525 | Low | docs | ADR-0045 said of one case that it needs two calls at once, and it does not | Fixed |
| SR-1526 | Info | docs | Two texts say that a list keeps the order in which bodies had come in full, and it is that in which they were read | Accepted: the difference is a moment |
| SR-1527 | Medium | guide | It did not say that the lists of accounts and groups have pages, so a comparison could end after the first 100 | Fixed: it says to read all pages, and how |
| SR-1528 | Medium | guide | On Postgres a restart with a changed section leaves no node serving until the change is accepted, and the guide did not say so, at first also not for one server | Fixed, with the steps for several nodes and for one |
| SR-1529 | Medium | docs | The security status still said that every start refuses the section | Fixed: `docs/status.md` and `README.md` |
| SR-1530 | Low | guide | A step after a restore could be read as deleting the account of a group's member | Fixed |
| SR-1531 | Low | guide | It said that a refused `PUT` gives the state `held`, and it is `inactive` | Fixed |
| SR-1532 | Low | guide | A command that fetches a group could write an empty list after an error | Fixed: it fails, and the text says when not to send the file |
| SR-1533 | Low | guide | Some statements on the providers had no source | Fixed: with a source, or marked as not checked |
| SR-1534 | Low | guide | Two of the three provider pages said nothing on a restore | Fixed |
| SR-1535 | Low | guide | The answers 404, 408, 429, 503 and 507 were missing where the person on call looks, or with the wrong advice | Fixed |
| SR-1536 | Low | guide | Nothing said what to do when everyone is blocked at once | Fixed |
| SR-1537 | Low | guide | Nothing said that a mistake in the section stops the whole server at a start | Fixed |
| SR-1538 | Low | threat model | Four limits were missing, one of them that no real provider was tried | Fixed |
| SR-1539 | Low | threat model | It said that the audit log names every change | Fixed: a record that cannot be written is in the server log and counted |
| SR-1540 | Low | guide | Small gaps in the steps for tokens and groups | Fixed |
| SR-1541 | Low | guide | It did not say that a person may still have access after a call that failed | Fixed |
| SR-1542 | Low | guide | It advised a larger pool, which gains nothing at the default | Fixed |
| SR-1543 | Low | guide | The way back came before the warning that belongs to it | Fixed |
| SR-1544 | Info | docs | Small points in texts | Fixed |

## Earlier findings

These five were open before the account check at a console sign-in is turned on. Compared with the merged code:

| ID | Severity | Status now |
|---|---|---|
| SR-1172 | Info | Fixed: the reference says what the account check adds to the callback and the step-up |
| SR-1175 | Low | Fixed: the provider's tokens are compared with those of the tenants' operators at a start, at a tenants reload and at a takeover |
| SR-1179 | Low | Fixed: the high availability guide and the HTTP reference say what the digest covers and how to change a token on every node |
| SR-1188 | Info | Fixed: the log line names all four settings |

The fifth, SR-1195, was fixed by the change of [pass 98](security-review-2026-12-24-pass98.md). No other is open for it.

## Checks

The tables of the changes made by hand, with the test that each one failed, are in the plan, PR 5. Tests run on SQLite and on Postgres with two nodes, with takeovers in the middle of a call. CI ran the tests on the merged code.
