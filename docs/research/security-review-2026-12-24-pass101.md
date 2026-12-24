# Security review, pass 101

- Date: 2026-12-24
- Pull requests: [#732](https://github.com/attenuo-dev/attenuo/pull/732) (merged as `f7f5abfe`)
- Related: [the plan for signatures](../design/kms-signer-plan.md) (section 2c), [configuration](../reference/config.md), [upgrading](../guides/upgrading.md)

## Scope and method

One limit on signatures for all tenants together, and time limits for the reads of the tenancy reloads. It is for servers with tenancy on, which a start still refuses.

Three independent readings. The first found SR-1550 to SR-1558, the second SR-1559 to SR-1565, and both asked for changes. The third found SR-1566 to SR-1572 and said to merge; it also made 32 changes by hand to see which test fails: 29 were caught, two were not, and one changes nothing. The answers to it had no independent reading. The project's own review read the whole change at the commit of the third reading, and then the commits and merges after it.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 5 | 5 | 0 | 0 | 0 |
| Low | 12 | 11 | 0 | 1 | 0 |
| Info | 6 | 4 | 0 | 2 | 0 |
| **Total** | **23** | **20** | **0** | **3** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1550 | Medium | keys reload | A higher or removed signature limit could not go in force while the audit log was full, since the signer was tested at the old rate first | Fixed before the merge |
| SR-1551 | Medium | keys reload | The limit of 10 seconds for a read of key files counted the work on the keys too | Fixed: it counts the reads |
| SR-1552 | Medium | takeover, docs | With a low limit a takeover can leave tenants without keys, and the docs and the warning gave a wrong number | Fixed: both give what a takeover needs |
| SR-1553 | Low | keys reload | Reads that never end could fill the places that all tenants share | Fixed: a tenant has places of its own, within a number for the process |
| SR-1554 | Low | docs | The time a takeover takes was wrong | Fixed |
| SR-1555 | Low | keys reload | Many keys reloads of one tenant could take the places of the others | Fixed, with the sentence of the threat model |
| SR-1556 | Low | requests | A request to a tenant whose files came late waited with no limit | Fixed: it has one, and the docs say what the answer is |
| SR-1557 | Low | tests | 7 of 28 changes made by hand failed no test | Fixed |
| SR-1558 | Info | server log, docs | A change of the limit was shown nowhere, and a comment and the guides were behind | Fixed |
| SR-1559 | Medium | requests | The limit of a route's reads counted each read and not all of them | Fixed: all reads of a request share one time |
| SR-1560 | Medium | keys reload | A read that had its answer still counted as running. It made a test fail at random and is Low for a server | Fixed |
| SR-1561 | Low | takeover | Slow keys reloads that wait in line added up for a takeover, and the term was asked for after the read | Fixed |
| SR-1562 | Low | threat model | A number was too small | Fixed |
| SR-1563 | Low | docs | The part of the limit that the audit log keeps for itself was not named | Fixed |
| SR-1564 | Info | signature limit | One request for a signature looks at every tenant | Accepted: the work is small |
| SR-1565 | Info | tests | Seven changes made by hand failed no test | Fixed |
| SR-1566 | Low | docs | After a higher limit a signature can still wait up to a second | Fixed as text |
| SR-1567 | Low | requests | Four reads of a route that never end leave the tenant without its files until a restart | Accepted: the bound is meant, the docs say so, and the server's log names it |
| SR-1568 | Low | tests | The test of the prefix looked in the wrong direction | Fixed |
| SR-1569 | Low | keys reload | Two kinds of reload did not ask for the term of the node before they read | Fixed |
| SR-1570 | Info | signature limit | What a tenant may use after a quiet time differs a little from the text | Accepted |
| SR-1571 | Info | docs | A sentence on the share of the audit log was not exact | Fixed |
| SR-1572 | Info | signature limit | A share that is known under another name could go unnoticed | Fixed: a check fails for it |

## Earlier findings

None is closed by this change.

## Checks

CI ran the tests on the merged code.
