# Security review, pass 110

- Date: 2026-12-24
- Pull requests: [#768](https://github.com/attenuo-dev/attenuo/pull/768) (merged as `197da043`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md) (section 4.17), [audit to SIEM](../guides/audit-to-siem.md), [pass 90](security-review-2026-12-24-pass90.md)

## Scope and method

What each chain is still owed at the outside sink is sent at a start and through the whole term, not only for the default chain and not only when a chain moves again.

Five independent readings in three rounds, by reading only. In the first, one read the server (SR-1776 to SR-1782) and one the store (SR-1783 to SR-1786), and both asked for changes. In the second, the reader of the server found SR-1787 and SR-1788 and said to merge, and the reader of the store found SR-1789 and more of SR-1786 and asked for changes. The third round was one reading of both. It found SR-1790 and SR-1791 and said to merge. The project's own review read the source and the docs before the last commits, and then what was new.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 0 | 0 | 0 | 0 | 0 |
| Info | 4 | 4 | 0 | 0 | 0 |
| Not recorded | 12 | 12 | 0 | 0 | 0 |
| **Total** | **16** | **16** | **0** | **0** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1776 | Not recorded | sink | A stop during the reload of a takeover left the job running | Fixed |
| SR-1777 | Not recorded | sink | A tenant turned off in the middle of a page got a lane that nothing stopped | Fixed |
| SR-1778 | Not recorded | sink | Recording a delivery again had no bound | Fixed |
| SR-1779 | Not recorded | sink | A panic ended the job for the whole term | Fixed |
| SR-1780 | Not recorded | server log | Errors were logged after the term had ended | Fixed |
| SR-1781 | Not recorded | sink | An anchor that came late stayed in the list of those that wait | Fixed |
| SR-1782 | Not recorded | tests | Three cases of the server had no test | Fixed |
| SR-1783 | Not recorded | sink | A receiver that refuses a copy it already has holds up the sink | Fixed as text: a breaking line and the guide say that a receiver must take it |
| SR-1784 | Not recorded | docs | The number of connections was wrong | Fixed |
| SR-1785 | Not recorded | store | The anchor of an imported section cost a read each time | Fixed |
| SR-1786 | Not recorded | tests | Cases of the store had no test, two of them also after the first fix | Fixed |
| SR-1787 | Info | sink | Three small points on the order of the steps: a tenant that is turned off right before, which wait is asked first, and a term that has ended | Fixed |
| SR-1788 | Info | docs, comments | Small points in texts and comments | Fixed |
| SR-1789 | Not recorded | docs | One sentence on what the store answers was not exact | Fixed |
| SR-1790 | Info | tests | An older anchor without its mark, and an anchor under a key that is not known on SQLite, had no test | Fixed |
| SR-1791 | Info | docs | The limit for keys that the node does not keep was not said | Fixed |

## Earlier findings

Compared with the merged code:

| ID | Severity | Status now |
|---|---|---|
| SR-1338 | Info | Fixed: the platform chain and every tenant's chain get what they are owed in the term that is served |

## Checks

The changes made by hand and the tests that caught them are in the design. One limit that this change named, on the first prune of an imported chain, was closed by the change of [pass 114](security-review-2026-12-24-pass114.md). CI ran the tests on the merged code.
