# Security review, pass 106

- Date: 2026-12-24
- Pull requests: [#758](https://github.com/attenuo-dev/attenuo/pull/758) (merged as `0cb6fc41`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md), [high availability](../guides/high-availability.md), [pass 90](security-review-2026-12-24-pass90.md), [pass 92](security-review-2026-12-24-pass92.md)

## Scope and method

Deliveries to the outside sink that a dropped key signed count for the rollback check on every chain, up to the ceiling of that key. It is on the experimental Postgres store.

Ten independent readings of one version after another. The first two found SR-1661 and SR-1662, the third SR-1663 and SR-1664, the fourth SR-1665 and SR-1666, the fifth SR-1667 and SR-1668, the sixth SR-1669 and SR-1670, the seventh SR-1671, the eighth SR-1672 and the ninth SR-1673. The tenth found nothing and said to merge. No reading found a way for a dropped key to vouch for more than a node that restarts would trust. The project's own review read the source and the docs of the last fix, and the merge after it.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 5 | 5 | 0 | 0 | 0 |
| Low | 2 | 2 | 0 | 0 | 0 |
| Info | 0 | 0 | 0 | 0 | 0 |
| Not recorded | 6 | 6 | 0 | 0 | 0 |
| **Total** | **13** | **13** | **0** | **0** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1661 | Not recorded | deliveries, Postgres | The first rule went by the time at which a key was dropped, and that did not fit every order | Fixed before the merge: it goes by the ceilings |
| SR-1662 | Not recorded | deliveries, Postgres | The signers of ceilings that were dropped themselves later were not counted | Fixed |
| SR-1663 | Not recorded | deliveries, Postgres | An earlier ceiling whose signer is not known was used | Fixed |
| SR-1664 | Not recorded | start | The keys had to be read again at a start | Fixed |
| SR-1665 | Medium | ceilings | A stored ceiling of 0 held down a key that was listed and dropped again | Fixed |
| SR-1666 | Low | ceilings | Two smaller points on the same case | Fixed |
| SR-1667 | Medium | takeover | A node that had such a 0 in memory kept it at a takeover | Fixed |
| SR-1668 | Not recorded | docs | The text of the metric was not exact | Fixed |
| SR-1669 | Medium | docs | The high availability guide gave the wrong cause for a refusal | Fixed |
| SR-1670 | Low | server log | A warning came without need in a store with one chain | Fixed |
| SR-1671 | Medium | metric, docs | A higher ceiling was counted as a conflict, and the way out that the docs gave did not help | Fixed |
| SR-1672 | Medium | docs | That later reloads store a ceiling under more signers was missing | Fixed |
| SR-1673 | Not recorded | docs | Two sentences said too much | Fixed |

## Earlier findings

Compared with the merged code:

| ID | Severity | Status now |
|---|---|---|
| SR-1339 | Info | Fixed: the rows are read under the ceilings of dropped keys too |
| SR-1383 | Not recorded | Fixed in what was left: the rows of a key that was dropped with a stored ceiling count up to that ceiling |

## Checks

49 changes were made by hand, and each made a test fail. One case was left for the next change of the schema, and [pass 111](security-review-2026-12-24-pass111.md) has it. CI ran the tests on the merged code.
