# Security review, pass 108

- Date: 2026-12-24
- Pull requests: [#757](https://github.com/attenuo-dev/attenuo/pull/757) (merged as `36f121cf`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [the plan](../design/byok-plan.md) (PR 8), [audit log](../concepts/audit-log.md), [CLI](../reference/cli.md)

## Scope and method

An export of a sealed audit log with its records opened, and the views of one entry, the lease tree, refunds and the automatic prune on such a log. No server has such keys yet, because `[encryption]` is refused at every start.

Two independent readings, by reading only. The first found SR-1708 to SR-1716 and asked for changes. The second found SR-1717 to SR-1723 and said to merge. SR-1724 came with a merge of the main branch and was found by its tests. The answers to the second reading had no independent reading. The project's own review read the source line by line after them, and each later merge.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 1 | 1 | 0 | 0 | 0 |
| Medium | 2 | 2 | 0 | 0 | 0 |
| Low | 9 | 7 | 1 | 1 | 0 |
| Info | 4 | 2 | 1 | 1 | 0 |
| Not recorded | 1 | 1 | 0 | 0 | 0 |
| **Total** | **17** | **13** | **2** | **2** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1708 | High | opened copy | There was no limit on how many opened copies run at once. It is High once tenants have keys of their own, and Medium with one key | Fixed before the merge |
| SR-1709 | Medium | opened copy | A withdrawn key was asked for again for each record | Fixed: once a minute for each key |
| SR-1710 | Medium | CLI | A copy written to a path under `/dev/shm` could be read by every user of the machine | Fixed: a file is made for its owner only |
| SR-1711 | Low | CLI | A failed copy behind a symbolic link stayed | Fixed in part: not for an opened copy. The clear export keeps its way |
| SR-1712 | Low | console | Two views took the header of an entry for its record | Fixed |
| SR-1713 | Low | both SDKs | The clients dropped what says that a value is not known | Fixed |
| SR-1714 | Low | lease tree | One record that does not open hid the whole tree | Fixed: that agent is empty, and the answer names its lease |
| SR-1715 | Low | docs | A server without encryption makes one more read | Accepted: the sentence is right now |
| SR-1716 | Info | docs | Three notes on a bad answer for one row, on a limit and on the look back | Fixed |
| SR-1717 | Low | CLI | A copy under `nohup` stopped with its terminal | Fixed on Linux. On another system the docs say that it stops |
| SR-1718 | Low | console | The words for an entry that did not open were not exact | Fixed |
| SR-1719 | Low | comments | Two comments on the status were behind | Fixed |
| SR-1720 | Low | docs | "Once in a copy" is once a minute | Fixed |
| SR-1721 | Info | CLI | A part of a copy can stay when it cannot be removed | Fixed: the command names it |
| SR-1722 | Info | opened copy | The limit of five minutes for a slow reader rests on the HTTP library | Accepted, with a test |
| SR-1723 | Info | texts | Small points | Fixed in part: one stays |
| SR-1724 | Not recorded | tests | A merge of the main branch broke a test file of the console | Fixed |

## Earlier findings

Compared with the merged code:

| ID | Severity | Status now |
|---|---|---|
| SR-760 | Info | Fixed: the automatic prune passes over the copies of the key records |
| SR-798 | Low | Fixed: without the key the answer has the clear header of the entry and says why, and leaves out only what it cannot know |
| SR-801 | Low | Fixed: the console asks whether an entry was opened before it compares its fields |

## Checks

The changes made by hand and the tests that caught them are in the plan. CI ran the tests on the merged code.
