# Security review, pass 123

- Date: 2026-12-25
- Pull requests: [#790](https://github.com/attenuo-dev/attenuo/pull/790) (merged as `21c69ae2`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [the plan](../design/byok-plan.md) (PR 8), [config](../reference/config.md), [HTTP API](../reference/http-api.md)

## Scope and method

How many key bundles for an auditor a server makes at once, how often, how large one may be and how long its download may take now have bounds of their own. No server has such keys yet, because `[encryption]` is refused at every start.

One independent reading, by reading only. It found SR-1998 to SR-2003 and said to merge. Two lines of code changed after it. The project's own review read the source and the texts, and those two lines; the other tests rest on the independent reading.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 2 | 2 | 0 | 0 | 0 |
| Info | 4 | 1 | 1 | 2 | 0 |
| **Total** | **6** | **3** | **1** | **2** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1998 | Low | docs | How long tenants can hold the places of each other was not said | Fixed as text |
| SR-1999 | Low | docs | 64 MiB is the size of the text and not the most memory a bundle takes | Fixed as text |
| SR-2000 | Info | metrics | The help lines of two metrics do not name the bundles | Accepted: the metrics of a server without encryption keep their bytes |
| SR-2001 | Info | docs | Two sentences were not exact | Fixed |
| SR-2002 | Info | key bundle | An answer 503 costs its caller nothing, and each one writes a line to the log | Accepted: it is the same for an opened copy |
| SR-2003 | Info | tests | Four faults had no test, and one test rested on a clock of one second | Fixed in part: the clock is five seconds, the four are not tested |

## Earlier findings

None is closed by this change.

## Checks

21 changes made by hand each fail a test. They are in the plan. CI ran the tests on the merged code.
