# Security review, pass 143

- Date: 2026-12-25
- Pull requests: [#812](https://github.com/attenuo-dev/attenuo/pull/812) (merged as `a3e4af3a`)
- Related: [HTTP API](../reference/http-api.md), [deploying](../guides/deploying.md)

## Scope and method

With the Postgres store, which is experimental, the metrics and `/readyz` show the state of the checkpoint signer, as they do with SQLite. No release has this change yet.

One independent reading, by reading only. It found SR-2306 to SR-2314 and said to merge. What changed after it had no independent reading. The project's own review read the whole change, source and tests.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 4 | 3 | 0 | 1 | 0 |
| Info | 5 | 2 | 0 | 3 | 0 |
| **Total** | **9** | **5** | **0** | **4** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2306 | Low | metrics, Postgres | The number of unsigned entries can be too small after a signing key was dropped, until the next checkpoint | Accepted: a known limit. The bound itself does not count those checkpoints |
| SR-2307 | Low | metrics, Postgres | A pass that refuses an entry did not set that number | Fixed |
| SR-2308 | Low | `/readyz`, docs | A node that stands by did not show a latched signer, and the docs said it does | Fixed: it shows it |
| SR-2309 | Low | tests | No test held that a pass refused by the fence is no failed one | Fixed |
| SR-2310 | Info | Rust API | A log without checkpoints gives its whole length as unsigned | Accepted: a server always has checkpoints |
| SR-2311 | Info | tests | One step of the test does not prove the line it is for | Accepted |
| SR-2312 | Info | tests | The test could run into a limit on a slow machine | Fixed |
| SR-2313 | Info | metrics | One answer can mix two moments | Accepted |
| SR-2314 | Info | guide | The steps for a bad audit row spoke of a file only | Fixed: they say what to do on Postgres |

## Earlier findings

None is closed by this change.

## Checks

12 changes made by hand each fail a test. CI ran the tests on the merged code.
