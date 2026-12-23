# Security review, pass 58

- Date: 2026-12-23
- Pull requests: [#668](https://github.com/attenuo-dev/attenuo/pull/668) (merged as `51f3ce58`)
- Related: [ADR-0038](../decisions/0038-single-writer-latch.md), [customer-held keys plan](../design/byok-plan.md) (PR 5, third part, item 14), [pass 56](security-review-2026-12-23-pass56.md)

## Scope and method

The record of an acknowledged single-writer latch on SQLite, and how it reaches the checkpoint signer.

SR-724 is the point that pass 56 left for its own change. Three independent readings of that change. The first two read the same commit: the first found SR-725 to SR-729, and the second found three of those again and SR-730 to SR-732. Both found the code right for every caller and asked for changes to text and tests. The third ran the audit crate's SQLite tests and each new change by hand, found SR-733 and SR-734, and said to merge. Those two are the only change after it, and the project's own review before the merge read the final change whole.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 4 | 4 | 0 | 0 | 0 |
| Info | 6 | 2 | 0 | 4 | 0 |
| **Total** | **11** | **7** | **0** | **4** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-724 | Low | acknowledgement, SQLite | How its record reaches the checkpoint signer | Fixed: it is handed over like any other append, wakes the signer at a boundary, and `audit_unsigned_tail` counts from the newest checkpoint |
| SR-725 | Medium | docs | A sentence of the changelog on when the record is signed was not true | Fixed |
| SR-726 | Low | docs | The plan's item on it was too broad | Fixed |
| SR-727 | Low | tests | The wake, the count and the interval for what goes before had no test | Fixed |
| SR-728 | Info | stores | A commit that answers an error but was made hands nothing over | Accepted: as for any other append |
| SR-729 | Info | SQLite store | The change depends on the order in which the store is built | Accepted: both places in the server have that order |
| SR-730 | Low | acknowledgement, SQLite | How its append treats the entries handed over before it | Fixed: it checks them, as every append does |
| SR-731 | Info | tests | A signer used in test builds only can close a latch too early | Accepted |
| SR-732 | Info | tenant's chain, SQLite | Which rows a checkpoint covers before the acknowledgement is written | Accepted: as before, see ADR-0038 |
| SR-733 | Info | docs | A comment was hard to read | Fixed |
| SR-734 | Info | docs | One more sentence of the plan was not exact | Fixed |

## Checks

The plan lists the changes made by hand under PR 5, third part; each fails a named test. The pull request ran the audit crate's tests on SQLite and on Postgres 16.
