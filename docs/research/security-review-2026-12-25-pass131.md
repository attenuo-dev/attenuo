# Security review, pass 131

- Date: 2026-12-25
- Pull requests: [#798](https://github.com/attenuo-dev/attenuo/pull/798) (merged as `b019aeff`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [the plan](../design/byok-plan.md) (PR 10), [upgrading](../guides/upgrading.md)

## Scope and method

The stores can put a newly wrapped form of a key in the place of the old one, only over the bytes that were read, and keep the old form (schema 28). Nothing calls it yet. No server has such keys yet, because `[encryption]` is refused at every start.

Two independent readings, by reading only. The first found SR-2102 to SR-2107 and asked for changes. The second found SR-2108 to SR-2110 and said to merge. The project's own review read every source file and every changed document; the tests rest on the independent readings.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 6 | 6 | 0 | 0 | 0 |
| Info | 2 | 0 | 2 | 0 | 0 |
| **Total** | **9** | **7** | **2** | **0** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2102 | Medium | store, Postgres | The replacement took a stronger lock on the row than it needs | Fixed |
| SR-2103 | Low | takeover | A node with other keys of the run limits could lead again without a restart | Fixed |
| SR-2104 | Low | takeover | A read that ended late could put older keys over newer ones | Fixed: each read has a number |
| SR-2105 | Low | store, Postgres | What a trigger on the new table does, and a row that was not kept, went without notice | Fixed |
| SR-2106 | Low | tests | The test of what a removed tenant leaves behind saw too little | Fixed |
| SR-2107 | Info | docs, tests | Six small points | Fixed in part: one test says less than it could |
| SR-2108 | Low | ADR-0040 | That a node leads before it has compared the keys, and for how long, was not said | Fixed |
| SR-2109 | Low | tests | Two tests held the number of the schema before | Fixed |
| SR-2110 | Info | docs, tests | A sentence with an exception, a wrong reason and a wrong number of a section, and two checks without a test | Fixed in part: the texts are right, the two checks have no test |

## Earlier findings

None is closed by this change.

## Checks

27 changes made by hand each fail a test. CI ran the tests on the merged code.
