# Security review, pass 100

- Date: 2026-12-24
- Pull requests: [#743](https://github.com/attenuo-dev/attenuo/pull/743) (merged as `a51546bd`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md), [HTTP API](../reference/http-api.md)

## Scope and method

The verify route of a tenant with an imported history knows the keys that signed the imported part, so its answer agrees with that of `attenuo audit verify`. It is for servers with tenancy on, which a start still refuses.

One independent reading, by reading only, found SR-1545 to SR-1549 and said to merge. The commit after it, which changed the text of one refusal, two documents and lines of a test, had no independent reading. The project's own review read the whole change at its final commit, with the functions that it calls.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 0 | 0 | 0 | 0 | 0 |
| Info | 3 | 1 | 0 | 2 | 0 |
| Not recorded | 2 | 2 | 0 | 0 | 0 |
| **Total** | **5** | **3** | **0** | **2** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1545 | Info | tests | The new test did not look at the tenant's own checkpoint above the imported ones | Fixed |
| SR-1546 | Info | tests | No test takes the route on Postgres | Accepted: it was tried by hand on two Postgres nodes |
| SR-1547 | Not recorded | `store enable-tenancy` | The refusal of a store whose log is latched printed a command that was not complete | Fixed |
| SR-1548 | Not recorded | docs | Two pages said that the route uses the tenant's own keys only | Fixed: they name the keys of the imported section too |
| SR-1549 | Info | changelog | The entry could be shorter | Accepted |

## Earlier findings

None is closed by this change.

## Checks

The new test looks at the imported checkpoints, at the tenant's own above them, and at an imported one whose signature was changed. CI ran the tests on the merged code.
