# Security review, pass 136

- Date: 2026-12-25
- Pull requests: [#804](https://github.com/attenuo-dev/attenuo/pull/804) (merged as `6e738f42`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [the plan](../design/byok-plan.md) (PR 10)

## Scope and method

The run that wraps every key of a tenant again under the newest version of the customer's key, and the record it ends with. When it was merged nothing called it outside the tests. No server has such keys yet, because `[encryption]` is refused at every start.

Three independent readings, by reading only. The first found SR-2165 to SR-2171 and asked for changes. The second found SR-2172 to SR-2175 and the third SR-2176 to SR-2180, and both said to merge. The project's own review read the source whole; the tests rest on the independent readings.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 15 | 14 | 0 | 1 | 0 |
| Info | 0 | 0 | 0 | 0 | 0 |
| **Total** | **16** | **15** | **0** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2165 | Medium | rewrap | The record that ends a run could be written over a key that the run itself had made under an older version | Fixed |
| SR-2166 | Low | rewrap | With the older version turned off, a fault that says nothing of the key counts as a withdrawal | Accepted: ADR-0040 says so |
| SR-2167 | Low | tests | One test showed less than its name says | Fixed |
| SR-2168 | Low | key ring | It took an older wrapped key from a row in place of the newer one it had | Fixed |
| SR-2169 | Low | rewrap | The limit on the time covers the rows only | Fixed as text |
| SR-2170 | Low | rewrap | Rows of another kind of key count as done | Fixed as text: the plan leaves them to the change of the key |
| SR-2171 | Low | docs | Some texts were not ready or said more than the code does | Fixed |
| SR-2172 | Low | key ring | A key that became due at the wrong moment was asked for in its old wrapped form | Fixed |
| SR-2173 | Low | key ring | A spare key that was taken into use soon after a run was recorded under the older version | Fixed |
| SR-2174 | Low | rewrap | A newer version that appeared during a run ended it as a fault of the store | Fixed |
| SR-2175 | Low | docs | Two texts said less than the code does | Fixed |
| SR-2176 | Low | tests | The new test of the spare key passed without the fix | Fixed |
| SR-2177 | Low | key cache | An answer without a call refused where the caller would have waited before | Fixed |
| SR-2178 | Low | key ring | It asked for the spare key when it did not have to | Fixed |
| SR-2179 | Low | rewrap | It read the newest version before a wait and not after it | Fixed |
| SR-2180 | Low | docs | Small points in texts | Fixed |

## Earlier findings

None is closed by this change.

## Checks

41 changes made by hand each fail a test; one step has no test of its own, and the plan says so. CI ran the tests on the merged code.
