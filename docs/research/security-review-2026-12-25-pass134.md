# Security review, pass 134

- Date: 2026-12-25
- Pull requests: [#802](https://github.com/attenuo-dev/attenuo/pull/802) (merged as `054988e3`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [the plan](../design/byok-plan.md)

## Scope and method

After an outage of the key service, a process that holds no key yet seals about 5 seconds after the service is back, and not up to 35. No server has such keys yet, because `[encryption]` is refused at every start.

Three independent readings, by reading only. The first found SR-2139 to SR-2144 and the second SR-2145 to SR-2151, and both asked for changes. The third found SR-2152 to SR-2157 and said to merge; after it only comments, documents and one check in a test changed. The project's own review read the source whole and the plan; the tests rest on the independent readings.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 1 | 1 | 0 | 0 | 0 |
| Medium | 2 | 2 | 0 | 0 | 0 |
| Low | 13 | 13 | 0 | 0 | 0 |
| Info | 3 | 2 | 0 | 1 | 0 |
| **Total** | **19** | **18** | **0** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2139 | High | key ring | A failure from before refused seals after the key service was back | Fixed before the merge |
| SR-2140 | Low | key ring, docs | A point in how the waits are told | Fixed |
| SR-2141 | Low | key ring, docs | A second one | Fixed |
| SR-2142 | Low | key ring, docs | A third one | Fixed |
| SR-2143 | Low | key ring, docs | A fourth one | Fixed |
| SR-2144 | Info | docs | A small point in the wording | Fixed |
| SR-2145 | Medium | key ring | Seals were refused although the one whose turn it was did not need the key service, or had its answer | Fixed |
| SR-2146 | Medium | tests | No test held the calls that decide when a key is made again | Fixed |
| SR-2147 | Low | docs | A text on who waits was not exact | Fixed |
| SR-2148 | Low | docs | A second one was not | Fixed |
| SR-2149 | Low | docs | A third one was not | Fixed |
| SR-2150 | Low | docs | A fourth one was not | Fixed |
| SR-2151 | Info | docs | Small points in the wording | Fixed |
| SR-2152 | Low | plan | A later try makes two calls and not one | Fixed as text, and a test counts them |
| SR-2153 | Low | plan, comments | When the others stop getting the failure at once was told wrongly | Fixed as text |
| SR-2154 | Low | docs | `Retry-After` was named for answers that do not have it | Fixed as text |
| SR-2155 | Low | plan | After a failed wrap the wait can be one second and not five | Fixed as text |
| SR-2156 | Low | comments, changelog | Two comments were out of date, and the entry lacked a word | Fixed |
| SR-2157 | Info | key ring | For a moment others can still wait for one call, and the warning can come every 5 seconds in an outage | Accepted: the plan says so |

## Earlier findings

Three older findings were open before customer-held keys are turned on. They are closed.

| ID | Severity | Status now |
|---|---|---|
| SR-540 | Not recorded | Fixed: the pause of the key cache covers a refresh that is due, and a test of this change holds it to one call in a pause |
| SR-629 | Low | Fixed: the two pauses no longer add up |
| SR-768 | Info | Accepted: it was to be measured, and [the plan](../design/byok-plan.md) has the number, in the limits of the signer. The look back over 100,000 records takes about 1 second on SQLite, once in the life of a process |

## Checks

24 changes made by hand each fail a test. CI ran the tests on the merged code.
