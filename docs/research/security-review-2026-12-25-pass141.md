# Security review, pass 141

- Date: 2026-12-25
- Pull requests: [#810](https://github.com/attenuo-dev/attenuo/pull/810) (merged as `db80e3a6`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [the plan](../design/byok-plan.md)

## Scope and method

While one chain waits for its keys, the signer goes on with the others. The waits are made on a few threads of their own. No server has such keys yet, because `[encryption]` is refused at every start.

Six independent readings, by reading only. The first found SR-2260 to SR-2268 and asked for changes. The second found SR-2269 to SR-2273 and the third SR-2274 to SR-2277, and both said to merge. The fourth found SR-2278 to SR-2280 and asked for changes. The fifth found SR-2281 to SR-2284 and the sixth SR-2285 to SR-2287, and both said to merge. The project's own review read the source whole, and what changed after the sixth reading.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 3 | 3 | 0 | 0 | 0 |
| Low | 18 | 17 | 0 | 1 | 0 |
| Info | 7 | 6 | 0 | 1 | 0 |
| **Total** | **28** | **26** | **0** | **2** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2260 | Medium | signer | Passes ran one after another without a rest while a key service hangs | Fixed |
| SR-2261 | Medium | signer, Postgres | A chain that waits for its keys hid the line of a real failure of the signer | Fixed |
| SR-2262 | Low | server log | A chain could be told as recovered while it still waits | Fixed |
| SR-2263 | Low | signer | A caller could miss that its pass had an answer | Fixed |
| SR-2264 | Low | signer | A chain could wait for its turn longer than the others | Fixed |
| SR-2265 | Low | signer | One entry that was pruned meanwhile could fail the step for a whole chain | Fixed |
| SR-2266 | Low | metrics, Postgres | No metric showed the state of the signer | Fixed by the change of pass 143 |
| SR-2267 | Low | tests | Some rules had no test | Fixed |
| SR-2268 | Info | docs | Small points in texts | Fixed |
| SR-2269 | Low | signer | A chain that has no key could keep a place that another one needs | Fixed |
| SR-2270 | Low | server log | It could still tell of a recovery that had not happened | Fixed |
| SR-2271 | Low | signer | With many waiting chains a free place stayed empty for a while | Fixed |
| SR-2272 | Low | signer, SQLite | The anchor by which entries are left out was not verified | Fixed |
| SR-2273 | Info | signer | A caller could lose its answer when two events meet | Fixed |
| SR-2274 | Low | signer | Under lasting load one chain could wait without end | Fixed |
| SR-2275 | Low | server log | A line named the keys when only the signer was away | Fixed |
| SR-2276 | Low | tests | One test held neither of two fixes | Fixed |
| SR-2277 | Info | signer | An entry whose row is gone without a prune is left out here | Accepted: `attenuo audit verify` finds the gap |
| SR-2278 | Medium | signer | Two chains whose keys fail fast kept the passes running | Fixed |
| SR-2279 | Low | signer | A chain that is served out of its turn could move the turn of the others | Fixed |
| SR-2280 | Info | docs | Small points in the wording | Fixed |
| SR-2281 | Low | signer | With many chains that wait, passes could still follow each other closely | Fixed |
| SR-2282 | Low | signer | A caller who asks just after a failure waits one to two seconds | Accepted: the plan states it |
| SR-2283 | Low | signer | A store that closes during the pause did not try the chain once more | Fixed |
| SR-2284 | Info | docs | Small points in the wording | Fixed |
| SR-2285 | Low | tests | One call could run into its time limit on a slow machine | Fixed |
| SR-2286 | Info | comments | Two comments did not agree | Fixed |
| SR-2287 | Info | tests | A helper dropped its directory before its log | Fixed |

## Earlier findings

One finding of [pass 60](security-review-2026-12-23-pass60.md) was open before customer-held keys are turned on. It is closed.

| ID | Severity | Status now |
|---|---|---|
| SR-753 | Low | Fixed: a slow key service holds up the checkpoints of its own tenant only |

## Checks

49 changes made by hand each fail a test. CI ran the tests on the merged code.
