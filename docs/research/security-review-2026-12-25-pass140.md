# Security review, pass 140

- Date: 2026-12-25
- Pull requests: [#808](https://github.com/attenuo-dev/attenuo/pull/808) (merged as `2ac628aa`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [the plan](../design/byok-plan.md) (PR 10), [encrypting stored data](../guides/encrypting-stored-data.md), [when the encryption key is lost](../guides/lost-encryption-key.md), [CLI](../reference/cli.md)

## Scope and method

The commands and the route that start a rewrap, put a kept form of a key back and delete the kept forms, with the steps for operators. The commands answer `not_available` in every build, and the route has nothing to work on without `[encryption]`. No server has such keys yet, because `[encryption]` is refused at every start.

Five independent readings, by reading only. The first found SR-2227 to SR-2241, the second SR-2242 to SR-2248, the third SR-2249 to SR-2254 and the fourth SR-2255 to SR-2257, and each asked for changes. The fifth found SR-2258 and SR-2259 and said to merge. The project's own review read the source whole, and what changed after the fifth reading line by line; the tests rest on the independent readings.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 3 | 3 | 0 | 0 | 0 |
| Medium | 9 | 9 | 0 | 0 | 0 |
| Low | 21 | 20 | 0 | 1 | 0 |
| Info | 0 | 0 | 0 | 0 | 0 |
| **Total** | **33** | **32** | **0** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2227 | High | `store purge-replaced-keys` | It failed for the default tenant, the only one that has kept rows | Fixed before the merge |
| SR-2228 | High | `store rewrap-keys` | It could never write the record that ends it | Fixed before the merge |
| SR-2229 | High | `store restore-keys` | One key row with a large version stopped the whole command | Fixed before the merge |
| SR-2230 | Medium | route | A call did one key, whatever time it had | Fixed |
| SR-2231 | Medium | command, guide | `finished` did not say that the keys open, and the guide went on to delete the kept copies | Fixed |
| SR-2232 | Medium | `store restore-keys` | It read and tried the kept rows with no bound | Fixed |
| SR-2233 | Medium | `store restore-keys` | An answer that is not valid counted as a key that does not open | Fixed |
| SR-2234 | Low | command | After a restore nothing said that the older version is needed again | Fixed |
| SR-2235 | Low | `store restore-keys` | Rows that never were keys were reported as lost | Fixed |
| SR-2236 | Low | command | A store on which the step to turn encryption on had stopped was reported as one with lost keys | Fixed |
| SR-2237 | Low | docs | What the counts mean over several calls was not exact | Fixed |
| SR-2238 | Low | runbook | It did not say that the servers have to stop first | Fixed |
| SR-2239 | Low | command, docs | A run that leaves keys has no record of who asked for it | Fixed as text |
| SR-2240 | Low | plan | A placeholder was left | Fixed |
| SR-2241 | Low | tests | The search for a key that opens had no test without Postgres | Fixed |
| SR-2242 | Medium | `store restore-keys` | It took the log of most stores for a pruned one | Fixed |
| SR-2243 | Medium | `store purge-replaced-keys` | One kept row could stop the command for every tenant | Fixed |
| SR-2244 | Medium | `store restore-keys`, guide | After an answer that all is well, a row that never was a key could still stop a server | Fixed: the answer names such rows, and the guide says what to do |
| SR-2245 | Low | `store restore-keys` | It reads and tries every key row, also one that no record names | Accepted: a known limit in ADR-0040 |
| SR-2246 | Low | `store restore-keys` | A node of the key service that is behind could make it write, and the answer did not name the version that is needed | Fixed |
| SR-2247 | Low | `store rewrap-keys` | The dry run did not notice another key | Fixed |
| SR-2248 | Low | docs | Some texts were not exact | Fixed |
| SR-2249 | Medium | `store restore-keys` | The correction of the check for a pruned log compared with the wrong number | Fixed |
| SR-2250 | Low | guide | A statement for the database did not name the schema, nor how many rows it has to change | Fixed |
| SR-2251 | Low | guide | One sentence promised too much | Fixed |
| SR-2252 | Low | guide | What to do after a prune was not said | Fixed |
| SR-2253 | Low | tests | The command had no test under a login that row-level security holds | Fixed |
| SR-2254 | Low | runbook | One step can be misled by a row with a high version | Fixed |
| SR-2255 | Medium | guide | After a prune it let an operator delete the row of a key whose version is only turned off | Fixed: it forbids it and says how to tell the two apart |
| SR-2256 | Low | runbook | A sentence named the wrong list and left out that the servers have to stop | Fixed |
| SR-2257 | Low | guide | A link went to the steps for another database | Fixed |
| SR-2258 | Low | guide | It did not say that the export has to be a new one of the whole log | Fixed |
| SR-2259 | Low | runbook | It did not say what a comparison of versions means | Fixed |

## Earlier findings

None is closed by this change.

## Checks

40 changes made by hand each fail a test. CI ran the tests on the merged code.
