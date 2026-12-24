# Security review, pass 88

- Date: 2026-12-24
- Pull requests: [#728](https://github.com/attenuo-dev/attenuo/pull/728) (merged as `bf69a500`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md) (section 4.15), [Postgres durability](../guides/postgres-durability.md), [pass 79](security-review-2026-12-24-pass79.md)

## Scope and method

When the full rollback check of the experimental Postgres store holds a tenant, what ends the hold, and what it calls a rollback. A start still refuses `[tenancy] enabled = true`, so no release reaches this. A server without tenancy is judged as before, with one log line more (SR-1277).

SR-1272 to SR-1280 are the nine points of the fourth reading of the change of pass 79 that its note left to this one. Seven independent readings of this change followed, by reading only: SR-1281 to SR-1286, SR-1287 to SR-1291, SR-1292 to SR-1296, SR-1297 to SR-1299, SR-1300 to SR-1303, SR-1304 to SR-1306, and SR-1307 and SR-1308, each also with rests of earlier points. Six said to merge. The fifth did not: SR-1300 and SR-1301 are of a form that was never pushed, and the last two readings are of the form that was merged. SR-1297 was also found by a test. The project's own review before the merge read all the source at the final change, but not the test files, which the independent readings covered. Fixes in tests and the merges of the main branch that came after the last reading had no independent reading.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 6 | 6 | 0 | 0 | 0 |
| Low | 17 | 14 | 1 | 2 | 0 |
| Info | 14 | 8 | 0 | 6 | 0 |
| **Total** | **37** | **28** | **1** | **8** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1272 | Medium | rollback check | A tenant held for a checkpoint that does not verify could get its keys by a later check in which the sink gave no answer | Fixed: only an answer of the sink ends such a hold, as long as the process lives |
| SR-1273 | Low | rollback check | A second answer of the sink that contradicts the first was believed | Fixed: it counts only at or above the first one's seq |
| SR-1274 | Medium | rollback check | A slow sink at a reconnect could take the keys of a healthy tenant whose keys had just changed | Fixed: that run fails and holds nothing, and so does the next silent one |
| SR-1275 | Low | tests | Branches of the second read had no test | Fixed |
| SR-1276 | Low | rollback check | A delivery on record of a chain that the database does not hold was not looked at | Fixed: it is a rollback, for the platform chain too |
| SR-1277 | Info | default chain | It passes a checkpoint that does not verify, where no reference is required and no delivery is on record, and nothing said so | Fixed: it is logged. The rule is documented |
| SR-1278 | Info | rollback check | A tenant whose keys were gone at the second read was neither logged nor counted | Fixed |
| SR-1279 | Info | docs | The texts on two counters left out that a chain can be held | Fixed |
| SR-1280 | Info | rollback check | Keys judged before a reconnect's check could go in force after it | Fixed: the two are compared once the keys are on the chain |
| SR-1281 | Low | rollback check | A lost chain of a tenant that is not registered any more is not found by a run | Accepted: the design says so. It is found when the tenant is registered again, before it gets keys |
| SR-1282 | Low | docs | Six texts were not exact, or no longer | Fixed |
| SR-1283 | Low | tests | The new tests left out cases of the new rules | Fixed |
| SR-1284 | Info | rollback check | An answer that the sink holds nothing ends a hold | Accepted: it is an answer |
| SR-1285 | Info | docs | For a lost chain with a delivery on record, to move the sink's checkpoints aside does not help | Accepted: the node refuses to start until a restore |
| SR-1286 | Info | rollback check | For a tenant with no keys, deliveries that cannot be read are not reported | Accepted: they are read again before it gets keys |
| SR-1287 | Medium | rollback check | One tenant's chain could keep a node from renewing for as long as the sink was silent for it | Fixed: the tenant is held, at once or after two failed runs |
| SR-1288 | Low | keys reload | The hold of `allow_hold_unjudged` could end without an answer of the sink | Fixed: it follows the same rule |
| SR-1289 | Low | docs | The guide did not say what ends a hold and what a reconnect does | Fixed |
| SR-1290 | Low | tests | Two cases of a reconnect had no test | Fixed |
| SR-1291 | Low | rollback check | An answer that was asked for before a hold could end it | Fixed: the keys must have been taken after the hold |
| SR-1292 | Low | docs, changelog | They promised the hold without its conditions | Fixed |
| SR-1293 | Low | docs | The rule on keys judged before a reconnect's check was in no text for operators | Fixed |
| SR-1294 | Low | tests | No test held the order "keys on the chain, then compare" | Fixed |
| SR-1295 | Info | rollback check | The count of silent checks was not what the texts said | Fixed: an answer starts it again |
| SR-1296 | Info | rollback check | A reconnect during a tenants reload holds the tenants that were to get keys until the next reload | Accepted: the design says so |
| SR-1297 | Medium | rollback check | A healthy tenant that was turned off and on, or whose key a standby had not read yet, read as rolled back | Fixed: its rows are read under the keys that its checkpoint was judged by |
| SR-1298 | Low | rollback check | A prune anchor whose key was dropped can make a healthy chain read as rolled back | Accepted: it fails closed, takes two flags of the keys reload or a rare order of events, and is a known limit in the design |
| SR-1299 | Info | docs, Rust API | Three small points | Fixed |
| SR-1300 | Medium | rollback check | In a first form of the second look at the rows, a later checkpoint of the sink could take back a rollback that was found | Fixed before it was pushed: the rows are held to the first answer, and a rollback that no key can change stands |
| SR-1301 | Medium | rollback check | In that form an error of the database could do the same | Fixed before it was pushed: the rollback stands |
| SR-1302 | Low | tests | Branches of that second look had no test | Fixed |
| SR-1303 | Info | docs, comments | Four texts were not exact | Fixed |
| SR-1304 | Low | keys reload | For a moment the new order of the hold left room for a silent judgement | Fixed: a judgement is not noted while the tenant waits for an answer |
| SR-1305 | Low | tests | What a run takes together with the keys had no test, nor had the order of two steps of the hold | Fixed in part: the first has one. The order is kept by a comment, as the pull request says |
| SR-1306 | Info | docs, comments | Three comments and a sentence of the design were not exact | Fixed |
| SR-1307 | Info | rollback check | One more kind of rollback could be left out of the second look | Accepted: it takes a key change and two prunes during one check |
| SR-1308 | Info | docs, comments | Three small texts are not exact | Accepted: wording only |

## Earlier findings

None is closed by this change. The eight findings that are open before tenancy is turned on stay so.

## Checks

57 rules were taken out one at a time, and each made a test fail; the table is in the pull request. The tests ran on a real Postgres, and CI ran them on the merged code.
