# Security review, pass 89

- Date: 2026-12-24
- Pull requests: [#727](https://github.com/attenuo-dev/attenuo/pull/727) (merged as `fb1628a1`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [the plan](../design/byok-plan.md) (PR 7, part 1), [HTTP reference](../reference/http-api.md), [pass 78](security-review-2026-12-23-pass78.md), [pass 82](security-review-2026-12-24-pass82.md)

## Scope and method

What a server with customer-held keys records, and what it answers, while those keys cannot be used: a denial and a lease revocation are then written with their header only, and an allowed call is denied. No running server seals its records yet, because a start refuses `[encryption]`. Without that section one answer differs, on Postgres: a revocation whose first try committed with its answer lost is now counted and in a notice when both later tries fail.

Three independent readings, by reading only. The first found SR-1309 to SR-1318 and asked for changes. The second found SR-1319 to SR-1321 and more of four earlier points, and the third SR-1322 to SR-1325 and more of SR-1315; both said to merge. The project's own review before the merge read all the source at the final change, but not the test files, which the independent readings covered. The answers to the third reading, a merge of the main branch and a fix of the error table had no independent reading.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 2 | 2 | 0 | 0 | 0 |
| Low | 11 | 8 | 3 | 0 | 0 |
| Info | 4 | 3 | 0 | 1 | 0 |
| **Total** | **17** | **13** | **3** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1309 | Medium | revocation, Postgres | A revocation by lease, chain or session failed when getting the keys failed for a cause other than an outage | Fixed: it goes on whatever getting the keys failed with |
| SR-1310 | Medium | revocation, Postgres | An unfinished revocation by user was neither counted nor in a notice | Fixed: the leases of both kinds, with a record and without, are counted and named |
| SR-1311 | Low | approvals | A decision whose record cannot be sealed answered a 500 with no cause | Fixed: 503 or 410. On SQLite the approval is dropped then, and the reference says so |
| SR-1312 | Low | answers | The answer to a call that was denied without keys told what it was denied for, and why the key failed | Fixed: one fixed text; the rest is in the server's log |
| SR-1313 | Low | audit record | The texts said that a record of an unfinished revocation says so, which a header alone cannot | Fixed: a reason of its own when it can be sealed, and the texts say what a header lacks |
| SR-1314 | Low | audit record | A follow-up denial with its header only counted as one that tells what happened | Fixed in part: not for a platform access or a takeover any more. After a tenant's retire that was not made it still does: open before customer-held keys are turned on |
| SR-1315 | Low | key ring | A key that the key service did not judge counted as one it had given back | Fixed: the ring keeps the two apart, and what was given back or refused last |
| SR-1316 | Low | tests | Four cases had no test | Fixed in part: three have one. No test runs the whole server with sealed records on Postgres: open before customer-held keys are turned on |
| SR-1317 | Low | docs, Rust API | Six comments, module texts and notes were not complete | Fixed. A token request that is refused for its keys can use up the credentials it sent, and the text says so |
| SR-1318 | Info | server | Small points on work done for every decision and on the plan's text | Fixed |
| SR-1319 | Low | server log | For a call that the policy forbids, the log did not say which call it was or why | Fixed: the log has the call, the reason, the policies and the limit |
| SR-1320 | Low | docs | A public method did not name one of its kinds of error | Fixed |
| SR-1321 | Info | Postgres | A call under way when a key is dropped is denied, though the key could be had again | Accepted: it fails closed, the next call goes on, and the plan says so |
| SR-1322 | Low | server log | The new log line could hold values of a call's arguments | Fixed: it has neither the amounts of a limit nor the text of a diagnostic |
| SR-1323 | Low | tests | The new tests did not hold the log line with `redact_subjects`, nor each place that words a diagnostic | Fixed in part: the log line has its test. The rule on diagnostics is tested by itself |
| SR-1324 | Info | server log | For a call that the policy allowed, the line had the policy's reason only | Fixed: it has the reason that was answered too |
| SR-1325 | Info | answers, docs | One diagnostic still had the store's own text, and a heading had lost its empty line | Fixed |

## Earlier findings

Compared with the merged code:

| ID | Severity | Status now |
|---|---|---|
| SR-1085 | Info | Fixed: when the key service refuses a key read from its row, the ring asks for its own keys, and only when they are refused too, or the service says that the key is gone, was the tenant's key withdrawn |
| SR-1197 | Info | Fixed: the reference names the 503 and the 410 of `POST /admin/console/sessions/revoke` |

The other twenty findings that were open before customer-held keys are turned on stay so, and what is left of SR-1314 and SR-1316 joins them.

## Checks

59 changes were made by hand, and each made a test fail; the table is in the plan. The store's tests ran on Postgres, and CI ran them on the merged code.
