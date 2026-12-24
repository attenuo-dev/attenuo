# Security review, pass 85

- Date: 2026-12-24
- Pull requests: [#716](https://github.com/attenuo-dev/attenuo/pull/716) (merged as `89bd62a1`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md) (sections 4.10 and 4.11), [multi-tenancy plan](../design/multi-tenancy-plan.md), [pass 77](security-review-2026-12-23-pass77.md)

## Scope and method

The tests that turn tenancy on now start the server as a later release will: on a store that went through the enable step, by the real start, with only the refusal of `[tenancy] enabled = true` skipped. The older ways that tests used are gone, one of them a public function. A shipped start does what it did, and still refuses the setting.

Two independent readings, by reading only. The first found SR-1221 to SR-1226 and asked for changes. The second found SR-1227, SR-1228 and what was left of SR-1222 and SR-1224, and said to merge. The project's own review before the merge read all the source at the final change, but not the test files, which the independent readings covered. The answers to the second reading and the merges of the main branch had no independent reading.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 4 | 4 | 0 | 0 | 0 |
| Info | 3 | 2 | 0 | 1 | 0 |
| **Total** | **8** | **7** | **0** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1221 | Medium | tests | The new test of a tenant's admin routes accepted answers of five of the 22 routes that were not tied to the tenant | Fixed: each answer is held to its own tenant, and no row of the other one may change |
| SR-1222 | Low | tests | The same test compared rows while two threads could still write to them | Fixed: it waits for what is due and leaves the liveness row out |
| SR-1223 | Low | build | The `testing` feature of the server crate did not build by itself | Fixed. No shipped build turns it on |
| SR-1224 | Low | docs | Sentences of two design documents named a test start that is gone | Fixed |
| SR-1225 | Low | tests | The start that the tests use left out one check of a real SQLite start | Fixed: it runs the check of `[store]` first |
| SR-1226 | Info | tests, comments | Four small points in tests and comments | Fixed |
| SR-1227 | Info | docs | The text of the new test was not exact on which tenant has a sink | Fixed |
| SR-1228 | Info | tests | A leader whose platform key files come late while a record does not verify is tested without tenancy only | Accepted: the pull request says so |

## Earlier findings

None is closed by this change. The eight findings that are open before tenancy is turned on stay so.

## Checks

Mistakes were planted by hand, 63 of them in the routes of a tenant's admin, and each made a test fail; the table is in the pull request. The server crate's tests ran with Postgres, and CI ran them on the merged code.
