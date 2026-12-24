# Security review, pass 96

- Date: 2026-12-24
- Pull requests: [#745](https://github.com/attenuo-dev/attenuo/pull/745) (merged as `019b3a09`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md) (section 4.15), [pass 91](security-review-2026-12-24-pass91.md)

## Scope and method

A tenants reload, a guard reload and a takeover check that the policies of every tenant build. They now build only those whose inputs changed since the last check that passed. For this the process keeps a digest of the inputs for each tenant, never an engine. It is for servers with tenancy on, which a start still refuses.

Six independent readings, by reading only. The first found SR-1424 to SR-1433 and said to merge. The second found SR-1434 to SR-1438, the third SR-1439 to SR-1441, the fourth SR-1442, and each more of SR-1435 or SR-1440; these three asked for changes. The fifth found SR-1443 and the rest of SR-1435, the sixth read the last change of the code and found SR-1444; both said to merge. After it texts changed, and the main branch was merged in. The project's own review read all the source and the docs before that last change, and then what was new.

No reader found a way to put policies in force that were not checked: what goes in force is built from the files.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 10 | 10 | 0 | 0 | 0 |
| Info | 10 | 7 | 0 | 3 | 0 |
| **Total** | **21** | **18** | **0** | **3** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1424 | Low | policy check | The stack of the thread could decide whether a very deep policy is refused | Fixed: by the bounds of [pass 91](security-review-2026-12-24-pass91.md), checked on a stack of their own |
| SR-1425 | Low | policy check | A pass that starts while an older one still runs built the same tenants again | Fixed: it waits for a build in hand, and at most eight run in the process |
| SR-1426 | Low | tests | The test that compares the decisions could pass with no tenant served | Fixed |
| SR-1427 | Low | tests | No test had two passes at once | Fixed |
| SR-1428 | Info | docs | An older pass can write the digest of a tenant again after a newer one removed it | Fixed as text: a digest only stands for inputs that did build, and other files have another |
| SR-1429 | Info | policy check | A later field of the `[policy]` section could be left out of the digest unnoticed | Fixed: a test fails for such a field |
| SR-1430 | Info | server log, docs | The new log line and the list of those no longer written were not exact | Fixed |
| SR-1431 | Info | guard reload | The reason of a stopped tenant now starts with `loading policies: ` | Accepted: a tenants reload already had it |
| SR-1432 | Info | comments | Nothing said that a check on a helper thread must not use a store | Fixed |
| SR-1433 | Info | tests | Some inputs and orders had no test | Fixed |
| SR-1434 | Medium | takeover | With a platform guard, the next try of a takeover forgot what the try before had checked, so it might never end within its limit | Fixed: a guard reload that finds other files than those in force keeps the digest, and no other refusal does |
| SR-1435 | Low | policy check | A digest could stay after a refusal: at a start, on some exits of a tenant's own policy reload, and in work whose caller went away | Fixed: each refusal removes it where it is decided, but the one of the row above |
| SR-1436 | Low | docs | Two texts described the old check of the guard | Fixed |
| SR-1437 | Low | docs | The design was not exact on the threads that check | Fixed |
| SR-1438 | Info | policy check | The number of cores was asked for while a lock was held | Fixed |
| SR-1439 | Low | tests | Two of the lines that remove a digest had no test of their own | Fixed |
| SR-1440 | Low | changelog | It did not say which log lines are no longer written, and then said more than the code does | Fixed |
| SR-1441 | Info | policy check | A build of a tenant's state that fails keeps the digest | Accepted: the digest stays true |
| SR-1442 | Info | tests | One case of a test showed nothing after a change | Fixed |
| SR-1443 | Low | docs | The texts on when a digest is removed left out work that goes on after its caller went away | Fixed |
| SR-1444 | Info | policy check | A load that panics after its policies built, with the caller gone, keeps the digest | Accepted: a panic is no refusal, and the digest stays true |

## Earlier findings

None is closed by this change.

## Checks

Each part of the digest and each rule on when it is removed was taken out in turn, and a test failed each time; the table is in the pull request. A test compares a server that reuses its checks with one that builds everything. CI ran the tests on the merged code.
