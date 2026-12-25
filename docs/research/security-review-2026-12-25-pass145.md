# Security review, pass 145

- Date: 2026-12-25
- Pull requests: [#686](https://github.com/attenuo-dev/attenuo/pull/686) (merged as `09e30ca7`)
- Related: [ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md), [KMS signer plan](../design/kms-signer-plan.md), [deploying](../guides/deploying.md)

## Scope and method

The issuer key can stay in an HSM, which attenuo reaches through PKCS#11 (`[issuer.pkcs11]`). The build feature `pkcs11` is off by default, and no release has it. It was tried with SoftHSM, not with a hardware HSM.

Five independent readings; the readers also ran tests. The first found SR-2329 to SR-2338, the second SR-2339 to SR-2347, the third SR-2348 to SR-2352 and the fourth SR-2353 to SR-2359, and each asked for changes. The fifth found SR-2360 to SR-2364 and said to merge. SR-2347 had no severity in its report. What changed after the fifth reading had no independent one. The project's own review read every source file of the signer and the whole of the other changes; the tests rest on the independent readings.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 2 | 2 | 0 | 0 | 0 |
| Medium | 6 | 6 | 0 | 0 | 0 |
| Low | 20 | 19 | 0 | 1 | 0 |
| Info | 7 | 6 | 0 | 1 | 0 |
| Not recorded | 1 | 1 | 0 | 0 | 0 |
| **Total** | **36** | **34** | **0** | **2** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2329 | Medium | HSM signer | A slow and healthy HSM under load was taken for one that hangs, and audit signatures waited behind those for tokens | Fixed |
| SR-2330 | Medium | HSM signer | A PIN that worked before could be sent again without a bound when the answer was unclear | Fixed: at most three such answers in a row, 30 seconds apart |
| SR-2331 | Low | docs | The highest number of lost threads was wrong | Fixed |
| SR-2332 | Low | guide, threat model | They said that a new PIN stops a server that is logged in | Fixed |
| SR-2333 | Low | HSM signer | A module whose first call fails is taken out of memory after its code ran | Accepted: not possible in another way without unsafe code, and documented |
| SR-2334 | Low | HSM signer | A load that panics was not counted as a try | Fixed |
| SR-2335 | Low | HSM signer | An attribute that the HSM holds back between two calls could be read as `false` | Fixed |
| SR-2336 | Low | tests | Several rules had no test | Fixed |
| SR-2337 | Low | CI | The test of the commands in the guide did not run for a change of the guide alone | Fixed |
| SR-2338 | Info | HSM signer | Three small points on limits and messages | Fixed |
| SR-2339 | High | CI | A table of error codes and the HTTP reference did not agree, and CI was red | Fixed before the merge |
| SR-2340 | High | CI | A test failed for a user who cannot read the config of SoftHSM | Fixed before the merge |
| SR-2341 | Medium | HSM signer | After a restart of the HSM each thread found out on its own, which took seconds | Fixed |
| SR-2342 | Low | keys reload | It counted threads that were closing as lost | Fixed |
| SR-2343 | Low | HSM signer | The refusal of another PIN cleared what was known of the good one | Fixed |
| SR-2344 | Low | HSM signer | Closing the last session logs the user out | Fixed |
| SR-2345 | Info | HSM signer | The time that a call needs was judged badly with a short limit | Fixed |
| SR-2346 | Info | threat model | A sentence on calls that wait at another signer was missing | Fixed |
| SR-2347 | Not recorded | tests | Seven changes made by hand failed no test | Fixed |
| SR-2348 | Medium | HSM signer | One bad answer could make audit signatures fail for a while when sessions are slow to open | Fixed: sessions are opened and tested between signatures |
| SR-2349 | Low | HSM signer | A lost login that the module does not report cost time for each thread | Fixed |
| SR-2350 | Low | tests | A test could fail under load | Fixed |
| SR-2351 | Low | tests | More rules had no test | Fixed |
| SR-2352 | Info | guide | Three limits | Accepted: the guide names them |
| SR-2353 | Medium | HSM signer | Sessions were opened in a loop with no pause while the HSM is away | Fixed: there is a pause, and a test counts the openings |
| SR-2354 | Medium | HSM signer | A session that gives wrong signatures was not tested or replaced. No such signature is used | Fixed |
| SR-2355 | Low | tests | Three answers that refuse a PIN had no test | Fixed |
| SR-2356 | Low | tests | Other rules had no test, among them which key is chosen | Fixed |
| SR-2357 | Low | tests | One test could fail on a loaded machine | Fixed |
| SR-2358 | Low | config reference | The number of threads was wrong | Fixed |
| SR-2359 | Info | HSM signer, CI | Small points, among them that the oldest compiler never built this code | Fixed |
| SR-2360 | Low | high availability guide | A sentence on what CI runs was out of date | Fixed |
| SR-2361 | Low | tests | Four small rules had no test | Fixed |
| SR-2362 | Low | server log | The line that names a replaced key comes late with several sessions | Fixed: it has a limit of its own, and the guide says how long it can take |
| SR-2363 | Info | HSM signer | With a short `timeout_ms` a new PIN was taken up one try later | Fixed |
| SR-2364 | Info | docs, comments | Two small points of style | Fixed |

## Earlier findings

None is closed by this change.

## Checks

The changes made by hand and the tests that caught them are in the plan. CI ran the tests on the merged code.
