# Security review, pass 148

- Date: 2026-12-25
- Pull requests: [#821](https://github.com/attenuo-dev/attenuo/pull/821) (merged as `b866b36d`)
- Related: [ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md), [KMS signer plan](../design/kms-signer-plan.md)

## Scope and method

The token library can hold a second key that signs the audit log only, and an end for the trust in tokens that an issuer key signed itself. No server calls any of it.

Two independent readings; the readers also ran tests. The first found SR-2404 to SR-2408 and asked for changes. The second found SR-2409 to SR-2412 and said to merge. The answers to it had no independent reading. The project's own review read the whole source change of the token library. What both said on later steps of the plan has no number here.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 2 | 2 | 0 | 0 | 0 |
| Low | 5 | 4 | 0 | 1 | 0 |
| Info | 2 | 1 | 0 | 1 | 0 |
| **Total** | **9** | **7** | **0** | **2** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2404 | Medium | issuer | An earlier issuer key that had certified a key for tokens could be made a key of the audit log afterwards | Fixed: it is refused in every order of the calls |
| SR-2405 | Low | tests | Six rules had no test | Fixed |
| SR-2406 | Medium | issuer | A retired key for tokens still counted for the audit log beside an audit key | Fixed: it can be listed for tokens only |
| SR-2407 | Low | issuer | The copy that makes no delegated keys does not keep the times at which trust ends | Accepted: documented. The caller has to give them again |
| SR-2408 | Info | comments | Small points in texts | Fixed |
| SR-2409 | Low | tests | Two rules had no test | Fixed |
| SR-2410 | Low | issuer | A withdrawal took the `kid` of an earlier issuer key | Fixed |
| SR-2411 | Low | plan | A row of the table named the wrong test | Fixed |
| SR-2412 | Info | tests | A comment names the wrong section of ADR-0041 | Accepted: a comment in a test |

## Earlier findings

None is closed by this change.

## Checks

The changes made by hand and the tests that caught them are in the plan. CI ran the tests on the merged code.
