# Security review, pass 84

- Date: 2026-12-24
- Pull requests: [#722](https://github.com/attenuo-dev/attenuo/pull/722) (merged as `b034ebdd`)
- Related: [ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md), [the plan](../design/kms-signer-plan.md) (PR 8), [deploying guide](../guides/deploying.md)

## Scope and method

`[issuer.gcp_kms]`: the issuer key can be an Ed25519 key in Google Cloud KMS, which signs every token, checkpoint and prune anchor. Google keeps such a key in software, not in an HSM. The section can be used on the main branch and is in no release. A start refuses it together with tenancy.

Three independent readings. The first found SR-1208 to SR-1213 and asked for changes. The second found SR-1214 to SR-1218 and said to merge. The third read what had changed since, found SR-1219, SR-1220 and what was left of SR-1214 and SR-1218, and asked for changes in words only. The readers also ran tests of their own against a fake Google. No independent reading covered what came after the third: the answers to its points, changes to two test files, two merges of the main branch, and the refusal of the section in `attenuo tenant import`. The project's own review before the merge read all the source at the final change, that refusal line by line, but not the test files.

The section was never run against Google. Whether Google refuses messages of a size that a token can have is not known, nor what it answers for a damaged request.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 7 | 7 | 0 | 0 | 0 |
| Info | 5 | 4 | 0 | 1 | 0 |
| **Total** | **13** | **12** | **0** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1208 | Medium | signing, `[issuer.gcp_kms]` | After a failed signature one request at a time tries the service again. When that one was a message refused for its size, the others stayed refused | Fixed on the branch: such an answer lets the others through, with a test |
| SR-1209 | Low | docs | The config reference said that a request damaged on its way is always sent again | Fixed: it names the case in which it may not be |
| SR-1210 | Low | metrics | Messages refused for their size were in no metric | Fixed: `message_too_large` counts them |
| SR-1211 | Low | tests | Three stated rules had no test that needs them | Fixed |
| SR-1212 | Info | access token | The last refused access token is shared by all requests, so two answers that meet can cost one request a second try or a refusal | Accepted: one request each, and nothing wrong is signed |
| SR-1213 | Info | docs | Two details of the guide's set-up were missing or not exact | Fixed |
| SR-1214 | Low | docs, alerts | When Google's limit is below what ordinary tokens need, nothing that the guide watches showed it | Fixed: the guide and the reference say to compare `message_too_large` with `tokens_issued_total` |
| SR-1215 | Low | docs | The rotation in the guide did not say what to do with the standbys of a cluster | Fixed: every node needs the new config before a version is disabled |
| SR-1216 | Low | config | The refusal of a too low `max_signatures_per_second` said to leave it out, but this section needs it | Fixed |
| SR-1217 | Info | server log | No line said that such an answer lets the other requests through again | Fixed |
| SR-1218 | Info | docs, texts | Five small statements were not exact | Fixed |
| SR-1219 | Low | changelog | A merge brought back a sentence on the schema version that was no longer true | Fixed |
| SR-1220 | Info | server log | The line on keys that a standby did not read named Vault only | Fixed |

## Earlier findings

None of an earlier pass is closed by this change.

## Checks

A whole server ran against a fake metadata server and a fake Cloud KMS that follow Google's API reference. Each guard was taken out once, and a named test failed; the table is in the plan. CI ran the tests on the merged code.
