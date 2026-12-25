# Security review, pass 146

- Date: 2026-12-25
- Pull requests: [#803](https://github.com/attenuo-dev/attenuo/pull/803) (merged as `96976075`)
- Related: [ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md), [KMS signer plan](../design/kms-signer-plan.md), [threat model](../spec/threat-model.md), [HTTP API](../reference/http-api.md)

## Scope and method

Short-lived keys for tokens, held in the server's memory and certified by the issuer key. No setting turns them on yet.

Three independent readings; the readers also ran tests and probes. The first found SR-2365 to SR-2373 and the second SR-2374 to SR-2378, and both asked for changes. The third found SR-2379 to SR-2382 and said to merge. What changed after it, and the later merges of the main branch, had no independent reading.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 2 | 2 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 13 | 12 | 1 | 0 | 0 |
| Info | 3 | 3 | 0 | 0 | 0 |
| **Total** | **18** | **17** | **1** | **0** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2365 | High | threat model, ADR-0041, ADR-0046 | They said more than was so on what attenuo's own checks refuse when a key for tokens is copied | Fixed: the texts say what the check of the leases gives and what it does not |
| SR-2366 | Low | delegated keys | A step of a term that is over could change the state of the next one | Fixed |
| SR-2367 | Low | withdrawal | With a clock that is far ahead it could withdraw nothing and still answer as done | Fixed: the keys in memory are withdrawn too, and the answer says when it found none |
| SR-2368 | Low | backup guide | That a restore brings withdrawn keys back was not said | Fixed |
| SR-2369 | Low | docs | What a withdrawal can wait for was not exact | Fixed |
| SR-2370 | Low | audit record | A withdrawal that took nothing used the room kept for urgent records | Fixed |
| SR-2371 | Low | tests | Several rules had no test | Fixed |
| SR-2372 | Low | tests | A test of the audit signer failed by chance under load | Fixed |
| SR-2373 | Info | docs, code | Small points, among them the cost of a failover for verifiers of your own | Fixed |
| SR-2374 | High | cluster | A node that leads for a second time trusted keys that another leader had withdrawn | Fixed before the merge: a node that takes the lead starts with none of them |
| SR-2375 | Low | withdrawal | A clock that was wrong for a while could shorten how long a key is kept in mind | Fixed |
| SR-2376 | Low | changelog, upgrade guide | Four numbers in breaking changes were wrong | Fixed |
| SR-2377 | Low | tests | More rules had no test | Fixed in part: for two changes that alter no outcome the plan says that no test notices them |
| SR-2378 | Info | ADR-0041 | A sentence read as a stronger limit than there is | Fixed as text |
| SR-2379 | Low | comments | What the start of a term waits for was told wrongly | Fixed |
| SR-2380 | Low | HTTP reference, guide | What a new leader refuses until it has read the keys was not said | Fixed |
| SR-2381 | Low | tests | Three rules of the new code had no test | Fixed |
| SR-2382 | Info | comments | The order of the locks did not name the new one | Fixed |

## Earlier findings

None is closed by this change.

## Checks

The changes made by hand and the tests that caught them are in the plan, with three that no test of their own notices. CI ran the tests on the merged code.
