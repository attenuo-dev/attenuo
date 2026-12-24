# Security review, pass 97

- Date: 2026-12-24
- Pull requests: [#737](https://github.com/attenuo-dev/attenuo/pull/737) (merged as `98427297`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md) (section 2), [the plan](../design/byok-plan.md) (PR 7), [audit log](../concepts/audit-log.md)

## Scope and method

From which record on a log counts as encrypted, so that no ordinary record in the clear may follow: one rule in the Rust verifier, the signer, a prune and both SDKs. No server writes such a record yet, because `[encryption]` is refused at every start. A log without one is read as before.

One independent reading, which also ran the three verifiers against each other. It found SR-1445 to SR-1452 and said to merge. SR-1453 is a limit that the change itself names, and it is on the list of what is settled before customer-held keys are turned on. The answers to the reading had no independent reading. The project's own review read the whole change, and then the last commit and the merges of the main branch.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 5 | 4 | 1 | 0 | 0 |
| Info | 3 | 2 | 0 | 1 | 0 |
| Not recorded | 1 | 0 | 0 | 0 | 1 |
| **Total** | **9** | **6** | **1** | **1** | **1** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1445 | Low | signer, SQLite | A damaged row of a key record was taken for a fault of the database, so the signer tried again without end | Fixed: it stops as at other damaged rows |
| SR-1446 | Low | tenant import | A source whose step to turn encryption on stopped after its first record has no key rows, and the plan said that key rows keep such a source out | Fixed in part: the plan says it. The version of the file keeps it out today; a refusal by its state is open before customer-held keys are turned on |
| SR-1447 | Low | docs, messages | The text of two SDK functions and one refusal still told the old rule | Fixed |
| SR-1448 | Low | docs | The limit of a single file was stated too narrowly | Fixed |
| SR-1449 | Low | docs, both SDKs | The READMEs said that an older SDK reports too much on a log of a later release, and it can also report too little | Fixed: they say to verify with an SDK at least as new as the server |
| SR-1450 | Info | docs | ADR-0040 listed two records as allowed that no verifier takes yet | Fixed |
| SR-1451 | Info | docs | The plan said more than the code does on where the signer looks back | Fixed |
| SR-1452 | Info | tests | No test compares the three verifiers beyond the shared files | Accepted: the shared files hold a case for each rule. The reader compared all three on 26,780 made-up logs |
| SR-1453 | Not recorded | verifiers | A log that was pruned through the record `encryption.enable` and through nothing after it does not show by itself that it was encrypted. The archive and the log together do | Open before customer-held keys are turned on, with the step that makes the server go by the store's own state |

## Earlier findings

None is closed by this change.

## Checks

The reader ran 26,780 made-up logs and 148 sets of files through all three verifiers and found no difference that the docs do not name. The Rust program for it was built from a neighbouring branch with the same rule. 35 changes made by hand were all caught by a test; the table is in the plan. CI ran the tests on the merged code.
