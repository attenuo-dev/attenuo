# Security review, pass 46

- Date: 2026-12-22
- Pull requests: [#647](https://github.com/attenuo-dev/attenuo/pull/647) (merged as `49a41ed9`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [customer-held keys plan](../design/byok-plan.md) (PR 5, second part), [CLI reference](../reference/cli.md)

## Scope and method

Reading and verifying sealed audit entries without the key: the form of an envelope and its hash, the clear records that may follow a sealed entry, the signer and the prune of a chain that holds one, and the export verifiers in Rust, Python and TypeScript. No server writes a sealed entry yet, and a configuration with `[encryption]` is refused at start. The Rust export verifier also became stricter for clear entries.

Three independent readings of the code; the readers ran nothing. The first found SR-541 to SR-550 and the second SR-551 to SR-556; both asked for fixes. The third had points on wording only (SR-557) and said to merge. The readings also looked at readers this change does not touch. A follow-up pull request deals with those and gets a pass of its own.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 4 | 4 | 0 | 0 | 0 |
| Low | 9 | 6 | 0 | 2 | 1 |
| Info | 4 | 3 | 0 | 1 | 0 |
| **Total** | **17** | **13** | **0** | **3** | **1** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-541 | Medium | prune | A prune signed a checkpoint at a sealed entry and wrote a clear record after it | Fixed: a chain that holds a sealed entry is not pruned until the next part of the plan |
| SR-542 | Medium | signer | A checkpoint at a clear entry was signed above sealed entries that no one had opened | Fixed: refused |
| SR-543 | Medium | docs | The CLI reference promised that this version verifies the exports of later ones | Fixed |
| SR-544 | Low | verifiers | The three verifiers did not agree on some unusual spellings of JSON | Fixed: they are held to shared cases, and the plan lists where they still differ |
| SR-545 | Low | Python SDK | One malformed envelope raised another error than `ExportError` | Fixed |
| SR-546 | Low | imports, store | The format checks of the imports took a sealed entry for one of format 1, and the policy ids of a sealed row were not empty | Fixed |
| SR-547 | Low | audit stream | The stream would have sent the record made from the clear header | Fixed: it sends the envelope |
| SR-548 | Low | envelope | The chain and lease ids in a clear header are free text to a verifier | Accepted: a check of their form would break logs whose ids came from elsewhere |
| SR-549 | Low | Rust verifier | A large clear export takes about twice the time to verify | Accepted |
| SR-550 | Info | comments | Some comments were out of date | Fixed |
| SR-551 | Medium | Rust verifier | Member names that the JSON library keeps for itself | Fixed: an export that has one is refused |
| SR-552 | Low | prune | The prune did not look at the newest entry when the store's reader version is below 3 | Fixed |
| SR-553 | Low | signer, SQLite | The newest checkpoint is the one with the largest `seq`, whatever its signature | Open before customer-held keys are turned on: the next part of the plan |
| SR-554 | Low | docs | The text on how the SDKs differ from the Rust verifier was not exact | Fixed |
| SR-555 | Info | verifiers | An error text, a term with no effect and a comment | Fixed |
| SR-556 | Info | tests | Two cases of the signer and the prune have no test of their own | Accepted: they run the same function as cases that have one |
| SR-557 | Info | docs | Wording | Fixed |

## Checks

The plan lists the changes made by hand under "As built", second part; each fails a named test. The three verifiers are checked against the same files: seven exports, 59 verdicts and 70 clear records.
