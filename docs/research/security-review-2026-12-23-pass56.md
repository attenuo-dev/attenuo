# Security review, pass 56

- Date: 2026-12-23
- Pull requests: [#664](https://github.com/attenuo-dev/attenuo/pull/664) (merged as `7a4e2d0f`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md) (amendment of 2026-12-23), [customer-held keys plan](../design/byok-plan.md) (PR 5, third part), [pass 46](security-review-2026-12-22-pass46.md)

## Scope and method

The writer of sealed audit records, on SQLite and Postgres: which records are sealed and which stay clear, the record of each key before its first use, and what happens when a record cannot be sealed. No server gives a store its sealer, and a configuration with `[encryption]` is refused at start, so nothing listed here can be reached in a release.

Three independent readings of the code. The first found SR-673 to SR-688 and the second SR-689 to SR-694; both asked for fixes. The third found SR-695 and SR-696 and said to merge. After it only `main` was merged in. The project's own review before the merge read the final change whole. One more point belongs to the next part of the plan and gets its number there.

The first reader gave SR-676 and SR-677 as "low to medium"; they count as Medium. The second gave SR-689 as "medium to high", and Medium while no server gives a store a sealer; it counts as Medium.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 6 | 5 | 0 | 0 | 1 |
| Low | 13 | 11 | 0 | 1 | 1 |
| Info | 5 | 2 | 0 | 3 | 0 |
| **Total** | **24** | **18** | **0** | **4** | **2** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-673 | Medium | clear records | `tenant.import` stayed clear on every chain | Fixed: only the one that starts an imported chain's own section |
| SR-674 | Medium | decision path | It read the policy ids and the subject from the stored entry, which has only the header of a sealed one | Fixed: they come from the call |
| SR-675 | Medium | tenancy records | The server reads some records of tenancy back whole and compares members that are sealed | Open before customer-held keys are turned on |
| SR-676 | Medium | acknowledgement, SQLite | An imported chain that waited for its import record and an acknowledgement could not go on | Fixed: the import record goes first |
| SR-677 | Medium | acknowledgement, SQLite | The keys got ready for an acknowledgement were never let go | Fixed |
| SR-678 | Low | prune | The record of a prune would be clear in a chain with a sealer and no sealed entry | Fixed: such a chain refuses a prune |
| SR-679 | Low | key records | The record of a key may use the slack of the unsigned tail for an ordinary record too | Accepted: a revocation waits for the same record |
| SR-680 | Low | docs | A comment claimed more of the verifiers than they do | Fixed |
| SR-681 | Low | docs | Three comments were out of date | Fixed |
| SR-682 | Low | docs | The changelog left out the new Rust API | Fixed |
| SR-683 | Low | docs | A sentence on an index did not hold for a tenant's chain | Fixed |
| SR-684 | Low | docs | The interface did not say that it can be called under a lock | Fixed |
| SR-685 | Low | tenant shares | An append holds its place in the tenant's share while the key service is asked | Open before customer-held keys are turned on; the `file` backend does not wait |
| SR-686 | Low | tests | Four cases had no test | Fixed |
| SR-687 | Info | stores | Small differences in a store without a sealer | Accepted |
| SR-688 | Info | docs | A comment was wrong | Fixed |
| SR-689 | Medium | acknowledgement, SQLite | A chain could stop for good when the acknowledgement of a long range waited for its key records | Fixed: what goes before an acknowledgement is not held to the bound |
| SR-690 | Low | acknowledgement, SQLite | Its keys could stay in memory after a race | Fixed: they are kept only while an append that asked is on its way |
| SR-691 | Low | errors | A batch tried again chain by chain gave the wrong reason | Fixed |
| SR-692 | Low | docs | The plan's list of what is left did not name the agent in the lease tree | Fixed |
| SR-693 | Low | docs | A comment was too broad | Fixed |
| SR-694 | Info | prune | The message for a repeated prune | Fixed |
| SR-695 | Info | key records | While an acknowledgement waits, the key records of every sealed chain pass the bound | Accepted: safe |
| SR-696 | Info | acknowledgement, SQLite | A later append's failure can replace the keys another one got | Accepted: it fails closed, and the next append recovers |

SR-675 and SR-685 are in items 11 and 13 of the plan, which name the steps that settle them.

## Earlier findings

SR-553 of pass 46 stays open. It is about the signer, which the next part of the plan changes.

## Checks

The plan lists the changes made by hand under PR 5, third part; each fails a named test.
