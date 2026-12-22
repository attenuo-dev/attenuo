# Security review, pass 45

- Date: 2026-12-22
- Pull requests: [#645](https://github.com/attenuo-dev/attenuo/pull/645) (merged as `1a1b6bd8`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [customer-held keys plan](../design/byok-plan.md) (PR 5, first part), [pass 40](security-review-2026-12-14-pass40.md)

## Scope and method

The change that closes the gaps pass 40 left open in the key ring of customer-held keys: the pause after a failed key, what a forget guarantees, and what a refusal of one key does to the others. No running server builds a key ring, and a configuration with `[encryption]` is refused at start, so nothing found here can be reached in a release.

Three independent readings of the code; the readers ran nothing. The first found SR-529 to SR-534 and the second SR-535 to SR-538; both asked for fixes. The third said to merge. SR-539 and SR-540 are limits that stay.

The readers' own reports were not kept, only a list of the changes each one led to, so no severity is recorded.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 0 | 0 | 0 | 0 | 0 |
| Info | 0 | 0 | 0 | 0 | 0 |
| Not recorded | 12 | 10 | 0 | 0 | 2 |
| **Total** | **12** | **10** | **0** | **0** | **2** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-529 | Not recorded | forget | A key taken from the cache during a forget could stay in the ring | Fixed |
| SR-530 | Not recorded | forget | A call that a forget overtook always cleared the tenant's cache again, which could cost a later seal its keys | Fixed |
| SR-531 | Not recorded | refused keys | A refusal of another key could make the ring let go of its own index key or spare | Fixed |
| SR-532 | Not recorded | index search | The search went on while the key service could not be reached for the ring's own keys | Fixed |
| SR-533 | Not recorded | key rows | A row the store could not retire was not tried again | Fixed |
| SR-534 | Not recorded | new keys | A new key that the cache dropped once failed the seal | Fixed: it is asked for once more |
| SR-535 | Not recorded | errors | A key the cache had dropped was read as withdrawn or forgotten | Fixed: it has an error of its own, `NotKept` |
| SR-536 | Not recorded | forget | An operation that started during a forget could still ask the key service | Fixed: a forget does both of its steps twice |
| SR-537 | Not recorded | opened keys | A ring that seals nothing kept its opened keys after an open found a withdrawal | Fixed |
| SR-538 | Not recorded | timer | One refusal of another key ended a run of the timer | Fixed |
| SR-539 | Not recorded | refused rows | The ring does not remember a row whose key was refused, so reads under it can make seals fail | Open before customer-held keys are turned on |
| SR-540 | Not recorded | refresh | A refresh that is due is outside the pause, one call for each seal | Open before customer-held keys are turned on |

The plan puts SR-539 in its PR 7 and SR-540 in its PR 9. It also states two rules for later steps, which have no number here: PR 7 may answer that a record is gone only when one of the ring's own keys was refused, and PR 10 must have the ring read its rows again after a rewrap.

## Earlier findings

SR-453 to SR-458 of pass 40 are fixed by this change (items 1 to 4 under "As built" in the plan).

## Checks

The plan lists 35 changes made by hand, each of which fails a named test. One more fails none: the check it removes is made again at every use.
