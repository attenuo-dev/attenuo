# Security review, pass 51

- Date: 2026-12-22
- Pull requests: [#640](https://github.com/attenuo-dev/attenuo/pull/640) (merged as `f8639294`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md) (amendment of 2026-12-22), [customer-held keys plan](../design/byok-plan.md) (PR 6, part 1 of 3), [pass 45](security-review-2026-12-22-pass45.md)

## Scope and method

What the lease store and the console tables will use to seal, open and look up single values under a customer-held key: the read rule for a stored text, the form of each table's sealed cells, the tags for lookups, and the key ring's part. No store reads or writes a sealed value yet, and a configuration with `[encryption]` is refused at start, so nothing found here can be reached in a release.

Two independent readings of the code; the readers did not build it. The first found SR-600 to SR-605 and asked for fixes. The second found SR-606 to SR-608, no defect in the code, and said to merge. What changed after it is tests and wording.

The readers marked a point as one to fix, one for a later part, or a nit. A nit is Info here; the others have no severity.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 0 | 0 | 0 | 0 | 0 |
| Info | 5 | 4 | 0 | 1 | 0 |
| Not recorded | 4 | 3 | 1 | 0 | 0 |
| **Total** | **9** | **7** | **1** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-600 | Not recorded | read rule | A sealed value that was cut short could read as clear content | Fixed: it is read as broken |
| SR-601 | Not recorded | ready keys | A key in use was reported as withdrawn when the key service had refused another key of the tenant | Fixed: only getting the keys ready says that a key was withdrawn |
| SR-602 | Not recorded | old clear rows | A clear row whose arguments look like a sealed value could fail a whole listing | Fixed in part: not in a store without encryption. For a tenant with encryption on, the step that seals old rows has to take such a row (plan PR 13) |
| SR-603 | Info | lookup | A lookup by a text of the form of a tag matched another user's rows | Fixed |
| SR-604 | Info | tests | A test waited for a fixed time | Fixed |
| SR-605 | Info | docs | A sentence was cut off | Fixed |
| SR-606 | Not recorded | tests | Five changes to lookups and to the forget made no test fail | Fixed: each fails a named test |
| SR-607 | Info | read rule | A sealed value changed into other valid JSON reads as clear while clear values are read | Accepted: stated in the plan |
| SR-608 | Info | docs | Two sentences in the key ring's comments were wrong | Fixed |

The readings also gave two rules for the next part, which have no number here. A revocation by user looks the leases up again after its transaction, until the list no longer grows. A reason that cannot be stored must not stop a revocation.

## Checks

The plan lists the changes made by hand under PR 6, "As built, part 1 of 3"; each fails a named test. The second reader tried three more that fail none and change no answer that matters.
