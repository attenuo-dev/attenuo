# Security review, pass 49

- Date: 2026-12-22
- Pull requests: [#656](https://github.com/attenuo-dev/attenuo/pull/656) (merged as `08336118`)
- Related: [ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md), [ADR-0035](../decisions/0035-external-signer.md) (amendment), [KMS signer plan](../design/kms-signer-plan.md) (PR 2b)

## Scope and method

The two classes of signature of an external signer, the audit log's and all others, each with its own pause after a failure; the optional limit on the requests sent to the key service, `max_signatures_per_second`; and the rules that the shared core now holds for every key service.

One independent reading of the code, which said to merge. It counted six Low points and five notes (Info). They were worked in after it, and the project's own review before the merge read the result. The severity of each single point was not kept, and the points on wording are one row here, so the table has five rows with no severity.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 0 | 0 | 0 | 0 | 0 |
| Info | 0 | 0 | 0 | 0 | 0 |
| Not recorded | 5 | 5 | 0 | 0 | 0 |
| **Total** | **5** | **5** | **0** | **0** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-593 | Not recorded | tenant shares | A tenant that borrowed a slot kept the part of a slot it had saved | Fixed |
| SR-594 | Not recorded | logs | A refusal by the limit, or by the key service's own limit, was logged as an error | Fixed: it is a warning |
| SR-595 | Not recorded | tests | No test covered a keys reload that changes the limit | Fixed |
| SR-596 | Not recorded | docs | The guides did not say how the limit, root tokens and `token_requests_per_minute` work together | Fixed |
| SR-597 | Not recorded | docs | Several points on wording | Fixed |

The limit is refused together with `[tenancy.vault]` until the tenants share one limiter. The plan gives that step to its PR 9a.

## Checks

The plan lists the changes made by hand under PR 2b, "As built"; each fails a named test.
