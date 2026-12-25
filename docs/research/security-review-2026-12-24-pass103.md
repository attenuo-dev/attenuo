# Security review, pass 103

- Date: 2026-12-24
- Pull requests: [#755](https://github.com/attenuo-dev/attenuo/pull/755) (merged as `5618b00a`)
- Related: [ADR-0045](../decisions/0045-saml-and-scim-for-console-operators.md), [the plan](../design/saml-scim-plan.md), [pass 99](security-review-2026-12-24-pass99.md)

## Scope and method

A token of the console's identity provider is no credential of a tenant's operator, also where the tenant still has an operator with the same token. It matters only with tenancy on, which a start still refuses.

Two independent readings, by reading only. The first found SR-1600 to SR-1607 and asked for changes. The second found SR-1608 and SR-1609 and said to merge. The project's own review read the whole change.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 5 | 5 | 0 | 0 | 0 |
| Info | 3 | 2 | 0 | 1 | 0 |
| Not recorded | 2 | 2 | 0 | 0 | 0 |
| **Total** | **10** | **9** | **0** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1600 | Not recorded | docs | A link in a comment went to a private function, which CI refuses | Fixed |
| SR-1601 | Not recorded | changelog | The breaking change had no line in the upgrade guide, which CI refuses | Fixed |
| SR-1602 | Low | ADR-0045 | It gave the wrong cause for the rule | Fixed |
| SR-1603 | Low | design | The rule, its tests and the changes made by hand were missing | Fixed |
| SR-1604 | Low | tests | A wait in a cluster test had no end | Fixed |
| SR-1605 | Low | tests | No test compared the headers of the answer or the count of failed sign-ins | Fixed: the answer is the same as for a token that nobody has |
| SR-1606 | Info | server log | The line for an address over the limit does not name the tenant | Accepted |
| SR-1607 | Info | docs | Small points in the wording | Fixed |
| SR-1608 | Low | tests | A comment of a test said more than the test shows | Fixed |
| SR-1609 | Info | design | One change made by hand was not in the table | Fixed |

## Earlier findings

Compared with the merged code:

| ID | Severity | Status now |
|---|---|---|
| SR-1508 | Info | Fixed: on every listener such a token is answered as one that nobody has |

## Checks

Each guard was taken out by hand, and a test failed each time; the table is in the plan. A test on Postgres goes through a takeover. CI ran the tests on the merged code.
