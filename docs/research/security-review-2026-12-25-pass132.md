# Security review, pass 132

- Date: 2026-12-25
- Pull requests: [#799](https://github.com/attenuo-dev/attenuo/pull/799) (merged as `4cb329f5`)
- Related: [multi-tenancy plan](../design/multi-tenancy-plan.md), [threat model](../spec/threat-model.md)

## Scope and method

Two of the places for admin calls inside a tenant's share are kept for its revokes, so that its other calls cannot hold up a revoke. It is for servers with tenancy on, which is experimental and in no release.

Two independent readings; the readers also ran tests. The first found SR-2111 to SR-2113 and asked for changes. The second found SR-2114 to SR-2118 and said to merge. Two commits after it had no third reading; they were read line by line. The project's own review read every source file whole.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 4 | 4 | 0 | 0 | 0 |
| Info | 3 | 3 | 0 | 0 | 0 |
| **Total** | **8** | **8** | **0** | **0** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2111 | Medium | admin places | Revokes that wait for a tenant's state to be built could use up the places that all tenants share | Fixed: they have a bound of their own |
| SR-2112 | Low | tests | Two paths of the new code had no test | Fixed |
| SR-2113 | Info | docs | Three sentences were not exact | Fixed |
| SR-2114 | Low | HTTP reference | One sentence was not true when the places of all tenants are in use | Fixed |
| SR-2115 | Low | admin places | The bound on waiting revokes did not follow the number of places that the tenants share | Fixed: it is a quarter of them, at least one and at most eight |
| SR-2116 | Low | metrics, tests | The refusal of a waiting revoke was held by no test, and the text of the metric did not name it | Fixed |
| SR-2117 | Info | docs | On Postgres a revoke also needs a connection and its turn at the chain | Fixed as text |
| SR-2118 | Info | docs, comments | Small points in the wording | Fixed |

## Earlier findings

One finding of [pass 129](security-review-2026-12-25-pass129.md) goes further now.

| ID | Severity | Status now |
|---|---|---|
| SR-2080 | Not recorded | Fixed: it was fixed as text, and now a tenant's revokes have places of their own |

## Checks

37 changes made by hand each fail a test. CI ran the tests on the merged code.
