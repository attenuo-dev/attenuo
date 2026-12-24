# Security review, pass 114

- Date: 2026-12-24
- Pull requests: [#776](https://github.com/attenuo-dev/attenuo/pull/776) (merged as `ee30d044`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md), [importing a tenant](../guides/importing-a-tenant.md), [pass 110](security-review-2026-12-24-pass110.md)

## Scope and method

The first prune of an imported chain needs no delivery of the anchor that the source store had made. It is for servers with tenancy on, which a start still refuses.

Two independent readings, by reading only. The first found SR-1836 to SR-1842. The second found SR-1843 and said to merge; after it only comments and docs changed. The reports give no severities. The project's own review read all the source and the docs at the final commit; the tests rest on the independent readings.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 0 | 0 | 0 | 0 | 0 |
| Info | 0 | 0 | 0 | 0 | 0 |
| Not recorded | 8 | 8 | 0 | 0 | 0 |
| **Total** | **8** | **8** | **0** | **0** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1836 | Not recorded | design | The table of changes made by hand named the wrong test | Fixed |
| SR-1837 | Not recorded | docs | What binds the digest of an import was not said | Fixed |
| SR-1838 | Not recorded | docs | A section on what is read was not exact | Fixed |
| SR-1839 | Not recorded | comments | The comment on `shipped_at` was behind | Fixed |
| SR-1840 | Not recorded | export, Postgres | The list of anchors gave the anchor of an imported section under the tenant's own name, so the header of an export was wrong | Fixed |
| SR-1841 | Not recorded | docs | The limits were not complete | Fixed |
| SR-1842 | Not recorded | tests | The rollback check after such a prune had no test | Fixed |
| SR-1843 | Not recorded | docs | Four more points in texts | Fixed |

## Earlier findings

None is closed by this change.

## Checks

13 faults were put in by hand, and a test caught each. CI ran the tests on the merged code.
