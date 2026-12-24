# Security review, pass 111

- Date: 2026-12-24
- Pull requests: [#773](https://github.com/attenuo-dev/attenuo/pull/773) (merged as `79cc6838`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md), [high availability](../guides/high-availability.md), [pass 106](security-review-2026-12-24-pass106.md)

## Scope and method

The store keeps a second ceiling for a key that is dropped, listed and dropped again by another signer (schema 26). It is on the experimental Postgres store.

Two independent readings, by reading only. The first found SR-1792 to SR-1795, the second SR-1796 to SR-1798, and the second said to merge. The commit with the answers to the second had no independent reading. The project's own review read all the source at the final commit, and the tests line by line.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 4 | 4 | 0 | 0 | 0 |
| Info | 2 | 1 | 0 | 1 | 0 |
| **Total** | **7** | **6** | **0** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1792 | Medium | keys reload | A row that the signer did not make stopped every keys reload, and the error did not say which row | Fixed: it names the row |
| SR-1793 | Low | tests | `compatible_from`, a time with two rows, and a head below the ceiling had no test | Fixed |
| SR-1794 | Low | docs | Three texts were not exact | Fixed |
| SR-1795 | Info | docs, comments | Small points | Fixed |
| SR-1796 | Low | docs | More texts were not exact | Fixed |
| SR-1797 | Low | tests | One check compared nothing | Fixed |
| SR-1798 | Info | store | A choice in the design of the new row | Accepted, with its reason in the design |

## Earlier findings

None is closed by this change.

## Checks

CI ran the tests on the merged code.
