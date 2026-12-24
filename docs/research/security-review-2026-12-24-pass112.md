# Security review, pass 112

- Date: 2026-12-24
- Pull requests: [#774](https://github.com/attenuo-dev/attenuo/pull/774) (merged as `b78cc47f`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md) (section 4.15), [pass 96](security-review-2026-12-24-pass96.md)

## Scope and method

A start and a tenants reload look for the last act of all tenant names in a few reads of the store, not in some for each name. It is for servers with tenancy on, which a start still refuses.

Four independent readings, by reading only. The first found SR-1799 to SR-1803, the second SR-1804 to SR-1808, the third SR-1809 to SR-1812, and the fourth, a short one of the last commit, SR-1813. All four said to merge. SR-1812 is about code from before this change, and goes with what SR-796 leaves for a tenant with customer-held keys. The project's own review read the whole change at the final commit.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 8 | 7 | 0 | 1 | 0 |
| Info | 6 | 4 | 0 | 1 | 1 |
| **Total** | **15** | **12** | **0** | **2** | **1** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1799 | Medium | tests | Two rules of the new read had no test: the pages and the stored forms | Fixed |
| SR-1800 | Low | messages | The refusal could name the wrong tenant | Fixed |
| SR-1801 | Low | tenant names | The second try and the memory cover all tenants together | Fixed as text |
| SR-1802 | Low | docs | The new texts were not exact | Fixed |
| SR-1803 | Info | tenant names | A chain with a damaged form no longer refuses a start when it has no act of a name | Accepted: the design says so |
| SR-1804 | Low | tenant names | A chain that the store gave no answer for would have counted as never retired | Fixed: it is an error |
| SR-1805 | Low | messages | A busy moment of the store was told as the fault of another tenant | Fixed |
| SR-1806 | Low | messages, SQLite | A column of the wrong type names no tenant | Accepted: the docs say so |
| SR-1807 | Info | changelog | It did not name one change | Fixed |
| SR-1808 | Info | tests | The list of store errors had no test | Fixed |
| SR-1809 | Low | messages | A fault of the store while the twin of a record was looked up was told as a tenant's | Fixed |
| SR-1810 | Low | tests | The test of the index could pass while the whole index is read | Fixed |
| SR-1811 | Info | docs, comments | Small points in texts and comments | Fixed |
| SR-1812 | Info | tenant names, encryption | The search for the twin of a record compares the name of the tool, which a sealed record does not show | Open before customer-held keys are turned on, with SR-796 |
| SR-1813 | Info | tests | One arm of a message had no test | Fixed |

## Earlier findings

None is closed by this change.

## Checks

29 rules were changed by hand. A test caught 27, and the other two change no result. CI ran the tests on the merged code.
