# Security review, pass 121

- Date: 2026-12-24
- Pull requests: [#788](https://github.com/attenuo-dev/attenuo/pull/788) (merged as `c61935ea`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [the plan](../design/byok-plan.md) (PR 8), [CLI](../reference/cli.md)

## Scope and method

`attenuo store import` can copy a store that `attenuo store enable-encryption` was run on, once a build reads sealed records. It refuses one where that step did not finish. No build reads such records yet, so the command refuses a file with encryption keys as before.

Two independent readings, by reading only. The first found SR-1961 to SR-1969, the second SR-1970 to SR-1972, and both said to merge. The last commit, with the answers to the second, had no independent reading. The project's own review read the source, and that commit line by line; the tests rest on the independent readings.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 6 | 6 | 0 | 0 | 0 |
| Info | 6 | 5 | 0 | 1 | 0 |
| **Total** | **12** | **11** | **0** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1961 | Low | messages | The refusal of a file where turning encryption on did not finish said something that is not so | Fixed: it says what to run |
| SR-1962 | Low | import | The keys of the run limits were read before the checks of type and size | Fixed: they are read once, through those checks |
| SR-1963 | Low | tests | The case of a file with no record of the step met another refusal first | Fixed: there is one for each |
| SR-1964 | Low | tests | Only the first of the three keys of the run limits was held by a test | Fixed: each is tried alone |
| SR-1965 | Low | plan | That the import does not look for console accounts in an encrypted store was not said | Fixed as text: no server starts on such a store |
| SR-1966 | Info | tests | A test said more than it showed on the older records | Fixed |
| SR-1967 | Info | docs | The CLI reference did not name all the new reasons for `bad_value` | Fixed |
| SR-1968 | Info | comments, changelog | Small points in texts and the length of lines | Fixed |
| SR-1969 | Info | import | One arm of a check cannot be reached | Accepted: it stays as a guard |
| SR-1970 | Low | tests | The check of clear keys of the run limits, in a file with rows of the key tables, had no test | Fixed |
| SR-1971 | Info | import | The bound on the rows it holds counted names and not rows | Fixed |
| SR-1972 | Info | plan | One sentence stood twice, and a line of a table lacked its noun | Fixed |

## Earlier findings

None is closed by this change. SR-1446 is about `attenuo tenant import` and stays open: `attenuo store import` now refuses such a file by its state, and the version of the file keeps it out of the other command.

## Checks

The changes made by hand and the tests that caught them are in the plan. CI ran the tests on the merged code.
