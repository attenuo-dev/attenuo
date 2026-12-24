# Security review, pass 117

- Date: 2026-12-24
- Pull requests: [#778](https://github.com/attenuo-dev/attenuo/pull/778) (merged as `f7c68d9a`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md) (section 8), [the plan](../design/byok-plan.md) (PR 8), [CLI](../reference/cli.md)

## Scope and method

`attenuo store import` can copy a store with customer-held keys into Postgres, once a build reads sealed records. No build does yet, so the command refuses such a file as before.

Three independent readings, by reading only. The first found SR-1919 to SR-1926 and asked for changes. The second found SR-1927 to SR-1932, the third SR-1933 and SR-1934, and both said to merge. The answers to the third, a case of a test and lines of the plan, had no independent reading. The project's own review read all the source, and those last lines; the tests rest on the independent readings.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 2 | 2 | 0 | 0 | 0 |
| Low | 8 | 8 | 0 | 0 | 0 |
| Info | 6 | 6 | 0 | 0 | 0 |
| **Total** | **16** | **16** | **0** | **0** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1919 | Medium | key check | A store whose reference to its key had changed could be served and never imported | Fixed: the key service says whether it is the same key |
| SR-1920 | Medium | key check | The calls to the key service had no bound in all, and the source stayed locked meanwhile | Fixed: 10 minutes and 100 ms for each key. That the source stays locked is meant, and the docs say so |
| SR-1921 | Low | messages | The cause of a refused key was lost | Fixed |
| SR-1922 | Low | import | A clear value where every value is sealed was copied without a word | Fixed: it is refused |
| SR-1923 | Low | tests | Three rules had no test | Fixed |
| SR-1924 | Low | import | A log in which the server then finds no key could pass | Fixed |
| SR-1925 | Info | plan | The check has one key for all tenants | Fixed as text: the part that gives each tenant a key of its own has it on its list |
| SR-1926 | Info | docs, messages | Small points in texts | Fixed |
| SR-1927 | Low | import | What the check collects from the log had no bound | Fixed: it holds no more than the rows of the keys |
| SR-1928 | Low | plan | It said that a file does not change, and it does | Fixed |
| SR-1929 | Info | tests | A table with sealed values that the import does not know would be passed over | Fixed: a test fails for one |
| SR-1930 | Info | tests | No test had a record of an outage with its header only | Fixed |
| SR-1931 | Info | messages | Near the end of the time a failure was told as a slow key service | Fixed |
| SR-1932 | Info | Rust API | `ImportOptions` could no longer be shared between threads | Fixed |
| SR-1933 | Low | plan | That the records of an outage that name a key are not compared was not said | Fixed as text, with a test. The signer compares them |
| SR-1934 | Low | plan | What the import itself needs before encryption can be turned on was not on the list | Fixed |

## Earlier findings

None is closed by this change. SR-1446 stays open: the refusal of a file where turning encryption on did not finish comes with a later change.

## Checks

The changes made by hand and the tests that caught them are in the plan. CI ran the tests on the merged code.
