# Security review, pass 128

- Date: 2026-12-25
- Pull requests: [#796](https://github.com/attenuo-dev/attenuo/pull/796) (merged as `70dabcc2`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [the plan](../design/byok-plan.md) (PR 8), [ADR-0004](../decisions/0004-rust-workspace-layout.md)

## Scope and method

The `[encryption]` section, the code that opens the key it names and the check of a stored key moved from the server crate to a crate of their own, `attenuo-encryption`. `attenuo audit verify --open` uses that crate and nothing of the server. What the code does is meant to be the same.

Two independent readings, by reading only. The first found SR-2058 to SR-2064 and asked for changes. The second found SR-2065 to SR-2068 and said to merge; after it only words changed. The project's own review read the whole change.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 1 | 1 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 7 | 6 | 0 | 1 | 0 |
| Info | 3 | 2 | 0 | 1 | 0 |
| **Total** | **11** | **9** | **0** | **2** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2058 | High | docs of the code | A link in a comment made the build of the docs fail | Fixed before the merge |
| SR-2059 | Low | server log | The lines of the moved code have another target | Accepted: no released server writes them |
| SR-2060 | Low | tests | The guard on reads of files did not know three names | Fixed |
| SR-2061 | Low | tests | The comment on what the guard looks at was behind | Fixed |
| SR-2062 | Info | tests | The check of the error texts did not cover the new crate | Fixed |
| SR-2063 | Low | docs | Texts named the moved parts by their old places | Fixed |
| SR-2064 | Info | tests | The test of a limit passes without a look where the system does not offer the file it reads | Accepted: the limit is older and did not change |
| SR-2065 | Low | README of the crate | It said that a key is opened and checked today | Fixed |
| SR-2066 | Low | README of the crate | One sentence promised too much | Fixed |
| SR-2067 | Low | docs of the code | The text of a module was not exact | Fixed |
| SR-2068 | Info | ADR-0004 | Two names were not right | Fixed |

## Earlier findings

One finding of [pass 113](security-review-2026-12-24-pass113.md) was open in part.

| ID | Severity | Status now |
|---|---|---|
| SR-1822 | Low | Fixed: `attenuo audit verify --open` needs the small crate only. The CLI still depends on the server crate for `attenuo tenant import` and `attenuo store enable-encryption`, which run a server's own code |

## Checks

12 changes made by hand were each noticed. CI ran the tests on the merged code.
