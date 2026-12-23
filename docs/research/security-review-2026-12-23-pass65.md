# Security review, pass 65

- Date: 2026-12-23
- Pull requests: [#678](https://github.com/attenuo-dev/attenuo/pull/678) (merged as `4af54f2b`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [customer-held keys plan](../design/byok-plan.md) (PR 6, third part), [pass 64](security-review-2026-12-23-pass64.md)

## Scope and method

The console's sessions, on SQLite and Postgres: which of their values can be kept sealed under the platform's customer-held keys, and what a sign-in, a step-up and a logout do when a key cannot be had. No server gives a store its sealer, and a configuration with `[encryption]` is refused at start.

Two independent readings of the code, both of which said to merge; the readers did not build it. The first found SR-834 to SR-838, and its severities were not kept. The second found SR-839 to SR-843. What changed after it is docs only, and the later merges of `main` had no conflict. The project's own review before the merge read the code and the docs of the final change whole, and its tests in part.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 2 | 2 | 0 | 0 | 0 |
| Info | 3 | 1 | 0 | 1 | 1 |
| Not recorded | 5 | 5 | 0 | 0 | 0 |
| **Total** | **10** | **8** | **0** | **1** | **1** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-834 | Not recorded | step-up | What the undo of a step-up answers when it cannot tell whether the raised claims still stand | Fixed: an error, and the server ends the session |
| SR-835 | Not recorded | outage | The answer when the keys cannot be had for now | Fixed: 503 `encryption_key_unavailable` with `Retry-After: 5` |
| SR-836 | Not recorded | logout | It needed a key | Fixed: it needs none, and makes the same checks of the request |
| SR-837 | Not recorded | tests | Some cases had no test | Fixed |
| SR-838 | Not recorded | docs | Some texts were not exact | Fixed |
| SR-839 | Low | docs | The plan said that a failed step-up changed nothing, which does not hold for a withdrawn key | Fixed |
| SR-840 | Low | logout | During an outage only a page that was open before it can log out | Fixed: stated in the known limits |
| SR-841 | Info | docs | The HTTP reference did not say that the 500 of a step-up ends its session | Fixed |
| SR-842 | Info | sessions | Without encryption, a stored row of the form of a sealed value is refused until it is pruned | Accepted |
| SR-843 | Info | step-up | Two step-ups of one session at the same time; older than this change | Open: a small change of its own follows |

## Checks

The plan lists the changes made by hand under PR 6, third part; each fails a named test. The pull request ran the workspace tests and the Postgres 16 suites.
