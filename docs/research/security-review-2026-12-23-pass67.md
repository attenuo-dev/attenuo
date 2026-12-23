# Security review, pass 67

- Date: 2026-12-23
- Pull requests: [#684](https://github.com/attenuo-dev/attenuo/pull/684) (merged as `b2c451c5`), and [#683](https://github.com/attenuo-dev/attenuo/pull/683) (merged as `464cbce6`) for SR-863
- Related: [step-up](../reference/http-api.md#step-up), [admin console design](../design/admin-console.md), [pass 65](security-review-2026-12-23-pass65.md)

## Scope and method

The audit records of the console's sign-in, step-up, logout and revocation of sessions: a sign-in or a step-up stands only with its `allow` record, in whatever order several step-ups of one session come and fail.

Three independent readings of #684. The first found SR-852 to SR-858, the second SR-859 to SR-863 and the third SR-864 to SR-867. Each asked for fixes; the third found the logic sound. What changed after it is text and one line of a test, which no reader has read. One more point is left for a later change and gets its number there. #683 had one reading of its own, with no findings.

SR-863 failed closed. SR-864 was High because it stopped the merge; it is about a table.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 2 | 2 | 0 | 0 | 0 |
| Medium | 4 | 4 | 0 | 0 | 0 |
| Low | 6 | 6 | 0 | 0 | 0 |
| Info | 4 | 3 | 0 | 1 | 0 |
| **Total** | **16** | **15** | **0** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-852 | Medium | step-up | What happens to a session when the commit of its step-up has an unknown outcome | Fixed: the session is read again, and ends unless it holds what the step-up wrote |
| SR-853 | Medium | console routes | What happens to a write and its record when the client closes the connection | Fixed: they are one task, which is finished |
| SR-854 | Medium | docs | The first wording of the public texts | Fixed |
| SR-855 | Low | docs | A row of the error table did not name the end of a session | Fixed |
| SR-856 | Low | docs | A sentence of the console guide did not name it either | Fixed |
| SR-857 | Low | docs | What is left when the undo and the delete both fail was not stated | Fixed: the session stays, and the server log says so |
| SR-858 | Info | docs | Two points on a comment and on wording | Fixed |
| SR-859 | Medium | step-up | A rule of this change that kept a session by its earlier `auth_time` was wrong for some orders | Fixed: the rule is gone |
| SR-860 | Low | docs | The list of the work that runs in the scope of its request was not exact | Fixed |
| SR-861 | Low | tests | No test held that the task keeps the scope and the span of the request | Fixed |
| SR-862 | Info | docs, tests | Three points on wording | Fixed |
| SR-863 | High | console sign-in, Postgres | On the leader of a cluster, on the experimental Postgres store, a sign-in was always refused with a 500 | Fixed by #683 |
| SR-864 | High | docs | A row of the error table was changed in the docs and not in the code, which fails a test | Fixed |
| SR-865 | Low | docs | The changelog and the guide did not say that a failure of the store in a step-up ends the session | Fixed |
| SR-866 | Info | docs | Two points on wording | Fixed |
| SR-867 | Info | console sign-in | What is recorded for a sign-in whose outcome is unknown | Accepted: nobody holds the cookie of such a session, and the maintenance deletes it |

## Earlier findings

SR-843 of pass 65 is fixed by this change.

## Checks

Each part of the change taken out by hand fails its test. The third reader's model of overlapping step-ups, with failing records, failing undos and commits of unknown outcome, found no session left with a raise and no record, as long as the store can delete it.
