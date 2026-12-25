# Security review, pass 118

- Date: 2026-12-24
- Pull requests: [#785](https://github.com/attenuo-dev/attenuo/pull/785) (merged as `b9a07963`)
- Related: [HTTP API](../reference/http-api.md), [identity providers](../guides/identity-providers.md), [upgrading](../guides/upgrading.md)

## Scope and method

An optional time claim that is present must be a number. `nbf`, `iat` and `auth_time` of another type are refused on every path that reads them, with the code that the path has for a missing claim. A credential without the claim is taken as before. No release has this change yet.

Two independent readings. The first found SR-1935 to SR-1939 and said to merge. The second read the last commit, found SR-1940 and said to merge. The project's own review read the whole change, and wrote its last two commits: tests, and the corrections after the first reading, which the second reading read.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 2 | 2 | 0 | 0 | 0 |
| Info | 4 | 2 | 1 | 1 | 0 |
| **Total** | **6** | **4** | **1** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1935 | Low | docs | The texts on objects and arrays were not exact | Fixed: an empty one is refused as another type is, one with a member where the claims are decoded, with a test for each |
| SR-1936 | Low | docs | The texts for an actor token and a client assertion named one code where there are two | Fixed |
| SR-1937 | Info | docs | Small points: the upgrade guide on `auth_time`, the code at a console sign-in, a number out of range and the message of a step-up | Fixed |
| SR-1938 | Info | `attribute_claims` | `auth_time` can be copied as an attribute | Accepted: this change does not touch it |
| SR-1939 | Info | tests | An actor token with such a claim had no test of its own | Fixed in part: it has one. An ID-JAG, an approval and a console sign-in rest on the check that all share |
| SR-1940 | Info | changelog | A sentence on the codes could be clearer | Fixed |

## Earlier findings

None is closed by this change.

## Checks

Nine faults were put in by hand, one at a time, and a test caught each. CI ran the tests on the merged code.
