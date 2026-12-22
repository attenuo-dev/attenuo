# Security review, pass 44

- Date: 2026-12-22
- Pull requests: [#643](https://github.com/attenuo-dev/attenuo/pull/643) (merged as `d2bace32`)
- Related: [ADR-0046](../decisions/0046-per-user-upstream-credentials.md), [per-user credentials plan](../design/per-user-credentials-plan.md) (PR 1)

## Scope and method

The proxy can ask a source for the credential of each request's own user, in place of one secret per upstream. The readings covered whose credential a request carries, the order of the decision, the credential and the last lease check, the search of answers for the credential, the end of a listen stream with its credential, and which upstreams the router mounts.

No release has this change, and no configuration key sets a source. Only Rust code that uses `attenuo-proxy` as a library can set one, so nothing found here can be reached in a server.

Three independent readings, each of the commits as they stood. The first found SR-518 to SR-524 and asked for fixes. The second found SR-525 to SR-528 and asked for fixes. The third checked the last two commits, found nothing new and said to merge.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 2 | 2 | 0 | 0 | 0 |
| Low | 6 | 6 | 0 | 0 | 0 |
| Info | 3 | 2 | 0 | 1 | 0 |
| **Total** | **11** | **10** | **0** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-518 | Medium | proxy, router | An upstream renamed after its source was set was mounted with no credential | Fixed: a source counts only for the name and URL it was set for, and when one matches no upstream, no upstream without a credential of its own is mounted |
| SR-519 | Low | tests | The test that a running answer outlives its credential almost never failed when it should | Fixed |
| SR-520 | Low | tests | No test showed that a user's credential skips the environment's proxy | Fixed |
| SR-521 | Low | tests | No test showed that a `401` to a request the proxy sends itself is reported to the source | Fixed |
| SR-522 | Low | docs, console | Four lists did not name the new error codes or the new stream end cause | Fixed |
| SR-523 | Low | proxy, log | The error for a credential made for another user was logged once per request | Fixed: once per upstream and minute |
| SR-524 | Info | log texts, docs | Two log texts, a comment and the changelog were not exact | Fixed |
| SR-525 | Medium | proxy, router | Of two upstreams with one name, the one the source was not set for was mounted with no credential | Fixed: it is not mounted, and a source for a name that two upstreams have is refused |
| SR-526 | Low | tests | One test could not see the request it was there to rule out | Fixed: each upstream of the test records what it gets |
| SR-527 | Info | tests | The order of the two refusals before a request is read had no test | Fixed |
| SR-528 | Info | comments | Two comment lines are longer than the others | Accepted: layout only |

## Checks

The pull request lists 36 mutations, each of which fails a named test. The readers applied many of those, and some of their own. The ones that no test caught are SR-519 to SR-521, SR-526 and SR-527.

The proxy benchmark that the plan asks for has not been run on this change.
