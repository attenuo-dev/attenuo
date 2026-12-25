# Security review, pass 138

- Date: 2026-12-25
- Pull requests: [#806](https://github.com/attenuo-dev/attenuo/pull/806) (merged as `9bf365fe`)
- Related: [multi-tenancy plan](../design/multi-tenancy-plan.md), [HTTP API](../reference/http-api.md), [config](../reference/config.md)

## Scope and method

What the delivery to the outside sink still holds for a tenant that is no longer served is counted as dropped when it ends, with a line in the server's log. It is for servers with tenancy on, which is experimental and in no release.

Three independent readings, by reading only. The first found SR-2194 to SR-2199 and the second SR-2200 to SR-2203, and both asked for changes. The third found SR-2204 to SR-2208 and said to merge. The project's own review read the source whole, and the commit that came after line by line.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 2 | 2 | 0 | 0 | 0 |
| Low | 13 | 8 | 0 | 5 | 0 |
| Info | 0 | 0 | 0 | 0 | 0 |
| **Total** | **15** | **10** | **0** | **5** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2194 | Medium | sink, metrics | What a lane holds from a term that is over is not counted, and the reason given was wrong | Fixed: it has a line in the log, and the docs give the rule |
| SR-2195 | Low | server log | A line could lose the name of the tenant | Fixed |
| SR-2196 | Low | server log | The line at a shutdown named a wrong cause | Fixed: there is one line for all lanes |
| SR-2197 | Low | sink | A tenant that is served again while its old lane ends can wait up to 30 seconds for its next delivery | Accepted: it is a known limit, and a test holds what happens |
| SR-2198 | Low | docs | Texts were behind the code | Fixed |
| SR-2199 | Low | tests | Some paths had no test | Fixed |
| SR-2200 | Medium | sink | The lane of a retired tenant could end at once although its term was still served | Fixed |
| SR-2201 | Low | docs, server log | A sentence promised a delivery by the next leader, and some items were dropped without a word | Fixed |
| SR-2202 | Low | tests | A test depended on its timing | Fixed |
| SR-2203 | Low | server log | One end can give two error lines | Accepted: each says something of its own |
| SR-2204 | Low | tests | The new test could pass without testing the fix | Fixed |
| SR-2205 | Low | comments | Two long lines | Fixed |
| SR-2206 | Low | server log | The line for an item whose term is over names the leader, also for a tenant that no node serves | Accepted: the line at the end of the lane is exact |
| SR-2207 | Low | changelog, metrics | The short texts leave the exception out | Accepted: the HTTP reference has the whole rule |
| SR-2208 | Low | tests | No test reads the new line of the log | Accepted |

## Earlier findings

Two findings of [pass 125](security-review-2026-12-25-pass125.md) are closed.

| ID | Severity | Status now |
|---|---|---|
| SR-2034 | Low | Fixed: it is counted, for the items of the term that was served |
| SR-2035 | Low | Fixed: a shutdown writes one line for all lanes, which does not name a delivery under way |

## Checks

17 changes made by hand each fail a test. CI ran the tests on the merged code.
