# Security review, pass 87

- Date: 2026-12-24
- Pull requests: [#730](https://github.com/attenuo-dev/attenuo/pull/730) (merged as `ead5783b`), [#733](https://github.com/attenuo-dev/attenuo/pull/733) (merged as `78da2c85`)
- Related: [ADR-0046](../decisions/0046-per-user-upstream-credentials.md), [the plan](../design/per-user-credentials-plan.md) (PR 3), [guide](../guides/per-user-credentials.md)

## Scope and method

A tenant's own token brokers: for an upstream with `kind = "user_exchange"` the server gets each user's own token at the tenant's broker, with the tenant's secret and key and under its egress rule. The questions were whether a token, a statement or a secret of one tenant can reach another, and what a reload leaves behind. Nobody can use this part yet, since a start refuses `[tenancy] enabled = true`. The limits on brokers, upstreams and signatures hold for the server's own file too; the feature is in no release.

Four independent readings. The first (tenants and egress, SR-1247 to SR-1253) and the second (reloads, limits and locks, SR-1254 to SR-1262) read the first version side by side, and the third read the answers (SR-1263 to SR-1265, and more of SR-1247 and SR-1254). These three ran tests and probes of their own and asked for changes. The fourth read the final change of #730, by reading only, found SR-1266 to SR-1271 and what was left of SR-1256, and said to merge. #733 answers it and had no independent reading; the project's own review read it line by line. For #730, the project's own review read all the source at the final change, but not the test files, which the independent readings covered.

No reader found a token, a statement or a secret of one tenant at another. No real broker was tried. Two points about older code that this change does not touch are on the list of what is settled before tenancy can be turned on.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 4 | 4 | 0 | 0 | 0 |
| Low | 10 | 10 | 0 | 0 | 0 |
| Info | 11 | 8 | 0 | 3 | 0 |
| **Total** | **25** | **22** | **0** | **3** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1247 | Medium | docs | Four texts said that answers are still searched for a user's old tokens after changes that in fact end the search | Fixed: the guide lists every change that ends it, each with a test |
| SR-1248 | Low | docs | An answer that attenuo gives inside a session that was open at a reload has the token of that session | Fixed as text: the ADR, the guide and the threat model say so. It goes to the same URL |
| SR-1249 | Low | tests | No test held the rules on redirects, proxies and the CA for a tenant's broker client | Fixed |
| SR-1250 | Low | tests | No test held the limits for a token that arrives after a change | Fixed |
| SR-1251 | Low | docs | The guide told a tenant's operator to restart the server | Fixed: a tenants reload |
| SR-1252 | Info | tests | Two log lines name the tenant, which no test held | Fixed |
| SR-1253 | Info | docs | A full set of places to sign read like a broken signer | Fixed |
| SR-1254 | Medium | user tokens | A request that waited to be signed went to the broker after its settings had changed, its tenant was disabled or the broker was paused | Fixed: it is looked at again right before it is sent. One whose connection has begun still goes out, for up to 5 seconds, and the ADR says so |
| SR-1255 | Medium | user tokens | While a tenant with many tokens was disabled or changed, the requests of the others waited | Fixed: a request takes no shared lock, and tokens are dropped after the locks |
| SR-1256 | Low | docs | The outcome `settings_changed` was described wrongly | Fixed, the last part in #733 |
| SR-1257 | Low | user tokens | Each build of one tenant went over all tenants | Fixed: a set that was applied is not applied again |
| SR-1258 | Low | metrics | A tenant's file could make any number of series | Fixed: at most 128 such upstreams in a file |
| SR-1259 | Low | tests | Four rules on reloads had no test | Fixed |
| SR-1260 | Low | docs | A time was given too short | Fixed |
| SR-1261 | Info | signing | Many tenants with a signer that hangs can fill the threads that all share | Accepted: 16 for each tenant, signatures by Vault end after 2.5 seconds, and the pull request says so |
| SR-1262 | Info | docs | A call that has its token when a reload ends can still send it | Fixed as text |
| SR-1263 | Medium | docs | A merge left conflict markers in the list of decisions | Fixed |
| SR-1264 | Low | tests | Five more rules had no test | Fixed |
| SR-1265 | Info | docs, comments | Four small points | Fixed |
| SR-1266 | Info | user tokens | After a panic in the step that applies a reload, the next one could leave out a part | Fixed in #733. Nothing there is known to panic |
| SR-1267 | Info | comments | A sentence on builds that began before a change was not exact | Fixed in #733 |
| SR-1268 | Info | docs | A tenant that is held keeps its tokens in memory, which no text said | Fixed in #733: the plan says so. No call gets them |
| SR-1269 | Info | user tokens | A policy reload of one tenant goes over all tenants | Accepted: about 1 ms for 1,000 tenants, and no request waits for it |
| SR-1270 | Info | comments | A test's comment on the development root mint was wrong | Fixed in #733 |
| SR-1271 | Info | comments | Three comment lines are too long | Accepted: layout only |

## Earlier findings

None is closed by this change. The eight findings that are open before tenancy is turned on stay so.

## Checks

About 90 changes were made by hand, one at a time, and those that no test noticed got a test; the table is in the plan. CI ran the tests on the merged code.
