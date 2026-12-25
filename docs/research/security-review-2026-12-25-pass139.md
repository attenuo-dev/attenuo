# Security review, pass 139

- Date: 2026-12-25
- Pull requests: [#807](https://github.com/attenuo-dev/attenuo/pull/807) (merged as `bafffb90`)
- Related: [multi-tenancy plan](../design/multi-tenancy-plan.md), [threat model](../spec/threat-model.md), [HTTP API](../reference/http-api.md)

## Scope and method

When a tenant is disabled, held or changed, the state built from its old settings leaves the server's memory at once, or with the last request that still uses it. It is for servers with tenancy on, which is experimental and in no release.

Two independent readings; the readers also ran tests and probes. The first found SR-2209 to SR-2217 and asked for changes. The second found SR-2219 to SR-2226 and said to merge. SR-2217 was noted beside the change with no severity, and SR-2218 comes from an earlier pull request. The merges of the main branch after the second reading had no independent one. The project's own review read the source whole, those merges first; the tests rest on the independent readings.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 7 | 6 | 0 | 1 | 0 |
| Info | 8 | 5 | 0 | 3 | 0 |
| Not recorded | 2 | 1 | 0 | 1 | 0 |
| **Total** | **18** | **13** | **0** | **5** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2209 | Medium | threat model | It said that a held tenant keeps nothing but leases and approvals. The tokens of its users at the upstreams stayed too | Fixed: a hold lets go of them, and the text says what stays |
| SR-2210 | Low | requests | One tenants reload could answer `tenant_unknown` for a tenant that is served throughout | Fixed: a request tries three times |
| SR-2211 | Low | HTTP reference | How a stream that nobody reads ends was not said | Fixed |
| SR-2212 | Low | tests | Several rules had no test | Fixed |
| SR-2213 | Info | metrics, log | A stream that the server closed was counted as closed by the client | Fixed |
| SR-2214 | Info | tenants reload | A slow read of the store delays the moment at which an old state goes | Fixed as text: a known limit of the plan |
| SR-2215 | Info | registry | An old set of tenants can be freed while a lock is held | Accepted: it costs time only, and no lock is taken in it |
| SR-2216 | Info | tests | The reason given in a list was not exact | Fixed |
| SR-2217 | Not recorded | notifiers | A notifier that cannot start is made anew at each reload, and the state of its tenant with it | Accepted: a request did the same before |
| SR-2218 | Not recorded | tenant state | The state of a tenant that was disabled or changed stayed in memory, with its secrets, until the next build. The second reading of [#730](https://github.com/attenuo-dev/attenuo/pull/730) named it | Fixed: it goes at the change |
| SR-2219 | Low | tests | The order of two reads had no test | Fixed |
| SR-2220 | Low | design | The page on the metrics did not name the new cause | Fixed |
| SR-2221 | Low | tests | The two new lines of the log had no test | Fixed |
| SR-2222 | Low | tests | One check matters for a moment only and has no test | Accepted |
| SR-2223 | Info | takeover | A takeover that fails late can cost tenants the tokens of their users | Accepted: they are asked for again, and the pull request says so |
| SR-2224 | Info | threat model | It said "at once" for tokens that go with the next look | Fixed as text |
| SR-2225 | Info | requests | Two reloads in a row can still give that answer | Accepted: the text says so |
| SR-2226 | Info | changelog | A new public function had no line | Fixed |

## Earlier findings

None is closed by this change.

## Checks

The changes made by hand and the tests that caught them are in the plan. CI ran the tests on the merged code.
