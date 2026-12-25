# Security review, pass 142

- Date: 2026-12-25
- Pull requests: [#811](https://github.com/attenuo-dev/attenuo/pull/811) (merged as `91ae5965`)
- Related: [multi-tenancy plan](../design/multi-tenancy-plan.md), [turning tenancy on](../design/tenancy-enable-and-import.md), [HTTP API](../reference/http-api.md), [config](../reference/config.md), [threat model](../spec/threat-model.md)

## Scope and method

The digests of a tenant's secret files are shown by a keyed value and no longer by the plain SHA-256. A file goes by the name that `tenant.toml` writes. It is for servers with tenancy on, which is experimental and in no release.

Two independent readings; the readers also ran tests. The first found SR-2288 to SR-2297 and asked for changes. The second found SR-2299 to SR-2305 and said to merge. SR-2298 comes from an earlier pull request. What changed after the second reading had no third; it was read line by line. The project's own review read the source whole; the tests and the texts rest on the independent readings.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 7 | 7 | 0 | 0 | 0 |
| Info | 10 | 7 | 0 | 3 | 0 |
| **Total** | **18** | **15** | **0** | **3** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2288 | Low | tests | No test held the documented way to compute the digest | Fixed |
| SR-2289 | Low | tests, cluster status | No test held that a start without the store's key is refused, and such a tenant would have been left out of the report | Fixed: a test, and the report says `unreadable` |
| SR-2290 | Low | tests, Postgres | The record that a tenants reload makes was not compared with what is in memory | Fixed |
| SR-2291 | Low | tests | No test held that the whole confirmation is compared | Fixed |
| SR-2292 | Medium | tenant files | A file in a mounted volume went by the place its link leads to, which differs between nodes | Fixed: it goes by the name in `tenant.toml` |
| SR-2293 | Info | design | A sentence on new fields was not exact | Fixed as text; a test holds the list |
| SR-2294 | Info | design | A sentence on when the key is made was not exact | Fixed as text |
| SR-2295 | Info | tests | Two rules had no test | Fixed |
| SR-2296 | Info | docs | `tenant.toml` itself is shown with its plain SHA-256 | Fixed as text: put no secret in it |
| SR-2297 | Info | tests | A test of the example secrets can fail when its group runs alone | Accepted: it passes in the whole run, and no rule depends on it |
| SR-2298 | Info | `GET /admin/tenants` | The list showed the plain SHA-256 of secret files too. The first reading of [#730](https://github.com/attenuo-dev/attenuo/pull/730) named it | Fixed: they are shown by a keyed value |
| SR-2299 | Low | docs | What happens between a new mount and the next tenants reload was not said | Fixed as text |
| SR-2300 | Low | tests | No test held a volume with secrets alone | Fixed |
| SR-2301 | Low | tests | No test held that the mark of a secret file counts as a change | Fixed |
| SR-2302 | Info | tests | The report on files without a key has no test | Accepted: a server without the key does not start |
| SR-2303 | Info | tests | A name with capital letters had no test | Fixed |
| SR-2304 | Info | comments | A comment was no longer exact | Fixed |
| SR-2305 | Info | tenant files | On a file system that ignores case, one file can have two names, and only one of them counts as a secret | Accepted: a known limit. The tenant would have to write both names itself |

## Earlier findings

None is closed by this change.

## Checks

62 changes made by hand each fail a test. CI ran the tests on the merged code.
