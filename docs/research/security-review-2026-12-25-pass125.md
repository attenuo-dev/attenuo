# Security review, pass 125

- Date: 2026-12-25
- Pull requests: [#793](https://github.com/attenuo-dev/attenuo/pull/793) (merged as `3459064f`)
- Related: [config](../reference/config.md), [deploying](../guides/deploying.md), [multi-tenancy plan](../design/multi-tenancy-plan.md), [turning tenancy on](../design/tenancy-enable-and-import.md)

## Scope and method

The deliveries of all tenants' checkpoints to the outside sink share their connections, and there is a bound on how many run at once. The queue of the default chain keeps a client of its own. It is for servers with tenancy on, which a start still refuses.

Three independent readings, by reading only. The first found SR-2023 to SR-2031 and the second SR-2032 to SR-2037, and both asked for changes. SR-2027 is the higher of the two severities they gave it. The third found SR-2038 to SR-2043 and said to merge. The project's own review read the source, four of the new tests and the texts; the other tests rest on the independent readings.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 1 | 1 | 0 | 0 | 0 |
| Medium | 3 | 3 | 0 | 0 | 0 |
| Low | 12 | 10 | 1 | 1 | 0 |
| Info | 5 | 3 | 0 | 2 | 0 |
| **Total** | **21** | **17** | **1** | **3** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2023 | High | tests | A test that counts the takers of a set in force failed with the change, and CI was red | Fixed before the merge |
| SR-2024 | Medium | sink | A delivery that waited for its place could go out after its term or after a stop | Fixed |
| SR-2025 | Medium | sink | Many chains whose receiver does not answer could hold up the others and make their waits longer | Fixed, with the limit stated in the config reference |
| SR-2026 | Low | sink | A place that was not given counted as a failed delivery | Fixed |
| SR-2027 | Medium | sink | The number of deliveries at once was no bound on the connections | Fixed: opening one has a bound of its own |
| SR-2028 | Low | start | What happens when the shared runtime cannot start was not said | Fixed as text |
| SR-2029 | Low | sink | A lookup of the receiver's name could wait behind many others | Fixed |
| SR-2030 | Low | config reference | `timeout_seconds` also bears on a sink that is a file, which was not said | Fixed |
| SR-2031 | Low | tests | A check in a new test could fail by its timing | Fixed |
| SR-2032 | Low | tests | So could another one | Fixed |
| SR-2033 | Low | docs | A place is held a little longer than the texts said | Fixed as text |
| SR-2034 | Low | sink, metrics | What a lane still holds when it ends while it waits for a place is not counted | Accepted: the server's log names it, and a lane that ends during its backoff does the same |
| SR-2035 | Low | server log | At a shutdown, a lane that waited was told as a delivery under way | Fixed in part: the line says either |
| SR-2036 | Info | config reference | That chains can hold each other up was not said there | Fixed |
| SR-2037 | Info | sink | Several connections that have ended may each be tried once | Accepted: at most 64 are kept |
| SR-2038 | Low | tests | A comment stood at the wrong test | Fixed |
| SR-2039 | Low | docs | The highest number of connections was told as exact | Fixed as text |
| SR-2040 | Low | tests | The new test held the bound on opening connections and not the one on those that are kept | Fixed |
| SR-2041 | Info | sink | The wait to open a connection counts in the time of the request | Accepted: the docs say so |
| SR-2042 | Info | docs | After a burst some connections stay that nobody needs | Fixed as text |
| SR-2043 | Info | docs | Small points in the wording | Fixed |

## Earlier findings

None is closed by this change.

## Checks

Of 12 changes made by hand the tests caught 11. CI ran the tests on the merged code.
