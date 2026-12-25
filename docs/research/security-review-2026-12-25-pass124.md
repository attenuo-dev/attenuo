# Security review, pass 124

- Date: 2026-12-25
- Pull requests: [#780](https://github.com/attenuo-dev/attenuo/pull/780) (merged as `15f1b72f`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md), [multi-tenancy plan](../design/multi-tenancy-plan.md), [deploying](../guides/deploying.md)

## Scope and method

A start, a takeover and the timer of the signer read what they need for the chains of all tenants in pages, and no longer chain by chain. It is for servers with tenancy on, which a start still refuses.

Three independent readings, by reading only. The first found SR-2004 to SR-2015 and asked for changes. The second found SR-2016 to SR-2021, the third SR-2022, and both said to merge. The project's own review read the source whole; the tests rest on the independent readings.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 8 | 7 | 0 | 1 | 0 |
| Info | 10 | 10 | 0 | 0 | 0 |
| **Total** | **19** | **18** | **0** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2004 | Medium | tests, Postgres | Two tests on a cluster counted the tries of the way before | Fixed |
| SR-2005 | Low | key install | A tenant that is refused was handled out of its turn | Fixed |
| SR-2006 | Low | takeover | One slow page could use up the time of a whole takeover | Fixed: at most two failed pages are waited for |
| SR-2007 | Low | timer | A statement was sent with nothing to ask for, on servers without tenancy too | Fixed |
| SR-2008 | Low | tests | The rule of the timer had no test | Fixed |
| SR-2009 | Low | tests, Postgres | The reads of the keys were compared under a role that sees every row | Fixed: also under the runtime role |
| SR-2010 | Low | tests | Three more rules had no test | Fixed |
| SR-2011 | Info | store, Postgres | A row was put to a tenant by a sentence and not by its own column | Fixed |
| SR-2012 | Info | store, memory | The memory store does the work in more than one step | Fixed as text |
| SR-2013 | Info | timer | The plan of its statement could change with the numbers in the database | Fixed |
| SR-2014 | Info | tests | The bound on the count of statements was loose | Fixed |
| SR-2015 | Info | docs | Several sentences were not exact | Fixed |
| SR-2016 | Low | design | The imports of a pass are judged before a chain gets its keys, so another tenant may be refused than before | Fixed as text: no server can meet that case today, and the text says what a later change must do |
| SR-2017 | Low | tests | No test holds the turn of a tenant that is refused | Accepted: the outcome is the same in either order |
| SR-2018 | Info | timer | What it does with a row that cannot be read was not settled | Fixed |
| SR-2019 | Info | timer | It read the newest entry of chains that have no key | Fixed |
| SR-2020 | Info | design | The time that failed pages take was not exact | Fixed |
| SR-2021 | Info | design | More sentences were not exact | Fixed |
| SR-2022 | Info | design, comments | Four small points in texts | Fixed |

## Earlier findings

None is closed by this change.

## Checks

Of 49 changes made by hand the tests caught 46. The other three change no outcome. CI ran the tests on the merged code.
