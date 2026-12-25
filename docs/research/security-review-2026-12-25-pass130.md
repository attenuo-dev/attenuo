# Security review, pass 130

- Date: 2026-12-25
- Pull requests: [#797](https://github.com/attenuo-dev/attenuo/pull/797) (merged as `91b37844`)
- Related: [multi-tenancy plan](../design/multi-tenancy-plan.md), [audit log](../concepts/audit-log.md)

## Scope and method

When the signer cannot read the list of the tenants' chains, it counts as failing, says why in the server's log and reads the list again each second until it can. The default chain is signed as before. On Postgres this holds with tenancy off too. No release has this change yet.

Two independent readings on earlier states, by reading only. The first found SR-2095 to SR-2098 and the second SR-2099 to SR-2101. Both asked for changes, and neither gave severities. A short third one of the last answers is known from the pull request only, and no report of it is kept. The project's own review read the whole change, and the answers line by line.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 0 | 0 | 0 | 0 | 0 |
| Info | 0 | 0 | 0 | 0 | 0 |
| Not recorded | 7 | 7 | 0 | 0 | 0 |
| **Total** | **7** | **7** | **0** | **0** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2095 | Not recorded | server log, Postgres | That the list cannot be read has to be logged also when the signer fails for another reason already | Fixed: it is |
| SR-2096 | Not recorded | changelog | The entry was too narrow, since Postgres changes without tenancy too, and one line of the log did not fit that case | Fixed |
| SR-2097 | Not recorded | signer | The turn of a second caller on one chain | Fixed: it is kept beside the first |
| SR-2098 | Not recorded | signer | A panic was counted as a list that could not be read | Fixed |
| SR-2099 | Not recorded | tests | The new test of the log could fail by its timing | Fixed |
| SR-2100 | Not recorded | server log, Postgres | The change could leave out the line that the signer works again | Fixed |
| SR-2101 | Not recorded | server log, Postgres | A node that no longer leads could log that the list is read again | Fixed |

## Earlier findings

None is closed by this change.

## Checks

The pull request names 10 changes made by hand, each caught. CI ran the tests on the merged code.
