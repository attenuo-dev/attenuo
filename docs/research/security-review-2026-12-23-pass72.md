# Security review, pass 72

- Date: 2026-12-23
- Pull requests: [#696](https://github.com/attenuo-dev/attenuo/pull/696) (merged as `71968dd4`)
- Related: [design](../design/tenancy-enable-and-import.md) (sections 3.4, 3.13 and 4.11), [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md), [CLI reference](../reference/cli.md)

## Scope and method

`attenuo store enable-tenancy`, the command that marks a store for tenancy: its checks and refusals on SQLite and on Postgres, what it reports, and what holds when a pooler moves its session or a commit fails. Every build still answers `not_available`, and no flag or variable changes that, so nothing listed here can be reached in a release.

Three independent readings of the code; the readers ran nothing. The first found SR-959 to SR-974 and said to merge, with most points to be closed before the command is switched on. The second read the whole change again, found SR-975 to SR-980 and asked for SR-975 to be fixed first. The third read what had changed since, found SR-981 and SR-982 and said to merge. The last commit, for those two, has no independent reading; the project's own review read it before the merge.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 14 | 14 | 0 | 0 | 0 |
| Info | 9 | 6 | 1 | 1 | 1 |
| **Total** | **24** | **21** | **1** | **1** | **1** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-959 | Low | enable step, Postgres | That the session still holds the migration's lock was assumed inside the transaction | Fixed: it is asked there, and the answer is `session_moved` when it does not |
| SR-960 | Low | enable step, Postgres | A lock that stays with a pooler was answered as `in_use` with the wrong advice | Fixed |
| SR-961 | Low | enable step, SQLite | After a commit or a print that failed, nothing said whether the store was marked | Fixed: such a commit is not confirmed, and the reference says what to do |
| SR-962 | Low | enable step, Postgres | The check of the login asked for its membership in the owner's role and not for the rights | Fixed: `not_owner` |
| SR-963 | Low | report | `dry_run` was false for a dry run on a store that is marked already | Fixed |
| SR-964 | Low | report | The text said that no server runs on a Postgres store, which was not checked | Fixed: it says that no node leads |
| SR-965 | Low | report | The next steps for Postgres began with one that cannot be done yet | Fixed |
| SR-966 | Low | enable step, SQLite | A file on a network filesystem was not refused | Fixed: `network_filesystem` |
| SR-967 | Low | tests | The answer of a shipped build was not pinned whole, and not with the new flag | Fixed |
| SR-968 | Low | tests | The rules on a pooler were tested by dry runs only | Fixed |
| SR-969 | Low | enable step, Postgres | The whole command had one time budget of 60 seconds | Fixed: each page of the walk has its own, and so has the commit; for the server's limit see SR-976 |
| SR-970 | Info | command line | `--dry-run` was accepted together with `--acknowledge-no-way-back` | Fixed: refused |
| SR-971 | Info | command line | A connection flag beside `--db` is a usage error now, and was ignored before | Accepted: it is meant so |
| SR-972 | Info | docs | Several sentences on the command were not exact | Fixed in part: ADR-0037 and the table of exit statuses do not name the command yet; open before tenancy is turned on |
| SR-973 | Info | format gate | `activate-format 3` does not ask for the tenancy marker | Open before customer-held keys are turned on: to be decided where a build reads format 3; none does today |
| SR-974 | Info | enable step, Postgres | The walk of the audit log started at the newest anchor, finished or not | Fixed: at the last finished prune |
| SR-975 | Medium | tests | The source test that lists who reads anchors failed on the second version | Fixed: the list has the query that is there now |
| SR-976 | Low | enable step, Postgres | The server's own limit ended a page after 5 seconds | Fixed: the transaction sets its own limits |
| SR-977 | Low | enable step, Postgres | A log whose newest rows are gone passed the walk | Fixed: the walk must end at the head the store keeps |
| SR-978 | Info | enable step, Postgres | `prune_unfinished` could name the wrong prune | Fixed |
| SR-979 | Info | report | Two next steps did not fit a platform key in Vault | Fixed |
| SR-980 | Info | docs | Two sentences, on where the SQLite walk starts and on `not_owner`, were not exact | Fixed |
| SR-981 | Low | enable step, Postgres | Settings of the login or the database could hide that a commit is not on the standby | Fixed: the transaction sets `synchronous_commit` and `client_min_messages` |
| SR-982 | Info | tests | Two changes of the second round had no test | Fixed; one of the tests proves something on Postgres 17 and later only |

## Checks

The Postgres tests ran on Postgres 16 and through PgBouncer in transaction mode. Each rule taken out by hand fails the test that section 3.13 of the design names, except one that was not run: the limit on a whole transaction exists only on Postgres 17 and later.
