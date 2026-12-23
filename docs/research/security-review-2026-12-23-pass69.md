# Security review, pass 69

- Date: 2026-12-23
- Pull requests: [#691](https://github.com/attenuo-dev/attenuo/pull/691) (merged as `137929e7`)
- Related: [design](../design/tenancy-enable-and-import.md) (section 4.2), [pass 57](security-review-2026-12-23-pass57.md)

## Scope and method

When a tenant gets its keys and when it is held without them: the check of the newest prune anchor over an import record, the connection kept for these steps on Postgres, how often they are tried when the store is busy, and the record of a platform access that is not granted. Tenancy is refused at start, so nothing listed here can be reached in a release.

Three independent readings of the code; the readers ran nothing. The first found SR-894 to SR-904 and asked for fixes. The second read the whole change again, found SR-905 to SR-911 and said to merge. The third read what had changed since, found SR-912 to SR-917 and said to merge. The fixes made after it have no independent reading. The project's own review before the merge read the code and the docs of the final change whole, and its tests in part.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 11 | 11 | 0 | 0 | 0 |
| Info | 12 | 9 | 0 | 3 | 0 |
| **Total** | **24** | **21** | **0** | **3** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-894 | Medium | chain check, Postgres | The check of a tenant's chain before it gets its keys still used the shared connections, so the load of others could get a tenant held | Fixed: its reads use the kept connection |
| SR-895 | Low | tenant retire | A retire did not compare the newest anchor while the import record was still stored | Fixed |
| SR-896 | Low | import check | Neither the error nor the design said which key a hold asks for and how such a hold ends | Fixed; the text at a takeover is SR-905 |
| SR-897 | Low | docs | Three texts left out that tenants' own keys reloads share the kept connection | Fixed |
| SR-898 | Low | docs | The kept connection was counted for the pool of the lease store too, which keeps none | Fixed |
| SR-899 | Low | tests | Parts of three rules had no test | Fixed; the pass of a start is SR-911 |
| SR-900 | Low | platform access | The design said that one of the two chains always holds the `deny` of an access not granted | Fixed: the platform chain is tried when the tenant's chain does not take it, and the texts say what is left |
| SR-901 | Info | promotion record | A server without tenancy got a new argument in its promotion record | Fixed: only with tenancy on |
| SR-902 | Info | docs | That a short overload costs the later tenants of a pass their tries was not said | Fixed: a known limit |
| SR-903 | Info | docs | The changelog compared the SQLite check of an anchor with that of Postgres too broadly | Fixed: it claims the signature only |
| SR-904 | Info | docs | What is kept is a place in the pool and not an open connection | Fixed: the design says so |
| SR-905 | Low | takeover | The hold a takeover sets for a dropped anchor key did not name the key | Fixed |
| SR-906 | Low | tenant names | The reads of the tenant names share the kept connection and were made once | Fixed: they are asked again; for one read see SR-912 |
| SR-907 | Low | platform access | When one chain kept an `allow` with no `deny`, the log had only a warning without the record | Fixed: an error with the id of the record |
| SR-908 | Info | docs | The changelog said more than the code does about the load of the default tenant | Fixed |
| SR-909 | Info | docs | A comment on the check of a tenant's chain was not exact for the platform chain | Fixed |
| SR-910 | Info | connection pool, Postgres | The error of a full pool gave the wrong number when a connection is kept | Fixed |
| SR-911 | Info | tests | The pass of a start, in which later steps ask once, has no test | Accepted: a known limit; without the pass a start only waits longer |
| SR-912 | Low | tenant names | One read of the counts of a retired name was still made once | Fixed; the design says which reads are made once |
| SR-913 | Low | docs | The changelog left out the case of a tenant that has no keys any more | Fixed |
| SR-914 | Info | platform access | The warning in that case had no record id | Fixed |
| SR-915 | Info | import check | The extra question for the text of a hold counts as a step of the pass | Accepted |
| SR-916 | Info | tests | The name of a test says less than the test | Accepted |
| SR-917 | Info | docs | A module text kept a sentence that SR-908 had corrected elsewhere | Fixed |

## Earlier findings

Seven findings of pass 57 are fixed by this change:

- SR-705: the step that gives a chain its keys reads the import once more, so a prune that commits in the last step of a keys reload is seen. An anchor stored after that read is found at the next check.
- SR-709: the platform's own work on tenants' keys has a connection of its own.
- SR-715: the hold for a missing anchor key does not end at the next tenants reload.
- SR-718: once one step has used up its tries, the later steps of that pass ask once.
- SR-719: the promotion record and the log name the key sets that were not compared.
- SR-721: a tenants reload keeps a hold that is newer than what it read.
- SR-722: the limit on anchors that do not verify has its test.

SR-723 stays open before tenancy is turned on.

## Checks

Each rule changed by hand fails a named test, except as SR-911 says; the table is in the design, which also states the known limits that remain. The tests ran on SQLite and on Postgres 16. That the reads of the tenant names are asked again is tested on SQLite only.
