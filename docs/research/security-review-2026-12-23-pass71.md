# Security review, pass 71

- Date: 2026-12-23
- Pull requests: [#695](https://github.com/attenuo-dev/attenuo/pull/695) (merged as `60e06ccd`)
- Related: [HTTP reference](../reference/http-api.md), [high availability guide](../guides/high-availability.md), [pass 55](security-review-2026-12-23-pass55.md)

## Scope and method

The time limits on the file reads of `POST /admin/tls/reload` and of the cluster report (`GET /admin/cluster` and each node's own row): what is locked meanwhile, what a client that leaves can stop, and what the report says of files it could not read in time.

Three independent readings of the code; the readers ran nothing. The first found SR-937 to SR-945 and said not to merge yet. The second read the whole change again, found SR-946 to SR-952 and said to merge. The third read what had changed since, found SR-953 to SR-958 and said to merge. The fixes made after it, to tests and texts, have no independent reading. The project's own review before the merge read the production code and the docs of the final change whole, and its tests in part. SR-952 and SR-954 are older than the change. The report that has SR-952 gives it no severity.

No reader found a certificate that is put in force without its record, or a decision that rests on the report: a takeover reads the files itself and compares every set.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 11 | 6 | 2 | 2 | 1 |
| Info | 9 | 8 | 1 | 0 | 0 |
| Not recorded | 1 | 1 | 0 | 0 | 0 |
| **Total** | **22** | **16** | **3** | **2** | **1** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-937 | Medium | cluster report | In the first version, key files that were late showed every set as drift | Fixed: `verified` is then null, and only sets that were read and differ are drift |
| SR-938 | Low | cluster report | Late reads of the agents' CA and CRL files were counted for each version of the config file | Fixed: they are counted by the paths of the files |
| SR-939 | Low | cluster report | With more than 8 report requests at the same moment, a set whose files answer can be `unchecked` | Accepted: the reference and the log line say so |
| SR-940 | Low | tests | No test held that the TLS reload keeps its locks while it reads | Fixed |
| SR-941 | Low | tests | No test had a late config file with console sign-in on | Fixed |
| SR-942 | Low | metrics | `cluster_digest_drift` is 0 while a set is not read, also when the set differed before | Accepted: the reference says so, and `files.unread` and the log name the set |
| SR-943 | Info | TLS reload | A comment said that a recorded reload is always put in force | Fixed: not when the term was lost in between |
| SR-944 | Info | docs | Texts on how often a node reports, on its limits and on a takeover were not exact | Fixed |
| SR-945 | Info | tests | Two tests depended on timing or could hang | Fixed |
| SR-946 | Low | cluster report | `verified` was null for any late key file, also one that the record does not need | Fixed in part: only the files of the keys it needs count; a fuller text on what `verified` says while they are late is left to a later change |
| SR-947 | Low | cluster report | The name under which the agents read is counted left out two SPIFFE bundle files | Fixed |
| SR-948 | Low | docs | The guide and the reference promised that the next report or reload reads a file again | Fixed: they say when earlier reads stand in the way and a restart is needed |
| SR-949 | Low | tests | Three rules on late files had no test | Fixed in part: no test reads `key_ceilings` with late key files |
| SR-950 | Info | docs | The changelog said that each late set is named; a tenant's key files are not | Fixed |
| SR-951 | Info | tests | Two older tests of the TLS reload gave their client too little time | Fixed |
| SR-952 | Not recorded | cluster report | `GET /admin/cluster` took the platform key in memory, and the node's own report the one in its files | Fixed: both take the one in the files |
| SR-953 | Low | tests | No test held which key files a record needs | Fixed |
| SR-954 | Low | cluster report | With `[issuer.vault]` the report shows `verified` as false and every set as drift, whatever the files hold | Open: a later change. No takeover uses the report |
| SR-955 | Info | docs | The changelog did not say what the change of the platform key means in each case | Fixed in part: it says which key was used before; the case of `[tenancy.vault]` is not in it |
| SR-956 | Info | docs | Two sentences said a little more than the code does | Fixed |
| SR-957 | Info | docs | Two comments still spoke of the node's own report only | Fixed |
| SR-958 | Info | tests | New calls in a test had no time limit of their own | Fixed |

## Checks

Each limit and rule taken out by hand fails a named test, except as SR-949 says; the table is in the pull request. The tests ran on SQLite and on Postgres, there with a primary and a standby. No network mount that had stopped answering was used: the tests hold a read open.
