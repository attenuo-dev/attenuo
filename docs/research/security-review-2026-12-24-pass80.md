# Security review, pass 80

- Date: 2026-12-24
- Pull requests: [#715](https://github.com/attenuo-dev/attenuo/pull/715) (merged as `c38338cd`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md) (section 4.13), [HTTP reference](../reference/http-api.md), [pass 76](security-review-2026-12-23-pass76.md)

## Scope and method

On a Postgres cluster with tenancy on, a tenant's keys reload names its new keys in the digests in force before it puts them in force, so that a standby is never compared with older ones. This change makes that name hold only while the reload can still be made, and has the digests of what stays in force recorded again when it cannot. A start still refuses `[tenancy] enabled = true`. On a cluster without tenancy one thing changes, which SR-1132 names.

SR-1126 to SR-1131 come from a fifth independent reading of the change of pass 76, made after its merge. This change fixes them. It had three independent readings of its own, by reading only. The first found SR-1132 to SR-1137 and the second SR-1138 to SR-1142; both asked for changes. The third found SR-1143 to SR-1145 and said to merge. The project's own review before the merge read the whole final change. No independent reading covered what came after the third: a changelog entry, a line in the error table, the answers to SR-1143 to SR-1145 and two merges of the main branch.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 5 | 5 | 0 | 0 | 0 |
| Info | 15 | 14 | 0 | 1 | 0 |
| **Total** | **20** | **19** | **0** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1126 | Low | digests in force, Postgres | The new keys of a tenant's keys reload could be named in the digests in force just after its tenant was turned off, and stay there | Fixed: they are named only while the reload can still be made, and that is asked again under the lock |
| SR-1127 | Low | digests in force, Postgres | The same when the tenant was never off, but got other keys or was held meanwhile | Fixed: the name goes with the keyring entry the reload began with |
| SR-1128 | Low | digests in force, Postgres | After a database error of the record that names the new keys nothing recorded the old ones again, though the commit may have gone through | Fixed: the leader's next report records them |
| SR-1129 | Info | digests in force, Postgres | A refused keys reload kept its keys named while its refusal was written | Fixed: the name goes first |
| SR-1130 | Info | docs | Texts on the named keys said more than the code did | Fixed |
| SR-1131 | Info | tests | Some orders of events had no test | Fixed |
| SR-1132 | Low | changelog | It said that nothing changes on a running server, but one thing does on a Postgres cluster without tenancy | Fixed: a reload that only takes rights away, whose digests get a database error, has the old ones recorded again, and the changelog says so |
| SR-1133 | Info | tests | A comment named a case that its test did not have | Fixed: the test has it |
| SR-1134 | Info | docs | Six more texts were not exact | Fixed |
| SR-1135 | Info | cluster report | A late clear could take away a newer mark that the digests have to be recorded again | Fixed: each mark has its own number |
| SR-1136 | Info | tests | Four cases had no test | Fixed for three; for the fourth another test holds the rule |
| SR-1137 | Info | digests in force, Postgres | After a lost answer the digests are recorded again with the next report and not at once | Accepted: the texts say so, and reports come every 5 seconds |
| SR-1138 | Low | digests in force, Postgres | A served tenant that a refused keys reload holds for its import was named with the new keys | Fixed: it keeps the digest of the keys it had |
| SR-1139 | Info | server log | The log line of a failed record named the wrong standby as the one refused | Fixed |
| SR-1140 | Info | tests | No test held one of the three ways to hold a tenant | Fixed |
| SR-1141 | Info | docs | The reference named one half of what a takeover does meanwhile | Fixed |
| SR-1142 | Info | comments | A comment left out one thing that ends a keys reload | Fixed |
| SR-1143 | Info | docs | The design did not name the case of a tenant whose chain did not take the new keys | Fixed |
| SR-1144 | Info | docs | Two texts could be read as the files on the disk, not those in force | Fixed |
| SR-1145 | Info | answers | A keys reload that a hold ended was told that a tenants reload had done it | Fixed: the answer and the reference name every cause |

## Earlier findings

None beside those above. The eight findings that are open before tenancy is turned on stay so.

## Checks

Each rule was taken out by hand, and a named test failed; the table is in the pull request and in the design. The tests ran on Postgres, and CI ran them on the merged code.
