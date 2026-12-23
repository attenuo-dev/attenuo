# Security review, pass 73

- Date: 2026-12-23
- Pull requests: [#699](https://github.com/attenuo-dev/attenuo/pull/699) (merged as `125b5042`)
- Related: [HTTP reference](../reference/http-api.md), [high availability guide](../guides/high-availability.md), [pass 71](security-review-2026-12-23-pass71.md)

## Scope and method

What the cluster report of the experimental Postgres store says when the node did not read its keys again, because Vault holds them or their files are late: when the record of the digests in force counts as verified, as not verified and as not known, and which sets are then drift.

Five independent readings. The first (SR-983 to SR-990) and the second (SR-991 to SR-995) asked for changes to the docs; the third found SR-996 and SR-997 and said to merge. The project's own review then asked for two changes, SR-998 and the code for SR-997. The fourth reading, of those changes, found SR-999 to SR-1007 and asked for two fixes. The fifth read the fixes, found SR-1008 to SR-1012 and said to merge. What changed after it has no independent reading; the project's own review looked at the change again before the merge and had no further point. The project's own review gave SR-998 its severity after the merge: Low, since the leader said "not known" where it knew that the record does not verify, and only operators and monitoring read the report.

No takeover rests on this report: it reads the keys and the files itself and compares every set, and this change does not touch it.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 6 | 6 | 0 | 0 | 0 |
| Low | 15 | 12 | 0 | 3 | 0 |
| Info | 9 | 7 | 0 | 2 | 0 |
| **Total** | **30** | **25** | **0** | **5** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-983 | Medium | docs | The reference and the guide gave a rotation as the only reason for a `verified` that is null, and did not say what true rests on | Fixed |
| SR-984 | Medium | docs | The design note on a platform key in Vault described the earlier report | Fixed |
| SR-985 | Low | docs | The row of `cluster_digest_drift` was not complete | Fixed; more on it in SR-991, SR-997 and SR-1001 |
| SR-986 | Low | cluster report | The warning that it is not known repeats with each report of a standby | Accepted: the guide says so and what ends it |
| SR-987 | Low | tests | Cases with `[issuer.vault]` on a store with tenancy, and with `[tenancy.vault]`, had unit tests only | Accepted: the first has a case on Postgres now, the second has unit tests only |
| SR-988 | Info | cluster report | The keys in memory were copied before the files were read | Fixed: after the reads |
| SR-989 | Info | docs | Two comments were not exact | Fixed |
| SR-990 | Info | tests | A test read the checkpoints once and did not wait for them | Fixed |
| SR-991 | Medium | docs | The row of `cluster_digest_drift` did not say that every set is 1, read or not, when the record does not verify | Fixed |
| SR-992 | Medium | docs | The guide named a restart alone as the way out for a standby, which also needs the leader's Vault settings | Fixed |
| SR-993 | Low | docs | What null means for `key_ceilings` was not clear | Fixed |
| SR-994 | Low | docs | That `--accept-cluster-digests` can accept a record that does not verify was left out | Fixed |
| SR-995 | Info | docs | A field's name in the design note and a long comment line | Fixed |
| SR-996 | Low | docs | The guide left out `[tenancy.vault]` and its pin | Fixed |
| SR-997 | Low | cluster report | While the files of a node are in error, its own report and `GET /admin/cluster` on it did not say the same | Fixed: both show every set as drift once there is a record in force |
| SR-998 | Low | cluster report | In the first version, a check that fails on the leader gave null | Fixed: it is false on a node that leads and serves, after a second look under the lock of a reload |
| SR-999 | Medium | docs | The guide's row for a leader whose record does not verify could take a failed reload for a leaked credential | Fixed: the harmless causes come first |
| SR-1000 | Medium | cluster report | The leader's log line for a record that does not verify said that its files differ | Fixed: it has a warning of its own |
| SR-1001 | Low | docs | Which file errors set every set to 1 was not exact | Fixed |
| SR-1002 | Low | docs | From when a leader says false, and what the ceilings say while the files are in error, was left out | Fixed |
| SR-1003 | Low | cluster report | When the store did not give the record, the report said nothing and the gauges went to 0 | Fixed: it is logged, and the gauges keep their value |
| SR-1004 | Low | cluster report | Key files that are read, then edited and reloaded before the record is read, can give one false report on a leader | Accepted: a known limit; the next report is right |
| SR-1005 | Info | cluster report | The second look compared the leader's term only once | Fixed: before and after the reads |
| SR-1006 | Info | docs | The comment on the lock of the second look | Fixed |
| SR-1007 | Info | tests | The new tests of a leader need a lease that lives for 2 seconds | Accepted: as the older ones |
| SR-1008 | Low | docs | The guide did not name `platform-keys` among the sets to compare | Fixed |
| SR-1009 | Low | cluster report | When the store did not give the record, the row of the node had an empty `drift` | Fixed: it is null |
| SR-1010 | Low | docs | That files in error count as drift only with a record in force was left out | Fixed |
| SR-1011 | Info | docs | The same comment did not name the ceilings | Fixed |
| SR-1012 | Info | cluster report | The warning that the record could not be read repeats with each report | Accepted |

## Earlier findings

Three findings of pass 71 are fixed by this change:

- SR-954: with `[issuer.vault]` the record is checked with the keys in memory. When that fails on a standby, `verified` is null and only a set that differs is drift.
- SR-946, the part that was left: the reference says what `verified` rests on while the keys were not read, on a standby and on the leader.
- SR-955, the part that was left: the changelog names the platform chain's key with `[tenancy.vault]`.

SR-949 stays fixed in part: no test reads `key_ceilings` while key files are late. The new tests read it with the key in Vault, which takes the same path.

## Checks

Each rule taken out by hand fails a named test; the table is in the pull request, which also says which of these were run on the first version only. The tests ran against a Postgres primary and standby, with a stand-in for Vault.
