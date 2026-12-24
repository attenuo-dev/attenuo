# Security review, pass 92

- Date: 2026-12-24
- Pull requests: [#739](https://github.com/attenuo-dev/attenuo/pull/739) (merged as `24dead7c`)
- Related: [Postgres durability](../guides/postgres-durability.md), [key rotation](../guides/deploying.md#key-rotation), [ADR-0037](../decisions/0037-postgres-and-high-availability.md), [pass 90](security-review-2026-12-24-pass90.md)

## Scope and method

Which keys the full rollback check of the experimental Postgres store judges the default chain by. It now uses the keys in force. When those do not verify the newest checkpoint in the sink or the newest recorded delivery, it reads the `[issuer]` keys again and judges once more. It puts no key in force.

SR-1362 comes from the second reading of the change of pass 90. Four independent readings of this change followed, by reading only. They sort their points into those to fix and those that are optional or minor, and give no severity, so the points to fix are "Not recorded" here and the others are Info. The first found SR-1363 to SR-1374, the second SR-1375 to SR-1381, the third SR-1382 to SR-1385, and each also more of earlier points. All four asked for changes. The fourth found nothing that stops a merge, asked for a truer log line and two test cases, and said that no further full reading was needed after them. The project's own review before the merge read all the source at the final change, and the last commit, with those answers, line by line. That commit and the merge of the main branch had no independent reading.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 0 | 0 | 0 | 0 | 0 |
| Info | 9 | 4 | 1 | 4 | 0 |
| Not recorded | 15 | 14 | 1 | 0 | 0 |
| **Total** | **24** | **18** | **2** | **4** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1362 | Not recorded | rollback check | The full check judged the default chain by the `[issuer]` keys of the node's start, also after a keys reload | Fixed: by the keys in force, and once more by the keys as the files have them now |
| SR-1363 | Not recorded | rollback check | In the first version, a leader that had dropped a key could fail its own check until the new key had signed | Fixed: a dropped key vouches for a checkpoint up to its ceiling. One that the database does not hold is no proof of a loss, and the check could then not be made |
| SR-1364 | Not recorded | rollback check | A rollback that the second read found was left out when its checkpoint was older than the first | Fixed: it ends the run |
| SR-1365 | Not recorded | rollback check | A newest delivery row that does not verify started no second read | Fixed |
| SR-1366 | Not recorded | keys reload | Reads of key files that never end blocked the check also after the config named other files | Fixed: a read is named by its files |
| SR-1367 | Not recorded | docs | A design page described the old check | Fixed |
| SR-1368 | Not recorded | docs | The guide named the key files and not the `[issuer]` settings, did not explain the new messages, and at first told the operator to move a checkpoint before looking for a loss | Fixed: a loss is looked for first |
| SR-1369 | Not recorded | tests | Cases of the second read had no test, and two lost what they held in a later version | Fixed: 14 cases and 7 more, each with and without a required reference |
| SR-1370 | Info | rollback check | The checkpoint and the rows could be read under two sets of keys when a reload came between | Fixed. A reload in that moment can cost one try |
| SR-1371 | Info | rollback check | The second read did not know the ceilings of dropped keys | Fixed: it has the trust that a takeover puts in force |
| SR-1372 | Info | rollback check | The second read left out three checks of a keys reload | Fixed |
| SR-1373 | Info | takeover | A takeover can now read the keys twice in its time limit | Fixed as text. It is tried again |
| SR-1374 | Info | docs, comments | Small points in texts and comments | Fixed in part: one comment still names only the keys that the file lists |
| SR-1375 | Not recorded | rollback check | In the second version a second read with no verified checkpoint could take the place of a first result that refused | Fixed before the merge: only a verified checkpoint can, or a read where the first had none to judge |
| SR-1376 | Not recorded | rollback check | Two sets of keys that differ in their ceilings only counted as the same, so a node could refuse until a restart | Fixed |
| SR-1377 | Not recorded | rollback check | With other keys in the files, a first result that passed could be refused | Fixed: only for a rollback, or for a delivery that the sink's answer is behind |
| SR-1378 | Not recorded | start | A start did not use the stored ceilings of dropped keys | Fixed |
| SR-1379 | Not recorded | server log | A second read that failed was not logged when the first result passed, and the line that was added could give a wrong reason | Fixed |
| SR-1380 | Info | Rust API | `CheckpointTrust::verify_default` also takes the key of a source store, if it is given one | Accepted: the default chain is given none |
| SR-1381 | Info | keys reload | The check's reads of key files count with those of a keys reload, so reads that hang on a dead mount can make a reload of the same files wait | Accepted: it takes eight reads that never end |
| SR-1382 | Not recorded | rollback check | In the third version a rollback that the held keys prove could be reported as a check that could not be made | Fixed before the merge: it is returned before the keys are read |
| SR-1383 | Not recorded | rollback check, tenants | After a second read, the delivery rows of the tenants' chains could be read under fewer keys than the node holds | Fixed in part: not when the files leave out a key. The rows of a key that was dropped with a stored ceiling are open before tenancy is turned on |
| SR-1384 | Info | rollback check | When the first result could not be judged, the second is not compared with the deliveries that only a held key vouches for | Accepted: the second is judged in full by the keys that a takeover puts in force |
| SR-1385 | Info | rollback check | A prune that newer keys signed, up to the newest checkpoint in the sink, can read as a rollback on a node whose files lack those keys, also when its held keys pass | Accepted: it fails closed. With the right files and a restart the node goes on |

## Earlier findings

None is closed by this change. The eight findings that are open before tenancy is turned on stay so, and what is left of SR-1383 joins them.

## Checks

Six changes that each break a rule made a test fail. The server's tests ran with Postgres before the last merge of the main branch, those of rollback, takeover, tenancy and chains again after it, and CI ran them on the merged code.
