# Security review, pass 86

- Date: 2026-12-24
- Pull requests: [#725](https://github.com/attenuo-dev/attenuo/pull/725) (merged as `c8c60b46`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md), [CLI reference](../reference/cli.md), [backup and restore](../guides/backup-restore.md)

## Scope and method

The offline commands `attenuo audit backup`, `audit compact` and `audit single-writer` on a store with more chains than the default one, and what a backup says of a damaged copy. In this release the three still refuse a store with tenancy on, because it holds a record format that the release does not read. For other stores two things change: a damaged checkpoint is named and the copy kept, and the report has a member for other chains.

SR-1229 was found by running the steps of a guide on a private build, before any reading. Three independent readings followed, by reading only. They sort their points into those to fix and notes and give no severity, so the points to fix are "Not recorded" here and the notes are Info. The first found SR-1230 to SR-1233 and SR-1235 to SR-1239, the second SR-1240 to SR-1242 and more of SR-1230, and asked for changes. The third found SR-1234, SR-1243 to SR-1246 and the rest of SR-1230, and said to merge. Two more points of the first are left for a change of their own, whose note numbers them. The project's own review before the merge read all the source at the final change, but not the test files, which the independent readings covered. The answers to the third reading, two later tests and two merges of the main branch had no independent reading.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 0 | 0 | 0 | 0 | 0 |
| Info | 12 | 4 | 0 | 8 | 0 |
| Not recorded | 6 | 5 | 1 | 0 | 0 |
| **Total** | **18** | **9** | **1** | **8** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1229 | Not recorded | `audit compact`, `audit backup`, `audit single-writer` | On a store with tenancy on, all three read the platform chain as a name that no chain has. The first refused the file, the second called the copy broken, and after the third the next server refused appends | Fixed: they read it as every other reader does. In this release they still refuse such a store earlier |
| SR-1230 | Not recorded | `audit backup` | A stored checkpoint whose seq or hash has the wrong type ended the command with no copy, and at first one such value hid other problems | Fixed in part: each is named, and the copy is kept. A prune anchor with such a value still ends the command with exit status 1 |
| SR-1231 | Not recorded | changelog | It did not say that the release still refuses a store with tenancy on | Fixed |
| SR-1232 | Not recorded | tests | The test of an imported chain did not prove what its comment said | Fixed |
| SR-1233 | Not recorded | docs | The backup guide said more than the command prints for the other chains | Fixed |
| SR-1234 | Not recorded | `audit backup` | A newest checkpoint that does not read was printed as `none` | Fixed: `none that reads` |
| SR-1235 | Info | `audit backup` | A failure of the walk hid what the integrity check had found | Fixed: that is reported first |
| SR-1236 | Info | `audit backup` | A chain whose rows are gone gives one line for each of its checkpoints | Accepted: the default chain does the same |
| SR-1237 | Info | tests | Some rules on the anchors of a tenant's chain have no test in a backup | Accepted: the rules are those of the default chain |
| SR-1238 | Info | docs, comments | Three places still spoke of one hash chain | Fixed |
| SR-1239 | Info | messages | Four messages on the default chain lost a run of spaces | Accepted: a script that compares the old text sees it |
| SR-1240 | Info | docs | The CLI reference says of exit status 2 that a checkpoint "does not fit", and not that it may not read | Accepted: the line on stderr names the cause |
| SR-1241 | Info | messages | A line carried the text of a library | Fixed for checkpoints; a general line for an older anchor still can |
| SR-1242 | Info | comments | A comment on rows that do not decode is not right for a value of the wrong type | Accepted: only the comment |
| SR-1243 | Info | tests | A seq of the wrong type had no test | Fixed |
| SR-1244 | Info | comments | A comment on damaged anchors names fewer cases than the code has | Accepted: only the comment |
| SR-1245 | Info | `audit backup` | A number in place of a hash fails the integrity check, so that copy is not kept | Accepted: a normal write cannot store one |
| SR-1246 | Info | tests | A chain name that is not UTF-8 has no test | Accepted: it is named as a problem |

## Earlier findings

None is closed by this change. The eight findings that are open before tenancy is turned on stay so.

## Checks

Ten changes that put a fault back, or break a part of the fix, each made a test fail. CI ran the tests on the merged code.
