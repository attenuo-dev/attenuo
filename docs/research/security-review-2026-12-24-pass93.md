# Security review, pass 93

- Date: 2026-12-24
- Pull requests: [#721](https://github.com/attenuo-dev/attenuo/pull/721) (merged as `79d427e8`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md), [HTTP API](../reference/http-api.md), [high availability](../guides/high-availability.md)

## Scope and method

Each node of a cluster shows which import pins its config has and which differ from the leader's, with a gauge. It is for servers with tenancy on, which a start still refuses. The new members are shown only: no takeover, reload or import reads them.

Two independent readings, by reading only. The first found SR-1386 to SR-1395 and asked for changes. The second found SR-1396 to SR-1398 and what was left of three earlier points, and said to merge. The answers to it had no independent reading. The project's own review read the whole change at its final commit.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 1 | 1 | 0 | 0 | 0 |
| Medium | 2 | 2 | 0 | 0 | 0 |
| Low | 6 | 6 | 0 | 0 | 0 |
| Info | 4 | 3 | 0 | 1 | 0 |
| **Total** | **13** | **12** | **0** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1386 | High | tests | The test that compares the metrics table with the series did not know the new series, so it would have failed | Fixed |
| SR-1387 | Medium | tests | The cluster test did not show that a takeover ignores the pins: no node knew a difference at that moment | Fixed |
| SR-1388 | Medium | tests | The test that nothing decides on the pins could be passed by code that does | Fixed: it allows single lines and not whole files, and also looks at the store crate, at the new accessor and at a read by type |
| SR-1389 | Low | docs | The leader was described as the last node that led, and it is the last one that took the lease, also when its takeover was refused | Fixed |
| SR-1390 | Low | cluster report | The two new members could make a report too long that fitted before | Fixed: a member that does not fit is left out |
| SR-1391 | Low | cluster report | Each report read up to 64 whole rows to use one | Fixed: it reads the one row by its key |
| SR-1392 | Low | tests | No test held that nothing changes with tenancy off, nor the SQLite case | Fixed |
| SR-1393 | Low | docs | Some sentences on the new members and the gauge were not exact | Fixed |
| SR-1394 | Info | docs | The row of a stopped process shows its old difference for up to a day | Fixed: the reference says so, and that a restart gives a new `node_id` |
| SR-1395 | Info | cluster report | The bound on a report was written twice, in Rust and in SQL | Fixed: a test compares the two |
| SR-1396 | Low | changelog | It did not name one of the two new public functions | Fixed |
| SR-1397 | Info | cluster report | A long row of another node could push a node's own pins out of its report | Fixed: its own pins go in first |
| SR-1398 | Info | `GET /admin/cluster` | During a takeover one answer can name the old leader beside a difference to the new one | Accepted: the next answer is right, and the other members of the route have the same property |

## Earlier findings

None is closed by this change.

## Checks

The first reading showed three ways round the test of SR-1388, and the second found that the new test catches them. CI ran the tests on the merged code.
