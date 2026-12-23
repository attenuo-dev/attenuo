# Security review, pass 77

- Date: 2026-12-23
- Pull requests: [#710](https://github.com/attenuo-dev/attenuo/pull/710) (merged as `fda8b119`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md), [HTTP reference](../reference/http-api.md), [high availability guide](../guides/high-availability.md), [pass 75](security-review-2026-12-23-pass75.md)

## Scope and method

What a standby of the experimental Postgres store says about the digests in force when it started before the leader finished turning tenancy on, which a real start still refuses. The change touches the report only: no start, takeover, reload or decision rests on it, and nothing of what the report reads is kept.

SR-1057 was found in the project's own work on the tests of a store with tenancy on. Two independent readings of the change, by reading only. The first found SR-1058 to SR-1062 and SR-1066, and asked for changes. The second read the answers, found SR-1063 to SR-1065, named SR-1066 again, and said to merge. What came after it has no independent reading: the texts for SR-1063 and SR-1064, and two merges of the main branch, the first with a conflict in the code of the report. The project's own review read the final change, both merges included, and had no point.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 1 | 1 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 5 | 4 | 0 | 1 | 0 |
| Info | 4 | 2 | 0 | 2 | 0 |
| **Total** | **10** | **7** | **0** | **3** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1057 | Low | cluster report | With tenancy on, a standby that started before the leader finished turning tenancy on showed every set as drift until its takeover or a restart | Fixed: its reports read the store's tenancy state and check the record as its takeover would |
| SR-1058 | High | cluster report | In the first version, the report read the store through a handle that only the platform's modules may name; a guard test of the source refuses that | Fixed on the branch: one narrow read in a module that may, which gives only what the report needs |
| SR-1059 | Low | cluster report | When the leader makes or changes the platform key between the two reads of one report, that report shows every set as drift | Accepted: the next one is right, and the design says why; a change of the key does the same on any standby |
| SR-1060 | Low | `GET /admin/cluster` | A fault in the read of the tenancy state alone gave a 500 for the whole answer | Fixed: `verified` is null, the rest is answered, and the node logs a warning |
| SR-1061 | Low | docs | The reference did not name the new cases in which `verified` and `drift` are null and the gauge keeps its value | Fixed |
| SR-1062 | Info | docs | The text of a log line and some comments were not exact | Fixed |
| SR-1063 | Low | docs | Three texts still said that a waiting standby does not read the tenancy state again | Fixed |
| SR-1064 | Info | docs | The design did not weigh a second read of the key files against SR-1059 | Fixed: it says why that was not built |
| SR-1065 | Info | cluster report | When that read fails, such a standby shows a record that does not verify as not known | Accepted: a takeover refuses on the same fault, and the leader still says false |
| SR-1066 | Info | cluster report | `verified` can be true under a key in memory when the platform key file is gone | Accepted: `drift` names the platform keys, so the node still says that it would not take over |

## Checks

Each rule broken by hand fails a named test; the table is in the pull request. The tests ran on Postgres, and CI ran them on the merged code. SR-1059 has no test, and what is said with the key in `[tenancy.vault]` is held only through the same code with key files that do not answer.
