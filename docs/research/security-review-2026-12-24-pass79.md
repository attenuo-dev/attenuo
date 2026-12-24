# Security review, pass 79

- Date: 2026-12-24
- Pull requests: [#708](https://github.com/attenuo-dev/attenuo/pull/708) (merged as `c8df5a81`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md) (section 4.15), [Postgres durability](../guides/postgres-durability.md), [HTTP reference](../reference/http-api.md)

## Scope and method

How the full rollback check of the experimental Postgres store reads the chains of many tenants: up to 256 at a time from the database, and once each from the sink, within one bound on the time. Schema 24, which adds indexes only, belongs to it. A start still refuses `[tenancy] enabled = true`, so no running server has more than its default chain, which is read and judged as before.

Four rounds of independent readings. The first (one reading of the database side, one of the server side) found SR-1087 to SR-1104 and asked for changes. The second, split in the same way, found SR-1105 to SR-1116 and said to merge. The third read what had changed since, found SR-1117 to SR-1124 and said to merge. The fourth read only how a tenant is read a second time, said to merge and found SR-1125 and SR-1126. Eight further points of it (one Medium, four Low, three Info) are handled by the change that follows this one, whose note numbers them. The readers compiled nothing; those of the database side ran test programs that were already built, and SQL on a scratch database. What no independent reading has read: the tests and texts that came after the third, apart from what the fourth is about, and three merges of the main branch, the first two with a conflict. The project's own review read the whole change before those merges, and then how each merge was resolved, and had no point.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 1 | 1 | 0 | 0 | 0 |
| Medium | 4 | 4 | 0 | 0 | 0 |
| Low | 20 | 20 | 0 | 0 | 0 |
| Info | 15 | 6 | 0 | 9 | 0 |
| **Total** | **40** | **31** | **0** | **9** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1087 | High | tests | In the first version, the list of the places that read all tenants' rows left out the two new ones, so the test that holds that list failed | Fixed on the branch: both are listed, with the reason |
| SR-1088 | Medium | schema 24 | The index for the records that retired a tenant's name left out a sealed chain, where the tool's name is a keyed tag | Fixed: it takes every allowed admin record, whatever its tool |
| SR-1089 | Medium | tests | No test ran the shared reads under row-level security | Fixed: they run as the runtime role too |
| SR-1090 | Low | shared reads | A tenant named twice in one call, or the default tenant, got a wrong answer; no caller does either | Fixed: such a chain is read alone |
| SR-1091 | Low | shared reads | A damaged row at the reference was no error any more | Fixed: the row is decoded, and the error is that chain's own |
| SR-1092 | Low | docs | The texts on the new admin index were not exact about what uses it | Fixed: no statement is sure to use it yet |
| SR-1093 | Low | docs | The upgrade guide named two schemas for one import | Fixed |
| SR-1094 | Low | tests | Some rules of the shared reads had no test | Fixed, but for a chain whose key is under a stored ceiling: it goes through the same functions in both forms |
| SR-1095 | Info | comments | Three small comments were not exact | Fixed |
| SR-1096 | Medium | rollback check | One late answer of the sink threw away every answer of the run | Fixed: each chain has its own answer, and one chain may take a third of the time that is left |
| SR-1097 | Medium | rollback check | A delivery recorded while a page was read could refuse the start of a healthy node | Fixed: the sink's answer is held to the deliveries recorded before it was asked |
| SR-1098 | Low | rollback check | The keys of a page were taken before the sink was read, so a keys reload in between could hold a healthy tenant | Fixed: a chain that does not verify is read once more when its keys changed |
| SR-1099 | Low | rollback check | A wrong number of answers would have passed chains unjudged; no implementation gives one | Fixed: a chain with no answer counts as not read |
| SR-1100 | Low | rollback check | The time for the sink also counted the reads of the database | Fixed |
| SR-1101 | Info | sink | An answer above 64 KiB counts as one that could not be read | Accepted: the changelog says so |
| SR-1102 | Low | docs | Several sentences on the check were not exact | Fixed |
| SR-1103 | Low | tests | Eight rules of the check had no test | Fixed |
| SR-1104 | Info | sink | Up to 16 requests run at once, and none is tried again | Accepted: a chain that is refused counts as not read |
| SR-1105 | Low | tests | No test held the filter of the shared reads on the sink and on the kind of a delivery | Fixed |
| SR-1106 | Info | shared reads | A record too large to read in time fails its whole page | Accepted: no chain passes by it |
| SR-1107 | Info | shared reads | The keys of a chain were looked up twice in one view | Fixed |
| SR-1108 | Info | schema 24, SQLite | A statement that names both conditions of the index does not always use it | Accepted: a note for the later change of the name guard |
| SR-1109 | Low | rollback check | With no reference required, one tenant's place in the sink that never answers stopped every takeover and reconnect | Fixed: a late chain ends as one that could not be read, as before |
| SR-1110 | Low | tests | Three more rules of the check had no test | Fixed |
| SR-1111 | Low | tests | A test had a margin of 30 ms | Fixed |
| SR-1112 | Info | rollback check | A chain born after the chains were listed counted as one with no delivery | Fixed: the deliveries are read for every chain of the page |
| SR-1113 | Info | rollback check | A chain with no key that the sink was late for was neither logged nor counted | Fixed |
| SR-1114 | Low | docs | The times of the check were not told in full | Fixed |
| SR-1115 | Info | rollback check | The second read under new keys has only what is left of the time | Accepted: with no answer the tenant is held |
| SR-1116 | Info | rollback check | A failed shared read leaves up to 256 tenants with no keys, not one | Accepted: the design says so, and the next reload reads again |
| SR-1117 | Low | rollback check | A tenant whose checkpoint did not verify could pass when the second read gave no answer | Fixed: the first answer stands in that check and the tenant is held |
| SR-1118 | Low | tests | After a merge the test of schema step 23 tested step 24 | Fixed |
| SR-1119 | Low | docs | Two steps had the number 24 in the design | Fixed |
| SR-1120 | Low | changelog | It gave two values for the schema version | Fixed |
| SR-1121 | Low | docs | A new section of the guide took in paragraphs that are not about it | Fixed |
| SR-1122 | Info | docs | The guide did not say that a start logs late chains and does not count them | Fixed |
| SR-1123 | Info | rollback check | Where no reference is required, many places that never answer can use up the time of other tenants | Accepted: it is logged and counted, one tenant cannot do it alone, and a chain with a delivery on record still fails the check |
| SR-1124 | Info | tests | Three cases had no test of their own | Fixed |
| SR-1125 | Info | rollback check | Second reads run one after another in the time of the check | Accepted: only tenants whose keys changed during the check are read again |
| SR-1126 | Info | rollback check | A tenant whose keys are being changed could be read as one with no key; not shown to be reachable | Accepted: the first read has the same gap, and it is older than this change |

## Earlier findings

None is closed by this change. The eight findings that are open before tenancy is turned on stay so, and so do those before the tenant import and before customer-held keys.

## Checks

51 rules were taken out one at a time, and each made a test fail; the table is in the pull request. The tests ran on Postgres 16, also as the runtime role under row-level security, and CI ran them on the merged code. The largest number of tenants tested here is 300. This change alone does not make a cluster carry thousands of tenants.
