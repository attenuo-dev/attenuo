# Security review, pass 91

- Date: 2026-12-24
- Pull requests: [#738](https://github.com/attenuo-dev/attenuo/pull/738) (merged as `8b0b1d37`)
- Related: [writing policies](../guides/writing-policies.md#the-request), [configuration](../reference/config.md), [upgrading](../guides/upgrading.md)

## Scope and method

How deep a policy and a schema may be nested: 256 levels for a policy, 64 for a type of a schema, and 1,000 attributes for a type with a name. A deeper one is refused with a reason wherever policies are read: at a start, at a reload, and by `attenuo policy lint` and `attenuo policy test`. The bound does not depend on the machine.

Four independent readings, by reading only. The first found SR-1345 to SR-1353, the second SR-1354 to SR-1359 and more of SR-1350, and the third more of SR-1356 to SR-1359; these three asked for changes. The fourth found SR-1360 and SR-1361 and said to merge. Two more points of the fourth are left for a change of their own. The four High findings are of versions that were on the branch only, two of them about the build and a docs table. The project's own review read the whole change at the final commit.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 4 | 4 | 0 | 0 | 0 |
| Medium | 3 | 3 | 0 | 0 | 0 |
| Low | 6 | 5 | 1 | 0 | 0 |
| Info | 4 | 1 | 1 | 2 | 0 |
| **Total** | **17** | **13** | **2** | **2** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1345 | High | build | The lock file of the fuzz targets did not have the new dependency, so their build would have failed | Fixed |
| SR-1346 | High | docs | The table of error codes was changed on the page and not in the source that it is made from, so a test would have failed | Fixed |
| SR-1347 | Medium | platform guard | The guard was checked on the stack of the caller, where Cedar can leave out a type error far down. Such a guard denies every call that it applies to | Fixed: it is checked on the large stack |
| SR-1348 | Medium | schema | The first version had a bound for policies only | Fixed: a type of a schema has at most 64 levels, and one of a user attribute 61 |
| SR-1349 | Low | comments | A comment said more than was measured on policies at the bound | Fixed: it says that too little stack is an error, which denies the call |
| SR-1350 | Low | messages | The refusal did not say where to look, for the guard neither after the first fix | Fixed: it names `attenuo policy lint`, which shows the line |
| SR-1351 | Low | docs | The texts did not say well what counts as a level, and left out the guard and `attenuo policy test` | Fixed |
| SR-1352 | Info | memory | Loading policies can take two large stacks at once | Accepted: only the pages that are used count |
| SR-1353 | Info | comments | A comment and a commit message said more than a reader needs | Fixed |
| SR-1354 | High | schema | The count of levels ended a comment at a line feed only, and Cedar ends it at a carriage return too | Fixed before the merge |
| SR-1355 | High | schema | A name with a namespace was looked up in the own namespace first, which Cedar does not do, so levels could be missed and a right schema refused | Fixed before the merge: it is taken as written |
| SR-1356 | Low | schema | Types within the bound were refused in a namespace, in an action or below an annotation | Fixed, with a test for each |
| SR-1357 | Medium | schema | A type with a name had no bound on its attributes, and the first one counted only those whose type is a name | Fixed: at most 1,000, those of the records in it included |
| SR-1358 | Low | messages | The refusals named no type | Fixed in part: a type with a name is named, an entity type or the context of an action is not |
| SR-1359 | Low | docs, changelog | The upgrade note gave a command without the policy file and left out a bound, and the changelog had the wrong number for a user attribute | Fixed |
| SR-1360 | Info | docs | Some texts leave out a part of the bounds | Fixed in part: the reference does not have them for `user_attributes`, and the guide does not say that attributes of inner records count |
| SR-1361 | Info | messages | More than 1,000 user attributes are refused under the name of the generated type | Accepted: it is clear enough to find |

## Earlier findings

None is closed by this change.

## Checks

26 rules were taken out one at a time, and each made a test fail; the table is in the pull request. CI ran the tests on the merged code.
