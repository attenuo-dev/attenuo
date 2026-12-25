# Security review, pass 149

- Date: 2026-12-25
- Pull requests: [#813](https://github.com/attenuo-dev/attenuo/pull/813) (merged as `707b4fba`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md), [multi-tenancy plan](../design/multi-tenancy-plan.md), [turning tenancy on, the guide](../guides/turning-tenancy-on.md), [threat model](../spec/threat-model.md), [upgrading](../guides/upgrading.md)

## Scope and method

Multi-tenancy can be turned on: a start accepts `[tenancy] enabled = true` on a store that `attenuo store enable-tenancy` has marked. It is experimental, off unless configured, and in no release.

Two independent readings of the whole change, by reading only. One looked at what becomes reachable, found SR-2413 to SR-2417 and said to merge. The other looked at the tests and the texts and found SR-2418 to SR-2426. It then read the corrections, found SR-2427 and SR-2428 and said to merge. CI then showed that a few records have to be written past the bound of unsigned entries, because their chain can have no signer when they are due. Two more independent readings read that part. The first found SR-2429 to SR-2434 and asked for changes; the second found SR-2435 and SR-2436 and said to merge. The project's own review read the source whole before the first of these readings.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 2 | 2 | 0 | 0 | 0 |
| Low | 16 | 13 | 0 | 2 | 1 |
| Info | 6 | 3 | 0 | 3 | 0 |
| **Total** | **24** | **18** | **0** | **5** | **1** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2413 | Low | single-use credentials | The mark of a used client assertion is kept once for the store and not for each tenant, so two tenants that use the same ids can be refused | Accepted: nothing is let through by it, the threat model says so, and a change of its own follows |
| SR-2414 | Low | approvals, SQLite | The list of one tenant's approvals reads past the rows of the others and can delay them when there are very many | Accepted for now: the threat model says so, and a change of its own follows |
| SR-2415 | Info | `store enable-tenancy`, Postgres | A node that stands by is not seen by the command | Accepted: the guide says to stop every node, and such a node does not lead afterwards |
| SR-2416 | Info | tenant import | A credential that was used at the source just before the import can be shown once more at the target | Accepted: the design says so |
| SR-2417 | Info | start | A start that is refused can leave new key files of tenants | Accepted: the next start uses them |
| SR-2418 | Medium | upgrade guide | It named the wrong backup for a return to 0.6.0 | Fixed: it names both backups and what each is for |
| SR-2419 | Low | changelog | A public function that is gone had no line | Fixed |
| SR-2420 | Low | design | A sentence still said that no store takes a record of format 2 | Fixed |
| SR-2421 | Low | upgrade guide | The reason it gave for the refusal by 0.6.0 is not the first one | Fixed |
| SR-2422 | Low | tests | The test on Postgres can be skipped where its description said that it cannot | Fixed as text: CI sets what it needs |
| SR-2423 | Low | tests | No test started a server with `[encryption]` beside `[tenancy]` | Fixed |
| SR-2424 | Low | config reference | It promised an error that a server never gives | Fixed |
| SR-2425 | Low | CI | Two tests for a build with Postgres ran in no job | Fixed |
| SR-2426 | Info | tests | Comments said more than the tests check | Fixed |
| SR-2427 | Low | threat model | It named one kind of credential of several that are kept once for the store | Fixed as text |
| SR-2428 | Info | config reference | The same small fault stood in the sentence on SCIM | Fixed |
| SR-2429 | Medium | retire | The record that corrects a retire that was not made could be refused at the bound of unsigned entries | Fixed: it is held to no bound |
| SR-2430 | Low | docs | The number of unsigned entries is that of the default chain only, which was not said | Fixed |
| SR-2431 | Low | tests | One test passes without the fix | Fixed as text: its comment names the test that does not |
| SR-2432 | Low | audit log | The first record of the platform chain was held to no bound and does not need that | Fixed |
| SR-2433 | Low | audit log | In an encrypted chain the record of a new key, which goes before a sealed record, is still held to a bound, so the records that are held to none can be refused with it | Open before customer-held keys are turned on for a tenant; no server seals a tenant's chain today |
| SR-2434 | Info | changelog, code | Small points | Fixed |
| SR-2435 | Low | design | That the correcting record is made as far as possible, and not for sure, was not said | Fixed as text |
| SR-2436 | Low | comments | What the check of the operator's name shuts out was not exact | Fixed as text |

## Earlier findings

Tenants can be served from this change on, so two older points were looked at again.

| ID | Severity | Status now |
|---|---|---|
| SR-723 | Info | No longer arises since the change of [pass 88](security-review-2026-12-24-pass88.md). This change adds a test for it |
| SR-1298 | Low | Still accepted, and nothing in a server prunes a tenant's chain. It has to be settled before a change that does |

## Checks

24 changes made by hand each fail a test. They are in the pull request and in the design note. CI ran the tests on the merged code.
