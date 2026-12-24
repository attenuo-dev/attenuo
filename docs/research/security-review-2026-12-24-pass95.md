# Security review, pass 95

- Date: 2026-12-24
- Pull requests: [#747](https://github.com/attenuo-dev/attenuo/pull/747) (merged as `adbc5f7d`)
- Related: [audit to SIEM](../guides/audit-to-siem.md), [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [ADR-0036](../decisions/0036-audit-export-to-siem.md), [the plan](../design/byok-plan.md) (PR 8)

## Scope and method

What a SIEM sink sends of an audit record that is stored sealed under a customer-held key: `[[audit.export]] content`. No server seals records yet, because `[encryption]` is refused at every start. Without encryption each line is as before.

Two independent readings, by reading only. The first found SR-1409 to SR-1418 and asked for changes. The second found SR-1419 to SR-1423 and said to merge. The answers to it had no independent reading. The project's own review read the whole source change at its final commit.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 2 | 2 | 0 | 0 | 0 |
| Low | 7 | 4 | 1 | 2 | 0 |
| Info | 6 | 2 | 1 | 2 | 1 |
| **Total** | **15** | **8** | **2** | **4** | **1** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1409 | Medium | sink | A refused key was asked for again for every record under it, and each refusal drops the tenant's cached keys | Fixed: a sink asks once a minute for each refused key, with a test that counts the calls |
| SR-1410 | Medium | sink | With `omit_arguments` and `content = "opened"`, a record that did not open went out as its whole envelope, which holds the omitted members sealed | Fixed: only the clear header goes out |
| SR-1411 | Low | sink | A sink that was stopped during a key call could still write its cursor | Fixed |
| SR-1412 | Low | shutdown | A key call that hangs keeps the store open past the shutdown | Accepted: nothing is lost. ADR-0036 says so, and the warning names a waiting sink as a possible cause |
| SR-1413 | Low | sink | A damaged key row was reported as a withdrawal | Fixed: a key that is refused alone is `not_opened` |
| SR-1414 | Low | docs | Two statements on lines that are sent again were not true | Fixed |
| SR-1415 | Info | docs | Nothing said what a line with `content = "both"` costs | Fixed: two to three times the size of an opened one |
| SR-1416 | Info | start | A log has to have its keys before its sinks start, or the warning on opened records is not given | Open before customer-held keys are turned on, with a test of that order |
| SR-1417 | Info | tests | Sealed records in a sink were tested on SQLite only | Fixed in part: on Postgres too. A lead that is lost during a key call has no test |
| SR-1418 | Info | status | `consecutive_failures` can fall while nothing was delivered | Accepted: errors of the store did this before |
| SR-1419 | Low | sink | Just after a start, a single key that the key service disabled can be reported as a withdrawal | Fixed in part: the guide and the metric say so. That a server has keys of its own before its sinks start is open before customer-held keys are turned on |
| SR-1420 | Low | sink | A backlog under many refused keys asks for each of them once, and each refusal drops the tenant's cached keys | Accepted: it is bounded by the number of keys and no longer by that of records. The plan says so |
| SR-1421 | Low | server log | The warning did not say why a record did not open, and a second cause in a row gave none | Fixed |
| SR-1422 | Info | every server | Two things differ without encryption: a sink that is stopped while it builds a batch no longer writes its cursor, and one shutdown warning has new words | Accepted: both are meant |
| SR-1423 | Info | comments | Two comment lines were too long | Fixed |

## Earlier findings

None is closed by this change.

## Checks

What each value of `content` sends is tested on SQLite and Postgres, for the default chain and a tenant's. A golden file that the code before the change wrote holds the lines of a log without encryption. The changes made by hand and the tests that caught them are in the plan. CI ran the tests on the merged code.
