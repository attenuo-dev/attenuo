# Security review, pass 62

- Date: 2026-12-23
- Pull requests: [#674](https://github.com/attenuo-dev/attenuo/pull/674) (merged as `8fcf4625`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [customer-held keys plan](../design/byok-plan.md) (PR 5, fifth part), [pass 60](security-review-2026-12-23-pass60.md)

## Scope and method

Searches by subject, agent, server and tool in a log of sealed audit records, on SQLite and Postgres. No server gives a store its sealer, and a configuration with `[encryption]` is refused at start.

Two independent readings, both of which said to merge. The first found SR-796 to SR-803. The second found SR-804 to SR-807 and SR-803 again, which it gave as Low and the first as Info; the higher one counts. What changed after the second reading has no independent reading. The project's own review before the merge read the final change whole.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 0 | 0 | 0 | 1 |
| Low | 9 | 4 | 0 | 2 | 3 |
| Info | 2 | 2 | 0 | 0 | 0 |
| **Total** | **12** | **6** | **0** | **2** | **4** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-796 | Medium | retired names | The check at a start and at a tenants reload searches every chain, so one tenant with no keys at hand would stop it for all | Open before customer-held keys are turned on |
| SR-797 | Low | search | A log given no sealer for a sealed chain finds only the clear entries, with no error | Open before customer-held keys are turned on: the check at the start |
| SR-798 | Low | admin API | One audit entry cannot be shown in full without the keys | Open before customer-held keys are turned on |
| SR-799 | Low | tests, SQLite | The order of a search over several keys was not tested | Fixed |
| SR-800 | Low | docs | ADR-0040 and the comments of the Rust API did not have the new rules | Fixed |
| SR-801 | Low | console | It compares fields that are sealed | Open before customer-held keys are turned on |
| SR-802 | Info | search | The first entry after a time was looked for once for each key | Fixed: one walk |
| SR-803 | Low | search | A range that is open above can miss an entry sealed under a new key meanwhile | Fixed: documented, and the two routes that page take the head first |
| SR-804 | Low | tests | The index test held a statement the store no longer runs | Fixed |
| SR-805 | Low | search, SQLite | A filter by agent takes three to four times as long | Accepted: the window of the search bounds it |
| SR-806 | Low | search, Postgres | A filter by subject no longer reads the subject index in the order of the entries | Accepted: the window of the search bounds it |
| SR-807 | Info | docs | Wording | Fixed |

The open rows are in items 3 and 6 of the fifth part of the plan, which name the steps that settle them. SR-796 must be settled before a tenant is encrypted.

## Checks

The plan lists the changes made by hand under PR 5, fifth part; each fails a named test. The pull request ran the workspace tests and the Postgres 16 suites.
