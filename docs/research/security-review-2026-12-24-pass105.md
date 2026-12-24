# Security review, pass 105

- Date: 2026-12-24
- Pull requests: [#751](https://github.com/attenuo-dev/attenuo/pull/751) (merged as `09bc8283`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md) (section 4.14), [ADR-0037](../decisions/0037-postgres-and-high-availability.md), [ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md), [high availability](../guides/high-availability.md)

## Scope and method

The record of the digests in force has one signed digest for all tenants, and the entries of the tenants are in rows of their own (schema 25), so that the record does not grow with the number of tenants. It is on the experimental Postgres store.

Five independent readings, by reading only. The first found SR-1632 to SR-1641 and asked for changes. The second found SR-1642 to SR-1646, the third SR-1647 to SR-1649, and both said to merge. Two more read the joins with the main branch: the first found SR-1650 to SR-1655, the second SR-1656 to SR-1660, and both asked for changes. The three High ones are tests and a docs table that would have failed in CI. The answers to the last reading had no independent reading.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 3 | 3 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 13 | 11 | 0 | 2 | 0 |
| Info | 12 | 8 | 0 | 4 | 0 |
| **Total** | **29** | **23** | **0** | **6** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1632 | High | error table | The page and the source that it is made from differed, so a test would have failed | Fixed |
| SR-1633 | Medium | tests | A test with changed rows, which the design promised, and tests of other rules were missing | Fixed |
| SR-1634 | Low | scripts | Two trial scripts looked for a log line that is no longer written | Fixed |
| SR-1635 | Low | every cluster | Without tenancy the row of a node and its log cut some texts | Fixed |
| SR-1636 | Low | self-test | What a skipped self-test no longer finds was not said | Fixed: the `[issuer]` key is tested, and the text says the rest |
| SR-1637 | Low | docs | Six places described the older form | Fixed |
| SR-1638 | Info | digests in force | A leader does not put changed rows right by itself | Accepted: a takeover refuses them, and the guide has the way out |
| SR-1639 | Info | comments | The comment on `verify` was not exact | Fixed |
| SR-1640 | Info | digests in force | Rows that were changed and put back leave no trace | Accepted: the docs say so |
| SR-1641 | Info | plan | An older sentence did not hold any more | Fixed |
| SR-1642 | Low | docs | They said that the rows are there with tenancy only | Fixed |
| SR-1643 | Low | takeover | The removal of rows that do not belong has no bound of its own | Accepted: the guide has the way out |
| SR-1644 | Low | tests | Three properties had no test | Fixed |
| SR-1645 | Info | docs | A number of signatures was not exact | Fixed |
| SR-1646 | Info | digests in force | Accepting the digests over changed rows forgets the last keys of tenants | Fixed as text in the guide |
| SR-1647 | Low | tests | One half of a test on the store of pending records proved nothing | Fixed |
| SR-1648 | Info | docs | The number of signatures after a new platform key was missing | Fixed |
| SR-1649 | Info | changelog | It did not name a constant that changed | Fixed |
| SR-1650 | High | tests | A test of the main branch that reads the source failed on the joined code | Fixed |
| SR-1651 | Low | cluster report | The import pins are the one part of a node's row that still grows with the tenants | Accepted: they have the bound of [pass 93](security-review-2026-12-24-pass93.md) |
| SR-1652 | Low | docs | "A reload that finds nothing new signs nothing" is not so on Postgres | Fixed |
| SR-1653 | Low | comments | A comment gave the old limit | Fixed |
| SR-1654 | Info | docs | Small points in texts | Fixed |
| SR-1655 | Info | digests in force | Older statements may stay in the store | Accepted: only the newest counts |
| SR-1656 | High | tests | Tests of the main branch looked for the tenants in the signed text, in five places | Fixed |
| SR-1657 | Low | docs | Two pages gave two numbers for the signatures of a takeover | Fixed |
| SR-1658 | Low | tests | Two properties of the triggers had no test | Fixed |
| SR-1659 | Info | docs | Wording on groups and on kept digests | Fixed |
| SR-1660 | Info | schema | What the database itself does not check | Accepted: the signature covers it |

## Earlier findings

None is closed by this change.

## Checks

44 changes were made by hand, and 41 of them were caught by a test; the design has the table and says what the other three are. CI ran the tests on the merged code.
