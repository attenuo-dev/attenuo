# Security review, pass 127

- Date: 2026-12-25
- Pull requests: [#795](https://github.com/attenuo-dev/attenuo/pull/795) (merged as `ad2df569`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [the plan](../design/byok-plan.md) (PR 10)

## Scope and method

`encryption.rewrap` is the record that says under which version of the customer's key all keys of a tenant are wrapped. The verifiers in Rust, Python and TypeScript and the signer know its form. Nothing writes it yet. No server has such keys yet, because `[encryption]` is refused at every start.

One independent reading, by reading only. It found SR-2052 to SR-2057 and said to merge. The commit with the answers had no independent reading. The project's own review read the source whole, and that commit line by line.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 4 | 4 | 0 | 0 | 0 |
| Info | 1 | 1 | 0 | 0 | 0 |
| **Total** | **6** | **6** | **0** | **0** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2052 | Medium | plan | The text for the change to another key let a name choose the key | Fixed as text: a name is a hint only |
| SR-2053 | Low | plan | The rule of the signer needs to compare versions only for the same key | Fixed as text |
| SR-2054 | Low | plan | More that the later change has to settle was missing | Fixed as text |
| SR-2055 | Low | store | It could keep a record that the signer then refuses | Fixed: it refuses it first |
| SR-2056 | Low | changelog | It did not name all of the new methods | Fixed |
| SR-2057 | Info | store, docs | Small points: a record that names a key without a record, a row for the guide, and comments | Fixed. The row comes with the command |

## Earlier findings

None is closed by this change.

## Checks

9 changes made by hand each fail a test. CI ran the tests on the merged code.
