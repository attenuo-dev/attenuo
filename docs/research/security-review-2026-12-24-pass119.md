# Security review, pass 119

- Date: 2026-12-24
- Pull requests: [#786](https://github.com/attenuo-dev/attenuo/pull/786) (merged as `6a23747f`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [the plan](../design/byok-plan.md) (PR 8), [audit log](../concepts/audit-log.md), [CLI](../reference/cli.md)

## Scope and method

In an encrypted log a clear entry after a sealed one is a break. In a chain that a tenant imported from another store, that rule now starts again at the tenant's own `tenant.import` record. The verifiers in Rust, Python and TypeScript and the signer have the same rule. No server has such keys yet, because `[encryption]` is refused at every start. An import still refuses a source with encryption keys.

Two independent readings. No Rust or TypeScript test was run for them; the Python verifier was run over the golden logs, on the change and on the main branch. The first found SR-1941 to SR-1946 and asked for changes. The second found SR-1947 to SR-1951 and said to merge; after it only comments and docs changed. The project's own review read all the source and the docs at the final commit; the tests rest on the independent readings.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 6 | 6 | 0 | 0 | 0 |
| Info | 4 | 2 | 0 | 2 | 0 |
| **Total** | **11** | **9** | **0** | **2** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1941 | Medium | signer, SQLite | The signer took the form of a chain from the store at each run and went on when it had changed | Fixed before the merge: it stops at the first entry it had not passed, and holds the form to the last entry of the imported section |
| SR-1942 | Low | comments, ADR-0040 | Two texts said that the rule rests on no stored position | Fixed |
| SR-1943 | Low | ADR-0040 | It did not say that `encryption.enable` in a tenant's own section starts nothing | Fixed, with a golden log. The plan has the choice for the change that gives each tenant a key |
| SR-1944 | Low | ADR-0040 | It named the wrong protection first for where an import ended | Fixed |
| SR-1945 | Info | verifiers | Four members and the tenant say what an import record is, and the others may be anything | Accepted: the entry needs a checkpoint of the tenant's own key |
| SR-1946 | Info | tests | No golden log had a source that was pruned before the import | Fixed: there are two |
| SR-1947 | Low | ADR-0040, plan | The limits of what the signer checks before its first run on a chain were told too narrowly | Fixed as text. The plan has the check that goes further for the change that gives each tenant a key |
| SR-1948 | Low | ADR-0040 | The limit of a signer with no keys was not among those it lists | Fixed |
| SR-1949 | Low | plan | A sentence described a case that cannot come up as written | Fixed |
| SR-1950 | Info | messages | The error for a changed form names a row that may not exist | Fixed as text: the docs of the error say so |
| SR-1951 | Info | tests | The restart is tested for the simple case only | Accepted: a test would hold an answer that a later change is meant to alter |

## Earlier findings

None is closed by this change.

## Checks

The first reading compared some 126,000 readings of the golden logs, whole, cut and joined, with the main branch, and the second some 34,000. Only imported chains with the true import record were taken where they had not been. The changes made by hand and the tests that caught them are in the plan. CI ran the tests on the merged code.
