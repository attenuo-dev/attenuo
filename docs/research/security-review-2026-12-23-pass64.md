# Security review, pass 64

- Date: 2026-12-23
- Pull requests: [#677](https://github.com/attenuo-dev/attenuo/pull/677) (merged as `b756ddc7`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [customer-held keys plan](../design/byok-plan.md) (PR 6, second part), [pass 51](security-review-2026-12-22-pass51.md)

## Scope and method

The lease store and the outbox, on SQLite and Postgres: which of their values can be kept sealed under a customer-held key, and what a revocation does when a key cannot be had. No server gives a store its sealer, and a configuration with `[encryption]` is refused at start. Two things also hold without encryption, and the changelog states both: a text of the form of a sealed value is not stored, and the answer of a revocation made again on Postgres.

Three independent readings of the code; the readers did not build it. The first found SR-814 to SR-819, and its severities were not kept. The second found SR-820 to SR-827. The third found SR-828 to SR-833, asked for fixes to texts and one test, and said that the code can merge. Those fixes and the later merge of `main` have no independent reading. The project's own review before the merge read the code and the docs of the final change whole, and its tests in part.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 1 | 1 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 7 | 7 | 0 | 0 | 0 |
| Info | 6 | 5 | 0 | 0 | 1 |
| Not recorded | 6 | 6 | 0 | 0 | 0 |
| **Total** | **20** | **19** | **0** | **0** | **1** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-814 | Not recorded | docs | The docs said that the audit record of a revocation keeps the text of the reason | Fixed: it keeps a digest that covers it, and the docs say so |
| SR-815 | Not recorded | tests | No test held that a revocation by user locks the tag of every index key | Fixed |
| SR-816 | Not recorded | views | The views of a revoked lease failed when its reason could not be opened | Fixed: it is shown as revoked, with a fixed text for the reason |
| SR-817 | Not recorded | revocation, Postgres | What the answer names when a revocation is made again after a commit of unknown outcome | Fixed: the leases that both tries revoked |
| SR-818 | Not recorded | tests | Several changes made by hand failed no test | Fixed |
| SR-819 | Not recorded | logs | What the log says of a first try whose commit has an unknown outcome | Fixed: it does not say that nothing was committed |
| SR-820 | High | revocation | Without encryption, one whose reason has the form of a sealed value was refused | Fixed: it is made, without the reason. It was on this branch only, in no released or merged code |
| SR-821 | Low | logs | The warning that a reason is left out came before the revocation had worked | Fixed |
| SR-822 | Low | revocation, Postgres | What is answered when the commit of the second try has an unknown outcome | Fixed: some leases may have been revoked |
| SR-823 | Low | docs | A sentence said that no server reaches a path that one does | Fixed |
| SR-824 | Info | revocation, Postgres | It needs the key of its audit record | Open before customer-held keys are turned on: the header-only record of a later step |
| SR-825 | Info | docs | That the answer after two tries changes without encryption too was not stated | Fixed: in the changelog |
| SR-826 | Info | docs | A sentence on unchanged SQL was not true everywhere | Fixed |
| SR-827 | Info | logs | The `Debug` text of a type that holds the names of users | Fixed |
| SR-828 | Low | docs | A sentence of the changelog on approvals said too much | Fixed |
| SR-829 | Low | tests | A test did not reach the path it names | Fixed |
| SR-830 | Low | docs | The comment on `RevokedInPart` | Fixed |
| SR-831 | Low | docs | A list in the upgrading guide was not complete | Fixed |
| SR-832 | Info | docs | Wording in two places | Fixed |
| SR-833 | Info | docs | A limit was not stated | Fixed |

## Checks

The plan lists the changes made by hand under PR 6, second part; each fails a named test. One more, found by the third reader, fails none: which of two equal answers is kept for a lease that both tries name.
