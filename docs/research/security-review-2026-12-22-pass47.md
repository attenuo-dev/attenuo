# Security review, pass 47

- Date: 2026-12-22
- Pull requests: [#654](https://github.com/attenuo-dev/attenuo/pull/654) (merged as `fd0b0ac0`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [customer-held keys plan](../design/byok-plan.md) (PR 5, second part), [pass 46](security-review-2026-12-22-pass46.md)

## Scope and method

The follow-up that pass 46 names. Shipped checkpoints and anchors, and the answers the CLI reads, now go through the strict JSON reader that reads exports. The Rust, Python and TypeScript verifiers take the same depth of nesting. The signer and a prune look for sealed rows by the text that the read of a row goes by.

Three independent readings. The first found SR-558 to SR-566 and asked for fixes. The second found SR-567 to SR-575 and said to merge. The third read what changed after the second, found SR-576 to SR-578 and said to merge. One more point belongs to a later part of the plan and gets its number there.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 3 | 3 | 0 | 0 | 0 |
| Low | 9 | 8 | 0 | 1 | 0 |
| Info | 9 | 5 | 0 | 4 | 0 |
| **Total** | **21** | **16** | **0** | **5** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-558 | Medium | SDK anchor readers | On the branch, an anchor line nested too deep was skipped | Fixed: all three anchor readers report every line they cannot read |
| SR-559 | Medium | SDK anchor readers | An anchor line with a member twice was an error in Rust and skipped in the SDKs | Fixed by the same change |
| SR-560 | Medium | Python SDK | On the branch, the new depth check used much memory on strings with many escapes | Fixed: it reads one token at a time |
| SR-561 | Low | changelog | The sentence on a clear record with a member `sealed` was not exact | Fixed |
| SR-562 | Low | changelog | The sentence on `ExportError` did not hold for the anchor readers | Fixed: it does since SR-558 |
| SR-563 | Low | docs | The text said that more CLI answers are read strictly than are | Fixed: it names them |
| SR-564 | Low | tests | The test that no record has a member `sealed` could miss some kinds of members | Fixed: it compares every member with a list |
| SR-565 | Low | CLI | The error for an answer to a prune that is refused gave a wrong reason | Fixed |
| SR-566 | Info | Python SDK, comments | An error text and two long lines | Fixed |
| SR-567 | Low | Python SDK | The depth check copied the document once | Fixed |
| SR-568 | Low | prune | The look for sealed rows and the head a prune signs | Fixed: a prune reads the head and is refused when it does not read as a record. The plan says how a row that spells the member another way is reported |
| SR-569 | Low | signer | A clear row that only looks sealed stops the signer | Accepted: it fails closed |
| SR-570 | Low | plan | The plan did not say that the triggers and the import go by the JSON member | Fixed |
| SR-571 | Info | Python SDK | With little stack left, the error gave the wrong reason | Fixed |
| SR-572 | Info | verifiers | A deep value in an export of one indented document gets the reason of the line reader | Accepted: it is an export error either way |
| SR-573 | Info | tests | A new kind of member has to be added to the test of SR-564 by hand | Fixed: a comment says so |
| SR-574 | Info | comments | Long lines | Fixed |
| SR-575 | Info | CLI | The CLI prints the whole answer it could not read before the reason | Accepted |
| SR-576 | Info | prune | With a head that cannot be read, a request below the retained start gets that answer and not "already pruned" | Accepted |
| SR-577 | Info | Python SDK | At a very great depth the reason does not name the bound | Accepted |
| SR-578 | Info | changelog | Two sentences on a prune were not exact | Fixed |

## Checks

The plan lists the changes made by hand, each of which fails a named test. The pull request ran 1,394 edits of clear exports through the SDKs before and after: the answers differ only for a clear record with a member named `sealed`, as the changelog says.
