# Security review, pass 53

- Date: 2026-12-23
- Pull requests: [#655](https://github.com/attenuo-dev/attenuo/pull/655) (merged as `3cf17551`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md) (amendment of 2026-12-22), [customer-held keys plan](../design/byok-plan.md) (PR 9), [pass 22](security-review-2026-12-09-pass22.md)

## Scope and method

HashiCorp Vault Transit as a key service for customer-held keys: the wrapper, how it tells a refused key from a refused token and from an outage, and the key cache's single call and pause. No server uses these yet, and a configuration with `[encryption]` is refused at start. The Vault client is now shared with the external signer (`[issuer.vault]`), so this change also touches how a running signer reads its token file again after Vault refuses the token.

Five independent readings of the code. The first led to SR-618 to SR-623 and the second to SR-624 to SR-627. The third found SR-628 to SR-631, the fourth SR-632 to SR-636 and the fifth SR-637 to SR-641. The first and the fourth asked for fixes, the others said to merge. After the fifth, only comments, docs and one test changed.

The first reading counted two Medium and six Low points, and the second five Low and seven notes (Info). Which point had which severity was not kept, so their ten rows, one for each change they led to, have none.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 3 | 2 | 1 | 0 | 0 |
| Low | 7 | 6 | 0 | 0 | 1 |
| Info | 4 | 2 | 0 | 2 | 0 |
| Not recorded | 10 | 10 | 0 | 0 | 0 |
| **Total** | **24** | **20** | **1** | **2** | **1** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-618 | Not recorded | wrapper | An answer that is not in Vault's own form could be read as a missing key | Fixed |
| SR-619 | Not recorded | wrapper | A wrap accepted a key that an old Vault had not bound to its context | Fixed: it is refused |
| SR-620 | Not recorded | wrapper | Two answers of Vault that are not about the key could withdraw keys | Fixed |
| SR-621 | Not recorded | cache | A call given up long ago could still set the state after a newer answer | Fixed |
| SR-622 | Not recorded | logs | No log line said that the token file holds no token | Fixed |
| SR-623 | Not recorded | tests | Tests did not compare the exact associated data, and some rested on short times | Fixed |
| SR-624 | Not recorded | cache | A call with no time left, or from before a forget, could set the failing state | Fixed |
| SR-625 | Not recorded | wrapper | An unwrap did not look at Vault's warning about the binding | Fixed: such an answer is refused |
| SR-626 | Not recorded | client | What an error text may quote of an answer | Fixed: never an answer that repeats the start of the token |
| SR-627 | Not recorded | token file | How the token file is read again after a refusal | Fixed: one read at a time, each with a limit |
| SR-628 | Medium | token file | A read that never ended stopped every later one until a keys reload | Fixed: it is given up after 30 seconds |
| SR-629 | Low | cache, key ring | Two pauses can add up for the first seal of a process, to 35 seconds | Open before customer-held keys are turned on |
| SR-630 | Low | tests | Three fixes had no test that fails without them | Fixed |
| SR-631 | Info | signer | Two signatures refused together share the earlier time limit | Accepted: the signature fails, and the new token is still put in use |
| SR-632 | Medium | tests | A new test could fail under load | Fixed |
| SR-633 | Low | token file | A signature that waited for a read that was given up did not wait for the next one | Fixed |
| SR-634 | Low | docs | A sentence on what a keys reload does was wrong | Fixed |
| SR-635 | Low | token file | A failed read set the count of hanging reads back | Fixed |
| SR-636 | Info | docs | Old words in the plan and in a log line | Fixed |
| SR-637 | Medium | docs | The docs promised too much of a keys reload while the token file's mount hangs | Fixed in part: the configuration reference says not to start one then. The reload itself did not change |
| SR-638 | Low | tests | A race in a test | Fixed |
| SR-639 | Low | docs | The docs called a rate of new threads a bound on their number | Fixed |
| SR-640 | Info | token file | A request that waited can start one read more than needed | Accepted: harmless |
| SR-641 | Info | docs | Two comments | Fixed |

The reader gave SR-637 as "low to medium"; it counts as Medium here. SR-629 is in the plan's PR 9, item 11, and its PR 7 settles it.

## Earlier findings

SR-149 and SR-157 of pass 22 were accepted until this step. They are fixed by this change: the cache pauses between tries during an outage, and makes one call for a key however many requests find it due.

## Checks

The plan lists the changes made by hand under PR 9, "As built"; each fails a named test. The wrapper ran against real Vault 1.13.13, 1.20.4 and 2.2.3, before the last changes to how the token file is read.
