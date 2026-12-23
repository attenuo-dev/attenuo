# Security review, pass 55

- Date: 2026-12-23
- Pull requests: [#663](https://github.com/attenuo-dev/attenuo/pull/663) (merged as `e48dc1dd`)
- Related: [pass 48](security-review-2026-12-22-pass48.md), [pass 53](security-review-2026-12-23-pass53.md), [HTTP API](../reference/http-api.md)

## Scope and method

A time limit on the file reads of the keys, policy, operators and agents reloads, and an error in place of a panic when the thread of an external signer cannot be started.

Two independent readings of the code; the readers ran nothing. The first found SR-661 to SR-667 and asked for fixes. The second found SR-668 to SR-672 and said to merge. What changed after it, and the merge with the change of pass 53, has no independent reading. The project's own review before the merge read the final change whole.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 5 | 4 | 0 | 1 | 0 |
| Info | 6 | 4 | 0 | 2 | 0 |
| **Total** | **12** | **9** | **0** | **3** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-661 | Medium | agents reload | The limit did not cover the CA and CRL files that the lists name | Fixed: 20 seconds |
| SR-662 | Low | tests | The test with tenancy on did not test the limit | Fixed |
| SR-663 | Low | keys reload | The count of reads under way did not tell one `[issuer.vault]` file from another | Fixed: it goes by the text of the config file |
| SR-664 | Low | tests | The tests' short limit also covered reloads that must succeed | Fixed |
| SR-665 | Info | docs | The API reference did not name the limit | Fixed |
| SR-666 | Info | logs | A connection to Vault that comes after the reload was refused still logs that Vault holds the key | Accepted: the keys in force do not change |
| SR-667 | Info | other reloads | The TLS certificate reload, and the guard and tenants reloads, have no such limit | Accepted for now: later changes add it |
| SR-668 | Low | agents reload | Setting a stale `https_spiffe` state file aside has no limit | Accepted: older, and stated in the pull request |
| SR-669 | Low | tests | The short limit also covered a read that must succeed first | Fixed |
| SR-670 | Info | docs | The bound of 8 reads was not exact for some files | Fixed |
| SR-671 | Info | docs | Two lists of refusals left the limit out | Fixed |
| SR-672 | Info | docs | An error code did not say which reloads have the limit | Fixed |

## Earlier findings

SR-590 of pass 48 is fixed: a signer's thread that cannot be started is an error in the old code too. SR-637 of pass 53 is fixed: a keys reload waits at most 20 seconds for `[issuer.vault]`, the token file included, and then changes nothing.

## Checks

Eight changes made by hand each fail a test, among them each limit taken out.
