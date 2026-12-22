# Security review, pass 42

- Date: 2026-12-22
- Pull requests: [#619](https://github.com/attenuo-dev/attenuo/pull/619)
- Related: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md), [enabling tenancy and importing tenants](../design/tenancy-enable-and-import.md) (section 4.12)

## Scope and method

The Python and TypeScript verifiers for the chains of tenants, the platform chain and imported chains, and the rule that holds an imported chain's `base_seq` against the file. Two independent readings. The first found the first seven rows, the second the last two.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 2 | 2 | 0 | 0 | 0 |
| Low | 7 | 7 | 0 | 0 | 0 |
| Info | 0 | 0 | 0 | 0 | 0 |
| **Total** | **9** | **9** | **0** | **0** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-485 | Medium | SDK verifiers | `form_signed` was true for a file with no verified signature | Fixed: it needs a verified checkpoint |
| SR-486 | Medium | SDK verifiers | `form_signed` covered a `base_seq` that nothing proved | Fixed: it needs the genesis, or the header's anchor at `base_seq` under a source key |
| SR-487 | Low | docs | Two sentences said more than the code did | Fixed |
| SR-488 | Low | tests | Four checks had no test | Fixed |
| SR-489 | Low | SDK verifiers | `-0` was accepted where an unsigned integer is expected | Fixed in both SDKs |
| SR-490 | Low | Python SDK | A signed text with a lone surrogate raised the wrong exception | Fixed: a signature that does not verify |
| SR-491 | Low | tests | Tests were skipped without a word when the shared files were missing | Fixed: they fail |
| SR-492 | Low | docs | The design said the CLI already follows the new `form_signed` rule | Fixed |
| SR-493 | Low | tests | Two checks were not pinned: files that do not link, and an anchor past `base_seq` | Fixed: three tests |

## Checks

The second reading found no file that passes when it should fail. It compared 13,500 files of the default chain with the old verifiers and found no change of verdict. The Python and TypeScript verifiers agreed on 24,000 single files and 12,000 sets of files. Of its 32 mutations, 27 failed a test. The other five are what the last row's tests cover.
