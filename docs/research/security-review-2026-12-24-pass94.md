# Security review, pass 94

- Date: 2026-12-24
- Pull requests: [#717](https://github.com/attenuo-dev/attenuo/pull/717) (merged as `3056939c`)
- Related: [ADR-0047](../decisions/0047-tokens-signed-with-es256.md), [the plan](../design/kms-signer-plan.md) (PR 13), [upgrading](../guides/upgrading.md)

## Scope and method

The Rust verifier, the CLI and both SDKs verify tokens that are signed with ES256 beside Ed25519 ones. No server signs with such a key or can be given one to trust yet, and what a server issues does not change.

Four independent readings, which ran code as well. Two read the first version side by side: one the Rust verifier, the CLI and the docs (SR-1399 to SR-1402), which said to merge, the other both SDKs (SR-1403 to SR-1406), which asked for changes. The third read the change with the fixes, found SR-1407 and said to merge. The fourth read the whole change again, found SR-1408 and more of SR-1400, and said to merge. After it only sentences changed, and the main branch was merged in. The project's own review read all the source and the docs at the final commit.

No reader found a token that is accepted and should not be.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 2 | 2 | 0 | 0 | 0 |
| Low | 6 | 6 | 0 | 0 | 0 |
| Info | 2 | 1 | 0 | 1 | 0 |
| **Total** | **10** | **9** | **0** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1399 | Low | changelog | The breaking change did not say that the CLI now reads `alg` and `use` of a JWKS key | Fixed |
| SR-1400 | Low | docs | Some texts read as if a server or proxy could be given a P-256 key today | Fixed: that comes with a later step, and the texts say so |
| SR-1401 | Low | tests | Two rules of the Rust verifier were held by no test | Fixed |
| SR-1402 | Info | docs, comments | Small points in texts and comments | Fixed |
| SR-1403 | Medium | Python SDK | The new reader of P-256 keys took a coordinate that is not below the prime. It needs control of the JWKS, and the reader saw no way to forge a token with it | Fixed before the merge, with shared cases for all three languages |
| SR-1404 | Medium | changelog | Two kinds of tokens that the SDKs now refuse were not named in the breaking change | Fixed |
| SR-1405 | Low | tests | No test of the SDKs had a key with `alg` or `use` set to null | Fixed |
| SR-1406 | Low | both SDKs | Which error a malformed token gives was not the same everywhere | Fixed: in TypeScript here, and in Python by [#748](https://github.com/attenuo-dev/attenuo/pull/748). Every token that is refused gives a `VerificationError` |
| SR-1407 | Low | docs | Three pages still said that nothing of ADR-0047 is built | Fixed |
| SR-1408 | Info | both SDKs | On a few odd headers the languages do not agree | Accepted: the Rust verifier refuses them, and only an issuer whose key is trusted can sign one |

## Earlier findings

None is closed by this change.

## Checks

The first reading compared the old and the new Rust verifier on 400,000 tokens, and three languages on 30,000 tokens and 40,000 key sets. The table of rules that were taken out by hand, with the test that failed for each, is in the plan. The shared cases, with the ECDSA vectors of Project Wycheproof, are read by all three languages. CI ran the tests on the merged code.
