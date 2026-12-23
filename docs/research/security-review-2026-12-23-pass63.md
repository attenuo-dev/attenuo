# Security review, pass 63

- Date: 2026-12-23
- Pull requests: [#676](https://github.com/attenuo-dev/attenuo/pull/676) (merged as `87170537`)
- Related: [token types](../reference/http-api.md#token-types), [pass 59](security-review-2026-12-23-pass59.md)

## Scope and method

The check of a delegation token in the Python and TypeScript SDKs (`verify_token`, `verifyToken`, and `inspect` with verification): the header `typ` must be exactly `attenuo+jwt`, beside the claim `typ`.

One independent reading. The reader also ran both SDK suites and made changes by hand. It found no token of a server that is refused and no way around the check, and asked for fixes first. The fixes have no independent reading. The project's own review before the merge read the final change whole.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 3 | 3 | 0 | 0 | 0 |
| Info | 2 | 1 | 0 | 1 | 0 |
| **Total** | **6** | **5** | **0** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-808 | Medium | SDKs | The changelog and the READMEs promised `VerificationError` for a token of another kind, and the SDKs raised its base class | Fixed: both raise `VerificationError` for what cannot be read as a delegation token |
| SR-809 | Low | docs | A sentence said "every token" where it meant every delegation token | Fixed |
| SR-810 | Low | tests | No test held that the signature is checked before the `typ` | Fixed |
| SR-811 | Low | docs | The note of pass 59 lists SR-740 and SR-741 as open | Fixed: see Earlier findings |
| SR-812 | Info | SDKs | A refused value is shown whole in the error | Accepted: it needs a valid signature |
| SR-813 | Info | tests | White space in front of the value was not tested | Fixed |

## Earlier findings

SR-740 and SR-741 (Low) of pass 59 are fixed by this change: the SDKs check the header, and their tests show that it decides. SR-746 stays open.

## Checks

After the fixes, each change made by hand on the order of the checks, the error and the white space failed a test in both SDKs.
