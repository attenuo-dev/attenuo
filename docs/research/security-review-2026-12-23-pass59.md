# Security review, pass 59

- Date: 2026-12-23
- Pull requests: [#667](https://github.com/attenuo-dev/attenuo/pull/667) (merged as `acf0b20c`)
- Related: [token types](../reference/http-api.md#token-types), [upgrading](../guides/upgrading.md)

## Scope and method

The one list of the JWT types that attenuo signs, and the check of the header `typ` at each place that takes a JWT of an outside issuer: an `actor_token`, a client assertion, an ID token, an ID-JAG and a Workload Authorization Grant.

SR-735 is what the change was made for. Two independent readings of the change; both readers also ran tests and made changes by hand to see which ones a test catches. They found SR-736 to SR-746, and four of these were found by both. The first said to merge, the second asked for fixes. Neither found a way for one type to pass as another. The fixes made after the readings have no independent reading. The project's own review before the merge read the first version whole, then the fixes and the merge of `main`.

SR-735 was given as "low to medium"; it counts as Medium. Where the two readers gave one point different severities, the higher one counts. SR-746 was given without one.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 4 | 4 | 0 | 0 | 0 |
| Low | 7 | 5 | 0 | 0 | 2 |
| Info | 0 | 0 | 0 | 0 | 0 |
| Not recorded | 1 | 0 | 0 | 0 | 1 |
| **Total** | **12** | **9** | **0** | **0** | **3** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-735 | Medium | actor token, client assertion | How each type of JWT that attenuo signs is treated where another is expected | Fixed: it is refused there, by its header `typ` |
| SR-736 | Medium | docs | Two rows of the new table of token types gave a wrong or incomplete code | Fixed |
| SR-737 | Medium | tests | No test sent a token with no `typ` to the verifiers of attenuo's own tokens | Fixed; the verifiers refuse it |
| SR-738 | Medium | tests | The test that looks for unlisted types in the sources could miss a new one, and three texts said it could not | Fixed: in debug builds the issuer signs no type that is not listed, and the texts say less |
| SR-739 | Low | tests | The same test failed on a checkout with Windows line ends | Fixed |
| SR-740 | Low | SDKs | `verify_token` checks the claim `typ`, not the header | Open: a change of its own follows |
| SR-741 | Low | tests | Some tests of the command line and the SDKs do not show that `typ` is what decides | Open for the SDKs, with SR-740; the command line calls the Rust verifier, which has its own tests |
| SR-742 | Low | docs | The change was not marked as breaking | Fixed: in the changelog and the upgrading guide |
| SR-743 | Low | tests | Two entries of the new table had no test | Fixed |
| SR-744 | Low | docs | The wording of the changelog and the pull request | Fixed |
| SR-745 | Low | docs | Some texts were out of date or not exact | Fixed |
| SR-746 | Not recorded | actor token | Refuse every `typ` that ends in `+jwt`, as for an ID token | Open: a later change of its own |

## Checks

The changes made by hand that no test caught are covered by the points above, except one that only changes which of two refusals is given. They were not run again one by one after the fixes. The suites of the token, server and command line crates passed after the fixes.
