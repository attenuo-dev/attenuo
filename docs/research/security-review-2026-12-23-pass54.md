# Security review, pass 54

- Date: 2026-12-23
- Pull requests: [#661](https://github.com/attenuo-dev/attenuo/pull/661) (merged as `70455be1`)
- Related: [ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md) (amendment "the delegated key as built"), [KMS signer plan](../design/kms-signer-plan.md) (PR 3a)

## Scope and method

Delegated token keys: short-lived keys in memory that sign tokens in place of the issuer key, the certificate that the issuer key signs for each, and an issuer that keeps the keys for tokens apart from the keys for the audit log. This is library code in `attenuo-token`. No server uses it and no setting turns it on, so nothing found here can be reached in a release.

Two independent readings of the code. The first found SR-642 to SR-651 and asked for fixes. The second read the whole change again, found SR-652 to SR-660 and said to merge. What changed after it has no independent reading: each change is a refusal or a documented return value with its own test. The project's own review before the merge read the final change whole.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 3 | 3 | 0 | 0 | 0 |
| Low | 11 | 9 | 0 | 2 | 0 |
| Info | 5 | 5 | 0 | 0 | 0 |
| **Total** | **19** | **17** | **0** | **2** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-642 | Medium | key sets | A withdrawn delegated key could be added as a retired key | Fixed: the issuer refuses a withdrawn key everywhere |
| SR-643 | Medium | certificate | Until when a key is trusted was not signed | Fixed: `verify_until` is a part of the certificate |
| SR-644 | Medium | issuer | An issuer that waited for its first delegated key signed tokens with the issuer key | Fixed: it signs nothing until it has a key |
| SR-645 | Low | issuer | A withdrawn key could be trusted again | Fixed |
| SR-646 | Low | issuer | A second call could shorten the time of the key in use | Fixed: a second certificate with another time is refused |
| SR-647 | Low | lifetimes | A token could outlive the key that signed it | Fixed: its lifetime is cut |
| SR-648 | Low | tests | No test had a token with no `kid` whose key is past its time | Fixed |
| SR-649 | Low | tests | The reserved prefix was tested with one context only | Fixed |
| SR-650 | Low | withdrawal | Withdrawing one key does not undo the exchanges made with it | Accepted: the ADR says to withdraw every delegated key after a leak |
| SR-651 | Info | issuer | Two smaller points on changing keys and on an earlier issuer key | Fixed |
| SR-652 | Low | certificate | A delegated key was accepted as the key that certifies, when the caller named it | Fixed |
| SR-653 | Low | approvals | A shortened approval lifetime was not reported to the caller | Fixed: the answer has the time |
| SR-654 | Low | issuer | An issuer that lives long keeps keys that are past their time | Accepted: they verify nothing, and the plan has the server make a new issuer at each change |
| SR-655 | Low | docs | The ADR said too much about a timer that does not run | Fixed |
| SR-656 | Low | docs | The ADR and the plan disagreed on the overlap at a change to delegated signing | Fixed |
| SR-657 | Info | withdrawal | Withdrawing a key that is not a delegated one gave `false` | Fixed: it is an error |
| SR-658 | Info | docs | The plan did not say that one key may have more than one certificate | Fixed |
| SR-659 | Info | certificate | A withdrawn key could be certified again | Fixed: it is refused before the signer is asked |
| SR-660 | Info | docs | Wording on sizes, and the form of some comments | Fixed |

The readings also gave rules for the store table and the server's part. The plan lists them under PR 3, and they have no number here.

## Checks

The plan lists the changes made by hand under PR 3; each fails a named test, but for the ones it names as not caught.
