# Security review, pass 50

- Date: 2026-12-22
- Pull requests: [#652](https://github.com/attenuo-dev/attenuo/pull/652) (merged as `b0516e5a`)
- Related: [ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md), [KMS signer plan](../design/kms-signer-plan.md) (PR 7), [pass 48](security-review-2026-12-22-pass48.md)

## Scope and method

The access tokens that a Google Cloud signer will use, read from the metadata server at its fixed address, and the refresh logic of the AWS credentials, which both clouds now share. No configuration names a cloud signer yet, so no running server uses this code.

One independent reading of the code and tests, which said to merge. The reader built nothing, and worked out the times of the refreshes in a small script. SR-598 was fixed after it.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 0 | 0 | 0 | 0 | 0 |
| Info | 2 | 1 | 0 | 1 | 0 |
| **Total** | **2** | **1** | **0** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-598 | Info | docs | The plan did not say when the three tries at start take only half a second | Fixed |
| SR-599 | Info | logs | `Debug` names the provider of Google tokens `CredentialProvider` too | Accepted: it is only a name |

The plan states a rule for its PR 8, which has no number here: the status `expiring` shows for a few minutes before each new token on a healthy host, so it must not count as a failure.

## Checks

The plan lists the changes made by hand under PR 7, "As built"; each fails a named test. The code has not run against a real metadata server.
