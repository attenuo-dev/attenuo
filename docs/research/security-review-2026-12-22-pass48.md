# Security review, pass 48

- Date: 2026-12-22
- Pull requests: [#651](https://github.com/attenuo-dev/attenuo/pull/651) (merged as `d89716a4`)
- Related: [ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md), [KMS signer plan](../design/kms-signer-plan.md) (PR 5)

## Scope and method

The AWS request signing and the credentials that the cloud signers will share: the client for one endpoint, the three sources of credentials and their refresh, the reader of the STS answer, and the check that a tenant's `egress_allow` covers no address that hands out cloud credentials. No configuration names a cloud signer yet, so no running server uses this code. The one exception is the request signing, which the S3 checkpoint sink already had. It was moved, and the first reading found the sink's requests unchanged.

Two independent readings of the code. The first found SR-579 to SR-590 and asked for fixes. The second checked each fix, found SR-591 and SR-592 and said to merge. Those two were fixed after it, and the project's own review before the merge read the fixes.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 7 | 7 | 0 | 0 | 0 |
| Info | 6 | 3 | 1 | 2 | 0 |
| **Total** | **14** | **11** | **1** | **2** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-579 | Medium | egress check | Only the IPv4 addresses that hand out cloud credentials were checked | Fixed: the IPv6 addresses of AWS and Google Cloud too |
| SR-580 | Low | credentials | A refresh could return credentials that had expired | Fixed: that is an error |
| SR-581 | Low | credentials | The shortest time between two refreshes was not kept in two cases | Fixed |
| SR-582 | Low | STS answer | The four values were taken when spread over more than one element | Fixed: each element around them is there once |
| SR-583 | Low | credentials | A provider dropped during a refresh kept its thread until the timeout | Fixed |
| SR-584 | Low | credentials | Some STS refusals that may pass were final at start | Fixed: they are tried again |
| SR-585 | Low | tests | Five cases had no test | Fixed |
| SR-586 | Info | container answer | A JSON array was taken as an answer | Fixed |
| SR-587 | Info | memory | Some buffers that hold a token or a request are not zeroed after use | Accepted: no document says that they are |
| SR-588 | Info | STS answer | The content of the XML declaration is not read | Accepted: the values are taken as ASCII only |
| SR-589 | Info | docs | An error can also name the host of a redirect | Fixed |
| SR-590 | Info | threads | A thread that cannot be started was a panic and not an error | Fixed in part: in the new code |
| SR-591 | Low | logs | The `Debug` output of the settings showed the path of the container's credentials URL | Fixed: it shows the origin only |
| SR-592 | Info | tests | A comment in a test's list was wrong | Fixed |

## Checks

The plan lists the changes made by hand under PR 5, "As built"; each fails a named test. An earlier version of the reader of the STS answer was fuzzed. That found one panic, now fixed with a test, and a run of 6.6 million inputs after it found none.

The code has not run against real AWS.
