# Security review, pass 74

- Date: 2026-12-23
- Pull requests: [#702](https://github.com/attenuo-dev/attenuo/pull/702) (merged as `75846ef9`)
- Related: [KMS signer plan](../design/kms-signer-plan.md#pr-3-delegated-token-keys-security-review), [ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md), [pass 54](security-review-2026-12-23-pass54.md)

## Scope and method

The table `delegated_keys` (schema version 23) on SQLite and on the experimental Postgres store: what a row is held to, who may change it, which keys are in force, how all of them are withdrawn at once, and how the import, the backup and the compaction carry the rows. No server makes, reads or stores a delegated key yet.

The project's own first reading of the code found no fault. The first independent reading found SR-1013 to SR-1020 and said to merge; its Medium counts for the step that will use the table. The second, of the changes made after the first, found SR-1021 to SR-1027 and said to merge. What came after it, the last changes to the docs, one test, and the move from schema version 22 to 23, has no independent reading. The project's own review before the merge read the final change whole and had no point.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 7 | 7 | 0 | 0 | 0 |
| Info | 7 | 6 | 0 | 1 | 0 |
| **Total** | **15** | **14** | **0** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1013 | Medium | key overlap | The store said since when an authority has certified keys, as the start of the overlap at a change to delegated signing; after more than one change that time is not the right one | Fixed: the read is gone, and the plan gives the overlap to the step with the key history |
| SR-1014 | Low | docs | The doc of a withdrawal did not say that an error can come after the commit, when a second call does not name the keys | Fixed; more on it in SR-1021 and SR-1022 |
| SR-1015 | Low | store | One row that does not check stopped the same read for good | Fixed: the read is gone, and the plan says what such a row does to the read of the keys in force |
| SR-1016 | Low | store | The row check took a certificate written as a JSON array, which the schemas refuse | Fixed: refused, with a unit case |
| SR-1017 | Low | withdrawal | A withdrawal left out a key that ended only by the clock of the caller | Fixed: keys that ended less than an hour before are marked too, in all three stores |
| SR-1018 | Info | store | The text columns on SQLite took a NUL | Fixed: refused in all seven, each with a test value |
| SR-1019 | Info | docs | The figure for the growth of the table did not say that it is for each tenant | Fixed |
| SR-1020 | Info | tests | A wrong order of the keys on Postgres shows only on a database with a linguistic collation | Accepted: the mutation table says so |
| SR-1021 | Low | docs | A read of the keys in force before a withdrawal does not name those that ended within the last hour, which the call marks too | Fixed: the docs say to read the keys in force one hour before |
| SR-1022 | Low | docs | The docs did not say that a withdrawal goes on when that read fails | Fixed |
| SR-1023 | Low | docs | The plan counted the overlap from the first delegated key, and the step that builds it did not list it | Fixed: counted from the end of the last period of direct signing, with a test and a mutation in that step |
| SR-1024 | Info | tests | White space before a certificate had no test | Fixed |
| SR-1025 | Info | docs | The changelog left out the hour of a withdrawal | Fixed |
| SR-1026 | Info | docs | A comment line was too long | Fixed |
| SR-1027 | Info | docs | The doc of the function that reads a certificate | Fixed |

## What a user of the table has to know

- The store checks that a row and its certificate say the same. It does not check the signature, so whoever reads a row has to verify the certificate.
- `attenuo tenant import` and the removal of a tenant's data do not name the table yet. The [plan](../design/kms-signer-plan.md#pr-3-delegated-token-keys-security-review) says that both are settled before a server writes rows.

## Checks

The mutations of the change, each with the test that fails, are in the plan. The second reader made those of the hour, the array and the NUL again, and ran the conformance suite on Postgres 16. PgBouncer, a standby and Postgres 17 were left to CI.
