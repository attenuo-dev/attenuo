# Security review, pass 78

- Date: 2026-12-23
- Pull requests: [#707](https://github.com/attenuo-dev/attenuo/pull/707) (merged as `7216697e`), [#709](https://github.com/attenuo-dev/attenuo/pull/709) (merged as `41ff88d9`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [the plan](../design/byok-plan.md) (PR 7 and PR 8), [pass 65](security-review-2026-12-23-pass65.md)

## Scope and method

Two steps of customer-held keys that no running server uses: a config with an `[encryption]` section is still refused at start. #709 is about ending the console sessions of an account while a key that seals them cannot be used, and about what the answer, the audit record and the server's log then say. #707 reads the record of one sealed audit entry through the log.

#707 had one independent reading, which found SR-1067 to SR-1072 and said to merge. #709 had three, by reading only. The first found SR-1073 to SR-1080 and the second SR-1081 to SR-1085; both asked for changes. The third found SR-1086 and said to merge. The commit after the third changed wording only, in the changelog and the audit log page, for SR-1086; the fixes of #707 after its reading have no independent reading. The project's own review before the merge read the final change of #709 whole, and of #707 the fixes made after the reading.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 2 | 2 | 0 | 0 | 0 |
| Low | 10 | 9 | 0 | 1 | 0 |
| Info | 8 | 4 | 0 | 1 | 3 |
| **Total** | **20** | **15** | **0** | **2** | **3** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1067 | Low | read of one entry | A doc comment on an index stood on the new method | Fixed |
| SR-1068 | Low | tests | The lock test noticed a held writer lock only, not a held read connection | Fixed: on Postgres the test runs with one connection, and it reads the chain's key records meanwhile |
| SR-1069 | Low | tests | The conformance suite had no case for the two new methods | Fixed |
| SR-1070 | Info | docs | The errors of the method did not name a damaged key record | Fixed |
| SR-1071 | Info | docs | A text named reads that are not built yet as if they used the method | Fixed |
| SR-1072 | Info | read of one entry | A log with no keys answers `Refused` here, where the signer answers `Unavailable` | Open before customer-held keys are turned on: a sink must have the keys before it starts, and that belongs to a later step |
| SR-1073 | Medium | audit record | The record of a revocation of console sessions that did not finish looked like that of a finished one | Fixed: it has a reason of its own, `admin_action_unfinished` |
| SR-1074 | Low | console sessions, Postgres | When the commit of the first pass gave no answer, the error said that nothing was changed | Fixed: it says that sessions may have been ended |
| SR-1075 | Low | `POST /admin/console/sessions/revoke` | With a withdrawn key the answer said to send the same call again, and with two kinds of failure it was chance which one was told | Fixed: a withdrawn key has its own text, and a failure that may pass is the one told |
| SR-1076 | Low | console sessions | When the row of a data key is damaged or gone and an index key is out too, every session of the issuer under that data key ends with the account's, which no text said | Accepted: such a session cannot be used, and its person signs in again. ADR-0040 says so now, the log counts them, and a test holds it |
| SR-1077 | Low | changelog | It left out two new variants of the Rust API and the new length of a public array | Fixed |
| SR-1078 | Info | console sessions | One row that does not decode stops the search for the sessions of an account | Accepted: the call is an error then, never a success, and the checks of the table make such a row hard to reach |
| SR-1079 | Info | server log | A record that failed for a refused key of the audit log had the short line in the log | Fixed: the log has the whole record, and it is counted |
| SR-1080 | Info | docs | The HTTP reference and the help text of `admin_actions_unaudited_total` do not name the two console tools | Open before customer-held keys are turned on |
| SR-1081 | Medium | tests | The new reason was missing from a list that a test of the error codes compares with the source, so that test failed | Fixed on the branch |
| SR-1082 | Low | docs | Two doc comments still said that the record shows that the call did not finish in its arguments, of which it holds only a digest | Fixed |
| SR-1083 | Low | docs | The audit log page and the changelog gave the new reason to every action of an operator | Fixed: they name the revocation of console sessions only |
| SR-1084 | Info | tests | A comment stated something that its test does not check | Fixed |
| SR-1085 | Info | key ring | A key row that is damaged can be told as a withdrawn key | Open before customer-held keys are turned on: to be decided with the next part of this step. The call fails either way |
| SR-1086 | Low | docs | Two texts said that the new reason means that some sessions were ended, which need not be so | Fixed: they say that the revocation did not finish |

## Earlier findings

None is closed by these two changes. The seventeen that were open before customer-held keys are turned on stay so.

## Checks

43 rules of #709 were broken by hand, and each fails a named test; the table is in the plan, PR 7. For #707 the reader broke two, and both fail a test. The tests ran on SQLite and on Postgres 16, and CI ran them on the merged code.
