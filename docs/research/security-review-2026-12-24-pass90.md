# Security review, pass 90

- Date: 2026-12-24
- Pull requests: [#735](https://github.com/attenuo-dev/attenuo/pull/735) (merged as `4f09e93b`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md), [Postgres durability](../guides/postgres-durability.md), [audit log](../concepts/audit-log.md), [pass 86](security-review-2026-12-24-pass86.md)

## Scope and method

The checkpoints of the platform chain, and what the full rollback check of the experimental Postgres store does after a rotation of the platform key. Both are for servers with tenancy on, which a start still refuses, so no release reaches them.

SR-1326 and SR-1327 are the two points that the note of pass 86 left to this change. Four independent readings followed, by reading only. They sort their points into those to fix and those that are optional or minor, and give no severity, so the points to fix are "Not recorded" here and the others are Info. The first found SR-1328 to SR-1330 and SR-1338 to SR-1340 and asked for changes. The other three said to merge, and the other points are theirs or were named by more than one; the last one read the change on top of the change of pass 88. One more point, on the default chain, is in [pass 92](security-review-2026-12-24-pass92.md). The project's own review before the merge read all the source at the final change, but not the test files, which the independent readings covered. The answers to the fourth reading, which are texts and messages, had no independent reading.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 0 | 0 | 0 | 0 | 0 |
| Info | 11 | 4 | 0 | 5 | 2 |
| Not recorded | 8 | 8 | 0 | 0 | 0 |
| **Total** | **19** | **12** | **0** | **5** | **2** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1326 | Not recorded | signer, both stores | The signer's own passes left the platform chain out: every `checkpoint_every` entries, at the timer, and with the records that wait on Postgres. It had a checkpoint only when something asked for one | Fixed: it is served as each tenant's chain is, with its own key |
| SR-1327 | Info | deliveries, Postgres | A delivery of a platform checkpoint was not recorded, and a record that waits for that chain would have been refused | Fixed: both are written on the platform chain |
| SR-1328 | Not recorded | tests | The pinned counts of skipped cases were not changed with the new cases | Fixed |
| SR-1329 | Not recorded | tests | A new case asked a second handle on Postgres for a key that it was not given | Fixed |
| SR-1330 | Not recorded | rollback check | With the timer, a rotation of the platform key would soon have kept every older standby from a takeover until a restart | Fixed: the check reads the key again and judges the chain once more, and only a verified checkpoint that the database holds passes |
| SR-1331 | Not recorded | tests | No test held what the sink may answer the second time, nor the refusal of a key in Vault at a reconnect | Fixed |
| SR-1332 | Not recorded | docs | The configuration reference still told the operator to restart a standby after a rotation, and with a key in Vault four texts left out the new pin | Fixed: with key files no restart is needed; with Vault the pin comes first, then the restart |
| SR-1333 | Not recorded | docs | The page on the audit log said that tenants' checkpoints are signed with the platform's key and are not shipped, and later that the server prunes tenants' chains | Fixed there, in the RFC and in the threat model |
| SR-1334 | Not recorded | docs | The design still said that the check refuses such a checkpoint at once | Fixed |
| SR-1335 | Info | rollback check | The rows of a chain could be read under more keys than the chain was judged by | Fixed: they are read under those keys alone |
| SR-1336 | Info | messages | The refusals did not say that the key was read again, nor what to do | Fixed: they name the leader's key, the pin in Vault and the sink, at a start too |
| SR-1337 | Info | docs, comments | Small points in texts and comments | Fixed |
| SR-1338 | Info | sink | A platform checkpoint that was signed and not delivered when a term ended goes out only when the chain moves again | Open before tenancy is turned on: the design says that this chain gets at a new term what it is owed, and only the default chain does. On Postgres the record of a new term moves the chain |
| SR-1339 | Info | deliveries, Postgres | When the newest 256 delivery rows of a tenant's chain or the platform chain are all by an `[issuer]` key that was dropped, they cannot be read until a newer one is recorded | Open before tenancy is turned on, with what is left of SR-1383: the check then refuses, and the next delivery ends it |
| SR-1340 | Info | tests | The scan that says where a stored chain name may be read allows whole files | Accepted: the names in those files come from what the store kept or signed |
| SR-1341 | Info | rollback check | At a reconnect the key files are read on the lease's thread with no time limit | Accepted: such a node does not lead meanwhile |
| SR-1342 | Info | rollback check | That the second answer must be at the first one's seq or above holds inside one run | Accepted: a later run is judged by what the sink answers then, and a takeover judges the chain once more |
| SR-1343 | Info | shutdown | The new callback can be the last owner of the server's state, on the lease's thread | Accepted: a shutdown stops the lease first. The callback beside it has the same form |
| SR-1344 | Info | tests | Some states have no test of their own: the chain's lane at a new term, and a run with a silent sink after a pass under the new key | Accepted: the takeovers and reconnects after a rotation have tests |

## Earlier findings

Compared with the merged code:

| ID | Severity | Status now |
|---|---|---|
| SR-308 | Info | Fixed for key files: a standby reads the platform key again when the sink's newest checkpoint of that chain does not verify. With a key in Vault it does so at a takeover, under the pin of its own config |

The eight findings that were open before tenancy is turned on stay so, and SR-1338 and SR-1339 join them.

## Checks

Conformance cases run on every store, and two-node runs on Postgres rotate the platform key, then take over and reconnect. The readings traced which test fails without which rule. CI ran the tests on the merged code.
