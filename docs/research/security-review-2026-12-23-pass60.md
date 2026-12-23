# Security review, pass 60

- Date: 2026-12-23
- Pull requests: [#672](https://github.com/attenuo-dev/attenuo/pull/672) (merged as `9a57fc73`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [customer-held keys plan](../design/byok-plan.md) (PR 5, fourth part), [pass 56](security-review-2026-12-23-pass56.md)

## Scope and method

The checkpoint signer, which opens sealed audit records before it signs over them, and the prune of a chain that holds them, on SQLite and Postgres. No server gives a store its sealer, and a configuration with `[encryption]` is refused at start. What also holds for a log without sealed records is SR-747, SR-763 and SR-769.

SR-747 was found in an earlier reading and left for this change. Five independent readings of the change. The first found SR-748 to SR-754; the second found two of those again and SR-755 to SR-760. SR-761 was found by the project's own test run and not by a reader; its severity is the author's. The third found SR-762 to SR-765, the fourth SR-766 to SR-769 and the fifth SR-770 to SR-772. The first, second and fourth asked for fixes; the third and the fifth said to merge. The fixes of SR-770 and SR-771 have no independent reading. The project's own review before the merge read the final change whole.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 5 | 5 | 0 | 0 | 0 |
| Low | 15 | 10 | 1 | 2 | 2 |
| Info | 6 | 3 | 0 | 0 | 3 |
| **Total** | **26** | **18** | **1** | **2** | **5** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-747 | Low | prune | The checks a prune makes of the head it signs | Fixed: the head must be there, match its hash and link to the record before it |
| SR-748 | Medium | signer | It could go no further after another handle of the store pruned past the place it had stopped at | Fixed: it goes on from the newest checkpoint that verifies |
| SR-749 | Medium | signer | A lowered `min_reader_version` hid an earlier sealed entry at the start of a run | Fixed: the start does not ask it |
| SR-750 | Low | signer | A sealer that went away while a checkpoint was made left entries signed unopened | Fixed |
| SR-751 | Low | imported chains | A chain whose row was changed to the imported form hides entries that were not opened | Accepted: the start of the server judges the form |
| SR-752 | Low | signer | The look for a copied entry believed the index | Fixed: the entry itself must be the only answer |
| SR-753 | Low | key service | One tenant's slow key service delays the checkpoints of every chain | Open before customer-held keys are turned on; the `file` backend does not wait |
| SR-754 | Low | logs | Some texts on a bad row did not fit a sealed log | Fixed in part: the log line is corrected; the texts of some faults stay |
| SR-755 | Low | prune | One that was refused wrote key records, and a repeated one needed the key service | Fixed: the guards answer first |
| SR-756 | Low | docs | Guides and metric texts quoted the old log line | Fixed |
| SR-757 | Low | prune | It is not tried again when its keys go just before its record is sealed | Accepted: nothing is pruned, and the caller asks again |
| SR-758 | Low | tests | Three branches had no test | Fixed |
| SR-759 | Info | signer | More reads on clear chains | Fixed |
| SR-760 | Info | automatic prune | It does not skip the copies of the key records | Open before customer-held keys are turned on |
| SR-761 | Medium | prune, Postgres | On a growing log the guards could take a new append for a missing row, and latch the signer | Fixed: which rows count is read before the snapshot |
| SR-762 | Medium | signer | The start of a run searched the whole chain | Fixed: it looks back from the newest entry |
| SR-763 | Low | prune | On a chain that nothing signs, the answer hid that of the guards | Fixed |
| SR-764 | Low | signer | A handle with no sealer still goes by `min_reader_version` | Open before customer-held keys are turned on |
| SR-765 | Info | docs | Two texts said that a failed prune wrote nothing | Fixed |
| SR-766 | Medium | signer | The look back took a missing row for a pruned one | Fixed: then every row left is searched |
| SR-767 | Low | signer | A row there that does not decode stopped the signer | Fixed: the same search |
| SR-768 | Info | signer | The look back over a long run of header-only records is one read | Open before customer-held keys are turned on: to be measured |
| SR-769 | Info | prune, Postgres | Which rows a prune takes as handed over by its own handle | Fixed: they are read before its snapshot |
| SR-770 | Low | signer, SQLite | A made-up anchor could end the look back | Fixed |
| SR-771 | Low | signer, SQLite | A column of the wrong type stopped the signer | Fixed |
| SR-772 | Info | signer | A checkpoint made by a handle with no sealer hides sealed entries from the look back | Open before customer-held keys are turned on |

The open rows are in item 10 of the fourth part and item 11 of the third part of the plan, which name the steps that settle them.

## Earlier findings

SR-553 (Low) of pass 46 is fixed: the entries to open are counted from the newest checkpoint that verifies under a key the server signs the chain with. SR-675 and SR-685 of pass 56 stay open.

## Checks

The plan lists the changes made by hand under PR 5, fourth part; each fails a named test. The pull request ran the suites on SQLite and on Postgres 16.
