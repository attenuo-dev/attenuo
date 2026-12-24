# Security review, pass 113

- Date: 2026-12-24
- Pull requests: [#771](https://github.com/attenuo-dev/attenuo/pull/771) (merged as `49af9565`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md) (section 7), [the plan](../design/byok-plan.md) (PR 8), [audit log](../concepts/audit-log.md), [CLI](../reference/cli.md)

## Scope and method

An auditor gets the wrapped keys of one chain in a file, and `attenuo audit verify --open` checks offline that a sealed log opens under the customer's key. No server has such keys yet, because `[encryption]` is refused at every start.

Three independent readings, by reading only. The first found SR-1814 to SR-1825, the second SR-1826 to SR-1831, and both asked for changes. The third found SR-1832 to SR-1835 and said to merge. The answers to it, tests and texts, had no independent reading. The project's own review read the last merges of the main branch.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 3 | 3 | 0 | 0 | 0 |
| Low | 12 | 11 | 1 | 0 | 0 |
| Info | 7 | 5 | 0 | 2 | 0 |
| **Total** | **22** | **19** | **1** | **2** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1814 | Medium | `audit verify --open` | With `--allow-unsigned-tail`, a key record in the unsigned part could vouch for the signed part | Fixed: the answer says where the key record is, and it counts for its own part only |
| SR-1815 | Medium | key bundle | A bundle outlives the destruction of a tenant's keys, and neither the docs nor a record said so | Fixed: each bundle has an audit record, and the docs say it |
| SR-1816 | Low | `audit verify --open` | A wrong bundle hid that the files do not verify | Fixed |
| SR-1817 | Low | `audit verify --open` | The order of a key's record and its use was not looked at | Fixed |
| SR-1818 | Low | `audit verify --open` | The records of one key were compared loosely | Fixed |
| SR-1819 | Low | key bundle | The strict reader took `null` | Fixed |
| SR-1820 | Low | docs | A sentence on what a bundle says was not exact | Fixed |
| SR-1821 | Low | docs | The texts for an auditor were not exact | Fixed |
| SR-1822 | Low | CLI | It depends on the whole server crate | Fixed in part: the texts say so. A smaller crate is open before customer-held keys are turned on |
| SR-1823 | Info | `audit verify --open` | The exit status when an entry does not open | Accepted: the docs give it |
| SR-1824 | Info | `audit verify --open` | A run that uses up its time was not told as such | Fixed |
| SR-1825 | Info | `audit verify --open` | What it says of an imported chain | Fixed as text |
| SR-1826 | Medium | key bundle, SQLite | The record of a bundle was not forced to the disk before the bundle was given | Fixed: it is |
| SR-1827 | Low | `audit verify --open` | Key records that disagree were taken when nothing was sealed under them | Fixed |
| SR-1828 | Low | docs | How the bundles given out are found after a tenant's keys are destroyed | Fixed as text: they are listed before |
| SR-1829 | Low | docs | The advice for `no_key_record` did not fit every case | Fixed |
| SR-1830 | Info | key ring | A ring must be new in each term, which nothing said | Fixed as text, and the change of [pass 116](security-review-2026-12-24-pass116.md) does so |
| SR-1831 | Info | key bundle | Each bundle adds a record to the log, and a viewer may ask for one | Accepted: `tenant_reloads_per_minute` bounds it for a tenant |
| SR-1832 | Low | tests | No test opened a log with the records of an outage | Fixed |
| SR-1833 | Low | docs | The signer compares one kind of record more than the offline check, and the texts said that they do the same | Fixed |
| SR-1834 | Info | docs | Three short texts left out that records which disagree give exit status 1 | Fixed |
| SR-1835 | Info | docs | The error `admin_action_not_audited` did not name keys that cannot be used as a cause | Fixed |

## Earlier findings

None is closed by this change.

## Checks

The third reader wrote the rule on which key record counts a second time in Python, and ran it over the golden files. CI ran the tests on the merged code.
