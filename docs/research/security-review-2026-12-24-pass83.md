# Security review, pass 83

- Date: 2026-12-24
- Pull requests: [#724](https://github.com/attenuo-dev/attenuo/pull/724) (merged as `7bf674e1`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [the plan](../design/byok-plan.md) (PR 8), [CLI reference](../reference/cli.md), [pass 78](security-review-2026-12-23-pass78.md)

## Scope and method

Exports and archives of an audit log with sealed entries, in format `attenuo-audit-export-v4`, and the rules by which the Rust verifier, the CLI and both SDKs read them. No server writes this format yet, because a start refuses `[encryption]`. With nothing sealed, exports, archives and reports are as before, apart from the text of two errors.

One independent reading found all nine points and said to merge. It read the Rust side and ran both SDKs on 40 sets of files. The fixes came with the last merge of the main branch and had no independent reading. The project's own review before the merge read all the source and both SDKs at the final change, these fixes included, but not the test files.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 6 | 5 | 0 | 0 | 1 |
| Info | 3 | 1 | 0 | 2 | 0 |
| **Total** | **9** | **6** | **0** | **2** | **1** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1199 | Low | Python and TypeScript SDKs | In a file with a sealed entry they passed an entry in the clear whose record id is the sealed one's in another spelling, or no id at all. Rust refuses it | Fixed: such an entry is a break in both, and ids are compared in one spelling over several files |
| SR-1200 | Low | tests | No test gave the streaming reader a sealed entry in a file of an older format | Fixed |
| SR-1201 | Low | `attenuo audit verify` | The line that explains a break could name a repeated record id when an earlier entry was the first break | Fixed: it says `also:` then |
| SR-1202 | Low | docs | The memory that the check of ids takes was given too low, and the setting that bounds it did not name it | Fixed: about 40 MB for a million sealed entries |
| SR-1203 | Low | `GET /admin/audit/export` | On an encrypted store an export of a long range from before encryption reads the whole range before its first byte | Open before customer-held keys are turned on: the plan says so, and its PR 14 measures it. A store without encryption reads one row more |
| SR-1204 | Low | docs, comments | ADR-0043 named the older format only, and a comment named a transaction that SQLite does not have | Fixed |
| SR-1205 | Info | `attenuo audit verify` | For one file `--json` gives no reason for a repeated id | Fixed as text: the CLI reference says so |
| SR-1206 | Info | automatic prune | On a store whose reader version somebody lowered, a retry gives the right cause, but advice that does not fit it | Accepted: only a changed store gets there, and no file is written |
| SR-1207 | Info | exports | A server without encryption makes one more short read for each export and archive | Accepted: answers and bytes are the same |

## Earlier findings

None is closed. The twenty-one findings that were open before customer-held keys are turned on stay so, and SR-1203 joins them.

## Checks

Shared files with their verdicts are checked by Rust and both SDKs. The changes made by hand, each caught by a test, are listed in the plan. CI ran the tests on the merged code. No long log was exported to measure SR-1203.
