# Security review, pass 126

- Date: 2026-12-25
- Pull requests: [#782](https://github.com/attenuo-dev/attenuo/pull/782) (merged as `27e20330`)
- Related: [ADR-0015](../decisions/0015-audit-retention.md), [audit log](../concepts/audit-log.md), [upgrading](../guides/upgrading.md)

## Scope and method

On SQLite the store now notes which checkpoints the outside sink took (schema 27). After a restart the server knows from the note, and does not send a copy to find out. A note counts only with a checkpoint of the chain's own that verifies under the keys the chain is judged by. It applies with tenancy off too. No release has this change yet.

Three independent readings, by reading only. The first found SR-2044 to SR-2047 and the second SR-2048 and SR-2049, and both asked for changes. The third found SR-2050 and SR-2051 and said to merge. The project's own review read the source whole, and what changed after the third reading line by line; the tests rest on the independent readings.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 2 | 2 | 0 | 0 | 0 |
| Low | 4 | 4 | 0 | 0 | 0 |
| Info | 0 | 0 | 0 | 0 | 0 |
| Not recorded | 2 | 2 | 0 | 0 | 0 |
| **Total** | **8** | **8** | **0** | **0** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2044 | Medium | signer, SQLite | A note that could not be read held up its whole chain | Fixed: it counts for nothing |
| SR-2045 | Low | sink, SQLite | A note that counts for nothing was not replaced by a delivery of an older checkpoint | Fixed |
| SR-2046 | Low | tests | Two tests of the server could fail by their timing | Fixed |
| SR-2047 | Not recorded | docs | Two sentences were not true | Fixed |
| SR-2048 | Medium | sink, SQLite | That a note counts for nothing was remembered longer than the reason for it | Fixed |
| SR-2049 | Low | docs | What an emptied sink, or a copy of the store from before schema 27, means was not said, and other texts were behind | Fixed |
| SR-2050 | Low | signer, SQLite | What an anchor that cannot be read means for the other notes of its chain | Fixed: it counts for nothing, and the chain goes on |
| SR-2051 | Not recorded | docs | Three more sentences were not exact | Fixed |

## Earlier findings

None is closed by this change.

## Checks

30 changes made by hand each fail a test. CI ran the tests on the merged code.
