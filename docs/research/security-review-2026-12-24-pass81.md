# Security review, pass 81

- Date: 2026-12-24
- Pull requests: [#718](https://github.com/attenuo-dev/attenuo/pull/718) (merged as `3566aaf4`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md) (section 4.2), [CLI reference](../reference/cli.md), [ADR-0004](../decisions/0004-rust-workspace-layout.md), [pass 33](security-review-2026-12-11-tenant-import.md)

## Scope and method

`attenuo tenant import`, which moves the history of a single-tenant deployment into a store with tenancy, for a SQLite and a Postgres target. It reads a file of another deployment as hostile input, and it decides which keys may not be trusted twice. Every build still answers `not_available`, and no flag or variable changes that. One thing reaches a build of today: `attenuo store enable-tenancy` answers `in_use` when another session keeps the leader's lease row locked.

Four independent readings, by reading only. The first found SR-1146 to SR-1153 and the second SR-1154 to SR-1160; both asked for changes. The third found SR-1161 to SR-1163, and a part of SR-1156 that was left, and said to merge. The fourth read what had changed since, found SR-1164 and SR-1165 and said to merge. What came after it, among it the test for SR-1164, had no independent reading. The project's own review before the merge read all the source, but not the test files; what came after that review is a note in a guide, the description of the pull request and two merges of the main branch.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 4 | 4 | 0 | 0 | 0 |
| Low | 5 | 5 | 0 | 0 | 0 |
| Info | 11 | 8 | 0 | 2 | 1 |
| **Total** | **20** | **17** | **0** | **2** | **1** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1146 | Medium | keys of the target | Retired keys of the tenant being imported were not looked at when it had no signing key | Fixed: they are read as a start reads them |
| SR-1147 | Medium | next steps | With keys in Vault on Postgres, the printed steps could not be followed in their order | Fixed: the pin comes before the start |
| SR-1148 | Medium | `--config` | A config of another deployment passed, on Postgres without a word | Fixed: it has to agree with the key of the target's platform chain (`config_mismatch`) |
| SR-1149 | Low | report | For a source imported already, the report claimed a check of the keys that was not made | Fixed: a shared key is a warning there |
| SR-1150 | Low | docs, codes | The table of refusals did not match the code, and three codes for a source with tenancy were not in it | Fixed |
| SR-1151 | Low | docs | The docs did not say from which directory relative paths in the config are read | Fixed |
| SR-1152 | Info | docs | Four small texts differed from the code | Fixed |
| SR-1153 | Info | keys of the target | The check does not read the target's own rows of delegated token keys, reads the config before the lock, and reads the key files of one node | Accepted: no server writes such a row yet, and the docs ask for stopped servers |
| SR-1154 | Medium | next steps | On Postgres the printed steps sent a tenants reload to nodes that refuse it | Fixed: they name the node that leads |
| SR-1155 | Low | report | The new warning named the wrong tenant when another one holds the key | Fixed |
| SR-1156 | Low | Postgres | A long audit log went in under one time limit, and the checks of its head all ran at the commit | Fixed: it goes in batches, each with the head's checks and a time limit of its own |
| SR-1157 | Info | tests | A comment claimed more than its test does | Fixed: the test does it now |
| SR-1158 | Info | docs | The row of `target_not_enabled` left out two cases | Fixed |
| SR-1159 | Info | docs | Two decision records said that the CLI does not depend on the server | Fixed: a dated amendment of ADR-0004 speaks for both |
| SR-1160 | Info | docs | A tenants directory that cannot be read was not listed as a cause of `config_invalid` | Fixed |
| SR-1161 | Info | tests, docs | No test fails when a batch loses its own time limit or its checks, and the reason that the design gives is not exact | Open before the tenant import is turned on |
| SR-1162 | Info | docs | The known limits left out what the read back takes in one statement | Fixed |
| SR-1163 | Info | CLI | A build without Postgres refuses `--url` only after it has read the other inputs | Accepted: nothing is written |
| SR-1164 | Info | tests, Postgres | A commit that comes with a warning had no test | Fixed |
| SR-1165 | Info | comments | A comment line was too long | Fixed |

## Earlier findings

Compared with the merged code:

| ID | Severity | Status now |
|---|---|---|
| SR-387 | Low | Fixed: the text of every failure and error is escaped and cut, as that of a refusal is |
| SR-388 | Info | Fixed: the command also escapes the characters that change text direction, and invisible ones |

SR-403 stays open before the tenant import is turned on, now with SR-1161.

## Checks

66 changes were made by hand, and each made a test fail; the table is in section 4.2 of the design. The tests ran on SQLite, on Postgres 16 and through PgBouncer in transaction mode, and CI ran them on the merged code. The number of rows that fit in one time limit was not measured.
