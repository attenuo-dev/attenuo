# Security review, pass 29

- Date: 2026-12-10
- Branch: `feat/byok-schema` (read at `eeee4182`, fixed on top of main `45a64ae4` merged in)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md) sections 2, 3 and 8, [the plan](../design/byok-plan.md) (the schema step and its "As built" note), [server design](../design/server.md) (migration 21), [threat model](../spec/threat-model.md)

## Scope and method

Schema 21, the schema of customer-held encryption keys, before any code writes a sealed row or a key row: the three new tables (`encryption_keys`, `encryption_state`, `encryption_forget`) on SQLite and Postgres, their checks and triggers, the Postgres grants, row-level security and `encryption_shred`, the record ids made unique, the v3 branch of the two Postgres chain checks and of the pending records' check, `audit_meta.entry_hash_sealed`, the wrapped blind keys of the export cursors, and the import's refusal of a source with encryption rows. `[encryption]` is still refused at start, so nothing in a running server reaches any of it.

The review read the branch once, from git objects only, at `eeee4182`: it built nothing, ran nothing and executed no SQL. Each finding was then checked against the code before it was fixed. The fixes, their tests and the mutations below were built and run on this branch, on SQLite and on a real Postgres primary with a streaming standby. All the fixes are in migration 21 itself: no store runs it yet, so no migration 22 was needed.

The questions asked:

1. What can a holder of the runtime database credential write into the new tables, and what does it block?
2. Is every column of the new tables held to the form the code will write?
3. Can a sealed row be appended to a store that never turned encryption on?
4. What does "a record id is unique in a chain" cover, and what not?
5. Does SQLite hold the sealed form as Postgres does?
6. Is every new guard pinned by a test, and do the docs claim only what was built?

One reading so far found eight findings, SR-328 to SR-335. Each was checked in the code first, and each held.

## Summary

| Severity | Found | Fixed (here) | Fixed in part | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 (SR-331) | 0 | 0 | 0 |
| Low | 4 | 2 (SR-328, SR-329) | 0 | 0 | 2 (SR-330, SR-332) |
| Info | 3 | 3 (SR-333, SR-334, SR-335) | 0 | 0 | 0 |
| **Total** | **8** | **6** | **0** | **0** | **2** |

The review rated SR-331 low to medium; it is counted as Medium here.

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-328 | Low | `encryption_forget` | The runtime role could set a forget marker to the largest value at once | Fixed: a marker starts at 1 and moves up by exactly one, on both stores |
| SR-329 | Low | `encryption_keys`, `encryption_state` | The times and the claim had no form check | Fixed: RFC 3339 times and a node id, on both stores |
| SR-330 | Low | `encryption_keys`, `encryption_shred` | The runtime role can insert a key row for `default` or `platform` that no shred deletes | Accepted: both keep keys; a wrong row fails closed when it is read; documented |
| SR-331 | Medium | chain checks, pending check, SQLite triggers | Nothing tied a sealed row to a key of its tenant, so a sealed row could be appended to a store that never turned encryption on | Fixed: a sealed row needs a `dek` key row of its tenant for the envelope's `dek`, read at insert |
| SR-332 | Low | record id indexes | A record id is unique only among the rows a chain still holds | Accepted for this step: stated exactly; the check is planned in the verify of archive and live chain |
| SR-333 | Info | SQLite `audit`, `tenant_audit` | SQLite took any `sealed` value | Fixed: triggers refuse an unknown sealed form and an unheld key |
| SR-334 | Info | tests | Some guards had no test, one test no longer isolated its migration, and the re-recorded golden files were not shown to change only where expected | Fixed |
| SR-335 | Info | docs | The docs said more than was built | Fixed |

## Findings

### SR-328: a forget marker pushed to the largest value (Low, fixed)

- **What it was.** The runtime role holds `UPDATE (generation)` on `encryption_forget`, and the guard refused only a lower generation. A holder of the runtime credential could set a tenant's marker to the largest `bigint` (or insert it there), after which the shred's `generation + 1` overflows and no shred of that tenant can run.
- **Fix.** On both stores a marker is written at 1 and changed only to its value plus one (`encryption_forget_guard` on Postgres, which now fires on insert too; `encryption_forget_once` and `encryption_forget_update` on SQLite). The shred's own insert and update keep to that.
- **Tests.** `the_sealing_time_and_the_forget_marker_are_kept` (Postgres, as the runtime role and as the owner: a move by 2, to the same value, to a lower one and to the largest value is refused; an insert at 2 or at the largest value is refused; two moves by one are taken) and `the_sealing_time_and_the_forget_marker_are_kept` (SQLite).

### SR-329: times and claims of any form (Low, fixed)

- **What it was.** `values_sealed_at`, `created_at` and `retired_at` took any text, and `claimed_by` any text, where every other time column of the Postgres schema is held to RFC 3339 and every node id to its form. Code that reads these values later would have to deal with junk the database let in.
- **Fix.** The three times have the RFC 3339 check that `audit.at` has on Postgres, and the same form through `GLOB` on SQLite; `claimed_by` must be a node id, `<name>/<32 lowercase hex digits>` with a name of 1 to 64 printable characters, as `LeaderConfig` makes it.
- **Tests.** `every_check_of_a_key_row_holds` (Postgres: one case per check of a key row, each named by its constraint, as the owner and, where row-level security does not answer first, as the runtime role); the bad sealing times of `the_sealing_time_and_the_forget_marker_are_kept` (both stores); `a_key_row_holds_what_the_store_writes` (SQLite).

### SR-330: key rows of `default` and `platform` that no shred deletes (Low, accepted)

- **What it was.** The runtime role may insert key rows for any tenant its transaction names, `default` and `platform` included, and `encryption_shred` refuses those two names. A holder of the runtime credential can insert an `active` key row with junk wrapped bytes under either; only the schema owner can remove it.
- **Decision.** Not refused. ADR-0040 keeps keys under both names: the default tenant's DEKs on a single-tenant store and the platform's index keys, both under the top-level `[encryption]` key. A row with junk bytes fails to unwrap, or fails its commitment, when the key ring reads it; the harm is a denial of service that fails closed, which a holder of that credential can cause in other ways too. The plan's "As built" note (item 13), the V21 text and the changelog say so.
- **Tests.** The shred's refusal of both names is pinned (SR-334).

### SR-331: a sealed row on a store without keys (Medium, fixed)

- **What it was.** The chain checks hashed any record with a `sealed` member as v3 and took it. Nothing tied the row to encryption being on, so the runtime role could append a sealed envelope with a valid v3 hash to a store that never turned encryption on, and code that reads a clear store would meet it.
- **Fix.** `audit_chain_check`, `tenant_audit_chain_check` and `audit_pending_check` refuse a sealed record unless `encryption_keys` holds a row of the record's tenant (`default` for the default chain), of purpose `dek`, whose `dek_id` is the envelope's `dek` member (the DEK id of ADR-0040 section 2 and of `seal.rs`). The row may be in any state. On Postgres the lookup reads under the writer's row-level security: the store writes the default chain in the default tenant's scope, and a writer in another tenant's scope sees no key row of `default`, so its sealed row is refused (it fails closed); in the platform scope every row is read and only a row of the right tenant counts. The lookup is made at insert only: a row written before a shred stays valid after the shred deletes its key rows, and a verify never looks at the key table. The ADR gates readers on `min_reader_version`, which a writer outside attenuo can ignore, so the key row is what ties the row to encryption here. The row still says nothing about whether the key opens the envelope: the signer checks that (ADR-0040 section 3).
- **Tests.** `both_chain_checks_hash_a_sealed_record_as_the_vectors` (Postgres: before the key row, with only an index key of its tenant, and with a `dek` row of another tenant, the row is refused; with its own key row it is taken), `a_pending_record_is_checked_in_its_envelope` (Postgres, the same for a pending record) and `a_sealed_row_needs_the_known_form_and_a_held_key` (SQLite).

### SR-332: a record id is unique only among retained rows (Low, accepted for this step)

- **What it was.** The unique indexes cover the rows a chain holds. After a prune, the id of an archived record is free again, and a copy of that record can be appended under a new seq with a valid hash. The V21 text, the changelog, the plan and the ADR said a copy of an earlier record cannot be appended.
- **Decision.** No code change: no trigger sees an archive. Each text now says exactly what the index covers, and the plan adds the check to the step that verifies an archive with the live chain (PR 8): a record id must appear once across both.
- **Tests.** The duplicate tests of migration 21 pin what the index does cover.

### SR-333: SQLite took any sealed value (Info, fixed)

`{"sealed":null}`, a number, a list or `"attenuo-sealed-record-v2"` were taken on SQLite, where Postgres refuses them. `audit_sealed_form` and `tenant_audit_sealed_form` now refuse, before an insert, a record whose `sealed` member is not the string `attenuo-sealed-record-v1`, and apply SR-331's rule. SQLite has no hash function, so no trigger checks the v3 hash, as none checks v2; the verify learns v3 with the code that writes sealed entries. A writer of the file can drop the triggers, as with every SQLite guard. Tests: `a_sealed_row_needs_the_known_form_and_a_held_key`; the migration tests list both triggers among migration 21's objects and check that the undo removes them.

### SR-334: guards with no test (Info, fixed)

- Every `CHECK` of `encryption_keys` (commitment, purpose, state, key id, tenant, wrapped length, the claim of a spare, `retired_at` with the state, and the new forms of SR-329) has a Postgres case: `every_check_of_a_key_row_holds`.
- The shred's refusal of a name that is not a tenant name (upper case, empty, a space) and of NULL: `key_rows_are_deleted_only_through_the_shred`.
- `migration_20_from` in `tests/postgres/chain_ceilings.rs` ran every migration, so its "no rewrite" check covered 21 as well as 20. A test helper now migrates up to a given version (`migrate_to_for_tests`), and the test stops at 20 before it checks the file nodes, then migrates the rest.
- The two golden files re-recorded for schema 21 were shown to change only where expected: main's golden test files (the old record ids and the old recorded values) pass on this branch once the record id indexes are left not unique and `blind_key_wrapped` is left out of the edge test's rows digest, a change made for the check only and not kept.

### SR-335: docs that said more than was built (Info, fixed)

`docs/design/server.md` and the SQLite migration's text said the verify checks the v3 hash of a sealed entry; no verify computes v3 yet. The plan's scope listed Postgres-only work under "SQLite and Postgres", and its "As built" items said every column was checked (the times and the claim were not) and gave the v3 branch to both stores. The upgrading guide did not say that on Postgres the runtime credential can plant a duplicate record id at schema 20 and so block the step, nor that the step builds two unique indexes under an exclusive lock, in a time that grows with the audit tables. The plan did not say that the step edited the test helpers that forge rows and re-recorded two golden files. Each is corrected.

## Mutations

Each new check was broken in the smallest way and the named tests run; the change was undone after each. They ran on SQLite and on a real Postgres primary with a streaming standby.

| Rule broken | Test that failed |
|---|---|
| A forget marker may take any higher value (SR-328, Postgres) | `the_sealing_time_and_the_forget_marker_are_kept` (Postgres) |
| A new forget marker may start at any value (Postgres) | `the_sealing_time_and_the_forget_marker_are_kept` (Postgres) |
| The forget guard not run on insert (Postgres) | `the_sealing_time_and_the_forget_marker_are_kept` (Postgres) |
| A forget marker may take any higher value (SQLite) | `the_sealing_time_and_the_forget_marker_are_kept` (SQLite) |
| A new forget marker may start at any value (SQLite) | `the_sealing_time_and_the_forget_marker_are_kept` (SQLite) |
| `created_at` of any form (SR-329, Postgres) | `every_check_of_a_key_row_holds` |
| `retired_at` of any form (Postgres) | `every_check_of_a_key_row_holds` |
| `claimed_by` of any form (Postgres) | `every_check_of_a_key_row_holds` |
| `values_sealed_at` of any form (Postgres) | `the_sealing_time_and_the_forget_marker_are_kept` (Postgres) |
| `claimed_by` without its `/` (SQLite) | first run: none, survived; after a case of a claim with `-` in place of `/` was added: `a_key_row_holds_what_the_store_writes` |
| `created_at` of any form (SQLite) | `a_key_row_holds_what_the_store_writes` |
| `values_sealed_at` of any form (SQLite) | `the_sealing_time_and_the_forget_marker_are_kept` (SQLite) |
| No commitment check (SR-334) | `every_check_of_a_key_row_holds` |
| No purpose check | `every_check_of_a_key_row_holds` |
| No state check | `every_check_of_a_key_row_holds` |
| No key id check | `every_check_of_a_key_row_holds` |
| No tenant check on a key row | `every_check_of_a_key_row_holds` |
| No wrapped length check | `every_check_of_a_key_row_holds` |
| A spare with no claim | `every_check_of_a_key_row_holds` |
| `retired_at` apart from the state | `every_check_of_a_key_row_holds` |
| The shred takes any tenant name | `key_rows_are_deleted_only_through_the_shred` |
| The default chain takes a sealed row with no key row (SR-331) | `both_chain_checks_hash_a_sealed_record_as_the_vectors` |
| A tenant's chain takes a sealed row with no key row | `both_chain_checks_hash_a_sealed_record_as_the_vectors` |
| A tenant's chain takes an index key for the DEK | `both_chain_checks_hash_a_sealed_record_as_the_vectors` |
| The default chain takes a key row of any tenant | first run: none, survived (in the default tenant's scope the runtime role sees no other tenant's row); after a case in the platform scope was added: `both_chain_checks_hash_a_sealed_record_as_the_vectors` |
| The pending check takes a sealed record with no key row | `a_pending_record_is_checked_in_its_envelope` |
| SQLite takes any sealed form (SR-333) | `a_sealed_row_needs_the_known_form_and_a_held_key` |
| SQLite takes a sealed member that is not a string (`tenant_audit`) | none: equivalent. Only the string `attenuo-sealed-record-v1` extracts as that text, so the second half of the check refuses every other value on its own |
| SQLite takes a sealed row with no key row (`audit`) | `a_sealed_row_needs_the_known_form_and_a_held_key` |
| SQLite takes another tenant's key row (`tenant_audit`) | `a_sealed_row_needs_the_known_form_and_a_held_key` |
| SQLite takes an index key for the DEK (`audit`) | `a_sealed_row_needs_the_known_form_and_a_held_key` |
| `migrate_to_for_tests` runs every migration (SR-334) | `migration_20_gives_key_ceilings_a_chain_and_rewrites_no_table` |

Of the 32, 31 fail a named test (two only after a case was added) and one is equivalent.

## Not covered

- The review read the branch once. A second reading of the fixes has not been made.
- The signer's check that a sealed entry opens and that its key matches its commitment (ADR-0040 section 3) is not built yet; SR-331's key row says only that the store holds a key of that id.
- The SQLite triggers stop a mistake, not a writer of the file, as every SQLite guard.

## Not changed

- No migration 22: the fixes are in migration 21, which no store runs yet.
- No new HTTP error code, no new route, no new store trait method, no new external dependency.
- `[encryption]` is still refused at start, and nothing writes a sealed row, a key row or a wrapped blind key. The golden logs verify byte for byte against the files recorded for schema 21.
