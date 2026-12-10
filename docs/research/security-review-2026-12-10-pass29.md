# Security review, pass 29

- Date: 2026-12-10
- Branch: `feat/byok-schema` (read at `eeee4182`, fixed on top of main `45a64ae4` merged in; read again at `5d7e0c70`, fixed on top of it)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md) sections 2, 3 and 8, [the plan](../design/byok-plan.md) (the schema step and its "As built" note), [server design](../design/server.md) (migration 21), [threat model](../spec/threat-model.md)

## Scope and method

Schema 21, the schema of customer-held encryption keys, before any code writes a sealed row or a key row: the three new tables (`encryption_keys`, `encryption_state`, `encryption_forget`) on SQLite and Postgres, their checks and triggers, the Postgres grants, row-level security and `encryption_shred`, the record ids made unique, the v3 branch of the two Postgres chain checks and of the pending records' check, `audit_meta.entry_hash_sealed`, the wrapped blind keys of the export cursors, and the import's refusal of a source with encryption rows. `[encryption]` is still refused at start, so nothing in a running server reaches any of it.

The review read the branch twice, from git objects only, at `eeee4182` and at `5d7e0c70`: it built nothing, ran nothing and executed no SQL. Each finding was then checked against the code before it was fixed. The fixes, their tests and the mutations below were built and run on this branch, on SQLite and on a real Postgres primary with a streaming standby. All the fixes are in migration 21 itself: no store runs it yet, so no migration 22 was needed.

The questions asked:

1. What can a holder of the runtime database credential write into the new tables, and what does it block?
2. Is every column of the new tables held to the form the code will write?
3. Can a sealed row be appended to a store that never turned encryption on?
4. What does "a record id is unique in a chain" cover, and what not?
5. Does SQLite hold the sealed form as Postgres does?
6. Is every new guard pinned by a test, and do the docs claim only what was built?

The first reading found eight findings, SR-328 to SR-335. The second reading found that SR-331's fix held against mistakes only (SR-336), that the time checks took times that do not exist, so SR-329's "as `audit.at` is" was not true (SR-337), that a sealed insert could commit after a shred removed its key (SR-338), and that the key id could be any JSON value (SR-339). Each was checked in the code first, and each held.

## Summary

| Severity | Found | Fixed (here) | Fixed in part | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 (SR-331) | 0 | 0 | 0 |
| Low | 7 | 4 (SR-328, SR-329, SR-337, SR-338) | 1 (SR-336) | 0 | 2 (SR-330, SR-332) |
| Info | 4 | 4 (SR-333, SR-334, SR-335, SR-339) | 0 | 0 | 0 |
| **Total** | **12** | **9** | **1** | **0** | **2** |

The review rated SR-331 low to medium; it is counted as Medium here. A finding fixed in part is counted apart from the fixed ones.

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-328 | Low | `encryption_forget` | The runtime role could set a forget marker to the largest value at once | Fixed: a marker starts at 1 and moves up by exactly one, on both stores |
| SR-329 | Low | `encryption_keys`, `encryption_state` | The times and the claim had no form check | Fixed: RFC 3339 times and a node id, on both stores |
| SR-330 | Low | `encryption_keys`, `encryption_shred` | The runtime role can insert a key row for `default` or `platform` that no shred deletes | Accepted: both keep keys; a wrong row fails closed when it is read; documented |
| SR-331 | Medium | chain checks, pending check, SQLite triggers | Nothing tied a sealed row to a key of its tenant, so a sealed row could be appended to a store that never turned encryption on | Fixed against mistakes: a sealed row needs a `dek` key row of its tenant for the envelope's `dek`, read at insert; against the runtime role, see SR-336 |
| SR-332 | Low | record id indexes | A record id is unique only among the rows a chain still holds | Accepted for this step: stated exactly; the check is planned in the verify of archive and live chain |
| SR-333 | Info | SQLite `audit`, `tenant_audit` | SQLite took any `sealed` value | Fixed: triggers refuse an unknown sealed form and an unheld key |
| SR-334 | Info | tests | Some guards had no test, one test no longer isolated its migration, and the re-recorded golden files were not shown to change only where expected | Fixed |
| SR-335 | Info | docs | The docs said more than was built | Fixed |
| SR-336 | Low | chain checks, pending check, SQLite triggers | The runtime role could write a key row itself and then a sealed row under it, so SR-331's rule held against mistakes only | Fixed in part: a sealed row needs `min_reader_version` 3, which only the schema's owner raises; after that, a key row the runtime role writes still passes, and the signer's opening check is what catches it |
| SR-337 | Low | `encryption_keys`, `encryption_state` | The time checks took times that do not exist (`9999-99-99T00:00:00Z`, an offset `+99:99`) | Fixed: cast to `timestamptz` in a trigger on Postgres, as `audit.at` is; the same range on SQLite |
| SR-338 | Low | chain checks, pending check | A sealed insert could commit after a shred removed its key row | Fixed: the lookup locks the key row `FOR KEY SHARE`, so the two wait for each other |
| SR-339 | Info | chain checks, pending check, SQLite triggers | The envelope's `dek` could be any JSON value | Fixed: it must be a string |

## Findings

### SR-328: a forget marker pushed to the largest value (Low, fixed)

- **What it was.** The runtime role holds `UPDATE (generation)` on `encryption_forget`, and the guard refused only a lower generation. A holder of the runtime credential could set a tenant's marker to the largest `bigint` (or insert it there), after which the shred's `generation + 1` overflows and no shred of that tenant can run.
- **Fix.** On both stores a marker is written at 1 and changed only to its value plus one (`encryption_forget_guard` on Postgres, which now fires on insert too; `encryption_forget_once` and `encryption_forget_update` on SQLite). The shred's own insert and update keep to that.
- **Tests.** `the_sealing_time_and_the_forget_marker_are_kept` (Postgres, as the runtime role and as the owner: a move by 2, to the same value, to a lower one and to the largest value is refused; an insert at 2 or at the largest value is refused; two moves by one are taken) and `the_sealing_time_and_the_forget_marker_are_kept` (SQLite).

### SR-329: times and claims of any form (Low, fixed)

- **What it was.** `values_sealed_at`, `created_at` and `retired_at` took any text, and `claimed_by` any text, where every other time column of the Postgres schema is held to RFC 3339 and every node id to its form. Code that reads these values later would have to deal with junk the database let in.
- **Fix.** The three times have the RFC 3339 check of form that `audit.at` has on Postgres, and the same form through `GLOB` on SQLite (since SR-337 also the cast that `audit.at` has, so the times are held as `audit.at` is); `claimed_by` must be a node id, `<name>/<32 lowercase hex digits>` with a name of 1 to 64 printable characters, as `LeaderConfig` makes it.
- **Tests.** `every_check_of_a_key_row_holds` (Postgres: one case per check of a key row, each named by its constraint, as the owner and, where row-level security does not answer first, as the runtime role); the bad sealing times of `the_sealing_time_and_the_forget_marker_are_kept` (both stores); `a_key_row_holds_what_the_store_writes` (SQLite).

### SR-330: key rows of `default` and `platform` that no shred deletes (Low, accepted)

- **What it was.** The runtime role may insert key rows for any tenant its transaction names, `default` and `platform` included, and `encryption_shred` refuses those two names. A holder of the runtime credential can insert an `active` key row with junk wrapped bytes under either; only the schema owner can remove it.
- **Decision.** Not refused. ADR-0040 keeps keys under both names: the default tenant's DEKs on a single-tenant store and the platform's index keys, both under the top-level `[encryption]` key. A row with junk bytes fails to unwrap, or fails its commitment, when the key ring reads it; the harm is a denial of service that fails closed, which a holder of that credential can cause in other ways too. The plan's "As built" note (item 13), the V21 text and the changelog say so.
- **Tests.** The shred's refusal of both names is pinned (SR-334).

### SR-331: a sealed row on a store without keys (Medium, fixed)

- **What it was.** The chain checks hashed any record with a `sealed` member as v3 and took it. Nothing tied the row to encryption being on, so the runtime role could append a sealed envelope with a valid v3 hash to a store that never turned encryption on, and code that reads a clear store would meet it.
- **Fix.** `audit_chain_check`, `tenant_audit_chain_check` and `audit_pending_check` refuse a sealed record unless `encryption_keys` holds a row of the record's tenant (`default` for the default chain), of purpose `dek`, whose `dek_id` is the envelope's `dek` member (the DEK id of ADR-0040 section 2 and of `seal.rs`). The row may be in any state. On Postgres the lookup reads under the writer's row-level security: the store writes the default chain in the default tenant's scope, and a writer in another tenant's scope sees no key row of `default`, so its sealed row is refused (it fails closed); in the platform scope every row is read and only a row of the right tenant counts. The lookup is made at insert only: a row written before a shred stays valid after the shred deletes its key rows, and a verify never looks at the key table. The row still says nothing about whether the key opens the envelope: the signer checks that (ADR-0040 section 3).
- **Since.** The first fix said the key row ties the row to encryption being on. It does so against mistakes only: the runtime role may insert a key row itself. SR-336 adds the gate the ADR names, which the runtime role cannot raise; in the platform scope the lookup now also locks the row (SR-338), and the platform scope's read-only policy gives no lock, so a default chain row written in that scope is refused.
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

### SR-336: a key row the runtime role writes itself (Low, fixed in part)

- **What it was.** Found in the second reading. SR-331's rule reads `encryption_keys`, which the runtime role may insert into: it can insert a `dek` row with junk wrapped bytes and then a sealed row that names it, on a store that never turned encryption on. For a tenant it can even shred in the same transaction, which leaves a sealed row, no key row and a forget marker at 1.
- **Fix.** ADR-0040 section 8 has `attenuo store enable-encryption`, run as the schema's owner, raise the record format gate (`min_reader_version`). Both chain checks and the pending check now refuse a sealed record while `audit_meta.min_reader_version` is below 3, the record format of sealed records (`a sealed record needs min_reader_version 3`). `audit_meta_guard` lets only the owner insert that key or change it: the runtime role's `UPDATE` is refused (`is changed by a migration`), its `INSERT ... ON CONFLICT DO UPDATE` is refused at the insert (`is written by a migration`), and its `DELETE` is refused. The key row rule stays, as a second layer. On SQLite the two sealed form triggers apply the same gate; any writer of the file can raise it there, so it stops mistakes, as ADR-0040 says SQLite's schema version does.
- **What holds now.** Before the owner raises the gate, the runtime role cannot write a sealed row, whatever key rows it writes. After it, a key row the runtime role writes still passes: the key row says only that the store holds a key of that id, and the signer's check that each sealed entry opens under its key and matches the key's commitment (PR 5) is what catches a row its key does not open. That check is not built yet.
- **Tests.** `both_chain_checks_hash_a_sealed_record_as_the_vectors` (Postgres: before the gate a sealed row is refused, also under a key row the runtime role wrote itself; the runtime role's update, upsert and delete of `min_reader_version` are refused and the value stays 1; once the owner raises it the rest of the test runs), `a_pending_record_is_checked_in_its_envelope` (the same for a pending record) and `a_sealed_row_needs_the_known_form_and_a_held_key` (SQLite).

### SR-337: times that do not exist (Low, fixed)

- **What it was.** Found in the second reading. The checks of SR-329 held the form only: `9999-99-99T00:00:00Z` and `2026-12-10T00:00:00+99:99` went in on both stores, where the Postgres chain checks cast `audit.at` to `timestamptz` and so refuse such a time.
- **Fix.** On Postgres `encryption_keys_guard` (new, `BEFORE INSERT OR UPDATE` on `encryption_keys`, compared at start with the other guards) casts `created_at` and `retired_at`, and `encryption_state_guard` (now on insert too) casts `values_sealed_at`; a time that does not cast is refused (`is not a time`). On SQLite the checks add what the cast refuses: the date must come back unchanged from `strftime('%Y-%m-%d', …)` (so no month 99 and no 30 February), the year must not be 0, and an offset must be at most 15:59, the largest Postgres takes. Both stores now refuse the same times.
- **Tests.** `every_check_of_a_key_row_holds` and `the_sealing_time_and_the_forget_marker_are_kept` (Postgres, both values, as the runtime role and as the owner); `the_sealing_time_and_the_forget_marker_are_kept` (SQLite: both values, 29 February of 2026, 31 April, the year 0, offsets of 16:00 and 01:60 refused; 29 February of 2024 and offsets of 15:59 taken) and `a_key_row_holds_what_the_store_writes` (SQLite).

### SR-338: a sealed insert racing a shred (Low, fixed)

- **What it was.** Found in the second reading. Under `READ COMMITTED` the key row lookup took no lock: an insert could read the key row, a shred delete it and commit, and the insert commit after it, so a sealed row written after the shred had no key.
- **Fix.** The lookups in both chain checks and in the pending check lock the key row `FOR KEY SHARE`. The runtime role may: it holds `UPDATE` on columns of `encryption_keys`, and the tenant's row-level security policy covers the lock. A shred's delete then waits for an insert that read the key, and an insert that finds the key row being deleted waits and, once the shred commits, finds no row and is refused. In the platform scope the read-only policy gives no row to lock, so a sealed default chain row written there is refused (it fails closed); the store writes the default chain in the default tenant's scope. The default chain's key rows are never shredded.
- **Tests.** `a_shred_and_a_sealed_insert_of_its_key_wait_for_each_other` (Postgres, two connections: the shred waits for an insert that read the key and then deletes it, the row staying; an insert and a pending record under a key being shredded wait and are then refused).

### SR-339: a key id of any JSON type (Info, fixed)

The checks read the envelope's `dek` with `->>`, which turns the number `7` into the text `7`. A `dek` that is not a JSON string is now refused as a form the schema does not know: `json_typeof(… -> 'dek') = 'string'` on Postgres, `json_type(…, '$.dek') = 'text'` on SQLite, in both chain checks, the pending check and both SQLite triggers. Tests: the vectors and pending tests (Postgres) and `a_sealed_row_needs_the_known_form_and_a_held_key` (SQLite), each with `7` and `true`.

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
| The default chain takes a key row of any tenant | first run: none, survived (in the default tenant's scope the runtime role sees no other tenant's row); after a case in the platform scope was added: `both_chain_checks_hash_a_sealed_record_as_the_vectors`. Since the lookup locks (SR-338) the platform scope locks no row, so the case runs as the schema's owner, which reads and locks every row; run again then, the mutation fails the same test |
| The pending check takes a sealed record with no key row | `a_pending_record_is_checked_in_its_envelope` |
| SQLite takes any sealed form (SR-333) | `a_sealed_row_needs_the_known_form_and_a_held_key` |
| SQLite takes a sealed member that is not a string (`tenant_audit`) | none: equivalent. Only the string `attenuo-sealed-record-v1` extracts as that text, so the second half of the check refuses every other value on its own |
| SQLite takes a sealed row with no key row (`audit`) | `a_sealed_row_needs_the_known_form_and_a_held_key` |
| SQLite takes another tenant's key row (`tenant_audit`) | `a_sealed_row_needs_the_known_form_and_a_held_key` |
| SQLite takes an index key for the DEK (`audit`) | `a_sealed_row_needs_the_known_form_and_a_held_key` |
| `migrate_to_for_tests` runs every migration (SR-334) | `migration_20_gives_key_ceilings_a_chain_and_rewrites_no_table` |

Of the 32, 31 fail a named test (two only after a case was added) and one is equivalent.

The second reading's checks, broken the same way (SQLite and the Postgres primary with its standby):

| Rule broken | Test that failed |
|---|---|
| A tenant's chain takes a sealed row before the format is raised (SR-336) | first run: none, survived (the vectors test raised the gate on the default chain's vector first); after a case was added before the gate is raised: `a_shred_and_a_sealed_insert_of_its_key_wait_for_each_other` |
| The default chain takes a sealed row before the format is raised | `both_chain_checks_hash_a_sealed_record_as_the_vectors` |
| The pending check takes a sealed record before the format is raised | `a_pending_record_is_checked_in_its_envelope` |
| The runtime role may change `min_reader_version` | `both_chain_checks_hash_a_sealed_record_as_the_vectors` |
| SQLite `audit` takes a sealed row before the format is raised | `a_sealed_row_needs_the_known_form_and_a_held_key` |
| SQLite `tenant_audit` takes a sealed row before the format is raised | first run: none, survived (the `audit` iteration raised the gate first); after both tables were tried before the gate is raised: `a_sealed_row_needs_the_known_form_and_a_held_key` |
| `values_sealed_at` not cast (SR-337, Postgres) | `the_sealing_time_and_the_forget_marker_are_kept` (Postgres) |
| `retired_at` not cast | `every_check_of_a_key_row_holds` |
| `created_at` not cast | `every_check_of_a_key_row_holds` |
| The state guard not run on insert | `the_sealing_time_and_the_forget_marker_are_kept` (Postgres) |
| The key row guard not run on insert | `every_check_of_a_key_row_holds` |
| SQLite `values_sealed_at`: the date not checked by `strftime` | `the_sealing_time_and_the_forget_marker_are_kept` (SQLite) |
| SQLite `values_sealed_at`: the year 0 taken | `the_sealing_time_and_the_forget_marker_are_kept` (SQLite) |
| SQLite `values_sealed_at`: an offset past 15:59 taken | `the_sealing_time_and_the_forget_marker_are_kept` (SQLite) |
| SQLite `created_at`: the date not checked by `strftime` | `a_key_row_holds_what_the_store_writes` |
| A tenant's chain does not lock the key row (SR-338) | `a_shred_and_a_sealed_insert_of_its_key_wait_for_each_other` |
| The pending check does not lock the key row | `a_shred_and_a_sealed_insert_of_its_key_wait_for_each_other` |
| The default chain does not lock the key row | none: equivalent in what the store can do. A shred refuses `default`, so no delete of a default key row races an insert; only the schema's owner can delete one |
| The default chain takes a `dek` of any JSON type (SR-339) | `both_chain_checks_hash_a_sealed_record_as_the_vectors` |
| A tenant's chain takes a `dek` of any JSON type | `both_chain_checks_hash_a_sealed_record_as_the_vectors` |
| The pending check takes a `dek` of any JSON type | `a_pending_record_is_checked_in_its_envelope` |
| SQLite `audit` takes a `dek` of any JSON type | `a_sealed_row_needs_the_known_form_and_a_held_key` |
| SQLite `tenant_audit` takes a `dek` of any JSON type | `a_sealed_row_needs_the_known_form_and_a_held_key` |

Of the 23, 22 fail a named test (two only after a case was added) and one is equivalent.

## Not covered

- The review read the branch twice; the fixes of the second reading (SR-336 to SR-339) have not been read again.
- The signer's check that a sealed entry opens and that its key matches its commitment (ADR-0040 section 3) is not built yet; SR-331's key row says only that the store holds a key of that id, so once the gate is raised a key row the runtime role writes is caught only by that check (SR-336).
- The SQLite triggers stop a mistake, not a writer of the file, as every SQLite guard.

## Not changed

- No migration 22: the fixes are in migration 21, which no store runs yet.
- No new HTTP error code, no new route, no new store trait method, no new external dependency.
- `[encryption]` is still refused at start, and nothing writes a sealed row, a key row or a wrapped blind key. The golden logs verify byte for byte against the files recorded for schema 21.
