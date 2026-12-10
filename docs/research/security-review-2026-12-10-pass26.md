# Security review, pass 26

- Date: 2026-12-10
- Branch: `feat/tenancy-imported-chains` (base: `2e715f19` on main, for the review and the fixes)
- Related: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) section 6, point 15, [tenancy design](../design/tenancy-enable-and-import.md) section 4.1, [threat model](../spec/threat-model.md)

Finding numbers are placeholders (SR-X01 and on) until they are given their final numbers.

## Scope and method

Imported chains in the tenants' audit tables (schema 19), which the tenant import will build on. Tenancy still cannot be turned on and nothing calls the import. The change:

- `ChainMeta` and the stored form of a tenant's chain (`crates/attenuo-audit/src/chain.rs`), and where the stores name a chain with it;
- the check of an import before anything is written (`check_import`, `crates/attenuo-audit/src/chains.rs`), and the two stores' writes of it (`import_in` on SQLite and on Postgres);
- the floor of the signer and of the bound of an append at the imported head (`signed_floor`), and the refusals of a checkpoint of an imported head and of a prune through the imported section;
- SQLite migration 19 (`IMPORTED_CHAIN_SCHEMA`): the copy of `chain_meta` and the guards of the tenant chain tables made again;
- Postgres version 19 (`V19`): the new checks of `chain_meta` and the five guard functions, with the start-up comparison of their source;
- the reads that keep to the keys a Postgres store trusts (`postgres/trust.rs`), and the export and prune of a tenant's chain on both stores.

The questions: can an import go in that no key given authenticates, can anyone other than the schema owner (Postgres) or the import (SQLite, in the order of writes) put rows in an imported section, can a `chain_meta` row put a chain in a form the code does not expect, and does any read or write of an imported chain leave out what the source signed without saying so? The attackers are the runtime role on Postgres, a process that writes the SQLite file through SQL with the triggers in place, and an import handed to `chain_import` by a caller that has not checked it.

The first reading ran its own SQLite scripts against the migration's SQL in an in-memory database and read the Postgres functions; it ran nothing on Postgres. Each fix below was then checked by removing or weakening it and seeing a named test fail, on SQLite and on a real Postgres server (the list is at the end), with the mutations the first reading reported as surviving.

## Summary

| Severity | Found | Fixed (here) | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 (SR-X01) | 0 | 0 |
| Low | 3 | 3 (SR-X02, SR-X03, SR-X04) | 0 | 0 |
| Info | 5 | 5 (SR-X05 to SR-X09) | 0 | 0 |
| **Total** | **9** | **9** | **0** | **0** |

SR-X03 is fixed as far as the database's guards can hold it; what a writer of the SQLite file who drops the triggers can still do is an open precondition of turning tenancy on (below, and in the threat model).

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-X01 | Medium | `check_import` | An import no key authenticates was accepted: no checkpoint at all, or entries past the last one, under any keys, an empty set included | Fixed: the head needs a version 1 checkpoint that verifies under the keys given; an empty set is refused |
| SR-X02 | Low | Postgres export and prune | While the chain's trust lacked the source's keys, the export and the prune left the source's checkpoints out without a word | Fixed: both are refused until the trust holds them; SQLite exports every stored row, stated and tested |
| SR-X03 | Low | `chain_meta`, both stores | The platform chain could be given the imported form, and so could an empty imported section; a writer of the SQLite file could forge an imported section for a tenant with no chain and have the store sign over it | Fixed in the tables and in `ChainRef::with_meta`; the forged section now holds up the tenant's first row until its head has a checkpoint; the rest is an open precondition |
| SR-X04 | Low | `check_import`, `chain_meta` | No bound on the imported head: a pre-seeded row with a huge `v2_from_seq` could claim most of a tenant's seqs | Fixed: an imported head is at most 2^48, in `check_import`, `ChainMeta` and the tables of both stores |
| SR-X05 | Info | upgrading guide | A version 18 SQLite file with a `chain_meta.tenant` that is not text fails the step without the guide saying so | Fixed: one line in the guide and the deploying guide |
| SR-X06 | Info | `ChainMeta` | Public fields let a caller make a value no store holds, and `signed_floor` could then underflow | Fixed: the fields are private, set only through `from_row` |
| SR-X07 | Info | `check_import` | An anchor through seq 0, two records with one id, and a checkpoint past the head were caught by each store differently, or by the verify only | Fixed: each is an explicit check with its own reason |
| SR-X08 | Info | SQLite migration 19 | The outcome of a repeated checkpoint row depended on the order SQLite fires two triggers in, which SQLite does not document | Fixed: each trigger says when it runs |
| SR-X09 | Info | Postgres `trust.rs` | The import's three statements had moved into the one file the source scan does not check, so no test pinned them | Fixed: moved back to `tenant_chain.rs` with exact entries in the scan's list |

## Findings

### SR-X01: an import no key authenticates was accepted (Medium, fixed)

- **What it was.** `check_import` checked the import's form and then verified it, and took it when the verify said `ok`. The verify of a chain with no anchor reports `ok` for a chain whose hashes link, whatever its checkpoints: with none it has nothing to fail, and entries past the last checkpoint are an unsigned tail, which is not a failure. So an import with every checkpoint left out, or with entries added after the last one, went in under any keys, and so did one with an empty set of keys.
- **Effect.** The caller asks the store to take the source's chain because the source's key vouches for it. The store took entries no key had signed, and the tenant's first version 2 checkpoint, which the store signs over the whole imported section, then vouched for them. Medium: nothing calls the import yet, and the caller must already be the schema owner on Postgres; but the check is the one place that decides what the source vouched for.
- **Fix.** An empty set of keys is refused. After the verify, the import is refused unless its head is covered by a checkpoint that verifies under the keys given (`last_signed_seq` is the head and the unsigned tail is empty), with a reason that says where the last good one was. A checkpoint of the head signed by a key not given fails the verify, and is refused with that reason.
- **Tests.** `imported_chains_an_import_no_key_authenticates_is_refused` (every store): no key, the checkpoints left out, a tail after the last checkpoint, a checkpoint of the head signed by a key not given (taken once that key is given), and a pruned source whose head checkpoint is left out. The fixtures of the other cases now sign their sources' heads.

### SR-X02: the Postgres export and prune left the source's signatures out (Low, fixed)

- **What it was.** The Postgres reads of a tenant's checkpoints keep to the keys the store trusts for the chain, and pass over a row that does not verify. Until the import marker gives the chain the source's keys, every version 1 checkpoint of an imported section is such a row. The export of the chain then had none of them, and the prune that follows an export deleted them.
- **Effect.** An archive made in that state holds the imported entries with nothing the source signed. Low: the source's checkpoints are only the source's word, and a store that has not been given the source's keys cannot judge them; but the export said nothing, and the design said the reads failed closed.
- **Fix.** On Postgres the export and the prune of an imported chain are refused (`ChainNotServed`) while a checkpoint of its imported section, or an imported anchor while the chain has no anchor of its own, does not verify under the chain's trust. A prune past the imported section deletes those checkpoints and leaves the imported anchors behind its own, so from then on the source's keys are not needed. The SQLite store reads every stored row whatever the trust: its export carries the source's checkpoints and leaves their judgement to the verify of the export. That difference is stated in the design and tested.
- **Tests.** `imported_chains_an_imported_section_the_store_cannot_check_is_never_left_out` (every store: on Postgres both are refused, then pass once the trust holds the source's keys; on SQLite the export is taken; on both the export carries every imported checkpoint in its range).

### SR-X03: the imported form for the platform chain, for an empty section, and a forged section on SQLite (Low, fixed; open precondition)

- **What it was.** The checks of `chain_meta` let any tenant name, `platform` included, take the imported form, and let `v2_from_seq` be `base_seq + 1`, an imported section with no row. On SQLite, a writer of the file who keeps the triggers could give a tenant with no chain yet a version 1 row and rows that name no tenant (the reviewer's script: `chain_meta` `('victim', 1, 3, <genesis>, 0)`, rows 1 and 2, then the store's row 3 and its version 2 checkpoint): every trigger passed, and the store's first checkpoint then signed over the forged rows.
- **Effect.** Low: on Postgres only the owner writes a version 1 row or an imported row; SQLite has no roles, and a writer of the file can already change any row. But the store's own signature over rows it did not write is worse than a row a verify reports.
- **Fix.** Both stores refuse the imported form for `platform` (`genesis_version = 2 OR tenant <> 'platform'`) and an imported section with no row (`v2_from_seq > base_seq + 1`); `ChainRef::with_meta` refuses the imported form for the platform chain, and `ChainMeta` cannot hold an empty section. On both stores the row at `v2_from_seq` of a version 1 chain needs a checkpoint at the seq before it, the imported head, which every import now has (SR-X01). In the reviewer's scenario the store's append is refused; a checkpoint added by hand lets it go on, and the verify reports that checkpoint unless a key the store trusts signed it.
- **What remains.** A writer of the SQLite file who also drops the triggers can still have the store sign over a forged section, and nothing in this step detects it. Only the start check of the import marker (`tenant_import_unrecorded`, which comes with the import command) refuses a version 1 chain the import did not record. That check is an open precondition of turning tenancy on; the design's as-built notes and the threat model say so.
- **Tests.** `chain_meta_keeps_an_imported_chain_in_range` and `a_forged_imported_section_holds_up_the_tenants_first_row` (SQLite, raw SQL with the triggers in place, the reviewer's scenario through the store's append), `chain_meta_is_kept_in_range_and_the_first_own_row_needs_the_imported_head_signed` (Postgres), `a_chain_meta_row_is_one_of_two_forms` (unit).

### SR-X04: no bound on the imported head (Low, fixed)

- **What it was.** `check_import` took any head below the last seq, and the tables any `v2_from_seq`. The reviewer's script stored a row with `v2_from_seq` 2^62 for a tenant with no chain.
- **Effect.** Every seq below `v2_from_seq` is in the imported section, where a record of the tenant's own is refused. A row like that leaves the tenant's own records the seqs above it only, or none.
- **Fix.** `IMPORTED_HEAD_MAX` is 2^48: `check_import` refuses a longer source, `ChainMeta::from_row` refuses a `v2_from_seq` past one more than it, and both stores' tables check the same (`v2_from_seq <= 2^48 + 1`). A tenant whose chain is imported keeps more than 2^62 seqs of its own.
- **What remains.** A version 1 row with no rows of its chain stops that tenant's own records until it is removed, whatever its seqs, since its first own record would be in the imported section. On Postgres only the owner can write it; on SQLite a writer of the file can.
- **Tests.** The cases of SR-X03, and `the highest imported head` in `imported_chains_an_import_that_is_not_as_stored_is_refused`.

### SR-X05: the upgrading guide did not say what a non-text tenant does to the step (Info, fixed)

The step copies `chain_meta` into a table whose check wants a text tenant. A version 18 file with a tenant stored as a blob (only a writer of the file can store one) fails the copy, and the migration's transaction leaves the file at 18. The upgrading guide now says so in one line, and the deploying guide's list of schema steps, which stopped at 17, has 18 and 19.

### SR-X06: `ChainMeta` had public fields (Info, fixed)

A caller could build a `ChainMeta` with version 1 and `v2_from_seq` 0 and hand it to `ChainRef::with_meta`; `signed_floor` would then compute `0 - 1`. No store builds one (each reads its row through `from_row`), but the type is public. The fields are now private, read through `genesis_version`, `base_seq` and `v2_from_seq`, and set only by `from_row` and `imported`, which check them as the tables do (`every_chain_meta_has_a_first_seq_of_its_own_past_zero`).

### SR-X07: three checks of an import were left to the stores or to the verify (Info, fixed)

An anchor through seq 0, two records with one id, and a checkpoint past the head were refused by the verify or by a store's guard, each with a different message or none of its own. `check_import` now refuses each before anything else looks at it, with its own reason, so every store refuses the same import for the same reason. The case `imported_chains_an_import_that_is_not_as_stored_is_refused` now checks the reason of each of its refusals, which is what makes the checks before the verify each fail a test when removed.

### SR-X08: a repeated checkpoint on SQLite depended on trigger order (Info, fixed)

Migration 18's `tenant_checkpoints_once` ignored any row at a seq that had one. Migration 19 made `tenant_checkpoints_insert` again, after it, and SQLite fires the newer trigger first (an order it does not document). So at 19 a repeated row naming another hash was refused by the guard before the ignore ran, where at 18 it was ignored; and a repeated version 1 row of an imported section, sent again after the tenant's own rows, was refused where it is the same row. Migration 19 now makes `tenant_checkpoints_once` again to ignore only a row that names the same hash, and gives `tenant_checkpoints_insert` the opposite condition, so exactly one of them runs for any row (`a_repeated_checkpoint_is_ignored_only_when_it_is_the_same`). The same-hash row is ignored, as the store's `INSERT OR IGNORE` expects, and the Postgres guard behaves the same.

### SR-X09: the import's SQL was outside the source scan (Info, fixed)

`only_trust_reads_checkpoints_and_anchors` lets `postgres/trust.rs` name the checkpoint and anchor tables freely and pins every other file's statements word for word. The import's three statements (whether the tenant holds a chain, the write of an imported anchor, the counts read back) had been put in `trust.rs`, so a change to the anchor write passed every test that does not reach it. They are back in `postgres/tenant_chain.rs`, each with its exact entry in the scan's list.

## Tried and held

- **The owner rule on Postgres.** As `attenuo_runtime` with its tenant set: a version 1 `chain_meta` row, the head of a version 1 chain, a row, a checkpoint and an anchor of an imported section are each refused; the source rows were read into a temporary table first, so row-level security could not empty the insert and pass it for nothing (`an_imported_section_is_written_only_by_the_owner`). The same rules hold with `standard_conforming_strings` off.
- **The guard functions at open.** A replaced body of any of the five functions of version 19 is refused at open (`a_replaced_guard_function_is_refused_at_open`).
- **The migration.** SQLite copies `chain_meta` only and rewrites no row of a chain (WAL frames counted); Postgres rewrites no table (`pg_relation_filenode`).
- **The store signs nothing of the imported section.** A checkpoint of an imported head and a prune through the imported section are refused with their own reasons; the signer and the bound start at the tenant's first own record.
- **Names without the form.** A read that names a tenant's chain without its stored form holds the imported section to version 2, so it fails on it and never passes it.

## Mutations

Each was applied, the named test was seen to fail, and the change was reverted; the Postgres rows ran on a real Postgres 16 server.

The first reading's list (each failed a test after this pass's tests, unless marked):

| Mutation | Test that failed |
|---|---|
| The refusal of a version 2 anchor removed | `imported_chains_an_import_that_is_not_as_stored_is_refused` (every SQLite run; its reason is checked) |
| The anchor order check removed, or reduced to `previous_through_seq` | `imported_chains_an_import_that_is_not_as_stored_is_refused` |
| `prune_seq <= through_seq` removed | `imported_chains_an_import_that_is_not_as_stored_is_refused` |
| The record format check removed | `imported_chains_an_import_that_is_not_as_stored_is_refused` (a record with `access` and no tenant) |
| `cp.seq > head` removed | `imported_chains_an_import_that_is_not_as_stored_is_refused` |
| The repeated checkpoint check removed | `imported_chains_an_import_that_is_not_as_stored_is_refused` |
| `head.checked_add(1)` | Gone: the head is bounded first; removing the bound fails `imported_chains_an_import_that_is_not_as_stored_is_refused` |
| `refuse_imported_boundary` removed, or its message changed | `imported_chains_an_imported_chain_goes_on_as_the_tenants` (its reason is checked) |
| `refuse_imported_head` removed | `imported_chains_an_imported_chain_goes_on_as_the_tenants` (its reason is checked) |
| The `floors` map (Postgres) read as 0 | `imported_chains_an_imported_chain_goes_on_as_the_tenants` (Postgres, both tenants) |
| `EXISTS tenant_audit_heads` removed from the in-use check (Postgres) | None: a backup layer. A head row needs its `chain_meta` row (`tenant_audit_head_start` refuses one without), and `chain_meta` is checked in the same statement, so no state has a head and no `chain_meta` row. Kept, since it costs one index probe. |
| "An anchor needs its chain_meta row" removed (SQLite) | `an_anchor_needs_its_chain_and_seq_zero_is_the_genesis` |
| The seq 0 checkpoint branch removed (SQLite) | `an_anchor_needs_its_chain_and_seq_zero_is_the_genesis` |

The fixes of this pass:

| Mutation | Test that failed |
|---|---|
| The refusal of an empty set of keys removed | `imported_chains_an_import_no_key_authenticates_is_refused` |
| The check of a signed head removed | `imported_chains_an_import_no_key_authenticates_is_refused` |
| The anchor through seq 0 check removed | `imported_chains_an_import_that_is_not_as_stored_is_refused` |
| The duplicate record id check removed | `imported_chains_an_import_that_is_not_as_stored_is_refused` |
| The record tenant check removed | `imported_chains_an_import_that_is_not_as_stored_is_refused` |
| A version 1 checkpoint check removed | `imported_chains_an_import_that_is_not_as_stored_is_refused` |
| The check below the newest anchor removed | `imported_chains_an_import_that_is_not_as_stored_is_refused` |
| The gap check removed | `imported_chains_an_import_that_is_not_as_stored_is_refused` |
| `signed_floor` returns 0 | `imported_chains_an_imported_chain_goes_on_as_the_tenants`, `imported_chains_an_unpruned_import_starts_at_the_genesis`, `imported_chains_an_imported_section_the_store_cannot_check_is_never_left_out` (Postgres). On SQLite none: its newest checkpoint is the largest stored seq, and every import now stores one at its head, so the floor is a backup layer there |
| `ChainMeta::from_row` takes an empty section | `a_chain_meta_row_is_one_of_two_forms`, `every_chain_meta_has_a_first_seq_of_its_own_past_zero` |
| `ChainMeta::from_row` without the head bound | `a_chain_meta_row_is_one_of_two_forms` |
| `ChainRef::with_meta` takes the imported form for the platform chain | `a_chain_meta_row_is_one_of_two_forms` |
| SQLite: the empty form, the head bound or the platform check removed from `chain_meta` | `chain_meta_keeps_an_imported_chain_in_range` |
| SQLite: the first own row without the imported head's checkpoint | `a_forged_imported_section_holds_up_the_tenants_first_row` |
| SQLite: `tenant_checkpoints_once` ignores a row of any hash | `a_repeated_checkpoint_is_ignored_only_when_it_is_the_same` (once the triggers are made again the other way round; with today's order the guard runs first, which is why the test makes both orders) |
| SQLite: `tenant_checkpoints_insert` without its condition | `a_repeated_checkpoint_is_ignored_only_when_it_is_the_same` |
| Postgres: the empty form, the head bound or the platform check removed from `chain_meta` | `chain_meta_is_kept_in_range_and_the_first_own_row_needs_the_imported_head_signed` |
| Postgres: the first own row without the imported head's checkpoint | `chain_meta_is_kept_in_range_and_the_first_own_row_needs_the_imported_head_signed` |
| Postgres: the prune's check of the imported section removed | `imported_chains_an_imported_section_the_store_cannot_check_is_never_left_out` (both tenants) |
| Postgres: the export's check of the imported section removed | `imported_chains_an_imported_section_the_store_cannot_check_is_never_left_out` (both tenants) |

## Not covered

What the first reading did not check, as it reported it:

- Nothing was executed on Postgres by the reviewer: the Postgres functions were read, and their behaviour was taken from the code. The fixes above were then run on a real Postgres server.
- The signers were read only in part: how the chain engine's signer picks its targets on an imported chain was read where it calls `signed_floor`, not through every path.
- `kid` collisions between the source's keys and the store's or another tenant's are left to the import command, which gives the chain its keys.
- The import marker, `tenant_import_unrecorded`, the export's version 3 header and the SDK verifiers come in later steps, so a forged SQLite section past dropped triggers (SR-X03) is not detected yet.
- The memory store keeps no imported chain.
