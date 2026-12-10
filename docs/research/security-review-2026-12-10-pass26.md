# Security review, pass 26

- Date: 2026-12-10
- Branch: `feat/tenancy-imported-chains` (base: `2e715f19` on main, for the review and the fixes)
- Related: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) section 6, point 15, [tenancy design](../design/tenancy-enable-and-import.md) section 4.1, [threat model](../spec/threat-model.md)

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

A second reading then read the fixes of the first (SR-242 to SR-250) and found eight more (SR-251 to SR-258): what a writer of the SQLite file can still do with every trigger in place, a source's keys trusted for the tenant's own section too, an export and a prune both stuck on one section the store cannot check, and five Info items on the text, the tests and this note. It too compiled nothing and ran no test; its findings were checked here the same way.

A third reading read the fixes of the second and found seven more (SR-259 to SR-265), none of them a blocker: four ways a source's key could still come to vouch for the tenant's own rows, or a key of the store's own chain lose its trust, through the order the keys were given in, a signer or a trust given after the import, a key under a ceiling, and the verifies that take no chain; an imported section with no checkpoint left to judge; and two items on what is kept only in memory and on the rollback check to come. It too ran no test; its findings were checked here the same way.

## Summary

| Severity | Found | Fixed (here) | Fixed in part (the rest stated) | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 (SR-242) | 0 | 0 | 0 |
| Low | 10 | 5 (SR-243, SR-245, SR-251, SR-259, SR-261) | 5 (SR-244, SR-252, SR-253, SR-260, SR-262) | 0 | 0 |
| Info | 13 | 11 (SR-246 to SR-250, SR-254 to SR-258, SR-264) | 1 (SR-263) | 1 (SR-265) | 0 |
| **Total** | **24** | **17** | **6** | **1** | **0** |

SR-244 is fixed as far as the database's guards can hold it; what a writer of the SQLite file who drops the triggers can still do is an open precondition of turning tenancy on (below, and in the threat model). SR-253 is fixed for the export; the prune stays refused while the store cannot check the imported section, which is accepted: it is what SR-243 and SR-251 ask for, and the way out is stated. If the source's keys are lost, the chain's prunes are refused for ever, and no product path leads out. SR-252, SR-260 and SR-262 are fixed in the store and in the tools that take the default chain; what a caller must still do is stated in each (a chain with an imported section is given keys of its own, the store is not given a source's key for every row, and a keys file handed to `attenuo audit verify --tenant` holds no source's key). SR-263 is fixed as far as the store can hold it without the import marker, which must give the source's keys again at every start and reload. SR-265 is a rule for the change that teaches the rollback check the imported form.

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-242 | Medium | `check_import` | An import no key authenticates was accepted: no checkpoint at all, or entries past the last one, under any keys, an empty set included | Fixed: the head needs a version 1 checkpoint that verifies under the keys given; an empty set is refused |
| SR-243 | Low | Postgres export and prune | While the chain's trust lacked the source's keys, the export and the prune left the source's checkpoints out without a word | Fixed: both are refused until the trust holds them; since SR-251 on SQLite too, and since SR-253 only an export that reaches into the imported section |
| SR-244 | Low | `chain_meta`, both stores | The platform chain could be given the imported form, and so could an empty imported section; a writer of the SQLite file could forge an imported section for a tenant with no chain and have the store sign over it | Fixed in part: in the tables and in `ChainRef::with_meta`; the forged section holds up the tenant's first row until its head has a checkpoint (and, since SR-251, is never pruned while that checkpoint does not verify); the rest is an open precondition of turning tenancy on |
| SR-245 | Low | `check_import`, `chain_meta` | No bound on the imported head: a pre-seeded row with a huge `v2_from_seq` could claim most of a tenant's seqs | Fixed: an imported head is at most 2^48, in `check_import`, `ChainMeta` and the tables of both stores |
| SR-246 | Info | upgrading guide | A version 18 SQLite file with a `chain_meta.tenant` that is not text fails the step without the guide saying so | Fixed: one line in the guide and the deploying guide |
| SR-247 | Info | `ChainMeta` | Public fields let a caller make a value no store holds, and `signed_floor` could then underflow | Fixed: the fields are private, set only through `from_row` |
| SR-248 | Info | `check_import` | An anchor through seq 0, two records with one id, and a checkpoint past the head were caught by each store differently, or by the verify only | Fixed: each is an explicit check with its own reason |
| SR-249 | Info | SQLite migration 19 | The outcome of a repeated checkpoint row depended on the order SQLite fires two triggers in, which SQLite does not document | Fixed: each trigger says when it runs |
| SR-250 | Info | Postgres `trust.rs` | The import's three statements had moved into the one file the source scan does not check, so no test pinned them | Fixed: moved back to `tenant_chain.rs` with exact entries in the scan's list |
| SR-251 | Low | SQLite prune and export | With every trigger in place, a planted imported section with a hand-made checkpoint was signed over, and the first prune deleted that checkpoint, the one row a verify flags | Fixed: every store refuses the prune, and an export that reaches into the section, while the section does not verify under the chain's trust; what a writer of the file can still do is stated |
| SR-252 | Low | chain trust, both stores | The source's keys were trusted for the whole chain, so they could sign version 2 checkpoints and anchors of the tenant's own section | Fixed in part: a source's keys count for version 1 payloads only, in every verify and every Postgres read; an import signed by a key the chain trusts for its own rows is refused; since SR-259 to SR-262, in every order and every path the store has, while rows of the imported section remain (see SR-260); the caller's duties are stated |
| SR-253 | Low | export and prune of an imported chain | While one imported checkpoint could not be verified, every export and every prune of the chain was refused | Fixed in part: an export wholly in the tenant's own section goes on; the prune stays refused (accepted), and the stuck state and the way out are documented; if the source's keys are lost, the chain's prunes are refused for ever, and no product path leads out |
| SR-254 | Info | design, threat model, changelog | "The source's keys are no longer needed" after a prune past the section was true for a prune and an export only | Fixed: a full signed verify still needs them while the imported anchors are kept, and the text says so |
| SR-255 | Info | Postgres prune and export | The check of the imported section was a call in two functions that nothing pinned | Fixed: the prune's check is in the chain engine's prune, through a trait method with no default; a source test pins both exports |
| SR-256 | Info | SQLite and Postgres migration 19 | The migration's SQL was changed in place between two commits of the branch | Fixed: stated below; the schema is unreleased, and a development store at 19 from the earlier commit must be made again |
| SR-257 | Info | this note | SR-244 was counted as fixed with an open precondition, and "Not covered" left out items the second reading listed | Fixed: "Fixed in part" in the summary; the full list below |
| SR-258 | Info | SQLite test undo of migration 19 | The tests' version 18 file had two guards of `tenant_audit` and one of `tenant_audit_anchors` in another order than a real version 18 file | Fixed: the undo makes migration 18's guards again after them; a test compares the order with a file migrated to 18 |
| SR-259 | Low | `CheckpointTrust` | A key the trust already held for every row stayed so when it was given as a source's key, so the order of the two decided whether the source rule held | Fixed: the source's keys are held apart, and a key held as a source's vouches for version 1 rows only, whatever else the trust holds |
| SR-260 | Low | chain keys, both stores | After the import, a source's key could be made the chain's signer, or put in its trust for every row, and the store's own trust took keys marked as a source's for every row | Fixed in part: both stores refuse such a signer and such a trust, in either order, from the keys that signed the imported section; the store's own trust never takes a marked key; a chain with no keys of its own still uses the store's trust |
| SR-261 | Low | `CheckpointTrust`, Postgres | A key the store kept under a ceiling was turned into a source's key, and then left out of the store's own trust, so its checkpoints and anchors at or below the ceiling read as unsigned | Fixed: nothing of the trust is changed or removed when the source's keys are added or left out |
| SR-262 | Low | cross-checks, command line tool | The cross-checks of shipped items, the check of a prune's anchor in `attenuo audit prune`, and the keys file of `attenuo audit verify` apply no source rule | Fixed in part: the cross-checks and the prune's check refuse a checkpoint or anchor that names a tenant; `attenuo audit verify --tenant` still takes no chain form and no source marking, a duty stated for its caller |
| SR-263 | Info | chain keys | The mark of a source's key is kept in memory only | Fixed in part: the refusals of SR-260 read the store, so they hold after a restart while rows of the imported section remain, and a trust given without the mark checks nothing of the section (fail closed); the import marker must give the source's keys again at every start and reload |
| SR-264 | Info | `chains::imported_unverified` | An imported section whose checkpoints were all removed had nothing to judge, and passed | Fixed: the checkpoint of the imported head must be there and verify while the section is |
| SR-265 | Info | rollback check (later) | Once the rollback check reads the imported form, a holder of a source's key who can write the sink could plant a version 1 reference below `v2_from_seq` | Proposed: a rule for that change, stated below |

## Findings

### SR-242: an import no key authenticates was accepted (Medium, fixed)

- **What it was.** `check_import` checked the import's form and then verified it, and took it when the verify said `ok`. The verify of a chain with no anchor reports `ok` for a chain whose hashes link, whatever its checkpoints: with none it has nothing to fail, and entries past the last checkpoint are an unsigned tail, which is not a failure. So an import with every checkpoint left out, or with entries added after the last one, went in under any keys, and so did one with an empty set of keys.
- **Effect.** The caller asks the store to take the source's chain because the source's key vouches for it. The store took entries no key had signed, and the tenant's first version 2 checkpoint, which the store signs over the whole imported section, then vouched for them. Medium: nothing calls the import yet, and the caller must already be the schema owner on Postgres; but the check is the one place that decides what the source vouched for.
- **Fix.** An empty set of keys is refused. After the verify, the import is refused unless its head is covered by a checkpoint that verifies under the keys given (`last_signed_seq` is the head and the unsigned tail is empty), with a reason that says where the last good one was. A checkpoint of the head signed by a key not given fails the verify, and is refused with that reason.
- **Tests.** `imported_chains_an_import_no_key_authenticates_is_refused` (every store): no key, the checkpoints left out, a tail after the last checkpoint, a checkpoint of the head signed by a key not given (taken once that key is given), and a pruned source whose head checkpoint is left out. The fixtures of the other cases now sign their sources' heads.

### SR-243: the Postgres export and prune left the source's signatures out (Low, fixed)

- **What it was.** The Postgres reads of a tenant's checkpoints keep to the keys the store trusts for the chain, and pass over a row that does not verify. Until the import marker gives the chain the source's keys, every version 1 checkpoint of an imported section is such a row. The export of the chain then had none of them, and the prune that follows an export deleted them.
- **Effect.** An archive made in that state holds the imported entries with nothing the source signed. Low: the source's checkpoints are only the source's word, and a store that has not been given the source's keys cannot judge them; but the export said nothing, and the design said the reads failed closed.
- **Fix.** On Postgres the export and the prune of an imported chain are refused (`ChainNotServed`) while a checkpoint of its imported section, or an imported anchor while the chain has no anchor of its own, does not verify under the chain's trust. A prune past the imported section deletes those checkpoints and leaves the imported anchors behind its own, so from then on a prune and an export no longer need the source's keys (a full signed verify of the chain still does while the imported anchors are kept: SR-254). The first fix left SQLite out, on the ground that its export carries every stored row whatever the trust; SR-251 showed that its prune then deleted what it could not check, and every store now refuses both (SR-251, SR-253).
- **Tests.** `imported_chains_an_imported_section_the_store_cannot_check_is_never_left_out` (every store: both are refused, then pass once the trust holds the source's keys for the section, and the export carries every imported checkpoint in its range).

### SR-244: the imported form for the platform chain, for an empty section, and a forged section on SQLite (Low, fixed in part; open precondition)

- **What it was.** The checks of `chain_meta` let any tenant name, `platform` included, take the imported form, and let `v2_from_seq` be `base_seq + 1`, an imported section with no row. On SQLite, a writer of the file who keeps the triggers could give a tenant with no chain yet a version 1 row and rows that name no tenant (the reviewer's script: `chain_meta` `('victim', 1, 3, <genesis>, 0)`, rows 1 and 2, then the store's row 3 and its version 2 checkpoint): every trigger passed, and the store's first checkpoint then signed over the forged rows.
- **Effect.** Low: on Postgres only the owner writes a version 1 row or an imported row; SQLite has no roles, and a writer of the file can already change any row. But the store's own signature over rows it did not write is worse than a row a verify reports.
- **Fix.** Both stores refuse the imported form for `platform` (`genesis_version = 2 OR tenant <> 'platform'`) and an imported section with no row (`v2_from_seq > base_seq + 1`); `ChainRef::with_meta` refuses the imported form for the platform chain, and `ChainMeta` cannot hold an empty section. On both stores the row at `v2_from_seq` of a version 1 chain needs a checkpoint at the seq before it, the imported head, which every import now has (SR-242). In the reviewer's scenario the store's append is refused; a checkpoint added by hand lets it go on, and the verify reports that checkpoint unless a key the store trusts signed it.
- **What remains.** A writer of the SQLite file who also drops the triggers can still have the store sign over a forged section, and nothing in this step detects it. Only the start check of the import marker (`tenant_import_unrecorded`, which comes with the import command) refuses a version 1 chain the import did not record. That check is an open precondition of turning tenancy on; the design's as-built notes and the threat model say so.
- **Tests.** `chain_meta_keeps_an_imported_chain_in_range` and `a_forged_imported_section_holds_up_the_tenants_first_row` (SQLite, raw SQL with the triggers in place, the reviewer's scenario through the store's append), `chain_meta_is_kept_in_range_and_the_first_own_row_needs_the_imported_head_signed` (Postgres), `a_chain_meta_row_is_one_of_two_forms` (unit).

### SR-245: no bound on the imported head (Low, fixed)

- **What it was.** `check_import` took any head below the last seq, and the tables any `v2_from_seq`. The reviewer's script stored a row with `v2_from_seq` 2^62 for a tenant with no chain.
- **Effect.** Every seq below `v2_from_seq` is in the imported section, where a record of the tenant's own is refused. A row like that leaves the tenant's own records the seqs above it only, or none.
- **Fix.** `IMPORTED_HEAD_MAX` is 2^48: `check_import` refuses a longer source, `ChainMeta::from_row` refuses a `v2_from_seq` past one more than it, and both stores' tables check the same (`v2_from_seq <= 2^48 + 1`). A tenant whose chain is imported keeps more than 2^62 seqs of its own.
- **What remains.** A version 1 row with no rows of its chain stops that tenant's own records until it is removed, whatever its seqs, since its first own record would be in the imported section. On Postgres only the owner can write it; on SQLite a writer of the file can.
- **Tests.** The cases of SR-244, and `the highest imported head` in `imported_chains_an_import_that_is_not_as_stored_is_refused`.

### SR-246: the upgrading guide did not say what a non-text tenant does to the step (Info, fixed)

The step copies `chain_meta` into a table whose check wants a text tenant. A version 18 file with a tenant stored as a blob (only a writer of the file can store one) fails the copy, and the migration's transaction leaves the file at 18. The upgrading guide now says so in one line, and the deploying guide's list of schema steps, which stopped at 17, has 18 and 19.

### SR-247: `ChainMeta` had public fields (Info, fixed)

A caller could build a `ChainMeta` with version 1 and `v2_from_seq` 0 and hand it to `ChainRef::with_meta`; `signed_floor` would then compute `0 - 1`. No store builds one (each reads its row through `from_row`), but the type is public. The fields are now private, read through `genesis_version`, `base_seq` and `v2_from_seq`, and set only by `from_row` and `imported`, which check them as the tables do (`every_chain_meta_has_a_first_seq_of_its_own_past_zero`).

### SR-248: three checks of an import were left to the stores or to the verify (Info, fixed)

An anchor through seq 0, two records with one id, and a checkpoint past the head were refused by the verify or by a store's guard, each with a different message or none of its own. `check_import` now refuses each before anything else looks at it, with its own reason, so every store refuses the same import for the same reason. The case `imported_chains_an_import_that_is_not_as_stored_is_refused` now checks the reason of each of its refusals, which is what makes the checks before the verify each fail a test when removed.

### SR-249: a repeated checkpoint on SQLite depended on trigger order (Info, fixed)

Migration 18's `tenant_checkpoints_once` ignored any row at a seq that had one. Migration 19 made `tenant_checkpoints_insert` again, after it, and SQLite fires the newer trigger first (an order it does not document). So at 19 a repeated row naming another hash was refused by the guard before the ignore ran, where at 18 it was ignored; and a repeated version 1 row of an imported section, sent again after the tenant's own rows, was refused where it is the same row. Migration 19 now makes `tenant_checkpoints_once` again to ignore only a row that names the same hash, and gives `tenant_checkpoints_insert` the opposite condition, so exactly one of them runs for any row (`a_repeated_checkpoint_is_ignored_only_when_it_is_the_same`). The same-hash row is ignored, as the store's `INSERT OR IGNORE` expects, and the Postgres guard behaves the same.

### SR-250: the import's SQL was outside the source scan (Info, fixed)

`only_trust_reads_checkpoints_and_anchors` lets `postgres/trust.rs` name the checkpoint and anchor tables freely and pins every other file's statements word for word. The import's three statements (whether the tenant holds a chain, the write of an imported anchor, the counts read back) had been put in `trust.rs`, so a change to the anchor write passed every test that does not reach it. They are back in `postgres/tenant_chain.rs`, each with its exact entry in the scan's list.

### SR-251: a section planted in the SQLite file was signed over, then its evidence pruned (Low, fixed)

- **What it was.** With every trigger in place, a writer of the SQLite file could give a tenant that has no chain a version 1 `chain_meta` row, rows 1 to n that link, and one `tenant_checkpoints` row at n with the right hash and any signature. The tenant's first own row was then taken (SR-244 asks only for a checkpoint of the imported head), and the store's first version 2 checkpoint signed over the planted rows. The verify reports the hand-made checkpoint, but the SQLite prune checks no signature: the first prune through a version 2 checkpoint deleted it with the rows below it, and with it the one row a verify would have flagged.
- **Effect.** Low: it takes write access to the file, and nothing imports a chain yet. But the store's own prune removed the evidence of a forgery it had signed over.
- **Fix.** The check SR-243 added on Postgres is now one rule for every store (`chains::imported_unverified`): a checkpoint of the imported section, or an imported anchor while the chain has no anchor of its own, that does not verify under the keys the store trusts for the chain refuses the prune and an export that reaches into the section. The prune's check is in the chain engine's `prune_prepare`, which every store's prune runs (SR-255); SQLite gives its prune transaction the chain's trust, and a transaction given none refuses an imported chain. Before this, nothing else checked: the automatic prune of the server runs a signed verify of the prefix (`verify_retained_through`) for the default chain only; the manual prune route, the default tenant's and a tenant's alike, runs none before it prunes; `attenuo audit prune` with an archive verifies the export it wrote, under the keys it was given, not the store's.
- **What remains.** With the triggers in place, a writer of the file can still have the store sign over a planted section, by adding a checkpoint of its head with any signature: the store's rows go on, but the verify reports the checkpoint, and the chain is not pruned (SR-253) nor exported below its own section while it does not verify. A checkpoint that does verify needs a key the chain trusts for that section over the same hash, which is a copy of a genuine imported section into a tenant that trusts that source. A writer who drops the triggers can do anything. Until the start check of the import marker exists, an operator must not turn tenancy on over a SQLite file that anyone else could have written; the threat model and the deploying guide say so.
- **Tests.** `a_forged_imported_section_holds_up_the_tenants_first_row` (SQLite, raw SQL with the triggers in place: then the prune and an export from seq 1 are refused, nothing is deleted, the export of the tenant's own section is taken, and a planted imported anchor that does not verify refuses a prune too), and `imported_chains_an_imported_section_the_store_cannot_check_is_never_left_out` (every store).

### SR-252: the source's keys were trusted for the whole chain (Low, fixed in part)

- **What it was.** The only way to have a store check an imported section was to put the source's keys in the chain's trust, and the refusal of SR-243 said to do that, as its test did. Once there, a source key counted for every checkpoint and anchor of the chain: a version 2 checkpoint or anchor of the tenant's own section that it signed passed the Postgres reads, the bound and the verify.
- **Effect.** Low: nothing gives a chain those keys yet. But the source's key is an older deployment's key, possibly kept less carefully than the tenant's own once it is retired; with it, its holder could sign checkpoints of the tenant's own records that the store and any verifier using the chain's trust would accept.
- **Fix.** A chain's trust holds a source's keys apart (`CheckpointTrust::with_source_keys`, `CheckpointKeys::as_source`): a key held so verifies a version 1 payload (no tenant: the imported section, since a version 1 checkpoint or anchor is refused at or above `v2_from_seq`) and never a version 2 one. The rule is in `CheckpointKeys::verify` and `verify_anchor`, which every verify runs, and in the Postgres `Trust` reads of a tenant's checkpoints, anchors and deliveries. A key the chain trusts for every row, or makes its own signer, stays trusted for every row; the store's own chain is given no source key. `chain_import` is given the source's keys alone, taken out of band (its documentation says so, and the conformance cases now do so), and refuses an import that a key the chain trusts for its own rows, or its signer, signed (`refuse_own_kid`). The refusal of SR-243 now says to trust the source's keys for the imported section.
- **Since the third reading.** The source's keys are held apart from the other keys of a trust, and the mark wins (SR-259); a source's key is refused as the chain's signer and for every row of its trust, in either order, and the store's own trust never takes a marked key (SR-260); a key under a ceiling keeps it (SR-261); the cross-checks of shipped items and the check of a prune's anchor take the default chain only (SR-262).
- **What remains.** The SQLite store checks no signature in its bound or its prune of the tenant's own section (only a verify does, as for any checkpoint a writer of the file adds), so there a version 2 checkpoint signed by a source key is reported by the verify only. The caller's duties: give a chain with an imported section keys of its own before anything else signs it, since a chain with none uses the store's trust and the store's signer (SR-260); do not give the store a source's key for every row; give the source's keys again, marked as the source's, at every start and reload (SR-263); and hand `attenuo audit verify --tenant` a keys file with no source's key in it (SR-262).
- **Tests.** `a_source_key_vouches_for_version_1_only` (unit), `a_source_key_vouches_for_the_imported_section_only` (SQLite: the verify reports a version 2 checkpoint signed by the source's key and added by hand; Postgres: the reads pass it over, the verify reports it, a trust that holds the key for every row is refused, and the store's own chain is given no source key), `imported_chains_an_import_signed_by_a_key_of_the_chain_is_refused` (every store: the store's own chain imported into its tenant, and a key the chain trusts for every row, are refused; the same key given as a source's key is taken).

### SR-253: one section the store cannot check stopped every export and prune (Low, fixed in part)

- **What it was.** After SR-243, while one version 1 checkpoint of the imported section did not verify under the chain's trust, every export and every prune of the chain was refused, the export of records the tenant wrote itself included.
- **Fix.** An export whose range is wholly at or above `v2_from_seq` goes on. It holds nothing of the imported section: its entries and checkpoints are the tenant's, and the anchor of its header, when there is one, is the tenant's own, since no prune's boundary is below `v2_from_seq` and the newest imported anchor is at or below `base_seq`. The prune stays refused: deleting what the store cannot check is what SR-243 and SR-251 stop. That is accepted. The stuck state is documented in the design (section 4.1) and the deploying guide: the chain grows, and the way out is to give the chain the source's keys for its imported section, which the import marker will do (section 4.2); if the source's keys are lost, the section is never judged and the chain is not pruned. If the source's keys are lost, the section is never judged: the chain's prunes are refused for ever, and no product path leads out (nothing in this release drops an imported section). The import command must refuse a `kid` the tenant's chain already trusts or signs with (design 4.2, `key_shared`), and the store refuses it again (SR-252).
- **Tests.** `imported_chains_an_imported_section_the_store_cannot_check_is_never_left_out` (every store: the export of the tenant's own section is taken under the target's keys alone; after a prune past the section, under the target's keys alone again, an export and a second prune are taken).

### SR-254: "the source's keys are no longer needed" said too much (Info, fixed)

After a prune past the imported section, its checkpoints are gone and the imported anchors no longer start the chain, so a prune and an export no longer need the source's keys. A full signed verify of the chain still does: it verifies every anchor, and the imported ones are kept. The design, the changelog, the threat model and SR-243 now say so.

### SR-255: the check of an imported section was not pinned (Info, fixed)

The Postgres prune and export each called the check themselves, and nothing would fail if a later path that prunes or exports a tenant's chain left it out. The prune's check is now in the chain engine's `prune_prepare`, which every store's prune goes through, as a method of the prune transaction with no default (`PruneTx::refuse_imported_unverified`; the default chain's and the memory store's answer that they have nothing to check). The exports, one per store, are pinned by a source test (`every_prune_and_export_checks_the_imported_section`), which also checks that each comes before the export reads its anchor.

### SR-256: migration 19's SQL was changed in place (Info, fixed)

The fixes of the first reading changed the SQL of migration 19 on both stores in place, between two commits of this branch. Schema 19 is in no release and not on main, so no deployment has it. A development store migrated to 19 by the branch's first commit keeps the earlier guards (on SQLite: the earlier `tenant_checkpoints_once`, no checkpoint of the imported head before the tenant's first own row, and no upper bound or platform check on `chain_meta`) and must be made again: from an export, or as a new file. On Postgres the start-up comparison of the guard functions refuses such a schema at open, since the fixes changed one of them; on SQLite nothing detects it. A check at open was not added: it would stay in the code for good, for files that exist only on development machines of this branch.

### SR-257: this note's own summary and list (Info, fixed)

The first version of this note counted SR-244 as fixed while it has an open precondition, and its "Not covered" list left out items the second reading named. The summary now has a "Fixed in part" column, and the list below is complete.

### SR-258: the tests' version 18 file had its guards in another order (Info, fixed)

`undo_imported_chains_sql`, which the tests use to make a version 18 file from a new one, dropped and made again `tenant_audit_chain` and `tenant_audit_anchors_insert` after migration 18's `tenant_audit_entry_hash_once`, `tenant_audit_format_gate` and `tenant_audit_anchors_prune_once`. SQLite runs a table's `BEFORE` triggers newest first, so in that file the chain guards ran before migration 18's, where in a real version 18 file they run after: a migration test from it ran with an order of guards no deployment has, the kind of difference SR-249 is about. The undo now drops migration 18's three guards and makes them again after the others, and `the_undo_of_migration_19_gives_the_triggers_of_version_18_in_order` compares each table's triggers of each event, their SQL and their order, with a new file migrated to 18 and no further.

### SR-259: the order of the keys decided whether the source rule held (Low, fixed)

- **What it was.** `CheckpointTrust::with_source_keys` left a key as it was when the trust already held it for every row. So `CheckpointTrust::of_keys(all).with_source_keys(source)`, with the source's keys among `all`, gave a trust with no source key at all and no error: the source rule held only if the source's keys were given first.
- **Fix.** A trust holds the source's keys apart from its other keys (`CheckpointTrust::source`), and `with_source_keys` adds them there and changes nothing else. A key held as a source's vouches for version 1 rows only, whatever else the trust holds (`vouches_in_tenant_chain`, and the mark in `uncapped_keys`), so the order does not matter. Making it return an error for a key already held was the other choice; it was not taken, since the order of two calls is not a fault of the caller, and keeping the two apart is also what SR-261 needs.
- **Tests.** `a_source_key_vouches_for_version_1_only` (unit: both orders, and the chain's signer added after).

### SR-260: a source's key promoted after the import (Low, fixed in part)

- **What it was.** Nothing refused a source's key as the chain's signer (`chain_set_signer` after the import), and `with_key`, the Postgres `Trust::add` and the own signer of `Trust::apply` each lifted the mark. A trust given after the import could hold a key of the imported section for every row. `CheckpointKeys::entries`, which the Postgres store reads keys from, dropped the mark, so `PostgresAudit::with_trusted_keys(&keys.as_source())` and the two plans of the store's own trust took those keys for every row, and a tenant's chain with no keys of its own uses the store's trust.
- **Fix.** The mark is never lifted (SR-259). Every store's `chain_set_signer` refuses a signer whose `kid` is a source's key of the chain or signed a row of its imported section; `chain_apply_trust` refuses a trust that holds such a key for every row, or that marks the chain's signer as a source's key (`chains::refuse_source_key_promoted`). The keys of the imported section are read from the store (`tenant_imported_kids` on Postgres, `imported_kids_in` on SQLite), so the refusal holds before the chain is given the source's keys and after a restart. With `refuse_own_kid`, which refuses an import signed by the chain's signer or a key it trusts for every row, both orders are covered. `chain_import` now holds the chain's keys still from its check to its write. `CheckpointKeys::entries` leaves out a key marked as a source's, so the store's own trust never takes one.
- **What remains.** A chain with no keys of its own uses the store's trust and the store's signer. A key the store is later given for every row, unmarked (a keys file that lists a source's key), or a signer the store later takes, is then that chain's too: give a chain with an imported section keys of its own. Once own keys are required, the store refuses a key that a tenant's chain trusts, a source's key included (`chain_check_kids`). After a prune past the imported section, its rows are gone and its keys are no longer read, unless the import carried anchors, and then only the keys that signed those: a key of the section given then, after a restart, is any other key, so it could be listed for every row or made the signer, and its holder could then sign rows of the tenant's own section. The store must keep the keys of the imported section durably; that belongs to the import marker (SR-263), and until then the caller must not list a source's key unmarked.
- **Tests.** `imported_chains_a_source_key_never_vouches_for_the_tenants_own_rows` (every store with a signed log: after the import with no trust given, the source's key as the signer and a trust that holds it for every row are refused; a trust that holds it for every row and as a source's key is taken, and the mark wins; given first as a source's key, it is refused as the signer), `a_source_key_vouches_for_nothing_of_a_tenants_own_section` (Postgres `Trust`, unit: a version 2 checkpoint, anchor and delivery row it signed count for nothing after `add` and with it as the own signer), `a_capped_key_given_as_a_source_key_keeps_its_ceiling` (Postgres: keys marked as the source's given to the store's trust, or to its plan, are not trusted for every row).

### SR-261: a key under a ceiling turned into a source's key, then dropped (Low, fixed)

- **What it was.** `with_source_keys` took a key the store kept under a ceiling, removed the ceiling, wrote the source's bytes over it and marked it. The Postgres store's own trust is put in force without the source's keys (`without_source_keys`), which removed the key: the store's own checkpoints and anchors it signed at or below its ceiling then read as unsigned.
- **Fix.** Nothing of the trust is changed when the source's keys are added (SR-259), and `without_source_keys` drops only them. The trust of a tenant's chain drops the capped key, as it drops every capped key, and keeps the source's key for version 1 rows.
- **Tests.** `a_source_key_vouches_for_version_1_only` (unit: the ceiling kept, the store's trust given back as it was, the tenant's chain with the source's key), `a_capped_key_given_as_a_source_key_keeps_its_ceiling` (Postgres: the store's own chain reads the key's checkpoints at its ceiling after a plan with the source's keys added).

### SR-262: the verifies that take no chain apply no source rule (Low, fixed in part)

- **What it was.** `cross_check` and `cross_check_anchors`, the check of a prune's anchor in `attenuo audit prune`, and the keys the command line tool reads from a keys file verify under plain keys, with no chain form and no mark. Pointed at a tenant's chain with an imported section, a version 2 checkpoint or anchor signed by a source's key would pass them.
- **Fix.** They are tools of the default chain, and now say so: `cross_check` and `cross_check_anchors` report, and do not judge, an export whose checkpoints or header anchor name a tenant and a shipped checkpoint or anchor that names one; `attenuo audit prune` reports an anchor that names a tenant. `attenuo audit verify` already refused `--tenant` with `--checkpoints`.
- **What remains.** `attenuo audit verify --file --tenant` verifies a tenant's export under the keys file it is given, with the chain's name but not its form, and with no source marking. An export that reaches into an imported section fails there (its version 1 rows are refused for a chain named without its form); an export of the tenant's own section from an imported chain verifies under whatever keys the file lists. Its caller must hand it a keys file with no source's key, and the command must take the chain's form and the source's keys, marked, before it is pointed at a tenant's chain with an imported section. The cross-checks tell a tenant's export by its checkpoints and its header anchor only: an export of a tenant's own section with no checkpoint in its range and no header anchor is cross-checked as the default chain's, so the check must also look at the entries' tenant before it is given tenants' exports.
- **Tests.** `the_cross_checks_take_the_default_chain_only` (an export of a tenant's chain, and a shipped checkpoint and anchor that name a tenant, each well signed), `an_anchor_of_a_tenants_chain_is_refused` (`attenuo audit prune`).

### SR-263: the mark of a source's key is kept in memory only (Info, fixed in part)

- **What it is.** A chain's trust, and the mark of its source's keys, live in the handle's memory: a start or a reload gives the chain whatever trust its caller gives it.
- **What holds.** The refusals of SR-260 read the keys of the imported section from the store, so a trust that holds one for every row, or a signer that is one, is refused after a restart too, as long as the store still holds a checkpoint or an anchor of the imported section. After the first prune past the section, a chain whose import carried no anchor holds none, and with imported anchors only the keys that signed them are still read (SR-260). A trust given without the source's keys checks nothing of the section, so its prunes, and exports that reach into it, are refused (fail closed).
- **What remains.** Every start and every reload must give the source's keys again, marked. That is the import marker's job (tenancy design 4.2), which comes with the import command.

### SR-264: an imported section with no checkpoint to judge passed (Info, fixed)

- **What it was.** `imported_unverified` judged the checkpoints and anchors of the imported section that are there. With every checkpoint of the section removed and no imported anchor, nothing failed, and the prune and the export went on over a section nothing vouched for.
- **Fix.** While the chain has no anchor of its own, the checkpoint of its imported head, at `v2_from_seq - 1`, must be there and verify; a missing one is reported at that seq. A prune past the section deletes that checkpoint and leaves the chain an anchor of its own, so a chain that was pruned past its section is not held up by it. The refusal now says "missing or does not verify".
- **Tests.** `imported_chains_an_imported_section_with_no_head_checkpoint_is_never_left_out` (every store with a signed log and raw edits: with the head's checkpoint removed by hand, the prune and an export from seq 1 are refused at seq 5; an export from `v2_from_seq` goes on).

### SR-265: a planted version 1 reference, once the rollback check reads the imported form (Info, proposed)

The rollback check compares the sink's newest checkpoint of a chain with the store's row at that seq. It reads a tenant's chain as native today, so a version 1 checkpoint is no reference for it. Once it learns the imported form, a holder of a source's key who can write the sink could plant there a version 1 checkpoint below `v2_from_seq`, which the source's key verifies: a reference that pins the check to the imported section, where nothing the tenant wrote is. Proposed for that change: the rollback check of a tenant's chain takes as its reference only a version 2 checkpoint, at or above `v2_from_seq`, signed by a key the chain trusts for every row.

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

The second reading's fixes, and the mutations it reported as surviving:

| Mutation | Test that failed |
|---|---|
| A source's key verifies a version 2 payload (`CheckpointKeys`) | `a_source_key_vouches_for_version_1_only`, `a_source_key_vouches_for_the_imported_section_only` (SQLite) |
| `with_source_keys` keeps a key already trusted as it is, always | the same two |
| `with_key` leaves a key marked as a source's | `a_source_key_vouches_for_version_1_only` |
| Postgres: the source rule left out of the tenant checkpoint read | `a_source_key_vouches_for_the_imported_section_only` (Postgres) |
| Postgres: a trust put in force loses its source keys' mark | `a_source_key_vouches_for_the_imported_section_only` (Postgres) |
| Postgres: the store's own chain keeps a source's key | `a_source_key_vouches_for_the_imported_section_only` (Postgres) |
| `refuse_own_kid` removed, or without its signer part, or without the exemption of a source's key | `imported_chains_an_import_signed_by_a_key_of_the_chain_is_refused` (every SQLite run) |
| The prune's check removed from `prune_prepare` | `imported_chains_an_imported_section_the_store_cannot_check_is_never_left_out` (every SQLite run) |
| SQLite: the prune's transaction given no keys | `imported_chains_an_imported_chain_goes_on_as_the_tenants`, `imported_chains_an_imported_section_the_store_cannot_check_is_never_left_out` |
| SQLite: the prune's check answers nothing to check | `a_forged_imported_section_holds_up_the_tenants_first_row` |
| SQLite: the export's check never run | `a_forged_imported_section_holds_up_the_tenants_first_row` |
| SQLite: the export's check run for a range wholly in the tenant's own section | `imported_chains_an_imported_section_the_store_cannot_check_is_never_left_out` |
| Postgres: the export's check run for a range wholly in the tenant's own section | the Postgres conformance run (`postgres_backend`) |
| The imported anchors checked though the chain has an anchor of its own (the shared rule) | `imported_chains_an_imported_section_the_store_cannot_check_is_never_left_out` |
| SQLite: the own-anchor query with `>` for `>=` | `imported_chains_an_imported_section_the_store_cannot_check_is_never_left_out` |
| Postgres: the own-anchor answer always false (the `NOT EXISTS` condition of before) | the Postgres conformance run (`postgres_backend`) |
| Postgres: the check of the imported section answers nothing to check | the Postgres conformance run (`postgres_backend`) |
| `ChainRef::with_meta` takes the imported form for the platform chain | `a_chain_meta_row_is_one_of_two_forms` |
| `ChainMeta::from_row` with `<` for `<=` on `IMPORTED_HEAD_MAX` | `a_chain_meta_row_is_one_of_two_forms`, `chain_meta_keeps_an_imported_chain_in_range` (which reads back a row whose head is exactly 2^48) |
| Postgres: the upper bound of `v2_from_seq` dropped from the `chain_meta` check (an owner's raw insert) | `chain_meta_is_kept_in_range_and_the_first_own_row_needs_the_imported_head_signed` |
| SQLite: the undo of migration 19 makes migration 18's guards before the chain guards again | `the_undo_of_migration_19_gives_the_triggers_of_version_18_in_order` |
| `\|\| report.unsigned_tail != 0` in `check_import` | Removed, not mutated: a report whose last signed seq is the head has no unsigned tail (it counts the entries after that seq), so the condition added nothing |
| SQLite: `IS` to `=` on `head_hash` in `tenant_checkpoints_once` or `tenant_checkpoints_insert` | None: equivalent. `head_hash` is `NOT NULL`; for a row that sets it to null, which the `BEFORE` triggers see before that constraint, `c.head_hash = NULL` and `c.head_hash IS NULL` are both not true for a stored row, so the same trigger runs, and the guard refuses the row either way |

The third reading's fixes, and the mutations it expected to survive (each one fails a test now; "Postgres" rows ran on the real server, the imported-chain cases of `postgres_backend` for both tenants):

| Mutation | Test that failed |
|---|---|
| `with_source_keys` removes the ceiling of a key it marks (what SR-261 was; the skip of a capped key no longer exists, since nothing is skipped or converted) | `a_source_key_vouches_for_version_1_only`; Postgres: `a_capped_key_given_as_a_source_key_keeps_its_ceiling` (the store's own chain loses the key's checkpoints) |
| `without_source_keys` also removes the source's keys from the other keys and their ceilings | `a_source_key_vouches_for_version_1_only`; Postgres: `a_capped_key_given_as_a_source_key_keeps_its_ceiling` |
| `Trust::add` lifts the mark (the line `t.source.remove(&kid)` put back) | `a_source_key_vouches_for_nothing_of_a_tenants_own_section` |
| `Trust::apply` lifts the mark of its own signer | `a_source_key_vouches_for_nothing_of_a_tenants_own_section` |
| `with_key` lifts the mark | `a_source_key_vouches_for_version_1_only` |
| `without_ceilings` leaves out a source's key that the store keeps under a ceiling (the filter of before) | `a_source_key_vouches_for_version_1_only` |
| `Trust::delivery` without the source rule for a tenant's chain (the ceiling check alone, as before) | `a_source_key_vouches_for_nothing_of_a_tenants_own_section` (a delivery row of a tenant's chain signed by a source's key). Through the store, delivery rows are read under the store's own trust, which never holds a source's key, so the rule is a backup there |
| A source's key vouches for a version 2 row of a tenant's chain (`vouches_in_tenant_chain`) | `a_source_key_vouches_for_version_1_only`, `a_source_key_vouches_for_nothing_of_a_tenants_own_section` |
| `CheckpointKeys::entries` keeps a key marked as a source's | Postgres: `a_capped_key_given_as_a_source_key_keeps_its_ceiling` |
| `refuse_own_kid` without its signer part | `imported_chains_an_import_signed_by_a_key_of_the_chain_is_refused` (SQLite, and Postgres since the case gives the chain a trust that leaves the store's signer out) |
| `refuse_source_key_promoted`: a signer that signed a row of the imported section taken | `imported_chains_a_source_key_never_vouches_for_the_tenants_own_rows` |
| `refuse_source_key_promoted`: a signer the trust marks as a source's taken | `imported_chains_a_source_key_never_vouches_for_the_tenants_own_rows` |
| `refuse_source_key_promoted`: a trust that holds a key of the section for every row taken, or taken when it also marks it | `imported_chains_a_source_key_never_vouches_for_the_tenants_own_rows` (each) |
| SQLite: `chain_set_signer` or `chain_apply_trust` reads no key of the section | `imported_chains_a_source_key_never_vouches_for_the_tenants_own_rows` (each) |
| Postgres: the keys of the section read as none | `postgres_backend` (`imported_chains_a_source_key_never_vouches_for_the_tenants_own_rows`) |
| The checkpoint of the imported head not required | `imported_chains_an_imported_section_with_no_head_checkpoint_is_never_left_out` |
| The check left out of `prune_prepare` | `imported_chains_an_imported_section_the_store_cannot_check_is_never_left_out`, `imported_chains_an_imported_section_with_no_head_checkpoint_is_never_left_out` |
| SQLite: the prune's check returns at once, or the export's check never runs | the same two |
| Postgres: the prune's check returns at once, or the export's check always runs | `postgres_backend` |
| Postgres: the export's check skipped for `from > v2_from_seq` only (`>` for `>=`) | `postgres_backend` (`imported_chains_an_imported_section_the_store_cannot_check_is_never_left_out` exports from `v2_from_seq` under the target's keys alone) |
| `cross_check` or `cross_check_anchors` judges an export of a tenant's chain, or a shipped checkpoint or anchor that names a tenant | `the_cross_checks_take_the_default_chain_only` (each of the four) |
| `attenuo audit prune` judges an anchor that names a tenant | `an_anchor_of_a_tenants_chain_is_refused` |

`every_prune_and_export_checks_the_imported_section` matches the source text, so a call left in place but never reached would pass it; each route now has a test of its behaviour as well (the rows above that make each route's check return at once or never run).

## Not covered

A fourth reading read the fixes of the third, ran nothing, and found no blocker; what it found is stated under SR-260, SR-262 and SR-263 and in the last three items below.

What the readings did not check, as they reported it, with who ran what since:

- **Postgres.** The reviewer executed nothing on Postgres, in any reading: the functions were read, and their behaviour taken from the code. The fix rounds ran the Postgres tests on a real Postgres 16.15 server, among them `migration_19_loosens_chain_meta_and_rewrites_no_table` from version 18 and from version 17 (both steps in one run), each with a tenant's chain of three rows and a checkpoint: every row kept, no table rewritten (`pg_relation_filenode`), the chain going on.
- **The SQLite version.** The reviewer's scripts ran on SQLite 3.53.1; the store bundles SQLite 3.54.1 (`libsqlite3-sys` 0.40.0), which every test here ran. The order in which SQLite fires a table's triggers is not documented; the tests that depend on it make the triggers again in both orders.
- **Files not read line by line:** `single_writer.rs`, `pending.rs`, `recorded.rs` and `deliveries.rs`.
- **An imported anchor that was never shipped** (answered by the fix round). The import keeps an anchor's `shipped_at`, so one from a source with no sink is null. On both stores it is listed among the chain's unshipped anchors; with a sink, the tenant's first prune of its own is refused (`sink_behind`) until that anchor is marked shipped, as for an anchor of its own, and a sink that ships a tenant's anchors ships the source's version 1 anchor once, as it was signed. With no sink nothing changes. Tested in `imported_chains_an_imported_chain_goes_on_as_the_tenants`.
- **The server's state read from a chain.** Logic of the server that derives state from a tenant's chain records (the rollback check, which reads a tenant's chain as native, and anything that rebuilds state from records) must start at `v2_from_seq` of an imported chain; it was not read, and comes with the import command.
- **`store import`, backup and compact** were not run beyond the existing tests.
- **The reviewer compiled nothing and ran no test**, in any reading.
- **The signed verify before a prune.** The manual prune routes, the default tenant's and a tenant's alike, run no signed verify before they prune, and the automatic prune verifies the default chain only (`verify_retained_through`). This was so before this pass, and is tracked as a change of its own; the check of the imported section (SR-251, SR-264) is the only signature check a tenant's prune makes of it.
- **Several nodes.** A chain's trust and its signer are kept by each handle. The refusals of SR-260 hold for the handle that is given the keys; each node of a Postgres deployment is given its own.
- **The Postgres start-up comparison** checks the guard functions' source, not the triggers' type (`tgtype`: their timing and events) nor the tables' checks: a schema owner who changes a trigger's events or drops a `CHECK` is not refused at open.
- **`kid` collisions.** The store refuses an import signed by a key the chain trusts for its own rows or signs with (SR-252). A source key that is another tenant's or the store's own is refused when it is given to the chain (`chain_check_kids`, once own keys are required) and, earlier, by the import command (`key_shared`, design 4.2); the store cannot take its own default chain into one of its tenants for that reason.
- **The signers** were read only in part: how the chain engine's signer picks its targets on an imported chain was read where it calls `signed_floor`, not through every path.
- **Later steps.** The import marker, `tenant_import_unrecorded`, the export's version 3 header and the SDK verifiers come later, so a forged SQLite section past dropped triggers (SR-244) is not detected yet.
- **The memory store** keeps no imported chain.
- **A source's key taken by the store itself.** While own keys are not required, a tenant's chain with none uses the store's signer. If the operator makes a key that the chain holds as a source's key the store's signer, the chain's own rows are signed by a key that vouches for version 1 only, so its checkpoints count for nothing until the signer is changed. Only the operator can do this. Once own keys are required, the store refuses such a key (`chain_check_kids`).
- **Key changes now read the store.** `chain_set_signer` and `chain_apply_trust` read the keys of the imported section under the lock that holds a chain's keys still, so a keys reload fails while the store cannot be reached (fail closed), and `chain_import` holds that lock for its whole write, so key changes of every tenant wait behind a large import. The server's callers of the three were not read for the locks they hold.
- **A prune by the runtime role.** Whether the Postgres runtime role can drive the prune that removes the imported section's checkpoints, and with them the keys read for SR-260, was not checked.
