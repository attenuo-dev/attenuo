# Security review, pass 23

- Date: 2026-12-09
- Branch: `feat/tenancy-record-v2` (base: `d65fbdcc` on main, for the review and the fixes)
- Related: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) sections 7 and 10, [tenancy design](../design/tenancy-enable-and-import.md) section 3.2, [threat model](../spec/threat-model.md)

## Scope and method

Record format 2 and schema 18, which turning tenancy on will build on. Tenancy still cannot be turned on. The change:

- the two new optional members of a decision record, `tenancy` and `access`, and the record format they raise (`crates/attenuo-core/src/decision.rs`);
- the gate every append goes through (`check_format_gate`, the chain engine's `format_gate`, the memory store);
- `min_reader_version` on SQLite, and its check at the opens of a file: the audit log, the lease store, `attenuo audit backup`, `attenuo audit compact`, `attenuo audit single-writer` and the import's source; and on Postgres at the open of the lease store and the audit log;
- the triggers of SQLite migration 18 and the Postgres guard functions of version 18 (`audit_meta_guard`, `audit_format_guard`, `tenant_names_guard`);
- `tenant_names` on both stores, with its Postgres grants, row-level security and the start-up checks;
- what `attenuo store import` now does with the new `audit_meta` keys;
- `TenantId::platform`.

The question for each part: can a record of format 2 reach a store that a build reading only format 1 may open, and can anyone without the schema owner's role write, change or remove a tenancy marker? The attackers are the runtime role on Postgres (it holds the server's grants), a process that writes the SQLite file through SQL but does not drop triggers, and a source file handed to `store import`.

Each guard was checked by removing or weakening it and seeing a named test fail (the list is at the end).

The pass was read twice. The first reading found SR-168 to SR-172 and fixed what it found. A second reader then went over the change with its own scripts and found that the fix of SR-169 had missed a path (SR-173), that the same path was open on four older tables (SR-174), and SR-175 to SR-183. All of these were fixed or accepted in schema 18 itself, which no release has shipped.

## Summary

| Severity | Found | Fixed (here) | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 (SR-173) | 0 | 0 |
| Low | 6 | 6 (SR-168, SR-174 to SR-178) | 0 | 0 |
| Info | 9 | 6 (SR-169, SR-171, SR-179 to SR-182) | 0 | 3 (SR-170, SR-172, SR-183) |
| **Total** | **16** | **13** | **0** | **3** |

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-168 | Low | `sqlite::single_writer_latch` | `attenuo audit single-writer` read and wrote a file without checking its `min_reader_version` | Fixed: the check runs in its transaction, before anything is read |
| SR-169 | Info | SQLite migration 18 | `INSERT OR REPLACE` removes a row without running a delete trigger | Fixed: the insert trigger refuses a key that is already there |
| SR-170 | Info | SQLite migration 18 | Whoever can write the file can drop the triggers | Accepted: SQLite has no roles |
| SR-171 | Info | Postgres `tenant_names` | The owner could rename a row; the runtime role could not | Fixed in the second reading: a trigger refuses a rename from anyone |
| SR-172 | Info | `store import` | Copying a higher `min_reader_version` to the target cannot run yet, so no test reaches it end to end | Accepted until the reader version is raised |
| SR-173 | Medium | SQLite migration 18 | A `REPLACE` that named the `rowid` of `min_reader_version` or a tenancy marker removed it past the triggers | Fixed: triggers refuse an insert at a guarded row's `rowid` and any change of `rowid` |
| SR-174 | Low | SQLite schema 14 tables | A `REPLACE` removed rows of `chain_meta`, `tenant_audit`, `tenant_checkpoints` and `tenant_audit_anchors` past their triggers | Fixed: insert triggers ignore or refuse the conflicting row |
| SR-175 | Low | `store import` | A source record of a format above the source's `min_reader_version` was copied | Fixed: the source scan refuses it (`bad_value`) |
| SR-176 | Low | both stores | The format gate was only in the server's code: raw SQL, and the pending records' insert on Postgres, passed it | Fixed: a trigger on `audit` and `tenant_audit`, and the gate in `insert_pending` |
| SR-177 | Low | Postgres `tenant_names` | Every transaction could read it, and the runtime role could serve a retired name again | Fixed: row-level security for the platform scope only, and a trigger that moves a name only from `served` to `retired` |
| SR-178 | Low | lease stores | The open of the SQLite and Postgres lease stores did not check `min_reader_version` | Fixed: both check it |
| SR-179 | Info | SQLite migration 18 | A blob key could stand next to the text key `tenancy` | Fixed: keys and tenant names must be text |
| SR-180 | Info | Postgres `audit_meta_guard` | `min_reader_version` of any length was accepted | Fixed: at most 9 digits, no leading zero |
| SR-181 | Info | `store import` | The raise of the target's `min_reader_version` and the check after the copy compared different values | Fixed: both use the higher of the source's and the target's |
| SR-182 | Info | Postgres start-up check | A guard function whose body was replaced passed the check | Fixed: the source of each guard of version 18 is compared with the migration's |
| SR-183 | Info | Postgres migration 18 | `store migrate` does not check for a running node of the older build, and the code gave a wrong reason for `compatible_from` | Accepted, and documented; the reason is corrected |

## Findings

### SR-168: the latch command did not check the reader version (Low, fixed)

- **What it was.** Every open of a SQLite file now refuses one whose `min_reader_version` is above the record format the build reads. `attenuo audit single-writer` opens the file with its own connection, not through the audit log, and did not make the check. It reads the latch marker and the chain's rows after the marker, and with `--ack` it writes an acknowledgement into `audit_meta`.
- **Effect.** An older build could acknowledge a latch on a file that a newer build had marked as holding records it cannot read. The next start of the older build would refuse the file anyway, so no record would be misread. But the acknowledgement names a head seq read by a build that does not understand every record. Low: no record is written, and the file stays refused.
- **Fix.** `single_writer_latch` calls `check_reader_version` in its write transaction, before it reads the marker.
- **Test.** `the_latch_command_refuses_a_file_for_a_newer_reader` (both `Show` and `Head`, and checks that nothing was written). Removing the call fails it.

### SR-169: `INSERT OR REPLACE` passes a delete trigger (Info, fixed)

- **What it was.** Found while writing the triggers. SQLite runs no delete trigger for the row that a `REPLACE` conflict removes, so a guard that refused only `DELETE` and `UPDATE` would let `INSERT OR REPLACE INTO audit_meta` overwrite a tenancy marker, or set `min_reader_version` back to 1.
- **Fix.** `audit_meta_markers_insert` runs before SQLite resolves the conflict. It refuses an insert of `tenancy`, `min_reader_version` or a `tenant_import:` key when that key is already there. `tenant_names_insert` does the same for a tenant name.
- **Tests.** `the_tenancy_marker_cannot_be_changed_or_deleted` covers `INSERT`, `INSERT OR REPLACE` and `REPLACE`. `min_reader_version_only_grows` and `tenant_names_rows_are_kept` cover the same for their rows. Removing the check fails the first two.
- **Incomplete.** This fix covered a conflict on the key only. The second reading found the path through the `rowid` (SR-173).

### SR-170: the SQLite triggers can be dropped (Info, accepted)

SQLite has no roles: any process that can write the file can run `DROP TRIGGER`, then change a marker or lower `min_reader_version`. The triggers stop the server's own statements, and anyone who does not drop them, from doing this by mistake. They do not stop a deliberate edit. A lowered `min_reader_version` lets an older build open a file holding records it cannot read. A changed marker is caught later, by the checks of the markers against the chains, which come with turning tenancy on. The code says so where the triggers are made.

### SR-171: the Postgres owner could rename a `tenant_names` row (Info, fixed)

On SQLite, `tenant_names_no_rename` refuses an update of `tenant`. On Postgres the table first had only the delete and truncate guards that the design asks for. The runtime role holds `UPDATE` on `state`, `changed_at` and `record_id` only, so it cannot rename a row, and the primary key refuses a second row of a name; the schema owner could rename one. The first reading accepted that. The second reading asked for the two stores to match where they can, so `tenant_names_guard` (SR-177) now refuses a rename from everyone, the owner included (`the_runtime_role_keeps_the_tenant_names`).

### SR-172: the import's copy of a higher reader version cannot run yet (Info, accepted)

`store import` raises the target's `min_reader_version` to the higher of the source's and the target's (SR-181), and its check after the copy compares the target with that value exactly. A source whose value is above the build's reader version is refused (`unknown_schema`, tested), and the target starts at 1, so today both are always 1. The unit test `the_copied_reader_version_is_the_higher_and_checked_exactly` checks the value and the comparison, but removing the raise itself is a mutation no test catches, because the case cannot occur end to end. The check after the copy would still catch a target that ended up different. The end-to-end test comes with the change that raises the shipped reader version, when a source at 2 can be imported.

### SR-173: a `REPLACE` through the `rowid` removed a guarded `audit_meta` row (Medium, fixed)

- **What it was.** `audit_meta` is a rowid table. `INSERT OR REPLACE INTO audit_meta (rowid, key, value) VALUES (<rowid of min_reader_version>, 'other', 'x')` names a key that is not guarded, so the insert trigger let it through, and the conflict on the `rowid` then removed the `min_reader_version` row with no delete trigger run. `UPDATE OR REPLACE audit_meta SET rowid = <rowid of tenancy> WHERE key = 'other'` did the same through an update. Either one removed `min_reader_version` or a tenancy marker, which is what the triggers exist to stop. The reviewer's script showed it on a file the build had migrated.
- **Effect.** A process that writes the file through SQL, without dropping a trigger, could remove `min_reader_version` (the next open then refuses the file, as a missing value is refused) or remove or replace a tenancy marker, with statements the triggers were meant to refuse. Medium: the triggers are the whole guard on SQLite against such statements, and they did not hold; the reader version check fails closed, so no older build misreads a record.
- **Fix.** `audit_meta_rowid_insert` refuses an insert whose `rowid` is that of a guarded row, and `audit_meta_rowid_update` refuses any update that changes a row's `rowid`. Both run before SQLite resolves the conflict. The `dpop_max_iat` upsert still works (it changes the value, not the `rowid`).
- **Tests.** `a_guarded_row_cannot_be_replaced_through_its_rowid` runs each statement (`INSERT OR REPLACE` with an explicit `rowid` onto `min_reader_version` and onto `tenancy`, `REPLACE`, `UPDATE OR REPLACE ... SET rowid`, a plain `UPDATE ... SET rowid` of an unguarded row) and checks that every guarded row is kept, and that the `dpop_max_iat` upsert still changes its value.

### SR-174: a `REPLACE` removed rows of the tenants' chain tables on SQLite (Low, fixed)

- **What it was.** The second reading checked every SQLite table with guard triggers for the same path. Four tables of schema 14 had it: `chain_meta` (a `REPLACE` of a tenant's row could swap its genesis), `tenant_checkpoints` (a `REPLACE` on `(tenant, seq)` could swap a signature), `tenant_audit` (a `REPLACE` on the unique `(tenant, entry_hash)` deleted the older row) and `tenant_audit_anchors` (a `REPLACE` on the unique `prune_seq` deleted an anchor). Their update and delete triggers did not run for the rows the conflict removed.
- **Effect.** Low: no server writes these tables yet, since tenancy cannot be turned on, and the chain verification reports a chain whose rows were replaced. The path was open since schema 14.
- **Fix.** In migration 18: `chain_meta_once` and `tenant_checkpoints_once` ignore an insert of a row already there (`RAISE(IGNORE)`, what the store's own `INSERT OR IGNORE` does), and `tenant_audit_entry_hash_once` and `tenant_audit_anchors_prune_once` refuse an insert that repeats an entry hash or a prune record of its tenant.
- **Tests.** `the_tenant_chain_rows_cannot_be_replaced` runs `INSERT OR REPLACE` and `REPLACE` on each table and checks that every row is kept.
- **Every guarded SQLite table, after the fix.** `audit_meta` (rowid table): key, `rowid` and rename paths refused (SR-169, SR-173). `tenant_names` (`WITHOUT ROWID`): its insert trigger already refused a second row of a name; its key is now text only. `chain_meta`, `tenant_checkpoints`, `tenant_audit`, `tenant_audit_anchors`: fixed here. `run_spans`: every column is in its key, so a `REPLACE` only writes the same row again; not changed. The default chain's `audit`, `checkpoints` and `audit_anchors` have no guard triggers on SQLite at all, by design since they were made (a SQLite writer is trusted not to edit them; the chain and the signed checkpoints detect an edit). Not changed.

### SR-175: `store import` copied a record of a format its source does not allow (Low, fixed)

- **What it was.** The import refused a source whose `min_reader_version` is above what the build reads, but did not check the records themselves. A source at 1 holding a record of format 2, written past the gate by SQL, was copied to the target.
- **Effect.** Low: the target would then hold a record that its own `min_reader_version` says no reader needs to understand. An older build could open it and misread that record.
- **Fix.** The import's scan of the source rows parses each audit record and refuses one whose format is above the source's `min_reader_version` (`bad_value`), before anything is written.
- **Test.** `a_source_this_build_cannot_read_is_refused` has the case.

### SR-176: the format gate was only in the server's code (Low, fixed)

- **What it was.** Every append path in the stores checked the record format, but the database did not. On Postgres the runtime role holds `INSERT` on `audit` and `tenant_audit`, so raw SQL as that role could add a record of format 2 while `min_reader_version` was 1. On Postgres the pending records' insert (`insert_pending`) did not call the gate either: a record of format 2 would become a pending row that the drain then refuses.
- **Effect.** Low: no server writes such a record yet, and a role that can insert audit rows can already write any record it likes; but the gate's promise, that a store at 1 holds no record of format 2, did not hold for it.
- **Fix.** Migration 18 adds a trigger on `audit` and `tenant_audit` on both stores (`audit_format_gate`, `tenant_audit_format_gate`) that refuses a row whose record has a `tenancy` or `access` member that is not null while `min_reader_version` is below 2 (an escaped key counts: SQLite's `json_type` and Postgres's `jsonb` both decode it). `insert_pending` calls `check_format_gate` before it writes the row.
- **Tests.** `the_database_refuses_a_format_2_record_below_reader_version_2` (Postgres, as the runtime role, both tables, escaped key included, and accepted once the owner raises the value), `the_file_refuses_a_format_2_record_below_reader_version_2` (SQLite), `a_format_2_pending_record_is_refused_before_its_row_is_written` (Postgres: `FormatGate`, no pending row, the revocation rolled back).

### SR-177: `tenant_names` on Postgres was open to every scope and to any state change (Low, fixed)

- **What it was.** The table had no row-level security, so a transaction of the runtime role in a tenant's scope read and wrote every tenant's name. The runtime role could also move a name from `retired` back to `served`, insert a name as `retired`, or change a retired row's time and record.
- **Effect.** Low: no code reads or writes the table yet. Once it does, a tenant's request path could see the names of other tenants, and a retired name could be served again without the owner.
- **Fix.** Row-level security, forced, with one policy (`platform_rows`, every command) that lets only a transaction in the platform scope read or write it; the start-up check of row-level security now covers it, as it covers the tenant tables. `tenant_names_guard`: nobody renames a row; a role that is not a member of the schema's owner inserts a name only as `served` and moves a row only from `served` to `retired`, and never changes a retired row. SQLite has no roles, so it refuses the rename but does not limit who moves a name between the two states.
- **Tests.** `the_tenant_names_are_the_platforms_alone` (a tenant's scope, no scope and an empty one see no row, change none and insert none; the platform scope reads and writes), `a_weakened_table_is_refused_at_open` (security not forced, turned off, the policy dropped or widened, a policy added), `the_runtime_role_keeps_the_tenant_names`. `every_tenant_table_is_checked` no longer lets the table by on its name.

### SR-178: the lease stores did not check `min_reader_version` at open (Low, fixed)

- **What it was.** `SqliteLeaseStore::open`, `open_with` and `from_connection` migrated the file and opened it without the check that the audit log's open makes; so did `PostgresLeaseStore::open`.
- **Effect.** Low: the server opens the audit log too, which refused, so a server did not start on such a store; a tool that opens only the lease store did.
- **Fix.** Both check it after their migration check.
- **Tests.** `refused_when_the_file_needs_a_newer_reader` (SQLite), `the_version_gates` (Postgres).

### SR-179: a blob key could stand next to a marker (Info, fixed)

SQLite keeps a blob as a blob in a `TEXT` column, and a blob is never equal to text, so `INSERT INTO audit_meta VALUES (CAST('tenancy' AS BLOB), ...)` made a second row that reads as `tenancy` once cast. The triggers now refuse a key that is not text, and the `tenant_names` check requires `typeof(tenant) = 'text'` (`keys_and_tenant_names_are_text`). An integer key is stored as text by the column's affinity, so it needs no rule.

### SR-180: `min_reader_version` of any length on Postgres (Info, fixed)

The Postgres guard accepted any string of digits not starting with 0, which a reader that parses a 32-bit value refuses (fail closed). It now takes `^[1-9][0-9]{0,8}$`, as SQLite does.

### SR-181: the import's raise and its check compared different values (Info, fixed)

The raise compared the source's value with the target's (`source > target`), and the check after the copy compared the target's with the source's (`!=`). With a target above the source, the check would have refused a good import. Both now use the higher of the two, and the check compares for that exact value (`the_copied_reader_version_is_the_higher_and_checked_exactly`).

### SR-182: a replaced guard function passed the start-up check (Info, fixed)

The start-up check lists the triggers of the schema and the function each calls, but not what the function does: a guard function replaced with `CREATE OR REPLACE FUNCTION` passed it. For the three functions of version 18 (`audit_meta_guard`, `audit_format_guard`, `tenant_names_guard`) it now compares `pg_proc.prosrc` with the source the migration made, and refuses a schema where one differs (`a_replaced_guard_function_is_refused_at_open`). The functions of older versions are not compared; only the schema's owner can replace one.

### SR-183: `store migrate` does not check for an older node (Info, accepted)

`compatible_from` is 18, so a node of version 17 refuses the schema at open and at a takeover. The code gave the reason as the guard functions, which hold for any build. The real reasons are that a version 17 build's trigger check would refuse the new triggers on `audit`, and that its lease store does not check `min_reader_version`; the comment says so now. `attenuo store migrate` itself does not check whether a node of the older build holds the lead, and migrates anyway; that node keeps serving until it restarts or loses the lead. The upgrade guide says so plainly and asks for every older node to be stopped first. Accepted: what such a node writes (records of format 1, `dpop_max_iat`) the new guards take, so the risk is the documented one of mixing builds.

## Tried and held

- **The runtime role and the markers (Postgres).** As `attenuo_runtime`: an insert of `tenancy` or `tenant_import:acme` is refused, and so is the same insert with `ON CONFLICT DO UPDATE`. An update of either marker, or a rename, is refused, and so is a rename of another key into a marker. A delete is refused (the role has no `DELETE` on `audit_meta`). The owner writes a marker once and then cannot change, rename or delete it, `ON CONFLICT DO UPDATE` included. `the_runtime_role_cannot_bend_the_markers_or_the_cursors` still holds for `min_reader_version`: only the owner raises it.
- **The gate's read.** The gate reads `min_reader_version` in the same transaction as the append, on both stores, before the head is read. The value only grows, so a concurrent change can only let more through later, never less now. Only a batch that holds a record of format 2 reads it, so ordinary appends cost nothing more. A format 2 record anywhere in a batch refuses the whole batch before anything is written, with the records handed back.
- **Nothing raises the value in shipped code.** `READER_VERSION` is 1 on both stores. `PostgresLeaseStore::activate_format` refuses any value above it. `TENANCY_READER_VERSION` (2) exists only under the `testing` feature, and a source scan fails if shipped code names it, or names `TenantId::platform` (called, or passed as a path) or `is_platform`, outside where they are defined.
- **Markers are matched exactly.** Every guard and every reader of the markers compares the key with `=` (`tenancy`, `min_reader_version`) or its first 14 characters with `tenant_import:` (`substr` on SQLite, `left` on Postgres), never with `LIKE`. A later reader must not use `LIKE 'tenant_import:%'`: `_` matches any character there, so `tenantXimport:` would count.
- **Old records keep their bytes.** A record with neither member serializes as before, so its entry hash is unchanged (`a_record_without_the_format_2_members_keeps_its_bytes`, `format_2_members_keep_existing_hashes_when_absent`). The golden logs verify byte for byte. An unknown `tenancy.step` does not decode.
- **The opens that are tested.** On SQLite, the open of the audit log and of the lease store, `backup`, `compact`, the import's source and the latch command refuse a file whose value is above 1, and none of them writes anything first; the audit log's open also refuses a missing or malformed value. On Postgres, the open of the lease store and of the audit log, `activate-format`, the import and a node's version check before it writes refuse a schema whose value is above 1. Other ways of opening a file (a hand-made connection in a test or a tool) are not covered.
- **Import.** A source with the `tenancy` marker is refused with `tenancy_enabled`, also when it holds tenants' rows too (the marker is the reason given). A source with a `tenant_import:` marker, or a row in `tenant_names`, is refused with `tenant_chains`. A source with a missing or malformed value is refused.
- **Migration.** Migration 18 rewrites no row on either store (`migration_18_rewrites_no_row` on SQLite counts WAL frames; `migration_18_adds_the_tenant_names_and_rewrites_no_table` reads `pg_relation_filenode` before and after on Postgres). Both migration lists hold the same versions.

## Mutations

Each was applied, the named test was seen to fail, and the change was reverted. The whole table was run again after the second reading's fixes; every row but the one marked none failed its tests.

| Mutation | Test that failed |
|---|---|
| The gate removed from the chain engine's append | `audit_v2_member_refused_below_reader_version_2` (conformance, SQLite runs); `a_v2_record_appends_once_the_owner_raises_the_reader_version` (Postgres) |
| `check_format_gate` never refuses | `audit_v2_member_refused_below_reader_version_2` (memory, SQLite and SQLite in memory, each on the default chain and a tenant's) |
| Only the first record of a batch is checked | `a_v2_member_is_refused_below_reader_version_2` (chain engine) |
| The gate reads 1 whatever the store says | `a_v2_member_is_refused_below_reader_version_2` (chain engine) |
| `format_version` ignores `access` | `the_format_2_members_round_trip_and_raise_the_format` |
| `tenancy` serialized when absent | `a_record_without_the_format_2_members_keeps_its_bytes` |
| `access` serialized when absent | `format_2_members_keep_existing_hashes_when_absent` |
| SQLite: the insert trigger accepts an existing key | `the_tenancy_marker_cannot_be_changed_or_deleted`, `min_reader_version_only_grows` |
| SQLite: a marker may be updated | `the_tenancy_marker_cannot_be_changed_or_deleted` |
| SQLite: a marker may be deleted | `the_tenancy_marker_cannot_be_changed_or_deleted` |
| SQLite: `min_reader_version` may go down | `min_reader_version_only_grows` |
| SQLite: `tenant_names` rows may be deleted | `tenant_names_rows_are_kept` |
| Postgres: the runtime role may insert `tenancy` | `the_runtime_role_cannot_write_or_change_the_tenancy_marker` |
| Postgres: the owner may update a marker | `the_runtime_role_cannot_write_or_change_the_tenancy_marker` |
| Postgres: the runtime role gets `UPDATE (tenant)` on `tenant_names` | `the_runtime_role_keeps_the_tenant_names` and five `privileges::` tests |
| Postgres: `tenant_names_no_delete` dropped | `the_runtime_role_keeps_the_tenant_names`, `migration_18_adds_the_tenant_names_and_rewrites_no_table` |
| The open of the log does not check the reader version | `refused_when_the_file_needs_a_newer_reader` |
| `backup` does not check it | `refused_when_the_file_needs_a_newer_reader` |
| `compact` does not check it | `refused_when_the_file_needs_a_newer_reader` |
| The latch command does not check it | `the_latch_command_refuses_a_file_for_a_newer_reader` |
| A missing `min_reader_version` reads as allowed | `a_newer_min_reader_version_is_refused` |
| Import: the `tenancy` check before the chain tables removed | `a_source_this_build_cannot_read_is_refused` |
| Import: a newer `min_reader_version` accepted | `a_source_this_build_cannot_read_is_refused` |
| Import: a `tenant_import:` marker accepted | `a_source_this_build_cannot_read_is_refused` |
| Shipped `READER_VERSION` set to 2 | `the_shipped_reader_version_is_one_until_the_config_is_accepted` |
| Server code names `TENANCY_READER_VERSION` | `the_shipped_reader_version_is_one_until_the_config_is_accepted` |
| Server code calls `TenantId::platform()` | `the_platform_tenant_is_named_only_where_it_is_defined` |
| Import: the raise of the target's `min_reader_version` removed | none (SR-172) |
| SQLite: the `rowid` insert guard of `audit_meta` off | `a_guarded_row_cannot_be_replaced_through_its_rowid` |
| SQLite: the `rowid` update guard of `audit_meta` off | `a_guarded_row_cannot_be_replaced_through_its_rowid` |
| SQLite: the update trigger without `NEW.key IN (...) OR` | `the_tenancy_marker_cannot_be_changed_or_deleted` |
| SQLite: a non-text key accepted | `keys_and_tenant_names_are_text` |
| SQLite: `typeof(tenant) = 'text'` dropped from the `tenant_names` check | `keys_and_tenant_names_are_text` |
| SQLite: the insert trigger's value check of `min_reader_version` off | `min_reader_version_is_inserted_only_as_a_version` |
| SQLite: "only grows" compared as text | `min_reader_version_only_grows` (9 to 10) |
| SQLite: `chain_meta_once`, `tenant_audit_entry_hash_once`, `tenant_checkpoints_once`, `tenant_audit_anchors_prune_once` off (each alone) | `the_tenant_chain_rows_cannot_be_replaced` |
| SQLite: the format gate trigger of `audit`, of `tenant_audit`, or its `access` test, off (each alone) | `the_file_refuses_a_format_2_record_below_reader_version_2` |
| SQLite: a tenant chain's transaction reads `min_reader_version` as 2 | `audit_v2_member_refused_below_reader_version_2` (SQLite and SQLite in memory, tenant runs), `refused_when_the_file_needs_a_newer_reader` |
| Postgres: a tenant chain's transaction reads `min_reader_version` as 2 | `a_v2_record_appends_once_the_owner_raises_the_reader_version` |
| Memory: the gate removed from `append` | `a_format_2_record_is_refused_on_every_chain`, `audit_v2_member_refused_below_reader_version_2` (memory) |
| Memory: the gate removed from `chain_append` | `a_format_2_record_is_refused_on_every_chain`, `audit_v2_member_refused_below_reader_version_2` (memory, tenant run) |
| SQLite: the lease store does not check the reader version | `refused_when_the_file_needs_a_newer_reader` |
| Postgres: the lease store does not check the reader version | `the_version_gates` |
| Postgres: `tenant_names_no_truncate` dropped alone | `the_runtime_role_keeps_the_tenant_names` (exact message) |
| Postgres: the state rule of `tenant_names_guard` off | `the_runtime_role_keeps_the_tenant_names` |
| Postgres: the rename check of `tenant_names_guard` off | `the_runtime_role_keeps_the_tenant_names` |
| Postgres: the `platform_rows` policy open to every scope | `the_tenant_names_are_the_platforms_alone`, `a_weakened_table_is_refused_at_open` |
| Postgres: the start-up check of the platform tables off | `a_weakened_table_is_refused_at_open` |
| Postgres: the guard bodies not compared | `a_replaced_guard_function_is_refused_at_open` |
| Postgres: `min_reader_version` of any length | `the_reader_version_is_a_short_decimal_integer` |
| Postgres: `audit_format_guard` never refuses | `the_database_refuses_a_format_2_record_below_reader_version_2` |
| Postgres: `insert_pending` without the gate | `a_format_2_pending_record_is_refused_before_its_row_is_written` |
| Import: the format check of source records removed | `a_source_this_build_cannot_read_is_refused` |
| Import: the check after the copy weakened from `!=` to `<` | `the_copied_reader_version_is_the_higher_and_checked_exactly` |
| Server code passes `TenantId::platform` as a path | `the_platform_tenant_is_named_only_where_it_is_defined` |

## Not covered

- Writing records of format 2, raising `min_reader_version`, and the checks of the markers against the chains: these come with turning tenancy on.
- What `tenant_names` holds and who writes it: no code writes it yet.
- The memory store has no `min_reader_version` to raise. It refuses every record of format 2, on the default chain and on a tenant's (`a_format_2_record_is_refused_on_every_chain`).
- SQLite's guard triggers can be dropped by whoever writes the file (SR-170), and the default chain's tables have none.
