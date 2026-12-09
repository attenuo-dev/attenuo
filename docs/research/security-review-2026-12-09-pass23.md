# Security review, pass 23

- Date: 2026-12-09
- Branch: `feat/tenancy-record-v2` (base: `d65fbdcc` on main, for the review and the fixes)
- Related: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) sections 7 and 10, [tenancy design](../design/tenancy-enable-and-import.md) section 3.2, [threat model](../spec/threat-model.md)

## Scope and method

Record format 2 and schema 18, which turning tenancy on will build on. Tenancy still cannot be turned on. The change:

- the two new optional members of a decision record, `tenancy` and `access`, and the record format they raise (`crates/attenuo-core/src/decision.rs`);
- the gate every append goes through (`check_format_gate`, the chain engine's `format_gate`, the memory store);
- `min_reader_version` on SQLite, and the check at every open of a file: the audit log, `attenuo audit backup`, `attenuo audit compact`, `attenuo audit single-writer` and the import's source;
- the triggers of SQLite migration 18 and the Postgres `audit_meta_guard` of version 18;
- `tenant_names` on both stores, with its Postgres grants and the start-up privilege check;
- what `attenuo store import` now does with the new `audit_meta` keys;
- `TenantId::platform`.

The question for each part: can a record of format 2 reach a store that a build reading only format 1 may open, and can anyone without the schema owner's role write, change or remove a tenancy marker? The attackers are the runtime role on Postgres (it holds the server's grants), a process that writes the SQLite file through SQL but does not drop triggers, and a source file handed to `store import`.

Each guard was checked by removing or weakening it and seeing a named test fail (the list is at the end).

## Summary

| Severity | Found | Fixed (here) | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 |
| Low | 1 | 1 (SR-168) | 0 | 0 |
| Info | 4 | 1 (SR-169) | 0 | 3 (SR-170 to SR-172) |
| **Total** | **5** | **2** | **0** | **3** |

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-168 | Low | `sqlite::single_writer_latch` | `attenuo audit single-writer` read and wrote a file without checking its `min_reader_version` | Fixed: the check runs in its transaction, before anything is read |
| SR-169 | Info | SQLite migration 18 | `INSERT OR REPLACE` removes a row without running a delete trigger | Fixed: the insert trigger refuses a key that is already there |
| SR-170 | Info | SQLite migration 18 | Whoever can write the file can drop the triggers | Accepted: SQLite has no roles |
| SR-171 | Info | Postgres `tenant_names` | The owner can rename a row; the runtime role cannot | Accepted |
| SR-172 | Info | `store import` | Copying a higher `min_reader_version` to the target cannot run yet, so no test reaches it | Accepted until the reader version is raised |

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

### SR-170: the SQLite triggers can be dropped (Info, accepted)

SQLite has no roles: any process that can write the file can run `DROP TRIGGER`, then change a marker or lower `min_reader_version`. The triggers stop the server's own statements, and anyone who does not drop them, from doing this by mistake. They do not stop a deliberate edit. A lowered `min_reader_version` lets an older build open a file holding records it cannot read. A changed marker is caught later, by the checks of the markers against the chains, which come with turning tenancy on. The code says so where the triggers are made.

### SR-171: the Postgres owner can rename a `tenant_names` row (Info, accepted)

On SQLite, `tenant_names_no_rename` refuses an update of `tenant`. On Postgres the table has only the delete and truncate guards that the design asks for. The runtime role holds `UPDATE` on `state`, `changed_at` and `record_id` only, so it cannot rename a row (`the_runtime_role_keeps_the_tenant_names`), and the primary key refuses a second row of a name. The schema owner could rename one, as it can change any table it owns. Accepted: the owner is trusted with the schema.

### SR-172: the import's copy of a higher reader version cannot run yet (Info, accepted)

`store import` raises the target's `min_reader_version` to the source's when the source's is higher, and its check after the copy compares them. A source whose value is above the build's reader version is refused (`unknown_schema`, tested), and the target starts at 1, so today both are always 1. Removing the raise is a mutation that no test catches, because the case cannot occur. The check after the copy would still catch a target that ended up different. The test comes with the change that raises the shipped reader version, when a source at 2 can be imported.

## Tried and held

- **The runtime role and the markers (Postgres).** As `attenuo_runtime`: an insert of `tenancy` or `tenant_import:acme` is refused, and so is the same insert with `ON CONFLICT DO UPDATE`. An update of either marker, or a rename, is refused, and so is a rename of another key into a marker. A delete is refused (the role has no `DELETE` on `audit_meta`). The owner writes a marker once and then cannot change, rename or delete it, `ON CONFLICT DO UPDATE` included. `the_runtime_role_cannot_bend_the_markers_or_the_cursors` still holds for `min_reader_version`: only the owner raises it.
- **The gate's read.** The gate reads `min_reader_version` in the same transaction as the append, on both stores, before the head is read. The value only grows, so a concurrent change can only let more through later, never less now. Only a batch that holds a record of format 2 reads it, so ordinary appends cost nothing more. A format 2 record anywhere in a batch refuses the whole batch before anything is written, with the records handed back.
- **Nothing raises the value in shipped code.** `READER_VERSION` is 1 on both stores. `PostgresLeaseStore::activate_format` refuses any value above it. `TENANCY_READER_VERSION` (2) exists only under the `testing` feature, and a source scan fails if shipped code names it, or names `TenantId::platform`, outside where they are defined.
- **Old records keep their bytes.** A record with neither member serializes as before, so its entry hash is unchanged (`a_record_without_the_format_2_members_keeps_its_bytes`, `format_2_members_keep_existing_hashes_when_absent`). The golden logs verify byte for byte. An unknown `tenancy.step` does not decode.
- **Every open path.** Opening the log, `backup`, `compact`, the import's source and the latch command all refuse a file whose value is above 1, missing, or not a decimal integer, and none of them writes anything first.
- **Import.** A source with the `tenancy` marker is refused with `tenancy_enabled`, also when it holds tenants' rows too (the marker is the reason given). A source with a `tenant_import:` marker, or a row in `tenant_names`, is refused with `tenant_chains`. A source with a missing or malformed value is refused.
- **Migration.** Migration 18 rewrites no row on either store (`migration_18_rewrites_no_row` on SQLite counts WAL frames; `migration_18_adds_the_tenant_names_and_rewrites_no_table` reads `pg_relation_filenode` before and after on Postgres). Both migration lists hold the same versions.

## Mutations

Each was applied by hand, the named test was seen to fail, and the change was reverted.

| Mutation | Test that failed |
|---|---|
| The gate removed from the chain engine's append | `audit_v2_member_refused_below_reader_version_2` (conformance, SQLite runs); `a_v2_record_appends_once_the_owner_raises_the_reader_version` (Postgres) |
| `check_format_gate` never refuses | `audit_v2_member_refused_below_reader_version_2` (every backend) |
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

## Not covered

- Writing records of format 2, raising `min_reader_version`, and the checks of the markers against the chains: these come with turning tenancy on.
- What `tenant_names` holds and who writes it: no code writes it yet.
- The memory store has no `min_reader_version` to raise. It refuses every record of format 2.
