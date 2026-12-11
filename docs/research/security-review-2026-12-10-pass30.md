# Security review, pass 30

- Date: 2026-12-10
- Branch: `feat/tenancy-store-import` (read at `1f5f9205`, fixed on top of it; read again at `4a688636`, after main `5900e185` (0.3.0) was merged in, fixed on top of it)
- Related: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) sections 6 and 7, [ADR-0037](../decisions/0037-postgres-and-high-availability.md), [enabling tenancy and importing tenants](../design/tenancy-enable-and-import.md) (section 4.3), [CLI reference](../reference/cli.md#store-import), [moving from SQLite to Postgres](../guides/migrate-sqlite-to-postgres.md), [threat model](../spec/threat-model.md)

## Scope and method

What `attenuo store import` does with a SQLite store that tenancy was turned on for: the checks of the file (`sqlite/import_source.rs`), the verify of each chain other than the default under its own keys and the copy of those chains and the tenancy markers to Postgres (`postgres/import.rs`, `postgres/import/chains.rs`), the keys directory (`--jwks-dir`), and what the CLI prints (`store_cmd.rs`). This release still refuses such a file: its build reads the first record format only and answers `unknown_schema`. Only a build that reads the tenancy records, which the tests stand in for, reaches the code read here.

The source file is taken as hostile: anyone who can write it may have changed any row, dropped any constraint or trigger, or made it by hand. The question each reading asked is whether the import either moves the store whole and verifiable or refuses with a specific code and writes nothing.

The review read the branch twice from git objects only. It built nothing, ran nothing and executed no SQL. Each finding was then checked against the code before it was fixed. The fixes, their tests and the mutations below were built and run on this branch, on a real Postgres primary with a streaming standby.

The questions asked:

1. Does "verified under its own keys" mean signed, or only hash-chained?
2. Does the tenancy state judged from the file rest on rows a signature covers?
3. Does every value Postgres refuses get refused before anything is written, with a code, rather than mid-copy?
4. Is every row of a chain either verified and copied, or refused? Is a tenant compared by its bytes?
5. Is every value the import reads bounded before it is read whole?

The first reading found SR-340 to SR-345, asked for guards it found unpinned to be pinned, and found two of them to be findings of their own (SR-346, SR-347). The second reading confirmed those fixes closed and found SR-348 to SR-352: what was left of the value cap (SR-348, which corrects SR-345), a refusal that came out as a generic failure (SR-349), two checks without a test (SR-350), the source guard's templates (SR-351) and the docs' account of the signature rule (SR-352). Each was checked in the code first, and each held.

## Summary

| Severity | Found | Fixed (here) | Fixed in part | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 (SR-340) | 0 | 0 | 0 |
| Low | 4 | 4 (SR-341, SR-342, SR-343, SR-348) | 0 | 0 | 0 |
| Info | 8 | 7 (SR-344 to SR-347, SR-349, SR-350, SR-352) | 1 (SR-351) | 0 | 0 |
| **Total** | **13** | **12** | **1** | **0** | **0** |

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-340 | Medium | `chains::verify` | A chain with no signed checkpoint passed as verified under its keys, and the tenancy state could rest on records nothing signed | Fixed: `chain_unsigned` and `tenancy_records_unsigned`, and the unsigned tail reported per chain |
| SR-341 | Low | `prescan` | Values Postgres refuses in the tenant tables failed mid-copy, not as a coded refusal | Fixed: refused with `bad_value` before anything is written |
| SR-342 | Low | `check_chains` | The check that every row is of a listed chain took the file's collation | Fixed: compared by bytes, and each table's rows counted against the copy |
| SR-343 | Low | `read_chain` | Rows of a chain at or below its floor were neither verified, copied nor refused, while the tenancy judge read them | Fixed: refused |
| SR-344 | Info | the copy | The tenant anchor trigger was turned off for every chain | Fixed: only for a chain with anchors of its own |
| SR-345 | Info | `Source` | The 16 MiB value cap did not cover the tenancy marker or the rows the tenancy judge reads | Fixed (completed by SR-348) |
| SR-346 | Info | `table_sql` | A digest reader of the tenant checkpoints and anchors could be made at run time, outside the one reader of those tables | Fixed: none can be made |
| SR-347 | Info | docs, `store_cmd.rs` | The docs gave the wrong code for rows with no `chain_meta` row, and a comment the wrong exit code | Fixed |
| SR-348 | Low | `check_chains` | Two queries read tenants back before any cap, so one value could be read whole up to SQLite's own limit | Fixed: the tenants are capped first |
| SR-349 | Info | `read_chain` | A seq that is not an integer, at or below a chain's floor, failed as a read error | Fixed: refused with `bad_value` |
| SR-350 | Info | tests, `chains::verify` | The cap on the default chain's rows and the platform record's signature rule had no test; one clause of the rule was dead | Fixed: both pinned, the dead clause gone |
| SR-351 | Info | `tests/tenant_sql.rs` | Two statements were let past the source guard by a bare template | Fixed in part: one now names what it does; the other is a count only |
| SR-352 | Info | docs | The docs said the tenancy records must be covered by a checkpoint or anchor, which is not exact | Fixed |

## Findings

### SR-340: a chain with no signed checkpoint passed as verified (Medium, fixed)

- **What it was.** Checked in the code: the signed verify of a chain (`verify_with_checkpoints_in`) passes with no checkpoint at all, on the hash chain alone, which anyone who can write the file can make. `chains::verify` took such a chain; its key file only had to exist. The CLI printed the chain as verified under its keys, with no warning, where the default chain's line warns for the same case. The tenancy state took the same route: a platform chain's first record (`P1`), the default chain's record (`E`) in its unsigned tail and the marker were judged enabled with no signature over any of them.
- **What already held.** A SQLite server start judges the tenancy state from the rows alone, and its first leader signs whatever unsigned rows it finds. The default chain's import copies a wholly unsigned log with a `warning:`. Neither refuses.
- **Fix.** For the chains other than the default the import is stricter than both. A chain that keeps rows and no signed checkpoint is refused (`chain_unsigned`). `P1` must be at or below its chain's newest checkpoint, and `E` at or below the default chain's newest checkpoint or its newest anchor's boundary (`tenancy_records_unsigned`; SR-352 says what the second case means). Entries after a chain's newest checkpoint are copied, as the default chain's are, and each chain's report gives its unsigned tail, with a `warning:` line per chain in the CLI.
- **Tests.** `a_chain_or_tenancy_record_no_signature_covers_is_refused` (a platform chain with no checkpoint; `E` past the default chain's newest checkpoint; `P1` signed by nothing but a checkpoint at seq 0, since SR-350; an unsigned tail copied and reported); `an_import_with_an_unsigned_tail_warns` (the CLI line and warning).

### SR-341: values Postgres refuses failed mid-copy (Low, fixed)

- **What it was.** A file whose tables were made without SQLite's own constraints could hold a name whose state is neither `served` nor `retired`, two `chain_meta` rows of one tenant, or an imported anchor whose prune record is not past its boundary. Postgres refused each in the copy, so the import stopped as unfinished with its `pending` marker written, not as a refusal that wrote nothing.
- **Fix.** Every `CHECK`, primary key and unique key of the tenant tables of schemas 19 and 20 was gone through. The ones not already held by a typed read or another rule are now checked before anything is written and refused with `bad_value`: two rows of one key, for every key, compared by bytes; a name's state; an imported anchor whose prune record is not past its boundary or that does not name the anchor before it.
- **Tests.** `the_chain_rows_are_checked_before_anything_is_written` (`name-state`, `meta-twice`, `checkpoint-twice`, `prune-below`, `unlinked`).

### SR-342: the chain check took the file's collation (Low, fixed)

- **What it was.** The check that every row is of a chain `chain_meta` lists compared `m.tenant = t.tenant`, which takes the left column's collation. A file that declares `chain_meta.tenant` with `NOCASE` and keeps rows under `ACME` beside the chain `acme` passed, and those rows were left out of the copy without a word.
- **Fix.** The check and every read of one chain compare `COLLATE BINARY`. The copy also counts each tenant table's rows and refuses when the rows it takes differ.
- **Tests.** `the_chain_rows_are_checked_before_anything_is_written` (`nocase`).

### SR-343: rows at or below a chain's floor (Low, fixed)

- **What it was.** A chain's verify starts at its newest anchor's boundary and its copy takes nothing below it, so a row at or below that floor (a row at seq 0 included, or a row left under an anchor) and a checkpoint below it were neither verified, copied nor refused. The tenancy judge reads the platform chain's rows wherever they are, so the state could rest on rows nothing verified.
- **Fix.** Such a row or checkpoint is refused with `bad_value`, with what to do: start the server on the file until its prunes are done, stop it, then import. The comparison of the tenancy state judged from the copy with the source's can then no longer differ: the digests hold every tenant row the judge reads. It is kept as defence in depth, and the design says so.
- **Tests.** `the_chain_rows_are_checked_before_anything_is_written` (`below-floor`, `checkpoint-below`, `seq-zero`).

### SR-344: the tenant anchor trigger turned off for every chain (Info, fixed)

- **What it was.** The insert trigger of `tenant_audit_anchors` was turned off around the copy of every chain's anchors, the anchors of an imported part included, which go in through the trigger's owner branch.
- **Fix.** It is turned off only for a chain that has anchors of its own, only for that insert, and checked on again right after.
- **Tests.** `an_enabled_store_moves_to_postgres_chain_by_chain` (the steps the copy takes, and every trigger on at the end).

### SR-345: the value cap did not cover the marker or the judge's reads (Info, fixed)

- **What it was.** The import refuses a value over 16 MiB as it reads a row for the copy. The `tenancy` marker and the rows the tenancy judge reads (`audit`, `tenant_audit`) were read whole before that.
- **Fix.** The keys and values of `audit_meta` are measured by SQLite before they are read, and so are the values of `audit` and `tenant_audit` before the judge runs. The module doc says so. SR-348 found two reads this left out.
- **Tests.** `the_chain_rows_are_checked_before_anything_is_written` (`huge-marker`, `huge-row`; `huge-default-row` since SR-350).

### SR-346: a digest reader of the tenant checkpoints and anchors (Info, fixed)

- **What it was.** Only `trust.rs` may read the tenant checkpoint and anchor tables, which a source scan holds to. The import's digest built its reader of each table at run time (`table_sql`), so a digest of those two tables would have read them outside `trust.rs`, where the scan of literals cannot see it.
- **Fix.** The builder is split into the insert and the reader. The reader is none for those two tables, and a digest of them is an error. The check after the copy reads them back through `trust.rs`, as the default chain's are.
- **Tests.** `the_tenant_checkpoints_and_anchors_have_no_digest_reader` (unit).

### SR-347: the docs' code for rows with no listed chain, and an exit code (Info, fixed)

- **What it was.** The CLI reference and the upgrading guide gave `tenant_rows_without_tenancy` for chain rows with no `chain_meta` row; the check of SR-342 answers `bad_value` first. The comment of the CLI's refusal said exit 1; it exits 2.
- **Fix.** Both corrected: `tenant_rows_without_tenancy` is for a `chain_meta` row, an export cursor or a name with no tenancy marker.

### SR-348: tenants read back before any cap (Low, fixed)

- **What it was.** Two queries of the chain check return tenants: the check that every row is of a listed chain (it returns the first that is not), and the check of the names the export cursors and names may hold. They ran before any cap, so a single tenant could be read whole up to SQLite's own limit on a value, far past 16 MiB.
- **Fix.** The `tenant` of each tenant table is measured by SQLite before those checks, with the same rule and code as any value: `bad_value`.
- **Tests.** `the_chain_rows_are_checked_before_anything_is_written` (`huge-tenant-<table>`, for each of the five tenant tables).

### SR-349: a seq that is not an integer at or below the floor (Info, fixed)

- **What it was.** The query for rows at or below a chain's floor (SR-343) read the seq it found as an integer. A file may hold a real number there (2.5), and SQLite compares it with the floor, so the query found it and then failed to read it: the import stopped with a read error, not a refusal. Nothing was written either way.
- **Fix.** The seq is read as text, and the row is refused with `bad_value` as any other row there.
- **Tests.** `the_chain_rows_are_checked_before_anything_is_written` (`below-floor-real`).

### SR-350: two checks without a test, and a dead clause (Info, fixed)

- **What it was.** No test reached the cap on the default chain's rows before the judge reads them (SR-345), nor the rule that `P1` is signed (SR-340): the fixes of the first reading had a test for `tenant_audit` and for `E` only. The rule for `P1` also took the platform chain's floor as covering it, which cannot happen: the judge holds `P1` at seq 1, and a row at or below a floor is refused (SR-343), so a chain that reaches the rule has no anchor.
- **Fix.** Both are pinned. The floor is gone from the rule for `P1`: only a checkpoint covers it, and short of one at seq 1 or later the chain's newest is at seq 0, signing only its genesis.
- **Tests.** `the_chain_rows_are_checked_before_anything_is_written` (`huge-default-row`); `a_chain_or_tenancy_record_no_signature_covers_is_refused` (`p1-unsigned`: the platform chain's checkpoints replaced by one signed at seq 0).

### SR-351: bare templates let past the source guard (Info, fixed in part)

- **What it was.** The source guard (`tests/tenant_sql.rs`) lets a statement that names a tenant table without `tenant` pass only when it is listed with its reason. Two entries were bare templates: `SELECT EXISTS (SELECT 1 FROM {} WHERE {})` and `SELECT count(*) FROM {}`. The first could hold any filter, so it said little of what the statement reads.
- **Fix, in part.** The size check is now one statement per column, `SELECT EXISTS (SELECT 1 FROM {} WHERE length(CAST({} AS BLOB)) > ?1)`, and the guard lists that text: a statement let past it can only test a column's size. The count is left as it is: it returns a number, and what it fills in is a table name only, so no narrower text says more. The size check now scans a table once per column it measures, not once in all; it runs once per import.

### SR-352: the signature rule as the docs put it (Info, fixed)

- **What it was.** The docs said a record that turned tenancy on must be covered by "a checkpoint or anchor of its chain", and the design that the state "rests on signatures". Neither was exact. `P1` has no anchor to be covered by (SR-350). An `E` at or below the default chain's newest anchor's boundary is a row the prune left under that anchor: like any row of the default chain there, it is neither verified nor copied. Two more cases were not said: a tenant's chain whose only checkpoint is at seq 0 passes, all its rows its unsigned tail, with a warning; and a file with the `tenancy` marker and nothing else (no `P1`, no chain) is judged `pending`, with no signature to check.
- **Fix.** The module doc of `chains.rs`, the design's as-built notes, the CLI reference, the upgrading guide, the migration guide and the CHANGELOG say each of these.

## Pinned checks

What the first reading asked to be pinned, and how:

- The keys directory's size cap and file rule: a key file over 1 MiB and a directory under a key file's name are refused (`the_keys_directory_holds_public_keys_of_chains_only`). A symbolic link is followed, since an orchestrator mounts secrets through links, and the CLI reference says so; a link to a directory or to nothing is refused.
- The tail and form checks of the chain rows: a tenant's entry timed three days ahead is refused as `tail_ahead` (`the_chain_rows_are_checked_before_anything_is_written`).
- The count of heads after the copy and a check on the number of markers: both removed, not pinned. The markers check could not fail. A head written by another session waits on the import's lock, and a head needs its `chain_meta` row, which the digest holds to the source's chains; a test plants a `chain_meta` row beside the copy instead.
- The chain check's way to the platform tenant: the function that makes it is private to the source, and `chains.rs` uses one that returns no tenant. The compiler holds this.
- The signed verify of each chain read back after the copy, and the tenancy state judged from the copy: kept as defence in depth. No test makes either differ while the table digests match.

## Not covered

- The second record format itself, and the build that reads it: the tests import as such a build through a test hook. What a shipped build of that format will do is not read here.
- The members of an import marker beyond `source_jwks`, and that it is a JSON object of at most 64 KiB: not checked until the command that writes it defines them.
- The insert triggers of the tenant tables on Postgres, beyond the anchor trigger's owner branch the copy goes through.
- `trust.rs`, beyond the reads of the tenant checkpoints and anchors the import makes through it.
- The review ran nothing and executed no SQL; every behaviour it reports was read from the code and then checked here by a test, as each finding says.

## Mutations

Each new check was broken in the smallest way and the named tests run; the change was undone after each. All ran on a real Postgres primary with a streaming standby.

The first reading's fixes:

| Rule broken | Test that failed |
|---|---|
| No `chain_unsigned` (SR-340) | `a_chain_or_tenancy_record_no_signature_covers_is_refused` |
| `E` not held to a signature | `a_chain_or_tenancy_record_no_signature_covers_is_refused` |
| `P1` not held to a signature | none at the time: survived. Pinned since SR-350; see the second table |
| No duplicate-key check (SR-341) | `the_chain_rows_are_checked_before_anything_is_written` |
| A name's state not checked | `the_chain_rows_are_checked_before_anything_is_written` |
| An imported anchor's prune record not checked | `the_chain_rows_are_checked_before_anything_is_written` |
| An imported anchor's link to the one before not checked | `the_chain_rows_are_checked_before_anything_is_written` |
| The chain check without `COLLATE BINARY` (SR-342) | `the_chain_rows_are_checked_before_anything_is_written` |
| The reads of one chain without `COLLATE BINARY` | none: survived. The chain check refuses any row under a tenant spelled otherwise first |
| No count of each table's rows against the copy | none: survived. The chain and floor checks leave no row the copy does not take |
| No check of rows at or below the floor (SR-343) | `the_chain_rows_are_checked_before_anything_is_written` |
| The anchor trigger turned off for every chain (SR-344) | `an_enabled_store_moves_to_postgres_chain_by_chain` |
| No cap on `audit_meta` (SR-345) | `the_chain_rows_are_checked_before_anything_is_written` |
| No cap before the judge | `the_chain_rows_are_checked_before_anything_is_written` |
| A digest reader made for the tenant checkpoints and anchors (SR-346) | `the_tenant_checkpoints_and_anchors_have_no_digest_reader` |
| No per-chain warning in the CLI | `an_import_with_an_unsigned_tail_warns` |
| A key file that is not a regular file taken | `the_keys_directory_holds_public_keys_of_chains_only` |
| No size cap on a key file | `the_keys_directory_holds_public_keys_of_chains_only` |
| No tail check on the chain rows | `the_chain_rows_are_checked_before_anything_is_written` |

Of the 19, 16 fail a named test and three survive, each for the reason given.

The second reading's fixes:

| Rule broken | Test that failed |
|---|---|
| No cap on the tenants before the chain checks (SR-348) | `the_chain_rows_are_checked_before_anything_is_written` |
| The cap on the tenants leaves out `tenant_names` | `the_chain_rows_are_checked_before_anything_is_written` |
| The cap on the tenants leaves out `tenant_export_cursors` | `the_chain_rows_are_checked_before_anything_is_written` |
| The cap on the tenants leaves out `tenant_checkpoints` | `the_chain_rows_are_checked_before_anything_is_written` |
| The size check measures only a table's first column (SR-351) | `the_chain_rows_are_checked_before_anything_is_written` |
| No cap on the default chain's rows before the judge (SR-350) | `the_chain_rows_are_checked_before_anything_is_written` |
| The seq at or below the floor read as an integer (SR-349) | `the_chain_rows_are_checked_before_anything_is_written` |
| `P1` not held to a checkpoint (SR-350) | `a_chain_or_tenancy_record_no_signature_covers_is_refused` |
| `P1` covered by the platform chain's floor again | none: equivalent. The clause is the dead one SR-350 removed: a chain that reaches the rule has a floor of 0 |

Of the 9, 8 fail a named test and one is equivalent.

## Not changed

- No schema change: this change adds none and neither migration list changed. It was read at schema 20; schema 21 (customer-held keys), merged in from main afterwards, is refused by the import (`encryption`) and is not part of this review.
- No new HTTP error code and no new route. The import's new refusal codes are the CLI's (`chain_unsigned`, `tenancy_records_unsigned`, and those the CLI reference lists); no HTTP route answers them.
- Tenancy is still refused at start, the shipped `READER_VERSION` is still 1, and a shipped build refuses every store with tenancy on (`unknown_schema`). Nothing changes for a store without tenancy.
