# Security review, pass 33

- Date: 2026-12-11
- Branch: `feat/tenancy-tenant-import` (read at `dec5326f` against its merge base `d25079a0`; fixed on top of main `a3b49f4e` merged in; read again at `513419a4`)
- Related: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) section 6, [enabling tenancy and importing tenants](../design/tenancy-enable-and-import.md) (section 4.2), [CLI reference](../reference/cli.md#tenant-import), [threat model](../spec/threat-model.md)

## Scope and method

`attenuo tenant import`, which this release still answers with `not_available`: the library that reads a stopped single-tenant server's SQLite file as hostile input and copies it into a store enabled for tenancy as a new tenant (`attenuo_audit::tenant_import`, `tenant_import::command`, `sqlite/tenant_import.rs`, `postgres/tenant_import.rs`), the import marker and the two `tenant.import` records, and what a server does with an imported tenant at a start (`install_chain_key_on`, `TenancyAtStart::complete_imports`, the keyring screen, `KeyLoadError::Import`). Also the change to `tenant_heads`, which now counts the platform chain's head.

The review read the branch once from git objects only. It built nothing, ran nothing and executed no SQL; what it says of Postgres comes from reading code and SQL. Each finding was then checked against the code before it was fixed. The fixes and their tests were built and run on this branch on a SQLite target; the Postgres target of the same tests runs in CI.

The questions asked:

1. Can an import write, read or take over a row of another tenant, or a name already used?
2. Can a hostile source get anything past the checks: a row the target refuses only half way, a cursor, a lease that is still live, text that reaches a terminal?
3. Can a source key sign or verify anything but the imported section?
4. Is the import all or nothing, and is a commit whose outcome is lost answered?
5. Is the CLI truly inert?
6. Is the `tenant_heads` change right?
7. Which rules would a mutation leave unseen?
8. Do the docs say what is built?

Nothing found is reachable in this build: the CLI arm only prints the refusal, and tenancy is still refused at start. The first reading recorded SR-378 to SR-386; its verdict was to fix first. The second reading checked the fixes against the first reading's findings, found them right, and recorded four more (SR-387 to SR-390), none of which blocks the merge; its verdict was to merge.

## Summary

| Severity | Found | Fixed (here) | Fixed in part | Open (before 13c-8) | Accepted |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 3 | 1 (SR-378) | 0 | 2 (SR-379, SR-380) | 0 |
| Low | 5 | 3 (SR-381, SR-382, SR-384) | 0 | 1 (SR-387) | 1 (SR-383) |
| Info | 5 | 0 | 0 | 2 (SR-388, SR-389) | 3 (SR-385, SR-386, SR-390) |
| **Total** | **13** | **4** | **0** | **5** | **4** |

The review rated SR-379 Medium now and High once tenancy is on; it is counted as Medium here. SR-380 is rated Medium (latent).

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-378 | Medium | `tenant_import::command` | An export cursor past the source's head was taken on a SQLite target, and refused only at the insert on Postgres | Fixed: refused before any write (`bad_value`, exit 2), all three positions |
| SR-379 | Medium | server, `tenant_import` | The `tenant.import` hold is made at a SQLite start only, and the documented reload flow leaves a tenant held for good | Open: a blocker of 13c-8, documented |
| SR-380 | Medium | `sqlite/migrations.rs`, start check | On SQLite the import marker authenticates nothing, so the start check does not stop a forged section | Open: a blocker of 13c-8, documented |
| SR-381 | Low | `tenant_import::command` | The live-lease cutoff was looser than now, and the design said the opposite | Fixed: the cutoff is now; a revocation must be a time |
| SR-382 | Low | `tenant_import::command` | Hostile text reached refusal details raw | Fixed: escaped and cut in the library |
| SR-383 | Low | `tenant_import::command`, `import_source` | `--max-rows` bounds rows, not memory, and not the signed tables | Accepted: an offline tool's denial of service; documented |
| SR-384 | Low | `tenant_import::command` | A copied row could name another tenant's lease | Fixed: every lease-naming column checked against the target's leases |
| SR-385 | Info | both targets | A duplicate key, or a value only a Postgres constraint refuses, is refused at the insert (exit 3), not before (exit 2) | Accepted: rolled back, documented |
| SR-386 | Info | `postgres/tenant_import.rs` | A Postgres dry run spends identity values | Accepted: documented |
| SR-387 | Low | `tenant_import::command` | A failure or an error carries database text that is not escaped or cut | Open: before the command is turned on |
| SR-388 | Info | `tenant_import::command` | `bounded()` escapes control characters only, not characters that change text direction | Open |
| SR-389 | Info | `cluster_status` | `tenant_keys_digest` counts every import hold as no keys, pending and mismatch included | Open: joined to SR-379 |
| SR-390 | Info | `tenant_import::command` | A `revoked_at` in the future is read as revoked | Accepted: the stores read it the same way |

## Findings

### SR-378: an export cursor past the source's head (Medium, fixed)

`digest_copied` called `row_check` with the head `u64::MAX`, so the rule of `store import` that refuses a cursor past the head never fired for `audit_export_cursors`. SQLite's `tenant_export_cursors` has no such check, so a cursor with `delivered_seq` past the head was copied as the tenant's: its sink would have skipped the tenant's first own records, the `tenant.import` record among them, and a prune would have deleted them unexported. Postgres refused it at the insert, exit 3. `last_sent_seq` and `inflight_through` were bounded on neither target. Now `digest_copied` passes the source's head, and `cursor_check` refuses any of the three positions past it with `bad_value` before anything is written, on both targets. Test: `an_export_cursor_past_the_sources_head_is_refused`.

### SR-379: the hold at a SQLite start only (Medium, open)

`complete_imports` runs only in the SQLite start, for tenants in the keyring whose keys load. A Postgres node, a takeover, a tenants reload and a keys reload give the source's keys and refuse a source key as the tenant's signer, but write no records and hold nothing. The store does not require the first own record of an imported chain to be its `tenant.import` record. So the flow the design documents (import, start, then add the tenant and its key by a tenants reload) serves the tenant with no records; its first record takes `v2_from_seq`, and the next start holds it for good with `tenant_import_mismatch`, since the chain is append-only. A keys reload re-reads the key files with no import check, so it appears to lift a hold made at start; that was not verified by a test. Not reachable while tenancy is refused at start. Must be built before 13c-8: the store refuses any first own record but the marker's `tenant.import` record (or `install_chain_key_on` holds), the completion runs at takeover and at both reloads, an `Import` hold survives reloads, and every version 1 chain and every marker is checked. The design's Known limits, the CLI reference and the threat model say so.

### SR-380: the SQLite marker authenticates nothing (Medium, open)

The trigger on `audit_meta` refuses a second insert of a `tenant_import:*` key only. A writer of the file, with every trigger in place, can plant a version 1 `chain_meta` row, rows, a checkpoint signed by a key of their own and a marker naming that key. `import_progress` then passes, `install_chain_key_on` trusts the planted key for the section, and `complete_import` has the platform key sign a `tenant.import` record for it. The threat model had named the start check as the open precondition for a forged section; it catches a section with no marker, not a forged one. Must be settled before 13c-8: bind the marker to something a writer of the file lacks (an operator's signature, or the source key ids in config), or state that a SQLite file's writer is trusted for this. The threat model now says so.

### SR-381: the live-lease cutoff (Low, fixed)

The cutoff was the later of now and the source's newest record time, and a lease counted as live only past it. A source whose head is timed up to five minutes ahead (which `future_record` allows) had leases and pending approvals that end in that window imported while still live by the target's clock. The design's "As built" note said such a lease counts as live, and a test pinned the loose side. The later time never tightened anything: a source with its clock set back is caught by now alone. The cutoff is now the target's now; `revoked_at` must be an RFC 3339 time, or the lease is `bad_record` instead of being read as revoked. No way was found to use such a lease, since source tokens do not verify at the tenant. Test: `a_source_with_a_clock_set_back_still_shows_its_live_lease`, which now refuses a lease that ends two minutes after now with a head four minutes ahead, and a revocation that is not a time.

### SR-382: hostile text in refusal details (Low, fixed)

`keys_missing` joined the source's `kid`s, up to 16 MiB each, unescaped; `uuid_collision` joined up to ten source ids raw; `source_unverified` printed the verify report and `bad_record` the decode error. Nothing prints these yet. Now `TenantImportError::refused`, which every refusal of the library goes through (the source reader's included), escapes every control character and cuts the detail at 2048 characters, and each value of the source is quoted and cut at 64 characters. Test: `a_refusal_detail_is_escaped_and_bounded`.

### SR-383: `--max-rows` and memory (Low, accepted)

`refuse_too_large` covers the copied tables and `audit`, not `checkpoints` or `audit_anchors`, and runs after `Source::open` has read every checkpoint and anchor and run `integrity_check`. The chain's entries and their ids are held in memory, and the collision check sends every id as one parameter. The 16 MiB cap on a value applies after SQLite has read it. The outcome is a denial of service of an offline tool run by an operator on a file they chose. Accepted and documented in the design's Known limits.

### SR-384: a row naming another tenant's lease (Low, fixed)

The collision check compared each copied table's key with the same table only. `leases.parent`, `approvals.lease`, `hop_limits.lease` and `budget_*.lease` could name a lease of another tenant; a `budget_counters` row has a global key, so one planted for another tenant's lease would collide with that tenant's first charge. Now every value of a column that names a lease is checked against the target's leases of any tenant (`uuid_collision`). Test: `a_uuid_collision_is_refused_and_nothing_is_written`, with a parent, an approval's lease and a charge's lease.

### SR-385: some refusals at the insert (Info, accepted)

A duplicate key in a copied table, and a value only a Postgres constraint refuses beyond those `row_check` knows, are refused by the target's insert: exit 3, rolled back, nothing kept, but not exit 2. Documented in the CLI reference, the changelog and the design.

### SR-386: a Postgres dry run spends identity values (Info, accepted)

A dry run inserts and rolls back, so the approvals' positions and the notices' ids it took are spent. Nothing reads meaning into a gap. Documented.

### SR-387: database text in failures and errors (Low, open)

Found in the second reading. `TenantImportError::Failed`, `Error` and `NotConfirmed` carry the text of a database error as it comes, not escaped and not cut: only `Refused` goes through `bounded()` (SR-382). A Postgres duplicate-key error's `DETAIL` may quote a value of the source, and a SQLite error may name something of the source's schema. Plausible: how the Postgres client renders a `DbError` into that text was not verified. Nothing prints it today. Before the command is turned on, the command or the library must bound these as it bounds a refusal. The design's Known limits say so.

### SR-388: characters that change text direction (Info, open)

Found in the second reading. `bounded()` escapes control characters only. A format character such as U+202E (right-to-left override) passes in the part of a detail that `shown()` does not wrap, for example a decode error. It cannot break a line or forge a log line, but it can make a detail read otherwise on a terminal. Open, to be settled with SR-387.

### SR-389: an import hold counted as no keys in the digest (Info, open, joined to SR-379)

Found in the second reading. `tenant_keys_digest` (`cluster_status.rs`) maps every `KeyLoadError::Import` code to no keys, `tenant_import_pending` and `tenant_import_mismatch` included, where the key files are fine. Harmless today, since the hold is made at a single-node SQLite start only. When the hold reaches Postgres (SR-379), a node that holds a tenant would report a digest that differs from the leader's for the same files. To be settled with SR-379.

### SR-390: a `revoked_at` in the future (Info, accepted)

Found in the second reading. `refuse_live` reads any `revoked_at` that is an RFC 3339 time as a revocation, also one after now, so a live lease with a revocation in the future is imported as history. Accepted: both stores read a lease as revoked when `revoked_at` is not null, whatever its time (`revoked_at IS NULL` in `sqlite/leases.rs` and the Postgres store), so the lease is revoked in the target as it was in the source, and no token of the source verifies at the tenant anyway.

## Pinned checks

What the review found unpinned, and what was done:

- The digest compare of the read back: `a_target_trigger_that_changes_a_copied_row_fails_the_read_back` (a trigger of the SQLite target changes a copied notice; the import fails with exit 3 and nothing is kept).
- `trusted_schema = OFF`: `Source::open` now reads the pragma back and fails if it is not off.
- `tenant_heads` with the platform chain: `the_heads_the_latch_remembers_hold_the_platform_chain`.
- A `tenant.import` record pruned with the rows after it reads as written: `an_import_record_pruned_with_later_rows_reads_as_written`.
- The cursor head (SR-378) and the cutoff (SR-381): their tests above.
- The server test `a_tenant_with_an_import_marker_is_held_until_both_import_records_exist` never observed a hold; it is renamed `a_start_writes_an_imported_tenants_import_records_and_serves_it`. The holds are observed by `an_imported_key_as_the_tenants_signer_is_refused` and `an_import_marker_that_differs_from_its_chain_holds_the_tenant`.

Left unpinned, as defence in depth: the verify compare of the read back, the seq check of the `tenant.import` append (redundant with the final `import_progress` read back; to be replaced by a conditional append with SR-379), and the Postgres trigger check.

## Mutations

Each fix's rule was broken by hand and its test run on a SQLite target; each mutation was killed.

| Mutation | Killed by |
|---|---|
| The cursor check of SR-378 dropped | `an_export_cursor_past_the_sources_head_is_refused` |
| The live-lease cutoff set five minutes after now | `a_source_with_a_clock_set_back_still_shows_its_live_lease` |
| Any `revoked_at` text read as a revocation | the same test |
| A refusal's detail left as given | `a_refusal_detail_is_escaped_and_bounded` |
| The lease-naming columns not checked | `a_uuid_collision_is_refused_and_nothing_is_written` |
| A pruned `tenant.import` record read as not written | `an_import_record_pruned_with_later_rows_reads_as_written` |
| The platform chain's head left out of `tenant_heads` | `the_heads_the_latch_remembers_hold_the_platform_chain` |
| The digest compare of the read back off | `a_target_trigger_that_changes_a_copied_row_fails_the_read_back` |

## Not covered

The review did not run Postgres, and did not verify that a keys reload lifts an `Import` hold (SR-379). The tests of the head timed ahead with a live lease, of a revocation that is not a time, of the rogue trigger and of the pruned `tenant.import` record run on a SQLite target only. On Postgres, the read-back digest compare, `verify_back` and the `audit_ready` check have no test that makes them fire. It did not check that every table of `OTHER_TENANT_TABLES` has a test case, nor the marker's read back after its insert on either target, nor the keyring screen's `tenant_key_shared` branch for another tenant's import.

## Docs

Fixed to say what is built: the `live_leases` and `too_large` rows of the design's table, a `bad_value` row, "every trigger is enabled" (SQLite compares the trigger set before and after the copy), "checks every value before anything is written" in the CLI reference and the changelog, the hold sentences of the design and the CLI reference, the read back's keys (the keys of `--jwks`, not marked), `--batch-rows` (taken, not used), and the threat model's open precondition (SR-380).
