# Security review, pass 27

- Date: 2026-12-10
- Branch: `feat/tenancy-enable-command` (read at `0af3955c`; fixed on top of main `d2d42d9f` merged in)
- Related: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) sections 6 and 7, [enabling tenancy and importing tenants](../design/tenancy-enable-and-import.md) (sections 3.1, 3.3, 3.4 and 3.13), [config reference](../reference/config.md#tenancyvaultplatform), [threat model](../spec/threat-model.md)

## Scope and method

What turning tenancy on writes to a store, which this release still refuses to do: the command `attenuo store enable-tenancy` in the audit crate (it answers `not_available` from the CLI), the marker and the state read back from the marker and the chains (`attenuo-audit` `enable` module, `sqlite/enable.rs`, `postgres/enable.rs`), the step that writes the platform chain's first record (`P1`) and the default chain's record that names it (`E`), and on the server the rules of a start and a takeover, the platform chain's signing key and its directory (`tenancy/platform.rs`, `tenancy/keys.rs`), and the full rollback check of the platform chain (`rollback.rs`, `takeover.rs`). Only a server started through the test seams reaches any of it; with `[tenancy]` absent nothing changes.

The review read the branch at `0af3955c` from git objects only: it built nothing and ran nothing. Each finding was then checked against the code before it was fixed. The fixes, their tests and the mutations below were built and run on this branch, on SQLite and on a real Postgres primary with a streaming standby.

The questions asked:

1. Can a node that started before the step finished ever lead, and does it judge the platform chain before it serves?
2. Is the platform key's file, and the directory that holds the only copy of it, durable and private?
3. Can a holder of the runtime database credential write a first record of the platform chain that the server takes for its own?
4. What happens when nodes do not share the platform key, or the key is rotated, or found in place, or the first record is pruned?
5. Does the Postgres command see a migration that held the lock as a whole, and does the marker say what the store held?

Ten findings came from the review (SR-X01 to SR-X10); four more were found while fixing them (SR-X11 to SR-X14). The ids are placeholders: the maintainer numbers them when the branch is merged.

## Summary

| Severity | Found | Fixed (here) | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 |
| Medium | 3 | 3 (SR-X01, SR-X02, SR-X03 in part) | 0 | 0 |
| Low | 6 | 6 (SR-X04 in part, SR-X05 to SR-X09) | 0 | 0 |
| Info | 5 | 1 (SR-X10) | 1 (SR-X13) | 3 (SR-X11, SR-X12, SR-X14) |
| **Total** | **14** | **10** | **1** | **3** |

The review rated SR-X02 and SR-X03 low to medium; they are counted as Medium here.

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-X01 | Medium | `FullCheck`, `tenancy::platform` | A standby started while the store was pending could never take over with a key file source | Fixed: the full check reads, checks and installs the key first |
| SR-X02 | Medium | `KeySource::make_platform` | The platform key's directory was not synced into its parent | Fixed |
| SR-X03 | Medium | `enable::judge`, `complete_enable` | The runtime role can write the platform chain's first record on a pending Postgres store, and it was taken on its content alone | Fixed in part: its form, subject and default head are checked; the limit is documented |
| SR-X04 | Low | platform key, HA | Nodes with their own key directories can make different keys, and one is then stuck on a mismatch | Fixed in part: documented, with the recovery; no key is removed automatically |
| SR-X05 | Low | `check_key`, `complete_enable` | A rotation between the two records stopped the step for good | Fixed |
| SR-X06 | Low | `check_key` | With the first record pruned, any platform key was taken | Fixed: refused |
| SR-X07 | Low | `make_platform` | A key found in place was taken up without a word | Fixed: taken up, with a log line naming its `kid` |
| SR-X08 | Low | platform key directory | The directory could be a symbolic link, someone else's, or open to others | Fixed: refused |
| SR-X09 | Low | `postgres::enable_tenancy` | The snapshot was taken before the migration lock | Fixed: the lock is taken on the session first |
| SR-X10 | Info | `TenancyMarker` | `reader_before` came from the build, not the store | Fixed |
| SR-X11 | Info | `takeover_step` | The takeover's own judgement of the platform chain finds nothing the full check before it does not | Accepted: kept as a second check |
| SR-X12 | Info | takeover | A standby that holds a platform key rotated after its start does not take over while the sink's newest checkpoint is signed with the new key | Accepted: it refuses as unjudged; a restart reads the key again |
| SR-X13 | Info | tenant keys | A tenant's key directory has no mode, owner or link rule | Proposed: the same rule as the platform key's |
| SR-X14 | Info | `load_missing_key` | At a reconnect the key is read on the lease thread | Accepted |

## Findings

### SR-X01: a standby started while the store was pending could never take over (Medium, fixed)

- **What it was.** Checked in the code: a node installs the platform key at its start only when the key is there (`before_signer`). A standby that started before the first leader made the key held none, and its takeover's full rollback check judged the platform chain with no key (`judge_platform` in `rollback.rs`) and answered unavailable, before `at_takeover` could read and install it. The reconnect gate runs the same check and failed the same way. Such a node could never lead.
- **Fix.** The full check takes a loader (`FullCheck::load_platform_key_with`), set by every server with tenancy on (`takeover::install_platform_key_load`). When a run finds no key on the platform chain, it first calls the loader, which reads the key, holds it to rules 5 to 7 as a start does (`tenancy::platform::load_missing_key`: the store's state, the key's `kid` against the first record, a key of another chain refused) and installs it; then the run judges the chain under it, at a takeover and at a reconnect alike. A key that cannot be read or is refused fails the run, as before. The full check itself is not weakened: a platform chain the database holds is never judged with no key.
- **Tests.** `a_standby_started_before_the_enable_finished_takes_over` (Postgres: the standby starts before the enable finishes, with the keys directory shared, then takes over; once directly, once after a reconnect that installs the key); `a_platform_key_read_for_a_node_started_while_pending_is_checked` (a wrong key is refused and not installed, the right one is).

### SR-X02: the platform key's directory was not synced (Medium, fixed)

- **What it was.** `make_platform` made `<keys>/platform/` and synced the key file and the directory that holds it, but not the parent's entry for the new directory. After a power loss the directory, and with it the only copy of a key the first record already names, could be gone.
- **Fix.** `make_platform_dir` makes the missing directories (each mode 0700) and syncs each new directory's entry into its parent, from the top down, before the key is written.
- **Tests.** `the_platform_key_directory_is_made_private_and_synced` (the parents synced, in order; nothing synced when nothing is made).

### SR-X03: a first record of the platform chain written by someone else (Medium, fixed in part)

- **What it was.** A test on a real Postgres server shows it: on a pending store, a session as the runtime role can append the platform chain's row at seq 1 (`a_first_record_the_runtime_role_plants_is_checked`). `judge` took such a record on its content: the marker's id and digest, the step, the tool and server, and the genesis. Its subject and its default head were not checked, so it could name any head.
- **Fix.** Both records must be in the form the server writes: also the decision, the reason, the arguments' digest and the marker's subject. `P1` must name a head the default chain holds: the store reads the default chain's row at that seq (`TenancyFacts::default_at_head`) and its hash must match, a head of 0 must be the genesis hash, and only a row pruned under an anchor is past checking. A `P1` that `complete_enable` did not write, found with `E` not written, must name the default chain's head as it is then; nothing writes the default chain between the two records. The server's own key check still requires `P1`'s `kid` to be one it holds for the platform chain.
- **The limit, documented.** Records are not signed one by one; a checkpoint signs a chain's head. Before a checkpoint covers `P1`, a `P1` that passes every check above is taken. It then says what the server's own `P1` would say, but for its time. Refusing every `P1` with no checkpoint unless this process wrote it would make the crash point "`P1` written, `E` not" a store that never starts, so that was not done. The `enable` module's text and the design notes say this.
- **Tests.** `the_platform_record_names_a_head_the_default_chain_holds`, `the_records_carry_the_markers_subject_and_form` (`enable/tests.rs`); the conformance cases `a_first_record_naming_another_head_is_refused` and `a_first_record_found_names_the_head_as_it_is` on SQLite, SQLite in memory and Postgres; `a_first_record_the_runtime_role_plants_is_checked` (Postgres, as the runtime role).

### SR-X04: nodes with their own key directories (Low, fixed in part)

- **What it was.** With a key file source on each node, node A can make key A and stop before `P1`; node B then makes key B and writes `P1` with it; A is then refused `platform_key_mismatch` for good, and nothing said what to do.
- **Fix.** The config reference, the design notes and the changelog now say that every node must read the same platform key (the keys directory shared, or the key copied to every node before the first start with tenancy on), and how to recover: copy the key `P1` names (its `kid` is in the log line of the node that made it) into the stuck node's `platform/signing.pem`.
- **Not done.** Removing a key this process made when its `P1` was not written: after a crash the process cannot tell which process made a key, and a key that a `P1` names must never be removed. The mismatch is a refusal, never a key taken.

### SR-X05: a rotation between the two records stopped the step (Low, fixed)

- **What it was.** `check_key` accepted a key set that holds `P1`'s `kid` among its retired keys, but `complete_enable` required the platform chain's signer to be that `kid`. After a rotation between `P1` and `E` every start was refused, and the store stayed pending.
- **Fix.** `complete_enable` accepts a `P1` whose `kid` is the signer's or still trusted on the platform chain, and `E` names the key `P1` names. The two now agree.
- **Tests.** `a_key_rotated_between_the_records_finishes_the_step` (stopped after `P1`, the key moved to `previous/`, a new signing key: the next start finishes, and `E` names the first key).

### SR-X06: a pruned first record let any key in (Low, fixed)

- **What it was.** `platform_kid()` reads the `kid` from `P1` while it is kept; after a prune past it, it is `None` and the key check had nothing to compare.
- **Fix.** `check_key` refuses every key (`platform_key_mismatch`) when the platform chain is done and its first record is not kept. This build never prunes the platform chain; a build that does must first bind the key to what the prune leaves. The conformance case shows what a store reads after such a prune: enabled (the platform chain's anchor), with no `P1` and no `kid`.
- **Tests.** `a_platform_chain_without_its_first_record_refuses_every_key`; `a_prune_of_the_platform_chain_keeps_the_store_enabled` on every store that keeps a marker, which pins the platform anchor's shortcut in `judge` on real stores.

### SR-X07: a key found in place was taken up silently (Low, fixed)

- **What it was.** On a pending store with an empty platform chain, a `platform/signing.pem` already there was read and used, and `P1` named it, with no word in the log.
- **Decision.** Taken up, with a warning that names its `kid`. Refusing it would turn the crash point "key made, `P1` not written" into a store that never starts. A key the step makes, or finds made meanwhile by another process (`AlreadyExists`), is held to the same rule as a key read (`make_checked`), on both the start's and the takeover's path.
- **Tests.** `a_key_taken_up_is_logged_with_its_kid`, `a_key_found_where_the_step_makes_it_is_checked`, `a_key_file_made_meanwhile_is_kept`.

### SR-X08: the platform key's directory was not checked (Low, fixed)

- **What it was.** `make_private_dir` followed a symbolic link and checked no mode and no owner of a directory already there.
- **Fix.** The platform key's directory is refused (`platform_key_unavailable`, the path shown only under `<keys>`) when it is a symbolic link, is not a directory, is not owned by the server's user, or grants its group or others anything, on every read and after every make.
- **Tests.** `a_platform_key_directory_that_is_not_private_is_refused` (each rule, and on the file system: a link, a file, mode 0750, and another owner where the test may give a directory away), `a_platform_key_directory_not_private_refuses_the_start` (a link and mode 0755 at the first start; mode 0750 at a later start that reads the key).

### SR-X09: the Postgres command's snapshot came before the lock (Low, fixed)

- **What it was.** The command began a `REPEATABLE READ` transaction, read the schema version (which takes the snapshot), and only then tried the migration's transaction lock. A migration that committed and let go of the lock in between was not seen by the snapshot.
- **Fix.** The command tries the migration's lock on its own session before `BEGIN` (`in_use` when it is held), so the snapshot is taken after it; the lease row is still locked `FOR UPDATE`. The lock is freed when the command ends, and a connection that cannot free it is closed.
- **Tests.** `the_command_refuses_while_the_migration_lock_is_held` (a second connection holds the lock: both a dry run and a real run are `in_use` with nothing written; once it is free the command marks the schema, and the lock is free again after it).

### SR-X10: `reader_before` came from the build (Info, fixed)

`TenancyMarker::new` set `reader_before` to this build's reader version. The command now reads the store's `min_reader_version` in its write transaction and sets it from that, on SQLite and on Postgres. Today both are 1, so only a mutation to another value shows it (`the_command_marks_the_store_once`, `the_command_refuses_while_the_migration_lock_is_held`).

### SR-X11: the takeover's own judgement of the platform chain (Info, accepted)

The review asked for a test that fails when the takeover step's judgement of the platform chain is removed. None can: the full check runs first, under the key the node holds, and refuses a newest checkpoint in the sink that does not verify under it whether or not the reference is required (`unverified`); a checkpoint that does verify gives the same verdict under the keys read again, which hold the same key. So the step's judgement finds nothing the full check did not, and the mutation survives every test. It is kept as a second check, and the design notes now say so instead of "either check alone refuses".

### SR-X12: a standby with a rotated-away key (Info, accepted)

A standby holds the platform key it read at its start. If the key is rotated after that and the sink's newest checkpoint of the platform chain is signed with the new key, its takeover cannot verify that checkpoint and refuses to serve, even with the reference not required; it finds no rollback it could not judge (`a_standby_with_the_old_platform_key_does_not_take_over_unjudged`). A restart reads the key again. Re-reading the key at every takeover inside the full check would put a key in force at a reconnect, outside a term change, so it was not done. The config reference says what to do.

### SR-X13: a tenant's key directory has no such rule (Info, proposed)

Tenant keys are made and read through `make_private_dir`, which still follows a symbolic link and checks no mode or owner of a directory already there. The rule of SR-X08 should apply to them too; it is left for its own change.

### SR-X14: the key read at a reconnect runs on the lease thread (Info, accepted)

The loader of SR-X01 runs inside the full check, which a reconnect runs on the lease thread. With a key file source that is a file read; with a Vault source it waits for Vault within its timeout, as a takeover's read does. It runs only for a node that holds no platform key yet, once.

## Mutations

Each new check was broken in the smallest way and the named tests run; the change was undone after each. All of these ran on SQLite and on a real Postgres primary with a streaming standby.

| Rule broken | Test that failed |
|---|---|
| The full check gets no loader (SR-X01) | `a_standby_started_before_the_enable_finished_takes_over` |
| The loader is not called when the platform chain has no key | `a_standby_started_before_the_enable_finished_takes_over` |
| The loader is never called (takeover and reconnect alike) | `a_standby_started_before_the_enable_finished_takes_over` |
| The loader installs the key it reads without rules 5 to 7 | `a_platform_key_read_for_a_node_started_while_pending_is_checked` |
| A new key directory not synced into its parent (SR-X02) | `the_platform_key_directory_is_made_private_and_synced` |
| A symbolic link taken as the key directory (SR-X08) | `a_platform_key_directory_that_is_not_private_is_refused`, `a_platform_key_directory_not_private_refuses_the_start` |
| A file taken as the key directory | `a_platform_key_directory_that_is_not_private_is_refused` |
| Another user's key directory taken | `a_platform_key_directory_that_is_not_private_is_refused` |
| A key directory open to its group taken | `a_platform_key_directory_that_is_not_private_is_refused`, `a_platform_key_directory_not_private_refuses_the_start` |
| The read path does not check the directory | `a_platform_key_directory_not_private_refuses_the_start` |
| The make path does not check the directory | `a_platform_key_directory_that_is_not_private_is_refused` |
| A record's subject not checked (SR-X03) | `the_records_carry_the_markers_subject_and_form` |
| A record's reason not checked | `the_records_carry_the_markers_subject_and_form` |
| A record's decision not checked | `the_records_carry_the_markers_subject_and_form` |
| A record's arguments digest not checked | `the_records_carry_the_markers_subject_and_form` |
| `P1`'s head hash not compared with the default chain's row | `a_first_record_naming_another_head_is_refused` (SQLite, SQLite in memory, both for a second tenant) |
| A head row that is not there and not pruned accepted | `the_platform_record_names_a_head_the_default_chain_holds` |
| Any hash accepted at head 0 | `the_platform_record_names_a_head_the_default_chain_holds` |
| SQLite reads no head hash | `sqlite::tenancy_the_step_writes_both_records_once` |
| Postgres reads the row before the head | `postgres::postgres_backend` (every conformance case on Postgres) |
| A `P1` found need not name the default head as it is | `a_first_record_found_names_the_head_as_it_is` |
| `complete_enable` requires the signer to be `P1`'s key (SR-X05) | `a_key_rotated_between_the_records_finishes_the_step` |
| `E` names the signing key, not `P1`'s | `a_key_rotated_between_the_records_finishes_the_step` |
| A key made or found made is not held to rule 7 (SR-X07) | `a_key_found_where_the_step_makes_it_is_checked` |
| A key taken up is not logged | `a_key_taken_up_is_logged_with_its_kid` |
| A platform chain without its first record takes any key (SR-X06) | `a_platform_chain_without_its_first_record_refuses_every_key` |
| The Postgres command takes no migration lock (SR-X09) | `the_command_refuses_while_the_migration_lock_is_held` |
| SQLite `reader_before` not the store's value (SR-X10) | `the_command_marks_the_store_once` |
| Postgres `reader_before` not the store's value | `the_command_refuses_while_the_migration_lock_is_held` |
| The Postgres command never frees its lock | none: survived (the command's connection is closed when it ends, which frees the lock; the unlock is kept for a connection that lives on) |
| The takeover step does not judge the platform chain (SR-X11) | none: survived (the full check before it gives the same verdict; every cluster test passes) |

Two survive, and both are explained above: the unlock (the session's end frees the lock) and the takeover step's own judgement (SR-X11).

## Not changed

- No schema change, and neither migration list changed. The new fact (`default_at_head`) is read from the `audit` table as it is.
- No new HTTP error code, no new route, no new external dependency. The refusals use the existing codes `platform_key_unavailable`, `platform_key_mismatch`, `platform_key_shared`, `tenancy_records_mismatch` and `in_use`.
- Tenancy is still refused at start, the shipped `READER_VERSION` is still 1, the CLI still answers `not_available`, and with `[tenancy]` absent no start reads the marker. The golden logs verify byte for byte.
