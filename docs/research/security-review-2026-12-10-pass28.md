# Security review, pass 28

- Date: 2026-12-10
- Branch: `feat/tenancy-enable-command` (read at `0af3955c`, fixed on top of main `d2d42d9f` merged in; read again at `e2f1ef29`, fixed on top of main `a374e66a` merged in; read a third time at `4e4dcfce`, fixed on top of it; read a fourth time at `424437fa`, after main `1c8c5eec` (schema 20) was merged in, fixed on top of it)
- Related: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) sections 6 and 7, [enabling tenancy and importing tenants](../design/tenancy-enable-and-import.md) (sections 3.1, 3.3, 3.4 and 3.13), [config reference](../reference/config.md#tenancyvaultplatform), [threat model](../spec/threat-model.md)

## Scope and method

What turning tenancy on writes to a store, which this release still refuses to do: the command `attenuo store enable-tenancy` in the audit crate (it answers `not_available` from the CLI), the marker and the state read back from the marker and the chains (`attenuo-audit` `enable` module, `sqlite/enable.rs`, `postgres/enable.rs`), the step that writes the platform chain's first record (`P1`) and the default chain's record that names it (`E`), and on the server the rules of a start and a takeover, the platform chain's signing key and its directory (`tenancy/platform.rs`, `tenancy/keys.rs`), and the full rollback check of the platform chain (`rollback.rs`, `takeover.rs`). Only a server started through the test seams reaches any of it; with `[tenancy]` absent nothing changes.

The review read the branch twice from git objects only, at `0af3955c` and at `e2f1ef29`: it built nothing, ran nothing and executed no SQL. Each finding was then checked against the code before it was fixed. The fixes, their tests and the mutations below were built and run on this branch, on SQLite and on a real Postgres primary with a streaming standby.

The questions asked:

1. Can a node that started before the step finished ever lead, and does it judge the platform chain before it serves?
2. Is the platform key's file, and the directory that holds the only copy of it, durable and private?
3. Can a holder of the runtime database credential write a first record of the platform chain that the server takes for its own?
4. What happens when nodes do not share the platform key, or the key is rotated, or found in place, or the first record is pruned?
5. Does the Postgres command see a migration that held the lock as a whole, and does the marker say what the store held?

Ten findings came from the first reading (SR-297 to SR-306); four more were found while fixing them (SR-307 to SR-310). The second reading confirmed six of the first fixes closed (SR-297, SR-298, SR-301, SR-303, SR-305, SR-306), found what was left of SR-299, corrected SR-307 and SR-310, and found SR-311 to SR-317; SR-318 and SR-319 were found while fixing them. The third reading found SR-320 to SR-324: what was left of the step's state (SR-320), of the directory rule (SR-321, which also corrects SR-313), of the full check (SR-322), of the Postgres command's lock (SR-323, which also corrects SR-315) and of the install (SR-324, which also corrects SR-317). The fourth reading found SR-325 to SR-327: a gap the runtime role leaves in the default chain on Postgres (SR-325, which also corrects SR-320), the head the Postgres command marks (SR-326), and a tenant's retired key kept under a ceiling and offered as the platform key (SR-327, which corrects what this note said of the key ceilings under "Not covered"). Each was checked in the code first, and each held.

## Summary

| Severity | Found | Fixed (here) | Fixed in part | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 8 | 7 (SR-297, SR-298, SR-311, SR-312, SR-318, SR-320, SR-321) | 1 (SR-299) | 0 | 0 |
| Low | 14 | 12 (SR-301 to SR-305, SR-313 to SR-316, SR-322, SR-325, SR-327) | 2 (SR-300, SR-323) | 0 | 0 |
| Info | 9 | 5 (SR-306, SR-307, SR-317, SR-324, SR-326) | 0 | 1 (SR-309) | 3 (SR-308, SR-310, SR-319) |
| **Total** | **31** | **24** | **3** | **1** | **3** |

The review rated SR-298, SR-299, SR-320 and SR-321 low to medium, and SR-311 medium to low; they are counted as Medium here. A finding fixed in part is counted apart from the fixed ones.

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-297 | Medium | `FullCheck`, `tenancy::platform` | A standby started while the store was pending could never take over with a key file source | Fixed: the full check reads, checks and installs the key first |
| SR-298 | Medium | `KeySource::make_platform` | The platform key's directory was not synced into its parent | Fixed |
| SR-299 | Medium | `enable::judge`, `complete_enable` | The runtime role can write the platform chain's first record on a pending Postgres store, and it was taken on its content alone | Fixed in part: each record must be the server's own, member for member, but for its time; the limit is documented |
| SR-300 | Low | platform key, HA | Nodes with their own key directories can make different keys, and one is then stuck on a mismatch | Fixed in part: documented, with the recovery; no key is removed automatically |
| SR-301 | Low | `check_key`, `complete_enable` | A rotation between the two records stopped the step for good | Fixed |
| SR-302 | Low | `check_key` | With the first record pruned, any platform key was taken | Fixed: refused |
| SR-303 | Low | `make_platform` | A key found in place was taken up without a word | Fixed: taken up, with a log line naming its `kid` |
| SR-304 | Low | platform key directory | The directory could be a symbolic link, someone else's, or open to others | Fixed; the rule is relaxed for mounted secrets in SR-312 |
| SR-305 | Low | `postgres::enable_tenancy` | The snapshot was taken before the migration lock | Fixed: the lock is taken on the session first |
| SR-306 | Info | `TenancyMarker` | `reader_before` came from the build, not the store | Fixed |
| SR-307 | Info | `takeover_step` | The takeover's own judgement of the platform chain was taken for a second check the full check made redundant; it is not | Fixed: a test pins it |
| SR-308 | Info | takeover | A standby that holds a platform key rotated after its start does not take over while the sink's newest checkpoint is signed with the new key | Accepted: it refuses as unjudged; a restart reads the key again |
| SR-309 | Info | tenant keys | A tenant's key directory has no mode, owner or link rule | Proposed: the same rule as the platform key's |
| SR-310 | Info | `load_missing_key` | At a reconnect the key is read on the lease thread | Accepted: a file read only; the Vault case cannot happen |
| SR-311 | Medium | `complete_enable` | A found first record had to name the default head as it is, which a default row between the records turned into a store that never starts | Fixed |
| SR-312 | Medium | platform key directory | The directory rule refused the usual ways a key is mounted (a root-owned directory of mode 0755, a Kubernetes Secret) | Fixed: the rule is about who may change the key |
| SR-313 | Low | platform key directory | The directory was checked by path and then read by path | Fixed: one open, checked as opened, and the path held to it after the read; the files are read through the open directory since SR-321 |
| SR-314 | Low | `before_signer` | A start held the platform key against the default tenant's keys only, not the tenants' | Fixed |
| SR-315 | Low | `postgres::enable_tenancy` | An unlock that answered that the lock was not held was taken as done | Fixed: the connection is closed |
| SR-316 | Low | platform chain retention | A prune of the platform chain would leave the store unable to start | Fixed: the store refuses it |
| SR-317 | Info | `install`, `enable_mark` | The platform key could be left with a signer and no trust; the marker answered could differ from the one stored | Fixed |
| SR-318 | Medium | `FullCheck`, `judge_tenant` | The platform chain was read as absent from the database, so a checkpoint of it in the sink was taken for a lost chain | Fixed |
| SR-319 | Info | `load_missing_key` | A standby that started while the store was pending, and whose tenant still signs in memory with the key the platform chain now uses, cannot install that key before its takeover reads the tenant's keys again | Accepted: it fails closed; a restart of the standby reads both again |
| SR-320 | Medium | `enable::judge` | A planted `P1` alone read as enabled on a store pruned before the mark, so `E` was never written | Fixed: the marker keeps the head at the mark, and `E` counts as pruned only when rows after `P1`'s head were deleted |
| SR-321 | Medium | platform key directory | `previous/`, the key files and the directory that holds a real `platform` were not checked, and the files were read by path | Fixed: each is checked, and the files are read through the open directory |
| SR-322 | Low | `FullCheck::judge_platform` | Whether the database holds the platform chain was read before the loader could install a key, so a `P1` written in between was taken for a lost chain | Fixed: read again before a rollback is called |
| SR-323 | Low | `postgres::enable_tenancy` | Through a pooler in transaction mode, the lock and the transaction could run on two server sessions | Fixed in part: refused when the session moved before the write; the unlock can still land elsewhere |
| SR-324 | Info | `install` | For a key that replaces another, a refused trust left the chain with no signer and its old trust with the refused key added | Fixed: the old trust is put back as it was, and the text says the chain is left with no signer |
| SR-325 | Low | `postgres::enable` facts | On Postgres the runtime role can leave a gap after the head `P1` names and plant an anchor past it, which then stood for `E` | Fixed: only an anchor a prune left (marked done, or signed) counts |
| SR-326 | Info | `postgres::enable_tenancy` | The mark took the default head from the highest seq, the server's `P1` from `audit_head` | Fixed: both read `audit_head`; they could not differ on a schema the command marks |
| SR-327 | Low | `tenancy::platform::install` | A tenant's key dropped and kept under a ceiling was taken as the platform key, at a start and at a takeover, and the tenant lost it | Fixed: the store's strict check refuses it before anything is set |

## Findings

### SR-297: a standby started while the store was pending could never take over (Medium, fixed)

- **What it was.** Checked in the code: a node installs the platform key at its start only when the key is there (`before_signer`). A standby that started before the first leader made the key held none, and its takeover's full rollback check judged the platform chain with no key (`judge_platform` in `rollback.rs`) and answered unavailable, before `at_takeover` could read and install it. The reconnect gate runs the same check and failed the same way. Such a node could never lead.
- **Fix.** The full check takes a loader (`FullCheck::load_platform_key_with`), set by every server with tenancy on (`takeover::install_platform_key_load`). When a run finds no key on the platform chain, it first calls the loader, which reads the key, holds it to rules 5 to 7 as a start does (`tenancy::platform::load_missing_key`: the store's state, the key's `kid` against the first record, a key of another chain refused) and installs it; then the run judges the chain under it, at a takeover and at a reconnect alike. A key that cannot be read or is refused fails the run, as before. The full check itself is not weakened: a platform chain the database holds is never judged with no key.
- **Tests.** `a_standby_started_before_the_enable_finished_takes_over` (Postgres: the standby starts before the enable finishes, with the keys directory shared, then takes over; once directly, once after a reconnect that installs the key); `a_platform_key_read_for_a_node_started_while_pending_is_checked` (a wrong key is refused and not installed, the right one is).

### SR-298: the platform key's directory was not synced (Medium, fixed)

- **What it was.** `make_platform` made `<keys>/platform/` and synced the key file and the directory that holds it, but not the parent's entry for the new directory. After a power loss the directory, and with it the only copy of a key the first record already names, could be gone.
- **Fix.** `make_platform_dir` makes the missing directories (each mode 0700) and syncs each new directory's entry into its parent, from the top down, before the key is written.
- **Tests.** `the_platform_key_directory_is_made_private_and_synced` (the parents synced, in order; nothing synced when nothing is made).

### SR-299: a first record of the platform chain written by someone else (Medium, fixed in part)

- **What it was.** A test on a real Postgres server shows it: on a pending store, a session as the runtime role can append the platform chain's row at seq 1 (`a_first_record_the_runtime_role_plants_is_checked`). `judge` took such a record on its content: the marker's id and digest, the step, the tool and server, and the genesis. Its subject and its default head were not checked, so it could name any head.
- **Fix.** Each record must be the one the server writes for the marker, member for member (`enable_record` with the record's own `tenancy` member, stamped for its chain, compared whole): the decision, the reason, the arguments' digest and the subject, and also its labels, agents, session, policies and every other member, which the first fix left free. Only its time is free: nothing the store holds bounds it (the marker's time is the operator's clock). `P1` must name a head the default chain holds: the store reads the default chain's row at that seq (`TenancyFacts::default_at_head`) and its hash must match, a head of 0 must be the genesis hash, and only a row pruned under an anchor is past checking, whatever hash `P1` names for it (since SR-325, an anchor a prune left). `E` must come after that head. The server's own key check still requires `P1`'s `kid` to be one it holds for the platform chain. The first fix also required a `P1` found with `E` not written to name the default chain's head as it is then; that turned a stop between the records into a store that never starts once a row landed between them, and is gone (SR-311).
- **The limit, documented.** Records are not signed one by one; a checkpoint signs a chain's head. Before a checkpoint covers them, a `P1`, or a `P1` and an `E`, written by a role that may append to both chains (on Postgres, the runtime role) is taken when it passes every check above. Such records are in the server's own form but may name an earlier head of the default chain than the server would have, and carry any time; since SR-320, never a head older than the one the store held when it was marked, and a `P1` alone never stands for the step done (the server still writes `E`), unless rows after its head are gone under an anchor a prune left (SR-325). A planted `P1` that names a head past the default chain's head is refused at once (`tenancy_records_mismatch`): no row is there, and no anchor a prune left can be past the head. The refusal stays when the chain grows past that seq, since the row there then holds the server's hash, not the one `P1` names; the platform chain is never pruned, so the record stays too. The store then does not start with tenancy on, nor with it off (it is enabled for tenancy); the way out is to restore the store from a backup made before tenancy was turned on and turn it on again. Refusing every `P1` with no checkpoint unless this process wrote it would make the crash point "`P1` written, `E` not" a store that never starts, so that was not done. With a key file source and no key on disk, a planted `P1` that names any key id refuses every start for good: the refusal names the key id and says how to recover (put the key back, or restore the store from a backup made before tenancy was turned on and turn it on again), since the server keeps no list of the keys it made. The `enable` module's text, the design notes and the config reference say this.
- **Tests.** `the_platform_record_names_a_head_the_default_chain_holds`, `the_records_carry_the_markers_subject_and_form` (`enable/tests.rs`); the conformance cases `a_first_record_naming_another_head_is_refused`, `records_not_in_the_servers_form_are_refused` (a record bound to a proof key or a session, or with a delegation depth, on either chain, is refused; the same pair unchanged is taken), `a_head_past_the_chain_or_pruned_is_judged_as_found` and `a_first_record_found_may_name_an_older_head` on SQLite, SQLite in memory and Postgres; `a_first_record_the_runtime_role_plants_is_checked` (Postgres, as the runtime role).

### SR-300: nodes with their own key directories (Low, fixed in part)

- **What it was.** With a key file source on each node, node A can make key A and stop before `P1`; node B then makes key B and writes `P1` with it; A is then refused `platform_key_mismatch` for good, and nothing said what to do.
- **Fix.** The config reference, the design notes and the changelog now say that every node must read the same platform key (the keys directory shared, or the key copied to every node before the first start with tenancy on), and how to recover: copy the key `P1` names (its `kid` is in the log line of the node that made it) into the stuck node's `platform/signing.pem`.
- **Not done.** Removing a key this process made when its `P1` was not written: after a crash the process cannot tell which process made a key, and a key that a `P1` names must never be removed. The mismatch is a refusal, never a key taken.

### SR-301: a rotation between the two records stopped the step (Low, fixed)

- **What it was.** `check_key` accepted a key set that holds `P1`'s `kid` among its retired keys, but `complete_enable` required the platform chain's signer to be that `kid`. After a rotation between `P1` and `E` every start was refused, and the store stayed pending.
- **Fix.** `complete_enable` accepts a `P1` whose `kid` is the signer's or still trusted on the platform chain, and `E` names the key `P1` names. The two now agree.
- **Tests.** `a_key_rotated_between_the_records_finishes_the_step` (stopped after `P1`, the key moved to `previous/`, a new signing key: the next start finishes, and `E` names the first key).

### SR-302: a pruned first record let any key in (Low, fixed)

- **What it was.** `platform_kid()` reads the `kid` from `P1` while it is kept; after a prune past it, it is `None` and the key check had nothing to compare.
- **Fix.** `check_key` refuses every key (`platform_key_mismatch`) when the platform chain is done and its first record is not kept. This build never prunes the platform chain; a build that does must first bind the key to what the prune leaves. The conformance case shows what a store reads after such a prune: enabled (the platform chain's anchor), with no `P1` and no `kid`.
- **Tests.** `a_platform_chain_without_its_first_record_refuses_every_key`. The rule makes a store unable to start once its platform chain is pruned past `P1`; SR-316 makes the store refuse that prune.

### SR-303: a key found in place was taken up silently (Low, fixed)

- **What it was.** On a pending store with an empty platform chain, a `platform/signing.pem` already there was read and used, and `P1` named it, with no word in the log.
- **Decision.** Taken up, with a warning that names its `kid`. Refusing it would turn the crash point "key made, `P1` not written" into a store that never starts. A key the step makes, or finds made meanwhile by another process (`AlreadyExists`), is held to the same rule as a key read (`make_checked`), on both the start's and the takeover's path.
- **Tests.** `a_key_taken_up_is_logged_with_its_kid`, `a_key_found_where_the_step_makes_it_is_checked`, `a_key_file_made_meanwhile_is_kept`.

### SR-304: the platform key's directory was not checked (Low, fixed)

- **What it was.** `make_private_dir` followed a symbolic link and checked no mode and no owner of a directory already there.
- **Fix.** The platform key's directory is refused (`platform_key_unavailable`, the path shown only under `<keys>`) when it is a symbolic link, is not a directory, is not owned by the server's user, or grants its group or others anything, on every read and after every make.
- **Since.** The rule was relaxed for mounted secrets (SR-312); what it refuses now is a directory others may change.

### SR-305: the Postgres command's snapshot came before the lock (Low, fixed)

- **What it was.** The command began a `REPEATABLE READ` transaction, read the schema version (which takes the snapshot), and only then tried the migration's transaction lock. A migration that committed and let go of the lock in between was not seen by the snapshot.
- **Fix.** The command tries the migration's lock on its own session before `BEGIN` (`in_use` when it is held), so the snapshot is taken after it; the lease row is still locked `FOR UPDATE`. The lock is freed when the command ends, and a connection that cannot free it is closed.
- **Tests.** `the_command_refuses_while_the_migration_lock_is_held` (a second connection holds the lock: both a dry run and a real run are `in_use` with nothing written; once it is free the command marks the schema, and the lock is free again after it).

### SR-306: `reader_before` came from the build (Info, fixed)

`TenancyMarker::new` set `reader_before` to this build's reader version. The command now reads the store's `min_reader_version` in its write transaction and sets it from that, on SQLite and on Postgres. Today both are 1, so only a mutation to another value shows it (`the_command_marks_the_store_once`, `the_command_refuses_while_the_migration_lock_is_held`).

### SR-307: the takeover's own judgement of the platform chain (Info, fixed)

The first round called the takeover step's own judgement of the platform chain a second check that the full check before it made redundant, and the mutation that removes it an equivalent one. That was wrong; the second reading found the case. The full check judges under the keys the node installed at its start, and `chain_apply_trust` replaces a chain's trust rather than adding to it, so the installed keys can hold a key the key files no longer do. A standby that started with `K2` signing and `K1` retired passes the full check against a newest checkpoint `K2` signed; when the files then hold `K3` with `K1` retired and `K2` gone, only the step's judgement, under the keys read again, refuses before `install` puts `K3` in force. `a_takeover_judges_the_platform_chain_under_the_key_it_reads` (Postgres) pins it, and the mutation now fails it. The design notes no longer call the check redundant.

### SR-308: a standby with a rotated-away key (Info, accepted)

A standby holds the platform key it read at its start. If the key is rotated after that and the sink's newest checkpoint of the platform chain is signed with the new key, its takeover cannot verify that checkpoint and refuses to serve, even with the reference not required; it finds no rollback it could not judge (`a_standby_with_the_old_platform_key_does_not_take_over_unjudged`). A restart reads the key again. Re-reading the key at every takeover inside the full check would put a key in force at a reconnect, outside a term change, so it was not done. The config reference says what to do.

### SR-309: a tenant's key directory has no such rule (Info, proposed)

Tenant keys are made and read through `make_private_dir`, which still follows a symbolic link and checks no mode or owner of a directory already there. The rule of SR-304 should apply to them too; it is left for its own change.

### SR-310: the key read at a reconnect runs on the lease thread (Info, accepted)

The loader of SR-297 runs inside the full check, which a reconnect runs on the lease thread. With a key file source that is a file read. The first round said that with a Vault source it would wait for Vault; checked again, it cannot: a Vault source has its key pinned and never answers "no key", so a node installs the platform key at its start or refuses to start, and the loader runs only while the platform chain trusts no key. It runs only for a node that holds no platform key yet, once.

### SR-311: a row of the default chain between the two records stopped the step for good (Medium, fixed)

- **What it was.** The first fix of SR-299 required a `P1` that `complete_enable` did not write, found with `E` not written, to name the default chain's head as it is then, on the claim that nothing writes the default chain between the two records. The claim is false. On Postgres the drain timer chains pending records (a revocation, a refund, a grant) into the default chain when nothing is appended, `E`'s own append drains them first, and the command does not refuse a schema with pending rows that a stopped leader left. On either store a run that stops after `P1` (the full bound of the default chain, a crash) can see rows land before the next run. Each later start and takeover then answered `tenancy_records_mismatch`, with no way out.
- **Fix.** The check is gone. A `P1` found may name a head older than the head now; `judge` still requires that head to be a row the default chain holds with that hash (or one pruned under an anchor), which also puts it at or below the head now, and `E` to come after it. Writing both records in one transaction would close the window, but no store write spans the platform chain and the default chain. The command still does not refuse pending rows: the first append drains them in any case.
- **Tests.** `a_default_row_between_the_records_is_kept` (every store that keeps a marker: stopped after `P1`, a default row appended, the next run writes `E` after it and the store is enabled); `a_first_record_found_may_name_an_older_head`.

### SR-312: the directory rule refused the usual ways a key is mounted (Medium, fixed)

- **What it was.** The rule of SR-304 refused a symbolic link, any owner but the server's account, and any bit for the group or others. A secret mounted by the system is usually a root-owned directory of mode 0755 read by a server that is not root, and a Kubernetes Secret or projected volume makes `platform` a symbolic link into `..data/platform`. Both were refused, so the only way to deploy was to copy the key into a directory the server made.
- **Fix.** The rule is now about who may change the key. The directory must be owned by the server's account or root, and neither its group nor others may write it; reading is not checked, as for the issuer's key files, which have no mode rule in this repository (the TLS key file's rule is about a key file read by a server that did not make it; the platform key file is made with mode 0600). A symbolic link is followed when the directory that holds it is owned by the server's account or root and not writable by its group or others, or has the sticky bit and the link is the server's account's or root's. Directories others may write, and directories of another owner, are still refused. The config reference states the rule as a deployment requirement, with the Kubernetes case, and says that tenant key directories do not have it yet (SR-309).
- **Tests.** `a_platform_key_directory_others_may_change_is_refused` (each rule, and on the file system: a file, mode 0770, mode 0755 taken, a link in a directory of mode 0777 refused and of mode 1777 taken, another owner where the test may give a directory away), `a_platform_key_directory_others_may_change_refuses_the_start` (mode 0775 at the first start, 0755 taken, 0757 at a later start, another owner), `a_platform_key_mounted_as_a_secret_is_taken` (the Kubernetes layout, and the same with the sticky bit taken off the volume root).

### SR-313: the directory was checked by path and then read by path (Low, fixed)

- **What it was.** `check_platform_dir` read the directory's metadata by path, and the key files were then read by path: a directory put in the checked one's place between the two was read unchecked.
- **Fix.** The directory is resolved and opened once with `O_DIRECTORY` and `O_NOFOLLOW`, its owner and mode are read from the open directory, and after the key files are read the configured path must still name that directory (same device and inode), or the read is refused.
- **Corrected by SR-321.** This said the files were still opened by path and that the rule left no account but root and the server's that could swap one. That was wrong twice: `previous/` and the key files had no owner, mode or link check of their own, and the directory that holds a real `platform` was not checked, so its other writers could rename another directory into its place between the reads. SR-321 closes both.
- **Tests.** `a_platform_key_directory_others_may_change_is_refused` (the path made to name another directory after the check is refused).

### SR-314: a start held the platform key against the default tenant's keys only (Low, fixed)

- **What it was.** At a start, `before_signer` refused a platform key that is a key of the default tenant or of the store's own chain, but not one of a tenant's key read for the start: a tenant's key copied into `platform/` on a pending store became the platform key. The takeover's `others_now` already held the tenants' keys in force.
- **Fix.** Until the platform chain's first record names the platform key, the start holds it against the kids of every tenant's key it read too (`TenancyAtStart::tenant_kids`, which also reads the keyring once the keys are on the store), on the path that reads a key and on the path that makes one. Once the first record names the key, it is the platform's: a tenant that claims it is refused (`tenant_key_shared`), and the store still starts.
- **Tests.** `a_tenants_key_is_not_the_platform_key_at_a_start` (pending: `platform_key_shared` before anything is written); `a_tenant_cannot_sign_with_the_platform_key_at_a_start` (enabled: the tenant is refused, the platform keeps its key); `a_platform_key_read_for_a_node_started_while_pending_is_not_a_tenants_key` (Postgres: the full check's loader holds the key it reads against the tenants' keys in force on the node too). Without that last rule the store still refuses the key one step later, as a trust of the platform chain that holds a key of a tenant's chain, and takes the signer off again (SR-317); the test tells the two apart by the refusal's text, so it pins that the rule refuses first, not that the key is refused at all.

### SR-315: an unlock that freed nothing was taken as done (Low, fixed)

`pg_advisory_unlock` answers `false` when the session did not hold the lock, which happens when a pooler in transaction mode moved the session. Only an error was treated as a failure. A `false` now closes the connection too, and the CLI reference says the command needs a direct connection or a pooler in session mode. This did not stop the write itself running on a session that held no lock; SR-323 refuses that. No test can tell the unlock apart from the end of the session, which frees the lock as well (see the mutations).

### SR-316: a prune of the platform chain would leave the store unable to start (Low, fixed)

SR-302 refuses every platform key once the platform chain's first record is gone. Checked: no route, timer or tenant retention path can prune the platform chain today (`platform` is not a tenant name a request carries, the automatic prune takes the default chain, and the only server call on a tenant chain's retention view marks an anchor shipped). The store now refuses a prune of the platform chain outright (`chains::refuse_platform_prune`, in both stores' retention views), and the design notes make binding the key to what a prune leaves a hard precondition of any retention of the platform chain. The conformance case that pruned the platform chain now checks the refusal (`the_platform_chain_is_not_pruned`).

### SR-317: a signer without its trust, and the marker answered (Info, fixed)

- `install` set the platform chain's signer, then its trust. When the trust was refused, the signer stayed (SR-324 corrects what the fix said for a key that replaces another): the full check's loader, which returned early on a signer, and the check, which calls the loader when the chain trusts no key, then disagreed, and the node could not judge the platform chain until a restart. The signer is now taken off again when the trust is refused, and the loader runs on the same test as the check (no key trusted). Test: `a_platform_key_whose_trust_is_refused_leaves_no_signer`.
- `enable_mark` wrote a copy of the marker with the store's `reader_before` and answered nothing, so a caller's marker could differ from the one stored once the store's `min_reader_version` is not this build's. It now answers the marker as stored.

### SR-318: the platform chain was read as absent from the database (Medium, fixed)

- **What it was.** Found while writing the test of SR-307. The full rollback check and the takeover's own judgement took the chains the database holds from `tenant_chains`, which reads `chain_meta` and keeps only names that parse as tenant names; `platform` does not. So the platform chain was always judged as one the database does not hold (`judge_unborn`), and a newest checkpoint of it in the sink that verifies was a rollback ("the database lost a chain that was attested outside it"). Once the platform chain's first checkpoint was shipped, every takeover would have found a rollback and given the lease up. The earlier cluster tests did not reach it: none of them took over after a checkpoint of the platform chain that verifies was in the sink.
- **Fix.** Both read whether the database holds the platform chain from the store's tenancy facts (a row or an anchor of it).
- **Tests.** `a_takeover_judges_the_platform_chain_under_the_key_it_reads` (Postgres): with the key files as they were, the takeover serves and finds no rollback against a checkpoint of the platform chain's head in the sink.

### SR-319: a tenant's key the standby still holds, read as the platform key (Info, accepted)

Found while writing the test of the loader's rule (SR-314). The takeover runs the full check, and with it the loader, before it reads the tenants' keys again. A standby that started while the store was pending, and whose tenant still signs in memory with a key it has since given up on the leader, refuses that key when the leader made it the platform chain's key: the full check fails, and so does each later try, until the standby is restarted and reads both again. Taking the key would put one key on two chains in the standby's store, which the store refuses anyway. It needs a tenant's key given up and reused as the platform key while such a standby runs; the refusal is closed, and the restart is the way out.

### SR-320: a planted first record read as enabled on a store pruned before the mark (Medium, fixed)

- **What it was.** Checked in the code: `E` counted as done when the default chain's newest anchor was past the head `P1` names, or when the platform chain had an anchor. On a store whose default chain was pruned before the command marked it, the runtime role could append a `P1` in the server's form that named a head below that anchor: the store then read enabled, so no server wrote `E`, and nothing the default key signs bound `P1`. The same held for an anchor row alone, which the runtime role may insert on Postgres (the anchor insert guards check the boundary, the prune record and a checkpoint row of that hash, not a signature).
- **Fix.** The marker keeps `default_head`, the default chain's head seq read in the command's write transaction, and `judge` refuses a `P1` that names an older head (`tenancy_records_mismatch`). `E` counts as pruned only when the anchor is past `P1`'s head and the rows after that head are gone: the row one past it is not there and a later one is (`TenancyFacts::default_pruned_after_head`). Only the prune role deletes rows on Postgres; that alone was not enough, since the runtime role can leave a gap with no prune (SR-325). The platform chain's anchor no longer counts for `E`: the platform chain is never pruned (SR-316). The `enable` module's text said "enabled (the marker and both records)" and "a prune past that head passed `E`"; both now say what is read.
- **Tests.** `a_first_record_naming_a_head_older_than_the_mark_is_refused` and `a_prune_past_the_records_keeps_the_store_enabled` (an anchor past the head with the rows kept, and a platform anchor, are pending) in `enable/tests.rs`; the conformance case `a_first_record_planted_on_a_store_pruned_before_the_mark_is_refused` (head below the anchor, no `E`) on SQLite, SQLite in memory and Postgres; `a_head_past_the_chain_or_pruned_is_judged_as_found` now prunes after the mark; `an_anchor_the_runtime_role_plants_does_not_stand_for_the_default_record` (Postgres, as the runtime role: a `P1` in the server's form, then rows, a checkpoint row and an anchor of the default chain past `P1`'s head, all of which the guards take; the store stays pending).

### SR-321: the key files, `previous/` and the directory that holds `platform` (Medium, fixed)

- **What it was.** Checked in the code: the directory rule of SR-312 covered `platform` only. `previous/` and each `.pem` had no owner, mode or link check, so a `signing.pem` its group may write, or another account's, inside a directory that passes was read. The directory that holds a real `platform` (not a link) was not checked, and a rename there between the by-path reads defeated the device and inode check, which looks at the path only before and after.
- **Fix.** The directory that holds `platform` is held to the rule of a link's directory, always (`parent_refusal`). `previous/` and every key file are opened relative to the open `platform` directory (`openat`, with `O_NOFOLLOW` unless the entry is a link, and `O_NONBLOCK` for a file so that a FIFO cannot hold the read up), and checked as opened: `previous/` under the directory rule, each key file a regular file owned by the server's account or root that neither its group nor others may write (`file_refusal`). A link among them is followed when the directory that holds it passes `link_dir_refusal`, so the files of a Secret mounted at `platform` itself, which link into `..data`, are read; the kernel follows the rest of the link's path, and what it opens is checked. The issuer's key parsing is shared (`read_key_text`, `trust_key_pems`), not copied.
- **Kept as it was.** A volume root of mode 1777 at `platform` itself is still refused: the rule for the key directory allows no group or other write, sticky bit or not. The config reference says to mount the volume at `keys_directory`, as before.
- **Tests.** `a_platform_key_file_or_retired_keys_directory_others_may_change_is_refused` (the signing key file writable by its group or others, a retired key file writable by its group, `previous/` writable by its group, others, or with mode 1777, a directory or a FIFO in the signing key's place, a file in `previous/`'s place, and another owner of each where the test may give a file away), `a_platform_key_directory_in_a_directory_others_may_change_is_refused` (modes 0770 and 0777 refused, 1777 and 0755 taken, another owner), `a_platform_key_directory_swapped_after_the_check_gives_none_of_its_files` (a directory renamed into its place after the check: the files read are the checked directory's, and the path is refused), `a_platform_key_directory_of_linked_files_is_read` (the `..data` layout, a linked file or `previous/` its group may write refused, a link to a file others may write refused, a volume root of mode 1777 refused), and `a_platform_key_mounted_as_a_secret_is_taken` unchanged.

### SR-322: the platform chain read as absent before a key was installed (Low, fixed)

- **What it was.** Checked in the code: the full check reads whether the database holds the platform chain, then calls the loader, then reads the sink. A run on a node that does not hold the lease (a standby's reconnect run, or a start) can read "absent", then see the leader write `P1` and ship its checkpoint, and call the sink's checkpoint a chain the database lost. At a reconnect the run then fails and the standby renews nothing until a later run.
- **Fix.** When the platform chain was read as absent and the sink's newest checkpoint of it verifies, the check reads the facts again; a chain the database now holds is judged as one it holds. An error of that read is unavailable, not a rollback.
- **Tests.** `a_platform_chain_born_during_a_standbys_check_is_no_rollback` (Postgres: a test hook holds the standby's reconnect run after its first read while the leader writes `P1` and its checkpoint reaches the reference; the run then finds no rollback and the standby holds the key). Without the second read it fails as described.

### SR-323: the lock and the transaction on two server sessions (Low, fixed in part)

- **What it was.** Checked in the code: through a pooler in transaction mode, the command's `pg_try_advisory_lock` can run on one server session and its transaction on another, which holds no lock; SR-315 caught only the unlock's `false`, after the write.
- **Fix.** The command reads `pg_backend_pid()` with the lock and again first in its transaction, and refuses `session_moved` before any check or write when they differ. The comment on the unlock and the CLI reference say so.
- **Not closed.** The unlock after the commit can still land on another session; it answers `false` there and the connection is closed (SR-315). The lock itself stays on the session that took it until the pooler ends it.
- **Tests.** None: no test here can stage a pooler. The mutation row says so.

### SR-324: a replacing key whose trust is refused (Info, fixed)

- **What it was.** Checked in the code: SR-317 took the signer off when the new trust was refused, and its text spoke of a chain with no key before. For an install that replaces a key, the signer became none and the old signer was not put back; the refused trust call changes nothing, but setting the signer had already added the new key to the chain's trust, and taking the signer off does not remove it. So the chain kept its old trust plus the key whose trust was just refused. No signer was left, so it signed nothing, but the text said the refused trust was not in force.
- **Fix.** `install` reads the chain's trust first and, when the new trust is refused, takes the signer off and puts that trust back as it was. The chain then has no signer and its old trust: it fails closed, and the old signer is not put back, since a node that cannot install the key it read should not go on signing with an older one. The doc comment and the design notes say this.
- **Tests.** `a_platform_key_whose_trust_is_refused_leaves_no_signer` now installs over a signer and a trust already in force, and checks that the trust after the refusal is exactly the one before, without the refused key.

### SR-325: a gap and an anchor the runtime role plants stood for `E` (Low, fixed)

- **What it was.** Checked in the code and shown by a test: SR-320 took "the row one past `P1`'s head is not there and a later one is" as proof of a prune, since only the prune role deletes rows. On Postgres the runtime role does not need to delete one. `audit_head_grows` lets it move the head forward to any seq with any hash, `audit_chain_check` then takes a row that links to that hash, and `audit_head_check` checks at commit only that the head is the top row. So in one transaction it can move the head one past `P1`'s head with a made-up hash, write the next rows on it, and put in the anchor guards' rows: a checkpoint of a real row past the gap and an anchor through it, whose prune record is the new head. The store then read `E` as pruned and the state as enabled, with no `E` written and nothing the default key signs binding `P1`.
- **Fix.** The facts take the default chain's anchor the way reads take it (`trust::trusted_anchor`): the newest anchor the prune role marked done, or a newer one still deleting whose signature the store's trust verifies. A planted anchor is neither, so it is passed over and the store stays pending; the server then writes `E`. The command holds no key, so its own read of the facts counts only an anchor marked done: on a schema left in the middle of a prune, a pruned `E` then reads as not written and a pruned head as a mismatch until the prune is finished; either way the command writes nothing. The same read is used for `P1`'s head when the row there is gone. The `enable` module's text and the design notes say this.
- **SQLite.** No roles: whoever can write the file can write `E` itself, so nothing here is a boundary there; the SQLite read is unchanged (as the third round's mutation table says).
- **Also from this trace.** A planted `P1` that names a head past the default chain's head, with a planted anchor, read as found before this fix, and the store then ended in a permanent `tenancy_records_mismatch` once the server wrote `E` below that head. Now such a `P1` is refused at once. Either way the store cannot start until it is restored; SR-299 and the design notes give the recovery.
- **Tests.** `a_gap_and_an_anchor_the_runtime_role_plants_do_not_stand_for_the_default_record` (Postgres, as the runtime role: the head moved past a seq no row holds, rows on it, a checkpoint row and an anchor past the gap; the guards take all of it, and the store stays pending). It shares its body with `an_anchor_the_runtime_role_plants_does_not_stand_for_the_default_record`, which keeps the rows and now anchors a row past the head too. With the newest anchor row read as before, the store reads enabled and the new test fails.

### SR-326: the head the Postgres command marks (Info, fixed)

- **What it was.** Checked in the code: the Postgres command marked `default_head` as `max(seq)` of `audit`, while the server's `P1` names the head `checkpoint()` reads, which is `audit_head` (rows above it are not read). Were the two ever to differ, the server's own `P1` would read as older than the mark and the store would never start.
- **Why it could not happen.** No commit leaves a row above the head (`audit_head_check`), and the command's check of the default chain, in the same transaction, refuses a schema with a row above the head (`chain_broken`), so nothing is marked. SQLite takes both from the newest row.
- **Fix.** The mark reads `audit_head`, so the two are one read whatever the guards do.
- **Tests.** `a_row_above_the_head_is_never_marked` (Postgres: a row planted above the head past the guards; the command refuses and writes nothing). The mark's own read is equivalent under it, as the mutation table says.

### SR-327: a tenant's key kept under a ceiling, offered as the platform key (Low, fixed)

- **What it was.** Checked in the code, after main's key ceilings per chain (schema 20) were merged in. The takeover and the full check's loader held the platform key against `others_now`, which reads each tenant's key files; a key a tenant dropped and keeps under a stored ceiling is no longer in them. `install` then set the signer, which on Postgres lets a key another chain holds under a ceiling through, and put the trust in force, which takes the key from that chain (`settle_contested`, "signs with it"). A start did the same in the other order: the platform key was installed before the tenants' chains got their keys, and the tenant's ceiling for it was then refused as another chain's signer's. Either way the platform chain signed with the key and the tenant's rows it signed read as unsigned. This note said under "Not covered" that a takeover refuses such a key; it did not.
- **Fix.** `install` first holds every kid of the platform keys to the store's strict check (`chain_check_kids`), which counts every key another chain signs with or trusts, one under a ceiling included, and refuses `platform_key_shared` before anything is set: the signer and the trust in force before stay. A start now gives each tenant's chain its keys first and installs the platform key after, so the check sees their ceilings; the takeover and the loader go through the same `install`. The rest of `install` (the signer, the trust, and the undo of SR-324) is `set_keys`, for a key another chain takes between the check and the set.
- **Tests.** `a_key_a_chain_keeps_under_a_ceiling_is_refused_as_the_platform_key` (Postgres: a tenant's ceiling stored and given; the strict check refuses the key for the platform chain, the signer step alone does not, and the trust step takes it from the tenant); `a_platform_key_whose_trust_is_refused_leaves_no_signer` now shows `install` refusing at the check with the signer and trust unchanged, and `set_keys` undoing the signer as before. No server test starts or takes over a Postgres node with a stored ceiling: the order at a start is pinned by no test (the mutation table says so).

## Pinned checks

What the second reading asked to be pinned, and how:

- The tenant part of the held keys in the full check's loader (`others_now`): `a_platform_key_read_for_a_node_started_while_pending_is_not_a_tenants_key`, with the limit SR-314 states.
- The head seq read by both stores: the `> 0` filter was dropped, since a head of 0 is checked against the genesis hash before the row is read; the conversion to `i64` stays, and a head past it (`u64::MAX`) is refused (`a_head_past_the_chain_or_pruned_is_judged_as_found`).
- The pruned head: a `P1` naming a head at or below the anchor of a pruned default chain is taken whatever hash it names, and one above the anchor is held to the row (`a_head_past_the_chain_or_pruned_is_judged_as_found`).
- The unlock of the Postgres command: not pinned. The end of the command's session frees the lock as well, so no test can tell them apart; a `false` answer closes the connection.

## Not covered

What the reviewer said the two readings did not check, and what this branch did about it:

- `rollback.rs` itself: `judge_chain`, `judge_within`, `judge_unborn` and `unverified` were not read. The claim that the unsigned anchor reads of the enable command (`postgres/enable.rs`) are covered by the rollback check of the start and the takeover rests on them, and was not verified by the review. It was not verified here either, beyond what the tests show; SR-318 is a fault found in that code's inputs, not in those functions.
- The insert triggers of the tenant tables and of the anchors, on both stores, and the SQLite schema 18 triggers. The third reading asked whether the runtime role can insert an anchor of the platform chain; checked for SR-320: it can, on both chains (it has `INSERT` on `audit_anchors` and `tenant_audit_anchors`, and the insert guards check the prune record at the head, written in the same transaction, the boundary's order, and a checkpoint row of the boundary's hash, which it may also insert; no signature is checked in the database). It cannot delete a row: only the prune role may. The rest of those triggers was not read again.
- The key ceilings per chain (schema 20), merged in after the third reading, were traced against the platform key in the fourth reading. What this note said here before, that a takeover refuses a platform key a tenant keeps under a ceiling, was wrong: `others_now` reads the tenants' key files, which no longer hold such a key. SR-327 says what the code did and what it does now. Not tested: a Postgres start or takeover of a server with a stored ceiling (the store's check is tested on Postgres, and `install` on SQLite).
- The Vault signer path of the platform key, beyond the pin's settings (`a_vault_platform_key_is_pinned_and_never_made`).
- `WriterFence` and `walk_entries`, which the SQLite command and the hash walk rely on.
- Most test bodies: the review read the tests' names and a few bodies, not whether each asserts what its name says.
- The merge of main (`a374e66a`, imported chains, schema 19) into the branch.
- The review ran nothing and executed no SQL; every behaviour it reports was read from the code and then checked here by a test, as each finding says.

## Mutations

Each new check was broken in the smallest way and the named tests run; the change was undone after each. All of these ran on SQLite and on a real Postgres primary with a streaming standby. The first table is the first round's checks as they were built then: the second round replaced some of them (the record checks by the whole-record comparison, the directory rule, the found head), and its own table follows.

| Rule broken | Test that failed |
|---|---|
| The full check gets no loader (SR-297) | `a_standby_started_before_the_enable_finished_takes_over` |
| The loader is not called when the platform chain has no key | `a_standby_started_before_the_enable_finished_takes_over` |
| The loader is never called (takeover and reconnect alike) | `a_standby_started_before_the_enable_finished_takes_over` |
| The loader installs the key it reads without rules 5 to 7 | `a_platform_key_read_for_a_node_started_while_pending_is_checked` |
| A new key directory not synced into its parent (SR-298) | `the_platform_key_directory_is_made_private_and_synced` |
| A symbolic link taken as the key directory (SR-304) | `a_platform_key_directory_that_is_not_private_is_refused`, `a_platform_key_directory_not_private_refuses_the_start` |
| A file taken as the key directory | `a_platform_key_directory_that_is_not_private_is_refused` |
| Another user's key directory taken | `a_platform_key_directory_that_is_not_private_is_refused` |
| A key directory open to its group taken | `a_platform_key_directory_that_is_not_private_is_refused`, `a_platform_key_directory_not_private_refuses_the_start` |
| The read path does not check the directory | `a_platform_key_directory_not_private_refuses_the_start` |
| The make path does not check the directory | `a_platform_key_directory_that_is_not_private_is_refused` |
| A record's subject not checked (SR-299) | `the_records_carry_the_markers_subject_and_form` |
| A record's reason not checked | `the_records_carry_the_markers_subject_and_form` |
| A record's decision not checked | `the_records_carry_the_markers_subject_and_form` |
| A record's arguments digest not checked | `the_records_carry_the_markers_subject_and_form` |
| `P1`'s head hash not compared with the default chain's row | `a_first_record_naming_another_head_is_refused` (SQLite, SQLite in memory, both for a second tenant) |
| A head row that is not there and not pruned accepted | `the_platform_record_names_a_head_the_default_chain_holds` |
| Any hash accepted at head 0 | `the_platform_record_names_a_head_the_default_chain_holds` |
| SQLite reads no head hash | `sqlite::tenancy_the_step_writes_both_records_once` |
| Postgres reads the row before the head | `postgres::postgres_backend` (every conformance case on Postgres) |
| A `P1` found need not name the default head as it is | `a_first_record_found_names_the_head_as_it_is` |
| `complete_enable` requires the signer to be `P1`'s key (SR-301) | `a_key_rotated_between_the_records_finishes_the_step` |
| `E` names the signing key, not `P1`'s | `a_key_rotated_between_the_records_finishes_the_step` |
| A key made or found made is not held to rule 7 (SR-303) | `a_key_found_where_the_step_makes_it_is_checked` |
| A key taken up is not logged | `a_key_taken_up_is_logged_with_its_kid` |
| A platform chain without its first record takes any key (SR-302) | `a_platform_chain_without_its_first_record_refuses_every_key` |
| The Postgres command takes no migration lock (SR-305) | `the_command_refuses_while_the_migration_lock_is_held` |
| SQLite `reader_before` not the store's value (SR-306) | `the_command_marks_the_store_once` |
| Postgres `reader_before` not the store's value | `the_command_refuses_while_the_migration_lock_is_held` |
| The Postgres command never frees its lock | none: survived (the command's connection is closed when it ends, which frees the lock; the unlock is kept for a connection that lives on) |
| The takeover step does not judge the platform chain (SR-307) | first round: survived; second round: `a_takeover_judges_the_platform_chain_under_the_key_it_reads` |

Two survived the first round: the unlock (the session's end frees the lock) and the takeover step's own judgement, which SR-307 now pins.

The second round's checks, each broken the same way (on SQLite and on the Postgres primary with its standby):

| Rule broken | Test that failed |
|---|---|
| A record not compared whole, only its `tenancy` member (SR-299) | `records_not_in_the_servers_form_are_refused` |
| The first record not stamped for the platform chain when rebuilt | `the_step_writes_both_records_once` |
| A record's step not checked before the rebuild | none: equivalent. The rebuilt record takes its reason and form from the step it carries, so a record whose step was changed differs from its rebuild (`records_not_where_the_marker_says_are_refused` still refuses it) |
| A `P1` found must name the head as it is (the first fix put back, SR-311) | `a_default_row_between_the_records_is_kept` |
| A pruned head never past checking | `a_head_past_the_chain_or_pruned_is_judged_as_found` |
| A pruned head taken one seq past the anchor | none: equivalent. A prune writes its own record one past the rows it takes, so the default chain always holds the row one past its newest anchor, and that row's hash is checked |
| A head past `i64` read as the last row a seq can name | none: equivalent. No row has that seq either way, and with no anchor past it the head is refused (`a_head_past_the_chain_or_pruned_is_judged_as_found`) |
| The platform chain may be pruned (SR-316) | `the_platform_chain_is_not_pruned` |
| A key directory others may write taken (SR-312) | `a_platform_key_directory_others_may_change_is_refused`, `a_platform_key_directory_others_may_change_refuses_the_start` |
| A key directory of another owner taken | `a_platform_key_directory_others_may_change_is_refused`, `a_platform_key_directory_others_may_change_refuses_the_start` |
| A file taken as the key directory | `a_platform_key_directory_others_may_change_is_refused` |
| The directory that holds a link not checked | `a_platform_key_directory_others_may_change_is_refused`, `a_platform_key_mounted_as_a_secret_is_taken` |
| A sticky directory that holds the link refused | `a_platform_key_mounted_as_a_secret_is_taken` |
| A sticky directory taken whoever owns the link | `a_platform_key_directory_others_may_change_is_refused` |
| A link's directory of another owner taken | `a_platform_key_directory_others_may_change_is_refused` |
| The path not held to the directory checked (SR-313) | `a_platform_key_directory_others_may_change_is_refused` |
| The directory not checked as opened | `a_platform_key_directory_others_may_change_is_refused`, `a_platform_key_directory_others_may_change_refuses_the_start` |
| The path not checked again after the key files are read | none: survived. Only a directory swapped between the check and the read shows it, and no test can place a swap there; the check itself is pinned by the row above |
| A start holds the platform key against the default tenant's keys only (SR-314) | `a_tenants_key_is_not_the_platform_key_at_a_start` |
| The tenants' keys held from the platform key after the first record too | `a_tenant_cannot_sign_with_the_platform_key_at_a_start` |
| The loader holds the key it reads against the default tenant's keys only | `a_platform_key_read_for_a_node_started_while_pending_is_not_a_tenants_key` (by the refusal's text; see SR-314) |
| The signer kept when the trust is refused (SR-317) | `a_platform_key_whose_trust_is_refused_leaves_no_signer` |
| The loader keyed on the signer, not the trust | none: equivalent while the signer is never left without its trust, which the row above pins |
| `enable_mark` answers the marker it was given | none: survived. The marker stored differs from the one given only when the store's `min_reader_version` is not this build's reader, and both are 1 today |
| An unlock that freed nothing taken as done (SR-315) | none: survived, as in the first round (the session's end frees the lock) |
| The takeover does not judge the platform chain (SR-307) | `a_takeover_judges_the_platform_chain_under_the_key_it_reads` |
| The full check reads the platform chain as absent (SR-318) | `a_takeover_judges_the_platform_chain_under_the_key_it_reads` |
| The takeover's judgement reads the platform chain as absent | `a_takeover_judges_the_platform_chain_under_the_key_it_reads` |

Of the 28, 21 fail a named test. Four are equivalent for the reasons given, and three survive: the recheck after the read, the marker answered, and the unlock.

The third round's checks, broken the same way (SQLite, SQLite in memory, and the Postgres primary with its standby):

| Rule broken | Test that failed |
|---|---|
| A `P1` naming a head older than the mark taken (SR-320) | `a_first_record_naming_a_head_older_than_the_mark_is_refused`, `a_first_record_planted_on_a_store_pruned_before_the_mark_is_refused` (SQLite, SQLite in memory, both for a second tenant) |
| An anchor past `P1`'s head counts for `E`, rows kept or not | `a_prune_past_the_records_keeps_the_store_enabled` (`enable/tests.rs`) |
| The platform chain's anchor counts for `E` again | `a_prune_past_the_records_keeps_the_store_enabled` (`enable/tests.rs`) |
| SQLite reads the rows after the head as deleted | none: survived. Only an anchor written by hand shows it, and on SQLite a writer of the file may write `E` itself; the Postgres row below is pinned |
| SQLite marks `default_head` 0 | `a_first_record_found_may_name_an_older_head`, `a_first_record_planted_on_a_store_pruned_before_the_mark_is_refused` |
| Postgres reads the rows after the head as deleted | `an_anchor_the_runtime_role_plants_does_not_stand_for_the_default_record` |
| Postgres marks `default_head` 0 | `postgres::postgres_backend` (the conformance cases on Postgres) |
| No second read before a rollback is called (SR-322) | `a_platform_chain_born_during_a_standbys_check_is_no_rollback` |
| No check that the transaction runs on the lock's session (SR-323) | none: survived. No test here can stage a pooler in transaction mode |
| The old trust not put back when the new one is refused (SR-324) | `a_platform_key_whose_trust_is_refused_leaves_no_signer` |
| A key file its group may write taken (SR-321) | `a_platform_key_file_or_retired_keys_directory_others_may_change_is_refused`, `a_platform_key_directory_of_linked_files_is_read` |
| A key file of another owner taken | `a_platform_key_file_or_retired_keys_directory_others_may_change_is_refused` |
| A key file that is not a regular file taken by the rule | `a_platform_key_file_or_retired_keys_directory_others_may_change_is_refused` |
| `previous/` not checked as opened | `a_platform_key_file_or_retired_keys_directory_others_may_change_is_refused`, `a_platform_key_directory_of_linked_files_is_read` |
| The directory that holds a real `platform` not checked | `a_platform_key_directory_in_a_directory_others_may_change_is_refused` |
| The signing key file read by path | `a_platform_key_directory_swapped_after_the_check_gives_none_of_its_files` |
| A key file opened without `O_NONBLOCK` | `a_platform_key_file_or_retired_keys_directory_others_may_change_is_refused` never ends: the read of the FIFO waits for good |
| A link among the key files followed whatever directory holds it | none: equivalent. The links checked are inside `platform` or `previous/`, which have passed the directory rule: owned by the server's account or root and writable by neither group nor others, sticky bit or not, so the link rule cannot refuse there |

Of the 18, 15 fail a named test, one is equivalent, and two survive: the SQLite read of the deleted rows and the session check.

The fourth round's checks, broken the same way (the store's rows on the Postgres primary with its standby, the server's on SQLite):

| Rule broken | Test that failed |
|---|---|
| Postgres takes the newest anchor row, trusted or not (SR-325) | `a_gap_and_an_anchor_the_runtime_role_plants_do_not_stand_for_the_default_record` |
| The Postgres mark reads the highest seq again (SR-326) | none: equivalent. The command refuses a row above the head before it marks (`a_row_above_the_head_is_never_marked`), and no commit leaves one |
| `install` without the strict check (SR-327) | `a_platform_key_whose_trust_is_refused_leaves_no_signer` |
| A start installs the platform key before the tenants' chains get their keys | none: survived. Only a stored ceiling shows it, and no server test starts a Postgres node with one |

Of the 4, 2 fail a named test, one is equivalent, and one survives: the order at a start.

## Not changed

- No schema change, and neither migration list changed. The new fact (`default_at_head`) is read from the `audit` table as it is.
- No new HTTP error code, no new route, no new external dependency. The refusals use the existing codes `platform_key_unavailable`, `platform_key_mismatch`, `platform_key_shared`, `tenancy_records_mismatch` and `in_use`, and one new refusal code of the command, `session_moved` (SR-323), which no HTTP route answers.
- The marker gained one member, `default_head` (SR-320). The marker is written only by the command, which answers `not_available` in this release, so no stored marker lacks it.
- Tenancy is still refused at start, the shipped `READER_VERSION` is still 1, the CLI still answers `not_available`, and with `[tenancy]` absent no start reads the marker. The golden logs verify byte for byte.
