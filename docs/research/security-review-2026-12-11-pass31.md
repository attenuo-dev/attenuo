# Security review, pass 31

- Date: 2026-12-11
- Branch: `feat/tenancy-platform-writers` (read at `785cb79e`, fixed on top of main `5900e185` merged in; read again at `1a9b4edd`, fixed on top of it, then main `5f7195e6` (schema 21) merged in)
- Related: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) sections 6 and 10, [enabling tenancy and importing tenants](../design/tenancy-enable-and-import.md) (sections 3.5, 3.6 and 3.14, D4, D5, D16 and D17), [HTTP API](../reference/http-api.md), [threat model](../spec/threat-model.md)

## Scope and method

The writers of the platform's records on a store enabled for tenancy, which this release still refuses to turn on. In scope: the one choice point of the platform's records (`routes::platform_audit`, `AppState::platform_record_chain`) and the guard on the platform tools; the reloads' change units in a chain of the tenant tables (`ClusterStore::begin_change_in`); the takeover's promotion on the platform chain and the record of the digests in force signed with the platform key (D16); `cluster.takeover.default_sets` in the default chain (D17); `POST /admin/tenants/{tenant}/access` writing to the tenant's chain and the platform chain; the default tenant's keys reload and prune as the default tenant's routes, and their drop flags (D4, D5); and the mark `attenuo store enable-tenancy` puts in the store's marker.

The review read the branch twice from git objects only, at `785cb79e` and at `1a9b4edd`. It built nothing, ran nothing and executed no SQL. Each finding was then checked against the code before it was fixed. The fixes, their tests and the mutations below were built and run on this branch, on SQLite and on a real Postgres primary with a streaming standby.

The questions asked:

1. Does each platform record land in the platform chain once the store is enabled, and never in a tenant's chain, the default chain included?
2. Does the default tenant's key ever vouch for the platform's sets once the store is enabled, and does a takeover still compare the digests for real right after the enable?
3. When a write that names another write fails, does each chain say what came into force and what did not?
4. Do the route scope gate and the chain choice agree?

The first reading recorded six findings (SR-353 to SR-358) and asked for a set of checks to be pinned (SR-359, SR-360). Its verdict was to fix first; it found no exploitable path. The second reading confirmed the first fixes, found that the cluster route still checked the record of the digests in force the old way (SR-361), that the `deny` of `cluster.takeover.default_sets` was written after a commit that may have landed (SR-362), and that the mark the command reads could miss a record written while it ran (SR-363), and asked for two more checks to be pinned (SR-364). Its verdict was to fix first, small.

## Summary

| Severity | Found | Fixed (here) | Fixed in part | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 2 | 2 (SR-353, SR-354) | 0 | 0 | 0 |
| Low | 5 | 5 (SR-355, SR-356, SR-361 to SR-363) | 0 | 0 | 0 |
| Info | 5 | 5 (SR-357 to SR-360, SR-364) | 0 | 0 | 0 |
| **Total** | **12** | **12** | **0** | **0** | **0** |

The review rated SR-354 low to medium; it is counted as Medium here.

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-353 | Medium | `cluster_status::promote_on_postgres` | After a first takeover that finished the enable and then failed, every later takeover checked the old leader's record under the platform key only, so every set counted as differing and the operator's accept was blind | Fixed: decided per record, the last record before the enable named in the marker |
| SR-354 | Medium | D17, `promote_on_postgres` | A promotion that failed after `cluster.takeover.default_sets` left an `allow` of a change that never came into force | Fixed: a `deny` of the same tool follows, best effort |
| SR-355 | Low | `tenancy::access` | An append of `platform.access` that failed with its outcome open got no follow-up in its own chain | Fixed |
| SR-356 | Low | `cluster_status::own_report` | The node's report and the drift gauges checked the record under the `[issuer]` keys on an enabled store, so every node showed every set drifting | Fixed: the same check as the takeover |
| SR-357 | Info | `AppState`, route scope gate | The route scope gate and the chain choice keyed on two predicates | Fixed: a state that turns tenancy on over rules that run with tenancy off is refused |
| SR-358 | Info | as-built notes | Nothing reads the platform chain yet, which the notes did not say | Fixed: stated |
| SR-359 | Info | `routes::refuse_platform_tool_elsewhere`, change units | The guard on the platform tools did not cover the pending window, a takeover's held records, a reload's change unit or the promotion | Fixed |
| SR-360 | Info | tests, docs | Several checks were not pinned by a test, and several docs said what no code does | Fixed |
| SR-361 | Low | `cluster_status::cluster_status` | `GET /admin/cluster` still checked the record under the `[issuer]` keys, and derived its `drift` from that | Fixed |
| SR-362 | Low | `promote_unit`, D17 | The `deny` of `cluster.takeover.default_sets` was written after a promotion whose commit may have landed | Fixed: none when the outcome is open |
| SR-363 | Low | `postgres::enable_tenancy` | The record the command names could be one before a record written while it ran | Fixed: the table is locked against inserts before the snapshot |
| SR-364 | Info | tests | The exact place of the marked record, and the platform chain's follow-up of an access, were not pinned | Fixed |

## Findings

### SR-353: a blind accept after a failed first takeover (Medium, fixed)

- **What it was.** The first takeover after `attenuo store enable-tenancy` finishes the enable step and then compares the digests. It is always refused on the first takeover: the old leader ran with tenancy off, so its guard and tenant sets differ. The store was now enabled, and the next takeover checked the newest record of the digests in force, still the old leader's honest record signed with the `[issuer]` key, under the platform key only. It was logged as `cluster_in_force_signer`, every set counted as differing, `in_force_digests` was null, a `cluster.takeover.default_sets` record said the default tenant's keys, policies and agents changed when none did, and the operator's accept could not be checked against anything.
- **Fix.** Decided per record, not by the store's state when the takeover begins. On Postgres the command reads the newest `cluster_in_force` row and puts its epoch and seq in the marker (`TenancyMarker::pre_enable_in_force`). The marker is written once, by the schema owner's role only, and its digest is in both enable records, so the binding is as tamper-evident as the marker. On an enabled store a record counts when it verifies under the platform key, or when it is exactly that record and verifies under the `[issuer]` keys; any other record is refused (`cluster_status::check_in_force`, `cluster_in_force_signer`).
- **Tests.** `the_record_made_before_the_enable_is_checked_under_the_issuer_key_once` (a tenancy-off leader writes two records; the marker names the second; the first takeover is refused on the guard and tenants; the second, with the accept, compares for real and writes no `default_sets` record; the route and the report verify the marked record; the first record of the same epoch, and an `[issuer]` record written later, are refused); `the_record_before_the_enable_is_bound_to_the_records` (a marker that names another record differs from its records).

### SR-354: an `allow` of a change that never came into force (Medium, fixed)

- **What it was.** `cluster.takeover.default_sets` is appended to the default chain in its own transaction before the promotion's change unit in the platform chain. When the unit then failed, the node stepped down and the default chain kept an `allow` of a change that never came into force; the default tenant's operator could not see that.
- **Fix.** When the promotion fails, a `deny` of the same tool with the same arguments (so the same promotion id) and reason `promotion_not_recorded` follows, best effort. A crash between the two, or a failed `deny`, still leaves the `allow` alone; the next takeover sees the change again and writes another. D17's wording on the order is corrected. SR-362 narrows when the `deny` is written.
- **Tests.** `a_takeover_that_changes_the_default_agents_says_so_in_the_default_chain` (a trigger refuses the promotion; each `allow` has its `deny` with the same arguments' digest; then the takeover goes through).

### SR-355: an access append whose record may be in its chain (Low, fixed)

- **What it was.** `platform.access` writes the tenant chain's record, then the platform chain's. An append can fail with its outcome open (`AuditError::may_be_in_log`: the stores look the record up after a lost commit answer). A failed first append got no follow-up at all, and a failed platform append got a follow-up only in the tenant chain.
- **Fix.** `follow_ups` decides: the chain whose append failed gets a `deny` when its record may be in it, and the tenant chain always gets one once its record was written.
- **Tests.** `an_access_whose_first_record_may_be_in_the_chain_is_denied_there` (a commit that lands and loses its answer gives `allow` and `deny`; one that wrote nothing gives neither), `an_access_whose_platform_record_may_be_in_its_chain_is_denied_in_both` (SR-364), `a_follow_up_goes_to_each_chain_that_may_hold_the_record`.

### SR-356: the node's report under the `[issuer]` keys (Low, fixed)

- **What it was.** On an enabled store the node's own report and the drift gauges checked the record of the digests in force under the `[issuer]` keys, so every node reported every set as drifting every 5 seconds and real drift could not be told apart.
- **Fix.** `own_report` uses `check_in_force`, the takeover's check.
- **Tests.** `the_record_made_before_the_enable_is_checked_under_the_issuer_key_once` (`in_force_verified` and `drift` in the report).

### SR-357: two predicates for "tenancy is on" (Info, fixed)

The route scope gate keys on `AppState::tenancy()`, the chain choice on the store's rules. A real start cannot make them differ (tenancy on is refused at start), but nothing held them together. `state::same_tenancy_predicate` now refuses, when the state is built, to turn tenancy on over store rules that run with tenancy off. Only the tests' older seam turns tenancy on with no store rules. Test: `tenancy_on_needs_the_store_rules_on_too`.

### SR-358: nothing reads the platform chain yet (Info, fixed)

No route reads the platform chain: its records are written and kept, and the tests read them from the store. The as-built notes now say so, with the platform routes of section 3.8 still to come.

### SR-359: the guard on the platform tools (Info, fixed)

The guard refused a platform tool sent to a tenant's handle only once the store was enabled, and only in `audit_admin_in` and `append_taken`. It now also refuses in the pending window on a node that runs the store's rules with tenancy on, and in a takeover's held records, a reload's change unit and the promotion (`refuse_platform_tool_in_unit`). Every writer picks the right chain today, so the guard is a second line. Tests: `a_pending_platform_record_is_refused_not_written_to_the_default_chain`, `a_taken_platform_record_through_a_tenants_handle_is_not_written`, `a_change_unit_of_a_platform_tool_in_another_chain_is_refused`.

### SR-360: checks not pinned, and docs that said too much (Info, fixed)

Pinned: the signer of every writer of the digests in force (`every_record_of_the_digests_in_force_is_signed_with_the_platform_key`); the drop flags of a console session with a default-tenant role (`a_session_with_a_default_role_needs_the_record_of_a_drop_flag`); a platform handle built by hand in the source scan (`only_the_choice_point_names_the_platform_chains_handle`). Corrected: design section 3.5 named a function that does not exist and a source test that does something else; section 3.14 and the changelog on the first takeover; D4 and D16 on what no server writer does yet; the `grant_access` doc comment; and the HTTP reference, which said every record of the digests in force is signed with the leader's issuer key.

### SR-361: the cluster route under the `[issuer]` keys (Low, fixed)

- **What it was.** SR-356 changed the node's report, but `GET /admin/cluster` still checked the newest record with `row.verify(keys)` under the `[issuer]` keys and derived its `drift` from that: on an enabled store it showed a platform-signed record as not verified and every set as drifting.
- **Fix.** The route uses `check_in_force`. The key ceilings the route lists are the default chain's, which the `[issuer]` key signs on an enabled store too, so they are still checked under it.
- **Tests.** `the_record_made_before_the_enable_is_checked_under_the_issuer_key_once` asserts the route's body: the marked record verified, then the platform-signed record verified with no drift, then an unmarked `[issuer]` record not verified.

### SR-362: a `deny` after a commit that may have landed (Low, fixed)

- **What it was.** `promote_unit` turned every failure into text, so the `deny` of SR-354 was written also when the unit's commit gave no answer. Checked in the audit crate: `ClusterChange::commit` on a lost commit answer looks the record up, and answers `OutcomeUnknown { found: true }` when it found it (the unit is written), `OutcomeUnknown { found: false }` when the lookup could not tell, and the commit's own error only when the record is surely absent. In the first two cases the promotion may be in force, and the `deny` would say it is not.
- **Fix.** `promote_unit` keeps whether the outcome is open (`UnitFailed`), and `owed_deny` owes the `deny` only after a promotion that is surely not written, the same rule as the follow-ups of `platform.access`.
- **Tests.** `a_default_sets_deny_is_owed_only_when_the_promotion_is_surely_not_written`; the D17 test above for a promotion surely not written.
- **Not pinned.** The open outcome inside `promote_unit` itself: the store's commit fault hook takes the next commit, which is the `allow`'s, so no test reaches the unit's commit with it (mutation table, T5).

### SR-363: the mark could miss a record written while the command ran (Low, fixed)

- **What it was.** The command locks the lease row, but an insert into `cluster_in_force` locks the `cluster_epoch` row and never the lease's. A node whose lease had run out but that had not stepped down could commit a record after the command's snapshot was taken, and the `REPEATABLE READ` snapshot is fixed at the first statement. The marker then named an older record, and the newest one was refused once the store was enabled: it failed closed, but the accept was blind again.
- **Fix.** A real run takes `LOCK TABLE cluster_in_force IN SHARE MODE` in the same batch as its `BEGIN`, before any statement takes the snapshot (`SET LOCAL` and `LOCK TABLE` take none). An insert's `ROW EXCLUSIVE` conflicts with `SHARE`, so a record being written when the command began is waited for, and the snapshot taken after the lock is granted sees it; no record is added until the commit. A record added after the commit is not the marked one and is refused, which fails closed. A dry run takes no lock (a read-only transaction may not).
- **Tests.** `the_mark_names_a_record_committed_while_the_command_waits` (a second session holds an insert open; the command waits on the table lock; once the insert commits, the marker names it). A mutation that takes the lock after the snapshot fails it too (T7).

### SR-364: two checks not pinned (Info, fixed)

The marked record must match by epoch and seq both: a test now refuses the first record of the same epoch, signed with the same key, on a store whose marker names the second, and an `[issuer]` record at a later place. The platform chain's follow-up of an access (`if platform_too`) had no test: a test-only hook now arms a lost commit answer just before the platform chain's append, and both chains get their `deny`.

## Not covered

- The rollback check, the signer and the record format gates, which this branch does not change.
- The Vault signer path of the platform key.
- Most test bodies: the review read the tests' names and a few bodies.
- The review ran nothing and executed no SQL; every behaviour it reports was read from the code and then checked here by a test, as each finding says.

## Mutations

Each new check was broken in the smallest way and the named tests run; the change was undone after each. The Postgres ones ran on a real Postgres primary with a streaming standby.

After the first reading:

| Rule broken | Test that failed |
|---|---|
| The command binds no record (SR-353) | `the_record_made_before_the_enable_is_checked_under_the_issuer_key_once` |
| Any `[issuer]`-signed record counts on an enabled store | `a_promotion_on_an_enabled_store_is_the_platforms_and_signed_with_its_key` |
| The marked record never counts | `the_record_made_before_the_enable_is_checked_under_the_issuer_key_once` |
| The node's report checks under the `[issuer]` keys (SR-356) | `the_record_made_before_the_enable_is_checked_under_the_issuer_key_once` |
| The node does not read the mark | `the_record_made_before_the_enable_is_checked_under_the_issuer_key_once` |
| No `deny` of `default_sets` after a failed promotion (SR-354) | `a_takeover_that_changes_the_default_agents_says_so_in_the_default_chain` |
| No follow-up when the first access append may be in its chain (SR-355) | `a_follow_up_goes_to_each_chain_that_may_hold_the_record`, `an_access_whose_first_record_may_be_in_the_chain_is_denied_there` |
| The first append's follow-up not written | `an_access_whose_first_record_may_be_in_the_chain_is_denied_there` |
| A follow-up after every failed first append | `a_follow_up_goes_to_each_chain_that_may_hold_the_record`, `an_access_whose_first_record_may_be_in_the_chain_is_denied_there` |
| No follow-up in the platform chain | `a_follow_up_goes_to_each_chain_that_may_hold_the_record` |
| The guard ignores the pending window (SR-359) | `a_pending_platform_record_is_refused_not_written_to_the_default_chain` |
| The change units' guard passes the default chain | `a_change_unit_of_a_platform_tool_in_another_chain_is_refused` |
| The taken actions' guard removed | `a_taken_platform_record_through_a_tenants_handle_is_not_written` |
| A change recorded alone signed with the `[issuer]` key (SR-360) | `every_record_of_the_digests_in_force_is_signed_with_the_platform_key` |
| A reload's record made again signed with the `[issuer]` key | `every_record_of_the_digests_in_force_is_signed_with_the_platform_key` |
| Tenancy on over store rules with tenancy off accepted (SR-357) | `tenancy_on_needs_the_store_rules_on_too` |
| A platform handle built by hand in a handler | `only_the_choice_point_names_the_platform_chains_handle` |
| A console session keeps the break-glass rule | `a_session_with_a_default_role_needs_the_record_of_a_drop_flag` |
| The mark left out of the marker's text | `the_record_before_the_enable_is_bound_to_the_records` |

All 19 fail a named test.

After the second reading:

| Rule broken | Test that failed |
|---|---|
| `GET /admin/cluster` checks under the `[issuer]` keys only (SR-361) | `the_record_made_before_the_enable_is_checked_under_the_issuer_key_once` |
| Any mark lets any `[issuer]` record in (SR-364) | `the_record_made_before_the_enable_is_checked_under_the_issuer_key_once` |
| The mark matched on its epoch only | `the_record_made_before_the_enable_is_checked_under_the_issuer_key_once` |
| A `deny` owed after an open commit (SR-362) | `a_default_sets_deny_is_owed_only_when_the_promotion_is_surely_not_written` |
| The promotion's open commit read as not written | none: survived. The store's commit fault takes the next commit, which is the `allow`'s, so no test reaches the unit's commit with it |
| The enable command takes no lock (SR-363) | `the_mark_names_a_record_committed_while_the_command_waits` |
| The lock taken after the snapshot | `the_mark_names_a_record_committed_while_the_command_waits` |
| No platform follow-up after an open platform append (SR-364) | `an_access_whose_platform_record_may_be_in_its_chain_is_denied_in_both` |

Of the 8, 7 fail a named test and one survives: the open outcome inside the promotion's unit.

## Not changed

- No schema change. The marker gained one member, `pre_enable_in_force`, left out of its text when empty, so markers written before read as they did.
- No new HTTP error code, no new route, no new external dependency. One new reason, `promotion_not_recorded`, on a `deny` record.
- Tenancy is still refused at start, the shipped `READER_VERSION` is still 1, and with `[tenancy]` absent every record is written as before.
