# Security review, pass 32

- Date: 2026-12-11
- Branch: `feat/tenancy-cluster-digests` (read at its first head, fixed on top of main `9c81911e` merged in; read again at `1b77324c`, fixed on top of it, then main `5f7195e6` (schema 21) and `d25079a0` merged in)
- Related: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) sections 6 and 10, [enabling tenancy and importing tenants](../design/tenancy-enable-and-import.md) (section 4.7, D16 and D18), [multi-tenancy plan](../design/multi-tenancy-plan.md), [HTTP API](../reference/http-api.md#cluster-status), [threat model](../spec/threat-model.md)

## Scope and method

The keys of the tenants and of the platform chain in the cluster's digests, which this release still refuses to turn on. In scope: the digests `tenant-keys:<name>` and `platform-keys` in memory and on disk (`cluster_status::Digests`, `in_memory`, the bounded reads of the key files at each report), the drift counters of the guard and the tenants, `files.key_errors`, the record of the digests in force around a tenant's keys reload and a tenants reload (`record_ahead`, `InForceAhead`, `record_in_force_now`), a tenant whose key a takeover cannot read (`Leadership::kept_keys`), and the platform chain's key at a takeover (`tenancy::platform::at_takeover`, `finish_takeover`, `cluster_status::promote`). Only a server started through the test seams reaches any of it; with `[tenancy]` absent the digests, `GET /admin/cluster` and the metrics are as before.

The review read the branch twice from git objects only. It built nothing, ran nothing and executed no SQL. Each finding was then checked against the code before it was fixed. The fixes, their tests and the mutations below were built and run on this branch, on SQLite and on a real Postgres primary with a streaming standby.

The questions asked:

1. Does a digest carry a key, a `kid`, a path, or anything else an attacker could use that the existing digests do not?
2. Can a node come to enforce keys that the digests in force do not name, by a reload, a failed write or a crash?
3. Does a takeover change anything that cannot be taken back before every digest is compared?
4. Does one tenant's unreadable key change what happens to the others, or to the takeover?

The first reading recorded five findings (SR-365 to SR-369) and asked for a bound on the key reads and for several checks to be pinned (SR-370, SR-371). Its verdict was to fix first; it found no exploitable path. The second reading confirmed the first fixes and found that the digest kept for a tenant with an unreadable key did not bind what a later reload gave it (SR-372), that the early compare of the platform key passed a record of the digests in force that did not verify (SR-373), that the platform key still went on the chain before the full compare in one case (SR-374), and that a failed record of the digests in force after a given-up reload was only logged (SR-375), and asked for three smaller changes (SR-376) and a test fix (SR-377). Its verdict was to fix first, small.

## Summary

| Severity | Found | Fixed (here) | Fixed in part | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 3 | 3 (SR-365, SR-366, SR-372) | 0 | 0 | 0 |
| Low | 6 | 6 (SR-367 to SR-369, SR-373 to SR-375) | 0 | 0 | 0 |
| Info | 4 | 4 (SR-370, SR-371, SR-376, SR-377) | 0 | 0 | 0 |
| **Total** | **13** | **13** | **0** | **0** | **0** |

The review rated SR-366 medium to low; it is counted as Medium here.

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-365 | Medium | `tenancy::key_reload`, `cluster_status` | A tenant's keys reload swapped its keys before the digests in force named them, so a failed write or a crash let a standby with the old key files take over | Fixed: recorded ahead of the swap, refused when that fails |
| SR-366 | Medium | `Digests::set_tenant_keys` | With `[tenancy.vault]` the digest was of the pin, so two nodes that loaded different versions of a `latest` key compared equal | Fixed: in memory, the `kid`s loaded |
| SR-367 | Low | `files.key_errors` | A duplicate key's error text printed its `kid` into the report and `GET /admin/cluster` | Fixed: a code only |
| SR-368 | Low | `platform::at_takeover` | The platform key was installed, and on a pending store the step's records written, before the digests were compared | Fixed: see SR-374 |
| SR-369 | Low | takeover | One tenant's unreadable or late key refused the whole takeover, against the rule that such a tenant is held and the takeover goes on | Fixed: the tenant is served with no keys and keeps the keys digest in force |
| SR-370 | Info | `keys_on_disk` | Every report read every tenant's key files in turn, with no bound | Fixed: 16 at a time, 5 seconds, `unchecked` after |
| SR-371 | Info | tests, docs | Several checks were not pinned by a test, and several docs said what no code does | Fixed |
| SR-372 | Medium | `Leadership::kept_keys`, reloads | A tenant kept at a takeover could be given other keys by a tenants reload (one made for it) or its own keys reload, with no compare against the kept digest | Fixed: only keys of the kept digest, `tenant_keys_not_in_force` otherwise |
| SR-373 | Low | `platform_keys_before_install` | A record of the digests in force that did not verify or parse passed the early compare of the platform key | Fixed: the early compare is gone, and the promotion's compare counts it as every set differing |
| SR-374 | Low | `platform::at_takeover`, `promote` | An acceptance armed for the right record but other files passed the early compare, and the platform key then went on the chain (and the step's records were written) before the promotion refused | Fixed: compared at the promotion, put on the chain after |
| SR-375 | Low | `InForceAhead` | When a reload was given up and the digests in force could not be written again, they named keys never loaded, and only a log line said so | Fixed: the report retries, and a gauge says so |
| SR-376 | Info | `kept_keys`, `settle_keys`, the refusal record | A kept digest of a tenant no longer loaded stayed; read paths changed the kept digests; the early refusal wrote no record | Fixed, the last stated |
| SR-377 | Info | tests | A test of the tenants' export raced the sink's counter and read an at-least-once sink as exactly-once | Fixed |

## Findings

### SR-365: keys in force before the digests named them (Medium, fixed)

- **What it was.** A tenant's keys reload wrote its record in the tenant's chain and swapped the keys, and only then wrote the digests in force. A failed write was logged; a crash in between left no trace. The digests in force kept naming the old keys, so a standby that still held the old key files compared equal, took over and signed the tenant's chain with a key the chain had already left.
- **Fix.** On a leader on Postgres, the digests in force naming the new keys are written before the reload's record and its swap (`cluster_status::record_ahead`), under the in-force lock, with an overlay (`Leadership::in_force_ahead`) that every other write of the digests in force made meanwhile also carries. When that write fails the reload is refused, `503 cluster_in_force_unrecorded`, with nothing changed. When the reload ends, made or given up, the overlay goes and the digests of what is in memory are written again (SR-375). A crash after the write leaves the new keys named, so a standby with the old files is refused: it fails closed. A tenants reload writes its digests in force in the same unit as its record, as before.
- **Tests.** `a_tenant_keys_reload_is_refused_when_its_keys_cannot_be_recorded_in_force`, `a_leader_lost_after_a_keys_reload_recorded_in_force_leaves_the_new_keys_in_force`, `a_tenant_that_loses_its_keys_to_a_keys_reload_is_recorded_without_keys`.

### SR-366: a Vault pin compared in place of the keys loaded (Medium, fixed)

- **What it was.** With `[tenancy.vault]` the tenant's digest was a digest of its pin on both sides. A pin with `key_version = "latest"` is resolved when the key is read, so two nodes that read it at different times could hold different keys and still compare equal.
- **Fix.** In memory the digest is of the `kid`s of the keys loaded, as for key files. On disk a pinned Vault key is `unchecked` (the report does not call Vault) and one with no pin is `nokey`.
- **Tests.** `a_tenants_keys_digest_is_of_the_keys_it_loaded` (a pinned tenant and a pinned platform key), `on_disk_a_vault_key_is_not_read_and_key_files_are`.

### SR-367: a `kid` in `files.key_errors` (Low, fixed)

The error of a duplicate key named its `kid`, and the report row and `GET /admin/cluster` carried the text. The platform chain's `kid` is not published anywhere else. `files.key_errors` now holds an error code per name (`key_file_unreadable`, `key_file_invalid`, `key_duplicate`, `keys_signer_failed`) and nothing else. Test: `a_reports_key_errors_are_codes_only` (no `kid`, no path).

### SR-368: the platform key on the chain before the compare (Low, fixed)

At a takeover the platform key read was judged, installed and, on a pending store, given the step's records before any digest was compared, and a refusal did not take it back, unlike a tenant's keys. The first fix compared `platform-keys` early, before the install; SR-374 found a case it missed, and its fix replaces the early compare.

### SR-369: one tenant's key refused the takeover (Low, fixed)

- **What it was.** A tenant whose key the standby could not read, or not in time, was `nokey` in memory, which differs from the digest in force, so the whole takeover was refused. The plan's rule is the opposite: that tenant fails closed and the takeover goes on.
- **Fix.** Such a tenant is `unreadable` in memory and is served with no keys. At the promotion the node keeps the tenant's digest from the record in force, when that record verifies (`Leadership::kept_keys`), so neither this takeover nor the next compares keys it never read.
- **Tests.** `a_takeover_goes_on_without_a_tenants_unreadable_or_late_key`, `a_takeover_reads_every_tenants_keys_again`.

### SR-370: unbounded reads of the key files (Info, fixed)

Each report, every 5 seconds, and each `GET /admin/cluster` read every tenant's key files in turn. They are now read at most 16 at a time within 5 seconds; a tenant whose files were not read by then, or whose files an earlier report is still reading, is `unchecked`, which is not drift. Test: `a_reports_reads_of_key_files_are_bounded`.

### SR-371: checks not pinned, and docs (Info, fixed)

Pinned: the sort of the `kid`s in a keys digest (`a_keys_digest_holds_kids_only_in_any_order`, `the_platform_keys_digest_is_of_the_key_on_the_chain`), the digest of a tenant held by `allow_hold_unjudged` (`a_keys_reload_can_drop_a_key_and_hold_the_tenant_while_the_sink_is_down`), a hold keeping the digest its entry had (`a_hold_keeps_the_keys_the_entry_had`), the tenants that lose their keys to another tenant recorded as `nokey`, and the digest a takeover holds for a chain it cannot judge (`a_takeover_holds_a_chain_it_cannot_judge_under_the_keys_it_reads_again`). A stale comment in the keys reload, the HTTP reference on Vault keys, and the "fails closed" wording in the design, the plan and the changelog were corrected.

### SR-372: a kept digest that did not bind a later reload (Medium, fixed)

- **What it was.** After a takeover kept a tenant's digest from the record in force (SR-369), a tenants reload on that leader read the tenant's keys as a first load, which makes a signing key when the file is missing, and the tenant's own keys reload loaded whatever its files held. Either gave the tenant keys that no one compared with the kept digest, and the kept entry then went. An attacker who could write a key file of that tenant on the leader could have it signing with that key, recorded as in force, with no refusal anywhere.
- **Fix.** While a tenant has a kept digest it is given only keys of that digest (`cluster_status::kept_refusal`). A tenants reload makes no key for it (`key_reload::read_first_keys`) and leaves it with no keys when its files give others; its keys reload is refused, `422 tenant_keys_not_in_force`. Neither changes the digests in force. Its key files put back as the last leader had them, a tenants reload puts them in force and the kept digest goes. Other keys go in force only at a takeover an operator accepts with `--accept-cluster-digests`: that is the one explicit step, chosen over a flag of the keys reload because that reload's flags waive checks of the tenant's own chain, which is not what is in question here, and because the route is not reached for a tenant with no keys. Disabling the tenant drops the kept digest, a change an operator makes and that is recorded.
- **`previous/`.** A tenant's `previous/` directory accepts public PEMs, so a planted signing key beside a public copy of the old key passes the takeover's judgement of the chain, which only asks that the keys can verify the chain's checkpoints. The keys digest is what catches it: it names the signing `kid`, so the planted key differs from the kept digest.
- **Tests.** `a_tenant_kept_at_a_takeover_gets_only_the_keys_in_force` (for a tenant left enabled and one disabled: the right key restored is taken and the kept entry goes; another key planted beside a public copy of the old one is refused and the digests in force do not change; a missing key file makes nothing).

### SR-373: an unverified record passed the early compare (Low, fixed)

The early compare of the platform key returned success when the newest record of the digests in force did not verify or did not parse. The early compare is gone (SR-374). The promotion's compare counts such a record as every set differing, which only an acceptance of exactly these files over that record lets through. Test: `a_takeover_over_a_record_that_does_not_verify_puts_no_platform_key_on_the_chain`.

### SR-374: the platform key on the chain before the full compare (Low, fixed)

- **What it was.** An acceptance armed for the newest record but for other files passed the early compare of `platform-keys`, which looked at the record's place only. The platform key was then installed, its signer and trust replaced in memory and not restored, and on a pending store the step wrote the platform chain's first record naming this node's key, all before the promotion refused for the other sets.
- **Fix.** The takeover reads the platform key and holds it to the rules (`at_takeover` returns it), and changes nothing. The promotion compares every digest with `platform-keys` set to the key read; only when they pass or are accepted is the platform chain judged under that key, the key installed and, on a pending store, the step finished (`finish_takeover`), then the promotion written. A takeover refused for its digests leaves the platform chain as it was. The record in force is checked with the key read as the enabled store checks it: under that key, or under the `[issuer]` keys for the one record the store's marker names (`check_in_force_at_takeover`), on a pending store too. The records of the takeover's reloads are held for its promotion, as always; while a takeover holds them the platform chain's handle is given on a pending store too (`cluster_status::holding`), and nothing is appended through it before the promotion. So the first takeover after the enable command is now refused before the step, and still compares the digests for real against the marked record (SR-353 of pass 31).
- **Tests.** `a_takeover_refused_for_its_digests_writes_nothing_of_the_platform_chain` (a pending store: no platform record, no record of the step, no key on the chain, the store still pending; accepted, the next try does all of it), `a_standby_with_another_platform_key_refuses_the_takeover`, `the_record_made_before_the_enable_is_checked_under_the_issuer_key_once`.

### SR-375: a failed record after a given-up reload (Low, fixed)

When a reload that wrote its digests ahead (SR-365) was given up, and the digests of what is in memory could not be written again, the digests in force named keys never loaded, and only a log line said so. A failed write now sets the gauge `cluster_in_force_unrecorded` to 1 and the report's `in_force_unrecorded` to true, and the leader's report, every 5 seconds, writes them again in its term until it can; a node that no longer leads clears the mark, since the next leader records its own. Test: `a_leader_records_the_digests_in_force_again_after_a_failed_record`.

### SR-376: kept digests of absent tenants, read paths, and the refusal record (Info, fixed)

A kept digest of a tenant that is no longer loaded now goes after each reload's swap (`prune_kept`). The read paths (the report, `GET /admin/cluster`) apply the kept digests without changing them (`settle_keys`). The early refusal of SR-368 wrote no record; it is gone, and a takeover refused for its digests writes the promotion's `deny`. That `deny` is a platform record: on a store this node already holds as enabled it goes to the platform chain; on a pending store it is written nowhere, since a platform record has no chain before the step and the refused takeover does not take it. The refusal is then in the server log and in `cluster_takeover_digest_mismatches_total`, as the design and the HTTP reference say.

### SR-377: a test read an at-least-once sink as exactly-once (Info, fixed)

`each_tenants_export_sends_its_own_chain_only` asserted the delivered-records counter right after the sink's cursor reached the head, but the sink commits the cursor before it counts, and it asserted that each hook received exactly its chain although the sink delivers at least once. The counter is now awaited, and each hook must have received every record of its own chain, first deliveries in the chain's order, and nothing of another chain.

## Pinned checks

- No digest holds a key or a `kid`: a keys digest is a SHA-256 of sorted `kid`s, which are themselves digests of public keys; `nokey`, `unreadable` and `unchecked` are the only other values. `files.key_errors` holds codes only. `a_standby_with_another_tenant_key_refuses_the_takeover` and `a_reports_key_errors_are_codes_only` check that no `kid` and no PEM appears in the report or the digests in force.
- Who reads them: an `admin` of the platform (`GET /admin/cluster` is a platform route) and anyone who can read the cluster tables in the database. A tenant's operators do not.

## Not covered

- The tenant's policy reload still writes the digests in force after its swap, as before this branch; a failure there is now retried by the report (SR-375), but the window before the write is not closed.
- A Vault key is never read by the reports, so a node's Vault keys are compared only at a takeover, in memory.
- Tenancy is still refused at start: nothing here is reachable on a real server.

## Mutations

Each rule was broken by hand, one at a time, and the named tests were run on Postgres.

| Rule broken | Test that failed |
|---|---|
| A failed write ahead ignored (SR-365) | `a_tenant_keys_reload_is_refused_when_its_keys_cannot_be_recorded_in_force` |
| No write ahead | `a_leader_lost_after_a_keys_reload_recorded_in_force_leaves_the_new_keys_in_force` |
| The overlay not applied | both above |
| No write again when the overlay ends | `a_tenant_that_loses_its_keys_to_a_keys_reload_is_recorded_without_keys` |
| A loaded Vault key gives a constant digest (SR-366) | `a_tenants_keys_digest_is_of_the_keys_it_loaded` |
| A pinned Vault key on disk is `nokey` | `on_disk_a_vault_key_is_not_read_and_key_files_are` |
| `key_errors` carry the error text (SR-367) | `a_reports_key_errors_are_codes_only` |
| An unreadable key in memory is `nokey` (SR-369) | `a_takeover_goes_on_without_a_tenants_unreadable_or_late_key`, `a_tenants_keys_digest_is_of_the_keys_it_loaded` |
| The kept digest not applied | `a_takeover_goes_on_without_a_tenants_unreadable_or_late_key`, `a_tenant_kept_at_a_takeover_gets_only_the_keys_in_force` |
| Reads already in flight ignored (SR-370) | `a_reports_reads_of_key_files_are_bounded` |
| The report waits for every read | `a_reports_reads_of_key_files_are_bounded` |
| The `kid`s left unsorted (SR-371) | `a_keys_digest_holds_kids_only_in_any_order`, `the_platform_keys_digest_is_of_the_key_on_the_chain` |
| A hold by the keys reload keeps no digest | `a_keys_reload_can_drop_a_key_and_hold_the_tenant_while_the_sink_is_down` |
| A hold drops its entry's digest | `a_hold_keeps_the_keys_the_entry_had` |
| A chain not judged drops the digest read | `a_takeover_holds_a_chain_it_cannot_judge_under_the_keys_it_reads_again` |
| The kept digest not checked (SR-372) | `a_tenant_kept_at_a_takeover_gets_only_the_keys_in_force` |
| A key made for a kept tenant | `a_tenant_kept_at_a_takeover_gets_only_the_keys_in_force` |
| No check in the tenants reload | `a_tenant_kept_at_a_takeover_gets_only_the_keys_in_force` |
| No check in the keys reload | `a_tenant_kept_at_a_takeover_gets_only_the_keys_in_force` |
| `tenant_keys_not_in_force` read as `nokey` | `a_tenant_kept_at_a_takeover_gets_only_the_keys_in_force` |
| The promotion keeps every tenant's digest | `a_tenant_kept_at_a_takeover_gets_only_the_keys_in_force` |
| The kept digest applied over any value | `a_tenant_kept_at_a_takeover_gets_only_the_keys_in_force` |
| No prune after a tenants reload (SR-376) | `a_tenant_kept_at_a_takeover_gets_only_the_keys_in_force` |
| The prune keeps tenants no longer loaded | `a_tenant_kept_at_a_takeover_gets_only_the_keys_in_force` |
| A read path changes the kept digests | `a_tenant_kept_at_a_takeover_gets_only_the_keys_in_force` |
| The platform key installed before the compare (SR-374) | `a_takeover_refused_for_its_digests_writes_nothing_of_the_platform_chain`, `a_standby_with_another_platform_key_refuses_the_takeover`, `a_takeover_over_a_record_that_does_not_verify_puts_no_platform_key_on_the_chain` |
| The compare made with the key installed, not the key read | `a_standby_with_another_platform_key_refuses_the_takeover` |
| The record in force checked as on a store not enabled | `a_standby_started_before_the_enable_finished_takes_over` |
| A takeover's held records refused the platform chain on a pending store | `a_takeover_finishes_turning_tenancy_on_before_its_promotion`, `a_takeover_refused_for_its_digests_writes_nothing_of_the_platform_chain` |
| The platform chain given outside a takeover's hold | `a_pending_platform_record_is_refused_not_written_to_the_default_chain` |
| A record in force that does not verify compares equal (SR-373) | `a_takeover_over_a_record_that_does_not_verify_puts_no_platform_key_on_the_chain` (every set counted as differing) |
| No write again from the report (SR-375) | `a_leader_records_the_digests_in_force_again_after_a_failed_record` |
| A failed write not marked | `a_leader_records_the_digests_in_force_again_after_a_failed_record` |
| The gauge always 0 | `a_leader_records_the_digests_in_force_again_after_a_failed_record` |

Every mutation fails a named test.

## Not changed

- No schema change, no new route, no new external dependency.
- One new error code, `422 tenant_keys_not_in_force`, and one new gauge, `cluster_in_force_unrecorded`. A takeover's tenant keys reload refusal `503 cluster_in_force_unrecorded` uses an existing code.
- Tenancy is still refused at start, and with `[tenancy]` absent the digests, `GET /admin/cluster` and the metrics are as before.
