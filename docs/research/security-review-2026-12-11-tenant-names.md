# Security review, pass 34

- Date: 2026-12-11
- Branch: `feat/tenancy-retire-names` (PR #542; read at `5e89cc79`, fixed on top of main `a3b49f4e` merged in; read again at `b8c0870e`, with main `b5610614` merged in)
- Related: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) section 12, [enabling tenancy and importing tenants](../design/tenancy-enable-and-import.md) (section 4.4), [HTTP API](../reference/http-api.md#tenant-names), [configuration](../reference/config.md), [threat model](../spec/threat-model.md)

## Scope and method

The tenant name guard, which this release still refuses to turn on. In scope: the `tenant_names` table on both stores and its store methods (`tenant_names`, `tenant_names_serve`, `tenant_name_retire`, `tenant_name_reuse`, `tenant_name_counts`), the guard at a start, at each tenants reload and at a takeover (`tenancy::names::Guard`), a name's last act and its twin in the platform's records, the retire route `POST /admin/tenants/{tenant}/retire`, `[[tenancy.reuse_names]]` with its confirmation and key check, the crash repairs, and the SQLite store's memory of the platform chain's head. Only a server started through the test seams reaches any of it.

The review read the branch twice, from the worktree. It built nothing, ran nothing and executed no SQL. Each finding was then checked against the code before it was fixed. The fixes, their tests and the mutations below were built and run on this branch, on SQLite and on a real Postgres primary with a streaming standby.

The questions asked:

1. Can a retired name be served again without the operator's confirmation, or for another party?
2. Can a retire, a crash or a failed write leave a cluster that cannot elect a leader, or a node that serves what the store says is retired?
3. Does the record of an act agree with what the store did, whatever fails in between?
4. What can someone who writes the store without the server's keys do?

The reading recorded one High finding (SR-391), one Medium (SR-392), four Low (SR-393 to SR-395, SR-397) and four Info (SR-396, SR-398 to SR-400). Its verdict was to fix first: SR-391 before tenancy can be turned on, and SR-392 and SR-393 by a code change or by claims that say what the code does. Nothing here is reachable today, since `[tenancy] enabled = true` is still refused at start.

The second reading confirmed the fixes and recorded one Low finding (SR-401: an unknown outcome of a retire that in fact did not commit drops the tenant from memory and from the digests in force while its row stays `served`) and two Info (SR-402, SR-403). Its verdict was to merge after a docs fix; the three are open, and the way out of SR-401 is documented.

## Summary

| Severity | Found | Fixed (here) | Fixed in part | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 1 | 1 (SR-391) | 0 | 0 | 0 |
| Medium | 1 | 0 | 1 (SR-392) | 0 | 0 |
| Low | 5 | 2 (SR-395, SR-397) | 2 (SR-393, SR-394) | 0 | 1 (SR-401, open) |
| Info | 6 | 3 (SR-398 to SR-400) | 0 | 0 | 3 (SR-396, SR-402, SR-403, stated, open) |
| **Total** | **13** | **6** | **3** | **0** | **4** |

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-391 | High | `tenancy::names::retire`, `cluster_status` | A retire with no tenants reload after it left the tenant in the leader's registry and in the digests in force, so every later takeover, which refuses the retired directory, ended in `cluster_digest_mismatch` on every node | Fixed: the retire drops the tenant at once and writes the digests in force without it in its own change unit |
| SR-392 | Medium | `Guard::retired`, `keys_verify` | The reuse key check finds the keys by the name, so it shows that the key files under the name still verify the old chain, not that the party who supplied the directory holds them; the docs claimed the second | Fixed in part: every claim says what the check proves; open before tenancy is turned on |
| SR-393 | Low | `NameCounts::digest` | The confirmation bound only the name and nine counts: one taken for some files served others, and for a never-used name it could be worked out before the retire | Fixed in part: the retire's record id and the files' digest are bound; the chain's hash is not, and time makes a confirmation stale |
| SR-394 | Low | `retire_under_lock` | A retire answered `admin_action_not_audited` when the store could not tell whether its record landed may still have retired the name | Fixed in part: the tenant is dropped as retired (fail closed) and the docs say so; the answer stays |
| SR-395 | Low | tenants reload, `tenant_names_unavailable` | A reload that failed after the guard wrote answered "nothing changed" though name rows and repaired acts stayed | Fixed: the messages and docs say what stays |
| SR-396 | Info | SQLite store | Whoever writes the SQLite file without keys can delete the unsigned tail that holds a retire, forge a reuse pair, or delete a row | Stated: open before tenancy is turned on |
| SR-397 | Low | `Guard::run` | The crash repair of a served row whose last act retired it stored the row's old record id, not the retire's | Fixed |
| SR-398 | Info | tests | The twin's tool, kind and decision, the newest act by seq, the passing over of twinless records and the end of a refused tenant's grants were not pinned | Fixed: tests |
| SR-399 | Info | source guards | The trust guard and the platform-tenant guard each gained an entry wider than needed | Fixed: both entries gone |
| SR-400 | Info | docs | Several docs said what no code does | Fixed |
| SR-401 | Low | `retire_under_lock` | An unknown outcome that in fact did not commit drops the tenant from memory and the digests in force while its row stays `served`, so a takeover before the next reload ends in `cluster_digest_mismatch` | Open before tenancy is turned on; a tenants reload is the way out |
| SR-402 | Info | `retire_under_lock` | A failed tenant-chain append records the unchanged digests in force again, with the in-force lock held across the append | Open, harmless |
| SR-403 | Info | tenant import | The import's retired-name check reads the row only, so on SQLite a served row whose last act retired the name accepts an import | Open before the tenant import is turned on |

## Findings

### SR-391: a retire left the tenant in the digests in force (High, fixed)

- **What it was.** A tenants reload records `tenant:<name>` (and the keys' digest) in the digests in force for every tenant with a spec, disabled ones too. The retire changed the row and wrote the records but left the leader's registry and the digests in force alone. When the leader then stopped before any tenants reload, every node's takeover refused the directory (the guard refuses every directory under a retired name), dropped its spec, computed digests with no `tenant:<name>`, and ended in `cluster_digest_mismatch`: no node led until an operator passed `--accept-cluster-digests`. Removing the directory did not help.
- **Fix.** The retire now drops the tenant from the registry as a reload that refuses its directory would: no spec, no platform access grant, `last_error` naming `tenant_name_retired` (`tenancy::names::drop_retired`). On a leader on Postgres the platform chain's change unit also writes the digests in force without the tenant (`cluster_status::in_force_unit`, `Digests::drop_tenant`), under the in-force lock, with the record, the row and the cursors. When the outcome is unknown the tenant is dropped all the same and the digests of memory are written again as the lock is released. The retire takes no keyring lock, so the lock order of the reloads stands. A second retire is now answered `tenant_name_retired` before the disabled check, since the registry no longer holds a spec for the tenant.
- **Tests.** `a_takeover_after_a_retire_with_no_reload_leads` (Postgres: retire, no reload, a takeover by another node leads), `a_retire_drops_the_tenant_from_the_registry_at_once` (SQLite).

### SR-392: the reuse key check does not bind the party (Medium, fixed in part)

- **What it is.** The keys for the check are found by the tenant's name (`<keys_directory>/<name>/signing.pem` and `previous/`, or Vault `<key_prefix><name>`), never from the directory's own files, and a retire leaves them in place. So a new party's directory dropped under a retired name, with the confirmation copied from the refusal, passes: the check reads the old tenant's keys. It verifies a signature against the JWKS, which includes `previous/*.pem`, which may be public keys only.
- **Decision.** A proof by the party, such as a signature over the confirmation by the current signing key, was considered and not built: the signing key is a server-held file under the name, the same file the check reads, so a signature with it proves no more than the check does. A real proof needs a key the party holds and the server does not, which the tenancy design has none of. Every claim now says what the check proves: the key files under the name are still the old chain's, and the operator's confirmation is the control (`tenancy::names` module docs, the refusal text, [HTTP API](../reference/http-api.md#tenant-names), [configuration](../reference/config.md), design 4.4, the CHANGELOG and the PR text).
- **Open** before tenancy is turned on, in the threat model. On Postgres it means more: serving a retired name again is the schema owner's step, and after it the server checks no key at all.

### SR-393: what the confirmation binds (Low, fixed in part)

- **What it was.** The confirmation was the SHA-256 of the name and the nine counts. It did not bind the directory's files, so one taken while some files were refused served others; it did not bind the store or the act, so for a name never used (`head_seq` 1, `entries` 1, the rest 0) it could be worked out offline before the retire. It could not be replayed on one store, since the head only grows.
- **Fix.** The digest now also binds the record id of the retire the row names (a random id per retire and store) and the digest of the directory's files (`attenuo_audit::ConfirmBinding`). It does not bind a hash of the chain. `live_leases` and `pending_approvals` are counted at the time of the check and fall as leases expire, and a failed act that wrote only the tenant chain's record moves the head, so a confirmation also goes stale without anyone acting; each stale one costs a config edit, a restart and a reload. The docs say so.
- **Tests.** `the_digest_changes_with_every_count_and_the_name` (now also the retire and the files), `a_confirmation_does_not_serve_other_files`.

### SR-394: a retire with an unknown outcome (Low, fixed in part)

- **What it is.** When the platform chain's append (SQLite) or the change unit's commit (Postgres) returns an unknown outcome, the route answers `admin_action_not_audited` and writes the follow-up denies, yet the records, or the whole unit, may be in the store. The last act ignores denies, so the next start or reload retires the name on SQLite, and on Postgres the row is retired already.
- **Fix.** The tenant is now dropped as retired in that case (fail closed), and the docs say that this answer can come with the name retired and that `GET /admin/tenants` or the row shows which. Having the last act honour a later deny of the same act was not built.

### SR-395: a failed reload after the guard wrote (Low, fixed)

- **What it was.** The guard inserts name rows, repairs a retire, and writes a reuse's records and its row before the reload's rollback check and its own record. A reload that failed after that, `tenant_names_unavailable` midway through the directories included, said that nothing changed. It fails toward the recorded act, so this is wording.
- **Fix.** The `tenant_names_unavailable` message, the error code table and the HTTP reference say that what is in force does not change and that the rows the guard wrote stay.

### SR-396: a writer of the SQLite file (Info, stated)

- **What holds.** A row flipped alone is caught: a served row whose last act retired the name is retired again.
- **What does not.** A row flip plus a delete of the tenant chain's tail: the `tenant.retired` record sits above the last checkpoint (a disabled tenant has no signer) and is never exported (the cursors were just made inactive), and the guard does not look for the platform twin on its own. A forged `tenant.name_reused` pair of unsigned records makes even a start serve the name, with no confirmation or key check. A name with no row is inserted `served` without its last act being read.
- **Postgres.** The runtime role cannot do these: the triggers refuse delete, truncate and any move out of `retired`, and a forged reuse is the owner's step. It can forge a retire pair, which gives it nothing beyond its right to move `served` to `retired`, and it can set `active = true` on a retired tenant's cursors again, which changes only the digest.
- **Open** before tenancy is turned on, in the threat model and in the design's known limits.

### SR-397: the crash repair stored the wrong record id (Low, fixed)

- **What it was.** The repair of a served row whose last act retired it passed the row's old record id: an empty string for a name inserted as served, or an earlier `tenant.name_reused` id, against the contract that the row names the record that changed it last.
- **Fix.** `LastAct::Retired` carries the retire's record id, and the repair stores it.
- **Tests.** `a_stop_between_a_retires_records_and_its_row_is_put_right_at_the_next_start` (at a reload) and `a_start_repairs_a_retire_with_its_own_record_id` pin the repaired row's `record_id`.

### SR-398: rules not pinned (Info, fixed)

- `a_twin_of_another_tool_kind_or_decision_does_not_count`: a platform record of the same id but another tool, kind or decision is no twin.
- `the_newest_act_of_a_name_wins`: a retire after a reuse, both stopped before their rows, leaves the name retired, and the other order serves it.
- `an_act_with_no_twin_is_passed_over`: a reuse with its twin under two newer reuses without one still serves the name.
- `a_stop_between_a_retires_records_and_its_row_is_put_right_at_the_next_start` now checks that the refused tenant's platform access grants end (`.chain(&dropped)` in the tenants reload).
- Not pinned, as before: the inner `may_change()` of the retire and of the reload's guard (only the route list is), a Postgres leader with a retired row and a reuse as its last act (the store refuses anyway), the key read of a refused tenant at start, and `warn_stale_entries` (a log line).

### SR-399: the two source-guard entries (Info, fixed)

- The trust guard's entry for the name counts' `MAX(through_seq)` of `tenant_audit_anchors` is gone with that arm: a head row is never deleted on Postgres (`tenant_audit_heads_no_delete`) and a chain with an anchor has one, so the head alone gives the seq.
- `sqlite/tenant_chain.rs` is off the platform-tenant guard's list: the SQLite head loader takes a stored chain's name through `chains::stored_chain_tenant`, in a file already on the list.

### SR-400: docs against the code (Info, fixed)

- The reason of a retire is kept only in the arguments' digest; the docs no longer say the tenant's history ends "with why", and tell the operator to keep the reason in their own change record.
- The HTTP reference no longer says that a start never serves a retired name: on SQLite a start does serve one whose newest recorded act is a reuse (a reuse stopped before its row, put right).
- Design 4.4 "Records" no longer says the rows change in the reload's change unit on Postgres.
- The known limits say that a retire's outcome can be unknown, and what a writer of the SQLite file can do.

### SR-401: an unknown outcome that did not commit (Low, open)

- **What it is.** When the retire's commit (Postgres) or its platform record (SQLite) returns an unknown outcome, the route drops the tenant from memory as retired and, on Postgres, the digests of memory are recorded without it (`tenancy/names.rs`, the `may_be_in_log` branches of `retire_under_lock`). When the write did not in fact land, the row stays `served`. Until the leader's next tenants reload, a takeover's reload loads the directory again, computes `tenant:<name>`, and ends in `cluster_digest_mismatch`; a retry of the retire answers `409 tenant_not_disabled`, since the registry holds no spec for the tenant.
- **Way out.** Run `POST /admin/tenants/reload` on the leader: it loads the directory again and records the digests in force with it, and the retire can then be retried. The HTTP reference and the known limits say so.
- **Owed.** After an unknown outcome, read the row back and settle by it.

### SR-402: the digests recorded again after a failed append (Info, open)

- A retire whose tenant-chain append fails drops its in-force unit not done, so the unchanged digests of memory are recorded again, with the in-force lock held across the append. Nothing changes; it costs one write.

### SR-403: the tenant import reads the name row only (Info, open)

- The tenant import's check for a retired name reads the row only. On SQLite a `served` row whose last act retired the name (the crash window between a retire's records and its row) would accept an import under that name. Open before the tenant import is turned on.

## Not covered

- The schema owner's step that serves a retired name again on Postgres has no command, so nothing of it was reviewed beyond the trigger that refuses the runtime role.
- The reading did not read the conformance cases' bodies, the fixture of the names tests, the key directory loader, or where the SQLite store returns an unknown outcome.
- Tenancy is still refused at start: nothing here is reachable on a real server.

## Mutations

Each rule was broken by hand, one at a time, and the named tests were run (the Postgres one on a real primary). The table of the rules from before this pass is in the PR.

| Rule broken | Test that failed |
|---|---|
| The repair stores the row's old record id (SR-397) | `a_stop_between_a_retires_records_and_its_row_is_put_right_at_the_next_start`, `a_start_repairs_a_retire_with_its_own_record_id` |
| The twin's tool not checked (SR-398) | `a_twin_of_another_tool_kind_or_decision_does_not_count` |
| The twin's kind not checked | `a_twin_of_another_tool_kind_or_decision_does_not_count` |
| The twin's decision not checked | `a_twin_of_another_tool_kind_or_decision_does_not_count` |
| A reuse always wins over a retire | `the_newest_act_of_a_name_wins` |
| Only the newest record of a tool is read | `an_act_with_no_twin_is_passed_over` |
| A refused name keeps its platform access grants | `a_stop_between_a_retires_records_and_its_row_is_put_right_at_the_next_start` |
| A retire leaves the registry as it was (SR-391), SQLite | `a_retire_drops_the_tenant_from_the_registry_at_once` |
| The same on Postgres, with the digests in force | `a_takeover_after_a_retire_with_no_reload_leads` |
| The confirmation does not bind the files (SR-393) | `a_confirmation_does_not_serve_other_files` |
| The confirmation does not bind the retire's record id | `the_digest_changes_with_every_count_and_the_name` |

Every mutation fails a named test.

## Not changed

- No schema change, no new route, no new error code, no new metric.
- Tenancy is still refused at start, and with `[tenancy]` absent nothing here runs.
