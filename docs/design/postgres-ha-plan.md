# Postgres and high availability: inventory and plan

- Status: proposed, with [ADR-0037](../decisions/0037-postgres-and-high-availability.md). Being built in the order below; a PR's **Status** line says what was built and where it differs.
- Date: 2026-11-30. Base: `main` at 190762a8.
- Shape: v1 is Postgres with one active node, fenced by a database epoch, and hot standbys. Active-active is a later ADR ([its starting list](../decisions/0037-postgres-and-high-availability.md#16-later-active-active)).
- Builds on: [multi-replica readiness](multi-replica.md).

Section 1 is the inventory of state, read from the code. Section 2 is how each store method locks on Postgres. Section 3 is the plan: thirteen PRs another engineer can take one at a time. The reasons are in the ADR.

## 1. Inventory

Columns:

- **Where today**: the table in the one SQLite file, or the memory structure, with its source file.
- **Need**: `durable` must survive a failover and is read by whichever node is active; `active` lives on the active node and may start empty at takeover; `files` must be the same on every node.
- **Two nodes today**: what goes wrong if two servers ran now (on two files, since the fence refuses two on one file).
- **v1**: what the plan does with it, and the PR.

### 1.1 Rows in the database file

| State | Where today | Need | Two nodes today | v1 |
|---|---|---|---|---|
| Audit chain | `audit` (`sqlite/schema.rs`), appended by `Inner::commit_tx` (`sqlite/log.rs`) | durable, gap-free | Two chains | One chain, `audit_head` row lock, epoch fence, chain and head triggers (PR 6) |
| Signed checkpoints | `checkpoints`, signed inside the append | durable | Two sets | Signed after commit by the signer thread, inserted by seq (PR 4a for SQLite, PR 6) |
| Prune anchors | `audit_anchors`, `prune_through` (`sqlite/retention.rs`) | durable | Two sets | Signed before the prune transaction, on the prune's own thread holding the store's connection (PR 4a, PR 6) |
| Entry hash version, DPoP liveness marker | `audit_meta` (`sqlite/liveness.rs`) | durable | Each file its own fence | Same rows; marker writes fenced; the restart fence covers takeover (PR 6, PR 7) |
| Leases, parents, revocation | `leases`, recursive revoke (`sqlite/leases.rs`) | durable | A revocation on one node is not seen on the other | Same rows, locks per section 2 (PR 5); pending record with each revocation (PR 6) |
| Lease bindings, subjects and issuer, resources, `cnf` | `lease_bindings`, `lease_subjects`, `lease_resources`, `lease_cnf` | durable, write-once | Unknown on the other node | Same rows (PR 5) |
| MCP session digests | `lease_sessions` | durable | Revoke by session finds one node's | Same rows (PR 5) |
| Run labels, span index | `run_labels`, `run_spans` | durable | Taint on one node only | Same rows (PR 5) |
| Approvals | `approvals`; `create_approval` reads then inserts | durable | An approval exists on one node | Root lease row `FOR UPDATE` in `create_approval`; conditional updates elsewhere (PR 5); grant with its pending record (PR 6) |
| Counters and charge log | `budget_counters`, `budget_charges` (`sqlite/budgets.rs`) | durable | Full budget per node | Conditional updates; `distinct` under `FOR UPDATE` in key order (PR 5); refund with its pending record (PR 6) |
| Per-user windows | `user_windows`, `user_window_charges` | durable | Counted per node | Conditional updates (PR 5) |
| Value, span and user keys | `budget_meta` | durable, written once | Different per file | Created by the first migration (PR 5) |
| Hop limits | `hop_limits` (display) | durable | Display differs | Same (PR 5) |
| Credential and client assertion markers | `used_credentials` (`sqlite/replay.rs`); used by `replay.rs`, `idp/intake.rs`, `routes/token.rs`, `clientauth.rs`, `routes/approvals.rs` | durable | Accepted once per node | One sorted multi-key upsert, approximate capacity (PR 5) |
| Notice outbox | `notice_outbox` (`sqlite/outbox.rs`) | durable | One outbox per file | Same rows; the new leader recovers open rows (PR 5, PR 7) |
| Schema version | `PRAGMA user_version` (`sqlite/migrations.rs`) | durable | n/a | `schema_migrations` with `compatible_from` (PR 5, PR 9) |
| New: epoch row | none | durable | n/a | `cluster_epoch (id, epoch, node_id)`; changed only by a takeover (PR 7) |
| New: lease row | none | durable | n/a | `cluster_lease (id, node_id, epoch, lease_until)`; renewed on a dedicated connection (PR 7) |
| New: node rows | none | durable | n/a | `cluster_nodes` with digests per node (PR 7) |
| New: pending records | none | durable | n/a | `audit_pending` with its delete trigger, drained by the append (PR 6) |
| New: record format gate | none | durable | n/a | `min_reader_version` in `audit_meta` (PR 6, PR 9) |
| New: checkpoint deliveries | in memory (`sink.rs` `delivered_through`) | durable | Prune guard sees one node | `checkpoint_deliveries`; the prune guard reads it (PR 8) |

### 1.2 Process memory

| State | Where today | Need | Two nodes today | v1 |
|---|---|---|---|---|
| Run and user lock stripes (SR-55) | `Pipeline::run_locks`, `user_locks`, `run_guard` (`authz/pipeline.rs`); dropped before the append (line 723) | active | Soft limits passed on both nodes | Unchanged on the active node |
| Lease-prune sweep state | `LeasePruneState` (`lease.rs`) in `SqliteLeaseStore::lease_prune` | durable | A renewal revives a run being deleted | `lease_prune_runs`, read by `register` and `renew` (PR 5) |
| Maintenance cursors | `session_cursor`, `run_state_cursor` (`sqlite/leases.rs`) | active | Repeated work | Start over at takeover |
| DPoP proof `jti` cache | `ProofReplayCache` (`dpop.rs`) | active | A proof accepted once per node | Unchanged; the restart fence covers takeover (PR 7) |
| DPoP nonce key, subject digest key | derived at start (`state.rs` 270 to 284), not on reload (`issuer_keys.rs` 21 to 25) | files | Different keys, nonces refused (a retry) | Same derivation; fingerprint in `cluster_nodes` (PR 7) |
| Issuer keys or Vault signer | `load_issuer`, `issuer_keys.rs`, `vault_signer.rs` | files | Tokens refused across nodes unless keys match | Same files; digests in `cluster_nodes` (PR 7) |
| Policy set, operators, agents, IdPs, actor trust | `AppState` fields, reload routes in `routes/admin.rs`, `routes/keys.rs` | files | A reload reaches one node | Reload on the leader; standbys show digests and load at promotion (PR 7) |
| Annotation narrowing | `PolicyEngine::narrowed` (`attenuo-policy/src/lib.rs`) | active | Differs per node | Unchanged; rebuilt by `tools/list` after takeover |
| Policy and token caches | `RequestCache`, `ScreenMemo`, `VerifiedTokens` | active | None | Unchanged |
| Rate limits, in-flight cap | `limits.rs` | active | N times the limit | Unchanged |
| Proxy session table and what hangs off it | `session.rs`, `label.rs::AwaitedResults`, `records.rs`, `listed.rs` (proxy) | active | `404`, extra records | Unchanged; sessions re-open after takeover |
| JWKS caches | `idp/jwks.rs::JwksCache` | active | None | Unchanged |
| Server TLS certificate, CRLs | `tls.rs`, `client_crl.rs` | files | Reload reaches one node | Digests in `cluster_nodes` (PR 7) |
| SPIFFE bundles and state file | `client_spiffe.rs`, `client_spiffe_endpoint.rs` | files, state per pod | Each fetches its own | Unchanged; bootstrap must be current |
| Upstream credentials | `upstream_credentials.rs` | files | None | Unchanged |
| Checkpoint sink queue | `sink.rs::CheckpointSink` | active | Each ships its own | New leader re-ships the newest undelivered checkpoint (PR 8); a `file` sink is refused with Postgres (PR 8) |
| Notifier queue and expiry watch | `notify.rs` | active | Duplicates, missed expiries | New leader recovers open outbox rows and pending approvals (PR 7) |
| Checkpoint timer, auto prune, lease maintenance | `lib.rs::spawn_checkpointer`, `auto_prune.rs`, `spawn_lease_maintenance` | active | Repeated or extra work | Leader only (PR 7); the timer asks the signer (PR 4a) |
| Audit writer queue, write gate, WAL checkpointer, file fence | `sqlite/log.rs`, `connection.rs`, `wal.rs`, `fence.rs` | active | n/a | Writer queue per node; a prune holds the store's connection, so appends wait for it (PR 4a); the rest SQLite only |
| Signer thread | none (signing is inside `commit_tx`) | active | n/a | New, level-triggered (PR 4a) |
| Metrics | `metrics.rs` | active | Gauges duplicated | Leader and standbys labelled by role |

## 2. Isolation per method

Postgres, READ COMMITTED. Terms:

- **Fence**: `SELECT 1 FROM cluster_epoch WHERE id = 1 AND epoch = $mine FOR SHARE`, the first statement of every write transaction (ADR-0037 section 2, rule 3). No row: `fenced`, rollback.
- **Fenced read**: the read and `EXISTS (SELECT 1 FROM cluster_epoch WHERE id = 1 AND epoch = $mine)` in one statement (rule 4). No epoch row: `503 not_leader`.
- **Retry**: `40P01` and `40001`, up to 3 with jitter, only where the column says so.

| Method | Statements and locks | Retry |
|---|---|---|
| `append`, `append_synced`, `append_with_slack` (batch) | fence; `audit_head FOR UPDATE`; newest checkpoint seq; drain `audit_pending` in id order; take the prefix under the bound; one multi-row `INSERT`; head update | no (outcome-unknown rule) |
| checkpoint insert (signer) | fence; `INSERT ... ON CONFLICT (seq) DO NOTHING RETURNING`; no row returned: read the stored row, check its `head_hash`, use it | yes |
| prune transaction (writer thread) | fence; `audit_head FOR UPDATE`; head must equal the signed `H`; prune record as `H + 1`; anchor; no pending drain | yes (with new signatures) |
| prune deletes | prune role; fence; `DELETE ... WHERE seq BETWEEN $a AND $b AND seq <= through_seq` | yes |
| `is_active`, `check_all`, `check_active` | fenced read | n/a |
| stream re-check, re-check after the append | fenced read | n/a |
| approval-token signing (`GET /approvals/{id}`) | fenced read of the approval | n/a |
| admin reads, audit export | fenced read (export pages also bounded by the head in one `REPEATABLE READ` snapshot) | n/a |
| `binding`, `subject(s)`, `lease_cnf`, `resources` | plain reads, inside a decision that ran a fenced read | n/a |
| `register` | fence; root lease of the run `FOR UPDATE`; parent active; `lease_prune_runs` check; upsert that never clears a revocation | yes |
| `revoke`, `revoke_selected` | fence; root lease row(s) `FOR UPDATE` in id order; then one recursive `UPDATE ... WHERE revoked_at IS NULL RETURNING`; `audit_pending` insert (PR 6) | yes |
| `renew` | fence; `lease_prune_runs` check; `UPDATE ... WHERE revoked_at IS NULL` | yes |
| `register_issued` | as `register`, then the records of `record_resources`, `record_cnf`, `record_originating_user` and `bind` in the same transaction, so a selector revocation never sees the lease without them. Under `READ COMMITTED` a revocation by user reads a snapshot that may not hold an issue committing meanwhile, so both take one lock (for example a transaction advisory lock on the subject) to keep the SQLite answer: the revocation commits first or finds the lease. That lock is the first statement after the fence on both sides (the issue and the revocation by user), before any root-row lock, so the two cannot deadlock on the root row. It relies on `READ COMMITTED`, where each statement after the lock wait reads a fresh snapshot; under `REPEATABLE READ` the snapshot predates the wait and the revocation would still miss the lease. Only a root issue needs it: a child issue is covered by the root-row lock its ancestor check takes, and the chain and session selectors need nothing extra (they match through lease rows and session bindings, not through a record written with the issue). A known lease id issued again is a no-op only when everything is identical, else refused | yes |
| `bind`, `record_resources`, `record_cnf`, `record_subject`, `record_originating_user` | fence; `INSERT ... ON CONFLICT DO NOTHING`, then compare (write-once) | yes |
| `record_session`, `add_label` | fence; `INSERT ... ON CONFLICT DO NOTHING` (first label per source kept by key) | yes |
| `add_spans` | fence; root lease `FOR UPDATE`; evict oldest beyond `MAX_SPANS_PER_RUN`; insert | yes |
| `create_approval` | fence; root lease row `FOR UPDATE`; read pending for the call and the run cap; insert | yes |
| `decide_approval` (grant) | fence; `UPDATE ... WHERE id = $1 AND state = 'pending' RETURNING`; `audit_pending` insert; then, last, the bound check (PR 6): a transaction advisory lock, `audit_head` `FOR SHARE`, the unsigned tail and the pending rows counted (this row once), refused at the bound | yes |
| `decide_approval` (deny), `take_approval`, `take_approval_by_id`, `restore_approval` | fence; `UPDATE ... WHERE id = $1 AND state = ... RETURNING` | yes |
| `charge`, `charge_windowed` | fence; ensure rows (`INSERT ... ON CONFLICT DO NOTHING`, sorted keys); `distinct` rows `FOR UPDATE` in key order; `UPDATE ... SET used = used + $n WHERE ... AND used + $n <= $max RETURNING` per counter; charge rows | yes, before commit only |
| `refund` | fence; `UPDATE budget_charges ... WHERE refunded_at IS NULL RETURNING`; counters in key order; `audit_pending` insert; then, last, the bound check as for a grant (PR 6) | yes |
| `use_all_once` | fence; one sorted `INSERT ... SELECT unnest(...) ORDER BY 1 ON CONFLICT ... DO UPDATE ... WHERE expired RETURNING`; capacity from the leader's count | yes |
| outbox insert, settle | fence; `INSERT ... ON CONFLICT (event_id) DO NOTHING`; `UPDATE ... WHERE id = $1 AND open` | yes |
| `prune_leases`, `prune_sessions`, `prune_run_state`, `prune_user_windows` | fence; bounded batches with `FOR UPDATE SKIP LOCKED`; `lease_prune_runs` written in the first delete batch of a run | yes |
| DPoP marker `extend_dpop_max_iat` | fence; `INSERT ... ON CONFLICT DO UPDATE ... WHERE stored < new` | yes |
| leader renew | dedicated connection; `UPDATE cluster_lease SET lease_until = now() + $ttl WHERE id = 1 AND node_id = $me AND epoch = $epoch`; a not-replicated `COMMIT` counts as not renewed | next tick |
| takeover | dedicated connection; one transaction: `UPDATE cluster_lease ... WHERE lease_until < now()`, then `UPDATE cluster_epoch SET epoch = epoch + 1, node_id = $me` (waits for share lockers) | next tick |

## 3. Phased plan

Rules for every PR:

- Independently mergeable; `[store] backend = "sqlite"` stays the default.
- The Postgres code is behind the cargo feature `postgres`, off by default, and not reachable from the server config until PR 11.
- Each security-critical mechanism lands with its own tests and its own security review, in its own PR. PR 11 only accepts the config, packages and documents.
- `Refs: ADR-0037` in each commit.

Order and parallel work (an arrow means "needs"):

```
PR 1 --+--> PR 2 --+--> PR 4a --------------+
       |           |                        |
       |           +--> PR 3 --> PR 5 ------+--> PR 6 --+--> PR 7 --+
       |                                                +--> PR 8 --+--> PR 10 --> PR 11
       +--> PR 4b                                       +--> PR 9 --+
       +--> PR 4c
```

1. PR 2, PR 4b and PR 4c start after PR 1, in parallel.
2. PR 3 needs PR 2. PR 4a needs PR 2. PR 4a and PR 3 run in parallel.
3. PR 5 needs PR 3. PR 6 needs PR 4a and PR 5.
4. PR 7, PR 8 and PR 9 need PR 6 and run in parallel.
5. PR 10 needs PR 4b, PR 4c and PR 7 to PR 9. PR 11 is last.

### PR 1. Store traits for the whole server surface (refactor)

- **Scope.** Move every inherent method the server and CLI call on `SqliteAudit` and `SqliteLeaseStore` into traits: `AuditLog: AuditSink` (queries, checkpoints, signed verify, `append_with_slack`, `signing_kids`, `set_checkpoint_signer`), `AuditRetention`, `NoticeOutbox`, `NodeMarker`. `AppState` holds trait objects. No behaviour change.
- **Files.** `crates/attenuo-audit/src/{lib.rs,store.rs,log.rs,audit_store.rs (new)}`, `crates/attenuo-audit/src/sqlite/{log.rs,retention.rs,outbox.rs,liveness.rs}`, `crates/attenuo-server/src/{state.rs,notify.rs,metrics.rs,replay.rs,clientauth.rs,auto_prune.rs,routes/admin.rs,routes/retention.rs,routes/mod.rs}`, the benches that name the types.
- **Tests.** The existing suite. A check that the two type names appear in `crates/attenuo-server/src` only in `state.rs` and test modules.
- **Security focus.** Every error keeps its HTTP answer; `append_with_slack` stays reachable only from the admin routes that use it.

### PR 2. A backend-neutral engine (refactor)

- **Scope.** Move the algorithms of `Inner::commit_tx` and the prune transaction into `crates/attenuo-audit/src/chain_engine.rs` over small transaction traits; SQLite implements them. No behaviour change.
- **Files.** `crates/attenuo-audit/src/{chain_engine.rs,lib.rs}`, `crates/attenuo-audit/src/sqlite/{log.rs,retention.rs}`.
- **Tests.** Existing checkpoint, retention, audit and signer tests. A property test: random batches, boundaries, signer failures and slack records through the engine over a memory implementation and over SQLite give the same entries, checkpoints and errors.
- **Security focus.** Slack only for `slack_eligible` records; the bounds unchanged.
- **Left from PR 1.** Two parts of the PR 1 traits still name SQLite: `AuditLog::checkpoint_wal` and the `AuditError::Sqlite` variant in the trait errors. Both must become backend-neutral here, before a second backend implements the traits. `NoticeOutbox::pending_approvals` reads approvals, so it should move to `ApprovalStore`.

### PR 3. One conformance suite (tests)

- **Scope.** A suite generic over a backend factory, with `open()` and `open_second()` (a second handle on the same database, for concurrency). Instantiated for memory and SQLite. `just test-postgres` and a `test-postgres` CI job (service container, `ATTENUO_REQUIRE_POSTGRES=1`) that has no cases until PR 5. Tests it duplicates are removed in the same PR, listed in its description.
- **Files.** `crates/attenuo-audit/tests/conformance/*.rs`, `justfile`, `.github/workflows/ci.yml`.
- **Case list.**
  1. Leases: register, renew, expiry, unknown lease inactive, revoke cascades, revoke counts only changes, revoke unknown refused, renew revoked refused, register under a run being deleted refused, selector preview equals revoke.
  2. Register racing a revoke of its parent, and of its grandparent: the child ends revoked or the register is refused, never active under a revoked ancestor.
  3. Write-once records: bind, resources, `cnf`, subject, originating user: same value no-op, other value `BindingConflict`.
  4. Run state: sessions write-once per `(session, server)`, labels keep the first per source, spans evict oldest past `MAX_SPANS_PER_RUN`, find spans.
  5. Approvals: create reuses a pending twin, per-run pending cap, decide once, take once, take by id, restore, remove, expiry, holder fields kept.
  6. Run limits: `calls`, `sum`, `calls_per`, `distinct`; all-or-none over several hops; exhausted names the limit; refund once; `distinct` refund keeps values other decisions used (SR-62); windows charge and refund.
  7. Replay: first use recorded, second refused until expiry, expired overwritten, duplicate in one call refused, all-or-none over several keys, full refused.
  8. Outbox: insert once per `event_id`, open rows in order, settle once, prune by age per namespace.
  9. Audit: append and read back, gap-free under concurrent appends, verify detects an edited, deleted and reordered row, checkpoints at boundaries, signer down at a boundary, slack only for eligible records, prune and anchors, reads clamp to the anchor, export pages never pass the head.
  10. Checkpoint insert conflict: a second insert at the same seq returns the stored row, and a different `head_hash` there is an error.
  11. A batch larger than the allowance that reaches a boundary: the prefix commits, the rest waits and then fails; its slack records get through one at a time.
  12. Pending records (Postgres only, from PR 6): drained in id order before the batch; drained with no traffic within the timer; slack-eligible rows first at the bound; a refund and a grant refused at the bound change nothing.
  13. Concurrency with two handles: two charges on one counter never pass the limit; two decides of one approval have one winner; two `create_approval` for one call make one; two `use_all_once` with one key record one; concurrent appends from both make one chain.
  14. Retention passes: leases, sessions, run state, user windows, each bounded and never deleting a live row.
- **Security focus.** Moved tests keep asserting the refusals, not only the happy paths.
- **Left from PR 2.** The engine imports its prune types (`AnchorState`, `PruneExpect`, `PruneGuard`, `PruneLimits`, `PruneOutcome`, `StoredAnchor`) from `crate::sqlite`; move them to a neutral module. The `ApprovalStore::pending_approvals` default reads every pending approval before it truncates; bound that read, or require each backend to override it.

### PR 4a. Sign after commit (SQLite behaviour change)

Needs PR 2. Its own security review.

- **Scope.**
  1. The signer thread of ADR-0037 section 6: level-triggered, derives what is owed from the store, checkpoints the head as soon as the signer answers (within about 3 s with Vault: it tries every second, and its signatures go through the Vault client's 2 s fail-fast window like every other signature; it is not a separate probe). Appends yield the connection to it, so a healthy signer keeps the unsigned tail near `every`. It checks each entry before it signs it (hash, link, and what this process committed there).
  2. Insert with `INSERT OR IGNORE`, then read the stored row; synced (`synchronous=FULL`) before `on_created` and the sink.
  3. The append takes the prefix under the bound, waits up to `SIGNING_BUDGET` for the rest, then fails it; record-by-record retry kept for slack.
  4. `checkpoint_if_new` and `GET /admin/audit/checkpoint` ask the signer and wait.
  5. Prune: two signatures before the transaction, none inside. As built (see the ADR-0035 amendment) the prune runs on its caller's thread holding the store's connection, not on the writer thread, so appends wait for it as long (at most `2 x SIGNING_BUDGET`).
  6. `cluster.promote` added to `SLACK_TOOLS` behind a check that its record says no digest differs (used from PR 7).
- **Files.** `crates/attenuo-audit/src/{chain_engine.rs,checkpoint.rs}`, `crates/attenuo-audit/src/sqlite/{log.rs,retention.rs,signer.rs (new)}`, `crates/attenuo-server/src/{lib.rs,sink.rs,auto_prune.rs,routes/admin.rs}`, `docs/decisions/0035-external-signer.md` (amendment accepted), `docs/spec/threat-model.md`, `docs/design/server.md`, `docs/design/audit-retention.md`, `docs/guides/deploying.md`, `docs/reference/http-api.md`, `docs/reference/config.md`, `CHANGELOG.md`.
- **CHANGELOG.** Rewrite the Unreleased entries that describe signing inside the append (`CHANGELOG.md` lines 13, 45 and 46) and add a **BREAKING** entry for the larger tamper bound (1,127 at `every = 1000`).
- **Tests.** A slow signer never holds the write lock (a revocation during it commits at once). A down signer stops ordinary appends at `every + min(64, every)` and slack appends at `every + 2 x min(64, every)`. Boundary checkpoint bytes equal those signed inside a transaction. The signer checkpoints the head with no append after it comes back. A checkpoint insert that loses the race uses the stored row. A prune with a slow signer keeps appends waiting at most `2 x SIGNING_BUDGET`. A crash between commit and signature: the restart signs what is owed.
- **Security focus.** The new tamper bound; SR-50 (a shipped checkpoint never names entries a power loss can take back); the slack rule for `cluster.promote`. At `every = 1` the ordinary bound is one unsigned entry, so each record waits for the signature of the one before it (one signature per append, slow with Vault).

### PR 4b. Outcome-unknown commits (SQLite behaviour change)

Needs PR 1 only. Its own security review. **Done.** Differences from the lines below: the rule sits in the chain engine (`CommitFailure::Uncertain`, `settle_commit`) and `SqliteAudit`'s commit, so the Postgres backend inherits it, rather than only in `sqlite/log.rs`; no store trait method was added (the lookup is part of a store's commit), so there is no new conformance case, and the memory store cannot fail a commit at all; a batch is confirmed absent only when its transaction was left open after the failed commit and rolled back (an I/O error after which SQLite ended the transaction itself stays unknown, since WAL recovery can replay it), and such a batch is not retried by the store (its callers are refunded and may retry); a writer thread that stops after taking a record answers "unknown" too; `routes/approvals.rs` only changes its answer (the approval was already removed on any failure); new error code `audit_outcome_unknown` and metric `audit_append_outcome_unknown_total`. See the ADR-0037 section 10 note of 2026-11-30 and [Commits with an unknown outcome](server.md#commits-with-an-unknown-outcome).

- **Scope.** ADR-0037 section 10: a commit with an unknown result covers the whole batch; look up the first record id; no refund and no `give_back` unless the record is confirmed absent; the caller is denied.
- **Files.** `crates/attenuo-audit/src/sqlite/log.rs`, `crates/attenuo-server/src/authz/pipeline.rs`, `crates/attenuo-server/src/routes/approvals.rs`, `docs/design/server.md`, `CHANGELOG.md` (**BREAKING**: a failed commit no longer refunds at once).
- **Tests.** An I/O error at commit with the record present neither refunds nor gives back. With the record absent, both happen. A batch with an unknown commit is not retried record by record. No answer from the lookup denies every caller.
- **Security focus.** No double append; no refund of a charge whose allow is in the chain.

### PR 4c. Lease re-check after the append (both backends)

Needs PR 1 only. Its own security review.

- **Scope.** ADR-0037 section 11: an allowed call checks its leases again after its append commits and before it is forwarded. A revoked lease stops it and appends a `decision` record, decision `deny`, reason `lease_revoked`, `decision_id` naming the allow. A failed follow-up append is logged and counted (`lease_recheck_unrecorded_total`). No refund, no `give_back`.
- **Files.** `crates/attenuo-server/src/authz/pipeline.rs`, `crates/attenuo-proxy/src/proxy.rs`, `crates/attenuo-server/src/metrics.rs`, `docs/spec/threat-model.md`, `docs/reference/http-api.md`, `CHANGELOG.md`.
- **Tests.** A lease revoked between the check and the append denies the call, with both records. The follow-up names the allow. Its failure is counted and the call is still denied.
- **Security focus.** The re-check runs on every forward path, streams and batches included; the remaining gap is stated.
- **Status.** Done (2026-11-30), on SQLite and the memory store; Postgres gets it through `check_all` when PR 5 fences that read. As built, and where it differs from the lines above:
  1. The re-check is in `Pipeline::decide_with` (`crates/attenuo-server/src/authz/pipeline/recheck.rs`), so every caller of the pipeline has it: the proxy's `POST /mcp/{server}`, the gateway route (one message per request, re-checked before its `200`) and AuthZEN (before the answer). It reads the leases at `now` plus the time the decision took, so a lease that expired meanwhile stops the call too, as do an unknown lease and an unreadable store (`lease_expired`, `lease_unknown`, `lease_error` as the follow-up's reason), not only a revoked one.
  2. Batches. A JSON-RPC batch is decided message by message and forwarded once, so the proxy checks the chain once more just before the forward when any message was screened after an allowed call, or a decision was made after the lease check cached for the undecided messages (`Authorizer::recheck_allowed`, new, with a default that calls `check_active` and records nothing; `check_active` when the batch has no allowed call). If the chain is not live, nothing of the batch is forwarded: every allowed call is stopped with its own follow-up record, and every other request gets the `-32001` lease refusal, naming one lease refusal record written for them. All messages of a batch share one chain, so every allowed call in it is affected; this is the whole-batch rule. An AuthZEN batch re-checks each allowed entry that has a later entry just before the answer (`Pipeline::recheck_allowed`).
  3. Other forward paths have no allow record to re-check: `GET` and `DELETE` (listen stream, resumed stream with `Last-Event-ID`, session end) and the allowlisted methods are forwarded after `check_active`, with no append in between. A `GET` or `DELETE` runs `check_active` again just before the send, since the credential gate, the body read (paced by the client, bounded by `[limits] request_body_timeout_seconds`) and the session gate come after the first check. A `POST` is decided at the time its body arrived, not when its headers did, and each message of a batch at the time it is screened; open streams keep the `stream_recheck_seconds` re-check; the proxy never retries a forward; an approval never releases a held call (the agent retries, and the retry is decided, and re-checked, like any call).
  4. `decisions_total` counts both records of a stopped call. The answer's `decision_id` is the follow-up's.
  5. Tests use a hook that runs between the append and the re-check (`Pipeline::set_after_append_hook`, compiled only under `cfg(test)`).
  6. Authorizers other than the server's. `Authorizer::rechecks_after_append` (new, default `false`) says whether `authorize` re-checks the leases after its own append. When it does not, the proxy calls `recheck_allowed` before it forwards any request with an allowed call; the server's authorizer says `true`, so its calls are not read twice.

### PR 5. Postgres lease store, replay store, outbox (feature `postgres`)

- **Scope.** `crates/attenuo-audit/src/postgres/`: pool with checkout timeout, client I/O deadlines, keepalive and `TCP_USER_TIMEOUT`; TLS with verification; password from file or environment, refused in the URL; migrations with `schema_migrations` and the role script (group roles, two login roles); every lease-store method per section 2, with the fence stubbed to a fixed epoch until PR 7; `use_all_once` as one sorted upsert; `lease_prune_runs`. No `audit_pending` yet: revoke, refund and grant record as on SQLite until PR 6.
- **Files.** `crates/attenuo-audit/src/postgres/{mod.rs,pool.rs,tls.rs,plain.rs,migrations.rs,roles.sql,leases.rs,budgets.rs,approvals.rs,replay.rs,outbox.rs}`, `crates/attenuo-audit/Cargo.toml`, `Cargo.toml`, `deny.toml`.
- **Tests.** The conformance suite on Postgres. Pool exhaustion fails within the timeout. `40P01` retried. TLS with a wrong CA or host refused. Both migration lists have the same versions.
- **Security focus.** Parameterized SQL only; no password in logs or errors; the lock order of section 2.
- **Left from PR 3.** Flip the conformance suite's `not_built_plus_required_must_fail_once_a_factory_exists` (`tests/conformance/postgres.rs`): with the backend built, `ATTENUO_REQUIRE_POSTGRES=1` and no backend must fail, not skip. The `test-postgres` job passes no password in `ATTENUO_TEST_POSTGRES_URL` and sets `PGPASSWORD`; read it from there or rename it to the variable this PR chooses. Keep the lease-prune sweep state in the database (`known_gap_sqlite_lease_prune_state_is_per_handle`), and choose Postgres's answer to each difference in `differences.rs`. No store method is owed a case (`coverage.rs`); `export_commit` past the head is not refused by SQLite today, so decide whether Postgres refuses it.
- **Status.** Done (2026-12-01), experimental, behind the feature and not reachable from the server's config. As built, and where it differs from the lines above and from ADR-0037 (its [dated note](../decisions/0037-postgres-and-high-availability.md#update-2026-12-01-pr-5-as-built) has the reasons):
  1. Client: `tokio-postgres` on a private current-thread runtime per pooled connection, behind a pool of our own (`pool.rs`): the store traits stay synchronous and every call has a deadline, which the synchronous `postgres` crate has no way to give. One new direct dependency (`tokio-postgres`, default features off); `tokio`, `rustls`, `tokio-rustls` and `rustls-pki-types` were already in the workspace.
  2. Counters, windows and refunds take a transaction advisory lock per counter key and per decision id, all in one statement in id order, then run the shared `budget::plan` and `window::plan_windows`, instead of conditional updates and `FOR UPDATE` on counter rows: a counter row may not exist yet. A counter is pruned under its lock.
  3. Approvals: `decide_approval`, `take_approval` and `take_approval_by_id` take the root row of the lease's tree first, then the approval rows `FOR UPDATE`, then the conditional update.
  4. Replay: the capacity is counted in the use's own transaction, as on SQLite, with a batch of expired markers deleted (`SKIP LOCKED`) on every use; uses committing at the same moment can leave a few markers more than the capacity. A use that finds the table over capacity deletes as many more expired markers as it is over, so expired markers never keep it full; a use refused as full keeps those deletes and takes its own markers out.
  5. The lease-prune sweep is in `lease_prune_state` and `lease_prune_runs`, shared by every handle. A new lease under a run being deleted is refused as unknown (SQLite registers it); `differences.rs` asserts both.
  6. Notice ids follow commit order: inserts take one advisory lock.
  7. Session cursors of `prune_sessions` and `prune_run_state` stay per handle, as the inventory says.
  8. `open` checks that the session's own `statement_timeout` and `lock_timeout` (set at connect, so a read outside a transaction is bounded on the server too) and the `SET LOCAL` timeouts of a transaction take effect, and refuses a connection whose statements reach two backends (a pooler in transaction mode): a marker set in the session of one connection must still be there while a second connection holds a transaction open. That check was tested against a direct connection only; no pooler was available where this was built, so it is not proven against a real one. `check_all`, `is_active` and `approval` are fenced reads. The start-up privilege check of ADR-0037 section 8 (no superuser, no owner) is left to the server wiring (PR 11): the tests run as a superuser. The backend check is best-effort: it sets a fresh marker three times and reads each back three times, so a pooler that hands out backends in turn is likely caught, but one that happens to route every read to the marked backend passes.
  9. Migrations 5 and 9 change only audit tables, so they are empty steps here until PR 6; `NodeMarker` (in `audit_meta`) comes with PR 6 too. Migration 10 adds the trigger that refuses an update of `run_spans`, as SQLite's does.
  10. TLS offers no channel binding: SCRAM runs over the verified channel without it.
  11. Tests: the conformance suite on Postgres (83 cases run, 22 skipped for the audit log, pending records and the node marker, all listed in `skips.rs`), the Postgres answers in `differences.rs`, and `tests/postgres/` (`main.rs`: pool exhaustion, the client deadline, the subject lock taken by a root issue and a revocation by user, `40P01` and `40001` retried, a failed `COMMIT` not retried, TLS with a wrong CA or host or name refused and a server without TLS refused, against fake servers with a positive control, the migration gate, a wrong password never shown, the role script; `locks.rs`: each lock of section 2 shown by a deterministic interleaving that fails without it; `connection.rs`: Unix sockets, no cleartext or MD5 password without TLS, the session timeouts, calls from async code, broken, old or terminated connections dropped, the password file read per connection, the migration lock, server errors without their `DETAIL`). The unit tests of the `postgres` module run in the `test-postgres` CI job and `just test-postgres`. The role script test changes cluster roles, so it runs only with `ATTENUO_TEST_POSTGRES_THROWAWAY=1`, as CI sets it. `ATTENUO_REQUIRE_POSTGRES=1` in a build without the feature now fails (`not_built_plus_required_fails`). `export_commit` past the head belongs to the audit log, so it is decided in PR 6.
  12. Registers: a register locks the rows whose parent is the new id, with the other roots, and takes a transaction advisory lock on its own id and its parent's (after the subject lock, before any row lock), so a register, an issue and a revocation in one tree always meet on a lock, also when a lease is registered above a root or under a parent not stored yet. A child issue whose parent is gone under the locks runs again with the subject lock. A renewal whose update changes no row is refused. A refund whose charge was still committing at its first read runs again with the full set of counter locks. The lock order does not rule out every cycle (a row locked as an old root by one statement and as a covered row by another, a prune's delete against a lock statement): Postgres's deadlock detection ends those, and the method is retried. Lease ids are assumed to form no cycle, since the server mints a fresh id for every lease.
  13. Without TLS the store opens the socket itself (one new direct dependency, `socket2`, already in the lock file): only a Unix socket or a loopback address, `localhost` taken as `127.0.0.1` then `::1` and never looked up, and a server that asks for a cleartext or MD5 password is refused before the password is sent. With TLS a cleartext password is still answered, since the server is verified (some managed services need it). A password file or client key that others may read is refused (group read is allowed when root owns the file, as libpq allows for keys). The URL must name a `user`; `sslmode` and `sslnegotiation=direct` in it are refused, and so are timeouts under 1 ms. A server's error keeps only its severity, code and message (`ServerError`), never its `DETAIL`. The same stream filter refuses a SCRAM challenge with fewer than 4096 iterations (the Postgres default), before the client sends its proof, since a cheap count would let a listener on the port test password guesses offline. A secret file is opened once, its permissions checked on the open handle and its contents read from that handle.
  14. A store call on a thread that runs a Tokio runtime (an async task or a `spawn_blocking` thread) runs on a helper thread instead of panicking. A check that refused every such thread would also refuse `spawn_blocking`, which PR 11 needs. The pool frees a slot whose `connect` panicked, drops a connection after a `FATAL` server error, and shuts a connection's runtime down without waiting, so a host name lookup cannot outlive the connect deadline. An idle connection found unusable at checkout is dropped after the pool's lock is released.
  15. `roles.sql` is for a database dedicated to attenuo and is run before the first migration. It names the schema once (`roles_sql` gives it for another name), stops on an existing role with `SUPERUSER`, `CREATEROLE`, `CREATEDB` or `BYPASSRLS` and on an existing schema not owned by `attenuo_migrate`, and leaves an existing role's password and memberships alone. The runtime role has no `UPDATE` on `run_spans`, and the function of its trigger has `search_path` set to `pg_catalog` and the schema. It checks an existing role's attributes, not its memberships.

### PR 6. Postgres audit log, pending records, triggers and roles (feature `postgres`)

Needs PR 4a and PR 5.

- **Scope.**
  1. Tables `audit`, `checkpoints`, `audit_anchors`, `audit_meta`, `audit_head`, `audit_pending`; the engine and the signer over Postgres.
  2. Reads bounded by the head in their snapshot; verify checks `max(seq) = head.seq`; `len` from the head; prune with the prune role; `min_reader_version`.
  3. All pending-record work: revoke, refund and grant write `audit_pending` in their transaction; refund and grant refused at the bound; the drain before each batch; the 1 s drain timer; the writer woken by each pending write; the admin revocation answering `audit_id` or `"audit_pending": true`; the delete trigger.
  4. Triggers: update, delete and truncate; the chain trigger (with the anchor case); the deferred head trigger; fixed `search_path`. `TEMP` and `CREATE` revoked.
  5. The start-up privilege check (no superuser, owner, `BYPASSRLS`, `session_replication_role`); pooler detection; `SET LOCAL` timeouts verified at start.
- **Files.** `crates/attenuo-audit/src/postgres/{log.rs,pending.rs,retention.rs,triggers.sql,privileges.rs,migrations.rs,leases.rs,budgets.rs,approvals.rs}`, `crates/attenuo-server/src/routes/{admin.rs,approvals.rs}`, `docs/reference/http-api.md`.
- **Tests.** The audit and pending cases of the suite. Each trigger refuses for the runtime role. The pending delete trigger refuses a row whose record is not in `audit`. The SQL hash equals `entry_hash_from_json` (property test). A head moved by hand fails at commit. The privilege check refuses an owner and a superuser. A transaction pooler is detected (PgBouncer in CI as a second service).
- **Security focus.** The head is the only path to a new seq; no widening effect without a durable record; triggers owned by the migration role; what the role split does and does not protect.
- **Status.** Done (2026-12-01), experimental, behind the feature and not reachable from the server's config. As built, and where it differs from the lines above and from ADR-0037 (its [dated note](../decisions/0037-postgres-and-high-availability.md#update-2026-12-01-pr-6-as-built) has the reasons), after four reviews:
  1. `PostgresAudit` (`postgres/log.rs`) runs the shared chain engine over Postgres. Every append, drain and prune locks `audit_head` `FOR UPDATE` in a `READ COMMITTED` transaction with `synchronous_commit = on`; the head row names the newest seq, its hash and its epoch (the fixed epoch 1 until PR 7). Each `append` call is its own transaction: there is no group commit, and appends of several callers queue on the head lock. Reads take one snapshot and are bounded by the head in it. Checkpoints are signed after the commit by a worker thread (`postgres/signer.rs`), inserted with `ON CONFLICT DO NOTHING`, and the stored row is read back and checked.
  2. Triggers (`postgres/triggers.sql`, version 5): `audit`, `checkpoints`, `audit_head` and `audit_pending` refuse update and truncate. A new `audit` row must be past the head: the next seq after it, or after a row the same transaction wrote past it; it links to that row (or to the head), hashes to its `entry_hash`, names its record's id and its record's time (`at`, RFC 3339 text Postgres reads as a time) and carries the head's epoch or one more; at commit, every row the transaction wrote is of the head's epoch. Nothing else lets a row in: no anchor, no genesis case, so a row can be put neither below the head nor past a gap. A deferred trigger checks at commit that the head names the newest row. The head only moves forward, its epoch by one at most in a transaction, savepoints or not, and never after the head moved in that transaction (the head row keeps the ids of the transactions that last raised the epoch and last moved the seq, set by the trigger only), so a row's check run early cannot let it commit under a raised epoch. A checkpoint is inserted only at or below the head, with the hash of the row there. An anchor is inserted only as `deleting`, in the transaction that wrote its prune record as the head, past the newest anchor (named as its previous one), through a row that has a checkpoint of the same hash; only the prune role changes its `state` or `shipped_at`. Deletes of `audit` and `checkpoints` pass only for the prune role and only below an anchor. `audit_meta` rows are never deleted; `entry_hash` never changes; `min_reader_version` is written only by the schema's owner; it and `dpop_max_iat` are plain non-negative decimal integers and only grow. An export cursor never moves back or past the head and keeps its name, creation time and blind key. Every function has `search_path = pg_catalog, <schema>, pg_temp` and names every table with its schema, so a temp table of the same name changes nothing (`pg_temp` is searched first for an unqualified name even when it is not listed). The functions of PR 5 (`run_spans_no_update`) got the same path. The migration check refuses a schema whose triggers are missing or disabled.
  3. What the store trusts (`postgres/trust.rs`). The triggers cannot check a signature, and the runtime role can insert checkpoint and anchor rows, so no code path acts on one the store has not verified under a key the handle knows (its own, and those given with `with_trusted_keys`, the JWKS with retired keys). `trust.rs` is the only module that reads the two tables; its decoders are private, and it hands out verified rows or an error. The signed verify alone gets rows wrapped as unverified, and checks them itself. A unit test fails when any string in the crate's source names either table outside `trust.rs`, the schema files and a list of exact statements and messages. So: the bound counts from the newest checkpoint that verifies (`last_checkpoint` answers that one); reads, `verify_chain`, export cursors and prunes start after the newest anchor the prune role marked done, or a newer one that verifies, with no cap a planted row can fill (past 256 anchor rows that do not verify a read fails); a prune boundary, the "before" checkpoint, `checkpoint_signed`, `checkpoint_if_new` and every checkpoint read take only checkpoints that verify; the signer takes a prune record's time only from an anchor that verifies; a prune refuses to run, before it signs, while the newest anchor row or the one deleting does not verify. A checkpoint the signer would store whose seq holds a row that does not verify is refused (it cannot be replaced): the signer fails and the log stops at its bound, fail closed. The search for the newest signed checkpoint looks at 256 rows; past that the bound counts from 0. A row checked once, verified or not, is not checked again under the same keys, so planted rows slow the reads down only once; the first is logged at warn. A read never answers over a hole: `range`, `entry_at` and an export fail at a missing seq past the floor, and every read fails while a `deleting` anchor above the trusted one does not verify and the row past the floor is gone. `signing_kids` names only the keys of rows that verify; `unverified_kids` the others. The repair of forged rows is in ADR-0037's note: the schema owner or a superuser deletes them with the delete trigger off.
  4. Pending records (`postgres/pending.rs`): `revoke_recorded`, `revoke_selected_recorded`, `refund_recorded` and `grant_approval_recorded` (the new `PendingRecords` trait) write the effect and the `audit_pending` row in one transaction. Each append drains pending rows first, in id order: up to 256 rows that are not slack and up to 256 slack rows, so slack rows are never stuck behind ordinary rows that wait at the bound. A drain refuses a pending record whose id the log holds already. The delete trigger lets a pending row go only when a row with the same record id and the same record text is in `audit`. A drain thread also drains every second (`DEFAULT_DRAIN_INTERVAL`) and on each pending write. A pending record whose revocation revoked a lease is slack-eligible; one that revoked nothing waits. `wait_recorded` answers the record's entry once it is in the chain.
  5. The bound check of a refund or a grant runs last in its transaction, after its pending row is written: a transaction advisory lock, the head `FOR SHARE`, then the unsigned tail and every pending row counted (its own once). It is refused when the last pending row would land at or past the bound. So one place left takes one refund, and twelve refunds racing for it apply one.
  6. A pending row that does not decode, or names another record id, fails every append with `Corrupt` and stays (fail closed). The repair: look at the row, then delete it with its delete trigger off in one transaction. A superuser can use `SET LOCAL session_replication_role = replica` (`tests/postgres/audit_bound.rs`); the schema's owner cannot set that parameter, and runs `ALTER TABLE audit_pending DISABLE TRIGGER audit_pending_delete`, the delete and `ENABLE TRIGGER` in one transaction (`tests/postgres/audit_forged.rs`).
  7. A record that holds the character U+0000 is refused before anything is written: the triggers' `json` functions cannot turn it into text. SQLite stores it; `differences.rs` asserts both. Callers can put it into a record through a refused tool name (`invalid_name`) and a user subject; decided for the server wiring (PR 9): such a request is denied before its record is built (ADR-0037's note).
  8. Prunes (`postgres/retention.rs`) run their deletes with a second login when `with_prune_login` is set; that login needs `attenuo_prune` only (`SELECT` on what the deletes read). The plan and the prune's age guard look at the time of every row the prune would delete, as times, not at the boundary's alone, 50,000 seqs a statement and at most 250,000 rows a prune (`prune_too_large`); a row's time is at most a day ahead of the clock unless the owner writes it: the runtime role can append rows of any time, so the times need not grow with the seqs (a row dated 2000 at the boundary made the old rule prune rows an hour old). The store marks an anchor shipped as the prune login; only the prune role may. Before any delete, a prune step checks the anchor: its signature under a known key, a verified checkpoint at its boundary of its hash, its prune record at `prune_seq` of its hash, and its previous anchor. Otherwise it deletes nothing. A prune holds a gate of its handle, so its own appends wait; a prune whose head moved between its signatures and its transaction (an append of another handle) starts again, at most 4 times, with its record made once. A deadlock or a serialization failure in its transaction is retried as any write is.
  9. Export cursors (`postgres/export_cursor.rs`): `export_commit` past the head is refused on Postgres (SQLite moves the cursor); `differences.rs` asserts both. Registration locks the cursor table `EXCLUSIVE`, which also waits for a writer holding a cursor row, so the two cannot deadlock.
  10. `NodeMarker` (`postgres/liveness.rs`) is an `audit_meta` row that only grows.
  11. A commit whose outcome cannot be confirmed answers outcome-unknown as #462 defines it: the store looks up the transaction's last record by its id on another connection. Found at our seq with our hash, the commit was ours, and only that head, read back, is handed to the signer. A transaction that held drained pending rows only can match another transaction that drained the same rows, so a match there is found, not ours. Not found after an `ERROR` whose SQLSTATE says the server rolled back (classes `23`, `P0`, `40` but not `40003`, `22`, `42`, `55`, `54`, `0A`, `25`, and `57014`; a unit test holds the table), nothing was written. Not found after anything else (a lost connection, a deadline, `FATAL`, classes `08`, `57P0x`, `58`, `XX`, an unknown code) or a lookup that fails, the outcome is unknown. The `COMMIT` command tag is not checked: the driver does not show it, and no path sends `COMMIT` after a failed statement.
  12. The signer latches when the head it reads names another hash at a seq it was handed, or a lower seq, and from then on signs nothing; the append that saw it fails with `SignerLatched`. Its own pass checks every row it was handed before it signs. A row gone under a prune counts as held when the anchor the reads trust covers it; an anchor nobody signed is passed over.
  13. The schema of PR 5 is not migrated forward: version 1 now creates the audit tables, so a PR 5 schema (never shipped) is refused by the migration check and by `migrate`, both with "drop it and run `attenuo store migrate` again".
  14. Notes for the server wiring (PR 9 and PR 11): every handle on a database gets the whole key set (`with_trusted_keys` with every key of the JWKS, retired ones too), or it reads another handle's prune as a hole and fails its reads until that prune is done; the server's prune login (`with_prune_login`) also marks anchors shipped, so a server with a sink needs it; at start the server logs `unverified_kids` at warn (a key left out of the JWKS shows there, as `signing_kids` no longer names it); the SQLite import copies each row's `at` as stored and runs as the schema owner. One prune deletes at most 250,000 entries on Postgres (`prune_too_large`): the automatic prune plans the capped range (the plan names it), not `u64::MAX`, and prunes a backlog in several runs. At a key reload, the server asks a handle that still trusts the old keys which keys sign rows (`signing_kids` of a handle given the new set no longer names a dropped key), and refuses the reload while `unverified_kids` is not empty.
  15. Open: what replication does to the audit log (a standby, a failover that loses the newest commits, the warning when no synchronous standby is set) is left to PR 7 and PR 8. Left to PR 11: the start-up privilege check, pooler detection with PgBouncer in CI, the admin revocation answering `audit_id` or `"audit_pending": true`, and `docs/reference/http-api.md`. `privileges.rs` is not built here. The `SET LOCAL` timeouts are checked at `open` already (PR 5).
  16. Tests. The conformance suite on Postgres runs every case (no Postgres skips left), with the new `pending_records_drained_and_refused_at_the_bound` case. `tests/postgres/audit.rs`: the triggers refuse a row that does not link, hash or follow the head, a foreign, backward or epoch-jumping head, and a pending delete before its record is chained; the runtime role cannot update or delete audit rows; the SQL hash equals the Rust hash (property test); each kind of unconfirmable commit, with and without pending rows; a lost commit looked up by its last record, and a row forged under its record id not taken as ours; two appenders queue on the head (held lock, no sleeps); 100 appends from 4 handles leave no gap; an append racing a prune makes it start again, and a prune waits for an append in flight; an append racing a revocation chains the pending record first; a rewritten head latches the signer on append and in its own pass; a verify reports a log that ends below its head or holds a row past it; registering export sinks waits for a cursor writer. `tests/postgres/audit_trust.rs`: as the runtime role, a row past a gap behind a planted anchor, a row below the head, the pruned range made again, an epoch jump, a checkpoint past the head or of another hash and each kind of foreign anchor are refused; temp tables named as the audit tables change no check (the superuser as a stand-in for a role with `TEMP`); a prune refuses an anchor nobody signed or signed by an unknown key, and reads ignore it; a forged checkpoint is neither counted nor signed over; a pending row goes only with its own record; the prune login needs only the prune role; the runtime role cannot bend the markers or the cursors; a schema without its triggers is refused. `tests/postgres/audit_forged.rs` (forged rows carry a known key id and a real signature over other bytes): a forged checkpoint between two real ones is never a prune boundary and nothing is signed; one at the head is not handed out; 255, 256 and 257 forged rows around the scan of 256; 20 planted anchors move no read, verify start or export cursor, are never listed, and block prunes before they sign; 257 fail the reads; a planted anchor gives the signer no time and latches no handle; a planted anchor marked done stops the prunes; each check of a prune step and each branch of the anchor guards alone; the empty head, the epoch per transaction and the row epoch at commit; the owner's repair; text with a backslash before `u0000` is stored; the epoch's repair; rows that do not verify checked once (a counter, not a timing); reads over a hole another handle's prune or a hand delete left fail; `signing_kids` without a made-up key; a done anchor listed without its key; an older `deleting` anchor that does not verify; only the prune role marks an anchor shipped. `tests/postgres/audit_age.rs`: a row's `at` is its record's and at most a day ahead; a backlog pruned a cap at a time; every window and every page of the age check read; a row dated exactly at a `Before` bound kept; a cutoff before the year 1; 16 back-dated rows, one back-dated head row and one back-dated row inside the range move neither the plan nor the prune past a young row. `tests/postgres/audit_bound.rs`: the last place below the bound, a checkpoint every entry, twelve refunds for one place, a refund that waits for a place another holds or for an append in flight, a slack record past 256 waiting rows, the slack flag of an ordinary record, and an undecodable pending row with its repair.

### PR 7. Leader fencing and standbys (feature `postgres`)

- **Scope.**
  1. `cluster_epoch` and `cluster_lease`; renewal and takeover on a dedicated connection outside the pool; a not-replicated renewal counts as not renewed.
  2. The fence wired into every write transaction; the fenced reads of section 2 (`check_all`, `check_active`, stream re-check, re-check after the append, approval-token signing, admin reads).
  3. The self-fence (`503 not_leader`, streams ended, jobs stopped), resume or step down.
  4. `/readyz` unchanged in meaning; new `/leaderz`; the pod label `attenuo.dev/role=leader` through an opt-in Role.
  5. Standbys with warm config and digests in `cluster_nodes`.
  6. The takeover steps of ADR-0037 section 2: reload files, gates, rollback checks, promotion record (`cluster.promote`, slack only with no digest drift), DPoP fence, jobs, notifier and outbox recovery.
  7. `GET /admin/cluster`; clock skew check.
- **From PR 5.** Every write of the Postgres store already runs `PostgresLeaseStore::fence` first, and `check_all`, `is_active` and `approval` already read through `fenced_snapshot`, so the fence is filled in in that one function.
- **Files.** `crates/attenuo-audit/src/postgres/cluster.rs`, `crates/attenuo-server/src/{cluster.rs (new),lib.rs,state.rs,routes/ops.rs,routes/admin.rs,notify.rs,dpop.rs}`, `docs/reference/http-api.md`.
- **Tests.** Two server states on one Postgres: only one leads. Killing the leader's connection promotes the other within TTL plus a renewal. A deposed leader's write is refused `fenced` and its `check_all` answers `not_leader`, even when it has not noticed. Renewal is not delayed by a long write holding the epoch share lock. A deposed leader ends its streams. A standby with a different policy file shows it in `/admin/cluster`, and its promotion record is record first. DPoP proofs accepted by the old leader are refused after takeover. A test enumerates the write methods and the enforcement reads and checks each is fenced.
- **Security focus.** No write and no enforcement read without the epoch; the self-fence margin; what `/admin/cluster` shows, and to which role.
- **Status.** Split in two. **PR 7a, the store half: done (2026-12-01)**, experimental, behind the feature and not reachable from the server's config. **PR 7b, the server half: not started.** As built in 7a, and where it differs from the lines above and from ADR-0037 (its [dated note](../decisions/0037-postgres-and-high-availability.md#update-2026-12-01-pr-7a-as-built) has the reasons):
  - *Tables.* `cluster_epoch (id, epoch, node_id)` and `cluster_lease (id, node_id, epoch, lease_until)`, one row each, made by schema version 1 (changed in place, as no Postgres schema was shipped). The runtime role may update both; the prune role may update neither, and takes the fence's share lock through `cluster_fence(epoch)` (a `SECURITY DEFINER` function that only reads the row `FOR SHARE`), so it cannot lock the row `FOR UPDATE`. Triggers: no insert, delete or truncate; the epoch moves only by one, to the node and epoch the lease names; a lease is taken only once it ran out by the database's clock at the start of the transaction, with the epoch one more; no lease runs more than 60 seconds past the database's clock; and the two rows name the same node and epoch at every commit. The holder of the runtime credential can release a live lease and take it in one transaction, several times (one epoch per step); each takeover still waits for every write of the old epoch. An audit row and the audit head must carry the epoch in `cluster_epoch`, checked under its share lock and again at commit, and a transaction that moved the audit head cannot then take over (`audit_head.seq_xid`): a takeover first, then audit rows, is allowed.
  - *The lease.* `LeaderLease` (`postgres/cluster.rs`) renews, takes over and steps down on a connection of its own. A takeover attempt reads the lease without a row lock first and locks it only when it looks run out, so a standby's tick never holds up the leader's renewal. Times are the database's (`now()`). A renewal counts only when its commit answered and no `WARNING` came with it (the not-replicated warning of a synchronous commit is one; the transaction sets `client_min_messages = warning` first, so a session setting cannot hide it); an error, a timeout, a lost connection or a warning is "not renewed", and the node's `Fence` runs out at its self-fence: the send time of the last confirmed renewal plus the TTL, less the margin (defaults: TTL 5 s, renewal every second, margin 1 s; TTL at most 60 s).
  - *The fence.* `PostgresLeaseStore::open` and `PostgresAudit::open` take the node's `Fence`. Every write transaction starts with `SELECT cluster_fence($mine)`, which reads `cluster_epoch` at that epoch `FOR SHARE` as the schema's owner; false is `AuditError::LeaderFenced`. The fenced reads compare the epoch in their snapshot; another epoch is `AuditError::NotLeader`. Both are refused before the database when the fence holds no epoch or is past its self-fence, and a refusal by the database clears the fence. A renewal touches only `cluster_lease`, so a write holding the share lock never delays it; a takeover raises the epoch last, so it waits for every write in flight.
  - *Which reads are fenced.* Every read of the store traits, except the records of a lease's issue, written once with it (`binding`, `resources`, `lease_cnf`, `subject`, `subjects`, `originating_user`), the start-up key check `signing_kids`, and the methods that reach no database. `take_approval` and `prune_step` now make their first read in a fenced snapshot. `tests/postgres/cluster.rs` reads the trait sources and fails for a method it has not classed.
  - *Errors.* The server answers both new errors with 500 until PR 7b maps them to `503 not_leader`. A prune that committed and then finds its node deposed answers as done, with no "after" checkpoint.
  - *Notes for 7b.* (1) On a node that does not lead, the checkpoint signer and the pending-record drain count each refused pass as a failure and keep polling, without a fence of their own: 7b should stop or idle them on a standby, so a standby does not report a failing signer. (2) A leader that steps down and then ticks takes its own lease back at the same epoch (it still names this node): no takeover, no new epoch. 7b must not use "the epoch changed" as the sign that this node became leader; it must use the role a tick answers. (3) A tick can also answer `Leader` at a higher epoch with no `Standby` in between: whoever holds the runtime credential can release the lease and take it again in this node's name, which the node then adopts. So 7b keys its takeover steps on the pair (role, epoch): a new epoch means the takeover steps run again. (4) A leader that restarts gets a new node id, so it cannot adopt its old lease: it waits until that lease runs out, up to one TTL, like any standby.
  - **PR 7b owes:** the timer that ticks the lease; the self-fence's `503 not_leader`, ended streams and stopped jobs; `/leaderz`; the pod label through an opt-in Role; standbys with warm config and digests in `cluster_nodes`; the takeover steps (reload, gates, rollback checks, the promotion record `cluster.promote`, the DPoP fence, jobs, notifier and outbox recovery); `GET /admin/cluster`; the clock skew check; and the server tests above (streams, `/admin/cluster`, DPoP after takeover).

### PR 8. Replication attestation and rollback reference (feature `postgres`)

- **Scope.** `[store] replication` required and checked at start, reconnect and every renewal tick; step down when it changes; the not-replicated `COMMIT` warning as outcome-unknown; multi-host URLs with read-write targeting; `checkpoint_deliveries` and the prune guard reading it; `[audit.sink] kind = "file"` refused with Postgres; reading the sink's newest acknowledged checkpoint back (S3, a webhook `reference_url`); `[store] rollback_reference = "none_attested"`; the export cursor and timeline checks at takeover, start and reconnect; `audit_rollback_detected`; the fork acknowledgement record (`audit.fork_ack`), with verifier support in `attenuo-audit` and both SDKs.
- **Files.** `crates/attenuo-audit/src/postgres/{replication.rs,log.rs}`, `crates/attenuo-audit/src/{checkpoint.rs,export.rs,shipped.rs}`, `crates/attenuo-server/src/{sink.rs,cluster.rs,config.rs}`, `sdk/python`, `sdk/typescript`.
- **Tests.** Start refused without `replication`. `"synchronous"` refused on a server without a standby, and the leader steps down when `synchronous_standby_names` is emptied at runtime. `async_accepted` refused without a readable reference. A head moved back below the sink's checkpoint refuses appends. A fork acknowledgement verifies in all three verifiers.
- **Security focus.** The reference is outside the database; a fork acknowledgement cannot hide entries covered by a shipped checkpoint.

### PR 9. `attenuo store migrate`, `store import`, `store activate-format` (feature `postgres`)

- **Scope.** Migrate with an advisory lock and the `compatible_from` rule; the version gate in the server; import per ADR-0037 section 12 (order, digest, deliveries, marker, lapse report, estimate, `--dry-run`); format activation raising `min_reader_version`.
- **Files.** `crates/attenuo-cli/src/{cli.rs,main.rs,store_cmd.rs (new)}`, `crates/attenuo-audit/src/postgres/{migrations.rs,import.rs,digest.rs}`, `docs/reference/cli.md`.
- **Tests.** Import of a pruned log with approvals, counters and markers verifies and digests match. A tampered source refused. A non-empty target refused. A NUL byte in a text column fails with its table and key. An old binary refused past `compatible_from` and below `min_reader_version`.
- **Security focus.** The import never re-hashes or re-signs; migration and runtime credentials stay apart.

### PR 10. Fault injection, measurement and failover drill (tests, bench, docs)

- **Scope.**
  1. An in-test TCP proxy between nodes and Postgres. Faults, each its own test:
     1. blackhole a node's connections;
     2. delay them;
     3. cut a connection in the middle of `COMMIT`;
     4. stop the leader past the TTL, then resume it under load;
     5. renewal under heavy write load with a slow synchronous standby;
     6. a blackholed leader holding a transaction with the epoch share lock;
     7. the old leader partitioned while an unfenced old primary still accepts writes;
     8. `synchronous_standby_names` emptied at runtime;
     9. a crash between commit and signature, then a takeover;
     10. a crash with pending rows, then a takeover;
     11. a takeover with the signer down;
     12. a restore of an older snapshot;
     13. pool exhaustion;
     14. a deposed leader under load;
     15. a transaction pooler;
     16. a slow signer;
     17. the two lock facts the design rests on (unverified facts 1 and 3 of the ADR).
  2. A history checker over recorded operations. Rules:
     1. no allow whose lease check began after a revocation was acknowledged;
     2. no forward after a re-check that began after an acknowledged revocation;
     3. spend never above a limit;
     4. one consumer per approval;
     5. every acknowledged revocation and refund reaches the chain;
     6. no granted approval without its record;
     7. no DPoP proof accepted twice across a takeover;
     8. the chain is gap-free.
  3. A synthetic old reader (a build that refuses the new field) on one chain with the new binary.
  4. `attenuo-bench` against Postgres (1, 8, 32 clients; the cost of the epoch share lock and the fenced reads).
  5. A failover drill with a primary and a synchronous standby in containers, under load, measuring the failover time against ADR-0037 section 2.
- **Files.** `crates/attenuo-audit/tests/fault/*.rs`, `crates/attenuo-server/tests/ha_*.rs`, `crates/attenuo-bench/src/*`, `scripts/` (drill), `docs/design/performance.md`, a new file under `docs/design/bench/`.
- **Security focus.** That the checker's rules are the ADR's claims, and the drill really runs synchronous replication.

### PR 11. Server config, Helm and docs

- **Scope.**
  1. `[store] backend = "postgres"` accepted with its settings, and marked experimental for one release.
  2. SQLite-only settings refused with Postgres (`sqlite_path`, `durability`, `wal_checkpoint_seconds`, `allow_network_filesystem`), and `[audit.retention] archive_dir` until an archive every node can reach exists.
  3. The cargo feature on in release builds.
  4. Helm: `store.backend`; standbys as extra replicas only with Postgres; healthy and routable kept apart (readiness on `/readyz`, the Service on the leader label, `/leaderz` for other load balancers); the opt-in Role for the label, since the chart sets `automountServiceAccountToken: false`; a PodDisruptionBudget; a pre-upgrade migrate Job; no PVC with Postgres.
  5. Docs: an HA section in the deploy guide (replication, roles and rotation, TLS, timeouts, pooling, upgrade order, failover times, the trust boundary, statement logging), the recovery runbook, config reference, multi-replica note updated.
- **From PR 5.** The Postgres store is synchronous and blocks its caller for each call (up to its I/O deadline), so the server must call it from blocking threads (`spawn_blocking`), never directly from an async task. A call from an async task does not panic (it runs on a helper thread), but it holds the runtime's worker. The helper thread is started for every statement on any thread where `Handle::try_current` succeeds, and that includes `spawn_blocking` threads, where `block_on` would work directly: measured, `is_active` takes about twice as long there (about 600 µs against 300 µs). So PR 11 gives each connection a long-lived I/O thread, or probes once per thread whether `block_on` works, instead of a thread per statement. The start-up privilege check of ADR-0037 section 8 is done here too.
- **Files.** `crates/attenuo-server/src/{config.rs,state.rs}`, `crates/attenuo-server/Cargo.toml`, `deploy/helm/attenuo/*`, `docs/guides/deploying.md`, `docs/reference/config.md`, `docs/design/multi-replica.md`, `CHANGELOG.md`.
- **Tests.** Config refusals. Helm template tests (more than one replica refused with SQLite; the Service selects the label). An end-to-end start of two nodes from the chart values in CI.
- **Security focus.** That nothing the earlier PRs require is optional in the shipped config.

## 4. What each PR leaves true

| After | SQLite users | Postgres |
|---|---|---|
| PR 1 to 3 | Same behaviour | Does not exist |
| PR 4a | Checkpoints signed after commit, larger tamper bound (BREAKING) | Does not exist |
| PR 4b | Outcome-unknown rule (BREAKING, done) | Does not exist |
| PR 4c | Re-check after the append (done) | Does not exist |
| PR 5 to 9 | Same as after PR 4a to 4c | Built behind a cargo feature, tested in CI, not reachable from the server config |
| PR 10 | Same | Measured and drilled |
| PR 11 | Same | Opt in with `[store] backend = "postgres"`, experimental for one release |
