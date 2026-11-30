# Postgres and high availability: inventory and plan

- Status: proposed, with [ADR-0037](../decisions/0037-postgres-and-high-availability.md). Nothing here is built.
- Date: 2026-11-30. Base: `main` at 190762a8.
- Shape: v1 is Postgres with one active node, fenced by the database, and hot standbys. Active-active is a later ADR ([its starting list](../decisions/0037-postgres-and-high-availability.md#15-later-active-active)).
- Builds on: [multi-replica readiness](multi-replica.md).

Section 1 is the inventory of state, read from the code. Section 2 is how each store method locks on Postgres. Section 3 is the plan: eleven PRs another engineer can take one at a time. The reasons are in the ADR.

## 1. Inventory

Columns:

- **Where today**: the table in the one SQLite file, or the memory structure, with its source file.
- **Need**: `durable` must survive a failover and is read by whichever node is active; `active` lives on the active node and may start empty at takeover; `files` must be the same on every node.
- **Two nodes today**: what goes wrong if two servers ran now (on two files, since the fence refuses two on one file).
- **v1**: what the plan does with it, and the PR.

### 1.1 Rows in the database file

| State | Where today | Need | Two nodes today | v1 |
|---|---|---|---|---|
| Audit chain | `audit` (`sqlite/schema.rs`), appended by `Inner::commit_tx` (`sqlite/log.rs`) | durable, gap-free | Two chains | One chain, `audit_head` row lock, epoch check, chain and head triggers (PR 6) |
| Signed checkpoints | `checkpoints`, signed inside the append | durable | Two sets | Signed after commit, inserted by seq (PR 4 for SQLite, PR 6) |
| Prune anchors | `audit_anchors`, `prune_through` (`sqlite/retention.rs`) | durable | Two sets | Anchor signed outside the lock, inserted if the head did not move (PR 4, PR 6) |
| Entry hash version, DPoP liveness marker | `audit_meta` (`sqlite/liveness.rs`) | durable | Each file its own fence | Same rows; marker writes check the epoch; the restart fence covers takeover (PR 6, PR 7) |
| Leases, parents, revocation | `leases`, recursive revoke (`sqlite/leases.rs`) | durable | A revocation on one node is not seen on the other | Same rows, locks per section 2, pending record with each revocation (PR 5) |
| Lease bindings, subjects and issuer, resources, `cnf` | `lease_bindings`, `lease_subjects`, `lease_resources`, `lease_cnf` | durable, write-once | Unknown on the other node | Same rows (PR 5) |
| MCP session digests | `lease_sessions` | durable | Revoke by session finds one node's | Same rows (PR 5) |
| Run labels, span index | `run_labels`, `run_spans` | durable | Taint on one node only | Same rows (PR 5) |
| Approvals | `approvals`; `create_approval` reads then inserts | durable | An approval exists on one node | Root lease row `FOR UPDATE` in `create_approval`; conditional updates elsewhere (PR 5) |
| Counters and charge log | `budget_counters`, `budget_charges` (`sqlite/budgets.rs`) | durable | Full budget per node | Conditional updates; `distinct` under `FOR UPDATE` in key order (PR 5) |
| Per-user windows | `user_windows`, `user_window_charges` | durable | Counted per node | Conditional updates (PR 5) |
| Value, span and user keys | `budget_meta` | durable, written once | Different per file | Created by the first migration (PR 5) |
| Hop limits | `hop_limits` (display) | durable | Display differs | Same (PR 5) |
| Credential and client assertion markers | `used_credentials` (`sqlite/replay.rs`); used by `replay.rs`, `idp/intake.rs`, `routes/token.rs`, `clientauth.rs`, `routes/approvals.rs` | durable | Accepted once per node | One sorted multi-key upsert, approximate capacity (PR 5) |
| Notice outbox | `notice_outbox` (`sqlite/outbox.rs`) | durable | One outbox per file | Same rows; the new leader recovers open rows (PR 5, PR 7) |
| Schema version | `PRAGMA user_version` (`sqlite/migrations.rs`) | durable | n/a | `schema_migrations` with `compatible_from` (PR 5, PR 9) |
| New: leader row | none | durable | n/a | `cluster_leader (node_id, epoch, lease_until)` (PR 7) |
| New: node rows | none | durable | n/a | `cluster_nodes` with digests per node (PR 7) |
| New: pending records | none | durable | n/a | `audit_pending`, drained by the append (PR 5, PR 6) |
| New: record format gate | none | durable | n/a | `min_reader_version` in `audit_meta` (PR 6) |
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
| Checkpoint sink queue | `sink.rs::CheckpointSink` | active | Each ships its own | New leader re-ships the newest undelivered checkpoint (PR 8) |
| Notifier queue and expiry watch | `notify.rs` | active | Duplicates, missed expiries | New leader recovers open outbox rows and pending approvals (PR 7) |
| Checkpoint timer, auto prune, lease maintenance | `lib.rs::spawn_checkpointer`, `auto_prune.rs`, `spawn_lease_maintenance` | active | Repeated or extra work | Leader only (PR 7) |
| Audit writer queue, write gate, WAL checkpointer, file fence | `sqlite/log.rs`, `connection.rs`, `wal.rs`, `fence.rs` | active | n/a | Writer queue per node; the rest SQLite only |
| Metrics | `metrics.rs` | active | Gauges duplicated | Leader and standbys labelled by role |

## 2. Isolation per method

Postgres, READ COMMITTED. "Epoch" is the leader check of ADR-0037 section 2, the first statement of every write transaction. Retries: `40P01` and `40001`, up to 3, only where the column says so.

| Method | Statements and locks | Retry |
|---|---|---|
| `append`, `append_synced`, `append_with_slack` (batch) | epoch; `audit_head FOR UPDATE`; newest checkpoint; drain `audit_pending`; one multi-row `INSERT`; head update | no (outcome-unknown rule) |
| checkpoint insert | epoch; `INSERT ... ON CONFLICT (seq) DO NOTHING`; compare an existing row | yes |
| prune transaction | epoch; `audit_head FOR UPDATE`; head must equal the signed `H`; prune record; anchor | yes (with a new anchor) |
| prune deletes | prune role; `DELETE ... WHERE seq BETWEEN $a AND $b AND seq <= through_seq` | yes |
| `register` | epoch; parent `FOR SHARE`; `lease_prune_runs` check; upsert that never clears a revocation | yes |
| `revoke`, `revoke_selected` | epoch; one recursive `UPDATE ... WHERE revoked_at IS NULL RETURNING`; `audit_pending` insert | yes |
| `renew` | epoch; `lease_prune_runs` check; `UPDATE ... WHERE revoked_at IS NULL` | yes |
| `bind`, `record_resources`, `record_cnf`, `record_subject`, `record_originating_user` | epoch; `INSERT ... ON CONFLICT DO NOTHING`, then compare (write-once) | yes |
| `is_active`, `check_all`, `binding`, `subject(s)`, `lease_cnf`, `resources` | plain reads on the primary | n/a |
| `record_session`, `add_label` | epoch; `INSERT ... ON CONFLICT DO NOTHING` (first label per source kept by key) | yes |
| `add_spans` | epoch; root lease `FOR UPDATE`; evict oldest beyond `MAX_SPANS_PER_RUN`; insert | yes |
| `create_approval` | epoch; root lease row `FOR UPDATE`; read pending for the call and the run cap; insert | yes |
| `decide_approval`, `take_approval`, `take_approval_by_id`, `restore_approval` | epoch; `UPDATE ... WHERE id = $1 AND state = ... RETURNING` | yes |
| `charge`, `charge_windowed` | epoch; ensure rows (`INSERT ... ON CONFLICT DO NOTHING`, sorted keys); `distinct` rows `FOR UPDATE` in key order; `UPDATE ... SET used = used + $n WHERE ... AND used + $n <= $max RETURNING` per counter; charge rows | yes, before commit only |
| `refund` | epoch; `UPDATE budget_charges ... WHERE refunded_at IS NULL RETURNING`; counters in key order; `audit_pending` insert | yes |
| `use_all_once` | epoch; one sorted `INSERT ... SELECT unnest(...) ON CONFLICT ... DO UPDATE ... WHERE expired RETURNING`; capacity from the leader's count | yes |
| outbox insert, settle | epoch; `INSERT ... ON CONFLICT (event_id) DO NOTHING`; `UPDATE ... WHERE id = $1 AND open` | yes |
| `prune_leases`, `prune_sessions`, `prune_run_state`, `prune_user_windows` | epoch; bounded batches with `FOR UPDATE SKIP LOCKED`; `lease_prune_runs` written in the first delete batch of a run | yes |
| DPoP marker `extend_dpop_max_iat` | epoch; `INSERT ... ON CONFLICT DO UPDATE ... WHERE stored < new` | yes |
| leader renew, takeover | `UPDATE cluster_leader ... WHERE ...` (no epoch check: it is the epoch) | yes |

## 3. Phased plan

Rules for every PR:

- Independently mergeable; `[store] backend = "sqlite"` stays the default.
- The Postgres code is behind the cargo feature `postgres`, off by default, and the backend is marked experimental until PR 10 passes.
- Each security-critical mechanism lands with its own tests and review in its own PR; PR 11 only accepts the config, packages and documents.
- `Refs: ADR-0037` in each commit.

Order and parallel work (an arrow means "needs"):

```
PR 1 --+--> PR 2 --+--> PR 4 (SQLite behaviour changes)
       |           |
       +--> PR 3 --+--> PR 5 --> PR 6 --+--> PR 7 --+
                                        |           +--> PR 10 --> PR 11
                                        +--> PR 8 --+
                                        +--> PR 9 --+
```

PR 2 and PR 3 run in parallel after PR 1. PR 4 runs in parallel with PR 5 and PR 6. PR 7, PR 8 and PR 9 run in parallel after PR 6. PR 10 needs PR 4 and PR 7 to PR 9. PR 11 is last.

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

### PR 3. One conformance suite (tests)

- **Scope.** A suite generic over a backend factory, with `open()` and `open_second()` (a second handle on the same database, for concurrency). Instantiated for memory and SQLite. `just test-postgres` and a `test-postgres` CI job (service container, `ATTENUO_REQUIRE_POSTGRES=1`) that has no cases until PR 5. Tests it duplicates are removed in the same PR, listed in its description.
- **Files.** `crates/attenuo-audit/tests/conformance/*.rs`, `justfile`, `.github/workflows/ci.yml`.
- **Case list.**
  1. Leases: register, renew, expiry, unknown lease inactive, revoke cascades, revoke counts only changes, revoke unknown refused, renew revoked refused, register under a run being deleted refused, selector preview equals revoke.
  2. Write-once records: bind, resources, `cnf`, subject, originating user: same value no-op, other value `BindingConflict`.
  3. Run state: sessions write-once per `(session, server)`, labels keep the first per source, spans evict oldest past `MAX_SPANS_PER_RUN`, find spans.
  4. Approvals: create reuses a pending twin, per-run pending cap, decide once, take once, take by id, restore, remove, expiry, holder fields kept.
  5. Run limits: `calls`, `sum`, `calls_per`, `distinct`; all-or-none over several hops; exhausted names the limit; refund once; `distinct` refund keeps values other decisions used (SR-62); windows charge and refund.
  6. Replay: first use recorded, second refused until expiry, expired overwritten, duplicate in one call refused, all-or-none over several keys, full refused.
  7. Outbox: insert once per `event_id`, open rows in order, settle once, prune by age per namespace.
  8. Audit: append and read back, gap-free under concurrent appends, verify detects an edited, deleted and reordered row, checkpoints at boundaries, signer down at a boundary, slack only for eligible records, prune and anchors, reads clamp to the anchor, export pages never pass the head.
  9. Concurrency with two handles: two charges on one counter never pass the limit; two decides of one approval have one winner; two `create_approval` for one call make one; two `use_all_once` with one key record one; concurrent appends from both make one chain.
  10. Retention passes: leases, sessions, run state, user windows, each bounded and never deleting a live row.
- **Security focus.** Moved tests keep asserting the refusals, not only the happy paths.

### PR 4. Behaviour changes on SQLite: sign after commit, unknown commits, re-check after append

- **Scope.** Checkpoints signed after the commit by a signer thread, inserted by seq, synced; the append refuses past `every + min(64, every)` after waiting up to `SIGNING_BUDGET`; the prune's signatures outside the lock. The outcome-unknown rule for a whole batch, refunds and `give_back`. The lease re-check after the append for allowed calls. ADR-0035's amendment recorded there. CHANGELOG entry under Changed, since SQLite users see it.
- **Files.** `crates/attenuo-audit/src/{chain_engine.rs,checkpoint.rs}`, `crates/attenuo-audit/src/sqlite/{log.rs,retention.rs}`, `crates/attenuo-server/src/{authz/pipeline.rs,lib.rs,sink.rs}`, `docs/decisions/0035-external-signer.md` (More Information), `docs/reference/config.md`, `CHANGELOG.md`.
- **Tests.** A slow signer never holds the write lock (a revocation during it is answered at once); a down signer stops ordinary appends at the new bound and slack appends at the slack; the checkpoint bytes equal those signed inside a transaction; an I/O error at commit with the record present neither refunds nor gives back; a batch with an unknown commit is not retried record by record; a lease revoked between check and append denies the call.
- **Security focus.** The new tamper bound; SR-50 (a shipped checkpoint never names entries a power loss can take back); no double append.

### PR 5. Postgres lease store, replay store, outbox (feature `postgres`)

- **Scope.** `crates/attenuo-audit/src/postgres/`: pool with checkout timeout, client I/O deadlines, keepalive and `TCP_USER_TIMEOUT`; TLS with verification; password from file or environment, refused in the URL; migrations with `schema_migrations` and the role script (group roles, two login roles); every lease-store method per section 2, with the epoch check stubbed to a fixed epoch until PR 7; `use_all_once` as one sorted upsert; `lease_prune_runs`; `audit_pending` writes from revoke and refund.
- **Files.** `crates/attenuo-audit/src/postgres/{mod.rs,pool.rs,tls.rs,migrations.rs,roles.sql,leases.rs,budgets.rs,approvals.rs,replay.rs,outbox.rs}`, `crates/attenuo-audit/Cargo.toml`, `Cargo.toml`, `deny.toml`.
- **Tests.** The conformance suite on Postgres. Pool exhaustion fails within the timeout. `40P01` retried. TLS with a wrong CA or host refused. Both migration lists have the same versions.
- **Security focus.** Parameterized SQL only; no password in logs or errors; the lock order of section 2.

### PR 6. Postgres audit log, triggers and roles (feature `postgres`)

- **Scope.** `audit`, `checkpoints`, `audit_anchors`, `audit_meta`, `audit_head`, `audit_pending`; the engine over Postgres; reads bounded by the head in their snapshot; verify checks `max(seq) = head.seq`; `len` from the head; prune with the prune role; `min_reader_version`; the update, delete and truncate triggers, the chain trigger (with the anchor case), the deferred head trigger, fixed `search_path`; `TEMP` and `CREATE` revoked; the start-up privilege check (no superuser, owner, `BYPASSRLS`, `session_replication_role`); pooler detection; `SET LOCAL` timeouts verified at start.
- **Files.** `crates/attenuo-audit/src/postgres/{log.rs,retention.rs,triggers.sql,privileges.rs}`, `crates/attenuo-audit/src/postgres/migrations.rs`.
- **Tests.** The audit cases of the suite. Each trigger refuses for the runtime role. The SQL hash equals `entry_hash_from_json` (property test). A head moved by hand fails at commit. The privilege check refuses an owner and a superuser. A transaction pooler is detected (PgBouncer in CI as a second service).
- **Security focus.** The head is the only path to a new seq; triggers owned by the migration role; what the role split does and does not protect.

### PR 7. Leader fencing and standbys (feature `postgres`)

- **Scope.** `cluster_leader` with renew and takeover; the epoch check wired into every write transaction; the self-fence (`503 not_leader`, streams ended, jobs stopped); `/readyz` true only on the leader; standbys with warm config and digests in `cluster_nodes`; the takeover steps of ADR-0037 section 2 (reload files, gates, DPoP fence, jobs, notifier and outbox recovery); `GET /admin/cluster`; clock skew check.
- **Files.** `crates/attenuo-audit/src/postgres/cluster.rs`, `crates/attenuo-server/src/{cluster.rs (new),lib.rs,state.rs,routes/ops.rs,routes/admin.rs,notify.rs,dpop.rs}`, `docs/reference/http-api.md`.
- **Tests.** Two server states on one Postgres: only one leads; killing the leader's connection promotes the other within TTL plus a renewal; a deposed leader's write is refused `fenced` even when it has not noticed; a deposed leader ends its streams and answers `not_leader`; a standby with a different policy file shows it in `/admin/cluster` before failover; DPoP proofs accepted by the old leader are refused after takeover.
- **Security focus.** No write path without the epoch check (a test enumerates the write methods); the self-fence margin; what `/admin/cluster` shows, and to which role.

### PR 8. Replication attestation and rollback reference (feature `postgres`)

- **Scope.** `[store] replication` required and checked; the not-replicated `COMMIT` warning as outcome-unknown; multi-host URLs with read-write targeting; `checkpoint_deliveries` and the prune guard reading it; reading the sink's newest acknowledged checkpoint back (file, S3, a webhook `reference_url`); the export cursor and timeline checks at takeover, start and reconnect; `audit_rollback_detected`; the fork acknowledgement record format, with verifier support in `attenuo-audit` and both SDKs.
- **Files.** `crates/attenuo-audit/src/postgres/{replication.rs,log.rs}`, `crates/attenuo-audit/src/{checkpoint.rs,export.rs,shipped.rs}`, `crates/attenuo-server/src/{sink.rs,cluster.rs,config.rs}`, `sdk/python`, `sdk/typescript`.
- **Tests.** Start refused without `replication`; `"synchronous"` refused on a server without a standby; a head moved back below the sink's checkpoint refuses appends; a fork acknowledgement verifies in all three verifiers.
- **Security focus.** The reference is outside the database; a fork acknowledgement cannot hide entries covered by a shipped checkpoint.

### PR 9. `attenuo store migrate`, `store import`, `store activate-format` (feature `postgres`)

- **Scope.** Migrate with an advisory lock and the `compatible_from` rule; the version gate in the server; import per ADR-0037 section 12 (order, digest, deliveries, marker, lapse report, estimate, `--dry-run`); format activation raising `min_reader_version`.
- **Files.** `crates/attenuo-cli/src/{cli.rs,main.rs,store_cmd.rs (new)}`, `crates/attenuo-audit/src/postgres/{migrations.rs,import.rs,digest.rs}`, `docs/reference/cli.md`.
- **Tests.** Import of a pruned log with approvals, counters and markers verifies and digests match; a tampered source refused; a non-empty target refused; a NUL byte in a text column fails with its table and key; an old binary refused past `compatible_from` and below `min_reader_version`.
- **Security focus.** The import never re-hashes or re-signs; migration and runtime credentials stay apart.

### PR 10. Fault injection, measurement and failover drill (tests, bench, docs)

- **Scope.** An in-test TCP proxy between nodes and Postgres: blackhole, delay, cut in the middle of `COMMIT`. A history checker over recorded operations: no allow whose lease check began after a revocation was acknowledged (apart from forwarded and streamed calls within their bounds), spend never above a limit, one consumer per approval, gap-free chain. A deposed-leader test under load. A pooler test. A slow signer test. The previous release's binary and the new one on one chain. `attenuo-bench` against Postgres (1, 8, 32 clients; epoch share-lock cost). A failover drill with a primary and a synchronous standby in containers, under load. The experimental mark comes off only when this passes.
- **Files.** `crates/attenuo-audit/tests/fault/*.rs`, `crates/attenuo-server/tests/ha_*.rs`, `crates/attenuo-bench/src/*`, `scripts/` (drill), `docs/design/performance.md`, a new file under `docs/design/bench/`.
- **Security focus.** That the checker's invariants are the ADR's claims, and the drill really runs synchronous replication.

### PR 11. Server config, Helm and docs

- **Scope.** `[store] backend = "postgres"` accepted with its settings; SQLite-only settings refused with Postgres (`sqlite_path`, `durability`, `wal_checkpoint_seconds`, `allow_network_filesystem`) and `[audit.retention] archive_dir` until an archive every node can reach exists; the cargo feature on in release builds. Helm: `store.backend`, standbys as extra replicas only with Postgres, readiness on `/readyz`, a PodDisruptionBudget, a pre-upgrade migrate Job, no PVC with Postgres. Docs: an HA section in the deploy guide (replication, roles and rotation, TLS, timeouts, pooling, upgrade order, failover times, the recovery runbook, the trust boundary, statement logging), config reference, multi-replica note updated.
- **Files.** `crates/attenuo-server/src/{config.rs,state.rs}`, `crates/attenuo-server/Cargo.toml`, `deploy/helm/attenuo/*`, `docs/guides/deploying.md`, `docs/reference/config.md`, `docs/design/multi-replica.md`, `CHANGELOG.md`.
- **Tests.** Config refusals; Helm template tests (more than one replica refused with SQLite); an end-to-end start of two nodes from the chart values in CI.
- **Security focus.** That nothing the earlier PRs require is optional in the shipped config.

## 4. What each PR leaves true

| After | SQLite users | Postgres |
|---|---|---|
| PR 1 to 3 | Same behaviour | Does not exist |
| PR 4 | Checkpoints signed after commit, outcome-unknown rule, re-check after append | Does not exist |
| PR 5 to 9 | Same as after PR 4 | Built behind a cargo feature, tested in CI, not reachable from the server config |
| PR 10 | Same | Measured and drilled; no longer experimental |
| PR 11 | Same | Opt in with `[store] backend = "postgres"` |
