# Postgres and high availability: inventory and plan

- Status: proposed, with [ADR-0037](../decisions/0037-postgres-and-high-availability.md). Nothing here is built.
- Date: 2026-11-30. Base: `main` at 190762a8.
- Builds on: [multi-replica readiness](multi-replica.md), which has the first inventory and steps 1 and 2 (credential markers in the file, the single-writer fence).

This page has two parts. Section 1 is the inventory: every piece of state, read from the code. Section 2 is the plan: ten PRs another engineer can take one at a time. The reasons for each choice are in the ADR.

## 1. Inventory

Columns:

- **Where today**: the table (in the one SQLite file) or the memory structure, with its source file.
- **Need**: `linear` means one order for all nodes, and a commit is seen by every node's next read. `shared` means every node must see the same value, eventually, within a stated bound. `node` means each node may keep its own.
- **Two nodes today**: what goes wrong if two servers run now (on two files, since the fence refuses two on one file).
- **With Postgres**: what the plan does with it, and the PR.

### 1.1 Rows in the database file

| State | Where today | Need | Two nodes today | With Postgres |
|---|---|---|---|---|
| Audit chain | `audit` (`sqlite/schema.rs`), appended by `Inner::commit_tx` (`sqlite/log.rs`) under `BEGIN IMMEDIATE` and the `WriteGate` | linear, gap-free | Two chains; neither holds every decision | One chain, head row lock `audit_head ... FOR UPDATE`, insert trigger checks the link (PR 6) |
| Signed checkpoints | `checkpoints`; signed inside the append transaction within `SIGNING_BUDGET` (`log.rs`) | linear with the chain | Two sets | Same engine, same budget and slack (PR 2, PR 6) |
| Prune anchors | `audit_anchors` (`ANCHOR_SCHEMA`), written by `prune_through` (`sqlite/retention.rs`) | linear with the chain | Two sets | Same transaction shape, deletes by the prune role (PR 6) |
| Entry hash version, DPoP liveness marker | `audit_meta` (`META_SCHEMA`, `sqlite/liveness.rs`) | shared | Each file its own fence | Hash version: same. Marker: copied once by the import as a fence, then not written; DPoP markers are shared instead (PR 8, PR 9) |
| Leases, parent links, revocation | `leases` (`LEASE_SCHEMA`), `revoke` with a recursive CTE (`sqlite/leases.rs`), committed with `synchronous=FULL` | linear | A revocation on one node is never seen on the other | Same rows, `SERIALIZABLE`, read-through on the primary (PR 5) |
| Lease bindings, subjects and issuer, resources, `cnf` | `lease_bindings`, `lease_subjects`, `lease_resources`, `lease_cnf` (migrations 1, 4, 7, 8) | linear (write-once) | Unknown on the other node, so its chains are refused | Same rows (PR 5) |
| MCP session digests | `lease_sessions` (`RunState::record_session`) | shared | Revoke by session finds only one node's | Same rows (PR 5) |
| Run labels and span index | `run_labels`, `run_spans` (`RunState`, `sqlite/leases.rs`) | shared, read after commit | A run tainted on one node is clean on the other | Same rows; read committed is enough (PR 5) |
| Approvals | `approvals`; `create_approval` reads then inserts, `decide_approval` and `take_approval*` are `UPDATE ... WHERE state = ...` (`sqlite/leases.rs`) | linear | An approval exists on one node only | Same rows, `SERIALIZABLE` (PR 5) |
| Run-limit counters and charge log | `budget_counters`, `budget_charges` (`sqlite/budgets.rs::charge_in`, `refund_in`) | linear | Each node grants the full budget | Same rows, `SERIALIZABLE`; no blind refund after an unknown commit (PR 5, PR 9) |
| Per-user windows | `user_windows`, `user_window_charges` | linear | Each node counts its own | Same (PR 5) |
| Value, span and user keys | `budget_meta` (`value_key`, `span_key`, `user_key`) | shared, written once | Different keys per file | One row each, created by migration (PR 5) |
| Hop limits | `hop_limits` (admin display only) | shared | Display differs | Same (PR 5) |
| Credential and client assertion markers | `used_credentials` (migration 3, `sqlite/replay.rs`); used by `replay.rs`, `idp/intake.rs`, `routes/token.rs`, `clientauth.rs`, `routes/approvals.rs` | linear | A credential is accepted once per node | Same statement, unique index (PR 5) |
| Notice outbox | `notice_outbox` (`sqlite/outbox.rs`), `event_id UNIQUE` | shared, at least once | Each file its own outbox | Same rows plus a claim (`claimed_by`, `claimed_until`) (PR 7) |
| Schema version | `PRAGMA user_version`, `SCHEMA_VERSION` = 8, newer refused (`sqlite/migrations.rs`) | shared | n/a | `schema_migrations` with `compatible_from` (PR 5, PR 8) |

### 1.2 Process memory

| State | Where today | Need | Two nodes today | With Postgres |
|---|---|---|---|---|
| Run lock and user lock (SR-55) | `Pipeline::run_locks`, `user_locks`, `run_guard` (`authz/pipeline.rs`) | linear | A soft limit over `context.usage` or `context.budget` is passed on both nodes at once | `RunLimits::lock_run`: stripes on SQLite, `pg_advisory_xact_lock` on Postgres (PR 4, PR 9) |
| Lease-prune sweep state | `LeasePruneState` (`lease.rs`), in `SqliteLeaseStore::lease_prune` | linear | A renewal on one node revives a lease of a run the other is deleting | Table `lease_prune_runs`, read by `register` and `renew`; maintenance on the leader (PR 5, PR 7) |
| Other maintenance cursors | `session_cursor`, `run_state_cursor` (`sqlite/leases.rs`) | node | Repeated work only | Leader only (PR 7) |
| DPoP proof `jti` cache | `ProofReplayCache` (`dpop.rs`), per process | linear | A proof replayed to the other node within `dpop_max_age_seconds` is accepted | Table `dpop_proofs`, same statement as `used_credentials` (PR 4, PR 9) |
| DPoP nonce key, subject digest key | `Nonces` (`dpop.rs`), `SubjectDigest` (`telemetry.rs`), derived from the issuer key | shared (same key) | Different keys: nonces refused across nodes (a retry) | Same derivation; fingerprint in `cluster_nodes` (PR 7) |
| Issuer keys or Vault signer | `state.rs::load_issuer`, `issuer_keys.rs`, `vault_signer.rs` | shared (same files) | Tokens of one node refused by the other unless keys match | Same files; signing `kid` and verifying set digest in `cluster_nodes` (PR 7) |
| Policy set | `AppState::loaded_policies`, `Pipeline` policy, reloaded by `POST /admin/policies/reload` | shared, bounded | A reload reaches one node | Reload fan-out through `config_generation`; `diverged` fails `/readyz` (PR 7) |
| Operators | `operators.rs::SharedAdminCredentials`, `POST /admin/operators/reload` | shared, bounded | Same | Same fan-out (PR 7) |
| Agents, PEPs, IdPs, actor trust | `AppState::clients`, `idps`, `actor_trust`, `POST /admin/agents/reload` | shared, bounded | Same | Same fan-out (PR 7) |
| Annotation narrowing | `PolicyEngine::narrowed` (`attenuo-policy/src/lib.rs`), `[policy] import_annotations` | shared | A forbid on `resource.destructive` holds on one node | Refused with Postgres in the first version (PR 9) |
| Policy and token caches | `request.rs::RequestCache`, `screen.rs::ScreenMemo`, `authz/authorizer.rs::VerifiedTokens` | node | None: keyed on inputs, lease check still reads the store | Unchanged |
| Rate limits, in-flight cap | `limits.rs::RateLimiter`, the semaphore | node | Up to N times the limit | Unchanged; documented (ADR-0014) |
| Proxy session table | `attenuo-proxy/src/session.rs::SessionRegistry` | node | `404` on the other node, client re-initializes | Unchanged; stickiness on `Mcp-Session-Id` recommended |
| Awaited results, record windows, listed tools | `label.rs::AwaitedResults`, `records.rs::RecordWindow`, `listed.rs` (proxy) | node | Extra records, fail-closed refusals | Unchanged |
| JWKS caches | `idp/jwks.rs::JwksCache` | node | None | Unchanged |
| Server TLS certificate | `tls.rs`, `POST /admin/tls/reload` (ADR-0023) | shared (same files) | Reload reaches one node | Same fan-out (PR 7) |
| Client CRLs | `client_crl.rs`, read at start and agents reload (ADR-0024) | node, same files | None beyond reload reach | Digest in `cluster_nodes`; monotonic per node (PR 7) |
| SPIFFE bundles and state file | `client_spiffe.rs`, `client_spiffe_endpoint.rs` (ADR-0028, ADR-0034) | node | Each node fetches its own | Unchanged; state file per pod (ADR open question 5) |
| Upstream credentials | `upstream_credentials.rs`, read once at start | shared (same secrets) | None | Unchanged |
| Checkpoint sink queue and progress | `sink.rs::CheckpointSink`, `delivered_through` in memory | shared progress | Each node ships what it signed; prune guard sees one node's progress | Table `checkpoint_deliveries`; guard reads it (PR 7) |
| Notifier queue and expiry watch | `notify.rs` (`Emitter`, `Watch`, `recover`) | node queue, shared sweep | Duplicates at start; missed expiries if a node stops | Outbox claim; expiry sweep on the leader (PR 7) |
| Checkpoint timer | `lib.rs::spawn_checkpointer` | singleton | Extra signatures | Leader only (PR 7) |
| Auto prune | `auto_prune.rs`, `archive_dir` on local disk | singleton | Each prunes its own | Leader only; `archive_dir` refused (ADR open question 4) (PR 7, PR 9) |
| Audit writer queue | `SqliteAudit` writer thread, `DEFAULT_APPEND_QUEUE`, group commit | node | n/a | Unchanged; each node batches its own |
| Write gate | `connection.rs::WriteGate`, per canonical path | node | n/a | Not used on Postgres |
| WAL checkpointer | `sqlite/wal.rs` | node | n/a | SQLite only |
| Single-writer fence | `sqlite/fence.rs::WriterFence`, `state.rs::open_storage` | n/a | Refuses the second server | SQLite only |
| Metrics | `metrics.rs` | node | Gauges read from the store count the same rows on each node | Unchanged; docs say which gauges not to sum |
| Admin console | `admin_ui.rs`, static files, token in page memory (ADR-0008) | node | None | Unchanged |
| Export cursors (feature in review) | per-sink cursor by seq | linear | n/a | Table row, compare-and-set, leader only, reads bounded by `audit_head` (PR 6, PR 7) |

## 2. Phased plan

Rules for every PR:

- Independently mergeable. `[store] backend = "sqlite"` stays the default and behaves as on `main`.
- The Postgres code is behind the cargo feature `postgres` of `attenuo-audit` and `attenuo-server`, off by default, until PR 9.
- Each PR runs the whole existing suite unchanged, plus what it lists.
- `Refs: ADR-0037` in each commit.

Dependency graph (an arrow means "needs"):

```
PR 1 --+--> PR 2 -----------------------------+
       +--> PR 3 --> PR 5 --+--> PR 6 --> PR 8 --+--> PR 9
       +--> PR 4 -----------+     |              |
                            |     +--> PR 10     |
                            +--> PR 7 -----------+
```

PR 2, PR 3 and PR 4 can run in parallel after PR 1. PR 6 and PR 7 can run in parallel after PR 5 (PR 6 also needs PR 2, and PR 9 needs PR 4). PR 10 can start as soon as PR 6 is in.

### PR 1. Store traits for the whole server surface (refactor)

- **Scope.** Move every inherent method the server and CLI call on `SqliteAudit` and `SqliteLeaseStore` into traits: `AuditLog: AuditSink` (queries, `entry_at`, `entry_by_record_id`, `range_filtered`, `entries_matching`, checkpoints, `checkpoint_signed`, `checkpoint_if_new`, `verify_chain_signed`, `append_with_slack`, `signing_kids`, `set_checkpoint_signer`), `AuditRetention` (plan, prune, prune step, anchors), `NoticeOutbox`, `NodeMarker` (`dpop_max_iat`, `extend_dpop_max_iat`). A `Stores` struct in `AppState` holds trait objects. `SqliteAudit` and `SqliteLeaseStore` are named only in `state.rs::open_storage` and tests. No behaviour change.
- **Files.** `crates/attenuo-audit/src/{lib.rs,store.rs,log.rs}`, new `crates/attenuo-audit/src/audit_store.rs`, `crates/attenuo-audit/src/sqlite/{log.rs,retention.rs,outbox.rs,liveness.rs}`; `crates/attenuo-server/src/{state.rs,notify.rs,metrics.rs,replay.rs,clientauth.rs,auto_prune.rs,routes/admin.rs,routes/retention.rs,routes/mod.rs}`.
- **Tests.** The existing suite. A grep test (in `scripts/` or a unit test) that fails if `SqliteAudit` or `SqliteLeaseStore` appears in `crates/attenuo-server/src` outside `state.rs` and test modules.
- **Security focus.** Every error keeps its mapping to the same HTTP answer; nothing that failed closed now passes. `append_with_slack` stays reachable only from the admin routes that use it today.

### PR 2. A backend-neutral append and prune engine (refactor)

- **Scope.** Extract the algorithm of `Inner::commit_tx` into `crates/attenuo-audit/src/chain_engine.rs`: chain a batch, `checkpoint_owed`, the signing deadline, the slack rule, the one-by-one retry of a failed batch, the `NeedsSync` retry. It runs over an `AppendTx` trait (`lock_head`, `newest_checkpoint`, `insert_entries`, `insert_checkpoint`, `set_head`, `commit`). SQLite implements it in `sqlite/log.rs`. Do the same for the prune transaction's steps in `sqlite/retention.rs`. No behaviour change.
- **Files.** `crates/attenuo-audit/src/{chain_engine.rs,lib.rs}`, `crates/attenuo-audit/src/sqlite/{log.rs,retention.rs}`.
- **Tests.** Existing `tests/checkpoints.rs`, `tests/retention.rs`, `tests/audit.rs`, `vault_signer.rs`. New: a property test that runs random batches, boundaries, signer failures and slack-eligible records through the engine over an in-memory `AppendTx` and over SQLite, and checks they give the same entries, checkpoints and errors.
- **Security focus.** The slack is still limited to `slack_eligible` records, `min(64, every)` from the missed boundary; one signature per batch; the budget starts once the lock is held.

### PR 3. One conformance suite for every backend (tests)

- **Scope.** Move the behaviour tests of the lease store, replay store, outbox and audit log into a suite generic over a `Backend` factory (`fn open(&self) -> Stores`, `fn open_second(&self) -> Stores` for a second "node" on the same database). Instantiate it for memory and SQLite. Add two-handle concurrency tests: concurrent charges, concurrent approval decisions, concurrent `create_approval` for one call, concurrent `use_all_once` with one key, concurrent appends. Add `just test-postgres` and a `test-postgres` CI job that is a no-op until PR 5 adds cases.
- **Files.** New `crates/attenuo-audit/tests/conformance/{mod.rs,leases.rs,approvals.rs,budgets.rs,replay.rs,outbox.rs,audit.rs,concurrency.rs}`; `justfile`; `.github/workflows/ci.yml`.
- **Tests.** The suite itself. Old per-store tests that it duplicates are removed in the same PR, so the count of assertions does not drop (list them in the PR description).
- **Security focus.** That moved tests still assert the refusals (replayed, unknown lease, not pending, exhausted), not just the happy path.

### PR 4. Seams for the run lock and DPoP markers, and the `[store]` section (refactor)

- **Scope.** `RunLimits::lock_run(chain_id, user) -> RunGuard`; `Pipeline::run_guard` calls it; SQLite and memory keep today's stripes, moved into the store. A `ProofReplay` trait for DPoP `jti`s with today's `ProofReplayCache` as the memory implementation. Parse `[store]` with `backend = "sqlite"` as the only accepted value; `"postgres"` is refused with "not built in this version". No behaviour change.
- **Files.** `crates/attenuo-audit/src/{store.rs,lease.rs}`, `crates/attenuo-audit/src/sqlite/{leases.rs,budgets.rs}`, `crates/attenuo-server/src/{authz/pipeline.rs,authz/run_lock_tests.rs,dpop.rs,config.rs}`, `docs/reference/config.md`.
- **Tests.** `run_lock_tests.rs` unchanged and green; the DPoP replay tests unchanged; a config test for the refusal.
- **Security focus.** The run lock still covers reading the figures, Cedar and the charge; the user lock is still taken after the run lock; the DPoP `jti` is still recorded only after every check passed (SR-41).

### PR 5. Postgres lease store, replay store and outbox (feature `postgres`, off)

- **Scope.** `crates/attenuo-audit/src/postgres/`: a bounded pool over the `postgres` crate with checkout timeout; TLS over `rustls` with chain and host verification, client certificates, refusing non-verifying modes; password from file or environment, read per connection; the Postgres migration list with `schema_migrations (version, compatible_from)` and the role script; all five lease-store traits, `ReplayStore` and the outbox at `SERIALIZABLE` with 3 retries on `40001`; `lease_prune_runs`; `budget_meta` keys created by the migration. Not wired into the server.
- **Files.** New `crates/attenuo-audit/src/postgres/{mod.rs,pool.rs,tls.rs,migrations.rs,roles.sql,leases.rs,budgets.rs,approvals.rs,replay.rs,outbox.rs}`; `crates/attenuo-audit/Cargo.toml`; workspace `Cargo.toml`; `deny.toml` if needed.
- **Tests.** The conformance suite against Postgres in the `test-postgres` job (service container, `ATTENUO_REQUIRE_POSTGRES=1`). Pool exhaustion fails closed within the timeout. A serialization failure is retried and then refused. TLS: a wrong CA and a wrong host name are refused. A test that both migration lists have the same versions and descriptions.
- **Security focus.** Every query parameterized; no SQL built from input. The URL never logged with a password. TLS cannot be turned off off loopback. `SERIALIZABLE` on every lease-store write. Role grants match the ADR.

### PR 6. Postgres audit log (feature `postgres`, off)

- **Scope.** `audit`, `checkpoints`, `audit_anchors`, `audit_meta`, `audit_head`. The engine of PR 2 over a Postgres `AppendTx`: `SELECT ... FOR UPDATE` on the head, one multi-row insert and the head update in one round trip, the checkpoint inside the budget, `lock_timeout`. Reads paged in `REPEATABLE READ`, each bounded by `audit_head.seq` read in the same snapshot; signed verify, export, record lookup by id (expression index on `record_json::jsonb ->> 'id'` or a stored column), `len` from the head. Prune: the transaction through the engine, deletes on a prune-role connection. The append-only triggers and the chain-checking insert trigger.
- **Files.** New `crates/attenuo-audit/src/postgres/{log.rs,retention.rs,triggers.sql}`; `crates/attenuo-audit/src/postgres/migrations.rs`.
- **Tests.** The audit part of the conformance suite. N handles appending concurrently for a few seconds, then a gap-free chain that verifies. A connection killed while holding the head (`pg_terminate_backend`): no partial batch, other handles continue within `lock_timeout`. A slow fake signer: appends wait at most the budget, and a lease revocation on another connection is not delayed. Triggers refuse `UPDATE`, `DELETE` above the anchor, `TRUNCATE` and an insert that does not chain, for the runtime role. A property test that the SQL hash equals `entry_hash_from_json`. An export read concurrently with appends never shows a gap.
- **Security focus.** The head lock is the only path to a new seq. Triggers are owned by the migration role. The prune role can delete only below the anchor. Reads never pass the head of their snapshot.

### PR 7. Cluster coordination (feature `postgres`, off)

- **Scope.** `cluster_nodes` with a 5 s heartbeat: node id, version, schema version, digests (config file, policies, operators, agents, verifying keys, signing `kid`, nonce key fingerprint, TLS certificate, CRLs, SPIFFE bundles). `config_generation` and the reload fan-out with `config_diverged` on `/readyz`. The maintenance leader on `pg_try_advisory_lock` running the checkpoint timer, auto prune, lease and run-state maintenance, the outbox expiry sweep and export jobs. Outbox claims. `checkpoint_deliveries` and the prune guard reading it. The clock skew check against `clock_timestamp()`. `GET /admin/cluster`. The rollback detector (highest seen `(seq, hash)`).
- **Files.** `crates/attenuo-audit/src/postgres/{cluster.rs,outbox.rs}`, `crates/attenuo-server/src/{cluster.rs (new),lib.rs,notify.rs,sink.rs,auto_prune.rs,routes/ops.rs,routes/admin.rs,routes/policies.rs,routes/keys.rs,routes/tls_reload.rs}`, `docs/reference/http-api.md`.
- **Tests.** Two server states on one Postgres in one test process: a policy reload on A is applied on B within a heartbeat, and a B whose file differs goes `config_diverged`; only one leader at a time, and a new leader within a heartbeat after the old one's connection is killed; an outbox row delivered once by two notifiers; skew above the bound fails `/readyz`; a head moved back trips the rollback detector.
- **Security focus.** What `/readyz` shows (digests, no names or secrets) and what `/admin/cluster` shows (admin role only). A deposed leader's jobs re-check what they change. The fan-out only applies what the node's own files say; the database carries a generation and a digest, never config.

### PR 8. `attenuo store migrate` and `attenuo store import` (feature `postgres`, off)

- **Scope.** `store migrate`: advisory lock, one transaction per step, refuses a contract step while a live node is below the new `compatible_from`, prints what it did. `store import --from <sqlite>`: target empty and current, signed verify of the source, one transaction copying every table as stored, `audit_head` set, then signed verify of the target and per-table digests against the source, and the source's DPoP liveness marker copied as a one-time fence (proofs with `iat` at or below it refused, as after a SQLite restart). The server's version gate (`d < s` refused, `compatible_from > s` refused).
- **Files.** `crates/attenuo-cli/src/{cli.rs,main.rs,store_cmd.rs (new)}`, `crates/attenuo-audit/src/postgres/{migrations.rs,import.rs}`, `docs/reference/cli.md`.
- **Tests.** Import of a SQLite log with checkpoints, a prune and its anchor, approvals, counters and markers, then verify and digests equal; a tampered source refused; a non-empty target refused; an old binary on a newer schema refused; an expand migration accepted by the previous binary.
- **Security focus.** The import never re-hashes or re-signs; it refuses rather than repairs. Migration credentials are separate from runtime credentials.

### PR 9. Wire it into the server, Helm and the docs (turns the feature on, still opt in)

- **Scope.** `[store] backend = "postgres"` accepted, with `url`, `password_file` or `password_env`, `ca_pem_path`, client certificate, `schema`, `max_connections`, `max_connection_lifetime_seconds`, `max_clock_skew_ms`. Refused with Postgres: `import_annotations = "narrowing"`, `sqlite_path`, `durability`, `wal_checkpoint_seconds`, `allow_network_filesystem`, `[audit.retention] archive_dir`. DPoP `jti`s to `dpop_proofs`; the liveness heartbeat and restart fence off on Postgres. The run lock on the advisory lock. No blind refund after an unknown commit, on both backends. The async replication warning. The cargo feature `postgres` on by default in the server's release build. Helm: `store.backend`, `replicas > 1` and `RollingUpdate` allowed only with Postgres, a PodDisruptionBudget, a pre-upgrade Job running `attenuo store migrate`, no PVC with Postgres.
- **Files.** `crates/attenuo-server/src/{config.rs,state.rs,dpop.rs,authz/pipeline.rs,lib.rs}`, `crates/attenuo-server/Cargo.toml`, `deploy/helm/attenuo/{values.yaml,templates/deployment.yaml,templates/_helpers.tpl,templates/pdb.yaml,templates/migrate-job.yaml}`, `docs/guides/deploying.md` (an HA section: synchronous replication required, roles, TLS, skew, stickiness, what is per node), `docs/reference/config.md`, `docs/design/multi-replica.md` (mark steps done), `CHANGELOG.md`.
- **Tests.** End to end with two server processes on one Postgres in CI: revocation on A refuses the next call on B; a DPoP proof and a client assertion used on A refused on B; one approval decided on both at once has one winner; charges on both never pass a limit; a soft `context.usage` rule holds across both; appends on both give one chain that `attenuo audit verify` passes; a reload on A reaches B; the database stopped makes both fail closed and fail `/readyz`. Helm template tests for the refusals.
- **Security focus.** Full review of the Postgres path: the refusals, TLS, roles, triggers, fail-closed paths, the DPoP move, the refund rule, the docs on the trust boundary.

### PR 10. Measurement and a failover drill (docs and bench)

- **Scope.** `attenuo-bench` runs against Postgres with 1, 2 and 4 nodes at 1, 8 and 32 clients; append latency and fleet throughput; a slow signer at the boundary; a drill script with a primary and a synchronous standby in containers: fail over under load, then verify the chain and check that no acknowledged revocation was lost. Results recorded under `docs/design/bench/`.
- **Files.** `crates/attenuo-bench/src/*`, `scripts/` (drill), `docs/design/performance.md`, a new file under `docs/design/bench/`.
- **Tests.** The bench smoke tests.
- **Security focus.** That the drill really uses synchronous replication, and that the report states the setup, so its numbers are not quoted for async.

## 3. What each PR leaves true

| After | SQLite users | Postgres |
|---|---|---|
| PR 1 to 4 | Same behaviour, same tests | Does not exist |
| PR 5 to 8 | Same | Built behind a cargo feature, tested in CI, not reachable from the server |
| PR 9 | Same | Opt in with `[store] backend = "postgres"` |
| PR 10 | Same | Measured, with a failover drill |
