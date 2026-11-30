---
status: proposed
date: 2026-11-30
decision-makers: []
consulted: []
informed: []
---

# ADR-0037. Postgres and high availability: a second store behind the existing traits, one active node fenced by the database with hot standbys, checkpoints signed after the commit, replication attested; active-active later

## Context and Problem Statement

attenuo runs as one process on one SQLite file. The Helm chart pins `replicas: 1` with `strategy: Recreate` (`deploy/helm/attenuo/templates/deployment.yaml`), and a second server on the same file stops at start-up on the single-writer fence (`crates/attenuo-audit/src/sqlite/fence.rs`). The [deploy guide](../guides/deploying.md#what-v0-is-and-is-not) says not to run a second replica against the file or a copy of it.

Enterprises ask for a managed database they already back up, monitor and patch, and for failover without a person. This ADR decides how attenuo gets a Postgres backend and how it fails over, without weakening any guarantee one node on SQLite gives today, and without making SQLite a second-class path.

A first draft of this ADR proposed active-active. Its review found six blockers (listed under [Later: active-active](#15-later-active-active)). So the first version is **active-passive**: one active node, hot standbys on the same Postgres, leadership arbitrated and fenced by the database, unattended failover in seconds. Active-active becomes a later ADR, informed by the measurements of this one.

The [multi-replica readiness note](../design/multi-replica.md) lists what is per process. The full inventory, the per-method isolation table and the PR plan are in the [Postgres and HA plan](../design/postgres-ha-plan.md).

### What the code does today

Read from `main` at 190762a8:

- **The database layer is `rusqlite` 0.43.** It is the only database crate in the workspace (`Cargo.toml`). Every store call is synchronous and runs on tokio's blocking pool (`AppState::blocking`, `crates/attenuo-server/src/state.rs`).
- **The traits exist for most of the store.** `AuditSink` (`crates/attenuo-audit/src/log.rs`), `LeaseStore` as five traits (`crates/attenuo-audit/src/store.rs`) and `ReplayStore` (`crates/attenuo-audit/src/replay.rs`), each with a memory implementation. But `AppState` holds `Arc<SqliteAudit>` and `Arc<SqliteLeaseStore>`, and the server calls many inherent SQLite methods (admin queries, signed verify, prune, anchors, `append_with_slack`, `signing_kids`, the outbox, the DPoP liveness marker). The two type names appear on 66 lines of the `src` directories of `attenuo-server` and `attenuo-cli`, and on 88 lines with their tests and benches.
- **Serialization comes from SQLite's file lock.** Every write is `BEGIN IMMEDIATE`, and in one process the `WriteGate` FIFO lock (`sqlite/connection.rs`) serializes the audit and lease connections of one file. So read-then-write code is correct without row locks: `create_approval` reads the pending approvals and the per-run cap, then inserts (`sqlite/leases.rs`); `charge_in` reads counters, plans, then writes (`sqlite/budgets.rs`); `use_all_once` inserts each key, deletes a batch of expired markers, then counts the table against `capacity`, in one transaction (`sqlite/replay.rs`).
- **The append signs inside the write transaction.** `Inner::commit_tx` (`sqlite/log.rs`) reads the head, chains up to `MAX_BATCH` (256) records, and signs at most one checkpoint inside the transaction within `SIGNING_BUDGET` (2500 ms, ADR-0035). A prune signs up to three times in its transaction (`sqlite/retention.rs`).
- **Some state is in process memory.** The run lock and user lock stripes (`Pipeline::run_guard`, `authz/pipeline.rs`), held from reading the figures through the charge and dropped before the append (`drop(run_guard)`, `pipeline.rs` line 723). The DPoP proof `jti` cache (`ProofReplayCache`, `dpop.rs`), whose `use_all_once` drops expired buckets, checks, counts against capacity and inserts under one mutex. The lease-prune sweep state (`LeasePruneState`, `lease.rs`, in `SqliteLeaseStore::lease_prune`), which refuses to revive a run a multi-pass prune is deleting. Annotation narrowing in the policy engine.
- **Derived keys follow the start-up key.** The DPoP nonce key and the subject digest key are derived once at start from the issuer key (`state.rs` lines 270 to 284) and do not follow a keys reload until a restart (`issuer_keys.rs` lines 21 to 25; ADR-0035, threat model).
- **`/readyz` is a probe.** It reads the head and a lease, and reports a failing append and the DPoP fence (`routes/ops.rs` lines 50 to 80). It does not stop the node from serving.
- **Old binaries cannot read new record formats.** `entry_from_row` refuses a row whose `record_json` does not decode to a `DecisionRecord` or does not re-encode to the same bytes (`sqlite/log.rs` lines 99 to 109 and 166 to 172), and `/readyz` decodes the head (`ops.rs` line 53). So a node older than the newest record goes unready.
- **Migrations refuse any newer file** (`SchemaTooNew`, `sqlite/migrations.rs`).
- **Lease checks are read-through.** Every decision calls `check_all` (`pipeline.rs`), and open streams re-check every `[proxy] stream_recheck_seconds` (`ProxySection` in `crates/attenuo-server/src/config.rs`; default 2 s from `DEFAULT_STREAM_RECHECK` in `crates/attenuo-proxy/src/config.rs`).
- **Defensive admin actions take effect before their record; the others are record first.** A revocation, keys reload, or a reload that only narrows appends with the checkpoint slack after it took effect. A policy reload, or a reload that widens, writes its record first and changes nothing when it cannot (ADR-0035, "Other admin actions do not take effect without their record").

## Decision Drivers

- No guarantee of today's single node may get weaker on either backend: fail closed, revocation seen by the next lease check, no double spend, one decision per approval, single-use credentials, one gap-free signed chain.
- SQLite stays the default, needs nothing else, and keeps its tests.
- One behaviour suite for both backends, so they cannot drift.
- Every verifier stays as it is: `attenuo audit verify`, the export format, the shipped checkpoint format, both SDKs.
- Failover must be unattended, fenced, and measured in seconds.
- The database is part of the trust boundary, as the SQLite file is today. Say exactly where.

## Considered Options

Topology: T1 active-active behind a load balancer; **T2 one active node fenced by the database, hot standbys**; T3 active-passive with an external HA manager deciding who is active.

Storage abstraction: S1 `sqlx` with `Any`; S2 a query builder or ORM; **S3 separate implementations behind the traits, the non-SQL rules shared as one engine**.

Postgres isolation: I1 `SERIALIZABLE` for every lease-store write; **I2 READ COMMITTED with explicit row locks and conditional updates, per method**.

Checkpoint signing: K1 inside the append transaction, as today; **K2 after the commit, outside every lock, on both backends**.

Replication safety: R1 a warning when replication looks asynchronous; **R2 an explicit attestation in config, refused when absent**.

## Decision Outcome

T2, S3, I2, K2 and R2. Off by default: `[store] backend = "sqlite"` stays the default and behaves as today, and the Postgres path is marked experimental until the fault-injection and failover tests of PR 10 pass.

### 1. Inventory

The full table is in the plan ([inventory](../design/postgres-ha-plan.md#1-inventory)). With one active node, the classes are:

- **In the database, durable across failover**: the audit chain, checkpoints and anchors, leases and their bindings and revocations, approvals, counters and charges, per-user windows, credential markers, the outbox, the DPoP liveness marker, the lease-prune sweep state (moved there), the leader row, schema and record-format versions, checkpoint deliveries.
- **On the active node only, rebuilt at takeover**: the run and user lock stripes, the DPoP `jti` cache (covered by the restart fence), rate limits, the proxy session table and what hangs off it, annotation narrowing, caches, the writer queue, the sink and notifier queues.
- **On every node, the same files**: config, policy, operators, agents, keys, TLS, CRLs, SPIFFE bootstrap bundles. Standbys show their digests before they are needed.

### 2. Topology and leader fencing

**Decision: T2.** N nodes run the same image and config against one Postgres. One is the leader and serves. The others are hot standbys: started, config loaded and checked, connections open, nothing served.

**The leader row.** `cluster_leader (id = 1, node_id, epoch BIGINT, lease_until TIMESTAMPTZ)`. Times are the database's (`now()`), so node clocks do not decide leadership.

- The leader renews every second: `UPDATE cluster_leader SET lease_until = now() + $ttl WHERE id = 1 AND node_id = $me AND epoch = $epoch`. TTL `[store] leader_ttl_seconds`, default 5.
- A standby takes over when the lease has run out: `UPDATE cluster_leader SET node_id = $me, epoch = epoch + 1, lease_until = now() + $ttl WHERE id = 1 AND lease_until < now() RETURNING epoch`.
- **Every write transaction checks the epoch inside itself**: its first statement is `SELECT 1 FROM cluster_leader WHERE id = 1 AND node_id = $me AND epoch = $epoch FOR SHARE`, and no row means `fenced`, rollback. The takeover's `UPDATE` waits for every write holding that share lock, so a write of the old epoch either commits before the takeover or fails after it. A deposed leader cannot write.
- **Every allow writes.** An allowed call, a minted token, a renewal and a granted approval all append or register in a transaction. So a deposed leader can answer nothing but refusals, even before it notices.
- **The leader also fences itself.** It measures its lease on its monotonic clock from the moment it sent the last renewal that succeeded, so a slow answer only shortens it. Once less than one second of the TTL is left, it stops: every request but `/healthz` is refused `503 not_leader`, open streams are ended, background jobs stop. A standby refuses the same way. `/readyz` is true only on the leader. This covers what the epoch cannot: streams already allowed, which read but do not write.
- An advisory lock was considered instead of the row. It is released when its one session dies, but writes go through other pool connections, which cannot check it inside their own transaction. The row works from any connection.

**Takeover.** In order:

1. Win the leader row (new epoch).
2. Reload config from files, as the reload routes do, and compare the digests with the ones the old leader last published. A difference is logged, shown in `GET /admin/cluster`, and recorded in the audit record of the promotion. The promotion goes on: refusing would turn a config drift into an outage.
3. Check the record-format and schema gates (section 9) and the rollback reference (section 7). Failing either, the node gives up leadership and stays unready.
4. Read the DPoP liveness marker `B` and start the heartbeat. The existing restart fence applies unchanged: every proof with `iat <= B` is refused, so a proof the old leader accepted is not accepted again, and the in-memory cache starts empty.
5. Start the background jobs: checkpoint signer and timer, sink, notifier recovery (open outbox rows), lease maintenance, auto prune.
6. Answer `/readyz` true.

What the takeover means for the rest:

- **Credential replay markers** are rows and stay used.
- **Nonce keys** are derived from the key each process started with. Nodes started from the same key files have the same nonce key and subject digest key. A standby started after a keys reload on the leader may have another one: after failover each client then gets one `401 use_dpop_nonce` and retries, and subject digests in logs and traces change at the failover. Availability only.
- **In-flight streams** on the old leader are ended by its self-fence. Clients reconnect, get `404` for their MCP session on the new leader, and open a new one, as after a restart today.
- **The lease-prune sweep state** is a table (`lease_prune_runs`). A run the old leader was deleting is still marked deleting, `register` and `renew` refuse to revive it, and the new leader finishes it.
- **The write gate, the run lock and the writer queue** are per process and start empty. Nothing in them must survive: every decision that held them either committed or rolled back.

**How long, and what is refused.** Failover takes the TTL (5 s) plus up to one renewal period (1 s) plus the takeover steps (well under a second with a warm standby) plus the load balancer's readiness period. Expect 7 to 10 s, to be measured in PR 10. During it every request is refused (`503` from the old leader once fenced, connection errors or `503 not_leader` elsewhere). For about 20 s after it, DPoP proofs made before the takeover are refused by the restart fence, and clients make new ones. A node that crashes outright releases nothing; the TTL is the wait. Rejected: T1 (see [Later](#15-later-active-active)). T3 is allowed as a deployment choice (an orchestrator may stop standbys), but the database fence stays the authority, since an external manager cannot stop a deposed leader's in-flight transactions.

### 3. Storage abstraction

**Decision: S3.** Keep `rusqlite` for SQLite as it is. Add a Postgres implementation of the same traits in `attenuo-audit` (module `postgres`, cargo feature `postgres`).

- **Traits first.** PR 1 moves the inherent methods the server uses into traits (`AuditLog`, `AuditRetention`, `NoticeOutbox`, `NodeMarker`), and `AppState` holds trait objects. No behaviour change.
- **Shared engine.** The append, checkpoint and prune algorithms move into a backend-neutral engine over small transaction traits (PR 2). Much is pure already: `checkpoint_owed`, `first_boundary_after`, `slack_eligible`, `budget::plan`, `prune_pass`. Each backend writes its own SQL.
- **Client.** The synchronous `postgres` crate (over `tokio-postgres`), a small bounded pool written in the crate, and a TLS connector over the workspace's `rustls` and `tokio-rustls`. No trait becomes `async`.
- **Migrations.** One list per backend with the same numbers and descriptions for the same logical change, checked by a test. Postgres migrations run only from `attenuo store migrate` with the migration role.
- **Tests.** One conformance suite, generic over a backend factory, runs against memory, SQLite and Postgres; its case list is in the plan (PR 3). CI runs Postgres as a GitHub Actions service container; the job sets `ATTENUO_REQUIRE_POSTGRES=1`, so a skipped Postgres case fails it. Locally the Postgres cases skip with a one-line hint (`just test-postgres` starts a throwaway container when Docker is there); memory and SQLite always run.

Rejected: S1, because `sqlx` would replace about 12,800 lines of tuned SQLite code (tests included) in `src/sqlite/`, its `Any` driver hides the locking that differs per database, and it is async. S2, because the hard part is locking and conflicts, which a builder does not unify.

### 4. Isolation on Postgres

**Decision: I2.** READ COMMITTED everywhere, with an explicit lock or a single conditional statement for every read-then-write. The plan publishes the method-by-method table ([isolation](../design/postgres-ha-plan.md#2-isolation-per-method)). The main rules:

- **Counters** (`calls`, `sum`, windows): one conditional statement per counter, `UPDATE ... SET used = used + $n WHERE <key> AND used + $n <= $max RETURNING used`, after an `INSERT ... ON CONFLICT DO NOTHING` that makes the row exist. No row returned is "exhausted" and rolls back the whole charge, so a charge over several hops is all or none.
- **`distinct` limits** read the set of values, so their counter rows are taken `FOR UPDATE` in a fixed key order (lease, cap, kind, arg, value) before the plan runs.
- **Refunds** mark the charge rows with `UPDATE ... WHERE decision_id = $1 AND refunded_at IS NULL RETURNING`, then lock the counters in the same fixed order.
- **Approvals.** `decide_approval` and `take_approval*` are already `UPDATE ... WHERE state = ...`: one wins. `create_approval` first takes the run's root lease row `FOR UPDATE`, which serializes approval creation per run, then reads and inserts.
- **Replay markers.** One statement over all keys in sorted order: `INSERT INTO used_credentials (key, expires_at) SELECT * FROM unnest($1::bytea[], $2::bigint[]) ORDER BY 1 ON CONFLICT (key) DO UPDATE SET expires_at = excluded.expires_at WHERE used_credentials.expires_at <= $3 RETURNING key`. Fewer rows than keys means a replay, and the transaction rolls back. Capacity is approximate: the leader keeps a count (refreshed by its maintenance pass, which also deletes expired markers in batches with `FOR UPDATE SKIP LOCKED`) and a call is refused `replay_cache_full` when the count says the table is full. The exact count of today's SQLite statement is not kept, because `COUNT(*)` reads the whole table on Postgres.
- **Leases.** `register` takes the parent row `FOR SHARE` and checks `lease_prune_runs`; `revoke` is one recursive `UPDATE`; `renew` is a conditional `UPDATE`.
- **Retries.** Deadlocks (`40P01`) and serialization failures (`40001`, which READ COMMITTED does not raise for these statements but a future method might) are retried up to 3 times with jitter where the method is safe to retry, then refused `503 store_conflict`.

Rejected: I1. Blanket `SERIALIZABLE` would be simplest to port, but it aborts under unrelated predicate conflicts, needs retries on every path, and its cost is not known yet. With one active node it buys nothing the row locks do not.

### 5. The audit log

**One chain, one writer at a time.** `audit`, `checkpoints`, `audit_anchors` and `audit_meta` as in SQLite, plus a one-row `audit_head (seq, entry_hash)`. The append transaction, per batch, with today's group commit:

1. Check the epoch (section 2).
2. `SELECT seq, entry_hash FROM audit_head FOR UPDATE`, and the newest checkpoint seq.
3. Refuse the batch if it would take `head - newest checkpoint` to `every + allowance` or more, except slack-eligible records (section 6).
4. Chain the batch in Rust with `entry_hash_from_json`; insert the rows and the pending records (below) in one multi-row `INSERT`; move `audit_head`. One round trip.
5. Commit. Then hand any owed checkpoint to the signer, and answer the callers.

With one active node the head lock is not contended between nodes; it exists so that a deposed leader's last transaction and the new leader's first cannot interleave, and so the database can check the head (section 8).

**Readers.** Every read of a range is bounded by `audit_head.seq` read in the same snapshot, one `REPEATABLE READ` transaction per page. So no page ends past a seq whose predecessors are not committed. The paged signed verify keeps its shape, and checks that `max(seq)` equals `audit_head.seq`. The per-sink export cursors (a feature in review) store their cursor in the database and advance it with a compare-and-set. `len` is `head.seq - first retained seq + 1`.

**Prune** keeps ADR-0015's shape with the signatures moved out (section 6). The deletes run on a prune-role connection in seq-range batches. `attenuo audit compact` has no Postgres counterpart; autovacuum does that job.

**Pending records (decided: yes on Postgres in v1).** A revocation, and a budget refund, commit their effect and a row in `audit_pending (id, record_json, created_at)` in one transaction. The next append transaction moves pending rows into the chain first, in id order, and deletes them. Slack-eligible pending records may use the slack; others wait. So on Postgres a revocation or refund can no longer be "in force with no record": past the slack its record waits, durably, instead of being only logged with `"audit_id": null` (ADR-0035). This closes ADR-0035 follow-up 5 on Postgres. The admin answer waits for the drain up to the append timeout and reports `audit_id` when it has one, `"audit_pending": true` otherwise. Cost: one extra insert per revocation or refund, both rare. SQLite is not changed: its lease store and log write through separate connections, so one transaction across them is a separate change (a follow-up).

**Throughput.** Estimate, not measured: two round trips and a commit per batch, about 2 to 4 ms on a LAN with a synchronous standby, up to 256 records a batch. One client therefore sees 2 to 4 ms more per call than on a local file. For scale, one SQLite node at `durability = "normal"` did 1,252 calls a second at one client and 6,254 at 32, one hop ([performance notes](../design/performance.md#after-the-policy-stage-and-wal-work)). PR 10 measures the Postgres figures.

### 6. Checkpoints signed after the commit (amends ADR-0035)

**Decision: K2, on both backends.** A checkpoint signs `(seq, entry_hash, at)` of a committed entry, which never changes. So it can be signed after the commit, outside every lock, and the result is the same bytes it would be inside.

- The append engine reports the owed seq after commit (`checkpoint_owed`, unchanged). A signer thread on the active node signs it within `SIGNING_BUDGET` and inserts it with `INSERT ... ON CONFLICT (seq) DO NOTHING` (SQLite: `INSERT OR IGNORE`), checking that an existing row names the same `head_hash`. The insert commits synced (SQLite `synchronous=FULL`, as SR-50 requires; every Postgres commit is durable), and only then goes to the `on_created` hook and the sink.
- **The bound moves into the append.** Under the head lock the append computes `head - newest checkpoint seq` after the batch. An ordinary record is refused once that reaches `every + allowance`, where `allowance = min(64, every)`. The refused batch is not failed at once: the writer releases the lock, waits up to `SIGNING_BUDGET` for the signer, and retries once; then it fails `audit_error`. During ADR-0035's fail-fast window it fails at once.
- **Slack.** Slack-eligible records (`slack_eligible`, unchanged) may go a further `min(64, every)` past that.
- **Prune.** The "before" checkpoint of head `H` is signed and inserted first. The anchor is signed outside the lock over the prune record the transaction will append at `P = H + 1`, whose hash is known from `H`. The transaction checks the head is still `H`, appends the prune record and inserts the anchor; if the head moved it rolls back and the prune is retried with a new anchor. The "after" checkpoint at `P` is signed by the normal path.

What changes in ADR-0035, stated as its amendment:

| ADR-0035 | Now |
|---|---|
| A checkpoint is signed inside the append transaction, under the write lock | Signed after the commit, under no lock; the content is the same |
| `SIGNING_BUDGET`: 2500 ms per write transaction, shared by its signatures | 2500 ms per signature (checkpoint or anchor), and the longest an append waits for the signer before it fails |
| One signature per append batch at most | No signature in an append batch |
| A batch that reaches a boundary it cannot sign fails whole | A batch fails once it would reach `every + min(64, every)` unsigned entries, after waiting for the signer |
| The log never holds `every + min(64, every)` or more entries past its newest signed checkpoint | The log never holds `every + 2 x min(64, every)` or more; ordinary records stop at `every + min(64, every)` |
| A slow signer holds the SQLite write lock, so a revocation waits behind it | A revocation never waits for a signature |

**The new tamper bound.** Whoever can write the store (file or database) can rewrite or drop, undetectably, the entries not covered by a signed and shipped checkpoint: at most `every + 2 x min(64, every) - 1` unsigned entries (1,127 at the default `every` of 1000, against 1,063 under ADR-0035), plus the checkpoints signed but still in the sink's queue (bounded by `max_lag_seconds` and `queue_capacity`). In normal operation the unsigned tail is at most `every` plus the few entries appended while one signature is made.

For SQLite users this is a behaviour change (PR 4, with the rules of sections 10 and 11): the entry at a boundary is no longer signed in its own commit, the tail bound grows as above, and a slow signer no longer holds the write lock.

### 7. Replication, failover of Postgres, and rollback

**Replication is attested, not guessed (R2).** `[store] replication` is required with Postgres, and the server refuses to start without it, as `allow_network_filesystem` is an explicit opt-out today:

- `"synchronous"`: at start and after every reconnect the node checks `synchronous_commit` (`on` or `remote_apply`) and a non-empty `synchronous_standby_names`, and refuses otherwise.
- `"storage"`: the operator attests that the service replicates below Postgres and loses no acknowledged commit at failover (some managed services). Not checkable; logged at every start.
- `"async_accepted"`: the operator accepts that a database failover can lose acknowledged commits: a revocation can come back, and the chain can fork. Logged as a warning at every start.

The value is recorded in the audit record of every promotion. A `COMMIT` that returns Postgres's warning that the wait for synchronous replication was cancelled ("committed locally, but might not have been replicated") is treated as outcome-unknown (section 10).

**Connections.** Multi-host URLs with read-write targeting (libpq's `target_session_attrs=read-write`), so a node reconnects to the new primary on its own. The docs require an HA manager that fences the old primary (Patroni, a Kubernetes operator, a managed service): two primaries that both accept writes are a split brain no attenuo check can repair. Every enforcement read goes to the primary; standbys of Postgres are never read.

**Rollback detection uses an external reference.** The database cannot vouch for itself after a bad failover. So at takeover, at start and after every reconnect, the leader compares the database with:

- the newest checkpoint the sink acknowledged, read back from the sink (the file and S3 deliverers can read it; a webhook sink needs `reference_url`, or the check is skipped with a warning);
- the export cursor of each configured export sink;
- the Postgres timeline and WAL position it last saw (a changed timeline triggers the full check).

If the head is below the reference seq, or the entry at it has another hash, or the checkpoint row differs, the node refuses to append (`audit_rollback_detected`), gives up leadership and stays unready.

**Recovery runbook** (outline; the full text is part of PR 11):

1. Stop every node. Keep the database as it is.
2. Find the fork: `attenuo audit verify` against the sink's checkpoints names the last good seq.
3. Decide: continue from the database's chain, or restore a backup taken before the fork.
4. To continue, write a **fork acknowledgement record**: a signed admin record naming the lost range and the shipped checkpoint it contradicts, which verifiers accept like an anchor. This is a format addition, decided in PR 8.
5. Re-apply revocations: every revocation acknowledged in the lost window (from operators' logs, the `lease.revoked` notices receivers got, OTel spans) is revoked again, or every lease issued before the fork time is revoked by selector.
6. Start one node. It must pass `audit verify` against the sink before `/readyz` turns true.

### 8. Security

- **Credentials.** No password in the URL (refused). The password comes from `password_file` or `password_env`, read again for each new connection.
- **Rotation.** Postgres keeps one password per role. So the runtime login is two roles, `attenuo_runtime_a` and `attenuo_runtime_b`, members of a `NOLOGIN` group role `attenuo_runtime` that holds the grants. Rotate by switching the config to the idle role, recycling connections (`max_connection_lifetime_seconds`, default 1800), then changing the other role's password. On a leak: `ALTER ROLE ... NOLOGIN` and terminate that role's sessions (`pg_terminate_backend`).
- **TLS to Postgres.** Required, with chain and host name verified (libpq's `verify-full`); weaker `sslmode` values refused; plain TCP only to a Unix socket or loopback. `ca_pem_path`, and client certificates for `cert` authentication. Cloud IAM authentication is a follow-up and fits the per-connection password seam.
- **Roles by membership.** Group roles `attenuo_migrate` (owns the schema, runs DDL, used only by `attenuo store migrate` and `import`), `attenuo_runtime` and `attenuo_prune`. Triggers test membership (`pg_has_role(..., 'MEMBER')`), not names. The runtime role has `SELECT, INSERT` on `audit`, `checkpoints`, `audit_pending` (plus `DELETE` on `audit_pending`), `UPDATE` on `audit_head` and on `audit_anchors (state, shipped_at)`, and DML on the lease-store tables. `TEMP` on the database and `CREATE` on the schema are revoked from it.
- **Database-level protections**, functions schema-qualified with a fixed `search_path` (`SET search_path = pg_catalog, attenuo`):
  - `BEFORE UPDATE` on `audit` and `checkpoints` raises; `BEFORE TRUNCATE` raises; `BEFORE DELETE` raises unless the role is a member of `attenuo_prune` and the row is at or below the newest anchor's `through_seq` (below it for checkpoints).
  - A row trigger on `audit` insert checks the link: `prev_hash` equals the `entry_hash` of the row at `seq - 1`, or, when that row was pruned, the newest anchor's `through_hash` with `seq = through_seq + 1`, or the genesis hash at seq 1; and `entry_hash` equals `sha256` of the framing `entry_hash_from_json` hashes (`record_json` is stored canonical, so the framing is concatenation). A property test checks that Rust and SQL agree.
  - A deferred constraint trigger checks at commit that `audit_head` names the largest `seq` and its `entry_hash`, and that `audit_head.seq` only grows.
- **Start-up privilege check.** The node refuses to start when its role is a superuser, owns the tables, has `BYPASSRLS`, can create objects, or can `SET session_replication_role` (which would skip the triggers).
- **What the role split buys, honestly.** The runtime and prune credentials sit in the same pod. The split protects only against a leak of the runtime credential alone: that cannot delete history. Whoever holds both, or the pod, can prune what any anchor row covers, and anchor rows are inserted by the runtime role (SQL cannot check their Ed25519 signature).
- **Against a DBA or superuser.** The triggers do not stop them. What still holds: every signed and shipped checkpoint, and `cross_check` against the sink's copy, detect any change to the entries they cover. Not detected: changes to the unsigned tail (section 6), and changes to leases, approvals, counters and markers, which are enforcement state, not evidence. The docs say that the database, its owner and its superusers are inside the trust boundary.
- **Statement logging.** Server-side statement logging (`log_statement`, `log_min_duration_statement` with parameters) would copy audit records and arguments into the Postgres log. The docs say to keep it off for attenuo's roles.
- **Multi-tenancy, customer-held keys.** Not designed. Room left: every object in one schema (`[store] schema`, default `attenuo`, `search_path` pinned), so schema-per-tenant stays possible; the hash covers the canonical plaintext, so encryption at rest would be a storage wrapper for its own ADR.

### 9. Timeouts, pooling, versions

- **Deadlines on the client.** Every query and commit has an I/O deadline on the client side; a call past it drops the connection and fails. TCP keepalive and `TCP_USER_TIMEOUT` are set, so a dead path is noticed in seconds.
- **Deadlines on the server.** Each transaction sets `SET LOCAL statement_timeout`, `lock_timeout` and `idle_in_transaction_session_timeout`, and `transaction_timeout` on Postgres versions that have it. The node checks at start that the settings take effect. `idle_in_transaction_session_timeout` bounds only idle time inside a transaction, so it is one bound among these, not the bound.
- **Pooling.** Direct connections or a session-mode pooler only. A transaction-mode pooler breaks `SET LOCAL` assumptions about the connection, prepared statements and the leader row's session. The node detects one at start (the backend pid changes between two transactions on one connection) and refuses.
- **Schema versions.** `schema_migrations (version, compatible_from, ...)`. Expand migrations only add; a contract migration comes a release later and raises `compatible_from`. A binary at schema `s` runs on database version `d` if `d == s`, or `d > s` and `compatible_from <= s`; `d < s` means "run `attenuo store migrate`". The server never migrates on Postgres. SQLite keeps its strict `SchemaTooNew`.
- **Record formats.** A new record format (a new field in `DecisionRecord`) is a one-way door: an older binary cannot read the record (see the context). So `audit_meta` holds `min_reader_version`. It is raised in the same transaction as the first record of the new format, and the new format is written only after an explicit activation (`attenuo store activate-format`), never by an upgrade alone. A node below `min_reader_version` refuses to start and refuses to take leadership. With active-passive this matters at failover between versions: during an upgrade, upgrade the standbys first, fail over to one, upgrade the old leader, and activate a new format only when every node runs the new version. CI runs the previous release's binary and the new one on one chain (PR 10).

### 10. Outcome-unknown commits

A commit whose result the node does not know (the connection broke during `COMMIT`, a client deadline fired, or the replication warning of section 7) is treated as maybe committed, on both backends:

- It covers the **whole batch**: every record of a group-commit batch is outcome-unknown. The batch is not retried one record at a time (that could append a record twice). The writer looks up the batch's first record id; found means the batch committed, absent means it did not and it may be retried, and no answer means every caller is denied with no retry.
- No **refund** (`refund_unrecorded`) and no **`give_back`** of a taken approval unless the record is confirmed absent. Over-counting a budget and spending an approval are the safe side.
- The caller is denied (`audit_error`) whatever the outcome, so a committed "allow" record may describe a call that was not forwarded; that is an extra record, not a missing one.

For SQLite users this is a behaviour change (PR 4): today a failed commit refunds and gives back at once. After this, a commit that failed with an I/O error leaves the charge and the approval spent unless the lookup proves the record absent.

### 11. Revocation: where a revoked lease is still honoured

Read-through stays the model and every enforcement read goes to the primary. Even so, a revocation does not stop everything at the instant it commits:

- **Decisions in flight.** A decision whose lease check ran before the revocation committed goes on to its append and may be forwarded. The gap is the time from `check_all` to the forward: the policy stage and the append, normally milliseconds, at most the append timeout (10 s, `DEFAULT_APPEND_TIMEOUT`). **Decided: an allowed call checks its leases again after its append commits**, before it is forwarded; a revoked lease then denies it (`lease_revoked`, the allow record stays, a second record notes the refusal). That leaves microseconds. The cost is one indexed read per allowed call. It applies on both backends, so it is a behaviour change for SQLite users too (PR 4).
- **Unary upstream calls already forwarded** run to completion, at most `[proxy] upstream_response_timeout_seconds`.
- **Open streams** end at the next re-check, at most `[proxy] stream_recheck_seconds` (2 s).
- **External PEPs** (AuthZEN, ext_authz) enforce the answer they got and may cache it; attenuo cannot shorten that.
- **Clock skew** does not touch revocation, but expiry is checked with the active node's clock; a node whose clock is off by more than `[store] max_clock_skew_ms` (default 500, checked against `clock_timestamp()` at start and every minute) is unready, and refused at start at 5 times that.
- **Database failover** loses no acknowledged revocation with `"synchronous"` or a truthful `"storage"`; with `"async_accepted"` it can.

### 12. Migration path for existing users

`attenuo store import --from <sqlite file>`, with the migration role and the server stopped:

- Refuses a target that is not empty and current. Prints the row counts, the bytes, and an estimate of the time from a sample (`--dry-run` measures it), so the maintenance window can be planned.
- Runs the signed verify on the source (`verify_chain_signed`) and refuses one that fails.
- Copies in one transaction, in this order: anchors, then `audit` in seq order (so the chain trigger finds the newest anchor for the first retained row of a pruned log), checkpoints, the lease-store tables, markers, outbox, `budget_meta`, then `audit_head`; the deferred head trigger checks it at commit. Rows are copied as stored: no entry is re-hashed or re-signed. Times stay RFC 3339 text and JSON stays text, so the bytes are the same. BLOB columns become `bytea`. A text value Postgres cannot hold (a NUL byte, invalid UTF-8) fails the import with its table and key; canonical JSON escapes NUL, so a healthy log has none.
- Compares source and target with a backend-neutral digest per table (rows in primary key order, each value with a type tag), computed by attenuo on both sides. `TableDigest` from `compact.rs` is not reused: it hashes SQLite rowids and storage types.
- `checkpoint_deliveries` starts empty: the SQLite server kept delivery progress in memory. So the first leader re-ships the newest checkpoint, and the prune guard waits until a checkpoint at or past the boundary is delivered after the import.
- The DPoP liveness marker is copied, so the restart fence covers the switch.
- **Leases lapse while the server is stopped.** Wall time runs during the import. Leases whose expiry falls in the window expire; agents renewing an expired, unrevoked lease may do so, but tokens that expired must be replaced. The tool prints how many leases expire within the estimated window.

No downgrade. There is no Postgres to SQLite tool, and an older binary cannot run past `compatible_from` or `min_reader_version`. An operator who wants a way back keeps the SQLite file and the backups.

### 13. Config and reload

Files stay the source of truth, mounted on every node. A reload acts on the leader, with today's rules (defensive reloads first, others record first). Standbys re-read their files every heartbeat to compute digests, without applying them, and publish them in `cluster_nodes` with the leader's. `GET /admin/cluster` shows every node's digests (config file, policy set, operators, agents, verifying keys and signing `kid`, nonce key fingerprint, TLS certificate, CRLs, SPIFFE bundles) and flags differences, so a mismatch is visible before a failover needs the standby. At promotion the standby loads its files (section 2). The `https_spiffe` state file (ADR-0034) is per pod and falls back to the bootstrap bundle on a fresh pod. Rate limits, the run lock and annotation narrowing live on the active node, as today; with one active node they behave as on one node, so nothing is refused for them.

### 14. Out of scope, open questions and risks

Out of scope for v1: active-active; multi-region; read replicas for anything; Redis or any second datastore; config in the database; pending records on SQLite; partitioning the audit table; cloud IAM database auth; multi-tenancy and customer-held keys (room left only); a reconcile check of enforcement tables against the log.

Open questions for the project owner, with defaults:

1. **The `postgres` crate** (and `tokio-postgres` and `postgres-protocol` under it) as a new dependency, with our own TLS connector and pool. Default: yes.
2. **The minimum Postgres version.** Default: 15, the oldest major version still supported upstream at the end of 2026 (to be checked); `transaction_timeout` is used where present (17 and later).
3. **Whether `async_accepted` exists at all.** Default: yes, explicit, logged at every start and recorded at every promotion; some operators will run it knowingly, and a refusal would only make them lie in `"storage"`.

Risks:

- The epoch check takes a share lock on one row in every write transaction. Postgres records concurrent share locks as multixacts; the cost at load is measured in PR 10.
- Failover is 7 to 10 s of refusals plus about 20 s of DPoP re-proofs. Measured in PR 10.
- Two code paths for every store method. Mitigated by the shared engine and the conformance suite.
- An operator attests `"storage"` or `"synchronous"` falsely. The rollback detector catches the chain; a lost revocation is caught only by the runbook.
- The trust boundary is larger in practice: a managed database has more superusers than a pod volume.

### 15. Later: active-active

What the review found, so the later ADR starts from it:

1. A fenced node must stop enforcing, not only fail `/readyz`: a load balancer keeps routing to it for a probe period, and `/readyz` is a probe.
2. A reload fanned out through the database still races a ConfigMap rollout: the files on each pod change at different times.
3. An advisory run lock held across Cedar needs a pool connection per in-flight budgeted decision, and its transaction snapshot is not the one the charge reads.
4. `SERIALIZABLE` lease-store writes abort in storms under contention on one run.
5. Nonce keys follow each process's start-up key, so nodes started on different keys refuse each other's nonces.
6. Readers on mixed versions cannot read new record formats.
7. The head lock is one serialization point for the fleet, held across a signature under ADR-0035 (removed by section 6) and across round trips.

### Consequences

- Good, because SQLite users keep their code path; the two changes they see (signing after commit, the outcome-unknown rule) are stated and tested.
- Good, because failover is unattended and fenced by the database, and every allow path writes, so a deposed leader cannot allow anything.
- Good, because every verifier and format stays the same.
- Good, because on Postgres a revocation or refund can no longer be in force with no durable record.
- Bad, because standbys are idle capacity.
- Bad, because a failover refuses everything for several seconds, and DPoP proofs for about 20 s more.
- Bad, because two implementations of every store method must stay in step.
- Bad, because the database owner and superusers are inside the trust boundary.

### Confirmation

- The conformance suite passes on memory, SQLite and Postgres in CI, with no Postgres case skipped.
- The fault-injection tests of PR 10 pass: blackhole, delay and a cut in the middle of `COMMIT` through an in-test TCP proxy; a history checker finds no allow whose lease check began after a revocation was acknowledged (other than the forwarded and streamed cases of section 11), no spend above a limit, and one consumer per approval; a deposed leader writes nothing; a transaction pooler is refused; a slow signer never holds a lock.
- A failover drill under load with a synchronous standby: the chain verifies against the sink, no acknowledged revocation is lost, and the failover time is recorded.
- The previous release's binary and the new one append to one chain; the old one refuses to lead once a new format is active.
- An import of a pruned SQLite log verifies on Postgres; a tampered source is refused.

## Pros and Cons of the Options

### T1. Active-active

- Good, because no idle capacity.
- Bad, because of the seven problems in [Later](#15-later-active-active), each a correctness risk.

### T2. One active node, fenced by the database

- Good, because every in-process structure keeps its single-node meaning, and the database is the only arbiter.
- Bad, because standbys are idle, and failover waits for the lease TTL.

### T3. An external HA manager decides who is active

- Good, because operators may already run one.
- Bad, because it cannot fence a deposed node's in-flight transactions; only the database can.

### S1, S2, S3

S1 and S2 rewrite or hide the parts that matter (locks, conflicts, the tuned SQLite code). S3 keeps SQLite untouched and shares the rules as one engine, at the cost of two SQL layers.

### I1. `SERIALIZABLE` everywhere

- Good, because a straight port is correct.
- Bad, because retries on every path and unknown abort rates.

### I2. READ COMMITTED with explicit locks

- Good, because each method states its lock and the common cases are one statement.
- Bad, because each method must be reviewed; the plan's table is that review.

### K1. Sign inside the transaction

- Good, because the boundary entry is signed in its own commit.
- Bad, because a slow signer holds the write lock, on SQLite the whole file's.

### K2. Sign after the commit

- Good, because no lock waits on a signer, and the checkpoint bytes are the same.
- Bad, because the unsigned tail can be `2 x min(64, every)` entries longer.

### R1. Warn on async replication

- Good, because nothing to configure.
- Bad, because managed services report replication differently, and a warning in a log is easy to miss.

### R2. Attest replication in config

- Good, because the operator states the risk once, and it is in every promotion record.
- Bad, because one more required setting.

## More Information

Related: [multi-replica readiness](../design/multi-replica.md), [ADR-0006](0006-lease-based-in-flight-revocation.md), [ADR-0010](0010-run-limits.md), [ADR-0014](0014-request-limits.md), [ADR-0015](0015-audit-retention.md), [ADR-0035](0035-external-signer.md) (amended by section 6), [Postgres and HA plan](../design/postgres-ha-plan.md).

### Facts used from memory, not verified

Vendor documentation could not be reached when this was written. PR 5 to PR 8 must check:

1. Under READ COMMITTED, an `UPDATE ... WHERE` that waited for another transaction's row lock re-evaluates its `WHERE` on the newest row version.
2. `SELECT ... FOR SHARE` conflicts with `UPDATE` of the same row, so the takeover waits for writes holding the share lock; concurrent share lockers are recorded as a multixact.
3. `INSERT ... ON CONFLICT ... DO UPDATE ... WHERE` changes no row when the `WHERE` is false, and `RETURNING` then returns no row for it; the unique index makes a concurrent insert of the same key wait.
4. `unnest` of two arrays in one call zips them; `ORDER BY` on the insert's `SELECT` fixes the order rows are locked in.
5. `FOR UPDATE SKIP LOCKED` exists and skips rows locked by others.
6. Deadlocks raise SQLSTATE `40P01`, serialization failures `40001`.
7. `SET LOCAL statement_timeout`, `lock_timeout` and `idle_in_transaction_session_timeout` apply to the current transaction; `transaction_timeout` exists from Postgres 17.
8. When a wait for synchronous replication is cancelled, the server commits locally and sends a warning saying the transaction may not be replicated.
9. `synchronous_commit` values `on` and `remote_apply` wait for a synchronous standby when `synchronous_standby_names` is set.
10. `tokio-postgres` supports several hosts in one config, `target_session_attrs=read-write`, TCP keepalive settings and `tcp_user_timeout`; the synchronous `postgres` crate wraps it with a runtime per client.
11. `pg_control_checkpoint()` reports the timeline; `pg_current_wal_lsn()` the WAL position; managed services may restrict either.
12. Postgres 11 and later have a built-in `sha256(bytea)`.
13. Constraint triggers can be `DEFERRABLE INITIALLY DEFERRED` and then run at commit.
14. A trigger function with `SET search_path` fixes its search path; `pg_has_role` tests membership.
15. Each role has one password; `ALTER ROLE ... NOLOGIN` stops new logins, and `pg_terminate_backend` ends existing sessions.
16. Setting `session_replication_role` needs superuser (or a granted privilege in newer versions), and `replica` skips ordinary triggers.
17. libpq's `sslmode=require` does not verify the server certificate; `verify-full` checks the chain and the host name.
18. A transaction-mode pooler (PgBouncer `pool_mode = transaction`) can give consecutive transactions of one client connection different server backends.
19. `COUNT(*)` reads the whole table.
20. Postgres 14 reaches end of upstream support in November 2026, leaving 15 and later supported.
21. GitHub Actions runs `postgres` as a service container on Linux runners, reachable on a mapped port with a health check.
