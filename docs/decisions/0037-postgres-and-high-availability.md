---
status: proposed
date: 2026-11-30
decision-makers: []
consulted: []
informed: []
---

# ADR-0037. Postgres and high availability: a second store behind the existing traits, one audit chain serialized by a head row, every enforcement read on the primary, off by default

## Context and Problem Statement

attenuo runs as one process on one SQLite file. The Helm chart pins `replicas: 1` with `strategy: Recreate` (`deploy/helm/attenuo/templates/deployment.yaml`), and a second server on the same file stops at start-up on the single-writer fence (`crates/attenuo-audit/src/sqlite/fence.rs`). The [deploy guide](../guides/deploying.md#what-v0-is-and-is-not) says not to run a second replica against the file or a copy of it.

Enterprises ask for three things this does not give: more than one node, failover without a person, and a managed database they already back up, monitor and patch. This ADR decides how attenuo gets a Postgres backend and runs active-active on it, without losing any guarantee that one node on SQLite gives today, and without making SQLite a second-class path.

The [multi-replica readiness note](../design/multi-replica.md) already lists what is per process and proposes an order. This ADR takes its inventory as the starting point, checks it against `main` at 190762a8, adds what it missed, and makes the decisions it left open. The full inventory and the PR plan are in the [Postgres and HA plan](../design/postgres-ha-plan.md).

### What the code does today

Read from the code, not from the brief:

- **The database layer is `rusqlite` 0.43, not `sqlx`.** `rusqlite` is the only database crate in the workspace (`Cargo.toml`). `attenuo-audit`, `attenuo-server` and `attenuo-cli` depend on it. Every store call is synchronous and runs on tokio's blocking pool (`AppState::blocking`, `crates/attenuo-server/src/state.rs`).
- **The traits already exist for most of the store.** `AuditSink` (`crates/attenuo-audit/src/log.rs`), `LeaseStore` as five traits (`LeaseRegistry`, `RunState`, `ApprovalStore`, `RunLimits`, `StoreRetention` in `crates/attenuo-audit/src/store.rs`) and `ReplayStore` (`crates/attenuo-audit/src/replay.rs`). `MemoryLeaseStore` and `MemoryAudit` are second implementations. But `AppState` holds `Arc<SqliteAudit>` and `Arc<SqliteLeaseStore>`, and the server calls many inherent SQLite methods: the admin queries (`range_filtered`, `entries_matching`, `entry_by_record_id`, `checkpoints_between`), signed verify, prune, anchors, `append_with_slack`, `signing_kids`, the outbox and the DPoP liveness marker. The two concrete types appear on 61 lines of the `attenuo-server` and `attenuo-cli` sources, tests included.
- **Serialization comes from SQLite's file lock.** Every write is a `BEGIN IMMEDIATE` transaction, and within one process the `WriteGate` FIFO ticket lock (`crates/attenuo-audit/src/sqlite/connection.rs`) serializes the audit and lease connections of one file. So every read-then-write in the lease store is correct today without row locks. Examples: `create_approval` reads pending approvals and the per-run cap, then inserts (`sqlite/leases.rs`); `charge_in` reads counters, plans, then writes (`sqlite/budgets.rs`).
- **The audit append signs inside the write transaction.** `Inner::commit_tx` (`sqlite/log.rs`) reads the head with `head_link`, chains the batch (up to `MAX_BATCH` = 256), and signs at most one checkpoint inside the transaction, within `SIGNING_BUDGET` (2500 ms, ADR-0035). The checkpoint slack (`checkpoint_slack`, `slack_eligible`) lets an operator's defensive records past a boundary that cannot be signed.
- **Some correctness state is in process memory.** The run lock and user lock stripes (`Pipeline::run_guard`, `crates/attenuo-server/src/authz/pipeline.rs`, "In process only"), the DPoP proof `jti` cache (`ProofReplayCache` in `crates/attenuo-server/src/dpop.rs`), annotation narrowing in the policy engine, and the lease-prune sweep state (`LeasePruneState` in `crates/attenuo-audit/src/lease.rs`, held in `SqliteLeaseStore::lease_prune`), which refuses to revive a run that a multi-pass prune is deleting. The last one is not in the multi-replica note.
- **Lease checks are read-through.** Every decision calls `check_all` on the store (`pipeline.rs`), and open streams re-check every `stream_recheck_seconds` (default 2 s, `crates/attenuo-proxy/src/config.rs`). There is no lease cache.
- **Several background jobs assume they are alone.** The checkpoint timer (`spawn_checkpointer`), lease maintenance (`spawn_lease_maintenance`), auto prune (`auto_prune.rs`, with an archive directory on local disk), the notifier's recovery and expiry watch (`notify.rs`), and the checkpoint sink, whose `delivered_through` counter (`sink.rs`) feeds the prune's "sink caught up" guard and lives in memory.
- **Migrations refuse any newer file.** `SCHEMA_VERSION` is 8 and a file above it is refused with `SchemaTooNew` (`sqlite/migrations.rs`). That is right for one node. It makes a rolling upgrade impossible.

### What breaks with two nodes today

With two nodes on two files: everything. Each file has its own leases, counters, approvals, replay markers and chain, so a revocation on one node is never seen by the other. With two processes on one file (only possible on one host, and refused by the fence): the run lock, the DPoP cache, annotation narrowing, the prune sweep state and policy reloads diverge. The plan's inventory gives each item.

## Decision Drivers

- No guarantee of today's single node may get weaker on either backend: fail closed, revocation seen by the next request, no double spend, one decision per approval, single-use credentials, one gap-free signed chain.
- SQLite stays the default, needs nothing else, and keeps its code and tests as they are.
- One set of behaviour tests for both backends, so the two cannot drift.
- Every verifier stays as it is: `attenuo audit verify`, the export format, the shipped checkpoint format, both SDKs.
- Simple to run: a managed Postgres and N identical pods, no second datastore, no consensus protocol of our own.
- The database is part of the trust boundary today (the SQLite file). Keep it no larger than that, and say where it is.

## Considered Options

Storage abstraction:

- S1. `sqlx` with its `Any` driver, one set of queries for both databases.
- S2. A query builder or ORM (Diesel, SeaQuery) over both.
- S3. **Separate implementations behind the existing traits, with the backend-neutral logic (chaining, checkpoint rules, slack, prune plan, budget plan) shared as pure code.**

Audit log with several writers:

- A1. A single logical writer: a leader elected by an advisory lock or a lease, and the other nodes forward appends to it.
- A2. **Serialized append through a row lock on a one-row `audit_head` table, taken inside each append transaction.**
- A3. Per-node chains, merged by a sequencer or a merge checkpoint.
- A4. `SERIALIZABLE` transactions with retry, no explicit lock.
- A5. A Postgres `SEQUENCE` or identity column for `seq`.

Config across nodes:

- C1. Same files on every node, reload per node, nothing else.
- C2. **Same files on every node, a reload fanned out through the database, and every node reporting what it runs.**
- C3. Config in the database.

## Decision Outcome

S3, A2 and C2, with the choices below. The whole of it is off by default: `[store] backend = "sqlite"` stays the default and behaves as today, and the Postgres code is behind a cargo feature until the last PR of the plan.

### 1. Inventory

The full table is in the plan ([inventory](../design/postgres-ha-plan.md#1-inventory)). It has one row per piece of state with where it lives, its consistency need, what breaks with two nodes today and what this ADR does with it. The classes:

- **Linearizable across nodes** (one order, every node sees a commit at its next read): the audit chain, checkpoints and anchors, leases and their bindings, revocation, approvals, run-limit counters and charges, per-user windows, credential and DPoP replay markers, the run lock, the lease-prune sweep state, the schema version.
- **Shared, eventually consistent with a bound**: the policy set and the other reloadable config (bounded by the reload fan-out), run labels and spans (read committed is enough: a label is visible to the next decision after its commit), outbox delivery (at least once, deduplicated by `event_id`), checkpoint sink progress.
- **Per node is fine**: rate limits, the in-flight cap, the proxy session table and what hangs off it, JWKS and bundle caches, policy and token caches, metrics, the writer queue.

### 2. Storage abstraction

**Decision: S3.** Keep `rusqlite` for SQLite exactly as it is. Add a Postgres implementation of the same traits in `attenuo-audit` (module `postgres`, cargo feature `postgres`). Share every rule that is not SQL.

- **Traits first.** The first PR moves the inherent methods the server uses into traits (`AuditLog` for queries, checkpoints, signed verify and the slack append; `AuditRetention` for prune and anchors; `NoticeOutbox`; `NodeMarker` for the liveness marker), and `AppState` holds trait objects. No behaviour change. After it, `SqliteAudit` and `SqliteLeaseStore` are named only where storage is opened.
- **Shared logic, two SQL layers.** The append algorithm moves out of `commit_tx` into a backend-neutral engine over a small `AppendTx` trait (lock and read the head, newest checkpoint, insert entries, insert a checkpoint, move the head). Much of the logic is already pure (`checkpoint_owed`, `first_boundary_after`, `slack_eligible`, `budget::plan`, `prune_pass`). Each backend writes its own SQL, which stays readable and uses what each database is good at.
- **Synchronous client.** The traits are synchronous and run on the blocking pool, so the Postgres side uses the synchronous `postgres` crate (a wrapper over `tokio-postgres`) and a small bounded pool written in the crate, with a checkout timeout equal to the append timeout. No trait becomes `async`. The TLS connector is written over the workspace's `rustls` and `tokio-rustls`, so the only new crates are `postgres` and what it brings. `cargo deny` must pass (open question 1).
- **Migrations.** Two lists, one per backend, with the same version numbers for the same logical change, and a test that both lists have the same length and descriptions. Postgres migrations are run by `attenuo store migrate` with a migration role, never by the server at start (see 6 and 7).
- **Tests.** One conformance suite, generic over a backend factory, in `crates/attenuo-audit/tests/conformance/`. It runs against `MemoryLeaseStore` and `MemoryAudit`, SQLite, and Postgres. It holds the behaviour tests that today exist per store, plus concurrency tests that open two store handles on one database (two "nodes"). CI runs Postgres as a GitHub Actions service container in a `test-postgres` job that sets `ATTENUO_TEST_POSTGRES_URL` and `ATTENUO_REQUIRE_POSTGRES=1`, so a skipped Postgres test fails that job. Locally, the Postgres cases skip with one line saying how to run them (`just test-postgres`, which starts a throwaway container if Docker is there). The SQLite and memory cases always run, with no Postgres.

Rejected: S1, because `sqlx` would replace the SQLite code that carries WAL tuning, the `synchronous` switch for synced commits, the write gate and the reader connection, and its `Any` driver is a lowest common denominator with no checked queries and no `FOR UPDATE` or advisory lock semantics of its own. It is also async, so every store call and the `Pipeline` would change. S2 has the same cost without the benefit: the hard parts (locks, conflict handling, the head row) differ per database and an ORM hides them.

### 3. The audit log with several writers

**Decision: A2.** One chain, one `seq` order, gap-free, exactly the formats of today.

**Schema.** `audit`, `checkpoints`, `audit_anchors` and `audit_meta` as in SQLite (`seq BIGINT PRIMARY KEY`, `entry_hash UNIQUE`), plus `audit_head (id SMALLINT PRIMARY KEY CHECK (id = 1), seq BIGINT, entry_hash TEXT)`.

**The append transaction** (READ COMMITTED, one per batch, run by each node's writer thread with group commit as today):

1. `SELECT seq, entry_hash FROM audit_head WHERE id = 1 FOR UPDATE`. This is the only serialization point. It plays the part SQLite's `BEGIN IMMEDIATE` plays today.
2. Read the newest checkpoint seq. Chain the batch in Rust with `entry_hash_from_json`, exactly as now.
3. Insert the rows in one multi-row `INSERT`, and update `audit_head` to the new head. Sent together, one round trip.
4. If a checkpoint is owed (`checkpoint_owed`), sign it inside the transaction within `SIGNING_BUDGET`, with the same slack rule, and insert it.
5. Commit. Only then answer the callers, as today.

Every rule of ADR-0035 carries over unchanged because the engine is shared: one signature per append batch at most, one 2500 ms budget per write transaction, the slack of `min(64, checkpoint_every)` for `slack_eligible` records only, and the bound that the log never holds `checkpoint_every + min(64, checkpoint_every)` entries past its newest signed checkpoint. These depend only on the head and the newest checkpoint, which are read under the head lock.

**Throughput.** Estimate, not measured: the head lock is held for about two round trips plus a commit. On a LAN with a synchronous standby that is roughly 2 to 4 ms, so 250 to 500 batches a second for the whole fleet, and each batch carries up to 256 records. Under load the batches fill, so the ceiling rises with load. The weak case is low concurrency: each call pays the lock and the round trips, so one client sees 2 to 4 ms more per call than on a local file, and a fleet with few clients can append fewer records a second than one SQLite node does today (1,300 to 1,500 calls a second at one client in the [performance notes](../design/performance.md)). PR 10 of the plan must measure it. If it is ever the bottleneck, the head step and the insert can become one server-side function that hashes with Postgres's built-in `sha256` (the framing is simple, see below), cutting a round trip. That is a later optimization, not the default.

**The external signer and the lock.** With a slow Vault, a checkpoint holds the head lock for up to 2.5 s and every node's appends wait, as one node's appends wait today. Two things are better than on SQLite. The lease store no longer shares the lock (different rows, not one file), so a revocation is not delayed by a signature: ADR-0035 made the budget half the SQLite busy timeout for that reason alone. And the wait has a hard bound: append transactions set `lock_timeout` to 5 s, above the budget, and the runtime role has `idle_in_transaction_session_timeout` of 10 s, so a node that dies or is cut off while it holds the head cannot stall the fleet for longer. ADR-0035's follow-up 7 (sign after the commit) would remove the wait entirely, for both backends. It is left to its own ADR.

**`audit verify`, exports and export cursors.** A reader must never see seq `n` without every seq below it. Two facts give that. Each append updates `audit_head` in the same transaction as its rows. And every read of a range is bounded by the `audit_head.seq` it reads in the same snapshot (one `REPEATABLE READ` read transaction per page, as the SQLite reader pages today). So a page never ends past a seq whose predecessors are uncommitted, whatever the order in which commits become visible. The paged signed verify keeps its shape: fix the upper seq and the checkpoints and anchors in one snapshot, then read pages up to it. The per-sink export cursors (a feature in review) read by seq and store their cursor in the database; with this rule a cursor never skips a row. A cursor is advanced with a compare-and-set (`UPDATE ... WHERE sink = $1 AND through_seq = $old`), so two nodes cannot both deliver the same page as new, and the export job runs on the maintenance leader (section 6). `len` becomes `head.seq - first retained seq + 1` on Postgres, since `COUNT(*)` reads the whole table there.

**Retention and prune.** The prune transaction (ADR-0015) is an append: it takes the head lock, signs up to three times within the one budget, appends the prune record and inserts the anchor in state `deleting`, as in `sqlite/retention.rs`. The batched deletes run afterwards on a separate connection with the prune role (section 7), in short transactions keyed by seq ranges. Every read clamps to the newest anchor as `RETAINED` does now. Auto prune runs only on the maintenance leader. Its `archive_dir` must then be storage every node can reach, or unset (open question 4). The "sink caught up" guard reads delivery rows from the database instead of the in-memory `delivered_through`. SQLite's `attenuo audit compact` has no Postgres counterpart; autovacuum does that job. Partitioning `audit` by seq range, so that a prune drops a partition, is a follow-up.

**What an attacker with database write access can do.** Same as with write access to today's file, minus what the roles and triggers of section 7 take away:

- With the runtime role: append rows. The hash is not keyed, so appended rows can chain correctly, and the next honest checkpoint signs over them. They cannot update or delete existing rows (grants and triggers), cannot forge a checkpoint or an anchor (no key), and cannot insert a row that does not chain (the insert trigger below). They can also change enforcement state directly: clear a revocation, mark an approval granted, reset a counter. Those tables are not tamper-evident on either backend.
- With the owner or a superuser: anything, including dropping the triggers. The chain still detects any change to entries covered by a checkpoint that was shipped off the host (`cross_check` against the sink's copy). It cannot detect a rewrite or truncation of the unsigned tail before the next checkpoint is signed and shipped. That is today's guarantee and it does not grow.

An insert trigger on `audit` checks that `NEW.prev_hash` is the `entry_hash` of the row at `NEW.seq - 1` (the genesis hash for seq 1), and that `NEW.entry_hash` equals `sha256` of `["attenuo-audit-entry-v2",seq,"prev_hash",record_json]` as `entry_hash_from_json` frames it. `record_json` is stored canonical, so the framing is plain string concatenation. A property test checks that Rust and SQL agree. This catches a buggy or confused node and a runtime-role attacker who does not chain. It costs one index lookup and one hash per row, inside the head lock.

Rejected: A1, because forwarding adds a hop and an internal RPC to every decision, a leader failover protocol, and a fencing problem for a deposed leader that still writes, and it buys nothing over a row lock in the database we must reach anyway. A3, because it changes the export format, the shipped checkpoint format, `cross_check`, `audit verify` and both SDKs, and "the entry before this one" no longer has one answer. A4, because every pair of concurrent appends conflicts, so under load most transactions abort and retry, and a retry after a checkpoint was signed wastes a Vault signature. A5, because a sequence leaves gaps on rollback and its values commit out of order, which breaks the gap-free chain and every reader that pages by seq.

### 4. Decisions that must hold across nodes

**Lease store transactions run at `SERIALIZABLE` with a bounded retry.** This is the key change from SQLite. A straight port of today's `IMMEDIATE` transactions to READ COMMITTED would break every read-then-write (two nodes could each create an approval for one call, or both pass the pending cap). `SERIALIZABLE` gives the same "as if one at a time" result the file lock gives now, without an audit of every statement. Conflicts are rare because most transactions touch one run. A serialization failure (SQLSTATE `40001`) is retried up to 3 times with jitter, then the request fails closed with `503` (`store_conflict`). The audit append is the exception: it uses the head lock at READ COMMITTED (section 3).

- **Lease revocation.** Read-through stays the model. A revocation commits on the primary, and the next `check_all` on any node sees it, because every enforcement read goes to the primary. The staleness bound is zero for new requests and `stream_recheck_seconds` (default 2 s) for open streams, as today. Read replicas are never used for enforcement. LISTEN/NOTIFY is not used for correctness: a notification is lost while a listener is disconnected, so it can only ever be a hint. It may later cut open streams sooner; that is a follow-up.
- **Budgets and spend counters.** `charge_in` keeps its plan and runs at `SERIALIZABLE`: two nodes charging one counter cannot both pass, one of them retries and sees the other's charge. The run lock (SR-55), which serializes reading the figures, the Cedar evaluation over them, and the charge, becomes `RunLimits::lock_run`. On SQLite and memory it is today's stripes. On Postgres it is `pg_advisory_xact_lock` on a 64-bit hash of the `chain_id` (and then of the user, for windows, in that order), held on a pool connection with an open transaction for the length of the decision. A hash collision only serializes two runs; it never lets one through. Charge, append and refund keep today's order. One new rule: a commit whose outcome is unknown (the connection broke during `COMMIT`) is never refunded blind. The node looks the record up by id, and refunds only if it is not there; if the database cannot answer, it does not refund. Over-counting is the safe side; today's `refund_unrecorded` would under-count in that case.
- **Approvals.** `decide_approval`, `take_approval` and `take_approval_by_id` are already `UPDATE ... WHERE state = 'pending'` (or `'granted'`). Under concurrency exactly one update wins. `create_approval` reads then inserts, and is correct only under `SERIALIZABLE`.
- **Replay caches.** Credential markers keep `used_credentials` and today's single statement: `INSERT ... ON CONFLICT (key) DO UPDATE ... WHERE used_credentials.expires_at <= $now`, where zero rows changed means a live marker and a replay. The unique index makes the second of two concurrent inserts wait and then see the first. Client assertion `jti`s (`clientauth.rs`) already go through this store. DPoP proof `jti`s move from memory to a table of their own, `dpop_proofs`, with the same statement and an expiry index, so a proof replayed to another node is refused. This is one insert per proxied call with a bound token. On Postgres it does not queue behind audit appends (no file lock), and a proxied call already writes an audit row. The DPoP restart fence and its liveness heartbeat are not needed on Postgres and are off there: the markers survive restarts. On SQLite nothing changes. `dpop_replay_capacity` bounds the table as it bounds the cache now. Unlogged tables are not used: they are emptied after a crash and are not replicated, which reopens the replay window.
- **Rate limits.** Per node, as ADR-0014 decided: they protect the process, they are not a security property. With N nodes a caller gets up to N times the limit. The docs say so. No shared counter.
- **Nonce secrets and derived keys.** DPoP nonces and the subject digest key are derived from the issuer key (`dpop.rs`, `telemetry.rs::SubjectDigest`), or from a fixed signature of the external signer (ADR-0035). The same key on every node gives the same secrets, so nothing is stored. Each node publishes an HMAC fingerprint of its nonce key in its node row, and the cluster view flags a mismatch. The keys in `budget_meta` (`value_key`, `span_key`, `user_key`) are created once in the database and are shared already.
- **Lease-prune sweep state.** The state that stops a renewal from reviving a run being deleted moves to a table (`lease_prune_runs`). `register` and `renew` read it inside their own transaction, and lease maintenance runs on the leader only. Without this, a renewal on one node could revive a lease whose run another node is half way through deleting.

### 5. Config and reload across nodes

**Decision: C2.** Files stay the source of truth: the same ConfigMap and Secrets mounted on every pod. A reload is fanned out through the database, and every node reports what it runs.

- A node that receives `POST /admin/policies/reload` (or the operators, agents, keys or TLS reload) applies it to itself first, with today's checks and audit record. Only if that succeeds does it write a row `config_generation (kind, generation, digest, at, by)`.
- Every node reads that row with its heartbeat (every 5 s), reloads from its own files when the generation moved, and appends its own audit record. So the log shows each node's reload.
- A node whose files give another digest, or whose reload fails, keeps what it had, reports `diverged`, and answers `/readyz` with `503` (`config_diverged`), so the load balancer drains it. A node that has not read the row for three heartbeats fails `/readyz` the same way. A forbid added on one node therefore reaches every node that is serving within one heartbeat, or that node stops serving. The bound depends on the load balancer acting on `/readyz`; requests already routed in that time are decided by the old set.
- Each node keeps a row in `cluster_nodes`: node id, version, schema version, start time, heartbeat, and the digests of its config file, policy set, operators, agents, verifying key set and signing `kid`, nonce key fingerprint, TLS certificate, CRLs and SPIFFE bundles. `GET /admin/cluster` shows the rows and flags every field that differs. `/readyz` carries one short `config` digest per node, nothing secret.
- CRLs and SPIFFE bundles stay per node: they are read from the same files, or fetched by each node. ADR-0024's "never an older CRL" holds per node. The `https_spiffe` state file (ADR-0034) is per pod. It falls back to the bootstrap bundle on a fresh pod, so the bootstrap must be kept current with several nodes (open question 5).

Rejected: C1, because a reload sent through the load balancer reaches one node and a new forbid is enforced on one node only, with nothing to show it. C3, because it moves policy and secrets into the database, adds an editor and a history of its own, and changes how every deployment manages config. It may come later for multi-tenancy.

### 6. HA topology and failure analysis

**Topology.** N identical nodes, active-active behind any load balancer, one Postgres primary with at least one synchronous standby. No node is special for requests. One node at a time is the **maintenance leader**: it holds `pg_try_advisory_lock(<constant>)` on a dedicated session and runs the checkpoint timer, auto prune, lease and run-state maintenance, the outbox expiry sweep and the export jobs. A session advisory lock is released when its connection dies, and every write a leader job makes goes through a transaction that re-checks what it changes, so a deposed leader cannot do harm, only repeat work. Stickiness on `Mcp-Session-Id` is recommended for availability (the proxy session table stays per node); without it a client gets `404` and opens a new session, as after a restart today.

**Node crash mid-transaction.** Postgres rolls the transaction back. No partial batch, no half revocation. The callers of that batch were never answered, since the pipeline answers only after the commit. A charge committed before the crash with no audit record stays charged (over-count, as on SQLite today). An approval taken and not restored stays consumed; the agent asks again.

**Postgres failover.** With synchronous replication, a commit acknowledged to attenuo is on the standby and survives failover. With asynchronous replication, the newest commits can be lost. For revocations that means a revoked lease comes back: fail open. For the audit chain it means the newest entries vanish and the next appends reuse their seqs with other hashes. If a checkpoint over the lost entries was already shipped, the log now forks from the shipped copy. So:

- The docs require synchronous replication (`synchronous_commit = on` with `synchronous_standby_names` set, or a managed service whose failover loses no acknowledged commit), and say plainly what async loses.
- Every transaction runs at the server's `synchronous_commit`; attenuo never lowers it.
- At start a node reads `synchronous_commit` and `synchronous_standby_names` and logs a warning when replication looks asynchronous. It does not refuse, since managed services replicate below Postgres and report it differently (open question 2).
- Each node keeps the highest `(seq, entry_hash)` it has committed or read. If it later finds the head below that seq, or another hash at it, it stops appending, answers `audit_rollback_detected`, and fails `/readyz` until an operator acts. The same check runs against the newest checkpoint this node's sink delivered, which the node also keeps in memory.

**Network partition between a node and the database.** Every decision reads the lease store, so a node that cannot reach Postgres denies everything: `audit_error` or `503`, fail closed, as with a broken disk today. Waits are bounded: connect timeout, `statement_timeout`, the pool checkout timeout, and `lock_timeout` on appends. `/readyz` fails, so the load balancer drains it. A node cut off while holding the head lock stalls every node's appends until Postgres ends its transaction, at most `idle_in_transaction_session_timeout` (10 s) or TCP keepalive, whichever is first. That is the worst stall of this design, and it is bounded.

**Clock skew.** Each node checks with its own clock: token `exp` and `nbf`, lease expiry, approval expiry, the replay markers' expiry and the DPoP `iat` window. Skew between nodes widens each of these by the skew. Each node compares its clock with `clock_timestamp()` from Postgres at start and every minute, corrected by half the round trip. Above `[store] max_clock_skew_ms` (default 500) it logs an error and fails `/readyz` (`clock_skew`). Above 5 times that, it refuses to start. Checks keep using the node's clock: using database time would add a round trip to every check.

**Rolling upgrade with a schema migration.** Postgres keeps `schema_migrations (version, compatible_from, description, applied_at)`. Each migration declares `compatible_from`: the oldest binary schema version that still runs correctly after it. Rules:

- **Expand, then contract.** A migration in release R only adds: new tables, nullable columns, new indexes (built `CONCURRENTLY` outside the transaction where needed). Old nodes ignore them. A contract (drop, rename, `NOT NULL`) comes in a later release, after every node runs the expanded code, and raises `compatible_from`.
- **Version gate.** A binary with schema version `s` on a database at version `d` runs if `d == s`, or if `d > s` and `compatible_from <= s`. If `d < s` it refuses to start: "run `attenuo store migrate`". If `compatible_from > s` it refuses: the database moved past it. The server never migrates on Postgres.
- `attenuo store migrate` takes an advisory lock, runs each step in its own transaction, and refuses a contract step while `cluster_nodes` shows a live node below the new `compatible_from`.
- A behaviour that old nodes would misread turns on only when every live node is new enough (the lowest version in `cluster_nodes`).

SQLite keeps its strict rule (`SchemaTooNew`): one node, no rolling upgrade.

**The writer fence.** On SQLite it stays as it is. On Postgres there is no file to fence and nothing left in process that assumes one writer: the head lock serializes appends, `SERIALIZABLE` and the advisory run lock serialize the rest, and singleton jobs run on the leader. Helm allows `replicas > 1` and `RollingUpdate` only with `store.backend = postgres`, and keeps `Recreate` and one replica for SQLite.

**Refused on Postgres in the first version.** `[policy] import_annotations = "narrowing"` (it keeps narrowed tools in process memory, so a forbid on `resource.destructive` would hold on one node only); `sqlite_path`, `durability`, `wal_checkpoint_seconds` and `allow_network_filesystem` (SQLite only, refused when set so nobody thinks they apply).

### 7. Security

- **Credentials.** `[store] url` holds no password. The password comes from `password_file` (preferred) or `password_env`, never inline, and the file is read again for every new connection, so a rotation is: write the new secret, both passwords valid in Postgres for a while, connections recycle within `max_connection_lifetime_seconds` (default 1800). Errors and logs never print the URL with a password.
- **TLS to Postgres.** Required, with the certificate chain and host name verified (what libpq calls `verify-full`). `sslmode` values that do not verify are refused. Plain TCP is refused except to a Unix socket or loopback. `ca_pem_path` adds private CAs. Client certificates (`client_cert_pem_path`, `client_key_pem_path`) are supported for Postgres `cert` authentication. Cloud IAM authentication (short-lived tokens as passwords) is a follow-up, and fits the same "password read per connection" seam.
- **Least-privilege roles**, created by a script the migration ships:
  - `attenuo_migrate` owns the schema and runs DDL. Used only by `attenuo store migrate` and `attenuo store import`.
  - `attenuo_runtime`: `SELECT, INSERT` on `audit` and `checkpoints`; `SELECT, INSERT` and `UPDATE (state, shipped_at)` on `audit_anchors`; `UPDATE` on `audit_head`; full DML on the lease-store tables. No `UPDATE`, `DELETE` or `TRUNCATE` on audit rows or checkpoints. Role settings: `lock_timeout`, `statement_timeout`, `idle_in_transaction_session_timeout`.
  - `attenuo_prune`: `DELETE` on `audit` and `checkpoints`, used by a separate small pool that exists only when retention is on.
- **Append-only at the database level.** Triggers, owned by `attenuo_migrate`: `BEFORE UPDATE` on `audit` and `checkpoints` raises; `BEFORE DELETE` raises unless the role is `attenuo_prune` and the row is at or below the newest anchor's `through_seq` (`seq <=` for audit, `<` for checkpoints, as `RETAINED_CHECKPOINT` keeps the one at the anchor); `BEFORE TRUNCATE` raises; the insert trigger of section 3 checks the chain. The runtime role cannot drop them (not the owner). The prune role can only delete what an anchor covers, but the anchor row is inserted by the runtime role and SQL cannot check its Ed25519 signature, so an attacker holding both roles can still prune. The separation still helps: a leak of the runtime role alone cannot delete history.
- **Against a DBA.** The triggers do not stop the owner or a superuser. What still holds: every signed and shipped checkpoint, and `cross_check` against the sink's copy, detect a rewrite of covered entries. Not detected: a rewrite of the unsigned tail before it is checkpointed, and any change to leases, approvals or counters, which are enforcement state, not evidence. The audit log still records what was decided, so a later reconcile check (revoked in the log, active in the table) is possible; it is a follow-up. The docs must say that the database, its owner and its superusers are inside the trust boundary, as the SQLite file and its host are today.
- **Multi-tenancy later.** Not designed. Room left: every object lives in one schema, `[store] schema` (default `attenuo`), with `search_path` pinned per connection, so schema-per-tenant stays possible, and nothing assumes global uniqueness across schemas. One chain per schema is then one chain per tenant.
- **Customer-held keys later.** Not designed. Room left: the hash covers the canonical plaintext record, so encryption at rest would be a storage wrapper around `record_json` and would lose the plaintext query columns, which is a real trade-off for its own ADR. Until then, encryption at rest is the database's or the cloud's.

### 8. Migration path for existing users

`attenuo store import --from <sqlite file> --to <postgres>`, run with the migration role, with the server stopped:

- Refuses a target that is not empty or not at the current schema version.
- Opens the SQLite file read-only, runs the signed verify (`verify_chain_signed`) with the JWKS or key files given, and refuses a log that does not verify.
- Copies every table in one Postgres transaction, rows as stored: `audit` byte for byte (`record_json` and every column), checkpoints, anchors, leases and the lease-store tables, replay markers, outbox, `budget_meta` keys, and sets `audit_head`. No entry is re-hashed or re-signed.
- After the commit, runs the signed verify against Postgres and compares the head, the checkpoint set and a digest of every table with the source (`TableDigest` from `compact.rs` already defines one per table). Any difference is a failure, and the report says which table.
- The DPoP liveness marker is copied as a one-time fence. Postgres nodes refuse every proof with `iat` at or below it, as a restarted SQLite server does today, so a proof the SQLite server accepted is not accepted again. Past it, the shared `dpop_proofs` table does that job and no fence is needed.

No downgrade. There is no Postgres to SQLite tool, and a Postgres database at a newer schema is not readable by an older binary past `compatible_from`. An operator who wants a way back keeps the SQLite file and the backups. The docs say so.

### 9. Out of scope, open questions and risks

Out of scope: multi-region or multi-primary Postgres; read replicas for anything; Redis or any second datastore; a shared proxy session table; config in the database; signing checkpoints after the commit (ADR-0035 follow-up 7); partitioning the audit table; cloud IAM database auth; multi-tenancy and customer-held keys (room left only); a reconcile check of enforcement tables against the log.

Open questions for the project owner, each with the default this ADR takes:

1. **New dependencies.** Accept the `postgres` crate (and `tokio-postgres`, `postgres-protocol` under it), with our own rustls connector and pool? Default: yes.
2. **Async replication.** Warn, or refuse to start, when the database looks asynchronously replicated? Default: warn, with the risk stated in the docs, because managed services report replication differently.
3. **DPoP proofs in Postgres.** One insert per proxied call with a bound token. Accept that cost for cross-node replay protection? Default: yes, no memory option on Postgres.
4. **Auto prune archives.** With several nodes, `archive_dir` must be shared storage. Require it to be unset on Postgres in the first version (manual prune with archive, or the sink, as the off-host copy)? Default: yes, refuse `archive_dir` with Postgres until an object-store archive exists.
5. **SPIFFE state file per pod.** Keep it per pod and require a current bootstrap bundle, or move it into the database now? Default: per pod.
6. **Clock skew bound.** 500 ms for `/readyz`, 5 times that to refuse start? Default: yes.

Risks:

- The head lock is one serialization point for the fleet. Measured in PR 10; the server-side function is the next step if needed.
- `SERIALIZABLE` retries under an unusual workload (many nodes hitting one run). Bounded retries, then fail closed; a metric counts them.
- Two code paths for every store method. Mitigated by the shared engine and one conformance suite that runs on both in CI.
- Operators running async replication without reading the docs. Mitigated by the start-up warning and the rollback detector.
- The trust boundary is larger in practice: a managed database has more people with superuser than a pod volume. Said in the docs.

### 10. The phased plan

Ten PRs, each mergeable on its own, the feature off until the last. The first four are refactors and seams with no behaviour change. Scope, files, tests, security focus and what can run in parallel: [plan, section 2](../design/postgres-ha-plan.md#2-phased-plan).

### Consequences

- Good, because SQLite users see no change: same code, same tests, same defaults.
- Good, because every verifier, export and shipped checkpoint stays byte for byte the same.
- Good, because Postgres removes the file-level lock between the lease store and the audit log, so a revocation no longer waits behind a checkpoint signature.
- Good, because every correctness guarantee of one node holds across nodes, and each one has a named mechanism and a test.
- Bad, because there are now two implementations of every store method to keep in step.
- Bad, because the fleet's audit append rate is bounded by one row lock, and a node cut off holding it stalls appends for up to 10 s.
- Bad, because the DPoP check adds a database write per proxied call on Postgres.
- Bad, because the database owner and superusers are inside the trust boundary, and enforcement tables are not tamper-evident.

### Confirmation

- The conformance suite runs against memory, SQLite and Postgres in CI, and the Postgres job fails if any Postgres case is skipped.
- Two-node tests against one Postgres: a revocation on node A refuses the next call on node B; a DPoP proof and a client assertion used on A are refused on B; one approval decided on A and on B at once has one winner; concurrent charges on A and B never exceed a limit; a soft limit over `context.usage` holds across nodes; concurrent appends on both give one gap-free chain that `audit verify` passes; a policy reload on A reaches B or takes B out of `/readyz`.
- Failure tests: a connection killed mid-append (no partial batch, the others continue within the timeout), a slow signer (appends wait at most the budget, a revocation is not delayed), the database unreachable (fail closed, `/readyz` 503), a rolled-back head (`audit_rollback_detected`), clock skew above the bound, an old binary on a newer schema.
- Import: a SQLite log with checkpoints, anchors and a prune imports and verifies, and a tampered source is refused.
- The append-only triggers refuse `UPDATE`, `DELETE` and `TRUNCATE` from the runtime role, and the prune role's `DELETE` above the anchor.

## Pros and Cons of the Options

### S1. `sqlx` with `Any`

- Good, because one query text for both.
- Bad, because it replaces about 12,800 lines of tuned `rusqlite` code in `src/sqlite/`, tests included (WAL, synced commits, the write gate, the reader connection) and puts the default backend at risk.
- Bad, because `Any` drops checked queries and hides the locking that differs per database.
- Bad, because it is async: every store call and the pipeline change.

### S2. A query builder or ORM

- Good, because some SQL is generated.
- Bad, because the hard parts are not the SQL text but the locking and conflict rules, which a builder does not unify.
- Bad, because a large new dependency.

### S3. Separate implementations, shared logic

- Good, because SQLite is untouched and each backend uses what its database is good at.
- Good, because the rules that matter (chaining, checkpoint, slack, budget plan) are one piece of code.
- Bad, because two SQL layers to review. The conformance suite is the answer.

### A1. Single logical writer with forwarding

- Good, because one process writes, like today.
- Bad, because an internal RPC on every decision, a leader election, and a deposed leader to fence.

### A2. Head row lock

- Good, because one chain, no format change, and the database is the only coordinator.
- Good, because the SQLite algorithm carries over step for step.
- Bad, because one serialization point, held across a signature at checkpoints.

### A3. Per-node chains

- Good, because appends never wait for another node.
- Bad, because every verifier, both SDKs and every format change, and order between nodes is lost.

### A4. `SERIALIZABLE` with retry for appends

- Good, because no explicit lock.
- Bad, because every concurrent append conflicts, retries pile up under load, and a retry can waste a signature.

### A5. A sequence for `seq`

- Good, because no lock to take a number.
- Bad, because gaps on rollback and out-of-order commits break the chain and every reader by seq.

### C1. Files and per-node reload only

- Good, because nothing new.
- Bad, because a reload reaches one node and nothing shows the divergence.

### C2. Files, fan-out through the database, report

- Good, because one admin action converges within a heartbeat, or the node that cannot follow leaves the pool.
- Bad, because a heartbeat poll and a small table.

### C3. Config in the database

- Good, because one source of truth.
- Bad, because secrets and policy move into the database, and every deployment's config management changes.

## More Information

Related: [multi-replica readiness](../design/multi-replica.md) (the inventory this builds on), [ADR-0006](0006-lease-based-in-flight-revocation.md) (leases), [ADR-0010](0010-run-limits.md) (run limits), [ADR-0014](0014-request-limits.md) (per-process limits), [ADR-0015](0015-audit-retention.md) (prune), [ADR-0035](0035-external-signer.md) (signing budget and slack), [Postgres and HA plan](../design/postgres-ha-plan.md).

### Facts used from memory, not verified

Network access to vendor documentation was not available when this was written. These are relied on and must be checked in PR 5 and PR 6:

1. Under READ COMMITTED, an `UPDATE ... WHERE state = 'pending'` that waited for another transaction's row lock re-evaluates its `WHERE` on the newest row version, so the second of two concurrent updates changes nothing.
2. A transaction's commit is visible to new snapshots before its row locks are released, so the next holder of the head lock sees the previous batch. (The design does not depend on this: reads are bounded by the head in the same snapshot.)
3. `SERIALIZABLE` in Postgres can abort with SQLSTATE `40001`, and the client must retry.
4. `pg_advisory_xact_lock` is released at the end of the transaction; a session-level `pg_try_advisory_lock` is released when the session ends, including when its connection dies.
5. `lock_timeout`, `statement_timeout` and `idle_in_transaction_session_timeout` can be set per role with `ALTER ROLE ... SET`, and the last one ends a session idle inside a transaction, releasing its locks.
6. LISTEN/NOTIFY delivers only to sessions listening at the time, at commit, and nothing is kept for a session that was disconnected.
7. `INSERT ... ON CONFLICT ... DO UPDATE ... WHERE` changes no row when the `WHERE` is false, and the unique index makes a concurrent insert of the same key wait for the first.
8. A sequence or identity column does not roll back, so aborted transactions leave gaps.
9. Unlogged tables are emptied after a crash and are not sent to standbys.
10. Postgres 11 and later have a built-in `sha256(bytea)` function.
11. With asynchronous replication a failover can lose commits the old primary acknowledged; `synchronous_commit = on` with `synchronous_standby_names` waits for a standby's flush.
12. libpq's `sslmode=require` encrypts but does not verify the server certificate; `verify-full` checks the chain and the host name.
13. Triggers do not stop a table owner or superuser, who can disable them; `session_replication_role = replica` skips ordinary triggers and needs superuser.
14. Column-level `GRANT UPDATE (col)` exists, and a `BEFORE TRUNCATE` statement trigger can refuse `TRUNCATE`.
15. `COUNT(*)` on a large table reads the table (no stored row count).
16. The synchronous `postgres` crate wraps `tokio-postgres` and drives each connection on a runtime of its own, so it can be called from tokio's blocking pool.
17. `sqlx`'s `Any` driver does not support its compile-time checked queries.
18. GitHub Actions can run `postgres` as a service container on Linux runners, with a health check, reachable from the job on a mapped port.
