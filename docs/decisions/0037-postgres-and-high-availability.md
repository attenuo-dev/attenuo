---
status: proposed
date: 2026-11-30
decision-makers: []
consulted: []
informed: []
---

# ADR-0037. Postgres and high availability: a second store behind the existing traits, one active node fenced by a database epoch with hot standbys, checkpoints signed after the commit, replication attested; active-active later

## Context and Problem Statement

attenuo runs as one process on one SQLite file. The Helm chart pins `replicas: 1` with `strategy: Recreate` (`deploy/helm/attenuo/templates/deployment.yaml`), and a second server on the same file stops at start-up on the single-writer fence (`crates/attenuo-audit/src/sqlite/fence.rs`). The [deploy guide](../guides/deploying.md#what-v0-is-and-is-not) says not to run a second replica against the file or a copy of it.

Enterprises ask for a managed database they already back up, monitor and patch, and for failover without a person. This ADR decides how attenuo gets a Postgres backend and how it fails over, without weakening any guarantee one node on SQLite gives today, and without making SQLite a second-class path.

The first draft proposed active-active; its review found the blockers listed in [Later: active-active](#16-later-active-active). So the first version is **active-passive**: one active node, hot standbys on the same Postgres, leadership arbitrated and fenced by the database, unattended failover in seconds. Active-active is a later ADR, informed by the measurements of this one.

The [multi-replica readiness note](../design/multi-replica.md) lists what is per process. The full inventory, the per-method isolation table and the PR plan are in the [Postgres and HA plan](../design/postgres-ha-plan.md).

### What the code does today

Read from `main` at 190762a8:

- **The database layer is `rusqlite` 0.43**, the only database crate in the workspace (`Cargo.toml`). Every store call is synchronous and runs on tokio's blocking pool (`AppState::blocking`, `crates/attenuo-server/src/state.rs`).
- **The traits exist for most of the store**: `AuditSink` (`crates/attenuo-audit/src/log.rs`), `LeaseStore` as five traits (`store.rs`), `ReplayStore` (`replay.rs`), each with a memory implementation. But `AppState` holds `Arc<SqliteAudit>` and `Arc<SqliteLeaseStore>`, and the server calls many inherent SQLite methods. The two type names appear on 66 lines of the `src` directories of `attenuo-server` and `attenuo-cli`, and on 88 with tests and benches.
- **Serialization comes from SQLite's file lock.** Every write is `BEGIN IMMEDIATE`, and the `WriteGate` (`sqlite/connection.rs`) serializes one file's connections in one process. So read-then-write code is correct without row locks: `create_approval` (`sqlite/leases.rs`), `charge_in` (`sqlite/budgets.rs`), and `use_all_once` (`sqlite/replay.rs`), which inserts each key, deletes a batch of expired markers and counts the table, in one transaction.
- **The append signs inside the write transaction.** `Inner::commit_tx` (`sqlite/log.rs`) chains up to `MAX_BATCH` (256) records and signs at most one checkpoint inside the transaction within `SIGNING_BUDGET` (2500 ms, ADR-0035). A batch the signer refuses is retried one record at a time, so slack records still get through. The timer's `checkpoint_if_new` (`sqlite/log.rs` line 1600) and `GET /admin/audit/checkpoint` sign the head in their own transaction, with `at` set to now; a prune signs up to three times in its transaction (`sqlite/retention.rs`).
- **Some state is in process memory**: the run and user lock stripes (`Pipeline::run_guard`, `authz/pipeline.rs`), held from reading the figures through the charge and dropped before the append (line 723); the DPoP proof `jti` cache (`ProofReplayCache`, `dpop.rs`); the lease-prune sweep state (`LeasePruneState`, `lease.rs`); annotation narrowing.
- **Derived keys follow the start-up key.** The DPoP nonce key and the subject digest key are derived once at start (`state.rs` lines 270 to 284) and do not follow a keys reload (`issuer_keys.rs` lines 21 to 25).
- **`/readyz` is a probe.** It reads the head and a lease and reports a failing append, and answers 503 while the DPoP restart fence holds (`routes/ops.rs` lines 45 to 80, `dpop.rs` "Restart fence"). It does not stop the node from serving.
- **Some answers need only a read.** The proxy forwards `initialize`, `ping`, the list methods, `resources/unsubscribe`, `logging/setLevel`, every `notifications/*` and client responses after a lease check and no write (`PASSTHROUGH_METHODS`, `attenuo-proxy/src/jsonrpc.rs` lines 42 to 57; `proxy.rs`; `auth.rs`). So do the `GET` and `DELETE` session requests, the SSE listen stream and its re-checks (`proxy.rs`). `GET /approvals/{id}` signs an approval token with no write (`routes/approvals.rs`). JWKS, discovery and the admin reads, audit export included, write nothing.
- **A grant is stored, then recorded.** `decide` commits the grant, then appends `approval_grant`, and deletes the approval when the append fails (`routes/approvals.rs` lines 33 to 36).
- **Record kinds are a closed enum** (`RecordKind`, `attenuo-core/src/decision.rs`). A record names an earlier one through `decision_id`.
- **Old binaries cannot read new record formats.** `entry_from_row` refuses a row that does not decode and re-encode to the same bytes (`sqlite/log.rs` lines 99 to 109 and 166 to 172), and `/readyz` decodes the head.
- **Lease checks are read-through.** Every decision calls `check_all`; open streams re-check every `[proxy] stream_recheck_seconds` (`ProxySection`, `crates/attenuo-server/src/config.rs`; default 2 s from `DEFAULT_STREAM_RECHECK`, `crates/attenuo-proxy/src/config.rs`).
- **Defensive admin actions take effect before their record; the others are record first** (ADR-0035). The checkpoint slack is fixed to the tools in `SLACK_TOOLS` (`sqlite/log.rs` lines 336 to 341).

## Decision Drivers

- No guarantee of today's single node may get weaker on either backend.
- SQLite stays the default, needs nothing else, and keeps its tests.
- One behaviour suite for both backends, which reduces drift between them.
- The chain, export and shipped checkpoint formats stay as they are, with one stated addition (the fork acknowledgement, section 8).
- Failover is unattended, fenced, and its time is stated with every wait in it.
- The database is part of the trust boundary, as the SQLite file is today. Say exactly where.

## Considered Options

Topology: T1 active-active; **T2 one active node fenced by a database epoch, hot standbys**; T3 an external HA manager decides who is active.

Storage abstraction: S1 `sqlx` with `Any`; S2 a query builder or ORM; **S3 separate implementations behind the traits, the non-SQL rules shared as one engine**.

Postgres isolation: I1 `SERIALIZABLE` everywhere; **I2 READ COMMITTED with explicit row locks and conditional updates, per method**.

Checkpoint signing: K1 inside the append transaction; **K2 after the commit, outside every lock, on both backends**.

Replication safety: R1 a warning; **R2 an explicit attestation in config, refused when absent, checked while running**.

## Decision Outcome

T2, S3, I2, K2 and R2. Off by default: `[store] backend = "sqlite"` stays the default. Postgres becomes selectable in PR 11 and ships marked experimental for one release.

### 1. Inventory

The full table is in the plan ([inventory](../design/postgres-ha-plan.md#1-inventory)):

- **In the database, durable across failover**: the chain, checkpoints, anchors, leases and revocations, approvals, counters and charges, windows, credential markers, the outbox, the DPoP liveness marker, the lease-prune sweep state (moved there), the epoch and lease rows, pending records, schema and record-format versions, checkpoint deliveries.
- **On the active node only, rebuilt at takeover**: run and user lock stripes, the DPoP `jti` cache (covered by the restart fence), rate limits, the proxy session table and what hangs off it, annotation narrowing, caches, the writer, sink and notifier queues.
- **On every node, the same files**: config, policy, operators, agents, keys, TLS, CRLs, SPIFFE bootstrap bundles.

### 2. Leader fencing

**Decision: T2.** N nodes run the same image and config against one Postgres. One leads and serves; the others are hot standbys (started, files loaded and checked, connections open, nothing served).

**Two rows, so that renewal never waits for writers:**

- `cluster_epoch (id = 1, epoch BIGINT, node_id)`. Only a takeover updates it. Every write takes it `FOR SHARE`; every enforcement read tests it.
- `cluster_lease (id = 1, node_id, epoch, lease_until TIMESTAMPTZ)`. The leader renews it; nothing else locks it. Times are the database's.

**The rules, in order:**

1. **Renew.** Every second, on a dedicated connection outside the pool: `UPDATE cluster_lease SET lease_until = now() + $ttl WHERE id = 1 AND node_id = $me AND epoch = $epoch`. TTL `[store] leader_ttl_seconds`, default 5. A renewal whose `COMMIT` returns the not-replicated warning (section 7) counts as not renewed.
2. **Take over.** A standby, on its dedicated connection, when `lease_until < now()`: in one transaction, update `cluster_lease` to itself with `epoch + 1`, then `UPDATE cluster_epoch SET epoch = epoch + 1, node_id = $me`. The second statement waits for every write that holds the share lock, so a write of the old epoch commits before the takeover or fails after it.
3. **Fence every write.** The first statement of every write transaction is `SELECT 1 FROM cluster_epoch WHERE id = 1 AND epoch = $mine FOR SHARE`. No row: `fenced`, rollback. A deposed leader cannot write.
4. **Fence every enforcement read.** `check_all`, `check_active`, the stream re-check, the re-check after the append (section 11), approval-token signing and the admin reads each run as one statement that also requires `cluster_epoch.epoch = $mine` (an `EXISTS` in the same query). No row: `503 not_leader`. So every forward is preceded by a read that confirms the epoch. What is left is the gap from that read to the bytes on the wire: the return from the blocking pool, credential injection, the upstream connect and send. A process paused in that gap (a VM pause can stop `CLOCK_MONOTONIC` too) can still forward once after it resumes. JWKS and discovery serve public data and are not fenced.
5. **Fence itself.** The leader measures its lease on its monotonic clock from the moment it sent the last renewal that succeeded. With less than 1 s of the TTL left, it refuses every request but `/healthz` and the probes (`503 not_leader`), ends its streams and stops its jobs. This is a second line, not the fence: rules 3 and 4 are.
6. **Resume or step down.** A leader that fenced itself and then renews successfully (the lease row still names it and its epoch) resumes with the same epoch: no other leader existed. If the row names another node, it becomes a standby and loads its files again.

An advisory lock was considered for the epoch. It is held by one session, and the pool's other connections cannot test it inside their own transactions. The rows work from any connection.

**Probes and routing.** `/readyz` keeps meaning "healthy": true on a healthy standby too, so rollouts and PodDisruptionBudgets work. A new `/leaderz` answers 200 only on the leader. Load balancers route on `/leaderz`; in Kubernetes the leader sets the label `attenuo.dev/role=leader` on its own pod (an opt-in Role that can patch only that), and the Service selects it. A request that reaches a standby or a fenced node gets `503 not_leader`.

**Takeover steps:**

1. Win the epoch (rule 2).
2. Load config from files, as the reload routes do, and compare its digests with the ones the old leader last published.
3. Check the schema and record-format gates (section 9) and the rollback checks (section 7). Failing any, step down and stay unready.
4. Append the promotion record: kind `admin`, tool `cluster.promote`, with the epoch, both nodes, the replication attestation and the digests that differ. It is written first, before the node serves. It may use the checkpoint slack only when no digest differs (the node then enforces exactly what the old leader did); with drift it is record first like a widening reload, and the node does not serve until it is written. `cluster.promote` joins `SLACK_TOOLS` (an amendment to ADR-0035).
5. Read the DPoP liveness marker `B` and start the heartbeat. The restart fence applies unchanged: every proof with `iat <= B` is refused, and the empty cache can accept no proof the old leader accepted.
6. Start the jobs: the signer (which first derives what is owed, section 6), the drain of pending records (section 5), the timer, the sink (re-ships the newest undelivered checkpoint), notifier recovery, lease maintenance, auto prune.
7. Answer `/leaderz` 200 and set the label.

If the signer is down, the tail is at the bound, the slack is spent and the leader crashes, the successor cannot write its promotion record and does not serve: there is no leader until the signer answers or an operator acts. An unrecorded leader is the worse outcome, so that is the choice.

**What the takeover means for the rest:**

- **Credential markers** are rows and stay used.
- **Nonce keys** follow each process's start-up key. A standby started after a keys reload on the leader may have another one: each client then gets one `401 use_dpop_nonce` and retries, and subject digests in logs change at the failover.
- **Streams** on the old leader end at its self-fence, or at its next re-check, which fails on the epoch. Clients reconnect and open a new MCP session.
- **The lease-prune sweep state** is in `lease_prune_runs`; the new leader finishes a run the old one was deleting, and `register` and `renew` refuse to revive it.
- **The write gate, run lock and writer queue** start empty: everything that held them committed or rolled back.

**Timeouts and the failover time.** Values, all configurable, with these defaults: renewal every 1 s; TTL 5 s; self-fence margin 1 s; per transaction `lock_timeout` 5 s, `statement_timeout` 5 s, `idle_in_transaction_session_timeout` 5 s, and `transaction_timeout` 10 s where the server has it; client I/O deadline 10 s per call (the append timeout); TCP keepalive idle 2 s, interval 1 s, count 3; `TCP_USER_TIMEOUT` 5 s. The longest wait a takeover can meet is a blackholed old leader holding a share lock mid-transaction: up to 10 s (`transaction_timeout`; without it, the smaller of the idle timeout and the server noticing the dead socket, which is not bounded by attenuo).

So: the lease runs out 5 to 6 s after the old leader's last renewal; the takeover's epoch update waits 0 s normally and up to 10 s in that worst case; then the DPoP fence holds `/leaderz` back until the clock passes `B`, which is up to 20 s after the old leader's last marker write, so about 15 to 21 s after its last renewal. Expect **15 to 21 s plus lock waits plus the load balancer's probe period**. The fence is kept on purpose: during it every DPoP proof made now is refused anyway (`iat <= B`), so serving earlier would only serve bearer tokens. Shortening `B`'s lead on Postgres is a follow-up. Everything is refused during failover.

T3 is allowed as a deployment aid, but the epoch stays the authority: an external manager cannot stop a deposed leader's in-flight transactions.

### 3. Storage abstraction

**Decision: S3.** Keep `rusqlite` for SQLite. Add a Postgres implementation of the same traits in `attenuo-audit` (module `postgres`, cargo feature `postgres`).

- **Traits first.** PR 1 moves the inherent methods the server uses into traits (`AuditLog`, `AuditRetention`, `NoticeOutbox`, `NodeMarker`), and `AppState` holds trait objects.
- **Shared engine.** The append, checkpoint and prune algorithms move into a backend-neutral engine over small transaction traits (PR 2).
- **Client.** The synchronous `postgres` crate over `tokio-postgres`, a bounded pool in the crate, a TLS connector over the workspace's `rustls`. No trait becomes `async`.
- **Migrations.** One list per backend, same numbers and descriptions for the same change, checked by a test. Postgres migrations run only from `attenuo store migrate`.
- **Tests.** One conformance suite, generic over a backend factory, on memory, SQLite and Postgres (case list in the plan, PR 3). CI runs Postgres as a GitHub Actions service container and fails if a Postgres case is skipped; locally they skip with a hint (`just test-postgres`).

Rejected: S1, because `sqlx` would replace 12,685 lines of tuned SQLite code in `src/sqlite/` (tests included), its `Any` driver hides the locking that differs, and it is async. S2, because the hard part is locks and conflicts.

### 4. Isolation on Postgres

**Decision: I2.** READ COMMITTED everywhere, with an explicit lock or one conditional statement for every read-then-write, published per method in the plan ([isolation](../design/postgres-ha-plan.md#2-isolation-per-method)):

- **Counters** (`calls`, `sum`, windows): `INSERT ... ON CONFLICT DO NOTHING` so the row exists, then `UPDATE ... SET used = used + $n WHERE <key> AND used + $n <= $max RETURNING used`. No row returned is "exhausted" and rolls back the whole charge.
- **`distinct` limits**: counter rows `FOR UPDATE` in a fixed key order (lease, cap, kind, arg, value) before the plan.
- **Refunds**: `UPDATE budget_charges ... WHERE decision_id = $1 AND refunded_at IS NULL RETURNING`, then counters in the same order.
- **Approvals**: `decide`, `take` and `take_by_id` are `UPDATE ... WHERE state = ...`; `create_approval` first takes the run's root lease row `FOR UPDATE`.
- **Leases**: `register` takes the root lease of its run `FOR UPDATE` and checks the parent and `lease_prune_runs`; `revoke` takes the same root lock, then revokes the subtree in a second statement, so a register racing a revoke of its parent or grandparent is ordered.
- **Replay markers**: one statement over all keys in sorted order, `INSERT ... SELECT unnest(...) ORDER BY 1 ON CONFLICT (key) DO UPDATE ... WHERE expired RETURNING key`; fewer rows than keys is a replay. Capacity is approximate: the leader's maintenance pass counts and deletes expired markers (`FOR UPDATE SKIP LOCKED`).
- **Retries**: `40P01` and `40001`, up to 3 with jitter, where the method is safe to retry; then `503 store_conflict`.

Rejected: I1, because it aborts under unrelated predicate conflicts and needs retries everywhere, and with one active node buys nothing the row locks do not.

### 5. The audit log

**The append**, per batch, with today's group commit:

1. Fence (section 2, rule 3).
2. `SELECT seq, entry_hash FROM audit_head FOR UPDATE`, and the newest checkpoint seq.
3. Drain pending records (below), then take from the batch as many records as fit under the bound (section 6). Commit that prefix; carry the rest.
4. Chain in Rust with `entry_hash_from_json`; one multi-row `INSERT`; move `audit_head`.
5. Commit. Tell the signer the head moved; answer the callers of the committed prefix.

**Readers**: every range read is bounded by `audit_head.seq` read in the same snapshot (one `REPEATABLE READ` transaction per page). Verify checks `max(seq) = audit_head.seq`. Export cursors advance by compare-and-set. `len` is `head.seq - first retained seq + 1`.

**Pending records** (decided: on Postgres in v1). A pending record is a decision record that is durable but not yet in the chain.

1. **What goes there.** A revocation, a refund and an approval grant write their effect and their record into `audit_pending (id, record_id, record_json, slack BOOLEAN, created_at)` in one transaction.
2. **Which may be applied at the bound.** A revocation is defensive and always applies. A refund and a grant widen what an agent may do, so their transaction first reads `audit_head` and the newest checkpoint; at the bound they are refused (`admin_action_not_audited` for a refund, `approval_not_recorded` for a grant) and change nothing. So ADR-0035 follow-up 5 ("a refund is not applied when its record cannot be written") holds on Postgres, and a grant cannot exist without a durable record.
3. **Draining.** The append moves pending rows into the chain before the batch. Ids are taken before commit, so id order is not commit order; the drain takes the rows its snapshot sees, in id order, and the chain order is the drain order (each record carries its own `at`). At the bound, slack-eligible rows pass rows that are not.
4. **Liveness.** A revocation, refund or grant wakes the writer. The writer also drains on a 1 s timer while rows exist, and a takeover drains first.
5. **Protection.** A delete trigger lets a pending row go only when its `record_id` is in `audit`. Pending rows are outside the chain and outside the tamper bound of section 6: the owner can remove them.
6. **The answer.** An admin revocation waits for the drain up to the append timeout and answers `audit_id`, or `"audit_pending": true`.

SQLite keeps today's flow: its lease store and log write through separate connections.

**Throughput**, estimate: two round trips and a commit per batch, about 2 to 4 ms on a LAN with a synchronous standby. For scale, one SQLite node at `durability = "normal"` did 1,252 calls a second at one client and 6,254 at 32, one hop ([performance notes](../design/performance.md#after-the-policy-stage-and-wal-work)). PR 10 measures Postgres.

### 6. Checkpoints signed after the commit (amends ADR-0035)

**Decision: K2, on both backends.** A boundary checkpoint signs `(seq, entry_hash, at)` of a committed entry, `at` being that entry's time, which never changes. Signed after the commit it is the same bytes it would be inside. Checkpoints of the head made by the timer, by `GET /admin/audit/checkpoint` or by a prune carry the time they are made, as today.

**The signer.** One thread on the active node.

1. It derives what is owed from the store, never from an event: the newest checkpoint, the head, and `checkpoint_owed`. It does so at start, at takeover, every second while something is owed, when the head moves, and when an append is refused at the bound.
2. It signs within `SIGNING_BUDGET` and inserts with `INSERT ... ON CONFLICT (seq) DO NOTHING RETURNING` (SQLite: `INSERT OR IGNORE`). When the row already exists (another caller won), it reads the stored row, checks its `head_hash`, and uses that row.
3. The insert commits synced (SQLite `synchronous=FULL`, SR-50), and only then goes to the `on_created` hook and the sink.
4. While anything is owed it keeps probing through ADR-0035's fail-fast window: it is the one probe let through. When the signer answers again, the head is checkpointed at once, as ADR-0035 promises.
5. The timer (`checkpoint_if_new`) and `GET /admin/audit/checkpoint` ask the signer for a checkpoint of the head and wait for it; neither signs in its own transaction any more.

**The bound, under the head lock:**

1. Count `head - newest checkpoint seq`. Note: ADR-0035 counts its bound from the missed multiple of `every`; this one counts from the newest checkpoint.
2. Ordinary records are taken until that count reaches `every + allowance`, with `allowance = min(64, every)`. The prefix commits; the rest of the batch waits for the signer up to `SIGNING_BUDGET` and is retried; then it fails `audit_error`. During the fail-fast window it fails at once.
3. Slack-eligible records may go a further `min(64, every)`. A batch refused at the bound is retried one record at a time, as today, so its slack records get through. Only an outcome-unknown batch (section 10) is never split.

**Prune.** A prune needs three signatures. None is made inside a transaction. The writer thread runs it, and takes no batches while it does.

1. Sign the checkpoint of the current head `H` and insert it.
2. Build the prune record. It will be entry `H + 1`, so its hash is known. Sign the anchor over it.
3. Open the transaction. The head is still `H`, since the writer took nothing meanwhile. Append the record and insert the anchor. Pending records are not drained in this transaction.
4. The checkpoint of entry `H + 1` is signed afterwards, like any other.

Appends wait in the writer's queue for at most two signatures, bounded by `2 x SIGNING_BUDGET`.

**What changes in ADR-0035:**

| ADR-0035 | Now |
|---|---|
| A checkpoint is signed inside the append transaction, under the write lock | Signed after the commit, under no lock; boundary checkpoints are the same bytes |
| `SIGNING_BUDGET`: 2500 ms per write transaction | 2500 ms per signature, and the longest an append waits for the signer |
| One signature per append batch at most | None |
| A batch that reaches a boundary it cannot sign fails whole, then is retried record by record | The prefix under the bound commits; the rest waits, then is retried record by record |
| The next append after a gap checkpoints the head | The signer checkpoints the head as soon as the signer answers, whether or not anything is appended |
| Bound: fewer than `every + min(64, every)` entries past the missed multiple | Fewer than `every + 2 x min(64, every)` entries past the newest checkpoint; ordinary records stop at `every + min(64, every)` |
| `SLACK_TOOLS`: revoke, keys, operators, agents reloads | Plus `cluster.promote`, only when no digest differs |
| A slow signer holds the SQLite write lock | No lock is held during a signature; a revocation may still wait for its record |

**The new tamper bound.** Whoever can write the store can rewrite or drop, undetectably, the entries not covered by a checkpoint that reached the sink: at most `every + 2 x min(64, every) - 1` unsigned entries (1,127 at `every = 1000`, against ADR-0035's 1,063), plus the entries of checkpoints signed but not delivered. The sink's queue is not a bound: `max_lag_seconds` only marks it degraded, and a full queue drops its oldest checkpoint (`[audit.sink]`, `config.rs`). Pending records are outside the bound.

For SQLite users this is a behaviour change (PR 4a).

### 7. Replication, Postgres failover and rollback

**Replication is attested (R2).** `[store] replication` is required with Postgres; no value, no start (the `allow_network_filesystem` precedent):

- `"synchronous"`: `synchronous_commit` must be `on` or `remote_apply` and `synchronous_standby_names` non-empty. Checked at start, after every reconnect, and on every renewal tick. A change while running makes the leader step down, unready, and the change is logged; it comes back only when the setting is restored. The docs require the HA manager's strict mode, which does not empty the setting when the standby fails.
- `"storage"`: the operator attests that the service replicates below Postgres and loses no acknowledged commit. Not checkable; logged at every start.
- `"async_accepted"`: the operator accepts that a failover can lose acknowledged commits, revocations included. Logged as a warning at every start.
- `synchronous_commit = off` is refused in every mode.

The value is in every promotion record. A `COMMIT` that returns Postgres's warning that the wait for the standby was cancelled ("committed locally, but might not have been replicated") is outcome-unknown (section 10).

**Connections**: multi-host URLs with read-write targeting. The docs require an HA manager that fences the old primary. Postgres standbys are never read.

**Rollback detection.**

1. **The reference.** A record of the chain kept outside the database: the newest checkpoint the sink acknowledged, read back from it (S3 needs list and get rights on the prefix; a webhook sink needs `reference_url`), and each configured export cursor. With Postgres, `[audit.sink] kind = "file"` is refused: its path is local to a pod that may be gone.
2. **When a reference is required.** With `"async_accepted"`, no start without a readable reference. With the other modes, a reference is required unless `[store] rollback_reference = "none_attested"` is set; that opt-out is recorded in every promotion record. With no `[audit.sink]` there is no reference, so the same rule applies.
3. **The checks**, at start, at takeover and after every reconnect: the head is at or above the reference seq, the entry there has the reference hash, the checkpoint row matches. A reference that cannot be read while `checkpoint_deliveries` says something was delivered refuses. A changed Postgres timeline triggers the full check.
4. **The cheap check.** Each node keeps the last committed head `(seq, hash)` it saw, and after every reconnect checks that the row still exists with that hash.
5. **On failure** the node refuses to append (`audit_rollback_detected`), steps down and stays unready.
6. **What it does not catch.** A rollback inside the tail that never reached the sink, on a node that had not seen it. Only synchronous replication prevents that.

**Recovery runbook** (outline; full text in PR 11):

1. Stop every node. Keep the database as it is.
2. Find the fork: `attenuo audit verify` against the sink's checkpoints names the last good seq.
3. Decide: continue from the database's chain, or restore a backup taken before the fork.
4. To continue, append a **fork acknowledgement**: kind `admin`, tool `audit.fork_ack`, naming the lost range and the shipped checkpoint it contradicts. Verifiers must learn to accept it as a declared break; this is the one format addition of this ADR (PR 8).
5. Re-apply revocations acknowledged in the lost window (operators' logs, `lease.revoked` notices, OTel spans), or revoke every lease issued before the fork by selector.
6. Start one node; it must pass `audit verify` against the sink before it leads.

### 8. Security

- **Credentials.** No password in the URL (refused). The password comes from `password_file` or `password_env`, read for each new connection.
- **Rotation.** Postgres keeps one password per role. The runtime login is two roles, `attenuo_runtime_a` and `attenuo_runtime_b`, members of the `NOLOGIN` group `attenuo_runtime` that holds the grants. Switch the config to the idle one, let connections recycle (`max_connection_lifetime_seconds`, default 1800), change the other's password. On a leak: `ALTER ROLE ... NOLOGIN` and `pg_terminate_backend` for its sessions.
- **TLS to Postgres.** Required, chain and host name verified; weaker modes refused; plain TCP only to a Unix socket or loopback; client certificates supported. Cloud IAM auth is a follow-up.
- **Grants**, to group roles, tested by membership (`pg_has_role(..., 'MEMBER')`):
  - `attenuo_migrate` owns the schema; used only by `attenuo store migrate`, `import` and `activate-format`.
  - `attenuo_runtime`: `SELECT, INSERT` on `audit`, `checkpoints`, `audit_anchors`; `UPDATE (state, shipped_at)` on `audit_anchors`; `UPDATE` on `audit_head`; `SELECT, INSERT, DELETE` on `audit_pending`; `SELECT, INSERT, UPDATE` on `audit_meta`, `cluster_lease`, `cluster_nodes`, `checkpoint_deliveries`; `SELECT` and `UPDATE` on `cluster_epoch`; DML on the lease-store tables. `TEMP` on the database and `CREATE` on the schema revoked.
  - `attenuo_prune`: `DELETE` on `audit` and `checkpoints`.
- **Triggers**, owned by `attenuo_migrate`, functions schema-qualified with `SET search_path = pg_catalog, attenuo`:
  1. `BEFORE UPDATE` on `audit` and `checkpoints` raises; `BEFORE TRUNCATE` raises.
  2. `BEFORE DELETE` raises unless the role is a member of `attenuo_prune` and the row is at or below the newest anchor's `through_seq` (below it for checkpoints).
  3. A row trigger on `audit` insert checks the link: `prev_hash` equals the `entry_hash` of the row at `seq - 1` (an earlier row of the same statement counts), or, when that row was pruned, the newest anchor's `through_hash` at `through_seq + 1`, or the head row, or the genesis hash at seq 1; and `entry_hash` equals `sha256` of the framing `entry_hash_from_json` hashes. A property test checks Rust and SQL agree.
  4. A deferred constraint trigger checks at commit that `audit_head` names the largest `seq` and its hash, and only grows.
  5. The `audit_pending` delete trigger of section 5.
- **Start-up privilege check.** Refuse to start when the role is a superuser, owns the tables, has `BYPASSRLS`, can create objects, or can `SET session_replication_role`.
- **What the role split buys.** Runtime and prune credentials sit in one pod. The split protects only against a leak of the runtime credential alone. Whoever holds both, or the pod, can prune what any anchor row covers.
- **Against a DBA or superuser.** Triggers do not stop them. Signed checkpoints that reached the sink, and `cross_check`, still detect changes to what they cover. Not detected: the unsigned tail, pending records, and enforcement state (leases, approvals, counters, markers). The docs say the database, its owner and its superusers are inside the trust boundary.
- **Statement logging** with parameters would copy records into the Postgres log; the docs say to keep it off for attenuo's roles.
- **Multi-tenancy, customer-held keys**: not designed; room left (one configurable schema; the hash covers the canonical plaintext).

### 9. Timeouts, pooling, versions

- **Timeouts**: the values of section 2. Every query and commit has a client I/O deadline; a call past it drops the connection. `SET LOCAL` timeouts per transaction are checked at start to take effect. `idle_in_transaction_session_timeout` bounds only idle time, so `transaction_timeout` is used where the server has it.
- **Pooling**: direct connections or a session-mode pooler only, detected at start (the backend pid changes between two transactions on one connection) and refused.
- **Schema versions**: `schema_migrations (version, compatible_from, ...)`, expand then contract, and the gate: a binary at `s` runs on `d` if `d == s`, or `d > s` and `compatible_from <= s`. The server never migrates on Postgres. SQLite keeps `SchemaTooNew`.
- **Record formats**: a one-way door. `audit_meta.min_reader_version` is raised in the same transaction as the first record of a new format, which is written only after `attenuo store activate-format`. A node below it refuses to start and to lead. Upgrade standbys first, fail over to one, upgrade the old leader, then activate. CI tests it with a synthetic old reader (a build that refuses the new field), since no earlier release has a Postgres backend.

### 10. Outcome-unknown commits

A commit whose result the node does not know (connection broken during `COMMIT`, a client deadline, the replication warning) is maybe committed, on both backends:

1. It covers the whole batch. The batch is never split or retried record by record.
2. The writer looks up the batch's first record id. Found: committed. Absent: it may be retried. No answer: every caller is denied, nothing retried.
3. No refund and no `give_back` unless the record is confirmed absent.
4. The caller is denied (`audit_error`) whatever the outcome.

For SQLite users this is a behaviour change (PR 4b): today a failed commit refunds and gives back at once.

Note of 2026-11-30, as built in PR 4b (the rule is unchanged; this says what it means in the code):

- The rule lives in the chain engine, so every store has it: a store's commit answers `CommitFailure::Uncertain` for a failure of the commit itself, after it looked up the first record id, and `chain_engine::settle_commit` reads the lookup. Every error before the commit (statements, constraints, the latch check, the `BEGIN`) rolls back and is "not committed". The SQLite classification table is in [the server design](../design/server.md#commits-with-an-unknown-outcome).
- Rule 2, "Absent: it may be retried": a batch confirmed absent is not retried by the store. Its records fail as an ordinary error (refund and give-back), and the caller may send the request again. Nothing after an uncertain commit in the same batch is tried either.
- Rule 4: a batch found committed is not answered as a success; its callers get `AuditError::OutcomeUnknown { found: true }` and are denied. A batch whose first row is the one it wrote is handed over to the checkpoint signer like any commit (section 6), so the latch still covers its rows.
- A writer thread that stops after it took a record gives the same answer (`found: false`).
- Rule 2, what "absent" takes: a lookup that finds no row shows the batch absent only when the store's transaction was still open right after the failed commit and the store then rolled it back (SQLite leaves it open on `SQLITE_BUSY`, which a `COMMIT` meets in rollback-journal mode only: in WAL mode under `BEGIN IMMEDIATE` it takes no lock, so on the default setup every commit failure is unknown). When the database ended the transaction itself (on SQLite an I/O error, a full disk, out of memory, corruption), no row is not proof: in WAL mode the frames are written before the sync that failed, and the next WAL recovery can replay them. Such a batch is unknown (`found: false`): the charge and the approval are kept until an operator reconciles. `chain_engine::settle_commit` takes this as a `left_open` flag, so every store answers the same way.

### 11. Revocation: where a revoked lease is still honoured

- **Decisions in flight.** A decision whose lease check ran before the revocation committed can reach its append. **Decided: an allowed call checks its leases again after its append commits**, before it is forwarded, in the fenced read of section 2. A revoked lease then stops it, and a second record is appended: kind `decision`, decision `deny`, reason `lease_revoked`, `decision_id` naming the allow. If that append fails, it is logged and counted (`lease_recheck_unrecorded_total`). So an allow record means "decided"; "forwarded" means an allow with no such follow-up. The charge is not refunded and the approval not given back (the safe side). The re-check narrows the window; it does not close it: the gap of section 2, rule 4 remains. Both backends (PR 4c).
- **As built (2026-11-30, PR 4c).** The re-check uses the first check's rules, so an expired, unknown or unreadable lease stops the call too, with that reason on the follow-up. A JSON-RPC batch is forwarded in one request: it is re-checked once more just before the forward when a message came after an allowed call, and if the chain is not live nothing of it is forwarded (each allowed call stopped and recorded, each other request refused). An AuthZEN batch re-checks each allowed entry that has a later one before it answers. Details in the plan's PR 4c status.
- **Unary upstream calls already forwarded** run to completion, at most `[proxy] upstream_response_timeout_seconds`.
- **Open streams** end at the next re-check, at most `[proxy] stream_recheck_seconds` (2 s).
- **External PEPs** enforce the answer they got and may cache it.
- **Clock skew**: expiry is checked with the active node's clock; above `[store] max_clock_skew_ms` (default 500) against `clock_timestamp()` it is unready, and refused at start at 5 times that.
- **Database failover** loses no acknowledged revocation with `"synchronous"` or a truthful `"storage"`; with `"async_accepted"` it can.

### 12. Migration path for existing users

`attenuo store import --from <sqlite file>`, with the migration role and the server stopped:

1. Check: the target is empty and current. Print row counts, bytes and a time estimate (`--dry-run` measures a sample).
2. Verify the source with `verify_chain_signed`; refuse one that fails.
3. Copy, in one transaction, in this order:
   1. anchors;
   2. `audit`, in seq order, so the chain trigger finds the newest anchor for the first retained row of a pruned log;
   3. checkpoints;
   4. the lease-store tables, markers, outbox, `budget_meta`;
   5. the DPoP liveness marker, so the restart fence covers the switch;
   6. `audit_head`, checked by the deferred trigger at commit.
4. Rows are copied as stored: nothing re-hashed or re-signed. Times and JSON stay text, so the bytes match. BLOBs become `bytea`. A value Postgres cannot hold (a NUL byte, invalid UTF-8) fails with its table and key; canonical JSON escapes NUL, so a healthy log has none.
5. Compare with a backend-neutral digest per table (rows in key order, each value with a type tag). `TableDigest` (`compact.rs`) is not reused: it hashes rowids and SQLite types.
6. `checkpoint_deliveries` starts empty (SQLite kept it in memory): the first leader re-ships the newest checkpoint, and the prune guard waits for a delivery after the import.
7. Leases lapse while the server is stopped. The tool prints how many expire within the estimated window.

No downgrade: no Postgres to SQLite tool, and an older binary cannot run past `compatible_from` or `min_reader_version`.

### 13. Config and reload

Files stay the source of truth on every node. A reload acts on the leader under today's rules. Standbys re-read their files every heartbeat to compute digests without applying them, and publish them in `cluster_nodes`; `GET /admin/cluster` flags differences before a failover needs the standby. Rate limits, the run lock and annotation narrowing live on the active node and behave as on one node today.

### 14. Out of scope

Active-active; multi-region; reading Postgres standbys; Redis; config in the database; pending records on SQLite; audit table partitioning; cloud IAM database auth; multi-tenancy and customer-held keys (room left); a reconcile check of enforcement tables against the log; a shorter DPoP fence on takeover.

### 15. Open questions and risks

Open questions, with defaults:

1. **The `postgres` crate** (with `tokio-postgres` and `postgres-protocol`) as a new dependency. Default: yes.
2. **Minimum Postgres version.** Default: 15 (to be checked against upstream support at release); `transaction_timeout` used from 17.
3. **Whether `async_accepted` exists.** Default: yes, explicit, logged at every start, in every promotion record, and only with a readable rollback reference.

Risks:

- The epoch share lock is taken by every write; Postgres records concurrent share lockers as multixacts, and a waiting takeover must not be starved by them. Measured and fault-injected in PR 10.
- Failover is 15 to 21 s plus waits.
- Two code paths for every store method; the engine and the suite reduce drift, they do not remove it.
- A false attestation. The rollback checks catch what reached the sink; a lost revocation is found only by the runbook.
- The trust boundary is larger in practice with a managed database.

### 16. Later: active-active

What the reviews found, so the later ADR starts from it:

1. A fenced node must stop enforcing, not only fail a probe.
2. A reload fanned out through the database races a ConfigMap rollout.
3. An advisory run lock held across Cedar needs a pool connection per in-flight decision, and its snapshot is not the charge's.
4. `SERIALIZABLE` lease-store writes abort in storms on one run.
5. Nonce keys follow each process's start-up key.
6. Readers on mixed versions cannot read new record formats.
7. The head lock serializes the fleet.

### Consequences

- Good, because SQLite users keep their code path; the changes they see (sections 6, 10, 11) are stated, tested and in the CHANGELOG as BREAKING where they are.
- Good, because a deposed leader cannot write, and every forward follows a read that confirms the epoch.
- Good, because on Postgres a revocation, refund or grant cannot be in force without a durable record.
- Bad, because standbys are idle, and failover refuses everything for 15 to 21 s.
- Bad, because the gap from the fenced read to the wire remains.
- Bad, because two implementations must stay in step, and the database's owners are inside the trust boundary.

### Confirmation

The conformance suite on three backends, the fault injections and history checker of PR 10 (listed in the plan), a failover drill under load with a synchronous standby, the synthetic old-reader test, and an import of a pruned log.

### Update 2026-12-01: PR 5 as built

The Postgres lease store (PR 5 of the plan) differs from this ADR in these points; the plan's PR 5 **Status** lists them all.

- **Counters (section 4).** A charge, a window charge and a refund take a transaction advisory lock per counter key and per decision id, all in one statement in the order of the locks' ids, then read the counters and run the planning code SQLite runs. Not `INSERT ... ON CONFLICT DO NOTHING` then a conditional `UPDATE`, and not `FOR UPDATE` on the counter rows: the row of a counter never charged does not exist yet, so a row lock cannot order two first charges of it, and the shared plan keeps `distinct` values, run-usage saturation and refunds exactly as SQLite has them. The locks are taken after any lease lock, so the order of section 2 holds.
- **Approvals (section 4).** `decide_approval`, `take_approval` and `take_approval_by_id` take the root row of the lease's tree too, as `create_approval` does, then the approval rows `FOR UPDATE`, then the conditional update. A revocation and a decision in one run are then ordered the same way as a revocation and a registration.
- **Replay capacity (section 4).** Counted in the use's transaction after a bounded delete of expired markers (`FOR UPDATE SKIP LOCKED`), as SQLite does, not by the leader's maintenance pass, which does not exist before PR 7. Uses committing at the same moment can each count without the other's markers, so the table can hold a few more than the capacity; it stays bounded, as every use that sees it full is refused. Because of that, a use that finds the table over capacity deletes as many more expired markers as it is over, so expired markers never keep it full; a use refused as full keeps those deletes and takes its own markers out.
- **Lease registers (section 2).** A register can change which row is a tree's root: a new lease above existing ones, or a lease under a parent not stored yet. So a register also locks the rows whose parent is the new id (with the other roots, in id order), and every register takes a transaction advisory lock on its own id and its parent's, after the subject lock and before any row lock. A child issue that saw its parent but finds it gone under the locks (a prune) runs again with the subject lock. Without these, an issue and a revocation in one tree could lock different roots and a child could stay live under a revoked lease. The lock order does not rule out every cycle; Postgres's deadlock detection ends the rest and the method is retried.
- **Pooling (section 9).** Checked at `open` with a marker: a setting is put in the session of one connection, a transaction is held open on a second, and the marker must still be there on the first. Through a pooler in transaction mode the read goes to another backend and the check fails. This was tested against a direct connection only; no pooler was available where PR 5 was built. The start-up privilege check of section 8 is left to the server wiring (PR 11). The check is best-effort: it repeats the marker three times with three reads each, so a pooler that hands out backends in turn is likely caught, but not certainly.
- **Session timeouts (section 9).** `statement_timeout` and `lock_timeout` are also set for the whole session at connect, so a read outside a transaction is bounded on the server too; `open` checks both.
- **Connections without TLS (section 8).** Allowed only to a Unix socket or a loopback address. The store opens that socket itself: `localhost` is taken as `127.0.0.1` then `::1` and never looked up, and a server that asks for a cleartext or MD5 password is refused before the password is sent (only SCRAM, or no password, passes), since any local process that took the port could ask for it. A password file or client key that others may read is refused. A SCRAM challenge with fewer than 4096 iterations is refused too, before the client sends its proof.
- **Called from async code.** The store is synchronous. On a thread that runs a Tokio runtime a call runs on a helper thread instead of panicking, but it still blocks its caller, so the server (PR 11) must call it from blocking threads.
- **TLS (section 8).** No channel binding is offered: SCRAM runs over the verified channel without it, since the client verifies the chain and name itself.
- **Schema (section 9).** Versions 5 and 9 change only audit tables on SQLite; on Postgres they are recorded as empty steps until the audit log (PR 6), so both backends number their versions alike.
- **Lease-prune sweep.** Kept in the database as planned. Stricter than SQLite in one case: a new lease under a run being deleted is refused as unknown, so no lease is left whose parent the sweep deletes.
- **Notice outbox.** Inserts take one advisory lock, held to their commit, so notice ids increase in commit order as the trait requires.

### Update 2026-12-01: PR 6 as built

The Postgres audit log (PR 6 of the plan) differs from this ADR in these points; the plan's PR 6 **Status** lists what was built.

- **The append (section 5).** "Per batch, with today's group commit" does not hold on Postgres: each `append` call is one transaction of its own records, and appends of several callers queue on the head row's lock. A group commit can come later if PR 10 shows the need; the text of section 5 stays as the plan.
- **The writer during a prune (section 5).** "The writer takes no batches during a prune" is a gate inside each `PostgresAudit` handle: an append holds it shared, a prune holds it alone. A second handle on the same database does not see that gate, so the prune also checks, inside its transaction, that the head is the one its signatures name. If another handle appended meanwhile, the prune deletes nothing and starts again from its signatures, at most 4 times, with its record made once.
- **The bound for a refund or a grant (section 5).** Checked last in the effect's transaction, after its pending row is written, under a transaction advisory lock and the head row `FOR SHARE`, counting the unsigned tail and every pending row (its own once). Two refunds can then not both take the last place. A revocation is not checked: it always applies, as section 5 says.
- **A pending row that cannot be read (section 5).** A row that does not decode, or whose record names another id, fails every append with a `Corrupt` error and stays where it is. Skipping it would let the chain go on without a record whose effect committed. The repair: look at the row, then delete it with its delete trigger off, in one transaction. A superuser can run `SET LOCAL session_replication_role = replica` and the delete. The schema's owner (`attenuo_migrate`) cannot set that parameter; it runs `ALTER TABLE audit_pending DISABLE TRIGGER audit_pending_delete`, the delete and `ALTER TABLE audit_pending ENABLE TRIGGER audit_pending_delete` in one transaction (the `ALTER TABLE` locks the table, so appends wait until the commit). `tests/postgres/audit_forged.rs` runs the owner's repair.
- **Waiting for a pending record.** `wait_recorded` drains once on the caller's thread, then waits for the drain thread or another append, at most for the time it is given. The admin revocation's answer (`audit_id` or `"audit_pending": true`) uses it in PR 11.
- **What the triggers check, and what the store checks (section 8).** The chain trigger lets a row in only past the head: the next seq after it, or after a row the same transaction wrote past it. It reads no anchor and has no genesis case, so the runtime role cannot put a row below the head, past a gap, or back into a pruned range. A trigger cannot check a signature, so the runtime role can still insert a checkpoint row of a row's true hash, or an anchor row in the transaction of its own prune record, signed by nobody. So no code path acts on a checkpoint or anchor row the store has not verified under a key it knows (the keys it signed with, and those given with `with_trusted_keys`, the JWKS with the keys a rotation retired). This is built into the code: `postgres/trust.rs` is the only module that reads the two tables, its row decoders are private, and it hands out a verified value or an error. The one exception is the signed verify, which gets the rows wrapped as unverified and checks each signature itself against the keys it is given. A unit test fails when any string in the crate's source names either table, in any form, outside `trust.rs`, the schema files and a short list of exact statements (the writes) and messages. What follows from it:
  - The bound of unsigned entries counts from the newest checkpoint that verifies.
  - Reads, `verify_chain`, the export cursors and a prune's floor start after the newest anchor the prune role marked done, or a newer one that verifies (a prune still deleting). An anchor nobody signed hides no row.
  - A prune boundary is a checkpoint that verifies: the plan passes over a forged row, and a prune through one is refused before anything is signed. The "before" checkpoint and the checkpoint a reader is handed (the head's, the ones an export ships) verify too.
  - The signer takes a prune record's time only from an anchor that verifies, and checks a handed-over row that is gone against the anchor the reads trust.
  - A prune refuses to run (a storage error, before it signs) while the newest anchor row, or the one still deleting, does not verify. The step deletes nothing under an anchor that fails its signature, the checkpoint at its boundary, its prune record or its previous anchor.
  - Every handle on one database must be given every signer's keys: a checkpoint another handle signed under a key this one does not know is, to it, a forged one. A handle that lacks the key of another handle's prune sees that prune's rows go while it still reads from the anchor before. So a read never answers over a hole: `range`, `entry_at` and an export fail with a `Corrupt` error at the first missing seq past the floor, and every read fails while a `deleting` anchor above the trusted one does not verify and the row just past the floor is gone (a prune's deletes start there). `len` counts from the head, so it cannot see a single row missing in the middle (only both credentials together can delete one); `range`, `entry_at`, the export and the reads with no filter (`range_filtered`, `entries_matching`) can. A read with a filter (`range_filtered` and `entries_matching` with one, `entry_by_record_id`, `issuance_records`, `first_entry_after`) cannot tell a row it leaves out from a missing one, so it answers over such a hole; `audit verify` reports it.
  - The rows the store checked are remembered, by a digest of the key id, the signed bytes and the signature, those that verify and those that do not, at most 4096 of each (a full set is emptied). Rows never change (an anchor's state and `shipped_at` are not signed), so a row is checked once; adding a key forgets the rows that did not verify. Planted rows then cost a read their rows (at most 256 anchor rows, four statements), not a signature check each. The first row that does not verify is logged once per handle, at warn.
  - `signing_kids` names the keys of rows that verify only, so a row with a made-up key id does not stop a start or a key reload. `PostgresAudit::unverified_kids` names the others, for a warning. What remains: a real key left out of the JWKS is no longer named either; its rows count as unsigned (the bound counts from an older checkpoint, a prune at its boundary is refused), fail closed, and the warning names the key.
- **Where a forged row stops the log, and the repair (section 8).** The search for the newest signed checkpoint looks at the newest 256 checkpoint rows. With more forged rows than that above the newest real one, the bound counts from 0 and the log stops at its bound. A forged checkpoint where the signer would store one also stops the signer, since the row cannot be replaced. A read looks at 256 anchor rows that do not verify above the trusted one at most; past that every read fails, and none starts from the beginning of the log. All of these fail closed. The runtime role cannot remove such rows (no `DELETE` on either table, and the triggers refuse it), and neither can the prune role above the newest anchor. The repair is the schema owner's or a superuser's, as for a pending row: find the rows that do not verify (`attenuo audit verify` names them), then delete them with the delete trigger off in one transaction (`ALTER TABLE checkpoints DISABLE TRIGGER checkpoints_delete`, or `audit_anchors_no_delete` for an anchor, the delete, then `ENABLE TRIGGER`). Below the cap, planted rows slow nothing down for long (each is checked once, above) and stop nothing, so only the warning points at them. A keys reload on the leader counts which trusted keys signed the log's rows the same way: more than 256 checkpoint rows (or anchor rows) naming a trusted kid above the newest one that verifies under it make every keys reload fail closed, on whichever node leads, until the schema owner removes them. A takeover is not stopped by them: it trusts the keys its file lists and reads no rows for that. The error asks the operator first to check whether a node whose keys file is stale signs with that key: its rows are honest, and only forged rows may be removed. The per-kid queries have no index on `kid`: on a key with few rows, the checkpoint query walks the rows at or past the floor (the retained ones, which the log's bound and its prunes bound), not just the cap; an index needs a schema step in both backends' lists and is left for later.
- **The age of the rows a prune deletes (section 8, ADR-0015).** The runtime role appends rows that link and hash right, so a row's time is whatever its record says, and the times need not grow with the seqs. A boundary's time therefore says nothing of the rows below it: a row dated 2000 at the boundary made SQLite's rule (the boundary's time, and a binary search over the times) prune rows an hour old. On Postgres: (a) the chain trigger refuses a row whose `at` column is not its record's `at`, RFC 3339 text (`Z` or an offset such as `+02:00`, up to nine digits of a second, no hour 24 or second 60, which Postgres reads and the store does not) of a time Postgres reads, and, unless the schema's owner writes it, no more than a day ahead of the clock; a row's `at` was free text before. Offsets are let through, not only UTC, because the library takes a record with any offset and SQLite stores it; every comparison below reads the text as a time, so an offset changes nothing. (b) The plan and the prune's guard look at every row the prune would delete, from the floor to the boundary, compared as times, not as text: the plan stops before the first row that is too recent or not before the `before` time, and the guard refuses a prune that would delete one, naming it. The plan's binary search is gone. Each statement of that walk covers at most 50,000 seqs (it filters on the time, which no index serves, so it is bounded by the primary key), and one prune deletes at most 250,000 entries: the walk runs again in the prune's transaction, which holds the head's lock, at about 1.2 microseconds a row. The plan stops at that many (`limited_by: "prune_too_large"`) and a prune past it is refused with 409 `prune_too_large`, so a backlog is pruned in several prunes. The automatic prune is safe with this: its cutoff is the smallest of the clock, the newest entry's time and a monotonic bound, so a back-dated newest entry makes it prune less, never more. (c) Built only for times ahead of the clock (above): a row dated far ahead would be too recent for ever, and, as a committed row cannot be removed, would stop every prune past it for good. Not built for times behind the clock: a pending record, or any record held back while the log is at its bound (a signer down for a day), is appended long after its time, and a bound on the skew would stop the chain until the owner repaired it. With (a) and (b), a back-dated row only lets itself be pruned with the rows around it once they are all old enough. The import of PR 9 copies each SQLite row's `at` as SQLite stored it, which is its record's, as the schema owner (the trigger checks it all the same); a row whose `at` is not its record's stops the import. SQLite keeps its rule: one writer stamps the times there, and no other role writes its file (`differences.rs`).
- **Schema qualification (section 8).** Every trigger function sets `search_path = pg_catalog, <schema>, pg_temp` and names every table with its schema. Postgres searches `pg_temp` first for an unqualified table name even when the path does not list it, so a role with `TEMP` on the database could otherwise give a trigger a table of its own. The migration check refuses a schema whose triggers are missing or disabled.
- **What a leaked credential can still do (section 8).** The runtime credential is the server's own role, so it can always append records, with any content and any time their records carry: the log holds what the runtime role wrote, and nothing in the database tells the server's records from its own. Besides that it can: insert checkpoint and anchor rows nobody signed, which the store does not act on but which can stop it, fail closed (the section above); insert pending rows (one that does not decode stops the chain until the owner removes it); raise the epoch by one in a transaction, in as many transactions as it likes (this build writes the fixed epoch 1, so its appends are then refused until the owner repairs the head, below; PR 7 owns the epoch); date a row up to a day ahead of the clock, which holds back every prune past that row until the time has passed (there is no other repair, as a committed row cannot be removed); raise `dpop_max_iat` (a non-negative integer, with no ceiling); move an export cursor forward up to the head or mark it inactive; fill the log to its bound; and insert more than 256 checkpoint or anchor rows that name a trusted key and do not verify, which makes every keys reload fail closed, on whichever node leads, until the schema owner removes them (above; no new capability: such rows already stop the log at its bound, and the role can write the lease row). It cannot change or delete a committed row, put a row below the head or past a gap, give a row another time than its record's or one more than a day ahead of the clock, make the store's prune delete a row younger than `min_age` (the age guard reads every row a prune deletes, above), hide a row from the reads, mark an anchor done or shipped, or raise `min_reader_version`. A planted anchor that passes the insert guard blocks every later prune until the owner removes it: the prune refuses to run past a newest anchor row that does not verify, and the step refuses to delete under it. The prune credential alone: delete rows and checkpoints below the newest anchor row, mark an anchor done and mark it shipped. The store deletes only under an anchor it verified, but a prune credential used by hand is bounded only by the triggers, which trust the newest anchor row; it cannot insert an anchor (no `INSERT`). Marking a real anchor shipped before the sink has it keeps the anchor off the sink, and turns off the guard that waits for its delivery. Marking a real `deleting` anchor done early leaves its rows in the table: the reads start after the anchor, so they are hidden, and the prune role can delete them by hand; nothing else follows. **Both credentials together** can hide and then delete every row up to the newest one less one: the runtime role plants an anchor and the prune role deletes the rows under it by hand. The prune role need not mark the planted anchor done: while it is `deleting` and does not verify, the reads fail over the hole (above), and once it is marked done they trust it and start after it. The store's own prunes refuse to run past that anchor, since it does not verify, and the signer takes nothing from it. What still catches it is `audit verify` with the keys (the anchor does not verify) and the sink, which has the checkpoints and anchors shipped before.
- **The prune login (section 8).** The login that runs prune deletes needs `attenuo_prune` only: the role has `SELECT` on what the deletes read (the audit tables, the head, the schema version). The server's runtime logins should not be members of `attenuo_prune`. The anchor itself is inserted by the prune's transaction on the main login, so the runtime role keeps `INSERT` on `audit_anchors`; the insert guard and the store's signature checks bound it. The store marks an anchor shipped as the prune login (`UPDATE` of `shipped_at` is the prune role's only, and a trigger refuses any other role): the runtime role could otherwise mark an anchor shipped that the sink never got.
- **The signer latch (section 6).** Narrower than SQLite's `check_commit`: an append compares the head it reads with the newest head this handle was handed, and latches when that seq holds another hash or the head is lower. It does not read a handed-over row that other handles' appends have since covered, nor the handed-over boundary. The signer's own pass checks every handed-over row before it signs, so nothing is signed over a changed row; the gap is only that an append of this handle may go on, unlatched, until the next pass. A row gone under a prune counts as held when the anchor the reads trust (done, or verifies) covers it, so a prune by another handle under a key this handle does not know latches only while that prune is still deleting. An anchor nobody signed is passed over: it neither covers a row nor hides the trusted one.
- **Outcome-unknown commits (section 10).** The lookup asks for the transaction's last record: its hash commits to every entry before it. A transaction that held drained pending rows only can match another transaction that drained the same rows from the same head, so a match there counts as found, not ours, and nothing is handed to the signer. A failed `COMMIT` counts as rolled back only for an `ERROR` of a class that means the server rolled back; anything else leaves the outcome open, `40003` (`statement_completion_unknown`) included, though its class is the one of serialization failures.
- **A record with U+0000.** Refused on Postgres before anything is written; SQLite stores it. `differences.rs` asserts both. Who can put U+0000 into a record, as built: a session id never (the proxy records a digest of it); a revocation reason never (the operator's text is in the arguments, kept as a digest, and the record's `reason` is a fixed code); an operator's subject never (operator names come from the configuration). Two callers can: an MCP client, through the name of a `tools/call` the proxy refuses as `invalid_name` (the deny record holds the name as sent), and whoever sets a user subject (`POST /admin/root-token`, or an IdP's `sub` at intake), which is only checked to be non-empty. The store refuses such a record cleanly (nothing written, the chain goes on), but the request then fails with an audit error. Decided for the server wiring (PR 9): on Postgres, a request whose record would hold U+0000 is denied before its record is built, the tool name with reason `invalid_name` and the subject with `invalid_subject`, and the deny record holds the text with U+0000 taken out.
- **`export_commit` past the head (ADR-0036).** Refused on Postgres with a storage error. SQLite moves the cursor; `differences.rs` asserts both. A trigger also keeps a cursor from moving back or past the head; what it cannot stop is listed above.
- **The epoch (section 8).** The head's epoch grows by one at most in a transaction, savepoints or not, and any number of transactions can each raise it by one. A transaction raises it before it moves the head, or in the same statement (as an append of a new epoch does), never after: the head row keeps the ids of the transactions that last raised the epoch (`epoch_xid`) and last moved the seq (`seq_xid`), both set by its trigger only. A row's check at commit passes only once the head moved over it, and compares the row's epoch with the head's; since the epoch cannot be raised after the head moved, every row a transaction commits is of the head's epoch at commit, even when the transaction runs the check early with `SET CONSTRAINTS ALL IMMEDIATE`. So PR 7 can rely on the epochs of the rows never going down along the chain, and on one transaction moving the epoch by one at most. It cannot rely on the epoch moving only with a row: the runtime role can raise it alone, which stops this build's appends (above). The repair is the owner's, in one transaction: `ALTER TABLE audit_head DISABLE TRIGGER audit_head_forward`, `UPDATE audit_head SET epoch = 1, epoch_xid = NULL, seq_xid = NULL WHERE id = 1`, `SET CONSTRAINTS ALL IMMEDIATE`, then `ALTER TABLE audit_head ENABLE TRIGGER audit_head_forward`. Without the `SET CONSTRAINTS` line the `ENABLE` fails with `55006` (the update's deferred check is still pending). `tests/postgres/audit_forged.rs` runs it. Rows of the raised epoch, if any, stay; a verify does not read the epochs. `epoch_xid` and `seq_xid` are transaction ids of the cluster that wrote them: after a dump and restore into another cluster, a transaction there may get the same id and be refused one raise. A restore sets both to NULL with the same steps (the epoch left as it is).
- **Schema.** Version 1 on Postgres now creates the audit tables and version 5 the triggers, so a schema made by a build of PR 5 is refused by the migration check. No such schema was shipped.
- **Open.** What replication does to the audit log, and the warning when no synchronous standby is set, are PR 7 and PR 8. Left to the server wiring (PR 11): the start-up privilege check of section 8, the pooler test with PgBouncer, and the admin revocation's answer. The tests run as a superuser, with the runtime and prune roles taken by `SET ROLE` where the roles exist.

### Update 2026-12-01: PR 7a as built

PR 7 of the plan is split: 7a is the store half (built), 7b the server half (not started). The plan's PR 7 **Status** lists what 7a built and what 7b owes. Where 7a differs from this ADR, or settles a point it left open:

- **Where the epoch lives (sections 2 and 8).** In `cluster_epoch`, not in the audit head. The head and every audit row still carry an epoch, and their triggers now compare it with `cluster_epoch`, read under its share lock, and again at commit. So the head's `epoch_xid` is gone, `seq_xid` has a new meaning (next point), and the owner's repair of a raised epoch in the PR 6 note above is gone too. Moving `cluster_epoch` needs a takeover of a lease that ran out (the triggers check it, by the database's clock at the start of the transaction). The database cannot tell the lease's holder from another login of the runtime role, and a holder may release its lease (set its time in the past). So whoever has the runtime credential can release a live lease and take it in the same transaction, and can do that several times in one transaction: each step raises the epoch by one, so one commit can raise it by more than one. It can never lower the epoch or skip one in a step. And a takeover, however it was reached, still waits for every write that holds the epoch's share lock, so no write of the old epoch commits after it: this gives no second writer. The schema was changed in place (version 1), as no Postgres schema was shipped.
- **No takeover after an append in the same transaction.** A transaction could run its commit checks early (`SET CONSTRAINTS ... IMMEDIATE`) and then make its own takeover, so its audit rows would carry the old epoch while the new one commits. `audit_head.seq_xid` closes this: the head's trigger sets it to the transaction's id (`pg_current_xact_id()`, the top-level id, also inside a savepoint) whenever the head moves, and keeps the old value on any other update, so no caller sets it. The epoch's trigger refuses a takeover when `seq_xid` is the current transaction. A head moved inside a savepoint that was rolled back does not count, but then the rows it covered fail their check at commit. A row written before a takeover in the same transaction, with the head moved over it only after, passes this rule; the check at commit that every new row is of the leader epoch refuses it. The other order is allowed: a takeover, then audit rows of the new epoch, in the same transaction or later. 7b can therefore write the new leader's first record (a promotion record) in the takeover's transaction, after the takeover, and must not write it before. A row is also of the head's epoch at commit; this is not a rule of its own, as it follows from the head moving at the leader epoch, which cannot change before the commit.
- **Renewal (section 2).** "Not renewed" also covers a renewal whose transaction got any `WARNING` from the server, not only the not-replicated one, and one that missed its deadline or lost its connection. The lease's transaction sets `client_min_messages = warning` first and checks it with `SHOW` before its commit, so a role or database set to `error` cannot hide the warning. The deadline of a renewal is the TTL less the margin; the server ends a stuck statement at three quarters of that.
- **The self-fence (section 2).** Measured from the moment the node sent its last confirmed renewal, not from when the answer came. The TTL is capped at 60 seconds, by the config check and by a trigger.
- **Fenced reads (section 2).** Section 2 names the enforcement reads; 7a fences every read of the store traits except the records of a lease's issue, which are written once with the lease (`binding`, `resources`, `lease_cnf`, `subject`, `subjects`, `originating_user`), the start-up key check `signing_kids` (a standby makes it too), and the methods that reach no database. This is the safer choice: a deposed node answers no admin or export read from a database it no longer leads. Each fenced read costs one more statement, inside the snapshot it already takes.
- **The prune role** gets no `UPDATE` grant on `cluster_epoch`. Any `UPDATE` grant, even on one column, would let it lock the row `FOR UPDATE` and stop every writer. It takes the fence's share lock through `cluster_fence(epoch)`, a `SECURITY DEFINER` function owned by the schema's owner, with a fixed `search_path`, that only reads the epoch row `FOR SHARE`. The runtime role's writes use it too.
- **Retention.** A prune that committed and then finds its node deposed, when it reads the checkpoint after its boundary, answers the prune as done with no "after" checkpoint (the new leader's signer owes it), not `NotLeader`: the delete is in the database.
- **Errors.** Two new store errors: `LeaderFenced` (a write refused) and `NotLeader` (a fenced read refused). The server answers both with 500 until 7b maps them to `503 not_leader`.
- **Known limits.** A takeover waits for every write that holds the share lock; Postgres lets new share lockers in while it waits, so a steady stream of writes that overlap can hold a takeover off until its lock timeout, and the next tick tries again. Any role that may take the share lock (runtime or prune) can hold it as long as its session lets it, which blocks takeovers. The runtime role needs `UPDATE` on both leader rows (it renews and takes over), so it can also lock them `FOR UPDATE` or `LOCK TABLE` them and stop every writer and takeover until its session ends. A leaked runtime credential can keep a dead leader's lease renewed, which keeps a standby from taking over. All of these are a denial of service, not a second writer: a deposed node writes nothing. A deferred trigger that the schema's owner installs could turn warnings off after the lease's `SHOW` check and so hide a warning; the owner is outside the threat model. `seq_xid` survives a dump and restore, so the first takeover after a restore may find a transaction id that matches its own and be refused once; the next tick tries again.

### Update 2026-12-01: PR 7b-1 as built

PR 7b is split again: 7b-1 (built) is the timer, the self-fence, `503 not_leader`, `/leaderz`, the quiet jobs and the first takeover step (the reload of the files); 7b-2 (not started) is the standbys' `cluster_nodes` rows, `GET /admin/cluster`, the other takeover steps and the clock skew check. The plan's PR 7 **Status** lists both. Where 7b-1 settles a point this ADR left open:

- **The timer and the role.** A thread of each node ticks its `LeaderLease` every `renew_every`, once inline at start so a lone node leads before it serves. The server publishes its role as the pair (role, epoch), with a counter that goes up each time the node enters a leader pair it was not in. A job that waits for a takeover watches that counter, so it sees a step down and a re-take at the same epoch, and a jump to a higher epoch with no standby in between (the PR 7a notes 2 and 3).
- **The takeover reload.** A node that enters a new leader pair (the counter above moved) re-reads every file set an `/admin/*/reload` route covers before it serves a request of that pair: the `[issuer]` keys first, then policies, `[[admin.operators]]`, `[[agents]]` and `[[peps]]` with their CRLs, and the `[server.tls]` certificate. Each reload runs as its route does, with its audit record, as the operator `cluster.takeover`. Without it a standby would enforce what it loaded at start: a policy the old leader reloaded, an operator it removed or a key it retired would come back. The keys come first: the audit log then trusts for the checkpoints another node signed the keys the file lists (current and previous) and no others, and its checkpoint signer, which does not run at the new epoch before this, signs with the key the file names. A keys reload on the leader sets the trusted keys from the file too. On the node that leads when the reload drops a key, and trusted that key until then, the key keeps a ceiling: the highest seq of a checkpoint or of an anchor's prune record it signed that is in the log at the drop. It vouches for rows up to that seq only (so the log stays readable on that node), never for a row signed later, and no later reload on that node raises the ceiling; listed again, it is trusted for every seq. The ceiling lives in that node's running handle and holds while the node stays leader (the round-four review's M1: whoever held a dropped key and the runtime credential kept it trusted by inserting rows it signed). Any other node does not trust a key its keys file does not list at all: a node started after the drop, and a node that takes over, which trusts what its file lists and nothing more, as a node that starts does. It reads no ceiling from the log, since rows added after another node dropped the key would count (the round-five review: a standby that still trusted the key took such rows as signed after a failover, and so did each new attempt after a failed takeover). Such a node shows the old checkpoints and anchors a dropped key signed as not verified, and its signer goes on past them, until the file lists the key again. Known limit: a standby whose keys file still lists the dropped key trusts it fully when it takes over, until the nodes compare their files' digests (PR 7b-2); ceilings stored in the database are a PR 7b-2 item too. On a keys reload of the leader, which keys signed the log's rows is read before the swap, with a bounded scan that fails the reload rather than guess, and a reload whose read fails changes nothing; a takeover reads none. A set that is not configured is skipped. Serving needs the reload of the current pair to have finished, read at every request, and `/leaderz`, the job timers and every leader-only request run it when it is owed; a node with a lease always runs the lease maintenance timer, so the reload runs at a takeover with no request needed. The reload runs in a task of its own: a caller that goes away (a client that hung up) changes nothing, and every outcome below happens whether or not anyone still waits. The lease is renewed while it runs, so it may take longer than the TTL; its limit is a bound of its own, 60 seconds. Any refusal, a panic, or a reload that runs past that limit fails it: the stores' admission is withdrawn first, then every file set in memory goes back to what it was before the reload, the trusted checkpoint keys too, exactly (a key the reload added is not trusted after, even if it signed a row meanwhile; the records of the sets reloaded before the refusal stay in the log), the node does not serve, counts it (`cluster_takeover_reloads_total{result="failed"}`, and `cluster_takeover_reload_faults_total` for a panic or a time-out), logs it and steps down. It then waits before it takes the lease again: 1 second, doubled after each failure in a row, at most 30 seconds. While it waits its ticks only look (`LeaderLease::observe`), never take over, and no request starts a reload, so a node whose files are broken does not take the lease, fail and give it up over and over, and writes one refusal record per wait. A step down is sent with the (term, epoch) it gives up, and the lease thread ignores one for a pair the node already left (a step down past the node's self-fence is not ignored: the node still holds that epoch in the lease row). No takeover starts while a step down waits to be carried out (the lease thread may be busy with a slow tick), and each takeover attempt has its own number, in its scope and in the stores' admission: the work of a failed attempt (a step cut off at the limit that still runs) acts in no later one (the round-four review's L1). A node that finds itself leading while it waits, or while its takeover reload runs past its limit, gives the lease up at that tick by itself, with no request or job needed. A re-take at the same epoch with no other role published in between does not count as a new pair and runs no reload: no other node led in between. Reloads stay leader-only, so a standby reloads only at its takeover.
- **What the takeover trusts.** It enforces the files on the node's own disk. Nothing checks yet that they are the files the old leader enforced: a node whose disk is behind (a policy file not yet copied to it) enforces the older file once it leads, and a reload the old leader made from a newer file is undone. Keeping the files the same on every node is the operator's job until the standbys publish their digests in `cluster_nodes` and the takeover compares them (7b-2). That comparison blocks PR 11: Postgres is not selectable in the config before it. So the checks that guard against a file that lowers trust by mistake (a dropped signing or audit key, an empty agent list) are waived here, as less trust is the safe side, not because the file is known to be what the old leader enforced; the check that the config file is this server's at all (`config_file_mismatch`) is not waived.
- **Admission: one term per piece of work.** Every request, stream re-check and job run is admitted in the (term, epoch) the node served when it began, and acts only in it. The gate runs the handler and the body of its answer under that scope, the blocking pool takes it along, and the Postgres stores check it before every write and fenced read (`Fence::require_admission`, `FenceScope`): while a takeover runs, only its own work acts; once it is done, only work of that term. So a request whose body arrives after the node lost the lead and took it back (term 1 admitted, term 3 led) is refused by every store, before term 3's reload and after it, and answered `503 not_leader`; a stream opened in term 1 ends at its next re-check. What the node enforces from memory is held to the same rule: every change of it from a request (the swap of a reload: policies, operators, agents and PEPs with their CRLs, the keys and the audit signer, the trusted checkpoint keys, the TLS certificate) goes through one check, `Leadership::change_memory`, made under the set's reload lock right before the swap: the request's (term, epoch) must still be the one served, or it is `503 not_leader` and nothing changes. The sets live in cells (`in_force::InForce`) whose only write takes a proof that only `change_memory` (and the put back of a failed takeover) makes, so a write that skips the check does not build; the audit log's signer and trusted keys, in another crate, are checked by the source test only. What a swap waits for or reads (the signer swap waits for a checkpoint transaction; the trust plan reads the log) is done before the check's lock is taken. The policies, operators, agents and TLS reloads are checked before they write their record too, so work of another term writes none; a term lost in the short time between the record and the swap leaves the record with nothing swapped. A store write checks its admission again just before it commits, so work whose term or takeover attempt was withdrawn while it waited for a lock commits nothing. That check is in the process: a withdrawal in the short time between it and the COMMIT is not caught. The guarantee that a deposed node commits nothing after another node took the epoch is the database fence's (rule 3: the epoch row each write transaction locks first). The takeover's own reload passes it only while it runs, for its own pair. A change that passed the check just before the node left its term is reloaded over by the next takeover, which takes the same locks. A test reads the server's sources and fails for a write of in-memory state that is not listed with a reason or does not go through the check. Work with no scope is refused, so a path that forgets it fails closed; a test lists every place the server starts work apart from its request and how that work gets its scope. The server's own threads (notice delivery, approval expiry, audit export, all refused on Postgres until 7b-2) act only while a term whose reload is done is served.
- **Which routes a non-leader serves.** An allowlist per listener (main, admin, console): the probes, `/leaderz`, and the console's static files on the console listener. The metrics listener has a router of its own with no gate, and serves on every node. Every other route, a route of the list on a listener the list does not name, and a path no route matches, is leader-only. The public keys, the discovery documents and `GET /admin/whoami` are leader-only too: a standby answers them from the files it loaded, which may be older than the leader's, so it would publish a key the leader retired or vouch for an operator the leader removed. A test reads the router sources and fails for a route that is in neither list, and for a list entry no router mounts. A leader-only route on a node that is not serving (no lease, past its self-fence, or found deposed) answers `503` with `not_leader` and `Retry-After: 1` before anything runs. A standby could answer some reads from its files, but one rule for all is easier to check, so it does not.
- **Known limit: no term check before the upstream send.** A tool call allowed in one term is forwarded with no further check of the term between the decision and the send to the upstream, so it can reach the upstream after the node lost that term. The answer the client gets is still `503 not_leader` (above).
- **A node deposed before it noticed.** The database refuses its epoch, and the refusal clears the node's fence. The server compares the epoch it served at the start of each request with the one at the end; when they differ the answer is replaced by `503 not_leader`, whatever the handler said. The pipeline's own deny reasons are unchanged (`lease_error`, `audit_error`); the client sees `not_leader`. This can hide an answer that already took effect: a call that was allowed, recorded and forwarded just before the takeover, or a write that committed. That is the safe direction (the client retries on the new leader, as after any lost answer), but a retried call can reach the upstream twice. Admin reads that touch no store (`GET /admin/policies`, `GET /admin/policies/check`, the public keys and metadata, `GET /admin/whoami`) are still answered by such a node until it notices, at its next tick or store call.
- **Streams.** The stream re-check fails with `not_leader` on a node that is not serving, so an open stream ends at its next re-check (`[proxy] stream_recheck_seconds`), not at once. A node deposed before it noticed learns it at that re-check, whose lease read the database refuses, and ends the stream with `not_leader` too, not `lease_error`. Until then (at most `stream_recheck_seconds`) the stream carries only what the upstream sends to the client; nothing the client sends goes through it. No `stream.end` record is written for it: the node cannot write.
- **Jobs.** The checkpoint timer, lease maintenance and the automatic prune run only while the node serves, and at once after a takeover; each run acts in the term it started in. The Postgres checkpoint signer and pending-record drain idle on a node that does not lead, and at a new epoch until the takeover has put the file's keys in force; a pass the fence refused is not counted as a failure, so a standby shows no failing signer.
- **Errors.** `LeaderFenced` and `NotLeader` answer `503` `temporarily_unavailable` with `error_description` `not_leader` (they answered 500 after 7a).
- **Probes.** `/readyz` keeps its meaning: a standby is ready when the database answers its ticks, and says `"leader": "standby"`. `/leaderz` answers 200 only while the node serves. The thread that ticks the lease catches a tick that panics (counted in `cluster_lease_tick_panics_total`, with a back-off of up to 16 periods); if the thread ends anyway, `/healthz` answers 503 `lease_thread_stopped`, so the orchestrator restarts the process, since such a node could never lead again. The pod label `attenuo.dev/role=leader` needs a Role that may patch pods, which is Helm work: left to PR 11.
- **Fail closed until 7b-2.** A server state on Postgres refuses `[token] dpop` other than `off`, `[audit.sink]`, `[[audit.export]]`, `[approvals.notify]` and `[leases.notify]`: each keeps state that a new leader must take over, and the takeover steps are 7b-2.

## Pros and Cons of the Options

- **T1** no idle capacity; the seven problems of section 16. **T2** every in-process structure keeps its single-node meaning; idle standbys and a TTL wait. **T3** familiar to operators; cannot fence in-flight transactions.
- **S1, S2** rewrite or hide the locking and the tuned SQLite code. **S3** keeps SQLite as it is and shares the rules; two SQL layers.
- **I1** a straight port is correct; retries everywhere and unknown abort rates. **I2** each method states its lock; each must be reviewed (the plan's table).
- **K1** the boundary entry is signed in its own commit; a slow signer holds the lock. **K2** no lock waits on a signer and boundary checkpoints are the same bytes; a longer unsigned tail.
- **R1** nothing to configure; easy to miss. **R2** the operator states the risk once, it is checked while running and recorded; one more required setting.

## More Information

Related: [multi-replica readiness](../design/multi-replica.md), [ADR-0006](0006-lease-based-in-flight-revocation.md), [ADR-0010](0010-run-limits.md), [ADR-0014](0014-request-limits.md), [ADR-0015](0015-audit-retention.md), [ADR-0035](0035-external-signer.md) (amended by section 6 and section 2, step 4), [Postgres and HA plan](../design/postgres-ha-plan.md).

### Facts used from memory, not verified

Vendor documentation could not be reached. PR 5 to PR 10 must check:

1. Under READ COMMITTED, an `UPDATE ... WHERE` that waited for a row lock re-evaluates its `WHERE` on the newest row version.
2. `FOR SHARE` conflicts with `UPDATE` of the row; concurrent share lockers are recorded as a multixact.
3. A waiting `UPDATE` is not starved by share lockers that arrive after it (the tuple lock queues them behind it).
4. `INSERT ... ON CONFLICT ... DO UPDATE ... WHERE` changes no row when the `WHERE` is false and `RETURNING` then returns nothing for it; `DO NOTHING RETURNING` returns nothing for a conflicting row.
5. A row trigger on a multi-row `INSERT` sees the rows the same statement inserted before it.
6. `now()` is the start time of the transaction; `clock_timestamp()` the current time.
7. `unnest` of two arrays zips them; `ORDER BY` in the insert's `SELECT` fixes the lock order.
8. `FOR UPDATE SKIP LOCKED` skips rows locked by others.
9. Deadlocks raise `40P01`, serialization failures `40001`.
10. `SET LOCAL` timeouts apply to the transaction; `transaction_timeout` exists from Postgres 17; `idle_in_transaction_session_timeout` covers idle time only.
11. A cancelled wait for synchronous replication commits locally and sends a warning.
12. `synchronous_commit = on` or `remote_apply` waits for a standby named in `synchronous_standby_names`; HA managers in non-strict mode may empty that setting when the standby fails.
13. `tokio-postgres` supports several hosts, `target_session_attrs=read-write`, keepalive settings and `tcp_user_timeout`; the `postgres` crate wraps it with a runtime per client.
14. `pg_control_checkpoint()` reports the timeline; managed services may restrict it.
15. Postgres 11 and later have `sha256(bytea)`.
16. Constraint triggers can be `DEFERRABLE INITIALLY DEFERRED`.
17. A function with `SET search_path` fixes its search path; `pg_has_role` tests membership.
18. One password per role; `ALTER ROLE ... NOLOGIN` and `pg_terminate_backend`.
19. `session_replication_role = replica` skips ordinary triggers and needs superuser or a granted privilege.
20. `sslmode=require` does not verify the certificate; `verify-full` does.
21. A transaction-mode pooler can give consecutive transactions different backends.
22. `COUNT(*)` reads the whole table.
23. Postgres 14 leaves upstream support in November 2026.
24. GitHub Actions runs `postgres` as a service container on Linux runners.
25. A VM pause can stop `CLOCK_MONOTONIC` on Linux guests, so a paused process does not see the time pass.
