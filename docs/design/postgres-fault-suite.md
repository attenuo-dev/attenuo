# The Postgres fault suite

This page describes the tests of plan PR 10 ([plan](postgres-ha-plan.md#pr-10-fault-injection-measurement-and-failover-drill-tests-bench-docs), [ADR-0037](../decisions/0037-postgres-and-high-availability.md#update-2026-12-03-pr-10-as-built)). They break the Postgres store and the leader lease on purpose and check that the rules of ADR-0037 still hold:

1. There is no change without its record, and no record without its change.
2. The audit chain verifies. It has no gap and no fork.
3. No token or approval is honoured that the log does not show.
4. A revocation is never lost and never reordered.
5. At most one node writes for an epoch.
6. A deposed node answers `503 not_leader`. The only other answer it can give is an honest success for something that did commit.

Every fault is made to happen at an exact point by a hook in the code path, a trigger, or a process the test controls. No test sleeps to wait for something. A test waits for a fact it can see: a lock wait in `pg_locks`, a row, a role, a counter.

## What is in it

| Part | Where | Database | In CI |
|---|---|---|---|
| The fault matrix: 17 write paths, 14 faults each | `crates/attenuo-audit/tests/postgres/fault_matrix.rs` | one Postgres | yes, `--test postgres` |
| A leader cut off by a TCP proxy while it holds the epoch share lock | `crates/attenuo-audit/tests/postgres/proxy_faults.rs` | one Postgres | yes, `--test postgres` |
| Seeded random failovers under load, two and three nodes, against a reference model | `crates/attenuo-server/tests/cluster_postgres.rs` (`random_failovers_*`) | one Postgres | yes; the soak is by hand |
| The gaps earlier PRs left: the expiry watch, the re-ship rule, the held records | `crates/attenuo-server/tests/cluster_postgres.rs` | one Postgres | yes |
| A real standby promoted with and without the last commits, synchronous replication, a restart inside a change, an import a standby did not confirm | `crates/attenuo-audit/tests/postgres_standby.rs` | a primary and a streaming standby | yes, its own step |
| The two lock facts the fence rests on (ADR-0037 facts 1 and 3), and a takeover that later writes cannot hold off | `crates/attenuo-audit/tests/postgres/lock_facts.rs` | one Postgres | yes, `--test postgres` |
| A pooled connection whose backend ended | `crates/attenuo-audit/tests/postgres/connection.rs` | one Postgres | yes |
| An import whose commit was not confirmed | `crates/attenuo-audit/tests/postgres/import.rs` | one Postgres | yes |
| The hooks exist only in test builds | `fault_matrix.rs` (`the_fault_hooks_are_only_in_test_builds`) | none | yes |

## The fault matrix

Each path is one test, named `<path>_under_every_fault`. A test runs every fault in turn on one schema, with a real leader lease. After each cell it reads the database as its owner, outside any node, and checks:

- The answer is honest. "done" means the change and its record are both there. "not applied" means neither is there. "unknown" (outcome unknown) is the only answer that leaves the caller not knowing.
- The change and its record are both there or both missing.
- The chain has no gap, the head names the newest row with its hash, and every row links to the one before.
- No row has an epoch older than the row before it, or newer than the database's epoch.
- No record is both pending and in the chain.

At the end of each path the whole chain is verified.

### The paths

| Path | What it writes |
|---|---|
| Renewal | a lease's new expiry and its record |
| Issuance | a lease, its hop limits and the issuance record |
| ApprovalDecision | an approval's decision and its record |
| ApprovalCreation | an approval and its request record |
| ApprovalTake | an approval taken by a call, and the call's record |
| Charge | a call's charge and its record |
| Refund | a refund and its record |
| Labels | a tool result's labels and its record |
| Revocation | an admin revocation and its record |
| RevocationBySelector | a revocation by selector and its record |
| Promotion | the digests in force and the promotion record (a cluster change) |
| KeyCeiling | a dropped key's ceiling and the keys reload record (a cluster change) |
| Append | a record alone |
| PendingRevocation | a pending record, drained into the chain later |
| ExportCursor | an audit export cursor |
| Delivery | a checkpoint delivery row |
| NodeReport | a node's own row in `cluster_nodes` |

The first twelve are change units: the change and its record are one transaction. Append is the log's own append. The last four are plain writes.

### The faults

| Fault | What happens |
|---|---|
| None | No fault. This is the control cell. |
| LeaseLostBefore | The node loses its lease before the write begins. |
| LeaseLostInside | The node loses its lease inside the transaction, after the change and before the record. |
| LeaseLostBeforeCommit | The node loses its lease after every write, just before `COMMIT`. |
| LeaseLostAfter | The node loses its lease right after `COMMIT`. |
| TakeoverInside | Another node takes the epoch over while the transaction holds the share lock on the epoch row. The takeover waits for it. |
| ConnectionKilled | The transaction's backend is ended before the record. |
| LostBeforeCommit | The connection goes before `COMMIT` is sent. |
| CommitRefused | The server refuses the `COMMIT`. |
| AnswerLost | The `COMMIT` goes through and its answer is lost. |
| AnswerAndLookupLost | The answer is lost, and the lookup that would settle it fails too. |
| NotReplicated | The `COMMIT` comes back with the not-replicated warning. |
| LockTimeout | The epoch row is held, as a takeover holds it, past `lock_timeout`. |
| StatementTimeout | A statement waits past `statement_timeout`. |

### The results

Every cell passes. The table shows the answer each cell gave. All 12 change-unit paths have the same row.

| Path | None | LeaseLostBefore | LeaseLostInside | LeaseLostBeforeCommit | LeaseLostAfter | TakeoverInside | ConnectionKilled | LostBeforeCommit | CommitRefused | AnswerLost | AnswerAndLookupLost | NotReplicated | LockTimeout | StatementTimeout |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| The 12 change units | done | not applied | not applied | not applied | done | done | not applied | unknown | not applied | unknown | unknown | unknown | not applied | not applied |
| Append | done | not applied | not applied | not applied | done | done | unknown | unknown | not applied | unknown | unknown | unknown | not applied | not applied |
| PendingRevocation, ExportCursor, Delivery | done | not applied | not applied | not applied | done | done | unknown | unknown | not applied | unknown | n/a (1) | unknown | not applied | not applied |
| NodeReport | done | n/a (2) | n/a (2) | n/a (2) | n/a (2) | n/a (2) | unknown | unknown | not applied | unknown | n/a (1) | unknown | n/a (2) | n/a (2) |

1. A plain write looks nothing up after a lost answer. This cell is the same as AnswerLost.
2. A node report is not fenced: every node reports, leader or not.

"done" after LeaseLostAfter and TakeoverInside is the honest success the rules allow: the write committed before the node was deposed. In both cells the node's next write is refused, and the test checks that. A killed connection gives "unknown" for an append and a plain write: those writes do not know whether the backend ended before or after the `COMMIT`.

That is 238 cells: 227 that run and pass, and 11 that do not apply.

## The lock facts

ADR-0037 relied on two facts about Postgres locks that nobody had checked. `lock_facts.rs` checks them on the server the tests run against:

- Fact 1 holds. An `UPDATE ... WHERE` that waited for a row lock checks its `WHERE` again on the newest version of the row.
- Fact 3 does not hold. A `FOR SHARE` lock on a row that only share lockers hold is granted at once, even while an `UPDATE` waits for that row. So writes that keep overlapping could hold a takeover off. The takeover now takes a table lock first, and `a_takeover_is_not_starved_by_writes_that_arrive_after_it` checks that a write arriving after the takeover waits behind it.

## The TCP proxy

`proxy_faults.rs` puts a TCP proxy between one node and the database. The proxy can pass bytes, hold them (a peer that stops answering), or cut every connection. The test cuts the leader off just before the `COMMIT` of an append, while the append holds the share lock on the epoch row. It then checks four things:

- A second node's takeover waits for that transaction.
- The database ends the transaction at `idle_in_transaction_timeout`, and the takeover then goes through. With the timeout at 1 second, the wait stays under 6 seconds. With the timeout at 30 seconds, the wait is 30 seconds.
- The cut-off append commits nothing and does not answer success.
- Once the network is back, the deposed node's next append is refused and writes nothing.

## Random failovers against a model

`random_failovers_under_load_on_two_nodes_keep_the_model` and `..._on_three_nodes_...` run 24 random steps each. A step is one of these:

- issue a token;
- make a call (each lease may make 3 calls);
- revoke a lease;
- send a request to a node that is not the leader;
- fail over to another node;
- kill the leader's lease connection, then fail over.

A small reference model tracks what the acknowledged operations make true. After every step the test compares the model with the database (read outside any node) and with the leader:

- at most one node serves the database's epoch;
- the epoch is what the model says;
- a lease is revoked exactly when the model says;
- no counter is above the limit, and each counter equals the model's count and the number of allowed call records;
- the number of revocation records matches;
- the chain has no gap and links, and its epochs never go back;
- the leader's `GET /admin/audit/verify` answers `ok`;
- a request to a deposed node answers `503 not_leader`.

The last steps of a schedule take any kind of step it has not drawn yet, so every run has every kind of step.

The seed comes from the clock unless `ATTENUO_FAULT_SEED` is set. Each run prints its seed, and a failure message includes the step and the seed. `ATTENUO_FAULT_STEPS` sets the number of steps.

## Running it

Every command needs a throwaway database. Never point these tests at a database you keep.

```sh
# one Postgres: the matrix, the proxy test, the hook check, and the rest of the store's tests
export ATTENUO_TEST_POSTGRES_URL=postgres://attenuo@127.0.0.1:5432/attenuo_test
export PGPASSWORD=...
cargo test -p attenuo-audit --features postgres --test postgres
cargo test -p attenuo-audit --features postgres --test postgres fault_matrix -- --nocapture  # prints each row

# the server on Postgres: random failovers, the expiry watch, the re-ship rule, the held records
cargo test -p attenuo-server --features postgres --test cluster_postgres

# a primary and a streaming standby, made and removed by the script
scripts/pg-test-cluster.sh up /tmp/pgc
. /tmp/pgc/env
cargo test -p attenuo-audit --features postgres --test postgres_standby
scripts/pg-test-cluster.sh down /tmp/pgc
```

`just test-postgres-standby` runs the last four lines. The script needs `initdb`, `pg_ctl`, `pg_basebackup`, `psql`, `openssl` and `python3`. It uses the newest `/usr/lib/postgresql/*/bin`, or `$PG_BIN`. Postgres does not run as root, so as root the script runs the servers as `$PG_TEST_OS_USER` (default `postgres`). The cluster has TLS on, and `ATTENUO_TEST_POSTGRES_TLS_CA` names its CA.

### Replaying a seed

```sh
ATTENUO_FAULT_SEED=1796298311180673199 cargo test -p attenuo-server --features postgres \
  --test cluster_postgres random_failovers_under_load_on_three_nodes_keep_the_model -- --nocapture
```

The same seed gives the same schedule. Timing between threads can still differ, so a failure that depends on timing may need a few runs.

### The soak

```sh
ATTENUO_FAULT_SEED=1 ATTENUO_FAULT_STEPS=400 cargo test -p attenuo-server --features postgres \
  --test cluster_postgres -- --ignored random_failovers_soak --nocapture
```

The soak runs 400 steps on three nodes and takes about 90 seconds. It is `#[ignore]`, so CI does not run it.

## What the suite found

| Defect | Fix |
|---|---|
| A takeover could be held off for as long as the old leader's writes kept overlapping. Postgres grants a `FOR SHARE` lock on a row that only share lockers hold at once, ahead of a waiting `UPDATE`, so ADR-0037's fact 3 is false. | The takeover locks the `cluster_epoch` table in `EXCLUSIVE` mode before it raises the epoch. A write that arrives while it waits queues behind it, then finds the epoch moved and is refused. |
| An idle pooled connection whose backend had ended (after a database restart or a failover) was handed out, so the first call after it failed. | `PgConn::usable` lets the connection's task see a closed socket before the pool hands it out. |
| After a promotion the timeline stayed at its old value until the next checkpoint, because it was read from `pg_control_checkpoint()`. | The timeline is read from the name of the WAL file being written. |
| An import whose final `COMMIT` was not confirmed (a lost answer, a standby that did not confirm) said that only the marker was in (exit 3). | It reads the marker on a new connection and says what the target holds: the copy is in (exit 4, `not_confirmed`) or the import is unfinished. |

## What it does not cover

- **Benchmarks and the failover drill.** `attenuo-bench` against Postgres, and a drill in containers that times a failover against ADR-0037 section 2, are not built.
- **Some proxy faults.** The proxy covers a cut-off leader that holds the share lock. It does not cover delay, a cut in the middle of the `COMMIT` bytes, or a leader stopped past its TTL and resumed under load. The fault matrix covers the same outcomes with hooks (lost before `COMMIT`, answer lost, connection killed), and the server tests pause a leader's ticks.
- **The full history checker of plan PR 10, scope 2.** The model checks the rules about spend limits, revocations, records and the chain over the operations it makes. It does not make DPoP proofs, streams or forwards, so the rules on those (one DPoP proof across a takeover, no forward after a re-check) rely on the PR 7b tests.
- **A synthetic old reader, a transaction pooler, pool exhaustion, a slow signer, and a restore of an older snapshot.** Only the rollback detection part of a restore is covered: a promoted standby without the last commits is found rolled back.
- **Known limit: held records.** The takeover's held records are not in the promotion's transaction (PR 7b-2c, still owed). `known_limit_a_takeover_whose_held_records_fail_leaves_its_promotion_record` shows what that allows: a promotion record for an attempt that never served, with no reload records after it. The node did not serve in that attempt, and the next attempt writes its own promotion record.
- **Not in scope for PR 10.** The fork acknowledgement and the server config wiring (PR 11) are not covered.
