---
status: proposed
date: 2026-12-01
decision-makers: []
consulted: []
informed: []
---

# ADR-0038. The audit log latches when another process writes to it: checked inside each write transaction, fail closed until a restart

## Context and Problem Statement

The server assumes it is the only writer of its audit log. Its in-memory state depends on that: the run lock that serialises a run's budgeted decisions, the replay caches that make a credential single use, and the loaded policy set all cover only the records this process writes. The single-writer fence ([deploying](../guides/deploying.md#one-process-per-file)) keeps a second server off the same SQLite file at start-up. It is an advisory lock, though, so it does not stop every writer: a filesystem whose locks do not work (`allow_network_filesystem`), `sqlite3` or another tool run by hand, or, once [ADR-0037](0037-postgres-and-high-availability.md) is built, an old leader that keeps running after a standby took over.

What the SQLite store does today when another process appends: every append reads the head inside its `BEGIN IMMEDIATE` transaction, and `seq` and `entry_hash` are unique, so the chain cannot fork; a second write at the same seq fails. The store then chains its next record onto the other writer's rows and goes on. The checkpoint signer's check (ADR-0035 amendment) does not stop it: that check asks whether rows this process wrote still hold their hashes, and rows added past them change nothing it looks at (`check_commit` reads the remembered row and finds it intact). So the server keeps deciding, and signs checkpoints over the other writer's records, while its own state no longer covers the log.

## Decision Drivers

- Fail closed: a server that cannot vouch for its log makes no decision that needs a record.
- No window: the check and the write that depends on it are one transaction.
- Never fork the chain, and never overwrite, delete or "repair" the other writer's records. They are evidence.
- A record this server wrote but could not confirm (an unknown commit outcome, ADR-0037 section 10) is not another writer's.
- Cheap: no extra query on the append path.
- The same rule must carry over to the Postgres store.

## Considered Options

On finding a head that is not its own:

- A. Go on, chaining onto the other writer's rows, and only log and count it.
- B. Latch: write nothing more, refuse every append, signer pass and prune, until a restart.
- C. Take the other writer's head as the new one and go on (the "adopt" answer).

Where to check:

- D. Only in a periodic read (a timer or the readiness probe).
- E. Inside every write transaction, before its `COMMIT`.

## Decision Outcome

Chosen: B and E.

A and C have the same security result: the server goes on deciding with state that no longer covers the log, and its next checkpoint signs the other writer's records with this server's key. B is the fail-closed answer. Its cost is availability: the server refuses every decision that needs a record until someone restarts it. That is what an operator wants when two writers share one log, and the other server (or the new leader) is still serving.

D leaves a window between the read and the next write. E has none, and costs nothing: an append already reads the head it chains onto in its transaction, so the check is one comparison.

### What is remembered

`SqliteAudit::with_single_writer` takes the head as it is when the server opens the log: a restart trusts the file. After that the remembered head moves only with this store's own writes: the last entry of each append batch it commits, the record of each prune it commits, and the head that `with_connection` (the store's own connection, used by tools and tests) leaves. Before such a call runs, the head is checked, so another writer's row is not taken as the store's own.

The latch is off unless turned on. The server turns it on for the one store it writes the log through, both for a file and for `:memory:`. Several stores may still share one file in tools and tests, as before.

### Where it is checked

- Every append batch, in its transaction, under the connection's lock and the write gate: the head the batch chained onto (its first entry's seq minus one and `prev_hash`) must be the remembered head. Runs after the checkpoint signer's own check, so a changed row of this process still latches the signer, as before.
- Every checkpoint signer pass and both transactions of a prune read the head in their transaction and compare it too, before anything is signed or written. The signer's passes run at start-up, on wakes, and every second while failing, so an idle server that has a checkpoint owed or asked for also finds the other writer.
- Once latched, an append is refused before it opens a transaction.

### Latched

The batch, pass or prune that found it writes nothing. Every later append, pass and prune is refused with `AuditError::SingleWriterLatched { expected, found }` (the seqs), and a batch is not retried record by record. The record of a refused append is confirmed absent, so the pipeline refunds what the decision charged, as for any other failed append. Nothing clears the latch but a restart. The store logs it once, at error level, with both seqs.

What callers see:

- A decision: denied with `audit_error`, as for any record that cannot be written.
- A route: 500 `server_error` with the new code `audit_single_writer_latched` and a fixed detail (no seq, SR-43). A new code, because no existing one stays true: `audit_signer_latched` says a row this server wrote was changed and that appends go on to the bound; `audit_outcome_unknown` says the record may be in the log. The status is 500, not 503: retrying the same server does not help, and the condition lasts until an operator acts.
- An admin change: `admin_action_not_audited`, as for any failed audit append.
- `/readyz`: 503, with `checks.audit_single_writer` `"latched"`. This differs from the signer latch, which only sets `"degraded"`: a signer-latched server can still append up to its bound, a single-writer-latched one can append nothing.
- Metrics: the gauge `audit_single_writer_latched` (0 or 1).

### Commits with an unknown outcome

A batch whose `COMMIT` failed and that the store could not show absent may be in the log. The store keeps it as unsettled: the head it chained onto and its own last `(seq, entry_hash)`. When a check finds the head at the last link of an unsettled batch that chained onto the remembered head, the batch did commit: it is this store's own, so the remembered head moves there and nothing latches. A commit that succeeds later takes the same seqs, so the unsettled batches can no longer appear and are forgotten. A prune whose transaction failed is kept the same way. An entry hash covers the seq, the previous hash and the record (which has a fresh id), so another writer's row cannot match by chance. A batch confirmed absent leaves nothing to keep.

### Postgres

The epoch fence of ADR-0037 section 2 is the main guard there: a deposed leader's write fails `fenced`. The same check carries over as a second line: the append already locks and reads `audit_head` in its transaction, and compares it with the remembered head. `SqliteAudit` holds the rule today; the Postgres store will need the same few lines when it appends.

### Consequences

- Good: a second writer is found at the first write after it, with nothing of this server written past it, and the server stops deciding instead of signing over records it did not write.
- Good: no new query on the append path; the signer pass and prune add one indexed read each.
- Bad: a false latch stops a server until restart. The rule is exact (hash equality on this store's own writes), and the cases that look like another writer but are not (an unknown commit outcome, a prune of this store, `with_connection`) are each handled and tested.
- Bad: the latch does not see a writer that only rewrites rows below the head without moving it. The signer's check covers rows this process wrote that no checkpoint covers yet; `attenuo audit verify` covers the rest.
- Neutral: a restart trusts the file as it stands, as the signer latch does. The operator stops every writer and looks before starting one server again.
- Breaking for Rust callers: `AuditError` has a new variant, and `AppendStats` a new field.

## More Information

- Code: `crates/attenuo-audit/src/sqlite/single_writer.rs`, tests in `single_writer_tests.rs`, and the server's in `crates/attenuo-server/tests/ops.rs` and `outcome_unknown.rs`.
- Operations: [When another process writes to the audit log](../guides/deploying.md#when-another-process-writes-to-the-audit-log).
