---
status: accepted
date: 2026-12-01
decision-makers: []
consulted: []
informed: []
---

# ADR-0038. The audit log latches when another process writes to it: checked inside each write transaction, fail closed until an operator acknowledges it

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
- B. Latch: write nothing more, refuse every append, signer pass and prune, until an operator acts.
- C. Take the other writer's head as the new one and go on (the "adopt" answer).

Where to check:

- D. Only in a periodic read (a timer or the readiness probe).
- E. Inside every write transaction, before its `COMMIT`.

## Decision Outcome

Chosen: B and E.

A and C have the same security result: the server goes on deciding with state that no longer covers the log, and its next checkpoint signs the other writer's records with this server's key. B is the fail-closed answer. Its cost is availability: the server refuses every decision that needs a record until an operator acknowledges the latch. That is what an operator wants when two writers share one log, and the other server (or the new leader) is still serving.

D leaves a window between the read and the next write. E has none, and costs nothing: an append already reads the head it chains onto in its transaction, so the check is one comparison.

### What is remembered

`SqliteAudit::with_single_writer` takes the head as it is when the server opens the log, unless the file holds a latch marker (below). After that the remembered head moves only with this store's own writes: the last entry of each append batch it commits, and the record of each prune it commits.

Tests also write through the store's own connection with `with_connection`. That hook is now behind the crate's `testing` feature, so the server and the CLI cannot call it. The head is checked before its closure runs, and what the closure leaves is taken as the store's own only when the closure changed rows and no other connection committed to the file meanwhile (`PRAGMA data_version` did not move). A row another process wrote during the call is never adopted. The review asked for the closure to run inside a `BEGIN IMMEDIATE` transaction opened after the check; that would hold the file's write lock and the write gate for as long as a test holds the connection, and several tests hold it on purpose while the lease store must still write. The `data_version` rule gives the same guarantee without that lock.

The latch is off unless turned on. The server turns it on for the one store it writes the log through, both for a file and for `:memory:`. Several stores may still share one file in tools and tests, as before.

### Where it is checked

Every write of the store that touches the log checks in the transaction that writes, before its `COMMIT`:

- Every append batch, under the connection's lock and the write gate: the head the batch chained onto (its first entry's seq minus one and `prev_hash`) must be the remembered head. Runs after the checkpoint signer's own check, so a changed row of this process still latches the signer, as before.
- A checkpoint signer pass reads the head in its first transaction, before it signs, and again in the transaction that stores its checkpoints: the pass lets the connection go while it signs, so another process can append meanwhile, and nothing is stored over its row.
- A prune reads the head in its read transaction and again in the transaction that deletes and signs. Each prune step (the background deletion of a committed prune) checks in its transaction too, so a latched store deletes nothing, and a prune made by another process on the file is not carried out: its record moved the head, so the step latches.
- Once latched, an append and a prune step are refused before they open a transaction. A prune opens its read transaction first and is refused before it runs any statement in it.

Two writes on the store's connection touch no log row and are not checked: the export cursors and marking an anchor shipped. They change nothing that the chain, a checkpoint or an anchor covers.

The check compares the whole link, seq and hash. So it latches when the head moved forward (an append or a prune of another process), when it moved back (rows deleted, or an older copy of the file restored under a running server), and when the head row was replaced with another of the same seq.

The check runs only when the store writes. An idle server with no checkpoint owed finds the other writer at its next write, not before. The signer's passes run at start-up, on wakes, and every second while failing, so a server that has a checkpoint owed or asked for finds it then.

### Latched

The batch, pass or prune that found it writes nothing. Every later append, pass and prune is refused with `AuditError::SingleWriterLatched { expected, found }` (the seqs), and a batch is not retried record by record. The record of a refused append is confirmed absent, so the pipeline refunds what the decision charged and gives back an approval it took, as for any other failed append. The store logs it once, at error level, with both seqs. The caller's diagnostics carry the fixed text, not the seqs.

### Across restarts

A latch that a restart clears is not fail closed: the next server would trust the file and sign checkpoints over the other writer's rows (its start-up signer pass owes them). So the latch is kept in the file:

- When the store latches, it writes a marker: one `audit_meta` row, key `single_writer_latch`, holding the expected and found seq and hash and the time, as JSON. It goes in its own small transaction with `synchronous=FULL` and touches no audit row. The latch closes inside a transaction that writes nothing, so a thread with its own connection writes the marker once that transaction is let go, after taking the write gate.
- The marker write is tried until it commits. The other writer may hold the file's write lock when the latch closes (the latch can close in a read transaction: the signer pass's first step, or a prune's read). Each try waits at most 1 s for the lock; the pause between tries starts at 50 ms and doubles up to 5 s. Each failed try is logged at error level, at most once a minute after the first. While the marker is not written, the gauge `audit_single_writer_marker_unwritten` is 1 and `AppendStats::single_writer_marker_unwritten` is true. When the store is dropped, the thread makes one last try with the usual 5 s busy timeout, and the drop waits for it at most 15 s, so shutdown stays bounded. If even that fails, the marker is lost and the error log says so.
- The first marker is kept. A later latch on the same file (another store that shares it latches too) inserts with `ON CONFLICT DO NOTHING`, so it does not overwrite the marker that is there.
- A store that turns the latch on and finds the marker starts latched: no append, no signer pass, no prune. The server is then not ready (`/readyz` 503, `checks.audit_single_writer` `"latched"`), the gauge is 1, and one error log says how to acknowledge it. A marker row that does not parse fails the open, so the server does not start; the command below can show and remove it.
- A running store reads the marker only when it opens. A marker added or removed later by someone else changes nothing until the next start.
- A store with the latch off ignores the marker. Tools that read the file (verify, export, backup) and tests that share it work as before, and leave the marker where it is. A backup of a latched file holds the marker, so it restores latched.
- A server that stops between the latch and the marker's commit (a crash, a kill) leaves no marker. Its next start trusts the file as before. That case cannot be detected from the file.
- Anyone who can write the file can delete the marker, and so clear the latch for the next start without a trace, or plant one, and so latch a healthy file at the next start. That is the same trust as changing the audit rows themselves: the marker guards against a second writer by mistake, not against someone who controls the file. The file's permissions and the signed checkpoints and anchors are what guard against that.

Acknowledging is an explicit act of the operator, never automatic. We chose an offline CLI command over a one-shot config key: the CLI already works on the file offline (`audit compact`, `audit backup`), a command leaves no setting behind that a later restart could act on again, and it can show what it is about to accept. `attenuo audit single-writer --db <file>` takes the server's lock file, so it refuses while a server runs. It prints the marker, the head now, and the rows after the server's head (up to 100; `audit export` on a copy shows them all). With `--acknowledge-head-seq <seq>`, where the seq must be the head seq now (the other writer may have gone on after the marker was written), it accepts the log as it is. Any other seq is refused and changes nothing. A marker row that does not parse is shown escaped and is removed only when `--acknowledge-unreadable` is given as well.

Acknowledging does not just delete the marker. In one transaction the command replaces it with an `audit_meta` row, key `single_writer_acknowledged`, that holds the marker's contents (or the SHA-256 of an unreadable one), the head seq and hash at acknowledgement, and the time. The next server that opens the file with the latch on appends one audit record from that row as its first write, and removes the row in the same transaction. The record is an admin record with tool `admin.audit.single_writer.acknowledge`, reason `single_writer_acknowledged` and the new `single_writer` field naming the expected and found seq and hash and the acknowledged head. So the chain itself says that a foreign range was accepted, and the signer then signs the other writer's rows with this server's key, under a checkpoint that also covers the acknowledgement.

The order is guaranteed. The store writes the record when it opens, before the server builds its signer task. If that write fails, the row stays, the store keeps a flag, and every signer pass, prune and prune step is refused while the flag is set; the next append writes the acknowledgement record first, in its own transaction, and clears the flag. So no checkpoint is signed over the foreign range before the record is in the log.

What callers see:

- A decision: denied with `audit_error`, as for any record that cannot be written.
- A route: 500 `server_error` with the new code `audit_single_writer_latched` and a fixed detail (no seq, SR-43). A new code, because no existing one stays true: `audit_signer_latched` says a row this server wrote was changed and that appends go on to the bound; `audit_outcome_unknown` says the record may be in the log. The status is 500, not 503: retrying the same server does not help, and the condition lasts until an operator acts.
- An admin change: `admin_action_not_audited`, as for any failed audit append.
- `/readyz`: 503, with `checks.audit_single_writer` `"latched"`, also after a restart until an operator acknowledges it. This differs from the signer latch, which only sets `"degraded"`: a signer-latched server can still append up to its bound, a single-writer-latched one can append nothing.
- Metrics: the gauge `audit_single_writer_latched` (0 or 1), and `audit_single_writer_marker_unwritten` (1 while the marker is still being written).

### Commits with an unknown outcome

A batch whose `COMMIT` failed and that the store could not show absent may be in the log. The store keeps it as unsettled: the head it chained onto and its own last `(seq, entry_hash)`. When a check finds the head at the last link of an unsettled batch that chained onto the remembered head, the batch did commit: it is this store's own, so the remembered head moves there and nothing latches. A commit that succeeds later takes the same seqs, so the unsettled batches can no longer appear and are forgotten. A prune whose `COMMIT` failed is kept the same way; a prune that failed before its `COMMIT` wrote nothing and leaves nothing to keep. An entry hash covers the seq, the previous hash and the record (which has a fresh id), so another writer's row cannot match by chance. A batch confirmed absent leaves nothing to keep.

### Postgres

The epoch fence of ADR-0037 section 2 is the main guard there: a deposed leader's write fails `fenced`. The same check carries over as a second line: the append already locks and reads `audit_head` in its transaction, and compares it with the remembered head. `SqliteAudit` holds the rule today. The Postgres lease store exists now behind the `postgres` feature, but its audit log does not yet; that store will need the same few lines, and the marker, when it appends.

### Consequences

- Good: a second writer is found at the first write after it, with nothing of this server written past it, and the server stops deciding instead of signing over records it did not write.
- Good: no new query on the append path; the signer pass and prune add one indexed read each.
- Bad: a false latch stops a server until an operator acknowledges it. The rule is exact (hash equality on this store's own writes), and the cases that look like another writer but are not (an unknown commit outcome of an append or a prune, a prune of this store, the tests' `with_connection`) are each handled and tested.
- Bad: the latch does not see a writer that only rewrites rows below the head without moving it. The signer's check covers rows this process wrote that no checkpoint covers yet; `attenuo audit verify` covers the rest.
- Neutral: a restart with no marker trusts the file as it stands, as the signer latch does. A latch whose marker was written survives the restart.
- Breaking for Rust callers: `AuditError` has a new variant, `AppendStats` two new fields, `DecisionRecord` a new field `single_writer` (type `SingleWriterInfo`), and `SqliteAudit::with_connection` needs the `testing` feature.
- Breaking for older verifiers: a log that holds an acknowledgement record does not verify with an older `attenuo audit verify`, which does not know the `single_writer` field and so hashes the record without it. An older server ignores the marker and the acknowledgement row.

## More Information

- Code: `crates/attenuo-audit/src/sqlite/single_writer.rs` and `latch_marker.rs`, tests in `single_writer_tests.rs` and `signer_tests.rs`; the server's in `crates/attenuo-server/tests/ops.rs`, `outcome_unknown.rs` and `src/authz/outcome_unknown_tests.rs`; the command's in `crates/attenuo-cli/tests/audit_single_writer.rs`.
- Command: [`attenuo audit single-writer`](../reference/cli.md#audit-single-writer---db-path).
- Operations: [When another process writes to the audit log](../guides/deploying.md#when-another-process-writes-to-the-audit-log).
