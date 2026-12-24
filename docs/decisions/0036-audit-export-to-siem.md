---
status: proposed
date: 2026-11-29
decision-makers: []
consulted: []
informed: []
---

# ADR-0036. Audit records stream to a SIEM from a durable cursor per sink, behind the signed log and outside the request path

## Context and Problem Statement

Every decision attenuo makes is in its audit log: a hash-chained, signed SQLite file on the server's host. A security team does not look there. It looks at its SIEM (Splunk, Microsoft Sentinel, Elastic, or a collector that takes HTTP). Today the only ways out are `attenuo audit export` (a file, by hand or by a cron job), `GET /admin/audit/export`, and `[audit.sink]`, which ships signed checkpoints, not records. The roadmap item "Audit log to a SIEM" asks for the records themselves to arrive where the team already looks.

The export must not weaken what the log is for. The log is the source of truth, and a decision is answered only once its record is committed. A SIEM that is slow, down or refusing must never hold up or fail a decision, and the export must not lose records quietly: a gap in what the SIEM holds must be visible to the SIEM, to the operator, or to both. How should records leave the host?

## Decision Drivers

- The local log stays the source of truth. The export only reads committed records and never writes the log.
- The export is never in the request path. A dead or slow receiver costs a decision no wait and no error, and the export holds no lock across a network call. The export does share the database with the append path: its own cursor writes take the write gate for one short commit each, and its reads and syncs use the same disk. That is a small cost, measured below, not none.
- At least once, in order, per sink. A restart or an outage resumes where delivery stopped, without a gap.
- A receiver can tell a gap from a duplicate on its own, from what each record carries.
- Pruning (ADR-0015) must not delete what a configured sink has not delivered, unless the operator chose a bound on how far a sink may hold the log back. Then records lost that way are counted and recorded, and said loudly.
- Secrets (a Splunk HEC token, an HMAC key, a bearer token) never sit in the config file, never appear in logs, errors, metrics or debug output, and their files follow the rule of every other secret file.
- The exported record is the record the log holds, with no more in it. The log holds no argument values and no key material, and the export adds none.
- No new dependency.

## Considered Options

- A. Send each record from the append path, as it is committed.
- B. A follower per sink: a background thread reads committed records by sequence number from a cursor stored in the database, sends a batch, and moves the cursor once the receiver accepted it.
- C. Write the records to a JSON Lines file and leave shipping to an agent the operator runs (Fluent Bit, Filebeat, a Splunk forwarder).
- D. Put records on the queue of `[audit.sink]`, as checkpoints are.
- E. Send records as OpenTelemetry logs next to the traces of ADR-0012.

## Decision Outcome

Chosen option: B. It is the only option that keeps the export out of the request path and still gives at-least-once delivery that survives a restart, and its cursor lives in the same file as the log, so the prune guard can read it in the prune's own transaction.

### What runs, and where

- **Configuration.** One `[[audit.export]]` table per sink, each with a `name` (letters, digits, `-` and `_`, at most 64; unique). The name is the cursor's key: renaming a sink starts a new cursor. The section is read at start only. A reload route does not read it, and changing it takes a restart. This is the rule for `[audit.sink]` and `[[upstreams]]` too.
- **One thread per sink**, with its own single-threaded Tokio runtime, as `[audit.sink]` has. It holds a weak reference to the log, so a stopped server's store is not kept open by it. Nothing on the request path calls it or waits for it. The only lock it shares with the append path is the write gate, for its own short cursor commits, never across a network call or a sync.
- **What it reads.** Committed records only, through the log's read connection, by sequence number: up to `max_batch_records` records after the cursor. It looks for new records every `poll_interval_ms` (default 1000). A wake-up from the append path was not added, on purpose: it would be a call from the request path into the export.
- **The batch.** Records are filtered (`kinds`), encoded, and added to the batch while it stays under `max_batch_bytes`. A record larger than the limit by itself goes out alone, so a batch always makes progress. Records the filter leaves out are not sent, and the cursor moves past them all the same.
- **Durable before sent.** With `[audit] durability = "normal"`, a committed record may still be only in the operating system's cache. Before a batch is sent, the sink writes `inflight_through` (the last seq of the batch) to its cursor row in an ordinary commit, lets go of the write gate and the writer connection, and then syncs the WAL file (`fsync` of `<db>-wal`, the step `wal.rs` already uses before a checkpoint). In WAL mode every commit is appended to that file, so the sync puts the marker and every earlier record on disk before a record leaves the host. Without this, a power loss could take back records the SIEM already holds, and the next records would reuse their seq numbers with other hashes. The same marker tells a restarted server that the batch may have arrived (see duplicates below). The cost is one sync per batch, on the sink's thread, with no lock held. With `durability = "full"` every commit is synced already and the extra sync is skipped. A commit that a WAL checkpoint has already copied into the database file is covered too: SQLite syncs the WAL before a checkpoint and the database file after it, before it starts the WAL again, so such a record was on disk before the sync. The step fails closed: if the mark or the sync fails (the WAL file cannot be opened or synced, or is missing, which an open store in WAL mode never is), nothing is sent, and the sink counts it as a failure, shows it as its last error and backs off, as for a failed delivery.
- **Delivered.** Once the receiver accepts the batch, the sink commits the cursor: `delivered_seq` (every record at or below it is done: sent, or left out by the filter), the entry hash there, and `last_sent_seq` (the last record actually sent). A batch the receiver refuses is sent again, the same records in the same order, after a backoff (`initial_backoff_ms` doubling to `max_backoff_seconds`, each wait drawn between half and all of it). A batch is never skipped: a receiver that keeps refusing one holds the sink there, and the sink reports itself degraded (see Operating it). The lag in records and in seconds is computed again before each retry, and while the sink is halted, so the metrics and the status move while the sink waits, not only when a batch succeeds. A store error (a read, the mark or the cursor commit) is counted, shown and backed off the same way. A sink that is caught up (nothing left after its cursor) has no failure left: its count of failures and its last error are cleared, also after a batch it was retrying was given up because a prune passed it.
- **Shutdown.** On a shutdown signal the sinks get the shared grace of the other queues (`SINK_SHUTDOWN_GRACE`, 5 seconds) to deliver what was committed before the signal. A request still in flight at the deadline is cut. What was not delivered goes out after the next start, from the cursor.

### The cursor table: schema version 9

Migration 9 adds `audit_export_cursors`, one row per sink name: `delivered_seq`, `delivered_hash`, `last_sent_seq`, `inflight_through`, `pending_dropped`, `dropped_total`, the last drop (`from`, `through`, `at`), `max_lag_records`, `active`, `delivered_at`, `created_at` and `blind_key` (see omitted arguments below). The migration runs on every file at its first start with this version, also when no sink is configured; it then only adds the empty table. At start the server marks the configured sinks active, with their `max_lag_records`, and every other row inactive. An inactive row is kept, so a sink taken out of the config and put back resumes. Only active rows hold back a prune.

A new sink starts where `start` says: `"beginning"` (the default) at the first record the log still holds, or `"now"` after the head at its first start. `start` is read only when the row is created. Renaming a sink creates a row, so the new name starts by its own `start`: with `"beginning"` the receiver gets the whole log again under the new name (duplicates by seq, which it drops after the `entry_hash` check below); with `"now"` it gets only records after the rename, and records the old name had not delivered are not sent under the new one. The old name's row stays, inactive. The new name also has a new blind key, so with `omit_arguments` its blinded hashes are not the old name's.

A file at version 9 is refused by an older build (`SchemaTooNew`), as for every migration.

### What a record looks like on the wire

The line for a record is the line `attenuo audit export` writes for it, `{"entry_hash", "prev_hash", "record", "seq", "type": "entry"}`, in RFC 8785 canonical JSON, with one more member, `stream`:

```json
{"entry_hash":"…","prev_hash":"…","record":{…},"seq":42,
 "stream":{"format":"attenuo-audit-stream-v1","prev_seq":41,"sink":"siem"},"type":"entry"}
```

- `stream.prev_seq` is the seq of the record this sink sent before this one (0 for its first). A receiver that keeps the last seq it got from a sink knows: `prev_seq` equal to it is the next record; `seq` at or below it is a duplicate if its `entry_hash` is the one stored for that seq, and an alarm if not; anything else is a gap. This works with a `kinds` filter too, where seq numbers skip by design.
- Without a filter and without `omit_arguments`, `prev_hash` of a record equals `entry_hash` of the one before, and each `entry_hash` can be recomputed from `seq`, `prev_hash` and `record` with any RFC 8785 implementation (construction `attenuo-audit-entry-v2`). Lines collected by the receiver with a header line in front are an export that `attenuo audit verify --file` reads; `stream` is ignored there.
- `stream.dropped`, on the first record after a drop (see pruning below): how many records the prune deleted before this sink delivered them.
- `stream.omitted`, with `omit_arguments`: the paths of the members it removed from this record, sorted, from `"approval.call_hash"`, `"arguments_digest"`, `"budget"`, `"labels.untrusted_args"` and `"usage"`. A record that held none of them has no `stream.omitted`.
- With `omit_arguments` the line has no `entry_hash` and no `prev_hash`, but `blinded_entry_hash` and `blinded_prev_hash`, and `stream.hashes` is `"blinded-hmac-sha256"` (see omitted arguments below).
- `stream.blinded`, with `omit_arguments`: the paths of the record's own members whose hash it blinded, sorted (see omitted arguments below). A record that held none has no `stream.blinded`.

Two formats carry these lines:

- **`format = "webhook"`**: `POST` of the lines, one per record, `Content-Type: application/x-ndjson`, with `X-Attenuo-Export-Sink`, `X-Attenuo-Export-First-Seq`, `X-Attenuo-Export-Last-Seq` and `X-Attenuo-Export-Records`. Any 2xx is accepted, with any body: the webhook has no answer format, so the sink trusts the status code. A proxy or gateway in the way that answers 2xx without passing the batch on makes the sink count the batch as delivered; the receiver sees that as a gap through `prev_seq`. An option to require a given answer body was left out to keep the webhook simple. Optional `Authorization: Bearer` (`token_env` or `token_path`) and an optional signature (`hmac_secret_env` or `hmac_secret_path`, at least 32 bytes): `X-Attenuo-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<body>">`. This is the scheme `[approvals.notify]` and `[leases.notify]` already use, so one receiver checks both the same way. The timestamp is made at each attempt, so a retry has a fresh one. A receiver should refuse a timestamp more than 300 seconds from its own clock and must compare the signature in constant time. Within that window a replayed batch is a duplicate, which the receiver already drops by seq. The signature covers the body, not the headers, so the receiver takes seq numbers from the body. The sink's name and the format are in the body (`stream.sink`, `stream.format`), so they are signed too; the signed string was kept as `"<t>.<body>"` so that a receiver of `[approvals.notify]` checks this one with the same code. Use a different key for each sink and for `[approvals.notify]`, so that a key that leaks from one receiver cannot sign for another.
- **`format = "splunk_hec"`**: `POST` to the HTTP Event Collector URL the operator gives (normally `https://<host>:8088/services/collector/event`), `Authorization: Splunk <token>` (required, `token_env` or `token_path`). The body is one HEC event object per record, separated by newlines: `{"event": <the line above>, "time": <the record's time in Unix seconds, to the millisecond>, "source", "sourcetype", "host", "index"}`, where `source` defaults to `attenuo`, `sourcetype` to `attenuo:audit`, and `host` and `index` are left out unless set. A batch counts as delivered only on a 2xx whose body is JSON with an integer `code` of 0. A receiver that claims to be HEC-compatible but answers without `code` is never taken as delivered: the sink retries the batch for as long as that lasts, visibly (failures, last error, degraded). A 2xx with any other body (not JSON, no `code`, a `code` that is not an integer, or a `code` other than 0) is a failure and the batch is sent again, because a page from a load balancer or a wrong path can answer 2xx without anything having reached an index.

Not done here, and documented as follow-ups:

- **Elastic Common Schema or OCSF field names.** A correct mapping of each record kind to ECS `event.*` categories or to OCSF classes needs the published schemas at hand, which this change was made without. A mapping that is almost right would put records in the wrong place in a SIEM's detections, which is worse than none. Elastic takes the webhook lines through an Elastic Agent HTTP endpoint input or a Logstash `http` input, with the record's own field names.
- **Microsoft Sentinel.** Its supported way in is the Azure Monitor Logs Ingestion API, which needs an Entra ID access token (client credentials, refreshed about every hour) and a data collection rule. A static bearer token does not do that, so the generic webhook cannot reach Sentinel directly. It is reached through something in between that takes the webhook and forwards to the Logs Ingestion API (an Azure Function, Logstash with its Sentinel output, Fluent Bit or Cribl). A native sink is a follow-up.
- **Checkpoints in the stream.** `[audit.sink]` ships them already; a receiver that wants to verify signatures takes both.
- **Splunk indexer acknowledgement.** The sink sends no `X-Splunk-Request-Channel` and does not poll for acks. With acknowledgement on for the token, Splunk refuses the request (see unverified facts). Use a token without it. At-least-once then rests on HEC's own answer.

### Pruning and the maximum lag

ADR-0015's guards gain one, `export_behind` (409): a prune through `B` is refused while an active sink's `delivered_seq` is below `B`. `GET /admin/audit/prune/plan` limits its boundary the same way (`limited_by: "export_behind"`), and so the automatic prune skips with that reason. The guard reads the cursor rows inside the prune's transaction, under the write gate, so a sink cannot fall behind between the check and the commit.

`max_lag_records` (unset by default) is the operator's explicit bound. With it, a sink holds a prune back only to `head - max_lag_records`. A prune past the sink's cursor then deletes records the sink never delivered. In the prune's own transaction each such sink's cursor moves to `B`, and the number of records skipped is added to `dropped_total` and to `pending_dropped`, with the range and the time. The next record the sink sends carries `stream.dropped`, the server logs an error naming the sink and the range, and `attenuo_audit_export_dropped_records_total{sink}` counts it. The status route shows the last drop. The count is of records of every kind. A batch the sink is retrying when the prune commits is given up before its next attempt, so pruned records are not sent after the drop is counted. A batch whose request is already on its way when the prune commits may still arrive; its records are counted as dropped all the same, so the count errs high (it is an upper bound). The count also errs high when the receiver already held some of the pruned records, from a batch whose answer was lost before the cursor commit: `stream.dropped` and the metric are an upper bound on what the receiver lacks, and the receiver's own `prev_seq` check tells it exactly what it is missing.

A sink that was inactive during a prune (taken out of the config, then put back) finds records gone below its cursor. It counts and reports them the same way before it sends anything. If another prune passes it after it is put back and before its first step, that prune counts every record after its cursor, those of the earlier prune included.

A prune that a sink holds back is visible: each refused or skipped prune increments `attenuo_audit_export_prune_holds_total{sink}` for the sink that lets a prune go least far (the sink the refusal names, since the guard compares that same bound), logs a warning naming it, and sets its `prune_held_at` in the status route, next to `prune_allowed_through` (the highest seq a prune may reach for that sink now).

### Safety checks the sink makes before it sends

- The first record after the cursor must have the seq after it and `prev_hash` equal to the cursor's hash. If not, the log under the cursor is not the one the sink was delivering (a cursor ahead of the head, a cursor row copied from another file, or an edited file). Before it halts, the sink reads its cursor again, so a cursor that moved in the meantime (a prune that counted a drop) is not taken for a broken log. If the mismatch stays, the sink stops (`halted`), logs an error, and sends nothing more until the operator acts: rename the sink to start a new cursor, or restore the file the cursor belongs to.
- This check does not catch a restored backup. The cursor rows are in the same file as the log, so a backup restores them too, and they match the log they came with. The sink then sends again from the cursor of the backup: first records the receiver already has, with the same `entry_hash`, and then the records written after the restore, which take seq numbers the receiver may also already have, from the history that was lost, with other hashes. So the sink can send a second history under seq numbers the receiver holds, and it is the receiver that must notice. A receiver that holds a seq must compare the new line's `entry_hash` with the one it stored and raise an alarm when they differ, not drop the line as a duplicate; and for a line whose seq follows one it holds, it should check that `prev_hash` equals the stored `entry_hash`. The guide gives these rules.
- A random log identity (a `log_id` written once into the file and carried in each line) was considered and left out. It would be restored with the backup and so would not tell a restored log from the original; the `entry_hash` comparison above does.

### Transport and secrets

- **URL.** `https://` only, with a host and no user info (`user:pw@` is refused, so a credential cannot sit in the URL). Plain `http://` only to a literal loopback address (`127.0.0.0/8` or `[::1]`). `localhost` is a name, which a resolver can map elsewhere, so it is refused for `http://`. There is no `allow_insecure_http`: a security log and its token do not cross a network in cleartext.
- **SSRF.** The URL is operator configuration and is trusted as such: the server sends to whatever host it names, private addresses included. Only the person who writes the config file chooses it; nothing in a request or a record can change it. The URL is never logged in full, only its host.
- **TLS.** The built-in web PKI roots, plus the certificates of `ca_pem_path` when set. A client certificate with `client_cert_pem_path` and `client_key_pem_path` (both or neither; the key file is a secret file). No environment proxy (`HTTPS_PROXY` and the like are not used): where the security log goes is said by this config alone.
- **Requests.** No redirect is followed: a 3xx is a failure, and the batch is sent again to the configured URL. A request times out after `timeout_seconds`, connecting after at most 10 seconds of it. At most 64 KiB of an answer is read; a longer answer is a failure, also with a 2xx, because a collector does not answer a batch with a page of that size (a login page or a proxy in the way does).
- **Secrets.** Each secret comes from an environment variable (`*_env`, which holds the variable's name) or a file (`*_path`), never from the config file: the section has no key that could hold one, and an unknown key refuses to start without the value being quoted. The rules are those of `[upstreams.credential]` (ADR-0030), on the same code: the variable's name is checked and never printed, a token is printable ASCII of at most 4096 bytes, a file follows the rule of the TLS private key file (owned by the server's user with mode at most `0600`, or by root with mode at most `0640`). A secret is read once, at start; a new one takes a restart. It is held in zeroed-on-drop memory, sent in a header marked sensitive, and is in no log line, error, status answer, metric or `Debug` output.

### What is exported

The record the log holds, by default every kind. The log stores arguments only as `arguments_digest`, results only as a digest, size and label, and approvals only as a call hash: no argument value, no result content and no key material is in a record, and so none is in the export. `[logging] redact_subjects` applies to log lines and not to the audit log, so the export carries the subject as the log does; the SIEM is where the team finds the user.

- `kinds = [...]`: only these record kinds. The others still move the cursor.
- `omit_arguments = true`: remove, whole, every member of the record that holds or is computed from a call's arguments: `arguments_digest`, `approval.call_hash`, `budget` (argument names, and the amounts used, requested and allowed), `usage` (counts and amounts summed from arguments, per window) and `labels.untrusted_args` (argument names). The rest of `approval` and `labels` stays. Each line lists what it lost in `stream.omitted`. A digest of a small argument (an amount, a recipient from a short list) can be found by trying values, and a budget amount is an argument value, so a SIEM that should not learn them gets none of these.
- **Blinded hashes.** Removing those members is not enough on its own. `entry_hash` is an unsalted SHA-256 over `seq`, `prev_hash` and the whole record, and everything else in it is in the line: a reader could guess the arguments, put back the members they make, hash the record and compare (a test does this with 30 guesses). So with `omit_arguments` the line carries no plain hash. It carries `blinded_entry_hash` and `blinded_prev_hash`, each HMAC-SHA256 of the hash's hex text under the sink's blind key, and `stream.hashes: "blinded-hmac-sha256"`. The key is 32 random bytes made when the sink's cursor row is created and kept in that row (column `blind_key`); it is never exported, logged, or shown on the status route. Whoever can read the database file has the full records already, so keeping the key there gives nothing away.
- **Hashes inside a record.** Some records carry hashes of the chain in their own members: the record of an acknowledged single-writer latch ([ADR-0038](0038-single-writer-latch.md)) names the expected, found and acknowledged heads by their entry hashes, and the records that turn tenancy on name the other chain's head and genesis. A plain entry hash there gives a reader what the line's own `entry_hash` would: a value to check guesses at the omitted members of the record it names. So with `omit_arguments` every such member is blinded under the same key, and so is every other digest a guess could be checked against (`result.digest`, `id_jag_ceiling.claims_digest`, `chain_digest`): `single_writer.expected_hash`, `found_hash`, `head_hash` and `unreadable_marker_sha256`; `tenancy.platform_genesis`, `default_head_hash`, `platform_first_hash` and `marker`; `result.digest`; `id_jag_ceiling.claims_digest`; `chain_digest`. Each line lists them in `stream.blinded`. `chain_digest` is `sha256_json` of the token chain (`Chain::digest`): it is not signed and covers each token's capabilities and constraints, so a reader who guesses a chain could check the guess against it. The blind key belongs to one sink of one chain (the default chain, a tenant's chain, or the platform chain each have their own), so a blinded hash matches only lines of the same chain. Within one chain a blinded entry hash equals the `blinded_entry_hash` of that entry's line, so the receiver can still follow a single-writer acknowledgement to the heads it names, which are of its own chain. The tenancy members that name the other chain do not match it: `tenancy.default_head_hash` on the platform chain's first record, and `tenancy.platform_first_hash` and `tenancy.platform_genesis` on the default chain's record. The function that does this names every member of the record, with no wildcard, so a member added later does not compile until it is placed as kept, removed or blinded. (Before, only the members listed above for removal were handled, and these hashes left in clear: finding D of an outside audit.)
- **What a receiver of blinded lines can check.** That the lines link (`blinded_prev_hash` of a line is `blinded_entry_hash` of the line before, with no filter), gaps and duplicates by `seq` and `stream.prev_seq`, and, for a seq it already holds, whether the new line's `blinded_entry_hash` is the stored one (the restored-backup alarm). It cannot recompute a record's hash, and so cannot check a line against the server's signed checkpoints or with `attenuo audit verify`. An auditor with the database file can: it holds the key, so it can recompute each blinded value from the log and compare. Renaming a sink gives it a new key.
- **What omitting does not cover.** On a `tool_result` record, `result.digest` and `result.size` stay: they are of the tool's answer, and a tool that echoes its input makes them depend on the arguments. A receiver that must not learn arguments should leave out `tool_result` records with `kinds`, or treat those members as sensitive.

### Operating it

- **Metrics**, labelled `sink` (the configured name, a fixed set): `attenuo_audit_export_records_delivered_total`, `attenuo_audit_export_failures_total` (failed attempts), `attenuo_audit_export_dropped_records_total` (from the file, so it survives a restart), `attenuo_audit_export_lag_records` (head minus `delivered_seq`), `attenuo_audit_export_lag_seconds` (age of the oldest record not delivered, 0 when none), and `attenuo_audit_export_delivered_seq`.
- **`attenuo_audit_export_prune_holds_total`**, labelled `sink`, counts prunes (manual or automatic) refused or skipped because that sink had not delivered the records.
- **A sink is degraded** while it is `halted` or `failed` (its thread stopped on an internal error, which is caught and shown rather than ending silently), after `DEGRADED_AFTER_FAILURES` (5) failed attempts in a row, or while its lag in seconds is above `degraded_lag_seconds` (default 300). Five failures in a row cover a receiver that is down while records are still fresh; with the default backoff they take about 8 seconds. The server logs once when a sink becomes degraded and once when it recovers, not on every probe.
- **`/readyz`** adds only `checks.audit_export` (`ok` or `degraded`) and sets the top-level `degraded`. It names no sink and shows no lag, since `/readyz` is for load balancers and probes; the details are on the admin route below. It never makes `/readyz` fail: a SIEM outage is not a reason to take the authorization plane out of a load balancer.
- **Store errors**, like failed deliveries, count toward `consecutive_failures` and set `last_error`.
- **`GET /admin/audit/export/sinks`** (role `viewer`) answers each configured sink's cursor, lag, state (`starting`, `ok`, `retrying`, `halted`, `stopped` or `failed`), last error (a message without the URL or a secret), possible duplicates after a restart, drops, `prune_held_at` and `prune_allowed_through`, plus inactive cursor rows.
- **The serialized config** shows only the URL's scheme, host and port, with any path, query or fragment replaced by `/[redacted]` and no user info, since some collectors take a token in the path or the query. `Debug` output shows the host only.

### Duplicates

At least once means a record can arrive twice: when a batch reached the receiver but its answer did not reach the server (a timeout, a reset), and when the server stopped between the receiver's answer and the cursor commit. In the second case the cursor row still has `inflight_through` above `delivered_seq` at the next start; the server logs that the records up to it may be sent again and the status route shows the range. The receiver drops a record whose seq it has, once it checked that its `entry_hash` is the one it stored (see the safety checks above for when it is not). Nothing gets more than one in-flight batch, so a duplicate is at most one batch.

### Consequences

- Good, because the export cannot block or fail a decision and waits on no network call where a decision does: it runs on its own thread, after the commit, and talks to the log only through reads, its own short cursor commits and a WAL sync that holds no lock. It can slow appends a little, through the write gate those commits take and the disk it shares. Measured on the test machine with 300 appends while a sink caught up from 2000 records in batches of 5 (`start = "beginning"`, `durability = "normal"`): p99 about 2.3 ms and max about 20 ms, against p99 4 to 10 ms when the sync ran under the gate.
- Good, because a restart or an outage of any length resumes without a gap, and a gap that pruning makes is counted, recorded in the file and carried to the receiver.
- Good, because the lines are the export format the CLI already verifies, so a receiver can check the chain with tools attenuo ships.
- Bad, because the file goes to schema version 9 and an older build refuses it. Back up the file before the upgrade.
- Bad, because a sink that never catches up blocks pruning, the automatic prune included, until the operator sets `max_lag_records`, fixes the receiver or removes the sink.
- Bad, because each batch costs two short commits on the database's write gate and one WAL sync outside it. It is one per batch (up to `max_batch_records` records), and under steady load one per `poll_interval_ms` at most.
- Neutral, because a new record waits up to `poll_interval_ms` before it is picked up.
- Neutral, because Sentinel, ECS and OCSF are follow-ups, as are checkpoints in the stream, Splunk acknowledgements, a reset route for a halted cursor (rename the sink instead), an answer check for the webhook, and a digest form of subjects.

### Confirmation

- `crates/attenuo-server/tests/audit_export.rs`, with a fake collector over real sockets: outage and resume without gaps; a dead collector with fresh records is degraded after repeated failures, and a batch that waits past `degraded_lag_seconds` is degraded by its age; appends are timed while a sink catches up from the beginning; with `omit_arguments` the blinded hashes chain across batches and a restart and differ between sinks, and the key is in no status or log; a failed WAL sync sends nothing and degrades the sink; a sink caught up after a drop is no longer degraded; a sink put back after a prune counts its gap; the automatic prune notes the holding sink at both places it can meet one; a crash between send and cursor commit gives duplicates and no gap after the restart; order across batches; a slow collector does not delay decisions; redirects refused; oversized answers refused; cleartext off loopback refused at start; secrets absent from logs, errors, status and metrics; the `export_behind` prune guard and the plan; `max_lag_records` drop accounting in the file, the status, the metric and `stream.dropped`; the Splunk HEC body shape and header, and a 2xx without HEC's `code` of 0 refused; prune holds counted and shown; the config serialized without the URL's query; the `kinds` filter and `omit_arguments`; `/readyz` stays 200 while degraded; the HMAC signature header checked by an independent verifier.
- `crates/attenuo-server/tests/audit_export_proxy.rs`, alone in its binary: with the proxy variables of the environment set to a second server, nothing reaches it.
- `crates/attenuo-server/tests/audit_export_tls.rs`, with a CA made in the test: delivery with `ca_pem_path` and a client certificate; refused without the CA, with another CA, for another name, and without the client certificate a collector requires.
- Unit tests in `crates/attenuo-server/src/audit_export/`: the HMAC known-answer test, the URL rules, the omitted members (with `budget.refused`, `usage` and `labels.untrusted_args`), the 30-guess attack on an omitted line failing without the blind key, what makes a sink degraded, the HEC answer check, batch size bounds.
- `crates/attenuo-audit/tests/export_cursors.rs`: registration, activation, commit, the in-flight marker and its WAL sync (and a sync that fails, or a missing WAL, refused), the blind key kept per sink, a sink put back and pruned again counting the whole gap, the prune guard and drop accounting, an inactive sink's gap.
- `crates/attenuo-audit/tests/migrations.rs`: a version 8 file gains the table.

### Unverified facts

These were written from memory, without the vendors' documents at hand, and should be checked before the status moves to accepted. The design does not depend on any of them being exactly so; each changes at most a default or a sentence of the guide.

- Splunk HEC: the event endpoint path `/services/collector/event`, port 8088 by default, `Authorization: Splunk <token>`, several event objects in one body separated by whitespace, the event members `time` (epoch seconds, fraction allowed), `host`, `source`, `sourcetype`, `index` and `event`, a success answer of `{"text":"Success","code":0}`, and that a token with indexer acknowledgement on refuses a request without `X-Splunk-Request-Channel`. That HEC's default largest request is about 1 MB, which the default `max_batch_bytes` of 512 KiB stays under.
- Microsoft Sentinel: that the HTTP Data Collector API is deprecated in favour of the Logs Ingestion API, and that the latter needs an Entra ID token and a data collection rule.
- Elastic: that the Elastic Agent "HTTP Endpoint" input and the Logstash `http` input take newline-delimited JSON over HTTPS.

## Pros and Cons of the Options

### A. Send from the append path

- Good, because a record leaves the host as soon as it is committed.
- Bad, because the request path then waits on, or at least hands work to, a network call; a slow receiver backs up into decisions.
- Bad, because a record whose send failed while the process stopped is lost, unless a cursor is kept anyway, which is option B.

### B. A follower with a durable cursor per sink (chosen)

- Good, because it is outside the request path and survives restarts and outages without a gap.
- Good, because the cursor is in the log's own file, so the prune guard reads it in the same transaction.
- Bad, because of the schema change and the polling delay.

### C. A file for an agent to ship

- Good, because it needs no HTTP code in attenuo and uses whatever agent a team runs.
- Bad, because the agent's cursor is outside attenuo, so the prune guard cannot see it, and a gap is not known to the server. `attenuo audit export` stays available for teams that prefer it.

### D. The `[audit.sink]` queue

- Good, because the queue, backoff and metrics exist.
- Bad, because that queue is in memory and drops its oldest item when full, which is right for checkpoints (a later one covers an earlier one) and wrong for records, each of which is the only copy of its fact.

### E. OpenTelemetry logs

- Good, because many SIEMs take OTLP through a collector.
- Bad, because the OpenTelemetry crates in the build export traces only; logs would need more of them, and OTLP gives no cursor or gap signal of its own. A follow-up, next to ADR-0012.

## More Information

What a sink sends of a record sealed under a customer-held key, and what it does when the key cannot be had, is decided in [ADR-0040](0040-customer-held-encryption-keys.md) (section 7) and described in the [guide](../guides/audit-to-siem.md#sealed-records). The rules here do not change: every record in order, at least once, and none skipped.

One sentence of this ADR does not hold for such a record: "a stopped server's store is not kept open by it". The log opens the record, so the sink holds the log while a key service answers, and a key call cannot be cut as a request to the receiver is. A sink that is stopped then ends when the call returns (each key call has a limit of 10 seconds, and one record can need a few), asks for no other key, sends nothing and writes no cursor. A server on SQLite closes its store only after that. If the process ends first, the signer's last pass and the last WAL checkpoint are left out: nothing is lost, and the next start signs the tail. On Postgres the lease was given up before, so a takeover does not wait.

Related: ADR-0015 (pruning and its guards), ADR-0030 (the secret rules), ADR-0012 (trace export), SR-21 (`[audit.sink]`).
