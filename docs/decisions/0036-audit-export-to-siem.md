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
- The export is never in the request path. A dead or slow receiver costs a decision nothing: no wait, no error, no lock held by the export across a network call.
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
- **One thread per sink**, with its own single-threaded Tokio runtime, as `[audit.sink]` has. It holds a weak reference to the log, so a stopped server's store is not kept open by it. Nothing on the request path calls it, waits for it or shares a lock with it across a network call.
- **What it reads.** Committed records only, through the log's read connection, by sequence number: up to `max_batch_records` records after the cursor. It looks for new records every `poll_interval_ms` (default 1000). A wake-up from the append path was not added, on purpose: it would be a call from the request path into the export.
- **The batch.** Records are filtered (`kinds`), encoded, and added to the batch while it stays under `max_batch_bytes`. A record larger than the limit by itself goes out alone, so a batch always makes progress. Records the filter leaves out are not sent, and the cursor moves past them all the same.
- **Durable before sent.** With `[audit] durability = "normal"`, a committed record may still be only in the operating system's cache. Before a batch is sent, the sink writes `inflight_through` (the last seq of the batch) to its cursor row in a commit with `synchronous=FULL`. In WAL mode that sync covers every earlier commit in the file, so a record is on disk before it leaves the host. Without this, a power loss could take back records the SIEM already holds, and the next records would reuse their seq numbers with other hashes. The same marker tells a restarted server that the batch may have arrived (see duplicates below). The cost is one sync per batch, on the sink's thread.
- **Delivered.** Once the receiver accepts the batch, the sink commits the cursor: `delivered_seq` (every record at or below it is done: sent, or left out by the filter), the entry hash there, and `last_sent_seq` (the last record actually sent). A batch the receiver refuses is sent again, the same records in the same order, after a backoff (`initial_backoff_ms` doubling to `max_backoff_seconds`, each wait drawn between half and all of it). A batch is never skipped: a receiver that keeps refusing one holds the sink there, and the sink reports itself degraded.
- **Shutdown.** On a shutdown signal the sinks get the shared grace of the other queues (`SINK_SHUTDOWN_GRACE`, 5 seconds) to deliver what was committed before the signal. A request still in flight at the deadline is cut. What was not delivered goes out after the next start, from the cursor.

### The cursor table: schema version 9

Migration 9 adds `audit_export_cursors`, one row per sink name: `delivered_seq`, `delivered_hash`, `last_sent_seq`, `inflight_through`, `pending_dropped`, `dropped_total`, the last drop (`from`, `through`, `at`), `max_lag_records`, `active`, `delivered_at` and `created_at`. At start the server marks the configured sinks active, with their `max_lag_records`, and every other row inactive. An inactive row is kept, so a sink taken out of the config and put back resumes. Only active rows hold back a prune.

A new sink starts where `start` says: `"beginning"` (the default) at the first record the log still holds, or `"now"` after the head at its first start. `start` is read only when the row is created.

A file at version 9 is refused by an older build (`SchemaTooNew`), as for every migration.

### What a record looks like on the wire

The line for a record is the line `attenuo audit export` writes for it, `{"entry_hash", "prev_hash", "record", "seq", "type": "entry"}`, in RFC 8785 canonical JSON, with one more member, `stream`:

```json
{"entry_hash":"…","prev_hash":"…","record":{…},"seq":42,
 "stream":{"format":"attenuo-audit-stream-v1","prev_seq":41,"sink":"siem"},"type":"entry"}
```

- `stream.prev_seq` is the seq of the record this sink sent before this one (0 for its first). A receiver that keeps the last seq it got from a sink knows: `prev_seq` equal to it is the next record; `seq` at or below it is a duplicate; anything else is a gap. This works with a `kinds` filter too, where seq numbers skip by design.
- Without a filter and without `omit_arguments`, `prev_hash` of a record equals `entry_hash` of the one before, and each `entry_hash` can be recomputed from `seq`, `prev_hash` and `record` with any RFC 8785 implementation (construction `attenuo-audit-entry-v2`). Lines collected by the receiver with a header line in front are an export that `attenuo audit verify --file` reads; `stream` is ignored there.
- `stream.dropped`, on the first record after a drop (see pruning below): how many records the prune deleted before this sink delivered them.
- `stream.omitted`, with `omit_arguments`: `["arguments"]`. The record then no longer hashes to `entry_hash`, and only the links (`seq`, `prev_hash`, `prev_seq`) can be checked.

Two formats carry these lines:

- **`format = "webhook"`**: `POST` of the lines, one per record, `Content-Type: application/x-ndjson`, with `X-Attenuo-Export-Sink`, `X-Attenuo-Export-First-Seq`, `X-Attenuo-Export-Last-Seq` and `X-Attenuo-Export-Records`. Any 2xx is accepted. Optional `Authorization: Bearer` (`token_env` or `token_path`) and an optional signature (`hmac_secret_env` or `hmac_secret_path`, at least 32 bytes): `X-Attenuo-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<body>">`. This is the scheme `[approvals.notify]` and `[leases.notify]` already use, so one receiver checks both the same way. The timestamp is made at each attempt, so a retry has a fresh one. A receiver should refuse a timestamp more than 300 seconds from its own clock and must compare the signature in constant time. Within that window a replayed batch is a duplicate, which the receiver already drops by seq. The signature covers the body, not the headers, so the receiver takes seq numbers from the body.
- **`format = "splunk_hec"`**: `POST` to the HTTP Event Collector URL the operator gives (normally `https://<host>:8088/services/collector/event`), `Authorization: Splunk <token>` (required, `token_env` or `token_path`). The body is one HEC event object per record, separated by newlines: `{"event": <the line above>, "time": <the record's time in Unix seconds, to the millisecond>, "source", "sourcetype", "host", "index"}`, where `source` defaults to `attenuo`, `sourcetype` to `attenuo:audit`, and `host` and `index` are left out unless set. A 2xx answer whose JSON body has a `code` other than 0 is a failure.

Not done here, and documented as follow-ups:

- **Elastic Common Schema or OCSF field names.** A correct mapping of each record kind to ECS `event.*` categories or to OCSF classes needs the published schemas at hand, which this change was made without. A mapping that is almost right would put records in the wrong place in a SIEM's detections, which is worse than none. Elastic takes the webhook lines through an Elastic Agent HTTP endpoint input or a Logstash `http` input, with the record's own field names.
- **Microsoft Sentinel.** Its supported way in is the Azure Monitor Logs Ingestion API, which needs an Entra ID access token (client credentials, refreshed about every hour) and a data collection rule. A static bearer token does not do that, so the generic webhook cannot reach Sentinel directly. It is reached through something in between that takes the webhook and forwards to the Logs Ingestion API (an Azure Function, Logstash with its Sentinel output, Fluent Bit or Cribl). A native sink is a follow-up.
- **Checkpoints in the stream.** `[audit.sink]` ships them already; a receiver that wants to verify signatures takes both.
- **Splunk indexer acknowledgement.** The sink sends no `X-Splunk-Request-Channel` and does not poll for acks. With acknowledgement on for the token, Splunk refuses the request (see unverified facts). Use a token without it. At-least-once then rests on HEC's own answer.

### Pruning and the maximum lag

ADR-0015's guards gain one, `export_behind` (409): a prune through `B` is refused while an active sink's `delivered_seq` is below `B`. `GET /admin/audit/prune/plan` limits its boundary the same way (`limited_by: "export_behind"`), and so the automatic prune skips with that reason. The guard reads the cursor rows inside the prune's transaction, under the write gate, so a sink cannot fall behind between the check and the commit.

`max_lag_records` (unset by default) is the operator's explicit bound. With it, a sink holds a prune back only to `head - max_lag_records`. A prune past the sink's cursor then deletes records the sink never delivered. In the prune's own transaction each such sink's cursor moves to `B`, and the number of records skipped is added to `dropped_total` and to `pending_dropped`, with the range and the time. The next record the sink sends carries `stream.dropped`, the server logs an error naming the sink and the range, and `attenuo_audit_export_dropped_records_total{sink}` counts it. The status route shows the last drop. The count is of records of every kind. A batch the sink is retrying when the prune commits is given up before its next attempt, so pruned records are not sent after the drop is counted. A batch whose request is already on its way when the prune commits may still arrive; its records are counted as dropped all the same, so the count errs high.

A sink that was inactive during a prune (taken out of the config, then put back) finds records gone below its cursor. It counts and reports them the same way before it sends anything.

### Safety checks the sink makes before it sends

- The first record after the cursor must have the seq after it and `prev_hash` equal to the cursor's hash. If not, the log under the cursor is not the one the sink was delivering (a restored backup, a cursor ahead of the head, or an edited file). The sink stops (`halted`), logs an error, and sends nothing more until the operator acts: rename the sink to start a new cursor, or restore the file the cursor belongs to. It never sends a second history under seq numbers the receiver already has.

### Transport and secrets

- **URL.** `https://` only, with a host and no user info (`user:pw@` is refused, so a credential cannot sit in the URL). Plain `http://` only to a literal loopback address (`127.0.0.0/8` or `[::1]`). `localhost` is a name, which a resolver can map elsewhere, so it is refused for `http://`. There is no `allow_insecure_http`: a security log and its token do not cross a network in cleartext.
- **SSRF.** The URL is operator configuration and is trusted as such: the server sends to whatever host it names, private addresses included. Only the person who writes the config file chooses it; nothing in a request or a record can change it. The URL is never logged in full, only its host.
- **TLS.** The built-in web PKI roots, plus the certificates of `ca_pem_path` when set. A client certificate with `client_cert_pem_path` and `client_key_pem_path` (both or neither; the key file is a secret file). No environment proxy (`HTTPS_PROXY` and the like are not used): where the security log goes is said by this config alone.
- **Requests.** No redirect is followed: a 3xx is a failure, and the batch is sent again to the configured URL. A request times out after `timeout_seconds`, connecting after at most 10 seconds of it. At most 64 KiB of an answer is read; a longer answer is a failure, also with a 2xx, because a collector does not answer a batch with a page of that size (a login page or a proxy in the way does).
- **Secrets.** Each secret comes from an environment variable (`*_env`, which holds the variable's name) or a file (`*_path`), never from the config file: the section has no key that could hold one, and an unknown key refuses to start without the value being quoted. The rules are those of `[upstreams.credential]` (ADR-0030), on the same code: the variable's name is checked and never printed, a token is printable ASCII of at most 4096 bytes, a file follows the rule of the TLS private key file (owned by the server's user with mode at most `0600`, or by root with mode at most `0640`). A secret is read once, at start; a new one takes a restart. It is held in zeroed-on-drop memory, sent in a header marked sensitive, and is in no log line, error, status answer, metric or `Debug` output.

### What is exported

The record the log holds, by default every kind. The log stores arguments only as `arguments_digest`, results only as a digest, size and label, and approvals only as a call hash: no argument value, no result content and no key material is in a record, and so none is in the export. `[logging] redact_subjects` applies to log lines and not to the audit log, so the export carries the subject as the log does; the SIEM is where the team finds the user.

- `kinds = [...]`: only these record kinds. The others still move the cursor.
- `omit_arguments = true`: leave out every member computed from a call's arguments: `arguments_digest`, `approval.call_hash`, and the argument names in `labels.untrusted_args` and `budget`. A digest of a small argument (an amount, a recipient from a short list) can be found by trying values, so a SIEM that should not learn them gets neither.

### Operating it

- **Metrics**, labelled `sink` (the configured name, a fixed set): `attenuo_audit_export_records_delivered_total`, `attenuo_audit_export_failures_total` (failed attempts), `attenuo_audit_export_dropped_records_total` (from the file, so it survives a restart), `attenuo_audit_export_lag_records` (head minus `delivered_seq`), `attenuo_audit_export_lag_seconds` (age of the oldest record not delivered, 0 when none), and `attenuo_audit_export_delivered_seq`.
- **`/readyz`** adds `checks.audit_export` (`ok` or `degraded`) and `audit_export`, each sink's state and lag. A sink is degraded while it is halted or its lag in seconds is above `degraded_lag_seconds` (default 300). It never makes `/readyz` fail: a SIEM outage is not a reason to take the authorization plane out of a load balancer. The top-level `degraded` is set.
- **`GET /admin/audit/export/sinks`** (role `viewer`) answers each configured sink's cursor, lag, state, last error (a message without the URL or a secret), possible duplicates after a restart and drops, plus inactive cursor rows.

### Duplicates

At least once means a record can arrive twice: when a batch reached the receiver but its answer did not reach the server (a timeout, a reset), and when the server stopped between the receiver's answer and the cursor commit. In the second case the cursor row still has `inflight_through` above `delivered_seq` at the next start; the server logs that the records up to it may be sent again and the status route shows the range. The receiver drops a record whose seq it has. Nothing gets more than one in-flight batch, so a duplicate is at most one batch.

### Consequences

- Good, because the export cannot slow down, block or fail a decision: it runs on its own thread, after the commit, and talks to the log only through reads and its own short cursor writes.
- Good, because a restart or an outage of any length resumes without a gap, and a gap that pruning makes is counted, recorded in the file and carried to the receiver.
- Good, because the lines are the export format the CLI already verifies, so a receiver can check the chain with tools attenuo ships.
- Bad, because the file goes to schema version 9 and an older build refuses it. Back up the file before the upgrade.
- Bad, because a sink that never catches up blocks pruning, the automatic prune included, until the operator sets `max_lag_records`, fixes the receiver or removes the sink.
- Bad, because each batch costs one synced commit and one more commit on the database's write gate. It is one per batch (up to `max_batch_records` records), and under steady load one per `poll_interval_ms` at most.
- Neutral, because a new record waits up to `poll_interval_ms` before it is picked up.
- Neutral, because Sentinel, ECS and OCSF are follow-ups, as are checkpoints in the stream, Splunk acknowledgements, a reset route for a halted cursor, and a digest form of subjects.

### Confirmation

- `crates/attenuo-server/tests/audit_export.rs`, with a fake collector over real sockets: outage and resume without gaps; a crash between send and cursor commit gives duplicates and no gap after the restart; order across batches; a slow collector does not delay decisions; redirects refused; oversized answers refused; cleartext off loopback refused at start; secrets absent from logs, errors, status and metrics; the `export_behind` prune guard and the plan; `max_lag_records` drop accounting in the file, the status, the metric and `stream.dropped`; the Splunk HEC body shape and header; the `kinds` filter and `omit_arguments`; `/readyz` stays 200 while degraded; the HMAC signature header checked by an independent verifier.
- Unit tests in `crates/attenuo-server/src/audit_export/`: the HMAC known-answer test, the URL rules, the omitted members, batch size bounds.
- `crates/attenuo-audit/tests/export_cursors.rs`: registration, activation, commit, the in-flight marker, the prune guard and drop accounting, an inactive sink's gap.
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

Related: ADR-0015 (pruning and its guards), ADR-0030 (the secret rules), ADR-0012 (trace export), SR-21 (`[audit.sink]`).
