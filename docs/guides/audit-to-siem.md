# Audit records to a SIEM

attenuo writes every decision, token issue, lease change, approval and admin action to its hash-chained audit log. With `[[audit.export]]` it also streams each record, as it is written, to a SIEM or a log pipeline: Splunk through the HTTP Event Collector, or any receiver that takes a signed HTTPS `POST` of JSON lines. This guide shows both, and what a receiver should check.

The design is in [ADR-0036](../decisions/0036-audit-export-to-siem.md) and every key is in the [configuration reference](../reference/config.md#auditexport).

**Untested against a real SIEM.** The tests run each format against a fake collector in the test suite. Neither format has been run against Splunk, Elastic, Microsoft Sentinel or a real log pipeline. The Splunk HEC details below are written from the HEC documentation as we know it, not from a run.

## What you get

- **Every record, in order, at least once.** Each sink has a cursor in the database. It moves only after the receiver accepted a batch. An outage, a slow receiver or a restart delays records, and never loses them or reorders them.
- **Duplicates are possible.** If the server stops after it sent a batch and before the answer came, the next start sends the batch again. Every record has a `seq` and an `entry_hash`, so the receiver drops one it already has, after it checked that the hash is the one it stored.
- **Decisions do not wait for the receiver.** A sink reads committed records on its own thread, and nothing on the request path waits for its network calls. A receiver that is down only makes the sink fall behind, which `/readyz` reports as degraded without failing. The sink does share the database file: each batch makes two short commits and one disk sync, which can add a little to the time of a write, most while a sink catches up on a long backlog.
- **The same record.** Each line is the line `attenuo audit export` writes for the entry (`seq`, `prev_hash`, `entry_hash`, `record`), plus a `stream` member. The record is not changed (unless you set `omit_arguments`, or the log is encrypted: see [Sealed records](#sealed-records)), so the receiver can check its hash. Key material is never in a record.

## Splunk HTTP Event Collector

Create an HEC token in Splunk, with the index you want as an allowed index. Put the token in a file only the server's user can read:

```sh
install -m 600 /dev/null /etc/attenuo/hec-token
printf '%s' "$HEC_TOKEN" > /etc/attenuo/hec-token
```

Then add a sink:

```toml
[[audit.export]]
name = "splunk"
format = "splunk_hec"
url = "https://splunk.example.com:8088/services/collector/event"
token_path = "/etc/attenuo/hec-token"
splunk_index = "security"
# ca_pem_path = "/etc/attenuo/splunk-ca.pem"   # if HEC uses a private CA
```

Each request has `Authorization: Splunk <token>` and holds one event per record, one per line:

```json
{"event":{"entry_hash":"...","prev_hash":"...","record":{...},"seq":42,"stream":{"format":"attenuo-audit-stream-v1","prev_seq":41,"sink":"splunk"},"type":"entry"},"index":"security","source":"attenuo","sourcetype":"attenuo:audit","time":1795946400.123}
```

`time` is the record's time in Unix seconds, to the millisecond. `source` and `sourcetype` default to `attenuo` and `attenuo:audit`; `splunk_source`, `splunk_sourcetype` and `splunk_host` change them. A batch counts as delivered only on a 2xx whose body is JSON with an integer `code` of 0, as HEC answers. Any other body, a 2xx page from a load balancer or a wrong path included, counts as a failure, and the batch is sent again. If the sink's last error says the answer was not a Splunk HEC answer, check that `url` is the HEC event endpoint.

To search: `index=security sourcetype="attenuo:audit" event.record.decision=deny`.

HEC indexer acknowledgement is not used. A 200 from HEC means the event was received, not that it was indexed. See [Limits](#limits).

## A webhook receiver

For any other pipeline (Vector, Fluent Bit, Logstash, a cloud function), use `format = "webhook"`:

```toml
[[audit.export]]
name = "pipeline"
format = "webhook"
url = "https://logs.example.com/attenuo"
token_env = "PIPELINE_TOKEN"                # sent as Authorization: Bearer
hmac_secret_path = "/etc/attenuo/pipeline-hmac"
```

Make the HMAC key with `openssl rand -hex 32 > /etc/attenuo/pipeline-hmac` and `chmod 600` it. The receiver needs the same key. Make a new key for each sink, and do not reuse the key of `[approvals.notify]`: then a key that leaks from one receiver cannot sign requests for another. The sink's name and the format are inside the signed body (`stream.sink`, `stream.format`), so the signature covers them. The key is the file's text, with one trailing newline dropped, not the bytes the hex stands for.

Each request is a `POST` with `Content-Type: application/x-ndjson`, one record per line, and these headers:

| Header | Value |
| --- | --- |
| `X-Attenuo-Export-Sink` | The sink's `name`. |
| `X-Attenuo-Export-First-Seq`, `X-Attenuo-Export-Last-Seq` | The `seq` of the first and last line. |
| `X-Attenuo-Export-Records` | How many lines. |
| `X-Attenuo-Signature` | With an HMAC key: `t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<body>">`. |
| `Authorization` | With a token: `Bearer <token>`. |

Answer 2xx once the batch is stored. Any other answer, a redirect included, makes attenuo send the same batch again later. attenuo trusts any 2xx, whatever the body, so a proxy or gateway in front of the receiver must not answer 2xx for a request it did not pass on. If one does, the records are lost to the receiver, and step 3 below shows the gap.

### Checking a batch

A receiver should do these things with each request.

1. **Check the signature.** Split the header into `t` and `v1`. Refuse the request if `t` is more than 300 seconds from your clock. Compute HMAC-SHA256 over the bytes of `t`, a `.`, and the raw body, and compare it with `v1` in constant time. In Python:

   ```python
   import hashlib, hmac, time

   def signature_ok(key: bytes, header: str, body: bytes) -> bool:
       parts = dict(p.split("=", 1) for p in header.split(",") if "=" in p)
       t = parts.get("t", "")
       if not t.isdigit() or abs(time.time() - int(t)) > 300:
           return False
       want = hmac.new(key, t.encode() + b"." + body, hashlib.sha256).hexdigest()
       return hmac.compare_digest(want, parts.get("v1", ""))
   ```

2. **Drop duplicates, but compare them first.** Keep the last `seq` you stored for each `stream.sink`, and the `entry_hash` of each `seq` (`blinded_entry_hash` for a sink with `omit_arguments`; compare `blinded_prev_hash` in step 3 the same way). For a line whose `seq` you already have, compare its `entry_hash` with the stored one. The same hash is a duplicate: drop the line. A different hash means the log was replaced under you, most likely restored from an older backup, and new records now reuse seq numbers you hold with other contents. Do not drop such a line quietly: raise an alarm, and keep it apart for someone to look at. A resent record has the same `seq`, `prev_hash`, `entry_hash` and `record` as before, except for a sealed record, whose `record` may come in another form (see [Duplicates](#sealed-records)): do not raise an alarm for that. The `stream` member, the order of lines in a batch, and the batch around it may differ, so compare members, not raw bytes.

3. **Check the chain.** For a line whose `seq` is one more than a `seq` you hold, check that its `prev_hash` is the stored `entry_hash` of that `seq`. A mismatch is the same alarm as above. Without `kinds` and `omit_arguments`, this holds for every line.

4. **Notice gaps.** Each line's `stream.prev_seq` is the `seq` of the line the sink sent before it (0 for its first). If `prev_seq` is not the last `seq` you stored, you missed a line: something between the sink and you lost it. If the line also has `stream.dropped`, the gap is known: a prune deleted that many records before the sink could deliver them (see `max_lag_records` in the reference). With `kinds` set, `prev_seq` skips the records the filter leaves out, so it still lets you find a gap.

To check that a record was not changed on the way, recompute its `entry_hash` as `attenuo audit verify` does. A line from a sink with `omit_arguments = true` has members removed and blinded hashes, and cannot be checked this way (see [below](#what-omitarguments-removes)). Neither can a line with `stream.content = "opened"`, whose hash covers the sealed form (see [Sealed records](#sealed-records)).

## Elastic and Microsoft Sentinel

There is no Elastic or Sentinel format yet.

- **Elastic.** Send the webhook format to a pipeline that writes to Elasticsearch, such as Logstash with its HTTP input or Elastic Agent with an HTTP endpoint input. The records are not mapped to ECS fields. Map the fields in the pipeline.
- **Microsoft Sentinel.** Sentinel takes custom logs through the Azure Monitor Logs Ingestion API, which needs a Microsoft Entra token and a data collection rule. attenuo does not get Entra tokens. Send the webhook format to something that does, such as an Azure Function or a Logstash with the Sentinel output plugin, and let it forward the records.

ECS and OCSF mappings and a direct Sentinel sink are follow-ups in the ADR.

## Watching a sink

- `GET /admin/audit/export/sinks` (role `viewer`) shows each sink's state (`starting`, `ok`, `retrying`, `halted`, `stopped` or `failed`), how far behind it is, its last error and its cursor. No secret is shown, and of the URL only the host. `failed` means the sink's thread stopped on an internal error; it sends nothing more until a restart, and the server log has the cause.
- The metrics `audit_export_records_delivered_total`, `audit_export_failures_total`, `audit_export_dropped_records_total`, `audit_export_lag_records`, `audit_export_lag_seconds`, `audit_export_delivered_seq` and `audit_export_prune_holds_total`, each labelled `sink`. In an encrypted log also `audit_export_unopened_records_total`, once a record could not be opened. The lag is updated before each retry too, so it grows while a receiver is down.
- `/readyz` has `checks.audit_export`: `"degraded"` when a sink has halted or failed, has failed 5 attempts in a row, or its oldest record not delivered is older than `degraded_lag_seconds`. It does not say which sink; the admin route does. Readiness never fails because of a sink. The server logs a warning when a sink becomes degraded and a line when it recovers.

Alert on `audit_export_lag_seconds` growing, and on `audit_export_dropped_records_total` or `audit_export_prune_holds_total` going up.

## Pruning

If you prune the audit log (`[audit.retention]`), a prune waits for every sink: it never deletes records a sink has not delivered, and answers 409 `export_behind` instead. A sink that is down for a long time therefore holds back pruning. Each prune held back this way increments `audit_export_prune_holds_total` for the sink, logs a warning naming it, and sets `prune_held_at` in its status, next to `prune_allowed_through`, the highest `seq` a prune may reach for it now. To let pruning go on anyway, set `max_lag_records` on the sink: a prune may then delete records the sink has not delivered, once the log is that many records ahead of it. Those records are counted as dropped and never reach the receiver.

A sink you remove from the file keeps its cursor row in the database, marked inactive. It holds back no prune. If you add it back under the same name, it carries on from its cursor; records pruned meanwhile are counted as dropped.

## Renaming a sink

The name is the key of the cursor, so a new name is a new sink. What it sends first depends on `start`, which is read only when the new cursor is made:

- `start = "beginning"` (the default): the whole log the server still holds, again, under the new name. The receiver sees duplicates by `seq` and drops them after the hash check above.
- `start = "now"`: only what is written after the restart that has the new name. What the old name had not delivered yet is not sent under the new one.

The old name's cursor stays in the database, inactive. To rename without a gap or a full resend, first let the old name catch up (`lag_records` 0 in the status), then rename with `start = "now"`.

## Restoring a backup

The cursors live in the same file as the log, so restoring an older backup also restores the cursors of that time. The sinks then send again from there, and records written after the restore take seq numbers the receiver may already hold, from the history that was lost, with other contents. The sink cannot see this; the receiver can, with the `entry_hash` and `prev_hash` checks in [Checking a batch](#checking-a-batch). After a restore, expect those alarms for the seq numbers between the backup and the loss, and treat them as a record of what the restore took away.

## What `omit_arguments` removes

With `omit_arguments = true` each record loses, whole, every member that holds or is computed from a call's arguments: `arguments_digest`, `approval.call_hash`, `budget`, `usage`, `labels.untrusted_args` and `labels.untrusted_args_left_out`. `stream.omitted` lists the ones that line lost.

The line also has no `entry_hash` or `prev_hash`. Those hashes cover the whole record, so with them a reader could guess an argument (an amount, a name from a short list), rebuild the record, hash it and compare. Instead the line has `blinded_entry_hash` and `blinded_prev_hash`: HMAC-SHA256 of each hash under a key that belongs to the sink, and `stream.hashes` says `"blinded-hmac-sha256"`. The key is made when the sink first starts, is kept in the database, and is never sent or shown. Renaming the sink gives it a new key.

With blinded lines the receiver can still:

- check that each line links to the one before (`blinded_prev_hash` is the `blinded_entry_hash` of the line before, when there is no `kinds` filter);
- find gaps and duplicates by `seq` and `stream.prev_seq`;
- for a `seq` it already holds, compare `blinded_entry_hash` with the stored one and raise the restore alarm when they differ.

It cannot recompute a record's hash, so it cannot check the lines against the signed checkpoints or with `attenuo audit verify`. Someone with the database file can, because the key is in it.

Some records carry hashes of the chain, or digests, in their own members. With `omit_arguments` each of them is blinded the same way, HMAC-SHA256 of its hex text under the sink's key, and `stream.blinded` lists the paths that line blinded:

- `single_writer.expected_hash`, `single_writer.found_hash`, `single_writer.head_hash` and `single_writer.unreadable_marker_sha256` (the record of an acknowledged single-writer latch);
- `tenancy.platform_genesis`, `tenancy.default_head_hash`, `tenancy.platform_first_hash` and `tenancy.marker` (the records that turn tenancy on);
- `result.digest` of `tool_result` records (a tool that echoes its input makes it depend on the arguments);
- `id_jag_ceiling.claims_digest` of root token records;
- `chain_digest` of every record. An admin record has no token chain and carries the digest of `null`, so its blinded value says nothing. For the others it is a SHA-256 of the chain as JSON, is not signed, and covers each token's capabilities and constraints, so a guess at a chain (a limit in a constraint, say) could be checked against it.

The blind key belongs to one sink of one chain (the default chain, a tenant's chain, or the platform chain each have their own), so a blinded hash matches only lines of the same chain. Within one chain a blinded entry hash equals the `blinded_entry_hash` of that record's own line, so you can still find the record a single-writer acknowledgement names (its hashes are of heads of its own chain). The tenancy members that name another chain do not match that chain's lines: `tenancy.default_head_hash` (on the platform chain's first record, it names the default chain's head) and, on the default chain's record, `tenancy.platform_first_hash` and `tenancy.platform_genesis` (both of the platform chain). `result.size` stays as it is. It can still tell something about an answer that echoes its input: if that matters, leave `tool_result` out with `kinds`.

## Sealed records

**This has no effect yet.** Encryption with a key you hold ([ADR-0040](../decisions/0040-customer-held-encryption-keys.md)) cannot be turned on in this version: `[encryption]` is refused at start. This part says what a sink will send once it can. A log that is not encrypted is sent as described above, whatever `content` says.

In an encrypted log a record is stored as an envelope: a header in the clear (the time, the kind, the decision and its reason, the chain and lease ids, and a keyed tag in place of each name of a user, agent, server or tool) and the whole record as sealed text, `ct`. `content` on the sink says what the receiver gets:

| `content` | `record` | `opened` | The receiver can |
| --- | --- | --- | --- |
| `"opened"` (default) | the record | absent | read and search every record as before; link the lines, but not recompute a hash |
| `"sealed"` | the envelope | absent | recompute each hash and check the lines against the signed checkpoints; read only the header |
| `"both"` | the envelope | the record | do both |

A `both` line holds the record twice, once as sealed text, so it is two to three times as long as the `opened` line of the same record: check the receiver's limit for one event, and expect fewer records in a batch (`max_batch_bytes` counts the whole line).

`stream.content` on each such line says which it is, or `"header"` on a line that has only the clear header of the envelope ([see below](#sealed-records-and-omitarguments)). The line of a record in the clear has no `stream.content`, and an encrypted log has a few of these: the records of its keys, what was written before encryption, and some refusals written while the key service was away.

```json
{"entry_hash":"...","opened":{...},"prev_hash":"...","record":{"at":"...","ct":"...","decision":"allow",...},"seq":42,"stream":{"content":"both","format":"attenuo-audit-stream-v1","prev_seq":41,"sink":"pipeline"},"type":"entry"}
```

**A copy in the clear stays.** (An [opened copy](../concepts/audit-log.md#an-opened-copy) made with `attenuo audit export --open` is another one.) With `opened` or `both` the receiver holds readable records. When you withdraw or destroy the key, attenuo can no longer read its log, and the receiver still can read its copy. Such a copy also tells which user, agent, server or tool a tag in the sealed log stands for. If destroying the key must make the records unreadable everywhere, use `content = "sealed"`. The server logs a warning at start for each sink that sends opened records of an encrypted log.

**When a key cannot be had.** The sink opens records on its own thread, so a slow key service delays this sink and no decision.

- *For now* (the key service is down or slow): the sink sends the records before that one and then waits. It skips nothing and does not send the envelope in its place. `last_error` says that the record at that `seq` cannot be opened, the sink is degraded after 5 tries, and it holds back prunes like any sink that is behind. When the key service is back, it goes on from there.
- *Withdrawn or destroyed, or the record does not open*: waiting may never help, so the line goes out with the envelope as `record`, `stream.content = "sealed"`, and `stream.unopened`: `"key_withdrawn"` or `"not_opened"`. With `omit_arguments` and `content = "opened"` the line has only the envelope's clear header ([see below](#sealed-records-and-omitarguments)). `audit_export_unopened_records_total` counts these records and the log has one warning for each run of them.
  - If you give the key back later, the records already sent are not sent again: read them with the admin API or an export. A sink asks for a refused key again after a minute, so records under it can go out unopened for up to a minute after the key came back.
  - `key_withdrawn` is said when the key service refuses the tenant's keys as a whole. Just after a start, before the server has made or used a key of its own, it can also be said of a single old key that the key service disabled. Look into it when nobody withdrew the key.
  - Look into every `not_opened`: a record this server wrote opens under its keys. It is also said when the key service refuses only the one key of this record and gives the tenant's others back. The stored wrapped key is then damaged, or was wrapped under a version of your key that the key service no longer accepts.

**Duplicates.** A batch that the receiver did not accept is sent again with the same bytes. A batch is made again from the log after a restart, when another server took over, and when the receiver accepted it but the sink could not store its cursor. If a key was withdrawn or came back, or the setting changed meanwhile, `record` may then be another form of the same record: the record, the envelope, or its header. `seq`, `prev_hash` and `entry_hash` (or the blinded ones) are the same in each, so go by them.

### Sealed records and `omit_arguments`

`omit_arguments` works on the opened record as on any other. In a `both` line, `stream.omitted` and `stream.blinded` name members of `opened`.

The envelope in a `sealed` or `both` line is not changed, so it holds the omitted members as sealed text. A receiver without the key cannot read them, and the line has no plain hash to check a guess with. Two things remain:

- The length of the sealed text gives the length of the record. In a `both` line the receiver can take off what it reads in `opened` and learn how long the omitted members are together, such as how many digits an amount has.
- Whoever gets the use of the key later can open the envelopes a receiver kept, omitted members included.

If either matters, use `omit_arguments = true` with `content = "opened"`: that line holds the omitted members in no form.

This holds for a record that cannot be opened too. Its line then has `stream.content = "header"` in place of `"sealed"`: `record` is the clear header of the envelope, without the sealed text (`ct`) and its `nonce`, and `stream.omitted` is `["ct","nonce"]`. `stream.unopened` says why. A `both` line sends the envelope of such a record, as it does of every other.

## Limits

- **At least once, not exactly once.** A receiver must drop duplicates by `seq`, after comparing `entry_hash`.
- **No Splunk indexer acknowledgement.** A 200 from HEC is taken as delivered. Events HEC accepted and then lost are not sent again.
- **One request at a time per sink.** A sink waits for each answer before it sends the next batch. For a high rate of records, raise `max_batch_records`.
- **The cleartext rule.** `http://` is allowed only to a literal loopback address (`127.0.0.1`, `[::1]`). There is no switch to allow it elsewhere. The sink does not use `HTTPS_PROXY` or other proxy variables.
- **Who can reach what.** A sink sends records to the URL in the file, and nowhere else. Anyone who can change the file can send the audit log elsewhere. Protect the file as you protect the server's keys.
- **Read at start.** Changing `[[audit.export]]` needs a restart. A changed `content` keeps the cursor: the sink goes on where it was, and sends no older record again in the new form.
