# Audit records to a SIEM

attenuo writes every decision, token issue, lease change, approval and admin action to its hash-chained audit log. With `[[audit.export]]` it also streams each record, as it is written, to a SIEM or a log pipeline: Splunk through the HTTP Event Collector, or any receiver that takes a signed HTTPS `POST` of JSON lines. This guide shows both, and what a receiver should check.

The design is in [ADR-0036](../decisions/0036-audit-export-to-siem.md) and every key is in the [configuration reference](../reference/config.md#auditexport).

**Untested against a real SIEM.** The tests run each format against a fake collector in the test suite. Neither format has been run against Splunk, Elastic, Microsoft Sentinel or a real log pipeline. The Splunk HEC details below are written from the HEC documentation as we know it, not from a run.

## What you get

- **Every record, in order, at least once.** Each sink has a cursor in the database. It moves only after the receiver accepted a batch. An outage, a slow receiver or a restart delays records, and never loses them or reorders them.
- **Duplicates are possible.** If the server stops after it sent a batch and before the answer came, the next start sends the batch again. Every record has a `seq`, so the receiver drops one it already has.
- **No effect on decisions.** A sink reads committed records on its own thread. Nothing on the request path waits for it. A receiver that is down only makes the sink fall behind, which `/readyz` reports as degraded without failing.
- **The same record.** Each line is the line `attenuo audit export` writes for the entry (`seq`, `prev_hash`, `entry_hash`, `record`), plus a `stream` member. The record is not changed, so the receiver can check its hash. Key material is never in a record.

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

`time` is the record's time in Unix seconds, to the millisecond. `source` and `sourcetype` default to `attenuo` and `attenuo:audit`; `splunk_source`, `splunk_sourcetype` and `splunk_host` change them. A 2xx answer whose JSON body has a `code` other than 0 counts as a failure, and the batch is sent again.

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

Make the HMAC key with `openssl rand -hex 32 > /etc/attenuo/pipeline-hmac` and `chmod 600` it. The receiver needs the same key. The key is the file's text, with one trailing newline dropped, not the bytes the hex stands for.

Each request is a `POST` with `Content-Type: application/x-ndjson`, one record per line, and these headers:

| Header | Value |
| --- | --- |
| `X-Attenuo-Export-Sink` | The sink's `name`. |
| `X-Attenuo-Export-First-Seq`, `X-Attenuo-Export-Last-Seq` | The `seq` of the first and last line. |
| `X-Attenuo-Export-Records` | How many lines. |
| `X-Attenuo-Signature` | With an HMAC key: `t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<body>">`. |
| `Authorization` | With a token: `Bearer <token>`. |

Answer 2xx once the batch is stored. Any other answer, a redirect included, makes attenuo send the same batch again later.

### Checking a batch

A receiver should do three things with each request.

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

2. **Drop duplicates.** Keep the last `seq` you stored for each `stream.sink`. Drop a line whose `seq` is at or below it. A resent batch has the same lines as before, byte for byte.

3. **Notice gaps.** Each line's `stream.prev_seq` is the `seq` of the line the sink sent before it (0 for its first). If `prev_seq` is not the last `seq` you stored, you missed a line: something between the sink and you lost it. If the line also has `stream.dropped`, the gap is known: a prune deleted that many records before the sink could deliver them (see `max_lag_records` in the reference). With `kinds` set, `prev_seq` skips the records the filter leaves out, so it still lets you find a gap.

To check that a record was not changed on the way, recompute its `entry_hash` as `attenuo audit verify` does. A line with `stream.omitted` (from `omit_arguments = true`) has members removed and cannot be checked this way.

## Elastic and Microsoft Sentinel

There is no Elastic or Sentinel format yet.

- **Elastic.** Send the webhook format to a pipeline that writes to Elasticsearch, such as Logstash with its HTTP input or Elastic Agent with an HTTP endpoint input. The records are not mapped to ECS fields. Map the fields in the pipeline.
- **Microsoft Sentinel.** Sentinel takes custom logs through the Azure Monitor Logs Ingestion API, which needs a Microsoft Entra token and a data collection rule. attenuo does not get Entra tokens. Send the webhook format to something that does, such as an Azure Function or a Logstash with the Sentinel output plugin, and let it forward the records.

ECS and OCSF mappings and a direct Sentinel sink are follow-ups in the ADR.

## Watching a sink

- `GET /admin/audit/export/sinks` (role `viewer`) shows each sink's state (`ok`, `retrying` or `halted`), how far behind it is, its last error and its cursor. No secret is shown, and of the URL only the host.
- The metrics `audit_export_records_delivered_total`, `audit_export_failures_total`, `audit_export_dropped_records_total`, `audit_export_lag_records`, `audit_export_lag_seconds` and `audit_export_delivered_seq`, each labelled `sink`.
- `/readyz` has `checks.audit_export`: `"degraded"` when a sink has halted, or its oldest record not delivered is older than `degraded_lag_seconds`. Readiness never fails because of a sink.

Alert on `audit_export_lag_seconds` growing and on `audit_export_dropped_records_total` going up.

## Pruning

If you prune the audit log (`[audit.retention]`), a prune waits for every sink: it never deletes records a sink has not delivered, and answers 409 `export_behind` instead. A sink that is down for a long time therefore holds back pruning. To let pruning go on anyway, set `max_lag_records` on the sink: a prune may then delete records the sink has not delivered, once the log is that many records ahead of it. Those records are counted as dropped and never reach the receiver.

A sink you remove from the file keeps its cursor row in the database, marked inactive. It holds back no prune. If you add it back under the same name, it carries on from its cursor; records pruned meanwhile are counted as dropped.

## Limits

- **At least once, not exactly once.** A receiver must drop duplicates by `seq`.
- **No Splunk indexer acknowledgement.** A 200 from HEC is taken as delivered. Events HEC accepted and then lost are not sent again.
- **One request at a time per sink.** A sink waits for each answer before it sends the next batch. For a high rate of records, raise `max_batch_records`.
- **The cleartext rule.** `http://` is allowed only to a literal loopback address (`127.0.0.1`, `[::1]`). There is no switch to allow it elsewhere. The sink does not use `HTTPS_PROXY` or other proxy variables.
- **Who can reach what.** A sink sends records to the URL in the file, and nowhere else. Anyone who can change the file can send the audit log elsewhere. Protect the file as you protect the server's keys.
- **Read at start.** Changing `[[audit.export]]` needs a restart.
