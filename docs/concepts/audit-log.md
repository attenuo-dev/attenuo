# Audit log

attenuo writes one record for every decision it makes. The records are chained by hash, so changing or removing one is detectable.

## What gets a record

- Every `tools/call` decision, allow or deny. The proxy also treats `resources/read`, `prompts/get` and a few other methods as calls, so they are recorded too.
- Every allowed call stopped before the forward because its leases were no longer live when checked again after its allow was written, as a second `deny` that names the allow (see [Calls stopped after their allow](#calls-stopped-after-their-allow)).
- The upstream's answer to every allowed request that got a decision, whatever its method (`tools/call`, `resources/read`, `resources/subscribe`, `prompts/get` and the rest), as a `tool_result` record (a digest, not the content).
- Every request or notification an upstream sends to the client on its own, unless the catalog marks its method trusted on that upstream, and every error with a null or missing id or in answer to a request that got no decision that is relayed, as a `tool_result` record with no `decision_id` (see [Tool results and labels](#tool-results-and-labels)).
- Every `sampling/*` or `elicitation/*` request an upstream sends without the `[[upstreams]]` switch that allows it, as a `deny` decision with reason `upstream_request_refused` instead (the first per chain, upstream and method in the record window).
- Every AuthZEN evaluation.
- Every token issued, at hop 0 and at each exchange.
- Every successful lease renewal.
- Every approval opened for a gated call, and every grant or decline of one.
- Every AuthZEN action search, as one `search` record per request. It is not a decision (see [Action searches](#action-searches)).

Requests that carry no decision, such as `tools/list` and `ping`, are not recorded while the token's leases are live. When they are not, the refusal is a `deny` record with the lease reason (`lease_revoked`, ...) and `tool` set to the method (`initialize`, `tools/list`, or `http.POST`, `http.GET`, `http.DELETE`), so an agent that keeps opening sessions after a revocation shows up. These refusals are bounded: the first per delegation chain, tool and reason within the record window (`[proxy] record_window_seconds`, default 60 s) is recorded, and a retry within that window is still refused (its 401 names the first record) but is only logged and counted in `audit_records_suppressed_total{tool,reason}`. One such record can therefore stand for many refused requests of that chain in the following window; the count is in the metric only. An agent that keeps retrying leaves one record per tool per window (a minute by default). When the proxy ends an open response stream (a `GET` listen stream, or a streamed answer) because the leases are no longer live or the token expired, that is one `deny` record with `tool` `stream.end`, the reason (`lease_revoked`, `token_expired`, ...) and the session's hash tag in `session_id`; the stream's last event carries its id as `data.decision_id`. Only the proxy speaks in that shape (`id: null`, error `-32001`): an upstream message of the same shape, in a stream or a plain JSON answer, reaches the client rewritten as error `-32005` with `data.reason` `upstream_stream_end_shape` and the upstream's error under `data.upstream_error`, so a decision id at `data.decision_id` of a `-32001` always names a record. On the `GET` listen stream these records are bounded: at most one per delegation chain and reason per record window (the same `record_window_seconds`, default 60 s), and it is the first, so the log shows when the condition began. Further listen streams of that chain ended for that reason within the window end the same way (their last event names the window's record) but are not recorded: the proxy logs them and counts them in the metric `audit_records_suppressed_total{tool="stream.end",reason}`. One listen-stream `stream.end` record can therefore stand for many streams; it names the server and session of the first, and has no field for the count, which only the metric holds. Nothing else is bounded this way: every tool-call decision, the `stream.end` of a streamed answer, every refused exchange or renewal and every other refusal is recorded each time. A stream the client drops or the upstream ends leaves no record, so a session with a `stream.end` record was cut by attenuo (or shares its chain's record of that window) and one without was not (`attenuo audit tail --tool stream.end`). An operator who wants to see those endings has the metric `proxy_streams_ended_total{cause}` (`client_disconnect`, `upstream_eof`, `upstream_error`, and the re-check causes such as `token_expired`) and the proxy's log lines, which carry the server, the session's hash tag, the subject and the `chain_id` to match against the session's records. A token that does not verify is never recorded. A refused token exchange is a `deny` record when its subject token verified: tool `token.exchange`, kind `decision`, the parent's chain, and a reason such as `exchange_widening` or `exchange_actor_not_permitted` (the full list is in the [HTTP API reference](../reference/http-api.md#token)). A refused lease renewal is a `deny` record when its token verified: tool `lease.renew` (as for a successful renewal), kind `decision`, the token's chain, and the lease reason (`lease_revoked`, `lease_expired`, `lease_unknown` or `chain_not_issued`). Exchanges whose subject token does not verify, and renewals whose token does not, are not recorded. Because refusals are kind `decision`, find them by tool: `attenuo audit tail --tool token.exchange --decision deny` (or `--tool lease.renew`), then `attenuo audit show --id <decision_id>` with the id the error carried. `audit export --kind exchange` lists issued exchanges only; `audit export --tool token.exchange --decision deny` exports the refusals.

## What a record holds

A record names the agent chain and the originating user separately. That is the point: most logs cannot tell an agent action from a user action. A record also has:

- a `kind`, one of `decision`, `tool_result`, `approval_request`, `approval_grant`, `exchange`, `root_token`, `lease_renew`, `lease_revoke`, `admin` or `search` (see [Kind and chain id](#kind-and-chain-id)),
- a `chain_id`, the id of the delegation chain it belongs to (absent for admin actions),
- a decision id, which the client sees in the `X-Attenuo-Decision-Id` header or in the error data of a denial,
- the time, and allow or deny,
- a reason code such as `policy_allow`, `capability_denied` or `lease_revoked`,
- the chain depth, a digest of the chain, and the lease ids,
- the server and tool,
- a digest of the arguments,
- the session id and the ids of the policies that decided,
- with tenancy on, on a decision the platform guard denied, `policy_source: "platform"` (see [The platform guard](../guides/writing-policies.md#the-platform-guard-tenancy)). Only the guard's evaluation sets it, so a reader tells a guard deny by this member, not by the `platform:` prefix of a policy id. Absent on every other record, so records without it keep their bytes and hashes,
- for an allowed call that matched run limits, `budget.charged`: each counter it was charged against and what it held afterwards,
- for a call refused with `budget_exhausted`, `budget.refused`: the limit that refused it (hop, capability, kind, argument name), its maximum, what its counter held, and what the call asked for (`requested`: 1 for a count, the amount for a `sum`, the number of new values for a `distinct`). When several limits are exhausted, it names the first in the order the server checks them: root hop first, then by capability index, then `calls`, `sum`, `calls_per`, `distinct`,
- for a call to a destructive tool, `usage`: the run's calls, amount and whether the destination was seen before, as the policy saw them (when usage is tracked),
- for an action search, `search`: how many candidate tools it evaluated and how many it returned,
- for a root token minted under `[idps.id_jag_ceiling]`, `id_jag_ceiling`: the ID-JAG claims that narrowed the root grant and a digest of their values (see [The ID-JAG ceiling](#the-id-jag-ceiling)),
- for a call the MCP proxy allowed to an upstream with `[upstreams.credential]`, `upstream_credential`: the kind of credential the proxy adds when it forwards the call, `"bearer"`, `"header"` or, for a [token of the user](../guides/per-user-credentials.md), `"user_exchange"`. Never the value or the header name. With `"user_exchange"` the call is allowed before the token is there, so the record does not say that one could be had. Absent on a deny, on every other kind of record and when the upstream has no credential, so records without it keep their bytes and hashes ([ADR-0030](../decisions/0030-upstream-credentials.md)). Only decided calls carry it: `initialize`, lists, notifications, `GET` and `DELETE`, which also go out with the credential, write no record when they pass. A request to such an upstream from a token with no capability for that server is a `deny` record with reason `capability_denied` and tool `http.POST`, `http.GET` or `http.DELETE`.
- on the admin record `admin.audit.single_writer.acknowledge` (reason `single_writer_acknowledged`), `single_writer`: what an operator accepted when they acknowledged a single-writer latch with `attenuo audit single-writer`. It names the head this server had written (`expected_seq`, `expected_hash`), the head it found (`found_seq`, `found_hash`), when it latched (`latched_at`), the head the operator acknowledged (`head_seq`, `head_hash`) and when (`acknowledged_at`); for a marker row that did not parse, `unreadable_marker_sha256` instead of the first five. For a latch found on a tenant's chain it has `chain` (the tenant), its heads are that chain's, and the record is in that chain; `chain` is absent otherwise, so the record of the default chain is as before. The next server writes this record as its first write, before it signs the other writer's rows. Absent on every other record ([ADR-0038](../decisions/0038-single-writer-latch.md)).

The log stores a digest of the arguments, not the arguments. Secrets and personal data in tool inputs do not end up in the log. Run-limit figures are the exception the limits themselves make: `budget.charged[].used_after` already holds the running total of a `sum` argument, so `budget.refused.requested` records the one amount a refused `sum` call asked for. It is never another argument's value: for `calls` and `calls_per` it is 1, for `distinct` a count of values, and the values those limits count are kept only as keyed hashes in the lease store. Because a refused call's exact `sum` amount is in the record, in clear and signed into the hash chain, do not put a `sum` limit on a numeric argument that is itself sensitive.

Issuance and renewal use the same record shape. They have `server` set to `attenuo` and the tool set to `token.root`, `token.exchange` or `lease.renew`.

## Kind and chain id

Two top-level fields let you filter and join an export without reading anything nested.

| `kind` | Written when | `tool` |
| --- | --- | --- |
| `decision` | a tool call or AuthZEN evaluation was decided (allow or deny, including refusals before the policy ran), a token exchange or lease renewal was refused, the proxy ended a response stream on revocation or expiry, or it began to withhold an upstream's own messages past their budget, or it refused an upstream's sampling or elicitation request | the tool called; `token.exchange` for a refused exchange, `lease.renew` for a refused renewal, `stream.end` for an ended stream, the method (as on `tool_result`) for withheld messages, the method when the MCP specification defines it and `(other method)` otherwise for a refused request |
| `tool_result` | the proxy relayed the upstream's answer to an allowed call, a request or notification the upstream sent on its own, or an error it sent with a null or missing id or in answer to a request that got no decision | the tool called, or the method of any other request; for a message of the upstream's own, its method when the MCP specification defines it as sent to the client or the catalog has an entry of that name on that upstream, `(other method)` otherwise |
| `approval_request` | a gated call opened an approval | the tool called |
| `approval_grant` | the user or the operator granted or declined an approval | the tool called |
| `exchange` | a token exchange issued a new hop (a refused one is a `decision`) | `token.exchange` |
| `root_token` | a root token was issued (IdP login, or the dev mint) | `token.root` |
| `lease_renew` | a lease was renewed (a refused renewal is a `decision`) | `lease.renew` |
| `lease_revoke` | a lease and its subtree were revoked with the admin bearer | `admin.lease.revoke` |
| `admin` | any other admin action (policy reload, budget refund, dev root mint) | `admin.*` |
| `search` | an AuthZEN action search was answered (one record per request; it decides nothing) | `authzen.search` |

A record of a request made with a token bound to a DPoP key carries `"dpop_bound": true`, and one made with a token bound to a TLS client certificate carries `"cert_bound": true` ([binding tokens](../guides/binding-tokens-to-keys.md#binding-tokens-to-a-tls-client-certificate)). So does the record of an issuance that bound the new token. Each member is left out when false, so other records hash as before. A root token minted from an ID-JAG bound to a certificate (`cnf.x5t#S256`, [ADR-0025](../decisions/0025-id-jag-certificate-binding.md)) also has `"id_jag_cnf": "x5t#S256"` in the arguments its record digests; other records do not.

### Records about the encryption keys

A store with customer-held keys ([ADR-0040](../decisions/0040-customer-held-encryption-keys.md)) also has these records. They have kind `admin` and are always in the clear, so they can be read when nothing else can. No release writes them yet.

| `tool` | Subject | Written when |
| --- | --- | --- |
| `encryption.enable` | `urn:attenuo:admin:<operator>` | `attenuo store enable-encryption` turned sealing on. |
| `encryption.index_key_created` | `urn:attenuo:admin:key-ring` | An index key was made. |
| `encryption.dek_created` | `urn:attenuo:admin:key-ring` | A data key was made. |
| `encryption.key_unreachable` | `urn:attenuo:admin:key-ring` | The server has no key to seal with, because the key service cannot be used or refuses the server's token. |
| `encryption.key_withdrawn` | `urn:attenuo:admin:key-ring` | The key service refuses the key. |
| `encryption.key_restored` | `urn:attenuo:admin:key-ring` | The keys have worked for 60 seconds after one of the two above. |
| `encryption.rewrap` | `urn:attenuo:admin`, or that with `:<name>` | Every key of the tenant is wrapped under a newer version of the customer's key. The record names that version. `POST /admin/encryption/rewrap` and `attenuo store rewrap-keys` write it at the end of their work. |

The records of a new key hold a commitment to it, which ties the key in the database to the signed chain. An outage has each of its records once. A server that starts during an outage writes its own; one that starts after it writes no `encryption.key_restored` for it. [Encrypting stored data](../guides/encrypting-stored-data.md#when-the-key-service-is-out) says what a server does in an outage.

Checkpoints are not records, so they have no kind: they sit in their own table and appear as `checkpoint` lines in an export.

`chain_id` is the lease id of the chain's first hop. Every hop issued from a root token descends from it, so it is the same for the root token's issuance, each exchange, every call made with any token of the run, and each renewal, and it does not change as hops are added (`chain_digest` does). It is not a new token claim: the lease is already in the token. Admin records have no chain and no `chain_id`.

Both fields are part of the record, so the entry hash covers them, and the SQLite store keeps them in indexed columns that are cross-checked against the stored JSON like the other columns.

## Calls stopped after their allow

An allowed call checks the leases of its chain again once its allow is written, just before it is forwarded (or, on AuthZEN and the gateway route, before the allow is answered); see [ADR-0037](../decisions/0037-postgres-and-high-availability.md) section 11. If a lease was revoked, expired or is unknown by then, or the lease store cannot be read, the call is not forwarded, and a second `decision` record follows the allow: `deny`, the lease reason (`lease_revoked`, `lease_expired`, `lease_unknown`, `chain_not_issued`, `lease_error`), and `decision_id` set to the allow's id. It is the only kind of `decision` record with a `decision_id`. The agent's error carries the id of this second record.

So an allow means the call was decided, and it was forwarded only when no later `decision` record names it. Filters do not join the two: `?decision=allow` (`audit tail --decision allow`, `audit export --decision allow`, the SDKs' `decision="allow"`) still lists a stopped allow. To find what stopped it, list `--kind decision --decision deny` with the lease reason and match `decision_id`; `audit tail` prints it as `stops allow <id>`, and the console links it to the allow. The allow's run-limit charge is not refunded and an approval it used is not given back; `attenuo budget refund` takes either id (the allow's, or the second record's) and refunds the allow. If the second record cannot be written, the call is still not forwarded, and only the error log and `lease_recheck_unrecorded_total` say so.

## Tool results and labels

A `tool_result` record is written after every allowed mediated call that gets an answer, before the proxy relays it. An SSE response gives one record per answering event, and an upstream JSON-RPC error is recorded too. The record has the call's `chain_id`, server and tool, `arguments_digest` and `decision_id` (the id of the decision record that allowed it), and a `result` member:

| Field | Meaning |
| --- | --- |
| `digest` | SHA-256 (hex) of the RFC 8785 canonical JSON of the answer's `result` member, or of its `error` member; of the whole message when it has neither or both, or also has `params` or a `method` that is not a string |
| `size` | length in bytes of that canonical JSON |
| `error` | `true` when the upstream answered a call with a JSON-RPC error; absent otherwise, also for an error with no id or in answer to a request that got no decision, whose tool is `(other method)` |
| `label` | `untrusted`, or `trusted` when the catalog marks the tool's output trusted |
| `fingerprints` | number of span fingerprints kept in the run's index for argument matching; `0` for a trusted result |

The content is not stored. If the record cannot be written, the agent gets a `label_error` denial instead of the answer.

A request or notification the upstream sends to the client on its own (`sampling/createMessage`, `elicitation/create`, `notifications/message`, any method), in the answer to a `POST`, on the `GET` listen stream or in the answer to a `DELETE`, gets the same record before the proxy relays it, for the run of the request whose body carries it. Its `tool` is the method when the method is one the MCP specification defines as sent from server to client (`ping`, `sampling/createMessage`, `elicitation/create`, `roots/list`, `notifications/message`, `notifications/progress` and the rest of `attenuo_core::names::SERVER_TO_CLIENT_METHODS`, from the 2025-03-26, 2025-06-18 and 2025-11-25 revisions) or an MCP method name (segments of letters, digits, `_`, `.` and `-` joined by single `/`, at most 128 bytes) with a catalog entry on that upstream; every other method is `(other method)`, so all of an upstream's other methods share one name and one label source, and a run holds a bounded number of labels however many methods the upstream invents. It has no `decision_id` and no `arguments_digest` of a call (the digest of `{}`). `digest`, `size` and `fingerprints` are of the message's `params`, or of the whole message when its `id` is a string, its method is neither an MCP method name nor in that list, or it has members other than `jsonrpc`, `id`, `method` and `params`, so text the upstream put in a string `id` is matched like the rest. `label` is always `untrusted`: a method the catalog marks trusted on that upstream (`[policy.catalog.<server>."<method>"]` with `output = "trusted"`) writes no record, and trusting it trusts every text that upstream puts in a message of it. A message of the specification's list that carries nothing (no `params`, or `null` or `{}`, and no string `id`, such as a plain `ping`) writes no record and does not taint: every part of it is fixed. An error the upstream sends with a null or missing `id`, in the answer to a `POST` or on the listen stream, answers no call, so it gets this record too: `tool` is `(other method)`, and `digest`, `size` and `fingerprints` are of the whole message. In the answer to a `DELETE` or an error answer to a `GET` such an error is not relayed, and there is no record. An error in answer to a request that got no decision (`initialize`, `ping`, a list request) gets the same record as one with no `id`. The one exception is the code `-32601` ("Method not found"): the client gets it with attenuo's text in place of the upstream's, and there is no record. If the record cannot be written, the message is not relayed; the client of a request gets a `label_error` for it.

Each run may record at most `[limits] upstream_messages_per_minute` such messages (default 600) from one upstream in a minute ([configuration](../reference/config.md#limits)). Past it the proxy withholds that upstream's untrusted messages for the run until the minute ends, and the first one withheld writes a `decision` record with `decision` `deny`, reason `upstream_messages_withheld`, the run's `chain_id`, the server and the method as `tool`, and no `result`: at most one such record per run, upstream and minute. The run is already tainted by the messages recorded before.

An untrusted result taints the run (see [Writing policies](../guides/writing-policies.md#asking-for-approval-after-untrusted-output)). A decision record of a call on a tainted run has `labels: {tainted_by: [seq, ...]}`, the `seq` of the first `tool_result` record of each source, so an auditor can see what the run had read before a call. When an argument of the call copied a value or span of an untrusted result, `labels.untrusted_args: [{arg, seq, kind}]` names it, the `tool_result` record it matched and how (`leaf`, `entity`, `kgram`, or `unreadable` when the index could not be read; then without `seq`), at most 64 entries. A call charged against run limits records `budget: {charged: [{hop, cap, kind, arg, used_after, max}]}`, one entry per counter (`arg` absent for `calls`). `decision_id`, `result`, `labels`, `approval`, `budget`, `search` and `id_jag_ceiling` are omitted when absent, so records without them hash exactly as before.

## Approvals

A call that a policy gates with `@obligation("approval")` gets a `decision` record with reason `approval_required`, and an approval is opened for it. Two exceptions get a `deny` record and no approval: `approval_declined` (below), and `approval_holder_required`, when a PEP's unsigned AuthZEN chain asks for a hop whose token is bound to a DPoP key or TLS client certificate, or whose lease predates the record of token bindings ([ADR-0033](../decisions/0033-refusing-twin-approvals.md)); that record has no `approval` member. Three more records follow an opened approval:

| Record | `kind` | Decision and reason | `approval` member |
| --- | --- | --- | --- |
| approval opened | `approval_request` | `deny`, `approval_requested`; `decision_id` is the gated decision, `labels` as on it | `id`, `call_hash`, `expires_at` |
| granted or declined | `approval_grant` | `allow`, `approval_granted`, or `deny`, `approval_declined`; `decision_id` is the gated decision | `id`, `by` (`user` or `operator`), `approver` (the user's subject or `urn:attenuo:admin`), `method` (`id_token` or `admin_token`), `outcome` (`grant` or `decline`), `call_hash`, `expires_at` |
| the retry that used it | `decision` | `allow`, the policy's reason | `id`, `by` |
| asking again after a decline, while blocked | `decision` | `deny`, `approval_declined` | `id` (the declined approval), `blocked_until` |

A repeated gated call while its approval is still pending gets a new `decision` record but no new `approval_request`. The last row appears only with `[approvals] decline_blocks_retry_seconds` above 0 ([ADR-0029](../decisions/0029-declined-approvals.md)): the same hop and holder asked again for a call declined less than that long ago, and no approval was opened. `blocked_until` is left out of every other record, so their hashes do not change. The record of the retry and the consumption of the grant go together: the grant is given back if the retry is not allowed or its record cannot be written, so every used grant has exactly one allowed decision naming it. A test in `attenuo-audit` pins the hashes of these records and checks that records without them hash as before.

## Action searches

`POST /access/v1/search/action` ([AuthZEN](../reference/authzen.md#action-search)) asks which tools of one MCP server the run may call with the given arguments. The caller chooses the arguments, so a search can be used to try values against the policy. Each answered search writes one record, for the whole request:

| Member | Value |
| --- | --- |
| `kind` | `search` |
| `decision`, `reason` | `allow`, `search_answered` |
| `server`, `tool` | the searched server, `authzen.search` |
| `arguments_digest` | the digest of `context.input`, the same one an evaluation of that request records |
| `session_id`, `dpop_bound`, `cert_bound` | as for an evaluation |
| `search` | `{"evaluated": n, "permitted": m}`: the candidates this page evaluated and how many it returned |

A `search` record is not a decision. It allows nothing, charges nothing and takes no approval, and `kind=decision` does not return it. A search refused before it evaluated anything (a 400, 401, 403 or a 429 from `[limits] authzen_search_requests_per_minute`) writes no record. If the record cannot be written, the search answers 500 and returns nothing.

## The ID-JAG ceiling

A root token minted from an ID-JAG under `[idps.id_jag_ceiling]` ([configuration](../reference/config.md#idpsidjagceiling)) has an `id_jag_ceiling` member:

| Member | Value |
| --- | --- |
| `claims` | the ID-JAG claims that narrowed the root grant, in this order: `resource`, `scope`, `authorization_details`. These are the claims the ID-JAG carried with a value other than `null`. The list is empty when it carried none of them; the ceiling then kept the root grant as it is. |
| `claims_digest` | SHA-256 (hex) of the RFC 8785 JSON of an object that maps each name in `claims` to its full value in the verified ID-JAG. With no claims, the digest of `{}`. |

The values are not stored, only their digest. Whoever holds the ID-JAG can check it against the record. Without the option, and for an ID token, the record has no such member. A refused intake writes no record. The same claim names are also in the record's arguments, and so in its `arguments_digest`, as before.

## The hash chain

Entries are stored in SQLite as `{seq, prev_hash, record, entry_hash}`. The entry hash is SHA-256 over the RFC 8785 canonical JSON of the array `["attenuo-audit-entry-v2", seq, prev_hash, record]`. Canonical JSON sorts object members and fixes how strings and numbers are written, so the hash depends only on the values: any RFC 8785 implementation, in any language, gets the same bytes. The first entry uses a fixed genesis value for `prev_hash`.

The `v2` in the tag is the hash construction. `kind` and `chain_id` were added to the record before anything was released, so they are part of v2 and did not bump it; a database created earlier on the same day, without the two columns, is refused at open with a message to start a new file. Logs written before v2 (plain `serde_json` output, no tag) are refused when the database is opened, with an error that says to start a new file. There is no migration: no logs were released in the old form.

A sealed entry has its own construction. Its `record` is an envelope (`attenuo-sealed-record-v1`): the record's time, kind, decision, reason, run and leases in the clear, and everything else encrypted under a key the customer holds. Its hash covers `["attenuo-audit-entry-v3", seq, prev_hash, envelope]`, so the chain, the checkpoints and an export verify without the key, also after the key is gone. That check does not say what the ciphertext holds. A chain is sealed from the record that its encryption was turned on (`encryption.enable`), or from the record of its first key or its first sealed entry where a file or a pruned log starts later than that. After it a clear entry is a break, except a few records of a fixed form that say nothing of a call: the records of keys taken into use, of an outage of the keys and its end, and the denials and lease revocations made during one. A tenant's chain that was imported from another store starts anew here: from its `tenant.import` record on, at the place where the tenant's own rows begin, only the tenant's own encryption counts, not that of the source. No released server writes sealed entries yet; `attenuo audit verify` and the SDKs already check them. An export or an archive with a sealed entry in its range has the format `attenuo-audit-export-v4`, and the record id of a sealed entry may be on one entry only, across all files that are verified together ([ADR-0040](../decisions/0040-customer-held-encryption-keys.md)).

Change a byte in a record and its hash no longer matches. Delete a row in the middle and the next row points at the wrong parent. Reorder rows and the links break. Tests cover each of these cases.

## Failing closed

The audit append is part of the decision. If the log cannot be written, the decision becomes a deny with the reason `audit_error`. An action that cannot be recorded does not happen. The same goes for issuance: if the append fails, the new lease is revoked, so an unrecorded token is unusable.

## Signed checkpoints

A hash chain alone cannot show that the newest entries were deleted, or that someone with write access rebuilt the whole chain. Checkpoints close that gap. A checkpoint is `{seq, head_hash, at, kid, signature}`: the issuer's Ed25519 key signs the head of the chain, under the context string `attenuo-checkpoint-v1` so the signature is good for nothing else.

- One is written every `[audit] checkpoint_every` entries (default 1000), just after the append that reaches it commits, by a thread that signs with no lock held. If the signer is slow or down, appends go on until the log holds `checkpoint_every + min(64, checkpoint_every) - 1` entries past the newest checkpoint, and an operator's revocations and narrowing reloads `min(64, checkpoint_every)` further; then appends are refused until a checkpoint is signed. A checkpoint still owed when the server stops is signed at its next start.
- The commit that writes a checkpoint is synced to disk (`synchronous=FULL`) even at `durability = "normal"`, which syncs the entries it covers too, and only then does the checkpoint go to the code that ships it elsewhere. A power failure cannot take back entries that a shipped checkpoint covers.
- One is written every `[audit] checkpoint_interval_seconds` (default 300) if entries arrived since the last one, so the tail of a quiet log is covered too. Whichever trigger fires first wins.
- `GET /admin/audit/checkpoint` signs the current head on demand and returns it (it waits for the signer at most 2.5 s). Copy that somewhere the host cannot write.
- Count checkpoints fall on multiples of `checkpoint_every`. A signer that was down or behind signs the newest boundary, or the head, when it gets to sign again, not each boundary it missed, so two neighbouring checkpoints can be more than `checkpoint_every` entries apart. That is not a fault, and the entries between them are still covered by the later checkpoint, but until it was signed only the hash chain covered them. `attenuo audit verify` reports the widest such stretch and warns when it is wider than `checkpoint_every`.

Verification needs only the public keys of the audit log, which the server publishes at [`/.well-known/attenuo-audit-keys.json`](../reference/http-api.md#keys-of-the-audit-log) (in no release yet: a 0.6.0 server has them in `/.well-known/jwks.json`). They are the key that signs now and the retired ones, also the keys of `previous_audit_key_paths`, which the JWKS does not have. The `authorities` of that document vouch for no checkpoint. A checkpoint fails if its signature is bad, if its `kid` is not among those keys, if the entry hash at its `seq` differs from `head_hash` (history was rewritten, even with every later hash recomputed), or if the log is now shorter than its `seq` (truncation). After a key rotation, old checkpoints keep verifying as long as the retired key stays in `[issuer] previous_key_paths`, or, once the tokens it signed have expired, in `previous_audit_key_paths`, where it verifies no token.

`attenuo audit verify` and `attenuo audit prune` fetch that document, and from a server that answers `404` for it, one from before the document, the JWKS. Any other failure is an error: the JWKS can lack a key that the log needs. Save the document with every export and every archive, and note its `kid`s where the server cannot change them:

```sh
curl -fsS https://attenuo.example.com/.well-known/attenuo-audit-keys.json > audit-keys.json
```

What it does not give you: the signing key lives on the same server. Someone who controls the server process can sign a rewritten history. Checkpoints that left the host before the compromise still catch it, which is what the checkpoint sink is for.

## Shipping checkpoints off the host

`[audit.sink]` sends every checkpoint the log creates somewhere the host cannot rewrite, as soon as the commit that wrote it is on disk ([reference](../reference/config.md#auditsink)). Three kinds:

- `webhook`: `POST` to `url`, `Content-Type: application/json`, optional `Authorization: Bearer`, headers `X-Attenuo-Checkpoint-Seq` and `X-Attenuo-Checkpoint-Sha256`. Any 2xx is delivered; redirects are not followed.
- `file`: append one line to `path` and `fsync` it. For operators who already ship files with their own agent. Put the file on another mount (the server warns at startup when it shares a filesystem with the SQLite file), ideally append-only (`chattr +a`).
- `s3`: `PUT <endpoint>/<bucket>/<prefix><seq, 20 digits>-<first 16 hex of checkpoint_sha256>.json`, signed with AWS Signature Version 4 (implemented in the server on `ring` and `sha2`; no AWS SDK). Requests are path-style (the bucket is the first path segment; there is no virtual-hosted mode). Each PUT carries `x-amz-sdk-checksum-algorithm: SHA256` and `x-amz-checksum-sha256`, both signed, which AWS documents as required for a bucket with an Object Lock retention period. The `endpoint` must have a host and no path, query or fragment, or the server refuses to start. Credentials come from the config or `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`; with a session token (temporary STS credentials) each PUT also sends `x-amz-security-token`, signed. They are read once at start and never refreshed, so temporary credentials need a restart before they expire (after it every PUT is refused and checkpoints queue). A refused PUT is logged with S3's error code (`S3 answered 403 Forbidden (InvalidTokenId)`), which tells a wrong or expired session token from a wrong secret (`SignatureDoesNotMatch`); the code for expired credentials depends on the store (MinIO answered `InvalidAccessKeyId`, AWS documents `ExpiredToken`). Run against MinIO on 2026-11-14 (see [Tested against MinIO](#tested-against-minio)); never run against AWS S3.

`webhook` and `s3` check the receiver's certificate against the web PKI roots built into attenuo (not the system trust store). For a receiver or a self-hosted S3-compatible store whose certificate a private CA issued, `ca_pem_path` names a PEM file of CA certificates the sink trusts in addition, for its own requests only; the hostname check stays. A refused TLS connection is logged with its cause (`invalid peer certificate: UnknownIssuer`).

Each delivery is one canonical JSON object (format `attenuo-shipped-checkpoint-v1`): the checkpoint record, its `kid` and `signature` repeated at the top level, the server's `public_url`, and `checkpoint_sha256`, the hex SHA-256 of the checkpoint's RFC 8785 canonical JSON. The same object is the webhook body, one line of the file, and one S3 object, so the shipped copies of any kind can be collected into one JSON Lines file.

The log's hook only queues; it never waits on the network or the disk. The queue is in memory, so the server also looks in the log for what has no known delivery: at start and every 60 seconds it queues the newest checkpoint that verifies under the keys in force, and each prune anchor, unless a delivery of it is on record or it is queued already. In a SQLite file the record of a checkpoint is a note: one row for each audit chain and sink, with the seq and the hash of the newest checkpoint that the sink took. The note proves nothing, since nobody signs it. It counts only while it names a checkpoint that the log holds and that verifies; any other note is passed over, and logged unless a prune took its checkpoint, and the newest checkpoint is sent once more. So a sink can get a copy, also when the server stopped before it wrote the note. A webhook must answer a copy of what it already holds with a 2xx: any other answer is a failed delivery, and it is tried again before anything newer is sent. A second copy changes nothing for `--checkpoints`. What is on record is about the destination, not about what is there now: if you empty the sink or replace its file, the server does not send the newest checkpoint again. Give the sink a new path, URL or prefix, and the next start sends it. The queue holds `queue_capacity` checkpoints (default 1024). When it is full the oldest queued checkpoint is dropped and `attenuo_audit_sink_dropped_total` counts it: every later checkpoint covers the entries an earlier one does, so the newest are the ones to keep. One background thread delivers in order. A failed delivery is retried, never skipped, with exponential backoff from `initial_backoff_ms` (500) doubling to `max_backoff_seconds` (60), each wait drawn between half and all of that. `/readyz` adds `"degraded": true` and `checks.checkpoint_sink = "degraded"` when the queue is full or the oldest undelivered checkpoint is older than `max_lag_seconds` (300); it stays 200 unless `fail_readiness = true`. Metrics: `audit_sink_delivered_total`, `audit_sink_failures_total`, `audit_sink_dropped_total`, `audit_sink_queue_depth`, `audit_sink_oldest_undelivered_timestamp_seconds`. At shutdown the queue gets five seconds to drain.

**After a restore of an older copy** the sink holds checkpoints that the log no longer has, and what the store knows of its deliveries went back with it. On SQLite, when the copy has a note of its newest checkpoint, a start sends the sink nothing that shows it. Without that note, as in a copy from before schema 27, the start sends that checkpoint once more, and its `seq` is lower than the newest the sink has. The sink can also show the loss once the server signs checkpoints again: a `seq` comes lower than one it already has, or it holds two checkpoints with different hashes for one `seq`. It need not, when the next `seq` is higher than all it has. The Postgres store is the same in this, but there every start and takeover also reads the sink's newest checkpoint back when the sink can be read, and refuses a database that is behind it ([rollback reference](../guides/postgres-durability.md#the-rollback-reference)). On SQLite, compare the log with the sink yourself after a restore ([Checking a restore](../guides/backup-restore.md#checking-a-restore)).

The sink's credentials are on the host too, so an attacker who holds the host can also send to the sink. Give the server credentials that can only add: a webhook receiver that never overwrites (and answers 2xx to a copy of what it holds), an S3 policy with `s3:PutObject` only plus versioning or Object Lock, a file another user owns with the append-only attribute. They can then add a forged checkpoint but not remove the original, and two different checkpoints for one `seq` are themselves reported. With S3, `s3:PutObject` still lets them overwrite an object's key: versioning keeps the original as an older version, but a plain `GET` (or `aws s3 cp`, `mc cp`) of the key returns the newest one. Collect every version of every object (`aws s3api list-object-versions`, `mc ls --versions`) into the file you cross-check against.

### Tested against MinIO

`scripts/live-minio-smoke.sh` (not part of CI) ran the S3 sink on 2026-11-14 against MinIO RELEASE.2025-07-23 (`bitnamilegacy/minio:2025.7.23`, `sha256:8935e75fa5d11295c17171e4aa49efe390a1193cd7f12e4d21b92af9ffef09d7`, on 127.0.0.1 over plain HTTP; the `minio/minio` repository is no longer on Docker Hub). The bucket was created with Object Lock and a default COMPLIANCE retention of one day, and the server's keys were a MinIO user whose only permission was `s3:PutObject` on it. What the run checked, all passing:

- One object per signed checkpoint, at `<prefix><seq, 20 digits>-<16 hex of checkpoint_sha256>.json`, path-style. Each object's bytes are the canonical `attenuo-shipped-checkpoint-v1` envelope of the checkpoint the server signed: field for field the checkpoint in `attenuo audit export`, `checkpoint_sha256` recomputed, `public_url` the server's.
- Every PUT carries `x-amz-sdk-checksum-algorithm: SHA256` and `x-amz-checksum-sha256` (base64 of the body's SHA-256), both signed: what AWS documents as required for an upload into a bucket with an Object Lock retention period (PutObject: "The `Content-MD5` or `x-amz-sdk-checksum-algorithm` header is required for any request to upload an object with a retention period configured using Amazon S3 Object Lock"). Checked in a second run the same day, after the header was added: MinIO accepted every upload into the Object Lock bucket, a `HEAD` with `x-amz-checksum-mode: ENABLED` returned for each object the SHA-256 of its bytes, and a PUT with a wrong `x-amz-checksum-sha256` (sent by curl with the sink user's keys, since the server has no way to send a wrong one) was refused with `400 XAmzContentChecksumMismatch` and stored nothing. The first run, without the header, was accepted too: MinIO does not ask for it.
- `attenuo audit verify --file export.jsonl --jwks audit-keys.json --checkpoints shipped.jsonl` (the objects joined one per line) accepts the export, and exits 2 once one object's `head_hash` is changed.
- The PutObject-only keys can neither read, list nor delete. Overwriting an object with them adds a version and keeps the original, which COMPLIANCE retention keeps even the MinIO root user from deleting; a plain read of the key then returns the overwrite, and a cross-check against every version reports it (exit 2).
- A wrong secret: every PUT is refused with 403, the server logs `[audit.sink] delivery failed; retrying ... S3 answered 403 Forbidden` and keeps retrying, tokens are issued and calls are decided as usual (an allowed call, a `policy_deny`), and `/readyz` stays 200 with `"degraded": true` and `checks.checkpoint_sink = "degraded"` once `max_lag_seconds` has passed.
- Endpoint spellings: `http://LOCALHOST:<port>/` (upper case, trailing `/`) and `http://127.0.0.1:80` (an explicit default port) both deliver. Before the fix that came with this run, neither delivered (`:80` was answered 403): the signed host was the endpoint as written, the host sent was lowercased and without the default port.

`scripts/live-minio-tls-sts-smoke.sh` (not part of CI) ran the sink the same day against the same MinIO serving TLS, with a certificate for `127.0.0.1` and `localhost` from a CA the script makes with openssl, and the same bucket setup and PutObject-only user. It found that the sink could not trust a private CA at all (it trusts only the built-in web PKI roots) and that a refused TLS connection was logged as `request failed: error sending request`, without its cause; both were fixed with this run (`ca_pem_path`, and the error now carries its causes). Four runs: the first and third stopped on faults in the script itself (a server restart with a new ephemeral issuer key, and an object count taken too early), the second passed without the expiry step and the fourth passed with it. What they checked:

- Without `ca_pem_path`, and with `ca_pem_path` naming another CA, every PUT is refused and the log says `invalid peer certificate: UnknownIssuer`; decisions are made as usual, `/readyz` stays 200 and reports the sink degraded. A `ca_pem_path` holding no certificate refuses to start, naming the key and the file.
- With the run's CA: one object per checkpoint, each the canonical envelope of the checkpoint the server signed, and `attenuo audit verify --checkpoints` accepts the export against them and exits 2 once one is altered.
- Endpoint spellings over TLS: `https://LOCALHOST:<port>/` (a non-default port), and `https://127.0.0.1:443` and `https://127.0.0.1` against a second TLS MinIO on port 443: all deliver, the signed host being what is sent (no `:443`).
- `http://` next to `https://`: a plain-HTTP MinIO on another port gets objects from an `http://` endpoint while the TLS one runs (with `ca_pem_path` set, which the server warns is not used); `http://` to the TLS port is refused with `S3 answered 400 Bad Request`, and `https://` to the plain port with `received corrupt message of type InvalidContentType`.
- STS: `AssumeRole` for the PutObject-only user (a SigV4-signed POST to MinIO's STS) gives a temporary key, secret and session token. With all three the sink delivers, and MinIO's own trace (`mc admin trace --verbose`) shows each PutObject carrying `X-Amz-Security-Token` equal to the issued token, listed in `SignedHeaders`, answered 200. The temporary key and secret without the token, and with one character of the token changed, are refused with `S3 answered 403 Forbidden (InvalidTokenId)`; decisions are still made, `attenuo_audit_sink_failures_total` rises, `/readyz` reports the sink degraded, and nothing is stored.
- Expiry (`STS_EXPIRY=1`, one run; MinIO's shortest `AssumeRole` is 900 seconds): credentials from `AssumeRole` deliver until they expire; after that every PUT is refused with `S3 answered 403 Forbidden (InvalidAccessKeyId)` (MinIO's code for expired temporary credentials; AWS documents `ExpiredToken`), nothing reaches the bucket, decisions are still made and `/readyz` reports the sink degraded once `max_lag_seconds` passes. Nothing refreshes them: the sink reads its credentials once, at start. A restart on the same log with new credentials delivers again; the checkpoints queued while the old ones were refused were in memory and are not re-sent (5 objects for 8 checkpoints in that run), and the next checkpoint shipped covers their entries.

Not run: AWS S3 itself (signing region other than `us-east-1`, AWS's own certificates and STS, and whether AWS accepts the sink's checksum headers for an Object Lock bucket with a default retention as its documentation says it should; only MinIO was run), a bucket with versioning but no Object Lock, and a webhook receiver over TLS against real software (the unit tests cover `ca_pem_path` for webhooks with a TLS server made in the test).

To check a log against what was shipped:

```sh
attenuo audit export --out export.jsonl
attenuo audit verify --file export.jsonl --jwks audit-keys.json --checkpoints shipped.jsonl
```

For every shipped checkpoint inside the export's range, the export must hold the same checkpoint at that `seq`, field for field, and its entry there must hash to the shipped `head_hash`. A different checkpoint is reported as signed again after shipping (with the fields that differ); a missing one as deleted. A shipped copy whose signature does not verify under those keys, or whose envelope disagrees with itself, is reported instead of trusted. The export's entry at the seq of a shipped prune's record, when it holds one, must hash to the anchor's `prune_entry_hash`. Shipped checkpoints past the export's range are counted (`beyond_range`). Exit status 2 on any mismatch.

When the export is to run to the head of the log, say so with `--expect-head`. A shipped checkpoint past the export's end is then a mismatch too, and so is a prune anchor whose prune record is past it, or a shipped file with no checkpoint of an entry: the export is cut short, or the log is shorter than what was shipped. An export with no entry ends at seq 0, whatever range its header names, so it fails against any shipped file. An export that starts after the newest shipped checkpoint fails too, unless its header holds the anchor of the prune before it, or its first entry follows the one that checkpoint signs. With several files the last one is held to this, whatever the earlier ones hold. Collect the shipped copies first and export after that. A running server ships new checkpoints all the time, and one signed after the export is past its end. The entries after the last shipped checkpoint are not covered: no copy shows that they were there.

In code: `attenuo_audit::{parse_shipped, cross_check}` (`cross_check_with` for the option), `attenuo.audit.cross_check` (Python) and `crossCheck` (TypeScript), which check the shipped prune anchors as well; see [Verifying in code](#verifying-in-code).

## Reading and verifying

- `attenuo audit tail` shows recent entries. `--follow` keeps polling.
- `attenuo audit verify` walks the whole chain, checks the checkpoint signatures, and prints the last signed `seq` and how many entries come after it. It also prints the widest stretch of entries between two neighbouring checkpoints, with a `WARNING` line when it is wider than the server's `checkpoint_every` (or `--expect-checkpoint-every`); the warning does not change the exit code. It exits 2 if the chain is broken or a checkpoint is invalid.
- `attenuo audit export --from 100 --to 200 --format jsonl` writes a slice of the log with the checkpoints inside it, one canonical JSON object per line, after a header that declares the range (format `attenuo-audit-export-v2`). `attenuo audit verify --file export.jsonl --jwks audit-keys.json` checks that file on any machine, with no admin token and no access to the server: it re-hashes every entry, checks the links, verifies each checkpoint signature and compares its head hash to the entry at that `seq`.
- `attenuo audit export --open` writes an opened copy of a log whose records are stored sealed, for a person to read; see [An opened copy](#an-opened-copy). It is no evidence, and nothing verifies it.
- That check is strict. It fails a file that starts or ends short of the range in its header (truncated), a file that holds entries outside that range, a file with no entry, and a file with entries after its last valid checkpoint. A file with no entry shows nothing of what the log holds; `--allow-empty` accepts it, for the export of a log that has none yet. Entries after the last checkpoint are covered by the hash chain only, and anyone who can write the file can append them. To check an export taken while the log was ahead of its newest checkpoint, pass `--allow-unsigned-tail`; the report still says how many entries are unsigned. Or sign the head first (`GET /admin/audit/checkpoint`) and export up to it.
- `--checkpoints shipped.jsonl` adds a cross-check against checkpoints shipped off the host, and `--expect-head` fails an export that does not run to the newest of them; see [Shipping checkpoints off the host](#shipping-checkpoints-off-the-host).
- `GET /admin/audit`, `/admin/audit/verify`, `/admin/audit/checkpoint` and `/admin/audit/export` are the matching admin endpoints. `GET /admin/audit` also filters (by kind, decision, reason, subject, agent, lease, server, tool, chain id and time) and pages newest first; `/admin/audit/entries/{seq}` and `/admin/audit/records/{id}` return one entry with the current state of its leases and the checkpoint that covers it; `/admin/audit/checkpoints` lists stored checkpoints without signing one. `GET /admin/audit` shows a sealed entry opened, or, when its key cannot be used, with its clear header, and says which in the member `content`; it answers also while no key can be had. One answer asks for a bounded number of keys, and says where to go on when it needed more. See the [HTTP API](../reference/http-api.md#querying-the-audit-log).
- The Python SDK (`attenuo.audit.verify_export`) and the TypeScript SDK (`verifyExport`) run the same strict check in your own code, with the public keys of the audit log as the only input; see [Verifying in code](#verifying-in-code).

### Filtering an export

`attenuo audit export --kind lease_renew`, `--chain-id <lease>`, `--tool <tool>` and `--decision allow|deny` (or `?kind=`, `?chain_id=`, `?tool=` and `?decision=` on the endpoint, alone or together, on top of `from` and `to`) keep only the matching entries (`decision=allow` includes allows that were [stopped after their allow](#calls-stopped-after-their-allow)). The header then carries a `filter` member that names them, for example `"filter":{"decision":"deny","tool":"token.exchange"}`. `tool` and `decision` were added to `filter` after `kind` and `chain_id`, within the same format `attenuo-audit-export-v2`: a member that is absent means that filter was not used, so a header written before they existed reads the same as it always did, and a verifier from before then still refuses a file filtered on them, since it refuses any header with a `filter`. A filtered file has gaps in its hash chain by construction, so nothing can show that it is complete, and `audit verify --file` refuses it with an error rather than a verdict. Verify an unfiltered export, then filter that, or filter the log and keep the unfiltered export as the evidence. Each entry in a filtered export still carries its own `entry_hash`, so you can recompute it. The SDKs take the same filters (`audit_export(tool="token.exchange", decision="deny")` in Python, `auditExport(1, undefined, { tool: "token.exchange", decision: "deny" })` in TypeScript), and their offline verifiers refuse a filtered file the same way.

### An opened copy

The export of a sealed log holds the envelopes as they are stored. It verifies without the key, and nobody can read a name in it. To read the records, ask for an opened copy: `attenuo audit export --open --out copy.jsonl`, or `GET /admin/audit/export?open=true`. No released server writes sealed entries yet, and one whose log has no keys refuses the request.

- Its header names the format `attenuo-audit-opened-v1`. The line of an entry that is stored sealed has its record in the clear and `"sealed": true`.
- An entry whose key was withdrawn, or that does not open, keeps its envelope, and `unopened` says why. The last line counts the entries, the opened ones and the ones that were not opened. A copy without that line is not whole.
- It proves nothing. The hashes in it are those of the sealed entries, so nobody can check the records shown against them. `audit verify --file`, both SDKs, `store import` and `tenant import` refuse the file and say what it is. Keep the plain export as evidence.
- It is a copy in the clear. Withdrawing or destroying the key does not reach it. The CLI makes the file readable by its owner only, and gives it its name only when the copy is whole.

### Verifying in code

```python
from attenuo import verify_export

keys = client.audit_keys()  # GET /.well-known/attenuo-audit-keys.json
report = verify_export("audit.jsonl", checkpoint_public_keys=keys)
if not report.ok:
    print(report.first_bad_seq, report.bad_checkpoints, report.truncated, report.unsigned_tail)
```

```ts
import { verifyExport } from "@attenuo/sdk";

const keys = await client.auditKeys(); // GET /.well-known/attenuo-audit-keys.json
const report = await verifyExport({ path: "audit.jsonl" }, { checkpointPublicKeys: keys });
```

`audit_keys()` and `auditKeys()` are in no release of the SDKs yet; with 0.6.0, pass the keys of a saved file. `cross_check(export, shipped, checkpoint_public_keys=keys)` in Python and `crossCheck(export, shipped, { checkpointPublicKeys })` in TypeScript run the shipped-checkpoint cross-check above with the same findings: signed again after shipping, deleted, two different shipped copies for one `seq`, and a shipped copy that does not verify, each with the Rust reason text and the line of the shipped file. They check the shipped prune anchors of the same file too, as `--checkpoints` does, and report them in `anchors`; `ok` covers both. `expect_head=True` (Python) and `expectHead: true` (TypeScript) are `--expect-head`, as `allow_empty` and `allowEmpty` of the export check are `--allow-empty`.

Both follow the Rust check rule for rule: a file as the server wrote it gets the same verdict, and an edited one the same `first_bad_seq`, but for the differences named at the end of this paragraph. The verifiers read the default chain unless you name another one with `tenant` or `platform`; without tenancy every log is the default chain. A file that is not an export at all (no header, wrong format, filtered, not JSON) raises `ExportError`. The cross-language tests in `sdk/python/tests/test_integration.py` export from a real server, flip one byte and check that the Rust CLI, Python and TypeScript all name the same `seq`; a second one runs a server with a file sink and the issuer key in the test's hands, rewrites and re-signs the export, deletes a checkpoint, and tampers with the shipped file, and checks that all three report the same mismatches (`seq`, line and reason). All three refuse an export with duplicate object members. Rust refuses the whole file, too, for a member of the wrong type, a whole number written with a fraction or an exponent (`2.0`), and a member name its JSON library keeps for itself; there an SDK reports a break at that seq, or accepts the file when the record still has the same canonical JSON. They also differ on a record in the clear that was hashed and signed with a member of another name, a missing one or one of the wrong type, which no server writes: Rust reports a break or refuses the file, and the SDKs, which hash the record as it appears in the file, do not check its members. TypeScript also refuses integers beyond 2^53 (Python and Rust keep a `u64` seq exact).

### Opening a sealed log offline

A log that is encrypted under a key the customer holds ([ADR-0040](../decisions/0040-customer-held-encryption-keys.md)) can be checked by anyone without that key: the hashes, the links, the checkpoints and the clear headers. That does not show what is sealed in the entries, nor that anything can be opened at all. An auditor who may use the key can check that too, on a machine that has neither the server nor its config. No released server seals entries yet, so there is nothing to open until `[encryption]` can be turned on.

The auditor needs four things:

1. **The files.** The exports and the prune archives (`attenuo audit export`, `attenuo audit prune`). Each data key and each index key is recorded in the log itself when it is taken into use, in the clear (`encryption.dek_created`, `encryption.index_key_created`), so give the archives that hold these records as well. An index key can be older than the oldest entry of an export.
2. **The public keys of the audit log**, the saved audit keys document, from a source the auditor trusts, for `--jwks`.
3. **The key bundle**, from `attenuo encryption export-keys --out keys.json`: every data key and index key of the tenant, each wrapped under the key encryption key (KEK). Take it after the export, so that it has every key the export names. An operator who may export the log (role `viewer`) may take it, and the server writes an audit record of it first (`admin.encryption.keys.export`).
4. **The use of the KEK**, in a file of the auditor's own for `--kms`. It holds one `[encryption]` section as the server's config does, with the auditor's own way to the key, and must be readable by nobody else:

```toml
[encryption]
backend = "file"
key_path = "/home/auditor/kek"
```

With the KEK in Vault, the file names the Vault key and a file with the auditor's own token. The token needs `update` on `transit/decrypt/attenuo-kek` and `read` on `auth/token/lookup-self`, which Vault's default policy gives, and nothing else:

```toml
[encryption]
backend = "vault"

[encryption.vault]
address = "https://vault.example.com:8200"
key = "attenuo-kek"
token_path = "/home/auditor/vault-token"
```

Then one command says whether the log is whole and opens:

```sh
attenuo audit verify --file archive.jsonl --file retained.jsonl --jwks audit-keys.json \
    --open --keys keys.json --kms kms.toml
```

It exits 0 only when the files verify as one log, every sealed entry in them opened, and no two records of a key taken into use disagree. The report of the files is printed in any case, also when the bundle or the KEK cannot be used. Then each record is the one its clear header describes, keyed tags included. It prints no record: the answer is counts, seqs and key ids.

**The bundle is not evidence.** Nobody signs it. It only brings the wrapped keys. Which key an entry must open under is said by the key's own record in the files, whose commitment the signed checkpoints cover. A bundle with other keys, and commitments made to fit them, opens nothing: the report says `does_not_match`. When the files do not hold the record of a key, its entries count as not opened (`no_key_record`), whatever the bundle says of it.

**The unsigned tail.** With `--allow-unsigned-tail` the last file may run past its last checkpoint. Nothing signs those entries, so whoever holds the file could have added them. A key's record there counts only for the entries after it, never for the signed ones. "Opened" says of the entries in the tail that they fit their keys, not that the server wrote them. And in files that start at seq 1, a key's record must come before what the key sealed, as the server writes it. When it does not, no archive is missing: treat the entry as one the server did not write.

A key service that does not answer is not a refusal: those entries are `key_service_away`, nothing is known of them, and the command can be run again. The [CLI reference](../reference/cli.md#opening-the-sealed-entries) lists every class and exit code.

**What stays with the auditor.** The bundle and the use of the KEK together open the tenant's whole log, not only the files given. The same data keys seal the values in the lease store (approval arguments, subjects, notices), so with a copy of the database they open those too. Give the auditor's identity the right to unwrap and nothing else where the key service can say so, and take it back afterwards. A copy of a key file cannot be taken back: with `backend = "file"`, run the command on a host of yours instead of handing the file out.

**A bundle outlives a shred.** When the platform shreds a tenant it deletes the tenant's key rows from the database. A bundle taken before is a copy of them and still opens the exports and the backups, for as long as the KEK can be used. So keep bundles as evidence, as safe as the exports and backups they belong to. To make all of them useless, destroy the KEK in the key service, its backups included. Rotating the KEK is not enough: a bundle stays under the KEK version of its day until that version is disabled or destroyed. Each bundle given out has a record in the tenant's audit log, with the tool `admin.encryption.keys.export` ([ADR-0040](../decisions/0040-customer-held-encryption-keys.md), section 7).

**List the bundles before a shred, and keep the list outside the tenant's log.** In a sealed log the tool and the operator of these records are sealed too. Once the tenant's keys are gone, by a shred or with the KEK, what is left to read is that there was an admin action, and when. A record that was pruned is only in its archive, and no command shows the opened records of an archive yet, so read the list before a prune takes them. The server also writes a line to its own log for each bundle, and a SIEM sink with `content = "opened"` sends the record in the clear.

**The machine it runs on.** While the command runs, its memory holds keys and opened records. On Linux it keeps itself out of core dumps and away from the debuggers of its own account. macOS has no such mark, and the command says so on stderr. Swap, a hibernation image and a snapshot of a virtual machine can hold that memory on any system, so use a machine whose disk is encrypted and that is not snapshotted while it runs. On Windows `--open` does not work: the rules for the `--kms` file cannot be checked there, and it is refused.

## Pruning the oldest entries

By default the log is never pruned. With `[audit.retention] prune = "manual"` ([config](../reference/config.md#auditretention)) the admin can remove the entries `1..=B`, where B is a signed checkpoint old enough (`min_age_seconds`, 90 days by default) that no live run still points into it and that `[audit.sink]` has already delivered ([ADR-0015](../decisions/0015-audit-retention.md), [HTTP API](../reference/http-api.md#audit-retention)):

```sh
attenuo audit prune --before 2026-08-01T00:00:00Z --dry-run      # the plan only
attenuo audit prune --before 2026-08-01T00:00:00Z --archive /mnt/archive/attenuo-0001.jsonl
```

[`attenuo audit prune`](../reference/cli.md#audit-prune) runs the whole procedure:

1. `GET /admin/audit/prune/plan?before=<time>` names the largest B the guards allow, and `from`, the first entry the log still holds (1 before the first prune, the previous B + 1 after it).
2. It exports `from..=B` to a temporary file next to `--archive` (mode 0600 on Unix), flushed to disk, and verifies it strictly with the keys of the audit log (`--jwks`, or the server's; keys fetched from the server only show that the file is consistent with the keys it publishes). The file must be the plan's range, start where the log now starts and end at the entry the plan's checkpoint signs. It is then moved to `--archive`, never over an existing file. That file is the archive; the server never sees it.
3. `POST /admin/audit/prune {"through": B, "archive_sha256": "<sha256 of the file>", "from": <first seq of the file>, "through_hash": <its last entry hash>}`. The server refuses with `prune_archive_mismatch` unless `from` is the first entry it still holds and `through_hash` is the hash at B, so the entries it deletes are exactly the ones in the archive. The CLI then checks the anchor it answers against the archive and fails loudly (exit 2) when it does not match.

Nothing on the server changes before step 3, so a failure or a crash in step 1 or 2 leaves the log as it was. If step 3 fails, the archive is kept and `attenuo audit prune --archive <PATH> --reuse-archive` sends the same request again, after checking that the archive still starts where the log starts; a request that already succeeded answers the same anchor. Copy the archive off the host before the next prune, and check it later with `audit verify --file`. The steps can also be run by hand with `audit export`, `audit verify --file` and the two routes.

The prune writes, in one transaction, a checkpoint of the head, an `admin` record of tool `admin.audit.prune` naming B, its hash and the archive digest, and a signed **anchor**; a checkpoint of that record follows just after the commit. The signatures are made before the transaction, and everything they name is checked again inside it. The anchor is `{through_seq, through_hash, prune_seq, prune_entry_hash, previous_through_seq, archive_sha256, at, kid, signature}`, signed by the issuer key under its own context (`attenuo-audit-anchor-v1`), so it can never pass as a checkpoint. The sink ships the two checkpoints and the anchor (format `attenuo-shipped-anchor-v1`). From then on every read starts at B + 1, and the maintenance task deletes the old rows in batches of `batch_rows`.

After a prune, `audit verify` checks the anchor's signature, that the checkpoint at B matches `through_hash`, that the prune record is there and names the same values, and that the first retained entry links to `through_hash`. Someone who can write the file but holds no key cannot fake this: deleting the first rows without an anchor, copying a genuine checkpoint into a forged anchor row, or reusing an old anchor after removing more rows all fail verification. An export from B + 1 carries the anchor in its header, and `audit verify --file` reports `from_anchor` for it. The first archive verifies on its own from genesis; a later one starts right after the previous prune, so its header carries that prune's anchor and it verifies `from_anchor` the same way. Each archive's last entry hash is the first `prev_hash` of the next file, and each archive ends at a checkpoint.

To check the whole history as one log, give the files to `audit verify` oldest first: `attenuo audit verify --file attenuo-0001.jsonl --file attenuo-0002.jsonl --file retained.jsonl`, where `retained.jsonl` is an `audit export` taken now. Each file is verified strictly, and each pair must link: contiguous seqs, matching hashes, a checkpoint at the end of the earlier file, and a header anchor in the later one, if present, that names that end (the hash link is what binds the files). The set does not have to start at genesis: the command says where it starts (`from genesis`, right after a prune, or at a later seq whose earlier entries are not covered), and only a set whose first file is the first archive covers the whole log. A missing or reordered archive is named by its pair, and a changed entry by its seq. With `--checkpoints <shipped file>`, each file is also compared with the shipped checkpoints and anchors: the shipped anchor at the export's start must be the one in its header, and a shipped anchor whose boundary is at or past an export's start, though its prune record is inside the export, means the log was rewound to before that prune (a backup restored). The Python and TypeScript SDKs verify the header anchor and several files the same way (`verify_exports`, `verifyExports`), and their `cross_check` / `crossCheck` check the shipped anchors.

The anchor is not shipped on a best-effort basis. It is never dropped from a full sink queue, the server records when the sink delivered it (`shipped_at`, shown by `GET /admin/audit/anchors`), queues it again at the next start while it is not delivered, and refuses the next prune with `sink_behind` until it is. A webhook receiver must therefore accept the anchor's body as well as a checkpoint's: one that refuses it holds every later checkpoint behind it, and the sink goes degraded.

Anchors, and the checkpoint at the newest B, are kept forever. Their signatures must keep verifying, so a key that signed one must stay among the keys of the audit log after a key rotation (`[issuer] previous_key_paths`, or `previous_audit_key_paths` once its tokens have expired); without it `audit verify` reports the anchor as signed by an unknown key and the log as broken at B + 1.

`audit_pruned_entries_total` counts the deleted rows, and `audit_db_size_bytes` and `audit_db_free_bytes` show the file's size and the part SQLite freed and reuses. The server never shrinks the file. [`attenuo audit compact`](../reference/cli.md#audit-compact---db-path) does, offline, with the server stopped; it changes no entry and writes none ([deploying](../guides/deploying.md#bounding-the-audit-log), step 5).

### The automatic prune

With `[audit.retention] prune = "auto"` and `keep_seconds` ([config](../reference/config.md#auditretention)) the server prunes on its own, every `interval_seconds` (an hour by default). Each run uses the same plan, guards and prune as `attenuo audit prune`, with `keep_seconds` as the age floor. It picks the newest checkpoint older than `keep_seconds` that the guards allow, which includes `[audit.sink]` having delivered that checkpoint and the last prune's anchor. It then verifies the entries it would remove, and prunes only if they verify. The admin can still prune by hand.

The automatic prune trusts the host clock, so it bounds the cutoff. A run's cutoff is `keep_seconds` before the earliest of now, the newest entry that is not a prune record, and the wall time at start plus the monotonic time since. Inside one process, a clock jump cannot speed pruning up. Across a restart the server cannot tell a jumped clock from real downtime, so after a restart with a wrong clock the cutoff starts from the wrong time. Entries written while the clock was behind carry old timestamps, and can be pruned early by up to that error once the clock is set right. On an idle server the last `keep_seconds` before the newest entry are kept. In a log whose records are stored sealed, an admin record is opened to tell whether it is a prune's. One whose key cannot be used is passed over, and the cutoff is then no later than `keep_seconds` before that record's own time, so a missing key never makes more old enough. A run whose wall clock and monotonic clock moved more than an hour apart is skipped with the reason `clock_jump` and a warning. `archive_dir` is what protects the content.

The sink holds the checkpoints and the anchor: they prove that a prefix of a given length and last hash existed and was pruned by the server at a given time, but not what was in it. To keep what was in it, set `archive_dir`. Each run then first writes the entries it removes there as an export file, checks it, and signs its SHA-256 into the anchor (`archive_sha256`). The files stay on the host until you copy them off; someone who controls the host can delete them, and the digest in the shipped anchor is what proves that a kept copy is the real one. Without `archive_dir` no copy is kept, the anchor has no `archive_sha256`, and the server warns at start; export the records yourself before they pass `keep_seconds` if you need them ([configuration reference](../reference/config.md#auditretention)). The prune record's subject is `urn:attenuo:retention`, not an operator's. The console's entry page says when a prune record is an automatic one.

`audit_auto_prune_runs_total{outcome, reason}` counts the runs (`pruned`, `skipped` with the guard that stopped it, or `failed`), and `GET /admin/audit/prune/plan` shows the last one under `auto`.

## One chain per tenant

Without tenancy a server writes one chain: the default tenant's, described above. With [tenancy on](../guides/turning-tenancy-on.md), which is experimental, off unless you configure it and not in a release yet, there is a chain per tenant and one for the platform ([ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) section 6, part 5a of [PR 5](../design/multi-tenancy-plan.md#pr-5-one-audit-chain-per-tenant-security-review)):

- **The default chain does not change.** Same tables, same genesis, same version 1 checkpoints, same bytes. A default record has no `tenant` field, so its hash is what it was.
- **Each other tenant has its own chain**, in its own rows of new tables, with its own `seq` from 1. Its first entry links to a genesis made from the tenant's name, its records carry a `tenant` field, and its checkpoints are version 2, which sign the tenant's name with the head. So an entry copied from one tenant's chain to another, a whole chain relabelled, or a checkpoint moved to another chain all fail verify, and the database refuses the first two outright.
- **Who signs.** Each tenant's chain is signed with that tenant's own key, and the platform chain (the one the platform's own actions are recorded on) with a key of its own. A chain whose key the server does not hold is not signed.
- **Writing and signing.** The server's one signer serves every chain. Each pass signs what the default chain owes first, then takes the tenants' chains in turn, and with them the platform chain, a few per pass, so a busy tenant cannot keep another tenant's checkpoints waiting for more than one round. Boundaries are signed after the commit that reaches them, and the checkpoint timer signs the head of every chain that moved. On SQLite the writer takes one record of each tenant in turn into a batch, and one transaction can move several chains' heads.
- **Each chain has its own bound** of unsigned entries. If the signer is down, each chain stops at its own bound: one busy tenant does not stop the others early. With N tenants, up to N times the bound can be unsigned at once. A few records are written whatever the bound, because their chain can have no signer when they are due: the default chain's record of turning tenancy on, once in the life of a store; the `tenant.retired` records in the chain of a disabled tenant, which are the `allow` of a retire and the `deny` that corrects it when the retire was not made; and the `tenant.name_reused` record that serves the name again.

A tenant's chain is read, verified, shipped and exported on its own, and nothing about it is answered from the default chain. The server does not prune the tenants' chains or the platform chain yet: `[audit.retention]` and `POST /admin/audit/prune` act on the default chain only. The platform chain has no `[[audit.export]]` sink.

## What the chain does not prove

Entries after the last checkpoint are protected by the hash chain only, and the verify report says how many there are (`unsigned_tail`). A signed checkpoint proves what the log looked like when it was signed, not that nothing was deleted afterwards unless you hold a copy of it from somewhere else.


## Not built yet, or uncertain

The checkpoint sink ships what the server signs; entries after the newest checkpoint are not covered until the next one is signed (at most `checkpoint_every` entries or `checkpoint_interval_seconds`).

Rows of the log are never deleted unless an admin prunes them (`[audit.retention]`), and there is no rotation, so by default it grows without bound. With `[audit.retention] prune = "manual"` (and `[audit.sink]`, which it needs) the admin can prune the oldest entries behind a signed anchor ([ADR-0015](../decisions/0015-audit-retention.md)); see [Pruning the oldest entries](#pruning-the-oldest-entries). With `prune = "auto"` the server prunes on a timer (see [The automatic prune](#the-automatic-prune)). The server does not shrink the file; `attenuo audit compact` does it offline, with the server stopped.

Revocations, policy reloads, budget refunds (`admin.budget.refund`, naming the refunded decision), key bundles given out (`admin.encryption.keys.export`) and dev root mints are appended to the log as admin actions (reason `admin_action`, or `admin_action_unfinished` for a revocation of console sessions, or of a user's leases, that did not finish, or `admin_action_chain_unsigned` for the retire of a tenant whose audit chain nothing signed; server `attenuo`, subject `urn:attenuo:admin`, which no user can have). To pick out server events, filter on `kind` (anything but `decision`), or on `server = "attenuo"` and the tool (`token.*`, `lease.renew`, `admin.*`); no upstream or agent can use the name `attenuo`. The revoke response carries the `audit_id` of that record, or says that the append failed.

More detail: [RFC-0001 section 7](../spec/rfc-0001-attenuo.md#7-audit-record-and-hash-chaining) and [design/server.md](../design/server.md#audit-convention-for-issuance).
