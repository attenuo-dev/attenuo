---
status: proposed
date: 2026-12-22
decision-makers: [7Mudit]
consulted: []
informed: []
---

# ADR-0044. Usage counts per tenant: counted from each tenant's audit chain by a background job, kept per UTC day, closed with a record in the same chain, and not built until someone needs them

## Context and Problem Statement

Someone who runs attenuo for several tenants may need to know how much each tenant used. A platform team may charge its internal teams. A hosted service may bill its customers. Both need counts per tenant per period that they can trust, and that the tenant can check.

This ADR decides what is counted, where the count comes from, how it stays right after a restart, a failover or a prune, and how it is read. attenuo makes no invoices, holds no prices and takes no payments. [ADR-0039](0039-multi-tenancy-and-console-sso.md) section 11 lists metering for invoices as out of scope, and that stays so: this ADR gives numbers, and another system turns them into money.

Nothing here is built, and nothing will be until section 1 says so. It stays `proposed` until it is built. The owner's answers are at the end. The PR split is in the [usage counts plan](../design/usage-counts-plan.md). Every name marked "proposed" does not exist today.

### What the code does today

- **Tenancy is experimental.** A server starts with `[tenancy] enabled = true` on a store that `attenuo store enable-tenancy` marked; that is on main and not in a release yet ([Turning tenancy on](../guides/turning-tenancy-on.md)). So no release can run two tenants today.
- **Every countable event already writes an audit record.** A call decision, a token issue and an approval request each write one, and when the record cannot be written the action does not go through ([audit log](../concepts/audit-log.md), "What gets a record" and "Failing closed").
- **A record has a kind.** `RecordKind` in `crates/attenuo-core/src/decision.rs` has ten kinds, such as `decision`, `exchange`, `root_token` and `approval_request`. `kind` and `decision` are columns of the `audit` and `tenant_audit` tables (`crates/attenuo-audit/src/sqlite/schema.rs`, `sqlite/tenant_chain.rs`).
- **Each tenant has its own chain,** with its own `seq` that starts at 1 and is never reused (ADR-0039 section 6, [audit retention](../design/audit-retention.md) section 2).
- **A `deny` record is not always a refused call.** Kind `decision` with `deny` is also written for a refused token exchange or renewal, a response stream the proxy ended, and upstream messages it withheld (`append_rejection` and `record_upstream_messages_withheld` in `crates/attenuo-server/src/authz/pipeline.rs`). Some repeated refusals are written once per time window, not once each (`crates/attenuo-proxy/src/records.rs`).
- **One call can write two decision records.** A call that needs approval gets a `deny` first and an `allow` when it is retried. A call allowed and then stopped before the forward has an `allow` and a second `deny` (audit log page, "Calls stopped after their allow").
- **Metrics live in memory.** They are atomics in `crates/attenuo-server/src/metrics.rs` and start at zero with the process. With tenancy on, `tenant_decisions_total` has a `tenant` label. Its values are only the names of the tenants served (`serve_tenants`), so the number of series is bounded. The default tenant has no such series (`tenant_decision` skips it).
- **Metrics can count a decision that has no record.** `append_rejection` and `stop_allowed` count before they try the append.
- **There is a working model for reading the chain in the background.** The SIEM export reads committed records from a stored cursor, outside the request path, only on the node that serves, and it can hold back a prune (`crates/attenuo-server/src/audit_export/mod.rs`, [ADR-0036](0036-audit-export-to-siem.md)).

## Decision Drivers

- The operator and the tenant can reach the same number on their own, from evidence they both hold.
- A restart, a failover or a prune neither loses a count nor counts twice.
- No cost on the request path. The write path is sensitive ([performance](../design/performance.md)).
- Counts only, never content. It must work when content is sealed with a customer's key ([ADR-0040](0040-customer-held-encryption-keys.md)).
- A tenant sees its own counts and learns nothing about others.
- As little new code and as few new formats as possible, for a feature nobody uses yet.

## Considered Options

- **0. Build nothing** until there is a hosted version or a user asks.
- **A. Metrics.** The operator's Prometheus scrapes attenuo and adds up.
- **B. Count the audit chain on demand,** each time someone asks.
- **C. A counter table updated in the event's own transaction.**
- **D. A signed usage record per day,** in the tenant's chain or in the platform chain.
- **E. A hybrid:** a background job counts each tenant's chain into a small table, and closes each day with a record in that tenant's chain.

## Decision Outcome

Chosen: **option 0 for now, and option E as the shape to build when the need is real.**

In option E, **the tenant's audit chain is the source of truth.** The table is a saved sum of it. The daily record is the proof. Metrics are only a view.

The obvious shape is a counter written with each event (option C). We do not choose it. Each event we want to count already writes a durable record, in order, in the tenant's own chain. A counter beside it would store the same fact twice, on the busiest path, and we would then need checks that the two agree. Counting the records later gives the same number and adds nothing to a request.

### 1. When to build it

Counts per tenant matter only to someone who runs more than one tenant, and that is not possible yet. So build nothing until both are true:

1. `[tenancy] enabled = true` is accepted (step 13c-8 of the [tenancy design](../design/tenancy-enable-and-import.md)).
2. A hosted version is planned, or a user who runs several tenants asks for counts.

Until then, `attenuo audit export` with `--tenant` and `--kind` can answer a one-off question with tenancy on, and `tenant_decisions_total` shows a trend. Waiting loses little: when it is turned on, the job counts the tenant's own records that are still in the store (section 3).

### 2. What is counted

A fixed list of six counts (proposed names). The first five depend only on a record's `kind` and `decision`. The sixth also needs the ids of the usage records. All of these stay clear under ADR-0040 section 1, so no key is needed.

| Count | Records counted | Meaning | Use |
|---|---|---|---|
| `calls_allowed` | `decision` with `allow` | Calls attenuo decided and allowed | **The unit to charge** |
| `denials_recorded` | `decision` with `deny` | Refusals written to the log | Shown, not charged |
| `runs_started` | `root_token` | Root tokens issued; each starts one run | Shown |
| `token_exchanges` | `exchange` | Tokens passed on to another agent | Shown |
| `approvals_asked` | `approval_request` | Approvals opened | Shown |
| `audit_records` | every record but the usage records of section 4 | Size of the tenant's log for the day | Shown |

Notes a reader needs:

- "Calls" are not only `tools/call`. The proxy also decides `resources/read`, `prompts/get` and a few others, and an external enforcement point asks through AuthZEN or the gateway route. All count the same. An enforcement point that asks twice counts twice.
- `denials_recorded` is **not** "calls denied", for the reasons in "What the code does today". Telling them apart needs the record's `tool` or `decision_id`, which ADR-0040 seals. The name says what it is.
- Successful `POST /token` answers are `runs_started` plus `token_exchanges`. Renewals are a separate route and are not counted. The development mint (`POST /admin/root-token`) also writes a `root_token` record, so it counts as a run started.

Left out, and why:

- **Active agents.** This needs a distinct count of agent names. With sealing on, names become tags that change with each index key (ADR-0040 section 6), so one agent could count twice.
- **Active runs.** `runs_started` answers almost the same question and can be added up over days. "Active" cannot: a run that lasts three days would count three times.
- **Stored bytes.** Nothing measures bytes per tenant today. `audit_db_size_bytes` is the whole SQLite file. The size also depends on how long the operator keeps records, which is not the tenant's use.

### 3. How the counting works

A background job (proposed) runs on the node that serves, as the export sinks do. For each chain, except the platform chain:

1. Read the next batch of committed records after the last one counted. Use the checked read the export uses, so a row that does not match its record stops the count and is reported.
2. Add them up by day.
3. In one short transaction, save the new sums and the last `seq` counted. The write applies only if the saved `seq` is still the one the job started from.

Step 3 makes it safe to repeat. If the server dies before the commit, the next pass reads the same records again and nothing was saved. If it dies after, the next pass starts further on. A record can be counted once and only once, because sums and position move together.

**The table (proposed: `usage_days`).** One row per tenant and day: `tenant`, `day`, `from_seq`, `through_seq`, `through_hash`, the six counts, `state` (`open` or `closed`), and the id and `seq` of the closing record. The open row is also the job's position. A closed row never changes; a trigger refuses it, as for other append-only rows. It needs a migration, number to be assigned.

**Failover.** Counts, positions and chains are in the same database. A new leader reads the open row and goes on. If a failover loses the newest commits, it loses records and their counts together, so the two still agree. This, or a restore of a backup, can also lose the closing of a day. That day is then closed again, with another record and maybe other numbers. So a billing system keeps the `record_id` it used, and compares it before it relies on an old answer.

**Prune.** The counts of a closed day stay after its records are pruned. A prune must therefore not pass the last closed day. This is one more prune guard (proposed code: `usage_behind`), like today's `export_behind` in `crates/attenuo-audit/src/prune.rs`. By default nothing younger than 90 days can be pruned (`min_age_seconds`, [configuration](../reference/config.md)), so in normal use it never blocks. Today only the default chain has prune routes: a `tenant.toml` with `[audit.retention]` is refused (`crates/attenuo-server/src/tenancy/spec.rs`).

**Removing a tenant.** If a tenant's data is removed ([ADR-0043](0043-removing-a-tenants-data.md)), its rows here go too, by the same rules as its other tables. Whoever sends invoices reads the last closed days before that. The step that lands second adds this table to the removal's list, and that ADR's list test fails until it does.

**Where counting starts.** At the oldest record of the tenant that the store still holds (owner decision 8). The first day is marked `partial`, since older records may be pruned. After the feature was off, the job goes on from its saved position. If a prune has passed that position in the meantime, it starts at the oldest record left, and that day is `partial` too. Records that came in with `attenuo tenant import` are not counted: they were used somewhere else.

### 4. The daily record

When a day ends, the job closes it in one transaction: it appends one record to **that tenant's own chain** and marks the row `closed`. A prune already does the same kind of thing: its record and its anchor row go in together (audit retention design, section 4.2).

- The record is a normal `admin` record with tool `usage.day` (proposed). Its arguments are the day, `from_seq`, `through_seq`, `through_hash` and the six counts. As for every admin record, the log keeps a digest of the arguments, and the table row holds the values. So **no new record format is needed**, and old verifiers still read the chain.
- The next checkpoint signs the chain with the tenant's key. After that, nobody without the key can change the counts unseen.
- It goes to the tenant's chain and not the platform chain, because the tenant can read and verify its own chain and no other.
- Usage records are not counted themselves. A reader knows them by their ids: the answer of section 6 gives the id of each day's closing record. This matters for a sealed chain, where the tool name `usage.day` cannot be read.
- A day that holds nothing else gets no record, so an idle tenant's log does not grow by itself. Its range joins the next day that has records.

**How a tenant checks a number.** Export the chain, verify it, take the records from `from_seq` to `through_seq`, count them by `kind` and `decision`, and compare. No key is needed for the count, even when content is sealed. A proposed command, `attenuo usage verify --file <export>`, does this offline.

**After a prune,** the records of that day are gone from the server. The number can then be proven only with the archive file made before the prune. Without an archive, the saved row is only the operator's word. The owner decided that this is enough (owner decision 5).

What this does **not** prove: that the server wrote a record for everything it did, or that it did not write too many. Whoever runs the server controls what it writes, and also holds the tenant's signing key (ADR-0039 section 2). The proof is that the number matches the log. A tenant that wants proof against the operator too must keep its own copies of the exports or checkpoints.

### 5. Days, clocks and late records

- A day is a UTC day. A month is the sum of its days. There is no other period in the table.
- A record belongs to the range of `seq` numbers that holds it, and ranges never overlap. The first record dated on a later UTC day starts the new day's range.
- A record's time is taken when the request is handled, before the commit. So a record dated 23:59:59.9 can land just after one dated 00:00:00.1. It counts in the new day. It is counted once, and the range in the closing record shows where.
- If no new record arrives, the job closes the day five minutes after midnight UTC (proposed).
- The server never opens a closed day again. Only a lost commit or a restore can undo a closing (section 3). A record that arrives later counts in the open day.
- After a takeover the new leader's clock decides. On Postgres a node does not take over when its clock is more than `max_clock_skew_ms` from the database's (configuration page), so a boundary can move by about that much.
- **Known limit.** If the clock jumps far ahead, the open day gets a future date, and later records stay in it. No count is lost, but the date is wrong. The job logs an error and shows it in the answer. How the date is repaired has no design yet. It must have one before the first pull request of the build, since a wrong date puts calls on the wrong bill.

### 6. Reading the counts

All proposed:

| Route | Scope and least role | Answer |
|---|---|---|
| `GET /admin/usage`, and `GET /t/{tenant}/admin/usage` | tenant, `viewer` | That tenant's days |
| `GET /admin/platform/usage` | platform, `viewer`; mounted only with tenancy on | Every tenant's days |

Parameters: `from` and `to` (UTC dates, at most 366 days), `format` (`json` or `csv`), and on the platform route an optional `tenant`. The command is `attenuo usage show [--tenant NAME | --platform] --from DATE --to DATE --format json|csv`.

```json
{"days":[{"day":"2027-03-14","state":"closed","partial":false,
  "from_seq":88120,"through_seq":91004,"calls_allowed":1210,"denials_recorded":31,
  "runs_started":44,"token_exchanges":87,"approvals_asked":6,"audit_records":2884,
  "record_id":"<record uuid>"}],
 "counted_through_seq":91240,"head_seq":91251}
```

(The range holds 2,885 records. One is the usage record that closed the day before, so 2,884 are counted.) An `open` day is not final, and the answer says so. `head_seq` minus `counted_through_seq` is how far the job is behind. An invoice should use closed days only.

A metric for that lag, per tenant, is the only new series. `tenant_decisions_total` stays as a view for dashboards. Neither is for charging.

### 7. Privacy and isolation

- The table holds numbers, dates, positions and hashes. No user, agent, server, tool or argument. A reader of a sealed chain can already count the same things, since `kind`, `decision` and time are clear there.
- The table is a tenant table like the others: every statement names the tenant, and Postgres row-level security applies (ADR-0039 section 7).
- A tenant's credential on another tenant's route gets `404 tenant_unknown`, the same as for a tenant that does not exist. It gets no platform route (`reaches` in `crates/attenuo-server/src/operators.rs`). `seq` numbers are per tenant, so they say nothing about others.
- **One change to ADR-0039.** Its section 1 says platform roles do not read a tenant's state without a recorded access. The platform route shows counts without one. That is an exception to an isolation rule, and it is **open**. There are two ways:
  - *No record.* The route shows only numbers, and the exception is written into ADR-0039 when this is built.
  - *One record in the platform chain for each read of all counts.* Then ADR-0039 needs no silent exception, and it shows who looked. The platform chain is never pruned, so a dashboard that asks every minute would add about 43,000 records a month for good. A tenant cannot read that chain, so it would not see the read either.

  Owner decision 4 names the role. It did not cover this point.
- The metrics listener has no login and shows every served tenant's volume to whoever reaches it. It is on loopback by default (`allow_public`, configuration page). Tenants must not reach it. This is true today, with or without this ADR.

### 8. Cost

- **Per request: nothing.** No statement, no transaction, no lock and no call into the job.
- **In the background:** each record is read once more, as each export sink does. Each pass that found records makes one short write. On SQLite that write takes the file's write gate for one commit, so an append can wait for it. Each active tenant gets one more record per day.
- The cost must be measured before release. This ADR gives no figure.

The switch is `[usage] enabled` (proposed), `false` by default, in the platform's file only. When it is off, no record, row or prune guard changes, so a single-tenant deployment stays as it is.

### Consequences

- Good, because a tenant can check its own bill from its own signed log, with no key and no trust in a separate counter.
- Good, because requests do not get slower and no second transaction is added.
- Good, because nothing is lost by waiting: the source, the audit chain, is already written.
- Good, because it works the same with sealed content.
- Bad, because counts are a little behind, so they cannot stop a tenant at a limit in real time.
- Bad, because "calls denied" cannot be given exactly, only "denials recorded".
- Bad, because a pruned day can be proven only with its archive.
- Bad, because a prune can now be held back by one more thing.
- Neutral, because if ADR-0040's owner picks the stricter choice and seals `decision` too, allowed and denied can no longer be told apart without the key. Then only their sum could be counted.

### Confirmation

- A table of records, one per kind and decision, with the expected counts. The Rust job, the offline command and a small separate script must agree on it.
- Kill the server before and after each commit of the job. The totals equal a fresh count of the chain.
- A failover on Postgres in the middle of a pass, and one at midnight: no record is missed or counted twice, and a day has one closing record.
- Records dated out of order around midnight: each is in exactly one day.
- A prune past the last closed day is refused. After an allowed prune the closed counts are unchanged.
- A sealed chain gives the same counts as the same chain in clear, with the key removed.
- Tenant A asks for B's counts on every route: refused, with the same answer as for an unknown tenant.
- With the feature off, the golden logs stay the same byte for byte.
- A count of store statements per call shows no change with the feature on.

## Pros and Cons of the Options

### 0. Build nothing for now

- Good, because no release can run two tenants yet, and real users may ask for something else.
- Good, because there is no code to keep working.
- Bad, because the first operator who needs counts has to wait or script an export.

### A. Metrics

- Good, because `tenant_decisions_total` exists already and costs almost nothing.
- Bad, because counts since the last scrape are lost at a restart or a failover.
- Bad, because nobody can prove the number later, and it can include a decision whose record failed.
- Bad, because the default tenant is missing from it.

### B. Count the chain on demand

- Good, because there is no new table, and the number is always the log's own.
- Good, because it works with sealed content.
- Bad, because a month's report reads a month of records each time.
- Bad, because the number is gone once the records are pruned.

### C. A counter updated with each event

- Good, because it is exact at every moment. It would be the right base for limits that stop a tenant at once.
- Good, because it needs no second transaction: on Postgres an append already locks the chain's head row (`read_head` in `crates/attenuo-audit/src/postgres/tenant_chain.rs`), and the counter could be written under that lock.
- Bad, because it adds a statement to the write path. SQLite can share it across a batch of records. On Postgres an append commits its own record (`append_with` in `crates/attenuo-audit/src/postgres/log.rs`), so each append would pay it.
- Bad, because it is a second copy of what the chain says. `run_span_counts` shows the price: that count needed a check in each write, a repair at open, a check in verify and backup, and a test that finds every writer (`crates/attenuo-audit/src/sqlite/span_counts.rs`). Its first version, with a trigger per row, made large results slower (performance page, "Span counts in the lease store"). Unlike this case, it removed a large read from the hot path.
- Bad, because it starts from zero. Older days could only be filled in by counting the chain, which is option E's work again.

### D. A signed daily record alone

- Good, because it is a proof both sides can keep.
- Bad, because something must still do the counting, and today's record format keeps only a digest of the numbers.
- In the platform chain: bad, because a tenant cannot read that chain.

### E. The hybrid

- Good, because it joins B's truth, D's proof and a small table for quick reads that outlives a prune.
- Good, because each part has a model in the code: the export follower, the prune record, the prune guard.
- Bad, because it is the most new code of the options, though none of it is on the request path.

## Out of scope

- Prices, plans, invoices, taxes, payments and sign-up.
- Limits that stop a tenant when it reaches a number. ADR-0039 section 8 has the caps that protect other tenants.
- Counts per agent, user, server or tool. The audit log answers those for the tenant itself.
- Pushing counts to a billing system. It can call the route.
- Hours, time zones and billing months that do not start on the first.

## Owner decisions

On 2026-12-22 the owner accepted the recommended answers as a whole, from a shorter list than this one. **Decided** gives the answer in that list. A note marked *Not in the question* is a detail of this design that the answer did not cover. It is settled before the first pull request of the build.

1. **Build this now, or wait?** Decided: **wait** for a hosted version or a real request. Example: today a team with one tenant would turn this on and see one row a day, all named `default`. That helps nobody. *Not in the question:* it also waits for tenancy to be on (section 1).
2. **Do denied calls count for charging?** Decided: **no, charge `calls_allowed` only,** and show denials next to it. Example: tenant acme has 12,400 decisions in March, and 300 of them are denials. It is charged for 12,100. If one of its calls needs approval, the log has a denial first and an allow after the approval. Charging both would bill one action twice.
3. **Does a call count if it was allowed and then stopped before it was forwarded?** Decided: **yes.** It is rare, attenuo did the work, and finding such calls needs a field that sealing hides. Example: acme's admin revokes an agent's lease in the same instant as a call. The log has an allow, then a deny that names it. The allow counts as one of the 12,100.
4. **Who may read every tenant's counts?** Decided: **a platform operator with role `viewer`.** Example: a finance script reads all counts on the first of the month. With `viewer` its token can read but change nothing. If the route needed `admin`, a stolen script token could reload tenants. *Not in the question, and open:* whether such a read leaves a record (section 7).
5. **For how long must a number be provable?** Decided: **as long as the operator keeps the archive files.** Example: acme disputes March in the following December, and March was pruned in September. With the archive, both sides count the file and agree. Without it, there is only the saved row. The other choice was a separately signed statement per day, kept forever, which is a new signed format.
6. **Is UTC right for every tenant?** Decided: **yes, UTC only.** Example: a call at 02:00 on 1 April in Mumbai is 20:30 on 31 March in UTC, so it is on March's bill. One rule for all is easier to check than one per tenant.
7. **May counting hold back a prune?** Decided: **yes.** Example: the job has been failing since 3 March and the operator prunes through 10 March. The prune is refused with a clear code. If it were allowed, seven days of counts could never be made again.
8. **When it is turned on, are older days counted?** Decided: **yes, as far back as the store has records.** Example: a team turns this on in June and has records since March. March, April and May appear too, and the first run reads three months of log once.

## Facts not verified

- Whether the server can append to, and sign, the chain of a disabled tenant on an ordinary timer. A retire does write to a disabled tenant's chain ([HTTP API](../reference/http-api.md)). If a timer cannot, that tenant's last day stays `open` until it is enabled again.
- How sealing (ADR-0040, plan PR 5) will treat the daily record. It is not built. This ADR assumes the record is sealed like any other admin record, with `kind` and `decision` clear.
- The cost of the extra read and the short write under load, on SQLite and on Postgres. Not measured.
- Whether operators want other counts. No user was asked.
