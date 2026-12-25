# Usage counts per tenant: plan

- Status: proposed, with [ADR-0044](../decisions/0044-usage-counts-per-tenant.md). The owner's answers are recorded there (2026-12-22): it waits. Nothing is built, and nothing starts until a hosted version or a user needs the counts. The other condition, that tenancy can be turned on, is met, as experimental.
- Date: 2026-12-22. Base: `main` at schema 21.
- Shape: a background job counts each tenant's audit chain into one small table, one row per tenant and UTC day; a day closes with one record in the tenant's own chain; read by admin routes and the CLI; off by default.
- Builds on: [ADR-0036](../decisions/0036-audit-export-to-siem.md) (a follower with a stored position), [ADR-0015](../decisions/0015-audit-retention.md) (the prune and its guards), [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) (a chain per tenant), [ADR-0040](../decisions/0040-customer-held-encryption-keys.md) (which fields stay clear).

The reasons are in the ADR. This plan follows the owner's answers. Two points are open and are settled before the first PR: whether a read of all counts leaves a record (ADR section 7), and how a wrong date is repaired after a clock jump (ADR section 5). All names of tables, routes, commands, config keys and codes below are proposed.

## 1. What must be there first

| Needed | Why | Blocks |
|---|---|---|
| A real need: a hosted version or a user who asks (ADR-0044 section 1) | Nobody can use this today | all |
| Tenancy step 13c-8 ([tenancy design](tenancy-enable-and-import.md), section 4.10) | Built: before it there was no second tenant to count | PR 3 and later |
| Sealed audit records ([byok plan](byok-plan.md), PR 5) | Not needed to build. Whichever lands second adds the sealed-chain tests, and those must pass before a release has both | the sealed tests of PR 1 and PR 3 |

If the owner of ADR-0040 decides to seal `decision` as well (its decision 2), stop and change ADR-0044 section 2 first.

## 2. Rules for every PR

- Mergeable alone. With `[usage]` absent, behaviour, records and metrics are as before, and the golden logs do not change.
- `[usage] enabled = true` is refused at start until PR 4.
- Only PR 2 changes the schema. Only one schema PR may be open in the repository. It takes the next free number when it lands.
- Nothing on the request path calls the counting code.
- New store methods get a conformance case and a cross-tenant case. New routes get a `ROUTE_ROLES` entry and a line in the reference. New error codes go into `ERROR_CODES` and the docs table.
- No sleeps in tests: the clock is moved by hand.
- Each PR lists hand-made mutations and the test each one fails. They are applied and reverted locally, never committed.

```
PR 1 --> PR 2 --> PR 3 --> PR 4 --> PR 5
                    ^
              13c-8 (tenancy on)
```

## 3. The PRs

### PR 1. The counting rule

- **Scope.** A pure function in `attenuo-audit`: `kind`, `decision` and the time of a record in, a day and six counts out. The rule that cuts a list of records into day ranges. A file of test cases (records and expected counts) that other languages can read. No store, no config.
- **Tests.** One case for each of the ten kinds with `allow` and `deny`. A gated call (deny, then allow) gives one of each. An allowed call that was stopped gives one of each. A record dated before midnight that comes after one dated past midnight is in the new day. Times with an offset are turned into UTC first. A property test: for any list, the ranges join without a gap, and `audit_records` over all days is the number of records that are not usage records. A small Python script gets the same numbers from the same file.
- **Mutations.** Count an `approval_request` as a denial: the kinds case fails. Cut the day from the text of the time without turning it into UTC: the offset case fails. Move a late record back to the earlier day: the ranges overlap and the property test fails.
- **Must not break.** Nothing uses it.

### PR 2. The table

- **Scope.** `usage_days` on SQLite and Postgres (ADR-0044 section 3). Needs a migration, number to be assigned. A trigger that refuses a change or delete of a closed row. Row-level security and grants on Postgres, as for the other tenant tables. Store methods: read the open row, save a pass, close a day, list days of one tenant, list days of all tenants (platform scope only). The table joins the lists of `attenuo store import` and `attenuo audit backup`. `attenuo tenant import` does not bring the source's rows: that use belongs to the source.
- **Tests.** Migration of a store at the version before it. A pass saved from an old position is refused and changes nothing. A closed row cannot change. Tenant A's handle cannot read or write B's rows, and with the tenant filter removed Postgres still returns none. A store import carries the rows over.
- **Mutations.** Drop the check of the old position: the repeated-pass test fails. Drop the trigger: the closed-row test fails. Leave the tenant out of the list statement: the cross-tenant case fails.
- **Must not break.** Migration tests, `SchemaTooNew`, the import and backup tests, `tests/tenant_sql.rs`.

### PR 3. The job, the daily record and the prune guard. Security-marked.

- **Scope.** One worker that serves every chain in turn, a bounded batch per chain, so one busy tenant does not hold up the others. It runs only on the node that serves. It starts at the tenant's oldest own record in the store, after any imported section, and goes on from its saved position after the feature was off. Closing a day: the `usage.day` record and the closed row in one transaction, with the steps a prune uses. The guard `usage_behind`, checked inside the prune's transaction, only when `[usage]` is on. A metric for the lag per tenant, with served tenant names only as the label. An error in the log and in the answer when a row does not decode, or when the open day is in the future.
- **Tests.** A crash before and after each commit: totals equal a fresh count of the chain. Turned on over a store with old records: they are counted, and the first day is `partial`. Turned off, pruned and turned on again: the gap is marked. A Postgres failover in the middle of a pass and at midnight: one closing record per day. A node that lost the lead writes nothing. A day with only a usage record is not closed. An idle day closes by the timer. Tenant B's counts go on while A's chain has a bad row. A prune past the last closed day is refused; an allowed one leaves the counts. The digest in the record matches the row. With the feature on, store statements per call are as before. A sealed chain counts the same with the key removed (with byok PR 5).
- **Mutations.** Save the sums and the position in two transactions: the crash test fails. Close without the record: the digest test fails. Skip the leader check: the old-leader test fails. Count usage records: the idle-day test fails. Remove the guard: the prune test fails. Write tenant A's record to the default chain: the chain test fails.
- **Must not break.** The prune guards and their order, export positions, the bound on unsigned entries, the single-writer latch, the fault suite on Postgres.

### PR 4. Routes, CLI and the switch. Security-marked.

- **Scope.** `GET /admin/usage`, its form under `/t/{tenant}/admin/`, and `GET /admin/platform/usage`, as JSON and CSV. `attenuo usage show`. `[usage] enabled` accepted, in the platform's file only; a `tenant.toml` that sets it is refused. The amendment of ADR-0039 section 1 for the platform route. Reference pages and CHANGELOG.
- **Tests.** Each role and scope on each route. Tenant A on B's route gets `404 tenant_unknown`, as for an unknown tenant. Tenant A on the platform route gets `401 invalid_token`, and an operator of the default tenant gets `404 tenant_unknown` there, as on every platform route. The platform route is not mounted with tenancy off. An open day says `open`, a first day says `partial`. A range over 366 days, a bad date and `to` before `from` are refused with their own codes. CSV and JSON hold the same numbers. No answer holds a user, agent, server or tool name.
- **Mutations.** Mount the platform route under a tenant prefix: the scope test fails. Give the platform route the tenant scope: the role table test fails. Drop the tenant from the query: the isolation test fails.
- **Must not break.** `ROUTE_ROLES` completeness, the console's route lists, `404 tenant_unknown` being the same in every case.

### PR 5. Offline check, guide and measurement

- **Scope.** `attenuo usage verify --file <export>`: verify the export, count it, and compare with the answer of `usage show` and with the digest in each `usage.day` record it can open. A guide page: what each count means, why `denials_recorded` is not "calls denied", use closed days for charging, keep the archives, keep the metrics listener away from tenants. A dated bench note: calls per second and append times with the job on and off, on SQLite and Postgres.
- **Tests.** A changed count, a changed range and a missing record are each reported. Several archive files in a row work across a prune. A sealed export gives the counts without a key and says that the digest was not checked.
- **Mutations.** Skip the chain check: an altered export is accepted, and the changed-record test fails. Ignore a gap between two files: the missing-archive test fails.
- **Must not break.** `attenuo audit verify` and its exit codes. Older bench notes are not edited.

## 4. Risks

- **The job falls behind** on a very busy server. The lag is in the answer and in a metric, and closed days wait. Nothing is lost. The bench in PR 5 says how much load it takes.
- **More write commits on SQLite.** One short commit per pass uses the same write gate as appends. If the bench shows it, make passes less frequent before anything else.
- **People charge on `denials_recorded`.** The name, the guide and the reference must all say what it is.
- **A tenant name used again.** The new party would see the old one's days. ADR-0039 section 12 already says never to give a removed tenant's name to another party.

## Facts not verified

- Whether the closing transaction can use the prune's code in the chain engine as it is, or needs a new step beside it. The two transactions look alike, but this was not tried.
- Whether a disabled tenant's chain can be written by a timer (see the ADR).
- The effort per PR. No estimate is given.
