# Multi-tenancy and console SSO: plan

- Status: proposed, with [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md). Nothing here is built.
- Date: 2026-12-04. Base: `main` at 7a0fd9d0.
- Shape: tenants in one process and one database, a tenant id on every row, one audit chain and one signing key per tenant, tenant config in files, OIDC login for the console. Tenancy is off by default.
- Builds on: [ADR-0037](../decisions/0037-postgres-and-high-availability.md) and the [Postgres and HA plan](postgres-ha-plan.md).

Section 1 lists what holds tenant-relevant state today, read from the code. Section 2 lists the checks every PR must keep. Section 3 is the plan: PRs another engineer can take one at a time. The reasons are in the ADR. The plan assumes the ADR's recommended answer to each Owner decision (M1, C1, A2); a different answer changes PRs 3 to 6.

## 1. Inventory

**Where today**: the structure or table and its file. **Tenancy**: what it becomes, and the PR.

### 1.1 Process state

| State | Where today | Tenancy |
|---|---|---|
| Issuer keys, verifier, JWKS, checkpoint keys | `IssuerKeys` (`issuer_keys.rs` lines 36 to 51), one `SharedKeys` in `AppState` | One per tenant in `TenantState`; the default tenant keeps `[issuer]` (PR 7) |
| DPoP nonce key, subject digest key | derived at start (`issuer_keys.rs` lines 20 to 24) | Platform-wide, unchanged |
| Policy engine | one `SharedPolicy` (`authz/shared_policy.rs`) | One per tenant, plus the guard engine (PR 9) |
| Operators | one `SharedAdminCredentials` (`operators.rs` lines 550 to 576) | Platform set and one set per tenant, each with scope (PR 10) |
| Agents and PEPs | `SharedClients` in `AppState` (`state.rs` line 107) | One per tenant (PR 6, PR 8) |
| IdPs, actor trust, root grants | `IdpRegistry`, `ActorTrustRegistry`, `Vec<RootGrant>` (`state.rs` lines 99 to 118) | One per tenant; `IdpRegistry::our_issuer` becomes the tenant issuer (PR 7, PR 8) |
| Upstreams, upstream credentials, proxy sessions | one proxy router built in `router` (`lib.rs` lines 610 to 636) | One proxy router per tenant under `/t/{tenant}` (PR 8) |
| Approval and lease notifiers | one each (`state.rs` lines 156 to 159) | One each per tenant (PR 12) |
| Audit export sinks | `[[audit.export]]`, one `AuditExport` | Per tenant, cursors by `(sink, tenant)` (PR 12) |
| Checkpoint sink | `[audit.sink]`, one queue | One queue, a prefix per chain (PR 5) |
| Rate limits, in-flight cap | `limits.rs` tables and one semaphore | Tables per tenant, a per-tenant cap (PR 11) |
| Run and user lock stripes | `Pipeline::run_locks`, `user_locks` (`authz/pipeline.rs` lines 140 to 143) | Shared stripes; keys hashed with the tenant (PR 3) |
| Annotation narrowing, policy caches | in each engine | Per engine, so per tenant (PR 9) |
| Cluster digests of files | `cluster_nodes`, `cluster_status.rs` | Digests per tenant directory (PR 6) |

### 1.2 Tables

| Table | Key today | Tenancy (PR 3 unless said) |
|---|---|---|
| `leases`, `lease_bindings`, `lease_subjects`, `lease_resources`, `lease_cnf`, `hop_limits` | lease UUID | `tenant` column; every statement filters on it |
| `lease_sessions` | `(session, server)` | rebuilt with `(tenant, session, server)` |
| `run_labels`, `run_spans`, `run_span_counts` | chain UUID | `tenant` column |
| `approvals` | approval UUID | `tenant` column |
| `budget_counters`, `budget_charges` | lease UUID, decision UUID | `tenant` column |
| `user_windows`, `user_window_charges` | HMAC of `[issuer, subject]` (`sqlite/schema.rs` lines 189 to 200) | `tenant` column; HMAC of `[tenant, issuer, subject]` for tenants other than `default` |
| `budget_meta` | key name | unchanged (platform keys) |
| `used_credentials` | credential digest | key unchanged (used once anywhere); `tenant` column for the capacity count (PR 11) |
| `notice_outbox` | event id, prefix | `tenant` column; prefixes per tenant (PR 12) |
| `lease_prune_state`, `lease_prune_runs` (Postgres) | run id | `tenant` column |
| `audit`, `checkpoints`, `audit_anchors`, `audit_head` | `seq` (`audit_head` is `id = 1`) | unchanged: the default chain (PR 5) |
| `tenant_audit`, `tenant_checkpoints`, `tenant_audit_anchors`, `tenant_audit_heads`, `chain_meta` | new | the other chains (PR 5) |
| `checkpoint_deliveries`, `audit_export_cursors` | sink and seq | chain added to the key (PR 5, PR 12) |
| `console_sessions`, `console_logins` | new | SSO sessions and pending logins (PR 14) |
| `cluster_epoch`, `cluster_lease`, `cluster_nodes` | `id = 1`, node id | unchanged, platform-wide |

## 2. Rules for every PR

- Independently mergeable. With `[tenancy]` absent, behaviour is unchanged, and the existing suites pass without edits other than added cases.
- The tenancy config is refused at start until PR 13 accepts it, so nothing half built is reachable. The SSO PRs (PR 14 to PR 16) are reachable only with `[admin_ui.oidc]` set. Tests turn it on through a test-only constructor.
- `Refs: ADR-0039` in each commit.
- **Cross-tenant negative tests.** Every PR that adds a path where tenant state is read or written adds a test that tenant A cannot read, change or detect B's state through it. These tests always set up two tenants with the same agent id, the same user subject, the same IdP issuer and the same upstream name, so that a key collision would show.
- **Mutation checks.** Each PR lists hand-made mutations. For each one, the PR description names the test that fails when it is applied. The mutations are applied and reverted locally; they are not committed. The standard set, used wherever it fits:
  1. drop the `tenant` condition from one statement;
  2. pass the `default` tenant where the request's tenant belongs;
  3. take the tenant from the path where it must come from the credential, and the reverse;
  4. skip the `SET LOCAL attenuo.tenant` (Postgres);
  5. use the platform key or chain where the tenant's belongs;
  6. answer `403` where `404 tenant_unknown` is required.
- **Golden default.** A golden SQLite log written by the current release must verify, read and export byte for byte after every PR.
- Security-critical PRs (marked below) get their own review pass, written up under `docs/research/` and linked from `docs/status.md`, as earlier passes are.

## 3. Phased plan

Order and parallel work (an arrow means "needs"):

```
PR 1 --> PR 2 --> PR 3 --+--> PR 4
                         +--> PR 5 --+
PR 1 --> PR 6 ---------------------+-+--> PR 7 --> PR 8 --+--> PR 9
                                                          +--> PR 10 --> PR 13 --> PR 17
                                                          +--> PR 11 --+
                                                          +--> PR 12 --+
PR 0 (console TLS) --> PR 14 --> PR 15 --> PR 16 (needs PR 10)
```

1. PR 0 is independent and can start at once.
2. PR 2 and PR 6 start after PR 1.
3. PR 4 and PR 5 need PR 3. PR 7 needs PR 5 and PR 6.
4. PR 9 to PR 12 need PR 8 and run in parallel.
5. PR 13 needs PR 9 to PR 12. PR 16 needs PR 10 and PR 15. PR 17 is last.

### PR 0. TLS on the console listener

- **Scope.** `[admin_ui.tls]` with a certificate and key, reloaded with `/admin/tls/reload`. Today the listener is always plain (`lib.rs` line 1299). Off by default.
- **Tests.** The console over TLS; the reload; the security headers on every answer; plain HTTP refused when TLS is set.
- **Must not break.** The console on loopback without TLS; `scripts/console-smoke.sh`.

### PR 1. Split `AppState` into platform state and tenant state (refactor)

- **Scope.** Move every per-tenant field of `AppState` (`state.rs` lines 23 to 163: keys, policy, clients, IdPs, actor trust, root grants, notifiers, approval settings, resource indicators, discovery) into `TenantState`. `AppState` keeps a tenant registry with one entry, `default`. Handlers take a `TenantCtx` extractor that resolves to it. No route changes.
- **Tests.** The existing suite. A test that lists every handler and fails when one reads a moved field from `AppState`.
- **Must not break.** Every route, answer and record.

### PR 2. Tenant-scoped store handles (refactor)

- **Scope.** `TenantId` in `attenuo-core` with the naming rules (ADR-0039 section 1). A `TenantScoped` wrapper that implements the store traits for one tenant. `TenantCtx` holds it; the unscoped store moves to the platform jobs only. All calls still go to `default`.
- **Tests.** A test that no request handler module names the unscoped store type. Name rules: length, characters, reserved names.
- **Must not break.** Store behaviour; the conformance suite.
- **Mutations.** Hand the unscoped store to one handler: the module test fails.
- **As built.** `attenuo_audit::TenantScoped` forwards every method of `LeaseRegistry`, `RunState`, `ApprovalStore`, `RunLimits`, `LeaseTree`, `NoticeOutbox`, `AuditSink`, `AuditLog`, `AuditRetention`, `AuditExportCursors`, `RecordedChanges` (with its change units) and `PendingRecords`, and has its tenant at hand in each (`self.tenant`): PR 3 passes it on there. It does not implement `StoreRetention`, `ReplayStore` or `NodeMarker`, which stay platform work. `TenantState::stores` holds the tenant's handles; the decision pipeline and the notifiers are built on them. The unscoped stores are private fields of `AppState`, read through `unscoped_audit`, `unscoped_leases` and `unscoped_recorded` by `lib.rs` (maintenance, checkpoint timer, shutdown), `auto_prune.rs` and `takeover.rs` only. The compiler refuses a read of the fields and a retention, replay or node-marker call through a handle; the module tests in `tenant.rs` refuse an `unscoped_*` call in a handler module and in any module not listed as a platform job. Platform records written from routes (TLS and operators reloads, the takeover's records) go through the default tenant's handle: with tenancy off they stay in the default chain (ADR-0039 section 6).

### PR 3. A tenant column on the lease-store tables (both stores). Security review.

- **Scope.** Migration on SQLite and Postgres: `tenant TEXT NOT NULL DEFAULT 'default'` on the tables of section 1.2, `lease_sessions` rebuilt, the user-window HMAC with the tenant, run and user lock keys hashed with the tenant. Every statement takes the tenant from the scoped handle. Selector revocations (`revoke_selected`, `preview_selected`) stay inside one tenant.
- **Tests.** The conformance suite runs every case for two tenants. A new cross-tenant case for every method of `LeaseRegistry`, `RunState`, `ApprovalStore`, `RunLimits`, `StoreRetention`, `LeaseTree` and `NoticeOutbox`: a lease, approval, counter, window, session or label of A is unknown to B, and B's writes never change it. Same user and issuer in two tenants: separate windows. Same session hash and server: separate bindings. Retention passes of one tenant never delete another's rows. Migration of a large SQLite file finishes in time that does not grow with the audit table.
- **Mutations.** Standard 1 and 2 on each store file. Revoke by subject without the tenant: the selector case fails.
- **Must not break.** Single-tenant stores: same answers, same window counts (the default keeps its HMAC input), same lease trees.
- **As built (SQLite and memory in PR 3, Postgres in PR 3b).**
  - **Traits.** Each store implements the tenant-first traits `LeaseRegistryIn`, `RunStateIn`, `ApprovalStoreIn`, `RunLimitsIn`, `LeaseTreeIn`, `RecordedChangesIn` and `PendingRecordsIn`, and `StoreRetention` takes the tenant first. The tenant-less traits are implemented by `TenantScoped`, which passes its tenant to every call. A raw store answers them only in a `testing` build, for the default tenant; a compile-time check in `store.rs` fails a build without the feature in which a raw store would answer one.
  - **SQLite.** Schema 11 ([migration 11](server.md#schema-versions-and-migrations)). Every statement on a lease-store table names the tenant, apart from six listed in `tests/tenant_sql.rs`, each with its reason. Ids stay unique across the store: a write under an id another tenant holds is refused with `AuditError::HeldByOtherTenant`, and the server answers it with 500 `server_error`. The memory store keeps one part per tenant and refuses the same ids the same way.
  - **Server.** The pipeline's run and user lock stripes hash the tenant with the chain id or user for every tenant but the default, which keeps its input. `prune_in_passes` runs each retention pass for each tenant of the registry. User-window digests hash `[tenant, issuer, subject]` for every tenant but the default, which keeps `[issuer, subject]` (`window::tenant_tests` pins both against a digest computed apart).
  - **Tests.** The conformance suite runs every case a second time for the memory, SQLite and in-memory SQLite stores with a handle of a second tenant, over rows the default tenant holds under the same names (`OtherTenant`). `cases/tenants.rs` calls every method of the seven traits, the change unit and the retention passes from one tenant on another tenant's ids, and checks that each answer is the answer for an id that does not exist, that the other tenant's rows are unchanged, and that a write under its ids is refused. `coverage.rs` fails when a store method has no call there. Same user and issuer in two tenants, and same session digest and server, are checked there too. `NoticeOutbox` has no such case: `notice_outbox` gets its column in PR 12 (section 1.2).
  - **A child under another tenant's parent.** It behaves as a parent that does not exist, which today means it is registered as an orphan that keeps the parent id: not a top lease, and not in the other tenant's subtree, on both stores. It is not refused, because an unknown parent is not refused either.
  - **Postgres (PR 3b).** Schema 11, as on SQLite ([migration 11](server.md#schema-versions-and-migrations)). It adds `tenant TEXT NOT NULL DEFAULT 'default'` to the fourteen tables above and to `lease_sessions`, whose key becomes `(tenant, session, server)` in place (the constraint is dropped and added again; the table is not copied). `run_spans_seq_idx` is made again with `tenant` as its last column. `lease_prune_state` loses its single-row `id` and is keyed by `tenant`: the old row becomes the default tenant's, and the first pass of any other tenant adds that tenant's row. `lease_prune_runs` gets the column and keeps its key on `top`, a lease id. The other keys stay as they were, as on SQLite: lease and approval ids are unique in the whole store. `tests/postgres/migrate_tenant.rs` checks ADR fact 2: `pg_relation_filenode` of every one of these tables, on a schema at version 10 with 20,000 rows in the large tables, is the same after migration 11, so no table is rewritten. CI runs it on Postgres 17 (`17-alpine`); it was also run on Postgres 16.
    - **Statements.** Every statement of the Postgres store on these tables names the tenant of the call, apart from seven listed in `tests/tenant_sql.rs` (`PG_NO_TENANT`), each with its reason: the audit retention floor, five statements of `attenuo store import` that copy, check or number every row of an empty schema, and an error message the scan reads as SQL. The scan now reads the Postgres sources too. A write under an id another tenant holds changes nothing and is refused with `AuditError::HeldByOtherTenant`, as on SQLite: a lease, a counter, a window, a span count and hop limits (`INSERT ... ON CONFLICT ... DO UPDATE ... WHERE tenant = excluded.tenant`, then a check of the row count). `postgres::default_only` and its case are gone; a change unit carries its tenant to every write.
    - **Locks.** The subject lock of an issue and of a revocation by user names the tenant for every tenant but the default, which keeps its key. The lease, counter, window and decision locks keep their keys: lease ids are unique, and a window's digest already holds the tenant.
    - **Retention.** Each pass reads and deletes one tenant's rows only. The session and run-state cursors are kept per tenant in the handle, and each tenant has its own lease-prune sweep in the database.
    - **Import.** `attenuo store import` copies the `tenant` column like any other, and the per-table digest covers it. The `other_tenant` refusal is gone. A file that names a tenant no server could write (not the default and not a valid tenant name) is refused with `bad_value`. `tests/postgres/import.rs` imports a file with a second tenant's rows under the default tenant's names and reads each tenant's rows back through its own handle.
    - **Grants.** The runtime role's grants are on whole tables, so they cover the new column; the start-up privilege check already compares column privileges with those grants. `tests/postgres/privileges.rs` checks that a runtime login passes the check and writes, reads and prunes a second tenant's rows, and that a grant on the `tenant` column beyond the migration's refuses the start.
    - **Tests.** The Postgres conformance run makes every case twice, the second time for another tenant over rows the default tenant holds (`OtherTenant`), as on the other stores; `cases/tenants.rs` runs there in full.
    - The Postgres store stays experimental.

### PR 4. Row-level security on Postgres. Security review.

- **Scope.** A policy on every tenant table (ADR-0039 section 7). `SET LOCAL attenuo.tenant` and `attenuo.scope` as the first statements after the fence in every scoped transaction. Review every `SECURITY DEFINER` function in `triggers.sql` for rows it could return across tenants. The start-up privilege check keeps refusing `BYPASSRLS`, and now also refuses a runtime login that owns a tenant table or a table with `FORCE ROW LEVEL SECURITY` off where it must be on.
- **Tests.** A statement with no tenant condition returns only the tenant's rows. With no setting it returns nothing. Platform scope sees all. A pooled connection reused by another tenant's transaction sees nothing of the first.
- **Mutations.** Standard 4: the scoped tests fail. Drop one policy: a test per table fails.
- **Must not break.** The Postgres fault suite; the lock tests of the HA plan.
- **As built.** Schema 13 on both stores ([migration 13](server.md#schema-versions-and-migrations)). On SQLite the step changes only the version; SQLite has no row-level security.
  - **Policies.** Migration 13 turns row-level security on and forces it on all 17 tenant tables (`postgres::TENANT_TABLES`: the 14 of PR 3 plus `lease_sessions`, `lease_prune_state` and `lease_prune_runs`). Each table gets two permissive policies for `PUBLIC`:
    - `tenant_rows`, for all commands: `USING` and `WITH CHECK` are both `tenant = NULLIF(current_setting('attenuo.tenant', true), '')`.
    - `platform_read`, for `SELECT` only: `current_setting('attenuo.scope', true) = 'platform'`.
  - **No tenant set.** A transaction that set no tenant sees no row and can write none. `current_setting(name, true)` is `NULL` for a setting never set in the session (ADR fact 4, checked in `raw_sql_as_the_runtime_role_stays_in_its_tenant`). Once a transaction-local value has ended, Postgres reads the same setting as `''` for the rest of the session, not `NULL`, so the policy turns `''` into `NULL` with `NULLIF`. `NULL` equals no tenant, `default` included. There is no fallback to the default tenant.
  - **Setting the tenant.** The store adds `SET LOCAL attenuo.tenant = '<tenant>'; SET LOCAL attenuo.scope = '<scope>';` to the batch that opens the transaction (`postgres::Scope`), so the values come from the scoped handle's `TenantId` and end with the transaction (ADR fact 5). The ADR says "after the fence". The settings come before it in the same batch, which is the same thing in practice: the fence reads `cluster_epoch`, a platform table with no policy. The tenant is written into the SQL text, not bound, because `SET` takes no parameters. `TenantId` allows only `a-z`, `0-9` and `-`, and `Scope` checks that again before it writes the text. Every transaction states its scope:
    - a tenant for the scoped store calls, change units and pending records;
    - none for the audit log, the leader fence, takeover, node reports and the other platform tables;
    - platform for the reads listed below.
    `check_session` refuses a login whose sessions start with either setting already set. The privilege check refuses a role or database setting of either.
  - **The cross-tenant path.** Chosen: the `platform_read` policy, keyed on `attenuo.scope = 'platform'`, as ADR R2 names. It lets a transaction read, never write. Rejected: a `BYPASSRLS` role for the migrator and for import. Reasons:
    - `BYPASSRLS` skips every policy for every command on every table, so a bug in import could then write any tenant's rows.
    - It is one more role to make, and only a superuser can give it.
    - The start-up check would then have to accept `BYPASSRLS` on some logins while it refuses it on the runtime one.
    Only three places use the platform scope, and `tests/tenant_sql.rs` (`PLATFORM_SCOPE`) fails when another place names it:
    - the audit prune's read of the run-state retention floor (`live_run_seq`, in `PG_NO_TENANT`), which spans tenants because the audit chain is shared;
    - its plan scan;
    - the reads of `attenuo store import`.
    Import writes each tenant's rows under that tenant's own setting. `copy_table` sends the rows in batches of one tenant and runs `set_config('attenuo.tenant', $1, true)` when the tenant changes, so `WITH CHECK` holds for every row. The import's other cross-tenant statements (`PG_NO_TENANT`) only read, under the platform scope. As the ADR says, the runtime login can set the platform scope itself, so this does not protect against a compromised server. It catches a statement that forgot its tenant.
  - **Rule for later migrations.** Because of `FORCE`, a migration that reads or writes rows of a tenant table runs under the policies as well. It must set `attenuo.tenant` for the rows it writes, or the platform scope for a read, in its own transaction; otherwise it reads nothing and its writes are refused.
  - **Owner and roles.** `FORCE` puts the owner under the policies too (ADR fact 3: without `FORCE` the owner skips them; `a_weakened_table_is_refused_at_open` drops `FORCE` on each table in turn). `roles.sql` does not change. The privilege check already refused a runtime login that is a superuser, has `BYPASSRLS` or owns an object of the schema. It now also refuses, for the runtime login and at every open, a tenant table:
    - with row-level security off or not forced;
    - with a policy missing;
    - with a policy whose command, kind, roles or expression differs from the migration's (compared with `pg_get_expr`);
    - with a policy the migration did not make.
    `postgres::migrations::row_security_ready` runs that check after a migration and in `check()`, and the privilege check runs it too.
  - **`ON CONFLICT` across tenants.** No statement on a tenant table uses `ON CONFLICT ... DO UPDATE` any more. Under row-level security such a statement checks the row it meets against the policy and raises `42501` for another tenant's row. Postgres 16 ran the statement's own `WHERE <table>.tenant = excluded.tenant` first, so no row changed and the store answered `HeldByOtherTenant`. Postgres 17 (CI) ran the policy check first and raised the error. Every upsert is now `Tx::upsert`, two statements in the same transaction: `INSERT ... ON CONFLICT ... DO NOTHING`, which checks only the new row, then, when nothing was inserted, an `UPDATE` that names the key and the tenant, which skips a row the policy hides without an error. When neither changed a row, the key belongs to another tenant, and the store answers `HeldByOtherTenant` from the row counts, whatever order Postgres checks things in. A row that another transaction deleted between the two statements is not mistaken for another tenant's: the insert is tried once more. The seven upserts that changed:
    - lease registration (`leases`);
    - run-limit counters (`budget_counters`);
    - per-user windows (`user_windows`);
    - hop limits (`hop_limits`);
    - span counts (`run_span_counts`);
    - run labels (`run_labels`), whose update keeps its condition that the smaller seq wins;
    - the lease-prune sweep's runs (`lease_prune_runs`).

    The session bindings, span rows, prune state and the issue's own rows were already `DO NOTHING`. The upserts left on `audit_meta` and `used_credentials` are platform tables with no policy. `tests/tenant_sql.rs` (`no_postgres_upsert_on_a_tenant_table_updates_on_conflict`) fails on a new `DO UPDATE` on a tenant table. `row_security::an_upsert_under_another_tenants_key_changes_nothing_and_raises_nothing` shows, on each of the seven tables, that the old shape is refused with `42501` once its `WHERE` no longer comes first, while the two statements change nothing and raise nothing. The lease issue used to look up the holder of an id with `ON CONFLICT DO NOTHING` followed by a read across tenants. It now reasons the other way: when the insert did nothing and the tenant's own row is not visible, another tenant holds the id, and the issue is refused with `HeldByOtherTenant`.
  - **Reviewed.** The two `SECURITY DEFINER` functions (`cluster_fence`, `cluster_node_report`) read and write platform tables only, and return no tenant row. No table has a foreign key, so no constraint check reads across tenants. Advisory lock keys are unchanged and are not rows. Import writes with batched `INSERT`s, not `COPY`, so the policy checks every row it writes. Its digest check reads each table back through a cursor. The policy is checked at each `FETCH` with the settings of that moment, so `copy_table` sets the tenant back to empty when the table is done, and the reads then see every row through the platform scope only.
  - **Tests.**
    - `tests/postgres/row_security.rs` runs raw SQL as a role that is not a superuser, has no `BYPASSRLS` and is a member of the owner, on every tenant table: A cannot see, count, update, delete or insert B's rows; with no tenant set, or an empty one, nothing is seen and every write is refused; the platform scope reads every row and writes none.
    - It also opens a store with a pool of one connection as `attenuo_runtime`, and checks that the connection carries no tenant after each transaction and that the next tenant sees only its own rows.
    - It weakens each table in turn and checks that the open is refused.
    - It runs the audit prune with a log handle and a prune login that row-level security holds, and checks that a live run of a tenant other than the default still stops the prune (`prune_live_run`), in the plan, at the prune's first look and when the run starts between its first look and its write.
    - The conformance suite runs on Postgres as such a role (`attenuo_conformance`), so every case, the cross-tenant cases of both tenants included, runs with the policies in force: 238 Postgres cases, none failed. `factory.rs` checks `row_security_active('leases')` at connect.
    - `tests/postgres/import.rs` imports two tenants' rows as that kind of role.
    - `migration_13_turns_row_level_security_on_and_keeps_every_row` checks that the step rewrites no table.
    - Every `tenant = $n` filter stays, so the policy is a second layer.
  - **Plans.** `EXPLAIN ANALYZE` on Postgres 16 with 200,000 leases across 20 tenants, before (as a superuser, so with no policy) and after (as `attenuo_runtime` with the tenant set), on three hot statements: the lease read by id, the run-limit counter read and the approvals of one call with the subtree walk. The plans are the same: `leases_pkey`, `budget_counters_pkey`, and a bitmap scan of `approvals_call_idx` with `leases_pkey` and `leases_parent_idx` for the walk. The policy only adds a filter on the rows the index returned. The approvals statement took 0.054 ms against 0.041 ms. No bench was run.
  - The tests were run locally on Postgres 16; CI runs Postgres 17. The Postgres store stays experimental. Row-level security is a second layer inside one database. A tenant that needs hard isolation needs a deployment of its own (ADR-0039, M3).

### PR 5. One audit chain per tenant. Security review.

- **Scope.** ADR-0039 section 6, points 1 to 15: the tenant tables; the chain engine over a chain reference with two fixed table sets; genesis v2; the `tenant` record field; checkpoint and anchor payload v2; writer batches round-robin and moving several heads in one transaction; the signer per chain, round-robin; the per-chain bound; sink prefixes per chain; per-chain rollback references; per-chain prune and anchors; `chain_meta`; Postgres triggers for the tenant tables from one template; matching SQLite guards; verify and export per chain.
- **Tests.**
  1. The golden default log is byte for byte the same, and new default records have no `tenant` field.
  2. An entry copied from chain A into chain B, at the same seq, is refused by the trigger and by verify.
  3. A chain relabelled from A to B fails at seq 1 (genesis).
  4. A v1 checkpoint presented for a tenant chain, and a v2 for the default chain, are refused.
  5. A checkpoint of A signed with A's key does not verify for B, even at equal seq and hash.
  6. Rollback of one chain while the others stay is detected at start and at takeover.
  7. A flood in A does not delay B's checkpoints past one signer round.
  8. A down signer stops each chain at its own bound; B keeps appending until B's bound.
  9. Prune of A leaves B's rows and anchors untouched.
  10. Export of A never yields a row of B.
- **Mutations.** Use the default genesis for a tenant chain (test 3 fails). Drop the tenant from the checkpoint payload (test 5 fails). Move one head for a mixed batch (test 2 or the head trigger fails). Read the sink reference of the wrong chain (test 6 fails).
- **Must not break.** ADR-0038's latch, ADR-0037's outcome-unknown rule, the fault suite, `attenuo audit verify` on a default log.
- **Split.** PR 5 is built in three parts, each its own pull request and security review:
  - **5a. The chains.** Schema 14 (the tenant tables, `chain_meta`, the Postgres triggers and the SQLite guards), genesis v2, the `tenant` record field, checkpoint and anchor payload v2, the chain engine over a chain reference, and append, read, verify and checkpoint of one tenant's chain. Tests 1 to 5.
  - **5b. Writing and signing.** The writer's batches round-robin across chains, with several heads moved in one transaction; the signer per chain, round-robin; the per-chain bound and the wait at it; the signer's key changes, trust plans and key ceilings per chain. Tests 7 and 8.
  - **5c. Keeping and shipping.** Sink prefixes per chain, rollback references per chain, prune and anchors per chain, export per chain. Tests 6, 9 and 10.

  Changes from the first plan, and why:
  - The filtered and indexed reads of a tenant's chain (by record id, by run, by filter) go to 5c, with export: they read the same rows and need the same per-chain indexes and cursors.
  - On Postgres, pending records and change units of a tenant other than the default go to 5b. Their records are written by the writer's batch, which 5b makes per chain. SQLite and memory already send a change unit's records to the tenant's chain in 5a (`TwoStep::with_chains`).
  - Import of tenant chains (`attenuo store import`) goes to PR 13, with the rest of turning tenancy on. In 5a a source file that holds a row of a tenant chain is refused with `tenant_chains`.
- **As built (5a).** Schema 14 on both stores ([migration 14](server.md#schema-versions-and-migrations)). Tenancy still cannot be turned on: `[tenancy] enabled = true` is still refused, so no request reaches a tenant's chain. The chains are built and tested through the store API only.
  - **Tables.** The default chain keeps its tables as they are (`audit`, `checkpoints`, `audit_anchors`, `audit_head`) and its triggers of version 5. Every other tenant's chain is its rows of `tenant_audit`, `tenant_checkpoints` and `tenant_audit_anchors`, keyed by `(tenant, seq)`, with one row of `chain_meta` (genesis version 2, v2 from seq 1) and, on Postgres, one row of `tenant_audit_heads`. These are two fixed table sets: no statement builds a table name from input. `chain_meta` refuses the name `default`. On Postgres all five tables have row-level security forced, with the two policies of PR 4.
  - **Hashes.** `chain::ChainRef` names a chain: the default one, or a tenant's. A tenant's chain starts from `genesis_v2`, the SHA-256 of `["attenuo-genesis-v2","<tenant>"]`. Each of its records carries `"tenant": "<tenant>"`, which is inside the entry hash. A default record has no `tenant` field, so the default chain hashes byte for byte as before; the golden files did not change. A tenant's checkpoints are version 2: the signed payload is `["attenuo-checkpoint-v2", tenant, seq, head_hash, at, kid]`, with that string as the signing context. Anchor payload v2 is defined the same way (`attenuo-audit-anchor-v2` and the tenant first), but no tenant anchor is made in 5a. `CheckpointKeys::verify_in` refuses a v1 checkpoint for a tenant's chain, a v2 for the default chain, and a v2 of another tenant.
  - **API.** `AuditChainsIn` takes the tenant first: `chain_append`, `chain_head`, `chain_range`, `chain_verify`, `chain_verify_signed`, `chain_checkpoint_signed` and `chain_checkpoints_between`. Each refuses the default tenant: its chain is the log. `TenantScoped` sends a tenant's appends, reads, verifies and checkpoints there; the default tenant's handle forwards to the log as before. A record that names another tenant is refused before anything is written. The memory store keeps one list per tenant and signs no tenant checkpoint.
  - **Appends.** A tenant's append goes through the same chain engine as the default chain (`chain_engine::append_batch`): the same hashes, the same bound of unsigned entries, the same outcome-unknown rule of ADR-0037. On SQLite it runs on the caller's thread under the writer's connection lock, in its own `BEGIN IMMEDIATE` transaction. On Postgres it runs in its own transaction under the tenant's scope, behind the leader fence.
  - **Postgres triggers.** Each trigger of version 5 has a tenant twin made from one template (`tenant_chains.sql`): the same check, reading only the rows of the row's own tenant. On top of version 5, a row's record must name its tenant, and a head starts at seq 0 at its tenant's genesis. The functions are not `SECURITY DEFINER`, so they also run under row-level security. `cluster_epoch_guard` is made again: a takeover is refused in a transaction that moved any tenant's head, as it already was for the default head. It reads the heads under the platform scope for that one read and sets the scope back right after. `every_default_chain_trigger_has_its_tenant_twin` fails when a default trigger has no twin.
  - **SQLite guards.** What SQLite can hold of the triggers: a row is the next seq of its tenant, links to the row before it (or to the genesis in `chain_meta` at seq 1) and names its tenant; a checkpoint names a row of its tenant, or the genesis at seq 0; no update, no delete, no anchor. SQLite cannot hash, so verify checks the entry hash. The tenant tables are `WITHOUT ROWID`.
  - **Trust reads.** On Postgres, every read of `tenant_checkpoints` and `tenant_audit_anchors` is in `trust.rs`, as for the default tables, and the trust scan now covers the two new tables.
  - **Errors.** `AuditError::ChainNotServed` is the refusal of a tenant chain call that 5a does not serve. The server answers it with 500 `server_error` and no detail, like `HeldByOtherTenant`; no request can reach it while tenancy is off.
  - **Tests.**
    - Tests 1 to 5, on SQLite (`sqlite/tenant_chain_tests.rs`) and on Postgres under row-level security (`tests/postgres/tenant_chain.rs`): a default record has no `tenant` field and the golden logs are unchanged; an entry copied from A to B at the same seq is refused by the trigger or guard, and, written past the guards, verify reports it; a chain relabelled from A to B fails at seq 1; a v1 checkpoint in a tenant table and a v2 in the default table count for nothing or are refused; a checkpoint of A does not verify for B or for the default chain, also when its tenant field is rewritten.
    - Guards: every SQLite guard and Postgres trigger has a test that a change it is for is refused (`the_guards_refuse_each_change_they_are_for`, `the_tenant_tables_are_append_only`, `the_head_triggers_keep_each_tenants_head_on_its_own_rows`), and `a_transaction_that_moved_a_tenant_head_cannot_take_over` covers the epoch guard.
    - Conformance: `cases/chains.rs` runs on every store, and the whole audit suite runs a second time for another tenant (`OtherTenant`) on every store. A case that a tenant's chain does not serve yet is run too, and must fail with `ChainNotServed` (`skips::TENANT_REFUSED`, with the part that owes it). `coverage.rs` lists `AuditChainsIn`.
    - Migrations: version 13 to 14 on both stores adds only the five tables and rewrites none (`migration_14_adds_the_tenant_chains_and_rewrites_nothing` compares `pg_relation_filenode`).
  - **Mutations run.** Each was made by hand, the tests named failed, and it was undone:
    - The default genesis for a tenant's chain: `a_default_record_has_no_tenant_field_and_a_tenant_record_does` and `a_chain_never_written_is_checkpointed_at_its_genesis` fail. The relabel test (test 3) does not fail under this one alone, because the record's `tenant` field already breaks the hash at seq 1.
    - The tenant dropped from the checkpoint payload: `one_tenants_checkpoint_does_not_verify_for_another` and `each_version_signs_its_own_payload` fail.
    - The wrong head moved (Postgres): all seven tests of `tests/postgres/tenant_chain.rs` fail, refused by the head trigger.
    - The chain trigger skipped for tenant chains (Postgres): with the trigger gone the start-up trigger check refuses the schema; with the trigger kept but doing nothing, `an_entry_copied_to_another_chain_is_refused_and_verify_finds_it` and `the_tenant_tables_are_append_only` fail.
    - `ChainNotServed` turned into a storage error by the chain engine: `a_tenant_chain_is_refused_at_its_bound_until_its_head_is_checkpointed` fails.
    - The epoch guard's tenant check removed, or its scope not set back: `a_transaction_that_moved_a_tenant_head_cannot_take_over` fails.
    - The refusal of a v2 checkpoint in the default store removed (SQLite): `a_checkpoint_of_the_wrong_version_is_refused_and_reported` fails.
    - The SQLite guard on a record's tenant removed: `an_entry_copied_to_another_chain_is_refused_and_verify_finds_it` and `the_guards_refuse_each_change_they_are_for` fail.
    - The import's `tenant_chains` refusal removed: `a_source_with_a_tenant_chain_is_refused` fails.
  - **What is proven until PR 7.** A tenant's checkpoints are signed with the platform key, the one that signs the default chain. Payload v2 binds the tenant, so a checkpoint made for A does not verify for B, for the default chain, or as v1. What is not proven yet: that a checkpoint came from A's own key. Anyone who holds the platform key can sign a checkpoint for any tenant, so a tenant cannot yet check its chain against a key only it trusts. Test 5's "signed with A's key" holds in 5a only in the sense of the payload: PR 7 gives each tenant its key.
  - **Refused in 5a (owed).** Each of these fails closed with `ChainNotServed`, or is refused by the database, rather than using the default chain. Each is owed by the part named.
    - `TenantScoped` for a tenant other than the default:
      - the checkpoint timer, the signer's checkpoint, settling the log (5b);
      - a change of the checkpoint signer, a trust plan, a change of trusted keys, the signing kids (5b);
      - the checkpoint listing and the checkpoint covering a seq (5b);
      - the filtered and indexed reads: by filter, by record id, a run's issuance records (5c);
      - audit retention: prunes, anchors and their reads (5c);
      - audit export and its cursors (5c);
      - pending records (5b).
    - Postgres: pending records and change units of a tenant other than the default (5b).
    - The wait at the bound: a tenant's append at the bound is refused, not held, until a checkpoint of its head is asked for, because a tenant's chain has no automatic checkpoints yet (5b).
    - SQLite: a tenant's append while the single-writer latch is on (5b).
    - Database guards: no anchor insert, no delete and no update on the tenant tables, on both stores (5c for anchors and prune).
    - A chain that holds an anchor is reported broken by verify (5c).
    - `attenuo store import`: a source file with a row of a tenant chain is refused with `tenant_chains` (PR 13).
    - Memory store: no checkpoint of a tenant's chain is signed (5b).
    - No checkpoint sink hook for a tenant's checkpoints, so none is shipped (5c).
    - Key ceilings: a key with a ceiling is not trusted for a tenant's checkpoints (5b).
    - A v2 checkpoint offered to the default chain's store is refused (kept: it is a rule, not a gap).
  - **Known limits.**
    - `compact` on SQLite keeps the tenant rows and their digest, but its verify walks only the default chain (5c).
    - With N tenants there can be N times the bound of unsigned entries in all, one bound per chain. The threat model says so.
    - The tests ran on Postgres 16; CI runs Postgres 17.
- **As built (5b).** No schema change: schema 14 holds everything 5b writes. Tenancy still cannot be turned on, so no request reaches a tenant's chain; it is built and tested through the store API and the checkpoint timer.
  - **The writer (SQLite).** The writer thread keeps one queue per chain and takes each batch round-robin: one record of each chain in turn, starting past the chain the last batch started with, up to 256 records (`Waiting::take_batch`). A flood of one tenant's records holds another tenant's record back by at most one batch. The records of one batch commit in one `BEGIN IMMEDIATE` transaction that moves every head it touches (`Inner::commit_groups`), with one sync. If that commit is refused, each chain is tried again on its own; if its outcome is unknown, every record of the batch gets the outcome-unknown error of ADR-0037 section 10, as before. The queue's capacity (`append_queue`) still counts every chain together; a cap per tenant is PR 11.
  - **Postgres has no writer thread**: each append is its own transaction, under its tenant's scope, so two tenants' appends never wait on each other. Row-level security lets a transaction write one tenant's rows only, so on Postgres one transaction moves one tenant's head. A tenant's commit now sets `synchronous_commit = on`, as the default chain's does (5a left it at the session's setting).
  - **The signer per chain.** One signer per store serves every chain. Each pass serves the default chain first, exactly as before, then the tenants' chains (`ChainBook`, `chain_engine::round_robin`): those that owe a boundary and those a caller waits on, in turn from past the chain the last pass served, at most 32 per pass (`CHAINS_PER_PASS`). A pass that left a chain out asks for the next pass at once, so a chain is served within one round of passes. A pass that failed waits for the retry instead (one second), so a signer that is down is not asked in a loop. Each chain is answered on its own: a caller waits for the pass that served its chain, and gets that chain's error. A chain's rows are checked before they are signed (`checked_entry_in`), its checkpoints are version 2, and the rows its commits handed over are checked as the default chain's are (the signer latch). On SQLite the chains' checkpoints are stored in one transaction at `synchronous=FULL`, each chain in a savepoint; on Postgres each chain in a write transaction of its own tenant. On Postgres the list of chains and heads is read under the platform scope from `chain_meta` and `tenant_audit_heads` only (`list_chain_heads`, listed in `tests/tenant_sql.rs`); checkpoint rows are still read through `trust.rs` only.
  - **The bound and the wait.** Each chain has its own bound of unsigned entries, counted from its own newest checkpoint. An append at its chain's bound waits for a signer pass that served that chain, within the signing budget, and is refused if none signed. A change unit of a tenant (Postgres) waits the same way. A down signer stops each chain at its own bound and no further.
  - **Automatic checkpoints.** Boundaries are signed after the commit that reaches them, as for the default chain. The checkpoint timer now also asks for a checkpoint of the head of every tenant chain whose head moved (`AuditChainsIn::chains_checkpoint_if_new`), all at once; the signer serves them in turn.
  - **API.** `AuditChainsIn` gains `chain_checkpoint_if_new`, `chain_settle_checkpoints`, `chain_checkpoints_before`, `chain_checkpoint_covering`, `chain_signing_kids` and `chains_checkpoint_if_new`. `TenantScoped` sends a tenant's timer checkpoint, settle, checkpoint listing, covering read and signing kids there. `chain_checkpoint_signed` now goes through the signer, as `checkpoint_signed` does. The store's own `signing_kids` covers every tenant's checkpoints too, so a keys reload cannot drop a key a tenant's checkpoint needs.
  - **Single-writer latch (SQLite).** The latch remembers every tenant's head as well as the default head, from the file at the start, and checks a tenant's head in each commit that moves it. Another process's append to a tenant's chain closes the latch for the whole store; the marker names the chain (`chain`, absent for the default chain, so an old marker reads as before). `attenuo audit single-writer` shows such a marker but refuses to acknowledge it (`ChainNotServed`): the acknowledgement record has no field for the chain (PR 13).
  - **Change units (Postgres).** A unit of a tenant other than the default chains its records on that tenant's chain, in the unit's transaction, which row-level security keeps to that tenant: the writes and the records commit together, as for the default tenant.
  - **Memory store.** It signs no checkpoint on any chain, as before for the default chain: the new methods answer that nothing is owed.
  - **Tests.**
    - Plan test 7: `a_flood_in_one_chain_does_not_delay_anothers_checkpoint_past_one_round` (SQLite, the signer inline and one chain a pass, so the passes are counted exactly) and `a_flood_in_one_chain_does_not_hold_back_anothers_checkpoint` (Postgres). The writer's side: `a_batch_takes_one_job_of_each_chain_in_turn` and `the_next_batch_starts_past_the_last_first_chain`.
    - Plan test 8: `a_down_signer_stops_each_chain_at_its_own_bound`, on SQLite and on Postgres.
    - `one_batch_moves_several_heads_in_one_transaction`, `every_head_one_batch_moves_is_recorded_as_ours`, the latch tests in `sqlite/tenant_signer_tests.rs`, `the_checkpoint_timer_signs_the_heads_of_the_tenant_chains_too` (server), and the conformance case `chains_tenant_chains_are_signed_on_their_own`.
    - Conformance: the second-tenant runs of the boundary, signer-down, slack and checkpoint-conflict cases now pass on every store, and so do the three change unit cases on Postgres; they left `skips::TENANT_REFUSED`.
  - **Mutations run.** Each was made by hand, the tests named failed, and it was undone:
    - The SQLite signer reads another chain's head for a chain's checkpoint: `chains_tenant_chains_are_signed_on_their_own` and `chains_tenant_checkpoints_name_their_chain` fail on SQLite (the row names another tenant, so `checked_entry_in` refuses it and nothing is signed), and so do both plan tests.
    - The Postgres signer signs a chain's head as another chain's: row-level security refuses to store the checkpoint (it names another tenant), so `chains_tenant_chains_are_signed_on_their_own` and the signed-log cases of the second tenant fail, and so do `a_checkpoint_of_one_chain_does_not_count_for_another` and `a_down_signer_stops_each_chain_at_its_own_bound`.
    - A batch moves two heads but records only the first as the store's own: `every_head_one_batch_moves_is_recorded_as_ours` fails (the next append to the second chain closes the single-writer latch).
    - A chain's bound counts the unsigned tails of the other chains: `a_down_signer_stops_each_chain_at_its_own_bound` fails (B stops short of its own bound).
    - No wait at the bound (a tenant's append at its bound is refused at once): `a_down_signer_stops_each_chain_at_its_own_bound` fails, on SQLite and on Postgres.
    - The signer's round always starts at the first chain: `a_flood_in_one_chain_does_not_delay_anothers_checkpoint_past_one_round`, `round_robin_starts_past_the_last_key` and `the_round_goes_on_past_the_last_chain_served` fail. The Postgres flood test checks only that B is served while A floods; it does not catch this one on its own, and the round is the same code on both stores.
    - The writer's batch always starts at the first chain: `the_next_batch_starts_past_the_last_first_chain` fails.
    - The timer serves the default chain only: `the_checkpoint_timer_signs_the_heads_of_the_tenant_chains_too` fails. On Postgres, a timer that skips every tenant chain fails the conformance case `chains_tenant_chains_are_signed_on_their_own`.
    - The latch does not check a tenant's head: `the_single_writer_latch_closes_on_a_tenant_chain_moved_by_another_writer` fails.
    - The store's signing kids leave out the tenants' checkpoints: `the_store_wide_signing_kids_include_the_tenant_checkpoints` and `chains_tenant_chains_are_signed_on_their_own` fail on SQLite, and the conformance case fails on Postgres.
  - **Still refused (owed).**
    - Postgres: a pending record of a tenant other than the default. A pending row names no chain, the drain runs in the default chain's append, and the delete guard looks for the record in `audit` only. Serving it needs schema 15 (a `tenant` column on `audit_pending`, a guard that looks in `tenant_audit` for a tenant's row, the drain per tenant in that tenant's transaction, and the bound check per chain). Owed to a follow-up of 5b; tenancy cannot be turned on before PR 13.
    - A change of the checkpoint signer, a trust plan or the trusted keys through a tenant's handle: the store's signer is the platform's and signs every chain, so a tenant's handle must not change it. A tenant's own key is PR 7.
    - Key ceilings per chain: a key with a ceiling still counts for no tenant checkpoint (fail closed). A ceiling is a seq of the default chain; one per chain needs signed rows of a new form, with PR 7's keys.
    - Acknowledging a single-writer latch found on a tenant's chain (PR 13).
    - Everything listed for 5c above.
  - **Known limits.**
    - With N tenant chains up to N times the bound can be unsigned at once (ADR-0039 section 6, point 8, accepts this). There is no platform-wide cap and no setting for one.
    - On SQLite one writer thread serves every chain: a batch that waits at its chain's bound holds the writer for up to the signing budget, as a default batch does. The records of the other chains in that batch are committed before it waits.
    - On SQLite a pass takes the connection a second time for the tenants' chains, after the default chain's callers are answered; appends yield to that claim as they do to the default chain's. A store that holds no tenant chain (none in `chain_meta`, none written since it opened) skips that part, so it takes the connection once a pass, as before.
    - The timer's look at the tenants' chains on Postgres reads each chain's newest checkpoint in one platform snapshot, so it grows with the number of chains.
    - The tests ran on Postgres 16; CI runs Postgres 17. The new statements have no order-dependent shape that we know of.
- **As built (5c).** Schema 15 on both stores ([migration 15](server.md#schema-versions-and-migrations)). Tenancy still cannot be turned on: `[tenancy] enabled = true` is still refused and there are no tenant routes, so no request reaches a tenant's chain. Everything below is built and tested through the store API, the checkpoint sink and the rollback check.
  - **Pending records (Postgres).** `audit_pending` gets a `tenant` column (every row there is the default tenant's) and row-level security with the two policies of PR 4. A pending row names its tenant; the drain runs per tenant, in that tenant's transaction, and puts each row in its own tenant's chain; the bound is that chain's. The delete guard looks for the record in `audit` for the default tenant and in that tenant's rows of `tenant_audit` for any other. `TenantScoped::pending` no longer refuses.
  - **Prune and anchors.** `AuditChainsIn::chain_retention(tenant)` gives the `AuditRetention` of one tenant's chain: plan, prune, the delete steps, the anchors and their reads, the retained verify and the export. A prune signs a version 2 anchor of the tenant, stored deleting at the tenant's head in the transaction of its prune record, and deletes that tenant's rows at or below it, a batch a step. The guards of migration 14 that refused every delete and every anchor become the twins of the default chain's guards: a row is deleted only at or below its tenant's newest anchor, a checkpoint only below it, an anchor is stored only as a prune stores it and changes only in `state` and `shipped_at`. On Postgres the twins come from the same template as the default chain's, and the prune role gets `SELECT, DELETE` on `tenant_audit` and `tenant_checkpoints` and `UPDATE (state, shipped_at)` on `tenant_audit_anchors`. An anchor that is not a version 2 anchor of the chain's tenant is refused before it is stored, and one whose signature is over another payload counts for nothing (Postgres) or is reported by the signed verify (SQLite). Verify accepts a tenant chain that starts at its anchor. Trust of a tenant anchor has no key ceilings: a ceiling is a seq of the default chain.
  - **Export.** The chain retention writes the export of a tenant's chain: its rows only, its checkpoints only, and the tenant's anchor in the header when the export starts right after it. `attenuo_audit::verify_export_in` verifies such a file for its tenant, and `attenuo audit verify --file <export> --tenant <name>` does so offline. An export of a tenant's chain fails as the default chain's or as another tenant's.
  - **Checkpoint sink.** A tenant's checkpoints and anchors go to the sink with their tenant. The default chain's object names are byte for byte the same. A tenant's items go to a place of their own: on S3 under `<prefix><tenant>/`, in a file sink to `<dir>/<tenant>/<name>`, and to a webhook with the header `x-attenuo-tenant` (its reference is read at `reference_url?tenant=<tenant>`). The sink keeps its progress and its anchor sets per chain. On Postgres `checkpoint_deliveries` gets a `chain` column (NULL for the default chain), and a delivery row of a tenant names a stored checkpoint or anchor of that tenant; the signed payload of a tenant's delivery row has the chain in it. A delivery row of a tenant counts only when its key has no ceiling, as for that tenant's checkpoints and anchors (a ceiling is a seq of the default chain). When the sink's queue is full, a new item drops a queued checkpoint only when a newer checkpoint of the same chain is queued after it, so the newest checkpoint of each chain is never dropped; with nothing to drop the queue grows past its capacity, by at most one checkpoint a chain.
  - **Rollback references.** The rollback check at start and at takeover judges the default chain first, exactly as before, then each tenant chain in turn, each against its own reference read from the sink (`ReadReference::newest_in`). A chain behind its reference refuses the start or the takeover, and the error names the tenant. The tenants judged are those the database lists (on Postgres read unfenced under the platform scope: `PostgresAudit::tenant_chains`, listed in `tests/tenant_sql.rs`) together with the tenants registered from outside the database, which the caller passes to `FullCheck::new`. A registered tenant with no chain in the database is a rollback when its place in the sink holds a checkpoint that verifies for its chain, and passes when the sink holds nothing for it. Today the server passes no registered tenants: the registry is loaded only with tenancy on, and after the check. PR 13 must pass the registered tenants there. The checkpoint row at the reference's seq is compared under the same rule as the reference itself (a key this node trusts, with or without a ceiling), so a key the keys file dropped later does not turn a healthy idle tenant chain into a refused start.
  - **`compact` on SQLite** walks every tenant's chain as well as the default chain, each from its genesis or its own newest anchor, refuses a file where one does not verify (naming the tenant), and compares the walks before and after `VACUUM` (`CompactState::tenant_chains`). `attenuo audit backup` reports a copy whose tenant chain does not verify as inconsistent.
  - **Tests.**
    - Plan test 6: `one_tenant_chain_behind_the_sink_refuses_the_takeover_and_the_start` (server, Postgres cluster).
    - Plan test 9: the conformance case `chains_a_tenants_prune_leaves_the_other_chains` (SQLite and Postgres under row-level security), and on Postgres `a_tenants_prune_deletes_its_own_rows_only` and `a_tenants_prune_past_row_security_deletes_its_own_rows_only` (as the superuser, whom no policy hides a row from).
    - Plan test 10: the conformance case `chains_a_tenants_export_never_yields_another_tenants_row`, and on Postgres `a_tenants_export_past_row_security_yields_its_own_rows_only`.
    - Pending records: `a_tenants_pending_records_reach_its_own_chain_only` (Postgres). Anchors: `a_version_1_anchor_counts_for_nothing_on_a_tenant_chain` (Postgres) and `a_version_1_anchor_is_refused_and_reported` (SQLite). Guards: `the_prune_guards_refuse_each_change_they_are_for` (SQLite). Sink: `each_chain_has_its_own_progress_and_anchors`, `a_tenants_items_go_to_a_place_of_their_own`, `the_s3_reader_reads_each_chain_under_its_own_prefix`. `a_tenant_chain_is_walked_too` (compact), `audit_verify_checks_a_named_tenants_export` (CLI).
    - Migrations: `a_version_14_file_gains_only_the_prune_guards_of_the_tenant_chains` (SQLite), `migration_15_gives_the_pending_records_their_tenant_and_rewrites_nothing` and `version_15_covers_the_pending_records_and_nothing_more` (Postgres).
    - Conformance: the second-tenant runs of the prune, anchor, retained verify, anchor shipping, export and pending cases now pass and left `skips::TENANT_REFUSED`.
    - After review: `a_registered_tenant_whose_chain_the_database_lost_is_a_rollback` and `a_reference_url_that_ignores_the_tenant_is_no_reference_for_a_tenant_chain` (server, Postgres cluster); `a_full_queue_drops_a_checkpoint_only_for_a_later_one_of_its_chain` (sink); `a_cluster_change_chains_the_default_pending_records_first`, `the_drain_timer_serves_the_default_tenant_and_every_tenant_in_turn` and `a_tenants_pending_count_and_bound_past_row_security_are_its_own` (Postgres); `a_dropped_key_counts_for_nothing_on_a_tenant_chain`, `delivery_rows_are_read_by_the_chain_they_name` and `a_delivery_names_a_checkpoint_and_an_anchor_of_its_own_chain` (Postgres, `tenant_ship.rs`).
  - **Mutations run.** Each was made by hand, the tests named failed, and it was undone:
    - The rollback check reads the default chain's reference for a tenant's chain: plan test 6 fails.
    - A tenant's prune deletes without the tenant filter: on SQLite the conformance case fails (the guard refuses the delete). On Postgres, under row-level security, the policy hides the other tenants' rows, so nothing else is deleted and the case passes: the filter and the policy are two layers. As the superuser, `a_tenants_prune_past_row_security_deletes_its_own_rows_only` fails (the delete guard refuses).
    - A tenant's export reads without the tenant filter: plan test 10 fails on SQLite; on Postgres, as the superuser, `a_tenants_export_past_row_security_yields_its_own_rows_only` fails (the export finds the rows are not one chain).
    - A tenant's pending row drained in the default chain: `a_tenants_pending_records_reach_its_own_chain_only` fails.
    - A version 1 anchor payload accepted for a tenant's chain (the anchor read as version 1 and its version not checked): on Postgres the three anchor tests of `tenant_keep.rs` fail; on SQLite `a_version_1_anchor_is_refused_and_reported` fails, whether the insert check or the verify is changed.
    - `compact` skips the tenant chains' result: `a_tenant_chain_is_walked_too` fails. The CLI ignores `--tenant`: `audit_verify_checks_a_named_tenants_export` fails.
    - The full check ignores the registered tenants: `a_registered_tenant_whose_chain_the_database_lost_is_a_rollback` fails. The reference of a tenant verified as a default chain's checkpoint: `a_reference_url_that_ignores_the_tenant_is_no_reference_for_a_tenant_chain` fails (the check calls it a rollback instead of no reference).
    - The sink's queue drops any checkpoint when full: `a_full_queue_drops_a_checkpoint_only_for_a_later_one_of_its_chain` fails.
    - A cluster change chains its records without first draining the default pending records: `a_cluster_change_chains_the_default_pending_records_first` fails. The drain timer does not serve the default tenant first, or does not move its starting point on: `the_drain_timer_serves_the_default_tenant_and_every_tenant_in_turn` fails.
    - A tenant's delivery row, checkpoint or anchor checked against the key's ceiling as a default chain seq, or the checkpoint row at the reference's seq refused for a ceilinged key: `a_dropped_key_counts_for_nothing_on_a_tenant_chain` fails. A tenant's delivery row verified over the default chain's payload, or the delivery reads without `chain IS NULL` or `chain = $n`: `delivery_rows_are_read_by_the_chain_they_name` fails. The delivery guard without `c.tenant = NEW.chain` or `a.tenant = NEW.chain`: `a_delivery_names_a_checkpoint_and_an_anchor_of_its_own_chain` fails. The tenant count of pending rows without `WHERE tenant = $1`, in `pending_records` or in the bound check: `a_tenants_pending_count_and_bound_past_row_security_are_its_own` fails.
  - **Still refused (owed).**
    - The filtered and indexed reads of a tenant's chain (by filter, by record id, a run's issuance records) and `audit_reads_clamp_to_the_anchor`: served since, see "As built (5c, reads)" below.
    - The export cursors of a tenant's chain: `ChainNotServed`. An export sink per tenant is PR 12.
    - Import of tenant chains (PR 13). Signer or trust changes through a tenant's handle, and key ceilings per chain (PR 7).
    - Server routes for a tenant's prune, export or verify: none until PR 8. The server's automatic prune serves the default chain only.
  - **Known limits.**
    - At start the server queues the unshipped anchors of the default chain only; a tenant's unshipped anchor is shipped again only by its next prune. The sink's rebuild at a new term covers the default chain only.
    - `audit verify --file --tenant` cannot be used with `--checkpoints`: shipped items are cross-checked for the default chain only.
    - The rollback check reads every tenant chain's reference at start and at takeover, so it grows with the number of chains.
    - Head-of-line blocking in the checkpoint sink, owed to PR 12: the sink has one queue and delivers in order, so an item that cannot be delivered holds back every item behind it, whatever its chain. A tenant's place in the sink that refuses (a broken prefix, a webhook that fails for one tenant) holds the default chain's deliveries too, until it is fixed or the item is dropped for a newer checkpoint of the same chain.
    - A holder of the runtime credential can insert a `chain_meta` row for a tenant, and no runtime role can delete it. With `rollback_reference = required` and a sink whose read for that tenant fails (a sink that answers it holds nothing passes), the row refuses start and takeover until the schema owner removes it. This fails closed.
    - A prune anchor of a tenant signed by a key that now has a ceiling counts for nothing until it is done, so a rollback view of that chain reports no trusted anchor while such a prune is still deleting.
    - The tests ran on Postgres 16; CI runs Postgres 17. No new statement depends on how row-level security answers a refused row.
- **As built (5c, reads).** No schema change. Tenancy still cannot be turned on and there are no tenant routes, so no request reaches these reads yet; they are built and tested through the store API.
  - **What is served.** `AuditChainsIn` gains `chain_entries_matching`, `chain_entry_by_record_id`, `chain_first_entry_after` and `chain_issuance_records`, each taking the tenant first and refusing the default tenant. A tenant's `TenantScoped` handle sends `range_filtered`, `entries_matching`, `entry_by_record_id`, `first_entry_after` and `issuance_records` there, so it answers them from its own chain where 5c refused them with `ChainNotServed`. The default tenant's handle forwards to the log as before, and the default chain's reads did not change.
  - **The statements.** Each names `tenant_audit` literally and binds the tenant in its own `WHERE`; no table name is built from input. Each starts above the tenant's newest anchor (on SQLite, `MAX(through_seq)` of the tenant's rows of `tenant_audit_anchors`; on Postgres, the newest anchor the handle trusts, read through `trust.rs` as `chain_range` already does), so the rows a prune still has to delete are gone to a reader from the prune's commit on. On Postgres a read also stops at the tenant's head and runs in one fenced snapshot under the tenant's scope; the tenant filter does not lean on row-level security, so no statement depends on whether Postgres 16 or 17 answers a refused row. Every row a read answers is checked to be a record of the tenant (`chains::own_entries`): a row of another chain is an error, never an answer. That check is a second layer behind the filter. `trust.rs` did not change.
  - **Indexes used.** By record id: `tenant_audit_record_id_idx (tenant, record id)`. A run's issuance records: `tenant_audit_chain_id_idx (tenant, chain_id, seq)`. By filter: the primary key `(tenant, seq)` for the seq window, as the default chain uses its own. The first of a kind after a seq: the primary key from `seq > after` on, because the tenant table has no index on `kind`. That read grows with the rows of the chain past `after` until a match; it would want an index on `(tenant, kind, seq)`. It was not measured and no migration was added (the next schema number is another change's).
  - **Memory store.** It filters its list of the tenant in the process; its chains are never pruned, so there is no anchor to clamp to.
  - **Tests.**
    - Conformance, on every store: `chains_a_tenants_reads_never_yield_another_chains_row` (tenant B and the default chain hold the same records as A, ids included, written first and past A's head; each read of A answers A's own entries only; a chain never written answers nothing; the default tenant is refused). With a signed log (SQLite and Postgres under row-level security): `chains_a_tenants_reads_start_at_its_anchor` (each read of A starts after A's anchor, before and after the prune's deletes; B, with the same records and no anchor, is read whole).
    - The second-tenant runs of `audit_filtered_and_indexed_reads`, `audit_issuance_records` and `audit_reads_clamp_to_the_anchor` now pass on SQLite and Postgres, and `pending_records_drained_and_refused_at_the_bound` on Postgres; they left `skips::TENANT_REFUSED`.
    - Postgres as the superuser, whom no policy hides a row from: `a_tenants_reads_past_row_security_yield_its_own_rows_only` (`tenant_reads.rs`).
    - SQLite: `a_row_of_another_tenant_in_a_tenants_rows_is_no_answer_of_its_reads` (a row written past the guard into A's rows whose record is B's is an error of each read) and `the_tenant_read_statements_read_the_entry_columns`.
  - **Mutations run.** Each was made by hand, the tests named failed, and it was undone:
    - The tenant filter dropped from each of the four SQLite statements (by filter, by record id, first after, issuance): `chains_a_tenants_reads_never_yield_another_chains_row` and `chains_a_tenants_reads_start_at_its_anchor` fail on SQLite file and in memory, in both runs.
    - The tenant filter dropped from the anchor floor of the SQLite statements (another tenant's anchor clamps A): `chains_a_tenants_reads_start_at_its_anchor` fails.
    - The tenant filter dropped from each of the four Postgres statements, read as the superuser: `a_tenants_reads_past_row_security_yield_its_own_rows_only` fails. With `own_entries` removed as well, it still fails for the statements by filter and by record id, so the test pins the filter itself, not only the second layer.
    - `own_entries` made to pass every row: `a_row_of_another_tenant_in_a_tenants_rows_is_no_answer_of_its_reads` fails.
    - Each of the five `TenantScoped` reads sent to the default chain: the second-tenant runs of `audit_reads_clamp_to_the_anchor` (entries matching), `audit_filtered_and_indexed_reads` (range filtered, by record id, first after) and `audit_issuance_records` fail.
    - The anchor clamp removed (SQLite): `chains_a_tenants_reads_start_at_its_anchor` and the second-tenant run of `audit_reads_clamp_to_the_anchor` fail. The trusted anchor's floor set to 0 (Postgres): `chains_a_tenants_reads_start_at_its_anchor` in both runs and the second-tenant run of `audit_reads_clamp_to_the_anchor` fail.
  - **Still refused (owed).**
    - The export cursors of a tenant's chain: `ChainNotServed` (PR 12).
    - Signer or trust changes through a tenant's handle, and key ceilings per chain (PR 7). Import of tenant chains (PR 13).
  - **Known limits.**
    - The first of a kind after a seq walks the tenant's rows by seq (no `kind` index, above).
    - On Postgres an empty-filter read of the default chain also checks that no row is missing between the floor and the head (`entries_between`); a tenant's read by filter does not: a gap in a tenant's chain shows in its verify, not in these reads.
    - The tests ran on Postgres 16; CI runs Postgres 17.

### PR 6. Tenant registry from files

- **Scope.** `[tenancy]` (`enabled`, `directory`, `guard_policies`, `egress_allow`, the caps of section 8) and the `tenant.toml` schema: which sections it may hold and which it may not (ADR-0039 section 2). Loading, validation, digests per tenant in `cluster_nodes`, `POST /admin/tenants/reload` and `GET /admin/tenants` (platform admin), disable. The path rule for files a `tenant.toml` names (relative, no `..`, inside the tenant's directory after links are resolved). The egress check at load and at connect, after DNS. Not yet routed: tenants other than `default` exist in the registry only.
- **Tests.** A tenant file with a platform-only section is refused. A reserved or malformed name is refused. A policy path that is absolute, holds `..`, or is a symbolic link out of the tenant's directory is refused, and so is a `tenant.toml` that names a key location. A URL outside `egress_allow` is refused at load, and a name that resolves outside it is refused at connect. A reload that breaks one tenant keeps the others and reports which one failed. Standbys publish per-tenant digests.
- **Mutations.** Skip the link resolution in the path check: the symbolic link test fails.
- **Must not break.** A deployment with no `[tenancy]`.
- **As built.**
  - **Config.** `[tenancy]` takes `enabled`, `directory`, `guard_policies`, `keys_directory`, `[tenancy.vault] key_prefix`, `egress_allow` and the caps of section 8 (`crate::config::TenancySection`). With `enabled = true` the section is checked: `directory` exists; `egress_allow` is set and valid; there is exactly one of `keys_directory` and `[tenancy.vault]`; `keys_directory` and `guard_policies` sit outside `directory`; each cap is at most the platform limit it is bounded by. `guard_policies`, the key location and the caps are checked only; PR 7, PR 9 and PR 11 read them. A real start refuses `enabled = true` until PR 13 (`TenancySection::refuse_at_start`); the tests use `AppState::from_config_with_tenancy_for_tests` and `with_tenancy_for_tests`. No `[tenancy]` key can be set from an `ATTENUO__` override. Without the section the config, its section digests and the cluster digests are unchanged.
  - **`tenant.toml`** (`crate::tenancy::spec`). The file may hold only the keys of section 2. `[[operators]]`, `[[console_roles]]` and `[audit.retention]` are refused until PR 10, PR 14 and PR 5. `[issuer]` holds lifetimes only. Every key that names an environment variable is refused (`secret_env`, `token_env`, `hmac_secret_env`, notifier `headers`): the variables are the platform's, so a tenant could otherwise send `ATTENUO_ADMIN_TOKEN` to an upstream of its choice. A tenant notifier therefore has no secret source until PR 12. The sections are checked by the platform's own code, on a copy of the platform config with the tenant's sections in place. Every error starts with ``tenant `<name>`: ``.
  - **Paths** (`crate::tenancy::paths`). A path must be relative with no `..`. It is canonicalized, must be inside the canonical tenant directory and must be a regular file. The canonical path replaces the written one, so later reads never follow the link that was checked. Files are read with `O_NOFOLLOW`. Everything is checked again after the sections' own checks have read the files. The tenant directory and `tenant.toml` must not be links. One race remains: an operator who can write into a tenant's directory can swap a directory component between the check and a later read. The docs say to give each tenant's directory to an owner who cannot write into another's.
  - **Egress** (`crate::tenancy::egress`). Every URL in `TenantSpec::urls()` is checked by name or literal address at load. The connect-time check is `Egress`: `apply` gives a `reqwest::ClientBuilder` a resolver that refuses an unlisted name before lookup and, for a listed name, keeps an address inside a listed range or a public one (`egress::is_public`, an explicit deny set; an IPv6 address carrying an IPv4 one is judged by it), and also sets no redirects and no proxy; `check_target` refuses a literal address outside the ranges before the request. No client is built for a tenant in this PR. PR 8 (JWKS, SPIFFE, upstreams) and PR 12 (notifiers, exports) must build every tenant client with `Egress::apply` and call `check_target`. A `jwks_uri` read from a discovery document at run time gets only the connect-time check.
  - **Registry.** `TenantRegistry` holds the loaded `TenantSpec`s in `others` (`crate::tenancy::Tenants`). A request still resolves to `default` only, and `all()` returns `default` only. `enabled = false` is loaded, recorded and shown, and serves nothing.
  - **Routes.** `GET /admin/tenants` and `POST /admin/tenants/reload` (role `admin`, leader-only) are mounted only with tenancy on. The reload writes `admin.tenants.reload` (in the default chain until PR 5 gives the platform its own) before the swap, with the digests in force on Postgres. A tenant whose files are refused keeps its old spec, and the others load. A partly refused reload answers `200` with `"complete": false`, because a `4xx` or `5xx` from any reload means nothing changed. New code: `500 tenants_directory_unreadable`.
  - **Cluster digests.** Each loaded tenant adds `tenant:<name>` to the digests (`cluster_status::Digests`), so it appears in `cluster_nodes`, in `GET /admin/cluster` and in the signed digests in force, all stored as JSON: no migration. The tenant's digest is a SHA-256 over `tenant.toml` and the files it names, sorted by relative name. `differing` and `drift` compare the sets, then every tenant either side names. A tenant on one side only differs, so a node of an older release, which names no tenant, shows drift against a node with tenants, and vice versa. A node's report (every 5 seconds) digests each tenant directory's bytes on disk through the path rule, with nothing validated or built (`spec::files_digest`); a tenant it cannot read is `unreadable` with its reason in `files.tenant_errors`, which shows as drift. The takeover reloads the tenants after the TLS step and puts them back when it fails. The comparison and `--accept-cluster-digests` work as for the sets, the combined digest covering the tenants. The `takeover_digest_mismatches` and `digest_drift` counters stay per set and do not count tenants.

### PR 7. Per-tenant issuer and keys. Security review.

- **Scope.** Each tenant's issuer URL and key (a file under `[tenancy] keys_directory` or the Vault key `<key_prefix><tenant>`; never named by the tenant's own file), its JWKS, verifier, approval-token signer and checkpoint keys. ID-JAG `aud` is the tenant issuer. `POST /t/{tenant}/admin/keys/reload` (route mounted in PR 10; the function lands here).
- **Tests.** A's token is refused by B's verifier (both by `iss` and by signature, each checked alone). A's approval token is refused at B. B's JWKS holds none of A's keys. An ID-JAG for A's issuer is refused at B's intake. Key reload in A leaves B's tokens verifying.
- **Mutations.** Standard 5. Compare `iss` to the default issuer instead of the tenant's.
- **Must not break.** Default tokens, JWKS and Vault signing.

### PR 8. Tenant routes on the main listener. Security review.

- **Scope.** `/t/{tenant}/` for token, renew, MCP, AuthZEN, approvals, JWKS, discovery and `[[ext_authz]]`. The tenant middleware with `404 tenant_unknown` before any credential is read. Per-tenant proxy routers and session tables. RFC 8707 canonical URLs with the prefix. `context.attenuo_tenant` in the Cedar context.
- **Tests (cross-tenant, one per route).** A's token at B's `/mcp` is `401`. A's PEP with an unsigned chain naming A's leases at B's AuthZEN is denied as unknown leases. A's approval id at B's `/approvals/{id}` is `404`, with A's user's ID token too. A's agent credentials at B's `/token` are `401`. A token bound to A's resource is refused at B's. A's MCP session id at B is unknown. An unknown tenant and a disabled tenant answer the same. Discovery documents of A name no URL of B.
- **Mutations.** Standard 2, 3 and 6.
- **Must not break.** Every unprefixed route for the default tenant. `/t/default/` is `404 tenant_unknown`.

### PR 9. Per-tenant policy sets and the platform guard. Security review.

- **Scope.** ADR-0039 section 5: one engine per tenant; the guard (forbid only, no obligation, evaluated apart, `platform:` ids, validated against each tenant's schema); `POST /t/{tenant}/admin/policies/reload` and `POST /admin/guard/reload`; `max_policy_bytes`.
- **Tests.** A guard forbid denies a call that the tenant permits. A guard `permit` and a guard `@obligation` are refused at load. A guard error denies. A guard that does not validate against tenant B stops only B. A's reload never changes B's decisions. Policy ids of the guard carry the prefix in records.
- **Mutations.** Evaluate the guard inside the tenant's set (the permit test fails, because a tenant permit can no longer be overridden by order alone). Allow when the guard errors.
- **Must not break.** Single-tenant decisions, reasons and policy ids.

### PR 10. Tenant and platform admin scopes. Security review.

- **Scope.** ADR-0039 section 4: scope in `AdminIdentity`, a scope kind per `ROUTE_ROLES` entry, tenant admin routes under `/t/{tenant}/admin/`, the platform routes, `[[operators]]` in `tenant.toml`, the new subjects, `POST /admin/tenants/{tenant}/access` with its records in both chains, and the start-up refusal of unscoped `[[admin.operators]]` when tenancy is on.
- **Tests.** For every admin route: A's viewer, operator and admin get `404` on B's path; the platform viewer gets `404` on tenant routes; the platform admin gets in only after `platform.access`, which is in B's chain; the access ends after its hour. `[admin] token` with tenancy off reaches every route as today. A tenant file cannot define a platform operator. The test that every mounted route is in `ROUTE_ROLES` now also checks its scope kind.
- **Mutations.** Standard 3 and 6. Treat a missing scope as platform.
- **Must not break.** ADR-0016 behaviour with tenancy off.

### PR 11. Per-tenant limits and fair shares

- **Scope.** ADR-0039 section 8: the per-tenant in-flight cap, rate tables per tenant, replay capacity per tenant, the writer queue cap and round-robin batches, the lease and approval quotas, the `tenant` metric label.
- **Tests (noisy neighbour).** A fills its rate table: B's new callers are admitted. A fills its replay capacity: B's intake works. A floods the writer: B's appends finish within one round. A uses its in-flight share: B is still served. A hits `max_live_leases`: B can still issue.
- **Mutations.** Share one rate table: the first test fails.
- **Must not break.** Limits with tenancy off, and the `table_full` metric.

### PR 12. Per-tenant notifiers and export sinks

- **Scope.** `[approvals.notify]`, `[leases.notify]` and `[[audit.export]]` per tenant; outbox prefixes and export cursors by tenant.
- **Tests.** A's approval and revocation notices never reach B's endpoints. A's export never yields B's records. Recovery after takeover keeps the tenant of each open outbox row.
- **Must not break.** Notifiers and exports with tenancy off.

### PR 13. Turn tenancy on: `store enable-tenancy`, `tenant import`, and config accepted

- **Scope.** `attenuo store enable-tenancy` (platform chain, `tenancy.enable` record, record format gate). `attenuo tenant import --from --as` (ADR-0039 section 7), with a dry run. The server accepts `[tenancy] enabled = true`.
- **Tests.** Enable on a pruned log; an older binary refuses afterwards. Import of a pruned single-tenant store verifies under its original key; a UUID collision is refused; the dry run writes nothing. Import into Postgres and into SQLite.
- **Must not break.** `store import` of ADR-0037.

### PR 14. Console OIDC login and sessions. Security review.

- **Scope.** ADR-0039 section 9 without step-up: `[admin_ui.oidc]`, role mappings in the platform config and `[[console_roles]]` in `tenant.toml`; `/admin/ui/login`, `/admin/ui/callback`, `/admin/ui/logout`; the login and session cookies; `console_sessions` and `console_logins`; the `Origin`, CSRF header and JSON checks; `whoami` with scopes, roles and the CSRF token; the start-up refusal without loopback, TLS or a TLS proxy; break-glass token login; `console_token_logins_total`. The page's `api()` wrapper gains a cookie mode.
- **Tests.**
  1. Login with a test IdP: state, nonce and PKCE checked; a wrong state, a reused code, a wrong nonce, a wrong `aud` and an expired ID token are each refused.
  2. A login cookie from another browser does not complete the callback (login CSRF).
  3. From the main listener's origin, on the same host: a `POST` with the cookie and no CSRF header is refused; with a wrong `Origin`, refused; the browser test shows the preflight blocks it.
  4. The main and admin listeners ignore the cookie, and the main listener does not pass a `Cookie` header to an upstream.
  5. Idle and absolute timeouts end the session; logout deletes it.
  6. A role mapping in tenant A's file cannot grant a role in B or the platform.
  7. Reloading the mappings narrows live sessions at once.
  8. With `allow_token_login = false`, the token form is refused.
- **Mutations.** Accept a session cookie on the main listener (test 4 fails). Skip the `Origin` check (test 3 fails). Map a tenant file's role to the platform (test 6 fails).
- **Must not break.** The token console with no `[admin_ui.oidc]`: no cookie is set, `scripts/console-smoke.sh` passes as is.

- **As built (first part).** The server half, with sessions in memory; `[admin_ui.oidc]` refused to start, and the tests turned it on through `admin_ui::router_with_oidc_for_tests` (both changed in the third part).
  - **Config** (`crate::config::ConsoleOidcSection`). Every key of ADR-0039 section 9. `client_secret_file` with `client_secret_basic`; `client_key_path` refuses to start (not supported yet). `scope` of a role mapping is `"platform"` or absent. `step_up_max_age_seconds` is checked only. The transport rule: `redirect_uri` is `https`, or `http` with a loopback host while the listener is on loopback without `[admin_ui.tls]`. No environment overrides for the section.
  - **Flow** (`crate::console_oidc`). The ID token is checked by `IdpRegistry::verify_approval` with the provider as its only entry (JWKS cache, algorithm allow-list, `iss`, `aud`, `azp`, `exp`, `iat` with the 60-second skew); `nonce` after it, in constant time. The login cookie holds a fourth random value, and the pending sign-in keeps its SHA-256, so a leaked `state` does not give the cookie. An `iss` parameter (RFC 9207) must equal the issuer. Refusals after the provider's signature verified are audited; earlier ones are logged only, so nobody can grow the chain without a code from the provider.
  - **Sessions** (`crate::console_oidc::sessions`). The trait `ConsoleSessions` (`put_login`, `take_login`, `create`, `touch`, `delete`, `live`) and `MemorySessions`. Caps: 1024 sign-ins in progress, 4096 sessions, 8 per account (a ninth ends the least recently used). The CSRF token is the SHA-256 of a label and the session id, so the store keeps only its SHA-256 and `whoami` can answer it.
  - **Cookies are read** only by `console_auth`, `callback` and `logout`, on the console listener. The proxy already forwarded only listed request headers, never `Cookie`; a test pins it.
  - **The CSRF header** is required on every cookie request but `GET /admin/whoami`, reads included, because `GET /admin/audit/checkpoint` signs a checkpoint when the head has none.
- **As built (second part).** The page's cookie mode and its browser test; `[admin_ui.oidc]` still refused to start.
  - **The signal.** With sign-in on, the server adds `<meta name="attenuo-console-sign-in" content="token-login-allowed" | "token-login-off">` to `index.html` when it serves it, so the page knows without a credential whether to show "Sign in" and the token form. Fixed values only, nothing from the provider or the config's strings; it tells nothing that `GET /admin/ui/login` and a bearer's 403 `console_token_login_disabled` do not already tell. Without the section every console file is served byte for byte as compiled in (pinned by a test).
  - **The page.** "Sign in" navigates to `/admin/ui/login`. At load, `GET /admin/whoami` with the cookie gives the identity, the role and the CSRF token, which is kept in page memory only. `api()` then sends `X-Attenuo-CSRF`, no bearer, `credentials: 'same-origin'` and JSON on writes. "Sign out" posts to `/admin/ui/logout` and follows an `http(s)` `end_session_url`. Any 401 returns the page to "Sign in". The token form is shown under "Sign in" only while `allow_token_login` is true. The idle timeout of 15 minutes ends the session too, without the provider's sign-out page.
  - **The browser test** (`tests/console/signin.test.cjs`, in `scripts/console-smoke.sh` and the `console-browser` job) runs against `examples/console_sso.rs`, a console listener with sign-in on and a fake identity provider. The example needs `admin_ui::router_with_oidc_for_tests`, now compiled with the crate's new test-only `testing` feature as well as in its unit tests; release builds and the image never turn the feature on, and examples are not part of them. It covers test 3 above in a browser: from another port of the same host, a `fetch` with the CSRF header is stopped by the preflight, and a form post that carries the cookie is refused 403 `console_origin_mismatch`.
  - **Owed by the next part:** done in the third part below, except as listed there.
- **As built (third part).** Sessions and sign-ins in progress in the store, and `[admin_ui.oidc]` accepted at start as experimental (a warning at start; the docs say it was tried only against test providers).
  - **Store** (`attenuo_audit::console`). The trait `ConsoleSessionStore` (`console_put_login`, `console_take_login`, `console_create_session`, `console_touch_session`, `console_delete_session`, `console_live_sessions`, `console_prune`), part of `ServerStore`, on memory, SQLite and Postgres. Schema 12 on both databases: `console_logins` and `console_sessions`, platform tables with no `tenant` column (listed in `tests/tenant_sql.rs`). Each call takes the bounds (`ConsoleLimits`) and keeps them in the transaction of its write: SQLite under its write gate with `BEGIN IMMEDIATE`, Postgres after an advisory lock (`console_logins` or `console_sessions`), so two writers never both see room. A take is one `DELETE ... RETURNING`. A touch locks its row on Postgres. Every Postgres call is fenced: only the leader reads or changes sign-in state. Conformance cases for every method on all three stores, the other-tenant runs included, with parallel cases: two callbacks with one `state` (one winner), parallel creates of one account (the caps hold), a touch racing a delete (no session left). `tests/postgres/cluster.rs` lists each method's fence class.
  - **What is stored** (A). Only SHA-256 digests of the session id, the CSRF token, the `state` and the login cookie. The PKCE verifier and the nonce are not stored at all: each is the SHA-256 of a fixed label and the login cookie's value (`console_oidc::derived`), worked out at the start and again at the callback; the login cookie lives only in the browser. So nothing read from the database lets anyone act as an operator or finish a sign-in in progress. `the_database_holds_no_secret_of_a_sign_in` scans the database files for each secret and finds only the digests.
  - **Per-address bound** (D). At most 8 sign-ins in progress per client address (`limits::peer_key` of the TCP peer: an IPv4 address or an IPv6 /64; no header is read) and 1024 in all. Past the per-address bound the address's own oldest sign-in gives way; when the table is full, the oldest of the address with the most gives way. Nothing is refused, so `console_login_busy` is gone, and a flood from one address pushes out only its own sign-ins. Limits: behind a reverse proxy every browser shares the proxy's address and its 8; an attacker with about 1024 addresses (IPv6 /64s are cheap) can make every address look like a real user's and push out others' sign-ins in progress. Sessions are never affected, and token login always works.
  - **Roles on reload** (E). `POST /admin/operators/reload` re-reads `[[admin_ui.oidc.roles]]` (checked as at start, 422 `operators_invalid` otherwise) and swaps them in with the operators, under the same leadership check; the answer and the record carry `console_roles` (`changed`, `unchanged`, `restart_needed`). A changed mapping is never a reload that only takes away. Each request works the role out again from the claims kept at sign-in; a session that maps to no role is deleted (plan test 7, `a_reload_recomputes_every_sessions_role`). A mapping on a claim that was not kept at sign-in matches nothing for older sessions.
  - **Time.** A session also ends when its `last_seen` is more than 60 seconds after `now` (a clock set back), and a sign-in started more than 60 seconds after `now` counts as ended; the same rule bounds the prune. Tested at the store level (the clock of the flow tests only moves forward).
  - **Maintenance.** `prune_console_sessions` in the maintenance ticks deletes up to `[leases] maintenance_batch_rows` ended rows of each table per run; the maintenance timer runs whenever sign-in is on.
  - **`store import`** does not copy the two tables (operators sign in again; a session is tied to the server that made it) and refuses a target whose console tables hold rows. The report's `not_copied` says so. The runtime grants and `privileges::granted` cover the tables through `RUNTIME_TABLES`; the grants name only the tables a schema has, so a schema stopped short of the last step for a test still migrates.
  - **Start.** `AppState::from_config` builds console sign-in from the section with the server's store, and `admin_ui::router` mounts it; `admin_ui::router_with_oidc_for_tests` and the `testing` feature are gone. `client_key_path` still refuses to start.
  - **Tests.** The flow tests start the server from the whole config. New: sessions and sign-ins survive a restart on the same file; a planted session cookie is never adopted (fixation); the per-address bound, IPv6 /64 and headers included; the maintenance pass; role reload; migration 12 on SQLite and Postgres; import. The browser test runs two real `attenuo-server` processes from their config files, each with a fake identity provider (`examples/console_sso.rs`, now a provider only).
  - **Owed:** `[[console_roles]]` in `tenant.toml` and the tenant part of test 6 (needs PR 10); step-up and session revocation (PR 15); `private_key_jwt` if wanted; a check of a session against the provider after sign-in (none: a person removed at the provider keeps their session until it ends or a reload takes their role); trying it against real providers (Okta, Entra ID, Auth0, Google), after which the section can stop being experimental.

### PR 15. Step-up and session revocation. Security review.

- **Scope.** The step-up list, `401 step_up_required`, `prompt=login` and `max_age=0`, optional `step_up_acr`; `POST /admin/console/sessions/revoke`.
- **Tests.** Each listed action refused with an old `auth_time` and allowed after step-up. An IdP without `auth_time`: listed actions refused for SSO. Revocation ends every session of a subject. A step-up callback cannot attach to another user's session.
- **Mutations.** Read `iat` instead of `auth_time`.

### PR 16. Tenant views in the console

- **Scope.** A tenant picker built from `whoami`; every view calls the tenant's routes; the platform views (tenants, platform chain, access). The console never shows a tenant it got no role for.
- **Tests.** The browser test logs in with roles in two tenants and checks each view shows only that tenant's data; dark and light themes as today.

### PR 17. Docs and threat model

- **Scope.** A multi-tenancy guide (when to use M3 instead), the SSO guide per IdP, `docs/reference/config.md` (`[tenancy]`, `tenant.toml`, `[admin_ui.oidc]`, `[admin_ui.tls]`), `docs/reference/http-api.md` (the `/t/{tenant}` routes, new codes `tenant_unknown`, `tenant_quota_exceeded`, `audit_busy`, `step_up_required`), the threat model (A9, A10, the N tamper bounds, what platform operators can do), CHANGELOG entries with the BREAKING items of ADR-0039 section 10 and the matching lines in `docs/guides/upgrading.md`, Helm values. ADR-0039 moves to `accepted` once the owner decisions are confirmed.

## 4. Security review points

These are the places where a mistake lets one tenant reach another, or an outsider reach the admin API. Each PR marked "Security review" covers the ones it touches.

1. **Every store statement names the tenant** (PR 3), and Postgres row-level security catches the ones that do not (PR 4). Check selectors, retention passes and maintenance in particular: they read many rows.
2. **The tenant of a request comes from one place.** The path decides the tenant; the credential must belong to it. Check that no handler reads the tenant from a body, a header or a token claim instead (PR 8, PR 10).
3. **Signatures bind the tenant.** Tokens by issuer and key, checkpoints and anchors by payload v2 and key, chains by genesis (PR 5, PR 7).
4. **Unknown and forbidden look the same.** `404 tenant_unknown` for an unknown tenant, a disabled tenant and a tenant the credential does not cover (PR 8, PR 10).
5. **The guard only takes away** (PR 9).
6. **Platform access is recorded in the tenant's chain** before it is granted, and expires (PR 10).
7. **Tenant files cannot reach the platform**: no platform sections, no platform roles, no key locations, file paths inside the tenant's own directory after links are resolved, URLs inside `egress_allow` after DNS (PR 6, PR 7, PR 14).
8. **Cookies work only on the console listener**, and every write needs `Origin`, the CSRF header and JSON, because the main listener on the same host is the same site (PR 14).
9. **The OIDC callback** checks state against the login cookie, nonce, PKCE, `aud`, `azp` and expiry, and redeems a code once (PR 14).
10. **Step-up reads `auth_time`**, never `iat` (PR 15).
11. **Shared tables are shared only on purpose**: `used_credentials` keys, `budget_meta`, the epoch. Everything else that one tenant can fill has a per-tenant count (PR 11).

## 5. What each PR leaves true

| After | Single-tenant users | Tenancy |
|---|---|---|
| PR 0 | The console can serve TLS; nothing else changes | n/a |
| PR 1, PR 2 | Same behaviour | Internal only |
| PR 3, PR 4 | Same answers; the schema has `tenant` columns; an older binary refuses the store | Store isolation built and tested |
| PR 5 | Same chain, byte for byte | Chains per tenant built and tested |
| PR 6 to PR 12 | Same behaviour | Built and tested, not reachable from config |
| PR 13 | Same, until `store enable-tenancy` is run | Opt in with `[tenancy] enabled = true` |
| PR 14 to PR 16 | Token console as today unless `[admin_ui.oidc]` is set | SSO, step-up, tenant views |
| PR 17 | Documented | Documented; ADR accepted |
