# Enabling tenancy and importing a tenant: design

- Status: proposed. Nothing here is built. It designs parts two and three of plan step PR 13 of the [multi-tenancy plan](multi-tenancy-plan.md#pr-13-turn-tenancy-on-store-enable-tenancy-tenant-import-and-config-accepted), with [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md).
- Date: 2026-12-09. Base: `main` at a5861082 (schema 17). Part one (what a real start with tenants owes) is on branch `feat/tenancy-start-owed` at 8c5134fb, not merged; this design builds on it and cites it as "part one".
- Builds on: [ADR-0037](../decisions/0037-postgres-and-high-availability.md) (record format gate, `store import`, rollback references), [ADR-0038](../decisions/0038-single-writer-latch.md) (latch), the [Postgres and HA plan](postgres-ha-plan.md).

Part two (13b) is `attenuo store enable-tenancy` and everything the platform chain brings. Part three (13c) is `attenuo tenant import`, `store import` of tenant chains, the items still owed by earlier steps, and finally a server that accepts `[tenancy] enabled = true`.

Section 1 is what the code does today, read from it. Section 2 lists the decisions this design takes where ADR-0039 is silent or the code differs from it. Sections 3 and 4 are the two parts. Section 5 orders the schema changes, section 6 splits the work into pull requests, section 7 holds the questions only the owner can answer.

## 1. What is there today

### 1.1 Where platform records go

Every admin record is built by `routes::admin_record` (`crates/attenuo-server/src/routes/mod.rs:636`) and appended through a tenant's handle by `routes::audit_admin` (`routes/mod.rs:332`) or `audit_taken_action` (`routes/mod.rs:395`). A reload on Postgres goes through `cluster_status::record_reload` (`cluster_status.rs:1137`) and `record_reload_with` (`cluster_status.rs:1182`): on a leader serving a term it opens one change unit of the default chain (`ClusterStore::begin_change`, `crates/attenuo-audit/src/postgres/nodes.rs:386`) that writes the record, the digests in force and the key ceilings together (`cluster_status.rs:1251` to 1320); elsewhere it appends to `state.tenants().default_tenant()` (`cluster_status.rs:1214`, 1225). So every writer below ends in the default chain:

| Record (`tool`) | Writer | Chain today | After part two |
|---|---|---|---|
| `admin.operators.reload` | `routes/admin.rs:2465` (record), refusals through `audited_refusal` (`routes/admin.rs:2221`) | default | platform |
| `admin.tls.reload` | `routes/tls_reload.rs:21`, 161, 202 (the route's `TenantCtx`, the default tenant) | default | platform |
| `admin.tenants.reload` | `tenancy/admin.rs:30`, 225 | default | platform |
| `admin.guard.reload` | `tenancy/guard.rs:73`, 485, 545 | default | platform |
| `platform.access` (second record) | `tenancy/access.rs:360` (`let platform = TenantId::default_tenant()`), 366 | default (one record when the tenant is `default`) | platform; the tenant's record stays in the tenant's chain |
| `cluster.promote` (allow and both denies) | `cluster_status.rs:716`, 899, 958 | default | platform |
| `admin.console.login`, `.logout`, `.step_up`, `.sessions.revoke` | `console_oidc/mod.rs:911` and 930 (`default_tenant()` at 941) | default | platform |
| `admin.keys.reload` (unprefixed) | `routes/keys.rs:25`, 463 | default | default (section 2, D4) |
| `admin.policies.reload`, `admin.agents.reload` (unprefixed) | `routes/admin.rs:2116`, 2783 | default | default |
| `admin.audit.prune` (manual and automatic) | `routes/retention.rs:236`, `auto_prune.rs:716` | default | default |
| `admin.lease.revoke`, `admin.budget.refund`, `admin.root_token` | `routes/mod.rs:536`, `routes/admin.rs:759`, `routes/dev_root.rs:200` | the path's tenant | unchanged |
| `admin.audit.single_writer.acknowledge` | `crates/attenuo-audit/src/sqlite/latch_marker.rs:61` | the latched chain (part one) | unchanged |

The takeover's own reloads write no record of their own: the promotion record lists them in `reloads` (`cluster_status.rs:928` to 943).

### 1.2 Format gates

- **Postgres.** `audit_meta` holds `entry_hash` and `min_reader_version` from schema 1 (`postgres/migrations.rs:251` to 257). A build reads records up to `READER_VERSION = 1` (`postgres/log.rs:65`) and refuses a schema whose `min_reader_version` is higher (`postgres/log.rs:354` to 360), at open and again at a takeover (`postgres/nodes.rs:393`). `attenuo store activate-format` raises it (`postgres/migrations.rs:912`). The schema gate is `compatible_from` (`postgres/migrations.rs:17` to 21, `runs_on` at 867).
- **SQLite.** Only `PRAGMA user_version` (`sqlite/migrations.rs:51`, refusal at 306) and `audit_meta.entry_hash` (`sqlite/migrations.rs:973`). There is no `min_reader_version` on SQLite. So today nothing but a schema number can make an older SQLite binary refuse a file.
- **Old readers.** `entry_from_row` refuses a row that does not decode and encode to the same bytes (ADR-0037, "Old binaries cannot read new record formats"), so a record member an older build does not know is refused by it, not dropped.

### 1.3 The tenant chain tables

- `chain_meta` accepts any tenant name but `default`, and only `genesis_version = 2`, `v2_from_seq = 1` (`sqlite/tenant_chain.rs:51` to 58; `postgres/tenant_chains.sql:22` to 27). The name `platform` passes both checks.
- The SQLite guard wants each row to be the next seq of its tenant, to link to the genesis at seq 1, and to name its tenant in `record_json` (`sqlite/tenant_chain.rs:118` to 132). The Postgres head starts at seq 0 at `tenant_genesis(tenant)` and needs a version 2 `chain_meta` row (`postgres/tenant_chains.sql:130` to 151).
- A v1 checkpoint is refused for a tenant chain (`CheckpointKeys::verify_in`, `crates/attenuo-audit/src/checkpoint.rs:644`).
- `TenantId::parse` refuses `platform` (`crates/attenuo-core/src/tenant.rs:15` to 19, 72); `TenantId::default_tenant()` is the only constructor of a reserved name (`tenant.rs:60`). A record's `tenant` member is a plain `Option<String>` (`crates/attenuo-core/src/decision.rs:254`).

### 1.4 `store import` and tenant chains

`attenuo store import` copies a stopped server's SQLite file into an empty Postgres schema in one transaction, turning only the anchors' insert trigger off (`postgres/import.rs:1` to 60). A source file with any row in `chain_meta`, `tenant_audit`, `tenant_checkpoints`, `tenant_audit_anchors` or `tenant_export_cursors` is refused with `tenant_chains` (`postgres/import.rs:489` to 500, `sqlite/import_source.rs:418` to 433). `audit_meta` keys the import does not know are refused (`sqlite/import_source.rs:435` to 438).

### 1.5 What part one adds (branch `feat/tenancy-start-owed`)

- The start reads the tenants, the guard and each tenant's first keys before the stores open (`TenancyAtStart::prepare`, `state.rs:1557` on that branch) and installs each tenant's chain keys after the store requires own keys and before the signer and the full rollback check (`install_on`, `state.rs:1609`).
- `FullCheck::new` gets every loaded tenant, and a takeover follows the registry in force (`rollback.rs:235`, 257). A keyless chain passes unjudged (`rollback.rs:473`); a tenant whose sink checkpoint does not verify is held (`take_held`, `rollback.rs:264`; `judge_tenant`, 412).
- A `kid` two tenants claim goes to its one signer, with no history (`tenancy/keys.rs:671`, 727). `key_reload::platform_kids` (`tenancy/key_reload.rs:104`) is the platform's side of every contest.
- A held tenant runs no notifier, export, lane or admin route (`tenancy/workers.rs:338`).
- The single-writer latch on a tenant's chain is acknowledged in that chain.
- `[tenancy] enabled = true` is still refused (`state.rs:400` to 412 on that branch; `TenancySection::refuse_at_start`, `config/tenancy.rs:379` on main). Two test seams run the real start with only that refusal skipped.

### 1.6 Plan and code that disagree

- **Postgres pending records of a tenant other than the default are built.** Part one's notes and the plan's "still owed" lists say they need a schema change. Part 5c built them in schema 15: `audit_pending` has a `tenant` column under row-level security, the drain runs per tenant (`postgres/pending.rs:70` to 90, `postgres/migrations.rs:756`), and the plan's own 5c notes say so (`multi-tenancy-plan.md`, PR 5, "As built (5c)", "Pending records"). Nothing is owed but one conformance case for the `platform` chain (section 3.3). No schema number is spent on it.
- **Key ceilings are Postgres only.** `audit_key_ceilings` exists in the Postgres schema only (`postgres/migrations.rs:321`); SQLite has one node and no ceilings. "Key ceilings per chain, a schema change on both stores" is a Postgres change and a SQLite step that only moves `user_version`.
- **The `tenant_unknown` entry of `ERROR_CODES`** names "the default chain's keys reload and prune" among the platform routes (`crates/attenuo-core/src/error_codes.rs:345`). Part two changes that (D4, D5).

## 2. Decisions where ADR-0039 is silent or the code differs

Each is taken here; the ones only the owner can take are in section 7, with a recommendation, and the design follows the recommendation.

- **D1. The platform chain is a chain of the tenant tables named `platform`.** ADR-0039 section 6 point 1 names a platform chain but no storage. The tenant tables already accept the name (1.3), and `platform` can never be a tenant (`TenantId::parse` refuses it). So the platform chain gets every per-chain piece built in PR 5 and PR 12 (triggers, guards, signer round, bound, prune, anchors, sink lane, rollback reference, export cursors, pending records, latch) without a new table set. A new constructor `TenantId::platform()` is the only way to name it; no request path can produce it.
- **D2. The platform chain has its own key, not the `[issuer]` key (owner question Q1).** ADR-0039 section 6 point 5 says the platform chain is signed with the `[issuer]` key. Since PR 7 the store refuses one key on two chains (`AuditChainsIn::chain_check_kids`, plan PR 7 "No key serves two chains"), and part two gives the default chain's keys reload back to the default tenant's operators (D4), so the `[issuer]` key becomes the default tenant's. The platform key sits where tenants' keys sit, under the reserved name: `<keys_directory>/platform/signing.pem` and `previous/*.pem`, or the Vault Transit key `<key_prefix>platform`, pinned in `[tenancy.vault.platform]` (`key_version`, `expected_kids`). It is made at the first load when missing, as a tenant's is. It joins `platform_kids`, so the contest of part one gives it to the platform.
- **D3. `enable-tenancy` is an offline command plus a step of the next start.** ADR-0039 section 7 says the command "starts the platform chain and appends a `tenancy.enable` record". The command cannot sign (the keys may be in Vault and it reads no server config) and, on Postgres, cannot append under the leader fence. So the command writes a marker and raises the record format gate in one transaction; the first server of this build that leads appends the two records, signs and ships them (section 3.4). The gate is raised by the command, so an older binary refuses the store from the command's commit on, as the ADR wants.
- **D4. The default tenant's keys reload stays in the default chain and goes back to its operators.** ADR-0039 section 10 item 4 lists "key" events among platform records. With D2 the `[issuer]` key signs the default tenant's tokens and the default chain only, so its reload is the default tenant's (in the default chain, `ScopeKind::Tenant`). The platform chain's key has its own reload, `POST /admin/platform/keys/reload`, recorded in the platform chain. The drop flags (`allow_drop_current`, `allow_drop_audit_key`) follow the caller: a platform credential keeps the break-glass rule of today (applied without its record); a `tenant = "default"` operator gets the tenant rule of PR 10 (applied only with its record).
- **D5. The default chain's prune goes back to the default tenant, history included (owner question Q5).** The records written before `enable-tenancy` (TLS and operators reloads, takeovers of the single-tenant deployment) were that deployment's, and the default tenant is that deployment. `POST /admin/audit/prune` becomes `ScopeKind::Tenant`. The automatic prune of the default chain keeps following `[audit.retention]`.
- **D6. The `tenancy.enable` binding goes both ways.** The ADR has the default chain's record name "the platform chain's genesis", which is a constant (`genesis_v2("platform")`, `crates/attenuo-audit/src/chain.rs:37`). Here the platform chain's first record names the default chain's head, and the default chain's `tenancy.enable` record names the hash of that first record, so neither chain can be swapped for another made later.
- **D7. Record format version 2 adds two optional members.** The ADR says the format changes but not how. `tenancy` (the two enable records only) and `access` (`platform.access` records only) are new optional members of `DecisionRecord`, left out when empty, so every other record keeps its bytes. They need `READER_VERSION = 2`, and `enable-tenancy` raises `min_reader_version` to 2. This is how the reason and the end of a platform access reach the tenant (plan PR 10, "Deviations": owed to PR 13).
- **D8. A store enabled for tenancy needs `[tenancy] enabled = true`, and the reverse (owner question Q3).** The ADR is silent. Without the section the server has no place for the platform key (D2) and would have to write platform records back into the default chain. So "tenancy on" means both, and each half alone refuses the start (section 4.10). To stop serving tenants on an enabled store, disable each tenant.
- **D9. Top-level `[[audit.export]]` keeps streaming the default chain.** ADR-0039 section 6 point 12 says "platform export entries stream the platform chain", but the top-level sections are also the default tenant's config (section 1, "The default tenant"), and changing what an existing sink streams would change it silently. A sink opts in with `chain = "platform"`.
- **D10. The platform chain follows the top-level `[audit.retention]`.** The ADR is silent. One retention for the default chain and the platform chain, both the platform operator's file. Tenants' own retention stays refused (`tenancy/spec.rs:469`) and is not in this design.
- **D11. `tenant import` moves history, not live state (owner question Q2).** ADR-0039 section 7 says the import copies "leases, approvals, counters, windows and outbox" and that the source's tokens "keep verifying". A token's `iss` becomes `<public_url>/t/<tenant>`, so no token of the source verifies at the tenant whatever key it holds; only the source's checkpoints and anchors keep verifying. Per-user windows and the span index are HMACs under the source store's own `budget_meta` keys (`sqlite/schema.rs:167` to 200), which the target cannot reproduce: copied, they would never match again, and the span index is what carries output labels (a fail-open). So the source must hold no live lease and no pending approval; windows, spans, replay markers and sessions are not copied (section 4.2).
- **D12. Imported chains need a base seq.** ADR-0039 section 6 point 15 gives `chain_meta (tenant, genesis_version, v2_from_seq)`. A pruned source starts above an anchor, so a third column `base_seq` says where its first row is (section 4.1).
- **D13. A removed tenant's name is kept in a table.** The ADR (section 12) and PR 12 ask for a guard against reusing a name "whose rows remain". At a restart every tenant is new to the process, so the guard needs to remember which names were served: the table `tenant_names` (section 4.4). Reuse needs `[tenancy] reuse_names`.
- **D14. A tenant's readiness is an admin read.** The plan owes "per-tenant `/readyz`". `/readyz` needs no credential; a public probe per tenant would let tenant A watch B's notifier fail. So it is `GET /t/{tenant}/admin/readyz` (viewer), plus a `ready` member per tenant in `GET /admin/tenants`. One tenant's failing receiver never makes the node unready.
- **D15. The egress check below TLS is made at resolve time with the port.** The plan says it "would need a connector of our own". A client bound to one origin can drop an own listener's address before any connection is opened (section 4.6), which keeps reqwest's TLS stack.

## 3. Part two: enabling tenancy (13b)

### 3.1 States of a store

| State | How it is known | Who writes it |
|---|---|---|
| not enabled | no `tenancy` key in `audit_meta` | (nothing) |
| pending | `audit_meta.tenancy` holds the marker, and the default chain has no record with the marker's `default_record_id` | `attenuo store enable-tenancy` |
| enabled | the marker, and both records of section 3.4 in their chains (looked up by record id) | the first leader of this build after the command |

"Done" is read from the chains, never from a flag the server sets, so a crash between any two steps is read back the same way. The store API gets `AuditLog::tenancy_state() -> Result<TenancyState, AuditError>` on every store (memory: always not enabled), with a conformance case.

### 3.2 Record format version 2 and the gates (schema 18)

- **Members.** `DecisionRecord` gains `tenancy: Option<TenancyInfo>` and `access: Option<AccessInfo>`, both `skip_serializing_if = "Option::is_none"`:

  ```json
  "tenancy": {"step": "platform_start", "platform_genesis": "<64 hex>", "platform_kid": "<kid>",
              "default_head_seq": 41230, "default_head_hash": "<64 hex>", "marker": "<64 hex>"}
  "tenancy": {"step": "default_mark", "platform_genesis": "<64 hex>", "platform_kid": "<kid>",
              "platform_first_hash": "<64 hex>", "marker": "<64 hex>"}
  "access":  {"tenant": "acme", "reason": "<1 to 500 characters>", "expires_at": "<RFC 3339>",
              "tenant_record_id": "<uuid>", "platform_record_id": "<uuid>"}
  ```

  `marker` is the SHA-256 of the marker's JSON as the command wrote it. `access.reason` keeps the rules of PR 10 (`access::INVISIBLE`).
- **`READER_VERSION = 2`** on both stores. Version 2 means "reads the members `tenancy` and `access`". The chain engine refuses to append a record that carries either member while the store's `min_reader_version` is 1 (`AuditError::FormatGate`, a 500 at the server), so no store can hold a v2 record that an older build would read.
- **SQLite gate.** Migration 18 inserts `('min_reader_version', '1')` into `audit_meta`, and every open (server, `audit` commands, `store import`'s source, backup, compact) refuses a file whose value is above `READER_VERSION`, next to `check_entry_hash` (`sqlite/migrations.rs:973`). A build of schema 17 or less refuses the file anyway (`user_version` 18). This is the gate ADR-0039 section 10 item 1 relies on; SQLite did not have it.
- **Postgres.** Migration 18 is a version step with no DDL for the gate (the key exists since schema 1), `compatible_from = 18`.
- **`tenant_names`** (both stores, schema 18; used by 13c-4, created here so that 13c needs one schema number less): `tenant TEXT PRIMARY KEY` (the tenant name rule, not `default`, not `platform`), `state TEXT NOT NULL CHECK (state IN ('served', 'removed'))`, `changed_at` (text on SQLite, `timestamptz` on Postgres), `record_id TEXT NULL`. No delete, no truncate (guards on SQLite, `audit_refuse` triggers on Postgres). Postgres: no row-level security (a platform table, like `cluster_nodes`); the runtime role gets `SELECT, INSERT, UPDATE (state, changed_at, record_id)`.
- **`store import` (ADR-0037)** learns the SQLite `min_reader_version` key: the source's value must be at most this build's, and the target's is set to the source's. A source with a `tenancy` marker is refused with the new code `tenancy_enabled` until 13c-3.

### 3.3 The platform chain

- **Name and handle.** `TenantId::platform()` and `ChainRef::Tenant(TenantId::platform())`. `AppState::platform_records()` returns the platform chain's `TenantScoped` handle when the store is enabled and `None` otherwise. The module test of PR 2 that keeps handlers off unscoped stores gets a twin: no module but the platform writers (section 3.5) and the platform routes (3.8) names `platform_records`.
- **Genesis and records.** Genesis v2 of `platform`, version 2 checkpoints and anchors naming `platform`, records with `"tenant": "platform"`: exactly a tenant chain.
- **Key.** D2. Read in `TenancyAtStart::prepare` with the tenants' keys, installed by `install_on` with `chain_set_signer` and `chain_apply_trust` before the signer and the full check, and re-read at a takeover with the tenants' keys (the same 5 s and 20 s bounds). A key that cannot be read refuses the start (`platform_key_unavailable`); at a takeover the chain is left keyless (it stops at its bound, platform writes refused with `admin_action_not_audited` past it) and the takeover goes on, with `/readyz` showing `checks.platform_chain = "nokey"`, because refusing the takeover would leave the cluster without a leader.
- **Rollback.** The platform chain is always in the list `FullCheck` judges once the store is pending or enabled, with the default chain's rules, not a tenant's: a chain behind its reference, or a sink checkpoint that does not verify under the platform key, refuses the start or the takeover (it is never "held"). A store that is not enabled whose sink holds a platform checkpoint is a rollback too (a database restored to before the enable; the default chain's own reference usually catches it first, since the `tenancy.enable` record is in it).
- **Sink lane.** `<prefix>platform/`, file sink `<dir>/platform/`, webhook header `x-attenuo-tenant: platform`, reference `reference_url?tenant=platform`. `workers::reconcile` retires the lanes of tenants no longer served (`tenancy/workers.rs:463`, `sink.rs:1860`): the platform lane is never retired.
- **Writer and signer.** The SQLite writer's round and the signer's round serve it as one more chain. The per-tenant audit queue cap of PR 11 does not apply to it (it is not a tenant); it counts in the store-wide queue.
- **Pending records (Postgres).** Change units of the platform chain leave pending rows with `tenant = 'platform'`; the conformance case `pending_records_reach_the_platform_chain_only` pins that the drain serves it.
- **Latch (SQLite).** Part one's acknowledgement covers any tenant chain, `platform` included; `attenuo audit single-writer` prints `chain: platform`.

### 3.4 `attenuo store enable-tenancy`

**Command.**

```
attenuo store enable-tenancy (--db PATH | --url URL [Postgres options])
    --operator NAME [--dry-run] [--json]
```

`--db` is the server's `[audit] sqlite_path`; the Postgres options are `PostgresArgs` (`crates/attenuo-cli/src/cli.rs:304`), logged in as the schema owner. `--operator` is 1 to 64 characters of `a-z 0-9 . _ -`; the records name `urn:attenuo:cli:<operator>` as their subject. Until 13c-8 the command answers `refused: not_available` (exit 2) on every store: the library function is tested directly (rule 2 of the plan: nothing half built is reachable).

**Checks, in order, before anything is written** (each refusal: exit 2, code, nothing written):

| Code | Refused when |
|---|---|
| `in_use` | SQLite: the single-writer fence is held (a server runs). Postgres: `cluster_lease.lease_until` is in the future by the database's clock, or the migration advisory lock is held |
| `schema_not_current` | the schema is not this build's version (SQLite: the command opens the file as the server does, which migrates it; Postgres: run `store migrate`) |
| `import_pending` | Postgres: `import_from_sqlite` is `pending` |
| `latched` | a single-writer marker is not acknowledged |
| `tenant_rows` | `chain_meta` holds a row (no store has tenant chains before it is enabled) |
| `chain_broken` | the default chain does not verify by hash from its newest anchor or genesis (no keys needed; a signed verify is the server's) |

A store already pending or enabled is not a refusal: the command prints the state and exits 0.

**One transaction** (SQLite `BEGIN IMMEDIATE`; Postgres one transaction under the advisory lock):

1. `audit_meta.tenancy` = the marker: `{"version": 1, "platform_record_id": "<uuid>", "default_record_id": "<uuid>", "operator": "...", "at": "<RFC 3339>", "reader_before": 1}`. The two ids are minted here, so the server's step can find its own records.
2. `audit_meta.min_reader_version` = 2.

`--dry-run` makes every check and rolls back. Exit codes: 0 done (or already pending or enabled, or dry run passed), 2 refused, 4 commit not confirmed (Postgres: run it again; it reads the marker), 1 any other error.

**The server's step** (`complete_enable`), run once the store is open, own keys are required and installed (platform key included), the full rollback check passed, and the signer runs; before the drain timer, the checkpoint timer, any route and any other append. On Postgres only a leader runs it: at its start as first leader, or at a takeover right after the schema and record-format gates and before the DPoP fence and the reloads, so that the promotion record already goes to the platform chain. A standby with a pending store waits as a standby does.

1. If the platform chain has no record `platform_record_id`: append P1 to the platform chain (`tool = "tenancy.enable"`, kind `admin`, `allow`, reason `admin_action`, `tenancy.step = "platform_start"`, the default chain's head seq and hash as read now, the platform `kid`).
2. If the default chain has no record `default_record_id`: append E to the default chain (`tenancy.step = "default_mark"`, `platform_first_hash` = P1's entry hash read back).
3. Ask for a checkpoint of both heads (`checkpoint_if_new`, `chain_checkpoint_if_new`) so the sink gets a reference of each soon.

Both appends go through the ordinary path (the bound, the wait for the signer, the outcome-unknown rule). An outcome-unknown append refuses the start (`tenancy_enable_unknown`); the next start looks the record up by id again.

**Crash table.**

| Crash after | State read back | What the next run does |
|---|---|---|
| nothing committed by the command | not enabled | the command again |
| the command's commit | pending, no P1, no E | the server's step writes P1 and E |
| P1 | pending, P1, no E | E only (P1 is found by id; E names it) |
| E | enabled | nothing |
| an append with unknown outcome | either | the start refuses; the next one looks the ids up |

A second run of the command at any point prints the state and changes nothing. Two servers on one SQLite file cannot run (the fence); on Postgres the step is fenced to the leader's term, and a lost term mid-step leaves one of the rows above.

**Verify.** `attenuo audit verify` (default chain) and `--platform` (new flag, the platform chain's export) check that E's `platform_first_hash` is P1's entry hash and that P1's `default_head_seq` is below E's seq; `GET /admin/platform/audit/verify` and `GET /admin/audit/verify` report the pair.

**Metrics.** `tenancy_store_state` (gauge: 0 not enabled, 1 pending, 2 enabled).

### 3.5 Platform records off the default chain

- **One choice point.** `routes::audit_platform(state, ...)` and `cluster_status::record_platform_reload(...)` append to `platform_records()` when the store is enabled and to the default tenant's handle otherwise, so with tenancy off every byte of every record is as today. Every row of table 1.1 marked "platform" calls them instead of naming `default_tenant()`. A source test lists the platform tools and fails when one of them is appended through a tenant's handle.
- **Postgres change units.** `ClusterStore::begin_change_in(&TenantId)` opens a change unit of that chain (`RecordedChangesIn::begin_change`, `postgres/recorded.rs:61`) that also writes `cluster_in_force` and `audit_key_ceilings` rows, in one transaction, as `begin_change` does for the default chain. `cluster_in_force` and `audit_key_ceilings` have no row-level security, so the platform scope is not needed for them. The reload helpers take the chain: the platform chain for operators, TLS, tenants and guard reloads and the promotion; the default chain for the default tenant's keys, policies and agents reloads.
- **The promotion.** The promotion record, its digests in force and the held reload list commit in one change unit of the platform chain. The default chain gets no record of a takeover from then on (ADR-0039 section 10 item 4); a tenant chain never had one. Slack (`chain_engine.rs:88` to 100) applies per chain, so a promotion without drift may still use it on the platform chain.
- **Console records** (`console_oidc/mod.rs:911`, 930) go to the platform chain: a console sign-in is the platform's (its tenant roles are worked out per request).
- **`platform.access`.** The tenant's record first (as today), then the platform chain's (no longer the default's), both with the `access` member and the same two ids; for the tenant `default` that is now two records in two chains. The grant's end is the `expires_at` the records carry, never a time taken later, so the grant never outlives what the tenant was told. The follow-up `deny`s carry the member too.
- **Crash and concurrency.** Unchanged from today per writer: on Postgres each change unit commits its record with what it changes; on SQLite the record goes first and the swap after. A tenants reload and a guard reload now contend on the platform chain's head, not the default's, so a busy default tenant no longer delays them.

### 3.6 The default tenant's prune and keys reload

- `ROUTE_ROLES` (`operators.rs:1088`): `POST /admin/audit/prune` becomes `ScopeKind::Tenant` (`operators.rs:1279`); `POST /admin/keys/reload` becomes `ScopeKind::Tenant` (`operators.rs:1219`), and `ScopeKind::PlatformUnprefixed` (`operators.rs:119`) is removed. Since tenancy on now implies an enabled store (D8), the table can say this without a condition.
- The unprefixed keys reload refuses a key that is the platform chain's (`422 tenant_key_shared`, audited as a `deny`), as it refuses a tenant's.
- The drop flags follow D4. The test `a_default_tenant_operator_reaches_the_default_tenant_but_not_the_platforms_material` is replaced by `a_default_tenant_operator_prunes_and_reloads_its_own_chain` and `a_default_tenant_drop_flag_needs_its_record_but_the_platforms_does_not`.
- The `tenant_unknown` text of `ERROR_CODES` loses "the default chain's keys reload and prune included" and gains the platform chain's routes.
- The tenant-mounted list (`tenancy/admin_routes.rs`) still leaves out the retention routes for other tenants (their retention is refused, D10).

### 3.7 A platform access, as the tenant sees it

The tenant reads its own `platform.access` records through its audit routes (`GET /t/{tenant}/admin/audit?tool=platform.access`), with who, when, the reason and the end, and its export sinks ship them. The console's tenant audit page (13b-5) marks them and shows the reason as text. The reason is visible to the tenant, to the platform chain's readers and to the platform's sinks; the docs tell platform admins so.

### 3.8 Platform routes

Mounted only with tenancy on, on the admin listener and the console listener, never under `/t/{tenant}/`, never on the forwarding listener. Every route is `ScopeKind::Platform`; a credential whose scope does not cover it gets the unknown tenant's whole answer, as every out-of-scope route does (PR 10). Reads are served where the default chain's reads are; writes are leader-only.

| Route | Role | Twin of |
|---|---|---|
| `GET /admin/platform/audit` | viewer | `GET /admin/audit` |
| `GET /admin/platform/audit/verify` | viewer | `GET /admin/audit/verify` |
| `GET /admin/platform/audit/entries/{seq}` | viewer | `GET /admin/audit/entries/{seq}` |
| `GET /admin/platform/audit/records/{id}` | viewer | `GET /admin/audit/records/{id}` |
| `GET /admin/platform/audit/checkpoints` | viewer | `GET /admin/audit/checkpoints` |
| `GET /admin/platform/audit/checkpoint` | viewer | `GET /admin/audit/checkpoint` |
| `GET /admin/platform/audit/export` | viewer | `GET /admin/audit/export` |
| `GET /admin/platform/audit/keys` | viewer | the platform chain's public keys as a JWK Set (what `audit verify --platform` needs) |
| `GET /admin/platform/audit/prune/plan` | admin | `GET /admin/audit/prune/plan` |
| `POST /admin/platform/audit/prune` | admin | `POST /admin/audit/prune` |
| `GET /admin/platform/audit/anchors` | admin | `GET /admin/audit/anchors` |
| `POST /admin/platform/keys/reload` | admin | `POST /t/{tenant}/admin/keys/reload` (record first, drop flags only with the record) |

The audit read handlers are changed once to take a chain view (the audit handle, the chain's keys, the chain name) instead of `TenantCtx`; the default and tenant routes pass the tenant's view, the platform routes the platform's. No new error code: each route answers what its twin answers.

**Export.** `[[audit.export]]` gains `chain = "default" | "platform"` (default `default`, left out of the section's digest when it is the default, so an existing file's digest does not change). A `platform` sink keeps its cursor in `tenant_export_cursors` under `platform`, runs as background work like a tenant's sink, and reports its metric samples with `tenant="platform"`. A `platform` sink on a store that is not enabled refuses the start (`audit_export_chain_needs_tenancy`).

**Automatic prune.** `auto_prune` takes a chain view and runs for the default chain and the platform chain, each with its own plan, checks and anchor, one after the other in a run.

### 3.9 The console's Platform records view

The placeholder paragraph of the Platform page on branch `feat/console-tenant-views` (`crates/attenuo-server/ui/view-platform.js:41` to 44 there) becomes a view of the platform chain: the newest records with a filter by tool (tenants and guard reloads, accesses, takeovers, operators and TLS reloads, console sign-ins), a verify button, the newest checkpoint and its delivery, and for an access the tenant, reason and end. It calls `/admin/platform/audit*` with the platform flag of `api.js`, needs the platform's viewer role, and sends no request at all without it. Reasons and display names are put in the page as text.

### 3.10 HA

- **Fence.** The platform chain's head is a row of `tenant_audit_heads` with its epoch; the chain trigger and `cluster_epoch_guard` already cover every tenant head, so a deposed leader cannot append to it.
- **Takeover reads.** The full check judges the platform chain (3.3); the platform key is re-read with the tenants' keys; a pending store is completed before the promotion (3.4); the promotion goes to the platform chain (3.5); the platform chain's lane gets what it is owed at the new term (PR 12 lanes).
- **Standbys** do not complete, write or prune anything of the platform chain.

### 3.11 Security rules, negative tests and mutations

Rules:

1. No request path yields the platform chain: `TenantId::parse("platform")` fails, `TenantId::platform()` is named by the platform writers and routes only (module test).
2. The platform chain is signed by its own key only; the store refuses that key on any other chain and any other chain's key on it (`chain_check_kids`).
3. After `enable`, no platform record is appended to the default chain.
4. A tenant's credential never reaches a platform route; a platform route is never mounted under a tenant's prefix.
5. A v2 member is never written below `min_reader_version` 2.
6. The tenant is told the reason and end of every access in its own chain, before the grant.

Cross-tenant negative tests (two tenants with the same agent id, subject, IdP issuer and upstream name, as plan section 2 asks):

- `a_tenants_reads_never_yield_a_platform_row` (conformance, every store; `platform` as the other chain, its rows copied from A's with ids kept).
- `a_tenant_key_reload_cannot_take_the_platform_key` and `the_platform_key_reload_cannot_take_a_tenants_key`.
- `a_tenants_operator_gets_the_unknown_answer_on_every_platform_route` (A's viewer, operator and admin, the default tenant's admin; status, headers and body equal to an unknown tenant's).
- `an_access_to_a_is_in_a_and_the_platform_chain_only` (never in B, never in the default chain).
- `the_platform_lane_survives_every_tenants_reload` (A and B removed, the lane stays).
- Postgres as the superuser: `platform_reads_past_row_security_yield_platform_rows_only`.

Mutations (plan section 2 numbers):

| Mutation | Test that fails |
|---|---|
| 1: drop `tenant = $1` from a platform read (Postgres, superuser) | `platform_reads_past_row_security_yield_platform_rows_only` |
| 2: a platform writer passes the default tenant | `every_platform_tool_lands_in_the_platform_chain_once_enabled` |
| 5: the platform chain signed with the `[issuer]` key | `the_platform_chain_is_signed_by_its_own_key_only` |
| 5: the default tenant's reload written to the platform chain | `every_default_tool_lands_in_the_default_chain` |
| 6: `403` on a platform route for a tenant credential | `a_tenants_operator_gets_the_unknown_answer_on_every_platform_route` |
| the command does not raise the gate | `a_reader_of_version_1_refuses_an_enabled_store` |
| the chain engine's gate check removed | `a_v2_member_is_refused_below_reader_version_2` |
| the step skipped at a takeover | `a_takeover_completes_a_pending_enable_before_its_promotion` |
| E appended before P1, or E without `platform_first_hash` | `the_enable_records_name_each_other` |
| the platform lane retired by a reconcile | `the_platform_lane_survives_every_tenants_reload` |
| `platform` left out of the full check | `a_platform_chain_behind_its_reference_refuses_the_start_and_the_takeover` |
| the grant ends at its own `now + 1h` | `a_grant_never_outlives_the_end_its_records_name` |
| the `access` member left out of the tenant's record | `an_access_shows_its_reason_and_end_to_the_tenant` |
| the platform route classed `Tenant` | `every_mounted_admin_route_has_an_explicit_role` |

Other tests: `enable_on_a_pruned_log` (default chain starting at an anchor), `a_dry_run_writes_nothing` (SQLite file bytes; Postgres table digests), each crash row of 3.4 (a test hook between the steps, no sleeps), `a_start_with_tenancy_on_refuses_a_store_not_enabled`, `a_start_with_tenancy_off_refuses_an_enabled_store`, `enable_refuses_while_a_server_runs` (both stores).

### 3.12 Must not break (part two)

- The golden SQLite logs (`sqlite/golden_tests.rs`, `golden_edge_tests.rs`): byte for byte, read, verify and export; a golden file copied and enabled keeps its first N rows byte for byte and verifies.
- With `[tenancy]` absent: every record, its chain and its bytes as today (the choice point of 3.5 returns the default handle), every route and scope as today, `/readyz` as today.
- `store import` of ADR-0037 for a store not enabled: every existing test, unchanged.
- The default chain's checkpoint and anchor formats (v1), its genesis, its triggers.
- Part one's tests (keys contest, held tenants, latch on a tenant chain).

## 4. Part three: import, the owed items, and the config accepted (13c)

### 4.1 Imported chains in the tenant tables (schema 19)

**`chain_meta`** gains `base_seq` and loosens its checks, on both stores:

- `genesis_version IN (1, 2)`, `base_seq >= 0` (default 0), `v2_from_seq >= 1`;
- `(genesis_version = 2 AND v2_from_seq = 1 AND base_seq = 0) OR (genesis_version = 1 AND v2_from_seq > base_seq)`;
- SQLite `genesis_hash` is `GENESIS_HASH` (`crates/attenuo-audit/src/log.rs:11`) for version 1; Postgres `tenant_genesis(tenant)` returns it for a version 1 row.

**Guards and triggers** (SQLite `TENANT_CHAIN_SCHEMA` rewritten by the migration; Postgres `tenant_chains.sql` and `tenant_prune.sql` functions replaced):

- The first row of a chain is `base_seq + 1`. It links to the genesis when `base_seq = 0`, and otherwise to the boundary hash of the chain's anchor at `through_seq = base_seq`.
- A row below `v2_from_seq` has no `tenant` member; a row at or above names its tenant.
- A checkpoint or anchor below `v2_from_seq` is version 1; at or above, version 2 of its tenant.
- A Postgres head of a version 1 chain starts at `(base_seq, boundary hash or GENESIS_HASH)`.
- A `chain_meta` row of version 1 may be inserted only by a member of the schema owner's role (Postgres: `pg_has_role(current_user, <owner>, 'MEMBER')` in the insert trigger). SQLite has no roles; there the server refuses at start a version 1 chain that has no import marker in `audit_meta` (`tenant_import_unrecorded`), and verify reports it.

**Verify.** `CheckpointKeys::verify_in` (`checkpoint.rs:644`) takes the chain's `chain_meta`: v1 below `v2_from_seq`, v2 from it. The entry hash is unchanged (`record_json` as stored). The rollback reference of an imported chain may be a v1 checkpoint below `v2_from_seq`.

**Why a v1 section is still bound to its tenant.** Its rows carry no tenant and its genesis is the global one, so two imported chains could swap their v1 sections in the tables. Their checkpoints cannot follow: they are signed by the source's key, which only that tenant holds (part one's contest refuses a `kid` on two chains, and the store refuses one key on two chains). From the first v2 checkpoint on, the signed payload names the tenant and its head hash covers the whole v1 section.

**Migration test.** `migration_19_loosens_chain_meta_and_rewrites_no_row` (both stores, `pg_relation_filenode` on Postgres), and every existing tenant chain test passes unchanged.

### 4.2 `attenuo tenant import`

```
attenuo tenant import --from SOURCE.sqlite --as TENANT --jwks SOURCE-JWKS.json
    --config TARGET-attenuo.toml (--db TARGET.sqlite | --url URL [Postgres options])
    [--operator NAME] [--dry-run] [--json] [--batch-rows N]
```

The source is a stopped single-tenant server's SQLite file at this build's schema (open it once with this build first). A Postgres source is not in v1 (owner question Q4). The target is SQLite or Postgres, enabled for tenancy, all its servers stopped.

**Checks before anything is written** (exit 2, nothing written):

| Code | Refused when |
|---|---|
| `bad_name` | `TENANT` is not a tenant name (`TenantId::parse`; `default` and `platform` included) |
| `in_use` | source or target fence held; Postgres target with a live lease |
| `source_has_tenants` | the source has a row in a tenant table, or a `tenancy` marker |
| `latched` | the source has a single-writer marker |
| `live_leases` | the source holds a lease not revoked and not expired at the source's newest record (count printed) |
| `pending_approvals` | the source holds a pending approval |
| `source_unverified` | the source's chain does not verify with `--jwks` (hash chain, checkpoints, anchors), as `store import` |
| `target_not_enabled` | the target is not enabled for tenancy |
| `tenant_exists` | the target holds anything of `TENANT`: a `chain_meta` row, a row with that tenant in any tenant-keyed table, cursors, notices, pending records, or an import marker of another source |
| `tenant_name_retired` | `tenant_names` says `removed` for it |
| `keys_missing` | the key place `--config` gives `TENANT` (key files, or the Vault pin's `expected_kids`) lacks a `kid` that signed a retained checkpoint or anchor of the source (the `kid`s are listed) |
| `key_shared` | such a `kid` is the target's `[issuer]` key, the platform key or another tenant's |
| `uuid_collision` | an id of a copied table already exists in the target under any tenant (table and the first ten ids printed) |
| `event_id_collision` | an open notice's `event_id` exists in the target |

**What moves and what does not.**

| Source | Target | Moved? |
|---|---|---|
| `audit` rows above the newest anchor | `tenant_audit (TENANT, seq)`, rows as stored, same seqs | yes |
| `checkpoints`, `audit_anchors` | `tenant_checkpoints`, `tenant_audit_anchors` (v1) | yes; anchors with the anchor guard off for that insert only, and checked on again before the commit |
| (head) | `chain_meta (TENANT, 1, v2_from_seq = head + 1, base_seq = newest anchor's through_seq or 0)`; Postgres `tenant_audit_heads` at the source's head | made |
| leases, bindings, subjects, resources, `cnf`, hop limits, run labels | same tables, `tenant = TENANT` | yes (history: none is live) |
| approvals | `approvals`, `tenant = TENANT` | yes (none pending) |
| budget counters and charges | same, `tenant = TENANT` | yes (history; their value hashes are under the source's `value_key`, which only dead leases used) |
| `audit_export_cursors` | `tenant_export_cursors (TENANT, name)` | yes: same seqs, so the tenant's sinks of the same name go on where they were |
| open `notice_outbox` rows | `notice_outbox`, `tenant = TENANT` | yes (delivered rows are not) |
| `user_windows`, `user_window_charges`, `run_spans`, `run_span_counts` | | no: HMACs under the source's `budget_meta` keys (D11) |
| `used_credentials` | | no: they name the source's audience, which no request to the tenant carries, and expire in minutes |
| `lease_sessions` | | no: MCP sessions of tokens that no longer verify |
| `console_logins`, `console_sessions`, `budget_meta`, `dpop_max_iat`, cluster tables | | no: the target's own |

**One transaction.** The copy, then in the same transaction: each copied table's digest read back (without the `tenant` column) equals the source's; the signed verify of `TENANT`'s chain read back gives the source's head, entries, checkpoints and anchors; every trigger is enabled; the source did not change. Then `audit_meta` gets `tenant_import:<TENANT>` = `{"state": "done", "source_head": ..., "source_digest": ..., "operator": ..., "at": ...}` and the transaction commits. `--dry-run` rolls back there. Exit codes: 0 done (or the same source already imported, found by its marker and digest), 2 refused, 3 failed after it began writing (rolled back, nothing kept), 4 commit not confirmed (Postgres: run it again; the marker answers), 1 other error.

**Crash.** One transaction, so a crash keeps all or nothing; a commit whose answer was lost is read from the marker.

**After the import.** The operator adds `<directory>/<TENANT>/tenant.toml` (the source's agents, PEPs, IdPs, upstreams, policies, notifiers and sinks, rewritten as a tenant file) and puts the source's key under the tenant's key place, as its signing key or a retired one. At the next tenants reload or start, the chain is judged under those keys (part one), and its next record is seq `v2_from_seq`, with the tenant member and v2 checkpoints. Agents get new tokens from `/t/<TENANT>/token`. The CLI prints these steps after a dry run.

**Tests.** Import of a pruned SQLite source into SQLite and into Postgres verifies under the source key (`a_pruned_single_tenant_store_becomes_a_tenant_and_verifies_under_its_key`); `a_uuid_collision_is_refused_and_nothing_is_written`; `a_dry_run_writes_nothing`; `a_source_with_a_live_lease_is_refused`; `the_tenants_next_record_is_v2_and_its_checkpoint_covers_the_import`; `an_imported_chain_needs_the_tenants_key_to_be_served`. Cross-tenant: after importing A, `a_tenants_reads_never_yield_another_chains_row` with an imported A and a native B holding the same records (ids kept); `swapping_two_imported_v1_sections_fails_verify` (written past the guards); `an_import_never_writes_a_row_of_another_tenant` (row counts of B and the default before and after).

**Mutations.** Standard 1 (the existence check without its tenant filter: `tenant_exists` misses rows, `an_import_into_a_used_name_is_refused` fails); standard 2 (rows copied with `tenant = 'default'`: the cross-tenant counts test fails); standard 5 (v1 checkpoints verified under the platform's or the `[issuer]` key: `an_imported_chain_needs_the_tenants_key_to_be_served` fails); the anchor guard left off after the insert (`every_trigger_is_on_after_an_import`); `user_windows` copied (`windows_and_spans_are_not_moved`); the chain trigger's "no tenant below `v2_from_seq`" dropped (`a_v1_row_above_v2_from_seq_is_refused`).

### 4.3 `store import` of tenant chains

`attenuo store import` gains `--jwks-dir DIR`: one JWK Set per chain other than the default, named `<tenant>.json` and `platform.json`. It copies `chain_meta`, `tenant_audit`, `tenant_checkpoints`, `tenant_audit_anchors` (each tenant's anchor guard off for that insert only, as the default chain's), `tenant_export_cursors`, `tenant_names`, the `tenancy` marker, the `tenant_import:*` markers and `min_reader_version`; builds `tenant_audit_heads` at each chain's head; verifies each chain under its own JWK Set in the same transaction. The `tenant_chains` refusal (`sqlite/import_source.rs:418`) and the `tenancy_enabled` refusal of 3.2 go; a chain without its JWK Set is refused with `keys_missing`. Everything else is ADR-0037's import, unchanged. Tests: an enabled SQLite store with two tenants, one imported (v1), and the platform chain, moved to Postgres, verifying chain by chain; mutation "a tenant chain verified under the default keys" fails `store_import_verifies_each_chain_under_its_own_keys`.

### 4.4 The name-reuse guard

- **Rule.** At a start and at each tenants reload (the leader on Postgres; any start on SQLite), with D the set of tenant directories found (enabled, disabled and unreadable ones; a directory that is gone is not in D):
  - a name in D with no row: insert `served`;
  - a name in D whose row is `removed`: the tenant is refused (`tenant_name_retired`, in its `last_error`, the others load), unless `[tenancy] reuse_names` lists it, which sets it `served` and writes `tenant.name_reused` with the counts of what it takes over (open notices, active cursors, chain head, live leases);
  - a `served` row not in D: set `removed`, with `tenant.removed`.
- **Records.** In the platform chain. On Postgres the rows change in the reload's change unit (3.5), so the record and the rows commit together. On SQLite the rows change after the record; a crash between is put right by the next start, which works the state out again from D.
- **Hygiene.** A start warns when `reuse_names` lists a name that is not `removed`, so the list does not stay a standing bypass. `tenant_name_reuse_refused_total` counts refusals.
- **Concurrency.** Taken under the tenants reload's lock; standbys only read the table.
- **Tests.** `a_removed_tenants_name_is_refused_after_a_restart`, `reuse_names_takes_the_old_rows_over_and_records_it`, `a_disabled_tenant_is_not_removed`, `an_unreadable_tenant_directory_is_not_removed`. Mutation: the start does not read the table (only the reload does): `a_removed_tenants_name_is_refused_after_a_restart` fails.

### 4.5 A tenant's readiness

`GET /t/{tenant}/admin/readyz` (viewer, `ScopeKind::Tenant`) answers `200` or `503` with `{"status", "checks": {"keys", "chain", "approval_notifier", "lease_notifier", "export", "checkpoint_lane"}}`, each `ok`, `degraded`, `held`, `nokey` or `off`; no other tenant is named. `GET /admin/tenants` gains `ready` per tenant (platform admin). `/readyz` stays the platform's and the default tenant's (D14). Cross-tenant test: `a_tenants_readyz_is_unknown_to_another_tenants_operators`; mutation 3 (the tenant taken from the credential) fails it.

### 4.6 The egress check below TLS

Today an own listener is detected after the connection, and over `https://` after the whole handshake (`OwnListenerLayer`, `tenancy/egress.rs:637`; the test `over_tls_an_own_listener_may_see_a_handshake_but_never_a_request`, `tenancy/workers_tests.rs:1120`).

- **The change.** `Egress::apply_for(builder, origin)` binds a client to one origin (scheme, host, port). Its resolver drops every resolved address that is an own listener at that port, counting an unspecified bind as every local address (`OwnListeners`), before the client connects, so no TCP connection to an own listener is opened. `check_target` refuses a literal address and port that is an own listener, and refuses a URL whose origin is not the client's.
- **Clients per origin.** Every tenant client (JWKS, SPIFFE bundle, upstream, notifier, export) is built per origin; a JWKS location learnt from a discovery document gets a client of its own origin, cached by origin.
- **Second layer.** `OwnListenerLayer` stays.
- **Test.** The handshake test becomes `an_own_listener_sees_no_connection_from_a_tenant_client` (the listener counts accepted TCP connections, plain and TLS). Mutation: the resolver's own-listener filter removed fails it.
- **Metric.** `egress_own_listener_refused_total{stage="resolve"|"target"|"connect"}`.

### 4.7 Tenant keys in the cluster's digests

- **Digests.** `Digests` (`cluster_status.rs:82`) gains `tenant-keys:<name>` for each tenant and `platform-keys`:
  - with key files: the digest of the public keys and `kid`s that `keys_digest` (`cluster_status.rs:258`) makes, read from the files every report;
  - with Vault: the digest of the pin (`key_version`, `expected_kids`), which needs no Vault call;
  - `nokey` for a tenant without keys.
- **In force.** A tenant's keys reload records the digests in force with its record, in one change unit of the tenant's chain (`begin_change_in`); the platform keys reload does the same in the platform chain.
- **Takeover and drift.** `differing` compares them; a takeover refuses on a difference as for the sets, and `--accept-cluster-digests` covers them.
- **Metrics.** `cluster_takeover_digest_mismatches_total` and `cluster_digest_drift` (`metrics.rs:2051`, 2067; counters in `cluster.rs:220`, 223) gain the `set` values `guard`, `tenants`, `tenant_keys` and `platform_keys`, one sample each, no tenant label (bounded series).
- **Tests.** `a_standby_with_another_tenant_key_refuses_the_takeover`; `the_guard_and_tenants_drift_are_counted`.

### 4.8 Key ceilings per chain (schema 20)

- **Postgres.** `audit_key_ceilings` gets `chain TEXT NULL` (NULL is the default chain), and its key becomes a unique index on `(COALESCE(chain, ''), kid, signer_kid)`.
  - A row of a chain other than the default signs `["attenuo-key-ceiling-v2", chain, kid, public_key, ceiling]`; default rows keep their v1 bytes.
  - The guard checks a chain row's ceiling against that chain's rows.
  - `CheckpointTrust::without_ceilings` is replaced, for tenant and platform chains, by the chain's own ceilings.
  - A tenant's or the platform's keys reload with a drop flag records them in its change unit.
- **SQLite.** Step 20 only moves `user_version` (no ceilings there).
- **Not a precondition.** Until this lands a tenant keeps a retired key among its verifying keys (fail closed), as today. Turning tenancy on does not wait for it.

### 4.9 Postgres pending records of other tenants

Built in schema 15 (1.6). The only work: the `platform` conformance case of 3.3, and the stale "owed" lines of the plan removed.

### 4.10 Accepting `[tenancy] enabled = true` (13c-8)

`TenancySection::refuse_at_start` and the `accept_tenancy` flag go; the test seams stay as plain constructors; `store enable-tenancy` stops answering `not_available`. The start checks, in this order, each with its error (the message starts with the code):

| # | Check | Error |
|---|---|---|
| 1 | `[tenancy]` with `enabled = true` passes `check_enabled` (directory, `egress_allow`, one key location, caps, `[server] public_url`) | the existing messages naming the key |
| 2 | no `[[admin.operators]]` entry without `scope` or `tenant` | the existing refusal (PR 10) |
| 3 | the guard file loads (`guard_policies`) | the existing refusal (PR 9) |
| 4 | the store opens: schema, `entry_hash`, `min_reader_version` at most this build's | `SchemaTooNew` or the format refusal |
| 5 | the store is pending or enabled | `tenancy_store_not_enabled`: run `attenuo store enable-tenancy` with every server stopped |
| 6 | (tenancy absent or `enabled = false`) the store is not pending or enabled | `tenancy_required_by_store`: the store was enabled for tenancy; set `[tenancy] enabled = true` |
| 7 | the platform key reads and is the platform's alone | `platform_key_unavailable`, `platform_key_shared` |
| 8 | the full rollback check passes for the default and platform chains (tenants are held, not refused) | the existing rollback refusal, naming `platform` |
| 9 | each version 1 chain has its import marker | `tenant_import_unrecorded` |
| 10 | a `chain = "platform"` export only on an enabled store | `audit_export_chain_needs_tenancy` |
| 11 | the pending step completes (leader) | `tenancy_enable_unknown` |

A tenant that fails (keys, name retired, guard, files) does not refuse the start; it is not served, as in part one.

### 4.11 Upgrade and downgrade

- **Upgrade, single tenant.** Install the new build. SQLite migrates at its first open to schema 20; on Postgres run `attenuo store migrate` before the first node starts. With `[tenancy]` absent nothing changes: same records, routes and metrics, `min_reader_version` stays 1. As after any migration, the older build refuses the store (`SchemaTooNew`): go back only by restoring the backup made before.
- **Turning tenancy on.**
  1. Every node on this build.
  2. Stop them all.
  3. Back up (`attenuo audit backup`, or the database's dump).
  4. Run `attenuo store enable-tenancy --dry-run`, then without `--dry-run`.
  5. Write `[tenancy]`: `enabled = true`, `directory`, the key place (with the platform key's place), `egress_allow`, `[server] public_url`, and a `scope` or `tenant` on every `[[admin.operators]]` entry.
  6. Start the nodes. The first leader writes the two enable records.
- **Turning tenancy off.** Not supported: the store requires the config (D8). Disable each tenant to stop serving it.
- **Downgrade after enabling.** None (ADR-0039 section 10 item 1): every build before this one refuses the store. Restoring the pre-enable backup loses everything written since. The sink still holds checkpoints past it, so the rollback check refuses the start until the operator handles the references as for any restore past a shipped checkpoint (ADR-0037 section 7).
- **Docs.** CHANGELOG `BREAKING` entries and `docs/guides/upgrading.md` lines, in 13c-8, for ADR-0039 section 10 items 1 to 5. Item 6 (metric labels) belongs to PR 11. Every entry happens only when the operator turns tenancy on.

## 5. Schema numbers and order

Main is at 17. Only one schema-changing pull request is in flight at a time; a number is taken when its pull request starts and is merged in this order. If other work takes a number first, these move up by one each, in the same order.

| Schema | Pull request | Both stores |
|---|---|---|
| 18 | 13b-1 | SQLite: `audit_meta.min_reader_version`; both: `tenant_names`. Postgres has no gate DDL |
| 19 | 13c-1 | `chain_meta.base_seq` and checks; the tenant chain guards and triggers for version 1 chains |
| 20 | 13c-7 | Postgres: `audit_key_ceilings.chain`; SQLite: version step only |

Each migration is tested on a store at the version before it with rows in every table it touches, rewrites no row (`pg_relation_filenode` checks on Postgres), and is added to the schema table of [the server design](server.md#schema-versions-and-migrations).

## 6. Pull requests

Each is one worker's size, mergeable on its own, and leaves `[tenancy] enabled = true` refused until 13c-8.

| PR | Scope | Schema | Needs | Security review |
|---|---|---|---|---|
| 13b-1 | Record format v2 (members, `READER_VERSION = 2`, the chain engine's gate), the SQLite gate, `tenant_names`, `TenantId::platform()`, `store import` learning the new `audit_meta` keys | 18 | main | yes |
| 13b-2 | `store enable-tenancy` (library, CLI refused), the marker, `complete_enable` at start and takeover, the platform key (files and Vault pin), the platform chain's rollback, lane and latch, start rules 5 to 7 behind the test seams | none | 13b-1 | yes |
| 13b-3 | Platform writers to the platform chain, `begin_change_in`, the promotion and console records, `platform.access` with `access` in both chains, prune and keys reload back to the default tenant | none | 13b-2 | yes |
| 13b-4 | `/admin/platform/audit/*`, `POST /admin/platform/keys/reload`, the chain view of the audit handlers, `[[audit.export]] chain`, the platform chain's automatic prune, `audit verify --platform` | none | 13b-3 | yes |
| 13b-5 | Console: Platform records view, access records in a tenant's audit page | none | 13b-4, PR 16 | no |
| 13c-1 | Imported chains in the tenant tables (meta, guards, triggers, verify) | 19 | 13b-1 merged | yes |
| 13c-2 | `attenuo tenant import` (SQLite source; SQLite and Postgres targets) | none | 13c-1, 13b-2 | yes |
| 13c-3 | `store import` of tenant chains | none | 13c-1, 13b-2 | yes |
| 13c-4 | The name-reuse guard | none (table in 18) | 13b-3 | yes |
| 13c-5 | A tenant's readiness; the egress check below TLS | none | main | yes |
| 13c-6 | Tenant and platform keys in the cluster's digests; drift counters for the guard and tenants | none | 13b-2 | yes |
| 13c-7 | Key ceilings per chain | 20 | 13c-1 merged | yes |
| 13c-8 | Accept the config: start rules, the CLI unlocked, real-start tests, CHANGELOG and upgrading lines, the threat model's platform-chain lines | none | 13b-1 to 13b-4, 13c-4, 13c-5, 13c-6 | yes |

```
13b-1 (18) --> 13b-2 --> 13b-3 --> 13b-4 --> 13b-5 (also needs PR 16)
   |              |         +--> 13c-4
   |              +--> 13c-6
   +--> 13c-1 (19) --> 13c-2, 13c-3 (also need 13b-2)
                   +--> 13c-7 (20)
13c-5 any time
13c-8 last: needs 13b-1..13b-4, 13c-4, 13c-5, 13c-6
```

**In parallel, without touching the same files or the schema.**

- At once: 13b-1 and 13c-5. 13c-5 touches `tenancy/egress.rs`, the tenant clients' builders, `routes/ops.rs` and a new tenant route; 13b-1 touches `attenuo-core` and the audit crate.
- Once 13b-1 is merged: 13b-2 (new `enable.rs` in the audit crate, `store_cmd.rs`, `state.rs` start, `tenancy/keys.rs`) and 13c-1 (`sqlite/tenant_chain.rs`, `postgres/tenant_chains.sql`, `checkpoint.rs`, both migration lists).
- Once 13b-2 is merged:
  - 13b-3 and 13c-6 both touch `cluster_status.rs`, in different functions (`record_reload*` and `Reload::record` against `Digests`, `in_memory`, the report). Build them in parallel and rebase the second.
  - 13c-2 and 13c-3 share the copy and verify code of 13c-1, but not files: 13c-2 has a new `tenant_import.rs` and CLI module; 13c-3 changes `postgres/import.rs` and `sqlite/import_source.rs`.
- 13c-7 starts its migration only after 13c-1 is merged; its files (`postgres/nodes.rs`, `trust.rs`, `tenancy/key_reload.rs`) are not 13c-2's or 13c-3's.
- Not in parallel: 13b-3 and 13b-4 (both change `ROUTE_ROLES` in `operators.rs` and the audit handlers), and 13b-3 and 13c-4 (both change the tenants reload's record path in `tenancy/admin.rs`).

**Gates for every PR.** The brief's gate; the golden logs; `store import` of ADR-0037; a test that with `[tenancy]` absent the records, routes and metrics are unchanged; new store trait methods (`tenancy_state`, `enable_mark`, `chain_import`, `begin_change_in`) with conformance cases; each new HTTP route in `ROUTE_ROLES` and the reference; no new HTTP error code unless a PR finds it needs one, then listed in `ERROR_CODES` and the docs table.

## 7. Questions for the owner

1. **Q1. The platform chain's key.** Recommended: its own key, at `<keys_directory>/platform/` or the Vault key `<key_prefix>platform` (D2). The alternative, ADR-0039's `[issuer]` key, needs an exception to the store's "no key serves two chains" rule, and keeps the default chain's keys reload a platform route, so the default tenant would never get it back.
2. **Q2. What `tenant import` moves.** Recommended: history only; refuse a source with a live lease or a pending approval; do not copy windows, spans, replay markers or sessions (D11). The alternative is to copy live state. The source's tokens fail at the tenant anyway (`iss` changes), and the span index cannot be re-keyed, which would make output labels fail open on imported runs.
3. **Q3. Must an enabled store run with tenancy on?** Recommended: yes, both halves required (D8). The alternative is a store enabled for tenancy and served with tenancy off; it needs a platform key place outside `[tenancy]`, and its platform records' destination flips with the config.
4. **Q4. A Postgres source for `tenant import`.** Recommended: not in v1. Ship the SQLite source (13c-2), and add a Postgres source as a follow-up only when a team asks for it. Until then a Postgres single-tenant deployment would first need a path back to a file, which does not exist.
5. **Q5. The default chain's history from before `enable-tenancy`.** Recommended: it is the default tenant's, and the default tenant's admins may prune it (D5). The alternative keeps the default chain's prune a platform route until a platform admin has pruned past the `tenancy.enable` record once.
