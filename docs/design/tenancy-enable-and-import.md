# Enabling tenancy and importing a tenant: design

- Status: proposed. Nothing here is built. It designs parts two and three of plan step PR 13 of the [multi-tenancy plan](multi-tenancy-plan.md#pr-13-turn-tenancy-on-store-enable-tenancy-tenant-import-and-config-accepted), with [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md).
- Date: 2026-12-09. Base: `main` at a5861082 (schema 17). Part one (what a real start with tenants owes) is on branch `feat/tenancy-start-owed` at 8c5134fb, not merged; this design builds on it and cites it as "part one".
- Builds on: [ADR-0037](../decisions/0037-postgres-and-high-availability.md) (record format gate, `store import`, rollback references), [ADR-0038](../decisions/0038-single-writer-latch.md) (latch), the [Postgres and HA plan](postgres-ha-plan.md).

Part two (13b) is `attenuo store enable-tenancy` and everything the platform chain brings. Part three (13c) is `attenuo tenant import`, `store import` of tenant chains, the items still owed by earlier steps, and finally a server that accepts `[tenancy] enabled = true`.

Section 1 is what the code does today, read from it. Section 2 lists the decisions this design takes where ADR-0039 is silent or the code differs from it. Sections 3 and 4 are the two parts. Section 5 orders the schema changes, section 6 splits the work into pull requests, section 7 holds the questions only the owner can answer, and section 8 the proposed amendment of ADR-0039.

Revised 2026-12-09 after review: "enabled" is read so that a prune cannot undo it; the record format gate is raised only by the build that accepts the config; the markers are owner-only and checked against the chains; the platform key is made only by the enable step; the platform chain's signatures and the takeover's gates are set out; the import source is treated as hostile; removing a tenant is an explicit act.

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

- **Postgres.** `audit_meta` holds `entry_hash` and `min_reader_version` from schema 1 (`postgres/migrations.rs:251` to 257). A build reads records up to `READER_VERSION = 1` (`postgres/log.rs:65`) and refuses a schema whose `min_reader_version` is higher (`postgres/log.rs:354` to 360), at open and again at a takeover (`postgres/nodes.rs:393`). `attenuo store activate-format` raises it (`postgres/migrations.rs:912`). The schema gate is `compatible_from` (`postgres/migrations.rs:17` to 21, `runs_on` at 867). The trigger `audit_meta_guard` (`postgres/triggers.sql:390` to 430) lets only a member of the owner's role insert `entry_hash`, `min_reader_version` and `import_from_sqlite` or change the last two; any other key is free to the runtime role, which holds `INSERT, UPDATE` on `audit_meta` (`postgres/migrations.rs:1565`). So a new marker key is writable by the runtime role unless the guard names it.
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
- **The digests in force and the ceilings are signed with the `[issuer]` key.** A promotion records the digests in force with the default tenant's `issuer.detached_signer()` (`cluster_status.rs:971`), and a reload's ceilings default to the same signer (`cluster_status.rs:1278` to 1287). Part two changes the signer once the store is enabled (D16).
- **The takeover reloads the default keys with both drop flags** (`takeover.rs:340` to 352, the break-glass body). Part two classes that caller (D4).
- **The `tenant_unknown` entry of `ERROR_CODES`** names "the default chain's keys reload and prune" among the platform routes (`crates/attenuo-core/src/error_codes.rs:345`). Part two changes that (D4, D5).

## 2. Decisions where ADR-0039 is silent or the code differs

Each is taken here; the ones only the owner can take are in section 7, with a recommendation, and the design follows the recommendation.

- **D1. The platform chain is a chain of the tenant tables named `platform`.** ADR-0039 section 6 point 1 names a platform chain but no storage. The tenant tables already accept the name (1.3), and `platform` can never be a tenant (`TenantId::parse` refuses it). So the platform chain gets every per-chain piece built in PR 5 and PR 12 (triggers, guards, signer round, bound, prune, anchors, sink lane, rollback reference, export cursors, pending records, latch) without a new table set. A new constructor `TenantId::platform()` is the only way to name it; no request path can produce it.
- **D2. The platform chain has its own key, not the `[issuer]` key (owner question Q1).** ADR-0039 section 6 point 5 says the platform chain is signed with the `[issuer]` key. Since PR 7 the store refuses one key on two chains (`AuditChainsIn::chain_check_kids`, plan PR 7 "No key serves two chains"), and part two gives the default chain's keys reload back to the default tenant's operators (D4), so the `[issuer]` key becomes the default tenant's. The platform key sits where tenants' keys sit, under the reserved name: `<keys_directory>/platform/signing.pem` and `previous/*.pem`, or the Vault Transit key `<key_prefix>platform`, pinned in `[tenancy.vault.platform]` (`key_version`, `expected_kids`). Unlike a tenant's key, it is never made at a load: only the enable step (`complete_enable`, section 3.4) makes it, and only on a pending store whose platform chain is empty, on the node that leads. From then on a missing or unreadable platform key refuses the start (`platform_key_unavailable`), and the key set must hold P1's `platform_kid` (`platform_key_mismatch`), so a key put in place by someone else is not taken up silently. It joins `platform_kids`, so the contest of part one gives it to the platform.
- **D3. `enable-tenancy` is an offline command plus a step of the next start.** ADR-0039 section 7 says the command "starts the platform chain and appends a `tenancy.enable` record". The command cannot sign (the keys may be in Vault and it reads no server config) and, on Postgres, cannot append under the leader fence. So the command writes a marker and raises the record format gate in one transaction; the first server of this build that leads appends the two records, signs and ships them (section 3.4). The gate is raised by the command, so an older binary refuses the store from the command's commit on, as the ADR wants.
- **D4. The default tenant's keys reload stays in the default chain and goes back to its operators.** ADR-0039 section 10 item 4 lists "key" events among platform records. With D2 the `[issuer]` key signs the default tenant's tokens and the default chain only, so its reload is the default tenant's (in the default chain, `ScopeKind::Tenant`). The platform chain's key has its own reload, `POST /admin/platform/keys/reload`, recorded in the platform chain. The drop flags (`allow_drop_current`, `allow_drop_audit_key`) follow the caller: a platform credential keeps the break-glass rule of today (applied without its record); a `tenant = "default"` operator gets the tenant rule of PR 10 (applied only with its record). The takeover's own keys reload (`takeover.rs:340` to 352, both flags set) is classed as a platform caller: it keeps the break-glass rule, and what it changed is written in the default chain by the record of D17.
- **D5. The default chain's prune goes back to the default tenant, history included (owner question Q5).** The records written before `enable-tenancy` (TLS and operators reloads, takeovers of the single-tenant deployment) were that deployment's, and the default tenant is that deployment. `POST /admin/audit/prune` becomes `ScopeKind::Tenant`. The automatic prune of the default chain keeps following `[audit.retention]`.
- **D6. The `tenancy.enable` binding goes both ways.** The ADR has the default chain's record name "the platform chain's genesis", which is a constant (`genesis_v2("platform")`, `crates/attenuo-audit/src/chain.rs:37`). Here the platform chain's first record names the default chain's head, and the default chain's `tenancy.enable` record names the hash of that first record, so neither chain can be swapped for another made later.
- **D7. Record format version 2 adds two optional members.** The ADR says the format changes but not how. `tenancy` (the two enable records only) and `access` (`platform.access` records only) are new optional members of `DecisionRecord`, left out when empty, so every other record keeps its bytes. They need a reader of version 2, and `enable-tenancy` raises `min_reader_version` to 2. The shipped `READER_VERSION` stays 1 in every build until 13c-8, the build that accepts the config, sets it to 2 (section 3.2), so no build in between can open an enabled store. This is how the reason and the end of a platform access reach the tenant (plan PR 10, "Deviations": owed to PR 13).
- **D8. A store enabled for tenancy needs `[tenancy] enabled = true`, and the reverse (owner question Q3).** The ADR is silent. Without the section the server has no place for the platform key (D2) and would have to write platform records back into the default chain. So "tenancy on" means both, and each half alone refuses the start (section 4.10). To stop serving tenants on an enabled store, disable each tenant.
- **D9. Top-level `[[audit.export]]` keeps streaming the default chain.** ADR-0039 section 6 point 12 says "platform export entries stream the platform chain", but the top-level sections are also the default tenant's config (section 1, "The default tenant"), and changing what an existing sink streams would change it silently. A sink opts in with `chain = "platform"`.
- **D10. The platform chain follows the top-level `[audit.retention]`.** The ADR is silent. One retention for the default chain and the platform chain, both the platform operator's file. Tenants' own retention stays refused (`tenancy/spec.rs:469`) and is not in this design.
- **D11. `tenant import` moves history, not live state (owner question Q2).** ADR-0039 section 7 says the import copies "leases, approvals, counters, windows and outbox" and that the source's tokens "keep verifying". A token's `iss` becomes `<public_url>/t/<tenant>`, so no token of the source verifies at the tenant whatever key it holds; only the source's checkpoints and anchors keep verifying. The source's key goes in a place of its own that verifies the imported section of the chain only: it never verifies a token, never signs, and is never published (section 4.2). Re-issuing tokens is the only path; section 8 proposes the ADR text. Per-user windows and the span index are HMACs under the source store's own `budget_meta` keys (`sqlite/schema.rs:167` to 200), which the target cannot reproduce: copied, they would never match again, and the span index is what carries output labels (a fail-open). So the source must hold no live lease and no pending approval; windows, spans, replay markers and sessions are not copied (section 4.2).
- **D12. Imported chains need a base seq.** ADR-0039 section 6 point 15 gives `chain_meta (tenant, genesis_version, v2_from_seq)`. A pruned source starts above an anchor, so a third column `base_seq` says where its first row is (section 4.1).
- **D13. A removed tenant's name is kept in a table.** The ADR (section 12) and PR 12 ask for a guard against reusing a name "whose rows remain". At a restart every tenant is new to the process, so the guard needs to remember which names were served: the table `tenant_names` (section 4.4). A name is retired only by an explicit operator act (`POST /admin/tenants/{tenant}/retire`); a directory that is missing means "not served", never "retired". Reuse needs `[tenancy] reuse_names`, for the same party only.
- **D14. A tenant's readiness is an admin read.** The plan owes "per-tenant `/readyz`". `/readyz` needs no credential; a public probe per tenant would let tenant A watch B's notifier fail. So it is `GET /t/{tenant}/admin/readyz` (viewer), plus a `ready` member per tenant in `GET /admin/tenants`. One tenant's failing receiver never makes the node unready.
- **D15. The egress check below TLS is made at resolve time with the port.** The plan says it "would need a connector of our own". A client bound to one origin can drop an own listener's address before any connection is opened (section 4.6), which keeps reqwest's TLS stack.
- **D16. Platform sets are signed with the platform key.** Today the digests in force and the ceilings are signed with the `[issuer]` key (1.6). On an enabled store, `cluster_in_force` rows and the platform chain's ceilings are signed with the platform key; each tenant chain's ceilings with that chain's new signer; the default chain's with the `[issuer]` key, as today. A standby trusts an `[issuer]`-signed in-force row only while the store is not enabled; on an enabled store it refuses one (`cluster_in_force_signer`), so the default tenant's key cannot vouch for the platform's sets.
- **D17. A takeover that changes a default set says so in the default chain.** The promotion record goes to the platform chain (3.5), but the takeover also reloads the default tenant's keys, policies and agents. When any of those digests differs from the one in force, the new leader writes `cluster.takeover.default_sets` in the default chain (the sets changed and their digests, the promotion record's id) after the promotion and before it serves; a failure makes the node step down, as a refused reload does. The default tenant so sees every change of its own material.
- **D18. The takeover re-runs the start's store rules.** A node that takes over checks rules 5 and 6 of 4.10 (tenancy on and store enabled go together) and the marker checks of 3.1 before the promotion. A standby with tenancy off never takes over a pending or enabled store; it steps down and waits.

## 3. Part two: enabling tenancy (13b)

### 3.1 States of a store

| State | How it is known | Who writes it |
|---|---|---|
| not enabled | no `tenancy` key in `audit_meta`, and no row in `chain_meta` or the platform chain | (nothing) |
| pending | `audit_meta.tenancy` holds the marker, and P1 or E is not done (below) | `attenuo store enable-tenancy` |
| enabled | the marker, P1 done and E done | the first leader of this build after the command |

**Done, so that a prune cannot undo it.** A prune removes old rows and leaves an anchor (ADR-0015), so "found by id" alone would turn an enabled store back into a pending one once both records are pruned, and the next leader would write them again.

- **P1 is done** when the platform chain is not empty or has an anchor. Nothing but P1 is ever the platform chain's first record (rule 7 of 3.11).
- **E is done** when the default chain holds a record with the marker's `default_record_id`, or when E was pruned: the default chain's newest anchor has `through_seq` above P1's `default_head_seq` and the rows after that head are gone (the row one past it is not there, and a later one is). An anchor row alone does not count, since the runtime role may insert one on Postgres; only the prune role deletes rows. P1 names no head older than the default chain's head when the command marked the store (the marker's `default_head`), so a prune made before the mark never stands in for E. The platform chain is never pruned, so its anchor says nothing about E.

"Done" is read from the chains and the marker the command wrote, never from a flag the server sets, so a crash between any two steps is read back the same way and the server never writes the marker. The store API gets `AuditLog::tenancy_state() -> Result<TenancyState, AuditError>` on every store (memory: always not enabled), with a conformance case and `a_prune_past_both_enable_records_keeps_the_store_enabled` (both chains pruned past P1 and E, on every store; the state stays enabled and a start writes nothing).

**The marker against the chains.** Each open checks, on both stores (codes are start refusals, section 4.10):

- `chain_meta` has a row, or the platform chain has a row or an anchor, but there is no marker: `tenant_rows_without_tenancy`. Deleting the marker never reads as "not enabled".
- The SHA-256 of the marker differs from the `marker` member of P1 or E, where they are retained: `tenancy_marker_mismatch`.
- P1 is not the platform chain's seq 1 (while seq 1 is not pruned), or P1 and E do not name each other (D6): `tenancy_records_mismatch`.

On SQLite there are no roles, so the marker is guarded by triggers (3.2) and by these checks; on Postgres by the owner rule too.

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
- **Reader version 2, shipped only in 13c-8.** Version 2 means "reads the members `tenancy` and `access`". 13b-1 adds the members, their codec and the gate check, but the shipped `READER_VERSION` stays 1 in every build until 13c-8 sets it to 2 together with the start rules and the writers of section 3.5. Tests reach version 2 through a constant read under `cfg(test)` and the `testing` feature only (a source test checks that no shipped path names it). The chain engine refuses to append a record that carries either member while the store's `min_reader_version` is 1 (`AuditError::FormatGate`, a 500 at the server), so no store can hold a v2 record that an older build would read.
- **What this makes safe.** A build between 13b-1 and 13c-7 answers `not_available` to `store enable-tenancy` and reads `min_reader_version` 2 as too new, so if an enabled store ever met one (a store enabled by a later build, then downgraded) it refuses to open it instead of writing platform records to the default chain. Every pull request before 13c-8 is therefore safe in a release; schema 18 to 20 are ordinary one-way migrations.
- **SQLite gate.** Migration 18 inserts `('min_reader_version', '1')` into `audit_meta`, and every open (server, `audit` commands, `store import`'s source, backup, compact) refuses a file whose value is above `READER_VERSION`, next to `check_entry_hash` (`sqlite/migrations.rs:973`). A build of schema 17 or less refuses the file anyway (`user_version` 18). This is the gate ADR-0039 section 10 item 1 relies on; SQLite did not have it.
- **The markers are owner-only and immutable.** The marker `tenancy` and the markers `tenant_import:<tenant>` are written once and never changed or deleted.
  - Postgres: migration 18 replaces `audit_meta_guard` (`postgres/triggers.sql:390`) so that an insert of `tenancy` or of a key starting `tenant_import:` needs a member of the owner's role, as `min_reader_version` does today, and any update of those keys is refused. The runtime role keeps its grant on `audit_meta` (`postgres/migrations.rs:1565`), since it writes other keys, but the guard refuses it these. So schema 18 is not "no DDL" on Postgres: it replaces one function, `compatible_from = 18`.
  - SQLite: migration 18 adds triggers that refuse an update or delete of these keys and of `min_reader_version` going down. SQLite has no roles: anyone who can write the file can do anything, so 3.1's checks against the chains are what catches a marker removed or changed.
  - The server never writes either marker; "done" is derived from the chains (3.1).
  - Test: `the_runtime_role_cannot_write_or_change_the_tenancy_marker` (Postgres, as `attenuo_runtime`: insert, update and delete of `tenancy` and `tenant_import:x` refused); `the_tenancy_marker_cannot_be_changed_or_deleted` (SQLite).
- **`tenant_names`** (both stores, schema 18; used by the name-reuse guard of section 4.4, created here so that part three needs one schema number less): `tenant TEXT PRIMARY KEY` (the tenant name rule, not `default`, not `platform`), `state TEXT NOT NULL CHECK (state IN ('served', 'retired'))`, `changed_at` (text on SQLite, `timestamptz` on Postgres), `record_id TEXT NULL`. No delete, no truncate (guards on SQLite, `audit_refuse` triggers on Postgres). Postgres: the runtime role gets `SELECT, INSERT, UPDATE (state, changed_at, record_id)`, and the table is under FORCE row-level security with one policy, `platform_rows`, that lets a transaction read or write a row only when `attenuo.scope` is `platform`. `tenant_names_guard` lets a role that is not a member of the owner insert a name only as `served` and move a row only from `served` to `retired`.
  - **Owner steps on Postgres.** Serving a retired name again, and repairing a row (moving it back to `served`, or changing a retired row's time or record), need the schema's owner. FORCE applies the policy to the owner too, so the owner's transaction must first run `SET LOCAL attenuo.scope = 'platform'`; without it the owner sees no row, and its `UPDATE` changes 0 rows and reports no error. Check the row count of every such update.
  - SQLite has no roles: anyone who can write the file can move a name either way, and its guards refuse only a delete, a rename and a replace.
- **`store import` (ADR-0037)** learns the SQLite `min_reader_version` key: the source's value must be at most this build's, and the target's is set to the source's. A source with a `tenancy` marker is refused with the new code `tenancy_enabled` until 13c-3.

### 3.3 The platform chain

- **Name and handle.** `TenantId::platform()` and `ChainRef::Tenant(TenantId::platform())`. `AppState::platform_records()` returns the platform chain's `TenantScoped` handle when the store is enabled and `None` otherwise. The module test of PR 2 that keeps handlers off unscoped stores gets a twin: no module but the platform writers (section 3.5) and the platform routes (3.8) names `platform_records`.
- **Genesis and records.** Genesis v2 of `platform`, version 2 checkpoints and anchors naming `platform`, records with `"tenant": "platform"`: exactly a tenant chain.
- **Key.** D2. Read in `TenancyAtStart::prepare` with the tenants' keys, installed by `install_on` with `chain_set_signer` and `chain_apply_trust` before the signer and the full check, and re-read at a takeover with the tenants' keys (the same 5 s and 20 s bounds). On a pending store with an empty platform chain a missing key is not an error at `prepare`: `complete_enable` makes it (3.4). Otherwise a key that cannot be read, or that lacks P1's `platform_kid`, refuses the start and the takeover alike.
- **No keyless platform chain.** The platform chain is never served unjudged or keyless, unlike a tenant's (part one's `pass_unjudged`, `rollback.rs:473`, is for tenants only). The promotion record itself goes to the platform chain (3.5), so a node that cannot sign or judge it cannot take over at all: it refuses the takeover, steps down and stays a standby, trying again at the next election, as a node does today when a takeover's reload is refused (`cluster_takeover_reloads_total{result="failed"}`, `metrics.rs:1996`, counts it too). `/readyz` on that node answers `503` with `checks.platform_chain = "nokey"` or `"unjudged"`. If every node is in that state the cluster has no leader and serves no writes until the operator puts the key back; that is chosen over a leader that writes platform records nobody can check.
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
| `schema_not_current` | the schema is not this build's version. The command never migrates: SQLite, start this build's server once (or run any `audit` command that migrates) and stop it; Postgres, run `store migrate` |
| `import_pending` | Postgres: `import_from_sqlite` is `pending` |
| `latched` | a single-writer marker is not acknowledged |
| `tenant_rows` | `chain_meta` holds a row (no store has tenant chains before it is enabled) |
| `chain_broken` | the default chain does not verify by hash from its newest anchor or genesis (no keys needed; a signed verify is the server's) |

A store already pending or enabled is not a refusal: the command prints the state and exits 0.

**One transaction** (SQLite `BEGIN IMMEDIATE`; Postgres one transaction under the advisory lock):

1. `audit_meta.tenancy` = the marker: `{"version": 1, "platform_record_id": "<uuid>", "default_record_id": "<uuid>", "operator": "...", "at": "<RFC 3339>", "reader_before": 1, "default_head": 41230}` (`default_head` is the default chain's head seq when the store is marked). The two ids are minted here, so the server's step can find its own records.
2. `audit_meta.min_reader_version` = 2.

`--dry-run` makes every check and writes nothing: on SQLite it opens the file read-only (`SQLITE_OPEN_READONLY`, `query_only`) and takes no write lock; on Postgres it runs the checks in a `READ ONLY` transaction. The checks of a real run open the SQLite file read-only too and reopen it for writing only for the transaction above. Exit codes: 0 done (or already pending or enabled, or dry run passed), 2 refused, 4 commit not confirmed (Postgres: run it again; it reads the marker), 1 any other error.

**The server's step** (`complete_enable`), run once the store is open, own keys are required and installed (platform key included), the full rollback check passed, and the signer runs; before the drain timer, the checkpoint timer, any route and any other append. On Postgres only a leader runs it: at its start as first leader, or at a takeover right after the schema and record-format gates and the store rules of D18 (a node with tenancy off refuses a pending store there) and before the DPoP fence and the reloads, so that the promotion record already goes to the platform chain. A standby with a pending store waits as a standby does, and never makes a key.

0. If the platform chain is empty and has no anchor and the platform key is missing: make it (files: `signing.pem` written `0600` through a temporary file and a rename; Vault: refuse, since a Vault key is made by the operator and pinned). A key that is there is used, and must be the one P1 will name.
1. If P1 is not done (3.1): append P1 to the platform chain (`tool = "tenancy.enable"`, kind `admin`, `allow`, reason `admin_action`, `tenancy.step = "platform_start"`, the default chain's head seq and hash as read now, the platform `kid`).
2. If E is not done (3.1): append E to the default chain (`tenancy.step = "default_mark"`, `platform_first_hash` = P1's entry hash read back).
3. Ask for a checkpoint of both heads (`checkpoint_if_new`, `chain_checkpoint_if_new`) so the sink gets a reference of each soon.

Both appends go through the ordinary path (the bound, the wait for the signer, the outcome-unknown rule). An outcome-unknown append refuses the start (`tenancy_enable_unknown`); the next start looks the record up by id again.

**Crash table.**

| Crash after | State read back | What the next run does |
|---|---|---|
| nothing committed by the command | not enabled | the command again |
| the command's commit | pending, no P1, no E | the server's step makes the key if missing, writes P1 and E |
| the key made, before P1 | pending, no P1, no E | the key is there: used as is, P1 names its `kid` |
| P1 | pending, P1, no E | E only (P1 is found by id; E names it) |
| E | enabled | nothing |
| an append with unknown outcome | either | the start refuses; the next one looks the ids up |

A second run of the command at any point prints the state and changes nothing. Two servers on one SQLite file cannot run (the fence); on Postgres the step is fenced to the leader's term, and a lost term mid-step leaves one of the rows above.

**Verify.** `attenuo audit verify` (default chain) and `--platform` (new flag, the platform chain's export) check that E's `platform_first_hash` is P1's entry hash and that P1's `default_head_seq` is below E's seq; `GET /admin/platform/audit/verify` and `GET /admin/audit/verify` report the pair.

**Metrics.** `tenancy_store_state` (gauge: 0 not enabled, 1 pending, 2 enabled).

### 3.5 Platform records off the default chain

- **One choice point.** `routes::audit_platform(state, ...)` and `cluster_status::record_platform_reload(...)` append to `platform_records()` when the store is enabled and to the default tenant's handle otherwise, so with tenancy off every byte of every record is as today. Every row of table 1.1 marked "platform" calls them instead of naming `default_tenant()`. A source test lists the platform tools and fails when one of them is appended through a tenant's handle.
- **Postgres change units.** `ClusterStore::begin_change_in(&TenantId)` opens a change unit of that chain (`RecordedChangesIn::begin_change`, `postgres/recorded.rs:61`) that also writes `cluster_in_force` and `audit_key_ceilings` rows, in one transaction, as `begin_change` does for the default chain. `cluster_in_force` and `audit_key_ceilings` have no row-level security, so the platform scope is not needed for them. The reload helpers take the chain: the platform chain for operators, TLS, tenants and guard reloads and the promotion; the default chain for the default tenant's keys, policies and agents reloads.
- **The promotion.** The promotion record, its digests in force (signed with the platform key, D16) and the held reload list commit in one change unit of the platform chain. The default chain gets no promotion record from then on (ADR-0039 section 10 item 4), but gets `cluster.takeover.default_sets` when the takeover changed one of the default tenant's sets (D17); a tenant chain never had one.
- **Signers of the sets.** `record_reload_with` (`cluster_status.rs:1182`) and the promotion (`cluster_status.rs:971`) sign every `cluster_in_force` row with the platform key once the store is enabled, whatever chain the change unit is in (the table is the cluster's, not a tenant's; the default tenant's keys reload so needs no `[issuer]` signature on it). The ceilings recorded with a reload are signed by that chain's new signer (`cluster_status.rs:1278` to 1287 today default to the `[issuer]` key). Slack (`chain_engine.rs:88` to 100) applies per chain, so a promotion without drift may still use it on the platform chain.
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
- **Takeover reads.** The store rules and marker checks are run again (D18); the full check judges the platform chain (3.3); the platform key is re-read with the tenants' keys, and a node that cannot read or judge it refuses the takeover (3.3); a pending store is completed before the promotion (3.4); the promotion goes to the platform chain (3.5); a changed default set is written in the default chain (D17); the platform chain's lane gets what it is owed at the new term (PR 12 lanes).
- **Standbys** do not complete, write or prune anything of the platform chain.

### 3.11 Security rules, negative tests and mutations

Rules:

1. No request path yields the platform chain: `TenantId::parse("platform")` fails, `TenantId::platform()` is named by the platform writers and routes only (module test).
2. The platform chain is signed by its own key only; the store refuses that key on any other chain and any other chain's key on it (`chain_check_kids`).
3. After `enable`, no platform record is appended to the default chain.
4. A tenant's credential never reaches a platform route; a platform route is never mounted under a tenant's prefix.
5. A v2 member is never written below `min_reader_version` 2.
6. The tenant is told the reason and end of every access in its own chain, before the grant.
7. The platform chain's first record is P1, appended only by `complete_enable`; the platform key is made only there.
8. The markers are written by the owner's role only (Postgres) and never change; the server writes neither; a store with tenant rows and no marker never starts.
9. Platform sets (`cluster_in_force`, the platform chain's ceilings) are signed with the platform key on an enabled store.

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
| "done" read by record id only | `a_prune_past_both_enable_records_keeps_the_store_enabled` |
| `tenancy` left out of `audit_meta_guard` | `the_runtime_role_cannot_write_or_change_the_tenancy_marker` |
| the marker check against `chain_meta` removed | `a_store_with_tenant_rows_and_no_marker_refuses_to_start` (both stores; the SQLite marker deleted past the triggers) |
| the platform key made at any load | `a_missing_platform_key_after_enable_refuses_the_start` |
| an in-force row signed with the `[issuer]` key on an enabled store | `a_standby_refuses_an_issuer_signed_in_force_row_once_enabled` |
| no default-chain record at a takeover that changed a default set | `a_takeover_that_changes_the_default_keys_says_so_in_the_default_chain` |
| the takeover skips rules 5 and 6 | `a_tenancy_off_standby_refuses_to_take_over_a_pending_store` |
| the takeover goes on with a keyless platform chain | `a_node_without_the_platform_key_steps_down_at_a_takeover` |
| `READER_VERSION` 2 in a build before 13c-8 | `the_shipped_reader_version_is_one_until_the_config_is_accepted` (source test, removed by 13c-8) |

Other tests: `enable_on_a_pruned_log` (default chain starting at an anchor), `a_dry_run_writes_nothing` (SQLite file bytes and mtime, opened read-only, on a file at an older schema too, which is refused `schema_not_current` and left as it was; Postgres table digests), `a_marker_that_differs_from_its_records_refuses_the_start`, `restoring_a_pre_enable_backup_with_a_sink_reference_refuses_the_start` and `restoring_a_pre_enable_backup_without_a_sink_is_a_store_not_enabled` (it then needs tenancy off or the command again; nothing of the platform chain survives), each crash row of 3.4 (a test hook between the steps, no sleeps), `a_start_with_tenancy_on_refuses_a_store_not_enabled`, `a_start_with_tenancy_off_refuses_an_enabled_store`, `enable_refuses_while_a_server_runs` (both stores).

### 3.12 Must not break (part two)

- The golden SQLite logs (`sqlite/golden_tests.rs`, `golden_edge_tests.rs`): byte for byte, read, verify and export; a golden file copied and enabled keeps its first N rows byte for byte and verifies.
- With `[tenancy]` absent: every record, its chain and its bytes as today (the choice point of 3.5 returns the default handle), every route and scope as today, `/readyz` as today.
- `store import` of ADR-0037 for a store not enabled: every existing test, unchanged.
- The default chain's checkpoint and anchor formats (v1), its genesis, its triggers.
- Part one's tests (keys contest, held tenants, latch on a tenant chain).

### 3.13 As built: the command, the marker, the step and the platform key

What sections 3.1, 3.3, 3.4 and rules 5 to 7 of 4.10 describe is built, behind the test seams. `[tenancy] enabled = true` is still refused at start, the shipped `READER_VERSION` is still 1, and `attenuo store enable-tenancy` answers `not_available` (exit 2) on every store. Where the text above left a choice open, the safer reading was taken:

- **Where.** The audit crate's `enable` module holds the marker (`TenancyMarker`), the facts read from a store (`TenancyFacts`), the judgement (`judge`, giving `TenancyState`), the step (`complete_enable`) and the command's report and refusals. A new trait, `AuditTenancy` (`tenancy_state`, `enable_mark`), is required by `AuditStore`; the SQLite and Postgres stores read their facts in one read transaction. The memory store keeps no marker: it is always not enabled, and its `enable_mark` answers that it serves no such chain. The command is `sqlite::enable_tenancy` and `postgres::enable_tenancy`; the server's side is `tenancy/platform.rs`.
- **Only a store whose server was started through the test seams runs the rules.** A start without tenancy, or through `AppState::from_config`, runs none of them and reads no marker, so with `[tenancy]` absent nothing changes. A start through the seams with tenancy on and an in-memory audit log (`:memory:`) is refused `tenancy_store_not_enabled`.
- **A refusal of the state is a new variant, `AuditError::Tenancy { code, detail }`.** The server answers it as a 500 `server_error` with no detail if it were ever reached on a request; no new HTTP error code.
- **The SQLite command takes the single-writer fence even on a dry run**, so a dry run is also refused `in_use` while a server runs. A dry run writes nothing to the file; a read-only open can leave empty `-wal` and `-shm` files beside it. An acknowledged single-writer marker is still `latched` for the command: a store whose latch was ever found is not enabled by this command, and the operator moves to a fresh store first.
- **The Postgres command** takes the migration's advisory lock on its own session before its transaction begins (tried, never waited for, `in_use` when held), so the transaction's snapshot is taken after it and a migration that held it is wholly seen. It then runs in one `REPEATABLE READ` transaction and, on a real run, locks the `cluster_lease` row `FOR UPDATE`, so a node cannot take the lease while the marker is written. A serialization failure there is `in_use`. The lock is freed when the command ends; a connection that cannot free it, or answers that it did not hold it, is closed. The command needs a session of its own on the server: a direct connection, or a pooler in session mode. A pooler in transaction mode can run the lock on one server session and the transaction on another, so the command reads `pg_backend_pid()` with the lock and again inside its transaction, and refuses `session_moved` before it writes anything when the two differ. The marker's `reader_before` and `default_head` are the `min_reader_version` and the default chain's head seq read in the write transaction, on both stores.
- **A store a reader of this build cannot open** (its `min_reader_version` is above `READER_VERSION`) is `schema_not_current`, not a store fault. An `--operator` that is not 1 to 64 of `a-z 0-9 . _ -` is refused (`operator_invalid`, exit 2) before the store is opened.
- **The takeover's step** runs right after the takeover's rollback check and before the DPoP fence: rules 5, 6 and 6a, the platform key read again (made only on a pending store with an empty platform chain, from files), the platform chain judged under that key by the full check (a rollback gives the lease up; a chain that cannot be judged is `platform_key_unavailable`), the key installed, then the step on a pending store. The takeover asks for no checkpoint: the signer does not sign at the new term until the takeover's keys are in force, and the next round checkpoints both heads. A refusal makes the node step down, as a refused reload does. The takeover's full rollback check judges the platform chain first (`FullCheck::judging_platform`), under the key the node installed at its start; a newest checkpoint in the sink that does not verify under that key is refused as unjudged, whether the reference is required or not. The step's own judgement, under the key read again, comes after it, and is not redundant: the full check judges under the keys installed at the node's start, which can still hold a key the key files no longer do. A standby that started with keys `K1` and `K2` passes the full check against a newest checkpoint `K2` signed; when the files now hold `K3` with `K1` retired, only the step's judgement refuses before the takeover puts `K3` in force (`a_takeover_judges_the_platform_chain_under_the_key_it_reads`). A start's full check is the only one at a start.
- **A node that started while the store was pending** holds no platform key: the key is made by the first leader, after that node started. When the full check, at a takeover or at a reconnect, finds no key on the platform chain, it first reads the key, holds it to rules 5 to 7 as a start does, and installs it (`FullCheck::load_platform_key_with`, `tenancy::platform::load_missing_key`); then it judges the chain under it. A key that cannot be read or is refused fails the run, as before. On Postgres every node must read the same key: `keys_directory` shared, or `platform/signing.pem` copied to every node before the first start with tenancy on. A node that made a key of its own after another node wrote `P1` with its key is refused `platform_key_mismatch`; the operator copies the key `P1` names into that node's directory. The server does not delete a key it made when `P1` was not written: after a crash it cannot tell which process made the key, and a key `P1` names must never be lost.
- **The platform key's directory** is made with mode 0700, with its missing parents, and each new directory is synced into its parent, so the directory that holds the only copy of the key survives a power loss once the key is written. The rule is about who may change the key: a start, a takeover and the step refuse `platform_key_unavailable` when `<keys_directory>/platform` is not a directory, is owned by an account that is neither the server's nor root, or may be written by its group or others. Reading by them is not checked, as for the issuer's key files (the TLS key file's stricter rule is about a file, and the key file here is made with mode 0600). The directory that holds `platform` must be owned by the server's account or root and not writable by its group or others, unless it has the sticky bit and `platform` is the server's or root's: whoever may rename entries there may put another directory in its place. A symbolic link is followed under the same rule for the directory that holds it, so a secret mounted by the system works (Kubernetes puts `platform` as a link into `..data/platform`). The directory is opened once, with `O_DIRECTORY` and `O_NOFOLLOW` on the resolved path, and its owner and mode are read from the open directory. `previous/` and every key file are then opened relative to that open directory, never by path, and checked as opened: `previous/` under the directory's rule, and each key file (`signing.pem`, each `previous/*.pem`) must be a regular file owned by the server's account or root that neither its group nor others may write. A symbolic link among them (the files of a Secret mounted at `platform` itself link into `..data`) is followed when the directory that holds it passes; the kernel follows the rest of the link's path, and what it opens is checked as opened. After the files are read the path must still name the directory opened (same device and inode). A tenant's key directory has no such rule yet.
- **A key found in place** on a store whose platform chain is empty (the step made it before a stop, or the operator put it there) is taken up, with a log line that names its `kid`; the first record then names it. A key the step makes, or finds made meanwhile by another process, is held to rule 7 like a key read.
- **The records' content is checked.** Each record must be, member for member, the one the server writes for the marker (`enable_record`, with the record's own `tenancy` member, stamped for its chain): its labels, agents, session, policies and every other member included. Only its time is free: nothing the store holds bounds it (the marker's time is the operator's clock, not the server's). `P1` must name a default head the default chain holds: at that seq the default chain's row, while it is kept, has that hash (a head of 0 is the genesis hash); a row pruned under an anchor is past checking, whatever hash `P1` names for it. That head is not older than the marker's `default_head`, the head when the store was marked. `E` must come after that head.
- **Rows between the two records.** The default chain can gain rows after `P1` and before `E`: a pending record (a revocation, a refund or a grant) drained by the drain timer, or by `E`'s own append, and the rows of a run stopped between the two. So `E` is after the head `P1` names, not right after it, and a `P1` found with `E` not written may name a head older than the head now; the step takes it and writes `E`. (The step once required a `P1` found to name the head as it is, which a single drained row between a stop and the next start would have turned into a store that never starts; the command does not refuse pending rows, since the first append drains them in any case.) Writing both records in one transaction would close this, but the store has no write that spans the platform chain and the default chain.
- **Records written by someone else.** On Postgres the runtime role can append to both chains, so it can write `P1`, or `P1` and `E`, before the server does (a test shows `P1`). Records are not signed one by one, so before a checkpoint covers them such records are taken when they pass every check and `P1` names a key id the server holds for the platform chain. They are then in the server's own form, but may name an earlier head of the default chain than the server would have (never one older than the head at the mark), and carry any time. A `P1` alone is never taken as the step done: unless the default chain holds `E`, or rows after the head `P1` names were deleted under an anchor past it, the store stays pending and the server writes `E`.
- **A `P1` that names a key no copy exists of.** With a key file source and no key on disk, a `P1` that names any key id refuses every start and takeover `platform_key_unavailable`, for good: the key is made only while the platform chain is empty. The refusal names the key id and says both ways out, since the server keeps no list of the keys it made and cannot tell a key lost from one it never made: put that key back from a copy, or, when there is none, restore the store from a backup made before tenancy was turned on and turn tenancy on again.
- **A rotation between `P1` and `E`** (the key `P1` names moved to `previous/`, a new signing key) no longer stops the step: `complete_enable` accepts a `P1` whose key id is still trusted on the platform chain, and `E` names the key `P1` names.
- **The platform chain is never pruned.** A platform chain whose `P1` is not kept has no record that names its key, so every key would be refused `platform_key_mismatch` and the store could not start again. No route, timer or tenant retention path names the platform chain (`platform` is not a tenant name a request can carry), and the store refuses a prune of it outright (`chains::refuse_platform_prune`, in both stores' retention views). Binding the key to what a prune leaves is a hard precondition of any retention of the platform chain.
- **The SQLite start's step** runs once the signer runs, before the timers and the routes, and asks for a checkpoint of both heads.
- **The platform key is held from the tenants.** Its `kid`s join the platform's own, at start and at every tenants or keys reload, so no tenant may claim one (part one's contest). A platform key that is a `kid` of the default tenant or of the store's own chain is `platform_key_shared`, and so is one of a tenant's key read for the start while the platform chain's first record is not written; once that record names the key, the key is the platform's and a tenant that claims it is refused instead (`tenant_key_shared`). A takeover holds it against every tenant's key in force too.
- **Whether the database holds the platform chain** is read from the store's tenancy facts (a row or an anchor of it), by the full rollback check and by the takeover's judgement alike. The full check reads it before its loader can install a key, and a leader can write `P1` in between; so when it would call the platform chain's absence a rollback, it reads the facts again and judges the chain the database now holds. The listing of the tenant chains (`tenant_chains`) names no platform chain, since `platform` is not a tenant name; reading the platform chain from it took a platform chain the sink attests for one the database lost, a rollback, at every takeover once its first checkpoint was shipped.
- **The key is installed as a pair.** The platform chain's signer is set, then its trust; when the trust is refused, the signer is taken off and the trust in force before is put back as it was (setting the signer had added its key to the trust), so the chain never has a signer without its trust, and a refused key stays untrusted. When the install replaced a key, the chain is then left with no signer and its old trust: it fails closed, and the old signer is not put back. The rollback check's loader runs only when the platform chain trusts no key, the same test the check itself uses.
- **Crash points.** `complete_enable` takes a hook at three points (before P1, after P1, after E). The server's test hook stops the step at each; the next start reads the state back from the chains and finishes it, writing each record once. An append whose outcome is not known is read back by id; when it cannot be told, the start is refused `tenancy_enable_unknown`.

**Not built yet** (each is for a later step of section 6, and none is reachable): the `tenancy_store_state` gauge; `/readyz`'s `checks.platform_chain`; the platform writers and the promotion record in the platform chain (3.5); `audit verify --platform`. Also:

- A takeover that writes E appends to the default chain while its bound may be full; the append then fails and the node steps down, to try again at the next election.
- With tenancy off, a store that is not enabled is not judged for a platform chain: a database restored to before the enable is caught by the default chain's own reference.
- `attenuo audit single-writer` refuses a file whose `min_reader_version` is 2, so a latch found on an enabled store cannot be acknowledged until the shipped reader is 2.
- A takeover refused after it installed the platform key does not put the old key back; the next takeover reads it again.
- A Postgres commit whose outcome is not known (exit 4) is not tested against a real server.
- A standby that holds a platform key rotated after its start does not take over while the sink's newest checkpoint of the platform chain is signed with the new key: it refuses as unjudged and must be restarted to read the key again.
- The key read at a reconnect (for a node that started while the store was pending) runs on the lease thread. It is a file read: a Vault source has its key pinned, so a node installs it at its start or does not start, and the loader never runs for it.
- A tenant's key directory is not checked for its mode, its owner or a symbolic link, as the platform key's is.

Tests, against the names in 3.11: `a_start_with_tenancy_on_refuses_a_store_not_enabled`, `a_start_with_tenancy_off_refuses_a_store_enabled_for_it`, `a_missing_platform_key_after_the_first_record_refuses_the_start`, `another_platform_key_refuses_the_start`, `the_default_tenants_key_is_not_the_platform_key`, `tenant_rows_without_a_marker_refuse_the_start`, `a_marker_that_differs_from_its_records_refuses_the_start`, `a_stop_between_the_steps_is_finished_by_the_next_start` (the crash table), `a_vault_platform_key_is_pinned_and_never_made`, `the_platform_keys_kids_are_held_from_the_tenants`, `a_tenant_cannot_sign_with_the_platform_key_at_a_start`, `each_rule_refuses_on_its_own`, `a_key_rotated_between_the_records_finishes_the_step`, `a_key_found_where_the_step_makes_it_is_checked`, `a_platform_chain_without_its_first_record_refuses_every_key`, `a_key_taken_up_is_logged_with_its_kid`, `a_platform_key_directory_others_may_change_refuses_the_start`, `a_platform_key_mounted_as_a_secret_is_taken`, `a_tenants_key_is_not_the_platform_key_at_a_start` and `a_platform_key_whose_trust_is_refused_leaves_no_signer` (`tenancy/platform_tests.rs`); `the_platform_key_directory_is_made_private_and_synced`, `a_platform_key_directory_others_may_change_is_refused`, `a_platform_key_file_or_retired_keys_directory_others_may_change_is_refused`, `a_platform_key_directory_in_a_directory_others_may_change_is_refused`, `a_platform_key_directory_swapped_after_the_check_gives_none_of_its_files`, `a_platform_key_directory_of_linked_files_is_read` and `a_key_file_made_meanwhile_is_kept` (`tenancy/keys_tests.rs`); `a_takeover_finishes_turning_tenancy_on_before_its_promotion` (a key made at the takeover, a node without it stepping down, a platform chain behind its reference), `a_standby_with_tenancy_off_refuses_a_store_enabled_meanwhile`, `a_standby_started_before_the_enable_finished_takes_over` (at its takeover, and at a reconnect before it) , `a_standby_with_the_old_platform_key_does_not_take_over_unjudged`, `a_takeover_judges_the_platform_chain_under_the_key_it_reads` and `a_platform_chain_born_during_a_standbys_check_is_no_rollback` (`tenancy/cluster_tests.rs`); `the_platform_record_names_a_head_the_default_chain_holds`, `the_records_carry_the_markers_subject_and_form` and `a_first_record_naming_a_head_older_than_the_mark_is_refused` (`enable/tests.rs`); `the_platform_lane_survives_every_tenants_reload`; the conformance cases of `cases/tenancy.rs` on every store, `a_prune_past_the_records_keeps_the_store_enabled`, `a_first_record_naming_another_head_is_refused`, `a_first_record_found_may_name_an_older_head`, `a_default_row_between_the_records_is_kept`, `records_not_in_the_servers_form_are_refused`, `a_head_past_the_chain_or_pruned_is_judged_as_found`, `a_first_record_planted_on_a_store_pruned_before_the_mark_is_refused` and `the_platform_chain_is_not_pruned` among them; the command's tests on SQLite (`sqlite/enable/tests.rs`, `a_dry_run_writes_nothing` and the shipped reader refusing a marked file among them) and on Postgres (`tests/postgres/enable.rs`, `the_runtime_role_cannot_write_the_marker`, `the_command_refuses_while_the_migration_lock_is_held`, `a_first_record_the_runtime_role_plants_is_checked` and `an_anchor_the_runtime_role_plants_does_not_stand_for_the_default_record` among them); and the source test `no_server_code_writes_the_tenancy_marker`.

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

**The chain meta travels with the export.** An offline verifier cannot know where a chain turns from v1 to v2 or where it starts. An export of a tenant chain or the platform chain (`/t/{tenant}/admin/audit/export`, `/admin/platform/audit/export`, `audit export`) has the header `format = "attenuo-audit-export-v3"` with `chain: {tenant, genesis_version, base_seq, v2_from_seq}`, and `audit verify` reads it; the default chain's export keeps its current format byte for byte. The SDK verifiers (Python and TypeScript) know only v1 checkpoints today; they learn v2 checkpoints, mixed chains and the v3 header in 13c-10. The console has no verifier of its own: its verify button calls the server's verify route (`view-verify.js`) and shows the sections the server reports, so it needs only the labels.

**Why a v1 section is still bound to its tenant.** Its rows carry no tenant and its genesis is the global one, so two imported chains could swap their v1 sections in the tables. Their checkpoints cannot follow: they are signed by the source's key, which only that tenant holds (part one's contest refuses a `kid` on two chains, and the store refuses one key on two chains). From the first v2 checkpoint on, the signed payload names the tenant and its head hash covers the whole v1 section.

**Migration test.** `migration_19_loosens_chain_meta_and_rewrites_no_row` (both stores, `pg_relation_filenode` on Postgres), and every existing tenant chain test passes unchanged.

**As built (schema 19).** Where this section left a choice open, or the code differs:

- **The Postgres genesis.** `tenant_genesis` stays `IMMUTABLE` and unchanged: it reads no table, so it cannot see a row's version. The head trigger (`tenant_audit_head_start`) starts a version 1 chain itself, at `base_seq`, on `GENESIS_HASH` or on the anchor's boundary at `base_seq`, and only for a member of the owner's role.
- **The SQLite migration copies `chain_meta`.** SQLite cannot add the form `CHECK` to a table, so the step copies `chain_meta` into a table of the new shape: one row per tenant chain, a few bytes each. No other row is rewritten (`migration_19_rewrites_no_row_of_a_chain`: the WAL frames stay flat as a chain grows tenfold). Postgres adds the column with a constant default and rewrites no table.
- **What keeps an imported section the import's on SQLite.** With no roles, the guard is the order of writes: `chain_meta` is written once; an imported anchor is taken only before any row; and a checkpoint below `v2_from_seq` is refused once the chain has a row at or past it. A checkpoint's version is not stored (it follows from its seq), so a writer of the file can still put one below `v2_from_seq` while the chain has no row of its own; verify reports a bad signature. The start refusal of a version 1 chain with no import marker (`tenant_import_unrecorded`) comes with the import command.
- **The store signs nothing of the imported section.** The newest checkpoint the chain engine reads is floored at `v2_from_seq - 1`, so the bound of an append counts from the imported head and the signer's first target is the tenant's first own record. A checkpoint of an imported head (`chain_checkpoint_signed` while the head is below `v2_from_seq`) and a prune whose boundary is below `v2_from_seq` are refused with `ChainNotServed`. A prune through the first version 2 checkpoint or later takes the imported rows with it, and its anchor names the newest imported anchor as the previous one.
- **Imported anchors are stored as the source held them**, `done` with their `shipped_at`; an import of an anchor that is still deleting is refused. The Postgres readers trust a `done` anchor as they do a native one, so reads start above `base_seq`.
- **What a key given has to authenticate.** `chain_import` refuses an empty set of keys, and an import whose head has no version 1 checkpoint that verifies under the keys given (no checkpoint at all, or entries past the last one): every imported entry is then covered by a signature of a key given, not by the hash chain alone. A verify of the import that fails for any other reason is refused too. The checks before the verify each give their own reason, so a refusal says what was wrong.
- **The source's keys count for the imported section only.** A chain's trust holds a source's keys apart from its other keys (`CheckpointTrust::with_source_keys`): a version 1 checkpoint or anchor they signed counts, and a version 2 one, which names the tenant, does not, in every verify (`CheckpointKeys`) and in every Postgres read that keeps to the chain's trust. The mark wins: a key held both for every row and as a source's vouches for version 1 rows only, whichever was given first, and adding or leaving out the source's keys changes nothing else of the trust (a key of the store's own chain under a ceiling keeps it). The store's own chain is given no source key, and `CheckpointKeys::entries`, which the Postgres store reads its keys from, leaves out a key marked as a source's. Every store refuses as a chain's signer a source's key of the chain or a key that signed a row of its imported section, and refuses a trust that holds such a key for every row (`chains::refuse_source_key_promoted`, in `chain_set_signer` and `chain_apply_trust`); the keys of the section are read from the store, so this holds before the chain is given the source's keys and after a restart. The mark itself is kept in memory: every start and reload must give the source's keys again, which is the import marker's job (section 4.2); until it does, the section is not checked and its prunes are refused. A chain with no keys of its own uses the store's trust and signer, so a chain with an imported section is given keys of its own, and the store is not given a source's key for every row (once own keys are required, `chain_check_kids` refuses it). The cross-checks of shipped items (`cross_check`, `cross_check_anchors`) and the check of a prune's anchor in `attenuo audit prune` take the default chain only and refuse a row that names a tenant; `attenuo audit verify --tenant` takes no chain form and no mark, so it is given no source's key. `chain_import` is given the source's keys alone, taken out of band (not from the source's file), and refuses an import that a key the chain already trusts for its own rows, or its own signer, signed (`refuse_own_kid`): such a key would vouch for the tenant's own section too. The import command refuses that earlier (`key_shared`, section 4.2); note that the store's own key cannot be given to a tenant's chain at all once own keys are required (`chain_check_kids`), so a store cannot import its own default chain into one of its tenants.
- **What the store cannot check is neither pruned nor exported.** Every store refuses a prune of an imported chain (`ChainNotServed`) while a checkpoint of its imported section, or an imported anchor while the chain has no anchor of its own, does not verify under the keys it trusts for the chain, or while the checkpoint of its imported head, at `v2_from_seq - 1`, is missing and the chain has no anchor of its own. The check is in the chain engine's `prune_prepare`, which every prune runs (`PruneTx::refuse_imported_unverified`, with no default); on SQLite, which checks no signature elsewhere in a prune, this is what stops the first prune from deleting a checkpoint a writer of the file planted. An export whose range starts below `v2_from_seq` is refused the same; one wholly at or above it goes on, since nothing of the imported section is in it: its entries and checkpoints are the tenant's own, and the anchor in its header, when there is one, is the tenant's own (a prune's boundary is never below `v2_from_seq`, and the newest imported anchor is at or below `base_seq`, more than one below the range). A source test pins both checks (`every_prune_and_export_checks_the_imported_section`). Once a prune takes the imported section, its checkpoints are gone and the imported anchors no longer start the chain, so a prune or an export no longer needs the source's keys; a full signed verify of the chain still does, as long as the imported anchors are kept, since it verifies every anchor (`imported_chains_an_imported_section_the_store_cannot_check_is_never_left_out`, every store).
- **The stuck state.** While the chain's trust lacks the source's keys (or holds keys that do not verify the section), the tenant's prunes, manual and automatic, are refused and its chain grows; appends, signing, reads, the verify and the export of the tenant's own section go on. The owner's way out is to give the chain the source's keys for its imported section. Nothing in the product sets them yet: the import marker will (section 4.2), and nothing calls the import before it. A source whose keys are lost leaves the section unjudged for good, and the chain's prunes refused for ever: no product path drops an imported section in this release.
- **The form is kept in range by the tables.** On both stores an imported chain has at least one imported row (`v2_from_seq > base_seq + 1`) and an imported head of at most 2^48 (`IMPORTED_HEAD_MAX`; `v2_from_seq <= 2^48 + 1`), which leaves the tenant more than 2^62 seqs of its own; `chain_import` refuses a longer source, and `ChainMeta` (whose fields are private) holds every value it makes to the same rules, so one before `v2_from_seq` never wraps. The `platform` chain is never imported (`genesis_version = 2 OR tenant <> 'platform'`, and `ChainRef::with_meta`). What remains: a version 1 row with no rows of its chain stops that tenant's own records until it is removed, whatever its seqs (its first own record would be in the imported section). On Postgres only the schema owner can write such a row; on SQLite anyone who can write the file can, as they can make any row.
- **A forged imported section on SQLite.** A writer of the file can give a tenant that has no chain yet a version 1 `chain_meta` row and rows that name no tenant, and wait for the store to write the tenant's first record at `v2_from_seq` and sign over them. With the triggers in place, that first row is refused until the imported head has a checkpoint (`a_forged_imported_section_holds_up_the_tenants_first_row`). A checkpoint added by hand with the right hash lets the store's rows go on, and the store's first version 2 checkpoint then signs over the forged rows; but a verify reports the hand-made checkpoint unless a key the chain trusts for that section signed it, and while it does not verify, the store refuses every prune of the chain and every export that reaches into the section, so it is never deleted or archived as checked. A version 1 checkpoint that does verify needs a source key the chain trusts over the same hash: a copy of a genuine imported section into a tenant whose chain trusts that source. A writer who also drops the triggers is stopped by nothing in this step: only the start check of the import marker (`tenant_import_unrecorded`, with the import command) refuses a version 1 chain the import did not record. That check is an open precondition of turning tenancy on ([threat model](../spec/threat-model.md), residual risks: imported audit chains).
- **Repeated checkpoint rows on SQLite.** Migration 18's `tenant_checkpoints_once` ignored any row at a seq that had one; this step makes it again so that it ignores a row that names the same hash only, and gives `tenant_checkpoints_insert` the opposite condition. A repeated row naming another hash is then refused, and one naming the same hash ignored, whichever trigger SQLite fires first (`a_repeated_checkpoint_is_ignored_only_when_it_is_the_same`).
- **The memory store keeps no imported chain:** `chain_meta` answers the native form for a chain it holds and `chain_import` is refused (`ChainNotServed`).
- **Refusals** of the import are `ChainNotServed` with the reason: a tenant that holds any row of a chain, the default tenant, an empty import, no key given, a gap, a head past `IMPORTED_HEAD_MAX`, a record that names a tenant or is of a later record format, two records with one id, a version 2 checkpoint or anchor, a checkpoint below the newest anchor, past the head or repeated, an anchor through seq 0, out of order, still deleting or with its prune record at or below its boundary, a source that does not verify under the keys given, or a head with no checkpoint that does. Nothing is written.
- **Postgres needs the owner.** The import writes the imported section, which only the owner's role may write, so it runs on a connection of the owner (the command that calls it logs in as the owner, as `enable-tenancy` does). It takes the handle's write gate for the tenant.
- **Not in this step:** the rollback check of the server is not yet aware of the chain's form (it reads a tenant's chain as native), the import marker and `tenant_import_unrecorded`, the export's v3 header, and the SDK verifiers.
- **Tests.** Conformance (every store): `imported_chains_*`, seven cases, whose refusals each check their reason; SQLite: `imported_chain_tests.rs` and `migration_19_keeps_every_row_and_each_chain_native`, `migration_19_rewrites_no_row_of_a_chain`; Postgres: `an_imported_section_is_written_only_by_the_owner`, `migration_19_loosens_chain_meta_and_rewrites_no_table`, and the five new guard functions in `a_replaced_guard_function_is_refused_at_open`. Two existing tests changed: the version 1 `chain_meta` rows they used as refused are now a valid form, so they check the forms that are still refused; and on SQLite the chain guard of this step now fires before migration 18's entry hash guard, so the guard test reaches the entry hash guard with a row that passes the chain guard.

### 4.2 `attenuo tenant import`

```
attenuo tenant import --from SOURCE.sqlite --as TENANT --jwks SOURCE-JWKS.json
    --config TARGET-attenuo.toml (--db TARGET.sqlite | --url URL [Postgres options])
    [--operator NAME] [--dry-run] [--json] [--batch-rows N] [--max-rows N]
```

The source is a stopped single-tenant server's SQLite file at this build's schema (open it once with this build first). A Postgres source is not in v1 (owner question Q4). The target is SQLite or Postgres, enabled for tenancy, all its servers stopped. Until 13c-8 the command answers `refused: not_available`, as `enable-tenancy` does.

**The source is hostile.** It comes from another party and is read as such: opened read-only (`SQLITE_OPEN_READONLY`, `query_only`, no extension loading, `trusted_schema = OFF`), its triggers and views never run, its rows decoded by the same codec that refuses a row not re-encoding to its bytes (`entry_from_row`), and every limit below checked before a row is copied. `--jwks` is the operator's statement of which keys signed the source; it is checked against the source, never the other way round.

**Checks before anything is written** (exit 2, nothing written):

| Code | Refused when |
|---|---|
| `bad_name` | `TENANT` is not a tenant name (`TenantId::parse`; `default` and `platform` included) |
| `in_use` | source or target fence held; Postgres target with a live lease |
| `source_has_tenants` | the source has a row in a tenant table, or a `tenancy` marker |
| `latched` | the source has a single-writer marker |
| `live_leases` | the source holds a lease not revoked and not expired at the later of the source's newest record time and now (count printed); a source whose clock was set back cannot hide a live lease |
| `too_large` | more rows than `--max-rows` (default 50,000,000) in any copied table, or a record, approval or notice over the store's own size limits (the record limit of the chain engine) |
| `bad_record` | a row below the import's `v2_from_seq` carries a `tenant` member (it claims a tenant, which no v1 record of a single-tenant store does), a row does not decode and re-encode to its bytes, or a copied row names a tenant other than `default` |
| `future_record` | a record, checkpoint or anchor time more than 5 minutes after now |
| `pending_approvals` | the source holds a pending approval |
| `source_unverified` | the source's chain does not verify with `--jwks` (hash chain, checkpoints, anchors), as `store import` |
| `target_not_enabled` | the target is not enabled for tenancy |
| `tenant_exists` | the target holds anything of `TENANT`: a `chain_meta` row, a row with that tenant in any tenant-keyed table, cursors, notices, pending records, or an import marker of another source |
| `tenant_name_retired` | `tenant_names` says `retired` for it |
| `keys_missing` | `--jwks` lacks a `kid` that signed a retained checkpoint or anchor of the source (the `kid`s are listed), or holds a private key |
| `key_shared` | such a `kid` is the target's `[issuer]` key, the platform key, another tenant's, another import's, or the tenant's own (its signer or a key it trusts for its own rows); the store refuses the last again (`refuse_own_kid`, section 4.1) |
| `uuid_collision` | an id of a copied table whose key is global (leases, approvals, budget charges, bindings) already exists in the target under any tenant (table and the first ten ids printed). Audit record ids are not in it: they are unique per chain, `(tenant, record_id)`, so a record id the target holds under another tenant does not collide and is not a leak; `GET /t/{tenant}/admin/audit/records/{id}` already reads within its tenant |
| `event_id_collision` | an open notice's `event_id` exists in the target |

**What moves and what does not.**

| Source | Target | Moved? |
|---|---|---|
| `audit` rows above the newest anchor | `tenant_audit (TENANT, seq)`, rows as stored, same seqs | yes |
| `checkpoints`, `audit_anchors` | `tenant_checkpoints`, `tenant_audit_anchors` (v1) | yes; anchors through the anchor guard's branch for imported anchors (schema 19, section 4.1: the owner's only on Postgres, before any row of the chain); the guard stays on |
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

**One transaction.** The copy, then in the same transaction: each copied table's digest read back (without the `tenant` column) equals the source's; the signed verify of `TENANT`'s chain read back gives the source's head, entries, checkpoints and anchors; every trigger is enabled; the source did not change. Then `audit_meta` gets `tenant_import:<TENANT>` = `{"state": "done", "source_head_seq": ..., "source_head_hash": ..., "source_digest": ..., "source_kids": [...], "source_jwks": {...}, "operator": ..., "at": ..., "tenant_record_id": "<uuid>", "platform_record_id": "<uuid>"}` (owner-only and never changed, 3.2) and the transaction commits. `--dry-run` rolls back there. Exit codes: 0 done (or the same source already imported, found by its marker and digest), 2 refused, 3 failed after it began writing (rolled back, nothing kept), 4 commit not confirmed (Postgres: run it again; the marker answers), 1 other error.

**Crash.** One transaction, so a crash keeps all or nothing; a commit whose answer was lost is read from the marker.

**The source's key verifies the imported section only.** The `--jwks` keys that signed the source's retained checkpoints and anchors are kept, public part only, in the import marker (`source_jwks`), which the owner's role writes once (3.2); no file holds them, so a tenant directory cannot add one. They are trusted for checkpoints and anchors below `v2_from_seq` of `TENANT`'s chain and for nothing else: never in the tenant's token verifier, never in its JWKS, never a signer. Part one's contest counts them as claims of `TENANT` (a `kid` another chain holds is `key_shared`). The tenant must have a new signing key of its own; reusing a source key as the signer is refused at load (`tenant_key_imported`), so a stolen copy of the source's key can sign nothing the tenant serves.

**The first v2 record is `tenant.import`.** At `TENANT`'s first load after the import, before any other append of its chain, the leader writes `tenant.import` at seq `v2_from_seq` of the tenant chain and a twin in the platform chain, both naming the source head seq and hash, the source digest, the source `kid`s and the operator, with the two record ids of the marker. Until both exist the tenant is held (`tenant_import_pending`, part one's hold): no route, no worker. Each start checks the pair against the marker (`tenant_import_mismatch`).

**After the import.** The operator adds `<directory>/<TENANT>/tenant.toml` (the source's agents, PEPs, IdPs, upstreams, policies, notifiers and sinks, rewritten as a tenant file) and a new signing key in the tenant's key place. At the next tenants reload or start, the chain is judged under the imported keys below `v2_from_seq` and the tenant's keys from it (part one), and `tenant.import` is written. Tokens of the source do not verify at the tenant: agents must get new tokens from `/t/<TENANT>/token` (section 8). The CLI prints these steps after a dry run.

**Hostile-source tests.** `a_source_with_a_clock_set_back_still_shows_its_live_lease`, `a_v1_record_claiming_a_tenant_is_refused`, `a_record_from_the_future_is_refused`, `a_source_past_the_row_bound_is_refused_before_any_copy`, `a_source_trigger_never_runs` (a source with a trigger and a view that would write), `an_imported_key_never_verifies_a_token` and `an_imported_key_as_the_tenants_signer_is_refused`, `a_tenant_with_an_import_marker_is_held_until_both_import_records_exist`.

**Tests.** Import of a pruned SQLite source into SQLite and into Postgres verifies under the source key (`a_pruned_single_tenant_store_becomes_a_tenant_and_verifies_under_its_key`); `a_uuid_collision_is_refused_and_nothing_is_written`; `a_dry_run_writes_nothing`; `a_source_with_a_live_lease_is_refused`; `the_tenants_next_record_is_v2_and_its_checkpoint_covers_the_import`; `an_imported_chain_needs_the_tenants_key_to_be_served`. Cross-tenant: after importing A, `a_tenants_reads_never_yield_another_chains_row` with an imported A and a native B holding the same records (ids kept); `swapping_two_imported_v1_sections_fails_verify` (written past the guards); `an_import_never_writes_a_row_of_another_tenant` (row counts of B and the default before and after).

**Mutations.** Standard 1 (the existence check without its tenant filter: `tenant_exists` misses rows, `an_import_into_a_used_name_is_refused` fails); standard 2 (rows copied with `tenant = 'default'`: the cross-tenant counts test fails); standard 5 (v1 checkpoints verified under the platform's or the `[issuer]` key: `an_imported_chain_needs_the_tenants_key_to_be_served` fails); the anchor guard left off after the insert (`every_trigger_is_on_after_an_import`); `user_windows` copied (`windows_and_spans_are_not_moved`); the chain trigger's "no tenant below `v2_from_seq`" dropped (`a_v1_row_above_v2_from_seq_is_refused`).

### 4.3 `store import` of tenant chains

`attenuo store import` gains `--jwks-dir DIR`: one JWK Set per chain other than the default, named `<tenant>.json` and `platform.json`. It copies `chain_meta`, `tenant_audit`, `tenant_checkpoints`, `tenant_audit_anchors` (each tenant's anchor guard off for that insert only, as the default chain's), `tenant_export_cursors`, `tenant_names`, the `tenancy` marker, the `tenant_import:*` markers and `min_reader_version`; builds `tenant_audit_heads` at each chain's head; verifies each chain under its own JWK Set in the same transaction. The `tenant_chains` refusal (`sqlite/import_source.rs:418`) and the `tenancy_enabled` refusal of 3.2 go; a chain without its JWK Set is refused with `keys_missing`. Everything else is ADR-0037's import, unchanged. Tests: an enabled SQLite store with two tenants, one imported (v1), and the platform chain, moved to Postgres, verifying chain by chain; mutation "a tenant chain verified under the default keys" fails `store_import_verifies_each_chain_under_its_own_keys`.

### 4.4 The name-reuse guard

- **Rule.** At a start and at each tenants reload (the leader on Postgres; any start on SQLite), with D the set of tenant directories found (enabled, disabled and unreadable ones):
  - a name in D with no row: insert `served`;
  - a name in D whose row is `retired`: the tenant is refused (`tenant_name_retired`, in its `last_error`, the others load), unless `[tenancy] reuse_names` lists it with the right confirmation (below);
  - a `served` row not in D: nothing changes. A directory that is missing (a mount that failed, a deploy that lost a file, a typo) means "not served" only; the name stays the old tenant's, and its directory coming back serves it again with all its rows.
- **Retiring is explicit.** `POST /admin/tenants/{tenant}/retire` (platform admin, `ScopeKind::Platform`, leader only), with a `reason` of 1 to 500 characters, is accepted only for a tenant that is disabled or has no directory. In one change unit of the platform chain (on SQLite: the record first, then the rows) it writes `tenant.retired` in the platform chain, sets the row `retired`, and marks the tenant's export cursors inactive (PR 12's owed route, not a delete: the rows stay for audit). A last `tenant.retired` record is appended to the tenant's own chain first, so its history ends with why. A retired tenant's chain can still be read and pruned by the platform.
- **Reuse is for the same party only.** The docs and the reload's message say so: a name is reused to bring the same tenant back, never to give it to someone else (a new party gets a new name). `reuse_names` entries are `{name = "...", confirm = "<digest>"}`. The refused reload prints, and `tenant_name_retired`'s `last_error` holds, the counts of everything the name would take over and a digest of them: chain head seq and entries, live leases, pending approvals, `lease_sessions`, budget counters, user windows, open notices, active export cursors. Only an entry whose `confirm` equals the digest of the counts now is taken; any change in between makes it stale. On top, the tenant's keys must verify the old chain's newest checkpoint (or anchor) of the name, so only a holder of the old tenant's key can take its rows back (`tenant_name_reuse_keys`). Then the row goes `served` and `tenant.name_reused` is written in the platform chain and the tenant's chain with the counts.
- **Records.** In the platform chain. On Postgres the rows change in the reload's change unit (3.5), so the record and the rows commit together. On SQLite the rows change after the record; a crash between is put right by the next start, which reads the record back.
- **Postgres: reuse and repair are owner steps (changed design).** The server runs as the runtime role, and `tenant_names_guard` (3.2) refuses that role any move from `retired` to `served`. So on Postgres the server cannot carry out the reuse above, and no start can repair a row back to `served`:
  - Retiring works as written, since the runtime role may move `served` to `retired`, and the record and the row commit together, so a crash leaves nothing to repair.
  - Serving a retired name again is done by an operator holding the schema's owner role. In one transaction they `SET LOCAL attenuo.scope = 'platform'`, check the confirmation and the keys as above, append `tenant.name_reused` to the platform chain and to the tenant's chain, and set the row `served`. The server's reload on Postgres only checks a `reuse_names` entry and, when it is current, refuses with a message that names the owner step; it never writes the row.
  - A row whose state disagrees with the platform chain's newest record for the name is reported at start (in `last_error` and the readiness check) and not changed by the server. Putting it back to `served` is the same owner step; putting it to `retired` the server does itself, as for a retire.
  - Under FORCE row-level security an owner transaction that skips `SET LOCAL attenuo.scope = 'platform'` updates 0 rows without an error, so the owner step checks that exactly one row changed.
  - The crash repair by reading the record back stays SQLite only.
- **Hygiene.** A start warns when `reuse_names` lists a name that is not `retired`, so the list does not stay a standing bypass. `tenant_name_reuse_refused_total` counts refusals.
- **Concurrency.** Taken under the tenants reload's lock; standbys only read the table.
- **Tests.** `a_retired_tenants_name_is_refused_after_a_restart`, `a_missing_directory_never_retires_a_name`, `retire_needs_a_disabled_or_absent_tenant`, `retire_marks_the_export_cursors_inactive_and_records_it_in_both_chains`, `reuse_names_needs_the_current_confirmation`, `reuse_names_needs_a_key_that_verifies_the_old_chain`, `a_disabled_tenant_is_not_retired`, `an_unreadable_tenant_directory_is_not_retired`. Mutation: the start does not read the table (only the reload does): `a_retired_tenants_name_is_refused_after_a_restart` fails; a missing directory retires the name: `a_missing_directory_never_retires_a_name` fails.

### 4.5 A tenant's readiness

`GET /t/{tenant}/admin/readyz` (viewer, `ScopeKind::Tenant`) answers `200` or `503` with `{"status", "checks": {"keys", "chain", "approval_notifier", "lease_notifier", "export", "checkpoint_lane"}}`, each `ok`, `degraded`, `held`, `nokey` or `off`; no other tenant is named. `GET /admin/tenants` gains `ready` per tenant (platform admin). `/readyz` stays the platform's and the default tenant's (D14). Cross-tenant test: `a_tenants_readyz_is_unknown_to_another_tenants_operators`; mutation 3 (the tenant taken from the credential) fails it.

### 4.6 The egress check below TLS

Today an own listener is detected after the connection, and over `https://` after the whole handshake (`OwnListenerLayer`, `tenancy/egress.rs:637`; the test `over_tls_an_own_listener_may_see_a_handshake_but_never_a_request`, `tenancy/workers_tests.rs:1120`).

- **The change.** `Egress::apply_for(builder, origin)` binds a client to one origin (scheme, host, port). Its resolver drops every resolved address that is an own listener at that port, counting an unspecified bind as every local address (`OwnListeners`), before the client connects, so no TCP connection to an own listener is opened. `check_target` refuses a literal address and port that is an own listener, and refuses a URL whose origin is not the client's.
- **Clients per origin.** Every tenant client (JWKS, SPIFFE bundle, upstream, notifier, export) is built per origin; a JWKS location learnt from a discovery document gets a client of its own origin, cached by origin.
- **Second layer.** `OwnListenerLayer` stays.
- **Test.** The handshake test becomes `an_own_listener_sees_no_connection_from_a_tenant_client` (the listener counts accepted TCP connections, plain and TLS). Mutation: the resolver's own-listener filter removed fails it.
- **Metric.** `egress_own_listener_refused_total{stage="resolve"|"target"|"connect"}`.

**As built.** The design above, with these differences:

- **Clients per set of origins, not per origin.** `Egress::for_urls(tenant, urls)` binds one client to the origins of the URLs known when it is made: a notifier, an export sink, and one client for all of a tenant's upstreams. The key sources of one tenant state share one set from `Egress::for_fetches(tenant)`; each source takes a handle with `ClientEgress::for_source`, which adds the origins its entry names (uncounted) and learns at most `MAX_LEARNT_PER_SOURCE` (4) more, such as a discovered `jwks_uri`, logging (once a minute per tenant) when it is full. Each call makes a new set, so no two tenants share one. A learnt origin lets a client send only where `egress_allow` already allows.
- **Own addresses.** `OwnListeners` holds the listeners and `[tenancy] own_addresses`. A listener counts at its own address, and one on the unspecified address at every address of this host's interfaces, read once before the first check and then every 5 seconds by a thread of its own, never on a request. A failed read keeps the last good one for 30 seconds; with no read, or none within 30 seconds (reads failing, or the thread gone), every address counts as this host's (fail closed). An `own_addresses` entry counts at any port, since the server cannot see how a load balancer or a NAT maps ports. For own addresses only, IPv4-mapped and NAT64 (`64:ff9b::/96`) forms are read as the IPv4 address they carry; an `egress_allow` range keeps its literal meaning.
- **No proxy.** `ClientEgress::apply` also sets `no_proxy()`; a test runs each client kind in a process of its own with the proxy variables set and counts no connection to the proxy.
- **One text for a tenant.** A refusal reads only "refused by the egress rule" wherever a tenant sees it; the reason goes to the platform's log, at most one line per tenant, stage and kind (own or not) a minute.
- **Upstreams.** The proxy checks its upstream URLs once, when it is mounted; after that only the resolver and the connect layer check them.
- **Built for every key source.** A tenant state whose key sources are not all bound to its tenant is not built; the load-time checks of a `tenant.toml` run under the same rule.
- **Tests.** `a_name_that_resolves_to_an_own_listener_opens_no_connection`, `a_mixed_answer_keeps_only_the_addresses_that_are_not_own`, `with_the_interfaces_unread_a_wildcard_listeners_port_is_refused_everywhere`, `own_addresses_are_refused_at_every_port`, `no_tenant_client_takes_a_proxy_from_the_environment`, `a_refused_send_reads_the_same_whatever_the_reason`.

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

**As built (schema 20).** Where this section left a choice open, or the code differs:

- **The signed bytes.** A row of a tenant's or the platform's chain is signed under its own context, `attenuo-audit-key-ceiling-v2` (`KEY_CEILING_V2_CONTEXT`), over the JSON array `["attenuo-key-ceiling-v2", chain, kid, hex(public_key), ceiling]` (`KeyCeiling::signing_payload_in`). A default row keeps the version 1 context and bytes. The context and the tag both differ, so a signature of one form never verifies as the other. `KeyCeiling::verify_in(chain, keys)` takes the chain the reader expects: it refuses a row of another chain, a version 1 row read for a named chain, a version 2 row read for the default chain, a chain named `''` or `default`, a key the reader's keys list (it is not retired), a row signed by the key it caps, and a row signed by a key the reader holds as a source store's.
- **Every read names its chain.** The default chain's reads (`verified_ceilings`, `ClusterStore::key_ceilings`) take `chain IS NULL`; a chain's reads (`verified_chain_ceilings`, `ClusterStore::chain_key_ceilings`) take `chain = $1`. `verify_in` alone would keep the rows of one chain from counting for another, but not from taking the room of a read: a read takes at most 4,096 rows (`CEILING_ROWS_MAX`), in `kid` order, so without the filter other chains' rows could fill it. Past that room, the rows of the chain that sort later are not read, and the read logs it: the keys they would cap are not trusted (fail closed). A holder of the runtime credential can so fill a chain's own room and make its retired keys count for nothing, never for more.
- **What the guard checks.** `audit_key_ceiling_guard` caps a default row at the audit head as before. A chain row is capped at the head of that chain in `tenant_audit_heads`, read in the inserting transaction's scope. When that transaction cannot see the head (another tenant's scope, or no head), the row is refused, not capped to 0: a ceiling for a chain the writer cannot see is a mistake to report. A chain named `''` or `default` is refused, so the default chain has one spelling. The guard and the `chain` column catch mistakes only, and are no security boundary: `audit_key_ceilings` has no row-level security, and the runtime role sets its own scope, so it can store a row for any chain. The signatures and the readers' rules are the defence. The guard is compared with the migration's at start (`V20_GUARDS`), as those of schema 18 and 19 are.
- **Where the chain's ceilings come in.** `chain_apply_trust` on Postgres reads the chain's stored ceilings itself, verified under the plan's keys for every row (not its source keys and not keys under a ceiling). Every key under a ceiling in the plan is dropped first and taken again from the rows, so for one chain alone the trust is the same whether a node puts it in force while running, puts back a trust it read, or starts. Across chains a key can also go from one chain to another as each is given its keys (next bullet); a chain that lost a key that way to a chain that later dropped it trusts it again only at its own next put-in-force, while a node that starts gives it the key at once. Every way a trust is put in force (start, reload, takeover, put-back) goes through it, so the server needs no change. `CheckpointTrust` records whose seqs its ceilings are (`ceilings_of`): a trust's own ceilings count for a chain only when they are that chain's. A plan with the default chain's ceilings (the store's trust, put in force for a chain with no keys of its own) still leaves out every key under a ceiling. SQLite and memory keep `without_ceilings`: they store no ceilings.
- **Which keys a ceiling is given to.** Only to a key that signed a retained version 2 checkpoint or anchor of the chain at or below the ceiling, verified under the key the row names (`trust::tenant_signed_at_or_below`). A key that never signed a row of this chain (another chain's own, the platform's or the store's) gets nothing from a row naming it, even one signed by the chain's own key. A key this chain did use may since have moved: dropped here with no ceiling, then given to another chain, which may sign with it and later keep it listed as a retired key. Where one of the chains holds the key under a stored ceiling, which chain trusts it follows one order of claims, the same whichever chain is given its keys first: a chain that signs with the key; then a chain that lists it for every row and signed a retained version 2 row of its own chain with it ("used" it); then a chain that holds it under a stored ceiling; then a chain that merely lists it (in its trust with no row of its own signed by it, or as a source store's key). A signer and a chain that used the key have each shown the private key; a public key merely listed proves nothing (as for the keyring, where a public key planted among a tenant's retired keys refuses that tenant, never the one that signs with it). The runtime role cannot make a chain look as if it used a key: a row counts only when it verifies under that key, which takes the private key. It can make the reverse happen: the read of a chain's rows for "used" is the search for a retained row (next bullet), up to the chain's head, so 4,096 checkpoint rows naming the key with signatures it did not make, inserted above the key's newest real row, make the chain look as if it never used the key. That chain then merely lists the key, which is left out of its trust (logged, with the search's own log line), and its rows the key signed read as unsigned: fail closed, never a key trusted by a chain that did not use it. A chain pruned past every row the key signed merely lists it too.
  - The order holds against a chain that holds the key under a ceiling. Between chains with no ceiling the store relies on the keyring's rule, as before schema 20: a key that one chain lists for every row or signs with refuses another chain that lists it or is given it as its signer (`KeyOfAnotherChain`), whichever is given its keys second, so a key that moves as a signer to one tenant while another still lists it waits for the keyring to settle it.
  - This chain's stored ceiling leaves out a key that is the store's, another chain's signer, listed by another chain that used it, or under a ceiling of another chain whose name sorts first (`held_elsewhere`). It takes a key another chain merely lists, or holds under a ceiling with a name that sorts after this chain's, and that chain stops trusting it (`take_from_others`).
  - A chain whose trust lists for every row a key another chain holds under a ceiling takes it when it used the key, and the holder stops trusting it; one that did not use it has that key left out of its trust, logged, and keeps its other keys, and the holder keeps the key (`settle_contested`). The read of the chain's rows for this runs only when another chain holds the key under a ceiling; a store fault in it fails closed like the other reads.
  - A chain given the key as its signer may take it from another chain's ceiling: its signer step only lets the key through, without trusting it, and the holder stops trusting it when the signer's trust is put in force, which then trusts it. Until then a checkpoint the new signer signs for its chain reads as unsigned. A store fault in that trust step takes the key from the holder before the chain is left trusting its signer's key alone. A trust refused (for another key, or because it promotes a key of the imported section) leaves the holder the key, and the server then sets the refused chain's signer to none until its retry, so the holder, given its keys meanwhile, does not count it as another chain's signer.
  - Each key taken is logged for the chain that loses it, which stops trusting it before the taker's trust is put in force: a reader in between sees no chain trust it, never two. A chain that lost a key trusts it again at its next put-in-force once no chain with a stronger claim holds it, as a node that starts would.
  - A chain that merely lists the key ends the same in either order: without the key, with its other keys. Between chains that each hold the key under a stored ceiling and none lists it, the one whose name sorts first keeps it, in any order. Do not reuse a key across tenants: these rules decide only which chain loses the rows it signed.
  - The store's own keys are given before any tenant's at a start, so a chain's ceiling leaves them out; on a running node, the default tenant's keys reload is refused while a tenant's chain trusts one of the platform's new keys, under a ceiling or not, and at a takeover such a tenant fails closed and its keys are read again after the platform's (`platform_keys_win`), so its ceiling then leaves the key out.
  - A ceiling is also never given to a key held as a source store's key, or to a key that signed a row of the imported section. Each row left out is logged; the trust is not refused.
- **The search for a retained row.** It reads the rows that name the key, newest first, a page of 256 (`SCAN_MAX`) at a time, and passes over those that do not verify: the runtime role may insert a checkpoint at any retained seq that has none, with the true hash and any key and signature. It stops at 4,096 rows of each table (`RETAINED_SCAN_MAX`) and logs it, and the key is then left out (fail closed). A holder of the runtime credential can so make a retired key count for nothing, by filling more than 4,096 seqs between its newest real row and the ceiling, never for more. The later reload that records a ceiling should record it at the seq of the key's newest row that verifies, so no seq lies between the two.
- **Cost.** Each time a chain's trust is put in force, under the lock that holds the chains' keys still (`changing`), the store reads the chain's ceiling rows (at most 4,096) and checks each one's signature, then, for each key admitted so far, searches the checkpoints and anchors of the chain at or below its ceiling that name it. No index covers `kid`: each page reads the chain's rows at or below the ceiling and filters them, so a key with no row walks every retained checkpoint and anchor of the chain at or below the ceiling. An index on `(tenant, kid)` of `tenant_checkpoints` would make it a probe; it needs a schema step and is left for later.
- **A store fault while a chain's keys are given.** The server sets a chain's signer, then its trust; both read the keys of the imported section, and the trust reads the stored ceilings. A fault in either fails the chain closed, answered and logged; the trust it had is not kept. A fault in the trust step leaves the chain the new signer, which is the key the new keys name, trusting that key alone. A fault in the signer step leaves the chain no signer and no key: the new signer was not checked, and the old one may be a key the new keys dropped. So no key the new keys left out is trusted on, and the rows other keys signed read as unsigned until the keys are given again. The server does not retry a fault: the chain stays so until its next keys reload, a takeover or a start. Whoever can cause such a fault can so make a chain's older rows read as unsigned until its next reload, a denial of the kind a store outage already is. The runtime role cannot cause it by locking the tables these reads take: on `chain_meta`, `tenant_checkpoints` and `tenant_audit_anchors` it holds `SELECT` and `INSERT` only, and Postgres takes a lock that stops a read (`ACCESS EXCLUSIVE`) only for a role with `UPDATE`, `DELETE` or `TRUNCATE` (or `MAINTAIN` from version 17). The prune role holds `DELETE` on `tenant_checkpoints`, so a holder of its credential can.
- **A chain pruned past a key's rows.** After a prune past every checkpoint and anchor a key signed (the boundary checkpoint a prune keeps included), the key's ceiling has nothing to vouch for and the key is left out, logged, on the running node at its next put-back and on a node that starts. Nothing it signed remains in the store. An export made before the prune carries the checkpoints it signed: an export reads only the checkpoints that verify under the chain's trust then (`chain_checkpoints_between`), and `attenuo audit verify --file` checks a file under the JWKS it is given, not under the store's ceilings, so such a file verifies with a JWKS that still holds the key.
- **Which rows a capped key vouches for.** A version 2 checkpoint or anchor of the chain at or below its ceiling: a checkpoint's seq, an anchor's `prune_seq`. It never vouches for the imported section, and a source store's key keeps its own rule (version 1 rows only). A delivery row is signed with the store's key by the node that recorded it, and every read judges it under the store's trust, whose ceilings are the default chain's: on a tenant's chain a key under a ceiling counts for no delivery.
- **Merging.** The ceiling is the lowest of the rows that verify under the chain's keys now. Adding a row can only lower it. Dropping a key that signed the lowest row makes that row stop counting, so the ceiling can rise to the next row's, on a running node as after a restart; the two agree because both read the rows (the default chain instead keeps a running node's lower value). A key whose every row stops counting falls out of the trust, logged. So before a key that signed ceilings is dropped, each key it keeps under a ceiling must be signed again by a key that stays, at the lowest ceiling now in force: the later reload of a tenant's or the platform's keys must do that in the same change.
- **Recording a ceiling.** `ClusterStore::record_chain_key_ceiling(tenant, ...)` writes a chain row in the tenant's scope (`tenant_write`), so the guard sees the chain's head. It refuses the default tenant (`record_key_ceiling` writes those). A keys reload of a tenant or of the platform with a drop flag does not call it yet: its change unit (`begin_change_in`) is not built, and the default chain's unit (`ClusterChange`) has no tenant scope. Until it is, a dropped key of a tenant's chain counts for none of its rows (fail closed), as before.
- **The key of the table.** The primary key `(kid, signer_kid)` is dropped and the unique index `audit_key_ceilings_key` on `(COALESCE(chain, ''), kid, signer_kid)` is built. The step adds a nullable column with no default, so it rewrites no table. `ClusterStore::key_ceilings` lists the default chain's rows only, so the cluster status output is unchanged.
- **Undo, for tests.** `undo_key_ceilings_per_chain_sql` (the `testing` feature) takes a schema back to 19: the index dropped, the column dropped, the primary key and the guard of schema 5 made again, and the version row deleted. It refuses while a row of a named chain is stored. The dropped column stays in the catalogue as a dropped attribute, which no read sees.
- **SQLite.** Step 20 moves `user_version` only.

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
| 6a | the marker agrees with the chains (3.1): no tenant or platform rows without a marker, the marker's hash in P1 and E, P1 at platform seq 1 | `tenant_rows_without_tenancy`, `tenancy_marker_mismatch`, `tenancy_records_mismatch` |
| 7 | the platform key reads, holds P1's `platform_kid`, and is the platform's alone (on a pending store with an empty platform chain, a missing key is made by rule 11 instead) | `platform_key_unavailable`, `platform_key_mismatch`, `platform_key_shared` |
| 8 | the full rollback check passes for the default and platform chains (tenants are held, not refused) | the existing rollback refusal, naming `platform` |
| 9 | each version 1 chain has its import marker, and each import marker's two `tenant.import` records, where written, agree with it (a tenant whose records are not yet written is held, not refused) | `tenant_import_unrecorded`, `tenant_import_mismatch` |
| 10 | a `chain = "platform"` export only on an enabled store | `audit_export_chain_needs_tenancy` |
| 11 | the pending step completes (leader) | `tenancy_enable_unknown` |

A tenant that fails (keys, name retired, guard, files) does not refuse the start; it is not served, as in part one. Rules 5, 6, 6a, 7 and 8 run again at every takeover (D18), and a refusal there makes the node step down.

13c-8 also sets the shipped `READER_VERSION` to 2 (3.2): the build that accepts the config is the first that can open an enabled store.

**Tests of 13c-8 on the real start.** `a_tenancy_off_standby_refuses_to_take_over_a_pending_store` and the same for an enabled store; `restoring_a_pre_enable_backup_with_a_sink_reference_refuses_the_start` and `..._without_a_sink_...` through `AppState::from_config`; `the_runtime_role_cannot_write_or_change_the_tenancy_marker` with a running server's pool.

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
- **Moving an enabled store from SQLite to Postgres** needs `store import` of tenant chains (13c-3). If 13c-8 ships before 13c-3, an enabled SQLite store cannot be moved to Postgres at all (`tenant_chains` and `tenancy_enabled` refusals) until a later release; the upgrading guide must say so. This design makes 13c-3 a precondition of 13c-8 so that gap never ships.
- **Docs.** CHANGELOG `BREAKING` entries and `docs/guides/upgrading.md` lines, in 13c-8, for ADR-0039 section 10 items 1 to 5 and for the import (section 8). Item 6 (metric labels) belongs to PR 11. Every entry happens only when the operator turns tenancy on.

## 5. Schema numbers and order

Main is at 17. Only one schema-changing pull request is in flight at a time; a number is taken when its pull request starts and is merged in this order. If other work takes a number first, these move up by one each, in the same order.

| Schema | Pull request | Both stores |
|---|---|---|
| 18 | 13b-1 | SQLite: `audit_meta.min_reader_version` and the marker triggers; Postgres: `audit_meta_guard` replaced (markers owner-only and immutable); both: `tenant_names` |
| 19 | 13c-1 | `chain_meta.base_seq` and checks; the tenant chain guards and triggers for version 1 chains |
| 20 | 13c-7 | Postgres: `audit_key_ceilings.chain`; SQLite: version step only |

Each migration is tested on a store at the version before it with rows in every table it touches, rewrites no row (`pg_relation_filenode` checks on Postgres), and is added to the schema table of [the server design](server.md#schema-versions-and-migrations).

## 6. Pull requests

Each is one worker's size, mergeable on its own, and leaves `[tenancy] enabled = true` refused until 13c-8. Every one of them needs part one (`feat/tenancy-start-owed`) merged first: they build on `TenancyAtStart`, `FullCheck`'s tenant list, the keys contest and the held tenants.

**Safe in a release.** Every pull request before 13c-8 is safe to ship in a release: the shipped `READER_VERSION` stays 1 (3.2), the CLI answers `not_available`, `[tenancy] enabled = true` is refused, and with `[tenancy]` absent every record, route and metric is as today (the gate for every PR below). Schemas 18 to 20 are one-way migrations like any other: going back means the backup taken before. Only 13c-8 turns anything on, and it ships only with all its preconditions.

| PR | Scope | Schema | Needs | Security review |
|---|---|---|---|---|
| 13b-1 | Record format v2 (members, codec, the chain engine's gate; shipped `READER_VERSION` stays 1), the SQLite gate, the owner-only immutable markers on both stores, `tenant_names`, `TenantId::platform()`, `store import` learning the new `audit_meta` keys | 18 | part one | yes |
| 13b-2 | `store enable-tenancy` (library, CLI refused, read-only checks and dry run), the marker, "done" from the chains, the marker checks, `complete_enable` at start and takeover with the platform key made there only, the platform key (files and Vault pin), the platform chain's rollback (no keyless takeover), lane and latch, start rules 5 to 7 and the takeover's re-run (D18) behind the test seams | none | 13b-1 | yes |
| 13b-3 | Platform writers to the platform chain, `begin_change_in`, the promotion and console records, sets signed with the platform key (D16), `cluster.takeover.default_sets` (D17), `platform.access` with `access` in both chains, prune and keys reload back to the default tenant, the takeover's keys reload classed | none | 13b-2 | yes |
| 13b-4 | `/admin/platform/audit/*`, `POST /admin/platform/keys/reload`, the chain view of the audit handlers, `[[audit.export]] chain`, the platform chain's automatic prune, `audit verify --platform`, the v3 export header | none | 13b-3 | yes |
| 13b-5 | Console: Platform records view, access records in a tenant's audit page | none | 13b-4, PR 16 | no |
| 13c-1 | Imported chains in the tenant tables (meta, guards, triggers, verify) | 19 | 13b-1 | yes |
| 13c-2 | `attenuo tenant import` (SQLite source; SQLite and Postgres targets; hostile-source checks; imported keys in the marker; `tenant.import` records and the hold) | none | 13c-1, 13b-3 | yes |
| 13c-3 | `store import` of tenant chains and markers | none | 13c-1, 13b-2 | yes |
| 13c-4 | The name guard, `POST /admin/tenants/{tenant}/retire` (cursors marked inactive), confirmed reuse | none (table in 18) | 13b-3 | yes |
| 13c-5 | A tenant's readiness; the egress check below TLS | none | part one | yes |
| 13c-6 | Tenant and platform keys in the cluster's digests; drift counters for the guard and tenants | none | 13b-2 | yes |
| 13c-7 | Key ceilings per chain | 20 | 13c-1 | yes |
| 13c-9 | PR 11's owed limits: per-tenant overrides in the platform config, shares of `[proxy] max_sessions` (plan PR 11, "Still owed") | none | part one | yes |
| 13c-10 | SDKs (Python, TypeScript): v2 checkpoints, mixed v1 and v2 chains, the v3 export header, `tenant.import` and `tenancy.enable` in their record types | none | 13c-1, 13b-4 | no |
| 13c-8 | Accept the config: start rules, `READER_VERSION = 2`, the CLI unlocked, real-start tests, CHANGELOG and upgrading lines, the ADR amendment (section 8), the threat model's platform-chain lines | none | 13b-1 to 13b-4, 13c-2, 13c-3, 13c-4, 13c-5, 13c-6, 13c-9 | yes |

13b-5, 13c-7 and 13c-10 are not preconditions of 13c-8: a release may turn tenancy on without the console view, with retired keys kept as verifying keys (4.8), and with the SDKs verifying the default chain only; the release notes say which SDK version verifies tenant chains.

```
part one --> 13b-1 (18) --> 13b-2 --> 13b-3 --> 13b-4 --> 13b-5 (also needs PR 16)
   |            |              |         +--> 13c-4      +--> 13c-10 (also needs 13c-1)
   |            |              |         +--> 13c-2 (also needs 13c-1)
   |            |              +--> 13c-6, 13c-3 (also needs 13c-1)
   |            +--> 13c-1 (19) --> 13c-7 (20)
   +--> 13c-5, 13c-9 any time after part one
13c-8 last: needs 13b-1..13b-4, 13c-2, 13c-3, 13c-4, 13c-5, 13c-6, 13c-9
```

**In parallel, without touching the same files or the schema.**

- At once, after part one: 13b-1, 13c-5 and 13c-9 (13c-9 touches `limits.rs`, `config/tenancy.rs` and the proxy's session count, none of 13b-1's or 13c-5's files). 13c-5 touches `tenancy/egress.rs`, the tenant clients' builders, `routes/ops.rs` and a new tenant route; 13b-1 touches `attenuo-core` and the audit crate.
- Once 13b-1 is merged: 13b-2 (new `enable.rs` in the audit crate, `store_cmd.rs`, `state.rs` start, `tenancy/keys.rs`) and 13c-1 (`sqlite/tenant_chain.rs`, `postgres/tenant_chains.sql`, `checkpoint.rs`, both migration lists).
- Once 13b-2 is merged:
  - 13b-3 and 13c-6 both touch `cluster_status.rs`, in different functions (`record_reload*` and `Reload::record` against `Digests`, `in_memory`, the report). Build them in parallel and rebase the second.
  - 13c-3 (`postgres/import.rs`, `sqlite/import_source.rs`) once 13c-1 is merged too.
- Once 13b-3 is merged: 13b-4, 13c-2 (a new `tenant_import.rs` and CLI module) and 13c-4 may be built at once, but 13c-4 and 13b-4 both touch `ROUTE_ROLES`: rebase the second.
- 13c-10 touches only `sdk/python` and `sdk/typescript` and runs beside anything once 13c-1 and 13b-4 fix the formats.
- 13c-7 starts its migration only after 13c-1 is merged; its files (`postgres/nodes.rs`, `trust.rs`, `tenancy/key_reload.rs`) are not 13c-2's or 13c-3's.
- Not in parallel: 13b-3 and 13b-4 (both change `ROUTE_ROLES` in `operators.rs` and the audit handlers), and 13b-3 and 13c-4 (both change the tenants reload's record path in `tenancy/admin.rs`).

**Can merge before a release without a release note:** 13b-1 to 13b-5, 13c-1, 13c-3 to 13c-7, 13c-9 (nothing is reachable; with `[tenancy]` absent nothing changes; 13c-5's egress change and 13c-9's limits touch only tenant code, which no running server reaches). 13c-2's CLI answers `not_available` until 13c-8, as `enable-tenancy` does. 13c-10 ships with the SDKs' own release notes.

**Gates for every PR.** The full gate (rustfmt, clippy, every test on SQLite and Postgres); the golden logs; `store import` of ADR-0037; a test that with `[tenancy]` absent the records, routes and metrics are unchanged; new store trait methods (`tenancy_state`, `enable_mark`, `chain_import`, `begin_change_in`) with conformance cases; each new HTTP route in `ROUTE_ROLES` and the reference; no new HTTP error code unless a PR finds it needs one, then listed in `ERROR_CODES` and the docs table.

## 7. Questions for the owner

1. **Q1. The platform chain's key.** Recommended: its own key, at `<keys_directory>/platform/` or the Vault key `<key_prefix>platform` (D2). The alternative, ADR-0039's `[issuer]` key, needs an exception to the store's "no key serves two chains" rule, and keeps the default chain's keys reload a platform route, so the default tenant would never get it back.
2. **Q2. What `tenant import` moves.** Recommended: history only; refuse a source with a live lease or a pending approval; do not copy windows, spans, replay markers or sessions (D11). The alternative is to copy live state. The source's tokens fail at the tenant anyway (`iss` changes), and the span index cannot be re-keyed, which would make output labels fail open on imported runs.
3. **Q3. Must an enabled store run with tenancy on?** Recommended: yes, both halves required (D8). The alternative is a store enabled for tenancy and served with tenancy off; it needs a platform key place outside `[tenancy]`, and its platform records' destination flips with the config.
4. **Q4. A Postgres source for `tenant import`.** Recommended: not in v1. Ship the SQLite source (13c-2), and add a Postgres source as a follow-up only when a team asks for it. Until then a Postgres single-tenant deployment would first need a path back to a file, which does not exist.
5. **Q5. The default chain's history from before `enable-tenancy`.** Recommended: it is the default tenant's, and the default tenant's admins may prune it (D5). The alternative keeps the default chain's prune a platform route until a platform admin has pruned past the `tenancy.enable` record once.
6. **Q6. A cluster whose nodes cannot read the platform key.** Recommended: no node takes over; the cluster has no leader until the key is back (3.3). The alternative is a leader that serves tenants while its platform records cannot be signed, which leaves takeovers, tenants reloads and accesses unrecorded. The review asked what the node does meanwhile: it is a standby that answers reads and `/readyz` `503`, and tries again at each election.
7. **Q7. Accepting the ADR amendment of section 8.** It drops "its tokens keep verifying" from the import and makes re-issuing tokens the only path. Needed before 13c-8 merges.

Q2 stands as recommended, now with the source key limited to the imported section (4.2).

## 8. Proposed amendment of ADR-0039

ADR-0039 section 7, "Import tool", says the import copies "leases, approvals, counters, windows and outbox" and that "the source's issuer key becomes the tenant's key or a retired verifying key, so its tokens and checkpoints keep verifying". That cannot hold (D11) and would be unsafe if it did (4.2). Proposed text, to be added to the ADR by 13c-8 once the owner accepts it (Q7), as a dated section after "More Information":

> ### Amendment 2026-12-09: what `tenant import` keeps
>
> `attenuo tenant import` moves a single-tenant deployment's history, not its live state. The source must hold no live lease and no pending approval. Its chain, checkpoints, anchors, export cursors, open notices and the history of its leases, approvals and budget counters are copied with the tenant set; per-user windows, span indexes, replay markers and MCP sessions are not, since they are keyed to the source store. The source's public keys are kept with the import and verify the imported part of the chain only. They never verify a token, never sign, and are never published. The tenant signs with a new key of its own. Tokens issued by the source do not verify at the tenant, because their issuer differs: agents must get new tokens from the tenant's token endpoint. The first record of the tenant's own chain after the import is a `tenant.import` record, also written in the platform chain, naming the source's head, digest, keys and the operator.

CHANGELOG, in 13c-8:

- `BREAKING`: `attenuo tenant import` does not keep the source's tokens valid; agents of an imported deployment must get new tokens from `/t/<tenant>/token`. The source's keys verify the imported audit history only.

CLI, printed by `attenuo tenant import` after a dry run and after the import:

- `tokens of the source do not verify at the tenant: agents must get new tokens from /t/<TENANT>/token`.

The plan lists this under PR 13's deviations.
