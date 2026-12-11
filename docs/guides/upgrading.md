# Upgrading

This page says what attenuo versions promise, how an upgrade changes the database, why there is no downgrade, and the steps of an upgrade. The rules for each API surface are in [API compatibility](../reference/api-compatibility.md). Each release's own steps are in its release notes under `docs/release/`.

`scripts/upgrade-smoke.sh` runs an upgrade from the last release to the current checkout and then tries to go back. The results for this page are in [What was checked](#what-was-checked).

## What versions promise

attenuo is pre-alpha. Versions follow SemVer 2.0, and **before 1.0 a minor release (0.2 to 0.3) may break** the config, the token format, the database layout, the CLI and the SDKs. A patch release (0.2.0 to 0.2.1) is meant to fix things without breaking them: 0.2.1 reads the same database and config as 0.2.0. These are intentions checked in review. No test compares one release's wire format with the next.

What that means in practice:

- Read the CHANGELOG before every upgrade. Every breaking change is listed under **Changed** or **Removed** with a `BREAKING` prefix that names the surface, for example `BREAKING (database)` or `BREAKING (token format)`, and says what to do. The commit carries a `BREAKING CHANGE:` footer.
- Something that can keep working next to its replacement is listed under **Deprecated** first, logs a warning when used, and is removed no earlier than the next minor release.
- A security fix that must refuse what was accepted before ships at once, marked `BREAKING`.
- Until a version is released, its changes are under **Unreleased** in the CHANGELOG. They are not in any release yet.

### Released versions and their schema

| Version | Released | Database schema version |
|---|---|---|
| 0.1.0 | 2026-11-19 | 4 |
| 0.2.0 | tagged 2026-11-22, not released (the image build failed) | 5 |
| 0.2.1 | 2026-11-25 | 5 |
| 0.3.0 | 2026-12-11 | 20 |
| Unreleased (`main` after 0.3.0) | not released | 21 |

The schema versions come from `SCHEMA_VERSION` in `crates/attenuo-audit/src/sqlite/migrations.rs` at each tag.

## How the database is upgraded

The database file carries a schema version (SQLite's `PRAGMA user_version`). Each build knows the newest version it reads. At start, before the server listens:

- A file at the build's version is opened as it is.
- An older file is migrated one step at a time. Each step runs in its own transaction and sets the version with it, so a file is always at one version. A step that fails leaves the file at the version before it, and the server does not start. The server logs `database schema migrated ... from=N to=M`, and every start logs `schema_version=M`.
- A migration never rewrites an audit row. The hash chain, its head and the signed checkpoints are what they were.
- A newer file is refused (below).

Migrations run before `/healthz` answers. On a large file one can take a while. The Helm chart's startup probe waits up to 5 minutes (`startupProbe.failureThreshold`).

What each schema version adds, and what it means for live state (for example version 8 and approvals on the AuthZEN unsigned path), is in [Deploying: the database schema](deploying.md#the-database-schema).

### Downgrade

**There is no downgrade.** An older binary refuses a file that a newer one migrated, before it reads or writes anything:

```text
Error: opening audit log /var/lib/attenuo/attenuo.sqlite

Caused by:
    the database has schema version 10, written by a newer attenuo; this build reads schema versions up to 5. Run the newer binary, or restore the backup taken before upgrading: there is no downgrade
```

The file is left as it was. To go back, restore the backup you took before the upgrade ([Backup and restore](backup-restore.md)). Everything that happened after the upgrade is not in that backup: decisions, revocations, approvals and run-limit charges. Read [what a restore of an older backup means](backup-restore.md#what-a-restore-of-an-older-backup-means) before you do it.

Tests: `a_file_from_a_newer_build_is_refused_and_left_alone` (`crates/attenuo-audit/tests/migrations.rs`) and `a_database_from_a_newer_build_refuses_to_start` (`crates/attenuo-server/src/state.rs`) check the refusal. `scripts/upgrade-smoke.sh` checks it with the released 0.2.1 binary.

## Rolling or stop-start

**Stop-start only.** One server process owns one database file. The server takes a lock on `<sqlite_path>.lock` at start, and a second server on the file exits ([One process per file](deploying.md#one-process-per-file)). A rolling upgrade, where the new process starts before the old one has exited, cannot work, and two servers on copies of the file would each miss the other's revocations.

So every upgrade has a gap in service:

1. The old server drains for up to 10 seconds after `SIGTERM`.
2. The new one runs the migrations.
3. When it starts within about 20 seconds of the old one's last request, `/readyz` answers 503 for up to about 20 seconds more (the DPoP restart fence: proofs the old process saw cannot be replayed to the new one).

In `scripts/upgrade-smoke.sh`, the new server was ready about 21 seconds after it started on a small file (step 3 dominates). attenuo fails closed during the gap: agents get errors, not unchecked calls. In Kubernetes the chart uses `strategy: Recreate` for this reason.

On the experimental Postgres store (`[store] backend = "postgres"`) with two or more servers, an upgrade is rolling: migrate the schema with the new CLI, upgrade the standby, stop the leader so the standby takes over, then upgrade the old leader ([High availability](high-availability.md#upgrades-and-rollback-with-two-nodes)).

## Compatibility across versions

| What | Across an upgrade |
|---|---|
| **The database** | Migrated forward at the first start. Never backward. |
| **Tokens** | Tokens are short-lived (15 minutes by default) and **may not verify on the next version**. The CHANGELOG says when a change breaks tokens in flight (`BREAKING (token format)`). Plan for agents to log in again after an upgrade. A lease revoked before the upgrade stays revoked. |
| **Audit log, export and shipped checkpoints** | The entry hash, checkpoint, export and shipped-checkpoint formats carry a version string, and a verifier refuses a version it does not know ([Versioned today](../reference/api-compatibility.md#versioned-today)). New record kinds and members may appear. **An older CLI or server cannot verify a log that holds newer records**: it reports them as corrupt. Upgrade the CLI and the SDKs that run `audit verify` with the server or before it. |
| **The config** | Unknown keys are refused at start. A config that uses a key from a newer version does not start an older binary. A removed key is deprecated first. |
| **The CLI** | Use the CLI of the server's version for the commands that open the database file (`audit backup`, `audit compact`): they refuse a file at another schema version. |
| **HTTP API and errors** | Additive within a version; breaking changes are announced ([rules](../reference/api-compatibility.md#the-rules)). |

## Upgrading from 0.3.0 to the next release

The CHANGELOG's Unreleased section is the full record. The list below has one line for every entry there marked `BREAKING`, with what you must do. `scripts/check-upgrading.py` (run in CI with the link check) fails when the CHANGELOG's Unreleased section has a `BREAKING` entry more or fewer than this list, so a new one cannot be added without a line here.

### Every BREAKING change since 0.3.0

- **Database, schema 21** (the schema of customer-held encryption keys): back up first, as for 6 to 20. Encryption cannot be turned on yet and nothing writes the new tables. The step makes record ids unique among the rows each audit chain holds: a store that holds one record id twice in a chain (only a store changed outside attenuo can) is refused, names the chain or the index, and stays at schema 20; restore it from a backup. On Postgres the runtime credential can insert such a row at schema 20, so a holder of that credential can block the step; check for duplicates before you migrate if the credential may have leaked. On Postgres the step builds the two unique indexes under an exclusive lock that holds off audit writes, and the time grows with the size of the audit tables. On SQLite the step builds the two record id indexes again, reading each chain once, and copies the export cursor tables. On the experimental Postgres store it rewrites no table. Stop every node of the older build first, then run `attenuo store migrate` with the new CLI, then start the new servers: nodes of an older build refuse schema 21 when they open the store or take the lead. `attenuo store import` needs a source at schema 21: start the new server on the file once, stop it, then import.
- `attenuo_server::tenancy::keys::KeyLoadError` has the new variant `NotInForce` (add the arm to a `match` without a wildcard; its code is `tenant_keys_not_in_force`), and `KeyLoadError::Unjudged` holds an `Unjudged` in place of a `String`: build it with `.into()` from the text, and read the reason with `to_string()`.
- **`attenuo store import`, refusal codes**: the codes `tenant_chains` and `tenancy_enabled` are gone. A file with tenant rows and no tenancy marker is now refused `tenant_rows_without_tenancy` (a row of a chain `chain_meta` does not list is `bad_value` first), and a marker the chains do not bear out `tenancy_marker_mismatch` or `tenancy_records_mismatch`. Change scripts that matched the old codes. A store with tenancy on is copied instead (below).
- **Rust API, `attenuo_audit::postgres`**: `ImportReport` has the new fields `chains`, `tenancy` and `markers`, and `ImportStep` the new variants `TenantAnchorTriggerOff` and `TenantChains`. Code that builds the report literally or matches the steps exhaustively must add them.
- **Proxy, MCP sessions, bound only from `initialize`**: the proxy binds a session id only from the successful answer to one `initialize` request sent without `Mcp-Session-Id`, and removes a new session id from every other answer. If your MCP server hands out session ids on other answers, have it assign them on the answer to `initialize`, as MCP says; clients that open sessions with `initialize` (all MCP clients) need nothing.
- **Proxy, answer `Content-Type`**: an upstream answer whose media type is not exactly `application/json` or `text/event-stream` (an HTML or plain-text error page, say) now reaches the agent as `application/octet-stream`. A client that shows such bodies as text should read them as bytes; MCP answers themselves are JSON or SSE and are not affected. A client of your own that reads SSE should test the media type exactly, as `attenuo connect` and the SDKs now do.
- **Proxy, MCP sessions, per upstream**: `[proxy] max_sessions_per_principal` now counts one principal's sessions at each upstream, not across all upstreams, and a session id works only at the upstream that assigned it. A principal can hold up to the setting (64 by default) at each upstream: lower it if you sized it for the total.

- `attenuo_audit::TenancyMarker` has a new public field, `pre_enable_in_force` (an `Option<InForceMark>`): a struct literal must set it (`None`) or end with `..`.
- `attenuo_server::operators::ScopeKind::PlatformUnprefixed` is gone: `POST /admin/keys/reload` and `POST /admin/audit/prune` are `ScopeKind::Tenant` (remove the arm from a `match`).
- `attenuo_audit::AuditTenancy` has five new required methods for tenant names (`tenant_names`, `tenant_names_serve`, `tenant_name_retire`, `tenant_name_reuse`, `tenant_name_counts`): a store of your own that implements the trait must add them. `attenuo_server::config::TenancySection` has a new public field, `reuse_names`: a struct literal must set it (`Vec::new()`) or end with `..`.
- `attenuo_audit::TenancyFacts` has a new public field, `import_markers` (a `Vec<(String, String)>`): a struct literal must set it (`Vec::new()`) or end with `..`.
- `attenuo_server::tenancy::keys::KeyLoadError::Import` is new (add the arm to a `match` without a wildcard; its code is the one it carries, such as `tenant_key_imported`).

### Other changes since 0.3.0

- **Moving a store with tenancy on from SQLite to Postgres** (once tenancy can be turned on): `attenuo store import` copies every chain, the tenants' export cursors and names, and the tenancy markers, with the build that turned tenancy on. Give it, besides `--jwks`, a directory of each other chain's public keys with `--jwks-dir` (`<tenant>.json`, `platform.json`, and `<tenant>.source.json` for a tenant whose chain was imported from another store). Each chain's signed verify must pass under its own keys before anything is written, and again on Postgres before the commit; a chain without its keys is refused (`keys_missing`). A chain that keeps rows and no signed checkpoint is refused (`chain_unsigned`), and so is a record that turned tenancy on that nothing signs: past its chain's newest checkpoint and, for the default chain's record, past its newest anchor's boundary too (`tenancy_records_unsigned`). Run the server on the file until it signs a checkpoint, stop it, then import. A build that reads only the first record format refuses such a file (`unknown_schema`).

## Upgrading from 0.2.1 to 0.3.0

The CHANGELOG's 0.3.0 section is the full record, and the [0.3.0 release notes](../release/0.3.0.md#upgrade-from-021) have the steps. The list below has one line for every entry there marked `BREAKING`, with what you must do. `scripts/check-upgrading.py` checks this list against that section too.

**The database goes from schema 5 to schema 20.** 0.2.1 wrote schema 5. The first start of 0.3.0 on the file migrates it one step at a time, 6 to 20, each step in its own transaction, before the server listens ([How the database is upgraded](#how-the-database-is-upgraded)). No step rewrites an audit row. **Back up the database and the issuer key first**, with the server stopped: once 0.3.0 has migrated the file, 0.2.1 refuses it, and the backup is the only way back ([Downgrade](#downgrade)). 0.2.1 had no Postgres store, so an upgrade from 0.2.1 is always on SQLite; the Postgres notes in the list below are for deployments that ran a build of `main` between the two releases.

### Every BREAKING change in 0.3.0

For operators, in the order of an upgrade:

- **Database, schema 6** (`approvals.x5t_s256`): back up the file first. After the start that migrates it, 0.2.1 refuses it ([Downgrade](#downgrade)).
- **Database, schema 7** (`lease_resources`): the same. Existing leases stay bound to no resource.
- **Database, schema 9** (`audit_export_cursors`): back up the file first, as for 6 to 8. The table holds one row per `[[audit.export]]` sink; a file without sinks gets an empty table. Rust code that matches `attenuo_audit::PruneGuard` exhaustively needs the new `ExportBehind` arm.
- **Database, schema 10** (`run_span_counts`): back up the file first, as for 6 to 9. The table counts each run's span-index rows and is filled at the first start; nothing about limits or eviction changes. `audit verify` and `audit backup` now also fail (exit 2) on a span count that differs from its index; `GET /admin/audit/verify` reports it in the new members `span_counts_ok` and `span_count_mismatches`, and its `ok` stays the chain's verdict. Rust code that builds `attenuo_audit::BackupReport` literally needs its new field `span_count_problems`.
- **Database, schema 11** (a `tenant` column on the lease-store tables): back up the file first, as for 6 to 10. Every row is the default tenant's and nothing else changes for a single-tenant server. The step does not rewrite the large tables; it rebuilds `lease_sessions` and one index of the span table. On the experimental Postgres store, run `attenuo store migrate` with the new build before it starts: the schema goes to version 11 the same way, and no table is rewritten there either. `attenuo store import` copies each row with its tenant.
- **Database, schema 12** (`console_logins` and `console_sessions`, for console sign-in): back up the file first, as for 6 to 11. The two tables start empty and no other table changes. On the experimental Postgres store, run `attenuo store migrate` with the new build before it starts. `attenuo store import` does not copy console sessions: operators sign in to the console again after an import.
- **Database, schema 13** (row-level security on the experimental Postgres store): back up first, as for 6 to 12. On SQLite only the version number changes. On Postgres, run `attenuo store migrate` with the new CLI before the new servers start; nodes of an older build refuse the schema afterwards, so upgrade every node together (no rolling upgrade across this step). Nothing changes in `roles.sql` or the grants. Remove any `attenuo.tenant` or `attenuo.scope` setting from the runtime login, its database and its `url`, or the server refuses to start.
- **Database, schema 14** (one audit chain per tenant): back up first, as for 6 to 13. The step adds empty tables only; the default audit log and its checkpoints are not touched and verify as before. On the experimental Postgres store, run `attenuo store migrate` with the new CLI before the new servers start, and upgrade every node together: nodes of an older build refuse schema 14. `attenuo store import` refuses a source file whose tenant chain tables hold rows (`tenant_chains`); a file written by a server never holds any, since tenancy cannot be turned on yet.
- **Database, schema 15** (keeping and shipping a tenant's audit chain): back up first, as for 6 to 14. The step rewrites no row; the default audit log and its checkpoints are not touched and verify as before. On the experimental Postgres store, run `attenuo store migrate` with the new CLI before the new servers start, and upgrade every node together: nodes of an older build refuse schema 15. If you keep a runbook for the owner's repair of a pending row that cannot be read, add `SET LOCAL attenuo.tenant = 'default'` (the row's tenant) at the start of its transaction: `audit_pending` now has row-level security.
- **Database, schema 16** (the indexes of each tenant's quotas, and the tenant of each single-use marker): back up first, as for 6 to 15. The step builds five indexes and adds a column with a constant default; no row is rewritten. On a large file the index builds read `leases`, `approvals` and `used_credentials` once, so the first start takes longer in proportion to their rows. On the experimental Postgres store, stop every node of the older build first, then run `attenuo store migrate` with the new CLI, then start the new servers. The step is one transaction: from its first index build to its commit no write to `leases` or `approvals` goes through (the index builds hold a `SHARE` lock on each), and from the new column on no read or write of `used_credentials` does (an `ACCESS EXCLUSIVE` lock), so any token issue, renewal, revocation, approval or replay check waits. Its time grows with the rows of those three tables, about one read of each. It may run for `--step-timeout-seconds` (default 3600), whatever the database's `statement_timeout`; a lock another session holds on one of the tables is waited for only 5 seconds, and the step then fails with nothing changed (a node still running and writing causes that: stop it and run the step again). A node of an older build refuses schema 16 when it opens the store and when it takes the lead; one that already leads keeps serving until it restarts. That is harmless for the data: the new indexes and the column with its default change nothing it reads or writes, and it only lacks the quotas, which no server enforces while tenancy cannot be turned on. Still, upgrade every node together.
- **Database, schema 17** (the tenant of each stored notice, and the export cursors of the tenants' chains): back up first, as for 6 to 16. The step adds a column with a constant default to `notice_outbox` and one empty table, `tenant_export_cursors`; no row is rewritten and no table is copied, so it is quick on any size of file. Every stored notice is the default tenant's, and a single-tenant server sends and settles its notices as before. On the experimental Postgres store, stop every node of the older build first, then run `attenuo store migrate` with the new CLI, then start the new servers: nodes of an older build refuse schema 17 when they open the store or take the lead. The step takes a short `ACCESS EXCLUSIVE` lock on `notice_outbox`, so a notice stored at that moment waits for it.
- **Database, schema 18** (the record format gate and the tenancy markers): back up first, as for 6 to 17. The step inserts one row in `audit_meta` on SQLite (`min_reader_version` = 1), adds triggers that keep that row and the tenancy markers, and adds one empty table, `tenant_names`; no row is rewritten, so it is quick on any size of file. On SQLite it also adds triggers on the tenants' chain tables that refuse or ignore an `INSERT OR REPLACE` of a row already there. On Postgres it replaces the function behind the `audit_meta` guard and adds the same empty table, with row-level security (platform scope only), and the runtime role's grants and the start-up checks gain it. Both stores get a trigger on the audit tables that refuses a record of format 2 while `min_reader_version` is below 2. On the experimental Postgres store, stop every node of the older build first, then run `attenuo store migrate` with the new CLI, then start the new servers: nodes of an older build refuse schema 18 when they open the store or take the lead. `attenuo store migrate` does not check whether a node of the older build is still running or holds the lead, and migrates anyway; a node that already leads keeps serving until it restarts or loses the lead, so make sure they are all stopped before you run it. From this version `attenuo audit backup`, `attenuo audit compact`, `attenuo audit single-writer` and every start refuse a SQLite file whose `min_reader_version` is above what the build reads, and every open of a Postgres store refuses a schema whose value is; no server raises it yet.
- **Database, schema 19** (imported chains in the tenants' audit tables): back up first, as for 6 to 18. On SQLite the step copies `chain_meta`, one row per tenant chain, into a table with the new `base_seq` column and makes the guards of the tenant chain tables again; no other row is rewritten. On the experimental Postgres store it adds the column with a constant default, replaces the guard functions of the tenant chain tables and adds one trigger; no table is rewritten. Every existing chain keeps `base_seq` 0 and verifies as before. A SQLite file at version 18 whose `chain_meta` holds a `tenant` that is not text (a value the server never writes, only a writer of the file) is refused by the step, which then changes nothing: the file stays at 18 until that row is put right. On Postgres, stop every node of the older build, run `attenuo store migrate` with the new CLI, then start the new servers: nodes of an older build refuse schema 19 when they open the store or take the lead.
- **Database, schema 20** (key ceilings per chain): back up first, as for 6 to 19. On SQLite only the version number changes. On the experimental Postgres store the step adds a nullable `chain` column to `audit_key_ceilings` and swaps its primary key for a unique index; no table is rewritten and every stored ceiling stays the default chain's. Stop every node of the older build first, then run `attenuo store migrate` with the new CLI, then start the new servers: nodes of an older build refuse schema 20 when they open the store or take the lead. `attenuo store migrate` does not check whether a node of the older build is still running; one that already leads keeps serving until it restarts or loses the lead, and a keys reload of its that drops a key then fails.
- **Database, schema 8** (`lease_cnf`): stop every server process on the file before the new one starts. Until the leases from before the upgrade end, a PEP's unsigned call that the policy gates, for a run live at the upgrade, is refused `approval_holder_required` instead of opening an approval.
- **Helm chart** (`BREAKING (Helm chart)`): the pod now has resource requests (`cpu: 100m`, `memory: 128Mi`) and a memory limit of `1Gi`, where it had none. A pod that used more than 1 GiB is now killed: set `resources` to your own values, or to `{}` for none, before `helm upgrade`.
- **Token format**: a token minted with `resource` has a list `aud`. Upgrade every verifier of attenuo tokens (the SDKs' `verify_token`, third parties) before any client sends `resource`, or keep `[token] resource_indicators = "off"` until then.
- **Admin API**: `POST /admin/policies/reload`, `/admin/operators/reload` and `/admin/agents/reload` (`attenuo policy reload`, `attenuo admin operator reload`, `attenuo admin agent reload`) now apply nothing when their audit record cannot be written, and answer `admin_action_not_audited` (503 while the log is at its bound of unsigned entries and the external signer cannot sign, 500 when the log fails). In 0.2.1 they applied the change and answered `200` with `"audit_id": null`. Scripts must treat these answers as "not applied" and try again. An operators or agents reload that only takes away is still applied. `POST /admin/tls/reload` uses the same code; `POST /admin/budgets/refund` still takes effect with `"audit_id": null`.
- **Audit log, checkpoints signed after the commit**: the tamper bound is larger. With the external signer down, up to `checkpoint_every + 2 × min(64, checkpoint_every) - 1` entries can sit past the newest checkpoint (1,127 at the default `checkpoint_every = 1000`; it was 1,063). Ordinary records are refused from `checkpoint_every + min(64, checkpoint_every)` on (1,063 is the most), counted from the newest checkpoint, timer checkpoints included. If you size alerts or an outside check on the unsigned tail, use the new number. What is guaranteed is only that bound. With a healthy signer the tail stays near `checkpoint_every` (the new gauge `audit_unsigned_tail` shows it; before, it never passed `checkpoint_every - 1`), but that is expected behaviour, not a promise: a slow or failing signer lets it grow to the bound. `audit_checkpoint_signer_failing` is 1 while the signer cannot sign. `audit_checkpoint_signer_latched` is 1 once the server found a row this process wrote changed on disk: it then signs nothing and prunes nothing until a restart (500 `audit_signer_latched`, and `/readyz` degraded), and a restart trusts the file, so compare it with a copy kept off the host and restore it first (a clean `attenuo audit verify` does not clear it). `GET /admin/audit/checkpoint` now waits for the signer at most 2.5 s and answers 503 `signer_unavailable` when it gave nothing. Nothing to do at the upgrade: a checkpoint owed from before is signed at the first start.
- **Audit log, a failed commit no longer refunds at once**: when the audit store cannot say whether a decision's record was committed (an I/O error at the commit), the decision is denied with `audit_error` as before but keeps its run-limit charge and its approval, unless the record is confirmed absent (only after a busy commit that was rolled back, which happens in rollback-journal mode only; after a disk fault at the commit, the charge is kept even when the record is not found, since WAL recovery may still bring it back). Watch `audit_append_outcome_unknown_total`; for each decision id the server logs, look the record up and refund it with `POST /admin/budgets/refund` if it is not in the log once that is final: after a later synced commit or a WAL checkpoint on that file, or a restart with no other process holding the file open (see [Commits with an unknown outcome](../design/server.md#commits-with-an-unknown-outcome)). Routes that write their own record answer the new code `audit_outcome_unknown` (500). Rust code that matches `AuditError` exhaustively needs the `OutcomeUnknown` arm.
- **MCP proxy**: an upstream's `401` (and a `407` that reaches attenuo) is now answered `502` with `upstream_auth_refused`, without the upstream's body. Fix the credential attenuo sends to that upstream (`[upstreams.credential]`); clients and SDKs that handled an upstream `401` now see a `502`.
- **AuthZEN, `[authzen] allow_unsigned_chain`**: a PEP that asks for an approval for a DPoP-bound or certificate-bound hop on the unsigned path gets `approval_holder_required` and no approval. Have the hop ask with its own token, or have the PEP send the agent's token as the bearer.
- **Approvals bound to the requester's key or certificate**: only a request that proves the same DPoP key or TLS client certificate consumes an approval, by identical retry too; a mismatch is `approval_invalid`. Agents must retry with the same key. Pass `--x5t-s256` / `x5t_s256` / `x5tS256` to `attenuo approval verify` and the SDK verifiers for an approval token of a certificate-bound hop.
- **TypeScript SDK types**: `ApprovalClaims` has a required `x5tS256` property (`string | undefined`); code that builds one literally must set it.
- **Server names `.` and `..`** are refused in `[[upstreams]]`, the catalog, `[[root_grants]]` and token capabilities. Rename such an upstream before the upgrade; tokens that name it stop verifying.
- **ID-JAG `cnf`**: it must hold exactly one of `jkt` and `x5t#S256`, and nothing else; other shapes are `credential_cnf_unsupported`, and some refusal codes and their order changed. Make the IdP issue one of the two, and update anything that matched the old codes.
- **Token `cnf`**: a token whose `cnf` holds `jkt` and another member is refused. attenuo never issued one; a third-party token of that shape stops working.
- **Audit log readers, `upstream_credential`**: with `[upstreams.credential]` set, allowed records carry it, and an older `audit verify` reports the chain broken there. Upgrade every reader of the log (the CLI, the SDKs, your own) with the server.
- **Audit log readers, `budget.refused`**: a `budget_exhausted` record has a `budget` member with `refused` only, which 0.1.0 to 0.2.1 report as corrupt. Upgrade the readers with the server, and do not run an older server or `audit verify` on the newer log. Test `budget.charged`, not the presence of `budget`, to see whether a call charged run limits.
- **Audit log readers, `single_writer`**: when an operator acknowledges a single-writer latch (`attenuo audit single-writer --acknowledge-head-seq`), the next server writes an admin record that carries it, and an older `audit verify` reports the chain broken there. Upgrade the readers with the server. An older server ignores the latch marker and the acknowledgement row in `audit_meta`: started on a latched file, it is not latched and signs the other writer's rows, so do not downgrade to get around a latch.
- **Audit log readers, `approval.blocked_until`**: with `[approvals] decline_blocks_retry_seconds` on, refused re-asks carry it, and an older `audit verify` reports the chain broken there. Upgrade the readers with the server.
- **Audit log on the experimental Postgres store** (`[store] backend = "postgres"`): a revocation whose record could not be committed with it gets a pending record, chained later, so it can come after records written after it; a refund, an approval decision or a tool result's labels whose record cannot be written are not kept, nor a keys reload on the leader that drops an audit key. Nothing to do on SQLite.
- **Audit log readers, calls stopped after their allow**: an allowed call whose lease was revoked between its check and its record is now refused, and a second `decision` record (`deny`, the lease reason, `decision_id` naming the allow) follows its allow. If you count or list forwarded calls from the log, leave out every allow that a later `decision` record names in `decision_id`; `decisions_total` counts both records. Alert on `lease_recheck_unrecorded_total` above 0: those allows have no such record.

For programs that link the Rust crates (`BREAKING (Rust API)`); each is one entry of the CHANGELOG, which names every field and type:

- External signers: `DetachedSigner::sign` returns a `Result`; `TokenError` and `AuditError` have a `Signer` variant; `Issuer::private_key_pem` panics for an external signer (use `try_private_key_pem`); `with_external_signer` and `trust_previous_public_key` return a `Result`.
- `LeaseRegistry` gains `record_cnf` and `lease_cnf`, and `CallContext` the field `token_presented` (set it to `true` only for the chain of the token the request presented).
- `LeaseRegistry` gains `record_resources` and `resources`.
- `Verifier::verify` refuses a token bound to resources: use `verify_for` or the named opt-out `verify_ignoring_resources`.
- Resource fields on `Claims`, `IssueOptions`, `IssuedToken`, `ExchangeRequest`, `ProxyConfig` and `Authenticated`, new `TokenError` and `AuthError` variants, and `TokenSection::resource_indicators`.
- `UpstreamConfig::credential`, `ProxyConfig::credentials`, `ToolCall::upstream_credential` and `DecisionRecord::upstream_credential`.
- `ProxyConfig::upstream_client`: set it to `None` where a `ProxyConfig` is built literally.
- `ServerAuthorizer::new` takes the tenant's id as a third argument, and `Dpop::verify`, `check_presented`, `bind_new` and `bind_exchange` take it before `now`: pass `TenantId::default_tenant()` where there is one tenant.
- `NameError::DotSegment`.
- `ReplayStore::is_used` (required).
- `Confirmation` is an enum; new certificate-binding fields and the `AuthError::CertificateBinding` variant.
- `ApprovalStore::take_approval` and `take_approval_by_id` take a `Holder` and return `ApprovalTake`; new `x5t_s256` fields.
- `RecordBudget::refused`, new fields of `LimitHit` and `ChargeOutcome::Exhausted`.
- `AuthDecision::declined`, `PipelineDecision::declined`, `ApprovalInfo::blocked_until` and `Holder::is_holder_of`.
- The server's stores are trait objects: `AppState::audit` is `Arc<dyn AuditStore>` and `AppState::leases` is `Arc<dyn ServerStore>`. The `SqliteAudit` and `SqliteLeaseStore` methods the server calls moved into the traits `AuditLog`, `AuditRetention`, `AuditExportCursors`, `LeaseTree`, `NoticeOutbox` and `NodeMarker`; bring the trait into scope to call one. `write_export` takes `&mut dyn Write`, and `prune_through_expecting` is the trait's only, with the record builder as `&dyn Fn`. A store of your own must be `'static`.
- Store traits without SQLite in them: `AuditError::Sqlite` is `AuditError::Database(DatabaseError)` (same text; the `rusqlite::Error` is its source), `AuditLog::checkpoint_wal` is `AuditLog::flush_storage` returning `StorageFlush` (`SqliteAudit::checkpoint_wal` stays), and `pending_approvals` moved from `NoticeOutbox` to `ApprovalStore` and is required (a store of your own must implement it); bring `ApprovalStore` into scope to call it on a concrete store.
- `LeaseRegistry::register_issued` (new required method) and the type `IssuedLease` (`#[non_exhaustive]`, built with `IssuedLease::new`): a store you implement must write the lease and all of its records in one transaction, refusing it under a revoked ancestor as `register` does, refusing a known lease id unless everything is identical (then a no-op), and writing nothing when any part fails.
- `AuditError::SingleWriterLatched`, `AppendStats::single_writer_latched` and `AppendStats::single_writer_marker_unwritten`, `DecisionRecord::single_writer` (type `SingleWriterInfo`), and `SingleWriterAck` for `single_writer_latch` (the single-writer latch, ADR-0038); `SqliteAudit::with_connection` needs the `testing` feature.
- `PruneGuard::TooLarge` (409 `prune_too_large`): a new variant, returned only by the experimental Postgres audit log when one prune would delete more than 250,000 entries; add the arm to a `match` without a wildcard.
- `SharedPolicy::swap`, `SharedKeys::swap`, `SharedAdminCredentials::swap` and `SharedClients::swap` are no longer public, and `AppState::loaded_policies` is an `InForce<LoadedPolicies>` (read it with `snapshot`): reload the file through the admin route instead of swapping a set in a running server.
- `AuditError::LeaderFenced` and `AuditError::NotLeader`: new variants, returned only by the experimental Postgres store on a node that does not lead; add the arms to a `match` without a wildcard. With the `postgres` feature, `PostgresLeaseStore::open` and `PostgresAudit::open` take a `&Fence` (from `LeaderLease::fence`) as a second argument.

- `AuditError::RollbackDetected` and `AuditError::ReplicationRefused`: new variants, returned only by the experimental Postgres store (a node that found the database rolled back, or whose leader lease refuses the replication settings); add the arms to a `match` without a wildcard. `SinkSection` has a new field, `reference_url` (`SinkSection::new` sets it unset). With the `postgres` feature, `PostgresConfig` has two new fields, `replication` and `rollback_reference`, and `AppState::from_config_on_postgres` refuses a config without `replication` (see [Postgres durability](postgres-durability.md)).
- `AuditError::Unstorable` (and `AuditError::is_unstorable`): a new variant, returned only by the experimental Postgres store for a record with the character U+0000, which it cannot store; add the arm to a `match` without a wildcard.
- `Config::store` (`StoreSection`) and `AppState::append_timeout`: new fields; `StoreSection::default()` is SQLite.
- `AppState::audit`, `AppState::leases` and `AppState::recorded` are private: read them with `unscoped_audit()`, `unscoped_leases()` and `unscoped_recorded()` (platform code and tests). A request handler uses its tenant's handles, `TenantState::stores`. `Pipeline::new`, `TwoStep::new`, `over_sink` and `locked` take `Arc<dyn TenantLeaseStore>`, and the notifiers' `start` takes `Arc<dyn TenantServerStore>` (an `Arc<dyn LeaseStore>` or `Arc<dyn ServerStore>` converts). `admin::refund_budget`, `audit_range`, `audit_checkpoint`, `audit_checkpoints`, `audit_export`, `reload_operators`, `approvals::admin_list`, `retention::prune_plan`, `retention::anchors` and `tls_reload::reload_tls` take a `TenantCtx` after their `State`.
- `AppState`'s tenant fields (`keys`, `pipeline`, `clients`, `idps`, the notifiers and the rest) and its methods `keys` and `initial_lease_expiry` moved to `TenantState`: read them through `state.tenants().default_tenant()`. The public route handlers take a `TenantCtx` after their `State`, and `audit_export::note_prune_held` takes the tenant.
- A store you implement implements the tenant-first traits (`LeaseRegistryIn`, `RunStateIn`, `ApprovalStoreIn`, `RunLimitsIn`, `LeaseTreeIn`, `RecordedChangesIn`, `PendingRecordsIn`) and keeps each tenant's rows apart; `StoreRetention` takes the tenant first. Call a raw store through `TenantScoped::new(tenant, store)` for the tenant-less methods (or with the `testing` feature in tests). `TwoStep::over_tenant`, `TenantStores::recorded` and `AppState::unscoped_recorded` change type as the CHANGELOG says; `MemoryLeaseStore::get` and `subtree` are `LeaseTreeIn` methods.
- `AuditError::HeldByOtherTenant`: a new variant (an id another tenant holds); add the arm to a `match` without a wildcard.
- `AuditStore` also needs `AuditChainsIn` (the chains of tenants other than the default); `DecisionRecord`, `Checkpoint` and `Anchor` have the field `tenant` (`None` on the default chain); `AuditError::ChainNotServed` is a new variant; add the arm to a `match` without a wildcard.
- `AuditChainsIn` has six new required methods: `chain_checkpoint_if_new`, `chain_settle_checkpoints`, `chain_checkpoints_before`, `chain_checkpoint_covering`, `chain_signing_kids` and `chains_checkpoint_if_new` (a store that signs no checkpoints answers that nothing is owed, as `MemoryAudit` does). `AuditLog::signing_kids` on a store's own log includes the keys of the tenants' checkpoints.
- `AuditChainsIn::chain_retention` (required); `PendingRecordsIn::pending_records` and `wait_recorded` take the tenant; `CompactState::tenant_chains`; the server sink's `ReadReference::newest_in` (required); `rollback::FullCheck::new` takes the registered tenants as a sixth argument; a default-chain export that carries a tenant's checkpoint or anchor no longer verifies.
- `AuditChainsIn` has four new required methods for the reads of a tenant's chain: `chain_entries_matching`, `chain_entry_by_record_id`, `chain_first_entry_after` and `chain_issuance_records` (each takes the tenant first; `MemoryAudit` filters its list in the process).
- `routes::admin::whoami` takes the state and an optional console session's roles: mount it on a `Router<Arc<AppState>>` as before, or pass the state and `None` in a direct call.
- `ServerStore` also needs `ConsoleSessionStore` (console sign-ins and sessions); `admin_ui::router_with_oidc_for_tests` is gone. The `testing` feature of `attenuo-server` no longer has the console's sign-in test hooks: it now holds only `build_with_tenancy_for_tests`, a test-only constructor of a server with `[tenancy]` on, for the console's browser test. Never enable it in a build you run.
- Admin scopes: `AdminOperator::scope` and `tenant` (set them to `None`), `AdminIdentity::scope` and `AdminIdentity::credential` (set it to `None`), `ROUTE_ROLES` entries with a fourth member (`ScopeKind`), `TenantSpec::operators` and `TenantState::policies_shown`.
- `Outcome::policy_source` and `DecisionRecord::policy_source` (`Option<String>`, set it to `None`) and `LintOptions::platform_ids_reserved` (`bool`, set it to `false`, or keep `..Default::default()`).
- `AppState::replay`: `use_once`, `use_all_once` and `is_used` take the tenant first (`TenantId::default_tenant()` with tenancy off).
- `AuditChainsIn::chain_shares` (required): the store's `ChainShares`, each tenant's share of the audit writer. A store you implement holds one (`ChainShares::default()`) and calls `ChainShares::hold` in `chain_append` before the append waits for anything, keeping the `ShareHold` it returns until the append is done.
- `AuditError::TenantQuotaExceeded` (add the arm to a `match` without a wildcard) and `LeaseRegistryIn::tenant_quotas` (required): a store you implement holds a `TenantQuotas` and checks it in the transaction of each write that adds a live lease or a pending approval; `LeaseRegistryIn::check_quota` (required) reads the same count without writing, for the server to refuse a request before it spends a single-use credential.
- Each tenant's notifiers and export sinks: a store you implement implements `NoticeOutboxIn` (each method takes the tenant first; `NoticeOutbox` is then implemented for it, as the default tenant's) in place of `NoticeOutbox` for `ServerStore` and `TenantServerStore`, and `AuditChainsIn::chain_export_cursors` (required); `BackgroundJob` has the variants `Notify` and `Export` (add the arms to a `match` without a wildcard); `TenantState::audit_export`, `approval_notifier` and `lease_notifier` hold an `Arc`; `NotifySection::secret_path` and `TransportParts::egress` are new fields (set them to `None`); `Prepared::start` takes the log as an `Arc<dyn TenantAuditStore>`.
- `ProxyConfig::resource_metadata` and `ProxyConfig::offer_dpop` (set them with `ProxyConfig::with_challenges`), `AuthError::challenges`, and `Config::oauth_discovery` (`OAuthDiscoverySection`) in `attenuo-server`.
- `AgentConfig::tls_client_crl_paths`, `tls_client_crl_issuer_pem_path`, `tls_client_crl_stale` and `tls_client_crl_missing` (CRL files; `None` for none).
- `AgentConfig::tls_client_cert_from_jwks` (`false` to keep it off).
- `AgentConfig::tls_client_spiffe_bundle_url` and `tls_client_spiffe_bundle_ca_pem_path` (`None` for none).
- `AgentConfig::tls_client_spiffe_bundle_profile`, `tls_client_spiffe_bundle_endpoint_spiffe_id`, `tls_client_spiffe_bundle_bootstrap_path` and `tls_client_spiffe_bundle_state_path` (`None` for none).
- `SingleWriterInfo::chain` (`Option<String>`, set it to `None` for the default chain).
- `attenuo_server::tenancy::keys::KeyLoadError::Unjudged` (add the arm to a `match` without a wildcard; its code is `tenant_chain_unjudged`).
- `attenuo_server::tenancy::key_reload::TenantKeysReloadBody::allow_hold_unjudged` (`bool`, set it to `false`, or keep `..Default::default()`).
- `DecisionRecord::tenancy` and `DecisionRecord::access` (set them to `None`, or build the record with `DecisionRecord::new`).
- `AuditError::FormatGate` (add the arm to a `match` without a wildcard).
- `AuditError::Tenancy` (add the arm to a `match` without a wildcard).
- `AuditStore` requires `AuditTenancy` (`tenancy_state` and `enable_mark`; implement it for a store of your own).
- `TenancyVaultSection::platform` and the `platform` field of `KeySource::Vault` (`Option<TenantVaultKey>`, set it to `None`).
- `attenuo_proxy::ProxyConfig::session_pool` (set it to `None`, or build the config with `ProxyConfig::new`).
- `attenuo_server::tenancy::egress`: `Egress::apply` and `EgressResolver::new` are gone; make a tenant client from `Egress::for_urls(urls)` (or `Egress::for_fetches()`) and its `ClientEgress::apply`, and check each request's URL with `ClientEgress::check_target`.
- `AuditChainsIn::chain_meta` and `AuditChainsIn::chain_import` (required): a store that keeps no imported chain answers `ChainMeta::NATIVE` for a chain it holds and refuses the import with `AuditError::ChainNotServed`. `version_problem` takes the seq of the checkpoint or anchor as its second argument.
- `KeyCeiling::chain` (`Option<String>`, set it to `None` for the default chain); `ClusterStore::key_ceilings` lists the default chain's rows only (read a tenant's or the platform's with `chain_key_ceilings`).
Code that builds these structs literally, matches these enums exhaustively, or implements these traits must add the new fields, arms and methods.

### Other changes to know about

- **Checkpoints at any seq.** A batch that reaches several multiples of `[audit] checkpoint_every` gets one checkpoint, at the last; after a missed checkpoint the signer checkpoints the head as soon as it answers, which need not be a multiple. `attenuo audit verify` and the SDK verifiers accepted checkpoints at any seq already; a tool of your own that expects only multiples must not.
- **The SDK verifiers and `CheckpointKeys::from_jwks`** refuse a weak Ed25519 key and a JWKS entry whose `kid` does not match its `x`, as `attenuo audit verify` does.
- **`[issuer.vault]`** is new and optional: a config without it behaves as before. Moving a key to Vault is a key change with its own steps ([Moving from a key file](deploying.md#moving-from-a-key-file)); do it apart from the upgrade.

## Before you upgrade

- [ ] Read the CHANGELOG from your version to the target. Note every `BREAKING` line and every **Deprecated** item you use.
- [ ] Read the target's release notes (`docs/release/<version>.md`), in particular "Upgrade from".
- [ ] Check that your config starts the new binary: `attenuo-server --config attenuo.toml` with the new binary on a copy, or in a staging environment. Unknown and removed keys stop it.
- [ ] Back up the database and the issuer key ([Backup and restore](backup-restore.md)). Record the backup's head seq and hash. This backup is the only way back.
- [ ] Note the current head and newest checkpoint: `attenuo audit checkpoints --limit 1`.
- [ ] Upgrade the CLI and SDKs where `audit verify` runs.
- [ ] Plan the gap: agents will see errors for a minute or less, and may need new tokens.
- [ ] Make sure the old server is fully stopped before the new one starts (`Recreate` in Kubernetes; `systemctl stop` and wait elsewhere).

## Upgrade steps

1. Stop the server and wait until it has exited.
2. Back up (stop and copy is enough now that it is stopped).
3. Install the new binary or image, and start it.
4. Check the start-up log: `database schema migrated ... from=N to=M`, then `audit store opened ... schema_version=M`.
5. Wait for `/readyz`.
6. Run `attenuo audit verify` with the new CLI. It must exit 0.
7. Make one allowed and one denied call with a new token.
8. Keep the backup until you are sure you will not go back.

**Kubernetes (Helm).** `helm upgrade` with the new chart from the release checkout. The chart's `Recreate` strategy stops the old pod first. Take the backup before (`kubectl exec ... attenuo audit backup`, see [Backup and restore](backup-restore.md#while-the-server-runs-attenuo-audit-backup)).

**Going back.** Stop the new server, put the backup in place (no `-wal` or `-shm` left next to it), start the old binary, and handle what the restore rolled back ([what to do](backup-restore.md#what-to-do-about-it)).

## What was checked

- `scripts/upgrade-smoke.sh`, run for this page on 2026-11-30, last on the tree that includes the span counts in their final shape (schema 10, with the check that a count is a positive integer and the per-run comparison at every start), with the script building the `v0.2.1` tag itself in a temporary worktree and a release build of this checkout:
  - The 0.2.1 server wrote 10 entries at schema version 5, with one allowed call and one revoked lease.
  - This checkout's server on the same file logged `database schema migrated ... from=5 to=10` and was ready 20.1 seconds after it started (the restart fence; the migration of a small file is quick). Earlier runs took 20.8 seconds (an earlier shape of schema 10), 20.3 seconds (schema 9, debug builds) and 20.6 seconds (schema 8, release builds).
  - `audit verify` passed, entry 10 had the same hash as before, the lease revoked by 0.2.1 was still revoked, and a token 0.2.1 had issued was still allowed. That last one is true for this pair of versions only; plan for tokens to break.
  - The 0.2.1 server then refused the migrated file with the message above, and the file stayed at version 10.
  - With the stop-and-copy backup put back, the 0.2.1 server started, verified its 10 entries, and refused the token the new server had issued with `lease_unknown`.
- Unit and integration tests in `crates/attenuo-audit/tests/migrations.rs` build a file at each schema version from 0 to 9, with rows in every table, migrate it, and check every row value for value, the chain head and the checkpoint signatures. `a_version_5_file_gains_the_approval_certificate` starts from version 5, the schema of 0.2.1. Those fixtures are made by removing the newer parts from a current file, not by a released binary; the smoke script covers that.
- Not checked: upgrades from 0.1.0, upgrades in Kubernetes, upgrades between chart versions, and a migration of a large file (how long it takes).
