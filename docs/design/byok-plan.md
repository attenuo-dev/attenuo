# Customer-held encryption keys: plan

- Status: proposed, with [ADR-0040](../decisions/0040-customer-held-encryption-keys.md). Nothing here is built.
- Date: 2026-12-09. Base: `main` at a5861082 (schema 17).
- Shape: stored content sealed with AES-256-GCM under per-process data keys (DEKs), wrapped by a key encryption key (KEK) per tenant held in a local file or the customer's KMS; the audit chain hashed over the sealed envelope (entry hash v3); keyed tags for filters; off by default.
- Builds on: [ADR-0035](../decisions/0035-external-signer.md) (the Vault client), [ADR-0037](../decisions/0037-postgres-and-high-availability.md) (Postgres, record format gate), [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) and the [multi-tenancy plan](multi-tenancy-plan.md) (tenant column, tenant chains, platform-placed keys).

Section 1 lists what each PR touches, read from the code. Section 2 lists the rules every PR keeps. Section 3 is the plan. The reasons are in the ADR. The plan assumes the ADR's recommended answer to each owner decision; a different answer to decision 1 (what the chain hashes) changes PR 4, and to decision 5 (where KMS clients live) changes PR 2 and PR 8.

## 1. Inventory

**Where today**: the code that holds or reads the value. **PR**: where it changes.

| Value | Where today | Becomes | PR |
|---|---|---|---|
| Audit record | `record_json` of `audit` and `tenant_audit` (`crates/attenuo-audit/src/sqlite/schema.rs` lines 11 to 38) | the sealed envelope, hash v3 | 4 |
| Entry hash | `compute_entry_hash`, `entry_hash_from_json` (`crates/attenuo-audit/src/log.rs` lines 60 to 95); `audit_entry_hash` in SQL (`crates/attenuo-audit/src/postgres/triggers.sql` lines 154 to 162) | a v3 branch in both | 4 |
| Column cross-check | `entry_from_columns` (`log.rs` lines 120 to 200) | header against columns without the key; record and tags against the header with it | 4 |
| Query columns | `originating_subject`, `agents`, `server`, `tool` | keyed tags (`t1:`) | 4 |
| Filters | `EntryFilter` (`crates/attenuo-audit/src/query.rs`), `entries_matching`, `by_subject`, `first_entry_after` (`crates/attenuo-audit/src/sqlite/log.rs` around lines 2484, 2627 and 2934) and the Postgres equivalents | the filter value turned into a tag before the SQL | 4 |
| Pending records (Postgres) | `audit_pending.record_json` (`crates/attenuo-audit/src/postgres/migrations.rs` lines 332 to 338) | the record's envelope, sealed when pending | 4 |
| Approvals | `approvals` (`sqlite/schema.rs` lines 117 to 138) | sealed values; `call_hash` a tag | 5 |
| Notices | `notice_outbox.body`; bodies built in `crates/attenuo-server/src/notify.rs` around line 980 | sealed | 5 |
| Lease subjects | `lease_subjects (id, subject, issuer)` | sealed, `subject` tagged | 5 |
| Hop limits, revoke reason | `hop_limits.limits`, `leases.revoke_reason` | sealed | 5 |
| Console sessions | `console_sessions.display`, `claims`, `subject` (`postgres/migrations.rs` lines 445 to 458) | sealed, `subject` tagged with the platform index key | 5 |
| HMAC keys in the store | `budget_meta` `value_key`, `span_key`, `user_key` (`sqlite/schema.rs` lines 171, 188, 216); `audit_export_cursors.blind_key` | wrapped by the platform KEK | 12 |
| Vault client | `crates/attenuo-server/src/vault_signer.rs`, `VaultSignerSection` (`crates/attenuo-server/src/config.rs` line 906) | moved to `attenuo-kms`, shared with the wrapper | 8 |
| Tenant key placement | `[tenancy] keys_directory`, `[tenancy.vault] key_prefix` (`crates/attenuo-server/src/tenancy/keys.rs` lines 13 to 22) | `[tenancy.encryption]` alongside | 10 |
| SIEM lines | `crates/attenuo-server/src/audit_export/wire.rs` | `content` per sink: `opened`, `sealed` or `both` | 7 |
| Export and archive files | `attenuo-audit-export-v2` (`crates/attenuo-audit/src/export.rs` line 51), ADR-0015 archives | envelopes as stored, wrapped DEKs in the file, `--open` | 7 |
| Import | `crates/attenuo-audit/src/postgres/import.rs`, `attenuo tenant import` | copies envelopes and key rows, checks the target can unwrap | 7 |

New tables: `encryption_keys` and `encryption_state` (PR 3).

## 2. Rules for every PR

- Independently mergeable. With `[encryption]` absent, behaviour is unchanged and the existing suites pass with no edits other than added cases.
- `[encryption]` and `[tenancy.encryption]` are refused at start until the PR that makes them work (PR 6 for the default tenant and the `file` backend, PR 8 for `vault`, PR 10 for tenants), so nothing half built is reachable. Tests turn sealing on through a test-only constructor.
- `Refs: ADR-0040` in each commit.
- **Golden logs.** A golden SQLite log written by the current release, and a golden tenant chain, verify, read and export byte for byte after every PR. From PR 4 on, a golden sealed log (written by the PR's own code with a fixed key and fixed nonces through a test-only hook) is added and must verify with and without the key after every later PR.
- **No sleeps.** Cache lifetimes and KMS bounds are tested with an injected clock and the fake KMS's hooks, never by waiting.
- **No key-shaped literals.** Keys, tokens and ciphertexts in tests are made at run time.
- **Mutation checks.** Each PR lists hand-made mutations. The PR description names, for each, the test that fails when it is applied. Applied and reverted locally, never committed. The standard set, used wherever it fits:
  1. write a value in clear where it should be sealed;
  2. drop one element of the associated data (tenant, table, column, row key or DEK id);
  3. reuse a fixed nonce;
  4. accept a value without checking the tag (open with `ring`'s check skipped, or compare a header field and ignore the record);
  5. use the default tenant's key where the request's tenant's belongs;
  6. keep a cached key after the KMS answered `denied`;
  7. hash the record instead of the envelope (v2 tag on a sealed row).
- **Security-critical PRs** (marked) get their own review pass, written up under `docs/research/` and linked from `docs/status.md`, as earlier passes are.
- New store trait methods get a conformance case in `crates/attenuo-audit/tests/conformance/`; the coverage test fails otherwise.

## 3. Phased plan

Order (an arrow means "needs"):

```
PR 1 --> PR 2 --> PR 3 --+--> PR 4 --+--> PR 6 --> PR 7
                         +--> PR 5 --+      |
                                            +--> PR 8 --> PR 9
                                            +--> PR 10 --> PR 11
                                            +--> PR 12
PR 13 after PR 6 (and again after PR 8 and PR 10). PR 14 after PR 8 and ADR-0041.
```

PR 1 to PR 6 give encryption at rest with a local key file for a single-tenant deployment, useful on its own. PR 8 adds Vault. PR 10 and PR 11 give per-tenant keys and shredding.

### PR 1. Sealing primitives. Security review.

- **Scope.** A module `attenuo_audit::seal`: the record envelope (`attenuo-sealed-record-v1`) and the value envelope (`attenuo-sealed-value-v1`), their canonical JSON, AES-256-GCM through `ring::aead::LessSafeKey`, a random 96-bit nonce from `SystemRandom` per seal, the associated data of ADR-0040 section 4 as canonical JSON (`attenuo_core::jcs`), keyed tags (`HMAC-SHA256` under the index key, `t1:` and 32 hex characters), the DEK `check` value. A `Dek` type that holds its key in `Zeroizing`, prints `[redacted]`, and counts its encryptions, refusing past `2^28`. A test-only hook for fixed nonces, compiled only with `testing`. No store uses it yet.
- **Tests.** Known answers for the envelope, the associated data and the tags, computed apart from the code under test (as `chain.rs` tests `genesis_v2`). Round trips. A value opened with another tenant, table, column, row key or DEK id fails. A flipped bit in the nonce, ciphertext or tag fails. A truncated envelope, an unknown version and non-canonical JSON fail. Two seals of one value differ. The use cap refuses at `2^28` (a counter set near it through the test hook). `Debug` of a `Dek` holds no key bytes.
- **Mutations.** Standard 2 (each element in turn), 3, 4. Drop the cap check: the cap test fails. Tag without the field name: the test that tags of one value in two fields differ fails.
- **Must not break.** Nothing uses it.

### PR 2. The `attenuo-kms` crate, the `KeyWrapper` trait and the `file` backend. Security review.

- **Scope.** A new workspace crate `attenuo-kms` (ADR-0004 amended in the same PR) with `KeyWrapper`, `Wrapped`, `WrapContext` and `WrapError` (kinds `unavailable`, `timeout`, `bad_response`, `denied`, `not_found`, `disabled`). The `file` backend: a key file of 32 random bytes in base64, mode `0600` and owned by the server's user (the ADR-0030 file rules), wrapping with AES-256-GCM and the wrap associated data. A key cache per tenant (`KeyCache`): unwrapped keys with the time of their last good KMS call, `cache_seconds` and `max_unavailable_seconds`, dropped at once on a withdrawn kind, dropped after the bound on an unreachable kind, every drop zeroizing. An injected clock. For `file`, a re-read every `cache_seconds`, and a missing or changed file counts as withdrawn.
- **Tests.** Wrap and unwrap round trip; a wrapped key with another context fails; a key file open to others, of the wrong length or not base64 is refused with a message that holds no key bytes. The cache: a hit inside `cache_seconds` makes no backend call; a refresh after it makes one; `denied` drops every key of the tenant and only that tenant; `unavailable` keeps keys until `max_unavailable_seconds` and drops them after; a good call after an outage restores. A file removed is withdrawn at the next refresh.
- **Mutations.** Standard 6. Keep keys past `max_unavailable_seconds`: the bound test fails. Drop keys of every tenant on one tenant's `denied`: the isolation test fails. Accept a group-readable key file: the mode test fails.
- **Must not break.** The workspace build, `cargo deny` (no new external dependency: the crate uses `ring`, `zeroize`, `base64`, `serde_json`).

### PR 3. Key rows and the DEK lifecycle (schema S+1, both stores)

- **Scope.** Migration S+1 on SQLite and Postgres: `encryption_keys (tenant, dek_id, purpose, kek_backend, kek_ref, kek_version, wrapped, check, created_at, node, epoch, retired_at)` and `encryption_state (tenant, enabled_from_seq, values_sealed_at, index_key_id)`, empty, with row-level security on Postgres as for the other tenant tables (multi-tenancy plan PR 4) and the runtime role's grants (insert and select; update of `retired_at` only; no delete outside the shred path of PR 11). A `KeyRing` per tenant in `attenuo-audit` that, given a `KeyWrapper` and the store: makes a DEK, wraps it, commits its row, and only then hands it out; makes the next DEK at half use or half age; unwraps old DEKs for reading through the cache and checks each `check`. Store trait methods for the key rows, with conformance cases. The `[encryption]` section parsed and checked, and refused at start with "not yet available".
- **Tests.** Conformance: rows written and read per tenant; a row of tenant A is not readable or usable by B (`cases/tenants.rs`). A DEK is never handed out before its row commits (a hook fails the commit: no seal happens). Rotation at the cap and at the age, through the test hook and clock. A `check` that does not match refuses the DEK. Postgres: the runtime login cannot delete or rewrite a key row (`tests/postgres/privileges.rs`). Migration on a large store does not rewrite existing tables.
- **Mutations.** Hand out the DEK before the commit: the commit-hook test fails. Skip the `check` comparison: the swapped-row test fails. Drop the tenant condition from the key row query: the cross-tenant case fails.
- **Must not break.** Schema migration tests and `SchemaTooNew`; `attenuo audit backup`; `attenuo store import` of a store at S (the new tables copied, empty).

### PR 4. Sealed audit records and entry hash v3. Security review.

- **Scope.** `AuditEntry` learns sealed rows: `record_json` holds the envelope; the entry hash is `["attenuo-audit-entry-v3", seq, prev_hash, envelope]`; `walk_entries` and the signer's checks pick the construction from the stored JSON. `entry_from_columns`: without the key, the header against the clear columns and the tags' form; with the key, opens and compares record, header and tags. The writer seals in the append path (SQLite) and when a pending record is written (Postgres), with the tenant's current DEK. The Postgres trigger function gets the v3 branch; `record_id` and `at` checks unchanged. The query columns get tags; `EntryFilter` values are turned into tags in the store before the SQL. The "sealed from" rule: `audit_meta` and `chain_meta` hold the first sealed seq, and a clear entry after it is a break unless it is an `admin` record of a tool in `CLEAR_ENCRYPTION_TOOLS`. `attenuo audit verify --open` (key from `[encryption]`) opens every envelope. The Python and TypeScript verifiers learn v3 (verify without the key). Still not reachable from config.
- **Tests.** A sealed log verifies without the key, with the key, and after the key is gone (key file deleted, then `verify` without `--open`). Every tamper kind of today's verify tests, on sealed rows. The property test that Rust and SQL compute the same hash covers v3. A clear row after the first sealed seq is reported at its seq; a clear `encryption.enable` record is accepted. A header field changed in the envelope breaks the hash; a column changed without the envelope is corrupt; an envelope copied to another seq breaks the chain; an envelope copied to another tenant's chain fails to open and breaks that chain. Filters by subject, agent, server and tool return the same entries as on a clear log with the same records. Pending records on Postgres drain sealed, and the pending delete guard still holds. The golden clear logs unchanged. Both SDK verifiers pass a sealed fixture.
- **Mutations.** Standard 1 (one record kind written clear), 2, 4, 7. Accept a clear entry after the first sealed seq: the rule test fails. Compare tags without opening when the key is present: the column cross-check test fails. Drop the v3 branch in the trigger: the property test fails.
- **Must not break.** The signer's checks and the tamper bound; the single-writer latch (it compares entry hashes only); prune, anchors and export cursors; the conformance suite on all stores; `scripts/backup-restore-smoke.sh`.

### PR 5. Sealed values in the lease store and the console tables. Security review.

- **Scope.** The values of ADR-0040 section 1's second table are sealed on write and opened on read, through the tenant-scoped store handle; `approvals.call_hash` and `lease_subjects.subject` get tags in their indexed columns, and the identical-retry lookup and revoke by user compute the tag first; `console_sessions` uses the platform key ring. A sealed column refuses a clear value once `encryption_state.values_sealed_at` is set, and accepts both before it (for PR 12's job).
- **Tests.** Conformance with sealing on: every case passes with the same answers. Each sealed column holds no plaintext (scan the file for the plaintext of known values, in SQLite and through a raw Postgres query). A value copied between rows, columns or tenants fails. The identical-retry approval flow, revoke by user, the lease tree by user and ending every session of a subject work. A clear value after `values_sealed_at` is refused.
- **Mutations.** Standard 1 per table, 2, 5. Look up approvals by the plain call hash: the retry test fails.
- **Must not break.** Approval holder binding (ADR-0027, ADR-0033), twin-approval refusals, notice delivery order and retries, the Postgres fault suite.

### PR 6. Turn it on: the default tenant with a key file

- **Scope.** `[encryption]` accepted with `backend = "file"`. `attenuo store enable-encryption` (offline on SQLite, leader stopped on Postgres): start-up checks, the first DEK and index key, the `encryption.enable` record, the record format gate raised. Start-up checks on every start (ADR-0040 section 5), including the refusal of a key file in the database's directory. Outage and withdrawal behaviour: the error codes `encryption_key_unavailable` (503) and `encryption_key_withdrawn` (410) in `ERROR_CODES` and the docs table; `GET /admin/audit` entries with `"content": "key_unavailable"` or `"key_withdrawn"`; decisions denied with `audit_error`. The `encryption.*` audit records and the metrics of section 5. `PRAGMA secure_delete = ON` when encryption is on (SQLite). A guide page, "Encrypting stored data", linked from the production checklist and the backup guide; A11 to A14 added to the threat model; config reference, CLI reference and HTTP reference entries; `CHANGELOG` entry (not breaking: off by default).
- **Tests.** End to end on SQLite and Postgres: enable, run decisions, approvals and revocations, read them back in the console API, verify with and without the key. The key file removed: within `cache_seconds` (test clock) every content read answers 410 and decisions are refused; revocation by lease still works. Start refusals: key file next to the database, wrong mode, wrong key (a DEK `check` fails). An older build of the record format gate refuses the store (synthetic old reader, as ADR-0037 PR 7 did). Error-code, metric and config-key guard tests cover the new ones.
- **Mutations.** Standard 6. Write a record in clear when the DEK is unavailable instead of refusing: the outage test fails. Skip the format gate: the old-reader test fails.
- **Must not break.** Every suite with `[encryption]` absent; `scripts/console-smoke.sh`; the reference config test.

### PR 7. Exports, archives, backups and imports

- **Scope.** `attenuo audit export` writes envelopes as stored (export format version 3 for a log with sealed rows), with `--open` to write records opened, which warns that the file is outside shredding. SIEM sinks get `content = "opened" | "sealed" | "both"` (stream format v2 for `sealed` and `both`; `opened` lines name the hash construction so a receiver knows it cannot recompute a v3 hash from the record), and a start-up warning per `opened` sink. Prune archives of sealed rows carry the wrapped DEKs their entries use. `attenuo store import` and `attenuo tenant import` copy key rows and envelopes and check that the target's KEK unwraps every copied DEK before committing.
- **Tests.** An export, an archive and a SIEM batch of a sealed log verify without the key, and open with it; with the key file deleted, the archive no longer opens. `omit_arguments` with `opened` keeps its blinding. Import to Postgres of a sealed SQLite store verifies and reads back; with a different KEK it is refused before anything is written.
- **Mutations.** Leave the wrapped DEKs out of the archive: the archive-opens test fails. Send `opened` content to a `sealed` sink: the sink test fails.
- **Must not break.** Export, archive and SIEM formats with encryption off, byte for byte; `export_behind` and the cursor rules of ADR-0036.

### PR 8. The Vault Transit backend. Security review.

- **Scope.** The Vault HTTP client, token handling, TLS rules, bounded waits and fail-fast window move from `vault_signer.rs` into `attenuo-kms` unchanged (the signer keeps its behaviour and tests). `VaultWrapper` implements `KeyWrapper` with `encrypt`, `decrypt` and `rewrap` on an `aes256-gcm96` key, maps Vault's answers to `WrapError` kinds (`403` and `400` "key not found" or "deletion" as withdrawn; connect errors, `429`, `5xx` as unavailable), and checks at start that the key's type is `aes256-gcm96` and that it is not exportable. `[encryption.vault]` accepted. The fake Vault (`crates/attenuo-server/tests/fake_vault/`) gets the three routes, a key that can be disabled, deleted or rotated, and hooks for slowness and failures. `scripts/live-vault-smoke.sh` gets the wrap steps (not run in CI). The ADR's facts from memory are checked against the Vault documentation and the fake corrected where they differ.
- **Tests.** Against the fake, over real HTTP and HTTPS: enable, seal, read; a rotated key still unwraps old DEKs; a disabled or deleted key withdraws within `cache_seconds` (test clock); Vault down keeps keys until `max_unavailable_seconds`; a slow Vault times out within the bound; a token refused, then re-read from its file; redirects not followed; a key of the wrong type or exportable refused at start; a Vault answering with another key's ciphertext fails the `check`. The signer's tests pass unchanged after the move.
- **Mutations.** Map `403` to `unavailable`: the withdrawal test fails. Skip the exportable check: the start test fails. Follow a redirect: the redirect test fails.
- **Must not break.** `tests/vault_signer.rs` unchanged; ADR-0035's bounds.

### PR 9. Rotation

- **Scope.** `attenuo store rewrap-keys [--tenant]` and `POST /admin/encryption/rewrap` (admin, step-up): every key row re-wrapped under the newest KEK version, in batches, resumable, with the `encryption.rewrap` record. `attenuo store reindex [--tenant]` (offline): a new index key and every tag recomputed in the query columns and the tagged lease-store columns. `dek_max_age_seconds` and the cap from PR 3 exposed in metrics (`encryption_dek_age_seconds`, `encryption_dek_uses`).
- **Tests.** After a rewrap, the old KEK version disabled in the fake: everything still opens. A rewrap interrupted half way resumes. After a reindex, every filter returns what it did before and no old tag remains.
- **Mutations.** Mark a row re-wrapped before its new blob is stored: the interruption test fails.
- **Must not break.** Reads during a rewrap; the default tenant's chain.

### PR 10. One key per tenant. Security review.

- **Scope.** `[tenancy.encryption]` with `key_prefix` and per-tenant entries (namespace, key), platform config only; a `tenant.toml` that names a key or an `[encryption]` section is refused. Each tenant gets its own key ring and index key, through `TenantCtx` and the scoped store handle; the platform chain and console sessions use the top-level key. `attenuo store enable-encryption --tenant`. A tenant whose key fails at start is not loaded; the default tenant's failure stops the start. Metrics gain the `tenant` label when tenancy is on.
- **Tests.** Two tenants with the same agent id, user subject, server and tool names, on two KEKs: their tags differ; A's values copied into B's rows fail to open; A's key withdrawn leaves B reading and writing; A's tenant chain verifies without either key. A `tenant.toml` naming a key is refused. The cross-tenant conformance cases run with sealing on.
- **Mutations.** Standard 5. Share one index key across tenants: the tag test fails. Load a tenant whose key failed: the start test fails.
- **Must not break.** The multi-tenancy plan's cross-tenant suite; the default tenant unchanged.

### PR 11. Shredding. Security review.

- **Scope.** `POST /admin/tenants/{tenant}/encryption/forget` (platform admin) and its default-tenant form: drops cached keys on this node at once, and writes a marker the other nodes read at their next cache check, so every node drops them within `cache_seconds`. `attenuo tenant shred <tenant>` (offline) and `POST /admin/tenants/{tenant}/shred` (platform admin, step-up, with a typed confirmation): forget, delete the tenant's `encryption_keys` rows (the only delete path the runtime role gets for them, through a function owned by the migration role on Postgres), disable the tenant, append `encryption.forget` and a platform chain record. Every content route answers 410 for a shredded tenant. A runbook in the guide: what the customer does in the KMS, what the platform does, what stays (exports, logs, spans, older backups, KMS snapshots).
- **Tests.** After a shred: no content of the tenant opens through any route or CLI command, with the KEK still present in the fake (the key rows are gone); its chain verifies without the key; other tenants unaffected. Forget on one node is seen by a second node within the bound (test clock). A database backup taken before the shred still opens while the KEK lives, and not after the KEK is deleted in the fake: the guide's statement is tested.
- **Mutations.** Forget only on the local node: the two-node test fails. Delete the key rows of every tenant: the isolation test fails.
- **Must not break.** Tenant disable semantics of ADR-0039; the platform chain.

### PR 12. History and the keys left in the store

- **Scope.** `attenuo store seal-existing [--tenant]` (online, batched, resumable): seals the clear values of the lease-store and console tables and sets `values_sealed_at`. `seal_archive = true` in `[audit.retention]`: an archive of clear history is written with each line sealed as a value, so `prune` up to `encryption.enable` puts history under the key. `budget_meta`'s HMAC keys and each sink's blind key are stored wrapped by the platform KEK (a one-time re-store; the key values do not change, so windows, spans and blinded hashes keep matching).
- **Tests.** After `seal-existing`, a scan of the file finds none of the known plaintexts in live rows; with `secure_delete` none in the main file either (the WAL caveat documented, not tested as absent). A sealed archive of clear history verifies against its anchor and opens with the key only. Window digests and span lookups are the same before and after the key wrap.
- **Mutations.** Set `values_sealed_at` before the last batch: the resume test fails. Change a budget key value while wrapping it: the window test fails.
- **Must not break.** Run limits, per-user windows, span lookups, blinded SIEM hashes.

### PR 13. Measurements

- **Scope.** A dated bench note under `docs/design/bench/`: append latency and throughput with and without sealing on SQLite and Postgres (capacity benchmark, one and 32 clients), row and file size, `GET /admin/audit` with opening at 100 and 1,000 rows, start-up time with 1, 50 and 500 tenants, KMS calls per minute at steady state against the fake Vault, and rewrap time per 1,000 key rows. Repeated after PR 8 and PR 10.
- **Must not break.** Older bench notes are not edited.

### PR 14 (later). Cloud KMS wrappers

- **Scope.** `aws-kms` and `gcp-kms` backends of `KeyWrapper`, on the clients and authentication that ADR-0041 adds to `attenuo-kms`, with the encryption context or additional authenticated data set to the wrap context. Not started before ADR-0041 is accepted.
- **Tests.** Against fakes in the test tree, as for Vault; a live smoke script outside CI.
