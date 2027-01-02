---
status: proposed
date: 2026-12-09
decision-makers: []
consulted: []
informed: []
---

# ADR-0040. Customer-held encryption keys: stored content sealed with AES-256-GCM under data keys that a key the customer holds wraps, one key per tenant, the audit chain hashed over the sealed envelope so it still verifies after the key is destroyed

## Context and Problem Statement

attenuo stores everything it knows in clear: the audit log, the lease store, the approvals with the arguments of each gated call, the notice outbox. Whoever reads the database file, a backup of it, a volume snapshot or a Postgres replica reads all of it. The [backup guide](../guides/backup-restore.md#what-to-back-up) says so: "a backup holds user subjects, the arguments of calls that asked for an approval, the run-limit HMAC keys and the whole lease registry".

The owner wants two things from one design:

1. **Encryption at rest** for self-hosted deployments: what is on disk, in backups and in replicas is ciphertext, and the key is somewhere else.
2. **Customer-held keys (BYOK) with crypto-shredding**, needed before a hosted version: the key that protects a tenant's data is held in the customer's own KMS. When the customer destroys the key or withdraws attenuo's access to it, nobody can read that tenant's stored data any more, including the operator of the service and anyone holding a backup.

The audit log makes this harder than "encrypt the database". The log is the evidence attenuo exists to keep: it is hash-chained, checkpoints over it are signed, it is pruned behind signed anchors, exported to SIEMs and checked by `attenuo audit verify` and by auditors with no access to the server. Encryption must not take that away, and it must be clear what an auditor can still prove once a key is gone.

How is stored data encrypted, under which keys, how does the chain stay verifiable, and what exactly does destroying a key destroy?

The build plan is in the [customer-held keys plan](../design/byok-plan.md). Five questions need the owner; they are in section 11, each with a recommendation. A cryptography and storage review of the first draft changed sections 1 to 8; the changes are listed under More Information.

### What the code does today

Read from `main` at a5861082 (schema 17).

- **The audit row.** `audit` and `tenant_audit` hold `seq`, `prev_hash`, `entry_hash`, `record_json` (the RFC 8785 canonical JSON of the `DecisionRecord`) and copies of record fields for queries: `at`, `decision`, `reason`, `originating_subject`, `agents`, `chain_depth`, `chain_digest`, `leases`, `server`, `tool`, `arguments_digest`, `session_id`, `policy_ids`, `kind`, `chain_id` (`crates/attenuo-audit/src/sqlite/schema.rs` lines 11 to 38). Postgres adds `record_id` and `epoch`; `record_id` has an index, not a unique constraint (`crates/attenuo-audit/src/postgres/migrations.rs` lines 216 to 243; `tenant_audit_record_id_idx` in `crates/attenuo-audit/src/postgres/tenant_chains.sql` line 63).
- **What the hash covers.** `entry_hash` is SHA-256 of the canonical JSON array `["attenuo-audit-entry-v2", seq, prev_hash, record]` (`crates/attenuo-audit/src/log.rs` lines 60 to 95). The copied columns are not hashed; `entry_from_columns` refuses a row whose columns disagree with `record_json` (`log.rs` lines 120 to 200). On Postgres two insert triggers recompute the same hash in SQL: `audit_chain_check` on `audit` (`crates/attenuo-audit/src/postgres/triggers.sql` lines 154 to 215) and its twin on `tenant_audit`, which also refuses a row whose `record_json` does not name the row's tenant (`tenant_chains.sql` lines 205 to 230). `audit_meta.entry_hash` is `attenuo-audit-entry-v2`, written only by a migration and never changed (`migrations.rs` line 256, `audit_meta_guard` in `triggers.sql` lines 390 to 420), and read at open and takeover (`crates/attenuo-audit/src/postgres/log.rs` line 345). Other `audit_meta` keys can be inserted and updated by the runtime role. ADR-0037 left room for this ADR in one sentence: "the hash covers the canonical plaintext" ([ADR-0037](0037-postgres-and-high-availability.md) section 8).
- **Pending records** (Postgres). `audit_pending` holds whole records before they are chained. Its insert check requires the record to name the row's tenant, and its delete guard lets a row go only when a row with the same `record_id` and the same `record_json`, byte for byte, is in the tenant's chain (`crates/attenuo-audit/src/postgres/tenant_prune.sql` lines 36 to 66, which replace the first versions in `triggers.sql`).
- **What the record holds.** The arguments are only a digest (`arguments_digest`, an unsalted SHA-256), but the record names the user, every agent, the server and tool, the chain digest, labels, approvals, budgets, usage and more (`crates/attenuo-core/src/decision.rs` lines 131 to 260). An unsalted hash of a record lets anyone who holds it test guesses at what it hides; the SIEM export blinds its hashes for that reason when it omits arguments (`crates/attenuo-server/src/audit_export/wire.rs` lines 10 to 15).
- **Checkpoints and anchors** sign `(seq, head_hash, at, kid)` or the version 2 payload that names the tenant, and nothing of the content (`crates/attenuo-audit/src/checkpoint.rs`, `crates/attenuo-audit/src/chain.rs` lines 1 to 20). Before it signs, the signer re-checks that each entry decodes and re-hashes (ADR-0035 amendment, item 13).
- **Clear content outside the log.** `approvals` keeps `arguments`, `untrusted_args`, the delegation `chain`, `labels`, `server`, `tool`, `approver_subject` (`sqlite/schema.rs` lines 117 to 138). `notice_outbox.body` holds the notice sent to webhooks, with the user's subject and issuer, the agent, server and tool (`crates/attenuo-server/src/notify.rs` around line 980). `lease_subjects` holds each lease's subject and issuer, `hop_limits` the issued limits, `leases.revoke_reason` an operator's text, `console_sessions` the SSO subject, display name and claims (`migrations.rs` lines 445 to 458).
- **Keys stored next to the data.** The HMAC keys of run limits, the span index and per-user windows are rows of `budget_meta`, made by SQL in clear (`sqlite/schema.rs` lines 171, 188 and 216); the runtime role may only read them on Postgres (`migrations.rs` around line 1561). Each export sink's blind key is `BYTEA CHECK (length(blind_key) = 32)` in its cursor row, and a trigger refuses any change to it (`migrations.rs` lines 352 to 374 and 590 to 613). Per-user window digests hash `[tenant, issuer, subject]` for tenants other than the default (multi-tenancy plan, PR 3), so one subject in two tenants gives two digests.
- **Copies that leave.** SIEM sinks get records in clear (ADR-0036). Prune archives are ordinary export files, and automatic prune requires that the archive of a range can be made again byte for byte (`crates/attenuo-server/src/auto_prune.rs` lines 30 to 45). OpenTelemetry spans carry server, tool, decision, reason, chain id and a keyed subject digest (`crates/attenuo-server/src/telemetry.rs` lines 460 to 570). `attenuo audit backup` copies every page, free pages included, through SQLite's backup API (`crates/attenuo-audit/src/sqlite/backup.rs` around line 312).
- **An external key service exists.** ADR-0035 put the issuer key in Vault Transit behind `ExternalSigner` (`crates/attenuo-token/src/signer.rs` line 29), through `crates/attenuo-server/src/external_signer/`: in `vault.rs` a token from a file or a variable, a private CA and no redirects, in the core every key service shares a bounded wait per call, a fail-fast window and pinned keys, and a fake Vault in `crates/attenuo-server/tests/fake_vault/`. Tenant signing keys come from `[tenancy] keys_directory` or `[tenancy.vault] key_prefix`, never from a tenant's own file (`crates/attenuo-server/src/tenancy/keys.rs` lines 13 to 22).
- **Crypto in the tree.** `ring` 0.17 (AES-256-GCM, HMAC, HKDF, a system random source) and `zeroize` 1 are workspace dependencies (`Cargo.toml` lines 60 and 63); `rustix` 1.1 with the `fs` feature (line 66). `deny.toml` allows Apache-2.0, MIT, BSD and ISC licences. `ring` has no AES-GCM-SIV and no XChaCha20.
- **The CLI** does not depend on `attenuo-server` (`crates/attenuo-cli/Cargo.toml`), so it cannot reach the Vault client today.

## Decision Drivers

- After a key is destroyed, the data it protected cannot be read from the database, a backup, a replica or an archive, by anyone, within a stated time bound.
- The chain still verifies after a key is destroyed, with today's checkpoints and anchors, by `attenuo audit verify` and by an auditor who never had the key; what that verification proves is stated exactly.
- One tenant's key can be destroyed without touching any other tenant.
- With encryption off, nothing changes: the same rows, hashes, exports and verifiers, byte for byte.
- Standard constructions only: AES-256-GCM, HKDF and HMAC from `ring`, keys wrapped by a KMS's own encrypt call.
- The first steps are useful alone: encryption at rest with a local key file, before any KMS.
- Fail closed: no content is written in clear where it should be sealed; a withdrawn key stops reads and writes within the bound; a denial is still recorded.
- What stays in clear, and what each clear field leaks, is written down, field by field.

## Considered Options

What the chain hashes (Owner decision 1): **H1. the sealed envelope (entry hash v3)**; H2. the plaintext record (v2), ciphertext stored; H3. a salted commitment to the plaintext.

Where encryption happens: **E1. in attenuo, per value, before the row is written**; E2. transparent database encryption (an SQLite extension, Postgres TDE, an encrypted volume); E3. whole files and backups only.

Key hierarchy: **K1. random data keys (DEKs) made by attenuo, wrapped by the customer's key (KEK), one KEK per tenant**; K2. the KMS encrypts every value; K3. data keys derived from a KEK held in attenuo's memory.

AEAD and nonces: **N1. AES-256-GCM from `ring`, random 96-bit nonces, a DEK used for encryption by one process only and at most 2^28 times**; N2. counter nonces; N3. AES-GCM-SIV or XChaCha20-Poly1305 from a new crate.

Search on sealed fields (Owner decision 2): **S1. a small clear header and keyed tags (blind indexes)**; S2. only seq, time and id clear, every filter decrypts and scans; S3. everything a filter uses stays clear.

## Decision Outcome

H1, E1, K1, N1 and S1. Encryption is off by default: `[encryption]` absent means today's behaviour exactly.

### 1. What is sealed and what stays clear

The rule: **content and identities are sealed; structure, times, random ids, fixed codes and keyed digests stay clear.** Each clear field is there because something that runs without the key needs it: the chain, verification, pruning, retention by age, the triggers, or a lookup on the request path.

**The audit record.** A sealed record is stored as an envelope in `record_json`: canonical JSON with a clear header and the ciphertext of the whole canonical record. **Every clear field is in the envelope, so every clear field is hashed.**

```json
{"agents":["t1:<hex>"],"at":"2026-12-09T10:00:00Z","chain_id":"<lease uuid>","ct":"<base64url>",
 "decision":"deny","dek":"<dek id>","id":"<record uuid>","ix":"<index key id>","kind":"decision",
 "leases":["<lease uuid>"],"nonce":"<base64url>","reason":"policy_deny",
 "sealed":"attenuo-sealed-record-v1","server":"t1:<hex>","subject":"t1:<hex>",
 "tenant":"acme","tool":"t1:<hex>"}
```

`tenant` is present exactly when a record of that chain carries it today (absent in the default chain), so the `tenant_audit` trigger's tenant check and the pending insert check read it from the envelope unchanged.

| Field | Clear or sealed | Why |
|---|---|---|
| `seq`, `prev_hash`, `entry_hash` | clear (columns) | The chain. |
| `id`, `at`, `tenant` | clear, hashed | Lookup by record id, retention by age, the `since`/`until` filters, the checkpoint's `at`, the triggers' checks. |
| `kind`, `decision`, `reason` | clear, hashed | Fixed codes. The filters of `GET /admin/audit` and the lookup of admin records by kind and decision use them (section 6). They show how much was allowed and denied, and when (Owner decision 2). |
| `chain_id`, `leases` | clear, hashed | Random lease UUIDs, clear in `leases` anyway; the run view and the lease tree read issuance records by chain (`crates/attenuo-audit/src/sqlite/log.rs` around line 2647). |
| `subject`, `agents`, `server`, `tool` | **keyed tags**, hashed; the values sealed | Filters (section 6). `ix` names the index key the tags were made under. |
| everything else (`chain_digest`, `chain_depth`, `arguments_digest`, `session_id`, `policy_ids`, `policy_source`, labels, approval, budget, usage, result, search, ceiling, credential kind, single-writer info, binding flags) | **sealed** | Content. `arguments_digest` in clear would let a reader test guesses at arguments. |

The query columns of a sealed row hold copies of the header's tags (or `''` for a sealed-only field), so the existing indexes and SQL keep working. `entry_from_columns` checks the columns against the header without the key, and the record against the header with it.

**The lease store and other tables.** A sealed column value is a small envelope (`attenuo-sealed-value-v1`, a DEK id, a nonce, the ciphertext) in the same column.

| Table | Sealed | Clear, and why | Tagged |
|---|---|---|---|
| `approvals` | `arguments`, `untrusted_args`, `chain`, `labels`, `server`, `tool`, `approver_subject` | ids, `chain_id`, `lease`, `state`, times, `jkt`, `x5t_s256`: lookups, expiry, holder binding | `call_hash` (the identical-retry lookup, `approvals_call_idx`) |
| `notice_outbox` | `body` | ids, kind, approval id, delivery times | |
| `lease_subjects` | `subject`, `issuer` | `id` | `subject` (revoke by user, lease tree) |
| `hop_limits` | `limits` | `lease` | |
| `leases` | `revoke_reason` | ids, parent, times: enforcement on every call | |
| `audit_pending` (Postgres) | `record_json` is the record's envelope | `record_id`, `slack`, `created_at`, `tenant` | |
| `console_sessions` | `display`, `claims` | digests, role, times, `client_id`, and `external_id`, which is empty while `[admin_ui.scim]` is off (next row) | `subject` (platform index key) |
| `console_accounts`, `console_groups`, `console_group_members`, `console_scim_state` ([ADR-0045](0045-saml-and-scim-for-console-operators.md)) | nothing yet | all, user names and the provider's ids included. Not designed: until it is, `[encryption]` and `[admin_ui.scim]` do not run together | |
| `lease_sessions`, `lease_cnf`, `lease_resources`, `lease_bindings`, `run_labels`, `run_spans`, `run_span_counts`, `budget_*`, `user_windows*`, `used_credentials`, cluster tables | nothing | digests, HMACs, random ids, thumbprints, counters, configured names (capability patterns, resource URLs, upstream names) read on every call | |
| `checkpoints`, `audit_anchors`, `chain_meta`, export cursors | nothing | hashes, signatures, positions | |
| `delegated_keys` ([ADR-0041](0041-cloud-kms-and-hsm-signers.md)) | nothing | certificates of public keys, key ids, node names, times | |
| `key_history` ([ADR-0041](0041-cloud-kms-and-hsm-signers.md)) | nothing | public keys, key ids, the kind of place each key was held, times | |
| `user_connections` ([ADR-0046](0046-per-user-upstream-credentials.md) section 8; nothing writes it yet) | `user_info` (provider, issuer and user key), `credential` (provider, the token, its kind and its data) | random id, the provider's configured name, state, version, times, order of the sign-ins: lookups and changes. There was never a clear row, so a clear value is always refused. The provider's name is also in both sealed values and compared with the clear one at each open | `user_tag` (issuer and user key together: find, replace and delete a user's connections) |

**Rollback of a sealed cell.** The associated data of a value names its tenant, table, column and row key, so a value cannot be moved to another cell. It does not carry a version, so someone who can write the table can put back an older ciphertext of the same cell (an earlier `approver_subject`, `claims`, `limits` or `credential`). That is a rollback of enforcement state, which the database writer can already do to any clear row (the database is inside the trust boundary for integrity, ADR-0037 section 8; attacker A11 with write access, section 9). A version in the associated data would not stop it either: the writer rolls back the version column with the value, and nothing outside the database holds the current version. The audit chain, which is hashed and signed, is where the evidence of each change lives.

**Keys stored in the database** are in section 7.

### 2. The chain: hash the envelope (H1)

**Owner decision 1. Recommended: H1.**

A sealed entry's hash is SHA-256 of the canonical JSON array `["attenuo-audit-entry-v3", seq, prev_hash, envelope]`: the version 2 framing with a new tag, over the envelope. Links, genesis hashes, checkpoints, anchors, `audit_head`, the single-writer latch and the export cursors work on `entry_hash` values and do not change. A verifier picks the construction from the stored JSON (an object with `sealed` is an envelope); the tag is inside the hash, so a row cannot verify under both. `audit_meta.entry_hash` keeps `attenuo-audit-entry-v2`, which now means "the default construction"; a new migration-only key, `entry_hash_sealed = attenuo-audit-entry-v3`, says the schema accepts envelopes, and open and takeover compare both keys for equality as they compare the first.

| | H1: hash the envelope | H2: hash the plaintext | H3: salted commitment |
|---|---|---|---|
| Verify without the key | Links, hashes, checkpoints, anchors, the clear header | Links and signed heads only; no entry hash can be recomputed | As H1 |
| After the key is destroyed | Same | Rows between checkpoints could be replaced by any hashes that link | As H1 |
| Guess testing by whoever holds a row | None: the hash covers a random nonce and ciphertext | Yes (the reason `wire.rs` blinds hashes) | None while the salt is secret |
| Postgres triggers | A v3 branch in both | Cannot check the hash at all | A v3 branch |
| Re-encrypting a row later | Changes its hash, so sealed rows are never re-encrypted | Possible | Possible |

H2 is what ADR-0037 left room for. It loses because the log would stop being checkable by anyone without the key, and an auditor is exactly that person after a shred. H3 adds a commitment scheme whose only gain is re-encryption, which K1 does not need.

**The header is bound to the ciphertext.** The associated data of a record is the canonical JSON of `["attenuo-seal-record-v1", header]`, where the header is the envelope without `nonce` and `ct`. So no header field can be changed, and no ciphertext reused under another header, without the key. The seq is not in it: a pending record is sealed before it has one (section 3), and the hash chain fixes position.

**The signer opens what it signs.** A runtime-role writer outside attenuo can append an envelope with any header and a ciphertext that does not open, or a copy of an earlier envelope (the `record_id` index is unique only among the rows a chain still holds, so a copy of a pruned envelope fits), and the triggers, which have no key, accept it. So before the checkpoint signer signs a range of a sealed chain, it opens every sealed entry in the range with the tenant's keys, checks that the record matches the header (and tags recompute), that the DEK's commitment matches the chain (section 3), and that the record id appears once in the chain (an indexed lookup; the schema also makes `record_id` unique among a chain's retained rows; after a prune only a verify of the archive and the live chain together finds a copy of an archived record). An entry that fails latches the signer as a changed row does today (ADR-0035 amendment, item 13). When the tenant's keys are unavailable, the signer does not sign that chain's sealed entries; the tail waits within the tamper bound, and the chain stops at the bound as it does when the issuer's signer is down.

**What an auditor can prove without the key**, from the chain alone: the number of entries, their order, that none was added, removed, changed or reordered since the checkpoints and anchors that cover it were signed; the clear header of each entry (time, kind, decision, reason, tenant, chain and lease ids, and which entries share a tag); which DEK each entry names and that DEK's commitment (section 3); when encryption was turned on; which entries were pruned. And one statement about content: **every sealed entry covered by a signed checkpoint was opened by the server before it signed, and its record matched its header.** That is an attestation by the server, not something the auditor checks.

**What they cannot prove without the key:** what the sealed part says; that an entry in the unsigned tail (past the newest checkpoint) holds a valid ciphertext or matches its header; anything about a sealed entry beyond the server's attestation. This is less than a clear chain gives: with v2 the auditor re-checks the content and its columns; with v3 they re-check the envelope and trust the signer for the rest. An auditor who needs the content checks it before the key is destroyed (`attenuo audit verify --open`, section 8).

**Which entries may be clear.** A chain that has a sealed entry has no clear entry after it, with exactly two exceptions, each with a fixed schema that the verifier checks member by member:

1. **Key records**: `kind = admin`, `server = attenuo`, `decision = allow`, `reason = admin_action`, a `tool` in the fixed list `encryption.enable`, `encryption.dek_created`, `encryption.rewrap`, `encryption.index_key_created`, `encryption.key_unreachable`, `encryption.key_restored`, `encryption.key_withdrawn`, `encryption.forget`, and only the members that tool's schema names (key ids, references, versions, commitments, node, epoch, counts, the subject `urn:attenuo:admin` or `urn:attenuo:admin:<name>`).
2. **Header-only records** (section 4): the record's clear header fields, every content field at its empty value, and either `decision = deny` with `reason = encryption_key_unavailable`, or `kind = lease_revoke` with `tool = admin.lease.revoke`.

In a chain that was not imported this rule needs no stored "sealed from" position, so it survives a prune (the first draft kept that position in `audit_meta`, which the runtime role can write, and in the `encryption.enable` record, which a prune removes). Encryption cannot be turned off for a chain once it has a sealed entry.

Amended on 2026-12-24: an imported chain does have a stored position, its `v2_from_seq`, where the rule starts again. The entries tie it down: the entries below it name no tenant, those from it on name the chain's, and the entry at it is the `tenant.import` record ([amendment](#amendment-2026-12-24-clear-entries-in-an-imported-chain)).

Amended on 2026-12-24: the rule starts at the record `encryption.enable`, at the record of a key taken into use (`encryption.dek_created`, `encryption.index_key_created`) or at a sealed entry, whichever a verifier meets first, and `encryption.enable` itself is not among the exceptions, so a second one is a break. `encryption.forget` is a break too, until the step that writes it is built; `encryption.rewrap` was one until its form was fixed ([amendment](#amendment-2026-12-25-the-record-of-a-rewrap)). In a tenant's chain that was imported the rule starts again at its `tenant.import` record ([amendment](#amendment-2026-12-24-clear-entries-in-an-imported-chain)).

**The configuration decides, not the store.** With `[encryption]` present the server never writes a clear entry except the two kinds above. With `[encryption]` absent, a store that has a sealed entry or a row in `encryption_keys` refuses to start, naming the tenant. So a lost config section cannot downgrade the log silently.

### 3. Key hierarchy (K1)

```
customer KMS        attenuo database                          attenuo memory
KEK per tenant --wraps--> DEK rows and index key rows --unwrap--> key cache (zeroized)
                          commitments --hashed into--> the tenant's audit chain
```

- **KEK**: the key encryption key, in the customer's KMS (Vault Transit first) or, for self-hosted encryption at rest, a local key file. attenuo never holds a KMS KEK. One per tenant; the default tenant and the platform use the top-level `[encryption]` key.
- **DEK**: 32 random bytes from `ring::rand::SystemRandom`, wrapped by the KEK, stored in `encryption_keys (tenant, dek_id, purpose, kek_backend, kek_ref, kek_version, wrapped, commitment, state, claimed_by, claimed_epoch, created_at, retired_at)`. Two keys are derived from it with HKDF-SHA256 (`ring::hkdf`, salt empty, info `attenuo-dek-aead-v1` and `attenuo-dek-commit-v1`, with the tenant and DEK id): the AEAD key, and a commitment key. No key is used for two purposes.
- **Key commitment.** AES-GCM does not commit to its key: someone who chooses keys can make one ciphertext open to two plaintexts under two keys. `encryption_keys` is not hashed, so a key holder could swap a DEK row and claim another plaintext for a signed ciphertext. So each DEK's commitment, HMAC-SHA256 under the commitment key of `["attenuo-dek-commit-v1", tenant, dek_id]`, is written in the clear `encryption.dek_created` record of the tenant's chain before the first entry sealed with it. `--open`, the signer and every read check an unwrapped DEK against the commitment in the chain (cached once per DEK). To pass, a swapped key would need an HMAC preimage. The same value is stored in the DEK row so a wrong unwrap is found before the chain is read.
- **One DEK per tenant per writer process**, made lazily, at the first seal of that tenant in that process; a process that seals nothing for a tenant makes no DEK and writes no record. A DEK is retired after 2^28 encryptions or `dek_max_age_seconds` (default 86400). The next DEK is made and wrapped at half use or half age.
- **The invariant behind the use count.** A process never encrypts under a DEK it did not make or claim itself in this process life. A DEK read back from a row is an open-only key in the type system: it has no seal method. So the in-memory count is the DEK's whole count, and no nonce space is shared. Offline jobs (`seal-existing`) make their own DEK.
- **Pre-claimed DEKs for restarts and takeovers.** A running node, while the KMS answers, keeps one spare DEK per tenant it serves: made, wrapped, committed with state `spare` and claimed by that node, and held unwrapped in its memory. On a Postgres takeover the standby uses its spare at once, with no KMS call; its row moves to `active` and its `dek_created` record is appended with the first sealed entry. A spare is used by the node that made it or by nobody (a restarted process cannot use it: the invariant above), and an unused spare is retired after `dek_max_age_seconds`.
- **Bounding the records.** One `dek_created` record per DEK actually used, and a DEK is used only once something is sealed, so a crash loop adds at most one key record per sealed entry it manages to write. Spares are made at most once per `dek_max_age_seconds / 2` per node and tenant, whatever the restarts. The metric `encryption_deks_created_total` and a warning when one node makes more than 10 in an hour show a loop.
- **The index key**: 32 random bytes per tenant per index epoch, wrapped by the KEK (`purpose = 'index'`), with a commitment in an `encryption.index_key_created` record. Like a DEK, it is never used as a key itself: HKDF-SHA256 (salt empty) gives a tag key (info `["attenuo-index-tag-v1", tenant, ix]`) and a commitment key (info `["attenuo-index-commit-v1", tenant, ix]`), and the commitment is HMAC-SHA256 under the commitment key of `["attenuo-index-commit-v1", tenant, ix]` (amendment below). A new index key is made every `index_key_max_age_seconds` (default 30 days). Tags are made under the current index key and name it (`ix`); a filter computes the tag of its value under each index key whose epoch overlaps the time range asked for. Rotation limits how long two entries stay linkable by tag, and tags never have to be recomputed (they are hashed).
- **No re-encryption of sealed rows.** Rotating a DEK changes only which key new rows use. Rotating the KEK re-wraps key rows only.
- **KEK rotation.** Rotate in the KMS, then `attenuo store rewrap-keys [--tenant]` or `POST /admin/encryption/rewrap` re-wraps every key row under the newest KEK version (an unwrap and a wrap, also with Vault: amendment of 2026-12-22), appending `encryption.rewrap`. Only then may old KEK versions be disabled.

**The cache.** Unwrapped keys live in `Zeroizing` buffers and in `ring` key objects.

- A key is kept for `cache_seconds` (default 300) after its last successful KMS call, then unwrapped again. Each DEK in use costs about one KMS call per `cache_seconds`, which the customer sees in their KMS log; several requests that find the same key due at the same moment share one call (amendment of 2026-12-22).
- A key-level refusal (section 5) drops every cached key of that tenant at once. (Amended on 2026-12-24, below: the refusal of a key read from a row is judged first.)
- When the KMS cannot be reached, or attenuo's own credential is refused, cached keys are kept up to `max_unavailable_seconds` (default 900) after the last successful call, then dropped. The key objects built from a key (the DEK that seals, the index key, the keys opened to read) are dropped with it: at the next use of the key or the next run of the key ring's timer, so no key object outlives the bound by more than one run of the timer and that run's own length (as built in plan PR 4; until the timer runs, from plan PR 7, an idle tenant's objects are dropped at their next use). The key ring dates the bound for each key object from the KMS's last successful call for that key, as the cache does: a call that fails within the bound fails only that use, even when the cache had already let the key go, so one failed call does not cost a new DEK. A DEK dropped so never seals again: its row is retired, and a new DEK is made once the KMS answers. A key that was only idle past the bound, while the KMS answers, is asked for again and used as before. attenuo cannot tell an outage from a withdrawal it was not told about, so this is also the worst-case time from a withdrawal to the last read (Owner decision 3).
- Both bounds are measured on a clock that keeps counting while the host is suspended (`CLOCK_BOOTTIME` on Linux, through `rustix`; `Instant` does not count suspend there), and a key is also dropped when the wall clock has moved more than the bound. A paused virtual machine is not covered: its memory holds the keys while it is paused, and a snapshot of it holds them for ever.
- `ring`'s AES key objects hold the expanded key schedule and do not zeroize it on drop; attenuo zeroizes its own copies. Swap, hibernation images, core dumps and VM memory snapshots can hold keys; the guide says to run with encrypted or no swap, no hibernation and a core limit of zero, and the plan checks whether `rustix` can mark the process not dumpable without `unsafe`.

### 4. Availability: what a KMS outage does

Once a tenant's keys are dropped (the bound above, or a refusal):

- **Writes that seal** are refused. Every decision of that tenant is denied, and **the denial is still recorded**: as a header-only record (section 2, exception 2) with the record id, time, kind, `decision = deny`, `reason = encryption_key_unavailable`, the chain id, lease ids and tenant, and nothing else. It carries no subject, agent, server or tool, not even as tags (the index key is gone too). The answer to the caller is the same as today's audit refusal, with `reason` `encryption_key_unavailable`. Token requests answer `503 encryption_key_unavailable`.
- **Revocations** by lease, chain or session still take effect (they need only clear state); one by user needs the index keys (amendment of 2026-12-22 below). Their record is a header-only `lease_revoke` record with the lease ids and the operator's subject.
- **Reads that need content** answer `503 encryption_key_unavailable`. `GET /admin/audit` lists entries with their clear header and `"content": "key_unavailable"`. `attenuo audit verify` without `--open` is unaffected.
- **Checkpoints** of sealed entries wait (section 2), so a long outage stops that tenant's chain at the tamper bound, as with a signer outage. Header-only and key records do not need opening and are signed.
- Other tenants are not affected.

**Restarts and takeovers during an outage.** A Postgres standby that takes over writes with its spare DEK (section 3), within its own `max_unavailable_seconds` from its last KMS call. A process that starts while the KMS is unreachable has no keys. For a tenant other than the default, the tenant loads in a degraded state: its routes answer as above. For the default tenant the server also starts degraded rather than refusing to start: `/readyz` is not ready, decisions are denied with header-only records, revocation works, and the keys are fetched as soon as the KMS answers. This applies only to "unreachable" and to a refused credential. A key-level refusal, a wrong key (a commitment that does not match) or a misconfiguration stops the start for the default tenant, as before.

**Withdrawal is recoverable unless the key is destroyed.** When access comes back (the customer restores a policy or re-enables the key), the next KMS call succeeds and the tenant resumes; `encryption.key_restored` is appended. Only destroying the key in the KMS, or a platform shred (section 7), is final.

### 5. The AEAD and the KMS interface

**AEAD (N1).** AES-256-GCM from `ring::aead`, 96-bit nonce, 128-bit tag, key from HKDF (section 3).

- **Nonces**: 96 random bits per encryption. At 2^28 encryptions per DEK the chance that two nonces collide is about 2^-41, far below NIST's 2^-32 target. Each DEK encrypts in one process only (section 3), so HA pairs, restarts and takeovers share no nonce space and no counter is kept in the database.
- **Associated data**, canonical JSON: a record, `["attenuo-seal-record-v1", header]` (section 2); a column value, `["attenuo-seal-value-v1", tenant, table, column, primary key values..., dek_id]`; a wrapped key (file backend), `["attenuo-dek-wrap-v1", backend, kek_version, tenant, dek_id, purpose]` (amendment below).
- **No trial decryption.** Every envelope names its DEK, and a DEK is checked against its commitment before use, so attenuo never tries several keys on one ciphertext.
- **Why not N2 (counter nonces):** one bug that resumes a DEK repeats nonces, and a repeated GCM nonce leaks the authentication key. **Why not N3:** `ring` has neither; a RustCrypto crate would fit `deny.toml`'s licences but adds a second AES implementation to review, for a margin N1 has by capping DEK use.

**KMS interface.** One trait, in a new crate `attenuo-kms` that the server and the CLI share (Owner decision 5):

```rust
pub trait KeyWrapper: Send + Sync {
    fn backend(&self) -> &'static str;               // "file", "vault"; later "aws-kms", "gcp-kms"
    fn key_ref(&self) -> &str;                       // printable, no secret
    fn wrap(&self, key: &[u8; 32], ctx: &WrapContext, deadline: Instant) -> Result<Wrapped, WrapError>;
    fn unwrap(&self, w: &Wrapped, ctx: &WrapContext, deadline: Instant)
        -> Result<Zeroizing<[u8; 32]>, WrapError>;
    fn rewrap(&self, w: &Wrapped, ctx: &WrapContext, deadline: Instant) -> Result<Wrapped, WrapError>;
}
```

`WrapError` kinds come in three classes, and only one withdraws keys:

- **service** (`unavailable`, `timeout`, `bad_response`): the KMS could not be used. Keep cached keys within the bound.
- **credential** (`credential_refused`): attenuo's own identity at the KMS was refused (an expired or revoked Vault token). This hits every tenant that uses that credential, so it is treated like an outage, not a withdrawal: keys kept within the bound, a loud error, `/readyz` degraded. Otherwise one expired shared token would shred every tenant's cache at once.
- **key** (`key_denied`, `key_not_found`, `key_disabled`): the credential works but this tenant's key is refused, gone or disabled. Drop that tenant's keys now. (Amended on 2026-12-24, below: when the refused key was read from a row, the service is first asked for the process's own keys.)

A backend must tell the classes apart. For Vault, where a policy refusal, a missing key and a dead token may all answer `403` (ADR-0035 fact 7), the backend asks `auth/token/lookup-self` after a `403`: a token that Vault refuses there too is `credential_refused`; a token that it accepts is `key_denied`; a lookup with no clear answer is neither, but the service class (amendment of 2026-12-22).

**Backends.**

1. **`file`**: 32 random bytes in base64, in a file owned by the server's user with no access for its group or others (mode `0600` or `0400`), or owned by root with at most read for its group and none for others (`0640` or `0440`), as for the TLS key file; refused on a system without Unix owners and modes; wrapping with AES-256-GCM in process. The key is in memory for the process's life. The start refuses a key file in the database's directory. Shredding is deleting the file and every copy.
2. **`vault`**: Vault Transit with an `aes256-gcm96` key, through `encrypt` and `decrypt` (Vault 1.13 or later; not its `rewrap`: amendment of 2026-12-22). The connection settings and rules are those of `[issuer.vault]` (ADR-0035). The client moves from `external_signer/vault.rs` into `attenuo-kms` so the signer and the wrapper share it.
3. **Later: `aws-kms` and `gcp-kms`.** ADR-0041 (a cloud KMS signer, written in parallel) adds the cloud clients to `attenuo-kms`; the wrappers reuse them. Config sections follow the Vault pattern (`[encryption.aws_kms]`) with the same names for the shared connection settings; if ADR-0041 introduces named connections, `[encryption]` takes `connection = "<name>"`.

**Config.**

```toml
[encryption]                     # the default tenant and the platform
backend = "vault"                # "file" or "vault"
cache_seconds = 300
max_unavailable_seconds = 900
dek_max_age_seconds = 86400
index_key_max_age_seconds = 2592000
# key_path = "/etc/attenuo/kek/kek.b64"     # backend = "file"

[encryption.vault]
address = "https://vault.internal.example:8200"
mount = "transit"
key = "attenuo-kek"
token_path = "/vault/secrets/token"
ca_pem_path = "/etc/attenuo/vault-ca.pem"

[tenancy.encryption]             # every other tenant; platform config only
backend = "vault"
key_prefix = "kek-"              # Transit key "kek-<tenant>"
# [tenancy.encryption.tenants.acme]
# namespace = "acme"
# key = "attenuo"
```

A `tenant.toml` cannot set or name its key (ADR-0039 section 2). With tenancy on, every tenant is encrypted or none is.

**Start-up checks**, per tenant: the KMS key's type (`aes256-gcm96`) and that it is not exportable; unwrap the newest DEK and index key and check them against their commitments in the chain; wrap and unwrap a fresh key. A failure names the tenant, backend, key reference and kind, never a token or key, and leads to the degraded start of section 4 or a refusal.

**What is logged and audited.**

| Event | Server log | Metric | Audit record (clear key record) | KMS log |
|---|---|---|---|---|
| DEK made or spare claimed | info | `encryption_deks_created_total` | `encryption.dek_created` (dek id, commitment, KEK ref and version, node, epoch) | one wrap |
| Key unwrapped | debug | `encryption_kms_requests_total{backend,op,result}`, duration | none | one decrypt |
| KMS unreachable or credential refused | warn at start and end | `encryption_kms_failing{tenant}`, `encryption_keys_cached{tenant}` | `encryption.key_unreachable` when the bound is reached, `encryption.key_restored` after | |
| Key-level refusal | error | same | `encryption.key_withdrawn` | the refused call |
| Rewrap, index key, forget, enable | info or warn | | `encryption.rewrap`, `encryption.index_key_created`, `encryption.forget`, `encryption.enable` | |

### 6. Search and indexes

Keyed tags: `HMAC-SHA256(tag key, ["attenuo-tag-v1", field, value])`, the first 32 hex characters, prefixed `t1:`, where the tag key is HKDF-SHA256 of the index key with info `["attenuo-index-tag-v1", tenant, ix]` (section 3). So the same index key bytes under another tenant or epoch give unrelated tags, and tags cannot be joined across tenants or epochs even if bytes were reused. They are in the hashed header and copied into the column each filter reads, so the SQL does not change. `matches` in Rust stays the authoritative check once the record is open (`crates/attenuo-audit/src/query.rs` lines 50 to 80).

| Query | Where | Field | With encryption | Leak |
|---|---|---|---|---|
| `?subject=`, `?agent=`, `?server=`, `?tool=` | `entries_matching` (`sqlite/log.rs` around line 2484), `by_subject` | tagged fields | tag under each index key of the range | equality within one index epoch |
| `?lease=`, `?chain_id=`, `?kind=`, `?decision=`, `?reason=`, `since`, `until` | equality, time | clear | clear | ids, counts and times |
| admin record by kind, tool, decision (`first_entry_after`) | `sqlite/log.rs` around line 2627 | `tool` | tag | as above |
| issuance records of a run | by `chain_id`, `kind` | | clear | |
| identical-retry approval | `approvals_call_idx` | `call_hash` | tag | equality within a run |
| revoke by user, lease tree by user | `lease_subjects (subject)` | `subject` | tag | equality |
| console sessions of a subject | `console_sessions (issuer, subject)` | `subject` | tag (platform key) | equality |
| connections of a user | `user_connections (user_tag, provider)` | `user_tag` | tag | equality within one index epoch, clear provider beside it |

S2 (decrypt and scan) stays the fallback for fields with no tag; it does not scale to a month of a busy log. S3 leaks exactly what BYOK customers ask to hide.

**Tags can be reversed by joining.** A tag says nothing alone, but an opened copy of the same entry, kept elsewhere, names it: an OpenTelemetry span or a log line with the same `chain_id` and time, or an `opened` SIEM line with the same record id, tells whoever holds both which server or tool a tag stands for, and then every entry with that tag in the same index epoch. This works after a shred too. Keeping spans, logs and SIEM copies is the operator's choice; the guide says that each of them undoes part of the shred for whoever holds it.

### 7. Crypto-shredding

**What "destroyed" means.** A tenant's data is shredded when no copy of its KEK can be used and no unwrapped key exists anywhere. Any one of these starts it:

1. the customer destroys the KEK in the KMS (Vault: allow deletion and delete, or trim every version; a cloud KMS: schedule deletion, final after its waiting period);
2. the customer withdraws attenuo's access to the key or disables it (recoverable, section 4);
3. the platform runs `attenuo tenant shred <tenant>` or `POST /admin/tenants/{tenant}/shred` (platform admin, step-up): forget the tenant's keys on every node, delete its `encryption_keys` rows, and disable the tenant. This also defeats a KEK later restored from a KMS backup, for this database but not for older database backups. It cannot be undone, so it takes two platform admins (below).

attenuo learns of 1 and 2 at its next KMS call, at most `cache_seconds` later, or `max_unavailable_seconds` while the KMS is unreachable. `POST /admin/tenants/{tenant}/encryption/forget` drops keys at once: on the node that answers, and on every other node at its next cache check through a marker row.

**Who can shred.** Way 3 follows the rule for removing a tenant ([ADR-0043](0043-removing-a-tenants-data.md) section 10), which is not built either. One platform admin asks and **another** confirms:

- The same setting decides, `[tenancy] destroy_confirm` (proposed), `"another_admin"` by default. A team with one admin sets `"any_admin"`, for removals and shreds together. The stricter of the rule at the request and the rule at the confirmation applies.
- The same pairs are accepted and the same ones refused: two console sign-ins of the same issuer and `client_id` with another `sub`, or two named operators with another name and another token. A session counts only with the `client_id` it was made with. One of each kind is refused, and so is `[admin] token` on either side. A request that nobody could confirm is refused at once.
- Both type the tenant's name, and a console sign-in needs a step-up for each. There is no waiting period. The request ends after 24 hours if nobody confirms it, and any platform admin can cancel it. The confirmation names the id of the request that the second admin was shown, so it cannot land on a later one. Nothing is destroyed before the confirmation.
- The switch `[tenancy] removal` does not apply to a shred on its own. What guards it is the second admin.
- The request, the confirmation, a refused confirmation and a cancel are recorded in the platform chain, each with its actor.
- **In an emergency one admin is enough to stop access:** disable the tenant (its file, then a tenants reload), then `forget`. `forget` alone only clears the keys in memory: while the KMS answers, the next use gets them again. Both can be undone. Only destroying the key rows waits for the second person.
- **The offline command cannot tell who runs it.** So `attenuo tenant shred` talks to the running leader, and there is no offline form. Whoever holds the database can delete the key rows without attenuo; this rule does not claim to stop that.
- A shred that is a step of a removal needs no request of its own. The two admins of the removal have agreed to it.

Ways 1 and 2 stay with the customer. They need nobody at the platform.

**Complete shredding needs the KMS side.** A KMS keeps backups and snapshots (Vault storage snapshots hold Transit keys). Destroying a key is final only when those are gone; that is the customer's or KMS operator's job.

**Losing a key by accident is the same event as shredding.** There is no recovery inside attenuo: no escrow, no second wrap. The runbook (plan PR 7) says what to keep: the KMS's own backups, an optional second KEK the customer holds and wraps the same DEKs under (a customer choice, off by default, since it is a second key to destroy), and what is lost for good without them.

**What remains readable after a shred**, by anyone holding the database or a backup: the clear header of every entry (times, kinds, decisions, reasons, tenant, chain and lease ids, tags as equality labels within an index epoch), lease and approval structure, expiry times, counters, HMACs, configured names in the lease tables, the KEK reference, DEK ids and commitments, and every row written before encryption was enabled.

**What shredding does not reach**, stated plainly:

- **Copies exported in the clear**: `opened` SIEM lines, `attenuo audit export --open`, approval and lease notices sent to webhooks, OpenTelemetry spans, server log lines. A sink can be set to `content = "sealed"` (the envelope, with the v3 hashes) or `"both"`; the default stays `"opened"` (Owner decision 4). These copies also allow the tag joins of section 6.
- **Clear history** from before encryption was enabled. It stays clear in the database, in its prune archives and in backups. attenuo does not seal it (the first draft proposed sealed archives of clear history; they could not be verified without the key, and automatic prune needs archives it can make again byte for byte, which fresh nonces prevent). The way to remove it is to prune it and destroy those archives.
- **Old copies inside the database files.** SQLite keeps freed pages and the WAL; Postgres keeps dead row versions in a table's file until `VACUUM (FULL, ANALYZE)` of that table. Old values can stay in the statistics for longer ([what to do](../guides/encrypting-stored-data.md#copies-from-before-the-step)). WAL segments and base backups hold both. With encryption on, SQLite runs with `secure_delete = ON`, and `attenuo audit backup` writes the copy with `VACUUM INTO`, which leaves free pages out, instead of the page-copy API. Rows sealed late by `seal-existing` were clear before: their old versions may survive in WAL archives and older backups.
- **Platform HMAC keys.** `budget_meta`'s keys were made by SQL in clear and are in every backup and possibly in free pages; wrapping them later does not reach those copies. Per-user window digests survive a tenant shred, and whoever has `user_key` can test a guessed subject against them for that tenant (the tenant is in the digest's input, so they do not link one subject across tenants). A tenant created with encryption on gets its own HMAC keys, made in process and wrapped by its KEK, so its windows, spans and budget values are shredded with it. An existing tenant that turns encryption on keeps the platform keys, since new keys would restart its per-user windows and give every user a fresh allowance.
- **Sink blind keys.** A sink created after encryption is enabled stores its blind key wrapped by its tenant's KEK (a new column; the clear column becomes optional). An existing sink keeps its clear key: the key cannot change (a trigger refuses it, so that blinded hashes stay linkable for the receiver).
- **Process memory, swap, hibernation images and VM snapshots** (section 3).
- **Checkpoints and anchors** sent to `[audit.sink]`: no content.
- **Backups** taken while encryption was on hold ciphertext and wrapped keys: shredded with the KEK.
- **Key bundles** (`attenuo encryption export-keys`, section 8). A bundle holds the tenant's key rows, each wrapped under the KEK version of its day. Deleting the rows here (way 3) does not reach the copies, and a rewrap does not reach them either until the old KEK version is disabled or destroyed. With the KEK still usable, a bundle opens the exports, the backups and any copy of the database. What ends that is destroying the KEK (ways 1 and 2). Each bundle given out has a record in the tenant's chain (tool `admin.encryption.keys.export`) that says when and by whom. In a sealed chain that record is sealed too, so it can be found and read only while the tenant's keys can be used: list the bundles **before** a shred (amendment of 2026-12-24, item 7).

**Reading after a shred.** Content routes answer `410 encryption_key_withdrawn`; the audit list shows the clear header with `"content": "key_withdrawn"`; `audit verify` without `--open` passes. A shredded tenant is disabled. The unsigned tail of its chain at the time of the shred stays unsigned (the signer cannot open it), bounded by the tamper bound.

### 8. Migration, schema, reading and cost

**Schema.** All the DDL in one migration (the next free number when the work lands; main is at 17), after the multi-tenancy plan's own schema work, on SQLite and Postgres:

- `encryption_keys` and `encryption_state (tenant, values_sealed_at)`, row-level security on Postgres; grants: the runtime role inserts key rows and updates only `state`, `claimed_*` and `retired_at`; deleting is a `SECURITY DEFINER` function used only by a platform shred;
- a forget marker table (tenant, generation);
- `record_id` unique among each chain's retained rows (`audit`, `tenant_audit`; an expression index on SQLite); a pruned record's id is free again;
- the v3 branch in both chain trigger functions and the envelope reading in the pending insert check; the pending delete guard unchanged (the same envelope moves into the chain);
- `audit_meta.entry_hash_sealed`, migration-only, in the guard's list;
- `blind_key` made optional with a `blind_key_wrapped` column (exactly one set) on both cursor tables, and the guards changed to keep either immutable;
- the record format gate (`min_reader_version`, ADR-0037 section 9) is raised by `attenuo store enable-encryption`, which runs as the schema owner, so an older binary refuses the store; SQLite's schema version does that there.

**Turning it on.** `attenuo store enable-encryption [--tenant]`, offline on SQLite and with the leader stopped on Postgres, run as the schema owner: checks the KMS, makes the first index key, appends `encryption.enable` and `encryption.index_key_created`, wraps the platform HMAC keys (on enabling the default tenant), and raises the gate. Rows after it are sealed; rows before it stay clear and keep verifying as v2. `attenuo store seal-existing` (online, batched, resumable) then seals the clear values of the lease-store and console tables and sets `values_sealed_at`; after that a clear value in a sealed column is refused on read.

**Downgrade.** One-way for the audit chain. `attenuo audit export --open` makes a plaintext copy for anyone who has to leave.

**Exports and archives.** `attenuo audit export` and prune archives write envelopes as stored (reproducible: no new nonce), so automatic prune keeps working. Key rows are exported apart as a key bundle (`attenuo encryption export-keys`: the wrapped DEK and index key rows with their commitments, no plaintext key). **An auditor without the server's config** opens an export with `attenuo audit verify --open --keys <bundle>`, using a KMS identity the customer gives them; the commitments are checked against the export's own `dek_created` records.

**Import.** `attenuo store import` and `attenuo tenant import` copy envelopes and key rows as stored, verify the source chain without the key, and check that the target's KEK unwraps every copied key and that each matches its commitment before they commit.

**Cost to measure** (plan PR 14): an append with one seal, four tag HMACs and the envelope; the signer opening every entry it signs; row size (about a third more for base64, plus about 200 bytes of header and tags); `GET /admin/audit` with opening; **long reads over many DEKs** (a year of history with one DEK per process per day is several hundred DEKs, each one KMS unwrap at first use: the cache holds at most `max_cached_keys` per tenant, default 1024, unwraps run in parallel up to 8, and a read that needs more than `max_unwraps_per_request`, default 64, answers what it opened and a cursor); start-up with many tenants; the capacity benchmark with and without encryption.

### 9. Threat model

New attacker capabilities, after A9 and A10 of ADR-0039, added to the [threat model](../spec/threat-model.md#attacker-capabilities) when the first sealing PR lands:

- **A11. A database credential holder**: the runtime login, a read replica, a SQL injection, a DBA.
- **A12. A backup or disk thief**: a database backup, volume snapshot, WAL archive, prune archive or disk, offline.
- **A13. The host operator**: root on the attenuo host, its memory, files and environment.
- **A14. The KMS operator**: the customer's KMS, or the platform's Vault.

| | Covered | Not covered |
|---|---|---|
| A11 | Sealed content after enabling; tags not reversible without the index key; appended garbage or replayed envelopes stop the signer (section 2) | Clear headers and tag equality; clear history; rollback of a sealed cell (section 1); enforcement-state integrity; appended entries in the unsigned tail until the signer reaches them |
| A12 | Everything sealed, if the KEK is not in the same backup; after a shred, for good | Clear history, platform HMAC keys, freed pages and WAL of late-sealed rows, backups from before enabling |
| A13 | Nothing while the server runs; every unwrap is in the KMS log, a withdrawal ends their access within the bound, and they never hold a KMS KEK | Whatever they copied, including memory snapshots |
| A14 | Alone, nothing to read; a KMS that answers with another key fails the commitments | With the database too, everything; destroying the key is a denial of service by design |

**For a hosted service**, say it plainly: BYOK gives the customer a kill switch, a log of every use of their key, and protection of everything at rest. It does not hide the data from the running service (A13).

## Consequences

- Good, because databases, backups, replicas and archives hold ciphertext, and one tenant's key can be destroyed alone.
- Good, because the chain verifies without the key, and every checkpointed sealed entry carries the server's check of its content.
- Good, because only `ring`'s AES-256-GCM, HKDF, HMAC and random source are used, and the KMS only wraps keys.
- Good, because encryption at rest with a key file comes first and is useful alone.
- Bad, because keyless verification proves less than it does for a clear chain (section 2), and some metadata stays clear by design.
- Bad, because copies exported in clear, spans and logs are not recalled, and clear history stays clear.
- Bad, because the KMS joins the availability path: past the bound, a tenant's decisions are denied (and recorded as header-only denials).
- Neutral, because an entry hash v3 and an envelope format must be added to `attenuo audit verify`, both SDK verifiers and both Postgres chain triggers.

### Confirmation

Published test vectors for the envelope, the associated data, the tags, the commitment and the v3 hash, used by the Rust, Python and TypeScript verifiers; a property test that Rust and both Postgres triggers agree; the conformance suite with encryption on; a golden clear log byte for byte after every PR; a sealed log that verifies with no key and after its key file is deleted; a signer that refuses an appended envelope that does not open, a duplicate record id and a swapped DEK row; cross-tenant cases; tests against the fake Vault for every error class and both cache bounds with an injected clock; the plan's mutations, each caught by a named test.

## Pros and Cons of the Options

- **H1** verifies without the key, no guess testing, content attested by the signer; sealed rows never re-encrypted. **H2** no new format; unverifiable without the key, open to guess testing. **H3** allows re-encryption; a commitment scheme for a gain K1 does not need.
- **E1** per tenant, shreddable alone, verifiable; changes every store write path. **E2** no code; one key for everything, no per-tenant shredding; still recommended under E1 as defence in depth. **E3** nothing protects the live database or replicas.
- **K1** one KMS call per key per cache period. **K2** a KMS round trip per value. **K3** the KEK in memory: no kill switch, no KMS log.
- **N1** robust to restarts and HA, with a use cap. **N2** one resumption bug repeats nonces. **N3** a new crypto crate.
- **S1** filters work, equality leaks within an epoch. **S2** no leak, scans that do not scale. **S3** names stay clear.

## More Information

Related: [ADR-0015](0015-audit-retention.md), [ADR-0030](0030-upstream-credentials.md), [ADR-0035](0035-external-signer.md), [ADR-0036](0036-audit-export-to-siem.md), [ADR-0037](0037-postgres-and-high-availability.md), [ADR-0038](0038-single-writer-latch.md), [ADR-0039](0039-multi-tenancy-and-console-sso.md), [customer-held keys plan](../design/byok-plan.md), [backup and restore](../guides/backup-restore.md), [threat model](../spec/threat-model.md). ADR-0041 (cloud KMS signer) shares `attenuo-kms` (section 5).

**2027-01-01: old rows on Postgres.** The two sentences on Postgres, in section 7 and under "Facts used from memory, not verified", named a plain `VACUUM`. They now name a `VACUUM` with `FULL` of one table, as the report of `store enable-encryption` does. A plain `VACUUM` can leave the bytes of an old row in the file, and a `VACUUM` of the whole database by a login that is not a superuser can fail when another session drops a table. [The guide](../guides/encrypting-stored-data.md#copies-from-before-the-step) has the statements.

### Changes after review (2026-12-09)

1. Every clear field (tenant, lease ids, tags) is in the hashed envelope; the tenant trigger reads `tenant` from it.
2. HKDF splits each DEK into an AEAD key and a commitment key; commitments are in the hashed `dek_created` records and checked on every open.
3. The whole header is associated data; the signer opens what it signs and refuses duplicate record ids; what keyless verification proves is restated.
4. No stored "sealed from" position: no clear entry after a sealed one, with two exceptions of fixed schema; the configuration decides; encryption cannot be turned off for a chain.
5. Denials during an outage are recorded as header-only records; credential refusals are not withdrawals; spare DEKs for takeovers; degraded start; key records bounded.
6. Sealed archives of clear history dropped; exports and archives stay reproducible; keys travel as a separate bundle.
7. Shredding gaps stated: tag joins, platform HMAC keys, backups' free pages (`VACUUM INTO`), swap and snapshots, suspend-aware clocks; index keys rotate by epoch; new tenants get their own HMAC keys.
8. The one-process invariant behind the nonce count is stated and enforced by an open-only key type.
9. Rollback of a sealed cell is stated as a limit, with why a version would not help.
10. Code references corrected; one schema migration.

### Amendment (2026-12-09): the sealing primitives as built

The first code (plan PR 1, `crates/attenuo-audit/src/seal.rs`, vectors in `crates/attenuo-audit/tests/vectors/sealed-v1.json`) fixed these details, which the text above left open or stated too loosely. The ADR is still proposed, so they are amended here rather than in a new ADR.

1. **Tags are made under a key derived from the index key**, bound to the tenant and the index key id (`["attenuo-index-tag-v1", tenant, ix]`), not under the index key bytes. With the bytes used directly, the same bytes under two tenants or two epochs would give equal tags, which a reader could join. The index key's commitment uses its own derived key (section 3).
2. **HKDF info and committed messages** are the canonical JSON of `[label, tenant, id]`.
3. **A default-chain record never carries `tenant`.** An envelope whose `tenant` is `default`, or not a tenant name, is refused when it is parsed, so a verifier without the key and a reader with it agree on what is valid.
4. **Integer row keys** in a value's associated data are limited to plus or minus 2^53, the range in which every RFC 8785 encoder writes the same digits.
5. **The chain depth shows.** `chain_depth` is sealed, but `leases` is clear (section 1) and `agents` holds one tag per agent, so the lengths of both give the depth of every entry. This is a known limit, not changed: the lease ids are clear because enforcement and the run view need them, and hiding the count of agent tags alone would hide nothing.

### Amendment (2026-12-09): the key wrapper as built

The second step (plan PR 2, `crates/attenuo-kms`) fixed these details of section 5.

1. **One more key-class kind, `unwrap_refused`**: the wrapped key does not unwrap under this KEK and context (another tenant, id or purpose, another KEK, changed bytes). It withdraws the tenant's keys like the other key-class kinds.
2. **The `file` backend wraps under a key derived from the KEK**: HKDF-SHA256, salt empty, info `attenuo-kek-file-wrap-v1`. The KEK is never used as a key itself, as with DEKs and index keys.
3. **The key file is read at every wrap, unwrap and rewrap** and compared with the key read at start; the cache keeps those calls to about one per key per `cache_seconds`. A file that is gone or holds another key is a key-class error at once. A file with another key is never taken up. A read refused for the file's contents or a file rule is made once more at once, so a file rewritten in place and read half written does not withdraw keys; the key file is replaced with a rename.
4. **The wrap context binds the backend and the KEK version**: the associated data of a wrapped key is `["attenuo-dek-wrap-v1", backend, kek_version, tenant, key_id, purpose]` (section 5's form, with the backend name and the version as a JSON number added).
5. **Wraps under one file key.** Every node that uses a key file wraps under the same derived key, with random 96-bit nonces, for the KEK's whole life. A KEK wraps a few keys per tenant per process start and per day, so even a million wraps give a chance of a repeated nonce of about 2^-57, far within the limit of 2^32 encryptions per key.
6. **`max_cached_keys` is per tenant**, so one tenant reading many old DEKs never pushes out another tenant's keys.
7. **The bounds hold for what the cache gives out.** `KeyCache::unwrap` returns a `KeyHandle`. A handle is current while it comes from the same cache, its own key is still held (not dropped at its bound, pushed out by the size bound or replaced by another key under the same id) and its tenant's keys have not been withdrawn or forgotten since. A withdrawal or a forget moves the tenant to a new generation; each cached key has its own serial, so one key reaching its bound ends only its own handles. A caller that keeps a key, or a key object built from it, across requests uses it through `KeyCache::with_key`, which runs only while the handle is current, or checks `KeyCache::is_current` before each use; `KeyHandle::expose` is for immediate use in the same request. The cache gives the mechanism and states the rule; the key ring (plan PR 4) and the server (plan PR 7) enforce it.
8. **A hit must match the wrapped key** (backend, KEK reference and version, bytes) as well as the tenant, id and purpose, so a key row replaced under the same id is unwrapped again. A cached key knows up to four wrapped rows. After a rewrap, the first good call with the new row that gives the same key bytes adds the row to the cached key, which keeps its time and its handles. The rewrap command tells the cache of the node that runs it (`KeyCache::adopt`), so there the new row is a hit at once. A node that was not told finds the new row a miss and makes one call; during an outage it refuses the key for the new row until the key service answers, though the old row's key is still in its cache.
9. **No single flight.** Concurrent requests that find a key due at once each call the KMS; plan PR 9 adds one call per key and a pause between tries during an outage (built: amendment of 2026-12-22).
10. **Marking the process not dumpable** is the program's choice, made once at start, not a side effect of building a cache or a key file wrapper.

### Amendment (2026-12-22): sealed values

The first part of plan PR 6 (`crates/attenuo-audit/src/value_seal.rs`, `crates/attenuo-server/src/encryption/sealer.rs`) fixed the first five of these details of sections 1, 4 and 6, and its last part (the console's sessions) the sixth. The SQLite and the Postgres store use it when they are given keys, which no config does yet.

1. **The sealer sits in the stores**, SQLite and Postgres, not in the handle that names a tenant for them. The stores compare values and build records inside their transactions, where the handle cannot reach. The keys are got ready before the store takes its lock or opens its transaction, because the key rows are in the same store; inside, sealing works from memory only.
2. **Which revocations need only clear state** (section 4). A revocation by lease, by chain or by session does. It never fails for a key; with no key to seal the operator's reason with, the lease row is written with no reason, and the reason is then only in the answer, the `lease.revoked` notice and the server's log: the audit record of a revocation holds a digest that covers the reason, not its text. A revocation by user looks leases up by the tag of the subject, so it needs every index key of the tenant. When one of them cannot be used it fails and changes nothing, rather than revoke some of the user's leases and report that it revoked all. When it finds that only after a first pass has committed, it fails too, what was revoked stays revoked, and the answer says so.
3. **Row keys in the associated data** (section 5). They are the primary key of the table, except `id` for `approvals` and `event_id` for `notice_outbox`. The primary keys of those two (on SQLite for `approvals`, on both stores for `notice_outbox`) are numbers the database gives at the insert, when the value is already sealed. The columns used are unique and never change.
4. **What a tagged column holds** (section 1). Only the tag. The value and the id of the index key the tag was made under are in the envelope of a sibling cell of the row: `call_hash` in `approvals.arguments`, `subject` in `lease_subjects.issuer`, `subject` in `console_sessions.display`. A read makes the tag again from them and refuses the row when it differs, so a tag cannot be changed on its own.
5. **A lookup covers every index key the tenant's audit chain vouches for**, also the lookup of an identical approval. The chain, not the key rows, says which keys those are: a vouched key that cannot be used fails the lookup, and a key row the chain does not know is ignored.
6. **The console during an outage** (section 4). A console session is a platform row and needs the platform's keys. While they cannot be had, a sign-in, a step-up and every use of a session are refused with a 503 and change nothing; the admin token still works. A key that was withdrawn makes the answer a 500: a sign-in and a use of a session still change nothing, but a step-up ends its session, since the server cannot read then what the session holds. A logout needs no key: it deletes the session by the digest of its id, and its audit record names no account when the session could not be opened. Ending an account's sessions by `sub` looks them up by tag, under each index key of the platform that can be used, and ends those first. When an index key cannot be used, it opens the sessions of the issuer that no known tag names, one by one, and ends those of the account by the digest of their id. A session that is refused when it is opened is ended too, and counted with the account's: nobody can use it, and it does not say whose it is. When the row of a data key is damaged or gone, that is every session of the issuer under that key, and their people sign in again. One whose key cannot be had, or was withdrawn, stays, and the call is then an error: it never says that all are ended when that is not known. What was ended stays ended. The audit record says with its reason, `admin_action_unfinished`, that the call did not finish; how many were ended is in the server's log, and in the record only under its digest. The answer says to send the call again, for a withdrawn key once the key is back. A logout, or such a call, whose audit record cannot be written because the keys of the audit log cannot be used stands without it; the server's log has the record, and `admin_actions_unaudited_total` counts it. Whether a session ended is known from its clear times, so sessions still end in time, and are deleted, with no key.

### Amendment (2026-12-22): the Vault backend as built

Plan PR 9 (`crates/attenuo-kms/src/vault/`, `src/cache.rs`) fixed these details of sections 3 and 5. Its "As built" note has the whole table of failures.

1. **Vault's `rewrap` is not used.** It cannot use associated data (its source declares the field for the items of a batch and never reads it), so Vault refuses to rewrap a key that was bound to its context. A rewrap is a `decrypt` and an `encrypt`, and the plaintext key is in attenuo's memory for a moment, in buffers that are zeroed. Section 3's "Vault Transit's rewrap never shows attenuo a plaintext key" was wrong and is corrected there. It gives nobody more than they had: a process that may rewrap may unwrap.
2. **The binding depends on `associated_data`**, which Transit's `encrypt` and `decrypt` take from Vault 1.13 on. An older Vault ignores it and says so only in a warning in its answer. The start check wraps a test key and refuses a Vault that answers with that warning or gives the key back for another context, and a wrap or an unwrap refuses an answer with the warning at any time.
3. **The KEK version is chosen by attenuo**: a wrap reads the key and names the latest version in the request, since the version is part of the associated data.
4. **After a `403`** the token file is read again, unless another token is in use by now; the wait for it is short, as the file can be on a filesystem that hangs. Then `auth/token/lookup-self` is asked with the token that was refused. Refused as well: `credential_refused`. Answered: the request is made once more, and a second "permission denied" is `key_denied`, unless one of the two refusals called the token invalid: then a node of Vault did not know the token, and it is `credential_refused`. Before 1.17 Vault has no such word, so there, in a cluster whose nodes disagree about a token for a moment, a dead token can be taken for a refused key. A lookup that gets no clear answer (no connection, a timeout, `429`, `5xx`, anything not in Vault's form) is the service class: withdrawing keys needs a positive answer. The same goes for a `400`: only Vault's own words for a missing key, a version switched off or a ciphertext that does not open are key-class. "Version is too new" is not one of them: a node that has not seen a rotation yet says it, and so does a Vault restored from before one.
5. **The start check** also refuses a key with `allow_plaintext_backup`, which takes the key out of Vault as an export does and, like `exportable`, cannot be unset. `deletion_allowed` is reported, not refused: section 7's shredding needs it.
6. **The policy** the token needs: `read` on `<mount>/keys/<key>`, `update` on `<mount>/encrypt/<key>` and `<mount>/decrypt/<key>`, and `auth/token/lookup-self`, which Vault's `default` policy gives. Not `create` on `encrypt`: with it, an `encrypt` to a key that does not exist makes one.
7. **One call per key, and a pause.** This replaces item 9 of the amendment of 2026-12-09. Requests that find the same key due share one call. After a failure of the service or credential class the key service is left alone for 5 seconds for that tenant, then one call is let through; an answer that is not valid (`bad_response`) does the same for its own row only, not for the tenant; a kept key is used meanwhile, within `max_unavailable_seconds`, which the pause does not extend.

### Amendment (2026-12-23): sealed records as they are written

The writer (plan PR 5, `crates/attenuo-audit/src/record_seal.rs`) fixed these details of sections 2 and 3.

1. **A key's record says when the key went into use** (`encryption.made_at`), apart from the time the record was written. The limit on a data key's age counts from it, and a record written a second time says the same as the first.
2. **A key's record is appended by itself**, and is durable before anything is sealed under the key, not in one batch with the first sealed record. A column value sealed under the key waits for the same record. The chain can hold the record of one key more than once; the copies must agree, or the key is refused.
3. **A pending record on Postgres is sealed when it is written**, not when it reaches the chain.
4. **`tenant.import` stays in the clear where it starts an imported chain's own section**, before any key of the tenant is in that chain. Its copy in the platform's chain is sealed as any other record there.
5. **A prune keeps the records of the keys.** Before the entries go, each key whose last record is among them gets a new one at the end of the chain, the same but for its id and its time. So the retained chain vouches for every key the tenant has, whatever was pruned.
6. **The prune opens what its checkpoint covers**, as the signer does, and seals its own record.
7. **A search uses every index key of the chain**, not only those of the range (section 6). A chain makes one a month, so the list stays short, and the chain says at once which keys there are. A key that cannot be had fails the search.

### Amendment (2026-12-23): exports and archives of a sealed log

The exports (plan PR 8) fixed these details of section 8.

1. **The format is `attenuo-audit-export-v4`**, for the export or archive of any chain whose declared range holds a sealed entry. The plan said version 3, which became the format of a tenant's chain in 0.6.0. A verifier older than version 4 refuses such a file at its header, and one that knows version 4 refuses a sealed entry in a file of version 2 or 3. The export of a range with no sealed entry keeps its version and its bytes.
2. **The stored rows choose the format**, not the configuration, the clock or a filter, so an archive made again is the same file.
3. **The record id of a sealed entry is on one entry only**, over all the files that are verified together. The store can keep apart only the ids of the rows it still has. So a copy of an archived sealed record that was appended to the live chain is found when the archive and the live export are verified together, not in the live export alone.
4. **An opened copy has a format of its own**, `attenuo-audit-opened-v1`, and is never evidence. Section 8 lets an export write its records opened. Such a file keeps the hashes of the sealed entries, which nobody can recompute from the records it shows, so every verifier and every import refuses it by its name. Its last line counts the entries and the ones that were not opened, and a copy that ends without that line is not whole: a key that cannot be had ends the copy with an error, not early.
5. **An answer never passes a header off as the record.** A route that shows a sealed entry says in `content` what `record` is: `opened`, or why the clear header is all it has (`key_unavailable`, `key_withdrawn`, `not_opened`, and in a page of the list `not_asked`). A member that is missing in a header is not known. A refund that needs a sealed record answers that the key cannot be used, and not that the decision charged nothing.
6. **The automatic prune does not wait for a key to decide what is old enough.** An admin record that it cannot open may be the record of a prune. It is passed over as one, and its time still counts, so a missing key never makes more old enough.

### Amendment (2026-12-24): how much opening a request may ask for

1. **An opened copy is outside section 8's `max_unwraps_per_request`**, which bounds a page of the audit list (the amendment on that list, below). A copy goes over the whole range that was asked for, so a bound of 64 keys with a cursor does not fit it. It is bounded in another way: at most 2 copies of a chain, 6 of the chains of tenants other than the default tenant, and 8 in the server run at once, and one more is refused with `503` `overloaded`. A copy holds its place for as long as it may ask for a key. Its steps end after one second between two records, and a client that takes no line for 5 minutes loses its copy.
2. **The answers that are neither a copy nor a page of the list are bounded by time**, not by a number of keys: an answer that opens records spends at most 10 seconds on it. What is left is shown as not to be had now (`key_unavailable`), and the keys that came stay in memory, so the same request asked again gets further. The time is looked at between two records. The keys of one record are always asked for, and each call has the bound of the key service's timeout.
3. **A key that was withdrawn is asked for once a minute in an answer**, and not for each entry under it, so that one request does not fill the customer's key log with refusals. Only an opened copy takes so long that it asks again: a withdrawal can be undone while it is written.
4. **An issuance record that does not open does not hide a lease tree.** An operator looks at the tree before a revocation. The agent of that lease is null, and `agents_unopened` says why.

### Amendment (2026-12-23): what is recorded during an outage

The first part of plan PR 7 fixed these details of section 4.

1. **Which records can have their header only**: every denial but that of an approval request or of an approval decision, and an operator's lease revocation. The two records of an approval stand for something stored with them, which their header would not show. A decision on an approval is refused during an outage, and the approval stays pending.
2. **A call the policy denies is told `encryption_key_unavailable` too**, since the record does not say what it was denied for. Its answer has one fixed diagnostic and nothing of the budget or of the arguments. The server's log has, under the decision id, which call it was, the reason it would have had, the policies and the limit, but no value of the call's arguments: the log is in the clear.
3. **Token requests answer 503 for a withdrawn key as well.** The 410 `encryption_key_withdrawn` is for the routes of an operator that need the content.
4. **One refused key is not a withdrawal.** The key service can refuse the wrapped key of one row, which may be damaged, and give back the tenant's others. What needs that key answers a 500, and the rest goes on.
5. **A revocation by user that lost its keys after it revoked leases** has an audit record of what it revoked. On Postgres it is the record of each transaction that committed. Leases with no such record get one more, with the reason `admin_action_unfinished`, and it may use the slack of the log as any revocation may. When it cannot be sealed either, it has its header only, and that form is fixed: the reason is `admin_action`, the leases are the first 256, and nothing in it says that the revocation did not finish. The server's log says so. The notice and the metric count every lease that was revoked. The answer is the error, and the call has to be sent again.

### Amendment (2026-12-23): the records about an outage

The second part of plan PR 7 fixed these details of sections 2, 4 and 9.

1. **`encryption.key_unreachable`, `encryption.key_withdrawn` and `encryption.key_restored` have the form of a key record** (section 2, item 1): an allowed admin record of the server with the reason `admin_action`, and the member `encryption`, which names the newest data key the chain vouches for. So they can be written while the keys are out. They hold nothing else: which of the three it is says what happened, and the record's time says when.
2. **They vouch for no key.** The commitment in one is a copy of what the key's own record says. Whoever reads commitments, restates the records of keys before a prune or looks for the last record of a key reads `encryption.dek_created` and `encryption.index_key_created` only. A record of an outage whose copy differs from the key's own record is refused by the signer, as two records of one key that disagree.
3. **One record for each outage and kind.** The first failure writes `key_unreachable` or `key_withdrawn`; an outage that turns from one into the other writes the second as well. `key_restored` follows once the keys have worked for 60 seconds, so a key service that comes and goes is one outage. An outage belongs to the tenant and not to a process: a server reads the records of outages in the chain as it starts, and a Postgres node as it takes over. So the same outage is not recorded again, and `key_restored` is written also when another process recorded the beginning. Two limits. The end is written when a server sees the keys work for 60 seconds, so after an outage that ended while no server ran its time is later than the real end. When a prune took the records of an outage that is still open, a server that starts then writes them again.
4. **They may not use the checkpoint slack.** A chain that is at the bound of its unsigned entries takes them when it takes other records again.

### Amendment (2026-12-23): the keys of a running server

The second part of plan PR 7 fixed these details of sections 1, 3 and 6.

1. **With tenancy off the platform's rows are sealed under the default tenant's keys.** Console sessions belong to the platform, which has no chain of its own that anyone signs, so nothing could vouch for keys of its own. Their cells name the platform's table under the default tenant; no table holds rows of both, so the names keep them apart. Two things follow. The tag of a console session's subject is made with the same index key as the tag of a lease's user, so whoever reads the database can see that a person who signed in to the console is also the user of a lease, though not who it is. And turning tenancy on later, when the platform has keys of its own, ends the console sessions of before: they are never opened with another key, and operators sign in again.
2. **Keys belong to a term.** On Postgres a node makes a new set of sealing keys at each epoch it leads at, in memory alone, and lets go of those of the term before at the next run of its timer. A key row names the node and the epoch that made it. A node that does not lead holds no key and makes none. So a node that takes over calls the key service before its first record; the spare data key of section 3 serves the node that leads, and not a standby. A takeover while the key service cannot be used does not succeed until the service answers, since the record of the promotion is sealed like any other.
3. **The key is held to the store before a key is made.** At a start, and on Postgres at each takeover, the newest index key and the newest data key that the chain vouches for are unwrapped and compared with their commitments. A key service that answers and does not open them has another key than the store was sealed with: the server does not start, and the node does not take over. A key service that cannot be used, or a key that was withdrawn, does not stop a start.
4. **A tenant the server has no keys for is refused, never written in the clear.**

### Amendment (2026-12-24): what a reader of the audit list may cost

This changes one rule of sections 3 and 5, and fixes how the bound named in section 8 works.

1. **The refusal of a key read from a row is judged before the tenant's keys are dropped.** Section 3 drops every cached key of a tenant at a key-level refusal. That stays the rule when the key service refuses one of the process's own keys: the data key it seals with, its spare, and the index key it makes tags with. Every other key is read from a row: to open an entry or a value, to search by a tag (a search uses every index key of the chain), and when the process looks for an index key to go on with. When such a key is refused, the process asks the key service, whatever is in memory, for its own keys. There are five outcomes.
   - **The service gives one back, and refuses none.** One is enough, since one KEK wraps them all. Only the row is refused. Nothing is dropped, and the row is not asked for again for 60 seconds. So whoever reads old entries, again and again, takes no key from the calls that are being decided.
   - **It refuses one.** All of the tenant's keys are dropped, as before.
   - **It cannot be asked, or does not say:** it does not answer, or the page may make no more calls. Nothing is known, so nothing is dropped and nothing is remembered. The own keys stay, and each is asked for at its next use, whatever its age. If the service is out then, they last until `max_unavailable_seconds` after their last good answer, as in any outage. The price: after a withdrawal that was met in this way, the keys can live to that bound and not only to `cache_seconds`. The entry is shown as `key_unavailable` or `not_asked`.
   - **The process has no key of its own, as after a start.** It asks for the newest keys the chain vouches for ("the key is held to the store", below). When one opens, only the row is refused. When the service refuses them all, the KEK is another one or was withdrawn, and all is dropped.
   - **It has none, and the newest keys cannot be asked for either.** Then the words of the refusal count. When the service said that the KEK is gone, disabled or not allowed, all is dropped. When it said only that this wrapped key does not open, nothing is dropped. When the newest keys cannot be looked up because the store was changed, that refuses only this use, and nothing is remembered.

   One thing lasts longer than before. When an old version of the KEK is disabled, the keys under that version that are open already stay in use until each is due, for `cache_seconds` at most. Before, the first refusal ended them all.
2. **One page of `GET /admin/audit` makes at most `max_unwraps_per_request` calls**, those that judge a refusal included, one after the other, and begins none that could end later than 20 seconds after the first. With the 5 seconds a page may wait for its turn, that is less than the 30 seconds after which the CLI and the SDKs give up a request. The entries whose keys were not asked for are shown with their clear header and `"content": "not_asked"`, and `not_asked_cursor` starts a page at the first of them. The calls are not made in parallel, which the paragraph on costs in section 8 names. **A search by subject, agent, server or tool is not within these bounds.** Before it reads, it asks for each index key of the chain that is not in memory, one after the other. Each call may take 10 seconds, and none counts for the page that follows. The search holds its turn all that time. A chain makes one index key a month.
3. **Four reads of the log at a time ask for keys in one process, and with tenancy on two of one tenant.** Pages, searches and views of one entry count together. So the readers of one tenant always leave turns for the others. The pages that find no turn are answered with the keys in memory. A search needs the index keys before it can read, so it takes its turn first, and so does a view of one entry, which searches for the next reload of the policies. When one gets no turn in 5 seconds it is a 503 `temporarily_unavailable`, `overloaded`: nothing is wrong with the keys.
4. **An answer that is no key is a fault of one row**, and hides only what is sealed under that key. Only a key service that does not answer, or that refuses the server, ends the asking of a page.

### Amendment (2026-12-23): turning it on, as built

`attenuo store enable-encryption` (plan PR 7, as built, part 3) is built and answers `not_available` in every build. Where it differs from section 8:

1. **The order of the writes.** The record and the raised `min_reader_version` go first, in one transaction; then the index key and a data key by the key ring, each with its record; then the three keys of the run limits. Section 8 raised the version last. A store between the first write and the last one is `unfinished`: no server starts on it, and the command run again finishes it.
2. **`encryption.enable` is the last clear full record of its chain** (section 2, as amended). So a record that a process without the key appends between the step and the first sealed record is a break too.
3. **The keys of the run limits are sealed, not wrapped.** Each is a value envelope (section 6) of the cell `budget_meta.value`, with the row's `key` as its primary key, under a data key of the default tenant. So the KEK wraps nothing but data keys and index keys, and a shred of the default tenant ends these keys with everything else of it.
4. **On Postgres the command leads.** An audit record is written at an epoch, so the command takes the leader lease for its writes, as a node does, and lets it go at the end: the epoch goes up by one.
5. **A second run needs the key of the first.** The key ring of a server goes on past a key row that is refused alone: it makes a new index key when the refused one is not the newest, or when it is and the newest data key opens. The command does not go on: it opens every key row an earlier run left, and refuses (`other_key`) when one does not open. A key service that cannot be asked is `key_service`, not `other_key`. A run that stopped before its first key left no row to compare, so the next may have another key: the key records, and not the digest in `encryption.enable`, say which KEK wraps.
6. There is no `--tenant` yet: a store that is enabled for tenancy, holds rows of a tenant, or holds accounts or groups of the console is refused (plan PR 11 and PR 13).

### Amendment (2026-12-24): the key is held to the store at every use that makes one

This extends item 3 of "the keys of a running server".

1. **Before the ring makes a key, and at the beginning of each term, the key service has to open a key the chain vouches for.** A ring that holds a key of its own asks for that one. A ring that holds none asks for the newest index key and the newest data key, and compares what comes back with the commitments in the chain. One of the two is enough, since no other KEK opens either. When the other is refused, only its row is: it may be damaged. The server's log names it, a new key is made in its place, and what was sealed under it cannot be read until the row is put right. An answer that is no key at all is not a refusal: when the service gives one for either of the two, the store has no keys until it is answered with a key or a refusal, also when the other one opens (item 6 has the case that this is for). When neither opens, the key service has the wrong key: nothing is wrapped, no row and no record is made, and calls are denied as in an outage. `/readyz` says `wrong_key`. The next question that is answered with the right key ends it, without a restart. The question keeps the pause after a failed call, so a key service in trouble is not asked more often. It is asked again after the wrap and before the row is written. A KEK that was another one for just the wrap leaves a row that does not open. That row is retired at once, and no record names it.
2. **A server makes no first key.** Only `store enable-encryption` does. A store said to be encrypted whose chain vouches for no key is refused.
3. **A node that does not lead has no state of the keys**, and drops what it held when it loses its lease. It reports the keys as they are once it leads.
4. **Clear keys of the run limits in a store that holds sealed entries are refused**, by a server and by the command: no order of the step's writes leaves them.
5. **A store that was changed is not an outage.** The newest key can have no row, no record, or a row that is not the key its record names. A start refuses such a store. A server that was let in while the key service was out finds it later: it denies calls, says so once in its log at `error`, and `/readyz` says `error`. It writes no record of an outage, since the key service is well. It asks again every 30 seconds, and goes on by itself once the store is right.
6. **A Vault key that was made again under its name is not always the wrong key.** When the old key was never rotated, the new one has the same version, and Vault says that the wrapped keys do not open: `wrong_key`. When it had been rotated, the rows name a version that the new key does not have, and Vault says "version is too new". A node that has not seen a rotation yet says the same, so this is taken for an outage: `/readyz` says `error`, and the record is `encryption.key_unreachable`. Nothing is made or sealed with the new key in either case. The runbook says how to tell the two apart.

### Amendment (2026-12-24): a start makes no key, and what is known of the keys before they are needed

This adds to sections 3 and 8 and to the two amendments above it on the keys of a server.

1. **A start and the timer make no data key.** Section 3 has the first data key made at the first seal, and that holds for a server that starts again and again: each start asks the key service for the newest keys of the store and writes nothing. When an outage is on and the process has sealed nothing yet, the timer asks the same, and has a key wrapped that it then throws away, since a key service can open keys and refuse to wrap. If both work, the keys are back. No row and no record is made for the question. A spare is still made by the timer of a node that seals.
2. **More than 10 data keys in an hour are told.** The warning of section 3 counts the rows of the tenant that carry the node's name, so a server in a restart loop is counted over its restarts. The log has one line an hour at most, whatever the number.
3. **The keys a process seals with leave the cache last.** Section 8 bounds the keys of a tenant in memory (`max_cached_keys`). When a page of old entries fills that room, the least recently used of the keys that were opened to read go first. The process's own data key, its spare and its index key go only when nothing else is left, so readers of the audit list do not take from a server what it needs to last through an outage. The bound itself holds as before, and the preference ends with the term the keys were made for.
4. **The keys of the run limits are opened before a server serves.** They are sealed under one data key: the one the command made when it sealed them, which `budget_meta` names. If the row of that key is damaged, or the key service no longer allows the old version of the KEK that wrapped it, everything else goes on, and only a call that needs one of the three fails. So a server opens them at its start, and on Postgres at each takeover, once the key service answers. When they do not open although the service gives the tenant's other keys, the log says so once, at `error`, with the id of the data key. The line says which of the two it is, or that a row of `budget_meta` is damaged. `/readyz` says `run_limit_keys` and stays ready, and `encryption_kms_failing` is 1. The server then holds the three keys until it stops: they are not in the key cache, so `max_unavailable_seconds` and a withdrawn key do not end them. They open no record and no value.
   - The server starts and serves. Calls under a run limit or a limit of a user are denied. The result of a tool whose output is untrusted, which is the default, is withheld after the call was made, since its text is remembered under one of the three keys. Decisions without either, revocation and the audit log work.
   - The timer asks again, so a row that was put back from a backup is found without a restart.
   - Nothing is said of these keys while the key service is out or refuses the tenant's keys. That is an outage or a withdrawal, and has its own words.
   - A store whose row is gone altogether, not damaged, is refused at a start, as before.
   - The three keys stay under that one data key until they are sealed again under a newer one, which is part of the rewrap step (plan PR 10).

### Amendment (2026-12-24): what a SIEM sink sends of a record it cannot open

The SIEM sinks (plan PR 8) fixed these details of section 7.

1. **A key that cannot be had for now holds the sink; a refused one does not.** A record whose key was withdrawn or is refused alone (item 4 of the amendment on outages), or that does not open, goes out as its envelope, marked (`stream.unopened`), so that one destroyed key does not hold a sink, and every prune behind it, for ever.
2. **A sink with `content = "opened"` and `omit_arguments` sends only the clear header of such a record**, without the sealed text and its nonce, and says so (`stream.content = "header"`, `stream.omitted`). The sealed text holds the omitted members, and a withdrawal can be undone, so a receiver that kept it could read them later. `sealed` and `both` send the envelope with `omit_arguments` too, as the guide says.
3. **A refused key is not asked for again for a minute** for the other records under it. Each question costs calls to the key service: the refusal is judged first ("what a reader of the audit list may cost", item 1). So records under a key that came back can go out unopened for up to a minute more.

### Amendment (2026-12-23): the key bundle and opening a log offline

`attenuo encryption export-keys` and `attenuo audit verify --open` (plan PR 8) fixed these details of sections 7 and 8 and of owner decision 5.

1. **The bundle is `attenuo-key-bundle-v1`**: one JSON object with the tenant's name, the time, and every key row in the order of `created_at` and `key_id`, wrapped as the store holds it. It has no member for a key, and its reader refuses a member it does not know. The server asks no key service to make it. Who may export the audit log may take it (role `viewer`): it opens nothing without the use of the KEK. Beside the wrapped bytes it says a little more than the export's clear key records do (keys that were never used, each key's state and times, the node that made it), and none of that is secret.
2. **The bundle vouches for nothing.** It is not signed. Which key an entry must open under is said by the key's record in the files that are verified, for the data key and for the index key. A key whose record is in none of the files is not used, whatever the bundle says of it: the auditor gives the archive that holds the record.
3. **The files verify first.** Only then is a key asked for, since the records that say which key is right are worth something only in a log that verifies. A key service is asked only about a key that has a row, a record, and a commitment on which both agree.
4. **Why an entry did not open is one of seven causes**: no row in the bundle, no record in the files that counts for it, the KEK refuses, the key service is away, the time for all calls is used up, the key does not match, the entry does not open. An outage is never told as a refusal. After the first unanswered call no other is made.
5. **The answer says whether, not what.** Counts, seqs and key ids; no opened record is printed, written or kept.
6. **The auditor's KEK is not held to the key's reference** in the row, only to its backend: a copy of a key file has another path, and another client may reach a key service under another name. The unwrap, bound to tenant, id and purpose, and the commitment say whether it is the right one.
7. **The CLI depends on `attenuo-kms` and on `attenuo-server`** (owner decision 5 named only the first): the `[encryption]` section and the code that builds a key wrapper from it were the server's, and there is one copy of them. Since 2026-12-25 they are in a crate of their own, `attenuo-encryption`, and opening a log needs nothing of the server ([ADR-0004](0004-rust-workspace-layout.md)).

### Amendment (2026-12-24): what a key bundle leaves behind, and which records count

This settles what the amendment above left open on the bundle and on the checks of `audit verify --open`.

1. **A bundle outlives a shred at the platform.** It is a copy of the rows that way 3 of section 7 deletes. So a shred by the platform is final for the database, and not for a bundle somebody kept: that one works for as long as the KEK does. To make it useless, destroy the KEK, or the KEK version the bundle was wrapped under. Until then keep a bundle as the evidence it is kept with, and list the bundles given out before a shred (item 7).
2. **Giving one out is recorded first.** The route writes an `admin` record (tool `admin.encryption.keys.export`, the operator's subject, the digest of `{"keys": <count>}`) to the chain of the bundle's tenant, and answers after it is durable. On SQLite its commit is synced to disk also at `[audit] durability = "normal"`, where the records of a policy reload and most other admin actions are not: a bundle that has left cannot be taken back, so a power failure must not take the record of it. When the record cannot be written, or it is not known whether it was, the answer is `admin_action_not_audited` and has no bundle. Every call has a record of its own. A record can stand for a bundle that did not arrive. The other way round, a bundle without a record, needs the loss of a commit that the store had confirmed. On Postgres with `replication = "async_accepted"` a failover can do that: it may lose the newest commits, and this record with them. In a sealed chain the record is sealed, so the route needs the tenant's keys as every append does. The role stays `viewer`.
3. **Which record of a key counts for an entry.** One that a checkpoint covers. One in the unsigned tail (`--allow-unsigned-tail`) counts only for the entries after it, since whoever holds the file can append to the tail; it says nothing for or against the signed entries. In files that start at the chain's first entry, only a record before the entry counts, because a key's record is durable before anything is sealed under the key. An entry there with no record of its key before it is one the server did not write, and no archive helps. In files that start later the record can be the one a prune wrote again, which comes after entries it is for.
4. **The records of a key taken into use are compared with each other** (`encryption.dek_created`, `encryption.index_key_created`), by the rule the signer uses: by the key's id, over both uses and whether or not an entry uses the key. Records that disagree make the answer not `ok`, also when no entry of the files is sealed. No KEK is read then. The records about an outage (`encryption.key_unreachable`, `encryption.key_withdrawn`, `encryption.key_restored`) name a key too, and vouch for none. Whether what they say of it is what the key's own record says is checked by the signer before it signs over them, and not here.
5. **The report without a key is always given.** The files are verified first, and what the bundle, the `--kms` file or the KEK then says is added to that report and never replaces it.
6. **An imported section that is sealed cannot be `ok` here.** The key records of a source's section name no tenant, so they vouch for none of the tenant's keys. No import makes such a section: a source with key rows is refused. Whoever lets one in settles this too (plan PR 11).
7. **The list of bundles is made before a shred, and kept.** In a sealed chain the clear header of a bundle's record shows that an operator did something and when. The tool is a keyed tag, which needs the tenant's index key, and who took the bundle is in the sealed part, which needs the data key. A shred ends both, and so does a destroyed KEK. A record that was pruned is only in its archive, so the archives are part of the search; no command shows their opened records yet (plan PR 12). After a shred two copies in the clear can be left: the server's log line of each bundle, and what a SIEM sink with `content = "opened"` was sent. Whether the shred's own record, which is in the platform's chain, holds the count of bundles is for plan PR 12 to decide.

### Amendment (2026-12-24): clear entries in an imported chain

A tenant's chain that was brought in with `attenuo tenant import` is two logs in one: the source's, below the chain's `v2_from_seq`, and the tenant's own from there on. When the source was encrypted, the rule of section 2 on clear entries made every honest chain of this form a break at its `tenant.import` record. This changes the rule for these chains only.

1. **The rule starts again at one entry.** In a chain of the imported form, the entry at `v2_from_seq` may be in the clear, and what came before it no longer counts, when that entry is the `tenant.import` record of the chain's own tenant. The entries before it are the source's and are held to the rule among themselves. From the import record on the rule is as in every chain: it starts at the record of the tenant's first key, or at its first sealed entry. The record `encryption.enable` is known in the default chain only, as it names no tenant. In a tenant's own section, and in every other chain of a tenant, such a record starts nothing today: a clear entry after it verifies. No command writes one there yet. Before `attenuo store enable-encryption --tenant` (section 8) is built, plan PR 11 decides which chain that record goes to, or lets the verifiers know it in a tenant's chain.
2. **Nothing else starts it again.** Not a `tenant.import` record at another place, not another record at `v2_from_seq`, not the record of another tenant or a sealed one, and nothing in a chain that is not of the imported form. For every other chain the answers of the verifiers do not change.
3. **Every reader has the same rule**: the walk over a store and over a file, the check across the files of a log, the signer, and both SDKs. A set of files is judged as the whole log is, wherever it is cut.
4. **What this gives up.** The clear entries between `tenant.import` and the record of the tenant's first key verify, as they do in any chain before its encryption begins. The form of the chain and its `v2_from_seq` come from the header of an export, which nothing signs. So a checkpoint of the tenant's own keys has to cover the import record, and with it, by the hashes, every entry before it. When the source's keys are given too (`--source-jwks`), the operator also has to state where the import ended (`--imported-through`).
5. **The import itself does not change.** `attenuo tenant import` still refuses a source that has rows of encryption keys. An import of an encrypted source comes with the keys per tenant (plan PR 11), which also has to say what becomes of the source's keys and of their records when the tenant prunes its chain.
6. **The signer reads the form from the store**, and on SQLite who can write the file can change that row while the server runs. So the signer starts the rule again only when the entry before the tenant's own section hashes and names no tenant, which no entry of a chain that the store started for its tenant does. It keeps the form with the place it signed up to, and stops when it finds another one there. Five limits stay:
   - Until the signer has opened a chain for the first time since the server started, no form is kept for it, and that one entry decides. Who can write the file can write such an entry too. The check of the import's marker and pin runs when the server starts and does not see a change made after it. `attenuo audit verify` does, against checkpoints kept elsewhere.
   - On SQLite the anchor of a prune is taken as the file has it. A signer that starts at one, with no checkpoint of its own to start from, goes by the rows that are left below it. When none is left, nothing says that the chain was sealed. This is so for every chain.
   - When the tenant's own prune took the source's section, there is no entry left to compare the form with. The form then decides nothing any more: the signer starts past the import record, and no row of the source is left to pass over.
   - When a changed row is put back, the signer that saw the change stays stopped until its server is started again. A server started after that goes on from the newest checkpoint that verifies. It judges the entries past it in the chain's true form, and stops at the first one that may not be there. What a checkpoint covers already is for `attenuo audit verify`.
   - A signer that has no keys for a chain opens nothing, and takes the end of the imported section from the stored form as it is. This did not change.

   On Postgres only the schema's owner can write that row, and the store refuses to change it. The signer has the same checks there.

### Amendment (2026-12-25): the record of a rewrap

The first part of plan PR 10 fixed the form and the meaning of `encryption.rewrap` (sections 2 and 3).

1. **It has the form of a key record** (section 2, item 1), like the records about an outage: an allowed admin record of the server with the reason `admin_action`, and the member `encryption`. That names the newest data key the chain vouches for, with one difference from the key's own record: `kek_version` is the version of the KEK that every key of the tenant is wrapped under now. It has no counts and no other member. How many keys were wrapped again is in the command's answer and in the server's log.
2. **One record for a rewrap that is finished.** It says that no key row of the tenant needs an older version of the KEK any more. A rewrap that stopped, or that left a key it could not open, writes none, and the older versions have to stay enabled. The next run goes on with what is left and writes the record. Who asked a running server for a rewrap is in an ordinary admin record, which is sealed and is written before the first key is touched. The command on a stopped store has no such record: the one of a finished run names who ran it.
3. **It vouches for no key** and does not start the rule on clear entries. Whoever reads commitments, restates the records of keys before a prune or looks for the last record of a key does not read it. A prune takes it and does not write it again.
4. **The signer holds it to the key's own record**, as it does the records about an outage, with one exception: its `kek_version` may be newer, never older. A store does not write one that the signer would refuse, nor one of a key without a record in the chain. The offline verifiers do not compare it, as they do not compare those.
5. **The same in the three verifiers**, Rust, Python and TypeScript: after a sealed entry it may stand in the clear, member for member. A verifier of before this change reports it as a break, so a log is verified with a release at least as new as the server that wrote it.

### Amendment (2026-12-25): what the stores do in a rewrap

The second part of plan PR 10 built what the stores need for a rewrap (section 3).

1. **A wrapped key is replaced only over the bytes that were read.** The backend, reference and version of the KEK change together with the bytes, in one statement. The row is locked in a way that lets records be sealed under the key meanwhile. The id, the commitment and the state never change. A row that holds other bytes by then, or a newer version of the same KEK, is left as it is. So of two runs at once one replaces the row, and the other reads it again.
2. **On Postgres two functions do it, and there is no grant.** The server's login gets no right to update those columns. `encryption_replace_wrapped` replaces a key of the tenant that the transaction names, and `encryption_replace_run_limit_keys` the three keys of the run limits, all or none, sealed ones by sealed ones. The database cannot tell a wrapped key from other bytes. So whoever holds the server's login can put bytes there that open nothing, as it can add a row today, and item 3 is the way back.
3. **What is replaced is kept, on Postgres.** Each function first copies the row it holds locked, as it is, into the table `encryption_replaced`, in the same transaction. The server's login can neither read nor change that table: it is the owner's. An owner's command puts a kept row back, and another deletes the kept rows older than an age (the last part of plan PR 10). A shred deletes the tenant's kept rows with its keys. An export, a key bundle and an import do not carry them. A kept wrapped key opens nothing once the older version of the KEK is disabled or destroyed; until then a copy of the database holds it, like the row it came from. A kept run-limit key opens with the data key it was sealed under. SQLite has no such table: its one login can write every table, so a table would hold back nobody. There the way back is a backup.
4. **The keys of the run limits stay the same.** They are opened and sealed again under a newer data key, and the store takes the three new envelopes only over the three that were read. No counter moves. What is stored is opened and compared with what was there before it is written.
5. **A node with other run-limit keys never leads.** A node on Postgres reads the three envelopes again at each takeover. When they are not the ones it read before:
   - A node that has not opened its keys yet has used none. It goes on with the envelopes that stand in the store.
   - A node that has opened them opens the new ones and compares. Until it has, it gives out no run-limit key, so every call that is counted is refused. When the keys are the same ones it goes on.
   - When they are others (somebody made the schema again, or changed the rows outside attenuo), its takeover fails. When it could not open them at the takeover, because the row of their data key was damaged or the key service did not answer, it may lead before it can tell. It refuses every counted call until it can. The timer of the keys tries again, and the node gives up the lead as soon as a run of it has opened them, as a rule within a minute after they can be opened. It does not lead again before a restart, unless its own envelopes are put back. The log says so.

   A node that stayed would refuse every counted call until somebody restarts it, while another node can serve. Clear keys have had the same rule since the import was built. When every node was started before the keys were replaced and has used its own, none leads until one is restarted: each log names the reason and asks for the restart, `/leaderz` finds no leader, and `/readyz` answers 200 with `standby` on each, so a check of `/readyz` alone does not see it.

### Amendment (2026-12-25): the run of a rewrap

The third part of plan PR 10 built the run itself (section 7) and what a running server does with keys that were wrapped again. Nothing starts a run yet: the route and the command are the last part.

1. **A run reads what is left from the rows.** It holds the KEK to the store first, as every use that makes a key does, and finds out which version is the newest: that of a wrap made for this purpose, or a newer one that a key record or an `encryption.rewrap` of the chain names. Then it goes through every row with an older version, whatever its state. There is no other note of its progress. So a run that was cut off anywhere is gone on with by the next one, on the same node or another.
2. **A key is held to its commitment before its row changes.** The KEK wraps it again and unwraps what it made, and the key that comes back has to match the commitment in the audit chain. A key that no record names, a spare or one that was never used, is held to its row's. Only then does the new wrapped key take the place of the old one, over the bytes that were read. When the store's answer is lost, the row says whether it was done.
3. **A key that does not come back stays as it is.** Its row is named with the reason in the answer and in the log, and holds up no other row. The run is then not finished: no record is written, and the older version has to stay enabled. A key service that cannot be reached, or a store fault, ends the run where it is.
4. **The end of a run.** The rows are read once more. When none needs an older version, the three keys of the run limits are sealed again under the data key of now. That can make a new key, so the rows are read again after it, at a moment when this node makes no key, and only when still none needs an older version does `encryption.rewrap` go into the chain. Otherwise the answer is that rows are left. When a key of a still newer version was recorded meanwhile, the rows are held to that version. A run that finds nothing to do seals nothing again and writes no record, unless the chain has no record for this version: a run was cut off just before it, or a prune took it. A KEK that only has version 1 gets no record.
5. **Who reads the record.** Operators and auditors, for whether an older version may be disabled. In the server only the run itself does, for the newest version (item 1) and for whether to write one (item 4). When a prune took the record, the newest version comes from the wrap and from the key records, which a prune writes again, and the next run writes the record once more. No key is opened or refused by it.
6. **A bound.** A caller can limit a run in rows and in time. The run then answers how many rows are left and where it stopped, and the caller asks again from there. No row is begun after the time, and one is tried in any case. It is no deadline of the answer: the row that was begun ends, the first step of a run and its end take a few calls to the KEK more, and the end waits for a key that is being made.
7. **A running server does not have to be told.** A ring that would ask the KEK for a key it holds first reads the key's row again. When the row has another wrapped key it asks for that one, holds it to the key and goes on with it. When that one is refused or gives another key, only this row is refused, and the ring asks for the wrapped key it has. So a node that slept through a rewrap goes on after the older version was disabled, and a damaged row takes no key from a node that has it. A row that has an older version than the wrapped key the ring holds is not taken. The node that runs the rewrap puts the new wrapped keys into its cache itself.

**Known limits.**

- A KEK of several nodes can answer from one that has not seen the rotation. The run leaves a row as it is when it was wrapped with an older version than the newest that is known. But a server whose node of the KEK is behind can make a key under the older version after the rows were read for the last time. The guide will ask for a second run before the older version is disabled; it finds such a key, and changes nothing when there is none.
- `encryption.rewrap` says what was so when it was written. It is no proof that no older row was put back later, for example by a restore of a backup from before it. After a restore a rewrap is run again.
- A process that read a row before the rewrap and asks the KEK after the older version was disabled is refused once. The next use reads the row again.
- When the older version is disabled and a ring cannot read the row of its own key, or gets no valid answer about the new wrapped key, the refusal of the one it holds is taken for a withdrawal: it lets go of its keys and the log records it. The next use that can read the rows has them back. A withdrawal is never put off for a fault beside it.
- A run that did a late row and was cut off before its record leaves it to the record of before, which names the same version: the next run finds nothing to do.

### Amendment (2026-12-25): how a rewrap is started, and the owner's two commands

The last part of plan PR 10 built what an operator uses (sections 7 and 9). All of it stays out of reach until a server takes `[encryption]`: the route answers that there are no keys, and the commands answer `not_available`.

1. **The route goes in parts.** `POST /admin/encryption/rewrap` (role `admin`; a console session needs a recent sign-in) begins no key later than 20 seconds after it was asked, or half of `[limits] request_timeout_seconds` when that is less, and answers how many keys are left and where to go on. It may be bounded in keys too. One runs at a time on a node; another is refused at once. Who asked is in the chain, in a sealed record of its own (`admin.encryption.rewrap`), before the first key is touched, and without that record nothing is done. It is not on the console's listener, and has no form for a tenant's prefix before plan PR 11.
2. **The command holds the store as `store enable-encryption` does.** `attenuo store rewrap-keys` makes the same checks and lets no server run meanwhile. It is one run with no bound. The operator is named in the record of a finished run; one that leaves keys writes no record.
3. **The owner's restore needs the key and nothing else of the store.** On Postgres the server's login can put bytes in the place of a wrapped key that do not open, and what was there is kept out of its reach (amendment on the stores). `attenuo store restore-keys`, with the owner's login and every server stopped, unwraps each key and holds it to the commitment of its row, which that login cannot change. For one that does not open it looks for a kept one that does. The kept ones are tried the newest and the oldest in turn, and of those that open in a row at the old end the newest is taken: that login can put any number of rows between them. A row with a version that no KEK can have, which it can write too, is a key that does not open and stops nothing. Only what the KEK says about a key counts. An outage or an answer that is not valid ends the restore with nothing written, except for a version newer than the KEK wraps with, once it came twice. The keys of the run limits go back as the set they were replaced as, opened first with the data keys they name. It makes no key ring, since a store in this state has none that opens. All of it is one transaction over what was read, and what it takes away is kept in its turn.
4. **The restore writes no audit record.** A store whose keys do not open cannot seal one, and a clear one would be a record of a new form for three verifiers. The kept row of what was taken away, with its time, is the trace. Only the owner can delete it.
5. **What was kept opens with the older version of the KEK until that is disabled.** So the owner can delete it by age, with `attenuo store purge-replaced-keys`, also while servers run. Nothing is deleted by itself.
6. **Metrics** show the age and the use of the data key that seals now, the age of the index key, and how many index keys the chain names, since a search by name asks for a tag under each. They come from memory: a scrape reads no store and asks for no key.

7. **`finished` is about versions.** A run looks at the version that a row names. A row with the newest version and bytes that open nothing is found by the restore, also in a dry run, and by the first use of the key. So the guide has the operator look there before a kept row is deleted or a version of the KEK destroyed.

**Known limits.** The rows in place are read at once, and each costs a call to the KEK, also one that the log does not name, and a key that nothing opens is looked for among all its kept rows, one call for each. A node of the key service that is behind can make the restore put back an older wrapped key though the one in place is good: the answer then names the version that is needed, and the one that was taken away is kept. The restore puts back the default tenant's keys, the only ones there are before plan PR 11. After a prune the restore counts a row that never was a key as lost and not as none, to be careful; a prune writes the record of each key again, so an export of the log still tells the two apart. Neither command names a key that the log has a record of and that has no row. A kept row that was purged cannot be put back. On SQLite there is nothing to put back: a backup from before the change is the way.

### 10. Out of scope

- Encrypting configuration, policy or key files (the issuer key has ADR-0035).
- Search beyond equality tags.
- Hiding access patterns, counts or timing from the database.
- Protecting data from the running service (A13).
- Sealing clear history.
- Per-user keys inside a tenant.

### 11. Owner decisions

1. **What the chain hashes.** Recommended: **H1** (section 2). It revises ADR-0037's "the hash covers the canonical plaintext" for sealed chains, and keyless verification then proves less about content (the signer's attestation stands in).
2. **The clear set.** Recommended: `kind`, `decision`, `reason`, `at`, `chain_id`, `leases` clear; subject, agents, server and tool tagged. The stricter choice seals `decision` and `reason` too and filters them by scanning.
3. **The cache bounds.** Recommended: `cache_seconds = 300`, `max_unavailable_seconds = 900`, configurable from 30 seconds to one hour.
4. **What SIEM sinks get.** Recommended: `content = "opened"` by default, a start-up warning per such sink, `"sealed"` and `"both"` available.
5. **Where KMS clients live.** Recommended: a new crate `attenuo-kms` (amending ADR-0004), so the CLI can open sealed data offline.

### Facts used from memory, not verified

1. Vault Transit `aes256-gcm96` keys support `encrypt`, `decrypt` and `rewrap` on `<mount>/<op>/<key>`, ciphertext `vault:v<n>:<base64>`. Checked on 2026-12-22 (below): right. This line also said that the design does not depend on `associated_data`: wrong, the binding of a wrapped key to its context does.
2. Vault answers `403` for a dead token and a policy refusal alike; `auth/token/lookup-self` fails for a dead token. A Transit key is deleted only after `deletion_allowed`. Checked: right. "A missing key answers `403` too" is right only when the policy does not cover it; with the policy, a read answers `404` and a `decrypt` answers `400`. Not checked: that Vault snapshots hold Transit keys.
3. AWS KMS `Encrypt`/`Decrypt`/`ReEncrypt` bind an encryption context; `ScheduleKeyDeletion` waits 7 to 30 days. Google Cloud KMS binds `additionalAuthenticatedData` and schedules version destruction.
4. `ring` 0.17's `aead::LessSafeKey` does not zeroize its key schedule; `ring::hkdf` implements RFC 5869.
5. With random 96-bit nonces, n encryptions collide with probability about n^2 / 2^97.
6. On Linux, Rust's `Instant` uses `CLOCK_MONOTONIC`, which stops during suspend; `CLOCK_BOOTTIME` does not; `rustix` exposes it.
7. SQLite's `secure_delete` overwrites freed content in the main file but not in a WAL already written; `VACUUM INTO` writes a copy without free pages. Postgres can keep the bytes of dead tuples until `VACUUM (FULL)` of the table writes its file anew, once no older transaction needs them (checked on Postgres 16 on 2027-01-01).

**Vault, checked on 2026-12-22.** Sources: (S) the source of `hashicorp/vault` at v1.20.0, `builtin/logical/transit/`, `sdk/helper/keysutil/`, `vault/` and `http/`, on raw.githubusercontent.com; (D) the API documentation in `hashicorp/web-unified-docs`, `content/vault/v1.20.x/content/api-docs/`; (L) dev servers of the versions named.

| Fact | Source |
|---|---|
| `encrypt` and `decrypt` take `associated_data` (base64) for `aes256-gcm96`, from 1.13 on | S (`path_decrypt.go` at v1.8 to v1.14), D, L (1.13.13, 1.20.4, 2.2.3) |
| 1.12 ignores the parameter without an error; its answer has the warning "Endpoint ignored these unrecognized parameters: [associated_data]" | L (1.12.11) for the first, S (`sdk/framework/backend.go` at v1.12.0) for the warning |
| `rewrap` does not use `associated_data` (declared for the items of a batch, never read; not in the documentation of `rewrap`): a key bound with it gets `400`, "message authentication failed" | S (`path_rewrap.go` at v1.20.0, v1.21.0, v1.21.1, v2.0.0 and main), L (1.13.13, 1.20.4, 2.2.3) |
| The ciphertext is `vault:v<n>:` and the standard base64 of nonce (12 bytes), encrypted bytes and tag (16 bytes) | S, L |
| A read of the key shows `type`, `derived`, `exportable`, `allow_plaintext_backup`, `deletion_allowed`, `latest_version`, `min_decryption_version` | S, D, L |
| `exportable` and `allow_plaintext_backup` cannot be unset | S, D |
| A missing key: `404` with an empty `errors` list at a read, `400` "encryption key not found" at a `decrypt`; an `encrypt` with the `create` capability makes the key | S, D, L |
| A version below `min_decryption_version`: `400`, "disallowed by policy (too old)" | S, L |
| A token that is expired, revoked or unknown, and a refusal by policy, are all `403`; `lookup-self` answers `200` for a token that is good and may ask, `403` otherwise, also for a good token without the `default` policy | S, D, L |
| The words of those `403` answers, one string in `errors`: a refusal by policy lists "permission denied"; a token that is not known gives "permission denied" up to 1.16, and from 1.17 on lists "permission denied" and "invalid token" | S (`vault/request_handling.go`, `sdk/logical/response_util.go`, v1.12.0 to v2.0.0) |
| A key is deleted only after `deletion_allowed` | D, L |
| A sealed Vault answers `503`; a standby redirects with `307` | `503`: D, L; `307`: S |

Not checked: that storage snapshots hold Transit keys, and `lookup-self` across Enterprise namespaces.
